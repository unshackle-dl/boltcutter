//! The segment batch: a fixed or adaptive worker count, fan-out of small segments, hedged tail segments and the tail
//! boost.
//!
//! The coordinator submits segments through the submission window, asks the adaptive controller for its target, runs
//! more requests per worker while the finished segments are small, hands the last big segments to ranged parts on idle
//! workers, and races a slow or stalled segment with a second request. The first racer that finishes claims the
//! segment; the other one stops, deletes its own partial and emits nothing.

use crate::fetch::{download, rename, Client, Ctx, Finish, Stop, Watch};
use crate::job::{dev_path, emit, file_event, file_len, lock, report, Fail, Flag, Segment, Tuning};
use crate::merge::clear_path;
use crate::part_file::Parts;
use crate::parts::{median, split_ranges};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// The work of one worker task: a segment, as a hedge or not, a part runner of a tail-boosted segment, or the race of
/// one of its parts.
enum Work {
    Race(usize, bool),
    Part(usize, Arc<Tail>),
    PartRace(usize, usize, Arc<Tail>),
}

/// The end of one worker task: every task sends one.
enum End {
    Done,
    /// The file of the segment came over the network.
    Wrote(u64),
    /// An earlier run left the file of the segment.
    Kept,
    Failed(usize, Fail),
    /// A racer that gave up before it won the claim: the other racer of the segment may still finish it.
    GaveUp(usize, Fail),
    PartFailed(usize, Fail),
    /// A racer of a segment that the tail parts took over stopped and deleted its partial.
    Yielded(usize),
}

/// The parts of one tail-boosted segment, in a pre-sized file of their own, and the count of its runners still running.
struct Tail {
    parts: Parts,
    left: AtomicUsize,
}

impl Tail {
    /// Adds a runner while one still runs: a runner that joins after the last one has ended would end "last" a second
    /// time and delete the file that the first is renaming.
    fn join(&self) -> bool {
        let mut n = self.left.load(Ordering::SeqCst);
        while n > 0 {
            match self.left.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(now) => n = now,
            }
        }
        false
    }
}

/// The start time of the first racer of each segment, and the started segments that hedge() may race, oldest first.
/// hedge() drops a claimed segment from the order when it meets it.
struct Starts {
    at: Vec<Option<Instant>>,
    order: BTreeSet<(Instant, usize)>,
}

impl Starts {
    fn set(&mut self, i: usize, now: Instant) {
        self.clear(i);
        self.at[i] = Some(now);
        self.order.insert((now, i));
    }

    /// Segment i as if it never started.
    fn clear(&mut self, i: usize) {
        if let Some(old) = self.at[i].take() {
            self.order.remove(&(old, i));
        }
    }

    /// Up to want segments started more than threshold before now, oldest first, which leave the order. A segment
    /// that is gone (claimed or hedged) leaves it too; a busy one, given its start, stays in it.
    fn stragglers(
        &mut self,
        now: Instant,
        threshold: Duration,
        want: usize,
        gone: impl Fn(usize) -> bool,
        mut busy: impl FnMut(usize, Instant) -> bool,
    ) -> Vec<usize> {
        let mut picked = Vec::new();
        let mut drop = Vec::new();
        for &(at, i) in &self.order {
            if picked.len() == want || now.saturating_duration_since(at) <= threshold {
                break;
            }
            if gone(i) {
                drop.push((at, i));
            } else if !busy(i, at) {
                picked.push(i);
                drop.push((at, i));
            }
        }
        for key in &drop {
            self.order.remove(key);
        }
        picked
    }
}

pub struct Shared {
    pub ctx: Arc<Ctx>,
    pub groups: Vec<Vec<Client>>,
    pub client_of: Vec<usize>,
    pub segments: Vec<Segment>,
    done: Vec<Flag>,
    /// Set when the tail parts take a segment over: its racer stops and deletes its partial.
    handed: Vec<Flag>,
    watch: Vec<Watch>,
    /// Woken when the response of a first racer shows a size the tail boost could split.
    sized: tokio::sync::Notify,
    starts: Mutex<Starts>,
    durations: Mutex<Vec<f64>>,
    /// The free slots, lowest first: slot s runs on client s modulo the clients of its group, so a fan-out of f puts at most f
    /// requests on each client.
    free: Mutex<BTreeSet<usize>>,
    /// The end of each task, with the segment when a racer ended.
    tx: mpsc::UnboundedSender<(Option<usize>, End)>,
}

/// One slot of the pool, free again when it drops.
struct Slot<'a> {
    shared: &'a Shared,
    index: usize,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        lock(&self.shared.free).insert(self.index);
    }
}

/// The file a racer writes before it claims the segment: p for the first request, h for the hedge, tp for the tail
/// parts. The racer writes <this>.!dev and renames it straight to the segment, so every file in the folder that is
/// not a segment ends in .!dev, which unshackle removes before it merges.
fn racer_path(path: &Path, tag: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{tag}"));
    path.with_file_name(name)
}

impl Shared {
    fn slot(&self, index: usize) -> Slot<'_> {
        Slot { shared: self, index }
    }

    fn client(&self, i: usize, slot: &Slot) -> &Client {
        let group = &self.groups[self.client_of[i]];
        &group[slot.index % group.len()]
    }

    /// Claims segment i for the racer that finished it; true when it was claimed already.
    fn claim(&self, i: usize) -> bool {
        self.done[i].set()
    }

    fn finished(&self, i: usize) {
        let started = lock(&self.starts).at[i];
        if let Some(at) = started {
            lock(&self.durations).push(at.elapsed().as_secs_f64());
        }
    }

    /// One racer of segment i.
    async fn race(&self, i: usize, hedge: bool, worker: usize) -> End {
        let slot = self.slot(worker);
        if self.ctx.cancel.is_set() {
            return End::Done;
        }
        let seg = &self.segments[i];
        let clear =
            self.ctx.merge.as_ref().filter(|m| m.decrypts()).map(|_| clear_path(&seg.path)).filter(|c| c.exists());
        if let Some(path) = clear.as_ref().or(seg.path.exists().then_some(&seg.path)) {
            if self.claim(i) {
                return End::Done;
            }
            self.landed(i, path, clear.is_some(), file_len(path));
            return End::Kept;
        }
        let target = racer_path(&seg.path, if hedge { "h" } else { "p" });
        if !hedge {
            lock(&self.starts).set(i, Instant::now());
        }
        // while a racer is left, a batch ends only once every segment is claimed or the job is cancelled, so the claim
        // and the cancel stop every racer at its end
        let stop = Stop { cancel: &self.ctx.cancel, abort: Some(&self.handed[i]), claimed: Some(&self.done[i]) };
        let won = AtomicBool::new(false);
        let claim = || {
            let lost = self.claim(i);
            won.store(!lost, Ordering::Relaxed);
            lost
        };
        let finish = Finish {
            to: &seg.path,
            claim: &claim,
            watch: Some((&self.watch[i], &self.sized)),
            merge: self.ctx.merge.as_deref().map(|m| (m, i)),
        };
        match download(self.client(i, &slot), &self.ctx, seg, &target, None, stop, Some(finish)).await {
            Ok(Some(n)) => {
                if !hedge {
                    self.finished(i);
                }
                self.landed(i, &seg.path, false, n);
                End::Wrote(n)
            }
            Ok(None) => {
                // the loser of a race, or the racer of a segment the tail parts took: its partial is never resumed
                let handed = self.handed[i].is_set() && !self.ctx.cancel.is_set();
                if self.done[i].is_set() || handed {
                    let _ = fs::remove_file(dev_path(&target));
                    let _ = fs::remove_file(&target);
                }
                if handed {
                    End::Yielded(i)
                } else {
                    End::Done
                }
            }
            Err(fail) if won.load(Ordering::Relaxed) => End::Failed(i, fail),
            Err(fail) => End::GaveUp(i, fail),
        }
    }
    /// One part runner of a tail-boosted segment, or the racer of its part race; the last runner to end finishes the
    /// segment.
    async fn tail_part(&self, i: usize, tail: &Tail, worker: usize, race: Option<usize>) -> End {
        let slot = self.slot(worker);
        let seg = &self.segments[i];
        let client = self.client(i, &slot);
        let failure = match race {
            Some(part) => tail.parts.take(part, true, client, &self.ctx, seg).await,
            None => tail.parts.run(client, &self.ctx, seg, false).await,
        }
        .err();
        drop(slot);
        let last = tail.left.fetch_sub(1, Ordering::SeqCst) == 1;
        let parts = &tail.parts;
        if self.ctx.cancel.is_set() {
            return End::Done;
        }
        if failure.is_some() || parts.abort.is_set() {
            if last {
                let _ = fs::remove_file(&parts.path);
            }
            return failure.map_or(End::Done, |f| End::PartFailed(i, f.fail));
        }
        if !last {
            return End::Done;
        }
        if self.claim(i) {
            let _ = fs::remove_file(&parts.path);
            return End::Done;
        }
        self.finished(i);
        if let Err(fail) = rename(&parts.path, &seg.path).await {
            return End::Failed(i, fail);
        }
        self.landed(i, &seg.path, false, parts.size);
        End::Wrote(parts.size)
    }

    /// Hands a finished segment of n bytes to the merge, if there is one, then sends its file event.
    fn landed(&self, i: usize, path: &Path, clear: bool, n: u64) {
        if let Some(m) = &self.ctx.merge {
            m.landed(i, path.to_path_buf(), clear);
        }
        file_event(self.segments[i].index, n);
    }
}

/// Whether at least two workers are idle and they outnumber the segments that no worker has started.
pub fn tail_boost_engages(remaining: usize, pending: usize, target: usize) -> bool {
    let spare = target.saturating_sub(pending);
    spare >= 2 && remaining <= spare
}

/// The ranged parts of a tail segment, none when it is too small or fewer than two workers are idle.
pub fn plan_tail_parts(t: &Tuning, size: u64, spare: usize) -> Vec<(u64, u64)> {
    if size < t.tail_boost_min_segment_size || spare < 2 {
        return Vec::new();
    }
    split_ranges(size, Some(spare as u64), t.tail_boost_part_size)
}

/// A change of the adaptive worker count, with the speed of the tick that made it and the reason.
#[derive(Debug, PartialEq)]
pub struct Move {
    pub old: usize,
    pub new: usize,
    pub speed: f64,
    pub reason: &'static str,
}

/// A count on trial: the count it came from, the speed there, the ticks it has run and the sum of their speeds.
#[derive(Clone, Copy)]
struct Probe {
    from: usize,
    base: f64,
    ticks: u32,
    sum: f64,
}

/// The adaptive worker count, a pure function of the time, the received bytes and the failures, decided once per tick.
///
/// From the start count it doubles while a step gains enough, then holds and probes one step up or down after a wait
/// that doubles with each probe that does not pay. A step up that loses half the speed goes back at once. Fewer workers
/// replace more only when they are as fast, and never below the start. A failure burst halves the count, and a 429
/// also locks the ceiling below the count that drew it for the rest of the batch.
pub struct Controller {
    start: usize,
    cap: usize,
    min: usize,
    tick: f64,
    gain: f64,
    burst: u32,
    first_wait: f64,
    pub target: usize,
    last: Option<(f64, u64)>,
    errors: u32,
    limited: u32,
    /// Ticks to leave out after a lower count, while the requests above it end.
    skip: u32,
    /// A kept file came in this tick, whose speed then says nothing about the count. With no byte in it, the next tick
    /// is left out too: it holds the connection setup.
    pub kept: bool,
    probe: Option<Probe>,
    climbing: bool,
    /// The moving average of the speed at the count, the relative variance from one tick to the next, the speed of the
    /// last tick and the ticks behind them.
    speed: f64,
    var: f64,
    prev: f64,
    held: u32,
    /// The speed at the count when it settled, to notice a link that changes.
    settled: f64,
    wait: f64,
    next: f64,
    up: bool,
    /// The room of the last tick: more room than the count held at reopens the climb.
    room: usize,
}

impl Controller {
    pub fn new(t: &Tuning, start: usize, cap: usize) -> Self {
        let cap = cap.max(t.adaptive_min);
        let start = start.clamp(t.adaptive_min, cap);
        Controller {
            start,
            cap,
            min: t.adaptive_min,
            tick: t.adaptive_tick,
            gain: t.adaptive_gain,
            burst: t.adaptive_error_burst,
            first_wait: t.adaptive_wait,
            target: start,
            last: None,
            errors: 0,
            limited: 0,
            // the first tick holds the connection setup
            skip: 1,
            kept: false,
            probe: None,
            climbing: true,
            speed: 0.0,
            var: 0.0,
            prev: 0.0,
            held: 0,
            settled: 0.0,
            wait: t.adaptive_wait,
            next: 0.0,
            up: true,
            room: cap,
        }
    }

    /// The count after the bytes received by now, with the failures and 429s since the last call; room is the most
    /// connections the batch may hold now. A frozen batch (its tail, or a fan-out over HTTP/1) only goes down.
    pub fn update(
        &mut self,
        now: f64,
        bytes: u64,
        errors: u32,
        limited: u32,
        room: usize,
        frozen: bool,
    ) -> Option<Move> {
        self.errors += errors;
        self.limited += limited;
        let Some((at, before)) = self.last else {
            self.last = Some((now, bytes));
            return None;
        };
        if now - at < self.tick {
            return None;
        }
        self.last = Some((now, bytes));
        let speed = bytes.saturating_sub(before) as f64 / (now - at);
        let (errors, limited) = (std::mem::take(&mut self.errors), std::mem::take(&mut self.limited));
        let old = self.target;
        let reason = self.decide(now, speed, errors, limited, room.clamp(self.min, self.cap), frozen)?;
        (self.target != old).then_some(Move { old, new: self.target, speed, reason })
    }

    fn decide(
        &mut self,
        now: f64,
        v: f64,
        errors: u32,
        limited: u32,
        room: usize,
        frozen: bool,
    ) -> Option<&'static str> {
        let t = self.target;
        let kept = self.kept;
        self.kept &= v == 0.0;
        if room > self.room && t >= self.room {
            (self.climbing, self.next, self.wait) = (true, now, self.first_wait);
        }
        self.room = room;
        if t > room {
            return self.lower(room, now, 1, "budget");
        }
        if self.skip > 0 {
            self.skip -= 1;
            return None;
        }
        // the step that led to the failures, else half the count
        let back = match self.probe {
            Some(p) if p.from < t => p.from,
            _ => (t / 2).max(self.min),
        };
        if limited > 0 {
            self.cap = back.min(self.cap);
            return self.lower(back, now, 2, "rate_limited");
        }
        if errors >= self.burst {
            return self.lower(back, now, 2, "errors");
        }
        if kept {
            return None;
        }
        if frozen {
            self.probe = None;
            self.held = 0;
            return None;
        }
        match self.probe {
            Some(p) => self.judge(p, v, now, room),
            None => self.hold(v, now, room),
        }
    }

    /// The gain a step must show: the gain of the tuning, or more on a link whose speed varies more from tick to tick.
    fn needed(&self) -> f64 {
        self.gain.max(2.5 * self.var.sqrt())
    }

    fn lower(&mut self, to: usize, now: f64, skip: u32, reason: &'static str) -> Option<&'static str> {
        (self.target, self.skip, self.probe, self.climbing, self.held) = (to, skip, None, false, 0);
        self.next = now + self.wait;
        Some(reason)
    }

    fn try_count(&mut self, to: usize, reason: &'static str) -> Option<&'static str> {
        self.probe = Some(Probe { from: self.target, base: self.speed, ticks: 0, sum: 0.0 });
        self.target = to;
        Some(reason)
    }

    /// A probe that did not pay: back to the count it came from, the other way next, after twice the wait.
    fn back(&mut self, p: Probe, now: f64, reason: &'static str) -> Option<&'static str> {
        let went_up = self.target > p.from;
        self.lower(p.from, now, u32::from(went_up), reason);
        (self.up, self.wait) = (!went_up, self.wait * 2.0);
        Some(reason)
    }

    /// Double the count while there is room, else end the climb.
    fn climb(&mut self, room: usize) -> Option<&'static str> {
        self.climbing = self.target < room;
        if self.climbing {
            return self.try_count((self.target * 2).min(room), "climb");
        }
        None
    }

    /// A probe that paid: the count stays, and the next step goes the same way once the speed settles, or after the
    /// wait when that way is closed.
    fn keep(&mut self, v: f64, now: f64, room: usize) {
        self.up = self.probe.is_some_and(|p| self.target > p.from);
        let open = if self.up { self.target < room } else { self.target > self.start };
        (self.probe, self.speed, self.prev, self.held, self.settled, self.wait) = (None, v, v, 1, v, self.first_wait);
        self.next = if open { now } else { now + self.wait };
    }

    fn judge(&mut self, mut p: Probe, v: f64, now: f64, room: usize) -> Option<&'static str> {
        p.ticks += 1;
        if v < p.base / 2.0 {
            return self.back(p, now, if self.target > p.from { "collapse" } else { "slower" });
        }
        if self.target > p.from {
            if v >= p.base * (1.0 + self.needed()) {
                self.keep(v, now, room);
                // a step that pays doubles the next one
                return self.climb(room);
            }
            if p.ticks >= 2 {
                return self.back(p, now, "plateau");
            }
        } else if p.ticks >= 2 {
            // the first tick still runs the requests above the lower count
            p.sum += v;
            if p.ticks >= 3 {
                let mean = p.sum / 2.0;
                if mean >= p.base * (1.0 - self.gain) {
                    self.keep(mean, now, room);
                    return None;
                }
                return self.back(p, now, "slower");
            }
        }
        self.probe = Some(p);
        None
    }

    fn hold(&mut self, v: f64, now: f64, room: usize) -> Option<&'static str> {
        if self.held == 0 {
            (self.speed, self.settled) = (v, 0.0);
        } else {
            // half the square of a step from one tick to the next: a level shift counts once, not until the mean
            // catches up
            let step = (v - self.prev) / self.prev.max(1.0);
            self.var = 0.8 * self.var + 0.1 * step * step;
            self.speed = 0.7 * self.speed + 0.3 * v;
        }
        (self.prev, self.held) = (v, self.held + 1);
        if self.climbing && self.climb(room).is_some() {
            return Some("climb");
        }
        let t = self.target;
        if self.held < 3 {
            return None;
        }
        if self.settled == 0.0 {
            self.settled = self.speed;
        } else if (self.speed - self.settled).abs() > self.settled * 0.15f64.max(3.0 * self.var.sqrt()) {
            // the link changed: measure it afresh, then probe, toward fewer when it got slower
            (self.up, self.held, self.wait, self.next) = (self.speed > self.settled, 0, self.first_wait, now);
            return None;
        }
        if now < self.next {
            return None;
        }
        let step = (t / 4).max(1);
        let (up, down) = (t < room, t > self.start);
        if up && (self.up || !down) {
            self.try_count((t + step).min(room), "probe_up")
        } else if down {
            self.try_count((t - step).max(self.start), "probe_down")
        } else {
            self.next = now + self.wait;
            None
        }
    }
}

/// The drain loop of the batch.
struct Coordinator {
    s: Arc<Shared>,
    rx: mpsc::UnboundedReceiver<(Option<usize>, End)>,
    workers: usize,
    /// The slots of the pool: clients times the largest fan-out.
    slots: usize,
    /// The workers that may run at once: workers, or the target of the controller.
    target: usize,
    /// The requests in flight per worker; the most work that runs at once is target x fan.
    fan: usize,
    /// The largest fan-out this batch may still take: 1 when the job does not allow one or after a failure.
    fan_cap: usize,
    /// Segments written when the fan-out last grew.
    fan_mark: usize,
    remaining: VecDeque<usize>,
    pending: usize,
    /// The segments that came over the network and their bytes: a kept file says nothing about the server.
    wrote: usize,
    total_bytes: u64,
    /// Segments whose final file is not in place yet; a claim alone does not count, since the rename after it can fail.
    left: usize,
    controller: Option<Controller>,
    began: Instant,
    hedged: HashSet<usize>,
    /// The hedged segments that one of their two racers gave up.
    gave_up: HashSet<usize>,
    /// The racers of each segment whose end the coordinator has not taken: a segment whose tail parts failed runs whole
    /// again once none is left, so that no racer misses its hand-off and no end of an old racer counts for a new one.
    racing: Vec<usize>,
    boosted: HashSet<usize>,
    /// The hedged segments whose first request had no answer: the size from the hedge lets the tail boost take them.
    headless: HashSet<usize>,
    /// The segments whose tail parts failed: they run whole and are not split again.
    skipped: HashSet<usize>,
    tails: Vec<(usize, Weak<Tail>)>,
    waiting: VecDeque<Work>,
    last_hedge: Option<Instant>,
    median: (usize, f64),
    /// The bytes of each racer at the last hedge check that saw them change, and when.
    progress: HashMap<usize, (u64, Instant)>,
    /// The slot of the first racer of each segment, so that its hedge goes out on another connection.
    first_slot: Vec<usize>,
    /// A request of this batch failed: the stall rule of the hedge is off.
    erred: bool,
    failed: bool,
}

impl Coordinator {
    fn now(&self) -> f64 {
        self.began.elapsed().as_secs_f64()
    }

    /// The requests that may run at once, the one count that launch, the window, the hedge and the tail boost read: the
    /// controller sets the workers (target) and the fan-out the requests per worker (fan); neither changes it directly.
    fn limit(&self) -> usize {
        let conns = self.conns();
        if self.s.ctx.h1.load(Ordering::Relaxed) {
            (self.target * self.fan).min(conns)
        } else {
            self.target.min(conns) * self.fan
        }
    }

    /// The most connections the batch may hold now: its workers and its share of the run budget, up to the ceiling.
    fn conns(&self) -> usize {
        let ctx = &self.s.ctx;
        ctx.ceiling.min(self.workers.saturating_add(ctx.extra.load(Ordering::Relaxed)))
    }

    fn window(&self) -> usize {
        self.limit() * self.s.ctx.tuning.submission_window
    }

    /// Queue work for the pool, ahead of the queued work when first. It starts in the order it was queued.
    fn queue(&mut self, work: Work, first: bool) {
        if let Work::Race(i, _) = work {
            self.racing[i] += 1;
        }
        self.pending += 1;
        if first {
            self.waiting.push_front(work);
        } else {
            self.waiting.push_back(work);
        }
        self.launch();
    }

    /// Start the queued work while less runs than the limit. The window stages more work than the limit, so the free
    /// slots alone would not hold a lowered target.
    fn launch(&mut self) {
        while !self.waiting.is_empty() {
            let slot = {
                let mut free = lock(&self.s.free);
                if self.slots - free.len() >= self.limit() {
                    return;
                }
                let (i, hedge) = match self.waiting.front() {
                    Some(&Work::Race(i, hedge)) => (i, hedge),
                    Some(&Work::Part(i, _) | &Work::PartRace(i, _, _)) => (i, false),
                    None => return,
                };
                // the requests go to the first target clients of each block of n slots, so that a count above the
                // target holds no connection; a hedge goes to another client than its first racer when one is free
                let n = self.s.groups[self.s.client_of[i]].len();
                let t = self.target.min(n);
                let pick = |avoid: Option<usize>| {
                    (0..self.slots)
                        .step_by(n)
                        .find_map(|b| free.range(b..b + t).copied().find(|s| Some(s % n) != avoid))
                };
                let other = hedge.then(|| pick(Some(self.first_slot[i] % n))).flatten();
                other.or_else(|| pick(None)).and_then(|slot| free.take(&slot))
            };
            let Some(slot) = slot else { return };
            let (s, work) = (self.s.clone(), self.waiting.pop_front().expect("checked above"));
            if let Work::Race(i, false) = work {
                self.first_slot[i] = slot;
            }
            tokio::spawn(async move {
                let end = match work {
                    Work::Race(i, hedge) => (Some(i), s.race(i, hedge, slot).await),
                    Work::Part(i, tail) => (None, s.tail_part(i, &tail, slot, None).await),
                    Work::PartRace(i, part, tail) => (None, s.tail_part(i, &tail, slot, Some(part)).await),
                };
                let _ = s.tx.send(end);
            });
        }
    }

    /// Queue the first count segments not started yet.
    fn submit(&mut self, count: usize) {
        let picked: Vec<usize> = self.remaining.drain(..count.min(self.remaining.len())).collect();
        for i in picked {
            self.queue(Work::Race(i, false), false);
        }
    }

    fn take(&mut self, (racer, end): (Option<usize>, End)) {
        self.pending -= 1;
        if let Some(i) = racer {
            self.racing[i] -= 1;
        }
        self.launch();
        match end {
            End::Done => {}
            End::Wrote(n) => {
                self.wrote += 1;
                self.total_bytes += n;
                self.left -= 1;
            }
            End::Kept => {
                self.left -= 1;
                if let Some(c) = &mut self.controller {
                    c.kept = true;
                }
            }
            End::Yielded(i) => self.rerun(i),
            End::PartFailed(i, fail) if !fail.fatal() => {
                // a server that refuses the ranges it announced may still send the whole body
                self.skipped.insert(i);
                self.rerun(i);
            }
            // the tail parts or the other racer may still finish the segment
            End::GaveUp(i, fail)
                if !fail.fatal()
                    && (self.boosted.contains(&i) || (self.hedged.contains(&i) && self.gave_up.insert(i))) =>
            {
                self.rerun(i)
            }
            End::Failed(i, fail) | End::GaveUp(i, fail) | End::PartFailed(i, fail) => self.fail(i, &fail),
        }
    }

    /// Runs segment i whole again, once and first in line, when its tail parts failed and none of its racers is left. No
    /// mark of the old run stays, so that its next failure is not taken for that of a hedged twin.
    fn rerun(&mut self, i: usize) {
        if !self.skipped.contains(&i) || self.racing[i] > 0 || self.s.done[i].is_set() {
            return;
        }
        if self.boosted.remove(&i) {
            for set in [&mut self.hedged, &mut self.gave_up, &mut self.headless] {
                set.remove(&i);
            }
            self.progress.remove(&i);
            lock(&self.s.starts).clear(i);
            self.s.handed[i].clear();
            self.remaining.push_front(i);
        }
    }

    /// The batch fails on the first segment that gives up.
    fn fail(&mut self, i: usize, fail: &Fail) {
        if !self.failed {
            report(self.s.segments[i].index, fail);
            self.failed = true;
            self.s.ctx.cancel.set();
        }
    }

    /// The fan-out for the average size of the segments that came over the network: enough requests per worker to keep
    /// fan_bytes in flight, at most fan_max_h2 on an HTTP/2 connection and, over HTTP/1, fan_max_h1 per worker and the
    /// connections of the batch in all. It doubles once per round of requests at the current fan-out, drops at once,
    /// and stays 1 after any failure with no progress.
    fn adjust_fan(&mut self, errors: u32) {
        let t = &self.s.ctx.tuning;
        if errors > 0 {
            self.fan_cap = 1;
        }
        let cap = if self.s.ctx.h1.load(Ordering::Relaxed) {
            t.fan_max_h1.min(self.conns().div_ceil(self.workers))
        } else {
            t.fan_max_h2
        };
        let size = self.total_bytes.checked_div(self.wrote as u64).unwrap_or(u64::MAX).max(1);
        let want = usize::try_from(t.fan_bytes / size).unwrap_or(usize::MAX).clamp(1, cap.clamp(1, self.fan_cap));
        if want < self.fan {
            self.fan = want;
        } else if want > self.fan && self.wrote >= self.fan_mark + self.limit() {
            self.fan = want.min(self.fan * 2);
            self.fan_mark = self.wrote;
        }
    }

    /// Hand the running segments whose response shows them big to ranged parts on the idle workers, when the idle
    /// workers outnumber the segments not started. Their racers stop, early in the body, so few bytes are lost.
    fn tail_boost(&mut self) {
        let s = self.s.clone();
        let t = &s.ctx.tuning;
        if s.ctx.cancel.is_set()
            || s.ctx.grants.is_some()
            || !tail_boost_engages(self.remaining.len(), self.pending, self.limit())
        {
            return;
        }
        let ready: Vec<(usize, u64)> = lock(&s.starts)
            .order
            .iter()
            .map(|&(_, i)| (i, s.watch[i].size.load(Ordering::Relaxed)))
            .filter(|&(i, size)| {
                size >= t.tail_boost_min_segment_size
                    && s.watch[i].got.load(Ordering::Relaxed) < size / 8
                    && self.boostable(i)
            })
            .take(t.tail_boost_max_per_cycle)
            .collect();
        for (i, size) in ready {
            // the racer frees its worker
            let ranges = plan_tail_parts(t, size, self.limit().saturating_sub(self.pending) + 1);
            if ranges.is_empty() {
                break;
            }
            let runners = ranges.len();
            let parts = match Parts::create(dev_path(&racer_path(&s.segments[i].path, "tp")), size, ranges, runners, t)
            {
                Ok(parts) => parts,
                Err(fail) => {
                    self.fail(i, &fail);
                    return;
                }
            };
            s.handed[i].set();
            lock(&s.starts).set(i, Instant::now());
            self.boosted.insert(i);
            let tail = Arc::new(Tail { parts, left: AtomicUsize::new(runners) });
            self.tails.push((i, Arc::downgrade(&tail)));
            for _ in 0..runners {
                self.queue(Work::Part(i, tail.clone()), false);
            }
        }
    }

    /// Race the slowest part of each tail-boosted segment on a free worker, which a runner with no part left does not
    /// hold while it waits.
    fn race_parts(&mut self) {
        let s = self.s.clone();
        let live: Vec<(usize, Arc<Tail>)> = self.tails.iter().filter_map(|(i, t)| Some((*i, t.upgrade()?))).collect();
        for (i, tail) in &live {
            if self.pending >= self.limit() {
                return;
            }
            if let Some(part) = tail.parts.slowest(&s.ctx, || tail.join()) {
                self.queue(Work::PartRace(*i, part, tail.clone()), false);
            }
        }
    }

    /// Whether a second racer of segment i may start: it is not finished, has one racer and no tail parts.
    fn raceable(&self, i: usize) -> bool {
        !self.s.done[i].is_set() && !self.hedged.contains(&i) && !self.boosted.contains(&i)
    }

    /// Whether the tail boost may take segment i: no racer has finished it, and a hedge only if its first racer had no
    /// answer.
    fn boostable(&self, i: usize) -> bool {
        !self.s.done[i].is_set()
            && (!self.hedged.contains(&i) || self.headless.contains(&i))
            && !self.boosted.contains(&i)
            && !self.skipped.contains(&i)
    }

    /// Race each segment that no_head() or stuck() finds with a second request.
    fn hedge(&mut self) {
        let due = self.last_hedge.is_none_or(|at| at.elapsed() > Duration::from_millis(500));
        if self.s.ctx.grants.is_some() || !due || self.s.ctx.cancel.is_set() {
            return;
        }
        // the merge waits on the segment at its cursor, so a stuck one is raced even when the window is full
        let blocker = self.s.ctx.merge.as_ref().and_then(|m| m.blocker()).filter(|&i| self.raceable(i));
        if self.pending >= self.limit() && blocker.is_none() {
            return;
        }
        let now = Instant::now();
        self.last_hedge = Some(now);
        for i in self.no_head(now) {
            self.headless.insert(i);
            self.start_hedge(i, false);
        }
        for i in self.stuck(now, blocker) {
            self.start_hedge(i, Some(i) == blocker);
        }
    }

    fn start_hedge(&mut self, i: usize, first: bool) {
        self.hedged.insert(i);
        self.queue(Work::Race(i, true), first);
    }

    /// The segments that run for longer than max(HEDGE_FACTOR x median duration, HEDGE_MIN_WAIT), or than
    /// max(HEDGE_FACTOR x median duration, HEDGE_STALL_WAIT) when no byte of them arrived in HEDGE_STALL_WAIT: the
    /// blocker if it is one, and the oldest others up to the free workers.
    fn stuck(&mut self, now: Instant, blocker: Option<usize>) -> Vec<usize> {
        {
            let durations = lock(&self.s.durations);
            if durations.is_empty() {
                return Vec::new();
            }
            if durations.len() != self.median.0 {
                self.median = (durations.len(), median(&durations));
            }
        }
        let t = &self.s.ctx.tuning;
        let wait = |least: f64| Duration::from_secs_f64((t.hedge_factor * self.median.1).max(least));
        let (slow, stall) = (wait(t.hedge_min_wait), wait(t.hedge_stall_wait.min(t.hedge_min_wait)));
        let stall_wait = Duration::from_secs_f64(t.hedge_stall_wait);
        let mut progress = std::mem::take(&mut self.progress);
        let mut stalled = |i: usize, started: Instant| {
            let got = self.s.watch[i].got.load(Ordering::Relaxed);
            let since = match progress.get(&i) {
                Some(&(last, at)) if last == got => at,
                None if got == 0 => started,
                _ => {
                    progress.insert(i, (got, now));
                    now
                }
            };
            now.saturating_duration_since(since) >= stall_wait
        };
        // a racer may be waiting out a Retry-After, so after any failure only the slow rule applies
        let mut late = |i: usize, started: Instant| {
            now.saturating_duration_since(started) > slow || (!self.erred && stalled(i, started))
        };
        let mut starts = lock(&self.s.starts);
        let first = blocker.filter(|&i| {
            self.raceable(i) && starts.at[i].is_some_and(|at| now.saturating_duration_since(at) > stall && late(i, at))
        });
        let free = self.limit().saturating_sub(self.pending + usize::from(first.is_some()));
        let gone = |i| Some(i) == first || !(self.raceable(i) || self.boostable(i));
        let others = starts.stragglers(now, stall, free, gone, |i, at| !self.raceable(i) || !late(i, at));
        drop(starts);
        self.progress = progress;
        first.into_iter().chain(others).collect()
    }

    /// The first racers with no response head after max(HEDGE_STALL_WAIT, HEDGE_FACTOR x the median time to the head
    /// of the others), oldest first and up to the free workers: a server that answers the others and not these. None
    /// before any head or after a failure, which may be a Retry-After wait.
    fn no_head(&self, now: Instant) -> Vec<usize> {
        let (s, t) = (&self.s, &self.s.ctx.tuning);
        let free = self.limit().saturating_sub(self.pending);
        let starts = lock(&s.starts);
        let late = |wait: Duration| {
            (starts.order.iter().take_while(move |&&(at, _)| now.saturating_duration_since(at) >= wait))
                .filter(|&&(_, i)| s.watch[i].head.get().is_none() && self.raceable(i))
        };
        let stall = Duration::from_secs_f64(t.hedge_stall_wait);
        if self.erred || free == 0 || late(stall).next().is_none() {
            return Vec::new();
        }
        let heads: Vec<f64> = (0..s.watch.len())
            .filter(|i| !self.boosted.contains(i))
            .filter_map(|i| Some(s.watch[i].head.get()?.checked_duration_since(starts.at[i]?)?.as_secs_f64()))
            .collect();
        if heads.is_empty() {
            return Vec::new();
        }
        let wait = stall.max(Duration::from_secs_f64(t.hedge_factor * median(&heads)));
        late(wait).take(free).map(|&(_, i)| i).collect()
    }

    async fn run(&mut self) -> bool {
        self.submit(self.window());
        let mut first = None;
        while self.pending > 0 || !self.remaining.is_empty() {
            while let Some(end) = first.take().or_else(|| self.rx.try_recv().ok()) {
                self.take(end);
            }
            if self.failed {
                break;
            }
            if self.s.ctx.merge.as_ref().is_some_and(|m| m.broken()) {
                // the merge sent the event of its failure
                self.failed = true;
                self.s.ctx.cancel.set();
                break;
            }
            if self.s.ctx.cancel.is_set() {
                self.remaining.clear();
            }
            let ctx = &self.s.ctx;
            let (errors, limited) = (ctx.errors.swap(0, Ordering::Relaxed), ctx.limited.swap(0, Ordering::Relaxed));
            self.erred |= errors > 0;
            self.adjust_fan(errors);
            let (now, bytes, conns) = (self.now(), self.s.ctx.bytes.load(Ordering::Relaxed), self.conns());
            // near the end there is too little work to judge a count by, and over HTTP/1 a fan-out and more workers both
            // add connections, so the fan-out decides alone
            let frozen = self.remaining.len() < self.limit() || (self.s.ctx.h1.load(Ordering::Relaxed) && self.fan > 1);
            if let Some(c) = &mut self.controller {
                if let Some(m) = c.update(now, bytes, errors, limited, conns, frozen) {
                    emit(serde_json::json!({
                        "ev": "workers", "old": m.old, "new": m.new, "speed_bps": m.speed.round(), "reason": m.reason,
                    }));
                }
                self.target = c.target;
            }
            self.launch();
            self.tail_boost();
            if self.pending < self.window() {
                self.submit(self.window() - self.pending);
            }
            self.hedge();
            self.race_parts();
            if self.left == 0 {
                break;
            }
            tokio::select! {
                end = tokio::time::timeout(Duration::from_millis(100), self.rx.recv()) => first = end.ok().flatten(),
                () = self.s.sized.notified() => {}
            }
        }
        // stops the parts still running, which delete their file
        for (_, tail) in &self.tails {
            if let Some(tail) = tail.upgrade() {
                tail.parts.abort.set();
            }
        }
        self.pending -= self.waiting.len();
        self.waiting.clear();
        while self.pending > 0 {
            match self.rx.recv().await {
                Some(_) => self.pending -= 1,
                None => break,
            }
        }
        let ok = !self.failed && !self.s.ctx.cancel.is_set();
        if ok && self.left > 0 {
            let i = self.s.done.iter().position(|d| !d.is_set()).unwrap_or(0);
            self.fail(i, &Fail::io("the batch ended with no file"));
        }
        ok && self.left == 0
    }
}

/// Runs the batch of workers requests at a time, on the clients of each group; true when every segment downloaded.
/// With adaptive, the count follows the controller up to the clients of a group; with fan, a worker may run more than
/// one request while the segments are small.
pub async fn run(
    ctx: Arc<Ctx>,
    groups: Vec<Vec<Client>>,
    client_of: Vec<usize>,
    segments: Vec<Segment>,
    workers: usize,
    adaptive: bool,
    fan: bool,
) -> bool {
    coordinator(ctx, groups, client_of, segments, workers, adaptive, fan).run().await
}

fn coordinator(
    ctx: Arc<Ctx>,
    groups: Vec<Vec<Client>>,
    client_of: Vec<usize>,
    segments: Vec<Segment>,
    workers: usize,
    adaptive: bool,
    fan: bool,
) -> Coordinator {
    let n = segments.len();
    let (tx, rx) = mpsc::unbounded_channel();
    let clients = groups.iter().map(Vec::len).max().unwrap_or(workers);
    let controller = adaptive.then(|| Controller::new(&ctx.tuning, workers, ctx.ceiling.min(clients)));
    let fan_cap = if fan { ctx.tuning.fan_max_h1.max(ctx.tuning.fan_max_h2).max(1) } else { 1 };
    let slots = clients * fan_cap;
    let s = Arc::new(Shared {
        ctx,
        groups,
        client_of,
        segments,
        done: (0..n).map(|_| Flag::default()).collect(),
        handed: (0..n).map(|_| Flag::default()).collect(),
        watch: (0..n).map(|_| Watch::default()).collect(),
        sized: tokio::sync::Notify::new(),
        starts: Mutex::new(Starts { at: vec![None; n], order: BTreeSet::new() }),
        durations: Mutex::new(Vec::new()),
        free: Mutex::new((0..slots).collect()),
        tx,
    });
    Coordinator {
        s,
        rx,
        workers,
        slots,
        target: workers,
        fan: 1,
        fan_cap,
        fan_mark: 0,
        remaining: (0..n).collect(),
        pending: 0,
        wrote: 0,
        total_bytes: 0,
        left: n,
        controller,
        began: Instant::now(),
        hedged: HashSet::new(),
        gave_up: HashSet::new(),
        racing: vec![0; n],
        boosted: HashSet::new(),
        headless: HashSet::new(),
        skipped: HashSet::new(),
        tails: Vec::new(),
        waiting: VecDeque::new(),
        last_hedge: None,
        median: (0, 0.0),
        progress: HashMap::new(),
        first_slot: vec![usize::MAX; n],
        erred: false,
        failed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::{body, scratch, tuning};

    /// A loopback server that answers every request with the 4 bytes "data".
    #[cfg(unix)]
    fn serving() -> u16 {
        serving_with(|_| {})
    }

    /// serving(), which first passes each request to on_request.
    fn serving_with(on_request: impl Fn(&[u8]) + Send + Sync + 'static) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let on_request = Arc::new(on_request);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, on_request) = (stream.unwrap(), on_request.clone());
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    on_request(&buf[..n]);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
                });
            }
        });
        port
    }

    fn segments(n: usize, port: u16, dir: &Path) -> Vec<Segment> {
        (0..n)
            .map(|index| Segment {
                index,
                url: format!("http://127.0.0.1:{port}/{index}"),
                path: dir.join(format!("{index}.mp4")),
                headers: Vec::new(),
                proxy: None,
            })
            .collect()
    }

    #[tokio::test]
    async fn no_more_work_runs_at_once_than_the_target() {
        // it accepts nothing, so each request to it stays open
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dir = scratch("target");
        let segments = segments(16, held.local_addr().unwrap().port(), &dir);
        let ctx = Arc::new(crate::fetch::tests::ctx());
        let clients = vec![vec![crate::fetch::tests::client(); 8]];
        let mut c = coordinator(ctx.clone(), clients, vec![0; 16], segments, 8, true, false);
        let running = |c: &Coordinator| 8 - c.s.free.lock().unwrap().len();
        c.target = 4;
        c.submit(8);
        assert_eq!(running(&c), 4);
        c.target = 6;
        c.launch();
        assert_eq!(running(&c), 6);
        ctx.cancel.set();
    }

    /// A hedge still in the queue when its batch ends, and a racer that starts after it, send no request, take no file
    /// and leave none.
    #[tokio::test]
    async fn a_racer_that_starts_after_its_batch_ended_does_nothing() {
        for end in ["finished", "failed", "cancelled"] {
            let mut ctx = crate::fetch::tests::ctx();
            ctx.tuning.max_attempts = 1;
            let (asked, ctx) = (Arc::new(AtomicUsize::new(0)), Arc::new(ctx));
            let (count, at) = (asked.clone(), ctx.clone());
            let port = answering(move |_, stream| {
                count.fetch_add(1, Ordering::SeqCst);
                if end == "cancelled" {
                    at.cancel.set();
                    return;
                }
                let status = if end == "failed" { "403 Forbidden" } else { "200 OK" };
                let head = format!("HTTP/1.1 {status}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
                let _ = std::io::Write::write_all(stream, head.as_bytes());
            });
            let dir = scratch(&format!("late-{end}"));
            let clients = vec![vec![crate::fetch::tests::client()]];
            let mut c = coordinator(ctx, clients, vec![0], segments(1, port, &dir), 1, false, false);
            c.submit(1);
            c.queue(Work::Race(0, true), false);
            assert_eq!(c.run().await, end == "finished", "{end}");
            if end == "finished" {
                // as a merge does once the output holds the segment
                fs::remove_file(dir.join("0.mp4")).unwrap();
            } else {
                fs::write(dir.join("0.mp4"), b"kept").unwrap();
            }
            for hedge in [false, true] {
                assert!(matches!(c.s.race(0, hedge, 0).await, End::Done), "{end}");
            }
            assert_eq!(asked.load(Ordering::SeqCst), 1, "{end}");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), usize::from(end != "finished"), "{end}");
        }
    }

    /// A loopback server that answers "data", but refuses one of the first two requests for /2 with a 403 once both
    /// are there, and only then answers the other one.
    fn refusing(refused: usize) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, done) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, seen, done) = (stream.unwrap(), seen.clone(), done.clone());
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let wait = |ready: &dyn Fn() -> bool| {
                        let end = Instant::now() + Duration::from_secs(10);
                        while !ready() && Instant::now() < end {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    };
                    let mut status = "200 OK";
                    if buf[..n].starts_with(b"GET /2 ") {
                        let nth = seen.fetch_add(1, Ordering::SeqCst);
                        wait(&|| seen.load(Ordering::SeqCst) >= 2);
                        if nth == refused {
                            status = "403 Forbidden";
                        } else {
                            wait(&|| done.load(Ordering::SeqCst));
                            // the client reads the 403 in this time
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                    let head = format!("HTTP/1.1 {status}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
                    let _ = stream.write_all(head.as_bytes());
                    if status != "200 OK" {
                        done.store(true, Ordering::SeqCst);
                    }
                });
            }
        });
        port
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_racer_that_gives_up_leaves_the_segment_to_the_other_one() {
        for refused in [0, 1] {
            let dir = scratch(&format!("gaveup-{refused}"));
            let segments = segments(3, refusing(refused), &dir);
            let mut ctx = crate::fetch::tests::ctx();
            ctx.tuning.max_attempts = 1;
            ctx.tuning.hedge_min_wait = 0.1;
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            let ok = run(Arc::new(ctx), clients, vec![0; 3], segments, 4, false, false).await;
            assert!(ok, "request {refused} of the segment was refused and failed the batch");
            assert_eq!(fs::read(dir.join("2.mp4")).unwrap(), b"data");
        }
    }

    // a trailing slash fails the rename with ENOTDIR after the claim; Windows drops the slash
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_batch_whose_last_rename_fails_after_its_claim_never_ends_ok() {
        let port = serving();
        let (n, workers) = (8, 8);
        let client = crate::fetch::tests::client();
        for round in 0..200 {
            let dir = scratch(&format!("rename-{round}"));
            let mut segments = segments(n, port, &dir);
            segments[n - 1].path.as_mut_os_string().push("/");
            let ctx = Arc::new(crate::fetch::tests::ctx());
            let ok = run(ctx, vec![vec![client.clone(); workers]], vec![0; n], segments, workers, false, false).await;
            assert!(!ok, "round {round} ended ok with a segment missing");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A loopback server that hands each connection, after its request, to answer.
    fn answering(answer: impl Fn(&str, &mut std::net::TcpStream) + Send + Sync + 'static) -> u16 {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = Arc::new(answer);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, answer) = (stream.unwrap(), answer.clone());
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    answer(&String::from_utf8_lossy(&buf[..n]).to_lowercase(), &mut stream);
                });
            }
        });
        port
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn small_segments_run_more_requests_per_worker_unless_the_worker_count_was_given() {
        for fan in [false, true] {
            let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let (count, peak) = (now.clone(), most.clone());
            let port = serving_with(move |_| {
                peak.fetch_max(count.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                count.fetch_sub(1, Ordering::SeqCst);
            });
            let dir = scratch(&format!("fan-{fan}"));
            let mut ctx = crate::fetch::tests::ctx();
            ctx.tuning.fan_bytes = 16;
            let clients = vec![vec![crate::fetch::tests::client(); 2]];
            assert!(run(Arc::new(ctx), clients, vec![0; 60], segments(60, port, &dir), 2, false, fan).await);
            let most = most.load(Ordering::SeqCst);
            // HTTP/1 here: 4 per worker
            assert!(if fan { (3..=8).contains(&most) } else { most <= 2 }, "fan {fan}: {most} requests at once");
        }
    }

    #[tokio::test]
    async fn the_fan_out_doubles_per_round_up_to_its_caps_and_a_failure_ends_it() {
        let dir = scratch("fan-steps");
        let make = |fan| {
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            coordinator(Arc::new(crate::fetch::tests::ctx()), clients, vec![0; 8], segments(8, 1, &dir), 4, false, fan)
        };
        let mut c = make(true);
        let round = |c: &mut Coordinator, wrote: usize, size: u64, errors: u32| {
            (c.wrote, c.total_bytes) = (wrote, wrote as u64 * size);
            c.adjust_fan(errors);
            c.fan
        };
        assert_eq!(round(&mut c, 3, 64 << 10, 0), 1, "before the first round");
        assert_eq!(round(&mut c, 4, 64 << 10, 0), 2);
        assert_eq!(round(&mut c, 8, 64 << 10, 0), 2, "within the second round");
        assert_eq!(round(&mut c, 12, 64 << 10, 0), 4);
        assert_eq!(round(&mut c, 28, 64 << 10, 0), 8);
        assert_eq!(round(&mut c, 60, 64 << 10, 0), 16, "1 MiB in flight per worker over HTTP/2");
        assert_eq!(round(&mut c, 200, 64 << 10, 0), 16, "fan_max_h2");
        assert_eq!(round(&mut c, 200, 256 << 10, 0), 4, "bigger segments");
        c.s.ctx.h1.store(true, Ordering::Relaxed);
        assert_eq!(round(&mut c, 400, 16 << 10, 0), 4, "fan_max_h1");
        assert_eq!(round(&mut c, 400, 16 << 10, 1), 1, "a failure");
        assert_eq!(round(&mut c, 900, 16 << 10, 0), 1, "for the rest of the batch");
        assert_eq!(round(&mut make(true), 100, 1 << 20, 0), 1, "1 MiB segments");
        assert_eq!(round(&mut make(false), 100, 1 << 10, 0), 1, "a given worker count");
    }

    /// The files that an earlier run left finish before any answer shows whether the server speaks HTTP/1: they start
    /// no fan-out of HTTP/2.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kept_files_do_not_grow_the_fan_out() {
        let (now, most) = (AtomicUsize::new(0), Arc::new(AtomicUsize::new(0)));
        let peak = most.clone();
        let port = serving_with(move |_| {
            peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            now.fetch_sub(1, Ordering::SeqCst);
        });
        let dir = scratch("fan-kept");
        let segments = segments(140, port, &dir);
        for s in &segments[..100] {
            fs::write(&s.path, b"data").unwrap();
        }
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.fan_bytes = 1 << 10;
        let clients = vec![vec![crate::fetch::tests::client(); 2]];
        assert!(run(Arc::new(ctx), clients, vec![0; 140], segments, 2, false, true).await);
        let most = most.load(Ordering::SeqCst);
        assert!((3..=8).contains(&most), "{most} requests at once from 2 workers");
    }

    /// A racer gives up while the tail parts have its segment, and a part fails: in either order the segment runs again
    /// only once both ends are taken, with no mark of the old run, and no old end fails the batch.
    #[tokio::test]
    async fn an_old_end_of_a_racer_does_not_fail_the_new_run_of_its_segment() {
        let dir = scratch("old-end");
        for (hedged, part_first) in [(true, true), (true, false), (false, true), (false, false)] {
            let clients = vec![vec![crate::fetch::tests::client(); 1]];
            let ctx = Arc::new(crate::fetch::tests::ctx());
            let mut c = coordinator(ctx, clients, vec![0], segments(1, 1, &dir), 1, false, false);
            c.remaining.clear();
            (c.pending, c.racing[0]) = (2, 1);
            if hedged {
                c.hedged.insert(0);
            }
            c.boosted.insert(0);
            c.progress.insert(0, (1, Instant::now()));
            c.s.starts.lock().unwrap().set(0, Instant::now());
            c.s.handed[0].set();
            let mut ends = [(Some(0), End::GaveUp(0, Fail::io("racer"))), (None, End::PartFailed(0, Fail::io("part")))];
            if part_first {
                ends.reverse();
            }
            let [first, second] = ends;
            c.take(first);
            assert!(!c.failed && c.remaining.is_empty(), "{hedged} {part_first}: after one end");
            c.take(second);
            assert_eq!((c.failed, &c.remaining), (false, &VecDeque::from([0])), "{hedged} {part_first}");
            let starts = c.s.starts.lock().unwrap();
            assert!(starts.at[0].is_none() && starts.order.is_empty() && c.progress.is_empty());
            assert!(c.hedged.is_empty() && c.gave_up.is_empty() && !c.s.handed[0].is_set());
        }
    }

    /// A segment of 64 KiB whose whole body trickles at 1 KiB per 20 ms and whose ranged parts, with ranges, come at
    /// once; refused gives each part a 500. Gives the port and the Range of each request.
    fn trickling(ranges: bool, refused: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        use std::io::Write;
        let body: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        let port = answering(move |request, stream| {
            let range = request.lines().find_map(|l| l.strip_prefix("range: bytes=")).map(str::to_owned);
            log.lock().unwrap().push(range.clone().unwrap_or_default());
            let accept = if ranges { "Accept-Ranges: bytes\r\n" } else { "" };
            let Some((start, end)) = range.as_deref().and_then(|r| r.split_once('-')) else {
                let head = format!("HTTP/1.1 200 OK\r\n{accept}Content-Length: 65536\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(head.as_bytes());
                for chunk in body.chunks(1024) {
                    std::thread::sleep(Duration::from_millis(20));
                    if stream.write_all(chunk).is_err() {
                        return;
                    }
                }
                return;
            };
            if refused {
                let _ = stream.write_all(b"HTTP/1.1 500 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
            let (start, end): (usize, usize) = (start.parse().unwrap(), end.parse().unwrap());
            let head = format!(
                "HTTP/1.1 206 X\r\nContent-Range: bytes {start}-{end}/65536\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                end - start + 1
            );
            let _ = stream.write_all(&[head.as_bytes(), &body[start..=end]].concat());
        });
        (port, asked)
    }

    /// The tail boost runs without the adaptive worker count, splits only a segment whose server takes ranges, and a
    /// part that fails puts its segment back whole. No partial stays behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_last_big_segments_go_to_ranged_parts_on_the_idle_workers() {
        for (ranges, refused) in [(true, false), (false, false), (true, true)] {
            let (port, asked) = trickling(ranges, refused);
            let dir = scratch(&format!("boost-{ranges}-{refused}"));
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (16 << 10, 16 << 10);
            ctx.tuning.max_attempts = 1;
            let clients = vec![vec![crate::fetch::tests::client(); 8]];
            let began = Instant::now();
            assert!(run(Arc::new(ctx), clients, vec![0; 2], segments(2, port, &dir), 8, false, false).await);
            let body: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
            for i in 0..2 {
                assert_eq!(fs::read(dir.join(format!("{i}.mp4"))).unwrap(), body, "{ranges} {refused}");
            }
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "a partial stayed: {ranges} {refused}");
            let parts = asked.lock().unwrap().iter().filter(|r| !r.is_empty()).count();
            match (ranges, refused) {
                (true, false) => assert!(parts >= 4 && began.elapsed() < Duration::from_millis(1000), "{parts}"),
                (false, _) => assert_eq!(parts, 0),
                (true, true) => assert!(parts >= 2 && asked.lock().unwrap().len() >= parts + 4, "{asked:?}"),
            }
        }
    }

    /// A server that holds the first request for /2 until a second one comes, or stalls the body of /2 after its head
    /// when trickle: then it sends one byte of "data" per 400 ms. Gives the port and the times of the requests for /2.
    fn stalling(trickle: bool) -> (u16, Arc<Mutex<Vec<Instant>>>) {
        use std::io::Write;
        let (times, seen) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)));
        let log = times.clone();
        let port = answering(move |request, stream| {
            if request.starts_with("get /2 ") {
                log.lock().unwrap().push(Instant::now());
                let first = seen.fetch_add(1, Ordering::SeqCst) == 0;
                if first && trickle {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n");
                    for b in b"data" {
                        std::thread::sleep(Duration::from_millis(400));
                        let _ = stream.write_all(&[*b]);
                    }
                    return;
                }
                let end = Instant::now() + Duration::from_secs(10);
                while first && seen.load(Ordering::SeqCst) < 2 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
        });
        (port, times)
    }

    /// The wait before a stalled last segment is raced: HEDGE_MIN_WAIT, 5 s, before the stall check, and about
    /// HEDGE_STALL_WAIT with it. A segment whose bytes still arrive is not raced before HEDGE_MIN_WAIT.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stalled_segment_is_raced_after_the_stall_wait_and_a_progressing_one_is_not() {
        for (stall_wait, least, most) in [(5.0, 5.0, 7.0), (1.0, 1.0, 2.5)] {
            let (port, times) = stalling(false);
            let dir = scratch(&format!("stall-{stall_wait}"));
            let mut ctx = crate::fetch::tests::ctx();
            ctx.tuning.hedge_stall_wait = stall_wait;
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            assert!(run(Arc::new(ctx), clients, vec![0; 4], segments(4, port, &dir), 4, false, false).await);
            let times = times.lock().unwrap();
            let wait = (times[1] - times[0]).as_secs_f64();
            assert!((least..most).contains(&wait), "stall wait {stall_wait}: raced after {wait:.2} s");
        }
        let (port, times) = stalling(true);
        let dir = scratch("trickle");
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.hedge_stall_wait = 1.0;
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        assert!(run(Arc::new(ctx), clients, vec![0; 4], segments(4, port, &dir), 4, false, false).await);
        assert_eq!(times.lock().unwrap().len(), 1, "a segment whose bytes arrive was raced");
        assert_eq!(fs::read(dir.join("2.mp4")).unwrap(), b"data");
    }

    /// The segment at the merge cursor is raced while the window is still full, once finished segments wait behind it;
    /// the stall rule alone would race it only after the last segment. The output holds the segments in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_segment_that_holds_up_the_merge_is_raced_while_the_window_is_full() {
        use std::io::Write;
        let n = 12;
        let times = Arc::new(Mutex::new(HashMap::<String, Vec<Instant>>::new()));
        let log = times.clone();
        let port = answering(move |request, stream| {
            let index = request.split(' ').nth(1).unwrap_or_default().trim_start_matches('/').to_owned();
            let seen = {
                let mut times = log.lock().unwrap();
                let at = times.entry(index.clone()).or_default();
                at.push(Instant::now());
                at.len()
            };
            let end = Instant::now() + Duration::from_secs(10);
            if index == "0" && seen == 1 {
                while log.lock().unwrap()["0"].len() < 2 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(5));
                }
            } else if index != "0" {
                std::thread::sleep(Duration::from_millis(300));
            }
            let body = char::from(b'a' + index.parse::<u8>().unwrap_or_default());
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{body}");
            let _ = stream.write_all(reply.as_bytes());
        });
        let dir = scratch("cursor-hedge");
        let segments = segments(n, port, &dir);
        let merge = crate::merge::Merge { keep: false, ..crate::merge::tests::merge(&dir) };
        let merger = Arc::new(crate::merge::Merger::start(merge, &segments).unwrap());
        let ctx = Ctx { merge: Some(merger.clone()), ..crate::fetch::tests::ctx() };
        let clients = vec![vec![crate::fetch::tests::client(); 2]];
        assert!(run(Arc::new(ctx), clients, vec![0; n], segments, 2, false, false).await);
        assert!(tokio::task::spawn_blocking(move || merger.finish()).await.unwrap());
        let times = times.lock().unwrap();
        assert!(times["0"][1] < times[&(n - 1).to_string()][0], "the cursor segment was raced after the last one");
        assert_eq!(fs::read(dir.join("out.mp4")).unwrap(), b"abcdefghijkl");
    }

    /// The segment at the merge cursor gets no answer while workers are free: both the rule for a segment with no head
    /// and the one for the cursor find it, and it gets one second request, not two that write the same partial.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_segment_that_holds_up_the_merge_with_no_answer_gets_one_second_request() {
        use crate::parts::tests::{origin, Serve};
        let (hung, asked) = origin(body(4096), |_, nth| if nth == 0 { Serve::Hang } else { Serve::Late });
        let (fast, _) = origin(body(4096), |_, _| Serve::Fast);
        let dir = scratch("cursor-hung");
        let mut segments = segments(3, fast, &dir);
        segments[0].url = format!("http://127.0.0.1:{hung}/0");
        let merge = crate::merge::Merge { keep: false, ..crate::merge::tests::merge(&dir) };
        let merger = Arc::new(crate::merge::Merger::start(merge, &segments).unwrap());
        let ctx = Ctx { merge: Some(merger.clone()), ..crate::fetch::tests::ctx() };
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        assert!(run(Arc::new(ctx), clients, vec![0; 3], segments, 4, false, false).await);
        assert!(tokio::task::spawn_blocking(move || merger.finish()).await.unwrap());
        assert_eq!(asked.lock().unwrap().len(), 2);
    }

    /// A body in memory that the server cuts short goes to the partial of its racer, and the next try asks for the rest.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_merged_body_cut_short_resumes_from_its_partial() {
        use std::io::Write;
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let log = ranges.clone();
        let port = answering(move |request, stream| {
            let range = request.lines().find_map(|l| l.strip_prefix("range: ")).map(str::to_owned);
            log.lock().unwrap().push(range.clone());
            let reply: &[u8] = match range.as_deref() {
                None => b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\nabcd",
                Some(_) => b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/8\r\nContent-Length: 4\r\nConnection: close\r\n\r\nefgh",
            };
            let _ = stream.write_all(reply);
        });
        let dir = scratch("merge-cut");
        let segments = segments(1, port, &dir);
        let merge = crate::merge::Merge { keep: false, ..crate::merge::tests::merge(&dir) };
        let merger = Arc::new(crate::merge::Merger::start(merge, &segments).unwrap());
        let ctx = Ctx { merge: Some(merger.clone()), ..crate::fetch::tests::ctx() };
        let clients = vec![vec![crate::fetch::tests::client(); 1]];
        assert!(run(Arc::new(ctx), clients, vec![0], segments, 1, false, false).await);
        assert!(tokio::task::spawn_blocking(move || merger.finish()).await.unwrap());
        assert_eq!(fs::read(dir.join("out.mp4")).unwrap(), b"abcdefgh");
        assert_eq!(*ranges.lock().unwrap(), [None, Some("bytes=4-".to_owned())]);
    }

    /// An adaptive batch on a server that sends each response at a fixed speed runs more requests at once than its start
    /// count, since more requests are faster there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_adaptive_batch_climbs_above_its_start_while_more_requests_are_faster() {
        use std::io::Write;
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (count, peak) = (now.clone(), most.clone());
        let port = answering(move |_, stream| {
            peak.fetch_max(count.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n");
            for _ in 0..16 {
                std::thread::sleep(Duration::from_millis(10));
                let _ = stream.write_all(&[7u8; 2048]);
            }
            count.fetch_sub(1, Ordering::SeqCst);
        });
        let (n, dir) = (120, scratch("climb"));
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.tuning.adaptive_tick, ctx.tuning.hedge_min_wait) = (0.2, 60.0);
        let clients = vec![vec![crate::fetch::tests::client(); 16]];
        assert!(run(Arc::new(ctx), clients, vec![0; n], segments(n, port, &dir), 4, true, false).await);
        let most = most.load(Ordering::SeqCst);
        assert!(most > 4, "{most} requests at once");
    }

    /// One tail part of a big segment falls to a crawl after 256 KiB: an idle part runner races the rest of it on
    /// another connection, and no byte counts twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_crawling_tail_part_is_raced_on_another_connection() {
        use crate::parts::tests::{origin, Serve};
        let (size, part) = (4usize << 20, 1u64 << 20);
        let data = body(size);
        let (port, starts) = origin(data.clone(), move |start, nth| match start {
            None => Serve::Crawl(0),
            Some(s) if s == 2 * part && nth == 0 => Serve::Crawl(256 << 10),
            _ => Serve::Fast,
        });
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (part, part);
        let ctx = Arc::new(ctx);
        let dir = scratch("crawl-tail");
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let batch = run(ctx.clone(), clients, vec![0], segments(1, port, &dir), 4, false, false);
        let done = tokio::time::timeout(Duration::from_secs(8), batch).await;
        assert!(done.is_ok_and(|ok| ok), "the crawling part held the segment: {:?}", starts.lock().unwrap());
        assert!(fs::read(dir.join("0.mp4")).unwrap() == *data, "wrong bytes");
        let parts: u64 = starts.lock().unwrap().iter().flatten().count() as u64;
        assert!(parts >= 5, "no race: {:?}", starts.lock().unwrap());
        assert!(
            ctx.bytes.load(Ordering::Relaxed) <= size as u64 + (256 << 10),
            "{}",
            ctx.bytes.load(Ordering::Relaxed)
        );
    }

    /// One tail part gets no answer for its first runner, and none or a crawl for its first racer: a second racer
    /// completes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_tail_part_whose_racer_gets_no_answer_or_crawls_is_raced_again() {
        use crate::parts::tests::{origin, Serve};
        let (size, part) = (4usize << 20, 1u64 << 20);
        let data = body(size);
        for racer in [Serve::Hang, Serve::Crawl(0)] {
            let (port, starts) = origin(data.clone(), move |start, nth| match (start, nth) {
                (None, _) => Serve::Crawl(0),
                (Some(s), 0) if s == 2 * part => Serve::Hang,
                (Some(s), 1) if s == 2 * part => racer,
                _ => Serve::Fast,
            });
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (part, part);
            let dir = scratch(&format!("hung-tail-{port}"));
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            let batch = run(Arc::new(ctx), clients, vec![0], segments(1, port, &dir), 4, false, false);
            let done = tokio::time::timeout(Duration::from_secs(8), batch).await;
            assert!(done.is_ok_and(|ok| ok), "{racer:?} held the segment: {:?}", starts.lock().unwrap());
            assert!(fs::read(dir.join("0.mp4")).unwrap() == *data, "{racer:?}: wrong bytes");
        }
    }

    /// The first runner of a tail part gives up while its racer streams: the racer completes the part and the segment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_tail_part_whose_first_runner_gives_up_is_completed_by_its_racer() {
        use crate::parts::tests::{handoff, origin, Serve};
        let (size, part) = (4usize << 20, 1u64 << 20);
        let data = body(size);
        let plan = handoff(2 * part, 3 * part, part - (64 << 10));
        let (port, starts) =
            origin(data.clone(), move |start, nth| if start.is_none() { Serve::Crawl(0) } else { plan(start, nth) });
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (part, part);
        ctx.tuning.max_attempts = 1;
        let dir = scratch("left-tail");
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let batch = run(Arc::new(ctx), clients, vec![0], segments(1, port, &dir), 4, false, false);
        let done = tokio::time::timeout(Duration::from_secs(8), batch).await;
        assert!(done.is_ok_and(|ok| ok), "the segment went back to one request: {:?}", starts.lock().unwrap());
        assert!(fs::read(dir.join("0.mp4")).unwrap() == *data, "wrong bytes");
    }

    /// While the only other segment is still running, so none is finished, the first request of a segment gets no
    /// answer at all: a second request goes out after the stall wait, and only one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_first_request_with_no_answer_gets_a_second_before_any_segment_is_finished() {
        use crate::parts::tests::{origin, Serve};
        let (slow, _) = origin(body(160 << 10), |_, _| Serve::Crawl(0));
        let (hung, asked) = origin(body(4096), |_, nth| if nth == 0 { Serve::Hang } else { Serve::Fast });
        let dir = scratch("hung-first");
        let mut segments = segments(2, slow, &dir);
        segments[1].url = format!("http://127.0.0.1:{hung}/1");
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.tail_boost_min_segment_size = u64::MAX;
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let batch = run(Arc::new(ctx), clients, vec![0; 2], segments, 4, false, false);
        let done = tokio::time::timeout(Duration::from_secs(30), batch).await;
        assert!(done.is_ok_and(|ok| ok));
        let written = |name| fs::metadata(dir.join(name)).unwrap().modified().unwrap();
        assert!(written("1.mp4") < written("0.mp4"), "the second request waited for a finished segment");
        assert_eq!(asked.lock().unwrap().len(), 2);
    }

    /// The first request of a big segment gets no head and gives up once its hedge is out; the tail boost then takes
    /// the segment with the size from the hedge, and its ranged parts fail: the segment runs whole again and the batch
    /// ends with every file. The other segment, too small to split, crawls meanwhile and gives the head time the hedge
    /// needs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_boosted_segment_whose_first_racer_gave_up_runs_again_when_its_parts_fail() {
        use crate::parts::tests::{origin, Serve};
        use std::io::Write;
        let (slow, _) = origin(body(160 << 10), |_, _| Serve::Crawl(0));
        let data = body(4 << 20);
        let (whole, gone, ranged) =
            (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (asked, ended, parts, sent) = (whole.clone(), gone.clone(), Arc::clone(&ranged), data.clone());
        let big = answering(move |request, stream| {
            let head = |len: usize| format!("HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {len}\r\n\r\n");
            if request.contains("range: ") {
                parts.store(true, Ordering::SeqCst);
                let _ = stream.write_all(b"HTTP/1.1 500 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
            match asked.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    let end = Instant::now() + Duration::from_secs(10);
                    while asked.load(Ordering::SeqCst) < 2 && Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    ended.store(true, Ordering::SeqCst);
                }
                1 => {
                    let end = Instant::now() + Duration::from_secs(10);
                    while !ended.load(Ordering::SeqCst) && Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    let _ = stream.write_all(head(sent.len()).as_bytes());
                    for piece in sent.chunks(4096) {
                        std::thread::sleep(Duration::from_millis(100));
                        if stream.write_all(piece).is_err() {
                            return;
                        }
                    }
                }
                _ => {
                    let _ = stream.write_all(&[head(sent.len()).as_bytes(), &sent].concat());
                }
            }
        });
        let dir = scratch("gave-up-boost");
        let mut segments = segments(2, slow, &dir);
        segments[1].url = format!("http://127.0.0.1:{big}/1");
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (1 << 20, 1 << 20);
        (ctx.tuning.max_attempts, ctx.tuning.outage_attempts) = (1, 1);
        let clients = vec![vec![crate::fetch::tests::client(); 8]];
        let batch = run(Arc::new(ctx), clients, vec![0; 2], segments, 8, false, false);
        let ok = tokio::time::timeout(Duration::from_secs(30), batch).await.expect("the batch did not end");
        assert!(gone.load(Ordering::SeqCst), "the first request did not give up");
        assert!(ranged.load(Ordering::SeqCst), "the tail boost did not take the segment");
        assert!(whole.load(Ordering::SeqCst) >= 3, "the segment did not run whole again");
        assert!(fs::read(dir.join("1.mp4")).is_ok_and(|b| b == *data), "the boosted segment is missing or wrong");
        assert!(ok, "the batch failed");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "a partial stayed");
    }

    /// The first request of a big segment gets no answer and its hedge crawls: the tail boost takes the segment, also
    /// after another segment finished and the rule for a stuck one runs too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_segment_with_no_answer_goes_to_ranged_parts_after_another_one_finished() {
        use crate::parts::tests::{origin, Serve};
        let (fast, _) = origin(body(4096), |_, _| Serve::Fast);
        let data = body(4 << 20);
        let (big, asked) = origin(data.clone(), |start, nth| match (start, nth) {
            (None, 0) => Serve::Hang,
            (None, _) => Serve::Crawl(0),
            _ => Serve::Fast,
        });
        let dir = scratch("hung-boost");
        let mut segments = segments(2, fast, &dir);
        segments[1].url = format!("http://127.0.0.1:{big}/1");
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (1 << 20, 1 << 20);
        let clients = vec![vec![crate::fetch::tests::client(); 8]];
        let batch = run(Arc::new(ctx), clients, vec![0; 2], segments, 8, false, false);
        let done = tokio::time::timeout(Duration::from_secs(20), batch).await;
        assert!(done.is_ok_and(|ok| ok), "no ranged part took the segment: {:?}", asked.lock().unwrap());
        assert!(fs::read(dir.join("1.mp4")).unwrap() == *data, "wrong bytes");
    }

    /// The first request of a big segment gets no answer, the tail boost takes the segment with the size from its
    /// hedge, and its ranged parts fail: the 403 of the request after that is the error of the batch, which the parent reads
    /// from the stdout of a child process. The other segment crawls and gives the head time the hedge needs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_boosted_segment_that_runs_again_and_is_refused_gives_the_status_in_the_error_event() {
        use crate::parts::tests::{origin, Serve};
        if std::env::var_os("BOLTCUTTER_REFUSED").is_some() {
            let (slow, _) = origin(body(160 << 10), |_, _| Serve::Crawl(0));
            let (big, asked) = origin(body(4 << 20), |start, nth| match (start, nth) {
                (None, 0) => Serve::Hang,
                (None, 1) => Serve::Crawl(0),
                (None, _) => Serve::Refuse(403),
                (Some(_), _) => Serve::Refuse(500),
            });
            let dir = scratch("refused-again");
            let mut segments = segments(2, slow, &dir);
            segments[1].url = format!("http://127.0.0.1:{big}/1");
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (1 << 20, 1 << 20);
            ctx.tuning.max_attempts = 1;
            let clients = vec![vec![crate::fetch::tests::client(); 8]];
            assert!(!run(Arc::new(ctx), clients, vec![0; 2], segments, 8, false, false).await);
            let asked = asked.lock().unwrap();
            assert!(asked.iter().any(Option::is_some), "the tail boost did not take the segment");
            assert_eq!(asked.iter().filter(|start| start.is_none()).count(), 3, "{asked:?}");
            return;
        }
        let name = "batch::tests::a_boosted_segment_that_runs_again_and_is_refused_gives_the_status_in_the_error_event";
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("BOLTCUTTER_REFUSED", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        let errors: Vec<serde_json::Value> = (stdout.lines().filter(|l| l.contains(r#""ev":"error""#)))
            .map(|l| serde_json::from_str(&l[l.find('{').unwrap()..]).unwrap())
            .collect();
        let got: Vec<_> = errors.iter().map(|e| (e["index"].as_u64(), e["status"].as_u64())).collect();
        assert_eq!(got, [(Some(1), Some(403))], "{errors:?}");
        assert!(child.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&child.stderr));
    }

    /// A batch whose loop ends with a segment that no racer ran does not end ok.
    #[tokio::test]
    async fn a_batch_never_ends_ok_short_of_files() {
        let dir = scratch("short");
        let clients = vec![vec![crate::fetch::tests::client(); 1]];
        let mut c =
            coordinator(Arc::new(crate::fetch::tests::ctx()), clients, vec![0], segments(1, 1, &dir), 1, false, false);
        c.remaining.clear();
        assert!(!c.run().await);
    }

    /// A server that takes longer than the stall wait to answer each request gets no second request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_server_slow_to_answer_every_request_gets_no_second_request() {
        use crate::parts::tests::{origin, Serve};
        let (port, asked) = origin(body(4096), |_, _| Serve::Late);
        let dir = scratch("late");
        let clients = vec![vec![crate::fetch::tests::client(); 2]];
        let ctx = Arc::new(crate::fetch::tests::ctx());
        assert!(run(ctx, clients, vec![0; 4], segments(4, port, &dir), 2, false, false).await);
        assert_eq!(asked.lock().unwrap().len(), 4);
    }

    /// Clients of their own for each worker, as the workers have, that share the resolver dns.
    fn resolving(dns: &crate::dns::Dns, n: usize) -> Vec<Vec<Client>> {
        let route = || crate::fetch::Route {
            http: wreq::Client::builder().dns_resolver(dns.clone()).build().unwrap(),
            level: 0,
            checked: Arc::default(),
        };
        vec![(0..n).map(|_| Client { routes: vec![route()] }).collect()]
    }

    fn named(n: usize, port: u16, dir: &Path) -> Vec<Segment> {
        let mut segments = segments(n, port, dir);
        for s in &mut segments {
            s.url = s.url.replace("127.0.0.1", "media.example");
        }
        segments
    }

    /// The first lookup of the host is lost: 32 connections wait for one second lookup, not for the 5 s of the system
    /// resolver, and make two lookups in all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_connections_of_a_batch_share_one_lookup_and_a_lost_one_costs_a_second() {
        use crate::dns::tests::{fake, loopback};
        let (dns, looks) = fake(|n| {
            if n == 0 {
                std::thread::sleep(Duration::from_secs(30));
            }
            loopback()
        });
        let (port, _) = crate::parts::tests::origin(body(4096), |_, _| crate::parts::tests::Serve::Fast);
        let dir = scratch("lookup");
        let began = Instant::now();
        let ctx = Arc::new(crate::fetch::tests::ctx());
        assert!(run(ctx, resolving(&dns, 32), vec![0; 64], named(64, port, &dir), 32, false, false).await);
        assert!(began.elapsed() < Duration::from_millis(1600), "{:?}", began.elapsed());
        assert_eq!(looks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_racer_joins_a_tail_only_while_one_of_its_runners_runs() {
        let dir = scratch("join");
        let tuning = tuning();
        let parts = Parts::create(dir.join("file"), 20, crate::parts::split_ranges(20, None, 10), 2, &tuning)
            .map_err(|f| f.message)
            .unwrap();
        let tail = Tail { parts, left: AtomicUsize::new(1) };
        assert!(tail.join());
        assert_eq!(tail.left.load(Ordering::SeqCst), 2);
        tail.left.store(0, Ordering::SeqCst);
        assert!(!tail.join(), "a racer joined a tail whose last runner had ended");
        assert_eq!(tail.left.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_connections_are_the_workers_and_their_share_up_to_the_ceiling() {
        let dir = scratch("conns");
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.ceiling, ctx.extra) = (10, Arc::new(AtomicUsize::new(3)));
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let mut c = coordinator(Arc::new(ctx), clients, vec![0; 8], segments(8, 1, &dir), 4, false, true);
        c.fan = 4;
        assert_eq!(c.limit(), 16, "HTTP/2: four streams on each of the 4 connections");
        c.s.ctx.h1.store(true, Ordering::Relaxed);
        assert_eq!(c.limit(), 7, "HTTP/1: the 4 workers and a share of 3");
        c.s.ctx.extra.store(100, Ordering::Relaxed);
        assert_eq!(c.limit(), 10, "the ceiling");
    }

    #[test]
    fn the_tail_boost_engages_when_idle_workers_outnumber_the_remaining_segments() {
        assert!(tail_boost_engages(2, 2, 4));
        assert!(!tail_boost_engages(3, 2, 4));
        assert!(!tail_boost_engages(1, 3, 4));
        assert!(tail_boost_engages(0, 2, 4));
        assert!(!tail_boost_engages(0, 3, 4));
        assert!(!tail_boost_engages(1, 9, 4));
    }

    #[test]
    fn a_tail_plan_needs_a_big_segment_and_two_idle_workers() {
        let t = tuning();
        assert_eq!(plan_tail_parts(&t, (8 << 20) - 1, 4), vec![]);
        assert_eq!(plan_tail_parts(&t, 8 << 20, 1), vec![]);
        let parts = plan_tail_parts(&t, 10 << 20, 2);
        assert_eq!(parts, vec![(0, (5 << 20) - 1), (5 << 20, (10 << 20) - 1)]);
        assert_eq!(plan_tail_parts(&t, 8 << 20, 16).len(), 2);
    }

    /// A slow segment must not hold back the last segments of an adaptive batch when they are too small to split.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn small_last_segments_start_while_a_slow_one_still_runs() {
        let n = 12;
        let held = Arc::new(AtomicBool::new(false));
        let (seen, flag) = (AtomicUsize::new(0), held.clone());
        // holds /2 until every segment has asked
        let port = serving_with(move |request| {
            seen.fetch_add(1, Ordering::SeqCst);
            let end = Instant::now() + Duration::from_secs(5);
            while request.starts_with(b"GET /2 ") && seen.load(Ordering::SeqCst) < n {
                if Instant::now() > end {
                    flag.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let dir = scratch("slow-tail");
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.hedge_min_wait = 60.0;
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        assert!(run(Arc::new(ctx), clients, vec![0; n], segments(n, port, &dir), 4, true, false).await);
        assert!(!held.load(Ordering::SeqCst), "the last segments waited for the slow one");
    }

    #[test]
    fn a_new_start_replaces_the_old_one_in_the_hedge_order() {
        let mut starts = Starts { at: vec![None; 3], order: BTreeSet::new() };
        let t0 = Instant::now();
        starts.set(2, t0);
        starts.set(0, t0 + Duration::from_millis(1));
        starts.set(2, t0 + Duration::from_millis(2));
        let order: Vec<usize> = starts.order.iter().map(|&(_, i)| i).collect();
        assert_eq!(order, vec![0, 2]);
        assert_eq!(starts.at[2], Some(t0 + Duration::from_millis(2)));
    }

    #[test]
    fn stragglers_are_the_oldest_past_the_threshold_and_skip_gone_and_busy_ones() {
        let t0 = Instant::now();
        let mut starts = Starts { at: vec![None; 6], order: BTreeSet::new() };
        for i in 0..6 {
            starts.set(i, t0 + Duration::from_secs(i as u64));
        }
        let now = t0 + Duration::from_secs(10);
        let threshold = Duration::from_secs(6);
        // 0 to 3 are past it: 0 is claimed, 1 is boosted
        let picked = starts.stragglers(now, threshold, 9, |i| i == 0, |i, _| i == 1);
        assert_eq!(picked, vec![2, 3]);
        let left: Vec<usize> = starts.order.iter().map(|&(_, i)| i).collect();
        assert_eq!(left, vec![1, 4, 5]);
        assert_eq!(starts.stragglers(now + Duration::from_secs(9), threshold, 1, |_| false, |_, _| false), vec![1]);
    }

    /// A controller from 16 workers up to 64, run for secs seconds in steps of 0.1 s on speed(t, n) bytes/s at n
    /// workers; fail(t, n) gives the failures and 429s of a step. Gives the count of each step and the reasons.
    fn simulate(
        secs: f64,
        speed: impl Fn(f64, usize) -> f64,
        fail: impl Fn(f64, usize) -> (u32, u32),
    ) -> (Vec<usize>, Vec<&'static str>) {
        let mut c = Controller::new(&tuning(), 16, 64);
        let (mut bytes, mut counts, mut reasons) = (0.0, Vec::new(), Vec::new());
        for step in 0..(secs * 10.0) as usize {
            let t = step as f64 / 10.0;
            bytes += speed(t, c.target) / 10.0;
            let (errors, limited) = fail(t, c.target);
            if let Some(m) = c.update(t, bytes as u64, errors, limited, 64, false) {
                reasons.push(m.reason);
            }
            counts.push(c.target);
        }
        (counts, reasons)
    }

    fn none(_: f64, _: usize) -> (u32, u32) {
        (0, 0)
    }

    /// 5 MB/s per request.
    fn per_request(_: f64, n: usize) -> f64 {
        5e6 * n as f64
    }

    /// A noise of up to 10% either way, the same on each run.
    fn noisy(t: f64) -> f64 {
        let x = ((t * 10.0) as u64).wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407) >> 33;
        1.0 + 0.2 * (x as f64 / (1u64 << 31) as f64 - 0.5)
    }

    #[test]
    fn more_workers_that_pay_climb_by_doubling_to_the_ceiling() {
        let (counts, reasons) = simulate(60.0, per_request, none);
        assert_eq!((counts[9], counts[10], counts[15]), (16, 32, 64), "{reasons:?}");
        assert!(counts[25..].iter().all(|&n| n >= 48), "{reasons:?}");
        assert_eq!(*counts.last().unwrap(), 64);
    }

    #[test]
    fn a_gain_that_ends_at_a_count_holds_near_that_count() {
        let (counts, reasons) = simulate(120.0, |_, n| 5e6 * n.min(40) as f64, none);
        assert!((40..=52).contains(counts.last().unwrap()), "{counts:?} {reasons:?}");
        assert!(reasons.len() <= 14, "{reasons:?}");
    }

    #[test]
    fn a_plateau_holds_the_start_and_probes_less_and_less_often() {
        let (counts, reasons) = simulate(300.0, |_, _| 100e6, none);
        let at_start = counts.iter().filter(|&&n| n == 16).count();
        assert!(at_start * 100 >= counts.len() * 95, "{at_start} of {} {reasons:?}", counts.len());
        assert_eq!(*counts.last().unwrap(), 16);
        assert!(reasons.len() <= 14, "{reasons:?}");
    }

    #[test]
    fn noise_with_no_gain_holds_and_does_not_wander() {
        let (counts, reasons) = simulate(300.0, |t, _| 100e6 * noisy(t), none);
        let at_start = counts.iter().filter(|&&n| n == 16).count();
        assert!(at_start * 100 >= counts.len() * 90, "{at_start} of {} {reasons:?}", counts.len());
        assert_eq!(*counts.last().unwrap(), 16, "{reasons:?}");
    }

    #[test]
    fn a_step_that_slows_the_link_goes_back_and_a_collapse_goes_back_at_once() {
        let vpn = |_: f64, n: usize| if n <= 16 { 13e6 * n as f64 } else { 211e6 * (16.0 / n as f64).sqrt() };
        let (counts, reasons) = simulate(120.0, vpn, none);
        assert_eq!(*counts.last().unwrap(), 16, "{reasons:?}");
        assert!(counts.iter().filter(|&&n| n > 16).count() <= 40, "{reasons:?}");
        let collapse = |_: f64, n: usize| if n <= 16 { 13e6 * n as f64 } else { 50e6 };
        let (counts, reasons) = simulate(120.0, collapse, none);
        assert_eq!(reasons[..2], ["climb", "collapse"]);
        assert_eq!(*counts.last().unwrap(), 16);
        assert!(counts.iter().filter(|&&n| n > 16).count() <= 25, "{reasons:?}");
    }

    #[test]
    fn a_link_that_changes_in_the_middle_moves_the_count_both_ways() {
        let (counts, reasons) = simulate(120.0, |t, n| if t < 40.0 { per_request(t, n) } else { 100e6 }, none);
        assert_eq!(counts[399], 64, "{reasons:?}");
        let late = &counts[700..];
        assert!(late.iter().filter(|&&n| n == 16).count() * 10 >= late.len() * 9, "{reasons:?}");
        assert_eq!(*late.last().unwrap(), 16, "{reasons:?}");
        let (counts, reasons) = simulate(120.0, |t, n| if t < 40.0 { 100e6 } else { per_request(t, n) }, none);
        assert_eq!(counts[399], 16, "{reasons:?}");
        assert!(counts[800..].iter().all(|&n| n >= 48), "{reasons:?}");
    }

    #[test]
    fn a_429_above_a_count_settles_under_it_for_the_rest_of_the_batch() {
        let (counts, reasons) = simulate(120.0, per_request, |_, n| (u32::from(n > 24), u32::from(n > 24)));
        assert!(reasons.contains(&"rate_limited"), "{reasons:?}");
        let first = counts.iter().position(|&n| n > 24).unwrap();
        assert!(counts[first + 10..].iter().all(|&n| n <= 24), "{reasons:?}");
        let (counts, reasons) = simulate(60.0, per_request, |_, n| (u32::from(n > 8), u32::from(n > 8)));
        assert!(counts[30..].iter().all(|&n| n <= 8), "{counts:?} {reasons:?}");
    }

    #[test]
    fn a_failure_burst_halves_the_count_and_a_shrunk_budget_lowers_it_at_once() {
        let (counts, reasons) = simulate(20.0, |_, _| 100e6, |t, _| (if (10.0..10.1).contains(&t) { 3 } else { 0 }, 0));
        assert_eq!(counts[105], 8, "{reasons:?}");
        let mut c = Controller::new(&tuning(), 16, 64);
        c.update(0.0, 0, 0, 0, 64, false);
        let m = c.update(0.5, 1, 0, 0, 10, false).unwrap();
        assert_eq!((m.old, m.new, m.reason), (16, 10, "budget"));
        let mut bytes = 1;
        for step in 6..60 {
            bytes += 50_000_000;
            c.update(f64::from(step) / 10.0, bytes, 0, 0, 10, false);
        }
        assert_eq!(c.target, 10);
        let m = c.update(6.0, bytes + 50_000_000, 0, 0, 64, false).unwrap();
        assert_eq!((m.old, m.new, m.reason), (10, 20, "climb"), "more room opens the climb at once");
    }

    #[test]
    fn a_kept_file_moves_the_count_up_neither_in_its_tick_nor_with_the_connection_setup_after_it() {
        // the count after each tick of 0.5 s at the given bytes, with a kept file in the ticks of kept
        let counts = |ticks: &[u64], kept: &dyn Fn(usize) -> bool, limited: usize| {
            let mut c = Controller::new(&tuning(), 16, 64);
            let mut bytes = 0;
            c.update(0.0, 0, 0, 0, 64, false);
            let tick = |(i, n): (usize, &u64)| {
                bytes += n;
                c.kept |= kept(i);
                c.update((i + 1) as f64 * 0.5, bytes, 0, u32::from(i == limited), 64, false);
                c.target
            };
            ticks.iter().enumerate().map(tick).collect::<Vec<_>>()
        };
        let network = [&[100_000][..], &[1_000_000; 9]].concat();
        let fresh = counts(&network, &|_| false, 99);
        assert_eq!(fresh, [16, 32, 32, 16, 16, 16, 16, 16, 16, 16]);
        let resumed = [&[0; 8][..], &network].concat();
        assert_eq!(counts(&resumed, &|i| i < 8, 99), [&[16; 8][..], &fresh].concat(), "files at the start");
        assert_eq!(counts(&resumed, &|i| i < 8, 7)[7], 8, "a 429 among them");
        assert_eq!(counts(&network, &|i| i == 2, 99), [16, 32, 32, 32, 16, 16, 16, 16, 16, 16], "one on trial");
        assert_eq!(counts(&network, &|i| i % 2 == 1, 99)[9], 16, "every second tick");
    }

    #[test]
    fn a_frozen_batch_keeps_its_count() {
        let mut c = Controller::new(&tuning(), 16, 64);
        for step in 0..100 {
            assert_eq!(c.update(f64::from(step) / 10.0, step as u64 * 1_000_000, 0, 0, 64, true), None);
        }
        assert_eq!(c.target, 16);
    }
}
