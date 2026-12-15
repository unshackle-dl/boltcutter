//! The segment batch: a fixed or adaptive worker count, fan-out of small segments, hedged tail segments and the tail
//! boost.
//!
//! The coordinator submits segments through the submission window, asks the adaptive controller for its target, runs
//! more requests per worker while the finished segments are small, hands the last big segments to ranged parts on idle
//! workers, and races a slow or stalled segment with a second request. The first racer that finishes claims the
//! segment; the other one stops, deletes its own partial and emits nothing.

use crate::fetch::{dev_path, download, file_len, rename, report, Client, Ctx, Fail, Finish, Flag, Stop, Watch};
use crate::parts::{split_ranges, Parts};
use crate::{emit, Segment, Tuning};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// The work of one worker task: a segment, as a hedge or not, or a part runner of a tail-boosted segment.
enum Work {
    Race(usize, bool),
    Part(usize, Arc<Tail>),
}

/// The end of one worker task: every task sends one.
enum End {
    Done,
    Wrote(u64),
    Failed(usize, Fail),
    /// A racer that gave up before it won the claim: the other racer of the segment may still finish it.
    GaveUp(usize, Fail),
    PartFailed(usize, Fail),
    /// The first racer of a segment that the tail parts took over stopped and deleted its partial.
    Yielded(usize),
}

/// The parts of one tail-boosted segment, in a pre-sized file of their own, and the count of its runners still running.
struct Tail {
    parts: Parts,
    left: AtomicUsize,
}

/// The start time of the first racer of each segment, and the started segments that hedge() may race, oldest first.
/// hedge() drops a claimed segment from the order when it meets it.
struct Starts {
    at: Vec<Option<Instant>>,
    order: BTreeSet<(Instant, usize)>,
}

impl Starts {
    fn set(&mut self, i: usize, now: Instant) {
        if let Some(old) = self.at[i].replace(now) {
            self.order.remove(&(old, i));
        }
        self.order.insert((now, i));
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
    abort: Flag,
    /// The free slots, lowest first: slot s runs on client s modulo the workers, so a fan-out of f puts at most f
    /// requests on each client.
    free: Mutex<BTreeSet<usize>>,
    tx: mpsc::UnboundedSender<End>,
}

/// One slot of the pool, free again when it drops.
struct Slot<'a> {
    shared: &'a Shared,
    index: usize,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.shared.free.lock().unwrap().insert(self.index);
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

    fn halted(&self) -> bool {
        self.ctx.cancel.is_set() || self.abort.is_set()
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
        let started = self.starts.lock().unwrap().at[i];
        if let Some(at) = started {
            self.durations.lock().unwrap().push(at.elapsed().as_secs_f64());
        }
    }

    /// One racer of segment i.
    async fn race(&self, i: usize, hedge: bool, worker: usize) -> End {
        let slot = self.slot(worker);
        if self.halted() {
            return End::Done;
        }
        let seg = &self.segments[i];
        if seg.path.exists() {
            if self.claim(i) {
                return End::Done;
            }
            let n = file_len(&seg.path);
            emit(serde_json::json!({"ev": "file", "index": seg.index, "written": n}));
            return End::Wrote(n);
        }
        let target = racer_path(&seg.path, if hedge { "h" } else { "p" });
        if !hedge {
            self.starts.lock().unwrap().set(i, Instant::now());
        }
        // a batch ends only once every segment is claimed or the job is cancelled, so the claim and the cancel stop
        // every racer at its end
        let stop = Stop { cancel: &self.ctx.cancel, abort: Some(&self.handed[i]), claimed: Some(&self.done[i]) };
        let won = AtomicBool::new(false);
        let claim = || {
            let lost = self.claim(i);
            won.store(!lost, Ordering::Relaxed);
            lost
        };
        let finish = Finish { to: &seg.path, claim: &claim, watch: (!hedge).then(|| (&self.watch[i], &self.sized)) };
        match download(self.client(i, &slot), &self.ctx, seg, &target, None, stop, Some(finish)).await {
            Ok(Some(n)) => {
                if !hedge {
                    self.finished(i);
                }
                emit(serde_json::json!({"ev": "file", "index": seg.index, "written": n}));
                End::Wrote(n)
            }
            Ok(None) => {
                // the loser of a race, or the racer of a segment the tail parts took: its partial is never resumed
                let handed = self.handed[i].is_set() && !self.ctx.cancel.is_set();
                if self.done[i].is_set() || handed {
                    let _ = fs::remove_file(dev_path(&target));
                    let _ = fs::remove_file(&target);
                }
                if handed && !hedge {
                    End::Yielded(i)
                } else {
                    End::Done
                }
            }
            Err(fail) if won.load(Ordering::Relaxed) => End::Failed(i, fail),
            Err(fail) => End::GaveUp(i, fail),
        }
    }
    /// One part runner of a tail-boosted segment; the last runner to end finishes the segment.
    async fn tail_part(&self, i: usize, tail: &Tail, worker: usize) -> End {
        let slot = self.slot(worker);
        let seg = &self.segments[i];
        let failure = tail.parts.run(self.client(i, &slot), &self.ctx, seg).await.err();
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
        emit(serde_json::json!({"ev": "file", "index": seg.index, "written": parts.size}));
        End::Wrote(parts.size)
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

/// The middle value, or the mean of the two middle values.
fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        f64::midpoint(sorted[mid - 1], sorted[mid])
    }
}

/// The AIMD worker target, evaluated once per tick from the bytes of finished segments.
pub struct Controller {
    cap: usize,
    pub target: usize,
    tick: f64,
    window: f64,
    step: usize,
    min: usize,
    burst: u32,
    gain: f64,
    samples: VecDeque<(f64, u64)>,
    first: Option<f64>,
    errors: u32,
    last_tick: Option<f64>,
    increased: bool,
    speed_before: f64,
    target_before: usize,
    cooldown: bool,
}

impl Controller {
    pub fn new(t: &Tuning, cap: usize, start: usize) -> Self {
        let cap = cap.max(t.adaptive_min);
        let target = start.min(cap).max(t.adaptive_min);
        Controller {
            cap,
            target,
            tick: t.adaptive_tick,
            window: t.speed_window,
            step: t.adaptive_step,
            min: t.adaptive_min,
            burst: t.adaptive_error_burst,
            gain: t.adaptive_plateau_gain,
            samples: VecDeque::new(),
            first: None,
            errors: 0,
            last_tick: None,
            increased: false,
            speed_before: 0.0,
            target_before: target,
            cooldown: false,
        }
    }

    fn prune(&mut self, now: f64) {
        while self.samples.front().is_some_and(|&(t, _)| t < now - self.window) {
            self.samples.pop_front();
        }
    }

    pub fn record_bytes(&mut self, n: u64, now: f64) {
        self.first.get_or_insert(now);
        self.samples.push_back((now, n));
        self.prune(now);
    }

    pub fn record_errors(&mut self, n: u32) {
        self.errors += n;
    }

    /// Bytes per second over the window, or over the trailing span seconds when given.
    pub fn speed(&mut self, now: f64, span: Option<f64>) -> f64 {
        self.prune(now);
        let Some(&(oldest, _)) = self.samples.front() else { return 0.0 };
        if let Some(span) = span.filter(|&s| s > 0.0) {
            return self.samples.iter().filter(|&&(t, _)| t > now - span).map(|&(_, n)| n as f64).sum::<f64>() / span;
        }
        let elapsed = now - oldest;
        if elapsed <= 0.0 {
            return 0.0;
        }
        self.samples.iter().map(|&(_, n)| n as f64).sum::<f64>() / elapsed
    }

    /// The target, evaluated at most once per tick; a change goes out as a workers event.
    pub fn update(&mut self, now: f64, inflight_plus_remaining: usize) -> usize {
        let Some(last) = self.last_tick else {
            self.last_tick = Some(now);
            return self.target;
        };
        if now - last < self.tick {
            return self.target;
        }
        self.last_tick = Some(now);
        if !self.first.is_some_and(|f| now - f >= self.tick / 2.0) {
            self.errors = 0;
            return self.target;
        }
        let errors = std::mem::take(&mut self.errors);
        let speed_now = self.speed(now, None);
        let probe_speed = self.speed(now, Some(self.tick.min(self.window)));
        let old = self.target;
        if self.cooldown {
            self.cooldown = false;
            self.increased = false;
            return self.target;
        }
        let mut reason = None;
        if errors >= self.burst {
            self.target = self.min.max(self.target / 2);
            self.cooldown = true;
            self.increased = false;
            reason = Some("error_burst");
        } else if inflight_plus_remaining < self.target {
            // too little work to fill the target, so a low speed is starvation, not a plateau
        } else if self.increased && probe_speed < self.gain * self.speed_before {
            self.target = self.min.max(self.target_before);
            self.increased = false;
            reason = Some("plateau");
        } else if self.target < self.cap {
            self.speed_before = probe_speed;
            self.target_before = self.target;
            self.target = self.cap.min(self.target + self.step);
            self.increased = true;
            reason = Some("increase");
        } else {
            self.increased = false;
        }
        self.target = self.target.clamp(self.min, self.cap);
        if self.target != old {
            emit(serde_json::json!({
                "ev": "workers", "old": old, "new": self.target, "speed_bps": speed_now.round(), "reason": reason,
            }));
        }
        self.target
    }
}

/// The drain loop of the batch.
struct Coordinator {
    s: Arc<Shared>,
    rx: mpsc::UnboundedReceiver<End>,
    workers: usize,
    /// The slots of the pool: workers times the largest fan-out.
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
    total_bytes: u64,
    /// Segments whose final file is in place; a claim alone does not count, since the rename after it can fail.
    wrote: usize,
    controller: Option<Controller>,
    began: Instant,
    hedged: HashSet<usize>,
    /// The hedged segments that one of their two racers gave up.
    gave_up: HashSet<usize>,
    boosted: HashSet<usize>,
    /// The segments whose tail parts failed: they run whole and are not split again.
    skipped: HashSet<usize>,
    /// The boosted segments whose racer has not stopped yet; one whose parts failed races again once it has.
    handing: HashSet<usize>,
    tails: Vec<Weak<Tail>>,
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
        self.target * self.fan
    }

    fn window(&self) -> usize {
        self.limit() * self.s.ctx.tuning.submission_window
    }

    /// Queue work for the pool. It starts in the order it was queued.
    fn queue(&mut self, work: Work) {
        self.pending += 1;
        self.waiting.push_back(work);
        self.launch();
    }

    /// Start the queued work while less runs than the limit. The window stages more work than the limit, so the free
    /// slots alone would not hold a lowered target.
    fn launch(&mut self) {
        while !self.waiting.is_empty() {
            let slot = {
                let mut free = self.s.free.lock().unwrap();
                if self.slots - free.len() >= self.limit() {
                    return;
                }
                let other = match self.waiting.front() {
                    Some(&Work::Race(i, true)) => {
                        let (first, n) = (self.first_slot[i], self.s.groups[self.s.client_of[i]].len());
                        free.iter().copied().find(|s| s % n != first % n)
                    }
                    _ => None,
                };
                match other {
                    Some(slot) => free.take(&slot),
                    None => free.pop_first(),
                }
            };
            let Some(slot) = slot else { return };
            let (s, work) = (self.s.clone(), self.waiting.pop_front().expect("checked above"));
            if let Work::Race(i, false) = work {
                self.first_slot[i] = slot;
            }
            tokio::spawn(async move {
                let end = match work {
                    Work::Race(i, hedge) => s.race(i, hedge, slot).await,
                    Work::Part(i, tail) => s.tail_part(i, &tail, slot).await,
                };
                let _ = s.tx.send(end);
            });
        }
    }

    /// Queue the first count segments not started yet.
    fn submit(&mut self, count: usize) {
        let picked: Vec<usize> = self.remaining.drain(..count.min(self.remaining.len())).collect();
        for i in picked {
            self.queue(Work::Race(i, false));
        }
    }

    fn take(&mut self, end: End) {
        self.pending -= 1;
        self.launch();
        match end {
            End::Done => {}
            End::Wrote(n) => {
                self.wrote += 1;
                self.total_bytes += n;
                let now = self.now();
                if let Some(c) = &mut self.controller {
                    c.record_bytes(n, now);
                }
            }
            End::Yielded(i) => {
                self.handing.remove(&i);
                if self.skipped.contains(&i) {
                    self.race_again(i);
                }
            }
            End::PartFailed(i, fail) if !fail.fatal() => {
                // the segment goes back to one worker, first in line, once its first racer has stopped; a server that
                // refuses the ranges it announced may still send the whole body
                if self.skipped.insert(i) {
                    self.boosted.remove(&i);
                    if !self.handing.contains(&i) {
                        self.race_again(i);
                    }
                }
            }
            End::GaveUp(i, fail) if !fail.fatal() && self.hedged.contains(&i) && self.gave_up.insert(i) => {}
            End::Failed(i, fail) | End::GaveUp(i, fail) | End::PartFailed(i, fail) => self.fail(i, &fail),
        }
    }

    fn race_again(&mut self, i: usize) {
        self.s.handed[i].clear();
        self.remaining.push_front(i);
    }

    /// The batch fails on the first segment that gives up.
    fn fail(&mut self, i: usize, fail: &Fail) {
        if !self.failed {
            report(self.s.segments[i].index, fail);
            self.failed = true;
            self.s.ctx.cancel.set();
        }
    }

    /// The fan-out for the average size of the finished segments: enough requests per worker to keep fan_bytes in
    /// flight, at most fan_max_h2 on an HTTP/2 connection and, over HTTP/1, fan_max_h1 per worker and
    /// fan_max_connections in all. It doubles once per round of requests at the current fan-out, drops at once, and
    /// stays 1 after any failure with no progress.
    fn adjust_fan(&mut self, errors: u32) {
        let t = &self.s.ctx.tuning;
        if errors > 0 {
            self.fan_cap = 1;
        }
        let cap = if self.s.ctx.h1.load(Ordering::Relaxed) {
            t.fan_max_h1.min(t.fan_max_connections / self.workers)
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
        let ready: Vec<(usize, u64)> = s
            .starts
            .lock()
            .unwrap()
            .order
            .iter()
            .map(|&(_, i)| (i, s.watch[i].size.load(Ordering::Relaxed)))
            .filter(|&(i, size)| {
                size >= t.tail_boost_min_segment_size
                    && s.watch[i].got.load(Ordering::Relaxed) < size / 8
                    && !s.done[i].is_set()
                    && ![&self.hedged, &self.boosted, &self.skipped].iter().any(|set| set.contains(&i))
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
            self.handing.insert(i);
            s.starts.lock().unwrap().set(i, Instant::now());
            self.boosted.insert(i);
            let tail = Arc::new(Tail { parts, left: AtomicUsize::new(runners) });
            self.tails.push(Arc::downgrade(&tail));
            for _ in 0..runners {
                self.queue(Work::Part(i, tail.clone()));
            }
        }
    }

    /// Race each segment stuck past max(HEDGE_FACTOR x median duration, HEDGE_MIN_WAIT) with a second request, or
    /// past max(HEDGE_FACTOR x median duration, HEDGE_STALL_WAIT) when no byte of it arrived in HEDGE_STALL_WAIT.
    fn hedge(&mut self) {
        let t = &self.s.ctx.tuning;
        let limit = self.limit();
        let due = self.last_hedge.is_none_or(|at| at.elapsed() > Duration::from_millis(500));
        if self.pending >= limit || self.s.ctx.grants.is_some() || !due || self.s.ctx.cancel.is_set() {
            return;
        }
        {
            let durations = self.s.durations.lock().unwrap();
            if durations.is_empty() {
                return;
            }
            if durations.len() != self.median.0 {
                self.median = (durations.len(), median(&durations));
            }
        }
        let now = Instant::now();
        self.last_hedge = Some(now);
        let slow = (t.hedge_factor * self.median.1).max(t.hedge_min_wait);
        let stall_wait = Duration::from_secs_f64(t.hedge_stall_wait);
        let stall =
            Duration::from_secs_f64((t.hedge_factor * self.median.1).max(t.hedge_stall_wait.min(t.hedge_min_wait)));
        let slow = Duration::from_secs_f64(slow);
        let (s, progress, boosted) = (&self.s, &mut self.progress, &self.boosted);
        // a racer may be waiting out a Retry-After, so after any failure only the slow rule applies
        let erred = self.erred;
        let mut stalled = |i: usize, started: Instant| {
            let got = s.watch[i].got.load(Ordering::Relaxed);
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
        let stuck = self.s.starts.lock().unwrap().stragglers(
            now,
            stall,
            limit - self.pending,
            |i| self.s.done[i].is_set() || self.hedged.contains(&i),
            |i, at| boosted.contains(&i) || (now.saturating_duration_since(at) <= slow && (erred || !stalled(i, at))),
        );
        for i in stuck {
            self.hedged.insert(i);
            self.queue(Work::Race(i, true));
        }
    }

    async fn run(&mut self) -> bool {
        let n = self.s.segments.len();
        if let Some(c) = &mut self.controller {
            self.target = c.update(0.0, n);
        }
        self.submit(self.window());
        let mut first = None;
        while self.pending > 0 || !self.remaining.is_empty() {
            while let Some(end) = first.take().or_else(|| self.rx.try_recv().ok()) {
                self.take(end);
            }
            if self.failed {
                break;
            }
            if self.s.ctx.cancel.is_set() {
                self.remaining.clear();
            }
            let errors = self.s.ctx.errors.swap(0, Ordering::Relaxed);
            self.erred |= errors > 0;
            self.adjust_fan(errors);
            let (now, work) = (self.now(), self.pending + self.remaining.len());
            if let Some(c) = &mut self.controller {
                c.record_errors(errors);
                self.target = c.update(now, work);
            }
            self.launch();
            self.tail_boost();
            if self.pending < self.window() {
                self.submit(self.window() - self.pending);
            }
            self.hedge();
            if self.wrote == n {
                break;
            }
            tokio::select! {
                end = tokio::time::timeout(Duration::from_millis(100), self.rx.recv()) => first = end.ok().flatten(),
                () = self.s.sized.notified() => {}
            }
        }
        // stops the losers and the parts still running; each deletes its own partial
        self.s.abort.set();
        for tail in self.tails.iter().filter_map(Weak::upgrade) {
            tail.parts.abort.set();
        }
        self.pending -= self.waiting.len();
        self.waiting.clear();
        while self.pending > 0 {
            match self.rx.recv().await {
                Some(_) => self.pending -= 1,
                None => break,
            }
        }
        !self.failed && !self.s.ctx.cancel.is_set()
    }
}

/// Runs the batch with workers clients per group; true when every segment downloaded. With fan, a worker may run more
/// than one request while the segments are small.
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
    let controller = adaptive.then(|| Controller::new(&ctx.tuning, workers, workers));
    let fan_cap = if fan { ctx.tuning.fan_max_h1.max(ctx.tuning.fan_max_h2).max(1) } else { 1 };
    let slots = workers * fan_cap;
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
        abort: Flag::default(),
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
        total_bytes: 0,
        wrote: 0,
        controller,
        began: Instant::now(),
        hedged: HashSet::new(),
        gave_up: HashSet::new(),
        boosted: HashSet::new(),
        skipped: HashSet::new(),
        handing: HashSet::new(),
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
    use crate::tests::tuning;

    /// A loopback server that answers every request with the 4 bytes "data".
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
        let dir = crate::tests::scratch("target");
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
            let dir = crate::tests::scratch(&format!("gaveup-{refused}"));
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
            let dir = crate::tests::scratch(&format!("rename-{round}"));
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
            let dir = crate::tests::scratch(&format!("fan-{fan}"));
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
        let dir = crate::tests::scratch("fan-steps");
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
            let dir = crate::tests::scratch(&format!("boost-{ranges}-{refused}"));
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
            let dir = crate::tests::scratch(&format!("stall-{stall_wait}"));
            let mut ctx = crate::fetch::tests::ctx();
            ctx.tuning.hedge_stall_wait = stall_wait;
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            assert!(run(Arc::new(ctx), clients, vec![0; 4], segments(4, port, &dir), 4, false, false).await);
            let times = times.lock().unwrap();
            let wait = (times[1] - times[0]).as_secs_f64();
            assert!((least..most).contains(&wait), "stall wait {stall_wait}: raced after {wait:.2} s");
        }
        let (port, times) = stalling(true);
        let dir = crate::tests::scratch("trickle");
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.hedge_stall_wait = 1.0;
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        assert!(run(Arc::new(ctx), clients, vec![0; 4], segments(4, port, &dir), 4, false, false).await);
        assert_eq!(times.lock().unwrap().len(), 1, "a segment whose bytes arrive was raced");
        assert_eq!(fs::read(dir.join("2.mp4")).unwrap(), b"data");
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
        let dir = crate::tests::scratch("slow-tail");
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

    #[test]
    fn median_matches_statistics_median() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
    }

    fn controller() -> Controller {
        Controller::new(&tuning(), 8, 8)
    }

    #[test]
    fn an_error_burst_halves_the_target_and_cools_down_for_one_tick() {
        let mut c = controller();
        c.update(0.0, 100);
        c.record_bytes(1000, 0.0);
        c.record_errors(3);
        assert_eq!(c.update(4.0, 100), 4);
        assert_eq!(c.update(8.0, 100), 4);
        assert_eq!(c.update(12.0, 100), 6);
    }

    #[test]
    fn a_probe_that_does_not_pay_off_is_reverted() {
        let mut c = Controller::new(&tuning(), 8, 4);
        c.update(0.0, 100);
        c.record_bytes(4000, 1.0);
        assert_eq!(c.update(4.0, 100), 6);
        c.record_bytes(4000, 7.0);
        assert_eq!(c.update(8.0, 100), 4);
    }

    #[test]
    fn too_little_work_holds_the_target() {
        let mut c = Controller::new(&tuning(), 8, 4);
        c.update(0.0, 100);
        c.record_bytes(4000, 1.0);
        assert_eq!(c.update(4.0, 3), 4);
    }

    #[test]
    fn no_tick_before_warm_up_and_errors_before_it_are_dropped() {
        let mut c = controller();
        c.update(0.0, 100);
        c.record_errors(5);
        assert_eq!(c.update(4.0, 100), 8);
        c.record_bytes(1, 4.5);
        assert_eq!(c.update(8.0, 100), 8);
    }
}
