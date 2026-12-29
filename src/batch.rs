//! The segment batch: a fixed or adaptive worker count, fan-out of small segments, hedged tail segments and the tail
//! boost.
//!
//! The coordinator submits segments through the submission window, asks the adaptive controller for its target, runs
//! more requests per worker while the finished segments are small, hands the last big segments to ranged parts on idle
//! workers, and races a slow or stalled segment with a second request. The first racer that finishes claims the
//! segment; the other one stops, deletes its own partial and emits nothing.

use crate::controller::Controller;
use crate::fetch::{download, rename, Finish, Watch};
use crate::job::{dev_path, file_event, file_len, lock, report, Fail, Flag, Segment, Stop, Tuning};
use crate::merge::clear_path;
use crate::part_file::Parts;
use crate::parts::{median, split_ranges};
use crate::request::{Client, Ctx};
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
    /// A racer gave its segment away and deleted its partial: to the tail parts, or back to the queue.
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

/// How long each finished segment took, the time of its last try plus the wait for its head, and the bytes per second of
/// each that came whole over the network.
#[derive(Default)]
struct Paces {
    durations: Vec<f64>,
    costs: Vec<f64>,
    speeds: Vec<f64>,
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
    paces: Mutex<Paces>,
    /// The free slots, lowest first: slot s runs on client s modulo the clients of its group, so over HTTP/2 a fan-out
    /// of f puts at most f requests on each client.
    free: Mutex<BTreeSet<usize>>,
    /// The clients that take requests under the controller, for the racers: a fixed count lowers none.
    target: AtomicUsize,
    /// The clients, as (group, client), that finished a segment, so whose connection is open.
    open: Mutex<HashSet<(usize, usize)>>,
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

    /// Whether a racer of segment i whose try failed gives it back: its slot is above the lowered target, or its client
    /// has yet to finish a segment while another one did. A server that limits the connections refuses that one again
    /// and again, and the segment runs at once on an open connection.
    fn leaves(&self, i: usize, worker: usize) -> bool {
        let (group, target) = (self.client_of[i], self.target.load(Ordering::Relaxed));
        let client = worker % self.groups[group].len();
        let open = lock(&self.open);
        client >= target || (!open.contains(&(group, client)) && open.iter().any(|&(g, c)| g == group && c < target))
    }

    /// Notes the time of segment i, and its speed when got bytes came to its racers: none when a partial of an earlier
    /// run was complete.
    fn finished(&self, i: usize, got: u64) {
        let started = lock(&self.starts).at[i];
        if let Some(at) = started {
            let now = Instant::now();
            let mut paces = lock(&self.paces);
            paces.durations.push(now.saturating_duration_since(at).as_secs_f64());
            // a failed try and the wait after it are no cost of a connection
            let from = lock(&self.watch[i].again).map_or(at, |again| again.max(at));
            let head = self.watch[i].head.get().map_or(from, |&head| head.max(from));
            paces.costs.push((now.saturating_duration_since(from) + (head - from)).as_secs_f64());
            if got > 0 {
                paces.speeds.push(self.speed(i, got, at, now));
            }
        }
    }

    /// The bytes per second of segment i since its response head, or since its start when that is later, as after a
    /// rerun. The wait for the head is no part of it: the speed of a small segment would be that of the round trip.
    fn speed(&self, i: usize, got: u64, started: Instant, now: Instant) -> f64 {
        let from = self.watch[i].head.get().map_or(started, |&head| head.max(started));
        got as f64 / now.saturating_duration_since(from).as_secs_f64().max(1e-3)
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
            leave: &|| self.leaves(i, worker),
        };
        match download(self.client(i, &slot), &self.ctx, seg, &target, None, stop, Some(finish)).await {
            Ok(Some(n)) => {
                let group = self.client_of[i];
                lock(&self.open).insert((group, worker % self.groups[group].len()));
                if !hedge {
                    self.finished(i, self.watch[i].got.load(Ordering::Relaxed));
                }
                self.landed(i, &seg.path, false, n);
                End::Wrote(n)
            }
            Ok(None) => {
                let (done, cancelled) = (self.done[i].is_set(), self.ctx.cancel.is_set());
                if done || !cancelled {
                    // the loser of a race, or a racer that gives the segment away: its partial is never resumed
                    let _ = fs::remove_file(dev_path(&target));
                    let _ = fs::remove_file(&target);
                }
                if done || cancelled {
                    End::Done
                } else {
                    End::Yielded(i)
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
            Some(part) => tail.parts.take(part, true, 0, client, &self.ctx, seg).await.err(),
            None => tail.parts.run(0, client, &self.ctx, seg, false).await.err(),
        };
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
        // the speed of several requests says nothing about that of one
        self.finished(i, 0);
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
    /// The largest fan-out this batch may still take: 1 when the job does not allow one, or after a 429 or a burst of
    /// failures.
    fan_cap: usize,
    /// Segments written when the fan-out last grew.
    fan_mark: usize,
    /// Segments written when the current round of requests began, and the failures in it.
    fan_seen: (usize, u32),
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
    /// The count of finished segments with their median duration and speed: infinite before a speed is known, so that
    /// each slow segment is raced.
    median: (usize, f64, f64),
    /// The bytes of each racer at the last hedge check that saw them change, and when.
    progress: HashMap<usize, (u64, Instant)>,
    /// The bytes of each racer at the start of its present speed window, when that was, and the speed over the window
    /// before it: infinite in the first one.
    windows: HashMap<usize, (u64, Instant, f64)>,
    /// The slot of the first racer of each segment, so that its hedge goes out on another connection.
    first_slot: Vec<usize>,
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

    /// Sets the count of the controller, for the coordinator and for the racers.
    fn set_target(&mut self, target: usize) {
        self.target = target;
        self.s.target.store(self.clients(), Ordering::Relaxed);
    }

    /// The connections the batch may hold now. Once a response waited long for its hooks it gets no share of the run
    /// budget, so the workers above the start go too.
    fn conns(&self) -> usize {
        let ctx = &self.s.ctx;
        let late = ctx.heads.as_ref().is_some_and(|heads| heads.late.load(Ordering::Relaxed));
        if late {
            self.workers.min(ctx.ceiling)
        } else {
            ctx.conns(self.workers)
        }
    }

    /// The clients of a group that take requests. Over HTTP/1 each request has a client of its own: wreq races the pool
    /// against a dial, and a dial that loses still opens its connection, so clients with several requests hold more
    /// connections than requests. Not with several hosts: each client would keep a connection to each of them, mostly
    /// idle, and a server resets the congestion window of an idle connection.
    fn clients(&self) -> usize {
        let ctx = &self.s.ctx;
        if ctx.h1.load(Ordering::Relaxed) && !ctx.spread.load(Ordering::Relaxed) {
            self.limit()
        } else {
            self.target
        }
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
    /// slots alone would not hold a lowered target. A segment that waits for an open client holds back nothing behind it.
    fn launch(&mut self) {
        let h1 = self.s.ctx.h1.load(Ordering::Relaxed);
        let mut at = 0;
        while at < self.waiting.len() {
            let (slot, again) = {
                let mut free = lock(&self.s.free);
                if self.slots - free.len() >= self.limit() {
                    return;
                }
                let (i, hedge, again) = match self.waiting.get(at) {
                    Some(&Work::Race(i, hedge)) => (i, hedge, !hedge && self.first_slot[i] != usize::MAX),
                    Some(&Work::Part(i, _) | &Work::PartRace(i, _, _)) => (i, false, false),
                    None => return,
                };
                // the requests go to the first t clients of each block of n slots, so that a count above it holds no
                // connection; a hedge goes to another client than its first racer when one is free
                let group = self.s.client_of[i];
                let n = self.s.groups[group].len();
                let t = self.clients().min(n);
                // requests that meet no open connection open one each, also over HTTP/2, so the first goes alone; a
                // segment that a racer gave back waits for an open one, which over HTTP/1 only the first block has
                let open = lock(&self.s.open);
                let is_open = |s: usize| open.contains(&(group, s % n));
                let again = again && (0..t).any(is_open);
                let ready = |s: &usize| if again { is_open(*s) && (*s < n || !h1) } else { is_open(*s) || *s < n };
                let pick = |avoid: Option<usize>| {
                    (0..self.slots)
                        .step_by(n)
                        .find_map(|b| free.range(b..b + t).copied().find(|s| Some(s % n) != avoid && ready(s)))
                };
                let other = hedge.then(|| pick(Some(self.first_slot[i] % n))).flatten();
                (other.or_else(|| pick(None)).and_then(|slot| free.take(&slot)), again)
            };
            let Some(slot) = slot else {
                if !again {
                    return;
                }
                at += 1;
                continue;
            };
            let (s, work) = (self.s.clone(), self.waiting.remove(at).expect("checked above"));
            if let Work::Race(i, false) = work {
                self.first_slot[i] = slot;
            }
            tokio::spawn(async move {
                // the connection of the request that freed the slot goes back to its pool in a task of its own
                if h1 {
                    tokio::task::yield_now().await;
                }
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
            End::Yielded(i) if self.boosted.contains(&i) => self.rerun(i),
            End::Yielded(i) if self.racing[i] == 0 => self.queue(Work::Race(i, false), true),
            // the other racer has the segment alone, so its failure is the last one
            End::Yielded(i) => {
                self.gave_up.insert(i);
            }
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
            self.windows.remove(&i);
            self.s.watch[i].got.store(0, Ordering::Relaxed);
            *lock(&self.s.watch[i].again) = None;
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
    /// connections of the batch in all. It doubles once per round of requests at the current fan-out and drops at
    /// once. A server that refuses the load ends it for the batch: a 429, a burst of failures with no progress in one
    /// round, or a segment that failed twice in a row (repeated), whose attempts would run out against the fan-out. So
    /// does a response that waited long for its hooks (repeated too), since they run one at a time. A lone failure
    /// changes nothing, nor do failures while there is no fan-out.
    fn adjust_fan(&mut self, errors: u32, limited: u32, repeated: bool) {
        let t = &self.s.ctx.tuning;
        if self.wrote >= self.fan_seen.0 + self.limit() {
            self.fan_seen = (self.wrote, 0);
        }
        if self.fan > 1 {
            self.fan_seen.1 += errors;
        }
        if limited > 0 || repeated || self.fan_seen.1 >= t.adaptive_error_burst {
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

    /// The segments with no request yet: those not queued, and those that wait in the queue.
    fn unstarted(&self) -> usize {
        self.remaining.len() + self.waiting.iter().filter(|work| matches!(work, Work::Race(_, false))).count()
    }

    /// Whether the controller may start no step. Near the end too few segments wait for a request to judge a new count
    /// by. Over HTTP/1 a fan-out and more workers both add connections, so the fan-out decides alone, except to give
    /// back the workers that failures took. Nor while half of the requests wait for the hooks, which run one at a time.
    fn frozen(&self) -> bool {
        self.unstarted() < self.limit()
            || self.s.ctx.heads.as_ref().is_some_and(|heads| heads.queued() * 2 >= self.limit())
            || (self.s.ctx.h1.load(Ordering::Relaxed) && self.fan > 1 && self.target >= self.workers)
    }

    /// The speed at which the segments not started end before a new connection has brought one: infinite before a size is
    /// known. The time of one is the median cost of the first requests, or the time so far. It holds the wait for the
    /// head twice, since the speed of the open connections still rises.
    fn enough(&self) -> f64 {
        let Some(size) = self.total_bytes.checked_div(self.wrote as u64) else { return f64::INFINITY };
        let cost = lock(&self.s.paces).costs.get(self.workers / 2).copied().unwrap_or_else(|| self.now());
        self.unstarted() as f64 * size as f64 / cost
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

    /// The segments that run for longer than max(HEDGE_FACTOR x median duration, HEDGE_MIN_WAIT) at less than the median
    /// speed over HEDGE_FACTOR, or for longer than max(HEDGE_FACTOR x median duration, HEDGE_STALL_WAIT) when no byte of
    /// them arrived in HEDGE_STALL_WAIT: the blocker if it is one, and the oldest others up to the free workers. A big
    /// segment at full speed is not one: a second request starts at byte 0 and only takes bandwidth from it. The speed
    /// is the lower of that since the head and that of the last window of HEDGE_MIN_WAIT / 2, which shows a crawl that
    /// starts late.
    fn stuck(&mut self, now: Instant, blocker: Option<usize>) -> Vec<usize> {
        {
            let paces = lock(&self.s.paces);
            let Paces { durations, speeds, .. } = &*paces;
            if durations.is_empty() {
                return Vec::new();
            }
            if durations.len() != self.median.0 {
                let speed = if speeds.is_empty() { f64::INFINITY } else { median(speeds) };
                self.median = (durations.len(), median(durations), speed);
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
            let since = lock(&self.s.watch[i].again).map_or(since, |again| again.max(since));
            now.saturating_duration_since(since) >= stall_wait
        };
        let mut windows = std::mem::take(&mut self.windows);
        let mut late = |i: usize, started: Instant| {
            let got = self.s.watch[i].got.load(Ordering::Relaxed);
            let window = windows.entry(i).or_insert((got, now, f64::INFINITY));
            let secs = now.saturating_duration_since(window.1).as_secs_f64();
            if secs >= t.hedge_min_wait / 2.0 {
                *window = (got, now, (got - window.0) as f64 / secs);
            }
            let speed = self.s.speed(i, got, started, now).min(window.2);
            let slow = now.saturating_duration_since(started) > slow && speed * t.hedge_factor < self.median.2;
            stalled(i, started) || slow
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
        self.windows = windows;
        first.into_iter().chain(others).collect()
    }

    /// The first racers with no response head after max(HEDGE_STALL_WAIT, HEDGE_FACTOR x the median time to the head
    /// of the others), oldest first and up to the free workers: a server that answers the others and not these. None
    /// before any head. The time counts from the last try, since the wait before it may be a Retry-After.
    fn no_head(&self, now: Instant) -> Vec<usize> {
        let (s, t) = (&self.s, &self.s.ctx.tuning);
        let free = self.limit().saturating_sub(self.pending);
        let starts = lock(&s.starts);
        let late = |wait: Duration| {
            (starts.order.iter().take_while(move |&&(at, _)| now.saturating_duration_since(at) >= wait))
                .filter(|&&(_, i)| s.watch[i].head.get().is_none() && self.raceable(i))
                .filter(move |&&(_, i)| {
                    lock(&s.watch[i].again).is_none_or(|again| now.saturating_duration_since(again) >= wait)
                })
        };
        let stall = Duration::from_secs_f64(t.hedge_stall_wait);
        if free == 0 || late(stall).next().is_none() {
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
            let repeated = ctx.repeated.swap(false, Ordering::Relaxed);
            self.adjust_fan(errors, limited, repeated);
            let (now, bytes, conns) = (self.now(), self.s.ctx.bytes.load(Ordering::Relaxed), self.conns());
            let (frozen, enough, ending) = (self.frozen(), self.enough(), self.remaining.len() < self.limit());
            if let Some(c) = &mut self.controller {
                (c.enough, c.ending) = (enough, ending);
                if let Some(m) = c.update(now, bytes, errors, limited, conns, frozen) {
                    m.report();
                }
                let target = c.target;
                self.set_target(target);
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
        paces: Mutex::default(),
        free: Mutex::new((0..slots).collect()),
        target: AtomicUsize::new(usize::MAX),
        open: Mutex::default(),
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
        fan_seen: (0, 0),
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
        median: (0, 0.0, 0.0),
        progress: HashMap::new(),
        windows: HashMap::new(),
        first_slot: vec![usize::MAX; n],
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

    #[test]
    fn half_of_the_requests_waiting_for_their_hooks_freeze_the_worker_count() {
        let ctx = crate::request::tests::hooked();
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let c = coordinator(ctx.clone(), clients, vec![0; 99], segments(99, 1, &scratch("hook-queue")), 4, true, false);
        for (n, frozen) in [(0, false), (1, true)] {
            crate::request::tests::queue(&ctx, n);
            assert_eq!(c.frozen(), frozen, "{} of 4", n + 1);
        }
    }

    /// The window stages most segments of a short batch at once. A queued hedge is no segment that waits.
    #[tokio::test]
    async fn a_batch_is_frozen_once_fewer_segments_than_the_limit_have_not_started() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dir = scratch("frozen-window");
        let segments = segments(10, held.local_addr().unwrap().port(), &dir);
        let ctx = Arc::new(crate::fetch::tests::ctx());
        let clients = vec![vec![crate::fetch::tests::client(); 8]];
        let mut c = coordinator(ctx.clone(), clients, vec![0; 10], segments, 4, true, false);
        c.submit(8);
        assert_eq!((c.remaining.len(), c.waiting.len()), (2, 4));
        assert!(!c.frozen(), "6 have not started");
        c.start_hedge(0, false);
        c.target = 7;
        assert!(c.frozen(), "6 and a hedge");
        ctx.cancel.set();
    }

    #[test]
    fn a_step_pays_while_the_segments_not_started_outlast_one_on_a_new_connection() {
        let dir = scratch("enough");
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let ctx = Arc::new(crate::fetch::tests::ctx());
        let mut c = coordinator(ctx, clients, vec![0; 10], segments(10, 1, &dir), 4, true, false);
        let began = Instant::now().checked_sub(Duration::from_secs(8)).unwrap();
        c.began = began;
        assert_eq!(c.enough(), f64::INFINITY, "no size");
        (c.wrote, c.total_bytes) = (2, 200);
        for i in 0..3 {
            assert!((100.0..=125.0).contains(&c.enough()), "{i} of the first 4 finished: {}", c.enough());
            c.s.starts.lock().unwrap().set(i, began.checked_sub(Duration::from_secs(5)).unwrap());
            *c.s.watch[i].again.lock().unwrap() = Some(began);
            c.s.watch[i].head.set(began + Duration::from_secs(2)).unwrap();
            c.s.finished(i, 100);
        }
        // 10 segments of 100 bytes against 8 s and the wait of 2 s, without the 5 s of a failed try
        assert!((90.0..=100.0).contains(&c.enough()), "{}", c.enough());
    }

    /// A climb over HTTP/2 with a fan-out: a client whose connection is not open yet gets one request, not one per
    /// stream.
    #[tokio::test]
    async fn a_new_connection_gets_its_first_request_alone() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dir = scratch("first-alone");
        let segments = segments(64, held.local_addr().unwrap().port(), &dir);
        let ctx = Arc::new(crate::fetch::tests::ctx());
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let mut c = coordinator(ctx.clone(), clients, vec![0; 64], segments, 2, true, true);
        (c.target, c.fan) = (4, 4);
        c.s.open.lock().unwrap().extend([(0, 0), (0, 1), (1, 2)]);
        c.submit(10);
        // the slots of each of the 4 clients: fan_max_h2
        let on = |c: &Coordinator, n: usize| 16 - c.s.free.lock().unwrap().iter().filter(|&s| s % 4 == n).count();
        assert_eq!([0, 1, 2, 3].map(|n| on(&c, n)), [4, 4, 1, 1]);
        c.s.open.lock().unwrap().insert((0, 2));
        c.submit(6);
        assert_eq!([0, 1, 2, 3].map(|n| on(&c, n)), [5, 5, 5, 1]);
        ctx.cancel.set();
    }

    /// A racer whose try fails on a slot above the lowered target gives the segment back, to run first on a slot below
    /// it; with its other racer still running, that one has the segment alone. One below the target tries again.
    #[tokio::test]
    async fn a_failed_try_above_a_lowered_target_goes_back_to_the_queue() {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let refusing = Arc::new(AtomicBool::new(false));
        let refuse = refusing.clone();
        let port = answering(move |_, stream| {
            let served = count.fetch_add(1, Ordering::SeqCst) % 2 == 1;
            if served || refuse.load(Ordering::SeqCst) {
                let status = if served { "200 OK" } else { "503 Service Unavailable" };
                let head = format!("HTTP/1.1 {status}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
                let _ = std::io::Write::write_all(stream, head.as_bytes());
            }
        });
        let dir = scratch("leaves");
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.retry_wait = 0.01;
        let clients = vec![vec![crate::fetch::tests::client(); 2]];
        let mut c = coordinator(Arc::new(ctx), clients, vec![0; 2], segments(2, port, &dir), 1, true, false);
        c.set_target(1);
        assert!(matches!(c.s.race(0, false, 1).await, End::Yielded(0)));
        assert_eq!(asked.fetch_add(1, Ordering::SeqCst), 1);
        assert!(matches!(c.s.race(1, false, 0).await, End::Wrote(4)), "a slot below the target");
        assert_eq!(asked.load(Ordering::SeqCst), 4);

        // slot 1 is below the target, but only client 0 finished a segment
        c.set_target(2);
        asked.store(0, Ordering::SeqCst);
        assert!(matches!(c.s.race(0, false, 1).await, End::Yielded(0)), "a client that finished nothing");

        // an answered request has a connection, and its failures count as those of one download
        refusing.store(true, Ordering::SeqCst);
        asked.store(0, Ordering::SeqCst);
        assert!(matches!(c.s.race(0, false, 1).await, End::Wrote(4)), "a 503");
        refusing.store(false, Ordering::SeqCst);
        fs::remove_file(dir.join("0.mp4")).unwrap();
        c.s.done[0].clear();
        c.s.open.lock().unwrap().remove(&(0, 1));

        // bytes on disk: only this racer knows the file they came from
        fs::write(dev_path(&racer_path(&dir.join("0.mp4"), "p")), b"da").unwrap();
        asked.store(0, Ordering::SeqCst);
        assert!(matches!(c.s.race(0, false, 1).await, End::Wrote(4)), "a partial");

        (c.pending, c.racing[0]) = (2, 2);
        c.hedged.insert(0);
        c.take((Some(0), End::Yielded(0)));
        assert_eq!((c.pending, c.failed), (1, false), "the other racer runs on");
        (c.first_slot[0], c.first_slot[1]) = (1, 0);
        let open = std::mem::take(&mut *c.s.open.lock().unwrap());
        c.queue(Work::Race(1, false), true);
        assert_eq!((c.waiting.len(), c.first_slot[1]), (0, 0), "no open client to wait for");
        c.s.free.lock().unwrap().insert(0);
        c.pending -= 1;
        c.s.open.lock().unwrap().extend(open.into_iter().filter(|&o| o == (0, 0)));
        c.s.free.lock().unwrap().remove(&0);
        c.take((Some(0), End::Yielded(0)));
        assert_eq!((c.pending, c.racing[0], c.waiting.len()), (1, 1, 1), "it waits for client 0, not for slot 1");
        c.s.free.lock().unwrap().insert(0);
        c.launch();
        assert_eq!((c.waiting.len(), c.first_slot[0]), (0, 0), "no racer was left, so the segment runs again");
        c.take((Some(0), End::GaveUp(0, Fail::io("gone"))));
        assert!(c.failed, "the last racer gave up");
    }

    /// Client 0 is the only open one and is busy: a segment that a racer gave back waits for it, and the fresh segments
    /// and the hedge behind it start. Over HTTP/1 a second request on client 0 would open a connection, over HTTP/2 not.
    #[tokio::test]
    async fn a_returned_segment_holds_nothing_back_and_opens_no_connection() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        for h1 in [true, false] {
            let dir = scratch(&format!("holds-back-{h1}"));
            let ctx = Arc::new(crate::fetch::tests::ctx());
            ctx.h1.store(h1, Ordering::Relaxed);
            let clients = vec![(0..5).map(|_| crate::fetch::tests::client()).collect()];
            let mut c = coordinator(ctx.clone(), clients, vec![0; 8], segments(8, port, &dir), 5, false, true);
            c.submit(1);
            c.s.open.lock().unwrap().insert((0, 0));
            c.first_slot[7] = 4;
            c.queue(Work::Race(7, false), true);
            assert_eq!((c.waiting.len(), c.first_slot[7]), if h1 { (1, 4) } else { (0, 5) }, "HTTP/1: {h1}");
            c.submit(2);
            c.start_hedge(0, false);
            assert_eq!(c.waiting.len(), usize::from(h1), "HTTP/1: {h1}, free: {:?}", c.s.free.lock().unwrap());
            c.s.free.lock().unwrap().insert(0);
            c.launch();
            assert_eq!((c.waiting.len(), c.first_slot[7]), (0, if h1 { 0 } else { 5 }), "HTTP/1: {h1}");
            ctx.cancel.set();
        }
    }

    /// Over HTTP/1 a request lets the tasks that wait already run first: one of them puts the connection of the last
    /// request back in the pool.
    #[tokio::test]
    async fn a_request_over_http_1_starts_after_the_tasks_before_it() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for h1 in [true, false] {
            let segments = segments(1, held.local_addr().unwrap().port(), &scratch(&format!("yield-{h1}")));
            let ctx = Arc::new(crate::fetch::tests::ctx());
            ctx.h1.store(h1, Ordering::Relaxed);
            let clients = vec![vec![crate::fetch::tests::client()]];
            let mut c = coordinator(ctx.clone(), clients, vec![0], segments, 1, false, false);
            c.submit(1);
            let s = c.s.clone();
            let started = tokio::spawn(async move { s.starts.lock().unwrap().at[0].is_some() });
            assert_eq!(started.await.unwrap(), !h1);
            ctx.cancel.set();
        }
    }

    /// Over HTTP/1 a fan-out runs on more clients than the target of the controller: a failing try on one of them is
    /// tried again there, and only the end of the fan-out gives its segment back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_try_of_a_fan_out_above_the_target_tries_again() {
        let (asked, refusing) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        let (count, refuse) = (asked.clone(), refusing.clone());
        let port = answering(move |_, stream| {
            count.fetch_add(1, Ordering::SeqCst);
            if !refuse.swap(false, Ordering::SeqCst) {
                let _ = std::io::Write::write_all(
                    stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata",
                );
            }
        });
        let dir = scratch("fan-retry");
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.ceiling, ctx.tuning.retry_wait, ctx.tuning.hedge_min_wait) = (64, 0.2, 60.0);
        let clients = vec![(0..64).map(|_| crate::fetch::tests::client()).collect()];
        let mut c = coordinator(Arc::new(ctx), clients, vec![0; 400], segments(400, port, &dir), 16, true, true);
        assert!(c.run().await);
        assert_eq!((c.target, c.fan, c.clients()), (16, 4, 64));
        fs::remove_file(dir.join("0.mp4")).unwrap();
        c.s.done[0].clear();
        c.s.open.lock().unwrap().insert((0, 40));
        asked.store(0, Ordering::SeqCst);
        refusing.store(true, Ordering::SeqCst);
        let began = Instant::now();
        assert!(matches!(c.s.race(0, false, 40).await, End::Wrote(4)));
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert!(began.elapsed() >= Duration::from_millis(200), "no wait before the second try");
        assert_eq!(c.s.ctx.errors.load(Ordering::Relaxed), 1);
    }

    /// The segments of one host redirect to another host each, or not: a fan-out over HTTP/1 with a second host stays on
    /// the clients of the workers, which keep their connections to each host busy.
    #[tokio::test]
    async fn a_fan_out_from_several_hosts_stays_on_the_clients_of_its_workers() {
        let edges = [serving_with(|_| {}), serving_with(|_| {})];
        for (hosts, clients) in [(1, 16), (2, 4)] {
            let front = answering(move |request, stream| {
                let i: usize = request["get /".len()..].split(' ').next().unwrap().parse().unwrap();
                let to = format!("Location: http://127.0.0.1:{}/{i}", edges[i % hosts]);
                let head = format!("HTTP/1.1 302 Found\r\n{to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = std::io::Write::write_all(stream, head.as_bytes());
            });
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.ceiling, ctx.prepared) = (16, true); // send() follows the redirects itself
            let dir = scratch(&format!("hosts-{hosts}"));
            let group = vec![(0..16).map(|_| crate::fetch::tests::client()).collect()];
            let mut c = coordinator(Arc::new(ctx), group, vec![0; 200], segments(200, front, &dir), 4, false, true);
            assert!(c.run().await);
            assert_eq!((c.target, c.fan, c.clients()), (4, 4, clients), "{hosts} hosts");
        }
    }

    /// The server closes each connection above 6: the requests that a climb puts above it end on the open ones, and
    /// none retries on its refused connection until it gives up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_climb_past_the_connection_limit_of_a_server_fails_no_segment() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        let over = refused.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, open) = (stream.unwrap(), open.clone());
                if open.load(Ordering::SeqCst) >= 6 {
                    over.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                open.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while stream.read(&mut buf).is_ok_and(|n| n > 0) {
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\n\r\n");
                        for _ in 0..8 {
                            std::thread::sleep(Duration::from_millis(10));
                            let _ = stream.write_all(&[7u8; 4096]);
                        }
                    }
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        let (n, dir) = (300, scratch("limit"));
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.tuning.adaptive_tick, ctx.tuning.hedge_min_wait, ctx.tuning.retry_wait) = (0.2, 60.0, 0.5);
        let clients = (0..16).map(|_| crate::fetch::tests::client()).collect();
        assert!(run(Arc::new(ctx), vec![clients], vec![0; n], segments(n, port, &dir), 3, true, false).await);
        assert!(refused.load(Ordering::SeqCst) > 0, "the count did not climb past the limit");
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

    /// A loopback server that hands each connection, after its request, to answer. The request is empty when the
    /// client closed the connection before it sent one.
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

    /// The failures come once the fan-out has grown. A failing try waits for the same try of each failing segment, and
    /// the try after the failures waits for all of them. The 8 of a burst fill the 8 requests at once (4 per worker over
    /// HTTP/1), so only the untaken ends of at most 8 earlier segments (a window of 16) fall between their counts: 3
    /// rounds at most, one with 3 failures.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn small_segments_run_more_requests_per_worker_unless_the_count_was_given_or_the_server_refuses_them() {
        let cases = [
            ("no failure", true, 200, 30..30, 0, true),
            ("a given count", false, 200, 30..30, 0, false),
            ("a lone failure", true, 503, 30..31, 1, true),
            ("a burst", true, 503, 30..38, 1, false),
            ("a segment refused twice", true, 503, 30..31, 2, false),
            ("a 429", true, 429, 30..31, 1, false),
        ];
        for (name, fan, status, failing, times, more) in cases {
            let tries = Arc::new((Mutex::new(vec![0; 100]), std::sync::Condvar::new(), AtomicBool::new(false)));
            let server = tries.clone();
            let port = answering(move |request, stream| {
                let Some(i) = request.strip_prefix("get /").and_then(|r| r.split(' ').next()?.parse::<usize>().ok())
                else {
                    return;
                };
                let (tries, turn, stuck) = &*server;
                let mut seen = lock(tries);
                seen[i] += 1;
                let hit = failing.contains(&i);
                if hit {
                    turn.notify_all();
                }
                let fails = hit && seen[i] <= times;
                let wait_for = if hit { seen[i].min(times + 1) } else { 0 };
                let behind = |seen: &mut Vec<usize>| failing.clone().any(|f| seen[f] < wait_for);
                if turn.wait_timeout_while(seen, Duration::from_secs(10), behind).unwrap().1.timed_out() {
                    stuck.store(true, Ordering::SeqCst);
                }
                let status = if fails { status } else { 200 };
                let reply = format!("HTTP/1.1 {status} X\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
                let _ = std::io::Write::write_all(stream, reply.as_bytes());
            });
            let dir = scratch("fan-out");
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.tuning.fan_bytes, ctx.tuning.retry_wait) = (16, 0.01);
            // a hedge of a held try would add a try
            (ctx.tuning.hedge_min_wait, ctx.tuning.hedge_stall_wait) = (60.0, 60.0);
            let clients = vec![(0..8).map(|_| crate::fetch::tests::client()).collect()];
            let mut c = coordinator(Arc::new(ctx), clients, vec![0; 100], segments(100, port, &dir), 2, false, fan);
            assert!(c.run().await, "{name}");
            let (_, _, stuck) = &*tries;
            assert!(!stuck.load(Ordering::SeqCst), "{name}: the failing segments never ran at once");
            assert_eq!(c.fan, if more { 4 } else { 1 }, "{name}");
        }
    }

    #[tokio::test]
    async fn the_fan_out_doubles_per_round_up_to_its_caps() {
        let dir = scratch("fan-steps");
        let make = |fan| {
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            coordinator(Arc::new(crate::fetch::tests::ctx()), clients, vec![0; 8], segments(8, 1, &dir), 4, false, fan)
        };
        let mut c = make(true);
        let round = |c: &mut Coordinator, wrote: usize, size: u64, errors: u32| {
            (c.wrote, c.total_bytes) = (wrote, wrote as u64 * size);
            c.adjust_fan(errors, 0, false);
            c.fan
        };
        assert_eq!(round(&mut c, 3, 64 << 10, 3), 1, "before the first round, with a burst that has no say yet");
        assert_eq!(round(&mut c, 4, 64 << 10, 0), 2);
        assert_eq!(round(&mut c, 8, 64 << 10, 0), 2, "within the second round");
        assert_eq!(round(&mut c, 12, 64 << 10, 0), 4);
        assert_eq!(round(&mut c, 28, 64 << 10, 0), 8);
        assert_eq!(round(&mut c, 60, 64 << 10, 0), 16, "1 MiB in flight per worker over HTTP/2");
        assert_eq!(round(&mut c, 200, 64 << 10, 0), 16, "fan_max_h2");
        assert_eq!(round(&mut c, 200, 256 << 10, 0), 4, "bigger segments");
        c.s.ctx.h1.store(true, Ordering::Relaxed);
        assert_eq!(round(&mut c, 400, 16 << 10, 0), 4, "fan_max_h1");
        assert_eq!(round(&mut c, 400, 16 << 10, 1), 4, "a lone failure");
        assert_eq!(round(&mut make(true), 100, 1 << 20, 0), 1, "1 MiB segments");
        assert_eq!(round(&mut make(false), 100, 1 << 10, 0), 1, "a given worker count");
    }

    /// Each step is the segments written, the failures and 429s since the step before, whether a segment failed twice
    /// in a row, and the fan-out after it. The batch is at 16 requests on each of 4 workers, so a round is 64 segments.
    #[tokio::test]
    async fn a_burst_a_repeated_failure_or_a_429_ends_the_fan_out_and_lone_failures_do_not() {
        type Steps = &'static [(usize, u32, u32, bool, usize)];
        let cases: [(&str, Steps); 5] = [
            ("two failures per round", &[(100, 2, 0, false, 16), (163, 0, 0, false, 16), (164, 2, 0, false, 16)]),
            ("a burst in one call", &[(100, 3, 0, false, 1), (900, 0, 0, false, 1)]),
            ("a burst over several calls", &[(100, 1, 0, false, 16), (110, 1, 0, false, 16), (163, 1, 0, false, 1)]),
            ("a segment that failed twice", &[(100, 1, 0, false, 16), (110, 1, 0, true, 1), (900, 0, 0, false, 1)]),
            ("a 429", &[(100, 1, 1, false, 1), (900, 0, 0, false, 1)]),
        ];
        for (name, steps) in cases {
            let dir = scratch("fan-failures");
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            let ctx = Arc::new(crate::fetch::tests::ctx());
            let mut c = coordinator(ctx, clients, vec![0; 8], segments(8, 1, &dir), 4, false, true);
            c.fan = 16;
            for &(wrote, errors, limited, repeated, fan) in steps {
                (c.wrote, c.total_bytes) = (wrote, wrote as u64 * (64 << 10));
                c.adjust_fan(errors, limited, repeated);
                assert_eq!(c.fan, fan, "{name}, {wrote} written");
            }
        }
    }

    #[tokio::test]
    async fn a_fan_out_over_http1_freezes_the_worker_count_unless_failures_lowered_it() {
        let dir = scratch("frozen");
        let ctx = Arc::new(crate::fetch::tests::ctx());
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let mut c = coordinator(ctx.clone(), clients, vec![0; 99], segments(99, 1, &dir), 4, true, true);
        c.fan = 4;
        assert!(!c.frozen(), "HTTP/2");
        ctx.h1.store(true, Ordering::Relaxed);
        assert!(c.frozen(), "HTTP/1");
        c.target = 2;
        assert!(!c.frozen(), "after a burst of failures");
        c.remaining.truncate(3);
        assert!(c.frozen(), "near the end");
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
        let clients = vec![vec![crate::fetch::tests::client(); 8]];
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
            c.windows.insert(0, (1, Instant::now(), 1.0));
            c.s.watch[0].got.store(1, Ordering::Relaxed);
            *c.s.watch[0].again.lock().unwrap() = Some(Instant::now());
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
            assert!(starts.at[0].is_none() && starts.order.is_empty());
            assert!(c.progress.is_empty() && c.windows.is_empty());
            assert!(c.hedged.is_empty() && c.gave_up.is_empty() && !c.s.handed[0].is_set());
            let watch = &c.s.watch[0];
            assert!(watch.got.load(Ordering::Relaxed) == 0 && watch.again.lock().unwrap().is_none());
        }
    }

    /// A segment of 64 KiB whose whole body trickles at 1 KiB per 20 ms and whose ranged parts, with ranges, come at
    /// once; with refused each part gets this status, and with a 200 the whole body. Gives the port and the Range of each
    /// request.
    fn trickling(ranges: bool, refused: Option<u16>) -> (u16, Arc<Mutex<Vec<String>>>) {
        use std::io::Write;
        let body: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        let port = answering(move |request, stream| {
            if request.is_empty() {
                return;
            }
            let range = request.lines().find_map(|l| l.strip_prefix("range: bytes=")).map(str::to_owned);
            log.lock().unwrap().push(range.clone().unwrap_or_default());
            let accept = if ranges { "Accept-Ranges: bytes\r\n" } else { "" };
            let Some((start, end)) = range.as_deref().and_then(|r| r.split_once('-')).filter(|_| refused != Some(200))
            else {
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
            if refused.is_some() {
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
    /// part that fails puts its segment back whole, at once when the server ignores its Range. No partial stays behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_last_big_segments_go_to_ranged_parts_on_the_idle_workers() {
        for (ranges, refused) in [(true, None), (false, None), (true, Some(500)), (true, Some(200))] {
            let (port, asked) = trickling(ranges, refused);
            let dir = scratch(&format!("boost-{ranges}-{refused:?}"));
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.tuning.tail_boost_min_segment_size, ctx.tuning.tail_boost_part_size) = (16 << 10, 16 << 10);
            ctx.tuning.max_attempts = if refused == Some(200) { 5 } else { 1 };
            let clients = vec![vec![crate::fetch::tests::client(); 8]];
            let began = Instant::now();
            let mut c = coordinator(Arc::new(ctx), clients, vec![0; 2], segments(2, port, &dir), 8, false, false);
            assert!(c.run().await);
            let speeds = c.s.paces.lock().unwrap().speeds.len();
            assert_eq!(speeds, if ranges && refused.is_none() { 0 } else { 2 }, "tail parts give no speed");
            let body: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
            for i in 0..2 {
                assert_eq!(fs::read(dir.join(format!("{i}.mp4"))).unwrap(), body, "{ranges} {refused:?}");
            }
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "a partial stayed: {ranges} {refused:?}");
            let parts = asked.lock().unwrap().iter().filter(|r| !r.is_empty()).count();
            match (ranges, refused) {
                (true, None) => assert!(parts >= 4 && began.elapsed() < Duration::from_millis(1000), "{parts}"),
                (false, _) => assert_eq!(parts, 0),
                (true, Some(200)) => {
                    let asked = asked.lock().unwrap();
                    let once: HashSet<_> = asked.iter().filter(|r| !r.is_empty()).collect();
                    assert!(parts >= 2, "{asked:?}");
                    assert!(parts <= 2 * once.len(), "a part was asked again: {asked:?}");
                }
                (true, _) => assert!(parts >= 2 && asked.lock().unwrap().len() >= parts + 4, "{asked:?}"),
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

    /// The loser of a race stops in the middle of its gzip body: that is no failed try, and it leaves no file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_racer_that_loses_inside_a_gzip_body_leaves_no_trace() {
        use std::io::{Read, Write};
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&body(100_000)).unwrap();
        let (gzip, asked) = (gzip.finish().unwrap(), AtomicUsize::new(0));
        let port = answering(move |request, stream| {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", gzip.len());
            let _ = stream.write_all(head.as_bytes());
            if request.starts_with("get /2 ") && asked.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = stream.write_all(&gzip[..gzip.len() / 2]);
                let _ = stream.read(&mut [0]);
                return;
            }
            let _ = stream.write_all(&gzip);
        });
        let dir = scratch("gzip-race");
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.hedge_stall_wait = 0.5;
        let ctx = Arc::new(ctx);
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        assert!(run(ctx.clone(), clients, vec![0; 4], segments(4, port, &dir), 4, false, false).await);
        assert_eq!(ctx.errors.load(Ordering::Relaxed), 0);
        assert_eq!(fs::read_dir(&*dir).unwrap().count(), 4);
        assert!((0..4).all(|i| fs::read(dir.join(format!("{i}.mp4"))).unwrap() == *body(100_000)));
    }

    /// A failure of one segment does not delay the race of another one that stalls. The segment that waits out its
    /// Retry-After gets no second request during that wait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_segment_does_not_delay_the_race_of_a_stalled_one_and_its_wait_is_no_stall() {
        use crate::parts::tests::{origin, Serve};
        let (fast, _) = origin(body(4096), |_, _| Serve::Fast);
        let asked = Arc::new(Mutex::new((Vec::new(), Vec::new())));
        let (log, began) = (asked.clone(), Instant::now());
        let port = answering(move |request, stream| {
            let held = request.starts_with("get /held ");
            let nth = {
                let mut log = log.lock().unwrap();
                let times = if held { &mut log.0 } else { &mut log.1 };
                times.push(began.elapsed().as_secs_f64());
                times.len()
            };
            let head: &[u8] = match (held, nth) {
                (true, 1) => return std::thread::sleep(Duration::from_secs(20)),
                (false, 1) => b"HTTP/1.1 429 X\r\nRetry-After: 3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                _ => b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata",
            };
            let _ = std::io::Write::write_all(stream, head);
        });
        let dir = scratch("stall-failed");
        let mut segments = segments(4, fast, &dir);
        segments[1].url = format!("http://127.0.0.1:{port}/held");
        segments[2].url = format!("http://127.0.0.1:{port}/failed");
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.hedge_stall_wait = 1.0;
        let clients = vec![vec![crate::fetch::tests::client(); 8]];
        assert!(run(Arc::new(ctx), clients, vec![0; 4], segments, 8, false, false).await);
        let (held, failed) = &*asked.lock().unwrap();
        assert!(held.len() == 2 && (1.0..2.5).contains(&(held[1] - held[0])), "the stalled segment: {held:?}");
        assert!(failed.len() == 2 && failed[1] - failed[0] > 2.9, "the waiting segment: {failed:?}");
    }

    /// A segment ten times as big as the others and as fast gets no second request, however long it runs; one that
    /// crawls gets one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_big_segment_at_the_speed_of_the_others_is_not_raced_and_a_crawling_one_is() {
        for (step, requests) in [(4096, 1), (256, 2)] {
            let asked = Arc::new(AtomicUsize::new(0));
            let count = asked.clone();
            let port = answering(move |request, stream| {
                let big = request.starts_with("get /3 ");
                let first = big && count.fetch_add(1, Ordering::SeqCst) == 0;
                let data = vec![7u8; if big { 40 * 4096 } else { 4 * 4096 }];
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len());
                let _ = std::io::Write::write_all(stream, head.as_bytes());
                for piece in data.chunks(if first { step } else { 4096 }) {
                    std::thread::sleep(Duration::from_millis(50));
                    if std::io::Write::write_all(stream, piece).is_err() {
                        return;
                    }
                }
            });
            let dir = scratch(&format!("big-{step}"));
            let mut ctx = crate::fetch::tests::ctx();
            ctx.tuning.hedge_min_wait = 0.6;
            let clients = vec![vec![crate::fetch::tests::client(); 4]];
            assert!(run(Arc::new(ctx), clients, vec![0; 4], segments(4, port, &dir), 4, false, false).await);
            assert_eq!(asked.load(Ordering::SeqCst), requests, "{step} bytes per 50 ms");
            assert_eq!(fs::read(dir.join("3.mp4")).unwrap(), vec![7u8; 40 * 4096]);
        }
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

    /// A batch of three byte ranges, out of order, of one file at the origin, merged into dir/out.mp4 with its segments
    /// in the folder at. Gives whether it ended ok, once its merge did.
    fn merged_items(port: u16, dir: &Path, at: &Path) -> bool {
        let mut items = segments(3, port, at);
        for (item, range) in items.iter_mut().zip(["8-11", "0-3", "4-7"]) {
            item.url = format!("http://127.0.0.1:{port}/file");
            item.headers = vec![("Range".to_owned(), format!("bytes={range}"))];
        }
        // a merge test that runs beside this one could fill the budget
        let _serial = crate::merge::tests::SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let merge = crate::merge::Merge { keep: false, ..crate::merge::tests::merge(dir) };
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let merger = Arc::new(crate::merge::Merger::start(merge, &items).unwrap());
            let mut ctx = Ctx { merge: Some(merger.clone()), ..crate::fetch::tests::ctx() };
            (ctx.tuning.retry_wait, ctx.tuning.max_attempts) = (0.0, 2);
            let clients = vec![vec![crate::fetch::tests::client(); 1]];
            let ok = run(Arc::new(ctx), clients, vec![0; 3], items, 1, false, false).await;
            tokio::task::spawn_blocking(move || merger.finish()).await.unwrap() && ok
        })
    }

    /// The 206 with the four bytes from start of "abcdefghijkl", and these headers.
    fn item(start: usize, headers: &str) -> String {
        let (end, body) = (start + 3, &"abcdefghijkl"[start..start + 4]);
        format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/12\r\n{headers}Connection: close\r\n\r\n{body}")
    }

    /// The first byte that the Range of a request asks for.
    fn first_byte(request: &str) -> usize {
        request.split("range: bytes=").nth(1).and_then(|r| r.split('-').next()?.parse().ok()).unwrap()
    }

    /// The segments are in a folder that does not exist, so a batch that writes one to a file fails. That is what a body
    /// with no Content-Length does, since it could be longer than its range.
    #[test]
    fn a_merged_byte_range_needs_no_segment_file_when_its_length_is_known() {
        use std::io::Write;
        for (headers, ok) in [("Content-Length: 4\r\n", true), ("", false)] {
            let port = answering(move |request, stream| {
                let _ = stream.write_all(item(first_byte(request), headers).as_bytes());
            });
            let dir = scratch(&format!("items-{ok}"));
            assert_eq!(merged_items(port, &dir, &dir.join("absent")), ok, "{headers}");
            assert!(!ok || fs::read(dir.join("out.mp4")).unwrap() == b"ijklabcdefgh");
        }
    }

    /// The body of one item is cut short and another item gets the wrong bytes first: each is fetched again whole.
    #[test]
    fn a_merged_byte_range_that_was_cut_or_is_another_range_is_fetched_again_whole() {
        use std::io::Write;
        let starts = Arc::new(Mutex::new(Vec::new()));
        let log = starts.clone();
        let port = answering(move |request, stream| {
            let start = first_byte(request);
            let first = !log.lock().unwrap().contains(&start);
            log.lock().unwrap().push(start);
            let reply = item(if first && start == 4 { 5 } else { start }, "Content-Length: 4\r\n");
            let cut = if first && start == 0 { 2 } else { 0 };
            let _ = stream.write_all(&reply.as_bytes()[..reply.len() - cut]);
        });
        let dir = scratch("items-again");
        assert!(merged_items(port, &dir, &dir));
        assert_eq!(fs::read(dir.join("out.mp4")).unwrap(), b"ijklabcdefgh");
        assert_eq!(*starts.lock().unwrap(), [8, 0, 0, 4, 4]);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "a partial or a segment file stays");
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
            if request.is_empty() {
                return;
            }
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
        let client = |_| {
            let dns = dns.clone();
            crate::request::tests::over(move || wreq::Client::builder().dns_resolver(dns.clone()))
        };
        vec![(0..n).map(client).collect()]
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
        (ctx.ceiling, ctx.extra, ctx.heads) = (10, Arc::new(AtomicUsize::new(3)), Some(Default::default()));
        let clients = vec![vec![crate::fetch::tests::client(); 4]];
        let mut c = coordinator(Arc::new(ctx), clients, vec![0; 8], segments(8, 1, &dir), 4, false, true);
        c.fan = 4;
        assert_eq!(c.limit(), 16, "HTTP/2: four streams on each of the 4 connections");
        (c.target, c.fan) = (7, 16);
        assert_eq!(c.limit(), 112, "HTTP/2: each connection of a climb takes the fan-out");
        (c.target, c.fan) = (4, 4);
        assert_eq!(c.clients(), 4, "HTTP/2: the fan-out shares the connections of the 4 workers");
        c.s.ctx.h1.store(true, Ordering::Relaxed);
        assert_eq!(c.limit(), 7, "HTTP/1: the 4 workers and a share of 3");
        assert_eq!(c.clients(), 7, "HTTP/1: a client for each request");
        c.s.ctx.extra.store(100, Ordering::Relaxed);
        assert_eq!(c.limit(), 10, "the ceiling");
        c.s.ctx.heads.as_ref().unwrap().late.store(true, Ordering::Relaxed);
        assert_eq!(c.conns(), 4, "no share after a long wait for the hooks");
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
    fn a_segment_that_got_no_bytes_has_a_duration_and_no_speed() {
        let dir = scratch("paces");
        let clients = vec![vec![crate::fetch::tests::client()]];
        let ctx = Arc::new(crate::fetch::tests::ctx());
        let c = coordinator(ctx, clients, vec![0], segments(1, 1, &dir), 1, false, false);
        c.s.starts.lock().unwrap().set(0, Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        c.s.watch[0].head.set(Instant::now()).unwrap();
        c.s.finished(0, 0);
        c.s.finished(0, 4);
        let paces = c.s.paces.lock().unwrap();
        assert_eq!((paces.durations.len(), paces.speeds.len()), (2, 1));
        assert!(paces.speeds[0] > 8.0, "the wait for the head counts: {}", paces.speeds[0]);
    }

    /// Checks one running segment twice a second while the others took 1.5 s, at 1 MB/s each.
    #[test]
    fn a_running_segment_is_raced_for_its_own_speed_and_not_for_its_size_or_the_wait_before_it() {
        const MB: f64 = 1e6;
        // the seconds from the start to the head and to a retry, the bytes after a count of seconds, and the race
        type Case = (&'static str, bool, f64, Option<f64>, fn(f64) -> f64, Option<f64>);
        let cases: [Case; 8] = [
            ("full speed", true, 0.0, None, |s| s * MB, None),
            ("half the speed", true, 0.0, None, |s| s * MB / 2.0, None),
            ("a crawl", true, 0.0, None, |s| s * MB / 10.0, Some(5.5)),
            ("a crawl after 20 s", true, 0.0, None, |s| s.min(20.0) * MB + s * 1e3, Some(22.5)),
            ("a late head", true, 4.0, None, |s| (s - 4.0) * MB, None),
            ("a head from before a rerun", true, -30.0, None, |s| s * MB, None),
            ("an early retry", true, 0.0, Some(0.3), |s| s * MB, None),
            ("no speed known", false, 0.0, None, |s| s * MB, Some(5.5)),
        ];
        let dir = scratch("own-speed");
        for (name, known, head, again, bytes, raced) in cases {
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.tuning.hedge_factor, ctx.tuning.hedge_min_wait, ctx.tuning.hedge_stall_wait) = (3.0, 5.0, 1.0);
            let clients = vec![vec![crate::fetch::tests::client()]];
            let mut c = coordinator(Arc::new(ctx), clients, vec![0], segments(1, 1, &dir), 1, false, false);
            let began = Instant::now();
            let after = |secs: f64| began + Duration::from_secs_f64(secs + 30.0);
            c.s.starts.lock().unwrap().set(0, after(0.0));
            c.s.watch[0].head.set(after(head)).unwrap();
            *c.s.watch[0].again.lock().unwrap() = again.map(after);
            let speeds = if known { vec![MB] } else { vec![] };
            *c.s.paces.lock().unwrap() = Paces { durations: vec![1.5], speeds, ..Default::default() };
            let found = (1..80).map(|n| f64::from(n) / 2.0).find(|&secs| {
                c.s.watch[0].got.store(bytes(secs).max(0.0) as u64, Ordering::Relaxed);
                !c.stuck(after(secs), None).is_empty()
            });
            assert_eq!(found, raced, "{name}");
        }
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
}
