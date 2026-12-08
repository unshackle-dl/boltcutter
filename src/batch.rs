//! The segment batch of requests(): a fixed or adaptive worker count, hedged tail segments and the tail boost.
//!
//! The coordinator is the drain loop of requests(). It submits segments through the submission window, asks the
//! adaptive controller for its target, splits the last big segments into ranged parts for spare workers, and races a
//! slow segment with a second request. The first racer that finishes claims the segment; the other one stops, deletes
//! its own partial and emits nothing.

use crate::fetch::{
    dev_path, download, file_len, header, probe, rename, report, Client, Ctx, Fail, Finish, Flag, Stop,
};
use crate::parts::{split_ranges, Parts};
use crate::{emit, Segment, Tuning};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
    PartFailed(usize, Fail),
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
    /// that is gone (claimed or hedged) leaves it too; a busy one (tail-boosted) stays in it.
    fn stragglers(
        &mut self,
        now: Instant,
        threshold: Duration,
        want: usize,
        gone: impl Fn(usize) -> bool,
        busy: impl Fn(usize) -> bool,
    ) -> Vec<usize> {
        let mut picked = Vec::new();
        let mut drop = Vec::new();
        for &(at, i) in &self.order {
            if picked.len() == want || now.saturating_duration_since(at) <= threshold {
                break;
            }
            if gone(i) {
                drop.push((at, i));
            } else if !busy(i) {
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
    /// The count of the done flags that are set.
    claimed: AtomicUsize,
    starts: Mutex<Starts>,
    durations: Mutex<Vec<f64>>,
    abort: Flag,
    free: Mutex<Vec<usize>>,
    tx: mpsc::UnboundedSender<End>,
}

/// One worker of the pool: the index of its client, free again when the slot drops.
struct Slot<'a> {
    shared: &'a Shared,
    index: usize,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.shared.free.lock().unwrap().push(self.index);
    }
}

/// The file a racer writes before it claims the segment: p for the first request, h for the hedge, tp for the tail
/// parts. The racer writes <this>.!dev and renames it straight to the segment, so every file in the folder that is
/// not a segment ends in .!dev, as download(in_place=True) of the Python downloader keeps it.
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
        &self.groups[self.client_of[i]][slot.index]
    }

    /// Claims segment i for the racer that finished it; true when it was claimed already.
    fn claim(&self, i: usize) -> bool {
        let was = self.done[i].set();
        if !was {
            self.claimed.fetch_add(1, Ordering::Relaxed);
        }
        was
    }

    fn finished(&self, i: usize) {
        let started = self.starts.lock().unwrap().at[i];
        if let Some(at) = started {
            self.durations.lock().unwrap().push(at.elapsed().as_secs_f64());
        }
    }

    /// download_worker(): one racer of segment i.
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
        let stop = Stop { cancel: &self.ctx.cancel, abort: Some(&self.abort), claimed: Some(&self.done[i]) };
        let claim = || self.claim(i);
        let finish = Finish { to: &seg.path, claim: &claim };
        match download(self.client(i, &slot), &self.ctx, seg, &target, None, stop, Some(finish)).await {
            Ok(Some(n)) => {
                if !hedge {
                    self.finished(i);
                }
                emit(serde_json::json!({"ev": "file", "index": seg.index, "written": n}));
                End::Wrote(n)
            }
            Ok(None) => {
                // the loser of a race: the winner holds the segment, so this partial is never resumed
                if self.done[i].is_set() {
                    let _ = fs::remove_file(dev_path(&target));
                    let _ = fs::remove_file(&target);
                }
                End::Done
            }
            Err(fail) => End::Failed(i, fail),
        }
    }

    /// tail_part_worker(): one part runner of a tail-boosted segment; the last runner to end finishes the segment.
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

    /// The probe of the tail boost: the size and the ranged parts of segment i, or None when it stays one download.
    async fn tail_plan(&self, i: usize, spare: usize) -> Option<(u64, Vec<(u64, u64)>)> {
        let seg = &self.segments[i];
        // a byte-range slice item: a part would overwrite its Range
        if seg.path.exists() || header(&seg.headers, "range").is_some() {
            return None;
        }
        let size = probe(&self.groups[self.client_of[i]][0], &self.ctx, seg).await?;
        let parts = plan_tail_parts(&self.ctx.tuning, size, spare);
        (!parts.is_empty()).then_some((size, parts))
    }
}

/// tail_boost_engages(): idle workers outnumber the segments that no worker has started.
pub fn tail_boost_engages(remaining: usize, pending: usize, target: usize) -> bool {
    let spare = target.saturating_sub(pending);
    remaining > 0 && spare >= 2 && remaining <= spare
}

/// plan_tail_parts(): the ranged parts of a tail segment, none when it is too small or fewer than two workers are idle.
pub fn plan_tail_parts(t: &Tuning, size: u64, spare: usize) -> Vec<(u64, u64)> {
    if size < t.tail_boost_min_segment_size || spare < 2 {
        return Vec::new();
    }
    split_ranges(size, Some(spare as u64), t.tail_boost_part_size)
}

/// statistics.median().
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

/// AdaptiveWorkerController: the AIMD worker target, evaluated once per tick from the bytes of finished segments.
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

    /// update(): the target, evaluated at most once per tick; a change goes out as a workers event.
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
    remaining: VecDeque<usize>,
    pending: usize,
    total_bytes: u64,
    /// Segments whose final file is in place; a claim alone does not count, since the rename after it can fail.
    wrote: usize,
    controller: Option<Controller>,
    began: Instant,
    hedged: HashSet<usize>,
    boosted: HashSet<usize>,
    skipped: HashSet<usize>,
    tails: Vec<Arc<Tail>>,
    waiting: VecDeque<Work>,
    last_hedge: Option<Instant>,
    median: (usize, f64),
    failed: bool,
}

impl Coordinator {
    fn now(&self) -> f64 {
        self.began.elapsed().as_secs_f64()
    }

    fn window(&self, target: usize) -> usize {
        target * self.s.ctx.tuning.submission_window
    }

    /// Queue work for the pool. Like the queue of a ThreadPoolExecutor, it starts in the order it was queued.
    fn queue(&mut self, work: Work) {
        self.pending += 1;
        self.waiting.push_back(work);
        self.launch();
    }

    /// Start the queued work while the pool has a free worker.
    fn launch(&mut self) {
        while !self.waiting.is_empty() {
            let Some(worker) = self.s.free.lock().unwrap().pop() else { return };
            let (s, work) = (self.s.clone(), self.waiting.pop_front().expect("checked above"));
            tokio::spawn(async move {
                let end = match work {
                    Work::Race(i, hedge) => s.race(i, hedge, worker).await,
                    Work::Part(i, tail) => s.tail_part(i, &tail, worker).await,
                };
                let _ = s.tx.send(end);
            });
        }
    }

    /// submit(): the first count segments not started yet, or with only_skipped only those the tail boost declined.
    fn submit(&mut self, count: usize, only_skipped: bool) {
        let picked: Vec<usize> = if only_skipped {
            // run() asks for this only once no more segments remain than the target
            let mut picked = Vec::new();
            self.remaining.retain(|&i| {
                let take = picked.len() < count && self.skipped.contains(&i);
                if take {
                    picked.push(i);
                }
                !take
            });
            picked
        } else {
            self.remaining.drain(..count.min(self.remaining.len())).collect()
        };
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
            End::PartFailed(i, fail) if !fail.permanent() => {
                // the segment goes back to one worker, first in line
                if self.skipped.insert(i) {
                    self.boosted.remove(&i);
                    self.remaining.push_front(i);
                }
            }
            End::Failed(i, fail) | End::PartFailed(i, fail) => self.fail(i, &fail),
        }
    }

    /// The batch fails on the first segment that gives up, as requests() does.
    fn fail(&mut self, i: usize, fail: &Fail) {
        if !self.failed {
            report(self.s.segments[i].index, fail);
            self.failed = true;
            self.s.ctx.cancel.set();
        }
    }

    fn claimed(&self) -> usize {
        self.s.claimed.load(Ordering::Relaxed)
    }

    /// maybe_tail_boost(): split the last segments no worker has started into ranged parts for the idle workers.
    async fn tail_boost(&mut self, target: usize) {
        let s = self.s.clone();
        let t = &s.ctx.tuning;
        if s.ctx.cancel.is_set() || !tail_boost_engages(self.remaining.len(), self.pending, target) {
            return;
        }
        // the finished segments predict the size of the rest: below the minimum every probe would decline
        let claimed = self.claimed() as u64;
        if claimed > 0 && self.total_bytes / claimed < t.tail_boost_min_segment_size {
            self.skipped.extend(self.remaining.iter().copied());
            return;
        }
        let mut boosted = 0;
        for i in self.remaining.clone() {
            if boosted >= t.tail_boost_max_per_cycle {
                break;
            }
            let spare = target.saturating_sub(self.pending);
            if spare < 2 {
                break;
            }
            if self.boosted.contains(&i) || self.skipped.contains(&i) {
                continue;
            }
            let Some((size, ranges)) = s.tail_plan(i, spare).await else {
                self.skipped.insert(i);
                continue;
            };
            let parts = match Parts::create(dev_path(&racer_path(&s.segments[i].path, "tp")), size, ranges) {
                Ok(parts) => parts,
                Err(fail) => {
                    self.fail(i, &fail);
                    return;
                }
            };
            self.remaining.retain(|&r| r != i);
            s.starts.lock().unwrap().set(i, Instant::now());
            self.boosted.insert(i);
            let runners = parts.count();
            let tail = Arc::new(Tail { parts, left: AtomicUsize::new(runners) });
            self.tails.push(tail.clone());
            for _ in 0..runners {
                self.queue(Work::Part(i, tail.clone()));
            }
            boosted += 1;
        }
    }

    /// Race each segment stuck past max(HEDGE_FACTOR x median duration, HEDGE_MIN_WAIT) with a second request.
    fn hedge(&mut self, target: usize) {
        let t = &self.s.ctx.tuning;
        let due = self.last_hedge.is_none_or(|at| at.elapsed() > Duration::from_millis(500));
        if self.pending >= target || self.s.ctx.grants.is_some() || !due || self.s.ctx.cancel.is_set() {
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
        self.last_hedge = Some(Instant::now());
        let threshold = Duration::from_secs_f64((t.hedge_factor * self.median.1).max(t.hedge_min_wait));
        let stuck = self.s.starts.lock().unwrap().stragglers(
            Instant::now(),
            threshold,
            target - self.pending,
            |i| self.s.done[i].is_set() || self.hedged.contains(&i),
            |i| self.boosted.contains(&i),
        );
        for i in stuck {
            self.hedged.insert(i);
            self.queue(Work::Race(i, true));
        }
    }

    async fn run(&mut self) -> bool {
        let n = self.s.segments.len();
        let start = match &mut self.controller {
            Some(c) => c.update(0.0, n),
            None => self.window(self.workers),
        };
        self.submit(start, false);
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
            let mut target = self.workers;
            let now = self.now();
            let errors = self.s.ctx.errors.swap(0, Ordering::Relaxed);
            let work = self.pending + self.remaining.len();
            if let Some(c) = &mut self.controller {
                c.record_errors(errors);
                target = c.update(now, work);
                self.tail_boost(target).await;
                let window = self.window(target);
                if self.pending < window {
                    if !self.remaining.is_empty() && self.remaining.len() <= target {
                        self.submit(target.saturating_sub(self.pending), true);
                    } else {
                        self.submit(window - self.pending, false);
                    }
                }
            } else if self.pending < self.window(self.workers) {
                self.submit(self.window(self.workers) - self.pending, false);
            }
            self.hedge(target);
            if self.wrote == n {
                break;
            }
            if let Ok(end) = tokio::time::timeout(Duration::from_millis(100), self.rx.recv()).await {
                first = end;
            }
        }
        // stops the losers and the parts still running; each deletes its own partial
        self.s.abort.set();
        for tail in &self.tails {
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

/// Runs the batch with workers clients per group; true when every segment downloaded.
pub async fn run(
    ctx: Arc<Ctx>,
    groups: Vec<Vec<Client>>,
    client_of: Vec<usize>,
    segments: Vec<Segment>,
    workers: usize,
    adaptive: bool,
) -> bool {
    let n = segments.len();
    let (tx, rx) = mpsc::unbounded_channel();
    let controller = adaptive.then(|| Controller::new(&ctx.tuning, workers, workers));
    let s = Arc::new(Shared {
        ctx,
        groups,
        client_of,
        segments,
        done: (0..n).map(|_| Flag::default()).collect(),
        claimed: AtomicUsize::new(0),
        starts: Mutex::new(Starts { at: vec![None; n], order: BTreeSet::new() }),
        durations: Mutex::new(Vec::new()),
        abort: Flag::default(),
        free: Mutex::new((0..workers).rev().collect()),
        tx,
    });
    let mut coordinator = Coordinator {
        s,
        rx,
        workers,
        remaining: (0..n).collect(),
        pending: 0,
        total_bytes: 0,
        wrote: 0,
        controller,
        began: Instant::now(),
        hedged: HashSet::new(),
        boosted: HashSet::new(),
        skipped: HashSet::new(),
        tails: Vec::new(),
        waiting: VecDeque::new(),
        last_hedge: None,
        median: (0, 0.0),
        failed: false,
    };
    coordinator.run().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::tuning;

    /// A loopback server that answers every request with the 4 bytes "data".
    fn serving() -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
                });
            }
        });
        port
    }

    // a trailing slash fails the rename with ENOTDIR after the claim; Windows drops the slash
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_batch_whose_last_rename_fails_after_its_claim_never_ends_ok() {
        let port = serving();
        let (n, workers) = (8, 8);
        let client = Client { http: wreq::Client::new(), level: 0, checked: Arc::default() };
        for round in 0..200 {
            let dir = crate::tests::scratch(&format!("rename-{round}"));
            let segments = (0..n)
                .map(|i| {
                    let mut path = dir.join(format!("{i}.mp4")).into_os_string();
                    if i == n - 1 {
                        path.push("/");
                    }
                    Segment {
                        index: i,
                        url: format!("http://127.0.0.1:{port}/{i}"),
                        path: path.into(),
                        headers: Vec::new(),
                        proxy: None,
                        ciphers: None,
                    }
                })
                .collect();
            let ctx = Arc::new(crate::fetch::tests::ctx());
            let ok = run(ctx, vec![vec![client.clone(); workers]], vec![0; n], segments, workers, false).await;
            assert!(!ok, "round {round} ended ok with a segment missing");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn the_tail_boost_engages_when_idle_workers_outnumber_the_remaining_segments() {
        assert!(tail_boost_engages(2, 2, 4));
        assert!(!tail_boost_engages(3, 2, 4));
        assert!(!tail_boost_engages(1, 3, 4));
        assert!(!tail_boost_engages(0, 0, 4));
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
        let picked = starts.stragglers(now, threshold, 9, |i| i == 0, |i| i == 1);
        assert_eq!(picked, vec![2, 3]);
        let left: Vec<usize> = starts.order.iter().map(|&(_, i)| i).collect();
        assert_eq!(left, vec![1, 4, 5]);
        assert_eq!(starts.stragglers(now + Duration::from_secs(9), threshold, 1, |_| false, |_| false), vec![1]);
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
