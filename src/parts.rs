//! The ranged parts of one file. A single URL and the tail boost of a batch both download theirs with one runner.

use crate::fetch::{download, retry_delay};
use crate::job::{lock, retry_event, Fail, Segment, Stop};
use crate::part_file::{Part, Parts, Piece, Racer};
use crate::request::{Client, Ctx};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// How often a runner with no part left looks for a part to race, in seconds.
const RACE_CHECK: f64 = 0.1;

/// The most racers one part has, one after the other, so that a host that answers nothing gets no storm of connections.
const PART_RACES: usize = 3;

/// A failed part, and whether it was the first to fail.
pub struct PartFail {
    pub fail: Fail,
    pub first: bool,
}

impl Parts {
    pub fn count(&self) -> usize {
        self.parts.len()
    }

    /// The bytes from the start of the file with no gap: the complete parts and the front of the first open one.
    /// Only once every runner ended: until then a front still grows.
    pub fn whole(&self) -> u64 {
        let gap = self.parts.iter().find(|p| !p.done.is_set());
        gap.map_or(self.size, |p| *lock(&p.front))
    }

    /// Downloads the next waiting part until none is left, then, with wait, races slow parts while one is open; a stop
    /// ends it, and a failed part aborts the other runners. A batch races its parts on workers of its own. With wait, a
    /// runner that the server refuses gives its part back and pauses, and ends after max_attempts tries in a row.
    pub async fn run(&self, client: &Client, ctx: &Ctx, seg: &Segment, wait: bool) -> Result<(), PartFail> {
        let (mut tried, mut holds) = (0, false);
        while !ctx.cancel.is_set() && !self.abort.is_set() {
            let next = match self.next(wait, holds) {
                Some(i) => Some((i, false)),
                None if wait => self.idle(ctx).await,
                None => None,
            };
            let Some((i, race)) = next else { break };
            let refused = self.take(i, race, tried, client, ctx, seg).await?;
            holds = wait && !race && refused.is_none();
            let Some(fail) = refused else {
                tried = if race { tried } else { 0 };
                continue;
            };
            tried = fail.given_back;
            let limit = ctx.tuning.max_attempts;
            if tried >= limit {
                break;
            }
            // no sequential download follows a part given back, so only the first try obeys a short Retry-After
            let delay = retry_delay(&ctx.tuning, &fail, tried, tried == 1);
            retry_event(seg.index, &self.path, false, &fail, delay, [tried, limit, tried, 0]);
            let stop = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: Some(&self.complete) };
            if stop.nap(delay).await {
                break;
            }
        }
        Ok(())
    }

    /// Takes the next waiting part, which counts as held with hold. With ended, the runner ended the part it held.
    fn next(&self, hold: bool, ended: bool) -> Option<usize> {
        let mut queue = lock(&self.queue);
        queue.held -= usize::from(ended);
        let i = queue.waiting.pop_front()?;
        queue.held += usize::from(hold);
        let part = &self.parts[i];
        *lock(&part.began) = Some((Instant::now(), part.seen.load(Ordering::Relaxed)));
        Some(i)
    }

    /// Downloads part i, or races it from its front until slowest() puts another racer in its place. A failed race
    /// fails nothing while the first runner goes on, and a first runner that fails leaves the part to its racer: the
    /// part fails only when no runner of it is left. A runner that finds the part written to its end completes it. Gives
    /// the refusal after which the runner gave the part back.
    pub async fn take(
        &self,
        i: usize,
        race: bool,
        tried: u32,
        client: &Client,
        ctx: &Ctx,
        seg: &Segment,
    ) -> Result<Option<Fail>, PartFail> {
        let part = &self.parts[i];
        let replaced = if race { lock(&part.race).as_ref().map(|r| r.stop.clone()) } else { None };
        let from = *lock(&part.front);
        let mut failed = None;
        if from > part.range.1 {
            self.finish(part);
        } else if !race || replaced.is_some() {
            let stop = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: Some(&part.done) };
            let piece = Piece { parts: self, i, from, race, tried };
            let fetch = download(client, ctx, seg, &self.path, Some(piece), stop, None);
            let fetched = match &replaced {
                Some(replaced) => tokio::select! {
                    got = fetch => got,
                    () = replaced.wait() => Ok(None),
                },
                None => fetch.await,
            };
            match fetched {
                Ok(Some(_)) => self.finish(part),
                Ok(None) => {}
                Err(fail) if fail.given_back > 0 => return Ok(Some(fail)),
                Err(fail) => failed = Some(fail),
            }
        }
        let mut racer = lock(&part.race);
        let own = replaced.is_some_and(|own| racer.as_ref().is_some_and(|r| Arc::ptr_eq(&r.stop, &own)));
        if own {
            *racer = None;
        }
        let Some(fail) = failed.filter(|_| !part.done.is_set()) else { return Ok(None) };
        if race && !(own && part.left.load(Ordering::SeqCst)) {
            self.refused.store(true, Ordering::SeqCst);
            return Ok(None);
        }
        if !race && racer.is_some() && !fail.fatal() {
            part.left.store(true, Ordering::SeqCst);
            return Ok(None);
        }
        Err(PartFail { first: !self.abort.set(), fail })
    }

    fn finish(&self, part: &Part) {
        if part.done.set() {
            return;
        }
        // an earlier runner may have got all of a part that it gave back
        if let Some((at, seen)) = lock(&part.began).filter(|&(_, seen)| seen <= part.range.1) {
            lock(&self.speeds).push((part.range.1 - seen + 1) as f64 / at.elapsed().as_secs_f64());
        }
        if self.open.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.complete.set();
        }
    }

    /// The part this runner races, with true, or one that another runner gave back, with false. None when it is not
    /// needed: no part is open, a stop, a speed limit, a failed race, or more runners wait than there are parts to race.
    async fn idle(&self, ctx: &Ctx) -> Option<(usize, bool)> {
        let wait = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: Some(&self.complete) };
        self.idle.fetch_add(1, Ordering::SeqCst);
        while !wait.now() && ctx.grants.is_none() && !self.refused.load(Ordering::SeqCst) {
            // a part keeps a runner for its next racer while its racer runs, so a racer that hangs can give way
            let open: usize = self
                .parts
                .iter()
                .filter(|p| !p.done.is_set())
                .map(|p| (PART_RACES - p.races.load(Ordering::SeqCst)).min(2))
                .sum();
            let waiting = self.idle.load(Ordering::SeqCst);
            let leave = waiting > open;
            if leave && self.idle.compare_exchange(waiting, waiting - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return None;
            }
            let picked =
                self.next(true, false).map(|i| (i, false)).or_else(|| Some((self.slowest(ctx, || true)?, true)));
            if picked.is_some() || wait.nap(RACE_CHECK).await {
                self.idle.fetch_sub(1, Ordering::SeqCst);
                return picked;
            }
        }
        self.idle.fetch_sub(1, Ordering::SeqCst);
        None
    }

    /// The slowest open part, once no part waits and it has run hedge_stall_wait at less than the median speed of the
    /// complete parts over hedge_factor; a crawl counts, not only silence. A racer is judged the same way from its own
    /// start, with a wait that doubles for each racer after the first, and gives way to a new one, PART_RACES at most.
    /// None under a speed limit, after a failed race or a stop, or when reserve() gets no runner for the racer: a racer
    /// in the slot always runs, so a first runner that gives up can leave its part to it.
    pub fn slowest(&self, ctx: &Ctx, reserve: impl FnOnce() -> bool) -> Option<usize> {
        let t = &ctx.tuning;
        let queued = !lock(&self.queue).waiting.is_empty();
        let stopped = ctx.cancel.is_set() || self.abort.is_set() || self.complete.is_set();
        if queued || stopped || ctx.grants.is_some() || self.refused.load(Ordering::SeqCst) {
            return None;
        }
        let typical = {
            let speeds = lock(&self.speeds);
            if speeds.is_empty() {
                return None;
            }
            median(&speeds)
        };
        let _one = lock(&self.picking);
        let now = Instant::now();
        let (i, _) = self
            .parts
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.done.is_set())
            .filter_map(|(i, p)| {
                let races = p.races.load(Ordering::SeqCst);
                let (since, from, wait) = match lock(&p.race).as_ref() {
                    None if races == 0 => {
                        let (at, seen) = (*lock(&p.began))?;
                        (at, seen, t.hedge_stall_wait)
                    }
                    Some(r) if races < PART_RACES => (r.began, r.seen, t.hedge_stall_wait * (1 << (races - 1)) as f64),
                    _ => return None,
                };
                let secs = now.saturating_duration_since(since).as_secs_f64();
                let speed = (p.seen.load(Ordering::Relaxed) - from) as f64 / secs;
                // a server slow to answer each request makes every part take long, not only this one
                let typical_secs = (p.range.1 - p.range.0 + 1) as f64 / typical;
                let wait = wait.max(t.hedge_factor * typical_secs);
                (secs >= wait && speed * t.hedge_factor < typical).then_some((i, speed))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .filter(|_| reserve())?;
        let part = &self.parts[i];
        let racer = Racer { began: now, seen: part.seen.load(Ordering::Relaxed), stop: Arc::default() };
        if let Some(old) = lock(&part.race).replace(racer) {
            old.stop.set();
        }
        part.races.fetch_add(1, Ordering::SeqCst);
        Some(i)
    }
}

/// The middle value, or the mean of the two middle values.
pub(crate) fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        f64::midpoint(sorted[mid - 1], sorted[mid])
    }
}

/// [0, size) as inclusive ranges of about target bytes each, at most max_parts of them when given,
/// with no gap or overlap.
pub fn split_ranges(size: u64, max_parts: Option<u64>, target: u64) -> Vec<(u64, u64)> {
    if size == 0 {
        return Vec::new();
    }
    let mut count = size.div_ceil(target.max(1)).max(1);
    if let Some(max) = max_parts {
        count = count.min(max).max(1);
    }
    let part = size.div_ceil(count);
    (0..count).map(|i| (i * part, (size - 1).min((i + 1).saturating_mul(part) - 1))).filter(|(s, e)| s <= e).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::job::tests::body;
    use std::fs;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// How the origin answers one request.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum Serve {
        Fast,
        /// The first bytes at once, then 4 KiB each 100 ms.
        Crawl(u64),
        Refuse(u16),
        /// Another version of the file of the same length, with another ETag.
        Changed,
        /// The same file with another ETag.
        Retagged,
        /// Another version of the file, one byte longer, with the same ETag.
        Longer,
        /// The first bytes, then the end of the connection.
        Cut(u64),
        /// A range of at most the first count of bytes, with no Content-Length, and the end of the connection after the
        /// second count of them.
        Capped(u64, u64),
        /// No answer at all on a connection it accepts.
        Hang,
        /// The end of the connection in place of an answer.
        Close,
        /// The head after 1.5 s, then the body at once.
        Late,
        /// This status line and these headers, then the whole file.
        Raw(&'static str),
    }

    /// The file that an origin of body answers from.
    pub(crate) fn version(body: &Arc<Vec<u8>>, answer: Serve) -> Arc<Vec<u8>> {
        match answer {
            Serve::Changed => Arc::new(body.iter().map(|b| !b).collect()),
            Serve::Longer => Arc::new(body.iter().map(|b| !b).chain([0]).collect()),
            _ => body.clone(),
        }
    }

    /// Serves the first request for the part from start to end once a racer asks for it, with a 503, and each racer
    /// with a crawl after the given bytes.
    pub(crate) fn handoff(start: u64, end: u64, crawl: u64) -> impl Fn(Option<u64>, usize) -> Serve + Send + Sync {
        let raced = AtomicBool::new(false);
        move |at, nth| match at {
            Some(s) if s == start && nth == 0 => {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !raced.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Serve::Refuse(503)
            }
            Some(s) if (start..end).contains(&s) => {
                raced.store(true, Ordering::SeqCst);
                Serve::Crawl(crawl)
            }
            _ => Serve::Fast,
        }
    }

    /// A loopback origin of body that takes ranges and sends an ETag, one request per connection. plan(start, nth)
    /// answers the nth request (from 0) whose range starts at start, None for a request with no range. Gives the port
    /// and the range start of each request.
    pub(crate) fn origin(
        body: Arc<Vec<u8>>,
        plan: impl Fn(Option<u64>, usize) -> Serve + Send + Sync + 'static,
    ) -> (u16, Arc<Mutex<Vec<Option<u64>>>>) {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, log) = (Arc::new(Mutex::new(Vec::new())), Arc::new(plan));
        let starts = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, body, seen, plan) = (stream.unwrap(), body.clone(), seen.clone(), log.clone());
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    // a request that is dropped while it connects leaves a connection with no request on it
                    if n == 0 {
                        return;
                    }
                    let request = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                    let range = request.lines().find_map(|l| l.strip_prefix("range: bytes=")).map(|r| {
                        let (a, b) = r.trim().split_once('-').unwrap();
                        (a.parse::<u64>().unwrap(), b.parse::<u64>().ok())
                    });
                    let start = range.map(|r| r.0);
                    let nth = {
                        let mut seen = seen.lock().unwrap();
                        seen.push(start);
                        seen.iter().filter(|&&s| s == start).count() - 1
                    };
                    let answer = plan(start, nth);
                    let body = version(&body, answer);
                    let size = body.len() as u64;
                    let (from, to) = range.map_or((0, size - 1), |(a, b)| (a, b.unwrap_or(size - 1).min(size - 1)));
                    let to = if let Serve::Capped(cap, _) = answer { (to + 1).min(from + cap) - 1 } else { to };
                    match answer {
                        Serve::Hang => return std::thread::sleep(Duration::from_secs(60)),
                        Serve::Close => return,
                        Serve::Late => std::thread::sleep(Duration::from_millis(1500)),
                        _ => {}
                    }
                    let etag = if matches!(answer, Serve::Changed | Serve::Retagged) { "\"v2\"" } else { "\"v1\"" };
                    let head = match answer {
                        Serve::Raw(head) => format!("HTTP/1.1 {head}\r\nConnection: close\r\n\r\n"),
                        Serve::Refuse(code) => format!(
                            "HTTP/1.1 {code} X\r\nContent-Range: bytes */{size}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        _ if range.is_none() => format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
                        ),
                        Serve::Capped(..) => format!(
                            "HTTP/1.1 206 X\r\nContent-Range: bytes {from}-{to}/{size}\r\nConnection: close\r\n\r\n"
                        ),
                        _ => format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nContent-Range: bytes {from}-{to}/{size}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            to - from + 1
                        ),
                    };
                    if stream.write_all(head.as_bytes()).is_err() || matches!(answer, Serve::Refuse(_)) {
                        return;
                    }
                    let data = if matches!(answer, Serve::Raw(_)) { &body } else { &body[from as usize..=to as usize] };
                    let fast = match answer {
                        Serve::Crawl(after) | Serve::Cut(after) | Serve::Capped(_, after) => {
                            (after as usize).min(data.len())
                        }
                        _ => data.len(),
                    };
                    if stream.write_all(&data[..fast]).is_err() || matches!(answer, Serve::Cut(_) | Serve::Capped(..)) {
                        return;
                    }
                    for piece in data[fast..].chunks(4096) {
                        std::thread::sleep(Duration::from_millis(100));
                        if stream.write_all(piece).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, starts)
    }

    /// Runs the parts of body, of part bytes each, from an origin that answers by plan, with the given runners on
    /// clients of their own. Gives whether every part arrived, the file, the range starts of the requests, the bytes
    /// counted and the ctx.
    async fn race(
        data: Arc<Vec<u8>>,
        part: u64,
        runners: usize,
        tune: impl FnOnce(&mut Ctx),
        plan: impl Fn(Option<u64>, usize) -> Serve + Send + Sync + 'static,
    ) -> (bool, Vec<u8>, Vec<Option<u64>>, Arc<Ctx>) {
        let (port, starts) = origin(data.clone(), plan);
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.hedge_stall_wait = 0.2;
        tune(&mut ctx);
        let ctx = Arc::new(ctx);
        let dir = crate::job::tests::scratch(&format!("race-{port}"));
        let path = dir.join("file");
        let seg = Arc::new(Segment {
            index: 0,
            url: format!("http://127.0.0.1:{port}/file"),
            path: path.clone(),
            headers: Vec::new(),
            proxy: None,
        });
        let size = data.len() as u64;
        let parts = Parts::create(path.clone(), size, split_ranges(size, None, part), runners, &ctx.tuning);
        let parts = Arc::new(parts.map_err(|f| f.message).unwrap());
        let tasks: Vec<_> = (0..runners)
            .map(|_| {
                let (ctx, seg, parts, client) =
                    (ctx.clone(), seg.clone(), parts.clone(), crate::fetch::tests::client());
                tokio::spawn(async move { parts.run(&client, &ctx, &seg, true).await.map_err(|f| f.first) })
            })
            .collect();
        let (mut ok, mut firsts) = (true, 0);
        for task in tasks {
            let ran = tokio::time::timeout(Duration::from_secs(10), task).await.unwrap().unwrap();
            ok &= ran.is_ok();
            firsts += usize::from(ran == Err(true));
        }
        let whole = parts.whole() == size;
        assert_eq!(firsts, usize::from(!whole), "a part neither complete nor failed once");
        ok &= whole;
        drop(parts);
        let starts = starts.lock().unwrap().clone();
        (ok, fs::read(&path).unwrap(), starts, ctx)
    }

    /// The range starts of the races: the requests after the first one of each part.
    fn races(starts: &[Option<u64>], part: u64) -> Vec<u64> {
        let mut first = std::collections::HashSet::new();
        starts.iter().flatten().copied().filter(|&s| s % part != 0 || !first.insert(s)).collect()
    }

    /// A host that refuses the race, or answers it from another version of the file, fails nothing: the first runner
    /// completes its part, no byte counts twice, no failure counts, and no other race starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_race_leaves_the_part_to_its_first_runner_and_starts_no_other() {
        let part = 256u64 << 10;
        let refusals = [403, 416, 429, 503, 200].map(Serve::Refuse);
        for answer in refusals.into_iter().chain([Serve::Changed, Serve::Longer]) {
            let data = body(4 * part as usize);
            let plan = move |start: Option<u64>, nth| match start {
                Some(s) if s == part && nth == 0 => Serve::Crawl(part - (32 << 10)),
                // a writer with a buffer has written none of the crawl, so the race starts at the part
                Some(s) if s == part || s % part != 0 => answer,
                _ => Serve::Fast,
            };
            let (ok, file, starts, ctx) = race(data.clone(), part, 4, |_| {}, plan).await;
            assert!(ok, "{answer:?}: {starts:?}");
            assert!(file == *data, "{answer:?}: wrong bytes");
            assert_eq!(races(&starts, part).len(), 1, "{answer:?}: {starts:?}");
            assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64, "{answer:?}");
            assert_eq!(ctx.errors.load(Ordering::Relaxed), 0, "{answer:?}");
        }
    }

    /// A race asks only for the bytes after those the crawling runner got, and starts only once no part waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_race_starts_once_no_part_waits_and_asks_for_the_bytes_left() {
        let part = 512u64 << 10;
        let data = body(6 * part as usize);
        let plan = move |start: Option<u64>, nth| match start {
            Some(0) if nth == 0 => Serve::Crawl(320 << 10),
            _ => Serve::Fast,
        };
        let shared = |ctx: &mut Ctx| ctx.tuning.shared_writer_min_runners = 1;
        let (ok, file, starts, ctx) = race(data.clone(), part, 2, shared, plan).await;
        assert!(ok && file == *data, "{starts:?}");
        let raced = races(&starts, part);
        assert_eq!(raced.len(), 1, "{starts:?}");
        // a writer with a buffer has written 256 KiB of the 320 the runner got
        assert!(raced[0] >= 256 << 10, "{starts:?}");
        assert_eq!(starts.last(), Some(&Some(raced[0])), "a race started while parts waited: {starts:?}");
        assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64);
    }

    /// The first runner of a part gets no answer at all, and its first racer gets none or crawls: the racer is judged
    /// by its speed as a runner is, and a second racer on another connection completes the part.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_racer_that_gets_no_answer_or_crawls_gives_way_to_another() {
        let part = 256u64 << 10;
        let data = body(4 * part as usize);
        for racer in [Serve::Hang, Serve::Crawl(0)] {
            let plan = move |start: Option<u64>, nth| match (start == Some(part), nth) {
                (true, 0) => Serve::Hang,
                (true, 1) => racer,
                _ => Serve::Fast,
            };
            let began = Instant::now();
            let (ok, file, starts, ctx) = race(data.clone(), part, 4, |_| {}, plan).await;
            assert!(ok && file == *data, "{racer:?}: {starts:?}");
            assert!(began.elapsed().as_secs_f64() < 3.0, "{racer:?}: {:?}", began.elapsed());
            assert_eq!(races(&starts, part).len(), 2, "{racer:?}: {starts:?}");
            assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64, "{racer:?}");
        }
    }

    /// A part that no request gets an answer for has at most PART_RACES racers, one after the other. Its first runner
    /// gives up and leaves the part to the last racer, and the part fails once when that racer gives up too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_part_that_gets_no_answer_has_a_bounded_count_of_racers() {
        let part = 64u64 << 10;
        let data = body(4 * part as usize);
        let plan = move |start: Option<u64>, _| if start == Some(part) { Serve::Hang } else { Serve::Fast };
        let short = |ctx: &mut Ctx| {
            (ctx.tuning.connect_timeout, ctx.tuning.read_timeout, ctx.tuning.max_attempts) = (1.0, 2.0, 1);
        };
        let (ok, _, starts, _) = race(data.clone(), part, 4, short, plan).await;
        assert!(!ok);
        assert_eq!(races(&starts, part).len(), PART_RACES, "{starts:?}");
    }

    /// The first runner of a part gives up while its racer streams: the racer completes the part and the file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_first_runner_that_gives_up_leaves_its_part_to_its_racer() {
        let part = 128u64 << 10;
        let data = body(4 * part as usize);
        let once = |ctx: &mut Ctx| ctx.tuning.max_attempts = 1;
        let (ok, file, starts, ctx) = race(data.clone(), part, 4, once, handoff(part, 2 * part, 0)).await;
        assert!(ok && file == *data, "{starts:?}");
        assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64);
    }

    /// A server that takes one request at a time refuses the runners above it: each gives its part back, waits, asks
    /// again and ends after max_attempts, and the runner that the server takes downloads their parts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_runner_that_the_server_refuses_leaves_its_part_to_the_others() {
        let part = 64u64 << 10;
        let data = body(8 * part as usize);
        for code in [403, 429, 503] {
            let began = Instant::now();
            // the part at 0 takes 1.2 s
            let plan = move |start: Option<u64>, _| match start {
                Some(0) => Serve::Crawl(16 << 10),
                _ if began.elapsed() < Duration::from_millis(800) => Serve::Refuse(code),
                _ => Serve::Fast,
            };
            let few = |ctx: &mut Ctx| (ctx.tuning.max_attempts, ctx.tuning.retry_wait) = (2, 0.01);
            let (ok, file, starts, ctx) = race(data.clone(), part, 4, few, plan).await;
            assert!(ok && file == *data, "{code}: {starts:?}");
            assert_eq!(starts.len(), 3 * 2 + 8, "{code}: {starts:?}");
            assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64, "{code}");
        }
    }

    /// A server that refuses every part fails the file, and each runner sends max_attempts requests at most, on whichever
    /// part: the last runner that holds a part gives none back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_server_that_refuses_every_part_fails_the_file() {
        let part = 64u64 << 10;
        for _ in 0..10 {
            let few = |ctx: &mut Ctx| (ctx.tuning.max_attempts, ctx.tuning.retry_wait) = (5, 0.01);
            let (ok, _, starts, _) = race(body(4 * part as usize), part, 4, few, |_, _| Serve::Refuse(403)).await;
            assert!(!ok && starts.len() <= 4 * 5, "{starts:?}");
        }
    }

    /// A part that a refusal ends in its middle goes on from there on another runner.
    #[tokio::test]
    async fn a_part_given_back_goes_on_from_its_front() {
        let (port, starts) = origin(body(20), |start, _| match start {
            Some(10) => Serve::Cut(5),
            Some(15) => Serve::Refuse(403),
            _ => Serve::Fast,
        });
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.retry_wait = 0.0;
        let (_dir, seg, parts) = twenty(&ctx, "given-back", &format!("http://127.0.0.1:{port}/file"));
        assert_eq!((parts.next(true, false), parts.next(true, false)), (Some(0), Some(1)));
        let refused = parts.take(1, false, 0, &crate::fetch::tests::client(), &ctx, &seg).await.ok().flatten();
        assert_eq!(refused.unwrap().status, Some(403));
        assert_eq!((lock(&parts.queue).held, *lock(&parts.parts[1].front)), (1, 15));
        assert_eq!((parts.next(true, false), *starts.lock().unwrap() == [Some(10), Some(15)]), (Some(1), true));
        *lock(&parts.parts[1].began) = Some((Instant::now() - Duration::from_secs(5), 15));
        parts.finish(&parts.parts[1]);
        let speed = lock(&parts.speeds)[0];
        assert!((0.9..=1.0).contains(&speed), "{speed}: the 5 bytes of the earlier runner count");
    }

    /// An answer whose complete length is not the size of the file is refused for every part, and one with another
    /// ETag only for a racer; an unknown length is no refusal.
    #[test]
    fn a_part_answer_of_another_length_is_refused_and_of_another_etag_only_for_a_racer() {
        let ctx = crate::fetch::tests::ctx();
        let (_dir, _, parts) = twenty(&ctx, "same", "");
        let piece = |race| Piece { parts: &parts, i: 1, from: 10, race, tried: 0 };
        assert!(!piece(false).same(Some("v0"), Some(21)), "an answer of another length was taken");
        assert!(piece(true).same(Some("v1"), Some(20)), "a refused answer set the ETag");
        assert!(piece(false).same(Some("v2"), Some(20)));
        assert!(piece(false).same(Some("v2"), None));
        assert!(piece(true).same(Some("v1"), None));
        assert!(!piece(true).same(Some("v1"), Some(19)));
        assert!(!piece(true).same(Some("v2"), Some(20)));
    }

    /// Parts that are all as slow as each other start no race, nor does a crawl under a speed limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_equally_slow_line_or_a_speed_limit_starts_no_race() {
        let part = 32u64 << 10;
        let data = body(4 * part as usize);
        let (ok, file, starts, _) = race(data.clone(), part, 4, |_| {}, |_, _| Serve::Crawl(0)).await;
        assert!(ok && file == *data, "{starts:?}");
        assert!(races(&starts, part).is_empty(), "{starts:?}");
        let limited = |ctx: &mut Ctx| {
            let grants = crate::job::Grants::new(1 << 20);
            grants.give(u64::MAX / 2);
            ctx.grants = Some(grants);
        };
        let plan = move |start: Option<u64>, _| if start == Some(part) { Serve::Crawl(0) } else { Serve::Fast };
        let (ok, file, starts, _) = race(data.clone(), part, 4, limited, plan).await;
        assert!(ok && file == *data, "{starts:?}");
        assert!(races(&starts, part).is_empty(), "{starts:?}");
    }

    /// Of the runners with no part left, two wait for each part to race, one for its racer and one for the racer that
    /// may take its place: the others free their worker.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_as_many_runners_wait_as_there_are_parts_to_race() {
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.hedge_stall_wait = 60.0;
        let dir = crate::job::tests::scratch("idle");
        let parts = Parts::create(dir.join("file"), 20, split_ranges(20, None, 10), 3, &ctx.tuning)
            .map_err(|f| f.message)
            .unwrap();
        lock(&parts.queue).waiting.clear();
        *lock(&parts.parts[0].began) = Some((Instant::now(), 0));
        *lock(&parts.parts[1].began) = Some((Instant::now(), 10));
        parts.finish(&parts.parts[1]);
        let left = AtomicUsize::new(0);
        let wait = || async {
            let picked = parts.idle(&ctx).await;
            left.fetch_add(1, Ordering::SeqCst);
            picked
        };
        let check = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(left.load(Ordering::SeqCst), 1, "the runners that are not needed went on waiting");
            parts.finish(&parts.parts[0]);
        };
        let (a, b, c, ()) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(wait(), wait(), wait(), check) })
                .await
                .unwrap();
        assert_eq!((a, b, c), (None, None, None));
        assert_eq!(parts.idle.load(Ordering::SeqCst), 0);
    }

    /// A cancel ends the runners that wait for a part to race at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_cancel_ends_the_runners_that_wait_to_race() {
        let part = 1u64 << 20;
        let data = body(4 * part as usize);
        let plan = move |start: Option<u64>, _| if start == Some(0) { Serve::Crawl(0) } else { Serve::Fast };
        let began = std::time::Instant::now();
        let cancel = |ctx: &mut Ctx| ctx.tuning.hedge_stall_wait = 60.0;
        let (port, _) = origin(data.clone(), plan);
        let mut ctx = crate::fetch::tests::ctx();
        cancel(&mut ctx);
        let ctx = Arc::new(ctx);
        let dir = crate::job::tests::scratch("race-cancel");
        let seg = Segment {
            index: 0,
            url: format!("http://127.0.0.1:{port}/file"),
            path: dir.join("file"),
            headers: Vec::new(),
            proxy: None,
        };
        let size = data.len() as u64;
        let parts = Parts::create(seg.path.clone(), size, split_ranges(size, None, part), 4, &ctx.tuning)
            .map_err(|f| f.message)
            .unwrap();
        let client = crate::fetch::tests::client();
        let stopper = ctx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            stopper.cancel.set();
        });
        let run = || parts.run(&client, &ctx, &seg, true);
        let (a, b, c, d) = tokio::join!(run(), run(), run(), run());
        assert!(a.is_ok() && b.is_ok() && c.is_ok() && d.is_ok());
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
    }

    #[test]
    fn split_ranges_covers_the_file_without_gaps() {
        assert_eq!(split_ranges(10, None, 4), vec![(0, 3), (4, 7), (8, 9)]);
        assert_eq!(split_ranges(9, None, 3), vec![(0, 2), (3, 5), (6, 8)]);
        assert_eq!(split_ranges(5, None, 100), vec![(0, 4)]);
        assert_eq!(split_ranges(0, None, 4), vec![]);
        assert_eq!(split_ranges(10, Some(2), 3), vec![(0, 4), (5, 9)]);
        assert_eq!(split_ranges(u64::MAX, Some(2), 1).last(), Some(&(u64::MAX.div_ceil(2), u64::MAX - 1)));
    }

    #[test]
    fn median_matches_statistics_median() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
    }

    /// A racer that gets no runner is not put in the slot, so the first runner that gives up fails its part; one
    /// that gets a runner takes the part over.
    #[tokio::test]
    async fn a_first_runner_leaves_its_part_only_to_a_racer_with_a_runner() {
        let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut ctx = crate::fetch::tests::ctx();
        (ctx.tuning.outage_attempts, ctx.tuning.hedge_stall_wait) = (1, 0.0);
        let client = crate::fetch::tests::client();
        for reserved in [false, true] {
            let (_dir, seg, parts) =
                twenty(&ctx, &format!("reserve-{reserved}"), &format!("http://127.0.0.1:{refused}/f"));
            lock(&parts.queue).waiting.clear();
            *lock(&parts.parts[0].began) = Some((Instant::now(), 0));
            parts.finish(&parts.parts[0]);
            *lock(&parts.parts[1].began) = Some((Instant::now() - Duration::from_secs(60), 10));
            assert_eq!(parts.slowest(&ctx, || reserved), reserved.then_some(1));
            let taken = parts.take(1, false, 0, &client, &ctx, &seg).await;
            assert_eq!(taken.is_ok(), reserved, "reserved {reserved}");
            assert_eq!(parts.abort.is_set(), !reserved, "reserved {reserved}");
        }
    }

    /// Two parts of 10 bytes at url, in a scratch folder that lives as long as the first value.
    fn twenty(ctx: &Ctx, name: &str, url: &str) -> (crate::job::tests::Scratch, Segment, Parts) {
        let dir = crate::job::tests::scratch(name);
        let seg = Segment { index: 0, url: url.into(), path: dir.join("file"), headers: Vec::new(), proxy: None };
        let parts = Parts::create(seg.path.clone(), 20, split_ranges(20, None, 10), 2, &ctx.tuning)
            .map_err(|f| f.message)
            .unwrap();
        (dir, seg, parts)
    }

    /// A racer that finds its part written to the end completes the part with no request.
    #[tokio::test]
    async fn a_racer_completes_a_part_written_to_its_end() {
        let ctx = crate::fetch::tests::ctx();
        let (_dir, seg, parts) = twenty(&ctx, "written", "http://127.0.0.1:9/file");
        let part = &parts.parts[1];
        *lock(&part.front) = 20;
        *lock(&part.race) = Some(Racer { began: Instant::now(), seen: 20, stop: Arc::default() });
        assert!(parts.take(1, true, 0, &crate::fetch::tests::client(), &ctx, &seg).await.is_ok());
        assert!(part.done.is_set() && lock(&part.race).is_none());
    }

    #[tokio::test]
    async fn one_failed_part_is_the_first_and_it_stops_the_other_runners() {
        let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut tuning = crate::job::tests::tuning();
        tuning.outage_attempts = 1;
        let ctx = Ctx { tuning, segmented: false, ..crate::fetch::tests::ctx() };
        let dir = crate::job::tests::scratch("parts");
        let path = dir.join("file");
        let seg = Segment {
            index: 0,
            url: format!("http://127.0.0.1:{refused}/file"),
            path: path.clone(),
            headers: Vec::new(),
            proxy: None,
        };
        let client = crate::fetch::tests::client();
        let parts =
            Parts::create(path.clone(), 30, split_ranges(30, None, 10), 3, &ctx.tuning).map_err(|f| f.message).unwrap();
        let (a, b, c) = tokio::join!(
            parts.run(&client, &ctx, &seg, true),
            parts.run(&client, &ctx, &seg, true),
            parts.run(&client, &ctx, &seg, true)
        );
        let firsts: Vec<bool> = [a, b, c].into_iter().filter_map(Result::err).map(|f| f.first).collect();
        assert_eq!(firsts.iter().filter(|&&first| first).count(), 1, "{firsts:?}");
        assert!(parts.abort.is_set());
    }
}
