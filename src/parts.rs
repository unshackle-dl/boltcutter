//! The ranged parts of one file. A single URL and the tail boost of a batch both download theirs with one runner.

use crate::controller::Controller;
use crate::fetch::{download, retry_delay};
use crate::job::{lock, retry_event, Fail, Segment, Stop};
use crate::part_file::{Part, Parts, Piece, Racer, Run};
use crate::request::{Client, Ctx};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How often a runner with no part left looks for a part to split or to race, in seconds.
const RACE_CHECK: f64 = 0.1;

/// The most racers one part has, one after the other, so that a host that answers nothing gets no storm of connections.
const PART_RACES: usize = 3;

/// The fewest bytes that an idle runner takes from an open part, and the fewest seconds that such a part has left.
const SPLIT_BYTES: u64 = 1 << 20;
const SPLIT_SECS: f64 = 0.5;

/// The median waits for the first byte that a part has left at least when it is split: a new connection at a high
/// latency needs that long to reach its speed, so a split of less gains nothing.
const SPLIT_WAITS: f64 = 10.0;

/// The seconds of body after which the speed of a part is known.
const SPEED_SECS: f64 = 0.2;

/// A failed part, and whether it was the first to fail.
pub struct PartFail {
    pub fail: Fail,
    pub first: bool,
}

impl Part {
    /// Whether an idle runner may take the end of the part: it is open, large enough for two, and was never raced.
    fn splits(&self) -> bool {
        !self.done.is_set() && self.races.load(Ordering::SeqCst) == 0 && self.rest() >= 2 * SPLIT_BYTES
    }
}

impl Parts {
    pub fn part(&self, i: usize) -> Arc<Part> {
        lock(&self.parts)[i].clone()
    }

    /// The bytes from the start of the file with no gap: up to the lowest front of an open part. Only once every runner
    /// ended: until then a front still grows.
    pub fn whole(&self) -> u64 {
        let parts = lock(&self.parts);
        let fronts = parts.iter().filter(|p| !p.done.is_set()).map(|p| *lock(&p.front));
        fronts.min().unwrap_or(self.size)
    }

    /// Downloads the next waiting part until none is left, then, with wait, splits or races slow parts while one is
    /// open; a stop ends it, and a failed part aborts the other runners. A batch races its parts on workers of its own.
    /// With wait, a runner that the server refuses gives its part back and pauses, and ends after max_attempts tries in
    /// a row. Runner k also pauses while parts wait and the gate is not above k.
    pub async fn run(&self, k: usize, client: &Client, ctx: &Ctx, seg: &Segment, wait: bool) -> Result<(), PartFail> {
        let (mut tried, mut holds, mut began, mut gate) = (0, false, false, self.gate.subscribe());
        let stop = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: Some(&self.complete) };
        while !ctx.cancel.is_set() && !self.abort.is_set() {
            if k >= *gate.borrow() && self.rests(began, holds) {
                holds = false;
                tokio::select! {
                    () = stop.wait() => break,
                    _ = gate.wait_for(|&gate| k < gate) => continue,
                }
            }
            let next = match self.next(wait, holds) {
                Some(i) => Some((i, false)),
                None if wait => self.idle(ctx).await,
                None => None,
            };
            let Some((i, race)) = next else { break };
            began = true;
            let refused = self.take(i, race, tried, client, ctx, seg).await?;
            holds = wait && !race && refused.is_none();
            let Some(fail) = refused else {
                tried = if race { tried } else { 0 };
                continue;
            };
            tried = fail.given_back;
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            ctx.limited.fetch_add(u32::from(fail.status == Some(429)), Ordering::Relaxed);
            let limit = ctx.tuning.max_attempts;
            if tried >= limit {
                break;
            }
            // no sequential download follows a part given back, so only the first try obeys a short Retry-After
            let delay = retry_delay(&ctx.tuning, &fail, tried, tried == 1);
            retry_event(seg.index, &self.path, false, &fail, delay, [tried, limit, tried, 0]);
            if stop.nap(delay).await {
                break;
            }
        }
        Ok(())
    }

    /// Moves the gate of the runners from start up to most by the adaptive count, until the runners end. No step starts
    /// while no part waits: one that only splits the open parts opens connections that bring their first bytes late.
    pub async fn steer(&self, ctx: &Ctx, start: usize, most: usize) {
        let mut controller = Controller::new(&ctx.tuning, start, most);
        // the runners above a lower count end their parts after its trial, so fewer would always seem as fast
        controller.ending = true;
        // a runner that the server refuses gives its part back and pauses, which finds a limit below start by itself
        controller.min = start;
        let began = Instant::now();
        loop {
            let (errors, limited) = (ctx.errors.swap(0, Ordering::Relaxed), ctx.limited.swap(0, Ordering::Relaxed));
            let (now, bytes) = (began.elapsed().as_secs_f64(), ctx.bytes.load(Ordering::Relaxed));
            let frozen = lock(&self.queue).waiting.is_empty();
            if let Some(m) = controller.update(now, bytes, errors, limited, ctx.conns(start), frozen) {
                m.report();
                self.gate.send_replace(m.new);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Whether a runner above the gate pauses, which ends the part it holds. The runners below the gate may all have
    /// ended, so the last one that holds a part takes the waiting ones too, and once none waits, one that began goes on
    /// to split or race the open parts.
    fn rests(&self, began: bool, holds: bool) -> bool {
        let mut queue = lock(&self.queue);
        let waits = !queue.waiting.is_empty();
        let rests = if waits { !holds || queue.held > 1 } else { !began };
        queue.held -= usize::from(holds && rests);
        rests
    }

    /// Takes the next waiting part, which counts as held with hold. With ended, the runner ended the part it held.
    fn next(&self, hold: bool, ended: bool) -> Option<usize> {
        let mut queue = lock(&self.queue);
        queue.held -= usize::from(ended);
        let i = queue.waiting.pop_front()?;
        queue.held += usize::from(hold);
        let part = self.part(i);
        *lock(&part.run) = Some(Run::new(Instant::now(), part.seen.load(Ordering::Relaxed)));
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
        let part = &*self.part(i);
        let replaced = if race { lock(&part.race).as_ref().map(|r| r.stop.clone()) } else { None };
        let from = *lock(&part.front);
        let mut failed = None;
        if from > part.end() {
            self.finish(part);
        } else if !race || replaced.is_some() {
            let stop = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: Some(&part.done) };
            let piece = Piece { parts: self, i, part, from, race, tried };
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
        if let Some(run) = lock(&part.run).filter(|run| run.seen <= part.end()) {
            lock(&self.speeds).push((part.end() - run.seen + 1) as f64 / run.at.elapsed().as_secs_f64());
        }
        if self.open.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.complete.set();
        }
    }

    /// The part this runner races, with true, or one that waits, with false: another runner gave it back, or it is the
    /// end of a part that is split. None when it is not needed: no part is open, a stop, a speed limit, a failed race, or
    /// no part is large enough to split and more runners wait than there are parts to race.
    async fn idle(&self, ctx: &Ctx) -> Option<(usize, bool)> {
        let wait = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: Some(&self.complete) };
        self.idle.fetch_add(1, Ordering::SeqCst);
        while !wait.now() && ctx.grants.is_none() && !self.refused.load(Ordering::SeqCst) {
            // a part keeps a runner for its next racer while its racer runs, so a racer that hangs can give way
            let (mut open, mut splits) = (0, false);
            for part in lock(&self.parts).iter().filter(|p| !p.done.is_set()) {
                open += (PART_RACES - part.races.load(Ordering::SeqCst)).min(2);
                splits |= part.splits();
            }
            let waiting = self.idle.load(Ordering::SeqCst);
            let leave = waiting > open && !splits;
            if leave && self.idle.compare_exchange(waiting, waiting - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return None;
            }
            let next = || self.next(true, false);
            let taken = next().or_else(|| if splits && self.split() { next() } else { None });
            let picked = taken.map(|i| (i, false)).or_else(|| Some((self.slowest(ctx, || true)?, true)));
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
        let Ok(_one) = self.picking.try_lock() else { return None };
        let queued = !lock(&self.queue).waiting.is_empty();
        let stopped = ctx.cancel.is_set() || self.abort.is_set() || self.complete.is_set();
        if queued || stopped || ctx.grants.is_some() || self.refused.load(Ordering::SeqCst) {
            return None;
        }
        let typical = self.typical()?;
        let now = Instant::now();
        let parts = lock(&self.parts);
        let (i, _) = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.done.is_set())
            .filter_map(|(i, p)| {
                let races = p.races.load(Ordering::SeqCst);
                let (since, from, wait) = match lock(&p.race).as_ref() {
                    None if races == 0 => {
                        let run = (*lock(&p.run))?;
                        (run.at, run.seen, t.hedge_stall_wait)
                    }
                    Some(r) if races < PART_RACES => (r.began, r.seen, t.hedge_stall_wait * (1 << (races - 1)) as f64),
                    _ => return None,
                };
                let secs = now.saturating_duration_since(since).as_secs_f64();
                let speed = (p.seen.load(Ordering::Relaxed) - from) as f64 / secs;
                // a server slow to answer each request makes every part take long, not only this one
                let typical_secs = (p.end() - p.start + 1) as f64 / typical;
                let wait = wait.max(t.hedge_factor * typical_secs);
                (secs >= wait && speed * t.hedge_factor < typical).then_some((i, speed))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .filter(|_| reserve())?;
        let part = &parts[i];
        let racer = Racer { began: now, seen: part.seen.load(Ordering::Relaxed), stop: Arc::default() };
        if let Some(old) = lock(&part.race).replace(racer) {
            old.stop.set();
        }
        part.races.fetch_add(1, Ordering::SeqCst);
        Some(i)
    }

    /// The median speed of the complete parts.
    fn typical(&self) -> Option<f64> {
        let speeds = lock(&self.speeds);
        (!speeds.is_empty()).then(|| median(&speeds))
    }

    /// Takes a share of the open part with the most time left, from its end, and queues it as a new part, so that the
    /// idle runners and the runner of the part end together. True when a part waits, also one that was there before.
    fn split(&self) -> bool {
        // a runner that waits here blocks its thread, and split() may wait for a write to the disk
        let Ok(_one) = self.picking.try_lock() else { return false };
        if !lock(&self.queue).waiting.is_empty() {
            return true;
        }
        if self.refused.load(Ordering::SeqCst) {
            return false;
        }
        let Some(typical) = self.typical() else { return false };
        let parts = lock(&self.parts);
        let waits: Vec<f64> = parts.iter().filter_map(|p| (*lock(&p.run))?.wait).collect();
        if waits.is_empty() {
            return false;
        }
        let wait = median(&waits);
        // a request on an open connection waits one round trip, and the shortest wait is one once any was sent
        let start = SPLIT_WAITS * waits.iter().copied().fold(f64::INFINITY, f64::min);
        let least = SPLIT_SECS.max(SPLIT_WAITS * wait);
        let long: Vec<(f64, f64, Arc<Part>)> = parts
            .iter()
            .filter(|p| p.splits())
            .filter_map(|p| {
                let run = (*lock(&p.run))?;
                // the wait for the first byte says nothing about the speed; a part with no byte for long has none
                let secs = run.at.elapsed().as_secs_f64() - run.wait.unwrap_or(0.0);
                let speed = (p.seen.load(Ordering::Relaxed) - run.seen) as f64 / secs;
                // a new connection is slow for some round trips: a split that takes it for slow gives most of its part
                // to the next new one, and so on
                let speed = if run.wait.is_some() && secs < start { speed.max(typical) } else { speed };
                let known = secs >= if run.wait.is_some() { SPEED_SECS } else { 2.0 * least };
                Some((p.rest() as f64 / speed, speed, p.clone())).filter(|long| known && long.0 >= least)
            })
            .collect();
        drop(parts);
        let idle = self.idle.load(Ordering::SeqCst).div_ceil(long.len().max(1)) as u64;
        let Some((_, speed, part)) = long.into_iter().max_by(|a, b| a.0.total_cmp(&b.0)) else { return false };
        let front = lock(&part.front);
        let (seen, end) = (part.seen.load(Ordering::Relaxed).max(*front), part.end());
        let rest = end + 1 - seen;
        if rest < 2 * SPLIT_BYTES {
            return false;
        }
        let takers = idle.min(rest / SPLIT_BYTES).min((rest as f64 / typical / least) as u64).max(1);
        // a new part gets no byte during its wait, and after it a typical speed
        let theirs = typical * takers as f64;
        let own = speed * (rest as f64 + theirs * wait) / (speed + theirs);
        let share = (rest - (own as u64).clamp(SPLIT_BYTES / 2, rest - SPLIT_BYTES)) / takers;
        // before the end moves: the runner of the part may complete it at once, and the file with it
        self.open.fetch_add(1, Ordering::SeqCst);
        part.end.store(end - share, Ordering::SeqCst);
        drop(front);
        let mut parts = lock(&self.parts);
        parts.push(Arc::new(Part::new((end + 1 - share, end))));
        let new = parts.len() - 1;
        drop(parts);
        lock(&self.queue).waiting.push_back(new);
        true
    }

    /// Gives share i of a split part back to the part before it, whose request may still run to the old end: a failed
    /// request for a share costs no more than a failed race, and no other split or race starts after it. False for a
    /// part of the first plan, a share with a byte or a racer that runs, and when the part before it has all its bytes.
    pub fn rejoin(&self, i: usize) -> bool {
        if i < self.planned {
            return false;
        }
        let _one = lock(&self.picking);
        let part = self.part(i);
        if part.seen.load(Ordering::Relaxed) > part.start || lock(&part.race).is_some() {
            return false;
        }
        let before = lock(&self.parts).iter().find(|p| !p.done.is_set() && p.end() + 1 == part.start).cloned();
        let Some(before) = before else { return false };
        let front = lock(&before.front);
        if before.seen.load(Ordering::Relaxed).max(*front) > before.end() {
            return false;
        }
        before.end.store(part.end(), Ordering::SeqCst);
        drop(front);
        self.refused.store(true, Ordering::SeqCst);
        // no speed comes from a share with no byte
        *lock(&part.run) = None;
        self.finish(&part);
        true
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
        /// 64 KiB each 20 ms.
        Slow,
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
                        Serve::Slow => 0,
                        _ => data.len(),
                    };
                    if stream.write_all(&data[..fast]).is_err() || matches!(answer, Serve::Cut(_) | Serve::Capped(..)) {
                        return;
                    }
                    let (size, ms) = if answer == Serve::Slow { (64 << 10, 20) } else { (4096, 100) };
                    for piece in data[fast..].chunks(size) {
                        std::thread::sleep(Duration::from_millis(ms));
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
            .map(|k| {
                let (ctx, seg, parts, client) =
                    (ctx.clone(), seg.clone(), parts.clone(), crate::fetch::tests::client());
                tokio::spawn(async move { parts.run(k, &client, &ctx, &seg, true).await.map_err(|f| f.first) })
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

    /// An idle runner takes the end of a part that crawls as a part of its own, through each kind of writer, and no byte
    /// counts twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_idle_runner_takes_the_end_of_a_crawling_part() {
        let part = 4u64 << 20;
        let data = body(4 * part as usize);
        for shared in [1, usize::MAX] {
            let plan = move |start: Option<u64>, nth| {
                if (start, nth) == (Some(part), 0) {
                    Serve::Crawl(0)
                } else {
                    Serve::Fast
                }
            };
            let tune = |ctx: &mut Ctx| {
                (ctx.tuning.hedge_stall_wait, ctx.tuning.shared_writer_min_runners) = (1.0, shared);
            };
            let (ok, file, starts, ctx) = race(data.clone(), part, 4, tune, plan).await;
            assert!(ok && file == *data, "{starts:?}");
            let split = part + (512 << 10)..2 * part;
            assert!(starts.iter().flatten().any(|s| split.contains(s)), "no split: {starts:?}");
            assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64, "{starts:?}");
        }
    }

    /// Above the gate, a runner goes on only when it is the last one that holds a part, or to help with the open parts.
    #[test]
    fn a_runner_above_the_gate_goes_on_when_no_other_may_be_left() {
        let ctx = crate::fetch::tests::ctx();
        let dir = crate::job::tests::scratch("rests");
        let parts = Parts::create(dir.join("file"), 40, split_ranges(40, None, 10), 2, &ctx.tuning);
        let parts = parts.map_err(|f| f.message).unwrap();
        for (waiting, held, began, holds, rests) in [
            (1, 2, true, true, true),
            (1, 1, true, true, false),
            (1, 1, true, false, true),
            (1, 1, false, false, true),
            (0, 1, false, false, true),
            (0, 1, true, true, false),
            (0, 1, true, false, false),
        ] {
            *lock(&parts.queue) = crate::part_file::Queue { waiting: (0..waiting).collect(), held };
            let state = format!("{waiting} waiting, {held} held, began {began}, holds {holds}");
            assert_eq!(parts.rests(began, holds), rests, "{state}");
            assert_eq!(lock(&parts.queue).held, held - usize::from(rests && holds), "{state}");
        }
    }

    /// A 429 lowers the gate to the start at most: below it, each refused runner pauses by itself.
    #[tokio::test]
    async fn a_429_undoes_a_climb_and_never_moves_the_gate_below_the_start() {
        let mut ctx = crate::fetch::tests::ctx();
        ctx.tuning.adaptive_tick = 0.0;
        let dir = crate::job::tests::scratch("limited");
        let parts = Parts::create(dir.join("file"), 400, split_ranges(400, None, 10), 32, &ctx.tuning);
        let parts = parts.map_err(|f| f.message).unwrap();
        parts.gate.send_replace(16);
        let (mut fed, mut climbed, mut seen) = (Instant::now(), false, 0);
        // the select polls this just before each look of steer, so a slow machine does not change the speed it measures
        let load = std::future::poll_fn(|_| {
            let gate = *parts.gate.borrow();
            assert!(gate >= 16, "the gate went to {gate}");
            let secs = std::mem::replace(&mut fed, Instant::now()).elapsed().as_secs_f64();
            ctx.bytes.fetch_add((gate as f64 * secs * 1e7) as u64, Ordering::Relaxed);
            climbed |= gate > 16;
            // one 429 for each look from the climb on; steer leaves out those of the two looks after a lower count
            if climbed && ctx.limited.swap(1, Ordering::Relaxed) == 0 {
                seen += 1;
            }
            if seen > 6 && gate == 16 {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        });
        let steered = async {
            tokio::select! {
                biased;
                () = load => {}
                () = parts.steer(&ctx, 16, 32) => {}
            }
        };
        let done = tokio::time::timeout(Duration::from_secs(30), steered).await;
        assert!(done.is_ok(), "the gate is at {} after 30 s", *parts.gate.borrow());
    }

    /// While more parts are held than the gate allows, a runner whose connection fails gives its part back too: the
    /// server may close each connection above some count, and its tries would run out there.
    #[tokio::test]
    async fn a_failed_connection_above_a_lower_gate_gives_its_part_back() {
        for (gate, back) in [(1, true), (2, false)] {
            let (port, _) = origin(body(40), |_, _| Serve::Close);
            let mut ctx = crate::fetch::tests::ctx();
            (ctx.tuning.max_attempts, ctx.tuning.outage_attempts, ctx.tuning.retry_wait) = (1, 1, 0.0);
            let dir = crate::job::tests::scratch(&format!("closed-{gate}"));
            let url = format!("http://127.0.0.1:{port}/file");
            let seg = Segment { index: 0, url, path: dir.join("file"), headers: Vec::new(), proxy: None };
            let parts = Parts::create(seg.path.clone(), 40, split_ranges(40, None, 40), 2, &ctx.tuning);
            let parts = parts.map_err(|f| f.message).unwrap();
            parts.gate.send_replace(gate);
            lock(&parts.queue).held = 1;
            let ran = parts.run(0, &crate::fetch::tests::client(), &ctx, &seg, true).await;
            assert_eq!((ran.is_ok(), lock(&parts.queue).waiting.len()), (back, usize::from(back)), "gate {gate}");
        }
    }

    /// Runner k takes no part while the gate is not above it, and the last runner that holds a part goes on above the
    /// gate while a part waits, since no other runner comes back for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_runner_above_the_gate_waits_and_the_last_one_with_a_part_goes_on() {
        let part = 64u64 << 10;
        let data = body(4 * part as usize);
        let (port, starts) = origin(data.clone(), |_, _| Serve::Fast);
        let ctx = crate::fetch::tests::ctx();
        let dir = crate::job::tests::scratch("gate");
        let url = format!("http://127.0.0.1:{port}/file");
        let seg = Segment { index: 0, url, path: dir.join("file"), headers: Vec::new(), proxy: None };
        let size = data.len() as u64;
        let parts = Parts::create(seg.path.clone(), size, split_ranges(size, None, part), 2, &ctx.tuning);
        let parts = parts.map_err(|f| f.message).unwrap();
        parts.gate.send_replace(0);
        let client = crate::fetch::tests::client();
        let open = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(starts.lock().unwrap().is_empty(), "a runner above the gate took a part");
            parts.gate.send_replace(1);
            while lock(&parts.queue).held == 0 {
                tokio::task::yield_now().await;
            }
            parts.gate.send_replace(0);
        };
        let runs = async { tokio::join!(parts.run(0, &client, &ctx, &seg, true), open).0 };
        let ran = tokio::time::timeout(Duration::from_secs(5), runs).await;
        assert!(ran.expect("the parts wait for a runner").is_ok());
        assert!(fs::read(&seg.path).unwrap() == *data);
    }

    /// A host that refuses each request for a share of a part, as after a URL expired, fails nothing: the request of the
    /// part still brings its old end, no failure counts, and no idle runner asks twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_share_goes_back_to_the_part_it_came_from() {
        let part = 4u64 << 20;
        let data = body(4 * part as usize);
        for (code, shared) in [(403, 1), (410, usize::MAX), (429, 1), (500, usize::MAX), (503, 1)] {
            let plan = move |start: Option<u64>, _| match start {
                Some(s) if s == part => Serve::Slow,
                Some(s) if s % part != 0 => Serve::Refuse(code),
                _ => Serve::Fast,
            };
            let tune = |ctx: &mut Ctx| {
                (ctx.tuning.hedge_stall_wait, ctx.tuning.shared_writer_min_runners) = (60.0, shared);
            };
            let (ok, file, starts, ctx) = race(data.clone(), part, 4, tune, plan).await;
            assert!(ok && file == *data, "{code}: {starts:?}");
            assert!((1..=3).contains(&races(&starts, part).len()), "{code}: {starts:?}");
            assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64, "{code}: {starts:?}");
            assert_eq!(ctx.errors.load(Ordering::Relaxed), 0, "{code}");
        }
    }

    /// A part loses its end while its request waits for the answer, or during the wait after a failed one: the runner
    /// takes the answer to the longer request, or asks for less, and stops at the new end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_part_with_no_answer_yet_is_split() {
        let part = 4u64 << 20;
        let data = body(4 * part as usize);
        for first in [Serve::Late, Serve::Refuse(500)] {
            let plan = move |start: Option<u64>, nth| if (start, nth) == (Some(part), 0) { first } else { Serve::Fast };
            let tune = |ctx: &mut Ctx| (ctx.tuning.hedge_stall_wait, ctx.tuning.retry_wait) = (60.0, 2.0);
            let (ok, file, starts, ctx) = race(data.clone(), part, 4, tune, plan).await;
            assert!(ok && file == *data, "{first:?}: {starts:?}");
            assert!(starts.iter().flatten().any(|s| (part + 1..2 * part).contains(s)), "{first:?}: {starts:?}");
            assert_eq!(ctx.bytes.load(Ordering::Relaxed), data.len() as u64, "{first:?}: {starts:?}");
        }
    }

    /// A file of two parts of 16 MiB: the first complete at 5 MiB/s with the given wait for its first byte, the second
    /// taken secs ago with 1 MiB received, or no byte when none came.
    fn halfway(name: &str, wait: f64, secs: f64, waited: Option<f64>) -> (crate::job::tests::Scratch, Parts) {
        let (dir, t, part) = (crate::job::tests::scratch(name), crate::job::tests::tuning(), 16u64 << 20);
        let ranges = split_ranges(2 * part, None, part);
        let parts = Parts::create(dir.join("file"), 2 * part, ranges, 2, &t).map_err(|f| f.message).unwrap();
        lock(&parts.queue).waiting.clear();
        *lock(&parts.part(0).run) = Some(Run { wait: Some(wait), ..Run::new(Instant::now(), 0) });
        parts.finish(&parts.part(0));
        lock(&parts.speeds).clear();
        lock(&parts.speeds).push((5 << 20) as f64);
        let (slow, got) = (parts.part(1), if waited.is_some() { 1 << 20 } else { 0 });
        *lock(&slow.run) = Some(Run { wait: waited, ..Run::new(Instant::now() - Duration::from_secs_f64(secs), part) });
        *lock(&slow.front) = part + got;
        slow.seen.store(part + got, Ordering::SeqCst);
        parts.idle.store(1, Ordering::SeqCst);
        (dir, parts)
    }

    /// The runner of a split part keeps what it gets in the time that the new connection needs for the rest, by its
    /// speed after the first byte. A part with no byte yet has no speed, so it keeps the least. A new connection has a
    /// low speed for some round trips, and until then its part counts as one of the usual speed: a split that took it for
    /// slow would give its rest to the next new connection, and so on to the end of the file.
    #[test]
    fn a_split_goes_by_the_speed_of_the_part_after_its_first_byte() {
        for (wait, secs, waited, kept) in [
            (0.0, 3.0, Some(2.0), 20.0 / 6.0),
            (0.05, 1.2, None, 0.5),
            (0.1, 0.9, Some(0.4), 8.125),
            (0.1, 1.5, Some(0.4), 2.5),
        ] {
            let (_dir, parts) = halfway("split-speed", wait, secs, waited);
            assert!(parts.split());
            let end = parts.part(1).end();
            let mib = parts.part(1).rest() as f64 / (1 << 20) as f64;
            assert!((mib / kept - 1.0).abs() < 0.05, "the runner keeps {mib} MiB, not {kept}");
            let new = parts.part(2);
            assert_eq!((new.start, new.end(), parts.next(true, false)), (end + 1, parts.size - 1, Some(2)));
        }
    }

    /// No split of a part that ends before a new connection reaches its speed, that has no speed yet, that is raced, or
    /// that has too few bytes left.
    #[test]
    fn a_part_that_a_new_connection_does_not_help_is_not_split() {
        for (wait, secs, waited) in
            [(2.0, 3.0, Some(2.0)), (0.05, 0.15, Some(0.05)), (0.05, 0.9, None), (0.1, 1.1, Some(0.6))]
        {
            let (_dir, parts) = halfway("split-none", wait, secs, waited);
            assert!(!parts.split(), "wait {wait}, {secs} s, first byte after {waited:?}");
        }
        let (_dir, parts) = halfway("split-raced", 0.0, 1.0, Some(0.0));
        parts.part(1).races.store(1, Ordering::SeqCst);
        assert!(!parts.split(), "a raced part was split");
        let (_dir, parts) = halfway("split-small", 0.0, 1.0, Some(0.0));
        parts.part(1).seen.store((30 << 20) + 1, Ordering::SeqCst);
        assert!(!parts.split(), "a part of less than two shares was split");
    }

    /// Splits the second part of halfway() for three idle runners, which take the shares 2, 3 and 4 from its end down.
    fn shared(name: &str) -> (crate::job::tests::Scratch, Parts) {
        let (dir, parts) = halfway(name, 0.0, 1.0, Some(0.0));
        for idle in [3, 2, 1] {
            parts.idle.store(idle, Ordering::SeqCst);
            assert!(parts.split());
            let end = parts.part(1).end();
            assert!(parts.split() && parts.part(1).end() == end, "a part was split while another waits");
            assert_eq!(parts.next(true, false), Some(5 - idle));
        }
        (dir, parts)
    }

    /// The idle runners get equal shares of the only open part, and the file is complete only once every share is.
    #[test]
    fn the_idle_runners_share_the_last_part() {
        let (_dir, parts) = shared("split-shares");
        let mut from = parts.part(1).end() + 1;
        for i in [4, 3, 2] {
            let part = parts.part(i);
            assert_eq!(part.start, from);
            let mib = part.rest() as f64 / (1 << 20) as f64;
            assert!((mib - 4.7).abs() < 0.2, "share {i} has {mib} MiB");
            from = part.end() + 1;
        }
        assert_eq!(from, parts.size);
        for i in 1..5 {
            assert!(!parts.complete.is_set(), "complete before part {i}");
            parts.finish(&parts.part(i));
        }
        assert!(parts.complete.is_set());
    }

    /// Shares that got no byte go back in any order to the part before them, which stays open to the old end.
    #[test]
    fn the_shares_go_back_in_any_order() {
        for order in [[2, 3, 4], [4, 3, 2], [3, 4, 2]] {
            let (_dir, parts) = shared("rejoin-all");
            for i in order {
                assert!(parts.rejoin(i), "{order:?}: {i}");
            }
            assert_eq!(parts.part(1).end(), parts.size - 1, "{order:?}");
            assert_eq!(parts.open.load(Ordering::SeqCst), 1, "{order:?}");
            assert!(parts.refused.load(Ordering::SeqCst) && !parts.complete.is_set());
            assert_eq!(lock(&parts.speeds).len(), 1, "a share with no byte gave a speed");
        }
    }

    /// A part of the first plan, a share with a byte, and one whose part before it has all its bytes do not go back.
    #[test]
    fn a_share_with_a_byte_or_after_a_full_part_does_not_go_back() {
        let (_dir, parts) = shared("rejoin-none");
        assert!(!parts.rejoin(1), "a part of the first plan went back");
        parts.part(3).seen.fetch_add(1, Ordering::SeqCst);
        assert!(!parts.rejoin(3), "a share with a byte went back");
        parts.part(1).seen.store(parts.part(1).end() + 1, Ordering::SeqCst);
        assert!(!parts.rejoin(4), "a share went back to a part with all its bytes");
        assert!(!parts.refused.load(Ordering::SeqCst));
    }

    /// The bytes with no gap end at the lowest front, also when a split put that part after a later one.
    #[test]
    fn a_gap_in_a_split_part_ends_the_bytes_that_a_failure_leaves() {
        let (_dir, _, parts) = twenty(&crate::fetch::tests::ctx(), "gap", "");
        parts.part(0).end.store(4, Ordering::SeqCst);
        lock(&parts.parts).push(Arc::new(Part::new((5, 9))));
        parts.finish(&parts.part(0));
        *lock(&parts.part(1).front) = 15;
        assert_eq!(parts.whole(), 5);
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
        assert_eq!((lock(&parts.queue).held, *lock(&parts.part(1).front)), (1, 15));
        assert_eq!((parts.next(true, false), *starts.lock().unwrap() == [Some(10), Some(15)]), (Some(1), true));
        *lock(&parts.part(1).run) = Some(Run::new(Instant::now() - Duration::from_secs(5), 15));
        parts.finish(&parts.part(1));
        let speed = lock(&parts.speeds)[0];
        assert!((0.9..=1.0).contains(&speed), "{speed}: the 5 bytes of the earlier runner count");
    }

    /// An answer whose complete length is not the size of the file is refused for every part, and one with another
    /// ETag only for a racer; an unknown length is no refusal.
    #[test]
    fn a_part_answer_of_another_length_is_refused_and_of_another_etag_only_for_a_racer() {
        let ctx = crate::fetch::tests::ctx();
        let (_dir, _, parts) = twenty(&ctx, "same", "");
        let part = parts.part(1);
        let piece = |race| Piece { parts: &parts, i: 1, part: &part, from: 10, race, tried: 0 };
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
        *lock(&parts.part(0).run) = Some(Run::new(Instant::now(), 0));
        *lock(&parts.part(1).run) = Some(Run::new(Instant::now(), 10));
        parts.finish(&parts.part(1));
        let left = AtomicUsize::new(0);
        let wait = || async {
            let picked = parts.idle(&ctx).await;
            left.fetch_add(1, Ordering::SeqCst);
            picked
        };
        let check = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(left.load(Ordering::SeqCst), 1, "the runners that are not needed went on waiting");
            parts.finish(&parts.part(0));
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
        let run = || parts.run(0, &client, &ctx, &seg, true);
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
            *lock(&parts.part(0).run) = Some(Run::new(Instant::now(), 0));
            parts.finish(&parts.part(0));
            *lock(&parts.part(1).run) = Some(Run::new(Instant::now() - Duration::from_secs(60), 10));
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
        let part = parts.part(1);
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
            parts.run(0, &client, &ctx, &seg, true),
            parts.run(0, &client, &ctx, &seg, true),
            parts.run(0, &client, &ctx, &seg, true)
        );
        let firsts: Vec<bool> = [a, b, c].into_iter().filter_map(Result::err).map(|f| f.first).collect();
        assert_eq!(firsts.iter().filter(|&&first| first).count(), 1, "{firsts:?}");
        assert!(parts.abort.is_set());
    }
}
