//! The ranged parts of one file. A single URL and the tail boost of a batch both download theirs with one runner.

use crate::batch::median;
use crate::fetch::{download, Client, Ctx, Fail, Flag, Stop};
use crate::{Segment, Tuning};
use std::fs;
use std::io::{self, Seek, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

/// The pre-sized file that the parts write into, through a handle per runner. On Linux many writers of one file queue
/// on its inode lock in the kernel, so there they copy into a shared memory map of the file, or write through one gate.
/// Windows NTFS takes the writes of many handles at once, where one gate halves the speed.
pub enum Out {
    #[cfg(target_os = "linux")]
    Map(map::Map),
    #[cfg(target_os = "linux")]
    File(Mutex<fs::File>),
    Own(PathBuf),
}

impl Out {
    /// A file of size bytes at path. When shared, it is mapped if the file system can allocate its blocks first, so
    /// that a full disk fails here and never as a SIGBUS on a page fault.
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    fn create(path: &PathBuf, size: u64, shared: bool) -> Result<Self, Fail> {
        let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path);
        let file = file.and_then(|f| f.set_len(size).map(|()| f)).map_err(|e| Fail::file(e, path))?;
        #[cfg(target_os = "linux")]
        if shared {
            if let Some(map) = map::Map::new(&file, size).map_err(|e| Fail::file(e, path))? {
                return Ok(Out::Map(map));
            }
            return Ok(Out::File(Mutex::new(file)));
        }
        Ok(Out::Own(path.clone()))
    }

    /// A writer from pos to the inclusive end of a part whose front is front; a body that runs past end fails it.
    pub fn writer<'a>(&'a self, pos: u64, end: u64, front: &'a Mutex<u64>) -> Box<dyn Write + Send + 'a> {
        Box::new(At { out: self, front, pos, end, buf: Vec::new(), own: None })
    }
}

/// Writes from pos, once per 256 KiB through the gate or its own handle, not once per network read.
struct At<'a> {
    out: &'a Out,
    front: &'a Mutex<u64>,
    pos: u64,
    end: u64,
    buf: Vec<u8>,
    own: Option<fs::File>,
}

/// Puts the bytes of data at pos that are past the front, under its lock, then moves the front past data. Two runners
/// of one part never write the same byte, and the front never passes a byte that is not written.
fn past_front(
    front: &Mutex<u64>,
    pos: u64,
    data: &[u8],
    put: impl FnOnce(u64, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut front = lock(front);
    if *front < pos {
        return Err(io::Error::other(format!("no byte written at {} before the part write at {pos}", *front)));
    }
    let skip = usize::try_from(*front - pos).map_or(data.len(), |s| s.min(data.len()));
    if skip < data.len() {
        put(pos + skip as u64, &data[skip..])?;
        *front = pos + data.len() as u64;
    }
    Ok(())
}

impl Write for At<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.pos + (self.buf.len() + data.len()) as u64 > self.end + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the server sent more bytes than the part asked for",
            ));
        }
        match self.out {
            #[cfg(target_os = "linux")]
            Out::Map(map) => {
                past_front(self.front, self.pos, data, |at, rest| {
                    map.copy(at, rest);
                    Ok(())
                })?;
                self.pos += data.len() as u64;
            }
            _ => {
                if self.buf.capacity() == 0 {
                    self.buf.reserve_exact(256 << 10);
                }
                self.buf.extend_from_slice(data);
                if self.buf.len() >= 256 << 10 {
                    self.flush()?;
                }
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let write = |file: &mut fs::File, at: u64, bytes: &[u8]| {
            file.seek(io::SeekFrom::Start(at)).and_then(|_| file.write_all(bytes))
        };
        match self.out {
            #[cfg(target_os = "linux")]
            Out::Map(_) => return Ok(()),
            #[cfg(target_os = "linux")]
            Out::File(file) => {
                past_front(self.front, self.pos, &self.buf, |at, bytes| write(&mut lock(file), at, bytes))?
            }
            Out::Own(path) => {
                if self.own.is_none() {
                    self.own = Some(fs::OpenOptions::new().write(true).open(path)?);
                }
                let own = self.own.as_mut().expect("opened above");
                past_front(self.front, self.pos, &self.buf, |at, bytes| write(own, at, bytes))?;
            }
        }
        self.pos += self.buf.len() as u64;
        self.buf.clear();
        Ok(())
    }
}

impl Drop for At<'_> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod map {
    use std::io;
    use std::os::fd::AsRawFd;

    /// A shared writable map of a whole file whose blocks are allocated.
    pub struct Map {
        ptr: *mut u8,
        len: usize,
    }

    // each byte is copied once, under the lock of the front of its part, within the end of its part
    unsafe impl Send for Map {}
    unsafe impl Sync for Map {}

    impl Map {
        /// None when the file system cannot allocate the blocks or map the file; the error of a full disk.
        pub fn new(file: &std::fs::File, size: u64) -> io::Result<Option<Self>> {
            let (Ok(len), Ok(end)) = (usize::try_from(size), libc::off_t::try_from(size)) else { return Ok(None) };
            if len == 0 || !reserves(file) {
                return Ok(None);
            }
            // SAFETY: an open file descriptor; fallocate reads no memory
            if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, end) } != 0 {
                let e = io::Error::last_os_error();
                return if matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) { Err(e) } else { Ok(None) };
            }
            let prot = libc::PROT_READ | libc::PROT_WRITE;
            // SAFETY: a new shared map of len bytes of a file open for reading and writing; it outlives the file handle
            let ptr = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, libc::MAP_SHARED, file.as_raw_fd(), 0) };
            Ok((ptr != libc::MAP_FAILED).then(|| Map { ptr: ptr.cast(), len }))
        }

        pub fn copy(&self, pos: u64, buf: &[u8]) {
            let pos = usize::try_from(pos).expect("checked against the part end");
            assert!(pos.checked_add(buf.len()).is_some_and(|end| end <= self.len));
            // SAFETY: in bounds, and past_front gives these bytes to this writer alone
            unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), self.ptr.add(pos), buf.len()) };
        }
    }

    /// Whether fallocate reserves the blocks, so a write into the map cannot fail for space: ext4 and XFS. A
    /// copy-on-write file system (btrfs, ZFS) allocates at write time, where a full disk would be a SIGBUS. tmpfs
    /// reserves too, but zeroing every page first makes the map slower there than the gated write.
    pub(crate) fn reserves(file: &std::fs::File) -> bool {
        const EXT4: i64 = 0xEF53;
        const XFS: i64 = 0x5846_5342;
        // SAFETY: an open file descriptor and a zeroed statfs that the call fills
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } != 0 {
            return false;
        }
        #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
        let kind = i64::from(st.f_type);
        matches!(kind, EXT4 | XFS)
    }

    impl Drop for Map {
        fn drop(&mut self) {
            // SAFETY: the map that new() made, used by nobody once its owner drops
            unsafe { libc::munmap(self.ptr.cast(), self.len) };
        }
    }
}

/// How often a runner with no part left looks for a part to race, in seconds.
const RACE_CHECK: f64 = 0.1;

/// The most racers one part has, one after the other, so that a host that answers nothing gets no storm of connections.
const PART_RACES: usize = 3;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One part of the file.
struct Part {
    range: (u64, u64),
    /// The first byte that no runner has written. It only grows, so each byte is written once.
    front: Mutex<u64>,
    /// The first byte that no runner has received, so that a byte two runners get counts once.
    seen: AtomicU64,
    began: OnceLock<Instant>,
    /// The racer that runs, if one does.
    race: Mutex<Option<Racer>>,
    /// The racers started, PART_RACES at most.
    races: AtomicUsize,
    /// The first runner gave up and left the part to its racer. Read and set under the lock of race.
    left: AtomicBool,
    done: Flag,
}

/// When a racer of a part began, the bytes of the part seen then, and what stops it.
struct Racer {
    began: Instant,
    seen: u64,
    stop: Arc<Flag>,
}

/// A pre-sized file and its parts, each written at its offset by whichever runner takes it next. A runner with no part
/// left races the slowest open part from its front on its own connection, and the first to finish completes the part.
pub struct Parts {
    pub path: PathBuf,
    pub size: u64,
    out: Out,
    parts: Vec<Part>,
    next: AtomicUsize,
    /// The bytes per second of each complete part.
    speeds: Mutex<Vec<f64>>,
    /// The ETag of the first answer, which the answer to a racer must match.
    etag: OnceLock<Option<String>>,
    /// A race failed, so no other race starts against this host.
    refused: AtomicBool,
    /// The runners that look for a part to race.
    idle: AtomicUsize,
    /// Held while slowest() picks, so that two runners never race one part at once.
    picking: Mutex<()>,
    /// The parts not complete, and the flag set once none is left.
    open: AtomicUsize,
    complete: Flag,
    /// Set by the first part that fails: it stops the other runners, not the job or the batch.
    pub abort: Flag,
}

/// A failed part, and whether it was the first to fail.
pub struct PartFail {
    pub fail: Fail,
    pub first: bool,
}

/// What download() fetches of a part: its bytes from `from` to its end, for the runner that took it or for a racer.
#[derive(Clone, Copy)]
pub struct Piece<'a> {
    parts: &'a Parts,
    i: usize,
    pub from: u64,
    pub race: bool,
}

impl<'a> Piece<'a> {
    fn part(&self) -> &'a Part {
        &self.parts.parts[self.i]
    }

    pub fn range(&self) -> (u64, u64) {
        (self.from, self.part().range.1)
    }

    /// A writer from pos to the end of the part.
    pub fn writer(&self, pos: u64) -> Box<dyn Write + Send + 'a> {
        let part = self.part();
        self.parts.out.writer(pos, part.range.1, &part.front)
    }

    /// Of n bytes received at pos, those that no runner of the part received before.
    pub fn fresh(&self, pos: u64, n: u64) -> u64 {
        let old = self.part().seen.fetch_max(pos + n, Ordering::Relaxed);
        (pos + n).saturating_sub(old.max(pos))
    }

    /// Whether an answer with this ETag and complete length is of the same file. A known length must be the size; the
    /// first answer sets the ETag, which the answer to a racer must match.
    pub fn same(&self, etag: Option<&str>, total: Option<u64>) -> bool {
        total.is_none_or(|t| t == self.parts.size) && {
            let first = self.parts.etag.get_or_init(|| etag.map(str::to_owned));
            !self.race || first.as_deref() == etag
        }
    }
}

impl Parts {
    /// Pre-sizes the file at path for the given parts and the count of runners that download them.
    pub fn create(path: PathBuf, size: u64, ranges: Vec<(u64, u64)>, runners: usize, t: &Tuning) -> Result<Self, Fail> {
        let out = Out::create(&path, size, runners >= t.shared_writer_min_runners)?;
        let parts: Vec<Part> = ranges
            .into_iter()
            .map(|range| Part {
                range,
                front: Mutex::new(range.0),
                seen: AtomicU64::new(range.0),
                began: OnceLock::new(),
                race: Mutex::default(),
                races: AtomicUsize::new(0),
                left: AtomicBool::new(false),
                done: Flag::default(),
            })
            .collect();
        Ok(Parts {
            path,
            size,
            out,
            next: AtomicUsize::new(0),
            speeds: Mutex::default(),
            etag: OnceLock::new(),
            refused: AtomicBool::new(false),
            idle: AtomicUsize::new(0),
            picking: Mutex::default(),
            open: AtomicUsize::new(parts.len()),
            complete: Flag::default(),
            parts,
            abort: Flag::default(),
        })
    }

    pub fn count(&self) -> usize {
        self.parts.len()
    }

    /// The bytes before the first part that is not complete.
    pub fn whole(&self) -> u64 {
        let gap = self.parts.iter().find(|p| !p.done.is_set());
        gap.map_or(self.size, |p| p.range.0)
    }

    /// Downloads the next part not taken yet until none is left, then, with wait, races slow parts while one is open; a
    /// stop ends it, and a failed part aborts the other runners. A batch races its parts on workers of its own.
    pub async fn run(&self, client: &Client, ctx: &Ctx, seg: &Segment, wait: bool) -> Result<(), PartFail> {
        while !ctx.cancel.is_set() && !self.abort.is_set() {
            let next = self.next.fetch_add(1, Ordering::Relaxed);
            let (i, race) = match self.parts.get(next) {
                Some(part) => {
                    part.began.get_or_init(Instant::now);
                    (next, false)
                }
                None if wait => match self.idle(ctx).await {
                    Some(i) => (i, true),
                    None => break,
                },
                None => break,
            };
            self.take(i, race, client, ctx, seg).await?;
        }
        Ok(())
    }

    /// Downloads part i, or races it from its front until slowest() puts another racer in its place. A failed race
    /// fails nothing while the first runner goes on, and a first runner that fails leaves the part to its racer: the
    /// part fails only when no runner of it is left. A racer that finds the part written to its end completes it.
    pub async fn take(&self, i: usize, race: bool, client: &Client, ctx: &Ctx, seg: &Segment) -> Result<(), PartFail> {
        let part = &self.parts[i];
        let replaced = if race { lock(&part.race).as_ref().map(|r| r.stop.clone()) } else { None };
        let from = if race { *lock(&part.front) } else { part.range.0 };
        let mut failed = None;
        if from > part.range.1 {
            self.finish(part);
        } else if !race || replaced.is_some() {
            let stop = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: Some(&part.done) };
            let piece = Piece { parts: self, i, from, race };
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
                Err(fail) => failed = Some(fail),
            }
        }
        let mut racer = lock(&part.race);
        let own = replaced.is_some_and(|own| racer.as_ref().is_some_and(|r| Arc::ptr_eq(&r.stop, &own)));
        if own {
            *racer = None;
        }
        let Some(fail) = failed.filter(|_| !part.done.is_set()) else { return Ok(()) };
        if race && !(own && part.left.load(Ordering::SeqCst)) {
            self.refused.store(true, Ordering::SeqCst);
            return Ok(());
        }
        if !race && racer.is_some() && !fail.fatal() {
            part.left.store(true, Ordering::SeqCst);
            return Ok(());
        }
        Err(PartFail { first: !self.abort.set(), fail })
    }

    fn finish(&self, part: &Part) {
        if part.done.set() {
            return;
        }
        let secs = part.began.get().map_or(0.0, |at| at.elapsed().as_secs_f64());
        lock(&self.speeds).push((part.range.1 - part.range.0 + 1) as f64 / secs);
        if self.open.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.complete.set();
        }
    }

    /// The part this runner races, None when it is not needed: no part is open, a stop, a speed limit, a failed race,
    /// or more runners wait than there are parts to race.
    async fn idle(&self, ctx: &Ctx) -> Option<usize> {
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
            let picked = self.slowest(ctx, || true);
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
        let queued = self.next.load(Ordering::Relaxed) < self.parts.len();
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
                    None if races == 0 => (*p.began.get()?, p.range.0, t.hedge_stall_wait),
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
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// How the origin answers one request.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum Serve {
        Fast,
        /// The first bytes at once, then 4 KiB each 100 ms.
        Crawl(u64),
        Refuse(u16),
        /// Another ETag.
        Changed,
        /// Another complete length.
        Longer,
        /// No answer at all on a connection it accepts.
        Hang,
        /// The head after 1.5 s, then the body at once.
        Late,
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

    /// The bytes of a test file of size bytes.
    pub(crate) fn body(size: usize) -> Arc<Vec<u8>> {
        Arc::new((0..size).map(|i| (i % 251) as u8).collect())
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
                    let size = body.len() as u64;
                    let (from, to) = range.map_or((0, size - 1), |(a, b)| (a, b.unwrap_or(size - 1).min(size - 1)));
                    let answer = plan(start, nth);
                    match answer {
                        Serve::Hang => return std::thread::sleep(Duration::from_secs(60)),
                        Serve::Late => std::thread::sleep(Duration::from_millis(1500)),
                        _ => {}
                    }
                    let (etag, total) = match answer {
                        Serve::Changed => ("\"v2\"", size),
                        Serve::Longer => ("\"v1\"", size + 1),
                        _ => ("\"v1\"", size),
                    };
                    let head = match answer {
                        Serve::Refuse(code) => format!(
                            "HTTP/1.1 {code} X\r\nContent-Range: bytes */{size}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        _ if range.is_none() => format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
                        ),
                        _ => format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nContent-Range: bytes {from}-{to}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            to - from + 1
                        ),
                    };
                    if stream.write_all(head.as_bytes()).is_err() || matches!(answer, Serve::Refuse(_)) {
                        return;
                    }
                    let data = &body[from as usize..=to as usize];
                    let fast = match answer {
                        Serve::Crawl(after) => (after as usize).min(data.len()),
                        _ => data.len(),
                    };
                    if stream.write_all(&data[..fast]).is_err() {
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
        let dir = crate::tests::scratch(&format!("race-{port}"));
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

    #[test]
    fn two_writers_of_one_part_write_each_byte_once_and_none_once_it_is_complete() {
        let dir = crate::tests::scratch("writers");
        let path = dir.join("file");
        let data = body(1 << 20);
        for kind in ["shared", "gated", "own"] {
            for round in 0..20 {
                let out = Out::create(&path, data.len() as u64, kind != "own").map_err(|f| f.message).unwrap();
                #[cfg(target_os = "linux")]
                let out = if kind == "gated" {
                    Out::File(Mutex::new(fs::OpenOptions::new().write(true).open(&path).unwrap()))
                } else {
                    out
                };
                let (front, end) = (Mutex::new(0), data.len() as u64 - 1);
                std::thread::scope(|s| {
                    for step in [1000 + round, 4096 * 3 + 7] {
                        let (out, front, data) = (&out, &front, &data);
                        s.spawn(move || {
                            // the second writer starts where the front is, as a racer does
                            let from = if step == 1000 + round { 0 } else { *lock(front) };
                            let mut w = out.writer(from, end, front);
                            for chunk in data[from as usize..].chunks(step) {
                                w.write_all(chunk).unwrap();
                            }
                            w.flush().unwrap();
                        });
                    }
                });
                assert_eq!(*lock(&front), end + 1);
                let mut late = out.writer(0, end, &front);
                late.write_all(&vec![0xff; data.len()]).unwrap();
                late.flush().unwrap();
                drop(late);
                drop(out);
                assert!(fs::read(&path).unwrap() == *data, "{kind} round {round}: wrong bytes");
            }
        }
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

    /// An answer whose complete length is not the size of the file is refused for every part, and one with another
    /// ETag only for a racer; an unknown length is no refusal.
    #[test]
    fn a_part_answer_of_another_length_is_refused_and_of_another_etag_only_for_a_racer() {
        let ctx = crate::fetch::tests::ctx();
        let (_dir, _, parts) = twenty(&ctx, "same", "");
        let piece = |race| Piece { parts: &parts, i: 1, from: 10, race };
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
            let grants = crate::fetch::Grants::new(1 << 20);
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
        let dir = crate::tests::scratch("idle");
        let parts = Parts::create(dir.join("file"), 20, split_ranges(20, None, 10), 3, &ctx.tuning)
            .map_err(|f| f.message)
            .unwrap();
        parts.parts[0].began.get_or_init(Instant::now);
        parts.parts[1].began.get_or_init(Instant::now);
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
        let dir = crate::tests::scratch("race-cancel");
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
    fn each_writer_lands_at_its_offset_and_fails_past_its_part() {
        let dir = crate::tests::scratch("out");
        let path = dir.join("file");
        for kind in ["shared", "gated", "own"] {
            let out = Out::create(&path, 10, kind != "own").map_err(|f| f.message).unwrap();
            #[cfg(target_os = "linux")]
            let out = if kind == "gated" {
                Out::File(Mutex::new(fs::OpenOptions::new().write(true).open(&path).unwrap()))
            } else {
                out
            };
            let fronts = [Mutex::new(0), Mutex::new(5)];
            for ((pos, end, bytes), front) in [(0, 4, b"abcde"), (5, 9, b"fghij")].into_iter().zip(&fronts) {
                let mut w = out.writer(pos, end, front);
                w.write_all(&bytes[..2]).unwrap();
                w.write_all(&bytes[2..]).unwrap();
                w.flush().unwrap();
            }
            let mut w = out.writer(8, 9, &fronts[1]);
            assert!(w.write_all(b"xyz").is_err(), "a write past the part end was taken");
            drop(w);
            drop(out);
            assert_eq!(fs::read(&path).unwrap(), b"abcdefghij");
        }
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
            parts.next.store(2, Ordering::Relaxed);
            parts.parts[0].began.get_or_init(Instant::now);
            parts.finish(&parts.parts[0]);
            parts.parts[1].began.get_or_init(|| Instant::now() - Duration::from_secs(60));
            assert_eq!(parts.slowest(&ctx, || reserved), reserved.then_some(1));
            let taken = parts.take(1, false, &client, &ctx, &seg).await;
            assert_eq!(taken.is_ok(), reserved, "reserved {reserved}");
            assert_eq!(parts.abort.is_set(), !reserved, "reserved {reserved}");
        }
    }

    /// Two parts of 10 bytes at url, in a scratch folder that lives as long as the first value.
    fn twenty(ctx: &Ctx, name: &str, url: &str) -> (crate::tests::Scratch, Segment, Parts) {
        let dir = crate::tests::scratch(name);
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
        assert!(parts.take(1, true, &crate::fetch::tests::client(), &ctx, &seg).await.is_ok());
        assert!(part.done.is_set() && lock(&part.race).is_none());
    }

    #[tokio::test]
    async fn one_failed_part_is_the_first_and_it_stops_the_other_runners() {
        let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut tuning = crate::tests::tuning();
        tuning.outage_attempts = 1;
        let ctx = Ctx { tuning, segmented: false, ..crate::fetch::tests::ctx() };
        let dir = crate::tests::scratch("parts");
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
