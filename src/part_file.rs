//! The pre-sized file of a ranged download, the state of its parts, and the piece of a part that download() fetches.

use crate::job::{lock, Fail, Flag, Tuning};
#[cfg(target_os = "linux")]
use crate::mapped::{reserve, reserves, Mapped};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Seek, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use tokio::sync::watch;

/// The pre-sized file that the parts write into, through a handle per runner. On Linux many writers of one file queue
/// on its inode lock in the kernel, so there they copy into a shared memory map of the file, or write through one gate.
/// Windows NTFS takes the writes of many handles at once, where one gate halves the speed.
pub enum Out {
    #[cfg(target_os = "linux")]
    Map(Mapped),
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
            if reserves(&file) {
                let map = reserve(&file, 0, size).and_then(|()| Mapped::new(&file, 0, size));
                match map.map_err(|e| Fail::file(e, path)) {
                    Ok(map) => return Ok(Out::Map(map)),
                    Err(full) if full.fatal() => return Err(full),
                    Err(_) => {}
                }
            }
            return Ok(Out::File(Mutex::new(file)));
        }
        Ok(Out::Own(path.clone()))
    }

    /// A writer of part from pos, for an answer to a request up to last: a body that runs past last fails it, and the
    /// bytes past the end of the part, which moved down after the request, go nowhere.
    pub fn writer<'a>(&'a self, pos: u64, last: u64, part: &'a Part) -> Box<dyn Write + Send + 'a> {
        Box::new(At { out: self, part, pos, last, buf: Vec::new(), own: None })
    }
}

/// Writes from pos, once per 256 KiB through the gate or its own handle, not once per network read.
struct At<'a> {
    out: &'a Out,
    part: &'a Part,
    pos: u64,
    last: u64,
    buf: Vec<u8>,
    own: Option<fs::File>,
}

/// Puts the bytes of data at pos that are past the front and in the part, under the lock of the front, then moves the
/// front past them. Two runners never write the same byte, and the front never passes a byte that is not written.
fn past_front(part: &Part, pos: u64, data: &[u8], put: impl FnOnce(u64, &[u8]) -> io::Result<()>) -> io::Result<()> {
    let mut front = lock(&part.front);
    let end = part.end();
    if pos > end {
        return Ok(());
    }
    let data = usize::try_from(end + 1 - pos).ok().and_then(|n| data.get(..n)).unwrap_or(data);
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
        if self.pos + (self.buf.len() + data.len()) as u64 > self.last + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the server sent more bytes than the part asked for",
            ));
        }
        match self.out {
            #[cfg(target_os = "linux")]
            Out::Map(map) => {
                past_front(self.part, self.pos, data, |at, rest| {
                    // SAFETY: past_front gives these bytes to this writer alone, under the lock of the front
                    unsafe { map.slice(at, rest.len()) }.copy_from_slice(rest);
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
                past_front(self.part, self.pos, &self.buf, |at, bytes| write(&mut lock(file), at, bytes))?
            }
            Out::Own(path) => {
                if self.own.is_none() {
                    self.own = Some(fs::OpenOptions::new().write(true).open(path)?);
                }
                let own = self.own.as_mut().expect("opened above");
                past_front(self.part, self.pos, &self.buf, |at, bytes| write(own, at, bytes))?;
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

/// One part of the file.
pub struct Part {
    pub start: u64,
    /// The last byte. It moves, under the lock of front, when an idle runner takes a share of the part or gives it back.
    pub end: AtomicU64,
    /// The first byte that no runner has written. It only grows, so each byte is written once.
    pub front: Mutex<u64>,
    /// The first byte that no runner has received, so that a byte two runners get counts once.
    pub seen: AtomicU64,
    /// The run of the last runner that took the part from the queue.
    pub run: Mutex<Option<Run>>,
    /// The racer that runs, if one does.
    pub race: Mutex<Option<Racer>>,
    /// The racers started, parts::PART_RACES at most.
    pub races: AtomicUsize,
    /// The first runner gave up and left the part to its racer. Read and set under the lock of race.
    pub left: AtomicBool,
    pub done: Flag,
}

impl Part {
    pub fn new((start, end): (u64, u64)) -> Self {
        Part {
            start,
            end: AtomicU64::new(end),
            front: Mutex::new(start),
            seen: AtomicU64::new(start),
            run: Mutex::default(),
            race: Mutex::default(),
            races: AtomicUsize::new(0),
            left: AtomicBool::new(false),
            done: Flag::default(),
        }
    }

    pub fn end(&self) -> u64 {
        self.end.load(Ordering::SeqCst)
    }

    /// The bytes that no runner has received.
    pub fn rest(&self) -> u64 {
        // the end may move up, and more bytes come, between the two reads
        let seen = self.seen.load(Ordering::Relaxed);
        self.end() + 1 - seen
    }
}

/// When a runner took a part, the first byte that no runner had received then, and the seconds to its first byte, once
/// that came.
#[derive(Clone, Copy)]
pub struct Run {
    pub at: Instant,
    pub seen: u64,
    pub wait: Option<f64>,
}

impl Run {
    pub fn new(at: Instant, seen: u64) -> Self {
        Run { at, seen, wait: None }
    }
}

/// When a racer of a part began, the bytes of the part seen then, and what stops it.
pub struct Racer {
    pub began: Instant,
    pub seen: u64,
    pub stop: Arc<Flag>,
}

/// The parts that wait for a runner, and the count of the parts that a runner of a single file took from here and did
/// not end or give back. A batch counts none, so its runners give no part back.
pub struct Queue {
    pub waiting: VecDeque<usize>,
    pub held: usize,
}

/// A pre-sized file and its parts, each written at its offset by whichever runner takes it next. A runner of a single
/// file with no part left takes the end of the open part with the most time left as a new part. It races a slow part too
/// small to split from its front on its own connection, and the first to finish completes the part.
pub struct Parts {
    pub path: PathBuf,
    pub size: u64,
    out: Out,
    /// Only grows, so that an index stays the same part. A split adds its parts at the end, out of order.
    pub parts: Mutex<Vec<Arc<Part>>>,
    /// The count of the parts that create() made; each later one is a share of a part that was split.
    pub planned: usize,
    pub queue: Mutex<Queue>,
    /// The count of the runners that take waiting parts: runner k pauses while k is not below it. All until one is sent.
    pub gate: watch::Sender<usize>,
    /// The bytes per second of each complete part.
    pub speeds: Mutex<Vec<f64>>,
    /// The ETag of the first answer, which the answer to a racer must match.
    pub etag: OnceLock<Option<String>>,
    /// A race or the first request for a share of a part failed, so no other one starts against this host.
    pub refused: AtomicBool,
    /// The runners that look for a part to split or to race.
    pub idle: AtomicUsize,
    /// Held while split() or slowest() picks, so that two runners never take one part at once.
    pub picking: Mutex<()>,
    /// The parts not complete, and the flag set once none is left.
    pub open: AtomicUsize,
    pub complete: Flag,
    /// Set by the first part that fails: it stops the other runners, not the job or the batch.
    pub abort: Flag,
}

impl Parts {
    /// Pre-sizes the file at path for the given parts and the count of runners that download them.
    pub fn create(path: PathBuf, size: u64, ranges: Vec<(u64, u64)>, runners: usize, t: &Tuning) -> Result<Self, Fail> {
        let out = Out::create(&path, size, runners >= t.shared_writer_min_runners)?;
        let parts: Vec<_> = ranges.into_iter().map(|range| Arc::new(Part::new(range))).collect();
        Ok(Parts {
            path,
            size,
            out,
            queue: Mutex::new(Queue { waiting: (0..parts.len()).collect(), held: 0 }),
            gate: watch::Sender::new(usize::MAX),
            speeds: Mutex::default(),
            etag: OnceLock::new(),
            refused: AtomicBool::new(false),
            idle: AtomicUsize::new(0),
            picking: Mutex::default(),
            open: AtomicUsize::new(parts.len()),
            complete: Flag::default(),
            planned: parts.len(),
            parts: Mutex::new(parts),
            abort: Flag::default(),
        })
    }
}

/// What download() fetches of a part: its bytes from `from` to its end, for the runner that took it or for a racer.
#[derive(Clone, Copy)]
pub struct Piece<'a> {
    pub parts: &'a Parts,
    pub i: usize,
    pub part: &'a Part,
    pub from: u64,
    pub race: bool,
    /// The failed tries in a row of the runner on the parts it gave back, which count as tries of this one.
    pub tried: u32,
}

impl<'a> Piece<'a> {
    pub fn range(&self) -> (u64, u64) {
        (self.from, self.part.end())
    }

    /// Whether the runner gives the part back after this failure: the server refused the request, and another runner
    /// that holds a part comes back for this one. A server that caps the requests at a time refuses each one above. One
    /// that caps the connections closes them, so any failure counts while more parts are held than the gate allows.
    pub fn give_back(&self, fail: &Fail) -> bool {
        let mut queue = lock(&self.parts.queue);
        let refused = matches!(fail.status, Some(403 | 429 | 503));
        let over = queue.held > *self.parts.gate.borrow() && !fail.fatal();
        let back = !self.race && (refused || over) && queue.held > 1;
        if back {
            queue.held -= 1;
            queue.waiting.push_front(self.i);
        }
        back
    }

    /// A writer from pos for the answer to a request up to last.
    pub fn writer(&self, pos: u64, last: u64) -> Box<dyn Write + Send + 'a> {
        self.parts.out.writer(pos, last, self.part)
    }

    /// Of n bytes received at pos, those in the part that no runner of it received before.
    pub fn fresh(&self, pos: u64, n: u64) -> u64 {
        // a split moves the end under this lock, so no byte counts for the two parts
        let _end = lock(&self.part.front);
        let to = (pos + n).min(self.part.end() + 1);
        let new = to.saturating_sub(self.part.seen.fetch_max(to, Ordering::Relaxed).max(pos));
        if pos == self.from {
            if let Some(run) = lock(&self.part.run).as_mut() {
                run.wait.get_or_insert(run.at.elapsed().as_secs_f64());
            }
        }
        new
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::body;

    /// A new file of the "shared", "gated" or "own" kind of writer.
    fn out(kind: &str, path: &PathBuf, size: u64) -> Out {
        #[cfg(target_os = "linux")]
        if kind == "gated" {
            let file = fs::File::create(path).unwrap();
            file.set_len(size).unwrap();
            return Out::File(Mutex::new(file));
        }
        Out::create(path, size, kind != "own").map_err(|f| f.message).unwrap()
    }

    #[test]
    fn two_writers_of_one_part_write_each_byte_once_and_none_once_it_is_complete() {
        let dir = crate::job::tests::scratch("writers");
        let path = dir.join("file");
        let data = body(1 << 20);
        for kind in ["shared", "gated", "own"] {
            for round in 0..20 {
                let out = out(kind, &path, data.len() as u64);
                let end = data.len() as u64 - 1;
                let part = Part::new((0, end));
                std::thread::scope(|s| {
                    for step in [1000 + round, 4096 * 3 + 7] {
                        let (out, part, data) = (&out, &part, &data);
                        s.spawn(move || {
                            // the second writer starts where the front is, as a racer does
                            let from = if step == 1000 + round { 0 } else { *lock(&part.front) };
                            let mut w = out.writer(from, end, part);
                            for chunk in data[from as usize..].chunks(step) {
                                w.write_all(chunk).unwrap();
                            }
                            w.flush().unwrap();
                        });
                    }
                });
                assert_eq!(*lock(&part.front), end + 1);
                let mut late = out.writer(0, end, &part);
                late.write_all(&vec![0xff; data.len()]).unwrap();
                late.flush().unwrap();
                drop(late);
                drop(out);
                assert!(fs::read(&path).unwrap() == *data, "{kind} round {round}: wrong bytes");
            }
        }
    }

    #[test]
    fn each_writer_lands_at_its_offset_and_fails_past_its_part() {
        let dir = crate::job::tests::scratch("out");
        let path = dir.join("file");
        for kind in ["shared", "gated", "own"] {
            let out = out(kind, &path, 10);
            let parts = [Part::new((0, 4)), Part::new((5, 9))];
            for (part, bytes) in parts.iter().zip([b"abcde", b"fghij"]) {
                let mut w = out.writer(part.start, part.end(), part);
                w.write_all(&bytes[..2]).unwrap();
                w.write_all(&bytes[2..]).unwrap();
                w.flush().unwrap();
            }
            let mut w = out.writer(8, 9, &parts[1]);
            assert!(w.write_all(b"xyz").is_err(), "a write past the part end was taken");
            drop(w);
            drop(out);
            assert_eq!(fs::read(&path).unwrap(), b"abcdefghij");
        }
    }

    /// The end of a part moves down while its answer comes: the bytes past it are not written, and more bytes than the
    /// request asked for still fail.
    #[test]
    fn a_writer_drops_the_bytes_past_an_end_that_moved() {
        let dir = crate::job::tests::scratch("moved");
        let path = dir.join("file");
        for kind in ["shared", "gated", "own"] {
            let out = out(kind, &path, 10);
            let part = Part::new((0, 9));
            let mut w = out.writer(0, 9, &part);
            w.write_all(b"abcd").unwrap();
            part.end.store(5, Ordering::SeqCst);
            w.write_all(b"efg").unwrap();
            w.write_all(b"hij").unwrap();
            assert!(w.write_all(b"k").is_err(), "{kind}: a byte past the request was taken");
            drop(w);
            drop(out);
            assert_eq!(*lock(&part.front), 6, "{kind}");
            assert_eq!(fs::read(&path).unwrap(), b"abcdef\0\0\0\0", "{kind}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_full_disk_fails_a_shared_file_before_its_first_byte() {
        let name = "part_file::tests::a_full_disk_fails_a_shared_file_before_its_first_byte";
        let Some(dir) = crate::job::tests::small_disk(name, 0) else { return };
        crate::mapped::ANY_FS.store(true, Ordering::SeqCst);
        assert!(matches!(Out::create(&dir.join("fits"), 512 << 10, true), Ok(Out::Map(_))));
        let full = Out::create(&dir.join("full"), 4 << 20, true).err().unwrap();
        assert_eq!((full.kind, full.errno), ("disk", Some(libc::ENOSPC)));
    }
}
