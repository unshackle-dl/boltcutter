//! The pre-sized file of a ranged download, the state of its parts, and the piece of a part that download() fetches.

use crate::job::{Fail, Flag, Tuning};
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

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One part of the file.
pub struct Part {
    pub range: (u64, u64),
    /// The first byte that no runner has written. It only grows, so each byte is written once.
    pub front: Mutex<u64>,
    /// The first byte that no runner has received, so that a byte two runners get counts once.
    pub seen: AtomicU64,
    pub began: OnceLock<Instant>,
    /// The racer that runs, if one does.
    pub race: Mutex<Option<Racer>>,
    /// The racers started, parts::PART_RACES at most.
    pub races: AtomicUsize,
    /// The first runner gave up and left the part to its racer. Read and set under the lock of race.
    pub left: AtomicBool,
    pub done: Flag,
}

/// When a racer of a part began, the bytes of the part seen then, and what stops it.
pub struct Racer {
    pub began: Instant,
    pub seen: u64,
    pub stop: Arc<Flag>,
}

/// A pre-sized file and its parts, each written at its offset by whichever runner takes it next. A runner with no part
/// left races the slowest open part from its front on its own connection, and the first to finish completes the part.
pub struct Parts {
    pub path: PathBuf,
    pub size: u64,
    out: Out,
    pub parts: Vec<Part>,
    pub next: AtomicUsize,
    /// The bytes per second of each complete part.
    pub speeds: Mutex<Vec<f64>>,
    /// The ETag of the first answer, which the answer to a racer must match.
    pub etag: OnceLock<Option<String>>,
    /// A race failed, so no other race starts against this host.
    pub refused: AtomicBool,
    /// The runners that look for a part to race.
    pub idle: AtomicUsize,
    /// Held while slowest() picks, so that two runners never race one part at once.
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
}

/// What download() fetches of a part: its bytes from `from` to its end, for the runner that took it or for a racer.
#[derive(Clone, Copy)]
pub struct Piece<'a> {
    pub parts: &'a Parts,
    pub i: usize,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::body;

    #[test]
    fn two_writers_of_one_part_write_each_byte_once_and_none_once_it_is_complete() {
        let dir = crate::job::tests::scratch("writers");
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

    #[test]
    fn each_writer_lands_at_its_offset_and_fails_past_its_part() {
        let dir = crate::job::tests::scratch("out");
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
}
