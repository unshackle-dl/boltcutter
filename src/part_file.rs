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

/// One part of the file.
pub struct Part {
    pub range: (u64, u64),
    /// The first byte that no runner has written. It only grows, so each byte is written once.
    pub front: Mutex<u64>,
    /// The first byte that no runner has received, so that a byte two runners get counts once.
    pub seen: AtomicU64,
    /// When a runner last took the part from the queue, and the first byte that no runner had received then.
    pub began: Mutex<Option<(Instant, u64)>>,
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

/// The parts that wait for a runner, and the count of the parts that a runner of a single file took from here and did
/// not end or give back. A batch counts none, so its runners give no part back.
pub struct Queue {
    pub waiting: VecDeque<usize>,
    pub held: usize,
}

/// A pre-sized file and its parts, each written at its offset by whichever runner takes it next. A runner with no part
/// left races the slowest open part from its front on its own connection, and the first to finish completes the part.
pub struct Parts {
    pub path: PathBuf,
    pub size: u64,
    out: Out,
    pub parts: Vec<Part>,
    pub queue: Mutex<Queue>,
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
                began: Mutex::default(),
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
            queue: Mutex::new(Queue { waiting: (0..parts.len()).collect(), held: 0 }),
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
    /// The failed tries in a row of the runner on the parts it gave back, which count as tries of this one.
    pub tried: u32,
}

impl<'a> Piece<'a> {
    fn part(&self) -> &'a Part {
        &self.parts.parts[self.i]
    }

    pub fn range(&self) -> (u64, u64) {
        (self.from, self.part().range.1)
    }

    /// Whether the runner gives the part back after this failure: the server refused the request, and another runner
    /// that holds a part comes back for this one. A server that caps the requests at a time refuses each one above.
    pub fn give_back(&self, fail: &Fail) -> bool {
        let mut queue = lock(&self.parts.queue);
        let back = !self.race && matches!(fail.status, Some(403 | 429 | 503)) && queue.held > 1;
        if back {
            queue.held -= 1;
            queue.waiting.push_front(self.i);
        }
        back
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
