//! The ranged parts of one file. A single URL and the tail boost of a batch both download theirs with one runner.

use crate::fetch::{download, Client, Ctx, Fail, Flag, Stop};
use crate::{Segment, Tuning};
use std::fs;
use std::io::{self, Seek, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Mutex;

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

    /// A writer from pos to the inclusive end; a body that runs past end fails it.
    pub fn writer(&self, pos: u64, end: u64) -> Box<dyn Write + Send + '_> {
        Box::new(At { out: self, pos, end, buf: Vec::new(), own: None })
    }
}

/// Writes from pos, once per 256 KiB through the gate or its own handle, not once per network read.
struct At<'a> {
    out: &'a Out,
    pos: u64,
    end: u64,
    buf: Vec<u8>,
    own: Option<fs::File>,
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
                map.copy(self.pos, data);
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
        let write =
            |file: &mut fs::File| file.seek(io::SeekFrom::Start(self.pos)).and_then(|_| file.write_all(&self.buf));
        match self.out {
            #[cfg(target_os = "linux")]
            Out::Map(_) => return Ok(()),
            #[cfg(target_os = "linux")]
            Out::File(file) => write(&mut file.lock().unwrap_or_else(std::sync::PoisonError::into_inner))?,
            Out::Own(path) => {
                if self.own.is_none() {
                    self.own = Some(fs::OpenOptions::new().write(true).open(path)?);
                }
                write(self.own.as_mut().expect("opened above"))?;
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
mod map {
    use std::io;
    use std::os::fd::AsRawFd;

    /// A shared writable map of a whole file whose blocks are allocated.
    pub struct Map {
        ptr: *mut u8,
        len: usize,
    }

    // the parts copy into ranges that do not overlap, each checked against its own end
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
            // SAFETY: in bounds, and no other writer has these bytes
            unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), self.ptr.add(pos), buf.len()) };
        }
    }

    /// Whether fallocate reserves the blocks, so a write into the map cannot fail for space: ext4 and XFS. A
    /// copy-on-write file system (btrfs, ZFS) allocates at write time, where a full disk would be a SIGBUS. tmpfs
    /// reserves too, but zeroing every page first makes the map slower there than the gated write.
    fn reserves(file: &std::fs::File) -> bool {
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

/// A pre-sized file and its parts, each written at its offset by whichever runner takes it next.
pub struct Parts {
    pub path: PathBuf,
    pub size: u64,
    out: Out,
    ranges: Vec<(u64, u64)>,
    next: AtomicUsize,
    /// Whether each part is complete.
    done: Vec<AtomicBool>,
    /// Set by the first part that fails: it stops the other runners, not the job or the batch.
    pub abort: Flag,
}

/// A failed part, and whether it was the first to fail.
pub struct PartFail {
    pub fail: Fail,
    pub first: bool,
}

impl Parts {
    /// Pre-sizes the file at path for the given parts and the count of runners that download them.
    pub fn create(path: PathBuf, size: u64, ranges: Vec<(u64, u64)>, runners: usize, t: &Tuning) -> Result<Self, Fail> {
        let out = Out::create(&path, size, runners >= t.shared_writer_min_runners)?;
        let done = ranges.iter().map(|_| AtomicBool::new(false)).collect();
        Ok(Parts { path, size, out, ranges, next: AtomicUsize::new(0), done, abort: Flag::default() })
    }

    pub fn count(&self) -> usize {
        self.ranges.len()
    }

    /// The bytes before the first part that is not complete.
    pub fn whole(&self) -> u64 {
        let gap = self.done.iter().position(|d| !d.load(Ordering::Relaxed));
        gap.map_or(self.size, |i| self.ranges[i].0)
    }

    /// Downloads the next part not taken yet until none is left or a stop; a failed part aborts the other runners.
    pub async fn run(&self, client: &Client, ctx: &Ctx, seg: &Segment) -> Result<(), PartFail> {
        let stop = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: None };
        loop {
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(&part) = self.ranges.get(i).filter(|_| !stop.now()) else { break };
            match download(client, ctx, seg, &self.path, Some((&self.out, part)), stop, None).await {
                Ok(n) => self.done[i].store(n.is_some(), Ordering::Relaxed),
                Err(fail) => return Err(PartFail { first: !self.abort.set(), fail }),
            }
        }
        Ok(())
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
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicU64};
    use std::sync::Arc;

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
            for (pos, end, bytes) in [(0, 4, b"abcde"), (5, 9, b"fghij")] {
                let mut w = out.writer(pos, end);
                w.write_all(&bytes[..2]).unwrap();
                w.write_all(&bytes[2..]).unwrap();
                w.flush().unwrap();
            }
            let mut w = out.writer(8, 9);
            assert!(w.write_all(b"xyz").is_err(), "a write past the part end was taken");
            drop(w);
            drop(out);
            assert_eq!(fs::read(&path).unwrap(), b"abcdefghij");
        }
    }

    #[tokio::test]
    async fn one_failed_part_is_the_first_and_it_stops_the_other_runners() {
        let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut tuning = crate::tests::tuning();
        tuning.outage_attempts = 1;
        let ctx = Ctx {
            tuning,
            cancel: Flag::default(),
            bytes: AtomicU64::new(0),
            segmented: false,
            headers: Vec::new(),
            grants: None,
            set: wreq::cookie::Jar::default(),
            jar: Arc::default(),
            anywhere: None,
            prepared: false,
            max_redirects: 10,
            mounts: Vec::new(),
            errors: AtomicU32::new(0),
            h1: AtomicBool::new(false),
            heads: None,
            netrc: Default::default(),
        };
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
            parts.run(&client, &ctx, &seg),
            parts.run(&client, &ctx, &seg),
            parts.run(&client, &ctx, &seg)
        );
        let firsts: Vec<bool> = [a, b, c].into_iter().filter_map(Result::err).map(|f| f.first).collect();
        assert_eq!(firsts.iter().filter(|&&first| first).count(), 1, "{firsts:?}");
        assert!(parts.abort.is_set());
    }
}
