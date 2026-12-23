//! boltcutter decrypt: one JSON line on stdin names an input file, a new output file and the content keys, and the CENC
//! fragments of the input are decrypted on all cores into the output, which has the same length. The input keeps its
//! bytes. The events go to stdout as for a job: refused (with its reason), error, or done. The exit code is 0 when done,
//! 1 on an error, 2 for a bad request and 3 for a refusal. The end of stdin cancels. A refusal, an error or a cancel
//! removes the output.

use crate::cenc::{header, refuse, Init, Keys, Refusal};
use crate::job::{emit, end, fatal, Fail, ENDED};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// The bytes before the first moof: the ftyp, the moov and what a writer puts beside them.
pub(crate) const HEAD_MAX: u64 = 64 << 20;
const MOOF_MAX: u64 = 64 << 20;
const FRAGMENTS_MAX: usize = 1 << 22;
/// The buffers of all workers together. A fragment larger than this runs alone, up to FRAGMENT_MAX.
const MEMORY: u64 = 1 << 30;
const FRAGMENT_MAX: u64 = 1 << 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    input: PathBuf,
    output: PathBuf,
    /// The content keys by KID, both in hex.
    keys: HashMap<String, String>,
    /// The content keys by track ID, for a track whose KID has no key.
    #[serde(default)]
    track_keys: HashMap<u32, String>,
}

pub(crate) enum Stop {
    Refused(Refusal),
    Failed(Fail),
    Cancelled,
}

impl From<Refusal> for Stop {
    fn from(r: Refusal) -> Self {
        Stop::Refused(r)
    }
}

/// A key, KID or IV of a request or job; a bad one stops the process with an event that does not hold it.
pub(crate) fn key16(hex: &str, what: &str) -> [u8; 16] {
    unhex(hex)
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| fatal(format!("bad request: a {what} is not 32 hex digits")))
}

pub(crate) fn unhex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len()).step_by(2).map(|i| hex.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
}

/// The refused event of a refusal.
pub(crate) fn emit_refused(r: Refusal) {
    emit(serde_json::json!({"ev": "refused", "reason": r.reason, "message": r.message}));
}

pub fn main() -> i32 {
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
        fatal("bad request: no request line on stdin".to_owned());
    }
    let request: Request = serde_json::from_str(&line).unwrap_or_else(|e| fatal(format!("bad request: {e}")));
    let keys = Keys {
        by_kid: request.keys.iter().map(|(kid, key)| (key16(kid, "KID"), key16(key, "key"))).collect(),
        by_track: request.track_keys.iter().map(|(&id, key)| (id, key16(key, "key"))).collect(),
    };
    if fs::canonicalize(&request.output).is_ok_and(|o| fs::canonicalize(&request.input).is_ok_and(|i| i == o)) {
        fatal("bad request: the output is the input".to_owned());
    }
    std::thread::spawn(|| {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        end();
    });
    let started = Instant::now();
    match decrypt(&request, &keys, &ENDED) {
        Ok((fragments, samples, workers)) => {
            let secs = started.elapsed().as_secs_f64();
            emit(
                serde_json::json!({"ev": "done", "fragments": fragments, "samples": samples, "workers": workers, "secs": secs}),
            );
            0
        }
        Err(Stop::Refused(r)) => {
            emit_refused(r);
            3
        }
        Err(Stop::Failed(fail)) => {
            emit(serde_json::json!({"ev": "error", "kind": fail.kind, "errno": fail.errno, "message": fail.message}));
            1
        }
        Err(Stop::Cancelled) => {
            emit(serde_json::json!({"ev": "error", "kind": "cancelled", "message": "cancelled"}));
            1
        }
    }
}

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], pos: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, pos)
}

#[cfg(windows)]
fn read_at(f: &File, mut buf: &mut [u8], mut pos: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(f, buf, pos)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => (buf, pos) = (&mut buf[n..], pos + n as u64),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn write_at(f: &File, buf: &[u8], pos: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, buf, pos)
}

#[cfg(windows)]
fn write_at(f: &File, mut buf: &[u8], mut pos: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_write(f, buf, pos)? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            n => (buf, pos) = (&buf[n..], pos + n as u64),
        }
    }
    Ok(())
}

/// The start of each top-level moof and the size of its fragment, up to the next moof or the end, of the len bytes that
/// read gives at an offset. A whole file must hold a moof: a WebM file, one that is no ISO BMFF and a progressive one
/// are refused. A segment (whole false) may hold no moof, and a moov in it is a second one. A fragment too large to
/// decrypt is refused. Fewer than 8 bytes after the last box are padding, as cenc::children reads them, and the last
/// fragment keeps them; with no box before them they are refused.
pub(crate) fn moofs(
    len: u64,
    whole: bool,
    read: impl Fn(&mut [u8], u64) -> io::Result<()>,
) -> Result<Vec<(u64, u64)>, Stop> {
    let input = |e| Stop::Failed(Fail::file(e, Path::new("input")));
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < len {
        let mut head = [0u8; 16];
        let n = (len - pos).min(16) as usize;
        if n < 8 {
            if pos == 0 {
                return Err(refuse("structure", format!("{n} bytes and no box")).into());
            }
            break;
        }
        read(&mut head[..n], pos).map_err(input)?;
        if whole && pos == 0 && head[..4] == [0x1a, 0x45, 0xdf, 0xa3] {
            return Err(refuse("webm", "a WebM file").into());
        }
        if !head[4..8].iter().all(|b| b.is_ascii_alphanumeric() || b" -_@\xa9".contains(b)) {
            let what = if whole && pos == 0 { "not_mp4" } else { "structure" };
            return Err(refuse(what, format!("no box at byte {pos}")).into());
        }
        let (kind, size, _) = header(&head[..n], pos, len - pos)?;
        if &kind == b"moov" && (!whole || !out.is_empty()) {
            return Err(refuse("structure", format!("a second moov at byte {pos}")).into());
        }
        if &kind == b"moof" {
            if out.len() == FRAGMENTS_MAX {
                return Err(refuse("too_large", format!("more than {FRAGMENTS_MAX} fragments")).into());
            }
            out.push((pos, size));
        }
        pos += size;
    }
    if whole && out.is_empty() {
        return Err(refuse("progressive", "no moof box").into());
    }
    let mut chunks = Vec::with_capacity(out.len());
    for (i, &(pos, size)) in out.iter().enumerate() {
        let chunk = out.get(i + 1).map_or(len, |next| next.0) - pos;
        if size > MOOF_MAX || chunk > FRAGMENT_MAX {
            return Err(refuse("too_large", format!("a fragment of {chunk} bytes at byte {pos}")).into());
        }
        chunks.push((pos, chunk));
    }
    Ok(chunks)
}

/// Decrypts request.input into request.output; the number of fragments, samples and workers. A set ended cancels it.
fn decrypt(request: &Request, keys: &Keys, ended: &AtomicBool) -> Result<(usize, u64, usize), Stop> {
    let input = File::open(&request.input).map_err(|e| Stop::Failed(Fail::file(e, &request.input)))?;
    let read_err = |e| Stop::Failed(Fail::file(e, &request.input));
    let len = input.metadata().map_err(read_err)?.len();
    let chunks = moofs(len, true, |buf, pos| read_at(&input, buf, pos))?;
    let first = chunks[0].0;
    if first > HEAD_MAX {
        return Err(refuse("too_large", format!("{first} bytes before the first moof")).into());
    }
    let mut head = vec![0u8; first as usize];
    read_at(&input, &mut head, 0).map_err(read_err)?;
    let init = Init::new(&mut head, keys)?;

    let largest = chunks.iter().map(|c| c.1).max().unwrap_or(1).max(1);
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let workers = cores.min((MEMORY / largest).max(1) as usize).min(chunks.len());
    // a hard link of the input at the output name must not be truncated with it
    let _ = fs::remove_file(&request.output);
    let write_err = |e| Stop::Failed(Fail::file(e, &request.output));
    let out = Output::create(&request.output, len).map_err(write_err);
    let result = out.and_then(|out| {
        // a write() of the head fails cleanly on a full disk, where a store into the mapping would fault
        write_at(&out.file, &head, 0).map_err(write_err)?;
        let next = AtomicUsize::new(0);
        let total = AtomicU64::new(0);
        let failed: Mutex<Option<Stop>> = Mutex::new(None);
        let stopped = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = Vec::new();
                    while let Some(&(pos, size)) = chunks.get(next.fetch_add(1, Ordering::Relaxed)) {
                        if stopped.load(Ordering::Relaxed) {
                            return;
                        }
                        let stop = match out.fragment(&input, &init, &mut buf, pos, size) {
                            _ if ended.load(Ordering::Relaxed) => Stop::Cancelled,
                            Ok(n) => {
                                total.fetch_add(n, Ordering::Relaxed);
                                continue;
                            }
                            Err(Step::Read(e)) => read_err(e),
                            Err(Step::Write(e)) => write_err(e),
                            Err(Step::Refused(r)) => Stop::Refused(r),
                        };
                        stopped.store(true, Ordering::Relaxed);
                        failed.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert(stop);
                        return;
                    }
                });
            }
        });
        match failed.into_inner().unwrap_or_else(|p| p.into_inner()) {
            Some(stop) => Err(stop),
            None => Ok(total.into_inner()),
        }
    });
    if result.is_err() {
        let _ = fs::remove_file(&request.output);
    }
    result.map(|samples| (chunks.len(), samples, workers))
}

/// How one fragment failed: reading the input, writing the output, or decrypting it.
enum Step {
    Read(io::Error),
    Write(io::Error),
    Refused(Refusal),
}

/// The output file. On unix it is one shared writable mapping that every worker reads its fragment into and decrypts
/// in place: page faults run in parallel, where write() calls into one file queue on its inode lock. Elsewhere the
/// workers write their fragments one at a time.
struct Output {
    file: File,
    #[cfg(unix)]
    map: Option<Mapping>,
    writer: Mutex<()>,
}

impl Output {
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn create(path: &Path, len: u64) -> io::Result<Output> {
        let file = File::options().read(true).write(true).create_new(true).open(path)?;
        #[cfg(unix)]
        {
            // a mapped page that the filesystem cannot store faults, so a full disk must show before the first page
            if free_space(&file).is_some_and(|free| free < len) {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            file.set_len(len)?;
            let map = Mapping::new(&file, len);
            Ok(Output { file, map, writer: Mutex::new(()) })
        }
        #[cfg(not(unix))]
        Ok(Output { file, writer: Mutex::new(()) })
    }

    /// Copies the size bytes of the input at pos into the output, decrypted; the number of samples it decrypted.
    fn fragment(&self, input: &File, init: &Init, buf: &mut Vec<u8>, pos: u64, size: u64) -> Result<u64, Step> {
        #[cfg(unix)]
        if let Some(map) = &self.map {
            // SAFETY: each worker takes a fragment of its own, and fragments do not overlap
            let out = unsafe { map.slice(pos, size as usize) };
            // the kernel faults in the pages of out while it reads, so a page that the filesystem cannot store fails
            // the read with EFAULT
            read_at(input, out, pos).map_err(|e| match e.raw_os_error() {
                Some(libc::EFAULT) => Step::Write(io::Error::from_raw_os_error(libc::ENOSPC)),
                _ => Step::Read(e),
            })?;
            return init.decrypt(out, Some(pos)).map_err(Step::Refused);
        }
        buf.resize(size as usize, 0);
        read_at(input, buf, pos).map_err(Step::Read)?;
        let samples = init.decrypt(buf, Some(pos)).map_err(Step::Refused)?;
        // one writer at a time: threads that write one file at once queue on its inode lock and spin
        let _one = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        write_at(&self.file, buf, pos).map_err(Step::Write)?;
        Ok(samples)
    }
}

#[cfg(unix)]
#[allow(clippy::useless_conversion)] // the statvfs fields are 32 bits on some systems
fn free_space(file: &File) -> Option<u64> {
    use std::os::fd::AsRawFd;
    // SAFETY: statvfs is plain data that fstatvfs fills
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor and a statvfs to fill
    (unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stat) } == 0)
        .then(|| u64::from(stat.f_bavail).saturating_mul(u64::from(stat.f_frsize)))
}

/// A shared writable mapping of a whole file.
#[cfg(unix)]
struct Mapping {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the workers write disjoint ranges of the mapping
#[cfg(unix)]
unsafe impl Sync for Mapping {}

#[cfg(unix)]
impl Mapping {
    /// None when the filesystem cannot map the file: the workers then write it.
    fn new(file: &File, len: u64) -> Option<Mapping> {
        use std::os::fd::AsRawFd;
        let len = usize::try_from(len).ok().filter(|&n| n > 0)?;
        let (rw, shared) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED);
        // SAFETY: a new mapping of len bytes of an open file, which Drop unmaps
        let ptr = unsafe { libc::mmap(std::ptr::null_mut(), len, rw, shared, file.as_raw_fd(), 0) };
        (ptr != libc::MAP_FAILED).then_some(Mapping { ptr: ptr.cast(), len })
    }

    /// The size bytes at pos, which the caller alone may use.
    ///
    /// # Safety
    /// No two live slices overlap.
    #[allow(clippy::mut_from_ref)]
    unsafe fn slice(&self, pos: u64, size: usize) -> &mut [u8] {
        let pos = pos as usize;
        assert!(pos.checked_add(size).is_some_and(|end| end <= self.len));
        std::slice::from_raw_parts_mut(self.ptr.add(pos), size)
    }
}

#[cfg(unix)]
impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the mapping that new made, unmapped once
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cenc::tests::{decrypted, whole_file};
    use crate::job::tests::scratch;

    fn request(dir: &Path) -> Request {
        Request {
            input: dir.join("in.mp4"),
            output: dir.join("out.mp4"),
            keys: HashMap::new(),
            track_keys: HashMap::new(),
        }
    }

    fn reason(result: Result<(usize, u64, usize), Stop>) -> &'static str {
        match result {
            Err(Stop::Refused(r)) => r.reason,
            _ => "not refused",
        }
    }

    #[test]
    fn a_file_decrypts_into_a_new_file_and_a_hard_link_at_the_output_keeps_the_input() {
        let dir = scratch("decrypt");
        let (file, clear, keys) = whole_file();
        let r = request(&dir);
        fs::write(&r.input, &file).unwrap();
        fs::hard_link(&r.input, &r.output).unwrap();
        assert!(matches!(decrypt(&r, &keys, &ENDED), Ok((3, 12, _))));
        assert_eq!(fs::read(&r.input).unwrap(), file);
        let out = fs::read(&r.output).unwrap();
        assert_eq!(out.len(), file.len());
        let boxes = crate::cenc::children(&out, 0, out.len()).unwrap();
        let found: Vec<u8> = boxes.iter().filter(|b| b.is(b"mdat")).flat_map(|b| out[b.body..b.end].to_vec()).collect();
        assert_eq!(found, clear);
    }

    #[test]
    fn fewer_than_8_bytes_after_the_last_box_are_padding_that_the_output_keeps() {
        let dir = scratch("decrypt-padding");
        let (file, _, keys) = whole_file();
        let want = decrypted(&file, &keys);
        let r = request(&dir);
        for pad in [&[0u8][..], &[0xab, 0, 7, 0xff, 1, 2, 3]] {
            fs::write(&r.input, [&file[..], pad].concat()).unwrap();
            assert!(matches!(decrypt(&r, &keys, &ENDED), Ok((3, 12, _))));
            assert_eq!(fs::read(&r.output).unwrap(), [&want[..], pad].concat());
        }
        assert!(matches!(moofs(3, false, |_, _| Ok(())), Err(Stop::Refused(_))), "a segment of padding alone");
    }

    #[test]
    fn a_cancel_leaves_no_output() {
        let dir = scratch("decrypt-cancel");
        let (file, _, keys) = whole_file();
        let r = request(&dir);
        fs::write(&r.input, &file).unwrap();
        assert!(matches!(decrypt(&r, &keys, &AtomicBool::new(true)), Err(Stop::Cancelled)));
        assert!(!r.output.exists());
    }

    #[test]
    fn what_it_refuses_leaves_no_output() {
        let dir = scratch("refuse");
        let (file, _, keys) = whole_file();
        let r = request(&dir);
        let first_moof = file.windows(4).position(|w| w == b"moof").unwrap() - 4;
        // the last fragment names a track that the moov lacks
        let mut last_bad = file.clone();
        let tfhd = file.windows(4).rposition(|w| w == b"tfhd").unwrap();
        last_bad[tfhd + 11] = 9;
        for (bytes, keys, want) in [
            (file.clone(), Keys::default(), "no_key"),
            (file[..first_moof].to_vec(), keys.clone(), "progressive"),
            ([&[0x1a, 0x45, 0xdf, 0xa3][..], &[0; 40]].concat(), keys.clone(), "webm"),
            (vec![0xff; 64], keys.clone(), "not_mp4"),
            (vec![0; 7], keys.clone(), "structure"),
            (file[..file.len() - 1].to_vec(), keys.clone(), "structure"),
            ([&file[..], &file[..first_moof]].concat(), keys.clone(), "structure"),
            (last_bad, keys.clone(), "structure"),
        ] {
            fs::write(&r.input, &bytes).unwrap();
            assert_eq!(reason(decrypt(&r, &keys, &ENDED)), want);
            assert!(!r.output.exists(), "{want}");
        }
    }
}
