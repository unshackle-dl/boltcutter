//! The merge of a segment batch into its output while the batch downloads: one ordered writer per output.
//!
//! A finished segment waits in memory until the writer reaches it. The segments in memory share one byte budget per
//! process: a body that does not fit when its response arrives goes to its segment file, as in a batch with no merge,
//! and the writer reads that file back at its turn. So no segment waits for memory. Before the writer, on a blocking
//! thread, a segment whose body is one whole gzip member is inflated and then decrypted: CENC with the init of the job,
//! which sends a kids event with the KIDs of each traf, or AES-128-CBC with its own key and IV. In a merge that does not
//! decrypt CENC, a PIFF senc box (Smooth Streaming) becomes a senc box. The writer
//! sends its cursor and length in a merged event about every 5 s. With keep, the bytes are on disk before that event,
//! and a failed or cancelled batch leaves each finished segment that the output does not hold in its segment file, a
//! decrypted one as <segment>.clear.

use crate::cenc::{children, fourcc, hex, refuse, Aes, Init, Keys, Refusal, PIFF_SENC};
use crate::decrypt::{emit_refused, key16, moofs, unhex, HEAD_MAX};
use crate::job::{dev_path, emit, fatal, report, Fail, Segment};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const CHECKPOINT: Duration = Duration::from_secs(5);

/// The merge of a job: where its segments go and what each one needs on the way.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Merge {
    pub output: PathBuf,
    /// The bytes of the output that a resumed merge keeps; 0 starts a new output with the init.
    #[serde(default)]
    pub length: u64,
    /// The init segment in hex: the head of a new output, and the moov that CENC decryption reads.
    #[serde(default)]
    pub init: Option<String>,
    /// The CENC content keys by KID, and by track ID for a track whose KID has none, in hex.
    #[serde(default)]
    pub keys: HashMap<String, String>,
    #[serde(default)]
    pub track_keys: HashMap<u32, String>,
    /// The AES-128 key and IV of each segment in hex, null for a clear one.
    #[serde(default)]
    pub aes: Vec<Option<(String, String)>>,
    /// The per-sample IV size of the senc box that a PIFF senc box becomes in a merge that does not decrypt CENC.
    #[serde(default)]
    pub piff: Option<u8>,
    /// The most bytes that one gzip body may inflate to.
    pub inflate_max: u64,
    /// The output resumes: a merged event vouches for bytes on disk, and a failure keeps the finished segments.
    #[serde(default)]
    pub keep: bool,
    /// The bytes of finished segments that this process may hold in memory.
    pub memory: u64,
}

static HELD: AtomicU64 = AtomicU64::new(0);
static BUDGET: AtomicU64 = AtomicU64::new(0);

/// A segment body in memory, which holds its bytes of the budget until it drops.
pub struct Held {
    pub buf: Vec<u8>,
    size: u64,
}

impl Held {
    /// A body of n bytes, when they fit in the budget.
    pub fn new(n: u64) -> Option<Held> {
        let budget = BUDGET.load(Ordering::Relaxed);
        HELD.try_update(Ordering::Relaxed, Ordering::Relaxed, |held| held.checked_add(n).filter(|&h| h <= budget))
            .ok()?;
        Some(Held { buf: Vec::with_capacity(usize::try_from(n).unwrap_or_default()), size: n })
    }

    /// The budget counts the bytes the body has now: an inflated body can go over it, which then takes no new body.
    fn settle(&mut self) {
        let now = self.buf.len() as u64;
        HELD.fetch_add(now, Ordering::Relaxed);
        HELD.fetch_sub(self.size, Ordering::Relaxed);
        self.size = now;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.fetch_sub(self.size, Ordering::Relaxed);
    }
}

/// A segment on its way to the writer: a body in memory ready to write, with whether it differs from the body the
/// server sent, or a segment file, clear when an earlier run decrypted it.
enum Piece {
    Held(Held, bool),
    File(PathBuf, bool),
}

enum Stop {
    Refused(Refusal),
    Failed(Fail),
}

/// How each segment of the job becomes its bytes of the output.
struct Work {
    init: Option<Init>,
    aes: Vec<Option<(Aes, [u8; 16])>>,
    piff: Option<u8>,
    inflate_max: u64,
    output: PathBuf,
    paths: Vec<PathBuf>,
    /// The first stop: FAILED or REFUSED, 0 while none. Either one stops the batch and the writer; after a refusal
    /// unshackle merges the track again, so no segment stays for a next run.
    stop: AtomicU8,
}

const FAILED: u8 = 1;
const REFUSED: u8 = 2;
const GZIP: [u8; 3] = [0x1f, 0x8b, 0x08];

impl Work {
    fn broken(&self) -> bool {
        self.stop.load(Ordering::SeqCst) != 0
    }

    fn decrypts(&self) -> bool {
        self.init.is_some() || self.aes.iter().any(Option::is_some)
    }

    fn name(&self, i: usize) -> String {
        self.paths[i].file_name().unwrap_or_default().to_string_lossy().into_owned()
    }

    /// Segment i as the output takes it; true when its bytes differ from the body the server sent.
    fn process(&self, i: usize, buf: &mut Vec<u8>) -> Result<bool, Stop> {
        let mut changed = inflate(buf, self.inflate_max).map_err(|()| {
            Stop::Failed(Fail::io(format!("Segment {} inflates beyond {} bytes", self.name(i), self.inflate_max)))
        })?;
        changed |= self.convert(i, buf)?;
        if let Some((aes, iv)) = self.aes.get(i).and_then(Option::as_ref).filter(|_| self.init.is_none()) {
            if let Some(note) = aes128(aes, *iv, buf) {
                emit(
                    serde_json::json!({"ev": "aes", "index": i, "note": note, "bytes": buf.len(), "file": self.name(i)}),
                );
            }
            changed = true;
        }
        Ok(changed)
    }

    /// The steps of process that keep the length of segment i: CENC decryption, else the PIFF rewrite, which would drop
    /// the KID that decryption reads from an override.
    fn convert(&self, i: usize, buf: &mut [u8]) -> Result<bool, Stop> {
        let mut changed = false;
        if let Some(init) = &self.init {
            // a segment must hold whole boxes as each part of a whole file does, so both decrypt alike; padding after
            // them joins the last box, so the merged output stays a run of boxes
            let len = buf.len() as u64;
            moofs(len, false, |out, pos| {
                out.copy_from_slice(&buf[pos as usize..pos as usize + out.len()]);
                Ok(())
            })
            .map_err(|stop| match stop {
                crate::decrypt::Stop::Refused(r) => Stop::Refused(r),
                _ => Stop::Failed(Fail::io(format!("cannot read segment {}", self.name(i)))),
            })?;
            absorb_padding(buf).map_err(Stop::Refused)?;
            let mut kids = Vec::new();
            init.decrypt_kids(buf, None, &mut kids).map_err(Stop::Refused)?;
            let kids: Vec<Vec<String>> = kids.iter().map(|traf| traf.iter().map(|kid| hex(kid)).collect()).collect();
            emit(serde_json::json!({"ev": "kids", "index": i, "kids": kids}));
            changed = true;
        } else if let Some(size) = self.piff {
            changed = piff_to_cenc(buf, size);
        }
        Ok(changed)
    }

    /// Whether segment i is AES-128, whose length the output learns only from its decryption.
    fn unpads(&self, i: usize) -> bool {
        self.init.is_none() && self.aes.get(i).is_some_and(Option::is_some)
    }

    /// The segment file at path, open at its start, with the length it gives the output when that is the length of
    /// the file: not for an AES-128 or a gzip body.
    fn fixed(&self, i: usize, path: &Path, clear: bool) -> io::Result<(File, Option<u64>)> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        if clear {
            return Ok((file, Some(len)));
        }
        if self.unpads(i) {
            return Ok((file, None));
        }
        let mut magic = [0; 3];
        let n = file.read(&mut magic)?;
        file.seek(SeekFrom::Start(0))?;
        Ok((file, (magic[..n] != GZIP).then_some(len)))
    }

    /// Writes segment i into out, its range of the output: from bytes read into memory before, from its body, or from
    /// its segment file, open at its start, whose length fixed out.
    fn copy(&self, i: usize, piece: &Piece, src: Src, out: &mut [u8]) -> Result<(), Stop> {
        match (src, piece) {
            (Src::Read(held), _) => out.copy_from_slice(&held.buf),
            (_, Piece::Held(held, _)) => out.copy_from_slice(&held.buf),
            (Src::File(mut file), Piece::File(path, clear)) => {
                file.read_exact(out).map_err(|e| Stop::Failed(Fail::file(e, path)))?;
                if !clear {
                    self.convert(i, out)?;
                }
            }
            (Src::Body, Piece::File(..)) => {}
        }
        Ok(())
    }

    /// The length that segment i gives the output and where a copy takes its bytes: from read, the bytes read into
    /// memory before, if any. No source when only a read of its segment file gives its length.
    fn source(&self, i: usize, piece: &Piece, read: Option<Held>) -> Result<(u64, Option<Src>), Fail> {
        match (piece, read) {
            (_, Some(held)) => Ok((held.buf.len() as u64, Some(Src::Read(held)))),
            (Piece::Held(held, _), None) => Ok((held.buf.len() as u64, Some(Src::Body))),
            (Piece::File(path, clear), None) => match self.fixed(i, path, *clear) {
                Ok((file, len)) => Ok((len.unwrap_or(0), len.map(|_| Src::File(file)))),
                Err(e) => Err(Fail::file(e, path)),
            },
        }
    }

    /// Whether segment i goes out as its file holds it: no decryption, no PIFF rewrite and no gzip body. Leaves the
    /// file at its start.
    fn keeps(&self, i: usize, file: &mut File) -> io::Result<bool> {
        if self.init.is_some() || self.piff.is_some() || self.aes.get(i).is_some_and(Option::is_some) {
            return Ok(false);
        }
        let mut magic = [0; 3];
        let n = file.read(&mut magic)?;
        file.seek(SeekFrom::Start(0))?;
        Ok(magic[..n] != GZIP)
    }

    /// Stops the batch with the event of the first stop; a later one sends nothing.
    fn fail(&self, i: usize, stop: Stop) {
        let code = if matches!(stop, Stop::Refused(_)) { REFUSED } else { FAILED };
        if self.stop.compare_exchange(0, code, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return;
        }
        match stop {
            Stop::Refused(r) => emit_refused(r),
            Stop::Failed(fail) => report(i, &fail),
        }
    }

    /// Writes segment i to out, reading and processing a segment file first and removing it after; its bytes.
    fn append(&self, i: usize, piece: Piece, mut out: &File) -> Result<u64, Stop> {
        let written = |e| Stop::Failed(Fail::file(e, &self.output));
        match piece {
            Piece::Held(held, _) => {
                out.write_all(&held.buf).map_err(written)?;
                Ok(held.buf.len() as u64)
            }
            Piece::File(path, clear) => {
                let read = |e| Stop::Failed(Fail::file(e, &path));
                let mut file = File::open(&path).map_err(read)?;
                if clear || self.keeps(i, &mut file).map_err(read)? {
                    // io::copy of one file into another copies in the kernel where the system can, and in
                    // blocks of the BufReader elsewhere
                    let n = io::copy(&mut io::BufReader::with_capacity(1 << 20, file), &mut out).map_err(written)?;
                    let _ = fs::remove_file(&path);
                    return Ok(n);
                }
                let mut buf = Vec::new();
                file.read_to_end(&mut buf).map_err(read)?;
                self.process(i, &mut buf)?;
                out.write_all(&buf).map_err(written)?;
                let _ = fs::remove_file(&path);
                Ok(buf.len() as u64)
            }
        }
    }

    /// Leaves each finished segment in memory in its segment file for the next run: a decrypted one as .clear, any other
    /// under its own name as the merge left it, which a second pass leaves as it is. One that inflated into another gzip
    /// body goes, as a second pass would inflate it again.
    fn spill(&self, ready: BTreeMap<usize, Piece>) {
        for (i, piece) in ready {
            let Piece::Held(held, changed) = piece else { continue };
            let path = match (self.decrypts(), changed) {
                (true, _) => clear_path(&self.paths[i]),
                (false, true) if held.buf.starts_with(&GZIP) => continue,
                (false, _) => self.paths[i].clone(),
            };
            let part = dev_path(&path);
            if fs::write(&part, &held.buf).and_then(|()| fs::rename(&part, &path)).is_err() {
                let _ = fs::remove_file(&part);
            }
        }
    }
}

/// The name of a segment once a merge or unshackle decrypted it, as segment_store.decrypted names it.
pub fn clear_path(path: &Path) -> PathBuf {
    path.with_extension("clear")
}

/// Inflates in place a body that is one whole gzip member, which a CDN can send with no Content-Encoding, as
/// inflate_gzip of unshackle does; true when it did. Any other body stays: AES-128 ciphertext can start with the gzip
/// magic too. Err when it inflates beyond max.
fn inflate(buf: &mut Vec<u8>, max: u64) -> Result<bool, ()> {
    if !buf.starts_with(&GZIP) {
        return Ok(false);
    }
    let mut member = flate2::bufread::GzDecoder::new(&buf[..]);
    let mut out = Vec::new();
    if (&mut member).take(max.saturating_add(1)).read_to_end(&mut out).is_err() {
        return Ok(false);
    }
    if out.len() as u64 > max {
        return Err(());
    }
    if !member.into_inner().is_empty() {
        return Ok(false);
    }
    *buf = out;
    Ok(true)
}

/// The boxes of b[start..end] as iter_boxes of unshackle's ism_init walks them: its start, type, body and end, which can
/// pass end. The walk stops at a box it cannot follow.
fn walk(b: &[u8], start: usize, end: usize) -> Vec<(usize, [u8; 4], usize, usize)> {
    let mut out = Vec::new();
    let mut at = start;
    while at + 8 <= end {
        let mut size = u64::from(u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]));
        let kind = [b[at + 4], b[at + 5], b[at + 6], b[at + 7]];
        let mut head = 8;
        if size == 1 {
            let Some(large) = b.get(at + 8..at + 16) else { break };
            size = u64::from_be_bytes(large.try_into().unwrap_or_default());
            head = 16;
        }
        if size == 0 {
            size = (end - at) as u64;
        }
        if size < head as u64 {
            break;
        }
        if &kind == b"uuid" && at + head + 16 <= end {
            head += 16;
        }
        let Some(box_end) = usize::try_from(size).ok().and_then(|s| at.checked_add(s)) else { break };
        out.push((at, kind, at + head, box_end));
        at = box_end;
    }
    out
}

fn u24(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([0, b[at], b[at + 1], b[at + 2]])
}

/// Rewrites in place each PIFF sample encryption box of the trafs of a fragment as a senc box and a free box of the
/// same size, as piff_senc_to_cenc of unshackle's ism_init does: a traf with a senc box, and an override header that
/// names another algorithm or IV size, stay as they are. True when it rewrote one.
fn piff_to_cenc(b: &mut [u8], iv_size: u8) -> bool {
    let limit = b.len();
    let trafs: Vec<(usize, usize)> = walk(b, 0, limit)
        .into_iter()
        .filter(|m| &m.1 == b"moof")
        .flat_map(|(_, _, body, end)| walk(b, body, end.min(limit)))
        .filter(|t| &t.1 == b"traf")
        .map(|(_, _, body, end)| (body, end.min(limit)))
        .collect();
    let mut changed = false;
    for (body, end) in trafs {
        if walk(b, body, end).iter().any(|c| &c.1 == b"senc") {
            continue;
        }
        let mut at = body;
        while at + 8 <= end {
            let size = u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) as usize;
            if size < 8 || at + size > end {
                break;
            }
            if size >= 28 && &b[at + 4..at + 8] == b"uuid" && b[at + 8..at + 24] == PIFF_SENC {
                let (version, flags) = (b[at + 24], u24(b, at + 25));
                let strip = if flags & 1 != 0 { 20 } else { 0 };
                // AlgorithmID 2 is AES-CBC, and another IV size misreads every IV: the decrypter fails on such a box
                let other = strip > 0 && (size < 28 + strip || u24(b, at + 28) != 1 || b[at + 31] != iv_size);
                if !other {
                    let payload = size - 28 - strip;
                    b.copy_within(at + 28 + strip..at + size, at + 12);
                    b[at..at + 4].copy_from_slice(&((12 + payload) as u32).to_be_bytes());
                    b[at + 4..at + 8].copy_from_slice(b"senc");
                    b[at + 8..at + 12].copy_from_slice(&((u32::from(version) << 24) | (flags & !1)).to_be_bytes());
                    let free = at + 12 + payload;
                    b[free..free + 4].copy_from_slice(&((16 + strip) as u32).to_be_bytes());
                    b[free + 4..free + 8].copy_from_slice(b"free");
                    b[free + 8..at + size].fill(0);
                    changed = true;
                }
            }
            at += size;
        }
    }
    changed
}

/// Decrypts an AES-128 segment in place as ClearKey.decrypt of unshackle does. A segment that is clear MPEG-TS, or is no
/// whole number of blocks, stays as it is, and one whose PKCS7 padding is wrong keeps its decrypted bytes: each gives
/// the note of the warning unshackle shows.
fn aes128(aes: &Aes, iv: [u8; 16], buf: &mut Vec<u8>) -> Option<&'static str> {
    if buf.is_empty() {
        return None;
    }
    if buf.len().is_multiple_of(188) && buf.len() >= 188 * 4 && (0..4).all(|p| buf[p * 188] == 0x47) {
        return Some("ts");
    }
    if !buf.len().is_multiple_of(16) {
        return Some("length");
    }
    let mut chain = iv;
    aes.cbc(&mut chain, buf);
    let pad = usize::from(buf[buf.len() - 1]);
    if (1..=16).contains(&pad) && buf[buf.len() - pad..].iter().all(|&b| usize::from(b) == pad) {
        buf.truncate(buf.len() - pad);
        return None;
    }
    Some("unpad")
}

/// The merge of one job, with its writer thread.
pub struct Merger {
    work: Arc<Work>,
    tx: Mutex<Option<mpsc::Sender<(usize, Piece)>>>,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The segments handed to the writer.
    landed: Vec<AtomicBool>,
    /// The first segment the output does not hold, and the finished segments that wait behind it.
    cursor: Arc<AtomicUsize>,
    waiting: Arc<AtomicUsize>,
}

impl Merger {
    /// Opens the output of the merge and starts its writer. None when the init is refused or the output does not
    /// open; its event is out.
    pub fn start(m: Merge, segments: &[Segment]) -> Option<Merger> {
        if segments.iter().enumerate().any(|(i, s)| s.index != i)
            || !(m.aes.is_empty() || m.aes.len() == segments.len())
        {
            fatal(
                "bad job: a merge needs the segments in index order, and an AES-128 pair or null for each".to_owned(),
            );
        }
        BUDGET.store(m.memory, Ordering::Relaxed);
        let mut head = match &m.init {
            Some(hex) => unhex(hex).unwrap_or_else(|| fatal("bad job: the merge init is not hex".to_owned())),
            None => Vec::new(),
        };
        let keys = Keys {
            by_kid: m.keys.iter().map(|(kid, key)| (key16(kid, "merge KID"), key16(key, "merge key"))).collect(),
            by_track: m.track_keys.iter().map(|(&id, key)| (id, key16(key, "merge key"))).collect(),
        };
        let paths: Vec<PathBuf> = segments.iter().map(|s| s.path.clone()).collect();
        let init = if keys.by_kid.is_empty() && keys.by_track.is_empty() {
            None
        } else if head.len() as u64 > HEAD_MAX {
            emit_refused(refuse("too_large", format!("an init of {} bytes", head.len())));
            return None;
        } else {
            match Init::new(&mut head, &keys) {
                Ok(init) => Some(init),
                Err(r) => {
                    emit_refused(r);
                    return None;
                }
            }
        };
        let aes: Vec<_> = m
            .aes
            .iter()
            .map(|pair| pair.as_ref().map(|(key, iv)| (Aes::new(&key16(key, "merge key")), key16(iv, "merge IV"))))
            .collect();
        // read too: a shared map of the output needs it
        let open = fs::OpenOptions::new().read(true).write(true).clone();
        let opened = if m.length == 0 {
            open.clone().create(true).truncate(true).open(&m.output).and_then(|mut f| f.write_all(&head).map(|()| f))
        } else {
            open.open(&m.output)
                .and_then(|mut f| f.set_len(m.length).and_then(|()| f.seek(SeekFrom::End(0))).map(|_| f))
        };
        let out = match opened {
            Ok(out) => out,
            Err(e) => {
                report(0, &Fail::file(e, &m.output));
                return None;
            }
        };
        let length = if m.length == 0 { head.len() as u64 } else { m.length };
        let work = Arc::new(Work {
            init,
            aes,
            piff: m.piff,
            inflate_max: m.inflate_max,
            output: m.output,
            paths,
            stop: AtomicU8::new(0),
        });
        let (tx, rx) = mpsc::channel();
        let (cursor, waiting) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let writer = {
            let (work, cursor, waiting) = (work.clone(), cursor.clone(), waiting.clone());
            // the copy threads are blocking threads of the runtime of the job
            let runtime = tokio::runtime::Handle::try_current().ok();
            std::thread::spawn(move || {
                let _rt = runtime.as_ref().map(tokio::runtime::Handle::enter);
                write(rx, out, length, m.keep, work, &cursor, &waiting);
            })
        };
        Some(Merger {
            landed: (0..segments.len()).map(|_| AtomicBool::new(false)).collect(),
            work,
            tx: Mutex::new(Some(tx)),
            writer: Mutex::new(Some(writer)),
            cursor,
            waiting,
        })
    }

    pub fn decrypts(&self) -> bool {
        self.work.decrypts()
    }

    pub fn broken(&self) -> bool {
        self.work.broken()
    }

    /// The segment at the cursor when finished segments wait behind it.
    pub fn blocker(&self) -> Option<usize> {
        let at = self.cursor.load(Ordering::Relaxed);
        (self.waiting.load(Ordering::Relaxed) > 0 && at < self.landed.len()).then_some(at)
    }

    fn send(&self, i: usize, piece: Piece) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
            let _ = tx.send((i, piece));
        }
    }

    /// Hands the body of segment i to the writer after it is processed on a blocking thread.
    pub fn deliver(&self, i: usize, held: Held) {
        self.landed[i].store(true, Ordering::SeqCst);
        let Some(tx) = self.tx.lock().unwrap_or_else(|p| p.into_inner()).clone() else { return };
        let work = self.work.clone();
        tokio::task::spawn_blocking(move || {
            let mut held = held;
            match work.process(i, &mut held.buf) {
                Ok(changed) => {
                    held.settle();
                    let _ = tx.send((i, Piece::Held(held, changed)));
                }
                Err(stop) => work.fail(i, stop),
            }
        });
    }

    /// Hands the segment file of segment i to the writer, unless its body went to the writer already.
    pub fn landed(&self, i: usize, path: PathBuf, clear: bool) {
        if !self.landed[i].swap(true, Ordering::SeqCst) {
            self.send(i, Piece::File(path, clear));
        }
    }

    /// Ends the merge after its batch: waits for the segments on their way and for the writer. True when the output
    /// holds every segment.
    pub fn finish(&self) -> bool {
        self.tx.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(writer) = self.writer.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = writer.join();
        }
        !self.broken() && self.cursor.load(Ordering::SeqCst) == self.landed.len()
    }
}

/// Adds the fewer than 8 bytes after the last top-level box of a segment to that box, which must be an mdat, free or
/// skip box, so that the merged output stays a run of boxes. The bytes and the length of the segment stay.
fn absorb_padding(buf: &mut [u8]) -> Result<(), Refusal> {
    let Some(last) = children(buf, 0, buf.len())?.pop().filter(|b| b.end < buf.len()) else {
        return Ok(());
    };
    let (at, size) = (last.start, (buf.len() - last.start) as u64);
    let refused = || {
        refuse("structure", format!("{} bytes after the {} box at byte {at}", buf.len() - last.end, fourcc(last.kind)))
    };
    if ![b"mdat", b"free", b"skip"].contains(&&last.kind) {
        return Err(refused());
    }
    if last.body - at == 16 {
        buf[at + 8..at + 16].copy_from_slice(&size.to_be_bytes());
    } else {
        let size = u32::try_from(size).map_err(|_| refused())?;
        buf[at..at + 4].copy_from_slice(&size.to_be_bytes());
    }
    Ok(())
}

/// The merged event; with sync, after the bytes it names are on disk. Err, with no event, when the sync failed.
fn checkpoint(out: &File, sync: bool, cursor: usize, length: u64, work: &Work) -> io::Result<()> {
    if sync {
        out.sync_data()?;
    }
    #[cfg(test)]
    tests::MERGED.lock().unwrap_or_else(|p| p.into_inner()).push((work.output.clone(), cursor, length));
    #[cfg(not(test))]
    let _ = work;
    emit(serde_json::json!({"ev": "merged", "cursor": cursor, "length": length}));
    Ok(())
}

/// A wait of the writer for its next message longer than this means it follows the line.
const IDLE: Duration = Duration::from_millis(1);
const BEHIND: Duration = Duration::from_secs(1);
/// Below this mean segment length the map and the job of each segment cost more than the threads give.
const COPY_MIN: u64 = 1 << 20;

/// Whether a writer that worked for wall with no wait, cpu of it on a core, falls behind the line with segments of
/// mean bytes. Threads help a writer that copies, not one that waits on a slow disk.
fn falls_behind(wall: Duration, cpu: Duration, mean: u64) -> bool {
    #[cfg(test)]
    if tests::AT_ONCE.load(Ordering::Relaxed) {
        return true;
    }
    wall >= BEHIND && cpu * 2 >= wall && mean >= COPY_MIN
}

/// A message to the writer: a finished segment, a job of the copy threads back with its piece, or the end of the
/// segments.
enum Msg {
    Piece(usize, Piece),
    /// Copied into the output (None), or read into memory to learn its length.
    Done(usize, Piece, Result<Option<Held>, Stop>),
    Closed,
}

/// The threads that copy segments into their ranges of the output once the writer falls behind.
struct Copies {
    runtime: tokio::runtime::Handle,
    threads: usize,
    tx: mpsc::Sender<Msg>,
    out: Arc<File>,
    work: Arc<Work>,
}

impl Copies {
    /// None when the file system of the output cannot reserve blocks for a map, as on a network share, exFAT, a
    /// Windows drive in WSL or an ext3 volume: the writer stays alone. length bytes of the output are written.
    fn start(work: &Arc<Work>, out: &Arc<File>, tx: &mpsc::Sender<Msg>, length: u64) -> Option<Copies> {
        let reserves = window::reserves(out);
        #[cfg(test)]
        let reserves = reserves || tests::ANY_FS.load(Ordering::Relaxed);
        // the last written byte tries a reservation and a map, which change nothing
        let at = length.checked_sub(1)?;
        if !reserves || window::reserve(out, at, 1).is_err() || window::Window::new(out, at, 1).is_err() {
            return None;
        }
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        #[cfg(test)]
        tests::COPIED.lock().unwrap_or_else(|p| p.into_inner()).push(work.output.clone());
        Some(Copies {
            runtime,
            threads: std::thread::available_parallelism().map_or(4, |n| n.get().min(8)),
            tx: tx.clone(),
            out: out.clone(),
            work: work.clone(),
        })
    }

    fn spawn(
        &self,
        i: usize,
        piece: Piece,
        job: impl FnOnce(&Work, &File, &Piece) -> Result<Option<Held>, Stop> + Send + 'static,
    ) {
        let (work, out, tx) = (self.work.clone(), self.out.clone(), self.tx.clone());
        self.runtime.spawn_blocking(move || {
            let result = job(&work, &out, &piece);
            let _ = tx.send(Msg::Done(i, piece, result));
        });
    }

    /// Reads segment file i at path into held and processes it, to learn its length.
    fn read(&self, i: usize, path: PathBuf, held: Held, piece: Piece) {
        self.spawn(i, piece, move |work, _, _| {
            let mut held = held;
            let mut file = File::open(&path).map_err(|e| Stop::Failed(Fail::file(e, &path)))?;
            file.read_to_end(&mut held.buf).map_err(|e| Stop::Failed(Fail::file(e, &path)))?;
            work.process(i, &mut held.buf)?;
            held.settle();
            Ok(Some(held))
        });
    }

    /// Copies segment i into the len bytes at at, whose blocks are reserved.
    fn copy(&self, i: usize, piece: Piece, src: Src, at: u64, len: u64) {
        self.spawn(i, piece, move |work, out, piece| {
            let mut map = window::Window::new(out, at, len).map_err(|e| Stop::Failed(Fail::file(e, &work.output)))?;
            work.copy(i, piece, src, map.bytes())?;
            Ok(None)
        });
    }

    /// Gives segment i its reserved range at end of the output and a thread that copies it there: the length of the
    /// range, or None when it waits for a thread or for its length, or failed.
    fn place(&self, q: &mut Queue, i: usize, piece: Piece, end: u64) -> Option<u64> {
        if q.jobs >= self.threads {
            q.ready.insert(i, piece);
            return None;
        }
        let (len, src) = match self.work.source(i, &piece, q.read.remove(&i)) {
            Ok((len, Some(src))) => (len, src),
            Ok((_, None)) => {
                // the segment at the cursor goes past the budget, as one that the writer alone reads does
                if let Piece::File(path, _) = &piece {
                    self.read(i, path.clone(), Held { buf: Vec::new(), size: 0 }, piece);
                    q.jobs += 1;
                }
                return None;
            }
            Err(fail) => {
                q.ready.insert(i, piece);
                self.work.fail(i, Stop::Failed(fail));
                return None;
            }
        };
        if len == 0 {
            q.placed.insert(i, (0, Some(piece)));
        } else if let Err(e) = window::reserve(&self.out, end, len) {
            // a full disk fails here, where a copy into an unreserved map would be a SIGBUS
            q.ready.insert(i, piece);
            self.work.fail(i, Stop::Failed(Fail::file(e, &self.work.output)));
            return None;
        } else {
            self.copy(i, piece, src, end, len);
            q.jobs += 1;
            q.placed.insert(i, (len, None));
        }
        Some(len)
    }

    /// Reads the AES-128 segment files past next into memory on the free threads while their bodies fit in the
    /// budget: such a file learns its length from its decryption, so it decrypts ahead of the cursor.
    fn read_ahead(&self, q: &mut Queue, next: usize) {
        let free = self.threads.saturating_sub(q.jobs + q.read.len());
        let ahead: Vec<(usize, PathBuf)> = (q.ready.range(next + 1..))
            .filter_map(|(&i, piece)| match piece {
                Piece::File(path, false) if self.work.unpads(i) && !q.read.contains_key(&i) => Some((i, path.clone())),
                _ => None,
            })
            .take(free)
            .collect();
        for (i, path) in ahead {
            let Some(held) = Held::new(crate::job::file_len(&path)) else { break };
            if let Some(piece) = q.ready.remove(&i) {
                self.read(i, path, held, piece);
                q.jobs += 1;
            }
        }
    }
}

/// Where a copy job takes the bytes of its segment: the body in memory, its segment file, or the bytes that a job
/// read into memory before.
enum Src {
    Body,
    File(File),
    Read(Held),
}

/// What the writer holds: the segments that wait for their place, and the placed ones past the cursor.
#[derive(Default)]
struct Queue {
    ready: BTreeMap<usize, Piece>,
    /// The segments read into memory to learn their length.
    read: HashMap<usize, Held>,
    /// The length of each placed segment past the cursor, and its piece once copied.
    placed: BTreeMap<usize, (u64, Option<Piece>)>,
    jobs: usize,
    closed: bool,
}

impl Queue {
    fn take(&mut self, msg: Msg, work: &Work) {
        match msg {
            Msg::Piece(i, piece) => {
                self.ready.insert(i, piece);
            }
            Msg::Done(i, piece, result) => {
                self.jobs -= 1;
                match result {
                    Ok(None) => {
                        if let Some(slot) = self.placed.get_mut(&i) {
                            slot.1 = Some(piece);
                        }
                    }
                    Ok(Some(bytes)) => {
                        self.read.insert(i, bytes);
                        self.ready.insert(i, piece);
                    }
                    Err(stop) => {
                        self.placed.remove(&i);
                        self.ready.insert(i, piece);
                        work.fail(i, stop);
                    }
                }
            }
            Msg::Closed => self.closed = true,
        }
    }

    /// Moves the cursor over the copied segments with no gap, and removes their segment files.
    fn advance(&mut self, done: &mut usize, length: &mut u64) {
        while let Some(entry) = self.placed.first_entry().filter(|e| *e.key() == *done && e.get().1.is_some()) {
            let (len, piece) = entry.remove();
            if let Some(Piece::File(path, _)) = piece {
                let _ = fs::remove_file(path);
            }
            *length += len;
            *done += 1;
        }
    }
}

/// The writer: places the segments in index order as they come, until every one is in or the senders are gone. It
/// appends each one itself until it falls behind; then it gives each one its offset, and threads copy it there.
fn write(
    rx: mpsc::Receiver<(usize, Piece)>,
    out: File,
    length: u64,
    keep: bool,
    work: Arc<Work>,
    cursor: &AtomicUsize,
    waiting: &AtomicUsize,
) {
    let n = work.paths.len();
    let mut w = Writer::new(rx, out, length, keep, work);
    while w.done < n && !w.work.broken() && !(w.q.closed && w.q.jobs == 0) {
        w.receive();
        w.place();
        w.q.advance(&mut w.done, &mut w.length);
        if let Some(c) = w.copies.as_ref().filter(|_| !w.work.broken()) {
            c.read_ahead(&mut w.q, w.next);
        }
        cursor.store(w.next, Ordering::SeqCst);
        waiting.store(w.q.ready.len(), Ordering::Relaxed);
        w.checkpoint_due();
    }
    w.finish(n);
}

/// The state of the writer: what it holds, where it is in the segments and in the output, and its copy threads.
struct Writer {
    work: Arc<Work>,
    out: Arc<File>,
    keep: bool,
    /// The channel that the forwarded segments and the answers of the copy threads come on.
    tx: mpsc::Sender<Msg>,
    msgs: mpsc::Receiver<Msg>,
    q: Queue,
    /// The next segment to place, the first segment the output does not hold, and where the placed segments end.
    next: usize,
    done: usize,
    end: u64,
    /// The bytes of the output that hold the segments before done.
    length: u64,
    copies: Option<Copies>,
    /// Since when the writer works with no wait: the time, its CPU time, the output length and the segment then.
    streak: Option<(Instant, Duration, u64, usize)>,
    /// When the last periodic merged event went out, and whether a sync failed.
    last: Instant,
    lost: bool,
}

impl Writer {
    fn new(rx: mpsc::Receiver<(usize, Piece)>, out: File, length: u64, keep: bool, work: Arc<Work>) -> Writer {
        let (tx, msgs) = mpsc::channel();
        let forward = tx.clone();
        // the copy threads answer on the channel of the segments, so the end of the senders comes as a message
        std::thread::spawn(move || {
            for (i, piece) in rx {
                if forward.send(Msg::Piece(i, piece)).is_err() {
                    return;
                }
            }
            let _ = forward.send(Msg::Closed);
        });
        Writer {
            work,
            out: Arc::new(out),
            keep,
            tx,
            msgs,
            q: Queue::default(),
            next: 0,
            done: 0,
            end: length,
            length,
            copies: None,
            streak: None,
            last: Instant::now(),
            lost: false,
        }
    }

    /// Takes the next message, waiting a second at most; a wait longer than IDLE ends the streak.
    fn receive(&mut self) {
        let wait = Instant::now();
        let msg = self.msgs.recv_timeout(Duration::from_secs(1));
        if wait.elapsed() >= IDLE {
            self.streak = None;
        }
        if let Ok(msg) = msg {
            self.q.take(msg, &self.work);
        }
    }

    /// Places the ready segments from next on, until one is missing, the copy threads are all busy or the merge stops.
    fn place(&mut self) {
        while !self.work.broken() {
            let Some(piece) = self.q.ready.remove(&self.next) else { break };
            if let Some(c) = &self.copies {
                let Some(len) = c.place(&mut self.q, self.next, piece, self.end) else { break };
                self.end += len;
                self.next += 1;
            } else if !self.append(piece) {
                break;
            }
        }
    }

    /// Appends segment next itself, and starts the copy threads when the writer falls behind; false when it failed.
    fn append(&mut self, piece: Piece) -> bool {
        let (since, spent, from, first) =
            *self.streak.get_or_insert_with(|| (Instant::now(), window::cpu(), self.length, self.next));
        match self.work.append(self.next, piece, &self.out) {
            Ok(bytes) => self.length += bytes,
            Err(stop) => {
                self.work.fail(self.next, stop);
                return false;
            }
        }
        self.next += 1;
        (self.done, self.end) = (self.next, self.length);
        let wall = since.elapsed();
        let mean = (self.length - from) / (self.next - first) as u64;
        if falls_behind(wall, window::cpu().saturating_sub(spent), mean) {
            self.copies = Copies::start(&self.work, &self.out, &self.tx, self.length);
            self.streak = None;
        } else if wall >= BEHIND {
            self.streak = None;
        }
        true
    }

    /// With keep, a merged event every CHECKPOINT, after the bytes it names are on disk.
    fn checkpoint_due(&mut self) {
        if self.keep && self.last.elapsed() >= CHECKPOINT {
            // a failed sync may not fail again on the next try, so no later checkpoint can vouch for these bytes
            if let Err(e) = checkpoint(&self.out, true, self.done, self.length, &self.work) {
                self.lost = true;
                self.work.fail(self.done, Stop::Failed(Fail::file(e, &self.work.output)));
            }
            self.last = Instant::now();
        }
    }

    /// Ends the merge of n segments: waits for the copies on their way, leaves the finished segments past the cursor
    /// for a next run, cuts the output at the cursor and sends the last merged event.
    fn finish(mut self, n: usize) {
        let unfinished = self.done < n;
        let spill = unfinished && self.keep && self.work.stop.load(Ordering::SeqCst) != REFUSED;
        // a copy on its way writes into the output, and after a failure the batch still ends: the segments on their way
        // come until the senders are gone
        while self.q.jobs > 0 || (spill && !self.q.closed) {
            match self.msgs.recv() {
                Ok(msg) => self.q.take(msg, &self.work),
                Err(_) => break,
            }
        }
        self.q.advance(&mut self.done, &mut self.length);
        let unfinished = self.done < n;
        if spill {
            let placed = std::mem::take(&mut self.q.placed);
            self.q.ready.extend(placed.into_iter().filter_map(|(i, (_, piece))| Some(i).zip(piece)));
            self.work.spill(std::mem::take(&mut self.q.ready));
        }
        self.copies = None;
        if unfinished {
            // bytes past the cursor, placed or cut short by a failed write, are no part of the output; no map is left
            let _ = self.out.set_len(self.length);
        }
        if !self.lost {
            let _ = checkpoint(&self.out, self.keep && unfinished, self.done, self.length, &self.work);
        }
    }
}

/// The maps of segment ranges: shared writable maps of an output whose blocks are reserved first.
#[cfg(target_os = "linux")]
mod window {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    pub(crate) use crate::part_file::map::reserves;

    pub struct Window {
        ptr: *mut u8,
        len: usize,
        skip: usize,
    }

    // a copy thread owns its window, a range no other window has
    unsafe impl Send for Window {}

    impl Window {
        /// A map of the len bytes of file at at, which must be reserved.
        pub fn new(file: &File, at: u64, len: u64) -> io::Result<Window> {
            // SAFETY: sysconf reads no memory
            let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
            let skip = at % page;
            let (Ok(size), Ok(start)) = (usize::try_from(len + skip), libc::off_t::try_from(at - skip)) else {
                return Err(io::ErrorKind::FileTooLarge.into());
            };
            let prot = libc::PROT_READ | libc::PROT_WRITE;
            // SAFETY: a new shared map of an open file, which Drop unmaps
            let ptr =
                unsafe { libc::mmap(std::ptr::null_mut(), size, prot, libc::MAP_SHARED, file.as_raw_fd(), start) };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(Window { ptr: ptr.cast(), len: size, skip: skip as usize })
        }

        pub fn bytes(&mut self) -> &mut [u8] {
            // SAFETY: the map is len bytes and lives as long as the borrow
            unsafe { std::slice::from_raw_parts_mut(self.ptr.add(self.skip), self.len - self.skip) }
        }
    }

    impl Drop for Window {
        fn drop(&mut self) {
            // SAFETY: the map that new made, unmapped once
            unsafe { libc::munmap(self.ptr.cast(), self.len) };
        }
    }

    /// Allocates the blocks of len bytes at at, and the file grows to hold them.
    pub fn reserve(file: &File, at: u64, len: u64) -> io::Result<()> {
        let (Ok(at), Ok(len)) = (libc::off_t::try_from(at), libc::off_t::try_from(len)) else {
            return Err(io::ErrorKind::FileTooLarge.into());
        };
        // SAFETY: an open file descriptor; fallocate reads no memory
        if unsafe { libc::fallocate(file.as_raw_fd(), 0, at, len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The CPU time of this thread.
    pub fn cpu() -> Duration {
        // SAFETY: a zeroed timespec that the call fills
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: a valid clock and timespec
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        #[allow(clippy::useless_conversion)]
        Duration::new(u64::try_from(t.tv_sec).unwrap_or(0), u32::try_from(t.tv_nsec).unwrap_or(0))
    }
}

/// Only Linux has the maps here, so elsewhere the writer stays alone.
#[cfg(not(target_os = "linux"))]
mod window {
    use std::fs::File;
    use std::io;
    use std::time::Duration;

    pub struct Window(std::convert::Infallible);

    impl Window {
        pub fn new(_: &File, _: u64, _: u64) -> io::Result<Window> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn bytes(&mut self) -> &mut [u8] {
            match self.0 {}
        }
    }

    pub fn reserves(_: &File) -> bool {
        false
    }

    pub fn reserve(_: &File, _: u64, _: u64) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn cpu() -> Duration {
        Duration::ZERO
    }
}

#[cfg(test)]
#[path = "merge_tests.rs"]
pub(crate) mod tests;
