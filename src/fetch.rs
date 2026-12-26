//! One file: a segment, a whole file or one ranged part, with its .!dev partial and resume, the verdicts of ranges.rs
//! on each response and the retry budget.

use crate::job::{dev_path, emit, file_len, lock, retry_event, Fail, Segment, Stop, Tuning};
use crate::merge::{Held, Merger};
use crate::part_file::Piece;
use crate::ranges::{parse_content_range, range_answer, Mode, Verdict};
use crate::request::{header, reason, request_headers, send, set_header, Client, Ctx, Line};
use futures_util::StreamExt;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The attempts limits that one file may spend on 503 answers while the job gets bytes. A server with 2 requests at a
/// time refused one file 11 times for 16 workers.
const CROWDED_ROUNDS: u32 = 4;

/// The retry counters of one file: progress refreshes the attempts, failures never reset.
pub struct Budget {
    attempts: u32,
    outages: u32,
    failures: u32,
    resumes: u32,
    request_limit: Option<u64>,
    high_water: u64,
}

#[derive(PartialEq, Debug)]
pub enum Action {
    GiveUp,
    Resume,
    Retry,
}

impl Budget {
    pub fn new() -> Self {
        Budget { attempts: 1, outages: 0, failures: 0, resumes: 0, request_limit: None, high_water: 0 }
    }

    pub fn on_progress(&mut self, offset: u64) {
        if offset <= self.high_water {
            return;
        }
        self.high_water = offset;
        self.refresh();
    }

    pub fn refresh(&mut self) {
        self.attempts = 1;
        self.outages = 0;
    }

    /// Leaves two attempts below the limit, so that a failure of another kind still gets a retry, with the backoff as
    /// far as it got. A limit of 1 stays reached.
    fn spare(&mut self, t: &Tuning) {
        self.attempts = self.attempts.min(t.max_attempts.saturating_sub(2)).max(1);
    }

    /// progress is the bytes the failed try added, None when it lost some. Returns the action, the limit and the try
    /// number the retry wait is computed from.
    pub fn on_failure(
        &mut self,
        t: &Tuning,
        outage: bool,
        progress: Option<u64>,
        item_range: bool,
        stop: bool,
    ) -> (Action, u32, u32) {
        self.failures += 1;
        if outage {
            self.outages += 1;
        }
        let limit = if outage { t.outage_attempts } else { t.max_attempts };
        if stop || (if outage { self.outages } else { self.attempts }) >= limit {
            return (Action::GiveUp, limit, 0);
        }
        let mut action = Action::Retry;
        if progress.is_some_and(|p| p >= t.min_resume_progress) && self.resumes < t.max_resumes {
            action = Action::Resume;
            self.resumes += 1;
            self.attempts = 0;
            if !item_range {
                let limit = match self.request_limit {
                    None => t.request_chunk_size,
                    Some(l) => t.min_request_chunk.max(l / 2),
                };
                // a zero limit from the job would ask for no bytes
                self.request_limit = Some(limit.max(1));
            }
        }
        let tries = if outage { self.outages } else { self.attempts.max(1) };
        if !outage {
            self.attempts += 1;
        }
        (action, limit, tries)
    }
}

/// The content codings of a Content-Encoding value that sink() must undo. Any other name, such as the aws-chunked that a
/// store keeps from the upload, says nothing about the bytes, and requests ignores it too.
pub fn codings(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| matches!(c.as_str(), "gzip" | "x-gzip" | "deflate" | "br" | "zstd"))
        .collect()
}

/// The writer of a body, whose finish() fails when an encoded body ended before its last byte or has a wrong checksum.
pub trait Sink: Write {
    fn finish(&mut self) -> std::io::Result<()> {
        self.flush()
    }
}

impl Sink for BufWriter<fs::File> {}
impl Sink for Box<dyn Write + Send + '_> {}

/// A gzip body of one or more members. Bytes after a member that start no other one are padding, which curl, browsers
/// and requests ignore too.
struct Gzip<W: Write> {
    /// None only while a new member takes over the writer.
    member: Option<flate2::write::GzDecoder<W>>,
    /// The first bytes after a member that ended, 3 at most.
    after: Option<Vec<u8>>,
}

impl<W: Write> Gzip<W> {
    fn new(out: W) -> Self {
        Gzip { member: Some(flate2::write::GzDecoder::new(out)), after: None }
    }

    fn member(&mut self) -> std::io::Result<&mut flate2::write::GzDecoder<W>> {
        self.member.as_mut().ok_or_else(|| std::io::Error::other("the gzip decoder failed before"))
    }
}

impl<W: Write> Write for Gzip<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        const MAGIC: [u8; 3] = [0x1f, 0x8b, 8];
        let Some(after) = &mut self.after else {
            let n = self.member()?.write(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            self.member()?.try_finish()?;
            self.after = Some(Vec::new());
            return self.write(buf);
        };
        if after.len() == MAGIC.len() {
            return Ok(buf.len());
        }
        let n = buf.len().min(MAGIC.len() - after.len());
        after.extend(&buf[..n]);
        if after[..] == MAGIC {
            if let Some(ended) = self.member.take() {
                let mut next = flate2::write::GzDecoder::new(ended.finish()?);
                next.write_all(&MAGIC)?;
                (self.member, self.after) = (Some(next), None);
            }
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.member()?.flush()
    }
}

impl<W: Write> Sink for Gzip<W> {
    /// Some servers leave out the checksum and the length after the data, or a part of them, on every answer. The data
    /// marks its own end, so such a body is whole; its decoder still takes the bytes that are missing.
    fn finish(&mut self) -> std::io::Result<()> {
        if self.after.is_none() {
            let member = self.member()?;
            if let Err(e) = member.try_finish() {
                if e.kind() != std::io::ErrorKind::InvalidInput || member.write(&[0])? == 0 {
                    return Err(e);
                }
            }
        }
        self.member()?.get_mut().flush()
    }
}

impl<W: Write> Sink for flate2::write::ZlibDecoder<W> {
    fn finish(&mut self) -> std::io::Result<()> {
        self.try_finish()?;
        self.get_mut().flush()
    }
}

impl<W: Write> Sink for brotli::DecompressorWriter<W> {
    fn finish(&mut self) -> std::io::Result<()> {
        self.close()?;
        self.get_mut().flush()
    }
}

impl<W: Write> Sink for zstd::stream::write::Decoder<'_, W> {
    fn finish(&mut self) -> std::io::Result<()> {
        self.do_finish()?;
        self.get_mut().flush()
    }
}

/// The file writer for a body: the server may encode it even when asked for identity, and the file holds the decoded
/// bytes, so decode on the way to disk.
pub fn sink(file: fs::File, codings: &[String], length: u64) -> Result<Box<dyn Sink + Send>, Fail> {
    // a small body gets a small buffer: 256 KiB is above the malloc threshold, so each would map and unmap its own
    let size = if length == 0 { 256 << 10 } else { length.clamp(16 << 10, 256 << 10) };
    let out = BufWriter::with_capacity(usize::try_from(size).unwrap_or(256 << 10), file);
    Ok(match codings {
        [] => Box::new(out),
        [c] if c == "gzip" || c == "x-gzip" => Box::new(Gzip::new(out)),
        [c] if c == "deflate" => Box::new(flate2::write::ZlibDecoder::new(out)),
        [c] if c == "br" => Box::new(brotli::DecompressorWriter::new(out, 64 * 1024)),
        [c] if c == "zstd" => Box::new(zstd::stream::write::Decoder::new(out).map_err(|e| Fail::io(e.to_string()))?),
        _ => return Err(Fail::io(format!("unsupported Content-Encoding {}", codings.join(", ")))),
    })
}

/// The wait before a retry: Retry-After, else exponential backoff with 10% jitter. A Retry-After below 1 s, or a date in
/// the past, would spend every attempt in milliseconds: without short, the backoff replaces it, one step back because
/// the first retry did not use it.
pub fn retry_delay(t: &Tuning, fail: &Fail, mut tries: u32, short: bool) -> f64 {
    if let Some(wait) = fail.retry_after {
        if wait >= 1.0 || short {
            return wait.clamp(0.0, t.max_backoff);
        }
        tries = tries.saturating_sub(1).max(1);
    }
    let backoff = t.retry_wait * 2f64.powi(i32::try_from(tries).unwrap_or(i32::MAX) - 1);
    let random = std::collections::hash_map::RandomState::new().build_hasher().finish();
    let jitter = (random % 1_000_000) as f64 / 1e6 * backoff * 0.1;
    (backoff + jitter).min(t.max_backoff)
}

/// os.replace() that names both files. Windows refuses a rename while another process (a scanner, an indexer) holds
/// the file open, with error 5 or 32, so those retry for 630 ms before the rename fails.
pub async fn rename(from: &Path, to: &Path) -> Result<(), Fail> {
    let named = |e| {
        let mut fail = Fail::file(e, from);
        fail.message.push_str(&format!(" -> '{}'", to.display()));
        fail
    };
    for ms in [10, 20, 40, 80, 160, 320] {
        match fs::rename(from, to) {
            Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32)) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            r => return r.map_err(named),
        }
    }
    fs::rename(from, to).map_err(named)
}

/// Retry-After as delay-seconds or an HTTP-date (RFC 9110 10.2.3), in seconds from now.
pub fn retry_after_secs(value: &str) -> Option<f64> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<f64>() {
        return secs.is_finite().then_some(secs);
    }
    let at = httpdate::parse_http_date(value).ok()?;
    Some(at.duration_since(std::time::SystemTime::now()).map_or(0.0, |d| d.as_secs_f64()))
}

enum Step {
    Done(u64),
    Again,
    Stopped,
    /// A failure that no retry may follow: the claim is won, so a retry would stop at it and leave no file.
    Fatal(Fail),
}

/// The claim a racer must win before its complete partial becomes the segment, which it then renames straight to to.
#[derive(Clone, Copy)]
pub struct Finish<'a> {
    pub to: &'a Path,
    /// Claims the segment; true when the other racer claimed it first.
    pub claim: &'a (dyn Fn() -> bool + Sync),
    /// The watch of a first racer, and what to wake once its response shows a size the tail boost could split.
    pub watch: Option<(&'a Watch, &'a tokio::sync::Notify)>,
    /// The merge that takes the segment, and its index there: a whole body or byte range that fits in its budget stays in
    /// memory.
    pub merge: Option<(&'a Merger, usize)>,
    /// Whether a racer whose try got no answer gives the segment back, for another connection.
    pub leave: &'a (dyn Fn() -> bool + Sync),
}

/// What a batch sees of the first racer of a segment while it runs.
#[derive(Default)]
pub struct Watch {
    /// The length of a whole body from byte 0 of a server that takes ranges, once its head is in; else 0.
    pub size: AtomicU64,
    /// The bytes written so far.
    pub got: AtomicU64,
    /// When the first response head came in.
    pub head: std::sync::OnceLock<Instant>,
    /// When the next try after a failure starts: a wait before it, such as a Retry-After, is no stall.
    pub again: std::sync::Mutex<Option<Instant>>,
}

/// Moves the complete file at from to its final name: save, or for a racer the segment once it won the claim. A lost
/// claim deletes the file and stops.
async fn complete(finish: Option<Finish<'_>>, from: &Path, save: &Path, n: u64) -> Result<Step, Fail> {
    let Some(finish) = finish else {
        rename(from, save).await?;
        return Ok(Step::Done(n));
    };
    if (finish.claim)() {
        let _ = fs::remove_file(from);
        return Ok(Step::Stopped);
    }
    Ok(rename(from, finish.to).await.map_or_else(Step::Fatal, |()| Step::Done(n)))
}

/// The headers of a response that a try acts on.
struct Head {
    status: wreq::StatusCode,
    content_range: Option<String>,
    codings: Vec<String>,
    retry_after: Option<f64>,
    /// Content-Length, 0 when absent or when the body is encoded.
    length: u64,
    /// Accept-Ranges: bytes.
    ranges: bool,
    etag: Option<String>,
}

impl Head {
    fn read(resp: &wreq::Response) -> Self {
        let get = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok());
        let encodings = resp.headers().get_all("content-encoding").iter();
        let codings: Vec<String> = encodings.filter_map(|v| v.to_str().ok()).flat_map(codings).collect();
        let length = if codings.is_empty() { resp.content_length().unwrap_or(0) } else { 0 };
        Head {
            status: resp.status(),
            content_range: get("content-range").map(str::to_owned),
            codings,
            retry_after: get("retry-after").and_then(retry_after_secs),
            length,
            ranges: get("accept-ranges").is_some_and(|v| v.trim().eq_ignore_ascii_case("bytes")),
            etag: get("etag").map(str::to_owned),
        }
    }

    fn encoded(&self) -> bool {
        !self.codings.is_empty()
    }

    /// The failure of an error status, or of a redirect that was not followed: its body is no media.
    fn failure(&self) -> Fail {
        let canonical = self.status.canonical_reason().unwrap_or("");
        Fail {
            message: format!("{} {canonical}", self.status.as_u16()).trim().to_string(),
            kind: "status",
            status: Some(self.status.as_u16()),
            retry_after: self.retry_after,
            ..Default::default()
        }
    }
}

/// Where a whole file starts: at the end of its partial, or done when it is there with no partial beside it.
enum Start {
    At(u64),
    Done(u64),
}

/// The resume decision of download() for a whole file: a file beside its partial starts over, a partial resumes.
fn start(ctx: &Ctx, save: &Path, tmp: &Path) -> Result<Start, Fail> {
    if !ctx.segmented {
        if let Some(parent) = save.parent() {
            fs::create_dir_all(parent).map_err(|e| Fail::file(e, parent))?;
        }
    }
    if save.exists() {
        if !tmp.exists() {
            return Ok(Start::Done(file_len(save)));
        }
        // emptied, not removed: a save that cannot be removed would count as complete with no partial beside it
        let _ = fs::write(tmp, b"");
        let _ = fs::remove_file(save);
        return Ok(Start::At(0));
    }
    Ok(Start::At(file_len(tmp)))
}

/// The state that the tries of one download() share.
struct Transfer<'a> {
    client: &'a Client,
    ctx: &'a Ctx,
    seg: &'a Segment,
    save: &'a Path,
    /// The .!dev partial of a whole file; a part writes into save itself, through piece.
    tmp: PathBuf,
    piece: Option<Piece<'a>>,
    stop: Stop<'a>,
    finish: Option<Finish<'a>>,
    headers: Vec<(String, String)>,
    item_range: bool,
    budget: Budget,
    /// The body bytes of the job at the last failure of this file.
    job_bytes: u64,
    started: Instant,
    /// The complete length and the ETag of the file that the bytes on disk came from, which a resume must match.
    known_total: Option<u64>,
    etag: Option<String>,
    /// A resume started over at another ETag. The servers of one host can give the same file different ETags, so from
    /// then on only the length must match.
    retagged: bool,
    /// The total and advance events of a whole file went out.
    seeded: bool,
    /// The bytes of this try, or of the whole part for a part.
    written: u64,
    resume_offset: u64,
    /// The bytes on disk before this try's body; the progress of a failed try is counted from here.
    secured: u64,
    /// The answer that probe() got to its request, which the first try takes in place of a request of its own.
    first: Option<wreq::Response>,
}

impl<'a> Transfer<'a> {
    /// A whole file from its first byte.
    fn new(client: &'a Client, ctx: &'a Ctx, seg: &'a Segment, save: &'a Path, stop: Stop<'a>) -> Self {
        let headers = request_headers(ctx, seg);
        Transfer {
            client,
            ctx,
            seg,
            save,
            tmp: dev_path(save),
            piece: None,
            stop,
            finish: None,
            item_range: header(&headers, "range").is_some(),
            headers,
            budget: Budget::new(),
            job_bytes: 0,
            started: Instant::now(),
            known_total: None,
            etag: None,
            retagged: false,
            seeded: false,
            written: 0,
            resume_offset: 0,
            secured: 0,
            first: None,
        }
    }

    fn mode(&self) -> Mode {
        match self.piece.map(|p| p.range()) {
            Some((offset, end)) => Mode::Part(offset, end),
            None if self.item_range => Mode::Item,
            None => Mode::Resume,
        }
    }

    /// The bytes on disk that count as progress: of the part, or of the partial.
    fn kept(&self) -> u64 {
        if self.piece.is_some() {
            self.written
        } else {
            self.resume_offset
        }
    }

    fn dest(&self) -> &Path {
        if self.piece.is_some() {
            self.save
        } else {
            &self.tmp
        }
    }

    /// The Range of the next request, with the last byte it asks for when it is a part: the rest of the part or of the
    /// partial, cut to the request limit of the budget.
    fn range(&self) -> (Option<String>, Option<u64>) {
        if let Some((offset, end)) = self.piece.map(|p| p.range()) {
            let start = offset + self.written;
            let last = match self.budget.request_limit {
                Some(lim) if end - start + 1 > lim => start + lim - 1,
                _ => end,
            };
            return (Some(format!("bytes={start}-{last}")), Some(last));
        }
        let from = self.resume_offset;
        if from == 0 || self.item_range {
            return (None, None);
        }
        let value = match (self.budget.request_limit, self.known_total) {
            (Some(lim), Some(tot)) if tot.saturating_sub(from) > lim => format!("bytes={from}-{}", from + lim - 1),
            _ => format!("bytes={from}-"),
        };
        (Some(value), None)
    }

    /// One request and its body.
    async fn attempt(&mut self) -> Result<Step, Fail> {
        if self.piece.is_none() {
            self.written = 0;
        }
        self.secured = self.kept();
        let resume_start = self.resume_offset;
        let (range, chunk_end) = self.range();
        let mut headers = self.headers.clone();
        if let Some(value) = range {
            set_header(&mut headers, "Range", value);
        }
        let range_value = header(&headers, "range");
        let resp = match self.first.take() {
            Some(resp) => resp,
            None => tokio::select! {
                r = send(self.client, self.ctx, self.seg.index, &self.seg.url, &headers) => r?,
                () = self.stop.wait() => return Ok(Step::Stopped),
            },
        };
        if resp.version() < wreq::Version::HTTP_2 && !self.ctx.h1.load(Ordering::Relaxed) {
            self.ctx.h1.store(true, Ordering::Relaxed);
        }
        let host = resp.uri().authority().map_or("", |a| a.as_str());
        if self.ctx.host.get_or_init(|| host.to_owned()) != host {
            self.ctx.spread.store(true, Ordering::Relaxed);
        }
        let head = Head::read(&resp);
        let status = head.status.as_u16();
        let ans = range_answer(
            self.mode(),
            range_value,
            status,
            head.content_range.as_deref(),
            head.length,
            head.encoded(),
            self.known_total,
        );
        let changed = matches!((&self.etag, &head.etag), (Some(known), Some(got)) if known != got);
        match ans.verdict {
            Verdict::Append | Verdict::Finished if changed && !self.retagged => {
                let fail = self.restart(format!("resume from byte {resume_start} got another ETag"));
                self.retagged = self.etag.is_none();
                return Err(fail);
            }
            Verdict::Finished => {
                drop(resp);
                return self.finished().await;
            }
            Verdict::Restart => return Err(self.restart(ans.reason)),
            _ => {}
        }
        self.known_total = ans.total;
        if status >= 300 {
            return Err(head.failure());
        }
        if ans.verdict == Verdict::Reject {
            let fail = Fail::io(ans.reason);
            // a server that ignores the Range of a tail part ignores that of a retry too, and sends the segment whole
            let tail = self.piece.is_some() && self.ctx.segmented;
            return if tail { Ok(Step::Fatal(fail)) } else { Err(fail) };
        }
        let total = head.content_range.as_deref().and_then(parse_content_range).and_then(|(_, _, total)| total);
        if self.piece.is_some_and(|p| !p.same(head.etag.as_deref(), total)) {
            return Err(Fail::io("a part got another version of the file"));
        }
        let resumed = ans.verdict == Verdict::Append;
        if self.piece.is_none() && !resumed {
            self.resume_offset = 0;
        }
        if !resumed || self.etag.is_none() {
            self.etag.clone_from(&head.etag);
        }
        self.secured = self.kept();
        self.seed(ans.length, head.encoded());
        if let Some((watch, wake)) = self.finish.and_then(|f| f.watch) {
            watch.head.get_or_init(Instant::now);
            if self.resume_offset == 0 && head.ranges && !self.item_range {
                watch.size.store(ans.length, Ordering::Relaxed);
                if ans.length >= self.ctx.tuning.tail_boost_min_segment_size {
                    wake.notify_one();
                }
            }
        }
        let merge = self.finish.and_then(|f| f.merge);
        let whole = self.piece.is_none() && !resumed && (self.item_range || status == 200);
        // the client ends a body at its Content-Length; one with another length or none could outgrow the budget
        let sized = head.length > 0 && head.length == ans.length;
        if let Some((merger, i)) = merge.filter(|_| whole && sized) {
            if let Some(held) = Held::new(ans.length) {
                return self.in_memory(resp, held, ans.length, merger, i).await;
            }
        }
        let mut f: Box<dyn Sink + Send + '_> = match self.piece.zip(chunk_end) {
            Some((p, last)) => Box::new(p.writer(p.from + self.written, last)),
            None => sink(self.open(resumed)?, &head.codings, ans.length)?,
        };
        let encoded = head.encoded();
        let body = self.write_body(resp, f.as_mut(), encoded, chunk_end).await.and_then(|cut| {
            // a body that was cut or stopped has no end to check
            let end = if cut.is_some() || self.stop.now() { f.flush() } else { f.finish() };
            end.map_err(|e| Fail::write(e, self.dest(), encoded)).map(|()| cut)
        });
        drop(f);
        match body {
            Ok(None) => self.settle(&head, ans.length, chunk_end, resume_start).await,
            // a resume would keep the wrong bytes of a body that does not decode
            Err(fail) if encoded && !fail.fatal() => Err(self.restart(fail.message)),
            Ok(Some(fail)) | Err(fail) => Err(fail),
        }
    }

    /// Empties the partial, so that the next try gets the whole file. A partial that keeps its bytes keeps its length
    /// and ETag too, so that no later resume adds the bytes of another file to it.
    fn restart(&mut self, reason: String) -> Fail {
        self.seeded = false;
        // a program that only refuses the removal of the file still lets it be emptied
        if fs::write(&self.tmp, b"").is_ok() {
            (self.known_total, self.etag) = (None, None);
        }
        Fail::io(reason)
    }

    /// The body of a merged segment into memory, which goes to the merge once its claim is won. A body cut short goes
    /// to the partial, which the next try resumes, or starts over for a byte-range item.
    async fn in_memory(
        &mut self,
        resp: wreq::Response,
        mut held: Held,
        length: u64,
        merger: &Merger,
        i: usize,
    ) -> Result<Step, Fail> {
        let cut = self.write_body(resp, &mut held.buf, false, None).await?;
        let n = held.buf.len() as u64;
        if cut.is_none() && n == length {
            if self.finish.is_some_and(|f| (f.claim)()) {
                return Ok(Step::Stopped);
            }
            let _ = fs::remove_file(&self.tmp);
            merger.deliver(i, held);
            return Ok(Step::Done(n));
        }
        if self.stop.now() {
            return Ok(Step::Stopped);
        }
        tokio::fs::write(&self.tmp, &held.buf).await.map_err(|e| Fail::file(e, &self.tmp))?;
        Err(cut.unwrap_or_else(|| Fail::io(format!("Failed to read {length} bytes from the track URI."))))
    }

    /// A resume that finds the partial complete already.
    async fn finished(&mut self) -> Result<Step, Fail> {
        if !self.ctx.segmented && !self.seeded {
            self.seeded = true;
            emit(serde_json::json!({"ev": "total", "n": self.resume_offset}));
            emit(serde_json::json!({"ev": "advance", "n": self.resume_offset}));
        }
        complete(self.finish, &self.tmp, self.save, self.resume_offset).await
    }

    /// The first total event of a whole file outside a batch, and the advance of the bytes a resume keeps.
    fn seed(&mut self, content_length: u64, encoded: bool) {
        if self.ctx.segmented || self.piece.is_some() || self.seeded {
            return;
        }
        self.seeded = true;
        let total_size = match self.known_total {
            // a server that caps its ranges sends less than the rest of the file; an encoded total is not its length
            Some(total) if !encoded => total,
            _ if content_length > 0 => self.resume_offset.saturating_add(content_length),
            _ => 0,
        };
        emit(serde_json::json!({"ev": "total", "n": if total_size > 0 { Some(total_size) } else { None }}));
        if self.resume_offset > 0 {
            emit(serde_json::json!({"ev": "advance", "n": self.resume_offset}));
        }
    }

    /// The file a whole body goes to: the end of a resumed partial, or a new one.
    fn open(&self, resumed: bool) -> Result<fs::File, Fail> {
        if resumed {
            OpenOptions::new().append(true).create(true).open(&self.tmp)
        } else {
            OpenOptions::new().write(true).create(true).truncate(true).open(&self.tmp)
        }
        .map_err(|e| Fail::file(e, self.dest()))
    }

    /// The write loop: the body into f, one grant at a time in a speed-limited batch, with the advance events of a
    /// whole file. Gives the failure that cut the body short; a stop ends it with none, and so does the end of a part
    /// that moved below asked, the last byte of its request.
    async fn write_body(
        &mut self,
        resp: wreq::Response,
        f: &mut (dyn Write + Send),
        encoded: bool,
        asked: Option<u64>,
    ) -> Result<Option<Fail>, Fail> {
        let (ctx, stop) = (self.ctx, self.stop);
        let t = &ctx.tuning;
        let line = resp.extensions().get::<Arc<Line>>().cloned();
        let mut body = resp.bytes_stream();
        let read_timeout = Duration::from_secs_f64(t.read_timeout);
        let slice = ctx.grants.as_ref().map_or(usize::MAX, |g| usize::try_from(g.size).unwrap_or(usize::MAX)).max(1);
        let mut last = Instant::now();
        let mut since = 0u64;
        let mut cut = None;
        let watch = self.finish.and_then(|f| f.watch).map(|w| w.0);
        let stopped = stop.wait();
        tokio::pin!(stopped);
        // timed here, not by the client: a worker that waits for a grant does not poll the body
        'read: loop {
            let next = tokio::select! {
                c = tokio::time::timeout(read_timeout, body.next()) => c,
                () = &mut stopped => break,
            };
            let chunk = match next {
                Ok(Some(Ok(c))) => c,
                Ok(None) => break,
                Ok(Some(Err(e))) => {
                    cut = Some(Fail::io(reason(&e)));
                    break;
                }
                Err(_) => {
                    if let Some(line) = &line {
                        self.client.silent(ctx, line, read_timeout);
                    }
                    cut = Some(Fail::io("operation timed out"));
                    break;
                }
            };
            if let Some(line) = &line {
                line.hear();
            }
            for piece in chunk.chunks(slice) {
                let n = piece.len() as u64;
                if let Some(grants) = &ctx.grants {
                    if !grants.take(n, stop).await {
                        break 'read;
                    }
                }
                f.write_all(piece).map_err(|e| Fail::write(e, self.dest(), encoded))?;
                let fresh = self.piece.map_or(n, |p| p.fresh(p.from + self.written, n));
                self.written += n;
                since += fresh;
                ctx.bytes.fetch_add(fresh, Ordering::Relaxed);
                if let Some(watch) = watch {
                    watch.got.fetch_add(n, Ordering::Relaxed);
                }
            }
            if let Some((from, end)) = self.piece.map(|p| p.range()).filter(|&(_, end)| asked > Some(end)) {
                self.written = self.written.min(end + 1 - from);
                if from + self.written > end {
                    break;
                }
            }
            if !ctx.segmented && last.elapsed().as_secs_f64() > t.progress_window {
                emit(serde_json::json!({"ev": "advance", "n": since}));
                since = 0;
                last = Instant::now();
            }
        }
        if !ctx.segmented && since > 0 {
            emit(serde_json::json!({"ev": "advance", "n": since}));
        }
        Ok(cut)
    }

    /// The verdict on a body that ended: done, continued by a new request, or a failure.
    async fn settle(
        &mut self,
        head: &Head,
        content_length: u64,
        chunk_end: Option<u64>,
        resume_start: u64,
    ) -> Result<Step, Fail> {
        let written = self.written;
        let status = head.status.as_u16();
        if self.stop.now() && (content_length == 0 || written < content_length) {
            return Ok(Step::Stopped);
        }
        if let (Some((offset, end)), Some(last)) = (self.piece.map(|p| p.range()), chunk_end) {
            let expected = end - offset + 1;
            // an idle runner may have taken the end of the part since the request
            let last = last.min(end);
            // a range that the server capped is no failure, except below the floor: requests of a few bytes are slower
            // than one for the whole file, and empty ones never end
            let answered = head.content_range.as_deref().and_then(parse_content_range).map_or(last, |(_, e, _)| e);
            let floor = offset + self.secured + self.ctx.tuning.min_request_chunk;
            let last = if answered + 1 >= floor { last.min(answered) } else { last };
            if written < last - offset + 1 {
                return Err(Fail::io(format!("Failed to read part {offset}-{end}: got {written}/{expected}")));
            }
            if written < expected {
                // the sub-range arrived whole, so the rest of the part is a new request, not a retry
                self.budget.refresh();
                return Ok(Step::Again);
            }
            return Ok(Step::Done(written));
        }
        if content_length > 0 && written < content_length {
            return Err(Fail::io(format!("Failed to read {content_length} bytes from the track URI.")));
        }
        if self.item_range && !head.encoded() && content_length > 0 && written > content_length {
            return Err(Fail::io(format!("byte-range segment got {written} bytes, expected {content_length}")));
        }
        let incomplete = match self.known_total {
            Some(tot) => self.resume_offset + written < tot,
            None => written == 0 || (status == 206 && !self.item_range),
        };
        if incomplete {
            if self.resume_offset + written <= resume_start {
                return Err(Fail::io(format!("range from byte {resume_start} returned no bytes past it")));
            }
            self.resume_offset += written;
            self.budget.on_progress(self.resume_offset);
            return Ok(Step::Again);
        }
        let total_written = if head.encoded() { file_len(&self.tmp) } else { self.resume_offset + written };
        complete(self.finish, &self.tmp, self.save, total_written).await
    }

    /// Whether the racer hands its segment back after a try with no answer; one with a partial stays, since only it
    /// knows the ETag of those bytes.
    fn leaves(&self) -> bool {
        self.resume_offset == 0 && self.finish.is_some_and(|f| (f.leave)())
    }

    /// The retry decision after a failed try: the wait before the next one, or the failure with its give-up note.
    fn retry(&mut self, mut fail: Fail) -> Result<f64, Fail> {
        let t = &self.ctx.tuning;
        if self.piece.is_none() {
            self.resume_offset = file_len(&self.tmp);
        }
        let progress = if self.item_range && self.piece.is_none() { 0 } else { self.kept() };
        let gain = progress.checked_sub(self.secured);
        let job_bytes = self.ctx.bytes.load(Ordering::Relaxed);
        // a part that gives up leaves the file to a sequential download, which is faster than long waits
        let waits = self.piece.is_none() || fail.retry_after.is_some_and(|w| (1.0..=t.retry_wait).contains(&w));
        // a server that caps the requests at a time may answer 503 above its cap; one that has only this file down does too
        let crowded = fail.status == Some(429)
            || (fail.status == Some(503) && self.budget.failures < CROWDED_ROUNDS * t.max_attempts);
        if waits && crowded && job_bytes > self.job_bytes {
            // the host serves the other files of the job, so this one only lost the race for its rate limit
            self.budget.spare(t);
        }
        self.job_bytes = job_bytes;
        let (action, limit, tries) = self.budget.on_failure(t, fail.outage(), gain, self.item_range, fail.fatal());
        if action == Action::GiveUp {
            fail.note = Some(format!(
                "gave up after {} failed attempts over {:.0}s",
                self.budget.failures,
                self.started.elapsed().as_secs_f64()
            ));
            return Err(fail);
        }
        if action == Action::Retry {
            // only a failure with no progress counts against the adaptive worker count
            self.ctx.errors.fetch_add(1, Ordering::Relaxed);
            if tries > 1 {
                self.ctx.repeated.store(true, Ordering::Relaxed);
            }
            if fail.status == Some(429) {
                self.ctx.limited.fetch_add(1, Ordering::Relaxed);
            }
        }
        // a part obeys each short Retry-After: the sequential download after it has the backoff
        let delay = retry_delay(t, &fail, tries, self.piece.is_some() || self.budget.failures == 1);
        if let Some((watch, _)) = self.finish.and_then(|f| f.watch) {
            *lock(&watch.again) = Some(Instant::now() + Duration::from_secs_f64(delay));
        }
        // the .!dev file of a racer never gets its name without .!dev, so a racer names the partial
        let file = if self.finish.is_some() { &self.tmp } else { self.save };
        let counts = [tries, limit, self.budget.failures, self.budget.resumes];
        retry_event(self.seg.index, file, action == Action::Resume, &fail, delay, counts);
        Ok(delay)
    }
}

/// What the ranged parts of a file leave to a sequential download: the bytes from its start in its .!dev partial, and
/// the complete length and ETag of the file they came from.
pub struct Partial {
    pub bytes: u64,
    pub total: u64,
    pub etag: Option<String>,
}

/// download() of a whole file from the partial that its ranged parts left.
pub async fn resume(client: &Client, ctx: &Ctx, seg: &Segment, left: Partial) -> Result<Option<u64>, Fail> {
    let mut transfer = Transfer::new(client, ctx, seg, &seg.path, Stop::new(&ctx.cancel));
    (transfer.resume_offset, transfer.known_total, transfer.etag) = (left.bytes, Some(left.total), left.etag);
    run(transfer).await
}

/// download(): the file at save, or with piece the bytes of a ranged part written at their offset in the pre-sized
/// save path, with only advance events; a racer gives up at its first failure, and a runner at a refusal of a part it can
/// give back. Some(bytes) once it is complete, None when stop ends it first or its share rejoined the part before it.
/// With finish, the complete file goes to finish.to instead of save, and only after its claim is won.
pub async fn download(
    client: &Client,
    ctx: &Ctx,
    seg: &Segment,
    save: &Path,
    piece: Option<Piece<'_>>,
    stop: Stop<'_>,
    finish: Option<Finish<'_>>,
) -> Result<Option<u64>, Fail> {
    let mut transfer = Transfer::new(client, ctx, seg, save, stop);
    (transfer.piece, transfer.finish) = (piece, finish);
    transfer.budget.attempts += piece.map_or(0, |p| p.tried);
    if piece.is_none() {
        transfer.resume_offset = match start(ctx, save, &transfer.tmp)? {
            Start::Done(n) if finish.is_none() => return Ok(Some(n)),
            Start::Done(n) => {
                return match complete(finish, save, save, n).await? {
                    Step::Done(n) => Ok(Some(n)),
                    Step::Fatal(fail) => Err(fail),
                    _ => Ok(None),
                }
            }
            Start::At(n) => n,
        };
    }
    run(transfer).await
}

/// download() of a single URL from the answer that probe() got, or with a request of its own.
pub async fn whole(
    client: &Client,
    ctx: &Ctx,
    seg: &Segment,
    first: Option<wreq::Response>,
) -> Result<Option<u64>, Fail> {
    let mut transfer = Transfer::new(client, ctx, seg, &seg.path, Stop::new(&ctx.cancel));
    transfer.resume_offset = match start(ctx, &seg.path, &transfer.tmp)? {
        Start::Done(n) => return Ok(Some(n)),
        Start::At(n) => n,
    };
    // a partial needs its own Range
    transfer.first = first.filter(|_| transfer.resume_offset == 0);
    run(transfer).await
}

/// The tries of one download().
async fn run(mut transfer: Transfer<'_>) -> Result<Option<u64>, Fail> {
    let (stop, piece) = (transfer.stop, transfer.piece);
    loop {
        if stop.now() {
            return Ok(None);
        }
        let fail = match transfer.attempt().await {
            Ok(Step::Done(n)) => return Ok(Some(n)),
            Ok(Step::Stopped) => return Ok(None),
            Ok(Step::Again) => continue,
            Ok(Step::Fatal(f)) => return Err(f),
            Err(f) => f,
        };
        if stop.now() {
            return Ok(None);
        }
        if piece.is_some_and(|p| p.race) {
            return Err(fail);
        }
        if piece.is_some_and(|p| p.parts.rejoin(p.i)) {
            return Ok(None);
        }
        if piece.is_some_and(|p| p.give_back(&fail)) {
            return Err(Fail { given_back: transfer.budget.attempts, ..fail });
        }
        let answered = fail.status.is_some() || fail.head.is_some();
        let delay = transfer.retry(fail)?;
        if stop.nap(delay).await || (!answered && transfer.leaves()) {
            return Ok(None);
        }
    }
}

/// What probe() found: a file for ranged parts, by its complete length, or one for whole(), with the answer that holds
/// all of it: None for a job with a Range of its own, any other answer, failed requests or a stop.
pub enum Probe {
    Parts(u64),
    File(Option<wreq::Response>),
}

/// The first request of a single URL. Its Range ends where a file gets ranged parts, so the answer of a smaller file
/// is the file. One that holds less is not used: a server may cap only the requests with a Range. The body stays
/// unread: that of a file for parts is dropped, which ends an HTTP/1 connection. After a failure one request with no
/// Range goes out, since a server may fail each one with a Range. Its answer is the file, unless that is large enough
/// for parts and the Range works the second time. Only a fatal failure is an error.
pub async fn probe(client: &Client, other: &Client, ctx: &Ctx, seg: &Segment) -> Result<Probe, Fail> {
    let last = ctx.tuning.range_parallel_min_size.saturating_sub(1);
    let mut hdrs = request_headers(ctx, seg);
    // this Range and those of the parts would replace it
    if header(&hdrs, "range").is_some() {
        return Ok(Probe::File(None));
    }
    set_header(&mut hdrs, "Range", format!("bytes=0-{last}"));
    let stop = Stop::new(&ctx.cancel);
    let ask = |client| send(client, ctx, seg.index, &seg.url, &hdrs);
    // a later request may get another answer
    let answered = |r: Result<wreq::Response, Fail>| match r {
        Ok(resp) if matches!(resp.status().as_u16(), 408 | 429 | 500..) => Err(Head::read(&resp).failure()),
        r => r,
    };
    let mut tries = Transfer::new(client, ctx, seg, &seg.path, stop);
    // the partial of an earlier run is no progress of these tries
    tries.secured = file_len(&tries.tmp);
    let (began, mut again, mut plain) = (Instant::now(), false, None);
    let resp = loop {
        let probed = async {
            let mut first = Box::pin(ask(client));
            // no other request shows how fast this server answers, so a second one waits for the floor of the slow rule
            tokio::select! {
                r = &mut first => r,
                () = tokio::time::sleep(Duration::from_secs_f64(ctx.tuning.hedge_min_wait)), if ctx.grants.is_none() => {
                    let mut second = Box::pin(ask(other));
                    tokio::select! {
                        r = &mut first => if r.is_ok() { r } else { second.await },
                        r = &mut second => if r.is_ok() { r } else { first.await },
                    }
                }
            }
        };
        let got = tokio::select! {
            r = probed => answered(r),
            () = stop.wait() => return Ok(Probe::File(None)),
        };
        match got {
            Ok(resp) => break resp,
            Err(fail) if fail.fatal() => return Err(fail),
            Err(_) if again => return Ok(Probe::File(plain)),
            Err(_) => again = true,
        }
        let got = tokio::select! {
            r = send(client, ctx, seg.index, &seg.url, &tries.headers) => answered(r),
            () = stop.wait() => return Ok(Probe::File(None)),
        };
        let delay = match got {
            Ok(resp) => {
                let head = Head::read(&resp);
                let large = head.status == 200 && !(1..=last).contains(&head.length);
                plain = Some(resp);
                if large {
                    continue;
                }
                return Ok(Probe::File(plain));
            }
            Err(fail) if fail.fatal() => return Err(fail),
            // whole() has the tries for a server that does not answer
            Err(_) if began.elapsed().as_secs_f64() >= ctx.tuning.hedge_min_wait => return Ok(Probe::File(None)),
            Err(fail) => tries.retry(fail),
        };
        match delay {
            Ok(delay) if !stop.nap(delay).await => {}
            _ => return Ok(Probe::File(None)),
        }
    };
    let head = Head::read(&resp);
    let range = head.content_range.as_deref().filter(|_| !head.encoded()).and_then(parse_content_range);
    Ok(match (head.status.as_u16(), range) {
        (200, _) => Probe::File(Some(resp)),
        (206, Some((0, end, Some(total)))) if end <= last && end < total && head.length <= end + 1 => {
            if total > last {
                Probe::Parts(total)
            } else {
                Probe::File((end + 1 == total).then_some(resp))
            }
        }
        _ => Probe::File(plain),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::job::tests::{body, scratch, tuning};
    use crate::job::Flag;
    use crate::part_file::Parts;
    use crate::parts::tests::{origin, Serve};
    pub(crate) use crate::request::tests::{answer, client, ctx, routing};
    use crate::request::tests::{h2_client, hooked, silent_h2, waiting, HALF_BODY};
    use std::sync::atomic::AtomicU32;
    use std::sync::Arc;

    #[test]
    fn budget_gives_up_after_max_attempts() {
        let t = tuning();
        let mut b = Budget::new();
        let actions: Vec<Action> = (0..5).map(|_| b.on_failure(&t, false, Some(0), false, false).0).collect();
        assert_eq!(actions, vec![Action::Retry, Action::Retry, Action::Retry, Action::Retry, Action::GiveUp]);
    }

    #[test]
    fn budget_outage_has_its_own_counter() {
        let t = tuning();
        let mut b = Budget::new();
        let gave_up_at = (1..=20).find(|_| b.on_failure(&t, true, Some(0), false, false).0 == Action::GiveUp);
        assert_eq!(gave_up_at, Some(9));
    }

    #[test]
    fn budget_resume_halves_the_request_limit() {
        let t = tuning();
        let mut b = Budget::new();
        assert_eq!(b.on_failure(&t, false, Some(2 << 20), false, false).0, Action::Resume);
        assert_eq!(b.request_limit, Some(4 << 20));
        b.on_failure(&t, false, Some(2 << 20), false, false);
        assert_eq!(b.request_limit, Some(2 << 20));
    }

    #[test]
    fn budget_progress_refreshes_attempts_only_past_high_water() {
        let t = tuning();
        let mut b = Budget::new();
        b.on_failure(&t, false, Some(0), false, false);
        b.on_progress(10);
        assert_eq!(b.attempts, 1);
        b.on_failure(&t, false, Some(0), false, false);
        b.on_progress(5);
        assert_eq!(b.attempts, 2);
    }

    #[test]
    fn retry_after_reads_seconds_and_dates() {
        assert_eq!(retry_after_secs(" 7 "), Some(7.0));
        assert_eq!(retry_after_secs("Wed, 21 Oct 2015 07:28:00 GMT"), Some(0.0));
        let later = httpdate::fmt_http_date(std::time::SystemTime::now() + Duration::from_secs(30));
        let wait = retry_after_secs(&later).unwrap();
        assert!(wait > 28.0 && wait <= 30.0, "{wait}");
        assert_eq!(retry_after_secs("soon"), None);
        assert_eq!(retry_after_secs("inf"), None);
    }

    #[test]
    fn a_retry_after_below_one_second_counts_for_the_first_retry_only() {
        let t = tuning();
        let wait =
            |retry_after, tries, short| retry_delay(&t, &Fail { retry_after, ..Default::default() }, tries, short);
        for (value, secs) in [("0", 0.0), ("0.5", 0.5), ("-3", 0.0), ("Wed, 21 Oct 2015 07:28:00 GMT", 0.0)] {
            let after = retry_after_secs(value);
            assert_eq!(wait(after, 1, true), secs, "{value}");
            for (tries, backoff) in [(1, 2.0), (2, 2.0), (3, 4.0)] {
                let secs = wait(after, tries, false);
                assert!((backoff..=backoff * 1.1).contains(&secs), "{value} at try {tries}: {secs}");
            }
        }
        assert_eq!(wait(Some(1.0), 3, false), 1.0);
        assert_eq!(wait(Some(600.0), 1, false), 60.0);
    }

    /// The waits of a file, or of a ranged part, whose try n fails with the status and Retry-After of fail(n) until it
    /// gives up, 20 at most, in a job that got 1000 bytes before the first failure and more bytes before each later one.
    fn waits(part: bool, max_attempts: u32, more: u64, fail: impl Fn(u32) -> (u16, Option<f64>)) -> Vec<f64> {
        let (client, mut ctx, dir) = (client(), ctx(), scratch(if part { "waits-part" } else { "waits" }));
        ctx.tuning.max_attempts = max_attempts;
        ctx.bytes.store(1000, Ordering::Relaxed);
        let seg = Segment { index: 0, url: String::new(), path: dir.join("file"), headers: Vec::new(), proxy: None };
        let parts =
            part.then(|| Parts::create(dir.join("parts"), 20, vec![(0, 9), (10, 19)], 2, &ctx.tuning).ok().unwrap());
        let first = parts.as_ref().map(|parts| parts.part(0));
        let mut transfer = Transfer::new(&client, &ctx, &seg, &seg.path, Stop::new(&ctx.cancel));
        transfer.piece = parts.as_ref().zip(first.as_deref()).map(|(parts, part)| Piece {
            parts,
            i: 0,
            part,
            from: 0,
            race: false,
            tried: 0,
        });
        let tries = (0..20).map_while(|n| {
            let (status, retry_after) = fail(n);
            let wait = transfer.retry(Fail { kind: "status", status: Some(status), retry_after, ..Default::default() });
            ctx.bytes.fetch_add(more, Ordering::Relaxed);
            wait.ok()
        });
        tries.collect()
    }

    #[test]
    fn a_rate_limited_file_lives_and_backs_off_while_the_job_gets_bytes() {
        let fed = waits(false, 5, 1, |_| (429, None));
        assert_eq!(fed.len(), 20);
        assert!(fed[2..].iter().all(|wait| (8.0..=8.8).contains(wait)), "{fed:?}");
        assert_eq!(waits(false, 5, 0, |_| (429, None)).len(), 4, "a host that refuses every request ends the job");
        assert_eq!(waits(false, 5, 1, |_| (500, None)).len(), 4);
        assert_eq!(
            waits(false, 5, 1, |_| (503, None)).len(),
            20,
            "a server may refuse with a 503 what is above its cap"
        );
        assert_eq!(waits(false, 2, 1, |_| (503, None)).len(), 8, "a file that is down ends the job");
        assert_eq!(waits(false, 5, 0, |_| (503, None)).len(), 4);
        assert_eq!(waits(false, 1, 1, |_| (429, None)).len(), 0, "a job with one attempt has no retry");
        let short = waits(false, 2, 1, |_| (429, Some(0.0)));
        assert!(short[0] == 0.0 && short[1..].iter().all(|&wait| wait >= 2.0), "{short:?}");
    }

    #[test]
    fn a_rate_limited_file_has_a_retry_left_for_a_failure_of_another_kind() {
        let one = waits(false, 5, 1, |n| (if n == 9 { 500 } else { 429 }, Some(1.0)));
        assert_eq!(one.len(), 20, "{one:?}");
        let down = waits(false, 5, 1, |n| (if n < 9 { 429 } else { 500 }, Some(1.0)));
        assert_eq!(down.len(), 10, "{down:?}");
    }

    #[test]
    fn a_rate_limited_part_lives_only_on_a_short_retry_after() {
        assert_eq!(waits(true, 5, 1, |_| (429, Some(1.0))).len(), 20);
        for retry_after in [None, Some(0.0), Some(10.0)] {
            assert_eq!(waits(true, 5, 1, |_| (429, retry_after)).len(), 4, "{retry_after:?}");
        }
        assert_eq!(waits(true, 5, 1, |_| (429, Some(0.0))), [0.0; 4], "a part leaves the file to its fallback at once");
    }

    #[test]
    fn a_body_that_does_not_decode_is_no_file_error() {
        let dir = scratch("decode");
        let dest = dir.join("seg.mp4.!dev");
        let mut f = sink(fs::File::create(&dest).unwrap(), &["gzip".into()], 0).map_err(|f| f.message).unwrap();
        let e = f
            .write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff])
            .and_then(|()| f.flush())
            .unwrap_err();
        let fail = Fail::write(e, &dest, true);
        assert!(fail.message.starts_with("cannot decode the body: "), "{}", fail.message);
        assert!(!fail.message.contains("seg.mp4"), "{}", fail.message);
    }

    /// 400,000 bytes that no coding makes much shorter, so half of an encoded body holds many of them.
    fn noise() -> Vec<u8> {
        let next = |x: &u32| Some(x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223));
        std::iter::successors(Some(1u32), next).take(400_000).map(|x| (x >> 24) as u8).collect()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// data in each coding that sink() undoes.
    fn encoded(data: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        let mut deflate = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        deflate.write_all(data).unwrap();
        let mut br = Vec::new();
        brotli::CompressorWriter::new(&mut br, 4096, 3, 22).write_all(data).unwrap();
        vec![
            ("gzip", gzip(data)),
            ("x-gzip", gzip(data)),
            ("deflate", deflate.finish().unwrap()),
            ("br", br),
            ("zstd", zstd::encode_all(data, 3).unwrap()),
        ]
    }

    /// A 200 that announces length bytes of a body in this coding and sends these.
    fn reply(coding: &str, length: usize, body: &[u8]) -> Vec<u8> {
        let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Length: {length}\r\n\r\n");
        [head.as_bytes(), body].concat()
    }

    /// A loopback origin that gives request i the reply i, and closes its connection after it unless hold. Gives the
    /// port and the requests.
    fn replying(replies: Vec<Vec<u8>>, hold: bool) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                seen.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).to_lowercase());
                let _ = stream.write_all(&reply);
                while hold && matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
            }
        });
        (port, requests)
    }

    fn segment(port: u16, path: PathBuf) -> Segment {
        Segment { index: 0, url: format!("http://127.0.0.1:{port}/seg"), path, headers: Vec::new(), proxy: None }
    }

    #[test]
    fn only_the_codings_that_a_sink_undoes_count() {
        assert_eq!(codings("GZIP , br"), ["gzip", "br"]);
        assert_eq!(codings("aws-chunked, x-gzip"), ["x-gzip"]);
        for name in ["", "identity", "aws-chunked", "utf-8", "binary", "none", "compress"] {
            assert!(codings(name).is_empty(), "{name}");
        }
    }

    /// Each coding must end in its body: one cut in a complete answer, or with a wrong checksum, is a failure.
    #[tokio::test]
    async fn an_encoded_body_is_a_file_only_when_it_came_whole() {
        let (dir, client, data) = (scratch("encoded"), client(), noise());
        let mut ctx = ctx();
        ctx.tuning.max_attempts = 1;
        let mut cases =
            vec![("aws-chunked", data.clone(), true), ("gzip", [gzip(&data[..9]), gzip(&data[9..])].concat(), true)];
        for (coding, body) in encoded(&data) {
            let gz = coding.ends_with("gzip");
            for lost in [body.len() / 2, if gz { 9 } else { 3 }] {
                cases.push((coding, body[..body.len() - lost].to_vec(), false));
            }
            if gz {
                // padding, a part of the trailer, and none of it
                for pad in [&b"\r\n"[..], &[0; 9], &[0; 512], &[0x1f, 0x8b]] {
                    cases.push((coding, [&body, pad].concat(), true));
                }
                cases.extend([3, 8].map(|lost| (coding, body[..body.len() - lost].to_vec(), true)));
                cases.push((coding, [&body, &gzip(b"more")[..9]].concat(), false));
            }
            cases.push((coding, body, true));
        }
        let mut wrong = gzip(&data);
        let crc = wrong.len() - 8;
        wrong[crc] ^= 1;
        cases.push(("gzip", wrong, false));
        for (i, (coding, body, whole)) in cases.into_iter().enumerate() {
            let (port, _) = replying(vec![reply(coding, body.len(), &body)], false);
            let seg = segment(port, dir.join(i.to_string()));
            let got = download(&client, &ctx, &seg, &seg.path, None, Stop::new(&ctx.cancel), None).await;
            if whole {
                assert!(got.is_ok_and(|n| n == Some(400_000)), "{i} {coding}");
                assert!(fs::read(&seg.path).unwrap() == data, "{i} {coding}: wrong bytes");
            } else {
                let fail = got.err().unwrap_or_else(|| panic!("{i} {coding}: a cut body is a file"));
                assert!(fail.message.starts_with("cannot decode the body: "), "{i} {coding}: {}", fail.message);
                assert!(!seg.path.exists(), "{i} {coding}");
            }
        }
    }

    /// The name of a store and the real coding can come in two headers.
    #[tokio::test]
    async fn a_coding_in_a_second_header_is_undone() {
        let (dir, client, ctx) = (scratch("two-headers"), client(), ctx());
        let body = gzip(b"data");
        let (port, _) = replying(vec![reply("aws-chunked\r\nContent-Encoding: gzip", body.len(), &body)], false);
        let seg = segment(port, dir.join("seg"));
        let got = download(&client, &ctx, &seg, &seg.path, None, Stop::new(&ctx.cancel), None).await;
        assert_eq!(got.map_err(|f| f.message).unwrap(), Some(4));
        assert_eq!(fs::read(&seg.path).unwrap(), b"data");
    }

    /// The bytes of a body with a wrong checksum are as long as the file, so a resume would count them as complete.
    #[tokio::test]
    async fn a_body_that_does_not_decode_is_fetched_again_from_its_first_byte() {
        let (dir, client, mut ctx) = (scratch("no-resume"), client(), ctx());
        ctx.tuning.retry_wait = 0.0;
        let good = gzip(b"data");
        let mut wrong = good.clone();
        let crc = wrong.len() - 8;
        wrong[crc] ^= 1;
        let (port, requests) = replying([wrong, good].iter().map(|b| reply("gzip", b.len(), b)).collect(), false);
        let seg = segment(port, dir.join("seg"));
        let got = download(&client, &ctx, &seg, &seg.path, None, Stop::new(&ctx.cancel), None).await;
        assert_eq!(got.map_err(|f| f.message).unwrap(), Some(4));
        let requests = requests.lock().unwrap();
        assert!(requests.len() == 2 && !requests[1].contains("range:"), "{requests:?}");
    }

    /// A full disk under a decoder stays a disk failure, which no retry follows. A small body reaches the disk only in
    /// the flush of finish().
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_full_disk_under_an_encoded_body_is_a_disk_failure() {
        let (dir, client, ctx) = (scratch("full-encoded"), client(), ctx());
        let cases = encoded(b"small").into_iter().chain([("gzip", gzip(&noise()))]);
        for (i, (coding, body)) in cases.enumerate() {
            let (port, _) = replying(vec![reply(coding, body.len(), &body)], false);
            let seg = segment(port, dir.join(i.to_string()));
            std::os::unix::fs::symlink("/dev/full", dev_path(&seg.path)).unwrap();
            let got = download(&client, &ctx, &seg, &seg.path, None, Stop::new(&ctx.cancel), None).await;
            let fail = got.err().unwrap_or_else(|| panic!("{i} {coding}: a file on a full disk"));
            let gave_up = Some("gave up after 1 failed attempts over 0s");
            assert_eq!((fail.kind, fail.note.as_deref()), ("disk", gave_up), "{i} {coding}");
        }
    }

    /// A lost connection or a stop in the middle of an encoded body is no decode failure: the partial stays for a resume.
    #[tokio::test]
    async fn an_encoded_body_that_was_cut_or_stopped_keeps_its_partial() {
        let (dir, client, data) = (scratch("kept-partial"), client(), noise());
        for (coding, body) in encoded(&data) {
            for stopped in [false, true] {
                let mut ctx = ctx();
                ctx.tuning.max_attempts = 1;
                let half = reply(coding, body.len(), &body[..body.len() / 2]);
                let sent = (body.len() / 2) as u64;
                let (port, _) = replying(vec![half], stopped);
                let seg = segment(port, dir.join(format!("{coding}-{stopped}")));
                let stop = async {
                    while stopped && ctx.bytes.load(Ordering::Relaxed) < sent {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    if stopped {
                        ctx.cancel.set();
                    }
                };
                let get = download(&client, &ctx, &seg, &seg.path, None, Stop::new(&ctx.cancel), None);
                let (got, ()) = tokio::join!(get, stop);
                match got {
                    Ok(n) => assert!(stopped && n.is_none(), "{coding}: {n:?}"),
                    Err(fail) => assert!(!stopped && !fail.message.contains("decode"), "{coding}: {}", fail.message),
                }
                let partial = fs::read(dev_path(&seg.path)).unwrap();
                assert!(!partial.is_empty() && data.starts_with(&partial), "{coding}: {} bytes", partial.len());
            }
        }
    }

    #[tokio::test]
    async fn a_failed_rename_names_both_files() {
        let dir = std::env::temp_dir().join("boltcutter-absent");
        let (from, to) = (dir.join("seg.mp4.!dev"), dir.join("seg.mp4"));
        let fail = rename(&from, &to).await.unwrap_err();
        assert!(fail.message.ends_with(&format!(": '{}' -> '{}'", from.display(), to.display())), "{}", fail.message);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_rename_waits_for_a_short_lived_handle() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("held");
        let (from, to) = (dir.join("seg.mp4.!dev"), dir.join("seg.mp4"));
        fs::write(&from, b"data").unwrap();
        let held = OpenOptions::new().read(true).share_mode(0).open(&from).unwrap();
        assert_eq!(fs::rename(&from, &to).unwrap_err().raw_os_error(), Some(32));
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        rename(&from, &to).await.map_err(|f| f.message).unwrap();
        release.join().unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"data");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_rename_gives_up_on_a_handle_that_stays() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("kept");
        let (from, to) = (dir.join("seg.mp4.!dev"), dir.join("seg.mp4"));
        fs::write(&from, b"data").unwrap();
        let _held = OpenOptions::new().read(true).share_mode(0).open(&from).unwrap();
        let started = Instant::now();
        let fail = rename(&from, &to).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(fail.message.contains("(os error 32)"), "{}", fail.message);
    }

    #[tokio::test]
    async fn a_cancel_ends_a_download_that_waits_for_a_verdict() {
        let (port, _, _) = routing();
        let dir = scratch("hookcancel");
        let ctx = hooked();
        let client = client();
        let seg = Segment {
            index: 0,
            url: format!("http://127.0.0.1:{port}/seg"),
            path: dir.join("0.bin"),
            headers: Vec::new(),
            proxy: None,
        };
        let task_ctx = ctx.clone();
        let done = tokio::spawn(async move {
            download(&client, &task_ctx, &seg, &seg.path, None, Stop::new(&task_ctx.cancel), None)
                .await
                .is_ok_and(|n| n.is_none())
        });
        waiting(&ctx).await;
        ctx.cancel.set();
        assert!(tokio::time::timeout(Duration::from_secs(10), done).await.unwrap().unwrap());
        assert!(!dir.join("0.bin").exists());
    }

    /// A loopback HTTP/1.1 origin that sends the body "data" one byte per gap, with stall in place of the second gap
    /// on its first answer. Gives the port and the count of requests.
    fn dripping(gap: Duration, stall: Duration) -> (u16, Arc<AtomicU32>) {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicU32::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let first = seen.fetch_add(1, Ordering::SeqCst) == 0;
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n");
                    for (i, byte) in b"data".iter().enumerate() {
                        std::thread::sleep(if first && i == 1 { stall } else { gap });
                        if stream.write_all(&[*byte]).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, count)
    }

    #[tokio::test]
    async fn the_read_timeout_runs_from_the_last_byte_not_from_the_head() {
        let mut ctx = ctx();
        ctx.tuning.read_timeout = 1.5;
        ctx.tuning.retry_wait = 0.0;
        let dir = scratch("drip");
        let client = client();
        // a loaded CI runner wakes a sleep hundreds of milliseconds late
        let gap = Duration::from_millis(500);
        for (stall, requests) in [(gap, 1), (Duration::from_secs(4), 2)] {
            let (port, count) = dripping(gap, stall);
            let path = dir.join(format!("{requests}.mp4"));
            let url = format!("http://127.0.0.1:{port}/seg");
            let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
            let got = download(&client, &ctx, &seg, &path, None, Stop::new(&ctx.cancel), None).await;
            assert_eq!(got.map_err(|f| f.message).unwrap(), Some(4));
            assert_eq!(fs::read(&path).unwrap(), b"data");
            assert_eq!(count.load(Ordering::SeqCst), requests, "stall {stall:?}");
        }
    }

    #[tokio::test]
    async fn a_connection_that_brings_body_bytes_is_not_silent() {
        let dir = scratch("heard");
        let gap = Duration::from_millis(150);
        let (path, url) = (dir.join("seg.mp4"), format!("http://127.0.0.1:{}/seg", dripping(gap, gap).0));
        let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
        let (client, over_h1) = (client(), ctx());
        let line = client.line();
        let got = download(&client, &over_h1, &seg, &path, None, Stop::new(&over_h1.cancel), None).await;
        assert!(got.is_ok());
        // the head came 600 ms ago
        client.silent(&ctx(), &line, Duration::from_millis(800));
        assert!(Arc::ptr_eq(&client.line(), &line));
    }

    /// A chunked body with no length: the first request sends "da" and stalls for stall, the next ones send "data".
    fn chunked(stall: Duration) -> (u16, Arc<AtomicU32>) {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicU32::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let first = seen.fetch_add(1, Ordering::SeqCst) == 0;
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    if first {
                        let _ = stream.write_all(head).and_then(|()| stream.write_all(b"2\r\nda\r\n"));
                        std::thread::sleep(stall);
                        return;
                    }
                    let _ = stream.write_all(head).and_then(|()| stream.write_all(b"4\r\ndata\r\n0\r\n\r\n"));
                });
            }
        });
        (port, count)
    }

    #[tokio::test]
    async fn a_chunked_body_that_stalls_times_out_and_is_fetched_again_whole() {
        let mut ctx = ctx();
        ctx.tuning.read_timeout = 0.4;
        ctx.tuning.retry_wait = 0.0;
        let dir = scratch("chunked");
        let client = client();
        let (port, count) = chunked(Duration::from_millis(1500));
        let path = dir.join("seg.mp4");
        let url = format!("http://127.0.0.1:{port}/seg");
        let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
        let got = download(&client, &ctx, &seg, &path, None, Stop::new(&ctx.cancel), None).await;
        assert_eq!(got.map_err(|f| f.message).unwrap(), Some(4));
        assert_eq!(fs::read(&path).unwrap(), b"data");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// A body longer than its byte range is a failure, with a Content-Length or without one. It goes to the partial and
    /// never to memory, where it could outgrow the budget: a body in memory fails with another message.
    #[test]
    fn a_byte_range_body_longer_than_its_range_fails_outside_the_memory() {
        use std::io::Read;
        // a merge test that runs beside this one could fill the budget
        let _serial = crate::merge::tests::SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        for reply in ["Content-Length: 5\r\n\r\nabcde", "Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/file", listener.local_addr().unwrap());
            std::thread::spawn(move || {
                let mut stream = listener.accept().unwrap().0;
                let _ = stream.read(&mut [0u8; 4096]);
                let head = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/12\r\n";
                let _ = stream.write_all(format!("{head}{reply}").as_bytes());
            });
            let dir = scratch("long-item");
            let headers = vec![("Range".to_owned(), "bytes=0-3".to_owned())];
            let segs = [Segment { index: 0, url, path: dir.join("seg"), headers, proxy: None }];
            let merger = Merger::start(crate::merge::tests::merge(&dir), &segs).unwrap();
            let mut ctx = ctx();
            ctx.tuning.max_attempts = 1;
            let finish = Finish {
                to: &segs[0].path,
                claim: &|| false,
                watch: None,
                merge: Some((&merger, 0)),
                leave: &|| false,
            };
            let stop = Stop::new(&ctx.cancel);
            let client = client();
            let get = download(&client, &ctx, &segs[0], &segs[0].path, None, stop, Some(finish));
            let got = tokio::runtime::Runtime::new().unwrap().block_on(get);
            assert_eq!(
                got.map_err(|f| f.message),
                Err("byte-range segment got 5 bytes, expected 4".to_owned()),
                "{reply}"
            );
        }
    }

    #[tokio::test]
    async fn an_http2_body_that_stalls_is_fetched_again_over_a_new_connection() {
        let mut ctx = ctx();
        (ctx.tuning.read_timeout, ctx.tuning.retry_wait) = (0.4, 0.0);
        let dir = scratch("h2body");
        let path = dir.join("seg.mp4");
        let origin = silent_h2(1, HALF_BODY);
        let seg = Segment { index: 0, url: origin.url.clone(), path: path.clone(), headers: Vec::new(), proxy: None };
        let got =
            download(&h2_client(Duration::from_secs(60)), &ctx, &seg, &path, None, Stop::new(&ctx.cancel), None).await;
        assert_eq!(got.map_err(|f| f.message).unwrap(), Some(4));
        assert_eq!(fs::read(&path).unwrap(), b"data");
        assert_eq!((origin.opened.load(Ordering::SeqCst), ctx.errors.load(Ordering::Relaxed)), (2, 1));
    }

    #[tokio::test]
    async fn a_racer_moves_its_partial_to_the_segment_only_with_the_claim() {
        let dir = scratch("claim");
        let (partial, seg) = (dir.join("seg.mp4.p.!dev"), dir.join("seg.mp4"));
        fs::write(&partial, b"data").unwrap();
        let lost = || true;
        let step = complete(
            Some(Finish { to: &seg, claim: &lost, watch: None, merge: None, leave: &|| false }),
            &partial,
            &partial,
            4,
        )
        .await;
        assert!(matches!(step, Ok(Step::Stopped)));
        assert!(!partial.exists() && !seg.exists());
        fs::write(&partial, b"data").unwrap();
        let won = || false;
        let step = complete(
            Some(Finish { to: &seg, claim: &won, watch: None, merge: None, leave: &|| false }),
            &partial,
            &partial,
            4,
        )
        .await;
        assert!(matches!(step, Ok(Step::Done(4))));
        assert!(!partial.exists());
        assert_eq!(fs::read(&seg).unwrap(), b"data");
    }

    #[tokio::test]
    async fn a_won_claim_whose_rename_fails_is_an_error_not_a_stop() {
        let dir = scratch("claimfail");
        let target = dir.join("seg.mp4.p");
        fs::write(&target, b"data").unwrap();
        let seg = dir.join("absent").join("seg.mp4");
        let done = Flag::default();
        let claim = || done.set();
        let ctx = ctx();
        let segment = Segment { index: 0, url: String::new(), path: seg.clone(), headers: Vec::new(), proxy: None };
        let client = client();
        let stop = Stop { cancel: &ctx.cancel, abort: None, claimed: Some(&done) };
        let finish = Finish { to: &seg, claim: &claim, watch: None, merge: None, leave: &|| false };
        let fail = download(&client, &ctx, &segment, &target, None, stop, Some(finish)).await.unwrap_err();
        assert!(fail.message.contains("seg.mp4"), "{}", fail.message);
        assert!(done.is_set());
    }

    /// A full disk ends the download on the first try, also when the partial grew enough for a resume.
    #[tokio::test]
    async fn a_disk_failure_gives_up_whatever_the_partial_holds() {
        let dir = scratch("full");
        let (client, ctx) = (client(), ctx());
        let seg = Segment { index: 0, url: String::new(), path: dir.join("file"), headers: Vec::new(), proxy: None };
        let mut transfer = Transfer::new(&client, &ctx, &seg, &seg.path, Stop::new(&ctx.cancel));
        fs::File::create(&transfer.tmp).unwrap().set_len(ctx.tuning.min_resume_progress).unwrap();
        let fail = transfer.retry(Fail { kind: "disk", ..Default::default() }).unwrap_err();
        assert_eq!(fail.note.as_deref(), Some("gave up after 1 failed attempts over 0s"));
        assert_eq!(ctx.errors.load(Ordering::Relaxed), 0);
    }

    /// The .!dev beside a save goes on marking it as unfinished, also when the save cannot be removed.
    #[test]
    fn a_save_beside_its_partial_starts_over_and_keeps_an_empty_partial() {
        let dir = scratch("both");
        let (save, tmp) = (dir.join("file"), dev_path(&dir.join("file")));
        fs::write(&save, b"save").unwrap();
        fs::write(&tmp, b"partial").unwrap();
        assert!(matches!(start(&ctx(), &save, &tmp), Ok(Start::At(0))));
        assert!(!save.exists());
        assert_eq!(file_len(&tmp), 0);
        assert!(tmp.exists());
    }

    /// A loopback origin that answers each request with a 206 of all 100 bytes of its file, and then sends no
    /// body. Gives the port and the count of heads sent.
    fn stalled_probe() -> (u16, Arc<AtomicU32>) {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicU32::new(0));
        let sent = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let sent = sent.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let head =
                        b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-99/100\r\nContent-Length: 100\r\n\r\n";
                    let _ = stream.write_all(head);
                    sent.fetch_add(1, Ordering::SeqCst);
                    while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
                });
            }
        });
        (port, count)
    }

    /// Waits for count to reach n, within a deadline.
    async fn reach(count: &AtomicU32, n: u32) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while count.load(Ordering::SeqCst) < n {
            assert!(Instant::now() < deadline, "the count stays at {}", count.load(Ordering::SeqCst));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The answer that probe() got ends no download that its body never reaches: parts start without it, and a file
    /// waits for it until the read timeout or the cancel.
    #[tokio::test]
    async fn a_probe_whose_body_stalls_ends_at_the_read_timeout_or_the_cancel() {
        let (port, heads) = stalled_probe();
        let url = format!("http://127.0.0.1:{port}/seg");
        let dir = scratch("stalled");
        let seg = Segment { index: 0, url, path: dir.join("seg"), headers: Vec::new(), proxy: None };
        let client = client();
        let mut ctx = ctx();
        (ctx.tuning.read_timeout, ctx.tuning.max_attempts) = (600.0, 1);
        ctx.tuning.range_parallel_min_size = 100;
        let limit = Duration::from_secs(10);
        let got = tokio::time::timeout(limit, probe(&client, &client, &ctx, &seg)).await;
        assert!(matches!(got.expect("the probe waits for a body that never comes"), Ok(Probe::Parts(100))));
        ctx.tuning.range_parallel_min_size = 101;
        for read_timeout in [0.4, 600.0] {
            ctx.tuning.read_timeout = read_timeout;
            let Ok(Probe::File(first)) = probe(&client, &client, &ctx, &seg).await else { panic!("no file") };
            let file = whole(&client, &ctx, &seg, first);
            let cancel = async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                ctx.cancel.set();
            };
            let (got, ()) = tokio::time::timeout(limit, async { tokio::join!(file, cancel) }).await.expect("a hang");
            let want = if read_timeout < 1.0 { Err("operation timed out".to_owned()) } else { Ok(None) };
            assert_eq!(got.map_err(|f| f.message), want);
            ctx.cancel.clear();
        }
        assert_eq!(heads.load(Ordering::SeqCst), 3);
    }

    /// A loopback origin that holds its first connection with no answer and closes each later one at once. Gives the
    /// port and the count of connections closed.
    fn mute_then_closed() -> (u16, Arc<AtomicU32>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicU32::new(0));
        let closed = count.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for (n, stream) in listener.incoming().enumerate() {
                if n == 0 {
                    held.push(stream);
                } else {
                    drop(stream);
                    closed.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        (port, count)
    }

    #[tokio::test]
    async fn a_cancel_ends_a_probe_that_waits_for_its_first_request_after_the_second_failed() {
        let (port, closed) = mute_then_closed();
        let url = format!("http://127.0.0.1:{port}/seg");
        let seg = Segment { index: 0, url, path: PathBuf::new(), headers: Vec::new(), proxy: None };
        let mut ctx = ctx();
        ctx.tuning.hedge_min_wait = 0.05;
        ctx.tuning.read_timeout = 600.0;
        let ctx = Arc::new(ctx);
        let task_ctx = ctx.clone();
        let client = client();
        let probed = tokio::spawn(async move { probe(&client, &client, &task_ctx, &seg).await });
        reach(&closed, 1).await;
        ctx.cancel.set();
        let got = tokio::time::timeout(Duration::from_secs(10), probed).await;
        assert!(matches!(got.expect("the cancel does not end the probe").unwrap(), Ok(Probe::File(None))));
    }

    /// The request with no Range, and the wait after its failure, end with the cancel. The partial of an earlier run is
    /// no progress of a try.
    #[tokio::test]
    async fn a_cancel_ends_the_second_request_of_a_probe_and_the_wait_after_it() {
        for plain in [Serve::Refuse(503), Serve::Hang] {
            let (port, starts) = origin(body(40), move |start, _| if start.is_some() { Serve::Close } else { plain });
            let dir = scratch(&format!("probe-wait-{port}"));
            let path = dir.join("file");
            fs::write(dev_path(&path), b"partial").unwrap();
            let url = format!("http://127.0.0.1:{port}/file");
            let seg = Segment { index: 0, url, path, headers: Vec::new(), proxy: None };
            let mut ctx = ctx();
            (ctx.tuning.retry_wait, ctx.tuning.max_backoff, ctx.tuning.min_resume_progress) = (600.0, 600.0, 1);
            let ctx = Arc::new(ctx);
            let (task_ctx, client) = (ctx.clone(), client());
            let probed = tokio::spawn(async move { probe(&client, &client, &task_ctx, &seg).await });
            if plain == Serve::Hang {
                while starts.lock().unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } else {
                reach(&ctx.errors, 1).await;
            }
            ctx.cancel.set();
            let got = tokio::time::timeout(Duration::from_secs(10), probed).await;
            assert!(matches!(got.expect("the cancel ends nothing").unwrap(), Ok(Probe::File(None))), "{plain:?}");
            assert_eq!(*starts.lock().unwrap(), [Some(0), None], "{plain:?}");
        }
    }

    /// A loopback origin of "data" whose first answer promises 10 bytes and closes after "datada". Each later answer
    /// is of the 4 bytes: with ranges, a 416 to a Range past them, else the bytes the Range asks for.
    fn shrunk(ranges: bool) -> u16 {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for (n, stream) in listener.incoming().enumerate() {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 4096];
                let got = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..got]).to_lowercase();
                let from =
                    request.split("range: bytes=").nth(1).and_then(|r| r.split('-').next()?.parse::<usize>().ok());
                let reply = match from.filter(|_| ranges) {
                    _ if n == 0 => "200 OK\r\nContent-Length: 10\r\n\r\ndatada".to_owned(),
                    None => "200 OK\r\nContent-Length: 4\r\n\r\ndata".to_owned(),
                    Some(s) if s >= 4 => {
                        "416 Range Not Satisfiable\r\nContent-Range: bytes */4\r\nContent-Length: 0\r\n\r\n".to_owned()
                    }
                    Some(s) => format!(
                        "206 Partial Content\r\nContent-Range: bytes {s}-3/4\r\nContent-Length: {}\r\n\r\n{}",
                        4 - s,
                        &"data"[s..]
                    ),
                };
                let _ = stream.write_all(format!("HTTP/1.1 {reply}").as_bytes());
            }
        });
        port
    }

    #[tokio::test]
    async fn a_file_that_got_shorter_starts_over_at_its_new_length() {
        let mut ctx = ctx();
        ctx.tuning.retry_wait = 0.0;
        let dir = scratch("shrunk");
        for ranges in [true, false] {
            let path = dir.join(format!("{ranges}.mp4"));
            let url = format!("http://127.0.0.1:{}/seg", shrunk(ranges));
            let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
            let got = download(&client(), &ctx, &seg, &path, None, Stop::new(&ctx.cancel), None).await;
            assert_eq!(got.map_err(|f| f.message).unwrap(), Some(4), "ranges {ranges}");
            assert_eq!(fs::read(&path).unwrap(), b"data");
        }
    }
}
