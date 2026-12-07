//! boltcutter: download a segment list outside the Python process.
//!
//! Reads one JSON job line from stdin and writes JSON-line events to stdout. End of stdin, or a stdout write that
//! fails, cancels the batch, so the helper never outlives its parent. Each segment follows the same rules as
//! download() in unshackle/core/downloaders/requests.py: the .!dev partial and resume, the range_answer verdicts,
//! the RetryBudget counters and the per-segment proxy.

mod ranges;

use futures_util::StreamExt;
use ranges::{parse_content_range, range_answer, Mode, Verdict};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static CANCEL: AtomicBool = AtomicBool::new(false);
/// Stops the ranged parts of a single URL without the batch, so the sequential fallback can still run.
static ABORT: AtomicBool = AtomicBool::new(false);
static BYTES: AtomicU64 = AtomicU64::new(0);

fn emit(v: serde_json::Value) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{v}").and_then(|_| out.flush()).is_err() {
        CANCEL.store(true, Ordering::Relaxed);
    }
}

#[derive(Deserialize, Clone)]
struct Tuning {
    max_attempts: u32,
    outage_attempts: u32,
    retry_wait: f64,
    max_backoff: f64,
    max_resumes: u32,
    min_resume_progress: u64,
    request_chunk_size: u64,
    min_request_chunk: u64,
    connect_timeout: f64,
    read_timeout: f64,
    progress_window: f64,
    range_parallel_min_size: u64,
    range_parallel_min_part_size: u64,
    range_parallel_part_size: u64,
    probe_drain_limit: u64,
}

#[derive(Deserialize)]
struct Segment {
    index: usize,
    url: String,
    path: PathBuf,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    proxy: Option<String>,
    /// The index in the job ciphers of the SSLCiphers adapter that requests mounts for this URL.
    #[serde(default)]
    ciphers: Option<usize>,
}

#[derive(Deserialize)]
struct Job {
    workers: usize,
    #[serde(default)]
    emulation: Option<String>,
    /// The fields of an rnet ImpersonateOption: a wreq-util platform name and the two skip flags.
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    skip_http2: bool,
    #[serde(default)]
    skip_headers: bool,
    /// Each segment is the request a requests session prepared: its proxy is final, and a cookie a response sets joins
    /// the Cookie header of a later request. Otherwise a segment with no proxy reads HTTP(S)_PROXY and NO_PROXY, and
    /// the jar goes only with a request that has no Cookie header, as with an rnet client.
    #[serde(default)]
    prepared: bool,
    /// The cipher lists of the SSLCiphers adapters, by the index a segment names.
    #[serde(default)]
    ciphers: Vec<String>,
    /// A PEM CA bundle in place of the built-in roots.
    #[serde(default)]
    ca: Option<PathBuf>,
    /// The client certificate chain and its PKCS#8 key, both PEM.
    #[serde(default)]
    identity: Option<(String, String)>,
    /// The time limit of one whole request, body included.
    #[serde(default)]
    timeout: Option<f64>,
    #[serde(default = "yes")]
    verify: bool,
    #[serde(default)]
    segmented: bool,
    #[serde(default)]
    http1_only: bool,
    #[serde(default)]
    http2_only: bool,
    #[serde(default)]
    headers: Vec<(String, String)>,
    /// Split the one URL into ranged parts when the server allows it.
    #[serde(default)]
    ranged: bool,
    /// Bytes to ask for in each want event of a speed-limited batch; 0 is no limit.
    #[serde(default)]
    grant: u64,
    tuning: Tuning,
    segments: Vec<Segment>,
}

fn yes() -> bool {
    true
}

/// Port of RetryBudget: progress refreshes the attempts, failures never reset.
struct Budget {
    attempts: u32,
    outages: u32,
    failures: u32,
    resumes: u32,
    request_limit: Option<u64>,
    high_water: u64,
}

#[derive(PartialEq, Debug)]
enum Action {
    GiveUp,
    Resume,
    Retry,
}

impl Budget {
    fn new() -> Self {
        Budget { attempts: 1, outages: 0, failures: 0, resumes: 0, request_limit: None, high_water: 0 }
    }

    fn on_progress(&mut self, offset: u64) {
        if offset <= self.high_water {
            return;
        }
        self.high_water = offset;
        self.refresh();
    }

    fn refresh(&mut self) {
        self.attempts = 1;
        self.outages = 0;
    }

    /// Returns the action, the limit and the try number the retry wait is computed from.
    fn on_failure(&mut self, t: &Tuning, outage: bool, progress: i64, item_range: bool, stop: bool) -> (Action, u32, u32) {
        self.failures += 1;
        if outage {
            self.outages += 1;
        }
        let limit = if outage { t.outage_attempts } else { t.max_attempts };
        if stop || (if outage { self.outages } else { self.attempts }) >= limit {
            return (Action::GiveUp, limit, 0);
        }
        let mut action = Action::Retry;
        if progress >= t.min_resume_progress as i64 && self.resumes < t.max_resumes {
            action = Action::Resume;
            self.resumes += 1;
            self.attempts = 0;
            if !item_range {
                self.request_limit = Some(match self.request_limit {
                    None => t.request_chunk_size,
                    Some(l) => t.min_request_chunk.max(l / 2),
                });
            }
        }
        let tries = if outage { self.outages } else { self.attempts.max(1) };
        if !outage {
            self.attempts += 1;
        }
        (action, limit, tries)
    }
}

/// One failed try.
#[derive(Default)]
struct Fail {
    message: String,
    kind: &'static str,
    status: Option<u16>,
    retry_after: Option<f64>,
    errno: Option<i32>,
    note: Option<String>,
}

impl Fail {
    fn io(message: impl Into<String>) -> Self {
        Fail { message: message.into(), kind: "io", ..Default::default() }
    }

    fn outage(&self) -> bool {
        self.kind == "outage"
    }

    /// permanent_status(): a client error that no retry can fix; 408 and 429 are transient.
    fn permanent(&self) -> bool {
        matches!(self.status, Some(s) if (400..500).contains(&s) && s != 408 && s != 429)
    }

    fn file(e: std::io::Error) -> Self {
        let errno = e.raw_os_error();
        // ENOSPC, EDQUOT, EROFS on Linux; ERROR_DISK_FULL and ERROR_HANDLE_DISK_FULL on Windows
        let disk = (cfg!(unix) && matches!(errno, Some(28) | Some(122) | Some(30)))
            || (cfg!(windows) && matches!(errno, Some(112) | Some(39)));
        Fail { message: e.to_string(), kind: if disk { "disk" } else { "io" }, errno: if disk { errno } else { None }, ..Default::default() }
    }

    /// A send that got no response: an outage is a refused or unreachable connection or a failed lookup, never TLS,
    /// a proxy or a timeout, the same split as is_outage().
    fn send(e: wreq::Error) -> Self {
        // a failed handshake comes as a connect error with the BoringSSL error below it
        let handshake = std::iter::successors(std::error::Error::source(&e), |s| s.source())
            .any(|s| s.downcast_ref::<btls::ssl::Error>().is_some_and(|ssl| ssl.io_error().is_none()));
        let outage = (e.is_connect() || e.is_connection_reset()) && !e.is_tls() && !handshake && !e.is_proxy_connect() && !e.is_timeout();
        Fail { message: reason(&e), kind: if outage { "outage" } else { "io" }, ..Default::default() }
    }
}

/// The innermost error text, without the URL (it can carry signed tokens).
fn reason(e: &(dyn std::error::Error + 'static)) -> String {
    let mut inner: &(dyn std::error::Error + 'static) = e;
    while let Some(s) = inner.source() {
        inner = s;
    }
    inner.to_string()
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value));
}

/// The content codings of a Content-Encoding value, without identity.
fn codings(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or("")
        .to_ascii_lowercase()
        .split(',')
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty() && c != "identity")
        .collect()
}

/// The file writer for a body: the server may encode it even when asked for identity, and download() stores the
/// decoded bytes, so decode on the way to disk.
fn sink(file: fs::File, codings: &[String]) -> Result<Box<dyn Write + Send>, Fail> {
    let out = BufWriter::with_capacity(1 << 20, file);
    Ok(match codings {
        [] => Box::new(out),
        [c] if c == "gzip" || c == "x-gzip" => Box::new(flate2::write::GzDecoder::new(out)),
        [c] if c == "deflate" => Box::new(flate2::write::ZlibDecoder::new(out)),
        [c] if c == "br" => Box::new(brotli::DecompressorWriter::new(out, 64 * 1024)),
        [c] if c == "zstd" => Box::new(zstd::stream::write::Decoder::new(out).map_err(Fail::file)?.auto_flush()),
        _ => return Err(Fail::io(format!("unsupported Content-Encoding {}", codings.join(", ")))),
    })
}

/// retry_sleep(): Retry-After seconds when the failure carries one, else exponential backoff with 10% jitter.
fn retry_delay(t: &Tuning, fail: &Fail, tries: u32) -> f64 {
    if let Some(wait) = fail.retry_after {
        return wait.clamp(0.0, t.max_backoff);
    }
    let backoff = t.retry_wait * 2f64.powi(tries as i32 - 1);
    let random = std::collections::hash_map::RandomState::new().build_hasher().finish();
    let jitter = (random % 1_000_000) as f64 / 1e6 * backoff * 0.1;
    (backoff + jitter).min(t.max_backoff)
}

fn dev_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".!dev");
    path.with_file_name(name)
}

fn file_len(p: &Path) -> u64 {
    fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// Retry-After as delay-seconds or an HTTP-date (RFC 9110 10.2.3), in seconds from now.
fn retry_after_secs(value: &str) -> Option<f64> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<f64>() {
        return secs.is_finite().then_some(secs);
    }
    let at = httpdate::parse_http_date(value).ok()?;
    Some(at.duration_since(std::time::SystemTime::now()).map_or(0.0, |d| d.as_secs_f64()))
}

fn halted() -> bool {
    CANCEL.load(Ordering::Relaxed) || ABORT.load(Ordering::Relaxed)
}

/// Resolves once the batch is cancelled or the ranged parts are aborted.
async fn cancelled() {
    while !halted() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Sleep that a cancel cuts short; true when cancelled.
async fn nap(secs: f64) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs_f64(secs.max(0.0))) => halted(),
        _ = cancelled() => true,
    }
}

struct Ctx {
    tuning: Tuning,
    segmented: bool,
    headers: Vec<(String, String)>,
    grants: Option<Grants>,
    /// The cookies the responses of this batch set, as the cookie jar of the session keeps them.
    jar: Arc<wreq::cookie::Jar>,
    merge_cookies: bool,
}

/// The byte grants of a speed-limited batch. Python holds the one rate budget: a want event asks it for bytes and a
/// grant line on stdin gives them, and no worker writes a byte it holds no grant for.
struct Grants {
    size: u64,
    held: Mutex<u64>,
    wanted: AtomicBool,
    ready: tokio::sync::Notify,
}

impl Grants {
    fn new(size: u64) -> Self {
        Grants { size, held: Mutex::new(0), wanted: AtomicBool::new(false), ready: tokio::sync::Notify::new() }
    }

    fn give(&self, n: u64) {
        *self.held.lock().unwrap() += n;
        self.wanted.store(false, Ordering::SeqCst);
        self.ready.notify_waiters();
    }

    /// Takes n bytes of grant, with one want event out at a time; false when the batch stops first.
    async fn take(&self, n: u64) -> bool {
        loop {
            let ready = self.ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            {
                let mut held = self.held.lock().unwrap();
                if *held >= n {
                    *held -= n;
                    return true;
                }
            }
            if halted() {
                return false;
            }
            if !self.wanted.swap(true, Ordering::SeqCst) {
                emit(serde_json::json!({"ev": "want", "n": self.size.max(n)}));
            }
            tokio::select! {
                _ = ready => {}
                _ = cancelled() => return false,
            }
        }
    }
}

enum Step {
    Done,
    Again,
    Stopped,
}

/// The job headers with the segment's own headers over them, and Accept-Encoding identity unless one is given.
fn request_headers(ctx: &Ctx, seg: &Segment) -> Vec<(String, String)> {
    let mut headers = ctx.headers.clone();
    for (k, v) in &seg.headers {
        set_header(&mut headers, k, v.clone());
    }
    if header(&headers, "accept-encoding").is_none() {
        headers.push(("Accept-Encoding".into(), "identity".into()));
    }
    headers
}

/// The Cookie header of a request: the job's cookies with the ones that responses of this batch set over them.
fn cookie_header(jar: &wreq::cookie::Jar, url: &str, given: Option<&str>) -> Option<String> {
    let set: Vec<(String, String)> = jar.matches(url).map(|c| (c.name().to_owned(), c.value().to_owned())).collect();
    if set.is_empty() {
        return None;
    }
    let mut pairs: Vec<(String, String)> = given
        .unwrap_or("")
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    for (k, v) in set {
        pairs.retain(|(n, _)| *n != k);
        pairs.push((k, v));
    }
    Some(pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; "))
}

/// Sends a GET, timed like the read timeout of download(): connect plus read.
async fn send(client: &wreq::Client, ctx: &Ctx, url: &str, headers: &[(String, String)]) -> Result<wreq::Response, Fail> {
    let t = &ctx.tuning;
    let cookie = if ctx.merge_cookies { cookie_header(&ctx.jar, url, header(headers, "cookie")) } else { None };
    let mut rb = client.get(url);
    for (k, v) in headers {
        if cookie.is_none() || !k.eq_ignore_ascii_case("cookie") {
            rb = rb.header(k.as_str(), v.as_str());
        }
    }
    if let Some(value) = cookie {
        rb = rb.header("Cookie", value);
    }
    let limit = Duration::from_secs_f64(t.connect_timeout + t.read_timeout);
    let resp = tokio::time::timeout(limit, rb.send()).await.map_err(|_| Fail::io("operation timed out"))?.map_err(Fail::send)?;
    // the HTTP session keeps these cookies for its later requests, as it keeps those of its own responses
    let set: Vec<&str> = resp.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).collect();
    if !set.is_empty() {
        emit(serde_json::json!({"ev": "cookie", "url": resp.uri().to_string(), "values": set}));
    }
    Ok(resp)
}

/// download(): one segment, or with part the inclusive (offset, end) of a ranged part, which goes at its offset in
/// the pre-sized save path and reports only advance events.
async fn download(client: &wreq::Client, ctx: &Ctx, seg: &Segment, part: Option<(u64, u64)>) -> Result<(), Fail> {
    let t = &ctx.tuning;
    let save = &seg.path;
    let tmp = dev_path(save);
    let base_headers = request_headers(ctx, seg);

    let mut resume_offset = 0u64;
    if part.is_none() {
        if !ctx.segmented {
            if let Some(parent) = save.parent() {
                fs::create_dir_all(parent).map_err(Fail::file)?;
            }
        }
        if save.exists() {
            if tmp.exists() {
                let _ = fs::remove_file(&tmp);
                let _ = fs::remove_file(save);
            } else {
                emit(serde_json::json!({"ev": "file", "index": seg.index, "written": file_len(save)}));
                return Ok(());
            }
        } else if tmp.exists() {
            resume_offset = file_len(&tmp);
        }
    }

    let item_range = header(&base_headers, "range").is_some();
    let mode = match part {
        Some((offset, end)) => Mode::Part(offset, end),
        None if item_range => Mode::Item,
        None => Mode::Resume,
    };
    let mut budget = Budget::new();
    let started = Instant::now();
    let mut known_total: Option<u64> = None;
    let mut seeded = false;
    let mut written = 0u64;

    loop {
        if halted() {
            return Ok(());
        }
        if part.is_none() {
            written = 0;
        }
        let mut secured = if part.is_some() { written } else { resume_offset };
        let resume_start = resume_offset;

        let step: Result<Step, Fail> = async {
            let mut hdrs = base_headers.clone();
            let mut chunk_end = None;
            if let Some((offset, end)) = part {
                let start = offset + written;
                let last = match budget.request_limit {
                    Some(lim) if end - start + 1 > lim => start + lim - 1,
                    _ => end,
                };
                chunk_end = Some(last);
                set_header(&mut hdrs, "Range", format!("bytes={start}-{last}"));
            } else if resume_offset > 0 && !item_range {
                let bounded = match (budget.request_limit, known_total) {
                    (Some(lim), Some(tot)) if tot - resume_offset > lim => Some(resume_offset + lim - 1),
                    _ => None,
                };
                let value = match bounded {
                    Some(end) => format!("bytes={resume_offset}-{end}"),
                    None => format!("bytes={resume_offset}-"),
                };
                set_header(&mut hdrs, "Range", value);
            }
            let range_value = header(&hdrs, "range").map(str::to_owned);
            let resp = tokio::select! {
                r = send(client, ctx, &seg.url, &hdrs) => r?,
                _ = cancelled() => return Ok(Step::Stopped),
            };
            let status = resp.status().as_u16();
            let h = resp.headers();
            let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
            let content_range = get("content-range");
            let codings = codings(get("content-encoding").as_deref());
            let encoded = !codings.is_empty();
            let retry_after = get("retry-after").as_deref().and_then(retry_after_secs);
            let length = if encoded { 0 } else { resp.content_length().unwrap_or(0) };
            let ans = range_answer(mode, range_value.as_deref(), status, content_range.as_deref(), length, encoded, known_total);
            known_total = ans.total;
            match ans.verdict {
                Verdict::Finished => {
                    drop(resp);
                    if !ctx.segmented && !seeded {
                        seeded = true;
                        emit(serde_json::json!({"ev": "total", "n": resume_offset}));
                        emit(serde_json::json!({"ev": "advance", "n": resume_offset}));
                    }
                    fs::rename(&tmp, save).map_err(Fail::file)?;
                    emit(serde_json::json!({"ev": "file", "index": seg.index, "written": resume_offset}));
                    return Ok(Step::Done);
                }
                Verdict::Restart => {
                    let _ = fs::remove_file(&tmp);
                    return Err(Fail::io(ans.reason));
                }
                _ => {}
            }
            if status >= 400 {
                let canonical = resp.status().canonical_reason().unwrap_or("");
                return Err(Fail { message: format!("{status} {canonical}").trim().to_string(), kind: "status", status: Some(status), retry_after, ..Default::default() });
            }
            if ans.verdict == Verdict::Reject {
                return Err(Fail::io(ans.reason));
            }
            let resumed = ans.verdict == Verdict::Append;
            if part.is_none() && !resumed {
                resume_offset = 0;
            }
            let content_length = ans.length;
            secured = if part.is_some() { written } else { resume_offset };
            if !ctx.segmented && part.is_none() && !seeded {
                seeded = true;
                let total_size = if resumed && content_length > 0 { resume_offset + content_length } else { content_length };
                emit(serde_json::json!({"ev": "total", "n": if total_size > 0 { Some(total_size) } else { None }}));
                if resumed && resume_offset > 0 {
                    emit(serde_json::json!({"ev": "advance", "n": resume_offset}));
                }
            }

            let file = match part {
                Some((offset, _)) => OpenOptions::new().write(true).open(save).and_then(|mut f| f.seek(SeekFrom::Start(offset + written)).map(|_| f)),
                None if resumed => OpenOptions::new().append(true).create(true).open(&tmp),
                None => OpenOptions::new().write(true).create(true).truncate(true).open(&tmp),
            }
            .map_err(Fail::file)?;
            let mut f = sink(file, &codings)?;
            let mut body = resp.bytes_stream();
            let read_timeout = Duration::from_secs_f64(t.read_timeout);
            let slice = ctx.grants.as_ref().map_or(usize::MAX, |g| g.size as usize).max(1);
            let mut last = Instant::now();
            let mut since = 0u64;
            let mut cut: Option<Fail> = None;
            let stop = cancelled();
            tokio::pin!(stop);
            // timed here, not by the client: a worker that waits for a grant does not poll the body
            'read: loop {
                let next = tokio::select! {
                    c = tokio::time::timeout(read_timeout, body.next()) => c,
                    _ = &mut stop => break,
                };
                let chunk = match next {
                    Ok(Some(Ok(c))) => c,
                    Ok(None) => break,
                    Ok(Some(Err(e))) => {
                        cut = Some(Fail::io(reason(&e)));
                        break;
                    }
                    Err(_) => {
                        cut = Some(Fail::io("operation timed out"));
                        break;
                    }
                };
                for piece in chunk.chunks(slice) {
                    let n = piece.len() as u64;
                    if let Some(grants) = &ctx.grants {
                        if !grants.take(n).await {
                            break 'read;
                        }
                    }
                    f.write_all(piece).map_err(Fail::file)?;
                    written += n;
                    BYTES.fetch_add(n, Ordering::Relaxed);
                }
                let n = chunk.len() as u64;
                if !ctx.segmented {
                    since += n;
                    if last.elapsed().as_secs_f64() > t.progress_window {
                        emit(serde_json::json!({"ev": "advance", "n": since}));
                        since = 0;
                        last = Instant::now();
                    }
                }
            }
            if !ctx.segmented && since > 0 {
                emit(serde_json::json!({"ev": "advance", "n": since}));
            }
            f.flush().map_err(|e| if encoded { Fail::io(format!("cannot decode the body: {e}")) } else { Fail::file(e) })?;
            drop(f);
            if let Some(fail) = cut {
                return Err(fail);
            }
            if halted() && (content_length == 0 || written < content_length) {
                return Ok(Step::Stopped);
            }
            if let (Some((offset, end)), Some(last)) = (part, chunk_end) {
                let expected = end - offset + 1;
                if written < last - offset + 1 {
                    return Err(Fail::io(format!("Failed to read part {offset}-{end}: got {written}/{expected}")));
                }
                if written < expected {
                    // the sub-range arrived whole, so the rest of the part is a new request, not a retry
                    budget.refresh();
                    return Ok(Step::Again);
                }
                return Ok(Step::Done);
            }
            if content_length > 0 && written < content_length {
                return Err(Fail::io(format!("Failed to read {content_length} bytes from the track URI.")));
            }
            let incomplete = match known_total {
                Some(tot) => resume_offset + written < tot,
                None => written == 0 || (status == 206 && !item_range),
            };
            if incomplete {
                if resume_offset + written <= resume_start {
                    return Err(Fail::io(format!("range from byte {resume_start} returned no bytes past it")));
                }
                resume_offset += written;
                budget.on_progress(resume_offset);
                return Ok(Step::Again);
            }
            let total_written = if encoded { file_len(&tmp) } else { resume_offset + written };
            fs::rename(&tmp, save).map_err(Fail::file)?;
            emit(serde_json::json!({"ev": "file", "index": seg.index, "written": total_written}));
            Ok(Step::Done)
        }
        .await;

        let mut fail = match step {
            Ok(Step::Done) | Ok(Step::Stopped) => return Ok(()),
            Ok(Step::Again) => continue,
            Err(f) => f,
        };
        if halted() {
            return Ok(());
        }
        let disk = fail.kind == "disk";
        if part.is_none() && !disk {
            resume_offset = if tmp.exists() { file_len(&tmp) } else { 0 };
        }
        let progress = if part.is_some() { written as i64 } else if item_range { 0 } else { resume_offset as i64 };
        let (action, limit, tries) = budget.on_failure(t, fail.outage(), progress - secured as i64, item_range, disk);
        if action == Action::GiveUp {
            fail.note = Some(format!("gave up after {} failed attempts over {:.0}s", budget.failures, started.elapsed().as_secs_f64()));
            return Err(fail);
        }
        let delay = retry_delay(t, &fail, tries);
        emit(serde_json::json!({
            "ev": "retry", "index": seg.index, "action": if action == Action::Resume { "resume" } else { "retry" },
            "status": fail.status, "message": fail.message,
            "tries": tries, "limit": limit, "delay": delay,
        }));
        if nap(delay).await {
            return Ok(());
        }
    }
}

/// The error event of a segment that gave up.
fn report(index: usize, fail: &Fail) {
    emit(serde_json::json!({
        "ev": "error", "index": index, "kind": fail.kind, "message": fail.message,
        "status": fail.status, "errno": fail.errno, "note": fail.note,
    }));
}

/// probe_ranged(): the complete length when bytes=0-0 gets a 206 with a numeric Content-Range total and no content
/// coding. A small body is drained so the connection can go back to the pool.
async fn probe(client: &wreq::Client, ctx: &Ctx, seg: &Segment) -> Option<u64> {
    let mut hdrs = request_headers(ctx, seg);
    set_header(&mut hdrs, "Range", "bytes=0-0".into());
    let resp = tokio::select! {
        r = send(client, ctx, &seg.url, &hdrs) => r.ok()?,
        _ = cancelled() => return None,
    };
    let partial = resp.status().as_u16() == 206;
    let get = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let total = get("content-range")
        .filter(|_| partial && codings(get("content-encoding").as_deref()).is_empty())
        .and_then(|cr| parse_content_range(&cr))
        .and_then(|(_, _, total)| total);
    let declared = resp.content_length().unwrap_or(0);
    if partial && declared > 0 && declared <= ctx.tuning.probe_drain_limit {
        let _ = resp.bytes().await;
    }
    total
}

/// split_ranges(): [0, size) as inclusive ranges of about target bytes each, with no gap or overlap.
fn split_ranges(size: u64, target: u64) -> Vec<(u64, u64)> {
    if size == 0 {
        return Vec::new();
    }
    let count = size.div_ceil(target.max(1));
    let part = size.div_ceil(count);
    (0..count).map(|i| (i * part, (size - 1).min((i + 1) * part - 1))).filter(|(s, e)| s <= e).collect()
}

/// dispatch_parts(): pre-size the save path beside an empty .!dev control file, then download the parts into their
/// offsets, one client each. True when every part arrived, false on a cancel; the first part failure is the error.
async fn ranged(ctx: Arc<Ctx>, clients: Vec<wreq::Client>, segments: Arc<Vec<Segment>>, size: u64) -> Result<bool, Fail> {
    let t = &ctx.tuning;
    let save = &segments[0].path;
    if let Some(parent) = save.parent() {
        fs::create_dir_all(parent).map_err(Fail::file)?;
    }
    fs::write(dev_path(save), b"").map_err(Fail::file)?;
    fs::File::create(save).and_then(|f| f.set_len(size)).map_err(Fail::file)?;
    let target = t.range_parallel_part_size.min(t.range_parallel_min_part_size.max(size.div_ceil(clients.len() as u64)));
    let parts = Arc::new(split_ranges(size, target));
    emit(serde_json::json!({"ev": "total", "n": size}));
    let next = Arc::new(AtomicUsize::new(0));
    let tasks: Vec<_> = clients
        .into_iter()
        .take(parts.len())
        .map(|client| {
            let (ctx, segments, parts, next) = (ctx.clone(), segments.clone(), parts.clone(), next.clone());
            tokio::spawn(async move {
                while let Some(&part) = parts.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if halted() {
                        break;
                    }
                    if let Err(fail) = download(&client, &ctx, &segments[0], Some(part)).await {
                        // a part failure stops the siblings, not the batch: the sequential fallback still runs.
                        // Only the first failure in time counts, as in dispatch_parts.
                        return if ABORT.swap(true, Ordering::SeqCst) { Ok(()) } else { Err(fail) };
                    }
                }
                Ok(())
            })
        })
        .collect();
    let mut first = None;
    for task in tasks {
        if let Err(fail) = task.await.unwrap_or_else(|e| Err(Fail::io(e.to_string()))) {
            first.get_or_insert(fail);
        }
    }
    first.map_or(Ok(!halted()), Err)
}

/// The CA bundle and the client certificate of the job, read once for every client.
#[derive(Default)]
struct Trust {
    store: Option<wreq::tls::trust::CertStore>,
    identity: Option<wreq::tls::trust::Identity>,
}

fn load_trust(job: &Job) -> Result<Trust, String> {
    let mut trust = Trust::default();
    if let Some(path) = &job.ca {
        let pem = fs::read(path).map_err(|e| format!("cannot read the CA bundle {}: {e}", path.display()))?;
        let store = wreq::tls::trust::CertStore::from_pem_stack(pem).map_err(|e| format!("bad CA bundle {}: {}", path.display(), reason(&e)))?;
        trust.store = Some(store);
    }
    if let Some((chain, key)) = &job.identity {
        let identity = wreq::tls::trust::Identity::from_pkcs8_pem(chain.as_bytes(), key.as_bytes())
            .map_err(|e| format!("bad client certificate: {}", reason(&e)))?;
        trust.identity = Some(identity);
    }
    Ok(trust)
}

fn build_client(job: &Job, trust: &Trust, jar: &Arc<wreq::cookie::Jar>, proxy: Option<&str>, ciphers: Option<&str>) -> Result<wreq::Client, String> {
    let t = &job.tuning;
    let mut b = wreq::Client::builder()
        .pool_max_idle_per_host(job.workers)
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs_f64(t.connect_timeout))
        .tls_cert_verification(job.verify)
        .cookie_provider(jar.clone())
        .redirect(wreq::redirect::Policy::limited(10));
    if let Some(name) = &job.emulation {
        let named = |kind: &str, value: &str| format!("unknown emulation {kind} {value}");
        let profile: wreq_util::Profile =
            serde_json::from_value(serde_json::Value::String(name.clone())).map_err(|_| named("profile", name))?;
        let platform: wreq_util::Platform = match &job.platform {
            Some(p) => serde_json::from_value(serde_json::Value::String(p.clone())).map_err(|_| named("platform", p))?,
            None => wreq_util::Platform::default(),
        };
        let emulation = wreq_util::Emulation::builder()
            .profile(profile)
            .platform(platform)
            .http2(!job.skip_http2)
            .headers(!job.skip_headers)
            .build();
        b = b.emulation(emulation);
    }
    if let Some(list) = ciphers {
        // the TLS 1.3 suites stay in the given order, as OpenSSL offers them
        let options = wreq::tls::TlsOptions::builder().cipher_list(list.to_owned()).preserve_tls13_cipher_list(true).build();
        b = b.tls_options(options);
    }
    if let Some(store) = &trust.store {
        b = b.tls_cert_store(store.clone());
    }
    if let Some(identity) = &trust.identity {
        b = b.tls_identity(identity.clone());
    }
    if let Some(secs) = job.timeout {
        b = b.timeout(Duration::from_secs_f64(secs));
    }
    if job.http1_only {
        b = b.http1_only();
    }
    if job.http2_only {
        b = b.http2_only();
    }
    b = match proxy {
        Some(p) => b.proxy(wreq::Proxy::all(p).map_err(|e| format!("bad proxy: {}", reason(&e)))?),
        None if !job.prepared => b,
        None => b.no_proxy(),
    };
    b.build().map_err(|e| reason(&e))
}

/// The job protocol version; helper.py runs `boltcutter --protocol` and uses only a binary that answers its own.
const PROTOCOL: u32 = 3;

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--protocol") {
        println!("{PROTOCOL}");
        return;
    }
    let mut input = String::new();
    if let Err(e) = std::io::stdin().lock().read_line(&mut input) {
        emit(serde_json::json!({"ev": "fatal", "message": format!("cannot read the job: {e}")}));
        std::process::exit(2);
    }
    let job: Job = match serde_json::from_str(&input) {
        Ok(j) => j,
        Err(e) => {
            emit(serde_json::json!({"ev": "fatal", "message": format!("bad job: {e}")}));
            std::process::exit(2);
        }
    };
    // one client, so one connection pool, per worker: a shared client puts every worker on one HTTP/2 connection
    let workers = if job.ranged { job.workers.max(1) } else { job.workers.max(1).min(job.segments.len().max(1)) };
    let jar = Arc::new(wreq::cookie::Jar::default());
    let trust = load_trust(&job).unwrap_or_else(|m| {
        emit(serde_json::json!({"ev": "fatal", "message": m}));
        std::process::exit(2);
    });
    // a client group per proxy and cipher list; client_of names the group of each segment
    let mut clients: Vec<Vec<wreq::Client>> = Vec::new();
    let mut client_of = Vec::with_capacity(job.segments.len());
    let mut groups: HashMap<(Option<&str>, Option<usize>), usize> = HashMap::new();
    for seg in &job.segments {
        let group = *groups.entry((seg.proxy.as_deref(), seg.ciphers)).or_insert_with(|| {
            let built = seg
                .ciphers
                .map(|i| job.ciphers.get(i).map(String::as_str).ok_or(format!("no cipher list {i}")))
                .transpose()
                .and_then(|list| (0..workers).map(|_| build_client(&job, &trust, &jar, seg.proxy.as_deref(), list)).collect());
            match built {
                Ok(c) => {
                    clients.push(c);
                    clients.len() - 1
                }
                Err(m) => {
                    emit(serde_json::json!({"ev": "fatal", "message": m}));
                    std::process::exit(2);
                }
            }
        });
        client_of.push(group);
    }
    drop(groups);
    let grants = (job.grant > 0).then(|| Grants::new(job.grant));
    let ctx = Arc::new(Ctx { tuning: job.tuning, segmented: job.segmented, headers: job.headers, grants, jar, merge_cookies: job.prepared });
    let reader = ctx.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let grant = serde_json::from_str::<serde_json::Value>(&line).ok().and_then(|v| v["grant"].as_u64());
            if let (Some(grants), Some(n)) = (&reader.grants, grant) {
                grants.give(n);
            }
        }
        CANCEL.store(true, Ordering::Relaxed);
    });
    let (clients, client_of) = (Arc::new(clients), Arc::new(client_of));
    let segments = Arc::new(job.segments);
    let next = Arc::new(AtomicUsize::new(0));

    let ticker = tokio::spawn(async move {
        let (mut last_t, mut last_b) = (Instant::now(), 0u64);
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let b = BYTES.load(Ordering::Relaxed);
            let dt = last_t.elapsed().as_secs_f64();
            // a tick with no bytes still goes out: the parent checks its cancel on each line
            emit(serde_json::json!({"ev": "rate", "bps": (b - last_b) as f64 / dt}));
            (last_t, last_b) = (Instant::now(), b);
        }
    });

    if job.ranged {
        let seg = &segments[0];
        let own = &clients[client_of[0]];
        if let Some(size) = probe(&own[0], &ctx, seg).await.filter(|&n| n >= ctx.tuning.range_parallel_min_size) {
            match ranged(ctx.clone(), own.clone(), segments.clone(), size).await {
                Ok(done) => {
                    // a cancel leaves the hole-filled file beside its control file, which the next run starts over
                    if done {
                        let _ = fs::remove_file(dev_path(&seg.path));
                        emit(serde_json::json!({"ev": "file", "index": seg.index, "written": size}));
                    }
                    std::process::exit(0);
                }
                Err(fail) => {
                    let _ = fs::remove_file(&seg.path);
                    let _ = fs::remove_file(dev_path(&seg.path));
                    if CANCEL.load(Ordering::Relaxed) {
                        std::process::exit(0);
                    }
                    if fail.permanent() {
                        report(seg.index, &fail);
                        std::process::exit(1);
                    }
                    ABORT.store(false, Ordering::Relaxed);
                }
            }
        }
    }

    let mut tasks = Vec::new();
    for w in 0..workers {
        let (ctx, clients, client_of, segments, next) = (ctx.clone(), clients.clone(), client_of.clone(), segments.clone(), next.clone());
        tasks.push(tokio::spawn(async move {
            loop {
                if CANCEL.load(Ordering::Relaxed) {
                    return true;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(seg) = segments.get(i) else { return true };
                if let Err(fail) = download(&clients[client_of[i]][w], &ctx, seg, None).await {
                    report(seg.index, &fail);
                    // the batch fails on the first segment that gives up, as requests() does
                    CANCEL.store(true, Ordering::Relaxed);
                    return false;
                }
            }
        }));
    }
    let mut ok = true;
    for task in tasks {
        ok &= task.await.unwrap_or(false);
    }
    ticker.abort();
    std::process::exit(if ok { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuning() -> Tuning {
        Tuning {
            max_attempts: 5, outage_attempts: 9, retry_wait: 2.0, max_backoff: 60.0, max_resumes: 50,
            min_resume_progress: 1 << 20, request_chunk_size: 4 << 20, min_request_chunk: 256 << 10,
            connect_timeout: 10.0, read_timeout: 30.0, progress_window: 2.0, range_parallel_min_size: 64 << 20,
            range_parallel_min_part_size: 4 << 20, range_parallel_part_size: 16 << 20, probe_drain_limit: 4096,
        }
    }

    #[test]
    fn budget_gives_up_after_max_attempts() {
        let t = tuning();
        let mut b = Budget::new();
        let actions: Vec<Action> = (0..5).map(|_| b.on_failure(&t, false, 0, false, false).0).collect();
        assert_eq!(actions, vec![Action::Retry, Action::Retry, Action::Retry, Action::Retry, Action::GiveUp]);
    }

    #[test]
    fn budget_outage_has_its_own_counter() {
        let t = tuning();
        let mut b = Budget::new();
        let gave_up_at = (1..=20).find(|_| b.on_failure(&t, true, 0, false, false).0 == Action::GiveUp);
        assert_eq!(gave_up_at, Some(9));
    }

    #[test]
    fn budget_resume_halves_the_request_limit() {
        let t = tuning();
        let mut b = Budget::new();
        assert_eq!(b.on_failure(&t, false, 2 << 20, false, false).0, Action::Resume);
        assert_eq!(b.request_limit, Some(4 << 20));
        b.on_failure(&t, false, 2 << 20, false, false);
        assert_eq!(b.request_limit, Some(2 << 20));
    }

    #[test]
    fn budget_progress_refreshes_attempts_only_past_high_water() {
        let t = tuning();
        let mut b = Budget::new();
        b.on_failure(&t, false, 0, false, false);
        b.on_progress(10);
        assert_eq!(b.attempts, 1);
        b.on_failure(&t, false, 0, false, false);
        b.on_progress(5);
        assert_eq!(b.attempts, 2);
    }

    fn job(extra: &str) -> Job {
        let tuning = r#"{"max_attempts":5,"outage_attempts":9,"retry_wait":2,"max_backoff":60,"max_resumes":50,"min_resume_progress":1,"request_chunk_size":1,"min_request_chunk":1,"connect_timeout":10,"read_timeout":30,"progress_window":2,"range_parallel_min_size":1,"range_parallel_min_part_size":1,"range_parallel_part_size":1,"probe_drain_limit":1}"#;
        serde_json::from_str(&format!(r#"{{"workers":1,"tuning":{tuning},"segments":[]{extra}}}"#)).unwrap()
    }

    #[test]
    fn job_reads_the_http_version() {
        let any = job("");
        assert!(!any.http1_only && !any.http2_only);
        let h1 = job(r#","http1_only":true"#);
        assert!(h1.http1_only && !h1.http2_only);
        assert!(build_client(&h1, &Trust::default(), &Arc::default(), None, None).is_ok());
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
    fn split_ranges_covers_the_file_without_gaps() {
        assert_eq!(split_ranges(10, 4), vec![(0, 3), (4, 7), (8, 9)]);
        assert_eq!(split_ranges(9, 3), vec![(0, 2), (3, 5), (6, 8)]);
        assert_eq!(split_ranges(5, 100), vec![(0, 4)]);
        assert_eq!(split_ranges(0, 4), vec![]);
    }

    #[test]
    fn a_permanent_status_is_a_client_error_but_408_and_429() {
        let status = |s| Fail { status: Some(s), kind: "status", ..Default::default() }.permanent();
        assert!(status(403) && status(404));
        assert!(!status(408) && !status(429) && !status(500));
        assert!(!Fail::io("cut").permanent());
    }

    #[tokio::test]
    async fn grants_cover_every_byte_taken() {
        let grants = Arc::new(Grants::new(100));
        let taker = grants.clone();
        let worker = tokio::spawn(async move {
            for _ in 0..5 {
                assert!(taker.take(70).await);
            }
        });
        let mut given = 0;
        while !worker.is_finished() {
            if grants.wanted.load(Ordering::SeqCst) {
                grants.give(100);
                given += 100;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        worker.await.unwrap();
        assert!(given >= 350, "{given}");
        assert_eq!(*grants.held.lock().unwrap(), given - 350);
        assert!(given < 350 + 200, "{given}");
    }
}
