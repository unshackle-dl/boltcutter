//! One file: a segment, a whole file or one ranged part, with its .!dev partial and resume, the verdicts of ranges.rs
//! on each response and the retry budget.

use crate::job::{dev_path, emit, file_len, lock, Fail, Flag, Segment, Tuning};
use crate::merge::{Held, Merger};
use crate::part_file::Piece;
use crate::ranges::{parse_content_range, range_answer, Mode, Verdict};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wreq::header::HeaderMap;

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

impl Fail {
    /// A send that got no response: a failed proxy, its handshake included, names the proxy as requests' ProxyError
    /// does; any other failed handshake is TLS, as requests raises SSLError for it; an outage is a refused or
    /// unreachable connection or a failed lookup, never a timeout.
    pub fn send(e: wreq::Error) -> Self {
        if e.is_proxy_connect() {
            return Fail::io(format!("connection through the proxy failed: {}", reason(&e)));
        }
        // a failed handshake comes as a connect error with the BoringSSL error below it
        let handshake = || {
            std::iter::successors(std::error::Error::source(&e), |s| s.source())
                .any(|s| s.downcast_ref::<btls::ssl::Error>().is_some_and(|ssl| ssl.io_error().is_none()))
        };
        if e.is_tls() || handshake() {
            let host = e.uri().and_then(|u| u.host()).unwrap_or_default();
            return Fail::tls(format!("TLS handshake with {host} failed: {}", reason(&e)));
        }
        let outage = (e.is_connect() || e.is_connection_reset()) && !e.is_timeout();
        Fail { message: reason(&e), kind: if outage { "outage" } else { "io" }, ..Default::default() }
    }

    pub fn tls(message: impl Into<String>) -> Self {
        Fail { message: message.into(), kind: "tls", ..Default::default() }
    }
}

/// The innermost error text, without the URL (it can carry signed tokens).
pub fn reason(e: &(dyn std::error::Error + 'static)) -> String {
    let mut inner: &(dyn std::error::Error + 'static) = e;
    while let Some(s) = inner.source() {
        inner = s;
    }
    inner.to_string()
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

pub fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value));
}

/// The content codings of a Content-Encoding value, without identity.
pub fn codings(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or("")
        .to_ascii_lowercase()
        .split(',')
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty() && c != "identity")
        .collect()
}

/// The file writer for a body: the server may encode it even when asked for identity, and the file holds the decoded
/// bytes, so decode on the way to disk.
pub fn sink(file: fs::File, codings: &[String], length: u64) -> Result<Box<dyn Write + Send>, Fail> {
    // a small body gets a small buffer: 256 KiB is above the malloc threshold, so each would map and unmap its own
    let size = if length == 0 { 256 << 10 } else { length.clamp(16 << 10, 256 << 10) };
    let out = BufWriter::with_capacity(usize::try_from(size).unwrap_or(256 << 10), file);
    Ok(match codings {
        [] => Box::new(out),
        [c] if c == "gzip" || c == "x-gzip" => Box::new(flate2::write::MultiGzDecoder::new(out)),
        [c] if c == "deflate" => Box::new(flate2::write::ZlibDecoder::new(out)),
        [c] if c == "br" => Box::new(brotli::DecompressorWriter::new(out, 64 * 1024)),
        [c] if c == "zstd" => {
            Box::new(zstd::stream::write::Decoder::new(out).map_err(|e| Fail::io(e.to_string()))?.auto_flush())
        }
        _ => return Err(Fail::io(format!("unsupported Content-Encoding {}", codings.join(", ")))),
    })
}

/// The wait before a retry: Retry-After seconds when the failure carries one, else exponential backoff with 10% jitter.
pub fn retry_delay(t: &Tuning, fail: &Fail, tries: u32) -> f64 {
    if let Some(wait) = fail.retry_after {
        return wait.clamp(0.0, t.max_backoff);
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

/// What ends a download early: the cancel of the job, a local abort (of the parts of one file, or of a racer whose
/// segment the tail parts take over) and the claim of a raced segment by its other racer.
#[derive(Clone, Copy)]
pub struct Stop<'a> {
    pub cancel: &'a Flag,
    pub abort: Option<&'a Flag>,
    pub claimed: Option<&'a Flag>,
}

impl<'a> Stop<'a> {
    pub fn new(cancel: &'a Flag) -> Self {
        Stop { cancel, abort: None, claimed: None }
    }

    pub fn now(&self) -> bool {
        self.cancel.is_set() || self.abort.is_some_and(Flag::is_set) || self.claimed.is_some_and(Flag::is_set)
    }

    /// Resolves once the download must stop.
    pub async fn wait(&self) {
        let on = |flag: Option<&'a Flag>| async move {
            match flag {
                Some(f) => f.wait().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = self.cancel.wait() => {}
            () = on(self.abort) => {}
            () = on(self.claimed) => {}
        }
    }

    /// Sleep that a stop cuts short; true when stopped.
    pub async fn nap(&self, secs: f64) -> bool {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs_f64(secs.max(0.0))) => self.now(),
            () = self.wait() => true,
        }
    }
}

/// A leaf certificate as DER and the verdict of weak_key() on its chain.
pub type Checked = Option<(Vec<u8>, Option<String>)>;

/// The client of one TLS setting, and the OpenSSL security level that Python would hold the server certificates to.
#[derive(Clone)]
pub struct Route {
    pub http: wreq::Client,
    pub level: u8,
    /// The last leaf certificate weak_key() checked, and its verdict: a pooled connection repeats it on each response.
    pub checked: Arc<Mutex<Checked>>,
}

/// The clients of one worker: routes[0] for a URL with no SSLCiphers adapter, routes[i + 1] for the job cipher i.
#[derive(Clone)]
pub struct Client {
    pub routes: Vec<Route>,
}

pub struct Ctx {
    pub tuning: Tuning,
    /// Set by the end of stdin, a failed segment of the batch or a lost stdout.
    pub cancel: Flag,
    /// The body bytes written in this job, for the rate events.
    pub bytes: AtomicU64,
    pub segmented: bool,
    pub headers: Vec<(String, String)>,
    pub grants: Option<Grants>,
    /// Only the cookies that the responses of this batch set, as the cookie jar of a requests session keeps them.
    pub set: wreq::cookie::Jar,
    /// The jar of the clients: the cookies of the HTTP session and those the responses set.
    pub jar: std::sync::Arc<wreq::cookie::Jar>,
    /// The cookies of the HTTP session with no domain, which a requests session sends to every host.
    pub anywhere: Option<String>,
    /// The segments are requests a requests session prepared; see Job::prepared.
    pub prepared: bool,
    pub max_redirects: usize,
    /// The mount prefixes of the requests session in the order get_adapter tries them, each with the index of its job
    /// cipher; a prefix with no index is a plain HTTPAdapter.
    pub mounts: Vec<(String, Option<usize>)>,
    /// Failures with no progress since the adaptive worker count last read them.
    pub errors: AtomicU32,
    /// The 429 answers among those failures.
    pub limited: AtomicU32,
    /// The most connections a batch may hold, and its share of the run budget above its workers, which a line on stdin
    /// changes while it runs.
    pub ceiling: usize,
    pub extra: Arc<AtomicUsize>,
    /// A response of this job came over HTTP/1, so each request in flight holds a connection of its own.
    pub h1: AtomicBool,
    /// The response heads that wait for the verdict of the response hooks, for a requests session that has any.
    pub heads: Option<Heads>,
    /// See Job::netrc.
    pub netrc: HashMap<String, String>,
    /// The merge of a segmented job, which takes each segment as it finishes.
    pub merge: Option<Arc<Merger>>,
}

impl Ctx {
    /// The route of a URL, as requests' get_adapter picks the adapter: the first prefix the URL starts with.
    pub fn route(&self, url: &str) -> usize {
        let starts = |prefix: &str| url.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix));
        self.mounts.iter().find(|(prefix, _)| starts(prefix)).and_then(|m| m.1).map_or(0, |i| i + 1)
    }
}

/// The most bytes of an error body that a head event carries: requests reads the whole body, and error pages are small.
const HOOK_BODY: usize = 1 << 20;

/// The responses of a job whose requests session has response hooks. Python runs the hooks on the head event of each
/// response, each redirect hop included, and a verdict line on stdin answers it.
#[derive(Default)]
pub struct Heads {
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<Answer>>>,
}

/// A verdict on a head, and the Retry-After seconds of the response that a raising hook carries.
type Answer = (String, Option<f64>);

impl Heads {
    /// Hands the verdict on head n, and the Retry-After seconds of the response that a raising hook carries, to it.
    pub fn answer(&self, n: u64, verdict: String, retry_after: Option<f64>) {
        if let Some(tx) = lock(&self.waiting).remove(&n) {
            let _ = tx.send((verdict, retry_after));
        }
    }

    /// Sends the request and the head of resp, with the body of an error status, and waits for the verdict: go, retry
    /// when a hook raised, or stop when the hooks need what boltcutter cannot give. A failed response closes its
    /// connection.
    async fn ask(
        &self,
        index: usize,
        url: &str,
        sent: &[(&str, &str)],
        resp: &mut wreq::Response,
        read_timeout: Duration,
    ) -> Result<(), Fail> {
        let status = resp.status().as_u16();
        let body = if status >= 400 { error_body(resp, read_timeout).await? } else { None };
        // Latin-1, as http.client reads header values: each byte is one char, so Python gets the bytes back
        let latin1 = |b: &[u8]| b.iter().map(|&c| char::from(c)).collect::<String>();
        let headers: Vec<(&str, String)> =
            resp.headers().iter().map(|(k, v)| (k.as_str(), latin1(v.as_bytes()))).collect();
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        lock(&self.waiting).insert(n, tx);
        emit(serde_json::json!({
            "ev": "head", "n": n, "index": index, "url": url, "request_headers": sent, "status": status,
            "headers": headers, "body": body.as_deref().map(latin1),
        }));
        let (verdict, retry_after) = rx.await.unwrap_or_default();
        if verdict == "go" {
            return Ok(());
        }
        resp.forbid_recycle();
        let kind = if verdict == "retry" { "hook" } else { "hook_stop" };
        let message = "a response hook failed the response".into();
        Err(Fail { message, kind, retry_after, head: Some(n), ..Default::default() })
    }
}

/// The body of an error response for the hooks, or None when it is longer than HOOK_BODY. Each read has the read
/// timeout, as in requests; a body that stalls or breaks fails the try, as its read in a hook would.
async fn error_body(resp: &mut wreq::Response, limit: Duration) -> Result<Option<Vec<u8>>, Fail> {
    use http_body::Body as _;
    if resp.content_length().is_some_and(|n| n > HOOK_BODY as u64) {
        return Ok(None);
    }
    let mut body = Vec::new();
    loop {
        let next = std::future::poll_fn(|cx| std::pin::Pin::new(&mut *resp).poll_frame(cx));
        let frame = match tokio::time::timeout(limit, next).await {
            Err(_) => return Err(Fail::io("operation timed out")),
            Ok(None) => return Ok(Some(body)),
            Ok(Some(frame)) => frame.map_err(|e| Fail::io(reason(&e)))?,
        };
        if let Ok(data) = frame.into_data() {
            body.extend_from_slice(&data);
            if body.len() > HOOK_BODY {
                return Ok(None);
            }
        }
    }
}

/// The byte grants of a speed-limited batch. Python holds the one rate budget: a want event asks it for bytes and a
/// grant line on stdin gives them, and no worker writes a byte it holds no grant for.
pub struct Grants {
    pub size: u64,
    pub held: Mutex<u64>,
    pub wanted: AtomicBool,
    pub ready: tokio::sync::Notify,
}

impl Grants {
    pub fn new(size: u64) -> Self {
        Grants { size, held: Mutex::new(0), wanted: AtomicBool::new(false), ready: tokio::sync::Notify::new() }
    }

    pub fn give(&self, n: u64) {
        *lock(&self.held) += n;
        self.wanted.store(false, Ordering::SeqCst);
        self.ready.notify_waiters();
    }

    /// Takes n bytes of grant, with one want event out at a time; false when the download stops first.
    pub async fn take(&self, n: u64, stop: Stop<'_>) -> bool {
        loop {
            let ready = self.ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            {
                let mut held = lock(&self.held);
                if *held >= n {
                    *held -= n;
                    return true;
                }
            }
            if stop.now() {
                return false;
            }
            if !self.wanted.swap(true, Ordering::SeqCst) {
                emit(serde_json::json!({"ev": "want", "n": self.size.max(n)}));
            }
            tokio::select! {
                () = ready => {}
                () = stop.wait() => return false,
            }
        }
    }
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
    /// The merge that takes the segment, and its index there: a whole body that fits in its budget stays in memory.
    pub merge: Option<(&'a Merger, usize)>,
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

/// The job headers with the segment's own headers over them, and Accept-Encoding identity unless one is given.
pub fn request_headers(ctx: &Ctx, seg: &Segment) -> Vec<(String, String)> {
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

/// OpenSSL's minimum RSA, DSA and DH key size, and its minimum ECC key size, at each security level.
const RSA_BITS: [u32; 6] = [0, 1024, 2048, 3072, 7680, 15360];
const ECC_BITS: [u32; 6] = [0, 160, 224, 256, 384, 512];

/// The certificate a security level refuses: BoringSSL has no levels, so the key sizes and the SHA-1 and MD5
/// signatures are checked here, on the chain from the leaf through each certificate the server sent that issued the
/// one before it. wreq has no verify callback, so the check runs on the response head, before its cookies are kept or
/// its hooks run.
fn weak_key(resp: &wreq::Response, route: &Route) -> Option<String> {
    let info = resp.extensions().get::<wreq::tls::TlsInfo>()?;
    let leaf = info.peer_certificate()?;
    let mut checked = lock(&route.checked);
    if let Some((_, verdict)) = checked.as_ref().filter(|(der, _)| der == leaf) {
        return verdict.clone();
    }
    let verdict = chain_verdict(info, route.level);
    *checked = Some((leaf.to_vec(), verdict.clone()));
    verdict
}

fn chain_verdict(info: &wreq::tls::TlsInfo, level: u8) -> Option<String> {
    use btls::nid::Nid;
    use btls::pkey::Id;
    use btls::x509::X509;
    let level = usize::from(level).min(5);
    if level == 0 {
        return None;
    }
    let sent: Vec<X509> = info
        .peer_certificate()
        .into_iter()
        .chain(info.peer_certificate_chain().into_iter().flatten())
        .filter_map(|der| X509::from_der(der).ok())
        .collect();
    let self_signed = |c: &X509| c.issued(c).is_ok();
    let mut chain = Vec::new();
    let mut next = (!sent.is_empty()).then_some(0);
    while let Some(i) = next {
        chain.push(i);
        let last = &sent[i];
        next = if self_signed(last) {
            None
        } else {
            (0..sent.len()).find(|j| !chain.contains(j) && sent[*j].issued(last).is_ok())
        };
    }
    for (n, cert) in chain.iter().map(|&i| &sent[i]).enumerate() {
        if !self_signed(cert) {
            let digest = cert.signature_algorithm().object().nid().signature_algorithms().map(|s| s.digest);
            if matches!(digest, Some(Nid::SHA1 | Nid::MD5)) {
                return Some("certificate verify failed: CA signature digest algorithm too weak".to_owned());
            }
        }
        let Ok(key) = cert.public_key() else { continue };
        let min = match key.id() {
            Id::RSA | Id::DSA | Id::DH => RSA_BITS[level],
            Id::EC => ECC_BITS[level],
            Id::ED25519 if level >= 4 => u32::MAX,
            _ => 0,
        };
        if key.bits() < min {
            let which = if n == 0 { "EE" } else { "CA" };
            return Some(format!(
                "certificate verify failed: {which} certificate key too weak ({} bits at security level {level})",
                key.bits()
            ));
        }
    }
    None
}

fn cookie_event(url: impl std::fmt::Display, headers: &HeaderMap) {
    let values: Vec<&str> = headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).collect();
    if !values.is_empty() {
        emit(serde_json::json!({"ev": "cookie", "url": url.to_string(), "values": values}));
    }
}

/// Sends a GET, timed like the read timeout of download(): connect plus read. A prepared segment follows its redirects
/// here as requests does: each hop has its own timeout, the route of its own URL, a new Cookie header from the jar,
/// and drops Authorization when requests would, then takes the netrc login of the new host. Each response waits for
/// the verdict of the response hooks, if any.
async fn send(
    client: &Client,
    ctx: &Ctx,
    index: usize,
    url: &str,
    headers: &[(String, String)],
) -> Result<wreq::Response, Fail> {
    let t = &ctx.tuning;
    let limit = Duration::from_secs_f64(t.connect_timeout + t.read_timeout);
    let mut url = url.to_owned();
    let mut headers = std::borrow::Cow::Borrowed(headers);
    let mut cookie = if ctx.prepared { cookie_header(&ctx.set, &url, header(&headers, "cookie")) } else { None };
    let mut hops = 0;
    loop {
        let route = &client.routes[ctx.route(&url)];
        let mut rb = route.http.get(if ctx.prepared { without_userinfo(&url) } else { url.as_str().into() }.as_ref());
        let sent = || {
            headers
                .iter()
                .filter(|(k, _)| cookie.is_none() || !k.eq_ignore_ascii_case("cookie"))
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .chain(cookie.as_deref().map(|c| ("Cookie", c)))
        };
        for (k, v) in sent() {
            rb = rb.header(k, v);
        }
        let mut resp = tokio::time::timeout(limit, rb.send())
            .await
            .map_err(|_| Fail::io("operation timed out"))?
            .map_err(|e| {
                if let Some(host) = e.uri().and_then(|u| u.host()).filter(|_| e.is_connect()) {
                    crate::dns::DNS.forget(host);
                }
                Fail::send(e)
            })?;
        if let Some(refused) = weak_key(&resp, route) {
            return Err(Fail::tls(format!("{}: {refused}", resp.uri().host().unwrap_or_default())));
        }
        // the HTTP session keeps the cookies of each redirect hop and of the response, as it keeps those of its own
        let keep = |resp: &wreq::Response| {
            if let Some(history) = resp.extensions().get::<wreq::redirect::History>() {
                for hop in history {
                    cookie_event(&hop.previous, &hop.headers);
                }
            }
            if ctx.prepared {
                for value in resp.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()) {
                    ctx.set.add(value, resp.uri().to_string());
                }
            }
            cookie_event(resp.uri(), resp.headers());
        };
        // requests runs the hooks before it stores the cookies of the response, RnetSession after
        if !ctx.prepared {
            keep(&resp);
        }
        if let Some(heads) = &ctx.heads {
            let sent: Vec<_> = sent().collect();
            // an rnet client follows the redirects itself, so its hooks see only the final response and its URL
            let at = if ctx.prepared { url.clone() } else { resp.uri().to_string() };
            heads.ask(index, &at, &sent, &mut resp, Duration::from_secs_f64(t.read_timeout)).await?;
        }
        if ctx.prepared {
            keep(&resp);
        }
        let Some(next) = ctx.prepared.then(|| redirect_target(&url, &resp)).flatten() else { return Ok(resp) };
        if hops == ctx.max_redirects {
            return Err(Fail::io(format!("Exceeded {} redirects.", ctx.max_redirects)));
        }
        hops += 1;
        if url::Url::parse(&url).is_ok_and(|old| strip_auth(&old, &next)) {
            headers.to_mut().retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
        }
        if let Some(login) = netrc_login(&ctx.netrc, &next) {
            let list = headers.to_mut();
            match list.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                Some(slot) => *slot = ("Authorization".to_owned(), login.clone()),
                None => list.push(("Authorization".to_owned(), login.clone())),
            }
        }
        headers.to_mut().retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
        url = next.to_string();
        cookie = cookie_header(&ctx.jar, &url, ctx.anywhere.as_deref()).or_else(|| ctx.anywhere.clone());
    }
}

/// The URL a redirect response sends requests to, as requests' get_redirect_target and urljoin read it.
fn redirect_target(url: &str, resp: &wreq::Response) -> Option<url::Url> {
    if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = String::from_utf8_lossy(resp.headers().get("location")?.as_bytes()).into_owned();
    url::Url::parse(url).ok()?.join(&location).ok()
}

/// The netrc login of the host of url, else the default one; an empty login is an entry with no login. get_netrc_auth
/// looks up urlparse(url).hostname, which is in lower case and has no brackets around an IPv6 address.
fn netrc_login<'a>(logins: &'a HashMap<String, String>, url: &url::Url) -> Option<&'a String> {
    // the url crate puts the host of an http or https URL in lower case
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    logins.get(host).or_else(|| logins.get("default")).filter(|login| !login.is_empty())
}

/// The URL with no userinfo, cut out of the text so that the rest goes out as written. wreq makes a login of the
/// userinfo, and requests takes the login of a URL only into the auth of the first request, which the prepared headers
/// already hold.
fn without_userinfo(url: &str) -> std::borrow::Cow<'_, str> {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..].find(['/', '?', '#']).map_or(url.len(), |i| start + i);
    match url[start..end].rfind('@') {
        Some(at) => format!("{}{}", &url[..start], &url[start + at + 1..]).into(),
        None => url.into(),
    }
}

/// requests' should_strip_auth: a new host, or a new scheme or port other than an http to https upgrade on the
/// default ports.
fn strip_auth(old: &url::Url, new: &url::Url) -> bool {
    if old.host_str() != new.host_str() {
        return true;
    }
    if old.scheme() == "http" && new.scheme() == "https" && old.port().is_none() && new.port().is_none() {
        return false;
    }
    old.scheme() != new.scheme() || old.port() != new.port()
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
        let codings = codings(get("content-encoding"));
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

    /// The failure of an error status.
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
        if status >= 400 {
            return Err(head.failure());
        }
        if ans.verdict == Verdict::Reject {
            return Err(Fail::io(ans.reason));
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
        let whole = self.piece.is_none() && !resumed && !self.item_range && !head.encoded() && ans.length > 0;
        if let Some((merger, i)) = merge.filter(|_| whole && status == 200) {
            if let Some(held) = Held::new(ans.length) {
                return self.in_memory(resp, held, ans.length, merger, i).await;
            }
        }
        let mut f: Box<dyn Write + Send + '_> = match self.piece {
            Some(p) => p.writer(p.from + self.written),
            None => sink(self.open(resumed)?, &head.codings, ans.length)?,
        };
        let encoded = head.encoded();
        let cut = self.write_body(resp, f.as_mut(), encoded).await?;
        f.flush().map_err(|e| Fail::write(e, self.dest(), encoded))?;
        drop(f);
        if let Some(fail) = cut {
            return Err(fail);
        }
        self.settle(&head, ans.length, chunk_end, resume_start).await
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
    /// to the partial, which the next try resumes.
    async fn in_memory(
        &mut self,
        resp: wreq::Response,
        mut held: Held,
        length: u64,
        merger: &Merger,
        i: usize,
    ) -> Result<Step, Fail> {
        let cut = self.write_body(resp, &mut held.buf, false).await?;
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
    /// whole file. Gives the failure that cut the body short; a stop ends it with none.
    async fn write_body(
        &mut self,
        resp: wreq::Response,
        f: &mut (dyn Write + Send),
        encoded: bool,
    ) -> Result<Option<Fail>, Fail> {
        let (ctx, stop) = (self.ctx, self.stop);
        let t = &ctx.tuning;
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
                    cut = Some(Fail::io("operation timed out"));
                    break;
                }
            };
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

    /// The retry decision after a failed try: the wait before the next one, or the failure with its give-up note.
    fn retry(&mut self, mut fail: Fail) -> Result<f64, Fail> {
        let t = &self.ctx.tuning;
        if self.piece.is_none() {
            self.resume_offset = file_len(&self.tmp);
        }
        let progress = if self.item_range && self.piece.is_none() { 0 } else { self.kept() };
        let gain = progress.checked_sub(self.secured);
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
            if fail.status == Some(429) {
                self.ctx.limited.fetch_add(1, Ordering::Relaxed);
            }
        }
        let delay = retry_delay(t, &fail, tries);
        // the .!dev file of a racer never gets its name without .!dev, so a racer names the partial
        let file = if self.finish.is_some() { &self.tmp } else { self.save };
        emit(serde_json::json!({
            "ev": "retry", "index": self.seg.index, "file": file.file_name().map(|n| n.to_string_lossy()),
            "action": if action == Action::Resume { "resume" } else { "retry" }, "kind": fail.kind,
            "status": fail.status, "message": fail.message, "tries": tries, "limit": limit, "delay": delay,
            "failures": self.budget.failures, "resumes": self.budget.resumes, "head": fail.head,
        }));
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
/// save path, with only advance events; a racer gives up at its first failure. Some(bytes) once it is complete, None when stop
/// ends it first. With finish, the complete file goes to finish.to instead of save, and only after its claim is won.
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
        let delay = transfer.retry(fail)?;
        if stop.nap(delay).await {
            return Ok(None);
        }
    }
}

/// What probe() found: a file for ranged parts, by its complete length, or one for whole(), with the answer that holds
/// all of it: None for a job with a Range of its own, any other answer or a stop.
pub enum Probe {
    Parts(u64),
    File(Option<wreq::Response>),
}

/// The first request of a single URL. Its Range ends where a file gets ranged parts, so the answer of a smaller file
/// is the file. One that holds less is not used: a server may cap only the requests with a Range. The body stays
/// unread: that of a file for parts is dropped, which ends an HTTP/1 connection. Only a fatal failure is an error.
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
    let resp = tokio::select! {
        r = probed => match r {
            Ok(resp) => resp,
            Err(fail) if fail.fatal() => return Err(fail),
            Err(_) => return Ok(Probe::File(None)),
        },
        () = stop.wait() => return Ok(Probe::File(None)),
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
        _ => Probe::File(None),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::job::tests::{scratch, tuning};
    use std::sync::Arc;

    #[test]
    fn auth_goes_only_to_the_same_host_or_its_https_upgrade() {
        let u = |s: &str| url::Url::parse(s).unwrap();
        assert!(!strip_auth(&u("http://a.example/x"), &u("https://a.example/y")));
        assert!(!strip_auth(&u("http://a.example:80/x"), &u("http://a.example/y")));
        assert!(strip_auth(&u("http://a.example/x"), &u("https://b.example/y")));
        assert!(strip_auth(&u("https://a.example/x"), &u("http://a.example/y")));
        assert!(strip_auth(&u("http://a.example:8080/x"), &u("https://a.example/y")));
    }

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

    #[tokio::test]
    async fn grants_cover_every_byte_taken() {
        let grants = Arc::new(Grants::new(100));
        let taker = grants.clone();
        let worker = tokio::spawn(async move {
            let cancel = Flag::default();
            for _ in 0..5 {
                assert!(taker.take(70, Stop::new(&cancel)).await);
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

    /// A loopback port that answers a ClientHello with plain HTTP, so a TLS handshake with it fails. It reads the
    /// ClientHello first and holds the socket until the client closes it: Windows resets a socket closed with unread
    /// data, and the client would see a reset instead of the failed handshake.
    fn not_tls() -> u16 {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        });
        port
    }

    #[tokio::test]
    async fn a_failed_handshake_is_a_tls_failure_that_names_the_host() {
        let url = format!("https://127.0.0.1:{}/seg", not_tls());
        let fail = Fail::send(wreq::Client::new().get(&url).send().await.unwrap_err());
        assert_eq!(fail.kind, "tls");
        assert!(fail.message.contains("127.0.0.1"), "{}", fail.message);
    }

    #[tokio::test]
    async fn a_failed_handshake_with_the_proxy_is_a_proxy_failure() {
        let proxy = wreq::Proxy::all(format!("https://127.0.0.1:{}", not_tls())).unwrap();
        let client = wreq::Client::builder().proxy(proxy).build().unwrap();
        let fail = Fail::send(client.get("https://media.example.invalid/seg").send().await.unwrap_err());
        assert_eq!(fail.kind, "io");
        assert!(fail.message.contains("proxy") && !fail.message.contains("media"), "{}", fail.message);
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

    #[test]
    fn a_gzip_body_of_two_members_decodes_whole() {
        let member = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let dir = scratch("members");
        let dest = dir.join("seg");
        let mut f = sink(fs::File::create(&dest).unwrap(), &["gzip".into()], 0).map_err(|f| f.message).unwrap();
        f.write_all(&[member(b"one "), member(b"two")].concat()).and_then(|()| f.flush()).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"one two");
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
    async fn each_flag_stops_a_download_and_wakes_its_wait() {
        for which in 0..3 {
            let flags: [Flag; 3] = Default::default();
            let stop = Stop { cancel: &flags[0], abort: Some(&flags[1]), claimed: Some(&flags[2]) };
            assert!(!stop.now());
            let waiting = stop.wait();
            tokio::pin!(waiting);
            assert!(tokio::time::timeout(Duration::from_millis(20), waiting.as_mut()).await.is_err());
            assert!(!flags[which].set());
            tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap();
            assert!(stop.now() && flags[which].set());
        }
    }

    pub(crate) fn client() -> Client {
        Client { routes: vec![Route { http: wreq::Client::new(), level: 0, checked: Arc::default() }] }
    }

    #[test]
    fn a_url_takes_the_route_of_the_first_mount_it_starts_with_in_any_case() {
        let mut ctx = ctx();
        ctx.mounts = vec![
            ("https://auth.example/v2/".into(), Some(1)),
            ("https://auth.example/".into(), Some(0)),
            ("https://cdn.example/".into(), None),
            ("https://".into(), Some(2)),
            ("http://".into(), None),
        ];
        assert_eq!(ctx.route("https://AUTH.example/v2/key"), 2);
        assert_eq!(ctx.route("https://auth.example/login"), 1);
        assert_eq!(ctx.route("https://cdn.example/seg"), 0);
        assert_eq!(ctx.route("https://media.example/seg"), 3);
        assert_eq!(ctx.route("http://auth.example/"), 0);
        assert_eq!(ctx.route("ftp://auth.example/"), 0);
    }

    type Seen = Arc<Mutex<Vec<(String, String)>>>;

    pub(crate) fn routing() -> (u16, Seen, Seen) {
        routing_by("x-route")
    }

    /// A loopback HTTP/1.1 origin that answers a path of its redirects with a 302 to the target and any other path
    /// with "data". Gives the port, the (path, value of the header named) of each request and the redirects to fill.
    fn routing_by(name: &'static str) -> (u16, Seen, Seen) {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, redirects): (Seen, Seen) = (Arc::default(), Arc::default());
        let (log, targets) = (seen.clone(), redirects.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines().map_while(Result::ok);
                let path = lines.next().unwrap_or_default().split(' ').nth(1).unwrap_or_default().to_owned();
                let route = lines
                    .take_while(|l| !l.is_empty())
                    .find_map(|l| {
                        l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_owned())
                    })
                    .unwrap_or_default();
                log.lock().unwrap().push((path.clone(), route));
                let target = targets.lock().unwrap().iter().find(|(from, _)| *from == path).map(|(_, to)| to.clone());
                let (head, body) = match target {
                    Some(to) => (format!("302 Found\r\nLocation: {to}\r\nContent-Length: 0"), ""),
                    None => ("200 OK\r\nContent-Length: 4".to_owned(), "data"),
                };
                let _ = stream.write_all(format!("HTTP/1.1 {head}\r\nConnection: close\r\n\r\n{body}").as_bytes());
            }
        });
        (port, seen, redirects)
    }

    #[tokio::test]
    async fn each_redirect_hop_takes_the_route_of_its_own_url() {
        let (other, other_seen, other_redirects) = routing();
        let (mounted, mounted_seen, mounted_redirects) = routing();
        other_redirects.lock().unwrap().push(("/a".into(), format!("http://127.0.0.1:{mounted}/b")));
        mounted_redirects.lock().unwrap().push(("/b".into(), format!("http://127.0.0.1:{other}/seg")));
        let mut ctx = ctx();
        ctx.prepared = true;
        ctx.mounts = vec![(format!("http://127.0.0.1:{mounted}/"), Some(0)), ("http://".into(), None)];
        let marked = |name: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-route", name.parse().unwrap());
            let http = wreq::Client::builder().default_headers(headers).no_proxy().build().unwrap();
            Route { http, level: 0, checked: Arc::default() }
        };
        let client = Client { routes: vec![marked("default"), marked("adapter")] };
        let resp =
            send(&client, &ctx, 0, &format!("http://127.0.0.1:{other}/a"), &[]).await.map_err(|f| f.message).unwrap();
        assert_eq!(resp.bytes().await.unwrap().as_ref(), b"data");
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter().map(|(p, r)| ((*p).to_owned(), (*r).to_owned())).collect()
        };
        assert_eq!(*mounted_seen.lock().unwrap(), pairs(&[("/b", "adapter")]));
        assert_eq!(*other_seen.lock().unwrap(), pairs(&[("/a", "default"), ("/seg", "default")]));
    }

    #[tokio::test]
    async fn a_redirect_hop_takes_the_netrc_login_of_its_new_host_and_never_one_of_its_userinfo() {
        let (port, seen, redirects) = routing_by("authorization");
        let (a, b) = (format!("http://localhost:{port}"), format!("http://127.0.0.1:{port}"));
        redirects.lock().unwrap().extend([
            ("/a".into(), format!("{b}/b")),
            ("/b".into(), format!("{a}/c")),
            ("/c".into(), format!("{a}/d")),
            ("/d".into(), format!("http://x:y@127.0.0.1:{port}/e")),
        ]);
        let mut ctx = ctx();
        ctx.prepared = true;
        ctx.netrc = [("127.0.0.1", "Basic dTpw"), ("localhost", "Basic YTpx")]
            .map(|(h, v)| (h.to_owned(), v.to_owned()))
            .into();
        let headers = [("Authorization".to_owned(), "Bearer t".to_owned())];
        let resp = send(&client(), &ctx, 0, &format!("http://x:y@localhost:{port}/a"), &headers).await;
        assert_eq!(resp.map_err(|f| f.message).unwrap().bytes().await.unwrap().as_ref(), b"data");
        ctx.netrc = [("default".to_owned(), "Basic ZDpw".to_owned())].into();
        send(&client(), &ctx, 0, &format!("{a}/d"), &[]).await.map_err(|f| f.message).unwrap();
        ctx.netrc.clear();
        send(&client(), &ctx, 0, &format!("{a}/d"), &headers).await.map_err(|f| f.message).unwrap();
        let got: Vec<_> = seen.lock().unwrap().iter().map(|(p, auth)| format!("{p} {auth}")).collect();
        let want = [
            "/a Bearer t",
            "/b Basic dTpw",
            "/c Basic YTpx",
            "/d Basic YTpx",
            "/e Basic dTpw",
            "/d ",
            "/e Basic ZDpw",
            "/d Bearer t",
            "/e ",
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn a_netrc_host_is_the_hostname_python_reads() {
        let logins: HashMap<String, String> =
            [("localhost", "L"), ("::1", "6"), ("default", "D")].map(|(h, v)| (h.to_owned(), v.to_owned())).into();
        let login = |u: &str| netrc_login(&logins, &url::Url::parse(u).unwrap()).map(String::as_str);
        assert_eq!(login("http://LocalHost:8/x"), Some("L"));
        assert_eq!(login("http://[::1]:8/x"), Some("6"));
        assert_eq!(login("http://other/x"), Some("D"));
        let logins: HashMap<String, String> =
            [("bad.example", ""), ("default", "D")].map(|(h, v)| (h.to_owned(), v.to_owned())).into();
        assert_eq!(netrc_login(&logins, &url::Url::parse("http://bad.example/").unwrap()), None);
        let logins: HashMap<String, String> = [("default".to_owned(), String::new())].into();
        assert_eq!(netrc_login(&logins, &url::Url::parse("http://other/").unwrap()), None);
        assert_eq!(without_userinfo("http://x:y@h.example/a/../p%7e?q=@"), "http://h.example/a/../p%7e?q=@");
        assert_eq!(without_userinfo("http://h.example/p"), "http://h.example/p");
    }

    fn hooked() -> Arc<Ctx> {
        Arc::new(Ctx { heads: Some(Heads::default()), ..ctx() })
    }

    /// The head event of ctx that waits for a verdict, within a deadline.
    async fn waiting(ctx: &Ctx) -> u64 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(&n) = ctx.heads.as_ref().unwrap().waiting.lock().unwrap().keys().next() {
                return n;
            }
            assert!(Instant::now() < deadline, "no head waits for a verdict");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub(crate) async fn answer(ctx: &Ctx, verdict: &str) {
        let n = waiting(ctx).await;
        ctx.heads.as_ref().unwrap().answer(n, verdict.to_owned(), None);
    }

    #[tokio::test]
    async fn a_hooked_response_waits_for_the_verdict_and_a_failed_one_is_a_hook_failure() {
        let (port, seen, _) = routing();
        let ctx = hooked();
        let client = client();
        let url = format!("http://127.0.0.1:{port}/seg");
        for (verdict, kind) in [("go", None), ("retry", Some("hook")), ("stop", Some("hook_stop"))] {
            let (c, u, task_ctx) = (client.clone(), url.clone(), ctx.clone());
            let sent =
                tokio::spawn(async move { send(&c, &task_ctx, 0, &u, &[]).await.map(|_| ()).map_err(|f| f.kind) });
            answer(&ctx, verdict).await;
            assert_eq!(sent.await.unwrap().err(), kind, "{verdict}");
        }
        assert_eq!(seen.lock().unwrap().len(), 3);
        assert!(Fail { kind: "hook_stop", ..Default::default() }.fatal());
        assert!(!Fail { kind: "hook", ..Default::default() }.fatal());
    }

    #[tokio::test]
    async fn an_unprepared_segment_asks_once_for_the_response_after_its_redirects() {
        let (port, seen, redirects) = routing();
        redirects.lock().unwrap().push(("/a".into(), "/b".into()));
        let ctx = hooked();
        let task_ctx = ctx.clone();
        let sent = tokio::spawn(async move {
            let url = format!("http://127.0.0.1:{port}/a");
            let http = wreq::Client::builder().redirect(wreq::redirect::Policy::limited(9)).build().unwrap();
            let client = Client { routes: vec![Route { http, level: 0, checked: Arc::default() }] };
            send(&client, &task_ctx, 0, &url, &[]).await.map(|r| r.uri().path().to_owned()).map_err(|f| f.message)
        });
        answer(&ctx, "go").await;
        assert_eq!(sent.await.unwrap().unwrap(), "/b");
        assert_eq!(ctx.heads.as_ref().unwrap().next.load(Ordering::Relaxed), 1);
        assert_eq!(seen.lock().unwrap().len(), 2);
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

    /// A loopback HTTP/1.1 origin that keeps each connection open and answers each request with a 403 and a short body.
    /// Gives the port and the connection number of each request.
    fn keep_alive() -> (u16, Arc<Mutex<Vec<u32>>>) {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served: Arc<Mutex<Vec<u32>>> = Arc::default();
        let log = served.clone();
        std::thread::spawn(move || {
            for (conn, stream) in (0..).zip(listener.incoming()) {
                let mut stream = stream.unwrap();
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => return,
                            Ok(_) if line == "\r\n" => {
                                log.lock().unwrap().push(conn);
                                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope");
                            }
                            Ok(_) => {}
                        }
                    }
                });
            }
        });
        (port, served)
    }

    #[tokio::test]
    async fn a_failed_verdict_keeps_its_connection_out_of_the_pool() {
        let (port, served) = keep_alive();
        let ctx = hooked();
        let client = client();
        let url = format!("http://127.0.0.1:{port}/seg");
        for verdict in ["go", "retry", "go"] {
            let (c, u, task_ctx) = (client.clone(), url.clone(), ctx.clone());
            let sent = tokio::spawn(async move { send(&c, &task_ctx, 0, &u, &[]).await.map(drop).map_err(|f| f.kind) });
            answer(&ctx, verdict).await;
            assert_eq!(sent.await.unwrap().is_ok(), verdict == "go");
        }
        let served = served.lock().unwrap().clone();
        assert_eq!(served.len(), 3);
        assert_ne!(served[2], served[1], "the request after a failed verdict reused its connection: {served:?}");
    }

    pub(crate) fn ctx() -> Ctx {
        Ctx {
            tuning: tuning(),
            cancel: Flag::default(),
            bytes: std::sync::atomic::AtomicU64::new(0),
            segmented: true,
            headers: Vec::new(),
            grants: None,
            set: wreq::cookie::Jar::default(),
            jar: Arc::default(),
            anywhere: None,
            prepared: false,
            max_redirects: 10,
            mounts: Vec::new(),
            errors: std::sync::atomic::AtomicU32::new(0),
            limited: std::sync::atomic::AtomicU32::new(0),
            ceiling: usize::MAX,
            extra: Arc::new(AtomicUsize::new(usize::MAX)),
            h1: AtomicBool::new(false),
            heads: None,
            netrc: HashMap::new(),
            merge: None,
        }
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
        ctx.tuning.read_timeout = 0.4;
        ctx.tuning.retry_wait = 0.0;
        let dir = scratch("drip");
        let client = client();
        let gap = Duration::from_millis(250);
        for (stall, requests) in [(gap, 1), (Duration::from_millis(1200), 2)] {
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

    #[tokio::test]
    async fn a_racer_moves_its_partial_to_the_segment_only_with_the_claim() {
        let dir = scratch("claim");
        let (partial, seg) = (dir.join("seg.mp4.p.!dev"), dir.join("seg.mp4"));
        fs::write(&partial, b"data").unwrap();
        let lost = || true;
        let step =
            complete(Some(Finish { to: &seg, claim: &lost, watch: None, merge: None }), &partial, &partial, 4).await;
        assert!(matches!(step, Ok(Step::Stopped)));
        assert!(!partial.exists() && !seg.exists());
        fs::write(&partial, b"data").unwrap();
        let won = || false;
        let step =
            complete(Some(Finish { to: &seg, claim: &won, watch: None, merge: None }), &partial, &partial, 4).await;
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
        let finish = Finish { to: &seg, claim: &claim, watch: None, merge: None };
        let fail = download(&client, &ctx, &segment, &target, None, stop, Some(finish)).await.unwrap_err();
        assert!(fail.message.contains("seg.mp4"), "{}", fail.message);
        assert!(done.is_set());
    }

    #[tokio::test]
    async fn a_nap_ends_at_the_cancel_not_at_its_end() {
        let cancel = Arc::new(Flag::default());
        let setter = cancel.clone();
        tokio::spawn(async move { setter.set() });
        let started = Instant::now();
        assert!(Stop::new(&cancel).nap(30.0).await);
        assert!(started.elapsed() < Duration::from_secs(5));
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

    /// A loopback HTTPS origin whose self-signed certificate has a 2048-bit RSA key, too weak for security level 3. It
    /// answers each request with a cookie and "data".
    fn weak_tls() -> u16 {
        use btls::{asn1::Asn1Time, bn::BigNum, hash::MessageDigest, pkey::PKey, rsa::Rsa, ssl, x509};
        use std::io::Read;
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut cert = x509::X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap()).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let mut acceptor = ssl::SslAcceptor::mozilla_intermediate_v5(ssl::SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert.build()).unwrap();
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tls) = acceptor.accept(stream.unwrap()) else { continue };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf);
                let reply = "HTTP/1.1 200 OK\r\nSet-Cookie: k=v\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata";
                let _ = tls.write_all(reply.as_bytes());
            }
        });
        port
    }

    #[tokio::test]
    async fn a_weak_server_key_fails_before_its_cookies_are_kept_or_its_hooks_run() {
        let url = format!("https://127.0.0.1:{}/seg", weak_tls());
        let http = wreq::Client::builder().tls_cert_verification(false).tls_info(true).build().unwrap();
        let client = Client { routes: vec![Route { http, level: 3, checked: Arc::default() }] };
        let hooked = Ctx { heads: Some(Heads::default()), prepared: true, ..ctx() };
        let mut prepared = ctx();
        prepared.prepared = true;
        for ctx in [&hooked, &prepared] {
            let sent = tokio::time::timeout(Duration::from_secs(10), send(&client, ctx, 0, &url, &[])).await;
            let Err(fail) = sent.expect("the response waits for a hook verdict") else { panic!("a weak key passed") };
            assert_eq!(fail.kind, "tls");
            assert!(fail.message.contains("key too weak"), "{}", fail.message);
        }
        assert_eq!(hooked.heads.as_ref().unwrap().next.load(Ordering::Relaxed), 0);
        assert_eq!(cookie_header(&prepared.set, &url, None), None);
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
