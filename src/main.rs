//! boltcutter: download a segment list outside the Python process.
//!
//! Reads JSON job lines from stdin, one job after another, and writes JSON-line events to stdout; the events of a job
//! end with a done event that names it. The clients, and so their connection pools, stay for the next job. End of
//! stdin, or a stdout write that fails, cancels the running job and ends the process, so the helper never outlives its
//! parent. batch.rs runs a segment batch, fetch.rs downloads one file and parts.rs the ranged parts of one file; job.rs
//! holds what the modules share, part_file.rs the pre-sized file of the parts and mapped.rs the mappings of files.

mod batch;
mod cenc;
mod decrypt;
mod dns;
mod fetch;
mod job;
mod mapped;
mod merge;
mod part_file;
mod parts;
mod ranges;

use fetch::{
    probe, reason, rename, resume, retry_after_secs, whole, Client, Ctx, Grants, Heads, Partial, Probe, Route,
};
use job::{dev_path, emit, end, fatal, report, Fail, Flag, Segment, Tuning, ENDED, ON_END};
use part_file::Parts;
use parts::{split_ranges, PartFail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::BufRead;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The running job and its id, which a grant line names.
static CURRENT: Mutex<Option<(u64, Arc<Ctx>)>> = Mutex::new(None);

/// Sets ENDED and cancels the running job under the lock that run_job takes to name its job, so no job misses both.
fn end_running() {
    let current = CURRENT.lock().unwrap();
    ENDED.store(true, Ordering::SeqCst);
    if let Some((_, ctx)) = current.as_ref() {
        ctx.cancel.set();
    }
}

/// An SSLCiphers adapter, sent as an array: its cipher list, the security level of its context, and the PEM chain and
/// PKCS#8 key of the client certificate loaded into it.
#[derive(Deserialize, Serialize)]
struct Cipher {
    list: String,
    level: u8,
    identity: Option<(String, String)>,
}

/// A job. It serializes only the fields its clients are built from, as the key of the clients kept between jobs: a
/// field of one job only is skip_serializing.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Job {
    #[serde(skip_serializing)]
    workers: usize,
    /// Run the batch with the adaptive worker count of requests(adaptive=True).
    #[serde(default, skip_serializing)]
    adaptive: bool,
    /// The worker count is the default, not one the user gave, so a batch of small segments may run more requests.
    #[serde(default, skip_serializing)]
    default_workers: bool,
    /// The most connections of the batch, which the adaptive count and the fan-out may reach; workers when not given.
    #[serde(default, skip_serializing)]
    ceiling: Option<usize>,
    /// The share of the run budget the batch may hold above workers, until an extra line changes it; all of the
    /// ceiling when not given.
    #[serde(default, skip_serializing)]
    extra: Option<usize>,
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
    /// The cookies of the HTTP session, as (URL, Set-Cookie value) pairs for the jar; an empty URL marks a name=value
    /// pair with no domain. A redirect drops the Cookie header and takes the cookies of the new URL from the jar.
    #[serde(default, skip_serializing)]
    cookies: Vec<(String, String)>,
    #[serde(default = "ten")]
    max_redirects: usize,
    /// The SSLCiphers adapters of the requests session, by the index a mount names.
    #[serde(default)]
    ciphers: Vec<Cipher>,
    /// The mount prefixes of the requests session in the order get_adapter tries them, each with the index of its
    /// SSLCiphers adapter, or none for a plain HTTPAdapter. Each request and each redirect hop takes the TLS settings
    /// of the first prefix its URL starts with.
    #[serde(default, skip_serializing)]
    mounts: Vec<(String, Option<usize>)>,
    /// The OpenSSL security level of a segment with no SSLCiphers adapter.
    #[serde(default)]
    level: u8,
    /// A PEM CA bundle, or a folder of hashed certificate files, in place of the built-in roots.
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
    #[serde(default, skip_serializing)]
    segmented: bool,
    #[serde(default)]
    http1_only: bool,
    #[serde(default)]
    http2_only: bool,
    #[serde(default, skip_serializing)]
    headers: Vec<(String, String)>,
    /// Split the one URL into ranged parts when the server allows it.
    #[serde(default, skip_serializing)]
    ranged: bool,
    /// The requests session has response hooks: each response waits for their verdict before its body.
    #[serde(default, skip_serializing)]
    hooks: bool,
    /// The Authorization of each host of the netrc file, "default" for its default entry, for the redirect hops of a
    /// prepared segment. An empty value is an entry that gives no login.
    #[serde(default, skip_serializing)]
    netrc: HashMap<String, String>,
    /// Bytes to ask for in each want event of a speed-limited batch; 0 is no limit.
    #[serde(default, skip_serializing)]
    grant: u64,
    /// Merge the segments of a batch into one output while they download.
    #[serde(default, skip_serializing)]
    merge: Option<merge::Merge>,
    tuning: Tuning,
    #[serde(skip_serializing)]
    segments: Vec<Segment>,
}

/// The longest time a job may give, in seconds: Duration::from_secs_f64 panics on a negative, NaN or huge value.
const MAX_SECS: f64 = 1e9;

impl Job {
    /// Whether a batch may run more requests than workers: only with the default worker count, and never under a speed
    /// limit or response hooks, which wait on Python for each request.
    fn fans(&self) -> bool {
        self.default_workers && self.grant == 0 && !self.hooks
    }

    /// The batch follows the adaptive count: a speed limit already decides its speed.
    fn adapts(&self) -> bool {
        self.adaptive && self.segmented && self.grant == 0
    }

    /// A one-line error for the first time value outside 0 to MAX_SECS.
    fn check(&self) -> Result<(), String> {
        let t = &self.tuning;
        let times = [
            ("connect_timeout", Some(t.connect_timeout)),
            ("read_timeout", Some(t.read_timeout)),
            ("timeout", self.timeout),
            ("retry_wait", Some(t.retry_wait)),
            ("max_backoff", Some(t.max_backoff)),
            ("hedge_factor", Some(t.hedge_factor)),
            ("hedge_min_wait", Some(t.hedge_min_wait)),
            ("hedge_stall_wait", Some(t.hedge_stall_wait)),
        ];
        if let Some((prefix, Some(i))) = self.mounts.iter().find(|m| m.1.is_some_and(|i| i >= self.ciphers.len())) {
            return Err(format!("bad job: the mount {prefix} names cipher list {i} of {}", self.ciphers.len()));
        }
        match times.into_iter().find(|(_, v)| v.is_some_and(|v| !(0.0..=MAX_SECS).contains(&v))) {
            Some((name, Some(v))) => Err(format!("bad job: {name} is {v}, not 0 to {MAX_SECS} seconds")),
            _ => Ok(()),
        }
    }
}

/// A line on stdin: a job, a grant of bytes, a new share of the run budget, or the verdict of the response hooks on
/// head n, for the job of that id.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    id: u64,
    #[serde(default)]
    job: Option<Job>,
    #[serde(default)]
    grant: Option<u64>,
    #[serde(default)]
    extra: Option<usize>,
    #[serde(default)]
    head: Option<u64>,
    #[serde(default)]
    verdict: Option<String>,
    /// The Retry-After value of the response that a raising hook carries.
    #[serde(default)]
    retry_after: Option<String>,
}

fn yes() -> bool {
    true
}

fn ten() -> usize {
    10
}

/// Pre-size the save path beside an empty .!dev control file, then download the parts into their offsets, one client
/// each. True when every part arrived, false on a cancel. The error is the first part failure, with what the parts leave
/// to a sequential download.
async fn ranged(
    ctx: Arc<Ctx>,
    clients: Vec<Client>,
    seg: Arc<Segment>,
    size: u64,
) -> Result<bool, (Fail, Option<Box<Partial>>)> {
    let t = &ctx.tuning;
    let save = &seg.path;
    if let Some(parent) = save.parent() {
        fs::create_dir_all(parent).map_err(|e| (Fail::file(e, parent), None))?;
    }
    let control = dev_path(save);
    fs::write(&control, b"").map_err(|e| (Fail::file(e, &control), None))?;
    let target =
        t.range_parallel_part_size.min(t.range_parallel_min_part_size.max(size.div_ceil(clients.len() as u64)));
    let ranges = split_ranges(size, None, target);
    let runners = clients.len().min(ranges.len());
    let parts = Parts::create(save.clone(), size, ranges, runners, t).map_err(|fail| (fail, None))?;
    let parts = Arc::new(parts);
    emit(serde_json::json!({"ev": "total", "n": size}));
    let tasks: Vec<_> = clients
        .into_iter()
        .take(parts.count())
        .map(|client| {
            let (ctx, seg, parts) = (ctx.clone(), seg.clone(), parts.clone());
            tokio::spawn(async move { parts.run(&client, &ctx, &seg, true).await })
        })
        .collect();
    let mut first = None;
    for task in tasks {
        match task.await {
            // only the first failure in time counts
            Ok(Err(PartFail { fail, first: true })) => {
                first.get_or_insert(fail);
            }
            Ok(_) => {}
            Err(e) => {
                first.get_or_insert(Fail::io(e.to_string()));
            }
        }
    }
    let Some(fail) = first else { return Ok(!ctx.cancel.is_set()) };
    let partial = Partial { bytes: parts.whole(), total: size, etag: parts.etag.get().cloned().flatten() };
    Err((fail, Some(Box::new(partial))))
}

/// Makes the first n bytes of a ranged download the .!dev partial that a sequential download resumes; true when it did.
async fn keep(save: &std::path::Path, n: u64) -> bool {
    let cut = fs::OpenOptions::new().write(true).open(save).and_then(|file| file.set_len(n));
    cut.is_ok() && rename(save, &dev_path(save)).await.is_ok()
}

/// The CA bundle, the client certificate of the job and that of each SSLCiphers adapter, read once for every client.
#[derive(Default)]
struct Trust {
    store: Option<wreq::tls::trust::CertStore>,
    identity: Option<wreq::tls::trust::Identity>,
    suites: Vec<Option<wreq::tls::trust::Identity>>,
}

fn identity((chain, key): &(String, String)) -> Result<wreq::tls::trust::Identity, String> {
    wreq::tls::trust::Identity::from_pkcs8_pem(chain.as_bytes(), key.as_bytes())
        .map_err(|e| format!("bad client certificate: {}", reason(&e)))
}

/// The certificates of a CA folder as OpenSSL's capath reads them: only the files named by subject hash (<8 hex>.<n>),
/// which c_rehash makes; a CRL (<hash>.r<n>) and any other file are not read.
fn ca_folder(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let named = |name: &str| {
        name.split_once('.').is_some_and(|(hash, n)| {
            hash.len() == 8
                && hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
        })
    };
    let failed = |e: std::io::Error| format!("cannot read the CA folder {}: {e}", path.display());
    let mut pem = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(path).map_err(failed)?.collect::<Result<_, _>>().map_err(failed)?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries.iter().filter(|e| e.file_name().to_str().is_some_and(named)) {
        pem.extend(fs::read(entry.path()).map_err(failed)?);
        pem.push(b'\n');
    }
    if pem.is_empty() {
        return Err(format!("no hashed certificate files in the CA folder {}", path.display()));
    }
    Ok(pem)
}

fn load_trust(job: &Job) -> Result<Trust, String> {
    let mut trust = Trust::default();
    if let Some(path) = &job.ca {
        let pem = if path.is_dir() {
            ca_folder(path)?
        } else {
            fs::read(path).map_err(|e| format!("cannot read the CA bundle {}: {e}", path.display()))?
        };
        let store = wreq::tls::trust::CertStore::from_pem_stack(pem)
            .map_err(|e| format!("bad CA bundle {}: {}", path.display(), reason(&e)))?;
        trust.store = Some(store);
    }
    trust.identity = job.identity.as_ref().map(identity).transpose()?;
    trust.suites =
        job.ciphers.iter().map(|c| c.identity.as_ref().map(identity).transpose()).collect::<Result<_, _>>()?;
    Ok(trust)
}

/// The routes of one worker: the default TLS settings, then those of each SSLCiphers adapter. The client certificate of
/// the session goes on every route, as urllib3 loads it into each connection; helper.py refuses a session whose adapter
/// loads another one.
fn build_client(job: &Job, trust: &Trust, jar: &Arc<wreq::cookie::Jar>, proxy: Option<&str>) -> Result<Client, String> {
    let mut routes = vec![build_route(job, trust, jar, proxy, None, trust.identity.as_ref())?];
    for (cipher, own) in job.ciphers.iter().zip(&trust.suites) {
        routes.push(build_route(job, trust, jar, proxy, Some(cipher), trust.identity.as_ref().or(own.as_ref()))?);
    }
    Ok(Client { routes })
}

fn build_route(
    job: &Job,
    trust: &Trust,
    jar: &Arc<wreq::cookie::Jar>,
    proxy: Option<&str>,
    ciphers: Option<&Cipher>,
    identity: Option<&wreq::tls::trust::Identity>,
) -> Result<Route, String> {
    let t = &job.tuning;
    // OpenSSL checks key sizes while it verifies the chain, so an unverified session has no level
    let level = if job.verify { ciphers.map_or(job.level, |c| c.level) } else { 0 };
    let mut b = wreq::Client::builder()
        .dns_resolver(dns::DNS.clone())
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs_f64(t.connect_timeout))
        .tls_cert_verification(job.verify)
        .cookie_provider(jar.clone())
        .redirect(if job.prepared {
            wreq::redirect::Policy::none()
        } else {
            wreq::redirect::Policy::limited(job.max_redirects)
        })
        .tls_info(level > 0);
    if let Some(name) = &job.emulation {
        let named = |kind: &str, value: &str| format!("unknown emulation {kind} {value}");
        let profile: wreq_util::Profile =
            serde_json::from_value(serde_json::Value::String(name.clone())).map_err(|_| named("profile", name))?;
        let platform: wreq_util::Platform = match &job.platform {
            Some(p) => {
                serde_json::from_value(serde_json::Value::String(p.clone())).map_err(|_| named("platform", p))?
            }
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
    if let Some(Cipher { list, .. }) = ciphers {
        // the TLS 1.3 suites stay in the given order, as OpenSSL offers them
        let options =
            wreq::tls::TlsOptions::builder().cipher_list(list.clone()).preserve_tls13_cipher_list(true).build();
        b = b.tls_options(options);
    }
    if let Some(store) = &trust.store {
        b = b.tls_cert_store(store.clone());
    }
    if let Some(identity) = identity {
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
    b.build().map(|http| Route { http, level, checked: Arc::default() }).map_err(|e| reason(&e))
}

/// The job protocol version; helper.py runs `boltcutter --protocol` and uses only a binary that answers its own.
const PROTOCOL: u32 = 9;

/// One URL: ranged parts when the job allows them, else one sequential download. A failed ranged download goes on as a
/// sequential one, from the first gap.
async fn single(ctx: Arc<Ctx>, clients: Vec<Client>, seg: Segment, ranged_ok: bool) -> bool {
    let seg = Arc::new(seg);
    let (mut left, mut first) = (None, None);
    if ranged_ok {
        let size = match probe(&clients[0], &clients[1 % clients.len()], &ctx, &seg).await {
            Ok(Probe::Parts(size)) => Some(size),
            Ok(Probe::File(resp)) => {
                first = resp;
                None
            }
            Err(fail) => {
                report(seg.index, &fail);
                return false;
            }
        };
        if let Some(size) = size {
            match ranged(ctx.clone(), clients.clone(), seg.clone(), size).await {
                // a cancel leaves the hole-filled file beside its control file, which the next run starts over
                Ok(done) => {
                    if done {
                        let _ = fs::remove_file(dev_path(&seg.path));
                        emit(serde_json::json!({"ev": "file", "index": seg.index, "written": size}));
                    }
                    return done || ctx.cancel.is_set();
                }
                Err((fail, partial)) => {
                    if let Some(p) = partial.filter(|p| p.bytes > 0 && !fail.permanent() && !ctx.cancel.is_set()) {
                        if keep(&seg.path, p.bytes).await {
                            left = Some(p);
                        }
                    }
                    if left.is_none() {
                        let _ = fs::remove_file(&seg.path);
                        // a file with no .!dev beside it counts as complete, so one that stays keeps its .!dev
                        if !seg.path.exists() {
                            let _ = fs::remove_file(dev_path(&seg.path));
                        }
                    }
                    if ctx.cancel.is_set() {
                        return true;
                    }
                    emit(serde_json::json!({
                        "ev": "ranged_failed", "kind": fail.kind, "status": fail.status, "message": fail.message,
                        "head": fail.head,
                    }));
                    if fail.permanent() || fail.fatal() {
                        report(seg.index, &fail);
                        return false;
                    }
                }
            }
        }
    }
    let got = match left {
        Some(left) => resume(&clients[0], &ctx, &seg, *left).await,
        None => whole(&clients[0], &ctx, &seg, first).await,
    };
    match got {
        Ok(Some(n)) => {
            emit(serde_json::json!({"ev": "file", "index": seg.index, "written": n}));
            true
        }
        Ok(None) => true,
        Err(fail) => {
            report(seg.index, &fail);
            false
        }
    }
}

/// The clients of the earlier jobs, with their connection pools, by the serialized job and proxy.
type Kept = HashMap<(String, Option<String>), Vec<Client>>;

/// Runs one job on the kept clients, building those it lacks; true when every file downloaded and nothing cancelled it.
async fn run_job(id: u64, job: Job, extra: Arc<AtomicUsize>, jar: &Arc<wreq::cookie::Jar>, kept: &mut Kept) -> bool {
    let (fan, adapts) = (job.fans(), job.adapts());
    let workers = job.workers.max(1);
    let ceiling = job.ceiling.unwrap_or(workers).max(workers);
    // one client, so one connection pool, per worker: a shared client puts every worker on one HTTP/2 connection
    let count = if adapts { ceiling } else { workers };
    // the jar of the clients holds only the cookies of this job, and those its responses set
    jar.clear();
    let mut anywhere = Vec::new();
    for (url, cookie) in &job.cookies {
        if url.is_empty() {
            anywhere.push(cookie.as_str());
        } else {
            jar.add(cookie.as_str(), url.as_str());
        }
    }
    let anywhere = (!anywhere.is_empty()).then(|| anywhere.join("; "));
    let key = serde_json::to_string(&job).unwrap_or_else(|e| fatal(format!("bad job: {e}")));
    let mut trust = None;
    // only the clients this job uses stay for the next one
    let mut earlier = std::mem::take(kept);
    // a client group per proxy; client_of names the group of each segment
    let mut groups: Vec<Vec<Client>> = Vec::new();
    let mut client_of = Vec::with_capacity(job.segments.len());
    let mut known: HashMap<Option<&str>, usize> = HashMap::new();
    for seg in &job.segments {
        let group = *known.entry(seg.proxy.as_deref()).or_insert_with(|| {
            let id = (key.clone(), seg.proxy.clone());
            let mut clients = earlier.remove(&id).unwrap_or_default();
            while clients.len() < count {
                let trust = trust.get_or_insert_with(|| load_trust(&job).unwrap_or_else(|m| fatal(m)));
                clients.push(build_client(&job, trust, jar, seg.proxy.as_deref()).unwrap_or_else(|m| fatal(m)));
            }
            groups.push(clients[..count].to_vec());
            kept.insert(id, clients);
            groups.len() - 1
        });
        client_of.push(group);
    }
    drop(known);
    let merger = match job.merge {
        Some(m) if job.segmented => match merge::Merger::start(m, &job.segments) {
            Some(merger) => Some(Arc::new(merger)),
            None => return false,
        },
        _ => None,
    };
    let grants = (job.grant > 0).then(|| Grants::new(job.grant));
    let ctx = Arc::new(Ctx {
        tuning: job.tuning,
        cancel: Flag::default(),
        bytes: AtomicU64::new(0),
        segmented: job.segmented,
        headers: job.headers,
        grants,
        set: wreq::cookie::Jar::default(),
        jar: jar.clone(),
        anywhere,
        prepared: job.prepared,
        max_redirects: job.max_redirects,
        mounts: job.mounts,
        errors: AtomicU32::new(0),
        limited: AtomicU32::new(0),
        ceiling,
        extra,
        h1: AtomicBool::new(false),
        heads: job.hooks.then(Heads::default),
        netrc: job.netrc,
        merge: merger.clone(),
    });
    {
        let mut current = CURRENT.lock().unwrap();
        if ENDED.load(Ordering::SeqCst) {
            ctx.cancel.set();
        }
        *current = Some((id, ctx.clone()));
    }

    let job_ctx = ctx.clone();
    let rated = ctx.clone();
    let ticker = tokio::spawn(async move {
        let (mut last_t, mut last_b) = (Instant::now(), 0u64);
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let b = rated.bytes.load(Ordering::Relaxed);
            let dt = last_t.elapsed().as_secs_f64();
            // a tick with no bytes still goes out: the parent checks its cancel on each line
            emit(serde_json::json!({"ev": "rate", "bps": (b - last_b) as f64 / dt}));
            (last_t, last_b) = (Instant::now(), b);
        }
    });

    let ok = if job.segmented {
        let ok = batch::run(ctx, groups, client_of, job.segments, workers, adapts, fan).await;
        match merger {
            Some(m) => tokio::task::spawn_blocking(move || m.finish()).await.unwrap_or(false) && ok,
            None => ok,
        }
    } else if let Some(seg) = job.segments.into_iter().next() {
        single(ctx, groups.swap_remove(client_of[0]), seg, job.ranged).await
    } else {
        true
    };
    ticker.abort();
    // no rate event of this job may follow its done event
    let _ = ticker.await;
    *CURRENT.lock().unwrap() = None;
    ok && !job_ctx.cancel.is_set()
}

#[tokio::main]
async fn main() {
    let _ = ON_END.set(end_running);
    const USAGE: &str =
        "usage: boltcutter [--protocol | --version | -V | --help | -h | decrypt], with JSON job lines (or one decrypt line) on stdin";
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(extra) = args.get(1) {
        eprintln!("unknown argument {extra}\n{USAGE}");
        std::process::exit(2);
    }
    match args.first().map(String::as_str) {
        None if std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
        None => {}
        Some("--protocol") => {
            println!("{PROTOCOL}");
            return;
        }
        Some("--version" | "-V") => {
            println!("boltcutter {} (job protocol {PROTOCOL})", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("--help" | "-h") => {
            println!(
                "boltcutter, the native downloader of unshackle: unshackle starts it and sends it the jobs\n{USAGE}"
            );
            return;
        }
        Some("decrypt") => std::process::exit(decrypt::main()),
        Some(other) => {
            eprintln!("unknown argument {other}\n{USAGE}");
            std::process::exit(2);
        }
    }
    let (send, mut jobs) = tokio::sync::mpsc::unbounded_channel::<(u64, Job, Arc<AtomicUsize>)>();
    std::thread::spawn(move || {
        // the share of the last job read: this thread reads the job line before any share line for it
        let mut share: Option<(u64, Arc<AtomicUsize>)> = None;
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let job = match serde_json::from_str::<Line>(&line) {
                Ok(Line { id, job: Some(job), .. }) => {
                    let extra = Arc::new(AtomicUsize::new(job.extra.unwrap_or(usize::MAX)));
                    share = Some((id, extra.clone()));
                    (id, job, extra)
                }
                Ok(Line { id, grant, extra, head, verdict, retry_after, .. })
                    if grant.is_some() || extra.is_some() || head.is_some() =>
                {
                    if let (Some(n), Some((_, to))) = (extra, share.as_ref().filter(|(job, _)| *job == id)) {
                        to.store(n, Ordering::Relaxed);
                    }
                    // a grant or a verdict for a job that has ended goes nowhere
                    if let Some((_, ctx)) = CURRENT.lock().unwrap().as_ref().filter(|(job, _)| *job == id) {
                        if let (Some(n), Some(grants)) = (grant, &ctx.grants) {
                            grants.give(n);
                        }
                        if let (Some(n), Some(heads)) = (head, &ctx.heads) {
                            let after = retry_after.as_deref().and_then(retry_after_secs);
                            heads.answer(n, verdict.unwrap_or_default(), after);
                        }
                    }
                    continue;
                }
                // a bad line fails at once: a running job would wait for its grant or verdict forever
                Ok(_) => fatal("bad job: a line with no job, grant, extra or head".to_owned()),
                Err(e) => fatal(format!("bad job: {e}")),
            };
            if send.send(job).is_err() {
                break;
            }
        }
        end();
    });
    let jar = Arc::new(wreq::cookie::Jar::default());
    let mut kept = Kept::new();
    while let Some((id, job, extra)) = jobs.recv().await {
        job.check().unwrap_or_else(|m| fatal(m));
        let ok = run_job(id, job, extra, &jar, &mut kept).await;
        emit(serde_json::json!({"ev": "done", "job": id, "ok": ok}));
        if ENDED.load(Ordering::SeqCst) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::{body, scratch, TUNING};
    use crate::parts::tests::{origin, version, Serve};
    use std::io::Write;

    fn job(extra: &str) -> Job {
        serde_json::from_str(&format!(r#"{{"workers":1,"tuning":{TUNING},"segments":[]{extra}}}"#)).unwrap()
    }

    #[tokio::test]
    async fn a_failed_part_leaves_the_bytes_before_it_to_the_sequential_download() {
        use std::io::Read;
        let body: Vec<u8> = (0..40).collect();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let (asked, sent) = (Arc::new(Mutex::new(Vec::new())), body.clone());
        let seen = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                let range = request.lines().find_map(|l| l.strip_prefix("range: bytes=")).unwrap_or("none").to_owned();
                seen.lock().unwrap().push(range.clone());
                let Some((start, end)) = range.split_once('-').filter(|_| range != "20-29") else {
                    let _ = stream.write_all(b"HTTP/1.1 500 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    continue;
                };
                let (start, end) = (start.parse::<usize>().unwrap(), end.parse().unwrap_or(39));
                let head = format!(
                    "HTTP/1.1 206 X\r\nContent-Range: bytes {start}-{end}/40\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    end - start + 1
                );
                let _ = stream.write_all(&[head.as_bytes(), &sent[start..=end]].concat());
            }
        });
        let mut ctx = fetch::tests::ctx();
        ctx.tuning.max_attempts = 1;
        ctx.tuning.range_parallel_min_size = 1;
        ctx.tuning.range_parallel_min_part_size = 10;
        ctx.tuning.range_parallel_part_size = 10;
        let dir = scratch("fallback");
        let path = dir.join("file");
        let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
        assert!(single(Arc::new(ctx), vec![fetch::tests::client()], seg, true).await);
        assert_eq!(*asked.lock().unwrap(), ["0-0", "0-9", "10-19", "20-29", "20-"]);
        assert_eq!(fs::read(&path).unwrap(), body);
        assert!(!dev_path(&path).exists());
    }

    /// The state of a job of one URL that splits a file into parts of 10 bytes.
    fn in_tens() -> Ctx {
        let mut ctx = Ctx { segmented: false, ..fetch::tests::ctx() };
        (ctx.tuning.max_attempts, ctx.tuning.retry_wait) = (2, 0.0);
        (ctx.tuning.range_parallel_min_size, ctx.tuning.range_parallel_min_part_size) = (1, 10);
        ctx.tuning.range_parallel_part_size = 10;
        ctx
    }

    /// Runs single() with one client on a file of 40 bytes, from an origin that answers by plan. Gives whether it went
    /// well, the file and the range start of each request.
    async fn forty(
        ctx: Ctx,
        ranged: bool,
        plan: impl Fn(Option<u64>, usize) -> Serve + Send + Sync + 'static,
    ) -> (bool, Option<Vec<u8>>, Vec<Option<u64>>) {
        let (port, starts) = origin(body(40), plan);
        let dir = scratch(&format!("forty-{port}"));
        let path = dir.join("file");
        let url = format!("http://127.0.0.1:{port}/file");
        let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
        let ok = single(Arc::new(ctx), vec![fetch::tests::client()], seg, ranged).await;
        let starts = starts.lock().unwrap().clone();
        (ok, fs::read(&path).ok(), starts)
    }

    /// The first answer is cut after 20 bytes and the next ones come from the same or another version of the file: a
    /// resume joins only the bytes of one version.
    #[tokio::test]
    async fn a_resume_that_gets_another_version_of_the_file_starts_over() {
        for (next, requests) in [
            (Serve::Fast, vec![None, Some(20)]),
            (Serve::Longer, vec![None, Some(20), None]),
            (Serve::Changed, vec![None, Some(20), None]),
        ] {
            let mut ctx = in_tens();
            ctx.tuning.max_attempts = 3;
            let plan = move |start: Option<u64>, nth| if (start, nth) == (None, 0) { Serve::Cut(20) } else { next };
            let (ok, file, starts) = forty(ctx, false, plan).await;
            assert!(ok, "{next:?}: {starts:?}");
            assert!(file.unwrap() == *version(&body(40), next), "{next:?}: wrong bytes");
            assert_eq!(starts, requests, "{next:?}");
        }
    }

    /// A file too small for parts, from a job that allows them: the answer to the first request is the file, with the
    /// total and the ETag that a resume must match. An answer that is not the whole file leaves it to one request with
    /// no range, also from a server that caps each request with a Range.
    #[tokio::test]
    async fn the_answer_to_the_first_request_of_a_small_file_is_the_file() {
        const ENCODED: &str = "206 X\r\nContent-Encoding: gzip\r\nContent-Range: bytes 0-39/40\r\nContent-Length: 40";
        for (first, next, asked) in [
            (Serve::Fast, Serve::Fast, vec![Some(0)]),
            (Serve::Raw("200 OK\r\nContent-Length: 40"), Serve::Fast, vec![Some(0)]),
            (Serve::Raw("200 OK"), Serve::Fast, vec![Some(0)]),
            (Serve::Cut(20), Serve::Fast, vec![Some(0), Some(20)]),
            (Serve::Cut(20), Serve::Longer, vec![Some(0), Some(20), None]),
            (Serve::Cut(20), Serve::Changed, vec![Some(0), Some(20), None]),
            (
                Serve::Raw("206 X\r\nContent-Range: bytes 0-14/40\r\nContent-Length: 15"),
                Serve::Fast,
                vec![Some(0), None],
            ),
            (Serve::Refuse(500), Serve::Fast, vec![Some(0), None]),
            (Serve::Refuse(416), Serve::Fast, vec![Some(0), None]),
            (Serve::Raw(ENCODED), Serve::Fast, vec![Some(0), None]),
            (Serve::Raw("206 X\r\nContent-Length: 40"), Serve::Fast, vec![Some(0), None]),
            (Serve::Raw("206 X\r\nContent-Range: bytes 0-39/*"), Serve::Fast, vec![Some(0), None]),
            (Serve::Raw("206 X\r\nContent-Range: bytes 5-39/40"), Serve::Fast, vec![Some(0), None]),
            (Serve::Raw("206 X\r\nContent-Range: bytes 0-40/40"), Serve::Fast, vec![Some(0), None]),
            (Serve::Raw("206 X\r\nContent-Range: bytes 0-49/50"), Serve::Fast, vec![Some(0), None]),
            (
                Serve::Raw("206 X\r\nContent-Range: bytes 0-29/40\r\nContent-Length: 40"),
                Serve::Fast,
                vec![Some(0), None],
            ),
        ] {
            let mut ctx = in_tens();
            (ctx.tuning.max_attempts, ctx.tuning.range_parallel_min_size) = (3, 41);
            let plan = move |start: Option<u64>, _| if start == Some(0) { first } else { next };
            let (ok, file, starts) = forty(ctx, true, plan).await;
            assert!(ok, "{first:?}, {next:?}: {starts:?}");
            assert!(file.unwrap() == *version(&body(40), next), "{first:?}, {next:?}: wrong bytes");
            assert_eq!(starts, asked, "{first:?}, {next:?}");
        }
    }

    /// A partial on disk asks for its rest and takes none of the first answer, and a job with a Range of its own sends
    /// that one alone.
    #[tokio::test]
    async fn a_partial_or_a_range_of_its_own_takes_no_byte_of_the_first_answer() {
        for (partial, range, want, asked) in
            [(10, None, 0..40, vec![Some(0), Some(10)]), (0, Some("bytes=20-29"), 20..30, vec![Some(20)])]
        {
            let (port, starts) = origin(body(40), |_, _| Serve::Fast);
            let dir = scratch(&format!("own-range-{partial}"));
            let path = dir.join("file");
            fs::write(dev_path(&path), &body(40)[..partial]).unwrap();
            let url = format!("http://127.0.0.1:{port}/file");
            let headers = range.iter().map(|r| ("Range".to_owned(), (*r).to_owned())).collect();
            let seg = Segment { index: 0, url, path: path.clone(), headers, proxy: None };
            let mut ctx = in_tens();
            (ctx.tuning.max_attempts, ctx.tuning.range_parallel_min_size) = (1, 41);
            assert!(single(Arc::new(ctx), vec![fetch::tests::client()], seg, true).await);
            assert!(fs::read(&path).unwrap() == body(40)[want], "{range:?}: wrong bytes");
            assert_eq!(*starts.lock().unwrap(), asked, "{range:?}");
        }
    }

    /// The smallest file that gets parts fills the range of the first request: that answer is dropped.
    #[tokio::test]
    async fn the_first_answer_of_a_file_as_large_as_its_range_starts_the_parts() {
        let mut ctx = in_tens();
        ctx.tuning.range_parallel_min_size = 40;
        let (ok, file, starts) = forty(ctx, true, |_, _| Serve::Fast).await;
        assert!(ok && file.unwrap() == *body(40), "{starts:?}");
        assert_eq!(starts, [Some(0), Some(0), Some(10), Some(20), Some(30)]);
    }

    /// Two servers of one host give the same file their own ETag, and each whole answer is cut: one restart, then the
    /// resume goes on.
    #[tokio::test]
    async fn a_file_with_two_etags_starts_over_only_once() {
        let mut ctx = in_tens();
        ctx.tuning.max_attempts = 4;
        let plan = |start: Option<u64>, _| if start.is_none() { Serve::Cut(20) } else { Serve::Retagged };
        let (ok, file, starts) = forty(ctx, false, plan).await;
        assert!(ok && file.unwrap() == *body(40), "{starts:?}");
        assert_eq!(starts, [None, Some(20), None, Some(20)]);
    }

    /// A server that goes from one version to the other on each request ends in a failure within the retry budget,
    /// also when each try gets enough bytes to earn new attempts.
    #[tokio::test]
    async fn a_file_that_changes_on_each_request_fails_within_the_retry_budget() {
        for (min_progress, requests) in [(u64::MAX, 5), (1, 8)] {
            let mut ctx = in_tens();
            (ctx.tuning.max_attempts, ctx.tuning.max_resumes) = (5, 2);
            ctx.tuning.min_resume_progress = min_progress;
            let plan = |start: Option<u64>, _| if start.is_none() { Serve::Cut(20) } else { Serve::Longer };
            let (ok, file, starts) = forty(ctx, false, plan).await;
            assert!(!ok && file.is_none(), "{starts:?}");
            assert_eq!(starts.len(), requests, "{starts:?}");
        }
    }

    /// The file changes on the server after its first two parts: the sequential download that follows them starts over
    /// and joins no bytes of the two versions.
    #[tokio::test]
    async fn a_file_that_changed_during_its_parts_downloads_again_whole() {
        for (failure, next) in [(Serve::Longer, Serve::Longer), (Serve::Refuse(500), Serve::Changed)] {
            let plan = move |start: Option<u64>, nth| match start {
                Some(20) if nth < 2 => failure,
                Some(start) if start < 20 => Serve::Fast,
                _ => next,
            };
            let (ok, file, starts) = forty(in_tens(), true, plan).await;
            assert!(ok, "{next:?}: {starts:?}");
            assert!(file.unwrap() == *version(&body(40), next), "{next:?}: wrong bytes");
            assert_eq!(starts, [Some(0), Some(0), Some(10), Some(20), Some(20), Some(20), None], "{next:?}");
        }
    }

    /// A part cut after 5 of its bytes leaves them to the sequential download too, through each kind of writer.
    #[tokio::test]
    async fn a_part_cut_short_leaves_its_bytes_to_the_sequential_download() {
        for shared in [1, usize::MAX] {
            let mut ctx = in_tens();
            ctx.tuning.shared_writer_min_runners = shared;
            let plan = |start: Option<u64>, nth| match start {
                Some(10) => Serve::Cut(5),
                Some(15) if nth == 0 => Serve::Refuse(500),
                _ => Serve::Fast,
            };
            let (ok, file, starts) = forty(ctx, true, plan).await;
            assert!(ok && file.unwrap() == *body(40), "{starts:?}");
            assert_eq!(starts, [Some(0), Some(0), Some(10), Some(15), Some(15)]);
        }
    }

    /// A failure that a retry would repeat ends the file: no sequential download follows the parts, and the partial
    /// stays for the next run. The same holds for the request that asks for the size.
    #[tokio::test]
    async fn a_fatal_failure_of_the_size_request_or_a_part_starts_no_sequential_download() {
        for (verdicts, partial) in [(vec!["stop"], None), (vec!["go", "go", "stop"], Some(body(40)[..10].to_vec()))] {
            let ctx = Arc::new(Ctx { heads: Some(Heads::default()), ..in_tens() });
            let (port, starts) = origin(body(40), |_, _| Serve::Fast);
            let dir = scratch("fatal");
            let path = dir.join("file");
            let url = format!("http://127.0.0.1:{port}/file");
            let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
            let done = tokio::spawn(single(ctx.clone(), vec![fetch::tests::client()], seg, true));
            for verdict in &verdicts {
                fetch::tests::answer(&ctx, verdict).await;
            }
            let ended = tokio::time::timeout(Duration::from_secs(5), done).await;
            assert!(!ended.expect("another request waits for its verdict").unwrap());
            assert_eq!(starts.lock().unwrap().len(), verdicts.len());
            assert!(!path.exists());
            assert_eq!(fs::read(dev_path(&path)).ok(), partial);
        }
    }

    /// One part of a single URL falls to a crawl after 256 KiB: an idle runner races the rest of it on another
    /// connection, and no byte counts twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_crawling_part_of_one_url_is_raced_on_another_connection() {
        let (size, part) = (4usize << 20, 1u64 << 20);
        let data = body(size);
        let (port, starts) = origin(data.clone(), move |start, nth| {
            if start == Some(2 * part) && nth == 0 {
                Serve::Crawl(256 << 10)
            } else {
                Serve::Fast
            }
        });
        let mut ctx = fetch::tests::ctx();
        ctx.segmented = false;
        (ctx.tuning.range_parallel_min_size, ctx.tuning.range_parallel_min_part_size) = (1, part);
        ctx.tuning.range_parallel_part_size = part;
        ctx.tuning.shared_writer_min_runners = 1;
        let ctx = Arc::new(ctx);
        let dir = scratch("crawl-one");
        let path = dir.join("file");
        let seg = Segment {
            index: 0,
            url: format!("http://127.0.0.1:{port}/file"),
            path: path.clone(),
            headers: Vec::new(),
            proxy: None,
        };
        let clients = vec![fetch::tests::client(); 4];
        let done = tokio::time::timeout(Duration::from_secs(8), single(ctx.clone(), clients, seg, true)).await;
        assert!(done.is_ok_and(|ok| ok), "the crawling part held the file: {:?}", starts.lock().unwrap());
        assert!(fs::read(&path).unwrap() == *data, "wrong bytes");
        assert_eq!(ctx.bytes.load(Ordering::Relaxed), size as u64);
    }

    /// The first request of a single URL, which asks for its size, gets no answer at all: a second one goes out after
    /// HEDGE_MIN_WAIT on another connection, and the parts follow, or its answer is the file. A server slow to answer
    /// gets no second one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_size_request_with_no_answer_gets_a_second_one() {
        for (hung, late, min, requests) in [(true, false, 1, 6), (false, true, 1, 5), (true, false, u64::MAX, 2)] {
            let (size, part) = (4usize << 20, 1u64 << 20);
            let data = body(size);
            let (port, starts) = origin(data.clone(), move |start, nth| match start {
                Some(0) if hung && nth == 0 => Serve::Hang,
                _ if late => Serve::Late,
                _ => Serve::Fast,
            });
            let mut ctx = fetch::tests::ctx();
            ctx.segmented = false;
            (ctx.tuning.range_parallel_min_size, ctx.tuning.range_parallel_min_part_size) = (min, part);
            ctx.tuning.range_parallel_part_size = part;
            if hung {
                ctx.tuning.hedge_min_wait = 1.0;
            }
            let dir = scratch("hung-size");
            let path = dir.join("file");
            let url = format!("http://127.0.0.1:{port}/file");
            let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
            let (clients, began) = (vec![fetch::tests::client(); 4], Instant::now());
            let done = tokio::time::timeout(Duration::from_secs(8), single(Arc::new(ctx), clients, seg, true)).await;
            assert!(done.is_ok_and(|ok| ok), "{:?}", starts.lock().unwrap());
            assert!(fs::read(&path).unwrap() == *data, "wrong bytes");
            let asked = starts.lock().unwrap().clone();
            assert_eq!(asked.len(), requests, "{asked:?}");
            assert!(asked.iter().all(Option::is_some), "a download with no ranges: {asked:?}");
            assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        }
    }

    #[test]
    fn a_job_serializes_only_what_its_clients_are_built_from() {
        let client_key = |job: &Job| serde_json::to_string(job).unwrap();
        let key = client_key(&job(""));
        let per_job = r#","headers":[["X-Id","1"]],"cookies":[["","a=1"]],"grant":100,"segmented":true,"ranged":true"#;
        assert_eq!(client_key(&job(per_job)), key);
        for setting in [r#","http1_only":true"#, r#","verify":false"#, r#","timeout":5"#, r#","prepared":true"#] {
            assert_ne!(client_key(&job(setting)), key, "{setting}");
        }
    }

    #[test]
    fn only_a_default_worker_count_without_a_speed_limit_or_hooks_fans_out() {
        assert!(job(r#","default_workers":true"#).fans());
        for extra in ["", r#","default_workers":true,"grant":1"#, r#","default_workers":true,"hooks":true"#] {
            assert!(!job(extra).fans(), "{extra}");
        }
    }

    #[test]
    fn a_time_value_that_would_panic_is_refused() {
        assert!(job("").check().is_ok());
        assert!(job(r#","timeout":null"#).check().is_ok());
        for (extra, name) in [(r#","timeout":-1"#, "timeout"), (r#","timeout":1e300"#, "timeout")] {
            let message = job(extra).check().unwrap_err();
            assert!(message.starts_with(&format!("bad job: {name} is ")), "{message}");
        }
        let mut nan = job("");
        nan.tuning.read_timeout = f64::NAN;
        assert_eq!(nan.check().unwrap_err(), "bad job: read_timeout is NaN, not 0 to 1000000000 seconds");
    }

    #[test]
    fn a_ca_folder_reads_only_the_hashed_certificate_files() {
        let dir = scratch("cafolder");
        assert!(ca_folder(&dir).unwrap_err().starts_with("no hashed certificate files"));
        fs::write(dir.join("readme.txt"), b"not a cert").unwrap();
        fs::write(dir.join("0a1b2c3d.r0"), b"a crl").unwrap();
        fs::write(dir.join("0A1B2C3E.0"), b"upper case").unwrap();
        fs::write(dir.join("0a1b2c3d4.0"), b"nine digits").unwrap();
        // written in reverse, so a folder read in its own order shows
        for i in (0..10).rev() {
            fs::write(dir.join(format!("0a1b2c3d.{i}")), format!("{i}")).unwrap();
        }
        assert_eq!(ca_folder(&dir).unwrap(), b"0\n1\n2\n3\n4\n5\n6\n7\n8\n9\n");
    }

    #[test]
    fn a_job_with_a_field_this_binary_does_not_know_is_refused() {
        let line = |job: &str| {
            serde_json::from_str::<Line>(&format!(r#"{{"id":1,"job":{job}}}"#)).err().map(|e| e.to_string())
        };
        let json = |extra: &str, tuning: &str, segments: &str| {
            format!(r#"{{"workers":1,"tuning":{tuning},"segments":[{segments}]{extra}}}"#)
        };
        assert_eq!(line(&json("", TUNING, "")), None);
        let more = TUNING.replacen('{', r#"{"new":1,"#, 1);
        for bad in [
            json(r#","new":1"#, TUNING, ""),
            json("", &more, ""),
            json("", TUNING, r#"{"index":0,"url":"u","path":"p","new":1}"#),
        ] {
            assert!(line(&bad).is_some_and(|e| e.starts_with("unknown field `new`")), "{bad}");
        }
        assert!(serde_json::from_str::<Line>(r#"{"id":1,"grant":1,"new":1}"#).is_err());
        assert_eq!(serde_json::from_str::<Line>(r#"{"id":1,"extra":3}"#).unwrap().extra, Some(3));
        assert!(line(&json(r#","ceiling":64,"extra":48"#, TUNING, "")).is_none());
    }

    #[test]
    fn job_reads_the_http_version() {
        let any = job("");
        assert!(!any.http1_only && !any.http2_only);
        let h1 = job(r#","http1_only":true"#);
        assert!(h1.http1_only && !h1.http2_only);
        assert!(build_client(&h1, &Trust::default(), &Arc::default(), None).is_ok());
    }

    #[test]
    fn an_unverified_session_has_no_security_level() {
        let jar = Arc::default();
        let verified = job(r#","level":2,"ciphers":[["DEFAULT",1,null]]"#);
        let levels = |job: &Job| -> Vec<u8> {
            let trust = load_trust(job).unwrap();
            build_client(job, &trust, &jar, None).unwrap().routes.iter().map(|r| r.level).collect()
        };
        assert_eq!(levels(&verified), [2, 1]);
        assert_eq!(levels(&job(r#","level":2,"verify":false,"ciphers":[["DEFAULT",1,null]]"#)), [0, 0]);
    }
}
