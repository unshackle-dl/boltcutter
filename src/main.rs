//! boltcutter: download a segment list outside the Python process.
//!
//! Reads JSON job lines from stdin, one job after another, and writes JSON-line events to stdout; the events of a job
//! end with a done event that names it. The clients, and so their connection pools, stay for the next job. End of
//! stdin, or a stdout write that fails, cancels the running job and ends the process, so the helper never outlives its
//! parent. clients.rs holds the job and builds its clients. batch.rs runs a segment batch at the worker count of
//! controller.rs, fetch.rs downloads one file, parts.rs the ranged parts of one file, and request.rs sends each
//! request; job.rs holds what the modules share, part_file.rs the pre-sized file of the parts and mapped.rs the
//! mappings of files.

mod batch;
mod cenc;
mod clients;
mod controller;
mod decrypt;
mod dns;
mod fetch;
mod job;
mod mapped;
mod merge;
mod part_file;
mod parts;
mod ranges;
mod request;

use clients::{build_client, load_trust, Job};
use fetch::{probe, rename, resume, retry_after_secs, whole, Partial, Probe};
use job::{dev_path, emit, end, fatal, file_event, lock, report, Fail, Flag, Grants, Segment, ENDED, ON_END};
use part_file::Parts;
use parts::{split_ranges, PartFail};
use request::{Client, Ctx, Heads};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The running job and its id, which a grant line names.
static CURRENT: Mutex<Option<(u64, Arc<Ctx>)>> = Mutex::new(None);

/// Sets ENDED and cancels the running job under the lock that run_job takes to name its job, so no job misses both.
fn end_running() {
    let current = lock(&CURRENT);
    ENDED.store(true, Ordering::SeqCst);
    if let Some((_, ctx)) = current.as_ref() {
        ctx.cancel.set();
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

/// Pre-size the save path beside an empty .!dev control file, then download the parts into their offsets, one client
/// each. True when every part arrived, false on a cancel. The error is the first part failure, with what the parts leave
/// to a sequential download.
async fn ranged(
    ctx: Arc<Ctx>,
    clients: Vec<Client>,
    seg: Arc<Segment>,
    size: u64,
    workers: usize,
) -> Result<bool, (Fail, Option<Box<Partial>>)> {
    let t = &ctx.tuning;
    let save = &seg.path;
    if let Some(parent) = save.parent() {
        fs::create_dir_all(parent).map_err(|e| (Fail::file(e, parent), None))?;
    }
    let control = dev_path(save);
    fs::write(&control, b"").map_err(|e| (Fail::file(e, &control), None))?;
    let target = t.range_parallel_part_size.min(t.range_parallel_min_part_size.max(size.div_ceil(workers as u64)));
    let mut ranges = split_ranges(size, None, target);
    if ranges.len() > workers {
        // a last round with fewer parts would leave connections idle
        let count = ranges.len().next_multiple_of(workers);
        ranges = split_ranges(size, Some(count as u64), 1);
    }
    let (runners, count) = (clients.len().min(ranges.len()), ranges.len());
    let parts = Parts::create(save.clone(), size, ranges, runners, t).map_err(|fail| (fail, None))?;
    let parts = Arc::new(parts);
    parts.gate.send_replace(workers);
    emit(serde_json::json!({"ev": "total", "n": size, "parts": count}));
    let tasks: Vec<_> = clients
        .into_iter()
        .take(runners)
        .enumerate()
        .map(|(k, client)| {
            let (ctx, seg, parts) = (ctx.clone(), seg.clone(), parts.clone());
            tokio::spawn(async move { parts.run(k, &client, &ctx, &seg, true).await })
        })
        .collect();
    let ends = async {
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
        first
    };
    let first = tokio::select! {
        first = ends => first,
        () = parts.steer(&ctx, workers, runners), if runners > workers => None,
    };
    let Some(fail) = first else { return Ok(!ctx.cancel.is_set()) };
    let partial = Partial { bytes: parts.whole(), total: size, etag: parts.etag.get().cloned().flatten() };
    Err((fail, Some(Box::new(partial))))
}

/// Makes the first n bytes of a ranged download the .!dev partial that a sequential download resumes; true when it did.
async fn keep(save: &std::path::Path, n: u64) -> bool {
    let cut = fs::OpenOptions::new().write(true).open(save).and_then(|file| file.set_len(n));
    cut.is_ok() && rename(save, &dev_path(save)).await.is_ok()
}

/// The job protocol version; helper.py runs `boltcutter --protocol` and uses only a binary that answers its own.
const PROTOCOL: u32 = 9;

/// One URL: ranged parts when the job allows them, else one sequential download. A failed ranged download goes on as a
/// sequential one, from the first gap.
async fn single(ctx: Arc<Ctx>, clients: Vec<Client>, seg: Segment, ranged_ok: bool, workers: usize) -> bool {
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
            match ranged(ctx.clone(), clients.clone(), seg.clone(), size, workers).await {
                // a cancel leaves the hole-filled file beside its control file, which the next run starts over
                Ok(done) => {
                    if done {
                        let _ = fs::remove_file(dev_path(&seg.path));
                        file_event(seg.index, size);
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
            file_event(seg.index, n);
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
    let (fan, adapts, spread) = (job.fans(), job.adapts(), job.spread());
    let workers = job.workers.max(1);
    let ceiling = job.ceiling.unwrap_or(workers).max(workers);
    // one client, so one connection pool, per connection: a shared client puts every worker on one HTTP/2 connection
    let count = match (adapts, fan) {
        (true, _) => ceiling,
        (_, true) if !spread => ceiling.min(workers * job.tuning.fan_max_h1.max(1)),
        _ => workers,
    };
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
                // over HTTP/1 a client above the workers runs one request at a time, so the connection of a dial that lost
                // to the pool closes; one of the first clients may run several, and keeps their connections
                let idle = if clients.len() < workers { usize::MAX } else { 1 };
                let trust = trust.get_or_insert_with(|| load_trust(&job).unwrap_or_else(|m| fatal(m)));
                clients.push(build_client(&job, trust, jar, seg.proxy.as_deref(), idle).unwrap_or_else(|m| fatal(m)));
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
        repeated: AtomicBool::new(false),
        ceiling,
        extra,
        h1: AtomicBool::new(false),
        host: OnceLock::new(),
        spread: AtomicBool::new(spread),
        heads: job.hooks.then(Heads::default),
        netrc: job.netrc,
        merge: merger.clone(),
    });
    {
        let mut current = lock(&CURRENT);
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
        single(ctx, groups.swap_remove(client_of[0]), seg, job.ranged, workers).await
    } else {
        true
    };
    ticker.abort();
    // no rate event of this job may follow its done event
    let _ = ticker.await;
    *lock(&CURRENT) = None;
    ok && !job_ctx.cancel.is_set()
}

/// glibc keeps the freed segment buffers in an arena per thread, so a process grew by hundreds of MB from job to job. Two
/// arenas would hold less and slow the threads down. The limit counts only for threads that start after it, so it comes
/// before the runtime.
fn main() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: no other thread runs yet
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 4)
    };
    run();
}

/// Raises the soft limit of open files: a batch from several hosts holds hundreds of connections, and macOS starts a
/// process with a limit of 256.
#[cfg(unix)]
fn raise_file_limit() {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls get a valid rlimit that lives through them
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            // macOS takes no soft limit above 10240, also when the hard limit is unlimited
            limit.rlim_cur = limit.rlim_cur.max(limit.rlim_max.min(10240));
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

#[tokio::main]
async fn run() {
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
    #[cfg(unix)]
    raise_file_limit();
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
                    if let Some((_, ctx)) = lock(&CURRENT).as_ref().filter(|(job, _)| *job == id) {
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
        assert!(single(Arc::new(ctx), vec![fetch::tests::client()], seg, true, 1).await);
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

    /// forty_on() with one client.
    async fn forty(
        ctx: Ctx,
        ranged: bool,
        plan: impl Fn(Option<u64>, usize) -> Serve + Send + Sync + 'static,
    ) -> (bool, Option<Vec<u8>>, Vec<Option<u64>>) {
        forty_on(1, ctx, ranged, plan).await
    }

    /// Runs single() with that many clients on a file of 40 bytes, from an origin that answers by plan. Gives whether it
    /// went well, the file and the range start of each request.
    async fn forty_on(
        clients: usize,
        ctx: Ctx,
        ranged: bool,
        plan: impl Fn(Option<u64>, usize) -> Serve + Send + Sync + 'static,
    ) -> (bool, Option<Vec<u8>>, Vec<Option<u64>>) {
        let (port, starts) = origin(body(40), plan);
        let dir = scratch(&format!("forty-{port}"));
        let path = dir.join("file");
        let url = format!("http://127.0.0.1:{port}/file");
        let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
        let ok = single(Arc::new(ctx), vec![fetch::tests::client(); clients], seg, ranged, clients).await;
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
            (Serve::Close, Serve::Fast, vec![Some(0), None]),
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
            assert!(single(Arc::new(ctx), vec![fetch::tests::client()], seg, true, 1).await);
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

    /// A file large enough for parts gets them when its first request fails, or that and the one with no Range after
    /// it. Only the second failure waits, for Retry-After.
    #[tokio::test]
    async fn a_failed_first_request_goes_out_again_and_the_parts_follow() {
        const LIMITED: Serve = Serve::Raw("429 X\r\nRetry-After: 1\r\nContent-Length: 40");
        for (failure, both) in [
            (Serve::Close, false),
            (Serve::Close, true),
            (Serve::Refuse(503), false),
            (Serve::Refuse(503), true),
            (Serve::Refuse(408), false),
            (LIMITED, false),
            (LIMITED, true),
        ] {
            let plan = move |start: Option<u64>, nth| match start {
                Some(0) if nth == 0 => failure,
                None if both => failure,
                _ => Serve::Fast,
            };
            let began = Instant::now();
            let (ok, file, starts) = forty(in_tens(), true, plan).await;
            assert!(ok && file.unwrap() == *body(40), "{failure:?}: {starts:?}");
            assert_eq!(starts[..3], [Some(0), None, Some(0)], "{failure:?}");
            assert_eq!(starts[3..], [Some(0), Some(10), Some(20), Some(30)], "{failure:?}");
            let waited = began.elapsed() >= Duration::from_secs(1);
            assert_eq!(waited, failure == LIMITED && both, "{failure:?}, {both}: {:?}", began.elapsed());
        }
    }

    /// A server that fails each request with a Range gets no parts: a file large enough for them is the answer to the
    /// one request with no Range, with no wait. A request that hung sent its second one, and a 404 is not repeated.
    #[tokio::test]
    async fn a_server_that_fails_every_range_sends_the_file_whole() {
        const LIMITED: Serve = Serve::Raw("429 X\r\nRetry-After: 600\r\nContent-Length: 40");
        for (failure, asked) in [
            (Serve::Refuse(503), vec![Some(0), None, Some(0)]),
            (Serve::Refuse(404), vec![Some(0), None]),
            (Serve::Close, vec![Some(0), None, Some(0)]),
            (LIMITED, vec![Some(0), None, Some(0)]),
            (Serve::Hang, vec![Some(0), Some(0), None, Some(0), Some(0)]),
        ] {
            let mut ctx = in_tens();
            (ctx.tuning.retry_wait, ctx.tuning.max_backoff) = (600.0, 600.0);
            if failure == Serve::Hang {
                (ctx.tuning.hedge_min_wait, ctx.tuning.connect_timeout, ctx.tuning.read_timeout) = (0.2, 0.3, 0.3);
            }
            let plan = move |start: Option<u64>, _| if start.is_some() { failure } else { Serve::Fast };
            let got = tokio::time::timeout(Duration::from_secs(20), forty(ctx, true, plan)).await;
            let (ok, file, starts) = got.unwrap_or_else(|_| panic!("{failure:?}: a wait"));
            assert!(ok && file.unwrap() == *body(40), "{failure:?}: {starts:?}");
            assert_eq!(starts, asked, "{failure:?}");
        }
    }

    /// A server that fails every request: one repeat with a Range before the tries with none, but not for a job of one
    /// attempt or after a request that hung.
    #[tokio::test]
    async fn a_server_that_fails_every_request_gets_one_more_range_at_most() {
        for (failure, attempts, asked) in [
            (Serve::Refuse(503), 2, vec![Some(0), None, Some(0), None, None]),
            (Serve::Refuse(503), 1, vec![Some(0), None, None]),
            (Serve::Hang, 1, vec![Some(0), Some(0), None, None]),
            (Serve::Hang, 2, vec![Some(0), Some(0), None, None, None]),
        ] {
            let mut ctx = in_tens();
            ctx.tuning.max_attempts = attempts;
            if failure == Serve::Hang {
                (ctx.tuning.hedge_min_wait, ctx.tuning.connect_timeout, ctx.tuning.read_timeout) = (0.2, 0.3, 0.3);
            }
            let (ok, file, starts) = forty(ctx, true, move |_, _| failure).await;
            assert!(!ok && file.is_none(), "{failure:?}: {starts:?}");
            assert_eq!(starts, asked, "{failure:?}, {attempts} attempts");
        }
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

    /// A server caps the length of each range: the rest of a part is a new request, not a failure. One cut before the
    /// end it named fails, and so does a range below the smallest request, whose requests would never end when empty.
    #[tokio::test]
    async fn a_part_goes_on_after_a_capped_range_and_fails_after_a_cut_or_tiny_one() {
        let starts = |list: &[u64]| list.iter().copied().map(Some).collect::<Vec<_>>();
        for (at, answer, times, attempts, asked) in [
            (0..40, Serve::Capped(4, 4), usize::MAX, 1, starts(&[0, 0, 4, 8, 10, 14, 18, 20, 24, 28, 30, 34, 38])),
            (10..11, Serve::Capped(4, 2), 1, 1, starts(&[0, 0, 10, 12])),
            (0..6, Serve::Capped(3, 3), usize::MAX, 2, starts(&[0, 0, 3, 6])),
            (10..11, Serve::Capped(0, 0), 2, 2, starts(&[0, 0, 10, 10, 10])),
        ] {
            let mut ctx = in_tens();
            (ctx.tuning.max_attempts, ctx.tuning.min_request_chunk) = (attempts, 4);
            let plan = move |start: Option<u64>, nth| match start {
                Some(s) if at.contains(&s) && nth < times => answer,
                _ => Serve::Fast,
            };
            let (ok, file, starts) = forty(ctx, true, plan).await;
            assert!(ok && file.unwrap() == *body(40), "{answer:?}: {starts:?}");
            assert_eq!(starts, asked, "{answer:?}");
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
            let done = tokio::spawn(single(ctx.clone(), vec![fetch::tests::client()], seg, true, 1));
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
        let done = tokio::time::timeout(Duration::from_secs(8), single(ctx.clone(), clients, seg, true, 4)).await;
        assert!(done.is_ok_and(|ok| ok), "the crawling part held the file: {:?}", starts.lock().unwrap());
        assert!(fs::read(&path).unwrap() == *data, "wrong bytes");
        assert_eq!(ctx.bytes.load(Ordering::Relaxed), size as u64);
    }

    /// A file of 4 parts on 3 connections gets 6 parts, so that its last round has work for each connection.
    #[tokio::test]
    async fn the_last_round_of_parts_has_one_for_each_connection() {
        let (ok, file, mut starts) = forty_on(3, in_tens(), true, |_, _| Serve::Fast).await;
        assert!(ok && file.unwrap() == *body(40), "{starts:?}");
        let mut asked = starts.split_off(1);
        asked.sort_unstable();
        assert_eq!(asked, [0, 7, 14, 21, 28, 35].map(Some));
    }

    /// The parts of a file start on the workers and climb past them while more connections are faster, but only up to
    /// the share of the run budget. The bytes asked for and not yet received give the parts that run at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_parts_of_a_file_climb_above_the_workers_up_to_the_share_of_the_budget() {
        for (extra, climbs) in [(6, true), (0, false)] {
            let (size, part) = (16usize << 20, 512u64 << 10);
            let data = body(size);
            let mut ctx = Ctx { segmented: false, ..fetch::tests::ctx() };
            (ctx.tuning.range_parallel_min_size, ctx.tuning.range_parallel_min_part_size) = (1, part);
            (ctx.tuning.range_parallel_part_size, ctx.tuning.adaptive_tick) = (part, 0.2);
            // no race on a slow machine, whose request would count as one more part
            ctx.tuning.hedge_stall_wait = 60.0;
            ctx.extra = Arc::new(AtomicUsize::new(extra));
            let ctx = Arc::new(ctx);
            let (most, asked) = (Arc::new(AtomicU64::new(0)), AtomicU64::new(0));
            let (peak, seen) = (most.clone(), ctx.clone());
            let (port, starts) = origin(data.clone(), move |start, nth| {
                if (start, nth) != (Some(0), 0) {
                    let asked = asked.fetch_add(part, Ordering::SeqCst) + part;
                    peak.fetch_max((asked - seen.bytes.load(Ordering::SeqCst)).div_ceil(part), Ordering::SeqCst);
                }
                Serve::Slow
            });
            let dir = scratch(&format!("climb-one-{extra}"));
            let path = dir.join("file");
            let url = format!("http://127.0.0.1:{port}/file");
            let seg = Segment { index: 0, url, path: path.clone(), headers: Vec::new(), proxy: None };
            let clients = vec![fetch::tests::client(); 8];
            let done = tokio::time::timeout(Duration::from_secs(20), single(ctx.clone(), clients, seg, true, 2)).await;
            assert!(done.is_ok_and(|ok| ok), "{:?}", starts.lock().unwrap());
            assert!(fs::read(&path).unwrap() == *data, "wrong bytes");
            let most = most.load(Ordering::SeqCst);
            assert_eq!(most > 2, climbs, "{most} parts at once with a share of {extra}");
        }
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
            let done = tokio::time::timeout(Duration::from_secs(8), single(Arc::new(ctx), clients, seg, true, 4)).await;
            assert!(done.is_ok_and(|ok| ok), "{:?}", starts.lock().unwrap());
            assert!(fs::read(&path).unwrap() == *data, "wrong bytes");
            let asked = starts.lock().unwrap().clone();
            assert_eq!(asked.len(), requests, "{asked:?}");
            assert!(asked.iter().all(Option::is_some), "a download with no ranges: {asked:?}");
            assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        }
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
}
