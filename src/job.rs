//! What the modules share: the event writer and the end of the process, the tuning and segments of a job, a failed try,
//! the error and file events of a segment, what stops a download, the byte grants, and a few small helpers.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

/// Set when stdin ends or a write to stdout fails: the parent is done with this process, which ends after its job.
pub static ENDED: AtomicBool = AtomicBool::new(false);

/// What end() runs, set once by main.rs, which holds the running job.
pub static ON_END: OnceLock<fn()> = OnceLock::new();

/// The parent is done with this process: cancel the running job.
pub fn end() {
    match ON_END.get() {
        Some(end_running) => end_running(),
        None => ENDED.store(true, Ordering::SeqCst),
    }
}

pub fn emit(v: serde_json::Value) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{v}").and_then(|()| out.flush()).is_err() {
        drop(out);
        end();
    }
}

pub fn fatal(message: String) -> ! {
    emit(serde_json::json!({"ev": "fatal", "message": message}));
    std::process::exit(2);
}

/// The constants of requests.py, sent by helper.tuning() so that Python stays their one source.
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Tuning {
    pub max_attempts: u32,
    pub outage_attempts: u32,
    pub retry_wait: f64,
    pub max_backoff: f64,
    pub max_resumes: u32,
    pub min_resume_progress: u64,
    pub request_chunk_size: u64,
    pub min_request_chunk: u64,
    pub connect_timeout: f64,
    pub read_timeout: f64,
    pub progress_window: f64,
    pub range_parallel_min_size: u64,
    pub range_parallel_min_part_size: u64,
    pub range_parallel_part_size: u64,
    /// Not read: probe() drains no body, but each job of this protocol has the field.
    pub probe_drain_limit: u64,
    pub hedge_factor: f64,
    pub hedge_min_wait: f64,
    /// The hedge wait of a segment that got no byte for this long.
    pub hedge_stall_wait: f64,
    /// Segments queued per worker of the target, submission_window(1).
    pub submission_window: usize,
    /// The adaptive worker count: seconds per decision, the fewest workers, which only a 429 reaches, the failures in
    /// one tick that undo the last step or halve the count, down to the start at most, the gain that pays for a step,
    /// and the first wait between probes.
    pub adaptive_tick: f64,
    pub adaptive_min: usize,
    pub adaptive_error_burst: u32,
    pub adaptive_gain: f64,
    pub adaptive_wait: f64,
    pub tail_boost_max_per_cycle: usize,
    pub tail_boost_min_segment_size: u64,
    pub tail_boost_part_size: u64,
    /// The bytes in flight per worker that the fan-out of small segments aims for.
    pub fan_bytes: u64,
    /// The most requests in flight per worker on HTTP/2, where they share its connection.
    pub fan_max_h2: usize,
    /// The most requests in flight per worker on HTTP/1, where each takes a connection.
    pub fan_max_h1: usize,
    /// From this many runners, the ranged parts of one file write through one shared writer on Linux, not a handle each.
    pub shared_writer_min_runners: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub index: usize,
    pub url: String,
    pub path: PathBuf,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub proxy: Option<String>,
}

/// One failed try.
#[derive(Default)]
pub struct Fail {
    pub message: String,
    pub kind: &'static str,
    pub status: Option<u16>,
    pub retry_after: Option<f64>,
    pub errno: Option<i32>,
    pub note: Option<String>,
    /// The head event whose response hook failed this try.
    pub head: Option<u64>,
    /// The tries in a row that failed when the runner of a part gave it back after this one, else 0.
    pub given_back: u32,
}

impl Fail {
    pub fn io(message: impl Into<String>) -> Self {
        Fail { message: message.into(), kind: "io", ..Default::default() }
    }

    pub fn outage(&self) -> bool {
        self.kind == "outage"
    }

    /// A client error that no retry can fix; 408 and 429 are transient.
    pub fn permanent(&self) -> bool {
        matches!(self.status, Some(s) if (400..500).contains(&s) && s != 408 && s != 429)
    }

    /// A failure that every retry would repeat: a full disk, response hooks that need what boltcutter cannot give, or a
    /// header value that the HTTP session cannot encode.
    pub fn fatal(&self) -> bool {
        matches!(self.kind, "disk" | "hook_stop" | "header")
    }

    /// An OSError of one file; the message names it, as Python's does.
    pub fn file(e: std::io::Error, path: &Path) -> Self {
        use std::io::ErrorKind::{QuotaExceeded, ReadOnlyFilesystem, StorageFull};
        let disk = matches!(e.kind(), StorageFull | QuotaExceeded | ReadOnlyFilesystem);
        Fail {
            message: format!("{e}: '{}'", path.display()),
            kind: if disk { "disk" } else { "io" },
            errno: if disk { e.raw_os_error() } else { None },
            ..Default::default()
        }
    }

    /// A failed write of a body to dest: an encoded body that does not decode is no file error.
    pub fn write(e: std::io::Error, dest: &Path, encoded: bool) -> Self {
        if encoded && e.raw_os_error().is_none() {
            Fail::io(format!("cannot decode the body: {e}"))
        } else {
            Fail::file(e, dest)
        }
    }
}

/// The error event of a segment that gave up.
pub fn report(index: usize, fail: &Fail) {
    emit(serde_json::json!({
        "ev": "error", "index": index, "kind": fail.kind, "message": fail.message,
        "status": fail.status, "errno": fail.errno, "note": fail.note, "head": fail.head,
    }));
}

/// The retry event of a failed try of file, with the try number and the limit of its kind of failure, and the failures
/// and resumes of the file so far.
pub fn retry_event(
    index: usize,
    file: &Path,
    resume: bool,
    fail: &Fail,
    delay: f64,
    [tries, limit, failures, resumes]: [u32; 4],
) {
    emit(serde_json::json!({
        "ev": "retry", "index": index, "file": file.file_name().map(|n| n.to_string_lossy()),
        "action": if resume { "resume" } else { "retry" }, "kind": fail.kind, "status": fail.status,
        "message": fail.message, "tries": tries, "limit": limit, "delay": delay, "failures": failures,
        "resumes": resumes, "head": fail.head,
    }));
}

/// The file event of a finished segment.
pub fn file_event(index: usize, written: u64) {
    emit(serde_json::json!({"ev": "file", "index": index, "written": written}));
}

pub fn dev_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".!dev");
    path.with_file_name(name)
}

pub fn file_len(p: &Path) -> u64 {
    fs::metadata(p).map_or(0, |m| m.len())
}

/// The guard of m, also of a poisoned one: a panic aborts the release build, so none is ever poisoned there.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A flag that stays set once set and wakes every task that waits for it.
#[derive(Default)]
pub struct Flag {
    on: AtomicBool,
    changed: tokio::sync::Notify,
}

impl Flag {
    /// Sets the flag; true when it was set already.
    pub fn set(&self) -> bool {
        let was = self.on.swap(true, Ordering::SeqCst);
        if !was {
            self.changed.notify_waiters();
        }
        was
    }

    pub fn is_set(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    pub fn clear(&self) {
        self.on.store(false, Ordering::SeqCst);
    }

    pub async fn wait(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.is_set() {
                return;
            }
            changed.await;
        }
    }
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    pub const TUNING: &str = r#"{"max_attempts":5,"outage_attempts":9,"retry_wait":2,"max_backoff":60,"max_resumes":50,
        "min_resume_progress":1048576,"request_chunk_size":4194304,"min_request_chunk":262144,"connect_timeout":10,
        "read_timeout":30,"progress_window":2,"range_parallel_min_size":67108864,"range_parallel_min_part_size":4194304,
        "range_parallel_part_size":16777216,"probe_drain_limit":4096,"hedge_factor":3,"hedge_min_wait":5,
        "submission_window":2,"adaptive_tick":0.5,"adaptive_min":2,"adaptive_error_burst":3,
        "adaptive_gain":0.05,"adaptive_wait":8,"tail_boost_max_per_cycle":4,
        "tail_boost_min_segment_size":8388608,"tail_boost_part_size":4194304,"hedge_stall_wait":1,"fan_bytes":1048576,
        "fan_max_h2":16,"fan_max_h1":4,"shared_writer_min_runners":8}"#;

    pub fn tuning() -> Tuning {
        serde_json::from_str(TUNING).unwrap()
    }

    /// A fresh folder in the system temp folder, removed when the test drops it.
    pub struct Scratch(PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for Scratch {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("boltcutter-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// Runs the test of this name again in a tmpfs of 1 MiB, which only a user namespace can mount, and counts the
    /// disk errors among its events. The folder of the tmpfs in that run, None in the first one.
    pub fn small_disk(name: &str, errors: usize) -> Option<PathBuf> {
        if let Some(full) = std::env::var_os("BOLTCUTTER_FULL_DIR") {
            return Some(full.into());
        }
        let free = std::process::Command::new("unshare").args(["-rm", "true"]).status();
        if !free.is_ok_and(|s| s.success()) {
            eprintln!("skipped: no user namespace to mount a small file system");
            return None;
        }
        let dir = scratch(&name.replace("::", "-"));
        let child = std::process::Command::new("unshare")
            .args(["-rm", "sh", "-c", r#"mount -t tmpfs -o size=1m none "$0" && exec "$@""#])
            .arg(&*dir)
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("BOLTCUTTER_FULL_DIR", &*dir)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{:?}\n{stdout}\n{}", child.status, String::from_utf8_lossy(&child.stderr));
        assert_eq!(stdout.matches(r#""kind":"disk""#).count(), errors, "{stdout}");
        None
    }

    /// The bytes of a test file of size bytes.
    pub(crate) fn body(size: usize) -> Arc<Vec<u8>> {
        Arc::new((0..size).map(|i| (i % 251) as u8).collect())
    }

    #[test]
    fn a_permanent_status_is_a_client_error_but_408_and_429() {
        let status = |s| Fail { status: Some(s), kind: "status", ..Default::default() }.permanent();
        assert!(status(403) && status(404));
        assert!(!status(408) && !status(429) && !status(500));
        assert!(!Fail::io("cut").permanent());
    }

    #[test]
    fn a_full_disk_a_spent_quota_and_a_read_only_disk_stop_the_retries() {
        use std::io::ErrorKind::{NotFound, QuotaExceeded, ReadOnlyFilesystem, StorageFull};
        let fatal = |kind: std::io::ErrorKind| Fail::file(kind.into(), Path::new("seg")).fatal();
        assert!(fatal(StorageFull) && fatal(QuotaExceeded) && fatal(ReadOnlyFilesystem));
        assert!(!fatal(NotFound));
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

    #[tokio::test]
    async fn a_nap_ends_at_the_cancel_not_at_its_end() {
        let cancel = Arc::new(Flag::default());
        let setter = cancel.clone();
        tokio::spawn(async move { setter.set() });
        let started = Instant::now();
        assert!(Stop::new(&cancel).nap(30.0).await);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
