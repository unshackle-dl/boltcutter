//! What the modules share: the event writer and the end of the process, the tuning and segments of a job, a failed try,
//! the error and file events of a segment, and a few small helpers.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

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
    /// The adaptive worker count: seconds per decision, the fewest workers, the failures in one tick that halve the
    /// count, the gain that pays for a step, and the first wait between probes.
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

    /// A failure that every retry would repeat: a full disk, or response hooks that need what boltcutter cannot give.
    pub fn fatal(&self) -> bool {
        self.kind == "disk" || self.kind == "hook_stop"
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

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
}
