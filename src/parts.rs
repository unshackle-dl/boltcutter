//! The ranged parts of one file. dispatch_parts() of a single URL and the tail boost of a batch both download theirs
//! with one runner.

use crate::fetch::{download, Client, Ctx, Fail, Flag, Stop};
use crate::Segment;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A pre-sized file and its parts, each written at its offset by whichever runner takes it next.
pub struct Parts {
    pub path: PathBuf,
    pub size: u64,
    ranges: Vec<(u64, u64)>,
    next: AtomicUsize,
    /// Set by the first part that fails: it stops the other runners, not the job or the batch.
    pub abort: Flag,
}

/// A failed part, and whether it was the first to fail.
pub struct PartFail {
    pub fail: Fail,
    pub first: bool,
}

impl Parts {
    /// Pre-sizes the file at path for the given parts.
    pub fn create(path: PathBuf, size: u64, ranges: Vec<(u64, u64)>) -> Result<Self, Fail> {
        fs::File::create(&path).and_then(|f| f.set_len(size)).map_err(|e| Fail::file(e, &path))?;
        Ok(Parts { path, size, ranges, next: AtomicUsize::new(0), abort: Flag::default() })
    }

    pub fn count(&self) -> usize {
        self.ranges.len()
    }

    /// Downloads the next part not taken yet until none is left or a stop; a failed part aborts the other runners.
    pub async fn run(&self, client: &Client, ctx: &Ctx, seg: &Segment) -> Result<(), PartFail> {
        let stop = Stop { cancel: &ctx.cancel, abort: Some(&self.abort), claimed: None };
        while let Some(&part) = self.ranges.get(self.next.fetch_add(1, Ordering::Relaxed)) {
            if stop.now() {
                break;
            }
            if let Err(fail) = download(client, ctx, seg, &self.path, Some(part), stop, None).await {
                return Err(PartFail { first: !self.abort.set(), fail });
            }
        }
        Ok(())
    }
}

/// split_ranges(): [0, size) as inclusive ranges of about target bytes each, at most max_parts of them when given,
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
            errors: AtomicU32::new(0),
        };
        let dir = crate::tests::scratch("parts");
        let path = dir.join("file");
        let seg = Segment {
            index: 0,
            url: format!("http://127.0.0.1:{refused}/file"),
            path: path.clone(),
            headers: Vec::new(),
            proxy: None,
            ciphers: None,
        };
        let client = Client { http: wreq::Client::new(), level: 0, checked: Arc::default() };
        let parts = Parts::create(path.clone(), 30, split_ranges(30, None, 10)).map_err(|f| f.message).unwrap();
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
