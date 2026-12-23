//! The verdict on the answer to a ranged request: write, append, finished, restart or reject.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Resume,
    Item,
    /// One ranged part, as its inclusive (offset, end) in the shared file.
    Part(u64, u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Write,
    Append,
    Finished,
    Restart,
    Reject,
}

#[derive(Debug)]
pub struct Answer {
    pub verdict: Verdict,
    pub total: Option<u64>,
    pub length: u64,
    pub reason: String,
}

fn answer(verdict: Verdict, total: Option<u64>, length: u64) -> Answer {
    Answer { verdict, total, length, reason: String::new() }
}

fn refuse(verdict: Verdict, total: Option<u64>, length: u64, reason: String) -> Answer {
    Answer { verdict, total, length, reason }
}

/// A Range value as (start, end), end None when open-ended.
pub fn request_range(value: &str) -> Option<(u64, Option<u64>)> {
    let rest = value.trim().strip_prefix("bytes=")?;
    let (start, end) = rest.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    let digits: String = end.chars().take_while(char::is_ascii_digit).collect();
    Some((start, if digits.is_empty() { None } else { digits.parse().ok() }))
}

/// A Content-Range value after its "bytes " unit, in any case.
fn after_unit(value: &str) -> Option<&str> {
    let v = value.trim();
    v.get(..6).filter(|p| p.eq_ignore_ascii_case("bytes "))?;
    v.get(6..).map(str::trim_start)
}

/// A 206's Content-Range as (start, end, total), total None for "*".
pub fn parse_content_range(value: &str) -> Option<(u64, u64, Option<u64>)> {
    let (span, total) = after_unit(value)?.split_once('/')?;
    let (a, b) = span.split_once('-')?;
    let total = if total == "*" { None } else { Some(total.parse().ok()?) };
    Some((a.parse().ok()?, b.parse().ok()?, total))
}

/// A 416's "bytes */N" as N.
fn unsatisfied_length(value: &str) -> Option<u64> {
    after_unit(value)?.strip_prefix("*/")?.parse().ok()
}

fn fmt_cr(cr: Option<(u64, u64, Option<u64>)>) -> String {
    match cr {
        None => "None".into(),
        Some((a, b, None)) => format!("({a}, {b}, None)"),
        Some((a, b, Some(t))) => format!("({a}, {b}, {t})"),
    }
}

pub fn range_answer(
    mode: Mode,
    range_value: Option<&str>,
    status: u16,
    content_range: Option<&str>,
    length: u64,
    encoded: bool,
    total: Option<u64>,
) -> Answer {
    let value = range_value.unwrap_or("");
    let header = content_range.unwrap_or("").trim();
    match mode {
        Mode::Item => item_answer(value, status, header, length, encoded, total),
        Mode::Resume => resume_answer(value, status, header, length, encoded, total),
        Mode::Part(offset, end) => part_answer(value, status, header, length, encoded, total, (offset, end)),
    }
}

/// A part needs a 206 at its own start that ends within the request, from a resource still longer than the part.
/// It refuses a content-encoded body: the bytes written must be the bytes at the part's offset.
fn part_answer(
    value: &str,
    status: u16,
    header: &str,
    length: u64,
    encoded: bool,
    total: Option<u64>,
    (offset, end): (u64, u64),
) -> Answer {
    if status != 206 {
        return refuse(Verdict::Reject, total, length, format!("expected 206 for ranged part, got {status}"));
    }
    if encoded {
        return refuse(Verdict::Reject, total, length, format!("part {offset}-{end} came back content-encoded"));
    }
    let cr = parse_content_range(header);
    let fits = match (request_range(value), cr) {
        (Some((start, last)), Some((s, e, t))) => {
            s == start && last.is_none_or(|l| e <= l) && t.is_none_or(|t| t > end)
        }
        _ => false,
    };
    if !fits {
        return refuse(Verdict::Reject, total, length, format!("part {offset}-{end} got Content-Range {}", fmt_cr(cr)));
    }
    answer(Verdict::Write, total, length)
}

fn resume_answer(value: &str, status: u16, header: &str, length: u64, encoded: bool, total: Option<u64>) -> Answer {
    let start = request_range(value).map_or(0, |r| r.0);
    if start > 0 && status == 416 {
        let complete = unsatisfied_length(header);
        if complete == Some(start) && (total.is_none() || total == Some(start)) {
            return answer(Verdict::Finished, total, length);
        }
        let c = complete.map_or_else(|| "None".into(), |c| c.to_string());
        return refuse(
            Verdict::Restart,
            None,
            length,
            format!("resume from byte {start} got a 416, complete length {c}"),
        );
    }
    let cr = parse_content_range(header);
    if start > 0 && status == 206 {
        if let Some((s, _, t)) = cr {
            if s == start {
                if encoded {
                    return refuse(
                        Verdict::Restart,
                        None,
                        length,
                        format!("resume from byte {start} came back content-encoded"),
                    );
                }
                return match (t, total) {
                    (Some(t), Some(known)) if t != known => refuse(
                        Verdict::Restart,
                        None,
                        length,
                        format!("resume from byte {start} got a file of {t} bytes, not {known}"),
                    ),
                    _ => answer(Verdict::Append, t.or(total), length),
                };
            }
        }
        return match cr {
            // the whole file, whose length a later resume must match
            Some((0, e, Some(t))) if t > 0 && e == t - 1 => answer(Verdict::Write, Some(t), length),
            _ => refuse(
                Verdict::Restart,
                None,
                length,
                format!("resume from byte {start} got Content-Range {}", fmt_cr(cr)),
            ),
        };
    }
    if status == 200 {
        return answer(Verdict::Write, if length > 0 { Some(length) } else { None }, length);
    }
    if total.is_none() && status == 206 {
        if let Some((s, _, t)) = cr {
            if s != 0 {
                return refuse(Verdict::Reject, total, length, format!("206 body starts at byte {s}, expected 0"));
            }
            return answer(Verdict::Write, t, length);
        }
    }
    answer(Verdict::Write, total, length)
}

fn item_answer(value: &str, status: u16, header: &str, length: u64, encoded: bool, total: Option<u64>) -> Answer {
    if status != 206 {
        if status == 200 {
            if let Some((0, Some(end))) = request_range(value) {
                let exact = value
                    .trim()
                    .strip_prefix("bytes=")
                    .is_some_and(|r| r.chars().all(|c| c.is_ascii_digit() || c == '-'));
                if exact && length > 0 && end.checked_add(1) == Some(length) {
                    return answer(Verdict::Write, total, length);
                }
            }
        }
        return refuse(Verdict::Reject, total, length, format!("expected 206 for byte-range segment, got {status}"));
    }
    let Some((start, end)) = request_range(value) else {
        return answer(Verdict::Write, total, length);
    };
    let cr = parse_content_range(header);
    let fits = |&(s, e, t): &(u64, u64, Option<u64>)| {
        s == start && end.is_none_or(|end| e == end || t.is_some_and(|t| e.checked_add(1) == Some(t) && end >= t))
    };
    let Some((s, e, _)) = cr.filter(fits) else {
        let expected = format!("{start}-{}", end.map_or_else(String::new, |e| e.to_string()));
        return refuse(
            Verdict::Reject,
            total,
            length,
            format!("byte-range segment got Content-Range {}, expected {expected}", fmt_cr(cr)),
        );
    };
    // a span that ends before it starts has no length
    answer(Verdict::Write, total, if encoded { length } else { e.checked_sub(s).map_or(0, |n| n.saturating_add(1)) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_416_at_end_finishes() {
        let a = range_answer(Mode::Resume, Some("bytes=100-"), 416, Some("bytes */100"), 0, false, None);
        assert_eq!(a.verdict, Verdict::Finished);
    }

    #[test]
    fn resume_416_short_restarts() {
        let a = range_answer(Mode::Resume, Some("bytes=4096-"), 416, Some("bytes */1500"), 0, false, None);
        assert_eq!(a.verdict, Verdict::Restart);
    }

    #[test]
    fn resume_206_at_start_appends_with_total() {
        let a = range_answer(Mode::Resume, Some("bytes=10-"), 206, Some("bytes 10-19/20"), 10, false, None);
        assert_eq!((a.verdict, a.total), (Verdict::Append, Some(20)));
    }

    #[test]
    fn resume_206_whole_body_writes() {
        let a = range_answer(Mode::Resume, Some("bytes=10-"), 206, Some("bytes 0-19/20"), 20, false, None);
        assert_eq!(a.verdict, Verdict::Write);
    }

    #[test]
    fn resume_206_wrong_offset_restarts() {
        let a = range_answer(Mode::Resume, Some("bytes=10-"), 206, Some("bytes 5-19/20"), 15, false, None);
        assert_eq!(a.verdict, Verdict::Restart);
    }

    #[test]
    fn fresh_206_not_at_zero_rejects() {
        let a = range_answer(Mode::Resume, None, 206, Some("bytes 5-19/20"), 15, false, None);
        assert_eq!(a.verdict, Verdict::Reject);
    }

    #[test]
    fn item_needs_its_own_range() {
        let ok = range_answer(Mode::Item, Some("bytes=0-9"), 206, Some("bytes 0-9/100"), 10, false, None);
        assert_eq!((ok.verdict, ok.length), (Verdict::Write, 10));
        let bad = range_answer(Mode::Item, Some("bytes=0-9"), 206, Some("bytes 10-19/100"), 10, false, None);
        assert_eq!(bad.verdict, Verdict::Reject);
        let whole = range_answer(Mode::Item, Some("bytes=0-9"), 200, None, 10, false, None);
        assert_eq!(whole.verdict, Verdict::Write);
        let not_whole = range_answer(Mode::Item, Some("bytes=10-19"), 200, None, 100, false, None);
        assert_eq!(not_whole.verdict, Verdict::Reject);
        let clamp = range_answer(Mode::Item, Some("bytes=90-200"), 206, Some("bytes 90-99/100"), 10, false, None);
        assert_eq!(clamp.verdict, Verdict::Write);
    }

    #[test]
    fn a_span_that_ends_before_it_starts_or_at_the_last_byte_has_a_safe_length() {
        let back = range_answer(Mode::Item, Some("bytes=10-"), 206, Some("bytes 10-5/100"), 0, false, None);
        assert_eq!((back.verdict, back.length), (Verdict::Write, 0));
        let max = format!("bytes 0-{}/*", u64::MAX);
        let top = range_answer(Mode::Item, Some("bytes=0-"), 206, Some(&max), 0, false, None);
        assert_eq!((top.verdict, top.length), (Verdict::Write, u64::MAX));
        let cut =
            range_answer(Mode::Item, Some("bytes=0-9"), 206, Some(&format!("bytes 0-{}/5", u64::MAX)), 0, false, None);
        assert_eq!(cut.verdict, Verdict::Reject);
        assert_eq!(parse_content_range("bytes"), None);
        let whole = format!("bytes=0-{}", u64::MAX);
        assert_eq!(range_answer(Mode::Item, Some(&whole), 200, None, 10, false, None).verdict, Verdict::Reject);
    }

    #[test]
    fn part_needs_a_206_inside_its_request() {
        let part = Mode::Part(10, 19);
        let ok = range_answer(part, Some("bytes=12-19"), 206, Some("bytes 12-19/100"), 8, false, None);
        assert_eq!(ok.verdict, Verdict::Write);
        let whole = range_answer(part, Some("bytes=10-19"), 200, None, 100, false, None);
        assert_eq!(whole.verdict, Verdict::Reject);
        let spill = range_answer(part, Some("bytes=10-19"), 206, Some("bytes 10-29/100"), 20, false, None);
        assert_eq!(spill.verdict, Verdict::Reject);
        let shrunk = range_answer(part, Some("bytes=10-19"), 206, Some("bytes 10-19/19"), 10, false, None);
        assert_eq!(shrunk.verdict, Verdict::Reject);
        let moved = range_answer(part, Some("bytes=10-19"), 206, Some("bytes 0-9/100"), 10, false, None);
        assert_eq!(moved.verdict, Verdict::Reject);
        let coded = range_answer(part, Some("bytes=10-19"), 206, Some("bytes 10-19/100"), 0, true, None);
        assert_eq!(coded.verdict, Verdict::Reject);
    }

    /// One row per case: the inputs of range_answer, then the verdict, total, length and reason it gives.
    #[test]
    fn each_row_of_the_range_table_gets_its_answer() {
        use Mode::{Item, Part, Resume};
        use Verdict::{Append, Finished, Reject, Restart, Write};
        type Row<'a> =
            (Mode, Option<&'a str>, u16, Option<&'a str>, u64, bool, Option<u64>, Verdict, Option<u64>, u64, &'a str);
        #[rustfmt::skip]
        let rows: &[Row] = &[
            (Resume, None, 200, None, 100, false, None, Write, Some(100), 100, ""),
            (Resume, None, 200, None, 0, false, None, Write, None, 0, ""),
            (Resume, None, 200, None, 100, false, Some(80), Write, Some(100), 100, ""),
            (Resume, None, 200, None, 0, false, Some(80), Write, None, 0, ""),
            (Resume, None, 204, None, 0, false, None, Write, None, 0, ""),
            (Resume, None, 416, Some("bytes */100"), 0, false, None, Write, None, 0, ""),
            (Resume, None, 206, None, 0, false, None, Write, None, 0, ""),
            (Resume, None, 206, Some("garbage"), 0, false, None, Write, None, 0, ""),
            (Resume, None, 206, Some("bytes 0-99/100"), 0, false, None, Write, Some(100), 0, ""),
            (Resume, None, 206, Some("bytes 0-49/*"), 0, false, None, Write, None, 0, ""),
            (Resume, None, 206, Some("bytes 5-99/100"), 0, false, None, Reject, None, 0, "206 body starts at byte 5, expected 0"),
            (Resume, None, 206, Some("bytes 5-99/100"), 0, false, Some(100), Write, Some(100), 0, ""),
            (Resume, Some("bytes=40-"), 416, Some("bytes */40"), 0, false, None, Finished, None, 0, ""),
            (Resume, Some("bytes=40-"), 416, Some("bytes */40"), 0, false, Some(40), Finished, Some(40), 0, ""),
            (Resume, Some("bytes=40-"), 416, Some("bytes */40"), 0, false, Some(100), Restart, None, 0, "resume from byte 40 got a 416, complete length 40"),
            (Resume, Some("bytes=40-"), 416, Some("bytes */100"), 0, false, None, Restart, None, 0, "resume from byte 40 got a 416, complete length 100"),
            (Resume, Some("bytes=40-"), 416, None, 0, false, None, Restart, None, 0, "resume from byte 40 got a 416, complete length None"),
            (Resume, Some("bytes=40-"), 206, Some("bytes 40-99/100"), 60, false, None, Append, Some(100), 60, ""),
            (Resume, Some("bytes=40-"), 206, Some("bytes 40-99/100"), 60, false, Some(100), Append, Some(100), 60, ""),
            (Resume, Some("bytes=40-"), 206, Some("bytes 40-119/120"), 80, false, Some(100), Restart, None, 80, "resume from byte 40 got a file of 120 bytes, not 100"),
            (Resume, Some("bytes=40-"), 206, Some("BYTES 40-99/*"), 0, false, Some(100), Append, Some(100), 0, ""),
            (Resume, Some("bytes=40-59"), 206, Some("bytes 40-59/100"), 0, false, None, Append, Some(100), 0, ""),
            (Resume, Some("bytes=40-"), 206, Some("bytes 40-99/100"), 0, true, None, Restart, None, 0, "resume from byte 40 came back content-encoded"),
            (Resume, Some("bytes=40-"), 206, Some("bytes 0-99/100"), 0, false, None, Write, Some(100), 0, ""),
            (Resume, Some("bytes=40-"), 206, Some("bytes 0-99/100"), 0, false, Some(120), Write, Some(100), 0, ""),
            (Resume, Some("bytes=40-"), 206, Some("bytes 0-49/100"), 0, false, None, Restart, None, 0, "resume from byte 40 got Content-Range (0, 49, 100)"),
            (Resume, Some("bytes=40-"), 206, Some("bytes 30-99/100"), 0, false, None, Restart, None, 0, "resume from byte 40 got Content-Range (30, 99, 100)"),
            (Resume, Some("bytes=40-"), 206, Some("bytes 0-99/*"), 0, false, None, Restart, None, 0, "resume from byte 40 got Content-Range (0, 99, None)"),
            (Resume, Some("bytes=40-"), 206, None, 0, false, None, Restart, None, 0, "resume from byte 40 got Content-Range None"),
            (Resume, Some("bytes=40-"), 200, None, 100, false, None, Write, Some(100), 100, ""),
            (Resume, Some("bytes=40-"), 503, None, 0, false, Some(100), Write, Some(100), 0, ""),
            (Part(100, 199), Some("bytes=100-199"), 206, Some("bytes 100-199/1000"), 0, false, None, Write, None, 0, ""),
            (Part(100, 199), Some("bytes=150-199"), 206, Some("bytes 150-199/*"), 0, false, None, Write, None, 0, ""),
            (Part(100, 199), Some("bytes=100-149"), 206, Some("bytes 100-140/1000"), 0, false, None, Write, None, 0, ""),
            (Part(100, 199), Some("bytes=100-199"), 200, None, 0, false, None, Reject, None, 0, "expected 206 for ranged part, got 200"),
            (Part(100, 199), Some("bytes=100-199"), 416, Some("bytes */1000"), 0, false, None, Reject, None, 0, "expected 206 for ranged part, got 416"),
            (Part(100, 199), Some("bytes=100-199"), 206, None, 0, false, None, Reject, None, 0, "part 100-199 got Content-Range None"),
            (Part(100, 199), Some("bytes=150-199"), 206, Some("bytes 100-199/1000"), 0, false, None, Reject, None, 0, "part 100-199 got Content-Range (100, 199, 1000)"),
            (Part(100, 199), Some("bytes=100-149"), 206, Some("bytes 100-199/1000"), 0, false, None, Reject, None, 0, "part 100-199 got Content-Range (100, 199, 1000)"),
            (Part(100, 199), Some("bytes=100-199"), 206, Some("bytes 100-199/199"), 0, false, None, Reject, None, 0, "part 100-199 got Content-Range (100, 199, 199)"),
            (Part(100, 199), Some("bytes=100-199"), 206, Some("bytes 100-199/200"), 0, false, None, Write, None, 0, ""),
            (Item, Some("bytes=100-227"), 206, Some("bytes 100-227/1000"), 999, false, None, Write, None, 128, ""),
            (Item, Some("bytes=100-227"), 206, Some("bytes 100-227/1000"), 50, true, None, Write, None, 50, ""),
            (Item, Some("bytes=100-"), 206, Some("bytes 100-999/1000"), 0, false, None, Write, None, 900, ""),
            (Item, Some("bytes=900-1099"), 206, Some("bytes 900-999/1000"), 0, false, None, Write, None, 100, ""),
            (Item, Some("bytes=900-999,0-9"), 206, Some("bytes 900-999/1000"), 0, false, None, Write, None, 100, ""),
            (Item, Some("bytes=-500"), 206, Some("bytes 500-999/1000"), 500, false, None, Write, None, 500, ""),
            (Item, Some("bytes=900-1099"), 206, Some("bytes 900-999/*"), 0, false, None, Reject, None, 0, "byte-range segment got Content-Range (900, 999, None), expected 900-1099"),
            (Item, Some("bytes=100-227"), 206, Some("bytes 0-999/1000"), 0, false, None, Reject, None, 0, "byte-range segment got Content-Range (0, 999, 1000), expected 100-227"),
            (Item, Some("bytes=100-227"), 206, Some("bytes 100-199/1000"), 0, false, None, Reject, None, 0, "byte-range segment got Content-Range (100, 199, 1000), expected 100-227"),
            (Item, Some("bytes=100-"), 206, None, 0, false, None, Reject, None, 0, "byte-range segment got Content-Range None, expected 100-"),
            (Item, Some("bytes=0-99"), 200, None, 100, false, None, Write, None, 100, ""),
            (Item, Some(" bytes=0-99 "), 200, None, 100, false, None, Write, None, 100, ""),
            (Item, Some("bytes=0-99"), 200, None, 101, false, None, Reject, None, 101, "expected 206 for byte-range segment, got 200"),
            (Item, Some("bytes=0-99"), 200, None, 0, false, None, Reject, None, 0, "expected 206 for byte-range segment, got 200"),
            (Item, Some("bytes=10-99"), 200, None, 100, false, None, Reject, None, 100, "expected 206 for byte-range segment, got 200"),
            (Item, Some("bytes=10-109"), 200, None, 100, false, None, Reject, None, 100, "expected 206 for byte-range segment, got 200"),
            (Item, Some("bytes=0-"), 200, None, 100, false, None, Reject, None, 100, "expected 206 for byte-range segment, got 200"),
            (Item, Some("bytes=0-99,200-299"), 200, None, 100, false, None, Reject, None, 100, "expected 206 for byte-range segment, got 200"),
            (Item, Some("bytes=0-99"), 416, Some("bytes */50"), 0, false, None, Reject, None, 0, "expected 206 for byte-range segment, got 416"),
        ];
        for &row @ (mode, range, status, content_range, length, encoded, known, verdict, total, got, reason) in rows {
            let a = range_answer(mode, range, status, content_range, length, encoded, known);
            assert_eq!((a.verdict, a.total, a.length, a.reason.as_str()), (verdict, total, got, reason), "{row:?}");
        }
    }
}
