//! The built binary as unshackle runs it: job lines on stdin, event lines on stdout.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};

const BINARY: &str = env!("CARGO_BIN_EXE_boltcutter");

/// The requests an origin got: the number of the connection and the path of each.
type Seen = Arc<Mutex<Vec<(usize, String)>>>;

/// The body of each path, None for a 404.
fn body(path: &str) -> Option<&'static str> {
    static SMALL: [u8; 16 << 10] = [b's'; 16 << 10];
    match path {
        "/0" => Some("first"),
        "/1" => Some("second one"),
        "/whole" | "/capped" => Some("a whole file"),
        "/small" | "/parts" => std::str::from_utf8(&SMALL).ok(),
        _ => None,
    }
}

fn serve(mut stream: TcpStream, connection: usize, seen: &Seen) {
    let (mut path, mut from, mut to) = (String::new(), 0, String::new());
    for line in BufReader::new(stream.try_clone().unwrap()).lines().map_while(Result::ok) {
        if let Some(rest) = line.strip_prefix("GET ") {
            (path, from) = (rest.split(' ').next().unwrap().to_owned(), 0);
        }
        if let Some(range) = line.to_lowercase().strip_prefix("range: bytes=") {
            let (start, end) = range.split_once('-').unwrap();
            (from, to) = (start.parse().unwrap(), end.to_owned());
        }
        if !line.is_empty() {
            continue;
        }
        seen.lock().unwrap().push((connection, path.clone()));
        let (status, body) = match path.as_str() {
            "/moved" => ("302 Found", "<html>moved</html>"),
            path => body(path).map_or(("404 Not Found", ""), |b| ("200 OK", b)),
        };
        let reply = if path == "/capped" {
            let end = body.len().min(from + 5);
            let range = format!("bytes {from}-{}/{}", end - 1, body.len());
            let head = format!("206 X\r\nContent-Range: {range}\r\nTransfer-Encoding: chunked");
            format!("HTTP/1.1 {head}\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n", end - from, &body[from..end])
        } else if path == "/parts" {
            let range = format!("bytes {from}-{to}/{}", body.len());
            let body = &body[from..=to.parse().unwrap()];
            format!("HTTP/1.1 206 X\r\nContent-Range: {range}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        } else {
            format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        };
        if stream.write_all(reply.as_bytes()).is_err() {
            return;
        }
    }
}

/// A loopback HTTP/1.1 origin that keeps its connections open. It takes no range but for /capped, 5 bytes at a time, and
/// for /parts, and /moved is a redirect with no Location.
fn origin() -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for (connection, stream) in listener.incoming().enumerate() {
            let (stream, log) = (stream.unwrap(), log.clone());
            std::thread::spawn(move || serve(stream, connection, &log));
        }
    });
    (port, seen)
}

fn tuning() -> Value {
    json!({
        "max_attempts": 5, "outage_attempts": 9, "retry_wait": 0, "max_backoff": 60, "max_resumes": 50,
        "min_resume_progress": 1048576, "request_chunk_size": 4194304, "min_request_chunk": 262144,
        "connect_timeout": 10, "read_timeout": 30, "progress_window": 60, "range_parallel_min_size": 67108864,
        "range_parallel_min_part_size": 4194304, "range_parallel_part_size": 16777216, "probe_drain_limit": 4096,
        "hedge_factor": 3, "hedge_min_wait": 5, "hedge_stall_wait": 1, "submission_window": 2, "adaptive_tick": 0.5,
        "adaptive_min": 2, "adaptive_error_burst": 3, "adaptive_gain": 0.05, "adaptive_wait": 8,
        "tail_boost_max_per_cycle": 4, "tail_boost_min_segment_size": 8388608, "tail_boost_part_size": 4194304,
        "fan_bytes": 1048576, "fan_max_h2": 16, "fan_max_h1": 4, "shared_writer_min_runners": 8
    })
}

/// The binary that the command starts, its stdin and its events with no rate event.
fn start(mut command: Command) -> (Child, ChildStdin, impl Iterator<Item = Value>) {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("the built binary starts");
    let stdin = child.stdin.take().unwrap();
    let events = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
        .filter(|event| event["ev"] != "rate");
    (child, stdin, events)
}

/// A segmented batch, a single URL and a refused one go through one process, one after another. Each job gives its
/// events and then its done event, and the second job takes a connection of the first from the clients it left. A single
/// URL that may get parts costs one request too, and its total is the whole file when the server caps its ranges.
#[test]
fn jobs_in_events_out_and_the_next_job_keeps_the_connections() {
    let (port, seen) = origin();
    let dir = std::env::temp_dir().join(format!("boltcutter-jobs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (mut child, mut stdin, mut events) = start(Command::new(BINARY));
    let mut run = |id: u64, segmented: bool, ranged: bool, paths: &[&str]| {
        let segments: Vec<Value> = (paths.iter().enumerate())
            .map(|(i, p)| json!({"index": i, "url": format!("http://127.0.0.1:{port}/{p}"), "path": dir.join(p)}))
            .collect();
        let job =
            json!({"workers": 1, "segmented": segmented, "ranged": ranged, "tuning": tuning(), "segments": segments});
        writeln!(stdin, "{}", json!({"id": id, "job": job})).unwrap();
        let mut got = Vec::new();
        while got.last().is_none_or(|event: &Value| event["ev"] != "done") {
            got.push(events.next().expect("the process ended before its job"));
        }
        got
    };

    let file = |index: usize, written: usize| json!({"ev": "file", "index": index, "written": written});
    let done = |job: u64, ok: bool| json!({"ev": "done", "job": job, "ok": ok});
    assert_eq!(run(7, true, false, &["0", "1"]), [file(0, 5), file(1, 10), done(7, true)]);
    let whole = [json!({"ev": "total", "n": 12}), json!({"ev": "advance", "n": 12}), file(0, 12), done(8, true)];
    assert_eq!(run(8, false, true, &["whole"]), whole);
    let refused = run(9, false, false, &["missing"]);
    let kinds: Vec<&str> = refused.iter().map(|event| event["ev"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["retry", "retry", "retry", "retry", "error", "done"]);
    assert_eq!((&refused[4]["status"], &refused[5]), (&json!(404), &done(9, false)));

    let advance = |n: usize| json!({"ev": "advance", "n": n});
    let capped = [json!({"ev": "total", "n": 12}), advance(5), advance(5), advance(2), file(0, 12), done(10, true)];
    assert_eq!(run(10, false, true, &["capped"]), capped);

    for path in ["0", "1", "whole", "capped"] {
        assert_eq!(std::fs::read_to_string(dir.join(path)).unwrap(), body(&format!("/{path}")).unwrap());
    }
    assert!(!dir.join("missing").exists());
    let seen = seen.lock().unwrap().clone();
    let paths: Vec<&str> = seen.iter().map(|(_, path)| path.as_str()).collect();
    assert_eq!(paths[..4], ["/0", "/1", "/whole", "/missing"]);
    assert!(seen[..2].iter().any(|(connection, _)| *connection == seen[2].0), "no kept connection: {seen:?}");

    // an arena starts at a multiple of 64 MiB and reserves as much; the limit of 4 counts that of the main thread too
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.id())).unwrap();
        let spans: Vec<(usize, usize, &str)> = (maps.lines())
            .map(|line| {
                let (from, rest) = line.split_once('-').unwrap();
                let (to, rest) = rest.split_once(' ').unwrap();
                (usize::from_str_radix(from, 16).unwrap(), usize::from_str_radix(to, 16).unwrap(), &rest[..4])
            })
            .collect();
        let arena = |w: &&[(usize, usize, &str)]| {
            (w[0].2, w[1].2) == ("rw-p", "---p") && w[0].0.is_multiple_of(64 << 20) && w[1].1 == w[0].0 + (64 << 20)
        };
        let arenas = spans.windows(2).filter(arena).count();
        assert!((1..=3).contains(&arenas), "{arenas} arenas: {maps}");
    }

    // the end of stdin ends the process
    drop(stdin);
    assert!(child.wait().unwrap().success());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Nothing listens on port 1, so a request that arrives at the origin went past its proxy.
#[test]
fn a_request_never_goes_past_a_proxy_of_an_odd_scheme() {
    let (port, seen) = origin();
    let mut tuning = tuning();
    tuning["outage_attempts"] = json!(1);
    for proxy in [
        "socks5://127.0.0.1:1",
        "SOCKS5://127.0.0.1:1",
        "Socks5h://127.0.0.1:1",
        "socks://127.0.0.1:1",
        "socks5://127.0.0.1:99999",
        "socks5://proxy.invalid:",
    ] {
        let path = std::env::temp_dir().join(format!("boltcutter-proxy-{}", std::process::id()));
        let segment = json!({"index": 0, "url": format!("http://127.0.0.1:{port}/0"), "path": path, "proxy": proxy});
        let mut child = Command::new(env!("CARGO_BIN_EXE_boltcutter"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the built binary starts");
        // stdin stays open, because its end cancels the job
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{}", json!({"id": 1, "job": {"workers": 1, "tuning": tuning, "segments": [segment]}}))
            .unwrap();
        let failure = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
            .find(|event| ["error", "fatal", "done"].contains(&event["ev"].as_str().unwrap()))
            .expect("an event that ends the job");
        drop(stdin);
        child.wait().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(seen.lock().unwrap().len(), 0, "{proxy} was not used");
        assert!(failure["message"].as_str().unwrap().contains("proxy"), "{proxy}: {failure}");
    }
}

/// The total of a file in ranged parts names their number, by which unshackle gives the file a share of the run budget.
#[test]
fn the_total_of_a_file_in_parts_names_their_number() {
    let (port, _) = origin();
    let path = std::env::temp_dir().join(format!("boltcutter-parts-{}", std::process::id()));
    let (mut child, mut stdin, mut events) = start(Command::new(BINARY));
    let mut tuning = tuning();
    for name in ["range_parallel_min_size", "range_parallel_min_part_size", "range_parallel_part_size"] {
        tuning[name] = json!(4096);
    }
    let segment = json!({"index": 0, "url": format!("http://127.0.0.1:{port}/parts"), "path": path});
    let job = json!({"workers": 2, "ranged": true, "tuning": tuning, "segments": [segment]});
    writeln!(stdin, "{}", json!({"id": 1, "job": job})).unwrap();
    assert_eq!(events.next().unwrap(), json!({"ev": "total", "n": 16384, "parts": 4}));
    assert_eq!(events.find(|event| event["ev"] == "done").unwrap()["ok"], true);
    drop(stdin);
    child.wait().unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), body("/parts").unwrap());
    let _ = std::fs::remove_file(&path);
}

/// The page of a redirect that names no target is no segment: the batch fails and the page stays out of the merge.
#[test]
fn a_redirect_with_no_location_fails_the_merge() {
    let (port, _) = origin();
    for prepared in [true, false] {
        let dir = std::env::temp_dir().join(format!("boltcutter-moved-{prepared}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let segments: Vec<Value> = (["0", "moved", "1"].iter().enumerate())
            .map(|(i, p)| json!({"index": i, "url": format!("http://127.0.0.1:{port}/{p}"), "path": dir.join(p)}))
            .collect();
        let out = dir.join("out");
        let merge = json!({"output": out, "inflate_max": 1 << 20, "memory": 1 << 20});
        let job = json!({"workers": 1, "segmented": true, "prepared": prepared, "tuning": tuning(), "segments": segments,
            "merge": merge});
        let mut child = Command::new(env!("CARGO_BIN_EXE_boltcutter"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the built binary starts");
        // the end of stdin ends the process, so it stays open until the job is done
        writeln!(child.stdin.as_mut().unwrap(), "{}", json!({"id": 1, "job": job})).unwrap();
        let mut events = Vec::new();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            events.push(serde_json::from_str::<Value>(&line.unwrap()).unwrap());
            if events.last().unwrap()["ev"] == "done" {
                break;
            }
        }
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        let error = events.iter().find(|event| event["ev"] == "error").expect("no error event");
        assert_eq!((&error["index"], &error["status"]), (&json!(1), &json!(302)));
        assert_eq!(events.last().unwrap()["ok"], false);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "first");
        assert!(!dir.join("moved").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The connections of a batch of small segments, which fans out to 4 requests for each of its 4 workers. It has no failed
/// request. Each want and head event gets its answer.
fn fan_out(command: Command, name: &str, hooks: bool, grant: u64) -> usize {
    let (port, seen) = origin();
    let dir = std::env::temp_dir().join(format!("boltcutter-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (mut child, mut stdin, mut events) = start(command);
    let segments: Vec<Value> = (0..4000)
        .map(|i| json!({"index": i, "url": format!("http://127.0.0.1:{port}/small"), "path": dir.join(i.to_string())}))
        .collect();
    let job = json!({"workers": 4, "default_workers": true, "ceiling": 64, "segmented": true, "tuning": tuning(),
        "segments": segments, "hooks": hooks, "grant": grant});
    writeln!(stdin, "{}", json!({"id": 1, "job": job})).unwrap();
    let end = events.find(|event| {
        let answer = match event["ev"].as_str().unwrap() {
            "want" => json!({"id": 1, "grant": event["n"]}),
            "head" => json!({"id": 1, "head": event["n"], "verdict": "go"}),
            kind => return kind != "file",
        };
        writeln!(stdin, "{answer}").unwrap();
        false
    });
    assert_eq!(end.unwrap(), json!({"ev": "done", "job": 1, "ok": true}));
    drop(stdin);
    assert!(child.wait().unwrap().success());
    let _ = std::fs::remove_dir_all(&dir);
    // the origin numbers its connections
    let connections = seen.lock().unwrap().iter().map(|(connection, _)| connection + 1).max().unwrap();
    connections
}

/// A fan-out over HTTP/1 holds a connection for each request that runs at once, and no more, also with response hooks or
/// under a speed limit.
#[test]
fn a_fan_out_over_http_1_opens_one_connection_per_request_at_once() {
    for (name, hooks, grant) in [("plain", false, 0), ("hooks", true, 0), ("grant", false, 65536)] {
        let connections = fan_out(Command::new(BINARY), &format!("fan-{name}"), hooks, grant);
        // on a busy machine a connection may come back to its pool too late, which costs another
        assert!((13..=24).contains(&connections), "{name}: {connections} connections for 16 requests at once");
    }
}

/// A soft limit of open files below the need of a batch, as macOS has with many hosts, fails no request.
#[cfg(unix)]
#[test]
fn a_low_soft_limit_of_open_files_fails_no_request() {
    let mut command = Command::new("sh");
    command.args(["-c", "ulimit -Sn 16 && exec \"$0\"", BINARY]);
    assert!(fan_out(command, "files", false, 0) > 0);
}

/// The raw head of each request an origin got, by its path.
type Heads = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A loopback HTTP/1.1 origin that keeps the raw bytes of each request head. /r redirects to /a, /latin1 and /utf8 do
/// too and set the cookie s=é in those bytes; any other path gives "data".
fn raw_origin() -> (u16, Heads) {
    use std::io::Read;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Heads::default();
    let log = heads.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, log) = (stream.unwrap(), log.clone());
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = stream.read(&mut buf) {
                    got.extend_from_slice(&buf[..n]);
                    while let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: Vec<u8> = got.drain(..end + 4).collect();
                        let path = String::from_utf8_lossy(&head).split(' ').nth(1).unwrap_or_default().to_owned();
                        log.lock().unwrap().push((path.clone(), head));
                        let set: &[u8] = match path.as_str() {
                            "/latin1" => b"Set-Cookie: s=\xe9; Path=/\r\n",
                            "/utf8" => b"Set-Cookie: s=\xc3\xa9; Path=/\r\n",
                            _ => b"",
                        };
                        let reply = if path == "/a" {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata".to_vec()
                        } else {
                            [b"HTTP/1.1 302 Found\r\nLocation: /a\r\nContent-Length: 0\r\n", set, b"\r\n"].concat()
                        };
                        if stream.write_all(&reply).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (port, heads)
}

/// The value of the header name in a raw request head.
fn raw_header(head: &[u8], name: &str) -> Option<Vec<u8>> {
    let prefix = format!("{name}: ");
    head.split(|&b| b == b'\n').find_map(|line| {
        let value = line.get(prefix.len()..).filter(|_| line[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()));
        value.map(|v| v.trim_ascii_end().to_vec())
    })
}

/// A header value goes out in the bytes the HTTP session would send: Latin-1 for a requests session, UTF-8 for an rnet
/// session. This holds for a given header, a Cookie from the jar on a redirect hop and a cookie that a response set. A
/// requests session fails a character above U+00FF at once, as http.client does, and names the header.
#[test]
fn a_header_value_goes_out_in_the_bytes_of_its_session_kind() {
    let (port, heads) = raw_origin();
    let dir = std::env::temp_dir().join(format!("boltcutter-bytes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (mut child, mut stdin, mut events) = start(Command::new(BINARY));
    let mut id = 0;
    let mut run = |prepared: bool, path: &str, headers: Value| {
        id += 1;
        heads.lock().unwrap().clear();
        let url = format!("http://127.0.0.1:{port}/{path}");
        let segments = json!([{"index": 0, "url": url, "path": dir.join(id.to_string()), "headers": headers}]);
        let cookies = json!([[format!("http://127.0.0.1:{port}/"), "j=caf\u{e9}; Path=/"]]);
        let job = json!({"workers": 1, "segmented": true, "prepared": prepared, "cookies": cookies, "tuning": tuning(),
            "segments": segments});
        writeln!(stdin, "{}", json!({"id": id, "job": job})).unwrap();
        let mut got = Vec::new();
        while got.last().is_none_or(|event: &Value| event["ev"] != "done") {
            got.push(events.next().expect("the process ended before its job"));
        }
        let sent: Vec<_> =
            heads.lock().unwrap().iter().map(|(p, head)| (p.clone(), raw_header(head, "cookie"))).collect();
        (got, sent)
    };
    for prepared in [true, false] {
        // the bytes and the text of the session kind: Latin-1 for a requests session, UTF-8 for rnet
        let enc = |s: &str| -> Vec<u8> {
            if prepared {
                s.chars().map(|c| c as u8).collect()
            } else {
                s.into()
            }
        };
        let dec = |b: &[u8]| -> String {
            if prepared {
                b.iter().map(|&c| char::from(c)).collect()
            } else {
                String::from_utf8(b.to_vec()).unwrap()
            }
        };
        let cookie = |path: &str, value: &str| (path.to_owned(), Some(enc(value)));
        let given = json!([["Cookie", "c=caf\u{e9}; r=a\u{ae}b"], ["X-Mark", "\u{e9}"]]);
        let (got, sent) = run(prepared, "a", given);
        assert_eq!(got.last().unwrap()["ok"], true, "{prepared}: {got:?}");
        assert_eq!(sent, [cookie("/a", "c=caf\u{e9}; r=a\u{ae}b")], "{prepared}");
        let mark = raw_header(&heads.lock().unwrap()[0].1, "x-mark");
        assert_eq!(mark, Some(enc("\u{e9}")), "{prepared}");

        let (got, sent) = run(prepared, "r", json!([]));
        assert_eq!(got.last().unwrap()["ok"], true, "{prepared}: {got:?}");
        if prepared {
            assert_eq!(sent[0], ("/r".to_owned(), None), "a requests session sends only the Cookie it prepared");
        }
        assert_eq!(sent[1], cookie("/a", "j=caf\u{e9}"), "{prepared}");

        // a requests session reads a header as Latin-1, so any byte comes back; rnet reads UTF-8 and drops the rest
        for (set, bytes) in [("latin1", &b"\xe9"[..]), ("utf8", b"\xc3\xa9")] {
            let (got, sent) = run(prepared, set, json!([]));
            assert_eq!(got.last().unwrap()["ok"], true, "{prepared} {set}: {got:?}");
            let kept = (prepared || set == "utf8").then(|| format!("s={}", dec(bytes)));
            // the jar gives its cookies in no fixed order
            let mut pairs: Vec<Vec<u8>> =
                sent[1].1.as_deref().unwrap().split(|&b| b == b';').map(|p| p.trim_ascii().to_vec()).collect();
            pairs.sort();
            let want: Vec<Vec<u8>> = ["j=caf\u{e9}"].into_iter().chain(kept.as_deref()).map(enc).collect();
            assert_eq!((sent[1].0.as_str(), pairs), ("/a", want), "{prepared} {set}");
            let events: Vec<Value> =
                got.iter().filter(|e| e["ev"] == "cookie").map(|e| e["values"][0].clone()).collect();
            let want: Vec<Value> = kept.map(|s| json!(format!("{s}; Path=/"))).into_iter().collect();
            assert_eq!(events, want, "{prepared} {set}");
        }

        let (got, sent) = run(prepared, "a", json!([["Cookie", "c=\u{20ac}"]]));
        if prepared {
            let kinds: Vec<&str> = got.iter().map(|event| event["ev"].as_str().unwrap()).collect();
            assert_eq!(kinds, ["error", "done"]);
            assert_eq!(got[0]["message"], "cannot encode the value of header Cookie");
            assert!(sent.is_empty());
        } else {
            assert_eq!(sent, [cookie("/a", "c=\u{20ac}")]);
        }
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
    let _ = std::fs::remove_dir_all(&dir);
}
