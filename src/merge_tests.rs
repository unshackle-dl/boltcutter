use super::*;
use crate::cenc::tests::{bx, cuts, decrypted, piff_fragments, whole_file};
use crate::job::tests::{scratch, small_disk};
use crate::mapped::ANY_FS;

/// The budget is one per process, so the tests that set it run one at a time.
pub static SERIAL: Mutex<()> = Mutex::new(());

/// The writer gives its segments to copy threads after its first append, on a file system that reserves blocks.
pub static AT_ONCE: AtomicBool = AtomicBool::new(false);
/// The outputs whose writer started copy threads, and the merged events of each output.
pub static COPIED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
pub static MERGED: Mutex<Vec<(PathBuf, usize, u64)>> = Mutex::new(Vec::new());

/// Sets a flag for one test.
struct Set(&'static AtomicBool);

impl Set {
    fn on(flag: &'static AtomicBool) -> Set {
        flag.store(true, Ordering::SeqCst);
        Set(flag)
    }
}

impl Drop for Set {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Whether the budget holds no body, once the bodies of a batch test that runs beside this one are gone.
fn settled() -> bool {
    let end = Instant::now() + Duration::from_secs(20);
    while HELD.load(Ordering::SeqCst) != 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    HELD.load(Ordering::SeqCst) == 0
}

fn copied(out: &Path) -> bool {
    COPIED.lock().unwrap().iter().any(|p| p == out)
}

fn last_merged(out: &Path) -> Option<(usize, u64)> {
    MERGED.lock().unwrap().iter().rev().find(|m| m.0 == out).map(|m| (m.1, m.2))
}

fn hex(s: &str) -> Vec<u8> {
    unhex(s).unwrap()
}

fn seg(dir: &Path, i: usize) -> Segment {
    Segment { index: i, url: String::new(), path: dir.join(format!("{i:04}.m4s")), headers: Vec::new(), proxy: None }
}

pub(crate) fn merge(dir: &Path) -> Merge {
    Merge {
        output: dir.join("out.mp4"),
        length: 0,
        init: None,
        keys: HashMap::new(),
        track_keys: HashMap::new(),
        aes: Vec::new(),
        piff: None,
        inflate_max: 1 << 20,
        keep: true,
        memory: 1 << 20,
    }
}

/// A runtime for the blocking threads of Merger::deliver.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap()
}

fn held(bytes: &[u8]) -> Held {
    let mut held = Held::new(bytes.len() as u64).unwrap();
    held.buf.extend_from_slice(bytes);
    held
}

#[test]
fn segments_go_out_in_index_order_from_memory_and_from_their_files() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-order");
    let segments: Vec<Segment> = (0..4).map(|i| seg(&dir, i)).collect();
    let mut m = merge(&dir);
    m.init = Some("1111".to_owned());
    let merger = Merger::start(m, &segments).unwrap();
    fs::write(&segments[3].path, b"dd").unwrap();
    merger.landed(3, segments[3].path.clone(), false);
    merger.deliver(1, held(b"bb"));
    merger.landed(1, segments[1].path.clone(), false);
    fs::write(&segments[0].path, b"aa").unwrap();
    merger.landed(0, segments[0].path.clone(), false);
    merger.deliver(2, held(b"cc"));
    assert!(merger.finish());
    assert_eq!(fs::read(dir.join("out.mp4")).unwrap(), b"\x11\x11aabbccdd");
    assert!(!segments[0].path.exists() && !segments[3].path.exists());
    assert!(settled());
}

#[test]
fn an_early_end_keeps_the_merged_bytes_and_leaves_each_waiting_segment_in_its_file() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-spill");
    let segments: Vec<Segment> = (0..3).map(|i| seg(&dir, i)).collect();
    let out = dir.join("out.mp4");
    fs::write(&out, b"keptjunk").unwrap();
    let mut m = merge(&dir);
    m.length = 4;
    let merger = Merger::start(m, &segments).unwrap();
    merger.deliver(0, held(b"aa"));
    merger.deliver(2, held(b"cc"));
    assert!(!merger.finish());
    assert_eq!(fs::read(&out).unwrap(), b"keptaa");
    assert_eq!(fs::read(&segments[2].path).unwrap(), b"cc");
    assert!(!dev_path(&segments[2].path).exists());
}

#[test]
fn a_merge_that_decrypts_leaves_a_waiting_segment_decrypted_and_reads_it_back_as_it_is() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-clear");
    let segments: Vec<Segment> = (0..2).map(|i| seg(&dir, i)).collect();
    let (key, iv, plain, cipher) = (
        &"000102030405060708090a0b0c0d0e0f",
        &"101112131415161718191a1b1c1d1e1f",
        "7365676d656e74207061796c6f6164206f6620666f7274792062797465732c207061646465642121",
        "29021959dc4188e3c148624a97bd1f725573720efbc7de4be57cf2ee14e1b734a38edd5b4e1dc016c4ba32b1da98ffbc",
    );
    let pair = Some(((*key).to_owned(), (*iv).to_owned()));
    let mut m = merge(&dir);
    m.aes = vec![pair.clone(), pair];
    let merger = Merger::start(m, &segments).unwrap();
    merger.deliver(1, held(&hex(cipher)));
    assert!(!merger.finish());
    let clear = clear_path(&segments[1].path);
    assert_eq!(fs::read(&clear).unwrap(), hex(plain));

    let mut m = merge(&dir);
    m.length = 0;
    m.aes = vec![Some(((*key).to_owned(), (*iv).to_owned())); 2];
    let merger = Merger::start(m, &segments).unwrap();
    merger.deliver(0, held(&hex(cipher)));
    merger.landed(1, clear.clone(), true);
    assert!(merger.finish());
    assert_eq!(fs::read(dir.join("out.mp4")).unwrap(), [hex(plain), hex(plain)].concat());
    assert!(!clear.exists());
}

#[test]
fn a_failed_segment_leaves_each_later_finished_segment_in_its_file() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-fail-spill");
    let segments: Vec<Segment> = (0..3).map(|i| seg(&dir, i)).collect();
    let merger = Merger::start(merge(&dir), &segments).unwrap();
    merger.landed(0, dir.join("gone.m4s"), false);
    merger.deliver(1, held(b"bb"));
    merger.deliver(2, held(b"cc"));
    assert!(!merger.finish());
    assert_eq!(fs::read(&segments[1].path).unwrap(), b"bb");
    assert_eq!(fs::read(&segments[2].path).unwrap(), b"cc");
}

#[test]
fn the_budget_holds_what_fits_and_frees_it_on_drop() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    assert!(settled());
    BUDGET.store(100, Ordering::Relaxed);
    let a = Held::new(60).unwrap();
    assert!(Held::new(41).is_none());
    let b = Held::new(40).unwrap();
    drop(a);
    assert!(Held::new(60).is_some());
    drop(b);
    assert!(settled());
}

#[test]
fn segments_of_a_whole_file_decrypt_one_by_one_into_the_bytes_of_the_whole_file_decrypt() {
    let (file, _, keys) = whole_file();
    let cuts = cuts(&file);
    let head_end = cuts[0];
    let mut head = file[..head_end].to_vec();
    let init = Init::new(&mut head, &keys).unwrap();
    let work = Work {
        init: Some(init),
        aes: Vec::new(),
        piff: None,
        inflate_max: 1 << 20,
        output: PathBuf::new(),
        paths: vec![PathBuf::from("0.m4s"); cuts.len()],
        stop: AtomicU8::new(0),
    };
    let mut merged = head.clone();
    for (i, w) in cuts.windows(2).enumerate() {
        let mut buf = file[w[0]..w[1]].to_vec();
        assert!(work.process(i, &mut buf).is_ok());
        merged.extend(buf);
    }
    assert_eq!(merged, decrypted(&file, &keys));
}

#[test]
fn a_piff_senc_becomes_a_senc_as_unshackle_rewrites_it() {
    for (name, before, after) in [
        ("plain", "000000606d6f6f66000000106d66686400000000000000000000004874726166000000107466686400020000000000010000003075756964a2394f525a9b4f14a2446c427c648df40000000000000002000102030405060708090a0b0c0d0e0f000000186d64617400000000000000000000000000000000", "000000606d6f6f66000000106d66686400000000000000000000004874726166000000107466686400020000000000010000002073656e630000000000000002000102030405060708090a0b0c0d0e0f00000010667265650000000000000000000000186d64617400000000000000000000000000000000"),
        ("override", "000000646d6f6f660000005c74726166000000107466686400020000000000010000004475756964a2394f525a9b4f14a2446c427c648df400000001000001080000000000000000000000000000000000000002000102030405060708090a0b0c0d0e0f0000000c6d64617400000000", "000000646d6f6f660000005c74726166000000107466686400020000000000010000002073656e630000000000000002000102030405060708090a0b0c0d0e0f0000002466726565000000000000000000000000000000000000000000000000000000000000000c6d64617400000000"),
        ("other algorithm", "000000646d6f6f660000005c74726166000000107466686400020000000000010000004475756964a2394f525a9b4f14a2446c427c648df400000001000002080000000000000000000000000000000000000002000102030405060708090a0b0c0d0e0f0000000c6d64617400000000", "000000646d6f6f660000005c74726166000000107466686400020000000000010000004475756964a2394f525a9b4f14a2446c427c648df400000001000002080000000000000000000000000000000000000002000102030405060708090a0b0c0d0e0f0000000c6d64617400000000"),
    ] {
        let mut b = hex(before);
        assert_eq!(piff_to_cenc(&mut b, 8), before != after, "{name}");
        assert_eq!(b, hex(after), "{name}");
    }
}

/// The merge of the PIFF fragments, with every key.
fn piff_merge(dir: &Path) -> Merge {
    let (head, _, keys) = piff_fragments();
    let mut m = merge(dir);
    m.init = Some(crate::cenc::hex(&head));
    m.piff = Some(8);
    m.keys = keys.by_kid.iter().map(|(kid, key)| (crate::cenc::hex(kid), crate::cenc::hex(key))).collect();
    m
}

/// The parent reads the kids events of the merge from the stdout of a child process.
#[test]
fn a_merge_that_decrypts_takes_the_kid_of_each_piff_override_and_names_it_in_the_kids_event() {
    let (head, fragments, keys) = piff_fragments();
    if std::env::var_os("BOLTCUTTER_PIFF").is_some() {
        let dir = scratch("merge-piff");
        let bodies: Vec<_> = fragments.iter().map(|f| (f.bytes.clone(), Way::Held)).collect();
        let (out, _, ok) = run_merge(&dir, piff_merge(&dir), &bodies, false);
        assert!(ok);
        let mut whole = head;
        for f in &fragments {
            whole.extend(&f.bytes);
            assert_eq!(out[whole.len() - f.clear.len()..whole.len()], f.clear);
        }
        assert_eq!(out, decrypted(&whole, &keys));
        return;
    }
    let name = "merge::tests::a_merge_that_decrypts_takes_the_kid_of_each_piff_override_and_names_it_in_the_kids_event";
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env("BOLTCUTTER_PIFF", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    let mut kids: Vec<serde_json::Value> = (stdout.lines().filter(|l| l.contains(r#""ev":"kids""#)))
        .map(|l| serde_json::from_str(&l[l.find('{').unwrap()..]).unwrap())
        .collect();
    kids.sort_by_key(|event| event["index"].as_u64());
    let want: Vec<_> = (fragments.iter().enumerate())
        .map(|(i, f)| {
            let kids: Vec<String> = f.kids.iter().map(|kid| crate::cenc::hex(kid)).collect();
            serde_json::json!({"ev": "kids", "index": i, "kids": [kids]})
        })
        .collect();
    assert_eq!(kids, want);
    assert!(child.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&child.stderr));
}

#[test]
fn a_piff_override_whose_kid_has_no_key_is_refused_at_the_cursor() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-piff-no-key");
    let (head, fragments, _) = piff_fragments();
    let segments: Vec<Segment> = (0..2).map(|i| seg(&dir, i)).collect();
    let mut m = piff_merge(&dir);
    m.keys.remove(&crate::cenc::hex(&fragments[1].kids[0])).unwrap();
    let merger = Merger::start(m, &segments).unwrap();
    merger.deliver(0, held(&fragments[0].bytes));
    while merger.cursor.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    merger.deliver(1, held(&fragments[1].bytes));
    assert!(!merger.finish());
    assert_eq!(merger.work.stop.load(Ordering::SeqCst), REFUSED);
    let length = (head.len() + fragments[0].bytes.len()) as u64;
    assert_eq!(last_merged(&dir.join("out.mp4")), Some((1, length)));
}

#[test]
fn a_merge_that_does_not_decrypt_writes_a_senc_for_a_piff_senc() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = scratch("merge-piff-encrypted");
    let (head, fragments, _) = piff_fragments();
    let bodies: Vec<_> = fragments.iter().map(|f| (f.bytes.clone(), Way::Held)).collect();
    let mut m = piff_merge(&dir);
    m.keys.clear();
    let (out, _, ok) = run_merge(&dir, m, &bodies, false);
    assert!(ok);
    let mut want = head;
    for (mut f, rewritten) in fragments.into_iter().zip([true, true, false, false]) {
        assert_eq!(piff_to_cenc(&mut f.bytes, 8), rewritten);
        want.extend(f.bytes);
    }
    assert_eq!(out, want);
}

#[test]
fn an_aes_128_segment_decrypts_as_clearkey_decrypts_it() {
    let (key, iv) = (key16("000102030405060708090a0b0c0d0e0f", "key"), key16("101112131415161718191a1b1c1d1e1f", "IV"));
    let aes = Aes::new(&key);
    let mut buf =
        hex("29021959dc4188e3c148624a97bd1f725573720efbc7de4be57cf2ee14e1b734a38edd5b4e1dc016c4ba32b1da98ffbc");
    assert_eq!(aes128(&aes, iv, &mut buf), None);
    assert_eq!(buf, hex("7365676d656e74207061796c6f6164206f6620666f7274792062797465732c207061646465642121"));
    // a wrong padding keeps every decrypted byte
    let mut buf = hex("29021959dc4188e3c148624a97bd1f725573720efbc7de4be57cf2ee14e1b734");
    assert_eq!(aes128(&aes, iv, &mut buf), Some("unpad"));
    assert_eq!(buf, hex("7365676d656e74207061796c6f6164206f6620666f7274792062797465732c207061646465642121")[..32]);
    let ts: Vec<u8> = (0..188 * 4).map(|i| if i % 188 == 0 { 0x47 } else { 1 }).collect();
    for (clear, note) in [(ts, Some("ts")), (vec![7; 17], Some("length")), (Vec::new(), None)] {
        let mut buf = clear.clone();
        assert_eq!(aes128(&aes, iv, &mut buf), note);
        assert_eq!(buf, clear);
    }
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn a_gzip_segment_goes_out_inflated_and_an_early_end_leaves_it_inflated_in_its_file() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-gzip");
    let segments: Vec<Segment> = (0..4).map(|i| seg(&dir, i)).collect();
    let merger = Merger::start(merge(&dir), &segments).unwrap();
    fs::write(&segments[0].path, gz(b"aa")).unwrap();
    merger.landed(0, segments[0].path.clone(), false);
    merger.deliver(2, held(&gz(b"cc")));
    merger.deliver(3, held(&gz(&gz(b"dd"))));
    assert!(!merger.finish());
    assert_eq!(fs::read(dir.join("out.mp4")).unwrap(), b"aa");
    assert_eq!(fs::read(&segments[2].path).unwrap(), b"cc");
    assert!(!segments[3].path.exists());
}

#[test]
fn only_one_whole_gzip_member_inflates() {
    let mut one = gz(b"payload");
    assert_eq!(inflate(&mut one, 100), Ok(true));
    assert_eq!(one, b"payload");
    let two = [gz(b"a"), gz(b"b")].concat();
    for body in [two, gz(b"payload")[..10].to_vec(), b"\x1f\x8b\x08 not gzip".to_vec()] {
        let mut b = body.clone();
        assert_eq!(inflate(&mut b, 100), Ok(false));
        assert_eq!(b, body);
    }
    assert_eq!(inflate(&mut gz(&[0; 101]), 100), Err(()));
}

#[test]
fn the_length_that_a_gzip_body_names_does_not_change_the_verdict() {
    let data = noise(1, 70_000);
    let max = data.len() as u64;
    let names = |len: u32| {
        let mut body = gz(&data);
        let at = body.len() - 4;
        body[at..].copy_from_slice(&len.to_le_bytes());
        body
    };
    let mut honest = names(70_000);
    assert_eq!(inflate(&mut honest, max), Ok(true));
    assert!(honest == data);
    // exact buffers of a power of two make glibc give their pages back after each segment
    let mut power = gz(&data[..1 << 16]);
    assert_eq!(inflate(&mut power, max), Ok(true));
    assert!(power.capacity() > power.len());
    let mut empty = gz(b"");
    assert_eq!(inflate(&mut empty, max), Ok(true));
    assert!(empty.is_empty());
    for (name, body) in [
        ("too small", names(10)),
        ("zero", names(0)),
        ("too large", names(u32::MAX)),
        ("a long member before a short one", [gz(&data), gz(b"b")].concat()),
        ("a short member before a long one", [gz(b"a"), gz(&data)].concat()),
        ("junk after it", [&gz(&data)[..], b"junk"].concat()),
        ("cut", gz(&data)[..50_000].to_vec()),
        ("the magic only", GZIP.to_vec()),
    ] {
        let mut b = body.clone();
        assert_eq!(inflate(&mut b, max), Ok(false), "{name}");
        assert!(b == body, "{name}");
    }
    for body in [gz(&data), names(10), names(0), names(u32::MAX), [gz(&data), gz(b"b")].concat()] {
        assert_eq!(inflate(&mut body.clone(), max - 1), Err(()));
    }
}

#[test]
fn a_gzip_body_that_does_not_fit_inflated_waits_in_its_file_as_the_server_sent_it() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    assert!(settled());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-gzip-budget");
    let segments: Vec<Segment> = (0..5).map(|i| seg(&dir, i)).collect();
    let mut data: Vec<Vec<u8>> = [1, 0, 3000, 3000, 5].iter().enumerate().map(|(i, &n)| vec![i as u8; n]).collect();
    // a body that gzip shortens little fits by its growth, though both copies of it would not
    data[1] = noise(1, 3000);
    assert!(gz(&data[1]).len() > 2000);
    // no file can take the place of a folder, so segment 3 stays in memory
    fs::create_dir(dev_path(&segments[3].path)).unwrap();
    let wait = |what: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(20);
        while !what() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        what()
    };
    let mut m = merge(&dir);
    m.memory = 4000;
    let merger = Merger::start(m, &segments).unwrap();
    merger.deliver(1, held(&gz(&data[1])));
    assert!(wait(&|| merger.waiting.load(Ordering::SeqCst) == 1));
    assert_eq!(HELD.load(Ordering::SeqCst), 3000, "the inflated body, and its claim is gone");
    merger.deliver(2, held(&gz(&data[2])));
    assert!(wait(&|| merger.waiting.load(Ordering::SeqCst) == 2));
    assert_eq!(HELD.load(Ordering::SeqCst), 3000);
    assert_eq!(fs::read(&segments[2].path).unwrap(), gz(&data[2]));
    merger.deliver(3, held(&gz(&data[3])));
    assert!(wait(&|| merger.waiting.load(Ordering::SeqCst) == 3));
    assert_eq!(HELD.load(Ordering::SeqCst), 6000);
    merger.deliver(4, Held { buf: data[4].clone(), size: 0 });
    assert!(wait(&|| merger.waiting.load(Ordering::SeqCst) == 4));
    assert!(!segments[4].path.exists(), "a body with no gzip needs no more room");
    // the end of the batch before segment 0 came: the next run takes each one from its file
    assert!(!merger.finish());
    assert_eq!(fs::read(&segments[2].path).unwrap(), gz(&data[2]));

    let mut m = merge(&dir);
    m.memory = 1;
    let merger = Merger::start(m, &segments).unwrap();
    for i in [1, 2, 4] {
        merger.landed(i, segments[i].path.clone(), false);
    }
    fs::write(&segments[3].path, gz(&data[3])).unwrap();
    merger.landed(3, segments[3].path.clone(), false);
    merger.deliver(0, Held { buf: data[0].clone(), size: 0 });
    assert!(merger.finish(), "a full budget does not stop the writer");
    assert!(fs::read(dir.join("out.mp4")).unwrap() == data.concat());
    assert!(settled());
}

#[test]
fn a_body_that_inflates_beyond_the_limit_leaves_no_file_for_the_next_run() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    assert!(settled());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-gzip-beyond");
    let segments: Vec<Segment> = (0..2).map(|i| seg(&dir, i)).collect();
    let start = || {
        let mut m = merge(&dir);
        m.memory = 20_000;
        Merger::start(m, &segments).unwrap()
    };
    let wait = |what: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(20);
        while !what() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        what()
    };
    let mut beyond = gz(&vec![0; (1 << 20) + 1]);
    let merger = start();
    merger.deliver(1, held(&beyond));
    assert!(wait(&|| merger.broken()), "the verdict waits for segment 0");
    assert!(!merger.finish());
    assert!(!segments[1].path.exists());

    // one that names a length within the limit waits in its file, and goes with its verdict
    let at = beyond.len() - 4;
    beyond[at..].copy_from_slice(&500_000_u32.to_le_bytes());
    let merger = start();
    merger.deliver(1, held(&beyond));
    assert!(wait(&|| segments[1].path.exists()));
    merger.deliver(0, held(b"0"));
    assert!(!merger.finish());
    assert!(merger.broken() && !segments[1].path.exists());
    assert!(settled());
}

#[test]
fn a_gzip_file_at_the_cursor_goes_past_the_budget_only_with_no_other_job_on_its_way() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    assert!(settled());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-gzip-cursor");
    let segment = seg(&dir, 0);
    let mut m = merge(&dir);
    m.memory = 2000;
    let merger = Merger::start(m, std::slice::from_ref(&segment)).unwrap();
    let (tx, msgs) = mpsc::channel();
    let out = Arc::new(File::open(dir.join("out.mp4")).unwrap());
    let c = Copies { runtime: rt.handle().clone(), threads: 4, tx, out, work: merger.work.clone() };
    fs::write(&segment.path, gz(&[5; 3000])).unwrap();
    let mut q = Queue { jobs: 1, ..Queue::default() };
    assert_eq!(c.place(&mut q, 0, Piece::File(segment.path.clone(), false), 0), None);
    assert!(q.jobs == 1 && q.ready.contains_key(&0), "it did not wait");
    q.jobs = 0;
    let piece = q.ready.remove(&0).unwrap();
    assert_eq!(c.place(&mut q, 0, piece, 0), None);
    assert!(q.jobs == 1 && q.ready.is_empty(), "nothing else can free the budget");
    q.take(msgs.recv().unwrap(), &merger.work);
    assert!(matches!(&q.ready[&0], Piece::Read(_, held) if held.buf == [5; 3000]));
    drop(q);
    assert!(!merger.finish());
}

#[test]
fn read_ahead_counts_the_inflated_length_of_a_gzip_file() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    assert!(settled());
    let dir = scratch("merge-gzip-ahead");
    if !maps(&dir) {
        return;
    }
    let rt = runtime();
    let _rt = rt.enter();
    let _at_once = Set::on(&AT_ONCE);
    let segments: Vec<Segment> = (0..8).map(|i| seg(&dir, i)).collect();
    // no whole number of blocks, so it goes out as it is
    let data = [5; 16_001];
    let mut m = merge(&dir);
    m.memory = 20_000;
    m.aes = vec![Some((AES_KEY.to_owned(), AES_IV.to_owned())); 8];
    let merger = Merger::start(m, &segments).unwrap();
    merger.deliver(0, held(b"0"));
    while merger.cursor.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    for s in &segments[2..] {
        fs::write(&s.path, gz(&data)).unwrap();
        merger.landed(s.index, s.path.clone(), false);
    }
    let mut most = 0;
    for _ in 0..100 {
        most = most.max(HELD.load(Ordering::SeqCst));
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(most.min(16_001), 16_001, "no file was read ahead");
    assert!(most <= 20_000, "{most} bytes held");
    merger.deliver(1, Held { buf: b"1".to_vec(), size: 0 });
    assert!(merger.finish());
    assert!(copied(&dir.join("out.mp4")));
    assert!(fs::read(dir.join("out.mp4")).unwrap() == [&b"01"[..], &data.repeat(6)].concat());
}

const AES_KEY: &str = "000102030405060708090a0b0c0d0e0f";
const AES_IV: &str = "101112131415161718191a1b1c1d1e1f";
const AES_PLAIN: &str = "7365676d656e74207061796c6f6164206f6620666f7274792062797465732c207061646465642121";
const AES_CIPHER: &str =
    "29021959dc4188e3c148624a97bd1f725573720efbc7de4be57cf2ee14e1b734a38edd5b4e1dc016c4ba32b1da98ffbc";

/// Bytes that look random and do not start with the gzip magic.
fn noise(seed: usize, len: usize) -> Vec<u8> {
    let mut x = seed as u64 * 2_654_435_761 + 1;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) as u8 | 0x80
        })
        .collect()
}

/// How segment i reaches the merge: from memory, from its file, or from a file that an earlier run decrypted.
#[derive(Clone, Copy)]
enum Way {
    Held,
    File,
    Clear,
}

/// Runs a merge of bodies, handed over in a shuffled order, and gives the output, whether copy threads ran and
/// whether it finished.
fn run_merge(dir: &Path, m: Merge, bodies: &[(Vec<u8>, Way)], copies: bool) -> (Vec<u8>, bool, bool) {
    let rt = runtime();
    let _rt = rt.enter();
    let _at_once = copies.then(|| Set::on(&AT_ONCE));
    let segments: Vec<Segment> = (0..bodies.len()).map(|i| seg(dir, i)).collect();
    let out = m.output.clone();
    let merger = Merger::start(m, &segments).unwrap();
    let mut order: Vec<usize> = (0..bodies.len()).collect();
    // the first segment goes alone, so the writer appends it before the others come
    let mut x = bodies.len();
    for i in (2..order.len()).rev() {
        x = (x * 7 + 3) % 1013;
        order.swap(i, 1 + x % i);
    }
    for (n, &i) in order.iter().enumerate() {
        let (body, way) = &bodies[i];
        match way {
            Way::Held => merger.deliver(i, held(body)),
            Way::File => {
                fs::write(&segments[i].path, body).unwrap();
                merger.landed(i, segments[i].path.clone(), false);
            }
            Way::Clear => {
                let clear = clear_path(&segments[i].path);
                fs::write(&clear, body).unwrap();
                merger.landed(i, clear, true);
            }
        }
        if n == 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let ok = merger.finish();
    for s in &segments {
        assert!(!s.path.exists() || !ok, "{} stays", s.path.display());
    }
    (fs::read(&out).unwrap(), copied(&out), ok)
}

/// Whether the scratch folder is on a file system whose blocks a map can reserve; the copy threads need one.
fn maps(dir: &Path) -> bool {
    let reserves = File::open(dir).is_ok_and(|dir| mapped::reserves(&dir));
    if !reserves {
        eprintln!("skipped: {} cannot reserve blocks", dir.display());
    }
    reserves
}

#[test]
fn a_writer_that_follows_its_line_or_waits_on_its_disk_stays_alone() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let s = Duration::from_millis;
    let mib = 1 << 20;
    assert!(falls_behind(s(1500), s(1400), 4 * mib));
    assert!(!falls_behind(s(1500), s(200), 4 * mib), "a writer that waits on its disk");
    assert!(!falls_behind(s(500), s(500), 4 * mib), "a short burst");
    assert!(!falls_behind(s(1500), s(1400), mib / 4), "small segments");
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-follows");
    let segments: Vec<Segment> = (0..6).map(|i| seg(&dir, i)).collect();
    let merger = Merger::start(merge(&dir), &segments).unwrap();
    for i in 0..6 {
        merger.deliver(i, held(&noise(i, 1 << 16)));
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(merger.finish());
    assert!(!copied(&dir.join("out.mp4")));
}

#[test]
fn copy_threads_give_the_bytes_of_the_writer_alone_for_each_kind_of_segment() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = scratch("merge-copies");
    if !maps(&dir) {
        return;
    }
    let ways = [Way::Held, Way::File, Way::Clear];
    let piff = hex("000000606d6f6f66000000106d66686400000000000000000000004874726166000000107466686400020000000000010000003075756964a2394f525a9b4f14a2446c427c648df40000000000000002000102030405060708090a0b0c0d0e0f000000186d64617400000000000000000000000000000000");
    // clear, gzip, PIFF and AES-128 bodies, some empty, from memory and from files
    let mut bodies = Vec::new();
    let mut aes = Vec::new();
    for i in 0..36 {
        let way = ways[i % 3];
        let (body, pair) = match (i / 3) % 6 {
            0 => (noise(i, 1000 + i * 9000), None),
            1 => (gz(&noise(i, 70_000)), None),
            2 => (piff.clone(), None),
            3 => (hex(AES_CIPHER), Some((AES_KEY.to_owned(), AES_IV.to_owned()))),
            4 => (Vec::new(), None),
            _ => (hex(AES_CIPHER)[..32].to_vec(), Some((AES_KEY.to_owned(), AES_IV.to_owned()))),
        };
        // a file that an earlier run decrypted is plain already
        let body = match (way, &pair) {
            (Way::Clear, Some(_)) => hex(AES_PLAIN),
            _ => body,
        };
        bodies.push((body, way));
        aes.push(pair);
    }
    let mut outputs = Vec::new();
    for copies in [false, true] {
        let mut m = merge(&dir);
        m.init = Some("1111".to_owned());
        m.piff = Some(8);
        m.aes.clone_from(&aes);
        m.memory = 1 << 30;
        let (out, used, ok) = run_merge(&dir, m, &bodies, copies);
        assert!(ok);
        assert_eq!(used, copies);
        outputs.push(out);
    }
    assert_eq!(outputs[0], outputs[1]);
    assert!(outputs[0].starts_with(b"\x11\x11") && outputs[0].len() > 36 * 20_000);
}

#[test]
fn copy_threads_decrypt_cenc_segments_as_the_writer_alone_does() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = scratch("merge-copies-cenc");
    if !maps(&dir) {
        return;
    }
    let (file, _, keys) = whole_file();
    let cuts = cuts(&file);
    let first = cuts[0];
    let ways = [Way::File, Way::Held, Way::File];
    let bodies: Vec<(Vec<u8>, Way)> =
        cuts.windows(2).enumerate().map(|(i, w)| (file[w[0]..w[1]].to_vec(), ways[i % 3])).collect();
    let mut outputs = Vec::new();
    for copies in [false, true] {
        let mut m = merge(&dir);
        m.init = Some(crate::cenc::hex(&file[..first]));
        m.keys = keys.by_kid.iter().map(|(kid, key)| (crate::cenc::hex(kid), crate::cenc::hex(key))).collect();
        let (out, used, ok) = run_merge(&dir, m, &bodies, copies);
        assert!(ok && used == copies);
        outputs.push(out);
    }
    let whole = decrypted(&file, &keys);
    assert_eq!(outputs[0], whole);
    assert_eq!(outputs[1], whole);
}

#[test]
fn fewer_than_8_bytes_after_the_last_box_of_a_segment_join_that_box_and_the_merge_keeps_them() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = scratch("merge-padding");
    let (file, _, keys) = whole_file();
    let cuts = cuts(&file);
    let first = cuts[0];
    let pad = [0xab, 0, 7];
    let ways = [Way::Held, Way::File];
    let bodies: Vec<(Vec<u8>, Way)> =
        cuts.windows(2).enumerate().map(|(i, w)| ([&file[w[0]..w[1]], &pad].concat(), ways[i % 2])).collect();
    let mut m = merge(&dir);
    m.init = Some(crate::cenc::hex(&file[..first]));
    m.keys = keys.by_kid.iter().map(|(kid, key)| (crate::cenc::hex(kid), crate::cenc::hex(key))).collect();
    let (out, _, ok) = run_merge(&dir, m, &bodies, false);
    assert!(ok);
    let whole = decrypted(&file, &keys);
    let mut want = whole[..first].to_vec();
    for w in cuts.windows(2) {
        let mut segment = [&whole[w[0]..w[1]], &pad].concat();
        let mdat = u32::from_be_bytes(segment[..4].try_into().unwrap()) as usize;
        let grown = u32::from_be_bytes(segment[mdat..mdat + 4].try_into().unwrap()) + 3;
        segment[mdat..mdat + 4].copy_from_slice(&grown.to_be_bytes());
        want.extend(segment);
    }
    assert_eq!(out, want);
    assert_eq!(crate::cenc::children(&out, 0, out.len()).unwrap().last().unwrap().end, out.len());
}

#[test]
fn padding_joins_only_a_last_mdat_free_or_skip_box() {
    let wide = [&1u32.to_be_bytes()[..], b"mdat", &20u64.to_be_bytes(), &[0; 4]].concat();
    for (body, size) in [
        ([bx(b"moof", &[0; 8]), bx(b"mdat", &[0; 4]), vec![9; 3]].concat(), Some((16, 15u32.to_be_bytes().to_vec()))),
        ([bx(b"free", &[]), vec![9; 7]].concat(), Some((0, 15u32.to_be_bytes().to_vec()))),
        ([wide, vec![9; 2]].concat(), Some((8, 22u64.to_be_bytes().to_vec()))),
        (bx(b"mdat", &[0; 4]), Some((0, 12u32.to_be_bytes().to_vec()))),
        ([bx(b"mdat", &[0; 4]), bx(b"emsg", &[0; 4]), vec![9; 3]].concat(), None),
    ] {
        let mut buf = body.clone();
        match size {
            Some((at, size)) => {
                absorb_padding(&mut buf).unwrap();
                let mut want = body;
                want[at..at + size.len()].copy_from_slice(&size);
                assert_eq!(buf, want);
            }
            None => assert_eq!(absorb_padding(&mut buf).unwrap_err().reason, "structure"),
        }
    }
}

#[test]
fn a_failed_copy_holds_the_cursor_and_leaves_each_copied_segment_past_it_for_the_next_run() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = scratch("merge-copy-fail");
    // a folder opens and has a length, and its read fails
    let broken = dir.join("broken.clear");
    fs::create_dir(&broken).unwrap();
    if !maps(&dir) || fs::metadata(&broken).unwrap().len() == 0 {
        return;
    }
    let (plain, cipher) = (hex(AES_PLAIN), hex(AES_CIPHER));
    let pair = Some((AES_KEY.to_owned(), AES_IV.to_owned()));
    for keep in [true, false] {
        let rt = runtime();
        let _rt = rt.enter();
        let _at_once = Set::on(&AT_ONCE);
        let segments: Vec<Segment> = (0..4).map(|i| seg(&dir, i)).collect();
        let out = dir.join("out.mp4");
        let mut m = merge(&dir);
        m.init = Some("1111".to_owned());
        m.aes = vec![pair.clone(); 4];
        m.keep = keep;
        let merger = Merger::start(m, &segments).unwrap();
        merger.deliver(0, held(&cipher));
        while merger.cursor.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        merger.deliver(2, held(&cipher));
        fs::write(&segments[3].path, &cipher).unwrap();
        merger.landed(3, segments[3].path.clone(), false);
        std::thread::sleep(Duration::from_millis(50));
        merger.landed(1, broken.clone(), true);
        assert!(!merger.finish());
        assert!(copied(&out));
        let length = 2 + plain.len() as u64;
        assert_eq!(last_merged(&out), Some((1, length)));
        assert_eq!(fs::metadata(&out).unwrap().len(), length, "the output ends at the cursor");
        let kept = clear_path(&segments[2].path);
        assert_eq!(fs::read(&kept).ok(), keep.then(|| plain.clone()), "a body copied past the cursor");
        assert_eq!(fs::read(&segments[3].path).unwrap(), cipher, "a segment file copied past the cursor");
        if !keep {
            let _ = fs::remove_file(&segments[3].path);
            continue;
        }
        fs::write(&segments[1].path, &cipher).unwrap();
        let rest: Vec<Segment> = (0..3).map(|i| Segment { index: i, ..seg(&dir, i + 1) }).collect();
        let mut m = merge(&dir);
        m.length = length;
        m.aes = vec![pair.clone(); 3];
        let merger = Merger::start(m, &rest).unwrap();
        merger.landed(0, rest[0].path.clone(), false);
        merger.landed(1, clear_path(&rest[1].path), true);
        merger.landed(2, rest[2].path.clone(), false);
        assert!(merger.finish());
        assert_eq!(fs::read(&out).unwrap(), [&b"\x11\x11"[..], &plain, &plain, &plain, &plain].concat());
    }
}

#[test]
fn a_full_disk_fails_the_merge_with_the_error_of_a_write_and_no_sigbus() {
    let name = "merge::tests::a_full_disk_fails_the_merge_with_the_error_of_a_write_and_no_sigbus";
    let Some(dir) = small_disk(name, 2) else { return };
    let dir = &*dir;
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    for copies in [false, true] {
        let rt = runtime();
        let _rt = rt.enter();
        let _flags = copies.then(|| (Set::on(&AT_ONCE), Set::on(&ANY_FS)));
        let segments: Vec<Segment> = (0..8).map(|i| seg(dir, i)).collect();
        let out = dir.join("out.mp4");
        let mut m = merge(dir);
        m.memory = 1 << 30;
        let merger = Merger::start(m, &segments).unwrap();
        merger.deliver(0, held(&noise(0, 100_000)));
        while merger.cursor.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        for i in 1..8 {
            merger.deliver(i, held(&noise(i, 256 << 10)));
        }
        assert!(!merger.finish());
        assert_eq!(copied(&out), copies);
        let (_, length) = last_merged(&out).unwrap();
        assert_eq!(fs::metadata(&out).unwrap().len(), length);
        fs::remove_file(&out).unwrap();
        for s in &segments {
            let _ = fs::remove_file(&s.path);
        }
    }
}

#[test]
fn a_racer_that_gets_its_segment_whole_in_memory_removes_its_old_partial() {
    use crate::fetch::{download, tests, Finish};
    use crate::job::{dev_path, Stop};
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    assert!(settled());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let dir = scratch("merge-partial");
    let mut segment = seg(&dir, 0);
    segment.url = format!("http://127.0.0.1:{}/seg", tests::routing().0);
    let merger = Merger::start(merge(&dir), std::slice::from_ref(&segment)).unwrap();
    let racer = dir.join("0000.m4s.p");
    fs::write(dev_path(&racer), b"da").unwrap();
    let (ctx, client) = (tests::ctx(), tests::client());
    let won = || false;
    let finish = Finish { to: &segment.path, claim: &won, watch: None, merge: Some((&merger, 0)), leave: &|| false };
    let got = rt.block_on(download(&client, &ctx, &segment, &racer, None, Stop::new(&ctx.cancel), Some(finish)));
    assert_eq!(got.map_err(|f| f.message).unwrap(), Some(4));
    assert!(!segment.path.exists(), "the body did not stay in memory");
    assert!(!dev_path(&racer).exists());
    assert!(merger.finish());
    assert_eq!(fs::read(dir.join("out.mp4")).unwrap(), b"data");
}

#[test]
fn a_refused_segment_ends_the_merge_at_the_cursor_and_leaves_no_finished_segment_for_a_next_run() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let rt = runtime();
    let _rt = rt.enter();
    let dir = scratch("merge-refused");
    let (file, _, keys) = whole_file();
    let cuts = cuts(&file);
    let segments: Vec<Segment> = (0..3).map(|i| seg(&dir, i)).collect();
    let body = |i: usize| file[cuts[i]..cuts[i + 1]].to_vec();
    // a traf of track 2, which the moov lacks
    let mut broken = body(1);
    let at = broken.windows(4).position(|w| w == b"tfhd").unwrap() + 8;
    broken[at..at + 4].copy_from_slice(&2u32.to_be_bytes());
    let out = dir.join("out.mp4");
    let mut m = merge(&dir);
    m.init = Some(crate::cenc::hex(&file[..cuts[0]]));
    m.keys = keys.by_kid.iter().map(|(kid, key)| (crate::cenc::hex(kid), crate::cenc::hex(key))).collect();
    let merger = Merger::start(m, &segments).unwrap();
    merger.deliver(0, held(&body(0)));
    while merger.cursor.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    merger.deliver(2, held(&body(2)));
    std::thread::sleep(Duration::from_millis(50));
    merger.deliver(1, held(&broken));
    assert!(!merger.finish());
    assert_eq!(merger.work.stop.load(Ordering::SeqCst), REFUSED);
    let length = cuts[1] as u64;
    assert_eq!(last_merged(&out), Some((1, length)));
    assert_eq!(fs::read(&out).unwrap(), decrypted(&file, &keys)[..cuts[1]]);
    for s in &segments {
        assert!(!s.path.exists() && !clear_path(&s.path).exists(), "{} stays", s.path.display());
    }
}

#[test]
fn a_segment_file_that_copy_threads_cannot_open_fails_the_merge_at_the_cursor() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = scratch("merge-copy-missing");
    if !maps(&dir) {
        return;
    }
    let rt = runtime();
    let _rt = rt.enter();
    let _at_once = Set::on(&AT_ONCE);
    let segments: Vec<Segment> = (0..3).map(|i| seg(&dir, i)).collect();
    let out = dir.join("out.mp4");
    let merger = Merger::start(merge(&dir), &segments).unwrap();
    let first = noise(0, 5000);
    merger.deliver(0, held(&first));
    while merger.cursor.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    merger.deliver(2, held(b"cc"));
    std::thread::sleep(Duration::from_millis(50));
    merger.landed(1, dir.join("missing.m4s"), false);
    assert!(!merger.finish());
    assert!(copied(&out));
    assert_eq!(merger.work.stop.load(Ordering::SeqCst), FAILED);
    assert_eq!(last_merged(&out), Some((1, first.len() as u64)));
    assert_eq!(fs::read(&out).unwrap(), first);
    assert_eq!(fs::read(&segments[2].path).unwrap(), b"cc");
}

#[test]
fn a_writer_whose_output_is_still_empty_stays_alone_and_read_ahead_stops_at_the_budget() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = scratch("merge-alone-budget");
    if !maps(&dir) {
        return;
    }
    // the copy threads start only once the output holds a byte
    for later in [0, 3000] {
        let bodies: Vec<(Vec<u8>, Way)> =
            (0..4).map(|i| (if i == 0 { Vec::new() } else { noise(i, later) }, Way::Held)).collect();
        let (out, used, ok) = run_merge(&dir, merge(&dir), &bodies, true);
        assert!(ok);
        assert_eq!(used, later > 0);
        assert_eq!(out, bodies.iter().flat_map(|b| b.0.clone()).collect::<Vec<u8>>());
    }
    let pair = Some((AES_KEY.to_owned(), AES_IV.to_owned()));
    let bodies: Vec<(Vec<u8>, Way)> = (0..6).map(|_| (hex(AES_CIPHER), Way::File)).collect();
    let mut m = merge(&dir);
    m.aes = vec![pair; 6];
    m.memory = 10;
    let (out, used, ok) = run_merge(&dir, m, &bodies, true);
    assert!(ok && used);
    assert_eq!(out, hex(AES_PLAIN).repeat(6));
}

#[test]
fn a_segment_file_that_a_job_read_into_memory_frees_its_bytes_with_its_copy_and_stays_until_the_cursor_passes_it() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    assert!(settled());
    let dir = scratch("merge-read");
    let segment = seg(&dir, 0);
    let path = &segment.path;
    fs::write(path, b"sent").unwrap();
    let mut m = merge(&dir);
    m.aes = vec![Some((AES_KEY.to_owned(), AES_IV.to_owned()))];
    let merger = Merger::start(m, std::slice::from_ref(&segment)).unwrap();
    merger.work.spill(BTreeMap::from([(0, Piece::Read(path.clone(), held(b"clear")))]));
    assert!(!clear_path(path).exists(), "its segment file is enough for a next run");
    let mut piece = Piece::Read(path.clone(), held(b"clear"));
    let mut out = [0; 5];
    assert!(merger.work.copy(0, &mut piece, &mut out).is_ok());
    assert_eq!(&out, b"clear");
    assert_eq!(HELD.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(path).unwrap(), b"sent");
    piece.remove_file();
    assert!(!path.exists());
    assert!(!merger.finish());
    if !maps(&dir) {
        return;
    }
    // the middle one is padding only, so it has no range to copy into
    let bodies = [(AES_CIPHER, Way::Held), ("0a940bb5416ef045f1c39458c653ea5a", Way::File), (AES_CIPHER, Way::File)];
    let mut m = merge(&dir);
    m.aes = vec![Some((AES_KEY.to_owned(), AES_IV.to_owned())); 3];
    let (out, used, ok) = run_merge(&dir, m, &bodies.map(|(body, way)| (hex(body), way)), true);
    assert!(ok && used);
    assert_eq!(out, hex(AES_PLAIN).repeat(2));
}
