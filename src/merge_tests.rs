use super::*;
use crate::cenc::tests::whole_file;
use crate::tests::scratch;

/// The budget is one per process, so the tests that set it run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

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
    assert_eq!(HELD.load(Ordering::Relaxed), 0);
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
    BUDGET.store(100, Ordering::Relaxed);
    let a = Held::new(60).unwrap();
    assert!(Held::new(41).is_none());
    let b = Held::new(40).unwrap();
    drop(a);
    assert!(Held::new(60).is_some());
    drop(b);
    assert_eq!(HELD.load(Ordering::Relaxed), 0);
}

#[test]
fn segments_of_a_whole_file_decrypt_one_by_one_into_the_bytes_of_the_whole_file_decrypt() {
    let (file, _, keys) = whole_file();
    let mut head_end = 0;
    let mut at = 0;
    let mut cuts = Vec::new();
    while at < file.len() {
        let size = u32::from_be_bytes(file[at..at + 4].try_into().unwrap()) as usize;
        if &file[at + 4..at + 8] == b"moof" {
            if head_end == 0 {
                head_end = at;
            }
            cuts.push(at);
        }
        at += size;
    }
    cuts.push(file.len());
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
    let mut whole = file.clone();
    let mut whole_head = whole[..head_end].to_vec();
    let init = Init::new(&mut whole_head, &keys).unwrap();
    init.decrypt(&mut whole[head_end..], Some(head_end as u64)).unwrap();
    whole[..head_end].copy_from_slice(&whole_head);
    assert_eq!(merged, whole);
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
