//! Synthetic fragments, encrypted here with single AES block operations of btls (not the AES calls of the decrypter),
//! for each scheme and box layout, plus the refusals and a fuzz run over mutated fragments.

use super::*;
use btls::symm::{Cipher, Crypter, Mode};

const KID1: Kid = [1; 16];
const KID2: Kid = [2; 16];
const KEY1: Key = [0x11; 16];
const KEY2: Key = [0x22; 16];

pub(crate) fn bx(kind: &[u8], body: &[u8]) -> Vec<u8> {
    [&((8 + body.len()) as u32).to_be_bytes()[..], kind, body].concat()
}

fn fb(kind: &[u8], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut head = flags.to_be_bytes();
    head[0] = version;
    bx(kind, &[&head[..], body].concat())
}

fn ecb(key: &Key, block: &[u8]) -> [u8; 16] {
    let mut c = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, key, None).unwrap();
    c.pad(false);
    let mut out = [0u8; 32];
    c.update(block, &mut out).unwrap();
    out[..16].try_into().unwrap()
}

/// CTR with the block counter in the low 64 bits.
fn ctr(key: &Key, iv: &[u8; 16], data: &mut [u8]) {
    let high = &iv[..8];
    let low = u64::from_be_bytes(iv[8..].try_into().unwrap());
    for (i, chunk) in data.chunks_mut(16).enumerate() {
        let block = [high, &low.wrapping_add(i as u64).to_be_bytes()[..]].concat();
        for (d, k) in chunk.iter_mut().zip(ecb(key, &block)) {
            *d ^= k;
        }
    }
}

fn cbc(key: &Key, iv: &[u8; 16], data: &mut [u8]) {
    let mut prev = *iv;
    for chunk in data.as_chunks_mut::<16>().0 {
        let x: Vec<u8> = chunk.iter().zip(prev).map(|(a, b)| a ^ b).collect();
        prev = ecb(key, &x);
        chunk.copy_from_slice(&prev);
    }
}

#[derive(Clone)]
struct Enc {
    scheme: [u8; 4],
    iv_size: u8,
    const_iv: Option<[u8; 16]>,
    crypt: u8,
    skip: u8,
    kid: Kid,
}

fn enc(scheme: &[u8; 4], iv_size: u8) -> Enc {
    let pattern = matches!(scheme, b"cens" | b"cbcs");
    Enc {
        scheme: *scheme,
        iv_size,
        const_iv: None,
        crypt: if pattern { 1 } else { 0 },
        skip: if pattern { 9 } else { 0 },
        kid: KID1,
    }
}

/// The encrypted byte ranges of one protected range under a pattern.
fn blocks(len: usize, crypt: u8, skip: u8) -> Vec<(usize, usize)> {
    let whole = len / 16 * 16;
    if crypt == 0 && skip == 0 {
        return vec![(0, whole)];
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < whole {
        let n = (usize::from(crypt) * 16).min(whole - pos);
        out.push((pos, pos + n));
        pos += n + usize::from(skip) * 16;
    }
    out
}

/// Encrypts a sample in place as scheme says; subs are (clear, protected) pairs, or none for the whole sample.
fn encrypt(e: &Enc, key: &Key, iv: [u8; 16], subs: &[(u16, u32)], sample: &mut [u8]) {
    let whole = [(0u16, sample.len() as u32)];
    let subs = if subs.is_empty() { &whole[..] } else { subs };
    let mut ranges = Vec::new();
    let mut pos = 0;
    for &(clear, protected) in subs {
        let start = pos + usize::from(clear);
        let len = protected as usize;
        let parts: Vec<(usize, usize)> = match &e.scheme {
            b"cenc" => vec![(0, len)],
            b"cbc1" => vec![(0, len / 16 * 16)],
            _ => blocks(len, e.crypt, e.skip),
        };
        ranges.push(parts.into_iter().map(|(a, b)| (start + a, start + b)).collect::<Vec<_>>());
        pos = start + len;
    }
    let gather = |ranges: &[(usize, usize)], sample: &[u8]| -> Vec<u8> {
        ranges.iter().flat_map(|&(a, b)| sample[a..b].to_vec()).collect()
    };
    let scatter = |ranges: &[(usize, usize)], sample: &mut [u8], data: &[u8]| {
        let mut at = 0;
        for &(a, b) in ranges {
            sample[a..b].copy_from_slice(&data[at..at + b - a]);
            at += b - a;
        }
    };
    if &e.scheme == b"cbcs" {
        for r in &ranges {
            let mut data = gather(r, sample);
            cbc(key, &iv, &mut data);
            scatter(r, sample, &data);
        }
        return;
    }
    let all: Vec<(usize, usize)> = ranges.concat();
    let mut data = gather(&all, sample);
    if matches!(&e.scheme, b"cenc" | b"cens") {
        ctr(key, &iv, &mut data);
    } else {
        cbc(key, &iv, &mut data);
    }
    scatter(&all, sample, &data);
}

/// The fields of a tenc after its version and flags, as a seig entry has them too.
fn tenc_body(e: &Enc, protected: bool) -> Vec<u8> {
    let mut b = vec![0, e.crypt << 4 | e.skip, u8::from(protected), if protected { e.iv_size } else { 0 }];
    b.extend(e.kid);
    if let (Some(iv), true) = (e.const_iv, protected) {
        b.push(16);
        b.extend(iv);
    }
    b
}

fn sample_entry(e: Option<&Enc>, piff: bool, audio: bool) -> Vec<u8> {
    let (format, fields): (&[u8], usize) = if audio { (b"mp4a", 28) } else { (b"avc1", 78) };
    let mut body = vec![0u8; fields];
    body[7] = 1;
    body.extend(bx(if audio { b"esds" } else { b"avcC" }, &[1, 2, 3, 4]));
    let Some(e) = e else { return bx(format, &body) };
    let schi = if piff {
        let mut t = PIFF_TENC.to_vec();
        t.extend([0, 0, 0, 0, 0, 0, if &e.scheme == b"cbc1" { 2 } else { 1 }, e.iv_size]);
        t.extend(e.kid);
        bx(b"schi", &bx(b"uuid", &t))
    } else {
        bx(b"schi", &fb(b"tenc", 1, 0, &tenc_body(e, true)))
    };
    let scheme: &[u8] = if piff { b"piff" } else { &e.scheme };
    let sinf = [bx(b"frma", format), fb(b"schm", 0, 0, &[scheme, &[0, 1, 0, 0]].concat()), schi].concat();
    body.extend(bx(b"sinf", &sinf));
    bx(if audio { b"enca" } else { b"encv" }, &body)
}

struct TrackSpec {
    id: u32,
    entries: Vec<Option<Enc>>,
    piff: bool,
    audio: bool,
    groups: Vec<(Enc, bool)>,
}

fn track(id: u32, entries: Vec<Option<Enc>>) -> TrackSpec {
    TrackSpec { id, entries, piff: false, audio: false, groups: Vec::new() }
}

fn sgpd(groups: &[(Enc, bool)]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = groups.iter().map(|(e, p)| tenc_body(e, *p)).collect();
    let mut body = b"seig".to_vec();
    body.extend(0u32.to_be_bytes());
    body.extend((entries.len() as u32).to_be_bytes());
    for e in entries {
        body.extend((e.len() as u32).to_be_bytes());
        body.extend(e);
    }
    fb(b"sgpd", 1, 0, &body)
}

fn init(tracks: &[TrackSpec]) -> Vec<u8> {
    let mut moov = Vec::new();
    let mut trex = Vec::new();
    for t in tracks {
        let entries: Vec<u8> = t.entries.iter().flat_map(|e| sample_entry(e.as_ref(), t.piff, t.audio)).collect();
        let stsd = fb(b"stsd", 0, 0, &[&(t.entries.len() as u32).to_be_bytes()[..], &entries].concat());
        let mut stbl = [stsd, fb(b"stsz", 0, 0, &[0; 8])].concat();
        if !t.groups.is_empty() {
            stbl.extend(sgpd(&t.groups));
        }
        let tkhd = fb(b"tkhd", 0, 7, &[&[0; 8][..], &t.id.to_be_bytes(), &[0; 68]].concat());
        let minf = bx(b"minf", &bx(b"stbl", &stbl));
        moov.extend(bx(b"trak", &[tkhd, bx(b"mdia", &minf)].concat()));
        trex.extend(fb(b"trex", 0, 0, &[&t.id.to_be_bytes()[..], &1u32.to_be_bytes(), &[0; 12]].concat()));
    }
    moov.extend(fb(b"pssh", 0, 0, &[0; 20]));
    moov.extend(bx(b"mvex", &trex));
    [bx(b"ftyp", b"isom\0\0\0\0"), bx(b"moov", &moov)].concat()
}

/// One sample: its clear bytes, the encryption and key it gets (None for a clear one), its IV and its subsamples.
#[derive(Clone)]
struct Sample {
    data: Vec<u8>,
    enc: Option<(Enc, Key)>,
    iv: Vec<u8>,
    subs: Vec<(u16, u32)>,
}

fn sample(len: usize, seed: u8, enc: Option<(Enc, Key)>, subs: &[(u16, u32)]) -> Sample {
    let data = (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect();
    let iv_size = enc.as_ref().filter(|(e, _)| e.const_iv.is_none()).map_or(0, |(e, _)| e.iv_size);
    let iv = (0..iv_size).map(|i| seed.wrapping_add(i)).collect();
    Sample { data, enc, iv, subs: subs.to_vec() }
}

#[derive(Clone, Copy, PartialEq)]
enum AuxKind {
    Senc,
    Piff,
    SaizInMoof,
    SaizInMdat,
    Absent,
}

struct TrafSpec {
    id: u32,
    sdi: Option<u32>,
    samples: Vec<Sample>,
    aux: AuxKind,
    /// Base data offset mode: default-base-is-moof with a trun data offset, an absolute tfhd base, or neither.
    base: Base,
    sbgp: Vec<(u32, u32)>,
    local_groups: Vec<(Enc, bool)>,
    /// A version 1 saio, with a 64-bit offset.
    saio64: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Base {
    Moof,
    Absolute,
    Chained,
}

fn traf(id: u32, samples: Vec<Sample>) -> TrafSpec {
    TrafSpec {
        id,
        sdi: None,
        samples,
        aux: AuxKind::Senc,
        base: Base::Moof,
        sbgp: Vec::new(),
        local_groups: Vec::new(),
        saio64: false,
    }
}

fn aux_bytes(s: &Sample, subsamples: bool) -> Vec<u8> {
    let mut b = s.iv.clone();
    if subsamples {
        b.extend((s.subs.len() as u16).to_be_bytes());
        for &(c, p) in &s.subs {
            b.extend(c.to_be_bytes());
            b.extend(p.to_be_bytes());
        }
    }
    b
}

/// A moof and its mdat at file offset pos, the samples encrypted; the clear samples are what decrypt must give back.
fn fragment(trafs: &[TrafSpec], pos: u64) -> Vec<u8> {
    let build = |mdat_body: u64, aux_at: u64| -> Vec<u8> {
        let mut moof = fb(b"mfhd", 0, 0, &1u32.to_be_bytes());
        let mut data_at = mdat_body;
        for t in trafs {
            let subsamples = t.samples.iter().any(|s| !s.subs.is_empty());
            let mut flags = 0;
            let mut tfhd = t.id.to_be_bytes().to_vec();
            match t.base {
                Base::Moof => flags |= 0x2_0000,
                Base::Absolute => {
                    flags |= 1;
                    tfhd.extend(data_at.to_be_bytes());
                }
                Base::Chained => {}
            }
            if let Some(sdi) = t.sdi {
                flags |= 2;
                tfhd.extend(sdi.to_be_bytes());
            }
            let mut body = fb(b"tfhd", 0, flags, &tfhd);
            let mut trun = (t.samples.len() as u32).to_be_bytes().to_vec();
            let offset = t.base == Base::Moof;
            if offset {
                trun.extend((data_at.wrapping_sub(pos) as u32).to_be_bytes());
            }
            for s in &t.samples {
                trun.extend((s.data.len() as u32).to_be_bytes());
            }
            body.extend(fb(b"trun", 0, 0x200 | u32::from(offset), &trun));
            data_at += t.samples.iter().map(|s| s.data.len() as u64).sum::<u64>();
            let aux: Vec<Vec<u8>> = t.samples.iter().map(|s| aux_bytes(s, subsamples)).collect();
            let mut count_and_aux = (t.samples.len() as u32).to_be_bytes().to_vec();
            count_and_aux.extend(aux.concat());
            match t.aux {
                AuxKind::Senc => body.extend(fb(b"senc", 0, if subsamples { 2 } else { 0 }, &count_and_aux)),
                AuxKind::Piff => {
                    let uuid = [&PIFF_SENC[..], &[0, 0, 0, if subsamples { 2 } else { 0 }], &count_and_aux].concat();
                    body.extend(bx(b"uuid", &uuid));
                }
                AuxKind::SaizInMoof | AuxKind::SaizInMdat => {
                    let mut saiz = vec![0u8];
                    saiz.extend((t.samples.len() as u32).to_be_bytes());
                    saiz.extend(aux.iter().map(|a| a.len() as u8));
                    body.extend(fb(b"saiz", 0, 0, &saiz));
                    let base = if t.base == Base::Moof { pos } else { mdat_body };
                    // the saio box has 20 bytes, then the free box header
                    let at = if t.aux == AuxKind::SaizInMdat { aux_at } else { aux_at + 20 + 8 };
                    let offset = at.wrapping_sub(base);
                    body.extend(if t.saio64 {
                        fb(b"saio", 1, 0, &[&1u32.to_be_bytes()[..], &offset.to_be_bytes()].concat())
                    } else {
                        fb(b"saio", 0, 0, &[&1u32.to_be_bytes()[..], &(offset as u32).to_be_bytes()].concat())
                    });
                    if t.aux == AuxKind::SaizInMoof {
                        body.extend(bx(b"free", &aux.concat()));
                    }
                }
                AuxKind::Absent => {}
            }
            if !t.local_groups.is_empty() {
                body.extend(sgpd(&t.local_groups));
            }
            if !t.sbgp.is_empty() {
                let mut b = b"seig".to_vec();
                b.extend((t.sbgp.len() as u32).to_be_bytes());
                for &(n, g) in &t.sbgp {
                    b.extend(n.to_be_bytes());
                    b.extend(g.to_be_bytes());
                }
                body.extend(fb(b"sbgp", 0, 0, &b));
            }
            moof.extend(bx(b"traf", &body));
        }
        moof.extend(fb(b"pssh", 0, 0, &[0; 20]));
        bx(b"moof", &moof)
    };
    // the second pass knows the moof size, so the offsets
    let first = build(0, 0);
    let saiz_free_at = |moof: &[u8]| -> u64 {
        let at = moof.windows(4).position(|w| w == b"saio").map_or(0, |p| p - 4);
        pos + at as u64
    };
    let mdat_body = pos + first.len() as u64 + 8;
    let samples_len: u64 = trafs.iter().flat_map(|t| &t.samples).map(|s| s.data.len() as u64).sum();
    let in_mdat = trafs.iter().any(|t| t.aux == AuxKind::SaizInMdat);
    let aux_at = if in_mdat { mdat_body + samples_len } else { saiz_free_at(&first) };
    let moof = build(mdat_body, aux_at);
    let mut mdat = Vec::new();
    for t in trafs {
        for s in &t.samples {
            let mut d = s.data.clone();
            if let Some((e, key)) = &s.enc {
                let mut iv = e.const_iv.unwrap_or_default();
                if e.const_iv.is_none() {
                    iv[..s.iv.len()].copy_from_slice(&s.iv);
                }
                encrypt(e, key, iv, &s.subs, &mut d);
            }
            mdat.extend(d);
        }
    }
    if in_mdat {
        for t in trafs {
            let subsamples = t.samples.iter().any(|s| !s.subs.is_empty());
            mdat.extend(t.samples.iter().flat_map(|s| aux_bytes(s, subsamples)));
        }
    }
    [moof, bx(b"mdat", &mdat)].concat()
}

fn clear(trafs: &[TrafSpec]) -> Vec<u8> {
    trafs.iter().flat_map(|t| &t.samples).flat_map(|s| s.data.clone()).collect()
}

fn keys() -> Keys {
    Keys { by_kid: [(KID1, KEY1), (KID2, KEY2)].into(), by_track: HashMap::new() }
}

/// The sample bytes of a decrypted fragment: everything in its mdat, before any aux data there.
fn mdat_of(frag: &[u8], len: usize) -> Vec<u8> {
    let at = frag.windows(4).rposition(|w| w == b"mdat").unwrap() + 4;
    frag[at..at + len].to_vec()
}

fn has(b: &[u8], kind: &[u8]) -> bool {
    b.windows(4).any(|w| w == kind)
}

/// Builds, checks and decrypts one fragment, and asserts the clear samples come back and the length stays.
fn round_trip(tracks: &[TrackSpec], trafs: &[TrafSpec]) {
    round_trip_with(init(tracks), trafs);
}

fn round_trip_with(mut head: Vec<u8>, trafs: &[TrafSpec]) {
    let pos = head.len() as u64 + 1000;
    let mut frag = fragment(trafs, pos);
    let len = frag.len();
    let init = Init::new(&mut head, &keys()).unwrap();
    assert!(!has(&head, b"encv") && !has(&head, b"enca") && !has(&head, b"sinf") && !has(&head, b"pssh"));
    assert!(!has(&head, b"sgpd"));
    let moof_len = u32::from_be_bytes(frag[..4].try_into().unwrap()) as u64;
    let checked = init.check(&frag[..moof_len as usize], pos, len as u64 - moof_len).unwrap();
    assert_eq!(checked, trafs.iter().all(|t| t.aux != AuxKind::SaizInMdat));
    let protected = trafs.iter().flat_map(|t| &t.samples).filter(|s| s.enc.is_some()).count() as u64;
    assert_eq!(init.decrypt(&mut frag, Some(pos)).unwrap(), protected);
    assert_eq!(frag.len(), len);
    let want = clear(trafs);
    assert_eq!(mdat_of(&frag, want.len()), want);
    for kind in [b"senc", b"saiz", b"saio", b"pssh", b"sgpd", b"sbgp", b"uuid"] {
        assert!(!has(&frag[..moof_len as usize], kind), "{}", String::from_utf8_lossy(kind));
    }
}

fn subs(n: usize) -> Vec<(u16, u32)> {
    vec![(5, 100), (3, n as u32 - 108)]
}

#[test]
fn every_scheme_decrypts_with_and_without_subsamples() {
    for scheme in [b"cenc", b"cens", b"cbc1", b"cbcs"] {
        for iv_size in [8, 16] {
            for with_subs in [false, true] {
                let e = enc(scheme, iv_size);
                let s: Vec<Sample> = (0..3)
                    .map(|i| {
                        let n = 300 + i * 7;
                        sample(n, i as u8, Some((e.clone(), KEY1)), &if with_subs { subs(n) } else { vec![] })
                    })
                    .collect();
                round_trip(&[track(1, vec![Some(e.clone())])], &[traf(1, s)]);
            }
        }
    }
}

#[test]
fn a_pattern_with_no_skip_encrypts_every_whole_block() {
    for scheme in [b"cens", b"cbcs"] {
        let mut e = enc(scheme, 16);
        (e.crypt, e.skip) = (1, 0);
        let s = vec![sample(300, 1, Some((e.clone(), KEY1)), &subs(300)), sample(77, 2, Some((e.clone(), KEY1)), &[])];
        round_trip(&[track(1, vec![Some(e)])], &[traf(1, s)]);
    }
}

#[test]
fn a_constant_iv_needs_no_iv_in_the_senc() {
    let mut e = enc(b"cbcs", 0);
    e.const_iv = Some([9; 16]);
    let s = vec![sample(400, 1, Some((e.clone(), KEY1)), &subs(400)), sample(64, 2, Some((e.clone(), KEY1)), &[])];
    round_trip(&[track(1, vec![Some(e.clone())])], &[traf(1, s.clone())]);
    let mut t = traf(1, vec![sample(64, 3, Some((e.clone(), KEY1)), &[])]);
    t.aux = AuxKind::Absent;
    round_trip(&[track(1, vec![Some(e)])], &[t]);
}

#[test]
fn seig_groups_of_the_moov_and_the_moof_give_their_own_kid_and_clear_samples() {
    let e1 = enc(b"cenc", 8);
    let mut e2 = e1.clone();
    e2.kid = KID2;
    let mut t = track(1, vec![Some(e1.clone())]);
    t.groups = vec![(e2.clone(), true)];
    let mut f = traf(
        1,
        vec![
            sample(200, 1, Some((e1.clone(), KEY1)), &[]),
            sample(200, 2, Some((e2.clone(), KEY2)), &[]),
            sample(200, 3, Some((e2.clone(), KEY2)), &[]),
            sample(200, 4, None, &[]),
            sample(200, 5, Some((e1.clone(), KEY1)), &[]),
        ],
    );
    // the clear sample's group has an IV size of 0
    f.samples[3].iv.clear();
    f.local_groups = vec![(e2.clone(), false)];
    f.sbgp = vec![(1, 0), (2, 1), (1, 0x10001)];
    round_trip(&[t], &[f]);
}

#[test]
fn decrypt_kids_names_the_kids_of_the_protected_samples_of_each_traf() {
    let e1 = enc(b"cenc", 8);
    let mut e2 = e1.clone();
    e2.kid = KID2;
    let mut t = track(1, vec![Some(e1.clone())]);
    t.groups = vec![(e2.clone(), true)];
    let mut rotated =
        traf(1, vec![sample(200, 1, Some((e2.clone(), KEY2)), &[]), sample(200, 2, Some((e2.clone(), KEY2)), &[])]);
    rotated.sbgp = vec![(2, 1)];
    let mut clear_group = traf(1, vec![sample(200, 3, None, &[])]);
    clear_group.samples[0].iv.clear();
    clear_group.local_groups = vec![(e2.clone(), false)];
    clear_group.sbgp = vec![(1, 0x10001)];
    let plain = traf(1, vec![sample(200, 4, Some((e1.clone(), KEY1)), &[])]);
    let mut head = init(&[t]);
    let mut frag = fragment(&[rotated, clear_group, plain], 0);
    let mut kids = Vec::new();
    Init::new(&mut head, &keys()).unwrap().decrypt_kids(&mut frag, Some(0), &mut kids).unwrap();
    assert_eq!(kids, vec![vec![KID2], vec![], vec![KID1]]);
}

#[test]
fn a_second_sample_entry_and_a_second_track_take_their_own_path() {
    let e = enc(b"cenc", 16);
    let mut clear_entry = traf(1, vec![sample(100, 1, None, &[])]);
    clear_entry.sdi = Some(2);
    round_trip(&[track(1, vec![Some(e.clone()), None])], &[clear_entry]);

    let mut audio = track(2, vec![Some(enc(b"cbc1", 16))]);
    audio.audio = true;
    let mut first = traf(1, vec![sample(250, 1, Some((e.clone(), KEY1)), &subs(250))]);
    first.base = Base::Absolute;
    let mut second = traf(
        2,
        vec![sample(96, 2, Some((enc(b"cbc1", 16), KEY1)), &[]), sample(50, 3, Some((enc(b"cbc1", 16), KEY1)), &[])],
    );
    second.base = Base::Chained;
    round_trip(&[track(1, vec![Some(e)]), audio], &[first, second]);
}

#[test]
fn piff_boxes_and_saiz_saio_aux_data_are_read() {
    let e = enc(b"cenc", 8);
    let mut piff = track(1, vec![Some(e.clone())]);
    piff.piff = true;
    let mut f = traf(
        1,
        vec![
            sample(300, 1, Some((e.clone(), KEY1)), &subs(300)),
            sample(30, 2, Some((e.clone(), KEY1)), &subs(130)[..0]),
        ],
    );
    f.aux = AuxKind::Piff;
    round_trip(&[piff], &[f]);
    let cbc1 = enc(b"cbc1", 16);
    let mut piff = track(1, vec![Some(cbc1.clone())]);
    piff.piff = true;
    let mut f = traf(1, vec![sample(96, 1, Some((cbc1.clone(), KEY1)), &[])]);
    f.aux = AuxKind::Piff;
    round_trip(&[piff], &[f]);
    for (aux, saio64) in [(AuxKind::SaizInMoof, false), (AuxKind::SaizInMdat, false), (AuxKind::SaizInMdat, true)] {
        let mut f = traf(
            1,
            vec![
                sample(300, 1, Some((e.clone(), KEY1)), &subs(300)),
                sample(310, 2, Some((e.clone(), KEY1)), &subs(310)),
            ],
        );
        f.aux = aux;
        f.saio64 = saio64;
        round_trip(&[track(1, vec![Some(e.clone())])], &[f]);
    }
}

#[test]
fn the_ctr_counter_wraps_in_its_low_64_bits() {
    let aes = Aes::new(&KEY1);
    let mut iv = [7u8; 16];
    iv[8..].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
    let mut want: Vec<u8> = (0..80).collect();
    let mut got = want.clone();
    ctr(&KEY1, &iv, &mut want);
    // two calls, the first ending inside a block, as two subsamples do
    let mut c = Ctr { iv, ecount: [0; 16], num: 0 };
    let (a, b) = got.split_at_mut(21);
    aes.ctr(&mut c, a);
    aes.ctr(&mut c, b);
    assert_eq!(got, want);
}

fn find_box(b: &[u8], kind: &[u8]) -> usize {
    b.windows(4).position(|w| w == kind).unwrap() - 4
}

#[test]
fn a_clear_tenc_default_still_decrypts_the_samples_of_a_protected_seig_group() {
    let e = enc(b"cenc", 8);
    let mut t = track(1, vec![Some(e.clone())]);
    t.groups = vec![(e.clone(), true)];
    let mut head = init(&[t]);
    let at = find_box(&head, b"tenc");
    // isProtected and the IV size of the tenc default
    head[at + 14..at + 16].fill(0);
    let mut f = traf(1, (0..3).map(|i| sample(64, i, Some((e.clone(), KEY1)), &[])).collect());
    f.sbgp = vec![(3, 1)];
    round_trip_with(head, &[f]);
}

#[test]
fn a_senc_that_does_not_fit_its_samples_is_refused() {
    let (e8, e16) = (enc(b"cenc", 8), enc(b"cenc", 16));
    let tracks = || [track(1, vec![Some(e8.clone())])];
    // IVs of 16 bytes where the tenc says 8
    let s: Vec<Sample> = (0..3).map(|i| sample(64, i, Some((e16.clone(), KEY1)), &[])).collect();
    assert_eq!(refused(&tracks(), &[traf(1, s)], &keys()).reason, "structure");

    // a senc box of 12 bytes, whose sample count would be read from the box after it
    let s: Vec<Sample> = (0..24).map(|i| sample(32, i, Some((e8.clone(), KEY1)), &[])).collect();
    let mut head = init(&tracks());
    let mut frag = fragment(&[traf(1, s)], 0);
    let at = find_box(&frag, b"senc");
    let size = 8 + 4 + 4 + 24 * 8;
    let short = [fb(b"senc", 0, 0, &[]), bx(b"free", &[0; 16]), bx(b"free", &vec![0; size - 12 - 24 - 8])].concat();
    frag[at..at + size].copy_from_slice(&short);
    assert_eq!(Init::new(&mut head, &keys()).unwrap().decrypt(&mut frag, Some(0)).unwrap_err().reason, "structure");
}

fn refused(tracks: &[TrackSpec], trafs: &[TrafSpec], keys: &Keys) -> Refusal {
    let mut head = init(tracks);
    let mut frag = fragment(trafs, 0);
    match Init::new(&mut head, keys) {
        Err(r) => r,
        Ok(init) => init.decrypt(&mut frag, Some(0)).unwrap_err(),
    }
}

#[test]
fn what_it_cannot_decrypt_with_certainty_is_refused_with_its_reason() {
    let e = enc(b"cenc", 8);
    let one = || vec![traf(1, vec![sample(64, 1, Some((e.clone(), KEY1)), &[])])];
    let r = refused(&[track(1, vec![Some(e.clone())])], &one(), &Keys::default());
    assert_eq!(
        (r.reason, r.message.as_str()),
        ("no_key", "no content key for KID 01010101010101010101010101010101 of track 1")
    );
    let by_track = Keys { by_kid: HashMap::new(), by_track: [(1, KEY1)].into() };
    let mut head = init(&[track(1, vec![Some(e.clone())])]);
    let mut frag = fragment(&one(), 0);
    assert_eq!(Init::new(&mut head, &by_track).unwrap().decrypt(&mut frag, Some(0)), Ok(1));

    let mut other = e.clone();
    other.scheme = *b"sm4c";
    assert_eq!(refused(&[track(1, vec![Some(other)])], &one(), &keys()).reason, "scheme");
    assert_eq!(refused(&[track(2, vec![Some(e.clone())])], &one(), &keys()).reason, "structure");
    let zero = vec![traf(0, vec![sample(64, 1, Some((e.clone(), KEY1)), &[])])];
    assert_eq!(refused(&[track(0, vec![Some(e.clone())])], &zero, &keys()).message, "a track with ID 0");

    let mut head = init(&[track(1, vec![Some(e.clone())])]);
    let init = Init::new(&mut head, &keys()).unwrap();
    let mut frag = fragment(&one(), 0);
    let cut = frag.len() - 10;
    assert_eq!(init.decrypt(&mut frag[..cut], Some(0)).unwrap_err().reason, "structure");
    // a sample that reaches past the fragment: the mdat is cut but its size field and the trun stay
    let mut short = fragment(&one(), 0);
    short.truncate(short.len() - 10);
    let at = short.windows(4).position(|w| w == b"mdat").unwrap() - 4;
    let size = (short.len() - at) as u32;
    short[at..at + 4].copy_from_slice(&size.to_be_bytes());
    assert_eq!(
        init.decrypt(&mut short, Some(0)).unwrap_err().message,
        "a sample at byte 1077 lies outside its fragment".replace("1077", &(at as u64 + 8).to_string())
    );
}

#[test]
fn mutated_fragments_never_panic() {
    let e = enc(b"cbcs", 16);
    let mut t = track(1, vec![Some(e.clone()), None]);
    t.groups = vec![(e.clone(), true)];
    let mut f = traf(1, (0..4).map(|i| sample(200 + i, i as u8, Some((e.clone(), KEY1)), &subs(200 + i))).collect());
    f.sbgp = vec![(2, 1), (1, 0x10001)];
    f.local_groups = vec![(e.clone(), true)];
    let mut g = traf(1, vec![sample(100, 9, Some((e.clone(), KEY1)), &[])]);
    g.aux = AuxKind::SaizInMdat;
    g.base = Base::Chained;
    let head = init(&[t]);
    let frag = fragment(&[f, g], 5000);
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut rand = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..20_000 {
        let (mut h, mut b) = (head.clone(), frag.clone());
        let target = if round % 4 == 0 { &mut h } else { &mut b };
        for _ in 0..1 + rand() % 4 {
            let at = (rand() % target.len() as u64) as usize;
            target[at] = match rand() % 4 {
                0 => 0,
                1 => 0xff,
                2 => target[at] ^ (1 << (rand() % 8)),
                _ => rand() as u8,
            };
        }
        if let Ok(init) = Init::new(&mut h, &keys()) {
            let _ = init.check(&b[..b.len().min(800)], 5000, b.len() as u64);
            let _ = init.decrypt(&mut b, Some(5000));
        }
    }
}

#[test]
fn a_fragment_with_no_known_position_refuses_an_absolute_base_offset() {
    let e = enc(b"cenc", 8);
    let mut head = init(&[track(1, vec![Some(e.clone())])]);
    let t = TrafSpec { base: Base::Absolute, ..traf(1, vec![sample(64, 1, Some((e, KEY1)), &[])]) };
    let mut frag = fragment(&[t], 0);
    let init = Init::new(&mut head, &keys()).unwrap();
    assert_eq!(init.decrypt(&mut frag.clone(), None).unwrap_err().reason, "base_offset");
    assert_eq!(init.decrypt(&mut frag, Some(0)), Ok(1));
}

/// A whole encrypted file of three cenc fragments, its clear samples and its keys.
pub(crate) fn whole_file() -> (Vec<u8>, Vec<u8>, Keys) {
    let e = enc(b"cenc", 8);
    let mut file = init(&[track(1, vec![Some(e.clone())])]);
    let mut clear_samples = Vec::new();
    for i in 0..3u8 {
        let t =
            traf(1, (0..4).map(|s| sample(300 + usize::from(s), i * 4 + s, Some((e.clone(), KEY1)), &[])).collect());
        clear_samples.extend(clear(std::slice::from_ref(&t)));
        file.extend(fragment(&[t], file.len() as u64));
    }
    (file, clear_samples, keys())
}

/// The start of each moof of a whole file, then its length: where its init and its segments end.
pub(crate) fn cuts(file: &[u8]) -> Vec<usize> {
    let boxes = children(file, 0, file.len()).unwrap();
    boxes.iter().filter(|b| b.is(b"moof")).map(|b| b.start).chain([file.len()]).collect()
}

/// The bytes of a whole file decrypted at once, the expected output of a merge or a decrypt of it.
pub(crate) fn decrypted(file: &[u8], keys: &Keys) -> Vec<u8> {
    let first = cuts(file)[0];
    let mut whole = file.to_vec();
    let mut head = whole[..first].to_vec();
    Init::new(&mut head, keys).unwrap().decrypt(&mut whole[first..], Some(first as u64)).unwrap();
    whole[..first].copy_from_slice(&head);
    whole
}
