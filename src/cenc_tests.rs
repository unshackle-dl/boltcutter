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

/// Builds and decrypts one fragment, and asserts the clear samples come back and the length stays.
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
    let moof_len = u32_at(&frag, 0).unwrap() as usize;
    let protected = trafs.iter().flat_map(|t| &t.samples).filter(|s| s.enc.is_some()).count() as u64;
    assert_eq!(init.decrypt(&mut frag, Some(pos)).unwrap(), protected);
    assert_eq!(frag.len(), len);
    let want = clear(trafs);
    assert_eq!(mdat_of(&frag, want.len()), want);
    for kind in [b"senc", b"saiz", b"saio", b"pssh", b"sgpd", b"sbgp", b"uuid"] {
        assert!(!has(&frag[..moof_len], kind), "{}", String::from_utf8_lossy(kind));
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
fn aux_data_one_byte_past_the_fragment_or_across_the_end_of_the_moof_is_refused() {
    let e = enc(b"cenc", 8);
    let mut f = traf(1, vec![sample(64, 1, Some((e.clone(), KEY1)), &[])]);
    f.aux = AuxKind::SaizInMdat;
    let frag = fragment(&[f], 0);
    let init = Init::new(&mut init(&[track(1, vec![Some(e)])]), &keys()).unwrap();
    let at = find_box(&frag, b"saio") + 16;
    for offset in [u32_at(&frag, at).unwrap() + 1, u32_at(&frag, 0).unwrap() - 1] {
        let mut frag = frag.clone();
        frag[at..at + 4].copy_from_slice(&offset.to_be_bytes());
        let want = format!("the auxiliary data at byte {offset} lies outside its fragment");
        assert_eq!(init.decrypt(&mut frag, Some(0)).unwrap_err().message, want);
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
    short.truncate(short.len() - 1);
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

/// The fragment with extra boxes at the end of its one traf; its trun data offset from the moof moves with them.
fn grown(frag: &[u8], extra: &[u8]) -> Vec<u8> {
    let at = find_box(frag, b"traf");
    let end = at + u32_at(frag, at).unwrap() as usize;
    let mut out = [&frag[..end], extra, &frag[end..]].concat();
    let trun = find_box(&out, b"trun");
    for field in [0, at, trun + 16] {
        let n = u32_at(&out, field).unwrap() + extra.len() as u32;
        out[field..field + 4].copy_from_slice(&n.to_be_bytes());
    }
    out
}

/// A moov of track 1 with one cenc entry, the trex default sample size set to size.
fn init_with_size(e: &Enc, size: u32) -> Vec<u8> {
    let mut head = init(&[track(1, vec![Some(e.clone())])]);
    let at = find_box(&head, b"trex") + 24;
    head[at..at + 4].copy_from_slice(&size.to_be_bytes());
    head
}

/// A fragment at byte 0 of n encrypted 64-byte samples of track 1: its tfhd has the flags tf (with default-base-is-moof)
/// and the fields after the track ID, its trun gives no sample sizes; and the clear samples.
fn sized_fragment(e: &Enc, tf: u32, fields: &[u8], n: u8) -> (Vec<u8>, Vec<u8>) {
    let samples: Vec<Sample> = (0..n).map(|i| sample(64, i, Some((e.clone(), KEY1)), &[])).collect();
    let tfhd = fb(b"tfhd", 0, 0x2_0000 | tf, &[&1u32.to_be_bytes()[..], fields].concat());
    let ivs: Vec<u8> = samples.iter().flat_map(|s| s.iv.clone()).collect();
    let senc = fb(b"senc", 0, 0, &[&u32::from(n).to_be_bytes()[..], &ivs].concat());
    let moof_len = 8 + 16 + 8 + tfhd.len() + 20 + senc.len();
    let trun = fb(b"trun", 0, 1, &[&u32::from(n).to_be_bytes()[..], &(moof_len as u32 + 8).to_be_bytes()].concat());
    let moof =
        bx(b"moof", &[fb(b"mfhd", 0, 0, &1u32.to_be_bytes()), bx(b"traf", &[tfhd, trun, senc].concat())].concat());
    assert_eq!(moof.len(), moof_len);
    let mut mdat = Vec::new();
    for s in &samples {
        let mut d = s.data.clone();
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&s.iv);
        encrypt(e, &KEY1, iv, &[], &mut d);
        mdat.extend(d);
    }
    let want = samples.iter().flat_map(|s| s.data.clone()).collect();
    ([moof, bx(b"mdat", &mdat)].concat(), want)
}

#[test]
fn a_tfhd_default_size_or_else_the_trex_one_sizes_a_trun_with_no_sample_sizes() {
    let e = enc(b"cenc", 8);
    let dur = 1000u32.to_be_bytes();
    for (tf, fields, trex) in [
        (2 | 8 | 0x10, [&1u32.to_be_bytes()[..], &dur, &64u32.to_be_bytes()].concat(), 0),
        (8 | 0x10, [&dur[..], &64u32.to_be_bytes()].concat(), 0),
        (0x10, 64u32.to_be_bytes().to_vec(), 32),
        (0, Vec::new(), 64),
    ] {
        let (mut frag, want) = sized_fragment(&e, tf, &fields, 3);
        let init = Init::new(&mut init_with_size(&e, trex), &keys()).unwrap();
        assert_eq!(init.decrypt(&mut frag, Some(0)), Ok(3), "{tf:x}");
        assert_eq!(mdat_of(&frag, want.len()), want, "{tf:x}");
    }
}

#[test]
fn a_moof_of_more_than_max_samples_is_refused_across_its_trafs() {
    let e = enc(b"cenc", 8);
    let trun = |n: u32| fb(b"trun", 0, 0, &n.to_be_bytes());
    let clear_traf =
        |n: u32| bx(b"traf", &[fb(b"tfhd", 0, 0x2_0002, &[1, 2].map(u32::to_be_bytes).concat()), trun(n)].concat());
    let half = (MAX_SAMPLES / 2 + 1) as u32;
    let mut head = init(&[track(1, vec![Some(e), None])]);
    let init = Init::new(&mut head, &keys()).unwrap();
    let mut frag = [bx(b"moof", &[clear_traf(half), clear_traf(half)].concat()), bx(b"mdat", &[])].concat();
    let r = init.decrypt(&mut frag, Some(0)).unwrap_err();
    assert_eq!((r.reason, r.message.as_str()), ("structure", "a moof of more than 16777216 samples"));
}

#[test]
fn a_tfhd_that_lacks_or_misnames_what_the_traf_needs_is_refused_in_order() {
    let e = enc(b"cenc", 8);
    let one = |sdi: Option<u32>, base: Base| {
        let mut t = traf(1, vec![sample(64, 1, Some((e.clone(), KEY1)), &[])]);
        (t.sdi, t.base) = (sdi, base);
        t
    };
    let message = |frag: &mut Vec<u8>, pos: Option<u64>| {
        let mut head = init(&[track(1, vec![Some(e.clone())])]);
        let r = Init::new(&mut head, &keys()).unwrap().decrypt(frag, pos).unwrap_err();
        format!("{}: {}", r.reason, r.message)
    };
    let mut no_tfhd = fragment(&[one(None, Base::Moof)], 0);
    let at = find_box(&no_tfhd, b"tfhd");
    no_tfhd[at + 4..at + 8].copy_from_slice(b"free");
    assert_eq!(message(&mut no_tfhd, Some(0)), "structure: a traf with no tfhd");
    for sdi in [0, 2] {
        let want = format!("structure: a tfhd names sample entry {sdi} of 1");
        assert_eq!(message(&mut fragment(&[one(Some(sdi), Base::Moof)], 0), Some(0)), want);
    }
    let mut both = fragment(&[one(Some(2), Base::Absolute)], 0);
    assert_eq!(message(&mut both.clone(), None), "base_offset: a tfhd of track 1 names an absolute base offset");
    assert_eq!(message(&mut both, Some(0)), "structure: a tfhd names sample entry 2 of 1");
    // no base flag in the first traf: its data starts at the moof
    for pos in [0, 100] {
        let mut chained = fragment(&[one(None, Base::Chained)], pos);
        let want = format!("structure: a sample at byte {pos} lies outside its fragment");
        assert_eq!(message(&mut chained, Some(pos)), want);
    }
}

#[test]
fn a_clear_entry_traf_places_the_next_traf_and_skips_its_own_aux_boxes() {
    let e = enc(b"cenc", 8);
    let tracks = || [track(1, vec![Some(e.clone()), None])];
    let trafs = |clear: Vec<Sample>| {
        let mut clear_traf = traf(1, clear);
        clear_traf.sdi = Some(2);
        let mut next = traf(1, vec![sample(64, 3, Some((e.clone(), KEY1)), &[])]);
        next.base = Base::Chained;
        [clear_traf, next]
    };
    let mut head = init(&tracks());
    let mut frag = fragment(&trafs(vec![sample(100, 1, None, &[]), sample(50, 2, None, &[])]), 0);
    let senc = find_box(&frag, b"senc");
    // a senc count that a traf of encrypted samples refuses
    frag[senc + 12..senc + 16].copy_from_slice(&7u32.to_be_bytes());
    let mut kids = Vec::new();
    let init = Init::new(&mut head, &keys()).unwrap();
    assert_eq!(init.decrypt_kids(&mut frag, Some(0), &mut kids), Ok(1));
    assert_eq!(kids, vec![vec![], vec![KID1]]);
    assert_eq!(&frag[senc + 4..senc + 8], b"free");
    round_trip(&tracks(), &trafs(vec![sample(100, 1, None, &[])]));
}

#[test]
fn a_senc_wins_over_a_piff_senc_and_typed_saiz_saio_count_only_for_cenc_types() {
    let e = enc(b"cenc", 8);
    let tracks = || [track(1, vec![Some(e.clone())])];
    let samples = || (0..3).map(|i| sample(64, i, Some((e.clone(), KEY1)), &[])).collect::<Vec<_>>();
    let decrypt = |frag: &mut Vec<u8>| {
        let mut head = init(&tracks());
        Init::new(&mut head, &keys()).unwrap().decrypt(frag, Some(0))
    };
    let junk_senc = fb(b"senc", 0, 0, &9u32.to_be_bytes());
    let junk_piff = bx(b"uuid", &[&PIFF_SENC[..], &[0; 4], &9u32.to_be_bytes()].concat());
    // a senc after a PIFF senc wins
    let mut t = traf(1, samples());
    t.aux = AuxKind::Piff;
    let mut frag = grown(&fragment(&[t], 0), &junk_senc);
    assert_eq!(decrypt(&mut frag).unwrap_err().message, "a senc of 9 samples in a traf of 3");
    // a PIFF senc after a senc does not
    let mut frag = grown(&fragment(&[traf(1, samples())], 0), &junk_piff);
    assert_eq!(decrypt(&mut frag), Ok(3));
    assert!(!has(&frag[..find_box(&frag, b"mdat")], b"uuid"));
    let typed = |kind: &[u8; 4]| {
        let saiz = fb(b"saiz", 0, 1, &[&kind[..], &[0; 4], &[8], &3u32.to_be_bytes()].concat());
        let saio = fb(b"saio", 0, 1, &[&kind[..], &[0; 4], &1u32.to_be_bytes(), &[0; 4]].concat());
        [saiz, saio].concat()
    };
    let mut frag = grown(&fragment(&[traf(1, samples())], 0), &typed(b"xxxx"));
    assert_eq!(decrypt(&mut frag), Ok(3));
    assert!(has(&frag, b"saiz") && has(&frag, b"saio"), "a box of another aux type stays");
    let mut frag = grown(&fragment(&[traf(1, samples())], 0), &typed(b"cenc"));
    assert_eq!(decrypt(&mut frag), Ok(3));
    assert!(!has(&frag[..find_box(&frag, b"mdat")], b"saiz") && !has(&frag[..find_box(&frag, b"mdat")], b"saio"));
    // a saiz with no saio gives no aux data, so no IV
    let mut t = traf(1, samples());
    t.aux = AuxKind::Absent;
    let mut frag = grown(&fragment(&[t], 0), &typed(b"cenc")[..25]);
    assert!(has(&frag, b"saiz") && !has(&frag, b"saio"));
    assert_eq!(decrypt(&mut frag).unwrap_err().message, "no IV for a sample of track 1");
}

/// A PIFF senc box with its override fields: algorithm, IV size and KID, then the IVs of the samples.
fn piff_override(algorithm: u32, iv_size: u8, kid: Kid, samples: &[Sample]) -> Vec<u8> {
    let mut b = PIFF_SENC.to_vec();
    b.extend([0, 0, 0, 1]);
    b.extend((algorithm << 8 | u32::from(iv_size)).to_be_bytes());
    b.extend(kid);
    b.extend((samples.len() as u32).to_be_bytes());
    b.extend(samples.iter().flat_map(|s| s.iv.clone()));
    bx(b"uuid", &b)
}

/// A fragment whose encryption a PIFF senc box gives: its bytes, its clear samples and the KIDs that encrypt them.
pub(crate) struct PiffFragment {
    pub(crate) bytes: Vec<u8>,
    pub(crate) clear: Vec<u8>,
    pub(crate) kids: Vec<Kid>,
}

/// The init of a cenc track with 8-byte IVs, a fragment for each form of the PIFF senc, and the keys: no override, the
/// KID of an override, clear samples, and an override with 16-byte IVs.
pub(crate) fn piff_fragments() -> (Vec<u8>, Vec<PiffFragment>, Keys) {
    let own = enc(b"cenc", 8);
    let other = |iv_size| Some((Enc { kid: KID2, ..enc(b"cenc", iv_size) }, KEY2));
    let forms = [
        (Some((own.clone(), KEY1)), None),
        (other(8), Some((1, 8, KID2))),
        (None, Some((0, 0, [0; 16]))),
        (other(16), Some((1, 16, KID2))),
    ];
    let fragments = forms.into_iter().zip(0..).map(|((enc, header), seed)| {
        let kids = enc.iter().map(|(e, _)| e.kid).collect();
        let samples: Vec<Sample> = (0..3).map(|i| sample(64, seed * 3 + i, enc.clone(), &[])).collect();
        let mut t = traf(1, samples.clone());
        t.aux = if header.is_none() { AuxKind::Piff } else { AuxKind::Absent };
        let clear = clear(std::slice::from_ref(&t));
        let mut bytes = fragment(&[t], 0);
        if let Some((algorithm, iv_size, kid)) = header {
            bytes = grown(&bytes, &piff_override(algorithm, iv_size, kid, &samples));
        }
        PiffFragment { bytes, clear, kids }
    });
    (init(&[track(1, vec![Some(own)])]), fragments.collect(), keys())
}

#[test]
fn a_piff_senc_override_sets_the_encryption_of_its_traf_or_is_refused() {
    let entry = enc(b"cenc", 16);
    let mut e2 = enc(b"cenc", 8);
    e2.kid = KID2;
    let run = |samples: Vec<Sample>, piff: Vec<u8>| {
        let mut t = traf(1, samples);
        t.aux = AuxKind::Absent;
        let mut frag = grown(&fragment(&[t], 0), &piff);
        let mut head = init(&[track(1, vec![Some(entry.clone())])]);
        let mut kids = Vec::new();
        let r = Init::new(&mut head, &keys()).unwrap().decrypt_kids(&mut frag, Some(0), &mut kids);
        (r.map_err(|r| format!("{}: {}", r.reason, r.message)), kids, frag)
    };
    let s: Vec<Sample> = (0..3).map(|i| sample(64, i, Some((e2.clone(), KEY2)), &[])).collect();
    let (got, kids, frag) = run(s.clone(), piff_override(1, 8, KID2, &s));
    assert_eq!((got, kids), (Ok(3), vec![vec![KID2]]));
    assert_eq!(mdat_of(&frag, 192), clear(&[traf(1, s.clone())]));
    let plain: Vec<Sample> = (0..2).map(|i| sample(64, i, None, &[])).collect();
    let (got, kids, frag) = run(plain.clone(), piff_override(0, 0, [0; 16], &plain));
    assert_eq!((got, kids), (Ok(0), vec![vec![]]));
    assert_eq!(mdat_of(&frag, 128), clear(&[traf(1, plain)]));
    for (algorithm, iv_size, want) in [
        (2, 8, "scheme: a PIFF senc with algorithm 2 in a Cenc track"),
        (2, 4, "scheme: a PIFF senc with algorithm 2 in a Cenc track"),
        (1, 4, "structure: a PIFF senc with an IV of 4 bytes"),
    ] {
        assert_eq!(run(s.clone(), piff_override(algorithm, iv_size, KID2, &s)).0, Err(want.to_owned()));
    }
}

#[test]
fn a_senc_count_flags_and_sizes_are_checked_with_these_messages() {
    let e = enc(b"cenc", 8);
    let tracks = || [track(1, vec![Some(e.clone())])];
    let message = |frag: &mut Vec<u8>, keys: &Keys| {
        let mut head = init(&tracks());
        let r = Init::new(&mut head, keys).unwrap().decrypt(frag, Some(0));
        r.map_err(|r| format!("{}: {}", r.reason, r.message))
    };
    let samples = || (0..3).map(|i| sample(64, i, Some((e.clone(), KEY1)), &[])).collect::<Vec<_>>();
    let mut frag = fragment(&[traf(1, samples())], 0);
    let senc = find_box(&frag, b"senc");
    // flag 1 of a CENC senc names no override
    frag[senc + 11] |= 1;
    assert_eq!(message(&mut frag.clone(), &keys()), Ok(3));
    frag[senc + 12..senc + 16].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(message(&mut frag.clone(), &keys()), Err("structure: a senc of 2 samples in a traf of 3".to_owned()));
    frag[senc + 12..senc + 16].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(message(&mut frag, &keys()), Err("structure: no IV for a sample of track 1".to_owned()));
    let mut cbcs = enc(b"cbcs", 0);
    cbcs.const_iv = Some([9; 16]);
    let t = traf(1, vec![sample(64, 1, Some((cbcs.clone(), KEY1)), &[])]);
    let mut head = init(&[track(1, vec![Some(cbcs.clone())])]);
    let mut frag = fragment(std::slice::from_ref(&t), 0);
    let senc = find_box(&frag, b"senc");
    frag[senc + 12..senc + 16].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(Init::new(&mut head, &keys()).unwrap().decrypt(&mut frag, Some(0)), Ok(1));
    assert_eq!(mdat_of(&frag, 64), clear(&[t]));

    let wide: Vec<Sample> = (0..3).map(|i| sample(64, i, Some((enc(b"cenc", 16), KEY1)), &[])).collect();
    let mut frag = fragment(&[traf(1, wide)], 0);
    assert_eq!(
        message(&mut frag, &keys()),
        Err("structure: a senc of 48 bytes, of which its samples read 24".to_owned())
    );
    let mut frag = fragment(&[traf(1, vec![sample(300, 1, Some((e.clone(), KEY1)), &subs(300))])], 0);
    let senc = find_box(&frag, b"senc");
    // the clear bytes of the first subsample: 6 where 5
    frag[senc + 16 + 8 + 2 + 1] = 6;
    let want = "structure: the subsamples of a 300-byte sample of track 1 add up to 301";
    assert_eq!(message(&mut frag.clone(), &keys()), Err(want.to_owned()));
    let no_key = "no_key: no content key for KID 01010101010101010101010101010101 of track 1";
    assert_eq!(message(&mut frag, &Keys::default()), Err(no_key.to_owned()));
    let mut frag = fragment(&[traf(1, samples())], 0);
    let senc = find_box(&frag, b"senc");
    frag[senc + 12..senc + 16].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(message(&mut frag, &Keys::default()), Err(no_key.to_owned()));
}

#[test]
fn a_missing_seig_group_is_refused_and_a_sample_outside_comes_before_a_missing_key() {
    let e = enc(b"cenc", 8);
    let t = || TrackSpec { groups: vec![(e.clone(), true)], ..track(1, vec![Some(e.clone())]) };
    let message = |sbgp: Vec<(u32, u32)>| {
        let mut f = traf(1, vec![sample(64, 1, Some((e.clone(), KEY1)), &[])]);
        f.local_groups = vec![(e.clone(), true)];
        f.sbgp = sbgp;
        let mut head = init(&[t()]);
        let mut frag = fragment(&[f], 0);
        let r = Init::new(&mut head, &keys()).unwrap().decrypt(&mut frag, Some(0)).unwrap_err();
        format!("{}: {}", r.reason, r.message)
    };
    assert_eq!(message(vec![(1, 2)]), "structure: an sbgp names seig group 2");
    assert_eq!(message(vec![(1, 0x10002)]), "structure: an sbgp names fragment seig group 65538");
    let one = || vec![traf(1, vec![sample(64, 1, Some((e.clone(), KEY1)), &[])])];
    let mut short = fragment(&one(), 0);
    short.truncate(short.len() - 10);
    let at = find_box(&short, b"mdat");
    let size = (short.len() - at) as u32;
    short[at..at + 4].copy_from_slice(&size.to_be_bytes());
    let mut head = init(&[t()]);
    let r = Init::new(&mut head, &Keys::default()).unwrap().decrypt(&mut short, Some(0)).unwrap_err();
    assert_eq!(r.message, format!("a sample at byte {} lies outside its fragment", at + 8));
}

#[test]
fn an_unprotected_seig_sample_still_reads_its_aux_data() {
    let e = enc(b"cenc", 8);
    let mut f = traf(
        1,
        vec![
            sample(300, 1, Some((e.clone(), KEY1)), &subs(300)),
            sample(300, 2, None, &subs(300)),
            sample(300, 3, Some((e.clone(), KEY1)), &subs(300)),
        ],
    );
    f.local_groups = vec![(e.clone(), false)];
    f.sbgp = vec![(1, 0), (1, 0x10001), (1, 0)];
    round_trip(&[track(1, vec![Some(e)])], &[f]);
}

#[test]
fn a_piff_scheme_refusal_and_the_sample_limit_come_before_later_defects() {
    let entry = enc(b"cenc", 16);
    let mut e2 = enc(b"cenc", 8);
    e2.kid = KID2;
    let s: Vec<Sample> = (0..3).map(|i| sample(64, i, Some((e2.clone(), KEY2)), &[])).collect();
    for (algorithm, want) in [
        (2, "scheme: a PIFF senc with algorithm 2 in a Cenc track"),
        (1, "structure: a senc of 2 samples in a traf of 3"),
    ] {
        let mut t = traf(1, s.clone());
        t.aux = AuxKind::Absent;
        let mut frag = grown(&fragment(&[t], 0), &piff_override(algorithm, 8, KID2, &s[..2]));
        let mut head = init(&[track(1, vec![Some(entry.clone())])]);
        let r = Init::new(&mut head, &keys()).unwrap().decrypt(&mut frag, Some(0)).unwrap_err();
        assert_eq!(format!("{}: {}", r.reason, r.message), want);
    }
    let e = enc(b"cenc", 8);
    let sbgp = fb(b"sbgp", 0, 0, &[&b"seig"[..], &1000u32.to_be_bytes()].concat());
    for (count, want) in
        [(MAX_SAMPLES as u32 + 1, "a moof of more than 16777216 samples"), (1, "an sbgp of 1000 runs in 4 bytes")]
    {
        let tfhd = fb(b"tfhd", 0, 0x2_0000, &1u32.to_be_bytes());
        let traf = bx(b"traf", &[tfhd, fb(b"trun", 0, 0, &count.to_be_bytes()), sbgp.clone()].concat());
        let mut frag = [bx(b"moof", &traf), bx(b"mdat", &[])].concat();
        let mut head = init(&[track(1, vec![Some(e.clone())])]);
        let r = Init::new(&mut head, &keys()).unwrap().decrypt(&mut frag, Some(0)).unwrap_err();
        assert_eq!(r.message, want);
    }
}

/// One trun of a hand-built traf: its samples, whether it names a data offset, and the bytes of other data before its
/// samples in the mdat.
struct RunSpec {
    samples: Vec<Sample>,
    offset: bool,
    gap: usize,
}

/// A moof at byte 0 and its mdat. The first traf has a default-base-is-moof tfhd, each later one no base. A traf with
/// no sample entry index has an encrypted entry and a senc of 8-byte IVs; extra goes into the first traf. Also gives
/// the mdat body that decryption must give back.
fn multi_run(trafs: &[(Option<u32>, Vec<RunSpec>)], extra: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let build = |mdat_at: u64| -> Vec<u8> {
        let mut moof = fb(b"mfhd", 0, 0, &1u32.to_be_bytes());
        let mut data_at = mdat_at;
        for (n, (sdi, runs)) in trafs.iter().enumerate() {
            let mut tfhd = 1u32.to_be_bytes().to_vec();
            let mut tf = if n == 0 { 0x2_0000 } else { 0 };
            if let Some(sdi) = sdi {
                tf |= 2;
                tfhd.extend(sdi.to_be_bytes());
            }
            let mut body = fb(b"tfhd", 0, tf, &tfhd);
            for r in runs {
                data_at += r.gap as u64;
                let mut trun = (r.samples.len() as u32).to_be_bytes().to_vec();
                if r.offset {
                    trun.extend((data_at as u32).to_be_bytes());
                }
                trun.extend(r.samples.iter().flat_map(|s| (s.data.len() as u32).to_be_bytes()));
                body.extend(fb(b"trun", 0, 0x200 | u32::from(r.offset), &trun));
                data_at += r.samples.iter().map(|s| s.data.len() as u64).sum::<u64>();
            }
            if sdi.is_none() {
                let all: Vec<&Sample> = runs.iter().flat_map(|r| &r.samples).collect();
                let mut senc = (all.len() as u32).to_be_bytes().to_vec();
                senc.extend(all.iter().flat_map(|s| s.iv.clone()));
                body.extend(fb(b"senc", 0, 0, &senc));
            }
            if n == 0 {
                body.extend(extra);
            }
            moof.extend(bx(b"traf", &body));
        }
        bx(b"moof", &moof)
    };
    let moof = build(build(0).len() as u64 + 8);
    let (mut mdat, mut want) = (Vec::new(), Vec::new());
    for r in trafs.iter().flat_map(|t| &t.1) {
        mdat.extend(vec![0xee; r.gap]);
        want.extend(vec![0xee; r.gap]);
        for s in &r.samples {
            let mut d = s.data.clone();
            if let Some((e, key)) = &s.enc {
                let mut iv = [0u8; 16];
                iv[..s.iv.len()].copy_from_slice(&s.iv);
                encrypt(e, key, iv, &[], &mut d);
            }
            mdat.extend(d);
            want.extend(&s.data);
        }
    }
    ([moof, bx(b"mdat", &mdat)].concat(), want)
}

#[test]
fn a_traf_of_several_truns_carries_its_samples_groups_and_aux_data_across_them() {
    let e = enc(b"cenc", 8);
    let mut e2 = e.clone();
    e2.kid = KID2;
    let s = |seed: u8, e: &Enc, key: Key| sample(64 + usize::from(seed), seed, Some((e.clone(), key)), &[]);
    let extra = [sgpd(&[(e2.clone(), true)]), {
        let mut b = b"seig".to_vec();
        b.extend(3u32.to_be_bytes());
        for (n, g) in [(1u32, 0u32), (2, 0x10001), (1, 0)] {
            b.extend(n.to_be_bytes());
            b.extend(g.to_be_bytes());
        }
        fb(b"sbgp", 0, 0, &b)
    }]
    .concat();
    let decrypt = |frag: &mut Vec<u8>, tracks: &[TrackSpec]| {
        let mut head = init(tracks);
        let mut kids = Vec::new();
        let r = Init::new(&mut head, &keys()).unwrap().decrypt_kids(frag, Some(0), &mut kids);
        (r.map_err(|r| r.message), kids)
    };
    for (offset, gap) in [(false, 0), (true, 16)] {
        let runs = vec![
            RunSpec { samples: vec![s(1, &e, KEY1), s(2, &e2, KEY2)], offset: true, gap: 0 },
            RunSpec { samples: vec![s(3, &e2, KEY2), s(4, &e, KEY1)], offset, gap },
        ];
        let (mut frag, want) = multi_run(&[(None, runs)], &extra);
        let moof_len = u32_at(&frag, 0).unwrap() as usize;
        assert_eq!(decrypt(&mut frag, &[track(1, vec![Some(e.clone())])]), (Ok(4), vec![vec![KID1, KID2]]));
        assert_eq!(frag[moof_len + 8..], want, "{offset} {gap}");
        let trun = find_box(&frag, b"trun");
        frag[trun + 16..trun + 20].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        assert_eq!(
            decrypt(&mut frag, &[track(1, vec![Some(e.clone())])]).0,
            Err("a trun data offset before byte 0".to_owned())
        );
    }
    let clear = |seed: u8| sample(50 + usize::from(seed), seed, None, &[]);
    let trafs = [
        (
            Some(2),
            vec![
                RunSpec { samples: vec![clear(1)], offset: true, gap: 8 },
                RunSpec { samples: vec![clear(2), clear(3)], offset: false, gap: 0 },
            ],
        ),
        (None, vec![RunSpec { samples: vec![s(4, &e, KEY1)], offset: false, gap: 0 }]),
    ];
    let (mut frag, want) = multi_run(&trafs, &[]);
    let moof_len = u32_at(&frag, 0).unwrap() as usize;
    assert_eq!(decrypt(&mut frag, &[track(1, vec![Some(e.clone()), None])]), (Ok(1), vec![vec![], vec![KID1]]));
    assert_eq!(frag[moof_len + 8..], want);
}

#[test]
fn a_sample_that_ends_past_2_64_is_refused_in_a_clear_and_an_encrypted_traf() {
    let e = enc(b"cenc", 8);
    for sdi in [None, Some(2)] {
        let enc_of = sdi.is_none().then(|| (e.clone(), KEY1));
        let mut t = traf(1, vec![sample(64, 1, enc_of, &[])]);
        (t.base, t.sdi) = (Base::Absolute, sdi);
        let mut frag = fragment(&[t], 0);
        let tfhd = find_box(&frag, b"tfhd");
        frag[tfhd + 16..tfhd + 24].copy_from_slice(&(u64::MAX - 10).to_be_bytes());
        let mut head = init(&[track(1, vec![Some(e.clone()), None])]);
        let r = Init::new(&mut head, &keys()).unwrap().decrypt(&mut frag, Some(0)).unwrap_err();
        assert_eq!((r.reason, r.message.as_str()), ("structure", "a sample ends past 2^64"), "{sdi:?}");
    }
}
