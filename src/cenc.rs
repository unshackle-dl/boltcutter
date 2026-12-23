//! Common Encryption (ISO/IEC 23001-7) of fragmented ISO BMFF, decrypted in memory with no I/O of its own.
//!
//! Init::new reads the moov of an init segment, or of the head of a file up to its first moof, once with the content
//! keys and clears it in place; Init::decrypt then decrypts the fragments of any buffer in place. Every byte keeps its
//! offset: a box the clear file no longer needs (senc, saiz, saio, the PIFF senc, pssh, the seig sample groups, sinf)
//! becomes a free box of the same size, and an encrypted sample entry takes back its original format. So no trun offset
//! changes and each fragment stays independent of the others.

use btls_sys::{AES_cbc_encrypt, AES_ctr128_encrypt, AES_set_decrypt_key, AES_set_encrypt_key, AES_KEY};
use std::borrow::Cow;
use std::collections::HashMap;

pub type Kid = [u8; 16];
pub type Key = [u8; 16];

pub(crate) const PIFF_SENC: [u8; 16] = *b"\xa2\x39\x4f\x52\x5a\x9b\x4f\x14\xa2\x44\x6c\x42\x7c\x64\x8d\xf4";
const PIFF_TENC: [u8; 16] = *b"\x89\x74\xdb\xce\x7b\xe7\x4c\x51\x84\xf9\x71\x48\xf9\x88\x25\x54";
const PIFF_PSSH: [u8; 16] = *b"\xd0\x8a\x4f\x18\x10\xf3\x4a\x82\xb6\xc8\x32\xd8\xab\xa1\x83\xd3";
/// More samples than any real track fragment has: a trun with no per-sample fields could claim 2^32 of them.
const MAX_SAMPLES: u64 = 1 << 24;

/// Why a file or a fragment cannot be decrypted with certainty; reason is one word for the caller to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: &'static str,
    pub message: String,
}

pub fn refuse(reason: &'static str, message: impl Into<String>) -> Refusal {
    Refusal { reason, message: message.into() }
}

fn bad(message: impl Into<String>) -> Refusal {
    refuse("structure", message)
}

pub fn fourcc(kind: [u8; 4]) -> String {
    kind.iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '?' }).collect()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn bytes<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Refusal> {
    at.checked_add(N)
        .and_then(|end| b.get(at..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| bad(format!("a box ends inside its fields at byte {at}")))
}

fn u8_at(b: &[u8], at: usize) -> Result<u8, Refusal> {
    Ok(bytes::<1>(b, at)?[0])
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Refusal> {
    Ok(u16::from_be_bytes(bytes(b, at)?))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, Refusal> {
    Ok(u32::from_be_bytes(bytes(b, at)?))
}

fn u64_at(b: &[u8], at: usize) -> Result<u64, Refusal> {
    Ok(u64::from_be_bytes(bytes(b, at)?))
}

/// The 24 flag bits of a full box.
fn flags(b: &[u8], body: usize) -> Result<u32, Refusal> {
    Ok(u32_at(b, body)? & 0xff_ffff)
}

/// A box: its type (and the extended type of a uuid box), where it starts, where its body starts and where it ends.
#[derive(Clone, Copy)]
pub struct Bx {
    pub kind: [u8; 4],
    pub uuid: Option<[u8; 16]>,
    pub start: usize,
    pub body: usize,
    pub end: usize,
}

impl Bx {
    pub fn is(&self, kind: &[u8; 4]) -> bool {
        &self.kind == kind
    }

    fn is_uuid(&self, uuid: &[u8; 16]) -> bool {
        self.uuid.as_ref() == Some(uuid)
    }
}

/// The boxes of b[start..end]. Fewer than 8 bytes after the last box are padding, which some writers leave.
pub fn children(b: &[u8], start: usize, end: usize) -> Result<Vec<Bx>, Refusal> {
    let mut out = Vec::new();
    let mut pos = start;
    while end.saturating_sub(pos) >= 8 {
        let (kind, size, mut head) = header(&b[pos..end], pos as u64, (end - pos) as u64)?;
        let box_end = pos + size as usize;
        let mut uuid = None;
        if &kind == b"uuid" {
            uuid = Some(bytes::<16>(b, pos + head)?);
            head += 16;
            if head > box_end - pos {
                return Err(bad(format!("the uuid box at byte {pos} is shorter than its type")));
            }
        }
        out.push(Bx { kind, uuid, start: pos, body: pos + head, end: box_end });
        pos = box_end;
    }
    Ok(out)
}

/// The type, size and header length of the box whose header starts head; the box is at byte pos and has at most left
/// bytes before the end of its parent.
pub fn header(head: &[u8], pos: u64, left: u64) -> Result<([u8; 4], u64, usize), Refusal> {
    let kind = bytes::<4>(head, 4)?;
    let (size, len) = match u32_at(head, 0)? {
        1 => (u64_at(head, 8)?, 16),
        0 => (left, 8),
        n => (u64::from(n), 8),
    };
    if size < len as u64 || size > left {
        return Err(bad(format!("the {} box at byte {pos} claims {size} bytes", fourcc(kind))));
    }
    Ok((kind, size, len))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scheme {
    Cenc,
    Cens,
    Cbc1,
    Cbcs,
}

/// The encryption of the samples of a sample entry or of a seig sample group.
#[derive(Clone, Copy)]
struct Prot {
    protected: bool,
    crypt: u8,
    skip: u8,
    iv_size: u8,
    const_iv: Option<[u8; 16]>,
    kid: Kid,
}

#[derive(Clone, Copy)]
struct Entry {
    scheme: Scheme,
    prot: Prot,
}

struct Track {
    id: u32,
    /// None for a clear sample entry, or one whose tenc marks it clear.
    entries: Vec<Option<Entry>>,
    /// The seig groups of the moov, in sgpd order.
    groups: Vec<Prot>,
    /// The trex defaults: sample description index and sample size.
    sdi: u32,
    size: u32,
}

/// The content keys by KID, and by track ID for a track whose KID has none, as mp4decrypt's --key ID:KEY.
#[derive(Default, Clone)]
pub struct Keys {
    pub by_kid: HashMap<Kid, Key>,
    pub by_track: HashMap<u32, Key>,
}

/// The tracks of a moov with the ciphers of its content keys; decrypts the fragments of that moov.
pub struct Init {
    tracks: Vec<Track>,
    by_kid: HashMap<Kid, Aes>,
    by_track: HashMap<u32, Aes>,
}

/// The tenc fields after its version, flags and first reserved byte, which a seig group entry lays out alike.
fn tenc_fields(b: &[u8], at: usize, end: usize) -> Result<Prot, Refusal> {
    if at + 19 > end {
        return Err(bad("a tenc or seig entry is cut short"));
    }
    let pattern = u8_at(b, at)?;
    let protected = u8_at(b, at + 1)? != 0;
    let iv_size = u8_at(b, at + 2)?;
    let kid = bytes::<16>(b, at + 3)?;
    let mut const_iv = None;
    if protected && iv_size == 0 {
        let n = usize::from(u8_at(b, at + 19)?);
        if (n != 8 && n != 16) || at + 20 + n > end {
            return Err(bad(format!("a constant IV of {n} bytes")));
        }
        let mut iv = [0u8; 16];
        iv[..n].copy_from_slice(&b[at + 20..at + 20 + n]);
        const_iv = Some(iv);
    } else if protected && iv_size != 8 && iv_size != 16 {
        return Err(bad(format!("a tenc or seig entry with an IV of {iv_size} bytes")));
    }
    Ok(Prot { protected, crypt: pattern >> 4, skip: pattern & 0xf, iv_size, const_iv, kid })
}

/// The seig entries of an sgpd box.
fn seig_entries(b: &[u8], bx: &Bx) -> Result<Vec<Prot>, Refusal> {
    let version = u8_at(b, bx.body)?;
    let mut pos = bx.body + 8;
    let mut default_length = 0;
    if version >= 1 {
        default_length = u32_at(b, pos)? as usize;
        pos += 4;
    }
    if version >= 2 {
        pos += 4;
    }
    let count = u32_at(b, pos)? as usize;
    pos += 4;
    // an entry has 20 bytes at least, so the count cannot ask for more than the box holds
    if count > bx.end.saturating_sub(pos) / 20 {
        return Err(bad(format!("an sgpd of {count} entries in {} bytes", bx.end.saturating_sub(pos))));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut length = default_length;
        if version >= 1 && length == 0 {
            length = u32_at(b, pos)? as usize;
            pos += 4;
        }
        let prot = tenc_fields(b, pos + 1, bx.end)?;
        if version == 0 {
            length = 20 + if prot.const_iv.is_some() { 1 + usize::from(u8_at(b, pos + 20)?) } else { 0 };
        }
        pos = pos.checked_add(length).filter(|&p| p <= bx.end).ok_or_else(|| bad("an sgpd entry ends past its box"))?;
        out.push(prot);
    }
    Ok(out)
}

fn is_seig_group(b: &[u8], bx: &Bx) -> bool {
    (bx.is(b"sgpd") || bx.is(b"sbgp")) && b.get(bx.body + 4..bx.body + 8) == Some(b"seig")
}

/// The fixed fields of an encrypted sample entry before its child boxes, by entry type.
fn entry_fields(b: &[u8], bx: &Bx) -> Result<&'static [usize], Refusal> {
    match &bx.kind {
        b"encv" => Ok(&[78]),
        // sound version 0 (and ISO version 1), QuickTime version 1, QuickTime version 2
        b"enca" => Ok(match u16_at(b, bx.body + 8)? {
            1 => &[44, 28],
            2 => &[64, 28],
            _ => &[28],
        }),
        _ => Err(refuse("scheme", format!("an encrypted sample entry of type {}", fourcc(bx.kind)))),
    }
}

/// Reads one encrypted sample entry and clears it in place; None when its tenc marks it clear.
fn read_entry(b: &mut [u8], bx: &Bx, free: &mut Vec<usize>) -> Result<Option<Entry>, Refusal> {
    let named = fourcc(bx.kind);
    let boxes = entry_fields(b, bx)?
        .iter()
        .find_map(|&fields| children(b, bx.body + fields, bx.end).ok().filter(|c| c.iter().any(|c| c.is(b"sinf"))))
        .ok_or_else(|| bad(format!("the {named} sample entry has no sinf")))?;
    // (scheme type, tenc, is a CENC tenc); a CENC tenc wins over a PIFF one
    let mut chosen: Option<(Option<[u8; 4]>, Bx, bool)> = None;
    let mut format = None;
    for sinf in boxes.iter().filter(|c| c.is(b"sinf")) {
        free.push(sinf.start);
        let (mut scheme, mut tenc) = (None, None);
        for c in children(b, sinf.body, sinf.end)? {
            match &c.kind {
                b"frma" => format = format.or(Some(bytes::<4>(b, c.body)?)),
                b"schm" => scheme = Some(bytes::<4>(b, c.body + 4)?),
                b"schi" => {
                    let found = children(b, c.body, c.end)?;
                    tenc = found.into_iter().find(|t| t.is(b"tenc") || t.is_uuid(&PIFF_TENC)).or(tenc);
                }
                _ => {}
            }
        }
        if let Some(t) = tenc {
            let cenc = t.is(b"tenc");
            if chosen.as_ref().is_none_or(|c| !c.2 && cenc) {
                chosen = Some((scheme, t, cenc));
            }
        }
    }
    let (scheme, tenc, cenc) = chosen.ok_or_else(|| bad(format!("the {named} sample entry has no tenc")))?;
    let format = format.ok_or_else(|| bad(format!("the {named} sample entry has no frma")))?;
    let mut prot = tenc_fields(b, tenc.body + 5, tenc.end)?;
    let scheme = match (scheme, cenc) {
        (Some(s), true) => match &s {
            b"cenc" => Scheme::Cenc,
            b"cens" => Scheme::Cens,
            b"cbc1" => Scheme::Cbc1,
            b"cbcs" => Scheme::Cbcs,
            _ => return Err(refuse("scheme", format!("scheme {}", fourcc(s)))),
        },
        (None, true) => return Err(refuse("scheme", format!("the {named} sample entry has no schm"))),
        // the PIFF tenc gives a 3-byte AlgorithmID, whose last byte sits where a CENC tenc has isProtected
        (s, false) => {
            if s.is_some_and(|s| &s != b"piff" && &s != b"cenc") {
                return Err(refuse("scheme", format!("scheme {} with a PIFF tenc", fourcc(s.unwrap_or_default()))));
            }
            (prot.crypt, prot.skip) = (0, 0);
            match u32_at(b, tenc.body + 4)? >> 8 {
                0 | 1 => Scheme::Cenc,
                2 => Scheme::Cbc1,
                n => return Err(refuse("scheme", format!("PIFF algorithm {n}"))),
            }
        }
    };
    if &format[..3] == b"enc" {
        return Err(bad(format!("the {named} sample entry gives {} as its format", fourcc(format))));
    }
    b[bx.start + 4..bx.start + 8].copy_from_slice(&format);
    // a clear tenc default still lets a seig group protect samples
    Ok(Some(Entry { scheme, prot }))
}

/// Where the samples of one moof are: its bytes, where it and its data start in the file, and the data, which is
/// None for a check of the moof alone.
struct Frag<'a> {
    moof: &'a [u8],
    /// The file offsets are known: false for a segment on its own, whose moof may not name an absolute base offset.
    placed: bool,
    moof_pos: u64,
    data_pos: u64,
    data_len: u64,
    data: Option<&'a mut [u8]>,
    /// The samples the trafs of this moof may still have.
    left: u64,
}

/// An error that only check gives: the auxiliary data lies outside the moof.
const NEED_DATA: &str = "need_data";

impl Init {
    /// Reads the moov in head (an init segment, or a file up to its first moof) and clears head in place.
    pub fn new(head: &mut [u8], keys: &Keys) -> Result<Init, Refusal> {
        let top = children(head, 0, head.len())?;
        let moov = *top.iter().find(|b| b.is(b"moov")).ok_or_else(|| bad("no moov box"))?;
        let mut init = Init {
            tracks: Vec::new(),
            by_kid: keys.by_kid.iter().map(|(kid, key)| (*kid, Aes::new(key))).collect(),
            by_track: keys.by_track.iter().map(|(id, key)| (*id, Aes::new(key))).collect(),
        };
        let mut trex = HashMap::new();
        let mut free = Vec::new();
        for bx in children(head, moov.body, moov.end)? {
            if bx.is(b"trak") {
                init.read_trak(head, &bx, &mut free)?;
            } else if bx.is(b"mvex") {
                for t in children(head, bx.body, bx.end)?.iter().filter(|t| t.is(b"trex")) {
                    trex.insert(u32_at(head, t.body + 4)?, (u32_at(head, t.body + 8)?, u32_at(head, t.body + 16)?));
                }
            } else if bx.is(b"pssh") || bx.is_uuid(&PIFF_PSSH) {
                free.push(bx.start);
            }
        }
        for track in &mut init.tracks {
            (track.sdi, track.size) = trex.get(&track.id).copied().unwrap_or((1, 0));
        }
        for at in free {
            head[at + 4..at + 8].copy_from_slice(b"free");
        }
        Ok(init)
    }

    fn read_trak(&mut self, b: &mut [u8], trak: &Bx, free: &mut Vec<usize>) -> Result<(), Refusal> {
        let mut track = Track { id: 0, entries: Vec::new(), groups: Vec::new(), sdi: 1, size: 0 };
        let mut samples = 0;
        let mut stack = vec![*trak];
        while let Some(parent) = stack.pop() {
            for bx in children(b, parent.body, parent.end)? {
                match &bx.kind {
                    b"mdia" | b"minf" | b"stbl" => stack.push(bx),
                    b"tkhd" => track.id = u32_at(b, bx.body + if u8_at(b, bx.body)? == 1 { 20 } else { 12 })?,
                    b"stsd" => {
                        for entry in children(b, bx.body + 8, bx.end)? {
                            if entry.kind.starts_with(b"drm") {
                                return Err(refuse("scheme", format!("a {} sample entry", fourcc(entry.kind))));
                            }
                            let encrypted = entry.kind.starts_with(b"enc");
                            track.entries.push(if encrypted { read_entry(b, &entry, free)? } else { None });
                        }
                    }
                    b"stsz" | b"stz2" => samples = u32_at(b, bx.body + 8)?,
                    b"sgpd" | b"sbgp" if is_seig_group(b, &bx) => {
                        if bx.is(b"sgpd") {
                            track.groups = seig_entries(b, &bx)?;
                        }
                        free.push(bx.start);
                    }
                    _ => {}
                }
            }
        }
        if samples > 0 && track.entries.iter().any(Option::is_some) {
            return Err(refuse("progressive", format!("track {} has encrypted samples outside fragments", track.id)));
        }
        // ISO BMFF reserves track ID 0, and FFmpeg refuses a fragment of it: a remuxing decrypter renumbers the track
        if track.id == 0 {
            return Err(bad("a track with ID 0"));
        }
        if self.tracks.iter().any(|t| t.id == track.id) {
            return Err(bad(format!("two tracks with ID {}", track.id)));
        }
        self.tracks.push(track);
        Ok(())
    }

    /// Decrypts in place the fragments in buf, whose first byte is at file offset pos, and returns the number of samples
    /// it decrypted. Each moof must have its samples between its end and the next moof, or the end of buf. With no pos, a
    /// moof that names an absolute base offset is refused.
    pub fn decrypt(&self, buf: &mut [u8], pos: Option<u64>) -> Result<u64, Refusal> {
        self.decrypt_kids(buf, pos, &mut Vec::new())
    }

    /// As decrypt, and kids gets the KIDs that encrypt the samples of each traf, in file order.
    pub fn decrypt_kids(&self, buf: &mut [u8], pos: Option<u64>, kids: &mut Vec<Vec<Kid>>) -> Result<u64, Refusal> {
        let (placed, pos) = (pos.is_some(), pos.unwrap_or(0));
        let moofs: Vec<Bx> = children(buf, 0, buf.len())?.into_iter().filter(|b| b.is(b"moof")).collect();
        let mut samples = 0;
        for (i, moof) in moofs.iter().enumerate() {
            let data_end = moofs.get(i + 1).map_or(buf.len(), |next| next.start);
            let (head, tail) = buf.split_at_mut(moof.end);
            let mut free = Vec::new();
            let frag = Frag {
                moof: &head[moof.start..],
                placed,
                moof_pos: pos + moof.start as u64,
                data_pos: pos + moof.end as u64,
                data_len: (data_end - moof.end) as u64,
                data: Some(&mut tail[..data_end - moof.end]),
                left: MAX_SAMPLES,
            };
            samples += self.fragment(frag, &mut free, kids)?;
            for at in free {
                head[moof.start + at + 4..moof.start + at + 8].copy_from_slice(b"free");
            }
        }
        Ok(samples)
    }

    /// Checks one moof, which starts at file offset pos, without its data: that its boxes add up, that its samples lie
    /// in the len bytes after it and that each protected sample has a content key. False when its auxiliary data lies
    /// outside the moof: decrypt a copy of the whole fragment then to check it.
    pub fn check(&self, moof: &[u8], pos: u64, len: u64) -> Result<bool, Refusal> {
        let frag = Frag {
            moof,
            placed: true,
            moof_pos: pos,
            data_pos: pos + moof.len() as u64,
            data_len: len,
            data: None,
            left: MAX_SAMPLES,
        };
        match self.fragment(frag, &mut Vec::new(), &mut Vec::new()) {
            Err(r) if r.reason == NEED_DATA => Ok(false),
            r => r.map(|_| true),
        }
    }

    fn key_of(&self, kid: &Kid, track: u32) -> Option<&Aes> {
        self.by_kid.get(kid).or_else(|| self.by_track.get(&track))
    }

    /// Decrypts (or, with no data, checks) the samples of one moof; free gets the offset in the moof of each box that
    /// becomes a free box, and kids the KIDs of each traf.
    fn fragment(&self, mut frag: Frag, free: &mut Vec<usize>, kids: &mut Vec<Vec<Kid>>) -> Result<u64, Refusal> {
        let moof = *children(frag.moof, 0, frag.moof.len())?.first().ok_or_else(|| bad("an empty moof"))?;
        let top = children(frag.moof, moof.body, moof.end)?;
        free.extend(top.iter().filter(|b| b.is(b"pssh") || b.is_uuid(&PIFF_PSSH)).map(|b| b.start));
        let (mut samples, mut prev_end) = (0, None);
        for traf in top.iter().filter(|b| b.is(b"traf")) {
            let (n, end) = self.traf(&mut frag, traf, prev_end, free, kids)?;
            samples += n;
            prev_end = Some(end);
        }
        Ok(samples)
    }

    /// One traf: the samples it decrypted, and the end of its data, where the data of a next traf with no base starts.
    /// kids gets the KIDs that encrypt its samples.
    fn traf(
        &self,
        frag: &mut Frag,
        traf: &Bx,
        prev_end: Option<u64>,
        free: &mut Vec<usize>,
        kids: &mut Vec<Vec<Kid>>,
    ) -> Result<(u64, u64), Refusal> {
        let m = frag.moof;
        let boxes = children(m, traf.body, traf.end)?;
        let head = self.tfhd(frag, &boxes, prev_end)?;
        let (runs, total) = truns(m, &boxes, head.default_size)?;
        frag.left =
            frag.left.checked_sub(total).ok_or_else(|| bad(format!("a moof of more than {MAX_SAMPLES} samples")))?;
        let found = AuxBoxes::read(m, &boxes, free)?;
        let Some(entry) = head.entry else {
            // a clear sample entry: its samples pass through, but they still place the data of the next traf
            let end = walk(m, &runs, head.base, |_, _| Ok(()))?;
            kids.push(Vec::new());
            return Ok((0, end));
        };
        let mut samples = Samples::new(frag, &head, entry, found, total)?;
        let mut decrypted = 0;
        let end = walk(m, &runs, head.base, |start, end| {
            decrypted += samples.sample(self, frag, start, end)?;
            Ok(())
        })?;
        kids.push(samples.finish()?);
        Ok((decrypted, end))
    }

    /// Reads the tfhd among the boxes of a traf; prev_end is where the data of the traf before it ended.
    fn tfhd(&self, frag: &Frag, boxes: &[Bx], prev_end: Option<u64>) -> Result<Tfhd<'_>, Refusal> {
        let m = frag.moof;
        let tfhd = boxes.iter().find(|b| b.is(b"tfhd")).ok_or_else(|| bad("a traf with no tfhd"))?;
        let tf = flags(m, tfhd.body)?;
        let id = u32_at(m, tfhd.body + 4)?;
        let track = self
            .tracks
            .iter()
            .find(|t| t.id == id)
            .ok_or_else(|| bad(format!("a traf of track {id}, which the moov lacks")))?;
        let mut at = tfhd.body + 8;
        let base = if tf & 1 != 0 {
            if !frag.placed {
                return Err(refuse("base_offset", format!("a tfhd of track {id} names an absolute base offset")));
            }
            at += 8;
            u64_at(m, at - 8)?
        } else if tf & 0x2_0000 != 0 {
            frag.moof_pos
        } else {
            prev_end.unwrap_or(frag.moof_pos)
        };
        let mut sdi = track.sdi;
        if tf & 2 != 0 {
            sdi = u32_at(m, at)?;
            at += 4;
        }
        if tf & 8 != 0 {
            at += 4;
        }
        let default_size = if tf & 0x10 != 0 { u32_at(m, at)? } else { track.size };
        let entry = *(sdi as usize)
            .checked_sub(1)
            .and_then(|i| track.entries.get(i))
            .ok_or_else(|| bad(format!("a tfhd names sample entry {sdi} of {}", track.entries.len())))?;
        Ok(Tfhd { id, track, base, entry, default_size })
    }
}

/// What the tfhd of a traf gives: its track, where its data starts, its sample entry and its default sample size.
struct Tfhd<'t> {
    id: u32,
    track: &'t Track,
    base: u64,
    entry: Option<Entry>,
    default_size: u32,
}

/// The truns of a traf, whose samples with no size of their own have default_size, and their sample count.
fn truns(m: &[u8], boxes: &[Bx], default_size: u32) -> Result<(Vec<Run>, u64), Refusal> {
    let mut runs = Vec::new();
    let mut total = 0u64;
    for trun in boxes.iter().filter(|b| b.is(b"trun")) {
        let run = Run::read(m, trun, default_size)?;
        total += u64::from(run.count);
        runs.push(run);
    }
    Ok((runs, total))
}

/// Gives f where each sample of runs, whose data starts at base, starts and ends in the file, in order; the end of
/// their data.
fn walk(m: &[u8], runs: &[Run], base: u64, mut f: impl FnMut(u64, u64) -> Result<(), Refusal>) -> Result<u64, Refusal> {
    let mut end = base;
    for (i, run) in runs.iter().enumerate() {
        end = run.start(base, end, i)?;
        for s in 0..run.count {
            let size = u64::from(run.size(m, s)?);
            let start = end;
            end = start.checked_add(size).ok_or_else(|| bad("a sample ends past 2^64"))?;
            f(start, end)?;
        }
    }
    Ok(end)
}

/// The boxes of a traf that its decryption reads, each of which becomes a free box: the seig groups of the moof, and
/// its senc (true for a PIFF senc) or the saiz and saio of its auxiliary data.
struct AuxBoxes {
    local: Vec<Prot>,
    sbgp: Option<Groups>,
    senc: Option<(Bx, bool)>,
    saiz: Option<Bx>,
    saio: Option<Bx>,
}

impl AuxBoxes {
    /// Finds them among the boxes of a traf; free gets the start of each.
    fn read(m: &[u8], boxes: &[Bx], free: &mut Vec<usize>) -> Result<AuxBoxes, Refusal> {
        let mut found = AuxBoxes { local: Vec::new(), sbgp: None, senc: None, saiz: None, saio: None };
        for bx in boxes {
            match &bx.kind {
                b"sgpd" | b"sbgp" if is_seig_group(m, bx) => {
                    if bx.is(b"sgpd") {
                        found.local = seig_entries(m, bx)?;
                    } else {
                        found.sbgp = Some(Groups::read(m, bx)?);
                    }
                }
                b"senc" => found.senc = Some((*bx, false)),
                b"uuid" if bx.is_uuid(&PIFF_SENC) => found.senc = found.senc.or(Some((*bx, true))),
                b"saiz" | b"saio" => {
                    let typed = flags(m, bx.body)? & 1 != 0;
                    if typed && !matches!(&bytes::<4>(m, bx.body + 4)?, b"cenc" | b"cens" | b"cbc1" | b"cbcs" | b"piff")
                    {
                        continue;
                    }
                    if bx.is(b"saiz") {
                        found.saiz = Some(*bx);
                    } else {
                        found.saio = Some(*bx);
                    }
                }
                _ => continue,
            }
            free.push(bx.start);
        }
        Ok(found)
    }
}

/// The default encryption of the samples of a traf, which the fields of a PIFF senc can override, and their
/// auxiliary data, from a senc box.
fn senc<'a>(m: &'a [u8], bx: &Bx, piff: bool, entry: &Entry, total: u64) -> Result<(Prot, Aux<'a>), Refusal> {
    let mut default = entry.prot;
    let f = flags(m, bx.body)?;
    let mut at = bx.body + 4;
    if piff && f & 1 != 0 {
        default = piff_prot(m, at, entry)?;
        at += 20;
    }
    let count = u64::from(u32_at(m, at)?);
    if count != 0 && count != total {
        return Err(bad(format!("a senc of {count} samples in a traf of {total}")));
    }
    if count == 0 {
        return Ok((default, Aux::None));
    }
    let b = m.get(at + 4..bx.end).ok_or_else(|| bad("a senc box shorter than its fields"))?;
    Ok((default, Aux::Senc { b: Cow::Borrowed(b), subsamples: f & 2 != 0 }))
}

/// The encryption that the override fields of a PIFF senc, at at, give the samples of a traf with sample entry entry.
fn piff_prot(m: &[u8], at: usize, entry: &Entry) -> Result<Prot, Refusal> {
    let algorithm = u32_at(m, at)? >> 8;
    if !matches!((algorithm, entry.scheme), (0, _) | (1, Scheme::Cenc) | (2, Scheme::Cbc1)) {
        return Err(refuse("scheme", format!("a PIFF senc with algorithm {algorithm} in a {:?} track", entry.scheme)));
    }
    let mut prot = entry.prot;
    prot.protected = algorithm != 0;
    prot.iv_size = u8_at(m, at + 3)?;
    prot.kid = bytes(m, at + 4)?;
    prot.const_iv = None;
    if prot.protected && prot.iv_size != 8 && prot.iv_size != 16 {
        return Err(bad(format!("a PIFF senc with an IV of {} bytes", prot.iv_size)));
    }
    Ok(prot)
}

/// The samples of one traf with an encrypted sample entry, read in order: how each is encrypted, its auxiliary data,
/// and the KIDs that encrypt them.
struct Samples<'a, 't> {
    id: u32,
    track: &'t Track,
    scheme: Scheme,
    default: Prot,
    local: Vec<Prot>,
    groups: Groups,
    aux: Aux<'a>,
    aux_pos: usize,
    index: u64,
    used: Vec<Kid>,
}

impl<'a, 't> Samples<'a, 't> {
    fn new(
        frag: &Frag<'a>,
        head: &Tfhd<'t>,
        entry: Entry,
        found: AuxBoxes,
        total: u64,
    ) -> Result<Samples<'a, 't>, Refusal> {
        let (default, aux) = match (found.senc, found.saiz, found.saio) {
            (Some((bx, piff)), _, _) => senc(frag.moof, &bx, piff, &entry, total)?,
            (None, Some(saiz), Some(saio)) => (entry.prot, Aux::read(frag, &saiz, &saio, head.base, total)?),
            _ => (entry.prot, Aux::None),
        };
        Ok(Samples {
            id: head.id,
            track: head.track,
            scheme: entry.scheme,
            default,
            local: found.local,
            groups: found.sbgp.unwrap_or_default(),
            aux,
            aux_pos: 0,
            index: 0,
            used: Vec::new(),
        })
    }

    /// Reads the next sample, from file offset start to end, and decrypts it when it is protected; 1 then, else 0.
    fn sample(&mut self, init: &Init, frag: &mut Frag, start: u64, end: u64) -> Result<u64, Refusal> {
        let prot = self.prot(frag.moof)?;
        let (iv, subsamples) = self.aux.sample(&mut self.aux_pos, prot.iv_size, self.index)?;
        self.index += 1;
        if !prot.protected {
            return Ok(0);
        }
        if !self.used.contains(&prot.kid) {
            self.used.push(prot.kid);
        }
        let (id, size) = (self.id, end - start);
        if start < frag.data_pos || end > frag.data_pos + frag.data_len {
            return Err(bad(format!("a sample at byte {start} lies outside its fragment")));
        }
        let aes = init
            .key_of(&prot.kid, id)
            .ok_or_else(|| refuse("no_key", format!("no content key for KID {} of track {id}", hex(&prot.kid))))?;
        let iv = sample_iv(&prot, iv, id)?;
        if let Some(subs) = subsamples {
            let sum: u64 = pairs(subs).map(|(clear, protected)| (clear + protected) as u64).sum();
            if sum != size {
                return Err(bad(format!("the subsamples of a {size}-byte sample of track {id} add up to {sum}")));
            }
        }
        if let Some(data) = frag.data.as_deref_mut() {
            let from = (start - frag.data_pos) as usize;
            aes.sample(self.scheme, &prot, iv, subsamples, &mut data[from..from + size as usize]);
        }
        Ok(1)
    }

    /// The encryption of the next sample: that of its seig group, else the default.
    fn prot(&mut self, m: &[u8]) -> Result<Prot, Refusal> {
        Ok(match self.groups.next(m)? {
            0 => self.default,
            g if g > 0x10000 => {
                *self.local.get(g - 0x10001).ok_or_else(|| bad(format!("an sbgp names fragment seig group {g}")))?
            }
            g => *self.track.groups.get(g - 1).ok_or_else(|| bad(format!("an sbgp names seig group {g}")))?,
        })
    }

    /// The KIDs that encrypt the samples, once the samples have read the whole senc.
    fn finish(self) -> Result<Vec<Kid>, Refusal> {
        self.aux.read_all(self.aux_pos)?;
        Ok(self.used)
    }
}

/// The IV of a sample: the constant IV of its encryption, else its own IV of iv_size bytes.
fn sample_iv(prot: &Prot, iv: &[u8], id: u32) -> Result<[u8; 16], Refusal> {
    match prot.const_iv {
        Some(iv) => Ok(iv),
        None if iv.len() == usize::from(prot.iv_size) && !iv.is_empty() => {
            let mut full = [0u8; 16];
            full[..iv.len()].copy_from_slice(iv);
            Ok(full)
        }
        None => Err(bad(format!("no IV for a sample of track {id}"))),
    }
}

/// A trun: where its fields start, its flags, its sample count and the size of a sample it gives no size for.
struct Run {
    flags: u32,
    count: u32,
    offset: Option<i32>,
    /// Where the per-sample fields start, the bytes of each sample and where its size is among them.
    fields: usize,
    stride: usize,
    size_at: usize,
    default_size: u32,
}

impl Run {
    fn read(m: &[u8], bx: &Bx, default_size: u32) -> Result<Run, Refusal> {
        let flags = flags(m, bx.body)?;
        let count = u32_at(m, bx.body + 4)?;
        let mut at = bx.body + 8;
        let mut offset = None;
        if flags & 1 != 0 {
            offset = Some(u32_at(m, at)? as i32);
            at += 4;
        }
        if flags & 4 != 0 {
            at += 4;
        }
        let stride = 4 * (flags & 0xf00).count_ones() as usize;
        let size_at = if flags & 0x100 != 0 { 4 } else { 0 };
        if (count as usize).checked_mul(stride).and_then(|n| n.checked_add(at)).is_none_or(|e| e > bx.end) {
            return Err(bad(format!("a trun of {count} samples in {} bytes", bx.end - bx.body)));
        }
        Ok(Run { flags, count, offset, fields: at, stride, size_at, default_size })
    }

    fn size(&self, m: &[u8], sample: u32) -> Result<u32, Refusal> {
        if self.flags & 0x200 != 0 {
            u32_at(m, self.fields + sample as usize * self.stride + self.size_at)
        } else {
            Ok(self.default_size)
        }
    }

    /// Where the data of run i starts: at its data offset from the base, else where the run before it ended.
    fn start(&self, base: u64, prev_end: u64, i: usize) -> Result<u64, Refusal> {
        match self.offset {
            Some(offset) => {
                base.checked_add_signed(i64::from(offset)).ok_or_else(|| bad("a trun data offset before byte 0"))
            }
            None if i == 0 => Ok(base),
            None => Ok(prev_end),
        }
    }
}

/// The seig runs of an sbgp box: where the next run is, how many runs are left, and the samples left in this one.
#[derive(Default)]
struct Groups {
    at: usize,
    runs: usize,
    left: u64,
    index: usize,
}

impl Groups {
    fn read(m: &[u8], bx: &Bx) -> Result<Groups, Refusal> {
        let at = bx.body + if u8_at(m, bx.body)? == 1 { 12 } else { 8 };
        let runs = u32_at(m, at)? as usize;
        if runs > bx.end.saturating_sub(at + 4) / 8 {
            return Err(bad(format!("an sbgp of {runs} runs in {} bytes", bx.end.saturating_sub(at))));
        }
        Ok(Groups { at: at + 4, runs, left: 0, index: 0 })
    }

    /// The group index of the next sample; 0 past the last run.
    fn next(&mut self, m: &[u8]) -> Result<usize, Refusal> {
        while self.left == 0 {
            if self.runs == 0 {
                return Ok(0);
            }
            self.left = u64::from(u32_at(m, self.at)?);
            self.index = u32_at(m, self.at + 4)? as usize;
            self.at += 8;
            self.runs -= 1;
        }
        self.left -= 1;
        Ok(self.index)
    }
}

/// The auxiliary data of a traf: none, a senc, or the data that saiz and saio locate.
enum Aux<'a> {
    None,
    Senc { b: Cow<'a, [u8]>, subsamples: bool },
    Sized { b: Cow<'a, [u8]>, default: u8, sizes: Option<&'a [u8]> },
}

impl<'a> Aux<'a> {
    fn read(frag: &Frag<'a>, saiz: &Bx, saio: &Bx, base: u64, total: u64) -> Result<Aux<'a>, Refusal> {
        let m = frag.moof;
        let mut at = saiz.body + 4 + if flags(m, saiz.body)? & 1 != 0 { 8 } else { 0 };
        let default = u8_at(m, at)?;
        let count = u64::from(u32_at(m, at + 1)?);
        at += 5;
        if count == 0 {
            return Ok(Aux::None);
        }
        if count != total {
            return Err(bad(format!("a saiz of {count} samples in a traf of {total}")));
        }
        let sizes = if default == 0 {
            Some(m.get(at..at + count as usize).ok_or_else(|| bad("a saiz is shorter than its sample count"))?)
        } else {
            None
        };
        let len = sizes.map_or(u64::from(default) * count, |s| s.iter().map(|&n| u64::from(n)).sum());
        let mut at = saio.body + 4 + if flags(m, saio.body)? & 1 != 0 { 8 } else { 0 };
        if u32_at(m, at)? != 1 {
            return Err(bad(format!("a saio of {} offsets", u32_at(m, at)?)));
        }
        at += 4;
        let offset = if u8_at(m, saio.body)? == 1 { u64_at(m, at)? } else { u64::from(u32_at(m, at)?) };
        let pos = base.checked_add(offset).ok_or_else(|| bad("a saio offset past 2^64"))?;
        let end = pos.checked_add(len).ok_or_else(|| bad("a saio offset past 2^64"))?;
        let b = if pos >= frag.moof_pos && end <= frag.moof_pos + m.len() as u64 {
            Cow::Borrowed(&m[(pos - frag.moof_pos) as usize..(end - frag.moof_pos) as usize])
        } else if pos >= frag.data_pos && end <= frag.data_pos + frag.data_len {
            let data = frag.data.as_deref().ok_or_else(|| refuse(NEED_DATA, "the auxiliary data is in the mdat"))?;
            Cow::Owned(data[(pos - frag.data_pos) as usize..(end - frag.data_pos) as usize].to_vec())
        } else {
            return Err(bad(format!("the auxiliary data at byte {pos} lies outside its fragment")));
        };
        Ok(Aux::Sized { b, default, sizes })
    }

    /// Checks that the samples, which read the auxiliary data up to pos, read the whole of a senc.
    fn read_all(&self, pos: usize) -> Result<(), Refusal> {
        if let Aux::Senc { b, .. } = self {
            if pos != b.len() {
                return Err(bad(format!("a senc of {} bytes, of which its samples read {pos}", b.len())));
            }
        }
        Ok(())
    }

    /// The IV and the subsample pairs of sample index; pos is where its data starts in the auxiliary data.
    fn sample(&self, pos: &mut usize, iv_size: u8, index: u64) -> Result<(&[u8], Option<&[u8]>), Refusal> {
        let short = || bad("the auxiliary data ends before its samples");
        let iv_size = usize::from(iv_size);
        let (b, end, subsamples) = match self {
            Aux::None => return Ok((&[], None)),
            Aux::Senc { b, subsamples } => (b, None, *subsamples),
            Aux::Sized { b, default, sizes } => {
                let n = sizes.map_or(*default, |s| s.get(index as usize).copied().unwrap_or(0));
                (b, Some(*pos + usize::from(n)), usize::from(n) > iv_size)
            }
        };
        let iv = b.get(*pos..*pos + iv_size).ok_or_else(short)?;
        *pos += iv_size;
        let mut subs = None;
        if subsamples {
            let n = usize::from(u16_at(b, *pos).map_err(|_| short())?);
            // no subsamples encrypts the whole sample, as mp4decrypt reads it
            subs = Some(b.get(*pos + 2..*pos + 2 + 6 * n).ok_or_else(short)?).filter(|s| !s.is_empty());
            *pos += 2 + 6 * n;
        }
        if end.is_some_and(|e| e != *pos) {
            return Err(bad("a saiz sample size does not match its IV and subsamples"));
        }
        Ok((iv, subs))
    }
}

/// The two key schedules of one content key.
pub(crate) struct Aes {
    enc: AES_KEY,
    dec: AES_KEY,
}

/// The CTR state that carries over from one protected range of a sample to the next.
struct Ctr {
    iv: [u8; 16],
    ecount: [u8; 16],
    num: u32,
}

impl Aes {
    pub(crate) fn new(key: &Key) -> Aes {
        let mut aes = Aes { enc: AES_KEY { rd_key: [0; 60], rounds: 0 }, dec: AES_KEY { rd_key: [0; 60], rounds: 0 } };
        // SAFETY: a 16-byte key and two key structs that the calls fill; a 128-bit key cannot fail
        unsafe {
            AES_set_encrypt_key(key.as_ptr(), 128, &mut aes.enc);
            AES_set_decrypt_key(key.as_ptr(), 128, &mut aes.dec);
        }
        aes
    }

    /// AES-CTR in place. CENC counts blocks in the low 64 bits of the counter only, as mp4decrypt and shaka-packager
    /// do, so a range that would carry into the high 64 bits is cut there and the high half put back.
    fn ctr(&self, c: &mut Ctr, mut data: &mut [u8]) {
        while !data.is_empty() {
            let high: [u8; 8] = c.iv[..8].try_into().unwrap_or_default();
            let low = u64::from_be_bytes(c.iv[8..].try_into().unwrap_or_default());
            let room = (u128::from(u64::MAX - low) + 1) * 16 + u128::from((16 - c.num) % 16);
            let n = data.len().min(usize::try_from(room).unwrap_or(usize::MAX));
            let (now, rest) = data.split_at_mut(n);
            let p = now.as_mut_ptr();
            // SAFETY: in and out are the same n bytes, which BoringSSL allows; iv and ecount are 16 bytes
            unsafe { AES_ctr128_encrypt(p, p, n, &self.enc, c.iv.as_mut_ptr(), c.ecount.as_mut_ptr(), &mut c.num) };
            c.iv[..8].copy_from_slice(&high);
            data = rest;
        }
    }

    /// AES-CBC decryption in place of whole blocks; iv becomes the last ciphertext block, for the next call.
    pub(crate) fn cbc(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        let n = data.len() / 16 * 16;
        let p = data.as_mut_ptr();
        // SAFETY: in and out are the same n bytes, a multiple of 16, which BoringSSL allows; iv is 16 bytes
        unsafe { AES_cbc_encrypt(p, p, n, &self.dec, iv.as_mut_ptr(), 0) };
    }

    /// Decrypts one sample in place. subsamples holds 6-byte (clear, protected) pairs that add up to the sample.
    fn sample(&self, scheme: Scheme, prot: &Prot, iv: [u8; 16], subsamples: Option<&[u8]>, sample: &mut [u8]) {
        let mut ctr = Ctr { iv, ecount: [0; 16], num: 0 };
        let mut chain = iv;
        let whole = subsamples.is_none().then_some((0, sample.len()));
        let mut pos = 0;
        for (clear, protected) in pairs(subsamples.unwrap_or_default()).chain(whole) {
            let range = &mut sample[pos + clear..pos + clear + protected];
            pos += clear + protected;
            match scheme {
                Scheme::Cenc => self.ctr(&mut ctr, range),
                Scheme::Cbc1 => self.cbc(&mut chain, range),
                Scheme::Cens => pattern(range, prot, |blocks| self.ctr(&mut ctr, blocks)),
                Scheme::Cbcs => {
                    // cbcs starts the chain again at each subsample
                    chain = iv;
                    pattern(range, prot, |blocks| self.cbc(&mut chain, blocks));
                }
            }
        }
    }
}

/// The (clear, protected) byte counts of the 6-byte subsample entries in subs.
fn pairs(subs: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    subs.as_chunks::<6>()
        .0
        .iter()
        .map(|s| (usize::from(u16::from_be_bytes([s[0], s[1]])), u32::from_be_bytes([s[2], s[3], s[4], s[5]]) as usize))
}

/// Runs f on the encrypted blocks of a protected range: crypt blocks of each crypt + skip, whole blocks only. A
/// pattern of 0:0 encrypts every whole block.
fn pattern(range: &mut [u8], prot: &Prot, mut f: impl FnMut(&mut [u8])) {
    let whole = range.len() / 16 * 16;
    if prot.crypt == 0 && prot.skip == 0 {
        return f(&mut range[..whole]);
    }
    let (crypt, skip) = (usize::from(prot.crypt) * 16, usize::from(prot.skip) * 16);
    let mut pos = 0;
    while pos < whole {
        let n = crypt.min(whole - pos);
        f(&mut range[pos..pos + n]);
        pos += n + skip;
    }
}

#[cfg(test)]
#[path = "cenc_tests.rs"]
pub(crate) mod tests;
