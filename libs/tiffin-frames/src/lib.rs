//! Tiffin USB router wire formats (Tiffin `docs/usb-router.md`). Security-relevant: this is what
//! the host can send to apps.
//!
//! Frames travel on the Dabao's second CDC serial port (the first is the console), binary:
//!
//! ```text
//! offset size
//!  0     2    magic "BF"
//!  2     1    version (1)
//!  3     1    kind: 1 request (host -> device), 2 ok, 3 err (device -> host)
//!  4     4    seq, u32le, chosen by the host and echoed in the reply
//!  8     1    target length (requests; 0 in replies)
//!  9     1    0
//! 10     2    payload length, u16le
//! 12     -    target (ASCII), then payload
//!  -     4    CRC-32 (IEEE) of everything before it, u32le
//! ```
//!
//! `target` is an app id (`io.github.0xakuti.tiffin.age`), optionally pinned to an identity prefix
//! (`io.github.0xakuti.tiffin.age@1a2b3c4d`), or `-` for the router itself. An `err` reply's payload is the
//! reason (ASCII, see [`reason`]).

#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const MAGIC: [u8; 2] = *b"BF";
pub const VERSION: u8 = 1;
pub const HEADER: usize = 12;
/// Largest payload either way (an ML-KEM-768 ciphertext is 1088 bytes).
pub const MAX_PAYLOAD: usize = 2048;
/// `app_id@` plus a full 64-digit identity.
pub const MAX_TARGET: usize = 64 + 1 + 64;
pub const MAX_FRAME: usize = HEADER + MAX_TARGET + MAX_PAYLOAD + 4;
/// Target naming the router itself.
pub const ROUTER: &str = "-";

pub mod kind {
    pub const REQUEST: u8 = 1;
    pub const OK: u8 = 2;
    pub const ERR: u8 = 3;
}

/// Error reasons sent to the host.
pub mod reason {
    pub const BAD_FRAME: &str = "badframe";
    pub const TOO_LARGE: &str = "toolarge";
    pub const NO_APP: &str = "noapp";
    pub const AMBIGUOUS: &str = "ambiguous";
    pub const BUSY: &str = "busy";
    pub const APP: &str = "app";
    pub const NOT_READY: &str = "notready";
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Encodes one frame. Panics if target or payload exceed the limits (callers check).
pub fn encode(kind: u8, seq: u32, target: &str, payload: &[u8]) -> Vec<u8> {
    assert!(target.len() <= MAX_TARGET && payload.len() <= MAX_PAYLOAD);
    let mut f = Vec::with_capacity(HEADER + target.len() + payload.len() + 4);
    f.extend_from_slice(&MAGIC);
    f.push(VERSION);
    f.push(kind);
    f.extend_from_slice(&seq.to_le_bytes());
    f.push(target.len() as u8);
    f.push(0);
    f.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    f.extend_from_slice(target.as_bytes());
    f.extend_from_slice(payload);
    let crc = crc32(&f);
    f.extend_from_slice(&crc.to_le_bytes());
    f
}

pub fn ok_reply(seq: u32, payload: &[u8]) -> Vec<u8> { encode(kind::OK, seq, "", payload) }

pub fn err_reply(seq: u32, reason: &str) -> Vec<u8> { encode(kind::ERR, seq, "", reason.as_bytes()) }

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub seq: u32,
    pub target: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decoded {
    Frame(Frame),
    /// A frame that could not be used; `seq` as read from its header.
    Bad { seq: u32, reason: &'static str },
}

/// Reassembles frames from the byte stream. Garbage between frames is skipped; a frame with
/// a bad CRC is dropped and the stream resynchronised at the next magic.
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub const fn new() -> Self { Decoder { buf: Vec::new() } }

    pub fn push(&mut self, data: &[u8], out: &mut Vec<Decoded>) {
        self.buf.extend_from_slice(data);
        loop {
            // resynchronise on the magic
            match self.buf.windows(2).position(|w| w == MAGIC) {
                Some(0) => {}
                Some(i) => {
                    self.buf.drain(..i);
                }
                None => {
                    // keep a trailing 'B' that may start the next magic
                    let keep = if self.buf.last() == Some(&MAGIC[0]) { 1 } else { 0 };
                    let n = self.buf.len() - keep;
                    self.buf.drain(..n);
                    return;
                }
            }
            if self.buf.len() < HEADER {
                return;
            }
            let h = &self.buf[..HEADER];
            let seq = u32::from_le_bytes(h[4..8].try_into().unwrap());
            let tlen = h[8] as usize;
            let plen = u16::from_le_bytes(h[10..12].try_into().unwrap()) as usize;
            if h[2] != VERSION || h[9] != 0 || tlen > MAX_TARGET || plen > MAX_PAYLOAD {
                let reason = if plen > MAX_PAYLOAD { reason::TOO_LARGE } else { reason::BAD_FRAME };
                out.push(Decoded::Bad { seq, reason });
                self.buf.drain(..2);
                continue;
            }
            let total = HEADER + tlen + plen + 4;
            if self.buf.len() < total {
                return;
            }
            let crc = u32::from_le_bytes(self.buf[total - 4..total].try_into().unwrap());
            if crc != crc32(&self.buf[..total - 4]) {
                out.push(Decoded::Bad { seq, reason: reason::BAD_FRAME });
                self.buf.drain(..2);
                continue;
            }
            let target = core::str::from_utf8(&self.buf[HEADER..HEADER + tlen]).ok().map(String::from);
            let frame = target.map(|target| Frame {
                kind: self.buf[3],
                seq,
                target,
                payload: self.buf[HEADER + tlen..total - 4].to_vec(),
            });
            self.buf.drain(..total);
            out.push(match frame {
                Some(f) => Decoded::Frame(f),
                None => Decoded::Bad { seq, reason: reason::BAD_FRAME },
            });
        }
    }
}

/// A host request, checked.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub seq: u32,
    pub app_id: String,
    /// Lowercase hex prefix of the app's identity, if the host pinned one.
    pub identity_prefix: Option<String>,
    pub payload: Vec<u8>,
}

fn valid_app_id(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn valid_prefix(s: &str) -> bool { (4..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

/// Checks a decoded frame as a host request. On error returns the reason.
pub fn request(f: Frame) -> Result<Request, (u32, &'static str)> {
    let bad = |r| (f.seq, r);
    if f.kind != kind::REQUEST || f.payload.is_empty() {
        return Err(bad(reason::BAD_FRAME));
    }
    let (app_id, identity_prefix) = match f.target.split_once('@') {
        Some((a, p)) if valid_prefix(p) => (a, Some(String::from(p))),
        Some(_) => return Err(bad(reason::BAD_FRAME)),
        None => (f.target.as_str(), None),
    };
    if app_id != ROUTER && !valid_app_id(app_id) {
        return Err(bad(reason::BAD_FRAME));
    }
    let app_id = String::from(app_id);
    Ok(Request { seq: f.seq, app_id, identity_prefix, payload: f.payload })
}

/// Page lent by apps (`FrameListen` lend-mutable, `FrameReply` lend). Little-endian.
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 4 | status: listen out [`page::FRAME`], [`page::REFUSED`], [`page::BUSY`]; reply in [`page::REPLY_OK`] or [`page::REPLY_ERR`] |
/// | 4 | 4 | payload length |
/// | 8 | 4 | seq |
/// | 32 | `MAX_PAYLOAD` | payload |
pub mod page {
    use super::MAX_PAYLOAD;

    pub const LEN: usize = 4096;
    pub const PAYLOAD: usize = 32;

    pub const FRAME: u32 = 0;
    /// The client's initial value: the router did not process the request (no `usb-frames`).
    pub const REFUSED: u32 = 1;
    pub const BUSY: u32 = 2;
    pub const REPLY_OK: u32 = 0;
    pub const REPLY_ERR: u32 = 1;

    pub fn write(p: &mut [u8], status: u32, seq: u32, payload: &[u8]) {
        let n = payload.len().min(MAX_PAYLOAD);
        p[..PAYLOAD + n].fill(0);
        p[0..4].copy_from_slice(&status.to_le_bytes());
        p[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        p[8..12].copy_from_slice(&seq.to_le_bytes());
        p[PAYLOAD..PAYLOAD + n].copy_from_slice(&payload[..n]);
    }

    /// (status, seq, payload), or None if the length is out of range.
    pub fn read(p: &[u8]) -> Option<(u32, u32, &[u8])> {
        let status = u32::from_le_bytes(p.get(0..4)?.try_into().ok()?);
        let n = u32::from_le_bytes(p.get(4..8)?.try_into().ok()?) as usize;
        let seq = u32::from_le_bytes(p.get(8..12)?.try_into().ok()?);
        if n > MAX_PAYLOAD {
            return None;
        }
        Some((status, seq, p.get(PAYLOAD..PAYLOAD + n)?))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn decode_all(chunks: &[&[u8]]) -> Vec<Decoded> {
        let mut d = Decoder::new();
        let mut out = Vec::new();
        for c in chunks {
            d.push(c, &mut out);
        }
        out
    }

    #[test]
    fn crc32_check_value() { assert_eq!(crc32(b"123456789"), 0xCBF4_3926); }

    #[test]
    fn round_trip_in_pieces_with_garbage() {
        let a = encode(kind::REQUEST, 7, "io.github.0xakuti.tiffin.age", &[1, 2, 3]);
        let b = encode(kind::REQUEST, 8, "-", b"apps");
        let mut stream = b"noise B".to_vec();
        stream.extend_from_slice(&a);
        stream.extend_from_slice(b"BBx");
        stream.extend_from_slice(&b);
        let (x, y) = stream.split_at(15);
        let out = decode_all(&[x, y]);
        assert_eq!(out, vec![
            Decoded::Frame(Frame { kind: 1, seq: 7, target: "io.github.0xakuti.tiffin.age".into(), payload: vec![1, 2, 3] }),
            Decoded::Frame(Frame { kind: 1, seq: 8, target: "-".into(), payload: b"apps".to_vec() }),
        ]);
    }

    #[test]
    fn bad_crc_is_dropped_and_resyncs() {
        let mut a = encode(kind::REQUEST, 1, "a", &[9]);
        let n = a.len();
        a[n - 1] ^= 1;
        let b = encode(kind::REQUEST, 2, "a", &[9]);
        let out = decode_all(&[&a, &b]);
        assert_eq!(out[0], Decoded::Bad { seq: 1, reason: reason::BAD_FRAME });
        assert!(matches!(&out[1], Decoded::Frame(f) if f.seq == 2));
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn oversize_header_is_refused() {
        let mut h = encode(kind::REQUEST, 5, "a", &[0]);
        h[10..12].copy_from_slice(&(MAX_PAYLOAD as u16 + 1).to_le_bytes());
        let out = decode_all(&[&h[..HEADER]]);
        assert_eq!(out, vec![Decoded::Bad { seq: 5, reason: reason::TOO_LARGE }]);
    }

    #[test]
    fn checks_requests() {
        let f = |t: &str, p: &[u8]| Frame { kind: kind::REQUEST, seq: 3, target: t.into(), payload: p.to_vec() };
        let r = request(f("io.github.0xakuti.tiffin.age@12ab34cd", &[1])).unwrap();
        assert_eq!((r.app_id.as_str(), r.identity_prefix.as_deref()), ("io.github.0xakuti.tiffin.age", Some("12ab34cd")));
        assert_eq!(request(f("-", b"apps")).unwrap().app_id, "-");
        assert_eq!(request(f("Org", &[1])), Err((3, reason::BAD_FRAME)));
        assert_eq!(request(f("a@xyz1", &[1])), Err((3, reason::BAD_FRAME)));
        assert_eq!(request(f("a", &[])), Err((3, reason::BAD_FRAME)));
        let mut reply = f("a", &[1]);
        reply.kind = kind::OK;
        assert_eq!(request(reply), Err((3, reason::BAD_FRAME)));
    }

    #[test]
    fn page_round_trip() {
        let mut p = [0u8; page::LEN];
        page::write(&mut p, page::FRAME, 99, b"hello");
        assert_eq!(page::read(&p), Some((page::FRAME, 99, &b"hello"[..])));
        p[4..8].copy_from_slice(&(MAX_PAYLOAD as u32 + 1).to_le_bytes());
        assert_eq!(page::read(&p), None);
    }
}
