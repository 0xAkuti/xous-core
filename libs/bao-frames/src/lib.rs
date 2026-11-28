//! Bao USB router wire formats (Bao `docs/usb-router.md`). Security-relevant: this is what
//! the host can send to apps.
//!
//! Frames travel as text lines on the dabao's CDC serial port, next to the console, so they
//! work on a plain serial port and through the bridge's console verb:
//!
//! ```text
//! host -> device   ~bao <seq> <target> <base64 payload>
//! device -> host   ~bao <seq> ok <len> <base64 payload>
//!                  ~bao <seq> err <reason>
//! ```
//!
//! `target` is an app id (`org.bao.age`), optionally pinned to an identity prefix
//! (`org.bao.age@1a2b3c4d`), or `-` for the router itself. usb-bao1x takes `~bao ` lines
//! out of the console input ([`LineFilter`]), so the console never sees them.

#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

pub const PREFIX: &str = "~bao ";
/// Largest payload either way.
pub const MAX_PAYLOAD: usize = 1024;
/// Longest frame line accepted from the host (prefix, fields, base64 of `MAX_PAYLOAD`).
pub const MAX_LINE: usize = 1536;
pub const MAX_SEQ: usize = 16;
/// Target naming the router itself.
pub const ROUTER: &str = "-";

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

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub seq: String,
    pub app_id: String,
    /// Lowercase hex prefix of the app's identity, if the host pinned one.
    pub identity_prefix: Option<String>,
    pub payload: Vec<u8>,
}

fn valid_seq(s: &str) -> bool { !s.is_empty() && s.len() <= MAX_SEQ && s.bytes().all(|b| b.is_ascii_alphanumeric()) }

fn valid_app_id(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn valid_prefix(s: &str) -> bool { (4..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

/// Parses a host frame line (without line ending). On error returns the seq if it was
/// readable, so the reply can name it, and the reason.
pub fn parse_request(line: &str) -> Result<Request, (Option<String>, &'static str)> {
    let rest = line.strip_prefix(PREFIX).ok_or((None, reason::BAD_FRAME))?;
    let mut f = rest.split(' ');
    let seq = f.next().filter(|s| valid_seq(s)).ok_or((None, reason::BAD_FRAME))?;
    let bad = |r| (Some(String::from(seq)), r);
    let (target, b64) = match (f.next(), f.next(), f.next()) {
        (Some(t), Some(p), None) => (t, p),
        _ => return Err(bad(reason::BAD_FRAME)),
    };
    if b64.len() > (MAX_PAYLOAD + 2) / 3 * 4 {
        return Err(bad(reason::TOO_LARGE));
    }
    let payload = STANDARD.decode(b64).map_err(|_| bad(reason::BAD_FRAME))?;
    if payload.len() > MAX_PAYLOAD {
        return Err(bad(reason::TOO_LARGE));
    }
    if payload.is_empty() {
        return Err(bad(reason::BAD_FRAME));
    }
    let (app_id, identity_prefix) = match target.split_once('@') {
        Some((a, p)) if valid_prefix(p) => (a, Some(String::from(p))),
        Some(_) => return Err(bad(reason::BAD_FRAME)),
        None => (target, None),
    };
    if app_id != ROUTER && !valid_app_id(app_id) {
        return Err(bad(reason::BAD_FRAME));
    }
    Ok(Request { seq: String::from(seq), app_id: String::from(app_id), identity_prefix, payload })
}

pub fn ok_line(seq: &str, payload: &[u8]) -> String {
    let mut s = String::with_capacity(PREFIX.len() + seq.len() + 12 + payload.len() * 4 / 3 + 4);
    s.push_str(PREFIX);
    s.push_str(seq);
    s.push_str(" ok ");
    s.push_str(&alloc::format!("{} ", payload.len()));
    STANDARD.encode_string(payload, &mut s);
    s
}

/// `seq` is `-` when the host's seq could not be read.
pub fn err_line(seq: Option<&str>, reason: &str) -> String { alloc::format!("{}{} err {}", PREFIX, seq.unwrap_or("-"), reason) }

/// Splits serial input into console bytes and frame lines. A line is a frame if its first
/// byte is `~`; frame lines and their line ending never reach the console. Over-long frame
/// lines are dropped and reported as `Err(())`.
pub struct LineFilter {
    at_line_start: bool,
    /// The previous byte ended a frame: a following `\n` (of `\r\n`) is swallowed too.
    after_frame: bool,
    frame: Option<Vec<u8>>,
    overflow: bool,
}

impl LineFilter {
    pub const fn new() -> Self { LineFilter { at_line_start: true, after_frame: false, frame: None, overflow: false } }

    pub fn feed(&mut self, input: &[u8], console: &mut Vec<u8>, frames: &mut Vec<Result<String, ()>>) {
        for &b in input {
            let eol = b == b'\r' || b == b'\n';
            if core::mem::take(&mut self.after_frame) && b == b'\n' {
                continue;
            }
            match self.frame.as_mut() {
                Some(f) => {
                    if eol {
                        let f = self.frame.take().unwrap();
                        if self.overflow {
                            frames.push(Err(()));
                        } else {
                            frames.push(String::from_utf8(f).map_err(|_| ()));
                        }
                        self.overflow = false;
                        self.at_line_start = true;
                        self.after_frame = true;
                    } else if f.len() < MAX_LINE {
                        f.push(b);
                    } else {
                        self.overflow = true;
                    }
                }
                None if self.at_line_start && b == b'~' => {
                    self.frame = Some(Vec::from([b]));
                }
                None => {
                    console.push(b);
                    self.at_line_start = eol;
                }
            }
        }
    }
}

/// Page lent by apps (`FrameListen` lend-mutable, `FrameReply` lend). Little-endian.
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 4 | status: listen out [`page::FRAME`], [`page::REFUSED`], [`page::BUSY`]; reply in [`page::REPLY_OK`] or [`page::REPLY_ERR`] |
/// | 4 | 4 | payload length |
/// | 8 | 1 | seq length |
/// | 9 | 16 | seq |
/// | 32 | `MAX_PAYLOAD` | payload |
pub mod page {
    use super::MAX_PAYLOAD;
    use super::MAX_SEQ;

    pub const LEN: usize = 4096;
    pub const PAYLOAD: usize = 32;

    pub const FRAME: u32 = 0;
    /// The client's initial value: the router did not process the request (no `usb-frames`).
    pub const REFUSED: u32 = 1;
    pub const BUSY: u32 = 2;
    pub const REPLY_OK: u32 = 0;
    pub const REPLY_ERR: u32 = 1;

    pub fn write(p: &mut [u8], status: u32, seq: &str, payload: &[u8]) {
        let n = payload.len().min(MAX_PAYLOAD);
        let s = seq.len().min(MAX_SEQ);
        p[..PAYLOAD + n].fill(0);
        p[0..4].copy_from_slice(&status.to_le_bytes());
        p[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        p[8] = s as u8;
        p[9..9 + s].copy_from_slice(&seq.as_bytes()[..s]);
        p[PAYLOAD..PAYLOAD + n].copy_from_slice(&payload[..n]);
    }

    /// (status, seq, payload), or None if the lengths are out of range.
    pub fn read(p: &[u8]) -> Option<(u32, &str, &[u8])> {
        let status = u32::from_le_bytes(p.get(0..4)?.try_into().ok()?);
        let n = u32::from_le_bytes(p.get(4..8)?.try_into().ok()?) as usize;
        let s = *p.get(8)? as usize;
        if n > MAX_PAYLOAD || s > MAX_SEQ {
            return None;
        }
        let seq = core::str::from_utf8(p.get(9..9 + s)?).ok()?;
        Some((status, seq, p.get(PAYLOAD..PAYLOAD + n)?))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn parses_requests() {
        let r = parse_request("~bao 7 org.bao.age AQID").unwrap();
        assert_eq!(r, Request { seq: "7".into(), app_id: "org.bao.age".into(), identity_prefix: None, payload: vec![1, 2, 3] });
        let r = parse_request("~bao a1 org.bao.age@12ab34cd AQID").unwrap();
        assert_eq!(r.identity_prefix.as_deref(), Some("12ab34cd"));
        assert_eq!(parse_request("~bao 1 - YXBwcw==").unwrap().app_id, "-");
        assert_eq!(parse_request("~bao x"), Err((Some("x".into()), reason::BAD_FRAME)));
        assert_eq!(parse_request("~bao"), Err((None, reason::BAD_FRAME)));
        assert_eq!(parse_request("~bao 1/ a AQID"), Err((None, reason::BAD_FRAME)));
        assert_eq!(parse_request("~bao 1 Org AQID"), Err((Some("1".into()), reason::BAD_FRAME)));
        assert_eq!(parse_request("~bao 1 a@xyz1 AQID"), Err((Some("1".into()), reason::BAD_FRAME)));
        assert_eq!(parse_request("~bao 1 a !!!!"), Err((Some("1".into()), reason::BAD_FRAME)));
        assert_eq!(parse_request("~bao 1 a AQID extra"), Err((Some("1".into()), reason::BAD_FRAME)));
        let big = STANDARD.encode(vec![0u8; MAX_PAYLOAD + 1]);
        assert_eq!(parse_request(&alloc::format!("~bao 1 a {}", big)), Err((Some("1".into()), reason::TOO_LARGE)));
    }

    #[test]
    fn formats_replies() {
        assert_eq!(ok_line("7", &[1, 2, 3]), "~bao 7 ok 3 AQID");
        assert_eq!(err_line(None, reason::NO_APP), "~bao - err noapp");
    }

    #[test]
    fn filters_frames_out_of_console_input() {
        let mut f = LineFilter::new();
        let (mut c, mut fr) = (Vec::new(), Vec::new());
        f.feed(b"ver\r~bao 1 a AQ", &mut c, &mut fr);
        f.feed(b"ID\r\nx~y\r", &mut c, &mut fr);
        assert_eq!(c, b"ver\rx~y\r");
        assert_eq!(fr, vec![Ok(String::from("~bao 1 a AQID"))]);
        // a '~' later in a line is console input
        let mut long = vec![b'~'];
        long.extend(vec![b'a'; MAX_LINE + 10]);
        long.push(b'\r');
        let (mut c, mut fr) = (Vec::new(), Vec::new());
        f.feed(&long, &mut c, &mut fr);
        assert!(c.is_empty());
        assert_eq!(fr, vec![Err(())]);
    }

    #[test]
    fn page_round_trip() {
        let mut p = [0u8; page::LEN];
        page::write(&mut p, page::FRAME, "seq9", b"hello");
        assert_eq!(page::read(&p), Some((page::FRAME, "seq9", &b"hello"[..])));
        p[4..8].copy_from_slice(&(MAX_PAYLOAD as u32 + 1).to_le_bytes());
        assert_eq!(page::read(&p), None);
    }
}
