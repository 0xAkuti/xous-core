//! `ledger-compat`: the Tiffin frames interface also carries Ledger's APDU framing (Tiffin
//! `docs/eth.md`). The controller has four IN and four OUT endpoints (`DEVCAP` reads 4/4), all
//! taken by frames, FIDO and the console, so wallets and Tiffin share one vendor HID interface,
//! and each report from the host goes to one of them:
//!
//! - Ledger: channel (2 bytes), tag 0x05, sequence (2 bytes, big endian); the first report
//!   (sequence 0) then has the APDU length (2 bytes) and its first 57 bytes, the next ones
//!   59 bytes each.
//! - Tiffin: byte 0 is the number of valid bytes, then the frame byte stream; a frame starts
//!   with "BF" (so byte 2 of its first report is 'F', never 0x05) and its header gives its
//!   length.
//!
//! A report that continues the Ledger APDU being received (same channel, the next sequence) is
//! Ledger's; while a Tiffin frame is incomplete, the rest are Tiffin's (its length is followed
//! byte by byte, so a continuation is never taken for a Ledger report); otherwise a sequence 0
//! report with tag 0x05 starts an APDU, and anything else is Tiffin's (where the frame decoder
//! skips noise). Replies need no sorting: both go out whole through the frames queue, so they
//! never interleave inside a frame or an APDU. A wallet and a Tiffin program using the
//! interface at the same moment would still see each other's replies.

const REPORT_LEN: usize = 64;
const TAG_APDU: u8 = 0x05;
/// APDU bytes in a Ledger report: the first (after channel, tag, sequence and the length), the
/// rest.
const FIRST_DATA: usize = REPORT_LEN - 7;
const NEXT_DATA: usize = REPORT_LEN - 5;
/// Longest APDU taken (a short APDU is at most 5 + 255 bytes; room for extended ones).
const MAX_APDU: usize = 4096;
/// Tiffin frame layout (`tiffin_frames`): magic, then the target length at 8 and the payload
/// length (u16le) at 10 of a 12-byte header; target, payload and a 4-byte CRC follow.
const MAGIC: [u8; 2] = *b"BF";
const HEADER: usize = 12;
const MAX_BODY: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Tiffin,
    Ledger,
}

/// Follows the Tiffin frame stream far enough to know whether a frame is incomplete.
#[derive(Default)]
struct Frames {
    head: [u8; HEADER],
    /// Header bytes collected (0: looking for the magic).
    have: usize,
    /// Bytes of target, payload and CRC still to come.
    left: usize,
}

impl Frames {
    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.left > 0 {
                let n = self.left.min(data.len());
                self.left -= n;
                data = &data[n..];
                continue;
            }
            let b = data[0];
            data = &data[1..];
            match self.have {
                0 => self.have = (b == MAGIC[0]) as usize,
                1 if b == MAGIC[1] => self.have = 2,
                1 => self.have = (b == MAGIC[0]) as usize,
                _ => {
                    self.head[self.have] = b;
                    self.have += 1;
                    if self.have == HEADER {
                        self.have = 0;
                        let body =
                            self.head[8] as usize + u16::from_le_bytes([self.head[10], self.head[11]]) as usize;
                        // a length no frame has: noise, look for the next magic
                        if body <= MAX_BODY {
                            self.left = body + 4;
                        }
                    }
                }
            }
        }
    }

    /// Inside a frame: past its magic, before its last byte.
    fn incomplete(&self) -> bool { self.have >= 2 || self.left > 0 }
}

#[derive(Default)]
pub struct Demux {
    /// The Ledger APDU being received: (channel, next sequence, bytes still to come).
    ledger: Option<(u16, u16, usize)>,
    frames: Frames,
}

impl Demux {
    pub fn new() -> Self { Self::default() }

    /// Which side a report from the host is for.
    pub fn route(&mut self, r: &[u8; REPORT_LEN]) -> Route {
        let channel = u16::from_be_bytes([r[0], r[1]]);
        let seq = u16::from_be_bytes([r[3], r[4]]);
        if let Some((c, next, left)) = self.ledger {
            if r[2] == TAG_APDU && channel == c && seq == next {
                let left = left.saturating_sub(NEXT_DATA);
                self.ledger = (left > 0).then_some((c, next.wrapping_add(1), left));
                return Route::Ledger;
            }
        }
        if !self.frames.incomplete() && r[2] == TAG_APDU && seq == 0 {
            let len = u16::from_be_bytes([r[5], r[6]]) as usize;
            if (1..=MAX_APDU).contains(&len) {
                let left = len.saturating_sub(FIRST_DATA);
                self.ledger = (left > 0).then_some((channel, 1, left));
                return Route::Ledger;
            }
        }
        let n = (r[0] as usize).min(REPORT_LEN - 1);
        self.frames.feed(&r[1..1 + n]);
        Route::Tiffin
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tiffin reports of a byte stream (as `tiffin_hid::to_reports`).
    fn tiffin(stream: &[u8]) -> Vec<[u8; REPORT_LEN]> {
        stream
            .chunks(REPORT_LEN - 1)
            .map(|c| {
                let mut r = [0u8; REPORT_LEN];
                r[0] = c.len() as u8;
                r[1..1 + c.len()].copy_from_slice(c);
                r
            })
            .collect()
    }

    fn frame(target: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut f = b"BF\x01\x01\x07\x00\x00\x00".to_vec();
        f.push(target.len() as u8);
        f.push(0);
        f.extend((payload.len() as u16).to_le_bytes());
        f.extend(target);
        f.extend(payload);
        f.extend([0xAA; 4]);
        f
    }

    /// Ledger reports of an APDU on a channel (as Ledger's clients cut them).
    fn ledger(channel: u16, apdu: &[u8]) -> Vec<[u8; REPORT_LEN]> {
        let mut body = (apdu.len() as u16).to_be_bytes().to_vec();
        body.extend(apdu);
        body.chunks(NEXT_DATA)
            .enumerate()
            .map(|(i, c)| {
                let mut r = [0u8; REPORT_LEN];
                r[..2].copy_from_slice(&channel.to_be_bytes());
                r[2] = TAG_APDU;
                r[3..5].copy_from_slice(&(i as u16).to_be_bytes());
                r[5..5 + c.len()].copy_from_slice(c);
                r
            })
            .collect()
    }

    fn routes(d: &mut Demux, reports: &[[u8; REPORT_LEN]]) -> Vec<Route> {
        reports.iter().map(|r| d.route(r)).collect()
    }

    #[test]
    fn ledger_apdus_short_and_long() {
        let mut d = Demux::new();
        for (ch, len) in [(0x0101, 5), (0xBEEF, 57), (0x1234, 58), (0x0101, 260)] {
            let rs = ledger(ch, &vec![0xE0; len]);
            assert!(routes(&mut d, &rs).iter().all(|&x| x == Route::Ledger), "{ch:x} {len}");
            assert!(d.ledger.is_none());
        }
    }

    #[test]
    fn tiffin_frames_whatever_their_bytes() {
        // a payload full of what looks like Ledger reports
        let mut fake = Vec::new();
        for i in 0..8 {
            for r in ledger(0x0101 + i, &[0xE0; 200]) {
                fake.extend(r);
            }
        }
        let mut d = Demux::new();
        let f = frame(b"io.github.0xakuti.tiffin.eth", &fake[..2000]);
        assert!(routes(&mut d, &tiffin(&f)).iter().all(|&x| x == Route::Tiffin));
        assert!(!d.frames.incomplete());
        // then a wallet: Ledger's again
        assert!(routes(&mut d, &ledger(0x0101, &[0xE0, 0x06, 0, 0, 0])).iter().all(|&x| x == Route::Ledger));
    }

    #[test]
    fn frames_back_to_back_in_one_stream() {
        let mut s = frame(b"-", b"one");
        s.extend(frame(b"io.github.0xakuti.tiffin.age", &[5u8; 300]));
        let mut d = Demux::new();
        assert!(routes(&mut d, &tiffin(&s)).iter().all(|&x| x == Route::Tiffin));
        assert!(!d.frames.incomplete());
    }

    #[test]
    fn interleaved_whole_messages() {
        let mut d = Demux::new();
        let mut want = Vec::new();
        let mut all = Vec::new();
        for i in 0..4 {
            let t = tiffin(&frame(b"-", &vec![i as u8; 100 + 90 * i]));
            want.extend(std::iter::repeat(Route::Tiffin).take(t.len()));
            all.extend(t);
            let l = ledger(0x4000 + i as u16, &vec![0xE0; 20 + 70 * i]);
            want.extend(std::iter::repeat(Route::Ledger).take(l.len()));
            all.extend(l);
        }
        assert_eq!(routes(&mut d, &all), want);
    }

    #[test]
    fn noise_and_bad_lengths() {
        let mut d = Demux::new();
        // noise without a magic, and a header with an impossible length: Tiffin's, and they
        // leave no frame open
        let mut h = b"BF\x01\x01\0\0\0\0\xFF\0\xFF\xFF".to_vec();
        h.extend([0x11; 40]);
        assert!(routes(&mut d, &tiffin(&[0x77; 100])).iter().all(|&x| x == Route::Tiffin));
        assert!(routes(&mut d, &tiffin(&h)).iter().all(|&x| x == Route::Tiffin));
        assert!(!d.frames.incomplete());
        // a Ledger report with a zero or huge length is not an APDU
        let mut r = ledger(0x0101, &[0xE0; 5])[0];
        r[5..7].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(d.route(&r), Route::Tiffin);
        r[5..7].copy_from_slice(&5000u16.to_be_bytes());
        assert_eq!(d.route(&r), Route::Tiffin);
    }

    #[test]
    fn an_abandoned_apdu_gives_way() {
        let mut d = Demux::new();
        let first = ledger(0x0101, &[0xE0; 200]);
        assert_eq!(d.route(&first[0]), Route::Ledger);
        // the wallet gave up and starts over on another channel
        let again = ledger(0x2222, &[0xE0; 10]);
        assert_eq!(routes(&mut d, &again), vec![Route::Ledger]);
        // a Tiffin frame afterwards is Tiffin's
        assert!(routes(&mut d, &tiffin(&frame(b"-", b"x"))).iter().all(|&x| x == Route::Tiffin));
    }
}
