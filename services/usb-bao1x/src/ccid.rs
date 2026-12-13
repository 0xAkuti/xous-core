//! The smart card reader (CCID) apps' applets share (Tiffin `tiffin_manifest::usb`, kind smart
//! card). Security-critical: it decides which app gets a command.
//!
//! One slot, its card always present, short APDU exchange (CCID 1.1, `dwFeatures` 0x000200FE): the
//! computer's driver (libccid, usbccid.sys) sends whole APDUs in `PC_to_RDR_XfrBlock` and gets
//! whole responses back. `SELECT` by DF name chooses the applet whose AID starts with the name
//! given, and the following APDUs go to it, the `SELECT` first. No logical channels.
//!
//! This file is the message logic only (no USB, no Xous), so it builds and tests on a host:
//! `rustc --edition 2021 --test ccid.rs`. `ccid_class.rs` is the USB interface.

/// Longest CCID message either way: a header and a short APDU (5 + 255 + 1) or a response
/// (256 + 2). One bulk packet.
pub const MAX_MESSAGE: usize = HEADER + 261;
pub const HEADER: usize = 10;
/// Longest response APDU from an app: 256 data bytes and the status word.
pub const MAX_RESPONSE: usize = 258;

/// ATR: T=1 (`3B 86 80 01`), the historical bytes "Tiffin", and the check byte.
pub const ATR: [u8; 11] = [0x3B, 0x86, 0x80, 0x01, b'T', b'i', b'f', b'f', b'i', b'n', 0x3D];

/// Message types.
mod msg {
    pub const SET_PARAMETERS: u8 = 0x61;
    pub const ICC_POWER_ON: u8 = 0x62;
    pub const ICC_POWER_OFF: u8 = 0x63;
    pub const GET_SLOT_STATUS: u8 = 0x65;
    pub const ESCAPE: u8 = 0x6B;
    pub const GET_PARAMETERS: u8 = 0x6C;
    pub const RESET_PARAMETERS: u8 = 0x6D;
    pub const XFR_BLOCK: u8 = 0x6F;
    pub const DATA_BLOCK: u8 = 0x80;
    pub const SLOT_STATUS: u8 = 0x81;
    pub const PARAMETERS: u8 = 0x82;
    pub const ESCAPE_REPLY: u8 = 0x83;
}

/// `bError` values (CCID 6.2.6).
mod err {
    pub const CMD_NOT_SUPPORTED: u8 = 0x00;
    pub const BAD_LENGTH: u8 = 0x01;
    pub const BAD_SLOT: u8 = 0x05;
    pub const CMD_SLOT_BUSY: u8 = 0xE0;
    pub const ICC_MUTE: u8 = 0xFE;
}

/// T=1 protocol data for `RDR_to_PC_Parameters`: Fi/Di 0x11, checksum LRC, guard time 0, BWI 4 /
/// CWI 5, no clock stop, IFSC 254, NAD 0.
const T1_PARAMS: [u8; 7] = [0x11, 0x10, 0x00, 0x45, 0x00, 0xFE, 0x00];

/// The class descriptor (`CCID` functional descriptor without its length and type).
#[rustfmt::skip]
pub const CLASS_DESCRIPTOR: [u8; 52] = [
    0x10, 0x01,             // bcdCCID 1.10
    0x00,                   // bMaxSlotIndex: one slot
    0x07,                   // bVoltageSupport: 5 V, 3 V, 1.8 V
    0x02, 0x00, 0x00, 0x00, // dwProtocols: T=1
    0xFC, 0x0D, 0x00, 0x00, // dwDefaultClock: 3.58 MHz
    0xFC, 0x0D, 0x00, 0x00, // dwMaximumClock
    0x00,                   // bNumClockSupported
    0x80, 0x25, 0x00, 0x00, // dwDataRate: 9600 bps
    0x80, 0x25, 0x00, 0x00, // dwMaxDataRate
    0x00,                   // bNumDataRatesSupported
    0xFE, 0x00, 0x00, 0x00, // dwMaxIFSD: 254
    0x00, 0x00, 0x00, 0x00, // dwSynchProtocols
    0x00, 0x00, 0x00, 0x00, // dwMechanical
    0xFE, 0x00, 0x02, 0x00, // dwFeatures: automatic everything, short APDU exchange
    (MAX_MESSAGE & 0xFF) as u8, (MAX_MESSAGE >> 8) as u8, 0x00, 0x00, // dwMaxCCIDMessageLength
    0xFF,                   // bClassGetResponse: echo the APDU's class
    0xFF,                   // bClassEnvelope
    0x00, 0x00,             // wLcdLayout: none
    0x00,                   // bPINSupport: none
    0x01,                   // bMaxCCIDBusySlots
];

/// What to do with a message from the computer.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Send this message back.
    Reply(Vec<u8>),
    /// Give the APDU to applet `applet` (an index into the reader's applets); answer with
    /// `Reader::response` once the app replies. `seq` is the message's sequence number.
    Deliver { applet: usize, seq: u8, apdu: Vec<u8> },
}

/// One slot's state and the reassembly of messages from the computer.
pub struct Reader {
    /// The applets' AIDs, in the order the device gave them.
    aids: Vec<Vec<u8>>,
    selected: Option<usize>,
    powered: bool,
    /// Bytes of a message still coming (a message longer than a packet).
    partial: Vec<u8>,
    /// The sequence number of the APDU an app has now.
    busy: Option<u8>,
}

fn header(kind: u8, len: usize, seq: u8, status: u8, error: u8, last: u8) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEADER + len);
    m.push(kind);
    m.extend_from_slice(&(len as u32).to_le_bytes());
    m.extend_from_slice(&[0, seq, status, error, last]);
    m
}

/// `bStatus`: the card's state (0 active, 1 present and inactive) and the command's (0 done,
/// 1 failed, 2 time extension).
fn status(powered: bool, command: u8) -> u8 { (!powered) as u8 | command << 6 }

impl Reader {
    pub fn new(aids: Vec<Vec<u8>>) -> Self { Reader { aids, selected: None, powered: false, partial: Vec::new(), busy: None } }

    /// The applet chosen now.
    #[cfg(test)]
    pub fn selected(&self) -> Option<usize> { self.selected }

    /// Whether an app has an APDU to answer.
    #[cfg(test)]
    pub fn busy(&self) -> bool { self.busy.is_some() }

    /// A bulk OUT packet. Returns the message it completes, if any. A message longer than
    /// `MAX_MESSAGE` is dropped whole.
    pub fn feed(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        self.partial.extend_from_slice(packet);
        if self.partial.len() < HEADER {
            return None;
        }
        let len = u32::from_le_bytes(self.partial[1..5].try_into().unwrap()) as usize;
        if HEADER + len > MAX_MESSAGE.max(self.partial.len()) {
            // not a message this reader takes, or noise: start over at the next packet
            let bad = core::mem::take(&mut self.partial);
            return Some(bad[..HEADER].to_vec());
        }
        if self.partial.len() < HEADER + len {
            return None;
        }
        let m = core::mem::take(&mut self.partial);
        Some(m[..HEADER + len].to_vec())
    }

    /// Handles a whole message.
    pub fn handle(&mut self, m: &[u8]) -> Action {
        let (kind, seq) = (m[0], m[6]);
        let len = u32::from_le_bytes(m[1..5].try_into().unwrap()) as usize;
        let data = &m[HEADER..];
        let fail = |powered: bool, kind: u8, error: u8| {
            let mut r = header(kind, 0, seq, status(powered, 1), error, 0);
            if kind == msg::PARAMETERS {
                r[9] = 1;
            }
            Action::Reply(r)
        };
        let reply_kind = match kind {
            msg::ICC_POWER_ON | msg::XFR_BLOCK => msg::DATA_BLOCK,
            msg::GET_PARAMETERS | msg::RESET_PARAMETERS | msg::SET_PARAMETERS => msg::PARAMETERS,
            msg::ESCAPE => msg::ESCAPE_REPLY,
            _ => msg::SLOT_STATUS,
        };
        if m[5] != 0 {
            return fail(self.powered, reply_kind, err::BAD_SLOT);
        }
        if len != data.len() || data.len() > MAX_MESSAGE - HEADER {
            return fail(self.powered, reply_kind, err::BAD_LENGTH);
        }
        if self.busy.is_some() {
            return fail(self.powered, reply_kind, err::CMD_SLOT_BUSY);
        }
        match kind {
            msg::ICC_POWER_ON => {
                self.powered = true;
                self.selected = None;
                let mut r = header(msg::DATA_BLOCK, ATR.len(), seq, status(true, 0), 0, 0);
                r.extend_from_slice(&ATR);
                Action::Reply(r)
            }
            msg::ICC_POWER_OFF => {
                self.powered = false;
                self.selected = None;
                // bClockStatus 0: running (there is no clock to stop)
                Action::Reply(header(msg::SLOT_STATUS, 0, seq, status(false, 0), 0, 0))
            }
            msg::GET_SLOT_STATUS => Action::Reply(header(msg::SLOT_STATUS, 0, seq, status(self.powered, 0), 0, 0)),
            msg::GET_PARAMETERS | msg::RESET_PARAMETERS | msg::SET_PARAMETERS => {
                // T=1 only; SetParameters for T=0 is refused at its protocol byte (index 7)
                if kind == msg::SET_PARAMETERS && m[7] != 1 {
                    let mut r = header(msg::PARAMETERS, 0, seq, status(self.powered, 1), 7, 1);
                    r[9] = 1;
                    return Action::Reply(r);
                }
                let mut r = header(msg::PARAMETERS, T1_PARAMS.len(), seq, status(self.powered, 0), 0, 1);
                r.extend_from_slice(&T1_PARAMS);
                Action::Reply(r)
            }
            msg::XFR_BLOCK if !self.powered => fail(false, msg::DATA_BLOCK, err::ICC_MUTE),
            msg::XFR_BLOCK => match self.route(data) {
                Ok(applet) => {
                    self.busy = Some(seq);
                    Action::Deliver { applet, seq, apdu: data.to_vec() }
                }
                Err(sw) => Action::Reply(self.data_block(seq, &sw)),
            },
            _ => fail(self.powered, reply_kind, err::CMD_NOT_SUPPORTED),
        }
    }

    /// Which applet gets `apdu`, or the status word the reader answers itself.
    fn route(&mut self, apdu: &[u8]) -> Result<usize, [u8; 2]> {
        if apdu.len() < 4 {
            return Err([0x67, 0x00]);
        }
        let (cla, ins, p1) = (apdu[0], apdu[1], apdu[2]);
        // inter-industry classes name a logical channel in bits 1-2 (or bit 7 for 4-19)
        if cla & 0x80 == 0 && (cla & 0x03 != 0 || cla & 0x40 != 0) {
            return Err([0x68, 0x81]);
        }
        if cla & 0x80 == 0 && ins == 0xA4 && p1 == 0x04 {
            let name = select_name(apdu).ok_or([0x67, 0x00])?;
            return match self.aids.iter().position(|aid| !name.is_empty() && aid.starts_with(name)) {
                Some(i) => {
                    self.selected = Some(i);
                    Ok(i)
                }
                None => Err([0x6A, 0x82]),
            };
        }
        self.selected.ok_or([0x69, 0x85])
    }

    fn data_block(&self, seq: u8, data: &[u8]) -> Vec<u8> {
        let mut r = header(msg::DATA_BLOCK, data.len(), seq, status(self.powered, 0), 0, 0);
        r.extend_from_slice(data);
        r
    }

    /// The app's response to the APDU it has (data and status word). `None` if no APDU waits for
    /// one. A response longer than `MAX_RESPONSE` becomes `6F00`.
    pub fn response(&mut self, response: &[u8]) -> Option<Vec<u8>> {
        let seq = self.busy.take()?;
        if response.len() < 2 || response.len() > MAX_RESPONSE {
            return Some(self.data_block(seq, &[0x6F, 0x00]));
        }
        Some(self.data_block(seq, response))
    }

    /// The app holding the APDU ended, or never took it: answer `6F00` and choose no applet.
    pub fn app_gone(&mut self) -> Option<Vec<u8>> { self.refuse([0x6F, 0x00]) }

    /// Answers the APDU an app has with `sw` itself and chooses no applet (its app isn't
    /// running: `6A82` as for an unknown applet).
    pub fn refuse(&mut self, sw: [u8; 2]) -> Option<Vec<u8>> {
        self.selected = None;
        self.response(&sw)
    }

    /// While an app works on an APDU: a time extension request (`bError` 1: one more waiting
    /// time).
    pub fn time_extension(&self) -> Option<Vec<u8>> {
        let seq = self.busy?;
        Some(header(msg::DATA_BLOCK, 0, seq, status(self.powered, 2), 1, 0))
    }
}

/// The DF name of a `SELECT` (case 3 or 4 short APDU): its data.
fn select_name(apdu: &[u8]) -> Option<&[u8]> {
    let lc = *apdu.get(4)? as usize;
    if lc == 0 {
        return None;
    }
    let data = apdu.get(5..5 + lc)?;
    // nothing but Le may follow
    if apdu.len() > 5 + lc + 1 {
        return None;
    }
    Some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIV: &[u8] = &[0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00];
    const PGP: &[u8] = &[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];

    fn xfr(seq: u8, apdu: &[u8]) -> Vec<u8> {
        let mut m = header(msg::XFR_BLOCK, apdu.len(), seq, 0, 0, 0);
        m.extend_from_slice(apdu);
        m
    }

    fn cmd(kind: u8, seq: u8) -> Vec<u8> { header(kind, 0, seq, 0, 0, 0) }

    fn reply(a: Action) -> Vec<u8> {
        match a {
            Action::Reply(r) => r,
            other => panic!("{other:?}"),
        }
    }

    fn select(aid: &[u8]) -> Vec<u8> {
        let mut a = vec![0x00, 0xA4, 0x04, 0x00, aid.len() as u8];
        a.extend_from_slice(aid);
        a
    }

    #[test]
    fn atr_and_descriptor() {
        assert_eq!(ATR[1..].iter().fold(0, |x, b| x ^ b), 0);
        assert_eq!(CLASS_DESCRIPTOR.len() + 2, 0x36);
        assert_eq!(u32::from_le_bytes(CLASS_DESCRIPTOR[38..42].try_into().unwrap()), 0x0002_00FE);
        assert_eq!(u32::from_le_bytes(CLASS_DESCRIPTOR[42..46].try_into().unwrap()) as usize, MAX_MESSAGE);
    }

    #[test]
    fn power_and_status() {
        let mut r = Reader::new(vec![PIV.to_vec()]);
        // not powered: XfrBlock fails, the card is present and inactive
        let m = reply(r.handle(&xfr(1, &select(PIV))));
        assert_eq!((m[0], m[7], m[8]), (msg::DATA_BLOCK, 0x41, err::ICC_MUTE));
        let m = reply(r.handle(&cmd(msg::ICC_POWER_ON, 2)));
        assert_eq!((m[0], m[6], m[7], &m[HEADER..]), (msg::DATA_BLOCK, 2, 0, &ATR[..]));
        let m = reply(r.handle(&cmd(msg::GET_SLOT_STATUS, 3)));
        assert_eq!((m[0], m[7]), (msg::SLOT_STATUS, 0));
        let m = reply(r.handle(&cmd(msg::GET_PARAMETERS, 4)));
        assert_eq!((m[0], m[9], &m[HEADER..]), (msg::PARAMETERS, 1, &T1_PARAMS[..]));
        // T=0 parameters are refused
        let mut set0 = header(msg::SET_PARAMETERS, 5, 5, 0, 0, 0);
        set0.extend_from_slice(&[0x11, 0, 0, 0x0A, 0]);
        assert_eq!(reply(r.handle(&set0))[7], 0x40);
        // another slot, an unknown command
        let mut other = cmd(msg::GET_SLOT_STATUS, 6);
        other[5] = 1;
        assert_eq!(reply(r.handle(&other))[8], err::BAD_SLOT);
        assert_eq!(reply(r.handle(&cmd(msg::ESCAPE, 7)))[..2], [msg::ESCAPE_REPLY, 0]);
        let m = reply(r.handle(&cmd(msg::ICC_POWER_OFF, 8)));
        assert_eq!((m[0], m[7]), (msg::SLOT_STATUS, 1));
    }

    #[test]
    fn select_routes_to_applets() {
        let mut r = Reader::new(vec![PIV.to_vec(), PGP.to_vec()]);
        r.handle(&cmd(msg::ICC_POWER_ON, 0));
        // nothing selected yet
        let m = reply(r.handle(&xfr(1, &[0x00, 0xCA, 0x00, 0x6E, 0x00])));
        assert_eq!(&m[HEADER..], &[0x69, 0x85]);
        // a partial AID selects the applet it starts
        let sel = select(&PIV[..5]);
        assert_eq!(r.handle(&xfr(2, &sel)), Action::Deliver { applet: 0, seq: 2, apdu: sel.clone() });
        assert!(r.busy());
        // the slot is busy until the app answers
        assert_eq!(reply(r.handle(&xfr(3, &sel)))[8], err::CMD_SLOT_BUSY);
        let wtx = r.time_extension().unwrap();
        assert_eq!((wtx[6], wtx[7], wtx[8]), (2, 0x80, 1));
        let m = r.response(&[0x61, 0x10, 0x90, 0x00]).unwrap();
        assert_eq!((m[6], &m[HEADER..]), (2, &[0x61, 0x10, 0x90, 0x00][..]));
        assert_eq!(r.response(&[0x90, 0x00]), None);
        // later APDUs go to the selected applet
        let get = [0x00, 0xCB, 0x3F, 0xFF, 0x00];
        assert_eq!(r.handle(&xfr(4, &get)), Action::Deliver { applet: 0, seq: 4, apdu: get.to_vec() });
        r.response(&[0x90, 0x00]);
        // the other applet, then an unknown AID keeps the selection
        assert!(matches!(r.handle(&xfr(5, &select(PGP))), Action::Deliver { applet: 1, .. }));
        r.response(&[0x90, 0x00]);
        let m = reply(r.handle(&xfr(6, &select(&[0xA0, 0, 0, 6, 0x47]))));
        assert_eq!(&m[HEADER..], &[0x6A, 0x82]);
        assert_eq!(r.selected(), Some(1));
        // logical channels, short APDUs and an empty name
        assert_eq!(&reply(r.handle(&xfr(7, &[0x01, 0xA4, 0x04, 0x00, 1, 0xA0])))[HEADER..], &[0x68, 0x81]);
        assert_eq!(&reply(r.handle(&xfr(8, &[0x00, 0xA4])))[HEADER..], &[0x67, 0x00]);
        assert_eq!(&reply(r.handle(&xfr(9, &[0x00, 0xA4, 0x04, 0x00, 0x00])))[HEADER..], &[0x67, 0x00]);
        // proprietary classes pass to the selected applet
        assert!(matches!(r.handle(&xfr(10, &[0x80, 0x01, 0, 0])), Action::Deliver { applet: 1, .. }));
        // its app ends: 6F00, and nothing is selected
        let m = r.app_gone().unwrap();
        assert_eq!(&m[HEADER..], &[0x6F, 0x00]);
        assert_eq!(r.selected(), None);
        // power off forgets the selection
        r.handle(&xfr(11, &select(PIV)));
        r.response(&[0x90, 0x00]);
        r.handle(&cmd(msg::ICC_POWER_OFF, 12));
        assert_eq!(r.selected(), None);
    }

    #[test]
    fn responses_are_checked() {
        let mut r = Reader::new(vec![PIV.to_vec()]);
        r.handle(&cmd(msg::ICC_POWER_ON, 0));
        r.handle(&xfr(1, &select(PIV)));
        assert_eq!(&r.response(&[0u8; 259]).unwrap()[HEADER..], &[0x6F, 0x00]);
        r.handle(&xfr(2, &select(PIV)));
        assert_eq!(&r.response(&[0x90]).unwrap()[HEADER..], &[0x6F, 0x00]);
        r.handle(&xfr(3, &select(PIV)));
        let long = [0xAB; 258];
        assert_eq!(r.response(&long).unwrap().len(), HEADER + 258);
    }

    #[test]
    fn reassembly() {
        let mut r = Reader::new(vec![]);
        let m = xfr(1, &select(PIV));
        assert_eq!(r.feed(&m[..7]), None);
        assert_eq!(r.feed(&m[7..]), Some(m.clone()));
        // a length past the largest message: the header alone comes back, and is refused
        let mut big = header(msg::XFR_BLOCK, 5000, 2, 0, 0, 0);
        big.extend_from_slice(&[0; 20]);
        let h = r.feed(&big).unwrap();
        assert_eq!(h.len(), HEADER);
        assert_eq!(reply(r.handle(&h))[8], err::BAD_LENGTH);
        // the next message is whole again
        assert_eq!(r.feed(&m), Some(m));
    }
}
