//! The USB interfaces stored apps declare (Tiffin `docs/usb-router.md`). Security-critical.
//!
//! The device builds them at boot from its verified stored apps
//! (`keystore_api::tiffin::usb::select`) and never changes them while connected. An app reaches
//! one of its own by declaration index (`UsbRecv`, `UsbSend`) when the router finds it is the
//! stored app with that identity; the smart card reader hands each app the APDUs for its applets
//! (`ApduRecv`, `ApduReply`). Report and APDU contents are never logged.

use keystore_api::tiffin::usb::{ENDPOINTS, Owner, Selection};
use tiffin_manifest::usb::Class;

use crate::ccid::{Action, Reader};
use crate::fido::{HidPort, answer_port, port, port_page};

/// Endpoint numbers left for apps after the router's (and the bench console's two).
pub const FREE: usize = ENDPOINTS - 1 - if cfg!(feature = "bench") { 2 } else { 0 };
/// What installs are checked against: a release build's room, on bench builds too. The store is
/// the same under both, so a bench build takes what a release build takes and leaves more off.
pub const FREE_RELEASE: usize = ENDPOINTS - 1;

/// How long an APDU waits for its app to take and answer it.
const APDU_MS: u64 = 60_000;
/// How often the reader asks the computer for more time while an app works on one.
const EXTEND_MS: u64 = 1_000;

/// Which interface a declaration is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The Ledger channel on interface 0.
    Ledger,
    /// An app HID interface, by its place in `Selection::hid`.
    Hid(usize),
}

struct Apdu {
    applet: usize,
    apdu: Vec<u8>,
    /// The app it was handed to.
    holder: Option<u8>,
    deadline: u64,
    extend_at: u64,
}

struct ApduWait {
    pid: u8,
    owner: Owner,
    env: xous::MessageEnvelope,
    deadline: u64,
}

pub struct Interfaces {
    /// Fixed until the next boot.
    pub sel: Selection,
    hid: Vec<HidPort>,
    ledger: Option<HidPort>,
    reader: Option<Reader>,
    apdu: Option<Apdu>,
    apdu_waits: Vec<ApduWait>,
    /// Messages for the computer on the reader.
    out: Vec<Vec<u8>>,
}

impl Interfaces {
    pub fn new(sel: Selection) -> Self {
        Interfaces {
            hid: sel.hid.iter().map(|h| HidPort::new(h.index as u16)).collect(),
            ledger: sel.ledger.map(|(_, i)| HidPort::new(i as u16)),
            reader: (!sel.applets.is_empty()).then(|| Reader::new(sel.applets.iter().map(|a| a.aid.clone()).collect())),
            sel,
            apdu: None,
            apdu_waits: Vec::new(),
            out: Vec::new(),
        }
    }

    /// The interface `owner`'s declaration `index` got.
    pub fn target(&self, owner: &Owner, index: u16) -> Option<Target> {
        if self.sel.ledger.is_some_and(|(o, i)| o == *owner && i as u16 == index) {
            return Some(Target::Ledger);
        }
        self.sel.hid.iter().position(|h| h.owner == *owner && h.index as u16 == index).map(Target::Hid)
    }

    fn port(&mut self, t: Target) -> &mut HidPort {
        match t {
            Target::Ledger => self.ledger.as_mut().unwrap(),
            Target::Hid(i) => &mut self.hid[i],
        }
    }

    /// Whether `pid` holds `t`, taking it if it is free. `still(p)`: `p` is still a stored app.
    pub fn claim(&mut self, t: Target, pid: u8, still: impl Fn(u8) -> bool) -> bool { self.port(t).claim(pid, still) }

    /// A receive from `t`'s holder.
    pub fn recv(&mut self, t: Target, msg_opt: &mut Option<xous::MessageEnvelope>, now: u64) {
        self.port(t).recv(msg_opt, now)
    }

    /// The longest report the app may send on `t`.
    pub fn max_report(&self, t: Target) -> usize {
        match t {
            Target::Ledger => crate::tiffin_hid::REPORT_LEN,
            Target::Hid(i) => self.sel.hid[i].info.input,
        }
    }

    /// Whether `report` on `t` acts on the computer and so needs the person: a keyboard or
    /// mouse report with any key, button or movement (an all-zero report releases everything).
    pub fn acts(&self, t: Target, report: &[u8]) -> bool {
        let Target::Hid(i) = t else { return false };
        let info = &self.sel.hid[i].info;
        let body = if info.report_ids { report.get(1..).unwrap_or(&[]) } else { report };
        matches!(info.class, Class::Keyboard | Class::Mouse) && body.iter().any(|b| *b != 0)
    }

    /// A report from the computer on app HID interface `i`.
    pub fn hid_incoming(&mut self, i: usize, report: &[u8]) {
        if let Some(p) = self.hid.get_mut(i) {
            p.incoming(report);
        }
    }

    /// A report from the computer on the Ledger channel.
    pub fn ledger_incoming(&mut self, report: &[u8]) {
        if let Some(p) = self.ledger.as_mut() {
            p.incoming(report);
        }
    }

    /// Whether `owner` has an applet on the reader.
    pub fn has_applet(&self, owner: &Owner) -> bool { self.sel.applets.iter().any(|a| a.owner == *owner) }

    /// A packet from the computer on the reader. `running(o)`: an app with identity `o` runs
    /// from the store now.
    pub fn ccid_packet(&mut self, packet: &[u8], now: u64, running: impl Fn(&Owner) -> bool) {
        let Some(reader) = self.reader.as_mut() else { return };
        let Some(m) = reader.feed(packet) else { return };
        match reader.handle(&m) {
            Action::Reply(r) => self.out.push(r),
            Action::Deliver { applet, apdu, .. } => {
                let owner = self.sel.applets[applet].owner;
                if !running(&owner) {
                    let sw = if is_select(&apdu) { [0x6A, 0x82] } else { [0x6F, 0x00] };
                    self.out.extend(reader.refuse(sw));
                    return;
                }
                self.apdu = Some(Apdu { applet, apdu, holder: None, deadline: now + APDU_MS, extend_at: now + EXTEND_MS });
                if let Some(i) = self.apdu_waits.iter().position(|w| w.owner == owner) {
                    let w = self.apdu_waits.swap_remove(i);
                    self.hand_apdu(w.pid, w.env);
                }
            }
        }
    }

    /// Gives the waiting APDU to `pid`.
    fn hand_apdu(&mut self, pid: u8, env: xous::MessageEnvelope) {
        let a = self.apdu.as_mut().unwrap();
        a.holder = Some(pid);
        answer_port(env, port::OK, self.sel.applets[a.applet].index as u16, &a.apdu);
    }

    /// `ApduRecv` from `pid`, the stored app with identity `owner` (it has an applet).
    pub fn apdu_recv(&mut self, pid: u8, owner: Owner, msg_opt: &mut Option<xous::MessageEnvelope>, now: u64) {
        let ready = self
            .apdu
            .as_ref()
            .is_some_and(|a| a.holder.is_none() && self.sel.applets[a.applet].owner == owner);
        if ready {
            return self.hand_apdu(pid, msg_opt.take().unwrap());
        }
        let Some(env) = msg_opt.as_mut() else { return };
        let Some(p) = port_page(env) else { return };
        let timeout = port::arg(p);
        if timeout == 0 {
            return port::write(p, port::TIMEOUT, 0, &[]);
        }
        if let Some(i) = self.apdu_waits.iter().position(|w| w.pid == pid) {
            answer_port(self.apdu_waits.swap_remove(i).env, port::TIMEOUT, 0, &[]);
        }
        let deadline = if timeout == u32::MAX { u64::MAX } else { now + timeout as u64 };
        self.apdu_waits.push(ApduWait { pid, owner, env: msg_opt.take().unwrap(), deadline });
    }

    /// `ApduReply` from `pid`: its response (data and status word). The page code to answer.
    pub fn apdu_reply(&mut self, pid: u8, response: &[u8]) -> u32 {
        if !self.apdu.as_ref().is_some_and(|a| a.holder == Some(pid)) {
            return port::DENIED;
        }
        if response.len() > crate::ccid::MAX_RESPONSE {
            return port::TOO_LONG;
        }
        self.apdu = None;
        let reader = self.reader.as_mut().unwrap();
        self.out.extend(reader.response(response));
        port::OK
    }

    /// Timeouts, and the reader's requests for more time.
    pub fn tick(&mut self, now: u64) {
        for p in self.hid.iter_mut().chain(self.ledger.as_mut()) {
            p.expire(now);
        }
        let mut k = 0;
        while k < self.apdu_waits.len() {
            if now >= self.apdu_waits[k].deadline {
                answer_port(self.apdu_waits.swap_remove(k).env, port::TIMEOUT, 0, &[]);
            } else {
                k += 1;
            }
        }
        let Some(a) = self.apdu.as_mut() else { return };
        let reader = self.reader.as_mut().unwrap();
        if now >= a.deadline {
            log::warn!("reader: an app didn't answer an APDU in time");
            self.apdu = None;
            self.out.extend(reader.app_gone());
        } else if now >= a.extend_at {
            a.extend_at = now + EXTEND_MS;
            self.out.extend(reader.time_extension());
        }
    }

    /// Whether something waits with a deadline (ticks needed).
    pub fn active(&self) -> bool {
        self.hid.iter().chain(self.ledger.as_ref()).any(|p| p.active())
            || self.apdu.is_some()
            || self.apdu_waits.iter().any(|w| w.deadline != u64::MAX)
    }

    /// `pid`, with identity `owner`, is being unloaded: hand back what it waits in, free its
    /// interfaces, and answer an APDU meant for it.
    pub fn forget(&mut self, pid: u8, owner: Option<Owner>) {
        for p in self.hid.iter_mut().chain(self.ledger.as_mut()) {
            p.forget(pid);
        }
        if let Some(i) = self.apdu_waits.iter().position(|w| w.pid == pid) {
            answer_port(self.apdu_waits.swap_remove(i).env, port::DENIED, 0, &[]);
        }
        let mine = self.apdu.as_ref().is_some_and(|a| {
            a.holder == Some(pid) || (a.holder.is_none() && Some(self.sel.applets[a.applet].owner) == owner)
        });
        if mine {
            self.apdu = None;
            self.out.extend(self.reader.as_mut().and_then(|r| r.app_gone()));
        }
    }

    /// Messages for the computer on the reader.
    pub fn take_out(&mut self) -> Vec<Vec<u8>> { core::mem::take(&mut self.out) }
}

/// Whether `apdu` is a `SELECT` by name.
fn is_select(apdu: &[u8]) -> bool { apdu.len() >= 3 && apdu[0] & 0x80 == 0 && apdu[1] == 0xA4 && apdu[2] == 0x04 }

