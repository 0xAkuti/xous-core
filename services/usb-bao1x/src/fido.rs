//! Apps' USB interfaces and user presence (Tiffin `docs/fido.md`). Security-critical.
//!
//! A `HidPort` is one interface an app declared and the device gave it at boot (a HID
//! interface, or the Ledger channel): the router checks the caller is the stored app that owns
//! it, and the port keeps that app's reports and its waiting receive. Report contents are
//! never logged; framing (CTAPHID, Ledger's) is the app's business.
//!
//! Apps with `user-presence` wait for a touch of the PB1 pad or a PROG press (`presence.rs`).

use std::collections::VecDeque;

use crate::presence::{Answer, Presence, Simulated};

/// Page of `PresenceWait` (lend-mutable), little-endian: code u32 | arg u32 | data[64]. `arg` is
/// the timeout in ms (at most 30 s). The codes are the port page's too.
///
/// `PresenceWait` request: data[0] bit 0 (`WAIT_WINDOW`): a window may cover this wait
/// (`presence.rs`). Answer `OK`: data[0] how (`HOW_*`), data[4..8] ms left in the app's window.
pub mod page {
    /// The client's initial value; still set if the request was refused before handling.
    pub const WAIT: u32 = 0;
    pub const OK: u32 = 1;
    pub const TIMEOUT: u32 = 2;
    /// Another app holds the FIDO interface, or the app is being unloaded.
    pub const DENIED: u32 = 3;
    /// USB is not connected; the report was not sent.
    pub const HANGUP: u32 = 4;
    /// Another app is waiting for a press.
    pub const BUSY: u32 = 5;
    /// Refused on the device: the refuse pad, PC1 (`PresenceWait`).
    pub const REFUSED: u32 = 6;
    /// `PresenceWait` flag (data[0]): a window may cover this wait.
    pub const WAIT_WINDOW: u8 = 1;
    /// How an `OK` presence answer came: a touch or press (this use only), a hold that opened a
    /// window, or the app's open window.
    pub const HOW_TOUCH: u8 = 0;
    pub const HOW_OPENED: u8 = 1;
    pub const HOW_WINDOW: u8 = 2;
    pub const DATA: usize = 8;
    pub const LEN: usize = DATA + 64;

    pub fn arg(p: &[u8]) -> u32 { u32::from_le_bytes(p[4..8].try_into().unwrap()) }

    pub fn write(p: &mut [u8], code: u32, data: Option<&[u8; 64]>) {
        p[0..4].copy_from_slice(&code.to_le_bytes());
        if let Some(d) = data {
            p[DATA..LEN].copy_from_slice(d);
        }
    }
}

/// Page of `UsbRecv`, `UsbSend`, `ApduRecv` and `ApduReply` (lend-mutable, tiffin-app
/// `wire::port`): code u32 | arg u32 | index u16 | len u16 | data. `arg` is a receive's timeout
/// in ms (0 answers at once, `u32::MAX` waits for ever); `index` the app's declaration.
pub mod port {
    pub use super::page::{DENIED, HANGUP, OK, TIMEOUT};
    pub const BUSY: u32 = super::page::BUSY;
    /// A report longer than the interface's, or an APDU that doesn't fit.
    pub const TOO_LONG: u32 = 7;
    /// A keyboard or mouse report that acts on the computer, with no touch for it
    /// (`FidoPort::acting`): wait for a press, then send it again.
    pub const NEEDS_TOUCH: u32 = 8;
    pub const DATA: usize = 12;
    pub const MAX_DATA: usize = 512;
    pub const LEN: usize = DATA + MAX_DATA;

    pub fn arg(p: &[u8]) -> u32 { u32::from_le_bytes(p[4..8].try_into().unwrap()) }

    pub fn index(p: &[u8]) -> u16 { u16::from_le_bytes([p[8], p[9]]) }

    /// The data the app sent, `None` if its length is past the page.
    pub fn data(p: &[u8]) -> Option<&[u8]> {
        let n = u16::from_le_bytes([p[10], p[11]]) as usize;
        p.get(DATA..DATA + n).filter(|_| n <= MAX_DATA)
    }

    pub fn write(p: &mut [u8], code: u32, index: u16, data: &[u8]) {
        let n = data.len().min(MAX_DATA);
        p[0..4].copy_from_slice(&code.to_le_bytes());
        p[8..10].copy_from_slice(&index.to_le_bytes());
        p[10..12].copy_from_slice(&(n as u16).to_le_bytes());
        p[DATA..DATA + n].copy_from_slice(&data[..n]);
    }

    /// Only the code (the rest is the app's request).
    pub fn code(p: &mut [u8], code: u32) { p[0..4].copy_from_slice(&code.to_le_bytes()); }
}

/// The page of a message, if it is a lent page big enough for `port`.
pub fn port_page(env: &mut xous::MessageEnvelope) -> Option<&mut [u8]> {
    let mem = env.body.memory_message_mut()?;
    let p: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
    if p.len() >= port::LEN { Some(p) } else { None }
}

/// Answers a kept port request.
pub fn answer_port(mut env: xous::MessageEnvelope, code: u32, index: u16, data: &[u8]) {
    if let Some(p) = port_page(&mut env) {
        port::write(p, code, index, data);
    }
    // dropping the envelope returns the page
}

/// Reports kept while the app is busy; the host retransmits after a timeout.
const MAX_QUEUE: usize = 32;

fn answer(mut env: xous::MessageEnvelope, code: u32, data: Option<&[u8; 64]>) {
    if let Some(mem) = env.body.memory_message_mut() {
        let p: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
        if p.len() >= page::LEN {
            page::write(p, code, data);
        }
    }
    // dropping the envelope returns the page
}

/// The page of a message, if it is a lent page big enough.
pub fn msg_page(env: &mut xous::MessageEnvelope) -> Option<&mut [u8]> {
    let mem = env.body.memory_message_mut()?;
    let p: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
    if p.len() >= page::LEN { Some(p) } else { None }
}

/// An interface one running app holds (a HID interface it declared, or the Ledger channel on
/// the router's interface): reports from the host queued for it and its waiting receive.
pub struct HidPort {
    holder: Option<u8>,
    /// The owner's declaration it is, answered with each report.
    pub index: u16,
    /// The holder's receive, with its deadline in ms (`u64::MAX`: none).
    rx_wait: Option<(xous::MessageEnvelope, u64)>,
    rx_queue: VecDeque<(usize, [u8; 64])>,
}

impl HidPort {
    pub fn new(index: u16) -> Self { HidPort { holder: None, index, rx_wait: None, rx_queue: VecDeque::new() } }

    /// Whether `pid` holds the interface, taking it if it is free. `may_hold(p)`: `p` is still a
    /// verified app with the interface's permission.
    pub fn claim(&mut self, pid: u8, may_hold: impl Fn(u8) -> bool) -> bool {
        match self.holder {
            Some(h) if h == pid => true,
            Some(h) if may_hold(h) => false,
            _ => {
                if let Some((env, _)) = self.rx_wait.take() {
                    // its sender is gone: returning the page would fail, so leak it
                    core::mem::forget(env);
                }
                self.rx_queue.clear();
                self.holder = Some(pid);
                true
            }
        }
    }

    /// A receive from the holder: answered now from the queue (or as a timeout), else kept.
    pub fn recv(&mut self, msg_opt: &mut Option<xous::MessageEnvelope>, now: u64) {
        let Some(env) = msg_opt.as_mut() else { return };
        let Some(p) = port_page(env) else { return };
        if let Some((n, r)) = self.rx_queue.pop_front() {
            return port::write(p, port::OK, self.index, &r[..n]);
        }
        let timeout = port::arg(p);
        if timeout == 0 {
            return port::write(p, port::TIMEOUT, self.index, &[]);
        }
        if let Some((old, _)) = self.rx_wait.take() {
            answer_port(old, port::TIMEOUT, self.index, &[]);
        }
        let deadline = if timeout == u32::MAX { u64::MAX } else { now + timeout as u64 };
        self.rx_wait = Some((msg_opt.take().unwrap(), deadline));
    }

    /// A report from the host (at most 64 bytes).
    pub fn incoming(&mut self, report: &[u8]) {
        if self.holder.is_none() {
            return;
        }
        if let Some((env, _)) = self.rx_wait.take() {
            return answer_port(env, port::OK, self.index, report);
        }
        if self.rx_queue.len() == MAX_QUEUE {
            self.rx_queue.pop_front();
        }
        let mut r = [0u8; 64];
        let n = report.len().min(64);
        r[..n].copy_from_slice(&report[..n]);
        self.rx_queue.push_back((n, r));
    }

    /// Answers a receive whose time is up.
    pub fn expire(&mut self, now: u64) {
        if self.rx_wait.as_ref().map_or(false, |(_, d)| now >= *d) {
            let (env, _) = self.rx_wait.take().unwrap();
            answer_port(env, port::TIMEOUT, self.index, &[]);
        }
    }

    /// Whether a receive waits with a deadline (ticks needed).
    pub fn active(&self) -> bool { self.rx_wait.as_ref().map_or(false, |(_, d)| *d != u64::MAX) }

    /// `pid` is being unloaded: hand back what it waits in and free the interface.
    pub fn forget(&mut self, pid: u8) {
        if self.holder == Some(pid) {
            self.holder = None;
            if let Some((env, _)) = self.rx_wait.take() {
                answer_port(env, port::DENIED, self.index, &[]);
            }
            self.rx_queue.clear();
        }
    }
}

/// User presence for apps and for usb-bao1x itself.
pub struct FidoPort {
    presence: Presence,
    /// The app waiting for a touch, and its PID and identity.
    presence_wait: Option<(xous::MessageEnvelope, crate::presence::Owner)>,
    /// usb-bao1x itself waits for a touch (an app manager request, `manager.rs`), and its answer.
    self_wait: bool,
    self_answer: Option<Answer>,
    /// By PID: when the app's last wait was approved (a touch, a hold or its window), or it
    /// last sent a keyboard or mouse report that acts (`acting`).
    approved: Vec<(u8, u64)>,
}

/// How long a keyboard or mouse report may act on the computer after the app's last approved
/// touch, or its last such report.
pub const ACTING_MS: u64 = 10_000;

/// The waiter id usb-bao1x uses for its own waits (no app has PID 0).
const SELF_PID: u8 = 0;

impl FidoPort {
    pub fn new() -> Self {
        FidoPort {
            presence: Presence::new(),
            presence_wait: None,
            self_wait: false,
            self_answer: None,
            approved: Vec::new(),
        }
    }

    /// `PresenceWait` from `pid`, whose identity is `identity` (None: not a verified app; no
    /// window covers its waits).
    pub fn presence_wait(
        &mut self,
        msg_opt: &mut Option<xous::MessageEnvelope>,
        pid: u8,
        identity: Option<[u8; 32]>,
        now: u64,
    ) {
        let Some(env) = msg_opt.as_mut() else { return };
        let Some(p) = msg_page(env) else { return };
        let timeout = page::arg(p) as u64;
        let window = if p[page::DATA] & page::WAIT_WINDOW != 0 { identity } else { None };
        let owner = (pid, identity.unwrap_or([0; 32]));
        match self.presence.wait(pid, now, timeout, false, window) {
            Some(a) => {
                self.note(a, pid, now);
                let (c, d) = self.presence_answer(a, owner, now);
                page::write(p, c, Some(&d))
            }
            None => self.presence_wait = msg_opt.take().map(|e| (e, owner)),
        }
    }

    /// The page code and data for `a`, answered to `owner`.
    fn presence_answer(&self, a: Answer, owner: crate::presence::Owner, now: u64) -> (u32, [u8; 64]) {
        let mut d = [0u8; 64];
        d[0] = match a {
            Answer::Held => page::HOW_OPENED,
            Answer::Covered => page::HOW_WINDOW,
            _ => page::HOW_TOUCH,
        };
        let left = self.presence.window_left(owner, now).unwrap_or(0);
        d[4..8].copy_from_slice(&(left.min(u32::MAX as u64) as u32).to_le_bytes());
        (code(a), d)
    }

    /// Development console: as if PROG was pressed (`hold`: as if PB1 was held).
    pub fn simulate_press(&mut self, now: u64, what: Simulated) {
        if what == Simulated::Refuse {
            // as the refuse pad: it also ends keyboard and mouse use (`acting`)
            self.approved.clear();
        }
        if let Some(a) = self.presence.simulate(now, what) {
            self.answer_presence(a, now);
        }
    }

    fn answer_presence(&mut self, a: Answer, now: u64) {
        // any touch of the refuse pad also ends keyboard and mouse use (`acting`)
        if matches!(a, Answer::Locked | Answer::Refused) {
            self.approved.clear();
        }
        if a == Answer::Locked {
            log::info!("presence: refuse pad, touch windows closed");
            return;
        }
        if let Some((env, owner)) = self.presence_wait.take() {
            self.note(a, owner.0, now);
            let (c, d) = self.presence_answer(a, owner, now);
            answer(env, c, Some(&d));
        } else if self.self_wait {
            self.self_wait = false;
            self.self_answer = Some(a);
        }
    }

    /// Notes an approval of `pid`'s wait.
    fn note(&mut self, a: Answer, pid: u8, now: u64) {
        if code(a) == page::OK {
            self.approved.retain(|(p, _)| *p != pid);
            self.approved.push((pid, now));
        }
    }

    /// Whether `owner` may send a keyboard or mouse report that acts on the computer: within
    /// `ACTING_MS` of its last approved wait or of the last such report, or while its window is
    /// open. If so, the time starts again.
    pub fn acting(&mut self, owner: crate::presence::Owner, now: u64) -> bool {
        let recent = self.approved.iter().any(|(p, at)| *p == owner.0 && now.saturating_sub(*at) <= ACTING_MS);
        let ok = recent || self.presence.window_left(owner, now).is_some();
        if ok {
            self.note(Answer::Pressed, owner.0, now);
        }
        ok
    }

    /// Closes every touch window and ends keyboard and mouse use (`tiffin lock`). Returns how
    /// many apps had either.
    pub fn lock(&mut self, now: u64) -> usize {
        let mut pids: Vec<u8> = self.presence.windows(now).iter().map(|(p, _)| *p).collect();
        pids.extend(self.approved.iter().filter(|(_, at)| now.saturating_sub(*at) <= ACTING_MS).map(|(p, _)| *p));
        pids.sort_unstable();
        pids.dedup();
        self.approved.clear();
        self.presence.lock();
        pids.len()
    }

    /// Open touch windows: PID and ms left.
    pub fn windows(&self, now: u64) -> Vec<(u8, u64)> { self.presence.windows(now) }

    /// usb-bao1x waits for a touch (`hold`: a hold) itself, at most `presence::MAX_WAIT_MS`.
    /// `Some`: answered now (a grant, or `Busy`); `None`: `take_self_answer` has it later.
    pub fn presence_wait_self(&mut self, now: u64, hold: bool) -> Option<Answer> {
        let a = self.presence.wait(SELF_PID, now, crate::presence::MAX_WAIT_MS, hold, None);
        self.self_wait = a.is_none();
        a
    }

    /// The answer to usb-bao1x's own wait, once there is one.
    pub fn take_self_answer(&mut self) -> Option<Answer> { self.self_answer.take() }

    /// Called every `presence::TICK_MS` while `active()`. `pin_low` samples PROG, `touch` the
    /// approve pad and `refuse` the refuse pad (all only called while presence needs them);
    /// `resets` counts USB bus resets.
    pub fn tick(
        &mut self,
        now: u64,
        pin_low: impl FnOnce() -> bool,
        touch: impl FnOnce() -> crate::touch::Sample,
        refuse: impl FnOnce() -> crate::touch::Sample,
        resets: u32,
    ) {
        if self.presence.active() {
            // the refuse pad first: a refusal wins over an approval in the same tick
            let r = refuse();
            if r.restarted {
                self.presence.refuse_restarted();
            }
            if let Some(a) = self.presence.refuse_sample(r.touched) {
                self.answer_presence(a, now);
            }
            let t = touch();
            if t.restarted {
                self.presence.touch_restarted();
            }
            if let Some(a) = self.presence.tick(now, pin_low(), t.touched, resets) {
                self.answer_presence(a, now);
            }
        }
    }

    /// Whether ticks are needed.
    pub fn active(&self) -> bool { self.presence.active() }

    /// `pid` is being unloaded: hand back what it waits in.
    pub fn forget(&mut self, pid: u8) {
        self.approved.retain(|(p, _)| *p != pid);
        if self.presence.forget(pid) {
            if let Some((env, _)) = self.presence_wait.take() {
                answer(env, page::DENIED, None);
            }
        }
    }
}

fn code(a: Answer) -> u32 {
    match a {
        Answer::Pressed | Answer::Held | Answer::Covered => page::OK,
        Answer::Refused => page::REFUSED,
        Answer::Timeout => page::TIMEOUT,
        Answer::Busy => page::BUSY,
        // never answered to a waiter
        Answer::Locked => page::DENIED,
    }
}
