//! FIDO HID interface and user presence for Tiffin apps (Tiffin `docs/fido.md`).
//! Security-critical.
//!
//! The FIDO HID interface carries browsers' WebAuthn traffic. One app whose verified manifest
//! grants `fido` holds it: the first that uses it, until it is unloaded or loses its place in
//! the key service's app table (then the next `fido` app may take it). Reports are 64 bytes
//! both ways; CTAPHID framing is the app's business. Report contents are never logged.
//!
//! Apps with `user-presence` wait for a touch of the PB1 pad or a PROG press (`presence.rs`).

use std::collections::VecDeque;

use crate::presence::{Answer, Presence, Simulated};

/// Page of `FidoRecv`, `FidoSend` and `PresenceWait` (lend-mutable), little-endian:
/// code u32 | arg u32 | data[64]. `arg` is the timeout in ms (`FidoRecv`: 0 returns at once,
/// `u32::MAX` waits for ever; `PresenceWait`: at most 30 s).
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
    /// Refused on the device: a double tap (`PresenceWait`).
    pub const REFUSED: u32 = 6;
    pub const DATA: usize = 8;
    pub const LEN: usize = DATA + 64;

    pub fn arg(p: &[u8]) -> u32 { u32::from_le_bytes(p[4..8].try_into().unwrap()) }

    pub fn write(p: &mut [u8], code: u32, data: Option<&[u8; 64]>) {
        p[0..4].copy_from_slice(&code.to_le_bytes());
        if let Some(d) = data {
            p[DATA..LEN].copy_from_slice(d);
        }
    }

    pub fn data(p: &[u8]) -> [u8; 64] { p[DATA..LEN].try_into().unwrap() }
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

pub struct FidoPort {
    holder: Option<u8>,
    /// The holder's receive, with its deadline in ms (`u64::MAX`: none).
    rx_wait: Option<(xous::MessageEnvelope, u64)>,
    rx_queue: VecDeque<[u8; 64]>,
    presence: Presence,
    presence_wait: Option<xous::MessageEnvelope>,
    /// usb-bao1x itself waits for a touch (an app manager request, `manager.rs`), and its answer.
    self_wait: bool,
    self_answer: Option<Answer>,
}

/// The waiter id usb-bao1x uses for its own waits (no app has PID 0).
const SELF_PID: u8 = 0;

impl FidoPort {
    pub fn new() -> Self {
        FidoPort {
            holder: None,
            rx_wait: None,
            rx_queue: VecDeque::new(),
            presence: Presence::new(),
            presence_wait: None,
            self_wait: false,
            self_answer: None,
        }
    }

    /// Whether `pid` holds the FIDO interface, taking it if it is free. `has_fido(p)`: `p` is
    /// still a verified app with `fido`.
    pub fn claim(&mut self, pid: u8, has_fido: impl Fn(u8) -> bool) -> bool {
        match self.holder {
            Some(h) if h == pid => true,
            Some(h) if has_fido(h) => false,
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

    /// `FidoRecv` from the holder: answered now from the queue (or as a timeout), else kept.
    pub fn recv(&mut self, msg_opt: &mut Option<xous::MessageEnvelope>, now: u64) {
        let Some(env) = msg_opt.as_mut() else { return };
        let Some(p) = msg_page(env) else { return };
        if let Some(r) = self.rx_queue.pop_front() {
            return page::write(p, page::OK, Some(&r));
        }
        let timeout = page::arg(p);
        if timeout == 0 {
            return page::write(p, page::TIMEOUT, None);
        }
        if let Some((old, _)) = self.rx_wait.take() {
            answer(old, page::TIMEOUT, None);
        }
        let deadline = if timeout == u32::MAX { u64::MAX } else { now + timeout as u64 };
        self.rx_wait = Some((msg_opt.take().unwrap(), deadline));
    }

    /// A report from the host.
    pub fn incoming(&mut self, report: [u8; 64]) {
        if self.holder.is_none() {
            return;
        }
        if let Some((env, _)) = self.rx_wait.take() {
            return answer(env, page::OK, Some(&report));
        }
        if self.rx_queue.len() == MAX_QUEUE {
            self.rx_queue.pop_front();
        }
        self.rx_queue.push_back(report);
    }

    /// `PresenceWait` from `pid`.
    pub fn presence_wait(&mut self, msg_opt: &mut Option<xous::MessageEnvelope>, pid: u8, now: u64) {
        let Some(env) = msg_opt.as_mut() else { return };
        let Some(p) = msg_page(env) else { return };
        let timeout = page::arg(p) as u64;
        match self.presence.wait(pid, now, timeout, false) {
            Some(a) => page::write(p, code(a), None),
            None => self.presence_wait = msg_opt.take(),
        }
    }

    /// Development console: as if PROG was pressed (`hold`: as if PB1 was held).
    pub fn simulate_press(&mut self, now: u64, what: Simulated) {
        if let Some(a) = self.presence.simulate(now, what) {
            self.answer_presence(a);
        }
    }

    fn answer_presence(&mut self, a: Answer) {
        if let Some(env) = self.presence_wait.take() {
            answer(env, code(a), None);
        } else if self.self_wait {
            self.self_wait = false;
            self.self_answer = Some(a);
        }
    }

    /// usb-bao1x waits for a touch (`hold`: a hold) itself, at most `presence::MAX_WAIT_MS`.
    /// `Some`: answered now (a grant, or `Busy`); `None`: `take_self_answer` has it later.
    pub fn presence_wait_self(&mut self, now: u64, hold: bool) -> Option<Answer> {
        let a = self.presence.wait(SELF_PID, now, crate::presence::MAX_WAIT_MS, hold);
        self.self_wait = a.is_none();
        a
    }

    /// The answer to usb-bao1x's own wait, once there is one.
    pub fn take_self_answer(&mut self) -> Option<Answer> { self.self_answer.take() }

    /// Called every `presence::TICK_MS` while `active()`. `pin_low` samples PROG and `touch`
    /// the touch pad (both only called while presence needs them); `resets` counts USB bus
    /// resets.
    pub fn tick(
        &mut self,
        now: u64,
        pin_low: impl FnOnce() -> bool,
        touch: impl FnOnce() -> crate::touch::Sample,
        resets: u32,
    ) {
        if self.rx_wait.as_ref().map_or(false, |(_, d)| now >= *d) {
            let (env, _) = self.rx_wait.take().unwrap();
            answer(env, page::TIMEOUT, None);
        }
        if self.presence.active() {
            let t = touch();
            if t.restarted {
                self.presence.touch_restarted();
            }
            if let Some(a) = self.presence.tick(now, pin_low(), t.touched, resets) {
                self.answer_presence(a);
            }
        }
    }

    /// Whether ticks are needed.
    pub fn active(&self) -> bool {
        self.rx_wait.as_ref().map_or(false, |(_, d)| *d != u64::MAX) || self.presence.active()
    }

    /// `pid` is being unloaded: hand back what it waits in and free the interface.
    pub fn forget(&mut self, pid: u8) {
        if self.holder == Some(pid) {
            self.holder = None;
            if let Some((env, _)) = self.rx_wait.take() {
                answer(env, page::DENIED, None);
            }
            self.rx_queue.clear();
        }
        if self.presence.forget(pid) {
            if let Some(env) = self.presence_wait.take() {
                answer(env, page::DENIED, None);
            }
        }
    }
}

fn code(a: Answer) -> u32 {
    match a {
        Answer::Pressed => page::OK,
        Answer::Refused => page::REFUSED,
        Answer::Timeout => page::TIMEOUT,
        Answer::Busy => page::BUSY,
    }
}
