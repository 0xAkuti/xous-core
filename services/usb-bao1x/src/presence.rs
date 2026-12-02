//! User presence on the Dabao: a touch of the PB1 pin, or a press of the PROG button (Tiffin
//! `docs/fido.md`). Security-critical.
//!
//! A touch is sensed capacitively and leaves USB alone: it answers the waiting request and
//! nothing more. It counts only after the sensor was seen untouched, so a sensor stuck at
//! "touched" (or calibrated with a finger on it) approves nothing by itself.
//!
//! PROG shares its pin with the USB switch's SE0 control, so a press disconnects USB until the
//! button is released, and the host resets the bus when the device comes back. The request
//! that was waiting is lost with the connection; the host sends it again. So one press counts
//! at most twice: it answers the waiting request (whose reply rarely reaches the host), and if
//! the bus was reset after it, it approves one more request within `GRANT_MS` of that reset.
//! A press while nothing waits approves nothing; a press without a bus reset leaves no grant.
//!
//! **A tap approves, a double tap refuses.** A touch of PB1 answers when it is let go and no
//! second touch follows within `DOUBLE_MS` (or at once once it has lasted `LONG_TAP_MS`: that
//! can't be a double tap). Two taps refuse the request at once, so the owner can say no instead
//! of letting it time out: a site's passkey request, a TOTP code, an age decryption, an SSH
//! signature. The touch sensor runs on a BIO core (`bao1x-hal-service`); the gestures are
//! decoded here from its samples. PROG presses only approve.
//!
//! **A hold** is what the most important approvals need (pairing a computer, erasing the device,
//! restoring a backup): PB1 touched for `HOLD_MS` without letting go. A quick tap for a code
//! can't approve one by mistake (the device has no screen to say what a touch is for), PROG
//! doesn't count (it disconnects USB), and neither does a grant left by an earlier press.
//!
//! **The refuse pad** (PC1, on the other side of the board): a touch refuses the waiting
//! request at once, a wait for a hold included; while nothing waits it closes the open windows,
//! as `tiffin lock` does. It never approves anything. Like PB1 it must be seen untouched before
//! a touch counts, and one touch counts once. A double tap of PB1 still refuses too.
//!
//! **A window** (Tiffin `docs/touch.md`): an app may mark a wait as one a window can cover
//! (age decryptions, SSH signatures; never a security-key sign-in). For such a wait a tap still
//! approves this one use, and a hold (`HOLD_MS`) approves it and opens a window of `WINDOW_MS`:
//! the same app (same PID and identity) is answered at once until then. A window ends when it
//! runs out, when its app ends, on `lock` (`tiffin lock`), and on a double tap while nothing
//! waits. PROG presses and their grants approve one use only.
//!
//! Pure logic: the caller samples the pin and the sensor and counts bus resets.

/// How often the pin is sampled while someone waits (and while a press is being followed).
pub const TICK_MS: u64 = 20;
/// The one approval a press leaves behind lasts this long after the bus reset.
pub const GRANT_MS: u64 = 10_000;
/// A simulated press (development console) approves the next request within this time.
pub const SIMULATED_MS: u64 = 30_000;
/// Simulated presses that can wait for requests at once.
const MAX_SIM_GRANTS: u8 = 4;
/// Longest single wait; apps wait again for longer.
pub const MAX_WAIT_MS: u64 = 30_000;
/// After a press, how long the bus reset may take to come (button held, then re-enumeration).
const RESET_WINDOW_MS: u64 = 15_000;
/// Samples the pin must read low in a row (debounce).
const PRESS_SAMPLES: u8 = 2;
/// Touch sensor samples that must read touched in a row.
const TOUCH_SAMPLES: u8 = 2;
/// How long a hold keeps PB1 touched.
pub const HOLD_MS: u64 = 2_000;
/// A second touch this soon after a tap is let go makes a double tap (refuse).
pub const DOUBLE_MS: u64 = 350;
/// A touch this long approves without waiting to be let go (not for a wait a window may
/// cover: there a touch approves when let go, or opens a window once held for `HOLD_MS`).
pub const LONG_TAP_MS: u64 = 600;
/// How long a window opened by a hold lasts.
pub const WINDOW_MS: u64 = 5 * 60_000;
/// Windows open at once (one per running app at most).
const MAX_WINDOWS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Pressed,
    /// Approved by a hold, which opened a window (a wait a window may cover).
    Held,
    /// Approved by the app's open window, without a touch.
    Covered,
    /// Refused on the device (a double tap).
    Refused,
    Timeout,
    /// Another app is waiting.
    Busy,
    /// A double tap while nothing waited closed the open windows (no waiter gets this).
    Locked,
}

/// A wait's owner: PID and identity (the key a window belongs to).
pub type Owner = (u8, [u8; 32]);

/// The one waiting.
#[derive(Clone, Copy)]
struct Waiter {
    pid: u8,
    deadline: u64,
    /// Needs a hold (manager approvals).
    hold: bool,
    /// A window may cover it: a hold opens one for this owner.
    window: Option<[u8; 32]>,
}

pub struct Presence {
    waiter: Option<Waiter>,
    /// Open windows: owner and until when.
    windows: Vec<(Owner, u64)>,
    /// A touch began while nothing waited and a window was open (a double tap there locks).
    idle_tapping: bool,
    /// That touch was let go: a second one before this time locks.
    idle_tap: Option<u64>,
    /// A simulated hold opens a window for the next wait a window may cover, until then.
    sim_hold_until: Option<u64>,
    low: u8,
    /// This hold of the button already answered a waiter (apps wait in short slices, so a
    /// press may begin between two waits: it counts for the next one, once).
    used: bool,
    /// A press that answered a waiter: (time, bus resets then).
    press: Option<(u64, u32)>,
    grant_until: Option<u64>,
    touch_on: u8,
    /// This touch already answered a waiter, or the sensor hasn't been seen untouched yet.
    touch_used: bool,
    /// When the current touch began (for a hold).
    touch_since: Option<u64>,
    /// The current touch began while someone waited: a tap, a long touch or a hold in progress.
    tapping: bool,
    /// A tap was let go: it approves at this time unless a second touch comes first.
    first_tap: Option<u64>,
    /// A simulated double tap refuses the next request until then (development console).
    refuse_until: Option<u64>,
    /// Simulated presses not yet used, and until when they count (development console).
    sim_grants: (u8, u64),
    /// Refuse pad samples read touched in a row.
    refuse_on: u8,
    /// This touch of the refuse pad already counted, or the pad hasn't been seen untouched yet.
    refuse_used: bool,
}

/// What the development console simulates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Simulated {
    /// PROG pressed (approves).
    Press,
    /// PB1 held (approves, also a wait for a hold).
    Hold,
    /// A double tap (refuses).
    DoubleTap,
}

impl Presence {
    pub const fn new() -> Self {
        Presence {
            waiter: None,
            windows: Vec::new(),
            idle_tapping: false,
            idle_tap: None,
            sim_hold_until: None,
            low: 0,
            used: false,
            press: None,
            grant_until: None,
            touch_on: 0,
            touch_used: true,
            touch_since: None,
            tapping: false,
            first_tap: None,
            refuse_until: None,
            sim_grants: (0, 0),
            refuse_on: 0,
            refuse_used: true,
        }
    }

    /// `pid` asks for a press (`hold`: a hold) within `timeout_ms`. `window`: its identity, if
    /// a window may cover this wait (never with `hold`). `Some`: answered now; `None`: it waits
    /// (answered by `tick` or `forget`).
    pub fn wait(
        &mut self,
        pid: u8,
        now: u64,
        timeout_ms: u64,
        hold: bool,
        window: Option<[u8; 32]>,
    ) -> Option<Answer> {
        let window = if hold { None } else { window };
        if let Some(key) = window {
            if self.window_left((pid, key), now).is_some() {
                return Some(Answer::Covered);
            }
        }
        if self.waiter.is_some() {
            return Some(Answer::Busy);
        }
        if let Some(until) = self.refuse_until.take() {
            if now <= until {
                return Some(Answer::Refused);
            }
        }
        // a simulated hold sent before the request (the bridge runs one command at a time, so
        // it can't arrive during the wait): the next manager hold, or a window
        if hold || window.is_some() {
            if let Some(until) = self.sim_hold_until.take() {
                if now <= until {
                    if let Some(key) = window {
                        self.open((pid, key), now);
                    }
                    return Some(Answer::Held);
                }
            }
        }
        if !hold && self.sim_grants.0 > 0 {
            if now <= self.sim_grants.1 {
                self.sim_grants.0 -= 1;
                return Some(Answer::Pressed);
            }
            self.sim_grants = (0, 0);
        }
        if !hold {
            if let Some(until) = self.grant_until.take() {
                if now <= until {
                    return Some(Answer::Pressed);
                }
            }
        }
        self.waiter = Some(Waiter { pid, deadline: now + timeout_ms.min(MAX_WAIT_MS), hold, window });
        // a tap meant for an earlier request doesn't count for this one
        self.first_tap = None;
        None
    }

    fn waits_for_hold(&self) -> bool { self.waiter.map_or(false, |w| w.hold) }

    fn open(&mut self, owner: Owner, now: u64) {
        self.windows.retain(|(o, _)| *o != owner);
        if self.windows.len() == MAX_WINDOWS {
            self.windows.remove(0);
        }
        self.windows.push((owner, now + WINDOW_MS));
    }

    /// The waiter was approved by a touch: a hold of a wait a window may cover opens one.
    fn approve(&mut self, held: bool, now: u64) -> Option<Answer> {
        let w = self.waiter.take()?;
        match (held, w.window) {
            (true, Some(key)) => {
                self.open((w.pid, key), now);
                Some(Answer::Held)
            }
            _ => Some(Answer::Pressed),
        }
    }

    /// Time left in `owner`'s window, if one is open.
    pub fn window_left(&self, owner: Owner, now: u64) -> Option<u64> {
        self.windows.iter().find(|(o, u)| *o == owner && now < *u).map(|(_, u)| u - now)
    }

    /// Open windows: PID and time left.
    pub fn windows(&self, now: u64) -> Vec<(u8, u64)> {
        self.windows.iter().filter(|(_, u)| now < *u).map(|((p, _), u)| (*p, u - now)).collect()
    }

    /// Closes every window (`tiffin lock`). Returns how many were open.
    pub fn lock(&mut self) -> usize {
        let n = self.windows.len();
        self.windows.clear();
        self.idle_tap = None;
        self.idle_tapping = false;
        n
    }

    /// One pin sample (`pin_low`: PROG pressed), a touch sensor sample if one was taken
    /// (`touched`), and the bus reset count. Returns the answer for the waiting app, if it has
    /// one now.
    pub fn tick(&mut self, now: u64, pin_low: bool, touched: Option<bool>, resets: u32) -> Option<Answer> {
        self.low = if pin_low { self.low.saturating_add(1) } else { 0 };
        if self.low == 0 {
            self.used = false;
        }
        let mut answer = None;
        if let Some(t) = touched {
            self.touch_on = if t { self.touch_on.saturating_add(1) } else { 0 };
            if !t {
                if self.tapping {
                    // a touch for the waiter ended before it approved: a tap, unless a
                    // second one follows (for a hold it approves nothing, but may start a
                    // double tap)
                    self.tapping = false;
                    self.first_tap = Some(now + DOUBLE_MS);
                }
                if self.idle_tapping {
                    self.idle_tapping = false;
                    self.idle_tap = Some(now + DOUBLE_MS);
                }
                self.touch_used = false;
                self.touch_since = None;
            }
            if self.touch_on >= TOUCH_SAMPLES && !self.touch_used {
                let since = *self.touch_since.get_or_insert(now);
                if self.waiter.is_some() && !self.tapping {
                    if self.first_tap.take().is_some() {
                        self.waiter = None;
                        self.touch_used = true;
                        answer = Some(Answer::Refused);
                    } else {
                        self.tapping = true;
                    }
                } else if self.waiter.is_none() && !self.idle_tapping && !self.windows.is_empty() {
                    if self.idle_tap.take().is_some() {
                        // a double tap while nothing waits: close the windows
                        self.lock();
                        self.touch_used = true;
                        answer = Some(Answer::Locked);
                    } else {
                        self.idle_tapping = true;
                    }
                }
                if self.tapping {
                    let window = self.waiter.map_or(false, |w| w.window.is_some());
                    let need = if self.waits_for_hold() || window { HOLD_MS } else { LONG_TAP_MS };
                    if now >= since + need && self.waiter.is_some() {
                        self.tapping = false;
                        self.touch_used = true;
                        answer = self.approve(true, now);
                    }
                }
            }
        }
        if self.idle_tap.map_or(false, |u| now >= u) {
            self.idle_tap = None;
        }
        // a tap no second one followed
        if let Some(until) = self.first_tap {
            if now >= until {
                self.first_tap = None;
                if !self.waits_for_hold() && self.waiter.is_some() {
                    answer = self.approve(false, now);
                }
            }
        }
        if self.low >= PRESS_SAMPLES && !self.used && !self.waits_for_hold() {
            if self.waiter.take().is_some() {
                self.used = true;
                self.press = Some((now, resets));
                answer = Some(Answer::Pressed);
            }
        }
        if let Some((at, r)) = self.press {
            if resets != r {
                self.grant_until = Some(now + GRANT_MS);
                self.press = None;
            } else if !pin_low && now > at + RESET_WINDOW_MS {
                self.press = None;
            }
        }
        if let Some(w) = self.waiter {
            if now >= w.deadline {
                self.waiter = None;
                answer = Some(Answer::Timeout);
            }
        }
        self.windows.retain(|(_, u)| now < *u);
        answer
    }

    /// Development console: the waiting app is answered as if PROG was pressed (`Hold`: as if
    /// PB1 was held; `DoubleTap`: refused), or else a press approves (a double tap refuses) the
    /// next request within `SIMULATED_MS`: the bridge can't send one while a request waits. A
    /// simulated press doesn't answer a wait for a hold. A hold while nothing waits answers the
    /// next wait for a hold (pair, reset, restore) or opens a window at the next wait a window
    /// may cover, whichever comes first within `SIMULATED_MS`, and approves nothing else; a
    /// double tap while nothing waits also closes the windows, as a real one does.
    pub fn simulate(&mut self, now: u64, what: Simulated) -> Option<Answer> {
        if self.waiter.is_some() {
            match what {
                Simulated::DoubleTap => {
                    self.waiter = None;
                    return Some(Answer::Refused);
                }
                Simulated::Hold => {
                    // the latest simulated answer counts: an earlier hold for later is spent
                    self.sim_hold_until = None;
                    return self.approve(true, now);
                }
                Simulated::Press if !self.waits_for_hold() => {
                    self.waiter = None;
                    return Some(Answer::Pressed);
                }
                Simulated::Press => {}
            }
        }
        // the latest simulated answer counts
        match what {
            Simulated::Press => {
                // presses add up (a few), each for one request
                self.sim_grants = ((self.sim_grants.0 + 1).min(MAX_SIM_GRANTS), now + SIMULATED_MS);
                self.refuse_until = None;
                self.sim_hold_until = None;
            }
            Simulated::DoubleTap => {
                self.refuse_until = Some(now + SIMULATED_MS);
                self.sim_grants = (0, 0);
                self.sim_hold_until = None;
                self.lock();
            }
            Simulated::Hold => {
                self.sim_hold_until = Some(now + SIMULATED_MS);
                self.refuse_until = None;
            }
        }
        None
    }

    /// A refuse pad sample, if one was taken this tick (call before `tick`, so that a refusal
    /// wins over an approval in the same tick). Returns `Refused` for the waiting app, or
    /// `Locked` if it closed the windows while nothing waited.
    pub fn refuse_sample(&mut self, touched: Option<bool>) -> Option<Answer> {
        let t = touched?;
        self.refuse_on = if t { self.refuse_on.saturating_add(1) } else { 0 };
        if !t {
            self.refuse_used = false;
            return None;
        }
        if self.refuse_on < TOUCH_SAMPLES || self.refuse_used {
            return None;
        }
        self.refuse_used = true;
        if self.waiter.take().is_some() {
            // a PB1 tap in progress was for this request
            self.tapping = false;
            self.first_tap = None;
            return Some(Answer::Refused);
        }
        if !self.windows.is_empty() {
            self.lock();
            return Some(Answer::Locked);
        }
        None
    }

    /// The refuse pad's sensor was (re)started: it must be seen untouched before a touch counts.
    pub fn refuse_restarted(&mut self) {
        self.refuse_on = 0;
        self.refuse_used = true;
    }

    /// Ends `pid`'s wait and closes its windows (it is being unloaded). True if it was waiting.
    pub fn forget(&mut self, pid: u8) -> bool {
        self.windows.retain(|((p, _), _)| *p != pid);
        if self.waiter.map_or(false, |w| w.pid == pid) {
            self.waiter = None;
            return true;
        }
        false
    }

    pub fn waiting(&self) -> bool { self.waiter.is_some() }

    /// Whether `tick` must keep being called.
    pub fn active(&self) -> bool {
        self.waiter.is_some()
            || self.press.is_some()
            || self.low > 0
            || self.touch_on > 0
            || self.first_tap.is_some()
            || !self.windows.is_empty()
            || self.idle_tap.is_some()
            || self.refuse_on > 0
    }

    /// The sensor was (re)started: it must be seen untouched before a touch counts.
    pub fn touch_restarted(&mut self) {
        self.touch_on = 0;
        self.touch_used = true;
        self.tapping = false;
        self.first_tap = None;
        self.idle_tapping = false;
        self.idle_tap = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(p: &mut Presence, t: &mut u64, resets: u32) -> Vec<Answer> {
        let mut out = vec![];
        for _ in 0..5 {
            *t += TICK_MS;
            out.extend(p.tick(*t, true, None, resets));
        }
        out
    }

    #[test]
    fn press_answers_the_waiter_and_a_reset_leaves_one_grant() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert_eq!(p.wait(5, t, 30_000, false, None), None);
        assert_eq!(press(&mut p, &mut t, 7), vec![Answer::Pressed]);
        // released, then the host resets the bus
        t += 500;
        assert_eq!(p.tick(t, false, None, 8), None);
        assert_eq!(p.wait(5, t + 1000, 30_000, false, None), Some(Answer::Pressed));
        // only one
        assert_eq!(p.wait(5, t + 2000, 30_000, false, None), None);
    }

    #[test]
    fn no_reset_no_grant() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false, None);
        assert_eq!(press(&mut p, &mut t, 7), vec![Answer::Pressed]);
        for _ in 0..1000 {
            t += TICK_MS;
            p.tick(t, false, None, 7);
        }
        assert!(!p.active());
        assert_eq!(p.wait(5, t, 30_000, false, None), None);
    }

    #[test]
    fn press_without_a_waiter_approves_nothing() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert!(press(&mut p, &mut t, 7).is_empty());
        t += 100;
        p.tick(t, false, None, 8);
        assert_eq!(p.wait(5, t, 30_000, false, None), None);
    }

    #[test]
    fn grant_expires() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false, None);
        press(&mut p, &mut t, 1);
        t += 100;
        p.tick(t, false, None, 2);
        assert_eq!(p.wait(5, t + GRANT_MS + 1, 30_000, false, None), None);
    }

    #[test]
    fn timeout_busy_and_forget() {
        let mut p = Presence::new();
        assert_eq!(p.wait(5, 0, 1000, false, None), None);
        assert_eq!(p.wait(6, 10, 1000, false, None), Some(Answer::Busy));
        assert_eq!(p.tick(999, false, None, 0), None);
        assert_eq!(p.tick(1000, false, None, 0), Some(Answer::Timeout));
        p.wait(5, 2000, 1000, false, None);
        assert!(!p.forget(6));
        assert!(p.forget(5));
        assert!(!p.waiting());
    }

    #[test]
    fn simulate() {
        let mut p = Presence::new();
        p.wait(5, 0, 1000, false, None);
        assert_eq!(p.simulate(10, Simulated::Press), Some(Answer::Pressed));
        assert_eq!(p.simulate(20, Simulated::Press), None);
        assert_eq!(p.simulate(25, Simulated::Press), None);
        // two presses, two requests
        assert_eq!(p.wait(5, 30, 1000, false, None), Some(Answer::Pressed));
        assert_eq!(p.wait(5, 20 + SIMULATED_MS, 1000, false, None), Some(Answer::Pressed));
        assert_eq!(p.wait(5, 40 + SIMULATED_MS, 1000, false, None), None);
    }

    #[test]
    fn a_hold_that_begins_between_waits_counts_once() {
        let mut p = Presence::new();
        p.wait(5, 0, 100, false, None);
        assert_eq!(p.tick(80, false, None, 0), None);
        assert_eq!(p.tick(100, true, None, 0), Some(Answer::Timeout));
        // held into the next wait
        assert_eq!(p.wait(5, 105, 100, false, None), None);
        assert_eq!(p.tick(120, true, None, 0), Some(Answer::Pressed));
        // still held: the next wait isn't answered by the same hold
        assert_eq!(p.wait(5, 130, 100, false, None), None);
        assert_eq!(p.tick(140, true, None, 0), None);
        assert_eq!(p.tick(160, false, None, 0), None);
        assert_eq!(p.tick(180, true, None, 0), None);
        assert_eq!(p.tick(200, true, None, 0), Some(Answer::Pressed));
    }

    fn touch(p: &mut Presence, t: &mut u64, on: bool, n: usize) -> Vec<Answer> {
        let mut out = vec![];
        for _ in 0..n {
            *t += 3 * TICK_MS;
            out.extend(p.tick(*t, false, Some(on), 0));
        }
        out
    }

    /// Ticks of `touch` (60 ms each) after a tap is let go before it approves.
    const AFTER_TAP: usize = (DOUBLE_MS / (3 * TICK_MS)) as usize + 2;

    #[test]
    fn a_tap_answers_the_waiter_when_let_go_and_leaves_no_grant() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert!(touch(&mut p, &mut t, false, 2).is_empty());
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 3).is_empty(), "not while touched: it may be a double tap");
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
        assert_eq!(p.wait(5, t, 30_000, false, None), None);
        assert!(p.waiting());
    }

    #[test]
    fn a_double_tap_refuses() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 2);
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 2).is_empty());
        assert!(touch(&mut p, &mut t, false, 2).is_empty());
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Refused]);
        assert!(!p.waiting());
        // the second tap is spent; a later tap is for the next request
        assert!(touch(&mut p, &mut t, false, AFTER_TAP).is_empty());
        p.wait(5, t, 30_000, false, None);
        touch(&mut p, &mut t, true, 2);
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
    }

    #[test]
    fn a_long_touch_approves_without_being_let_go() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false, None);
        let n = (LONG_TAP_MS / (3 * TICK_MS)) as usize + 2;
        assert_eq!(touch(&mut p, &mut t, true, n), vec![Answer::Pressed]);
        // still touched: it counts once, for this request only
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 20).is_empty());
        touch(&mut p, &mut t, false, AFTER_TAP);
        touch(&mut p, &mut t, true, 2);
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
    }

    #[test]
    fn a_tap_for_an_earlier_request_does_not_refuse_the_next() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 1);
        p.wait(5, t, 150, false, None);
        // touched while it waits; it times out before the tap is let go
        let mut got = touch(&mut p, &mut t, true, 2);
        got.extend(touch(&mut p, &mut t, false, 1));
        assert_eq!(got, vec![Answer::Timeout]);
        // the next request: a tap now is a first tap, not the second of a double tap
        p.wait(5, t, 30_000, false, None);
        touch(&mut p, &mut t, true, 2);
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
    }

    #[test]
    fn a_sensor_never_seen_untouched_approves_nothing() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 50).is_empty());
        // restarted (recalibrated) while touched: the same
        p.touch_restarted();
        assert!(touch(&mut p, &mut t, true, 50).is_empty());
        assert!(p.waiting());
    }

    #[test]
    fn a_touch_between_waits_counts_for_the_next_and_a_blip_does_not() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 1);
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        assert!(touch(&mut p, &mut t, false, AFTER_TAP).is_empty());
        assert!(p.waiting());
    }

    #[test]
    fn a_bounce_is_not_a_press() {
        let mut p = Presence::new();
        p.wait(5, 0, 30_000, false, None);
        assert_eq!(p.tick(20, true, None, 0), None);
        assert_eq!(p.tick(40, false, None, 0), None);
        assert!(p.waiting());
    }

    #[test]
    fn a_hold_needs_two_seconds_of_touch() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2); // seen untouched
        assert_eq!(p.wait(5, t, 30_000, true, None), None);
        // a tap is not a hold (and alone refuses nothing)
        assert!(touch(&mut p, &mut t, true, 20).is_empty());
        assert!(touch(&mut p, &mut t, false, AFTER_TAP).is_empty());
        // held: answered once HOLD_MS have passed since the touch began
        let n = (HOLD_MS / TICK_MS) as usize + 2;
        let got = touch(&mut p, &mut t, true, n);
        assert_eq!(got, [Answer::Pressed]);
        assert!(!p.waiting());
    }

    #[test]
    fn a_double_tap_refuses_a_hold_too() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2);
        p.wait(5, t, 30_000, true, None);
        touch(&mut p, &mut t, true, 2);
        touch(&mut p, &mut t, false, 2);
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Refused]);
        // nothing waits: it refuses the next request (the bridge can't send it during one)
        assert_eq!(p.simulate(t, Simulated::DoubleTap), None);
        assert_eq!(p.wait(5, t + 10, 30_000, true, None), Some(Answer::Refused));
        assert_eq!(p.wait(5, t + 20, 30_000, true, None), None, "once");
    }

    #[test]
    fn prog_grants_and_simulated_presses_dont_answer_a_hold() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        // a grant from a simulated press is for taps only
        assert_eq!(p.simulate(t, Simulated::Press), None);
        assert_eq!(p.wait(5, t, 30_000, true, None), None);
        assert_eq!(p.simulate(t, Simulated::Press), None, "a simulated press doesn't answer a hold");
        assert!(p.waiting());
        // PROG doesn't count either
        for _ in 0..5 {
            t += TICK_MS;
            assert_eq!(p.tick(t, true, None, 0), None);
        }
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Pressed));
        // the two simulated presses are still there, one each for a tap
        assert_eq!(p.wait(6, t, 1000, false, None), Some(Answer::Pressed));
        assert_eq!(p.wait(6, t, 1000, false, None), Some(Answer::Pressed));
        // a simulated hold answers a tap too, and leaves no grant
        assert_eq!(p.simulate(t, Simulated::Hold), None);
        assert_eq!(p.wait(6, t, 1000, false, None), None);
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Pressed));
        // a simulated double tap refuses whatever waits
        p.wait(6, t, 1000, true, None);
        assert_eq!(p.simulate(t, Simulated::DoubleTap), Some(Answer::Refused));
    }

    const ID: [u8; 32] = [7; 32];

    #[test]
    fn a_hold_opens_a_window_for_that_app_only() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2);
        assert_eq!(p.wait(5, t, 30_000, false, Some(ID)), None);
        // past LONG_TAP_MS it doesn't approve yet: it may become a hold
        let long = (LONG_TAP_MS / (3 * TICK_MS)) as usize + 2;
        assert!(touch(&mut p, &mut t, true, long).is_empty());
        let rest = ((HOLD_MS - LONG_TAP_MS) / (3 * TICK_MS)) as usize + 2;
        assert_eq!(touch(&mut p, &mut t, true, rest), vec![Answer::Held]);
        touch(&mut p, &mut t, false, AFTER_TAP);
        // the same app: answered at once, again and again
        assert_eq!(p.wait(5, t, 30_000, false, Some(ID)), Some(Answer::Covered));
        assert_eq!(p.wait(5, t + 1000, 30_000, false, Some(ID)), Some(Answer::Covered));
        assert!(p.window_left((5, ID), t).unwrap() > WINDOW_MS - 10_000);
        assert_eq!(p.windows(t).len(), 1);
        // not for a wait the app didn't mark, another PID, or another identity
        assert_eq!(p.wait(5, t, 30_000, false, None), None);
        p.forget(6);
        assert!(p.waiting());
        p.waiter = None;
        assert_eq!(p.wait(6, t, 30_000, false, Some(ID)), None);
        p.waiter = None;
        assert_eq!(p.wait(5, t, 30_000, false, Some([8; 32])), None);
        p.waiter = None;
        // nor a manager hold
        assert_eq!(p.wait(5, t, 30_000, true, Some(ID)), None);
        p.waiter = None;
        // it runs out
        t += WINDOW_MS;
        p.tick(t, false, Some(false), 0);
        assert!(p.windows(t).is_empty());
        assert_eq!(p.wait(5, t, 30_000, false, Some(ID)), None);
    }

    #[test]
    fn a_tap_on_a_window_wait_approves_once_when_let_go() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2);
        p.wait(5, t, 30_000, false, Some(ID));
        // a long tap, let go before a hold
        let n = (LONG_TAP_MS / (3 * TICK_MS)) as usize + 4;
        assert!(touch(&mut p, &mut t, true, n).is_empty());
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
        assert!(p.windows(t).is_empty());
        assert_eq!(p.wait(5, t, 30_000, false, Some(ID)), None);
        // a double tap still refuses
        touch(&mut p, &mut t, true, 2);
        touch(&mut p, &mut t, false, 2);
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Refused]);
        assert!(p.windows(t).is_empty());
    }

    #[test]
    fn prog_approves_a_window_wait_once() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false, Some(ID));
        assert_eq!(press(&mut p, &mut t, 1), vec![Answer::Pressed]);
        assert!(p.windows(t).is_empty());
    }

    #[test]
    fn a_double_tap_while_nothing_waits_locks() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2);
        p.wait(5, t, 30_000, false, Some(ID));
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Held));
        assert!(p.active(), "ticks go on while a window is open, to see a double tap");
        // one tap while nothing waits does nothing
        touch(&mut p, &mut t, true, 2);
        assert!(touch(&mut p, &mut t, false, AFTER_TAP).is_empty());
        assert_eq!(p.windows(t).len(), 1);
        // two lock
        touch(&mut p, &mut t, true, 2);
        touch(&mut p, &mut t, false, 2);
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Locked]);
        assert!(p.windows(t).is_empty());
        touch(&mut p, &mut t, false, AFTER_TAP);
        assert!(!p.active());
        assert_eq!(p.wait(5, t, 30_000, false, Some(ID)), None);
    }

    /// Refuse pad samples, 60 ms apart.
    fn refuse(p: &mut Presence, t: &mut u64, on: bool, n: usize) -> Vec<Answer> {
        let mut out = vec![];
        for _ in 0..n {
            *t += 3 * TICK_MS;
            out.extend(p.refuse_sample(Some(on)));
            out.extend(p.tick(*t, false, Some(false), 0));
        }
        out
    }

    #[test]
    fn the_refuse_pad_refuses_at_once_and_never_approves() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 2);
        // never seen untouched: nothing
        p.wait(5, t, 30_000, false, None);
        assert!(refuse(&mut p, &mut t, true, 4).is_empty());
        assert!(p.waiting());
        refuse(&mut p, &mut t, false, 1);
        assert_eq!(refuse(&mut p, &mut t, true, 2), vec![Answer::Refused]);
        assert!(!p.waiting());
        // one touch counts once: kept on, it doesn't refuse the next request
        p.wait(5, t, 30_000, false, None);
        assert!(refuse(&mut p, &mut t, true, 5).is_empty());
        assert!(p.waiting());
        // a wait for a hold is refused too
        p.waiter = None;
        refuse(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, true, None);
        assert_eq!(refuse(&mut p, &mut t, true, 2), vec![Answer::Refused]);
        // a blip (one sample) is nothing
        refuse(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false, None);
        assert!(refuse(&mut p, &mut t, true, 1).is_empty());
        assert!(refuse(&mut p, &mut t, false, 2).is_empty());
        assert!(p.waiting());
    }

    #[test]
    fn the_refuse_pad_wins_over_a_tap_and_locks_while_nothing_waits() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 2);
        refuse(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false, None);
        // PB1 tapped, then the refuse pad touched before the tap approves
        touch(&mut p, &mut t, true, 2);
        t += 3 * TICK_MS;
        assert_eq!(p.tick(t, false, Some(false), 0), None);
        t += 3 * TICK_MS;
        assert_eq!(p.refuse_sample(Some(true)), None);
        assert_eq!(p.tick(t, false, Some(false), 0), None);
        t += 3 * TICK_MS;
        assert_eq!(p.refuse_sample(Some(true)), Some(Answer::Refused));
        assert!(touch(&mut p, &mut t, false, AFTER_TAP).is_empty(), "the tap approves nothing later");
        // while nothing waits, it closes the windows
        p.refuse_sample(Some(false));
        p.wait(5, t, 30_000, false, Some(ID));
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Held));
        assert_eq!(refuse(&mut p, &mut t, true, 2), vec![Answer::Locked]);
        assert!(p.windows(t).is_empty());
        // restarted, it must be seen untouched again
        p.refuse_restarted();
        p.wait(5, t, 30_000, false, None);
        assert!(refuse(&mut p, &mut t, true, 3).is_empty());
    }

    #[test]
    fn lock_forget_and_simulated_windows() {
        let mut p = Presence::new();
        // a simulated hold while nothing waits opens a window at the next marked wait only
        assert_eq!(p.simulate(0, Simulated::Hold), None);
        assert_eq!(p.wait(5, 10, 1000, false, None), None, "not an unmarked wait");
        p.waiter = None;
        assert_eq!(p.wait(5, 30, 1000, false, Some(ID)), Some(Answer::Held));
        assert_eq!(p.wait(5, 40, 1000, false, Some(ID)), Some(Answer::Covered));
        assert_eq!(p.lock(), 1);
        assert_eq!(p.wait(5, 50, 1000, false, Some(ID)), None);
        p.waiter = None;
        // the app ends: its window goes
        p.simulate(60, Simulated::Hold);
        p.wait(5, 70, 1000, false, Some(ID));
        assert!(!p.forget(5));
        assert_eq!(p.wait(5, 80, 1000, false, Some(ID)), None);
        p.waiter = None;
        // a simulated double tap closes windows too
        p.simulate(90, Simulated::Hold);
        p.wait(5, 100, 1000, false, Some(ID));
        p.simulate(110, Simulated::DoubleTap);
        assert!(p.windows(110).is_empty());
        // or answers the next manager hold (pair, reset, restore), sent before it as the bridge does
        p.refuse_until = None;
        p.simulate(150, Simulated::Hold);
        assert_eq!(p.wait(5, 160, 1000, false, None), None, "not an unmarked wait");
        p.waiter = None;
        assert_eq!(p.wait(5, 170, 1000, true, None), Some(Answer::Held));
        assert_eq!(p.wait(5, 180, 1000, true, None), None, "once");
        p.waiter = None;
        // it times out after SIMULATED_MS
        p.simulate(200, Simulated::Hold);
        assert_eq!(p.wait(5, 201 + SIMULATED_MS, 1000, false, Some(ID)), None);
    }
}
