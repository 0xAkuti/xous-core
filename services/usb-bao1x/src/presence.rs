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
/// A touch this long approves without waiting to be let go.
pub const LONG_TAP_MS: u64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Pressed,
    /// Refused on the device (a double tap).
    Refused,
    Timeout,
    /// Another app is waiting.
    Busy,
}

pub struct Presence {
    /// (pid, deadline, needs a hold) of the one waiting.
    waiter: Option<(u8, u64, bool)>,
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
        }
    }

    /// `pid` asks for a press (`hold`: a hold) within `timeout_ms`. `Some`: answered now;
    /// `None`: it waits (answered by `tick` or `forget`).
    pub fn wait(&mut self, pid: u8, now: u64, timeout_ms: u64, hold: bool) -> Option<Answer> {
        if self.waiter.is_some() {
            return Some(Answer::Busy);
        }
        if let Some(until) = self.refuse_until.take() {
            if now <= until {
                return Some(Answer::Refused);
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
        self.waiter = Some((pid, now + timeout_ms.min(MAX_WAIT_MS), hold));
        // a tap meant for an earlier request doesn't count for this one
        self.first_tap = None;
        None
    }

    fn waits_for_hold(&self) -> bool { self.waiter.map_or(false, |(_, _, h)| h) }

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
                }
                if self.tapping {
                    let need = if self.waits_for_hold() { HOLD_MS } else { LONG_TAP_MS };
                    if now >= since + need && self.waiter.take().is_some() {
                        self.tapping = false;
                        self.touch_used = true;
                        answer = Some(Answer::Pressed);
                    }
                }
            }
        }
        // a tap no second one followed
        if let Some(until) = self.first_tap {
            if now >= until {
                self.first_tap = None;
                if !self.waits_for_hold() && self.waiter.take().is_some() {
                    answer = Some(Answer::Pressed);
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
        if let Some((_, deadline, _)) = self.waiter {
            if now >= deadline {
                self.waiter = None;
                answer = Some(Answer::Timeout);
            }
        }
        answer
    }

    /// Development console: the waiting app is answered as if PROG was pressed (`Hold`: as if
    /// PB1 was held; `DoubleTap`: refused), or else a press approves (a double tap refuses) the
    /// next request within `SIMULATED_MS`: the bridge can't send one while a request waits. A
    /// simulated press doesn't answer a wait for a hold, and a hold leaves no grant.
    pub fn simulate(&mut self, now: u64, what: Simulated) -> Option<Answer> {
        if self.waiter.is_some() {
            match what {
                Simulated::DoubleTap => {
                    self.waiter = None;
                    return Some(Answer::Refused);
                }
                Simulated::Hold => {
                    self.waiter = None;
                    return Some(Answer::Pressed);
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
            }
            Simulated::DoubleTap => {
                self.refuse_until = Some(now + SIMULATED_MS);
                self.sim_grants = (0, 0);
            }
            Simulated::Hold => {}
        }
        None
    }

    /// Ends `pid`'s wait (it is being unloaded). True if it was waiting.
    pub fn forget(&mut self, pid: u8) -> bool {
        if self.waiter.map_or(false, |(p, _, _)| p == pid) {
            self.waiter = None;
            return true;
        }
        false
    }

    pub fn waiting(&self) -> bool { self.waiter.is_some() }

    /// Whether `tick` must keep being called.
    pub fn active(&self) -> bool {
        self.waiter.is_some() || self.press.is_some() || self.low > 0 || self.touch_on > 0 || self.first_tap.is_some()
    }

    /// The sensor was (re)started: it must be seen untouched before a touch counts.
    pub fn touch_restarted(&mut self) {
        self.touch_on = 0;
        self.touch_used = true;
        self.tapping = false;
        self.first_tap = None;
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
        assert_eq!(p.wait(5, t, 30_000, false), None);
        assert_eq!(press(&mut p, &mut t, 7), vec![Answer::Pressed]);
        // released, then the host resets the bus
        t += 500;
        assert_eq!(p.tick(t, false, None, 8), None);
        assert_eq!(p.wait(5, t + 1000, 30_000, false), Some(Answer::Pressed));
        // only one
        assert_eq!(p.wait(5, t + 2000, 30_000, false), None);
    }

    #[test]
    fn no_reset_no_grant() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false);
        assert_eq!(press(&mut p, &mut t, 7), vec![Answer::Pressed]);
        for _ in 0..1000 {
            t += TICK_MS;
            p.tick(t, false, None, 7);
        }
        assert!(!p.active());
        assert_eq!(p.wait(5, t, 30_000, false), None);
    }

    #[test]
    fn press_without_a_waiter_approves_nothing() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert!(press(&mut p, &mut t, 7).is_empty());
        t += 100;
        p.tick(t, false, None, 8);
        assert_eq!(p.wait(5, t, 30_000, false), None);
    }

    #[test]
    fn grant_expires() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false);
        press(&mut p, &mut t, 1);
        t += 100;
        p.tick(t, false, None, 2);
        assert_eq!(p.wait(5, t + GRANT_MS + 1, 30_000, false), None);
    }

    #[test]
    fn timeout_busy_and_forget() {
        let mut p = Presence::new();
        assert_eq!(p.wait(5, 0, 1000, false), None);
        assert_eq!(p.wait(6, 10, 1000, false), Some(Answer::Busy));
        assert_eq!(p.tick(999, false, None, 0), None);
        assert_eq!(p.tick(1000, false, None, 0), Some(Answer::Timeout));
        p.wait(5, 2000, 1000, false);
        assert!(!p.forget(6));
        assert!(p.forget(5));
        assert!(!p.waiting());
    }

    #[test]
    fn simulate() {
        let mut p = Presence::new();
        p.wait(5, 0, 1000, false);
        assert_eq!(p.simulate(10, Simulated::Press), Some(Answer::Pressed));
        assert_eq!(p.simulate(20, Simulated::Press), None);
        assert_eq!(p.simulate(25, Simulated::Press), None);
        // two presses, two requests
        assert_eq!(p.wait(5, 30, 1000, false), Some(Answer::Pressed));
        assert_eq!(p.wait(5, 20 + SIMULATED_MS, 1000, false), Some(Answer::Pressed));
        assert_eq!(p.wait(5, 40 + SIMULATED_MS, 1000, false), None);
    }

    #[test]
    fn a_hold_that_begins_between_waits_counts_once() {
        let mut p = Presence::new();
        p.wait(5, 0, 100, false);
        assert_eq!(p.tick(80, false, None, 0), None);
        assert_eq!(p.tick(100, true, None, 0), Some(Answer::Timeout));
        // held into the next wait
        assert_eq!(p.wait(5, 105, 100, false), None);
        assert_eq!(p.tick(120, true, None, 0), Some(Answer::Pressed));
        // still held: the next wait isn't answered by the same hold
        assert_eq!(p.wait(5, 130, 100, false), None);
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
        p.wait(5, t, 30_000, false);
        assert!(touch(&mut p, &mut t, true, 3).is_empty(), "not while touched: it may be a double tap");
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
        assert_eq!(p.wait(5, t, 30_000, false), None);
        assert!(p.waiting());
    }

    #[test]
    fn a_double_tap_refuses() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 2);
        p.wait(5, t, 30_000, false);
        assert!(touch(&mut p, &mut t, true, 2).is_empty());
        assert!(touch(&mut p, &mut t, false, 2).is_empty());
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Refused]);
        assert!(!p.waiting());
        // the second tap is spent; a later tap is for the next request
        assert!(touch(&mut p, &mut t, false, AFTER_TAP).is_empty());
        p.wait(5, t, 30_000, false);
        touch(&mut p, &mut t, true, 2);
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
    }

    #[test]
    fn a_long_touch_approves_without_being_let_go() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false);
        let n = (LONG_TAP_MS / (3 * TICK_MS)) as usize + 2;
        assert_eq!(touch(&mut p, &mut t, true, n), vec![Answer::Pressed]);
        // still touched: it counts once, for this request only
        p.wait(5, t, 30_000, false);
        assert!(touch(&mut p, &mut t, true, 20).is_empty());
        touch(&mut p, &mut t, false, AFTER_TAP);
        touch(&mut p, &mut t, true, 2);
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
    }

    #[test]
    fn a_tap_for_an_earlier_request_does_not_refuse_the_next() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 1);
        p.wait(5, t, 150, false);
        // touched while it waits; it times out before the tap is let go
        let mut got = touch(&mut p, &mut t, true, 2);
        got.extend(touch(&mut p, &mut t, false, 1));
        assert_eq!(got, vec![Answer::Timeout]);
        // the next request: a tap now is a first tap, not the second of a double tap
        p.wait(5, t, 30_000, false);
        touch(&mut p, &mut t, true, 2);
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
    }

    #[test]
    fn a_sensor_never_seen_untouched_approves_nothing() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false);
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
        p.wait(5, t, 30_000, false);
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        assert_eq!(touch(&mut p, &mut t, false, AFTER_TAP), vec![Answer::Pressed]);
        p.wait(5, t, 30_000, false);
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        assert!(touch(&mut p, &mut t, false, AFTER_TAP).is_empty());
        assert!(p.waiting());
    }

    #[test]
    fn a_bounce_is_not_a_press() {
        let mut p = Presence::new();
        p.wait(5, 0, 30_000, false);
        assert_eq!(p.tick(20, true, None, 0), None);
        assert_eq!(p.tick(40, false, None, 0), None);
        assert!(p.waiting());
    }

    #[test]
    fn a_hold_needs_two_seconds_of_touch() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2); // seen untouched
        assert_eq!(p.wait(5, t, 30_000, true), None);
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
        p.wait(5, t, 30_000, true);
        touch(&mut p, &mut t, true, 2);
        touch(&mut p, &mut t, false, 2);
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Refused]);
        // nothing waits: it refuses the next request (the bridge can't send it during one)
        assert_eq!(p.simulate(t, Simulated::DoubleTap), None);
        assert_eq!(p.wait(5, t + 10, 30_000, true), Some(Answer::Refused));
        assert_eq!(p.wait(5, t + 20, 30_000, true), None, "once");
    }

    #[test]
    fn prog_grants_and_simulated_presses_dont_answer_a_hold() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        // a grant from a simulated press is for taps only
        assert_eq!(p.simulate(t, Simulated::Press), None);
        assert_eq!(p.wait(5, t, 30_000, true), None);
        assert_eq!(p.simulate(t, Simulated::Press), None, "a simulated press doesn't answer a hold");
        assert!(p.waiting());
        // PROG doesn't count either
        for _ in 0..5 {
            t += TICK_MS;
            assert_eq!(p.tick(t, true, None, 0), None);
        }
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Pressed));
        // the two simulated presses are still there, one each for a tap
        assert_eq!(p.wait(6, t, 1000, false), Some(Answer::Pressed));
        assert_eq!(p.wait(6, t, 1000, false), Some(Answer::Pressed));
        // a simulated hold answers a tap too, and leaves no grant
        assert_eq!(p.simulate(t, Simulated::Hold), None);
        assert_eq!(p.wait(6, t, 1000, false), None);
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Pressed));
        // a simulated double tap refuses whatever waits
        p.wait(6, t, 1000, true);
        assert_eq!(p.simulate(t, Simulated::DoubleTap), Some(Answer::Refused));
    }
}
