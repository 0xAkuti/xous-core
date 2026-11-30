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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Pressed,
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
        }
    }

    /// `pid` asks for a press (`hold`: a hold) within `timeout_ms`. `Some`: answered now;
    /// `None`: it waits (answered by `tick` or `forget`).
    pub fn wait(&mut self, pid: u8, now: u64, timeout_ms: u64, hold: bool) -> Option<Answer> {
        if self.waiter.is_some() {
            return Some(Answer::Busy);
        }
        if !hold {
            if let Some(until) = self.grant_until.take() {
                if now <= until {
                    return Some(Answer::Pressed);
                }
            }
        }
        self.waiter = Some((pid, now + timeout_ms.min(MAX_WAIT_MS), hold));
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
                self.touch_used = false;
                self.touch_since = None;
            }
            if self.touch_on >= TOUCH_SAMPLES && !self.touch_used {
                let since = *self.touch_since.get_or_insert(now);
                let enough = !self.waits_for_hold() || now >= since + HOLD_MS;
                if enough && self.waiter.take().is_some() {
                    self.touch_used = true;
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

    /// Development console: the waiting app is answered as if PROG was pressed (`hold`: as if
    /// PB1 was held), or else a press approves the next request within `SIMULATED_MS`. A
    /// simulated press doesn't answer a wait for a hold, and a hold leaves no grant.
    pub fn simulate(&mut self, now: u64, hold: bool) -> Option<Answer> {
        if self.waiter.is_some() && (hold || !self.waits_for_hold()) {
            self.waiter = None;
            return Some(Answer::Pressed);
        }
        if !hold {
            self.grant_until = Some(now + SIMULATED_MS);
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
    pub fn active(&self) -> bool { self.waiter.is_some() || self.press.is_some() || self.low > 0 || self.touch_on > 0 }

    /// The sensor was (re)started: it must be seen untouched before a touch counts.
    pub fn touch_restarted(&mut self) {
        self.touch_on = 0;
        self.touch_used = true;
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
        assert_eq!(p.simulate(10, false), Some(Answer::Pressed));
        assert_eq!(p.simulate(20, false), None);
        assert_eq!(p.wait(5, 20 + SIMULATED_MS, 1000, false), Some(Answer::Pressed));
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

    #[test]
    fn a_touch_answers_the_waiter_and_leaves_no_grant() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert!(touch(&mut p, &mut t, false, 2).is_empty());
        p.wait(5, t, 30_000, false);
        assert_eq!(touch(&mut p, &mut t, true, 3), vec![Answer::Pressed]);
        assert!(touch(&mut p, &mut t, false, 2).is_empty());
        assert_eq!(p.wait(5, t, 30_000, false), None);
        assert!(p.waiting());
    }

    #[test]
    fn a_touch_counts_once_until_released() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false);
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Pressed]);
        p.wait(5, t, 30_000, false);
        assert!(touch(&mut p, &mut t, true, 10).is_empty());
        touch(&mut p, &mut t, false, 1);
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Pressed]);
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
        assert_eq!(touch(&mut p, &mut t, true, 1), vec![Answer::Pressed]);
        touch(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false);
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        assert!(touch(&mut p, &mut t, false, 1).is_empty());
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
        // a tap is not a hold
        assert!(touch(&mut p, &mut t, true, 20).is_empty());
        touch(&mut p, &mut t, false, 2);
        // held: answered once HOLD_MS have passed since the touch began
        let n = (HOLD_MS / TICK_MS) as usize + 2;
        let got = touch(&mut p, &mut t, true, n);
        assert_eq!(got, [Answer::Pressed]);
        assert!(!p.waiting());
    }

    #[test]
    fn prog_grants_and_simulated_presses_dont_answer_a_hold() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        // a grant from a simulated press is for taps only
        assert_eq!(p.simulate(t, false), None);
        assert_eq!(p.wait(5, t, 30_000, true), None);
        assert_eq!(p.simulate(t, false), None, "a simulated press doesn't answer a hold");
        assert!(p.waiting());
        // PROG doesn't count either
        for _ in 0..5 {
            t += TICK_MS;
            assert_eq!(p.tick(t, true, None, 0), None);
        }
        assert_eq!(p.simulate(t, true), Some(Answer::Pressed));
        // the tap grant from the start is still there, for a tap
        assert_eq!(p.wait(6, t, 1000, false), Some(Answer::Pressed));
        // a simulated hold answers a tap too, and leaves no grant
        assert_eq!(p.simulate(t, true), None);
        assert_eq!(p.wait(6, t, 1000, false), None);
        assert_eq!(p.simulate(t, true), Some(Answer::Pressed));
    }
}
