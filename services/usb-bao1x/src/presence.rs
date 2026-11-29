//! User presence on the Dabao: a press of the PROG button (Tiffin `docs/fido.md`).
//! Security-critical.
//!
//! PROG shares its pin with the USB switch's SE0 control, so a press disconnects USB until the
//! button is released, and the host resets the bus when the device comes back. The request
//! that was waiting is lost with the connection; the host sends it again. So one press counts
//! at most twice: it answers the waiting request (whose reply rarely reaches the host), and if
//! the bus was reset after it, it approves one more request within `GRANT_MS` of that reset.
//! A press while nothing waits approves nothing; a press without a bus reset leaves no grant.
//!
//! Pure logic: the caller samples the pin and counts bus resets.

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Pressed,
    Timeout,
    /// Another app is waiting.
    Busy,
}

pub struct Presence {
    /// (pid, deadline) of the app waiting.
    waiter: Option<(u8, u64)>,
    low: u8,
    /// This hold of the button already answered a waiter (apps wait in short slices, so a
    /// press may begin between two waits: it counts for the next one, once).
    used: bool,
    /// A press that answered a waiter: (time, bus resets then).
    press: Option<(u64, u32)>,
    grant_until: Option<u64>,
}

impl Presence {
    pub const fn new() -> Self { Presence { waiter: None, low: 0, used: false, press: None, grant_until: None } }

    /// An app asks for a press within `timeout_ms`. `Some`: answered now; `None`: it waits
    /// (answered by `tick` or `forget`).
    pub fn wait(&mut self, pid: u8, now: u64, timeout_ms: u64) -> Option<Answer> {
        if self.waiter.is_some() {
            return Some(Answer::Busy);
        }
        if let Some(until) = self.grant_until.take() {
            if now <= until {
                return Some(Answer::Pressed);
            }
        }
        self.waiter = Some((pid, now + timeout_ms.min(MAX_WAIT_MS)));
        None
    }

    /// One pin sample (`pin_low`: PROG pressed) and the bus reset count. Returns the answer for
    /// the waiting app, if it has one now.
    pub fn tick(&mut self, now: u64, pin_low: bool, resets: u32) -> Option<Answer> {
        self.low = if pin_low { self.low.saturating_add(1) } else { 0 };
        if self.low == 0 {
            self.used = false;
        }
        let mut answer = None;
        if self.low >= PRESS_SAMPLES && !self.used {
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
        if let Some((_, deadline)) = self.waiter {
            if now >= deadline {
                self.waiter = None;
                answer = Some(Answer::Timeout);
            }
        }
        answer
    }

    /// Development console: the waiting app is answered as if PROG was pressed, or else the
    /// next request within `SIMULATED_MS` is approved.
    pub fn simulate(&mut self, now: u64) -> Option<Answer> {
        if self.waiter.take().is_some() {
            return Some(Answer::Pressed);
        }
        self.grant_until = Some(now + SIMULATED_MS);
        None
    }

    /// Ends `pid`'s wait (it is being unloaded). True if it was waiting.
    pub fn forget(&mut self, pid: u8) -> bool {
        if self.waiter.map_or(false, |(p, _)| p == pid) {
            self.waiter = None;
            return true;
        }
        false
    }

    pub fn waiting(&self) -> bool { self.waiter.is_some() }

    /// Whether `tick` must keep being called.
    pub fn active(&self) -> bool { self.waiter.is_some() || self.press.is_some() || self.low > 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(p: &mut Presence, t: &mut u64, resets: u32) -> Vec<Answer> {
        let mut out = vec![];
        for _ in 0..5 {
            *t += TICK_MS;
            out.extend(p.tick(*t, true, resets));
        }
        out
    }

    #[test]
    fn press_answers_the_waiter_and_a_reset_leaves_one_grant() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert_eq!(p.wait(5, t, 30_000), None);
        assert_eq!(press(&mut p, &mut t, 7), vec![Answer::Pressed]);
        // released, then the host resets the bus
        t += 500;
        assert_eq!(p.tick(t, false, 8), None);
        assert_eq!(p.wait(5, t + 1000, 30_000), Some(Answer::Pressed));
        // only one
        assert_eq!(p.wait(5, t + 2000, 30_000), None);
    }

    #[test]
    fn no_reset_no_grant() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000);
        assert_eq!(press(&mut p, &mut t, 7), vec![Answer::Pressed]);
        for _ in 0..1000 {
            t += TICK_MS;
            p.tick(t, false, 7);
        }
        assert!(!p.active());
        assert_eq!(p.wait(5, t, 30_000), None);
    }

    #[test]
    fn press_without_a_waiter_approves_nothing() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert!(press(&mut p, &mut t, 7).is_empty());
        t += 100;
        p.tick(t, false, 8);
        assert_eq!(p.wait(5, t, 30_000), None);
    }

    #[test]
    fn grant_expires() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000);
        press(&mut p, &mut t, 1);
        t += 100;
        p.tick(t, false, 2);
        assert_eq!(p.wait(5, t + GRANT_MS + 1, 30_000), None);
    }

    #[test]
    fn timeout_busy_and_forget() {
        let mut p = Presence::new();
        assert_eq!(p.wait(5, 0, 1000), None);
        assert_eq!(p.wait(6, 10, 1000), Some(Answer::Busy));
        assert_eq!(p.tick(999, false, 0), None);
        assert_eq!(p.tick(1000, false, 0), Some(Answer::Timeout));
        p.wait(5, 2000, 1000);
        assert!(!p.forget(6));
        assert!(p.forget(5));
        assert!(!p.waiting());
    }

    #[test]
    fn simulate() {
        let mut p = Presence::new();
        p.wait(5, 0, 1000);
        assert_eq!(p.simulate(10), Some(Answer::Pressed));
        assert_eq!(p.simulate(20), None);
        assert_eq!(p.wait(5, 20 + SIMULATED_MS, 1000), Some(Answer::Pressed));
    }

    #[test]
    fn a_hold_that_begins_between_waits_counts_once() {
        let mut p = Presence::new();
        p.wait(5, 0, 100);
        assert_eq!(p.tick(80, false, 0), None);
        assert_eq!(p.tick(100, true, 0), Some(Answer::Timeout));
        // held into the next wait
        assert_eq!(p.wait(5, 105, 100), None);
        assert_eq!(p.tick(120, true, 0), Some(Answer::Pressed));
        // still held: the next wait isn't answered by the same hold
        assert_eq!(p.wait(5, 130, 100), None);
        assert_eq!(p.tick(140, true, 0), None);
        assert_eq!(p.tick(160, false, 0), None);
        assert_eq!(p.tick(180, true, 0), None);
        assert_eq!(p.tick(200, true, 0), Some(Answer::Pressed));
    }

    #[test]
    fn a_bounce_is_not_a_press() {
        let mut p = Presence::new();
        p.wait(5, 0, 30_000);
        assert_eq!(p.tick(20, true, 0), None);
        assert_eq!(p.tick(40, false, 0), None);
        assert!(p.waiting());
    }
}
