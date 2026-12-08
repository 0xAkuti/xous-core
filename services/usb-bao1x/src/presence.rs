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
//! **PB1 approves, PC1 refuses.** A touch of PB1 approves the waiting request as soon as it
//! counts (a wait a window may cover: when it is let go, or as a hold). A touch of PC1, the
//! refuse pad, refuses it at once, so the owner can say no instead of letting it time out: a
//! site's passkey request, a TOTP code, an age decryption, an SSH signature. The touch sensors
//! run on BIO cores (`touch.rs`); the gestures are decoded here from their samples. PROG presses
//! only approve.
//!
//! **A hold** is what the most important approvals need (pairing a computer, erasing the device,
//! restoring a backup): PB1 touched for `HOLD_MS` without letting go. A quick tap for a code
//! can't approve one by mistake (the device has no screen to say what a touch is for), PROG
//! doesn't count (it disconnects USB), and neither does a grant left by an earlier press.
//!
//! **The refuse pad** (PC1, on the other side of the board): a touch refuses the waiting
//! request at once, a wait for a hold included; while nothing waits it closes the open windows,
//! as `tiffin lock` does. It never approves anything. Like PB1 it must be seen untouched before
//! a touch counts, and one touch counts once.
//!
//! **A window** (Tiffin `docs/touch.md`): an app may mark a wait as one a window can cover
//! (age decryptions, SSH signatures; never a security-key sign-in). For such a wait a tap still
//! approves this one use, and a hold (`HOLD_MS`) approves it and opens a window of `WINDOW_MS`:
//! the same app (same PID and identity) is answered at once until then. A window ends when it
//! runs out, when its app ends, on `lock` (`tiffin lock`), and on a touch of PC1 while nothing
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
/// A touch counts for a request that comes at most this long after it began, or after the last
/// request stopped waiting (apps wait in short slices). A finger that was there before doesn't.
const EARLY_MS: u64 = 1_000;
/// How long a hold keeps PB1 touched.
pub const HOLD_MS: u64 = 2_000;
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
    /// Refused on the device (the refuse pad).
    Refused,
    Timeout,
    /// Another app is waiting.
    Busy,
    /// The refuse pad while nothing waited closed the open windows (no waiter gets this).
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
    /// This touch already answered a waiter or came too early for one, or the sensor hasn't been
    /// seen untouched yet.
    touch_used: bool,
    /// When the sensor was last sampled.
    touch_sampled: u64,
    /// When someone was last waiting.
    waited: u64,
    /// When the current touch began (for a hold).
    touch_since: Option<u64>,
    /// The current touch is for a wait that tells a tap from a hold (a window may cover it, or it
    /// needs a hold): let go, or held for `HOLD_MS`, it answers.
    tapping: bool,
    /// A simulated refuse pad touch refuses the next request until then (development console).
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
    /// The refuse pad touched (refuses).
    Refuse,
}

impl Presence {
    pub const fn new() -> Self {
        Presence {
            waiter: None,
            windows: Vec::new(),
            sim_hold_until: None,
            low: 0,
            used: false,
            press: None,
            grant_until: None,
            touch_on: 0,
            touch_used: true,
            touch_sampled: 0,
            waited: 0,
            touch_since: None,
            tapping: false,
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
        if self.waiter.is_some() {
            self.waited = now;
        }
        if let Some(t) = touched {
            if now > self.touch_sampled + EARLY_MS {
                // nobody looked for a while: a finger may have come since
                self.touch_restarted();
            }
            self.touch_sampled = now;
            self.touch_on = if t { self.touch_on.saturating_add(1) } else { 0 };
            if !t {
                if self.tapping {
                    // let go before a hold: a tap, which approves a wait a window may cover once
                    // (and nothing that needs a hold)
                    self.tapping = false;
                    if !self.waits_for_hold() && self.waiter.is_some() {
                        answer = self.approve(false, now);
                    }
                }
                self.touch_used = false;
                self.touch_since = None;
            }
            if self.touch_on >= TOUCH_SAMPLES && !self.touch_used {
                let since = *self.touch_since.get_or_insert(now);
                if let Some(w) = self.waiter {
                    if w.hold || w.window.is_some() {
                        // a tap or a hold: told apart when let go, or after HOLD_MS
                        self.tapping = true;
                        if now >= since + HOLD_MS {
                            self.tapping = false;
                            self.touch_used = true;
                            answer = self.approve(true, now);
                        }
                    } else {
                        self.touch_used = true;
                        answer = self.approve(false, now);
                    }
                } else if now > since.max(self.waited) + EARLY_MS {
                    // not for a request that hasn't come yet
                    self.touch_used = true;
                    self.tapping = false;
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
    /// PB1 was held; `Refuse`: as if PC1 was touched), or else a press approves (a refuse
    /// refuses) the next request within `SIMULATED_MS`: the bridge can't send one while a request
    /// waits. A simulated press doesn't answer a wait for a hold. A hold while nothing waits
    /// answers the next wait for a hold (pair, reset, restore) or opens a window at the next wait
    /// a window may cover, whichever comes first within `SIMULATED_MS`, and approves nothing
    /// else; a refuse while nothing waits also closes the windows, as PC1 does.
    pub fn simulate(&mut self, now: u64, what: Simulated) -> Option<Answer> {
        if self.waiter.is_some() {
            match what {
                Simulated::Refuse => {
                    self.waiter = None;
                    self.tapping = false;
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
            Simulated::Refuse => {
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
            // a PB1 touch in progress was for this request
            self.tapping = false;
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
            || !self.windows.is_empty()
            || self.refuse_on > 0
    }

    /// The sensor was (re)started: it must be seen untouched before a touch counts.
    pub fn touch_restarted(&mut self) {
        self.touch_on = 0;
        self.touch_used = true;
        self.tapping = false;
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

    /// PB1 samples, 60 ms apart.
    fn touch(p: &mut Presence, t: &mut u64, on: bool, n: usize) -> Vec<Answer> {
        let mut out = vec![];
        for _ in 0..n {
            *t += 3 * TICK_MS;
            out.extend(p.tick(*t, false, Some(on), 0));
        }
        out
    }

    /// Samples of `touch` that make a hold (the touch counts from its second sample).
    const HOLD: usize = (HOLD_MS / (3 * TICK_MS)) as usize + 3;

    #[test]
    fn a_touch_approves_at_once_and_counts_once() {
        let (mut p, mut t) = (Presence::new(), 0);
        assert!(touch(&mut p, &mut t, false, 2).is_empty());
        p.wait(5, t, 30_000, false, None);
        // two touched samples in a row: approved without waiting to be let go
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        assert_eq!(touch(&mut p, &mut t, true, 1), vec![Answer::Pressed]);
        // kept on, it doesn't approve the next request; let go and touched again, it does
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 20).is_empty());
        touch(&mut p, &mut t, false, 1);
        assert_eq!(touch(&mut p, &mut t, true, 2), vec![Answer::Pressed]);
        // no grant left behind
        touch(&mut p, &mut t, false, 1);
        assert_eq!(p.wait(5, t, 30_000, false, None), None);
        assert!(p.waiting());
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
        // touched before the wait begins: it counts for it, once
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        p.wait(5, t, 30_000, false, None);
        assert_eq!(touch(&mut p, &mut t, true, 1), vec![Answer::Pressed]);
        touch(&mut p, &mut t, false, 1);
        // one touched sample alone is nothing
        p.wait(5, t, 30_000, false, None);
        assert!(touch(&mut p, &mut t, true, 1).is_empty());
        assert!(touch(&mut p, &mut t, false, 5).is_empty());
        assert!(p.waiting());
    }

    #[test]
    fn a_finger_that_was_there_before_the_request_approves_nothing() {
        for (hold, window) in [(false, None), (false, Some([1; 32])), (true, None)] {
            // it came while the sensor wasn't sampled: seen untouched for the last request, long ago
            let (mut p, mut t) = (Presence::new(), 0);
            p.wait(5, t, 200, hold, window);
            assert_eq!(touch(&mut p, &mut t, false, 5), vec![Answer::Timeout]);
            t += 10_000;
            p.wait(5, t, 30_000, hold, window);
            assert!(touch(&mut p, &mut t, true, 50).is_empty());
            assert!(touch(&mut p, &mut t, false, 1).is_empty());
            assert_eq!(p.waiting(), true);
            // let go and touched again, it counts
            touch(&mut p, &mut t, true, HOLD);
            touch(&mut p, &mut t, false, 1);
            assert!(!p.waiting());

            // it came while the sensor was sampled (a window is open) but nothing waited
            let (mut p, mut t) = (Presence::new(), 0);
            touch(&mut p, &mut t, false, 2);
            touch(&mut p, &mut t, true, 50);
            p.wait(5, t, 30_000, hold, window);
            assert!(touch(&mut p, &mut t, true, 50).is_empty());
            assert!(touch(&mut p, &mut t, false, 1).is_empty());
            assert!(p.waiting());

            // it was for a request that ended
            let (mut p, mut t) = (Presence::new(), 0);
            touch(&mut p, &mut t, false, 2);
            p.wait(5, t, 300, true, None);
            assert_eq!(touch(&mut p, &mut t, true, 50), vec![Answer::Timeout]);
            p.wait(5, t, 30_000, hold, window);
            assert!(touch(&mut p, &mut t, true, 50).is_empty());
            assert!(touch(&mut p, &mut t, false, 1).is_empty());
            assert!(p.waiting());
        }
    }

    #[test]
    fn a_hold_goes_on_from_one_slice_of_a_wait_to_the_next() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 2);
        p.wait(5, t, 1_500, true, None);
        assert_eq!(touch(&mut p, &mut t, true, 25), vec![Answer::Timeout]);
        assert!(touch(&mut p, &mut t, true, 3).is_empty());
        p.wait(5, t, 30_000, true, None);
        assert_eq!(touch(&mut p, &mut t, true, HOLD - 28), vec![Answer::Pressed]);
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
        // a tap, even a long one, is not a hold
        assert!(touch(&mut p, &mut t, true, 20).is_empty());
        assert!(touch(&mut p, &mut t, false, 5).is_empty());
        assert!(p.waiting());
        // held: answered once HOLD_MS have passed since the touch began
        assert_eq!(touch(&mut p, &mut t, true, HOLD), [Answer::Pressed]);
        assert!(!p.waiting());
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
        // a simulated refuse refuses whatever waits, and the next request if nothing does
        p.wait(6, t, 1000, true, None);
        assert_eq!(p.simulate(t, Simulated::Refuse), Some(Answer::Refused));
        assert_eq!(p.simulate(t, Simulated::Refuse), None);
        assert_eq!(p.wait(5, t + 10, 30_000, true, None), Some(Answer::Refused));
        assert_eq!(p.wait(5, t + 20, 30_000, true, None), None, "once");
    }

    const ID: [u8; 32] = [7; 32];

    #[test]
    fn a_hold_opens_a_window_for_that_app_only() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2);
        assert_eq!(p.wait(5, t, 30_000, false, Some(ID)), None);
        // touched, it doesn't approve yet: it may become a hold
        assert!(touch(&mut p, &mut t, true, 15).is_empty());
        assert_eq!(touch(&mut p, &mut t, true, HOLD - 15), vec![Answer::Held]);
        touch(&mut p, &mut t, false, 2);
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
        assert!(touch(&mut p, &mut t, true, 15).is_empty());
        assert_eq!(touch(&mut p, &mut t, false, 1), vec![Answer::Pressed]);
        assert!(p.windows(t).is_empty());
        assert_eq!(p.wait(5, t, 30_000, false, Some(ID)), None);
    }

    #[test]
    fn prog_approves_a_window_wait_once() {
        let (mut p, mut t) = (Presence::new(), 0);
        p.wait(5, t, 30_000, false, Some(ID));
        assert_eq!(press(&mut p, &mut t, 1), vec![Answer::Pressed]);
        assert!(p.windows(t).is_empty());
    }

    #[test]
    fn a_tap_while_nothing_waits_does_nothing() {
        let (mut p, mut t) = (Presence::new(), 0u64);
        touch(&mut p, &mut t, false, 2);
        p.wait(5, t, 30_000, false, Some(ID));
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Held));
        assert!(p.active(), "ticks go on while a window is open, to see the refuse pad");
        assert!(touch(&mut p, &mut t, true, 3).is_empty());
        assert!(touch(&mut p, &mut t, false, 3).is_empty());
        assert_eq!(p.windows(t).len(), 1);
    }

    /// Refuse pad samples, 60 ms apart (PB1 untouched).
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
    fn the_refuse_pad_wins_over_pb1_and_locks_while_nothing_waits() {
        let (mut p, mut t) = (Presence::new(), 0);
        touch(&mut p, &mut t, false, 2);
        refuse(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false, None);
        // both pads touched in the same ticks: refused, not approved
        for i in 0..2 {
            t += 3 * TICK_MS;
            let r = p.refuse_sample(Some(true));
            let a = p.tick(t, false, Some(true), 0);
            assert_eq!((r, a), if i == 0 { (None, None) } else { (Some(Answer::Refused), None) });
        }
        // a PB1 touch on a window wait, refused before it is let go: the tap approves nothing
        touch(&mut p, &mut t, false, 1);
        refuse(&mut p, &mut t, false, 1);
        p.wait(5, t, 30_000, false, Some(ID));
        touch(&mut p, &mut t, true, 3);
        p.refuse_sample(Some(true));
        assert_eq!(p.refuse_sample(Some(true)), Some(Answer::Refused));
        assert!(touch(&mut p, &mut t, false, 2).is_empty());
        // while nothing waits, it closes the windows
        p.refuse_sample(Some(false));
        p.wait(5, t, 30_000, false, Some(ID));
        assert_eq!(p.simulate(t, Simulated::Hold), Some(Answer::Held));
        assert_eq!(refuse(&mut p, &mut t, true, 2), vec![Answer::Locked]);
        assert!(p.windows(t).is_empty());
        refuse(&mut p, &mut t, false, 1);
        assert!(!p.active());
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
        // a simulated refuse closes windows too
        p.simulate(90, Simulated::Hold);
        p.wait(5, 100, 1000, false, Some(ID));
        p.simulate(110, Simulated::Refuse);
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
