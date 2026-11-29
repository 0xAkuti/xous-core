//! The touch pad for user presence (`presence.rs`): a BIO capacitive sensor on PB1. Started the
//! first time an app waits, and calibrated again when it was idle for a while (the baseline
//! drifts). Security-critical only through `presence.rs`, which decides what a touch approves.

use arbitrary_int::u5;
use bio_lib::captouch::Captouch;

/// Every how many presence ticks the sensor is read (the BIO driver's own release polling is
/// 50 ms: reading much faster drains the finger's charge).
const EVERY: u32 = 3;
/// Calibrate again before use when the last sample is older than this.
const RECALIBRATE_MS: u64 = 60_000;
/// After the sensor couldn't start, wait this long before trying again.
const RETRY_MS: u64 = 10_000;

pub struct Sample {
    /// `None`: no reading this tick.
    pub touched: Option<bool>,
    /// The sensor was started or calibrated again: earlier readings don't carry over.
    pub restarted: bool,
}

/// The driver's threshold while calibrating.
const CALIBRATION_THRESHOLD: u32 = 5;
/// A touch must read this far above the baseline: a quarter of it, at least `MIN_THRESHOLD`.
/// Measured on a Dabao's bare PB1 pin: baseline 49, untouched 51, touched 63-381.
const MIN_THRESHOLD: u32 = 8;

pub struct Touch {
    sensor: Option<Captouch>,
    last: u64,
    failed_at: Option<u64>,
    n: u32,
}

impl Touch {
    pub fn new() -> Self { Touch { sensor: None, last: 0, failed_at: None, n: 0 } }

    /// Called on each presence tick while presence is active.
    pub fn sample(&mut self, now: u64) -> Sample {
        let mut restarted = false;
        if self.sensor.is_none() {
            if self.failed_at.map_or(false, |t| now < t + RETRY_MS) {
                return Sample { touched: None, restarted };
            }
            match Captouch::new(u5::new(bao1x_hal::board::PRESENCE_TOUCH_BIO_PIN), None) {
                Ok(c) => {
                    self.sensor = Some(c);
                    self.last = 0;
                }
                Err(e) => {
                    log::warn!("presence: no touch sensor ({:?}); PROG only", e);
                    self.failed_at = Some(now);
                    return Sample { touched: None, restarted };
                }
            }
        }
        let sensor = self.sensor.as_mut().unwrap();
        if self.last == 0 || now > self.last + RECALIBRATE_MS {
            sensor.set_threshold(CALIBRATION_THRESHOLD);
            match sensor.calibrate(None) {
                Ok(b) => {
                    sensor.set_threshold((b / 4).max(MIN_THRESHOLD));
                    log::info!("presence: touch sensor calibrated (baseline {})", b)
                }
                Err(e) => {
                    log::warn!("presence: touch sensor didn't calibrate ({:?})", e);
                    self.sensor = None;
                    self.failed_at = Some(now);
                    return Sample { touched: None, restarted: true };
                }
            }
            restarted = true;
            self.n = 0;
        }
        self.last = now;
        self.n += 1;
        let touched = (self.n % EVERY == 0).then(|| sensor.is_touched());
        Sample { touched, restarted }
    }
}
