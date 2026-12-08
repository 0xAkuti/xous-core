//! The touch pads for user presence (`presence.rs`): capacitive sensors on PB1 (approve) and PC1
//! (refuse), read in turn by one BIO core (the others do Keccak, bao1x-hal-service). Set up the
//! first time an app waits, and calibrated again when idle for a while (the baseline drifts).
//! Security-critical: a reading of one pad must never count for the other.
//!
//! Each pad has a program of its own, in which its pin, its FIFO and a tag are fixed. For each
//! reading the core is stopped, that pad's FIFO emptied and its program loaded and started: it
//! measures, puts the results with its tag into its FIFO, and is done. So a reading is never an old
//! one, one without the pad's tag isn't taken, and a pad that is stuck doesn't keep the other
//! from being read.
//!
//! A measurement (as bio-lib's `captouch.rs` does it): the pin is pulled low, let go, and the clocks are
//! counted until its pull-up has charged it. The core waits for that with its external clock input,
//! which only the BIO service can switch between pins: therefore a start for each reading.

use std::cell::RefCell;
use std::rc::Rc;

use arbitrary_int::u5;
use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_api::{IoSetup, IoxDir, IoxEnable};
use bao1x_hal::bio::{Bio, CoreCsr};
use utralib::utra::bio_bdma::*;

/// Every how many presence ticks a pad is read (reading much faster drains the finger's charge).
const EVERY: u32 = 3;
/// Calibrate again before use when the last sample is older than this.
const RECALIBRATE_MS: u64 = 60_000;
/// After a pad couldn't be read, wait this long before trying again.
const RETRY_MS: u64 = 10_000;
/// Readings of a calibration.
const CALIBRATION: usize = 5;
/// A touch must read this far above the baseline: a quarter of it, at least `MIN_THRESHOLD`.
/// Measured on a Dabao's bare PB1 pin: baseline 49, untouched 51, touched 63-381.
const MIN_THRESHOLD: u32 = 8;
/// The baseline before the first calibration. One that would be a touch, compared with the one
/// before, isn't taken: a finger was on the pad.
const FIRST_BASELINE: u32 = 160;

const CORE: BioCore = BioCore::Core3;
/// Measurements of one reading, as many as fit into the FIFO; its value is their median.
const RESULTS: usize = 8;
/// Looks at the FIFO before a pad is given up (about 1000 are normal).
const PATIENCE: usize = 30_000;

struct Pad {
    name: &'static str,
    pin: u8,
    fifo: Fifo,
    /// The top two bits of its measurements.
    tag: u32,
    code: fn() -> (&'static [u8], Option<u32>),
}

/// A pad and its program, from the same numbers. The program does 32 measurements that don't count,
/// until things have settled, and the `RESULTS` that do.
macro_rules! pad {
    ($pad:ident, $name:literal, pin $pin:literal, fifo $fifo:ident = $reg:literal, tag $tag:literal,
     $code:ident, $start:ident, $end:ident) => {
        static $pad: Pad = Pad { name: $name, pin: $pin, fifo: Fifo::$fifo, tag: $tag, code: $code };
        bao1x_api::bio_code!($code, $start, $end,
            "li    x5, 1",
            concat!("slli  x5, x5, ", $pin),
            "mv    x26, x5",         // this pin only
            concat!("li    x12, ", $tag),
            "slli  x12, x12, 30",
            "li    x11, 32 + 8",
        "10:",
            "mv    x24, x5",         // an output,
            "mv    x23, x0",         // low
            "li    x6, 256",
        "20:",
            "addi  x6, x6, -1",
            "bne   x6, x0, 20b",
            "mv    x7, x31",         // the time
            "mv    x25, x5",         // an input
            "mv    x20, x0",         // wait until it's high
            "mv    x8, x31",
            "sub   x9, x8, x7",
            "slli  x9, x9, 2",       // the time has 30 bits
            "srli  x9, x9, 2",
            "addi  x11, x11, -1",
            "li    x6, 8",
            "bgeu  x11, x6, 10b",
            "or    x9, x9, x12",
            concat!("mv    ", $reg, ", x9"),
            "bne   x11, x0, 10b",
        "30:",
            "beq   x0, x0, 30b"
        );
    };
}

#[rustfmt::skip]
pad!(APPROVE, "touch", pin 1, fifo Fifo3 = "x19", tag 2, approve_code, TOUCH_APPROVE_START, TOUCH_APPROVE_END);
#[rustfmt::skip]
pad!(REFUSE, "refuse pad", pin 17, fifo Fifo2 = "x18", tag 3, refuse_code, TOUCH_REFUSE_START, TOUCH_REFUSE_END);
const _: () = assert!(bao1x_hal::board::PRESENCE_TOUCH_BIO_PIN == 1);
const _: () = assert!(bao1x_hal::board::PRESENCE_REFUSE_BIO_PIN == 17);

/// The BIO core, and the pads' pins and FIFOs.
struct Sensors {
    bio: Bio,
    grant: ResourceGrant,
    // kept: the FIFOs' pages stay mapped as long
    fifos: Vec<(Fifo, CoreHandle)>,
}

impl Drop for Sensors {
    fn drop(&mut self) {
        self.bio.de_init_core(CORE).ok();
        self.bio.release_resources(self.grant.grant_id).ok();
    }
}

impl Sensors {
    fn new() -> Result<Self, BioError> {
        let bio = Bio::new();
        let grant = bio.claim_resources(&ResourceSpec {
            claimer: "Captouch".to_string(),
            cores: vec![CoreRequirement::Specific(CORE)],
            fifos: vec![APPROVE.fifo, REFUSE.fifo],
            static_pins: vec![APPROVE.pin, REFUSE.pin],
            dynamic_pin_count: 0,
        })?;
        let mut s = Sensors { bio, grant, fifos: Vec::new() };
        let iox = bao1x_api::iox::IoxHal::new();
        for pad in [&APPROVE, &REFUSE] {
            let (port, pin) = bio_bit_to_port_and_pin(u5::new(pad.pin));
            iox.setup_pin(
                port,
                pin,
                Some(IoxDir::Input),
                Some(bao1x_api::IoxFunction::Gpio),
                Some(IoxEnable::Enable),
                Some(IoxEnable::Enable),
                None,
                None,
            );
            // SetOnly: the default would take the other pins away from the BIO
            s.bio.setup_io_config(IoConfig { mapped: 1 << pad.pin, mode: IoConfigMode::SetOnly, ..Default::default() })?;
            // safety: kept as long as it's used
            let handle = unsafe { s.bio.get_core_handle(pad.fifo) }?.ok_or(BioError::ResourceInUse)?;
            s.fifos.push((pad.fifo, handle));
        }
        Ok(s)
    }

    /// A reading of `pad`: clocks until its pin is charged.
    fn read(&mut self, pad: &Pad) -> Option<u32> {
        let csr = CoreCsr::from_handle(&self.fifos.iter().find(|(f, _)| *f == pad.fifo)?.1).csr;
        let (level, next): (_, fn(&utralib::CSR<u32>) -> u32) = match pad.fifo {
            Fifo::Fifo2 => (SFR_FLEVEL_PCLK_REGFIFO_LEVEL2, |c| c.r(SFR_RXF2)),
            Fifo::Fifo3 => (SFR_FLEVEL_PCLK_REGFIFO_LEVEL3, |c| c.r(SFR_RXF3)),
            _ => return None,
        };
        self.bio.de_init_core(CORE).ok()?;
        // nothing writes there now: what's left is from before
        if !(0..PATIENCE).any(|_| csr.rf(level) == 0 || { next(&csr); false }) {
            return None;
        }
        let pin = ClockMode::ExternalPin(BioPin::new(pad.pin));
        self.bio.init_core(CORE, (pad.code)(), CoreConfig { clock_mode: pin }).ok()?;
        self.bio.set_core_run_state(&self.grant, true);
        if !(0..PATIENCE).any(|_| csr.rf(level) as usize == RESULTS) {
            return None;
        }
        let mut results = [0; RESULTS];
        for r in &mut results {
            let word = next(&csr);
            if word >> 30 != pad.tag {
                return None;
            }
            *r = word & 0x3fff_ffff;
        }
        results.sort_unstable();
        Some(results[RESULTS / 2])
    }
}

fn is_touch(reading: u32, untouched: u32) -> bool { reading > untouched + (untouched / 4).max(MIN_THRESHOLD) }

pub struct Sample {
    /// `None`: no reading this tick.
    pub touched: Option<bool>,
    /// The sensor was started or calibrated again: earlier readings don't carry over.
    pub restarted: bool,
}

pub struct Touch {
    pad: &'static Pad,
    sensors: Rc<RefCell<Option<Sensors>>>,
    /// What it reads untouched.
    baseline: u32,
    last: u64,
    failed_at: Option<u64>,
    n: u32,
}

/// The approve pad (PB1) and the refuse pad (PC1).
pub fn pads() -> (Touch, Touch) {
    let sensors = Rc::new(RefCell::new(None));
    let touch = |pad| Touch { pad, sensors: sensors.clone(), baseline: FIRST_BASELINE, last: 0, failed_at: None, n: 0 };
    (touch(&APPROVE), touch(&REFUSE))
}

impl Touch {
    /// Called on each presence tick while presence is active.
    pub fn sample(&mut self, now: u64) -> Sample {
        let mut restarted = false;
        if self.failed_at.map_or(false, |t| now < t + RETRY_MS) {
            return Sample { touched: None, restarted };
        }
        self.failed_at = None;
        if self.last == 0 || now > self.last + RECALIBRATE_MS {
            if !self.calibrate() {
                return self.failed(now);
            }
            restarted = true;
            self.n = 0;
        }
        self.last = now;
        self.n += 1;
        if self.n % EVERY != 0 {
            return Sample { touched: None, restarted };
        }
        match self.read() {
            // so the baseline is too high: there was a finger, or no calibration yet
            Some(r) if is_touch(self.baseline, r) => {
                self.last = 0;
                Sample { touched: None, restarted: true }
            }
            Some(r) => Sample { touched: Some(is_touch(r, self.baseline)), restarted },
            None => self.failed(now),
        }
    }

    fn read(&mut self) -> Option<u32> {
        let mut sensors = self.sensors.borrow_mut();
        if sensors.is_none() {
            *sensors = Sensors::new().map_err(|e| log::warn!("presence: no touch sensors ({:?})", e)).ok();
        }
        let s = sensors.as_mut()?;
        // a second try, if someone was in the way
        s.read(self.pad).or_else(|| s.read(self.pad))
    }

    fn calibrate(&mut self) -> bool {
        let mut readings = [0; CALIBRATION];
        for r in &mut readings {
            let Some(reading) = self.read() else { return false };
            *r = reading;
        }
        readings.sort_unstable();
        let reading = readings[CALIBRATION / 2];
        if is_touch(reading, self.baseline) {
            // a resting finger would approve by pressing harder: to the old baseline it's a touch, which counts
            // only once it was let go
            log::info!("presence: {} sensor not calibrated ({}, touched)", self.pad.name, reading);
        } else {
            self.baseline = reading;
            log::info!("presence: {} sensor calibrated (baseline {})", self.pad.name, reading);
        }
        true
    }

    /// It must be calibrated and seen untouched before a touch counts again.
    fn failed(&mut self, now: u64) -> Sample {
        log::warn!("presence: no reading of the {} sensor", self.pad.name);
        self.last = 0;
        self.failed_at = Some(now);
        Sample { touched: None, restarted: true }
    }
}
