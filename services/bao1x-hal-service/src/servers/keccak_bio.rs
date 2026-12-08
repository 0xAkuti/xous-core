//! BIO cores 0 to 2 as helpers of the Keccak server (`keccak.rs`), with the code in `keccak_bio.S`
//! (99 us a permutation each). The BIO service loads and starts them; the Keccak server talks to them
//! through FIFO1 and six event bits, on the BIO's main register page, which only this process has.
//! Those registers are slow, 90 ns for a write and 160 for a read, so a helper keeps the last
//! state it got and is sent only the lanes that differ.
//!
//! The states may be secret, and any BIO core's code can read any FIFO. So the helpers are only there
//! while nobody else's code runs on the BIO but the touch pads', on core 3: before someone else may
//! run any, they are stopped and cleared, for good ([`stop`]). Other processes can't map FIFO1's
//! page (`loader/src/reserve.rs`). DMA isn't used.

use std::sync::{Mutex, MutexGuard};

use bao1x_api::bio::*;
use bao1x_hal::bio_hw::BioSharedState;
use utralib::CSR;
use utralib::utra::bio_bdma::*;

use super::keccak::{COMPLEMENTED, State};

bao1x_api::bio_code!(keccak_bio_code, KECCAK_BIO_START, KECCAK_BIO_END, include_str!("keccak_bio.S"));

#[rustfmt::skip]
bao1x_api::bio_code!(clear_code, KECCAK_BIO_CLEAR_START, KECCAK_BIO_CLEAR_END,
    "li x1, 0", "li x2, 0", "li x3, 0", "li x4, 0", "li x5, 0", "li x6, 0", "li x7, 0", "li x8, 0",
    "li x9, 0", "li x10, 0", "li x11, 0", "li x12, 0", "li x13, 0", "li x14, 0", "li x15, 0",
    "20: j 20b"
);

pub const CORES: [BioCore; 3] = [BioCore::Core0, BioCore::Core1, BioCore::Core2];
const CONFIG: CoreConfig = CoreConfig { clock_mode: ClockMode::FixedDivider(0, 0) };
const START: [CoreRunSetting; 4] =
    [CoreRunSetting::Start, CoreRunSetting::Start, CoreRunSetting::Start, CoreRunSetting::Unchanged];
/// Helper k's events: it may put its result into the FIFO; it may take its next job from there.
const GIVE: u32 = 1 << 8;
const TAKE: u32 = GIVE << CORES.len();
const ALL: u32 = (1 << CORES.len()) - 1;
const FIFO_DEPTH: usize = 8;
/// Looks at the FIFO before the helpers are given up (about 10 are normal).
const PATIENCE: usize = 1_000_000;
/// A helper gets a state only if this many are left: the CPU and the engine do fewer sooner.
const WORTH: usize = 3;

/// A BIO core doesn't answer.
pub struct Stuck;

pub struct Helpers {
    csr: CSR<u32>,
    pub tested: bool,
    /// They don't work (any more).
    pub broken: bool,
    /// Which state of the batch at hand each helper is on.
    jobs: [Option<usize>; CORES.len()],
    /// The last state each got.
    last: [Option<State>; CORES.len()],
    /// The helper to see to next: the one that got its job first.
    turn: usize,
    /// It was asked for its result.
    asked: bool,
    looks: usize,
}

// safety: the registers stay mapped for good
unsafe impl Send for Helpers {}

static HELPERS: Mutex<Option<Helpers>> = Mutex::new(None);

/// The helpers, if there are any; `stop` waits while this is held.
pub fn helpers() -> MutexGuard<'static, Option<Helpers>> { HELPERS.lock().unwrap_or_else(|e| e.into_inner()) }

/// For the BIO service, as it starts.
pub fn start(bio: &mut BioSharedState) {
    for core in CORES {
        if bio.init_core(core, keccak_bio_code(), CONFIG).is_err() {
            log::error!("no BIO core for Keccak");
            return;
        }
    }
    bio.set_core_state(START).ok();
    *helpers() = Some(Helpers {
        // safety: mapped for good
        csr: CSR::new(unsafe { bio.bio.base() } as *mut u32),
        tested: false,
        broken: false,
        jobs: [None; CORES.len()],
        last: [None; CORES.len()],
        turn: 0,
        asked: false,
        looks: 0,
    });
}

/// For the BIO service, before it lets anyone else run code on the BIO.
pub fn stop(bio: &mut BioSharedState) {
    let Some(mut h) = helpers().take() else { return };
    log::info!("Keccak: no longer on the BIO, which someone else uses");
    // what is left of the last states: in the cores' memory, registers and FIFO
    for core in CORES {
        bio.de_init_core(core).ok();
        bio.imem_slice[core as usize].fill(0);
        bio.init_core(core, clear_code(), CONFIG).ok();
    }
    bio.set_core_state(START).ok();
    std::thread::sleep(std::time::Duration::from_millis(1));
    for core in CORES {
        bio.de_init_core(core).ok();
    }
    h.clear();
}

impl Helpers {
    /// Empties the FIFO.
    pub fn clear(&mut self) {
        self.csr.wo(SFR_EVENT_CLR, (GIVE | TAKE) * ALL);
        self.csr.wo(SFR_FIFO_CLR, 1 << 1);
    }

    /// The states of the batch that are on a helper.
    pub fn states(&self) -> impl Iterator<Item = usize> { self.jobs.into_iter().flatten() }

    fn level(&self) -> usize { self.csr.rf(SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) as usize }

    fn until(&self, ok: impl Fn(usize) -> bool) -> Result<(), Stuck> {
        if (0..PATIENCE).any(|_| ok(self.level())) { Ok(()) } else { Err(Stuck) }
    }

    /// Takes results, if there are, and gives their helpers the states `next` and on. Called
    /// every now and then while working on a batch, and until no helper has one.
    pub fn step(&mut self, states: &mut [State], lanes: usize, next: &mut usize) -> Result<(), Stuck> {
        for _ in CORES {
            if let Some(i) = self.jobs[self.turn] {
                if !self.asked {
                    self.csr.wo(SFR_EVENT_SET, GIVE << self.turn);
                    self.asked = true;
                    self.looks = 0;
                }
                if self.level() == 0 {
                    self.looks += 1;
                    return if self.looks < PATIENCE { Ok(()) } else { Err(Stuck) };
                }
                self.take(&mut states[i][..lanes])?;
                self.asked = false;
                self.jobs[self.turn] = None;
            }
            if *next + WORTH <= states.len() {
                self.give(&states[*next], lanes)?;
                self.jobs[self.turn] = Some(*next);
                *next += 1;
            }
            self.turn = (self.turn + 1) % CORES.len();
        }
        Ok(())
    }

    /// The result of the helper whose turn it is; `out` is as it was if it doesn't come.
    fn take(&mut self, out: &mut [u64]) -> Result<(), Stuck> {
        let mut words = [0u32; 50];
        for some in words[..2 * out.len()].chunks_mut(FIFO_DEPTH) {
            self.until(|l| l >= some.len())?;
            some.fill_with(|| self.csr.r(SFR_RXF1));
        }
        for (n, l) in out.iter_mut().enumerate() {
            *l = words[2 * n] as u64 | (words[2 * n + 1] as u64) << 32;
            if COMPLEMENTED.contains(&n) {
                *l = !*l;
            }
        }
        Ok(())
    }

    /// A state for the helper whose turn it is, and how many lanes of the result are wanted.
    fn give(&mut self, s: &State, lanes: usize) -> Result<(), Stuck> {
        let mut differ = 1; // one at least, for the end below
        let last = &mut self.last[self.turn];
        for n in 0..25 {
            if last.as_ref().is_none_or(|l| l[n] != s[n]) {
                differ |= 1 << n;
            }
        }
        // it's still waiting to give a result if it was only just started: it has none
        let start = if last.is_none() { GIVE | TAKE } else { TAKE };
        *last = Some(*s);
        self.csr.wo(SFR_EVENT_SET, start << self.turn);
        self.csr.wo(SFR_TXF1, (2 * lanes as u32) << 25 | differ);
        let mut room = FIFO_DEPTH - 1;
        let top = 31 - differ.leading_zeros() as usize;
        for n in (0..=top).filter(|n| differ >> n & 1 != 0) {
            let l = if COMPLEMENTED.contains(&n) { !s[n] } else { s[n] };
            if room < 2 {
                self.until(|l| l == 0)?;
                room = FIFO_DEPTH;
            }
            self.csr.wo(SFR_TXF1, l as u32);
            if n == top {
                // All but the last word taken: now it needs no event, and can't be done yet. Later it might
                // be, for this thread may be interrupted, and would go on with what the events allow.
                self.until(|l| l == 0)?;
                self.csr.wo(SFR_EVENT_CLR, (GIVE | TAKE) << self.turn);
            }
            self.csr.wo(SFR_TXF1, (l >> 32) as u32);
            room -= 2;
        }
        // before another may use the FIFO
        self.until(|l| l == 0)
    }
}
