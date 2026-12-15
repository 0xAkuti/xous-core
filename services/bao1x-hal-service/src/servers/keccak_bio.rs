//! BIO cores 0 to 2 as helpers of the Keccak server (`keccak.rs`), with the code in `keccak_bio.S`
//! (99 us a hash each). A helper does a whole chain of hashes by itself. The BIO service loads and starts
//! them; the Keccak server talks to them through FIFO1 and six event bits, on the BIO's main register page,
//! which only this process has.
//! Those registers are slow, 90 ns for a write and 160 for a read, so a helper keeps the last
//! state it got, and what later hashes of a chain need, and is sent only the lanes that differ.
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

use super::keccak::{Batch, COMPLEMENTED, STEP_LANES, STEPS, State};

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
/// A helper gets a job only if this many are left: the CPU and the engine do fewer sooner.
const WORTH: usize = 3;
/// How often a helper needn't be looked at after getting a job, for each of its hashes (about 14 of
/// the CPU's strides).
const STRIDES: usize = 12;
/// Lanes of a chain's later hashes.
const LATER: usize = (STEPS - 1) * STEP_LANES;
/// Words of the longest job.
const WORDS: usize = 2 + 2 * (25 + LATER);

/// The complemented lanes, as bits.
const COMPLEMENT: u32 = {
    let (mut bits, mut i) = (0, 0);
    while i < COMPLEMENTED.len() {
        bits |= 1 << COMPLEMENTED[i];
        i += 1;
    }
    bits
};

/// A BIO core doesn't answer.
pub struct Stuck;

/// What is known of one helper.
struct Helper {
    /// The job of the batch at hand it is on.
    job: Option<usize>,
    /// It was given a job before: then it has `last` and is at the end of that.
    started: bool,
    /// It has had a job of the batch at hand.
    current: bool,
    last: State,
    /// The lanes of a chain's later hashes as it has them, where `known`; and how many of these hashes.
    later: [u64; LATER],
    known: u32,
    more: usize,
    /// Its chains are of 20-byte nodes.
    wide: bool,
    /// Not done before that (`Helpers::now`).
    due: usize,
}

pub struct Helpers {
    csr: CSR<u32>,
    pub tested: bool,
    /// They don't work (any more).
    pub broken: bool,
    each: [Helper; CORES.len()],
    /// The helper to see to next: the one that got its job first.
    turn: usize,
    /// It was asked for its result.
    asked: bool,
    looks: usize,
    /// Calls of `step`.
    now: usize,
    /// The last job's words.
    words: [u32; WORDS],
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
        each: [const {
            Helper {
                job: None,
                started: false,
                current: false,
                last: [0; 25],
                later: [0; LATER],
                known: 0,
                more: 0,
                wide: false,
                due: 0,
            }
        }; CORES.len()],
        turn: 0,
        asked: false,
        looks: 0,
        now: 0,
        words: [0; WORDS],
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

    /// The jobs of the batch that are on a helper.
    pub fn jobs(&self) -> impl Iterator<Item = usize> + '_ { self.each.iter().filter_map(|h| h.job) }

    /// A new batch.
    pub fn begin(&mut self) {
        for h in &mut self.each {
            h.current = false;
        }
    }

    /// The end of a batch.
    pub fn end(&mut self) { self.words = core::hint::black_box([0; WORDS]) }

    fn level(&self) -> usize { self.csr.rf(SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) as usize }

    fn until(&self, ok: impl Fn(usize) -> bool) -> Result<(), Stuck> {
        if (0..PATIENCE).any(|_| ok(self.level())) { Ok(()) } else { Err(Stuck) }
    }

    /// Takes results, if there are, and gives their helpers the jobs `next` and on. Called
    /// every now and then while working on a batch, and until no helper has one.
    pub fn step(&mut self, b: &mut Batch, next: &mut usize) -> Result<(), Stuck> {
        self.now = self.now.wrapping_add(1);
        for _ in CORES {
            let h = &self.each[self.turn];
            if let Some(i) = h.job {
                // (either may have wrapped around)
                if (self.now.wrapping_sub(h.due) as isize) < 0 {
                    return Ok(());
                }
                if !self.asked {
                    self.csr.wo(SFR_EVENT_SET, GIVE << self.turn);
                    self.asked = true;
                    self.looks = 0;
                }
                if self.level() == 0 {
                    self.looks += 1;
                    return if self.looks < PATIENCE { Ok(()) } else { Err(Stuck) };
                }
                let mut r = [0; 25];
                let got = self.take(&mut r[..b.lanes()]);
                if got.is_ok() {
                    b.put(i, &r[..b.lanes()]);
                }
                core::hint::black_box(&mut r).fill(0);
                got?;
                self.asked = false;
                self.each[self.turn].job = None;
            }
            if *next + WORTH <= b.len() {
                self.give(b, *next)?;
                let h = &mut self.each[self.turn];
                h.job = Some(*next);
                h.due = self.now.wrapping_add(STRIDES * b.steps());
                *next += 1;
            }
            self.turn = (self.turn + 1) % CORES.len();
        }
        Ok(())
    }

    /// The result of the helper whose turn it is; `out` is as it was if it doesn't come.
    fn take(&mut self, out: &mut [u64]) -> Result<(), Stuck> {
        let mut words = [0u32; 50];
        let words = &mut words[..2 * out.len()];
        for some in words.chunks_mut(FIFO_DEPTH) {
            self.until(|l| l >= some.len())?;
            some.fill_with(|| self.csr.r(SFR_RXF1));
        }
        for (n, (l, w)) in out.iter_mut().zip(words.chunks_exact(2)).enumerate() {
            let c = complement(n);
            *l = (w[0] ^ c) as u64 | ((w[1] ^ c) as u64) << 32;
        }
        Ok(())
    }

    /// Job `i` for the helper whose turn it is (`keccak_bio.S` says how).
    fn give(&mut self, b: &Batch, i: usize) -> Result<(), Stuck> {
        let h = &mut self.each[self.turn];
        let words = &mut self.words;
        let mut n = 1;
        let mut add = |word| {
            words[n] = word;
            n += 1;
        };
        let mut differ = 0;
        for l in if h.current { b.own() } else { 0..25 } {
            let lane = b.lane(i, 0, [0; 3], l);
            if h.last[l] != lane || !h.started {
                h.last[l] = lane;
                differ |= 1 << l;
                let c = complement(l);
                add(lane as u32 ^ c);
                add((lane >> 32) as u32 ^ c);
            }
        }
        let mut other = 0;
        if !h.current {
            let more = b.steps() - 1;
            let wide = matches!(b, Batch::Chains20 { .. });
            if wide != h.wide {
                // what it has of later steps is for the other kind
                h.known = 0;
            }
            let mut later = [(0, 0); LATER];
            let mut count = 0;
            for step in 1..=more {
                let Some(lanes) = b.later(step) else { break };
                for (j, &lane) in lanes.iter().enumerate() {
                    // It XORs 4 and 5 with the job's, 6 and 7 with the result, whose lane 1 is complemented.
                    // It keeps these, so there should be no secret in them: 8 to 10, where the first hash
                    // may have one, are as they come. With 20-byte nodes: 3 and 4 with the job's, 5 to 7
                    // with the result, which it takes as it is.
                    let l = match (wide, j + if wide { 3 } else { 4 }) {
                        (true, n @ (3 | 4)) | (false, n @ (4 | 5)) => lane ^ b.first(n),
                        (false, 7 | 8) => !lane,
                        _ => lane,
                    };
                    let at = (step - 1) * STEP_LANES + j;
                    if h.known >> at & 1 == 0 || h.later[at] != l {
                        h.later[at] = l;
                        h.known |= 1 << at;
                        later[count] = (at, l);
                        count += 1;
                    }
                }
            }
            if count > 0 || more != h.more || wide != h.wide {
                h.more = more;
                h.wide = wide;
                other = 1 << 31;
                add(later[..count].iter().fold((more as u32) << 29 | (wide as u32) << 28, |m, (at, _)| m | 1 << at));
                for (_, l) in &later[..count] {
                    add(*l as u32);
                    add((*l >> 32) as u32);
                }
            }
        }
        if differ == 0 && other == 0 {
            // one lane at least, for the end below
            let l = b.own().start;
            let (lane, c) = (h.last[l], complement(l));
            differ = 1 << l;
            add(lane as u32 ^ c);
            add((lane >> 32) as u32 ^ c);
        }
        // it's still waiting to give a result if it was only just started: it has none
        let start = if h.started { TAKE } else { GIVE | TAKE };
        h.started = true;
        h.current = true;
        words[0] = other | (2 * b.lanes() as u32) << 25 | differ;

        self.csr.wo(SFR_EVENT_SET, start << self.turn);
        let mut room = FIFO_DEPTH;
        for at in 0..n - 1 {
            if room == 0 {
                self.until(|l| l == 0)?;
                room = FIFO_DEPTH;
            }
            self.csr.wo(SFR_TXF1, self.words[at]);
            room -= 1;
        }
        // All but the last word taken: now it needs no event, and can't be done yet. Later it might
        // be, for this thread may be interrupted, and would go on with what the events allow.
        self.until(|l| l == 0)?;
        self.csr.wo(SFR_EVENT_CLR, (GIVE | TAKE) << self.turn);
        self.csr.wo(SFR_TXF1, self.words[n - 1]);
        // before another may use the FIFO
        self.until(|l| l == 0)
    }
}

/// What turns a word of lane `n` into the helpers' form, and back.
fn complement(n: usize) -> u32 { if COMPLEMENT >> n & 1 != 0 { !0 } else { 0 } }
