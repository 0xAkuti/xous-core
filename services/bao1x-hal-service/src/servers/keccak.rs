//! Keccak-f[1600] for apps (Tiffin `docs/ethpq.md`): many hashes at a time, on the crypto engine,
//! three BIO cores (`keccak_bio.rs`) and the CPU at once.
//!
//! The engine needs 68 us for one, a BIO core 99, the CPU 41, so a batch is worked on by all of them.
//! The engine is only ever started for Keccak-f on segments 0 of its message and hash RAM; its DMA
//! and other functions stay reserved (`loader/src/reserve.rs`). What is asked for is the caller's
//! own lent memory, so no permission is needed. States may be secret: what a batch leaves in the
//! engine's RAM and here is cleared before the caller gets its answer; what it leaves on the BIO, before
//! anyone else's code runs there.
//!
//! Two operations, both mutable lends (tiffin-sdk `docs/app-abi.md`):
//! - opcode 0, `valid` states of 25 little-endian lanes from the start of the memory. Each is permuted; its
//!   first `offset` lanes (25 if none) are the result and the others are undefined.
//! - opcode 1, `valid` chains of `offset` hashes: a head of 64 lanes, then a job of 6 for each ([`Batch`]).
//! - opcode 2, the same for chains of 20-byte nodes ([`Batch::Chains20`]).
//!
//! Done: `valid` comes back unchanged; refused: none.

use utralib::utra::combohash::*;
use utralib::{CSR, HW_SEG_LKEY_MEM};

use super::keccak_bio::{self, CORES, Helpers};

pub type State = [u64; 25];

const SERVER_NAME: &str = "_Tiffin Keccak_";
const OP_PERMUTE: usize = 0;
const OP_CHAINS: usize = 1;
const OP_CHAINS_20: usize = 2;
/// Most states (about 10 ms of work) and chains (65 ms) of one request.
const MAX_STATES: usize = 512;
const MAX_JOBS: usize = 1024;

/// See [`Batch::Chains`].
type Head = [u64; 64];
type Job = [u64; 6];
/// Most hashes of a chain.
pub const STEPS: usize = 4;
/// The lanes of its state a later hash of a chain has from the head.
pub const STEP_LANES: usize = 7;
/// The same, for 20-byte nodes.
pub const STEP_LANES_20: usize = 5;
/// The first lanes of a result a later hash of a chain may need.
pub type Last = [u64; 3];

const MSG: usize = 0x400;
const HOUT: usize = 0x600;
const STATE_WORDS: usize = 50;
/// `CR_FUNC`: one Keccak-f.
const FUNC_KECCAK_F: u32 = 6;
const START: u32 = 0x5a;
const ALL_FLAGS: u32 = 0x7f;
/// Reads of the flag register before the engine is given up (it needs about 1000).
const PATIENCE: usize = 1_000_000;
/// Rounds the CPU does between looks at the others, and how often it needn't look at the engine after
/// starting it (it needs about ten strides).
const STRIDE: usize = 4;
const ENGINE_STRIDES: usize = 8;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b,
    0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000a, 0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

core::arch::global_asm!(include_str!("keccak_rv32.S"));

unsafe extern "C" {
    fn tiffin_keccak_rv32(state: *mut u64, buffer: *mut u64, first: *const u64, end: *const u64);
}

/// The lanes the assembly (the BIO's, too) keeps complemented.
pub const COMPLEMENTED: [usize; 6] = [1, 2, 8, 12, 17, 20];

fn flip(a: &mut State) {
    for i in COMPLEMENTED {
        a[i] = !a[i];
    }
}

/// `n` rounds from `round` on, on a flipped state. The result of an odd number is in `buffer`.
fn rounds(a: &mut State, buffer: &mut State, round: usize, n: usize) {
    let rc = RC[round..round + n].as_ptr_range();
    // safety: both are 25 lanes, and every round writes all of one of them
    unsafe { tiffin_keccak_rv32(a.as_mut_ptr(), buffer.as_mut_ptr(), rc.start, rc.end) }
}

/// The last round's first three lanes.
fn last_round(a: &State) -> Last {
    let c = |x: usize| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    let (c0, c1, c2, c3, c4) = (c(0), c(1), c(2), c(3), c(4));
    let b0 = a[0] ^ c4 ^ c1.rotate_left(1);
    let b1 = (a[6] ^ c0 ^ c2.rotate_left(1)).rotate_left(44);
    let b2 = (a[12] ^ c1 ^ c3.rotate_left(1)).rotate_left(43);
    let b3 = (a[18] ^ c2 ^ c4.rotate_left(1)).rotate_left(21);
    let b4 = (a[24] ^ c3 ^ c0.rotate_left(1)).rotate_left(14);
    [b0 ^ (!b1 & b2) ^ RC[23], b1 ^ (!b2 & b3), b2 ^ (!b3 & b4)]
}

/// A result's first 20 bytes as lanes 5 to 7 of a state have them: from byte 42 on.
fn placed(r: &[u64]) -> [u64; 3] {
    [r[0] << 16, r[0] >> 48 | r[1] << 16, r[1] >> 48 | (r[2] & 0xffff_ffff) << 16]
}

/// What is asked for, and where the results go: a job's only once it is done.
pub enum Batch<'a> {
    /// Each is permuted, and its first `lanes` lanes are wanted.
    States { states: &'a mut [State], lanes: usize },
    /// Chains of `steps` hashes. The head has the first hash's state (25 lanes), then lanes 4 to 10 of the
    /// second, third and fourth's; their other lanes are the first's. A job is XORed into lanes 4 to 9 of its
    /// first state. Of the later ones, lanes 4 and 5 get the same, and 6 and 7 the first two lanes of the
    /// result before. The last result's first two lanes replace the job's first two.
    Chains { head: &'a Head, jobs: &'a mut [Job], steps: usize },
    /// Chains of hashes of 20-byte nodes from byte 42 on (after a 20-byte key and a 22-byte address), of
    /// `steps` hashes. As `Chains`, but later ones have lanes 3 to 7 from the head, from lane 25 on. A job's
    /// first five lanes are XORed into lanes 3 to 7 of its first state; in a later one, its first two into
    /// lanes 3 and 4, and the result before's first 20 bytes into bytes 42 to 61. The last result's 20 bytes
    /// replace the job's lanes 2 to 4 as they would be XORed into lanes 5 to 7.
    Chains20 { head: &'a Head, jobs: &'a mut [Job], steps: usize },
}

impl Batch<'_> {
    pub fn len(&self) -> usize {
        match self {
            Batch::States { states, .. } => states.len(),
            Batch::Chains { jobs, .. } | Batch::Chains20 { jobs, .. } => jobs.len(),
        }
    }

    pub fn steps(&self) -> usize {
        match self {
            Batch::States { .. } => 1,
            Batch::Chains { steps, .. } | Batch::Chains20 { steps, .. } => *steps,
        }
    }

    /// Lanes of a result.
    pub fn lanes(&self) -> usize {
        match self {
            Batch::States { lanes, .. } => *lanes,
            Batch::Chains { .. } => 2,
            Batch::Chains20 { .. } => 3,
        }
    }

    /// The lanes in which the states of this batch may differ.
    pub fn own(&self) -> core::ops::Range<usize> {
        match self {
            Batch::States { .. } => 0..25,
            Batch::Chains { .. } => 4..4 + STEP_LANES,
            Batch::Chains20 { .. } => 3..3 + STEP_LANES_20,
        }
    }

    /// Lane `n` of the state of job `i`'s hash `step`; `last`: the result before it.
    #[inline(always)]
    pub fn lane(&self, i: usize, step: usize, last: Last, n: usize) -> u64 {
        match self {
            Batch::States { states, .. } => states[i][n],
            Batch::Chains { head, jobs, .. } => {
                let later = step > 0 && (4..4 + STEP_LANES).contains(&n);
                let common = if later { head[18 + STEP_LANES * step + n - 4] } else { head[n] };
                match n {
                    6 | 7 if step > 0 => common ^ last[n - 6],
                    4 | 5 => common ^ jobs[i][n - 4],
                    6..=9 if step == 0 => common ^ jobs[i][n - 4],
                    _ => common,
                }
            }
            Batch::Chains20 { head, jobs, .. } => match n {
                3..=7 if step == 0 => head[n] ^ jobs[i][n - 3],
                3 | 4 => head[20 + STEP_LANES_20 * step + n - 3] ^ jobs[i][n - 3],
                5..=7 => head[20 + STEP_LANES_20 * step + n - 3] ^ placed(&last)[n - 5],
                _ => head[n],
            },
        }
    }

    /// That state.
    fn state(&self, i: usize, step: usize, last: Last, out: &mut State) {
        match self {
            Batch::States { states, .. } => *out = states[i],
            Batch::Chains { head, .. } | Batch::Chains20 { head, .. } => {
                out.copy_from_slice(&head[..25]);
                for n in self.own() {
                    out[n] = self.lane(i, step, last, n);
                }
            }
        }
    }

    /// Lane `n` of the first hashes' states, but for the jobs' part.
    pub fn first(&self, n: usize) -> u64 {
        match self {
            Batch::Chains { head, .. } | Batch::Chains20 { head, .. } => head[n],
            _ => 0,
        }
    }

    /// Lanes 4 to 10 (with 20-byte nodes, 3 to 7) of the states of hash `step` (not the first), but for the
    /// jobs' part.
    pub fn later(&self, step: usize) -> Option<&[u64]> {
        match self {
            Batch::Chains { head, .. } => head.get(18 + STEP_LANES * step..)?.get(..STEP_LANES),
            Batch::Chains20 { head, .. } => head.get(20 + STEP_LANES_20 * step..)?.get(..STEP_LANES_20),
            _ => None,
        }
    }

    /// Job `i`'s result, its first [`lanes`](Self::lanes) lanes; where it goes is written to only now.
    pub fn put(&mut self, i: usize, r: &[u64]) {
        match self {
            Batch::States { states, lanes } => states[i][..*lanes].copy_from_slice(r),
            Batch::Chains { jobs, .. } => jobs[i][..2].copy_from_slice(r),
            Batch::Chains20 { jobs, .. } => jobs[i][2..5].copy_from_slice(&placed(r)),
        }
    }
}

struct Engine {
    csr: CSR<u32>,
    ram: *mut u32,
    /// What is in its message RAM, which a permutation leaves as it was.
    last: State,
    /// It got all lanes of a state of the batch at hand.
    started: bool,
}

impl Engine {
    fn new() -> Result<Self, xous::Error> {
        let map = |addr| {
            xous::map_memory(xous::MemoryAddress::new(addr), None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W)
        };
        let (csr, ram) = (map(HW_COMBOHASH_BASE)?, map(HW_SEG_LKEY_MEM)?);
        let mut e = Engine {
            csr: CSR::new(csr.as_mut_ptr() as *mut u32),
            ram: ram.as_mut_ptr() as *mut u32,
            last: [0; 25],
            started: false,
        };
        e.clear();
        Ok(e)
    }

    fn write(&mut self, at: usize, i: usize, w: u32) {
        assert!(i < STATE_WORDS);
        // safety: in the mapped page
        unsafe { self.ram.add(at / 4 + i).write_volatile(w) }
    }

    fn set_up(&mut self) {
        self.csr.wo(SFR_SEGPTR_SEGID_MSG, 0);
        self.csr.wo(SFR_SEGPTR_SEGID_HOUT, 0);
        self.csr.wo(SFR_OPT1, 0);
        self.csr.wo(SFR_OPT2, 1 << 2);
        self.csr.wo(SFR_OPT3, 0);
        self.csr.wfo(SFR_CRFUNC_CR_FUNC, FUNC_KECCAK_F);
    }

    /// Starts on hash `step` of job `i`. The engine takes a lane's high word first.
    fn start(&mut self, b: &Batch, i: usize, step: usize, last: Last) {
        for n in if self.started { b.own() } else { 0..25 } {
            let l = b.lane(i, step, last, n);
            if self.last[n] != l {
                self.last[n] = l;
                self.write(MSG, 2 * n, (l >> 32) as u32);
                self.write(MSG, 2 * n + 1, l as u32);
            }
        }
        self.started = true;
        self.csr.wo(SFR_FR, ALL_FLAGS);
        self.csr.wo(SFR_AR, START);
    }

    fn done(&self) -> bool { self.csr.rf(SFR_FR_MFSM_DONE) != 0 }

    fn read(&self, out: &mut [u64]) {
        assert!(out.len() <= STATE_WORDS / 2);
        for (i, l) in out.iter_mut().enumerate() {
            // safety: in the mapped page
            let word = |i: usize| unsafe { self.ram.add(HOUT / 4 + i).read_volatile() };
            *l = (word(2 * i) as u64) << 32 | word(2 * i + 1) as u64;
        }
    }

    fn clear(&mut self) {
        for i in 0..STATE_WORDS {
            self.write(MSG, i, 0);
            self.write(HOUT, i, 0);
        }
        self.last = core::hint::black_box([0; 25]);
        self.started = false;
    }
}

struct Keccak {
    /// `None`: the CPU works alone.
    engine: Option<Engine>,
    /// What the CPU works on.
    state: State,
    buffer: State,
}

impl Keccak {
    fn new() -> Self {
        let engine = Engine::new().map_err(|e| log::error!("no hash engine: {:?}", e)).ok();
        let mut k = Keccak { engine, state: [0; 25], buffer: [0; 25] };
        if !k.right(None) {
            log::error!("the hash engine is wrong: the CPU works alone");
            k.engine = None;
        }
        k
    }

    /// Whether the engine, and these helpers, get what the CPU gets.
    fn right(&mut self, mut helpers: Option<&mut Helpers>) -> bool {
        let some = |i: usize| (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        // states have some lanes in common with the one before, as usual
        let states: [State; 32] =
            core::array::from_fn(|n| core::array::from_fn(|i| some(n / (i % 7 + 1) * 25 + i)));
        let head: Head = core::array::from_fn(|i| some(1000 + i));
        let jobs: [Job; 32] =
            core::array::from_fn(|n| core::array::from_fn(|i| some(2000 + n / (i % 3 + 1) * 6 + i)));
        let mut try_all = |k: &mut Self, mut helpers: Option<&mut Helpers>| {
            let mut states = Box::new(states);
            k.work(&mut Batch::States { states: &mut states[..], lanes: 25 }, helpers.as_deref_mut());
            let mut jobs = [jobs; 4];
            for (n, (j, steps)) in jobs.iter_mut().zip([STEPS, 2, STEPS, 1]).enumerate() {
                let mut b = if n < 2 {
                    Batch::Chains { head: &head, jobs: &mut j[..], steps }
                } else {
                    Batch::Chains20 { head: &head, jobs: &mut j[..], steps }
                };
                k.work(&mut b, helpers.as_deref_mut());
            }
            (states, jobs)
        };
        let all = try_all(self, helpers.as_deref_mut());
        let engine = self.engine.take();
        let alone = try_all(self, None);
        self.engine = engine;
        all == alone
    }

    /// Keccak for an app.
    fn permute(&mut self, batch: &mut Batch) {
        let mut helpers = keccak_bio::helpers();
        if let Some(h) = helpers.as_mut().filter(|h| !h.tested) {
            h.tested = true;
            if !self.right(Some(&mut *h)) {
                log::error!("the BIO cores' Keccak is wrong");
                h.broken = true;
            } else if !h.broken {
                log::info!("Keccak: on three BIO cores, too");
            }
        }
        self.work(batch, helpers.as_mut().filter(|h| !h.broken));
    }

    /// `permute` with these helpers.
    fn work(&mut self, b: &mut Batch, mut helpers: Option<&mut Helpers>) {
        if let Some(e) = &mut self.engine {
            e.set_up();
        }
        if let Some(h) = helpers.as_mut() {
            h.begin();
        }
        let (steps, lanes) = (b.steps(), b.lanes());
        let mut next = 0;
        // the job and hash the engine is on, and the strides since; the CPU's, and its next round
        let mut hard: Option<(usize, usize)> = None;
        let mut since = 0;
        let mut soft: Option<(usize, usize, usize)> = None;
        // jobs the CPU must do after all, still as they were
        let mut again = [None; CORES.len() + 1];
        let mut waited = 0;
        let mut broken = false;
        loop {
            if let Some(e) = &mut self.engine {
                since += 1;
                if let Some((i, step)) = hard.filter(|_| since > ENGINE_STRIDES && e.done()) {
                    let mut last = [0; 25];
                    e.read(&mut last[..lanes]);
                    if step + 1 < steps {
                        e.start(b, i, step + 1, [last[0], last[1], last[2]]);
                        hard = Some((i, step + 1));
                        since = 0;
                        waited = 0;
                    } else {
                        b.put(i, &last[..lanes]);
                        hard = None;
                    }
                    core::hint::black_box(&mut last).fill(0);
                }
                // the CPU is faster, so a last one is its
                if hard.is_none() && !broken && next + 1 < b.len() {
                    e.start(b, next, 0, [0; 3]);
                    hard = Some((next, 0));
                    next += 1;
                    since = 0;
                    waited = 0;
                }
            }
            if let Some(h) = helpers.as_mut() {
                if h.step(b, &mut next).is_err() {
                    log::error!("the BIO cores' Keccak stopped");
                    for (a, i) in again.iter_mut().zip(h.jobs()) {
                        *a = Some(i);
                    }
                    h.clear();
                    h.broken = true;
                    helpers = None;
                }
            }
            if soft.is_none() {
                let i = again.iter_mut().find_map(|a| a.take()).or((next < b.len()).then_some(next));
                next += (i == Some(next)) as usize;
                if let Some(i) = i {
                    b.state(i, 0, [0; 3], &mut self.state);
                    flip(&mut self.state);
                    soft = Some((i, 0, 0));
                }
            }
            match (soft, hard) {
                (Some((i, step, round)), _) if round + STRIDE < RC.len() => {
                    const { assert!(STRIDE % 2 == 0 && RC.len() % STRIDE == 0) };
                    rounds(&mut self.state, &mut self.buffer, round, STRIDE);
                    soft = Some((i, step, round + STRIDE));
                }
                // the last rounds
                (Some((i, step, round)), _) => {
                    soft = None;
                    if lanes > 3 {
                        rounds(&mut self.state, &mut self.buffer, round, STRIDE);
                        flip(&mut self.state);
                        b.put(i, &self.state[..lanes]);
                    } else {
                        rounds(&mut self.state, &mut self.buffer, round, STRIDE - 1);
                        flip(&mut self.buffer);
                        let last = last_round(&self.buffer);
                        if step + 1 < steps {
                            b.state(i, step + 1, last, &mut self.state);
                            flip(&mut self.state);
                            soft = Some((i, step + 1, 0));
                        } else {
                            b.put(i, &last[..lanes]);
                        }
                    }
                }
                // everything else is done, or on the BIO
                (None, Some((i, _))) => {
                    waited += 1;
                    if waited > PATIENCE {
                        log::error!("the hash engine stopped");
                        broken = true;
                        hard = None;
                        again[CORES.len()] = Some(i);
                    }
                }
                (None, None) if helpers.as_ref().is_some_and(|h| h.jobs().next().is_some()) => {}
                (None, None) => break,
            }
        }
        if let Some(e) = &mut self.engine {
            e.clear();
        }
        self.state = core::hint::black_box([0; 25]);
        self.buffer = core::hint::black_box([0; 25]);
        if let Some(h) = helpers.as_mut() {
            h.end();
        }
        if broken {
            self.engine = None;
        }
    }
}

pub fn start_keccak_service() {
    std::thread::spawn(|| keccak_service());
}

fn keccak_service() -> ! {
    let mut keccak = Keccak::new();
    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns.register_name(SERVER_NAME, None).expect("can't register server");
    let mut msg_opt = None;
    loop {
        xous::reply_and_receive_next(sid, &mut msg_opt).unwrap();
        let Some(msg) = msg_opt.as_mut() else { continue };
        let xous::Message::MutableBorrow(m) = &mut msg.body else { continue };
        let count = m.valid.take().map_or(0, |v| v.get());
        let Some(mut batch) = asked(m, count) else { continue };
        keccak.permute(&mut batch);
        m.valid = xous::MemorySize::new(count);
    }
}

/// What a message asks for, if that is all right.
fn asked<'a>(m: &mut xous::MemoryMessage, count: usize) -> Option<Batch<'a>> {
    let room = m.buf.len();
    let start = m.buf.as_mut_ptr();
    let offset = m.offset.map(|o| o.get());
    if count == 0 {
        return None;
    }
    match m.id {
        OP_PERMUTE => {
            let lanes = offset.unwrap_or(25);
            if count > MAX_STATES || count * size_of::<State>() > room || lanes > 25 {
                return None;
            }
            // safety: lent to us, on a page boundary, and long enough; every value is a lane
            let states = unsafe { core::slice::from_raw_parts_mut(start as *mut State, count) };
            Some(Batch::States { states, lanes })
        }
        OP_CHAINS | OP_CHAINS_20 => {
            let steps = offset?;
            if count > MAX_JOBS || size_of::<Head>() + count * size_of::<Job>() > room || steps > STEPS {
                return None;
            }
            // safety: as above; the jobs start where the head ends
            let (head, jobs) = unsafe {
                let jobs = start.add(size_of::<Head>()) as *mut Job;
                (&*(start as *const Head), core::slice::from_raw_parts_mut(jobs, count))
            };
            Some(if m.id == OP_CHAINS { Batch::Chains { head, jobs, steps } } else { Batch::Chains20 { head, jobs, steps } })
        }
        _ => None,
    }
}
