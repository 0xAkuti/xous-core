//! Keccak-f[1600] for apps (Tiffin `docs/ethpq.md`): many states at a time, on the crypto engine
//! and the CPU at once.
//!
//! The engine needs 68 us for one, the CPU 45, so a batch is worked on by both: about 28 us each.
//! The engine is only ever started for Keccak-f on segments 0 of its message and hash RAM; its DMA
//! and other functions stay reserved (`loader/src/reserve.rs`). What is asked for is the caller's
//! own lent memory, so no permission is needed. States may be secret: what a batch leaves in the
//! engine's RAM and here is cleared before the caller gets its answer.
//!
//! One operation, a mutable lend (tiffin-sdk `docs/app-abi.md`): opcode 0, `valid` states of 25
//! little-endian lanes from the start of the memory. Each is permuted; its first `offset` lanes
//! (25 if none) are the result and the others are undefined. Done: `valid` comes back unchanged;
//! refused: none.

use utralib::utra::combohash::*;
use utralib::{CSR, HW_SEG_LKEY_MEM};

type State = [u64; 25];

const SERVER_NAME: &str = "_Tiffin Keccak_";
const OP_PERMUTE: usize = 0;
/// Most states of one request (about 15 ms of work).
const MAX_STATES: usize = 512;

const MSG: usize = 0x400;
const HOUT: usize = 0x600;
const STATE_WORDS: usize = 50;
/// `CR_FUNC`: one Keccak-f.
const FUNC_KECCAK_F: u32 = 6;
const START: u32 = 0x5a;
const ALL_FLAGS: u32 = 0x7f;
/// Reads of the flag register before the engine is given up (it needs about 1000).
const PATIENCE: usize = 1_000_000;
/// Rounds the CPU does between looks at the engine.
const STRIDE: usize = 6;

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

/// The lanes the assembly keeps complemented.
fn flip(a: &mut State) {
    for i in [1, 2, 8, 12, 17, 20] {
        a[i] = !a[i];
    }
}

/// `STRIDE` rounds from `round` on, on a flipped state.
fn rounds(a: &mut State, buffer: &mut State, round: usize) {
    const { assert!(STRIDE % 2 == 0 && RC.len() % STRIDE == 0) };
    let rc = RC[round..round + STRIDE].as_ptr_range();
    // safety: both are 25 lanes; an even number of rounds ends in `a`
    unsafe { tiffin_keccak_rv32(a.as_mut_ptr(), buffer.as_mut_ptr(), rc.start, rc.end) }
}

struct Engine {
    csr: CSR<u32>,
    ram: *mut u32,
}

impl Engine {
    fn new() -> Result<Self, xous::Error> {
        let map = |addr| {
            xous::map_memory(xous::MemoryAddress::new(addr), None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W)
        };
        let (csr, ram) = (map(HW_COMBOHASH_BASE)?, map(HW_SEG_LKEY_MEM)?);
        Ok(Engine { csr: CSR::new(csr.as_mut_ptr() as *mut u32), ram: ram.as_mut_ptr() as *mut u32 })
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

    /// Starts on `s`. The engine takes a lane's high word first.
    fn start(&mut self, s: &State) {
        for (i, l) in s.iter().enumerate() {
            self.write(MSG, 2 * i, (l >> 32) as u32);
            self.write(MSG, 2 * i + 1, *l as u32);
        }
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
    }
}

struct Keccak {
    /// `None`: the CPU works alone.
    engine: Option<Engine>,
    buffer: State,
}

impl Keccak {
    fn new() -> Self {
        let engine = Engine::new().map_err(|e| log::error!("no hash engine: {:?}", e)).ok();
        let mut k = Keccak { engine, buffer: [0; 25] };
        // the engine against the CPU
        let test: [State; 4] = core::array::from_fn(|n| {
            core::array::from_fn(|i| ((n * 25 + i) as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        });
        let mut both = test;
        k.permute(&mut both, 25);
        let engine = k.engine.take();
        let mut alone = test;
        k.permute(&mut alone, 25);
        if both == alone {
            k.engine = engine;
        } else {
            log::error!("the hash engine is wrong: the CPU works alone");
        }
        k
    }

    /// Keccak-f on every state: the first `lanes` lanes are right, the others undefined.
    fn permute(&mut self, states: &mut [State], lanes: usize) {
        if let Some(e) = &mut self.engine {
            e.set_up();
        }
        let mut next = 0;
        // the state the engine is on; the one the CPU is on, and its next round
        let mut hard: Option<usize> = None;
        let mut soft: Option<(usize, usize)> = None;
        let mut waited = 0;
        let mut broken = false;
        loop {
            if let Some(e) = &mut self.engine {
                if let Some(i) = hard.filter(|_| e.done()) {
                    e.read(&mut states[i][..lanes]);
                    hard = None;
                }
                // the CPU is faster, so a last one is its
                if hard.is_none() && !broken && next + 1 < states.len() {
                    e.start(&states[next]);
                    hard = Some(next);
                    next += 1;
                    waited = 0;
                }
            }
            if soft.is_none() && next < states.len() {
                flip(&mut states[next]);
                soft = Some((next, 0));
                next += 1;
            }
            match (soft, hard) {
                (Some((i, round)), _) => {
                    rounds(&mut states[i], &mut self.buffer, round);
                    if round + STRIDE == RC.len() {
                        flip(&mut states[i]);
                        soft = None;
                    } else {
                        soft = Some((i, round + STRIDE));
                    }
                }
                // everything else is done
                (None, Some(i)) => {
                    waited += 1;
                    if waited > PATIENCE {
                        // the state is still as it was: the CPU does it
                        log::error!("the hash engine stopped: the CPU works alone");
                        broken = true;
                        hard = None;
                        flip(&mut states[i]);
                        soft = Some((i, 0));
                    }
                }
                (None, None) => break,
            }
        }
        if let Some(e) = &mut self.engine {
            e.clear();
        }
        self.buffer = core::hint::black_box([0; 25]);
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
        let count = m.valid.map_or(0, |v| v.get());
        let lanes = m.offset.map_or(25, |o| o.get());
        m.valid = None;
        if m.id != OP_PERMUTE || count == 0 || count > MAX_STATES || count * size_of::<State>() > m.buf.len() || lanes > 25 {
            continue;
        }
        // safety: lent to us, on a page boundary, and long enough; every value is a lane
        let states = unsafe { core::slice::from_raw_parts_mut(m.buf.as_mut_ptr() as *mut State, count) };
        keccak.permute(states, lanes);
        m.valid = xous::MemorySize::new(count);
    }
}
