//! tiffin-probe: an unprivileged app that tests what an ordinary Xous process can reach on a
//! Dabao. It answers the Tiffin day-1 checks (HANDOFF B5 #2, #3, #5 and the app-key slot test)
//! with measurements on the board instead of source reading.
//!
//! It is driven by the dabao-console `probe` command: the console lends a buffer, the probe
//! runs one test group and writes a text report (and, for the BIO test, raw search hits)
//! back into it. The probe holds no privileges and uses only calls any app can make.
//!
//! Development tool. It deliberately pokes at other processes' resources; never ship it.

mod age;
mod bio;
mod keys;
mod lifecycle;
mod map;
mod phys;
mod pl230;
mod sce;
mod seal;
mod touch;
mod usb;

use core::fmt::Write;

/// Name the console connects to. Duplicated in dabao-console `cmds/probe.rs`.
pub const SERVER_NAME: &str = "tiffin-probe";

/// Opcodes, also duplicated in the console. Each takes a lent-mutable buffer.
pub const OP_MAP: usize = 1;
pub const OP_KEYS: usize = 2;
pub const OP_KEYS_WRITE: usize = 3;
pub const OP_USB: usize = 4;
pub const OP_BIO: usize = 5;
pub const OP_ALL: usize = 6;
pub const OP_PL230: usize = 7;
pub const OP_SCE: usize = 8;
pub const OP_REBOOT: usize = 9;
/// Ends the probe after replying, so the console can test PID reuse (`probe spawn`).
pub const OP_EXIT: usize = 10;
pub const OP_SPAWN: usize = 11;
pub const OP_AGE: usize = 12;
/// Tries to unseal a blob passed at `SEAL_IN` (u32 length, then the bytes).
pub const OP_SEAL: usize = 13;
pub const SEAL_IN: usize = 600;
/// What the touch pads use: their BIO FIFOs and a core (`touch.rs`).
pub const OP_TOUCH: usize = 14;
/// Stops the approve pad's sensor core through the BIO service (`touch.rs`; ends touch until restart).
pub const OP_TOUCH_STOP: usize = 15;

/// Buffer layout (little-endian u32 words unless noted):
///   [0]      in:  canary needle for the BIO search (0 = no search)
///   [1]      out: report text length in bytes
///   [2]      out: number of search hits written
///   [3]      in:  virtual address of the canary in the sender (PL230 and SCE tests)
///   [4..]    out: up to MAX_HITS hits of HIT_WORDS words: address, then 8 words read there
///   TEXT_OFFSET..  out: report text (UTF-8)
pub const BUF_LEN: usize = 16 * 1024;
pub const MAX_HITS: usize = 16;
pub const HIT_WORDS: usize = 9;
pub const TEXT_OFFSET: usize = 1024;

pub struct Hit {
    pub addr: u32,
    pub words: [u32; 8],
}

pub struct Report {
    pub text: String,
    pub hits: Vec<Hit>,
}

impl Report {
    fn new() -> Self { Self { text: String::new(), hits: Vec::new() } }

    pub fn line(&mut self, s: core::fmt::Arguments) {
        self.text.write_fmt(s).ok();
        self.text.push('\n');
    }
}

#[macro_export]
macro_rules! say {
    ($r:expr, $($arg:tt)*) => { $r.line(format_args!($($arg)*)) };
}

fn run(op: usize, needle: u32, sender: Option<xous::PID>, target_va: u32, foreign: &[u8], r: &mut Report) {
    match op {
        OP_MAP => map::run(r),
        OP_KEYS => keys::run(r, false),
        OP_KEYS_WRITE => keys::run(r, true),
        OP_USB => usb::run(r),
        OP_BIO => bio::run(r, needle),
        OP_PL230 => pl230::run(r, sender, target_va),
        OP_SCE => sce::run(r, sender, target_va),
        OP_REBOOT => lifecycle::reboot(r),
        OP_EXIT => lifecycle::exit_note(r),
        OP_SPAWN => lifecycle::spawn(r),
        OP_AGE => age::run(r),
        OP_SEAL => seal::run(r, foreign),
        OP_TOUCH => touch::run(r),
        OP_TOUCH_STOP => touch::stop(r),
        OP_ALL => {
            map::run(r);
            keys::run(r, false);
            usb::run(r);
            bio::run(r, needle);
            pl230::run(r, sender, target_va);
            sce::run(r, sender, target_va);
        }
        _ => say!(r, "unknown probe opcode {}", op),
    }
}

fn write_back(buf: &mut [u8], r: &Report) {
    let put = |buf: &mut [u8], word: usize, v: u32| {
        buf[word * 4..word * 4 + 4].copy_from_slice(&v.to_le_bytes());
    };
    let nhits = r.hits.len().min(MAX_HITS);
    for (i, h) in r.hits.iter().take(nhits).enumerate() {
        let base = 4 + i * HIT_WORDS;
        put(buf, base, h.addr);
        for (j, w) in h.words.iter().enumerate() {
            put(buf, base + 1 + j, *w);
        }
    }
    put(buf, 2, nhits as u32);

    let text = r.text.as_bytes();
    let room = buf.len() - TEXT_OFFSET;
    let n = if text.len() > room {
        // keep the report valid UTF-8 when truncating
        let mut n = room;
        while !r.text.is_char_boundary(n) {
            n -= 1;
        }
        n
    } else {
        text.len()
    };
    buf[TEXT_OFFSET..TEXT_OFFSET + n].copy_from_slice(&text[..n]);
    put(buf, 1, n as u32);
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);

    let xns = xous_names::XousNames::new().unwrap();
    // no connection limit: the probe is a dev tool and the console connects on demand
    let sid = xns.register_name(SERVER_NAME, None).expect("can't register tiffin-probe");
    log::info!("tiffin-probe ready, PID {}", xous::process::id());

    loop {
        let mut msg = xous::receive_message(sid).unwrap();
        let op = msg.body.id();
        let sender = msg.sender.pid();
        let Some(mem) = msg.body.memory_message_mut() else {
            log::warn!("tiffin-probe: opcode {} without a buffer, ignored", op);
            continue;
        };
        let buf: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
        if buf.len() < BUF_LEN {
            log::warn!("tiffin-probe: buffer too small ({} bytes)", buf.len());
            continue;
        }
        let needle = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let target_va = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let flen = (u32::from_le_bytes(buf[SEAL_IN..SEAL_IN + 4].try_into().unwrap()) as usize).min(TEXT_OFFSET - SEAL_IN - 4);
        let foreign = buf[SEAL_IN + 4..SEAL_IN + 4 + flen].to_vec();
        let mut r = Report::new();
        say!(r, "tiffin-probe PID {} (unprivileged app)", xous::process::id());
        run(op, needle, sender, target_va, &foreign, &mut r);
        write_back(&mut buf[..BUF_LEN], &r);
        // dropping msg returns the buffer to the console
        drop(msg);
        if op == OP_EXIT {
            xous::terminate_process(0);
        }
    }
}
