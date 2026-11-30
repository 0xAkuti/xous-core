// SPDX-License-Identifier: Apache-2.0
//! Tiffin (dabao): RAM for apps (Tiffin `docs/ram.md`).
//!
//! - **Limits.** The app manager sets the most RAM an app may hold (its manifest says how much);
//!   a page beyond it is refused, so the app runs out on its own instead of starving the rest.
//! - **Reserve.** The last `RESERVE_PAGES` free pages go only to processes started at boot (the
//!   services), so the USB service and the key service can always grow a little.
//! - **Exits.** When an app ends, a record says why (exit, crash, out of RAM, ended by the
//!   manager) and how much RAM it held, for the app manager to report and restart it.
//!
//! An app refused a page at a fault ends (the fault can't be served); a refused `MapMemory`
//! returns `OutOfMemory` to it. Processes started at boot have no limit.

use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use xous_kernel::PID;

use crate::arch::process::MAX_PROCESS_COUNT;

/// Free pages only boot processes may take (64 KiB).
pub const RESERVE_PAGES: usize = 16;

/// Why an app ended (`TakeExit` platform call; duplicated in usb-bao1x `manager.rs`).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Why {
    /// It called `TerminateProcess` (returned from main, or `exit`).
    Exit = 1,
    /// An exception it didn't handle.
    Crash = 2,
    /// A page it needed was refused (its limit, or no RAM left), and it ended.
    OutOfMemory = 3,
    /// The app manager ended it.
    Killed = 4,
}

/// Limit per PID, in pages; 0 = none.
static LIMIT: [AtomicU16; MAX_PROCESS_COUNT] = [const { AtomicU16::new(0) }; MAX_PROCESS_COUNT];
/// Most pages the PID held at once (apps only), for choosing a manifest's `ram`.
static PEAK: [AtomicU16; MAX_PROCESS_COUNT] = [const { AtomicU16::new(0) }; MAX_PROCESS_COUNT];
/// Set when a page was refused to the PID; makes its exit an `OutOfMemory`.
static REFUSED: [AtomicBool; MAX_PROCESS_COUNT] = [const { AtomicBool::new(false) }; MAX_PROCESS_COUNT];
/// Set while the kernel serves a page fault it took itself: a refusal there would stop the
/// kernel, so limits and the reserve don't apply (only real exhaustion does).
pub static KERNEL_FAULT: AtomicBool = AtomicBool::new(false);

fn idx(pid: PID) -> usize { pid.get() as usize - 1 }

pub fn set_limit(pid: PID, pages: usize) { LIMIT[idx(pid)].store(pages.min(u16::MAX as usize) as u16, Ordering::Relaxed); }

/// Whether `pid` may take one more page, with `free` pages free; `used` counts its pages.
/// Remembers a refusal, and the most pages an app held.
pub fn admit(pid: PID, free: usize, used: impl FnOnce() -> usize) -> bool {
    if crate::services::is_boot_pid(pid) {
        return true;
    }
    let used = used();
    let limit = LIMIT[idx(pid)].load(Ordering::Relaxed) as usize;
    let ok = KERNEL_FAULT.load(Ordering::Relaxed) || (free > RESERVE_PAGES && (limit == 0 || used < limit));
    if ok {
        PEAK[idx(pid)].fetch_max((used + 1).min(u16::MAX as usize) as u16, Ordering::Relaxed);
    } else {
        REFUSED[idx(pid)].store(true, Ordering::Relaxed);
    }
    ok
}

/// Most bytes `pid` held at once (0 for boot processes).
pub fn peak(pid: PID) -> usize { PEAK[idx(pid)].load(Ordering::Relaxed) as usize * xous_kernel::arch::PAGE_SIZE }

/// Remembers that a page was refused to `pid` (no RAM at all).
pub fn refused(pid: PID) { REFUSED[idx(pid)].store(true, Ordering::Relaxed); }

/// One ended app.
#[derive(Copy, Clone)]
pub struct Exit {
    pub pid: u8,
    pub why: Why,
    /// RAM it held when it ended, in bytes.
    pub bytes: u32,
    /// Its exit code (`Why::Exit`), else 0.
    pub code: u32,
}

const EXITS: usize = 8;
/// The kernel runs with interrupts off and on one core: no other access while it runs.
static mut RING: [Option<Exit>; EXITS] = [None; EXITS];

/// Records that `pid` (an app, not a boot process) ended, and clears its limit. A full ring
/// drops the oldest record.
pub fn record(pid: PID, why: Why, bytes: usize, code: u32) {
    let i = idx(pid);
    let why = if REFUSED[i].swap(false, Ordering::Relaxed) && why != Why::Killed { Why::OutOfMemory } else { why };
    LIMIT[i].store(0, Ordering::Relaxed);
    PEAK[i].store(0, Ordering::Relaxed);
    if crate::services::is_boot_pid(pid) {
        return;
    }
    let e = Exit { pid: pid.get(), why, bytes: bytes as u32, code };
    unsafe {
        let ring = &mut *(&raw mut RING);
        match ring.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(e),
            None => {
                ring.rotate_left(1);
                ring[EXITS - 1] = Some(e);
            }
        }
    }
}

/// The oldest exit record, removed.
pub fn take() -> Option<Exit> {
    unsafe {
        let ring = &mut *(&raw mut RING);
        let e = ring[0].take();
        if e.is_some() {
            ring.rotate_left(1);
        }
        e
    }
}
