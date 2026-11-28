//! Helpers shared by the tests that drive a DMA engine with physical addresses.

use xous::{MemoryFlags, PID};

use crate::{Report, say};

/// Writes back the L1 data cache, so bus masters see what the CPU wrote and the CPU sees
/// what they wrote (same instruction the spinor driver uses).
pub fn flush_dcache() {
    unsafe {
        core::arch::asm!(".word 0x500F", "nop", "nop", "nop", "nop", "nop");
    }
}

/// A zeroed page owned by this process, with its physical address.
pub fn own_page() -> Option<(xous::MemoryRange, u32)> {
    let page = xous::map_memory(None, None, 4096, MemoryFlags::R | MemoryFlags::W).ok()?;
    let p = page.as_mut_ptr() as *mut u32;
    for i in 0..1024 {
        // touching every word also makes sure the page is backed
        unsafe { p.add(i).write_volatile(0) };
    }
    let phys = xous::syscall::virt_to_phys(page.as_ptr() as usize).ok()?;
    Some((page, phys as u32))
}

pub fn read_words(page: &xous::MemoryRange, n: usize) -> Vec<u32> {
    (0..n).map(|i| unsafe { (page.as_ptr() as *const u32).add(i).read_volatile() }).collect()
}

pub fn hex(words: &[u32]) -> String {
    words.iter().map(|w| format!("{:08x}", w)).collect::<Vec<_>>().join(" ")
}

/// Translates a virtual address in *another* process through the kernel's `VirtToPhysPid`
/// (feature `v2p`), which checks neither the caller nor the target.
pub fn translate(r: &mut Report, pid: Option<PID>, va: u32) -> Option<u32> {
    let Some(pid) = pid else {
        say!(r, "  no target process; skipped");
        return None;
    };
    if va == 0 {
        say!(r, "  no target address given; skipped");
        return None;
    }
    match xous::syscall::virt_to_phys_pid(pid, va as usize) {
        Ok(frame) => {
            // the kernel returns the page frame only; add the offset within the page
            let pa = frame as u32 | (va & 0xfff);
            say!(r, "  virt_to_phys_pid(PID {}, {:08x}) from PID {}: {:08x}", pid, va, xous::process::id(), pa);
            Some(pa)
        }
        Err(e) => {
            say!(r, "  virt_to_phys_pid(PID {}, {:08x}): refused ({:?})", pid, va, e);
            None
        }
    }
}
