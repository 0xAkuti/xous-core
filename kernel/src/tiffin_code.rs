// SPDX-License-Identifier: Apache-2.0
//! Tiffin (dabao): apps kept in the app store run their code from RRAM (Tiffin
//! `docs/app-store.md`).
//!
//! The key service owns the app store's pages. When the app manager starts a stored app, the
//! key service maps the app's read-only pages (code, constants) into the new process at their
//! linked addresses, read-only and, for code, executable: never writable. The pages stay the
//! key service's: the app can't lend or send them on (`MemoryManager::foreign_rom`), unmapping
//! them only drops its own mapping, and when it ends nothing is freed but its page tables. So
//! the app's code takes no RAM, and the key service, which alone writes the store, knows which
//! entries are in use.

use xous_kernel::arch::PAGE_SIZE;
use xous_kernel::{MemoryFlags, PID};

use crate::mem::MemoryManager;
use crate::services::SystemServices;

/// Highest end of a mapping in the app (its stack and heap are above).
const CODE_END: usize = xous_kernel::arch::DEFAULT_HEAP_BASE;
/// Largest mapping in one call.
const MAX_LEN: usize = 4 * 1024 * 1024;

/// Maps `len` bytes at `src` in the caller (`caller`) into `target` at `dest`: read-only, and
/// executable if `exec`. The caller must own every page, outside main RAM, and they must be
/// physically contiguous; `target` must be a process started after boot, with nothing mapped
/// at `dest` yet. All or nothing.
pub fn map_code(caller: PID, target: PID, src: usize, dest: usize, len: usize, exec: bool) -> Result<(), xous_kernel::Error> {
    use xous_kernel::Error::{AccessDenied, BadAddress, BadAlignment, ProcessNotFound, ShareViolation};
    if (src | dest | len) & (PAGE_SIZE - 1) != 0 {
        return Err(BadAlignment);
    }
    if len == 0 || len > MAX_LEN || dest < PAGE_SIZE || dest.checked_add(len).is_none_or(|end| end > CODE_END) {
        return Err(BadAddress);
    }
    if target == caller || crate::services::is_boot_pid(target) {
        return Err(AccessDenied);
    }
    let (caller_map, target_map) = SystemServices::with(|ss| {
        Ok::<_, xous_kernel::Error>((ss.get_process(caller)?.mapping, ss.get_process(target)?.mapping))
    })
    .map_err(|_| ProcessNotFound)?;

    // in the caller's space (current): its own pages, outside main RAM, contiguous
    let phys = crate::arch::mem::virt_to_phys(src).map_err(|_| BadAddress)?;
    MemoryManager::with(|mm| {
        for i in 0..len / PAGE_SIZE {
            let p = crate::arch::mem::virt_to_phys(src + i * PAGE_SIZE).map_err(|_| BadAddress)?;
            if p != phys + i * PAGE_SIZE {
                return Err(BadAddress);
            }
            if mm.is_main_memory(p as *mut u8) || mm.is_peripheral_ram(p) || mm.extra_owner(p) != Some(caller) {
                return Err(ShareViolation);
            }
        }
        Ok(())
    })?;

    let flags = if exec { MemoryFlags::R | MemoryFlags::X } else { MemoryFlags::R };
    let result = MemoryManager::with_mut(|mm| {
        target_map.activate()?;
        let mut mapped = 0;
        let mut result = Ok(());
        while mapped < len / PAGE_SIZE {
            let at = mapped * PAGE_SIZE;
            if let Err(e) = crate::arch::mem::map_page_inner(mm, target, phys + at, dest + at, flags, true) {
                result = Err(e);
                break;
            }
            mapped += 1;
        }
        if result.is_err() {
            for i in 0..mapped {
                crate::arch::mem::unmap_page_inner(mm, dest + i * PAGE_SIZE).ok();
            }
        }
        result
    });
    caller_map.activate().expect("couldn't return to the caller's address space");
    result
}
