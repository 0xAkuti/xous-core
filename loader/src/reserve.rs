//! Boot-time reservation of MMIO pages that no process may map.
//!
//! The kernel hands an unowned MMIO page to the first process that asks for it. On dabao no
//! service uses the pages below, so any detached app could map them: the crypto engine and its
//! DMA read any physical address, the PL230 and MDMA are DMA engines, the watchdog and mailbox
//! can reset or disturb the system, and COREUSER maps process IDs to hardware key-slot users.
//!
//! Claiming them from a service at startup would race the apps, which start at the same time.
//! Here the loader records PID 1 (the kernel) as their owner before any process runs, so every
//! `MapMemory` of them from userspace fails with `MemoryInUse`.

use crate::bootconfig::BootConfig;
use crate::{PAGE_SIZE, XousPid, println};

/// Owner recorded for pages no process may map. The kernel never maps these pages itself.
const RESERVED_OWNER: XousPid = 1;
/// usb-bao1x, which runs the touch pads (`bao1x_hal::board::USB_SERVICE_PID`, checked there).
const USB_PID: XousPid = 6;
/// bao1x-hal-service (`bao1x_hal::board::LAST_SERVICE_PID`, checked there).
const HAL_PID: XousPid = 7;

/// `(name, start, length, owner)`. Lengths are rounded up to whole pages.
const RESERVED: &[(&str, usize, usize, XousPid)] = &[
    // Crypto engine segment RAM and SFRs, except the TRNG page (0x4002e000), which the
    // hal-service maps at runtime. Its Keccak server (`servers/keccak.rs`) has the hash engine and
    // the first page of segment RAM; the DMA stays out of everyone's reach.
    ("SCE segment RAM (hash)", 0x4002_0000, PAGE_SIZE, HAL_PID),
    ("SCE segment RAM", 0x4002_1000, 0x7000, RESERVED_OWNER),
    ("SCE global, DMA", 0x4002_8000, 0x3000, RESERVED_OWNER),
    ("SCE hash", 0x4002_b000, PAGE_SIZE, HAL_PID),
    ("SCE PKE, AES", 0x4002_c000, 0x2000, RESERVED_OWNER),
    ("SCE ALU", utralib::HW_ALU_BASE, PAGE_SIZE, RESERVED_OWNER),
    ("PL230 DMA", utralib::HW_PL230_BASE, PAGE_SIZE, RESERVED_OWNER),
    ("MDMA", utralib::HW_MDMA_BASE, PAGE_SIZE, RESERVED_OWNER),
    ("mailbox (APB)", utralib::HW_MBOX_APB_BASE, PAGE_SIZE, RESERVED_OWNER),
    ("mailbox (CSR)", utralib::HW_MAILBOX_BASE, PAGE_SIZE, RESERVED_OWNER),
    ("watchdog", utralib::HW_WDG_INTF_BASE, PAGE_SIZE, RESERVED_OWNER),
    ("COREUSER", utralib::HW_COREUSER_BASE, PAGE_SIZE, RESERVED_OWNER),
    // BIO FIFO pages: a process maps these itself once the BIO service grants it a FIFO, so the
    // service's bookkeeping alone doesn't keep apps out. FIFO2 and FIFO3 carry the touch pads'
    // readings (usb-bao1x, which starts them on first use); FIFO1 carries the states of the
    // hal-service's Keccak (`servers/keccak_bio.rs`), which uses the BIO's main page. FIFO0 is the dev
    // console's BIO loader's, mapped as it starts: whoever has it can also disturb that Keccak's
    // events.
    ("BIO FIFO1", utralib::HW_BIO_FIFO1_BASE, PAGE_SIZE, RESERVED_OWNER),
    ("BIO FIFO2 (refuse pad)", utralib::HW_BIO_FIFO2_BASE, PAGE_SIZE, USB_PID),
    ("BIO FIFO3 (approve pad)", utralib::HW_BIO_FIFO3_BASE, PAGE_SIZE, USB_PID),
    // Pages of the USB controller window that usb-bao1x does not map.
    ("USB controller (unused head)", utralib::HW_UDC_MEM, 0x2000, RESERVED_OWNER),
    // Header page of the apps image, with the apps' Tiffin manifests: the keystore reads it to
    // check app identities (identity.rs), so no app may claim it first.
    ("apps image header", APPS_HEADER, PAGE_SIZE, crate::identity::KEYSTORE_PID),
    // the Tiffin app store: written and read only by the keystore
    (
        "app store",
        bao1x_api::offsets::dabao::TIFFIN_STORE_START,
        bao1x_api::offsets::dabao::TIFFIN_STORE_LEN,
        crate::identity::KEYSTORE_PID,
    ),
    // its second range, above the firmware apps image
    (
        "app store (apps region)",
        bao1x_api::offsets::dabao::TIFFIN_STORE2_START,
        bao1x_api::offsets::dabao::TIFFIN_STORE2_LEN,
        crate::identity::KEYSTORE_PID,
    ),
    // Tiffin app data: written and read only by the keystore
    (
        "app data",
        bao1x_api::offsets::dabao::TIFFIN_DATA_START,
        bao1x_api::offsets::dabao::TIFFIN_DATA_LEN,
        crate::identity::KEYSTORE_PID,
    ),
];

/// The apps image starts one signature block before a page boundary, so its tags start on one.
const APPS_HEADER: usize = bao1x_api::offsets::dabao::APP_RRAM_START + bao1x_api::signatures::SIGBLOCK_LEN;

/// Marks every tracked page of `RESERVED` as owned by its listed owner. Pages outside the
/// tracked regions can't be mapped by anyone and are skipped. A page that is already owned
/// (by a process image) is left alone and reported.
pub fn reserve_peripherals(cfg: &mut BootConfig) {
    for &(name, start, len, owner) in RESERVED {
        let mut reserved = 0;
        let mut untracked = 0;
        let mut addr = start & !(PAGE_SIZE - 1);
        while addr < start + len {
            match tracker_index(cfg, addr) {
                Some(i) if cfg.extra_page_tracker[i] == 0 => {
                    cfg.extra_page_tracker[i] = owner;
                    reserved += 1;
                }
                Some(i) => {
                    println!("  reserve {}: {:08x} already owned by {}", name, addr, cfg.extra_page_tracker[i]);
                }
                None => untracked += 1,
            }
            addr += PAGE_SIZE;
        }
        println!("  reserved {} ({:08x}): {} pages, {} untracked", name, start, reserved, untracked);
    }
}

/// Index of `addr` in the extra page tracker, using the same layout as the kernel
/// (`kernel/src/mem.rs`): regions in order, each `length / PAGE_SIZE` pages.
fn tracker_index(cfg: &BootConfig, addr: usize) -> Option<usize> {
    let mut offset = 0;
    for region in cfg.regions.iter() {
        let rstart = region.start as usize;
        let pages = region.length as usize / PAGE_SIZE;
        if addr >= rstart && addr < rstart + pages * PAGE_SIZE {
            return Some(offset + (addr - rstart) / PAGE_SIZE);
        }
        offset += pages;
    }
    None
}
