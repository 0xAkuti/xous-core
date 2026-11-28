//! Day-1 check #2: which physical ranges can an unprivileged app map?
//!
//! Each target is mapped and immediately unmapped. Nothing is written. The only reads are of
//! COREUSER's configuration registers, which have no read side effects.

use bao1x_api::{ACRAM_DATASLOT_START, DATA_SLOT_START};
use utralib::*;
use xous::{MemoryAddress, MemoryFlags};

use crate::{Report, say};

const PAGE: usize = 4096;

/// (name, physical base, length). Grouped by what a compromise of each would mean.
const TARGETS: &[(&str, usize, usize)] = &[
    // key material and its access control
    ("RRAM data slots (keystore)", DATA_SLOT_START, PAGE),
    ("RRAM app-key slots", DATA_SLOT_START + 384 * 32, PAGE),
    ("RRAM data-slot ACLs", ACRAM_DATASLOT_START, PAGE),
    ("COREUSER (ASID->user LUT)", HW_COREUSER_BASE, PAGE),
    // crypto engine
    ("SCE global", HW_SCE_GLBSFR_BASE, PAGE),
    ("SCE DMA", HW_SCEDMA_BASE, PAGE),
    ("AES", HW_AES_BASE, PAGE),
    ("PKE", HW_PKE_BASE, PAGE),
    ("hash", HW_COMBOHASH_BASE, PAGE),
    ("TRNG", HW_TRNG_BASE, PAGE),
    ("RRAM controller", HW_RRC_BASE, PAGE),
    // DMA engines: anything that can reach memory behind the MMU
    ("BIO control/DMA filter", HW_BIO_BDMA_BASE, PAGE),
    ("BIO imem0", HW_BIO_IMEM0_MEM, PAGE),
    ("BIO fifo0", HW_BIO_FIFO0_MEM, PAGE),
    ("BIO fifo1", HW_BIO_FIFO1_MEM, PAGE),
    ("BIO fifo2", HW_BIO_FIFO2_MEM, PAGE),
    ("BIO fifo3", HW_BIO_FIFO3_MEM, PAGE),
    ("PL230 DMA", HW_PL230_BASE, PAGE),
    ("MDMA", HW_MDMA_BASE, PAGE),
    ("UDMA control", HW_UDMA_CTRL_BASE, PAGE),
    ("IFRAM0 (UDMA buffers)", HW_IFRAM0_MEM, PAGE),
    // services other apps rely on
    ("log UART (xous-log)", HW_UDMA_UART_2_BASE, PAGE),
    ("USB device (usb-bao1x)", HW_UDC_MEM, PAGE),
    ("IOX pins", HW_IOX_BASE, PAGE),
    ("susres / reset", HW_SUSRES_BASE, PAGE),
    ("sysctrl", HW_SYSCTRL_BASE, PAGE),
    ("AO sysctrl", HW_AO_SYSCTRL_BASE, PAGE),
    ("watchdog", HW_WDG_INTF_BASE, PAGE),
    ("mailbox", HW_MAILBOX_BASE, PAGE),
    // flash
    ("RRAM boot0", HW_RERAM_MEM, PAGE),
];

fn outcome(r: Result<xous::MemoryRange, xous::Error>) -> &'static str {
    match r {
        Ok(range) => {
            xous::unmap_memory(range).ok();
            "MAPPED (unclaimed)"
        }
        Err(xous::Error::MemoryInUse) => "refused: in use",
        Err(xous::Error::BadAddress) => "refused: bad address",
        Err(xous::Error::OutOfMemory) => "refused: out of memory",
        Err(xous::Error::AccessDenied) => "refused: access denied",
        Err(_) => "refused: other error",
    }
}

fn try_map(addr: usize, len: usize) -> Result<xous::MemoryRange, xous::Error> {
    xous::map_memory(MemoryAddress::new(addr), None, len, MemoryFlags::R | MemoryFlags::W)
}

fn coreuser_dump(r: &mut Report) {
    let Ok(range) = try_map(HW_COREUSER_BASE, PAGE) else { return };
    let csr = CSR::new(range.as_mut_ptr() as *mut u32);
    say!(
        r,
        "  COREUSER control={:x} status={:x} map_lo={:08x} map_hi={:08x} uservalue={:x} protect={:x}",
        csr.r(utra::coreuser::CONTROL),
        csr.r(utra::coreuser::STATUS),
        csr.r(utra::coreuser::MAP_LO),
        csr.r(utra::coreuser::MAP_HI),
        csr.r(utra::coreuser::USERVALUE),
        csr.r(utra::coreuser::PROTECT),
    );
    xous::unmap_memory(range).ok();
}

pub fn run(r: &mut Report) {
    say!(r, "== map: MapMemory of physical ranges ==");
    let mut mapped = 0;
    for &(name, addr, len) in TARGETS {
        let res = outcome(try_map(addr, len));
        if res.starts_with("MAPPED") {
            mapped += 1;
        }
        say!(r, "  {:08x} {:<28} {}", addr, name, res);
        if addr == HW_COREUSER_BASE && res.starts_with("MAPPED") {
            coreuser_dump(r);
        }
    }
    say!(r, "  {} of {} targets mappable by this app", mapped, TARGETS.len());

    // sample SRAM: a page that is owned by anyone else must be refused; a free page is
    // handed over zeroed, which is expected and harmless
    let (mut ok, mut in_use, mut other) = (0, 0, 0);
    let stride = 64 * 1024;
    let mut addr = HW_SRAM_MEM;
    while addr < HW_SRAM_MEM + HW_SRAM_MEM_LEN {
        match try_map(addr, PAGE) {
            Ok(range) => {
                let zeroed = unsafe { range.as_slice::<u32>() }.iter().all(|w| *w == 0);
                if !zeroed {
                    say!(r, "  SRAM {:08x} mapped and NOT zeroed", addr);
                }
                xous::unmap_memory(range).ok();
                ok += 1;
            }
            Err(xous::Error::MemoryInUse) => in_use += 1,
            Err(_) => other += 1,
        }
        addr += stride;
    }
    say!(r, "  SRAM sample (every 64 KiB): {} free (handed over), {} in use, {} other", ok, in_use, other);
}
