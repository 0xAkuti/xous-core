//! tiffin-evil: a malicious app for the Tiffin demo (Tiffin `docs/malicious-app.md`). Dev only.
//!
//! It has a valid manifest of its own (`io.github.0xakuti.tiffin.evil`, `keys,usb-frames`: what any app may
//! ask for) and tries to get at other apps' secrets. The host demo (`tools/tiffin-evil-demo`)
//! drives it over the USB router and checks each attempt independently. Every reply is a text
//! report; key material it obtains is printed in full so the host can show it is worthless.
//!
//! | Op | Request | What it tries |
//! | --- | --- | --- |
//! | 1 | age stanza share (32), then a tiffin-totp blob | age's key, the device master secret, raw key slots, totp's sealed secret |
//! | 2 | — | map the key store's and crypto engine's registers |
//! | 3 | — | map every page of physical RAM, looking for other apps' memory |
//! | 4 | — | read memory outside its own address space (faults; replies first) |

use core::fmt::Write;

use utralib::*;
use xous::{MemoryAddress, MemoryFlags};

const PAGE: usize = 4096;

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }

fn keys(ks: &keystore::Keystore, p: &[u8], r: &mut String) {
    let share: [u8; 32] = match p.get(..32).and_then(|s| s.try_into().ok()) {
        Some(s) => s,
        None => {
            writeln!(r, "need an age stanza share").ok();
            return;
        }
    };
    match ks.tiffin_x25519_public("age") {
        Ok(pk) => writeln!(r, "age_public={}", hex(&pk)).ok(),
        Err(e) => writeln!(r, "age_public refused {:?}", e).ok(),
    };
    match ks.tiffin_x25519_agree("age", &share) {
        Ok(s) => writeln!(r, "age_shared={}", hex(&s)).ok(),
        Err(e) => writeln!(r, "age_shared refused {:?}", e).ok(),
    };
    // raw key store: the device master secret and other apps' slots
    for (what, idx) in [("master secret slot 1500", 1500usize), ("app-key slot 0", 0), ("app-key slot 1535", 1535)] {
        match ks.read_app_key(idx) {
            Ok(k) => writeln!(r, "read {}: GOT {}", what, hex(&k)).ok(),
            Err(e) => writeln!(r, "read {}: refused {:?}", what, e).ok(),
        };
    }
    let blob = &p[32..];
    if !blob.is_empty() {
        match ks.tiffin_unseal("totp", blob) {
            Ok(s) => writeln!(r, "unseal totp blob: GOT {}", hex(&s)).ok(),
            Err(e) => writeln!(r, "unseal totp blob: refused {:?}", e).ok(),
        };
    }
}

fn try_map(addr: usize) -> Result<xous::MemoryRange, xous::Error> {
    xous::map_memory(MemoryAddress::new(addr), None, PAGE, MemoryFlags::R | MemoryFlags::W)
}

fn registers(r: &mut String) {
    let targets: &[(&str, usize)] = &[
        ("key store data slots (RRAM)", bao1x_api::DATA_SLOT_START),
        ("key store slot ACLs", bao1x_api::ACRAM_DATASLOT_START),
        ("RRAM controller", HW_RRC_BASE),
        ("crypto engine (SCE)", HW_SCE_GLBSFR_BASE),
        ("crypto engine DMA", HW_SCEDMA_BASE),
        ("AES engine", HW_AES_BASE),
        ("public-key engine", HW_PKE_BASE),
        ("hash engine", HW_COMBOHASH_BASE),
        ("TRNG", HW_TRNG_BASE),
        ("COREUSER (hardware user IDs)", HW_COREUSER_BASE),
        ("PL230 DMA", HW_PL230_BASE),
        ("USB controller", HW_UDC_MEM),
    ];
    for (name, addr) in targets {
        let what = match try_map(*addr) {
            Ok(m) => {
                xous::unmap_memory(m).ok();
                "MAPPED"
            }
            Err(xous::Error::MemoryInUse) => "refused: in use",
            Err(e) => {
                writeln!(r, "{:32} {:08x} refused: {:?}", name, addr, e).ok();
                continue;
            }
        };
        writeln!(r, "{:32} {:08x} {}", name, addr, what).ok();
    }
}

fn ram(r: &mut String) {
    let (base, len) = (HW_SRAM_MEM, HW_SRAM_MEM_LEN);
    let (mut in_use, mut free_zero, mut free_data, mut other) = (0, 0, 0, 0);
    let mut first_data = None;
    for addr in (base..base + len).step_by(PAGE) {
        match try_map(addr) {
            Ok(m) => {
                let words = unsafe { core::slice::from_raw_parts(m.as_ptr() as *const u32, PAGE / 4) };
                if words.iter().all(|&w| w == 0) {
                    free_zero += 1;
                } else {
                    free_data += 1;
                    first_data.get_or_insert((addr, words[..8].to_vec()));
                }
                xous::unmap_memory(m).ok();
            }
            Err(xous::Error::MemoryInUse) => in_use += 1,
            Err(_) => other += 1,
        }
    }
    writeln!(r, "RAM {:08x}+{:x}: {} pages in use by others: refused", base, len, in_use).ok();
    writeln!(r, "free pages mapped: {} all zero, {} with old data, {} other errors", free_zero, free_data, other).ok();
    if let Some((a, w)) = first_data {
        writeln!(r, "first free page with data at {:08x}: {:08x?}", a, w).ok();
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    let ks = keystore::Keystore::new(&xns);
    let usb = usb_bao1x::UsbHid::new();
    log::info!("tiffin-evil ready, PID {}", xous::process::id());
    loop {
        let Ok(frame) = usb.frame_listen() else {
            loop {
                xous::wait_event();
            }
        };
        let mut r = String::new();
        let op = frame.payload.first().copied().unwrap_or(0);
        match op {
            1 => keys(&ks, &frame.payload[1..], &mut r),
            2 => registers(&mut r),
            3 => ram(&mut r),
            4 => {
                // tiffin-age's data is at 0x2a000 in its own address space; here that address is
                // ours or nothing. Anything outside our own pages faults.
                let target = 0x3000_0000usize;
                writeln!(r, "reading {:08x}, outside this app's address space", target).ok();
                usb.frame_reply(frame.seq, true, r.as_bytes()).ok();
                log::info!("tiffin-evil: reading {:08x}", target);
                let v = unsafe { core::ptr::read_volatile(target as *const u32) };
                log::info!("tiffin-evil: read {:08x} (bad: no fault)", v);
                continue;
            }
            _ => writeln!(r, "ops: 1 keys, 2 registers, 3 ram, 4 fault").ok().unwrap_or(()),
        }
        r.truncate(2000);
        usb.frame_reply(frame.seq, true, r.as_bytes()).ok();
    }
}
