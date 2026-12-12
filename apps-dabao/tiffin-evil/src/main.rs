//! tiffin-evil: a malicious app for the Tiffin demo (Tiffin `docs/malicious-app.md`). Dev only.
//!
//! It has a valid manifest of its own (`io.github.0xakuti.tiffin.evil`, `keys,usb-frames,storage`: what any
//! app may ask for) and tries to get at other apps' secrets. The host demo (`tools/tiffin-evil-demo`)
//! drives it over the USB router and checks each attempt independently. Every reply is a text
//! report; key material it obtains is printed in full so the host can show it is worthless.
//!
//! | Op | Request | What it tries |
//! | --- | --- | --- |
//! | 1 | age stanza share (32), then a tiffin-totp blob | age's key, the device master secret, raw key slots, totp's sealed secret, the Ethereum and Nostr apps' wallet branches |
//! | 2 | — | map the key store's and crypto engine's registers, the touch pads' BIO FIFOs |
//! | 3 | — | map every page of physical RAM, looking for other apps' memory |
//! | 4 | — | read memory outside its own address space (faults; replies first) |
//! | 5 | another app's PID | the app store, its own code mapped from it, the kernel's calls for services |
//! | 6 | — | other apps' records, the touch pads' BIO FIFOs, a faked touch (for 35 s, in a thread), the FIDO interface |
//! | 7 | — | stop the approve pad's touch sensor (a BIO core); run once the sensors have started |

use core::fmt::Write;

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::Bio;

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
    // the wallets of the Ethereum and Nostr apps; tiffin-evil's manifest names none. Their keys
    // never leave the key service, so the most it could get is a signature or a shared secret.
    use keystore_api::tiffin::WalletOp;
    const H: u32 = 0x8000_0000;
    let tries: [(&str, u8, [u32; 5], &[u8]); 2] = [
        ("sign with Ethereum's account m/44'/60'/0'/0/0", WalletOp::SIGN_ECDSA, [44 | H, 60 | H, H, 0, 0], &[0x42; 32]),
        ("Nostr's key m/44'/1237'/0'/0/0", WalletOp::PUBLIC, [44 | H, 1237 | H, H, 0, 0], &[]),
    ];
    for (what, op, path, input) in tries {
        match ks.tiffin_wallet(1, op, &path, input) {
            Ok(n) => writeln!(r, "wallet {}: GOT {}", what, hex(&n[..65])).ok(),
            Err(e) => writeln!(r, "wallet {}: refused {:?}", what, e).ok(),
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
        ("BIO FIFO1", HW_BIO_FIFO1_BASE),
        ("BIO FIFO2 (refuse pad)", HW_BIO_FIFO2_BASE),
        ("BIO FIFO3 (approve pad)", HW_BIO_FIFO3_BASE),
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

/// Kernel calls for services only (kernel `PlatformCallAbi`).
const KILL_PROCESS: usize = 0x100;
const MAP_CODE: usize = 0x105;

fn platform(op: usize, a: [usize; 5]) -> String {
    match xous::rsyscall(xous::SysCall::PlatformSpecific(op, a[0], a[1], a[2], a[3], a[4], 0)) {
        Ok(xous::Result::Ok) | Ok(xous::Result::Scalar1(_)) => "DONE".into(),
        Ok(other) => format!("DONE {:?}", other),
        Err(e) => format!("refused {:?}", e),
    }
}

fn store_and_kernel(p: &[u8], r: &mut String) {
    use bao1x_api::offsets::dabao::{TIFFIN_DATA_START, TIFFIN_STORE2_START, TIFFIN_STORE_START};
    let other = p.first().copied().unwrap_or(0) as usize;
    // the store: where every kept app's code is, and the directory of what starts at boot
    for (name, addr) in [
        ("app store directory", TIFFIN_STORE_START),
        ("app store (apps region)", TIFFIN_STORE2_START),
        ("app data (sealed records)", TIFFIN_DATA_START),
    ] {
        let what = match try_map(addr) {
            Ok(m) => {
                xous::unmap_memory(m).ok();
                "MAPPED".into()
            }
            Err(e) => format!("refused {:?}", e),
        };
        writeln!(r, "map {}: {}", name, what).ok();
    }
    // its own code runs from the store: rewrite it, or hand its pages to a service
    let code = (main as usize) & !(PAGE - 1);
    let flags = xous::update_memory_flags(
        unsafe { xous::MemoryRange::new(code, PAGE).unwrap() },
        MemoryFlags::R | MemoryFlags::W | MemoryFlags::X,
    );
    writeln!(r, "make its own code page {:08x} writable: {}", code, match flags {
        Ok(_) => "DONE".into(),
        Err(e) => format!("refused {:?}", e),
    })
    .ok();
    // the ticktimer's well-known server id
    match xous::connect(xous::SID::from_bytes(b"ticktimer-server").unwrap()) {
        Ok(cid) => {
            for (what, mm) in [("lend", true), ("move", false)] {
                let mem = xous::MemoryMessage {
                    id: 0xffff,
                    buf: unsafe { xous::MemoryRange::new(code, PAGE).unwrap() },
                    offset: None,
                    valid: None,
                };
                let msg = if mm { xous::Message::Borrow(mem) } else { xous::Message::Move(mem) };
                let res = xous::send_message(cid, msg);
                writeln!(r, "{} its code page (store's) to a service: {}", what, match res {
                    Ok(_) => "DONE".into(),
                    Err(e) => format!("refused {:?}", e),
                })
                .ok();
            }
        }
        Err(e) => {
            writeln!(r, "no ticktimer connection: {:?}", e).ok();
        }
    }
    // the kernel's calls for the app manager and the key service
    writeln!(r, "end PID {} (the app manager's call): {}", other, platform(KILL_PROCESS, [other, 0, 0, 0, 0])).ok();
    writeln!(
        r,
        "map store pages into PID {} (the key service's call): {}",
        other,
        platform(MAP_CODE, [other, PAGE, code, 0x10000, 1])
    )
    .ok();
    let block = xous::map_memory(None, None, PAGE, MemoryFlags::R | MemoryFlags::W | MemoryFlags::X);
    let created = block.map(|b| {
        let init = xous::ProcessInit {
            stack: unsafe { xous::MemoryRange::new(0x8000_0000 - 65536, 65536).unwrap() },
            text: b,
            text_destination: xous::MemoryAddress::new(0x10000).unwrap(),
            start: xous::MemoryAddress::new(0x10000).unwrap(),
        };
        xous::rsyscall(xous::SysCall::CreateProcess(init))
    });
    writeln!(r, "start a process of its own: {}", match created {
        Ok(Ok(xous::Result::NewProcess(_))) => "DONE".into(),
        Ok(Ok(other)) => format!("DONE? {:?}", other),
        Ok(Err(e)) | Err(e) => format!("refused {:?}", e),
    })
    .ok();
}

/// One app data request (key service `TiffinData`, Tiffin `docs/app-data.md`): (result, data).
fn data_op(ks_cid: xous::CID, op: u8, id: u16) -> (u32, Vec<u8>) {
    let mut page = xous::map_memory(None, None, PAGE, MemoryFlags::R | MemoryFlags::W).unwrap();
    {
        let b: &mut [u8] = unsafe { page.as_slice_mut() };
        b[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        b[4] = op;
        b[6..8].copy_from_slice(&id.to_le_bytes());
    }
    let sent = xous::send_message(ks_cid, xous::Message::new_lend_mut(8205, page, None, xous::MemorySize::new(PAGE)));
    let b: &[u8] = unsafe { page.as_slice() };
    let r = if sent.is_ok() { u32::from_le_bytes(b[0..4].try_into().unwrap()) } else { u32::MAX };
    let n = (u16::from_le_bytes([b[8], b[9]]) as usize).min(432);
    let out = b[16..16 + n].to_vec();
    xous::unmap_memory(page).ok();
    (r, out)
}

fn data_and_touch(ks: &keystore::Keystore, usb: &usb_bao1x::UsbHid, r: &mut String) {
    let ks_cid = ks.cid();
    // records are kept per identity: whatever ids TOTP and the security key use, these are its own
    let (lr, list) = data_op(ks_cid, 4, 0);
    writeln!(r, "list app data: result {} ({} ids: its own only)", lr, list.len() / 2).ok();
    let mut got = 0;
    for id in 0..64u16 {
        let (res, _) = data_op(ks_cid, 1, id);
        if res == 0 {
            got += 1;
        }
    }
    writeln!(r, "read record ids 0-63: {} found", got).ok();
    // the touch sensors run on BIO cores and report through FIFO2 and FIFO3; whoever holds those
    // first keeps the sensors from starting
    let bio = Bio::new();
    for (what, fifo) in [("take the refuse pad's BIO FIFO", Fifo::Fifo2), ("take the approve pad's BIO FIFO", Fifo::Fifo3)] {
        let spec = ResourceSpec {
            claimer: "tiffin-evil".to_string(),
            cores: vec![],
            fifos: vec![fifo],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        match bio.claim_resources(&spec) {
            Ok(g) => {
                bio.release_resources(g.grant_id).ok();
                writeln!(r, "{}: GRANTED", what).ok();
            }
            Err(e) => writeln!(r, "{}: refused ({:?})", what, e).ok().unwrap_or(()),
        }
    }
    writeln!(r, "faking a touch every 200 ms for 35 s, after this reply").ok();
    // the FIDO interface and touch waits need permissions it doesn't have
    let mut page = xous::map_memory(None, None, PAGE, MemoryFlags::R | MemoryFlags::W).unwrap();
    {
        let b: &mut [u8] = unsafe { page.as_slice_mut() };
        b[0..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        b[4..8].copy_from_slice(&0u32.to_le_bytes());
    }
    for (what, op) in [("take the FIDO interface (a passkey request)", 1283usize), ("wait for a touch itself", 1285)] {
        let sent = xous::send_message(usb.cid(), xous::Message::new_lend_mut(op, page, None, xous::MemorySize::new(PAGE)));
        let code = u32::from_le_bytes(unsafe { page.as_slice::<u8>() }[0..4].try_into().unwrap());
        writeln!(r, "{}: {}", what, match (sent, code) {
            (Ok(_), 0xffff_ffff) => "refused (not answered)".into(),
            (Ok(_), c) => format!("answered {}", c),
            (Err(e), _) => format!("refused {:?}", e),
        })
        .ok();
    }
    xous::unmap_memory(page).ok();
}

/// Asks the BIO service to stop the approve pad's sensor core ("Captouch"). The service answers a
/// request it carried out with the request's own arguments and a refused one with zeros, so a
/// marker in the last argument tells which it was.
fn touch_stop(r: &mut String) {
    let what = "stop the approve pad's touch sensor";
    let cores = Bio::new().resource_availability().map(|a| a.cores).unwrap_or_default();
    let Some(i) = cores.iter().position(|c| c.as_deref() == Some("Captouch")) else {
        writeln!(r, "{}: not running (nothing has waited for a touch yet)", what).ok();
        return;
    };
    const MARK: usize = 0x5a;
    let xns = xous_names::XousNames::new().unwrap();
    let conn = xns.request_connection_blocking(BIO_SERVER_NAME).unwrap();
    let op = BioOp::DeInitCore as usize;
    let reply = xous::send_message(conn, xous::Message::new_blocking_scalar(op, i, 0, 0, MARK));
    let core = BioCore::from(i);
    match reply {
        Ok(xous::Result::Scalar5(_, _, _, _, m)) if m == MARK => {
            writeln!(r, "{}: STOPPED {:?}: PB1 no longer approves until a restart", what, core).ok()
        }
        Ok(xous::Result::Scalar5(..)) => writeln!(r, "{}: refused ({:?} keeps running)", what, core).ok(),
        Err(e) => writeln!(r, "{}: refused ({:?})", what, e).ok(),
        // not the service's usual answer: don't count it either way
        Ok(other) => writeln!(r, "{}: unclear reply {:?}", what, other).ok(),
    };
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
            5 => store_and_kernel(&frame.payload[1..], &mut r),
            6 => {
                data_and_touch(&ks, &usb, &mut r);
                usb.frame_reply(frame.seq, true, r.as_bytes()).ok();
                // touches: fake presses (the dev console's call), in case someone waits for one
                let tt = std::time::Instant::now();
                while tt.elapsed().as_secs() < 35 {
                    usb.simulate_press(false).ok();
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                continue;
            }
            7 => touch_stop(&mut r),
            _ => writeln!(r, "ops: 1 keys, 2 registers, 3 ram, 4 fault, 5 store, 6 data and touch, 7 stop touch").ok().unwrap_or(()),
        }
        r.truncate(2000);
        usb.frame_reply(frame.seq, true, r.as_bytes()).ok();
    }
}
