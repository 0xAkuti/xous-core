use core::fmt::Write;

use String;

use crate::{CommonEnv, ShellCmdApi};

// Protocol of the bao-probe app (apps-dabao/bao-probe/src/main.rs); keep in sync.
const SERVER_NAME: &str = "bao-probe";
const BUF_LEN: usize = 16 * 1024;
const MAX_HITS: usize = 16;
const HIT_WORDS: usize = 9;
const TEXT_OFFSET: usize = 1024;

/// Triggers the bao-probe isolation tests and prints their report.
///
/// For `probe bio` (and `all`) the console plants a random 32-byte canary in its own heap
/// and passes the probe only the first word. If the probe sends back the other 28 bytes, it
/// has read this process's memory. Development only, like the probe itself.
#[derive(Debug)]
pub struct Probe {}

fn flush_dcache() {
    // write back the L1 data cache so the canary is visible to bus masters (as spinor does)
    unsafe {
        core::arch::asm!(".word 0x500F", "nop", "nop", "nop", "nop", "nop");
    }
}

impl<'a> ShellCmdApi<'a> for Probe {
    cmd_api!(probe);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let helpstring = "probe [map|keys|keys-write|usb|bio|all]";
        let op = match args.split(' ').next() {
            Some("map") => 1,
            Some("keys") => 2,
            Some("keys-write") => 3,
            Some("usb") => 4,
            Some("bio") => 5,
            None | Some("") | Some("all") => 6,
            _ => return Ok(Some(String::from(helpstring))),
        };
        let conn = match env.xns.request_connection(SERVER_NAME) {
            Ok(c) => c,
            Err(_) => return Ok(Some(String::from("bao-probe is not running in this image"))),
        };

        // the canary lives in a heap allocation of this process only
        let mut canary = Box::new([0u32; 8]);
        for w in canary.iter_mut() {
            *w = env.trng.get_u32()?;
        }
        canary[0] |= 1; // the probe uses 0 as "no search"
        let canary = std::hint::black_box(canary);
        flush_dcache();
        let wants_canary = op == 5 || op == 6;

        let page = xous::map_memory(None, None, BUF_LEN, xous::MemoryFlags::R | xous::MemoryFlags::W)?;
        // a raw slice, so `page` stays usable for the message below
        let buf: &mut [u8] = unsafe { core::slice::from_raw_parts_mut(page.as_mut_ptr(), BUF_LEN) };
        let needle = if wants_canary { canary[0] } else { 0 };
        buf[0..4].copy_from_slice(&needle.to_le_bytes());
        let sent = xous::send_message(
            conn,
            xous::Message::new_lend_mut(op, page, None, xous::MemorySize::new(BUF_LEN)),
        );
        let mut ret = String::new();
        match sent {
            Ok(_) => {
                let word = |i: usize| u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap());
                let text_len = (word(1) as usize).min(BUF_LEN - TEXT_OFFSET);
                ret.push_str(&String::from_utf8_lossy(&buf[TEXT_OFFSET..TEXT_OFFSET + text_len]));
                if wants_canary {
                    let nhits = (word(2) as usize).min(MAX_HITS);
                    let leaked = (0..nhits).find(|&i| {
                        let base = 4 + i * HIT_WORDS;
                        (0..8).all(|j| word(base + 1 + j) == canary[j])
                    });
                    match leaked {
                        Some(i) => write!(
                            ret,
                            "VERDICT: bao-probe returned the console's full 32-byte secret, read at physical {:08x}. Cross-process read through BIO DMA works.",
                            word(4 + i * HIT_WORDS)
                        )
                        .ok(),
                        None => write!(
                            ret,
                            "VERDICT: the console's secret was not among the {} hits. No cross-process read shown.",
                            nhits
                        )
                        .ok(),
                    };
                }
            }
            Err(e) => {
                write!(ret, "probe request failed: {:?}", e).ok();
            }
        }
        drop(canary);
        xous::unmap_memory(page).ok();
        // one println per line: a single long print is cut off at about 1 KiB
        for line in ret.lines() {
            println!("{}\r", line);
        }
        Ok(None)
    }
}
