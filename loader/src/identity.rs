//! Tiffin app identities, loader part (Tiffin `docs/app-identity.md`). Security-critical.
//!
//! Before any process runs, the loader records which PID each detached app gets and the code
//! hash of exactly the bytes it maps for that app, and hands this table to the keystore (PID 3)
//! in its environment, which lives in the keystore's own first stack page. The keystore then
//! checks the apps' `TfnA` manifests (developer signatures) against these hashes.
//!
//! Signature checking is left to the keystore on purpose: in the loader (machine mode, 20 KiB
//! stack, 4 KiB heap, shared hash engine) ed25519 verification stopped the boot.

use alloc::string::String;

use crate::args::KernelArguments;
use crate::bootconfig::BootConfig;
use crate::minielf::MiniElf;

/// Process that receives the table.
pub const KEYSTORE_PID: u8 = 3;
/// Name of the environment variable holding the table.
pub const ENV_NAME: &str = "TIFFIN_APPS";
/// Most detached apps the table describes. More apps stop the boot (`build`).
pub const MAX_APPS: usize = 8;

#[derive(Clone, Copy)]
pub struct Entry {
    pub pid: u8,
    /// The app's `IniF` header, to check in phase 2 that this PID really runs this app.
    pub load_offset: u32,
    pub entry_point: u32,
    pub code_hash: [u8; 64],
}

const EMPTY: Entry = Entry { pid: 0, load_offset: 0, entry_point: 0, code_hash: [0; 64] };

pub struct Table {
    entries: [Entry; MAX_APPS],
    count: usize,
}

impl Table {
    pub const fn new() -> Self { Table { entries: [EMPTY; MAX_APPS], count: 0 } }

    pub fn is_empty(&self) -> bool { self.count == 0 }

    pub fn entries(&self) -> &[Entry] { &self.entries[..self.count] }
}

/// Records PID and code hash of each detached app in the apps image at `app_args`, whose first
/// app gets PID `first_app_pid`. The apps image signature has already been checked.
pub fn build(cfg: &BootConfig, app_args: &KernelArguments, first_app_pid: u8) -> Table {
    let mut t = Table::new();
    for tag in app_args.iter() {
        if tag.name != u32::from_le_bytes(*b"IniF") {
            continue;
        }
        assert!(t.count < MAX_APPS, "TfnA: more detached apps than the identity table holds");
        let elf = MiniElf::new(&tag);
        let pid = first_app_pid as usize + t.count;
        assert!(pid <= u8::MAX as usize, "too many processes");
        t.entries[t.count] = Entry {
            pid: pid as u8,
            load_offset: elf.load_offset,
            entry_point: elf.entry_point,
            code_hash: code_hash_of(cfg, &elf),
        };
        t.count += 1;
    }
    t
}

/// Code hash over the bytes phase 2 maps for this app (`minielf.rs`: image base + load offset,
/// sections back to back).
fn code_hash_of(cfg: &BootConfig, elf: &MiniElf) -> [u8; 64] {
    let sections = elf.sections.iter().map(|s| (s.virt, s.size_and_flags()));
    let len = tiffin_manifest::data_len(sections.clone());
    let base = cfg.base_addr as usize + elf.load_offset as usize;
    // Safety: the apps image was signature-checked and lies in RRAM; the region is what the
    // loader itself maps into the process.
    let data = unsafe { core::slice::from_raw_parts(base as *const u8, len) };
    tiffin_manifest::code_hash::<sha2_bao1x::Sha512>(elf.entry_point, sections, data)
}

/// Phase 2 calls this for every `IniF` it loads: if `pid` is an app's PID, the tag must be that
/// app's. Stops the boot otherwise, because the table would name the wrong process.
pub fn check_pid(t: &Table, pid: u8, elf: &MiniElf) {
    if let Some(e) = t.entries().iter().find(|e| e.pid == pid) {
        if e.load_offset != elf.load_offset || e.entry_point != elf.entry_point {
            panic!("TfnA: PID {} is not the app the identity table names", pid);
        }
    }
}

/// The table as the `TIFFIN_APPS` value: per app in image order, hex of `pid code_hash[64]`.
pub fn to_env(t: &Table) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(t.count * 2 * 65);
    for e in t.entries() {
        for b in core::iter::once(&e.pid).chain(e.code_hash.iter()) {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0xf) as usize] as char);
        }
    }
    s
}
