//! Tiffin app manager: loads and unloads apps while the device runs (Tiffin `docs/hot-install.md`).
//! Security-critical. Lives in usb-bao1x because only services may create processes and the
//! router already receives the host's frames.
//!
//! Requests to the router target `-` (binary; `apps` stays text):
//!
//! | Op | Request | Reply on ok (status 0 first) |
//! | --- | --- | --- |
//! | 0x10 begin | u32le image length | — |
//! | 0x11 chunk | u32le offset (must follow the previous chunk), data | — |
//! | 0x12 commit | the developer-signed manifest (240, or 288 with wallet paths) | pid u8, identity (32) |
//! | 0x13 unload | pid u8 | — |
//! | 0x2d start | identity (32) of a kept app that isn't running | pid u8, identity (32) |
//! | 0x2e touch check | a request | 0 none, 1 a touch, 2 a hold |
//! | 0x2f log | from u32le, owner signature (64) | start u32le, end u32le, log bytes |
//!
//! Installing (into the store or RAM) and removing an app with wallet paths wait for a hold of
//! PB1 unless the device already has the app with the same rights (`Router::touch_needed`).
//!
//! The image is the loader's form of the app (`"TFNI"`, entry, sections, data; host:
//! `tiffin-sign-app image`). On commit the manager hashes it exactly as the boot loader hashes an
//! app in the bundle, lays the sections out in one block, and starts the process at a
//! trampoline that waits for a message. Only after the key service has accepted the manifest
//! for that PID (signature, the hash computed here, no system permissions, identity not
//! already running) does the manager send "go" and the app's own code start. So a reused PID
//! never runs a single instruction with the previous app's identity.
//!
//! Who may load: anyone who can open the frames interface, after a hold for a new app or new
//! rights (the host tool asks the owner).
//! Runtime apps can only get app permissions (`keys`, `usb-frames`, `user-presence`, `usb`, …);
//! the USB interfaces an app declares only exist for stored apps, from the next boot.

use keystore_api::tiffin::{STORE_CHUNK, STORE_LIST_ENTRY, StoreResult, store_op};

use crate::router::Router;

/// begin an upload: total length u32 (image, then its host part), image length u32
pub const OP_BEGIN: u8 = 0x10;
pub const OP_CHUNK: u8 = 0x11;
pub const OP_COMMIT: u8 = 0x12;
pub const OP_UNLOAD: u8 = 0x13;
/// App store (docs/app-store.md, keystore `appstore.rs`); a paired computer signs persist
/// (`OP_PERSIST_STREAM`) and forget. Op 0x14 (persist an upload held in RAM) is gone.
/// -> challenge (32), single use, for the next persist or forget
pub const OP_CHALLENGE: u8 = 0x15;
/// forget: identity (32), owner signature (64)
pub const OP_FORGET: u8 = 0x16;
/// [first slot u8] -> text, one line per stored app from that slot on: `slot app_id version
/// identity(full) dev_key(full) image_bytes host_bytes`; a last line `+` if more didn't fit in
/// the frame (ask again from the slot after the last one listed)
pub const OP_STORE_LIST: u8 = 0x17;
/// pair a computer, after a hold of PB1: its public key (32)
pub const OP_PAIR: u8 = 0x18;
/// -> paired computers u8, then their public keys (32 each)
pub const OP_OWNER: u8 = 0x19;
/// Device setup (Tiffin docs/recovery.md, keystore `setup.rs`).
/// -> origin u8 (keystore_api::tiffin::setup::origin)
pub const OP_SETUP_STATUS: u8 = 0x1a;
/// -> challenge (32), the device's one-time X25519 key (32); for the next setup or reset
pub const OP_SETUP_START: u8 = 0x1b;
/// setup, after a touch: mode u8, entropy length u8, host one-time key (32), sealed entropy (48,
/// import and verify), owner signature (64) -> generate: entropy length u8, sealed entropy
/// (len + 16). Verify (mode 3) checks a phrase and changes nothing: ok, or store answer
/// `WrongPhrase`.
pub const OP_SETUP: u8 = 0x1c;
/// confirm a generated phrase: proof (32)
pub const OP_SETUP_CONFIRM: u8 = 0x1d;
/// reset, after a touch: owner signature (64). Erases the master and all app data.
pub const OP_RESET: u8 = 0x1e;
const SETUP_LEN: usize = 1 + 1 + 1 + 32 + 48 + 64;
/// App data backup (Tiffin docs/recovery.md, keystore `backup.rs`); the owner signs with the
/// setup challenge (`OP_SETUP_START`).
/// begin: owner signature (64) -> header (28); seals a snapshot of all app data
pub const OP_BACKUP_BEGIN: u8 = 0x20;
/// read: chunk index u16 -> sealed chunk (1040)
pub const OP_BACKUP_READ: u8 = 0x21;
/// restore begin: header (28)
pub const OP_RESTORE_BEGIN: u8 = 0x22;
/// restore chunk, in order: index u16, sealed chunk (1040)
pub const OP_RESTORE_WRITE: u8 = 0x23;
/// restore commit, after a hold of PB1: owner signature (64) over the whole file
pub const OP_RESTORE_COMMIT: u8 = 0x24;
/// unpair a computer: its public key (32), owner signature (64) with the store challenge
pub const OP_UNPAIR: u8 = 0x25;
/// read a stored app's bytes: slot u8, offset u32 (into image || host part) -> data (up to 3072)
pub const OP_STORE_READ: u8 = 0x26;
/// close every touch window (`presence.rs`; `tiffin lock`) -> windows that were open u8.
/// Anyone may: it only takes convenience away.
pub const OP_LOCK: u8 = 0x27;
/// Stream a kept app into the store as it is uploaded (Tiffin `docs/app-store.md`): owner
/// signature (64), the hash it signs (64: SHA-512 of manifest, image and host part), manifest
/// (240, or 288 in format 3), total length u32 (image, then its host part), image length u32. The chunks that follow
/// (`OP_CHUNK`) go to the store as they come, not to RAM; the last one answers with the store's
/// commit, and `OP_COMMIT` then starts the app from the store.
pub const OP_PERSIST_STREAM: u8 = 0x28;
/// Names a paired computer (owner-signed): key [32], name [32] (UTF-8, zero-padded), signature [64].
pub const OP_RENAME: u8 = 0x29;
/// Deletes an app's data (owner-signed, then a touch): identity [32], signature [64]. Refused
/// while the app runs.
pub const OP_WIPE_DATA: u8 = 0x2a;
/// What uses the Dabao's RAM and storage, as text (`Router::usage`).
pub const OP_USAGE: u8 = 0x2b;
/// How the Dabao starts. Alone: whether boot1 waits at every start. With a mode (`BOOT_*`
/// below) and an owner signature over it [64], after a hold of PB1: boot1 waits or not, or
/// restart into boot1 now (to install firmware) and wait there.
pub const OP_BOOT: u8 = 0x2c;
/// Starts a kept app that isn't running (stopped, or ended): identity [32] -> pid u8, identity
/// [32]. Anyone may, as with unload: the app is installed and would start at the next boot anyway.
pub const OP_START: u8 = 0x2d;
/// What a request would wait for, without running it: the request -> 0 nothing, 1 a touch, 2 a
/// hold (`Router::touch_needed`). Host tools ask before an install, a load into RAM (after the
/// upload, before the commit) or a removal, to say so; the device decides again when the
/// request itself comes.
pub const OP_TOUCH_CHECK: u8 = 0x2e;
/// Reads the diagnostics log (`diag.rs`) from a position on (owner-signed, with the store
/// challenge): from u32le, signature [64] -> start u32le (`from`, or the oldest byte kept), end
/// u32le (all bytes logged so far), up to `LOG_READ_MAX` bytes.
pub const OP_LOG: u8 = 0x2f;
/// Tiffin's firmware version, reported in the app list: `YYYY.MM.DD.N`, the date and that day's
/// build number from 1. Bump N for every build that behaves differently (host tools gate features
/// on it), even on the same day.
pub const FIRMWARE_VERSION: &str = "2026.12.15.1";
const _: () = assert!(version_ok(FIRMWARE_VERSION.as_bytes()), "FIRMWARE_VERSION must be YYYY.MM.DD.N");
/// `YYYY.MM.DD.N`: digits in groups of 4, 2, 2 and at least 1, N not starting with 0.
const fn version_ok(v: &[u8]) -> bool {
    if v.len() < 12 || v[4] != b'.' || v[7] != b'.' || v[10] != b'.' || v[11] == b'0' {
        return false;
    }
    let mut i = 0;
    while i < v.len() {
        if !(i == 4 || i == 7 || i == 10 || v[i].is_ascii_digit()) {
            return false;
        }
        i += 1;
    }
    true
}
pub const FIRMWARE_BUILD: &str = "default";
/// `bench`: a development build with the serial console and its simulated touches (feature
/// `bench`); `release` otherwise. The app list names only `bench`.
#[cfg(feature = "bench")]
pub const FIRMWARE_PROFILE: &str = "bench";
#[cfg(not(feature = "bench"))]
pub const FIRMWARE_PROFILE: &str = "release";

/// Version, build and profile as one string in the firmware image, where `tools/firmware-release`
/// finds them: `tiffin-firmware VERSION BUILD PROFILE` and a zero byte. Kept by `firmware_id`.
static FIRMWARE_ID: [u8; FIRMWARE_ID_LEN] = firmware_id_bytes();
const FIRMWARE_ID_LEN: usize = 16 + FIRMWARE_VERSION.len() + 1 + FIRMWARE_BUILD.len() + 1 + FIRMWARE_PROFILE.len() + 1;
const fn firmware_id_bytes() -> [u8; FIRMWARE_ID_LEN] {
    let mut out = [0u8; FIRMWARE_ID_LEN];
    let parts: [&[u8]; 6] =
        [b"tiffin-firmware ", FIRMWARE_VERSION.as_bytes(), b" ", FIRMWARE_BUILD.as_bytes(), b" ", FIRMWARE_PROFILE.as_bytes()];
    let mut at = 0;
    let mut p = 0;
    while p < parts.len() {
        let mut i = 0;
        while i < parts[p].len() {
            out[at] = parts[p][i];
            at += 1;
            i += 1;
        }
        p += 1;
    }
    out
}
/// The image's version string (`FIRMWARE_ID`, without its zero byte). Reading it here keeps the
/// static in the image.
pub fn firmware_id() -> &'static str {
    let b: &'static [u8] = core::hint::black_box(&FIRMWARE_ID[..]);
    core::str::from_utf8(&b[..b.len() - 1]).unwrap_or("")
}
/// `OP_PERSIST_STREAM`'s length with a manifest of `n` bytes.
const fn stream_len(n: usize) -> usize { 1 + 64 + 64 + n + 8 }

/// The manifest at `p[at..]`, if `rest` bytes follow it and nothing else.
fn manifest_at(p: &[u8], at: usize, rest: usize) -> Option<&[u8]> {
    (p.len() == at + tiffin_manifest::LEN + rest).then(|| &p[at..at + tiffin_manifest::LEN])
}
/// Most bytes one `OP_STORE_READ` answers: with the status byte it must fit in a frame.
pub const STORE_READ_MAX: usize = 1024;
const _: () = assert!(1 + STORE_READ_MAX <= tiffin_frames::MAX_PAYLOAD);
/// Most log bytes one `OP_LOG` answers.
pub const LOG_READ_MAX: usize = 2000;
const _: () = assert!(9 + LOG_READ_MAX <= tiffin_frames::MAX_PAYLOAD);

pub const ST_OK: u8 = 0;
pub const ST_BAD_REQUEST: u8 = 1;
pub const ST_TOO_LARGE: u8 = 2;
pub const ST_BAD_IMAGE: u8 = 3;
pub const ST_REFUSED: u8 = 4;
pub const ST_NO_MEMORY: u8 = 5;
pub const ST_NOT_RUNTIME: u8 = 6;
/// The key service's store answer follows as u32le (keystore_api::tiffin::StoreResult).
pub const ST_STORE: u8 = 7;
/// Nobody touched the device in time.
pub const ST_NO_TOUCH: u8 = 8;
/// Something else waits for a touch now.
pub const ST_TOUCH_BUSY: u8 = 9;
/// Refused on the device (a touch of the refuse pad, PC1).
pub const ST_TOUCH_REFUSED: u8 = 10;
/// A wallet path of the app overlaps one of another app, running or installed: a branch of the
/// seed belongs to one app (Tiffin docs: Wallets).
pub const ST_WALLET_TAKEN: u8 = 11;
/// The USB interfaces the app declares don't fit next to the other stored apps' (the device
/// has `usbif::FREE_RELEASE` endpoints for apps, bench builds too).
pub const ST_USB_NO_ROOM: u8 = 12;

/// Whether `new` may do something `old` (the same app, installed) may not: a permission, a
/// wallet path that none of `old`'s covers, or a USB interface `old` doesn't declare. Its RAM
/// is not a right.
fn adds_rights(old: &tiffin_manifest::Manifest, new: &tiffin_manifest::Manifest) -> bool {
    new.permissions & !old.permissions != 0
        || new.wallets().any(|w| !old.wallets().any(|o| o.covers(w.curve, w.indexes())))
        || new.usb().entries().any(|e| !old.usb().entries().any(|o| o == e))
}

/// Whether a manager request needs a touch before it runs, whatever the device holds
/// (`Router::touch_needed` adds installs and removals).
fn needs_touch(p: &[u8]) -> bool {
    matches!(
        (p.first(), p.len()),
        (Some(&OP_SETUP), SETUP_LEN)
            | (Some(&OP_RESET), 65)
            | (Some(&OP_RESTORE_COMMIT), 65)
            | (Some(&OP_PAIR), 33 | 65)
            | (Some(&OP_WIPE_DATA), 97)
            | (Some(&OP_BOOT), 66)
    )
}

/// Whether that touch must be a hold (`presence::HOLD_MS`): what gives a computer control,
/// erases, or replaces data. A quick tap meant for something else can't approve these.
fn needs_hold(p: &[u8]) -> bool {
    matches!(p.first(), Some(&OP_PAIR) | Some(&OP_RESET) | Some(&OP_RESTORE_COMMIT) | Some(&OP_BOOT))
}

pub fn touch_op_name(p: &[u8]) -> &'static str {
    match p.first() {
        Some(&OP_RESET) => "reset",
        Some(&OP_RESTORE_COMMIT) => "restore",
        Some(&OP_PAIR) => "pairing",
        Some(&OP_WIPE_DATA) => "deleting app data",
        Some(&OP_BOOT) => "changing how it starts",
        Some(&OP_PERSIST_STREAM) | Some(&OP_COMMIT) => "installing an app",
        Some(&OP_FORGET) => "removing an app",
        Some(&OP_SETUP) if p.get(1) == Some(&keystore_api::tiffin::setup::mode::VERIFY) => "checking the recovery phrase",
        _ => "setup",
    }
}

const MAX_IMAGE: usize = 256 * 1024;
const MAX_SPAN: usize = 512 * 1024;
const MAX_SECTIONS: usize = 32;
const PAGE: usize = 4096;
/// User code must stay below the stack and the kernel's fixed regions.
const MAX_VIRT: u32 = 0x4000_0000;
/// Kernel `PlatformCallAbi` (kernel/src/platform/bao1x/mod.rs, `tiffin_ram.rs`).
const PLATFORM_KILL_PROCESS: usize = 0x100;
const PLATFORM_FREE_MEMORY: usize = 0x101;
const PLATFORM_SET_RAM_LIMIT: usize = 0x102;
const PLATFORM_TAKE_EXIT: usize = 0x103;
const PLATFORM_RAM_USED_BY: usize = 0x104;
/// Kernel `tiffin_ram::Why`: why an app ended.
pub const WHY_EXIT: u8 = 1;
pub const WHY_CRASH: u8 = 2;
pub const WHY_OUT_OF_MEMORY: u8 = 3;
pub const WHY_KILLED: u8 = 4;
/// A kept app that didn't start at boot; its `code` is the manager status (`ST_NO_MEMORY`, …).
pub const WHY_NOT_STARTED: u8 = 5;
/// When a kept app that found too little RAM at boot is tried again.
const BOOT_RETRY_MS: u64 = 10_000;
/// Free pages the kernel keeps for the services (`tiffin_ram::RESERVE_PAGES`).
const KERNEL_RESERVE: usize = 16 * PAGE;
/// A kept app that crashes or runs out of RAM is started again after these delays (ms); after
/// that many failures within `FAILURE_WINDOW_MS` it stays stopped (`tiffin list` says why).
const RESTART_DELAYS_MS: [u64; 3] = [2_000, 10_000, 60_000];
const FAILURE_WINDOW_MS: u64 = 10 * 60_000;
const SYSCALL_RECEIVE_MESSAGE: u32 = 15;

/// An app image being uploaded or read from the store. It has pages of its own, not the heap
/// (which never shrinks): dropping it zeroes them and gives them back.
pub struct Upload {
    mem: xous::MemoryRange,
    total: usize,
    len: usize,
    /// The runtime image's length; the host part follows it.
    image_len: usize,
}

impl Upload {
    fn new(total: usize, image_len: usize) -> Option<Upload> {
        let size = (total.max(1) + PAGE - 1) & !(PAGE - 1);
        let mem = xous::map_memory(None, None, size, xous::MemoryFlags::R | xous::MemoryFlags::W).ok()?;
        Some(Upload { mem, total, len: 0, image_len: image_len.min(total) })
    }

    /// The runtime image (without the host part).
    fn image(&self) -> &[u8] { &self.bytes()[..self.image_len.min(self.len)] }

    fn complete(&self) -> bool { self.len == self.total }

    /// Appends the part at `off`: false unless it follows the previous one and fits.
    fn put(&mut self, off: usize, data: &[u8]) -> bool {
        if off != self.len || off + data.len() > self.total {
            return false;
        }
        let buf: &mut [u8] = unsafe { self.mem.as_slice_mut() };
        buf[off..off + data.len()].copy_from_slice(data);
        self.len += data.len();
        true
    }

    fn bytes(&self) -> &[u8] {
        let buf: &[u8] = unsafe { self.mem.as_slice() };
        &buf[..self.len]
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        let buf: &mut [u8] = unsafe { self.mem.as_slice_mut() };
        buf.fill(0);
        xous::unmap_memory(self.mem).ok();
    }
}

/// A kept app being written to the store as it is uploaded (`OP_PERSIST_STREAM`).
pub struct Stream {
    sig: [u8; 64],
    hash: [u8; 64],
    manifest: Vec<u8>,
    total: usize,
    image_len: usize,
    /// Bytes written. The store's session starts with the first chunk, which holds the section
    /// table that the image's place in its page depends on (`tiffin_manifest::store_pad`).
    written: usize,
}

/// Free RAM in bytes, if the kernel says.
fn free_memory() -> Option<usize> {
    match xous::rsyscall(xous::SysCall::PlatformSpecific(PLATFORM_FREE_MEMORY, 0, 0, 0, 0, 0, 0)) {
        Ok(xous::Result::Scalar1(n)) => Some(n),
        _ => None,
    }
}

/// RAM held by `pid`, in bytes.
pub(crate) fn ram_used_by(pid: u8) -> Option<usize> { ram_of(pid).map(|(used, _)| used) }

/// (RAM held by `pid`, the most it held at once), in bytes.
pub(crate) fn ram_of(pid: u8) -> Option<(usize, usize)> {
    match xous::rsyscall(xous::SysCall::PlatformSpecific(PLATFORM_RAM_USED_BY, pid as usize, 0, 0, 0, 0, 0)) {
        Ok(xous::Result::Scalar2(used, peak)) => Some((used, peak)),
        _ => None,
    }
}

fn set_ram_limit(pid: u8, bytes: usize) -> bool {
    matches!(
        xous::rsyscall(xous::SysCall::PlatformSpecific(PLATFORM_SET_RAM_LIMIT, pid as usize, bytes, 0, 0, 0, 0)),
        Ok(xous::Result::Ok)
    )
}

/// The oldest app exit the kernel recorded: (pid, why, bytes held, exit code).
fn take_exit() -> Option<(u8, u8, usize, u32)> {
    match xous::rsyscall(xous::SysCall::PlatformSpecific(PLATFORM_TAKE_EXIT, 0, 0, 0, 0, 0, 0)) {
        Ok(xous::Result::Scalar5(pid, why, bytes, code, _)) if pid != 0 => Some((pid as u8, why as u8, bytes, code as u32)),
        _ => None,
    }
}

pub fn why_name(why: u8) -> &'static str {
    match why {
        WHY_EXIT => "exited",
        WHY_CRASH => "crashed",
        WHY_OUT_OF_MEMORY => "out-of-ram",
        WHY_KILLED => "unloaded",
        WHY_NOT_STARTED => "not-started",
        _ => "ended",
    }
}

/// An app that ended by itself, for `tiffin list`, and its restart if it is kept.
pub(crate) struct Stopped {
    pub app_id: String,
    pub version: u32,
    pub identity: [u8; 32],
    pub why: u8,
    /// RAM it held when it ended.
    pub bytes: usize,
    pub code: u32,
    /// When it starts again (ms, `elapsed_ms`); `None`: it stays stopped.
    pub restart_at: Option<u64>,
}

/// RAM limits of the running apps, and the apps that ended (`Router::app_watch`).
#[derive(Default)]
pub(crate) struct AppWatch {
    /// (pid, limit in bytes) of the apps the manager started.
    pub limits: Vec<(u8, usize)>,
    pub stopped: Vec<Stopped>,
    /// (identity, failures, time of the first) of kept apps that crashed or ran out of RAM.
    failures: Vec<([u8; 32], usize, u64)>,
    /// The last `app_watch` time (ms).
    pub now: u64,
    /// When to restart the chip (into boot1, `OP_BOOT`).
    pub reboot_at: Option<u64>,
}

/// (entry point, sections, data) of a runtime image.
fn parse_image(img: &[u8]) -> Option<(u32, Vec<(u32, u32)>, &[u8])> {
    let word = |i: usize| img.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    if img.get(..4)? != b"TFNI" {
        return None;
    }
    let (entry, n) = (word(4)?, word(8)? as usize);
    if n == 0 || n > MAX_SECTIONS {
        return None;
    }
    let sections: Vec<(u32, u32)> = (0..n).map(|k| Some((word(12 + 8 * k)?, word(16 + 8 * k)?))).collect::<Option<_>>()?;
    let data = img.get(12 + 8 * n..)?;
    if tiffin_manifest::data_len(sections.iter().copied()) != data.len() {
        return None;
    }
    // strictly increasing, non-overlapping, below MAX_VIRT (as the boot loader requires)
    let mut end = 0u32;
    for &(virt, sf) in &sections {
        let len = sf & 0x00ff_ffff;
        if virt < end || virt < PAGE as u32 || virt.checked_add(len)? > MAX_VIRT {
            return None;
        }
        end = virt + len;
    }
    Some((entry, sections, data))
}

/// The section table at the head of a runtime image of `len` bytes: (entry point, sections),
/// checked as `parse_image` checks it.
fn parse_head(head: &[u8], len: usize) -> Option<(u32, Vec<(u32, u32)>)> {
    let word = |i: usize| head.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    if head.get(..4)? != b"TFNI" || len > MAX_IMAGE {
        return None;
    }
    let (entry, n) = (word(4)?, word(8)? as usize);
    if n == 0 || n > MAX_SECTIONS {
        return None;
    }
    let sections: Vec<(u32, u32)> = (0..n).map(|k| Some((word(12 + 8 * k)?, word(16 + 8 * k)?))).collect::<Option<_>>()?;
    if 12 + 8 * n + tiffin_manifest::data_len(sections.iter().copied()) != len {
        return None;
    }
    let mut end = 0u32;
    for &(virt, sf) in &sections {
        let len = sf & 0x00ff_ffff;
        if virt < end || virt < PAGE as u32 || virt.checked_add(len)? > MAX_VIRT {
            return None;
        }
        end = virt + len;
    }
    Some((entry, sections))
}

/// A manifest an app may run with after boot: well formed, no system permissions.
fn check_manifest(manifest: &[u8]) -> Result<tiffin_manifest::Manifest, u8> {
    let m = tiffin_manifest::Manifest::parse(manifest).map_err(|_| ST_BAD_IMAGE)?;
    if m.permissions & 0xFF00 != 0 {
        log::warn!("manager: runtime apps can't have system permissions");
        return Err(ST_REFUSED);
    }
    Ok(m)
}

/// Where an app's pages come from: `[lo, ram_from)` mapped from the store (stored apps),
/// `[ram_from, hi)` copied into a RAM block, then a page with the trampoline at `hi`.
struct Layout {
    entry: u32,
    lo: usize,
    ram_from: usize,
    hi: usize,
    /// The RAM limit: the RAM block, and what the manifest declares beyond the image.
    limit: usize,
}

impl Layout {
    fn new(entry: u32, sections: &[(u32, u32)], ram_from: Option<u32>, m: &tiffin_manifest::Manifest) -> Result<Layout, u8> {
        let lo = sections[0].0 as usize & !(PAGE - 1);
        let (lv, lsf) = *sections.last().unwrap();
        let hi = (lv as usize + (lsf & 0x00ff_ffff) as usize + PAGE - 1) & !(PAGE - 1);
        let ram_from = ram_from.map_or(lo, |r| r as usize).clamp(lo, hi);
        let span = hi - lo + PAGE;
        if span > MAX_SPAN {
            return Err(ST_TOO_LARGE);
        }
        // the RAM the app may take (the kernel holds it to that): its pages in RAM (the block
        // below), and what its manifest declares beyond its image
        if m.ram_bytes() < tiffin_manifest::MIN_BEYOND {
            log::warn!("manager: manifest declares {} k of RAM, less than a stack and a heap page", m.ram_bytes() / 1024);
            return Err(ST_BAD_IMAGE);
        }
        Ok(Layout { entry, lo, ram_from, hi, limit: hi - ram_from + PAGE + m.ram_bytes() })
    }

    /// Bytes mapped from the store.
    fn mapped(&self) -> usize { self.ram_from - self.lo }

    /// The range of image data offsets the RAM block copies, if any.
    fn data_first(&self, sections: &[(u32, u32)]) -> Option<(usize, usize)> {
        let (mut off, mut range): (usize, Option<(usize, usize)>) = (0, None);
        for &(virt, sf) in sections {
            let (virt, len) = (virt as usize, (sf & 0x00ff_ffff) as usize);
            if sf & tiffin_manifest::SECTION_NOCOPY != 0 {
                continue;
            }
            let from = virt.max(self.ram_from);
            if from < virt + len {
                let (a, b) = (off + (from - virt), off + len);
                range = Some(range.map_or((a, b), |(x, y)| (x.min(a), y.max(b))));
            }
            off += len;
        }
        range
    }
}

fn i_type(imm: i32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    ((imm as u32 & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

/// RV32 code that moves the server id (a0-a3, from the kernel) into ReceiveMessage's arguments,
/// waits for one message, then jumps to `entry`.
fn trampoline(entry: u32) -> [u32; 9] {
    let (a0, a1, a2, a3, a4, t0) = (10, 11, 12, 13, 14, 5);
    let addi = |rd, rs1, imm| i_type(imm, rs1, 0, rd, 0x13);
    let hi = entry.wrapping_add(0x800) & 0xffff_f000;
    let lo = entry.wrapping_sub(hi) as i32;
    [
        addi(a4, a3, 0),
        addi(a3, a2, 0),
        addi(a2, a1, 0),
        addi(a1, a0, 0),
        addi(a0, 0, SYSCALL_RECEIVE_MESSAGE as i32),
        0x0000_0073, // ecall
        hi | (t0 << 7) | 0x37, // lui t0, hi
        addi(t0, t0, lo),
        i_type(0, t0, 0, 0, 0x67), // jalr x0, 0(t0)
    ]
}

fn status(s: u8) -> Vec<u8> { vec![s] }

impl Router {
    /// Whether a manager request waits for a touch before it runs: `None` if not, else whether
    /// the touch must be a hold. Besides the fixed list (`needs_touch`): installing an app into
    /// the store or RAM (`install_needs_hold`), and removing one that has wallet paths. The owner
    /// signature a store install carries proves a paired computer asked; the hold, that a person
    /// did (malware on that computer has its key too).
    pub(crate) fn touch_needed(&mut self, p: &[u8]) -> Option<bool> {
        if needs_touch(p) {
            return Some(needs_hold(p));
        }
        let hold = match p.first() {
            Some(&OP_PERSIST_STREAM) => manifest_at(p, 129, 8).is_some_and(|m| self.install_needs_hold(m, false)),
            // a load into RAM; a commit after a store install runs what the hold approved
            Some(&OP_COMMIT) if self.upload.is_some() => {
                manifest_at(p, 1, 0).is_some_and(|m| self.install_needs_hold(m, true))
            }
            Some(&OP_FORGET) if p.len() == 97 => self.stored().iter().any(|(_, _, m)| {
                tiffin_manifest::Manifest::parse(m)
                    .is_ok_and(|m| m.identity::<crate::sha512::Sha512>()[..] == p[1..33] && m.wallets().next().is_some())
            }),
            _ => false,
        };
        hold.then_some(true)
    }

    /// A store install refused before any hold: its USB interfaces conflict with another
    /// stored app's (the key service checks this again), or don't fit next to them.
    pub(crate) fn install_refusal(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        use keystore_api::tiffin::usb::{Declared, conflicts, fits};
        if p.first() != Some(&OP_PERSIST_STREAM) {
            return None;
        }
        let m = tiffin_manifest::Manifest::parse(manifest_at(p, 129, 8)?).ok()?;
        if m.usb().is_empty() {
            return None;
        }
        let new = Declared { owner: m.identity::<crate::sha512::Sha512>(), usb: m.usb().clone() };
        let stored = self.declared()?;
        if conflicts(&new, &stored) {
            log::warn!("manager: another stored app declares the same USB interface");
            return Some(store_status(StoreResult::UsbTaken));
        }
        if !fits(&new, &stored, crate::usbif::FREE_RELEASE) {
            log::warn!("manager: no room for the app's USB interfaces");
            return Some(status(ST_USB_NO_ROOM));
        }
        None
    }

    /// Whether installing `manifest` needs a hold: an app that isn't installed, an update that
    /// adds a permission or wallet path (`adds_rights`), or (`ram`: loaded into RAM, which the
    /// key service doesn't check for a rollback) an older version than the installed one. An
    /// update with nothing new needs none. A manifest that doesn't parse needs one too (it is
    /// refused after).
    fn install_needs_hold(&mut self, manifest: &[u8], ram: bool) -> bool {
        let Ok(new) = tiffin_manifest::Manifest::parse(manifest) else { return true };
        let ident = new.identity::<crate::sha512::Sha512>();
        let old = self
            .stored()
            .into_iter()
            .filter_map(|(_, _, m)| tiffin_manifest::Manifest::parse(&m).ok())
            .filter(|m| m.identity::<crate::sha512::Sha512>() == ident)
            .max_by_key(|m| m.app_version);
        match old {
            None => true,
            Some(old) => adds_rights(&old, &new) || (ram && new.app_version < old.app_version),
        }
    }

    /// A manager request (router target `-`, first byte 0x10..=0x13).
    pub fn manager_request(&mut self, p: &[u8]) -> Vec<u8> {
        match p.first() {
            Some(&OP_BEGIN) if p.len() == 9 => {
                let total = u32::from_le_bytes(p[1..5].try_into().unwrap()) as usize;
                let image = u32::from_le_bytes(p[5..9].try_into().unwrap()) as usize;
                if image > MAX_IMAGE || total < image || total - image > keystore_api::tiffin::MAX_HOST_PART {
                    return status(ST_TOO_LARGE);
                }
                self.upload = None;
                self.stream = None;
                match Upload::new(total, image) {
                    Some(up) => {
                        self.upload = Some(up);
                        status(ST_OK)
                    }
                    None => status(ST_NO_MEMORY),
                }
            }
            Some(&OP_PERSIST_STREAM) if manifest_at(p, 129, 8).is_some() => {
                let manifest = manifest_at(p, 129, 8).unwrap().to_vec();
                let end = stream_len(manifest.len());
                let word = |at: usize| u32::from_le_bytes(p[at..at + 4].try_into().unwrap()) as usize;
                let (total, image) = (word(end - 8), word(end - 4));
                // an earlier upload's pages go back first
                self.upload = None;
                self.stream = None;
                if image > MAX_IMAGE || total < image || total - image > keystore_api::tiffin::MAX_HOST_PART {
                    return status(ST_TOO_LARGE);
                }
                self.stream = Some(Stream {
                    sig: p[1..65].try_into().unwrap(),
                    hash: p[65..129].try_into().unwrap(),
                    manifest,
                    total,
                    image_len: image,
                    written: 0,
                });
                status(ST_OK)
            }
            Some(&OP_CHUNK) if p.len() > 5 => {
                let off = u32::from_le_bytes(p[1..5].try_into().unwrap()) as usize;
                if self.stream.is_some() {
                    return self.stream_chunk(off, &p[5..]);
                }
                let Some(up) = self.upload.as_mut() else { return status(ST_BAD_REQUEST) };
                if !up.put(off, &p[5..]) {
                    return status(ST_BAD_REQUEST);
                }
                status(ST_OK)
            }
            Some(&OP_COMMIT) if manifest_at(p, 1, 0).is_some() => match self.commit(&p[1..]) {
                Ok((pid, identity)) => [&[ST_OK, pid][..], &identity].concat(),
                Err(s) => status(s),
            },
            Some(&OP_UNLOAD) if p.len() == 2 => status(self.unload(p[1])),
            Some(&OP_START) if p.len() == 33 => match self.start_kept(p[1..33].try_into().unwrap()) {
                Ok((pid, identity)) => [&[ST_OK, pid][..], &identity].concat(),
                Err(s) => status(s),
            },
            Some(&OP_TOUCH_CHECK) if p.len() > 1 && p[1] != OP_TOUCH_CHECK => {
                vec![ST_OK, self.touch_needed(&p[1..]).map_or(0, |hold| 1 + hold as u8)]
            }
            Some(&OP_LOCK) if p.len() == 1 => {
                let n = self.fido.lock(self.request_at);
                log::info!("manager: lock: {} apps need a touch again", n);
                vec![ST_OK, n.min(255) as u8]
            }
            Some(&OP_CHALLENGE) if p.len() == 1 => self.store_simple(store_op::CHALLENGE, &[], 8, 32),
            // count, three zero bytes, the keys, then their names
            Some(&OP_OWNER) if p.len() == 1 => self.store_simple(
                store_op::OWNER,
                &[],
                8,
                store_op::OWNER_NAMES_AT - 8 + keystore_api::tiffin::OWNER_NAME_LEN * keystore_api::tiffin::MAX_OWNERS,
            ),
            Some(&OP_RENAME) if p.len() == 129 => self.store_simple(store_op::RENAME, &p[1..], 0, 0),
            Some(&OP_USAGE) if p.len() == 1 => self.usage(),
            Some(&OP_LOG) if p.len() == 69 => match self.keystore_store(store_op::LOG, |pg| pg[8..76].copy_from_slice(&p[1..69])) {
                Ok(_) => {
                    let (start, end, bytes) = self.log.read(u32::from_le_bytes(p[1..5].try_into().unwrap()), LOG_READ_MAX);
                    [&[ST_OK][..], &start.to_le_bytes(), &end.to_le_bytes(), &bytes].concat()
                }
                Err(r) => store_status(r),
            },
            Some(&OP_BOOT) if p.len() == 1 => self.store_simple(store_op::BOOT, &[store_op::BOOT_CHECK], 8, 1),
            Some(&OP_UNPAIR) if p.len() == 97 => self.store_simple(store_op::UNPAIR, &p[1..], 0, 0),
            Some(&OP_STORE_READ) if p.len() == 6 => match self.keystore_store(store_op::READ, |pg| {
                pg[8] = p[1];
                pg[12..16].copy_from_slice(&p[2..6]);
            }) {
                Ok(pg) => {
                    let n = (u32::from_le_bytes(pg[16..20].try_into().unwrap()) as usize).min(STORE_READ_MAX);
                    [&[ST_OK][..], &pg[20..20 + n]].concat()
                }
                Err(r) => store_status(r),
            },
            Some(&OP_FORGET) if p.len() == 97 => self.store_simple(store_op::REMOVE, &p[1..], 0, 0),
            Some(&OP_STORE_LIST) if p.len() <= 2 => self.store_list(p.get(1).copied().unwrap_or(0)),
            Some(&OP_SETUP_STATUS) if p.len() == 1 => self.store_simple(store_op::SETUP_STATUS, &[], 8, 1),
            Some(&OP_SETUP_START) if p.len() == 1 => self.store_simple(store_op::SETUP_START, &[], 8, 64),
            Some(&OP_SETUP_CONFIRM) if p.len() == 33 => self.store_simple(store_op::SETUP_CONFIRM, &p[1..], 0, 0),
            Some(&OP_BACKUP_BEGIN) if p.len() == 65 => {
                self.store_simple(store_op::BACKUP_BEGIN, &p[1..], 8, keystore_api::tiffin::backup::HEADER_LEN)
            }
            Some(&OP_BACKUP_READ) if p.len() == 3 => {
                self.store_simple(store_op::BACKUP_READ, &p[1..], 12, keystore_api::tiffin::backup::SEALED_CHUNK)
            }
            Some(&OP_RESTORE_BEGIN) if p.len() == 1 + keystore_api::tiffin::backup::HEADER_LEN => {
                self.store_simple(store_op::RESTORE_BEGIN, &p[1..], 0, 0)
            }
            Some(&OP_RESTORE_WRITE) if p.len() == 3 + keystore_api::tiffin::backup::SEALED_CHUNK => {
                self.store_simple(store_op::RESTORE_WRITE, &p[1..], 0, 0)
            }
            _ => status(ST_BAD_REQUEST),
        }
    }

    /// A request that waited for a touch (`needs_touch`), with the answer it got.
    pub(crate) fn manager_touched(&mut self, p: &[u8], a: crate::presence::Answer) -> Vec<u8> {
        use crate::presence::Answer;
        use keystore_api::tiffin::setup::request;
        match a {
            Answer::Pressed | Answer::Held | Answer::Covered => {}
            Answer::Timeout => return status(ST_NO_TOUCH),
            Answer::Busy => return status(ST_TOUCH_BUSY),
            Answer::Refused | Answer::Locked => return status(ST_TOUCH_REFUSED),
        }
        log::info!("manager: touched; {} goes ahead", touch_op_name(p));
        match p[0] {
            OP_SETUP => {
                let r = self.keystore_store(store_op::SETUP, |pg| {
                    pg[request::MODE] = p[1];
                    pg[request::LEN] = p[2];
                    pg[request::HOST_KEY..request::HOST_KEY + 32].copy_from_slice(&p[3..35]);
                    pg[request::SEALED..request::SEALED + 48].copy_from_slice(&p[35..83]);
                    pg[request::SIGNATURE..request::SIGNATURE + 64].copy_from_slice(&p[83..147]);
                });
                match r {
                    Ok(pg) => {
                        let len = pg[8] as usize;
                        if keystore_api::tiffin::setup::entropy_len_ok(len) {
                            [&[ST_OK, pg[8]][..], &pg[12..12 + len + 16]].concat()
                        } else {
                            status(ST_OK)
                        }
                    }
                    Err(r) => store_status(r),
                }
            }
            OP_RESTORE_COMMIT => self.store_simple(store_op::RESTORE_COMMIT, &p[1..65], 0, 0),
            OP_PAIR => self.store_simple(store_op::PAIR, &p[1..], 0, 0),
            OP_WIPE_DATA => self.store_simple(store_op::WIPE_DATA, &p[1..97], 0, 0),
            // installs and removals (`touch_needed`) run as without a touch
            OP_PERSIST_STREAM | OP_COMMIT | OP_FORGET => self.manager_request(p),
            OP_BOOT => {
                // restarting into boot1 (signed as that): it must wait there
                let mode = p[1];
                let restart = mode == store_op::BOOT_RESTART;
                if !matches!(mode, store_op::BOOT_WAIT | store_op::BOOT_NO_WAIT | store_op::BOOT_RESTART) {
                    return status(ST_BAD_REQUEST);
                }
                let r = self.keystore_store(store_op::BOOT, |pg| {
                    pg[8] = mode;
                    pg[12..76].copy_from_slice(&p[2..66]);
                });
                match r {
                    Ok(pg) => {
                        if restart {
                            // after the answer has gone out
                            log::info!("manager: restarting into boot1");
                            self.watch.reboot_at = Some(self.watch.now + 1500);
                        }
                        vec![ST_OK, pg[8]]
                    }
                    Err(r) => store_status(r),
                }
            }
            _ => self.store_simple(store_op::RESET, &p[1..65], 0, 0),
        }
    }

    fn commit(&mut self, manifest: &[u8]) -> Result<(u8, [u8; 32]), u8> {
        if self.stream.take().is_some() {
            return Err(ST_BAD_REQUEST);
        }
        // an upload: loaded into RAM
        if let Some(up) = self.upload.take() {
            return if up.complete() { self.start_app(up, manifest) } else { Err(ST_BAD_REQUEST) };
        }
        // just streamed into the store: run it from there, its code in place
        let (slot, len, m) = self.stored().into_iter().find(|(_, _, m)| m[..] == *manifest).ok_or(ST_BAD_REQUEST)?;
        self.start_stored(slot, len, &m)
    }

    /// Starts an app loaded into RAM from its runtime image (an upload). The image's pages are
    /// given back before the app runs.
    pub(crate) fn start_app(&mut self, image: Upload, manifest: &[u8]) -> Result<(u8, [u8; 32]), u8> {
        // apps that ended are cleaned up first: their PIDs may be handed out again here
        self.reap();
        let Some((entry, sections, data)) = parse_image(image.image()) else { return Err(ST_BAD_IMAGE) };
        let hash = tiffin_manifest::code_hash::<crate::sha512::Sha512>(entry, sections.iter().copied(), data);
        // cheap checks first; the key service checks again, with the signature
        let m = check_manifest(manifest)?;
        if m.code_hash != hash {
            log::warn!("manager: manifest is for other code");
            return Err(ST_BAD_IMAGE);
        }
        let layout = Layout::new(entry, &sections, None, &m)?;
        let (pid, cid) = self.create(&layout, &sections, |off, buf| buf.copy_from_slice(&data[off..off + buf.len()]), image.mem.len())?;
        drop(image);
        let identity = match self.keystore_register(pid, &hash, manifest) {
            Ok(id) => id,
            Err(why) => {
                log::warn!("manager: key service refused PID {}: {:?}", pid, why);
                kill(pid);
                return Err(match why {
                    keystore_api::tiffin::RegisterResult::WalletTaken => ST_WALLET_TAKEN,
                    _ => ST_REFUSED,
                });
            }
        };
        Ok(self.go(pid, cid, identity, &layout))
    }

    /// Starts the app stored in `slot` (`len`: its image's length): its read-only pages are mapped
    /// from the store by the key service, which checks the stored image as for a load; only its
    /// data, bss, heap and stack take RAM.
    fn start_stored(&mut self, slot: u8, len: usize, manifest: &[u8]) -> Result<(u8, [u8; 32]), u8> {
        self.reap();
        let m = check_manifest(manifest)?;
        let head = self.read_stored(slot, 0, len.min(12 + 8 * MAX_SECTIONS)).ok_or(ST_BAD_IMAGE)?;
        let (entry, sections) = parse_head(&head, len).ok_or(ST_BAD_IMAGE)?;
        // stored where `store_pad` puts it (`store_begin`): only its offset in a page matters
        let pad = tiffin_manifest::store_pad(sections[0].0, sections.len());
        let (_, ram_from) = tiffin_manifest::stored_pages(sections.iter().copied(), pad);
        let layout = Layout::new(entry, &sections, Some(ram_from), &m)?;
        // the image data the RAM part needs
        let first = layout.data_first(&sections);
        let data = match first {
            Some((from, to)) => self.read_stored(slot, 12 + 8 * sections.len() + from, to - from).ok_or(ST_BAD_IMAGE)?,
            None => Vec::new(),
        };
        let base = first.map_or(0, |(from, _)| from);
        let (pid, cid) = self.create(&layout, &sections, |off, buf| buf.copy_from_slice(&data[off - base..off - base + buf.len()]), 0)?;
        let started = self.keystore_store(store_op::START, |pg| {
            pg[8] = slot;
            pg[9] = pid;
            pg[12..16].copy_from_slice(&ram_from.to_le_bytes());
        });
        let identity = match started.as_ref().map(|pg| keystore_api::tiffin::Identity::read(&pg[16..])) {
            Ok(Some(id)) if id.verified() => id.identity,
            other => {
                log::warn!("manager: key service didn't start stored app {} as PID {}: {:?}", slot, pid, other.as_ref().err());
                kill(pid);
                self.keystore_unregister(pid);
                return Err(if matches!(other, Err(StoreResult::WalletTaken)) { ST_WALLET_TAKEN } else { ST_REFUSED });
            }
        };
        log::info!("manager: stored app {} runs its first {} k from the store", slot, layout.mapped() / 1024);
        self.stored_pids.push(pid);
        Ok(self.go(pid, cid, identity, &layout))
    }

    /// Reads `n` bytes of stored app `slot` (its image, then its host part) from `off`.
    fn read_stored(&mut self, slot: u8, off: usize, n: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let at = off + out.len();
            let pg = self
                .keystore_store(store_op::READ, |pg| {
                    pg[8] = slot;
                    pg[12..16].copy_from_slice(&(at as u32).to_le_bytes());
                })
                .ok()?;
            let got = (u32::from_le_bytes(pg[16..20].try_into().unwrap()) as usize).min(STORE_CHUNK);
            if got == 0 {
                return None;
            }
            out.extend_from_slice(&pg[20..20 + got.min(n - out.len())]);
        }
        Some(out)
    }

    /// RAM a new app could be given now: free RAM less what running apps may still take up to
    /// their limits and the services' reserve (`tiffin list`).
    pub(crate) fn ram_room(&self) -> Option<usize> {
        let promised: usize = self
            .watch
            .limits
            .iter()
            .map(|&(p, limit)| limit.saturating_sub(ram_used_by(p).unwrap_or(limit)))
            .sum();
        free_memory().map(|free| free.saturating_sub(promised + KERNEL_RESERVE))
    }

    /// Checks that `layout` fits in RAM, fills its RAM block (`fill(data offset, buf)` copies
    /// image data) and creates the process, waiting in the trampoline with its RAM limit set.
    /// `held` is RAM the caller gives back before the app runs (an uploaded image).
    fn create(
        &mut self,
        layout: &Layout,
        sections: &[(u32, u32)],
        fill: impl Fn(usize, &mut [u8]),
        held: usize,
    ) -> Result<(u8, xous::CID), u8> {
        let block = layout.hi - layout.ram_from + PAGE;
        // what running apps may still take up to their limits
        let promised: usize = self
            .watch
            .limits
            .iter()
            .map(|&(p, limit)| limit.saturating_sub(ram_used_by(p).unwrap_or(limit)))
            .sum();
        if let Some(free) = free_memory() {
            if free < block + 8 * PAGE || free + held < layout.limit + promised + KERNEL_RESERVE {
                log::warn!(
                    "manager: not enough RAM ({} k free, {} k needed, {} k promised to running apps)",
                    free / 1024,
                    layout.limit / 1024,
                    promised / 1024
                );
                return Err(ST_NO_MEMORY);
            }
        }
        let mut mem = xous::map_memory(None, None, block, xous::MemoryFlags::R | xous::MemoryFlags::W | xous::MemoryFlags::X)
            .map_err(|_| ST_NO_MEMORY)?;
        {
            let flat: &mut [u8] = unsafe { mem.as_slice_mut() };
            flat.fill(0);
            let mut off = 0;
            for &(virt, sf) in sections {
                let (virt, len) = (virt as usize, (sf & 0x00ff_ffff) as usize);
                if sf & tiffin_manifest::SECTION_NOCOPY == 0 {
                    // the part of the section in the RAM block
                    let from = virt.max(layout.ram_from);
                    if from < virt + len {
                        let at = from - layout.ram_from;
                        fill(off + (from - virt), &mut flat[at..at + (virt + len - from)]);
                    }
                    off += len;
                }
            }
            let t = layout.hi - layout.ram_from;
            for (i, w) in trampoline(layout.entry).iter().enumerate() {
                flat[t + 4 * i..t + 4 * i + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        let init = xous::ProcessInit {
            stack: unsafe { xous::MemoryRange::new(0x8000_0000 - 131072, 131072).unwrap() },
            text: mem,
            text_destination: xous::MemoryAddress::new(layout.ram_from).unwrap(),
            start: xous::MemoryAddress::new(layout.hi).unwrap(),
        };
        let (pid, cid) = match xous::rsyscall(xous::SysCall::CreateProcess(init)) {
            Ok(xous::Result::NewProcess(s)) => {
                // fields are private; the array form is (pid, connection, ..)
                let w: [usize; 7] = (&s).into();
                (w[0] as u8, w[1] as xous::CID)
            }
            other => {
                log::warn!("manager: CreateProcess failed: {:?}", other);
                xous::unmap_memory(mem).ok();
                return Err(ST_NO_MEMORY);
            }
        };
        // the process waits in the trampoline: the PID's last owner is forgotten and its limit is
        // set before it runs
        forget_waits(pid);
        if !set_ram_limit(pid, layout.limit) {
            log::warn!("manager: the kernel refused a RAM limit for PID {}", pid);
            kill(pid);
            return Err(ST_NO_MEMORY);
        }
        Ok((pid, cid))
    }

    /// The identity is registered: lets the process run its own code.
    fn go(&mut self, pid: u8, cid: xous::CID, identity: [u8; 32], layout: &Layout) -> (u8, [u8; 32]) {
        if xous::send_message(cid, xous::Message::new_scalar(0, 0, 0, 0, 0)).is_err() {
            log::warn!("manager: PID {} didn't take the start message", pid);
        }
        unsafe { xous::disconnect(cid).ok() };
        self.reload_apps();
        self.watch.limits.push((pid, layout.limit));
        // running again: no longer listed as stopped
        self.watch.stopped.retain(|s| s.identity != identity);
        log::info!("manager: loaded PID {} (RAM limit {} k)", pid, layout.limit / 1024);
        (pid, identity)
    }

    fn unload(&mut self, pid: u8) -> u8 {
        let runtime = self.app_table_ex().map_or(false, |t| t.iter().any(|(p, _, rt)| *p == pid && *rt));
        if !runtime {
            return ST_NOT_RUNTIME;
        }
        // hand back a frame listen it may be blocked in, then end it
        self.forget(pid);
        let killed = kill(pid);
        self.keystore_unregister(pid);
        self.reload_apps();
        self.watch.limits.retain(|&(p, _)| p != pid);
        log::info!("manager: unloaded PID {} (kill {})", pid, if killed { "ok" } else { "failed: already gone?" });
        ST_OK
    }
}

fn store_status(r: StoreResult) -> Vec<u8> { [&[ST_STORE][..], &(r as u32).to_le_bytes()].concat() }

impl Router {
    /// A store op whose input goes at page offset 8; replies status + `out_len` bytes from
    /// `out_at` (after the ok status byte).
    fn store_simple(&mut self, op: u8, input: &[u8], out_at: usize, out_len: usize) -> Vec<u8> {
        match self.keystore_store(op, |pg| pg[8..8 + input.len()].copy_from_slice(input)) {
            Ok(pg) => [&[ST_OK][..], &pg[out_at..out_at + out_len]].concat(),
            Err(r) => store_status(r),
        }
    }

    /// The next chunk of a streamed kept app (`OP_PERSIST_STREAM`), written to the store; the
    /// last one commits the store entry and answers with its result.
    fn stream_chunk(&mut self, off: usize, data: &[u8]) -> Vec<u8> {
        let Some(mut s) = self.stream.take() else { return status(ST_BAD_REQUEST) };
        if off != s.written || off + data.len() > s.total {
            return status(ST_BAD_REQUEST);
        }
        if off == 0 {
            // the whole section table is in the first chunk (12 + 8 * 32 bytes at most)
            let Some((_, sections)) = parse_head(data, s.image_len) else { return status(ST_BAD_IMAGE) };
            if let Err(r) = self.store_begin(&s.manifest, s.image_len, s.total - s.image_len, &s.hash, &s.sig, &sections) {
                return store_status(r);
            }
        }
        if let Err(r) = self.store_write(off, data) {
            return store_status(r);
        }
        s.written += data.len();
        if s.written < s.total {
            self.stream = Some(s);
            return status(ST_OK);
        }
        match self.keystore_store(store_op::COMMIT, |_| {}) {
            Ok(_) => status(ST_OK),
            Err(r) => store_status(r),
        }
    }

    /// Starts a store entry (the key service checks the owner's signature over `hash`), with the
    /// image placed in its page so that its read-only pages can run in place.
    fn store_begin(
        &mut self,
        manifest: &[u8],
        image_len: usize,
        host_len: usize,
        hash: &[u8; 64],
        sig: &[u8],
        sections: &[(u32, u32)],
    ) -> Result<(), StoreResult> {
        let pad = tiffin_manifest::store_pad(sections[0].0, sections.len());
        use store_op::{BEGIN_HASH, BEGIN_IMAGE, BEGIN_PAD, BEGIN_SIG};
        if manifest.len() > keystore_api::tiffin::MAX_MANIFEST {
            return Err(StoreResult::BadInput);
        }
        self.keystore_store(store_op::BEGIN, |pg| {
            pg[8..8 + manifest.len()].copy_from_slice(manifest);
            pg[BEGIN_IMAGE..BEGIN_IMAGE + 4].copy_from_slice(&(image_len as u32).to_le_bytes());
            pg[BEGIN_IMAGE + 4..BEGIN_HASH].copy_from_slice(&(host_len as u32).to_le_bytes());
            pg[BEGIN_HASH..BEGIN_SIG].copy_from_slice(hash);
            pg[BEGIN_SIG..BEGIN_PAD].copy_from_slice(sig);
            pg[BEGIN_PAD..BEGIN_PAD + 4].copy_from_slice(&(pad as u32).to_le_bytes());
        })
        .map(|_| ())
    }

    /// Writes `bytes` at `off` (into image || host part) of the store entry being written.
    fn store_write(&mut self, off: usize, bytes: &[u8]) -> Result<(), StoreResult> {
        for (k, chunk) in bytes.chunks(STORE_CHUNK).enumerate() {
            self.keystore_store(store_op::WRITE, |pg| {
                pg[8..12].copy_from_slice(&((off + k * STORE_CHUNK) as u32).to_le_bytes());
                pg[12..16].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
                pg[16..16 + chunk.len()].copy_from_slice(chunk);
            })?;
        }
        Ok(())
    }

    /// (slot, image length, host part length, manifest) of every stored app.
    fn stored_ex(&mut self) -> Vec<(u8, usize, usize, Vec<u8>)> {
        let word = |e: &[u8], at: usize| u32::from_le_bytes(e[at..at + 4].try_into().unwrap()) as usize;
        let mut out = Vec::new();
        let mut first = 0;
        // as many entries as fit in a page at a time
        while first < keystore_api::tiffin::MAX_STORED_APPS {
            let Ok(pg) = self.keystore_store(store_op::LIST, |pg| pg[8..12].copy_from_slice(&(first as u32).to_le_bytes()))
            else {
                break;
            };
            let n = (u32::from_le_bytes(pg[8..12].try_into().unwrap()) as usize).min(store_op::LIST_PER_PAGE);
            if n == 0 {
                break;
            }
            for k in 0..n {
                let e = &pg[12 + k * STORE_LIST_ENTRY..12 + (k + 1) * STORE_LIST_ENTRY];
                if e[0] == 1 {
                    out.push(((first + k) as u8, word(e, 4), word(e, 8), e[12..12 + tiffin_manifest::LEN].to_vec()));
                }
            }
            first += n;
        }
        out
    }

    /// (slot, image length, manifest) of every stored app.
    fn stored(&mut self) -> Vec<(u8, usize, Vec<u8>)> {
        self.stored_ex().into_iter().map(|(slot, image, _, m)| (slot, image, m)).collect()
    }

    /// `OP_USAGE`: lines of `name values...`: `ram total free`, `rram total firmware` (bytes the
    /// boot code, firmware and built-in apps have), `store total used`, `data slots used
    /// slot-bytes`, then `app identity bytes` per stored app (a 16-digit identity prefix) and
    /// `appdata identity slots` per owner of app data (the whole identity, so that the data of an
    /// app no longer installed can be wiped); `more` if it didn't all fit.
    fn usage(&mut self) -> Vec<u8> {
        use bao1x_api::offsets::dabao::{TIFFIN_DATA_LEN, TIFFIN_STORE_RANGES};
        use core::fmt::Write;
        let pg = match self.keystore_store(store_op::USAGE, |_| {}) {
            Ok(pg) => pg,
            Err(r) => return store_status(r),
        };
        let u32_at = |i: usize| u32::from_le_bytes(pg[i..i + 4].try_into().unwrap()) as usize;
        let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        let rram = bao1x_api::offsets::RRAM_STORAGE_LEN;
        let store: usize = TIFFIN_STORE_RANGES.iter().map(|(_, len)| len).sum();
        let mut text = String::new();
        writeln!(text, "ram {} {}", utralib::HW_SRAM_MEM_LEN, free_memory().unwrap_or(0)).ok();
        writeln!(text, "rram {} {}", rram, rram - store - TIFFIN_DATA_LEN).ok();
        writeln!(text, "store {} {}", u32_at(8), u32_at(12)).ok();
        writeln!(text, "data {} {} {}", u32_at(16), u32_at(20), u32_at(24)).ok();
        let mut lines = Vec::new();
        for k in 0..pg[28] as usize {
            let at = 32 + k * store_op::USAGE_APP;
            lines.push(format!("app {} {}\n", hex(&pg[at..at + 8]), u32_at(at + 32)));
        }
        for k in 0..pg[29] as usize {
            let at = store_op::USAGE_DATA_AT + k * store_op::USAGE_DATA;
            lines.push(format!("appdata {} {}\n", hex(&pg[at..at + 32]), u32_at(at + 32)));
        }
        for line in lines {
            if 1 + text.len() + line.len() + 5 > tiffin_frames::MAX_PAYLOAD {
                text.push_str("more\n");
                break;
            }
            text.push_str(&line);
        }
        [&[ST_OK][..], text.as_bytes()].concat()
    }

    fn store_list(&mut self, from: u8) -> Vec<u8> {
        use core::fmt::Write;
        let mut text = String::new();
        for (slot, len, host, manifest) in self.stored_ex().into_iter().filter(|(slot, ..)| *slot >= from) {
            if let Ok(m) = tiffin_manifest::Manifest::parse(&manifest) {
                let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
                let mut line = String::new();
                writeln!(
                    line,
                    "{} {} {} {} {} {} {}",
                    slot,
                    core::str::from_utf8(m.app_id()).unwrap_or("?"),
                    m.app_version,
                    hex(&m.identity::<crate::sha512::Sha512>()),
                    hex(&m.dev_pubkey),
                    len,
                    host
                )
                .ok();
                // the status byte, this line and a "+" line must fit in the frame
                if 1 + text.len() + line.len() + 2 > tiffin_frames::MAX_PAYLOAD {
                    text.push_str("+\n");
                    break;
                }
                text.push_str(&line);
            }
        }
        [&[ST_OK][..], text.as_bytes()].concat()
    }

    /// Starts the kept app with this identity (`OP_START`, and restarts after a crash). Refused if
    /// it already runs: the key service starts an identity once.
    fn start_kept(&mut self, identity: [u8; 32]) -> Result<(u8, [u8; 32]), u8> {
        let (slot, len, manifest) = self
            .stored()
            .into_iter()
            .find(|(_, _, m)| tiffin_manifest::Manifest::parse(m).map_or(false, |m| m.identity::<crate::sha512::Sha512>() == identity))
            .ok_or(ST_BAD_REQUEST)?;
        self.start_stored(slot, len, &manifest)
    }

    /// At boot: starts every app in the store, through the same checks as `tiffin load`.
    pub fn boot_store(&mut self) {
        for (slot, len, manifest) in self.stored() {
            match self.start_stored(slot, len, &manifest) {
                Ok((pid, _)) => log::info!("manager: started stored app {} as PID {}", slot, pid),
                Err(e) => {
                    log::warn!("manager: stored app {} didn't start (status {})", slot, e);
                    // listed with why, so `tiffin list` and the web app can say it (and offer start)
                    if let Ok(m) = tiffin_manifest::Manifest::parse(&manifest) {
                        self.watch.stopped.push(Stopped {
                            app_id: String::from_utf8_lossy(m.app_id()).into_owned(),
                            version: m.app_version,
                            identity: m.identity::<crate::sha512::Sha512>(),
                            why: WHY_NOT_STARTED,
                            bytes: 0,
                            code: e as u32,
                            // RAM is short while everything starts: one more try once boot settles
                            restart_at: (e == ST_NO_MEMORY).then(|| self.watch.now + BOOT_RETRY_MS),
                        });
                    }
                }
            }
        }
    }

    /// Every second: apps that ended are cleaned up and reported, and kept apps due for a
    /// restart are started again.
    pub fn app_watch(&mut self, now: u64) {
        self.watch.now = now;
        if self.watch.reboot_at.is_some_and(|t| now >= t) {
            self.watch.reboot_at = None;
            let xns = xous_names::XousNames::new().unwrap();
            match susres::Susres::new_without_hook(&xns).and_then(|s| s.reboot(true)) {
                Ok(()) => {}
                Err(e) => log::warn!("manager: couldn't restart: {:?}", e),
            }
        }
        self.reap();
        let due: Vec<[u8; 32]> = self
            .watch
            .stopped
            .iter()
            .filter(|s| s.restart_at.map_or(false, |t| t <= now))
            .map(|s| s.identity)
            .collect();
        for identity in due {
            if self.start_kept(identity).is_err() {
                // no longer kept, or it doesn't start: it stays stopped
                if let Some(s) = self.watch.stopped.iter_mut().find(|s| s.identity == identity) {
                    s.restart_at = None;
                }
            }
        }
    }

    /// Takes the kernel's records of apps that ended by themselves: drops their router and key
    /// service state, and lists them as stopped (a kept app that crashed or ran out of RAM gets
    /// a restart, `RESTART_DELAYS_MS`).
    pub(crate) fn reap(&mut self) {
        while let Some((pid, why, bytes, code)) = take_exit() {
            self.watch.limits.retain(|&(p, _)| p != pid);
            if why == WHY_KILLED {
                continue; // the manager ended it and cleaned up already
            }
            let app = self
                .app_table_ex()
                .and_then(|t| t.iter().find(|(p, _, rt)| *p == pid && *rt).map(|(_, id, _)| id.clone()));
            self.forget(pid);
            self.keystore_unregister(pid);
            self.reload_apps();
            let Some(id) = app else {
                log::warn!("manager: PID {} ended ({}), not a known app", pid, why_name(why));
                continue;
            };
            let now = self.watch.now;
            let failed = why == WHY_CRASH || why == WHY_OUT_OF_MEMORY;
            let failures = if failed {
                let f = &mut self.watch.failures;
                match f.iter_mut().find(|(i, _, _)| *i == id.identity) {
                    Some(e) if now.saturating_sub(e.2) <= FAILURE_WINDOW_MS => {
                        e.1 += 1;
                        e.1
                    }
                    Some(e) => {
                        *e = (id.identity, 1, now);
                        1
                    }
                    None => {
                        f.push((id.identity, 1, now));
                        1
                    }
                }
            } else {
                0
            };
            let kept = self.stored().iter().any(|(_, _, m)| {
                tiffin_manifest::Manifest::parse(m).map_or(false, |m| m.identity::<crate::sha512::Sha512>() == id.identity)
            });
            let restart_at = (failed && kept && failures <= RESTART_DELAYS_MS.len())
                .then(|| now + RESTART_DELAYS_MS[failures - 1]);
            log::warn!(
                "manager: PID {} ({}) {} holding {} k (code {}){}",
                pid,
                id.app_id(),
                why_name(why),
                bytes / 1024,
                code,
                match restart_at {
                    Some(t) => format!("; restart in {} s", (t - now) / 1000),
                    None if failed && kept => "; failed too often, stays stopped".into(),
                    None => String::new(),
                }
            );
            self.watch.stopped.retain(|s| s.identity != id.identity);
            self.watch.stopped.push(Stopped {
                app_id: id.app_id().into(),
                version: id.app_version,
                identity: id.identity,
                why,
                bytes,
                code,
                restart_at,
            });
            // a short list: the oldest go first
            if self.watch.stopped.len() > 8 {
                self.watch.stopped.remove(0);
            }
        }
    }
}

/// Has the ticktimer forget what the process that had `pid` before waited for.
fn forget_waits(pid: u8) {
    let sent = xous::connect(xous::SID::from_bytes(b"ticktimer-server").unwrap()).and_then(|cid| {
        xous::send_message(
            cid,
            xous::Message::new_blocking_scalar(bao1x_api::dabao::TICKTIMER_FORGET_PID_OPCODE, pid as usize, 0, 0, 0),
        )
    });
    if let Err(e) = sent {
        log::warn!("manager: the ticktimer didn't forget PID {}: {:?}", pid, e);
    }
}

fn kill(pid: u8) -> bool {
    matches!(
        xous::rsyscall(xous::SysCall::PlatformSpecific(PLATFORM_KILL_PROCESS, pid as usize, 0, 0, 0, 0, 0)),
        Ok(xous::Result::Ok)
    )
}
