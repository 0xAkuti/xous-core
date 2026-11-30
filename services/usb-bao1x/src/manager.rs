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
//! | 0x12 commit | the developer-signed manifest (240) | pid u8, identity (32) |
//! | 0x13 unload | pid u8 | — |
//!
//! The image is the loader's form of the app (`"TFNI"`, entry, sections, data; host:
//! `tiffin-sign-app image`). On commit the manager hashes it exactly as the boot loader hashes an
//! app in the bundle, lays the sections out in one block, and starts the process at a
//! trampoline that waits for a message. Only after the key service has accepted the manifest
//! for that PID (signature, the hash computed here, no system permissions, identity not
//! already running) does the manager send "go" and the app's own code start. So a reused PID
//! never runs a single instruction with the previous app's identity.
//!
//! Who may load: anyone who can open the frames interface (the host tool asks the owner).
//! Runtime apps can only get `keys`, `usb-frames`, `user-presence`, `fido`.

use keystore_api::tiffin::{STORE_CHUNK, STORE_LIST_ENTRY, StoreResult, store_op};

use crate::router::Router;

pub const OP_BEGIN: u8 = 0x10;
pub const OP_CHUNK: u8 = 0x11;
pub const OP_COMMIT: u8 = 0x12;
pub const OP_UNLOAD: u8 = 0x13;
/// App store (docs/app-store.md, keystore `appstore.rs`); the owner signs persist and forget.
/// persist: owner signature (64), manifest (240); stores the uploaded image (keeps the upload)
pub const OP_PERSIST: u8 = 0x14;
/// -> challenge (32), single use, for the next persist or forget
pub const OP_CHALLENGE: u8 = 0x15;
/// forget: identity (32), owner signature (64)
pub const OP_FORGET: u8 = 0x16;
/// -> text, one line per stored app: `slot app_id version identity(full) dev_key(prefix) bytes`
pub const OP_STORE_LIST: u8 = 0x17;
/// enroll: owner public key (32); only while none is enrolled
pub const OP_ENROLL: u8 = 0x18;
/// -> enrolled u8, owner public key (32)
pub const OP_OWNER: u8 = 0x19;
/// Device setup (Tiffin docs/recovery.md, keystore `setup.rs`).
/// -> origin u8 (keystore_api::tiffin::setup::origin)
pub const OP_SETUP_STATUS: u8 = 0x1a;
/// -> challenge (32), the device's one-time X25519 key (32); for the next setup or reset
pub const OP_SETUP_START: u8 = 0x1b;
/// setup, after a touch: mode u8, entropy length u8, host one-time key (32), sealed entropy (48,
/// import only), owner signature (64) -> generate: entropy length u8, sealed entropy (len + 16)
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
/// restore commit, after a touch: owner signature (64) over the whole file
pub const OP_RESTORE_COMMIT: u8 = 0x24;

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

/// Whether a manager request needs a touch before it runs (`Router::router_request`).
pub fn needs_touch(p: &[u8]) -> bool {
    matches!((p.first(), p.len()), (Some(&OP_SETUP), SETUP_LEN) | (Some(&OP_RESET), 65) | (Some(&OP_RESTORE_COMMIT), 65))
}

pub fn touch_op_name(p: &[u8]) -> &'static str {
    match p.first() {
        Some(&OP_RESET) => "reset",
        Some(&OP_RESTORE_COMMIT) => "restore",
        _ => "setup",
    }
}

const MAX_IMAGE: usize = 256 * 1024;
const MAX_SPAN: usize = 512 * 1024;
const MAX_SECTIONS: usize = 32;
const PAGE: usize = 4096;
/// User code must stay below the stack and the kernel's fixed regions.
const MAX_VIRT: u32 = 0x4000_0000;
/// Kernel `PlatformCallAbi::KillProcess` and `FreeMemory` (kernel/src/platform/bao1x/mod.rs).
const PLATFORM_KILL_PROCESS: usize = 0x100;
const PLATFORM_FREE_MEMORY: usize = 0x101;
/// RAM left free for the new app's stack and heap and for everyone else's growth. Running out
/// hangs the device (a page fault the kernel can't serve), so the manager refuses instead.
const RESERVE: usize = 128 * 1024;
const SYSCALL_RECEIVE_MESSAGE: u32 = 15;

/// An app image being uploaded or read from the store. It has pages of its own, not the heap
/// (which never shrinks): dropping it zeroes them and gives them back.
pub struct Upload {
    mem: xous::MemoryRange,
    total: usize,
    len: usize,
}

impl Upload {
    fn new(total: usize) -> Option<Upload> {
        let size = (total.max(1) + PAGE - 1) & !(PAGE - 1);
        let mem = xous::map_memory(None, None, size, xous::MemoryFlags::R | xous::MemoryFlags::W).ok()?;
        Some(Upload { mem, total, len: 0 })
    }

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

/// Free RAM in bytes, if the kernel says.
fn free_memory() -> Option<usize> {
    match xous::rsyscall(xous::SysCall::PlatformSpecific(PLATFORM_FREE_MEMORY, 0, 0, 0, 0, 0, 0)) {
        Ok(xous::Result::Scalar1(n)) => Some(n),
        _ => None,
    }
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
    /// A manager request (router target `-`, first byte 0x10..=0x13).
    pub fn manager_request(&mut self, p: &[u8]) -> Vec<u8> {
        match p.first() {
            Some(&OP_BEGIN) if p.len() == 5 => {
                let total = u32::from_le_bytes(p[1..5].try_into().unwrap()) as usize;
                if total > MAX_IMAGE {
                    return status(ST_TOO_LARGE);
                }
                self.upload = None;
                match Upload::new(total) {
                    Some(up) => {
                        self.upload = Some(up);
                        status(ST_OK)
                    }
                    None => status(ST_NO_MEMORY),
                }
            }
            Some(&OP_CHUNK) if p.len() > 5 => {
                let off = u32::from_le_bytes(p[1..5].try_into().unwrap()) as usize;
                let Some(up) = self.upload.as_mut() else { return status(ST_BAD_REQUEST) };
                if !up.put(off, &p[5..]) {
                    return status(ST_BAD_REQUEST);
                }
                status(ST_OK)
            }
            Some(&OP_COMMIT) if p.len() == 1 + 240 => match self.commit(&p[1..]) {
                Ok((pid, identity)) => [&[ST_OK, pid][..], &identity].concat(),
                Err(s) => status(s),
            },
            Some(&OP_UNLOAD) if p.len() == 2 => status(self.unload(p[1])),
            Some(&OP_CHALLENGE) if p.len() == 1 => self.store_simple(store_op::CHALLENGE, &[], 8, 32),
            Some(&OP_OWNER) if p.len() == 1 => self.store_simple(store_op::OWNER, &[], 8, 36),
            Some(&OP_ENROLL) if p.len() == 33 => self.store_simple(store_op::ENROLL, &p[1..], 0, 0),
            Some(&OP_FORGET) if p.len() == 97 => self.store_simple(store_op::REMOVE, &p[1..], 0, 0),
            Some(&OP_PERSIST) if p.len() == 1 + 64 + 240 => self.persist(&p[1..65], &p[65..]),
            Some(&OP_STORE_LIST) if p.len() == 1 => self.store_list(),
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
            Answer::Pressed => {}
            Answer::Timeout => return status(ST_NO_TOUCH),
            Answer::Busy => return status(ST_TOUCH_BUSY),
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
            _ => self.store_simple(store_op::RESET, &p[1..65], 0, 0),
        }
    }

    fn commit(&mut self, manifest: &[u8]) -> Result<(u8, [u8; 32]), u8> {
        let up = self.upload.take().ok_or(ST_BAD_REQUEST)?;
        if !up.complete() {
            return Err(ST_BAD_REQUEST);
        }
        self.start_app(up, manifest)
    }

    /// Starts an app from its runtime image: the uploaded one, or one from the app store. The
    /// image's pages are given back before the app runs.
    pub(crate) fn start_app(&mut self, image: Upload, manifest: &[u8]) -> Result<(u8, [u8; 32]), u8> {
        let Some((entry, sections, data)) = parse_image(image.bytes()) else { return Err(ST_BAD_IMAGE) };
        let hash = tiffin_manifest::code_hash::<sha2::Sha512>(entry, sections.iter().copied(), data);
        // cheap checks first; the key service checks again, with the signature
        let m = tiffin_manifest::Manifest::parse(manifest).map_err(|_| ST_BAD_IMAGE)?;
        if m.code_hash != hash {
            log::warn!("manager: manifest is for other code");
            return Err(ST_BAD_IMAGE);
        }
        if m.permissions & 0xFF00 != 0 {
            log::warn!("manager: runtime apps can't have system permissions");
            return Err(ST_REFUSED);
        }

        // one block from the first section's page to the last section's end, then a page
        // with the trampoline
        let lo = sections[0].0 as usize & !(PAGE - 1);
        let (lv, lsf) = *sections.last().unwrap();
        let hi = (lv as usize + (lsf & 0x00ff_ffff) as usize + PAGE - 1) & !(PAGE - 1);
        let span = hi - lo + PAGE;
        if span > MAX_SPAN {
            return Err(ST_TOO_LARGE);
        }
        // the block is filled while the image is still here; then the image's pages go back
        if let Some(free) = free_memory() {
            if free < span + 8 * PAGE || free + image.mem.len() < span + RESERVE {
                log::warn!("manager: not enough RAM ({} k free, {} k needed)", free / 1024, (span + RESERVE) / 1024);
                return Err(ST_NO_MEMORY);
            }
        }
        let mut mem = xous::map_memory(None, None, span, xous::MemoryFlags::R | xous::MemoryFlags::W | xous::MemoryFlags::X)
            .map_err(|_| ST_NO_MEMORY)?;
        {
            let flat: &mut [u8] = unsafe { mem.as_slice_mut() };
            flat.fill(0);
            let mut off = 0;
            for &(virt, sf) in &sections {
                let len = (sf & 0x00ff_ffff) as usize;
                if sf & tiffin_manifest::SECTION_NOCOPY == 0 {
                    let at = virt as usize - lo;
                    flat[at..at + len].copy_from_slice(&data[off..off + len]);
                    off += len;
                }
            }
            for (i, w) in trampoline(entry).iter().enumerate() {
                flat[hi - lo + 4 * i..hi - lo + 4 * i + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        drop(image);
        let init = xous::ProcessInit {
            stack: unsafe { xous::MemoryRange::new(0x8000_0000 - 131072, 131072).unwrap() },
            text: mem,
            text_destination: xous::MemoryAddress::new(lo).unwrap(),
            start: xous::MemoryAddress::new(hi).unwrap(),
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
        // the process waits in the trampoline: give it its identity before it runs
        let identity = match self.keystore_register(pid, &hash, manifest) {
            Ok(id) => id,
            Err(why) => {
                log::warn!("manager: key service refused PID {}: {:?}", pid, why);
                kill(pid);
                return Err(ST_REFUSED);
            }
        };
        if xous::send_message(cid, xous::Message::new_scalar(0, 0, 0, 0, 0)).is_err() {
            log::warn!("manager: PID {} didn't take the start message", pid);
        }
        unsafe { xous::disconnect(cid).ok() };
        self.reload_apps();
        log::info!("manager: loaded PID {}", pid);
        Ok((pid, identity))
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

    /// Stores the upload, which stays for the commit that starts it.
    fn persist(&mut self, sig: &[u8], manifest: &[u8]) -> Vec<u8> {
        let Some(up) = self.upload.take() else { return status(ST_BAD_REQUEST) };
        let r = if up.complete() { self.persist_image(up.bytes(), sig, manifest) } else { status(ST_BAD_REQUEST) };
        self.upload = Some(up);
        r
    }

    fn persist_image(&mut self, image: &[u8], sig: &[u8], manifest: &[u8]) -> Vec<u8> {
        let hash: [u8; 64] = {
            use sha2::Digest;
            let mut h = sha2::Sha512::new();
            h.update(manifest);
            h.update(image);
            h.finalize().into()
        };
        let begun = self.keystore_store(store_op::BEGIN, |pg| {
            pg[8..248].copy_from_slice(manifest);
            pg[248..252].copy_from_slice(&(image.len() as u32).to_le_bytes());
            pg[252..316].copy_from_slice(&hash);
            pg[316..380].copy_from_slice(sig);
        });
        if let Err(r) = begun {
            return store_status(r);
        }
        for (k, chunk) in image.chunks(STORE_CHUNK).enumerate() {
            let w = self.keystore_store(store_op::WRITE, |pg| {
                pg[8..12].copy_from_slice(&((k * STORE_CHUNK) as u32).to_le_bytes());
                pg[12..16].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
                pg[16..16 + chunk.len()].copy_from_slice(chunk);
            });
            if let Err(r) = w {
                return store_status(r);
            }
        }
        match self.keystore_store(store_op::COMMIT, |_| {}) {
            Ok(_) => status(ST_OK),
            Err(r) => store_status(r),
        }
    }

    /// (slot, image length, manifest) of every stored app.
    fn stored(&mut self) -> Vec<(u8, usize, [u8; 240])> {
        let Ok(pg) = self.keystore_store(store_op::LIST, |_| {}) else { return Vec::new() };
        let n = u32::from_le_bytes(pg[8..12].try_into().unwrap()) as usize;
        (0..n.min(8))
            .filter_map(|i| {
                let e = &pg[12 + i * STORE_LIST_ENTRY..12 + (i + 1) * STORE_LIST_ENTRY];
                (e[0] == 1).then(|| {
                    (i as u8, u32::from_le_bytes(e[4..8].try_into().unwrap()) as usize, e[8..248].try_into().unwrap())
                })
            })
            .collect()
    }

    fn store_list(&mut self) -> Vec<u8> {
        use core::fmt::Write;
        let mut text = String::new();
        for (slot, len, manifest) in self.stored() {
            if let Ok(m) = tiffin_manifest::Manifest::parse(&manifest) {
                let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
                writeln!(
                    text,
                    "{} {} {} {} {} {}",
                    slot,
                    core::str::from_utf8(m.app_id()).unwrap_or("?"),
                    m.app_version,
                    hex(&m.identity::<sha2::Sha512>()),
                    hex(&m.dev_pubkey[..8]),
                    len
                )
                .ok();
            }
        }
        [&[ST_OK][..], text.as_bytes()].concat()
    }

    /// At boot: starts every app in the store, through the same checks as `tiffin load`.
    pub fn boot_store(&mut self) {
        for (slot, len, manifest) in self.stored() {
            let Some(mut image) = Upload::new(len) else {
                log::warn!("manager: no memory for stored app in slot {}", slot);
                continue;
            };
            let mut ok = true;
            while !image.complete() {
                let off = image.len;
                match self.keystore_store(store_op::READ, |pg| {
                    pg[8] = slot;
                    pg[12..16].copy_from_slice(&(off as u32).to_le_bytes());
                }) {
                    Ok(pg) => {
                        let n = u32::from_le_bytes(pg[16..20].try_into().unwrap()) as usize;
                        if n == 0 || n > STORE_CHUNK || !image.put(off, &pg[20..20 + n]) {
                            ok = false;
                            break;
                        }
                    }
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                log::warn!("manager: can't read stored app in slot {}", slot);
                continue;
            }
            match self.start_app(image, &manifest) {
                Ok((pid, _)) => log::info!("manager: started stored app from slot {} as PID {}", slot, pid),
                Err(e) => log::warn!("manager: stored app in slot {} didn't start (status {})", slot, e),
            }
        }
    }
}

fn kill(pid: u8) -> bool {
    matches!(
        xous::rsyscall(xous::SysCall::PlatformSpecific(PLATFORM_KILL_PROCESS, pid as usize, 0, 0, 0, 0, 0)),
        Ok(xous::Result::Ok)
    )
}
