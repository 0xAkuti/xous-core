//! Tiffin app store, keystore part (Tiffin `docs/app-store.md`). Security-critical.
//!
//! RRAM ranges at `TIFFIN_STORE_RANGES` (reserved for this process by the loader) hold apps an
//! owner approved to start at every boot, each with its host part (the app's signed description
//! for computers, opaque here). A directory page lists the entries; each entry is whole pages: a
//! header page, then the runtime image (placed so its read-only pages can run in place), then
//! the host part. Every change is signed by a paired computer's ed25519 key (an owner, up to
//! `MAX_OWNERS`) over a single-use challenge from here. Before anything is written the
//! signature is checked; while the image is written its hashes are computed here, and the entry
//! becomes valid (its header, then its directory entry, are written last) only if what was
//! written is what the owner signed and the developer manifest verifies against the image's
//! code hash. System permissions and older versions than the stored one are refused. Pairing a
//! computer is the app manager's to approve (a 2-second hold of PB1); this side only records the
//! key.
//!
//! **Running in place.** `START` maps a stored app's read-only pages into its process (kernel
//! `MapCode`, the pages stay this process's). The entry is then pinned until the process is
//! unregistered: nothing is written into a pinned entry's pages, even after it is removed from
//! the directory, so the code an identity was registered for never changes under it.

use bao1x_api::offsets::dabao::TIFFIN_STORE_RANGES;
use bao1x_hal::rram::Reram;
use keystore_api::tiffin::{
    MAX_HOST_PART, MAX_OWNERS, MAX_STORED_APPS, OWNER_OP_PERSIST, OWNER_OP_REMOVE, OWNER_OP_UNPAIR, STORE_CHUNK,
    STORE_DIR_ENTRY, STORE_DIR_MAGIC, STORE_ENTRY_MAGIC, STORE_FORMAT, STORE_HEADER_LEN, STORE_IMAGE_OFFSET,
    STORE_LIST_ENTRY, STORE_MAGIC, StoreResult, owner_message, store_answer, store_op,
};
use sha2::{Digest, Sha512};
use tiffin_manifest::{Manifest, PageSource};

const PAGE: usize = 4096;
/// Most sections in a runtime image (as the app manager).
const MAX_SECTIONS: usize = 32;
/// Kernel call: map pages this process owns into an app (kernel `tiffin_code.rs`).
const PLATFORM_MAP_CODE: usize = 0x105;

/// The paired computers' keys, by place.
pub type Owners = [Option<[u8; 32]>; MAX_OWNERS];

/// Checks an owner signature over `op`, `challenge` and `hash` against every paired computer.
pub fn verify_owner(owners: &Owners, op: u8, challenge: &[u8; 32], hash: &[u8; 64], sig: &[u8]) -> Result<(), StoreResult> {
    let sig = ed25519_dalek::Signature::from_bytes(sig.try_into().map_err(|_| StoreResult::BadInput)?);
    let msg = owner_message(op, challenge, hash);
    let mut any = false;
    for key in owners.iter().flatten() {
        any = true;
        if let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(key) {
            if vk.verify_strict(&msg, &sig).is_ok() {
                return Ok(());
            }
        }
    }
    Err(if any { StoreResult::BadSignature } else { StoreResult::NotEnrolled })
}

/// A stored app: its pages, from its header page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Extent {
    first: usize,
    pages: usize,
}

impl Extent {
    fn overlaps(&self, o: &Extent) -> bool { self.first < o.first + o.pages && o.first < self.first + self.pages }
}

/// A valid entry.
struct Entry {
    at: Extent,
    image: usize,
    host: usize,
    pad: usize,
    manifest: Manifest,
}

struct Session {
    /// directory entry
    slot: usize,
    at: Extent,
    pad: usize,
    /// image length; the host part follows it
    image: usize,
    len: usize,
    written: usize,
    manifest: [u8; 240],
    signed_hash: [u8; 64],
    /// SHA-512(manifest || image), as written
    outer: Sha512,
    /// SHA-512(CODE_DOMAIN || image[4..]): the code hash
    code: Sha512,
    first4: [u8; 4],
}

/// A stored app checked for `START`, before its identity is registered.
pub struct Start {
    pub pid: u8,
    pub code_hash: [u8; 64],
    pub manifest: [u8; 240],
    slot: usize,
}

pub struct AppStore {
    /// One mapping per range of `TIFFIN_STORE_RANGES`.
    mems: Vec<xous::MemoryRange>,
    challenge: Option<[u8; 32]>,
    session: Option<Session>,
    /// (pid, extent) of apps running from the store.
    pinned: Vec<(u8, Extent)>,
}

fn rram_offset(addr: usize) -> usize { addr - utralib::HW_RERAM_MEM }

/// Pages of the store before range `r`.
fn range_first(r: usize) -> usize { TIFFIN_STORE_RANGES[..r].iter().map(|(_, len)| len / PAGE).sum() }

fn total_pages() -> usize { range_first(TIFFIN_STORE_RANGES.len()) }

/// (range, page in it) of store page `p`.
fn locate(p: usize) -> Option<(usize, usize)> {
    (0..TIFFIN_STORE_RANGES.len()).find_map(|r| {
        let (first, n) = (range_first(r), TIFFIN_STORE_RANGES[r].1 / PAGE);
        (p >= first && p < first + n).then(|| (r, p - first))
    })
}

/// RRAM address of store page `p`.
fn page_addr(p: usize) -> usize {
    let (r, i) = locate(p).expect("store page out of range");
    TIFFIN_STORE_RANGES[r].0 + i * PAGE
}

/// True if the extent lies in one range and not on the directory page.
fn fits(at: &Extent) -> bool {
    at.first >= 1
        && at.pages >= 2
        && matches!((locate(at.first), locate(at.first + at.pages - 1)), (Some((a, _)), Some((b, _))) if a == b)
}

/// Pages an entry takes: header, then pad, image and host part.
fn pages_for(pad: usize, image: usize, host: usize) -> usize { 1 + (pad + image + host).div_ceil(PAGE) }

impl AppStore {
    /// Maps the store and hands its ranges to the RRAM driver for writes. A store without a
    /// directory (new, or an older format) gets an empty one.
    pub fn new(rram: &mut Reram) -> Option<Self> {
        let mut mems = Vec::new();
        for &(start, len) in TIFFIN_STORE_RANGES.iter() {
            let mem = xous::map_memory(
                xous::MemoryAddress::new(start),
                None,
                len,
                xous::MemoryFlags::R | xous::MemoryFlags::W,
            )
            .map_err(|e| log::error!("app store: can't map {:08x}: {:?}", start, e))
            .ok()?;
            rram.add_range(rram_offset(start), mem);
            mems.push(mem);
        }
        let store = AppStore { mems, challenge: None, session: None, pinned: Vec::new() };
        if &store.page(0)[0..4] != STORE_DIR_MAGIC || store.page(0)[4..8] != 1u32.to_le_bytes() {
            let mut dir = [0u8; 32 + MAX_STORED_APPS * STORE_DIR_ENTRY];
            dir[0..4].copy_from_slice(STORE_DIR_MAGIC);
            dir[4..8].copy_from_slice(&1u32.to_le_bytes());
            if rram.write_slice(rram_offset(page_addr(0)), &dir).is_err() {
                log::error!("app store: can't write the directory");
                return None;
            }
            log::info!("app store: new directory (format {}); apps kept in an older format are gone", STORE_FORMAT);
        }
        Some(store)
    }

    /// Store page `p`, as mapped here.
    fn page(&self, p: usize) -> &[u8] { self.bytes(p, PAGE) }

    /// `len` bytes from the start of store page `p` (within its range).
    fn bytes(&self, p: usize, len: usize) -> &[u8] {
        let (r, i) = locate(p).expect("store page out of range");
        let all: &[u8] = unsafe { self.mems[r].as_slice() };
        &all[i * PAGE..i * PAGE + len]
    }

    /// The directory's record of entry `i`.
    fn dir_extent(&self, i: usize) -> Option<Extent> {
        let e = &self.page(0)[32 + i * STORE_DIR_ENTRY..32 + (i + 1) * STORE_DIR_ENTRY];
        if &e[0..4] != STORE_ENTRY_MAGIC {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(e[at..at + 4].try_into().unwrap()) as usize;
        let at = Extent { first: word(4), pages: word(8) };
        fits(&at).then_some(at)
    }

    /// Entry `i`, if the directory lists it and its header is complete.
    fn entry(&self, i: usize) -> Option<Entry> {
        let at = self.dir_extent(i)?;
        let h = self.page(at.first);
        if &h[0..4] != STORE_MAGIC || u32::from_le_bytes(h[4..8].try_into().unwrap()) != STORE_FORMAT {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(h[at..at + 4].try_into().unwrap()) as usize;
        let (image, host, pad) = (word(8), word(12), word(320));
        if host > MAX_HOST_PART || pad >= PAGE || image < 12 || pages_for(pad, image, host) > at.pages {
            return None;
        }
        let manifest = Manifest::parse(&h[80..320]).ok()?;
        Some(Entry { at, image, host, pad, manifest })
    }

    /// `len` bytes of entry `e`'s image and host part from `off`.
    fn stored(&self, e: &Entry, off: usize, len: usize) -> &[u8] {
        let all = self.bytes(e.at.first, e.at.pages * PAGE);
        let at = STORE_IMAGE_OFFSET + e.pad + off;
        &all[at..at + len]
    }

    fn entries(&self) -> impl Iterator<Item = (usize, Entry)> + '_ {
        (0..MAX_STORED_APPS).filter_map(|i| self.entry(i).map(|e| (i, e)))
    }

    /// Clears directory entry `i`. The entry's pages are free once no app runs from them.
    fn remove_entry(&self, rram: &mut Reram, i: usize) -> bool {
        rram.write_slice(rram_offset(page_addr(0) + 32 + i * STORE_DIR_ENTRY), &[0u8; STORE_DIR_ENTRY]).is_ok()
    }

    /// The first free run of `pages` pages: not the directory, no listed entry, no pinned one.
    fn find_room(&self, pages: usize) -> Option<Extent> {
        let used: Vec<Extent> = self.entries().map(|(_, e)| e.at).chain(self.pinned.iter().map(|(_, x)| *x)).collect();
        let mut first = 1;
        while first + pages <= total_pages() {
            let at = Extent { first, pages };
            if !fits(&at) {
                // move to the next range
                let (r, _) = locate(first)?;
                first = range_first(r + 1).max(first + 1);
                continue;
            }
            match used.iter().filter(|u| u.overlaps(&at)).map(|u| u.first + u.pages).max() {
                Some(next) => first = next,
                None => return Some(at),
            }
        }
        None
    }

    /// Forgets the app that ran as `pid`: its entry's pages may be written again.
    pub fn unpin(&mut self, pid: u8) { self.pinned.retain(|(p, _)| *p != pid); }

    pub fn handle(
        &mut self,
        page: &mut [u8],
        rram: &mut Reram,
        owners: &Owners,
        mut set_owner: impl FnMut(&mut Reram, usize, Option<&[u8; 32]>) -> bool,
    ) {
        let r = match page[4] {
            store_op::CHALLENGE => {
                let mut c = [0u8; 32];
                let xns = xous_names::XousNames::new().unwrap();
                let mut trng = bao1x_hal_service::trng::Trng::new(&xns).unwrap();
                rand::RngCore::fill_bytes(&mut trng, &mut c);
                self.challenge = Some(c);
                page[8..40].copy_from_slice(&c);
                StoreResult::Ok
            }
            store_op::OWNER => {
                let keys: Vec<[u8; 32]> = owners.iter().flatten().copied().collect();
                page[8] = keys.len() as u8;
                for (k, key) in keys.iter().enumerate() {
                    page[12 + 32 * k..44 + 32 * k].copy_from_slice(key);
                }
                StoreResult::Ok
            }
            store_op::PAIR => {
                let key: [u8; 32] = page[8..40].try_into().unwrap();
                if ed25519_dalek::VerifyingKey::from_bytes(&key).is_err() {
                    StoreResult::BadInput
                } else if owners.iter().flatten().any(|k| *k == key) {
                    StoreResult::Ok
                } else {
                    match owners.iter().position(|o| o.is_none()) {
                        None => StoreResult::NoSlot,
                        Some(i) if set_owner(rram, i, Some(&key)) => {
                            log::info!("app store: a computer was paired (place {})", i);
                            StoreResult::Ok
                        }
                        Some(_) => StoreResult::WriteError,
                    }
                }
            }
            store_op::UNPAIR => {
                let key: [u8; 32] = page[8..40].try_into().unwrap();
                let hash: [u8; 64] = Sha512::digest(key).into();
                match self.check_owner(owners, OWNER_OP_UNPAIR, &hash, &page[40..104]) {
                    Err(r) => r,
                    Ok(()) => match owners.iter().position(|o| *o == Some(key)) {
                        None => StoreResult::NotFound,
                        Some(i) if set_owner(rram, i, None) => {
                            log::info!("app store: a computer was unpaired (place {})", i);
                            StoreResult::Ok
                        }
                        Some(_) => StoreResult::WriteError,
                    },
                }
            }
            store_op::BEGIN => self.begin(page, rram, owners),
            store_op::WRITE => self.write(page, rram),
            store_op::COMMIT => self.commit(rram),
            store_op::REMOVE => self.remove(page, rram, owners),
            store_op::LIST => {
                page[8..12].copy_from_slice(&(MAX_STORED_APPS as u32).to_le_bytes());
                for i in 0..MAX_STORED_APPS {
                    let e = 12 + i * STORE_LIST_ENTRY;
                    page[e..e + STORE_LIST_ENTRY].fill(0);
                    if let Some(entry) = self.entry(i) {
                        page[e] = 1;
                        page[e + 4..e + 8].copy_from_slice(&(entry.image as u32).to_le_bytes());
                        page[e + 8..e + 12].copy_from_slice(&(entry.host as u32).to_le_bytes());
                        page[e + 12..e + 252].copy_from_slice(&self.page(entry.at.first)[80..320]);
                    }
                }
                StoreResult::Ok
            }
            store_op::READ => {
                let i = page[8] as usize;
                let off = u32::from_le_bytes(page[12..16].try_into().unwrap()) as usize;
                match (i < MAX_STORED_APPS).then(|| self.entry(i)).flatten() {
                    Some(e) if off <= e.image + e.host => {
                        let n = (e.image + e.host - off).min(STORE_CHUNK);
                        let data = self.stored(&e, off, n).to_vec();
                        page[16..20].copy_from_slice(&(n as u32).to_le_bytes());
                        page[20..20 + n].copy_from_slice(&data);
                        StoreResult::Ok
                    }
                    _ => StoreResult::NotFound,
                }
            }
            _ => StoreResult::BadInput,
        };
        store_answer(page, r);
    }

    fn check_owner(&mut self, owners: &Owners, op: u8, hash: &[u8; 64], sig: &[u8]) -> Result<(), StoreResult> {
        // single use, whatever the outcome
        let challenge = self.challenge.take().ok_or(StoreResult::BadSignature)?;
        verify_owner(owners, op, &challenge, hash, sig)
    }

    fn begin(&mut self, page: &[u8], rram: &mut Reram, owners: &Owners) -> StoreResult {
        self.session = None;
        let manifest: [u8; 240] = page[8..248].try_into().unwrap();
        let image = u32::from_le_bytes(page[248..252].try_into().unwrap()) as usize;
        let host = u32::from_le_bytes(page[252..256].try_into().unwrap()) as usize;
        let signed_hash: [u8; 64] = page[256..320].try_into().unwrap();
        let pad = u32::from_le_bytes(page[384..388].try_into().unwrap()) as usize;
        if let Err(r) = self.check_owner(owners, OWNER_OP_PERSIST, &signed_hash, &page[320..384]) {
            log::warn!("app store: persist not signed by an owner ({:?})", r);
            return r;
        }
        let Ok(m) = Manifest::parse(&manifest) else { return StoreResult::BadInput };
        if m.permissions & 0xFF00 != 0 {
            return StoreResult::Refused;
        }
        let pages = pages_for(pad, image, host);
        if image < 12 || host > MAX_HOST_PART || pad >= PAGE || pages * PAGE > TIFFIN_STORE_RANGES.iter().map(|r| r.1).max().unwrap() {
            return StoreResult::BadInput;
        }
        let ident = m.identity::<Sha512>();
        let same: Vec<(usize, Entry)> = self.entries().filter(|(_, e)| e.manifest.identity::<Sha512>() == ident).collect();
        if same.iter().any(|(_, e)| e.manifest.app_version > m.app_version) {
            return StoreResult::Rollback;
        }
        // a free directory entry and free pages; the old version is removed at commit, or now
        // if there is no room beside it (its pages stay unused while it runs)
        let mut room = (0..MAX_STORED_APPS).find(|&i| self.dir_extent(i).is_none()).zip(self.find_room(pages));
        if room.is_none() && !same.is_empty() {
            for (i, _) in &same {
                if !self.remove_entry(rram, *i) {
                    return StoreResult::WriteError;
                }
            }
            room = (0..MAX_STORED_APPS).find(|&i| self.dir_extent(i).is_none()).zip(self.find_room(pages));
        }
        let Some((slot, at)) = room else { return StoreResult::NoSlot };
        // the bytes before the image in its first page are mapped into the app with it
        if pad > 0 && rram.write_slice(rram_offset(page_addr(at.first) + STORE_IMAGE_OFFSET), &vec![0u8; pad]).is_err() {
            return StoreResult::WriteError;
        }
        let mut outer = Sha512::new();
        outer.update(manifest);
        let mut code = Sha512::new();
        code.update(tiffin_manifest::CODE_DOMAIN);
        self.session = Some(Session {
            slot,
            at,
            pad,
            image,
            len: image + host,
            written: 0,
            manifest,
            signed_hash,
            outer,
            code,
            first4: [0; 4],
        });
        StoreResult::Ok
    }

    fn write(&mut self, page: &[u8], rram: &mut Reram) -> StoreResult {
        let Some(s) = self.session.as_mut() else { return StoreResult::Sequence };
        let off = u32::from_le_bytes(page[8..12].try_into().unwrap()) as usize;
        let n = u32::from_le_bytes(page[12..16].try_into().unwrap()) as usize;
        if off != s.written || n == 0 || n > STORE_CHUNK || off + n > s.len {
            self.session = None;
            return StoreResult::Sequence;
        }
        let data = &page[16..16 + n];
        let dst = page_addr(s.at.first) + STORE_IMAGE_OFFSET + s.pad + off;
        if rram.write_slice(rram_offset(dst), data).is_err() {
            self.session = None;
            return StoreResult::WriteError;
        }
        s.outer.update(data);
        // the code hash is over the image (not the host part) without its 4-byte magic
        for (k, &b) in data.iter().enumerate() {
            let at = off + k;
            if at < 4 {
                s.first4[at] = b;
            }
        }
        let image_end = s.image.saturating_sub(off).min(n);
        if off + image_end > 4 {
            s.code.update(&data[4usize.saturating_sub(off)..image_end]);
        }
        s.written += n;
        StoreResult::Ok
    }

    fn commit(&mut self, rram: &mut Reram) -> StoreResult {
        let Some(s) = self.session.take() else { return StoreResult::Sequence };
        if s.written != s.len || &s.first4 != b"TFNI" {
            return StoreResult::Sequence;
        }
        let outer: [u8; 64] = s.outer.finalize().into();
        if outer != s.signed_hash {
            log::warn!("app store: the image written is not the one the owner signed");
            return StoreResult::HashMismatch;
        }
        let code: [u8; 64] = s.code.finalize().into();
        let Ok(m) = Manifest::parse(&s.manifest) else { return StoreResult::BadInput };
        if let Err(why) = super::tiffin::check(&m, &code) {
            log::warn!("app store: manifest rejected ({})", why);
            return StoreResult::Refused;
        }
        let mut header = [0u8; STORE_HEADER_LEN];
        header[0..4].copy_from_slice(STORE_MAGIC);
        header[4..8].copy_from_slice(&STORE_FORMAT.to_le_bytes());
        header[8..12].copy_from_slice(&(s.image as u32).to_le_bytes());
        header[12..16].copy_from_slice(&((s.len - s.image) as u32).to_le_bytes());
        header[16..80].copy_from_slice(&outer);
        header[80..320].copy_from_slice(&s.manifest);
        header[320..324].copy_from_slice(&(s.pad as u32).to_le_bytes());
        let mut dir = [0u8; STORE_DIR_ENTRY];
        dir[0..4].copy_from_slice(STORE_ENTRY_MAGIC);
        dir[4..8].copy_from_slice(&(s.at.first as u32).to_le_bytes());
        dir[8..12].copy_from_slice(&(s.at.pages as u32).to_le_bytes());
        if rram.write_slice(rram_offset(page_addr(s.at.first)), &header).is_err()
            || rram.write_slice(rram_offset(page_addr(0) + 32 + s.slot * STORE_DIR_ENTRY), &dir).is_err()
        {
            return StoreResult::WriteError;
        }
        if self.entry(s.slot).is_none() {
            return StoreResult::WriteError;
        }
        // the new entry is in place: drop older entries of the same app
        let ident = m.identity::<Sha512>();
        let older: Vec<usize> =
            self.entries().filter(|(i, e)| *i != s.slot && e.manifest.identity::<Sha512>() == ident).map(|(i, _)| i).collect();
        for i in older {
            self.remove_entry(rram, i);
        }
        log::info!(
            "app store: entry {} holds {} v{} ({} pages from {})",
            s.slot,
            core::str::from_utf8(m.app_id()).unwrap_or("?"),
            m.app_version,
            s.at.pages,
            s.at.first
        );
        StoreResult::Ok
    }

    fn remove(&mut self, page: &[u8], rram: &mut Reram, owners: &Owners) -> StoreResult {
        let ident: [u8; 32] = page[8..40].try_into().unwrap();
        let hash: [u8; 64] = Sha512::digest(ident).into();
        if let Err(r) = self.check_owner(owners, OWNER_OP_REMOVE, &hash, &page[40..104]) {
            return r;
        }
        let matching: Vec<usize> =
            self.entries().filter(|(_, e)| e.manifest.identity::<Sha512>() == ident).map(|(i, _)| i).collect();
        let mut found = false;
        for i in matching {
            found |= self.remove_entry(rram, i);
        }
        if found { StoreResult::Ok } else { StoreResult::NotFound }
    }

    /// `START`, first half: checks the stored app the manager started as `pid` and computes its
    /// code hash from the image in RRAM. The caller registers the identity, then calls
    /// [`AppStore::start_map`].
    pub fn start_check(&mut self, page: &[u8]) -> Result<Start, StoreResult> {
        let (slot, pid) = (page[8] as usize, page[9]);
        let ram_from = u32::from_le_bytes(page[12..16].try_into().unwrap());
        let e = (slot < MAX_STORED_APPS).then(|| self.entry(slot)).flatten().ok_or(StoreResult::NotFound)?;
        let image = self.stored(&e, 0, e.image);
        let (_, sections, _) = parse_image(image).ok_or(StoreResult::BadInput)?;
        let (_, end) = tiffin_manifest::stored_pages(sections.iter().copied(), image.as_ptr() as usize);
        if end != ram_from {
            log::warn!("app store: the app manager maps up to {:08x}, the store {:08x}", ram_from, end);
            return Err(StoreResult::BadInput);
        }
        let mut h = Sha512::new();
        h.update(tiffin_manifest::CODE_DOMAIN);
        h.update(&image[4..]);
        let mut manifest = [0u8; 240];
        manifest.copy_from_slice(&self.page(e.at.first)[80..320]);
        // a stale pin of this PID (an app that ended without being unregistered)
        self.unpin(pid);
        Ok(Start { pid, code_hash: h.finalize().into(), manifest, slot })
    }

    /// `START`, second half, after the identity is registered: maps the app's read-only pages,
    /// as `tiffin_manifest::page_source` says, and pins its entry. On an error nothing stays
    /// mapped that the caller must undo beyond ending the process.
    pub fn start_map(&mut self, start: &Start) -> Result<usize, StoreResult> {
        let e = self.entry(start.slot).ok_or(StoreResult::NotFound)?;
        let image = self.stored(&e, 0, e.image);
        let (_, sections, _) = parse_image(image).ok_or(StoreResult::BadInput)?;
        let image_addr = image.as_ptr() as usize;
        let (lo, end) = tiffin_manifest::stored_pages(sections.iter().copied(), image_addr);
        // where this process maps the entry, and the part the app may see: after the header
        let entry_va = self.bytes(e.at.first, PAGE).as_ptr() as usize;
        let (allowed_lo, allowed_hi) = (entry_va + PAGE, entry_va + e.at.pages * PAGE);
        // runs of pages stored one after the other, with the same permissions
        let mut runs: Vec<(u32, usize, usize, bool)> = Vec::new(); // (virt, source, len, exec)
        let mut virt = lo;
        while virt < end {
            if let PageSource::Stored(src, exec) = tiffin_manifest::page_source(sections.iter().copied(), image_addr, virt) {
                if src < allowed_lo || src + PAGE > allowed_hi {
                    log::warn!("app store: entry {} maps outside itself", start.slot);
                    return Err(StoreResult::BadInput);
                }
                match runs.last_mut() {
                    Some((v, s, len, x)) if *x == exec && *v as usize + *len == virt as usize && *s + *len == src => *len += PAGE,
                    _ => runs.push((virt, src, PAGE, exec)),
                }
            }
            virt += PAGE as u32;
        }
        let mut mapped = 0;
        for &(virt, src, len, exec) in &runs {
            let r = xous::rsyscall(xous::SysCall::PlatformSpecific(
                PLATFORM_MAP_CODE,
                start.pid as usize,
                len,
                src,
                virt as usize,
                exec as usize,
                0,
            ));
            if !matches!(r, Ok(xous::Result::Ok)) {
                log::warn!("app store: can't map {:08x} into PID {}: {:?}", virt, start.pid, r);
                return Err(StoreResult::WriteError);
            }
            mapped += len;
        }
        self.pinned.push((start.pid, e.at));
        log::info!("app store: PID {} runs {} KiB from entry {}", start.pid, mapped / 1024, start.slot);
        Ok(mapped)
    }
}

/// The section table of a runtime image, checked as the app manager checks it: (entry point,
/// sections, data).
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
    let mut end = 0u32;
    for &(virt, sf) in &sections {
        let len = sf & 0x00ff_ffff;
        if virt < end || virt < PAGE as u32 || virt.checked_add(len)? > 0x2000_0000 {
            return None;
        }
        end = virt + len;
    }
    Some((entry, sections, data))
}
