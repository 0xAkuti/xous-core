//! Tiffin app store, keystore part (Tiffin `docs/app-store.md`). Security-critical.
//!
//! Three RRAM slots at `TIFFIN_STORE_START` (reserved for this process by the loader) hold apps an
//! owner approved to start at every boot, each with its host part (the app's signed description
//! for computers, opaque here). Every change is signed by a paired computer's ed25519 key (an
//! owner, up to `MAX_OWNERS`) over a single-use challenge from here. Before anything is written the
//! signature is checked; while the image is written its hashes are computed here, and the slot
//! becomes valid (its header is written last) only if what was written is what the owner signed
//! and the developer manifest verifies against the image's code hash. System permissions and
//! older versions than the stored one are refused. Pairing a computer is the app manager's to
//! approve (a touch, soon after the device starts); this side only records the key.

use tiffin_manifest::Manifest;
use bao1x_api::offsets::dabao::{TIFFIN_STORE_LEN, TIFFIN_STORE_SLOT_LEN, TIFFIN_STORE_SLOTS, TIFFIN_STORE_START};
use bao1x_hal::rram::Reram;
use keystore_api::tiffin::{
    MAX_HOST_PART, MAX_OWNERS, OWNER_OP_PERSIST, OWNER_OP_REMOVE, OWNER_OP_UNPAIR, STORE_CHUNK, STORE_FORMAT,
    STORE_HEADER_LEN, STORE_IMAGE_OFFSET, STORE_LIST_ENTRY, STORE_MAGIC, StoreResult, owner_message, store_answer,
    store_op,
};
use sha2::{Digest, Sha512};

/// Image and host part together.
const MAX_STORED: usize = TIFFIN_STORE_SLOT_LEN - STORE_IMAGE_OFFSET;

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

struct Session {
    slot: usize,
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

pub struct AppStore {
    mem: xous::MemoryRange,
    challenge: Option<[u8; 32]>,
    session: Option<Session>,
}

fn rram_offset(addr: usize) -> usize { addr - utralib::HW_RERAM_MEM }

impl AppStore {
    /// Maps the store and hands the range to the RRAM driver for writes.
    pub fn new(rram: &mut Reram) -> Option<Self> {
        let mem = xous::map_memory(
            xous::MemoryAddress::new(TIFFIN_STORE_START),
            None,
            TIFFIN_STORE_LEN,
            xous::MemoryFlags::R | xous::MemoryFlags::W,
        )
        .map_err(|e| log::error!("app store: can't map {:08x}: {:?}", TIFFIN_STORE_START, e))
        .ok()?;
        rram.add_range(rram_offset(TIFFIN_STORE_START), mem);
        Some(AppStore { mem, challenge: None, session: None })
    }

    fn bytes(&self) -> &[u8] { unsafe { self.mem.as_slice() } }

    fn slot(&self, i: usize) -> &[u8] { &self.bytes()[i * TIFFIN_STORE_SLOT_LEN..(i + 1) * TIFFIN_STORE_SLOT_LEN] }

    /// (image length, host part length, manifest) of a valid slot.
    fn entry(&self, i: usize) -> Option<(usize, usize, Manifest)> {
        let s = self.slot(i);
        if &s[0..4] != STORE_MAGIC || u32::from_le_bytes(s[4..8].try_into().unwrap()) != STORE_FORMAT {
            return None;
        }
        let image = u32::from_le_bytes(s[8..12].try_into().unwrap()) as usize;
        let host = u32::from_le_bytes(s[12..16].try_into().unwrap()) as usize;
        if host > MAX_HOST_PART || image + host > MAX_STORED {
            return None;
        }
        Manifest::parse(&s[80..320]).ok().map(|m| (image, host, m))
    }

    fn invalidate(&self, rram: &mut Reram, i: usize) -> bool {
        rram.write_slice(rram_offset(TIFFIN_STORE_START + i * TIFFIN_STORE_SLOT_LEN), &[0u8; 32]).is_ok()
    }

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
                page[8..12].copy_from_slice(&(TIFFIN_STORE_SLOTS as u32).to_le_bytes());
                for i in 0..TIFFIN_STORE_SLOTS {
                    let e = 12 + i * STORE_LIST_ENTRY;
                    page[e..e + STORE_LIST_ENTRY].fill(0);
                    if let Some((image, host, _)) = self.entry(i) {
                        page[e] = 1;
                        page[e + 4..e + 8].copy_from_slice(&(image as u32).to_le_bytes());
                        page[e + 8..e + 12].copy_from_slice(&(host as u32).to_le_bytes());
                        page[e + 12..e + 252].copy_from_slice(&self.slot(i)[80..320]);
                    }
                }
                StoreResult::Ok
            }
            store_op::READ => {
                let i = page[8] as usize;
                let off = u32::from_le_bytes(page[12..16].try_into().unwrap()) as usize;
                match (i < TIFFIN_STORE_SLOTS).then(|| self.entry(i)).flatten().map(|(img, host, _)| img + host) {
                    Some(len) if off <= len => {
                        let n = (len - off).min(STORE_CHUNK);
                        let src = STORE_IMAGE_OFFSET + off;
                        let data = self.slot(i)[src..src + n].to_vec();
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
        if let Err(r) = self.check_owner(owners, OWNER_OP_PERSIST, &signed_hash, &page[320..384]) {
            log::warn!("app store: persist not signed by an owner ({:?})", r);
            return r;
        }
        let Ok(m) = Manifest::parse(&manifest) else { return StoreResult::BadInput };
        if m.permissions & 0xFF00 != 0 {
            return StoreResult::Refused;
        }
        if image < 12 || host > MAX_HOST_PART || image + host > MAX_STORED {
            return StoreResult::BadInput;
        }
        let ident = m.identity::<Sha512>();
        let same: Vec<usize> =
            (0..TIFFIN_STORE_SLOTS).filter(|&i| self.entry(i).map_or(false, |(_, _, e)| e.identity::<Sha512>() == ident)).collect();
        if same.iter().any(|&i| self.entry(i).map_or(false, |(_, _, e)| e.app_version > m.app_version)) {
            return StoreResult::Rollback;
        }
        // a free slot (the old version is removed at commit), else the old version's slot
        let slot = match (0..TIFFIN_STORE_SLOTS).find(|&i| self.entry(i).is_none()) {
            Some(i) => i,
            None => match same.first() {
                Some(&i) => {
                    if !self.invalidate(rram, i) {
                        return StoreResult::WriteError;
                    }
                    i
                }
                None => return StoreResult::NoSlot,
            },
        };
        let mut outer = Sha512::new();
        outer.update(manifest);
        let mut code = Sha512::new();
        code.update(tiffin_manifest::CODE_DOMAIN);
        self.session =
            Some(Session { slot, image, len: image + host, written: 0, manifest, signed_hash, outer, code, first4: [0; 4] });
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
        let dst = TIFFIN_STORE_START + s.slot * TIFFIN_STORE_SLOT_LEN + STORE_IMAGE_OFFSET + off;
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
        if rram.write_slice(rram_offset(TIFFIN_STORE_START + s.slot * TIFFIN_STORE_SLOT_LEN), &header).is_err() {
            return StoreResult::WriteError;
        }
        if self.entry(s.slot).is_none() {
            return StoreResult::WriteError;
        }
        // the new entry is in place: drop older entries of the same app
        let ident = m.identity::<Sha512>();
        for i in (0..TIFFIN_STORE_SLOTS).filter(|&i| i != s.slot) {
            if self.entry(i).map_or(false, |(_, _, e)| e.identity::<Sha512>() == ident) {
                self.invalidate(rram, i);
            }
        }
        log::info!("app store: slot {} holds {} v{}", s.slot, core::str::from_utf8(m.app_id()).unwrap_or("?"), m.app_version);
        StoreResult::Ok
    }

    fn remove(&mut self, page: &[u8], rram: &mut Reram, owners: &Owners) -> StoreResult {
        let ident: [u8; 32] = page[8..40].try_into().unwrap();
        let hash: [u8; 64] = Sha512::digest(ident).into();
        if let Err(r) = self.check_owner(owners, OWNER_OP_REMOVE, &hash, &page[40..104]) {
            return r;
        }
        let mut found = false;
        for i in 0..TIFFIN_STORE_SLOTS {
            if self.entry(i).map_or(false, |(_, _, e)| e.identity::<Sha512>() == ident) {
                found |= self.invalidate(rram, i);
            }
        }
        if found { StoreResult::Ok } else { StoreResult::NotFound }
    }
}
