//! Tiffin app store, keystore part (Tiffin `docs/app-store.md`). Security-critical.
//!
//! Three RRAM slots at `TIFFIN_STORE_START` (reserved for this process by the loader) hold apps the
//! owner approved to start at every boot. Every change is signed by the owner's ed25519 key over
//! a single-use challenge from here. Before anything is written the signature is checked; while
//! the image is written its hashes are computed here, and the slot becomes valid (its header is
//! written last) only if the image is the one the owner signed and its developer manifest
//! verifies against its code hash. System permissions and older versions than the stored one
//! are refused.

use tiffin_manifest::Manifest;
use bao1x_api::offsets::dabao::{TIFFIN_STORE_LEN, TIFFIN_STORE_SLOT_LEN, TIFFIN_STORE_SLOTS, TIFFIN_STORE_START};
use bao1x_hal::rram::Reram;
use keystore_api::tiffin::{
    OWNER_OP_PERSIST, OWNER_OP_REMOVE, STORE_CHUNK, STORE_HEADER_LEN, STORE_IMAGE_OFFSET, STORE_LIST_ENTRY,
    STORE_MAGIC, StoreResult, owner_message, store_answer, store_op,
};
use sha2::{Digest, Sha512};

const MAX_IMAGE: usize = TIFFIN_STORE_SLOT_LEN - STORE_IMAGE_OFFSET;

struct Session {
    slot: usize,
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

    /// (image length, manifest) of a valid slot.
    fn entry(&self, i: usize) -> Option<(usize, Manifest)> {
        let s = self.slot(i);
        if &s[0..4] != STORE_MAGIC || u32::from_le_bytes(s[4..8].try_into().unwrap()) != 1 {
            return None;
        }
        let len = u32::from_le_bytes(s[8..12].try_into().unwrap()) as usize;
        if len > MAX_IMAGE {
            return None;
        }
        Manifest::parse(&s[76..316]).ok().map(|m| (len, m))
    }

    fn invalidate(&self, rram: &mut Reram, i: usize) -> bool {
        rram.write_slice(rram_offset(TIFFIN_STORE_START + i * TIFFIN_STORE_SLOT_LEN), &[0u8; 32]).is_ok()
    }

    pub fn handle(
        &mut self,
        page: &mut [u8],
        rram: &mut Reram,
        owner: Option<[u8; 32]>,
        set_owner: impl FnOnce(&mut Reram, &[u8; 32]) -> bool,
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
                page[8] = owner.is_some() as u8;
                page[12..44].copy_from_slice(&owner.unwrap_or([0; 32]));
                StoreResult::Ok
            }
            store_op::ENROLL => {
                if owner.is_some() {
                    StoreResult::AlreadyEnrolled
                } else {
                    let key: [u8; 32] = page[8..40].try_into().unwrap();
                    if ed25519_dalek::VerifyingKey::from_bytes(&key).is_err() {
                        StoreResult::BadInput
                    } else if set_owner(rram, &key) {
                        log::info!("app store: owner enrolled");
                        StoreResult::Ok
                    } else {
                        StoreResult::WriteError
                    }
                }
            }
            store_op::BEGIN => self.begin(page, rram, owner),
            store_op::WRITE => self.write(page, rram),
            store_op::COMMIT => self.commit(rram),
            store_op::REMOVE => self.remove(page, rram, owner),
            store_op::LIST => {
                page[8..12].copy_from_slice(&(TIFFIN_STORE_SLOTS as u32).to_le_bytes());
                for i in 0..TIFFIN_STORE_SLOTS {
                    let e = 12 + i * STORE_LIST_ENTRY;
                    page[e..e + STORE_LIST_ENTRY].fill(0);
                    if let Some((len, _)) = self.entry(i) {
                        page[e] = 1;
                        page[e + 4..e + 8].copy_from_slice(&(len as u32).to_le_bytes());
                        page[e + 8..e + 248].copy_from_slice(&self.slot(i)[76..316]);
                    }
                }
                StoreResult::Ok
            }
            store_op::READ => {
                let i = page[8] as usize;
                let off = u32::from_le_bytes(page[12..16].try_into().unwrap()) as usize;
                match (i < TIFFIN_STORE_SLOTS).then(|| self.entry(i)).flatten() {
                    Some((len, _)) if off <= len => {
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

    fn verify_owner(&mut self, owner: Option<[u8; 32]>, op: u8, hash: &[u8; 64], sig: &[u8]) -> Result<(), StoreResult> {
        let owner = owner.ok_or(StoreResult::NotEnrolled)?;
        // single use, whatever the outcome
        let challenge = self.challenge.take().ok_or(StoreResult::BadSignature)?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&owner).map_err(|_| StoreResult::NotEnrolled)?;
        let sig = ed25519_dalek::Signature::from_bytes(sig.try_into().map_err(|_| StoreResult::BadInput)?);
        vk.verify_strict(&owner_message(op, &challenge, hash), &sig).map_err(|_| StoreResult::BadSignature)
    }

    fn begin(&mut self, page: &[u8], rram: &mut Reram, owner: Option<[u8; 32]>) -> StoreResult {
        self.session = None;
        let manifest: [u8; 240] = page[8..248].try_into().unwrap();
        let len = u32::from_le_bytes(page[248..252].try_into().unwrap()) as usize;
        let signed_hash: [u8; 64] = page[252..316].try_into().unwrap();
        if let Err(r) = self.verify_owner(owner, OWNER_OP_PERSIST, &signed_hash, &page[316..380]) {
            log::warn!("app store: persist not signed by the owner ({:?})", r);
            return r;
        }
        let Ok(m) = Manifest::parse(&manifest) else { return StoreResult::BadInput };
        if m.permissions & 0xFF00 != 0 {
            return StoreResult::Refused;
        }
        if len < 12 || len > MAX_IMAGE {
            return StoreResult::BadInput;
        }
        let ident = m.identity::<Sha512>();
        let same: Vec<usize> =
            (0..TIFFIN_STORE_SLOTS).filter(|&i| self.entry(i).map_or(false, |(_, e)| e.identity::<Sha512>() == ident)).collect();
        if same.iter().any(|&i| self.entry(i).map_or(false, |(_, e)| e.app_version > m.app_version)) {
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
        self.session = Some(Session { slot, len, written: 0, manifest, signed_hash, outer, code, first4: [0; 4] });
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
        // the code hash skips the image's 4-byte magic
        for (k, &b) in data.iter().enumerate() {
            let at = off + k;
            if at < 4 {
                s.first4[at] = b;
            }
        }
        if off + n > 4 {
            s.code.update(&data[4usize.saturating_sub(off)..]);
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
        header[4..8].copy_from_slice(&1u32.to_le_bytes());
        header[8..12].copy_from_slice(&(s.len as u32).to_le_bytes());
        header[12..76].copy_from_slice(&outer);
        header[76..316].copy_from_slice(&s.manifest);
        if rram.write_slice(rram_offset(TIFFIN_STORE_START + s.slot * TIFFIN_STORE_SLOT_LEN), &header).is_err() {
            return StoreResult::WriteError;
        }
        if self.entry(s.slot).is_none() {
            return StoreResult::WriteError;
        }
        // the new entry is in place: drop older entries of the same app
        let ident = m.identity::<Sha512>();
        for i in (0..TIFFIN_STORE_SLOTS).filter(|&i| i != s.slot) {
            if self.entry(i).map_or(false, |(_, e)| e.identity::<Sha512>() == ident) {
                self.invalidate(rram, i);
            }
        }
        log::info!("app store: slot {} holds {} v{}", s.slot, core::str::from_utf8(m.app_id()).unwrap_or("?"), m.app_version);
        StoreResult::Ok
    }

    fn remove(&mut self, page: &[u8], rram: &mut Reram, owner: Option<[u8; 32]>) -> StoreResult {
        let ident: [u8; 32] = page[8..40].try_into().unwrap();
        let hash: [u8; 64] = Sha512::digest(ident).into();
        if let Err(r) = self.verify_owner(owner, OWNER_OP_REMOVE, &hash, &page[40..104]) {
            return r;
        }
        let mut found = false;
        for i in 0..TIFFIN_STORE_SLOTS {
            if self.entry(i).map_or(false, |(_, e)| e.identity::<Sha512>() == ident) {
                found |= self.invalidate(rram, i);
            }
        }
        if found { StoreResult::Ok } else { StoreResult::NotFound }
    }
}
