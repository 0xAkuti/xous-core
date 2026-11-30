//! Tiffin app data backup, keystore part (Tiffin `docs/recovery.md`). Security-critical.
//!
//! A backup is the whole app data region, sealed in chunks with AES-256-GCM-SIV under
//! `HKDF(master, salt "tiffin.backup.v1\0" || dev_mode)` (`KeyService::backup_key`), so only a
//! device with the same master opens it: this one, or one set up with the same recovery words.
//! Plaintext never leaves the key service. Both directions are owner-signed with the setup
//! challenge; a restore also needs a touch (checked by the app manager) and replaces all app
//! data only after every chunk opened and the owner's signature covers the whole file.

use aes_gcm_siv::aead::KeyInit;
use aes_gcm_siv::{AeadInPlace, Aes256GcmSiv, Nonce, Tag};
use bao1x_api::offsets::dabao::TIFFIN_DATA_LEN;
use bao1x_hal::rram::Reram;
use keystore_api::tiffin::backup::{self, CHUNK, HEADER_LEN, SEALED_CHUNK};
use keystore_api::tiffin::{OWNER_OP_BACKUP, OWNER_OP_RESTORE, StoreResult, owner_message, store_answer, store_op};
use sha2::{Digest, Sha512};

use super::appdata::AppData;
use super::tiffin::KeyService;

const COUNT: usize = TIFFIN_DATA_LEN / CHUNK;
const _: () = assert!(TIFFIN_DATA_LEN % CHUNK == 0 && COUNT <= u16::MAX as usize);

/// Pages of their own (not the heap, which never shrinks), zeroed and given back on drop.
struct Buf(xous::MemoryRange);

impl Buf {
    fn new(len: usize) -> Option<Buf> {
        let size = (len + 4095) & !4095;
        xous::map_memory(None, None, size, xous::MemoryFlags::R | xous::MemoryFlags::W).ok().map(Buf)
    }

    fn bytes(&mut self) -> &mut [u8] { unsafe { self.0.as_slice_mut() } }
}

impl Drop for Buf {
    fn drop(&mut self) {
        self.bytes().fill(0);
        xous::unmap_memory(self.0).ok();
    }
}

/// A sealed snapshot being read out.
struct Export {
    sealed: Buf,
}

/// A backup being written in: the opened chunks, and the hash of the file so far.
struct Import {
    header: [u8; HEADER_LEN],
    id: [u8; 16],
    plain: Buf,
    next: usize,
    hash: Sha512,
}

pub struct Backup {
    export: Option<Export>,
    import: Option<Import>,
}

fn verify_owner(owner: Option<[u8; 32]>, op: u8, challenge: Option<[u8; 32]>, hash: &[u8; 64], sig: &[u8]) -> Result<(), StoreResult> {
    let owner = owner.ok_or(StoreResult::NotEnrolled)?;
    let challenge = challenge.ok_or(StoreResult::Sequence)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&owner).map_err(|_| StoreResult::NotEnrolled)?;
    let sig = ed25519_dalek::Signature::from_bytes(sig.try_into().map_err(|_| StoreResult::BadInput)?);
    vk.verify_strict(&owner_message(op, &challenge, hash), &sig).map_err(|_| StoreResult::BadSignature)
}

impl Backup {
    pub const fn new() -> Self { Backup { export: None, import: None } }

    /// Handles a backup `TiffinStore` page. `challenge` takes the setup session's challenge
    /// (single use); `random` fills bytes from the TRNG.
    #[allow(clippy::too_many_arguments)]
    pub fn handle(
        &mut self,
        page: &mut [u8],
        keys: &KeyService,
        owner: Option<[u8; 32]>,
        challenge: impl FnOnce() -> Option<[u8; 32]>,
        data: &mut AppData,
        rram: &mut Reram,
        random: &mut dyn FnMut(&mut [u8]),
    ) {
        let r = match page[4] {
            store_op::BACKUP_BEGIN => self.begin(page, keys, owner, challenge, data, random),
            store_op::BACKUP_READ => self.read(page),
            store_op::RESTORE_BEGIN => self.restore_begin(page, keys),
            store_op::RESTORE_WRITE => self.restore_write(page, keys),
            store_op::RESTORE_COMMIT => self.restore_commit(page, owner, challenge, data, rram),
            _ => Err(StoreResult::BadInput),
        };
        store_answer(page, r.err().unwrap_or(StoreResult::Ok));
    }

    fn begin(
        &mut self,
        page: &mut [u8],
        keys: &KeyService,
        owner: Option<[u8; 32]>,
        challenge: impl FnOnce() -> Option<[u8; 32]>,
        data: &AppData,
        random: &mut dyn FnMut(&mut [u8]),
    ) -> Result<(), StoreResult> {
        self.export = None;
        self.import = None;
        let hash: [u8; 64] = Sha512::digest(backup::DOMAIN).into();
        verify_owner(owner, OWNER_OP_BACKUP, challenge(), &hash, &page[8..72])?;
        let key = keys.backup_key().ok_or(StoreResult::NoMaster)?;
        let aead = Aes256GcmSiv::new((&*key).into());
        let mut id = [0u8; 16];
        random(&mut id);
        let header = backup::header(&id, COUNT);
        let mut sealed = Buf::new(COUNT * SEALED_CHUNK).ok_or(StoreResult::NoAnswer)?;
        // one snapshot: the region is copied now, not as the host reads
        let region = data.bytes();
        let out = sealed.bytes();
        for i in 0..COUNT {
            let c = &mut out[i * SEALED_CHUNK..(i + 1) * SEALED_CHUNK];
            c[..CHUNK].copy_from_slice(&region[i * CHUNK..(i + 1) * CHUNK]);
            let tag = aead
                .encrypt_in_place_detached(Nonce::from_slice(&backup::nonce(&id, i)), &backup::aad(&header, i), &mut c[..CHUNK])
                .map_err(|_| StoreResult::BadInput)?;
            c[CHUNK..].copy_from_slice(&tag);
        }
        page[8..8 + HEADER_LEN].copy_from_slice(&header);
        self.export = Some(Export { sealed });
        log::info!("backup: app data sealed ({} chunks)", COUNT);
        Ok(())
    }

    fn read(&mut self, page: &mut [u8]) -> Result<(), StoreResult> {
        let i = u16::from_le_bytes([page[8], page[9]]) as usize;
        let e = self.export.as_mut().ok_or(StoreResult::Sequence)?;
        if i >= COUNT {
            return Err(StoreResult::BadInput);
        }
        page[12..12 + SEALED_CHUNK].copy_from_slice(&e.sealed.bytes()[i * SEALED_CHUNK..(i + 1) * SEALED_CHUNK]);
        if i == COUNT - 1 {
            self.export = None;
        }
        Ok(())
    }

    fn restore_begin(&mut self, page: &[u8], keys: &KeyService) -> Result<(), StoreResult> {
        self.export = None;
        self.import = None;
        let header: [u8; HEADER_LEN] = page[8..8 + HEADER_LEN].try_into().unwrap();
        let (id, _) = backup::parse(&header, TIFFIN_DATA_LEN).ok_or(StoreResult::BadInput)?;
        keys.backup_key().ok_or(StoreResult::NoMaster)?;
        let plain = Buf::new(TIFFIN_DATA_LEN).ok_or(StoreResult::NoAnswer)?;
        let mut hash = Sha512::new();
        hash.update(header);
        self.import = Some(Import { header, id, plain, next: 0, hash });
        Ok(())
    }

    fn restore_write(&mut self, page: &[u8], keys: &KeyService) -> Result<(), StoreResult> {
        let i = u16::from_le_bytes([page[8], page[9]]) as usize;
        let Some(m) = self.import.as_mut() else { return Err(StoreResult::Sequence) };
        if i != m.next || i >= COUNT {
            self.import = None;
            return Err(StoreResult::Sequence);
        }
        let sealed = &page[10..10 + SEALED_CHUNK];
        let key = keys.backup_key().ok_or(StoreResult::NoMaster)?;
        let aead = Aes256GcmSiv::new((&*key).into());
        let (header, id) = (m.header, m.id);
        let dst = &mut m.plain.bytes()[i * CHUNK..(i + 1) * CHUNK];
        dst.copy_from_slice(&sealed[..CHUNK]);
        let tag = Tag::clone_from_slice(&sealed[CHUNK..]);
        if aead
            .decrypt_in_place_detached(Nonce::from_slice(&backup::nonce(&id, i)), &backup::aad(&header, i), dst, &tag)
            .is_err()
        {
            log::warn!("restore: chunk {} doesn't open (another device or setup, or damaged)", i);
            self.import = None;
            return Err(StoreResult::WrongDevice);
        }
        m.hash.update(sealed);
        m.next += 1;
        Ok(())
    }

    fn restore_commit(
        &mut self,
        page: &[u8],
        owner: Option<[u8; 32]>,
        challenge: impl FnOnce() -> Option<[u8; 32]>,
        data: &mut AppData,
        rram: &mut Reram,
    ) -> Result<(), StoreResult> {
        let mut m = self.import.take().ok_or(StoreResult::Sequence)?;
        if m.next != COUNT {
            return Err(StoreResult::Sequence);
        }
        let hash: [u8; 64] = m.hash.finalize_reset().into();
        verify_owner(owner, OWNER_OP_RESTORE, challenge(), &hash, &page[8..72])?;
        if data.restore(rram, m.plain.bytes()) {
            log::info!("restore: app data replaced from a backup");
            Ok(())
        } else {
            log::error!("restore: RRAM write failed; app data may be part old, part restored");
            Err(StoreResult::WriteError)
        }
    }
}
