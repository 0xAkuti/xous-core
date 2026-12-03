//! Tiffin app data, keystore part (Tiffin `docs/app-data.md`). Security-critical.
//!
//! Maps the RRAM region at `TIFFIN_DATA_START` (reserved for this process by the loader) and
//! answers `TiffinData` for verified apps with `storage`: each app sees only its own records,
//! sealed under `derive(identity, "data", "")` (`KeyService::data_key`). The record logic is
//! `keystore_api::tiffin_data`.

use aes_gcm_siv::aead::KeyInit;
use aes_gcm_siv::{AeadInPlace, Aes256GcmSiv, Nonce, Tag};
use bao1x_api::offsets::dabao::{TIFFIN_DATA_LEN, TIFFIN_DATA_START};
use bao1x_hal::rram::Reram;
use keystore_api::tiffin::Identity;
use keystore_api::tiffin_data::{DataError, DataStore, Medium, Opener, data_op, slot_opens, slot_owner};

use super::tiffin::KeyService;

fn rram_offset(addr: usize) -> usize { addr - utralib::HW_RERAM_MEM }

struct Region<'a> {
    mem: &'a xous::MemoryRange,
    rram: &'a mut Reram,
}

impl Medium for Region<'_> {
    fn bytes(&self) -> &[u8] { unsafe { self.mem.as_slice() } }

    fn write(&mut self, offset: usize, data: &[u8]) -> bool {
        self.rram.write_slice(rram_offset(TIFFIN_DATA_START + offset), data).is_ok()
    }
}

/// The region, read only.
struct Bytes<'a>(&'a [u8]);

impl Medium for Bytes<'_> {
    fn bytes(&self) -> &[u8] { self.0 }

    fn write(&mut self, _: usize, _: &[u8]) -> bool { false }
}

struct Sealer(Aes256GcmSiv);

impl Opener for Sealer {
    fn seal(&self, aad: &[u8], nonce: &[u8; 12], buf: &mut [u8]) -> Option<[u8; 16]> {
        self.0.encrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf).ok().map(|t| t.into())
    }

    fn open(&self, aad: &[u8], nonce: &[u8; 12], buf: &mut [u8], tag: &[u8; 16]) -> bool {
        self.0.decrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf, Tag::from_slice(tag)).is_ok()
    }
}

pub struct AppData {
    mem: xous::MemoryRange,
    store: DataStore,
}

impl AppData {
    /// Maps the region and hands it to the RRAM driver for writes.
    pub fn new(rram: &mut Reram) -> Option<Self> {
        let mem = xous::map_memory(
            xous::MemoryAddress::new(TIFFIN_DATA_START),
            None,
            TIFFIN_DATA_LEN,
            xous::MemoryFlags::R | xous::MemoryFlags::W,
        )
        .map_err(|e| log::error!("app data: can't map {:08x}: {:?}", TIFFIN_DATA_START, e))
        .ok()?;
        rram.add_range(rram_offset(TIFFIN_DATA_START), mem);
        Some(AppData { mem, store: DataStore::new(TIFFIN_DATA_LEN) })
    }

    /// The whole region as stored (sealed records; `backup.rs`).
    pub fn bytes(&self) -> &[u8] { unsafe { self.mem.as_slice() } }

    /// Replaces the whole region with `image` (a restored backup, `backup.rs`), writing only the
    /// parts that differ. True if all writes worked.
    pub fn restore(&mut self, rram: &mut Reram, image: &[u8]) -> bool {
        const STEP: usize = 1024;
        if image.len() < TIFFIN_DATA_LEN {
            return false;
        }
        let mut ok = true;
        for off in (0..TIFFIN_DATA_LEN).step_by(STEP) {
            let new = &image[off..off + STEP];
            if self.bytes()[off..off + STEP] != *new {
                ok &= rram.write_slice(rram_offset(TIFFIN_DATA_START + off), new).is_ok();
            }
        }
        ok && self.bytes()[..TIFFIN_DATA_LEN] == image[..TIFFIN_DATA_LEN]
    }

    /// Erases every record (device reset, `setup.rs`). True if all writes worked.
    pub fn wipe(&mut self, rram: &mut Reram) -> bool {
        const STEP: usize = 1024;
        let mut ok = true;
        for off in (0..TIFFIN_DATA_LEN).step_by(STEP) {
            let used = {
                let bytes: &[u8] = unsafe { self.mem.as_slice() };
                bytes[off..off + STEP].iter().any(|&b| b != 0)
            };
            if used {
                ok &= rram.write_slice(rram_offset(TIFFIN_DATA_START + off), &[0u8; STEP]).is_ok();
            }
        }
        ok
    }

    /// Slots in the region, and the slots each owner holds.
    pub fn usage(&self) -> (usize, Vec<([u8; 32], usize)>) {
        let m = unsafe { self.mem.as_slice::<u8>() };
        (self.store.slots(), self.store.usage(&Bytes(m)))
    }

    /// Deletes every record of `owner` (an uninstalled app). Slots cleared, or None if a write failed.
    pub fn wipe_owner(&mut self, rram: &mut Reram, owner: &[u8; 32]) -> Option<usize> {
        let mut m = Region { mem: &self.mem, rram };
        self.store.wipe_owner(&mut m, owner).ok()
    }

    /// Handles a `data_op` page for `caller`. `random` fills fresh bytes (the TRNG).
    pub fn handle(
        &mut self,
        caller: Option<&Identity>,
        page: &mut [u8],
        rram: &mut Reram,
        keys: &KeyService,
        random: impl Fn(&mut [u8]),
    ) {
        let Some(id) = caller.filter(|id| id.verified()) else {
            return data_op::answer(page, data_op::NO_IDENTITY, &[]);
        };
        if id.permissions & tiffin_manifest::perm::STORAGE == 0 {
            return data_op::answer(page, data_op::NO_PERMISSION, &[]);
        }
        let Some((op, rec, data)) = data_op::parse(page) else {
            return data_op::answer(page, data_op::BAD_INPUT, &[]);
        };
        let data = zeroize::Zeroizing::new(data.to_vec());
        let Some(key) = keys.data_key(&id.identity) else { return data_op::answer(page, data_op::NOT_READY, &[]) };
        let mine = Sealer(Aes256GcmSiv::new((&*key).into()));
        // whether a slot opens for whoever owns it (torn slots of other apps count as free)
        let open_any = |slot: &[u8]| {
            let Some(owner) = slot_owner(slot) else { return false };
            if owner == id.identity {
                return slot_opens(slot, &mine);
            }
            keys.data_key(&owner).map_or(true, |k| slot_opens(slot, &Sealer(Aes256GcmSiv::new((&*k).into()))))
        };
        let mut m = Region { mem: &self.mem, rram };
        let owner = &id.identity;
        match op {
            data_op::READ => match self.store.read(&m, owner, rec, &mine) {
                Some(d) => {
                    let d = zeroize::Zeroizing::new(d);
                    data_op::answer(page, data_op::OK, &d)
                }
                None => data_op::answer(page, data_op::NOT_FOUND, &[]),
            },
            data_op::WRITE => {
                let mut r = [0u8; 13];
                random(&mut r);
                let nonce: [u8; 12] = r[..12].try_into().unwrap();
                let res = self.store.write(&mut m, owner, rec, &data, &mine, &open_any, nonce, r[12] as usize);
                data_op::answer(page, code(res), &[])
            }
            data_op::DELETE => {
                let res = self.store.delete(&mut m, owner, rec);
                data_op::answer(page, code(res), &[])
            }
            data_op::LIST => {
                let ids = self.store.list(&m, owner, &mine);
                let out: Vec<u8> = ids.iter().flat_map(|i| i.to_le_bytes()).collect();
                data_op::answer(page, data_op::OK, &out)
            }
            data_op::ROOM => {
                let room = self.store.room(&m, owner, &mine, &open_any) as u16;
                let max = keystore_api::tiffin_data::MAX_RECORD as u16;
                data_op::answer(page, data_op::OK, &[room.to_le_bytes(), max.to_le_bytes()].concat())
            }
            _ => data_op::answer(page, data_op::BAD_INPUT, &[]),
        }
    }
}

fn code(r: Result<(), DataError>) -> u32 {
    match r {
        Ok(()) => data_op::OK,
        Err(DataError::NotFound) => data_op::NOT_FOUND,
        Err(DataError::Full) => data_op::FULL,
        Err(DataError::TooLarge) => data_op::BAD_INPUT,
        Err(DataError::WriteFailed) => data_op::WRITE_FAILED,
    }
}
