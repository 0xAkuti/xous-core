//! Tiffin device setup, keystore part (Tiffin `docs/recovery.md`). Security-critical.
//!
//! The device's root is made here, once, from a recovery phrase, in one of two ways the owner
//! signs for:
//! - generate: entropy from the TRNG goes to the host once, sealed to the host's one-time key,
//!   for the owner to write down as BIP39 words. Nothing is stored until the host proves it
//!   opened it (`SETUP_CONFIRM`), so a lost reply never leaves a seed nobody saw the words of.
//! - import: the host sends the entropy of the owner's words, sealed to this side's one-time key.
//!
//! The device keeps the phrase's BIP39 seed (`tiffin-wallet`, no passphrase), the root every
//! wallet makes from the same words; Tiffin's own keys come from it through the master
//! (`tiffin.rs`). The words and their entropy are not kept: they can't be shown again, only
//! checked (verify: the owner's words in, whether they make this seed out). A reset
//! (owner-signed, with a touch) erases the seed and all app data; only then can setup run
//! again. The touch is checked by the caller (the app manager in usb-bao1x).

use aes_gcm_siv::aead::KeyInit;
use aes_gcm_siv::{AeadInPlace, Aes256GcmSiv, Nonce, Tag};
use keystore_api::tiffin::setup::{self, mode, origin, request};
use keystore_api::tiffin::{
    OWNER_OP_RESET, OWNER_OP_SETUP, OWNER_OP_VERIFY_PHRASE, RESET_DOMAIN, StoreResult, store_answer, store_op,
};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use super::appstore::verify_owner;

/// One `SETUP_START`: the challenge the owner signs and this side's one-time X25519 key.
struct Session {
    challenge: [u8; 32],
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

/// A generated phrase waiting for `SETUP_CONFIRM`.
struct Pending {
    entropy: Zeroizing<Vec<u8>>,
    key: Zeroizing<[u8; 32]>,
}

pub struct Setup {
    session: Option<Session>,
    pending: Option<Pending>,
}

fn hkdf32(salt: &[u8], ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(info, &mut out[..]).expect("32 bytes is a valid HKDF length");
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0 }


impl Setup {
    pub const fn new() -> Self { Setup { session: None, pending: None } }

    /// The `SETUP_START` challenge, for an owner-signed backup or restore (`backup.rs`). Single
    /// use: the session ends.
    pub fn take_challenge(&mut self) -> Option<[u8; 32]> {
        self.pending = None;
        self.session.take().map(|s| s.challenge)
    }

    /// Handles a setup `TiffinStore` page. `current`: the device's origin now; `random` fills
    /// bytes from the TRNG; `stored` reads the device's seed; `write` stores a seed and its
    /// origin, or erases the seed and all app data (`None`), returning whether it worked.
    /// Returns true if the seed changed.
    pub fn handle(
        &mut self,
        page: &mut [u8],
        current: u8,
        owners: &super::appstore::Owners,
        random: &mut dyn FnMut(&mut [u8]),
        stored: &dyn Fn() -> Option<Zeroizing<[u8; 64]>>,
        write: &mut dyn FnMut(Option<(&[u8; 64], u8)>) -> bool,
    ) -> bool {
        let mut changed = false;
        let r = match page[4] {
            store_op::SETUP_STATUS => {
                page[8] = current;
                Ok(())
            }
            store_op::SETUP_START => {
                self.pending = None;
                let mut challenge = [0u8; 32];
                random(&mut challenge);
                let mut secret = Zeroizing::new([0u8; 32]);
                random(&mut secret[..]);
                let public = tiffin_curve::montgomery::MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
                page[8..40].copy_from_slice(&challenge);
                page[40..72].copy_from_slice(&public);
                self.session = Some(Session { challenge, secret, public });
                Ok(())
            }
            store_op::SETUP => self.setup(page, current, owners, random, stored, write, &mut changed),
            store_op::SETUP_CONFIRM => self.confirm(page, current, write, &mut changed),
            store_op::RESET => self.reset(page, owners, write, &mut changed),
            _ => Err(StoreResult::BadInput),
        };
        store_answer(page, r.err().unwrap_or(StoreResult::Ok));
        changed
    }

    fn setup(
        &mut self,
        page: &mut [u8],
        current: u8,
        owners: &super::appstore::Owners,
        random: &mut dyn FnMut(&mut [u8]),
        stored: &dyn Fn() -> Option<Zeroizing<[u8; 64]>>,
        write: &mut dyn FnMut(Option<(&[u8; 64], u8)>) -> bool,
        changed: &mut bool,
    ) -> Result<(), StoreResult> {
        // single use, whatever the outcome
        let s = self.session.take().ok_or(StoreResult::Sequence)?;
        self.pending = None;
        let hash: [u8; 64] = {
            let mut h = Sha512::new();
            for part in setup::signed_parts(page, &s.public) {
                h.update(part);
            }
            h.finalize().into()
        };
        let (m, len) = (page[request::MODE], page[request::LEN] as usize);
        let sig = &page[request::SIGNATURE..request::SIGNATURE + 64];
        let op = if m == mode::VERIFY { OWNER_OP_VERIFY_PHRASE } else { OWNER_OP_SETUP };
        if let Err(r) = verify_owner(owners, op, &s.challenge, &hash, sig) {
            log::warn!("setup: not signed by the owner ({:?})", r);
            return Err(r);
        }
        match (m == mode::VERIFY, current != origin::NONE) {
            (true, false) => return Err(StoreResult::NoMaster),
            (false, true) => return Err(StoreResult::AlreadySetUp),
            _ => {}
        }
        if !setup::entropy_len_ok(len) {
            return Err(StoreResult::BadInput);
        }
        let host: [u8; 32] = page[request::HOST_KEY..request::HOST_KEY + 32].try_into().unwrap();
        let shared = Zeroizing::new(tiffin_curve::montgomery::MontgomeryPoint(host).mul_clamped(*s.secret).to_bytes());
        // a low-order host point gives an all-zero secret (RFC 7748 section 6.1)
        if shared.iter().all(|&b| b == 0) {
            return Err(StoreResult::BadInput);
        }
        let key = hkdf32(setup::SESSION_SALT, &shared[..], &[&s.public, &host]);
        let aead = Aes256GcmSiv::new((&*key).into());
        match m {
            mode::GENERATE => {
                let mut entropy = Zeroizing::new(vec![0u8; len]);
                random(&mut entropy[..]);
                let mut sealed = Zeroizing::new(entropy.to_vec());
                let tag = aead
                    .encrypt_in_place_detached(Nonce::from_slice(&setup::NONCE_TO_HOST), b"", &mut sealed[..])
                    .map_err(|_| StoreResult::BadInput)?;
                page[8] = len as u8;
                page[12..12 + len].copy_from_slice(&sealed);
                page[12 + len..12 + len + 16].copy_from_slice(&tag);
                self.pending = Some(Pending { entropy, key });
                log::info!("setup: generated a {}-word phrase; waiting for the owner to confirm it", len * 3 / 4);
                Ok(())
            }
            mode::IMPORT | mode::VERIFY => {
                let at = request::SEALED;
                let mut entropy = Zeroizing::new(page[at..at + len].to_vec());
                let tag = Tag::clone_from_slice(&page[at + len..at + len + 16]);
                aead.decrypt_in_place_detached(Nonce::from_slice(&setup::NONCE_TO_DEVICE), b"", &mut entropy[..], &tag)
                    .map_err(|_| StoreResult::BadInput)?;
                page[at..at + len + 16].fill(0);
                page[8] = 0; // no phrase in the answer
                if m == mode::IMPORT {
                    return self.commit(&entropy, origin::IMPORTED, write, changed);
                }
                let seed = tiffin_wallet::seed(&entropy).ok_or(StoreResult::BadInput)?;
                let ours = stored().ok_or(StoreResult::NoMaster)?;
                if ct_eq(&seed[..], &ours[..]) {
                    log::info!("setup: the phrase checked is the device's");
                    Ok(())
                } else {
                    log::warn!("setup: the phrase checked is not the device's");
                    Err(StoreResult::WrongPhrase)
                }
            }
            _ => Err(StoreResult::BadInput),
        }
    }

    fn confirm(
        &mut self,
        page: &[u8],
        current: u8,
        write: &mut dyn FnMut(Option<(&[u8; 64], u8)>) -> bool,
        changed: &mut bool,
    ) -> Result<(), StoreResult> {
        // one attempt: a wrong proof drops the phrase
        let p = self.pending.take().ok_or(StoreResult::NotConfirmed)?;
        if current != origin::NONE {
            return Err(StoreResult::AlreadySetUp);
        }
        let proof = hkdf32(&p.key[..], &p.entropy, &[setup::CONFIRM_INFO]);
        if !ct_eq(&proof[..], &page[8..40]) {
            log::warn!("setup: wrong confirmation; the generated phrase is dropped");
            return Err(StoreResult::NotConfirmed);
        }
        self.commit(&p.entropy, origin::GENERATED, write, changed)
    }

    fn commit(
        &mut self,
        entropy: &[u8],
        how: u8,
        write: &mut dyn FnMut(Option<(&[u8; 64], u8)>) -> bool,
        changed: &mut bool,
    ) -> Result<(), StoreResult> {
        let seed = tiffin_wallet::seed(entropy).ok_or(StoreResult::BadInput)?;
        *changed = true;
        if write(Some((&seed, how))) {
            log::info!("setup: seed stored (origin {})", how);
            Ok(())
        } else {
            log::error!("setup: storing the seed failed");
            Err(StoreResult::WriteError)
        }
    }

    fn reset(
        &mut self,
        page: &[u8],
        owners: &super::appstore::Owners,
        write: &mut dyn FnMut(Option<(&[u8; 64], u8)>) -> bool,
        changed: &mut bool,
    ) -> Result<(), StoreResult> {
        let s = self.session.take().ok_or(StoreResult::Sequence)?;
        self.pending = None;
        let hash: [u8; 64] = Sha512::digest(RESET_DOMAIN).into();
        if let Err(r) = verify_owner(owners, OWNER_OP_RESET, &s.challenge, &hash, &page[8..72]) {
            log::warn!("reset: not signed by the owner ({:?})", r);
            return Err(r);
        }
        *changed = true;
        if write(None) {
            log::info!("reset: seed and app data erased");
            Ok(())
        } else {
            Err(StoreResult::WriteError)
        }
    }
}
