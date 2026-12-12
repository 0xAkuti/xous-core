//! Tiffin app identities, keystore part (Tiffin `docs/app-identity.md`). Security-critical.
//!
//! The loader gives this process, in its environment (`TIFFIN_APPS`), the PID and code hash of
//! every detached app, computed over the bytes it mapped. Here the apps' `TfnA` manifests are
//! read from the signed apps image in RRAM (its header page is reserved for this process by
//! the loader) and accepted only if the manifest's code hash equals the loader's and the
//! developer's signature verifies. Any doubt leaves an app without an identity.

use tiffin_manifest::Manifest;
use keystore_api::tiffin::{Identity, STATUS_BAD_MANIFEST, STATUS_NO_MANIFEST, STATUS_VERIFIED};

const _: () = assert!(keystore_api::tiffin::MAX_MANIFEST == tiffin_manifest::LEN);
const _: () = assert!(keystore_api::tiffin::WALLET_AREA == tiffin_manifest::wallet::AREA);

/// The identity a verified manifest gives, with the wallet paths it names.
pub(crate) fn verified_identity(m: &Manifest, code_hash: &[u8; 64]) -> Identity {
    let mut id = Identity::new(
        STATUS_VERIFIED,
        m.app_version,
        m.permissions,
        m.identity::<sha2::Sha512>(),
        *code_hash,
        m.dev_pubkey,
        m.app_id(),
    );
    for (i, w) in m.wallets().enumerate() {
        w.encode(&mut id.wallets[i * tiffin_manifest::wallet::SLOT_LEN..]);
    }
    id
}

/// The wallet paths an identity may use (`verified_identity`).
fn wallets(id: &Identity) -> impl Iterator<Item = tiffin_manifest::WalletPath> + '_ {
    id.wallets.chunks_exact(tiffin_manifest::wallet::SLOT_LEN).filter_map(|s| tiffin_manifest::WalletPath::decode(s).ok().flatten())
}

/// Whether two wallet paths share a branch of the seed: the same curve, and one is the other or
/// above it.
fn paths_overlap(a: &tiffin_manifest::WalletPath, b: &tiffin_manifest::WalletPath) -> bool {
    a.covers(b.curve, b.indexes()) || b.covers(a.curve, a.indexes())
}

/// The app id of another app whose wallet paths overlap those of `m`: one running (`apps`) or
/// installed (`stored`). A branch of the seed belongs to one app at a time (Tiffin docs: Wallets),
/// so a second app can't name it, whoever signed it and whatever the owner approved. The same
/// identity (an update) is not another app.
pub(crate) fn wallet_taken(m: &Manifest, apps: &[(u8, Identity)], stored: &[Manifest]) -> Option<String> {
    let mine: Vec<tiffin_manifest::WalletPath> = m.wallets().collect();
    if mine.is_empty() {
        return None;
    }
    let ident = m.identity::<sha2::Sha512>();
    let clash = |w: tiffin_manifest::WalletPath| mine.iter().any(|p| paths_overlap(p, &w));
    for (_, id) in apps {
        if id.verified() && id.identity != ident && wallets(id).any(clash) {
            return Some(id.app_id().into());
        }
    }
    for s in stored {
        if s.identity::<sha2::Sha512>() != ident && s.wallets().any(clash) {
            return Some(String::from_utf8_lossy(s.app_id()).into());
        }
    }
    None
}

/// First page of the apps image after its signature block: the argument tags.
const APPS_HEADER: usize = bao1x_api::offsets::dabao::APP_RRAM_START + bao1x_api::signatures::SIGBLOCK_LEN;
const PAGE: usize = 4096;

/// (pid, identity) for every detached app. Empty if anything about the inputs is off.
pub fn load_identities() -> Vec<(u8, Identity)> {
    let Ok(hex) = std::env::var("TIFFIN_APPS") else {
        log::warn!("no TIFFIN_APPS from the loader; apps have no identity");
        return Vec::new();
    };
    let Some(table) = keystore_api::tiffin::parse_table(&hex) else {
        log::error!("TIFFIN_APPS is malformed; apps have no identity");
        return Vec::new();
    };
    let mut ids: Vec<(u8, Identity)> = table
        .iter()
        .map(|(pid, hash)| (*pid, Identity::new(STATUS_NO_MANIFEST, 0, 0, [0; 32], *hash, [0; 32], b"")))
        .collect();

    let page = match xous::map_memory(xous::MemoryAddress::new(APPS_HEADER), None, PAGE, xous::MemoryFlags::R)
    {
        Ok(p) => p,
        Err(e) => {
            log::error!("can't map the apps image header ({:?}); apps have no identity", e);
            return ids;
        }
    };
    let header: &[u8] = unsafe { page.as_slice() };
    let tags = parse_tags(header);
    let inifs = tags.iter().filter(|(name, _)| name == b"IniF").count();
    if inifs != ids.len() {
        // the loader and this page must describe the same apps
        log::error!("apps image has {} apps but the loader listed {}; apps have no identity", inifs, ids.len());
        xous::unmap_memory(page).ok();
        return ids.into_iter().map(|(pid, _)| (pid, Identity::unknown())).collect();
    }

    for (name, data) in tags.iter() {
        if *name != tiffin_manifest::TAG {
            continue;
        }
        let (index, m) = match Manifest::parse_tag(data) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("unreadable app manifest ({:?}), ignored", e);
                continue;
            }
        };
        let Some((pid, id)) = ids.get_mut(index as usize) else {
            log::warn!("manifest for app {} but there are only {} apps, ignored", index, inifs);
            continue;
        };
        if id.status != STATUS_NO_MANIFEST {
            log::warn!("second manifest for PID {}; it gets no identity", pid);
            id.status = STATUS_BAD_MANIFEST;
            continue;
        }
        *id = match check(&m, &id.code_hash) {
            Ok(()) => verified_identity(&m, &id.code_hash),
            Err(why) => {
                log::warn!("PID {}: manifest rejected ({}); no identity", pid, why);
                Identity::new(STATUS_BAD_MANIFEST, 0, 0, [0; 32], id.code_hash, [0; 32], b"")
            }
        };
    }
    xous::unmap_memory(page).ok();
    ids
}

/// `TiffinRegisterApp` (services only): the app manager started process `pid` from code whose
/// hash it computed; give it the identity in the developer-signed manifest. Refuses boot PIDs,
/// system permissions (only the signed bundle may grant those) and an identity that is already
/// running. A runtime entry for the same PID (a reused slot) is replaced.
pub fn register(apps: &mut Vec<(u8, Identity)>, runtime: &mut Vec<u8>, stored: &[Manifest], page: &mut [u8]) {
    use keystore_api::tiffin::{RegisterOp, RegisterResult};
    let Some((pid, hash, mbytes)) = RegisterOp::parse(page) else {
        return RegisterOp::answer(page, RegisterResult::BadInput, None);
    };
    match register_app(apps, runtime, stored, pid, &hash, mbytes) {
        Ok(id) => RegisterOp::answer(page, RegisterResult::Ok, Some(&id)),
        Err(r) => RegisterOp::answer(page, r, None),
    }
}

/// The checks and record of `TiffinRegisterApp`, also used for apps started from the store
/// (`appstore.rs` `START`, with the hash computed here over the stored image). `stored`: the
/// installed apps' manifests, whose wallet paths a new app may not overlap (`wallet_taken`).
pub fn register_app(
    apps: &mut Vec<(u8, Identity)>,
    runtime: &mut Vec<u8>,
    stored: &[Manifest],
    pid: u8,
    hash: &[u8; 64],
    mbytes: &[u8],
) -> Result<Identity, keystore_api::tiffin::RegisterResult> {
    use keystore_api::tiffin::RegisterResult;
    let boot = apps.iter().any(|(p, _)| *p == pid) && !runtime.contains(&pid);
    if boot || pid as u32 <= bao1x_hal::board::LAST_SERVICE_PID {
        log::warn!("register: PID {} is not a runtime process", pid);
        return Err(RegisterResult::Refused);
    }
    let Ok(m) = Manifest::parse(mbytes) else { return Err(RegisterResult::BadManifest) };
    if let Err(why) = check(&m, hash) {
        log::warn!("register: PID {} manifest rejected ({})", pid, why);
        return Err(RegisterResult::BadManifest);
    }
    if m.permissions & 0xFF00 != 0 {
        log::warn!("register: {} asks for system permissions {:#x}; refused", core::str::from_utf8(m.app_id()).unwrap_or("?"), m.permissions);
        return Err(RegisterResult::Refused);
    }
    let id = verified_identity(&m, hash);
    if apps.iter().any(|(p, other)| *p != pid && other.verified() && other.identity == id.identity) {
        log::warn!("register: {} is already running", id.app_id());
        return Err(RegisterResult::Refused);
    }
    let others: Vec<(u8, Identity)> = apps.iter().filter(|(p, _)| *p != pid).cloned().collect();
    if let Some(other) = wallet_taken(&m, &others, stored) {
        log::warn!("register: {} names a wallet path of {}; refused", id.app_id(), other);
        return Err(RegisterResult::WalletTaken);
    }
    apps.retain(|(p, _)| *p != pid);
    apps.push((pid, id.clone()));
    if !runtime.contains(&pid) {
        runtime.push(pid);
    }
    log::info!("register: PID {} is {} v{} (runtime)", pid, id.app_id(), id.app_version);
    Ok(id)
}

/// `TiffinUnregisterApp`: forgets a runtime process's identity. Returns false if `pid` isn't one.
pub fn unregister(apps: &mut Vec<(u8, Identity)>, runtime: &mut Vec<u8>, pid: u8) -> bool {
    if !runtime.contains(&pid) {
        return false;
    }
    runtime.retain(|p| *p != pid);
    apps.retain(|(p, _)| *p != pid);
    log::info!("unregister: PID {}", pid);
    true
}

/// The manifest must describe the code the loader mapped and be signed by the key it names.
pub(crate) fn check(m: &Manifest, loader_hash: &[u8; 64]) -> Result<(), &'static str> {
    if &m.code_hash != loader_hash {
        return Err("code hash does not match the loaded app");
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&m.dev_pubkey).map_err(|_| "bad developer key")?;
    let sig = ed25519_dalek::Signature::from_bytes(&m.signature);
    let (msg, n) = m.signed_message();
    vk.verify_strict(&msg[..n], &sig).map_err(|_| "bad signature")
}

/// Argument tags in the header page: (name, data). Stops at the end of the page, at a zero
/// name, or after the XArg tag's advertised total length.
fn parse_tags(page: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut off = 0;
    let mut end = page.len();
    while off + 8 <= end {
        let name: [u8; 4] = page[off..off + 4].try_into().unwrap();
        let words = u16::from_le_bytes([page[off + 6], page[off + 7]]) as usize;
        let data_end = off + 8 + words * 4;
        if name == [0; 4] || data_end > end {
            break;
        }
        let data = &page[off + 8..data_end];
        if &name == b"XArg" && data.len() >= 4 {
            // first word: total length of all tags, in words
            end = end.min(u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize * 4);
        }
        out.push((name, data));
        off = data_end;
    }
    out
}

/// Per-app keys (Tiffin docs/app-identity.md, "Key derivation"). Keys are derived on demand from
/// the device's seed and the caller's identity; they are never stored or returned. Wallet keys
/// (`wallet`) are used here too.
pub struct KeyService {
    /// The BIP39 seed of the device's recovery phrase.
    seed: Option<zeroize::Zeroizing<[u8; 64]>>,
    /// Tiffin's own root: `HKDF-SHA256(ikm = seed, salt = setup::MASTER_SALT)`.
    master: Option<zeroize::Zeroizing<[u8; 32]>>,
    dev_mode: bool,
}

impl KeyService {
    pub fn new(seed: Option<zeroize::Zeroizing<[u8; 64]>>, dev_mode: bool) -> Self {
        if seed.is_none() {
            log::warn!("no Tiffin seed yet: key operations wait for `tiffin setup`");
        }
        let master = seed.as_ref().map(|s| {
            let mut m = zeroize::Zeroizing::new([0u8; 32]);
            hkdf::Hkdf::<sha2::Sha256>::new(Some(keystore_api::tiffin::setup::MASTER_SALT), &s[..])
                .expand(&[], &mut m[..])
                .expect("32 bytes is a valid HKDF length");
            m
        });
        KeyService { seed, master, dev_mode }
    }

    /// Handles a `WalletOp` page for `caller`: the key of the seed at the path asked for, for an
    /// app whose verified manifest names that path or one above it on that curve
    /// (`tiffin_manifest::WalletPath`; the named steps hardened, any below). The key is used here
    /// (its public key, an ECDSA or BIP340 signature, ECDH) and never leaves the key service. The
    /// app asks for the owner's touch before it signs.
    pub fn wallet(&self, caller: Option<&Identity>, page: &mut [u8]) {
        use keystore_api::tiffin::{KeyResult, WalletOp};
        use tiffin_manifest::{wallet::HARDENED, Curve};
        let Some(id) = caller.filter(|id| id.verified()) else {
            return WalletOp::answer(page, KeyResult::NoIdentity, &[]);
        };
        let Some((curve, op, path, n, input)) = WalletOp::parse(page) else {
            return WalletOp::answer(page, KeyResult::BadInput, &[]);
        };
        let input = zeroize::Zeroizing::new(input.to_vec());
        let path = &path[..n];
        // secp256k1 only for now; ed25519 and P-256 when an app needs them
        if Curve::from_u8(curve) != Some(Curve::Secp256k1) {
            return WalletOp::answer(page, KeyResult::BadInput, &[]);
        }
        let granted = wallets(id).any(|w| {
            let d = w.indexes().len();
            path.len() >= d
                && path[..d].iter().all(|&i| i & HARDENED != 0)
                && w.covers(Curve::Secp256k1, &path[..d].iter().map(|&i| i & !HARDENED).collect::<Vec<_>>())
        });
        if !granted {
            return WalletOp::answer(page, KeyResult::NoPermission, &[]);
        }
        let Some(seed) = self.seed.as_ref() else { return WalletOp::answer(page, KeyResult::NotReady, &[]) };
        let Some(key) = tiffin_wallet::k1::key(&seed[..], path) else {
            return WalletOp::answer(page, KeyResult::BadInput, &[]);
        };
        let out: Option<zeroize::Zeroizing<Vec<u8>>> = match (op, input.len()) {
            (WalletOp::PUBLIC, 0) => Some([&key.public()[..], &key.chain_code()].concat().into()),
            (WalletOp::SIGN_ECDSA, 32) => {
                key.sign_ecdsa(input[..].try_into().unwrap()).map(|(rs, v)| [&rs[..], &[v]].concat().into())
            }
            (WalletOp::SIGN_SCHNORR, 64) => key
                .sign_schnorr(input[..32].try_into().unwrap(), input[32..].try_into().unwrap())
                .map(|s| s.to_vec().into()),
            (WalletOp::ECDH, 32 | 33 | 65) => key.ecdh(&input).map(|x| x.to_vec().into()),
            _ => None,
        };
        match out {
            Some(out) => WalletOp::answer(page, KeyResult::Ok, &out),
            None => WalletOp::answer(page, KeyResult::BadInput, &[]),
        }
    }

    /// `HKDF-SHA256(ikm = master, salt = "tiffin.keys.v1" || dev_mode, info = identity || kind ||
    /// purpose)`. `kind` separates key types, so an X25519 key never doubles as another.
    fn derive(&self, identity: &[u8; 32], kind: &[u8], purpose: &[u8]) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        let master = self.master.as_ref()?;
        let salt = [&b"tiffin.keys.v1\0"[..], &[self.dev_mode as u8]].concat();
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &master[..]);
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        let len = [kind.len() as u8, purpose.len() as u8];
        hk.expand_multi_info(&[identity, &len, kind, purpose], &mut out[..]).ok()?;
        Some(out)
    }

    /// The key sealing app data backups (`backup.rs`): `HKDF-SHA256(ikm = master,
    /// salt = "tiffin.backup.v1\0" || dev_mode)`, apart from every app key.
    pub fn backup_key(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        let master = self.master.as_ref()?;
        let salt = [&b"tiffin.backup.v1\0"[..], &[self.dev_mode as u8]].concat();
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &master[..]).expand(&[], &mut out[..]).ok()?;
        Some(out)
    }

    /// The key sealing `identity`'s records on the device (`appdata.rs`).
    pub fn data_key(&self, identity: &[u8; 32]) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        self.derive(identity, b"data", b"")
    }

    /// Handles a `KeyOp` page for `caller` (None: not a detached app). `agree` selects
    /// `TiffinX25519Agree` over `TiffinX25519Public`.
    pub fn x25519(&self, caller: Option<&Identity>, page: &mut [u8], agree: bool) {
        use keystore_api::tiffin::{KeyOp, KeyResult};
        let reply = |page: &mut [u8], r: KeyResult, out: &[u8; 32]| KeyOp::answer(page, r, out);
        let Some(id) = caller.filter(|id| id.verified()) else {
            return reply(page, KeyResult::NoIdentity, &[0; 32]);
        };
        if id.permissions & tiffin_manifest::perm::KEYS == 0 {
            return reply(page, KeyResult::NoPermission, &[0; 32]);
        }
        let Some((purpose, input)) = KeyOp::parse(page) else {
            return reply(page, KeyResult::BadInput, &[0; 32]);
        };
        let Some(sk) = self.derive(&id.identity, b"x25519", purpose) else {
            return reply(page, KeyResult::NotReady, &[0; 32]);
        };
        let out = if agree {
            let shared = tiffin_curve::montgomery::MontgomeryPoint(input).mul_clamped(*sk).to_bytes();
            // a low-order peer point gives an all-zero secret (RFC 7748 section 6.1)
            if shared.iter().all(|&b| b == 0) {
                return reply(page, KeyResult::BadInput, &[0; 32]);
            }
            shared
        } else {
            tiffin_curve::montgomery::MontgomeryPoint::mul_base_clamped(*sk).to_bytes()
        };
        reply(page, KeyResult::Ok, &out)
    }

    /// The caller's P-256 key for `purpose` and `input`: `HKDF-SHA256(ikm = derive(identity,
    /// "p256", purpose), info = "tiffin.p256.v1\0" || input || counter)`, with the first counter
    /// (0, 1, ...) that gives a valid scalar.
    fn p256_key(&self, identity: &[u8; 32], purpose: &[u8], input: &[u8; 32]) -> Option<p256::ecdsa::SigningKey> {
        let base = self.derive(identity, b"p256", purpose)?;
        let hk = hkdf::Hkdf::<sha2::Sha256>::from_prk(&base[..]).ok()?;
        for ctr in 0..=255u8 {
            let mut out = zeroize::Zeroizing::new([0u8; 32]);
            hk.expand_multi_info(&[b"tiffin.p256.v1\0", input, &[ctr]], &mut out[..]).ok()?;
            if let Ok(sk) = p256::ecdsa::SigningKey::from_slice(&out[..]) {
                return Some(sk);
            }
        }
        None
    }

    /// Handles a `P256Op` page for `caller`: the public key (`sign` false) or an ECDSA signature
    /// of the page's digest.
    pub fn p256(&self, caller: Option<&Identity>, page: &mut [u8], sign: bool) {
        use keystore_api::tiffin::{KeyResult, P256Op};
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let reply = |page: &mut [u8], r: KeyResult, out: &[u8; 64]| P256Op::answer(page, r, out);
        let Some(id) = caller.filter(|id| id.verified()) else {
            return reply(page, KeyResult::NoIdentity, &[0; 64]);
        };
        if id.permissions & tiffin_manifest::perm::KEYS == 0 {
            return reply(page, KeyResult::NoPermission, &[0; 64]);
        }
        let Some((purpose, input, digest)) = P256Op::parse(page) else {
            return reply(page, KeyResult::BadInput, &[0; 64]);
        };
        let Some(sk) = self.p256_key(&id.identity, purpose, &input) else {
            return reply(page, KeyResult::NotReady, &[0; 64]);
        };
        let mut out = [0u8; 64];
        if sign {
            let Ok(sig) = PrehashSigner::<p256::ecdsa::Signature>::sign_prehash(&sk, &digest) else {
                return reply(page, KeyResult::BadInput, &[0; 64]);
            };
            out.copy_from_slice(&sig.to_bytes());
        } else {
            let point = sk.verifying_key().to_encoded_point(false);
            out.copy_from_slice(&point.as_bytes()[1..65]);
        }
        reply(page, KeyResult::Ok, &out)
    }

    /// Handles a `SealOp` page for `caller`: seals (`unseal` false) or unseals the app's
    /// secret under `derive(identity, "seal", purpose)` with AES-256-GCM-SIV (nonce-misuse
    /// resistant, so a weak random nonce can't reveal the key stream). Blob: `1 || nonce[12] ||
    /// ciphertext || tag[16]`. `nonce` fills a fresh nonce (the TRNG).
    pub fn seal(&self, caller: Option<&Identity>, page: &mut [u8], unseal: bool, nonce: impl FnOnce(&mut [u8; 12])) {
        use aes_gcm_siv::aead::KeyInit;
        use aes_gcm_siv::{AeadInPlace, Aes256GcmSiv, Nonce, Tag};
        use keystore_api::tiffin::{KeyResult, MAX_SEAL_PLAINTEXT, SEAL_OVERHEAD, SealOp};
        let fail = |page: &mut [u8], r: KeyResult| SealOp::answer(page, r, &[]);
        let Some(id) = caller.filter(|id| id.verified()) else { return fail(page, KeyResult::NoIdentity) };
        if id.permissions & tiffin_manifest::perm::KEYS == 0 {
            return fail(page, KeyResult::NoPermission);
        }
        let Some((purpose, data)) = SealOp::parse(page) else { return fail(page, KeyResult::BadInput) };
        let (purpose, data) = (purpose.to_vec(), zeroize::Zeroizing::new(data.to_vec()));
        let Some(key) = self.derive(&id.identity, b"seal", &purpose) else { return fail(page, KeyResult::NotReady) };
        let cipher = Aes256GcmSiv::new((&*key).into());
        let aad = [&b"tiffin.seal.v1\0"[..], &[purpose.len() as u8], &purpose].concat();
        if !unseal {
            if data.len() > MAX_SEAL_PLAINTEXT {
                return fail(page, KeyResult::BadInput);
            }
            let mut n = [0u8; 12];
            nonce(&mut n);
            let mut buf = zeroize::Zeroizing::new(data.to_vec());
            let Ok(tag) = cipher.encrypt_in_place_detached(Nonce::from_slice(&n), &aad, &mut buf[..]) else {
                return fail(page, KeyResult::BadInput);
            };
            let blob = [&[1u8][..], &n, &buf, tag.as_slice()].concat();
            SealOp::answer(page, KeyResult::Ok, &blob);
        } else {
            if data.len() < SEAL_OVERHEAD || data[0] != 1 {
                return fail(page, KeyResult::BadInput);
            }
            let (n, rest) = data[1..].split_at(12);
            let (ct, tag) = rest.split_at(rest.len() - 16);
            let mut buf = zeroize::Zeroizing::new(ct.to_vec());
            match cipher.decrypt_in_place_detached(Nonce::from_slice(n), &aad, &mut buf[..], Tag::from_slice(tag)) {
                Ok(()) => SealOp::answer(page, KeyResult::Ok, &buf),
                // another app's blob, another purpose, or tampered
                Err(_) => fail(page, KeyResult::BadInput),
            }
        }
    }
}
