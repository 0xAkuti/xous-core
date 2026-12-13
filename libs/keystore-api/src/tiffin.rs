//! Tiffin key service wire formats (Tiffin `docs/app-identity.md`). Fixed byte layouts in a lent
//! page, so neither side needs a serializer.

pub mod usb;

/// Identity status, as set by the loader.
pub const STATUS_UNKNOWN: u8 = 0; // the caller is not a detached app
pub const STATUS_VERIFIED: u8 = 1;
pub const STATUS_NO_MANIFEST: u8 = 2;
pub const STATUS_BAD_MANIFEST: u8 = 3;

pub const ID_LEN: usize = 32;
pub const MAX_APP_ID: usize = 64;
/// Bytes used in the `TiffinWhoAmI` page.
pub const IDENTITY_LEN: usize = 204;
/// `TiffinWhoAmI` also answers how the device's master was made (`setup::origin`) at this offset.
pub const WHOAMI_ORIGIN: usize = IDENTITY_LEN;
/// Size of an app manifest (`tiffin_manifest::LEN`).
pub const MAX_MANIFEST: usize = 976;
/// Bytes of an app's wallet paths (`tiffin_manifest::wallet::AREA`).
pub const WALLET_AREA: usize = 224;

/// One process's app identity.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Identity {
    pub status: u8,
    pub app_version: u32,
    pub permissions: u32,
    pub identity: [u8; ID_LEN],
    pub code_hash: [u8; 64],
    /// The developer key that signed the manifest (all zero without a verified manifest).
    pub dev_pubkey: [u8; 32],
    app_id_len: u8,
    app_id: [u8; MAX_APP_ID],
    /// The wallet paths the app may use, as the key service read them from its manifest, in
    /// `tiffin_manifest::WalletPath` slots. Kept by the key service only: not part of the
    /// `Identity` layout, so all zero in an identity read from a page.
    pub wallets: [u8; WALLET_AREA],
}

impl Identity {
    pub const fn unknown() -> Self {
        Identity {
            status: STATUS_UNKNOWN,
            app_version: 0,
            permissions: 0,
            identity: [0; ID_LEN],
            code_hash: [0; 64],
            dev_pubkey: [0; 32],
            app_id_len: 0,
            app_id: [0; MAX_APP_ID],
            wallets: [0; WALLET_AREA],
        }
    }

    pub fn app_id(&self) -> &str {
        core::str::from_utf8(&self.app_id[..self.app_id_len as usize]).unwrap_or("?")
    }

    pub fn verified(&self) -> bool { self.status == STATUS_VERIFIED }

    /// Layout: status, app_id_len, 2 zero bytes, app_version, permissions, identity[32],
    /// code_hash[64], app_id[64], dev_pubkey[32].
    pub fn write(&self, b: &mut [u8]) {
        b[..IDENTITY_LEN].fill(0);
        b[0] = self.status;
        b[1] = self.app_id_len;
        b[4..8].copy_from_slice(&self.app_version.to_le_bytes());
        b[8..12].copy_from_slice(&self.permissions.to_le_bytes());
        b[12..44].copy_from_slice(&self.identity);
        b[44..108].copy_from_slice(&self.code_hash);
        b[108..172].copy_from_slice(&self.app_id);
        b[172..204].copy_from_slice(&self.dev_pubkey);
    }

    pub fn read(b: &[u8]) -> Option<Self> {
        if b.len() < IDENTITY_LEN || b[1] as usize > MAX_APP_ID {
            return None;
        }
        let mut id = Identity::unknown();
        id.status = b[0];
        id.app_id_len = b[1];
        id.app_version = u32::from_le_bytes(b[4..8].try_into().unwrap());
        id.permissions = u32::from_le_bytes(b[8..12].try_into().unwrap());
        id.identity.copy_from_slice(&b[12..44]);
        id.code_hash.copy_from_slice(&b[44..108]);
        id.app_id.copy_from_slice(&b[108..172]);
        id.dev_pubkey.copy_from_slice(&b[172..204]);
        Some(id)
    }
}

/// App-key indices reserved for the key service itself; `AppKeyOp` refuses them.
pub const RESERVED_APP_KEYS: core::ops::RangeInclusive<usize> = 1472..=1535;
/// App-key indices of the device's root, the BIP39 seed of its recovery phrase (64 bytes: the
/// first half, the second; inside `RESERVED_APP_KEYS`). Tiffin docs/recovery.md.
pub const SEED_APP_KEYS: [usize; 2] = [1500, 1506];

/// Result codes of key operations (first word of the page).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KeyResult {
    Ok = 0,
    /// The caller has no verified identity.
    NoIdentity = 1,
    /// The caller's manifest lacks the `keys` permission.
    NoPermission = 2,
    /// Bad purpose or input (e.g. a low-order peer point).
    BadInput = 3,
    /// The key service has no master secret.
    NotReady = 4,
    /// The key service did not answer this request (no result written).
    NoAnswer = 0xffff_ffff,
}

impl KeyResult {
    fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::NoIdentity,
            2 => Self::NoPermission,
            3 => Self::BadInput,
            4 => Self::NotReady,
            _ => Self::NoAnswer,
        }
    }
}

/// Longest purpose label. Purposes separate an app's keys (e.g. "age", "totp").
pub const MAX_PURPOSE: usize = 32;

/// True for 1-32 bytes of `[a-z0-9._-]`.
pub fn valid_purpose(p: &[u8]) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PURPOSE
        && p.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'_' || c == b'-')
}

/// Page layout of a key operation: result u32 | purpose_len u32 | purpose[32] | input[32] |
/// output[32]. The client fills purpose and input and sets result to `NoAnswer`.
pub struct KeyOp;

impl KeyOp {
    pub const LEN: usize = 104;

    pub fn request(page: &mut [u8], purpose: &[u8], input: &[u8; 32]) {
        page[..Self::LEN].fill(0);
        page[0..4].copy_from_slice(&(KeyResult::NoAnswer as u32).to_le_bytes());
        let n = purpose.len().min(MAX_PURPOSE);
        page[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        page[8..8 + n].copy_from_slice(&purpose[..n]);
        page[40..72].copy_from_slice(input);
    }

    /// (purpose, input) as the server sees them; `None` if the purpose is invalid.
    pub fn parse(page: &[u8]) -> Option<(&[u8], [u8; 32])> {
        if page.len() < Self::LEN {
            return None;
        }
        let n = u32::from_le_bytes(page[4..8].try_into().unwrap()) as usize;
        if n > MAX_PURPOSE || !valid_purpose(&page[8..8 + n]) {
            return None;
        }
        Some((&page[8..8 + n], page[40..72].try_into().unwrap()))
    }

    pub fn answer(page: &mut [u8], result: KeyResult, output: &[u8; 32]) {
        page[0..4].copy_from_slice(&(result as u32).to_le_bytes());
        page[72..104].copy_from_slice(output);
    }

    pub fn result(page: &[u8]) -> (KeyResult, [u8; 32]) {
        (KeyResult::from_u32(u32::from_le_bytes(page[0..4].try_into().unwrap())), page[72..104].try_into().unwrap())
    }
}

/// `TiffinP256Public` / `TiffinP256Sign` page: a P-256 key the key service derives for the
/// caller's identity, a purpose and a 32-byte input (so one purpose holds many keys, e.g. one
/// per FIDO credential). The private key never leaves the key service. Little-endian:
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 4 | result (`KeyResult`) |
/// | 4 | 4 | purpose length |
/// | 8 | 32 | purpose |
/// | 40 | 32 | input (which key) |
/// | 72 | 32 | digest to sign (SHA-256; sign only) |
/// | 104 | 64 | output: public key x \|\| y, or signature r \|\| s |
pub struct P256Op;

impl P256Op {
    pub const LEN: usize = 168;

    pub fn request(page: &mut [u8], purpose: &[u8], input: &[u8; 32], digest: &[u8; 32]) {
        page[..Self::LEN].fill(0);
        page[0..4].copy_from_slice(&(KeyResult::NoAnswer as u32).to_le_bytes());
        let n = purpose.len().min(MAX_PURPOSE);
        page[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        page[8..8 + n].copy_from_slice(&purpose[..n]);
        page[40..72].copy_from_slice(input);
        page[72..104].copy_from_slice(digest);
    }

    /// (purpose, input, digest) as the server sees them; `None` if the purpose is invalid.
    pub fn parse(page: &[u8]) -> Option<(&[u8], [u8; 32], [u8; 32])> {
        let (purpose, input) = KeyOp::parse(page)?;
        Some((purpose, input, page[72..104].try_into().unwrap()))
    }

    pub fn answer(page: &mut [u8], result: KeyResult, output: &[u8; 64]) {
        page[0..4].copy_from_slice(&(result as u32).to_le_bytes());
        page[104..168].copy_from_slice(output);
    }

    pub fn result(page: &[u8]) -> (KeyResult, [u8; 64]) {
        (KeyResult::from_u32(u32::from_le_bytes(page[0..4].try_into().unwrap())), page[104..168].try_into().unwrap())
    }
}

/// `TiffinRandom` page: result u32 | 32 bytes from the TRNG.
pub struct RandomOp;

impl RandomOp {
    pub const LEN: usize = 36;

    pub fn request(page: &mut [u8]) {
        page[..Self::LEN].fill(0);
        page[0..4].copy_from_slice(&(KeyResult::NoAnswer as u32).to_le_bytes());
    }

    pub fn answer(page: &mut [u8], result: KeyResult, output: &[u8; 32]) {
        page[0..4].copy_from_slice(&(result as u32).to_le_bytes());
        page[4..36].copy_from_slice(output);
    }

    pub fn result(page: &[u8]) -> (KeyResult, [u8; 32]) {
        (KeyResult::from_u32(u32::from_le_bytes(page[0..4].try_into().unwrap())), page[4..36].try_into().unwrap())
    }
}

/// `TiffinWallet` page: a key of the device's seed at a path on a curve, used inside the key
/// service for an app whose manifest names that path or one above it (`tiffin_manifest::WalletPath`).
/// Steps below the named path may be hardened or not. Little-endian: result u32 at 0, curve u8 at 4
/// (`tiffin_manifest::Curve`; only 1, secp256k1 BIP32, so far), depth u8 at 5, op u8 at 6, input
/// length u8 at 7, the path's indexes u32 from 8 ([`WalletOp::MAX_DEPTH`] of them, with the hardened
/// bit for hardened steps, zero past the depth), the input at [`WalletOp::INPUT`], the output at
/// [`WalletOp::OUTPUT`].
///
/// | Op | Input | Output |
/// | --- | --- | --- |
/// | 1 public | - | public key (65, SEC1 uncompressed), chain code (32) |
/// | 2 ECDSA | hash (32) | r, s (64, low s, RFC 6979 nonce), recovery id u8 |
/// | 3 BIP340 | message (32), aux random (32) | signature (64) |
/// | 4 ECDH | peer public key (32 x-only, 33 or 65 SEC1) | x of the shared point (32) |
pub struct WalletOp;

impl WalletOp {
    /// Most steps of a path asked for.
    pub const MAX_DEPTH: usize = 10;
    pub const PUBLIC: u8 = 1;
    pub const SIGN_ECDSA: u8 = 2;
    pub const SIGN_SCHNORR: u8 = 3;
    pub const ECDH: u8 = 4;
    pub const INPUT: usize = 8 + 4 * Self::MAX_DEPTH;
    pub const MAX_INPUT: usize = 65;
    pub const OUTPUT: usize = Self::INPUT + Self::MAX_INPUT;
    pub const MAX_OUTPUT: usize = 97;
    pub const LEN: usize = Self::OUTPUT + Self::MAX_OUTPUT;

    /// `path`: indexes with the hardened bit where hardened, at most [`Self::MAX_DEPTH`] (more
    /// are cut off); `input` at most [`Self::MAX_INPUT`] bytes (more are cut off).
    pub fn request(page: &mut [u8], curve: u8, op: u8, path: &[u32], input: &[u8]) {
        page[..Self::LEN].fill(0);
        page[0..4].copy_from_slice(&(KeyResult::NoAnswer as u32).to_le_bytes());
        page[4] = curve;
        page[5] = path.len().min(Self::MAX_DEPTH) as u8;
        page[6] = op;
        let n = input.len().min(Self::MAX_INPUT);
        page[7] = n as u8;
        for (i, ix) in path.iter().take(Self::MAX_DEPTH).enumerate() {
            page[8 + 4 * i..12 + 4 * i].copy_from_slice(&ix.to_le_bytes());
        }
        page[Self::INPUT..Self::INPUT + n].copy_from_slice(&input[..n]);
    }

    /// (curve, op, path as sent, depth, input); `None` for a depth or input length too large.
    pub fn parse(page: &[u8]) -> Option<(u8, u8, [u32; Self::MAX_DEPTH], usize, &[u8])> {
        let (depth, n) = (page[5] as usize, page[7] as usize);
        if depth > Self::MAX_DEPTH || n > Self::MAX_INPUT {
            return None;
        }
        let mut path = [0u32; Self::MAX_DEPTH];
        for (i, ix) in path.iter_mut().enumerate().take(depth) {
            *ix = u32::from_le_bytes(page[8 + 4 * i..12 + 4 * i].try_into().unwrap());
        }
        Some((page[4], page[6], path, depth, &page[Self::INPUT..Self::INPUT + n]))
    }

    /// Writes the result and `out` (at most [`Self::MAX_OUTPUT`] bytes); clears the input.
    pub fn answer(page: &mut [u8], result: KeyResult, out: &[u8]) {
        page[0..4].copy_from_slice(&(result as u32).to_le_bytes());
        page[Self::INPUT..Self::LEN].fill(0);
        let n = out.len().min(Self::MAX_OUTPUT);
        page[Self::OUTPUT..Self::OUTPUT + n].copy_from_slice(&out[..n]);
    }

    pub fn result(page: &[u8]) -> (KeyResult, [u8; Self::MAX_OUTPUT]) {
        (
            KeyResult::from_u32(u32::from_le_bytes(page[0..4].try_into().unwrap())),
            page[Self::OUTPUT..Self::LEN].try_into().unwrap(),
        )
    }
}

/// Largest secret `TiffinSeal` takes.
pub const MAX_SEAL_PLAINTEXT: usize = 256;
/// A sealed blob: version byte 1, nonce (12), ciphertext, tag (16).
pub const SEAL_OVERHEAD: usize = 1 + 12 + 16;

/// `TiffinSeal` / `TiffinUnseal` page (Tiffin docs/app-identity.md): an app's secrets, encrypted
/// under a key the key service derives for the app's identity and a purpose. Little-endian:
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 4 | result (`KeyResult`) |
/// | 4 | 4 | purpose length |
/// | 8 | 32 | purpose |
/// | 40 | 4 | data length |
/// | 44 | up to 285 | data: plaintext in / sealed blob out (seal), or the reverse (unseal) |
pub struct SealOp;

impl SealOp {
    pub const DATA: usize = 44;
    pub const LEN: usize = Self::DATA + MAX_SEAL_PLAINTEXT + SEAL_OVERHEAD;

    pub fn request(page: &mut [u8], purpose: &[u8], data: &[u8]) {
        page[..Self::LEN].fill(0);
        page[0..4].copy_from_slice(&(KeyResult::NoAnswer as u32).to_le_bytes());
        let n = purpose.len().min(MAX_PURPOSE);
        page[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        page[8..8 + n].copy_from_slice(&purpose[..n]);
        let d = data.len().min(Self::LEN - Self::DATA);
        page[40..44].copy_from_slice(&(d as u32).to_le_bytes());
        page[Self::DATA..Self::DATA + d].copy_from_slice(&data[..d]);
    }

    /// (purpose, data) as the server sees them; `None` if malformed.
    pub fn parse(page: &[u8]) -> Option<(&[u8], &[u8])> {
        if page.len() < Self::LEN {
            return None;
        }
        let n = u32::from_le_bytes(page[4..8].try_into().unwrap()) as usize;
        let d = u32::from_le_bytes(page[40..44].try_into().unwrap()) as usize;
        if n > MAX_PURPOSE || !valid_purpose(&page[8..8 + n]) || d > Self::LEN - Self::DATA {
            return None;
        }
        Some((&page[8..8 + n], &page[Self::DATA..Self::DATA + d]))
    }

    pub fn answer(page: &mut [u8], result: KeyResult, data: &[u8]) {
        page[0..4].copy_from_slice(&(result as u32).to_le_bytes());
        let d = data.len().min(Self::LEN - Self::DATA);
        page[40..44].copy_from_slice(&(d as u32).to_le_bytes());
        page[Self::DATA..Self::LEN].fill(0);
        page[Self::DATA..Self::DATA + d].copy_from_slice(&data[..d]);
    }

    pub fn result(page: &[u8]) -> (KeyResult, &[u8]) {
        let r = KeyResult::from_u32(u32::from_le_bytes(page[0..4].try_into().unwrap()));
        let d = (u32::from_le_bytes(page[40..44].try_into().unwrap()) as usize).min(Self::LEN - Self::DATA);
        (r, &page[Self::DATA..Self::DATA + d])
    }
}

/// Parses the loader's `TIFFIN_APPS` table: per detached app in image order, hex of
/// `pid code_hash[64]`. Returns `None` if the value is malformed.
pub fn parse_table(hex: &str) -> Option<Vec<(u8, [u8; 64])>> {
    let h = hex.as_bytes();
    if h.len() % 130 != 0 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = Vec::new();
    for rec in h.chunks_exact(130) {
        let mut bin = [0u8; 65];
        for (i, pair) in rec.chunks_exact(2).enumerate() {
            bin[i] = nib(pair[0])? << 4 | nib(pair[1])?;
        }
        let mut hash = [0u8; 64];
        hash.copy_from_slice(&bin[1..]);
        out.push((bin[0], hash));
    }
    Some(out)
}

impl Identity {
    /// An identity record for a verified manifest.
    pub fn new(
        status: u8,
        app_version: u32,
        permissions: u32,
        identity: [u8; ID_LEN],
        code_hash: [u8; 64],
        dev_pubkey: [u8; 32],
        app_id: &[u8],
    ) -> Self {
        let mut id = Identity::unknown();
        id.status = status;
        id.app_version = app_version;
        id.permissions = permissions;
        id.identity = identity;
        id.code_hash = code_hash;
        id.dev_pubkey = dev_pubkey;
        let n = app_id.len().min(MAX_APP_ID);
        id.app_id_len = n as u8;
        id.app_id[..n].copy_from_slice(&app_id[..n]);
        id
    }
}

/// `TiffinListApps` page: u32le count, then per app `pid u8`, `runtime u8` (1: loaded at runtime
/// by the app manager, docs/hot-install.md), 2 zero bytes, and its `Identity` layout. Boot apps
/// first, in image order. Public: the bundle and the manager's log hold the same facts.
pub const APP_ENTRY_LEN: usize = 4 + IDENTITY_LEN;
pub const MAX_LISTED_APPS: usize = 16;

pub fn write_app_table(page: &mut [u8], apps: &[(u8, Identity)], runtime: &[u8]) {
    let n = apps.len().min(MAX_LISTED_APPS).min((page.len() - 4) / APP_ENTRY_LEN);
    page[..4].copy_from_slice(&(n as u32).to_le_bytes());
    for (i, (pid, id)) in apps.iter().take(n).enumerate() {
        let e = &mut page[4 + i * APP_ENTRY_LEN..4 + (i + 1) * APP_ENTRY_LEN];
        e[..4].copy_from_slice(&[*pid, runtime.contains(pid) as u8, 0, 0]);
        id.write(&mut e[4..]);
    }
}

/// The app table with each entry's runtime flag.
pub fn read_app_table_ex(page: &[u8]) -> Option<Vec<(u8, Identity, bool)>> {
    let n = u32::from_le_bytes(page.get(..4)?.try_into().ok()?) as usize;
    if n > MAX_LISTED_APPS || 4 + n * APP_ENTRY_LEN > page.len() {
        return None;
    }
    (0..n)
        .map(|i| {
            let e = &page[4 + i * APP_ENTRY_LEN..4 + (i + 1) * APP_ENTRY_LEN];
            Identity::read(&e[4..]).map(|id| (e[0], id, e[1] == 1))
        })
        .collect()
}

/// Results of `TiffinRegisterApp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RegisterResult {
    Ok = 0,
    /// Bad signature, code hash mismatch, malformed manifest.
    BadManifest = 1,
    /// Not allowed: a boot PID, system permissions, or the identity is already running.
    Refused = 2,
    BadInput = 3,
    /// A wallet path of the manifest overlaps one of another app, running or installed.
    WalletTaken = 4,
    NoAnswer = 0xffff_ffff,
}

impl RegisterResult {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::BadManifest,
            2 => Self::Refused,
            3 => Self::BadInput,
            4 => Self::WalletTaken,
            _ => Self::NoAnswer,
        }
    }
}

/// `TiffinRegisterApp` page (services only: the app manager, docs/hot-install.md). Little-endian:
/// result u32 | pid u32 | code hash [64] (computed by the manager over what it mapped) |
/// manifest [`MAX_MANIFEST`] | out: `Identity` layout.
pub struct RegisterOp;

impl RegisterOp {
    pub const CODE_HASH: usize = 8;
    pub const MANIFEST: usize = 72;
    pub const IDENTITY: usize = Self::MANIFEST + MAX_MANIFEST;
    pub const LEN: usize = Self::IDENTITY + IDENTITY_LEN;

    pub fn request(page: &mut [u8], pid: u8, code_hash: &[u8; 64], manifest: &[u8]) {
        page[..Self::LEN].fill(0);
        page[0..4].copy_from_slice(&(RegisterResult::NoAnswer as u32).to_le_bytes());
        page[4..8].copy_from_slice(&(pid as u32).to_le_bytes());
        page[Self::CODE_HASH..Self::MANIFEST].copy_from_slice(code_hash);
        let n = manifest.len().min(MAX_MANIFEST);
        page[Self::MANIFEST..Self::MANIFEST + n].copy_from_slice(&manifest[..n]);
    }

    /// (pid, code hash, manifest bytes).
    pub fn parse(page: &[u8]) -> Option<(u8, [u8; 64], &[u8])> {
        if page.len() < Self::LEN {
            return None;
        }
        let pid = u32::from_le_bytes(page[4..8].try_into().unwrap());
        let pid = u8::try_from(pid).ok()?;
        Some((pid, page[Self::CODE_HASH..Self::MANIFEST].try_into().unwrap(), &page[Self::MANIFEST..Self::IDENTITY]))
    }

    pub fn answer(page: &mut [u8], r: RegisterResult, id: Option<&Identity>) {
        page[0..4].copy_from_slice(&(r as u32).to_le_bytes());
        match id {
            Some(id) => id.write(&mut page[Self::IDENTITY..]),
            None => page[Self::IDENTITY..Self::LEN].fill(0),
        }
    }

    pub fn result(page: &[u8]) -> (RegisterResult, Option<Identity>) {
        let r = RegisterResult::from_u32(u32::from_le_bytes(page[0..4].try_into().unwrap()));
        (r, if r == RegisterResult::Ok { Identity::read(&page[Self::IDENTITY..]) } else { None })
    }
}

pub fn read_app_table(page: &[u8]) -> Option<Vec<(u8, Identity)>> {
    let n = u32::from_le_bytes(page.get(..4)?.try_into().ok()?) as usize;
    if n > MAX_LISTED_APPS || 4 + n * APP_ENTRY_LEN > page.len() {
        return None;
    }
    (0..n)
        .map(|i| {
            let e = &page[4 + i * APP_ENTRY_LEN..4 + (i + 1) * APP_ENTRY_LEN];
            Identity::read(&e[4..]).map(|id| (e[0], id))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_message_layout() {
        let m = owner_message(7, &[1; 32], &[2; 64]);
        let d = OWNER_DOMAIN.len();
        assert_eq!(&m[..d], OWNER_DOMAIN);
        assert_eq!((m[d], &m[d + 1..d + 33], &m[d + 33..]), (7, &[1u8; 32][..], &[2u8; 64][..]));
    }

    #[test]
    fn parses_loader_table() {
        let mut hex = String::new();
        for (pid, b) in [(8u8, 0x11u8), (9, 0x22)] {
            hex += &format!("{:02x}", pid);
            hex += &format!("{:02x}", b).repeat(64);
        }
        let t = parse_table(&hex).unwrap();
        assert_eq!(t, vec![(8, [0x11; 64]), (9, [0x22; 64])]);
        assert!(parse_table(&hex[..hex.len() - 2]).is_none());
        assert!(parse_table(&"z".repeat(130)).is_none());
        assert_eq!(parse_table("").unwrap(), vec![]);
    }

    #[test]
    fn key_op_page() {
        let mut page = [0xeeu8; 4096];
        KeyOp::request(&mut page, b"age", &[7; 32]);
        assert_eq!(KeyOp::result(&page).0, KeyResult::NoAnswer);
        let (p, input) = KeyOp::parse(&page).unwrap();
        assert_eq!((p, input), (&b"age"[..], [7; 32]));
        KeyOp::answer(&mut page, KeyResult::Ok, &[9; 32]);
        assert_eq!(KeyOp::result(&page), (KeyResult::Ok, [9; 32]));
        KeyOp::request(&mut page, b"Bad Purpose", &[0; 32]);
        assert!(KeyOp::parse(&page).is_none());
        KeyOp::request(&mut page, b"", &[0; 32]);
        assert!(KeyOp::parse(&page).is_none());
        assert!(SEED_APP_KEYS.iter().all(|k| RESERVED_APP_KEYS.contains(k)));
        assert!(SEED_APP_KEYS.iter().all(|k| !OWNER_APP_KEYS.contains(k) && *k != setup::ORIGIN_APP_KEY));
        let all: Vec<usize> =
            [&SEED_APP_KEYS[..], &OWNER_APP_KEYS[..], &OWNER_NAME_APP_KEYS[..], &[setup::ORIGIN_APP_KEY]].concat();
        assert!(all.iter().all(|k| RESERVED_APP_KEYS.contains(k)));
        assert!(all.iter().enumerate().all(|(i, k)| !all[i + 1..].contains(k)));
        assert!(RESERVED_APP_KEYS.contains(&setup::ORIGIN_APP_KEY));
    }

    #[test]
    fn backup_header() {
        let h = backup::header(&[7; 16], 64);
        assert_eq!(backup::parse(&h, 64 * backup::CHUNK), Some(([7; 16], 64)));
        assert_eq!(backup::parse(&h, 32 * backup::CHUNK), None);
        let mut bad = h;
        bad[0] = b'X';
        assert_eq!(backup::parse(&bad, 64 * backup::CHUNK), None);
        assert_eq!(backup::nonce(&[7; 16], 3), [7, 7, 7, 7, 7, 7, 7, 7, 3, 0, 0, 0]);
        assert_eq!(&backup::aad(&h, 258)[backup::HEADER_LEN..], &[2, 1]);
        for r in [StoreResult::NoMaster, StoreResult::WrongDevice, StoreResult::WrongPhrase] {
            assert_eq!(StoreResult::from_u32(r as u32), r);
        }
    }

    #[test]
    fn identity_page_round_trip() {
        let id = Identity::new(STATUS_VERIFIED, 1, 1, [0xaa; 32], [0xbb; 64], [0xcc; 32], b"io.github.0xakuti.tiffin.probe");
        let mut page = [0u8; 4096];
        id.write(&mut page);
        let back = Identity::read(&page).unwrap();
        assert!(back == id && back.app_id() == "io.github.0xakuti.tiffin.probe" && back.verified());
        assert_eq!(back.dev_pubkey, [0xcc; 32]);
    }

    #[test]
    fn seal_op_page() {
        let mut page = [0u8; 4096];
        SealOp::request(&mut page, b"totp", b"secret");
        assert_eq!(SealOp::parse(&page), Some((&b"totp"[..], &b"secret"[..])));
        SealOp::answer(&mut page, KeyResult::Ok, &[7; 40]);
        assert_eq!(SealOp::result(&page), (KeyResult::Ok, &[7u8; 40][..]));
        SealOp::request(&mut page, b"Bad", b"x");
        assert!(SealOp::parse(&page).is_none());
    }

    #[test]
    fn register_op_page() {
        let mut page = [0u8; 4096];
        RegisterOp::request(&mut page, 12, &[5; 64], &[6; MAX_MANIFEST]);
        let (pid, h, m) = RegisterOp::parse(&page).unwrap();
        assert_eq!((pid, h, m), (12, [5; 64], &[6u8; MAX_MANIFEST][..]));
        let id = Identity::new(STATUS_VERIFIED, 1, 3, [1; 32], [5; 64], [2; 32], b"io.github.0xakuti.tiffin.evil");
        RegisterOp::answer(&mut page, RegisterResult::Ok, Some(&id));
        assert_eq!(RegisterOp::result(&page), (RegisterResult::Ok, Some(id)));
        RegisterOp::answer(&mut page, RegisterResult::Refused, None);
        assert_eq!(RegisterOp::result(&page).0, RegisterResult::Refused);
    }

    #[test]
    fn wallet_op_page() {
        const H: u32 = 0x8000_0000;
        let mut page = [0u8; 4096];
        WalletOp::request(&mut page, 1, WalletOp::PUBLIC, &[84 | H, H, 5 | H], &[]);
        let (curve, op, path, depth, input) = WalletOp::parse(&page).unwrap();
        assert_eq!((curve, op, depth, input), (1, WalletOp::PUBLIC, 3, &[][..]));
        assert_eq!(path, [84 | H, H, 5 | H, 0, 0, 0, 0, 0, 0, 0]);
        let deep = [H | 44, H | 501, H, H, H, H, H, H, H, H];
        WalletOp::request(&mut page, 2, WalletOp::SIGN_ECDSA, &deep, &[7; 32]);
        let (_, op, path, depth, input) = WalletOp::parse(&page).unwrap();
        assert_eq!((op, path, depth, input), (WalletOp::SIGN_ECDSA, deep, 10, &[7u8; 32][..]));
        assert_eq!(&page[44..48], &H.to_le_bytes());
        page[5] = 11;
        assert_eq!(WalletOp::parse(&page), None);
        page[5] = 2;
        page[7] = WalletOp::MAX_INPUT as u8 + 1;
        assert_eq!(WalletOp::parse(&page), None);
        WalletOp::answer(&mut page, KeyResult::Ok, &[9; 64]);
        let (r, out) = WalletOp::result(&page);
        assert_eq!((r, &out[..64], &out[64..]), (KeyResult::Ok, &[9u8; 64][..], &[0u8; 33][..]));
        // the input is gone with the answer
        assert!(page[WalletOp::INPUT..WalletOp::OUTPUT].iter().all(|&b| b == 0));
    }

    #[test]
    fn app_table_round_trip() {
        let a = Identity::new(STATUS_VERIFIED, 2, 3, [1; 32], [2; 64], [3; 32], b"io.github.0xakuti.tiffin.age");
        let b = Identity::new(STATUS_NO_MANIFEST, 0, 0, [0; 32], [4; 64], [0; 32], b"");
        let mut page = [0u8; 4096];
        write_app_table(&mut page, &[(8, a.clone()), (9, b.clone())], &[9]);
        assert_eq!(read_app_table(&page).unwrap(), vec![(8, a.clone()), (9, b.clone())]);
        assert_eq!(read_app_table_ex(&page).unwrap(), vec![(8, a, false), (9, b, true)]);
        page[..4].copy_from_slice(&100u32.to_le_bytes());
        assert!(read_app_table(&page).is_none());
    }
}

// ---- Tiffin app store (Tiffin docs/app-store.md) ----

/// App-key indexes (inside `RESERVED_APP_KEYS`) of the paired computers' ed25519 public keys:
/// the owners, any of whom may change the store and sign setup, reset, backup and restore.
pub const OWNER_APP_KEYS: [usize; MAX_OWNERS] = [1501, 1503, 1504, 1505];
pub const MAX_OWNERS: usize = 4;
/// App-key indexes of the paired computers' names, by the same place as `OWNER_APP_KEYS`: UTF-8,
/// zero-padded to `OWNER_NAME_LEN` (all zero: no name).
pub const OWNER_NAME_APP_KEYS: [usize; MAX_OWNERS] = [1507, 1508, 1509, 1510];
pub const OWNER_NAME_LEN: usize = 32;
/// Largest chunk per `TiffinStore` write or read.
pub const STORE_CHUNK: usize = 3072;
/// The store (format 3, Tiffin `docs/app-store.md`): a directory page, then entries of whole
/// pages, each a header page and then the runtime image and its host part, in up to seven runs
/// of pages. The image starts `pad` bytes into its first page so that its read-only pages can be
/// mapped into the app straight from RRAM (`tiffin_manifest::store_pad`).
///
/// Directory: "TFSD", version u32 (2), 24 zero bytes, then `MAX_STORED_APPS` entries of
/// `STORE_DIR_ENTRY` bytes: "TFSE", then up to seven runs (first page u16, counted from the
/// directory; pages u16), in the order of the entry's pages, a zero run ending them early. An
/// entry is cleared to remove the app.
pub const STORE_DIR_MAGIC: &[u8; 4] = b"TFSD";
pub const STORE_ENTRY_MAGIC: &[u8; 4] = b"TFSE";
pub const STORE_DIR_ENTRY: usize = 32;
/// Most apps the store keeps (the `LIST` page holds this many entries).
pub const MAX_STORED_APPS: usize = 16;
/// Entry header: "TFNS", format u32 (`STORE_FORMAT`), image length u32, host part length u32,
/// SHA-512(manifest || image || host part), manifest [`MAX_MANIFEST`], pad u32.
/// The image follows at `STORE_IMAGE_OFFSET + pad`, then the host part: the app's signed
/// description for computers (Tiffin `docs/app-commands.md`), opaque here.
pub const STORE_MAGIC: &[u8; 4] = b"TFNS";
/// 6: manifests in format 3 (wallet paths on a curve, 464 bytes).
pub const STORE_FORMAT: u32 = 7;
pub const STORE_HEADER_LEN: usize = 4 + 4 + 4 + 4 + 64 + MAX_MANIFEST + 4;
pub const STORE_IMAGE_OFFSET: usize = 4096;
/// Largest host part.
pub const MAX_HOST_PART: usize = 8192;

/// What the owner signs (ed25519) for a store change: domain, op, the device's single-use
/// challenge, and a hash of what the op is about.
pub const OWNER_DOMAIN: &[u8] = b"tiffin.owner.v1\0";
pub const OWNER_OP_PERSIST: u8 = 1; // hash = SHA-512(manifest || image)
pub const OWNER_OP_REMOVE: u8 = 2; // hash = SHA-512(identity)
pub const OWNER_OP_SETUP: u8 = 3; // hash = SHA-512 of setup::signed_parts
pub const OWNER_OP_RESET: u8 = 4; // hash = SHA-512(RESET_DOMAIN)
pub const RESET_DOMAIN: &[u8] = b"tiffin.reset.v1";
pub const OWNER_OP_BACKUP: u8 = 5; // hash = SHA-512(backup::DOMAIN)
pub const OWNER_OP_RESTORE: u8 = 6; // hash = SHA-512 of the backup file (header and chunks)
pub const OWNER_OP_UNPAIR: u8 = 7; // hash = SHA-512(the key unpaired)
pub const OWNER_OP_RENAME: u8 = 8; // hash = SHA-512(key || name [32])
pub const OWNER_OP_WIPE_DATA: u8 = 9; // hash = SHA-512(identity)
pub const OWNER_OP_BOOT: u8 = 10; // hash = SHA-512(BOOT_DOMAIN || mode)
pub const BOOT_DOMAIN: &[u8] = b"tiffin.boot.v1";
pub const OWNER_OP_VERIFY_PHRASE: u8 = 11; // hash = SHA-512 of setup::signed_parts
pub const OWNER_OP_LOG: u8 = 12; // hash = SHA-512(LOG_DOMAIN || from u32le)
pub const LOG_DOMAIN: &[u8] = b"tiffin.log.v1";

pub fn owner_message(op: u8, challenge: &[u8; 32], hash: &[u8; 64]) -> [u8; OWNER_MESSAGE_LEN] {
    const D: usize = OWNER_DOMAIN.len();
    let mut m = [0u8; OWNER_MESSAGE_LEN];
    m[..D].copy_from_slice(OWNER_DOMAIN);
    m[D] = op;
    m[D + 1..D + 33].copy_from_slice(challenge);
    m[D + 33..].copy_from_slice(hash);
    m
}

/// Length of [`owner_message`]: domain, op, challenge, hash.
pub const OWNER_MESSAGE_LEN: usize = OWNER_DOMAIN.len() + 1 + 32 + 64;

/// `TiffinStore` sub-operations (byte 4 of the page). Services only (the app manager).
pub mod store_op {
    /// out: challenge[32] at 8 (single use; the next one replaces it)
    pub const CHALLENGE: u8 = 1;
    /// out: paired computers u8 at 8, their public keys [32] each from 12, then their names
    /// ([`OWNER_NAME_LEN`] each, in the same order) from `OWNER_NAMES_AT`
    pub const OWNER: u8 = 2;
    pub const OWNER_NAMES_AT: usize = 12 + 32 * super::MAX_OWNERS;
    /// in: public key [32] at 8, name [`OWNER_NAME_LEN`] at 40 (zeros: none). Pairs a computer;
    /// the caller (the app manager) saw a touch in the pairing window. A key already paired is Ok
    /// (its name is left); a full list is `NoSlot`.
    pub const PAIR: u8 = 3;
    /// in: manifest [`MAX_MANIFEST`] at 8, image length u32 at `BEGIN_IMAGE`, host
    /// part length u32 after it, SHA-512(manifest || image || host part) [64] at `BEGIN_HASH`,
    /// owner signature [64] at `BEGIN_SIG`, pad u32 at `BEGIN_PAD` (where the image starts in
    /// its page, below 4096).
    pub const BEGIN: u8 = 4;
    pub const BEGIN_IMAGE: usize = 8 + super::MAX_MANIFEST;
    pub const BEGIN_HASH: usize = BEGIN_IMAGE + 8;
    pub const BEGIN_SIG: usize = BEGIN_HASH + 64;
    pub const BEGIN_PAD: usize = BEGIN_SIG + 64;
    /// in: offset u32 at 8, length u32 at 12, data at 16 (at most STORE_CHUNK)
    pub const WRITE: u8 = 5;
    pub const COMMIT: u8 = 6;
    /// in: identity [32] at 8, owner signature [64] at 40
    pub const REMOVE: u8 = 7;
    /// in: first slot u32 at 8. out: count u32 at 8 (slots from the first, at most
    /// `LIST_PER_PAGE`), then per directory entry (`STORE_LIST_ENTRY` bytes from 12): valid u8,
    /// 3 zero, image length u32, host part length u32, manifest [`MAX_MANIFEST`]
    pub const LIST: u8 = 8;
    pub const LIST_PER_PAGE: usize = (4096 - 12) / super::STORE_LIST_ENTRY;
    /// in: slot u8 at 8, offset u32 at 12 (into image || host part). out: length u32 at 16, data at 20
    pub const READ: u8 = 9;
    /// Device setup (Tiffin docs/recovery.md, module `setup` below).
    /// out: origin u8 at 8 (`setup::origin`)
    pub const SETUP_STATUS: u8 = 10;
    /// out: challenge [32] at 8, the device's one-time X25519 key [32] at 40. Single use; the next
    /// one replaces it and drops a generated phrase that wasn't confirmed.
    pub const SETUP_START: u8 = 11;
    /// in: `setup::request` layout. out (generate): entropy length u8 at 8, sealed entropy at 12.
    /// Verify answers `Ok` if the phrase is the device's, `WrongPhrase` if not; nothing changes.
    /// The caller (the app manager) has seen a touch.
    pub const SETUP: u8 = 12;
    /// in: proof [32] at 8 (`setup::CONFIRM_INFO`): stores the master made from the phrase that
    /// `SETUP` generated.
    pub const SETUP_CONFIRM: u8 = 13;
    /// in: owner signature [64] at 8 over `OWNER_OP_RESET`. Erases the master and all app data.
    /// The caller has seen a touch.
    pub const RESET: u8 = 14;
    /// App data backup (module `backup`). The owner signs with the `SETUP_START` challenge.
    /// in: owner signature [64] at 8 over `OWNER_OP_BACKUP`. out: header [HEADER_LEN] at 8. Seals
    /// a snapshot of all app data for `BACKUP_READ`.
    pub const BACKUP_BEGIN: u8 = 15;
    /// in: chunk index u16 at 8. out: sealed chunk [SEALED_CHUNK] at 12.
    pub const BACKUP_READ: u8 = 16;
    /// in: header [HEADER_LEN] at 8.
    pub const RESTORE_BEGIN: u8 = 17;
    /// in: chunk index u16 at 8 (in order), sealed chunk [SEALED_CHUNK] at 10.
    pub const RESTORE_WRITE: u8 = 18;
    /// in: owner signature [64] at 8 over `OWNER_OP_RESTORE`. Replaces all app data with the
    /// backup's. The caller has seen a touch.
    pub const RESTORE_COMMIT: u8 = 19;
    /// in: public key [32] at 8, owner signature [64] at 40 over `OWNER_OP_UNPAIR`. Unpairs a
    /// computer (any paired computer may unpair any, itself included).
    pub const UNPAIR: u8 = 20;
    /// in: slot u8 at 8, pid u8 at 9, first page copied into RAM u32 at 12 (as the app manager
    /// computed it, `tiffin_manifest::stored_pages`). The app manager created process `pid` for
    /// the stored app; this checks the stored image (code hash, developer signature, as
    /// `TiffinRegisterApp`), registers the identity and maps the app's read-only pages below that
    /// page into the process from RRAM. The entry stays in place until `pid` is unregistered.
    /// out: `Identity` layout at 16.
    pub const START: u8 = 21;
    /// in: public key [32] at 8, name [`OWNER_NAME_LEN`] at 40, owner signature [64] at 72 over
    /// `OWNER_OP_RENAME`. Names a paired computer.
    pub const RENAME: u8 = 22;
    /// in: identity [32] at 8, owner signature [64] at 40 over `OWNER_OP_WIPE_DATA`. Deletes
    /// every app data record of that identity; `Refused` while an app with it runs.
    pub const WIPE_DATA: u8 = 23;
    /// out: RRAM the store has u32 at 8 and uses u32 at 12 (bytes), app data slots u32 at 16,
    /// used u32 at 20, slot length u32 at 24; stored apps u8 at 28, then per app from 32:
    /// identity [32], bytes u32 (`USAGE_APP` each); owners of app data u8 at 29, then from
    /// `USAGE_DATA_AT`: identity [32], slots u32 (`USAGE_DATA` each).
    pub const USAGE: u8 = 24;
    pub const USAGE_APP: usize = 36;
    pub const USAGE_DATA: usize = 36;
    pub const USAGE_DATA_AT: usize = 32 + super::MAX_STORED_APPS * USAGE_APP;
    /// boot1's wait (the `BootWaitCoding` one-way counter: odd waits in boot1 at every start,
    /// even boots straight on). in: mode u8 at 8 (`BOOT_*`), owner signature [64] at 12 over
    /// `OWNER_OP_BOOT` for a change. out: whether boot1 waits u8 at 8. The caller (the app
    /// manager) saw a hold of PB1 for a change.
    pub const BOOT: u8 = 25;
    pub const BOOT_NO_WAIT: u8 = 0;
    pub const BOOT_WAIT: u8 = 1;
    /// boot1 waits, for a restart into it that the app manager makes next (signed as itself)
    pub const BOOT_RESTART: u8 = 2;
    pub const BOOT_CHECK: u8 = 3;
    /// Checks a paired computer's request to read the diagnostics log from a point on. in: from
    /// u32 at 8, owner signature [64] at 12 over `OWNER_OP_LOG`. The app manager keeps the log.
    pub const LOG: u8 = 26;
    /// The USB declarations of verified stored apps for the next enumeration (`usb::write_declared`).
    pub const USB: u8 = 27;
}

/// App data backup: the whole app data region, sealed in chunks under a key only a device with
/// the same master can derive (Tiffin docs/recovery.md). File = header || sealed chunks.
pub mod backup {
    pub const DOMAIN: &[u8] = b"tiffin.backup.v1";
    pub const MAGIC: &[u8; 4] = b"TFNB";
    pub const VERSION: u16 = 1;
    /// magic, version u16, chunk count u16, chunk length u16, zero u16, backup id [16]
    pub const HEADER_LEN: usize = 28;
    pub const CHUNK: usize = 1024;
    pub const SEALED_CHUNK: usize = CHUNK + 16;

    pub fn header(id: &[u8; 16], count: usize) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(MAGIC);
        h[4..6].copy_from_slice(&VERSION.to_le_bytes());
        h[6..8].copy_from_slice(&(count as u16).to_le_bytes());
        h[8..10].copy_from_slice(&(CHUNK as u16).to_le_bytes());
        h[12..28].copy_from_slice(id);
        h
    }

    /// (id, chunk count) of a header this version reads, for a region of `region_len` bytes.
    pub fn parse(h: &[u8], region_len: usize) -> Option<([u8; 16], usize)> {
        let u16_at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]) as usize;
        let ok = h.len() >= HEADER_LEN
            && &h[..4] == MAGIC
            && u16_at(4) == VERSION as usize
            && u16_at(6) * CHUNK == region_len
            && u16_at(8) == CHUNK
            && u16_at(10) == 0;
        ok.then(|| (h[12..28].try_into().unwrap(), u16_at(6)))
    }

    /// AES-256-GCM-SIV nonce of chunk `i`: id[..8] || i (u32 le).
    pub fn nonce(id: &[u8; 16], i: usize) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&id[..8]);
        n[8..].copy_from_slice(&(i as u32).to_le_bytes());
        n
    }

    /// Associated data of chunk `i`: the header and the index, so chunks can't be moved, mixed
    /// between backups, or dropped (the count is in the header).
    pub fn aad(header: &[u8; HEADER_LEN], i: usize) -> [u8; HEADER_LEN + 2] {
        let mut a = [0u8; HEADER_LEN + 2];
        a[..HEADER_LEN].copy_from_slice(header);
        a[HEADER_LEN..].copy_from_slice(&(i as u16).to_le_bytes());
        a
    }
}

/// Device setup: the master secret comes from a BIP39 phrase the board makes (shown once) or the
/// owner brings, or from random bytes never shown (Tiffin docs/recovery.md). The words are turned
/// into entropy on the host; the board keeps only the phrase's BIP39 seed, so they can't be read back.
pub mod setup {
    /// App-key index (inside `RESERVED_APP_KEYS`) recording how the master was made:
    /// `MAGIC`, origin u8, zeros.
    pub const ORIGIN_APP_KEY: usize = 1502;
    pub const MAGIC: &[u8; 4] = b"TFSU";

    pub mod origin {
        /// No master: key operations answer `NotReady` until setup.
        pub const NONE: u8 = 0;
        /// Made by the board; the words were shown once and confirmed.
        pub const GENERATED: u8 = 2;
        /// From words the owner brought.
        pub const IMPORTED: u8 = 3;
        // 4 was "no words" (a random master); every device has a phrase now
    }

    pub mod mode {
        pub const GENERATE: u8 = 1;
        pub const IMPORT: u8 = 2;
        /// Checks a phrase against the device's seed (owner op `OWNER_OP_VERIFY_PHRASE`).
        pub const VERIFY: u8 = 3;
    }

    /// Whether a mode sends the owner's words (sealed) to the device.
    pub fn sends_phrase(m: u8) -> bool { m == mode::IMPORT || m == mode::VERIFY }

    /// `SETUP` request: mode u8 at 8, entropy length u8 at 9, host one-time X25519 key [32] at 12,
    /// sealed entropy [len + 16] at 44 (import and verify; zeros otherwise), owner signature [64] at 92.
    pub mod request {
        pub const MODE: usize = 8;
        pub const LEN: usize = 9;
        pub const HOST_KEY: usize = 12;
        pub const SEALED: usize = 44;
        pub const SEALED_MAX: usize = 32 + 16;
        pub const SIGNATURE: usize = 92;
        pub const END: usize = 156;
    }

    /// BIP39 entropy lengths: 12, 15, 18, 21 or 24 words.
    pub fn entropy_len_ok(n: usize) -> bool { (16..=32).contains(&n) && n % 4 == 0 }

    /// HKDF salt for the session key: `HKDF-SHA256(ikm = X25519(device, host), salt = SESSION_SALT,
    /// info = device key || host key)`, 32 bytes, AES-256-GCM-SIV.
    pub const SESSION_SALT: &[u8] = b"tiffin.setup.v1";
    /// AES-GCM-SIV nonces: host to device (import), device to host (generate).
    pub const NONCE_TO_DEVICE: [u8; 12] = [0; 12];
    pub const NONCE_TO_HOST: [u8; 12] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    /// Confirm proof: `HKDF-SHA256(ikm = entropy, salt = session key, info = CONFIRM_INFO)`, 32 bytes.
    pub const CONFIRM_INFO: &[u8] = b"tiffin.setup.confirm";
    /// The master of Tiffin's own keys: `HKDF-SHA256(ikm = BIP39 seed, salt = MASTER_SALT,
    /// info = "")`, 32 bytes. The seed (`tiffin-wallet`, no passphrase) is what the device stores.
    pub const MASTER_SALT: &[u8] = b"tiffin.master.v2";
    /// What the owner signs for `SETUP` (op `OWNER_OP_SETUP`, or `OWNER_OP_VERIFY_PHRASE` for
    /// verify): SHA-512 of `mode || len || host key || device key || sealed[..len + 16 if sent]`.
    pub fn signed_parts<'a>(page: &'a [u8], device_key: &'a [u8; 32]) -> [&'a [u8]; 4] {
        let len = page[request::LEN] as usize;
        let sealed = if sends_phrase(page[request::MODE]) && entropy_len_ok(len) { len + 16 } else { 0 };
        [
            &page[request::MODE..request::MODE + 2],
            &page[request::HOST_KEY..request::HOST_KEY + 32],
            &device_key[..],
            &page[request::SEALED..request::SEALED + sealed],
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum StoreResult {
    Ok = 0,
    BadSignature = 1,
    NotEnrolled = 2,
    AlreadyEnrolled = 3,
    /// System permissions, or a manifest that doesn't verify.
    Refused = 4,
    /// An older version than the one stored.
    Rollback = 5,
    NoSlot = 6,
    BadInput = 7,
    /// No write session, or out of order.
    Sequence = 8,
    /// The image written is not the one the owner signed.
    HashMismatch = 9,
    WriteError = 10,
    NotFound = 11,
    /// Setup: the device already has a master (reset first).
    AlreadySetUp = 12,
    /// Setup: nothing to confirm, or the proof is wrong.
    NotConfirmed = 13,
    /// Backup: the device has no master (not set up).
    NoMaster = 14,
    /// Restore: a chunk doesn't open: the backup is from another device or setup, or damaged.
    WrongDevice = 15,
    /// Verify: the phrase is not the device's.
    WrongPhrase = 16,
    /// A wallet path of the manifest overlaps one of another app, running or installed.
    WalletTaken = 17,
    UsbTaken = 18,
    NoAnswer = 0xffff_ffff,
}

impl StoreResult {
    pub fn from_u32(v: u32) -> Self {
        use StoreResult::*;
        [
            Ok,
            BadSignature,
            NotEnrolled,
            AlreadyEnrolled,
            Refused,
            Rollback,
            NoSlot,
            BadInput,
            Sequence,
            HashMismatch,
            WriteError,
            NotFound,
            AlreadySetUp,
            NotConfirmed,
            NoMaster,
            WrongDevice,
            WrongPhrase,
            WalletTaken,
            UsbTaken,
        ]
            .into_iter()
            .find(|r| *r as u32 == v)
            .unwrap_or(NoAnswer)
    }
}

pub const STORE_LIST_ENTRY: usize = 12 + MAX_MANIFEST;

pub fn store_result(page: &[u8]) -> StoreResult { StoreResult::from_u32(u32::from_le_bytes(page[0..4].try_into().unwrap())) }

pub fn store_request(page: &mut [u8], op: u8) {
    let n = page.len().min(4096);
    page[..n].fill(0);
    page[0..4].copy_from_slice(&(StoreResult::NoAnswer as u32).to_le_bytes());
    page[4] = op;
}

pub fn store_answer(page: &mut [u8], r: StoreResult) { page[0..4].copy_from_slice(&(r as u32).to_le_bytes()); }
