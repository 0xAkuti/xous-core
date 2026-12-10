//! Tiffin app manifests: the format of the `TfnA` tag in a detached-app image, the message a
//! developer signs, the code hash and the app identity. Specification: Tiffin `docs/app-identity.md`.
//!
//! Shared by the loader (which verifies manifests at boot) and the host tools (which build
//! and sign them), so both compute exactly the same bytes. Signature checking is left to the
//! caller, because the loader and the host use different ed25519 crates.

#![no_std]

use digest::Digest;

/// Tag name in the detached-app image. Tag data: `u32le(index)` then the manifest bytes.
pub const TAG: [u8; 4] = *b"TfnA";
/// Size of a serialized format 2 manifest.
pub const LEN: usize = 240;
/// Size of a serialized format 3 manifest: format 2's bytes, then the wallet paths.
pub const LEN_WALLETS: usize = LEN + wallet::AREA;
/// Size of the longest manifest.
pub const MAX_LEN: usize = LEN_WALLETS;
/// Size of the tag data of a format 2 manifest: the app index, then the manifest.
pub const TAG_LEN: usize = 4 + LEN;
/// The manifest format: permissions are a u16 at offset 8, then the RAM the app may hold beyond
/// its image, in 4 KiB pages (u16, nonzero): heap, stacks and what it maps. Its code and data
/// are counted from the image (Tiffin `docs/ram.md`). Format 1 (the RAM covered the whole app)
/// is no longer accepted.
pub const FORMAT: u32 = 2;
/// Format 3: format 2, then the wallet paths the app may use ([`wallet`]), signed with the rest.
/// Only for apps that declare wallet paths; one without any is format 2.
pub const FORMAT_WALLETS: u32 = 3;
/// RAM page size for [`Manifest::ram_bytes`].
pub const RAM_PAGE: usize = 4096;
/// The least RAM an app may hold beyond its image: a page of stack and a page of heap.
pub const MIN_BEYOND: usize = 2 * RAM_PAGE;
/// Longest app id.
pub const MAX_APP_ID: usize = 64;
/// Size of an app identity.
pub const ID_LEN: usize = 32;

const MSG_DOMAIN: &[u8] = b"tiffin.app.v1\0";
/// Domain of the code hash. A runtime image (`"TFNI"` then entry, section table, data) after its
/// magic is exactly what follows this domain, so `code_hash = SHA-512(CODE_DOMAIN || image[4..])`.
pub const CODE_DOMAIN: &[u8] = b"tiffin.code.v1\0";
const ID_DOMAIN: &[u8] = b"tiffin.id.v1\0";
/// Longest signed message (`signed_message`).
pub const MAX_MESSAGE: usize = MSG_DOMAIN.len() + 16 + MAX_APP_ID + 32 + 64 + wallet::AREA;

/// Section flag (in the top byte of `size_and_flags`): the section has no bytes in the image.
pub const SECTION_NOCOPY: u32 = 1 << 25;

/// Permission bits requested in the manifest.
pub mod perm {
    /// The app has a key namespace in the key service.
    pub const KEYS: u32 = 1 << 0;
    /// The app may exchange frames with the host through the USB router.
    pub const USB_FRAMES: u32 = 1 << 1;
    /// The app may ask for a touch (user presence).
    pub const USER_PRESENCE: u32 = 1 << 2;
    /// The app is the device's FIDO security key: it gets the FIDO HID interface (browsers'
    /// WebAuthn traffic). Only one running app can hold it.
    pub const FIDO: u32 = 1 << 3;
    /// The app may keep small records on the device (`docs/app-data.md`), sealed for it.
    pub const STORAGE: u32 = 1 << 4;
    /// The app gets the Ledger-compatible HID interface (usage page 0xFFA0, APDUs in Ledger's
    /// HID framing), present only in firmware built with `ledger-compat`. One running app holds it.
    pub const LEDGER_HID: u32 = 1 << 5;
    /// The app gets the Ethereum branch (BIP44 coin 60, `m/44'/60'`) of the device's BIP39 seed,
    /// so its accounts are the ones other wallets make from the same recovery phrase.
    pub const WALLET_ETH: u32 = 1 << 6;
    /// The app gets the Nostr branch (BIP44 coin 1237, `m/44'/1237'`, NIP-06) of the device's
    /// BIP39 seed, so its Nostr key is the one other Nostr apps make from the same recovery phrase.
    pub const WALLET_NOSTR: u32 = 1 << 7;

    /// Wallet permissions and the BIP44 coin type each gives (`m/44'/coin'` only, as a Ledger app
    /// is limited to its coin's paths). Format 2 only: a format 3 manifest names its wallet
    /// paths ([`super::wallet`]) and has neither bit.
    pub const WALLETS: &[(u32, u32)] = &[(WALLET_ETH, 60), (WALLET_NOSTR, 1237)];

    // System permissions, for development tools like dabao-console. They replace trust by
    // position in the image; only the owner's bundle signature decides who gets them.
    /// Full use of the USB device: serial console hooks, CDC writes, keystrokes to the host.
    pub const HOST_CONSOLE: u32 = 1 << 8;
    /// Reset the chip.
    pub const RESET: u32 = 1 << 9;
    /// Raw keystore operations: app-key slots outside the Tiffin range, wrap/unwrap oracle,
    /// ephemeral key, flags, bootwait, counters.
    pub const KEYSTORE_ADMIN: u32 = 1 << 10;
    /// The BIO cores (the BIO service) and the I/O pins (the hardware service): what the touch
    /// pads and the PROG button run on, so only the firmware's own tools get it.
    pub const IO: u32 = 1 << 11;

    /// (name, bit) for tools that read and print permissions.
    pub const NAMES: &[(&str, u32)] = &[
        ("keys", KEYS),
        ("usb-frames", USB_FRAMES),
        ("user-presence", USER_PRESENCE),
        ("fido", FIDO),
        ("storage", STORAGE),
        ("ledger-hid", LEDGER_HID),
        ("wallet-eth", WALLET_ETH),
        ("wallet-nostr", WALLET_NOSTR),
        ("host-console", HOST_CONSOLE),
        ("reset", RESET),
        ("keystore-admin", KEYSTORE_ADMIN),
        ("io", IO),
    ];
}

/// Wallet paths (format 3): branches of the device's BIP39 seed the key service hands to the app
/// (Tiffin `docs/app-identity.md`, "Wallet paths"). Each is `m/purpose'/coin'` or
/// `m/purpose'/coin'/account'`, every step hardened, so the app holds a whole branch and nothing
/// above it: no path reaches another coin's keys, and no key the app holds, with any public key
/// that leaves the device, gives a parent's private key. Tiffin's own keys don't come from BIP32
/// paths at all.
pub mod wallet {
    /// Paths a manifest can name.
    pub const SLOTS: usize = 3;
    /// Bytes of one path: scheme u8, depth u8, 2 zero bytes, purpose u32, coin u32, account u32
    /// (zero at depth 2). Indexes without the hardened bit. An unused path is all zero.
    pub const SLOT_LEN: usize = 16;
    /// Bytes of a format 3 manifest's wallet paths.
    pub const AREA: usize = SLOTS * SLOT_LEN;
    /// BIP32 on secp256k1 (Bitcoin, Ethereum, Nostr, ...). The only scheme so far.
    pub const BIP32_SECP256K1: u8 = 1;
    /// Purposes a path may start with: BIP44, BIP48 (multisig), BIP49, BIP84, BIP86.
    pub const PURPOSES: &[u32] = &[44, 48, 49, 84, 86];
    /// The hardened bit of a BIP32 index.
    pub const HARDENED: u32 = 0x8000_0000;
}

/// A wallet path a manifest names (see [`wallet`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletPath {
    pub scheme: u8,
    pub purpose: u32,
    pub coin: u32,
    pub account: Option<u32>,
}

impl WalletPath {
    /// `m/purpose'/coin'` (`account` None) or `m/purpose'/coin'/account'` with BIP32 on secp256k1.
    pub fn new(purpose: u32, coin: u32, account: Option<u32>) -> Result<Self, Error> {
        let p = WalletPath { scheme: wallet::BIP32_SECP256K1, purpose, coin, account };
        if !p.valid() {
            return Err(Error::Wallet);
        }
        Ok(p)
    }

    fn valid(&self) -> bool {
        self.scheme == wallet::BIP32_SECP256K1
            && wallet::PURPOSES.contains(&self.purpose)
            && self.coin < wallet::HARDENED
            && self.account.map_or(true, |a| a < wallet::HARDENED)
    }

    /// The path's indexes (without the hardened bit) and how many there are.
    pub fn indexes(&self) -> ([u32; 3], usize) {
        match self.account {
            Some(a) => ([self.purpose, self.coin, a], 3),
            None => ([self.purpose, self.coin, 0], 2),
        }
    }

    /// True if `path` (indexes without the hardened bit) is this path or below it.
    pub fn covers(&self, path: &[u32]) -> bool {
        let (ix, n) = self.indexes();
        path.len() >= n && path[..n] == ix[..n]
    }

    /// Writes the path's [`wallet::SLOT_LEN`] bytes to the start of `b`.
    pub fn encode(&self, b: &mut [u8]) {
        b[..wallet::SLOT_LEN].fill(0);
        let (_, n) = self.indexes();
        b[0] = self.scheme;
        b[1] = n as u8;
        b[4..8].copy_from_slice(&self.purpose.to_le_bytes());
        b[8..12].copy_from_slice(&self.coin.to_le_bytes());
        b[12..16].copy_from_slice(&self.account.unwrap_or(0).to_le_bytes());
    }

    /// Reads a path from [`wallet::SLOT_LEN`] bytes; `None` for an unused one (all zero).
    pub fn decode(b: &[u8]) -> Result<Option<Self>, Error> {
        let b = b.get(..wallet::SLOT_LEN).ok_or(Error::Length)?;
        if b.iter().all(|&x| x == 0) {
            return Ok(None);
        }
        let account = match (b[1], u32_at(b, 12)) {
            (2, 0) => None,
            (3, a) => Some(a),
            _ => return Err(Error::Wallet),
        };
        let p = WalletPath { scheme: b[0], purpose: u32_at(b, 4), coin: u32_at(b, 8), account };
        if b[2] != 0 || b[3] != 0 || !p.valid() {
            return Err(Error::Wallet);
        }
        Ok(Some(p))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not `LEN` (or `TAG_LEN`) bytes.
    Length,
    /// `format` is not [`FORMAT`].
    Format,
    /// No RAM (or more than 65535 pages), or permissions that don't fit 16 bits.
    Ram,
    /// The app id is empty, too long, or uses characters outside `[a-z0-9.-]`.
    AppId,
    /// Format 3: a wallet path that isn't allowed or is malformed, none at all, unused ones
    /// before used ones, one that is another or below it, or a format 2 wallet permission bit.
    Wallet,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    pub format: u32,
    pub app_version: u32,
    pub permissions: u32,
    /// The RAM the app may hold beyond its image, in 4 KiB pages (nonzero).
    pub ram_pages: u16,
    app_id_len: u32,
    app_id: [u8; MAX_APP_ID],
    pub dev_pubkey: [u8; 32],
    pub code_hash: [u8; 64],
    pub signature: [u8; 64],
    /// Format 3's wallet paths, used ones first (all `None` in format 2).
    wallets: [Option<WalletPath>; wallet::SLOTS],
}

/// A serialized manifest: format 2's 240 bytes or format 3's 288.
#[derive(Clone)]
pub struct Encoded {
    buf: [u8; 4 + MAX_LEN],
    len: usize,
}

impl core::ops::Deref for Encoded {
    type Target = [u8];

    fn deref(&self) -> &[u8] { &self.buf[..self.len] }
}

impl core::ops::DerefMut for Encoded {
    fn deref_mut(&mut self) -> &mut [u8] { &mut self.buf[..self.len] }
}

/// The length of the manifest `b` starts with, from its format word; `None` for a format this
/// crate doesn't read or fewer than 4 bytes.
pub fn encoded_len(b: &[u8]) -> Option<usize> {
    match b.get(..4).map(|w| u32_at(w, 0)) {
        Some(FORMAT) => Some(LEN),
        Some(FORMAT_WALLETS) => Some(LEN_WALLETS),
        _ => None,
    }
}

impl core::fmt::Debug for Manifest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Manifest")
            .field("app_id", &core::str::from_utf8(self.app_id()).unwrap_or("?"))
            .field("app_version", &self.app_version)
            .field("permissions", &self.permissions)
            .field("ram_pages", &self.ram_pages)
            .field("wallets", &self.wallets)
            .finish_non_exhaustive()
    }
}

/// True for 1-64 bytes of `[a-z0-9.-]`.
pub fn valid_app_id(id: &[u8]) -> bool {
    !id.is_empty()
        && id.len() <= MAX_APP_ID
        && id.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

fn u32_at(b: &[u8], off: usize) -> u32 { u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) }

impl Manifest {
    /// A manifest with an empty signature, for the signing tool to fill in. `ram`:
    /// the RAM the app may hold beyond its image (heap, stacks), in bytes (rounded up to pages).
    pub fn new(
        app_id: &[u8],
        app_version: u32,
        permissions: u32,
        ram: usize,
        dev_pubkey: [u8; 32],
        code_hash: [u8; 64],
    ) -> Result<Self, Error> {
        if !valid_app_id(app_id) {
            return Err(Error::AppId);
        }
        let ram_pages = ram.div_ceil(RAM_PAGE);
        if ram_pages == 0 || ram_pages > u16::MAX as usize || permissions > u16::MAX as u32 {
            return Err(Error::Ram);
        }
        let mut id = [0u8; MAX_APP_ID];
        id[..app_id.len()].copy_from_slice(app_id);
        Ok(Manifest {
            format: FORMAT,
            app_version,
            permissions,
            ram_pages: ram_pages as u16,
            app_id_len: app_id.len() as u32,
            app_id: id,
            dev_pubkey,
            code_hash,
            signature: [0u8; 64],
            wallets: [None; wallet::SLOTS],
        })
    }

    /// Makes this a format 3 manifest naming `paths` (1 to [`wallet::SLOTS`]), in that order.
    /// Refused if one path is another or below it, or with a format 2 wallet permission bit.
    pub fn with_wallets(mut self, paths: &[WalletPath]) -> Result<Self, Error> {
        if paths.is_empty() || paths.len() > wallet::SLOTS {
            return Err(Error::Wallet);
        }
        for (i, slot) in self.wallets.iter_mut().enumerate() {
            *slot = paths.get(i).copied();
        }
        self.format = FORMAT_WALLETS;
        self.check_wallets()?;
        Ok(self)
    }

    /// Format 3's rules for the wallet paths (see [`Error::Wallet`]).
    fn check_wallets(&self) -> Result<(), Error> {
        let legacy = perm::WALLETS.iter().fold(0, |a, &(p, _)| a | p);
        let used = self.wallets.iter().take_while(|w| w.is_some()).count();
        if self.permissions & legacy != 0 || used == 0 || self.wallets[used..].iter().any(|w| w.is_some()) {
            return Err(Error::Wallet);
        }
        for (i, a) in self.wallets.iter().flatten().enumerate() {
            if !a.valid() {
                return Err(Error::Wallet);
            }
            for b in self.wallets.iter().flatten().skip(i + 1) {
                let (ai, an) = a.indexes();
                let (bi, bn) = b.indexes();
                if a.covers(&bi[..bn]) || b.covers(&ai[..an]) {
                    return Err(Error::Wallet);
                }
            }
        }
        Ok(())
    }

    /// The wallet paths the app may use: format 3's, or in format 2 those its wallet
    /// permission bits give (`m/44'/coin'`, [`perm::WALLETS`]).
    pub fn wallets(&self) -> impl Iterator<Item = WalletPath> + '_ {
        let legacy = perm::WALLETS.iter().filter(move |&&(p, _)| self.format == FORMAT && self.permissions & p != 0).map(
            |&(_, coin)| WalletPath { scheme: wallet::BIP32_SECP256K1, purpose: 44, coin, account: None },
        );
        self.wallets.iter().flatten().copied().chain(legacy)
    }

    /// Bytes of this manifest serialized: [`LEN`] or [`LEN_WALLETS`].
    pub fn len(&self) -> usize { if self.format == FORMAT_WALLETS { LEN_WALLETS } else { LEN } }

    /// Parses and checks the fields. Does not check the signature or the code hash. `b` is
    /// exactly one manifest: [`LEN`] bytes in format 2, [`LEN_WALLETS`] in format 3.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        let format = u32_at(b.get(..4).ok_or(Error::Length)?, 0);
        let len = encoded_len(b).ok_or(Error::Format)?;
        if b.len() != len {
            return Err(Error::Length);
        }
        let (permissions, ram_pages) = (u16::from_le_bytes([b[8], b[9]]) as u32, u16::from_le_bytes([b[10], b[11]]));
        if ram_pages == 0 {
            return Err(Error::Ram);
        }
        let app_id_len = u32_at(b, 12);
        if app_id_len as usize > MAX_APP_ID {
            return Err(Error::AppId);
        }
        let mut app_id = [0u8; MAX_APP_ID];
        app_id.copy_from_slice(&b[16..80]);
        // padding must be zero, so that one manifest has exactly one encoding
        if !valid_app_id(&app_id[..app_id_len as usize]) || app_id[app_id_len as usize..].iter().any(|&c| c != 0)
        {
            return Err(Error::AppId);
        }
        let mut m = Manifest {
            format,
            app_version: u32_at(b, 4),
            permissions,
            ram_pages,
            app_id_len,
            app_id,
            dev_pubkey: [0u8; 32],
            code_hash: [0u8; 64],
            signature: [0u8; 64],
            wallets: [None; wallet::SLOTS],
        };
        m.dev_pubkey.copy_from_slice(&b[80..112]);
        m.code_hash.copy_from_slice(&b[112..176]);
        m.signature.copy_from_slice(&b[176..240]);
        if format == FORMAT_WALLETS {
            for (i, slot) in b[LEN..].chunks_exact(wallet::SLOT_LEN).enumerate() {
                m.wallets[i] = WalletPath::decode(slot)?;
            }
            m.check_wallets()?;
        }
        Ok(m)
    }

    /// Parses `TfnA` tag data: the app index, then the manifest.
    pub fn parse_tag(b: &[u8]) -> Result<(u32, Self), Error> {
        if b.len() < 4 {
            return Err(Error::Length);
        }
        Ok((u32_at(b, 0), Self::parse(&b[4..])?))
    }

    pub fn to_bytes(&self) -> Encoded {
        let mut e = Encoded { buf: [0u8; 4 + MAX_LEN], len: self.len() };
        self.write(&mut e.buf[..self.len()]);
        e
    }

    fn write_wallets(&self, b: &mut [u8]) {
        for (i, w) in self.wallets.iter().enumerate() {
            match w {
                Some(w) => w.encode(&mut b[i * wallet::SLOT_LEN..]),
                None => b[i * wallet::SLOT_LEN..(i + 1) * wallet::SLOT_LEN].fill(0),
            }
        }
    }

    fn write(&self, b: &mut [u8]) {
        b[0..4].copy_from_slice(&self.format.to_le_bytes());
        b[4..8].copy_from_slice(&self.app_version.to_le_bytes());
        b[8..12].copy_from_slice(&self.perm_word().to_le_bytes());
        b[12..16].copy_from_slice(&self.app_id_len.to_le_bytes());
        b[16..80].copy_from_slice(&self.app_id);
        b[80..112].copy_from_slice(&self.dev_pubkey);
        b[112..176].copy_from_slice(&self.code_hash);
        b[176..240].copy_from_slice(&self.signature);
        if self.format == FORMAT_WALLETS {
            self.write_wallets(&mut b[LEN..LEN_WALLETS]);
        }
    }

    /// `TfnA` tag data: the app index, then the manifest.
    pub fn to_tag(&self, index: u32) -> Encoded {
        let mut e = Encoded { buf: [0u8; 4 + MAX_LEN], len: 4 + self.len() };
        e.buf[0..4].copy_from_slice(&index.to_le_bytes());
        self.write(&mut e.buf[4..4 + self.len()]);
        e
    }

    pub fn app_id(&self) -> &[u8] { &self.app_id[..self.app_id_len as usize] }

    /// The RAM the app may hold beyond its image, in bytes.
    pub fn ram_bytes(&self) -> usize { self.ram_pages as usize * RAM_PAGE }

    /// The word at offset 8: the permissions, and the RAM pages above them.
    fn perm_word(&self) -> u32 { self.permissions | (self.ram_pages as u32) << 16 }

    /// The bytes the developer signs. Returns the buffer and the used length.
    pub fn signed_message(&self) -> ([u8; MAX_MESSAGE], usize) {
        let mut m = [0u8; MAX_MESSAGE];
        let mut n = 0;
        let mut put = |s: &[u8]| {
            m[n..n + s.len()].copy_from_slice(s);
            n += s.len();
        };
        put(MSG_DOMAIN);
        put(&self.format.to_le_bytes());
        put(&self.app_version.to_le_bytes());
        put(&self.perm_word().to_le_bytes());
        put(&self.app_id_len.to_le_bytes());
        put(self.app_id());
        put(&self.dev_pubkey);
        put(&self.code_hash);
        if self.format == FORMAT_WALLETS {
            let mut w = [0u8; wallet::AREA];
            self.write_wallets(&mut w);
            put(&w);
        }
        (m, n)
    }

    /// The app identity that names its key namespace.
    pub fn identity<D: Digest>(&self) -> [u8; ID_LEN] { identity::<D>(&self.dev_pubkey, self.app_id()) }
}

/// `SHA-512("tiffin.id.v1\0" || dev_pubkey || u32le(len) || app_id)[0..32]` with `D` = SHA-512.
pub fn identity<D: Digest>(dev_pubkey: &[u8; 32], app_id: &[u8]) -> [u8; ID_LEN] {
    let mut h = D::new();
    h.update(ID_DOMAIN);
    h.update(dev_pubkey);
    h.update((app_id.len() as u32).to_le_bytes());
    h.update(app_id);
    let out = h.finalize();
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&out[..ID_LEN]);
    id
}

/// Number of image bytes an app's sections occupy: the sum of the lengths of all sections
/// without the NOCOPY flag. `sections` yields `(virt, size_and_flags)`.
pub fn data_len(sections: impl Iterator<Item = (u32, u32)>) -> usize {
    sections.filter(|&(_, sf)| sf & SECTION_NOCOPY == 0).map(|(_, sf)| (sf & 0x00ff_ffff) as usize).sum()
}

/// Code hash of an app: its entry point, section table and section data (see [`data_len`]).
/// Must be called with `D` = SHA-512 so that the 64-byte result is filled.
pub fn code_hash<D: Digest>(
    entry_point: u32,
    sections: impl Iterator<Item = (u32, u32)> + Clone,
    data: &[u8],
) -> [u8; 64] {
    let mut h = D::new();
    h.update(CODE_DOMAIN);
    h.update(entry_point.to_le_bytes());
    h.update((sections.clone().count() as u32).to_le_bytes());
    for (virt, size_and_flags) in sections {
        h.update(virt.to_le_bytes());
        h.update(size_and_flags.to_le_bytes());
    }
    h.update(data);
    let out = h.finalize();
    let mut hash = [0u8; 64];
    let n = out.len().min(64);
    hash[..n].copy_from_slice(&out[..n]);
    hash
}

/// Section flag: the app writes the section (data, bss).
pub const SECTION_WRITE: u32 = 1 << 24;
/// Section flag: the section holds code.
pub const SECTION_EXECUTE: u32 = 1 << 26;

const PAGE: usize = 4096;

/// Where byte 0 of a runtime image goes in its page when the image is stored to run in place
/// (Tiffin `docs/app-store.md`): there, every section sits a whole number of pages from its
/// address, as long as the image's sections are laid out like the ELF segments they came from.
/// `first_virt` is the first section's address, `sections` the number of sections.
pub fn store_pad(first_virt: u32, sections: usize) -> usize {
    (first_virt as usize).wrapping_sub(12 + 8 * sections) & (PAGE - 1)
}

/// How a page of an app is backed when its runtime image is stored at `image_addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSource {
    /// No section in it.
    Empty,
    /// Mapped from storage: the stored address of the page, and whether it holds code. Every
    /// section in it is stored, read-only, and the same whole number of pages from its address.
    Stored(usize, bool),
    /// It needs RAM: something in it is written, has no stored bytes, or isn't page-aligned in
    /// storage.
    Ram,
}

/// How `page` (page-aligned) is backed. `sections` yields `(virt, size_and_flags)` in image
/// order; `image_addr` is the address of the image's byte 0 (its `"TFNI"`).
pub fn page_source(sections: impl Iterator<Item = (u32, u32)> + Clone, image_addr: usize, page: u32) -> PageSource {
    let mut off = 12 + 8 * sections.clone().count();
    let (page, end) = (page as usize, page as usize + PAGE);
    let mut found: Option<(usize, bool)> = None;
    for (virt, sf) in sections {
        let (virt, len) = (virt as usize, (sf & 0x00ff_ffff) as usize);
        let stored = sf & SECTION_NOCOPY == 0;
        let at = image_addr.wrapping_add(off);
        if stored {
            off += len;
        }
        if len == 0 || virt >= end || virt + len <= page {
            continue;
        }
        let dist = at.wrapping_sub(virt);
        if !stored || sf & SECTION_WRITE != 0 || dist % PAGE != 0 || found.is_some_and(|(d, _)| d != dist) {
            return PageSource::Ram;
        }
        let exec = sf & SECTION_EXECUTE != 0 || found.is_some_and(|(_, x)| x);
        found = Some((dist, exec));
    }
    match found {
        Some((dist, exec)) => PageSource::Stored(page.wrapping_add(dist), exec),
        None => PageSource::Empty,
    }
}

/// The pages an app maps from storage when its image is stored at `image_addr`: `[lo, end)`,
/// from its first page up to the first page that needs RAM. Pages from `end` on are copied into
/// RAM as for an app loaded into RAM. `end == lo` when nothing can be mapped.
pub fn stored_pages(sections: impl Iterator<Item = (u32, u32)> + Clone, image_addr: usize) -> (u32, u32) {
    let Some((first, _)) = sections.clone().next() else { return (0, 0) };
    let lo = first & !(PAGE as u32 - 1);
    let hi = sections
        .clone()
        .map(|(virt, sf)| virt.saturating_add(sf & 0x00ff_ffff))
        .max()
        .unwrap_or(lo)
        .saturating_add(PAGE as u32 - 1)
        & !(PAGE as u32 - 1);
    let mut page = lo;
    while page < hi && page_source(sections.clone(), image_addr, page) != PageSource::Ram {
        page += PAGE as u32;
    }
    (lo, page)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use sha2::Sha512;

    use super::*;

    fn sample() -> Manifest {
        let mut m = Manifest::new(b"io.github.0xakuti.tiffin.age", 3, perm::KEYS, 256 * 1024, [7u8; 32], [9u8; 64]).unwrap();
        m.signature = [5u8; 64];
        m
    }

    #[test]
    fn round_trip() {
        let m = sample();
        assert_eq!(Manifest::parse(&m.to_bytes()).unwrap(), m);
        let (i, m2) = Manifest::parse_tag(&m.to_tag(4)).unwrap();
        assert_eq!((i, m2), (4, m));
    }

    #[test]
    fn rejects_bad_fields() {
        let mut b = sample().to_bytes();
        b[0] = 4;
        assert_eq!(Manifest::parse(&b), Err(Error::Format));
        let mut b = sample().to_bytes();
        b[16] = b'A';
        assert_eq!(Manifest::parse(&b), Err(Error::AppId));
        let mut b = sample().to_bytes();
        b[79] = 1; // non-zero padding
        assert_eq!(Manifest::parse(&b), Err(Error::AppId));
        let mut b = sample().to_bytes();
        b[12] = 65;
        assert_eq!(Manifest::parse(&b), Err(Error::AppId));
        assert_eq!(Manifest::parse(&b[..239]), Err(Error::Length));
        assert_eq!(Manifest::parse(&b[..3]), Err(Error::Length));
        assert!(Manifest::new(b"", 0, 0, 4096, [0; 32], [0; 64]).is_err());
    }

    #[test]
    fn ram() {
        let m = Manifest::new(b"io.github.0xakuti.tiffin.age", 3, perm::KEYS, 300 * 1024 + 1, [7u8; 32], [9u8; 64]).unwrap();
        assert_eq!((m.ram_pages, m.ram_bytes()), (76, 76 * RAM_PAGE));
        assert_eq!(&m.to_bytes()[8..12], &(perm::KEYS | 76 << 16).to_le_bytes());
        // the RAM is signed
        let (a, n) = m.signed_message();
        let (b, k) = Manifest { ram_pages: 77, ..m.clone() }.signed_message();
        assert_ne!(&a[..n], &b[..k]);
        assert_eq!(Manifest::new(b"a.b", 1, 0, 0, [0; 32], [0; 64]), Err(Error::Ram));
        assert_eq!(Manifest::new(b"a.b", 1, 1 << 16, 4096, [0; 32], [0; 64]), Err(Error::Ram));
        let mut z = m.to_bytes();
        z[10] = 0;
        z[11] = 0;
        assert_eq!(Manifest::parse(&z), Err(Error::Ram));
    }

    #[test]
    fn format_2_only() {
        let m = Manifest::new(b"a.b", 1, 0, 144 * 1024, [0; 32], [0; 64]).unwrap();
        assert_eq!((m.format, m.ram_bytes()), (FORMAT, 144 * 1024));
        // format 1 (whole-app RAM) is refused
        let mut b = m.to_bytes();
        b[0] = 1;
        assert_eq!(Manifest::parse(&b), Err(Error::Format));
    }

    fn btc() -> WalletPath { WalletPath::new(84, 0, None).unwrap() }

    #[test]
    fn wallet_paths_round_trip_and_are_signed() {
        let m = sample().with_wallets(&[btc(), WalletPath::new(44, 60, Some(2)).unwrap()]).unwrap();
        assert_eq!((m.format, m.len()), (FORMAT_WALLETS, LEN_WALLETS));
        let b = m.to_bytes();
        assert_eq!(b.len(), LEN_WALLETS);
        assert_eq!(encoded_len(&b), Some(LEN_WALLETS));
        assert_eq!(&b[240..256], &[1, 2, 0, 0, 84, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&b[256..272], &[1, 3, 0, 0, 44, 0, 0, 0, 60, 0, 0, 0, 2, 0, 0, 0]);
        let back = Manifest::parse(&b).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.wallets().collect::<std::vec::Vec<_>>(), [btc(), WalletPath::new(44, 60, Some(2)).unwrap()]);
        let (i, t) = Manifest::parse_tag(&m.to_tag(3)).unwrap();
        assert_eq!((i, t), (3, m.clone()));
        // the paths are signed
        let (a, n) = m.signed_message();
        let other = sample().with_wallets(&[WalletPath::new(84, 1, None).unwrap()]).unwrap();
        let (c, k) = other.signed_message();
        assert_eq!(n, k);
        assert_ne!(&a[..n], &c[..k]);
        // a format 3 manifest cut to format 2's length doesn't parse
        assert_eq!(Manifest::parse(&b[..LEN]), Err(Error::Length));
    }

    #[test]
    fn format_2_wallet_bits_are_paths() {
        let m = Manifest::new(b"a.b", 1, perm::WALLET_ETH | perm::WALLET_NOSTR, 4096, [0; 32], [0; 64]).unwrap();
        assert_eq!(m.len(), LEN);
        let w: std::vec::Vec<_> = Manifest::parse(&m.to_bytes()).unwrap().wallets().collect();
        assert_eq!(w, [WalletPath::new(44, 60, None).unwrap(), WalletPath::new(44, 1237, None).unwrap()]);
        assert_eq!(sample().wallets().count(), 0);
    }

    #[test]
    fn wallet_rules() {
        // purposes, hardened range
        assert_eq!(WalletPath::new(0, 0, None), Err(Error::Wallet));
        assert_eq!(WalletPath::new(45, 0, None), Err(Error::Wallet));
        assert_eq!(WalletPath::new(44, 0x8000_0000, None), Err(Error::Wallet));
        assert_eq!(WalletPath::new(44, 0, Some(0x8000_0000)), Err(Error::Wallet));
        // none, too many, overlapping, format 2 bits alongside
        assert!(sample().with_wallets(&[]).is_err());
        let four = [btc(), WalletPath::new(84, 1, None).unwrap(), WalletPath::new(44, 0, None).unwrap(), WalletPath::new(44, 1, None).unwrap()];
        assert!(sample().with_wallets(&four).is_err());
        assert!(sample().with_wallets(&four[..3]).is_ok());
        assert!(sample().with_wallets(&[btc(), btc()]).is_err());
        assert!(sample().with_wallets(&[btc(), WalletPath::new(84, 0, Some(0)).unwrap()]).is_err());
        assert!(sample().with_wallets(&[WalletPath::new(84, 0, Some(0)).unwrap(), btc()]).is_err());
        assert!(sample().with_wallets(&[WalletPath::new(84, 0, Some(0)).unwrap(), WalletPath::new(84, 0, Some(1)).unwrap()]).is_ok());
        let eth = Manifest::new(b"a.b", 1, perm::WALLET_ETH, 4096, [0; 32], [0; 64]).unwrap();
        assert!(eth.with_wallets(&[btc()]).is_err());

        let good = sample().with_wallets(&[btc()]).unwrap().to_bytes();
        let bad = |at: usize, v: u8| {
            let mut b: std::vec::Vec<u8> = good.to_vec();
            b[at] = v;
            Manifest::parse(&b)
        };
        assert!(bad(240, 2).is_err()); // unknown scheme
        assert!(bad(241, 1).is_err()); // depth 1
        assert!(bad(241, 4).is_err()); // depth 4
        assert!(bad(242, 1).is_err()); // reserved
        assert!(bad(244, 45).is_err()); // purpose
        assert!(bad(251, 0x80).is_err()); // coin with the hardened bit
        assert!(bad(252, 1).is_err()); // an account at depth 2
        assert!(bad(256, 1).is_err()); // half an unused slot
        assert!(bad(8, perm::WALLET_ETH as u8).is_err()); // a format 2 bit
        // used after unused
        let mut b: std::vec::Vec<u8> = good.to_vec();
        b.copy_within(240..256, 272);
        b[240..256].fill(0);
        assert_eq!(Manifest::parse(&b), Err(Error::Wallet));
        // no paths at all
        b[272..288].fill(0);
        assert_eq!(Manifest::parse(&b), Err(Error::Wallet));
        // format 3 tag with format 2's length, and the other way round
        let mut b: std::vec::Vec<u8> = sample().to_bytes().to_vec();
        b[0] = 3;
        assert_eq!(Manifest::parse(&b), Err(Error::Length));
    }

    #[test]
    fn covers() {
        let p = WalletPath::new(44, 60, None).unwrap();
        assert!(p.covers(&[44, 60]) && p.covers(&[44, 60, 0]));
        assert!(!p.covers(&[44]) && !p.covers(&[44, 61]) && !p.covers(&[84, 60]));
        let a = WalletPath::new(44, 60, Some(1)).unwrap();
        assert!(a.covers(&[44, 60, 1]) && !a.covers(&[44, 60]) && !a.covers(&[44, 60, 0]));
    }

    #[test]
    fn identity_depends_on_key_and_id() {
        let a = identity::<Sha512>(&[1u8; 32], b"io.github.0xakuti.tiffin.age");
        assert_ne!(a, identity::<Sha512>(&[2u8; 32], b"io.github.0xakuti.tiffin.age"));
        assert_ne!(a, identity::<Sha512>(&[1u8; 32], b"io.github.0xakuti.tiffin.totp"));
        assert_eq!(a, sample_with_key([1u8; 32]).identity::<Sha512>());
    }

    fn sample_with_key(k: [u8; 32]) -> Manifest {
        Manifest::new(b"io.github.0xakuti.tiffin.age", 0, 0, 4096, k, [0; 64]).unwrap()
    }

    #[test]
    fn message_covers_every_field() {
        let base = sample();
        let (m0, n0) = base.signed_message();
        let variants = [
            Manifest { app_version: 4, ..base.clone() },
            Manifest { permissions: 0, ..base.clone() },
            Manifest::new(b"io.github.0xakuti.tiffin.agf", 3, perm::KEYS, 256 * 1024, [7u8; 32], [9u8; 64]).unwrap(),
            Manifest { dev_pubkey: [8u8; 32], ..base.clone() },
            Manifest { code_hash: [1u8; 64], ..base.clone() },
        ];
        for v in variants {
            let (m, n) = v.signed_message();
            assert_ne!(&m[..n], &m0[..n0]);
        }
        // the signature itself is not signed
        let (m, n) = Manifest { signature: [0; 64], ..base }.signed_message();
        assert_eq!(&m[..n], &m0[..n0]);
    }

    #[test]
    fn code_hash_covers_layout_and_data() {
        let secs = [(0x2000_0000u32, 0x0500_0010u32), (0x2001_0000, 0x0100_0008)];
        let data = [0xaau8; 24];
        let h = code_hash::<Sha512>(0x2000_0000, secs.iter().copied(), &data);
        assert_ne!(h, code_hash::<Sha512>(0x2000_0004, secs.iter().copied(), &data));
        assert_ne!(h, code_hash::<Sha512>(0x2000_0000, secs[..1].iter().copied(), &data));
        assert_ne!(h, code_hash::<Sha512>(0x2000_0000, secs.iter().copied(), &data[..23]));
        let nocopy = [(0x2000_0000u32, 0x0500_0010u32), (0x2002_0000, 0x0300_1000 | SECTION_NOCOPY)];
        assert_eq!(data_len(nocopy.iter().copied()), 0x10);
    }

    /// tiffin-fido 2.2.0's sections: rodata and friends, code, data, bss.
    const FIDO: [(u32, u32); 7] = [
        (0x0001_0114, 11556),
        (0x0001_2e38, 17056),
        (0x0001_70d8, 3764 | 0x10 << 24),
        (0x0001_7f8c, 19736 | 0x08 << 24),
        (0x0001_dca4, 155524 | SECTION_EXECUTE),
        (0x0004_4c28, 96 | SECTION_WRITE),
        (0x0004_4c88, 1040 | SECTION_WRITE | SECTION_NOCOPY),
    ];

    #[test]
    fn stored_pages_run_in_place() {
        let pad = store_pad(FIDO[0].0, FIDO.len());
        assert_eq!(pad, 0xd0);
        let at = 0x6024_3000 + pad;
        // everything up to the page shared by the end of the code and the data
        assert_eq!(stored_pages(FIDO.iter().copied(), at), (0x10000, 0x44000));
        // rodata is a whole number of pages from where it is stored, and so is the code, one
        // page further (the ELF's segments are a page apart in memory, not in the file)
        assert_eq!(page_source(FIDO.iter().copied(), at, 0x10000), PageSource::Stored(0x6024_3000, false));
        assert_eq!(page_source(FIDO.iter().copied(), at, 0x1c000), PageSource::Stored(0x6024_f000, false));
        assert_eq!(page_source(FIDO.iter().copied(), at, 0x1d000), PageSource::Stored(0x6024_f000, true));
        assert_eq!(page_source(FIDO.iter().copied(), at, 0x44000), PageSource::Ram);
        assert_eq!(page_source(FIDO.iter().copied(), at, 0x46000), PageSource::Empty);
        // stored anywhere else in its page, nothing runs in place
        assert_eq!(stored_pages(FIDO.iter().copied(), at + 8), (0x10000, 0x10000));
    }
}
