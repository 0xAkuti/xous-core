//! Tiffin app manifests: the format of the `TfnA` tag in a detached-app image, the message a
//! developer signs, the code hash and the app identity. Specification: Tiffin `docs/app-identity.md`.
//!
//! Shared by the loader (which verifies manifests at boot) and the host tools (which build
//! and sign them), so both compute exactly the same bytes. Signature checking is left to the
//! caller, because the loader and the host use different ed25519 crates.

#![no_std]

use digest::Digest;

/// Tag name in the detached-app image. Tag data: `u32le(index)` then [`LEN`] manifest bytes.
pub const TAG: [u8; 4] = *b"TfnA";
/// Size of a serialized manifest.
pub const LEN: usize = 240;
/// Size of the tag data: the app index, then the manifest.
pub const TAG_LEN: usize = 4 + LEN;
/// Manifest format 1: permissions are a u32 at offset 8.
pub const FORMAT: u32 = 1;
/// Manifest format 2: permissions are a u16 at offset 8, then the most RAM the app holds, in
/// 4 KiB pages (u16, nonzero): code, data, stack and heap (Tiffin `docs/ram.md`).
pub const FORMAT_RAM: u32 = 2;
/// RAM page size for [`Manifest::ram_bytes`].
pub const RAM_PAGE: usize = 4096;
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
pub const MAX_MESSAGE: usize = MSG_DOMAIN.len() + 16 + MAX_APP_ID + 32 + 64;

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

    // System permissions, for development tools like dabao-console. They replace trust by
    // position in the image; only the owner's bundle signature decides who gets them.
    /// Full use of the USB device: serial console hooks, CDC writes, keystrokes to the host.
    pub const HOST_CONSOLE: u32 = 1 << 8;
    /// Reset the chip.
    pub const RESET: u32 = 1 << 9;
    /// Raw keystore operations: app-key slots outside the Tiffin range, wrap/unwrap oracle,
    /// ephemeral key, flags, bootwait, counters.
    pub const KEYSTORE_ADMIN: u32 = 1 << 10;

    /// (name, bit) for tools that read and print permissions.
    pub const NAMES: &[(&str, u32)] = &[
        ("keys", KEYS),
        ("usb-frames", USB_FRAMES),
        ("user-presence", USER_PRESENCE),
        ("fido", FIDO),
        ("storage", STORAGE),
        ("host-console", HOST_CONSOLE),
        ("reset", RESET),
        ("keystore-admin", KEYSTORE_ADMIN),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not `LEN` (or `TAG_LEN`) bytes.
    Length,
    /// `format` is neither [`FORMAT`] nor [`FORMAT_RAM`].
    Format,
    /// Format 2 with no RAM, or permissions that don't fit 16 bits.
    Ram,
    /// The app id is empty, too long, or uses characters outside `[a-z0-9.-]`.
    AppId,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    pub format: u32,
    pub app_version: u32,
    pub permissions: u32,
    /// Format 2: the most RAM the app may hold, in 4 KiB pages; 0 in format 1 (not declared).
    pub ram_pages: u16,
    app_id_len: u32,
    app_id: [u8; MAX_APP_ID],
    pub dev_pubkey: [u8; 32],
    pub code_hash: [u8; 64],
    pub signature: [u8; 64],
}

impl core::fmt::Debug for Manifest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Manifest")
            .field("app_id", &core::str::from_utf8(self.app_id()).unwrap_or("?"))
            .field("app_version", &self.app_version)
            .field("permissions", &self.permissions)
            .field("ram_pages", &self.ram_pages)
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
    /// A manifest with an empty signature, for the signing tool to fill in.
    pub fn new(
        app_id: &[u8],
        app_version: u32,
        permissions: u32,
        dev_pubkey: [u8; 32],
        code_hash: [u8; 64],
    ) -> Result<Self, Error> {
        if !valid_app_id(app_id) {
            return Err(Error::AppId);
        }
        let mut id = [0u8; MAX_APP_ID];
        id[..app_id.len()].copy_from_slice(app_id);
        Ok(Manifest {
            format: FORMAT,
            app_version,
            permissions,
            ram_pages: 0,
            app_id_len: app_id.len() as u32,
            app_id: id,
            dev_pubkey,
            code_hash,
            signature: [0u8; 64],
        })
    }

    /// Parses and checks the fields. Does not check the signature or the code hash.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if b.len() != LEN {
            return Err(Error::Length);
        }
        let format = u32_at(b, 0);
        let (permissions, ram_pages) = match format {
            FORMAT => (u32_at(b, 8), 0),
            FORMAT_RAM => {
                let ram = u16::from_le_bytes([b[10], b[11]]);
                if ram == 0 {
                    return Err(Error::Ram);
                }
                (u16::from_le_bytes([b[8], b[9]]) as u32, ram)
            }
            _ => return Err(Error::Format),
        };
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
        };
        m.dev_pubkey.copy_from_slice(&b[80..112]);
        m.code_hash.copy_from_slice(&b[112..176]);
        m.signature.copy_from_slice(&b[176..240]);
        Ok(m)
    }

    /// Parses `TfnA` tag data: the app index, then the manifest.
    pub fn parse_tag(b: &[u8]) -> Result<(u32, Self), Error> {
        if b.len() != TAG_LEN {
            return Err(Error::Length);
        }
        Ok((u32_at(b, 0), Self::parse(&b[4..])?))
    }

    pub fn to_bytes(&self) -> [u8; LEN] {
        let mut b = [0u8; LEN];
        b[0..4].copy_from_slice(&self.format.to_le_bytes());
        b[4..8].copy_from_slice(&self.app_version.to_le_bytes());
        b[8..12].copy_from_slice(&self.perm_word().to_le_bytes());
        b[12..16].copy_from_slice(&self.app_id_len.to_le_bytes());
        b[16..80].copy_from_slice(&self.app_id);
        b[80..112].copy_from_slice(&self.dev_pubkey);
        b[112..176].copy_from_slice(&self.code_hash);
        b[176..240].copy_from_slice(&self.signature);
        b
    }

    pub fn to_tag(&self, index: u32) -> [u8; TAG_LEN] {
        let mut b = [0u8; TAG_LEN];
        b[0..4].copy_from_slice(&index.to_le_bytes());
        b[4..].copy_from_slice(&self.to_bytes());
        b
    }

    pub fn app_id(&self) -> &[u8] { &self.app_id[..self.app_id_len as usize] }

    /// The same manifest in format 2, declaring that the app holds at most `bytes` of RAM
    /// (rounded up to pages). Errors if that is 0 or over 256 MiB, or the permissions need more
    /// than 16 bits.
    pub fn with_ram(mut self, bytes: usize) -> Result<Self, Error> {
        let pages = bytes.div_ceil(RAM_PAGE);
        if pages == 0 || pages > u16::MAX as usize || self.permissions > u16::MAX as u32 {
            return Err(Error::Ram);
        }
        self.format = FORMAT_RAM;
        self.ram_pages = pages as u16;
        Ok(self)
    }

    /// The most RAM the app may hold, if the manifest says (format 2).
    pub fn ram_bytes(&self) -> Option<usize> { (self.ram_pages != 0).then(|| self.ram_pages as usize * RAM_PAGE) }

    /// The word at offset 8: the permissions, and in format 2 the RAM pages above them.
    fn perm_word(&self) -> u32 {
        if self.format == FORMAT_RAM { self.permissions | (self.ram_pages as u32) << 16 } else { self.permissions }
    }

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

#[cfg(test)]
mod tests {
    use sha2::Sha512;

    use super::*;

    fn sample() -> Manifest {
        let mut m = Manifest::new(b"io.github.0xakuti.tiffin.age", 3, perm::KEYS, [7u8; 32], [9u8; 64]).unwrap();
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
        b[0] = 3;
        assert_eq!(Manifest::parse(&b), Err(Error::Format));
        let mut b = sample().to_bytes();
        b[0] = 2; // format 2 needs a RAM size
        assert_eq!(Manifest::parse(&b), Err(Error::Ram));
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
        assert!(Manifest::new(b"", 0, 0, [0; 32], [0; 64]).is_err());
    }

    #[test]
    fn ram_round_trip_and_signed() {
        let m = sample().with_ram(300 * 1024 + 1).unwrap();
        assert_eq!((m.format, m.ram_pages, m.ram_bytes()), (FORMAT_RAM, 76, Some(76 * RAM_PAGE)));
        assert_eq!(Manifest::parse(&m.to_bytes()).unwrap(), m);
        assert_eq!(sample().ram_bytes(), None);
        // format 1 bytes are unchanged; the RAM and the format are signed
        assert_eq!(&sample().to_bytes()[8..12], &perm::KEYS.to_le_bytes());
        let (a, n) = sample().signed_message();
        let (b, k) = m.signed_message();
        assert_ne!(&a[..n], &b[..k]);
        let (c, j) = sample().with_ram(400 * 1024).unwrap().signed_message();
        assert_ne!(&b[..k], &c[..j]);
        assert_eq!(sample().with_ram(0), Err(Error::Ram));
        let big = Manifest { permissions: 1 << 16, ..sample() };
        assert_eq!(big.with_ram(4096), Err(Error::Ram));
    }

    #[test]
    fn identity_depends_on_key_and_id() {
        let a = identity::<Sha512>(&[1u8; 32], b"io.github.0xakuti.tiffin.age");
        assert_ne!(a, identity::<Sha512>(&[2u8; 32], b"io.github.0xakuti.tiffin.age"));
        assert_ne!(a, identity::<Sha512>(&[1u8; 32], b"io.github.0xakuti.tiffin.totp"));
        assert_eq!(a, sample_with_key([1u8; 32]).identity::<Sha512>());
    }

    fn sample_with_key(k: [u8; 32]) -> Manifest { Manifest::new(b"io.github.0xakuti.tiffin.age", 0, 0, k, [0; 64]).unwrap() }

    #[test]
    fn message_covers_every_field() {
        let base = sample();
        let (m0, n0) = base.signed_message();
        let variants = [
            Manifest { app_version: 4, ..base.clone() },
            Manifest { permissions: 0, ..base.clone() },
            Manifest::new(b"io.github.0xakuti.tiffin.agf", 3, perm::KEYS, [7u8; 32], [9u8; 64]).unwrap(),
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
}
