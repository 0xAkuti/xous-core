//! Protocol of the Bao age app (`apps-dabao/bao-age`, Bao `docs/age.md`), and a client for it.
//!
//! The app holds an age X25519 identity in the key service (purpose [`PURPOSE`]) and unwraps
//! X25519 recipient stanzas on the device: the host gets the 16-byte file key, never the
//! private key or the X25519 shared secret.

#![cfg_attr(not(feature = "std"), no_std)]

pub const SERVER_NAME: &str = "bao-age";
/// Key service purpose of the age identity.
pub const PURPOSE: &str = "age";

/// Opcodes; each lends a [`PAGE`]-byte buffer laid out as [`Page`].
pub const OP_RECIPIENT: usize = 1;
pub const OP_UNWRAP: usize = 2;

pub const PAGE: usize = 4096;

/// Result codes in word 0 of the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    Ok = 0,
    /// The stanza is not for this identity (authentication failed).
    NotMine = 1,
    /// The caller may not use the age app.
    Refused = 2,
    /// The key service refused or failed (no identity, no master secret).
    NoKey = 3,
    BadInput = 4,
    /// The app did not process the request.
    NoAnswer = 5,
}

impl Status {
    pub fn from_u32(v: u32) -> Status {
        match v {
            0 => Status::Ok,
            1 => Status::NotMine,
            2 => Status::Refused,
            3 => Status::NoKey,
            4 => Status::BadInput,
            _ => Status::NoAnswer,
        }
    }
}

/// Page layout, little-endian:
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 4 | status (out); the client sets it to `NoAnswer` |
/// | 4 | 32 | ephemeral share (in, unwrap) |
/// | 36 | 32 | stanza body: wrapped file key and tag (in, unwrap) |
/// | 68 | 32 | out: recipient public key, or the file key in the first 16 bytes |
pub struct Page;

impl Page {
    pub const STATUS: usize = 0;
    pub const SHARE: usize = 4;
    pub const BODY: usize = 36;
    pub const OUT: usize = 68;
    pub const LEN: usize = 100;

    pub fn status(p: &[u8]) -> Status { Status::from_u32(u32::from_le_bytes(p[0..4].try_into().unwrap())) }

    pub fn set_status(p: &mut [u8], s: Status) { p[0..4].copy_from_slice(&(s as u32).to_le_bytes()); }

    pub fn field(p: &[u8], at: usize) -> [u8; 32] { p[at..at + 32].try_into().unwrap() }
}

/// The age recipient string (`age1…`, Bech32) for an X25519 public key.
pub fn recipient_string(pk: &[u8; 32]) -> alloc_free::Bech32 { alloc_free::bech32("age", pk) }

/// Bech32 (BIP 173) without allocation, enough for age recipients.
pub mod alloc_free {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    /// hrp (up to 16) + '1' + 52 data chars for 32 bytes + 6 checksum.
    pub const MAX: usize = 16 + 1 + 52 + 6;

    pub struct Bech32 {
        buf: [u8; MAX],
        len: usize,
    }

    impl Bech32 {
        pub fn as_str(&self) -> &str { core::str::from_utf8(&self.buf[..self.len]).unwrap() }
    }

    fn polymod(values: impl Iterator<Item = u8>) -> u32 {
        const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        let mut chk: u32 = 1;
        for v in values {
            let b = chk >> 25;
            chk = (chk & 0x1ffffff) << 5 ^ v as u32;
            for (i, g) in GEN.iter().enumerate() {
                if (b >> i) & 1 == 1 {
                    chk ^= g;
                }
            }
        }
        chk
    }

    /// 8-bit bytes to 5-bit groups, padded.
    fn to5(data: &[u8], out: &mut [u8; 64]) -> usize {
        let (mut acc, mut bits, mut n) = (0u32, 0u32, 0);
        for &b in data {
            acc = acc << 8 | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out[n] = (acc >> bits & 31) as u8;
                n += 1;
            }
        }
        if bits > 0 {
            out[n] = (acc << (5 - bits) & 31) as u8;
            n += 1;
        }
        n
    }

    /// Encodes up to 32 bytes under a lowercase hrp of up to 16 characters.
    pub fn bech32(hrp: &str, data: &[u8]) -> Bech32 {
        assert!(hrp.len() <= 16 && data.len() <= 32);
        let mut d5 = [0u8; 64];
        let n = to5(data, &mut d5);
        let hrp = hrp.as_bytes();
        let expand = hrp.iter().map(|c| c >> 5).chain([0]).chain(hrp.iter().map(|c| c & 31));
        let pm = polymod(expand.chain(d5[..n].iter().copied()).chain([0; 6])) ^ 1;
        let mut out = Bech32 { buf: [0; MAX], len: 0 };
        let mut push = |c: u8| {
            out.buf[out.len] = c;
            out.len += 1;
        };
        hrp.iter().for_each(|&c| push(c));
        push(b'1');
        d5[..n].iter().for_each(|&v| push(CHARSET[v as usize]));
        (0..6).for_each(|i| push(CHARSET[(pm >> (5 * (5 - i)) & 31) as usize]));
        out
    }
}

/// Client for the age app.
#[cfg(feature = "std")]
pub struct Age {
    conn: xous::CID,
}

#[cfg(feature = "std")]
impl Age {
    /// Connects if the age app runs in this image.
    pub fn connect(xns: &xous_names::XousNames) -> Option<Self> {
        xns.request_connection(SERVER_NAME).ok().map(|conn| Age { conn })
    }

    fn call(&self, op: usize, share: &[u8; 32], body: &[u8; 32]) -> Result<[u8; 32], Status> {
        let mut page = xous::map_memory(None, None, PAGE, xous::MemoryFlags::R | xous::MemoryFlags::W)
            .map_err(|_| Status::NoAnswer)?;
        let p = unsafe { page.as_slice_mut::<u8>() };
        Page::set_status(p, Status::NoAnswer);
        p[Page::SHARE..Page::SHARE + 32].copy_from_slice(share);
        p[Page::BODY..Page::BODY + 32].copy_from_slice(body);
        let sent = xous::send_message(
            self.conn,
            xous::Message::new_lend_mut(op, page, None, xous::MemorySize::new(PAGE)),
        );
        let p = unsafe { page.as_slice::<u8>() };
        let (status, out) = (Page::status(p), Page::field(p, Page::OUT));
        // the page held key material on the way back
        unsafe { page.as_slice_mut::<u8>()[..Page::LEN].fill(0) };
        xous::unmap_memory(page).ok();
        match (sent, status) {
            (Ok(_), Status::Ok) => Ok(out),
            (Ok(_), s) => Err(s),
            (Err(_), _) => Err(Status::NoAnswer),
        }
    }

    /// The X25519 public key of the age identity.
    pub fn recipient(&self) -> Result<[u8; 32], Status> { self.call(OP_RECIPIENT, &[0; 32], &[0; 32]) }

    /// Unwraps an X25519 stanza: `share` is its argument, `body` its 32-byte body.
    pub fn unwrap(&self, share: &[u8; 32], body: &[u8; 32]) -> Result<[u8; 16], Status> {
        self.call(OP_UNWRAP, share, body).map(|o| o[..16].try_into().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::alloc_free::bech32;

    #[test]
    fn bip173_vectors() {
        assert_eq!(bech32("a", &[]).as_str(), "a12uel5l");
        // data 0..31 as 5-bit values is these 20 bytes
        let bytes: [u8; 20] = [
            0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf, 0x84, 0x65, 0x3a, 0x56, 0xd7, 0xc6,
            0x75, 0xbe, 0x77, 0xdf,
        ];
        assert_eq!(bech32("abcdef", &bytes).as_str(), "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw");
    }
}
