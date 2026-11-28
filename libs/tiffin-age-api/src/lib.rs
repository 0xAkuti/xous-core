//! Frame protocol of the Tiffin age app (tiffin-apps `apps/age`, Tiffin `docs/age.md`).
//!
//! The app holds an age X25519 identity in the key service (purpose [`PURPOSE`]) and unwraps
//! X25519 recipient stanzas on the device: the host gets the 16-byte file key, never the
//! private key or the X25519 shared secret. The host reaches it through the USB router as
//! app [`APP_ID`].

#![no_std]

/// App id the host addresses through the USB router.
pub const APP_ID: &str = "io.github.0xakuti.tiffin.age";
/// Key service purpose of the age identity.
pub const PURPOSE: &str = "age";

/// Request ops (first payload byte).
pub const OP_RECIPIENT: u8 = 1;
/// Followed by the stanza's ephemeral share (32) and body (32).
pub const OP_UNWRAP: u8 = 2;

/// Result codes (first reply byte). `Ok` is followed by, for recipient: the X25519 public
/// key (32) and this app's identity (32), which the host pins as `io.github.0xakuti.tiffin.age@<hex>` so
/// frames never reach another app claiming the same id; for unwrap: the 16-byte file key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = 0,
    /// The stanza is not for this identity (authentication failed).
    NotMine = 1,
    /// The key service refused or failed (no identity, no master secret).
    NoKey = 3,
    BadInput = 4,
}

/// A parsed request.
pub enum Request {
    Recipient,
    Unwrap { share: [u8; 32], body: [u8; 32] },
}

impl Request {
    pub fn parse(p: &[u8]) -> Option<Request> {
        match (p.first()?, p.len()) {
            (&OP_RECIPIENT, 1) => Some(Request::Recipient),
            (&OP_UNWRAP, 65) => Some(Request::Unwrap {
                share: p[1..33].try_into().unwrap(),
                body: p[33..65].try_into().unwrap(),
            }),
            _ => None,
        }
    }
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

#[cfg(test)]
mod tests {
    use super::alloc_free::bech32;
    use super::Request;

    #[test]
    fn parses_requests() {
        assert!(matches!(Request::parse(&[1]), Some(Request::Recipient)));
        assert!(Request::parse(&[1, 0]).is_none());
        let mut u = [7u8; 65];
        u[0] = 2;
        assert!(matches!(Request::parse(&u), Some(Request::Unwrap { share, body }) if share == [7; 32] && body == [7; 32]));
        assert!(Request::parse(&u[..64]).is_none());
        assert!(Request::parse(&[]).is_none());
    }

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
