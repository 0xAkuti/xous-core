//! RFC 4226 / RFC 6238 one-time codes, and the account record the Bao TOTP app seals
//! (Bao `docs/totp.md`).

#![no_std]
extern crate alloc;

use alloc::vec::Vec;

use hmac::{Hmac, Mac};
use zeroize::Zeroize;

pub const MAX_SECRET: usize = 64;
pub const SHA1: u8 = 1;
pub const SHA256: u8 = 2;
pub const SHA512: u8 = 3;

/// Account record: algo u8, digits u8 (6-8), period u16le (seconds), secret (1-64 bytes).
pub struct Account {
    pub algo: u8,
    pub digits: u8,
    pub period: u16,
    pub secret: Vec<u8>,
}

impl Drop for Account {
    fn drop(&mut self) { self.secret.zeroize(); }
}

impl Account {
    pub fn parse(p: &[u8]) -> Option<Account> {
        let (algo, digits) = (*p.first()?, *p.get(1)?);
        let period = u16::from_le_bytes(p.get(2..4)?.try_into().ok()?);
        let secret = p.get(4..)?;
        let ok = (SHA1..=SHA512).contains(&algo)
            && (6..=8).contains(&digits)
            && period > 0
            && (1..=MAX_SECRET).contains(&secret.len());
        ok.then(|| Account { algo, digits, period, secret: secret.to_vec() })
    }

    /// The code for `unix_time`, and the seconds left in its period.
    pub fn code(&self, unix_time: u64) -> (u32, u16) {
        let counter = (unix_time / self.period as u64).to_be_bytes();
        let left = self.period - (unix_time % self.period as u64) as u16;
        (hotp(self.algo, &self.secret, &counter, self.digits), left)
    }
}

macro_rules! mac {
    ($d:ty, $key:expr, $msg:expr) => {{
        let mut m = <Hmac<$d> as Mac>::new_from_slice($key).expect("HMAC takes any key length");
        m.update($msg);
        m.finalize().into_bytes().to_vec()
    }};
}

/// RFC 4226 HOTP with dynamic truncation.
pub fn hotp(algo: u8, secret: &[u8], counter: &[u8; 8], digits: u8) -> u32 {
    let mut mac = match algo {
        SHA1 => mac!(sha1::Sha1, secret, counter),
        SHA256 => mac!(sha2::Sha256, secret, counter),
        _ => mac!(sha2::Sha512, secret, counter),
    };
    let off = (mac[mac.len() - 1] & 0xf) as usize;
    let bin = u32::from_be_bytes(mac[off..off + 4].try_into().unwrap()) & 0x7fff_ffff;
    mac.zeroize();
    bin % 10u32.pow(digits as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(algo: u8, secret: &[u8]) -> Account { Account { algo, digits: 8, period: 30, secret: secret.to_vec() } }

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B
        let sha1 = acct(SHA1, b"12345678901234567890");
        let sha256 = acct(SHA256, b"12345678901234567890123456789012");
        let sha512 = acct(SHA512, b"1234567890123456789012345678901234567890123456789012345678901234");
        for (t, a, b, c) in [
            (59u64, 94287082, 46119246, 90693936),
            (1111111109, 7081804, 68084774, 25091201),
            (1111111111, 14050471, 67062674, 99943326),
            (1234567890, 89005924, 91819424, 93441116),
            (2000000000, 69279037, 90698825, 38618901),
            (20000000000, 65353130, 77737706, 47863826),
        ] {
            assert_eq!(sha1.code(t).0, a, "sha1 t={t}");
            assert_eq!(sha256.code(t).0, b, "sha256 t={t}");
            assert_eq!(sha512.code(t).0, c, "sha512 t={t}");
        }
        assert_eq!(sha1.code(59).1, 1);
    }

    #[test]
    fn rfc4226_vectors() {
        let want = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp(SHA1, b"12345678901234567890", &(i as u64).to_be_bytes(), 6), *w);
        }
    }

    #[test]
    fn parses_records() {
        assert!(Account::parse(&[1, 6, 30, 0, 0xaa]).is_some());
        assert!(Account::parse(&[4, 6, 30, 0, 0xaa]).is_none());
        assert!(Account::parse(&[1, 9, 30, 0, 0xaa]).is_none());
        assert!(Account::parse(&[1, 6, 0, 0, 0xaa]).is_none());
        assert!(Account::parse(&[1, 6, 30, 0]).is_none());
    }
}
