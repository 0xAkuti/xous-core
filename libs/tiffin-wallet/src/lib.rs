//! Tiffin wallet keys (Tiffin `docs/recovery.md`, `docs/eth.md`): the BIP39 seed of the device's
//! recovery phrase, the root of every key on the device, and BIP32 hardened branches of it for
//! wallet apps, so the accounts match what other wallets make from the same words.
//!
//! The key service runs this once per start (the seed is stored; the words never are) and for
//! each `TiffinWalletNode` request. No passphrase ("25th word"). `no_std`, no allocation.

#![no_std]

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// The BIP39 English word list (SHA-256 checked by the tests).
const WORDS: &str = include_str!("english.txt");
pub const SEED_LEN: usize = 64;
/// A BIP32 node: private key || chain code.
pub const NODE_LEN: usize = 64;
/// Longest phrase: 24 words of up to 8 letters and the spaces between them.
const MAX_MNEMONIC: usize = 24 * 9;
const HARDENED: u32 = 0x8000_0000;
/// secp256k1's group order, big endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// BIP39 entropy lengths: 16 to 32 bytes in steps of 4 (12 to 24 words).
pub fn entropy_len_ok(n: usize) -> bool { (16..=32).contains(&n) && n % 4 == 0 }

fn word(i: usize) -> &'static str { WORDS.lines().nth(i).unwrap_or("") }

/// The phrase of `entropy` (words joined by single spaces, as BIP39 hashes it) into `out`;
/// returns its length.
fn mnemonic(entropy: &[u8], out: &mut [u8; MAX_MNEMONIC]) -> Option<usize> {
    if !entropy_len_ok(entropy.len()) {
        return None;
    }
    let checksum = Sha256::digest(entropy)[0];
    let (words, mut n) = (entropy.len() * 3 / 4, 0);
    for w in 0..words {
        // 11 bits starting at bit w * 11 of entropy || checksum
        let mut v = 0usize;
        for b in w * 11..w * 11 + 11 {
            let byte = if b / 8 < entropy.len() { entropy[b / 8] } else { checksum };
            v = v << 1 | (byte >> (7 - b % 8) & 1) as usize;
        }
        if w > 0 {
            out[n] = b' ';
            n += 1;
        }
        let s = word(v).as_bytes();
        out[n..n + s.len()].copy_from_slice(s);
        n += s.len();
    }
    Some(n)
}

/// PBKDF2-HMAC-SHA512, one 64-byte block.
fn pbkdf2_sha512(password: &[u8], salt: &[&[u8]], rounds: u32) -> Zeroizing<[u8; SEED_LEN]> {
    let prf = Hmac::<Sha512>::new_from_slice(password).expect("HMAC takes any key length");
    let mut mac = prf.clone();
    for s in salt {
        mac.update(s);
    }
    mac.update(&1u32.to_be_bytes());
    let mut u = Zeroizing::new([0u8; SEED_LEN]);
    u.copy_from_slice(&mac.finalize().into_bytes());
    let mut out = Zeroizing::new(*u);
    for _ in 1..rounds {
        let mut mac = prf.clone();
        mac.update(&u[..]);
        u.copy_from_slice(&mac.finalize().into_bytes());
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
    out
}

fn seed_with(entropy: &[u8], passphrase: &str) -> Option<Zeroizing<[u8; SEED_LEN]>> {
    let mut m = Zeroizing::new([0u8; MAX_MNEMONIC]);
    let n = mnemonic(entropy, &mut m)?;
    Some(pbkdf2_sha512(&m[..n], &[b"mnemonic", passphrase.as_bytes()], 2048))
}

/// The BIP39 seed of the phrase `entropy` encodes, with no passphrase: what every BIP39 wallet
/// makes from the same words. `None` for a length BIP39 doesn't have.
pub fn seed(entropy: &[u8]) -> Option<Zeroizing<[u8; SEED_LEN]>> { seed_with(entropy, "") }

/// `a + b mod N` for `a, b < N`, big endian.
fn add_mod_n(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut sum = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        sum[i] = s as u8;
        carry = s >> 8;
    }
    if carry != 0 || !less_than_n(&sum) {
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = sum[i] as i16 - N[i] as i16 - borrow;
            sum[i] = d as u8;
            borrow = (d < 0) as i16;
        }
    }
    sum
}

fn less_than_n(k: &[u8; 32]) -> bool {
    for i in 0..32 {
        if k[i] != N[i] {
            return k[i] < N[i];
        }
    }
    false
}

fn valid_key(k: &[u8; 32]) -> bool { less_than_n(k) && k.iter().any(|&b| b != 0) }

fn hmac512(key: &[u8], data: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes any key length");
    for d in data {
        mac.update(d);
    }
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// The BIP32 node at the hardened path `m/i'/j'/...` (`path` without the hardened bit) of
/// `seed`: private key || chain code. `None` in the (2^-127) case BIP32 calls invalid.
pub fn hardened_node(seed: &[u8; SEED_LEN], path: &[u32]) -> Option<Zeroizing<[u8; NODE_LEN]>> {
    let i = hmac512(b"Bitcoin seed", &[seed]);
    let mut node = Zeroizing::new(*i);
    let key: &[u8; 32] = node[..32].try_into().unwrap();
    if !valid_key(key) {
        return None;
    }
    for &index in path {
        if index >= HARDENED {
            return None;
        }
        let (key, chain) = node.split_at(32);
        let i = hmac512(chain, &[&[0u8], key, &(index | HARDENED).to_be_bytes()]);
        let il: &[u8; 32] = i[..32].try_into().unwrap();
        if !less_than_n(il) {
            return None;
        }
        let mut child = add_mod_n(il, key.try_into().unwrap());
        if !valid_key(&child) {
            child.zeroize();
            return None;
        }
        node[..32].copy_from_slice(&child);
        node[32..].copy_from_slice(&i[32..]);
        child.zeroize();
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::string::String;
    use std::vec::Vec;

    use super::*;

    fn hex(b: &[u8]) -> String { b.iter().map(|x| std::format!("{:02x}", x)).collect() }
    fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

    #[test]
    fn the_word_list_is_bip39s() {
        assert_eq!(hex(&Sha256::digest(WORDS.as_bytes())), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
        assert_eq!(WORDS.lines().count(), 2048);
        assert!(WORDS.lines().all(|w| w.len() <= 8));
    }

    #[test]
    fn bip39_vectors() {
        // the BIP39 reference vectors (passphrase "TREZOR")
        for (entropy, phrase, s) in [
            ("00000000000000000000000000000000",
             "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
             "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"),
            ("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
             "legal winner thank year wave sausage worth useful legal winner thank yellow",
             "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"),
            ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
             "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
             "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad"),
        ] {
            let e = unhex(entropy);
            let mut m = [0u8; MAX_MNEMONIC];
            let n = mnemonic(&e, &mut m).unwrap();
            assert_eq!(core::str::from_utf8(&m[..n]).unwrap(), phrase);
            assert_eq!(hex(&seed_with(&e, "TREZOR").unwrap()[..]), s);
        }
        // and without a passphrase, as the device uses it
        assert_eq!(
            hex(&seed(&[0u8; 16]).unwrap()[..]),
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        );
        assert!(seed(&[0u8; 15]).is_none() && seed(&[0u8; 36]).is_none() && seed(&[0u8; 18]).is_none());
    }

    #[test]
    fn bip32_vectors() {
        // BIP32 test vector 1 (seed 000102...0f is 16 bytes: pad through the 64-byte API by
        // checking the master step directly)
        let i = hmac512(b"Bitcoin seed", &[&unhex("000102030405060708090a0b0c0d0e0f")]);
        let (key, chain) = i.split_at(32);
        let c = hmac512(chain, &[&[0u8], key, &HARDENED.to_be_bytes()]);
        let child = add_mod_n(c[..32].try_into().unwrap(), key.try_into().unwrap());
        assert_eq!(hex(&child), "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea");
        assert_eq!(hex(&c[32..]), "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141");
        // "abandon ... about": m/44'/60' and m/44'/60'/0' (checked with an independent
        // implementation, Python's hashlib and integers)
        let s = seed(&[0u8; 16]).unwrap();
        let n = hardened_node(&s, &[44, 60]).unwrap();
        assert_eq!(hex(&n[..32]), "eea62fd3712ad7ff27f7145280d07f0041a51ef2f35432d6b488cb294cf79bef");
        assert_eq!(hex(&n[32..]), "ff0603122d4dc5bf9b36606ef1b1b6e5a6c9e79fc6a4b08f7e871eee10457a71");
        let n = hardened_node(&s, &[44, 60, 0]).unwrap();
        assert_eq!(hex(&n[..32]), "e9b91c428e679f857fbfa0203440eaeaabb0ca46d80e70b6aa6250696ac0dfc7");
        assert_eq!(hex(&n[32..]), "d882718b7a42806803eeb17f7483f20620611adb88fc943c898dc5aba94c2819");
        assert!(hardened_node(&s, &[HARDENED]).is_none());
    }

    #[test]
    fn modular_addition() {
        let mut n_minus_1 = N;
        n_minus_1[31] -= 1;
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(add_mod_n(&n_minus_1, &one), [0u8; 32]);
        let mut two = [0u8; 32];
        two[31] = 2;
        assert_eq!(add_mod_n(&n_minus_1, &two), one);
        assert_eq!(add_mod_n(&n_minus_1, &n_minus_1)[31], N[31] - 2);
        assert!(!valid_key(&N) && !valid_key(&[0u8; 32]) && valid_key(&one));
    }
}
