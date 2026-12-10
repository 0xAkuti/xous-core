//! Tiffin wallet keys (Tiffin `docs/recovery.md`, `docs/app-identity.md`): the BIP39 seed of the
//! device's recovery phrase, the root of every key on the device, and hardened branches of it for
//! wallet apps (BIP32 on secp256k1, SLIP-10 on ed25519 and NIST P-256), so the accounts match what
//! other wallets make from the same words.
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
/// A node: private key || chain code.
pub const NODE_LEN: usize = 64;
/// Longest phrase: 24 words of up to 8 letters and the spaces between them.
const MAX_MNEMONIC: usize = 24 * 9;
const HARDENED: u32 = 0x8000_0000;
/// secp256k1's group order, big endian.
const N_K1: [u8; 32] = [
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

/// NIST P-256's group order, big endian.
const N_P256: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The curves a wallet path's keys are on, and how they are derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// BIP32.
    Secp256k1,
    /// SLIP-10: every step hardened, the key is the IL half as it is.
    Ed25519,
    /// SLIP-10: BIP32's arithmetic with P-256's order, and its retry where BIP32 gives up.
    Nist256p1,
}

impl Curve {
    fn seed_key(self) -> &'static [u8] {
        match self {
            Curve::Secp256k1 => b"Bitcoin seed",
            Curve::Ed25519 => b"ed25519 seed",
            Curve::Nist256p1 => b"Nist256p1 seed",
        }
    }
}

/// `a + b mod n` for `a, b < n`, big endian.
fn add_mod_n(a: &[u8; 32], b: &[u8; 32], n: &[u8; 32]) -> [u8; 32] {
    let mut sum = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        sum[i] = s as u8;
        carry = s >> 8;
    }
    if carry != 0 || !less_than(&sum, n) {
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = sum[i] as i16 - n[i] as i16 - borrow;
            sum[i] = d as u8;
            borrow = (d < 0) as i16;
        }
    }
    sum
}

fn less_than(k: &[u8; 32], n: &[u8; 32]) -> bool {
    for i in 0..32 {
        if k[i] != n[i] {
            return k[i] < n[i];
        }
    }
    false
}

fn valid_key(k: &[u8; 32], n: &[u8; 32]) -> bool { less_than(k, n) && k.iter().any(|&b| b != 0) }

fn hmac512(key: &[u8], data: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes any key length");
    for d in data {
        mac.update(d);
    }
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// The node at the hardened path `m/i'/j'/...` (`path` without the hardened bit) of `seed` on
/// `curve`: private key || chain code. `None` for an index with the hardened bit, or in the
/// (2^-127) case BIP32 calls invalid on secp256k1.
pub fn hardened_node(curve: Curve, seed: &[u8; SEED_LEN], path: &[u32]) -> Option<Zeroizing<[u8; NODE_LEN]>> {
    let mut node = hmac512(curve.seed_key(), &[seed]);
    match curve {
        Curve::Secp256k1 if !valid_key(node[..32].try_into().unwrap(), &N_K1) => return None,
        Curve::Nist256p1 => {
            // SLIP-10: hash again until the key is valid
            while !valid_key(node[..32].try_into().unwrap(), &N_P256) {
                node = hmac512(curve.seed_key(), &[&node[..]]);
            }
        }
        _ => {}
    }
    for &index in path {
        if index >= HARDENED {
            return None;
        }
        let i = (index | HARDENED).to_be_bytes();
        let (key, chain) = node.split_at(32);
        let mut out = hmac512(chain, &[&[0u8], key, &i]);
        match curve {
            Curve::Ed25519 => {}
            Curve::Secp256k1 => {
                let il: &[u8; 32] = out[..32].try_into().unwrap();
                if !less_than(il, &N_K1) {
                    return None;
                }
                let mut child = add_mod_n(il, key.try_into().unwrap(), &N_K1);
                if !valid_key(&child, &N_K1) {
                    child.zeroize();
                    return None;
                }
                out[..32].copy_from_slice(&child);
                child.zeroize();
            }
            Curve::Nist256p1 => {
                let child = p256_child(chain, key.try_into().unwrap(), &i, out);
                out = child;
            }
        }
        node = out;
    }
    Some(node)
}

/// SLIP-10's step on P-256 from `out = HMAC(chain, 0 || key || i)`: the child key || chain code,
/// with `HMAC(chain, 1 || IR || i)` again while IL is too big or the child key is zero.
fn p256_child(chain: &[u8], key: &[u8; 32], i: &[u8; 4], mut out: Zeroizing<[u8; 64]>) -> Zeroizing<[u8; 64]> {
    loop {
        let il: &[u8; 32] = out[..32].try_into().unwrap();
        if less_than(il, &N_P256) {
            let mut child = add_mod_n(il, key, &N_P256);
            if child.iter().any(|&b| b != 0) {
                out[..32].copy_from_slice(&child);
                child.zeroize();
                return out;
            }
        }
        out = hmac512(chain, &[&[1u8], &out[32..], i]);
    }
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
        let child = add_mod_n(c[..32].try_into().unwrap(), key.try_into().unwrap(), &N_K1);
        assert_eq!(hex(&child), "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea");
        assert_eq!(hex(&c[32..]), "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141");
        // "abandon ... about": m/44'/60' and m/44'/60'/0' (checked with an independent
        // implementation, Python's hashlib and integers)
        let s = seed(&[0u8; 16]).unwrap();
        let n = hardened_node(Curve::Secp256k1, &s, &[44, 60]).unwrap();
        assert_eq!(hex(&n[..32]), "eea62fd3712ad7ff27f7145280d07f0041a51ef2f35432d6b488cb294cf79bef");
        assert_eq!(hex(&n[32..]), "ff0603122d4dc5bf9b36606ef1b1b6e5a6c9e79fc6a4b08f7e871eee10457a71");
        let n = hardened_node(Curve::Secp256k1, &s, &[44, 60, 0]).unwrap();
        assert_eq!(hex(&n[..32]), "e9b91c428e679f857fbfa0203440eaeaabb0ca46d80e70b6aa6250696ac0dfc7");
        assert_eq!(hex(&n[32..]), "d882718b7a42806803eeb17f7483f20620611adb88fc943c898dc5aba94c2819");
        assert!(hardened_node(Curve::Secp256k1, &s, &[HARDENED]).is_none());
    }

    #[test]
    fn slip10_vectors() {
        // SLIP-10 test vector 1 (seed 000102...0f), through the master step and the children
        let seed16 = unhex("000102030405060708090a0b0c0d0e0f");
        let m = hmac512(Curve::Ed25519.seed_key(), &[&seed16]);
        assert_eq!(hex(&m[..32]), "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7");
        assert_eq!(hex(&m[32..]), "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb");
        let mut n = m;
        for i in [0u32, 1, 2] {
            let (k, c) = n.split_at(32);
            n = hmac512(c, &[&[0u8], k, &(i | HARDENED).to_be_bytes()]);
        }
        assert_eq!(hex(&n[..32]), "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9");
        let m = hmac512(Curve::Nist256p1.seed_key(), &[&seed16]);
        assert_eq!(hex(&m[..32]), "612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2");
        assert_eq!(hex(&m[32..]), "beeb672fe4621673f722f38529c07392fecaa61015c80c34f29ce8b41b3cb6ea");
        let i = HARDENED.to_be_bytes();
        let c = p256_child(&m[32..], m[..32].try_into().unwrap(), &i, hmac512(&m[32..], &[&[0u8], &m[..32], &i]));
        assert_eq!(hex(&c[..32]), "6939694369114c67917a182c59ddb8cafc3004e63ca5d3b84403ba8613debc0c");
        assert_eq!(hex(&c[32..]), "3460cea53e6a6bb5fb391eeef3237ffd8724bf0a40e94943c98b83825342ee11");
        // "abandon ... about" (checked with Python's hmac and integers): Solana's first account
        // and a P-256 one
        let s = seed(&[0u8; 16]).unwrap();
        let n = hardened_node(Curve::Ed25519, &s, &[44, 501, 0, 0]).unwrap();
        assert_eq!(hex(&n[..32]), "37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445");
        assert_eq!(hex(&n[32..]), "fb304a2a20f3d97f5240150cd6261a3f7d52e0981381f2c1f935d124d827de83");
        let n = hardened_node(Curve::Nist256p1, &s, &[44, 888, 0]).unwrap();
        assert_eq!(hex(&n[..32]), "115772caa648b226e9cd33491e41075633f3c8896bb278a8f3d50db9d80e91c0");
        assert_eq!(hex(&n[32..]), "6cfc25e512f5a95f95fa73c44bcd53bbd673d5ac75ca89e84d02422fafc2bf25");
        // the same numbers on another curve are other keys
        assert_ne!(hardened_node(Curve::Secp256k1, &s, &[44, 501]).unwrap()[..], hardened_node(Curve::Ed25519, &s, &[44, 501]).unwrap()[..]);
        assert!(hardened_node(Curve::Ed25519, &s, &[HARDENED]).is_none());
    }

    #[test]
    fn p256_retry() {
        // IL past the order: hash again with 1 || IR || i
        let (chain, key, i) = ([3u8; 32], [1u8; 32], 7u32.to_be_bytes());
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&N_P256);
        out[32..].fill(9);
        let again = hmac512(&chain, &[&[1u8], &[9u8; 32], &i]);
        let want = add_mod_n(again[..32].try_into().unwrap(), &key, &N_P256);
        let c = p256_child(&chain, &key, &i, out);
        assert_eq!((&c[..32], &c[32..]), (&want[..], &again[32..]));
        // a zero child: IL = n - key
        let mut out = Zeroizing::new([0u8; 64]);
        let mut neg = N_P256;
        neg[31] -= 1; // key 1
        out[..32].copy_from_slice(&neg);
        let mut one = [0u8; 32];
        one[31] = 1;
        let again = hmac512(&chain, &[&[1u8], &[0u8; 32], &i]);
        assert_eq!(&p256_child(&chain, &one, &i, out)[32..], &again[32..]);
    }

    #[test]
    fn modular_addition() {
        for n in [N_K1, N_P256] {
            let mut n_minus_1 = n;
            n_minus_1[31] -= 1;
            let mut one = [0u8; 32];
            one[31] = 1;
            assert_eq!(add_mod_n(&n_minus_1, &one, &n), [0u8; 32]);
            let mut two = [0u8; 32];
            two[31] = 2;
            assert_eq!(add_mod_n(&n_minus_1, &two, &n), one);
            assert_eq!(add_mod_n(&n_minus_1, &n_minus_1, &n)[31], n[31] - 2);
            assert!(!valid_key(&n, &n) && !valid_key(&[0u8; 32], &n) && valid_key(&one, &n));
        }
    }
}
