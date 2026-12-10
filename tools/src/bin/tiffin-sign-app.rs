//! Signs a Tiffin app: binds an app id and permissions to the code of one app ELF with the
//! developer's ed25519 key, producing the 240-byte manifest that `xous-create-detached-app
//! --manifest` embeds. Specification: Tiffin `docs/app-identity.md`.
//!
//!   tiffin-sign-app keygen <keyfile>
//!   tiffin-sign-app pubkey <keyfile>
//!   tiffin-sign-app sign <keyfile> <elf> <app-id> <app-version> <permissions> <ram> <out>
//!
//! `<keyfile>` holds the 32-byte ed25519 secret as hex. `<permissions>` is a comma list of
//! names from `tiffin_manifest::perm::NAMES` (or "none"). `<ram>` is the RAM the app may hold beyond its code and data,
//! such as `192K` (Tiffin `docs/ram.md`).

use std::fs;
use std::io::Write;

use tiffin_manifest::{Manifest, perm};
use ed25519_dalek::{Signer, SigningKey};
use sha2::Sha512;
use xous_tools::tiffin::elf_code_hash;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn load_key(path: &str) -> Res<SigningKey> {
    let text = fs::read_to_string(path)?;
    let text = text.trim();
    if text.len() != 64 {
        return Err(format!("{path}: expected 64 hex digits").into());
    }
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)?;
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }

fn parse_perms(s: &str) -> Res<u32> {
    let mut p = 0;
    for name in s.split(',').filter(|n| !n.is_empty() && *n != "none") {
        let (_, bit) = perm::NAMES
            .iter()
            .find(|(n, _)| *n == name)
            .ok_or_else(|| format!("unknown permission {name}"))?;
        p |= bit;
    }
    Ok(p)
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        ["keygen", path] => {
            if fs::metadata(path).is_ok() {
                return Err(format!("{path} exists; not overwriting a key").into());
            }
            let key = SigningKey::generate(&mut rand::rngs::OsRng);
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            writeln!(f, "{}", hex(&key.to_bytes()))?;
            println!("{}", hex(key.verifying_key().as_bytes()));
        }
        ["pubkey", path] => println!("{}", hex(load_key(path)?.verifying_key().as_bytes())),
        ["image", elf, out] => {
            let img = xous_tools::tiffin::elf_runtime_image(elf)?;
            std::fs::write(out, &img)?;
            println!("{out}: runtime image, {} bytes, code hash {}", img.len(), &hex(&xous_tools::tiffin::elf_code_hash(elf)?)[..16]);
        }
        ["sign", key, elf, app_id, version, perms, ram, out] => {
            let key = load_key(key)?;
            let kib: usize = ram.strip_suffix(['K', 'k']).ok_or("ram: want a size in KiB, such as 192K")?.parse()?;
            let mut m = Manifest::new(
                app_id.as_bytes(),
                version.parse()?,
                parse_perms(perms)?,
                kib * 1024,
                key.verifying_key().to_bytes(),
                elf_code_hash(elf)?,
            )
            .map_err(|e| format!("{e:?}: app id must be 1-64 chars of [a-z0-9.-], ram 4K-256M"))?;
            let (msg, n) = m.signed_message();
            m.signature = key.sign(&msg[..n]).to_bytes();
            fs::write(out, &*m.to_bytes())?;
            println!(
                "{} v{} identity {} code {}",
                app_id,
                m.app_version,
                hex(&m.identity::<Sha512>()),
                &hex(&m.code_hash)[..16]
            );
        }
        _ => {
            eprintln!(
                "usage: tiffin-sign-app keygen <keyfile> | pubkey <keyfile> | image <elf> <out> | sign <keyfile> <elf> <app-id> <app-version> <permissions> <ram> <out>"
            );
            std::process::exit(2);
        }
    }
    Ok(())
}
