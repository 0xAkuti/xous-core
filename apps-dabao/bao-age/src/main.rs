//! bao-age: an age X25519 identity held by the Bao key service (Bao `docs/age.md`).
//!
//! The private key is the key service's X25519 key for this app and purpose `age`; it never
//! reaches this process. For each X25519 recipient stanza the app asks the key service for
//! the shared secret, derives age's wrap key and opens the stanza here, so the host only ever
//! gets the 16-byte file key.
//!
//! Callers: until the USB router exists the host reaches this app through dabao-console, so
//! only services and apps whose manifest grants `host-console` may call it. Any other app
//! would otherwise have a decryption oracle for the owner's files.

use bao_age_api::{Page, Status, OP_RECIPIENT, OP_UNWRAP, PAGE, PURPOSE, SERVER_NAME};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use keystore_api::bao::KeyResult;
use zeroize::Zeroize;

/// age v1 X25519 recipient type (age spec, "X25519 recipient stanza").
const X25519_INFO: &[u8] = b"age-encryption.org/v1/X25519";

fn may_call(perms: &mut bao1x_hal::board::AppPermissions, sender: Option<xous::PID>) -> bool {
    perms.allows(sender.map(|p| p.get() as u32), bao_manifest::perm::HOST_CONSOLE)
}

/// age's X25519 unwrap with the shared secret computed by the key service.
fn unwrap(ks: &keystore::Keystore, recipient: &[u8; 32], share: &[u8; 32], body: &[u8; 32]) -> Result<[u8; 16], Status> {
    // the key service refuses low-order shares (all-zero shared secret), as age requires
    let mut shared = ks.bao_x25519_agree(PURPOSE, share).map_err(|e| match e {
        KeyResult::BadInput => Status::BadInput,
        _ => Status::NoKey,
    })?;
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(share);
    salt[32..].copy_from_slice(recipient);
    let mut wrap_key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &shared)
        .expand(X25519_INFO, &mut wrap_key)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    shared.zeroize();
    let mut file_key: [u8; 16] = body[..16].try_into().unwrap();
    let tag = Tag::clone_from_slice(&body[16..]);
    let opened = ChaCha20Poly1305::new(Key::from_slice(&wrap_key)).decrypt_in_place_detached(
        &Nonce::default(),
        &[],
        &mut file_key,
        &tag,
    );
    wrap_key.zeroize();
    match opened {
        Ok(()) => Ok(file_key),
        Err(_) => {
            file_key.zeroize();
            Err(Status::NotMine)
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);

    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns.register_name(SERVER_NAME, None).expect("can't register bao-age");
    let ks = keystore::Keystore::new(&xns);
    let mut perms = bao1x_hal::board::AppPermissions::new();
    log::info!("bao-age ready, PID {}", xous::process::id());

    loop {
        let mut msg = xous::receive_message(sid).unwrap();
        let op = msg.body.id();
        let sender = msg.sender.pid();
        let Some(mem) = msg.body.memory_message_mut() else { continue };
        let p: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
        if p.len() < PAGE {
            continue;
        }
        if !may_call(&mut perms, sender) {
            log::warn!("bao-age: refused opcode {} from PID {:?} (needs host-console)", op, sender);
            Page::set_status(p, Status::Refused);
            continue;
        }
        let recipient = match ks.bao_x25519_public(PURPOSE) {
            Ok(r) => r,
            Err(e) => {
                log::warn!("bao-age: no age key from the key service: {:?}", e);
                Page::set_status(p, Status::NoKey);
                continue;
            }
        };
        let out = match op {
            OP_RECIPIENT => Ok(recipient),
            OP_UNWRAP => {
                let (share, body) = (Page::field(p, Page::SHARE), Page::field(p, Page::BODY));
                unwrap(&ks, &recipient, &share, &body).map(|k| {
                    let mut o = [0u8; 32];
                    o[..16].copy_from_slice(&k);
                    o
                })
            }
            _ => Err(Status::BadInput),
        };
        match out {
            Ok(mut o) => {
                p[Page::OUT..Page::OUT + 32].copy_from_slice(&o);
                o.zeroize();
                Page::set_status(p, Status::Ok);
            }
            Err(s) => Page::set_status(p, s),
        }
    }
}
