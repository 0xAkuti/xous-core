//! bao-totp: RFC 6238 one-time codes (Bao `docs/totp.md`).
//!
//! The app keeps no secrets of its own. At enrollment the host sends an account's secret; the
//! app has the key service seal it under this app's identity (`BaoSeal`, purpose `totp`) and
//! returns the blob, which the host stores. For a code, the host sends the blob and the current
//! time (the Dabao has no battery-backed clock); the app unseals it, computes the code and
//! forgets the secret. A blob is useless anywhere but in this app on this device.
//!
//! Frames (USB router, app `org.bao.totp`), request `op` + data, reply `status` + data:
//!
//! | Op | Request | Reply on Ok |
//! | --- | --- | --- |
//! | 1 info | — | app identity (32): the host pins it before sending a secret |
//! | 2 enroll | algo u8 (1 SHA-1, 2 SHA-256, 3 SHA-512), digits u8 (6-8), period u16le (s), secret (1-64) | sealed blob |
//! | 3 code | unix time u64le, blob | code u32le, digits u8, seconds left in the period u16le |
//!
//! Status: 0 ok, 3 no key (key service refused), 4 bad input, 5 bad blob (not ours, tampered).

use bao_otp::Account;
use keystore_api::bao::KeyResult;
use zeroize::Zeroize;

const PURPOSE: &str = "totp";
const OP_INFO: u8 = 1;
const OP_ENROLL: u8 = 2;
const OP_CODE: u8 = 3;
const ST_OK: u8 = 0;
const ST_NO_KEY: u8 = 3;
const ST_BAD_INPUT: u8 = 4;
const ST_BAD_BLOB: u8 = 5;

fn handle(ks: &keystore::Keystore, p: &[u8]) -> Vec<u8> {
    match (p.first(), p.len()) {
        (Some(&OP_INFO), 1) => match ks.bao_whoami() {
            Ok(id) if id.verified() => [&[ST_OK][..], &id.identity].concat(),
            _ => vec![ST_NO_KEY],
        },
        (Some(&OP_ENROLL), _) => {
            let Some(acct) = Account::parse(&p[1..]) else { return vec![ST_BAD_INPUT] };
            drop(acct);
            match ks.bao_seal(PURPOSE, &p[1..]) {
                Ok(blob) => [&[ST_OK][..], &blob].concat(),
                Err(_) => vec![ST_NO_KEY],
            }
        }
        (Some(&OP_CODE), n) if n > 9 => {
            let t = u64::from_le_bytes(p[1..9].try_into().unwrap());
            let mut plain = match ks.bao_unseal(PURPOSE, &p[9..]) {
                Ok(v) => v,
                Err(KeyResult::BadInput) => return vec![ST_BAD_BLOB],
                Err(_) => return vec![ST_NO_KEY],
            };
            let acct = Account::parse(&plain);
            plain.zeroize();
            let Some(acct) = acct else { return vec![ST_BAD_BLOB] };
            let (code, left) = acct.code(t);
            [&[ST_OK][..], &code.to_le_bytes(), &[acct.digits], &left.to_le_bytes()].concat()
        }
        _ => vec![ST_BAD_INPUT],
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    let ks = keystore::Keystore::new(&xns);
    let usb = usb_bao1x::UsbHid::new();
    log::info!("bao-totp ready, PID {}", xous::process::id());
    loop {
        let mut frame = match usb.frame_listen() {
            Ok(f) => f,
            Err(e) => {
                log::error!("bao-totp: the USB router refused frames ({:?}); stopping", e);
                loop {
                    xous::wait_event();
                }
            }
        };
        let mut out = handle(&ks, &frame.payload);
        frame.payload.zeroize();
        usb.frame_reply(frame.seq, true, &out).ok();
        out.zeroize();
    }
}
