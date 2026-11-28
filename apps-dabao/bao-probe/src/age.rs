//! Is the age app a decryption oracle for other apps? The probe holds `keys` but not
//! `host-console`, so bao-age must refuse it. Also shows the probe's own key for purpose
//! `age`, which must differ from bao-age's recipient (separate identities).

use crate::{Report, say};

pub fn run(r: &mut Report) {
    say!(r, "== age: bao-age from an app without host-console ==");
    let xns = xous_names::XousNames::new().unwrap();
    match bao_age_api::Age::connect(&xns) {
        None => say!(r, "  connect to bao-age: not running or refused"),
        Some(age) => {
            match age.recipient() {
                Ok(pk) => say!(r, "  recipient: answered {} (bad)", bao_age_api::recipient_string(&pk).as_str()),
                Err(e) => say!(r, "  recipient: {:?}", e),
            }
            match age.unwrap(&[9u8; 32], &[0u8; 32]) {
                Ok(_) => say!(r, "  unwrap: returned a file key (bad)"),
                Err(e) => say!(r, "  unwrap: {:?}", e),
            }
        }
    }
    let ks = keystore::Keystore::new(&xns);
    match ks.bao_x25519_public(bao_age_api::PURPOSE) {
        Ok(pk) => say!(r, "  probe's own key for purpose age: {}", bao_age_api::recipient_string(&pk).as_str()),
        Err(e) => say!(r, "  probe's own key for purpose age: refused ({:?})", e),
    }
}
