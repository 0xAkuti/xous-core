//! Tiffin sealed storage from another app: a blob sealed by tiffin-totp (purpose `totp`) must not
//! unseal here, even with the same purpose, and the probe's own blob must not unseal under
//! another purpose.

use crate::{Report, say};

pub fn run(r: &mut Report, foreign: &[u8]) {
    say!(r, "== seal: key service sealed storage from the probe ==");
    let xns = xous_names::XousNames::new().unwrap();
    let ks = keystore::Keystore::new(&xns);
    match ks.tiffin_seal("totp", b"probe secret") {
        Ok(blob) => {
            say!(r, "  seal own secret (purpose totp): {} bytes", blob.len());
            match ks.tiffin_unseal("totp", &blob) {
                Ok(p) if p == b"probe secret" => say!(r, "  unseal own blob: ok"),
                other => say!(r, "  unseal own blob: {:?} (bad)", other.map(|p| p.len())),
            }
            match ks.tiffin_unseal("other", &blob) {
                Ok(_) => say!(r, "  unseal own blob as purpose other: accepted (bad)"),
                Err(e) => say!(r, "  unseal own blob as purpose other: refused ({:?})", e),
            }
        }
        Err(e) => say!(r, "  seal: refused ({:?})", e),
    }
    if foreign.is_empty() {
        say!(r, "  (no foreign blob given: probe unseal <hex of a tiffin-totp blob>)");
    } else {
        match ks.tiffin_unseal("totp", foreign) {
            Ok(p) => say!(r, "  unseal tiffin-totp's blob: GOT {} bytes (bad)", p.len()),
            Err(e) => say!(r, "  unseal tiffin-totp's blob ({} bytes): refused ({:?})", foreign.len(), e),
        }
    }
}
