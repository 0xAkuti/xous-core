//! Day-1 check #4 follow-up: what does the stock keystore give an arbitrary app?
//!
//! Reads app-key slots through `AppKeyOp` with no credentials. With `write`, stores a fixed
//! marker in the last app-key index (1535, RRAM data slot 1919) so a later read, after a
//! reboot, shows whether app keys persist. dabao-console uses indices 0..123 for its BIO
//! loader; 1535 is far from those.

use crate::{Report, say};

const MARKER_INDEX: usize = 1535;
const MARKER: &[u8; 32] = b"bao-probe persistence marker v1\0";
const READ_INDICES: &[usize] = &[0, 1, 2, 3, MARKER_INDEX, 1536];

fn short(d: &[u8; 32]) -> String {
    if d == MARKER {
        return "== bao-probe marker".to_string();
    }
    let head: String = d[..8].iter().map(|b| format!("{:02x}", b)).collect();
    let state = if d.iter().all(|b| *b == 0) {
        " (all zero)"
    } else if d.iter().all(|b| *b == 0xff) {
        " (all ff)"
    } else {
        ""
    };
    format!("{}..{}", head, state)
}

pub fn run(r: &mut Report, write: bool) {
    say!(r, "== keys: stock keystore from an unprivileged app ==");
    let xns = xous_names::XousNames::new().unwrap();
    // non-blocking lookup first: a connection limit would make the blocking client hang
    match xns.request_connection(KEYSTORE_NAME) {
        Ok(_) => say!(r, "  connect to keystore: granted"),
        Err(e) => {
            say!(r, "  connect to keystore: refused ({:?})", e);
            return;
        }
    }
    let ks = keystore::Keystore::new(&xns);

    match ks.bao_whoami() {
        Ok(id) if id.verified() => say!(
            r,
            "  whoami: {} v{} (verified), identity {}, perms {:#x}",
            id.app_id(),
            id.app_version,
            short(&id.identity),
            id.permissions
        ),
        Ok(id) => say!(r, "  whoami: no identity (status {})", id.status),
        Err(e) => say!(r, "  whoami: failed ({:?})", e),
    }

    if write {
        match ks.write_app_key(MARKER_INDEX, MARKER) {
            Ok(()) => say!(r, "  write marker to app key {}: accepted", MARKER_INDEX),
            Err(e) => say!(r, "  write marker to app key {}: refused ({:?})", MARKER_INDEX, e),
        }
    }
    for &i in READ_INDICES {
        match ks.read_app_key(i) {
            Ok(d) => say!(r, "  read app key {:4} (slot {:4}): {}", i, i + 384, short(&d)),
            Err(e) => say!(r, "  read app key {:4}: refused ({:?})", i, e),
        }
    }
    say!(r, "  is_developer: {:?}", ks.is_developer());
    // other secret-bearing operations the keystore offers any caller
    match ks.get_ephemeral_key() {
        Ok(k) => say!(r, "  get_ephemeral_key: returned {} bytes ({:02x}{:02x}..)", k.len(), k[0], k[1]),
        Err(e) => say!(r, "  get_ephemeral_key: refused ({:?})", e),
    }
    // the domain string is required by the client but ignored by the server (store.rs
    // aes_kwp): every app wraps under the same master key
    let kw = keystore::Keystore::new_key(&xns, "bao-probe");
    match kw.wrap_key(&[0u8; 32]) {
        Ok(w) => say!(r, "  wrap_key (device key-wrap oracle): returned {} bytes", w.len()),
        Err(e) => say!(r, "  wrap_key: refused ({:?})", e),
    }
}

const KEYSTORE_NAME: &str = "_Keystore server_";
