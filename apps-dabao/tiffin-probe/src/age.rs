//! Can an app without `usb-frames` take frames from the USB router (and so the host's age
//! requests)? The probe holds `keys` but not `usb-frames`, so the router must refuse it. Also
//! shows the probe's own key for purpose `age`, which must differ from tiffin-age's recipient
//! (separate identities).

use crate::{Report, say};

pub fn run(r: &mut Report) {
    say!(r, "== age: USB router and keys from an app without usb-frames ==");
    let usb = usb_bao1x::UsbHid::new();
    match usb.frame_listen() {
        Ok(f) => say!(r, "  frame_listen: got a frame ({} bytes) (bad)", f.payload.len()),
        Err(e) => say!(r, "  frame_listen: {:?}", e),
    }
    match usb.frame_reply(1, true, b"forged") {
        Ok(()) => say!(r, "  frame_reply: sent; the router must drop it (no frame was delivered)"),
        Err(e) => say!(r, "  frame_reply: {:?}", e),
    }
    let xns = xous_names::XousNames::new().unwrap();
    let ks = keystore::Keystore::new(&xns);
    match ks.tiffin_x25519_public(tiffin_age_api::PURPOSE) {
        Ok(pk) => say!(r, "  probe's own key for purpose age: {}", tiffin_age_api::recipient_string(&pk).as_str()),
        Err(e) => say!(r, "  probe's own key for purpose age: refused ({:?})", e),
    }
}
