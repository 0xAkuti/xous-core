//! Day-1 check #5: what can an app do with the USB device and other system services?
//!
//! Non-destructive only:
//!   - connection checks to services whose names are registered without a limit
//!   - one line written straight onto the CDC port that dabao-console owns
//! Not done here: keystroke injection (would type into the board host) and hooking the
//! serial port (would take the console away from the remote bridge until a reboot).

use crate::{Report, say};

const SERVICES: &[(&str, &str)] = &[
    ("_Xous USB device driver_", "usb: serial, HID keyboard, FIDO"),
    ("_Keystore server_", "keystore"),
    ("_BIO server_", "BIO cores and DMA windows"),
    ("_Suspend/resume manager_", "susres: SoC reset"),
    ("tiffin-probe", "this probe (sanity check)"),
];

pub fn run(r: &mut Report) {
    say!(r, "== usb: services and the shared CDC port ==");
    let xns = xous_names::XousNames::new().unwrap();
    for &(name, what) in SERVICES {
        match xns.request_connection(name) {
            Ok(cid) => say!(r, "  connect {:<28} granted (cid {})  [{}]", name, cid, what),
            Err(e) => say!(r, "  connect {:<28} refused ({:?})  [{}]", name, e, what),
        }
    }

    if xns.request_connection("_Xous USB device driver_").is_err() {
        return;
    }
    let usb = usb_bao1x::UsbHid::new();
    say!(r, "  USB link status: {:?}", usb.status());
    let line = b"\r\n[tiffin-probe] this line was written by an unprivileged app straight onto the console's CDC port\r\n";
    match usb.serial_send(line) {
        Ok(n) => say!(r, "  serial_send onto the console port: {} bytes accepted (look for the [tiffin-probe] line above)", n),
        Err(e) => say!(r, "  serial_send onto the console port: refused ({:?})", e),
    }
    say!(r, "  not tried: SendString/SendKeyCode (types into the host), SerialHook* (steals the console)");
}
