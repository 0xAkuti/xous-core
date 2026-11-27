//! Tests about the system's life cycle rather than memory: can an app reset the chip, and can
//! a PID that belonged to a boot process be handed to a new process after that one dies?
//!
//! `reboot` really resets the board if the hole is open (it lands in boot1 with bootwait on, and
//! `boot` from the bridge brings Xous back). `exit` ends this probe so that the console can
//! check, with `probe spawn`, whether the kernel gives PID 9 to the next process it creates.

use crate::{Report, say};

pub fn reboot(r: &mut Report) {
    say!(r, "== reboot: SoC reset from an app ==");
    let xns = xous_names::XousNames::new().unwrap();
    let susres = match susres::Susres::new_without_hook(&xns) {
        Ok(s) => s,
        Err(e) => {
            say!(r, "  connect to susres: refused ({:?})", e);
            return;
        }
    };
    say!(r, "  connect to susres: granted");
    match susres.reboot(true) {
        Ok(()) => say!(r, "  RebootRequest + RebootSocConfirm: sent"),
        Err(e) => say!(r, "  RebootRequest + RebootSocConfirm: failed to send ({:?})", e),
    }
    // the reset is immediate when accepted; if this process is still here a second later, it was not
    let tt = ticktimer::Ticktimer::new().unwrap();
    tt.sleep_ms(1000).ok();
    say!(r, "VERDICT: still running 1 s later. The reset was refused.");
}

pub fn exit_note(r: &mut Report) {
    say!(r, "== exit: bao-probe ends now; its PID {} is free ==", xous::process::id());
    say!(r, "  run `probe spawn` to see which PID the next new process gets");
}
