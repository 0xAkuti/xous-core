use String;

use crate::{CommonEnv, ShellCmdApi};

/// Acts as a press of PROG for the user-presence check (usb-bao1x `presence.rs`): answers an
/// app waiting for a press, or else approves the next request within 30 s. `press hold` acts as
/// holding PB1 (pairing, reset, restore). Lets a remote host test without a hand on the board.
///
/// Development only, like the rest of this console: anyone on the serial console can approve.
/// Release images don't include dabao-console.
#[derive(Debug)]
pub struct Press {}

impl<'a> ShellCmdApi<'a> for Press {
    cmd_api!(press);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let _ = env;
        let hold = args.as_str().trim() == "hold";
        usb_bao1x::UsbHid::new().simulate_press(hold)?;
        Ok(Some(String::from(if hold { "PB1 hold simulated" } else { "PROG press simulated" })))
    }
}
