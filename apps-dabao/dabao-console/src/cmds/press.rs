use String;

use crate::{CommonEnv, ShellCmdApi};

/// Acts as a press of PROG for the user-presence check (usb-bao1x `presence.rs`): answers an
/// app waiting for a press, or else approves the next request within 30 s. Lets a remote host
/// test FIDO without a hand on the board.
///
/// Development only, like the rest of this console: anyone on the serial console can approve.
/// Release images don't include dabao-console.
#[derive(Debug)]
pub struct Press {}

impl<'a> ShellCmdApi<'a> for Press {
    cmd_api!(press);

    fn process(&mut self, _args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let _ = env;
        usb_bao1x::UsbHid::new().simulate_press()?;
        Ok(Some(String::from("PROG press simulated")))
    }
}
