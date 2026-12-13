use String;

use crate::{CommonEnv, ShellCmdApi};

/// Acts as a press of PROG for the user-presence check (usb-bao1x `presence.rs`): answers an
/// app waiting for a press, or else approves the next request within 30 s. `press hold` acts as
/// holding PB1 (pairing, reset, restore; with nothing waiting, it answers the next of those or
/// opens a touch window at the next wait that allows one, within 30 s), `press no` as a touch of the refuse pad, PC1 (refuses what waits, and
/// closes the touch windows). Lets a remote host test without a hand on the board.
///
/// Development only, like the rest of this console: anyone on the serial console can approve.
/// Release images don't include dabao-console.
#[derive(Debug)]
pub struct Press {}

impl<'a> ShellCmdApi<'a> for Press {
    cmd_api!(press);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let _ = env;
        let usb = usb_bao1x::UsbHid::new();
        Ok(Some(String::from(match args.as_str().trim() {
            "hold" => {
                usb.simulate_press(true)?;
                "PB1 hold simulated"
            }
            "no" => {
                usb.simulate_refuse()?;
                "PC1 refuse simulated"
            }
            "" => {
                usb.simulate_press(false)?;
                "PROG press simulated"
            }
            _ => "usage: press [hold|no]",
        })))
    }
}
