use String;

use crate::{CommonEnv, ShellCmdApi};

/// Resets the whole SoC. With bootwait enabled (the factory default), the board then stops
/// in the boot1 console, which is how a remote host gets back to the bootloader to reflash.
///
/// This is a development convenience: it gives anyone on the serial console a way to drop
/// the board into its bootloader. Release images should not ship it.
#[derive(Debug)]
pub struct Reboot {}

impl<'a> ShellCmdApi<'a> for Reboot {
    cmd_api!(reboot);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let helpstring = "reboot [soc]: reset the whole chip (lands in boot1 if bootwait is enabled)";
        let mut tokens = args.split(' ');
        match tokens.next() {
            None | Some("") | Some("soc") => {}
            _ => return Ok(Some(String::from(helpstring))),
        }
        log::info!("rebooting SoC");
        // let the log line drain over USB before the reset drops the link
        env.ticktimer.sleep_ms(100).ok();
        let susres = susres::Susres::new_without_hook(&env.xns)?;
        // a SoC reset doesn't return; if it does, report the failure
        susres.reboot(true)?;
        Ok(Some(String::from("reboot request was not honored")))
    }
}
