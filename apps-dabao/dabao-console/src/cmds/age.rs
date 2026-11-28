use String;

use crate::{CommonEnv, ShellCmdApi};

/// Host relay for the Bao age app until the USB router exists (Bao `docs/age.md`).
///
///   age recipient                         -> `age: recipient age1...`
///   age unwrap <share hex> <body hex>     -> `age: file-key <hex>` or `age: error <reason>`
///
/// `age-plugin-bao` on the host parses the `age:` lines. The age app accepts these requests
/// because this console's manifest grants `host-console`.
#[derive(Debug)]
pub struct Age {}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

impl<'a> ShellCmdApi<'a> for Age {
    cmd_api!(age);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let help = "age recipient | age unwrap <share hex> <body hex>";
        let Some(age) = bao_age_api::Age::connect(&env.xns) else {
            return Ok(Some(String::from("age: error not-running")));
        };
        let mut words = args.split_whitespace();
        let ret = match (words.next(), words.next(), words.next(), words.next()) {
            (Some("recipient"), None, None, None) => match age.recipient() {
                Ok(pk) => format!("age: recipient {}", bao_age_api::recipient_string(&pk).as_str()),
                Err(e) => format!("age: error {:?}", e),
            },
            (Some("unwrap"), Some(share), Some(body), None) => match (hex32(share), hex32(body)) {
                (Some(share), Some(body)) => match age.unwrap(&share, &body) {
                    Ok(k) => {
                        let hex: String = k.iter().map(|b| format!("{:02x}", b)).collect();
                        format!("age: file-key {}", hex)
                    }
                    Err(e) => format!("age: error {:?}", e),
                },
                _ => String::from("age: error BadInput"),
            },
            _ => String::from(help),
        };
        Ok(Some(ret))
    }
}
