//! `BaoA`: a developer-signed Bao app manifest, bound to the detached app at `index`.
//! Format: `bao_manifest` (Bao `docs/app-identity.md`).

use std::fmt;
use std::io;

use crate::xous_arguments::{XousArgument, XousArgumentCode, XousSize};

pub struct BaoA {
    index: u32,
    manifest: bao_manifest::Manifest,
}

impl BaoA {
    pub fn new(index: u32, manifest: bao_manifest::Manifest) -> Self { BaoA { index, manifest } }
}

impl fmt::Display for BaoA {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "    BaoA: app {} = {:?}", self.index, self.manifest)
    }
}

impl XousArgument for BaoA {
    fn code(&self) -> XousArgumentCode { u32::from_le_bytes(bao_manifest::TAG) }

    fn length(&self) -> XousSize { bao_manifest::TAG_LEN as XousSize }

    fn serialize(&self, output: &mut dyn io::Write) -> io::Result<usize> {
        output.write_all(&self.manifest.to_tag(self.index))?;
        Ok(bao_manifest::TAG_LEN)
    }
}
