//! `TfnA`: a developer-signed Tiffin app manifest, bound to the detached app at `index`.
//! Format: `tiffin_manifest` (Tiffin `docs/app-identity.md`).

use std::fmt;
use std::io;

use crate::xous_arguments::{XousArgument, XousArgumentCode, XousSize};

pub struct TfnA {
    index: u32,
    manifest: tiffin_manifest::Manifest,
}

impl TfnA {
    pub fn new(index: u32, manifest: tiffin_manifest::Manifest) -> Self { TfnA { index, manifest } }
}

impl fmt::Display for TfnA {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "    TfnA: app {} = {:?}", self.index, self.manifest)
    }
}

impl XousArgument for TfnA {
    fn code(&self) -> XousArgumentCode { u32::from_le_bytes(tiffin_manifest::TAG) }

    fn length(&self) -> XousSize { (4 + self.manifest.len()) as XousSize }

    fn serialize(&self, output: &mut dyn io::Write) -> io::Result<usize> {
        let tag = self.manifest.to_tag(self.index);
        output.write_all(&tag)?;
        Ok(tag.len())
    }
}
