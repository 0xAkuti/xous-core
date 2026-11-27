//! Bao app manifests on the host side (Bao `docs/app-identity.md`).

use sha2::Sha512;

use crate::elf::{MiniElfFlags, read_minielf};

/// Code hash of an app ELF, over the same bytes `xous-create-detached-app` writes and the
/// loader maps: entry point, section table (`virt`, size with flags in the top byte) and the
/// data of the sections that have bytes in the image.
pub fn elf_code_hash(elf: &str) -> Result<[u8; 64], String> {
    let e = read_minielf(elf).map_err(|err| format!("{elf}: {err:?}"))?;
    // the NOCOPY flag must mean the same thing here and in the loader
    assert_eq!((MiniElfFlags::NOCOPY.bits() as u32) << 24, bao_manifest::SECTION_NOCOPY);
    let mut sections = Vec::new();
    for s in &e.sections {
        if s.size >= 1 << 24 {
            return Err(format!("{elf}: section {} too large for the IniF encoding", s.name));
        }
        sections.push((s.virt, s.size | (s.flags.bits() as u32) << 24));
    }
    let n = bao_manifest::data_len(sections.iter().copied());
    if n > e.program.len() {
        return Err(format!("{elf}: sections claim {n} bytes but the program has {}", e.program.len()));
    }
    Ok(bao_manifest::code_hash::<Sha512>(e.entry_point, sections.iter().copied(), &e.program[..n]))
}
