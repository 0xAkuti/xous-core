//! Tiffin app manifests on the host side (Tiffin `docs/app-identity.md`).

use sha2::Sha512;

use crate::elf::{MiniElfFlags, read_minielf};

/// Code hash of an app ELF, over the same bytes `xous-create-detached-app` writes and the
/// loader maps: entry point, section table (`virt`, size with flags in the top byte) and the
/// data of the sections that have bytes in the image.
pub fn elf_code_hash(elf: &str) -> Result<[u8; 64], String> {
    let e = read_minielf(elf).map_err(|err| format!("{elf}: {err:?}"))?;
    // the NOCOPY flag must mean the same thing here and in the loader
    assert_eq!((MiniElfFlags::NOCOPY.bits() as u32) << 24, tiffin_manifest::SECTION_NOCOPY);
    let mut sections = Vec::new();
    for s in &e.sections {
        if s.size >= 1 << 24 {
            return Err(format!("{elf}: section {} too large for the IniF encoding", s.name));
        }
        sections.push((s.virt, s.size | (s.flags.bits() as u32) << 24));
    }
    let n = tiffin_manifest::data_len(sections.iter().copied());
    if n > e.program.len() {
        return Err(format!("{elf}: sections claim {n} bytes but the program has {}", e.program.len()));
    }
    Ok(tiffin_manifest::code_hash::<Sha512>(e.entry_point, sections.iter().copied(), &e.program[..n]))
}

/// Magic of a runtime app image (Tiffin `docs/hot-install.md`).
pub const IMAGE_MAGIC: &[u8; 4] = b"TFNI";

/// The app as the Tiffin app manager loads it at runtime: `"TFNI" || u32le(entry_point) ||
/// u32le(n_sections) || n * (u32le(virt), u32le(size_and_flags)) || data`, where `data` is what
/// `elf_code_hash` hashes, so the manager's hash equals the manifest's.
pub fn elf_runtime_image(elf: &str) -> Result<Vec<u8>, String> {
    let e = read_minielf(elf).map_err(|err| format!("{elf}: {err:?}"))?;
    let mut sections = Vec::new();
    for s in &e.sections {
        if s.size >= 1 << 24 {
            return Err(format!("{elf}: section {} too large for the IniF encoding", s.name));
        }
        sections.push((s.virt, s.size | (s.flags.bits() as u32) << 24));
    }
    let n = tiffin_manifest::data_len(sections.iter().copied());
    if n > e.program.len() {
        return Err(format!("{elf}: sections claim {n} bytes but the program has {}", e.program.len()));
    }
    let mut out = Vec::with_capacity(12 + 8 * sections.len() + n);
    out.extend_from_slice(IMAGE_MAGIC);
    out.extend_from_slice(&e.entry_point.to_le_bytes());
    out.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    for (virt, sf) in &sections {
        out.extend_from_slice(&virt.to_le_bytes());
        out.extend_from_slice(&sf.to_le_bytes());
    }
    out.extend_from_slice(&e.program[..n]);
    Ok(out)
}
