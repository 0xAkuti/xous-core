//! Bao app identities, keystore part (Bao `docs/app-identity.md`). Security-critical.
//!
//! The loader gives this process, in its environment (`BAO_APPS`), the PID and code hash of
//! every detached app, computed over the bytes it mapped. Here the apps' `BaoA` manifests are
//! read from the signed apps image in RRAM (its header page is reserved for this process by
//! the loader) and accepted only if the manifest's code hash equals the loader's and the
//! developer's signature verifies. Any doubt leaves an app without an identity.

use bao_manifest::Manifest;
use keystore_api::bao::{Identity, STATUS_BAD_MANIFEST, STATUS_NO_MANIFEST, STATUS_VERIFIED};

/// First page of the apps image after its signature block: the argument tags.
const APPS_HEADER: usize = bao1x_api::offsets::dabao::APP_RRAM_START + bao1x_api::signatures::SIGBLOCK_LEN;
const PAGE: usize = 4096;

/// (pid, identity) for every detached app. Empty if anything about the inputs is off.
pub fn load_identities() -> Vec<(u8, Identity)> {
    let Ok(hex) = std::env::var("BAO_APPS") else {
        log::warn!("no BAO_APPS from the loader; apps have no identity");
        return Vec::new();
    };
    let Some(table) = keystore_api::bao::parse_table(&hex) else {
        log::error!("BAO_APPS is malformed; apps have no identity");
        return Vec::new();
    };
    let mut ids: Vec<(u8, Identity)> = table
        .iter()
        .map(|(pid, hash)| (*pid, Identity::new(STATUS_NO_MANIFEST, 0, 0, [0; 32], *hash, b"")))
        .collect();

    let page = match xous::map_memory(xous::MemoryAddress::new(APPS_HEADER), None, PAGE, xous::MemoryFlags::R)
    {
        Ok(p) => p,
        Err(e) => {
            log::error!("can't map the apps image header ({:?}); apps have no identity", e);
            return ids;
        }
    };
    let header: &[u8] = unsafe { page.as_slice() };
    let tags = parse_tags(header);
    let inifs = tags.iter().filter(|(name, _)| name == b"IniF").count();
    if inifs != ids.len() {
        // the loader and this page must describe the same apps
        log::error!("apps image has {} apps but the loader listed {}; apps have no identity", inifs, ids.len());
        xous::unmap_memory(page).ok();
        return ids.into_iter().map(|(pid, _)| (pid, Identity::unknown())).collect();
    }

    for (name, data) in tags.iter() {
        if *name != bao_manifest::TAG {
            continue;
        }
        let (index, m) = match Manifest::parse_tag(data) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("unreadable app manifest ({:?}), ignored", e);
                continue;
            }
        };
        let Some((pid, id)) = ids.get_mut(index as usize) else {
            log::warn!("manifest for app {} but there are only {} apps, ignored", index, inifs);
            continue;
        };
        if id.status != STATUS_NO_MANIFEST {
            log::warn!("second manifest for PID {}; it gets no identity", pid);
            id.status = STATUS_BAD_MANIFEST;
            continue;
        }
        *id = match check(&m, &id.code_hash) {
            Ok(()) => Identity::new(
                STATUS_VERIFIED,
                m.app_version,
                m.permissions,
                m.identity::<sha2::Sha512>(),
                id.code_hash,
                m.app_id(),
            ),
            Err(why) => {
                log::warn!("PID {}: manifest rejected ({}); no identity", pid, why);
                Identity::new(STATUS_BAD_MANIFEST, 0, 0, [0; 32], id.code_hash, b"")
            }
        };
    }
    xous::unmap_memory(page).ok();
    ids
}

/// The manifest must describe the code the loader mapped and be signed by the key it names.
fn check(m: &Manifest, loader_hash: &[u8; 64]) -> Result<(), &'static str> {
    if &m.code_hash != loader_hash {
        return Err("code hash does not match the loaded app");
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&m.dev_pubkey).map_err(|_| "bad developer key")?;
    let sig = ed25519_dalek::Signature::from_bytes(&m.signature);
    let (msg, n) = m.signed_message();
    vk.verify_strict(&msg[..n], &sig).map_err(|_| "bad signature")
}

/// Argument tags in the header page: (name, data). Stops at the end of the page, at a zero
/// name, or after the XArg tag's advertised total length.
fn parse_tags(page: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut off = 0;
    let mut end = page.len();
    while off + 8 <= end {
        let name: [u8; 4] = page[off..off + 4].try_into().unwrap();
        let words = u16::from_le_bytes([page[off + 6], page[off + 7]]) as usize;
        let data_end = off + 8 + words * 4;
        if name == [0; 4] || data_end > end {
            break;
        }
        let data = &page[off + 8..data_end];
        if &name == b"XArg" && data.len() >= 4 {
            // first word: total length of all tags, in words
            end = end.min(u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize * 4);
        }
        out.push((name, data));
        off = data_end;
    }
    out
}
