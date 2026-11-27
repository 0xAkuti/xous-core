//! Bao key service wire formats (Bao `docs/app-identity.md`). Fixed byte layouts in a lent
//! page, so neither side needs a serializer.

/// Identity status, as set by the loader.
pub const STATUS_UNKNOWN: u8 = 0; // the caller is not a detached app
pub const STATUS_VERIFIED: u8 = 1;
pub const STATUS_NO_MANIFEST: u8 = 2;
pub const STATUS_BAD_MANIFEST: u8 = 3;

pub const ID_LEN: usize = 32;
pub const MAX_APP_ID: usize = 64;
/// Bytes used in the `BaoWhoAmI` page.
pub const IDENTITY_LEN: usize = 172;

/// One process's app identity.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub status: u8,
    pub app_version: u32,
    pub permissions: u32,
    pub identity: [u8; ID_LEN],
    pub code_hash: [u8; 64],
    app_id_len: u8,
    app_id: [u8; MAX_APP_ID],
}

impl Identity {
    pub const fn unknown() -> Self {
        Identity {
            status: STATUS_UNKNOWN,
            app_version: 0,
            permissions: 0,
            identity: [0; ID_LEN],
            code_hash: [0; 64],
            app_id_len: 0,
            app_id: [0; MAX_APP_ID],
        }
    }

    pub fn app_id(&self) -> &str {
        core::str::from_utf8(&self.app_id[..self.app_id_len as usize]).unwrap_or("?")
    }

    pub fn verified(&self) -> bool { self.status == STATUS_VERIFIED }

    /// Layout: status, app_id_len, 2 zero bytes, app_version, permissions, identity[32],
    /// code_hash[64], app_id[64].
    pub fn write(&self, b: &mut [u8]) {
        b[..IDENTITY_LEN].fill(0);
        b[0] = self.status;
        b[1] = self.app_id_len;
        b[4..8].copy_from_slice(&self.app_version.to_le_bytes());
        b[8..12].copy_from_slice(&self.permissions.to_le_bytes());
        b[12..44].copy_from_slice(&self.identity);
        b[44..108].copy_from_slice(&self.code_hash);
        b[108..172].copy_from_slice(&self.app_id);
    }

    pub fn read(b: &[u8]) -> Option<Self> {
        if b.len() < IDENTITY_LEN || b[1] as usize > MAX_APP_ID {
            return None;
        }
        let mut id = Identity::unknown();
        id.status = b[0];
        id.app_id_len = b[1];
        id.app_version = u32::from_le_bytes(b[4..8].try_into().unwrap());
        id.permissions = u32::from_le_bytes(b[8..12].try_into().unwrap());
        id.identity.copy_from_slice(&b[12..44]);
        id.code_hash.copy_from_slice(&b[44..108]);
        id.app_id.copy_from_slice(&b[108..172]);
        Some(id)
    }
}

/// Parses the loader's `BAO_APPS` table: per detached app in image order, hex of
/// `pid code_hash[64]`. Returns `None` if the value is malformed.
pub fn parse_table(hex: &str) -> Option<Vec<(u8, [u8; 64])>> {
    let h = hex.as_bytes();
    if h.len() % 130 != 0 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = Vec::new();
    for rec in h.chunks_exact(130) {
        let mut bin = [0u8; 65];
        for (i, pair) in rec.chunks_exact(2).enumerate() {
            bin[i] = nib(pair[0])? << 4 | nib(pair[1])?;
        }
        let mut hash = [0u8; 64];
        hash.copy_from_slice(&bin[1..]);
        out.push((bin[0], hash));
    }
    Some(out)
}

impl Identity {
    /// An identity record for a verified manifest.
    pub fn new(status: u8, app_version: u32, permissions: u32, identity: [u8; ID_LEN], code_hash: [u8; 64], app_id: &[u8]) -> Self {
        let mut id = Identity::unknown();
        id.status = status;
        id.app_version = app_version;
        id.permissions = permissions;
        id.identity = identity;
        id.code_hash = code_hash;
        let n = app_id.len().min(MAX_APP_ID);
        id.app_id_len = n as u8;
        id.app_id[..n].copy_from_slice(&app_id[..n]);
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_loader_table() {
        let mut hex = String::new();
        for (pid, b) in [(8u8, 0x11u8), (9, 0x22)] {
            hex += &format!("{:02x}", pid);
            hex += &format!("{:02x}", b).repeat(64);
        }
        let t = parse_table(&hex).unwrap();
        assert_eq!(t, vec![(8, [0x11; 64]), (9, [0x22; 64])]);
        assert!(parse_table(&hex[..hex.len() - 2]).is_none());
        assert!(parse_table(&"z".repeat(130)).is_none());
        assert_eq!(parse_table("").unwrap(), vec![]);
    }

    #[test]
    fn identity_page_round_trip() {
        let id = Identity::new(STATUS_VERIFIED, 1, 1, [0xaa; 32], [0xbb; 64], b"org.bao.probe");
        let mut page = [0u8; 4096];
        id.write(&mut page);
        let back = Identity::read(&page).unwrap();
        assert!(back == id && back.app_id() == "org.bao.probe" && back.verified());
    }
}
