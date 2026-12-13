//! The two USB functions a kept app can provide. The router is always present.
type Owner = [u8; 32];

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Providers {
    pub fido: Option<Owner>,
    pub ledger: Option<Owner>,
}

impl Providers {
    /// An older store may contain competing providers. Disable only the ambiguous role,
    /// independent of directory order. Two versions of one identity count as one owner.
    pub fn select(entries: impl Iterator<Item = Self>) -> Self {
        let mut selected = Self::default();
        let mut conflicts = 0;
        for entry in entries {
            if let Some(id) = entry.fido {
                if selected.fido.replace(id).is_some_and(|old| old != id) {
                    conflicts |= 1;
                }
            }
            if let Some(id) = entry.ledger {
                if selected.ledger.replace(id).is_some_and(|old| old != id) {
                    conflicts |= 2;
                }
            }
        }
        if conflicts & 1 != 0 {
            selected.fido = None;
        }
        if conflicts & 2 != 0 {
            selected.ledger = None;
        }
        selected
    }

    pub fn conflicts(self, other: Self) -> bool {
        self.fido.zip(other.fido).is_some_and(|(a, b)| a != b)
            || self.ledger.zip(other.ledger).is_some_and(|(a, b)| a != b)
    }

    pub fn mask(self) -> u8 { self.fido.is_some() as u8 | ((self.ledger.is_some() as u8) << 1) }

    /// Store response. Explicit presence bits so no identity is a sentinel.
    pub fn write(self, page: &mut [u8]) {
        page[8] = self.mask();
        page[9..41].copy_from_slice(&self.fido.unwrap_or_default());
        page[41..73].copy_from_slice(&self.ledger.unwrap_or_default());
    }

    pub fn read(page: &[u8]) -> Self {
        Self {
            fido: (page[8] & 1 != 0).then(|| page[9..41].try_into().unwrap()),
            ledger: (page[8] & 2 != 0).then(|| page[41..73].try_into().unwrap()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: Providers = Providers { fido: Some([0; 32]), ledger: None };
    const WALLET: Providers = Providers { fido: None, ledger: Some([1; 32]) };

    #[test]
    fn four_layouts() {
        for mask in 0..4 {
            let selected = Providers::select([KEY, WALLET].into_iter().filter(|e| e.mask() & mask != 0));
            assert_eq!(selected.mask(), mask);
            let mut page = [255; 73];
            selected.write(&mut page);
            assert_eq!(Providers::read(&page), selected);
        }
    }

    #[test]
    fn conflicts_fail_closed_and_replacements_require_reconnect() {
        let mut second = KEY;
        second.fido.as_mut().unwrap()[31] = 1;
        assert!(second.conflicts(KEY));
        assert_eq!(second.mask(), KEY.mask());
        assert_ne!(second, KEY);
        assert!(!KEY.conflicts(KEY));
        assert!(!KEY.conflicts(WALLET));
        assert_eq!(Providers::select([KEY, KEY].into_iter()), KEY);
        for entries in [[KEY, second, WALLET, KEY], [second, KEY, KEY, WALLET]] {
            assert_eq!(Providers::select(entries.into_iter()), WALLET);
        }
    }
}
