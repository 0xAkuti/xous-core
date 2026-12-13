//! The USB interfaces stored apps declare (`tiffin_manifest::usb`), and which of them the device
//! gives at boot. The router is always interface 0 and is not declared.
//!
//! The key service answers `store_op::USB` with the declarations of its verified stored apps,
//! one version per identity (`write_declared`). usb-bao1x picks what it builds from them with
//! `select`, and refuses an install that would not fit (`fits`). The key service refuses one that
//! conflicts (`conflicts`).

use tiffin_manifest::usb::{aids_overlap, hid_info, Class, HidInfo, Kind, Usb, AREA};

/// An app identity.
pub type Owner = [u8; 32];

/// Endpoint numbers of the USB controller besides endpoint 0 (`DEVCAP`: 4 IN, 4 OUT; an IN and
/// an OUT of one type share a number).
pub const ENDPOINTS: usize = 4;

/// One app's declarations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declared {
    pub owner: Owner,
    pub usb: Usb,
}

/// A HID interface the device gives an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hid {
    pub owner: Owner,
    /// Which of the owner's declarations.
    pub index: u8,
    pub info: HidInfo,
    pub descriptor: Vec<u8>,
}

/// An applet on the smart card reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applet {
    pub owner: Owner,
    pub index: u8,
    pub aid: Vec<u8>,
}

/// Why a declaration got nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Off {
    /// Another app declares the same thing: the Ledger channel, a security key, an overlapping
    /// AID. Both are off.
    Conflict,
    /// No endpoint was left.
    NoRoom,
}

/// What the device builds: the Ledger channel's owner, its HID interfaces in interface order,
/// the reader's applets (the reader exists if there are any), and what is off.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    pub ledger: Option<(Owner, u8)>,
    pub hid: Vec<Hid>,
    pub applets: Vec<Applet>,
    pub off: Vec<(Owner, u8, Off)>,
}

impl Selection {
    /// Endpoint numbers it takes besides the router's.
    pub fn endpoints(&self) -> usize { self.hid.len() + (!self.applets.is_empty()) as usize }

    /// Whether `owner`'s declaration `index` is on.
    pub fn gives(&self, owner: &Owner, index: u8) -> bool {
        self.ledger == Some((*owner, index))
            || self.hid.iter().any(|h| h.owner == *owner && h.index == index)
            || self.applets.iter().any(|a| a.owner == *owner && a.index == index)
    }

    /// Whether the device would look the same to a computer: same interfaces and IDs, same
    /// owners.
    pub fn same_device(&self, other: &Selection) -> bool {
        self.ledger == other.ledger && self.hid == other.hid && self.applets == other.applets
    }
}

/// Picks what the device gives. `apps` in store order, one entry per identity; `free`: endpoint
/// numbers left after the router and the bench console. Conflicting declarations are all off,
/// whatever their order. HID interfaces take endpoints in order, then the reader takes one for
/// all applets.
pub fn select(apps: &[Declared], free: usize) -> Selection {
    let mut s = Selection::default();
    let entries = || {
        apps.iter().filter(|a| !apps.iter().take_while(|b| !core::ptr::eq(*b, *a)).any(|b| b.owner == a.owner)).flat_map(|a| {
            a.usb.entries().enumerate().map(move |(i, e)| (&a.owner, i as u8, e))
        })
    };
    // the Ledger channel and the security key: one owner each
    let ledger_owners: Vec<_> = entries().filter(|(_, _, e)| e.kind == Kind::Ledger).collect();
    let key_owners: Vec<_> = entries().filter(|(_, _, e)| e.class == Some(Class::SecurityKey)).collect();
    let mut free = free;
    for (owner, index, e) in entries() {
        let contested = match e.kind {
            Kind::Ledger => ledger_owners.len() > 1,
            Kind::Hid if e.class == Some(Class::SecurityKey) => key_owners.len() > 1,
            Kind::SmartCard => {
                entries().any(|(o, _, f)| o != owner && f.kind == Kind::SmartCard && aids_overlap(f.body, e.body))
            }
            Kind::Hid => false,
        };
        if contested {
            s.off.push((*owner, index, Off::Conflict));
            continue;
        }
        match e.kind {
            Kind::Ledger => s.ledger = Some((*owner, index)),
            Kind::Hid => {
                // a parsed manifest's descriptor always parses
                let Ok(info) = hid_info(e.body) else { continue };
                if free == 0 {
                    s.off.push((*owner, index, Off::NoRoom));
                } else {
                    free -= 1;
                    s.hid.push(Hid { owner: *owner, index, info, descriptor: e.body.to_vec() });
                }
            }
            Kind::SmartCard => s.applets.push(Applet { owner: *owner, index, aid: e.body.to_vec() }),
        }
    }
    if !s.applets.is_empty() && free == 0 {
        s.off.extend(s.applets.drain(..).map(|a| (a.owner, a.index, Off::NoRoom)));
    }
    s
}

/// `stored` with `new` in place of the same identity's entry, or added at the end.
fn with(stored: &[Declared], new: &Declared) -> Vec<Declared> {
    let mut all: Vec<Declared> = stored.iter().filter(|d| d.owner != new.owner).cloned().collect();
    all.push(new.clone());
    all
}

/// Whether `new` declares something another stored app declares too (refused at install).
pub fn conflicts(new: &Declared, stored: &[Declared]) -> bool {
    select(&with(stored, new), usize::MAX).off.iter().any(|(o, _, why)| *o == new.owner && *why == Off::Conflict)
}

/// Whether every declaration of `new` and of the stored apps gets its interface next to each
/// other with `free` endpoint numbers. An install that doesn't fit is refused, so the order of
/// the store never decides who loses an interface (except in a profile with fewer endpoints).
pub fn fits(new: &Declared, stored: &[Declared], free: usize) -> bool {
    let s = select(&with(stored, new), free);
    !s.off.iter().any(|(o, _, why)| *why == Off::NoRoom || *o == new.owner)
}

/// `store_op::USB` answer, from byte 8: count u8, 3 zero bytes, then per app its identity, the
/// used length of its USB area (u16le) and those bytes (the rest of the area is zero). Apps that
/// don't fit the page are left out (their declarations are off).
pub fn write_declared(page: &mut [u8], apps: &[Declared]) {
    let mut at = 12;
    let mut n = 0u8;
    for a in apps {
        let area = a.usb.to_bytes();
        let used = AREA - area.iter().rev().take_while(|&&b| b == 0).count();
        if at + 34 + used > page.len() {
            break;
        }
        page[at..at + 32].copy_from_slice(&a.owner);
        page[at + 32..at + 34].copy_from_slice(&(used as u16).to_le_bytes());
        page[at + 34..at + 34 + used].copy_from_slice(&area[..used]);
        at += 34 + used;
        n += 1;
    }
    page[8] = n;
    page[9..12].fill(0);
}

/// Reads a `store_op::USB` answer. `None` if it is malformed.
pub fn read_declared(page: &[u8]) -> Option<Vec<Declared>> {
    let mut out = Vec::new();
    let mut at = 12;
    for _ in 0..*page.get(8)? {
        let owner: Owner = page.get(at..at + 32)?.try_into().ok()?;
        let used = u16::from_le_bytes(page.get(at + 32..at + 34)?.try_into().ok()?) as usize;
        let mut area = [0u8; AREA];
        area.get_mut(..used)?.copy_from_slice(page.get(at + 34..at + 34 + used)?);
        out.push(Declared { owner, usb: Usb::parse(&area).ok()? });
        at += 34 + used;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tiffin_manifest::usb::preset;

    fn app(owner: u8, f: impl FnOnce(&mut Usb)) -> Declared {
        let mut usb = Usb::default();
        f(&mut usb);
        Declared { owner: [owner; 32], usb }
    }

    fn key(o: u8) -> Declared { app(o, |u| drop(u.push_hid(preset::SECURITY_KEY).unwrap())) }
    fn wallet(o: u8) -> Declared { app(o, |u| u.push_ledger().unwrap()) }
    fn kbd(o: u8) -> Declared { app(o, |u| drop(u.push_hid(preset::KEYBOARD).unwrap())) }
    fn card(o: u8, aid: &[u8]) -> Declared { app(o, |u| u.push_smart_card(aid).unwrap()) }

    const PIV: &[u8] = &[0xA0, 0, 0, 3, 8];
    const PGP: &[u8] = &[0xD2, 0x76, 0, 1, 0x24, 1];

    #[test]
    fn layouts() {
        // release: three endpoints besides the router
        let s = select(&[key(1), wallet(2), kbd(3), card(4, PIV), card(5, PGP)], 3);
        assert_eq!(s.ledger, Some(([2; 32], 0)));
        assert_eq!(s.hid.iter().map(|h| (h.owner[0], h.info.class)).collect::<Vec<_>>(), [(1, Class::SecurityKey), (3, Class::Keyboard)]);
        assert_eq!(s.applets.len(), 2);
        assert!(s.off.is_empty());
        assert_eq!(s.endpoints(), 3);
        assert!(s.gives(&[4; 32], 0) && !s.gives(&[4; 32], 1));
        // bench: one endpoint; the security key takes it, the rest have no room
        let b = select(&[key(1), wallet(2), kbd(3), card(4, PIV)], 1);
        assert_eq!((b.hid.len(), b.applets.len(), b.ledger.is_some()), (1, 0, true));
        assert_eq!(b.off, [([3; 32], 0, Off::NoRoom), ([4; 32], 0, Off::NoRoom)]);
        // nothing declared
        assert_eq!(select(&[], 3), Selection::default());
    }

    #[test]
    fn conflicts_turn_off_both_whatever_the_order() {
        for apps in [[key(1), key(2), wallet(3)], [wallet(3), key(2), key(1)]] {
            let s = select(&apps, 3);
            assert!(s.hid.is_empty());
            assert_eq!(s.ledger, Some(([3; 32], 0)));
            assert_eq!(s.off.len(), 2);
            assert!(s.off.iter().all(|o| o.2 == Off::Conflict));
        }
        let s = select(&[card(1, PIV), card(2, &[0xA0, 0, 0, 3, 8, 0, 0, 0x10]), card(3, PGP)], 3);
        assert_eq!(s.applets.iter().map(|a| a.owner[0]).collect::<Vec<_>>(), [3]);
        // an identity twice (two versions) counts once
        let s = select(&[wallet(2), wallet(2)], 3);
        assert_eq!((s.ledger, s.off.len()), (Some(([2; 32], 0)), 0));
    }

    #[test]
    fn install_checks() {
        let stored = [key(1), card(4, PIV)];
        assert!(conflicts(&key(2), &stored));
        assert!(!conflicts(&key(1), &stored)); // an update of the same identity
        assert!(conflicts(&card(5, &[0xA0, 0, 0, 3, 8, 1]), &stored));
        assert!(fits(&kbd(3), &stored, 3));
        assert!(!fits(&kbd(3), &stored, 2));
        assert!(!fits(&key(2), &stored, 3));
        // an update that adds a keyboard to the key app
        let both = app(1, |u| {
            u.push_hid(preset::SECURITY_KEY).unwrap();
            u.push_hid(preset::KEYBOARD).unwrap();
        });
        assert!(fits(&both, &stored, 3));
        assert!(!fits(&both, &[key(1), card(4, PIV), kbd(3)], 3));
    }

    #[test]
    fn page_round_trip() {
        let apps = [key(1), wallet(2), card(4, PIV)];
        let mut page = [0xEEu8; 4096];
        write_declared(&mut page, &apps);
        assert_eq!(read_declared(&page).unwrap(), apps);
        // apps that don't fit are left out
        let many: Vec<_> = (0..200).map(key).collect();
        write_declared(&mut page, &many);
        let back = read_declared(&page).unwrap();
        assert!(back.len() < many.len() && back[..] == many[..back.len()]);
        page[8] = 255;
        assert!(read_declared(&page).is_none());
    }
}
