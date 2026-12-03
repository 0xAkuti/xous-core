//! Tiffin app data (Tiffin `docs/app-data.md`): small records an app keeps on the device.
//! Security-critical.
//!
//! The key service owns an RRAM region of `DATA_SLOT_LEN`-byte slots. A slot holds one
//! version of one record: who owns it (the app identity), its id, a sequence number, and the
//! data, sealed with AES-256-GCM-SIV under a key only that app gets. The header is the
//! associated data, so a slot moved to another owner, id or sequence number doesn't open.
//!
//! An update writes the new version to a free slot with the next sequence number, and only
//! then clears the old one. A power cut leaves the old version, or both (the newer wins), or
//! a torn slot that doesn't open (it counts as free): never a mix. The newest version that
//! opens is the record. Deleting clears every version.
//!
//! This module is the logic, over a `Medium` (the mapped region and its writes) and an
//! `Opener` (per-owner seal and open); the key service supplies both.

/// Bytes per slot.
pub const DATA_SLOT_LEN: usize = 512;
const MAGIC: &[u8; 4] = b"TFND";
const VERSION: u32 = 1;
const HEADER: usize = 80;
/// Largest record.
pub const MAX_RECORD: usize = DATA_SLOT_LEN - HEADER;
const DOMAIN: &[u8] = b"tiffin.data.v1\0";
/// Bytes the medium writes at once; the first line (magic, owner) is written last.
const LINE: usize = 32;

/// Slot layout: magic 0..4, version 4..8, owner 8..40, id 40..42, length 42..44, sequence
/// 44..48 (all of 0..48 is the associated data), nonce 48..60, tag 60..76, data 80..512.
mod at {
    pub const OWNER: usize = 8;
    pub const ID: usize = 40;
    pub const LEN: usize = 42;
    pub const SEQ: usize = 44;
    pub const AAD_END: usize = 48;
    pub const NONCE: usize = 48;
    pub const TAG: usize = 60;
}

pub trait Medium {
    fn bytes(&self) -> &[u8];
    /// Writes `data` at `offset` into the region; false on failure.
    fn write(&mut self, offset: usize, data: &[u8]) -> bool;
}

/// Seals and opens records for one owner (the key service: AES-256-GCM-SIV under the
/// owner's data key).
pub trait Opener {
    /// Encrypts `buf` in place; the tag.
    fn seal(&self, aad: &[u8], nonce: &[u8; 12], buf: &mut [u8]) -> Option<[u8; 16]>;
    /// Decrypts `buf` in place; false if it doesn't authenticate.
    fn open(&self, aad: &[u8], nonce: &[u8; 12], buf: &mut [u8], tag: &[u8; 16]) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataError {
    NotFound,
    /// No free slot, or the app has its share.
    Full,
    TooLarge,
    WriteFailed,
}

#[derive(Clone, Copy)]
struct Header {
    owner: [u8; 32],
    id: u16,
    len: usize,
    seq: u32,
}

fn header(slot: &[u8]) -> Option<Header> {
    if &slot[0..4] != MAGIC || u32::from_le_bytes(slot[4..8].try_into().unwrap()) != VERSION {
        return None;
    }
    let len = u16::from_le_bytes(slot[at::LEN..at::LEN + 2].try_into().unwrap()) as usize;
    if len > MAX_RECORD {
        return None;
    }
    Some(Header {
        owner: slot[at::OWNER..at::OWNER + 32].try_into().unwrap(),
        id: u16::from_le_bytes(slot[at::ID..at::ID + 2].try_into().unwrap()),
        len,
        seq: u32::from_le_bytes(slot[at::SEQ..at::SEQ + 4].try_into().unwrap()),
    })
}

fn aad(slot: &[u8]) -> Vec<u8> { [DOMAIN, &slot[..at::AAD_END]].concat() }

/// The plaintext of a slot, if it opens for its owner.
fn open_slot(slot: &[u8], o: &impl Opener) -> Option<Vec<u8>> {
    let h = header(slot)?;
    let mut buf = slot[HEADER..HEADER + h.len].to_vec();
    let nonce: [u8; 12] = slot[at::NONCE..at::NONCE + 12].try_into().unwrap();
    let tag: [u8; 16] = slot[at::TAG..at::TAG + 16].try_into().unwrap();
    o.open(&aad(slot), &nonce, &mut buf, &tag).then_some(buf)
}

/// The owner a slot names, if its header is valid.
pub fn slot_owner(slot: &[u8]) -> Option<[u8; 32]> { header(slot).map(|h| h.owner) }

/// Whether a slot opens with `o` (its owner's opener).
pub fn slot_opens(slot: &[u8], o: &impl Opener) -> bool { open_slot(slot, o).is_some() }

pub struct DataStore {
    slots: usize,
}

impl DataStore {
    /// A store over a region of `len` bytes.
    pub const fn new(len: usize) -> Self { DataStore { slots: len / DATA_SLOT_LEN } }

    /// Most records one app may keep: three quarters of the slots (an update needs one free).
    pub fn quota(&self) -> usize { self.slots * 3 / 4 }

    fn slot<'a>(&self, m: &'a impl Medium, i: usize) -> &'a [u8] {
        &m.bytes()[i * DATA_SLOT_LEN..(i + 1) * DATA_SLOT_LEN]
    }

    /// (slot, seq, data) of every version of `owner`'s records that opens.
    fn versions(&self, m: &impl Medium, owner: &[u8; 32], o: &impl Opener) -> Vec<(usize, u16, u32, Vec<u8>)> {
        (0..self.slots)
            .filter_map(|i| {
                let s = self.slot(m, i);
                let h = header(s).filter(|h| &h.owner == owner)?;
                open_slot(s, o).map(|d| (i, h.id, h.seq, d))
            })
            .collect()
    }

    /// The newest version of each record: (id, slot, seq, data).
    fn records(&self, m: &impl Medium, owner: &[u8; 32], o: &impl Opener) -> Vec<(u16, usize, u32, Vec<u8>)> {
        let mut out: Vec<(u16, usize, u32, Vec<u8>)> = Vec::new();
        for (slot, id, seq, data) in self.versions(m, owner, o) {
            match out.iter_mut().find(|r| r.0 == id) {
                Some(r) if r.2 >= seq => {}
                Some(r) => *r = (id, slot, seq, data),
                None => out.push((id, slot, seq, data)),
            }
        }
        out.sort_by_key(|r| r.0);
        out
    }

    pub fn read(&self, m: &impl Medium, owner: &[u8; 32], id: u16, o: &impl Opener) -> Option<Vec<u8>> {
        self.records(m, owner, o).into_iter().find(|r| r.0 == id).map(|r| r.3)
    }

    /// The ids of `owner`'s records, ascending.
    pub fn list(&self, m: &impl Medium, owner: &[u8; 32], o: &impl Opener) -> Vec<u16> {
        self.records(m, owner, o).into_iter().map(|r| r.0).collect()
    }

    /// Slots whose header isn't valid. Slots of other owners count as used, even torn ones
    /// (their key isn't at hand); `open_any` says whether a slot opens for its own owner.
    fn free_slots(&self, m: &impl Medium, open_any: &impl Fn(&[u8]) -> bool) -> Vec<usize> {
        (0..self.slots).filter(|&i| header(self.slot(m, i)).is_none() || !open_any(self.slot(m, i))).collect()
    }

    /// Records `owner` can still add: its share left, and free slots less one for updates.
    pub fn room(&self, m: &impl Medium, owner: &[u8; 32], o: &impl Opener, open_any: &impl Fn(&[u8]) -> bool) -> usize {
        let mine = self.records(m, owner, o).len();
        let free = self.free_slots(m, open_any).len().saturating_sub(1);
        self.quota().saturating_sub(mine).min(free)
    }

    /// Writes record `id` for `owner`. `nonce` is fresh (the TRNG); `start` picks where to
    /// look for a free slot (spreads the writes).
    pub fn write(
        &self,
        m: &mut impl Medium,
        owner: &[u8; 32],
        id: u16,
        data: &[u8],
        o: &impl Opener,
        open_any: &impl Fn(&[u8]) -> bool,
        nonce: [u8; 12],
        start: usize,
    ) -> Result<(), DataError> {
        if data.len() > MAX_RECORD {
            return Err(DataError::TooLarge);
        }
        let records = self.records(m, owner, o);
        let old = records.iter().find(|r| r.0 == id).map(|r| r.2);
        if old.is_none() && records.len() >= self.quota() {
            return Err(DataError::Full);
        }
        let free = self.free_slots(m, open_any);
        if free.is_empty() {
            return Err(DataError::Full);
        }
        let slot = free[start % free.len()];

        let mut s = vec![0u8; DATA_SLOT_LEN];
        s[0..4].copy_from_slice(MAGIC);
        s[4..8].copy_from_slice(&VERSION.to_le_bytes());
        s[at::OWNER..at::OWNER + 32].copy_from_slice(owner);
        s[at::ID..at::ID + 2].copy_from_slice(&id.to_le_bytes());
        s[at::LEN..at::LEN + 2].copy_from_slice(&(data.len() as u16).to_le_bytes());
        s[at::SEQ..at::SEQ + 4].copy_from_slice(&old.map_or(1, |q| q.wrapping_add(1)).to_le_bytes());
        s[at::NONCE..at::NONCE + 12].copy_from_slice(&nonce);
        let mut buf = data.to_vec();
        let tag = o.seal(&aad(&s), &nonce, &mut buf).ok_or(DataError::WriteFailed)?;
        s[at::TAG..at::TAG + 16].copy_from_slice(&tag);
        s[HEADER..HEADER + buf.len()].copy_from_slice(&buf);

        // the first line last: until it is written the slot isn't valid
        let base = slot * DATA_SLOT_LEN;
        if !m.write(base + LINE, &s[LINE..]) || !m.write(base, &s[..LINE]) {
            return Err(DataError::WriteFailed);
        }
        if open_slot(self.slot(m, slot), o).as_deref() != Some(data) {
            return Err(DataError::WriteFailed);
        }
        // now the older versions
        for (i, rid, _, _) in self.versions(m, owner, o) {
            if rid == id && i != slot {
                m.write(i * DATA_SLOT_LEN, &[0u8; LINE]);
            }
        }
        Ok(())
    }

    /// Slots whose header is valid, by owner (in the order first seen). Counts every version, so
    /// a torn update shows as one slot more until the next write clears it.
    pub fn usage(&self, m: &impl Medium) -> Vec<([u8; 32], usize)> {
        let mut out: Vec<([u8; 32], usize)> = Vec::new();
        for i in 0..self.slots {
            if let Some(h) = header(self.slot(m, i)) {
                match out.iter_mut().find(|(o, _)| *o == h.owner) {
                    Some(e) => e.1 += 1,
                    None => out.push((h.owner, 1)),
                }
            }
        }
        out
    }

    /// Slots in the store.
    pub fn slots(&self) -> usize { self.slots }

    /// Clears every slot `owner` holds (an app's data, when it is uninstalled). Returns how many.
    pub fn wipe_owner(&self, m: &mut impl Medium, owner: &[u8; 32]) -> Result<usize, DataError> {
        let mut n = 0;
        for i in 0..self.slots {
            if header(self.slot(m, i)).map_or(false, |h| &h.owner == owner) {
                if !m.write(i * DATA_SLOT_LEN, &[0u8; LINE]) {
                    return Err(DataError::WriteFailed);
                }
                n += 1;
            }
        }
        Ok(n)
    }

    /// Clears every version of record `id`.
    pub fn delete(&self, m: &mut impl Medium, owner: &[u8; 32], id: u16) -> Result<(), DataError> {
        let mut found = false;
        for i in 0..self.slots {
            if header(self.slot(m, i)).map_or(false, |h| &h.owner == owner && h.id == id) {
                found = true;
                if !m.write(i * DATA_SLOT_LEN, &[0u8; LINE]) {
                    return Err(DataError::WriteFailed);
                }
            }
        }
        if found { Ok(()) } else { Err(DataError::NotFound) }
    }
}

/// `TiffinData` page: result u32 at 0, op u8 at 4, id u16 at 6, length u16 at 8, data at 16.
/// List: count at 8, ids (u16) at 16. Room: records the app can add at 8, `MAX_RECORD` at 10.
pub mod data_op {
    pub const READ: u8 = 1;
    pub const WRITE: u8 = 2;
    pub const DELETE: u8 = 3;
    pub const LIST: u8 = 4;
    pub const ROOM: u8 = 5;

    pub const OK: u32 = 0;
    pub const NO_IDENTITY: u32 = 1;
    pub const NO_PERMISSION: u32 = 2;
    pub const BAD_INPUT: u32 = 3;
    pub const NOT_READY: u32 = 4;
    pub const NOT_FOUND: u32 = 5;
    pub const FULL: u32 = 6;
    pub const WRITE_FAILED: u32 = 7;
    pub const NO_ANSWER: u32 = 0xffff_ffff;

    pub const DATA: usize = 16;
    pub const LEN: usize = DATA + super::MAX_RECORD;

    pub fn request(page: &mut [u8], op: u8, id: u16, data: &[u8]) {
        page[..LEN].fill(0);
        page[0..4].copy_from_slice(&NO_ANSWER.to_le_bytes());
        page[4] = op;
        page[6..8].copy_from_slice(&id.to_le_bytes());
        let n = data.len().min(super::MAX_RECORD);
        page[8..10].copy_from_slice(&(n as u16).to_le_bytes());
        page[DATA..DATA + n].copy_from_slice(&data[..n]);
    }

    /// (op, id, data) as the server sees them.
    pub fn parse(page: &[u8]) -> Option<(u8, u16, &[u8])> {
        if page.len() < LEN {
            return None;
        }
        let n = u16::from_le_bytes([page[8], page[9]]) as usize;
        if n > super::MAX_RECORD {
            return None;
        }
        Some((page[4], u16::from_le_bytes([page[6], page[7]]), &page[DATA..DATA + n]))
    }

    pub fn answer(page: &mut [u8], result: u32, data: &[u8]) {
        page[0..4].copy_from_slice(&result.to_le_bytes());
        page[DATA..LEN].fill(0);
        let n = data.len().min(super::MAX_RECORD);
        page[8..10].copy_from_slice(&(n as u16).to_le_bytes());
        page[DATA..DATA + n].copy_from_slice(&data[..n]);
    }

    pub fn result(page: &[u8]) -> (u32, &[u8]) {
        let n = (u16::from_le_bytes([page[8], page[9]]) as usize).min(super::MAX_RECORD);
        (u32::from_le_bytes(page[0..4].try_into().unwrap()), &page[DATA..DATA + n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>, usize, Option<usize>);
    impl Medium for Mem {
        fn bytes(&self) -> &[u8] { &self.0 }
        fn write(&mut self, off: usize, d: &[u8]) -> bool {
            // `2`: fail (power cut) once this many more bytes were written
            let mut n = d.len();
            if let Some(left) = self.2 {
                if left < n {
                    n = left;
                }
                self.2 = Some(left - n);
            }
            self.0[off..off + n].copy_from_slice(&d[..n]);
            self.1 += 1;
            n == d.len()
        }
    }

    /// Not a cipher: XOR with the key, tag = a checksum of key, aad and data. Enough to test
    /// which slots open for which owner.
    struct Toy(u8);
    fn mac(k: u8, aad: &[u8], d: &[u8]) -> [u8; 16] {
        let mut t = [k; 16];
        for (i, b) in aad.iter().chain(d).enumerate() {
            t[i % 16] = t[i % 16].wrapping_mul(31).wrapping_add(*b);
        }
        t
    }
    impl Opener for Toy {
        fn seal(&self, aad: &[u8], _: &[u8; 12], buf: &mut [u8]) -> Option<[u8; 16]> {
            let t = mac(self.0, aad, buf);
            buf.iter_mut().for_each(|b| *b ^= self.0);
            Some(t)
        }
        fn open(&self, aad: &[u8], _: &[u8; 12], buf: &mut [u8], tag: &[u8; 16]) -> bool {
            buf.iter_mut().for_each(|b| *b ^= self.0);
            mac(self.0, aad, buf) == *tag
        }
    }

    const A: [u8; 32] = [0xaa; 32];
    const B: [u8; 32] = [0xbb; 32];
    fn key(owner: &[u8]) -> Toy { Toy(owner[0]) }
    fn any(s: &[u8]) -> bool { open_slot(s, &key(&s[at::OWNER..])).is_some() }

    fn setup(slots: usize) -> (DataStore, Mem) {
        (DataStore::new(slots * DATA_SLOT_LEN), Mem(vec![0xff; slots * DATA_SLOT_LEN], 0, None))
    }

    #[test]
    fn write_read_update_delete() {
        let (st, mut m) = setup(8);
        let a = key(&A);
        assert_eq!(st.read(&m, &A, 1, &a), None);
        st.write(&mut m, &A, 1, b"one", &a, &any, [1; 12], 0).unwrap();
        st.write(&mut m, &A, 2, b"two", &a, &any, [2; 12], 3).unwrap();
        assert_eq!(st.read(&m, &A, 1, &a).as_deref(), Some(&b"one"[..]));
        st.write(&mut m, &A, 1, b"uno", &a, &any, [3; 12], 5).unwrap();
        assert_eq!(st.read(&m, &A, 1, &a).as_deref(), Some(&b"uno"[..]));
        assert_eq!(st.list(&m, &A, &a), vec![1, 2]);
        // one version per record left
        assert_eq!(st.versions(&m, &A, &a).len(), 2);
        st.delete(&mut m, &A, 1).unwrap();
        assert_eq!(st.read(&m, &A, 1, &a), None);
        assert_eq!(st.delete(&mut m, &A, 1), Err(DataError::NotFound));
        assert_eq!(st.write(&mut m, &A, 3, &[0; MAX_RECORD + 1], &a, &any, [0; 12], 0), Err(DataError::TooLarge));
        st.write(&mut m, &A, 3, &[7; MAX_RECORD], &a, &any, [0; 12], 0).unwrap();
        assert_eq!(st.read(&m, &A, 3, &a).unwrap(), vec![7; MAX_RECORD]);
    }

    #[test]
    fn owners_are_separate() {
        let (st, mut m) = setup(8);
        st.write(&mut m, &A, 1, b"a's", &key(&A), &any, [1; 12], 0).unwrap();
        st.write(&mut m, &B, 1, b"b's", &key(&B), &any, [1; 12], 0).unwrap();
        assert_eq!(st.read(&m, &A, 1, &key(&A)).as_deref(), Some(&b"a's"[..]));
        assert_eq!(st.read(&m, &B, 1, &key(&B)).as_deref(), Some(&b"b's"[..]));
        // B's key on A's slots: nothing
        assert_eq!(st.read(&m, &A, 1, &key(&B)), None);
        // a slot rewritten to name another owner doesn't open
        let i = (0..8).find(|&i| m.0[i * DATA_SLOT_LEN + at::OWNER] == 0xaa).unwrap();
        m.0[i * DATA_SLOT_LEN + at::OWNER..i * DATA_SLOT_LEN + at::OWNER + 32].copy_from_slice(&B);
        assert_eq!(st.read(&m, &B, 1, &key(&B)).as_deref(), Some(&b"b's"[..]));
        assert_eq!(st.list(&m, &B, &key(&B)), vec![1]);
    }

    #[test]
    fn usage_and_wipe_owner() {
        let (st, mut m) = setup(8);
        for id in 0..3 {
            st.write(&mut m, &A, id, b"a", &key(&A), &any, [0; 12], 0).unwrap();
        }
        st.write(&mut m, &B, 0, b"b", &key(&B), &any, [0; 12], 0).unwrap();
        assert_eq!(st.usage(&m), vec![(A, 3), (B, 1)]);
        assert_eq!(st.wipe_owner(&mut m, &A), Ok(3));
        assert_eq!(st.usage(&m), vec![(B, 1)]);
        assert!(st.list(&m, &A, &key(&A)).is_empty());
        assert_eq!(st.read(&m, &B, 0, &key(&B)).as_deref(), Some(&b"b"[..]));
        assert_eq!(st.wipe_owner(&mut m, &A), Ok(0));
    }

    #[test]
    fn quota_and_full() {
        let (st, mut m) = setup(8);
        let a = key(&A);
        for id in 0..6 {
            st.write(&mut m, &A, id, b"x", &a, &any, [0; 12], 0).unwrap();
        }
        assert_eq!(st.write(&mut m, &A, 6, b"x", &a, &any, [0; 12], 0), Err(DataError::Full));
        // updates still work
        st.write(&mut m, &A, 5, b"y", &a, &any, [0; 12], 0).unwrap();
        assert_eq!(st.room(&m, &A, &a, &any), 0);
        assert_eq!(st.room(&m, &B, &key(&B), &any), 1);
        st.write(&mut m, &B, 0, b"b", &key(&B), &any, [0; 12], 0).unwrap();
        // 7 used: one free slot left, kept for updates
        assert_eq!(st.room(&m, &B, &key(&B), &any), 0);
        st.write(&mut m, &B, 0, b"c", &key(&B), &any, [0; 12], 0).unwrap();
        assert_eq!(st.read(&m, &B, 0, &key(&B)).as_deref(), Some(&b"c"[..]));
    }

    #[test]
    fn a_power_cut_leaves_old_or_new() {
        for cut in [0, 10, LINE, 100, DATA_SLOT_LEN - LINE, DATA_SLOT_LEN - LINE + 5, DATA_SLOT_LEN] {
            let (st, mut m) = setup(4);
            let a = key(&A);
            st.write(&mut m, &A, 1, b"old value", &a, &any, [1; 12], 0).unwrap();
            m.2 = Some(cut);
            let r = st.write(&mut m, &A, 1, b"new value", &a, &any, [2; 12], 1);
            m.2 = None;
            let v = st.read(&m, &A, 1, &a).unwrap();
            if r.is_ok() {
                assert_eq!(v, b"new value");
            } else {
                assert!(v == b"old value" || v == b"new value", "cut {}: {:?}", cut, v);
            }
            // and the store goes on working
            st.write(&mut m, &A, 1, b"later", &a, &any, [3; 12], 2).unwrap();
            assert_eq!(st.read(&m, &A, 1, &a).as_deref(), Some(&b"later"[..]));
            assert_eq!(st.versions(&m, &A, &a).len(), 1);
        }
    }

    #[test]
    fn both_versions_after_a_cut_the_newer_wins() {
        let (st, mut m) = setup(4);
        let a = key(&A);
        st.write(&mut m, &A, 1, b"v1", &a, &any, [1; 12], 0).unwrap();
        let before = m.0.clone();
        st.write(&mut m, &A, 1, b"v2", &a, &any, [2; 12], 1).unwrap();
        // undo the clearing of v1: as if power went before it
        let i = (0..4).find(|&i| before[i * DATA_SLOT_LEN..i * DATA_SLOT_LEN + 4] == *MAGIC).unwrap();
        m.0[i * DATA_SLOT_LEN..i * DATA_SLOT_LEN + LINE].copy_from_slice(&before[i * DATA_SLOT_LEN..i * DATA_SLOT_LEN + LINE]);
        assert_eq!(st.versions(&m, &A, &a).len(), 2);
        assert_eq!(st.read(&m, &A, 1, &a).as_deref(), Some(&b"v2"[..]));
        st.write(&mut m, &A, 1, b"v3", &a, &any, [3; 12], 0).unwrap();
        assert_eq!(st.versions(&m, &A, &a).len(), 1);
    }

    #[test]
    fn tampered_data_doesnt_open() {
        let (st, mut m) = setup(4);
        let a = key(&A);
        st.write(&mut m, &A, 1, b"secret", &a, &any, [1; 12], 0).unwrap();
        let i = (0..4).find(|&i| m.0[i * DATA_SLOT_LEN..i * DATA_SLOT_LEN + 4] == *MAGIC).unwrap();
        m.0[i * DATA_SLOT_LEN + HEADER] ^= 1;
        assert_eq!(st.read(&m, &A, 1, &a), None);
        // a torn slot counts as free
        assert_eq!(st.free_slots(&m, &any).len(), 4);
    }

    #[test]
    fn page_round_trip() {
        let mut p = vec![0u8; 4096];
        data_op::request(&mut p, data_op::WRITE, 7, b"hello");
        assert_eq!(data_op::parse(&p), Some((data_op::WRITE, 7, &b"hello"[..])));
        data_op::answer(&mut p, data_op::OK, b"back");
        assert_eq!(data_op::result(&p), (data_op::OK, &b"back"[..]));
        p[8..10].copy_from_slice(&(MAX_RECORD as u16 + 1).to_le_bytes());
        assert_eq!(data_op::parse(&p), None);
    }
}
