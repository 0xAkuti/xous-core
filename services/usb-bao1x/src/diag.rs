//! The diagnostics log: the last `CAP` bytes of log output, which the log server mirrors here, for
//! a paired computer to read (`manager::OP_LOG`). Release builds have no console or serial port,
//! so this is where their logs go.

use std::collections::VecDeque;

pub const CAP: usize = 8192;

#[derive(Default)]
pub struct LogRing {
    buf: VecDeque<u8>,
    /// Bytes logged since start; the ring holds the last `buf.len()` of them.
    end: u32,
}

impl LogRing {
    pub fn push(&mut self, b: &[u8]) {
        self.buf.extend(b);
        let over = self.buf.len().saturating_sub(CAP);
        self.buf.drain(..over);
        self.end = self.end.wrapping_add(b.len() as u32);
    }

    /// Up to `max` bytes from position `from` on: (where they start, the end, the bytes). A `from`
    /// that isn't kept any more, or lies past the end (the Dabao restarted), starts at the oldest.
    pub fn read(&self, from: u32, max: usize) -> (u32, u32, Vec<u8>) {
        let first = self.end.wrapping_sub(self.buf.len() as u32);
        let start = if from >= first && from <= self.end { from } else { first };
        let at = (start - first) as usize;
        let n = (self.buf.len() - at).min(max);
        (start, self.end, self.buf.range(at..at + n).copied().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_last_bytes() {
        let mut r = LogRing::default();
        r.push(b"hello ");
        assert_eq!(r.read(0, 100), (0, 6, b"hello ".to_vec()));
        r.push(&vec![b'x'; CAP]);
        let (start, end, b) = r.read(0, 10);
        assert_eq!((start, end, b.len()), (6, 6 + CAP as u32, 10));
        assert_eq!(r.read(end, 10), (end, end, vec![]));
        assert_eq!(r.read(end + 5, 10).0, start);
    }
}
