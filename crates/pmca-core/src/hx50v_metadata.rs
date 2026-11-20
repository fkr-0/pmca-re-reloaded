//! Bounded HOST-only HX50V capture transport primitives, not a Loader2 decoder.
//!
//! Framing is caller-specified: no device wire ABI is inferred here. MMS OOB
//! is opaque (four 16-byte chunks); chip, ECC, epoch and physical layout remain
//! unknown. Future capture-v2 integration can compose Cursor, RawOob and Status.
//! Nothing in this module authorizes writing to hardware.

use crate::{Error, Result};

/// Exact raw MMS OOB buffer length.
pub const OOB_BYTES: usize = 64;
/// Maximum size of one host-side frame.
pub const MAX_FRAME: usize = 8 * 1024 * 1024;
/// Maximum count of records inside one frame.
pub const MAX_RECORDS: usize = 65_536;

/// Raw spare bytes without semantic offset assumptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOob([u8; OOB_BYTES]);

impl RawOob {
    /// Reject wrong-sized buffers instead of padding or dropping bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Ok(Self(bytes.try_into().map_err(|_| Error::Invalid("OOB must be 64 bytes"))?))
    }
    /// Inspect uninterpreted bytes.
    pub fn bytes(&self) -> &[u8; OOB_BYTES] {
        &self.0
    }
}

/// Separate, independently observed transport return values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Syscall result, if observed.
    pub syscall: Option<i32>,
    /// Driver result, if observed.
    pub driver: Option<i32>,
}
impl Status {
    /// Missing evidence is never accepted as success.
    pub fn clean(self) -> bool {
        self.syscall == Some(0) && self.driver == Some(0)
    }
}

/// Explicitly distinguish missing semantic evidence from verified observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence<T> {
    /// Not established by capture.
    Unknown,
    /// Independently established value (provenance tracked by caller).
    Observed(T),
}

/// A checked cursor over an explicitly specified binary transport frame.
#[derive(Debug, Clone)]
pub struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// Enforce a finite frame ceiling before parsing.
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_FRAME {
            return Err(Error::Invalid("frame too large"));
        }
        Ok(Self { bytes, pos: 0 })
    }
    /// Current byte offset.
    pub fn position(&self) -> usize {
        self.pos
    }
    /// Remaining bounded extent.
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
    /// Take exactly len bytes, without overflowing offsets or moving on error.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end =
            self.pos.checked_add(len).ok_or(Error::OutOfBounds { context: "extent overflow" })?;
        let slice =
            self.bytes.get(self.pos..end).ok_or(Error::OutOfBounds { context: "frame extent" })?;
        self.pos = end;
        Ok(slice)
    }
    /// Read a little-endian unsigned 32-bit framing value.
    pub fn u32_le(&mut self) -> Result<u32> {
        let raw: [u8; 4] = self.take(4)?.try_into().map_err(|_| Error::Invalid("u32 width"))?;
        Ok(u32::from_le_bytes(raw))
    }
    /// Read a little-endian signed 32-bit return code.
    pub fn i32_le(&mut self) -> Result<i32> {
        let raw: [u8; 4] = self.take(4)?.try_into().map_err(|_| Error::Invalid("i32 width"))?;
        Ok(i32::from_le_bytes(raw))
    }
    /// Validate count before allocation/iteration.
    pub fn count(&mut self, limit: usize) -> Result<usize> {
        let count =
            usize::try_from(self.u32_le()?).map_err(|_| Error::Invalid("count conversion"))?;
        if count > limit || count > MAX_RECORDS {
            return Err(Error::Invalid("record count exceeded"));
        }
        Ok(count)
    }
    /// Read a u32-length-prefixed byte field under both caller and global limits.
    pub fn length_prefixed(&mut self, limit: usize) -> Result<&'a [u8]> {
        let size =
            usize::try_from(self.u32_le()?).map_err(|_| Error::Invalid("length conversion"))?;
        if size > limit || size > MAX_FRAME {
            return Err(Error::Invalid("field length exceeded"));
        }
        self.take(size)
    }
    /// Reject unconsumed trailing bytes.
    pub fn finish(self) -> Result<()> {
        if self.remaining() != 0 {
            return Err(Error::Invalid("trailing frame data"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oob_is_exact_and_opaque() {
        assert!(RawOob::parse(&[0; 63]).is_err());
        assert!(RawOob::parse(&[0; 65]).is_err());
        assert_eq!(RawOob::parse(&[0xa5; 64]).unwrap().bytes(), &[0xa5; 64]);
    }
    #[test]
    fn absent_or_failed_status_is_not_success() {
        for status in [
            Status { syscall: None, driver: Some(0) },
            Status { syscall: Some(0), driver: None },
            Status { syscall: Some(-1), driver: Some(0) },
            Status { syscall: Some(0), driver: Some(1) },
        ] {
            assert!(!status.clean());
        }
        assert!(Status { syscall: Some(0), driver: Some(0) }.clean());
    }
    #[test]
    fn bounds_fail_without_cursor_advance() {
        let mut c = Cursor::new(&[1, 2, 3]).unwrap();
        assert!(c.take(usize::MAX).is_err());
        assert!(c.take(4).is_err());
        assert_eq!(c.position(), 0);
        assert_eq!(c.take(2).unwrap(), &[1, 2]);
        assert!(c.finish().is_err());
        assert!(Cursor::new(&vec![0; MAX_FRAME + 1]).is_err());
    }
    #[test]
    fn adversarial_length_and_count() {
        let max_bytes = u32::MAX.to_le_bytes();
        let mut c = Cursor::new(&max_bytes).unwrap();
        assert!(c.count(MAX_RECORDS).is_err());
        let mut c = Cursor::new(&[255, 255, 255, 255]).unwrap();
        assert!(c.length_prefixed(64).is_err());
        let mut c = Cursor::new(&[5, 0, 0, 0, 1, 2]).unwrap();
        assert!(c.length_prefixed(64).is_err());
        assert_eq!(c.position(), 4);
        let mut c = Cursor::new(&[2, 0, 0, 0, 9, 8]).unwrap();
        assert_eq!(c.length_prefixed(2).unwrap(), &[9, 8]);
        c.finish().unwrap();
    }
    #[test]
    fn signed_codes_and_unknown_evidence() {
        let raw = (-5_i32).to_le_bytes();
        let mut c = Cursor::new(&raw).unwrap();
        assert_eq!(c.i32_le().unwrap(), -5);
        c.finish().unwrap();
        let unknown: Evidence<u32> = Evidence::Unknown;
        assert_eq!(unknown, Evidence::Unknown);
    }
}
