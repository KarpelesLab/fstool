//! Shared write helper: a bumping cursor over a device. The format
//! writers (zip / cpio / ar) own one of these and stream headers +
//! bodies through it, exactly like tar's `TarWriter`.
//!
//! Bounds are the device's business, not the cursor's: a fixed-capacity
//! device (`FileBackend`, `MemoryBackend::new`) rejects a write past its
//! end with `OutOfBounds`, and a growable one
//! (`MemoryBackend::growable`) extends — which is the point of handing a
//! streaming writer a device that starts at 0 bytes. Snapshotting
//! `total_size()` at construction would turn the second case into an
//! error on the first header.

use crate::Result;
use crate::block::BlockDevice;

/// Most bytes a [staged](Cursor::staged) cursor holds before writing
/// them out.
const STAGE_CAP: usize = 256 * 1024;

/// A monotonic write cursor over a device.
pub struct Cursor {
    pos: u64,
    /// For a [staged](Self::staged) cursor: bytes appended but not yet
    /// written, ending at `pos`. `None` writes straight through.
    stage: Option<Vec<u8>>,
    /// The device has accepted a write past its end (it is growable), so
    /// staging an append that extends it can no longer hide a capacity
    /// error the device would have raised at the append itself.
    grows: bool,
}

impl Cursor {
    /// A write-through cursor: every [`write`](Self::write) reaches the
    /// device immediately.
    pub fn new(_dev: &dyn BlockDevice) -> Self {
        Self {
            pos: 0,
            stage: None,
            grows: false,
        }
    }

    /// A staging cursor: appends are gathered in memory (up to 256 KiB)
    /// and reach the device as one large write, so a stream of small
    /// headers and bodies doesn't cost a device write each. Back-patches
    /// go through [`patch`](Self::patch), and the owner must call
    /// [`flush`](Self::flush) before the archive is complete.
    ///
    /// An append that would end past the device's current size is written
    /// through instead, so a fixed-capacity device still reports an
    /// overrun as `OutOfBounds` at that very append; once the device has
    /// grown under such a write it is known to be growable and staging
    /// resumes.
    pub fn staged(_dev: &dyn BlockDevice) -> Self {
        Self {
            pos: 0,
            stage: Some(Vec::new()),
            grows: false,
        }
    }

    /// Current write position (== bytes written so far).
    pub fn position(&self) -> u64 {
        self.pos
    }

    /// Append `buf` at the cursor, advancing it. A fixed-capacity device
    /// reports an overrun as `OutOfBounds`; a growable one extends.
    pub fn write(&mut self, dev: &mut dyn BlockDevice, buf: &[u8]) -> Result<()> {
        let Some(stage) = self.stage.as_mut() else {
            dev.write_at(self.pos, buf)?;
            self.pos += buf.len() as u64;
            return Ok(());
        };
        let past_end = self.pos.saturating_add(buf.len() as u64) > dev.total_size();
        if (past_end && !self.grows) || stage.len() + buf.len() > STAGE_CAP {
            if !stage.is_empty() {
                dev.write_at(self.pos - stage.len() as u64, stage)?;
                stage.clear();
            }
            if past_end && !self.grows {
                // Let the device rule on the overrun now; if it accepts,
                // it grows, and later appends can be staged.
                dev.write_at(self.pos, buf)?;
                self.pos += buf.len() as u64;
                self.grows = true;
                return Ok(());
            }
            if buf.len() >= STAGE_CAP {
                // Large bodies go straight through.
                dev.write_at(self.pos, buf)?;
                self.pos += buf.len() as u64;
                return Ok(());
            }
        }
        stage.extend_from_slice(buf);
        self.pos += buf.len() as u64;
        Ok(())
    }

    /// Overwrite already-appended bytes at absolute offset `off` (a
    /// back-patched header field). Patches still in the stage are applied
    /// in memory; anything else is written to the device.
    pub fn patch(&mut self, dev: &mut dyn BlockDevice, off: u64, data: &[u8]) -> Result<()> {
        if let Some(stage) = self.stage.as_mut() {
            let start = self.pos - stage.len() as u64;
            let end = off.saturating_add(data.len() as u64);
            if off >= start && end <= self.pos {
                let at = (off - start) as usize;
                stage[at..at + data.len()].copy_from_slice(data);
                return Ok(());
            }
            if end > start {
                // Straddles the stage: settle it first so the device
                // write below lands last.
                self.flush(dev)?;
            }
        }
        dev.write_at(off, data)
    }

    /// Write out whatever a staged cursor still holds. A no-op for a
    /// write-through cursor.
    pub fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if let Some(stage) = self.stage.as_mut()
            && !stage.is_empty()
        {
            dev.write_at(self.pos - stage.len() as u64, stage)?;
            stage.clear();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::block::test_util::Counting;

    #[test]
    fn staged_cursor_coalesces_and_patches() {
        let mut dev = Counting::new(MemoryBackend::growable());
        let mut c = Cursor::staged(&dev);
        // The first append runs past the (empty) growable device, so it
        // is written through; the device grows, and once it is known to
        // grow every later append is staged.
        for i in 0..1000u32 {
            c.write(&mut dev, &i.to_le_bytes()).unwrap();
        }
        // A patch inside the stage is applied in memory.
        c.patch(&mut dev, 8, &[0xaa; 4]).unwrap();
        assert_eq!(dev.writes, 1);
        // A large body flushes the stage, then goes straight through.
        let big = vec![0x55u8; STAGE_CAP];
        c.write(&mut dev, &big).unwrap();
        assert_eq!(dev.writes, 3);
        // A patch behind the stage hits the device.
        c.patch(&mut dev, 0, &[0xbb; 4]).unwrap();
        c.write(&mut dev, b"tail").unwrap();
        c.flush(&mut dev).unwrap();
        c.flush(&mut dev).unwrap();
        assert_eq!(dev.writes, 5);
        assert_eq!(c.position(), 4000 + STAGE_CAP as u64 + 4);

        let mut want = Vec::new();
        for i in 0..1000u32 {
            want.extend_from_slice(&i.to_le_bytes());
        }
        want[8..12].fill(0xaa);
        want[0..4].fill(0xbb);
        want.extend_from_slice(&big);
        want.extend_from_slice(b"tail");
        assert_eq!(dev.inner.as_slice(), &want[..]);
    }

    /// On a fixed-capacity device an overrun still fails at the append
    /// that overflows, not at a later flush.
    #[test]
    fn staged_cursor_reports_overrun_at_the_append() {
        let mut dev = MemoryBackend::new(64);
        let mut c = Cursor::staged(&dev);
        c.write(&mut dev, &[1u8; 40]).unwrap();
        let err = c.write(&mut dev, &[2u8; 40]).unwrap_err();
        assert!(
            matches!(
                err,
                crate::Error::OutOfBounds {
                    offset: 40,
                    len: 40,
                    size: 64
                }
            ),
            "{err:?}"
        );
        c.flush(&mut dev).unwrap();
        assert_eq!(&dev.as_slice()[..40], &[1u8; 40]);
    }
}
