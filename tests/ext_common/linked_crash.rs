//! A crash that stops an image and its external journal file at the same
//! moment. `CrashInject` crashes one device; the commit would then go on
//! writing to the other (marking the log clean after the dropped
//! checkpoint), leaving a pair no real crash can produce.

use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fstool::block::BlockDevice;

/// One device of a crashing pair: drops every write (and sync) once the
/// shared flag is set. A leader sets it when its write budget runs out.
pub struct Linked<B: BlockDevice> {
    inner: B,
    crashed: Arc<AtomicBool>,
    writes_left: Option<u64>,
}

impl<B: BlockDevice> Linked<B> {
    /// Lets `writes` writes through, then crashes the pair.
    pub fn leader(inner: B, writes: u64, crashed: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            crashed,
            writes_left: Some(writes),
        }
    }

    /// Stops when its leader crashes.
    pub fn follower(inner: B, crashed: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            crashed,
            writes_left: None,
        }
    }

    fn admit(&mut self) -> bool {
        if self.crashed.load(Ordering::SeqCst) {
            return false;
        }
        if let Some(n) = self.writes_left.as_mut() {
            if *n == 0 {
                self.crashed.store(true, Ordering::SeqCst);
                return false;
            }
            *n -= 1;
        }
        true
    }
}

impl<B: BlockDevice> Read for Linked<B> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<B: BlockDevice> Write for Linked<B> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.admit() {
            return Ok(buf.len());
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<B: BlockDevice> Seek for Linked<B> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl<B: BlockDevice> BlockDevice for Linked<B> {
    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }
    fn total_size(&self) -> u64 {
        self.inner.total_size()
    }
    fn sync(&mut self) -> fstool::Result<()> {
        if self.crashed.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.inner.sync()
    }
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> fstool::Result<()> {
        if !self.admit() {
            return Ok(());
        }
        self.inner.write_at(offset, buf)
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> fstool::Result<()> {
        self.inner.read_at(offset, buf)
    }
    fn zero_range(&mut self, offset: u64, len: u64) -> fstool::Result<()> {
        if !self.admit() {
            return Ok(());
        }
        self.inner.zero_range(offset, len)
    }
    fn can_grow(&self) -> bool {
        self.inner.can_grow()
    }
    fn max_size(&self) -> Option<u64> {
        self.inner.max_size()
    }
    fn grow_to(&mut self, new_size: u64) -> fstool::Result<()> {
        self.inner.grow_to(new_size)
    }
}

/// A new crash flag.
pub fn flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// Whether the pair sharing `flag` has crashed.
pub fn crashed(flag: &Arc<AtomicBool>) -> bool {
    flag.load(Ordering::SeqCst)
}
