//! Session-local virtual capacity limit for newly created devices.
use super::BlockDevice;
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom, Write};

pub(super) struct Limited {
    pub dev: Box<dyn BlockDevice>,
    pub limit: u64,
}

impl Read for Limited {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.read(buf)
    }
}
impl Write for Limited {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.dev.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.dev.flush()
    }
}
impl Seek for Limited {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.dev.seek(pos)
    }
}

impl BlockDevice for Limited {
    fn total_size(&self) -> u64 {
        self.dev.total_size()
    }
    fn block_size(&self) -> u32 {
        self.dev.block_size()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.dev.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        self.dev.write_at(offset, buf)
    }
    fn sync(&mut self) -> Result<()> {
        self.dev.sync()
    }
    fn segments(&self) -> Option<&[u64]> {
        self.dev.segments()
    }
    fn next_data_range(&mut self, offset: u64) -> Result<Option<core::ops::Range<u64>>> {
        self.dev.next_data_range(offset)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
        self.dev.zero_range(offset, len)
    }
    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        self.dev.discard(offset, len)
    }
    fn can_grow(&self) -> bool {
        self.dev.can_grow()
    }
    fn max_size(&self) -> Option<u64> {
        self.can_grow()
            .then(|| self.limit.min(self.dev.max_size().unwrap_or(u64::MAX)))
    }
    fn grow_to(&mut self, size: u64) -> Result<()> {
        if size > self.limit {
            return Err(Error::InvalidArgument(format!(
                "image size {size} exceeds the growth limit of {} bytes",
                self.limit
            )));
        }
        self.dev.grow_to(size)
    }
}
