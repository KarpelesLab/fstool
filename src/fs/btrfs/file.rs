//! Seekable, sparse-aware Btrfs data reader.

use super::{Btrfs, Inode, invalid, le64, unsupported};
use crate::{Result, block::BlockDevice, fs::FileReadHandle};
use std::io::{self, Read, Seek, SeekFrom};

enum Body {
    Inline(Vec<u8>),
    Disk(u64),
    Hole,
}

struct Extent {
    start: u64,
    end: u64,
    body: Body,
}

/// File metadata and a borrowed device. File bytes are fetched on demand.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    extents: Vec<Extent>,
    size: u64,
    pos: u64,
}

impl<'a> FileReader<'a> {
    pub(super) fn open(fs: &Btrfs, dev: &'a mut dyn BlockDevice, inode: Inode) -> Result<Self> {
        let size = inode.attrs.size;
        let mut extents = Vec::new();
        let mut previous_end = 0;
        fs.trees.items(dev, fs.fs, inode.id, 108, |start, b| {
            if b.len() < 21 || start < previous_end {
                return Err(invalid("short or overlapping file extent"));
            }
            if b[16..20] != [0; 4] {
                return Err(unsupported("compressed, encrypted or encoded file extent"));
            }
            if extents.len() >= 1 << 20 {
                return Err(unsupported("more than a million extents in one file"));
            }
            let (len, body) = match b[20] {
                0 => {
                    let len = (b.len() - 21) as u64;
                    // mkfs.btrfs --rootdir includes the trailing NUL in
                    // the extent but excludes it from the symlink's size.
                    let terminated = inode.attrs.kind == crate::fs::EntryKind::Symlink
                        && len == size + 1
                        && b.last() == Some(&0);
                    if start != 0 || (len != size && !terminated) || len != le64(b, 8) {
                        return Err(invalid("invalid inline extent length"));
                    }
                    (len, Body::Inline(b[21..].to_vec()))
                }
                1 | 2 if b.len() >= 53 => {
                    let addr = le64(b, 21);
                    let disk_len = le64(b, 29);
                    let off = le64(b, 37);
                    let len = le64(b, 45);
                    let body = if addr == 0 || b[20] == 2 {
                        Body::Hole // explicit hole or preallocation
                    } else {
                        if off > disk_len || len > disk_len - off {
                            return Err(invalid("data exceeds backing extent"));
                        }
                        Body::Disk(fs.trees.data(addr, disk_len)? + off)
                    };
                    (len, body)
                }
                _ => return Err(invalid("invalid file extent type or size")),
            };
            if len == 0 {
                return Err(invalid("zero-length extent"));
            }
            let end = start
                .checked_add(len)
                .ok_or_else(|| invalid("file extent overflow"))?;
            extents.push(Extent { start, end, body });
            previous_end = end;
            Ok(())
        })?;
        Ok(Self {
            dev,
            extents,
            size,
            pos: 0,
        })
    }
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.size
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.size {
            return Ok(0);
        }
        let i = self.extents.partition_point(|e| e.end <= self.pos);
        let extent = self.extents.get(i);
        let limit = match extent {
            Some(e) if e.start > self.pos => e.start,
            Some(e) => e.end,
            None => self.size,
        };
        let n = (self.size.min(limit) - self.pos).min(buf.len() as u64) as usize;
        if let Some(e) = extent.filter(|e| e.start <= self.pos) {
            let off = self.pos - e.start;
            match &e.body {
                Body::Disk(at) => self
                    .dev
                    .read_at(*at + off, &mut buf[..n])
                    .map_err(io::Error::other)?,
                Body::Inline(bytes) => {
                    buf[..n].copy_from_slice(&bytes[off as usize..off as usize + n])
                }
                Body::Hole => buf[..n].fill(0),
            }
        } else {
            buf[..n].fill(0);
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::Current(off) => i128::from(self.pos) + i128::from(off),
            SeekFrom::End(off) => i128::from(self.size) + i128::from(off),
        };
        self.pos = u64::try_from(next).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "btrfs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
