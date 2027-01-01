//! Detection shared by open and conversion, even in a build without a
//! decoder. A disabled format must not turn into a bare writable file.

use super::imageops::ImageKind;
use crate::{Error, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub(super) fn detect(path: &Path) -> Result<Option<ImageKind>> {
    if !path.is_file() {
        return Ok(None);
    }
    let mut head = [0; 32];
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let len = size.min(head.len() as u64) as usize;
    file.read_exact(&mut head[..len])?;
    let extension = ImageKind::from_extension(path);
    // Distinguish a real header from an ordinary raw payload beginning
    // with a short ASCII string such as KDMV. Preserve an explicit
    // container suffix on damaged signatures to avoid opening them raw.
    if head.starts_with(b"vhdxfile") {
        let mut magic = [0; 4];
        if extension == ImageKind::Vhdx {
            return Ok(Some(ImageKind::Vhdx));
        }
        if size >= 1 << 20 {
            for at in [65536, 131072] {
                super::file::pread_exact(&file, &mut magic, at)?;
                if &magic == b"head" {
                    return Ok(Some(ImageKind::Vhdx));
                }
            }
        }
    }
    let version = u32::from_le_bytes(head[4..8].try_into().unwrap());
    let hosted = head.starts_with(b"KDMV") || head.starts_with(b"COWD");
    Ok(
        if (hosted && (extension == ImageKind::Vmdk || (size >= 512 && (1..=3).contains(&version))))
            || head.starts_with(b"# Disk DescriptorFile")
        {
            Some(ImageKind::Vmdk)
        } else {
            None
        },
    )
}

pub(super) fn open(path: &Path) -> Result<Option<super::host::OpenedImage>> {
    match detect(path)? {
        #[cfg(feature = "vmdk")]
        Some(ImageKind::Vmdk) => Ok(Some(super::host::OpenedImage::plain(
            "vmdk",
            super::VmdkBackend::open_read_only(path)?,
        ))),
        #[cfg(feature = "vhdx")]
        Some(ImageKind::Vhdx) => Ok(Some(super::host::OpenedImage::plain(
            "vhdx",
            super::VhdxBackend::open_read_only(path)?,
        ))),
        Some(kind) => Err(Error::Unsupported(format!(
            "{} images need the `{}` feature",
            kind.name(),
            kind.name()
        ))),
        None => Ok(None),
    }
}

#[cfg(any(feature = "vmdk", feature = "vhdx"))]
pub(super) use reader::*;

#[cfg(any(feature = "vmdk", feature = "vhdx"))]
mod reader {
    use super::*;
    use crate::block::{BlockDevice, LockedFile, file::pread_exact};
    use std::io::{self, Seek, SeekFrom, Write};

    pub trait Mapping: Send {
        /// Byte offset for one logical block. A hole reads as zero.
        fn offset(&mut self, file: &File, block: u64) -> Result<Option<u64>>;
    }

    /// Read-only virtual disk. Each backend looks up a single grain or
    /// payload block at a time, keeping memory independent of virtual size.
    pub struct Reader<M> {
        pub(crate) file: LockedFile,
        pub(crate) size: u64,
        pub(crate) sector_size: u32,
        pub(crate) block_bytes: u64,
        pub(crate) cursor: u64,
        pub(crate) mapping: M,
    }

    impl<M> std::fmt::Debug for Reader<M> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("VirtualDisk")
                .field("size", &self.size)
                .field("sector_size", &self.sector_size)
                .field("block_bytes", &self.block_bytes)
                .finish_non_exhaustive()
        }
    }

    impl<M: Mapping> BlockDevice for Reader<M> {
        fn block_size(&self) -> u32 {
            self.sector_size
        }
        fn total_size(&self) -> u64 {
            self.size
        }
        fn sync(&mut self) -> Result<()> {
            Ok(())
        }

        fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
            let len = buf.len() as u64;
            if offset.checked_add(len).is_none_or(|end| end > self.size) {
                return Err(Error::OutOfBounds {
                    offset,
                    len,
                    size: self.size,
                });
            }
            while !buf.is_empty() {
                let in_block = offset % self.block_bytes;
                let n = (self.block_bytes - in_block).min(buf.len() as u64) as usize;
                let (chunk, rest) = buf.split_at_mut(n);
                match self.mapping.offset(&self.file, offset / self.block_bytes)? {
                    None => chunk.fill(0),
                    Some(physical) => pread_exact(&self.file, chunk, physical + in_block)?,
                }
                offset += n as u64;
                buf = rest;
            }
            Ok(())
        }
    }

    impl<M: Mapping> Read for Reader<M> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.size.saturating_sub(self.cursor).min(buf.len() as u64) as usize;
            if n != 0 {
                self.read_at(self.cursor, &mut buf[..n])
                    .map_err(io::Error::other)?;
                self.cursor += n as u64;
            }
            Ok(n)
        }
    }

    impl<M> Seek for Reader<M> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.cursor = match pos {
                SeekFrom::Start(pos) => Some(pos),
                SeekFrom::Current(n) => self.cursor.checked_add_signed(n),
                SeekFrom::End(n) => self.size.checked_add_signed(n),
            }
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
            Ok(self.cursor)
        }
    }

    impl<M> Write for Reader<M> {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "read-only virtual disk",
            ))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
