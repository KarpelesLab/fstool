//! Native, read-only EROFS for single-device images with uncompressed
//! flat files. Both compact and extended inodes and inline tails are
//! supported. Files are read directly from the borrowed block device.
//!
//! This reader does not follow symlinks or expose extended attributes.
//! It rejects unsupported layouts and names that cannot be represented
//! by the UTF-8 inspection API.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Erofs, "erofs");

const SUPER_OFFSET: u64 = 1024;
const MAGIC: u32 = 0xe0f5_e1e2;
const DIRENT: usize = 12;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("erofs: {reason}"))
}

fn le16(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(buf[offset..offset + 2].try_into().unwrap())
}

fn le32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn le64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

#[derive(Clone, Copy)]
struct Inode {
    attrs: FileAttrs,
    // Whole blocks at a flat physical offset, followed by an optional
    // final fragment stored immediately after the inode and xattrs.
    start: Option<u64>,
    flat_len: u64,
    tail: u64,
}

impl Inode {
    fn read_at(&self, dev: &mut dyn BlockDevice, mut pos: u64, buf: &mut [u8]) -> Result<()> {
        if pos > self.attrs.size || buf.len() as u64 > self.attrs.size - pos {
            return Err(invalid("read exceeds inode length"));
        }
        let prefix = self.flat_len.saturating_sub(pos).min(buf.len() as u64) as usize;
        if prefix != 0 {
            if let Some(start) = self.start {
                dev.read_at(start + pos, &mut buf[..prefix])?;
            } else {
                buf[..prefix].fill(0);
            }
            pos += prefix as u64;
        }
        if prefix < buf.len() {
            dev.read_at(self.tail + (pos - self.flat_len), &mut buf[prefix..])?;
        }
        Ok(())
    }
}

/// A validated EROFS superblock. Individual inode and directory records
/// are decoded on demand.
pub struct Erofs {
    block_size: u32,
    blocks: u64,
    inodes: u64,
    root: u64,
    metadata: u64,
    epoch: u64,
    label: String,
    uuid: [u8; 16],
}

impl Erofs {
    /// Open the filesystem at the beginning of the device or partition.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let mut sb = [0; 128];
        if dev.total_size() < SUPER_OFFSET + sb.len() as u64 {
            return Err(invalid("truncated superblock"));
        }
        dev.read_at(SUPER_OFFSET, &mut sb)?;
        if le32(&sb, 0) != MAGIC || !(9..=16).contains(&sb[12]) {
            return Err(invalid("bad magic or invalid block size"));
        }
        let block_size = 1u32 << sb[12];
        let bs = u64::from(block_size);
        let blocks = u64::from(le32(&sb, 36));
        let span = blocks * bs;
        let sb_len = bs - SUPER_OFFSET % bs;
        if span > dev.total_size()
            || span < SUPER_OFFSET + sb_len
            || sb_len < 128 + 16 * u64::from(sb[13])
        {
            return Err(invalid("superblock or blocks exceed volume"));
        }
        if le32(&sb, 8) & 1 != 0 {
            let mut bytes = vec![0; sb_len as usize];
            dev.read_at(SUPER_OFFSET, &mut bytes)?;
            bytes[4..8].fill(0);
            // EROFS stores the raw Castagnoli state before final inversion.
            if !crate::crc::crc32c(&bytes) != le32(&sb, 4) {
                return Err(invalid("superblock checksum mismatch"));
            }
        }
        // Compression flags can be present even when some files use the
        // flat layout. Long xattr name prefixes do not change data offsets.
        let incompat = le32(&sb, 80);
        if incompat & !0x43 != 0 || le16(&sb, 86) != 0 || sb[90] != 0 {
            return Err(Error::Unsupported(format!(
                "erofs: incompatible features {incompat:#x}, extra devices or custom directory blocks"
            )));
        }
        let label = sb[64..80].split(|&b| b == 0).next().unwrap_or_default();
        let fs = Self {
            block_size,
            blocks,
            inodes: le64(&sb, 16),
            root: u64::from(le16(&sb, 14)),
            metadata: u64::from(le32(&sb, 40)) * bs,
            epoch: le64(&sb, 24),
            label: String::from_utf8_lossy(label).into_owned(),
            uuid: sb[48..64].try_into().unwrap(),
        };
        if fs.inodes == 0 || fs.inode(dev, fs.root)?.attrs.kind != EntryKind::Dir {
            return Err(invalid("missing root directory"));
        }
        Ok(fs)
    }

    /// Volume label, empty if unset.
    pub fn volume_name(&self) -> &str {
        &self.label
    }

    /// Filesystem UUID from the superblock.
    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }

    /// Filesystem block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Inode count recorded at image creation.
    pub fn inode_count(&self) -> u64 {
        self.inodes
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: self.block_size,
            blocks: self.blocks,
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.inodes,
            inodes_free: 0,
            name_max: 255,
        }
    }

    fn check_range(&self, off: u64, len: u64) -> Result<()> {
        let end = self.blocks * u64::from(self.block_size);
        if off > end || len > end - off {
            return Err(invalid("inode or data range extends outside filesystem"));
        }
        Ok(())
    }

    fn inode(&self, dev: &mut dyn BlockDevice, nid: u64) -> Result<Inode> {
        let off = nid
            .checked_mul(32)
            .and_then(|x| self.metadata.checked_add(x))
            .ok_or_else(|| invalid("inode offset overflow"))?;
        self.check_range(off, 32)?;
        let mut buf = [0; 64];
        dev.read_at(off, &mut buf[..32])?;
        let format = le16(&buf, 0);
        let layout = (format >> 1) & 7;
        if format & !0x1f != 0 || !matches!(layout, 0 | 2) {
            return Err(Error::Unsupported(format!(
                "erofs: inode {nid} uses unsupported layout {layout} or flags {format:#x}"
            )));
        }
        let mode = le16(&buf, 4);
        let kind = match mode & 0o170000 {
            0o100000 => EntryKind::Regular,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => return Err(invalid("invalid inode mode")),
        };
        let extended = format & 1 != 0;
        let single = !extended && kind != EntryKind::Dir && format & 16 != 0;
        let (size, uid, gid, mtime, nlink) = if extended {
            self.check_range(off, 64)?;
            dev.read_at(off + 32, &mut buf[32..])?;
            (
                le64(&buf, 8),
                le32(&buf, 24),
                le32(&buf, 28),
                le64(&buf, 32),
                le32(&buf, 44),
            )
        } else {
            (
                u64::from(le32(&buf, 8)),
                u32::from(le16(&buf, 24)),
                u32::from(le16(&buf, 26)),
                self.epoch.saturating_add(u64::from(le32(&buf, 12))),
                if single { 1 } else { u32::from(le16(&buf, 6)) },
            )
        };
        if size > i64::MAX as u64 || nlink == 0 || (kind == EntryKind::Dir && size < 13) {
            return Err(invalid("invalid inode length or link count"));
        }
        let xattrs = u64::from(le16(&buf, 2));
        let metadata_len =
            if extended { 64 } else { 32 } + if xattrs == 0 { 0 } else { 8 + 4 * xattrs };
        self.check_range(off, metadata_len)?;
        let tail = off + metadata_len;
        let bs = u64::from(self.block_size);
        let tail_len = if layout == 2 && size != 0 {
            (size - 1) % bs + 1
        } else {
            0
        };
        if tail % bs + tail_len > bs {
            return Err(invalid("inline data crosses a block boundary"));
        }
        self.check_range(tail, tail_len)?;
        let flat_len = size - tail_len;
        let device = matches!(kind, EntryKind::Char | EntryKind::Block);
        let block = le32(&buf, 16);
        let sparse = block == u32::MAX && layout == 0 && kind == EntryKind::Regular;
        let start = if flat_len == 0 || device || sparse {
            None
        } else {
            let offset = u64::from(block) * bs;
            self.check_range(offset, flat_len)?;
            Some(offset)
        };
        let mtime = mtime.min(u64::from(u32::MAX)) as u32;
        let attrs = FileAttrs {
            kind,
            mode: mode & 0o7777,
            uid,
            gid,
            size,
            blocks: if start.is_none() && tail_len == 0 {
                0
            } else {
                size.div_ceil(512)
            },
            nlink,
            mtime,
            atime: mtime,
            ctime: mtime,
            rdev: if device { block } else { 0 },
            inode: le32(&buf, 20),
        };
        Ok(Inode {
            attrs,
            start,
            flat_len,
            tail,
        })
    }

    // Each directory block starts with packed 12-byte records and ends
    // with their names. The first name offset determines the record count.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        mut visit: impl FnMut(&mut dyn BlockDevice, &str, u64) -> Result<bool>,
    ) -> Result<()> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("erofs: expected directory".into()));
        }
        let mut block = vec![0; self.block_size as usize];
        let mut pos = 0;
        while pos < dir.attrs.size {
            let n = (dir.attrs.size - pos).min(u64::from(self.block_size)) as usize;
            if n < DIRENT {
                return Err(invalid("short directory block"));
            }
            let buf = &mut block[..n];
            dir.read_at(dev, pos, buf)?;
            let names = usize::from(le16(buf, 8));
            if names == 0 || !names.is_multiple_of(DIRENT) || names >= n {
                return Err(invalid("invalid directory record count"));
            }
            for i in (0..names).step_by(DIRENT) {
                let start = usize::from(le16(buf, i + 8));
                let end = if i + DIRENT < names {
                    usize::from(le16(buf, i + DIRENT + 8))
                } else {
                    n
                };
                if start < names || start >= end || end > n {
                    return Err(invalid("invalid directory name offsets"));
                }
                let mut bytes = &buf[start..end];
                if i + DIRENT == names
                    && let Some(end) = bytes.iter().position(|b| *b == 0)
                {
                    bytes = &bytes[..end];
                }
                if bytes.is_empty()
                    || bytes.len() > 255
                    || bytes.contains(&0)
                    || bytes.contains(&b'/')
                {
                    return Err(invalid("invalid directory name"));
                }
                let name = std::str::from_utf8(bytes)
                    .map_err(|_| Error::Unsupported("erofs: non-UTF-8 name".into()))?;
                if !matches!(name, "." | "..") && !visit(dev, name, le64(buf, i))? {
                    return Ok(());
                }
            }
            pos += n as u64;
        }
        Ok(())
    }

    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Inode> {
        let mut inode = self.inode(dev, self.root)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if part == ".." {
                return Err(Error::InvalidArgument(
                    "erofs: parent path component".into(),
                ));
            }
            let mut next = None;
            self.visit_dir(dev, &inode, |_, name, nid| {
                if name == part {
                    next = Some(nid);
                }
                Ok(next.is_none())
            })?;
            let nid =
                next.ok_or_else(|| Error::InvalidArgument(format!("erofs: missing {path:?}")))?;
            inode = self.inode(dev, nid)?;
        }
        Ok(inode)
    }

    /// List children and their metadata. Symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut entries = Vec::new();
        self.visit_dir(dev, &dir, |dev, name, nid| {
            let a = self.inode(dev, nid)?.attrs;
            entries.push(DirEntry {
                name: name.into(),
                kind: a.kind,
                inode: a.inode,
                size: if a.kind == EntryKind::Regular {
                    a.size
                } else {
                    0
                },
            });
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "erofs: expected a regular file".into(),
            ));
        }
        Ok(FileReader { dev, inode, pos: 0 })
    }

    /// Read the stored UTF-8 link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "erofs: expected a symbolic link".into(),
            ));
        }
        if inode.attrs.size == 0 || inode.attrs.size > 65535 {
            return Err(invalid("invalid symbolic link length"));
        }
        let mut buf = vec![0; inode.attrs.size as usize];
        inode.read_at(dev, 0, &mut buf)?;
        if buf.contains(&0) {
            return Err(invalid("NUL in symbolic link"));
        }
        String::from_utf8(buf)
            .map_err(|_| Error::Unsupported("erofs: non-UTF-8 symbolic link".into()))
    }
}

/// A seekable uncompressed EROFS file. Reads span flat blocks and an
/// inline tail without buffering the file.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    inode: Inode,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.inode.attrs.size
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len().saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n > 0 {
            self.inode
                .read_at(self.dev, self.pos, &mut buf[..n])
                .map_err(io::Error::other)?;
            self.pos += n as u64;
        }
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len()) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "erofs: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
