//! Read-only Btrfs for single-device, CRC32C filesystems.
//!
//! Opens the top-level filesystem tree. Supports uncompressed inline and
//! regular extents, sparse regions and single-device DUP metadata.
//! Subvolume traversal, compressed data and log replay are unsupported.
//! Superblock and metadata checksums are verified on access. Data checksum
//! verification is outside this reader's scope.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, StatFs};
use crate::{Error, Result};

mod file;
mod tree;
pub use file::FileReader;
use tree::{Key, Root, Trees};
readonly_filesystem!(Btrfs, "btrfs");

const SUPER: u64 = 65536;
const INODE_ITEM: u8 = 1;
const DIR_INDEX: u8 = 96;
const ROOT_ITEM: u8 = 132;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("btrfs: {reason}"))
}
fn unsupported(reason: &str) -> Error {
    Error::Unsupported(format!("btrfs: {reason}"))
}
fn le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}
fn le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}
fn le64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

struct Inode {
    id: u64,
    attrs: FileAttrs,
}

/// An open Btrfs volume. Only the logical chunk map is kept resident.
/// Filesystem metadata is fetched by B-tree key as needed.
pub struct Btrfs {
    trees: Trees,
    fs: Root,
    root_dir: u64,
    total: u64,
    uuid: [u8; 16],
    label: String,
}

impl Btrfs {
    /// Read the primary superblock, chunk tree and top-level root.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let mut sb = [0; 4096];
        if dev.total_size() < SUPER + 4096 {
            return Err(invalid("truncated superblock"));
        }
        dev.read_at(SUPER, &mut sb)?;
        if &sb[64..72] != b"_BHRfS_M" || le64(&sb, 48) != SUPER {
            return Err(invalid("bad primary superblock"));
        }
        if le16(&sb, 196) != 0 {
            return Err(unsupported("only CRC32C checksums are supported"));
        }
        if crate::crc::crc32c(&sb[32..]) != le32(&sb, 0) {
            return Err(invalid("superblock checksum mismatch"));
        }
        if le64(&sb, 136) != 1 {
            return Err(unsupported("multiple devices"));
        }
        if le64(&sb, 96) != 0 {
            return Err(unsupported("tree log needs replay"));
        }
        // Mixed backrefs/groups, compression capability, big metadata,
        // extended refs, skinny metadata, no-holes and simple quotas.
        const SUPPORTED: u64 = 0x1_037d;
        if le64(&sb, 188) & !SUPPORTED != 0 {
            return Err(unsupported(
                "incompatible features or non-top-level default subvolume",
            ));
        }
        let trees = Trees::open(dev, &sb)?;
        let root = Root {
            owner: 1,
            addr: le64(&sb, 80),
            level: sb[198],
            generation: le64(&sb, 72),
        };
        let item = trees.item(dev, root, Key(5, ROOT_ITEM, 0))?;
        if item.len() < 239 {
            return Err(invalid("short filesystem root item"));
        }
        let label = sb[299..555].split(|&b| b == 0).next().unwrap_or_default();
        let fs = Self {
            trees,
            fs: Root {
                owner: 5,
                addr: le64(&item, 176),
                level: item[238],
                generation: le64(&item, 160),
            },
            root_dir: le64(&item, 168),
            total: le64(&sb, 112),
            uuid: sb[32..48].try_into().unwrap(),
            label: String::from_utf8_lossy(label).into_owned(),
        };
        if fs.inode(dev, fs.root_dir)?.attrs.kind != EntryKind::Dir {
            return Err(invalid("invalid root directory"));
        }
        Ok(fs)
    }

    /// Filesystem label, empty if unset.
    pub fn volume_name(&self) -> &str {
        &self.label
    }
    /// The filesystem UUID.
    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }
    /// Btrfs sector size, in bytes.
    pub fn sector_size(&self) -> u32 {
        self.trees.sector
    }
    /// B-tree node size, in bytes.
    pub fn node_size(&self) -> u32 {
        self.trees.node
    }

    fn stats(&self) -> StatFs {
        StatFs {
            block_size: self.sector_size(),
            blocks: self.total / u64::from(self.sector_size()),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: 0,
            inodes_free: 0,
            name_max: 255,
        }
    }

    fn inode(&self, dev: &mut dyn BlockDevice, id: u64) -> Result<Inode> {
        let b = self.trees.item(dev, self.fs, Key(id, INODE_ITEM, 0))?;
        if b.len() < 160 {
            return Err(invalid("short inode item"));
        }
        let mode = le32(&b, 52) as u16;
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
        let time = |off| (le64(&b, off) as i64).clamp(0, i64::from(u32::MAX)) as u32;
        let size = le64(&b, 16);
        if size > i64::MAX as u64 {
            return Err(invalid("inode too large"));
        }
        let attrs = FileAttrs {
            kind,
            mode: mode & 0o7777,
            uid: le32(&b, 44),
            gid: le32(&b, 48),
            size,
            blocks: le64(&b, 24).div_ceil(512),
            nlink: le32(&b, 40),
            atime: time(112),
            ctime: time(124),
            mtime: time(136),
            rdev: le64(&b, 56) as u32,
            inode: id
                .try_into()
                .map_err(|_| unsupported("inode number exceeds 32-bit API"))?,
        };
        Ok(Inode { id, attrs })
    }

    fn children(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        mut visit: impl FnMut(&str, u64) -> Result<()>,
    ) -> Result<()> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("btrfs: expected directory".into()));
        }
        self.trees
            .items(dev, self.fs, dir.id, DIR_INDEX, |_, item| {
                if item.len() < 30 {
                    return Err(invalid("short directory index"));
                }
                let key = Key::decode(item);
                if key.1 == ROOT_ITEM {
                    return Err(unsupported("nested subvolumes"));
                }
                if item[29] & 0x80 != 0 {
                    return Err(unsupported("encrypted directory names"));
                }
                let len = usize::from(le16(item, 27));
                if key.1 != INODE_ITEM
                    || key.2 != 0
                    || !(1..=255).contains(&len)
                    || item.len() != 30 + len + usize::from(le16(item, 25))
                {
                    return Err(invalid("invalid directory index"));
                }
                let name = std::str::from_utf8(&item[30..30 + len])
                    .map_err(|_| unsupported("non-UTF-8 directory name"))?;
                if matches!(name, "." | "..") || name.contains(['/', '\0']) || key.0 == dir.id {
                    return Err(invalid("invalid directory entry"));
                }
                visit(name, key.0)
            })
    }

    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Inode> {
        let mut inode = self.inode(dev, self.root_dir)?;
        let mut ancestors = std::collections::BTreeSet::new();
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if part == ".." {
                return Err(Error::InvalidArgument(
                    "btrfs: parent path component".into(),
                ));
            }
            ancestors.insert(inode.id);
            let mut found = None;
            self.children(dev, &inode, |name, id| {
                if name == part && found.replace(id).is_some() {
                    return Err(invalid("duplicate directory name"));
                }
                Ok(())
            })?;
            let id =
                found.ok_or_else(|| Error::InvalidArgument(format!("btrfs: missing {path:?}")))?;
            if ancestors.contains(&id) {
                return Err(invalid("directory cycle"));
            }
            inode = self.inode(dev, id)?;
        }
        Ok(inode)
    }

    /// List directory entries in directory-index order.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut entries = Vec::new();
        self.children(dev, &dir, |name, id| {
            let inode = id
                .try_into()
                .map_err(|_| unsupported("inode number exceeds 32-bit API"))?;
            entries.push(DirEntry {
                name: name.to_string(),
                inode,
                kind: EntryKind::Unknown,
                size: 0,
            });
            Ok(())
        })?;
        for child in &mut entries {
            let a = self.inode(dev, u64::from(child.inode))?.attrs;
            child.kind = a.kind;
            if a.kind == EntryKind::Regular {
                child.size = a.size;
            }
        }
        Ok(entries)
    }

    /// Open a seekable stream over the file's uncompressed extents.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "btrfs: expected regular file".into(),
            ));
        }
        FileReader::open(self, dev, inode)
    }

    /// Read the stored UTF-8 target of a symbolic link.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "btrfs: expected symbolic link".into(),
            ));
        }
        if !(1..=65535).contains(&inode.attrs.size) {
            return Err(invalid("invalid symlink length"));
        }
        let mut data = vec![0; inode.attrs.size as usize];
        let mut reader = FileReader::open(self, dev, inode)?;
        std::io::Read::read_exact(&mut reader, &mut data)?;
        if data.contains(&0) {
            return Err(invalid("NUL in symbolic link"));
        }
        String::from_utf8(data).map_err(|_| unsupported("non-UTF-8 symbolic link"))
    }
}
