//! Directory read helpers: walking a directory's blocks a contiguous run
//! at a time, reading the inodes of a listing through a one-block
//! inode-table cache, and resolving a name through an HTree index.

use super::inode::{self, Inode};
use super::{BlockDevice, Ext, htree};
use crate::Result;

/// Directory blocks fetched per device read when walking a contiguous
/// run (128 KiB at 4 KiB blocks).
const DIR_CHUNK_BLOCKS: u32 = 32;

/// The inode-table block most recently read by
/// [`Ext::read_inode_cached`]. Consecutive entries of a directory
/// listing usually have neighbouring inode numbers, which share a table
/// block: one read serves all of them instead of one read per entry.
#[derive(Default)]
pub(crate) struct InodeBlockCache {
    block: Option<u64>,
    buf: Vec<u8>,
}

/// A directory being populated. Keep the raw names so that case,
/// non-UTF-8 bytes and collisions have exactly the on-disk semantics.
#[derive(Debug, Default)]
pub(super) struct InsertIndex {
    pub ino: u32,
    pub full: bool,
    pub names: std::collections::HashMap<Box<[u8]>, u32>,
}

impl InsertIndex {
    // Bound the memory used for one very large directory. Fall back to
    // normal lookups if the complete directory won't fit.
    const MAX: usize = 256 * 1024;

    pub fn record(&mut self, name: &[u8], ino: u32) -> bool {
        if self.full {
            return false;
        }
        if self.names.len() >= Self::MAX {
            self.full = true;
            self.names = Default::default();
            return false;
        }
        self.names.entry(name.into()).or_insert(ino);
        true
    }
}

impl Ext {
    pub(super) fn check_new_name(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        dir: &Inode,
        name: &[u8],
    ) -> Result<()> {
        if name.is_empty()
            || name.len() > 255
            || matches!(name, b"." | b"..")
            || name.contains(&0)
            || name.contains(&b'/')
        {
            return Err(crate::Error::InvalidArgument(
                "ext: invalid entry name".into(),
            ));
        }
        if self.insert_index.as_ref().is_none_or(|idx| idx.ino != ino) {
            let mut index = InsertIndex {
                ino,
                ..Default::default()
            };
            let blocks = dir
                .size
                .div_ceil(self.layout.block_size)
                .min(self.sb.blocks_count);
            let typed = self.has_filetype();
            let inodes = self.sb.inodes_count;
            self.for_each_dir_block(dev, dir, blocks, |_, _, mut data| {
                // Decode the entire block. Checksum tails and dx nodes
                // look like free records and are skipped.
                while !data.is_empty() {
                    let Some(entry) = super::dir::decode_entry(data, typed) else {
                        return Err(crate::Error::InvalidImage(format!(
                            "ext: invalid entry in directory inode {ino}"
                        )));
                    };
                    if entry.inode > inodes {
                        return Err(crate::Error::InvalidImage(format!(
                            "ext: entry in directory {ino} references inode {} beyond inode count {inodes}", entry.inode
                        )));
                    }
                    if entry.inode != 0 && !index.record(entry.name, entry.inode) {
                        return Ok(false);
                    }
                    data = &data[entry.rec_len..];
                }
                Ok(true)
            })?;
            self.insert_index = Some(index);
        }
        if self.lookup_dir_entry(dev, ino, name)?.is_some() {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: entry {:?} already exists in directory {ino}",
                String::from_utf8_lossy(name)
            )));
        }
        Ok(())
    }

    /// Call `f(dev, logical, bytes)` for every mapped block of directory
    /// `inode` among logical blocks `0..n_blocks`, in order; holes are
    /// skipped. Stops early when `f` returns `Ok(false)`.
    ///
    /// Blocks are resolved a run at a time ([`Ext::file_block_run`]) and
    /// fetched up to [`DIR_CHUNK_BLOCKS`] per device read, instead of a
    /// tree walk plus a read per block. Staged (not yet flushed) blocks
    /// still win over the device copy, and a chunk that fails to read as
    /// a whole is retried block by block so a bad block late in a chunk
    /// does not hide the good ones before it.
    pub(crate) fn for_each_dir_block(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
        n_blocks: u32,
        mut f: impl FnMut(&mut dyn BlockDevice, u32, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let bs = self.layout.block_size as usize;
        let mut buf: Vec<u8> = Vec::new();
        let mut n = 0u32;
        while n < n_blocks {
            let run = self.file_block_run(dev, inode, n)?;
            let len = run.len.min(n_blocks - n);
            if run.phys == 0 {
                n += len;
                continue;
            }
            let mut k = 0u32;
            while k < len {
                let chunk = (len - k).min(DIR_CHUNK_BLOCKS);
                let first = run.phys_at(k);
                buf.resize(chunk as usize * bs, 0);
                let staged = !self.data_blocks.is_empty()
                    && (0..chunk).any(|j| self.data_block_pos(first + j).is_some());
                if staged || dev.read_at(first as u64 * bs as u64, &mut buf).is_err() {
                    for j in 0..chunk {
                        let j = j as usize;
                        self.read_block(dev, first + j as u32, &mut buf[j * bs..(j + 1) * bs])?;
                        if !f(dev, n + k + j as u32, &buf[j * bs..(j + 1) * bs])? {
                            return Ok(());
                        }
                    }
                } else {
                    for (j, block) in buf.chunks(bs).enumerate() {
                        if !f(dev, n + k + j as u32, block)? {
                            return Ok(());
                        }
                    }
                }
                k += chunk;
            }
            n += len;
        }
        Ok(())
    }

    /// [`Ext::read_inode`] through a one-block inode-table cache. Staged
    /// inodes still take precedence. Falls back to the plain per-inode
    /// read when the table block cannot be read whole (e.g. a table
    /// running off the end of a truncated image).
    pub(crate) fn read_inode_cached(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        cache: &mut InodeBlockCache,
    ) -> Result<Inode> {
        if ino == 0 || ino > self.layout.inodes_count || self.staged_inode(ino).is_some() {
            return self.read_inode(dev, ino);
        }
        let ipg = self.layout.inodes_per_group;
        let group = ((ino - 1) / ipg) as usize;
        let idx = (ino - 1) % ipg;
        let bs = self.layout.block_size as usize;
        let isz = self.layout.inode_size as usize;
        if group >= self.layout.groups.len()
            || isz < inode::INODE_BASE_SIZE
            || isz > bs
            || !bs.is_multiple_of(isz)
        {
            return self.read_inode(dev, ino);
        }
        let per_block = (bs / isz) as u32;
        let blk = self.layout.groups[group].inode_table as u64 + (idx / per_block) as u64;
        if cache.block != Some(blk) {
            cache.buf.resize(bs, 0);
            if dev.read_at(blk * bs as u64, &mut cache.buf).is_err() {
                cache.block = None;
                return self.read_inode(dev, ino);
            }
            cache.block = Some(blk);
        }
        let off = (idx % per_block) as usize * isz;
        Ok(Inode::decode(
            cache.buf[off..off + inode::INODE_BASE_SIZE]
                .try_into()
                .expect("slice is INODE_BASE_SIZE long"),
        ))
    }

    /// Look `name` up through the HTree index of directory `inode`
    /// (`EXT4_INDEX_FL`): hash the name, descend dx_root → dx_node(s) →
    /// leaf, and search that one leaf block. `Ok(Some(ino))` on a hit.
    /// `Ok(None)` means "not decided here": an unsupported hash, an index
    /// that doesn't parse, or a name absent from its leaf (it may sit in
    /// a hash-collision continuation leaf, or have been placed by an
    /// index-unaware writer) — the caller then falls back to the linear
    /// scan, so the answer never differs from it for a well-formed
    /// directory, only the cost.
    pub(crate) fn htree_find(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
        n_blocks: u32,
        name: &[u8],
    ) -> Result<Option<u32>> {
        let Some((_, leaf)) = self.htree_leaf(dev, inode, n_blocks, name)? else {
            return Ok(None);
        };
        let mut buf = vec![0u8; self.layout.block_size as usize];
        self.read_block(dev, leaf, &mut buf)?;
        let data = super::dirent_area(&buf, false, self.has_metadata_csum());
        match self.find_name_in_dir_block(data, self.has_filetype(), name) {
            Ok(found) => Ok(found),
            // A damaged leaf: let the linear scan report (or skip) it.
            Err(_) => Ok(None),
        }
    }

    /// Route `name` through the HTree index of directory `inode` to the
    /// leaf its hash selects: `Ok(Some((logical, physical)))`. `Ok(None)`
    /// when the index can't route it (unsupported hash or depth, an
    /// index that doesn't parse, a pointer outside the directory) — the
    /// caller then falls back to scanning every block.
    pub(crate) fn htree_leaf(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
        n_blocks: u32,
        name: &[u8],
    ) -> Result<Option<(u32, u32)>> {
        let bs = self.layout.block_size as usize;
        let mut buf = vec![0u8; bs];
        let root = self.file_block(dev, inode, 0)?;
        if root == 0 {
            return Ok(None);
        }
        self.read_block(dev, root, &mut buf)?;
        // dx_root_info: reserved_zero (24..28), hash_version (28),
        // info_length (29, always 8), indirect_levels (30), flags (31).
        let hash_version = buf[28];
        let info_length = buf[29];
        let levels = buf[30];
        if info_length != 8 || levels > 2 {
            return Ok(None);
        }
        let Ok(hash) = self.dir_hash_for_index(hash_version, name) else {
            return Ok(None);
        };
        let Ok(mut logical) = super::dx_lookup_logical(&buf, htree::DX_ROOT_HEADER_LEN, hash)
        else {
            return Ok(None);
        };
        for _ in 0..levels {
            if logical == 0 || logical >= n_blocks {
                return Ok(None);
            }
            let node = self.file_block(dev, inode, logical)?;
            if node == 0 {
                return Ok(None);
            }
            self.read_block(dev, node, &mut buf)?;
            match super::dx_lookup_logical(&buf, htree::DX_NODE_HEADER_LEN, hash) {
                Ok(l) => logical = l,
                Err(_) => return Ok(None),
            }
        }
        // Block 0 is the dx_root itself, never a leaf.
        if logical == 0 || logical >= n_blocks {
            return Ok(None);
        }
        let leaf = self.file_block(dev, inode, logical)?;
        if leaf == 0 {
            return Ok(None);
        }
        Ok(Some((logical, leaf)))
    }
}
