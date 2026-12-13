//! Build replacement extent trees in memory against a private copy of
//! the old bitmaps. Only the revalidated apply pass copies file bytes.

use super::super::{
    extent::{self, ExtentRun},
    verify::Tail,
};
use super::{BlockDevice, DefaultHasher, Error, Ext, Hash, Result};

#[derive(Hash)]
struct CopyRun {
    src: u32,
    dst: u32,
    blocks: u32,
    unwritten: bool,
}

#[derive(Default)]
pub(super) struct Moves {
    copies: Vec<CopyRun>,
    /// Highest block needed in the retained prefix, exclusive.
    pub end: u64,
    /// Remaining workspace after reserving space for the old bitmaps.
    budget: u64,
}

fn unsupported(reason: &str) -> Error {
    Error::Unsupported(reason.into())
}

fn reserve(ext: &mut Ext, cut: u32) -> Result<u32> {
    let block = ext.alloc_data_block()?;
    if block >= cut {
        return Err(unsupported(
            "not enough free blocks below the requested end",
        ));
    }
    Ok(block)
}

impl Moves {
    fn charge(&mut self, bytes: u64) -> Result<()> {
        self.budget = self.budget.checked_sub(bytes).ok_or_else(|| {
            unsupported("extent relocation exceeds the verification memory budget")
        })?;
        Ok(())
    }

    /// Keep the part below the cut. Allocate a replacement for each
    /// remaining block, splitting only where the destination fragments.
    fn move_run(
        &mut self,
        ext: &mut Ext,
        run: ExtentRun,
        cut: u32,
        out: &mut Vec<ExtentRun>,
    ) -> Result<u32> {
        let src = run.physical as u32;
        let count = u32::from(run.actual_len());
        let keep = cut.saturating_sub(src).min(count);
        let bias = run.len - run.actual_len();
        if keep != 0 {
            out.push(ExtentRun {
                len: bias + keep as u16,
                ..run
            });
        }
        let mut index = keep;
        while index < count {
            let dst = reserve(ext, cut)?;
            self.end = self.end.max(u64::from(dst) + 1);
            let logical = run
                .logical
                .checked_add(index)
                .ok_or_else(|| unsupported("extent exceeds 32-bit logical block numbers"))?;
            if index != keep
                && let Some(prev) = out.last_mut()
                && prev.physical + u64::from(prev.actual_len()) == u64::from(dst)
            {
                prev.len += 1;
                self.copies.last_mut().unwrap().blocks += 1;
            } else {
                self.charge(80)?;
                out.push(ExtentRun {
                    physical: dst.into(),
                    logical,
                    len: bias + 1,
                });
                self.copies.push(CopyRun {
                    src: src + index,
                    dst,
                    blocks: 1,
                    unwritten: run.is_unwritten(),
                });
            }
            index += 1;
        }
        Ok(count - keep)
    }

    pub(super) fn prepare(
        dev: &mut dyn BlockDevice,
        ext: &mut Ext,
        tail: Tail,
        expected: u64,
        budget: u64,
        hash: &mut DefaultHasher,
    ) -> Result<Self> {
        let mut moves = Self {
            budget,
            ..Self::default()
        };
        let cut = tail.cut as u32;
        let bs = ext.layout.block_size;
        let mut moved = 0;
        let mut retired = Vec::new();
        // Include the staged inode record and bookkeeping for each
        // affected owner. The verifier already bounded its tree shape.
        moves.charge(tail.inodes.len() as u64 * 512)?;
        for (ino, runs, nodes) in tail.inodes {
            let scratch = u64::from(runs) * 64 + u64::from(nodes) * 128;
            moves.charge(scratch)?;
            let mut inode = ext.read_inode(dev, ino)?;
            inode.encode().hash(hash);
            let (old, tree) = ext.extent_tree_contents(dev, &inode)?;
            if old.len() != runs as usize || tree.len() != nodes as usize {
                return Err(unsupported("extent tree changed during verification"));
            }
            tree.hash(hash);
            let mut replacement = Vec::with_capacity(old.len());
            let mut data_blocks = 0;
            for run in old {
                extent::encode_leaf(run).hash(hash);
                data_blocks += u64::from(run.actual_len());
                moved += u64::from(moves.move_run(ext, run, cut, &mut replacement)?);
            }
            // An in-prefix tree block can still hold a tree block for
            // this inode. It must never receive streamed data before
            // metadata commit. Delay freeing unused nodes until the end.
            moved += tree.iter().filter(|&&b| b >= cut).count() as u64;
            let mut reuse = tree.into_iter().filter(|&b| b < cut);
            let (map, new_tree) =
                extent::pack_extent_tree(&replacement, bs, ext.has_metadata_csum(), &mut || {
                    moves.charge(2 * u64::from(bs) + 192)?;
                    let block = reuse.next().map_or_else(|| reserve(ext, cut), Ok)?;
                    moves.end = moves.end.max(u64::from(block) + 1);
                    Ok(block)
                })?;
            retired.extend(reuse);
            let blocks = data_blocks + new_tree.len() as u64 + u64::from(inode.file_acl != 0);
            // The writer represents i_blocks in 32-bit sector units.
            const HUGE_FILE: u32 = 0x0004_0000;
            if inode.flags & HUGE_FILE != 0 || inode.osd2[0..2] != [0, 0] {
                return Err(unsupported("cannot relocate a huge-file inode"));
            }
            inode.blocks_512 = u32::try_from(blocks * u64::from(bs / 512))
                .map_err(|_| unsupported("relocated inode exceeds 32-bit i_blocks"))?;
            inode.block = extent::bytes_to_iblock(&map);
            ext.push_inode(ino, inode);
            for node in new_tree {
                ext.push_data_block(node.phys, node.image);
                ext.track_extent_leaf_block(node.phys, ino);
            }
            moves.budget += scratch;
        }
        // Every non-metadata block in the discarded region must belong
        // to a verified, unique extent or tree node. In particular never
        // drop an indirect block, xattr block or hidden system file.
        if moved != expected {
            return Err(unsupported(
                "the tail includes blocks outside relocatable ext4 extent trees \
                 (such as indirect blocks, xattrs, journals or orphan files)",
            ));
        }
        for block in retired {
            ext.free_block(block);
        }
        moves.copies.hash(hash);
        Ok(moves)
    }

    pub(super) fn copy_data(&self, dev: &mut dyn BlockDevice, block_size: u32) -> Result<()> {
        if self.copies.is_empty() {
            return Ok(());
        }
        let bs = u64::from(block_size);
        let mut buf = vec![0u8; 1 << 20];
        for run in &self.copies {
            let mut src = u64::from(run.src) * bs;
            let mut dst = u64::from(run.dst) * bs;
            let mut len = u64::from(run.blocks) * bs;
            while len != 0 {
                let take = len.min(buf.len() as u64);
                let part = &mut buf[..take as usize];
                if run.unwritten {
                    part.fill(0);
                } else {
                    dev.read_at(src, part)?;
                }
                dev.write_at(dst, part)?;
                src += take;
                dst += take;
                len -= take;
            }
        }
        // Until this barrier succeeds, all changed blocks were free in
        // the old filesystem. No inode points at a replacement yet.
        dev.sync()
    }
}
