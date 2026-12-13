//! Offline changes to the virtual size. Filesystem metadata is never edited.

use super::{BlockDevice, Mapping, Qcow2Backend, l1l2::OFFSET_MASK};
use crate::block::imageops::ShrinkData;
use crate::{Error, Result};

impl Qcow2Backend {
    /// Returns whether the shrink discarded nonzero guest bytes. Called
    /// with a newly opened, exclusively locked, unencrypted image.
    pub(crate) fn resize_virtual(&mut self, size: u64, policy: ShrinkData) -> Result<bool> {
        let old = self.total_size();
        if size == old {
            return Ok(false);
        }
        if self.header.autoclear_features != 0 {
            return Err(Error::Unsupported(
                "qcow2: cannot resize an image with persistent bitmaps or other autoclear features"
                    .into(),
            ));
        }
        if size < self.backing_size() {
            return Err(Error::Unsupported(
                "qcow2: cannot shrink below the backing size, flatten the image first".into(),
            ));
        }

        // Validate references before allocating or releasing clusters.
        // Only ranges actually mapped by this layer can contain data past
        // the parent. This keeps a sparse multi-terabyte shrink practical.
        let ranges = self.verify_mappings()?;
        if size > old {
            self.grow_to(size)?;
            self.sync()?;
            return Ok(false);
        }
        let mut discarded = false;
        let mut buf = vec![0; crate::block::imageops::COPY_CHUNK];
        'scan: for range in &ranges {
            let mut at = range.start.max(size);
            while at < range.end {
                let n = (range.end - at).min(buf.len() as u64) as usize;
                self.read_at(at, &mut buf[..n])?;
                if buf[..n].iter().any(|&b| b != 0) {
                    if policy == ShrinkData::RequireZero {
                        return Err(Error::InvalidArgument(format!(
                            "resize: nonzero data past {size} bytes (ShrinkData::Discard / --discard drops it)"
                        )));
                    }
                    discarded = true;
                    break 'scan;
                }
                at += n as u64;
            }
        }

        // Publish the shorter virtual length before unlinking any mappings.
        // The last partial cluster remains allocated. As for QEMU-shrunk
        // images, grow_to clears its hidden tail before exposing it again.
        crate::block::file::pwrite_all(&self.file, &size.to_be_bytes(), 24)?;
        self.file.sync_data()?;
        self.header.size = size;
        let cs = self.cluster_size;
        let first = size.next_multiple_of(cs);
        // Batch one L2 table at a time, even for many disjoint ranges.
        // The old L1 allocation stays in place for subsequent growth.
        let span = cs * (cs / 8);
        let mut release = Vec::new();
        for i in first / span..old.div_ceil(span) {
            let table = self.l1l2.l1[i as usize] & OFFSET_MASK;
            if table == 0 {
                continue;
            }
            let mut at = (i * span).max(first);
            let end = old.min((i + 1) * span);
            while at < end {
                let (_, j, _) = self.l1l2.split_addr(at);
                match self.l1l2.map(&mut self.file, at)? {
                    Mapping::Unallocated | Mapping::Zero { host_offset: 0 } => {}
                    Mapping::Normal(off) | Mapping::Zero { host_offset: off } => {
                        release.push((off, cs))
                    }
                    Mapping::Compressed {
                        host_offset,
                        byte_len,
                    } => release.push((host_offset, byte_len)),
                }
                self.l1l2.set_l2_entry(table, j, 0)?;
                at += cs;
            }
            self.l1l2.flush(&mut self.file)?;
            self.file.sync_data()?;
            for (offset, len) in release.drain(..) {
                self.refcount.release_range(&mut self.file, offset, len)?;
            }
        }
        self.sync()?;
        Ok(discarded)
    }

    // A previous tool or interrupted resize may leave stale full-cluster
    // mappings beyond EOF. Never expose them on growth.
    pub(super) fn check_growth_tail(&mut self, size: u64) -> Result<()> {
        let cs = self.cluster_size;
        let span = cs * (cs / 8);
        let start = self.total_size().next_multiple_of(cs);
        let last = size.div_ceil(span).min(self.l1l2.l1.len() as u64);
        for i in start / span..last {
            if self.l1l2.l1[i as usize] & OFFSET_MASK == 0 {
                continue;
            }
            let mut pos = (i * span).max(start);
            let end = ((i + 1) * span).min(size);
            while pos < end {
                if !matches!(
                    self.l1l2.map(&mut self.file, pos)?,
                    Mapping::Unallocated | Mapping::Zero { .. }
                ) {
                    return Err(Error::InvalidImage(
                        "qcow2: mappings beyond the virtual end would expose stale data on growth"
                            .into(),
                    ));
                }
                pos += cs;
            }
        }
        Ok(())
    }
}
