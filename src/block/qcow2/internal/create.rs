//! Build a complete replacement so the original is unchanged if any step
//! fails between sharing the active mappings and publishing the new table.

use super::{InternalSnapshot, Qcow2Backend, imageops, parse, snapshot};
use crate::block::file::pwrite_all;
use crate::block::qcow2::{BlockDevice, COPIED, Mapping, l1l2::OFFSET_MASK};
use crate::{Error, Result};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

impl Qcow2Backend {
    /// Create the **first** disk-only internal snapshot of a closed,
    /// unencrypted standalone qcow2 file. This replaces the file atomically
    /// using a complete temporary copy. Keep the directory and image stable
    /// while it runs. Other hard links are refused on Unix.
    ///
    /// After creation, the active disk and saved disk share clusters.
    /// fstool can read and export both, but refuses to open the container
    /// for writing. Use [`Self::create_snapshot`] instead for writable
    /// branches in fstool.
    pub fn create_internal_snapshot(
        image: impl AsRef<Path>,
        name: &str,
    ) -> Result<InternalSnapshot> {
        if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "qcow2: snapshot name must be 1 to 255 UTF-8 bytes without control characters"
                    .into(),
            ));
        }
        let image = image.as_ref();
        imageops::write_regular(image, |tmp| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if image.metadata()?.nlink() != 1 {
                    return Err(Error::InvalidArgument(
                        "qcow2: refusing to replace a multiply linked image".into(),
                    ));
                }
            }
            let (header, _) = Self::read_header(&mut std::fs::File::open(image)?)?;
            if header.nb_snapshots != 0
                || header.crypt_method != 0
                || header.autoclear_features != 0
                || header.backing_file_size != 0
            {
                return Err(Error::Unsupported(
                    "qcow2: internal snapshot creation requires a standalone, unencrypted image without snapshots or autoclear features".into(),
                ));
            }
            std::fs::copy(image, tmp)?;
            let mut disk = Self::open(tmp)?;
            disk.verify_mappings()?;
            snapshot::check_source(&mut disk, image)?;
            disk.install_snapshot(name)?;
            parse(&mut disk.file, &disk.header)?
                .pop()
                .ok_or_else(super::invalid)
        })
    }

    fn install_snapshot(&mut self, name: &str) -> Result<()> {
        let cs = self.cluster_size;
        let clusters = (u64::from(self.header.l1_size) * 8).div_ceil(cs);
        // One contiguous allocation for the inactive L1 and a single
        // snapshot record (64-byte header + one-byte ID + <=255-byte name).
        let (first, moved) =
            self.refcount
                .alloc_contiguous(&mut self.file, &mut self.file_len, clusters + 1)?;
        self.file.set_len(self.file_len)?;
        if let Some(old) = moved {
            self.refcount.flush(&mut self.file)?;
            self.file.sync_data()?;
            self.commit_refcount_move(old)?;
        }
        let l1_offset = first * cs;
        let table = (first + clusters) * cs;
        self.share_mappings()?;
        let mut l1 = vec![0; (clusters * cs) as usize];
        for (slot, &entry) in l1.as_chunks_mut::<8>().0.iter_mut().zip(&self.l1l2.l1) {
            *slot = entry.to_be_bytes();
        }
        pwrite_all(&self.file, &l1, l1_offset)?;

        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let seconds = u32::try_from(time.as_secs())
            .map_err(|_| Error::Unsupported("qcow2: snapshot creation time exceeds u32".into()))?;
        let mut record = vec![0; cs as usize];
        record[..8].copy_from_slice(&l1_offset.to_be_bytes());
        record[8..12].copy_from_slice(&self.header.l1_size.to_be_bytes());
        record[12..14].copy_from_slice(&1u16.to_be_bytes());
        record[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
        record[16..20].copy_from_slice(&seconds.to_be_bytes());
        record[20..24].copy_from_slice(&time.subsec_nanos().to_be_bytes());
        record[36..40].copy_from_slice(&24u32.to_be_bytes());
        record[48..56].copy_from_slice(&self.header.size.to_be_bytes());
        record[56..64].copy_from_slice(&u64::MAX.to_be_bytes());
        record[64] = b'1';
        record[65..65 + name.len()].copy_from_slice(name.as_bytes());
        pwrite_all(&self.file, &record, table)?;
        self.sync()?;

        let mut fields = [0; 12];
        fields[..4].copy_from_slice(&1u32.to_be_bytes());
        fields[4..].copy_from_slice(&table.to_be_bytes());
        pwrite_all(&self.file, &fields, 60)?;
        self.file.sync_data()?;
        self.header.nb_snapshots = 1;
        self.header.snapshots_offset = table;
        Ok(())
    }

    // The active and inactive L1 now share every L2 table and each of
    // its mappings. QEMU must copy a shared cluster before writing it.
    fn share_mappings(&mut self) -> Result<()> {
        let cs = self.cluster_size;
        for i in 0..self.l1l2.l1.len() {
            let table = self.l1l2.l1[i] & OFFSET_MASK;
            if table == 0 {
                continue;
            }
            self.retain_cluster(table / cs)?;
            for j in 0..self.l1l2.l2_entries {
                let guest = (i as u64 * (cs / 8) + j as u64) * cs;
                let mapping = self.l1l2.map(&mut self.file, guest)?;
                let entry = self.l1l2.l2_cache[&table].entries[j];
                if entry & COPIED != 0 {
                    self.l1l2.set_l2_entry(table, j, entry & !COPIED)?;
                }
                match mapping {
                    Mapping::Unallocated | Mapping::Zero { host_offset: 0 } => {}
                    Mapping::Normal(off) | Mapping::Zero { host_offset: off } => {
                        self.retain_cluster(off / cs)?;
                    }
                    Mapping::Compressed {
                        host_offset,
                        byte_len,
                    } => {
                        for cluster in host_offset / cs..=(host_offset + byte_len - 1) / cs {
                            self.retain_cluster(cluster)?;
                        }
                    }
                }
            }
            // Allow cache eviction before processing more tables. Defer
            // marking L1 dirty so it is written only once.
            self.l1l2.flush(&mut self.file)?;
            self.refcount.flush(&mut self.file)?;
        }
        for entry in &mut self.l1l2.l1 {
            *entry &= !COPIED;
        }
        self.l1l2.l1_dirty = true;
        Ok(())
    }

    fn retain_cluster(&mut self, cluster: u64) -> Result<()> {
        let epb = self.refcount.entries_per_block();
        let offset = self
            .refcount
            .table
            .get((cluster / epb) as usize)
            .copied()
            .filter(|&off| off != 0)
            .ok_or_else(super::invalid)?;
        let block = self.refcount.load_block(&mut self.file, offset)?;
        let count = &mut block.entries[(cluster % epb) as usize];
        if *count == 0 {
            return Err(super::invalid());
        }
        *count = count.checked_add(1).ok_or_else(|| {
            Error::Unsupported("qcow2: snapshot would overflow a refcount".into())
        })?;
        block.dirty = true;
        Ok(())
    }
}
