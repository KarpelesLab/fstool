//! Bounded, read-only checks of exFAT boot regions, directory entry sets,
//! FAT chains, contiguous streams, metadata and the allocation bitmap.
//! No file data is read. A FAT sector cache and two bitmaps suffice for
//! allocation checks, even on media with very large clusters.

use super::{boot::BootSector, dir, format, layout};
use crate::Result;
use crate::block::BlockDevice;
use crate::fs::verify::{Collector, DiagCode, Location, Truncation, VerifyOpts, VerifyReport};

/// Verify an exFAT volume starting at byte zero. Structural errors become
/// diagnostics and device I/O errors propagate. TexFAT is unsupported.
pub fn verify(dev: &mut dyn BlockDevice, opts: &VerifyOpts) -> Result<VerifyReport> {
    let mut c = Collector::new("exfat", opts);
    let mut header = [0; 512];
    let loc = Location::structure("boot-sector");
    if dev.total_size() < 512 {
        c.error(
            DiagCode::HeaderUnreadable,
            loc,
            "device too small for an exFAT boot sector",
        );
        return Ok(c.finish());
    }
    dev.read_at(0, &mut header)?;
    let bs = match BootSector::decode(&header) {
        Ok(bs) => bs,
        Err(e) => {
            c.error(DiagCode::HeaderUnreadable, loc, e.to_string());
            return Ok(c.finish());
        }
    };
    let ss = u64::from(bs.bytes_per_sector());
    let count = u64::from(bs.cluster_count);
    let cb = u64::from(bs.bytes_per_cluster());
    c.report.stats.total_blocks = count;
    if bs.volume_length > dev.total_size() / ss {
        c.error(
            DiagCode::VolumeLargerThanDevice,
            loc,
            "volume exceeds device size",
        );
        return Ok(c.finish());
    }
    if bs.fs_revision_major != 1 || bs.number_of_fats != 1 {
        c.error(
            DiagCode::Unsupported,
            loc,
            "only exFAT 1.x with one FAT is supported",
        );
        return Ok(c.finish());
    }
    if count == 0
        || bs.fat_offset < 24
        || bs.fat_byte_length() < (count + 2) * 4
        || bs.cluster_heap_byte_offset() < bs.fat_byte_offset() + bs.fat_byte_length()
        || bs.cluster_heap_byte_offset() + count * cb > bs.volume_length * ss
    {
        c.error(
            DiagCode::HeaderFieldInvalid,
            loc,
            "invalid or overlapping boot, FAT and heap regions",
        );
        return Ok(c.finish());
    }
    if bs.volume_flags & 2 != 0 {
        c.warn(
            DiagCode::VolumeDirty,
            loc.clone(),
            "volume dirty flag is set",
        );
    }
    if bs.volume_flags & 4 != 0 {
        c.error(
            DiagCode::VolumeInconsistent,
            loc,
            "media failure flag is set",
        );
    }
    check_boot_regions(dev, &mut c, ss as usize)?;

    let bytes = count.div_ceil(8);
    if 2 * bytes > opts.max_bitmap_bytes {
        c.report.truncate(Truncation::Memory);
        return Ok(c.finish());
    }
    let root = bs.first_cluster_of_root_directory;
    let mut v = Verifier {
        c,
        dev,
        bs,
        cb,
        claims: vec![0; bytes as usize],
        bitmap: vec![0; bytes as usize],
        has_bitmap: false,
        has_upcase: false,
        fat_page: [0; 4096],
        cached: None,
        dirs: vec![Stream {
            first: root,
            len: None,
            contiguous: false,
        }],
    };
    if v.fat(0)? != 0xffff_fff8 || v.fat(1)? != layout::FAT_EOC {
        v.c.error(
            DiagCode::HeaderFieldInvalid,
            Location::structure("fat"),
            "invalid reserved FAT entries",
        );
    }
    while let Some(dir) = v.dirs.pop() {
        v.c.report.stats.folders += 1;
        v.directory(dir)?;
        if !v.c.report.is_complete() {
            return Ok(v.c.finish());
        }
    }
    if !v.has_upcase {
        v.c.error(
            DiagCode::RecordInvalid,
            Location::structure("upcase-table"),
            "missing up-case table",
        );
    }
    if !v.has_bitmap {
        v.c.error(
            DiagCode::BitmapInvalid,
            Location::structure("allocation-bitmap"),
            "missing allocation bitmap",
        );
    } else {
        v.compare_allocations()?;
    }
    Ok(v.c.finish())
}

fn check_boot_regions(dev: &mut dyn BlockDevice, c: &mut Collector, ss: usize) -> Result<()> {
    let mut region = vec![0; 12 * ss];
    let mut primary = [0; 512];
    for start in [0, region.len() as u64] {
        dev.read_at(start, &mut region)?;
        let loc = Location::structure("boot-region").at_byte(start);
        let checksum = format::boot_checksum(&region[..11 * ss], ss);
        if region[11 * ss..] != format::make_checksum_sector(checksum, ss) {
            c.error(
                DiagCode::ChecksumMismatch,
                loc.clone(),
                "boot region checksum mismatch",
            );
        }
        // VolumeFlags and PercentInUse can legitimately differ.
        region[106..108].fill(0);
        region[112] = 0;
        if start == 0 {
            primary.copy_from_slice(&region[..512]);
        } else if region[..512] != primary {
            c.error(
                DiagCode::AlternateHeaderMismatch,
                loc,
                "backup boot sector differs from primary",
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Stream {
    first: u32,
    // The root directory alone follows its FAT chain to the end.
    len: Option<u64>,
    contiguous: bool,
}

struct Verifier<'a> {
    c: Collector,
    dev: &'a mut dyn BlockDevice,
    bs: BootSector,
    cb: u64,
    claims: Vec<u8>,
    bitmap: Vec<u8>,
    has_bitmap: bool,
    has_upcase: bool,
    fat_page: [u8; 4096],
    cached: Option<u64>,
    dirs: Vec<Stream>,
}

impl Verifier<'_> {
    fn fat(&mut self, cluster: u32) -> Result<u32> {
        let off = u64::from(cluster) * 4;
        let page = off / 4096 * 4096;
        if self.cached != Some(page) {
            let n = (self.bs.fat_byte_length() - page).min(4096) as usize;
            self.dev
                .read_at(self.bs.fat_byte_offset() + page, &mut self.fat_page[..n])?;
            self.cached = Some(page);
        }
        Ok(layout::le32(&self.fat_page, (off - page) as usize))
    }

    /// Claim every cluster exactly once, visiting it without retaining a
    /// list of clusters. The claim bit detects both loops and cross-links.
    fn walk(
        &mut self,
        stream: Stream,
        mut visit: impl FnMut(&mut Self, u64, u64) -> Result<()>,
    ) -> Result<()> {
        let mut cluster = stream.first;
        let count = stream.len.map(|n| n.div_ceil(self.cb));
        let mut i = 0;
        let loc = Location::structure("cluster-chain").object(u64::from(stream.first));
        loop {
            if !self.c.take_extent() {
                return Ok(());
            }
            if cluster < 2 || cluster >= self.bs.cluster_count + 2 {
                self.c.error(
                    DiagCode::ChainInvalid,
                    loc,
                    format!("cluster {cluster} outside heap"),
                );
                return Ok(());
            }
            let bit = (cluster - 2) as usize;
            let byte = &mut self.claims[bit / 8];
            let mask = 1 << (bit % 8);
            if *byte & mask != 0 {
                self.c.error(
                    DiagCode::ExtentOverlap,
                    loc.blocks(u64::from(cluster), 1),
                    format!("cluster {cluster} already claimed by another stream or a chain loop"),
                );
                return Ok(());
            }
            *byte |= mask;
            let offset = self.bs.cluster_byte_offset(cluster);
            visit(self, offset, i * self.cb)?;
            if !self.c.report.is_complete() {
                return Ok(());
            }
            i += 1;
            if stream.contiguous {
                // FAT slots of NoFatChain streams are undefined.
                if count == Some(i) {
                    return Ok(());
                }
                cluster += 1;
            } else {
                match layout::classify(self.fat(cluster)?) {
                    layout::FatEntry::Next(next) => cluster = next,
                    layout::FatEntry::Eoc => {
                        if let Some(n) = count
                            && n != i
                        {
                            self.c.error(
                                DiagCode::ForkSizeMismatch,
                                loc,
                                format!("chain contains {i} clusters, expected {n}"),
                            );
                        }
                        return Ok(());
                    }
                    _ => {
                        self.c.error(
                            DiagCode::ChainInvalid,
                            loc.blocks(u64::from(cluster), 1),
                            format!("chain reaches a free or bad cluster at {cluster}"),
                        );
                        return Ok(());
                    }
                }
            }
        }
    }

    fn metadata(&mut self, slot: &[u8; 32], loc: Location) -> Result<()> {
        let bitmap = slot[0] == layout::ENTRY_ALLOCATION_BITMAP;
        let len = layout::le64(slot, 24);
        if bitmap {
            if self.has_bitmap || slot[1] != 0 || len != self.bitmap.len() as u64 {
                self.c.error(
                    DiagCode::BitmapInvalid,
                    loc,
                    "duplicate or incorrectly sized bitmap",
                );
                return Ok(());
            }
        } else {
            if self.has_upcase || len == 0 || len > 131072 || !len.is_multiple_of(2) {
                self.c.error(
                    DiagCode::RecordInvalid,
                    loc,
                    "duplicate or incorrectly sized up-case table",
                );
                return Ok(());
            }
            self.has_upcase = true;
        }
        let stream = Stream {
            first: layout::le32(slot, 20),
            len: Some(len),
            contiguous: false,
        };
        let mut sum = 0;
        self.walk(stream, |v, disk, pos| {
            if !v.c.take_node() || pos >= len {
                return Ok(());
            }
            let n = v.cb.min(len - pos) as usize;
            if bitmap {
                v.dev
                    .read_at(disk, &mut v.bitmap[pos as usize..pos as usize + n])?;
                // Never compare claims against a partially loaded map.
                v.has_bitmap = pos + n as u64 == len;
            } else {
                let mut buf = vec![0; n];
                v.dev.read_at(disk, &mut buf)?;
                sum = layout::table_checksum_step(sum, &buf);
            }
            Ok(())
        })?;
        if !bitmap && self.c.report.is_complete() && sum != layout::le32(slot, 4) {
            self.c.error(
                DiagCode::ChecksumMismatch,
                loc,
                "up-case table checksum mismatch",
            );
        }
        Ok(())
    }

    fn directory(&mut self, dir: Stream) -> Result<()> {
        let mut set = Vec::new();
        let mut start = 0;
        let mut done = false;
        let mut page = [0; 4096];
        self.walk(dir, |v, disk, _| {
            if done || !v.c.take_node() {
                return Ok(());
            }
            for off in (0..v.cb).step_by(page.len()) {
                let n = (v.cb - off).min(page.len() as u64) as usize;
                v.dev.read_at(disk + off, &mut page[..n])?;
                for (i, slot) in page[..n].as_chunks::<32>().0.iter().enumerate() {
                    if !v.c.take_record() {
                        return Ok(());
                    }
                    let pos = disk + off + (i * 32) as u64;
                    if !set.is_empty() {
                        set.extend_from_slice(slot);
                        if set.len() == (usize::from(set[1]) + 1) * 32 {
                            v.file(&set, start)?;
                            set.clear();
                        }
                    } else {
                        let loc = Location::structure("directory").at_byte(pos);
                        match slot[0] {
                            0 => {
                                done = true;
                                return Ok(());
                            }
                            t if t & layout::ENTRY_INUSE == 0 => {}
                            layout::ENTRY_ALLOCATION_BITMAP | layout::ENTRY_UPCASE_TABLE
                                if dir.len.is_none() =>
                            {
                                v.metadata(slot, loc)?
                            }
                            layout::ENTRY_FILE if slot[1] >= 2 => {
                                start = pos;
                                set.extend_from_slice(slot);
                            }
                            layout::ENTRY_VOLUME_LABEL if dir.len.is_none() => {}
                            t if t & 0x20 != 0 => {} // Unknown benign entry.
                            t => v.c.error(
                                DiagCode::RecordInvalid,
                                loc,
                                format!("unexpected directory slot {t:#x}"),
                            ),
                        }
                    }
                    if !v.c.report.is_complete() {
                        return Ok(());
                    }
                }
            }
            Ok(())
        })?;
        if !set.is_empty() && self.c.report.is_complete() {
            self.c.error(
                DiagCode::RecordInvalid,
                Location::structure("directory").at_byte(start),
                "entry set exceeds directory",
            );
        }
        Ok(())
    }

    fn file(&mut self, bytes: &[u8], pos: u64) -> Result<()> {
        let loc = Location::structure("directory").at_byte(pos);
        if layout::set_checksum(bytes) != layout::le16(bytes, 2) {
            self.c.error(
                DiagCode::ChecksumMismatch,
                loc,
                "directory entry set checksum mismatch",
            );
            return Ok(());
        }
        let set = match dir::parse_file_set(bytes) {
            Ok(set) => set,
            Err(e) => {
                self.c.error(DiagCode::RecordInvalid, loc, e.to_string());
                return Ok(());
            }
        };
        let len = set.data_length;
        if set.name_length == 0
            || usize::from(set.name_length) != set.name_utf16.len()
            || set.valid_data_length > len
            || (len == 0 && (set.first_cluster != 0 || set.no_fat_chain()))
            || (len != 0 && set.secondary_flags & layout::SECFLAG_ALLOC_POSSIBLE == 0)
            || (set.is_directory
                && (len == 0 || !len.is_multiple_of(self.cb) || set.valid_data_length != len))
        {
            self.c.error(
                DiagCode::RecordInvalid,
                loc,
                "invalid name, stream flags or data lengths",
            );
            return Ok(());
        }
        let stream = Stream {
            first: set.first_cluster,
            len: Some(len),
            contiguous: set.no_fat_chain(),
        };
        if set.is_directory {
            if self.dirs.len() as u64 >= self.c.opts.max_nodes {
                self.c.report.truncate(Truncation::Nodes);
                return Ok(());
            }
            self.dirs.push(stream);
        } else {
            self.c.report.stats.files += 1;
            if len > 0 {
                self.walk(stream, |_, _, _| Ok(()))?;
            }
        }
        Ok(())
    }

    fn compare_allocations(&mut self) -> Result<()> {
        // An unreadable entry set or a partial tree cannot prove a leak.
        let can_find_leaks = self.c.report.error_count == 0;
        let mut free = 0;
        for i in 0..self.bitmap.len() {
            let valid = (self.bs.cluster_count - i as u32 * 8).min(8);
            let mask = u8::MAX >> (8 - valid);
            let alloc = self.bitmap[i] & mask;
            free += u64::from(valid - alloc.count_ones());
            let mut diff = self.claims[i] ^ alloc;
            if !can_find_leaks {
                diff &= !alloc;
            }
            while diff != 0 {
                // In particular, bound the extra FAT reads required to
                // distinguish orphaned clusters from bad clusters.
                if !self.c.take_extent() {
                    return Ok(());
                }
                let bit = diff.trailing_zeros();
                diff &= diff - 1;
                let cluster = i as u32 * 8 + bit + 2;
                let loc = Location::structure("allocation-bitmap").blocks(u64::from(cluster), 1);
                if alloc & (1 << bit) == 0 {
                    self.c.error(
                        DiagCode::BitmapMissingAllocation,
                        loc,
                        format!("claimed cluster {cluster} is marked free"),
                    );
                } else if self.fat(cluster)? != layout::FAT_BAD {
                    self.c.error(
                        DiagCode::BitmapLeakedBlocks,
                        loc,
                        format!("allocated cluster {cluster} has no owner"),
                    );
                }
            }
        }
        self.c.report.stats.free_blocks = free;
        Ok(())
    }
}
