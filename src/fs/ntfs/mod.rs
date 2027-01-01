//! NTFS — Microsoft's NT File System. Read implementation.
//!
//! ## Status
//!
//! Detection, MFT decode, attribute decode, directory walking via
//! $INDEX_ROOT + $INDEX_ALLOCATION, and streaming reads of $DATA streams
//! (resident, non-resident, sparse, LZNT1-compressed, and alternate data
//! streams) are implemented. The driver follows `$ATTRIBUTE_LIST` spill
//! across multiple MFT records, resolves shared security descriptors via
//! `$Secure:$SDS` (looked up through `$Secure:$SII`), and case-folds
//! directory lookups through the `$UpCase` table. Write support is out
//! of scope.
//!
//! ## Reference
//!
//! - Microsoft "[MS-FSCC] File System Control Codes":
//!   <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/>
//! - Microsoft "[MS-XCA]" §2.5 ("LZNT1 Algorithm Details"):
//!   <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/>
//! - Linux kernel "NTFS3" docs:
//!   <https://docs.kernel.org/filesystems/ntfs3.html>
//! - "NTFS Documentation" by Richard Russon and Yuval Fledel.
//!
//! ## Attribute model — non-Unix metadata
//!
//! NTFS metadata doesn't map cleanly onto POSIX. The shape we adopt for
//! cross-FS conversion is:
//!
//! | NTFS concept                              | xattr key                                | Notes                                                    |
//! |-------------------------------------------|------------------------------------------|----------------------------------------------------------|
//! | `$STANDARD_INFORMATION.file_attributes`   | `user.ntfs.dos_attrs`                    | 32-bit LE: READONLY/HIDDEN/SYSTEM/ARCHIVE/COMPRESSED/etc |
//! | Object ID GUID (`$OBJECT_ID`)             | `user.ntfs.object_id`                    | 16 bytes raw GUID                                        |
//! | Reparse point tag + data (`$REPARSE_POINT`)| `user.ntfs.reparse`                     | Tag (LE u32) prepended to raw reparse data               |
//! | Alternate Data Streams (named `$DATA`)    | `user.ntfs.ads.<name>`                   | Per-stream xattr; binary stream contents                 |
//! | `$SECURITY_DESCRIPTOR` (raw NT SD blob)   | `system.ntfs_security`                   | Resident attribute, OR resolved from `$Secure:$SDS`      |
//! |                                           |                                          | via `$STANDARD_INFORMATION.security_id`                  |
//! | Short (8.3) filename                      | `user.ntfs.short_name`                   | UTF-16LE per `$FILE_NAME` with namespace=DOS             |
//! | Last-write / creation / change / access   | inode timestamps + `user.ntfs.times.raw` | The latter holds all four NT-FILETIME (100 ns) values    |
//!
//! ### NTFS → NTFS round-trip guarantee
//!
//! The cross-FS xattr mapping above is lossy at the sub-100ns level. For
//! NTFS-to-NTFS transfers, the writer copies raw attribute byte streams
//! verbatim rather than going through this mapping.
//!
//! ### Reparse points
//!
//! `$REPARSE_POINT` data is surfaced via `user.ntfs.reparse` (tag + raw
//! data). This driver does NOT follow junctions, symlinks or any other
//! reparse-point type — the target's bytes are intentionally exposed as-is
//! so the caller can decide whether to interpret them. A symlink read as
//! a "file" via `open_file_reader` returns the reparse point's
//! `$DATA` (typically empty) rather than dereferencing the link.

use std::collections::HashMap;
use std::io::Read;

use crate::Result;
use crate::block::BlockDevice;

pub mod attribute;
pub mod attribute_list;
pub mod boot;
mod cache;
pub mod compression;
pub mod format;
pub mod index;
pub mod logfile;
pub mod mft;
pub mod run_list;
pub mod rw;
pub mod secure;
pub mod size_plan;
pub mod upcase_gen;
pub mod writer;

use attribute::{
    ATTR_FLAG_COMPRESSED, ATTR_FLAG_ENCRYPTED, AttributeIter, AttributeKind, FileName,
    StandardInformation, TYPE_ATTRIBUTE_LIST, TYPE_DATA, TYPE_FILE_NAME, TYPE_INDEX_ALLOCATION,
    TYPE_INDEX_ROOT, TYPE_OBJECT_ID, TYPE_REPARSE_POINT, TYPE_SECURITY_DESCRIPTOR,
    TYPE_STANDARD_INFORMATION,
};
use boot::BootSector;
use index::IndexEntry;
use run_list::{Extent, RunMap};
use secure::UpcaseTable;

/// Hard-coded MFT record numbers reserved by NTFS.
pub const MFT_RECORD_MFT: u64 = 0;
pub const MFT_RECORD_ROOT: u64 = 5;
pub const MFT_RECORD_SECURE: u64 = 9;
pub const MFT_RECORD_UPCASE: u64 = 10;

/// Cap on the size of a single security descriptor we'll pull out of
/// `$Secure:$SDS` and surface as `system.ntfs_security`. SDs are normally
/// well under 1 KiB; the 64 KiB cap exists purely as a sanity check
/// against malformed images.
const MAX_SECURITY_DESCRIPTOR_BYTES: u64 = 64 * 1024;

/// Absolute ceiling on any single heap allocation sized from an untrusted
/// on-disk field, independent of device size. Caps pathological values on
/// huge backing devices (e.g. a 4 GiB `real_size` on a 1 TiB image).
const MAX_UNTRUSTED_ALLOC: u64 = 256 * 1024 * 1024;

/// Largest compression unit (bytes) the LZNT1 reader will buffer. It
/// keeps two buffers of this size per open stream. Windows only
/// compresses with 16-cluster units on clusters up to 4 KiB — 64 KiB —
/// so this leaves a wide margin while keeping a crafted
/// `compression_unit` from reserving hundreds of megabytes.
const MAX_COMPRESSION_UNIT_BYTES: u64 = 1024 * 1024;

/// Directory MFT records kept by [`Ntfs`]'s record cache (the root is
/// never evicted). Bounded so a walk over a huge tree stays O(1) memory.
const MFT_CACHE_RECORDS: usize = 64;

/// Bounded cache of fixed-up directory MFT records, so path lookups do
/// not re-read the root (and every other directory on the path) from the
/// device each time. Only used while the volume is read-only
/// (`writer: None`): every write path first installs the writer, and
/// [`Ntfs::read_mft_record`] drops the cache as soon as it sees one, so
/// a cached record can never shadow a rewritten one.
#[derive(Default)]
struct MftRecordCache {
    records: HashMap<u64, Vec<u8>>,
    /// Insertion order of the evictable (non-root) records.
    order: std::collections::VecDeque<u64>,
}

impl MftRecordCache {
    fn get(&self, rec: u64) -> Option<&[u8]> {
        self.records.get(&rec).map(Vec::as_slice)
    }

    fn insert(&mut self, rec: u64, bytes: &[u8]) {
        if self.records.contains_key(&rec) {
            return;
        }
        if rec != MFT_RECORD_ROOT {
            if self.order.len() >= MFT_CACHE_RECORDS
                && let Some(old) = self.order.pop_front()
            {
                self.records.remove(&old);
            }
            self.order.push_back(rec);
        }
        self.records.insert(rec, bytes.to_vec());
    }

    fn clear(&mut self) {
        self.records.clear();
        self.order.clear();
    }
}

/// Validate that an allocation size derived from an untrusted on-disk field
/// is plausible before we hand it to `Vec::with_capacity` / `vec![0; n]`.
/// `want` is rejected if it exceeds either the device size or an absolute
/// ceiling. Returns `want` as a `usize` on success.
fn checked_alloc_len(want: u64, total: u64, what: &str) -> Result<usize> {
    if want > total || want > MAX_UNTRUSTED_ALLOC {
        return Err(crate::Error::InvalidImage(format!(
            "ntfs: {what} size {want} exceeds device/allocation bounds"
        )));
    }
    usize::try_from(want)
        .map_err(|_| crate::Error::InvalidImage(format!("ntfs: {what} size {want} too large")))
}

/// Byte offset on the device of the `$INDEX_ALLOCATION` block at child
/// pointer `vcn` (scaled by `vcn_unit`, see [`index::vcn_unit_bytes`]).
fn index_vcn_offset(
    alloc_runs: &[Extent],
    vcn: u64,
    vcn_unit: u64,
    cluster_size: u64,
) -> Result<u64> {
    let target_bytes = vcn
        .checked_mul(vcn_unit)
        .ok_or_else(|| crate::Error::InvalidImage("ntfs: index VCN byte offset overflow".into()))?;
    let mut walked: u64 = 0;
    for ext in alloc_runs {
        let span = ext
            .length
            .checked_mul(cluster_size)
            .ok_or_else(|| crate::Error::InvalidImage("ntfs: index extent span overflow".into()))?;
        let walked_end = walked.checked_add(span).ok_or_else(|| {
            crate::Error::InvalidImage("ntfs: index run-list offset overflow".into())
        })?;
        if target_bytes < walked_end {
            let local = target_bytes - walked;
            let Some(lcn) = ext.lcn else {
                return Err(crate::Error::InvalidImage(
                    "ntfs: $INDEX_ALLOCATION points to a sparse VCN".into(),
                ));
            };
            return lcn
                .checked_mul(cluster_size)
                .and_then(|b| b.checked_add(local))
                .ok_or_else(|| {
                    crate::Error::InvalidImage("ntfs: index LCN byte offset overflow".into())
                });
        }
        walked = walked_end;
    }
    Err(crate::Error::InvalidImage(format!(
        "ntfs: index VCN {vcn} not in run list"
    )))
}

/// Read the INDX block at device offset `phys` into `buf` and apply its
/// fixup, serving it from (and filling) `cache`.
fn read_index_block(
    cache: &mut cache::IndexBlockCache,
    dev: &mut dyn BlockDevice,
    phys: u64,
    buf: &mut [u8],
) -> Result<()> {
    if let Some(hit) = cache.get(phys, buf.len()) {
        buf.copy_from_slice(hit);
        return Ok(());
    }
    dev.read_at(phys, buf)?;
    mft::apply_fixup(buf, mft::NTFS_BLOCK_SIZE)?;
    cache.insert(phys, buf.to_vec());
    Ok(())
}

/// Check that `ext` — the record an `$ATTRIBUTE_LIST` row of base record
/// `base_no` (bytes `base`) names through `entry_ref` — is an extension
/// record of that file. Its base-record reference must point back at the
/// base record, and the sequence numbers in both references must match
/// the records they name (a zero sequence in a reference is not checked,
/// as in ntfs-3g). Without this a damaged or crafted list could name
/// another file's record and have its attributes read as this file's.
fn check_extension_record(base_no: u64, base: &[u8], entry_ref: u64, ext: &[u8]) -> Result<()> {
    const RECORD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
    let ext_no = entry_ref & RECORD_MASK;
    let back = mft::RecordHeader::parse(ext)?.base_record_ref;
    // A zero reference marks a base record, never an extension.
    if back == 0 || back & RECORD_MASK != base_no {
        return Err(crate::Error::InvalidImage(format!(
            "ntfs: record {ext_no}, named by record {base_no}'s $ATTRIBUTE_LIST, \
             is not an extension of it"
        )));
    }
    // (reference sequence, record it names, that record's bytes)
    for (ref_seq, rec_no, rec) in [(back >> 48, base_no, base), (entry_ref >> 48, ext_no, ext)] {
        let seq = u64::from(u16::from_le_bytes([rec[0x10], rec[0x11]]));
        if ref_seq != 0 && ref_seq != seq {
            return Err(crate::Error::InvalidImage(format!(
                "ntfs: stale reference to record {rec_no} in record {base_no}'s \
                 $ATTRIBUTE_LIST (sequence {ref_seq}, record has {seq})"
            )));
        }
    }
    Ok(())
}

/// Read the INDX block at child pointer `vcn` of the `$INDEX_ALLOCATION`
/// with run list `alloc_runs` into `buf` and apply its fixup.
///
/// A block lying inside one extent is served through `cache`. When
/// clusters are smaller than index blocks, a fragmented allocation can
/// split a block across extents; reading it as one span from its first
/// byte would take the tail from the wrong clusters, so such a block is
/// gathered extent by extent (uncached, like the writer's
/// `read_alloc_block`).
fn read_index_block_vcn(
    cache: &mut cache::IndexBlockCache,
    dev: &mut dyn BlockDevice,
    alloc_runs: &[Extent],
    vcn: u64,
    vcn_unit: u64,
    cluster_size: u64,
    buf: &mut [u8],
) -> Result<()> {
    let phys = index_vcn_offset(alloc_runs, vcn, vcn_unit, cluster_size)?;
    // `index_vcn_offset` has checked this product.
    let byte_off = vcn * vcn_unit;
    match writer::alloc_byte_to_disk(alloc_runs, cluster_size, byte_off) {
        Some((_, left)) if left < buf.len() as u64 => {
            writer::read_alloc_bytes(dev, alloc_runs, cluster_size, byte_off, buf)?;
            mft::apply_fixup(buf, mft::NTFS_BLOCK_SIZE)
        }
        _ => read_index_block(cache, dev, phys, buf),
    }
}

/// Validate an attribute's `compression_unit` exponent and return the number
/// of clusters per compression unit (`1 << compression_unit`). Real NTFS uses
/// 4 (16-cluster units); we accept up to 16 and reject anything larger so the
/// `1 << compression_unit` shift cannot overflow.
fn validate_compression_unit(compression_unit: u8) -> Result<u64> {
    if compression_unit > 16 {
        return Err(crate::Error::InvalidImage(format!(
            "ntfs: implausible compression_unit {compression_unit}"
        )));
    }
    1u64.checked_shl(u32::from(compression_unit))
        .ok_or_else(|| crate::Error::InvalidImage("ntfs: compression_unit shift overflow".into()))
}

pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < 11 {
        return Ok(false);
    }
    let mut head = [0u8; 11];
    dev.read_at(0, &mut head)?;
    Ok(&head[3..11] == boot::NTFS_OEM)
}

/// Convenience re-export of the boot-sector decoder for tests/inspect.
pub use boot::BootSector as ExportedBootSector;

pub struct Ntfs {
    boot: BootSector,
    /// Cached MFT run list: where to read MFT record N from. Empty before
    /// `load_mft_runs` has been called.
    mft_runs: RunMap,
    /// Cached `$UpCase` table for case-insensitive directory lookups.
    /// `None` means "haven't tried yet"; `Some(identity)` means we tried
    /// and the image didn't expose one — names are compared exactly.
    upcase: Option<UpcaseTable>,
    /// Cache of decoded `$Secure:$SII` entries (security_id -> SDS slice).
    /// `None` means "haven't tried yet". An empty `Some(_)` means we tried
    /// and the image had no usable `$Secure`.
    sii_cache: Option<HashMap<u32, (u64, u32)>>,
    /// `security_id` → the `$SDS` descriptor bytes (or `None` when the
    /// id has no `$SII` row). Populated on demand; a directory listing
    /// otherwise re-reads `$SDS` once per file.
    sd_cache: HashMap<u32, Option<Vec<u8>>>,
    /// Recently read directory records (read-only mode only).
    mft_cache: MftRecordCache,
    /// MFT records the writer has read / written, plus deferred
    /// `set_attrs` updates (writer mode only; see [`cache`]).
    wrecs: cache::WriterRecordCache,
    /// Fixed-up INDX blocks by device offset (see [`cache`]).
    indx_cache: cache::IndexBlockCache,
    /// `(parent record, name)` → record of every child whose index entry
    /// is still staged in the writer's directory batch, so resolving it
    /// does not force the parent's index to be serialized.
    staged_names: HashMap<(u64, String), u64>,
    /// `$LogFile` was found clean by this handle and every journalled
    /// transaction since has completed, so `ensure_clean_log` can skip
    /// re-reading it.
    log_checked: bool,
    /// `$LogFile`'s `(device byte offset, size)`, resolved from MFT
    /// record 2 once per handle (nothing this crate writes moves it).
    logfile_loc: Option<(u64, u64)>,
    /// What the last `flush` left on disk for `$Bitmap` / the MFT bitmap,
    /// so the next one rewrites only the bytes that changed.
    flushed_bitmaps: Option<writer::FlushedBitmaps>,
    /// Writer state — populated only after `Ntfs::format` (or
    /// `Ntfs::open_for_write`). Read-only opens leave this `None`.
    writer: Option<writer::WriterState>,
}

impl Ntfs {
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        if dev.total_size() < 512 {
            return Err(crate::Error::InvalidImage(
                "ntfs: device too small to hold a boot sector".into(),
            ));
        }
        let mut buf = [0u8; 512];
        dev.read_at(0, &mut buf)?;
        let boot = BootSector::decode(&buf).ok_or_else(|| {
            crate::Error::InvalidImage(
                "ntfs: boot sector OEM ID is not 'NTFS    ' or geometry is invalid".into(),
            )
        })?;
        // Geometry passed `decode`'s self-consistency checks; now bound the
        // derived sizes against the actual device so a valid-but-hostile BPB
        // cannot force allocations larger than the image can possibly hold.
        let total = dev.total_size();
        let cluster_size = u64::from(boot.cluster_size());
        if cluster_size > total {
            return Err(crate::Error::InvalidImage(
                "ntfs: cluster size exceeds device size".into(),
            ));
        }
        // The MFT's first record must lie within the device.
        let mft_byte = boot
            .mft_lcn
            .checked_mul(cluster_size)
            .ok_or_else(|| crate::Error::InvalidImage("ntfs: $MFT LCN offset overflow".into()))?;
        if mft_byte >= total {
            return Err(crate::Error::InvalidImage(
                "ntfs: $MFT LCN points past end of device".into(),
            ));
        }
        Ok(Self {
            boot,
            mft_runs: RunMap::default(),
            upcase: None,
            sii_cache: None,
            sd_cache: HashMap::new(),
            mft_cache: MftRecordCache::default(),
            wrecs: cache::WriterRecordCache::default(),
            indx_cache: cache::IndexBlockCache::default(),
            staged_names: HashMap::new(),
            log_checked: false,
            logfile_loc: None,
            flushed_bitmaps: None,
            writer: None,
        })
    }

    pub fn total_bytes(&self) -> u64 {
        self.boot
            .total_sectors
            .saturating_mul(u64::from(self.boot.bytes_per_sector))
    }

    pub fn cluster_size(&self) -> u32 {
        self.boot.cluster_size()
    }

    pub fn bytes_per_sector(&self) -> u16 {
        self.boot.bytes_per_sector
    }

    /// The raw BPB sectors-per-cluster byte; values above 0x80 are the
    /// negative form for clusters over 64 KiB (see
    /// [`BootSector::sectors_in_cluster`]). Use [`Self::cluster_size`]
    /// for the cluster size.
    pub fn sectors_per_cluster(&self) -> u8 {
        self.boot.sectors_per_cluster
    }

    pub fn mft_record_size(&self) -> u32 {
        self.boot.mft_record_size()
    }

    pub fn volume_serial(&self) -> u64 {
        self.boot.volume_serial
    }

    pub fn boot_sector(&self) -> &BootSector {
        &self.boot
    }

    /// Read MFT record N from disk into `out`. `out` must be at least
    /// `mft_record_size` bytes; the function applies USA fixup before
    /// returning. The first call lazily loads $MFT's own run list by
    /// reading record 0 directly from `mft_lcn` (bootstrap).
    pub fn read_mft_record(
        &mut self,
        dev: &mut dyn BlockDevice,
        rec: u64,
        out: &mut [u8],
    ) -> Result<()> {
        let rec_size = self.boot.mft_record_size() as usize;
        if out.len() < rec_size {
            return Err(crate::Error::InvalidArgument(
                "ntfs: MFT scratch buffer too small".into(),
            ));
        }
        let out = &mut out[..rec_size];

        // Directory records are cached while the volume is read-only. A
        // writer may rewrite any record behind our back, so its presence
        // turns the cache off (and empties it on the first such call).
        // With a writer, its own record cache takes over: every record
        // write goes through it, so a hit is current (and includes any
        // `set_attrs` change deferred to the next flush).
        if self.writer.is_some() {
            self.mft_cache.clear();
            if let Some(cached) = self.wrecs.get(rec)
                && cached.bytes.len() == out.len()
            {
                out.copy_from_slice(&cached.bytes);
                return Ok(());
            }
        } else if let Some(cached) = self.mft_cache.get(rec) {
            out.copy_from_slice(cached);
            return Ok(());
        }

        // A live writer may have grown $MFT (`WriterState::extend_mft`)
        // since the run list was cached from record 0; its extents are
        // authoritative until `flush` re-stamps record 0, so mirror them.
        if let Some(w) = self.writer.as_ref()
            && !w.layout.mft_extents.is_empty()
        {
            let live: Vec<Extent> = w
                .layout
                .mft_extents
                .iter()
                .map(|&(lcn, length)| Extent {
                    lcn: Some(lcn),
                    length,
                })
                .collect();
            if live != self.mft_runs.runs() {
                self.mft_runs = RunMap::new(live)?;
            }
        }

        // Bootstrap: read record 0 from the BPB-anchored MFT LCN and
        // reconstruct $MFT's own $DATA run list from it.
        if self.mft_runs.runs().is_empty() {
            self.bootstrap_mft_runs(dev)?;
        }

        // For all other records, map record `rec` through the MFT $DATA
        // run list. `mft_runs` is in clusters; the record offset within
        // the MFT (in bytes) is `rec * rec_size`. With clusters smaller
        // than a record, a fragmented $MFT can split a record across two
        // runs, so it is gathered run by run rather than as one span from
        // its first byte.
        let mft_byte_offset = rec
            .checked_mul(rec_size as u64)
            .ok_or_else(|| crate::Error::InvalidImage("ntfs: MFT offset overflow".into()))?;
        let cluster_size = u64::from(self.boot.cluster_size());
        let mut done = 0usize;
        while done < rec_size {
            let byte = mft_byte_offset
                .checked_add(done as u64)
                .ok_or_else(|| crate::Error::InvalidImage("ntfs: MFT offset overflow".into()))?;
            let vcn = byte / cluster_size;
            let in_cluster = byte % cluster_size;
            let Some((ext, local)) = self.mft_runs.lookup(vcn) else {
                return Err(crate::Error::InvalidImage(format!(
                    "ntfs: MFT record {rec} is past the end of $MFT"
                )));
            };
            let Some(lcn) = ext.lcn else {
                return Err(crate::Error::InvalidImage(
                    "ntfs: requested MFT record sits in a sparse run".into(),
                ));
            };
            let phys = lcn
                .checked_add(local)
                .and_then(|c| c.checked_mul(cluster_size))
                .and_then(|b| b.checked_add(in_cluster))
                .ok_or_else(|| {
                    crate::Error::InvalidImage("ntfs: MFT record byte offset overflow".into())
                })?;
            // Bytes left in this run from `byte` on (at least one).
            let left = (ext.length - local).saturating_mul(cluster_size) - in_cluster;
            let n = (rec_size - done).min(usize::try_from(left).unwrap_or(usize::MAX));
            dev.read_at(phys, &mut out[done..done + n])?;
            done += n;
        }
        let usn = mft::record_usn(out);
        mft::apply_fixup(out, mft::NTFS_BLOCK_SIZE)?;
        if self.writer.is_some() {
            if let Some(usn) = usn {
                self.wrecs.put_clean(rec, out.to_vec(), usn);
            }
        } else if let Ok(hdr) = mft::RecordHeader::parse(out)
            && hdr.is_in_use()
            && hdr.is_directory()
        {
            self.mft_cache.insert(rec, out);
        }
        Ok(())
    }

    /// Collect every unnamed, non-resident `$DATA` segment of one MFT
    /// record as `(starting_vcn, runs)`. A `$DATA` split across several
    /// attribute instances (the `$ATTRIBUTE_LIST` case) contributes one
    /// entry per instance.
    fn data_segments(record: &[u8]) -> Result<Vec<(u64, Vec<Extent>)>> {
        let header = mft::RecordHeader::parse(record)?;
        let mut out = Vec::new();
        for attr_res in AttributeIter::new(record, header.first_attribute_offset as usize) {
            let attr = attr_res?;
            if attr.type_code != TYPE_DATA || !attr.name.is_empty() {
                continue;
            }
            match attr.kind {
                AttributeKind::NonResident {
                    starting_vcn, runs, ..
                } => out.push((starting_vcn, runs)),
                AttributeKind::Resident { .. } => {
                    return Err(crate::Error::InvalidImage(
                        "ntfs: $MFT $DATA is resident — impossible".into(),
                    ));
                }
            }
        }
        Ok(out)
    }

    /// Reconstruct `$MFT`'s own `$DATA` run list and cache it in
    /// `self.mft_runs`.
    ///
    /// Record 0 is read directly from the BPB-anchored `$MFT` LCN, since
    /// mapping anything requires the very run list we are building. The
    /// record may hold more than one `$DATA` instance, and once `$MFT` is
    /// fragmented enough that its run list no longer fits one record,
    /// NTFS spills the later segments into extension records and lists
    /// them in record 0's `$ATTRIBUTE_LIST` (ntfs-3g
    /// `ntfs_mft_load`/`ntfs_attrlist_need_expansion`, ntfs3
    /// `ntfs_load_attr_list`). Taking only the first segment truncated
    /// `$MFT` on any such volume, so every record past the first fragment
    /// read back as "past the end of $MFT".
    ///
    /// The extension records themselves live inside `$MFT`, and the
    /// segment starting at VCN 0 always covers them, so they are mapped
    /// through the partial run list gathered from record 0.
    fn bootstrap_mft_runs(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let rec_size = self.boot.mft_record_size() as usize;
        let base_off = self
            .boot
            .mft_lcn
            .checked_mul(u64::from(self.boot.cluster_size()))
            .ok_or_else(|| crate::Error::InvalidImage("ntfs: $MFT LCN offset overflow".into()))?;
        let mut rec0 = vec![0u8; rec_size];
        dev.read_at(base_off, &mut rec0)?;
        mft::apply_fixup(&mut rec0, mft::NTFS_BLOCK_SIZE)?;

        let mut segments = Self::data_segments(&rec0)?;
        if segments.is_empty() {
            return Err(crate::Error::InvalidImage(
                "ntfs: could not locate $MFT $DATA run list in record 0".into(),
            ));
        }
        // Publish what record 0 knows so the extension records — which
        // sit inside $MFT itself — can be mapped. Record 0 must map at
        // least itself: with nothing published, reading an extension
        // record below would re-enter this bootstrap and recurse until
        // the stack overflows.
        let head = RunMap::new(Self::concat_segments(&mut segments))?;
        if head.total_clusters() == 0 {
            return Err(crate::Error::InvalidImage(
                "ntfs: $MFT $DATA in record 0 has no runs".into(),
            ));
        }
        self.mft_runs = head;

        if let Some(alist) = self.read_attribute_list(dev, &rec0)? {
            let mut seen = std::collections::HashSet::from([0u64]);
            for entry in attribute_list::decode(&alist)? {
                if entry.type_code != TYPE_DATA || !entry.name.is_empty() {
                    continue;
                }
                let ext_rec = entry.record_number();
                if !seen.insert(ext_rec) {
                    continue;
                }
                let mut buf = vec![0u8; rec_size];
                self.read_mft_record(dev, ext_rec, &mut buf)?;
                check_extension_record(MFT_RECORD_MFT, &rec0, entry.mft_reference, &buf)?;
                segments.extend(Self::data_segments(&buf)?);
            }
            self.mft_runs = RunMap::new(Self::concat_segments(&mut segments))?;
        }
        Ok(())
    }

    /// Sort `(starting_vcn, runs)` segments by VCN, drop duplicates, and
    /// splice their run lists into one.
    fn concat_segments(segments: &mut [(u64, Vec<Extent>)]) -> Vec<Extent> {
        segments.sort_by_key(|(vcn, _)| *vcn);
        let mut out: Vec<Extent> = Vec::new();
        let mut last_vcn: Option<u64> = None;
        for (vcn, runs) in segments.iter() {
            if last_vcn == Some(*vcn) {
                continue;
            }
            last_vcn = Some(*vcn);
            out.extend(runs.iter().cloned());
        }
        out
    }

    /// Decode `$ATTRIBUTE_LIST`'s value out of `record`, if it has one.
    /// A non-resident list is read straight off the device through its
    /// own run list (those clusters are ordinary volume clusters, not
    /// `$MFT` ones, so this works during the `$MFT` bootstrap too).
    fn read_attribute_list(
        &self,
        dev: &mut dyn BlockDevice,
        record: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let hdr = mft::RecordHeader::parse(record)?;
        for attr_res in AttributeIter::new(record, hdr.first_attribute_offset as usize) {
            let attr = attr_res?;
            if attr.type_code != TYPE_ATTRIBUTE_LIST {
                continue;
            }
            return match attr.kind {
                AttributeKind::Resident { value, .. } => Ok(Some(value.to_vec())),
                AttributeKind::NonResident {
                    real_size, runs, ..
                } => {
                    let cap = checked_alloc_len(real_size, dev.total_size(), "$ATTRIBUTE_LIST")?;
                    let cluster_size = self.boot.cluster_size() as u64;
                    let mut reader = NonResidentReader {
                        dev: &mut *dev,
                        cluster_size,
                        runs: RunMap::new(runs)?,
                        real_size,
                        initialized_size: real_size,
                        pos: 0,
                        cluster_buf: vec![0u8; cluster_size as usize],
                        cached_vcn: u64::MAX,
                        cached_cluster_filled: false,
                    };
                    let mut buf = Vec::with_capacity(cap);
                    reader.read_to_end(&mut buf).map_err(crate::Error::from)?;
                    Ok(Some(buf))
                }
            };
        }
        Ok(None)
    }

    /// Read the base record `rec_no` plus, if it has an `$ATTRIBUTE_LIST`,
    /// every extension record named in that list. Returns a vector of
    /// `(record_number, record_bytes)` pairs ordered base-first.
    fn load_record_set(
        &mut self,
        dev: &mut dyn BlockDevice,
        rec_no: u64,
    ) -> Result<Vec<(u64, Vec<u8>)>> {
        let rec_size = self.boot.mft_record_size() as usize;
        let mut base = vec![0u8; rec_size];
        self.read_mft_record(dev, rec_no, &mut base)?;
        // Look for $ATTRIBUTE_LIST in the base record.
        let alist = self.read_attribute_list(dev, &base)?;
        let mut records: Vec<(u64, Vec<u8>)> = vec![(rec_no, base)];
        let Some(alist_bytes) = alist else {
            return Ok(records);
        };
        let entries = attribute_list::decode(&alist_bytes)?;
        let mut seen = std::collections::HashSet::new();
        seen.insert(rec_no);
        for entry in entries {
            let extension_rec = entry.record_number();
            if extension_rec == rec_no {
                // The list also names attributes that live in the base
                // record — skip those.
                continue;
            }
            if !seen.insert(extension_rec) {
                continue;
            }
            let mut buf = vec![0u8; rec_size];
            self.read_mft_record(dev, extension_rec, &mut buf)?;
            check_extension_record(rec_no, &records[0].1, entry.mft_reference, &buf)?;
            records.push((extension_rec, buf));
        }
        Ok(records)
    }

    /// Walk a directory's index, returning the (file_ref, FileName) of each
    /// entry. Skips DOS-namespace duplicates (those are covered by the
    /// Win32+DOS combined entry that has both names).
    pub fn read_directory(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_rec: u64,
    ) -> Result<Vec<IndexEntry>> {
        let (root_value, alloc_runs) = self.load_dir_index(dev, dir_rec)?;
        let root_hdr = index::IndexRootHeader::parse(&root_value)?;
        let entries_start = root_hdr.entries_start();
        let entries_len = root_hdr.entries_byte_len();

        let mut out = Vec::new();
        let mut visited_blocks = std::collections::HashSet::<u64>::new();
        let root_children =
            index::walk_index_node_owned(&root_value, entries_start, entries_len, |e| {
                out.push(e);
            })?;

        if let Some(runs) = alloc_runs {
            let block_size = root_hdr.index_block_size as usize;
            for vcn in root_children {
                self.descend_index(dev, &runs, block_size, vcn, &mut out, &mut visited_blocks)?;
            }
        }
        Self::dedup_dos_entries(out)
    }

    /// Load directory `dir_rec`'s `$INDEX_ROOT:$I30` value and the merged
    /// `$INDEX_ALLOCATION:$I30` run list (if the index has one).
    fn load_dir_index(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_rec: u64,
    ) -> Result<(Vec<u8>, Option<Vec<Extent>>)> {
        // Flush any entries staged for this directory by the writer's
        // batch cache so the on-disk `$I30` we are about to read reflects
        // every child created so far (transparency for list / path
        // lookups / remove).
        if let Some(w) = self.writer.as_mut()
            && let Some(entries) = w.dir_batch.take(&dir_rec)
        {
            self.serialize_dir(dev, dir_rec, &entries)?;
        }
        let records = self.load_record_set(dev, dir_rec)?;
        let hdr = mft::RecordHeader::parse(&records[0].1)?;
        if !hdr.is_in_use() {
            return Err(crate::Error::InvalidImage(format!(
                "ntfs: directory record {dir_rec} is not in use"
            )));
        }

        // Locate $INDEX_ROOT (must be named "$I30") and optional
        // $INDEX_ALLOCATION (same name) across the merged record set.
        let mut root_value: Option<Vec<u8>> = None;
        let mut alloc_runs: Option<Vec<Extent>> = None;
        for (_rec, rec_buf) in &records {
            let h = mft::RecordHeader::parse(rec_buf)?;
            for attr_res in AttributeIter::new(rec_buf, h.first_attribute_offset as usize) {
                let attr = attr_res?;
                if attr.name != "$I30" {
                    continue;
                }
                match (attr.type_code, attr.kind) {
                    (TYPE_INDEX_ROOT, AttributeKind::Resident { value, .. }) => {
                        root_value = Some(value.to_vec());
                    }
                    (TYPE_INDEX_ALLOCATION, AttributeKind::NonResident { runs, .. }) => {
                        // Multiple $INDEX_ALLOCATION segments are appended
                        // in starting_vcn order via load_record_set, so
                        // just chain runs as we encounter them. NTFS only
                        // splits these for very large directories.
                        match alloc_runs.as_mut() {
                            Some(existing) => existing.extend(runs),
                            None => alloc_runs = Some(runs),
                        }
                    }
                    _ => {}
                }
            }
        }
        let root_value = root_value.ok_or_else(|| {
            crate::Error::InvalidImage(format!("ntfs: record {dir_rec} has no $INDEX_ROOT $I30"))
        })?;
        Ok((root_value, alloc_runs))
    }

    /// Drop DOS-namespace index entries whose file also has a Win32 name.
    fn dedup_dos_entries(out: Vec<IndexEntry>) -> Result<Vec<IndexEntry>> {
        // NTFS stores a separate index entry for the DOS short name when
        // a file's long name is not 8.3-clean: a Win32 entry and a DOS
        // entry with the same `file_ref`. Only that DOS entry is a
        // duplicate. Every other name of the file — a hard link in the
        // same directory, whatever its namespace — is a real entry, so
        // the namespace decides, not a repeated `file_ref`.
        let namespace = |e: &IndexEntry| e.file_name.as_ref().map(|f| f.namespace);
        let has_win32: std::collections::HashSet<u64> = out
            .iter()
            .filter(|e| namespace(e) == Some(FileName::NAMESPACE_WIN32))
            .map(|e| e.file_ref)
            .collect();
        Ok(out
            .into_iter()
            .filter(|e| {
                namespace(e) != Some(FileName::NAMESPACE_DOS) || !has_win32.contains(&e.file_ref)
            })
            .collect())
    }

    fn descend_index(
        &mut self,
        dev: &mut dyn BlockDevice,
        alloc_runs: &[Extent],
        block_size: usize,
        vcn: u64,
        out: &mut Vec<IndexEntry>,
        visited: &mut std::collections::HashSet<u64>,
    ) -> Result<()> {
        let cluster_size = u64::from(self.boot.cluster_size());
        let block_len = checked_alloc_len(block_size as u64, dev.total_size(), "index block")?;
        // Child VCNs are in clusters, or in 512-byte units when the
        // cluster is larger than an index block (see `vcn_unit_bytes`).
        let vcn_unit = index::vcn_unit_bytes(cluster_size, block_size as u64);
        let mut block_buf = vec![0u8; block_len];
        // Explicit work-list instead of recursion: a long (non-cyclic) INDX
        // chain would otherwise overflow the stack. `visited` doubles as the
        // cycle guard.
        let mut stack: Vec<u64> = vec![vcn];
        while let Some(vcn) = stack.pop() {
            if !visited.insert(vcn) {
                return Err(crate::Error::InvalidImage(
                    "ntfs: cycle in $INDEX_ALLOCATION tree".into(),
                ));
            }
            read_index_block_vcn(
                &mut self.indx_cache,
                dev,
                alloc_runs,
                vcn,
                vcn_unit,
                cluster_size,
                &mut block_buf,
            )?;
            let blk_hdr = index::IndexBlockHeader::parse(&block_buf)?;
            let entries_start = blk_hdr.entries_start();
            let entries_len = blk_hdr.entries_byte_len();
            let children =
                index::walk_index_node_owned(&block_buf, entries_start, entries_len, |e| {
                    out.push(e);
                })?;
            stack.extend(children);
        }
        Ok(())
    }

    /// Binary-search directory `dir_rec`'s `$I30` B-tree for `name`.
    ///
    /// Descends root → leaf along the `COLLATION_FILE_NAME` order (names
    /// folded through `$UpCase`), reading one INDX block per level instead
    /// of every block of the directory. Returns an entry whose folded name
    /// equals the folded `name` — not necessarily the same case, nor the
    /// only such entry when POSIX-namespace names differ only by case —
    /// so callers needing an exact answer check the hit and fall back to
    /// [`Self::read_directory`]. A `None` is likewise only a hint: an
    /// index that is not collated the way we expect can hide a name.
    fn search_directory(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_rec: u64,
        name: &str,
    ) -> Result<Option<IndexEntry>> {
        self.ensure_upcase(dev)?;
        let (root_value, alloc_runs) = self.load_dir_index(dev, dir_rec)?;
        let upcase = self.upcase.as_ref().expect("ensure_upcase populated it");
        let key = upcase.fold_str(name);
        let fold = |u: u16| upcase.fold_unit(u);
        let root_hdr = index::IndexRootHeader::parse(&root_value)?;
        let entries_start = root_hdr.entries_start();
        let entries_len = root_hdr.entries_byte_len();
        let mut step =
            index::search_index_node(&root_value, entries_start, entries_len, &key, fold)?;
        let Some(runs) = alloc_runs else {
            return Ok(match step {
                index::NodeSearch::Found(e) => Some(e),
                _ => None,
            });
        };
        let cluster_size = u64::from(self.boot.cluster_size());
        let block_size = root_hdr.index_block_size as usize;
        let block_len = checked_alloc_len(block_size as u64, dev.total_size(), "index block")?;
        let vcn_unit = index::vcn_unit_bytes(cluster_size, block_size as u64);
        let mut block_buf = vec![0u8; block_len];
        let mut visited = std::collections::HashSet::<u64>::new();
        loop {
            let vcn = match step {
                index::NodeSearch::Found(e) => return Ok(Some(e)),
                index::NodeSearch::Absent => return Ok(None),
                index::NodeSearch::Descend(vcn) => vcn,
            };
            if !visited.insert(vcn) {
                return Err(crate::Error::InvalidImage(
                    "ntfs: cycle in $INDEX_ALLOCATION tree".into(),
                ));
            }
            read_index_block_vcn(
                &mut self.indx_cache,
                dev,
                &runs,
                vcn,
                vcn_unit,
                cluster_size,
                &mut block_buf,
            )?;
            let blk_hdr = index::IndexBlockHeader::parse(&block_buf)?;
            step = index::search_index_node(
                &block_buf,
                blk_hdr.entries_start(),
                blk_hdr.entries_byte_len(),
                &key,
                fold,
            )?;
        }
    }

    /// Find the entry named exactly `name` (case-sensitive, non-DOS
    /// namespace) in directory `dir_rec` through the B-tree search.
    /// `None` means "not proven by the fast path" — the caller falls back
    /// to a full [`Self::read_directory`] scan.
    fn search_directory_exact(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_rec: u64,
        name: &str,
    ) -> Result<Option<IndexEntry>> {
        Ok(self.search_directory(dev, dir_rec, name)?.filter(|e| {
            e.file_name
                .as_ref()
                .is_some_and(|f| f.namespace != FileName::NAMESPACE_DOS && f.name == name)
        }))
    }

    /// Resolve a path to its MFT record number. Path components are matched
    /// case-insensitively through the `$UpCase` table (when available). The
    /// root path "/" maps to record 5.
    pub fn lookup_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<u64> {
        if !path.starts_with('/') {
            return Err(crate::Error::InvalidArgument(format!(
                "ntfs: path must be absolute, got {path:?}"
            )));
        }
        self.ensure_upcase(dev)?;
        let mut current = MFT_RECORD_ROOT;
        for component in path.split('/').filter(|s| !s.is_empty()) {
            // Fast path: an exact-case hit from the B-tree search is the
            // entry the full scan below would pick.
            if let Some(entry) = self.search_directory_exact(dev, current, component)? {
                current = entry.file_ref & 0x0000_FFFF_FFFF_FFFF;
                continue;
            }
            let entries = self.read_directory(dev, current)?;
            let mut next: Option<u64> = None;
            for entry in entries {
                if let Some(fname) = entry.file_name {
                    if fname.namespace == FileName::NAMESPACE_DOS {
                        // DOS-namespace entries are covered by the matching
                        // Win32 entry; skip to avoid double matching.
                        continue;
                    }
                    let matches = match self.upcase.as_ref() {
                        Some(t) => t.equals_ignore_case(&fname.name, component),
                        None => fname.name == component,
                    };
                    if matches {
                        next = Some(entry.file_ref & 0x0000_FFFF_FFFF_FFFF);
                        break;
                    }
                }
            }
            current = next.ok_or_else(|| {
                crate::Error::InvalidImage(format!("ntfs: path component {component:?} not found"))
            })?;
        }
        Ok(current)
    }

    /// Resolve `path`'s parent directory and the index entry naming it,
    /// exactly as `list_path(parent)` would report it (exact-case name,
    /// system files hidden at the root), plus the entry's full MFT record
    /// number. Backs `getattr`, which used to list the whole parent
    /// directory per call.
    fn lookup_entry(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(crate::fs::DirEntry, u64)> {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = if parent.is_empty() { "/" } else { parent };
        let not_found = || crate::Error::InvalidArgument(format!("ntfs: no entry at {path:?}"));
        let parent_rec = self.lookup_path(dev, parent)?;
        let hidden = parent_rec == MFT_RECORD_ROOT && name.starts_with('$');
        if let Some(entry) = self.search_directory_exact(dev, parent_rec, name)? {
            if hidden {
                return Err(not_found());
            }
            let rec = entry.file_ref & 0x0000_FFFF_FFFF_FFFF;
            if let Some(de) = Self::to_dir_entry(entry) {
                return Ok((de, rec));
            }
        }
        // Full scan — what `list_path(parent)` would return, without
        // resolving `parent` a second time.
        if hidden {
            return Err(not_found());
        }
        self.read_directory(dev, parent_rec)?
            .into_iter()
            .find_map(|entry| {
                let rec = entry.file_ref & 0x0000_FFFF_FFFF_FFFF;
                Self::to_dir_entry(entry)
                    .filter(|de| de.name == name)
                    .map(|de| (de, rec))
            })
            .ok_or_else(not_found)
    }

    /// Map one index entry to the cross-FS [`crate::fs::DirEntry`].
    fn to_dir_entry(entry: IndexEntry) -> Option<crate::fs::DirEntry> {
        let fname = entry.file_name?;
        let kind = if fname.is_directory() {
            crate::fs::EntryKind::Dir
        } else {
            crate::fs::EntryKind::Regular
        };
        // The MFT reference's upper 16 bits are the sequence number; the
        // public inode field is a u32 so we truncate to the low 32 bits of
        // the record number. Callers doing a real cross-FS map should use
        // `lookup_path`.
        let rec_no = (entry.file_ref & 0x0000_FFFF_FFFF_FFFF) as u32;
        let size = if fname.is_directory() {
            0
        } else {
            fname.real_size
        };
        Some(crate::fs::DirEntry {
            name: fname.name,
            inode: rec_no,
            kind,
            size,
        })
    }

    /// Public list-path API: walks `path`, returns directory entries.
    pub fn list_path(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let rec = self.lookup_path(dev, path)?;
        let entries = self.read_directory(dev, rec)?;
        // At the root, `$I30` indexes the canonical system files
        // (`$MFT`, `$Volume`, `$Bitmap`, …, `$Extend`, the reserved
        // slots 12..15). Hide them from the cross-FS view so the
        // generic walker only sees user-visible entries — they're
        // still present on disk for `ntfs-3g` / chkdsk to find.
        let is_root = rec == MFT_RECORD_ROOT;
        let mut out = Vec::with_capacity(entries.len());
        for de in entries.into_iter().filter_map(Self::to_dir_entry) {
            if is_root && de.name.starts_with('$') {
                continue;
            }
            out.push(de);
        }
        Ok(out)
    }

    /// Open the default unnamed $DATA stream of `path` as a streaming
    /// reader. The reader pulls one cluster at a time through an
    /// internal scratch buffer.
    pub fn open_file_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<Box<dyn Read + 'a>> {
        let rec_no = self.lookup_path(dev, path)?;
        Ok(Box::new(self.open_stream_by_record(dev, rec_no, "")?))
    }

    /// Open a named stream by MFT record + name. `""` means the default
    /// unnamed $DATA. Used by both `open_file_reader` and ADS extraction.
    ///
    /// Honours `$ATTRIBUTE_LIST` spill: if the stream's runs are split
    /// across multiple MFT records, all segments are gathered and chained
    /// by `starting_vcn` before the reader is constructed.
    ///
    /// Compressed `$DATA` (LZNT1) is decoded on the fly, one 16-cluster
    /// "compression unit" at a time. Encrypted `$DATA` (EFS) is refused
    /// with [`crate::Error::Unsupported`].
    ///
    /// The reader is seekable, so a caller after a byte range in the
    /// middle of a big system stream (`$Secure:$SDS`) can jump straight
    /// to it instead of reading and discarding the prefix.
    pub fn open_stream_by_record<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        rec_no: u64,
        stream_name: &str,
    ) -> Result<NtfsSeekableReader<'a>> {
        let records = self.load_record_set(dev, rec_no)?;
        let hdr = mft::RecordHeader::parse(&records[0].1)?;
        if !hdr.is_in_use() {
            return Err(crate::Error::InvalidImage(format!(
                "ntfs: record {rec_no} is not in use"
            )));
        }
        self.stream_reader(dev, rec_no, &records, stream_name)
    }

    /// Build the reader for stream `stream_name` of the already-loaded
    /// record set `records` (base record `rec_no` first). Shared by
    /// [`Self::open_stream_by_record`] and [`Self::open_file_seekable`].
    fn stream_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        rec_no: u64,
        records: &[(u64, Vec<u8>)],
        stream_name: &str,
    ) -> Result<NtfsSeekableReader<'a>> {
        // Gather every $DATA segment matching the requested name across
        // all records in the set. A stream is either one resident
        // attribute or a chain of non-resident pieces whose VCN ranges
        // follow each other; anything else stores it twice (or leaves a
        // hole) and reading one copy would disagree with the sizes the
        // directory lists, so it is refused.
        let duplicated = || {
            crate::Error::InvalidImage(format!(
                "ntfs: stream {stream_name:?} of record {rec_no} is stored more than once"
            ))
        };
        let mut resident_bytes: Option<Vec<u8>> = None;
        // (starting_vcn, last_vcn, allocated, real, initialized, comp_unit, runs)
        type Segment = (u64, u64, u64, u64, u64, u8, Vec<Extent>);
        let mut segments: Vec<Segment> = Vec::new();
        let mut is_encrypted = false;
        let mut is_compressed = false;
        for (_rec, rec_buf) in records {
            let h = mft::RecordHeader::parse(rec_buf)?;
            for attr_res in AttributeIter::new(rec_buf, h.first_attribute_offset as usize) {
                let attr = attr_res?;
                if attr.type_code != TYPE_DATA {
                    continue;
                }
                if attr.name != stream_name {
                    continue;
                }
                if attr.flags & ATTR_FLAG_ENCRYPTED != 0 {
                    is_encrypted = true;
                }
                if attr.flags & ATTR_FLAG_COMPRESSED != 0 {
                    is_compressed = true;
                }
                match attr.kind {
                    AttributeKind::Resident { value, .. } => {
                        if resident_bytes.is_some() {
                            return Err(duplicated());
                        }
                        resident_bytes = Some(value.to_vec());
                    }
                    AttributeKind::NonResident {
                        starting_vcn,
                        last_vcn,
                        allocated_size,
                        real_size,
                        initialized_size,
                        compression_unit,
                        runs,
                    } => {
                        segments.push((
                            starting_vcn,
                            last_vcn,
                            allocated_size,
                            real_size,
                            initialized_size,
                            compression_unit,
                            runs,
                        ));
                    }
                }
            }
        }

        if is_encrypted {
            return Err(crate::Error::Unsupported(
                "ntfs: encrypted $DATA (EFS) is not supported".into(),
            ));
        }

        if let Some(bytes) = resident_bytes {
            if !segments.is_empty() {
                return Err(duplicated());
            }
            return Ok(NtfsSeekableReader::Resident(ResidentReader {
                bytes,
                pos: 0,
            }));
        }

        if segments.is_empty() {
            return Err(crate::Error::InvalidImage(format!(
                "ntfs: stream {stream_name:?} not found on record {rec_no}"
            )));
        }

        // Sort and merge segments by starting_vcn. The first segment's
        // header carries the canonical real_size / initialized_size /
        // compression_unit; later segments only contribute runs. Each
        // piece must start at the VCN the previous one ended on (the
        // first at 0): an overlap or a gap would splice the run lists
        // into a mapping no piece describes.
        segments.sort_by_key(|s| s.0);
        let real_size = segments[0].3;
        let initialized_size = segments[0].4;
        let compression_unit = segments[0].5;
        let mut runs: Vec<Extent> = Vec::new();
        let mut next_vcn: u64 = 0;
        for seg in &segments {
            let clusters = seg
                .6
                .iter()
                .try_fold(0u64, |acc, ext| acc.checked_add(ext.length))
                .and_then(|n| Some((n, next_vcn.checked_add(n)?)));
            let Some((clusters, end_vcn)) = clusters else {
                return Err(crate::Error::InvalidImage(
                    "ntfs: run-list VCN length overflow".into(),
                ));
            };
            // An empty piece next to another would hide a duplicate.
            if seg.0 != next_vcn || (clusters == 0 && segments.len() > 1) {
                return Err(crate::Error::InvalidImage(format!(
                    "ntfs: stream {stream_name:?} of record {rec_no} has a piece at VCN {} \
                     where VCN {next_vcn} should follow",
                    seg.0
                )));
            }
            next_vcn = end_vcn;
            runs.extend(seg.6.iter().copied());
        }

        let cluster_size = self.boot.cluster_size() as u64;
        if is_compressed && compression_unit > 0 {
            let cu_clusters = validate_compression_unit(compression_unit)?;
            // Bound the decode buffers (2 * cu_size) against the device
            // and the largest unit a real volume can carry.
            let cu_size = cluster_size.checked_mul(cu_clusters).ok_or_else(|| {
                crate::Error::InvalidImage("ntfs: compression-unit size overflow".into())
            })?;
            if cu_size > MAX_COMPRESSION_UNIT_BYTES {
                return Err(crate::Error::InvalidImage(format!(
                    "ntfs: implausible compression unit of {cu_size} bytes"
                )));
            }
            checked_alloc_len(cu_size, dev.total_size(), "compression unit")?;
            return Ok(NtfsSeekableReader::Compressed(CompressedReader::new(
                dev,
                cluster_size,
                cu_clusters,
                RunMap::new(runs)?,
                real_size,
                initialized_size,
            )));
        }

        Ok(NtfsSeekableReader::NonResident(NonResidentReader {
            dev,
            cluster_size,
            runs: RunMap::new(runs)?,
            real_size,
            initialized_size,
            pos: 0,
            cluster_buf: vec![0u8; cluster_size as usize],
            cached_vcn: u64::MAX,
            cached_cluster_filled: false,
        }))
    }

    /// Open the default unnamed $DATA stream of `path` as a seekable
    /// reader. Backs [`crate::fs::Filesystem::open_file_ro`]. The
    /// returned reader is one of resident / non-resident / compressed
    /// depending on how the stream is stored; all three implement
    /// `Read + Seek + FileReadHandle`.
    pub fn open_file_seekable<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<NtfsSeekableReader<'a>> {
        let rec_no = self.lookup_path(dev, path)?;
        let records = self.load_record_set(dev, rec_no)?;
        let hdr = mft::RecordHeader::parse(&records[0].1)?;
        if !hdr.is_in_use() {
            return Err(crate::Error::InvalidImage(format!(
                "ntfs: record {rec_no} is not in use"
            )));
        }
        if hdr.is_directory() {
            return Err(crate::Error::InvalidArgument(format!(
                "ntfs: {path:?} is a directory"
            )));
        }
        self.stream_reader(dev, rec_no, &records, "")
    }

    /// Collect cross-FS xattr metadata for `path` using the
    /// `xattr_keys` mapping. Note: streams (ADS) bigger than memory
    /// would be a problem; we cap them at 1 MiB and surface
    /// `Unsupported` if exceeded.
    pub fn read_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<HashMap<String, Vec<u8>>> {
        let rec_no = self.lookup_path(dev, path)?;
        let records = self.load_record_set(dev, rec_no)?;

        let mut out: HashMap<String, Vec<u8>> = HashMap::new();
        let mut ads_names: Vec<String> = Vec::new();
        let mut win32_short_name: Option<Vec<u8>> = None;
        let mut security_id: Option<u32> = None;
        let mut have_inline_security = false;
        for (_rec, rec_buf) in &records {
            let h = mft::RecordHeader::parse(rec_buf)?;
            for attr_res in AttributeIter::new(rec_buf, h.first_attribute_offset as usize) {
                let attr = attr_res?;
                match attr.type_code {
                    TYPE_STANDARD_INFORMATION => {
                        if let AttributeKind::Resident { value, .. } = attr.kind {
                            let si = StandardInformation::parse(value)?;
                            out.insert(
                                xattr_keys::DOS_ATTRS.into(),
                                si.file_attributes.to_le_bytes().to_vec(),
                            );
                            out.insert(xattr_keys::TIMES_RAW.into(), si.times_raw().to_vec());
                            // NTFS >= 3.0 extended $STANDARD_INFORMATION
                            // adds owner_id / security_id / quota / USN
                            // starting at offset 0x30. security_id is at
                            // 0x34 — a non-zero value points at $Secure:$SII
                            // for the shared SD.
                            if value.len() >= 0x38 {
                                let id = u32::from_le_bytes(value[0x34..0x38].try_into().unwrap());
                                if id != 0 {
                                    security_id = Some(id);
                                }
                            }
                        }
                    }
                    TYPE_FILE_NAME => {
                        if let AttributeKind::Resident { value, .. } = attr.kind {
                            let fname = FileName::parse(value)?;
                            if fname.namespace == FileName::NAMESPACE_DOS
                                || fname.namespace == FileName::NAMESPACE_WIN32_DOS
                            {
                                let raw_utf16: Vec<u8> = fname
                                    .name
                                    .encode_utf16()
                                    .flat_map(|u| u.to_le_bytes())
                                    .collect();
                                win32_short_name = Some(raw_utf16);
                            }
                        }
                    }
                    TYPE_OBJECT_ID => {
                        if let AttributeKind::Resident { value, .. } = attr.kind {
                            // First 16 bytes are the GUID.
                            let take = value.len().min(16);
                            out.insert(xattr_keys::OBJECT_ID.into(), value[..take].to_vec());
                        }
                    }
                    TYPE_SECURITY_DESCRIPTOR => {
                        if let AttributeKind::Resident { value, .. } = attr.kind {
                            out.insert(xattr_keys::SECURITY.into(), value.to_vec());
                            have_inline_security = true;
                        }
                        // Non-resident inline SDs are unusual; $Secure
                        // handles the common shared-SD case below.
                    }
                    TYPE_REPARSE_POINT => {
                        if let AttributeKind::Resident { value, .. } = attr.kind {
                            out.insert(xattr_keys::REPARSE.into(), value.to_vec());
                        }
                    }
                    TYPE_DATA if !attr.name.is_empty() && !ads_names.contains(&attr.name) => {
                        ads_names.push(attr.name.clone());
                    }
                    _ => {}
                }
            }
        }
        if let Some(name) = win32_short_name {
            out.insert(xattr_keys::SHORT_NAME.into(), name);
        }

        // Resolve shared security descriptor via $Secure if applicable.
        if !have_inline_security
            && let Some(id) = security_id
            && let Some(sd) = self.resolve_security_descriptor(dev, id)?
        {
            out.insert(xattr_keys::SECURITY.into(), sd);
        }

        // Pull each ADS payload through the streaming reader, with a
        // 1 MiB safety cap.
        for name in ads_names {
            let key = format!("{}{}", xattr_keys::ADS_PREFIX, name);
            let mut reader = self.open_stream_by_record(dev, rec_no, &name)?;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = reader.read(&mut chunk).map_err(crate::Error::from)?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > 1024 * 1024 {
                    return Err(crate::Error::Unsupported(format!(
                        "ntfs: ADS {name:?} exceeds 1 MiB cap for xattr passthrough"
                    )));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            out.insert(key, buf);
        }

        Ok(out)
    }

    /// `(file_attributes, TIMES_RAW)` from record `rec_no`'s resident
    /// `$STANDARD_INFORMATION` — the two values `getattr` takes from
    /// [`Self::read_xattrs`], with the same "last one wins" rule across an
    /// `$ATTRIBUTE_LIST` record set. Missing `$SI` yields `(0, None)`.
    fn read_standard_information(
        &mut self,
        dev: &mut dyn BlockDevice,
        rec_no: u64,
    ) -> Result<(u32, Option<[u8; 32]>)> {
        let records = self.load_record_set(dev, rec_no)?;
        let mut found = (0, None);
        for (_rec, rec_buf) in &records {
            let h = mft::RecordHeader::parse(rec_buf)?;
            for attr_res in AttributeIter::new(rec_buf, h.first_attribute_offset as usize) {
                let attr = attr_res?;
                if attr.type_code == TYPE_STANDARD_INFORMATION
                    && let AttributeKind::Resident { value, .. } = attr.kind
                {
                    let si = StandardInformation::parse(value)?;
                    found = (si.file_attributes, Some(si.times_raw()));
                }
            }
        }
        Ok(found)
    }

    /// Lazily load `$UpCase` (record 10) into the `Ntfs::upcase` cache.
    /// Failure to read it falls back to an identity table — synthetic test
    /// images may not carry `$UpCase`, and case-sensitive comparison is
    /// the safe degraded behaviour. Any error encountered is silently
    /// swallowed in favour of the identity table.
    fn ensure_upcase(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if self.upcase.is_some() {
            return Ok(());
        }
        // Attempt to open record 10's default $DATA stream.
        match self.read_metadata_stream(dev, MFT_RECORD_UPCASE, "", 256 * 1024) {
            Ok(bytes) => {
                self.upcase = Some(UpcaseTable::from_bytes(&bytes));
            }
            Err(_) => {
                self.upcase = Some(UpcaseTable::identity());
            }
        }
        Ok(())
    }

    /// Read up to `cap` bytes of `(rec_no, stream_name)` into a `Vec<u8>`.
    /// Used for `$UpCase` and `$Secure:$SDS`. Bypasses path lookup (so it
    /// doesn't recurse into upcase / the security file itself).
    fn read_metadata_stream(
        &mut self,
        dev: &mut dyn BlockDevice,
        rec_no: u64,
        stream_name: &str,
        cap: usize,
    ) -> Result<Vec<u8>> {
        let mut reader = self.open_stream_by_record(dev, rec_no, stream_name)?;
        let mut out = Vec::new();
        let mut tmp = [0u8; 8192];
        loop {
            let n = reader.read(&mut tmp).map_err(crate::Error::from)?;
            if n == 0 {
                break;
            }
            if out.len() + n > cap {
                let take = cap - out.len();
                out.extend_from_slice(&tmp[..take]);
                break;
            }
            out.extend_from_slice(&tmp[..n]);
        }
        Ok(out)
    }

    /// Resolve a `security_id` (from `$STANDARD_INFORMATION`) to its raw
    /// self-relative `SECURITY_DESCRIPTOR` bytes. The id is keyed through
    /// `$Secure:$SII`, which points at an offset + size within
    /// `$Secure:$SDS`. The SDS entry is prefixed with a 20-byte header
    /// (hash, id, offset, size) followed by the SD payload.
    ///
    /// Returns `Ok(None)` if `$Secure` is missing / unreadable, or if the
    /// id doesn't match any SII entry. Returns `Ok(Some(_))` with the SD
    /// bytes only, capped at `MAX_SECURITY_DESCRIPTOR_BYTES`.
    fn resolve_security_descriptor(
        &mut self,
        dev: &mut dyn BlockDevice,
        security_id: u32,
    ) -> Result<Option<Vec<u8>>> {
        // A whole directory's worth of files usually shares a handful of
        // security ids, and `getattr` asks for one per file, so memoise
        // the answer — including the negative one.
        if let Some(hit) = self.sd_cache.get(&security_id) {
            return Ok(hit.clone());
        }
        let sd = self.load_security_descriptor(dev, security_id)?;
        self.sd_cache.insert(security_id, sd.clone());
        Ok(sd)
    }

    /// Uncached body of [`Self::resolve_security_descriptor`].
    fn load_security_descriptor(
        &mut self,
        dev: &mut dyn BlockDevice,
        security_id: u32,
    ) -> Result<Option<Vec<u8>>> {
        // Build / reuse the $SII cache.
        if self.sii_cache.is_none() {
            let cache = self.build_sii_cache(dev).unwrap_or_default();
            self.sii_cache = Some(cache);
        }
        let cache = self.sii_cache.as_ref().expect("sii_cache populated");
        let Some(&(offset, size)) = cache.get(&security_id) else {
            return Ok(None);
        };
        if size as u64 > MAX_SECURITY_DESCRIPTOR_BYTES {
            return Ok(None);
        }

        // Read `size` bytes from $Secure:$SDS starting at `offset`. $SDS
        // grows to megabytes on a real volume, so seek rather than read
        // the prefix into a sink.
        let mut reader = self.open_stream_by_record(dev, MFT_RECORD_SECURE, "$SDS")?;
        {
            use std::io::Seek as _;
            let landed = reader
                .seek(std::io::SeekFrom::Start(offset))
                .map_err(crate::Error::from)?;
            if landed != offset {
                return Ok(None);
            }
        }
        let mut blob = vec![0u8; size as usize];
        let mut filled = 0;
        while filled < blob.len() {
            let n = reader
                .read(&mut blob[filled..])
                .map_err(crate::Error::from)?;
            if n == 0 {
                blob.truncate(filled);
                break;
            }
            filled += n;
        }
        if blob.len() < 0x14 {
            return Ok(None);
        }
        // First 20 bytes are the SDS-entry header; the SD payload follows.
        let entry_size = u32::from_le_bytes(blob[16..20].try_into().unwrap()) as usize;
        if entry_size <= 0x14 || entry_size > blob.len() {
            return Ok(None);
        }
        let sd = blob[0x14..entry_size].to_vec();
        Ok(Some(sd))
    }

    /// Walk `$Secure:$SII` (an `$INDEX_ROOT` + optional `$INDEX_ALLOCATION`
    /// keyed by security_id) and return a `security_id -> (offset, size)`
    /// map into `$SDS`.
    fn build_sii_cache(&mut self, dev: &mut dyn BlockDevice) -> Result<HashMap<u32, (u64, u32)>> {
        let records = self.load_record_set(dev, MFT_RECORD_SECURE)?;
        let mut root_value: Option<Vec<u8>> = None;
        let mut alloc_runs: Option<Vec<Extent>> = None;
        let mut index_block_size: u32 = 0;
        for (_rec, rec_buf) in &records {
            let h = mft::RecordHeader::parse(rec_buf)?;
            for attr_res in AttributeIter::new(rec_buf, h.first_attribute_offset as usize) {
                let attr = attr_res?;
                if attr.name != "$SII" {
                    continue;
                }
                match (attr.type_code, attr.kind) {
                    (TYPE_INDEX_ROOT, AttributeKind::Resident { value, .. }) => {
                        let hdr = index::IndexRootHeader::parse(value)?;
                        index_block_size = hdr.index_block_size;
                        root_value = Some(value.to_vec());
                    }
                    (TYPE_INDEX_ALLOCATION, AttributeKind::NonResident { runs, .. }) => {
                        match alloc_runs.as_mut() {
                            Some(existing) => existing.extend(runs),
                            None => alloc_runs = Some(runs),
                        }
                    }
                    _ => {}
                }
            }
        }
        let Some(root_value) = root_value else {
            return Ok(HashMap::new());
        };
        let root_hdr = index::IndexRootHeader::parse(&root_value)?;
        let entries_start = root_hdr.entries_start();
        let entries_len = root_hdr.entries_byte_len();
        let mut cache = HashMap::new();
        // Guard the slice: a malicious $SII root can set first_entry_offset
        // past the end of the resident value. Mirror index::walk_index_node.
        if entries_start > root_value.len() {
            return Err(crate::Error::InvalidImage(
                "ntfs: $SII root entries start past end of value".into(),
            ));
        }
        let avail = root_value.len() - entries_start;
        let entry_buf = &root_value[entries_start..entries_start + entries_len.min(avail)];
        for e in secure::walk_sii_node(entry_buf)? {
            cache.insert(e.security_id, (e.sds_offset, e.sds_size));
        }

        // Walk allocation blocks if any. Each INDX block carries the same
        // entry stream layout we just decoded for the root.
        if let Some(runs) = alloc_runs
            && index_block_size > 0
        {
            let cluster_size = u64::from(self.boot.cluster_size());
            // Bound the per-block allocation against the device. This walk is
            // best-effort (caller falls back to an empty cache), so an
            // oversized block size aborts the walk rather than erroring.
            let block_size =
                checked_alloc_len(u64::from(index_block_size), dev.total_size(), "$SII block")?;
            // Iterate every block in the run list rather than tree-
            // descending — $SII isn't deep in practice and a flat
            // scan keeps the cache builder simple. Blocks are addressed
            // by their byte offset in the allocation and read through
            // the run list, so one that straddles two extents is still
            // read whole.
            let alloc_bytes = runs.iter().try_fold(0u64, |acc, ext| {
                acc.checked_add(ext.length.checked_mul(cluster_size)?)
            });
            let mut blk = vec![0u8; block_size];
            // Device offsets already scanned, so runs that alias the same
            // clusters cannot make the walk re-read them.
            let mut visited = std::collections::HashSet::<u64>::new();
            let mut off: u64 = 0;
            while let Some(end) = off.checked_add(block_size as u64)
                && alloc_bytes.is_some_and(|total| end <= total)
            {
                // A block the device cannot supply (sparse, or past its
                // end) ends the walk: nothing readable follows a bogus
                // run, and its length may be astronomically large.
                let Some((phys, _)) = writer::alloc_byte_to_disk(&runs, cluster_size, off) else {
                    break;
                };
                if visited.insert(phys) {
                    if writer::read_alloc_bytes(dev, &runs, cluster_size, off, &mut blk).is_err() {
                        break;
                    }
                    if mft::apply_fixup(&mut blk, mft::NTFS_BLOCK_SIZE).is_ok()
                        && let Ok(blk_hdr) = index::IndexBlockHeader::parse(&blk)
                    {
                        let s = blk_hdr.entries_start();
                        let l = blk_hdr.entries_byte_len();
                        if s + l <= blk.len()
                            && let Ok(rows) = secure::walk_sii_node(&blk[s..s + l])
                        {
                            for r in rows {
                                cache.insert(r.security_id, (r.sds_offset, r.sds_size));
                            }
                        }
                    }
                }
                off = end;
            }
        }
        Ok(cache)
    }
}

/// Streaming reader over a resident $DATA value (whole payload already in
/// the MFT record).
pub struct ResidentReader {
    bytes: Vec<u8>,
    pos: usize,
}

impl Read for ResidentReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        // `seek` may legitimately leave `pos` past the end of the value;
        // a read from there is EOF, not an underflow.
        let n = self.bytes.len().saturating_sub(self.pos).min(out.len());
        if n == 0 {
            return Ok(0);
        }
        out[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl std::io::Seek for ResidentReader {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let total = self.bytes.len() as i128;
        let new = match pos {
            std::io::SeekFrom::Start(n) => n as i128,
            std::io::SeekFrom::Current(d) => self.pos as i128 + d as i128,
            std::io::SeekFrom::End(d) => total + d as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ntfs: seek to negative offset",
            ));
        }
        self.pos = new as usize;
        Ok(self.pos as u64)
    }
}

/// Streaming reader over a non-resident $DATA stream. Reads at most one
/// cluster from disk at a time into `cluster_buf`. Bytes past
/// `initialized_size` (but before `real_size`) read as zero — that's the
/// NTFS "valid data length" semantics.
pub struct NonResidentReader<'a> {
    dev: &'a mut dyn BlockDevice,
    cluster_size: u64,
    runs: RunMap,
    real_size: u64,
    initialized_size: u64,
    pos: u64,
    cluster_buf: Vec<u8>,
    cached_vcn: u64,
    cached_cluster_filled: bool,
}

impl<'a> NonResidentReader<'a> {
    /// Find the physical byte offset of VCN `vcn`. Returns `None` for
    /// sparse extents.
    fn map_vcn(&self, vcn: u64) -> std::io::Result<Option<u64>> {
        let Some((ext, local)) = self.runs.lookup(vcn) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("ntfs: VCN {vcn} past end of run list"),
            ));
        };
        match ext.lcn {
            Some(lcn) => lcn
                .checked_add(local)
                .and_then(|c| c.checked_mul(self.cluster_size))
                .map(Some)
                .ok_or_else(|| std::io::Error::other("ntfs: VCN byte offset overflow")),
            None => Ok(None),
        }
    }

    /// Serve a multi-cluster read starting at VCN `vcn` (`off` bytes into
    /// it) with a single device read covering the rest of the extent that
    /// holds `vcn`, clipped to `out`, `real_size` and the initialized /
    /// uninitialized boundary. Sparse runs and the tail past
    /// `initialized_size` are zero-filled without touching the device.
    fn read_span(&mut self, out: &mut [u8], vcn: u64, off: u64) -> std::io::Result<usize> {
        let mut n = (out.len() as u64).min(self.real_size - self.pos);
        if self.pos >= self.initialized_size {
            out[..n as usize].fill(0);
            self.pos += n;
            return Ok(n as usize);
        }
        n = n.min(self.initialized_size - self.pos);
        let Some((ext, local)) = self.runs.lookup(vcn) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("ntfs: VCN {vcn} past end of run list"),
            ));
        };
        let run_bytes = (ext.length - local)
            .saturating_mul(self.cluster_size)
            .saturating_sub(off);
        n = n.min(run_bytes);
        let n_usize = n as usize;
        match ext.lcn {
            Some(lcn) => {
                let phys = lcn
                    .checked_add(local)
                    .and_then(|c| c.checked_mul(self.cluster_size))
                    .and_then(|b| b.checked_add(off))
                    .ok_or_else(|| std::io::Error::other("ntfs: VCN byte offset overflow"))?;
                self.dev
                    .read_at(phys, &mut out[..n_usize])
                    .map_err(std::io::Error::other)?;
            }
            None => out[..n_usize].fill(0),
        }
        self.pos += n;
        Ok(n_usize)
    }
}

impl<'a> std::io::Seek for NonResidentReader<'a> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let total = self.real_size as i128;
        let new = match pos {
            std::io::SeekFrom::Start(n) => n as i128,
            std::io::SeekFrom::Current(d) => self.pos as i128 + d as i128,
            std::io::SeekFrom::End(d) => total + d as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ntfs: seek to negative offset",
            ));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

impl<'a> Read for NonResidentReader<'a> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.real_size {
            return Ok(0);
        }
        let cs = self.cluster_size;
        let vcn = self.pos / cs;
        let off = (self.pos % cs) as usize;
        // A request reaching past the current cluster is served straight
        // from the device, one read per contiguous run, instead of being
        // bounced cluster by cluster through `cluster_buf`.
        if out.len() as u64 > cs - off as u64 {
            return self.read_span(out, vcn, off as u64);
        }
        if !self.cached_cluster_filled || self.cached_vcn != vcn {
            let phys = self.map_vcn(vcn)?;
            match phys {
                Some(p) => {
                    self.dev
                        .read_at(p, &mut self.cluster_buf)
                        .map_err(std::io::Error::other)?;
                }
                None => {
                    // Sparse: read as zero.
                    self.cluster_buf.fill(0);
                }
            }
            self.cached_vcn = vcn;
            self.cached_cluster_filled = true;
        }
        let remaining_file = self.real_size - self.pos;
        let n = ((cs - off as u64) as usize)
            .min(out.len())
            .min(usize::try_from(remaining_file).unwrap_or(usize::MAX));
        // Zero-fill the tail past initialized_size.
        if self.pos + n as u64 <= self.initialized_size {
            out[..n].copy_from_slice(&self.cluster_buf[off..off + n]);
        } else if self.pos >= self.initialized_size {
            out[..n].fill(0);
        } else {
            let copy_n = (self.initialized_size - self.pos) as usize;
            out[..copy_n].copy_from_slice(&self.cluster_buf[off..off + copy_n]);
            out[copy_n..n].fill(0);
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Streaming reader over an LZNT1-compressed non-resident `$DATA` stream.
///
/// NTFS groups clusters into "compression units" of `1 << compression_unit`
/// clusters each (16 at the canonical 4 KiB-cluster / `compression_unit=4`
/// case). One unit on disk is one of:
///
/// * **All-zero** — the unit's run list slice is wholly sparse. We yield
///   `cu_size` bytes of zero.
/// * **Stored** — exactly `cu_clusters` clusters of real data with no
///   sparse tail; the unit is held verbatim. We pass those bytes through.
/// * **Compressed** — fewer than `cu_clusters` clusters of data followed
///   by sparse tail (NTFS deallocates the saved tail). We LZNT1-decode
///   the real prefix into a `cu_size`-byte buffer.
///
/// The reader keeps one decoded compression unit cached so reads inside
/// the same unit are zero-cost after the initial fetch.
pub struct CompressedReader<'a> {
    dev: &'a mut dyn BlockDevice,
    cluster_size: u64,
    cu_clusters: u64,
    cu_size: u64,
    runs: RunMap,
    real_size: u64,
    initialized_size: u64,
    pos: u64,
    /// Scratch buffer for one CU's compressed-on-disk bytes (up to
    /// `cu_size`).
    src_buf: Vec<u8>,
    /// Decoded CU contents. Always exactly `cu_size` bytes long.
    out_buf: Vec<u8>,
    /// Which compression unit (counted in CUs from the start of the
    /// attribute) is currently materialized in `out_buf`, or `u64::MAX`
    /// if none.
    cached_cu_index: u64,
}

impl<'a> CompressedReader<'a> {
    fn new(
        dev: &'a mut dyn BlockDevice,
        cluster_size: u64,
        cu_clusters: u64,
        runs: RunMap,
        real_size: u64,
        initialized_size: u64,
    ) -> Self {
        let cu_size = cluster_size * cu_clusters;
        Self {
            dev,
            cluster_size,
            cu_clusters,
            cu_size,
            runs,
            real_size,
            initialized_size,
            pos: 0,
            src_buf: vec![0u8; cu_size as usize],
            out_buf: vec![0u8; cu_size as usize],
            cached_cu_index: u64::MAX,
        }
    }

    /// Resolve the `i`th run-list cluster (counted as VCN) to its on-disk
    /// (lcn, length-remaining-in-run) tuple, or `None` for sparse.
    fn map_vcn(&self, vcn: u64) -> std::io::Result<Option<u64>> {
        let Some((ext, local)) = self.runs.lookup(vcn) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("ntfs: VCN {vcn} past end of run list"),
            ));
        };
        match ext.lcn {
            Some(lcn) => lcn
                .checked_add(local)
                .and_then(|c| c.checked_mul(self.cluster_size))
                .map(Some)
                .ok_or_else(|| std::io::Error::other("ntfs: VCN byte offset overflow")),
            None => Ok(None),
        }
    }

    /// Walk `cu_clusters` consecutive VCNs and decide how many of them have
    /// a real LCN. The first `real_clusters` VCNs of the CU carry data;
    /// the remaining `cu_clusters - real_clusters` are sparse (i.e. the
    /// compression saved those clusters). All-zero CUs report 0.
    fn count_real_clusters_in_cu(&self, base_vcn: u64) -> std::io::Result<u64> {
        let mut count = 0u64;
        for k in 0..self.cu_clusters {
            let phys = self.map_vcn(base_vcn + k)?;
            if phys.is_some() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Materialize CU number `cu_index` into `self.out_buf`.
    fn load_cu(&mut self, cu_index: u64) -> std::io::Result<()> {
        if self.cached_cu_index == cu_index {
            return Ok(());
        }
        let base_vcn = cu_index * self.cu_clusters;
        let real_clusters = self.count_real_clusters_in_cu(base_vcn)?;
        if real_clusters == 0 {
            // All-sparse CU → all zero.
            self.out_buf.fill(0);
        } else if real_clusters == self.cu_clusters {
            // Stored verbatim — concatenate every cluster's bytes.
            Self::read_clusters(
                &mut *self.dev,
                &self.runs,
                self.cluster_size,
                base_vcn,
                &mut self.out_buf,
                "ntfs: stored-CU sparse cluster",
            )?;
        } else {
            // Compressed: first `real_clusters` clusters carry an LZNT1
            // stream; the rest of the CU is sparse padding.
            let src_len = (real_clusters * self.cluster_size) as usize;
            self.src_buf.resize(src_len, 0);
            Self::read_clusters(
                &mut *self.dev,
                &self.runs,
                self.cluster_size,
                base_vcn,
                &mut self.src_buf,
                "ntfs: compressed-CU sparse mid-cluster",
            )?;
            compression::decompress_unit(&self.src_buf, &mut self.out_buf)
                .map_err(std::io::Error::other)?;
        }
        self.cached_cu_index = cu_index;
        Ok(())
    }

    /// Fill `buf` (a whole number of clusters) from the clusters starting
    /// at `base_vcn`, issuing one device read per physically contiguous
    /// run rather than one per cluster. A sparse cluster is an error
    /// (`sparse_msg`): callers only ask for the real prefix of a CU.
    fn read_clusters(
        dev: &mut dyn BlockDevice,
        runs: &RunMap,
        cluster_size: u64,
        base_vcn: u64,
        buf: &mut [u8],
        sparse_msg: &'static str,
    ) -> std::io::Result<()> {
        let total = buf.len() as u64 / cluster_size;
        let mut k = 0u64;
        while k < total {
            let vcn = base_vcn + k;
            let Some((ext, local)) = runs.lookup(vcn) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("ntfs: VCN {vcn} past end of run list"),
                ));
            };
            let lcn = ext.lcn.ok_or_else(|| std::io::Error::other(sparse_msg))?;
            let take = (ext.length - local).min(total - k);
            let phys = lcn
                .checked_add(local)
                .and_then(|c| c.checked_mul(cluster_size))
                .ok_or_else(|| std::io::Error::other("ntfs: VCN byte offset overflow"))?;
            let lo = (k * cluster_size) as usize;
            let hi = ((k + take) * cluster_size) as usize;
            dev.read_at(phys, &mut buf[lo..hi])
                .map_err(std::io::Error::other)?;
            k += take;
        }
        Ok(())
    }
}

impl<'a> std::io::Seek for CompressedReader<'a> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let total = self.real_size as i128;
        let new = match pos {
            std::io::SeekFrom::Start(n) => n as i128,
            std::io::SeekFrom::Current(d) => self.pos as i128 + d as i128,
            std::io::SeekFrom::End(d) => total + d as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ntfs: seek to negative offset",
            ));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

impl<'a> Read for CompressedReader<'a> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.real_size {
            return Ok(0);
        }
        let cu_index = self.pos / self.cu_size;
        let off = (self.pos % self.cu_size) as usize;
        self.load_cu(cu_index)?;
        let remaining_file = self.real_size - self.pos;
        let n = ((self.cu_size - off as u64) as usize)
            .min(out.len())
            .min(usize::try_from(remaining_file).unwrap_or(usize::MAX));
        if self.pos + n as u64 <= self.initialized_size {
            out[..n].copy_from_slice(&self.out_buf[off..off + n]);
        } else if self.pos >= self.initialized_size {
            out[..n].fill(0);
        } else {
            let copy_n = (self.initialized_size - self.pos) as usize;
            out[..copy_n].copy_from_slice(&self.out_buf[off..off + copy_n]);
            out[copy_n..n].fill(0);
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Seekable wrapper over NTFS's three flavours of $DATA reader.
/// Returned by [`Ntfs::open_file_seekable`] and used to back
/// [`crate::fs::Filesystem::open_file_ro`]. Implements
/// `Read + Seek + FileReadHandle`, dispatching to the variant.
pub enum NtfsSeekableReader<'a> {
    Resident(ResidentReader),
    NonResident(NonResidentReader<'a>),
    Compressed(CompressedReader<'a>),
}

impl<'a> Read for NtfsSeekableReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Resident(r) => r.read(buf),
            Self::NonResident(r) => r.read(buf),
            Self::Compressed(r) => r.read(buf),
        }
    }
}

impl<'a> std::io::Seek for NtfsSeekableReader<'a> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        match self {
            Self::Resident(r) => r.seek(pos),
            Self::NonResident(r) => r.seek(pos),
            Self::Compressed(r) => r.seek(pos),
        }
    }
}

impl<'a> crate::fs::FileReadHandle for NtfsSeekableReader<'a> {
    fn len(&self) -> u64 {
        match self {
            Self::Resident(r) => r.bytes.len() as u64,
            Self::NonResident(r) => r.real_size,
            Self::Compressed(r) => r.real_size,
        }
    }
}

/// Names for the xattr namespace this driver will use when round-tripping
/// NTFS metadata through other filesystems.
pub mod xattr_keys {
    /// $STANDARD_INFORMATION.file_attributes (32-bit LE).
    pub const DOS_ATTRS: &str = "user.ntfs.dos_attrs";
    /// $OBJECT_ID GUID (16 raw bytes).
    pub const OBJECT_ID: &str = "user.ntfs.object_id";
    /// Reparse-point tag (LE u32) followed by raw reparse data. The driver
    /// surfaces this as-is and does NOT follow junctions, symlinks, or any
    /// other reparse-point type during path resolution or reads.
    pub const REPARSE: &str = "user.ntfs.reparse";
    /// Alternate Data Streams; full key is `user.ntfs.ads.<name>`.
    pub const ADS_PREFIX: &str = "user.ntfs.ads.";
    /// Self-relative NT SECURITY_DESCRIPTOR blob. Sourced from either a
    /// resident `$SECURITY_DESCRIPTOR` attribute or, when the file uses a
    /// shared SD, resolved via `$STANDARD_INFORMATION.security_id` against
    /// `$Secure:$SII` → `$Secure:$SDS`.
    pub const SECURITY: &str = "system.ntfs_security";
    /// Short 8.3 filename (UTF-16LE from a $FILE_NAME with namespace=DOS).
    pub const SHORT_NAME: &str = "user.ntfs.short_name";
    /// Raw NT-FILETIME quadruple (create, modify, change, access) at 100 ns
    /// granularity, 4 × 8 = 32 bytes LE.
    pub const TIMES_RAW: &str = "user.ntfs.times.raw";
}

// ----------------------------------------------------------------------
// `crate::fs::Filesystem` trait impl — bridges Ntfs into the generic
// walker. Like HfsPlus, `open()` returns a read-only handle; trait
// mutators only succeed after `format()`.
// ----------------------------------------------------------------------

impl crate::fs::FilesystemFactory for Ntfs {
    type FormatOpts = format::FormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }

    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open(dev)
    }

    fn size_plan(opts: &Self::FormatOpts) -> Option<Box<dyn crate::fs::FsSizePlan>> {
        Some(Box::new(size_plan::NtfsSizePlan::new(opts)))
    }
}

impl crate::fs::Filesystem for Ntfs {
    // Consumes the FileSource during create_file, so let the
    // streaming repack buffer small files in memory instead of
    // spilling each to a temp file (see create_file_streaming).
    fn streams_immediately(&self) -> bool {
        true
    }

    /// NTFS supports full in-place edits. A handle from [`Ntfs::open`]
    /// starts read-only (`writer: None`), but the first mutation lazily
    /// reconstructs the writer state from disk (see
    /// `writer::ensure_writer`), so a reopened image — e.g. one inside a
    /// qcow2 used as a read/write store — accepts add / `open_file_rw`
    /// just like a freshly-formatted one.
    fn mutation_capability(&self) -> crate::fs::MutationCapability {
        crate::fs::MutationCapability::Mutable
    }

    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        self.create_file(dev, s, src, meta)
    }

    /// Stream a borrowed body forward — resident `$DATA` (tiny) or
    /// non-resident clusters, no whole-file buffering.
    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        body: &mut dyn std::io::Read,
        len: u64,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        self.create_file_from_reader(dev, s, body, len, meta)
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        self.create_dir(dev, s, meta)
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        target: &std::path::Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        let t = target.to_str().ok_or_else(|| {
            crate::Error::InvalidArgument("ntfs: non-UTF-8 symlink target".into())
        })?;
        self.create_symlink(dev, s, t, meta)
    }

    fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        self.create_device(dev, s, kind, major, minor, meta)
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &std::path::Path) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        self.remove(dev, s)
    }

    fn list(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        self.list_path(dev, s)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        let r = self.open_file_reader(dev, s)?;
        Ok(Box::new(r))
    }

    /// NTFS has no POSIX ownership/mode; we surface what maps cleanly:
    /// the four timestamps (NT-FILETIME → Unix) and a mode synthesised
    /// from the DOS attribute bits (directory + read-only). uid/gid stay
    /// 0. The kind/size come from the directory index (authoritative, and
    /// the size is what the repack walker streams). Native NTFS metadata
    /// (DOS attrs, ADS, security, …) round-trips via the trait
    /// [`crate::fs::Filesystem::list_xattrs`] impl below.
    fn getattr(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<crate::fs::FileAttrs> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        let norm = s.trim_end_matches('/');
        if norm.is_empty() {
            return Ok(crate::fs::FileAttrs {
                kind: crate::fs::EntryKind::Dir,
                mode: 0o755,
                uid: 0,
                gid: 0,
                size: 0,
                blocks: 0,
                nlink: 2,
                atime: 0,
                mtime: 0,
                ctime: 0,
                rdev: 0,
                inode: MFT_RECORD_ROOT as u32,
            });
        }
        // kind / size / inode from the parent's index — the same source
        // the trait default uses, and the only authoritative file size.
        let (de, rec_no) = self.lookup_entry(dev, norm)?;

        // mode + times from $STANDARD_INFORMATION, read straight off the
        // record found above (no second path walk, and none of the ADS /
        // security-descriptor work `read_xattrs` does).
        let (dos, times) = self
            .read_standard_information(dev, rec_no)
            .unwrap_or_default();
        let read_only = dos & 0x1 != 0; // FILE_ATTRIBUTE_READONLY
        let mode = match de.kind {
            crate::fs::EntryKind::Dir => 0o755,
            _ if read_only => 0o444,
            _ => 0o644,
        };
        // TIMES_RAW = [creation, modified, mft_changed, accessed] FILETIMEs.
        let filetime_to_unix = |ft: u64| (ft / 10_000_000).saturating_sub(11_644_473_600) as u32;
        let pick = |off: usize| -> u32 {
            times
                .filter(|v| v.len() >= off + 8)
                .map(|v| filetime_to_unix(u64::from_le_bytes(v[off..off + 8].try_into().unwrap())))
                .unwrap_or(0)
        };
        Ok(crate::fs::FileAttrs {
            kind: de.kind,
            mode,
            uid: 0,
            gid: 0,
            size: de.size,
            blocks: de.size.div_ceil(512),
            nlink: 1,
            atime: pick(24),
            mtime: pick(8),
            ctime: pick(16),
            rdev: 0,
            inode: de.inode,
        })
    }

    /// Apply a cross-filesystem `chmod` / `utimes` to an NTFS object.
    ///
    /// NTFS has no POSIX mode. The only mode bit it can represent is the
    /// owner-write bit, which maps onto `$STANDARD_INFORMATION`'s
    /// `FILE_ATTRIBUTE_READONLY` (0x01) — the same bit `getattr` reads
    /// back to synthesise `0o444` vs `0o644`. So:
    ///
    /// * `mode & 0o200 == 0` (owner has no write) → set READONLY.
    /// * otherwise                                → clear READONLY.
    ///
    /// `atime` / `mtime` / `ctime` are written into the matching $SI
    /// FILETIME fields when supplied. `uid` / `gid` carry no NTFS meaning
    /// and are silently ignored (never an error).
    ///
    /// On a handle with nothing pending, the whole MFT record is
    /// rewritten through the LFS journal via `rw::commit_txn`, the same
    /// redo/undo machinery the file-handle `flush_record` path uses, so a
    /// subsequent reopen sees the change and `ntfsfix` stays happy.
    ///
    /// When the handle already holds unflushed changes (staged directory
    /// entries, allocation state — e.g. midway through a repack), the
    /// volume is not consistent on disk until the next
    /// [`crate::fs::Filesystem::flush`] anyway, so the patched record is
    /// kept in the writer's record cache instead and written by that
    /// flush, coalesced with every other deferred record. Reads through
    /// this handle see the change immediately either way.
    fn set_attrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
        attrs: crate::fs::SetAttrs,
    ) -> Result<()> {
        // uid/gid have no per-file NTFS representation — accept and ignore.
        // Nothing to do at all if the caller asked for none of the fields
        // we can honour.
        if attrs.mode.is_none()
            && attrs.atime.is_none()
            && attrs.mtime.is_none()
            && attrs.ctime.is_none()
        {
            return Ok(());
        }

        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;

        // A freshly `open`ed image has `writer: None`; reconstruct it so
        // reopened (already-formatted) volumes accept the edit. Also make
        // sure we're not sitting on a foreign / dirty journal.
        self.ensure_writer(dev)?;
        let deferred = self.has_unflushed_state();
        if !deferred && !self.log_checked {
            Self::ensure_clean_log(self, dev)?;
            self.log_checked = true;
        }

        // Resolving through the writer's caches keeps a staged parent
        // index staged (a plain lookup would serialize it).
        let rec_no = self.writer_lookup(dev, s)?;

        let rec_size = self
            .writer
            .as_ref()
            .ok_or_else(|| crate::Error::Unsupported("ntfs: writer not initialised".into()))?
            .layout
            .mft_record_size as usize;
        let sector_size = mft::NTFS_BLOCK_SIZE;
        let mft_off = self
            .writer
            .as_ref()
            .expect("writer present")
            .mft_offset(rec_no)?;

        // Deferred: patch the (cached) logical record. Immediate: read
        // the raw (fixup-installed) record so we have exact undo bytes,
        // then a fixed-up logical copy to patch.
        let (mut rec, raw) = if deferred {
            (self.writer_record(dev, rec_no)?, None)
        } else {
            let mut raw = vec![0u8; rec_size];
            dev.read_at(mft_off, &mut raw)?;
            let mut rec = raw.clone();
            mft::apply_fixup(&mut rec, sector_size)?;
            (rec, Some(raw))
        };
        let hdr = mft::RecordHeader::parse(&rec)?;

        // Locate the resident $STANDARD_INFORMATION value within the record.
        let mut si_val_off: Option<usize> = None;
        for attr_res in AttributeIter::new(&rec, hdr.first_attribute_offset as usize) {
            let attr = attr_res?;
            if attr.type_code == TYPE_STANDARD_INFORMATION
                && let AttributeKind::Resident { .. } = attr.kind
            {
                // Resident header: value_offset is a u16 at attr+0x14.
                let value_off = u16::from_le_bytes(
                    rec[attr.offset + 0x14..attr.offset + 0x16]
                        .try_into()
                        .unwrap(),
                ) as usize;
                si_val_off = Some(attr.offset + value_off);
                break;
            }
        }
        let si_off = si_val_off.ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "ntfs: record {rec_no} has no resident $STANDARD_INFORMATION"
            ))
        })?;

        // $STANDARD_INFORMATION value layout (offsets from si_off):
        //   0x00 created  0x08 modified  0x10 mft_changed  0x18 accessed
        //   0x20 file_attributes (u32 LE)
        if let Some(mode) = attrs.mode {
            let fa_off = si_off + 0x20;
            let mut fa = u32::from_le_bytes(rec[fa_off..fa_off + 4].try_into().unwrap());
            if mode & 0o200 == 0 {
                fa |= 0x1; // FILE_ATTRIBUTE_READONLY
            } else {
                fa &= !0x1;
            }
            rec[fa_off..fa_off + 4].copy_from_slice(&fa.to_le_bytes());
        }

        // Timestamps: unix → FILETIME into the matching $SI fields.
        let mut put_time = |off: usize, secs: u32| {
            let ft = format::unix_to_filetime(secs);
            rec[si_off + off..si_off + off + 8].copy_from_slice(&ft.to_le_bytes());
        };
        if let Some(t) = attrs.mtime {
            put_time(0x08, t);
        }
        if let Some(t) = attrs.ctime {
            put_time(0x10, t);
        }
        if let Some(t) = attrs.atime {
            put_time(0x18, t);
        }

        let Some(raw) = raw else {
            // `writer_record` left the on-disk USN in the cache entry.
            let usn = self.wrecs.get(rec_no).map(|c| c.usn).ok_or_else(|| {
                crate::Error::InvalidImage(format!("ntfs: record {rec_no} has no usable USA"))
            })?;
            self.wrecs.put_dirty(rec_no, rec, usn);
            if self.wrecs.dirty_len() > cache::WRITER_DIRTY_RECORDS {
                self.write_back_records(dev)?;
            }
            return Ok(());
        };

        // Re-install the update sequence array (bump the USN so a reopen's
        // apply_fixup accepts the rewritten record) and journal the whole
        // record as one redo/undo pair.
        let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
        let usn = u16::from_le_bytes([raw[usa_off], raw[usa_off + 1]]).wrapping_add(1);
        mft::install_fixup(&mut rec, sector_size, usn);

        let entry = logfile::RedoEntry {
            target_offset: mft_off,
            redo_bytes: rec,
            undo_bytes: raw,
        };
        // Nothing else is pending (that is what made this path
        // immediate), so there is no volume state left to flush.
        rw::commit_txn(self, dev, &[entry])
    }

    /// Surface NTFS's native metadata (DOS attributes, object id, reparse
    /// data, alternate data streams, security descriptor, short name, raw
    /// timestamps) as `user.ntfs.*` / `system.ntfs_security` xattrs so it
    /// round-trips through repack.
    fn list_xattrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Vec<crate::fs::XattrPair>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        let mut pairs: Vec<crate::fs::XattrPair> = self
            .read_xattrs(dev, s)?
            .into_iter()
            .map(|(name, value)| crate::fs::XattrPair { name, value })
            .collect();
        pairs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(pairs)
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        let r = self.open_file_seekable(dev, s)?;
        Ok(Box::new(r))
    }

    fn open_file_rw<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &std::path::Path,
        flags: crate::fs::OpenFlags,
        meta: Option<crate::fs::FileMeta>,
    ) -> Result<Box<dyn crate::fs::FileHandle + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("ntfs: non-UTF-8 path".into()))?;
        self.open_rw(dev, s, flags, meta)
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        Self::flush(self, dev)
    }
}

#[cfg(test)]
mod tests;
