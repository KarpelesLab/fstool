//! FAT filesystem reader / writer — FAT12, FAT16 and FAT32.
//!
//! Produces a FAT image from a host directory tree, and reads or modifies
//! one in place. FAT has no concept of symlinks, device nodes, or Unix
//! ownership/permissions, so those are silently skipped when copying a
//! tree. Long file names use VFAT LFN entries; short 8.3 names are
//! generated where needed.
//!
//! The three flavours differ in exactly two places, both handled here so
//! the rest of the module is width-agnostic:
//!
//! - **FAT entry width** — 12, 16 or 32 bits ([`table::FatKind`]). Which one
//!   a volume uses is a function of its data-cluster count, never of the
//!   `fs_type` string in the boot sector.
//! - **The root directory** — FAT32 stores it as an ordinary cluster chain
//!   starting at `root_cluster`; FAT12/FAT16 store it in a fixed region
//!   between the last FAT and the data area, sized at format time and
//!   unable to grow. `DirLayout` papers over the difference: a directory
//!   is a list of `(device offset, length)` chunks either way, and the
//!   FAT12/16 root is addressed by the cluster number `0` — the same value
//!   those volumes already use in a `..` entry pointing at the root.
//!
//! Reference: the public Microsoft FAT specification.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::io::Read;
use crate::path::Path;

// These were sibling modules when this file was the module root; it is
// now one half of it, so name them through the parent.
// The submodules stay part of this half of the backend — they reach into
// `Fat32`'s internals, so they must remain its descendants. `super`
// re-exports them, keeping the public paths (`fs::fat::table`, …) as they
// have always been.
#[path = "boot.rs"]
pub mod boot;
#[path = "dir.rs"]
pub mod dir;
#[path = "fsinfo.rs"]
pub mod fsinfo;
#[path = "handle.rs"]
pub mod handle;
#[path = "mutate.rs"]
pub mod mutate;
#[path = "size_plan.rs"]
pub mod size_plan;
#[path = "table.rs"]
pub mod table;

use crate::fs::fat::FatKind;
use boot::BootSector;
use fsinfo::FsInfo;
use table::Fat;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::dir_batch::{DEFAULT_CAPACITY, DirBatch};

/// FAT32 requires at least this many data clusters; fewer makes it a
/// FAT12/FAT16 volume, which fsck.vfat rejects as "not FAT32".
pub const MIN_FAT32_CLUSTERS: u32 = 65525;

/// Logical sector size. FAT supports others; fstool fixes it at 512.
pub const SECTOR: u32 = 512;

/// Directory slots per 512-byte sector — the granularity `root_entries`
/// must be a multiple of, since the fixed root region is sector-aligned.
const ROOT_ENTRIES_PER_SECTOR: u16 = (SECTOR / dir::ENTRY_SIZE as u32) as u16;

/// Root-directory slots for a floppy-sized FAT12/16 volume, matching the
/// mkfs.fat convention for 1.44 MB media.
const FLOPPY_ROOT_ENTRIES: u16 = 224;
/// Root-directory slots for anything larger.
const DEFAULT_ROOT_ENTRIES: u16 = 512;
/// Volumes at or below this many sectors (2.88 MB) are treated as floppies
/// when picking a default root-directory size.
const FLOPPY_MAX_SECTORS: u32 = 5760;

/// Options for [`Fat32::format`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FatFormatOpts {
    /// Which FAT flavour to produce. Defaults to [`FatKind::Fat32`], so a
    /// caller that says nothing keeps the historical behaviour.
    pub kind: FatKind,
    /// Total volume size in 512-byte sectors.
    pub total_sectors: u32,
    /// Parent disk offset in 512-byte sectors (BPB_HiddSec). Use zero
    /// for bare volumes or offsets outside the 32-bit field.
    pub hidden_sectors: u32,
    /// Volume ID (serial number).
    pub volume_id: u32,
    /// Volume label — up to 11 bytes, space-padded.
    pub volume_label: [u8; 11],
    /// Slots in the FAT12/FAT16 fixed root directory. `None` picks a
    /// size-appropriate default (224 for floppy-sized media, 512
    /// otherwise). Ignored on FAT32, whose root grows as a cluster chain.
    pub root_entries: Option<u16>,
}

impl Default for FatFormatOpts {
    fn default() -> Self {
        Self {
            kind: FatKind::Fat32,
            total_sectors: 0,
            hidden_sectors: 0,
            volume_id: 0,
            volume_label: *b"NO NAME    ",
            root_entries: None,
        }
    }
}

impl FatFormatOpts {
    /// Pull FAT-specific keys out of an
    /// [`OptionMap`](crate::format_opts::OptionMap) and apply them on
    /// top of `self`. Recognised keys:
    ///
    /// - `fat_type` (`fat12` / `12` / `fat16` / `16` / `fat32` / `32`)
    /// - `total_sectors` (u32) — 512-byte sectors. Usually set from
    ///   the device size by the caller, not by the user.
    /// - `volume_id` (u32, decimal or `0x…`)
    /// - `volume_label` (string, ≤ 11 ASCII bytes, space-padded)
    /// - `root_entries` (u16, FAT12/16 only) — fixed root-directory slots;
    ///   must be a non-zero multiple of 16 so the region stays
    ///   sector-aligned.
    pub fn apply_options(&mut self, map: &mut crate::format_opts::OptionMap) -> crate::Result<()> {
        if let Some(s) = map.take_str("fat_type") {
            self.kind = parse_fat_kind(&s)?;
        }
        if let Some(v) = map.take_u32("total_sectors")? {
            self.total_sectors = v;
        }
        if let Some(v) = map.take_u32("volume_id")? {
            self.volume_id = v;
        }
        if let Some(label) = map.take_label::<11>("volume_label", b' ')? {
            self.volume_label = label;
        }
        if let Some(v) = map.take_u32("root_entries")? {
            let v = u16::try_from(v).map_err(|_| {
                crate::Error::InvalidArgument(format!("fat: root_entries={v} exceeds 65535"))
            })?;
            validate_root_entries(v)?;
            self.root_entries = Some(v);
        }
        Ok(())
    }
}

/// Parse a FAT flavour name as accepted by `-t` and `-O fat_type=`.
pub fn parse_fat_kind(s: &str) -> Result<FatKind> {
    match s.trim().to_ascii_lowercase().as_str() {
        "fat12" | "12" => Ok(FatKind::Fat12),
        "fat16" | "16" => Ok(FatKind::Fat16),
        "fat32" | "32" | "vfat" | "fat" => Ok(FatKind::Fat32),
        other => Err(crate::Error::InvalidArgument(format!(
            "fat: unknown FAT type {other:?} — expected fat12, fat16 or fat32"
        ))),
    }
}

/// A generous byte floor for a volume of FAT flavour `fs_type`, used by the
/// `--shrink` / heuristic sizing paths that don't walk the tree precisely
/// (the exact path is [`size_plan::FatSizePlan`]). Budgets ~1 KiB per cluster at the
/// flavour's minimum cluster count. Unknown names fall back to FAT32's
/// floor, which is the largest of the three.
pub fn min_volume_bytes(fs_type: &str) -> u64 {
    let kind = parse_fat_kind(fs_type).unwrap_or(FatKind::Fat32);
    match kind {
        // 4084 clusters × 1 KiB would already exceed what a FAT12 volume
        // usually is; a 1 MiB floor comfortably holds the metadata plus a
        // real root directory.
        FatKind::Fat12 => 1024 * 1024,
        FatKind::Fat16 => u64::from(FatKind::Fat16.min_clusters()) * 1024,
        FatKind::Fat32 => u64::from(MIN_FAT32_CLUSTERS) * 1024,
    }
}

/// Reject a root-directory size the fixed region can't represent.
fn validate_root_entries(v: u16) -> Result<()> {
    if v == 0 || !v.is_multiple_of(ROOT_ENTRIES_PER_SECTOR) {
        return Err(crate::Error::InvalidArgument(format!(
            "fat: root_entries must be a non-zero multiple of {ROOT_ENTRIES_PER_SECTOR} \
             (got {v})"
        )));
    }
    Ok(())
}

/// The `(sectors_per_cluster, fat_size, …)` a volume of a given size
/// resolves to. Produced by [`Fat32::geometry`] and consumed both by
/// `format` and by the content-fit sizer in [`size_plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Geometry {
    pub(crate) spc: u8,
    pub(crate) fat_size: u32,
    pub(crate) reserved: u16,
    pub(crate) root_entries: u16,
    pub(crate) clusters: u32,
}

/// Where a directory's 32-byte slots live on the device.
///
/// Unifies the two shapes a FAT directory can take: a cluster chain (every
/// directory on FAT32, every non-root directory on FAT12/16) and the
/// FAT12/16 fixed root region. Callers address slots by byte position
/// within the flattened directory and let [`DirLayout::offset_of`] map that
/// onto the device.
pub(super) struct DirLayout {
    /// `(device offset, byte length)` per chunk, in order. Every chunk is
    /// `chunk_bytes` long except possibly the last of a fixed root region.
    chunks: Vec<(u64, usize)>,
    /// Bytes per chunk — one cluster.
    chunk_bytes: usize,
    /// Clusters backing the directory, in order. Empty for the fixed root.
    clusters: Vec<u32>,
    /// The FAT12/16 fixed root region, which cannot be extended.
    fixed_root: bool,
}

impl DirLayout {
    /// Total addressable bytes of directory.
    pub(super) fn len(&self) -> usize {
        self.chunks.iter().map(|&(_, n)| n).sum()
    }

    /// Device offset of the byte at position `pos` within the directory.
    /// Panics if `pos` is past the end — callers bound it by [`Self::len`].
    pub(super) fn offset_of(&self, pos: usize) -> u64 {
        let (base, _) = self.chunks[pos / self.chunk_bytes];
        base + (pos % self.chunk_bytes) as u64
    }

    /// `true` for the FAT12/16 fixed root, which callers must not try to
    /// grow.
    pub(super) fn is_fixed_root(&self) -> bool {
        self.fixed_root
    }

    /// Last cluster of the chain, or `None` for the fixed root.
    pub(super) fn last_cluster(&self) -> Option<u32> {
        self.clusters.last().copied()
    }

    /// Append `clusters` to the chain, extending the chunk list to match.
    fn extend_with(&mut self, clusters: &[u32], offsets: impl Fn(u32) -> u64) {
        for &c in clusters {
            self.chunks.push((offsets(c), self.chunk_bytes));
            self.clusters.push(c);
        }
    }

    /// Write back the byte range `[start, end)` of the directory's flat
    /// buffer. Whole chunks are written at a time, so `bytes` must be the
    /// complete buffer, not a slice of it.
    pub(super) fn write_range(
        &self,
        dev: &mut dyn BlockDevice,
        bytes: &[u8],
        start: usize,
        end: usize,
    ) -> Result<()> {
        let first = start / self.chunk_bytes;
        let last = (end - 1) / self.chunk_bytes;
        for (off, at, n) in self.runs(first, last + 1) {
            dev.write_at(off, &bytes[at..at + n])?;
        }
        Ok(())
    }

    /// Read the whole directory into one flat buffer.
    pub(super) fn read_all(&self, dev: &mut dyn BlockDevice) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.len()];
        for (off, at, n) in self.runs(0, self.chunks.len()) {
            dev.read_at(off, &mut buf[at..at + n])?;
        }
        Ok(buf)
    }

    /// Chunks `[first, end)` merged into device-contiguous runs, as
    /// `(device offset, position in the flat buffer, byte length)` — so a
    /// directory whose clusters sit back to back (the usual case) moves in
    /// one transfer instead of one per cluster.
    fn runs(&self, first: usize, end: usize) -> Vec<(u64, usize, usize)> {
        let mut out: Vec<(u64, usize, usize)> = Vec::new();
        for i in first..end {
            let (off, n) = self.chunks[i];
            let at = i * self.chunk_bytes;
            match out.last_mut() {
                Some(run) if run.0 + run.2 as u64 == off && run.1 + run.2 == at => run.2 += n,
                _ => out.push((off, at, n)),
            }
        }
        out
    }
}

/// Cap on the bytes one streamed copy stages in memory between the
/// source reader and the device, so a large contiguous file goes out in a
/// few big transfers without ever being held whole.
const STREAM_CHUNK: usize = 1 << 20;

/// The first device extent backing the file byte range `[pos, pos + len)`
/// of a file laid out on `chain`, merging physically consecutive clusters
/// into one extent: `(device offset, length)`. `None` when `pos` lies past
/// the end of the chain.
pub(super) fn first_extent(
    chain: &[u32],
    cluster_bytes: u64,
    data_start: u64,
    pos: u64,
    len: u64,
) -> Option<(u64, u64)> {
    if len == 0 {
        return None;
    }
    let mut idx = usize::try_from(pos / cluster_bytes).ok()?;
    let start_cluster = *chain.get(idx)?;
    let in_cluster = pos % cluster_bytes;
    let mut avail = cluster_bytes - in_cluster;
    while avail < len && idx + 1 < chain.len() && chain[idx + 1] == chain[idx].wrapping_add(1) {
        idx += 1;
        avail += cluster_bytes;
    }
    let off = data_start + u64::from(start_cluster.wrapping_sub(2)) * cluster_bytes + in_cluster;
    Some((off, avail.min(len)))
}

/// Every device extent backing `[pos, pos + len)`, in order, each one
/// as long as physical contiguity allows. Stops at the end of the chain.
pub(super) fn extents(
    chain: &[u32],
    cluster_bytes: u64,
    data_start: u64,
    pos: u64,
    len: u64,
) -> impl Iterator<Item = (u64, u64)> + '_ {
    let mut done = 0u64;
    core::iter::from_fn(move || {
        let (off, n) = first_extent(chain, cluster_bytes, data_start, pos + done, len - done)?;
        done += n;
        Some((off, n))
    })
}

/// An open FAT12 / FAT16 / FAT32 filesystem.
///
/// The name predates FAT12/16 support; one type drives all three flavours,
/// distinguished by [`Fat32::kind`].
#[derive(Debug)]
pub struct Fat32 {
    boot: BootSector,
    fat: Fat,
    /// FAT32 with mirroring disabled uses only the selected copy.
    active_fat: Option<u8>,
    /// Cluster to hand out next from the free pool.
    next_free: u32,
    /// Pending child directory entries keyed by parent directory start
    /// cluster. Staged instead of rewriting the parent's cluster chain on
    /// every child; serialized once on eviction or at flush.
    dir_batch: DirBatch<u32, mutate::PendingEntry>,
    /// Space promised to pending directory growth. The actual chains
    /// are allocated in one pass per directory at batch flush.
    dir_reserved: u32,
    /// Per-directory set of names ever staged (ASCII-lowercased so the
    /// lookup matches FAT's case-insensitive comparison). Lets
    /// `child_exists` answer in O(1) instead of linearly scanning the
    /// pending batch — without it, bulk-inserting N files into one
    /// directory is O(N²). Keeping evicted-but-flushed names here too is
    /// harmless: they really do exist (on disk), so the answer is still
    /// correct.
    pending_names: BTreeMap<u32, BTreeSet<String>>,
    /// Per-directory set of the 8.3 names of entries staged this session,
    /// so a generated short name can be checked for uniqueness against
    /// siblings that are not on disk yet (the on-disk ones are scanned).
    pending_shorts: BTreeMap<u32, BTreeSet<[u8; 11]>>,
    /// Name index per directory start cluster, built on the first lookup
    /// in that directory and kept current as children are staged, so a
    /// path walk or a create costs no directory read once warm. Dropped
    /// for a directory whose slots change behind its back (a remove).
    dir_index: BTreeMap<u32, mutate::DirIndex>,
}

impl Fat32 {
    /// Pick `sectors_per_cluster` for a volume of `total_sectors`, mirroring
    /// the conventional mkfs.vfat size thresholds. `pub(crate)` so the
    /// content-fit sizer ([`size_plan`]) inverts the exact same geometry.
    pub(crate) fn pick_spc(total_sectors: u32) -> u8 {
        match total_sectors {
            0..=532_480 => 1,          // ≤ 260 MiB
            532_481..=16_777_216 => 8, // ≤ 8 GiB
            16_777_217..=33_554_432 => 16,
            33_554_433..=67_108_864 => 32,
            _ => 64,
        }
    }

    /// Default fixed root-directory size for a FAT12/16 volume of
    /// `total_sectors`, following the mkfs.fat convention.
    pub(crate) fn default_root_entries(total_sectors: u32) -> u16 {
        if total_sectors <= FLOPPY_MAX_SECTORS {
            FLOPPY_ROOT_ENTRIES
        } else {
            DEFAULT_ROOT_ENTRIES
        }
    }

    /// Grow `fat_size` until the FAT is big enough to map every data
    /// cluster it leaves room for, and report the cluster count it settles
    /// on. The loop always terminates: `fat_size` strictly increases, so
    /// the metadata eventually swallows the volume and the size check
    /// fires.
    fn converge_fat_size(
        kind: FatKind,
        total_sectors: u32,
        spc: u8,
        reserved: u32,
        num_fats: u32,
        root_sectors: u32,
    ) -> Result<(u32, u32)> {
        let mut fat_size = 1u32;
        loop {
            let meta = reserved + num_fats * fat_size + root_sectors;
            if meta >= total_sectors {
                return Err(crate::Error::InvalidArgument(format!(
                    "{}: volume too small to hold the FAT metadata",
                    kind.as_str()
                )));
            }
            let clusters = (total_sectors - meta) / spc as u32;
            let needed = kind
                .fat_bytes(u64::from(clusters) + 2)
                .div_ceil(u64::from(SECTOR)) as u32;
            if needed <= fat_size {
                return Ok((fat_size, clusters));
            }
            fat_size = needed;
        }
    }

    /// Resolve the on-disk geometry for a `kind` volume of `total_sectors`.
    /// Errors if the volume can't be represented in that flavour.
    ///
    /// FAT32 keeps the conventional mkfs.vfat cluster-size thresholds
    /// ([`Self::pick_spc`]). FAT12/16 instead search upward from one sector
    /// per cluster for the smallest cluster size whose data-cluster count
    /// falls inside the flavour's band — a FAT16 volume with too many
    /// clusters isn't invalid, it just needs bigger clusters.
    ///
    /// `pub(crate)` so the content-fit sizer ([`size_plan`]) searches against
    /// the authoritative geometry rather than re-deriving it.
    pub(crate) fn geometry(
        kind: FatKind,
        total_sectors: u32,
        root_entries: Option<u16>,
    ) -> Result<Geometry> {
        let num_fats = 2u32;
        let (reserved, root_entries) = if kind == FatKind::Fat32 {
            (32u32, 0u16)
        } else {
            let re = root_entries.unwrap_or_else(|| Self::default_root_entries(total_sectors));
            validate_root_entries(re)?;
            (1u32, re)
        };
        let root_sectors = (u32::from(root_entries) * dir::ENTRY_SIZE as u32).div_ceil(SECTOR);

        // FAT32 has exactly one candidate cluster size, so its geometry (and
        // its error text) is unchanged from when this only spoke FAT32.
        if kind == FatKind::Fat32 {
            let spc = Self::pick_spc(total_sectors);
            let (fat_size, clusters) = Self::converge_fat_size(
                kind,
                total_sectors,
                spc,
                reserved,
                num_fats,
                root_sectors,
            )?;
            if clusters < MIN_FAT32_CLUSTERS {
                return Err(crate::Error::InvalidArgument(format!(
                    "fat32: {clusters} clusters is below the FAT32 minimum of \
                     {MIN_FAT32_CLUSTERS} — use a volume of at least ~33 MiB"
                )));
            }
            return Ok(Geometry {
                spc,
                fat_size,
                reserved: reserved as u16,
                root_entries,
                clusters,
            });
        }

        // Cluster sizes to try, smallest first — up to 32 KiB, the largest
        // DOS/Windows accept on FAT12/16.
        let mut smallest = None;
        for &spc in &[1u8, 2, 4, 8, 16, 32, 64] {
            // A failure here means the metadata already swallows the
            // volume; a larger cluster size only makes that worse, so
            // propagate rather than trying the next candidate.
            let (fat_size, clusters) = Self::converge_fat_size(
                kind,
                total_sectors,
                spc,
                reserved,
                num_fats,
                root_sectors,
            )?;
            smallest.get_or_insert(clusters);
            if clusters > kind.max_clusters() {
                continue; // needs bigger clusters
            }
            if clusters < kind.min_clusters() {
                break; // bigger clusters would only shrink the count further
            }
            return Ok(Geometry {
                spc,
                fat_size,
                reserved: reserved as u16,
                root_entries,
                clusters,
            });
        }
        let got = smallest.unwrap_or(0);
        if got < kind.min_clusters() {
            Err(crate::Error::InvalidArgument(format!(
                "{}: {got} clusters is below the {} minimum of {} — use a larger volume \
                 (or a smaller FAT type)",
                kind.as_str(),
                kind.as_str(),
                kind.min_clusters()
            )))
        } else {
            Err(crate::Error::InvalidArgument(format!(
                "{}: a volume of {total_sectors} sectors needs more than {} clusters even at \
                 the largest cluster size — use a wider FAT type",
                kind.as_str(),
                kind.max_clusters()
            )))
        }
    }

    /// Format a fresh, empty FAT volume onto `dev`. Writes the boot sector
    /// (plus, on FAT32, its backup and the FSInfo sectors), both FAT
    /// copies, and the empty root directory.
    pub fn format(dev: &mut dyn BlockDevice, opts: &FatFormatOpts) -> Result<Self> {
        let kind = opts.kind;
        let total = opts.total_sectors;
        let need = total as u64 * SECTOR as u64;
        if dev.total_size() < need {
            return Err(crate::Error::InvalidArgument(format!(
                "{}: device has {} bytes, need {need}",
                kind.as_str(),
                dev.total_size()
            )));
        }
        let geom = Self::geometry(kind, total, opts.root_entries)?;

        let mut boot = BootSector::defaults_for(kind);
        boot.sectors_per_cluster = geom.spc;
        boot.total_sectors = total;
        boot.fat_size = geom.fat_size;
        boot.reserved_sector_count = geom.reserved;
        boot.root_entry_count = geom.root_entries;
        boot.hidden_sectors = opts.hidden_sectors;
        boot.volume_id = opts.volume_id;
        boot.volume_label = opts.volume_label;

        // Size the in-memory table to the full on-disk FAT so encode()
        // produces exactly `fat_size` sectors.
        let fat_bytes = geom.fat_size as usize * SECTOR as usize;
        let mut fat = Fat::new(kind, fat_bytes, boot.media);
        if kind == FatKind::Fat32 {
            // Root directory occupies cluster 2, a one-cluster chain.
            fat.set(boot.root_cluster, fat.eoc());
        }

        let mut fs = Self {
            boot,
            fat,
            active_fat: None,
            // FAT32 spends cluster 2 on the root directory; FAT12/16 keep
            // the root out of the data area entirely, so cluster 2 is free.
            next_free: if kind == FatKind::Fat32 { 3 } else { 2 },
            dir_batch: DirBatch::new(DEFAULT_CAPACITY),
            dir_reserved: 0,
            pending_names: BTreeMap::new(),
            pending_shorts: BTreeMap::new(),
            dir_index: BTreeMap::new(),
        };
        // Zero only the metadata, not the whole device: the reserved
        // sectors + every FAT copy + (on FAT12/16) the fixed root region —
        // everything before the data area — and, on FAT32, the root
        // directory's one cluster. Data-region clusters are marked free in
        // the FAT and never read, so their prior contents are irrelevant —
        // this keeps `format` O(metadata) instead of O(device), so
        // formatting a large block device is near-instant rather than
        // writing zeros across its whole capacity. `flush` writes the boot
        // sectors, FSInfo, and both full FATs into the cleared region.
        let meta_bytes = u64::from(fs.boot.data_start_sector()) * u64::from(SECTOR);
        dev.zero_range(0, meta_bytes)?;
        if kind == FatKind::Fat32 {
            let cluster_bytes = u64::from(geom.spc) * u64::from(SECTOR);
            dev.zero_range(fs.cluster_offset(fs.boot.root_cluster), cluster_bytes)?;
        }

        // Mirror the boot-sector volume label as the first root-dir entry;
        // without this fsck.vfat treats the boot label as stale and would
        // "auto-remove" it (-n exit 1).
        let root_off = fs.root_dir_offset();
        dev.write_at(root_off, &fs.volume_label_entry())?;

        fs.flush(dev)?;
        Ok(fs)
    }

    /// Which FAT flavour this volume is.
    pub fn kind(&self) -> FatKind {
        self.boot.kind
    }

    /// Device byte offset where the root directory's first slot lives —
    /// the fixed region on FAT12/16, cluster 2 (usually) on FAT32.
    fn root_dir_offset(&self) -> u64 {
        if self.boot.kind == FatKind::Fat32 {
            self.cluster_offset(self.boot.root_cluster)
        } else {
            u64::from(self.boot.root_dir_start_sector()) * u64::from(SECTOR)
        }
    }

    /// `true` when `dir_id` names the FAT12/16 fixed root directory. That
    /// root has no cluster of its own, so it is addressed by the cluster
    /// number `0` — which `boot.root_cluster` is set to on those volumes,
    /// and which a `..` entry pointing at the root already stores.
    fn is_fixed_root(&self, dir_id: u32) -> bool {
        self.boot.kind != FatKind::Fat32 && dir_id == 0
    }

    /// Resolve a directory to the device chunks holding its 32-byte slots.
    pub(super) fn dir_layout(&self, dir_id: u32) -> Result<DirLayout> {
        let cb = self.cluster_bytes() as usize;
        if self.is_fixed_root(dir_id) {
            let total = usize::from(self.boot.root_entry_count) * dir::ENTRY_SIZE;
            let base = self.root_dir_offset();
            let mut chunks = Vec::with_capacity(total.div_ceil(cb));
            let mut at = 0usize;
            while at < total {
                let n = cb.min(total - at);
                chunks.push((base + at as u64, n));
                at += n;
            }
            return Ok(DirLayout {
                chunks,
                chunk_bytes: cb,
                clusters: Vec::new(),
                fixed_root: true,
            });
        }
        let clusters = self.fat.chain(dir_id, self.boot.cluster_count())?;
        let chunks = clusters
            .iter()
            .map(|&c| (self.cluster_offset(c), cb))
            .collect();
        Ok(DirLayout {
            chunks,
            chunk_bytes: cb,
            clusters,
            fixed_root: false,
        })
    }

    /// Grow `layout` by `n` clusters, linking them onto its chain. Errors
    /// on the FAT12/16 fixed root, which has no way to grow.
    pub(super) fn grow_dir(&mut self, layout: &mut DirLayout, n: u32) -> Result<()> {
        if layout.is_fixed_root() {
            return Err(self.fixed_root_full_err());
        }
        let extra = self.alloc_free_clusters(n)?;
        if let Some(last) = layout.last_cluster() {
            self.fat.set(last, extra[0]);
        }
        let data_start = u64::from(self.boot.data_start_sector()) * u64::from(SECTOR);
        let spc = u64::from(self.boot.sectors_per_cluster);
        layout.extend_with(&extra, |c| {
            data_start + (u64::from(c) - 2) * spc * u64::from(SECTOR)
        });
        Ok(())
    }

    /// Encode the volume-label directory entry that mirrors the boot
    /// sector's `volume_label` field.
    fn volume_label_entry(&self) -> [u8; dir::ENTRY_SIZE] {
        dir::DirEntry {
            name_83: self.boot.volume_label,
            attr: dir::ATTR_VOLUME_ID,
            first_cluster: 0,
            file_size: 0,
            mtime: 0,
            nt_flags: 0,
        }
        .encode()
    }

    /// Absolute byte offset of a cluster's first sector.
    fn cluster_offset(&self, cluster: u32) -> u64 {
        let sector =
            self.boot.data_start_sector() + (cluster - 2) * self.boot.sectors_per_cluster as u32;
        sector as u64 * SECTOR as u64
    }

    /// Bytes per cluster.
    fn cluster_bytes(&self) -> u64 {
        self.boot.sectors_per_cluster as u64 * SECTOR as u64
    }

    #[cfg(feature = "std")]
    /// Allocate `n` clusters, linking them into one chain, and return the
    /// chain. The last cluster's FAT entry is the end-of-chain marker.
    fn alloc_chain(&mut self, n: u32) -> Result<Vec<u32>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut chain = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let c = self.next_free;
            if c as usize >= self.fat.capacity() || c >= self.boot.cluster_count() + 2 {
                return Err(crate::Error::Unsupported(format!(
                    "{}: out of clusters",
                    self.boot.kind.as_str()
                )));
            }
            chain.push(c);
            self.next_free += 1;
        }
        for w in chain.windows(2) {
            self.fat.set(w[0], w[1]);
        }
        let eoc = self.fat.eoc();
        self.fat.set(*chain.last().unwrap(), eoc);
        Ok(chain)
    }

    #[cfg(feature = "std")]
    /// Write `data` across the cluster `chain` (the chain must be large
    /// enough). The final cluster's slack is left zero.
    fn write_chain(&self, dev: &mut dyn BlockDevice, chain: &[u32], data: &[u8]) -> Result<()> {
        let mut at = 0usize;
        for (off, n) in extents(
            chain,
            self.cluster_bytes(),
            self.data_start_bytes(),
            0,
            data.len() as u64,
        ) {
            let n = n as usize;
            dev.write_at(off, &data[at..at + n])?;
            at += n;
        }
        Ok(())
    }

    /// Device byte offset of the data area (cluster 2).
    pub(super) fn data_start_bytes(&self) -> u64 {
        u64::from(self.boot.data_start_sector()) * u64::from(SECTOR)
    }

    /// Copy `size` bytes from `reader` onto `chain`, one physically
    /// contiguous run (capped at [`STREAM_CHUNK`]) per device write. Bytes
    /// past `size` in the last cluster are left as they are.
    pub(super) fn stream_into_chain(
        &self,
        dev: &mut dyn BlockDevice,
        reader: &mut dyn Read,
        chain: &[u32],
        size: u64,
    ) -> Result<()> {
        if size == 0 {
            return Ok(());
        }
        let cb = self.cluster_bytes();
        let data_start = self.data_start_bytes();
        let cap = (STREAM_CHUNK as u64).max(cb).min(size);
        let mut buf = vec![0u8; cap as usize];
        let mut pos = 0u64;
        while pos < size {
            let want = (size - pos).min(cap);
            let (off, n) = first_extent(chain, cb, data_start, pos, want).ok_or_else(|| {
                crate::Error::InvalidArgument("fat: cluster chain shorter than the file".into())
            })?;
            let n = n as usize;
            reader.read_exact(&mut buf[..n])?;
            dev.write_at(off, &buf[..n])?;
            pos += n as u64;
        }
        Ok(())
    }

    /// Persist the boot sector and every FAT copy — plus, on FAT32, the
    /// backup boot sector and both FSInfo sectors, neither of which
    /// FAT12/FAT16 has. Free-cluster accounting is derived from the current
    /// FAT, so this works for both fresh-format and modify-in-place flows.
    ///
    /// Everything written here is a function of the in-memory FAT (the
    /// boot sector never changes after format; FSInfo is derived from the
    /// FAT), so when no entry changed since the last flush the whole pass
    /// is skipped — a handle `sync` or a read-only session costs no
    /// metadata rewrite.
    pub fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        // Serialize pending directory batches first — they may allocate
        // clusters, which the FAT written below must reflect.
        self.flush_dir_batches(dev)?;
        if !self.fat.is_dirty() {
            return Ok(());
        }
        let mut boot_bytes = self.boot.encode();
        if let Some(active) = self.active_fat {
            boot_bytes[40] = 0x80 | active;
        }
        dev.write_at(0, &boot_bytes)?;

        if self.boot.kind == FatKind::Fat32 {
            // `BootSector::decode` guarantees these sector numbers lie inside
            // the reserved region; a backup of 0 means the volume has none.
            let backup = self.boot.backup_boot_sector;
            if backup != 0 {
                dev.write_at(backup as u64 * SECTOR as u64, &boot_bytes)?;
            }

            let clusters = self.boot.cluster_count();
            let free_count = self.count_free_clusters();
            let next_hint = if self.next_free >= 2 && self.next_free < clusters + 2 {
                self.next_free
            } else {
                2
            };
            let fsinfo = FsInfo {
                free_count,
                next_free: next_hint,
            };
            let fsinfo_bytes = fsinfo.encode();
            dev.write_at(
                self.boot.fs_info_sector as u64 * SECTOR as u64,
                &fsinfo_bytes,
            )?;
            // The backup boot region also carries a backup FSInfo at +1.
            if backup != 0 {
                dev.write_at((backup as u64 + 1) * SECTOR as u64, &fsinfo_bytes)?;
            }
        }

        // Only the sectors of the table that changed since the last write
        // go out (the whole table for a freshly formatted volume) — to
        // every live copy, leaving inactive FAT32 tables untouched.
        for (start, end) in self.fat.dirty_byte_ranges() {
            let bytes = self.fat.encode_range(start, end);
            let copies = self.active_fat.map_or(0..self.boot.num_fats, |n| n..n + 1);
            for i in copies {
                let off = (self.boot.reserved_sector_count as u64
                    + i as u64 * self.boot.fat_size as u64)
                    * SECTOR as u64;
                dev.write_at(off + start as u64, &bytes)?;
            }
        }
        self.fat.mark_clean();
        Ok(())
    }

    /// Count clusters whose FAT entry is FREE, across the data-cluster
    /// range `[2, cluster_count + 2)`. Swept once, then kept current as
    /// entries change.
    fn count_free_clusters(&mut self) -> u32 {
        let limit = self.boot.cluster_count() + 2;
        self.fat.free_count(limit)
    }

    /// One-shot: format `dev` to `total_sectors` and copy a host directory
    /// tree into the root. Symlinks and device nodes in the source are
    /// skipped (FAT has no representation for them).
    #[cfg(feature = "std")]
    pub fn build_from_host_dir(
        dev: &mut dyn BlockDevice,
        total_sectors: u32,
        src: &Path,
        volume_id: u32,
        volume_label: [u8; 11],
    ) -> Result<()> {
        let opts = FatFormatOpts {
            total_sectors,
            volume_id,
            volume_label,
            ..Default::default()
        };
        let mut fs = Self::format(dev, &opts)?;
        fs.populate_from_host_dir(dev, src)?;
        fs.flush(dev)?;
        dev.sync()?;
        Ok(())
    }

    /// Populate an already-formatted FAT32 root with the contents of
    /// `src`. The volume label set at format time stays in place;
    /// callers that want to re-set it should re-format. Used by the
    /// repack flow where the destination has been formatted already.
    #[cfg(feature = "std")]
    pub fn populate_from_host_dir(&mut self, dev: &mut dyn BlockDevice, src: &Path) -> Result<()> {
        if !self.dir_batch.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "fat: cannot populate a volume with pending directory entries".into(),
            ));
        }
        let root_cluster = self.boot.root_cluster;
        // The tree writer lays directories down wholesale, behind the
        // name indexes' backs.
        self.dir_index.clear();
        // Root is its own "parent" placeholder; parent_cluster is unused when
        // is_root = true.
        self.write_dir_tree(dev, src, root_cluster, true, root_cluster)
    }

    /// Recursively populate the directory whose data starts at `dir_cluster`
    /// from the host directory `src`. `is_root` suppresses the "." / ".."
    /// entries (the FAT32 root has none).
    ///
    /// `dir_cluster` must already be a one-cluster chain; the directory is
    /// extended if its entries overflow one cluster.
    #[cfg(feature = "std")]
    fn write_dir_tree(
        &mut self,
        dev: &mut dyn BlockDevice,
        src: &Path,
        dir_cluster: u32,
        is_root: bool,
        parent_cluster: u32,
    ) -> Result<()> {
        // Assemble the directory's 32-byte entries in memory.
        let mut entries: Vec<u8> = Vec::new();
        if is_root {
            // Mirror the boot-sector volume label as a root-dir entry; without
            // this fsck.vfat treats the boot label as stale.
            entries.extend_from_slice(&self.volume_label_entry());
        } else {
            entries.extend_from_slice(&dot_entry(b".          ", dir_cluster));
            // ".." points at the parent; a parent that is the root is
            // recorded as cluster 0 by convention.
            let pc = if parent_cluster == self.boot.root_cluster {
                0
            } else {
                parent_cluster
            };
            entries.extend_from_slice(&dot_entry(b"..         ", pc));
        }

        let mut short_seq: u32 = 0;
        let mut children: Vec<(std::path::PathBuf, std::fs::Metadata)> = Vec::new();
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            children.push((entry.path(), meta));
        }
        // Deterministic order.
        children.sort_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));

        for (path, meta) in children {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 file name".into()))?
                .to_string();
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue; // FAT has no symlinks
            }
            let mtime = mutate::host_mtime_secs(&meta);
            if ft.is_file() {
                let size = meta.len();
                if size > u64::from(u32::MAX) {
                    return Err(crate::Error::InvalidArgument(format!(
                        "{}: {} is {size} bytes; FAT files cannot exceed 4 GiB",
                        self.boot.kind.as_str(),
                        path.display()
                    )));
                }
                let cb = self.cluster_bytes();
                let n_clusters = size.div_ceil(cb).max(1) as u32;
                let chain = self.alloc_chain(n_clusters)?;
                self.stream_file(dev, &path, &chain, size)?;
                let first = if size == 0 { 0 } else { chain[0] };
                self.push_entry(
                    &mut entries,
                    &name,
                    dir::ATTR_ARCHIVE,
                    first,
                    size as u32,
                    mtime,
                    &mut short_seq,
                );
                // A zero-length file keeps no clusters.
                if size == 0 {
                    self.free_unused_chain(&chain);
                }
            } else if ft.is_dir() {
                // Each subdirectory starts as a one-cluster chain.
                let chain = self.alloc_chain(1)?;
                let child_cluster = chain[0];
                self.write_dir_tree(dev, &path, child_cluster, false, dir_cluster)?;
                self.push_entry(
                    &mut entries,
                    &name,
                    dir::ATTR_DIRECTORY,
                    child_cluster,
                    0,
                    mtime,
                    &mut short_seq,
                );
            }
            // Other types (devices, fifos, sockets) are skipped.
        }

        self.write_dir_entries(dev, dir_cluster, &entries)?;
        Ok(())
    }

    #[cfg(feature = "std")]
    /// Append a directory entry for `name` to `entries`, emitting LFN
    /// fragments first when the name isn't a plain 8.3 name. `mtime` is
    /// Unix epoch seconds (`0` for none).
    #[allow(clippy::too_many_arguments)]
    fn push_entry(
        &self,
        entries: &mut Vec<u8>,
        name: &str,
        attr: u8,
        first_cluster: u32,
        file_size: u32,
        mtime: u32,
        short_seq: &mut u32,
    ) {
        let upper = name.to_ascii_uppercase();
        // An LFN run is needed when the on-disk 8.3 name can't reproduce the
        // original verbatim — either because the original isn't a valid 8.3
        // name (too long, lower-case, weird chars) or because case was lost.
        let (name_83, need_lfn) = if dir::is_valid_83(&upper) {
            (dir::pack_83(&upper), upper != name)
        } else {
            let s = dir::generate_83(name, *short_seq);
            *short_seq += 1;
            (s, true)
        };
        if need_lfn {
            let csum = dir::lfn_checksum(&name_83);
            for frag in dir::encode_lfn_run(name, csum) {
                entries.extend_from_slice(&frag);
            }
        }
        let entry = dir::DirEntry {
            name_83,
            attr,
            first_cluster,
            file_size,
            mtime,
            nt_flags: 0,
        };
        entries.extend_from_slice(&entry.encode());
    }

    #[cfg(feature = "std")]
    /// Write a directory's assembled entry bytes into its cluster chain,
    /// extending the chain if the entries overflow `dir_cluster`'s single
    /// cluster.
    ///
    /// The FAT12/16 fixed root is written as one flat region instead: it
    /// can't be extended, so entries that don't fit are an error rather
    /// than a cluster allocation.
    fn write_dir_entries(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
        entries: &[u8],
    ) -> Result<()> {
        let cb = self.cluster_bytes() as usize;
        if self.is_fixed_root(dir_cluster) {
            let capacity = usize::from(self.boot.root_entry_count) * dir::ENTRY_SIZE;
            if entries.len() > capacity {
                return Err(self.fixed_root_full_err());
            }
            // Pad to the whole region so stale slots read as end-of-directory.
            let mut buf = entries.to_vec();
            buf.resize(capacity, 0);
            dev.write_at(self.root_dir_offset(), &buf)?;
            return Ok(());
        }
        let need_clusters = entries.len().div_ceil(cb).max(1) as u32;
        let mut chain = vec![dir_cluster];
        // Extend if more than one cluster of entries.
        if need_clusters > 1 {
            let extra = self.alloc_chain(need_clusters - 1)?;
            // Link dir_cluster -> extra[0] -> ... -> EOC.
            self.fat.set(dir_cluster, extra[0]);
            chain.extend_from_slice(&extra);
        }
        // Pad to a whole number of clusters with zero (free entries).
        let mut buf = entries.to_vec();
        buf.resize(need_clusters as usize * cb, 0);
        self.write_chain(dev, &chain, &buf)?;
        Ok(())
    }

    /// The error a full FAT12/16 fixed root produces. Unlike every other
    /// FAT directory it cannot be extended, so overflowing it is a hard
    /// failure rather than a cluster allocation.
    pub(super) fn fixed_root_full_err(&self) -> crate::Error {
        crate::Error::Unsupported(format!(
            "{}: the root directory is fixed at {} entries and is full — reformat with a \
             larger `-O root_entries=`, nest the files in a subdirectory, or use fat32",
            self.boot.kind.as_str(),
            self.boot.root_entry_count
        ))
    }

    /// Stream a host file's bytes into its cluster chain. The file is read
    /// one cluster at a time — never fully resident in memory.
    #[cfg(feature = "std")]
    fn stream_file(
        &self,
        dev: &mut dyn BlockDevice,
        host: &Path,
        chain: &[u32],
        size: u64,
    ) -> Result<()> {
        if size == 0 {
            return Ok(());
        }
        let mut file = std::fs::File::open(host)?;
        self.stream_into_chain(dev, &mut file, chain, size)
    }

    #[cfg(feature = "std")]
    /// Return clusters allocated for a zero-length file to the free pool.
    /// Only valid for the most-recently-allocated chain (we just rewind
    /// `next_free`); used right after `alloc_chain` for empty files.
    fn free_unused_chain(&mut self, chain: &[u32]) {
        for &c in chain {
            self.fat.set(c, table::FREE);
        }
        // The chain was the tail of the free pool — rewind.
        if let Some(&first) = chain.first()
            && first + chain.len() as u32 == self.next_free
        {
            self.next_free = first;
        }
    }

    // -- read path --------------------------------------------------------

    /// Open an existing FAT12 / FAT16 / FAT32 volume from `dev`: decode the
    /// boot sector, derive the flavour from its cluster count, and load the
    /// primary FAT into memory.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let mut bs = [0u8; 512];
        dev.read_at(0, &mut bs)?;
        // `decode` already rejects a BPB whose sector size, cluster size or
        // FAT count would break the cluster arithmetic, so everything read
        // back here is within its declared bounds.
        let boot = BootSector::decode(&bs)?;
        let kind = boot.kind;
        if boot.bytes_per_sector as u32 != SECTOR {
            return Err(crate::Error::Unsupported(format!(
                "{}: only 512-byte sectors are supported (got {})",
                kind.as_str(),
                boot.bytes_per_sector
            )));
        }
        // Validate the on-disk geometry before sizing any allocation from
        // the untrusted FAT-size field. The FAT(s) plus reserved sectors and
        // the fixed root region must fit inside the declared volume, and the
        // volume must fit on the device.
        let total_sectors = boot.total_sectors as u64;
        let volume_bytes = total_sectors.checked_mul(SECTOR as u64).ok_or_else(|| {
            crate::Error::InvalidImage(format!("{}: total_sectors overflow", kind.as_str()))
        })?;
        if volume_bytes > dev.total_size() {
            return Err(crate::Error::InvalidImage(format!(
                "{}: volume of {volume_bytes} bytes exceeds device size {}",
                kind.as_str(),
                dev.total_size()
            )));
        }
        let meta_sectors = u64::from(boot.data_start_sector());
        if meta_sectors > total_sectors {
            return Err(crate::Error::InvalidImage(format!(
                "{}: reserved + FATs + root ({meta_sectors} sectors) overruns volume of \
                 {total_sectors} sectors",
                kind.as_str()
            )));
        }
        // Read the same active FAT as the sector driver. Otherwise a
        // post-relocation reopen could see the old, inactive chain.
        let active_fat = if kind == FatKind::Fat32 && bs[40] & 0x80 != 0 {
            let active = bs[40] & 0x0f;
            if active >= boot.num_fats {
                return Err(crate::Error::InvalidImage(
                    "FAT32: invalid active FAT".into(),
                ));
            }
            Some(active)
        } else {
            None
        };
        // `fat_size` is now bounded by the volume,
        // which is bounded by the device, so this allocation is safe.
        let fat_bytes_len = boot.fat_size as u64 * SECTOR as u64;
        let mut fat_bytes = vec![0u8; fat_bytes_len as usize];
        let fat_off = boot.reserved_sector_count as u64 * SECTOR as u64
            + u64::from(active_fat.unwrap_or(0)) * fat_bytes_len;
        dev.read_at(fat_off, &mut fat_bytes)?;
        let fat = Fat::decode(kind, &fat_bytes);
        // For an opened volume we don't track a free-pool cursor; set it
        // past the end so accidental allocation needs an explicit reset.
        let next_free = fat.capacity() as u32;
        Ok(Self {
            boot,
            fat,
            active_fat,
            next_free,
            dir_batch: DirBatch::new(DEFAULT_CAPACITY),
            dir_reserved: 0,
            pending_names: BTreeMap::new(),
            pending_shorts: BTreeMap::new(),
            dir_index: BTreeMap::new(),
        })
    }

    /// The boot sector — exposed read-only for callers (e.g. `fstool info`).
    pub fn boot_sector(&self) -> &BootSector {
        &self.boot
    }

    /// In-memory FAT — exposed read-only for diagnostics.
    pub fn fat(&self) -> &Fat {
        &self.fat
    }

    /// Mutable access to the in-memory FAT — used by the modify-in-place
    /// file handle to grow / shrink cluster chains.
    pub(super) fn fat_mut(&mut self) -> &mut Fat {
        &mut self.fat
    }

    /// Hint the free-cluster scanner to consider `cluster` next. Used when
    /// the file handle frees a tail of clusters during a shrink so the
    /// allocator can hand them out again.
    pub(super) fn hint_next_free(&mut self, cluster: u32) {
        if cluster >= 2 && cluster < self.boot.cluster_count() + 2 {
            self.next_free = cluster;
        }
    }

    /// Walk the cluster chain starting at `start`, collecting every cluster
    /// in order.
    pub fn chain_of(&self, start: u32) -> Result<Vec<u32>> {
        self.fat.chain(start, self.boot.cluster_count())
    }

    /// List the entries of a directory by absolute path. `/` resolves to
    /// the root directory. Returns one [`crate::fs::DirEntry`] per visible
    /// entry, with `inode` set to the entry's `first_cluster` (FAT has no
    /// inode numbers, but the cluster number is a stable per-entry id).
    /// Volume-label entries and `.` / `..` are skipped.
    pub fn list_path(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        let cluster = self.resolve_dir(dev, path)?;
        self.list_cluster(dev, cluster)
    }

    /// Open a regular file by absolute path for streaming reads. The
    /// returned reader holds an in-memory copy of the cluster chain and
    /// borrows `dev` for the actual block reads.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FatFileReader<'a>> {
        let (entry, _dir_cluster) = self.resolve_entry(dev, path)?;
        self.reader_for_entry(dev, path, entry)
    }

    /// A streaming reader over the file `entry` (found at `path`).
    fn reader_for_entry<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
        entry: dir::DirEntry,
    ) -> Result<FatFileReader<'a>> {
        if entry.attr & dir::ATTR_DIRECTORY != 0 {
            return Err(crate::Error::InvalidArgument(format!(
                "fat32: {path:?} is a directory, not a file"
            )));
        }
        let chain = if entry.first_cluster < 2 {
            Vec::new() // zero-length file
        } else {
            self.chain_of(entry.first_cluster)?
        };
        Ok(FatFileReader {
            dev,
            chain,
            cluster_bytes: self.cluster_bytes(),
            data_start: self.data_start_bytes(),
            remaining: entry.file_size as u64,
            pos: 0,
        })
    }

    /// Resolve `path` to the cluster number of the named directory, or the
    /// root cluster for `/` / "".
    pub fn resolve_dir(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        let parts = split_path(path);
        let mut cluster = self.boot.root_cluster;
        for part in parts {
            let entries = self.list_cluster_raw(dev, cluster)?;
            let next = entries
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(part))
                .ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "fat32: no such entry {part:?} under {path:?}"
                    ))
                })?;
            if next.1.attr & dir::ATTR_DIRECTORY == 0 {
                return Err(crate::Error::InvalidArgument(format!(
                    "fat32: {part:?} is not a directory"
                )));
            }
            // For ".." pointing at the root, the on-disk first_cluster is 0.
            cluster = if next.1.first_cluster == 0 {
                self.boot.root_cluster
            } else {
                next.1.first_cluster
            };
        }
        Ok(cluster)
    }

    /// Resolve `path` to its 8.3 entry plus the cluster of the containing
    /// directory. Errors if the path is `/` (root has no entry).
    pub fn resolve_entry(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(dir::DirEntry, u32)> {
        let parts = split_path(path);
        if parts.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "fat32: cannot resolve root \"/\" as a file entry".into(),
            ));
        }
        let mut cluster = self.boot.root_cluster;
        let (last, prefix) = parts.split_last().unwrap();
        for part in prefix {
            let entries = self.list_cluster_raw(dev, cluster)?;
            let next = entries
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(part))
                .ok_or_else(|| {
                    crate::Error::InvalidArgument(format!(
                        "fat32: no such entry {part:?} under {path:?}"
                    ))
                })?;
            if next.1.attr & dir::ATTR_DIRECTORY == 0 {
                return Err(crate::Error::InvalidArgument(format!(
                    "fat32: {part:?} is not a directory"
                )));
            }
            cluster = if next.1.first_cluster == 0 {
                self.boot.root_cluster
            } else {
                next.1.first_cluster
            };
        }
        let entries = self.list_cluster_raw(dev, cluster)?;
        let found = entries
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(last))
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "fat32: no such entry {last:?} under {path:?}"
                ))
            })?;
        Ok((found.1, cluster))
    }

    /// Walk the directories `parts` down from the root, the way
    /// [`resolve_dir`](Self::resolve_dir) does — matching each component
    /// against the names a listing reports, with the same errors — but
    /// through the directory name indexes, so a warm walk reads nothing.
    fn walk_dirs_indexed(
        &mut self,
        dev: &mut dyn BlockDevice,
        parts: &[&str],
        path: &str,
    ) -> Result<u32> {
        let mut cluster = self.boot.root_cluster;
        for part in parts {
            let no_such = || {
                crate::Error::InvalidArgument(format!(
                    "fat32: no such entry {part:?} under {path:?}"
                ))
            };
            let (first_cluster, is_dir) = match self.dir_index_of(dev, cluster)?.get(part) {
                Some(child) if child.listed => (child.first_cluster, child.is_dir),
                // Every listing name is a key, so a miss is a miss.
                None => return Err(no_such()),
                // The key belongs to some entry, but not as its listing
                // name (an earlier sibling's short name, or a dot entry):
                // settle it with the listing scan itself.
                Some(_) => {
                    let entries = self.list_cluster_raw(dev, cluster)?;
                    let (_, e) = entries
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case(part))
                        .ok_or_else(no_such)?;
                    (e.first_cluster, e.attr & dir::ATTR_DIRECTORY != 0)
                }
            };
            if !is_dir {
                return Err(crate::Error::InvalidArgument(format!(
                    "fat32: {part:?} is not a directory"
                )));
            }
            // For ".." pointing at the root, the on-disk first_cluster is 0.
            cluster = if first_cluster == 0 {
                self.boot.root_cluster
            } else {
                first_cluster
            };
        }
        Ok(cluster)
    }

    /// [`resolve_entry`](Self::resolve_entry) with the directory part of
    /// the walk served by the name indexes. The leaf is still read from
    /// disk: its size and first cluster can change under a write handle.
    fn resolve_entry_indexed(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<(dir::DirEntry, u32)> {
        let parts = split_path(path);
        let Some((last, prefix)) = parts.split_last() else {
            return Err(crate::Error::InvalidArgument(
                "fat32: cannot resolve root \"/\" as a file entry".into(),
            ));
        };
        let cluster = self.walk_dirs_indexed(dev, prefix, path)?;
        let entries = self.list_cluster_raw(dev, cluster)?;
        let found = entries
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(last))
            .ok_or_else(|| {
                crate::Error::InvalidArgument(format!(
                    "fat32: no such entry {last:?} under {path:?}"
                ))
            })?;
        Ok((found.1, cluster))
    }

    /// The first-cluster value to use from a decoded 8.3 entry. Bytes
    /// 20..22 of the entry (the high 16 bits) are only defined on FAT32;
    /// FAT12/16 leave them reserved and readers must ignore whatever a
    /// previous writer left there.
    pub(super) fn first_cluster_for_kind(&self, raw: u32) -> u32 {
        if self.boot.kind == FatKind::Fat32 {
            raw
        } else {
            raw & 0xFFFF
        }
    }

    /// Read every 32-byte slot of the directory at `dir_cluster` — walking
    /// its cluster chain to the end, or spanning the fixed root region on
    /// FAT12/16. Returns the raw bytes concatenated.
    fn read_dir_bytes(&self, dev: &mut dyn BlockDevice, dir_cluster: u32) -> Result<Vec<u8>> {
        self.dir_layout(dir_cluster)?.read_all(dev)
    }

    /// Walk a directory's slots, reassembling LFN runs into long names.
    /// Returns `(long-or-short-name, entry)` pairs in on-disk order,
    /// excluding the volume-label entry and `.` / `..`.
    fn list_cluster_raw(
        &self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
    ) -> Result<Vec<(String, dir::DirEntry)>> {
        let bytes = self.read_dir_bytes(dev, dir_cluster)?;
        let mut out = Vec::new();
        let mut lfn_run: Vec<dir::LfnFragment> = Vec::new();
        for slot in bytes.as_chunks::<{ dir::ENTRY_SIZE }>().0 {
            match dir::classify_slot(slot) {
                dir::RawSlot::End => break,
                dir::RawSlot::Deleted => {
                    lfn_run.clear();
                }
                dir::RawSlot::Lfn(frag) => {
                    lfn_run.push(frag);
                }
                dir::RawSlot::ShortEntry(mut entry) => {
                    if entry.attr & dir::ATTR_VOLUME_ID != 0
                        && entry.attr & dir::ATTR_DIRECTORY == 0
                    {
                        // Volume label entry.
                        lfn_run.clear();
                        continue;
                    }
                    entry.first_cluster = self.first_cluster_for_kind(entry.first_cluster);
                    let short_name = entry.short_name_string();
                    if short_name == "." || short_name == ".." {
                        lfn_run.clear();
                        continue;
                    }
                    let name = dir::assemble_lfn(&lfn_run, &entry.name_83)
                        .unwrap_or_else(|| short_name.clone());
                    lfn_run.clear();
                    out.push((name, entry));
                }
            }
        }
        Ok(out)
    }

    /// List the entries of `dir_cluster` as generic [`crate::fs::DirEntry`]s.
    fn list_cluster(
        &self,
        dev: &mut dyn BlockDevice,
        dir_cluster: u32,
    ) -> Result<Vec<crate::fs::DirEntry>> {
        use crate::fs::{DirEntry as FsDirEntry, EntryKind};
        let entries = self.list_cluster_raw(dev, dir_cluster)?;
        Ok(entries
            .into_iter()
            .map(|(name, e)| {
                let is_dir = e.attr & dir::ATTR_DIRECTORY != 0;
                FsDirEntry {
                    name,
                    inode: e.first_cluster,
                    kind: if is_dir {
                        EntryKind::Dir
                    } else {
                        EntryKind::Regular
                    },
                    size: if is_dir { 0 } else { u64::from(e.file_size) },
                }
            })
            .collect())
    }
}

/// Split an absolute or relative FAT path into its non-empty components.
/// `/`, `""`, and `.` all yield an empty vec (= "the root").
fn split_path(path: &str) -> Vec<&str> {
    path.split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .collect()
}

/// Streaming reader for a FAT32 file. Walks the cluster chain on demand;
/// the file's bytes are never buffered beyond one [`std::io::Read::read`]
/// call's destination buffer.
pub struct FatFileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    chain: Vec<u32>,
    cluster_bytes: u64,
    data_start: u64,
    /// Bytes of the file still to be returned.
    remaining: u64,
    /// Bytes of the file already returned.
    pos: u64,
}

impl<'a> Read for FatFileReader<'a> {
    /// Fills as much of `buf` as one physically contiguous run of the
    /// chain allows — a whole unfragmented file in a single device read
    /// when `buf` is large enough.
    fn read(&mut self, buf: &mut [u8]) -> crate::io::Result<usize> {
        let want = (buf.len() as u64).min(self.remaining);
        let Some((off, n)) = first_extent(
            &self.chain,
            self.cluster_bytes,
            self.data_start,
            self.pos,
            want,
        ) else {
            return Ok(0);
        };
        let n = n as usize;
        self.dev
            .read_at(off, &mut buf[..n])
            .map_err(crate::io::Error::other)?;
        self.pos += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[cfg(feature = "std")]
/// Build a "." or ".." directory entry (11-byte raw name, directory attr).
fn dot_entry(name_83: &[u8; 11], cluster: u32) -> [u8; dir::ENTRY_SIZE] {
    dir::DirEntry {
        name_83: *name_83,
        attr: dir::ATTR_DIRECTORY,
        first_cluster: cluster,
        file_size: 0,
        mtime: 0,
        nt_flags: 0,
    }
    .encode()
}

// ----------------------------------------------------------------------
// `crate::fs::Filesystem` trait impl — lets `Fat32` be driven by the
// generic walker in `crate::repack` alongside the other writable FSes.
// ----------------------------------------------------------------------

impl crate::fs::FilesystemFactory for Fat32 {
    type FormatOpts = FatFormatOpts;

    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }

    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open(dev)
    }
}

impl Fat32 {
    // The embedded driver owns its own caches. Always refresh after a
    // write attempt, including one interrupted during metadata publication.
    fn placement_op<T>(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &crate::path::Path,
        read_only: bool,
        operation: &'static str,
        bytes: u64,
        run: impl FnOnce(
            &mut super::Volume<crate::fs::straighten::Sectors<'_>, 512>,
            &str,
        ) -> core::result::Result<T, super::Error<crate::Error>>,
    ) -> Result<T> {
        use super::Error as DriverError;
        use crate::fs::straighten::Sectors;
        let path = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("FAT: non-UTF-8 path".into()))?;
        if self.fat.is_dirty() || !self.dir_batch.is_empty() {
            if read_only {
                return Err(crate::Error::InvalidArgument(
                    "FAT: flush pending edits before a read-only operation".into(),
                ));
            }
            self.flush(dev)?;
            dev.sync()?;
        }

        let sectors = Sectors::new(dev, u32::from(self.boot.bytes_per_sector));
        let result = super::Volume::<_, 512>::mount(sectors)
            .and_then(|mut vol| run(&mut vol, &path.replace('\\', "/")));
        if !read_only {
            *self = Self::open(dev)?;
        }
        result.map_err(|e| match e {
            DriverError::Io(err) => err,
            DriverError::NoSpace => crate::Error::NoSpace { operation, bytes },
            DriverError::AlreadyExists => {
                crate::Error::InvalidArgument(format!("file already exists: {path}"))
            }
            DriverError::CorruptChain => crate::Error::InvalidImage(format!("FAT: {e}")),
            DriverError::Unsupported(_) => crate::Error::Unsupported(format!("FAT: {e}")),
            _ => crate::Error::InvalidArgument(format!("FAT: {e}")),
        })
    }
}

impl crate::fs::Filesystem for Fat32 {
    fn statfs(&mut self, _dev: &mut dyn BlockDevice) -> Result<crate::fs::StatFs> {
        // Include unflushed file allocations and space promised to
        // directory batches. Reading FSInfo here would miss both.
        let free = u64::from(self.count_free_clusters().saturating_sub(self.dir_reserved));
        Ok(crate::fs::StatFs {
            block_size: self.cluster_bytes() as u32,
            blocks: u64::from(self.boot.cluster_count()),
            blocks_free: free,
            blocks_avail: free,
            inodes: 0,
            inodes_free: 0,
            name_max: 255,
        })
    }

    fn straighten_with(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        opts: &crate::fs::StraightenOpts,
    ) -> Result<crate::fs::StraightenReport> {
        self.straighten_in(dev, path, Default::default(), opts)
    }

    fn file_layout(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &crate::path::Path,
    ) -> crate::Result<crate::fs::FileLayout> {
        self.placement_op(dev, path, true, "file_layout", 0, |vol, path| {
            let mut extents = alloc::vec::Vec::new();
            let summary = vol.visit_extents(path, &mut |run| extents.push(run))?;
            Ok(crate::fs::FileLayout { summary, extents })
        })
    }
    fn free_space_stats(
        &mut self,
        dev: &mut dyn BlockDevice,
    ) -> crate::Result<crate::fs::FreeSpaceStats> {
        self.placement_op(
            dev,
            crate::path::Path::new("/"),
            true,
            "free_space_stats",
            0,
            |vol, _path| vol.free_space_stats(),
        )
    }
    fn straighten_in(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &crate::path::Path,
        placement: crate::fs::Placement,
        opts: &crate::fs::StraightenOpts,
    ) -> crate::Result<crate::fs::StraightenReport> {
        if !placement.is_valid() {
            return Err(crate::Error::InvalidArgument(
                "alignment must be a power of two and bounds must be ordered".into(),
            ));
        }
        self.placement_op(dev, path, opts.dry_run, "straighten_in", 0, |vol, path| {
            vol.straighten_in(path, placement, opts)
        })
    }
    fn create_contiguous_in(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &crate::path::Path,
        size: u64,
        placement: crate::fs::Placement,
    ) -> crate::Result<()> {
        if !placement.is_valid() {
            return Err(crate::Error::InvalidArgument(
                "alignment must be a power of two and bounds must be ordered".into(),
            ));
        }
        self.placement_op(
            dev,
            path,
            false,
            "create_contiguous_in",
            size,
            |vol, path| vol.create_contiguous_in(path, size, placement),
        )
    }
    fn preallocate(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &crate::path::Path,
        size: u64,
    ) -> crate::Result<()> {
        self.placement_op(dev, path, false, "preallocate", size, |vol, path| {
            vol.preallocate(path, size)
        })
    }
    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        let (mut reader, len) = src.open()?;
        self.add_file_from_reader(dev, s, &mut reader, len, meta.mtime)
    }

    fn create_file_streaming(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        body: &mut dyn Read,
        len: u64,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        self.add_file_from_reader(dev, s, body, len, meta.mtime)
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        self.add_dir(dev, s, meta.mtime)
    }

    fn create_symlink(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &Path,
        _target: &Path,
        _meta: crate::fs::FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Unsupported(
            "fat32: filesystem does not support symbolic links".into(),
        ))
    }

    fn create_device(
        &mut self,
        _dev: &mut dyn BlockDevice,
        _path: &Path,
        _kind: crate::fs::DeviceKind,
        _major: u32,
        _minor: u32,
        _meta: crate::fs::FileMeta,
    ) -> Result<()> {
        Err(crate::Error::Unsupported(
            "fat32: filesystem does not support device / FIFO / socket nodes".into(),
        ))
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<()> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        self.remove(dev, s)
    }

    fn list(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<Vec<crate::fs::DirEntry>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        // Materialize staged directory entries so the listing (and any
        // ancestor lookups along the way) reflect them.
        self.flush_dir_batches(dev)?;
        let cluster = self.walk_dirs_indexed(dev, &split_path(s), s)?;
        self.list_cluster(dev, cluster)
    }

    /// Surface the entry's modification time. The trait default fills the
    /// timestamps with zeros (a `DirEntry` carries none); FAT stores a DOS
    /// date/time in the 8.3 entry, so decode it here. FAT has no per-file
    /// atime time-of-day or distinct ctime, so all three report the write
    /// time (atime/ctime are stored from the same value on create).
    fn getattr(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<crate::fs::FileAttrs> {
        use crate::fs::{EntryKind, FileAttrs};
        if path == Path::new("/") || path.as_os_str().is_empty() {
            return Ok(FileAttrs::defaults_for(EntryKind::Dir, 0, 0));
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        // A freshly `put` file may still be staged; materialize first.
        self.flush_dir_batches(dev)?;
        let (entry, _dir_cluster) = self.resolve_entry_indexed(dev, s)?;
        let kind = if entry.attr & dir::ATTR_DIRECTORY != 0 {
            EntryKind::Dir
        } else {
            EntryKind::Regular
        };
        let mut attrs = FileAttrs::defaults_for(kind, u64::from(entry.file_size), 0);
        // FAT has no Unix mode; derive read/write permission from the only
        // bit it does carry — ATTR_READ_ONLY. A set read-only bit drops the
        // write bits (0o444 / 0o555); otherwise the kind-appropriate default
        // from `defaults_for` (0o644 / 0o755) stands.
        if entry.attr & dir::ATTR_READ_ONLY != 0 {
            attrs.mode = match kind {
                EntryKind::Dir => 0o555,
                _ => 0o444,
            };
        }
        attrs.mtime = entry.mtime;
        attrs.atime = entry.mtime;
        attrs.ctime = entry.mtime;
        Ok(attrs)
    }

    /// Set FAT's read-only bit from the inverse of owner-write (`0o200`)
    /// and store `mtime` at FAT's two-second resolution. Omitted fields
    /// remain unchanged. Other Unix attributes are ignored.
    fn set_attrs(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        attrs: crate::fs::SetAttrs,
    ) -> Result<()> {
        if attrs.mode.is_none() && attrs.mtime.is_none() {
            return Ok(());
        }
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        let read_only = attrs.mode.map(|mode| mode & 0o200 == 0);
        self.set_entry_attrs(dev, s, read_only, attrs.mtime)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn Read + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        // The lookup path reads directory entries straight from disk, so
        // a file freshly created via `create_file_*` is invisible until
        // its parent directory's batch is serialised. `list` / `open_file_rw`
        // already flush for the same reason; do it here too so callers like
        // `FsSink::materialise_copy` can read back a just-written file.
        self.flush_dir_batches(dev)?;
        let (entry, _) = self.resolve_entry_indexed(dev, s)?;
        let r = self.reader_for_entry(dev, s, entry)?;
        Ok(Box::new(r))
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn crate::fs::FileReadHandle + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        let (parent_cluster, leaf) = self.resolve_parent(dev, s)?;
        let found = self
            .find_entry(dev, parent_cluster, &leaf)?
            .ok_or_else(|| crate::Error::InvalidArgument(format!("fat32: {s:?} not found")))?;
        if found.entry.attr & dir::ATTR_DIRECTORY != 0 {
            return Err(crate::Error::InvalidArgument(format!(
                "fat32: {s:?} is a directory, not a file"
            )));
        }
        let mutate::FoundEntry {
            layout,
            entry_pos,
            entry,
            ..
        } = found;
        let inner = handle::FatFileHandle::open_existing(self, dev, &layout, entry_pos, entry)?;
        Ok(Box::new(handle::ReadOnlyFatHandle::new(inner)))
    }

    fn open_file_rw<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
        flags: crate::fs::OpenFlags,
        meta: Option<crate::fs::FileMeta>,
    ) -> Result<Box<dyn crate::fs::FileHandle + 'a>> {
        let s = path
            .to_str()
            .ok_or_else(|| crate::Error::InvalidArgument("fat32: non-UTF-8 path".into()))?;
        // This path locates directory entries on disk (and the handle
        // updates them in place), so serialize any staged entries first.
        self.flush_dir_batches(dev)?;
        // Resolve the parent + leaf. We do this once up front so the
        // create-then-reopen branch shares the result.
        let (parent_cluster, leaf) = self.resolve_parent(dev, s)?;
        let existing = self.find_entry(dev, parent_cluster, &leaf)?;
        let found = match existing {
            Some(f) => {
                if f.entry.attr & dir::ATTR_DIRECTORY != 0 {
                    return Err(crate::Error::InvalidArgument(format!(
                        "fat32: {s:?} is a directory, not a file"
                    )));
                }
                f
            }
            None => {
                if !flags.create {
                    return Err(crate::Error::InvalidArgument(format!(
                        "fat32: {s:?} not found and `create` is false"
                    )));
                }
                if meta.is_none() {
                    return Err(crate::Error::InvalidArgument(
                        "fat32: open_file_rw with create=true requires meta".into(),
                    ));
                }
                // Create an empty file via the existing modify-in-place
                // path; serialize it so its on-disk entry exists, then
                // re-find it (the handle updates that entry in place).
                let mtime = meta.as_ref().map(|m| m.mtime).unwrap_or(0);
                self.add_file_from_reader(dev, s, &mut crate::io::empty(), 0, mtime)?;
                self.flush_dir_batches(dev)?;
                self.find_entry(dev, parent_cluster, &leaf)?
                    .ok_or_else(|| {
                        crate::Error::InvalidImage(
                            "fat32: created file disappeared before open".into(),
                        )
                    })?
            }
        };
        let mutate::FoundEntry {
            layout,
            entry_pos,
            entry,
            ..
        } = found;
        let mut handle =
            handle::FatFileHandle::open_existing(self, dev, &layout, entry_pos, entry)?;
        if flags.truncate {
            crate::fs::FileHandle::set_len(&mut handle, 0)?;
        }
        if flags.append {
            // Position at end so the first write appends.
            use crate::io::Seek as _;
            let len = crate::fs::FileHandle::len(&handle);
            handle
                .seek(crate::io::SeekFrom::Start(len))
                .map_err(crate::Error::Io)?;
        }
        Ok(Box::new(handle))
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        Self::flush(self, dev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::{FileMeta, FileSource, Filesystem, OpenFlags};
    use crate::io::{Seek as _, SeekFrom, Write as _};

    /// Format a fresh 48 MiB FAT32 volume in memory; return (dev, fs).
    fn fresh_volume() -> (MemoryBackend, Fat32) {
        let mut dev = MemoryBackend::new(48 * 1024 * 1024);
        let opts = FatFormatOpts {
            total_sectors: 48 * 1024 * 1024 / 512,
            volume_id: 0xCAFE_F00D,
            volume_label: *b"OPENRWTEST ",
            ..Default::default()
        };
        let fs = Fat32::format(&mut dev, &opts).unwrap();
        (dev, fs)
    }

    /// Read a whole file by path into a Vec via the streaming reader.
    fn read_all(fs: &mut Fat32, dev: &mut dyn BlockDevice, path: &str) -> Vec<u8> {
        let mut r = fs
            .open_file_reader(dev, path)
            .expect("open_file_reader for read_all");
        let mut out = Vec::new();
        r.read_to_end(&mut out).expect("read_to_end");
        out
    }

    #[test]
    fn geometry_small_volume() {
        // 64 MiB volume = 131072 sectors.
        let g = Fat32::geometry(FatKind::Fat32, 131072, None).unwrap();
        assert_eq!(g.spc, 1);
        assert!(g.fat_size > 0);
        assert!(g.clusters >= MIN_FAT32_CLUSTERS);
        // Consistency: reserved + 2*fat + clusters*spc <= total.
        assert!(32 + 2 * g.fat_size + g.clusters * g.spc as u32 <= 131072);
        // The FAT must map every cluster.
        assert!(g.fat_size * (SECTOR / 4) >= g.clusters + 2);
    }

    #[test]
    fn geometry_rejects_tiny_volume() {
        // 4 MiB is far below the FAT32 minimum.
        assert!(Fat32::geometry(FatKind::Fat32, 8192, None).is_err());
    }

    #[test]
    fn format_empty_volume() {
        let mut dev = MemoryBackend::new(48 * 1024 * 1024);
        let opts = FatFormatOpts {
            total_sectors: 48 * 1024 * 1024 / 512,
            volume_id: 0xCAFE_F00D,
            volume_label: *b"TESTVOL    ",
            ..Default::default()
        };
        let fs = Fat32::format(&mut dev, &opts).unwrap();
        // Boot sector round-trips.
        let mut bs = [0u8; 512];
        dev.read_at(0, &mut bs).unwrap();
        let decoded = BootSector::decode(&bs).unwrap();
        assert_eq!(decoded.total_sectors, opts.total_sectors);
        assert_eq!(decoded.root_cluster, 2);
        assert_eq!(decoded.volume_id, 0xCAFE_F00D);
        // Backup boot sector matches.
        let mut backup = [0u8; 512];
        dev.read_at(6 * 512, &mut backup).unwrap();
        assert_eq!(bs, backup);
        // Root cluster's FAT entry is an end-of-chain marker.
        assert!(fs.fat.is_eoc(fs.fat.get(2)));
    }

    #[test]
    fn open_rejects_oversized_fat_size() {
        // A malicious fat_size_32 (sectors per FAT) must not size a huge
        // allocation; `open` should reject it before allocating the FAT.
        let (mut dev, _fs) = fresh_volume();
        let mut bs = [0u8; 512];
        dev.read_at(0, &mut bs).unwrap();
        // fat_size_32 lives at byte offset 36.
        bs[36..40].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        dev.write_at(0, &bs).unwrap();
        match Fat32::open(&mut dev) {
            Err(crate::Error::InvalidImage(_)) => {}
            other => panic!("expected InvalidImage, got {other:?}"),
        }
    }

    /// A boot sector whose FAT is too short to map every cluster used to
    /// open fine and then index past the in-memory table on the first
    /// allocation or flush. It must be rejected up front.
    #[test]
    fn open_rejects_fat_too_small_for_cluster_count() {
        let (mut dev, _fs) = fresh_volume();
        let mut bs = [0u8; 512];
        dev.read_at(0, &mut bs).unwrap();
        bs[36..40].copy_from_slice(&1u32.to_le_bytes()); // fat_size_32 = 1 sector
        dev.write_at(0, &bs).unwrap();
        match Fat32::open(&mut dev) {
            Err(crate::Error::InvalidImage(msg)) => assert!(msg.contains("cannot map"), "{msg}"),
            other => panic!("expected InvalidImage, got {other:?}"),
        }
    }

    #[test]
    fn names_longer_than_255_units_are_rejected() {
        let (mut dev, mut fs) = fresh_volume();
        let ok = "n".repeat(255);
        let too_long = "n".repeat(256);
        fs.add_file_from_reader(&mut dev, &format!("/{ok}"), &mut crate::io::empty(), 0, 0)
            .unwrap();
        for r in [
            fs.add_file_from_reader(
                &mut dev,
                &format!("/{too_long}"),
                &mut crate::io::empty(),
                0,
                0,
            ),
            fs.add_dir(&mut dev, &format!("/{too_long}"), 0),
        ] {
            match r {
                Err(crate::Error::InvalidArgument(msg)) => assert!(msg.contains("limit"), "{msg}"),
                other => panic!("expected InvalidArgument, got {other:?}"),
            }
        }
        fs.flush(&mut dev).unwrap();
        let mut fs2 = Fat32::open(&mut dev).unwrap();
        let listed = fs2.list(&mut dev, Path::new("/")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, ok);
    }

    /// On FAT12/16 bytes 20..22 of an 8.3 entry are reserved, not the high
    /// half of the first cluster; a reader must ignore whatever is there.
    #[test]
    fn fat12_ignores_high_first_cluster_bits() {
        use crate::io::Read as _;
        let mut dev = MemoryBackend::new(1440 * 1024);
        let opts = FatFormatOpts {
            kind: FatKind::Fat12,
            total_sectors: 2880,
            ..Default::default()
        };
        let mut fs = Fat32::format(&mut dev, &opts).unwrap();
        assert_eq!(fs.kind(), FatKind::Fat12);
        fs.add_file_from_reader(&mut dev, "/a.txt", &mut &b"abc"[..], 3, 0)
            .unwrap();
        fs.flush(&mut dev).unwrap();
        // Scribble on the reserved high half of the entry's cluster field.
        let (parent, leaf) = fs.resolve_parent(&mut dev, "/a.txt").unwrap();
        let found = fs.find_entry(&mut dev, parent, &leaf).unwrap().unwrap();
        let off = found.layout.offset_of(found.entry_pos);
        dev.write_at(off + 20, &0xABCDu16.to_le_bytes()).unwrap();

        let mut fs2 = Fat32::open(&mut dev).unwrap();
        let (entry, _) = fs2.resolve_entry(&mut dev, "/a.txt").unwrap();
        assert!(entry.first_cluster < 0x1_0000, "{:#x}", entry.first_cluster);
        assert_eq!(read_all(&mut fs2, &mut dev, "/a.txt"), b"abc");
        let mut h = fs2.open_file_ro(&mut dev, Path::new("/a.txt")).unwrap();
        let mut got = Vec::new();
        h.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"abc");
    }

    /// A file's cluster chain must not be walked as if it were a directory
    /// when it appears as a prefix component.
    #[test]
    fn resolve_entry_rejects_a_file_as_a_path_prefix() {
        let (mut dev, mut fs) = fresh_volume();
        fs.create_file(
            &mut dev,
            Path::new("/a.txt"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(b"abc".to_vec())),
                len: 3,
            },
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        match fs.resolve_entry(&mut dev, "/a.txt/b") {
            Err(crate::Error::InvalidArgument(msg)) => {
                assert!(msg.contains("not a directory"), "{msg}")
            }
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
        assert!(fs.open_file_reader(&mut dev, "/a.txt/b").is_err());
    }

    /// A block device that counts positional writes, to show a flush with
    /// nothing to persist touches nothing.
    struct CountingDev {
        inner: MemoryBackend,
        writes: usize,
    }

    impl crate::io::Read for CountingDev {
        fn read(&mut self, buf: &mut [u8]) -> crate::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl crate::io::Write for CountingDev {
        fn write(&mut self, buf: &[u8]) -> crate::io::Result<usize> {
            self.writes += 1;
            self.inner.write(buf)
        }

        fn flush(&mut self) -> crate::io::Result<()> {
            self.inner.flush()
        }
    }

    impl crate::io::Seek for CountingDev {
        fn seek(&mut self, pos: SeekFrom) -> crate::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl BlockDevice for CountingDev {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }

        fn sync(&mut self) -> Result<()> {
            self.inner.sync()
        }

        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            self.writes += 1;
            self.inner.write_at(offset, buf)
        }
    }

    /// `flush` rewrites the boot sectors, FSInfo and every FAT copy only
    /// when an entry changed; a handle sync or a read-only session must
    /// not rewrite the metadata.
    #[test]
    fn flush_is_a_no_op_when_the_fat_is_clean() {
        let (mem, _fs) = fresh_volume();
        let mut dev = CountingDev {
            inner: mem,
            writes: 0,
        };
        let mut fs = Fat32::open(&mut dev).unwrap();
        assert!(!fs.fat().is_dirty());
        fs.flush(&mut dev).unwrap();
        assert_eq!(dev.writes, 0, "clean flush wrote to the device");

        // A change is written once, then the table is clean again.
        fs.add_file_from_reader(&mut dev, "/a.txt", &mut &b"abc"[..], 3, 0)
            .unwrap();
        assert!(fs.fat().is_dirty());
        fs.flush(&mut dev).unwrap();
        assert!(!fs.fat().is_dirty());
        let after_first = dev.writes;
        assert!(after_first > 0);
        fs.flush(&mut dev).unwrap();
        assert_eq!(dev.writes, after_first, "second flush rewrote metadata");

        // A read-only handle's drop / sync leaves it untouched as well.
        {
            let mut h = fs.open_file_ro(&mut dev, Path::new("/a.txt")).unwrap();
            let mut buf = [0u8; 3];
            crate::io::Read::read_exact(&mut h, &mut buf).unwrap();
            assert_eq!(&buf, b"abc");
        }
        assert_eq!(dev.writes, after_first);

        let mut fs2 = Fat32::open(&mut dev).unwrap();
        assert_eq!(read_all(&mut fs2, &mut dev, "/a.txt"), b"abc");
    }

    /// Short name of the entry at `path`, via the on-disk lookup.
    fn short_name_of(fs: &mut Fat32, dev: &mut dyn BlockDevice, path: &str) -> [u8; 11] {
        fs.flush_dir_batches(dev).unwrap();
        let (parent, leaf) = fs.resolve_parent(dev, path).unwrap();
        fs.find_entry(dev, parent, &leaf)
            .unwrap()
            .unwrap_or_else(|| panic!("{path} not found"))
            .entry
            .name_83
    }

    /// Every empty long-named file used to get the short name `FT000000`
    /// (its first cluster, 0, was the sequence number), so only the first
    /// one in a directory was reachable by short name and the LFN
    /// checksums of the rest tied to a duplicate 8.3 entry.
    #[test]
    fn empty_long_named_files_get_distinct_short_names() {
        use crate::io::Read as _;
        let (mut dev, mut fs) = fresh_volume();
        let names = ["readme-one.txt", "readme-two.txt", "readme-three.txt"];
        for n in names {
            fs.add_file_from_reader(&mut dev, &format!("/{n}"), &mut crate::io::empty(), 0, 0)
                .unwrap();
        }
        // Shorts are unique while still staged...
        let staged: BTreeSet<[u8; 11]> = fs.pending_shorts[&fs.boot.root_cluster].clone();
        assert_eq!(staged.len(), 3, "{staged:?}");
        fs.flush(&mut dev).unwrap();

        // ...and on disk after re-open.
        let mut fs2 = Fat32::open(&mut dev).unwrap();
        let shorts: BTreeSet<[u8; 11]> = names
            .iter()
            .map(|n| short_name_of(&mut fs2, &mut dev, &format!("/{n}")))
            .collect();
        assert_eq!(shorts.len(), 3, "{shorts:?}");
        assert!(!shorts.contains(b"FT000000   "), "{shorts:?}");

        // Each long name still resolves to its own entry: write distinct
        // bodies through the rw handle and read them back by long name.
        for (i, n) in names.iter().enumerate() {
            let mut h = fs2
                .open_file_rw(
                    &mut dev,
                    Path::new(&format!("/{n}")),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            h.write_all(format!("body {i}").as_bytes()).unwrap();
            h.sync().unwrap();
        }
        for (i, n) in names.iter().enumerate() {
            let mut got = Vec::new();
            fs2.read_file(&mut dev, Path::new(&format!("/{n}")))
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(got, format!("body {i}").into_bytes(), "{n}");
        }
    }

    /// The probe steps past a short name that is already taken.
    #[test]
    fn generated_short_name_probes_past_collisions() {
        let (_dev, fs) = fresh_volume();
        let name = "some long name.bin";
        let seed = dir::short_name_seed(name);
        let mut taken = BTreeSet::new();
        assert_eq!(
            fs.unique_short_name(name, 0, &taken).unwrap().0,
            dir::generate_83(name, seed)
        );
        taken.insert(dir::generate_83(name, seed));
        taken.insert(dir::generate_83(name, seed.wrapping_add(1)));
        assert_eq!(
            fs.unique_short_name(name, 0, &taken).unwrap().0,
            dir::generate_83(name, seed.wrapping_add(2))
        );
        // A non-empty file seeds from its cluster and probes the same way.
        taken.insert(dir::generate_83(name, 77));
        assert_eq!(
            fs.unique_short_name(name, 77, &taken).unwrap().0,
            dir::generate_83(name, 78)
        );
        // A plain 8.3 name is used as-is.
        assert_eq!(
            fs.unique_short_name("HELLO.TXT", 0, &taken).unwrap(),
            (*b"HELLO   TXT", false)
        );
    }

    /// A removed name must be creatable again in the same session — the
    /// session-wide name index used to keep it forever.
    #[test]
    fn removed_name_can_be_recreated_in_the_same_session() {
        use crate::io::Read as _;
        let (mut dev, mut fs) = fresh_volume();
        let body = |s: &str| FileSource::Reader {
            reader: Box::new(crate::io::Cursor::new(s.as_bytes().to_vec())),
            len: s.len() as u64,
        };
        fs.create_file(
            &mut dev,
            Path::new("/again.txt"),
            body("first"),
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        fs.remove(&mut dev, "/again.txt").unwrap();
        fs.create_file(
            &mut dev,
            Path::new("/again.txt"),
            body("second"),
            FileMeta::default(),
        )
        .expect("re-create after remove");
        // Without a flush in between, too.
        fs.remove(&mut dev, "/again.txt").unwrap();
        fs.create_file(
            &mut dev,
            Path::new("/again.txt"),
            body("third"),
            FileMeta::default(),
        )
        .expect("re-create after unflushed remove");
        fs.flush(&mut dev).unwrap();

        let mut fs2 = Fat32::open(&mut dev).unwrap();
        let listed = fs2.list(&mut dev, Path::new("/")).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        let mut got = Vec::new();
        fs2.read_file(&mut dev, Path::new("/again.txt"))
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, b"third");
    }

    /// A file of 4 GiB or more cannot be represented (the 8.3 entry has a
    /// 32-bit size) and must be refused up front, not stored modulo 2^32.
    #[test]
    fn files_of_4gib_or_more_are_rejected() {
        let (mut dev, mut fs) = fresh_volume();
        let free_before = fs.count_free_clusters();
        let err = fs
            .add_file_from_reader(&mut dev, "/big.bin", &mut crate::io::empty(), 1u64 << 32, 0)
            .unwrap_err();
        assert!(matches!(err, crate::Error::InvalidArgument(_)), "{err:?}");
        assert_eq!(fs.count_free_clusters(), free_before);
        assert!(!fs.pending_names.contains_key(&fs.boot.root_cluster));

        // The rw handle refuses a write that would cross the limit.
        let mut h = fs
            .open_file_rw(
                &mut dev,
                Path::new("/h.bin"),
                OpenFlags {
                    create: true,
                    ..Default::default()
                },
                Some(FileMeta::default()),
            )
            .unwrap();
        h.seek(SeekFrom::Start(u64::from(u32::MAX) - 1)).unwrap();
        let err = h.write(b"abcd").unwrap_err();
        assert_eq!(err.kind(), crate::io::ErrorKind::InvalidInput, "{err}");
        assert_eq!(h.len(), 0);
    }

    /// With `backup_boot_sector == 0` (no backup region) flush must not
    /// write a boot-sector copy or backup FSInfo anywhere.
    #[test]
    fn flush_skips_backup_boot_region_when_absent() {
        let (mut dev, _fs) = fresh_volume();
        let mut bs = [0u8; 512];
        dev.read_at(0, &mut bs).unwrap();
        bs[50..52].copy_from_slice(&0u16.to_le_bytes()); // backup_boot_sector = 0
        dev.write_at(0, &bs).unwrap();
        // Scrub where the backup used to live so a stray write shows up.
        dev.zero_range(6 * 512, 2 * 512).unwrap();

        let mut fs = Fat32::open(&mut dev).unwrap();
        assert_eq!(fs.boot_sector().backup_boot_sector, 0);
        fs.create_file(
            &mut dev,
            Path::new("/a.txt"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(b"abc".to_vec())),
                len: 3,
            },
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut scrubbed = [0u8; 2 * 512];
        dev.read_at(6 * 512, &mut scrubbed).unwrap();
        assert!(
            scrubbed.iter().all(|&b| b == 0),
            "backup region was written"
        );
        // The primary boot sector is intact and FSInfo went to sector 1.
        let mut head = [0u8; 512];
        dev.read_at(0, &mut head).unwrap();
        assert_eq!(&head[510..512], &[0x55, 0xAA]);
        assert_eq!(&head[82..87], b"FAT32");
        let mut fsinfo = [0u8; 4];
        dev.read_at(512, &mut fsinfo).unwrap();
        assert_eq!(fsinfo, *b"RRaA");
        let mut fs2 = Fat32::open(&mut dev).unwrap();
        assert_eq!(read_all(&mut fs2, &mut dev, "/a.txt"), b"abc");
    }

    #[test]
    fn open_file_rw_partial_write_round_trip() {
        let (mut dev, mut fs) = fresh_volume();
        // Initial contents: 200 bytes of 0xAA.
        let initial = vec![0xAAu8; 200];
        fs.create_file(
            &mut dev,
            Path::new("hello.bin"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(initial.clone())),
                len: 200,
            },
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        // Reopen rw and patch 16 bytes at offset 100.
        let patch = [0x55u8; 16];
        {
            let mut h = fs
                .open_file_rw(&mut dev, Path::new("hello.bin"), OpenFlags::default(), None)
                .unwrap();
            h.seek(SeekFrom::Start(100)).unwrap();
            h.write_all(&patch).unwrap();
            h.sync().unwrap();
        }

        let got = read_all(&mut fs, &mut dev, "hello.bin");
        assert_eq!(got.len(), 200);
        // 0..100 unchanged.
        assert!(got[..100].iter().all(|&b| b == 0xAA));
        // 100..116 patched.
        assert_eq!(&got[100..116], &patch);
        // 116..200 unchanged.
        assert!(got[116..].iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn set_attrs_read_only_round_trip() {
        use crate::fs::SetAttrs;
        let (mut dev, mut fs) = fresh_volume();
        // Create a file with a real mtime so we can confirm it survives the
        // attribute flip (the entry's write date/time must not be clobbered).
        let mtime = 1_615_779_298u32;
        fs.create_file(
            &mut dev,
            Path::new("ro.txt"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(vec![0x42u8; 64])),
                len: 64,
            },
            FileMeta {
                mtime,
                ..FileMeta::default()
            },
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        // Baseline: a writable file reports 0o644 (FAT 2s resolution rounds
        // the odd second down, so compare against the rounded value).
        let base = fs.getattr(&mut dev, Path::new("ro.txt")).unwrap();
        assert_eq!(base.mode, 0o644);
        let want_mtime = base.mtime;
        assert_ne!(want_mtime, 0);

        // chmod 0o444 → read-only set; reopen the volume and confirm.
        fs.set_attrs(
            &mut dev,
            Path::new("ro.txt"),
            SetAttrs {
                mode: Some(0o444),
                ..SetAttrs::default()
            },
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        let mut fs = Fat32::open(&mut dev).unwrap();
        let a = fs.getattr(&mut dev, Path::new("ro.txt")).unwrap();
        assert_eq!(a.mode, 0o444);
        // The write time must be intact — only the attr byte changed.
        assert_eq!(a.mtime, want_mtime);

        // chmod 0o644 → read-only cleared; reopen and confirm.
        fs.set_attrs(
            &mut dev,
            Path::new("ro.txt"),
            SetAttrs {
                mode: Some(0o644),
                ..SetAttrs::default()
            },
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        let mut fs = Fat32::open(&mut dev).unwrap();
        let a = fs.getattr(&mut dev, Path::new("ro.txt")).unwrap();
        assert_eq!(a.mode, 0o644);
        assert_eq!(a.mtime, want_mtime);
    }

    #[test]
    fn set_attrs_updates_write_time_without_replacing_the_short_entry() {
        use crate::fs::SetAttrs;
        let (mut dev, mut fs) = fresh_volume();
        let name = "a long filename.txt";
        let path = Path::new(name);
        let created = 1_615_779_298;
        fs.add_file_from_reader(&mut dev, name, &mut &b"data"[..], 4, created)
            .unwrap();
        // This must find the staged entry and patch both fields at once.
        fs.set_attrs(
            &mut dev,
            path,
            SetAttrs {
                mode: Some(0o444),
                mtime: Some(1_700_000_001),
                ..SetAttrs::default()
            },
        )
        .unwrap();
        let attrs = fs.getattr(&mut dev, path).unwrap();
        assert_eq!(attrs.mtime, 1_700_000_000);
        assert_eq!(attrs.mode, 0o444);

        let off = short_entry_offset(&mut fs, &mut dev, name);
        let mut slot = [0; dir::ENTRY_SIZE];
        dev.read_at(off, &mut slot).unwrap();
        let (date, time) = dir::unix_to_dos_datetime(created);
        assert_eq!(&slot[14..16], &time.to_le_bytes());
        assert_eq!(&slot[16..18], &date.to_le_bytes());
        assert_eq!(&slot[18..20], &date.to_le_bytes());

        // A timestamp-only update leaves the read-only bit set.
        fs.set_attrs(
            &mut dev,
            path,
            SetAttrs {
                mtime: Some(1_720_123_456),
                ..SetAttrs::default()
            },
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        let mut fs = Fat32::open(&mut dev).unwrap();
        let attrs = fs.getattr(&mut dev, path).unwrap();
        assert_eq!(attrs.mode, 0o444);
        assert_eq!(attrs.mtime, 1_720_123_456);
        assert_eq!(read_all(&mut fs, &mut dev, name), b"data");
    }

    #[test]
    fn open_file_rw_extends_file() {
        let (mut dev, mut fs) = fresh_volume();
        let initial = vec![0x11u8; 50];
        fs.create_file(
            &mut dev,
            Path::new("grow.bin"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(initial)),
                len: 50,
            },
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        // Seek past EOF and write 1 KiB of pattern.
        let pattern: Vec<u8> = (0..1024u32).map(|i| (i & 0xFF) as u8).collect();
        {
            let mut h = fs
                .open_file_rw(&mut dev, Path::new("grow.bin"), OpenFlags::default(), None)
                .unwrap();
            assert_eq!(h.len(), 50);
            h.seek(SeekFrom::Start(2000)).unwrap();
            h.write_all(&pattern).unwrap();
            // len() = 2000 + 1024 = 3024.
            assert_eq!(h.len(), 2000 + 1024);
            h.sync().unwrap();
        }

        let got = read_all(&mut fs, &mut dev, "grow.bin");
        assert_eq!(got.len(), 3024);
        // First 50 bytes preserved.
        assert!(got[..50].iter().all(|&b| b == 0x11));
        // Gap 50..2000 is zero.
        assert!(got[50..2000].iter().all(|&b| b == 0));
        // Patched range matches.
        assert_eq!(&got[2000..], &pattern[..]);
    }

    #[test]
    fn open_file_rw_set_len_grow_and_shrink() {
        let (mut dev, mut fs) = fresh_volume();
        let initial = vec![0x77u8; 128];
        fs.create_file(
            &mut dev,
            Path::new("resize.bin"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(initial)),
                len: 128,
            },
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        // Grow to 4096 bytes — added bytes must read as zero.
        {
            let mut h = fs
                .open_file_rw(
                    &mut dev,
                    Path::new("resize.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            h.set_len(4096).unwrap();
            assert_eq!(h.len(), 4096);
            h.sync().unwrap();
        }
        let after_grow = read_all(&mut fs, &mut dev, "resize.bin");
        assert_eq!(after_grow.len(), 4096);
        assert!(after_grow[..128].iter().all(|&b| b == 0x77));
        assert!(after_grow[128..].iter().all(|&b| b == 0));

        // Shrink back to 64 — truncation discards trailing bytes.
        {
            let mut h = fs
                .open_file_rw(
                    &mut dev,
                    Path::new("resize.bin"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            h.set_len(64).unwrap();
            assert_eq!(h.len(), 64);
            h.sync().unwrap();
        }
        let after_shrink = read_all(&mut fs, &mut dev, "resize.bin");
        assert_eq!(after_shrink.len(), 64);
        assert!(after_shrink.iter().all(|&b| b == 0x77));
    }

    #[test]
    fn open_file_rw_append() {
        let (mut dev, mut fs) = fresh_volume();
        let initial = b"head".to_vec();
        fs.create_file(
            &mut dev,
            Path::new("app.txt"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(initial.clone())),
                len: initial.len() as u64,
            },
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        {
            let mut h = fs
                .open_file_rw(
                    &mut dev,
                    Path::new("app.txt"),
                    OpenFlags {
                        append: true,
                        ..OpenFlags::default()
                    },
                    None,
                )
                .unwrap();
            h.write_all(b"-tail").unwrap();
            h.sync().unwrap();
        }
        let got = read_all(&mut fs, &mut dev, "app.txt");
        assert_eq!(got, b"head-tail");
    }

    #[test]
    fn open_file_rw_create_new() {
        let (mut dev, mut fs) = fresh_volume();
        // The path doesn't exist yet — `create: true` should make it.
        {
            let mut h = fs
                .open_file_rw(
                    &mut dev,
                    Path::new("brand-new.dat"),
                    OpenFlags {
                        create: true,
                        ..OpenFlags::default()
                    },
                    Some(FileMeta::default()),
                )
                .unwrap();
            assert_eq!(h.len(), 0);
            h.write_all(b"hello from rw create").unwrap();
            h.sync().unwrap();
        }
        let got = read_all(&mut fs, &mut dev, "brand-new.dat");
        assert_eq!(got, b"hello from rw create");

        // Without `create`, a non-existent path is an error.
        match fs.open_file_rw(&mut dev, Path::new("never.bin"), OpenFlags::default(), None) {
            Ok(_) => panic!("expected error for non-existent path with create=false"),
            Err(crate::Error::InvalidArgument(_)) => {}
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }

    /// Batched directory writes: create a directory with many files in
    /// one session (accumulated in the dir batch, serialized once at
    /// flush), reopen, and confirm every file lists and reads back.
    #[test]
    fn batched_many_files_one_dir_round_trip() {
        let (mut dev, mut fs) = fresh_volume();
        fs.create_dir(&mut dev, Path::new("/d"), FileMeta::default())
            .unwrap();
        let n = 50usize;
        for i in 0..n {
            let body = format!("file-body-{i:03}");
            fs.create_file(
                &mut dev,
                &crate::path::PathBuf::from(format!("/d/f{i:03}.txt")),
                FileSource::Reader {
                    reader: Box::new(crate::io::Cursor::new(body.clone().into_bytes())),
                    len: body.len() as u64,
                },
                FileMeta::default(),
            )
            .unwrap();
        }
        fs.flush(&mut dev).unwrap();

        let mut fs2 = Fat32::open(&mut dev).unwrap();
        let listed: BTreeSet<String> =
            crate::fs::Filesystem::list(&mut fs2, &mut dev, Path::new("/d"))
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
        assert_eq!(listed.len(), n, "expected {n} files, got {listed:?}");
        for i in 0..n {
            let name = format!("f{i:03}.txt");
            assert!(listed.contains(&name), "missing {name}");
            let got = read_all(&mut fs2, &mut dev, &format!("/d/{name}"));
            assert_eq!(got, format!("file-body-{i:03}").into_bytes());
        }
    }

    #[test]
    fn open_file_ro_random_seek_fat() {
        use crate::io::Read as _;
        let (mut dev, mut fs) = fresh_volume();
        // Write a file spanning a couple clusters with a recognisable pattern.
        let data: Vec<u8> = (0..16_384u32).map(|i| (i & 0xFF) as u8).collect();
        fs.create_file(
            &mut dev,
            Path::new("ro.bin"),
            FileSource::Reader {
                reader: Box::new(crate::io::Cursor::new(data.clone())),
                len: data.len() as u64,
            },
            FileMeta::default(),
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();

        let mut h = fs
            .open_file_ro(&mut dev, Path::new("ro.bin"))
            .expect("open_file_ro");
        assert_eq!(h.len(), data.len() as u64);
        assert!(!h.is_empty());

        // Read at offset 9000 — a non-zero, non-cluster-aligned position.
        h.seek(SeekFrom::Start(9000)).unwrap();
        let mut buf = [0u8; 64];
        h.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &data[9000..9064]);

        // Seek back to a different offset and re-read.
        h.seek(SeekFrom::Start(123)).unwrap();
        let mut buf2 = [0u8; 32];
        h.read_exact(&mut buf2).unwrap();
        assert_eq!(&buf2[..], &data[123..155]);
    }

    // -- NT case flags (directory-entry byte 12) -------------------------

    /// Device offset of `path`'s 8.3 entry slot.
    fn short_entry_offset(fs: &mut Fat32, dev: &mut dyn BlockDevice, path: &str) -> u64 {
        fs.flush_dir_batches(dev).unwrap();
        let (parent, leaf) = fs.resolve_parent(dev, path).unwrap();
        let found = fs
            .find_entry(dev, parent, &leaf)
            .unwrap()
            .unwrap_or_else(|| panic!("{path} not found"));
        found.layout.offset_of(found.entry_pos)
    }

    /// Byte 12 of `path`'s 8.3 entry, as it sits on disk.
    fn nt_byte(fs: &mut Fat32, dev: &mut MemoryBackend, path: &str) -> u8 {
        let off = short_entry_offset(fs, dev, path);
        let mut b = [0u8; 1];
        dev.read_at(off + 12, &mut b).unwrap();
        b[0]
    }

    /// A volume holding one short-name-only `PAYLOAD.TXT` whose byte 12 is
    /// patched to `nt`, reopened from disk.
    fn payload_with_nt(nt: u8) -> (MemoryBackend, Fat32) {
        let (mut dev, mut fs) = fresh_volume();
        fs.add_file_from_reader(&mut dev, "/PAYLOAD.TXT", &mut &b"payload"[..], 7, 0)
            .unwrap();
        fs.flush(&mut dev).unwrap();
        let off = short_entry_offset(&mut fs, &mut dev, "/PAYLOAD.TXT");
        let mut raw = [0u8; dir::ENTRY_SIZE];
        dev.read_at(off, &mut raw).unwrap();
        assert_eq!(&raw[..11], b"PAYLOAD TXT");
        assert_eq!(raw[12], 0, "a fresh upper-case 8.3 entry carries no flags");
        dev.write_at(off + 12, &[nt]).unwrap();
        let fs = Fat32::open(&mut dev).unwrap();
        (dev, fs)
    }

    const NT_CASES: [(u8, &str); 4] = [
        (0, "PAYLOAD.TXT"),
        (dir::NT_LOWER_BASE, "payload.TXT"),
        (dir::NT_LOWER_EXT, "PAYLOAD.txt"),
        (dir::NT_LOWER_BASE | dir::NT_LOWER_EXT, "payload.txt"),
    ];

    /// Issue #56: the hosted driver lower-cased every 8.3 name and ignored
    /// byte 12, so a native `PAYLOAD.TXT` came out as `payload.txt`. Each
    /// of the four defined flag combinations must give its own spelling —
    /// with unknown bits beside them ignored — and lookup stays
    /// case-insensitive.
    #[test]
    fn nt_case_flags_give_the_short_name_its_spelling() {
        for (flags, want) in NT_CASES {
            for nt in [flags, flags | 0x84] {
                let (mut dev, mut fs) = payload_with_nt(nt);
                let names: Vec<String> = fs
                    .list(&mut dev, Path::new("/"))
                    .unwrap()
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                assert_eq!(names, [want], "byte 12 = {nt:#04x}");
                for spelling in ["/PAYLOAD.TXT", "/payload.txt", "/Payload.Txt", want] {
                    assert_eq!(
                        read_all(&mut fs, &mut dev, spelling),
                        b"payload",
                        "lookup of {spelling} with byte 12 = {nt:#04x}"
                    );
                }
                let (entry, _) = fs.resolve_entry(&mut dev, "/payload.TXT").unwrap();
                assert_eq!(entry.nt_flags, nt);
                assert_eq!(entry.short_name_string(), want);
            }
        }
    }

    /// Rewriting an existing entry — growing the file through an rw handle,
    /// flipping its read-only bit — must carry byte 12 through whole,
    /// unknown bits included.
    #[test]
    fn rewriting_an_entry_keeps_its_nt_case_byte() {
        use crate::fs::SetAttrs;
        let nt = dir::NT_LOWER_BASE | dir::NT_LOWER_EXT | 0x80;
        let (mut dev, mut fs) = payload_with_nt(nt);
        {
            let mut h = fs
                .open_file_rw(
                    &mut dev,
                    Path::new("/payload.txt"),
                    OpenFlags::default(),
                    None,
                )
                .unwrap();
            h.seek(SeekFrom::End(0)).unwrap();
            h.write_all(&[0x5A; 9000]).unwrap();
            h.sync().unwrap();
        }
        fs.flush(&mut dev).unwrap();
        assert_eq!(nt_byte(&mut fs, &mut dev, "/payload.txt"), nt);

        fs.set_attrs(
            &mut dev,
            Path::new("/payload.txt"),
            SetAttrs {
                mode: Some(0o444),
                ..SetAttrs::default()
            },
        )
        .unwrap();
        fs.flush(&mut dev).unwrap();
        assert_eq!(nt_byte(&mut fs, &mut dev, "/payload.txt"), nt);

        let mut fs = Fat32::open(&mut dev).unwrap();
        let listed = fs.list(&mut dev, Path::new("/")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "payload.txt");
        assert_eq!(listed[0].size, 7 + 9000);
        let body = read_all(&mut fs, &mut dev, "/PAYLOAD.TXT");
        assert_eq!(&body[..7], b"payload");
        assert!(body[7..].iter().all(|&b| b == 0x5A));
    }

    /// A valid long name still wins over the short name, whatever the case
    /// flags say about the latter.
    #[test]
    fn a_long_name_outranks_the_nt_case_flags() {
        let (mut dev, mut fs) = fresh_volume();
        fs.add_file_from_reader(&mut dev, "/PayLoad.Txt", &mut &b"x"[..], 1, 0)
            .unwrap();
        fs.flush(&mut dev).unwrap();
        let off = short_entry_offset(&mut fs, &mut dev, "/PayLoad.Txt");
        dev.write_at(off + 12, &[dir::NT_LOWER_BASE | dir::NT_LOWER_EXT])
            .unwrap();
        let mut fs = Fat32::open(&mut dev).unwrap();
        let listed = fs.list(&mut dev, Path::new("/")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "PayLoad.Txt");
        assert_eq!(read_all(&mut fs, &mut dev, "/payload.txt"), b"x");
    }

    /// What the hosted writer stores for a name that fits 8.3 in one case
    /// per part — a bare short entry when it is upper case, a long name
    /// otherwise — reads back with the spelling it was given.
    #[test]
    fn single_case_short_names_round_trip_through_the_writer() {
        let (mut dev, mut fs) = fresh_volume();
        for (i, (_, name)) in NT_CASES.iter().enumerate() {
            let d = alloc::format!("/d{i}");
            fs.add_dir(&mut dev, &d, 0).unwrap();
            fs.add_file_from_reader(
                &mut dev,
                &alloc::format!("{d}/{name}"),
                &mut &b"z"[..],
                1,
                0,
            )
            .unwrap();
        }
        fs.flush(&mut dev).unwrap();
        let mut fs = Fat32::open(&mut dev).unwrap();
        for (i, (_, name)) in NT_CASES.iter().enumerate() {
            let d = alloc::format!("/d{i}");
            let listed = fs.list(&mut dev, Path::new(&d)).unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].name, *name);
            assert_eq!(
                read_all(&mut fs, &mut dev, &alloc::format!("{d}/{name}")),
                b"z"
            );
        }
    }

    // -- I/O-count regression tests ----------------------------------------

    /// A [`MemoryBackend`] that counts the positional transfers made
    /// through it — calls and bytes — so a test can bound the I/O an
    /// operation costs.
    struct IoCounter {
        inner: MemoryBackend,
        reads: usize,
        read_bytes: u64,
        writes: usize,
        write_bytes: u64,
        zeroes: usize,
        zero_bytes: u64,
    }

    impl IoCounter {
        fn new(inner: MemoryBackend) -> Self {
            Self {
                inner,
                reads: 0,
                read_bytes: 0,
                writes: 0,
                write_bytes: 0,
                zeroes: 0,
                zero_bytes: 0,
            }
        }

        fn reset(&mut self) {
            *self = Self::new(core::mem::replace(&mut self.inner, MemoryBackend::new(0)));
        }
    }

    impl crate::io::Read for IoCounter {
        fn read(&mut self, buf: &mut [u8]) -> crate::io::Result<usize> {
            self.reads += 1;
            self.read_bytes += buf.len() as u64;
            self.inner.read(buf)
        }
    }

    impl crate::io::Write for IoCounter {
        fn write(&mut self, buf: &[u8]) -> crate::io::Result<usize> {
            self.writes += 1;
            self.write_bytes += buf.len() as u64;
            self.inner.write(buf)
        }

        fn flush(&mut self) -> crate::io::Result<()> {
            self.inner.flush()
        }
    }

    impl crate::io::Seek for IoCounter {
        fn seek(&mut self, pos: SeekFrom) -> crate::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl BlockDevice for IoCounter {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }

        fn sync(&mut self) -> Result<()> {
            self.inner.sync()
        }

        fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
            self.zeroes += 1;
            self.zero_bytes += len;
            self.inner.zero_range(offset, len)
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.reads += 1;
            self.read_bytes += buf.len() as u64;
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            self.writes += 1;
            self.write_bytes += buf.len() as u64;
            self.inner.write_at(offset, buf)
        }
    }

    /// A deterministic, non-repeating-looking payload.
    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + i / 509) as u8).collect()
    }

    /// A file streamed onto contiguous clusters goes out in one device
    /// write, and a large read comes back in one device read — not one
    /// transfer per (here 512-byte) cluster.
    #[test]
    fn contiguous_file_moves_in_one_transfer_each_way() {
        let (mem, _) = fresh_volume();
        let mut dev = IoCounter::new(mem);
        let mut fs = Fat32::open(&mut dev).unwrap();
        assert_eq!(fs.cluster_bytes(), 512);
        let data = payload(200 * 512 + 100);

        dev.reset();
        fs.add_file_from_reader(&mut dev, "/big.bin", &mut &data[..], data.len() as u64, 0)
            .unwrap();
        // Data: one write. (The parent's entry is only staged.)
        assert_eq!(dev.writes, 1, "data writes");
        assert_eq!(dev.write_bytes, data.len() as u64);
        fs.flush(&mut dev).unwrap();

        // Streaming reader: one read_at for the whole file, on top of what
        // opening it costs.
        let mut fs = Fat32::open(&mut dev).unwrap();
        dev.reset();
        drop(fs.open_file_reader(&mut dev, "/big.bin").unwrap());
        let open_reads = dev.reads;
        dev.reset();
        let mut got = vec![0u8; data.len()];
        {
            let mut r = fs.open_file_reader(&mut dev, "/big.bin").unwrap();
            crate::io::Read::read_exact(&mut r, &mut got).unwrap();
        }
        assert_eq!(got, data);
        assert_eq!(dev.reads - open_reads, 1, "reader device reads");

        // Seekable handle: one read_at for the whole file, too.
        drop(fs.open_file_ro(&mut dev, Path::new("/big.bin")).unwrap());
        dev.reset();
        drop(fs.open_file_ro(&mut dev, Path::new("/big.bin")).unwrap());
        let open_reads = dev.reads;
        dev.reset();
        let mut got = vec![0u8; data.len()];
        {
            let mut h = fs.open_file_ro(&mut dev, Path::new("/big.bin")).unwrap();
            crate::io::Read::read_exact(&mut h, &mut got).unwrap();
        }
        assert_eq!(got, data);
        assert_eq!(dev.reads - open_reads, 1, "handle device reads");
        assert_eq!(dev.writes, 0);
    }

    /// The handle's read path coalesces contiguous clusters too.
    #[test]
    fn handle_reads_and_writes_coalesce_contiguous_clusters() {
        let (mem, _) = fresh_volume();
        let mut dev = IoCounter::new(mem);
        let mut fs = Fat32::open(&mut dev).unwrap();
        let data = payload(64 * 512);
        {
            let mut h = fs
                .open_file_rw(
                    &mut dev,
                    Path::new("/w.bin"),
                    OpenFlags {
                        create: true,
                        ..Default::default()
                    },
                    Some(FileMeta::default()),
                )
                .unwrap();
            h.write_all(&data).unwrap();
            h.sync().unwrap();
        }
        assert_eq!(read_all(&mut fs, &mut dev, "/w.bin"), data);

        // What opening (and dropping, clean) a handle costs on its own.
        let open = |fs: &mut Fat32, dev: &mut IoCounter| {
            drop(
                fs.open_file_rw(dev, Path::new("/w.bin"), OpenFlags::default(), None)
                    .unwrap(),
            );
        };
        open(&mut fs, &mut dev);
        dev.reset();
        open(&mut fs, &mut dev);
        let (open_reads, open_writes) = (dev.reads, dev.writes);
        assert_eq!(open_writes, 0);

        // One bulk overwrite of the existing clusters, then a bulk read
        // back: one transfer each, plus the entry rewrite on drop (the FAT
        // is unchanged, so the flush writes nothing else).
        let fresh = payload(64 * 512 + 7);
        let fresh = &fresh[7..];
        dev.reset();
        let mut got = vec![0u8; fresh.len()];
        {
            let mut h = fs
                .open_file_rw(&mut dev, Path::new("/w.bin"), OpenFlags::default(), None)
                .unwrap();
            h.write_all(fresh).unwrap();
            h.seek(SeekFrom::Start(0)).unwrap();
            crate::io::Read::read_exact(&mut h, &mut got).unwrap();
        }
        assert_eq!(got, fresh);
        assert_eq!(dev.reads - open_reads, 1, "handle data reads");
        assert_eq!(dev.writes - open_writes, 2, "handle data + entry writes");
        assert_eq!(read_all(&mut fs, &mut dev, "/w.bin"), fresh);
    }

    /// Growing a file through a handle zeroes only the slack the write
    /// does not cover — it does not zero whole new clusters and then
    /// overwrite them — and the on-disk bytes stay what they were: data,
    /// then zeros to the end of the last cluster.
    #[test]
    fn handle_growth_does_not_zero_what_it_then_writes() {
        let (mem, _) = fresh_volume();
        let mut dev = IoCounter::new(mem);
        let mut fs = Fat32::open(&mut dev).unwrap();
        // Dirty the free space, so a missing zero fill would show.
        let junk = vec![0xA5u8; 4096 * 512];
        let first_free = fs.cluster_offset(3);
        dev.write_at(first_free, &junk).unwrap();

        let data = payload(40 * 512 + 300);
        dev.reset();
        {
            let mut h = fs
                .open_file_rw(
                    &mut dev,
                    Path::new("/g.bin"),
                    OpenFlags {
                        create: true,
                        ..Default::default()
                    },
                    Some(FileMeta::default()),
                )
                .unwrap();
            h.write_all(&data).unwrap();
            h.sync().unwrap();
        }
        // Only the 212-byte tail of the last cluster is zeroed.
        assert_eq!(dev.zero_bytes, 512 - 300, "zeroed bytes");

        let (entry, _) = fs.resolve_entry(&mut dev, "/g.bin").unwrap();
        let chain = fs.chain_of(entry.first_cluster).unwrap();
        assert_eq!(chain.len(), 41);
        let mut raw = vec![0u8; 41 * 512];
        let base = fs.cluster_offset(chain[0]);
        assert!(chain.windows(2).all(|w| w[1] == w[0] + 1));
        dev.read_at(base, &mut raw).unwrap();
        assert_eq!(&raw[..data.len()], &data[..]);
        assert!(
            raw[data.len()..].iter().all(|&b| b == 0),
            "slack not zeroed"
        );

        // A seek past EOF then write: the gap reads as zeros.
        {
            let mut h = fs
                .open_file_rw(&mut dev, Path::new("/g.bin"), OpenFlags::default(), None)
                .unwrap();
            h.seek(SeekFrom::Start(data.len() as u64 + 2000)).unwrap();
            h.write_all(b"tail").unwrap();
            h.sync().unwrap();
        }
        let got = read_all(&mut fs, &mut dev, "/g.bin");
        assert_eq!(got.len(), data.len() + 2004);
        assert_eq!(&got[..data.len()], &data[..]);
        assert!(got[data.len()..data.len() + 2000].iter().all(|&b| b == 0));
        assert_eq!(&got[data.len() + 2000..], b"tail");
    }

    /// A flush after a small change rewrites only the FAT sectors that
    /// changed (in every copy), not the whole table — and the copies stay
    /// identical.
    #[test]
    fn flush_writes_only_dirty_fat_sectors() {
        let (mem, _) = fresh_volume();
        let mut dev = IoCounter::new(mem);
        let mut fs = Fat32::open(&mut dev).unwrap();
        let fat_bytes = u64::from(fs.boot.fat_size) * u64::from(SECTOR);
        assert!(fat_bytes > 64 * 1024, "volume too small for the test");

        fs.add_file_from_reader(&mut dev, "/a.txt", &mut &b"abc"[..], 3, 0)
            .unwrap();
        dev.reset();
        fs.flush(&mut dev).unwrap();
        // Boot + backup boot + 2 FSInfo + one FAT sector per copy + the
        // root directory's cluster.
        assert!(
            dev.write_bytes <= 16 * 1024,
            "flush wrote {} bytes (FAT is {fat_bytes} per copy)",
            dev.write_bytes
        );

        let mut copies = Vec::new();
        for i in 0..u64::from(fs.boot.num_fats) {
            let off = (u64::from(fs.boot.reserved_sector_count) + i * u64::from(fs.boot.fat_size))
                * u64::from(SECTOR);
            let mut b = vec![0u8; fat_bytes as usize];
            dev.read_at(off, &mut b).unwrap();
            copies.push(b);
        }
        assert!(copies.len() >= 2);
        assert!(copies.windows(2).all(|w| w[0] == w[1]), "FAT copies differ");
        assert_eq!(copies[0], fs.fat().encode(), "FAT on disk != in memory");

        // FSInfo carries the right free count, kept incrementally.
        let mut fs2 = Fat32::open(&mut dev).unwrap();
        let mut fsinfo = [0u8; 512];
        dev.read_at(u64::from(fs2.boot.fs_info_sector) * 512, &mut fsinfo)
            .unwrap();
        let stored = u32::from_le_bytes(fsinfo[488..492].try_into().unwrap());
        let swept = (2..fs2.boot.cluster_count() + 2)
            .filter(|&c| fs2.fat().get(c) == table::FREE)
            .count() as u32;
        assert_eq!(stored, swept);
        assert_eq!(read_all(&mut fs2, &mut dev, "/a.txt"), b"abc");
    }

    /// Creating many files in one directory of an opened volume reads
    /// that directory (and its ancestors) once, not once per file — and
    /// the generated short names stay distinct.
    #[test]
    fn bulk_create_reads_each_directory_once() {
        let (mem, _) = fresh_volume();
        let mut dev = IoCounter::new(mem);
        let mut fs = Fat32::open(&mut dev).unwrap();
        fs.add_dir(&mut dev, "/d", 0).unwrap();
        fs.add_dir(&mut dev, "/d/e", 0).unwrap();
        fs.flush(&mut dev).unwrap();

        let mut fs = Fat32::open(&mut dev).unwrap();
        dev.reset();
        let n = 300;
        for i in 0..n {
            let p = alloc::format!("/d/e/a long file name number {i}.txt");
            fs.add_file_from_reader(&mut dev, &p, &mut &b"x"[..], 1, 0)
                .unwrap();
        }
        // Root, /d and /d/e: one read each (plus slack for FAT-free
        // metadata). The old path read /, /d and /d/e for every file.
        assert!(dev.reads <= 6, "{} device reads for {n} creates", dev.reads);
        fs.flush(&mut dev).unwrap();

        let mut fs = Fat32::open(&mut dev).unwrap();
        let listed = fs.list(&mut dev, Path::new("/d/e")).unwrap();
        assert_eq!(listed.len(), n);
        let mut shorts = BTreeSet::new();
        for i in 0..n {
            let p = alloc::format!("/d/e/a long file name number {i}.txt");
            assert!(shorts.insert(short_name_of(&mut fs, &mut dev, &p)));
            assert_eq!(read_all(&mut fs, &mut dev, &p), b"x");
        }
        // A duplicate is still refused, on disk and by its short name.
        assert!(
            fs.add_file_from_reader(
                &mut dev,
                "/d/e/A LONG FILE NAME NUMBER 7.TXT",
                &mut &b""[..],
                0,
                0
            )
            .is_err()
        );
    }

    /// Reading many files through the trait reads each ancestor
    /// directory once, then only the leaf's directory per file.
    #[test]
    fn trait_reads_walk_ancestors_from_the_index() {
        let (mut mem, mut fs) = fresh_volume();
        fs.add_dir(&mut mem, "/a", 0).unwrap();
        fs.add_dir(&mut mem, "/a/b", 0).unwrap();
        for i in 0..5 {
            let p = alloc::format!("/a/b/f{i}");
            fs.add_file_from_reader(&mut mem, &p, &mut &b"hi"[..], 2, 0)
                .unwrap();
        }
        fs.flush(&mut mem).unwrap();
        let mut dev = IoCounter::new(mem);
        let mut fs = Fat32::open(&mut dev).unwrap();
        dev.reset();
        for i in 0..5 {
            let p = alloc::format!("/a/b/f{i}");
            let attrs = fs.getattr(&mut dev, Path::new(&p)).unwrap();
            assert_eq!(attrs.size, 2);
        }
        // / and /a once each, then one read of /a/b (a single cluster)
        // per file. The un-indexed walk read all three for every file.
        assert!(dev.reads <= 2 + 5, "{} device reads", dev.reads);
        // Unknown and non-directory components still fail as before.
        assert!(fs.getattr(&mut dev, Path::new("/a/nope/f1")).is_err());
        assert!(fs.getattr(&mut dev, Path::new("/a/b/f1/x")).is_err());
        assert!(fs.list(&mut dev, Path::new("/a/b/f1")).is_err());
        assert_eq!(fs.list(&mut dev, Path::new("/A/B")).unwrap().len(), 5);
    }

    /// The name index follows removes: a removed directory's name (and
    /// its recycled cluster) can be created again and resolved.
    #[test]
    fn dir_index_follows_removes() {
        let (mut dev, mut fs) = fresh_volume();
        fs.add_dir(&mut dev, "/x", 0).unwrap();
        fs.add_file_from_reader(&mut dev, "/x/f", &mut &b"1"[..], 1, 0)
            .unwrap();
        fs.remove(&mut dev, "/x/f").unwrap();
        fs.remove(&mut dev, "/x").unwrap();
        assert!(
            fs.add_file_from_reader(&mut dev, "/x/f", &mut &b"2"[..], 1, 0)
                .is_err()
        );
        fs.add_dir(&mut dev, "/y", 0).unwrap();
        fs.add_dir(&mut dev, "/x", 0).unwrap();
        fs.add_file_from_reader(&mut dev, "/x/f", &mut &b"3"[..], 1, 0)
            .unwrap();
        fs.add_file_from_reader(&mut dev, "/y/g", &mut &b"4"[..], 1, 0)
            .unwrap();
        fs.flush(&mut dev).unwrap();
        let mut fs = Fat32::open(&mut dev).unwrap();
        assert_eq!(read_all(&mut fs, &mut dev, "/x/f"), b"3");
        assert_eq!(read_all(&mut fs, &mut dev, "/y/g"), b"4");
        assert_eq!(fs.list(&mut dev, Path::new("/")).unwrap().len(), 2);
    }
}
