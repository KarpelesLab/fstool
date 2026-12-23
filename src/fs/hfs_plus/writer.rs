//! HFS+ writer — TN1150 "Volume Initialization" + "Catalog File".
//!
//! This module turns the read-only HFS+ implementation into a one-shot
//! filesystem builder. Layout follows TN1150 with these v1 choices:
//!
//! * `nodeSize = 8192` for all B-trees (the HFS+ default).
//! * Single contiguous extent for every special file: allocation bitmap,
//!   extents-overflow, catalog, attributes (empty unless
//!   reserved via `FormatOpts::attributes_nodes`), startup (empty).
//! * Plain HFS+ (signature `"H+"`, version 4), or case-sensitive HFSX
//!   (`"HX"`, version 5, binary key compare) with
//!   `FormatOpts::case_sensitive`; existing HFSX volumes are rewritten
//!   in place when re-opened.
//! * No iCloud/Spotlight/HFS+ private data directories — these only
//!   appear on volumes with hard links.
//!
//! ## On-disk layout we emit (in allocation-block order)
//!
//! ```text
//! block 0                : volume header (1 KiB pad + 512 B header)
//! block 1..              : allocation bitmap (size depends on volume)
//!     ..N                : extents-overflow B-tree (one node = 8 KiB)
//!     ..M                : catalog B-tree
//!     ..                 : user data (allocated bump-style during build)
//!     last 1 block       : alternate volume header (last 1 KiB of last block)
//! ```
//!
//! All special-file fork data is kept as one contiguous extent so the
//! reader's `ForkReader::from_inline` works without consulting the
//! extents-overflow tree.

use std::collections::BTreeMap;
use std::io::Read;

use crate::Result;
use crate::block::BlockDevice;

use super::btree::{
    BTreeHeader, ForkReader, HEADER_REC_SIZE, KIND_HEADER, KIND_INDEX, KIND_LEAF,
    NODE_DESCRIPTOR_SIZE, NodeDescriptor, NodeReadahead, record_bytes, record_offsets,
};
use super::catalog::{
    CatalogKey, REC_FILE, REC_FILE_THREAD, REC_FOLDER, REC_FOLDER_THREAD, ROOT_FOLDER_ID,
    ROOT_PARENT_ID, UniStr, compare_unistr,
};
use super::extents::{
    EXTENT_KEY_PAYLOAD_LEN, EXTENT_RECORD_SIZE, ExtentKey, FORK_DATA, FORK_RESOURCE,
    decode_extent_record,
};
use super::volume_header::{
    ExtentDescriptor, FORK_DATA_SIZE, FORK_EXTENT_COUNT, ForkData, SIG_HFS_PLUS,
    VOLUME_HEADER_OFFSET, VolumeHeader,
};

/// Default B-tree node size for fresh volumes (8 KiB, matching mkfs.hfsplus).
pub const DEFAULT_NODE_SIZE: u32 = 8192;

/// Default allocation block size for fresh volumes (4 KiB).
pub const DEFAULT_BLOCK_SIZE: u32 = 4096;

/// Volume attribute set on a cleanly unmounted volume.
pub const VOL_ATTR_UNMOUNTED: u32 = 1 << 8;

/// `kHFSVolumeJournaledMask` per TN1150: set in
/// `HFSPlusVolumeHeader.attributes` when the volume carries a journal.
pub const VOL_ATTR_JOURNALED: u32 = 1 << 13;

/// `JournalInfoBlock.flags`: journal lives inside the filesystem (the
/// volume's own journal-buffer reserved blocks rather than an external
/// device). TN1150 names this `kJIJournalInFSMask` (`0x1`, what macOS
/// writes; `0x2` is `kJIJournalOnOtherDeviceMask`).
pub const JI_JOURNAL_IN_FS: u32 = 0x0000_0001;

/// Journal-header magic number, ASCII `"JNLx"` in big-endian word order.
pub const JOURNAL_HEADER_MAGIC: u32 = 0x4a4e_4c78;

/// Journal-header endian marker. Apple writes `0x12345678` natively
/// (host byte order on the writing machine); we write it big-endian
/// because every other multi-byte field in an HFS+ volume header is
/// big-endian, so a kernel comparing the on-disk value to its native
/// representation will detect endian mismatch the same way it does for
/// the rest of the volume.
pub const JOURNAL_HEADER_ENDIAN: u32 = 0x1234_5678;

/// Default size of the in-volume journal buffer when `FormatOpts::journaled`
/// is set, expressed in allocation blocks. macOS picks 8 MiB by default;
/// we ship a stub journal sized at 16 blocks (64 KiB at 4 KiB block_size),
/// which is enough room to hold a credible empty journal header and to
/// satisfy a kernel that mounts the volume read-only.
pub const DEFAULT_JOURNAL_BUFFER_BLOCKS: u32 = 16;

/// File-type modes used on disk (`HFSPlusBSDInfo.fileMode`). The full
/// set (S_IFCHR / S_IFBLK / S_IFIFO / S_IFSOCK for `create_device`)
/// lives in [`super::catalog::mode`] — public callers compose modes
/// from there.
mod m {
    pub const S_IFDIR: u16 = 0o040000;
    pub const S_IFREG: u16 = 0o100000;
}

/// Options for [`super::HfsPlus::format`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FormatOpts {
    /// Allocation block size in bytes (must be a power of two ≥ 512).
    pub block_size: u32,
    /// B-tree node size in bytes (must be a power of two ≥ 512).
    pub node_size: u32,
    /// Number of allocation blocks reserved for the extents-overflow
    /// B-tree. v1 ships an empty single-node tree; one node is enough.
    pub extents_nodes: u32,
    /// Initial number of allocation blocks reserved for the catalog
    /// B-tree. The catalog grows in place — if your build outgrows this
    /// allotment, [`super::HfsPlus::flush`] returns an error. Sized
    /// generously (32 nodes by default).
    pub catalog_nodes: u32,
    /// UTF-8 volume name. Stored on the root folder's thread record.
    pub volume_name: String,
    /// Seconds since 1904-01-01 (UTC) stamped as the createDate /
    /// modifyDate of the volume, the root folder and every entry created
    /// afterwards (see [`super::hfs_date_from_unix`]).
    ///
    /// The default is `0` (1904-01-01) on purpose: it keeps images
    /// byte-for-byte reproducible, and nothing in a build reads the wall
    /// clock. Callers that want "now" (a volume dated 1904 looks odd in
    /// the Finder, and a Finder alias records the volume's creation date)
    /// set it explicitly — from `SOURCE_DATE_EPOCH` or the system clock.
    /// Per-entry dates can be changed later with
    /// [`super::HfsPlus::set_create_date`].
    pub create_date: u32,
    /// Emit a journal stub: reserve a journal-info block + journal
    /// buffer, set the `kHFSVolumeJournaledMask` bit, and lay down a
    /// clean (transaction-count-zero) journal header. The kernel will
    /// see a journaled volume with no replay work to do. Default false.
    pub journaled: bool,
    /// Nodes to reserve up front for the attributes (extended-attribute)
    /// B-tree, laid out next to the catalog. `0` (the default) creates
    /// the attributes file lazily, at the first [`super::HfsPlus::flush`]
    /// that has an xattr to store, from whatever space is free then.
    /// Reserving it at format time keeps the tree contiguous with the
    /// other metadata and makes its cost part of the format-time budget
    /// (see [`super::size_plan::HfsPlusSizePlan`]). Nodes are
    /// `max(node_size, 4096)` bytes.
    pub attributes_nodes: u32,
    /// Format HFSX (signature `HX`, version 5) with a case-sensitive
    /// catalog (`keyCompareType` 0xBC, `kHFSBinaryCompare`): names are
    /// compared as raw UTF-16 code units after HFS+ normalisation, so
    /// `README` and `readme` coexist (names that normalise to the same
    /// form still collide). Default `false`: plain, case-insensitive
    /// HFS+. Option key `case_sensitive` (alias `hfsx`).
    pub case_sensitive: bool,
}

impl Default for FormatOpts {
    fn default() -> Self {
        Self {
            block_size: DEFAULT_BLOCK_SIZE,
            node_size: DEFAULT_NODE_SIZE,
            // 4 = 1 header + 3 leaves' worth of headroom; enough for
            // ~300 overflow records before the tree fills, while still
            // tiny on disk (32 KiB at default node_size). Volumes
            // without any fragmented files leave most of this empty.
            extents_nodes: 4,
            catalog_nodes: 32,
            volume_name: "Untitled".into(),
            create_date: 0,
            journaled: false,
            attributes_nodes: 0,
            case_sensitive: false,
        }
    }
}

/// Node size used for a freshly created attributes B-tree: the volume's
/// node size, but never below 4 KiB (xnu needs two maximal 268-byte keys
/// plus records per node).
pub(crate) fn attr_node_size_for(node_size: u32) -> u32 {
    node_size.max(4096)
}

impl FormatOpts {
    /// Apply a generic option-bag (CLI `-O key=val` / TOML
    /// `[filesystem.options]`) on top of these opts. Unknown keys are
    /// left in the map for the caller to flag.
    pub fn apply_options(&mut self, map: &mut crate::format_opts::OptionMap) -> crate::Result<()> {
        if let Some(sz) = map.take_size("block_size")? {
            self.block_size = sz as u32;
        }
        if let Some(sz) = map.take_size("node_size")? {
            self.node_size = sz as u32;
        }
        if let Some(n) = map.take_u32("extents_nodes")? {
            self.extents_nodes = n;
        }
        if let Some(n) = map.take_u32("catalog_nodes")? {
            self.catalog_nodes = n;
        }
        if let Some(s) = map.take_str("volume_name") {
            self.volume_name = s;
        }
        // Accept "volume_label" as a synonym for "volume_name" so the
        // same CLI key works across filesystems.
        if let Some(s) = map.take_str("volume_label") {
            self.volume_name = s;
        }
        if let Some(t) = map.take_u32("create_date")? {
            self.create_date = t;
        }
        if let Some(b) = map.take_bool("journaled")? {
            self.journaled = b;
        }
        if let Some(n) = map.take_u32("attributes_nodes")? {
            self.attributes_nodes = n;
        }
        if let Some(b) = map.take_bool("case_sensitive")? {
            self.case_sensitive = b;
        }
        if let Some(b) = map.take_bool("hfsx")? {
            self.case_sensitive = b;
        }
        Ok(())
    }
}

/// A catalog key in the form we keep in memory while building. We
/// store the raw `UniStr` plus the case-folded form so the BTreeMap
/// ordering matches the HFS+ ordering rules exactly. Always built in
/// case-insensitive mode (plain HFS+).
#[derive(Debug, Clone, Eq)]
pub(crate) struct OwnedKey {
    pub parent_id: u32,
    pub name: UniStr,
}

impl OwnedKey {
    pub(crate) fn thread(cnid: u32) -> Self {
        Self {
            parent_id: cnid,
            name: UniStr::default(),
        }
    }
}

impl PartialEq for OwnedKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl PartialOrd for OwnedKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// A stable total order for keys, used where a deterministic sort is
/// wanted without reference to a particular volume. It is **not** the
/// catalog's on-disk order — that depends on the volume's
/// `keyCompareType` and lives in [`CatalogMap`], which is what the
/// record map is keyed by.
impl Ord for OwnedKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match self.parent_id.cmp(&other.parent_id) {
            std::cmp::Ordering::Equal => self.name.code_units.cmp(&other.name.code_units),
            o => o,
        }
    }
}

/// Catalog records held in on-disk B-tree key order.
///
/// The order depends on the volume: plain HFS+ folds case per TN1150,
/// while HFSX with `keyCompareType` 0xBC compares code units
/// verbatim. That flag can't live on [`OwnedKey`] without threading it
/// through every construction site, and it can't be hardcoded either —
/// a case-insensitive `Ord` on a case-sensitive volume makes
/// "README" and "readme" the *same* map entry, so the second one
/// silently replaces the first and the file disappears. So the map
/// owns the flag and derives each entry's sort key from it.
pub(crate) struct CatalogMap {
    case_sensitive: bool,
    map: BTreeMap<(u32, Vec<u16>), (OwnedKey, Vec<u8>)>,
}

impl CatalogMap {
    pub(crate) fn new(case_sensitive: bool) -> Self {
        Self {
            case_sensitive,
            map: BTreeMap::new(),
        }
    }

    fn sort_key(&self, key: &OwnedKey) -> (u32, Vec<u16>) {
        (
            key.parent_id,
            super::catalog::sort_units(&key.name, self.case_sensitive),
        )
    }

    pub(crate) fn insert(&mut self, key: OwnedKey, body: Vec<u8>) -> Option<Vec<u8>> {
        let sk = self.sort_key(&key);
        self.map.insert(sk, (key, body)).map(|(_, b)| b)
    }

    pub(crate) fn get(&self, key: &OwnedKey) -> Option<&Vec<u8>> {
        self.map.get(&self.sort_key(key)).map(|(_, b)| b)
    }

    pub(crate) fn get_mut(&mut self, key: &OwnedKey) -> Option<&mut Vec<u8>> {
        let sk = self.sort_key(key);
        self.map.get_mut(&sk).map(|(_, b)| b)
    }

    pub(crate) fn contains_key(&self, key: &OwnedKey) -> bool {
        self.map.contains_key(&self.sort_key(key))
    }

    pub(crate) fn remove(&mut self, key: &OwnedKey) -> Option<Vec<u8>> {
        let sk = self.sort_key(key);
        self.map.remove(&sk).map(|(_, b)| b)
    }

    /// Entries in B-tree key order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&OwnedKey, &Vec<u8>)> {
        self.map.values().map(|(k, b)| (k, b))
    }

    /// Mutable entries in B-tree key order. The key is read-only —
    /// changing a name would invalidate the sort key it's filed under.
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&OwnedKey, &mut Vec<u8>)> {
        self.map.values_mut().map(|(k, b)| (&*k, b))
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.map.values().map(|(_, b)| b)
    }
}

/// In-memory writable state attached to an [`super::HfsPlus`] for builds.
///
/// During the build phase the on-disk image is incomplete: bitmaps,
/// catalog nodes and the volume header are only written by [`flush`].
/// Regular-file data, however, *is* streamed straight to disk as
/// `create_file` runs — that's how we keep memory bounded.
pub struct Writer {
    pub(crate) block_size: u32,
    pub(crate) node_size: u32,
    pub(crate) total_blocks: u32,
    pub(crate) volume_name: String,
    pub(crate) create_date: u32,
    /// Next CNID to hand out for new files / folders.
    pub(crate) next_cnid: u32,
    /// In-memory allocation bitmap. `bits[i]` set => block `i` is in use.
    /// The bitmap itself lives in the allocation file's extents on disk.
    pub(crate) bitmap: Vec<u8>,
    /// Bump-pointer cursor for the allocator. We use first-fit only after
    /// `remove` has freed blocks; otherwise the cursor advances monotonically.
    pub(crate) next_alloc: u32,
    pub(crate) free_blocks: u32,

    /// Catalog records, keyed in HFS+ catalog-order. Values are the
    /// encoded record bytes (without the leading key — we re-encode the
    /// key from the BTreeMap key on flush).
    pub(crate) catalog: CatalogMap,
    /// Volume key ordering: `false` = plain HFS+ case folding
    /// (`keyCompareType` 0xCF), `true` = HFSX binary compare (0xBC).
    /// Read off the volume at `open_writable`; `format` takes it from
    /// [`FormatOpts::case_sensitive`].
    pub(crate) case_sensitive: bool,
    /// Volume signature is `HX` (HFSX). Independent of
    /// `case_sensitive` — an HFSX volume may still fold case — and it
    /// is HFSX, not case sensitivity, that makes
    /// `kHFSHasFolderCountMask` mandatory on folder records.
    pub(crate) hfsx: bool,

    /// Extents-overflow records keyed by `(fork_type, file_id, start_block)`.
    /// Each value is a fixed-size group of up to eight `(start, count)`
    /// runs (zero-count terminated). Populated whenever a fork's run
    /// list outgrows the eight inline extents kept in the catalog.
    pub(crate) overflow_extents: BTreeMap<(u8, u32, u32), [ExtentDescriptor; FORK_EXTENT_COUNT]>,

    /// Fork data for the five special files. The extents we record here
    /// are immutable for the lifetime of the build (we size up front and
    /// don't grow them) so a fork that runs out of space is a hard error.
    pub(crate) allocation_file: ForkData,
    pub(crate) extents_file: ForkData,
    pub(crate) catalog_file: ForkData,
    pub(crate) attributes_file: ForkData,
    pub(crate) startup_file: ForkData,

    /// CNID of the `\0\0\0\0HFS+ Private Data` directory, created lazily
    /// on the first `create_hardlink` call. `None` on volumes that
    /// have never seen a hard link.
    pub(crate) private_dir_cnid: Option<u32>,

    /// Journal-info block (allocation-block number) and journal-buffer
    /// start + length (also in allocation blocks), set on a journaled
    /// format. Both are zero on an unjournaled volume.
    pub(crate) journal_info_block: u32,
    pub(crate) journal_buffer_start: u32,
    pub(crate) journal_buffer_blocks: u32,

    /// True once [`flush`] has been called successfully.
    pub(crate) flushed: bool,

    /// Extended-attribute records, keyed in attributes-B-tree order:
    /// `(fileID, name code units, startBlock)` compared as plain integers
    /// / code units — exactly xnu's `hfs_attrkeycompare`. Values are the
    /// encoded record bodies (`HFSPlusAttrData`, `HFSPlusAttrForkData` or
    /// `HFSPlusAttrExtents`), kept verbatim for records read off disk.
    pub(crate) attrs: BTreeMap<AttrMapKey, Vec<u8>>,
    /// Node size of the attributes B-tree (taken from the on-disk header
    /// on re-open; at least 4 KiB on a fresh volume so two maximal
    /// records fit a node).
    pub(crate) attr_node_size: u32,
    /// `HFSPlusVolumeHeader.createDate`. Kept apart from
    /// [`Self::create_date`] (the stamp given to new entries) so a
    /// re-opened volume keeps its header date — which macOS writes in
    /// *local* time, unlike every catalog date.
    pub(crate) volume_create_date: u32,
    /// `HFSPlusVolumeHeader.finderInfo` (32 bytes at offset 0x50):
    /// blessed folders, the folder to open on mount, the 64-bit volume
    /// identifier. Zero on a fresh volume, read back verbatim on re-open.
    pub(crate) volume_finder_info: [u8; 32],
}

/// Key of [`Writer::attrs`]: `(fileID, attribute name as UTF-16, startBlock)`.
pub(crate) type AttrMapKey = (u32, Vec<u16>, u32);

impl Writer {
    /// Map a canonical path component under `parent_id` to the catalog
    /// name it refers to. The HFS+-normalised form (see
    /// [`super::unicode`]) wins — it is what a new entry is created as
    /// and what macOS itself looks up — but a name stored un-normalised
    /// by some other writer is still found verbatim.
    pub(crate) fn resolve_component(&self, parent_id: u32, component: &str) -> Result<UniStr> {
        let normalized = super::unicode::component_to_unistr(component);
        if let Ok(n) = &normalized
            && self.lookup(parent_id, n).is_some()
        {
            return normalized;
        }
        let raw = UniStr::from_path_component(component);
        if self.lookup(parent_id, &raw).is_some() {
            return Ok(raw);
        }
        normalized
    }

    /// Whether `cnid` is currently a directory in the in-memory catalog.
    pub(crate) fn is_dir(&self, cnid: u32) -> bool {
        let key = OwnedKey::thread(cnid);
        let Some(body) = self.catalog.get(&key) else {
            return false;
        };
        body.len() >= 2 && i16::from_be_bytes([body[0], body[1]]) == REC_FOLDER_THREAD
    }

    /// Return the CNID of the child named `name` under `parent_id`, if any.
    pub(crate) fn lookup(&self, parent_id: u32, name: &UniStr) -> Option<(OwnedKey, u32, i16)> {
        let key = OwnedKey {
            parent_id,
            name: name.clone(),
        };
        let body = self.catalog.get(&key)?;
        if body.len() < 12 {
            return None;
        }
        let rec_type = i16::from_be_bytes([body[0], body[1]]);
        let cnid = match rec_type {
            REC_FOLDER => u32::from_be_bytes(body[8..12].try_into().unwrap()),
            REC_FILE => u32::from_be_bytes(body[8..12].try_into().unwrap()),
            _ => return None,
        };
        Some((key, cnid, rec_type))
    }

    /// Increment the valence (child count) of `parent_id` by `delta`,
    /// in-place inside the encoded folder record. Silently does nothing
    /// if the parent isn't a folder record (used for root, where the
    /// folder record is keyed under `(ROOT_PARENT_ID, volume_name)`).
    pub(crate) fn bump_valence(&mut self, parent_id: u32, delta: i32) -> Result<()> {
        // We need the (parent_parent, parent_name) of `parent_id`, which
        // is what its thread record stores.
        let thread_key = OwnedKey::thread(parent_id);
        let Some(thread_body) = self.catalog.get(&thread_key) else {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+ writer: no thread record for parent CNID {parent_id}"
            )));
        };
        if thread_body.len() < 8 {
            return Err(crate::Error::InvalidImage(
                "hfs+ writer: short thread record".into(),
            ));
        }
        let pp = u32::from_be_bytes(thread_body[4..8].try_into().unwrap());
        let (pname, _) = UniStr::decode(&thread_body[8..])?;
        let folder_key = OwnedKey {
            parent_id: pp,
            name: pname,
        };
        let body = self.catalog.get_mut(&folder_key).ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "hfs+ writer: no folder record for CNID {parent_id}"
            ))
        })?;
        if body.len() < 8 || i16::from_be_bytes([body[0], body[1]]) != REC_FOLDER {
            return Err(crate::Error::InvalidImage(
                "hfs+ writer: parent CNID does not name a folder record".into(),
            ));
        }
        let cur = i64::from(u32::from_be_bytes(body[4..8].try_into().unwrap()));
        let new = (cur + i64::from(delta)).max(0) as u32;
        body[4..8].copy_from_slice(&new.to_be_bytes());
        Ok(())
    }

    /// Allocate `n` contiguous blocks. Bump-pointer first; on failure
    /// scans the bitmap for the first free run of `n` blocks. Returns
    /// the start block index.
    pub(crate) fn allocate(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Err(crate::Error::InvalidArgument(
                "hfs+ writer: zero-block allocation".into(),
            ));
        }
        if self.free_blocks < n {
            return Err(crate::Error::Unsupported(format!(
                "hfs+ writer: out of space ({} free, need {n})",
                self.free_blocks
            )));
        }
        // Try the bump cursor first — common path during build.
        if self.next_alloc + n <= self.total_blocks && self.range_is_free(self.next_alloc, n) {
            let start = self.next_alloc;
            self.set_used(start, n);
            self.next_alloc = start + n;
            self.free_blocks -= n;
            return Ok(start);
        }
        // Fallback: first-fit scan.
        let start = self.first_fit(n).ok_or_else(|| {
            crate::Error::Unsupported(format!(
                "hfs+ writer: fragmented; no run of {n} blocks available"
            ))
        })?;
        self.set_used(start, n);
        if start + n > self.next_alloc {
            self.next_alloc = start + n;
        }
        self.free_blocks -= n;
        Ok(start)
    }

    /// Allocate up to `max` contiguous free blocks (at least 1, exactly
    /// the size of the largest free run discoverable from the bump
    /// cursor / first-fit scan, capped at `max`). Used by the streaming
    /// file writer so it can lay user data down across multiple runs
    /// when no single run is big enough.
    pub(crate) fn allocate_largest_run(&mut self, max: u32) -> Result<ExtentDescriptor> {
        if max == 0 {
            return Err(crate::Error::InvalidArgument(
                "hfs+ writer: zero-block allocation".into(),
            ));
        }
        if self.free_blocks == 0 {
            return Err(crate::Error::Unsupported(
                "hfs+ writer: out of space (0 free blocks)".into(),
            ));
        }
        // Fast path: take a run starting at the bump cursor. On a fresh
        // sequential build everything below `next_alloc` is already used,
        // so scanning the whole bitmap from bit 0 every call is O(n²) over
        // a large build. Extend from the cursor while free, up to `max`.
        if self.next_alloc < self.total_blocks && self.range_is_free(self.next_alloc, 1) {
            let limit = u64::from(self.next_alloc) + u64::from(max);
            let limit = limit.min(u64::from(self.total_blocks)) as u32;
            let len = find_bit(&self.bitmap, self.next_alloc, limit, true) - self.next_alloc;
            let s = self.next_alloc;
            self.set_used(s, len);
            self.next_alloc = s + len;
            self.free_blocks -= len;
            return Ok(ExtentDescriptor {
                start_block: s,
                block_count: len,
            });
        }
        // Fallback: largest free run from the start of the bitmap (handles
        // the fragmented case where the cursor region is exhausted).
        //
        // Runs closed by a used bit compete on length (first longest wins);
        // the first run reaching `max` is taken at once; a run still open
        // at the end of the volume is only used when nothing else was
        // found. Scans skip whole bytes at a time.
        let total = self.total_blocks;
        let mut best: Option<(u32, u32)> = None;
        let mut run_start: u32 = 0;
        let mut run_len: u32 = 0;
        let mut bit = 0u32;
        while bit < total {
            let s = find_bit(&self.bitmap, bit, total, false);
            if s >= total {
                break;
            }
            let limit = (u64::from(s) + u64::from(max)).min(u64::from(total)) as u32;
            let e = find_bit(&self.bitmap, s, limit, true);
            let len = e - s;
            if len >= max {
                best = Some((s, max));
                break;
            }
            if e >= total {
                // Open run at the end of the volume.
                run_start = s;
                run_len = len;
                break;
            }
            if best.is_none_or(|(_, blen)| blen < len) {
                best = Some((s, len));
            }
            bit = e;
        }
        if let Some((s, l)) = best {
            let take = l.min(max);
            self.set_used(s, take);
            if s + take > self.next_alloc {
                self.next_alloc = s + take;
            }
            self.free_blocks -= take;
            return Ok(ExtentDescriptor {
                start_block: s,
                block_count: take,
            });
        }
        // Tail of the scan: a free run still in progress.
        if run_len > 0 {
            let take = run_len.min(max);
            self.set_used(run_start, take);
            if run_start + take > self.next_alloc {
                self.next_alloc = run_start + take;
            }
            self.free_blocks -= take;
            return Ok(ExtentDescriptor {
                start_block: run_start,
                block_count: take,
            });
        }
        Err(crate::Error::Unsupported(
            "hfs+ writer: fragmented bitmap reports free blocks but no run found".into(),
        ))
    }

    /// Mark the `n` blocks at `start` used on behalf of a caller that
    /// placed data there itself (see
    /// [`super::HfsPlus::create_file_placed`]). Refuses a range that runs
    /// past the volume or overlaps a block already in use — the special
    /// files, the alternate volume header, or another claimed range — so
    /// two owners can never share a block.
    pub(crate) fn claim_range(&mut self, start: u32, n: u32) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        let end = start.checked_add(n).filter(|&e| e <= self.total_blocks);
        if end.is_none() {
            return Err(crate::Error::OutOfBounds {
                offset: u64::from(start) * u64::from(self.block_size),
                len: u64::from(n) * u64::from(self.block_size),
                size: u64::from(self.total_blocks) * u64::from(self.block_size),
            });
        }
        if !self.range_is_free(start, n) {
            return Err(crate::Error::InvalidArgument(format!(
                "hfs+ writer: blocks {start}..{} overlap blocks already in use",
                start + n
            )));
        }
        self.set_used(start, n);
        self.free_blocks -= n;
        Ok(())
    }

    /// Free `n` blocks starting at `start`. Clears the corresponding
    /// bitmap bits and grows `free_blocks` accordingly.
    pub(crate) fn free(&mut self, start: u32, n: u32) {
        let mut bit = u64::from(start);
        let end = bit + u64::from(n);
        while bit < end {
            let by = (bit / 8) as usize;
            let Some(byte) = self.bitmap.get_mut(by) else {
                break;
            };
            if bit % 8 == 0 && end - bit >= 8 {
                // Whole byte: clear it and credit every bit that was set.
                self.free_blocks += byte.count_ones();
                *byte = 0;
                bit += 8;
                continue;
            }
            let mask = 0x80u8 >> (bit & 7);
            if *byte & mask != 0 {
                *byte &= !mask;
                self.free_blocks += 1;
            }
            bit += 1;
        }
        // Allow the next bump alloc to consider freshly freed blocks
        // by rewinding when appropriate.
        if start < self.next_alloc {
            self.next_alloc = start;
        }
    }

    fn range_is_free(&self, start: u32, n: u32) -> bool {
        let Some(end) = start.checked_add(n) else {
            return false;
        };
        find_bit(&self.bitmap, start, end, true) == end
    }

    fn set_used(&mut self, start: u32, n: u32) {
        let mut bit = u64::from(start);
        let end = bit + u64::from(n);
        while bit < end {
            let by = (bit / 8) as usize;
            if bit % 8 == 0 && end - bit >= 8 {
                self.bitmap[by] = 0xFF;
                bit += 8;
                continue;
            }
            self.bitmap[by] |= 0x80u8 >> (bit & 7);
            bit += 1;
        }
    }

    /// Start of the first run of `n` free blocks, scanning from block 0.
    fn first_fit(&self, n: u32) -> Option<u32> {
        if n == 0 {
            return None;
        }
        let total = self.total_blocks;
        let mut bit = 0u32;
        while bit < total {
            let s = find_bit(&self.bitmap, bit, total, false);
            if s >= total {
                return None;
            }
            let limit = (u64::from(s) + u64::from(n)).min(u64::from(total)) as u32;
            let e = find_bit(&self.bitmap, s, limit, true);
            if e - s >= n {
                return Some(s);
            }
            bit = e;
        }
        None
    }
}

/// First block in `[from, end)` whose allocation bit equals `used`
/// (`true` = allocated), or `end` if there is none. Bits past the end of
/// `bitmap` read as allocated. The bitmap is MSB-first within each byte
/// (TN1150); whole bytes that cannot match are skipped in one step.
fn find_bit(bitmap: &[u8], from: u32, end: u32, used: bool) -> u32 {
    let mut bit = u64::from(from);
    let end64 = u64::from(end);
    while bit < end64 {
        let by = (bit / 8) as usize;
        let Some(&byte) = bitmap.get(by) else {
            // Past the bitmap: everything reads as allocated.
            return if used { bit as u32 } else { end };
        };
        // Bits set in `m` are the ones that match what we look for.
        let m = if used { byte } else { !byte };
        let masked = m & (0xFFu8 >> (bit & 7));
        if masked == 0 {
            bit = (bit | 7) + 1;
            continue;
        }
        let found = (bit & !7) + u64::from(masked.leading_zeros());
        return found.min(end64) as u32;
    }
    end
}

// ----------------------------------------------------------------------
// Encoding helpers
// ----------------------------------------------------------------------

/// Encode an HFSUniStr255 (u16 length + UTF-16 BE code units).
fn encode_unistr(s: &UniStr, out: &mut Vec<u8>) {
    let n = s.code_units.len().min(255) as u16;
    out.extend_from_slice(&n.to_be_bytes());
    for &cu in s.code_units.iter().take(255) {
        out.extend_from_slice(&cu.to_be_bytes());
    }
}

/// Encode a catalog key. Returns the encoded bytes (padded to even length).
pub(crate) fn encode_catalog_key(parent_id: u32, name: &UniStr) -> Vec<u8> {
    // key_length covers parentID (4) + HFSUniStr255 (2 + 2*N).
    let n = name.code_units.len().min(255);
    let key_length = (4 + 2 + 2 * n) as u16;
    let mut out = Vec::with_capacity(2 + key_length as usize + 1);
    out.extend_from_slice(&key_length.to_be_bytes());
    out.extend_from_slice(&parent_id.to_be_bytes());
    encode_unistr(name, &mut out);
    if out.len() % 2 != 0 {
        out.push(0);
    }
    out
}

/// Encode an extents-overflow key. Always 12 bytes (already even).
fn encode_extent_key(fork_type: u8, file_id: u32, start_block: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + EXTENT_KEY_PAYLOAD_LEN);
    out.extend_from_slice(&(EXTENT_KEY_PAYLOAD_LEN as u16).to_be_bytes());
    out.push(fork_type);
    out.push(0);
    out.extend_from_slice(&file_id.to_be_bytes());
    out.extend_from_slice(&start_block.to_be_bytes());
    out
}

/// Encode an HFSPlusBSDInfo (16 bytes).
fn encode_bsd(out: &mut Vec<u8>, file_mode: u16, uid: u32, gid: u32, special: u32) {
    out.extend_from_slice(&uid.to_be_bytes());
    out.extend_from_slice(&gid.to_be_bytes());
    out.push(0); // admin_flags
    out.push(0); // owner_flags
    out.extend_from_slice(&file_mode.to_be_bytes());
    out.extend_from_slice(&special.to_be_bytes());
}

/// Encode an HFSPlusForkData (80 bytes) by hand-rolling — `ForkData` in
/// the read code is `Copy` but lacks `encode`.
fn encode_fork(fork: &ForkData, out: &mut Vec<u8>) {
    out.extend_from_slice(&fork.logical_size.to_be_bytes());
    out.extend_from_slice(&fork.clump_size.to_be_bytes());
    out.extend_from_slice(&fork.total_blocks.to_be_bytes());
    for ext in &fork.extents {
        out.extend_from_slice(&ext.start_block.to_be_bytes());
        out.extend_from_slice(&ext.block_count.to_be_bytes());
    }
}

/// Encode a `HFSPlusCatalogFolder` record body (88 bytes).
/// Append the five 4-byte HFS+ catalog dates (createDate, contentModDate,
/// attributeModDate, accessDate, backupDate). `mod_date` (HFS+ epoch
/// seconds) drives the three mod/access dates when non-zero; `0` falls back
/// to `create_date`, preserving the reproducible all-`create_date` output
/// for records with no per-entry timestamp.
fn push_catalog_dates(out: &mut Vec<u8>, create_date: u32, mod_date: u32) {
    let modd = if mod_date != 0 { mod_date } else { create_date };
    out.extend_from_slice(&create_date.to_be_bytes()); // createDate
    out.extend_from_slice(&modd.to_be_bytes()); // contentModDate
    out.extend_from_slice(&modd.to_be_bytes()); // attributeModDate
    out.extend_from_slice(&modd.to_be_bytes()); // accessDate
    out.extend_from_slice(&create_date.to_be_bytes()); // backupDate
}

pub(crate) fn encode_folder_body(
    folder_id: u32,
    valence: u32,
    file_mode: u16,
    uid: u32,
    gid: u32,
    create_date: u32,
    mod_date: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(88);
    out.extend_from_slice(&REC_FOLDER.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // flags
    out.extend_from_slice(&valence.to_be_bytes()); // valence
    out.extend_from_slice(&folder_id.to_be_bytes()); // folderID
    push_catalog_dates(&mut out, create_date, mod_date);
    // BSDInfo (16 bytes)
    encode_bsd(&mut out, file_mode, uid, gid, 0);
    // FolderInfo (16 bytes) — leave as zero
    out.extend_from_slice(&[0u8; 16]);
    // ExtendedFolderInfo (16 bytes) — leave as zero
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&0u32.to_be_bytes()); // textEncoding
    out.extend_from_slice(&0u32.to_be_bytes()); // reserved
    debug_assert_eq!(out.len(), 88);
    out
}

/// Encode an `HFSPlusCatalogFile` record body (248 bytes). `special`
/// goes into the last 4 bytes of the `HFSPlusBSDInfo` struct — used
/// for the device-number `rdev` on char/block nodes, the link count
/// on the iNode side of a hard-link, and the link-inode CNID on the
/// hlnk side. Pass `0` for regular files and symlinks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_file_body(
    file_id: u32,
    file_mode: u16,
    uid: u32,
    gid: u32,
    create_date: u32,
    mod_date: u32,
    file_type: [u8; 4],
    creator: [u8; 4],
    data_fork: &ForkData,
    special: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(248);
    out.extend_from_slice(&REC_FILE.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // flags
    out.extend_from_slice(&0u32.to_be_bytes()); // reserved1
    out.extend_from_slice(&file_id.to_be_bytes());
    push_catalog_dates(&mut out, create_date, mod_date);
    encode_bsd(&mut out, file_mode, uid, gid, special);
    // FileInfo (16 bytes): fileType, creator, then 8 reserved bytes.
    out.extend_from_slice(&file_type);
    out.extend_from_slice(&creator);
    out.extend_from_slice(&[0u8; 8]);
    // ExtendedFileInfo (16 bytes) — leave as zero
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&0u32.to_be_bytes()); // textEncoding
    out.extend_from_slice(&0u32.to_be_bytes()); // reserved2
    encode_fork(data_fork, &mut out);
    // Resource fork: empty.
    encode_fork(&ForkData::default(), &mut out);
    debug_assert_eq!(out.len(), 248);
    out
}

/// Encode a thread record body. `record_type` should be `REC_FOLDER_THREAD`
/// or `REC_FILE_THREAD`.
pub(crate) fn encode_thread_body(record_type: i16, parent_id: u32, name: &UniStr) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 2 + 2 * name.code_units.len());
    out.extend_from_slice(&record_type.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    out.extend_from_slice(&parent_id.to_be_bytes());
    encode_unistr(name, &mut out);
    out
}

/// HFSPlusForkData encoded directly into a fixed-size byte array.
fn fork_to_array(fork: &ForkData) -> [u8; FORK_DATA_SIZE] {
    let mut out = [0u8; FORK_DATA_SIZE];
    out[0..8].copy_from_slice(&fork.logical_size.to_be_bytes());
    out[8..12].copy_from_slice(&fork.clump_size.to_be_bytes());
    out[12..16].copy_from_slice(&fork.total_blocks.to_be_bytes());
    for (i, ext) in fork.extents.iter().enumerate() {
        let off = 16 + i * 8;
        out[off..off + 4].copy_from_slice(&ext.start_block.to_be_bytes());
        out[off + 4..off + 8].copy_from_slice(&ext.block_count.to_be_bytes());
    }
    out
}

/// Encode a 512-byte HFSPlusVolumeHeader from a [`VolumeHeader`] plus
/// the extra metadata fields not retained in the read-side struct.
pub(crate) fn encode_volume_header(
    vh: &VolumeHeader,
    next_allocation: u32,
    file_count: u32,
    folder_count: u32,
    create_date: u32,
    journal_info_block: u32,
    finder_info: &[u8; 32],
) -> [u8; VolumeHeader::ENCODED_SIZE] {
    let mut b = [0u8; VolumeHeader::ENCODED_SIZE];
    b[0..2].copy_from_slice(&vh.signature);
    b[2..4].copy_from_slice(&vh.version.to_be_bytes());
    b[4..8].copy_from_slice(&vh.attributes.to_be_bytes());
    b[8..12].copy_from_slice(b"10.0"); // lastMountedVersion (cosmetic)
    b[12..16].copy_from_slice(&journal_info_block.to_be_bytes());
    b[16..20].copy_from_slice(&create_date.to_be_bytes());
    b[20..24].copy_from_slice(&create_date.to_be_bytes()); // modifyDate
    b[24..28].copy_from_slice(&0u32.to_be_bytes()); // backupDate
    b[28..32].copy_from_slice(&0u32.to_be_bytes()); // checkedDate
    b[32..36].copy_from_slice(&file_count.to_be_bytes());
    b[36..40].copy_from_slice(&folder_count.to_be_bytes());
    b[40..44].copy_from_slice(&vh.block_size.to_be_bytes());
    b[44..48].copy_from_slice(&vh.total_blocks.to_be_bytes());
    b[48..52].copy_from_slice(&vh.free_blocks.to_be_bytes());
    // `nextAllocation` is an *advisory hint* for where the next allocation
    // search should start. fsck.hfsplus rejects any value ≥ `totalBlocks`
    // ("invalid VHB nextAllocation"). The in-memory `next_alloc` can hit
    // `total_blocks` (e.g. after `open_writable` deliberately sets it
    // there to force first-fit on the next allocation, or after a `take`
    // run that ends exactly at the volume tail). Clamp to a valid index
    // — wrap to 0 when the bump pointer has run off the end, otherwise
    // pass through unchanged.
    let next_allocation_on_disk = if next_allocation >= vh.total_blocks {
        0
    } else {
        next_allocation
    };
    b[52..56].copy_from_slice(&next_allocation_on_disk.to_be_bytes());
    // rsrcClumpSize / dataClumpSize: per-volume defaults inherited by
    // file forks that don't carry a custom clump size. fsck rejects
    // a zero value here as "Volume header needs minor repair" (its
    // own default is 16 KiB but it will silently use 64 KiB if we
    // pre-populate). Use 64 KiB — matches `newfs_hfs` for the same
    // block-size range and keeps clump arithmetic on power-of-two.
    b[56..60].copy_from_slice(&65536u32.to_be_bytes()); // rsrcClumpSize
    b[60..64].copy_from_slice(&65536u32.to_be_bytes()); // dataClumpSize
    b[64..68].copy_from_slice(&vh.next_catalog_id.to_be_bytes());
    b[68..72].copy_from_slice(&0u32.to_be_bytes()); // writeCount
    b[72..80].copy_from_slice(&1u64.to_be_bytes()); // encodingsBitmap (MacRoman bit)
    b[0x50..0x70].copy_from_slice(finder_info); // finderInfo[8]

    let forks: [(usize, &ForkData); 5] = [
        (0x070, &vh.allocation_file),
        (0x0C0, &vh.extents_file),
        (0x110, &vh.catalog_file),
        (0x160, &vh.attributes_file),
        (0x1B0, &vh.startup_file),
    ];
    for (off, fork) in forks {
        let enc = fork_to_array(fork);
        b[off..off + FORK_DATA_SIZE].copy_from_slice(&enc);
    }
    b
}

// ----------------------------------------------------------------------
// B-tree serialisation
// ----------------------------------------------------------------------

/// One record's worth of bytes (key + body) waiting to be packed into a
/// node. We pack records into leaves first-fit-by-order, then build the
/// matching index nodes.
struct PackedRecord {
    key: Vec<u8>,
    body: Vec<u8>,
}

impl PackedRecord {
    fn encoded_len(&self) -> usize {
        // Records in a node consume `key_padded + body`. The 2-byte
        // offset table entry is accounted for separately.
        self.key.len() + self.body.len()
    }
}

/// Per-node packing result.
struct PackedNode {
    /// First record's key — used as the parent index entry.
    first_key: Vec<u8>,
    /// Encoded bytes of the node, length == `node_size`.
    bytes: Vec<u8>,
}

/// Pack a sequence of records (already in key-order) into a chain of
/// leaf nodes of size `node_size`. Returns the leaf bytes and the
/// per-leaf "first key" used to build the index above.
fn pack_leaves(records: &[PackedRecord], node_size: u32) -> Result<Vec<PackedNode>> {
    let ns = node_size as usize;
    let mut leaves: Vec<PackedNode> = Vec::new();
    let mut cur: Vec<&PackedRecord> = Vec::new();
    let mut cur_bytes: usize = NODE_DESCRIPTOR_SIZE;
    let mut cur_offsets: usize = 2; // trailing offset to free space

    for rec in records {
        let rec_size = rec.encoded_len();
        let with_rec = cur_bytes + rec_size + cur_offsets + 2;
        if with_rec > ns && !cur.is_empty() {
            leaves.push(write_node(KIND_LEAF, 1, &cur, ns)?);
            cur.clear();
            cur_bytes = NODE_DESCRIPTOR_SIZE;
            cur_offsets = 2;
        }
        // Even after flushing, a single record might be too large.
        if NODE_DESCRIPTOR_SIZE + rec_size + 2 + 2 > ns {
            return Err(crate::Error::Unsupported(format!(
                "hfs+ writer: record too large for node_size {ns} \
                 (record {} bytes)",
                rec_size
            )));
        }
        cur.push(rec);
        cur_bytes += rec_size;
        cur_offsets += 2;
    }
    if !cur.is_empty() {
        leaves.push(write_node(KIND_LEAF, 1, &cur, ns)?);
    }
    Ok(leaves)
}

/// Encode a node containing `records`. The node descriptor's `fLink`
/// and `bLink` fields are left zero — the caller patches them up.
fn write_node(
    kind: i8,
    height: u8,
    records: &[&PackedRecord],
    node_size: usize,
) -> Result<PackedNode> {
    let mut node = vec![0u8; node_size];
    // Descriptor
    node[8] = kind as u8;
    node[9] = height;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());

    // Records
    let mut cursor = NODE_DESCRIPTOR_SIZE;
    let mut offsets: Vec<u16> = Vec::with_capacity(records.len() + 1);
    for rec in records {
        offsets.push(cursor as u16);
        let end = cursor + rec.key.len();
        if end > node_size {
            return Err(crate::Error::Unsupported(
                "hfs+ writer: record overflowed node during packing".into(),
            ));
        }
        node[cursor..end].copy_from_slice(&rec.key);
        cursor = end;
        let end2 = cursor + rec.body.len();
        node[cursor..end2].copy_from_slice(&rec.body);
        cursor = end2;
    }
    offsets.push(cursor as u16);
    // Write offset table at the END of the node (growing backward).
    for (i, &o) in offsets.iter().enumerate() {
        let pos = node_size - 2 * (i + 1);
        node[pos..pos + 2].copy_from_slice(&o.to_be_bytes());
    }
    let first_key = if records.is_empty() {
        Vec::new()
    } else {
        records[0].key.clone()
    };
    Ok(PackedNode {
        first_key,
        bytes: node,
    })
}

/// Serialise a B-tree into nodes. Returns `(nodes, root_index,
/// first_leaf_index, last_leaf_index, tree_depth, leaf_record_count)`.
/// Node 0 is the header node; nodes 1.. are leaves followed by index
/// nodes. The caller is responsible for ensuring `nodes_capacity`
/// holds at least the number of nodes we emit.
/// Grow the catalog B-tree fork so it can hold at least `needed_nodes`
/// nodes, appending one fresh extent allocated from free space. Lets a
/// directory exceed the catalog nodes reserved at format time. Forks hold
/// up to 8 extents; beyond that (an enormous catalog) it errors cleanly.
fn grow_catalog_fork(writer: &mut Writer, needed_nodes: u32) -> Result<()> {
    let needed_blocks = blocks_for_nodes(needed_nodes, writer.node_size, writer.block_size)?;
    if needed_blocks <= writer.catalog_file.total_blocks {
        return Ok(());
    }
    let extra = needed_blocks - writer.catalog_file.total_blocks;
    refuse_growing_overflowed(&writer.catalog_file, "catalog")?;
    // Find the slot before allocating, so a refusal leaves the bitmap alone.
    let slot = writer
        .catalog_file
        .extents
        .iter()
        .position(|e| e.block_count == 0)
        .ok_or_else(|| {
            crate::Error::Unsupported(
                "hfs+ writer: catalog fork needs more than 8 extents (directory too large)".into(),
            )
        })?;
    let start = writer.allocate(extra)?;
    writer.catalog_file.extents[slot] = ExtentDescriptor {
        start_block: start,
        block_count: extra,
    };
    writer.catalog_file.total_blocks += extra;
    // A B-tree fork is fully allocated: logical size == its block span.
    writer.catalog_file.logical_size =
        u64::from(writer.catalog_file.total_blocks) * u64::from(writer.block_size);
    Ok(())
}

/// Refuse to grow a special file whose extents already continue in the
/// extents-overflow file. Appending to it means adding or extending its
/// own records in that tree (and never in a free inline slot, which
/// would put the new blocks in the middle of the fork); the writer does
/// not do that, so it says so before touching anything.
fn refuse_growing_overflowed(fork: &ForkData, what: &str) -> Result<()> {
    if u64::from(fork.total_blocks) > fork.inline_blocks() {
        return Err(crate::Error::Unsupported(format!(
            "hfs+ writer: the {what} file is full and continues in the \
             extents-overflow file; growing it there is not supported"
        )));
    }
    Ok(())
}

/// Every extent of the catalog or attributes file (`cnid`), in fork
/// order: the inline eight from the volume header's `fork`, then, when
/// those don't cover `total_blocks`, its records in the extents-overflow
/// tree (`overflow`, the writer's in-memory copy). The records must
/// continue the fork without a gap and cover it, else `InvalidImage`.
pub(crate) fn special_fork_extents(
    overflow: &BTreeMap<(u8, u32, u32), [ExtentDescriptor; FORK_EXTENT_COUNT]>,
    fork: &ForkData,
    cnid: u32,
    what: &str,
) -> Result<Vec<ExtentDescriptor>> {
    let mut extents: Vec<ExtentDescriptor> = fork
        .extents
        .iter()
        .copied()
        .filter(|e| e.block_count != 0)
        .collect();
    let mut covered = fork.inline_blocks();
    let want = u64::from(fork.total_blocks);
    if covered >= want {
        return Ok(extents);
    }
    for (&(_, _, start_block), group) in
        overflow.range((FORK_DATA, cnid, 0)..=(FORK_DATA, cnid, u32::MAX))
    {
        if u64::from(start_block) != covered {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: {what} file's extents-overflow record starts at fork block \
                 {start_block}, expected {covered}"
            )));
        }
        for e in group.iter().take_while(|e| e.block_count != 0) {
            extents.push(*e);
            covered += u64::from(e.block_count);
        }
    }
    if covered < want {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+: {what} file has {want} allocation blocks but its inline and \
             extents-overflow extents cover only {covered}"
        )));
    }
    Ok(extents)
}

fn build_btree(
    records: Vec<PackedRecord>,
    node_size: u32,
    nodes_capacity: u32,
) -> Result<BuiltTree> {
    let ns = node_size as usize;
    let leaf_count_initial = records.len();

    if records.is_empty() {
        // mkfs.hfsplus writes an empty B-tree as a single header node
        // with rootNode = 0 / treeDepth = 0 / firstLeafNode = 0. The
        // structural fix that satisfies fsck is the map-record size
        // (see `header_node`), not synthesising an empty leaf.
        return Ok(BuiltTree {
            nodes: vec![header_node(
                node_size,
                0,
                0,
                0,
                0,
                0,
                nodes_capacity,
                nodes_capacity.saturating_sub(1),
            )?],
            tree_depth: 0,
            root_node: 0,
            first_leaf: 0,
            last_leaf: 0,
            leaf_records: 0,
        });
    }

    // Pack leaves.
    let leaves_raw = pack_leaves(&records, node_size)?;
    let leaf_first_node = 1u32;
    let mut nodes: Vec<Vec<u8>> = Vec::with_capacity(nodes_capacity as usize);
    nodes.push(Vec::new()); // placeholder for header node at index 0

    // Emit leaves with proper bLink/fLink.
    let leaf_count = leaves_raw.len() as u32;
    for (i, pn) in leaves_raw.iter().enumerate() {
        let mut node = pn.bytes.clone();
        let f_link = if i + 1 < leaves_raw.len() {
            leaf_first_node + i as u32 + 1
        } else {
            0
        };
        let b_link = if i == 0 {
            0
        } else {
            leaf_first_node + i as u32 - 1
        };
        node[0..4].copy_from_slice(&f_link.to_be_bytes());
        node[4..8].copy_from_slice(&b_link.to_be_bytes());
        nodes.push(node);
    }

    // Build index levels.
    let mut tree_depth: u16 = 1; // leaves count as depth 1
    let mut level_first_keys: Vec<Vec<u8>> =
        leaves_raw.iter().map(|p| p.first_key.clone()).collect();
    let mut level_first_node = leaf_first_node;

    while level_first_keys.len() > 1 {
        // Build records for one index level above. Each record has the
        // child node's first key followed by a 4-byte child pointer.
        let mut idx_records: Vec<PackedRecord> = Vec::with_capacity(level_first_keys.len());
        for (i, key) in level_first_keys.iter().enumerate() {
            let child_idx = level_first_node + i as u32;
            let mut body = Vec::with_capacity(4);
            body.extend_from_slice(&child_idx.to_be_bytes());
            idx_records.push(PackedRecord {
                key: key.clone(),
                body,
            });
        }

        // Pack into nodes of `node_size`.
        let packed = pack_leaves(&idx_records, node_size)?;
        if packed.is_empty() {
            break;
        }
        let next_first_node = nodes.len() as u32;
        let next_count = packed.len() as u32;
        for (i, pn) in packed.iter().enumerate() {
            // Index nodes' fLink/bLink chain siblings at the same level.
            let mut node = pn.bytes.clone();
            // Set node kind to INDEX and height = tree_depth + 1.
            node[8] = KIND_INDEX as u8;
            node[9] = (tree_depth + 1) as u8;
            let f_link = if i + 1 < packed.len() {
                next_first_node + i as u32 + 1
            } else {
                0
            };
            let b_link = if i == 0 {
                0
            } else {
                next_first_node + i as u32 - 1
            };
            node[0..4].copy_from_slice(&f_link.to_be_bytes());
            node[4..8].copy_from_slice(&b_link.to_be_bytes());
            nodes.push(node);
        }
        tree_depth += 1;
        // The next level above this one uses the first key of every
        // node we just produced.
        level_first_keys = packed.into_iter().map(|p| p.first_key).collect();
        level_first_node = next_first_node;
        // Sanity: pack should reduce key count strictly when len>1.
        if level_first_keys.len() == next_count as usize && next_count > 1 {
            // Loop continues with smaller count next iteration.
        }
        if next_count == 1 {
            break;
        }
        let _ = ns; // silence unused if no further use
    }

    let root_node = if leaf_count == 1 {
        leaf_first_node
    } else {
        // The root is the single index node at the top — that's the
        // last node we pushed in the loop above.
        (nodes.len() as u32).saturating_sub(1)
    };
    let first_leaf = leaf_first_node;
    let last_leaf = leaf_first_node + leaf_count - 1;

    // Fill node 0 (header) with the right values.
    nodes[0] = header_node(
        node_size,
        tree_depth,
        root_node,
        leaf_count_initial as u32,
        first_leaf,
        last_leaf,
        nodes_capacity,
        nodes_capacity.saturating_sub(nodes.len() as u32),
    )?;

    // Note: `nodes.len()` may exceed `nodes_capacity` here; the caller
    // (flush) grows the fork to fit and rebuilds with the right capacity
    // so the header's total/free node counts are correct. The downstream
    // `write_btree_to_fork` is the backstop if the fork is still too small.
    Ok(BuiltTree {
        nodes,
        tree_depth,
        root_node,
        first_leaf,
        last_leaf,
        leaf_records: leaf_count_initial as u32,
    })
}

#[allow(dead_code)]
struct BuiltTree {
    nodes: Vec<Vec<u8>>,
    tree_depth: u16,
    root_node: u32,
    first_leaf: u32,
    last_leaf: u32,
    leaf_records: u32,
}

#[allow(clippy::too_many_arguments)]
fn header_node(
    node_size: u32,
    tree_depth: u16,
    root_node: u32,
    leaf_records: u32,
    first_leaf: u32,
    last_leaf: u32,
    total_nodes: u32,
    free_nodes: u32,
) -> Result<Vec<u8>> {
    let ns = node_size as usize;
    let mut node = vec![0u8; ns];
    // Descriptor: kind = header, height = 0, numRecords = 3
    // (header rec, user rec, map rec).
    node[8] = KIND_HEADER as u8;
    node[9] = 0;
    node[10..12].copy_from_slice(&3u16.to_be_bytes());

    // BTHeaderRec at offset 14.
    let h = NODE_DESCRIPTOR_SIZE;
    node[h..h + 2].copy_from_slice(&tree_depth.to_be_bytes());
    node[h + 2..h + 6].copy_from_slice(&root_node.to_be_bytes());
    node[h + 6..h + 10].copy_from_slice(&leaf_records.to_be_bytes());
    node[h + 10..h + 14].copy_from_slice(&first_leaf.to_be_bytes());
    node[h + 14..h + 18].copy_from_slice(&last_leaf.to_be_bytes());
    node[h + 18..h + 20].copy_from_slice(&(node_size as u16).to_be_bytes());
    // maxKeyLength: 516 for catalog (2 + 4 + 2 + 510 incl. 255 UTF-16 chars),
    // 10 for extents-overflow. Picking 516 is conservative and harmless;
    // mkfs.hfsplus uses 516 for catalogs and 10 for the others.
    node[h + 20..h + 22].copy_from_slice(&516u16.to_be_bytes());
    node[h + 22..h + 26].copy_from_slice(&total_nodes.to_be_bytes());
    node[h + 26..h + 30].copy_from_slice(&free_nodes.to_be_bytes());
    // reserved1 at +30 (2 bytes), zero.
    // clumpSize at +32 (4 bytes) — match Apple's hint of node_size * 8.
    node[h + 32..h + 36].copy_from_slice(&(node_size).to_be_bytes());
    // btreeType (+36): 0 = HFS+, keyCompareType (+37): 0xCF (case-fold) for plain HFS+.
    node[h + 36] = 0;
    node[h + 37] = 0xCF;
    // attributes (+38): kBTBigKeysMask (2) | kBTVariableIndexKeysMask (4) = 6
    node[h + 38..h + 42].copy_from_slice(&6u32.to_be_bytes());
    // reserved3 (16 u32 words) -- zero.

    // Record offsets table: 4 entries at the tail (8 bytes total).
    // mkfs.hfsplus stretches the map record across ALL remaining space
    // — TN1150 §"B-Tree Header Record" says "The size of the first map
    // record is the size of the rest of the header node" — so the map
    // ends at `node_size - 8` (where the offsets table starts). fsck
    // rejects a header whose map record is short of that boundary.
    let used_blocks = total_nodes - free_nodes;
    let user_off = NODE_DESCRIPTOR_SIZE + HEADER_REC_SIZE; // 120
    let map_off = user_off + 128; // 248
    let offsets_table = 2 * 4; // 4 entries × u16
    let free_off = ns - offsets_table;
    if free_off <= map_off {
        return Err(crate::Error::Unsupported(format!(
            "hfs+ writer: node_size {ns} too small for header layout"
        )));
    }
    let map_rec_size = free_off - map_off;
    // The map needs at least one byte to hold the header's own bit.
    if (total_nodes as usize).div_ceil(8) > map_rec_size {
        return Err(crate::Error::Unsupported(format!(
            "hfs+ writer: {total_nodes}-node tree exceeds map record capacity ({map_rec_size} bytes)"
        )));
    }
    let offs = [
        NODE_DESCRIPTOR_SIZE as u16,
        user_off as u16,
        map_off as u16,
        free_off as u16,
    ];
    for (i, &o) in offs.iter().enumerate() {
        let pos = ns - 2 * (i + 1);
        node[pos..pos + 2].copy_from_slice(&o.to_be_bytes());
    }
    // Populate the map bits for nodes 0..used_blocks (these nodes are
    // in use). MSB-first within each byte, matching f2fs_test_bit and
    // every other HFS+ bitmap convention.
    for b in 0..used_blocks {
        let bi = b as usize;
        node[map_off + bi / 8] |= 1u8 << (7 - (bi & 7));
    }
    Ok(node)
}

// ----------------------------------------------------------------------
// Format
// ----------------------------------------------------------------------

/// Build a fresh HFS+ volume on `dev` and return a `Writer` ready to
/// receive `create_*` calls.
pub fn format(dev: &mut dyn BlockDevice, opts: &FormatOpts) -> Result<(VolumeHeader, Writer)> {
    if !(opts.block_size.is_power_of_two() && opts.block_size >= 512) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ format: block_size {} is not a power of two ≥ 512",
            opts.block_size
        )));
    }
    if !(opts.node_size.is_power_of_two() && opts.node_size >= 512) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ format: node_size {} is not a power of two ≥ 512",
            opts.node_size
        )));
    }
    let bs = opts.block_size;
    let total_size = dev.total_size();
    if total_size < u64::from(bs) * 8 {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ format: device {total_size} bytes too small for block_size {bs}"
        )));
    }
    let total_blocks_u64 = total_size / u64::from(bs);
    if total_blocks_u64 > u64::from(u32::MAX) {
        return Err(crate::Error::InvalidArgument(
            "hfs+ format: more than 2^32 - 1 allocation blocks".into(),
        ));
    }
    let total_blocks = total_blocks_u64 as u32;

    let SpecialLayout {
        bitmap_bytes,
        allocation_file,
        extents_file,
        catalog_file,
        attributes_file,
        attr_node_size,
        journal_info_block,
        journal_buffer_start,
        journal_buffer_blocks,
        cursor,
    } = plan_special_layout(opts, total_blocks)?;
    let startup_file = ForkData::default();

    // Sanity: don't run past end of device.
    if cursor > total_blocks {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ format: special files need {cursor} blocks but volume \
             only has {total_blocks}"
        )));
    }

    // Initialise the in-memory bitmap with all-used for blocks 0..cursor,
    // plus tail bits beyond total_blocks set so the allocator never
    // picks them. Block 0 is the volume-header pre-area.
    let mut bitmap = vec![0u8; bitmap_bytes as usize];
    for b in 0..cursor {
        let by = (b / 8) as usize;
        bitmap[by] |= 1u8 << (7 - (b & 7));
    }
    // Pad bits beyond total_blocks within the last byte.
    let tail_bits = (bitmap_bytes * 8) as u32;
    for b in total_blocks..tail_bits {
        let by = (b / 8) as usize;
        bitmap[by] |= 1u8 << (7 - (b & 7));
    }
    // Mark the tail blocks used too: the alternate volume header sits
    // in the volume's last 1 KiB, which is one block at 4 KiB but two
    // at 512 bytes.
    let tail_reserved = 1024u64.div_ceil(u64::from(bs)) as u32;
    let last_block = total_blocks - 1;
    for b in total_blocks.saturating_sub(tail_reserved)..total_blocks {
        let by = (b / 8) as usize;
        bitmap[by] |= 1u8 << (7 - (b & 7));
    }

    // Zero only the metadata regions, not the whole device. The special
    // files (bitmap, B-trees, journal) occupy blocks `[0, cursor)` at the
    // start and the alternate volume header lives in the volume's last
    // 1 KiB. Every other block is marked free in the bitmap and is never
    // read back, so its prior contents are irrelevant to a valid empty
    // volume — leaving it untouched keeps `format` O(metadata) instead of
    // O(device), so formatting a large block device is near-instant rather
    // than writing zeros across its entire capacity. `flush` then writes
    // the real structures into these cleared regions.
    dev.zero_range(0, u64::from(cursor) * u64::from(bs))?;
    let tail_start = (u64::from(last_block) * u64::from(bs)).min(total_size - 1024);
    dev.zero_range(tail_start, total_size - tail_start)?;

    let mut free_blocks = total_blocks - cursor;
    if total_blocks > 0 {
        // Account for the alternate volume header's tail blocks.
        let tail_start = total_blocks.saturating_sub(tail_reserved).max(cursor);
        free_blocks = free_blocks.saturating_sub(total_blocks - tail_start);
    }

    // The volume name is the root folder's catalog name, so it gets the
    // same HFS+ normalisation and 255-unit limit as any other name.
    let volume_name_unistr = UniStr {
        code_units: super::unicode::validate_name(&opts.volume_name)?,
    };

    let mut writer = Writer {
        block_size: bs,
        node_size: opts.node_size,
        total_blocks,
        volume_name: volume_name_unistr.to_string_lossy(),
        create_date: opts.create_date,
        next_cnid: 16, // CNIDs 0..15 are reserved per TN1150
        bitmap,
        next_alloc: cursor,
        free_blocks,
        catalog: CatalogMap::new(opts.case_sensitive),
        case_sensitive: opts.case_sensitive,
        hfsx: opts.case_sensitive,
        overflow_extents: BTreeMap::new(),
        allocation_file,
        extents_file,
        catalog_file,
        attributes_file,
        startup_file,
        private_dir_cnid: None,
        journal_info_block,
        journal_buffer_start,
        journal_buffer_blocks,
        flushed: false,
        attrs: BTreeMap::new(),
        attr_node_size,
        volume_create_date: opts.create_date,
        volume_finder_info: [0; 32],
    };

    // Seed the root folder + thread.
    let root_thread_body =
        encode_thread_body(REC_FOLDER_THREAD, ROOT_PARENT_ID, &volume_name_unistr);
    writer
        .catalog
        .insert(OwnedKey::thread(ROOT_FOLDER_ID), root_thread_body);

    let root_folder_body = encode_folder_body(
        ROOT_FOLDER_ID,
        0,
        m::S_IFDIR | 0o755,
        0,
        0,
        opts.create_date,
        0,
    );
    writer.catalog.insert(
        OwnedKey {
            parent_id: ROOT_PARENT_ID,
            name: volume_name_unistr,
        },
        root_folder_body,
    );

    // Journaled volumes carry the journal-info block + journal buffer
    // as in-volume allocation blocks reserved at format time. fsck
    // walks the catalog to validate the bitmap and treats any
    // bitmap-allocated block not owned by a catalog file as an
    // orphan ("Volume bitmap needs minor repair for orphaned
    // blocks"). The standard fix is to create two hidden files under
    // the root — `.journal_info_block` and `.journal` — whose data
    // forks exactly cover those reserved blocks, giving fsck a
    // catalog owner for every bit we set.
    if opts.journaled {
        insert_journal_files(
            &mut writer,
            journal_info_block,
            journal_buffer_start,
            journal_buffer_blocks,
        )?;
    }

    // Build the in-memory VolumeHeader we'll keep alongside the writer.
    let (signature, version) = if opts.case_sensitive {
        (super::volume_header::SIG_HFSX, 5)
    } else {
        (SIG_HFS_PLUS, 4)
    };
    let vh = VolumeHeader {
        signature,
        version,
        attributes: VOL_ATTR_UNMOUNTED,
        journal_info_block: writer.journal_info_block,
        block_size: bs,
        total_blocks,
        free_blocks: writer.free_blocks,
        next_catalog_id: writer.next_cnid,
        allocation_file: writer.allocation_file,
        extents_file: writer.extents_file,
        catalog_file: writer.catalog_file,
        attributes_file: writer.attributes_file,
        startup_file: writer.startup_file,
    };

    Ok((vh, writer))
}

/// Where [`format()`] puts the special files on a volume of `total_blocks`
/// allocation blocks: everything it reserves at the head of the volume,
/// in order, and the first block it leaves free (`cursor`).
pub(crate) struct SpecialLayout {
    pub(crate) bitmap_bytes: u64,
    pub(crate) allocation_file: ForkData,
    pub(crate) extents_file: ForkData,
    pub(crate) catalog_file: ForkData,
    pub(crate) attributes_file: ForkData,
    pub(crate) attr_node_size: u32,
    pub(crate) journal_info_block: u32,
    pub(crate) journal_buffer_start: u32,
    pub(crate) journal_buffer_blocks: u32,
    pub(crate) cursor: u32,
}

/// The head-of-volume layout [`format()`] uses — shared with
/// [`format_reserved_head_blocks`] so a caller planning around the
/// volume (the hybrid optical-image planner) sees exactly the blocks
/// `format` will take.
fn plan_special_layout(opts: &FormatOpts, total_blocks: u32) -> Result<SpecialLayout> {
    let bs = opts.block_size;
    // ---- layout: place special files after the volume header.
    //
    // The reserved area is bytes 0..1024 plus the 512-byte volume
    // header at 1024..1536 — one allocation block at the usual 4 KiB,
    // but three at 512 bytes and two at 1 KiB. Starting at block 1
    // unconditionally puts the allocation bitmap straight on top of the
    // volume header on any volume with a block size below 2 KiB.
    let head_reserved = 1536u64.div_ceil(u64::from(bs)) as u32;
    let mut cursor: u32 = head_reserved;

    // Allocation bitmap: one bit per allocation block, rounded up to a
    // whole number of blocks.
    let bitmap_bytes = (total_blocks as u64).div_ceil(8);
    let alloc_blocks_needed = bitmap_bytes.div_ceil(u64::from(bs));
    let alloc_blocks_needed = u32::try_from(alloc_blocks_needed).map_err(|_| {
        crate::Error::InvalidArgument("hfs+ format: bitmap too large for u32".into())
    })?;
    // Allocation bitmap: clumpSize matches the allocation unit (block).
    let allocation_file = layout_special(&mut cursor, alloc_blocks_needed, bs, bs)?;

    // Extents-overflow and catalog B-trees: per TN1150 + mkfs.hfsplus
    // convention, `clumpSize` on a B-tree fork equals the B-tree's
    // node size (the BTHeaderRec.clumpSize and ForkData.clumpSize agree).
    // fsck.hfsplus rejects an extents-overflow fork whose clumpSize is
    // smaller than its declared nodeSize ("Invalid B-tree node size").
    // Catalog / extents B-tree forks carry the clump size fsck.hfsplus
    // expects for the volume (≈0.8%, capped at 1 MiB), not merely the node
    // size — otherwise fsck rejects "Invalid file clump size" on volumes
    // ≳512 MiB.
    let btree_clump = btree_clump_size(total_blocks, bs, opts.node_size);
    let ext_blocks = blocks_for_nodes(opts.extents_nodes, opts.node_size, bs)?;
    let extents_file = layout_special(&mut cursor, ext_blocks, bs, btree_clump)?;

    let cat_blocks = blocks_for_nodes(opts.catalog_nodes, opts.node_size, bs)?;
    let catalog_file = layout_special(&mut cursor, cat_blocks, bs, btree_clump)?;

    // Attributes B-tree: reserved here when asked for, otherwise created
    // lazily at the first flush that has an xattr to store. Startup
    // file: always empty (zero fork data).
    let attr_node_size = attr_node_size_for(opts.node_size);
    let (attributes_file, attr_blocks) = if opts.attributes_nodes > 0 {
        let blocks = blocks_for_nodes(opts.attributes_nodes, attr_node_size, bs)?;
        let clump = btree_clump_size(total_blocks, bs, attr_node_size);
        (layout_special(&mut cursor, blocks, bs, clump)?, blocks)
    } else {
        (ForkData::default(), 0)
    };

    // Journal stub: one block for the JournalInfoBlock, plus N blocks
    // of journal buffer. Reserved up-front so the bitmap reflects the
    // usage from format time onward.
    //
    // The buffer must be large enough to hold a single transaction
    // covering all metadata writes a full `flush` emits — catalog +
    // extents-overflow + bitmap + 2 VHs + journal-stub. We size it
    // generously: at least `DEFAULT_JOURNAL_BUFFER_BLOCKS`, but at
    // least as big as the catalog + extents + bitmap fork space plus
    // a [`super::journal::BLHDR_SIZE`] block-list-header per recorded
    // run. Each metadata block we journal carries an extra 16-byte
    // [`super::journal::PendingBlock`] info entry, but those costs are
    // negligible at the granularity we work in. A small constant
    // headroom (16 blocks) covers VH writes, alt-VH, journal stub,
    // and a couple of partial-sector slop allowances.
    let (journal_info_block, journal_buffer_start, journal_buffer_blocks) = if opts.journaled {
        let info_start = cursor;
        cursor = cursor.checked_add(1).ok_or_else(|| {
            crate::Error::InvalidArgument("hfs+ format: journal layout overflow".into())
        })?;
        let buf_start = cursor;
        let metadata_blocks = alloc_blocks_needed
            .saturating_add(ext_blocks)
            .saturating_add(cat_blocks)
            .saturating_add(attr_blocks)
            .saturating_add(16);
        let jbuf_blocks = DEFAULT_JOURNAL_BUFFER_BLOCKS.max(metadata_blocks);
        cursor = cursor.checked_add(jbuf_blocks).ok_or_else(|| {
            crate::Error::InvalidArgument("hfs+ format: journal buffer overflow".into())
        })?;
        (info_start, buf_start, jbuf_blocks)
    } else {
        (0, 0, 0)
    };

    Ok(SpecialLayout {
        bitmap_bytes,
        allocation_file,
        extents_file,
        catalog_file,
        attributes_file,
        attr_node_size,
        journal_info_block,
        journal_buffer_start,
        journal_buffer_blocks,
        cursor,
    })
}

/// Number of allocation blocks [`format()`] reserves at the head of a
/// volume of `total_blocks` blocks formatted with `opts`: the boot blocks
/// and volume header, the allocation bitmap, the extents-overflow,
/// catalog and (when reserved) attributes B-trees, and the journal when
/// `opts.journaled`. Block `format_reserved_head_blocks(..)` is the first
/// one `format` leaves free, and it is where the allocator starts.
///
/// The last `ceil(1024 / block_size)` blocks are reserved too (the
/// alternate volume header); everything in between is free after
/// `format`. Callers that place file data themselves — see
/// [`super::HfsPlus::create_file_placed`] — use this to know where the
/// free space begins before the volume exists. `opts` is validated as
/// `format` validates it.
pub fn format_reserved_head_blocks(opts: &FormatOpts, total_blocks: u32) -> Result<u32> {
    if !(opts.block_size.is_power_of_two() && opts.block_size >= 512) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ format: block_size {} is not a power of two ≥ 512",
            opts.block_size
        )));
    }
    if !(opts.node_size.is_power_of_two() && opts.node_size >= 512) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ format: node_size {} is not a power of two ≥ 512",
            opts.node_size
        )));
    }
    Ok(plan_special_layout(opts, total_blocks)?.cursor)
}

fn blocks_for_nodes(nodes: u32, node_size: u32, block_size: u32) -> Result<u32> {
    if nodes == 0 {
        return Err(crate::Error::InvalidArgument(
            "hfs+ format: special-file node count must be > 0".into(),
        ));
    }
    let bytes = u64::from(nodes) * u64::from(node_size);
    let blocks = bytes.div_ceil(u64::from(block_size));
    u32::try_from(blocks).map_err(|_| {
        crate::Error::InvalidArgument("hfs+ format: special-file too large for u32".into())
    })
}

/// Clump size fsck.hfsplus expects for a catalog/extents B-tree fork
/// (`CalcHFSPlusBTreeClumpSize`): roughly 0.8% of the volume, rounded down
/// to a node-size multiple and capped at 1 MiB. fsck enforces this on
/// volumes from ~512 MiB up (where the cap is reached, so it wants exactly
/// 1 MiB); below that it doesn't check, and this formula still yields a
/// node-aligned value ≥ the node size, so it's safe everywhere.
fn btree_clump_size(volume_blocks: u32, block_size: u32, node_size: u32) -> u32 {
    const CLUMP_CAP: u64 = 1024 * 1024;
    let vol_bytes = u64::from(volume_blocks) * u64::from(block_size);
    let raw = (vol_bytes / 128).min(CLUMP_CAP);
    let ns = u64::from(node_size);
    let aligned = (raw / ns) * ns;
    aligned.max(ns) as u32
}

fn layout_special(
    cursor: &mut u32,
    blocks: u32,
    block_size: u32,
    clump_size: u32,
) -> Result<ForkData> {
    let start = *cursor;
    *cursor = cursor
        .checked_add(blocks)
        .ok_or_else(|| crate::Error::InvalidArgument("hfs+ format: layout overflow".into()))?;
    let mut extents = [ExtentDescriptor::default(); FORK_EXTENT_COUNT];
    extents[0] = ExtentDescriptor {
        start_block: start,
        block_count: blocks,
    };
    Ok(ForkData {
        logical_size: u64::from(blocks) * u64::from(block_size),
        clump_size,
        total_blocks: blocks,
        extents,
    })
}

// ----------------------------------------------------------------------
// File creation: streaming bytes into bump-allocated blocks
// ----------------------------------------------------------------------

/// Stream `len` bytes from `src` into newly-allocated allocation blocks
/// on `dev`, returning the resulting `ForkData` for `file_id` to embed
/// in a catalog file record. Streams through a scratch buffer of at most
/// 1 MiB; never loads the file in memory.
///
/// If the file fragments past the eight inline extents that fit in
/// `HFSPlusForkData`, the writer queues the spill into
/// `writer.overflow_extents` keyed by `(FORK_DATA, file_id, start_fork_block)`.
/// `flush()` later turns the queued entries into extents-overflow
/// B-tree records.
pub(crate) fn stream_data_to_blocks<R: Read + ?Sized>(
    writer: &mut Writer,
    dev: &mut dyn BlockDevice,
    src: &mut R,
    len: u64,
    file_id: u32,
) -> Result<ForkData> {
    if len == 0 {
        return Ok(ForkData {
            logical_size: 0,
            clump_size: writer.block_size,
            total_blocks: 0,
            extents: [ExtentDescriptor::default(); FORK_EXTENT_COUNT],
        });
    }
    // Allocate the run list and stream the source into it. The slack
    // after the last byte (a block freed by `remove` and handed out
    // again may carry stale bytes) is zeroed inside the final chunk's
    // write rather than by a separate one, so a small file costs a
    // single device write.
    let (runs, total_blocks) = stream_into_runs(writer, dev, src, len)?;

    // Pack the run list back into a ForkData (first 8) + extents-overflow
    // records (remainder, eight per record).
    let mut extents = [ExtentDescriptor::default(); FORK_EXTENT_COUNT];
    let inline_count = runs.len().min(FORK_EXTENT_COUNT);
    for (slot, ext) in extents.iter_mut().zip(runs.iter().take(inline_count)) {
        *slot = *ext;
    }

    if runs.len() > FORK_EXTENT_COUNT {
        record_fork_overflow(
            writer,
            FORK_DATA,
            file_id,
            &extents,
            &runs[FORK_EXTENT_COUNT..],
        );
    }

    Ok(ForkData {
        logical_size: len,
        clump_size: writer.block_size,
        total_blocks,
        extents,
    })
}

/// Register the run list past the eight inline extents into the writer's
/// pending extents-overflow records. `inline_extents` is the 8-slot
/// ForkData array, used to compute the fork-block where the overflow
/// records start. `overflow_runs` are the 9th onward extents in fork order.
fn record_fork_overflow(
    writer: &mut Writer,
    fork_type: u8,
    file_id: u32,
    inline_extents: &[ExtentDescriptor; FORK_EXTENT_COUNT],
    overflow_runs: &[ExtentDescriptor],
) {
    // Fork-block index at which the first overflow record begins is the
    // total block count of the inline extents.
    let mut start_block: u32 = inline_extents
        .iter()
        .map(|e| e.block_count)
        .fold(0u32, |a, b| a.saturating_add(b));

    for chunk in overflow_runs.chunks(FORK_EXTENT_COUNT) {
        let mut group = [ExtentDescriptor::default(); FORK_EXTENT_COUNT];
        for (slot, ext) in group.iter_mut().zip(chunk.iter()) {
            *slot = *ext;
        }
        writer
            .overflow_extents
            .insert((fork_type, file_id, start_block), group);
        for ext in chunk {
            start_block = start_block.saturating_add(ext.block_count);
        }
    }
}

/// Stream a slice's bytes into newly-allocated blocks. Used for symlink
/// targets which are tiny strings, so we don't bother with the chunked
/// read loop above.
pub(crate) fn write_inline_data(
    writer: &mut Writer,
    dev: &mut dyn BlockDevice,
    bytes: &[u8],
) -> Result<ForkData> {
    if bytes.is_empty() {
        return Ok(ForkData::default());
    }
    let bs = writer.block_size;
    let total_blocks = u32::try_from((bytes.len() as u64).div_ceil(u64::from(bs)))
        .map_err(|_| crate::Error::InvalidArgument("hfs+ writer: data too large".into()))?;
    let start = writer.allocate(total_blocks)?;
    let device_off = u64::from(start) * u64::from(bs);
    dev.write_at(device_off, bytes)?;
    let mut extents = [ExtentDescriptor::default(); FORK_EXTENT_COUNT];
    extents[0] = ExtentDescriptor {
        start_block: start,
        block_count: total_blocks,
    };
    Ok(ForkData {
        logical_size: bytes.len() as u64,
        clump_size: bs,
        total_blocks,
        extents,
    })
}

// ----------------------------------------------------------------------
// Catalog mutation helpers
// ----------------------------------------------------------------------

/// Insert a new directory child with the given encoded folder body.
/// The caller must have allocated `folder_id` from `writer.next_cnid`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_folder(
    writer: &mut Writer,
    parent_id: u32,
    name: &UniStr,
    folder_id: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    mod_date: u32,
) -> Result<()> {
    if name.code_units.is_empty() {
        return Err(crate::Error::InvalidArgument(
            "hfs+ writer: directory name must not be empty".into(),
        ));
    }
    check_name_len(name)?;
    if !writer.is_dir(parent_id) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: parent CNID {parent_id} is not a directory"
        )));
    }
    let folder_key = OwnedKey {
        parent_id,
        name: name.clone(),
    };
    if writer.catalog.contains_key(&folder_key) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: entry {:?} already exists under CNID {parent_id}",
            name.to_string_lossy()
        )));
    }
    let body = encode_folder_body(
        folder_id,
        0,
        mode | m::S_IFDIR,
        uid,
        gid,
        writer.create_date,
        mod_date,
    );
    writer.catalog.insert(folder_key, body);

    let thread = encode_thread_body(REC_FOLDER_THREAD, parent_id, name);
    writer.catalog.insert(OwnedKey::thread(folder_id), thread);

    writer.bump_valence(parent_id, 1)?;
    Ok(())
}

/// Insert a file record with the given encoded body and a thread
/// record. `file_mode` carries the full mode bits (`S_IF*` | permission
/// bits — caller composes); `special` populates `BSDInfo.special`
/// (rdev for char/block, 0 for everything else the public API surfaces).
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_file(
    writer: &mut Writer,
    parent_id: u32,
    name: &UniStr,
    file_id: u32,
    file_mode: u16,
    uid: u32,
    gid: u32,
    mod_date: u32,
    file_type: [u8; 4],
    creator: [u8; 4],
    data_fork: &ForkData,
    special: u32,
) -> Result<()> {
    if name.code_units.is_empty() {
        return Err(crate::Error::InvalidArgument(
            "hfs+ writer: file name must not be empty".into(),
        ));
    }
    check_name_len(name)?;
    if !writer.is_dir(parent_id) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: parent CNID {parent_id} is not a directory"
        )));
    }
    let key = OwnedKey {
        parent_id,
        name: name.clone(),
    };
    if writer.catalog.contains_key(&key) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: entry {:?} already exists under CNID {parent_id}",
            name.to_string_lossy()
        )));
    }
    let body = encode_file_body(
        file_id,
        file_mode,
        uid,
        gid,
        writer.create_date,
        mod_date,
        file_type,
        creator,
        data_fork,
        special,
    );
    writer.catalog.insert(key, body);

    let thread = encode_thread_body(REC_FILE_THREAD, parent_id, name);
    writer.catalog.insert(OwnedKey::thread(file_id), thread);

    writer.bump_valence(parent_id, 1)?;
    Ok(())
}

/// Build the well-known HFS+ private-data directory name. The name
/// consists of four NUL code units followed by the literal text
/// `"HFS+ Private Data"`. Apple chose those leading NULs so the
/// directory sorts ahead of any user-supplied name in the root and
/// so it never collides with a real file name.
pub(crate) fn private_data_dir_name() -> UniStr {
    let mut code_units: Vec<u16> = vec![0, 0, 0, 0];
    code_units.extend("HFS+ Private Data".encode_utf16());
    UniStr { code_units }
}

/// Ensure the HFS+ private-data directory exists under the root and
/// return its CNID. Created lazily on the first hard-link insert.
/// Create the two hidden catalog files that a journaled HFS+ volume
/// uses to give the journal-info block + journal buffer a catalog
/// owner. Without them, fsck reports the journal blocks as orphans
/// (their bits are set in the bitmap but nothing in the catalog
/// claims them).
///
/// Naming + tagging follow what Apple writes on a journaled volume:
/// * `.journal` — covers the `journal_buffer_blocks` blocks starting
///   at `buffer_start`.
/// * `.journal_info_block` — covers the single block at `info_block`.
/// * Both have `fileType = "jrnl"`, `creator = "hfs+"`, and Finder
///   `finderFlags = 0x5000` (kIsInvisible + kNameLocked) so the
///   names never surface in user-facing listings.
/// * `fileMode = S_IFREG` only (mode 0 — system-only access).
/// * `BSDInfo.special = 1` (Apple convention; not the link-inode
///   field — these aren't hlnk records).
pub(crate) fn insert_journal_files(
    writer: &mut Writer,
    info_block: u32,
    buffer_start: u32,
    buffer_blocks: u32,
) -> Result<()> {
    if buffer_blocks == 0 {
        return Ok(());
    }
    let bs = writer.block_size;
    // .journal first — Apple lays it down at CNID 16 (first user CNID).
    let journal_cnid = writer.next_cnid;
    writer.next_cnid = writer
        .next_cnid
        .checked_add(1)
        .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
    let journal_fork = ForkData {
        logical_size: u64::from(buffer_blocks) * u64::from(bs),
        clump_size: bs,
        total_blocks: buffer_blocks,
        extents: {
            let mut ex = [ExtentDescriptor::default(); FORK_EXTENT_COUNT];
            ex[0] = ExtentDescriptor {
                start_block: buffer_start,
                block_count: buffer_blocks,
            };
            ex
        },
    };
    insert_journal_entry(writer, ".journal", journal_cnid, &journal_fork)?;

    // .journal_info_block — 1 block.
    let info_cnid = writer.next_cnid;
    writer.next_cnid = writer
        .next_cnid
        .checked_add(1)
        .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
    let info_fork = ForkData {
        logical_size: u64::from(bs),
        clump_size: bs,
        total_blocks: 1,
        extents: {
            let mut ex = [ExtentDescriptor::default(); FORK_EXTENT_COUNT];
            ex[0] = ExtentDescriptor {
                start_block: info_block,
                block_count: 1,
            };
            ex
        },
    };
    insert_journal_entry(writer, ".journal_info_block", info_cnid, &info_fork)?;
    Ok(())
}

fn insert_journal_entry(writer: &mut Writer, name: &str, cnid: u32, fork: &ForkData) -> Result<()> {
    let name_uni = UniStr::from_str_lossy(name);
    let key = OwnedKey {
        parent_id: ROOT_FOLDER_ID,
        name: name_uni.clone(),
    };
    let mut body = Vec::with_capacity(248);
    body.extend_from_slice(&REC_FILE.to_be_bytes());
    // flags = kHFSThreadExistsMask only.
    body.extend_from_slice(&0x0002u16.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes()); // reserved1
    body.extend_from_slice(&cnid.to_be_bytes());
    for _ in 0..5 {
        body.extend_from_slice(&writer.create_date.to_be_bytes());
    }
    // BSDInfo: owner=0, group=0, ownerFlags=0, fileMode = S_IFREG (no
    // permission bits — the journal files are system-private),
    // special=1 (Apple convention).
    body.extend_from_slice(&0u32.to_be_bytes()); // ownerID
    body.extend_from_slice(&0u32.to_be_bytes()); // groupID
    body.push(0); // adminFlags
    body.push(0); // ownerFlags
    body.extend_from_slice(&m::S_IFREG.to_be_bytes()); // fileMode
    body.extend_from_slice(&1u32.to_be_bytes()); // special
    // FileInfo: fileType = "jrnl", creator = "hfs+", finderFlags = 0x5000.
    body.extend_from_slice(b"jrnl");
    body.extend_from_slice(b"hfs+");
    body.extend_from_slice(&0x5000u16.to_be_bytes()); // finderFlags
    body.extend_from_slice(&[0u8; 6]); // location + reservedField
    body.extend_from_slice(&[0u8; 16]); // ExtendedFileInfo
    body.extend_from_slice(&0u32.to_be_bytes()); // textEncoding
    body.extend_from_slice(&0u32.to_be_bytes()); // reserved2
    encode_fork(fork, &mut body);
    encode_fork(&ForkData::default(), &mut body); // empty resource fork
    debug_assert_eq!(body.len(), 248);
    writer.catalog.insert(key, body);
    writer.catalog.insert(
        OwnedKey::thread(cnid),
        encode_thread_body(REC_FILE_THREAD, ROOT_FOLDER_ID, &name_uni),
    );
    writer.bump_valence(ROOT_FOLDER_ID, 1)?;
    Ok(())
}

pub(crate) fn ensure_private_dir(writer: &mut Writer) -> Result<u32> {
    if let Some(cnid) = writer.private_dir_cnid {
        return Ok(cnid);
    }
    let cnid = writer.next_cnid;
    writer.next_cnid = writer
        .next_cnid
        .checked_add(1)
        .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;
    let name = private_data_dir_name();
    // mode 0700 / uid root / gid root, S_IFDIR is or'ed in by insert_folder.
    insert_folder(writer, ROOT_FOLDER_ID, &name, cnid, 0o700, 0, 0, 0)?;
    writer.private_dir_cnid = Some(cnid);
    // Apple marks the Private Data directory as invisible in Finder:
    // FolderInfo.frFlags |= kIsInvisible (0x4000). The FolderInfo block
    // sits at byte 48..64 of the 88-byte folder body; frFlags is the
    // u16 at byte 48 + 8 = 56.
    let folder_key = OwnedKey {
        parent_id: ROOT_FOLDER_ID,
        name,
    };
    if let Some(body) = writer.catalog.get_mut(&folder_key)
        && body.len() >= 58
    {
        let cur = u16::from_be_bytes([body[56], body[57]]);
        body[56..58].copy_from_slice(&(cur | 0x4000).to_be_bytes());
    }
    Ok(cnid)
}

/// Decode the data fork out of a stored file catalog record body.
/// Used by `create_hardlink` to move an existing file's payload into
/// a fresh iNode entry.
pub(crate) fn extract_file_fork(body: &[u8]) -> Result<ForkData> {
    if body.len() < 88 + FORK_DATA_SIZE {
        return Err(crate::Error::InvalidImage(
            "hfs+ writer: short catalog file body".into(),
        ));
    }
    let mut buf = [0u8; FORK_DATA_SIZE];
    buf.copy_from_slice(&body[88..88 + FORK_DATA_SIZE]);
    Ok(ForkData::decode(&buf))
}

/// Read the BSD `(uid, gid, mode)` triple out of a file catalog body.
pub(crate) fn extract_file_perms(body: &[u8]) -> Result<(u32, u32, u16)> {
    if body.len() < 48 {
        return Err(crate::Error::InvalidImage(
            "hfs+ writer: short catalog file body".into(),
        ));
    }
    let uid = u32::from_be_bytes(body[32..36].try_into().unwrap());
    let gid = u32::from_be_bytes(body[36..40].try_into().unwrap());
    let mode = u16::from_be_bytes(body[42..44].try_into().unwrap());
    Ok((uid, gid, mode))
}

/// Insert a hard-link "indirect node" record. See [`encode_hardlink_body`]
/// for the on-disk shape and chain semantics. `prev_link_cnid` /
/// `next_link_cnid` are CNIDs of the surrounding hlnk records in the
/// chain; `0` marks the head/tail.
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_hardlink_entry(
    writer: &mut Writer,
    parent_id: u32,
    name: &UniStr,
    file_id: u32,
    inode_cnid: u32,
    prev_link_cnid: u32,
    next_link_cnid: u32,
) -> Result<()> {
    if name.code_units.is_empty() {
        return Err(crate::Error::InvalidArgument(
            "hfs+ writer: hard-link name must not be empty".into(),
        ));
    }
    check_name_len(name)?;
    if !writer.is_dir(parent_id) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: parent CNID {parent_id} is not a directory"
        )));
    }
    let key = OwnedKey {
        parent_id,
        name: name.clone(),
    };
    if writer.catalog.contains_key(&key) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: entry {:?} already exists under CNID {parent_id}",
            name.to_string_lossy()
        )));
    }
    let body = encode_hardlink_body(
        file_id,
        inode_cnid,
        prev_link_cnid,
        next_link_cnid,
        writer.create_date,
    );
    writer.catalog.insert(key, body);
    let thread = encode_thread_body(REC_FILE_THREAD, parent_id, name);
    writer.catalog.insert(OwnedKey::thread(file_id), thread);
    writer.bump_valence(parent_id, 1)?;
    Ok(())
}

/// Encode a hard-link "indirect node" catalog file body. Same 248-byte
/// shape as `encode_file_body`, with these hardlink-specific values:
/// * FileInfo tags: (`'hlnk'`, `'hfs+'`)
/// * `HFSPlusBSDInfo.special` = the iNode file's CNID
/// * `HFSPlusBSDInfo.ownerID` = previous link CNID (0 if first in chain)
/// * `HFSPlusBSDInfo.groupID` = next link CNID (0 if last in chain)
/// * `HFSPlusBSDInfo.ownerFlags` = `UF_IMMUTABLE` (`0x02`) — Apple
///   marks hlnks immutable since their bytes are owned by the iNode.
/// * `HFSPlusBSDInfo.fileMode` = `S_IFREG | 0o444` — the hlnk record
///   itself reports read-only; the real mode lives on the iNode.
/// * `FileInfo.finderFlags` = `kHasBeenInited` (`0x0100`)
///
/// fsck.hfsplus walks the chain through `ownerID` / `groupID`, not by
/// scanning siblings, so missing or zeroed chain pointers cause it
/// to under-count links and report "Incorrect number of file hard
/// links". The owner/group fields are not the file's real uid/gid —
/// userspace pulls those from the iNode.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_hardlink_body(
    file_id: u32,
    inode_cnid: u32,
    prev_link_cnid: u32,
    next_link_cnid: u32,
    create_date: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(248);
    out.extend_from_slice(&REC_FILE.to_be_bytes());
    // flags = kHFSHasLinkChainMask (0x0020) | kHFSThreadExistsMask
    // (0x0002). Apple sets both on every hlnk record — fsck uses
    // ThreadExists to skip the lookup when walking the chain.
    out.extend_from_slice(&0x0022u16.to_be_bytes()); // flags
    out.extend_from_slice(&0u32.to_be_bytes()); // reserved1
    out.extend_from_slice(&file_id.to_be_bytes());
    for _ in 0..5 {
        out.extend_from_slice(&create_date.to_be_bytes());
    }
    // BSDInfo: hijacked layout for hlnk records (see fn doc).
    out.extend_from_slice(&prev_link_cnid.to_be_bytes()); // ownerID
    out.extend_from_slice(&next_link_cnid.to_be_bytes()); // groupID
    out.push(0); // adminFlags
    out.push(0x02); // ownerFlags = UF_IMMUTABLE
    out.extend_from_slice(&(m::S_IFREG | 0o444u16).to_be_bytes()); // fileMode
    out.extend_from_slice(&inode_cnid.to_be_bytes()); // special = iNode CNID
    // FileInfo: fileType "hlnk", creator "hfs+", finderFlags = kHasBeenInited.
    out.extend_from_slice(b"hlnk");
    out.extend_from_slice(b"hfs+");
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // finderFlags
    out.extend_from_slice(&[0u8; 6]); // location(4) + reservedField(2)
    // ExtendedFileInfo
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&0u32.to_be_bytes()); // textEncoding
    out.extend_from_slice(&0u32.to_be_bytes()); // reserved2
    encode_fork(&ForkData::default(), &mut out);
    encode_fork(&ForkData::default(), &mut out);
    debug_assert_eq!(out.len(), 248);
    out
}

/// Promote an existing file to a hard-link pair.
///
/// On entry: `(src_parent, src_name)` names a regular file (not a
/// symlink, not already an hlnk) in the catalog, and `(dst_parent,
/// dst_name)` is an unused name in an existing directory.
///
/// On success:
/// * a fresh `iNode<N>` file lives in the HFS+ private-data directory
///   carrying the source's data fork (no bytes are moved on disk —
///   the catalog is the only thing that changes);
/// * the source entry is overwritten with an `hlnk`/`hfs+` indirect
///   record pointing at `N`;
/// * the destination entry is created as a second `hlnk`/`hfs+`
///   indirect record also pointing at `N`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn promote_to_hardlink(
    writer: &mut Writer,
    src_parent: u32,
    src_name: &UniStr,
    dst_parent: u32,
    dst_name: &UniStr,
) -> Result<u32> {
    // Forbid self-link: a hard link to itself would corrupt the catalog.
    if src_parent == dst_parent
        && compare_unistr(src_name, dst_name, writer.case_sensitive) == std::cmp::Ordering::Equal
    {
        return Err(crate::Error::InvalidArgument(
            "hfs+ writer: source and destination hard-link paths are the same".into(),
        ));
    }
    if !writer.is_dir(dst_parent) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: destination parent CNID {dst_parent} is not a directory"
        )));
    }
    let dst_key = OwnedKey {
        parent_id: dst_parent,
        name: dst_name.clone(),
    };
    if writer.catalog.contains_key(&dst_key) {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: destination {:?} already exists",
            dst_name.to_string_lossy()
        )));
    }
    let src_key = OwnedKey {
        parent_id: src_parent,
        name: src_name.clone(),
    };
    let src_body = writer.catalog.get(&src_key).ok_or_else(|| {
        crate::Error::InvalidArgument(format!(
            "hfs+ writer: source {:?} not found under CNID {src_parent}",
            src_name.to_string_lossy()
        ))
    })?;
    if src_body.len() < 248 || i16::from_be_bytes([src_body[0], src_body[1]]) != REC_FILE {
        return Err(crate::Error::InvalidArgument(
            "hfs+ writer: hard-link source must be an existing regular file".into(),
        ));
    }
    // Reject symlinks and already-hardlink sources.
    let mut file_type = [0u8; 4];
    file_type.copy_from_slice(&src_body[48..52]);
    let mut creator = [0u8; 4];
    creator.copy_from_slice(&src_body[52..56]);
    if &file_type == b"slnk" {
        return Err(crate::Error::Unsupported(
            "hfs+ writer: hard-linking a symbolic link is not supported".into(),
        ));
    }
    if &file_type == b"hlnk" && &creator == b"hfs+" {
        return Err(crate::Error::Unsupported(
            "hfs+ writer: hard-linking an existing hard-link entry is not supported".into(),
        ));
    }
    let src_file_id = u32::from_be_bytes(src_body[8..12].try_into().unwrap());
    let (uid, gid, mode_full) = extract_file_perms(src_body)?;
    let src_fork = extract_file_fork(src_body)?;
    // The iNode keeps the content date of the file it takes over.
    let src_mod_date = u32::from_be_bytes(src_body[16..20].try_into().unwrap());
    let src_body_clone = src_body.clone();

    // Lazily create the private-data directory. After this call the
    // directory's CNID is in `writer.private_dir_cnid`.
    let private_dir = ensure_private_dir(writer)?;

    // Allocate the iNode catalog file's CNID. Per Apple's hardlink
    // convention (visible from a native HFS+ volume with hardlinks),
    // the iNode "number" carried by each `hlnk` record in
    // `HFSPlusBSDInfo.special` is the iNode file's CNID, and its
    // catalog name is `iNode<CNID>` — *not* a parallel counter. fsck
    // walks PD's children, parses the name suffix back into a CNID,
    // and cross-checks the special field. A separate counter desyncs
    // the two and fsck under-counts the chain.
    let inode_cnid = writer.next_cnid;
    let link_inode = inode_cnid;
    writer.next_cnid = writer
        .next_cnid
        .checked_add(1)
        .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;

    // Build the iNode<N> file. Re-use the source's data fork verbatim —
    // no bytes change on disk — but rebuild the body with the new
    // file_id so the catalog stays consistent.
    //
    // Apple's hardlink convention (verified against a native HFS+
    // image with hardlinks):
    // * iNode file name = `iNode<CNID>` (decimal CNID of this very
    //   file). fsck parses the suffix back to find the iNode and
    //   cross-check against the `special` field of each hlnk.
    // * `FileInfo.fileType` / `FileInfo.creator` are ZEROED — the
    //   iNode is not a user-facing file and carries no Finder tags.
    //   ('iNod'/'hfs+' tags would mark it as a Finder-recognised
    //   document type, which it isn't.)
    // * Flags: `kHFSHasLinkChainMask (0x0020)` + `kHFSThreadExistsMask
    //   (0x0002)` + Apple's iNode-marker bit `0x0080`. fsck rejects
    //   the iNode as "not a real hardlink target" if the marker bit
    //   is missing and reports "Incorrect number of file hard links".
    // * `BSDInfo.special` = link count (= number of hlnk records
    //   pointing at this iNode).
    let inode_name_str = format!("iNode{link_inode}");
    let inode_name = UniStr::from_str_lossy(&inode_name_str);
    // iNode side of a hard link: `BSDInfo.special` carries the link
    // count (one for the src hlnk, one for the dst — i.e. 2 right
    // after promotion). `encode_file_body` takes it directly now.
    let mut inode_body = encode_file_body(
        inode_cnid,
        mode_full,
        uid,
        gid,
        writer.create_date,
        src_mod_date,
        [0u8; 4], // fileType (zero — Apple convention)
        [0u8; 4], // creator
        &src_fork,
        2,
    );
    inode_body[2..4].copy_from_slice(&0x00a2u16.to_be_bytes());
    // The "reserved1" slot at body[4..8] in HFSPlusCatalogFile is
    // overloaded by Apple's hardlink convention as `firstLinkChainID`
    // — the CNID of the first hlnk in the chain. fsck reads this
    // when verifying iNodes ("Error getting first link ID for inode
    // = N" / "first link ID = 0 is < 16" debug output if missing).
    // src_file_id is our head hlnk (chain prev = 0).
    inode_body[4..8].copy_from_slice(&src_file_id.to_be_bytes());
    writer.catalog.insert(
        OwnedKey {
            parent_id: private_dir,
            name: inode_name.clone(),
        },
        inode_body,
    );
    writer.catalog.insert(
        OwnedKey::thread(inode_cnid),
        encode_thread_body(REC_FILE_THREAD, private_dir, &inode_name),
    );
    writer.bump_valence(private_dir, 1)?;

    // If the source file had spilled extents, re-key them under the
    // iNode CNID instead of the old source CNID.
    if src_file_id != inode_cnid {
        let stolen_keys: Vec<(u8, u32, u32)> = writer
            .overflow_extents
            .range((FORK_DATA, src_file_id, 0)..=(FORK_DATA, src_file_id, u32::MAX))
            .map(|(k, _)| *k)
            .collect();
        for k in stolen_keys {
            if let Some(group) = writer.overflow_extents.remove(&k) {
                writer
                    .overflow_extents
                    .insert((FORK_DATA, inode_cnid, k.2), group);
            }
        }
    }

    // Allocate the destination's CNID up-front so we can wire the
    // chain pointers symmetrically. Chain order: src → dst (src is the
    // head, dst is the tail). The iNode itself doesn't sit in the
    // doubly-linked chain; it just carries the link count.
    let dst_cnid = writer.next_cnid;
    writer.next_cnid = writer
        .next_cnid
        .checked_add(1)
        .ok_or_else(|| crate::Error::Unsupported("hfs+: CNID space exhausted".into()))?;

    // Replace the source entry with an hlnk record (head of chain:
    // prev=0, next=dst_cnid). We do this in place (same catalog key)
    // by overwriting the stored body — preserves the existing source
    // file_id (its CNID), which keeps any open thread record under
    // that CNID valid.
    let _ = src_body_clone; // anchored for safety; no longer needed.
    let _ = (mode_full, uid, gid); // permissions live on the iNode, not the hlnks.
    let src_hlnk = encode_hardlink_body(
        src_file_id,
        inode_cnid,
        0,        // prev: head of chain
        dst_cnid, // next: dst hlnk
        writer.create_date,
    );
    writer.catalog.insert(src_key, src_hlnk);

    // Create the destination hlnk record (tail of chain: prev=src,
    // next=0).
    insert_hardlink_entry(
        writer,
        dst_parent,
        dst_name,
        dst_cnid,
        inode_cnid,
        src_file_id, // prev: src hlnk
        0,           // next: tail
    )?;

    // Mark every directory that now contains a hardlink-chain entry
    // with kHFSHasChildLinkMask (0x0040). Apple's HFS+ driver and
    // fsck propagate this up: Private Data holds the iNode (which has
    // HasLinkChain), and src_parent / dst_parent each hold an hlnk
    // (which has HasLinkChain). Without these bits the structural
    // walk reports "out of order" on the Private Data directory.
    set_folder_flag(writer, private_dir, 0x0040)?;
    set_folder_flag(writer, src_parent, 0x0040)?;
    if dst_parent != src_parent {
        set_folder_flag(writer, dst_parent, 0x0040)?;
    }

    Ok(link_inode)
}

/// Set bits in the flags field of the folder record for `cnid`. Used to
/// propagate `kHFSHasChildLinkMask` after a hardlink is created.
pub(crate) fn set_folder_flag(writer: &mut Writer, cnid: u32, mask: u16) -> Result<()> {
    // Find the folder record by walking via the thread (cnid → parent + name).
    let thread_key = OwnedKey::thread(cnid);
    let Some(thread_body) = writer.catalog.get(&thread_key).cloned() else {
        return Ok(()); // root sometimes has its own thread layout; skip.
    };
    if thread_body.len() < 8 {
        return Ok(());
    }
    let parent_parent = u32::from_be_bytes(thread_body[4..8].try_into().unwrap());
    let (name, _) = UniStr::decode(&thread_body[8..])?;
    let folder_key = OwnedKey {
        parent_id: parent_parent,
        name,
    };
    let Some(body) = writer.catalog.get_mut(&folder_key) else {
        return Ok(());
    };
    if body.len() < 4 || i16::from_be_bytes([body[0], body[1]]) != REC_FOLDER {
        return Ok(());
    }
    let cur = u16::from_be_bytes([body[2], body[3]]);
    body[2..4].copy_from_slice(&(cur | mask).to_be_bytes());
    Ok(())
}

/// Remove an entry and (for files) free its data fork.
pub(crate) fn remove_entry(writer: &mut Writer, parent_id: u32, name: &UniStr) -> Result<()> {
    let key = OwnedKey {
        parent_id,
        name: name.clone(),
    };
    let body = writer.catalog.get(&key).ok_or_else(|| {
        crate::Error::InvalidArgument(format!(
            "hfs+ writer: no entry {:?} under CNID {parent_id}",
            name.to_string_lossy()
        ))
    })?;
    if body.len() < 2 {
        return Err(crate::Error::InvalidImage(
            "hfs+ writer: short catalog body".into(),
        ));
    }
    let rec_type = i16::from_be_bytes([body[0], body[1]]);
    let cnid = match rec_type {
        REC_FOLDER => {
            let valence = u32::from_be_bytes(body[4..8].try_into().unwrap());
            if valence != 0 {
                return Err(crate::Error::InvalidArgument(format!(
                    "hfs+ writer: directory {:?} not empty ({valence} children)",
                    name.to_string_lossy()
                )));
            }
            u32::from_be_bytes(body[8..12].try_into().unwrap())
        }
        REC_FILE => {
            let cnid = u32::from_be_bytes(body[8..12].try_into().unwrap());
            // Free both forks. An HFSPlusCatalogFile carries dataFork at
            // offset 88 and rsrcFork immediately after it at 168, each an
            // 80-byte HFSPlusForkData; forgetting the resource fork leaks
            // its blocks (and its extents-overflow records) for the life
            // of the volume.
            let mut to_free: Vec<(u32, u32)> = Vec::new();
            for fork_off in [88usize, 88 + FORK_DATA_SIZE] {
                if body.len() < fork_off + FORK_DATA_SIZE {
                    continue;
                }
                let mut buf = [0u8; FORK_DATA_SIZE];
                buf.copy_from_slice(&body[fork_off..fork_off + FORK_DATA_SIZE]);
                for ext in &ForkData::decode(&buf).extents {
                    if ext.block_count != 0 {
                        to_free.push((ext.start_block, ext.block_count));
                    }
                }
            }
            for (start, count) in to_free {
                writer.free(start, count);
            }
            // Drain any spilled extents-overflow records for this file
            // and free the blocks they describe — for both fork types.
            for fork_type in [FORK_DATA, FORK_RESOURCE] {
                let overflow_keys: Vec<(u8, u32, u32)> = writer
                    .overflow_extents
                    .range((fork_type, cnid, 0)..=(fork_type, cnid, u32::MAX))
                    .map(|(k, _)| *k)
                    .collect();
                for key in overflow_keys {
                    if let Some(group) = writer.overflow_extents.remove(&key) {
                        for ext in &group {
                            if ext.block_count == 0 {
                                continue;
                            }
                            writer.free(ext.start_block, ext.block_count);
                        }
                    }
                }
            }
            cnid
        }
        _ => {
            return Err(crate::Error::InvalidArgument(format!(
                "hfs+ writer: entry {:?} is a thread record (cannot remove)",
                name.to_string_lossy()
            )));
        }
    };
    writer.catalog.remove(&key);
    writer.catalog.remove(&OwnedKey::thread(cnid));
    // Orphaned attribute records would fail fsck ("Orphaned extended
    // attribute") and leak an extent-based value's blocks.
    remove_all_attrs(writer, cnid)?;
    writer.bump_valence(parent_id, -1)?;
    Ok(())
}

/// Reject a catalog name longer than `HFSUniStr255` can hold — encoding
/// would otherwise truncate it silently.
fn check_name_len(name: &UniStr) -> Result<()> {
    if name.code_units.len() > super::unicode::MAX_NAME_UNITS {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+ writer: name {:?} is {} UTF-16 code units; HFS+ allows {}",
            name.to_string_lossy(),
            name.code_units.len(),
            super::unicode::MAX_NAME_UNITS
        )));
    }
    Ok(())
}

// ----------------------------------------------------------------------
// Resource forks and extended attributes
// ----------------------------------------------------------------------

/// Byte offset of the resource fork's `HFSPlusForkData` in a file record.
pub(crate) const RSRC_FORK_OFF: usize = 88 + FORK_DATA_SIZE;

/// `kHFSHasAttributesMask` in a catalog record's `flags`.
pub(crate) const FLAG_HAS_ATTRIBUTES: u16 = 0x0004;
/// `kHFSHasSecurityMask` in a catalog record's `flags`.
pub(crate) const FLAG_HAS_SECURITY: u16 = 0x0008;
/// The ACL attribute whose presence `kHFSHasSecurityMask` advertises.
pub(crate) const SECURITY_ATTR: &str = "com.apple.system.Security";

/// Free every block of `fork` (inline extents) plus the overflow
/// records queued for `(fork_type, file_id)`.
pub(crate) fn free_fork(writer: &mut Writer, fork: &ForkData, fork_type: u8, file_id: u32) {
    for ext in &fork.extents {
        if ext.block_count != 0 {
            writer.free(ext.start_block, ext.block_count);
        }
    }
    let keys: Vec<(u8, u32, u32)> = writer
        .overflow_extents
        .range((fork_type, file_id, 0)..=(fork_type, file_id, u32::MAX))
        .map(|(k, _)| *k)
        .collect();
    for k in keys {
        if let Some(group) = writer.overflow_extents.remove(&k) {
            for ext in &group {
                if ext.block_count != 0 {
                    writer.free(ext.start_block, ext.block_count);
                }
            }
        }
    }
}

/// Largest single device write when streaming fork data.
const STREAM_CHUNK: usize = 1 << 20;

/// Allocate up to `len` bytes' worth of blocks as a run list and stream
/// `src` into them, zero-padding the tail block. Returns the runs in
/// order. Shared by data/resource forks and extent-based xattrs.
fn stream_into_runs<R: Read + ?Sized>(
    writer: &mut Writer,
    dev: &mut dyn BlockDevice,
    src: &mut R,
    len: u64,
) -> Result<(Vec<ExtentDescriptor>, u32)> {
    let bs = u64::from(writer.block_size);
    let total_blocks = u32::try_from(len.div_ceil(bs)).map_err(|_| {
        crate::Error::InvalidArgument("hfs+ writer: fork size overflows u32 blocks".into())
    })?;
    if u64::from(total_blocks) > u64::from(writer.free_blocks) {
        return Err(crate::Error::Unsupported(format!(
            "hfs+ writer: out of space ({} free blocks, need {total_blocks})",
            writer.free_blocks
        )));
    }
    let mut runs: Vec<ExtentDescriptor> = Vec::new();
    let mut remaining = total_blocks;
    while remaining > 0 {
        let run = match writer.allocate_largest_run(remaining) {
            Ok(r) => r,
            Err(e) => {
                for r in &runs {
                    writer.free(r.start_block, r.block_count);
                }
                return Err(e);
            }
        };
        remaining -= run.block_count;
        runs.push(run);
    }
    let result = (|| -> Result<()> {
        // Sized to the allocation, so a tiny file doesn't pay for (and
        // zero) a large scratch buffer, and a big one moves in
        // `STREAM_CHUNK` writes.
        let span = u64::from(total_blocks) * bs;
        let mut buf = vec![0u8; span.min(STREAM_CHUNK as u64) as usize];
        let mut written: u64 = 0;
        for run in &runs {
            let run_end = u64::from(run.start_block + run.block_count) * bs;
            let mut off = u64::from(run.start_block) * bs;
            while off < run_end {
                let want = ((run_end - off).min(buf.len() as u64)) as usize;
                let data_left = len - written;
                let take = (data_left.min(want as u64)) as usize;
                let mut filled = 0;
                while filled < take {
                    let n = src.read(&mut buf[filled..take]).map_err(crate::Error::Io)?;
                    if n == 0 {
                        return Err(crate::Error::InvalidArgument(format!(
                            "hfs+ writer: source ended early at {} of {len} bytes",
                            written + filled as u64
                        )));
                    }
                    filled += n;
                }
                // Zero the slack after the data (a reused block may hold
                // stale bytes).
                buf[take..want].fill(0);
                dev.write_at(off, &buf[..want])?;
                off += want as u64;
                written += take as u64;
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        for r in &runs {
            writer.free(r.start_block, r.block_count);
        }
        return Err(e);
    }
    Ok((runs, total_blocks))
}

/// Stream `len` bytes into a new fork of `fork_type` for `file_id`,
/// queueing extents-overflow records past the eight inline extents.
pub(crate) fn stream_fork_to_blocks<R: Read + ?Sized>(
    writer: &mut Writer,
    dev: &mut dyn BlockDevice,
    src: &mut R,
    len: u64,
    file_id: u32,
    fork_type: u8,
) -> Result<ForkData> {
    if fork_type == FORK_DATA {
        return stream_data_to_blocks(writer, dev, src, len, file_id);
    }
    if len == 0 {
        return Ok(ForkData::default());
    }
    let (runs, total_blocks) = stream_into_runs(writer, dev, src, len)?;
    let mut extents = [ExtentDescriptor::default(); FORK_EXTENT_COUNT];
    for (slot, ext) in extents.iter_mut().zip(runs.iter()) {
        *slot = *ext;
    }
    if runs.len() > FORK_EXTENT_COUNT {
        record_fork_overflow(
            writer,
            fork_type,
            file_id,
            &extents,
            &runs[FORK_EXTENT_COUNT..],
        );
    }
    Ok(ForkData {
        logical_size: len,
        clump_size: writer.block_size,
        total_blocks,
        extents,
    })
}

/// Iterate the keys of every record (all segments) of attribute `name`
/// on `file_id`.
fn attr_record_keys(writer: &Writer, file_id: u32, name: &[u16]) -> Vec<AttrMapKey> {
    let lo = (file_id, name.to_vec(), 0u32);
    let hi = (file_id, name.to_vec(), u32::MAX);
    writer
        .attrs
        .range(lo..=hi)
        .map(|(k, _)| k.clone())
        .collect()
}

/// Remove attribute `name` from `file_id`, freeing the blocks of an
/// extent-based value. Returns whether anything was removed.
pub(crate) fn remove_attr(writer: &mut Writer, file_id: u32, name: &[u16]) -> Result<bool> {
    let keys = attr_record_keys(writer, file_id, name);
    if keys.is_empty() {
        return Ok(false);
    }
    for k in keys {
        let Some(body) = writer.attrs.remove(&k) else {
            continue;
        };
        free_attr_record_blocks(writer, &body)?;
    }
    Ok(true)
}

fn free_attr_record_blocks(writer: &mut Writer, body: &[u8]) -> Result<()> {
    if body.len() < 4 {
        return Ok(());
    }
    match u32::from_be_bytes(body[0..4].try_into().unwrap()) {
        super::attributes::REC_FORK_DATA => {
            if let super::attributes::AttrRecord::Fork { fork } =
                super::attributes::AttrRecord::decode(body)?
            {
                for e in &fork.extents {
                    if e.block_count != 0 {
                        writer.free(e.start_block, e.block_count);
                    }
                }
            }
        }
        super::attributes::REC_EXTENTS => {
            for e in &super::attributes::decode_extents_body(body)? {
                if e.block_count != 0 {
                    writer.free(e.start_block, e.block_count);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Drop every attribute of `file_id` (used when the entry is removed).
pub(crate) fn remove_all_attrs(writer: &mut Writer, file_id: u32) -> Result<()> {
    let keys: Vec<AttrMapKey> = writer
        .attrs
        .range((file_id, Vec::new(), 0)..(file_id.saturating_add(1), Vec::new(), 0))
        .map(|(k, _)| k.clone())
        .filter(|k| k.0 == file_id)
        .collect();
    for k in keys {
        if let Some(body) = writer.attrs.remove(&k) {
            free_attr_record_blocks(writer, &body)?;
        }
    }
    Ok(())
}

/// Store attribute `name` = `value` on `file_id`, replacing any previous
/// value. Values up to [`super::attributes::max_inline_attr_size`] are
/// stored inline (`kHFSPlusAttrInlineData`), larger ones in their own
/// extents (`kHFSPlusAttrForkData`, plus `kHFSPlusAttrExtents` records
/// past eight runs) — the same split xnu makes.
pub(crate) fn set_attr(
    writer: &mut Writer,
    dev: &mut dyn BlockDevice,
    file_id: u32,
    name: &[u16],
    value: &[u8],
) -> Result<()> {
    if name.is_empty() || name.len() > super::attributes::MAX_ATTR_NAME_UNITS {
        return Err(crate::Error::InvalidArgument(format!(
            "hfs+: xattr name must be 1..={} UTF-16 code units (got {})",
            super::attributes::MAX_ATTR_NAME_UNITS,
            name.len()
        )));
    }
    if u32::try_from(value.len()).is_err() || value.len() > i32::MAX as usize {
        return Err(crate::Error::Unsupported(format!(
            "hfs+: xattr value of {} bytes exceeds the HFS+ limit (2 GiB - 1)",
            value.len()
        )));
    }
    let max_inline = super::attributes::max_inline_attr_size(writer.attr_node_size);
    // Allocate the new value before dropping the old one, so a failure
    // (out of space) leaves the previous value intact.
    let mut new_records: Vec<(AttrMapKey, Vec<u8>)> = Vec::new();
    if value.len() <= max_inline {
        new_records.push((
            (file_id, name.to_vec(), 0),
            super::attributes::encode_inline_body(value),
        ));
    } else {
        let mut cursor = std::io::Cursor::new(value);
        let (runs, total_blocks) = stream_into_runs(writer, dev, &mut cursor, value.len() as u64)?;
        let mut fork = ForkData {
            logical_size: value.len() as u64,
            clump_size: 0,
            total_blocks,
            extents: [ExtentDescriptor::default(); FORK_EXTENT_COUNT],
        };
        for (slot, ext) in fork.extents.iter_mut().zip(runs.iter()) {
            *slot = *ext;
        }
        let mut body = Vec::with_capacity(88);
        body.extend_from_slice(&super::attributes::REC_FORK_DATA.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        encode_fork(&fork, &mut body);
        new_records.push(((file_id, name.to_vec(), 0), body));
        let mut start: u32 = runs
            .iter()
            .take(FORK_EXTENT_COUNT)
            .map(|e| e.block_count)
            .sum();
        for chunk in runs[runs.len().min(FORK_EXTENT_COUNT)..].chunks(FORK_EXTENT_COUNT) {
            let mut body = Vec::with_capacity(72);
            body.extend_from_slice(&super::attributes::REC_EXTENTS.to_be_bytes());
            body.extend_from_slice(&0u32.to_be_bytes());
            for i in 0..FORK_EXTENT_COUNT {
                let e = chunk.get(i).copied().unwrap_or_default();
                body.extend_from_slice(&e.start_block.to_be_bytes());
                body.extend_from_slice(&e.block_count.to_be_bytes());
            }
            new_records.push(((file_id, name.to_vec(), start), body));
            start += chunk.iter().map(|e| e.block_count).sum::<u32>();
        }
    }
    remove_attr(writer, file_id, name)?;
    for (k, v) in new_records {
        writer.attrs.insert(k, v);
    }
    Ok(())
}

/// Read attribute `name` of `file_id`, following extent-based storage.
pub(crate) fn get_attr(
    writer: &Writer,
    dev: &mut dyn BlockDevice,
    file_id: u32,
    name: &[u16],
) -> Result<Option<Vec<u8>>> {
    let Some(first) = writer.attrs.get(&(file_id, name.to_vec(), 0)) else {
        return Ok(None);
    };
    let keys = attr_record_keys(writer, file_id, name);
    let extents = keys
        .iter()
        .filter(|k| k.2 != 0)
        .map(|k| writer.attrs[k].as_slice());
    attr_value(dev, writer.block_size, first, extents).map(Some)
}

/// Value of one attribute from its record bodies: `first` is the
/// `startBlock == 0` record (inline data or fork data), `extents` the
/// bodies of its `HFSPlusAttrExtents` continuation records in key order.
/// Shared by the in-memory view ([`get_attr`]) and the on-disk reader.
pub(crate) fn attr_value<'b>(
    dev: &mut dyn BlockDevice,
    block_size: u32,
    first: &[u8],
    extents: impl Iterator<Item = &'b [u8]>,
) -> Result<Vec<u8>> {
    match super::attributes::AttrRecord::decode(first)? {
        super::attributes::AttrRecord::Inline { data } => Ok(data),
        super::attributes::AttrRecord::Fork { fork } => {
            let mut extra: Vec<ExtentDescriptor> = Vec::new();
            for body in extents {
                extra.extend(
                    super::attributes::decode_extents_body(body)?
                        .into_iter()
                        .filter(|e| e.block_count != 0),
                );
            }
            let reader = if extra.is_empty() {
                ForkReader::from_inline(&fork, block_size, "xattr")?
            } else {
                ForkReader::from_inline_plus_overflow(&fork, &extra, block_size, "xattr")?
            };
            // Bound the claimed size by the fork's own extents (and the
            // device) before allocating for it.
            let len = super::fork_alloc_len(dev, &fork, &reader, "xattr")?;
            let mut buf = vec![0u8; len];
            reader.read(dev, 0, &mut buf)?;
            Ok(buf)
        }
    }
}

/// Names of every attribute stored for `file_id`, in B-tree order.
pub(crate) fn list_attr_names(writer: &Writer, file_id: u32) -> Vec<Vec<u16>> {
    writer
        .attrs
        .range((file_id, Vec::new(), 0)..(file_id.saturating_add(1), Vec::new(), 0))
        .filter(|(k, _)| k.0 == file_id && k.2 == 0)
        .map(|(k, _)| k.1.clone())
        .collect()
}

/// Set / clear `kHFSHasAttributesMask` and `kHFSHasSecurityMask` on every
/// file and folder record from the attribute map.
fn sync_attribute_flags(writer: &mut Writer) {
    let security: Vec<u16> = SECURITY_ATTR.encode_utf16().collect();
    let mut with_attrs: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut with_security: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for (fid, name, _) in writer.attrs.keys() {
        with_attrs.insert(*fid);
        if *name == security {
            with_security.insert(*fid);
        }
    }
    for (_, body) in writer.catalog.iter_mut() {
        if body.len() < 12 {
            continue;
        }
        let rt = i16::from_be_bytes([body[0], body[1]]);
        if rt != REC_FILE && rt != REC_FOLDER {
            continue;
        }
        let cnid = u32::from_be_bytes(body[8..12].try_into().unwrap());
        let mut flags = u16::from_be_bytes([body[2], body[3]]);
        flags &= !(FLAG_HAS_ATTRIBUTES | FLAG_HAS_SECURITY);
        if with_attrs.contains(&cnid) {
            flags |= FLAG_HAS_ATTRIBUTES;
        }
        if with_security.contains(&cnid) {
            flags |= FLAG_HAS_SECURITY;
        }
        body[2..4].copy_from_slice(&flags.to_be_bytes());
    }
}

/// Grow (or create) the attributes B-tree fork so it holds `needed_nodes`
/// nodes, rounding a fresh fork up to the B-tree clump size.
fn grow_attributes_fork(writer: &mut Writer, needed_nodes: u32) -> Result<()> {
    let ns = writer.attr_node_size;
    let bs = writer.block_size;
    let fresh = writer.attributes_file.total_blocks == 0;
    let mut needed_blocks = blocks_for_nodes(needed_nodes.max(1), ns, bs)?;
    if fresh {
        let clump = btree_clump_size(writer.total_blocks, bs, ns);
        writer.attributes_file.clump_size = clump;
        needed_blocks = needed_blocks.max(clump.div_ceil(bs));
    }
    if needed_blocks <= writer.attributes_file.total_blocks {
        return Ok(());
    }
    let extra = needed_blocks - writer.attributes_file.total_blocks;
    refuse_growing_overflowed(&writer.attributes_file, "attributes")?;
    if !fresh
        && !writer
            .attributes_file
            .extents
            .iter()
            .any(|e| e.block_count == 0)
    {
        // Checked before allocating, so a refusal leaves the bitmap alone.
        return Err(crate::Error::Unsupported(
            "hfs+ writer: attributes fork needs more than 8 extents".into(),
        ));
    }
    // A fresh tree should not starve user data: fall back to the bare
    // minimum when the clump-rounded size doesn't fit.
    let start = match writer.allocate(extra) {
        Ok(s) => s,
        Err(e) => {
            if !fresh {
                return Err(e);
            }
            let min = blocks_for_nodes(needed_nodes.max(1), ns, bs)?;
            let s = writer.allocate(min).map_err(|_| {
                crate::Error::Unsupported(format!(
                    "hfs+ writer: no contiguous room for the attributes B-tree \
                     ({min} blocks); reserve it at format time with \
                     FormatOpts::attributes_nodes or size the volume larger"
                ))
            })?;
            writer.attributes_file.extents[0] = ExtentDescriptor {
                start_block: s,
                block_count: min,
            };
            writer.attributes_file.total_blocks = min;
            writer.attributes_file.logical_size = u64::from(min) * u64::from(bs);
            return Ok(());
        }
    };
    let slot = writer
        .attributes_file
        .extents
        .iter()
        .position(|e| e.block_count == 0)
        .ok_or_else(|| {
            crate::Error::Unsupported(
                "hfs+ writer: attributes fork needs more than 8 extents".into(),
            )
        })?;
    writer.attributes_file.extents[slot] = ExtentDescriptor {
        start_block: start,
        block_count: extra,
    };
    writer.attributes_file.total_blocks += extra;
    writer.attributes_file.logical_size =
        u64::from(writer.attributes_file.total_blocks) * u64::from(bs);
    Ok(())
}

/// Serialise the attributes B-tree, creating / growing its fork as
/// needed. `None` when the volume has neither an attributes file nor
/// any attribute to store.
fn build_attributes_tree(writer: &mut Writer) -> Result<Option<Vec<Vec<u8>>>> {
    if writer.attrs.is_empty() && writer.attributes_file.total_blocks == 0 {
        return Ok(None);
    }
    let ns = writer.attr_node_size;
    let records = |w: &Writer| -> Vec<PackedRecord> {
        w.attrs
            .iter()
            .map(|((fid, name, sb), body)| PackedRecord {
                key: super::attributes::encode_attr_key(*fid, name, *sb),
                body: body.clone(),
            })
            .collect()
    };
    let capacity = |w: &Writer| -> u32 {
        (u64::from(w.attributes_file.total_blocks) * u64::from(w.block_size) / u64::from(ns)) as u32
    };
    let mut built = build_btree(records(writer), ns, capacity(writer))?;
    if built.nodes.len() as u32 > capacity(writer) {
        grow_attributes_fork(writer, built.nodes.len() as u32)?;
        built = build_btree(records(writer), ns, capacity(writer))?;
    }
    let mut nodes = built.nodes;
    if let Some(header) = nodes.first_mut() {
        let h = NODE_DESCRIPTOR_SIZE;
        // maxKeyLength 266, btreeType 0, keyCompareType 0 (xnu compares
        // attribute keys itself), BigKeys | VariableIndexKeys — exactly
        // what newfs_hfs writes.
        header[h + 20..h + 22]
            .copy_from_slice(&super::attributes::ATTR_MAX_KEY_LENGTH.to_be_bytes());
        header[h + 32..h + 36].copy_from_slice(&writer.attributes_file.clump_size.to_be_bytes());
        header[h + 36] = 0;
        header[h + 37] = 0;
        header[h + 38..h + 42].copy_from_slice(&6u32.to_be_bytes());
    }
    Ok(Some(nodes))
}

// ----------------------------------------------------------------------
// Flush
// ----------------------------------------------------------------------

/// Serialise the in-memory state (catalog tree, extents-overflow tree,
/// allocation bitmap, volume header) to disk. Idempotent: calling it
/// twice is a no-op after the first success.
///
/// ## Journal routing (Path A for `flush`)
///
/// On a volume whose on-disk journal header was already valid at flush
/// entry — i.e. a re-opened, journaled HFS+ image — the metadata writes
/// (catalog B-tree pages, extents-overflow pages, allocation bitmap
/// blocks, primary VH at offset 1024, alternate VH near end-of-volume)
/// are collected into a single `FlushSink::Buffered` batch and committed
/// through `JournalLog::commit`. The journal-commit sequence (write tx
/// body → advance `end` → apply blocks → advance `start = end`) means a
/// crash mid-flush leaves the transaction on disk and the next
/// `journal::replay` re-applies it.
///
/// On a fresh-build flush — when `JournalLog::load`
/// returns `None` because the on-disk journal header doesn't exist yet —
/// writes go straight through. The journal stub itself, including the
/// initial journal header, is written in this same flush pass (its
/// existence and validity are what `JournalLog::load` will detect on the
/// next reopen).
pub fn flush(writer: &mut Writer, vh: &mut VolumeHeader, dev: &mut dyn BlockDevice) -> Result<()> {
    if writer.flushed {
        return Ok(());
    }
    // Decide whether this flush should be journaled. Path A applies only
    // when the volume already carries a valid journal header — a fresh
    // build is *creating* that header in this same flush, so it can't
    // route its own writes through a journal that doesn't exist yet.
    //
    // We snapshot `start`/`end`/`buf_off`/`buf_size` now instead of
    // re-loading after our writes, because the buffered journal blocks
    // (which we'll write into the ring at commit time) need the
    // pre-flush ring cursor, not whatever state the in-place writes left
    // behind.
    let mut journal = super::journal::JournalLog::load(dev, vh)?;
    // If the loaded journal carries unreplayed work we must not start
    // layering new transactions on top of it — replay first. In practice
    // the caller drains the journal via `open_file_rw` before any flush
    // path that mutates the live image, so this is belt-and-braces.
    if let Some(log) = journal.as_ref()
        && log.is_dirty()
    {
        super::journal::replay(dev, vh)?;
        journal = super::journal::JournalLog::load(dev, vh)?;
    }
    let route_through_journal = journal.is_some();
    let mut sink: super::journal::FlushSink<'_> = if route_through_journal {
        super::journal::FlushSink::Buffered(Vec::new())
    } else {
        super::journal::FlushSink::Direct(dev)
    };

    // 1. Build the catalog B-tree in key order. The fork was sized for a
    //    default node count at format; a large directory can need more, so
    //    build once and — if the tree overflows the reserved fork — grow
    //    the fork (appending a fresh extent from free space) and rebuild,
    //    so the header records the correct total / free node counts.
    // HFSX mandates `kHFSHasFolderCountMask` plus a live `folderCount`
    // on every folder record (`fsck_hfs`: "HasFolderCount flag needs to
    // be set"). Recompute both from the record set here instead of
    // threading them through every mutation — the catalog is already
    // fully in memory at this point.
    if writer.hfsx {
        const HAS_FOLDER_COUNT: u16 = 0x0010;
        let mut subfolders: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
        for (key, body) in writer.catalog.iter() {
            if body.len() >= 2 && i16::from_be_bytes([body[0], body[1]]) == REC_FOLDER {
                *subfolders.entry(key.parent_id).or_default() += 1;
            }
        }
        for (_, body) in writer.catalog.iter_mut() {
            if body.len() < 88 || i16::from_be_bytes([body[0], body[1]]) != REC_FOLDER {
                continue;
            }
            let flags = u16::from_be_bytes([body[2], body[3]]) | HAS_FOLDER_COUNT;
            body[2..4].copy_from_slice(&flags.to_be_bytes());
            let folder_id = u32::from_be_bytes(body[8..12].try_into().unwrap());
            let count = subfolders.get(&folder_id).copied().unwrap_or(0);
            // HFSPlusCatalogFolder.folderCount sits at +84, in what
            // plain HFS+ leaves as `reserved`.
            body[84..88].copy_from_slice(&count.to_be_bytes());
        }
    }

    // `kHFSHasAttributesMask` / `kHFSHasSecurityMask` on every file and
    // folder record must agree with the attributes B-tree (`fsck_hfs`
    // checks both directions, and xnu skips the attribute lookup for a
    // record without the flag). Derive them from the in-memory map.
    sync_attribute_flags(writer);

    let cat_records = |w: &Writer| -> Vec<PackedRecord> {
        w.catalog
            .iter()
            .map(|(key, body)| PackedRecord {
                key: encode_catalog_key(key.parent_id, &key.name),
                body: body.clone(),
            })
            .collect()
    };
    let cat_capacity = |w: &Writer| -> Result<u32> {
        let bytes = u64::from(w.catalog_file.total_blocks) * u64::from(w.block_size);
        u32::try_from(bytes / u64::from(w.node_size)).map_err(|_| {
            crate::Error::Unsupported("hfs+ writer: catalog node count overflow".into())
        })
    };

    let mut cat_total_nodes = cat_capacity(writer)?;
    let mut built = build_btree(cat_records(writer), writer.node_size, cat_total_nodes)?;
    if built.nodes.len() as u32 > cat_total_nodes {
        grow_catalog_fork(writer, built.nodes.len() as u32)?;
        cat_total_nodes = cat_capacity(writer)?;
        built = build_btree(cat_records(writer), writer.node_size, cat_total_nodes)?;
    }
    // `header_node` writes the plain-HFS+ `keyCompareType` (0xCF,
    // case folding). On HFSX the catalog is ordered binary and the
    // header must say so (0xBC = kHFSBinaryCompare) or the kernel and
    // fsck_hfs will read the tree with the wrong comparator.
    if writer.case_sensitive
        && let Some(header) = built.nodes.first_mut()
    {
        let off = NODE_DESCRIPTOR_SIZE + 37;
        if header.len() > off {
            header[off] = super::catalog::KEY_COMPARE_BINARY;
        }
    }
    // 2. Extents-overflow tree. Empty when no fork has spilled past 8
    //    inline extents; otherwise the records we queued in
    //    `writer.overflow_extents` get serialised here.
    let ext_total_nodes = {
        let bytes = u64::from(writer.extents_file.total_blocks) * u64::from(writer.block_size);
        u32::try_from(bytes / u64::from(writer.node_size)).map_err(|_| {
            crate::Error::Unsupported("hfs+ writer: extents-overflow node count overflow".into())
        })?
    };
    let mut ext_records: Vec<PackedRecord> = Vec::with_capacity(writer.overflow_extents.len());
    for ((fork_type, file_id, start_block), group) in &writer.overflow_extents {
        let key = encode_extent_key(*fork_type, *file_id, *start_block);
        let mut body = vec![0u8; EXTENT_RECORD_SIZE];
        for (i, ext) in group.iter().enumerate() {
            let off = i * 8;
            body[off..off + 4].copy_from_slice(&ext.start_block.to_be_bytes());
            body[off + 4..off + 8].copy_from_slice(&ext.block_count.to_be_bytes());
        }
        ext_records.push(PackedRecord { key, body });
    }
    let ext_built = build_btree(ext_records, writer.node_size, ext_total_nodes)?;
    let mut ext_nodes_owned: Vec<Vec<u8>> = ext_built.nodes;
    // Patch the extents-overflow header for the geometry the shared
    // `header_node()` helper got wrong:
    //   - maxKeyLength: 10 (extents key) vs. 516 (catalog key)
    //   - keyCompareType: 0 binary  vs. 0xCF catalog case-fold
    //   - attributes: kBTBigKeysMask only (extents keys are fixed
    //     size, so kBTVariableIndexKeysMask = 4 must NOT be set)
    if let Some(header) = ext_nodes_owned.first_mut() {
        let h = NODE_DESCRIPTOR_SIZE;
        if header.len() >= h + HEADER_REC_SIZE {
            header[h + 20..h + 22].copy_from_slice(&(EXTENT_KEY_PAYLOAD_LEN as u16).to_be_bytes());
            header[h + 37] = 0; // binary compare
            header[h + 38..h + 42].copy_from_slice(&2u32.to_be_bytes()); // kBTBigKeysMask
        }
    }

    // 2b. Attributes B-tree. Created on demand (and grown) here, before
    //     the bitmap is written, so its blocks are accounted for.
    let attr_nodes = build_attributes_tree(writer)?;

    // 2c. Write the three trees — only now that all of them are built
    //     and known to fit. A tree that cannot be stored (a fork that
    //     would have to grow inside the extents-overflow file, a full
    //     extents-overflow tree) is refused above or by the checks here,
    //     before the first byte lands: an in-place rewrite that stopped
    //     half way would leave the trees disagreeing with each other.
    //     The catalog and attributes files may continue in the
    //     extents-overflow tree (a volume fragmented elsewhere); they are
    //     rewritten across their whole extent list. The extents-overflow
    //     file itself never has overflow extents (TN1150).
    let cat_extents = special_fork_extents(
        &writer.overflow_extents,
        &writer.catalog_file,
        super::CATALOG_FILE_ID,
        "catalog",
    )?;
    let ext_extents: Vec<ExtentDescriptor> = writer.extents_file.extents.to_vec();
    let attr_extents = special_fork_extents(
        &writer.overflow_extents,
        &writer.attributes_file,
        super::ATTRIBUTES_FILE_ID,
        "attributes",
    )?;
    let bs = writer.block_size;
    check_btree_fits(&built.nodes, &cat_extents, bs, "catalog")?;
    check_btree_fits(&ext_nodes_owned, &ext_extents, bs, "extents-overflow")?;
    if let Some(attr_nodes) = &attr_nodes {
        check_btree_fits(attr_nodes, &attr_extents, bs, "attributes")?;
    }
    write_btree_to_fork(&mut sink, &built.nodes, &cat_extents, bs, "catalog")?;
    write_btree_to_fork(
        &mut sink,
        &ext_nodes_owned,
        &ext_extents,
        bs,
        "extents-overflow",
    )?;
    if let Some(attr_nodes) = &attr_nodes {
        write_btree_to_fork(&mut sink, attr_nodes, &attr_extents, bs, "attributes")?;
    }

    // 3. Allocation bitmap.
    //
    // TN1150: when the bitmap has more bits than allocation blocks (the last
    // byte is partial), the bits beyond `total_blocks` must read as **zero** on
    // disk. The in-memory bitmap keeps those padding bits set to 1 so the
    // allocator never hands them out; clear them in the copy we write so
    // `fsck.hfsplus` doesn't flag "Volume Bit Map needs minor repair".
    let mut on_disk_bitmap = writer.bitmap.clone();
    if !writer.total_blocks.is_multiple_of(8) {
        let last = (writer.total_blocks / 8) as usize;
        if last < on_disk_bitmap.len() {
            let valid = writer.total_blocks % 8;
            on_disk_bitmap[last] &= (!0u8) << (8 - valid);
        }
    }
    // Write it back across the allocation file's extents. A fragmented
    // allocation file (possible on a volume we didn't format) would
    // otherwise get its tail written straight over whatever follows the
    // first extent.
    {
        let mut written = 0usize;
        for ext in writer.allocation_file.extents.iter() {
            if written >= on_disk_bitmap.len() {
                break;
            }
            if ext.block_count == 0 {
                continue;
            }
            let span = (u64::from(ext.block_count) * u64::from(writer.block_size)) as usize;
            let take = span.min(on_disk_bitmap.len() - written);
            let off = u64::from(ext.start_block) * u64::from(writer.block_size);
            sink.write_at(off, &on_disk_bitmap[written..written + take])?;
            written += take;
        }
        if written < on_disk_bitmap.len() {
            return Err(crate::Error::Unsupported(format!(
                "hfs+ writer: allocation file's inline extents cover {written} of                  {} bitmap bytes (extents-overflow allocation file is not supported)",
                on_disk_bitmap.len()
            )));
        }
    }
    // Pad the rest of the allocation-file blocks with zero already done
    // by zero_range at format time.

    // 4. Journal stub. Emitted only when the volume was formatted with
    //    `FormatOpts::journaled = true`. We write a self-consistent
    //    `JournalInfoBlock` followed by a zeroed journal buffer whose
    //    first 512 bytes carry a clean journal header (no transactions
    //    to replay). The kernel will see a journaled volume that does
    //    not need replay on mount.
    //
    // The journal stub is only written when `writer.journal_buffer_blocks
    // > 0`, which is only true on a fresh format-and-flush (the
    // re-opened-image flush path leaves these fields zero). So in this
    // branch `sink` is always `Direct` — the on-disk journal header is
    // being created here and cannot be routed through itself.
    if writer.journal_buffer_blocks > 0 {
        let bs = u64::from(writer.block_size);
        let jbuf_offset = u64::from(writer.journal_buffer_start) * bs;
        let jbuf_size = u64::from(writer.journal_buffer_blocks) * bs;
        let info_off = u64::from(writer.journal_info_block) * bs;
        let info = encode_journal_info_block(jbuf_offset, jbuf_size);
        sink.write_at(info_off, &info)?;
        let hdr = super::journal::fresh_journal_header(jbuf_size);
        sink.write_at(jbuf_offset, &hdr)?;
        // Mark the journaled attribute in the volume header.
        vh.attributes |= VOL_ATTR_JOURNALED;
    }

    // 5. Volume header (primary + alternate).
    vh.free_blocks = writer.free_blocks;
    vh.next_catalog_id = writer.next_cnid;
    // The catalog fork may have grown (extra extents appended) while
    // building the B-tree; sync the header's fork descriptor so it matches.
    vh.catalog_file = writer.catalog_file;
    vh.attributes_file = writer.attributes_file;
    // Count files vs. folders by scanning catalog (record types 1/2).
    let mut file_count: u32 = 0;
    let mut folder_count: u32 = 0;
    for body in writer.catalog.values() {
        if body.len() < 2 {
            continue;
        }
        match i16::from_be_bytes([body[0], body[1]]) {
            REC_FOLDER => folder_count += 1,
            REC_FILE => file_count += 1,
            _ => {}
        }
    }
    // Root folder is not counted in folder_count per TN1150 ("does not
    // include the root folder").
    folder_count = folder_count.saturating_sub(1);

    // Prefer the writer's journal_info_block (set when this writer was
    // built by `format()`); fall back to the VolumeHeader's field when
    // reconstructing via `open_writable` left the writer's zero. This
    // keeps the on-disk JournalInfoBlock pointer stable across reopen
    // -> flush cycles on journaled volumes.
    let jib = if writer.journal_info_block != 0 {
        writer.journal_info_block
    } else {
        vh.journal_info_block
    };
    let buf = encode_volume_header(
        vh,
        writer.next_alloc,
        file_count,
        folder_count,
        writer.volume_create_date,
        jib,
        &writer.volume_finder_info,
    );
    sink.write_at(VOLUME_HEADER_OFFSET, &buf)?;

    // Alternate volume header lives in the volume's last 1024-byte
    // sector. Compute the offset as (total_size - 1024); pad sector 1024
    // bytes to a full 512-byte sector by writing only the 512-byte
    // header into the right place.
    let total = u64::from(writer.total_blocks) * u64::from(writer.block_size);
    if total >= 1024 {
        let alt_off = total - 1024;
        sink.write_at(alt_off, &buf)?;
    }

    // 6. Drain the sink. Direct sinks are already-applied; buffered
    //    sinks hand their accumulated blocks to the journal log, which
    //    writes them atomically as a single transaction.
    match sink {
        super::journal::FlushSink::Direct(d) => {
            d.sync()?;
        }
        super::journal::FlushSink::Buffered(blocks) => {
            // `route_through_journal` was true to land here, so
            // `journal` must be `Some`.
            let log = journal
                .as_mut()
                .expect("FlushSink::Buffered implies journal loaded successfully");
            log.add_batch(blocks);
            log.commit(dev)?;
        }
    }
    writer.flushed = true;
    Ok(())
}

/// Encode a 180-byte `JournalInfoBlock` for an in-volume journal. The
/// rest of the block is left zero (matches what Apple does — the
/// reserved area is large and unused).
///
/// TN1150 layout, condensed:
///
/// ```text
/// 0       4   flags                  (kJIJournalInFSMask = 2)
/// 4       32  device_signature[8]    (zero for in-volume journals)
/// 36      8   offset                 (byte offset of journal buffer)
/// 44      8   size                   (byte size of journal buffer)
/// 52      37  ext_jnl_uuid           (zeroed)
/// 89      48  machine_serial_num     (zeroed)
/// ...     ... reserved
/// ```
fn encode_journal_info_block(buf_offset: u64, buf_size: u64) -> [u8; 512] {
    let mut b = [0u8; 512];
    b[0..4].copy_from_slice(&JI_JOURNAL_IN_FS.to_be_bytes());
    // device_signature[8]: 32 bytes of zero.
    b[36..44].copy_from_slice(&buf_offset.to_be_bytes());
    b[44..52].copy_from_slice(&buf_size.to_be_bytes());
    // ext_jnl_uuid + machine_serial_num + reserved: zeroed.
    b
}

/// Largest single device write [`write_btree_to_fork`] assembles from
/// consecutive nodes.
const BTREE_WRITE_BATCH: usize = 1 << 20;

/// Check that `nodes` fit in the bytes `extents` map, so a tree that
/// doesn't is refused before any of it is written.
fn check_btree_fits(
    nodes: &[Vec<u8>],
    extents: &[ExtentDescriptor],
    block_size: u32,
    what: &str,
) -> Result<()> {
    let need: u64 = nodes.iter().map(|n| n.len() as u64).sum();
    let have: u64 = extents
        .iter()
        .map(|e| u64::from(e.block_count) * u64::from(block_size))
        .sum();
    if need > have {
        return Err(crate::Error::Unsupported(format!(
            "hfs+ writer: the {what} B-tree needs {need} bytes for {} nodes but its \
             fork holds {have} (fork capacity exhausted)",
            nodes.len()
        )));
    }
    Ok(())
}

/// Write a sequence of pre-encoded B-tree nodes into a fork, given its
/// full extent list in fork order, through the supplied
/// [`super::journal::FlushSink`]. On a `Direct` sink the writes hit `dev`
/// immediately; on a `Buffered` sink they're collected for a single
/// journal-committed transaction. Returns an error, before writing
/// anything, if the nodes don't fit.
///
/// The fork is a plain byte stream over its extents, as the reader sees
/// it: node `i` lives at fork offset `i * node_size`, and a node that
/// straddles two extents (8 KiB nodes over single-block extents on a
/// fragmented volume) is split across them.
///
/// On a `Direct` sink, bytes that land back to back on disk are written
/// in one call of up to [`BTREE_WRITE_BATCH`] bytes rather than one call
/// per node. A `Buffered` (journaled) sink gets one entry per node (per
/// piece of a straddling node), so every journal block stays at most
/// node-sized and fits the ring.
fn write_btree_to_fork(
    sink: &mut super::journal::FlushSink<'_>,
    nodes: &[Vec<u8>],
    extents: &[ExtentDescriptor],
    block_size: u32,
    what: &str,
) -> Result<()> {
    if nodes.is_empty() {
        return Ok(());
    }
    check_btree_fits(nodes, extents, block_size, what)?;
    let coalesce = matches!(sink, super::journal::FlushSink::Direct(_));
    let mut batch: Vec<u8> = Vec::new();
    let mut batch_off = 0u64;
    // Cursor into the fork: the current extent and the bytes of it used.
    let mut runs = extents.iter().filter(|e| e.block_count != 0);
    let mut run = runs.next();
    let mut used = 0u64;
    for node in nodes {
        let mut rest: &[u8] = node;
        while !rest.is_empty() {
            let ext = run.ok_or_else(|| {
                crate::Error::Unsupported(format!(
                    "hfs+ writer: the {what} B-tree does not fit its fork \
                     (fork capacity exhausted)"
                ))
            })?;
            let ext_bytes = u64::from(ext.block_count) * u64::from(block_size);
            if used == ext_bytes {
                run = runs.next();
                used = 0;
                continue;
            }
            let off = u64::from(ext.start_block) * u64::from(block_size) + used;
            let take = (rest.len() as u64).min(ext_bytes - used) as usize;
            let (piece, tail) = rest.split_at(take);
            if coalesce {
                let contiguous = batch_off + batch.len() as u64 == off;
                if !batch.is_empty() && (!contiguous || batch.len() >= BTREE_WRITE_BATCH) {
                    sink.write_at(batch_off, &batch)?;
                    batch.clear();
                }
                if batch.is_empty() {
                    batch_off = off;
                }
                batch.extend_from_slice(piece);
            } else {
                sink.write_at(off, piece)?;
            }
            used += take as u64;
            rest = tail;
        }
    }
    if !batch.is_empty() {
        sink.write_at(batch_off, &batch)?;
    }
    Ok(())
}

// ----------------------------------------------------------------------
// Open-as-writable
// ----------------------------------------------------------------------

/// Rebuild an in-memory [`Writer`] from an existing on-disk HFS+ volume,
/// so subsequent `create_*` / `remove` calls mutate the live image
/// instead of erroring out as read-only.
///
/// The reconstruction is faithful: every catalog leaf record is copied
/// verbatim into `writer.catalog`, every extents-overflow leaf record is
/// copied into `writer.overflow_extents`, and the on-disk allocation
/// bitmap is loaded byte-for-byte into `writer.bitmap`. On the next
/// [`flush`] the catalog and extents-overflow trees are rebuilt from
/// these in-memory maps, exactly the same code path the format-then-flush
/// flow uses.
///
/// `next_cnid` comes from `vh.next_catalog_id`. `next_alloc` is
/// conservatively reset to `total_blocks`, which forces the first
/// allocation after re-open through the first-fit scan path; later
/// allocations resume bump behaviour normally.
///
/// Journal stub: the writer reads back nothing journal-specific. If the
/// volume was originally formatted journaled, the on-disk JournalInfoBlock
/// and journal buffer remain untouched, and the `kHFSVolumeJournaledMask`
/// bit survives via `vh.attributes` (which the caller passes through
/// from `read_volume_header`). The writer's `journal_*` fields stay zero
/// so [`flush`] will not rewrite the journal stub — but the existing on-
/// disk stub is still consistent because it was clean to begin with.
pub fn open_writable(
    dev: &mut dyn BlockDevice,
    vh: &VolumeHeader,
    volume_name: String,
) -> Result<Writer> {
    let block_size = vh.block_size;
    let total_blocks = vh.total_blocks;

    // HFS-4: reject a `total_blocks` that cannot fit on the underlying
    // device before allocating a bitmap sized from it. A malformed header
    // can claim a huge block count on a tiny image, forcing a ~512 MB
    // bitmap allocation for `total_blocks` == u32::MAX.
    let claimed_bytes = u64::from(total_blocks).saturating_mul(u64::from(block_size));
    if claimed_bytes > dev.total_size() {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+ open_writable: total_blocks {total_blocks} * block_size {block_size} \
             exceeds device size {}",
            dev.total_size()
        )));
    }

    // ---- 1. Load the allocation bitmap.
    //
    // Read it through the allocation file's whole extent list, not just
    // its first extent: a volume formatted elsewhere (or grown) can
    // have a fragmented allocation file, and reading straight off the
    // first extent would splice unrelated blocks into the bitmap and
    // then, on flush, write the bitmap over them. `from_inline` also
    // refuses an allocation file that spills into the
    // extents-overflow tree, which the flush path could not write back.
    let bitmap_bytes = (total_blocks as u64).div_ceil(8) as usize;
    let mut bitmap = vec![0u8; bitmap_bytes];
    if vh.allocation_file.extents.iter().any(|e| e.block_count > 0) {
        let bm_fork = ForkReader::from_inline(
            &vh.allocation_file,
            block_size,
            "allocation bitmap (writable open)",
        )?;
        bm_fork.read(dev, 0, &mut bitmap)?;
    }
    let free_blocks = count_free_bits(&bitmap, total_blocks);

    // ---- 2. Extents-overflow tree: walk leaves only if the file exists.
    //
    // Loaded before the catalog: a catalog or attributes file fragmented
    // past eight extents keeps the rest here, under its own CNID. The
    // extents-overflow file itself is inline-only (TN1150).
    let mut overflow_extents: BTreeMap<(u8, u32, u32), [ExtentDescriptor; FORK_EXTENT_COUNT]> =
        BTreeMap::new();
    if vh.extents_file.total_blocks > 0 {
        let ext_fork = ForkReader::from_inline(
            &vh.extents_file,
            block_size,
            "extents-overflow (writable open)",
        )?;
        let ext_header = read_btree_header(dev, &ext_fork)?;
        let ext_node_size = u32::from(ext_header.node_size);
        let ext_total_nodes = ext_header.total_nodes;
        let mut idx = ext_header.first_leaf_node;
        // HFS-1: same leaf-chain cycle/range guard as the catalog walk.
        let mut ext_steps_left = ext_total_nodes as usize;
        let mut ext_ra = NodeReadahead::new(&ext_fork, ext_node_size, ext_total_nodes);
        while idx != 0 {
            if ext_steps_left == 0 {
                return Err(crate::Error::InvalidImage(
                    "hfs+ open_writable: extents leaf chain exceeded node count (cycle?)".into(),
                ));
            }
            ext_steps_left -= 1;
            if idx >= ext_total_nodes {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+ open_writable: extents leaf node {idx} >= total_nodes {ext_total_nodes}"
                )));
            }
            let node = ext_ra.node(dev, &ext_fork, idx)?;
            let desc = NodeDescriptor::decode(node)?;
            if desc.kind != KIND_LEAF {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+ open_writable: extents leaf chain node {idx} has kind {}",
                    desc.kind
                )));
            }
            let offs = record_offsets(node, desc.num_records)?;
            for i in 0..desc.num_records as usize {
                let rec = record_bytes(node, &offs, i);
                let key = ExtentKey::decode(rec)?;
                let body_start = key.encoded_len();
                if body_start + EXTENT_RECORD_SIZE > rec.len() {
                    return Err(crate::Error::InvalidImage(
                        "hfs+ open_writable: extents body truncated".into(),
                    ));
                }
                let body = &rec[body_start..body_start + EXTENT_RECORD_SIZE];
                let group = decode_extent_record(body)?;
                overflow_extents.insert((key.fork_type, key.file_id, key.start_block), group);
            }
            idx = desc.f_link;
        }
    }

    // ---- 3. Open the catalog B-tree and walk every leaf.
    let cat_fork = ForkReader {
        base_offset: 0,
        block_size,
        extents: special_fork_extents(
            &overflow_extents,
            &vh.catalog_file,
            super::CATALOG_FILE_ID,
            "catalog (writable open)",
        )?,
        logical_size: vh.catalog_file.logical_size,
    };
    let cat_header = read_btree_header(dev, &cat_fork)?;
    let node_size = u32::from(cat_header.node_size);
    let cat_total_nodes = cat_header.total_nodes;

    // HFS+ ('H+') always folds case. HFSX ('HX') may do either, and
    // the authority is the catalog B-tree header's `keyCompareType`
    // (0xBC = binary/case-sensitive, 0xCF = case folding) — not the
    // signature, since a case-insensitive HFSX volume exists. Getting
    // this wrong on a case-sensitive volume makes "README" and
    // "readme" collide in the in-memory catalog, so the second one
    // replaces the first and a file vanishes on flush.
    let case_sensitive = vh.is_hfsx() && cat_header.key_compare_type == 0xBC;
    let mut catalog = CatalogMap::new(case_sensitive);
    let mut node_idx = cat_header.first_leaf_node;
    // HFS-1: bound the leaf-chain walk by the node count and reject any
    // out-of-range `f_link`, mirroring the read-side guard in
    // `HfsPlus::list_cnid` — a malicious `f_link` cycle would loop forever.
    let mut cat_steps_left = cat_total_nodes as usize;
    let mut cat_ra = NodeReadahead::new(&cat_fork, node_size, cat_total_nodes);
    while node_idx != 0 {
        if cat_steps_left == 0 {
            return Err(crate::Error::InvalidImage(
                "hfs+ open_writable: catalog leaf chain exceeded node count (cycle?)".into(),
            ));
        }
        cat_steps_left -= 1;
        if node_idx >= cat_total_nodes {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+ open_writable: catalog leaf node {node_idx} >= total_nodes {cat_total_nodes}"
            )));
        }
        let node = cat_ra.node(dev, &cat_fork, node_idx)?;
        let desc = NodeDescriptor::decode(node)?;
        if desc.kind != KIND_LEAF {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+ open_writable: catalog leaf chain node {node_idx} has kind {}",
                desc.kind
            )));
        }
        let offs = record_offsets(node, desc.num_records)?;
        for i in 0..desc.num_records as usize {
            let rec = record_bytes(node, &offs, i);
            let key = CatalogKey::decode(rec)?;
            if key.encoded_len > rec.len() {
                return Err(crate::Error::InvalidImage(
                    "hfs+ open_writable: catalog key overruns record".into(),
                ));
            }
            let body = rec[key.encoded_len..].to_vec();
            catalog.insert(
                OwnedKey {
                    parent_id: key.parent_id,
                    name: key.name,
                },
                body,
            );
        }
        node_idx = desc.f_link;
    }

    // ---- 4. Locate the HFS+ Private Data directory (if it exists), so
    // a later create_hardlink reuses it instead of trying to insert a
    // duplicate.
    let private_dir_cnid = {
        let key = OwnedKey {
            parent_id: ROOT_FOLDER_ID,
            name: private_data_dir_name(),
        };
        catalog.get(&key).and_then(|body| {
            if body.len() >= 12 && i16::from_be_bytes([body[0], body[1]]) == REC_FOLDER {
                Some(u32::from_be_bytes(body[8..12].try_into().unwrap()))
            } else {
                None
            }
        })
    };

    // ---- 5. Attributes B-tree: load every leaf record verbatim so a
    // rebuild on flush preserves them (and so xattrs can be edited).
    let mut attrs: BTreeMap<AttrMapKey, Vec<u8>> = BTreeMap::new();
    let mut attr_node_size = attr_node_size_for(node_size);
    if vh.attributes_file.total_blocks > 0 {
        let attr_fork = ForkReader {
            base_offset: 0,
            block_size,
            extents: special_fork_extents(
                &overflow_extents,
                &vh.attributes_file,
                super::ATTRIBUTES_FILE_ID,
                "attributes (writable open)",
            )?,
            logical_size: vh.attributes_file.logical_size,
        };
        let hdr = read_btree_header(dev, &attr_fork)?;
        attr_node_size = u32::from(hdr.node_size);
        let total = hdr.total_nodes;
        let mut idx = hdr.first_leaf_node;
        let mut steps_left = total as usize;
        let mut attr_ra = NodeReadahead::new(&attr_fork, attr_node_size, total);
        while idx != 0 {
            if steps_left == 0 {
                return Err(crate::Error::InvalidImage(
                    "hfs+ open_writable: attributes leaf chain exceeded node count (cycle?)".into(),
                ));
            }
            steps_left -= 1;
            if idx >= total {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+ open_writable: attributes leaf node {idx} >= total_nodes {total}"
                )));
            }
            let node = attr_ra.node(dev, &attr_fork, idx)?;
            let desc = NodeDescriptor::decode(node)?;
            if desc.kind != KIND_LEAF {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+ open_writable: attributes leaf chain node {idx} has kind {}",
                    desc.kind
                )));
            }
            let offs = record_offsets(node, desc.num_records)?;
            for i in 0..desc.num_records as usize {
                let rec = record_bytes(node, &offs, i);
                let key = super::attributes::AttrKey::decode(rec)?;
                if key.encoded_len > rec.len() {
                    return Err(crate::Error::InvalidImage(
                        "hfs+ open_writable: attribute key overruns record".into(),
                    ));
                }
                attrs.insert(
                    (key.file_id, key.name.code_units, key.start_block),
                    rec[key.encoded_len..].to_vec(),
                );
            }
            idx = desc.f_link;
        }
    }

    // The volume header's createDate isn't kept in `VolumeHeader`; read
    // it straight off the primary header so a rewrite preserves it.
    let mut raw_vh = [0u8; 4];
    dev.read_at(VOLUME_HEADER_OFFSET + 16, &mut raw_vh)?;
    let volume_create_date = u32::from_be_bytes(raw_vh);
    // Likewise the volume Finder info (blessed folders, volume UUID).
    let mut volume_finder_info = [0u8; 32];
    dev.read_at(VOLUME_HEADER_OFFSET + 0x50, &mut volume_finder_info)?;

    // next_cnid: per TN1150, vh.nextCatalogID always names the next
    // unused CNID. Fall back to 16 (the first user CNID) if the header
    // value is below that, just in case.
    let next_cnid = if vh.next_catalog_id >= 16 {
        vh.next_catalog_id
    } else {
        16
    };

    Ok(Writer {
        block_size,
        node_size,
        total_blocks,
        volume_name,
        // New entries on a re-opened volume are stamped with the
        // volume's own creation date, not 1904.
        create_date: volume_create_date,
        next_cnid,
        bitmap,
        // Force first-fit on the next alloc; subsequent allocs resume
        // bump-pointer behaviour automatically.
        next_alloc: total_blocks,
        free_blocks,
        catalog,
        case_sensitive,
        hfsx: vh.is_hfsx(),
        overflow_extents,
        allocation_file: vh.allocation_file,
        extents_file: vh.extents_file,
        catalog_file: vh.catalog_file,
        attributes_file: vh.attributes_file,
        startup_file: vh.startup_file,
        private_dir_cnid,
        // We deliberately leave the journal fields zero on re-open: the
        // on-disk journal stub is preserved as-is, and flush() will skip
        // re-writing it because journal_buffer_blocks == 0.
        journal_info_block: 0,
        journal_buffer_start: 0,
        journal_buffer_blocks: 0,
        flushed: false,
        attrs,
        attr_node_size,
        volume_create_date,
        volume_finder_info,
    })
}

/// Read a B-tree's header record from node 0 of `fork`. Caller has
/// already verified the fork covers at least one node's worth of bytes
/// inline (the writable-open path only fires when the fork has > 0
/// blocks declared in the volume header).
fn read_btree_header(dev: &mut dyn BlockDevice, fork: &ForkReader) -> Result<BTreeHeader> {
    // 512 bytes is enough to cover both the BTNodeDescriptor and the
    // 106-byte BTHeaderRec that follows it.
    let mut bootstrap = vec![0u8; 512];
    fork.read(dev, 0, &mut bootstrap)?;
    let desc = NodeDescriptor::decode(&bootstrap)?;
    if desc.kind != KIND_HEADER {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+ open_writable: B-tree node 0 has kind {} (expected header)",
            desc.kind
        )));
    }
    let hdr_buf = &bootstrap[NODE_DESCRIPTOR_SIZE..NODE_DESCRIPTOR_SIZE + HEADER_REC_SIZE];
    BTreeHeader::decode(hdr_buf)
}

/// Count zero bits in the first `total_blocks` bits of `bitmap`. Bits
/// outside `[0, total_blocks)` (the byte-padding tail) are ignored —
/// they are conventionally marked used by `format()` so they never
/// collide with the live allocator, and we preserve that on re-open.
fn count_free_bits(bitmap: &[u8], total_blocks: u32) -> u32 {
    let full = ((total_blocks / 8) as usize).min(bitmap.len());
    let mut free: u32 = bitmap[..full].iter().map(|b| b.count_zeros()).sum();
    let rem = total_blocks % 8;
    if rem != 0
        && let Some(&last) = bitmap.get(full)
        && full == (total_blocks / 8) as usize
    {
        // Only the first `rem` (most significant) bits of the last byte count.
        let valid = !0u8 << (8 - rem);
        free += (!last & valid).count_ones();
    }
    free
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    #[test]
    fn format_emits_valid_volume_header() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts {
            volume_name: "TestVol".into(),
            ..FormatOpts::default()
        };
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();
        flush(&mut writer, &mut vh, &mut dev).unwrap();

        // Verify probe and re-open work.
        assert!(crate::fs::hfs_plus::probe(&mut dev).unwrap());
        let hfs = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        assert_eq!(hfs.volume_name(), "TestVol");
        assert_eq!(hfs.block_size(), DEFAULT_BLOCK_SIZE);
    }

    #[test]
    fn root_directory_is_empty() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();
        flush(&mut writer, &mut vh, &mut dev).unwrap();
        let hfs = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let entries = hfs.list_path(&mut dev, "/").unwrap();
        assert!(entries.is_empty(), "fresh root should be empty");
    }

    #[test]
    fn allocate_then_free_reclaims_space() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let (_vh, mut writer) = format(&mut dev, &opts).unwrap();
        let before = writer.free_blocks;
        let blk = writer.allocate(3).unwrap();
        assert!(writer.free_blocks <= before - 3);
        writer.free(blk, 3);
        assert_eq!(writer.free_blocks, before);
    }

    #[test]
    fn encode_volume_header_roundtrip() {
        let vh = VolumeHeader {
            signature: SIG_HFS_PLUS,
            version: 4,
            attributes: VOL_ATTR_UNMOUNTED,
            journal_info_block: 0,
            block_size: 4096,
            total_blocks: 1024,
            free_blocks: 1000,
            next_catalog_id: 17,
            allocation_file: ForkData::default(),
            extents_file: ForkData::default(),
            catalog_file: ForkData::default(),
            attributes_file: ForkData::default(),
            startup_file: ForkData::default(),
        };
        let buf = encode_volume_header(&vh, 24, 0, 0, 0, 0, &[0; 32]);
        let decoded = VolumeHeader::decode(&buf).unwrap();
        assert_eq!(decoded.signature, SIG_HFS_PLUS);
        assert_eq!(decoded.version, 4);
        assert_eq!(decoded.block_size, 4096);
        assert_eq!(decoded.total_blocks, 1024);
        assert_eq!(decoded.free_blocks, 1000);
        assert_eq!(decoded.next_catalog_id, 17);
    }

    #[test]
    fn create_dir_appears_in_listing() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();
        hfs.create_dir(&mut dev, "/foo", 0o755, 0, 0, 0).unwrap();
        hfs.flush(&mut dev).unwrap();
        let entries = hfs.list_path(&mut dev, "/").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "foo");
        assert_eq!(entries[0].kind, crate::fs::EntryKind::Dir);

        // Re-open from scratch and verify persistence.
        let hfs2 = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let entries = hfs2.list_path(&mut dev, "/").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "foo");
    }

    #[test]
    fn create_file_stores_data() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();

        let data = b"hello, hfs+ world";
        let mut src = std::io::Cursor::new(data);
        hfs.create_file(
            &mut dev,
            "/hi.txt",
            &mut src,
            data.len() as u64,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        hfs.flush(&mut dev).unwrap();

        // Read back via the read path on a freshly opened volume.
        let hfs2 = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let size = hfs2.file_size(&mut dev, "/hi.txt").unwrap();
        assert_eq!(size, data.len() as u64);
        let mut reader = hfs2.open_file_reader(&mut dev, "/hi.txt").unwrap();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn create_symlink_roundtrip() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();
        hfs.create_symlink(&mut dev, "/link", "../target/path", 0o777, 0, 0, 0)
            .unwrap();
        hfs.flush(&mut dev).unwrap();

        let hfs2 = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let target = hfs2.read_symlink_target_path(&mut dev, "/link").unwrap();
        assert_eq!(target, "../target/path");
        let entries = hfs2.list_path(&mut dev, "/").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, crate::fs::EntryKind::Symlink);
    }

    #[test]
    fn nested_directories_resolve() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();
        hfs.create_dir(&mut dev, "/a", 0o755, 0, 0, 0).unwrap();
        hfs.create_dir(&mut dev, "/a/b", 0o755, 0, 0, 0).unwrap();
        let data = b"deep";
        let mut src = std::io::Cursor::new(data);
        hfs.create_file(
            &mut dev,
            "/a/b/c.txt",
            &mut src,
            data.len() as u64,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        hfs.flush(&mut dev).unwrap();

        let hfs2 = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let entries = hfs2.list_path(&mut dev, "/a/b").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "c.txt");
        let size = hfs2.file_size(&mut dev, "/a/b/c.txt").unwrap();
        assert_eq!(size, data.len() as u64);
    }

    #[test]
    fn remove_file_frees_blocks_and_drops_entry() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();

        let before = {
            let w = hfs_test_writer(&hfs);
            w.free_blocks
        };
        let data = vec![0xAAu8; 12_000]; // ~3 blocks at 4 KiB.
        let mut src = std::io::Cursor::new(&data);
        hfs.create_file(
            &mut dev,
            "/big",
            &mut src,
            data.len() as u64,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        hfs.remove(&mut dev, "/big").unwrap();
        let after = {
            let w = hfs_test_writer(&hfs);
            w.free_blocks
        };
        assert_eq!(before, after, "remove must reclaim allocated blocks");

        hfs.flush(&mut dev).unwrap();
        let hfs2 = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let entries = hfs2.list_path(&mut dev, "/").unwrap();
        assert!(entries.is_empty(), "removed file must not be listed");
    }

    #[test]
    fn many_directories_force_btree_split() {
        // 200 directories under root should exceed a single 8 KiB leaf
        // (each leaf record is ~120 bytes), forcing leaves to split and
        // an index level to be built.
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = FormatOpts {
            catalog_nodes: 64,
            ..FormatOpts::default()
        };
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();
        for i in 0..200 {
            hfs.create_dir(&mut dev, &format!("/d{i:03}"), 0o755, 0, 0, 0)
                .unwrap();
        }
        hfs.flush(&mut dev).unwrap();
        let hfs2 = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let entries = hfs2.list_path(&mut dev, "/").unwrap();
        assert_eq!(entries.len(), 200);
    }

    /// Test-only: pry the in-memory writer out of an `HfsPlus` so we can
    /// inspect free_blocks across mutating calls without flushing.
    fn hfs_test_writer(hfs: &crate::fs::hfs_plus::HfsPlus) -> &Writer {
        hfs.test_writer().expect("writable handle")
    }

    /// Fragment the writer's allocation bitmap so that the only free
    /// space is a series of `hole_count` evenly-sized holes (each
    /// `hole_blocks` blocks long), each separated from the next by at
    /// least one used "fence" block. Returns the hole starting-block
    /// indices. Used by the spill tests below to coerce
    /// `stream_data_to_blocks` into producing many small extents.
    fn make_holes(writer: &mut Writer, hole_blocks: u32, hole_count: u32) -> Vec<u32> {
        let mut holes = Vec::with_capacity(hole_count as usize);
        // Reserve a fence block before the first hole.
        let _ = writer.allocate(1).unwrap();
        for _ in 0..hole_count {
            holes.push(writer.allocate(hole_blocks).unwrap());
            let _ = writer.allocate(1).unwrap();
        }
        // Drain everything that's still free past the fenced region so
        // the only free space left, post-free, is the holes themselves.
        while writer.free_blocks > 0 {
            if writer.allocate_largest_run(writer.free_blocks).is_err() {
                break;
            }
        }
        for &h in &holes {
            writer.free(h, hole_blocks);
        }
        holes
    }

    #[test]
    fn extents_overflow_spill_round_trips() {
        // 16 MiB volume so the bitmap, catalog, and overflow trees
        // leave us enough room to fragment.
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = FormatOpts {
            volume_name: "Spill".into(),
            extents_nodes: 4, // header + room for a couple of leaves
            ..FormatOpts::default()
        };
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();

        // Carve 16 single-block holes so a write of 16 blocks must
        // produce 16 separate extents — 8 inline + 8 spilled into the
        // extents-overflow B-tree.
        let holes = make_holes(&mut writer, 1, 16);
        assert_eq!(holes.len(), 16);

        // The data we'll write: distinct bytes per block so the
        // ordering of the runs is verifiable on read-back.
        let bs = writer.block_size as usize;
        let mut payload = vec![0u8; bs * 16];
        for (block_idx, chunk) in payload.chunks_mut(bs).enumerate() {
            chunk.fill((block_idx as u8).wrapping_add(0x10));
        }

        // Pick a fresh CNID for the file we're about to materialise.
        let file_cnid = writer.next_cnid;
        writer.next_cnid += 1;
        let mut src = std::io::Cursor::new(&payload);
        let fork = stream_data_to_blocks(
            &mut writer,
            &mut dev,
            &mut src,
            payload.len() as u64,
            file_cnid,
        )
        .unwrap();

        // We expect exactly 8 inline extents and 8 overflow extents.
        assert_eq!(fork.total_blocks, 16);
        assert_eq!(
            fork.extents.iter().filter(|e| e.block_count > 0).count(),
            FORK_EXTENT_COUNT,
            "all 8 inline extents should be populated"
        );
        let overflow_record_count = writer
            .overflow_extents
            .range((FORK_DATA, file_cnid, 0)..=(FORK_DATA, file_cnid, u32::MAX))
            .count();
        assert_eq!(
            overflow_record_count, 1,
            "8 spilled extents fit in a single overflow record"
        );

        // Wire the catalog entry up under root.
        let name = UniStr::from_str_lossy("spill.bin");
        insert_file(
            &mut writer,
            ROOT_FOLDER_ID,
            &name,
            file_cnid,
            0o644 | crate::fs::hfs_plus::catalog::mode::S_IFREG,
            0,
            0,
            0,
            *b"\0\0\0\0",
            *b"\0\0\0\0",
            &fork,
            0,
        )
        .unwrap();

        flush(&mut writer, &mut vh, &mut dev).unwrap();

        // Re-open and read back, byte-for-byte.
        let hfs = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let size = hfs.file_size(&mut dev, "/spill.bin").unwrap();
        assert_eq!(size, payload.len() as u64);
        let mut reader = hfs.open_file_reader(&mut dev, "/spill.bin").unwrap();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut got).unwrap();
        assert_eq!(got, payload, "spilled file must read back byte-exact");
    }

    #[test]
    fn extents_overflow_spill_many_records() {
        // Force at least 20 separate extents — more than fits in one
        // overflow leaf record (each record holds 8 extents) — to
        // exercise multi-record packing in the overflow tree.
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = FormatOpts {
            volume_name: "Spill2".into(),
            extents_nodes: 4,
            ..FormatOpts::default()
        };
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();
        let holes = make_holes(&mut writer, 1, 20);
        assert_eq!(holes.len(), 20);

        let bs = writer.block_size as usize;
        let mut payload = vec![0u8; bs * 20];
        for (i, chunk) in payload.chunks_mut(bs).enumerate() {
            chunk.fill(((i + 1) as u8).wrapping_mul(7));
        }
        let cnid = writer.next_cnid;
        writer.next_cnid += 1;
        let mut src = std::io::Cursor::new(&payload);
        let fork =
            stream_data_to_blocks(&mut writer, &mut dev, &mut src, payload.len() as u64, cnid)
                .unwrap();
        assert_eq!(fork.total_blocks, 20);
        // 8 inline + 12 spilled, packed 8-per-record => 2 overflow records.
        let overflow_record_count = writer
            .overflow_extents
            .range((FORK_DATA, cnid, 0)..=(FORK_DATA, cnid, u32::MAX))
            .count();
        assert_eq!(overflow_record_count, 2);

        insert_file(
            &mut writer,
            ROOT_FOLDER_ID,
            &UniStr::from_str_lossy("multi.bin"),
            cnid,
            0o644 | crate::fs::hfs_plus::catalog::mode::S_IFREG,
            0,
            0,
            0,
            *b"\0\0\0\0",
            *b"\0\0\0\0",
            &fork,
            0,
        )
        .unwrap();
        flush(&mut writer, &mut vh, &mut dev).unwrap();

        let hfs = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        let mut reader = hfs.open_file_reader(&mut dev, "/multi.bin").unwrap();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut got).unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn remove_frees_overflow_extents() {
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = FormatOpts {
            extents_nodes: 4,
            ..FormatOpts::default()
        };
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();
        let _holes = make_holes(&mut writer, 1, 12);

        let before_free = writer.free_blocks;

        let bs = writer.block_size as usize;
        let payload = vec![0xAB; bs * 12];
        let cnid = writer.next_cnid;
        writer.next_cnid += 1;
        let mut src = std::io::Cursor::new(&payload);
        let fork =
            stream_data_to_blocks(&mut writer, &mut dev, &mut src, payload.len() as u64, cnid)
                .unwrap();
        let name = UniStr::from_str_lossy("to-remove.bin");
        insert_file(
            &mut writer,
            ROOT_FOLDER_ID,
            &name,
            cnid,
            0o644 | crate::fs::hfs_plus::catalog::mode::S_IFREG,
            0,
            0,
            0,
            *b"\0\0\0\0",
            *b"\0\0\0\0",
            &fork,
            0,
        )
        .unwrap();
        // Sanity: overflow records were created.
        assert!(!writer.overflow_extents.is_empty());

        // Now remove and verify both inline + overflow blocks come back.
        remove_entry(&mut writer, ROOT_FOLDER_ID, &name).unwrap();
        assert!(writer.overflow_extents.is_empty());
        assert_eq!(writer.free_blocks, before_free);

        flush(&mut writer, &mut vh, &mut dev).unwrap();
    }

    /// `remove` used to free only the data fork, so a file with a
    /// resource fork leaked the resource fork's inline extents *and*
    /// its extents-overflow records for the life of the volume. Our
    /// own writer never creates resource forks, but `open_writable`
    /// adopts catalog records from volumes that do.
    #[test]
    fn remove_frees_the_resource_fork_too() {
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = FormatOpts::default();
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();

        let before_free = writer.free_blocks;
        let bs = writer.block_size as usize;
        let payload = vec![0xAB; bs * 2];
        let cnid = writer.next_cnid;
        writer.next_cnid += 1;
        let mut src = std::io::Cursor::new(&payload);
        let fork =
            stream_data_to_blocks(&mut writer, &mut dev, &mut src, payload.len() as u64, cnid)
                .unwrap();
        let name = UniStr::from_str_lossy("with-rsrc.bin");
        insert_file(
            &mut writer,
            ROOT_FOLDER_ID,
            &name,
            cnid,
            0o644 | crate::fs::hfs_plus::catalog::mode::S_IFREG,
            0,
            0,
            0,
            *b"\0\0\0\0",
            *b"\0\0\0\0",
            &fork,
            0,
        )
        .unwrap();

        // Give the record a resource fork: three inline blocks plus a
        // two-block extents-overflow group, the way an adopted record
        // from a Mac-written volume would look.
        let rsrc_inline = writer.allocate(3).unwrap();
        let rsrc_spill = writer.allocate(2).unwrap();
        let key = OwnedKey {
            parent_id: ROOT_FOLDER_ID,
            name: name.clone(),
        };
        let body = writer.catalog.get_mut(&key).unwrap();
        let roff = 88 + FORK_DATA_SIZE;
        let rsrc_bytes = (3 * bs) as u64;
        body[roff..roff + 8].copy_from_slice(&rsrc_bytes.to_be_bytes()); // logicalSize
        body[roff + 12..roff + 16].copy_from_slice(&3u32.to_be_bytes()); // totalBlocks
        body[roff + 16..roff + 20].copy_from_slice(&rsrc_inline.to_be_bytes());
        body[roff + 20..roff + 24].copy_from_slice(&3u32.to_be_bytes());
        writer.overflow_extents.insert((FORK_RESOURCE, cnid, 3), {
            let mut group = [ExtentDescriptor::default(); 8];
            group[0] = ExtentDescriptor {
                start_block: rsrc_spill,
                block_count: 2,
            };
            group
        });

        remove_entry(&mut writer, ROOT_FOLDER_ID, &name).unwrap();
        assert!(
            writer.overflow_extents.is_empty(),
            "resource-fork overflow records must be dropped"
        );
        assert_eq!(
            writer.free_blocks, before_free,
            "both forks' blocks must come back"
        );

        flush(&mut writer, &mut vh, &mut dev).unwrap();
    }

    #[test]
    fn create_hardlink_round_trips() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();

        // Source file with distinctive bytes.
        let data = b"hard-link payload\n".repeat(64); // ~ 1 KiB
        let mut src = std::io::Cursor::new(&data);
        hfs.create_file(
            &mut dev,
            "/src",
            &mut src,
            data.len() as u64,
            0o644,
            0,
            0,
            0,
        )
        .unwrap();
        let link_inode = hfs.create_hardlink(&mut dev, "/src", "/dst").unwrap();
        // The iNode "number" returned by `create_hardlink` is the CNID
        // of the iNode file in PD — Apple uses the CNID as the link
        // number, so the value depends on how many CNIDs have been
        // handed out before. With `/src` taking the first user CNID
        // (16) and PD taking 17, the iNode lands at 18.
        assert_eq!(link_inode, 18, "first user file occupies CNIDs 16+");
        hfs.flush(&mut dev).unwrap();

        // Re-open from disk and verify both names yield the same bytes.
        let hfs2 = crate::fs::hfs_plus::HfsPlus::open(&mut dev).unwrap();
        for path in ["/src", "/dst"] {
            let size = hfs2.file_size(&mut dev, path).unwrap();
            assert_eq!(size, data.len() as u64, "size for {path}");
            let mut reader = hfs2.open_file_reader(&mut dev, path).unwrap();
            let mut got = Vec::new();
            std::io::Read::read_to_end(&mut reader, &mut got).unwrap();
            assert_eq!(got, data, "bytes for {path}");
        }

        // The HFS+ private-data directory must exist with one iNode child.
        let root = hfs2.list_path(&mut dev, "/").unwrap();
        assert!(
            root.iter().any(|e| e.name.contains("HFS+ Private Data")),
            "private-data directory should appear in root listing, got {:?}",
            root.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn create_hardlink_rejects_self_link_and_symlink() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();

        let data = b"x";
        let mut src = std::io::Cursor::new(&data[..]);
        hfs.create_file(&mut dev, "/file", &mut src, 1, 0o644, 0, 0, 0)
            .unwrap();
        // Same source / destination path: error.
        assert!(hfs.create_hardlink(&mut dev, "/file", "/file").is_err());

        // Symlinks may not be hard-linked.
        hfs.create_symlink(&mut dev, "/sym", "/file", 0o777, 0, 0, 0)
            .unwrap();
        assert!(hfs.create_hardlink(&mut dev, "/sym", "/sym-link").is_err());
    }

    #[test]
    fn bitmap_padding_bits_are_zero_on_disk() {
        use crate::block::BlockDevice;
        // 513 allocation blocks → 513 % 8 == 1, so the last bitmap byte holds
        // one real block bit (block 512, the alternate-VH block) plus 7 padding
        // bits that TN1150 requires to read as zero on disk.
        let bs = u64::from(DEFAULT_BLOCK_SIZE);
        let blocks = 513u64;
        let mut dev = MemoryBackend::new(blocks * bs);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();
        hfs.flush(&mut dev).unwrap();

        // The allocation bitmap is the first special file, at block 1.
        let last_byte = 513u64 / 8; // 64
        let mut b = [0u8; 1];
        dev.read_at(bs + last_byte, &mut b).unwrap();
        // Only the MSB (block 512) may be set; the 7 padding bits must be zero.
        assert_eq!(
            b[0] & 0x7F,
            0,
            "padding bits beyond total_blocks must be zero on disk (got {:#04x})",
            b[0]
        );
    }

    #[test]
    fn create_hardlink_then_third_link_shares_inode() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let mut hfs = crate::fs::hfs_plus::HfsPlus::format(&mut dev, &opts).unwrap();

        let data = b"three-way link\n";
        let mut src = std::io::Cursor::new(&data[..]);
        hfs.create_file(&mut dev, "/a", &mut src, data.len() as u64, 0o644, 0, 0, 0)
            .unwrap();
        let _ = hfs.create_hardlink(&mut dev, "/a", "/b").unwrap();
        // Creating a hard link *to an existing hard link* is not
        // supported in v1 (the source would itself already be an hlnk
        // record, which `promote_to_hardlink` rejects).
        assert!(hfs.create_hardlink(&mut dev, "/a", "/c").is_err());
    }

    #[test]
    fn format_journaled_sets_attribute_bit() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts {
            journaled: true,
            ..FormatOpts::default()
        };
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();
        assert!(writer.journal_buffer_blocks > 0);
        assert!(writer.journal_info_block != 0);
        flush(&mut writer, &mut vh, &mut dev).unwrap();
        assert!(
            vh.attributes & VOL_ATTR_JOURNALED != 0,
            "journaled volume must set kHFSVolumeJournaledMask",
        );

        // Read the volume header off disk and confirm the bit + the
        // journal-info-block pointer survive the round trip.
        let parsed = crate::fs::hfs_plus::volume_header::read_volume_header(&mut dev).unwrap();
        assert!(parsed.attributes & VOL_ATTR_JOURNALED != 0);

        // The journal info block field is at offset 0x00C in the
        // 512-byte header. Read it directly.
        let mut raw = [0u8; 512];
        dev.read_at(VOLUME_HEADER_OFFSET, &mut raw).unwrap();
        let jib = u32::from_be_bytes(raw[12..16].try_into().unwrap());
        assert_eq!(jib, writer.journal_info_block);

        // The journal header at the start of the journal buffer must
        // begin with the JNLx magic.
        let mut hdr = [0u8; 16];
        dev.read_at(
            u64::from(writer.journal_buffer_start) * u64::from(writer.block_size),
            &mut hdr,
        )
        .unwrap();
        let magic = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
        assert_eq!(magic, JOURNAL_HEADER_MAGIC);
        let endian = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
        assert_eq!(endian, JOURNAL_HEADER_ENDIAN);
    }

    #[test]
    fn format_unjournaled_does_not_touch_journal_fields() {
        let mut dev = MemoryBackend::new(8 * 1024 * 1024);
        let opts = FormatOpts::default();
        let (mut vh, mut writer) = format(&mut dev, &opts).unwrap();
        flush(&mut writer, &mut vh, &mut dev).unwrap();
        assert_eq!(vh.attributes & VOL_ATTR_JOURNALED, 0);
        // No blocks reserved for journal.
        assert_eq!(writer.journal_info_block, 0);
        assert_eq!(writer.journal_buffer_blocks, 0);
    }
}

/// The allocator's byte-skipping bitmap scans must pick exactly the
/// blocks the original bit-at-a-time scans picked: the on-disk layout of
/// every image depends on it.
#[cfg(test)]
mod bitmap_scan_tests {
    use super::*;
    use crate::block::MemoryBackend;

    fn used(bm: &[u8], bit: u32) -> bool {
        bm[(bit / 8) as usize] & (0x80u8 >> (bit & 7)) != 0
    }

    fn ref_count_free(bm: &[u8], total: u32) -> u32 {
        (0..total).filter(|&b| !used(bm, b)).count() as u32
    }

    fn ref_first_fit(bm: &[u8], total: u32, n: u32) -> Option<u32> {
        let mut run = 0u32;
        let mut run_start = 0u32;
        for bit in 0..total {
            if !used(bm, bit) {
                if run == 0 {
                    run_start = bit;
                }
                run += 1;
                if run == n {
                    return Some(run_start);
                }
            } else {
                run = 0;
            }
        }
        None
    }

    /// The pre-rewrite fallback of `allocate_largest_run`.
    fn ref_largest_run(bm: &[u8], total: u32, max: u32) -> Option<(u32, u32)> {
        let mut best: Option<(u32, u32)> = None;
        let mut run_start = 0u32;
        let mut run_len = 0u32;
        for bit in 0..total {
            if !used(bm, bit) {
                if run_len == 0 {
                    run_start = bit;
                }
                run_len += 1;
                if run_len >= max {
                    best = Some((run_start, max));
                    break;
                }
            } else {
                if run_len > 0 {
                    match best {
                        Some((_, blen)) if blen >= run_len => {}
                        _ => best = Some((run_start, run_len)),
                    }
                }
                run_len = 0;
            }
        }
        if let Some((s, l)) = best {
            return Some((s, l.min(max)));
        }
        if run_len > 0 {
            return Some((run_start, run_len.min(max)));
        }
        None
    }

    /// The pre-rewrite bump-cursor fast path of `allocate_largest_run`.
    fn ref_cursor_run(bm: &[u8], total: u32, cursor: u32, max: u32) -> u32 {
        let mut len = 1u32;
        while len < max && cursor + len < total && !used(bm, cursor + len) {
            len += 1;
        }
        len
    }

    fn set_ref(bm: &mut [u8], start: u32, n: u32) {
        for b in start..start + n {
            bm[(b / 8) as usize] |= 0x80u8 >> (b & 7);
        }
    }

    /// Deterministic alternating used/free runs of pseudo-random length.
    fn random_bitmap(seed: &mut u64, len: usize, total: u32, round: u32) -> Vec<u8> {
        let mut bm = vec![0u8; len];
        let mut bit = 0u32;
        let mut in_use = round.is_multiple_of(2);
        let span = [3u64, 9, 40, 130][(round % 4) as usize];
        while bit < total {
            *seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let run = 1 + ((*seed >> 33) % span) as u32;
            let run = run.min(total - bit);
            if in_use {
                set_ref(&mut bm, bit, run);
            }
            bit += run;
            in_use = !in_use;
        }
        // Padding bits past the volume stay "used", as format() leaves them.
        for b in total..(len as u32 * 8) {
            bm[(b / 8) as usize] |= 0x80u8 >> (b & 7);
        }
        bm
    }

    #[test]
    fn byte_skipping_scans_match_the_bitwise_reference() {
        let mut dev = MemoryBackend::new(4 * 1024 * 1024);
        // 512-byte blocks so the bitmap has a few thousand bits.
        let opts = FormatOpts {
            block_size: 512,
            ..FormatOpts::default()
        };
        let (_vh, mut w) = format(&mut dev, &opts).unwrap();
        let total = w.total_blocks;
        let len = w.bitmap.len();
        assert!(total > 2000, "want a sizeable bitmap, got {total} bits");
        let mut seed = 0x5eed_u64;
        for round in 0..48u32 {
            let bm = random_bitmap(&mut seed, len, total, round);
            let free = ref_count_free(&bm, total);
            assert_eq!(count_free_bits(&bm, total), free, "round {round}");
            assert_eq!(
                count_free_bits(&bm, total - 3),
                ref_count_free(&bm, total - 3),
                "round {round} (ragged)"
            );

            w.bitmap = bm.clone();
            w.free_blocks = free;
            for n in [1u32, 2, 3, 7, 8, 9, 16, 33, 64, 100, 1000] {
                assert_eq!(
                    w.first_fit(n),
                    ref_first_fit(&bm, total, n),
                    "first_fit({n}) round {round}"
                );
            }
            for start in [0u32, 1, 7, 8, 13, total / 3, total - 9] {
                for n in [0u32, 1, 5, 8, 17, 64] {
                    if start + n > total {
                        continue;
                    }
                    let want = (start..start + n).all(|b| !used(&bm, b));
                    assert_eq!(w.range_is_free(start, n), want, "range {start}+{n}");
                }
            }

            if free == 0 {
                continue;
            }
            for max in [1u32, 5, 8, 17, 64, 300, total] {
                // Fallback scan (cursor parked at the end).
                w.bitmap = bm.clone();
                w.free_blocks = free;
                w.next_alloc = total;
                let got = w.allocate_largest_run(max).ok();
                let want = ref_largest_run(&bm, total, max);
                assert_eq!(
                    got.map(|e| (e.start_block, e.block_count)),
                    want,
                    "largest_run({max}) round {round}"
                );
                if let Some((s, l)) = want {
                    let mut expect = bm.clone();
                    set_ref(&mut expect, s, l);
                    assert_eq!(w.bitmap, expect, "bitmap after largest_run({max})");
                    assert_eq!(w.free_blocks, free - l);
                }

                // Bump-cursor fast path from a free block.
                let cursor = (0..total).find(|&b| !used(&bm, b) && b >= total / 2);
                if let Some(cursor) = cursor {
                    w.bitmap = bm.clone();
                    w.free_blocks = free;
                    w.next_alloc = cursor;
                    let e = w.allocate_largest_run(max).unwrap();
                    assert_eq!(e.start_block, cursor);
                    assert_eq!(e.block_count, ref_cursor_run(&bm, total, cursor, max));
                }
            }

            // free(): clears exactly the set bits in range and credits them.
            for (start, n) in [(0u32, 64u32), (5, 3), (9, 40), (total - 20, 20)] {
                w.bitmap = bm.clone();
                w.free_blocks = free;
                w.next_alloc = total;
                w.free(start, n);
                let mut expect = bm.clone();
                let mut credited = 0;
                for b in start..start + n {
                    let m = 0x80u8 >> (b & 7);
                    if expect[(b / 8) as usize] & m != 0 {
                        expect[(b / 8) as usize] &= !m;
                        credited += 1;
                    }
                }
                assert_eq!(w.bitmap, expect, "free({start}, {n})");
                assert_eq!(w.free_blocks, free + credited);
            }

            // set_used(): sets exactly the range.
            for (start, n) in [(0u32, 64u32), (5, 3), (9, 40), (total - 20, 20)] {
                w.bitmap = bm.clone();
                w.set_used(start, n);
                let mut expect = bm.clone();
                set_ref(&mut expect, start, n);
                assert_eq!(w.bitmap, expect, "set_used({start}, {n})");
            }
        }
    }
}

/// The catalog and attributes files fragmented past the volume header's
/// eight extents, the rest in the extents-overflow tree under CNID 4 / 8
/// (TN1150). The writer never produces that layout, so the fixture is a
/// volume it wrote, re-laid-out by hand at the byte level.
#[cfg(test)]
mod special_overflow_tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::hfs_plus::HfsPlus;
    use crate::fs::hfs_plus::verify::verify;
    use crate::fs::verify::VerifyOpts;

    const VH: usize = VOLUME_HEADER_OFFSET as usize;
    const VH_EXTENTS_FORK: usize = 0x0C0;
    const VH_CATALOG_FORK: usize = 0x110;
    const VH_ATTRIBUTES_FORK: usize = 0x160;

    type Snapshot = Vec<(String, Vec<u8>)>;
    /// One extents-overflow record: file ID, first fork block, extents.
    type OverflowRecord = (u32, u32, Vec<(u32, u32)>);

    fn be32(img: &[u8], at: usize) -> u32 {
        u32::from_be_bytes(img[at..at + 4].try_into().unwrap())
    }

    fn fork_at(img: &[u8], vh_off: usize) -> ForkData {
        let mut b = [0u8; FORK_DATA_SIZE];
        b.copy_from_slice(&img[VH + vh_off..VH + vh_off + FORK_DATA_SIZE]);
        ForkData::decode(&b)
    }

    /// Write `bytes` at `vh_off` in both volume headers.
    fn patch_vh(img: &mut [u8], vh_off: usize, bytes: &[u8]) {
        let bs = be32(img, VH + 40) as usize;
        let total = be32(img, VH + 44) as usize;
        let alt = total * bs - 1024;
        for base in [VH, alt] {
            img[base + vh_off..base + vh_off + bytes.len()].copy_from_slice(bytes);
        }
    }

    /// A volume with a multi-level catalog and a multi-leaf attributes
    /// tree, flushed.
    fn sample() -> Vec<u8> {
        let mut dev = MemoryBackend::new(16 * 1024 * 1024);
        let opts = FormatOpts {
            volume_name: "Frag".into(),
            attributes_nodes: 16,
            ..FormatOpts::default()
        };
        let mut hfs = HfsPlus::format(&mut dev, &opts).unwrap();
        for d in 0..4 {
            hfs.create_dir(&mut dev, &format!("/d{d}"), 0o755, 0, 0, 0)
                .unwrap();
            for i in 0..30usize {
                let path = format!("/d{d}/file-{i:02}");
                let body: Vec<u8> = (0..500 + i * 211).map(|n| (n + d + i) as u8).collect();
                hfs.create_file(
                    &mut dev,
                    &path,
                    &mut &body[..],
                    body.len() as u64,
                    0o644,
                    0,
                    0,
                    0,
                )
                .unwrap();
                if i % 3 == 0 {
                    hfs.set_xattr(&mut dev, &path, "user.inline", &vec![i as u8; 1500])
                        .unwrap();
                }
                if i % 10 == 0 {
                    hfs.set_xattr(&mut dev, &path, "user.fork", &vec![d as u8; 9000])
                        .unwrap();
                }
            }
        }
        hfs.flush(&mut dev).unwrap();
        dev.as_slice().to_vec()
    }

    /// Move the catalog and attributes files into scattered runs — eight
    /// single-block extents in the volume header, then runs of 3 and 1
    /// blocks recorded in the extents-overflow tree — and zero where they
    /// used to be. With 8 KiB nodes over 4 KiB blocks, nodes straddle
    /// extents.
    fn fragment_special_files(img: &mut [u8]) {
        let bs = be32(img, VH + 40) as usize;
        let total = be32(img, VH + 44);
        let bitmap_off = fork_at(img, 0x070).extents[0].start_block as usize * bs;
        let ext_off = fork_at(img, VH_EXTENTS_FORK).extents[0].start_block as usize * bs;
        let ns = u16::from_be_bytes([img[ext_off + 32], img[ext_off + 33]]) as usize;
        assert_eq!(be32(img, ext_off + 14 + 2), 0, "extents tree starts empty");

        let mut cursor = total / 2;
        let mut records: Vec<OverflowRecord> = Vec::new();
        for (vh_off, cnid) in [(VH_CATALOG_FORK, 4u32), (VH_ATTRIBUTES_FORK, 8u32)] {
            let fork = fork_at(img, vh_off);
            assert_eq!(u64::from(fork.total_blocks), fork.inline_blocks());
            assert!(
                fork.total_blocks > 16,
                "fixture needs a fork worth fragmenting"
            );
            let old: Vec<u32> = fork
                .extents
                .iter()
                .flat_map(|e| e.start_block..e.start_block + e.block_count)
                .collect();
            // New runs, each followed by a block left alone.
            let mut runs: Vec<(u32, u32)> = Vec::new();
            let mut done = 0u32;
            while done < fork.total_blocks {
                let want = if runs.len() < 8 || runs.len() % 2 == 1 {
                    1
                } else {
                    3
                };
                let len = want.min(fork.total_blocks - done);
                for b in cursor..cursor + len {
                    let (byte, bit) = (bitmap_off + b as usize / 8, 0x80u8 >> (b % 8));
                    assert_eq!(img[byte] & bit, 0, "block {b} should be free");
                    img[byte] |= bit;
                    let src = old[(done + b - cursor) as usize] as usize * bs;
                    img.copy_within(src..src + bs, b as usize * bs);
                }
                runs.push((cursor, len));
                cursor += len + 1;
                done += len;
            }
            for &b in &old {
                img[bitmap_off + b as usize / 8] &= !(0x80u8 >> (b % 8));
                img[b as usize * bs..(b as usize + 1) * bs].fill(0);
            }
            assert!(runs.len() > 8);
            let mut inline = Vec::new();
            for &(start, len) in &runs[..8] {
                inline.extend_from_slice(&start.to_be_bytes());
                inline.extend_from_slice(&len.to_be_bytes());
            }
            patch_vh(img, vh_off + 16, &inline);
            let mut fork_block: u32 = runs[..8].iter().map(|r| r.1).sum();
            for group in runs[8..].chunks(8) {
                records.push((cnid, fork_block, group.to_vec()));
                fork_block += group.iter().map(|r| r.1).sum::<u32>();
            }
        }

        // One leaf (node 1) holding every record, in key order.
        let leaf = ext_off + ns;
        let mut at = leaf + NODE_DESCRIPTOR_SIZE;
        img[leaf..leaf + ns].fill(0);
        img[leaf + 8] = KIND_LEAF as u8;
        img[leaf + 9] = 1;
        img[leaf + 10..leaf + 12].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for (i, (cnid, start, group)) in records.iter().enumerate() {
            let slot = leaf + ns - 2 * (i + 1);
            img[slot..slot + 2].copy_from_slice(&((at - leaf) as u16).to_be_bytes());
            let mut rec = encode_extent_key(FORK_DATA, *cnid, *start);
            for &(s, n) in group {
                rec.extend_from_slice(&s.to_be_bytes());
                rec.extend_from_slice(&n.to_be_bytes());
            }
            rec.resize(12 + EXTENT_RECORD_SIZE, 0);
            img[at..at + rec.len()].copy_from_slice(&rec);
            at += rec.len();
        }
        let free_slot = leaf + ns - 2 * (records.len() + 1);
        assert!(at <= free_slot, "records must fit one leaf");
        img[free_slot..free_slot + 2].copy_from_slice(&((at - leaf) as u16).to_be_bytes());

        // Header record: depth 1, root = first leaf = last leaf = node 1.
        let h = ext_off + NODE_DESCRIPTOR_SIZE;
        img[h..h + 2].copy_from_slice(&1u16.to_be_bytes());
        img[h + 2..h + 6].copy_from_slice(&1u32.to_be_bytes());
        img[h + 6..h + 10].copy_from_slice(&(records.len() as u32).to_be_bytes());
        img[h + 10..h + 14].copy_from_slice(&1u32.to_be_bytes());
        img[h + 14..h + 18].copy_from_slice(&1u32.to_be_bytes());
        assert!(be32(img, h + 22) >= 2, "extents tree needs a second node");
        let free_nodes = be32(img, h + 26) - 1;
        img[h + 26..h + 30].copy_from_slice(&free_nodes.to_be_bytes());
        let map = u16::from_be_bytes([img[ext_off + ns - 6], img[ext_off + ns - 5]]) as usize;
        img[ext_off + map] |= 0x40;
    }

    fn fragmented() -> Vec<u8> {
        let mut img = sample();
        fragment_special_files(&mut img);
        for vh_off in [VH_CATALOG_FORK, VH_ATTRIBUTES_FORK] {
            let fork = fork_at(&img, vh_off);
            assert!(u64::from(fork.total_blocks) > fork.inline_blocks());
        }
        img
    }

    /// Everything a reader can see: each directory's listing, each
    /// file's bytes and each entry's extended attributes.
    fn snapshot(hfs: &HfsPlus, dev: &mut MemoryBackend) -> Snapshot {
        let mut out = Vec::new();
        let mut dirs = vec!["/".to_string()];
        while let Some(dir) = dirs.pop() {
            let mut entries = hfs.list_path(dev, &dir).unwrap();
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for e in entries {
                let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                if e.kind == crate::fs::EntryKind::Dir {
                    out.push((path.clone(), Vec::new()));
                    dirs.push(path);
                    continue;
                }
                let mut body = Vec::new();
                hfs.open_file_reader(dev, &path)
                    .unwrap()
                    .read_to_end(&mut body)
                    .unwrap();
                for name in ["user.inline", "user.fork", "user.new"] {
                    if let Some(v) = hfs.get_xattr(dev, &path, name).unwrap() {
                        out.push((format!("{path}#{name}"), v));
                    }
                }
                out.push((path, body));
            }
        }
        out.sort();
        out
    }

    fn assert_clean(dev: &mut MemoryBackend) {
        let r = verify(dev, &VerifyOpts::default()).unwrap();
        assert!(r.is_clean(), "{:#?}", r.diagnostics);
    }

    #[test]
    fn fragmented_catalog_and_attributes_files_open_and_read() {
        let mut plain = MemoryBackend::from_bytes(sample());
        let want = snapshot(&HfsPlus::open(&mut plain).unwrap(), &mut plain);
        assert!(want.len() > 120 && want.iter().any(|(p, _)| p.ends_with("#user.fork")));

        let mut dev = MemoryBackend::from_bytes(fragmented());
        assert_clean(&mut dev);
        let lazy = HfsPlus::open_lazy(&mut dev).unwrap();
        assert_eq!(snapshot(&lazy, &mut dev), want);
        let eager = HfsPlus::open(&mut dev).unwrap();
        assert_eq!(snapshot(&eager, &mut dev), want);
    }

    /// The same edits on the plain and on the fragmented volume leave the
    /// same contents; the fragmented one keeps its layout and stays
    /// consistent.
    #[test]
    fn writes_to_overflowed_special_files_round_trip() {
        let edit = |img: Vec<u8>| -> (Vec<u8>, Snapshot) {
            let mut dev = MemoryBackend::from_bytes(img);
            let mut hfs = HfsPlus::open(&mut dev).unwrap();
            let body = vec![0xA5u8; 10_000];
            hfs.create_file(
                &mut dev,
                "/d1/new",
                &mut &body[..],
                body.len() as u64,
                0o644,
                0,
                0,
                0,
            )
            .unwrap();
            hfs.set_xattr(&mut dev, "/d1/new", "user.new", &[3u8; 2000])
                .unwrap();
            hfs.set_xattr(&mut dev, "/d2/file-07", "user.new", &[4u8; 9000])
                .unwrap();
            hfs.remove(&mut dev, "/d3/file-00").unwrap();
            hfs.remove(&mut dev, "/d0/file-29").unwrap();
            hfs.flush(&mut dev).unwrap();
            // The handle re-reads its trees after a flush.
            let after_flush = snapshot(&hfs, &mut dev);
            drop(hfs);
            let reopened = HfsPlus::open_lazy(&mut dev).unwrap();
            assert_eq!(snapshot(&reopened, &mut dev), after_flush);
            (dev.as_slice().to_vec(), after_flush)
        };
        let (_, want) = edit(sample());
        assert!(want.iter().any(|(p, _)| p == "/d1/new#user.new"));
        assert!(!want.iter().any(|(p, _)| p == "/d3/file-00"));

        let before = fragmented();
        let (after, got) = edit(before.clone());
        assert_eq!(got, want);
        for vh_off in [VH_CATALOG_FORK, VH_ATTRIBUTES_FORK] {
            let (was, is) = (fork_at(&before, vh_off), fork_at(&after, vh_off));
            assert_eq!(was.total_blocks, is.total_blocks);
            assert_eq!(was.extents, is.extents);
        }
        assert_clean(&mut MemoryBackend::from_bytes(after));
    }

    /// A catalog that outgrows a fork continuing in the extents-overflow
    /// file is refused before anything is written.
    #[test]
    fn growing_an_overflowed_catalog_is_refused_without_writing() {
        let before = fragmented();
        let cat = fork_at(&before, VH_CATALOG_FORK);
        let bs = be32(&before, VH + 40) as usize;
        let mut dev = MemoryBackend::from_bytes(before.clone());
        let mut hfs = HfsPlus::open(&mut dev).unwrap();
        // Empty files: nothing but catalog records, each over 400 bytes.
        let pad = "n".repeat(100);
        for i in 0..cat.total_blocks as usize * bs / 400 {
            let path = format!("/d0/{pad}-{i:05}");
            hfs.create_file(&mut dev, &path, &mut std::io::empty(), 0, 0o644, 0, 0, 0)
                .unwrap();
        }
        let err = hfs.flush(&mut dev).unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("extents-overflow file"), "{err}");
        assert!(
            dev.as_slice() == &before[..],
            "a refused flush must not write"
        );
    }

    #[test]
    fn broken_special_file_overflow_extents_are_an_error() {
        let good = fragmented();
        let opens = |img: Vec<u8>| {
            let mut dev = MemoryBackend::from_bytes(img);
            (
                HfsPlus::open_lazy(&mut dev).map(|_| ()),
                HfsPlus::open(&mut dev).map(|_| ()),
            )
        };

        // More blocks claimed than inline + overflow extents cover.
        for vh_off in [VH_CATALOG_FORK, VH_ATTRIBUTES_FORK] {
            let mut img = good.clone();
            let total = fork_at(&img, vh_off).total_blocks + 4;
            patch_vh(&mut img, vh_off + 12, &total.to_be_bytes());
            let (lazy, eager) = opens(img);
            assert!(
                matches!(lazy, Err(crate::Error::InvalidImage(_))),
                "{lazy:?}"
            );
            assert!(
                matches!(eager, Err(crate::Error::InvalidImage(_))),
                "{eager:?}"
            );
        }

        // The overflow records gone: an empty extents-overflow tree.
        let mut img = good.clone();
        let bs = be32(&img, VH + 40) as usize;
        let ext_off = fork_at(&img, VH_EXTENTS_FORK).extents[0].start_block as usize * bs;
        let h = ext_off + NODE_DESCRIPTOR_SIZE;
        img[h + 2..h + 6].fill(0); // rootNode
        img[h + 10..h + 14].fill(0); // firstLeafNode
        let (lazy, eager) = opens(img);
        assert!(
            matches!(lazy, Err(crate::Error::InvalidImage(_))),
            "{lazy:?}"
        );
        assert!(
            matches!(eager, Err(crate::Error::InvalidImage(_))),
            "{eager:?}"
        );

        // No extents-overflow file at all.
        let mut img = good.clone();
        patch_vh(&mut img, VH_EXTENTS_FORK, &[0u8; FORK_DATA_SIZE]);
        let (lazy, eager) = opens(img);
        assert!(
            matches!(lazy, Err(crate::Error::InvalidImage(_))),
            "{lazy:?}"
        );
        assert!(
            matches!(eager, Err(crate::Error::InvalidImage(_))),
            "{eager:?}"
        );

        // A record that does not continue the fork where the previous
        // extents end: the writable open, which would rewrite the tree
        // through these extents, refuses it.
        let mut img = good;
        let ns = u16::from_be_bytes([img[ext_off + 32], img[ext_off + 33]]) as usize;
        let key_start = ext_off + ns + NODE_DESCRIPTOR_SIZE + 8;
        assert_eq!(
            be32(&img, key_start),
            8,
            "first record: catalog, fork block 8"
        );
        img[key_start..key_start + 4].copy_from_slice(&9u32.to_be_bytes());
        let (_, eager) = opens(img);
        assert!(
            matches!(eager, Err(crate::Error::InvalidImage(_))),
            "{eager:?}"
        );
    }
}
