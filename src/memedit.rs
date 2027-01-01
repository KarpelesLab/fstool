//! In-memory authoring — create a blank filesystem or a partitioned disk,
//! edit it, and export the bytes at any point.
//!
//! Where [`crate::memconv`] is byte-in / byte-out (probe an existing blob,
//! browse it, transcode it), this module is the *authoring* half: start from
//! nothing, format a volume, add files and directories, and hand back the
//! image whenever the caller asks. It exists for the browser build, where
//! there is no host filesystem to stage into, but nothing here is
//! wasm-specific.
//!
//! Everything hangs off one type, [`Workspace`], which owns the whole image
//! and hands out a checked-out view of one filesystem at a time:
//!
//! ```text
//!   Workspace
//!     disk:  Vec<u8>          the bytes that get downloaded
//!     table: Option<..>       partition layout, for a whole-disk workspace
//!     open:  Option<OpenFs>   the filesystem currently being edited
//! ```
//!
//! A bare-filesystem workspace has no table and its single filesystem spans
//! the whole image. A disk workspace starts as an empty MBR/GPT and grows
//! partitions one at a time; opening partition *N* copies its byte range out
//! into a scratch device, and every edit is spliced back into `disk` on the
//! next [`Workspace::export`] or when a different partition is opened. That
//! keeps the invariant the caller cares about — *the bytes you download are
//! the bytes you edited* — inside Rust rather than in the UI.
//!
//! ```no_run
//! use fstool::memedit::Workspace;
//! let mut ws = Workspace::new_filesystem("ext4", 32 << 20, "")?;
//! ws.mkdir("/etc")?;
//! ws.add_file("/etc/hostname", b"fstool\n".to_vec())?;
//! let image = ws.export()?;          // a real ext4 image
//! # Ok::<(), fstool::Error>(())
//! ```

use crate::block::{BlockDevice, MemoryBackend};
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "ntfs",
    feature = "xfs",
    feature = "apfs",
    feature = "hfs-plus",
    feature = "hfs",
    feature = "affs",
    feature = "littlefs",
    feature = "f2fs",
    feature = "grf",
    feature = "udf"
))]
use crate::format_opts::OptionMap;
#[cfg(any(feature = "xfs", feature = "grf"))]
use crate::fs::FilesystemFactory;
use crate::fs::{FileMeta, FileSource, MutationCapability};
use crate::inspect::AnyFs;
use crate::part::{Gpt, Mbr, Partition, PartitionKind, PartitionTable};
use crate::{Error, Result};

/// Sector size every layout calculation here assumes.
const SECTOR: u64 = 512;
/// Partition start alignment, in sectors (1 MiB — what every modern
/// partitioner uses).
const ALIGN_LBA: u64 = 2048;
/// LBAs GPT reserves at the end of the disk for its backup table.
const GPT_TAIL_LBA: u64 = 34;

// ======================================================================
// The catalogue of filesystems a workspace can create.
// ======================================================================

/// A filesystem type [`Workspace::new_filesystem`] can format from scratch.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct FsTypeInfo {
    /// Id accepted by [`Workspace::new_filesystem`] and `add_partition`.
    pub id: &'static str,
    /// Human label for a picker.
    pub label: &'static str,
    /// Smallest volume this writer accepts, in bytes. Offering anything
    /// below this just produces a format error.
    pub min_size: u64,
    /// A size that comfortably works, for pre-filling a form.
    pub default_size: u64,
    /// Whether files can be added *after* formatting. `false` marks the
    /// build-once formats (squashfs, ISO, the archive writers), which
    /// still accept content — they just can't be re-opened and extended,
    /// so a workspace keeps their handle alive for the whole session.
    pub editable: bool,
    /// `-O key=val` knobs worth surfacing, comma-separated. Empty when the
    /// defaults are the only sensible choice.
    pub options: &'static str,
}

/// Every filesystem a [`Workspace`] can create. The list is deliberately
/// conservative: each entry is exercised by
/// `every_advertised_filesystem_formats_and_accepts_a_file`, so an id that
/// appears here really does format blank and really does take a file.
/// Only the backends compiled into this build (their Cargo feature on)
/// are listed.
pub fn creatable_filesystems() -> Vec<FsTypeInfo> {
    vec![
        #[cfg(feature = "ext")]
        FsTypeInfo {
            id: "ext2",
            label: "ext2",
            min_size: 1 << 20,
            default_size: 32 << 20,
            editable: true,
            options: "block_size,volume_label,inodes_count",
        },
        #[cfg(feature = "ext")]
        FsTypeInfo {
            id: "ext3",
            label: "ext3 (journalled)",
            min_size: 8 << 20,
            default_size: 64 << 20,
            editable: true,
            options: "block_size,volume_label,journal_blocks",
        },
        #[cfg(feature = "ext")]
        FsTypeInfo {
            id: "ext4",
            label: "ext4",
            min_size: 8 << 20,
            default_size: 64 << 20,
            editable: true,
            options: "block_size,volume_label,journal_blocks",
        },
        #[cfg(feature = "fat")]
        FsTypeInfo {
            id: "fat12",
            label: "FAT12",
            min_size: 64 << 10,
            default_size: 1440 << 10,
            editable: true,
            options: "volume_label,volume_id,root_entries",
        },
        #[cfg(feature = "fat")]
        FsTypeInfo {
            id: "fat16",
            label: "FAT16",
            min_size: 4 << 20,
            default_size: 32 << 20,
            editable: true,
            options: "volume_label,volume_id,root_entries",
        },
        #[cfg(feature = "fat")]
        FsTypeInfo {
            id: "fat32",
            label: "FAT32",
            min_size: 34 << 20,
            default_size: 64 << 20,
            editable: true,
            options: "volume_label,volume_id",
        },
        #[cfg(feature = "exfat")]
        FsTypeInfo {
            id: "exfat",
            label: "exFAT",
            min_size: 16 << 20,
            default_size: 64 << 20,
            editable: true,
            options: "volume_label,volume_serial_number,bytes_per_sector_shift,sectors_per_cluster_shift",
        },
        #[cfg(feature = "apfs")]
        FsTypeInfo {
            id: "apfs",
            label: "APFS",
            min_size: 256 << 10,
            default_size: 32 << 20,
            editable: true,
            options: "volume_label,block_size,total_blocks",
        },
        #[cfg(feature = "ntfs")]
        FsTypeInfo {
            id: "ntfs",
            label: "NTFS",
            min_size: 16 << 20,
            default_size: 64 << 20,
            editable: true,
            options: "volume_label",
        },
        #[cfg(feature = "xfs")]
        FsTypeInfo {
            id: "xfs",
            label: "XFS",
            min_size: 32 << 20,
            default_size: 128 << 20,
            editable: true,
            options: "",
        },
        #[cfg(feature = "hfs-plus")]
        FsTypeInfo {
            id: "hfs+",
            label: "HFS+",
            min_size: 4 << 20,
            default_size: 64 << 20,
            editable: true,
            options: "volume_name,journaled,case_sensitive",
        },
        #[cfg(feature = "hfs")]
        FsTypeInfo {
            id: "hfs",
            label: "HFS (Mac OS ≤ 8)",
            min_size: 1 << 20,
            default_size: 32 << 20,
            editable: true,
            options: "volume_name",
        },
        #[cfg(feature = "affs")]
        FsTypeInfo {
            id: "affs",
            label: "Amiga OFS/FFS",
            min_size: 512 << 10,
            default_size: 880 << 10,
            editable: true,
            options: "fstype,intl,volume_name",
        },
        #[cfg(feature = "littlefs")]
        FsTypeInfo {
            id: "littlefs",
            label: "littlefs",
            min_size: 16 << 10,
            default_size: 4 << 20,
            editable: true,
            options: "block_size,block_count,prog_size,version,name_max,inline_max",
        },
        #[cfg(feature = "f2fs")]
        FsTypeInfo {
            id: "f2fs",
            label: "F2FS",
            min_size: 64 << 20,
            default_size: 128 << 20,
            editable: true,
            options: "",
        },
        #[cfg(feature = "grf")]
        FsTypeInfo {
            id: "grf",
            label: "GRF (Ragnarok)",
            min_size: 64 << 10,
            default_size: 16 << 20,
            editable: true,
            options: "",
        },
        #[cfg(feature = "udf")]
        FsTypeInfo {
            id: "udf",
            label: "UDF",
            min_size: 1 << 20,
            default_size: 64 << 20,
            editable: false,
            options: "revision,volume_label,logical_volume_id,file_set_id,block_size,access",
        },
    ]
}

/// Look up a creatable filesystem by id.
fn fs_type_info(id: &str) -> Option<&'static FsTypeInfo> {
    // The catalogue is static data; leak it once so callers get a
    // `'static` reference without rebuilding the vec on every lookup.
    use std::sync::OnceLock;
    static ALL: OnceLock<Vec<FsTypeInfo>> = OnceLock::new();
    let all = ALL.get_or_init(creatable_filesystems);
    let id = id.trim().to_ascii_lowercase();
    all.iter().find(|f| f.id == id)
}

/// Normalise the aliases a user might type for a filesystem id.
fn canonical_fs_id(fs_type: &str) -> String {
    match fs_type.trim().to_ascii_lowercase().as_str() {
        "vfat" => "fat32".to_string(),
        "hfsplus" => "hfs+".to_string(),
        "ofs" | "ffs" => "affs".to_string(),
        "lfs" => "littlefs".to_string(),
        other => other.to_string(),
    }
}

// ======================================================================
// Formatting a blank filesystem.
// ======================================================================

/// Format a blank filesystem of `fs_type` onto `dev`, which must already be
/// sized. `options` is a `-O`-style `key=val,key=val` string.
///
/// Returns the *live* handle, not a re-opened one. That matters for the
/// build-once writers (F2FS most obviously): a freshly formatted handle
/// accepts content, a re-opened one does not.
///
/// A filesystem whose writer is not compiled into this build (its Cargo
/// feature is off) fails with [`Error::Unsupported`] naming the feature.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "ntfs",
    feature = "xfs",
    feature = "apfs",
    feature = "hfs-plus",
    feature = "hfs",
    feature = "affs",
    feature = "littlefs",
    feature = "f2fs",
    feature = "grf",
    feature = "udf"
))]
fn format_blank(
    fs_type: &str,
    dev: &mut MemoryBackend,
    options: &str,
    partition_start: u64,
) -> Result<AnyFs> {
    let id = canonical_fs_id(fs_type);
    #[cfg(not(any(feature = "fat", feature = "exfat")))]
    let _ = partition_start;
    // Every arm but F2FS's takes knobs off the bag; F2FS only consumes it.
    #[cfg_attr(
        not(any(
            feature = "ext",
            feature = "fat",
            feature = "exfat",
            feature = "ntfs",
            feature = "xfs",
            feature = "apfs",
            feature = "hfs-plus",
            feature = "hfs",
            feature = "affs",
            feature = "littlefs",
            feature = "grf",
            feature = "udf"
        )),
        allow(unused_mut)
    )]
    let mut bag = if options.trim().is_empty() {
        OptionMap::new()
    } else {
        OptionMap::from_cli(options)?
    };
    #[cfg(any(feature = "ext", feature = "fat"))]
    let size = dev.total_size();

    let fs = match id.as_str() {
        #[cfg(feature = "ext")]
        "ext2" | "ext3" | "ext4" => {
            use crate::fs::ext::{Ext, FormatOpts, FsKind};
            let kind = match id.as_str() {
                "ext2" => FsKind::Ext2,
                "ext3" => FsKind::Ext3,
                _ => FsKind::Ext4,
            };
            // `block_size` has to be settled before the rest of the layout,
            // so it comes off the bag first (as the CLI's `create` does).
            let block_size = bag.take_u32("block_size")?.unwrap_or(4096);
            if !block_size.is_power_of_two() || !(1024..=65536).contains(&block_size) {
                return Err(Error::InvalidArgument(format!(
                    "ext: invalid block size {block_size}"
                )));
            }
            let mut opts = FormatOpts {
                kind,
                block_size,
                // A fresh MemoryBackend is already zero, so the formatter
                // can skip its up-front zeroing pass.
                prezeroed: true,
                sparse: true,
                ..FormatOpts::default()
            };
            // Fill the device: blocks stay a multiple of 8 for the bitmap,
            // and inode density tracks mke2fs's 1-per-16-KiB rule.
            let max_blocks = u32::try_from(size / u64::from(block_size)).unwrap_or(u32::MAX);
            opts.blocks_count = (max_blocks / 8) * 8;
            opts.inodes_count =
                (u64::from(opts.blocks_count) * u64::from(block_size) / 16_384).max(16) as u32;
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            AnyFs::Ext(Box::new(Ext::format_with(dev, &opts)?))
        }
        #[cfg(feature = "fat")]
        "fat12" | "fat16" | "fat32" => {
            use crate::fs::fat::{Fat32, FatFormatOpts, parse_fat_kind};
            let total_sectors = u32::try_from(size / SECTOR).map_err(|_| {
                Error::InvalidArgument("fat: volume too large for a 32-bit sector count".into())
            })?;
            let mut opts = FatFormatOpts {
                kind: parse_fat_kind(&id)?,
                total_sectors,
                hidden_sectors: u32::try_from(partition_start / SECTOR).unwrap_or(0),
                ..FatFormatOpts::default()
            };
            opts.apply_options(&mut bag)?;
            opts.total_sectors = total_sectors;
            bag.check_empty(&id)?;
            AnyFs::Fat32(Box::new(Fat32::format(dev, &opts)?))
        }
        #[cfg(feature = "exfat")]
        "exfat" => {
            use crate::fs::exfat::{Exfat, FormatOpts};
            let mut opts = FormatOpts {
                partition_start,
                ..Default::default()
            };
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            AnyFs::Exfat(Box::new(Exfat::format(dev, &opts)?))
        }
        #[cfg(feature = "apfs")]
        "apfs" => {
            use crate::fs::apfs::{Apfs, ApfsFormatOpts};
            use crate::fs::{Filesystem, FilesystemFactory};
            let mut opts = ApfsFormatOpts::default();
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            // The one-pass formatter becomes a reader on flush. Reopen
            // the initial checkpoint with the in-place writer so the
            // workspace remains editable across exports.
            let mut initial = <Apfs as FilesystemFactory>::format(dev, &opts)?;
            initial.flush(dev)?;
            drop(initial);
            AnyFs::Apfs(Box::new(Apfs::open_writable(dev)?))
        }
        #[cfg(feature = "ntfs")]
        "ntfs" => {
            use crate::fs::ntfs::{Ntfs, format::FormatOpts};
            let mut opts = FormatOpts::default();
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            AnyFs::Ntfs(Box::new(Ntfs::format(dev, &opts)?))
        }
        #[cfg(feature = "xfs")]
        "xfs" => {
            use crate::fs::xfs::{Xfs, format::FormatOpts};
            let mut opts = FormatOpts::default();
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            AnyFs::Xfs(Box::new(Xfs::format(dev, &opts)?))
        }
        #[cfg(feature = "hfs-plus")]
        "hfs+" => {
            use crate::fs::hfs_plus::{FormatOpts, HfsPlus};
            let mut opts = FormatOpts {
                volume_name: "Untitled".to_string(),
                ..FormatOpts::default()
            };
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            AnyFs::HfsPlus(Box::new(HfsPlus::format(dev, &opts)?))
        }
        #[cfg(feature = "hfs")]
        "hfs" => {
            use crate::fs::hfs::{Hfs, HfsFormatOpts};
            // Classic HFS has no `apply_options`; its two knobs are read
            // straight off the bag, matching `spec::hfs_format_opts`.
            let mut opts = HfsFormatOpts::default();
            if let Some(name) = bag
                .take_str("volume_name")
                .or_else(|| bag.take_str("volume_label"))
            {
                opts.volume_name = name;
            }
            if let Some(b) = bag.take_u32("block_size")? {
                opts.block_size = Some(b);
            }
            bag.check_empty(&id)?;
            AnyFs::Hfs(Box::new(Hfs::format(dev, &opts)?))
        }
        #[cfg(feature = "affs")]
        "affs" => {
            use crate::fs::affs::{Affs, AffsFormatOpts};
            // Same knobs `spec::affs_format_opts` accepts.
            let mut opts = AffsFormatOpts::default();
            if let Some(name) = bag
                .take_str("volume_name")
                .or_else(|| bag.take_str("volume_label"))
            {
                opts.volume_name = name;
            }
            if let Some(t) = bag.take_str("fstype") {
                match t.to_ascii_lowercase().as_str() {
                    "ffs" => opts.ffs = true,
                    "ofs" => opts.ffs = false,
                    other => {
                        return Err(Error::InvalidArgument(format!(
                            "affs: unknown fstype {other:?} (use ffs|ofs)"
                        )));
                    }
                }
            }
            if let Some(b) = bag.take_bool("intl")? {
                opts.intl = b;
            }
            bag.check_empty(&id)?;
            AnyFs::Affs(Box::new(Affs::format(dev, &opts)?))
        }
        #[cfg(feature = "littlefs")]
        "littlefs" => {
            use crate::fs::littlefs::{LittleFs, LittleFsFormatOpts};
            // Same knobs `spec::littlefs_format_opts` accepts.
            let mut opts = LittleFsFormatOpts::default();
            if let Some(b) = bag.take_u32("block_size")? {
                opts.block_size = b;
            }
            if let Some(b) = bag.take_u32("block_count")? {
                opts.block_count = Some(b);
            }
            if let Some(p) = bag.take_u32("prog_size")? {
                opts.prog_size = p;
            }
            if let Some(v) = bag.take_str("version") {
                opts.disk_version = crate::spec::parse_littlefs_version(&v)?;
            }
            if let Some(n) = bag.take_u32("name_max")? {
                opts.name_max = n;
            }
            if let Some(n) = bag.take_u32("inline_max")? {
                opts.inline_max = Some(n);
            }
            bag.check_empty(&id)?;
            AnyFs::LittleFs(Box::new(LittleFs::format(dev, &opts)?))
        }
        #[cfg(feature = "f2fs")]
        "f2fs" => {
            use crate::fs::f2fs::{F2fs, FormatOpts};
            let opts = FormatOpts::default();
            bag.check_empty(&id)?;
            AnyFs::F2fs(Box::new(F2fs::format(dev, &opts)?))
        }
        #[cfg(feature = "grf")]
        "grf" => {
            use crate::fs::grf::{FormatOpts, Grf};
            let mut opts = FormatOpts::default();
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            AnyFs::Grf(Box::new(Grf::format(dev, &opts)?))
        }
        #[cfg(feature = "udf")]
        "udf" => {
            use crate::fs::udf::{FormatOpts, Udf};
            // The workspace is a whole disk: cover it.
            let mut opts = FormatOpts {
                fill_device: true,
                ..FormatOpts::default()
            };
            opts.apply_options(&mut bag)?;
            bag.check_empty(&id)?;
            AnyFs::Udf(Box::new(Udf::format(dev, &opts)?))
        }
        other => return Err(cannot_create(other)),
    };
    Ok(fs)
}

/// [`format_blank`] for a build with no blank-formatting backend compiled
/// in at all: nothing can be created, so every id is refused.
#[cfg(not(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "ntfs",
    feature = "xfs",
    feature = "apfs",
    feature = "hfs-plus",
    feature = "hfs",
    feature = "affs",
    feature = "littlefs",
    feature = "f2fs",
    feature = "grf",
    feature = "udf"
)))]
fn format_blank(
    fs_type: &str,
    _dev: &mut MemoryBackend,
    _options: &str,
    _partition_start: u64,
) -> Result<AnyFs> {
    Err(cannot_create(&canonical_fs_id(fs_type)))
}

/// The Cargo feature that compiles in blank-formatting of filesystem id
/// `id` (already canonicalised), for every id [`format_blank`] knows.
/// `None` for an id it has never heard of.
fn fs_feature(id: &str) -> Option<&'static str> {
    Some(match id {
        "ext2" | "ext3" | "ext4" => "ext",
        "fat12" | "fat16" | "fat32" => "fat",
        "exfat" => "exfat",
        "apfs" => "apfs",
        "ntfs" => "ntfs",
        "xfs" => "xfs",
        "hfs+" => "hfs-plus",
        "hfs" => "hfs",
        "affs" => "affs",
        "littlefs" => "littlefs",
        "f2fs" => "f2fs",
        "grf" => "grf",
        "udf" => "udf",
        _ => return None,
    })
}

/// The error for a filesystem [`format_blank`] can't create: a known id
/// whose writer this build left out names the missing feature; anything
/// else is simply not creatable.
fn cannot_create(id: &str) -> Error {
    match fs_feature(id) {
        Some(feature) => Error::Unsupported(format!(
            "cannot create a blank {id:?} filesystem: this build of fstool was compiled \
             without the `{feature}` feature"
        )),
        None => Error::InvalidArgument(format!(
            "cannot create a blank {id:?} filesystem — see \
             memedit::creatable_filesystems()"
        )),
    }
}

// ======================================================================
// Workspace.
// ======================================================================

/// A filesystem checked out of the workspace for editing.
struct OpenFs {
    /// 1-indexed partition this came from; `None` for a bare-FS workspace.
    partition: Option<usize>,
    /// Byte range within `Workspace::disk` that this filesystem occupies.
    start: u64,
    len: u64,
    dev: MemoryBackend,
    fs: AnyFs,
    state: SyncState,
}

#[derive(PartialEq, Eq)]
enum SyncState {
    /// The disk already contains the checked-out bytes.
    Clean,
    /// A writer may still have staged metadata.
    Edited,
    /// The device is current but the disk needs updating before export.
    Flushed,
}

impl OpenFs {
    fn flush(&mut self) -> Result<()> {
        if self.state == SyncState::Edited {
            self.fs.flush(&mut self.dev)?;
            self.state = SyncState::Flushed;
        }
        Ok(())
    }

    /// Check for a replacement through the active writer where on-disk
    /// getattr cannot see unflushed entries. Avoid a flush per upload.
    fn target_is_dir(&mut self, path: &str) -> Result<Option<bool>> {
        let dest = std::path::Path::new(path);
        // A single-backend build can exhaust the enum before the fallback.
        #[allow(unreachable_patterns)]
        match &mut self.fs {
            #[cfg(feature = "exfat")]
            AnyFs::Exfat(fs) => fs.upload_target_is_dir(&mut self.dev, path),
            #[cfg(feature = "f2fs")]
            AnyFs::F2fs(fs) if fs.writer.is_some() => {
                fs.writer.as_ref().unwrap().upload_target_is_dir(dest)
            }
            #[cfg(feature = "hfs-plus")]
            AnyFs::HfsPlus(fs) => {
                fs.load_writer_state(&mut self.dev)?;
                Ok(fs
                    .entry_info(path)
                    .ok()
                    .map(|e| e.kind == crate::fs::EntryKind::Dir))
            }
            fs => Ok(fs
                .getattr(&mut self.dev, dest)
                .ok()
                .map(|e| e.kind == crate::fs::EntryKind::Dir)),
        }
    }

    /// Prepare an independent writer on the current, flushed bytes.
    /// The original handle remains usable if the replacement fails.
    fn replacement_writer(&mut self) -> Result<AnyFs> {
        // F2FS cannot reconstruct its writer from a checkpoint yet.
        #[cfg(feature = "f2fs")]
        #[allow(irrefutable_let_patterns)]
        if let AnyFs::F2fs(fs) = &self.fs {
            return Ok(AnyFs::F2fs(fs.clone()));
        }
        let fs = AnyFs::open_writable(&mut self.dev)?;
        #[cfg(feature = "ext")]
        #[allow(unreachable_patterns)] // ext may be the only backend
        let fs = match (&self.fs, fs) {
            (AnyFs::Ext(old), AnyFs::Ext(mut new)) => {
                new.set_sparse(old.sparse);
                AnyFs::Ext(new)
            }
            (_, fs) => fs,
        };
        Ok(fs)
    }
}

/// Description of a workspace, for a UI to render. Serializable.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct WorkspaceInfo {
    /// `"gpt"` / `"mbr"` for a disk workspace, `None` for a bare filesystem.
    pub table: Option<String>,
    /// Total image size in bytes — what `export` will hand back.
    pub size: u64,
    /// Partitions, empty for a bare-filesystem workspace.
    pub partitions: Vec<PartitionInfo>,
    /// The partition currently open for editing, if any.
    pub open_partition: Option<usize>,
    /// Filesystem kind currently open for editing, if any.
    pub open_fs: Option<String>,
    /// Whether the open filesystem accepts `add_file` / `mkdir` / `remove`.
    pub open_editable: bool,
    /// Free bytes not yet covered by a partition (disk workspaces only).
    pub free_bytes: u64,
}

/// One partition of a disk workspace.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct PartitionInfo {
    /// 1-indexed, matching `disk.img:N`.
    pub index: usize,
    pub name: Option<String>,
    /// Semantic kind (`"linux"`, `"esp"`, `"fat32"`, …).
    pub kind: String,
    pub start: u64,
    pub size: u64,
    /// Filesystem formatted into it, if any.
    pub fs: Option<String>,
}

/// An in-memory image being authored: a bare filesystem or a partitioned
/// disk. See the [module docs](self) for the model.
///
/// The `Debug` impl deliberately omits `disk` — it is the whole image.
pub struct Workspace {
    /// The bytes `export` hands back.
    disk: Vec<u8>,
    /// `"gpt"` / `"mbr"`, and the partitions placed so far. `None` for a
    /// bare-filesystem workspace.
    table: Option<(String, Vec<Partition>)>,
    /// Per-partition filesystem id, parallel to the partition list. An
    /// entry is `None` until that partition is formatted.
    part_fs: Vec<Option<String>>,
    open: Option<OpenFs>,
}

impl std::fmt::Debug for Workspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workspace")
            .field("size", &self.disk.len())
            .field("table", &self.table.as_ref().map(|(l, p)| (l, p.len())))
            .field(
                "open_partition",
                &self.open.as_ref().and_then(|o| o.partition),
            )
            .finish()
    }
}

impl Workspace {
    // -- construction ---------------------------------------------------

    /// Format a blank `fs_type` filesystem of `size` bytes and open it for
    /// editing. `options` is a `-O`-style `key=val,key=val` string.
    pub fn new_filesystem(fs_type: &str, size: u64, options: &str) -> Result<Self> {
        let id = canonical_fs_id(fs_type);
        if let Some(info) = fs_type_info(&id)
            && size < info.min_size
        {
            return Err(Error::InvalidArgument(format!(
                "{}: needs at least {} bytes, got {size}",
                info.label, info.min_size
            )));
        }
        let mut dev = MemoryBackend::new(size);
        let fs = format_blank(&id, &mut dev, options, 0)?;
        let disk = vec![0u8; size as usize];
        let mut ws = Self {
            disk,
            table: None,
            part_fs: Vec::new(),
            open: Some(OpenFs {
                state: SyncState::Edited,
                partition: None,
                start: 0,
                len: size,
                dev,
                fs,
            }),
        };
        // Land the freshly formatted bytes in `disk` straight away, so an
        // export before any edit still produces a valid image.
        ws.sync_open()?;
        Ok(ws)
    }

    /// Create a blank whole-disk image of `size` bytes carrying an empty
    /// `table` (`"gpt"` or `"mbr"`). Add partitions with
    /// [`add_partition`](Self::add_partition).
    pub fn new_disk(size: u64, table: &str) -> Result<Self> {
        let label = table.trim().to_ascii_lowercase();
        if label != "gpt" && label != "mbr" {
            return Err(Error::InvalidArgument(format!(
                "unknown partition table {table:?} (want gpt or mbr)"
            )));
        }
        let min = (ALIGN_LBA + GPT_TAIL_LBA + ALIGN_LBA) * SECTOR;
        if size < min {
            return Err(Error::InvalidArgument(format!(
                "a partitioned disk needs at least {min} bytes, got {size}"
            )));
        }
        let mut ws = Self {
            disk: vec![0u8; size as usize],
            table: Some((label, Vec::new())),
            part_fs: Vec::new(),
            open: None,
        };
        ws.write_table()?;
        Ok(ws)
    }

    /// Adopt an existing image for editing. A partitioned disk keeps its
    /// table and partitions; a bare filesystem is opened directly.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let mut probe = MemoryBackend::from_bytes(bytes);
        if let Some(detected) = crate::inspect::detect_partition_table(&mut probe)? {
            let label = detected.label().to_string();
            let parts = detected.partitions().to_vec();
            let disk = probe.into_bytes();
            let part_fs = vec![None; parts.len()];
            let mut ws = Self {
                disk,
                table: Some((label, parts)),
                part_fs,
                open: None,
            };
            // Probe each partition so the UI can show what's in it.
            for i in 1..=ws.partitions().len() {
                ws.part_fs[i - 1] = ws.probe_partition(i);
            }
            return Ok(ws);
        }
        let disk = probe.into_bytes();
        let len = disk.len() as u64;
        let mut dev = MemoryBackend::from_bytes(disk.clone());
        let mut fs = AnyFs::open_writable(&mut dev).or_else(|_| AnyFs::open(&mut dev))?;
        crate::inspect::require_settled_ext(&mut fs, &mut dev, true)?;
        Ok(Self {
            disk,
            table: None,
            part_fs: Vec::new(),
            open: Some(OpenFs {
                state: SyncState::Clean,
                partition: None,
                start: 0,
                len,
                dev,
                fs,
            }),
        })
    }

    // -- partitions -----------------------------------------------------

    fn partitions(&self) -> &[Partition] {
        self.table
            .as_ref()
            .map(|(_, p)| p.as_slice())
            .unwrap_or(&[])
    }

    /// First LBA a new partition may start at, and the last usable LBA.
    fn free_span(&self) -> (u64, u64) {
        let total_lba = self.disk.len() as u64 / SECTOR;
        let label = self.table.as_ref().map(|(l, _)| l.as_str()).unwrap_or("");
        let (first, last_usable) = match label {
            "gpt" => crate::part::gpt::usable_range(&self.disk)
                .map(|(first, last)| (first, last.min(total_lba.saturating_sub(1))))
                .unwrap_or((ALIGN_LBA, 0)),
            "mbr" => (1, total_lba.saturating_sub(1)),
            _ => return (ALIGN_LBA, 0),
        };
        let cursor = self
            .partitions()
            .iter()
            .map(|p| p.start_lba.saturating_add(p.size_lba))
            .max()
            .unwrap_or(ALIGN_LBA)
            .max(first);
        (
            cursor.div_ceil(ALIGN_LBA).saturating_mul(ALIGN_LBA),
            last_usable,
        )
    }

    /// Append a partition and, when `fs_type` is non-empty, format it.
    ///
    /// `size` is in bytes; `None` claims all remaining space. `kind` is a
    /// partition-type name (`"linux"`, `"esp"`, `"fat32"`, `"exfat"`, `"apfs"`, `"msdata"`, a
    /// raw `"0x83"`, or a GPT type UUID). Returns the new 1-indexed
    /// partition number.
    pub fn add_partition(
        &mut self,
        size: Option<u64>,
        kind: &str,
        name: Option<&str>,
        fs_type: &str,
        fs_options: &str,
    ) -> Result<usize> {
        self.sync_open()?;
        let Some((label, _)) = self.table.as_ref() else {
            return Err(Error::InvalidArgument(
                "this workspace is a bare filesystem, not a partitioned disk".into(),
            ));
        };
        if !matches!(label.as_str(), "gpt" | "mbr") {
            return Err(Error::Unsupported(format!(
                "cannot append to {label} partition tables"
            )));
        }
        if label == "mbr" && self.partitions().len() >= 4 {
            return Err(Error::InvalidArgument(
                "MBR holds at most 4 partitions — use a GPT disk".into(),
            ));
        }
        let (start, last_usable) = self.free_span();
        if start > last_usable {
            return Err(Error::InvalidArgument(
                "no free space left on the disk".into(),
            ));
        }
        let size_lba = match size {
            Some(bytes) => {
                let n = bytes / SECTOR;
                if n == 0 {
                    return Err(Error::InvalidArgument("partition size is zero".into()));
                }
                n
            }
            None => last_usable + 1 - start,
        };
        if start + size_lba - 1 > last_usable {
            return Err(Error::InvalidArgument(format!(
                "partition of {} bytes does not fit in the {} bytes left",
                size_lba * SECTOR,
                (last_usable + 1 - start) * SECTOR
            )));
        }
        let pkind = crate::spec::parse_partition_kind(kind)?;
        if matches!(pkind, PartitionKind::Empty) {
            return Err(Error::InvalidArgument(
                "a partition must have a nonempty type".into(),
            ));
        }
        let mut part = Partition::new(start, size_lba, pkind);
        part.name = name.filter(|n| !n.is_empty()).map(|n| n.to_string());

        // Finish the format on a scratch device first. A failed writer
        // must leave both table copies and the current selection intact.
        let index = self.partitions().len() + 1;
        let formatted = if fs_type.trim().is_empty() {
            None
        } else {
            Some(Self::blank_partition(
                index,
                start * SECTOR,
                size_lba * SECTOR,
                fs_type,
                fs_options,
            )?)
        };
        if label == "gpt" {
            crate::part::gpt::append_partition(&mut self.disk, &mut part)?;
        } else {
            // Write only the new slot. Re-encoding the sector would
            // discard boot code, the disk signature and original CHS.
            use crate::part::mbr::{MBR_SECTOR, PART_ENTRY_OFFSET, PART_ENTRY_SIZE};
            let mut slot = MemoryBackend::new(MBR_SECTOR as u64);
            Mbr::new(vec![part.clone()])?.write(&mut slot)?;
            let off = PART_ENTRY_OFFSET + (index - 1) * PART_ENTRY_SIZE;
            self.disk[off..off + PART_ENTRY_SIZE].copy_from_slice(
                &slot.as_slice()[PART_ENTRY_OFFSET..PART_ENTRY_OFFSET + PART_ENTRY_SIZE],
            );
        }
        self.table.as_mut().expect("checked above").1.push(part);
        self.part_fs.push(None);
        if let Some(open) = formatted {
            self.install_partition(index, open);
        }
        Ok(index)
    }

    fn blank_partition(
        index: usize,
        start: u64,
        len: u64,
        fs_type: &str,
        fs_options: &str,
    ) -> Result<OpenFs> {
        let mut dev = MemoryBackend::new(len);
        let mut fs = format_blank(fs_type, &mut dev, fs_options, start)?;
        fs.flush(&mut dev)?;
        if dev.total_size() != len {
            return Err(Error::InvalidArgument(
                "formatted filesystem does not fit in partition".into(),
            ));
        }
        Ok(OpenFs {
            partition: Some(index),
            start,
            len,
            dev,
            fs,
            state: SyncState::Clean,
        })
    }

    fn install_partition(&mut self, index: usize, open: OpenFs) {
        let start = open.start as usize;
        self.disk[start..start + open.len as usize].copy_from_slice(open.dev.as_slice());
        self.part_fs[index - 1] = Some(open.fs.kind_string().to_string());
        self.open = Some(open);
    }

    /// Format partition `index` (1-based) with a blank `fs_type` and leave
    /// it open for editing.
    pub fn format_partition(
        &mut self,
        index: usize,
        fs_type: &str,
        fs_options: &str,
    ) -> Result<()> {
        self.sync_open()?;
        let (start, len) = self.partition_range(index)?;
        let open = Self::blank_partition(index, start, len, fs_type, fs_options)?;
        self.install_partition(index, open);
        Ok(())
    }

    /// Byte range of partition `index` (1-based) within the disk.
    fn partition_range(&self, index: usize) -> Result<(u64, u64)> {
        let parts = self.partitions();
        let p = parts
            .get(index.wrapping_sub(1))
            .ok_or_else(|| Error::InvalidArgument(format!("no partition {index}")))?;
        let start = p.start_lba.saturating_mul(SECTOR);
        let len = p.size_lba.saturating_mul(SECTOR);
        let end = start.saturating_add(len);
        if end > self.disk.len() as u64 {
            return Err(Error::InvalidImage(format!(
                "partition {index} runs past the end of the disk"
            )));
        }
        Ok((start, len))
    }

    /// Initialize a blank table. Later appends preserve the existing sectors.
    fn write_table(&mut self) -> Result<()> {
        let Some((label, parts)) = self.table.clone() else {
            return Ok(());
        };
        let mut dev = MemoryBackend::from_bytes(std::mem::take(&mut self.disk));
        let res = match label.as_str() {
            "gpt" => Gpt::build(parts).and_then(|t| t.write(&mut dev)),
            "mbr" => Mbr::new(parts).and_then(|t| t.write(&mut dev)),
            other => Err(Error::InvalidArgument(format!(
                "unknown partition table {other:?}"
            ))),
        };
        self.disk = dev.into_bytes();
        res
    }

    /// Best-effort probe of what filesystem partition `index` carries.
    fn probe_partition(&mut self, index: usize) -> Option<String> {
        let (start, len) = self.partition_range(index).ok()?;
        // Lend the disk to a device and slice it in place — sniffing a
        // superblock must not copy the whole partition.
        let mut disk = MemoryBackend::from_bytes(std::mem::take(&mut self.disk));
        let kind = crate::block::sliced::SlicedBackend::new(&mut disk, start, len)
            .ok()
            .and_then(|mut dev| crate::inspect::detect_fs(&mut dev).ok());
        self.disk = disk.into_bytes();
        kind.map(|k| format!("{k:?}").to_ascii_lowercase())
    }

    // -- opening / syncing ----------------------------------------------

    /// Check out partition `index` (1-based) for editing. Any pending edits
    /// to the previously-open filesystem are flushed back into the disk
    /// first.
    pub fn open_partition(&mut self, index: usize) -> Result<()> {
        if self.open.as_ref().and_then(|o| o.partition) == Some(index) {
            return Ok(());
        }
        self.sync_open()?;
        let (start, len) = self.partition_range(index)?;
        let slice = self.disk[start as usize..(start + len) as usize].to_vec();
        let mut dev = MemoryBackend::from_bytes(slice);
        let mut fs = AnyFs::open_writable(&mut dev).or_else(|_| AnyFs::open(&mut dev))?;
        crate::inspect::require_settled_ext(&mut fs, &mut dev, true)?;
        self.part_fs[index - 1] = Some(fs.kind_string().to_string());
        self.open = Some(OpenFs {
            state: SyncState::Clean,
            partition: Some(index),
            start,
            len,
            dev,
            fs,
        });
        Ok(())
    }

    /// Flush the open filesystem and splice its bytes back into the disk.
    fn sync_open(&mut self) -> Result<()> {
        let Some(open) = self.open.as_mut() else {
            return Ok(());
        };
        if open.state == SyncState::Clean {
            return Ok(());
        }
        open.flush()?;
        let bytes = open.dev.as_slice();
        let start = open.start as usize;
        // A growable device (the archive writers) can end up longer than
        // the slot it was checked out of; keep what fits and report the
        // overflow rather than silently truncating a partition's contents.
        let want = bytes.len().min(open.len as usize);
        if bytes.len() > open.len as usize {
            return Err(Error::Unsupported(format!(
                "the filesystem grew to {} bytes, past the {} bytes it was given",
                bytes.len(),
                open.len
            )));
        }
        if start + want > self.disk.len() {
            return Err(Error::InvalidImage(
                "open filesystem runs past the end of the image".into(),
            ));
        }
        self.disk[start..start + want].copy_from_slice(&bytes[..want]);
        open.state = SyncState::Clean;
        Ok(())
    }

    fn open_mut(&mut self) -> Result<&mut OpenFs> {
        self.open.as_mut().ok_or_else(|| {
            Error::InvalidArgument(
                "no filesystem is open — format a partition or open one first".into(),
            )
        })
    }

    // -- browsing + editing ---------------------------------------------

    /// List a directory of the open filesystem.
    pub fn list(&mut self, path: &str) -> Result<Vec<crate::memconv::EntryInfo>> {
        let open = self.open_mut()?;
        open.flush()?;
        let entries = open.fs.list(&mut open.dev, path)?;
        Ok(entries
            .into_iter()
            .map(|e| crate::memconv::EntryInfo {
                name: e.name,
                kind: crate::memconv::entry_kind_str(e.kind).to_string(),
                size: e.size,
            })
            .collect())
    }

    /// Read a whole file out of the open filesystem.
    ///
    /// Flushes first: several writers stage directory entries in memory and
    /// only serialise them on flush (FAT batches a parent's children), and
    /// the read paths go straight to the device. Without this, a file added
    /// a moment ago reads back as "no such entry".
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        let open = self.open_mut()?;
        open.flush()?;
        let mut out = Vec::new();
        open.fs.copy_file_to(&mut open.dev, path, &mut out)?;
        Ok(out)
    }

    /// Create (or replace) a regular file holding `bytes`.
    ///
    /// Replacements commit only after the new content and metadata have
    /// been flushed. A failed replacement leaves the previous file intact.
    pub fn add_file(&mut self, path: &str, bytes: Vec<u8>) -> Result<()> {
        self.write_file(path, bytes, 0o644)
    }

    /// Like [`add_file`](Self::add_file) with an explicit Unix mode.
    pub fn write_file(&mut self, path: &str, bytes: Vec<u8>, mode: u16) -> Result<()> {
        let dest = std::path::Path::new(path);
        let open = self.open_mut()?;
        let existing = open.target_is_dir(path)?;
        let len = bytes.len() as u64;
        let src = FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(bytes)),
            len,
        };
        let meta = FileMeta {
            mode,
            ..FileMeta::default()
        };
        let create = |fs: &mut AnyFs, dev: &mut MemoryBackend| {
            fs.as_filesystem_dyn(move |fs| fs.create_file(dev, dest, src, meta))
        };
        let Some(is_dir) = existing else {
            // Keep bulk uploads on the normal batched writer path.
            open.state = SyncState::Edited;
            return create(&mut open.fs, &mut open.dev);
        };
        if is_dir {
            return Err(Error::InvalidArgument(format!(
                "cannot replace directory {path:?} with a file"
            )));
        }

        // The workspace already has two buffers. Use the committed disk
        // as the rollback copy, including any edits to unrelated files.
        self.sync_open()?;
        let open = self.open.as_mut().expect("checked above");
        let replace = || {
            let mut writer = open.replacement_writer()?;
            writer.remove(&mut open.dev, path)?;
            // Commit the removal in the scratch device so the new file
            // can reuse the old one's blocks even on a journalled volume.
            writer.flush(&mut open.dev)?;
            create(&mut writer, &mut open.dev)?;
            writer.flush(&mut open.dev)?;
            Ok(writer)
        };
        match replace() {
            Ok(writer) => {
                open.fs = writer;
                open.state = SyncState::Flushed;
                Ok(())
            }
            Err(err) => {
                let start = open.start as usize;
                open.dev
                    .write_at(0, &self.disk[start..start + open.len as usize])?;
                Err(err)
            }
        }
    }

    /// Create a directory. Parent directories must already exist.
    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        let open = self.open_mut()?;
        open.state = SyncState::Edited;
        open.fs.mkdir(&mut open.dev, path)
    }

    /// Remove a file, symlink, device node, or empty directory.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        let open = self.open_mut()?;
        open.state = SyncState::Edited;
        open.fs.remove(&mut open.dev, path)
    }

    /// Whether the open filesystem accepts edits.
    pub fn editable(&self) -> bool {
        self.open
            .as_ref()
            .is_some_and(|o| o.fs.mutation_capability() != MutationCapability::Immutable)
    }

    // -- export ---------------------------------------------------------

    /// Flush every pending edit and return the whole image. Cheap to call
    /// repeatedly — the workspace stays usable afterwards.
    pub fn export(&mut self) -> Result<Vec<u8>> {
        self.sync_open()?;
        Ok(self.disk.clone())
    }

    /// Describe the workspace without flushing or copying filesystem data.
    pub fn info(&self) -> Result<WorkspaceInfo> {
        let (label, parts) = match &self.table {
            Some((l, p)) => (Some(l.clone()), p.as_slice()),
            None => (None, &[][..]),
        };
        let partitions = parts
            .iter()
            .enumerate()
            .map(|(i, p)| PartitionInfo {
                index: i + 1,
                name: p.name.clone(),
                kind: partition_kind_name(&p.kind),
                start: p.start_lba * SECTOR,
                size: p.size_lba * SECTOR,
                fs: self.part_fs.get(i).cloned().flatten(),
            })
            .collect();
        let free_bytes = if self.table.is_some() {
            let (start, last_usable) = self.free_span();
            last_usable.saturating_add(1).saturating_sub(start) * SECTOR
        } else {
            0
        };
        Ok(WorkspaceInfo {
            table: label,
            size: self.disk.len() as u64,
            partitions,
            open_partition: self.open.as_ref().and_then(|o| o.partition),
            open_fs: self.open.as_ref().map(|o| o.fs.kind_string().to_string()),
            open_editable: self.editable(),
            free_bytes,
        })
    }
}

/// Short name for a partition kind, matching what `probe` reports.
fn partition_kind_name(kind: &PartitionKind) -> String {
    match kind {
        PartitionKind::Mbr(b) => format!("0x{b:02x}"),
        PartitionKind::Gpt(u) => u.to_string(),
        PartitionKind::Apm(s) => s.clone(),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every id the catalogue advertises must actually format blank at its
    /// default size and take a file. This is what keeps
    /// `creatable_filesystems()` honest — an entry that stops working here
    /// is an entry the UI would offer and then fail on.
    #[test]
    fn every_advertised_filesystem_formats_and_accepts_a_file() {
        for info in creatable_filesystems() {
            let mut ws = Workspace::new_filesystem(info.id, info.default_size, "")
                .unwrap_or_else(|e| panic!("{}: format failed: {e}", info.id));
            ws.add_file("/hello.txt", b"hello\n".to_vec())
                .unwrap_or_else(|e| panic!("{}: add_file failed: {e}", info.id));
            let got = ws
                .read_file("/hello.txt")
                .unwrap_or_else(|e| panic!("{}: read back failed: {e}", info.id));
            assert_eq!(got, b"hello\n", "{}", info.id);
            let image = ws
                .export()
                .unwrap_or_else(|e| panic!("{}: export failed: {e}", info.id));
            assert_eq!(
                image.len() as u64,
                info.default_size,
                "{}: export size",
                info.id
            );
            assert_eq!(
                ws.editable(),
                info.editable,
                "{}: editable flag disagrees with the backend",
                info.id
            );
        }
    }

    #[cfg(feature = "apfs")]
    #[test]
    fn apfs_workspace_survives_exports_replacements_and_an_oversized_write() {
        let mut ws = Workspace::new_filesystem("apfs", 4 << 20, "volume_label=Work").unwrap();
        assert!(ws.editable());
        ws.mkdir("/project").unwrap();
        ws.add_file("/project/item", b"old".to_vec()).unwrap();
        ws.export().unwrap();
        ws.add_file("/project/item", b"new".to_vec()).unwrap();
        let old = ws.export().unwrap();
        assert!(ws.add_file("/project/item", vec![7; 5 << 20]).is_err());
        assert!(ws.export().unwrap() == old);
        assert_eq!(ws.read_file("/project/item").unwrap(), b"new");
        let mut ws = Workspace::from_bytes(old).unwrap();
        ws.remove("/project/item").unwrap();
        ws.remove("/project").unwrap();
        let mut ws = Workspace::from_bytes(ws.export().unwrap()).unwrap();
        assert!(ws.read_file("/project/item").is_err());
        assert!(ws.editable());
    }

    #[cfg(feature = "apfs")]
    #[test]
    fn apfs_partition_remains_editable_on_reopen() {
        let mut ws = Workspace::new_disk(12 << 20, "gpt").unwrap();
        ws.add_partition(None, "apfs", Some("Work"), "apfs", "block_size=8192")
            .unwrap();
        ws.add_file("/note", b"v1".to_vec()).unwrap();
        let mut ws = Workspace::from_bytes(ws.export().unwrap()).unwrap();
        ws.open_partition(1).unwrap();
        assert_eq!(ws.read_file("/note").unwrap(), b"v1");
        ws.add_file("/note", b"v2".to_vec()).unwrap();
        assert_eq!(ws.read_file("/note").unwrap(), b"v2");
    }

    /// The exported bytes must re-open as the filesystem we asked for, with
    /// the content we put in — proving the workspace hands back a real
    /// image and not just its own scratch buffer.
    #[test]
    #[cfg(feature = "ext")]
    fn exported_filesystem_reopens_with_its_content() {
        let mut ws = Workspace::new_filesystem("ext4", 32 << 20, "volume_label=WEB").unwrap();
        ws.mkdir("/etc").unwrap();
        ws.add_file("/etc/hostname", b"fstool\n".to_vec()).unwrap();
        let image = ws.export().unwrap();

        let mut dev = MemoryBackend::from_bytes(image);
        let mut fs = AnyFs::open(&mut dev).unwrap();
        assert_eq!(fs.kind_string(), "ext4");
        let names: Vec<String> = fs
            .list(&mut dev, "/etc")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&"hostname".to_string()), "{names:?}");
        let mut body = Vec::new();
        fs.copy_file_to(&mut dev, "/etc/hostname", &mut body)
            .unwrap();
        assert_eq!(body, b"fstool\n");
    }

    /// Exporting twice with an edit in between must show the edit — the
    /// "download at any point" promise.
    #[test]
    #[cfg(feature = "fat")]
    fn export_is_repeatable_and_reflects_later_edits() {
        let mut ws = Workspace::new_filesystem("fat16", 16 << 20, "").unwrap();
        ws.add_file("/first.txt", b"one\n".to_vec()).unwrap();
        let a = ws.export().unwrap();
        ws.add_file("/second.txt", b"two\n".to_vec()).unwrap();
        let b = ws.export().unwrap();
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b, "the second export must contain the new file");

        let mut dev = MemoryBackend::from_bytes(b);
        let mut fs = AnyFs::open(&mut dev).unwrap();
        let names: Vec<String> = fs
            .list(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name.to_ascii_lowercase())
            .collect();
        assert!(names.contains(&"first.txt".to_string()), "{names:?}");
        assert!(names.contains(&"second.txt".to_string()), "{names:?}");
    }

    /// Removing a file must be visible in the next export.
    #[test]
    #[cfg(feature = "ext")]
    fn remove_is_reflected_in_the_export() {
        let mut ws = Workspace::new_filesystem("ext2", 8 << 20, "").unwrap();
        ws.add_file("/gone.txt", b"x".to_vec()).unwrap();
        ws.remove("/gone.txt").unwrap();
        let image = ws.export().unwrap();
        let mut dev = MemoryBackend::from_bytes(image);
        let mut fs = AnyFs::open(&mut dev).unwrap();
        let names: Vec<String> = fs
            .list(&mut dev, "/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(!names.contains(&"gone.txt".to_string()), "{names:?}");
    }

    /// A GPT disk with two formatted partitions: the table must be
    /// detectable, both partitions must carry their filesystem, and edits
    /// made in one must survive opening the other.
    #[test]
    #[cfg(all(feature = "fat", feature = "ext"))]
    fn gpt_disk_with_two_partitions_round_trips() {
        let mut ws = Workspace::new_disk(256 << 20, "gpt").unwrap();
        let esp = ws
            .add_partition(Some(48 << 20), "esp", Some("EFI"), "fat32", "")
            .unwrap();
        assert_eq!(esp, 1);
        ws.add_file("/EFI.TXT", b"boot\n".to_vec()).unwrap();

        let root = ws
            .add_partition(None, "linux", Some("root"), "ext4", "")
            .unwrap();
        assert_eq!(root, 2);
        ws.mkdir("/etc").unwrap();
        ws.add_file("/etc/fstab", b"# fstab\n".to_vec()).unwrap();

        // Switching back must not have lost the first partition's edit.
        ws.open_partition(1).unwrap();
        assert_eq!(ws.read_file("/EFI.TXT").unwrap(), b"boot\n");

        let image = ws.export().unwrap();
        assert_eq!(image.len(), 256 << 20);

        // The exported disk must probe as a real 2-partition GPT.
        let report = crate::memconv::probe(&image).unwrap();
        let table = report.partition_table.expect("gpt table");
        assert_eq!(table.label, "gpt");
        assert_eq!(table.partitions.len(), 2);
        assert_eq!(table.partitions[0].fs.as_deref(), Some("fat32"));
        assert_eq!(table.partitions[1].fs.as_deref(), Some("ext4"));

        // And each partition's content is readable from the exported bytes.
        let mut p2 = crate::memconv::MemImage::open_partition(image, Some(2)).unwrap();
        assert_eq!(p2.read_file("/etc/fstab").unwrap(), b"# fstab\n");
    }

    /// MBR holds four primaries; the fifth must be refused with a message
    /// that says what to do instead.
    #[test]
    fn mbr_refuses_a_fifth_partition() {
        let mut ws = Workspace::new_disk(64 << 20, "mbr").unwrap();
        for _ in 0..4 {
            ws.add_partition(Some(4 << 20), "linux", None, "", "")
                .unwrap();
        }
        let err = ws
            .add_partition(Some(4 << 20), "linux", None, "", "")
            .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("at most 4"), "{msg}");
        assert!(msg.contains("GPT"), "{msg}");
    }

    /// A partition that doesn't fit is refused, and the workspace is left
    /// exactly as it was — no half-added entry, table still intact.
    #[test]
    fn an_oversized_partition_leaves_the_workspace_untouched() {
        let mut ws = Workspace::new_disk(64 << 20, "gpt").unwrap();
        ws.add_partition(Some(16 << 20), "linux", None, "", "")
            .unwrap();
        let before = ws.export().unwrap();
        let err = ws
            .add_partition(Some(512 << 20), "linux", None, "", "")
            .unwrap_err();
        assert!(format!("{err}").contains("does not fit"), "{err}");
        assert_eq!(ws.info().unwrap().partitions.len(), 1);
        assert_eq!(ws.export().unwrap(), before);
    }

    /// A format failure inside `add_partition` must roll the partition back
    /// rather than leaving an entry pointing at unformatted space.
    #[test]
    #[cfg(feature = "fat")]
    fn a_failed_format_rolls_the_partition_back() {
        let mut ws = Workspace::new_disk(64 << 20, "gpt").unwrap();
        // 4 MiB is far below FAT32's ~34 MiB floor.
        let err = ws
            .add_partition(Some(4 << 20), "fat32", None, "fat32", "")
            .unwrap_err();
        assert!(!format!("{err}").is_empty());
        let info = ws.info().unwrap();
        assert!(
            info.partitions.is_empty(),
            "rolled-back partition still listed: {:?}",
            info.partitions
        );
    }

    /// Adopting an existing image must find its partitions and let us edit
    /// one, with the change visible on re-export.
    #[test]
    #[cfg(feature = "ext")]
    fn from_bytes_adopts_a_disk_and_keeps_editing() {
        let mut ws = Workspace::new_disk(128 << 20, "mbr").unwrap();
        ws.add_partition(Some(64 << 20), "linux", None, "ext4", "")
            .unwrap();
        ws.add_file("/original.txt", b"a\n".to_vec()).unwrap();
        let image = ws.export().unwrap();

        let mut reopened = Workspace::from_bytes(image).unwrap();
        let info = reopened.info().unwrap();
        assert_eq!(info.table.as_deref(), Some("mbr"));
        assert_eq!(info.partitions.len(), 1);
        reopened.open_partition(1).unwrap();
        assert_eq!(reopened.read_file("/original.txt").unwrap(), b"a\n");
        reopened.add_file("/added.txt", b"b\n".to_vec()).unwrap();

        let out = reopened.export().unwrap();
        let mut p1 = crate::memconv::MemImage::open_partition(out, Some(1)).unwrap();
        assert_eq!(p1.read_file("/added.txt").unwrap(), b"b\n");
        assert_eq!(p1.read_file("/original.txt").unwrap(), b"a\n");
    }

    /// A bare filesystem below its writer's floor is refused up front with
    /// a message naming the minimum, rather than a format-internal error.
    #[test]
    #[cfg(feature = "fat")]
    fn undersized_filesystem_is_refused_with_the_minimum() {
        let err = Workspace::new_filesystem("fat32", 1 << 20, "").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("needs at least"), "{msg}");
    }

    /// Writing the same path twice replaces the file instead of erroring —
    /// the UI's "upload" and "save" are one operation.
    #[test]
    #[cfg(feature = "ext")]
    fn writing_a_path_twice_replaces_it() {
        let mut ws = Workspace::new_filesystem("ext4", 16 << 20, "").unwrap();
        ws.add_file("/f.txt", b"first".to_vec()).unwrap();
        ws.add_file("/f.txt", b"second-and-longer".to_vec())
            .unwrap();
        assert_eq!(ws.read_file("/f.txt").unwrap(), b"second-and-longer");
    }

    #[test]
    fn editable_filesystems_replace_unflushed_uploads() {
        for info in creatable_filesystems().into_iter().filter(|fs| fs.editable) {
            let mut ws = Workspace::new_filesystem(info.id, info.default_size, "").unwrap();
            ws.add_file("/a", b"first".to_vec()).unwrap();
            ws.add_file("/a", b"second".to_vec())
                .unwrap_or_else(|err| panic!("{}: {err}", info.id));
            assert_eq!(ws.read_file("/a").unwrap(), b"second", "{}", info.id);
            let mut reopened = Workspace::from_bytes(ws.export().unwrap()).unwrap();
            assert_eq!(reopened.read_file("/a").unwrap(), b"second", "{}", info.id);
        }
    }

    #[test]
    #[cfg(all(feature = "ext", feature = "fat", feature = "exfat"))]
    fn failed_replacement_keeps_old_file_and_pending_edits() {
        for (id, size) in [
            ("fat12", 1440 * 1024),
            ("exfat", 16 << 20),
            ("ext4", 8 << 20),
        ] {
            let mut ws = Workspace::new_filesystem(id, size, "").unwrap();
            ws.add_file("/data", b"old".to_vec()).unwrap();
            let before = ws.export().unwrap();
            assert!(
                ws.add_file("/data", vec![42; size as usize + 1]).is_err(),
                "{id}"
            );
            assert_eq!(ws.read_file("/data").unwrap(), b"old");
            assert!(ws.export().unwrap() == before, "{id}: bytes changed");
            ws.add_file("/other", b"pending".to_vec()).unwrap();
            assert!(
                ws.add_file("/data", vec![42; size as usize]).is_err(),
                "{id}"
            );
            let mut reopened = Workspace::from_bytes(ws.export().unwrap()).unwrap();
            assert_eq!(reopened.read_file("/data").unwrap(), b"old");
            assert_eq!(reopened.read_file("/other").unwrap(), b"pending");
            ws.add_file("/data", b"new".to_vec()).unwrap();
            assert_eq!(ws.read_file("/data").unwrap(), b"new");
        }
    }

    #[test]
    #[cfg(feature = "ext")]
    fn metadata_queries_leave_staged_files_alone() {
        let mut ws = Workspace::new_filesystem("ext4", 8 << 20, "").unwrap();
        ws.mkdir("/dir").unwrap();
        ws.add_file("/dir/f", b"ok".to_vec()).unwrap();
        assert!(ws.add_file("/dir", b"bad".to_vec()).is_err());
        let info = ws.info().unwrap();
        assert_eq!(info.open_fs.as_deref(), Some("ext4"));
        assert!(ws.open.as_ref().unwrap().state == SyncState::Edited);
        assert_eq!(ws.read_file("/dir/f").unwrap(), b"ok");
        assert!(ws.open.as_ref().unwrap().state == SyncState::Flushed);
        let bytes = ws.export().unwrap();
        assert!(ws.open.as_ref().unwrap().state == SyncState::Clean);
        assert!(bytes == ws.export().unwrap());
    }

    #[test]
    fn append_preserves_boot_records_guids_and_existing_entries() {
        for label in ["mbr", "gpt"] {
            let mut ws = Workspace::new_disk(16 << 20, label).unwrap();
            ws.add_partition(Some(2 << 20), "linux", Some("first"), "", "")
                .unwrap();
            let mut bytes = ws.export().unwrap();
            bytes[..446].fill(0x75);
            if label == "mbr" {
                bytes[447..450].copy_from_slice(&[1, 2, 3]);
            }
            let mut ws = Workspace::from_bytes(bytes.clone()).unwrap();
            assert!(
                ws.add_partition(Some(2 << 20), "linux", None, "invalid", "")
                    .is_err()
            );
            assert!(ws.export().unwrap() == bytes);
            ws.add_partition(Some(2 << 20), "linux", Some("second"), "", "")
                .unwrap();
            let after = ws.export().unwrap();
            if label == "mbr" {
                assert_eq!(&bytes[..462], &after[..462]);
                assert_eq!(&bytes[478..512], &after[478..512]);
            } else {
                assert_eq!(&bytes[..512], &after[..512]);
                assert_eq!(&bytes[568..584], &after[568..584]);
                assert_eq!(&bytes[1024..1152], &after[1024..1152]);
                let backup = after.len() - 33 * 512;
                assert_eq!(&after[1024..1024 + 16384], &after[backup..backup + 16384]);
                assert_eq!(
                    &after[568..584],
                    &after[after.len() - 456..after.len() - 440]
                );
                let gpt = Gpt::read(&mut MemoryBackend::from_bytes(after.clone())).unwrap();
                assert_eq!(gpt.partitions.len(), 2);
                assert_eq!(gpt.partitions[1].uuid, ws.partitions()[1].uuid);
                assert!(gpt.partitions[1].uuid.is_some());
            }
            assert_eq!(Workspace::from_bytes(after).unwrap().partitions().len(), 2);
        }
    }

    #[test]
    fn failed_append_keeps_an_existing_selection_and_both_headers() {
        let mut ws = Workspace::new_disk(24 << 20, "gpt").unwrap();
        ws.add_partition(Some(8 << 20), "linux", Some("first"), "", "")
            .unwrap();
        let before = ws.export().unwrap();
        assert!(
            ws.add_partition(None, "linux", None, "invalid", "")
                .is_err()
        );
        assert!(before == ws.export().unwrap());
        let mut damaged = before;
        let pos = damaged.len() - 512 + 16;
        damaged[pos] ^= 1;
        let mut ws = Workspace::from_bytes(damaged.clone()).unwrap();
        assert!(ws.add_partition(None, "linux", None, "", "").is_err());
        assert!(damaged == ws.export().unwrap());
        assert_eq!(ws.partitions().len(), 1);
    }
}
