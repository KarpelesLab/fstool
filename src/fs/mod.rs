//! Filesystem layer.
//!
//! Two things live here. The [`Filesystem`] trait and the backends that
//! implement it are the hosted surface: they hand back owned collections
//! and so need `alloc`, which every build that has `std` does.
//!
//! [`fat`], [`exfat`] and [`littlefs`] are the exception, and the shape the
//! rest is headed for: each has a driver that needs no allocator at all,
//! and `alloc` only *adds* to it — the hosted `Filesystem` implementation,
//! and caches that make the same API faster. Enabling a feature never
//! changes the shape of what you call.
//!
//! Those drivers share [`volume`]: one set of traits every allocator-free
//! driver implements, so code written once runs on any of them, and
//! [`mount`], which works out which filesystem a card holds and mounts it.
//! Both need no allocator, like the drivers.

// The hosted trait surface: `Filesystem`, `FileMeta`, `DirEntry`, … .
#[cfg(feature = "alloc")]
mod api;
#[cfg(feature = "alloc")]
pub use api::*;

// Capacity figures, answered by both halves: plain data, so compiled in every
// configuration.
mod statfs;
pub use statfs::StatFs;
mod placement;
#[cfg(feature = "alloc")]
pub use placement::FileLayout;
pub use placement::{FileExtent, FreeSpaceStats, LayoutSummary, Placement};
mod straighten;
pub use straighten::{StraightenOpts, StraightenReport, StraightenStatus};

#[cfg(all(feature = "alloc", feature = "affs"))]
pub mod affs;
#[cfg(all(feature = "alloc", feature = "apfs"))]
pub mod apfs;
#[cfg(all(feature = "alloc", feature = "archive"))]
pub mod archive;
#[cfg(all(feature = "alloc", feature = "cramfs"))]
pub mod cramfs;
#[cfg(feature = "alloc")]
pub mod devnum;
#[cfg(feature = "alloc")]
pub(crate) mod dir_batch;
// Another backend that works with or without a heap.
#[cfg(feature = "exfat")]
pub mod exfat;
#[cfg(any(feature = "btrfs", feature = "erofs"))]
#[macro_use]
mod readonly;
#[cfg(feature = "btrfs")]
pub mod btrfs;
#[cfg(feature = "erofs")]
pub mod erofs;
#[cfg(all(feature = "alloc", feature = "ext"))]
pub mod ext;
#[cfg(all(feature = "alloc", feature = "f2fs"))]
pub mod f2fs;
// One of the two backends that work with or without a heap.
#[cfg(feature = "fat")]
pub mod fat;
// Free-space maps read straight from allocation bitmaps — self-contained
// parsers, so they need no filesystem backend compiled in.
#[cfg(feature = "alloc")]
pub mod free_space;
#[cfg(all(feature = "alloc", feature = "grf"))]
pub mod grf;
#[cfg(all(feature = "alloc", feature = "hfs"))]
pub mod hfs;
#[cfg(all(feature = "alloc", feature = "hfs-plus"))]
pub mod hfs_plus;
#[cfg(all(feature = "alloc", feature = "hybrid"))]
pub mod hybrid;
#[cfg(all(feature = "alloc", feature = "iso9660"))]
pub mod iso9660;
// The other backend that works with or without a heap.
#[cfg(feature = "littlefs")]
pub mod littlefs;
#[cfg(all(feature = "alloc", feature = "ntfs"))]
pub mod ntfs;
#[cfg(all(feature = "alloc", feature = "ramfs"))]
pub mod ramfs;
// Typed resize plans shared by the filesystems that can change size.
#[cfg(feature = "std")]
pub mod resize;
#[cfg(all(feature = "alloc", feature = "std"))]
pub mod rootdevs;
#[cfg(all(feature = "alloc", feature = "squashfs"))]
pub mod squashfs;
#[cfg(all(feature = "alloc", feature = "tar"))]
pub mod tar;
#[cfg(all(feature = "alloc", feature = "udf"))]
pub mod udf;
// Bounded, structured verification diagnostics shared by the verifiers.
#[cfg(feature = "std")]
pub mod verify;
// The interface every allocator-free driver implements, and the mount that
// picks one. Compiled whenever one of those drivers is (`exfat` implies
// `fat`), with or without a heap, like the drivers themselves.
#[cfg(any(feature = "fat", feature = "littlefs"))]
pub mod volume;
#[cfg(any(feature = "fat", feature = "littlefs"))]
pub use volume::mount;
#[cfg(feature = "alloc")]
pub mod xattr;
#[cfg(all(feature = "alloc", feature = "xfs"))]
pub mod xfs;
