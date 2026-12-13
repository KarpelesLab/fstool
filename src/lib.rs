//! fstool — build disk images and filesystems from a directory tree and TOML spec.
//!
//! The crate is organised as a stack of trait-based layers:
//!
//! - [`device`] — `SectorDriver` and `FlashDriver`: the storage a driver
//!   implements, for the filesystems that run without an allocator. It is
//!   the only layer that is always compiled.
//! - [`block`] — `BlockDevice`: raw seekable byte storage. Backends include
//!   on-disk files, in-memory buffers (for tests), sub-range slices used to
//!   give each partition an isolated view, and the disk-image *containers*:
//!   qcow2 (with backing files and encryption), LUKS1/LUKS2 volumes, and
//!   read-only DMG.
//! - [`part`] — `PartitionTable`: MBR, GPT and APM.
//! - [`fs`] — `Filesystem`: one trait over every backend — ext2/3/4,
//!   FAT12/16/32, exFAT, XFS, HFS+, HFS, AFFS, APFS, NTFS, F2FS, littlefs,
//!   SquashFS, cramfs, ISO 9660, GRF, tar and the archive formats.
//!
//! High-level entry points: [`Image`] creates and edits file-backed ext
//! images, [`spec::build`] builds an image from a TOML
//! spec, [`inspect`] opens and walks an existing one, [`repack`] converts
//! between formats, and [`memconv`] / [`memedit`] do both in memory.
//!
//! `alloc` is a feature of that stack rather than a floor beneath it.
//! [`fs::fat`] works with or without a heap through the same API, and
//! turning `alloc` on adds the hosted [`fs::Filesystem`] surface and an
//! in-memory allocation table — never a different shape to call.

#![cfg_attr(not(feature = "std"), no_std)]

// The `alloc` crate is the floor for the hosted API: every layer hands
// back `Vec`s and `String`s, so a consumer of it brings a global
// allocator (as it already does for `alloc` itself). With `std` on, this
// is just `std`'s own `alloc` under another name.
//
// With the `alloc` feature off, none of that is compiled and the crate
// links on a target with no global allocator; what remains is
// [`fs::fat`]'s driver. Host unit tests always have `alloc` available, so test
// code can still build fixtures with a `Vec` while the code under test
// cannot.
#[cfg(any(feature = "alloc", test))]
extern crate alloc;

// The unit tests run on a host, and reach for `std` (temp files,
// `println!`) even when the crate under test is the `no_std` core.
#[cfg(test)]
#[macro_use]
extern crate std;

// An empty crate is never what the caller meant.
#[cfg(not(any(
    feature = "alloc",
    feature = "fat",
    feature = "exfat",
    feature = "littlefs"
)))]
compile_error!(
    "fstool: enable at least one feature — `std` for the full library, or a \
     backend such as `fat`, `exfat` or `littlefs` (none of which needs an \
     allocator) for a slimmer one"
);

#[cfg(all(
    feature = "std",
    not(any(
        feature = "btrfs",
        feature = "erofs",
        feature = "affs",
        feature = "apfs",
        feature = "archive",
        feature = "exfat",
        feature = "ext",
        feature = "f2fs",
        feature = "fat",
        feature = "grf",
        feature = "hfs",
        feature = "hfs-plus",
        feature = "iso9660",
        feature = "littlefs",
        feature = "ntfs",
        feature = "ramfs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "tar",
        feature = "udf",
        feature = "xfs",
    ))
))]
compile_error!(
    "fstool: the `std` build needs at least one filesystem feature \
     (`fat`, `ext`, … or `filesystems`); `inspect` has nothing to dispatch to otherwise"
);

#[cfg(feature = "std")]
pub mod analyze;
#[cfg(feature = "std")]
pub mod base64;
#[cfg(feature = "alloc")]
pub mod block;
#[cfg(feature = "std")]
pub mod compression;
#[cfg(feature = "ext")]
pub mod concurrent;
pub mod crc;
pub mod device;
#[cfg(feature = "alloc")]
pub mod error;
#[cfg(feature = "alloc")]
pub mod format_opts;
#[cfg(any(
    feature = "alloc",
    feature = "fat",
    feature = "exfat",
    feature = "littlefs"
))]
pub mod fs;
#[cfg(feature = "fuse")]
pub mod fuse_adapter;
#[cfg(feature = "std")]
pub(crate) mod guid;
#[cfg(any(feature = "ext", all(feature = "std", feature = "fat")))]
pub mod image;
#[cfg(feature = "std")]
pub mod inspect;
#[cfg(feature = "alloc")]
pub mod io;
#[cfg(feature = "std")]
pub mod macroman;
#[cfg(feature = "std")]
pub(crate) mod md5;
#[cfg(feature = "std")]
pub mod memconv;
#[cfg(feature = "std")]
pub mod memedit;
#[cfg(feature = "std")]
pub mod merge;
#[cfg(feature = "alloc")]
pub mod part;
#[cfg(feature = "alloc")]
pub mod path;
#[cfg(feature = "std")]
pub mod path_style;
#[cfg(feature = "std")]
pub mod repack;
#[cfg(feature = "std")]
pub mod resfork;
#[cfg(feature = "std")]
pub mod spec;
#[cfg(feature = "std")]
pub mod tree;
/// WebAssembly bindings (browser UI). Only compiled for `wasm32` with the
/// `wasm` feature; see `src/wasm.rs`.
#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
pub mod wasm;

/// `log::warn!` / `log::debug!` when the `log` feature is on, and
/// nothing at all when it is off.
///
/// Every call site reports something the code *recovered* from — a
/// dropped handle, an odd field — never a failure, so compiling them
/// away costs no diagnosis of anything fatal. The arguments are still
/// type-checked in both configurations: the no-op arm feeds them to
/// `format_args!` and discards it, so a stale `{}` placeholder is a
/// compile error either way rather than only in the logging build.
#[macro_export]
#[doc(hidden)]
macro_rules! fstool_log {
    ($level:ident, $($arg:tt)*) => {{
        #[cfg(feature = "log")]
        ::log::$level!($($arg)*);
        #[cfg(not(feature = "log"))]
        {
            let _ = ::core::format_args!($($arg)*);
        }
    }};
}

#[cfg(feature = "alloc")]
pub use error::{Error, Result};
#[cfg(any(feature = "ext", all(feature = "std", feature = "fat")))]
pub use image::{Image, ImageBuilder};
