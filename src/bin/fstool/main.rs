//! fstool CLI — thin wrapper over the library.
//!
//! Subcommands:
//!
//! - `fstool create` — build a bare filesystem image of any supported
//!   type from an optional host directory. Pick the filesystem with
//!   `--type/-t`; pass FS-specific knobs with `-O key=val,key=val`.
//! - `fstool ls`     — list the contents of a directory inside an image.
//! - `fstool cat`    — print a regular file's contents to stdout.
//! - `fstool info`   — show a one-screen summary of an existing image.
//! - `fstool snapshot` — branch a closed raw or qcow2 image.
//! - `fstool repack` — rewrite an image into a possibly-different
//!   filesystem at a different size; merge multiple sources.
//! - `fstool build`  — drive a TOML spec.
//! - `fstool add` / `fstool rm` / `fstool shell` — in-place mutation
//!   on supported filesystems.

mod dd;
#[cfg(any(feature = "hfs-plus", feature = "fat", feature = "ext"))]
mod fscheck;
#[cfg(feature = "hybrid")]
mod hybrid;
mod imgops;
mod interrupt;
#[cfg(feature = "fat")]
mod placement;
mod safety;
mod shell;
#[cfg(feature = "qcow2")]
mod snapshot;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use fstool::block::BlockDevice;
#[cfg(feature = "ext")]
use fstool::fs::ext::{Ext, FsKind};
use fstool::path_style::{self, PathStyle};

#[derive(Parser, Debug)]
#[command(
    name = "fstool",
    version,
    about = "Build and inspect disk-image filesystems (ext2/3/4, MBR, GPT)."
)]
struct Cli {
    /// How filesystem paths are spelled. `unix` (default): `/` separates
    /// everywhere, and a literal `/` inside an HFS/HFS+ name shows as `:`.
    /// `native`: the filesystem's own separator (`:` for HFS/HFS+, `\` for
    /// FAT/exFAT/NTFS, `/` elsewhere) with real filenames preserved.
    #[arg(
        long = "path-style",
        value_enum,
        default_value_t = fstool::path_style::PathStyle::Unix,
        global = true
    )]
    path_style: fstool::path_style::PathStyle,

    /// Passphrase for an encrypted image — a LUKS1/LUKS2 volume, or a
    /// qcow2 encrypted with either `crypt_method` — or for the encrypted
    /// members of a zip archive (traditional PKWARE or WinZip AES).
    /// Ignored when the image is not encrypted. With `create -t zip` it
    /// encrypts every file (AES-256 unless `-O encryption=` says
    /// otherwise).
    ///
    /// A passphrase on the command line is visible in `ps` output and in
    /// your shell history; prefer `--password-file`.
    #[arg(long = "password", global = true, value_name = "PASSPHRASE")]
    password: Option<String>,

    /// Read the passphrase from FILE (one line; the trailing newline is
    /// stripped). `-` reads it from stdin.
    #[arg(
        long = "password-file",
        global = true,
        value_name = "FILE",
        conflicts_with = "password"
    )]
    password_file: Option<PathBuf>,

    /// How to number the IVs of an existing LUKS volume whose sectors are
    /// larger than 512 bytes, or whose LUKS2 segment has a nonzero
    /// `iv_tweak`: `dm-crypt` for one Linux (or a newer fstool) wrote,
    /// `legacy` to read or rewrite data fstool 0.6.1 or earlier wrote
    /// there. Without it such a volume reads as dm-crypt numbers it, and
    /// every write to it is refused. Other volumes number the same either
    /// way.
    #[cfg(feature = "luks")]
    #[arg(
        long = "luks-iv-numbering",
        global = true,
        value_name = "NUMBERING",
        value_enum
    )]
    luks_iv_numbering: Option<LuksIvNumbering>,

    /// Encrypt the image being created. A `.qcow2` destination gets
    /// qcow2's own LUKS encryption (`crypt_method = 2`); anything else
    /// becomes a LUKS container with the filesystem inside it, which
    /// `cryptsetup open` will unlock. Needs a passphrase.
    #[cfg(feature = "luks")]
    #[arg(long = "encrypt", global = true)]
    encrypt: bool,

    /// Cipher for `--encrypt`, as dm-crypt spells it. Default
    /// `aes-xts-plain64`.
    #[cfg(feature = "luks")]
    #[arg(
        long = "encrypt-cipher",
        global = true,
        value_name = "SPEC",
        default_value = "aes-xts-plain64"
    )]
    encrypt_cipher: String,

    /// Master-key length in bytes for `--encrypt`. XTS counts both
    /// halves, so 64 is AES-256 and 32 is AES-128. Default 64.
    #[cfg(feature = "luks")]
    #[arg(long = "encrypt-key-bytes", global = true, value_name = "N")]
    encrypt_key_bytes: Option<usize>,

    /// LUKS format for `--encrypt` on a non-qcow2 destination: `luks2`
    /// (default) or `luks1`. A qcow2 destination is always LUKS1 —
    /// that is the header qemu embeds.
    #[cfg(feature = "luks")]
    #[arg(
        long = "encrypt-format",
        global = true,
        value_name = "FMT",
        default_value = "luks2"
    )]
    encrypt_format: String,

    /// KDF work factor for `--encrypt`: Argon2 passes (LUKS2, default 4)
    /// or PBKDF2 rounds (LUKS1, default 2000000).
    ///
    /// This is what makes guessing the passphrase expensive. Lower it
    /// only for throwaway images — a fixture, a test — and expect the
    /// result to be brute-forceable.
    #[cfg(feature = "luks")]
    #[arg(long = "encrypt-kdf-iterations", global = true, value_name = "N")]
    encrypt_kdf_iterations: Option<u32>,

    /// Argon2 memory cost for `--encrypt`, in MiB. Default 512. Ignored
    /// for LUKS1, whose PBKDF2 has no memory parameter.
    ///
    /// Memory hardness is what Argon2 buys over PBKDF2; it is the
    /// parameter that makes GPU cracking expensive.
    #[cfg(feature = "luks")]
    #[arg(long = "encrypt-kdf-memory", global = true, value_name = "MIB")]
    encrypt_kdf_memory: Option<u32>,

    /// Make a new `.qcow2` an overlay that reads through to FILE for
    /// every cluster it does not hold itself. A relative FILE is
    /// resolved against the new image's directory when it is opened, so
    /// the pair stays movable together. `create` formats a new filesystem.
    /// Use `snapshot` to inherit an existing filesystem unchanged.
    #[cfg(feature = "qcow2")]
    #[arg(long = "backing", global = true, value_name = "FILE")]
    backing: Option<PathBuf>,

    /// Format of `--backing` (`qcow2`, `raw`, …). Recording it is what
    /// stops a raw base that happens to start with qcow2 magic from
    /// being read as qcow2; without it the format is probed.
    #[cfg(feature = "qcow2")]
    #[arg(
        long = "backing-format",
        global = true,
        value_name = "FMT",
        requires = "backing"
    )]
    backing_format: Option<String>,

    /// ext: journal every write session into a sibling `IMAGE.journal`
    /// file, even on an ext2 image. ext4 images without a journal of
    /// their own already get one by default; this is kept for that, and
    /// for compatibility with `mount --ext-journal`.
    #[arg(long = "ext-journal", global = true, conflicts_with = "no_journal")]
    ext_journal: bool,

    /// ext: write without the protective journal file. By default, while
    /// fstool writes to an ext4 image that has no journal of its own
    /// (`add`, `rm`, `shell`, `mount`), it logs each change to
    /// `IMAGE.journal` next to the image first, so an interrupted write
    /// cannot leave the image corrupted, and deletes that file when done.
    /// Use this when the image's directory is read-only (the file cannot
    /// be created there) or you accept the risk: a crash mid-write may
    /// then need `e2fsck` to repair the image.
    #[arg(long = "no-journal", global = true)]
    no_journal: bool,

    /// Cap virtual image size for this command, e.g. 2GiB. Applies to
    /// new images and ext writes (add, rm, shell, mount). Repeat on reopen.
    #[arg(long, global = true, value_name = "SIZE")]
    max_size: Option<String>,

    #[command(subcommand)]
    command: Command,
}

/// When a write session on an ext image journals into an external
/// journal file next to the image (see [`open_for_write`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JournalMode {
    /// ext4 without an internal journal, in a regular image file.
    Auto,
    /// Every ext image without an internal journal (`--ext-journal`).
    Always,
    /// Never (`--no-journal`).
    Never,
}

#[derive(Clone, Copy)]
struct WriteSession {
    journal: JournalMode,
    max_size: Option<u64>,
}

impl WriteSession {
    fn check_size(self, bytes: u64) -> fstool::Result<()> {
        if let Some(max) = self.max_size
            && max < bytes
        {
            return Err(fstool::Error::InvalidArgument(format!(
                "--max-size {max} is below the existing image size of {bytes} bytes"
            )));
        }
        Ok(())
    }
}

impl JournalMode {
    fn from_flags(ext_journal: bool, no_journal: bool) -> Self {
        if no_journal {
            Self::Never
        } else if ext_journal {
            Self::Always
        } else {
            Self::Auto
        }
    }
}

#[derive(Subcommand, Debug)]
enum AndroidCommand {
    /// Encode an image in Android sparse v1 format at a new path.
    Pack {
        src: PathBuf,
        dst: PathBuf,
        /// Bytes per block. Must divide the logical input size exactly.
        #[arg(long, default_value_t = 4096)]
        block_size: u32,
    },
    /// Expand an Android sparse image to a new raw file.
    Unpack { src: PathBuf, dst: PathBuf },
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Pack or expand an Android sparse disk image.
    AndroidSparse {
        #[command(subcommand)]
        action: AndroidCommand,
    },

    /// Create a fresh filesystem image of the chosen type, optionally
    /// populated from a host directory tree. Replaces the older
    /// `ext-build` / `fat-build` commands.
    ///
    /// Pass FS-specific knobs through `-O key=val,key=val` (repeatable).
    /// The recognised keys are documented next to each backend's
    /// `FormatOpts::apply_options`; unknown keys are rejected with a
    /// clear error citing the FS type.
    ///
    /// Compiled in with any filesystem that can be formatted — a build
    /// with none has no `create`.
    #[cfg(any(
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
        feature = "udf",
        feature = "littlefs",
        feature = "ntfs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs"
    ))]
    Create {
        /// Filesystem type to format: ext2 / ext3 / ext4 / fat12 / fat16 /
        /// fat32 / vfat / exfat / hfs+ / hfsplus / ntfs / f2fs / squashfs /
        /// cramfs / xfs / iso / iso9660 / udf / grf / apfs / zip / 7z /
        /// cpio / ar.
        #[arg(short = 't', long = "type", value_name = "TYPE")]
        fs_type: String,
        /// Optional source directory on the host. Omit to create an
        /// empty filesystem (subject to per-FS minimum sizes).
        #[arg(value_name = "SRC_DIR")]
        src_dir: Option<PathBuf>,
        /// Output image file or block device. Block devices are formatted
        /// to their full capacity; regular files are auto-sized when the
        /// FS supports it (ext / fat / iso / grf) or default to a
        /// per-FS minimum otherwise. Explicit `--size` wins.
        #[arg(short = 'o', long = "output", value_name = "IMAGE")]
        output: PathBuf,
        /// Image size, e.g. "64MiB" or "1GiB". Ignored when OUTPUT is a
        /// block device (the device's capacity wins). With ext's
        /// `-O autogrow=true` it is the room the image starts with, not a
        /// limit: the volume starts minimal and grows into it, then past it.
        #[arg(long, value_name = "SIZE")]
        size: Option<String>,
        /// Shortcut for `-O volume_label=…`. Per-FS truncation /
        /// case-folding rules apply (FAT32 upper-cases to 11 bytes,
        /// HFS+ stores UTF-8, …).
        #[arg(long)]
        label: Option<String>,
        /// Required when OUTPUT is a block device — refuses to format
        /// a real device without an explicit opt-in.
        #[arg(long)]
        force: bool,
        /// qcow2 cluster size (only honoured when OUTPUT ends in
        /// `.qcow2` / `.qcow` / `.q2`). Accepts `64KiB`, `1MiB`, or a
        /// bare byte count. Use a power of two from 512 B to 2 MiB. Default 64 KiB.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SIZE", default_value = "64KiB")]
        cluster_size: String,
        /// FS-specific options as `key=val[,key=val]…`. Repeatable.
        /// Examples: `-O block_size=4096,sparse=true` (ext),
        /// `-O autogrow=true` (ext2/ext4 that starts minimal and grows the
        /// image as data is added), `-O external_journal=true` (ext3/ext4
        /// journaling into a sibling `IMAGE.journal` while fstool writes),
        /// `-O volume_id=0xCAFEBABE,root_entries=512` (fat),
        /// `-O compression=zstd,block_size=128KiB` (squashfs),
        /// `-O name=rootfs,endian=big,boot_pad=true` (cramfs).
        #[arg(short = 'O', long = "options", value_name = "KEY=VAL", action = clap::ArgAction::Append)]
        options: Vec<String>,
        /// Compress the qcow2 output. `--compress` = zlib level 6;
        /// also `--compress=zstd`, `--compress=9`, or `--compress=zstd:9`.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SPEC", num_args = 0..=1, default_missing_value = "zlib")]
        compress: Option<String>,
    },

    /// List a directory inside an image. One entry per line:
    /// `<inode>\t<kind>\t<name>`. To target a partition, append `:N`
    /// (1-indexed) to the image path: `disk.img:2`.
    Ls {
        /// Image path, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Path inside the image to list. Defaults to `/`.
        #[arg(value_name = "PATH", default_value = "/")]
        path: String,
        /// Recurse into subdirectories (like `ls -R`): each directory is
        /// printed under a `path:` header.
        #[arg(short = 'R', long)]
        recursive: bool,
        /// Emit a JSON array with absolute paths and directory entry metadata.
        #[arg(long)]
        json: bool,
    },

    /// Extract a directory of regular files into a fresh host directory.
    Extract {
        image: String,
        destination: PathBuf,
        #[arg(default_value = "/")]
        path: String,
        #[arg(long)]
        progress: bool,
    },
    /// Compare two filesystem trees, including the bytes of same-size files.
    Diff {
        source: String,
        destination: String,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        progress: bool,
    },
    /// Stage and verify a copy of an existing image with new and changed files.
    /// Retain destination-only entries. Requires space for a full copy.
    Sync {
        source: String,
        destination: String,
        #[arg(long, short = 'n')]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        progress: bool,
    },

    /// Print the contents of a regular file from inside an image to stdout.
    Cat {
        /// Image path, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Path inside the image to read.
        #[arg(value_name = "PATH")]
        path: String,
        /// Stream the file's resource fork instead of its data fork
        /// (classic HFS only).
        #[cfg(any(feature = "hfs", feature = "hfs-plus"))]
        #[arg(long = "rsrc", visible_alias = "resource-fork")]
        rsrc: bool,
    },

    /// List a classic-HFS file's resource fork — the typed, numbered
    /// resources (ICN# icons, vers strings, DITL dialogs, …) you'd open in
    /// ResEdit. With `--extract`, dump one resource's raw bytes to stdout.
    #[cfg(any(feature = "hfs", feature = "hfs-plus"))]
    Resources {
        /// Image path, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Path to the file inside the image.
        #[arg(value_name = "PATH")]
        path: String,
        /// Dump a single resource's bytes to stdout instead of listing.
        /// Format `TYPE:ID`, e.g. `vers:1` or `'STR :-16396'`.
        #[arg(long, value_name = "TYPE:ID")]
        extract: Option<String>,
    },

    /// One-screen summary of an existing image. On a partitioned image
    /// (no `:N`), prints the partition table; with `:N`, prints the
    /// filesystem summary for that partition.
    Info {
        /// Emit storage statistics as JSON, with byte sizes and a one-based partition.
        #[arg(long)]
        json: bool,
        /// Image path, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
    },

    /// Analyze a source and report its contents (file / dir / symlink /
    /// device counts, total file bytes, ext inode estimate) plus the
    /// recommended destination image size per filesystem type — the same
    /// metrics used to size a `--shrink` repack. The source may be a
    /// filesystem image (optionally `:N` for a partition), a tar /
    /// `.tar.gz` archive, or a host directory.
    Analyze {
        /// Source: image[:N], tar / tar.gz, or host directory.
        #[arg(value_name = "SOURCE")]
        source: String,
        /// Report the recommended size only for this destination fs type
        /// (default: every type that takes a content-fit size).
        #[arg(long, value_name = "TYPE")]
        fs_type: Option<String>,
        /// ext block size used for the ext size estimate. Matches the
        /// `repack --block-size` default so the recommendation is what
        /// `repack --shrink` will actually produce.
        #[arg(long, default_value_t = 1024)]
        block_size: u32,
        /// Emit machine-readable JSON instead of text.
        #[arg(long)]
        json: bool,
    },

    /// Build a bare filesystem or a partitioned disk from a TOML spec.
    Build {
        /// Path to the TOML spec file.
        #[arg(value_name = "SPEC")]
        spec: PathBuf,
        /// Output image file or block device.
        #[arg(short = 'o', long = "output", value_name = "IMAGE")]
        output: PathBuf,
        /// Required when OUTPUT is a block device — refuses to format a
        /// real device without an explicit opt-in.
        #[arg(long)]
        force: bool,
        /// qcow2 cluster size, a power of two from 512 B to 2 MiB.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SIZE", default_value = "64KiB")]
        cluster_size: String,
        /// Compress the qcow2 output. `--compress` = zlib level 6;
        /// also `--compress=zstd`, `--compress=9`, or `--compress=zstd:9`.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SPEC", num_args = 0..=1, default_missing_value = "zlib")]
        compress: Option<String>,
    },

    /// Copy a host file or directory into an existing image. The
    /// destination's parent directory must already exist in the image.
    Add {
        /// Image path, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Host file or directory to copy in.
        #[arg(value_name = "HOST_SRC")]
        host_src: PathBuf,
        /// Absolute destination path inside the image.
        #[arg(value_name = "FS_DEST")]
        fs_dest: String,
    },

    /// Remove a file, symlink, device node, or empty directory from an
    /// existing image.
    Rm {
        /// Image path, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Absolute path inside the image to remove.
        #[arg(value_name = "FS_PATH")]
        fs_path: String,
    },

    /// List the contiguous runs of a FAT or exFAT file.
    #[cfg(feature = "fat")]
    Layout(placement::FileArgs),
    /// Create a new zero-filled FAT or exFAT file in one contiguous run.
    #[cfg(feature = "fat")]
    CreateContiguous {
        #[command(flatten)]
        file: placement::FileArgs,
        /// File size, e.g. 8MiB.
        size: String,
        #[command(flatten)]
        placement: placement::Bounds,
    },
    /// Extend an existing FAT or exFAT file, preserving its contents.
    #[cfg(feature = "fat")]
    Preallocate {
        #[command(flatten)]
        file: placement::FileArgs,
        /// Minimum logical file size. Never truncates an existing file.
        size: String,
    },
    /// Measure the largest free run and free-space fragmentation.
    FreeSpace {
        image: String,
        #[arg(long)]
        json: bool,
    },

    /// Move one FAT or exFAT file into a single free run.
    ///
    /// Unmount the volume and close all file handles before moving data.
    /// The old allocation stays in use during the copy. Offsets are bytes
    /// from the selected volume's start. Exit nonzero if no run fits.
    #[cfg(feature = "fat")]
    Straighten {
        /// Image or block device, optionally with a one-based partition.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Absolute path inside the filesystem.
        #[arg(value_name = "FILE")]
        path: String,
        /// Show a possible move without writing or reserving space.
        #[arg(short = 'n', long)]
        dry_run: bool,
        #[command(flatten)]
        placement: placement::Bounds,
        /// Print the relocation report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Make an ext image standalone again after an interrupted write.
    ///
    /// While fstool writes to an ext4 image that has no journal of its
    /// own, it first logs each change to a journal file next to the image
    /// (`IMAGE.journal`; `IMAGE.pN.journal` for partition N), so a crash
    /// cannot leave the image half-updated, and deletes that file when it
    /// is done. If fstool was killed, crashed or lost power mid-write, the
    /// file stays behind and the image still depends on it. `settle`
    /// finishes the job: it applies the changes logged in the file,
    /// removes the image's reference to it and deletes the file, so the
    /// image stands on its own (and can be copied or mounted anywhere).
    /// It also applies a pending internal journal, and removes a leftover
    /// journal file the image no longer uses. It prints what it did; on an
    /// image that needs nothing it changes nothing. Any fstool write
    /// command settles an image first too.
    #[cfg(feature = "ext")]
    Settle {
        /// Image path, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
    },

    /// Branch a closed image, inspect its chain, or make an incremental backup.
    ///
    /// Unmount and close all writers first. An ext journal that is still
    /// attached or needs recovery must be settled before snapshotting.
    /// Keep BASE and its ancestors unchanged. Write to OUTPUT from now on.
    /// Roll back by branching from BASE again with a new output name.
    /// Use `fstool convert OUTPUT standalone.qcow2` to flatten the chain.
    #[cfg(feature = "qcow2")]
    #[command(subcommand_negates_reqs = true, args_conflicts_with_subcommands = true)]
    Snapshot {
        #[command(subcommand)]
        action: Option<snapshot::Action>,
        /// Whole image to preserve as the snapshot point.
        #[arg(required = true, value_name = "BASE")]
        base: Option<PathBuf>,
        /// New qcow2 file. An existing path is never overwritten.
        #[arg(short, long, required = true, value_name = "OUTPUT")]
        output: Option<PathBuf>,
    },

    /// Open an interactive shell over an image. Maintains a virtual cwd
    /// and reads commands from stdin; type `help` once inside for the
    /// command list, or `quit` (or EOF) to leave.
    Shell {
        /// Image path, optionally with `:N` to select partition N. Omit it
        /// together with `--new-ramfs` to start an empty in-memory filesystem.
        #[arg(value_name = "IMAGE[:N]")]
        image: Option<String>,
        /// Start an empty in-memory ramfs instead of opening an image. Build a
        /// tree interactively (`put` / `mkdir` / `rm`) then `save OUT` to a tar
        /// when done. Nothing is persisted unless you `save`.
        #[cfg(feature = "ramfs")]
        #[arg(long)]
        new_ramfs: bool,
        /// With `--new-ramfs`, pre-populate the ramfs from this source (a host
        /// directory, an image, or a tar archive) before the first prompt.
        #[cfg(feature = "ramfs")]
        #[arg(long, value_name = "SOURCE")]
        from: Option<String>,
        /// Open the image strictly read-only. The underlying file is
        /// opened `O_RDONLY` (any write fails at the syscall), the
        /// shell skips its in-place-mutable check (lets you browse
        /// tar / tar.gz / ISO / SquashFS too), and `put` / `rm` /
        /// `mkdir` refuse with a clear error.
        #[arg(long)]
        ro: bool,
        /// Preload every directory listing and inode into an in-memory
        /// cache before the first prompt, so metadata operations (`ls`,
        /// `find`, `grep` recursion) are served from RAM and run instantly.
        /// Costs the up-front walk and the memory to hold the tree's
        /// metadata; file contents are never cached. A `put` / `rm` /
        /// `mkdir` invalidates the cache (it lazily refills).
        #[arg(long)]
        with_cache: bool,
    },

    /// Convert an image between container formats (raw, qcow2, VMDK, VHDX, UDIF
    /// `.dmg` of any format, `.sparseimage`, `.sparsebundle`). Streams
    /// every logical sector from SRC to DST; no filesystem awareness, so
    /// this works on partitioned disks just as well as bare filesystems.
    /// From a partitioned `.dmg` to `.dmg` the blkx map is kept. Use
    /// `repack` instead if you want to shrink the filesystem — `convert`
    /// can only grow it (and `resize` changes only the container).
    Convert {
        /// Source image or block device. Image format is detected by content.
        #[arg(value_name = "SRC")]
        src: PathBuf,
        /// Destination image. Format is picked from the extension
        /// (`.qcow2` / `.qcow` / `.q2` → qcow2; `.dmg` → UDIF, with the
        /// `dmg-write` feature, `.vmdk`, `.vhdx`, `.sparseimage` or
        /// `.sparsebundle`). Other extensions including `.img` select raw.
        #[arg(value_name = "DST")]
        dst: PathBuf,
        /// Override the extension for a standalone, same-size conversion.
        /// Accepts raw, qcow2, dmg, vmdk, vhdx, sparseimage, sparsebundle
        /// and android-sparse (4096-byte blocks).
        #[arg(long, value_name = "FORMAT")]
        to: Option<fstool::block::imageops::ImageKind>,
        /// UDIF format for a `.dmg` destination: UDRO (raw), UDCO (ADC),
        /// UDZO (zlib, the default), UDBZ (bzip2), ULMO (LZMA), UFBI
        /// (raw + MD5) or UDRW (bare sectors). Implies a UDIF destination
        /// whatever DST's extension.
        #[cfg(feature = "dmg-write")]
        #[arg(long, value_name = "FORMAT")]
        dmg_format: Option<String>,
        /// Compression level for a UDIF destination (zlib / bzip2 1-9,
        /// LZMA 0-9). Defaults to the codec's own default.
        #[cfg(feature = "dmg-write")]
        #[arg(long, value_name = "N")]
        dmg_level: Option<u8>,
        /// UDIF checksums: crc32 (the default; MD5 for UFBI), md5 or none.
        #[cfg(feature = "dmg-write")]
        #[arg(long, value_name = "KIND")]
        dmg_checksum: Option<String>,
        /// UDIF blkx map: `preserve` (the default for a .dmg source — keep
        /// its map), `auto` (the default otherwise — one entry per
        /// partition region when SRC has a GPT / APM / MBR, as hdiutil
        /// does) or `whole` (one whole-device entry).
        #[cfg(feature = "dmg-write")]
        #[arg(long, value_name = "LAYOUT")]
        dmg_layout: Option<String>,
        /// Discard the source .dmg's resources (licence agreement, …)
        /// instead of carrying them — required when DST cannot hold them.
        #[cfg(feature = "dmg")]
        #[arg(long)]
        drop_resources: bool,
        /// Allow a code-signed source .dmg; the output is unsigned (re-sign
        /// it with codesign).
        #[cfg(feature = "dmg")]
        #[arg(long)]
        remove_signature: bool,
        /// Allow a source .dmg with a legacy binary resource fork, which the
        /// output cannot keep.
        #[cfg(feature = "dmg")]
        #[arg(long)]
        discard_legacy_resource_fork: bool,
        /// Destination size. Defaults to the source's virtual size. May
        /// be larger (grows the image with all-zero tail) but not smaller.
        #[arg(long, value_name = "SIZE")]
        size: Option<String>,
        /// Required when DST is a block device — refuses to overwrite a
        /// real device without an explicit opt-in.
        #[arg(long)]
        force: bool,
        /// qcow2 cluster size for the destination, when DST is a qcow2.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SIZE", default_value = "64KiB")]
        cluster_size: String,
        /// Compress the qcow2 output. `--compress` = zlib level 6;
        /// also `--compress=zstd`, `--compress=9`, or `--compress=zstd:9`.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SPEC", num_args = 0..=1, default_missing_value = "zlib")]
        compress: Option<String>,
    },

    /// Release all-zero data clusters or bands in a qcow2, sparseimage
    /// or sparsebundle. Use reclaim to find deleted files' space too.
    #[cfg(any(feature = "sparse-image", feature = "qcow2"))]
    Compact {
        /// Image file or sparsebundle directory.
        #[arg(value_name = "IMAGE")]
        image: PathBuf,
    },

    /// Release unused space in a qcow2, sparseimage or sparsebundle.
    /// Maps free space on clean, detached ext2/3/4, FAT, exFAT, HFS and HFS+
    /// volumes. IMAGE:N selects one partition. Otherwise all supported
    /// volumes are mapped and unsupported partitions are skipped.
    #[cfg(any(feature = "sparse-image", feature = "qcow2"))]
    Reclaim {
        /// The image, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Also zero the free bytes inside bands that stay allocated
        /// (sparseimage and sparsebundle only).
        #[arg(long)]
        zero_free: bool,
        /// Report what would be released, changing nothing.
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// Change the virtual size of a raw file, qcow2 image,
    /// Apple `.sparseimage` / `.sparsebundle` or a single-file UDIF
    /// `.dmg`. Container only: the filesystem and the partition table on
    /// it are NOT resized (grow them afterwards with their own tools).
    /// Growing appends zero sectors; shrinking is refused when any byte
    /// past the new end is nonzero, unless `--discard` says to drop it.
    Resize {
        /// The image file (or `.sparsebundle` directory).
        #[arg(value_name = "IMAGE")]
        image: PathBuf,
        /// New size, e.g. "2GiB" — a multiple of 512 bytes.
        #[arg(value_name = "SIZE")]
        size: String,
        /// Allow a shrink to discard nonzero data past the new end.
        #[arg(long)]
        discard: bool,
        /// Allow resizing a code-signed .dmg; the result is unsigned.
        #[arg(long)]
        remove_signature: bool,
    },

    /// Checksum an image: CRC-32 or MD5 over its logical sectors (the
    /// decoded disk, as `hdiutil checksum -type CRC32|MD5`) or over its
    /// stored bytes (a .dmg's data fork, any other image's file).
    Checksum(imgops::ChecksumArgs),

    /// Make a hybrid optical image: ISO 9660 (+ Rock Ridge), Joliet, HFS+
    /// and UDF views over one copy of SRC's files, laid out the way
    /// `hdiutil makehybrid` does (HFS+ in an Apple Partition Map
    /// partition whose file data the ISO 9660 and UDF records share). SRC is a
    /// host directory or an image (`IMAGE[:N]`). Per-view labels,
    /// `--hide-*` / `--only-*` globs, El Torito boot, HFS+ blessing.
    /// Prints the layout and everything a view could not represent.
    #[cfg(feature = "hybrid")]
    Makehybrid(Box<hybrid::MakehybridArgs>),

    /// Verify a UDIF image's embedded checksums (per-partition, data fork
    /// of every segment, master), as `hdiutil verify`. Exits non-zero
    /// when any mismatches or cannot be computed.
    #[cfg(feature = "dmg")]
    Verify(imgops::VerifyArgs),

    /// Split a UDIF image into segments (`out.dmg`, `out.002.dmgpart`, …)
    /// as `hdiutil segment` does.
    #[cfg(feature = "dmg-write")]
    Segment(imgops::SegmentArgs),

    /// Join a segmented UDIF image back into one file, validating the
    /// segment IDs, numbers, ranges and checksums.
    #[cfg(feature = "dmg-write")]
    Join(imgops::JoinArgs),

    /// Print a UDIF image's resources (in `hdiutil udifderez -xml` form).
    #[cfg(feature = "dmg")]
    UdifDerez(imgops::UdifDerezArgs),

    /// Add, replace or remove a UDIF image's resources (as `hdiutil
    /// udifrez`); `blkx` is never touched.
    #[cfg(feature = "dmg-write")]
    UdifRez(imgops::UdifRezArgs),

    /// Remove a UDIF image's embedded code signature.
    #[cfg(feature = "dmg-write")]
    Unsign(imgops::UnsignArgs),

    /// Check a filesystem's metadata without changing anything (like
    /// `fsck -n`): volume headers, allocation bitmap against what files
    /// own, B-tree / directory structure, catalog consistency, counts.
    /// Prints one line per finding and exits nonzero when errors are
    /// found. Supports ext, HFS+, HFSX, exFAT and FAT12/16/32. `IMAGE:N` checks
    /// partition N. (Filesystem metadata; `verify` checks container
    /// checksums instead.)
    #[cfg(any(feature = "hfs-plus", feature = "fat", feature = "ext"))]
    Check {
        /// The image, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// Findings to print at most (the rest are counted).
        #[arg(long, value_name = "N", default_value_t = 200)]
        max_diagnostics: usize,
        /// Print errors only.
        #[arg(long, short = 'q')]
        quiet: bool,
    },

    /// Resize an ext or HFS+ filesystem and optionally its partition.
    /// Use --dry-run to see the plan and any reasons for refusal. Ext can
    /// grow a raw or qcow2 disk. Shrinking ext leaves qcow2 capacity intact.
    /// Keep a backup. The filesystem must be clean and offline.
    #[cfg(any(feature = "ext", feature = "hfs-plus"))]
    ResizeFs {
        /// The image, optionally with `:N` to select partition N.
        #[arg(value_name = "IMAGE[:N]")]
        image: String,
        /// New filesystem (and partition) size, e.g. "2GiB" — a multiple
        /// of the allocation block size.
        #[arg(value_name = "SIZE")]
        size: String,
        /// Print the plan, change nothing.
        #[arg(long, short = 'n')]
        dry_run: bool,
        /// After shrinking the last partition, also cut the disk image to
        /// end right after it (moving a GPT's backup header).
        #[arg(long)]
        shrink_disk: bool,
        /// Allow relocation of supported ext data blocks when shrinking.
        #[arg(long)]
        relocate: bool,
    },

    /// Rebuild a filesystem or archive, optionally changing format or
    /// shrinking the output. File data streams from source to destination.
    Repack {
        /// One or more sources followed by a destination. With one
        /// source, repacks normally. With two or more, the sources are
        /// merged bottom→top before repacking: later layers override
        /// earlier ones, and tar-OCI / overlayfs whiteouts are honoured.
        /// Globs like `repack data* out.tar` work as long as the shell
        /// expands them in source-then-destination order.
        #[arg(value_name = "PATH", num_args = 2.., required = true)]
        paths: Vec<String>,
        /// Publish partial recovery even when the source has unreadable
        /// entries. Warn about skipped paths and zero-filled file tails.
        #[arg(long)]
        salvage: bool,
        /// Destination size. Default: same as source's filesystem size.
        /// Mutually exclusive with `--shrink`.
        #[arg(long, value_name = "SIZE", conflicts_with = "shrink")]
        size: Option<String>,
        /// Auto-size the destination to the minimum that fits the
        /// staged content (uses BuildPlan for ext; the FAT32 minimum
        /// of ~33 MiB still applies).
        #[arg(long)]
        shrink: bool,
        /// Destination filesystem type. Defaults to the source's type
        /// (ext2/3/4 → matching ext flavour; FAT32 → FAT32). Pass an
        /// explicit value to convert filesystem types (loses
        /// per-inode metadata on ext → FAT32). `-t` is accepted as for `create`.
        #[arg(short = 't', long, value_name = "TYPE")]
        fs_type: Option<String>,
        /// ext block size (1024/2048/4096); ignored for FAT32 output.
        #[arg(long, default_value_t = 1024)]
        block_size: u32,
        /// Destination filesystem options as `key=val[,key=val]…`, the
        /// keys `create -O` takes (ext destinations only). Repeatable.
        /// `-O block_size=` overrides `--block-size`. With `-O autogrow=true`
        /// ext grows as data arrives. `--size` then sets initial capacity.
        #[arg(short = 'O', long = "options", value_name = "KEY=VAL", action = clap::ArgAction::Append)]
        options: Vec<String>,
        /// Required when the destination is a block device — refuses to
        /// format a real device without an explicit opt-in.
        #[arg(long)]
        force: bool,
        /// qcow2 cluster size for the destination, when DST is a qcow2.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SIZE", default_value = "64KiB")]
        cluster_size: String,
        /// Compress the qcow2 output. `--compress` = zlib level 6;
        /// also `--compress=zstd`, `--compress=9`, or `--compress=zstd:9`.
        #[cfg(feature = "qcow2")]
        #[arg(long, value_name = "SPEC", num_args = 0..=1, default_missing_value = "zlib")]
        compress: Option<String>,
    },
    /// Resilient raw block copy from a file or device to another file or
    /// device — a `ddrescue`-lite. Copies bytes directly (container-agnostic:
    /// a qcow2 file is cloned as-is, not expanded). Reads start at the largest
    /// block (default 1 MiB) and halve on read error down to the source's
    /// smallest sector; an unreadable smallest block is skipped (left untouched
    /// on the destination) and reported, so a failing disk still copies as much
    /// as it can. A reader and writer thread overlap through a bounded buffer
    /// pool, and a live progress line shows the bar, percentage, ETA, separate
    /// read/write speed, buffer occupancy, current block size, and bytes
    /// skipped. Ctrl-C cancels cleanly and prints how far it got.
    Dd {
        /// Source file or block device. Opened raw and read-only — never
        /// modified.
        #[arg(value_name = "SRC")]
        src: PathBuf,
        /// Destination file or block device. Requires `--force` to overwrite
        /// an existing file or write to a block device.
        #[arg(value_name = "DST")]
        dst: PathBuf,
        /// Largest (initial) read block; halved on read error down to
        /// `--min-block-size`. Must be a power of two. Default 1 MiB.
        #[arg(
            long,
            visible_alias = "bs",
            value_name = "SIZE",
            default_value = "1MiB"
        )]
        block_size: String,
        /// Smallest retry block — the error-skip granularity. Must be a power
        /// of two. Defaults to the source's advisory sector size (512).
        #[arg(long, visible_alias = "min-bs", value_name = "SIZE")]
        min_block_size: Option<String>,
        /// In-flight buffer count (pipeline depth). Memory use is roughly
        /// `queue × block-size`. Default 8.
        #[arg(long, value_name = "N", default_value_t = 8)]
        queue: usize,
        /// Allow writing to a block device or overwriting an existing file.
        #[arg(long)]
        force: bool,
        /// Suppress the live progress display (the final summary still prints).
        #[arg(long)]
        no_progress: bool,
    },
    /// Mount an ext{2,3,4} image at a host mountpoint via FUSE.
    /// Only available when fstool is built with `--features fuse`.
    /// The mount stays attached until `umount` on the mountpoint
    /// (or the process exits — `AutoUnmount` is on by default).
    #[cfg(feature = "fuse")]
    Mount {
        /// Image to mount. Plain file or `path:N` partition selector. Omit it
        /// together with `--new-ramfs` to mount an empty in-memory filesystem.
        #[cfg_attr(
            feature = "ramfs",
            arg(value_name = "IMAGE", required_unless_present = "new_ramfs")
        )]
        #[cfg_attr(not(feature = "ramfs"), arg(value_name = "IMAGE", required = true))]
        image: Option<String>,
        /// Host directory to mount under. Must already exist and be empty (or
        /// close to it — your kernel decides). With `--new-ramfs` this is the
        /// only positional, so `fstool mount --new-ramfs <MOUNTPOINT>` works.
        #[arg(value_name = "MOUNTPOINT")]
        mountpoint: Option<PathBuf>,
        /// Mount a fresh in-memory ramfs instead of an image. Writes through
        /// the mountpoint land in RAM and are discarded on unmount unless you
        /// snapshot them first (`fstool shell --new-ramfs … save`).
        #[cfg(feature = "ramfs")]
        #[arg(long)]
        new_ramfs: bool,
        /// With `--new-ramfs`, pre-populate the ramfs from this source (a host
        /// directory, an image, or a tar archive) before mounting.
        #[cfg(feature = "ramfs")]
        #[arg(long, value_name = "SOURCE")]
        from: Option<String>,
    },
}

/// `--luks-iv-numbering`: see [`fstool::block::luks::IvNumbering`].
#[cfg(feature = "luks")]
#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum LuksIvNumbering {
    DmCrypt,
    Legacy,
}

#[cfg(feature = "luks")]
impl From<LuksIvNumbering> for fstool::block::luks::IvNumbering {
    fn from(n: LuksIvNumbering) -> Self {
        match n {
            LuksIvNumbering::DmCrypt => Self::DmCrypt,
            LuksIvNumbering::Legacy => Self::Legacy,
        }
    }
}

/// Settle the passphrase from `--password` / `--password-file`.
///
/// `--password-file -` reads stdin. A trailing newline is stripped (a
/// file written by `echo` or an editor has one); anything else is taken
/// verbatim, so a passphrase may contain spaces.
fn resolve_password(
    inline: Option<&str>,
    file: Option<&std::path::Path>,
) -> fstool::Result<Option<String>> {
    if let Some(p) = inline {
        return Ok(Some(p.to_owned()));
    }
    let Some(file) = file else {
        return Ok(None);
    };
    let raw = if file == std::path::Path::new("-") {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin().lock(), &mut buf)?;
        buf
    } else {
        std::fs::read_to_string(file)?
    };
    Ok(Some(
        raw.strip_suffix('\n')
            .map(|s| s.strip_suffix('\r').unwrap_or(s))
            .unwrap_or(&raw)
            .to_owned(),
    ))
}

/// Turn `--encrypt` and friends into the options `create_image` wants.
#[cfg(feature = "luks")]
fn resolve_encrypt(
    cli: &Cli,
    password: Option<&str>,
) -> fstool::Result<Option<fstool::block::EncryptOpts>> {
    use fstool::block::luks::{FormatOpts, KdfChoice, Version};

    if !cli.encrypt {
        return Ok(None);
    }
    let Some(password) = password else {
        return Err(fstool::Error::InvalidArgument(
            "--encrypt needs a passphrase: pass --password or --password-file".into(),
        ));
    };
    let version = match cli.encrypt_format.to_ascii_lowercase().as_str() {
        "luks2" | "2" => Version::V2,
        "luks1" | "1" => Version::V1,
        other => {
            return Err(fstool::Error::InvalidArgument(format!(
                "--encrypt-format {other}: expected `luks1` or `luks2`"
            )));
        }
    };
    // qcow2 embeds a LUKS1 header, so that destination overrides the
    // choice rather than failing on a default the user never typed.
    let version = if fstool::block::is_qcow2_path(output_path_of(&cli.command)) {
        Version::V1
    } else {
        version
    };
    let mut luks = FormatOpts::default();
    luks.version = version;
    luks.cipher = cli.encrypt_cipher.clone();
    luks.key_bytes = cli.encrypt_key_bytes.unwrap_or(64);
    luks.kdf = match version {
        // LUKS1 has no Argon2 keyslots. 2 000 000 rounds of PBKDF2 lands
        // in the range cryptsetup's own benchmark picks on current
        // hardware (~1 s); we cannot benchmark, so it is fixed.
        Version::V1 => KdfChoice::Pbkdf2 {
            iterations: cli.encrypt_kdf_iterations.unwrap_or(2_000_000),
        },
        Version::V2 => KdfChoice::Argon2id {
            time: cli.encrypt_kdf_iterations.unwrap_or(4),
            memory_kib: cli
                .encrypt_kdf_memory
                .unwrap_or(512)
                .saturating_mul(1024)
                .max(8),
            cpus: 4,
        },
    };
    Ok(Some(fstool::block::EncryptOpts {
        password: password.to_owned(),
        luks,
    }))
}

/// The destination path of a command that creates an image, so
/// `--encrypt` can tell a qcow2 destination from a raw one. Commands
/// that create nothing return an empty path, which is not a qcow2.
#[cfg(feature = "luks")]
fn output_path_of(cmd: &Command) -> &std::path::Path {
    match cmd {
        #[cfg(any(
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
            feature = "udf",
            feature = "littlefs",
            feature = "ntfs",
            feature = "cramfs",
            feature = "squashfs",
            feature = "xfs"
        ))]
        Command::Create { output, .. } => output,
        Command::Build { output, .. } => output,
        Command::Convert { dst, .. } => dst,
        #[cfg(feature = "hybrid")]
        Command::Makehybrid(a) => &a.output,
        Command::Repack { paths, .. } => paths
            .last()
            .map(std::path::Path::new)
            .unwrap_or(std::path::Path::new("")),
        _ => std::path::Path::new(""),
    }
}

/// The container-level choices shared by every subcommand that creates
/// an image, settled once from the global flags: LUKS encryption (with
/// the `luks` feature) and a qcow2 backing file (with `qcow2`). Each
/// creating subcommand folds its own `--cluster-size` in through
/// [`ContainerFlags::create_opts`].
struct ContainerFlags {
    max_size: Option<u64>,
    #[cfg(feature = "luks")]
    encrypt: Option<fstool::block::EncryptOpts>,
    #[cfg(feature = "qcow2")]
    backing: Option<(PathBuf, Option<String>)>,
}

impl ContainerFlags {
    /// The [`fstool::block::CreateOpts`] for a new image.
    #[cfg(feature = "qcow2")]
    fn create_opts(&self, cluster_size: &str) -> fstool::Result<fstool::block::CreateOpts> {
        let mut opts = self.base_opts();
        opts.cluster_size = parse_cluster_size(cluster_size)?;
        opts.backing = self.backing.clone();
        Ok(opts)
    }

    /// The [`fstool::block::CreateOpts`] for a new image. Without `qcow2`
    /// there is no cluster size to parse.
    #[cfg(not(feature = "qcow2"))]
    fn create_opts(&self) -> fstool::Result<fstool::block::CreateOpts> {
        Ok(self.base_opts())
    }

    fn base_opts(&self) -> fstool::block::CreateOpts {
        let mut opts = fstool::block::CreateOpts::default();
        opts.max_size = self.max_size;
        #[cfg(feature = "luks")]
        {
            opts.encrypt = self.encrypt.clone();
        }
        opts
    }
}

/// The Cargo feature that compiles the backend a `--type` / `--fs-type`
/// name selects, when this build left it out. `None` for a name that is
/// compiled in — or that no build of fstool knows, which the caller's own
/// "unknown type" error covers.
fn missing_fs_feature(name: &str) -> Option<&'static str> {
    let (feature, enabled) = match name {
        "ext2" | "ext3" | "ext4" => ("ext", cfg!(feature = "ext")),
        "fat12" | "fat16" | "fat32" | "vfat" => ("fat", cfg!(feature = "fat")),
        "exfat" => ("exfat", cfg!(feature = "exfat")),
        "hfs+" | "hfsplus" => ("hfs-plus", cfg!(feature = "hfs-plus")),
        "hfs" => ("hfs", cfg!(feature = "hfs")),
        "affs" | "ffs" | "ofs" => ("affs", cfg!(feature = "affs")),
        "littlefs" | "lfs" => ("littlefs", cfg!(feature = "littlefs")),
        "ntfs" => ("ntfs", cfg!(feature = "ntfs")),
        "f2fs" => ("f2fs", cfg!(feature = "f2fs")),
        "squashfs" => ("squashfs", cfg!(feature = "squashfs")),
        "cramfs" => ("cramfs", cfg!(feature = "cramfs")),
        "xfs" => ("xfs", cfg!(feature = "xfs")),
        "iso" | "iso9660" => ("iso9660", cfg!(feature = "iso9660")),
        "udf" => ("udf", cfg!(feature = "udf")),
        "grf" => ("grf", cfg!(feature = "grf")),
        "apfs" => ("apfs", cfg!(feature = "apfs")),
        "zip" | "cpio" | "ar" => ("archive", cfg!(feature = "archive")),
        "7z" | "sevenz" => ("sevenz-write", cfg!(feature = "sevenz-write")),
        "tar" => ("tar", cfg!(feature = "tar")),
        _ => return None,
    };
    (!enabled).then_some(feature)
}

/// Name-driven dispatch (`create --type`, `repack --fs-type`) in a build
/// that left the named backend out: refuse up front, naming the feature to
/// enable, rather than fall through to an "unknown type" error or touch
/// the destination.
fn require_fs_feature(verb: &str, name: &str) -> fstool::Result<()> {
    match missing_fs_feature(name) {
        Some(feature) => Err(fstool::Error::Unsupported(format!(
            "{verb}: {name} support is not in this build of fstool \
             (compiled without the `{feature}` feature)"
        ))),
        None => Ok(()),
    }
}

/// Stack for the thread that runs the CLI. Windows gives the main thread
/// only 1 MiB, which the argument parser (a large subcommand enum) and
/// the deeper filesystem paths overflow.
const MAIN_STACK: usize = 16 << 20;

fn main() -> ExitCode {
    let worker = std::thread::Builder::new()
        .name("fstool".into())
        .stack_size(MAIN_STACK)
        .spawn(|| {
            let cli = Cli::parse();
            match run(cli) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("fstool: {e}");
                    ExitCode::from(1)
                }
            }
        })
        .expect("spawn the fstool thread");
    // A panic in the worker has already printed its message.
    worker.join().unwrap_or(ExitCode::from(101))
}

fn run(cli: Cli) -> fstool::Result<()> {
    let password = resolve_password(cli.password.as_deref(), cli.password_file.as_deref())?;
    // Before any image is opened: every LUKS volume unlocked below picks
    // it up.
    #[cfg(feature = "luks")]
    if let Some(numbering) = cli.luks_iv_numbering {
        fstool::block::luks::set_default_iv_numbering(Some(numbering.into()));
    }
    let max_size = cli
        .max_size
        .as_deref()
        .map(fstool::spec::parse_size)
        .transpose()?;
    let session = WriteSession {
        journal: JournalMode::from_flags(cli.ext_journal, cli.no_journal),
        max_size,
    };
    let container = ContainerFlags {
        max_size,
        #[cfg(feature = "luks")]
        encrypt: resolve_encrypt(&cli, password.as_deref())?,
        #[cfg(feature = "qcow2")]
        backing: cli.backing.clone().map(|p| (p, cli.backing_format.clone())),
    };
    match cli.command {
        #[cfg(any(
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
            feature = "udf",
            feature = "littlefs",
            feature = "ntfs",
            feature = "cramfs",
            feature = "squashfs",
            feature = "xfs"
        ))]
        Command::Create {
            fs_type,
            src_dir,
            output,
            size,
            label,
            force,
            #[cfg(feature = "qcow2")]
            cluster_size,
            options,
            #[cfg(feature = "qcow2")]
            compress,
        } => {
            #[cfg(feature = "qcow2")]
            let create_opts = container.create_opts(&cluster_size)?;
            #[cfg(not(feature = "qcow2"))]
            let create_opts = container.create_opts()?;
            #[cfg(feature = "qcow2")]
            let comp = parse_compress(compress.as_deref(), &create_opts, &output)?;
            #[cfg(not(feature = "qcow2"))]
            let comp = None;
            if let Some(src) = &src_dir {
                fstool::repack::Source::HostDir(src.clone()).check_destination(&output)?;
            }
            let make = |path: &std::path::Path| {
                create_cmd(CreateArgs {
                    fs_type: &fs_type,
                    src_dir: src_dir.as_deref(),
                    output: path,
                    size: size.as_deref(),
                    label: label.as_deref(),
                    force,
                    create_opts: &create_opts,
                    options: &options,
                    password: password.as_deref(),
                })
            };
            // Split ZIP publishes multiple named volumes directly.
            if fs_type.eq_ignore_ascii_case("zip") {
                let mut bag = fstool::format_opts::OptionMap::new();
                for option in &options {
                    bag.merge_cli(option)?;
                }
                if bag.take_str("split").is_some() {
                    make(&output)?;
                    report_output(&output, None);
                    return Ok(());
                }
            }
            let report = fstool::block::imageops::write_image(&output, &create_opts, comp, make)?;
            report_output(&output, report);
            Ok(())
        }
        Command::Ls {
            image,
            path,
            recursive,
            json,
        } => {
            if json {
                let target = fstool::inspect::Target::parse(&image).with_password(password);
                let root = tree_root(&target, &path, cli.path_style)?;
                print_json(&fstool::tree::list(&target, &root, recursive)?)
            } else {
                ls(
                    &image,
                    &path,
                    recursive,
                    cli.path_style,
                    password.as_deref(),
                )
            }
        }
        Command::Extract {
            image,
            destination,
            path,
            progress,
        } => {
            let target = fstool::inspect::Target::parse(&image).with_password(password);
            let root = tree_root(&target, &path, cli.path_style)?;
            fstool::tree::extract(&target, &root, &destination, &mut tree_progress(progress))
        }
        Command::Diff {
            source,
            destination,
            json,
            progress,
        } => tree_compare(&source, &destination, password, false, json, progress),
        Command::Sync {
            source,
            destination,
            dry_run,
            json,
            progress,
        } => {
            if !dry_run && (max_size.is_some() || cli.ext_journal || cli.no_journal) {
                return Err(fstool::Error::Unsupported(
                    "sync stages the entire image and does not accept journal or growth options"
                        .into(),
                ));
            }
            tree_compare(&source, &destination, password, !dry_run, json, progress)
        }
        Command::Cat {
            image,
            path,
            #[cfg(any(feature = "hfs", feature = "hfs-plus"))]
            rsrc,
        } => {
            #[cfg(any(feature = "hfs", feature = "hfs-plus"))]
            if rsrc {
                return cat_rsrc(&image, &path, cli.path_style, password.as_deref());
            }
            cat(&image, &path, cli.path_style, password.as_deref())
        }
        #[cfg(any(feature = "hfs", feature = "hfs-plus"))]
        Command::Resources {
            image,
            path,
            extract,
        } => resources_cmd(
            &image,
            &path,
            extract.as_deref(),
            cli.path_style,
            password.as_deref(),
        ),
        Command::Info { image, json } => {
            if json {
                #[cfg(feature = "ext")]
                {
                    let target = fstool::inspect::Target::parse(&image).with_password(password);
                    let mut stats = fstool::image::stats(&target)?;
                    stats.partition = stats.partition.map(|n| n + 1);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&stats)
                            .map_err(|e| fstool::Error::Io(std::io::Error::other(e)))?
                    );
                    return Ok(());
                }
                #[cfg(not(feature = "ext"))]
                return Err(fstool::Error::Unsupported(
                    "info --json requires the ext feature".into(),
                ));
            }
            info(&image, password.as_deref())
        }
        Command::Analyze {
            source,
            fs_type,
            block_size,
            json,
        } => analyze_cmd(&source, fs_type.as_deref(), block_size, json),
        Command::Build {
            spec,
            output,
            force,
            #[cfg(feature = "qcow2")]
            cluster_size,
            #[cfg(feature = "qcow2")]
            compress,
        } => {
            #[cfg(feature = "qcow2")]
            let create_opts = container.create_opts(&cluster_size)?;
            #[cfg(not(feature = "qcow2"))]
            let create_opts = container.create_opts()?;
            #[cfg(feature = "qcow2")]
            let comp = parse_compress(compress.as_deref(), &create_opts, &output)?;
            require_force_for_device(
                &output,
                fstool::block::file::is_block_device(&output),
                force,
            )?;
            #[cfg(not(feature = "qcow2"))]
            let comp = None;
            fstool::block::imageops::check_conversion_paths(&spec, &output)?;
            let spec = fstool::spec::Spec::parse_file(&spec)?;
            let report = fstool::spec::build_with_compression(&spec, &output, &create_opts, comp)?;
            report_output(&output, report);
            Ok(())
        }
        Command::Add {
            image,
            host_src,
            fs_dest,
        } => add(
            &image,
            &host_src,
            &fs_dest,
            cli.path_style,
            password.as_deref(),
            session,
        ),
        Command::Rm { image, fs_path } => rm(
            &image,
            &fs_path,
            cli.path_style,
            password.as_deref(),
            session,
        ),
        Command::FreeSpace { image, json } => {
            let target = fstool::inspect::Target::parse(&image).with_password(password);
            let stats = fstool::inspect::with_target_device_read_only(&target, |dev| {
                Ok(fstool::fs::free_space::free_space(dev)?.stats())
            })?;
            if json {
                let mut data = serde_json::to_value(stats).map_err(std::io::Error::other)?;
                data["fragmentation_percent"] = stats.fragmentation_percent().into();
                print_json(&data)
            } else {
                println!(
                    "{} bytes in {} free runs, {}% fragmented",
                    stats.free_bytes,
                    stats.runs,
                    stats.fragmentation_percent()
                );
                if let Some(off) = stats.largest_offset {
                    println!(
                        "largest run  {} bytes at volume offset {off}",
                        stats.largest_bytes
                    );
                }
                Ok(())
            }
        }
        #[cfg(feature = "fat")]
        Command::Layout(file) => file.run(cli.path_style, password, None),
        #[cfg(feature = "fat")]
        Command::CreateContiguous {
            file,
            size,
            placement,
        } => file.run(
            cli.path_style,
            password,
            Some((fstool::spec::parse_size(&size)?, Some(placement.parse()?))),
        ),
        #[cfg(feature = "fat")]
        Command::Preallocate { file, size } => file.run(
            cli.path_style,
            password,
            Some((fstool::spec::parse_size(&size)?, None)),
        ),
        #[cfg(feature = "fat")]
        Command::Straighten {
            placement,
            image,
            path,
            dry_run,
            json,
        } => {
            let target = fstool::inspect::Target::parse(&image).with_password(password);
            // FAT and exFAT share the native backslash separator.
            let path =
                path_style::to_canonical(&path, fstool::inspect::FsKind::Fat32, cli.path_style);
            let report = target.straighten_in(
                &path,
                placement.parse()?,
                &fstool::fs::StraightenOpts { dry_run },
            )?;
            print_straighten(&report, json)
        }
        #[cfg(feature = "ext")]
        Command::Settle { image } => settle(&image, password.as_deref()),
        #[cfg(feature = "qcow2")]
        Command::Snapshot {
            action,
            base,
            output,
        } => {
            if container.backing.is_some() || container.base_opts().encrypt.is_some() {
                return Err(fstool::Error::InvalidArgument(
                    "snapshot: --backing and --encrypt are incompatible with snapshot".into(),
                ));
            }
            if let Some(action) = action {
                return snapshot::run(action);
            }
            let (Some(base), Some(output)) = (base, output) else {
                return Err(fstool::Error::InvalidArgument(
                    "snapshot needs BASE and -o OUTPUT".into(),
                ));
            };
            let child = fstool::block::Qcow2Backend::create_snapshot(&base, &output)?;
            eprintln!(
                "created {} (qcow2, {} virtual bytes). Keep {} unchanged and write to {}.",
                output.display(),
                child.total_size(),
                base.display(),
                output.display()
            );
            Ok(())
        }
        Command::Shell {
            image,
            ro,
            with_cache,
            #[cfg(feature = "ramfs")]
            new_ramfs,
            #[cfg(feature = "ramfs")]
            from,
        } => {
            #[cfg(feature = "ramfs")]
            if new_ramfs {
                return shell_ramfs_cmd(with_cache, from.as_deref(), cli.path_style);
            }
            shell_cmd(
                image.as_deref(),
                ro,
                with_cache,
                cli.path_style,
                password.as_deref(),
                session,
            )
        }
        Command::AndroidSparse { action } => {
            #[cfg(feature = "qcow2")]
            let opts = container.create_opts("64KiB")?;
            #[cfg(not(feature = "qcow2"))]
            let opts = container.create_opts()?;
            if opts.encrypt.is_some()
                || opts.backing.is_some()
                || opts.max_size.is_some()
                || password.is_some()
            {
                return Err(fstool::Error::InvalidArgument(
                    "android-sparse does not accept encryption, passwords, backing files or --max-size".into(),
                ));
            }
            let bytes = match action {
                AndroidCommand::Pack {
                    src,
                    dst,
                    block_size,
                } => fstool::block::android::pack(&src, &dst, block_size)?,
                AndroidCommand::Unpack { src, dst } => fstool::block::android::unpack(&src, &dst)?,
            };
            eprintln!("converted {bytes} logical bytes");
            Ok(())
        }
        Command::Convert {
            src,
            dst,
            to,
            #[cfg(feature = "dmg-write")]
            dmg_format,
            #[cfg(feature = "dmg-write")]
            dmg_level,
            #[cfg(feature = "dmg-write")]
            dmg_checksum,
            #[cfg(feature = "dmg-write")]
            dmg_layout,
            #[cfg(feature = "dmg")]
            drop_resources,
            #[cfg(feature = "dmg")]
            remove_signature,
            #[cfg(feature = "dmg")]
            discard_legacy_resource_fork,
            size,
            force,
            #[cfg(feature = "qcow2")]
            cluster_size,
            #[cfg(feature = "qcow2")]
            compress,
        } => {
            use fstool::block::imageops::ImageKind;
            let virtual_target = matches!(
                to.unwrap_or_else(|| ImageKind::from_extension(&dst)),
                ImageKind::Vmdk | ImageKind::Vhdx
            );
            if virtual_target || to.is_some() {
                #[cfg(feature = "qcow2")]
                let opts = container.create_opts(&cluster_size)?;
                #[cfg(not(feature = "qcow2"))]
                let opts = container.create_opts()?;
                if size.is_some()
                    || opts.encrypt.is_some()
                    || opts.backing.is_some()
                    || fstool::block::file::is_block_device(&dst)
                {
                    return Err(fstool::Error::InvalidArgument(
                        "explicit format, VMDK and VHDX conversions require a standalone, unencrypted file at the original size".into(),
                    ));
                }
                #[cfg(feature = "qcow2")]
                if compress.is_some()
                    || (to != Some(ImageKind::Qcow2) && opts.cluster_size != 65536)
                {
                    return Err(fstool::Error::InvalidArgument(
                        "standalone conversion cannot use --compress and only qcow2 takes a cluster size"
                            .into(),
                    ));
                }
                #[cfg(feature = "dmg-write")]
                if to != Some(ImageKind::Udif)
                    && (dmg_format.is_some()
                        || dmg_level.is_some()
                        || dmg_checksum.is_some()
                        || dmg_layout.is_some())
                {
                    return Err(fstool::Error::InvalidArgument(
                        "DMG writer options require a DMG destination".into(),
                    ));
                }
                #[cfg(not(feature = "dmg"))]
                {
                    use fstool::block::imageops::{ConvertOptions, convert_image};
                    let mut options = ConvertOptions::default();
                    options.password = password;
                    options.target = to;
                    options.max_size = opts.max_size;
                    options.cluster_size = opts.cluster_size;
                    let report = convert_image(&src, &dst, &options)?;
                    eprintln!(
                        "converted {} to {} ({} bytes)",
                        report.source.name(),
                        report.target.name(),
                        report.bytes
                    );
                    return Ok(());
                }
            }
            #[cfg(feature = "dmg")]
            {
                #[cfg(feature = "dmg-write")]
                let to_dmg = dmg_format.is_some()
                    || dmg_level.is_some()
                    || dmg_checksum.is_some()
                    || dmg_layout.is_some()
                    || to.map_or_else(|| is_dmg_path(&dst), |kind| kind == ImageKind::Udif);
                #[cfg(not(feature = "dmg-write"))]
                let to_dmg = false;
                #[cfg(feature = "qcow2")]
                let compressing = compress.is_some();
                #[cfg(not(feature = "qcow2"))]
                let compressing = false;
                // A UDIF image, or a passphrase-protected (`encrcdsa`) one,
                // which the byte-copy path would copy as ciphertext.
                let from_dmg = src.is_file()
                    && (fstool::block::dmg::probe(&src).unwrap_or(false)
                        || fstool::block::dmg::probe_encrypted(&src).unwrap_or(false));
                // The library converter covers every .dmg source or target;
                // a .dmg source into a block device, a compressed qcow2 or a
                // grown raw image keeps the byte-copy path below.
                let lib_path = virtual_target
                    || to.is_some()
                    || to_dmg
                    || (from_dmg
                        && size.is_none()
                        && !compressing
                        && !fstool::block::file::is_block_device(&dst)
                        && !fstool::block::is_qcow2_path(&dst));
                if lib_path {
                    if to_dmg && compressing {
                        return Err(fstool::Error::InvalidArgument(
                            "convert: --compress applies to qcow2; use --dmg-format / \
                             --dmg-level for a .dmg destination"
                                .into(),
                        ));
                    }
                    #[cfg(feature = "qcow2")]
                    let create_opts = container.create_opts(&cluster_size)?;
                    #[cfg(not(feature = "qcow2"))]
                    let create_opts = container.create_opts()?;
                    if create_opts.encrypt.is_some() || create_opts.backing.is_some() {
                        return Err(fstool::Error::Unsupported(
                            "convert: encrypted or backed output is not supported for a .dmg \
                             source or destination"
                                .into(),
                        ));
                    }
                    if let Some(sz) = &size {
                        let src_size = imgops_size(&src, password.as_deref())?;
                        if fstool::spec::parse_size(sz)? != src_size {
                            return Err(fstool::Error::Unsupported(
                                "convert: --size is not supported for a .dmg destination; \
                                 convert, then `fstool resize` the container"
                                    .into(),
                            ));
                        }
                    }
                    return imgops::lib_convert(imgops::LibConvert {
                        target: if to_dmg { Some(ImageKind::Udif) } else { to },
                        max_size: create_opts.max_size,
                        cluster_size: create_opts.cluster_size,
                        src: &src,
                        dst: &dst,
                        password: password.as_deref(),
                        #[cfg(feature = "dmg-write")]
                        format: dmg_format.as_deref(),
                        #[cfg(not(feature = "dmg-write"))]
                        format: None,
                        #[cfg(feature = "dmg-write")]
                        level: dmg_level,
                        #[cfg(not(feature = "dmg-write"))]
                        level: None,
                        #[cfg(feature = "dmg-write")]
                        checksum: dmg_checksum.as_deref(),
                        #[cfg(not(feature = "dmg-write"))]
                        checksum: None,
                        #[cfg(feature = "dmg-write")]
                        layout: dmg_layout.as_deref(),
                        #[cfg(not(feature = "dmg-write"))]
                        layout: None,
                        drop_resources,
                        remove_signature,
                        discard_legacy_fork: discard_legacy_resource_fork,
                    });
                }
            }
            #[cfg(feature = "qcow2")]
            let create_opts = container.create_opts(&cluster_size)?;
            #[cfg(not(feature = "qcow2"))]
            let create_opts = container.create_opts()?;
            #[cfg(feature = "qcow2")]
            let comp = parse_compress(compress.as_deref(), &create_opts, &dst)?;
            #[cfg(not(feature = "qcow2"))]
            let comp = None;
            fstool::block::imageops::check_conversion_paths(&src, &dst)?;
            let report = fstool::block::imageops::write_image(&dst, &create_opts, comp, |path| {
                convert_cmd(
                    &src,
                    path,
                    size.as_deref(),
                    password.as_deref(),
                    force,
                    &create_opts,
                )
            })?;
            report_output(&dst, report);
            Ok(())
        }
        Command::Repack {
            mut paths,
            salvage,
            size,
            shrink,
            fs_type,
            block_size,
            options,
            force,
            #[cfg(feature = "qcow2")]
            cluster_size,
            #[cfg(feature = "qcow2")]
            compress,
        } => {
            #[cfg(feature = "qcow2")]
            let create_opts = container.create_opts(&cluster_size)?;
            #[cfg(not(feature = "qcow2"))]
            let create_opts = container.create_opts()?;
            let dst_str = paths.pop().expect("clap enforces num_args >= 2");
            let dst = PathBuf::from(dst_str);
            #[cfg(feature = "qcow2")]
            let comp = parse_compress(compress.as_deref(), &create_opts, &dst)?;
            #[cfg(not(feature = "qcow2"))]
            let comp = None;
            let srcs = paths;
            for src in &srcs {
                fstool::repack::Source::detect(src)?.check_destination(&dst)?;
            }
            let report = fstool::block::imageops::write_image(&dst, &create_opts, comp, |path| {
                // Install a progress sink for the duration of the repack;
                // it emits a refreshing status line in TTY mode and stays
                // quiet for pipes/logs.
                fstool::repack::enter(fstool::repack::Progress::auto());
                let copy = || {
                    repack_cmd(RepackArgs {
                        srcs: &srcs,
                        dst: path,
                        size_arg: size.as_deref(),
                        shrink,
                        fs_type_override: fs_type.as_deref(),
                        block_size,
                        options: &options,
                        password: password.as_deref(),
                        force,
                        create_opts: &create_opts,
                    })
                };
                let res = if salvage {
                    fstool::repack::collect_unreadable(copy).map(|(_, paths)| {
                        if !paths.is_empty() {
                            eprintln!(
                                "repack: partial recovery, {} unreadable source entries",
                                paths.len()
                            );
                        }
                    })
                } else {
                    fstool::repack::require_complete(copy)
                };
                fstool::repack::leave();
                res
            })?;
            report_output(&dst, report);
            Ok(())
        }
        #[cfg(any(feature = "sparse-image", feature = "qcow2"))]
        Command::Compact { image } => compact_cmd(&image),
        #[cfg(any(feature = "sparse-image", feature = "qcow2"))]
        Command::Reclaim {
            image,
            zero_free,
            dry_run,
        } => reclaim_cmd(&image, zero_free, dry_run),
        Command::Resize {
            image,
            size,
            discard,
            remove_signature,
        } => imgops::resize_cmd(&image, &size, discard, remove_signature),
        Command::Checksum(a) => imgops::checksum_cmd(&a, password.as_deref()),
        #[cfg(feature = "hybrid")]
        Command::Makehybrid(a) => hybrid::makehybrid_cmd(&a),
        #[cfg(feature = "dmg")]
        Command::Verify(a) => imgops::verify_cmd(&a),
        #[cfg(feature = "dmg-write")]
        Command::Segment(a) => imgops::segment_cmd(&a),
        #[cfg(feature = "dmg-write")]
        Command::Join(a) => imgops::join_cmd(&a),
        #[cfg(feature = "dmg")]
        Command::UdifDerez(a) => imgops::udif_derez_cmd(&a),
        #[cfg(feature = "dmg-write")]
        Command::UdifRez(a) => imgops::udif_rez_cmd(&a),
        #[cfg(feature = "dmg-write")]
        Command::Unsign(a) => imgops::unsign_cmd(&a),
        #[cfg(any(feature = "hfs-plus", feature = "fat", feature = "ext"))]
        Command::Check {
            image,
            max_diagnostics,
            quiet,
        } => fscheck::check_cmd(&image, max_diagnostics, quiet, password.as_deref()),
        #[cfg(any(feature = "ext", feature = "hfs-plus"))]
        Command::ResizeFs {
            image,
            size,
            dry_run,
            shrink_disk,
            relocate,
        } => fscheck::resize_fs_cmd(
            &image,
            &size,
            dry_run,
            shrink_disk,
            password.as_deref(),
            relocate,
        ),
        Command::Dd {
            src,
            dst,
            block_size,
            min_block_size,
            queue,
            force,
            no_progress,
        } => dd::run(dd::DdArgs {
            src: &src,
            dst: &dst,
            block_size: &block_size,
            min_block_size: min_block_size.as_deref(),
            queue,
            force,
            no_progress,
        }),
        #[cfg(feature = "fuse")]
        Command::Mount {
            image,
            mountpoint,
            #[cfg(feature = "ramfs")]
            new_ramfs,
            #[cfg(feature = "ramfs")]
            from,
        } => {
            #[cfg(feature = "ramfs")]
            if new_ramfs {
                return mount_ramfs_cmd(image.as_deref(), mountpoint.as_deref(), from.as_deref());
            }
            mount_cmd(image.as_deref(), mountpoint.as_deref(), session)
        }
    }
}

/// `fstool mount --new-ramfs`: an in-memory ramfs, optionally seeded
/// from a source, exposed through FUSE. Writes through the mount stay in
/// RAM.
#[cfg(all(feature = "fuse", feature = "ramfs"))]
fn mount_ramfs_cmd(
    image: Option<&str>,
    mountpoint: Option<&std::path::Path>,
    from: Option<&str>,
) -> fstool::Result<()> {
    use fstool::fs::Filesystem;

    // With `--new-ramfs` the lone positional is the mountpoint; clap binds
    // it to `image` (the first positional) when `mountpoint` is absent.
    let mountpoint = mountpoint
        .or_else(|| image.map(std::path::Path::new))
        .ok_or_else(|| {
            fstool::Error::InvalidArgument("mount --new-ramfs: a MOUNTPOINT is required".into())
        })?;
    // An in-memory ramfs: a throwaway device the FS ignores, optionally
    // seeded from a source. Writes through the mount stay in RAM.
    let mut dev: Box<dyn fstool::block::BlockDevice + Send> =
        Box::new(fstool::block::MemoryBackend::new(0));
    let fs: Box<dyn Filesystem + Send> = match from {
        Some(src) => {
            let source = fstool::repack::Source::detect(src)?;
            let mut r = fstool::fs::ramfs::Ramfs::new();
            fstool::repack::populate_fs_from_source_dyn(dev.as_mut(), &mut r, &source)?;
            Box::new(r)
        }
        None => Box::new(fstool::fs::ramfs::Ramfs::new()),
    };
    let adapter = fstool::fuse_adapter::FstoolFs::new(fs, dev, "ramfs").allow_other(true);
    eprintln!(
        "fstool: mounted in-memory ramfs at {} (changes are NOT persisted; umount to detach)",
        mountpoint.display()
    );
    adapter.mount(mountpoint).map_err(fstool::Error::Io)?;
    Ok(())
}

#[cfg(feature = "fuse")]
fn mount_cmd(
    image: Option<&str>,
    mountpoint: Option<&std::path::Path>,
    session: WriteSession,
) -> fstool::Result<()> {
    use fstool::fs::Filesystem;

    let image = image.ok_or_else(|| {
        fstool::Error::InvalidArgument(
            "mount: an IMAGE is required (or pass --new-ramfs for an empty in-memory tree)".into(),
        )
    })?;
    let mountpoint = mountpoint
        .ok_or_else(|| fstool::Error::InvalidArgument("mount: a MOUNTPOINT is required".into()))?;

    // FUSE adapter wants ownership of both the filesystem handle and
    // the backing block device. Partition selectors (`image:N`) and
    // qcow2 sources go through `inspect::with_target_device` which
    // doesn't give us ownership; for v1 we accept plain raw images
    // only.
    if image.contains(':') {
        return Err(fstool::Error::Unsupported(
            "fstool mount: partitioned-image selectors (`path:N`) and qcow2 sources \
             are not wired through the FUSE adapter yet — open a raw .img directly"
                .into(),
        ));
    }
    let path = std::path::Path::new(image);
    let mut dev: Box<dyn fstool::block::BlockDevice + Send> =
        Box::new(fstool::block::FileBackend::open(path)?);
    session.check_size(dev.total_size())?;
    let kind = fstool::inspect::detect_fs(dev.as_mut())?;
    // Set when the ext image is mounted in external-journal mode, so it
    // is settled after the unmount.
    #[allow(unused_mut)]
    let mut settle_ext_journal: Option<std::path::PathBuf> = None;
    #[cfg(not(feature = "ext"))]
    let _ = (session, &settle_ext_journal);
    let (fs, fs_name): (Box<dyn Filesystem + Send>, &'static str) = match kind {
        #[cfg(feature = "ext")]
        fstool::inspect::FsKind::Ext => {
            use fstool::fs::ext::extjournal;
            let mut ext = fstool::fs::ext::Ext::open(dev.as_mut())?;
            let jpath = extjournal::journal_path_for(path);
            // Recover a journal a crashed session left (refusing if it is
            // missing), as every write command does.
            extjournal::recover(&mut ext, dev.as_mut(), &jpath)?;
            if let Some(max) = session.max_size {
                ext.limit_autogrow(max);
            }
            if wants_ext_journal(&ext, path, session.journal) {
                // Journal into a fresh sibling file while mounted (see
                // `open_for_write`).
                extjournal::begin_session(&mut ext, dev.as_mut(), &jpath)
                    .map_err(|e| journal_start_error(&jpath, e))?;
                settle_ext_journal = Some(jpath);
            } else {
                // Replay any pending journal so the mounted view matches
                // what the kernel would see on first mount of an unclean
                // shutdown.
                let _ = ext.replay_pending_journal(dev.as_mut())?;
            }
            (Box::new(ext), "ext")
        }
        #[cfg(feature = "fat")]
        fstool::inspect::FsKind::Fat32 => {
            let fat = fstool::fs::fat::Fat32::open(dev.as_mut())?;
            // FAT12 / FAT16 / FAT32 all land here; report the real one.
            let name = fat.kind().as_str();
            (Box::new(fat) as Box<dyn Filesystem + Send>, name)
        }
        #[cfg(feature = "exfat")]
        fstool::inspect::FsKind::Exfat => (
            Box::new(fstool::fs::exfat::Exfat::open(dev.as_mut())?),
            "exfat",
        ),
        #[cfg(feature = "btrfs")]
        fstool::inspect::FsKind::Btrfs => (
            Box::new(fstool::fs::btrfs::Btrfs::open(dev.as_mut())?),
            "btrfs",
        ),
        #[cfg(feature = "erofs")]
        fstool::inspect::FsKind::Erofs => (
            Box::new(fstool::fs::erofs::Erofs::open(dev.as_mut())?),
            "erofs",
        ),
        #[cfg(feature = "xfs")]
        fstool::inspect::FsKind::Xfs => {
            (Box::new(fstool::fs::xfs::Xfs::open(dev.as_mut())?), "xfs")
        }
        #[cfg(feature = "hfs-plus")]
        // Lazily: every `Filesystem` method loads the writer state when
        // it has to, so a mount that only reads never loads the catalog.
        fstool::inspect::FsKind::HfsPlus => (
            Box::new(fstool::fs::hfs_plus::HfsPlus::open_lazy(dev.as_mut())?),
            "hfs+",
        ),
        #[cfg(feature = "apfs")]
        fstool::inspect::FsKind::Apfs => (
            Box::new(fstool::fs::apfs::Apfs::open(dev.as_mut())?),
            "apfs",
        ),
        #[cfg(feature = "ntfs")]
        fstool::inspect::FsKind::Ntfs => (
            Box::new(fstool::fs::ntfs::Ntfs::open(dev.as_mut())?),
            "ntfs",
        ),
        #[cfg(feature = "f2fs")]
        fstool::inspect::FsKind::F2fs => (
            Box::new(fstool::fs::f2fs::F2fs::open(dev.as_mut())?),
            "f2fs",
        ),
        #[cfg(feature = "squashfs")]
        fstool::inspect::FsKind::Squashfs => (
            Box::new(fstool::fs::squashfs::Squashfs::open(dev.as_mut())?),
            "squashfs",
        ),
        #[cfg(feature = "cramfs")]
        fstool::inspect::FsKind::Cramfs => (
            Box::new(fstool::fs::cramfs::Cramfs::open(dev.as_mut())?),
            "cramfs",
        ),
        #[cfg(feature = "iso9660")]
        fstool::inspect::FsKind::Iso9660 => (
            Box::new(fstool::fs::iso9660::Iso9660::open(dev.as_mut())?),
            "iso9660",
        ),
        #[cfg(feature = "udf")]
        fstool::inspect::FsKind::Udf => {
            (Box::new(fstool::fs::udf::Udf::open(dev.as_mut())?), "udf")
        }
        #[cfg(feature = "tar")]
        fstool::inspect::FsKind::Tar => {
            (Box::new(fstool::fs::tar::Tar::open(dev.as_mut())?), "tar")
        }
        #[cfg(feature = "grf")]
        fstool::inspect::FsKind::Grf => (
            Box::new(fstool::fs::grf::Grf::open_dev(dev.as_mut())?),
            "grf",
        ),
        #[cfg(feature = "archive")]
        fstool::inspect::FsKind::Zip => (
            Box::new(fstool::fs::archive::zip::ZipFs::open(dev.as_mut())?),
            "zip",
        ),
        #[cfg(feature = "archive")]
        fstool::inspect::FsKind::Cpio => (
            Box::new(fstool::fs::archive::cpio::CpioFs::open(dev.as_mut())?),
            "cpio",
        ),
        #[cfg(feature = "archive")]
        fstool::inspect::FsKind::Ar => (
            Box::new(fstool::fs::archive::ar::ArFs::open(dev.as_mut())?),
            "ar",
        ),
        #[cfg(feature = "sevenz")]
        fstool::inspect::FsKind::SevenZ => (
            Box::new(fstool::fs::archive::sevenz::SevenZFs::open(dev.as_mut())?),
            "7z",
        ),
        #[cfg(feature = "rar")]
        fstool::inspect::FsKind::Rar => (
            Box::new(fstool::fs::archive::rar::RarFs::open(dev.as_mut())?),
            "rar",
        ),
        #[cfg(feature = "arc")]
        fstool::inspect::FsKind::Arc => (
            Box::new(fstool::fs::archive::arc::ArcFs::open(dev.as_mut())?),
            "arc",
        ),
        #[cfg(feature = "lha")]
        fstool::inspect::FsKind::Lha => (
            Box::new(fstool::fs::archive::lha::LhaFs::open(dev.as_mut())?),
            "lha",
        ),
        #[cfg(feature = "amiga-lzx")]
        fstool::inspect::FsKind::Lzx => (
            Box::new(fstool::fs::archive::lzx::LzxFs::open(dev.as_mut())?),
            "lzx",
        ),
        #[cfg(feature = "cab")]
        fstool::inspect::FsKind::Cab => (
            Box::new(fstool::fs::archive::cab::CabFs::open(dev.as_mut())?),
            "cab",
        ),
        #[cfg(feature = "sit")]
        fstool::inspect::FsKind::Sit => (
            Box::new(fstool::fs::archive::sit::SitFs::open(dev.as_mut())?),
            "sit",
        ),
        // FsKind is #[non_exhaustive]; new variants added in the
        // future error out here instead of silently falling through.
        // `?` rather than `return`, so the match never diverges: a build may
        // compile every arm above out, and the code below must stay reachable.
        _ => Err(fstool::Error::Unsupported(format!(
            "fstool mount: filesystem {kind:?} is not wired through the FUSE adapter yet"
        )))?,
    };
    let cap = fs.mutation_capability();
    let ro_suffix = if cap.supports_add_remove() {
        ""
    } else {
        " (read-only)"
    };
    // The CLI opts into `allow_other` so multi-user access works
    // when the operator has enabled `user_allow_other` in
    // `/etc/fuse.conf`; the integration tests leave it off so they
    // pass on stock setups.
    // `host_image` lets `statfs` count the host's free space for a
    // filesystem that grows its image on demand.
    let adapter = fstool::fuse_adapter::FstoolFs::new(fs, dev, fs_name)
        .allow_other(true)
        .host_image(path);
    eprintln!(
        "fstool: mounted {image} as {fs_name}{ro_suffix} at {} (umount to detach)",
        mountpoint.display()
    );
    let mounted = adapter.mount(mountpoint).map_err(fstool::Error::Io);
    // The adapter owned the handle and flushed it on unmount; reopen the
    // image to detach the journal and delete its file.
    #[cfg(feature = "ext")]
    if let Some(jpath) = settle_ext_journal {
        let mut dev = fstool::block::FileBackend::open(path)?;
        fstool::fs::ext::extjournal::settle_image(&mut dev, &jpath)?;
    }
    mounted
}

/// Parse a `--compress` spec into `(compression_type, level)`. Accepts
/// `""`/absent-value → zlib/6, a codec name (`zlib`/`zstd`), a bare level
/// (`9` → zlib/9), or `codec:level` (`zstd:19`-style, clamped to deflate's
/// 1..=9 for zlib). Returns `Ok(None)` when the flag wasn't given.
#[cfg(feature = "qcow2")]
fn parse_compress(
    spec: Option<&str>,
    opts: &fstool::block::CreateOpts,
    path: &std::path::Path,
) -> fstool::Result<Option<(u8, u8)>> {
    let Some(s) = spec else {
        return Ok(None);
    };
    if !fstool::block::is_qcow2_path(path) {
        return Err(fstool::Error::InvalidArgument(
            "--compress requires a qcow2 output (e.g. -o out.qcow2)".into(),
        ));
    }
    if opts.backing.is_some() || opts.encrypt.is_some() {
        return Err(fstool::Error::InvalidArgument(
            "--compress cannot preserve --backing or --encrypt".into(),
        ));
    }
    let s = s.trim();
    let (codec, level_str) = match s.split_once(':') {
        Some((c, l)) => (c, Some(l)),
        None if s.chars().all(|c| c.is_ascii_digit()) && !s.is_empty() => ("zlib", Some(s)),
        None => (s, None),
    };
    let ctype = match codec.to_ascii_lowercase().as_str() {
        "" | "zlib" | "deflate" => 0u8,
        "zstd" => 1u8,
        other => {
            return Err(fstool::Error::InvalidArgument(format!(
                "--compress: unknown codec {other:?} (use zlib or zstd)"
            )));
        }
    };
    let level = match level_str {
        Some(l) => l
            .parse::<u8>()
            .map_err(|_| fstool::Error::InvalidArgument(format!("--compress: bad level {l:?}")))?
            .clamp(1, 9),
        None => 6,
    };
    Ok(Some((ctype, level)))
}

#[cfg(feature = "fat")]
fn print_straighten(report: &fstool::fs::StraightenReport, json: bool) -> fstool::Result<()> {
    use fstool::fs::StraightenStatus;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report)
                .map_err(|e| fstool::Error::Io(std::io::Error::other(e)))?
        );
    } else {
        let message = match report.status {
            StraightenStatus::Empty => "empty file, nothing to move",
            StraightenStatus::AlreadyContiguous => "already contiguous",
            StraightenStatus::WouldMove => "would move",
            StraightenStatus::Moved => "moved",
            StraightenStatus::NoSpace => "no contiguous space, unchanged",
            _ => "unknown result",
        };
        println!(
            "{message} ({} bytes, {} original fragments, {} clusters of {} bytes)",
            report.file_size, report.fragments, report.clusters, report.cluster_size
        );
        if report.valid_data_length < report.file_size {
            println!(
                "valid data  {} bytes, treat the remainder as zero",
                report.valid_data_length
            );
        }
        if let Some(start) = report.original_offset {
            println!("original offset  {start} bytes from volume start");
        }
        if let Some(start) = report.offset {
            let label = if report.status == StraightenStatus::WouldMove {
                "proposed"
            } else {
                "final"
            };
            println!("{label} offset  {start} bytes from volume start");
        }
    }
    if report.status == StraightenStatus::NoSpace {
        return Err(fstool::Error::InvalidArgument(format!(
            "straighten requires {} consecutive free clusters",
            report.clusters
        )));
    }
    Ok(())
}

fn report_output(
    path: &std::path::Path,
    compression: Option<fstool::block::imageops::CompressionReport>,
) {
    if let Some(report) = compression {
        eprintln!(
            "compressed {} ({} → {} bytes)",
            path.display(),
            report.before,
            report.written
        );
    } else {
        eprintln!("wrote {}", path.display());
    }
}

#[cfg(feature = "qcow2")]
fn print_qcow2_reclaim(
    path: &std::path::Path,
    st: &fstool::block::qcow2::ReclaimStats,
    dry_run: bool,
) {
    let verb = if dry_run { "would release" } else { "released" };
    println!(
        "{}: {} data clusters → {} ({verb} {} of {} each)",
        path.display(),
        st.clusters_before,
        st.clusters_after(),
        st.clusters_released,
        human_size(st.cluster_size),
    );
    if !dry_run {
        println!(
            "Host hole punching succeeded for {}",
            human_size(st.bytes_punched)
        );
    }
}

#[cfg(any(feature = "sparse-image", feature = "qcow2"))]
fn compact_cmd(image: &std::path::Path) -> fstool::Result<()> {
    #[cfg(feature = "qcow2")]
    if image.is_file() && fstool::block::Qcow2Backend::probe(image)? {
        use fstool::block::BlockDevice;
        let mut dev = fstool::block::Qcow2Backend::open(image)?;
        let stats = dev.compact()?;
        dev.sync()?;
        print_qcow2_reclaim(image, &stats, false);
        return Ok(());
    }
    #[cfg(not(feature = "sparse-image"))]
    return Err(fstool::Error::Unsupported(
        "compact requires a qcow2 image in this build".into(),
    ));
    #[cfg(feature = "sparse-image")]
    {
        let mut dev = fstool::block::sparse::SparseBackend::open(image)?;
        let before = dev.allocated_bands();
        let dropped = dev.compact()?;
        dev.as_block_device().sync()?;
        println!(
            "{}: {} bands → {} ({dropped} all-zero band{} dropped, {} each)",
            image.display(),
            before,
            dev.allocated_bands(),
            if dropped == 1 { "" } else { "s" },
            human_size(dev.band_size()),
        );
        Ok(())
    }
}

#[cfg(any(feature = "sparse-image", feature = "qcow2"))]
fn print_reclaim_volumes(
    volumes: &[fstool::block::reclaim::MappedVolume],
    skipped: &[fstool::block::reclaim::SkippedVolume],
) {
    for v in volumes {
        let part = v.partition.map_or_else(
            || "whole image".to_string(),
            |i| format!("partition {}", i + 1),
        );
        println!(
            "{part}: {} at offset {}, {} free",
            v.fs,
            v.offset,
            human_size(v.free_bytes)
        );
    }
    for s in skipped {
        println!("partition {}: skipped ({})", s.partition + 1, s.reason);
    }
}

#[cfg(any(feature = "sparse-image", feature = "qcow2"))]
fn reclaim_cmd(image: &str, zero_free: bool, dry_run: bool) -> fstool::Result<()> {
    let target = fstool::inspect::Target::parse(image);
    #[cfg(feature = "qcow2")]
    if target.path.is_file() && fstool::block::Qcow2Backend::probe(&target.path)? {
        if zero_free {
            return Err(fstool::Error::InvalidArgument(
                "--zero-free is only supported for Apple sparse images".into(),
            ));
        }
        let mut opts = fstool::block::qcow2::ReclaimOpts::default();
        opts.partition = target.partition;
        opts.dry_run = dry_run;
        let report = fstool::block::qcow2::reclaim(&target.path, &opts)?;
        print_reclaim_volumes(&report.volumes, &report.skipped);
        print_qcow2_reclaim(&target.path, &report.stats, dry_run);
        return Ok(());
    }
    #[cfg(not(feature = "sparse-image"))]
    return Err(fstool::Error::Unsupported(
        "reclaim requires a qcow2 image in this build".into(),
    ));
    #[cfg(feature = "sparse-image")]
    {
        use fstool::block::sparse::{PartialBandPolicy, ReclaimOpts};
        let mut opts = ReclaimOpts::default();
        opts.partition = target.partition;
        opts.dry_run = dry_run;
        if zero_free {
            opts.partial = PartialBandPolicy::ZeroFree;
        }
        let report = fstool::block::sparse::reclaim(&target.path, &opts)?;
        print_reclaim_volumes(&report.volumes, &report.skipped);
        let st = &report.stats;
        let verb = if dry_run { "would release" } else { "released" };
        println!(
            "{}: {} bands → {} ({verb} {}{})",
            target.path.display(),
            st.bands_before,
            st.bands_after(),
            st.bands_released,
            if st.bands_zeroed > 0 {
                format!(
                    "; zeroed {} free in {} kept band{}",
                    human_size(st.bytes_zeroed),
                    st.bands_zeroed,
                    if st.bands_zeroed == 1 { "" } else { "s" }
                )
            } else {
                String::new()
            },
        );
        Ok(())
    }
}

fn convert_cmd(
    src: &std::path::Path,
    dst: &std::path::Path,
    size_arg: Option<&str>,
    password: Option<&str>,
    force: bool,
    create_opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    require_force_for_device(dst, fstool::block::file::is_block_device(dst), force)?;
    let mut src_dev = fstool::block::open_image_read_only_with_password(src, password)?;
    let src_size = src_dev.total_size();
    let dst_size = match size_arg {
        None => src_size,
        Some(s) => {
            let want = fstool::spec::parse_size(s)?;
            if want < src_size {
                return Err(fstool::Error::InvalidArgument(format!(
                    "convert: --size {want} is smaller than source's {src_size}; use `repack --shrink` instead"
                )));
            }
            want
        }
    };
    let mut dst_dev = fstool::block::create_image(dst, dst_size, create_opts)?;
    // Holes on an overlay inherit bytes from its parent. Raw LUKS and
    // block devices also need explicit zero writes.
    let prezeroed = create_opts.is_prezeroed(dst);
    let mut buf = vec![0u8; 1024 * 1024];
    let mut copied = 0u64;
    while copied < src_size {
        let n = (src_size - copied).min(buf.len() as u64) as usize;
        src_dev.read_at(copied, &mut buf[..n])?;
        if !buf[..n].iter().all(|&b| b == 0) {
            dst_dev.write_at(copied, &buf[..n])?;
        } else if !prezeroed {
            dst_dev.zero_range(copied, n as u64)?;
        }
        copied += n as u64;
    }
    if !prezeroed && dst_size > src_size {
        dst_dev.zero_range(src_size, dst_size - src_size)?;
    }
    dst_dev.sync()?;
    eprintln!(
        "converted {} ({} → {} bytes)",
        src.display(),
        src_size,
        dst_size
    );
    Ok(())
}

/// `.dmg` (any case) — the extension `convert` maps to a UDIF destination.
#[cfg(feature = "dmg-write")]
fn is_dmg_path(p: &std::path::Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dmg"))
}

/// The virtual size of the image at `path`.
#[cfg(feature = "dmg")]
fn imgops_size(path: &std::path::Path, password: Option<&str>) -> fstool::Result<u64> {
    Ok(fstool::block::open_image_read_only_with_password(path, password)?.total_size())
}

/// Everything `fstool repack` was told, gathered so the entry point
/// keeps a readable signature.
struct RepackArgs<'a> {
    srcs: &'a [String],
    dst: &'a std::path::Path,
    size_arg: Option<&'a str>,
    shrink: bool,
    fs_type_override: Option<&'a str>,
    block_size: u32,
    /// `-O` destination filesystem options.
    options: &'a [String],
    /// Passphrase for encrypted *sources*.
    password: Option<&'a str>,
    /// Allow a block-device destination.
    force: bool,
    /// How to make the destination container: cluster size, and any
    /// encryption or backing file the caller asked for.
    create_opts: &'a fstool::block::CreateOpts,
}

fn repack_cmd(args: RepackArgs<'_>) -> fstool::Result<()> {
    let RepackArgs {
        srcs,
        dst,
        size_arg,
        shrink,
        fs_type_override,
        block_size,
        options,
        password,
        force,
        create_opts,
    } = args;
    let mut bag = fstool::format_opts::OptionMap::new();
    for o in options {
        bag.merge_cli(o)?;
    }
    // The ext plan needs the block size before it can run, as in
    // `create`; `-O block_size=` is the same knob as `--block-size`.
    let block_size = bag.take_u32("block_size")?.unwrap_or(block_size);

    #[cfg(feature = "tar")]
    use fstool::repack::RepackSink;

    if srcs.is_empty() {
        return Err(fstool::Error::InvalidArgument(
            "repack: at least one source is required".into(),
        ));
    }
    require_force_for_device(dst, fstool::block::file::is_block_device(dst), force)?;

    // Multi-source: fold the layers into an in-memory `MergeModel`
    // (metadata only — no file bodies in RAM) and drive the destination
    // straight from it. Each tar layer is read **forward only**, in the
    // order entries appear in it, so no random access (and no tempfile)
    // is ever needed for the merged source.
    if srcs.len() > 1 {
        let layers: Vec<fstool::repack::Source> = srcs
            .iter()
            .map(|s| Ok(fstool::repack::Source::detect(s)?.with_password(password)))
            .collect::<fstool::Result<_>>()?;
        return repack_layered_to_dst(
            layers,
            dst,
            size_arg,
            shrink,
            fs_type_override,
            block_size,
            &bag,
            create_opts,
        );
    }

    // Streaming fast path: a compressed-tar source never needs the
    // decompress-to-tempfile — decode on the fly and walk forward into the
    // destination (a second decode pass handles sizing for ext / `--shrink`
    // / default). Every destination whose writer streams each file as it
    // arrives takes this branch, including the deferred archive formats
    // (SquashFS / ISO 9660 / GRF), which now write data incrementally. Only
    // tar→tar output (a pure sequential re-mux) falls through.
    // The source is taken as a tar stream when it has a recognised
    // compressed-tar extension (codec = `Some(algo)`) OR a plain `.tar`
    // extension (codec = `None`). The streaming path handles both, so a
    // plain tar no longer falls through to the random-access `Tar::open`
    // — which was eating ~17 % of the W1s ext4 profile parsing entry
    // headers up front.
    #[cfg(feature = "tar")]
    {
        let raw_src = srcs[0].as_str();
        let codec_opt: Option<Option<fstool::compression::Algo>> =
            if let Some(algo) = tar_input_codec(raw_src) {
                Some(Some(algo))
            } else {
                let bare = safety::strip_partition_selector(raw_src);
                let p = std::path::Path::new(bare);
                if p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("tar"))
                {
                    Some(None)
                } else {
                    None
                }
            };
        if let Some(codec) = codec_opt {
            let raw = srcs[0].as_str();
            let tar_path = std::path::PathBuf::from(safety::strip_partition_selector(raw));
            // Resolve the destination FS the same way the main path does;
            // a tar source defaults to ext4 when nothing else specifies one.
            let target_fs = fs_type_override
                .map(|s| s.to_string())
                .or_else(|| {
                    dst.extension()
                        .and_then(|s| s.to_str())
                        .filter(|e| e.eq_ignore_ascii_case("tar"))
                        .map(|_| "tar".to_string())
                })
                .or_else(|| tar_output_codec(dst).map(|_| "tar".to_string()))
                .or_else(|| sevenz_output_type(dst))
                .unwrap_or_else(|| "ext4".to_string());
            let lower = target_fs.to_ascii_lowercase();
            require_fs_feature("repack", &lower)?;
            repack_check_options(&lower, &bag, dst, create_opts)?;
            // tar → tar is a pure forward re-mux: decode the source on the fly
            // and re-emit through the tar stream sink, no tempfile.
            if lower == "tar" {
                return repack_tar_stream_to_tar(&tar_path, codec, dst, tar_output_codec(dst));
            }
            if is_stream_repack_target(&lower) {
                return repack_tar_stream_to_fs(
                    &tar_path,
                    codec,
                    dst,
                    &lower,
                    size_arg,
                    shrink,
                    block_size,
                    &bag,
                    create_opts,
                );
            }
            // All streamable destinations are handled above; nothing falls
            // through for a compressed-tar source.
        }
    }

    // Compressed source that fell through the streaming fast paths (a
    // compressed tar → a non-streaming destination such as ar / hfs / apfs):
    // `with_target_device` → `open_image_maybe_compressed` decompresses it
    // into an in-memory device and the unified walker handles it like any
    // other image. Announce the decompress, which is the dominant cost.
    let src = srcs[0].as_str();
    if let Some(algo) = tar_input_codec(src) {
        let raw = safety::strip_partition_selector(src);
        let name = std::path::Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw);
        fstool::repack::phase(&format!("decompressing {name} ({}) …", algo.name()));
    }
    let src_target = fstool::inspect::Target::parse(src).with_password(password.map(str::to_owned));

    // Open the source once and walk it; the source FS stays open across
    // the destination build so we stream each file straight through
    // without ever touching the host filesystem.
    fstool::inspect::with_repack_source(&src_target, |src_dev, replayed| {
        if replayed {
            note_recovered_view(&src_target);
        }
        let src_fs = &mut fstool::inspect::AnyFs::open_with_password(
            src_dev,
            src_target.password.as_deref(),
        )?;
        let source_kind = src_fs.kind_string();
        let src_total = src_dev.total_size();

        // Compute the destination size + a BuildPlan-shaped sketch by
        // walking the source FS, no host I/O involved.
        //
        // Default destination FS: explicit --fs-type, else infer from
        // the dst extension (.tar → tar), else preserve the source kind.
        // Tar output, optionally with a codec extension chain
        // (`.tar.gz` / `.tar.zst` / `.tgz` etc.). The chain is parsed
        // here so the writer below can pick a streaming compressor.
        let dst_tar_codec = tar_output_codec(dst);
        let target_fs_str = fs_type_override
            .map(|s| s.to_string())
            .or_else(|| {
                dst.extension()
                    .and_then(|s| s.to_str())
                    .filter(|e| e.eq_ignore_ascii_case("tar"))
                    .map(|_| "tar".to_string())
            })
            .or_else(|| dst_tar_codec.map(|_| "tar".to_string()))
            .or_else(|| sevenz_output_type(dst))
            .unwrap_or_else(|| {
                // Default destination FS when nothing else specifies one:
                // preserve the source FS, unless the source is tar (in
                // which case picking "tar" would just round-trip the
                // archive — almost never what the user wants). Default to
                // ext4 in that case; the user can override with --fs-type.
                if source_kind == "tar" {
                    "ext4".into()
                } else {
                    source_kind.to_string()
                }
            });
        let lower = target_fs_str.to_ascii_lowercase();
        require_fs_feature("repack", &lower)?;
        repack_check_options(&lower, &bag, dst, create_opts)?;
        #[cfg(feature = "ext")]
        if repack_growing_ext(
            &lower,
            block_size,
            &bag,
            dst,
            size_arg,
            create_opts,
            |sink| fstool::repack::walk_anyfs(src_fs, src_dev, sink),
        )? {
            return Ok(());
        }
        // The metadata walk behind `--shrink` sizing, kept so the ext
        // formatter below reuses it instead of walking the source again.
        #[cfg(feature = "ext")]
        let mut analysis: Option<fstool::analyze::Analysis> = None;
        let dst_size = match (size_arg, shrink) {
            (Some(s), _) => fstool::spec::parse_size(s)?,
            (None, true) => match lower.as_str() {
                // Fixed-size block filesystems: the analyze API owns the
                // content-fit sizing (ext via BuildPlan, fat32 via the
                // byte heuristic).
                #[cfg(any(feature = "ext", feature = "fat"))]
                "ext2" | "ext3" | "ext4" | "fat12" | "fat16" | "fat32" | "vfat" => {
                    let a = fstool::analyze::analyze_fs(src_fs, src_dev, block_size)?;
                    let size = a
                        .recommended_size(&lower)
                        .expect("block fs has a recommended size");
                    #[cfg(feature = "ext")]
                    {
                        analysis = Some(a);
                    }
                    size
                }
                // Tar output streams to a file; no pre-sized device, so
                // the destination size is unused.
                #[cfg(feature = "tar")]
                "tar" => 0,
                #[cfg(feature = "littlefs")]
                "littlefs" | "lfs" => {
                    // littlefs reserves nothing up front, so its own size
                    // plan gives an exact content fit.
                    let opts = fstool::fs::littlefs::LittleFsFormatOpts::default();
                    let mut plan = <fstool::fs::littlefs::LittleFs as fstool::fs::FilesystemFactory>
                        ::size_plan(&opts)
                        .expect("littlefs has a size plan");
                    fstool::analyze::plan_size_fs(src_fs, src_dev, plan.as_mut())?
                }
                #[cfg(feature = "iso9660")]
                "iso" | "iso9660" => {
                    // ISO writer needs ~32 MiB headroom for a small tree.
                    // Real sizing happens during flush; we just want enough
                    // backing image to write into.
                    let bytes = sum_source_file_bytes(src_dev, src_fs)?;
                    bytes.saturating_add(32 * 1024 * 1024)
                }
                #[cfg(feature = "udf")]
                "udf" => {
                    // The UDF size plan counts data blocks, File Entries
                    // and directory streams; the writer truncates the
                    // backing file to the real length after flush.
                    let opts = fstool::fs::udf::FormatOpts::default();
                    let mut plan =
                        <fstool::fs::udf::Udf as fstool::fs::FilesystemFactory>::size_plan(&opts)
                            .expect("udf has a size plan");
                    fstool::analyze::plan_size_fs(src_fs, src_dev, plan.as_mut())?
                }
                #[cfg(feature = "grf")]
                "grf" => {
                    // GRF stores zlib-compressed bodies — sum_source
                    // gives an upper bound (uncompressed). Add 64 KiB
                    // headroom for the header + table.
                    let bytes = sum_source_file_bytes(src_dev, src_fs)?;
                    bytes.saturating_add(64 * 1024)
                }
                #[cfg(feature = "archive")]
                "zip" | "cpio" | "ar" => {
                    // Archive writers stream into a sparse, over-sized
                    // file that is truncated to the real length after
                    // flush. ×2 + 16 MiB covers per-entry headers even
                    // for a tree of many tiny files.
                    let bytes = sum_source_file_bytes(src_dev, src_fs)?;
                    bytes.saturating_mul(2).saturating_add(16 * 1024 * 1024)
                }
                // Streams like the other archive writers (the Copy coder
                // and incompressible LZMA2 chunks stay near 1:1).
                #[cfg(feature = "sevenz-write")]
                "7z" | "sevenz" => {
                    let bytes = sum_source_file_bytes(src_dev, src_fs)?;
                    bytes.saturating_mul(2).saturating_add(16 * 1024 * 1024)
                }
                other => {
                    return Err(fstool::Error::InvalidArgument(format!(
                        "repack: unknown --fs-type {other:?}"
                    )));
                }
            },
            // For tar, "explicit size" doesn't really apply since the
            // archive grows to whatever fits. Without --shrink either
            // we still upper-bound the destination from the source.
            (None, false) => match lower.as_str() {
                // Tar output streams to a file; no pre-sized device, so
                // the destination size is unused.
                #[cfg(feature = "tar")]
                "tar" => 0,
                #[cfg(feature = "iso9660")]
                "iso" | "iso9660" => {
                    // ISO writer needs enough room for descriptors,
                    // path tables, dir records, and file data. Use a
                    // generous upper bound — the writer leaves the
                    // unused tail of the backing file alone.
                    let bytes = sum_source_file_bytes(src_dev, src_fs).unwrap_or(0);
                    bytes.saturating_add(32 * 1024 * 1024)
                }
                #[cfg(feature = "udf")]
                "udf" => {
                    let opts = fstool::fs::udf::FormatOpts::default();
                    let mut plan =
                        <fstool::fs::udf::Udf as fstool::fs::FilesystemFactory>::size_plan(&opts)
                            .expect("udf has a size plan");
                    fstool::analyze::plan_size_fs(src_fs, src_dev, plan.as_mut())?
                }
                #[cfg(feature = "grf")]
                "grf" => {
                    let bytes = sum_source_file_bytes(src_dev, src_fs).unwrap_or(0);
                    bytes.saturating_add(64 * 1024)
                }
                #[cfg(feature = "archive")]
                "zip" | "cpio" | "ar" => {
                    let bytes = sum_source_file_bytes(src_dev, src_fs).unwrap_or(0);
                    bytes.saturating_mul(2).saturating_add(16 * 1024 * 1024)
                }
                #[cfg(feature = "sevenz-write")]
                "7z" | "sevenz" => {
                    let bytes = sum_source_file_bytes(src_dev, src_fs).unwrap_or(0);
                    bytes.saturating_mul(2).saturating_add(16 * 1024 * 1024)
                }
                #[cfg(feature = "littlefs")]
                "littlefs" | "lfs" => {
                    // File data rounded up to whole blocks, plus room for
                    // metadata pairs and later edits.
                    let bytes = sum_source_file_bytes(src_dev, src_fs).unwrap_or(0);
                    bytes.saturating_mul(2).saturating_add(1024 * 1024)
                }
                _ => src_total,
            },
        };

        // Tar output is special: a tar archive is sequential, written to
        // a `Write` (optionally codec-wrapped) rather than a pre-sized
        // block device. This is the one stream-vs-non-stream branch.
        #[cfg(feature = "tar")]
        if lower == "tar" {
            let file = std::fs::File::create(dst)?;
            let buffered: Box<dyn std::io::Write> =
                Box::new(std::io::BufWriter::with_capacity(64 * 1024, file));
            let inner = match dst_tar_codec {
                Some(algo) => fstool::compression::make_writer(algo, buffered)?,
                None => buffered,
            };
            let mut sink = fstool::repack::TarStreamSink::new(inner);
            fstool::repack::walk_anyfs(src_fs, src_dev, &mut sink)?;
            sink.finish()?;
            let written = sink.bytes_written();
            match dst_tar_codec {
                Some(algo) => eprintln!(
                    "repacked {src} (fs: {source_kind} → tar.{}, {written} bytes plain)",
                    algo.name()
                ),
                None => eprintln!("repacked {src} (fs: {source_kind} → tar, {written} bytes)"),
            }
            return Ok(());
        }

        // Creating + formatting the destination (writing group
        // descriptors, bitmaps, inode tables, journal for ext; the FAT
        // tables for FAT32; …) runs before the first file streams, so
        // announce it — on a multi-GB image this is several seconds.
        fstool::repack::phase(&format!(
            "formatting {target_fs_str} destination ({}) …",
            human_size(dst_size)
        ));
        let mut dst_dev = fstool::block::create_image(dst, dst_size, create_opts)?;
        // `Some(len)` for archive writers (zip/cpio/ar) so we truncate
        // the over-provisioned file; `None` for fixed-size FS images.
        let archive_len: Option<u64> = match lower.as_str() {
            #[cfg(feature = "ext")]
            "ext2" | "ext3" | "ext4" => {
                let kind = match lower.as_str() {
                    "ext2" => fstool::fs::ext::FsKind::Ext2,
                    "ext3" => fstool::fs::ext::FsKind::Ext3,
                    _ => fstool::fs::ext::FsKind::Ext4,
                };
                let analysis = match analysis.take() {
                    Some(a) => a,
                    None => fstool::analyze::analyze_fs(src_fs, src_dev, block_size)?,
                };
                let mut opts = analysis.ext_format_opts(kind);
                // Sparse: the source reader emits zeros over holes and
                // the ext writer re-sparsifies all-zero blocks, so holes
                // round-trip.
                opts.sparse = true;
                let mut opts = ext_format_opts_with(&lower, opts, bag.clone())?;
                opts.prezeroed = create_opts.is_prezeroed(dst);
                let plan_size = opts.blocks_count as u64 * opts.block_size as u64;
                if dst_size > plan_size {
                    let max = u32::try_from(dst_size / opts.block_size as u64).unwrap_or(u32::MAX);
                    opts.blocks_count = (max / 8) * 8;
                    let by_density =
                        (opts.blocks_count as u64 * opts.block_size as u64 / 16_384) as u32;
                    opts.inodes_count = opts.inodes_count.max(by_density);
                }
                let mut dst_ext = fstool::fs::ext::Ext::format_with(dst_dev.as_mut(), &opts)?;
                {
                    let mut sink = fstool::repack::FsSink::new_ext(&mut dst_ext, dst_dev.as_mut());
                    fstool::repack::walk_anyfs(src_fs, src_dev, &mut sink)?;
                }
                dst_ext.flush(dst_dev.as_mut())?;
                None
            }
            #[cfg(feature = "fat")]
            "fat12" | "fat16" | "fat32" | "vfat" => {
                let total_sectors: u32 = (dst_size / 512).try_into().map_err(|_| {
                    fstool::Error::InvalidArgument(
                        "repack: FAT size doesn't fit in a u32 sector count".into(),
                    )
                })?;
                let mut opts = fstool::fs::fat::FatFormatOpts::default();
                opts.kind = fstool::fs::fat::parse_fat_kind(&lower)?;
                opts.total_sectors = total_sectors;
                opts.volume_id = 0;
                opts.volume_label = *b"REPACKED   ";
                let mut dst_fat = fstool::fs::fat::Fat32::format(dst_dev.as_mut(), &opts)?;
                {
                    let mut sink =
                        fstool::repack::FsSink::new(&mut dst_fat, dst_dev.as_mut()).lossy();
                    fstool::repack::walk_anyfs(src_fs, src_dev, &mut sink)?;
                }
                dst_fat.flush(dst_dev.as_mut())?;
                None
            }
            #[cfg(feature = "hfs-plus")]
            "hfsplus" | "hfs+" => repack_via_trait::<fstool::fs::hfs_plus::HfsPlus>(
                dst_dev.as_mut(),
                &fstool::fs::hfs_plus::FormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            #[cfg(feature = "ntfs")]
            "ntfs" => repack_via_trait::<fstool::fs::ntfs::Ntfs>(
                dst_dev.as_mut(),
                &fstool::fs::ntfs::format::FormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            #[cfg(feature = "f2fs")]
            "f2fs" => repack_via_trait::<fstool::fs::f2fs::F2fs>(
                dst_dev.as_mut(),
                &fstool::fs::f2fs::FormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            // littlefs has neither symlinks nor device nodes, so the sink
            // runs lossy: those entries are skipped instead of failing the
            // whole repack.
            #[cfg(feature = "littlefs")]
            "littlefs" | "lfs" => repack_via_trait::<fstool::fs::littlefs::LittleFs>(
                dst_dev.as_mut(),
                &fstool::fs::littlefs::LittleFsFormatOpts::default(),
                src_fs,
                src_dev,
                true,
            )?,
            #[cfg(feature = "squashfs")]
            "squashfs" => repack_via_trait::<fstool::fs::squashfs::Squashfs>(
                dst_dev.as_mut(),
                &fstool::fs::squashfs::FormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            #[cfg(feature = "cramfs")]
            "cramfs" => repack_via_trait::<fstool::fs::cramfs::Cramfs>(
                dst_dev.as_mut(),
                &fstool::fs::cramfs::FormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            #[cfg(feature = "xfs")]
            "xfs" => repack_via_trait::<fstool::fs::xfs::Xfs>(
                dst_dev.as_mut(),
                &fstool::fs::xfs::format::FormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            #[cfg(feature = "iso9660")]
            "iso" | "iso9660" => {
                let mut opts = fstool::fs::iso9660::FormatOpts::default();
                opts.volume_id = "FSTOOL".into();
                opts.application_id = "fstool".into();
                repack_via_trait::<fstool::fs::iso9660::Iso9660>(
                    dst_dev.as_mut(),
                    &opts,
                    src_fs,
                    src_dev,
                    false,
                )?
            }
            #[cfg(feature = "udf")]
            "udf" => {
                let mut opts = fstool::fs::udf::FormatOpts::default();
                opts.volume_id = "FSTOOL".into();
                opts.application_id = "fstool".into();
                repack_via_trait::<fstool::fs::udf::Udf>(
                    dst_dev.as_mut(),
                    &opts,
                    src_fs,
                    src_dev,
                    false,
                )?
            }
            #[cfg(feature = "grf")]
            "grf" => repack_via_trait::<fstool::fs::grf::Grf>(
                dst_dev.as_mut(),
                &fstool::fs::grf::FormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            #[cfg(feature = "archive")]
            "zip" => repack_via_trait::<fstool::fs::archive::zip::ZipFs>(
                dst_dev.as_mut(),
                &fstool::fs::archive::zip::ZipFormatOpts::default(),
                src_fs,
                src_dev,
                true,
            )?,
            #[cfg(feature = "sevenz-write")]
            "7z" | "sevenz" => {
                repack_via_trait::<fstool::fs::archive::sevenz_write::SevenZWriterFs>(
                    dst_dev.as_mut(),
                    &fstool::fs::archive::sevenz_write::SevenZWriteOpts::default(),
                    src_fs,
                    src_dev,
                    true,
                )?
            }
            #[cfg(feature = "archive")]
            "cpio" => repack_via_trait::<fstool::fs::archive::cpio::CpioFs>(
                dst_dev.as_mut(),
                &fstool::fs::archive::cpio::CpioFormatOpts::default(),
                src_fs,
                src_dev,
                false,
            )?,
            #[cfg(feature = "archive")]
            "ar" => repack_via_trait::<fstool::fs::archive::ar::ArFs>(
                dst_dev.as_mut(),
                &fstool::fs::archive::ar::ArFormatOpts::default(),
                src_fs,
                src_dev,
                true,
            )?,
            // `?` rather than `return`, so the match never diverges: a build may
            // compile every arm above out, and the code below must stay reachable.
            other => Err(fstool::Error::InvalidArgument(format!(
                "repack: unknown --fs-type {other:?}"
            )))?,
        };
        dst_dev.sync()?;
        let report_size = match archive_len {
            Some(len) => {
                drop(dst_dev);
                truncate_output_file(dst, len, create_opts)?;
                len
            }
            None => dst_size,
        };
        eprintln!("repacked {src} (fs: {source_kind} → {target_fs_str}, {report_size} bytes)");
        Ok(())
    })
}

/// Check the requested filesystem and container before building the output.
fn repack_check_options(
    fs_kind: &str,
    bag: &fstool::format_opts::OptionMap,
    dst: &std::path::Path,
    create_opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    // Tar streams go directly to the host file, bypassing create_image.
    if fs_kind == "tar" && create_opts.max_size.is_some() {
        return Err(fstool::Error::InvalidArgument(
            "repack: --max-size limits image capacity and cannot be used for streaming tar output"
                .into(),
        ));
    }
    if fs_kind == "tar"
        && (create_opts.encrypt.is_some()
            || create_opts.backing.is_some()
            || fstool::block::is_qcow2_path(dst)
            || fstool::block::is_sparse_image_path(dst))
    {
        return Err(fstool::Error::Unsupported(
            "repack: streaming tar output cannot use --encrypt, --backing or an image container"
                .into(),
        ));
    }
    if bag.is_empty() {
        return Ok(());
    }
    if !matches!(fs_kind, "ext2" | "ext3" | "ext4") {
        return Err(fstool::Error::InvalidArgument(format!(
            "repack: -O options apply to ext destinations only, not {fs_kind}"
        )));
    }
    Ok(())
}

/// Stream an ext destination without a sizing pass. All source types
/// share the same layout, capacity and journal rules as create.
#[cfg(feature = "ext")]
fn repack_growing_ext(
    fs_kind: &str,
    block_size: u32,
    bag: &fstool::format_opts::OptionMap,
    dst: &std::path::Path,
    size_arg: Option<&str>,
    create_opts: &fstool::block::CreateOpts,
    populate: impl FnOnce(&mut dyn fstool::repack::RepackSink) -> fstool::Result<()>,
) -> fstool::Result<bool> {
    if !bag.clone().take_bool("autogrow")?.unwrap_or(false) {
        return Ok(false);
    }
    let kind = match fs_kind {
        "ext2" => FsKind::Ext2,
        "ext3" => FsKind::Ext3,
        "ext4" => FsKind::Ext4,
        _ => return Ok(false),
    };
    let mut base = fstool::fs::ext::BuildPlan::new(block_size, kind).to_format_opts();
    base.sparse = true;
    let opts = ext_format_opts_with(fs_kind, base, bag.clone())?;
    let size = size_arg.map(fstool::spec::parse_size).transpose()?;
    let done = write_ext_autogrow(
        "repack",
        dst,
        size,
        opts,
        fstool::block::file::is_block_device(dst),
        create_opts,
        |dev, ext| populate(&mut fstool::repack::FsSink::new_ext(ext, dev)),
    )?;
    eprintln!("repacked {fs_kind}, {} bytes, grows on demand", done.bytes);
    Ok(true)
}

/// Generic repack pipeline driven by [`fstool::fs::FilesystemFactory`].
/// Formats `F` onto `dst_dev`, then walks the already-open source
/// (`src_fs` + `src_dev`) into it through the unified [`fstool::repack`]
/// sink. `lossy` drops entries the destination can't represent
/// (symlinks/devices/xattrs) rather than erroring. The destination is
/// flushed before returning; the `Option<u64>` is the exact archive
/// length for stream-style writers (zip/cpio/ar), `None` for sized
/// filesystem images.
#[cfg(any(
    feature = "hfs-plus",
    feature = "ntfs",
    feature = "f2fs",
    feature = "littlefs",
    feature = "cramfs",
    feature = "squashfs",
    feature = "xfs",
    feature = "iso9660",
    feature = "udf",
    feature = "grf",
    feature = "archive"
))]
fn repack_via_trait<F: fstool::fs::FilesystemFactory>(
    dst_dev: &mut dyn fstool::block::BlockDevice,
    opts: &F::FormatOpts,
    src_fs: &mut fstool::inspect::AnyFs,
    src_dev: &mut dyn fstool::block::BlockDevice,
    lossy: bool,
) -> fstool::Result<Option<u64>> {
    let mut dst = F::format(dst_dev, opts)?;
    {
        let mut sink = fstool::repack::FsSink::new(&mut dst, dst_dev);
        if lossy {
            sink = sink.lossy();
        }
        fstool::repack::walk_anyfs(src_fs, src_dev, &mut sink)?;
    }
    dst.flush(dst_dev)?;
    Ok(fstool::fs::Filesystem::image_len(&dst))
}

/// Streaming counterpart of [`repack_via_trait`]: format `dst_dev` and
/// populate it by walking the compressed tar at `tar_path` forward
/// (decoded on the fly via [`fstool::repack::open_tar_stream`]) — no
/// tempfile, no random access.
#[cfg(all(
    feature = "tar",
    any(
        feature = "hfs-plus",
        feature = "ntfs",
        feature = "f2fs",
        feature = "littlefs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "xfs",
        feature = "iso9660",
        feature = "udf",
        feature = "grf",
        feature = "archive"
    )
))]
fn repack_stream_via_trait<F: fstool::fs::FilesystemFactory>(
    dst_dev: &mut dyn fstool::block::BlockDevice,
    opts: &F::FormatOpts,
    tar_path: &std::path::Path,
    codec: Option<fstool::compression::Algo>,
    lossy: bool,
) -> fstool::Result<Option<u64>> {
    let mut dst = F::format(dst_dev, opts)?;
    {
        let mut sink = fstool::repack::FsSink::new(&mut dst, dst_dev);
        if lossy {
            sink = sink.lossy();
        }
        let reader = fstool::repack::open_tar_stream(tar_path, codec)?;
        let mut stream = fstool::fs::tar::stream::TarArchiveStream::new(reader);
        fstool::repack::walk_stream(&mut stream, &mut sink)?;
    }
    dst.flush(dst_dev)?;
    Ok(fstool::fs::Filesystem::image_len(&dst))
}

/// Repack a compressed-tar source into a freshly-formatted block-device
/// filesystem **without decompressing to a tempfile**. The archive is
/// decoded on the fly; sizing (for ext, `--shrink`, or a defaulted
/// size) runs a first streaming pass into a counting sink, then the
/// write pass re-opens the source and decodes from byte 0 again. Only
/// reached for the block-FS targets gated by the caller.
/// Re-mux a compressed-tar source into a tar destination by streaming:
/// decode the source archive on the fly and re-emit each entry through the
/// tar stream sink, optionally re-compressing the output. No tempfile and
/// no random access — a tar is only ever walked forward.
#[cfg(feature = "tar")]
fn repack_tar_stream_to_tar(
    tar_path: &std::path::Path,
    src_codec: Option<fstool::compression::Algo>,
    dst: &std::path::Path,
    dst_tar_codec: Option<fstool::compression::Algo>,
) -> fstool::Result<()> {
    use fstool::repack::RepackSink;
    let file = std::fs::File::create(dst)?;
    let buffered: Box<dyn std::io::Write> =
        Box::new(std::io::BufWriter::with_capacity(64 * 1024, file));
    let inner = match dst_tar_codec {
        Some(algo) => fstool::compression::make_writer(algo, buffered)?,
        None => buffered,
    };
    let mut sink = fstool::repack::TarStreamSink::new(inner);
    let reader = fstool::repack::open_tar_stream(tar_path, src_codec)?;
    let mut stream = fstool::fs::tar::stream::TarArchiveStream::new(reader);
    fstool::repack::walk_stream(&mut stream, &mut sink)?;
    sink.finish()?;
    let written = sink.bytes_written();
    match dst_tar_codec {
        Some(algo) => eprintln!(
            "repacked {} (fs: tar → tar.{}, {written} bytes plain)",
            tar_path.display(),
            algo.name()
        ),
        None => eprintln!(
            "repacked {} (fs: tar → tar, {written} bytes)",
            tar_path.display(),
        ),
    }
    Ok(())
}

/// Drive a multi-source repack from an in-memory [`fstool::merge::MergeModel`]
/// straight into the destination — no flatten-to-tempfile step. The model
/// is built once and reused for both sizing and the walk; tar layers are
/// read forward (in the order entries appear), host layers are random-access.
#[allow(clippy::too_many_arguments)]
fn repack_layered_to_dst(
    layers: Vec<fstool::repack::Source>,
    dst: &std::path::Path,
    size_arg: Option<&str>,
    shrink: bool,
    fs_type_override: Option<&str>,
    block_size: u32,
    bag: &fstool::format_opts::OptionMap,
    create_opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    use fstool::merge::MergeModel;
    #[cfg(any(feature = "ext", feature = "fat"))]
    use fstool::repack::FsSink;
    #[cfg(feature = "tar")]
    use fstool::repack::{RepackSink, TarStreamSink};
    let _ = shrink; // sizing always derives from the model when no explicit size

    // Resolve destination fs-type. With a layered source there's no source
    // "kind" to preserve — default to ext4 unless the dst extension says
    // tar.
    let dst_tar_codec = tar_output_codec(dst);
    let target_fs = fs_type_override
        .map(|s| s.to_string())
        .or_else(|| {
            dst.extension()
                .and_then(|s| s.to_str())
                .filter(|e| e.eq_ignore_ascii_case("tar"))
                .map(|_| "tar".to_string())
        })
        .or_else(|| dst_tar_codec.map(|_| "tar".to_string()))
        .or_else(|| sevenz_output_type(dst))
        .unwrap_or_else(|| "ext4".to_string());
    let lower = target_fs.to_ascii_lowercase();
    require_fs_feature("repack", &lower)?;
    // Refuse what the destination cannot be before reading any layer, so
    // the refusal does not depend on whether the layers would merge.
    repack_check_options(&lower, bag, dst, create_opts)?;

    // Pass 1 — build the metadata-only model. No file body is read here.
    let model = MergeModel::build(&layers)?;
    #[cfg(feature = "ext")]
    if repack_growing_ext(
        &lower,
        block_size,
        bag,
        dst,
        size_arg,
        create_opts,
        |sink| model.walk_into_sink(&layers, sink),
    )? {
        return Ok(());
    }
    let analysis = model.analysis(block_size);

    let explicit = match size_arg {
        Some(s) => Some(fstool::spec::parse_size(s)?),
        None => None,
    };
    let dst_size = if let Some(sz) = explicit {
        sz
    } else if lower == "tar" {
        0
    } else if let Some(sz) = analysis.recommended_size(&lower) {
        sz
    } else {
        // Over-provision: archive writers truncate via `image_len()` after
        // flush; block FSes fill the device.
        analysis
            .total_file_bytes
            .saturating_mul(2)
            .saturating_add(64 * 1024 * 1024)
    };

    // tar output is sequential — write straight through a `TarStreamSink`,
    // optionally codec-wrapped. No backing device.
    #[cfg(feature = "tar")]
    if lower == "tar" {
        let file = std::fs::File::create(dst)?;
        let buffered: Box<dyn std::io::Write> =
            Box::new(std::io::BufWriter::with_capacity(64 * 1024, file));
        let inner = match dst_tar_codec {
            Some(algo) => fstool::compression::make_writer(algo, buffered)?,
            None => buffered,
        };
        let mut sink = TarStreamSink::new(inner);
        model.walk_into_sink(&layers, &mut sink)?;
        sink.finish()?;
        let written = sink.bytes_written();
        match dst_tar_codec {
            Some(algo) => eprintln!(
                "repacked layered (fs: layered → tar.{}, {written} bytes plain)",
                algo.name()
            ),
            None => eprintln!("repacked layered (fs: layered → tar, {written} bytes)"),
        }
        return Ok(());
    }

    fstool::repack::phase(&format!(
        "formatting {target_fs} destination ({}) …",
        human_size(dst_size)
    ));
    // Totals from the merge model power the copy-phase progress bar.
    let total_entries = analysis.files + analysis.dirs + analysis.symlinks + analysis.devices;
    fstool::repack::set_total(total_entries, analysis.total_file_bytes);
    let mut dst_dev = fstool::block::create_image(dst, dst_size, create_opts)?;

    let archive_len: Option<u64> = match lower.as_str() {
        #[cfg(feature = "ext")]
        "ext2" | "ext3" | "ext4" => {
            use fstool::fs::ext::{Ext, FsKind};
            let kind = match lower.as_str() {
                "ext2" => FsKind::Ext2,
                "ext3" => FsKind::Ext3,
                _ => FsKind::Ext4,
            };
            let mut opts = analysis.ext_format_opts(kind);
            opts.sparse = true;
            let mut opts = ext_format_opts_with(&lower, opts, bag.clone())?;
            opts.prezeroed = create_opts.is_prezeroed(dst);
            let plan_size = opts.blocks_count as u64 * opts.block_size as u64;
            if dst_size > plan_size {
                let max = u32::try_from(dst_size / opts.block_size as u64).unwrap_or(u32::MAX);
                opts.blocks_count = (max / 8) * 8;
                let by_density =
                    (opts.blocks_count as u64 * opts.block_size as u64 / 16_384) as u32;
                opts.inodes_count = opts.inodes_count.max(by_density);
            }
            let mut dst = Ext::format_with(dst_dev.as_mut(), &opts)?;
            {
                let mut sink = FsSink::new_ext(&mut dst, dst_dev.as_mut());
                model.walk_into_sink(&layers, &mut sink)?;
            }
            dst.flush(dst_dev.as_mut())?;
            None
        }
        #[cfg(feature = "fat")]
        "fat12" | "fat16" | "fat32" | "vfat" => {
            let total_sectors: u32 = (dst_size / 512).try_into().map_err(|_| {
                fstool::Error::InvalidArgument(
                    "repack: FAT size doesn't fit in a u32 sector count".into(),
                )
            })?;
            let mut opts = fstool::fs::fat::FatFormatOpts::default();
            opts.kind = fstool::fs::fat::parse_fat_kind(&lower)?;
            opts.total_sectors = total_sectors;
            opts.volume_id = 0;
            opts.volume_label = *b"REPACKED   ";
            let mut dst = fstool::fs::fat::Fat32::format(dst_dev.as_mut(), &opts)?;
            {
                let mut sink = FsSink::new(&mut dst, dst_dev.as_mut()).lossy();
                model.walk_into_sink(&layers, &mut sink)?;
            }
            dst.flush(dst_dev.as_mut())?;
            None
        }
        #[cfg(feature = "xfs")]
        "xfs" => repack_layered_via_trait::<fstool::fs::xfs::Xfs>(
            dst_dev.as_mut(),
            &fstool::fs::xfs::format::FormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        #[cfg(feature = "hfs-plus")]
        "hfsplus" | "hfs+" => repack_layered_via_trait::<fstool::fs::hfs_plus::HfsPlus>(
            dst_dev.as_mut(),
            &fstool::fs::hfs_plus::FormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        #[cfg(feature = "ntfs")]
        "ntfs" => repack_layered_via_trait::<fstool::fs::ntfs::Ntfs>(
            dst_dev.as_mut(),
            &fstool::fs::ntfs::format::FormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        #[cfg(feature = "f2fs")]
        "f2fs" => repack_layered_via_trait::<fstool::fs::f2fs::F2fs>(
            dst_dev.as_mut(),
            &fstool::fs::f2fs::FormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        #[cfg(feature = "squashfs")]
        "squashfs" => repack_layered_via_trait::<fstool::fs::squashfs::Squashfs>(
            dst_dev.as_mut(),
            &fstool::fs::squashfs::FormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        #[cfg(feature = "cramfs")]
        "cramfs" => repack_layered_via_trait::<fstool::fs::cramfs::Cramfs>(
            dst_dev.as_mut(),
            &fstool::fs::cramfs::FormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        #[cfg(feature = "littlefs")]
        "littlefs" | "lfs" => repack_layered_via_trait::<fstool::fs::littlefs::LittleFs>(
            dst_dev.as_mut(),
            &fstool::fs::littlefs::LittleFsFormatOpts::default(),
            &model,
            &layers,
            true,
        )?,
        #[cfg(feature = "iso9660")]
        "iso" | "iso9660" => {
            let mut opts = fstool::fs::iso9660::FormatOpts::default();
            opts.volume_id = "FSTOOL".into();
            opts.application_id = "fstool".into();
            repack_layered_via_trait::<fstool::fs::iso9660::Iso9660>(
                dst_dev.as_mut(),
                &opts,
                &model,
                &layers,
                false,
            )?
        }
        #[cfg(feature = "udf")]
        "udf" => {
            let mut opts = fstool::fs::udf::FormatOpts::default();
            opts.volume_id = "FSTOOL".into();
            opts.application_id = "fstool".into();
            repack_layered_via_trait::<fstool::fs::udf::Udf>(
                dst_dev.as_mut(),
                &opts,
                &model,
                &layers,
                false,
            )?
        }
        #[cfg(feature = "grf")]
        "grf" => repack_layered_via_trait::<fstool::fs::grf::Grf>(
            dst_dev.as_mut(),
            &fstool::fs::grf::FormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        #[cfg(feature = "archive")]
        "zip" => repack_layered_via_trait::<fstool::fs::archive::zip::ZipFs>(
            dst_dev.as_mut(),
            &fstool::fs::archive::zip::ZipFormatOpts::default(),
            &model,
            &layers,
            true,
        )?,
        #[cfg(feature = "sevenz-write")]
        "7z" | "sevenz" => {
            repack_layered_via_trait::<fstool::fs::archive::sevenz_write::SevenZWriterFs>(
                dst_dev.as_mut(),
                &fstool::fs::archive::sevenz_write::SevenZWriteOpts::default(),
                &model,
                &layers,
                true,
            )?
        }
        #[cfg(feature = "archive")]
        "cpio" => repack_layered_via_trait::<fstool::fs::archive::cpio::CpioFs>(
            dst_dev.as_mut(),
            &fstool::fs::archive::cpio::CpioFormatOpts::default(),
            &model,
            &layers,
            false,
        )?,
        // `?` rather than `return`, so the match never diverges: a build may
        // compile every arm above out, and the code below must stay reachable.
        other => Err(fstool::Error::InvalidArgument(format!(
            "repack: unknown --fs-type {other:?}"
        )))?,
    };
    dst_dev.sync()?;
    let report_size = match archive_len {
        Some(len) => {
            drop(dst_dev);
            truncate_output_file(dst, len, create_opts)?;
            len
        }
        None => {
            drop(dst_dev);
            dst_size
        }
    };
    eprintln!("repacked layered (fs: layered → {lower}, {report_size} bytes)");
    Ok(())
}

/// Generic trait-based variant of [`repack_layered_to_dst`]'s dispatch
/// arms: format `F` on `dst_dev`, walk the in-memory model into an
/// `FsSink`, flush. The model is built once by the caller and reused so
/// the per-layer tar index is scanned exactly once.
#[cfg(any(
    feature = "hfs-plus",
    feature = "ntfs",
    feature = "f2fs",
    feature = "littlefs",
    feature = "cramfs",
    feature = "squashfs",
    feature = "xfs",
    feature = "iso9660",
    feature = "udf",
    feature = "grf",
    feature = "archive"
))]
fn repack_layered_via_trait<F: fstool::fs::FilesystemFactory>(
    dst_dev: &mut dyn fstool::block::BlockDevice,
    opts: &F::FormatOpts,
    model: &fstool::merge::MergeModel,
    layers: &[fstool::repack::Source],
    lossy: bool,
) -> fstool::Result<Option<u64>> {
    let mut dst = F::format(dst_dev, opts)?;
    {
        let mut sink = fstool::repack::FsSink::new(&mut dst, dst_dev);
        if lossy {
            sink = sink.lossy();
        }
        model.walk_into_sink(layers, &mut sink)?;
    }
    dst.flush(dst_dev)?;
    Ok(fstool::fs::Filesystem::image_len(&dst))
}

#[cfg(feature = "tar")]
#[allow(clippy::too_many_arguments)]
fn repack_tar_stream_to_fs(
    tar_path: &std::path::Path,
    codec: Option<fstool::compression::Algo>,
    dst: &std::path::Path,
    lower: &str,
    size_arg: Option<&str>,
    shrink: bool,
    block_size: u32,
    bag: &fstool::format_opts::OptionMap,
    create_opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    #[cfg(feature = "ext")]
    use fstool::fs::ext::{Ext, FsKind};
    let _ = shrink; // sizing always uses a pass when no explicit size
    repack_check_options(lower, bag, dst, create_opts)?;
    #[cfg(feature = "ext")]
    if repack_growing_ext(lower, block_size, bag, dst, size_arg, create_opts, |sink| {
        let reader = fstool::repack::open_tar_stream(tar_path, codec)?;
        let mut stream = fstool::fs::tar::stream::TarArchiveStream::new(reader);
        fstool::repack::walk_stream(&mut stream, sink)
    })? {
        return Ok(());
    }

    let explicit = match size_arg {
        Some(s) => Some(fstool::spec::parse_size(s)?),
        None => None,
    };

    // One streaming content scan yields everything sizing needs: the ext
    // FormatOpts (inode count, group layout) and the file-byte total for
    // the FAT/other heuristics. (Replaces the former PlanSink/ByteSumSink
    // passes with a single `analyze` pass.)
    let analysis = fstool::analyze::analyze_source(
        &fstool::repack::Source::TarArchive {
            path: tar_path.to_path_buf(),
            codec,
        },
        block_size,
    )?;

    // ext needs full FormatOpts regardless of whether the size is explicit.
    #[cfg(feature = "ext")]
    let mut ext_opts = match lower {
        "ext2" | "ext3" | "ext4" => {
            let kind = match lower {
                "ext2" => FsKind::Ext2,
                "ext3" => FsKind::Ext3,
                _ => FsKind::Ext4,
            };
            let mut opts = analysis.ext_format_opts(kind);
            opts.sparse = true;
            let mut opts = ext_format_opts_with(lower, opts, bag.clone())?;
            opts.prezeroed = create_opts.is_prezeroed(dst);
            Some(opts)
        }
        _ => None,
    };

    // Destination size: explicit wins; ext derives from its plan; fat32
    // uses the analyze recommendation; the remaining self-sizing block
    // FSes (xfs/hfs+/ntfs/f2fs) get a generous upper bound.
    #[cfg(feature = "ext")]
    let plan_size = ext_opts
        .as_ref()
        .map(|opts| opts.blocks_count as u64 * opts.block_size as u64);
    #[cfg(not(feature = "ext"))]
    let plan_size: Option<u64> = None;
    let dst_size = if let Some(sz) = explicit {
        sz
    } else if let Some(sz) = plan_size {
        sz
    } else if let Some(sz) = analysis.recommended_size(lower) {
        sz
    } else {
        analysis
            .total_file_bytes
            .saturating_mul(2)
            .saturating_add(64 * 1024 * 1024)
    };

    // Grow the ext plan's image to an explicitly-requested larger size
    // (mirrors the random-access path's adjustment).
    #[cfg(feature = "ext")]
    if let Some(opts) = ext_opts.as_mut() {
        let plan_size = opts.blocks_count as u64 * opts.block_size as u64;
        if dst_size > plan_size {
            let max = u32::try_from(dst_size / opts.block_size as u64).unwrap_or(u32::MAX);
            opts.blocks_count = (max / 8) * 8;
            let by_density = (opts.blocks_count as u64 * opts.block_size as u64 / 16_384) as u32;
            opts.inodes_count = opts.inodes_count.max(by_density);
        }
    }

    fstool::repack::phase(&format!(
        "formatting {lower} destination ({}) …",
        human_size(dst_size)
    ));
    // Hand the totals from the analyze pass to the progress sink so the
    // copy phase renders a bar instead of a filename ticker.
    let total_entries = analysis.files + analysis.dirs + analysis.symlinks + analysis.devices;
    fstool::repack::set_total(total_entries, analysis.total_file_bytes);
    let mut dst_dev = fstool::block::create_image(dst, dst_size, create_opts)?;

    // `Some(len)` for the deferred archive formats (squashfs/iso/grf) so
    // the over-provisioned backing file is truncated to its real length;
    // `None` for the fixed-size block filesystems.
    let archive_len: Option<u64> = match lower {
        #[cfg(feature = "ext")]
        "ext2" | "ext3" | "ext4" => {
            let opts = ext_opts.expect("ext opts computed above");
            let mut dst_ext = Ext::format_with(dst_dev.as_mut(), &opts)?;
            {
                let mut sink = fstool::repack::FsSink::new_ext(&mut dst_ext, dst_dev.as_mut());
                let reader = fstool::repack::open_tar_stream(tar_path, codec)?;
                let mut stream = fstool::fs::tar::stream::TarArchiveStream::new(reader);
                fstool::repack::walk_stream(&mut stream, &mut sink)?;
            }
            dst_ext.flush(dst_dev.as_mut())?;
            None
        }
        #[cfg(feature = "fat")]
        "fat12" | "fat16" | "fat32" | "vfat" => {
            let total_sectors: u32 = (dst_size / 512).try_into().map_err(|_| {
                fstool::Error::InvalidArgument(
                    "repack: FAT size doesn't fit in a u32 sector count".into(),
                )
            })?;
            let mut opts = fstool::fs::fat::FatFormatOpts::default();
            opts.kind = fstool::fs::fat::parse_fat_kind(lower)?;
            opts.total_sectors = total_sectors;
            opts.volume_id = 0;
            opts.volume_label = *b"REPACKED   ";
            let mut dst_fat = fstool::fs::fat::Fat32::format(dst_dev.as_mut(), &opts)?;
            {
                let mut sink = fstool::repack::FsSink::new(&mut dst_fat, dst_dev.as_mut()).lossy();
                let reader = fstool::repack::open_tar_stream(tar_path, codec)?;
                let mut stream = fstool::fs::tar::stream::TarArchiveStream::new(reader);
                fstool::repack::walk_stream(&mut stream, &mut sink)?;
            }
            dst_fat.flush(dst_dev.as_mut())?;
            None
        }
        #[cfg(feature = "xfs")]
        "xfs" => repack_stream_via_trait::<fstool::fs::xfs::Xfs>(
            dst_dev.as_mut(),
            &fstool::fs::xfs::format::FormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        #[cfg(feature = "hfs-plus")]
        "hfsplus" | "hfs+" => repack_stream_via_trait::<fstool::fs::hfs_plus::HfsPlus>(
            dst_dev.as_mut(),
            &fstool::fs::hfs_plus::FormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        #[cfg(feature = "ntfs")]
        "ntfs" => repack_stream_via_trait::<fstool::fs::ntfs::Ntfs>(
            dst_dev.as_mut(),
            &fstool::fs::ntfs::format::FormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        #[cfg(feature = "f2fs")]
        "f2fs" => repack_stream_via_trait::<fstool::fs::f2fs::F2fs>(
            dst_dev.as_mut(),
            &fstool::fs::f2fs::FormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        // Lossy: littlefs stores neither symlinks nor device nodes.
        #[cfg(feature = "littlefs")]
        "littlefs" | "lfs" => repack_stream_via_trait::<fstool::fs::littlefs::LittleFs>(
            dst_dev.as_mut(),
            &fstool::fs::littlefs::LittleFsFormatOpts::default(),
            tar_path,
            codec,
            true,
        )?,
        #[cfg(feature = "squashfs")]
        "squashfs" => repack_stream_via_trait::<fstool::fs::squashfs::Squashfs>(
            dst_dev.as_mut(),
            &fstool::fs::squashfs::FormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        #[cfg(feature = "cramfs")]
        "cramfs" => repack_stream_via_trait::<fstool::fs::cramfs::Cramfs>(
            dst_dev.as_mut(),
            &fstool::fs::cramfs::FormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        #[cfg(feature = "iso9660")]
        "iso" | "iso9660" => {
            let mut opts = fstool::fs::iso9660::FormatOpts::default();
            opts.volume_id = "FSTOOL".into();
            opts.application_id = "fstool".into();
            repack_stream_via_trait::<fstool::fs::iso9660::Iso9660>(
                dst_dev.as_mut(),
                &opts,
                tar_path,
                codec,
                false,
            )?
        }
        #[cfg(feature = "udf")]
        "udf" => {
            let mut opts = fstool::fs::udf::FormatOpts::default();
            opts.volume_id = "FSTOOL".into();
            opts.application_id = "fstool".into();
            repack_stream_via_trait::<fstool::fs::udf::Udf>(
                dst_dev.as_mut(),
                &opts,
                tar_path,
                codec,
                false,
            )?
        }
        #[cfg(feature = "grf")]
        "grf" => repack_stream_via_trait::<fstool::fs::grf::Grf>(
            dst_dev.as_mut(),
            &fstool::fs::grf::FormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        #[cfg(feature = "archive")]
        "zip" => repack_stream_via_trait::<fstool::fs::archive::zip::ZipFs>(
            dst_dev.as_mut(),
            &fstool::fs::archive::zip::ZipFormatOpts::default(),
            tar_path,
            codec,
            true,
        )?,
        #[cfg(feature = "sevenz-write")]
        "7z" | "sevenz" => {
            repack_stream_via_trait::<fstool::fs::archive::sevenz_write::SevenZWriterFs>(
                dst_dev.as_mut(),
                &fstool::fs::archive::sevenz_write::SevenZWriteOpts::default(),
                tar_path,
                codec,
                true,
            )?
        }
        #[cfg(feature = "archive")]
        "cpio" => repack_stream_via_trait::<fstool::fs::archive::cpio::CpioFs>(
            dst_dev.as_mut(),
            &fstool::fs::archive::cpio::CpioFormatOpts::default(),
            tar_path,
            codec,
            false,
        )?,
        // Guarded by `is_stream_repack_target`, so never taken; an error
        // rather than `unreachable!` keeps the match from diverging in a
        // build that compiles every arm above out.
        other => Err(fstool::Error::InvalidArgument(format!(
            "repack: {other:?} is not a streaming destination"
        )))?,
    };
    dst_dev.sync()?;
    let report_size = match archive_len {
        Some(len) => {
            drop(dst_dev);
            truncate_output_file(dst, len, create_opts)?;
            len
        }
        None => {
            drop(dst_dev);
            dst_size
        }
    };

    eprintln!(
        "repacked {} (fs: tar → {lower}, {report_size} bytes)",
        tar_path.display(),
    );
    Ok(())
}

/// The destinations `repack_tar_stream_to_fs` can format while walking a
/// tar source forward — every block filesystem and archive whose writer
/// streams each file as it arrives. Only the backends in this build count.
#[cfg(feature = "tar")]
fn is_stream_repack_target(fs: &str) -> bool {
    match fs {
        #[cfg(feature = "ext")]
        "ext2" | "ext3" | "ext4" => true,
        #[cfg(feature = "fat")]
        "fat12" | "fat16" | "fat32" | "vfat" => true,
        #[cfg(feature = "xfs")]
        "xfs" => true,
        #[cfg(feature = "hfs-plus")]
        "hfsplus" | "hfs+" => true,
        #[cfg(feature = "ntfs")]
        "ntfs" => true,
        #[cfg(feature = "f2fs")]
        "f2fs" => true,
        #[cfg(feature = "squashfs")]
        "squashfs" => true,
        #[cfg(feature = "cramfs")]
        "cramfs" => true,
        #[cfg(feature = "iso9660")]
        "iso" | "iso9660" => true,
        #[cfg(feature = "udf")]
        "udf" => true,
        #[cfg(feature = "grf")]
        "grf" => true,
        #[cfg(feature = "archive")]
        "zip" | "cpio" => true,
        #[cfg(feature = "sevenz-write")]
        "7z" | "sevenz" => true,
        _ => false,
    }
}

/// `Some("7z")` when `dst` ends in `.7z` and this build has the 7z
/// writer: repack then defaults to a 7z archive, as `.tar` defaults to tar.
fn sevenz_output_type(dst: &std::path::Path) -> Option<String> {
    let is_7z = dst
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("7z"));
    (cfg!(feature = "sevenz-write") && is_7z).then(|| "7z".to_string())
}

/// Repack-source error for the four read-only FSes (xfs/exfat/hfs+/apfs)
/// — they're inspectable via ls/cat/info but not yet wired into the
/// FS-to-FS copy walkers.
/// If `path` looks like a compressed tar (`.tar.gz`, `.tar.zst`,
/// `.tar.xz`, `.tar.bz2`, `.tgz`, `.txz`, `.tbz2`, `.tar.lz4`, `.tar.lzma`,
/// `.tar.lzo`),
/// return the codec to use; otherwise `None`. Used by repack to pick a
/// streaming compressor for the output file.
fn tar_output_codec(path: &std::path::Path) -> Option<fstool::compression::Algo> {
    let s = path.to_string_lossy().to_ascii_lowercase();
    if s.ends_with(".tgz") {
        return Some(fstool::compression::Algo::Gzip);
    }
    if s.ends_with(".txz") {
        return Some(fstool::compression::Algo::Xz);
    }
    if s.ends_with(".tbz2") || s.ends_with(".tbz") {
        return Some(fstool::compression::Algo::Bzip2);
    }
    if !s.contains(".tar.") {
        // Bare `.gz` / `.zst` etc. without a `.tar.` prefix isn't tar.
        return None;
    }
    fstool::compression::Algo::from_extension(path)
}

/// `Some(algo)` when `path` points at a compressed tar archive that
/// should be stream-walked rather than decompressed-to-tempfile.
/// `None` for plain `.tar` (the regular BlockDevice path handles it
/// fine) and for non-tar files.
fn tar_input_codec(path: &str) -> Option<fstool::compression::Algo> {
    // Strip a `:N` partition selector — tar archives don't have
    // partitions, but the parsing helper allows the form. Only a purely
    // numeric tail counts, so a `:` inside the path (a drive letter, an
    // ISO-8601 timestamp in a directory name) keeps its extension.
    tar_output_codec(std::path::Path::new(safety::strip_partition_selector(path)))
}

/// Open `src` as a freshly-decoded `Read` positioned at the
/// decompressed stream's byte 0. Boxed so it composes with the
/// existing helpers; callers feed this to [`TarStreamIndex::open_body`]
/// to seek to a specific entry's body offset.
#[cfg(feature = "tar")]
fn open_decoded_stream(
    src: &str,
    algo: fstool::compression::Algo,
) -> fstool::Result<Box<dyn std::io::Read>> {
    let p = std::path::Path::new(safety::strip_partition_selector(src));
    let file = std::fs::File::open(p)?;
    let buffered: Box<dyn std::io::Read> =
        Box::new(std::io::BufReader::with_capacity(64 * 1024, file));
    fstool::compression::make_reader(algo, buffered)
}

/// Open a (possibly codec-wrapped) tar archive as a streaming reader.
#[cfg(feature = "tar")]
fn open_tar_stream_reader(
    path: &str,
    algo: Option<fstool::compression::Algo>,
) -> fstool::Result<fstool::fs::tar::TarStreamReader<Box<dyn std::io::Read>>> {
    let p = std::path::Path::new(safety::strip_partition_selector(path));
    let file = std::fs::File::open(p)?;
    let buffered: Box<dyn std::io::Read> =
        Box::new(std::io::BufReader::with_capacity(64 * 1024, file));
    let inner: Box<dyn std::io::Read> = match algo {
        Some(a) => fstool::compression::make_reader(a, buffered)?,
        None => buffered,
    };
    Ok(fstool::fs::tar::TarStreamReader::new(inner))
}

/// Normalise an absolute tar path: starts with '/', no trailing '/'
/// (root is '/'). Matches `Tar::normalise_path`'s output.
#[cfg(feature = "tar")]
fn normalise_tar_path(p: &str) -> String {
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".into();
    }
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

#[cfg(feature = "tar")]
fn parent_of_tar_path(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => p[..i].to_string(),
        None => "/".to_string(),
    }
}

#[cfg(feature = "tar")]
fn leaf_of_tar_path(p: &str) -> &str {
    match p.rfind('/') {
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// `ls` for a `.tar.<algo>` (or `.tar`): builds a [`TarStreamIndex`]
/// once, then prints the entries that live directly under `path`.
/// The index is the same one used by `cat`/`info`/`repack`, so the
/// one-pass-decompression cost is amortised whenever a single CLI
/// invocation needs multiple lookups.
#[cfg(feature = "tar")]
fn ls_tar_stream(
    image: &str,
    path: &str,
    algo: Option<fstool::compression::Algo>,
    recursive: bool,
) -> fstool::Result<()> {
    let index = open_tar_stream_index(image, algo)?;
    let want = normalise_tar_path(path);
    let mut out = std::io::stdout().lock();
    if recursive {
        ls_tar_recursive(&index, &want, &mut out)?;
    } else {
        let children = tar_children(&index, &want);
        if children.is_empty() && want != "/" {
            tar_require_dir(&index, &want)?;
        }
        for e in &children {
            let _ = writeln!(
                out,
                "{}\t{:?}\t{}",
                e.inode,
                e.kind,
                safety::sanitize_name(&e.name)
            );
        }
    }
    Ok(())
}

/// The entries living directly under `want` in a tar stream index, deduped by
/// leaf name (the tar may carry both an explicit dir entry and its members).
#[cfg(feature = "tar")]
fn tar_children(index: &fstool::fs::tar::TarStreamIndex, want: &str) -> Vec<fstool::fs::DirEntry> {
    use fstool::fs::tar::EntryKind as TarKind;
    let mut children: Vec<fstool::fs::DirEntry> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (idx, ix) in index.entries().iter().enumerate() {
        let p = &ix.entry.path;
        if parent_of_tar_path(p) != want {
            continue;
        }
        let leaf = leaf_of_tar_path(p);
        if !seen.insert(leaf.to_string()) {
            continue;
        }
        let dirent_kind = match ix.entry.kind {
            TarKind::Dir => fstool::fs::EntryKind::Dir,
            TarKind::Regular | TarKind::HardLink => fstool::fs::EntryKind::Regular,
            TarKind::Symlink => fstool::fs::EntryKind::Symlink,
            TarKind::CharDev => fstool::fs::EntryKind::Char,
            TarKind::BlockDev => fstool::fs::EntryKind::Block,
            TarKind::Fifo => fstool::fs::EntryKind::Fifo,
        };
        let size = if matches!(dirent_kind, fstool::fs::EntryKind::Regular) {
            ix.entry.size
        } else {
            0
        };
        children.push(fstool::fs::DirEntry {
            name: leaf.to_string(),
            inode: idx as u32 + 1,
            kind: dirent_kind,
            size,
        });
    }
    children
}

/// Error unless `want` exists as a directory (or has descendants) in the index.
#[cfg(feature = "tar")]
fn tar_require_dir(index: &fstool::fs::tar::TarStreamIndex, want: &str) -> fstool::Result<()> {
    let exists_as_dir = index.entries().iter().any(|ix| ix.entry.path == want);
    let has_descendants = index.entries().iter().any(|ix| {
        let p = &ix.entry.path;
        p.starts_with(want) && p.len() > want.len() && p.as_bytes()[want.len()] == b'/'
    });
    if !exists_as_dir && !has_descendants {
        return Err(fstool::Error::InvalidArgument(format!(
            "tar: no such directory {want:?}"
        )));
    }
    Ok(())
}

/// Recursive (`ls -R`) walk of a tar stream index: print `want` under a header,
/// then descend into each subdirectory in listing order.
#[cfg(feature = "tar")]
fn ls_tar_recursive(
    index: &fstool::fs::tar::TarStreamIndex,
    want: &str,
    out: &mut impl std::io::Write,
) -> fstool::Result<()> {
    if want != "/" {
        tar_require_dir(index, want)?;
    }
    let children = tar_children(index, want);
    writeln!(out, "{}:", safety::sanitize_name(want))?;
    for e in &children {
        writeln!(
            out,
            "{}\t{:?}\t{}",
            e.inode,
            e.kind,
            safety::sanitize_name(&e.name)
        )?;
    }
    writeln!(out)?;
    for e in &children {
        if e.kind == fstool::fs::EntryKind::Dir && is_descendable(&e.name) {
            let child = if want == "/" {
                format!("/{}", e.name)
            } else {
                format!("{want}/{}", e.name)
            };
            // A tar built from `.` carries a root self-entry whose parent is
            // also `/`; never recurse back into the directory we're listing.
            if child != want {
                ls_tar_recursive(index, &child, out)?;
            }
        }
    }
    Ok(())
}

/// `cat` for a `.tar.<algo>`: build an index, look up the entry, and
/// open a bounded body reader that re-decompresses the source up to
/// the entry's body offset. Hard links resolve transparently via the
/// index (the link target's body bytes are returned).
#[cfg(feature = "tar")]
fn cat_tar_stream(
    image: &str,
    path: &str,
    algo: Option<fstool::compression::Algo>,
) -> fstool::Result<()> {
    let index = open_tar_stream_index(image, algo)?;
    let want = normalise_tar_path(path);
    let mut body = match algo {
        Some(a) => index.open_body(&want, || open_decoded_stream(image, a))?,
        None => index.open_body(&want, || open_decoded_stream_plain(image))?,
    };
    let mut out = std::io::stdout().lock();
    copy_large(&mut body, &mut out)?;
    Ok(())
}

/// `info` for a `.tar.<algo>`: drive the same indexer used by `ls`/
/// `cat`/`repack`, then summarise the entry counts and root listing.
#[cfg(feature = "tar")]
fn info_tar_stream(image: &str, algo: Option<fstool::compression::Algo>) -> fstool::Result<()> {
    use fstool::fs::tar::EntryKind as TarKind;
    let index = open_tar_stream_index(image, algo)?;
    let mut total = 0usize;
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut symlinks = 0usize;
    let mut devices = 0usize;
    let mut content_bytes = 0u64;
    let mut total_xattrs = 0usize;
    let mut top_entries: Vec<(String, fstool::fs::EntryKind, u32)> = Vec::new();
    let mut seen_top: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut idx = 0u32;
    for ix in index.entries() {
        total += 1;
        idx += 1;
        match ix.entry.kind {
            TarKind::Regular | TarKind::HardLink => {
                files += 1;
                content_bytes += ix.entry.size;
            }
            TarKind::Dir => dirs += 1,
            TarKind::Symlink => symlinks += 1,
            TarKind::CharDev | TarKind::BlockDev | TarKind::Fifo => devices += 1,
        }
        total_xattrs += ix.entry.xattrs.len();
        let parent = parent_of_tar_path(&ix.entry.path);
        if parent == "/" {
            let leaf = leaf_of_tar_path(&ix.entry.path).to_string();
            if seen_top.insert(leaf.clone()) {
                let dk = match ix.entry.kind {
                    TarKind::Dir => fstool::fs::EntryKind::Dir,
                    TarKind::Regular | TarKind::HardLink => fstool::fs::EntryKind::Regular,
                    TarKind::Symlink => fstool::fs::EntryKind::Symlink,
                    TarKind::CharDev => fstool::fs::EntryKind::Char,
                    TarKind::BlockDev => fstool::fs::EntryKind::Block,
                    TarKind::Fifo => fstool::fs::EntryKind::Fifo,
                };
                top_entries.push((leaf, dk, idx));
            }
        }
    }
    println!("fs kind:           tar (streaming)");
    println!("entries:           {total}");
    println!("  files:           {files}");
    println!("  directories:     {dirs}");
    println!("  symlinks:        {symlinks}");
    println!("  devices/fifos:   {devices}");
    println!("file content:      {content_bytes} bytes");
    println!("xattrs total:      {total_xattrs}");
    println!();
    println!("/ listing:");
    for (name, kind, ino) in &top_entries {
        println!("  {:>10}  {:?}  {}", ino, kind, safety::sanitize_name(name));
    }
    Ok(())
}

/// Open the tar source (optionally codec-wrapped) and build a
/// random-access index over it. Shared entry point for the
/// streaming-tar inspector commands.
#[cfg(feature = "tar")]
fn open_tar_stream_index(
    image: &str,
    algo: Option<fstool::compression::Algo>,
) -> fstool::Result<fstool::fs::tar::TarStreamIndex> {
    let reader = open_tar_stream_reader(image, algo)?;
    fstool::fs::tar::TarStreamIndex::build_from(reader)
}

/// Open a plain (uncompressed) tar source as a boxed `Read`. Returned
/// from the `factory` closure passed to `TarStreamIndex::open_body`
/// when the source isn't codec-wrapped.
#[cfg(feature = "tar")]
fn open_decoded_stream_plain(image: &str) -> fstool::Result<Box<dyn std::io::Read>> {
    let p = std::path::Path::new(safety::strip_partition_selector(image));
    let file = std::fs::File::open(p)?;
    Ok(Box::new(std::io::BufReader::with_capacity(64 * 1024, file)))
}

// ─── ext → ext (full metadata preservation) ─────────────────────────────

// ─── FAT32 → FAT32 ──────────────────────────────────────────────────────

// ─── ext → FAT32 (drops metadata FAT can't store) ───────────────────────

// ─── FAT32 → ext ────────────────────────────────────────────────────────

// ─── Tar → ext ──────────────────────────────────────────────────────────

// ─── Tar → FAT32 ────────────────────────────────────────────────────────

// ─── shrink sizing ───────────────────────────────────────────────────────

/// Sum the size of every regular file in the source filesystem — used
/// by FAT32 / ISO shrink sizing. Trait-driven walk via
/// [`fstool::inspect::AnyFs::total_file_bytes`].
#[cfg(any(
    feature = "littlefs",
    feature = "iso9660",
    feature = "grf",
    feature = "archive"
))]
fn sum_source_file_bytes(
    src_dev: &mut dyn fstool::block::BlockDevice,
    src_fs: &mut fstool::inspect::AnyFs,
) -> fstool::Result<u64> {
    src_fs.total_file_bytes(src_dev)
}

/// `fstool shell --new-ramfs`: an in-memory ramfs with no backing file.
/// Build it (optionally from a source), then drive the shell over a
/// throwaway device — `save OUT` is the only way bytes leave the session.
#[cfg(feature = "ramfs")]
fn shell_ramfs_cmd(with_cache: bool, from: Option<&str>, style: PathStyle) -> fstool::Result<()> {
    let mut dev = fstool::block::MemoryBackend::new(0);
    let fs = match from {
        Some(src) => {
            let source = fstool::repack::Source::detect(src)?;
            fstool::inspect::AnyFs::new_ramfs_from(&mut dev, &source)?
        }
        None => fstool::inspect::AnyFs::new_ramfs(),
    };
    let mut sh = shell::Shell::new(fs, style);
    if with_cache {
        sh.enable_cache();
    }
    run_shell(&mut sh, &mut dev)
}

fn shell_cmd(
    image: Option<&str>,
    ro: bool,
    with_cache: bool,
    style: PathStyle,
    password: Option<&str>,
    session: WriteSession,
) -> fstool::Result<()> {
    let image = image.ok_or_else(|| {
        fstool::Error::InvalidArgument(
            "shell: an IMAGE is required (or pass --new-ramfs for an empty in-memory tree)".into(),
        )
    })?;
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    if ro {
        // Read-only shell: open the underlying file O_RDONLY (any
        // write through the BlockDevice fails with PermissionDenied),
        // use AnyFs::open instead of open_writable (so APFS doesn't
        // pay the Write-state spaceman re-parse + journaled FSes
        // don't even consider a replay write), and skip both the
        // compressed-source rejection and the mutability capability
        // gate — compressed and streaming/immutable sources are all
        // legal browse targets. Shell::dispatch will refuse put /
        // rm / mkdir itself.
        return fstool::inspect::with_target_device_read_only_recovered(
            &target,
            |dev, replayed| {
                if replayed {
                    note_recovered_view(&target);
                }
                let fs =
                    fstool::inspect::AnyFs::open_with_password(dev, target.password.as_deref())?;
                let mut sh = shell::Shell::new_read_only(fs, style);
                if with_cache {
                    sh.enable_cache();
                }
                run_shell(&mut sh, dev)?;
                // No dev.sync() — read-only.
                Ok(())
            },
        );
    }
    // Mutating shell: refuse a compressed source up-front (with_target_device
    // would happily decompress to a tempfile and any put/rm against the
    // shell would land on that tempfile, silently lost on exit) and
    // refuse non-mutable filesystems.
    fstool::inspect::reject_compressed_for_mutation(&target)?;
    fstool::inspect::with_target_device(&target, |dev| {
        let fs = open_for_write(dev, &target, session)?;
        // Shell exists for in-place mutation (`put` / `rm`). A
        // filesystem that can't support those — tar, ISO 9660,
        // SquashFS, etc. — has nothing useful to offer here; point
        // the user at `fstool ls` / `fstool cat` for read-only
        // browsing of those formats, or pass `--ro` to allow shell
        // browsing without any write capability.
        let cap = fs.mutation_capability();
        if !cap.supports_add_remove() {
            return Err(fstool::Error::InvalidArgument(format!(
                "shell: {} is {} ({}) — shell requires an in-place mutable filesystem; \
                 use `fstool shell --ro` for read-only browsing, or `fstool ls` / \
                 `fstool cat` for one-shot reads",
                target.path.display(),
                fs.kind_string(),
                match cap {
                    fstool::fs::MutationCapability::Streaming => "streaming",
                    fstool::fs::MutationCapability::Immutable => "immutable",
                    _ => unreachable!("supports_add_remove() was false"),
                },
            )));
        }
        let mut sh = shell::Shell::new(fs, style);
        if with_cache {
            sh.enable_cache();
        }
        run_shell(&mut sh, dev)?;
        finish_write(sh.fs_mut(), dev, &target)
    })
}

/// Drive a [`shell::Shell`] to completion. On an interactive TTY (and with the
/// `readline` feature on) this uses `rustyline` for line editing + history;
/// otherwise — piped stdin, or the feature disabled — it falls back to the
/// plain line-buffered reader so scripted input stays deterministic.
fn run_shell(
    sh: &mut shell::Shell,
    dev: &mut dyn fstool::block::BlockDevice,
) -> fstool::Result<()> {
    // Eagerly fill the metadata cache when `--with-cache` is on (no-op
    // otherwise) so the first `find` / `ls` is instant.
    sh.preload(dev)?;
    #[cfg(feature = "readline")]
    {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            return sh.run_interactive(dev);
        }
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    sh.run(dev, stdin.lock(), stdout.lock())
}

/// Tell the user a read-only command showed `target` through an
/// in-memory replay of its external ext journal (a crashed write
/// session), and how to settle the image on disk.
fn note_recovered_view(target: &fstool::inspect::Target) {
    let jpath = fstool::inspect::ext_journal_path(target);
    eprintln!(
        "note: {} needs recovery from its external journal {}; showing the recovered \
         state, replayed in memory (nothing was written). Settle it on disk with \
         `fstool settle {}` (any fstool write command does it too) or with \
         `e2fsck -fy -j {} {}`",
        target.path.display(),
        jpath.display(),
        target_spec(target),
        jpath.display(),
        target.path.display(),
    );
}

/// The `IMAGE[:N]` spelling of `target`.
fn target_spec(target: &fstool::inspect::Target) -> String {
    match target.partition {
        Some(i) => format!("{}:{}", target.path.display(), i + 1),
        None => target.path.display().to_string(),
    }
}

/// [`fstool::inspect::with_target_device_read_only`] for read-only commands: an ext
/// image a crashed external-journal session left behind is shown in its
/// recovered state (see [`fstool::inspect::with_recovered_view`]), with
/// a note saying so.
fn with_target_view<R>(
    target: &fstool::inspect::Target,
    op: impl FnOnce(&mut dyn fstool::block::BlockDevice) -> fstool::Result<R>,
) -> fstool::Result<R> {
    fstool::inspect::with_target_device_read_only_recovered(target, |dev, replayed| {
        if replayed {
            note_recovered_view(target);
        }
        op(dev)
    })
}

/// Open `target` for a write session: [`fstool::inspect::AnyFs::open_writable_target`]
/// (which first recovers and settles an ext image a crashed session left
/// attached to its journal file), then, for an ext image `journal` says
/// to protect, a new session journaled into the sibling journal file
/// ([`fstool::inspect::ext_journal_path`]). Close it with
/// [`finish_write`], which settles the image again.
///
/// ext3/ext4 keep their metadata consistent across a crash only through a
/// journal; an image formatted without one (an autogrow volume, `-O
/// external_journal=true`, or one made by another tool without
/// `has_journal`) gets it from a file that exists only while fstool
/// writes. By default that covers ext4 (told apart by its extents: a
/// journal-less ext3 looks exactly like ext2, which has no journal by
/// design) in a regular image file: a journal file in `/dev` next to a
/// block device would be wrong. `--ext-journal` asks for it on any ext
/// image without an internal journal, `--no-journal` turns it off.
fn open_for_write(
    dev: &mut dyn BlockDevice,
    target: &fstool::inspect::Target,
    session: WriteSession,
) -> fstool::Result<fstool::inspect::AnyFs> {
    session.check_size(dev.total_size())?;
    #[allow(unused_mut)]
    let mut fs = fstool::inspect::AnyFs::open_writable_target(dev, target)?;
    #[cfg(feature = "ext")]
    #[allow(irrefutable_let_patterns)]
    if let fstool::inspect::AnyFs::Ext(ext) = &mut fs {
        if let Some(max) = session.max_size {
            ext.limit_autogrow(max);
        }
        if wants_ext_journal(ext, &target.path, session.journal) {
            let jpath = fstool::inspect::ext_journal_path(target);
            fstool::fs::ext::extjournal::begin_session(ext, dev, &jpath)
                .map_err(|e| journal_start_error(&jpath, e))?;
        }
    }
    #[cfg(not(feature = "ext"))]
    let _ = session.journal;
    Ok(fs)
}

/// Whether a write session on `ext` (opened from `path`) journals into an
/// external journal file under `journal`. Never for an image with an
/// internal journal, which protects its writes itself.
#[cfg(feature = "ext")]
fn wants_ext_journal(ext: &Ext, path: &std::path::Path, journal: JournalMode) -> bool {
    use fstool::fs::ext::constants::feature;
    let internal = ext.sb.feature_compat & feature::COMPAT_HAS_JOURNAL != 0
        && ext.external_journal_uuid().is_none();
    if internal {
        return false;
    }
    match journal {
        JournalMode::Never => false,
        JournalMode::Always => true,
        JournalMode::Auto => {
            ext.kind == FsKind::Ext4 && !fstool::block::file::is_block_device(path)
        }
    }
}

/// The error for a write session whose journal file could not be set up:
/// say where it was going and how to write without it.
#[cfg(feature = "ext")]
fn journal_start_error(jpath: &std::path::Path, e: fstool::Error) -> fstool::Error {
    fstool::Error::InvalidArgument(format!(
        "cannot start the journal file {} that protects this write ({e}); pass \
         --no-journal to write without it (an interrupted write may then need e2fsck)",
        jpath.display()
    ))
}

/// Close a write session opened with [`open_for_write`]: an ext image
/// journaling into its journal file is settled (last flush, journal
/// detached, file deleted), so it is self-contained again; then the
/// device is synced.
fn finish_write(
    fs: &mut fstool::inspect::AnyFs,
    dev: &mut dyn BlockDevice,
    target: &fstool::inspect::Target,
) -> fstool::Result<()> {
    #[cfg(feature = "ext")]
    #[allow(irrefutable_let_patterns)]
    if let fstool::inspect::AnyFs::Ext(ext) = fs
        && ext.has_external_journal()
    {
        let jpath = fstool::inspect::ext_journal_path(target);
        fstool::fs::ext::extjournal::end_session(ext, dev, &jpath)?;
    }
    #[cfg(not(feature = "ext"))]
    let _ = (fs, target);
    dev.sync()
}

/// `fstool settle IMAGE[:N]`: leave an ext image self-contained. See the
/// `Settle` command's help.
#[cfg(feature = "ext")]
fn settle(image: &str, password: Option<&str>) -> fstool::Result<()> {
    use fstool::fs::ext::extjournal;

    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    fstool::inspect::reject_compressed_for_mutation(&target)?;
    let spec = target_spec(&target);
    let jpath = fstool::inspect::ext_journal_path(&target);
    fstool::inspect::with_target_device(&target, |dev| {
        let kind = fstool::inspect::detect_fs(dev)?;
        if kind != fstool::inspect::FsKind::Ext {
            return Err(fstool::Error::InvalidArgument(format!(
                "settle: {spec} holds {kind:?}, not ext; only an ext image has a journal to settle"
            )));
        }
        let mut ext = Ext::open(dev)?;
        let had_file = jpath.exists();
        let Some(uuid) = ext.external_journal_uuid() else {
            let mut did_something = false;
            // A crash with an internal journal (under the kernel, say):
            // replay it, then flush so the superblock drops
            // `needs_recovery`.
            if ext.needs_recovery() {
                if ext.replay_pending_journal(dev)? {
                    ext.flush(dev)?;
                    println!("{spec}: replayed its internal journal");
                    did_something = true;
                } else if !ext.needs_recovery() {
                    // The log was already clean (a crash after its clean
                    // mark): clear just the flag on disk. Nothing else
                    // needs writing back, and a whole flush would rewrite
                    // metadata of volumes fstool does not otherwise modify.
                    ext.clear_on_disk_recover_flag(dev)?;
                    dev.sync()?;
                    println!("{spec}: cleared needs_recovery over its clean internal journal");
                    did_something = true;
                }
            }
            // Deletes a journal file a session that crashed while
            // settling left, when it is provably stale.
            extjournal::recover(&mut ext, dev, &jpath)?;
            dev.sync()?;
            if had_file && !jpath.exists() {
                println!(
                    "{spec}: deleted {}, a stale journal file the image no longer references",
                    jpath.display()
                );
                did_something = true;
            } else if had_file {
                println!(
                    "{spec}: left {} alone: the image references no journal, and that file \
                     may be another filesystem's journal",
                    jpath.display()
                );
            }
            if !did_something {
                println!("{spec}: already settled (no external journal); nothing to do");
            }
            return Ok(());
        };
        let uuid = render_uuid(&uuid);
        let needs_recovery = ext.needs_recovery();
        if !had_file && needs_recovery {
            return Err(fstool::Error::InvalidImage(format!(
                "settle: {spec} needs recovery from its external journal (UUID {uuid}), but the \
                 journal file {} does not exist. Put the journal file back there and run \
                 `fstool settle {spec}` again, or repair the image without it with \
                 `e2fsck -fy {}` (answer yes to clearing the journal), which loses the \
                 interrupted transaction",
                jpath.display(),
                match target.partition {
                    // e2fsck needs the partition as a device of its own.
                    Some(i) => format!("<partition {} of {}>", i + 1, target.path.display()),
                    None => target.path.display().to_string(),
                },
            )));
        }
        let replayed = extjournal::recover(&mut ext, dev, &jpath)?;
        dev.sync()?;
        if !had_file {
            println!(
                "{spec}: its external journal (UUID {uuid}) is gone, but the log was clean; \
                 dropped the reference"
            );
        } else {
            if replayed {
                println!(
                    "{spec}: replayed committed transactions from {}",
                    jpath.display()
                );
            } else {
                println!("{spec}: {} held nothing to replay", jpath.display());
            }
            println!(
                "{spec}: detached the external journal (UUID {uuid}) and deleted {}",
                jpath.display()
            );
        }
        Ok(())
    })
}

/// A UUID in its usual `8-4-4-4-12` spelling.
#[cfg(feature = "ext")]
fn render_uuid(u: &[u8; 16]) -> String {
    let hex: String = u.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn rm(
    image: &str,
    fs_path: &str,
    style: PathStyle,
    password: Option<&str>,
    session: WriteSession,
) -> fstool::Result<()> {
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    fstool::inspect::reject_compressed_for_mutation(&target)?;
    fstool::inspect::with_target_device(&target, |dev| {
        let mut fs = open_for_write(dev, &target, session)?;
        let cpath = path_style::to_canonical(fs_path, fs.kind(), style);
        fs.remove(dev, &cpath)?;
        fs.flush(dev)?;
        finish_write(&mut fs, dev, &target)?;
        eprintln!("removed {fs_path}");
        Ok(())
    })
}

fn add(
    image: &str,
    host_src: &std::path::Path,
    fs_dest: &str,
    style: PathStyle,
    password: Option<&str>,
    session: WriteSession,
) -> fstool::Result<()> {
    let meta = std::fs::symlink_metadata(host_src)?;
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    fstool::inspect::reject_compressed_for_mutation(&target)?;
    fstool::inspect::with_target_device(&target, |dev| {
        let mut fs = open_for_write(dev, &target, session)?;
        // Only the in-image destination is style-translated; `host_src` is a
        // real host path and must be left untouched.
        let dest = path_style::to_canonical(fs_dest, fs.kind(), style);
        if meta.is_dir() {
            fs.add_dir_tree(dev, &dest, host_src)?;
        } else if meta.is_file() {
            fs.add_file(dev, &dest, host_src)?;
        } else {
            return Err(fstool::Error::InvalidArgument(format!(
                "add: {} is neither a regular file nor a directory",
                host_src.display()
            )));
        }
        fs.flush(dev)?;
        finish_write(&mut fs, dev, &target)?;
        eprintln!("added {} → {fs_dest}", host_src.display());
        Ok(())
    })
}

/// Group of flag values plumbed into [`create_cmd`]. Keeps the
/// callsite in `run` tidy and avoids a 10-parameter function signature.
#[cfg(any(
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
    feature = "udf",
    feature = "littlefs",
    feature = "ntfs",
    feature = "cramfs",
    feature = "squashfs",
    feature = "xfs"
))]
struct CreateArgs<'a> {
    fs_type: &'a str,
    src_dir: Option<&'a std::path::Path>,
    output: &'a std::path::Path,
    size: Option<&'a str>,
    label: Option<&'a str>,
    force: bool,
    /// How to make the destination container: cluster size, and any
    /// encryption or backing file the caller asked for.
    create_opts: &'a fstool::block::CreateOpts,
    options: &'a [String],
    /// `--password`: encrypts the members of an archive format that
    /// supports it (zip, 7z).
    #[cfg_attr(not(feature = "archive"), allow(dead_code))]
    password: Option<&'a str>,
}

/// `fstool create` — format a fresh filesystem image and optionally
/// populate it from a host directory tree. The fs-type chooses the
/// formatter; `-O key=val[,key=val]…` ferries FS-specific knobs through
/// the [`OptionMap`] surface.
#[cfg(any(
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
    feature = "udf",
    feature = "littlefs",
    feature = "ntfs",
    feature = "cramfs",
    feature = "squashfs",
    feature = "xfs"
))]
fn create_cmd(args: CreateArgs<'_>) -> fstool::Result<()> {
    use fstool::block::file::is_block_device;

    let fs_type = args.fs_type.to_ascii_lowercase();
    let is_device = is_block_device(args.output);
    require_force_for_device(args.output, is_device, args.force)?;
    require_fs_feature("create", &fs_type)?;

    let create_opts = args.create_opts;

    // Build the option bag. `--label` is a shortcut for the standard
    // `volume_label` key so the same flag works for every FS that
    // accepts a label (even when the underlying field has a different
    // name — each backend's `apply_options` translates).
    let mut opts = fstool::format_opts::OptionMap::new();
    for o in args.options {
        opts.merge_cli(o)?;
    }
    if let Some(label) = args.label {
        opts.insert("volume_label", label);
    }

    // Resolve an optional source. The destination size is derived from
    // it where the FS supports auto-sizing; otherwise --size wins.
    let source = args
        .src_dir
        .map(|p| fstool::repack::Source::HostDir(p.to_path_buf()));

    // Per-FS dispatch. Each arm consumes the relevant keys from `opts`,
    // calls `check_empty`, sizes the destination, then formats +
    // populates.
    match fs_type.as_str() {
        #[cfg(feature = "ext")]
        "ext2" | "ext3" | "ext4" => create_ext(
            &fs_type,
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
        )?,
        #[cfg(feature = "fat")]
        "fat12" | "fat16" | "fat32" | "vfat" => create_fat(
            &fs_type,
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
        )?,
        #[cfg(feature = "exfat")]
        "exfat" => create_exfat(
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
        )?,
        #[cfg(feature = "hfs-plus")]
        "hfs+" | "hfsplus" => create_via_factory::<fstool::fs::hfs_plus::HfsPlus>(
            "hfs+",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::hfs_plus::FormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "hfs")]
        "hfs" => create_via_factory::<fstool::fs::hfs::Hfs>(
            "hfs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::hfs::HfsFormatOpts::default(),
            |o: &mut fstool::fs::hfs::HfsFormatOpts, m| {
                if let Some(s) = m.take_str("volume_label") {
                    o.volume_name = s;
                }
                if let Some(b) = m.take_u32("block_size")? {
                    o.block_size = Some(b);
                }
                Ok(())
            },
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "affs")]
        "affs" | "ffs" | "ofs" => create_via_factory::<fstool::fs::affs::Affs>(
            "affs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            {
                let mut o = fstool::fs::affs::AffsFormatOpts::default();
                match fs_type.to_ascii_lowercase().as_str() {
                    "ofs" => o.ffs = false,
                    "ffs" => o.ffs = true,
                    _ => {}
                }
                o
            },
            |o: &mut fstool::fs::affs::AffsFormatOpts, m| {
                if let Some(s) = m.take_str("volume_label") {
                    o.volume_name = s;
                }
                if let Some(t) = m.take_str("fstype") {
                    match t.to_ascii_lowercase().as_str() {
                        "ffs" => o.ffs = true,
                        "ofs" => o.ffs = false,
                        other => {
                            return Err(fstool::Error::InvalidArgument(format!(
                                "affs: unknown fstype {other:?} (use ffs|ofs)"
                            )));
                        }
                    }
                }
                if let Some(b) = m.take_bool("intl")? {
                    o.intl = b;
                }
                Ok(())
            },
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "littlefs")]
        "littlefs" | "lfs" => create_via_factory::<fstool::fs::littlefs::LittleFs>(
            "littlefs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::littlefs::LittleFsFormatOpts::default(),
            |o: &mut fstool::fs::littlefs::LittleFsFormatOpts, m| {
                if let Some(b) = m.take_u32("block_size")? {
                    o.block_size = b;
                }
                if let Some(b) = m.take_u32("block_count")? {
                    o.block_count = Some(b);
                }
                if let Some(p) = m.take_u32("prog_size")? {
                    o.prog_size = p;
                }
                if let Some(v) = m.take_str("version") {
                    o.disk_version = match v.trim() {
                        "2.0" => fstool::fs::littlefs::DISK_VERSION_2_0,
                        "2.1" => fstool::fs::littlefs::DISK_VERSION_2_1,
                        other => {
                            return Err(fstool::Error::InvalidArgument(format!(
                                "littlefs: unknown disk version {other:?} (use 2.0 or 2.1)"
                            )));
                        }
                    };
                }
                if let Some(n) = m.take_u32("name_max")? {
                    o.name_max = n;
                }
                if let Some(n) = m.take_u32("inline_max")? {
                    o.inline_max = Some(n);
                }
                Ok(())
            },
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "ntfs")]
        "ntfs" => create_via_factory::<fstool::fs::ntfs::Ntfs>(
            "ntfs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::ntfs::format::FormatOpts::default(),
            |o, m| o.apply_options(m),
            4 * 1024 * 1024,
        )?,
        #[cfg(feature = "f2fs")]
        "f2fs" => create_via_factory::<fstool::fs::f2fs::F2fs>(
            "f2fs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::f2fs::FormatOpts::default(),
            |o, m| o.apply_options(m),
            // The analytic size plan enforces F2FS's real 6-main-segment floor
            // (~27 MiB); keep a modest empty-image minimum below it.
            16 * 1024 * 1024,
        )?,
        #[cfg(feature = "squashfs")]
        "squashfs" => create_via_factory::<fstool::fs::squashfs::Squashfs>(
            "squashfs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::squashfs::FormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "cramfs")]
        "cramfs" => create_via_factory::<fstool::fs::cramfs::Cramfs>(
            "cramfs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::cramfs::FormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "xfs")]
        "xfs" => create_via_factory::<fstool::fs::xfs::Xfs>(
            "xfs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::xfs::format::FormatOpts::default(),
            |o, m| o.apply_options(m),
            16 * 1024 * 1024,
        )?,
        #[cfg(feature = "iso9660")]
        "iso" | "iso9660" => create_via_factory::<fstool::fs::iso9660::Iso9660>(
            "iso9660",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::iso9660::FormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "udf")]
        "udf" => create_via_factory::<fstool::fs::udf::Udf>(
            "udf",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::udf::FormatOpts::default(),
            |o, m| {
                // A block device is formatted across its whole capacity.
                o.fill_device = is_device;
                o.apply_options(m)
            },
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "grf")]
        "grf" => create_via_factory::<fstool::fs::grf::Grf>(
            "grf",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::grf::FormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "apfs")]
        "apfs" => create_via_factory::<fstool::fs::apfs::Apfs>(
            "apfs",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::apfs::ApfsFormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "archive")]
        "zip" => create_via_factory::<fstool::fs::archive::zip::ZipFs>(
            "zip",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::archive::zip::ZipFormatOpts::default(),
            |o, m| {
                o.password = args.password.map(str::to_owned);
                o.apply_options(m)?;
                if o.split.is_some()
                    && (is_device
                        || create_opts.encrypt.is_some()
                        || fstool::block::is_qcow2_path(args.output)
                        || fstool::block::is_sparse_image_path(args.output))
                {
                    return Err(fstool::Error::InvalidArgument(
                        "zip: split volumes require a plain file destination".into(),
                    ));
                }
                Ok(())
            },
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "sevenz-write")]
        "7z" | "sevenz" => create_via_factory::<fstool::fs::archive::sevenz_write::SevenZWriterFs>(
            "7z",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::archive::sevenz_write::SevenZWriteOpts::default(),
            |o, m| {
                // `-O password=` in the option bag wins over `--password`.
                o.password = args.password.map(str::to_owned);
                o.apply_options(m)
            },
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "archive")]
        "cpio" => create_via_factory::<fstool::fs::archive::cpio::CpioFs>(
            "cpio",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::archive::cpio::CpioFormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        #[cfg(feature = "archive")]
        "ar" => create_via_factory::<fstool::fs::archive::ar::ArFs>(
            "ar",
            source.as_ref(),
            args.output,
            args.size,
            opts,
            is_device,
            create_opts,
            fstool::fs::archive::ar::ArFormatOpts::default(),
            |o, m| o.apply_options(m),
            DEFAULT_MIN_SIZE,
        )?,
        // `?` rather than `return`, so the match never diverges: a build may
        // compile every arm above out, and the code below must stay reachable.
        other => Err(fstool::Error::InvalidArgument(format!(
            "create: unknown --type {other:?} (try ext4, fat32, exfat, hfs+, ntfs, \
             f2fs, littlefs, squashfs, cramfs, xfs, iso, udf, grf, apfs, zip, 7z, cpio, ar)"
        )))?,
    }
    Ok(())
}

/// Conservative default `--size` for filesystems that don't auto-size
/// today. 1 MiB is enough for an empty image; populated images bump up
/// via the per-arm minimum.
#[cfg(any(
    feature = "affs",
    feature = "apfs",
    feature = "archive",
    feature = "grf",
    feature = "hfs",
    feature = "hfs-plus",
    feature = "iso9660",
    feature = "udf",
    feature = "littlefs",
    feature = "cramfs",
    feature = "squashfs"
))]
const DEFAULT_MIN_SIZE: u64 = 1024 * 1024;

/// ext2 / ext3 / ext4 arm of `create`. Honours `block_size` from the
/// option bag (default 1024), then uses [`BuildPlan`] to auto-size
/// against the source. Falls back to a minimum-format on an empty FS.
#[cfg(feature = "ext")]
fn create_ext(
    fs_kind: &str,
    source: Option<&fstool::repack::Source>,
    output: &std::path::Path,
    size_arg: Option<&str>,
    mut bag: fstool::format_opts::OptionMap,
    is_device: bool,
    create_opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    use fstool::fs::ext::BuildPlan;

    let kind = match fs_kind {
        "ext2" => FsKind::Ext2,
        "ext3" => FsKind::Ext3,
        "ext4" => FsKind::Ext4,
        _ => unreachable!(),
    };
    // Block size is a `create_ext`-shaped knob: BuildPlan needs it
    // before it can run, so we peel it off the bag here instead of
    // letting the generic per-FS `apply_options` consume it.
    let block_size = bag.take_u32("block_size")?.unwrap_or(1024);

    if let Some(src) = source
        && !matches!(src, fstool::repack::Source::HostDir(_))
    {
        return Err(fstool::Error::InvalidArgument(
            "create: ext only accepts a host directory as source".into(),
        ));
    }
    // A volume that grows on demand sizes itself as the tree is copied
    // in, so it needs no plan (and no walk of the source to make one).
    let empty_plan = BuildPlan::new(block_size, kind).to_format_opts();
    if let Some(format_opts) = ext_autogrow_opts(fs_kind, empty_plan, &bag)? {
        let size = match size_arg {
            Some(s) => Some(fstool::spec::parse_size(s)?),
            None => None,
        };
        let populate = |dev: &mut dyn BlockDevice, ext: &mut Ext| match source {
            Some(src) => fstool::repack::populate_ext_from_source(dev, ext, src),
            None => Ok(()),
        };
        let done = write_ext_autogrow(
            "create",
            output,
            size,
            format_opts,
            is_device,
            create_opts,
            populate,
        )?;
        eprintln!(
            "formatted {} bytes ({fs_kind}, grows on demand{}{}, {} inodes, {} blocks)",
            done.bytes,
            if done.sparse { ", sparse" } else { "" },
            if is_device { ", block device" } else { "" },
            done.inodes,
            done.blocks
        );
        return Ok(());
    }

    let mut plan = BuildPlan::new(block_size, kind);
    if let Some(fstool::repack::Source::HostDir(p)) = source {
        plan.scan_host_path(p)?;
    }
    let mut format_opts = ext_format_opts_with(fs_kind, plan.to_format_opts(), bag)?;

    // Sizing: explicit --size beats the plan; on a block device the
    // device's capacity wins.
    let plan_size = format_opts.blocks_count as u64 * format_opts.block_size as u64;
    let want_size = match size_arg {
        // On a block device the capacity wins (see the `--size` help);
        // passing the request through would only make `create_image`
        // reject a device smaller than it.
        Some(_) if is_device => plan_size,
        Some(s) => fstool::spec::parse_size(s)?,
        None => plan_size,
    };
    let mut dev = fstool::block::create_image(output, want_size, create_opts)?;
    let actual_size = dev.total_size();
    if actual_size > plan_size {
        // Grow the FS to fill the device (block-device or larger
        // explicit --size). blocks_count stays multiple-of-8 for the
        // bitmap; inode density tracks mke2fs's 1-inode-per-16-KiB rule.
        let max_blocks_u64 = actual_size / format_opts.block_size as u64;
        let max_blocks = u32::try_from(max_blocks_u64).unwrap_or(u32::MAX);
        format_opts.blocks_count = (max_blocks / 8) * 8;
        let by_density =
            (format_opts.blocks_count as u64 * format_opts.block_size as u64 / 16_384) as u32;
        format_opts.inodes_count = format_opts.inodes_count.max(by_density);
    }
    let final_size = format_opts.blocks_count as u64 * format_opts.block_size as u64;

    format_opts.prezeroed = create_opts.is_prezeroed(output);
    let mut ext = Ext::format_with(dev.as_mut(), &format_opts)?;
    if let Some(src) = source {
        fstool::repack::populate_ext_from_source(dev.as_mut(), &mut ext, src)?;
    }
    ext.flush(dev.as_mut())?;
    dev.sync()?;
    eprintln!(
        "formatted {} bytes ({fs_kind}{}{}, {} inodes, {} blocks)",
        final_size,
        if format_opts.sparse { ", sparse" } else { "" },
        if is_device { ", block device" } else { "" },
        format_opts.inodes_count,
        format_opts.blocks_count
    );
    Ok(())
}

/// The ext [`fstool::fs::ext::FormatOpts`] for a new image: `planned`
/// (from a source plan, or an empty one) with the `-O` options in `bag`
/// applied; a key no ext option takes is an error naming `fs_kind`.
///
/// A plan turns flex_bg on for a large ext4 tree, which a volume that
/// grows on demand cannot have: the planned setting is kept only when
/// autogrow is off, while an explicit `-O log_groups_per_flex=` still
/// reaches the formatter (and its error, combined with autogrow).
#[cfg(feature = "ext")]
fn ext_format_opts_with(
    fs_kind: &str,
    mut planned: fstool::fs::ext::FormatOpts,
    mut bag: fstool::format_opts::OptionMap,
) -> fstool::Result<fstool::fs::ext::FormatOpts> {
    let planned_flex = std::mem::replace(&mut planned.log_groups_per_flex, FLEX_UNSET);
    planned.apply_options(&mut bag)?;
    bag.check_empty(fs_kind)?;
    if planned.log_groups_per_flex == FLEX_UNSET {
        planned.log_groups_per_flex = if planned.autogrow { 0 } else { planned_flex };
    }
    Ok(planned)
}

/// When the `-O` options in `bag` ask for an ext volume that grows on
/// demand: its format options, `base` (an empty plan's) with `bag`
/// applied. Such a volume ignores a plan's block and inode counts and
/// sizes itself as it is populated, so a caller that gets `Some` skips
/// the source walk a fixed-size plan needs. `None` for any other volume
/// (and `bag` is left for the caller to apply to its plan).
#[cfg(feature = "ext")]
fn ext_autogrow_opts(
    fs_kind: &str,
    base: fstool::fs::ext::FormatOpts,
    bag: &fstool::format_opts::OptionMap,
) -> fstool::Result<Option<fstool::fs::ext::FormatOpts>> {
    let opts = ext_format_opts_with(fs_kind, base, bag.clone())?;
    Ok(opts.autogrow.then_some(opts))
}

/// Placeholder for "`-O log_groups_per_flex` not given" (out of the
/// valid 0..=5 range, so never a real setting).
#[cfg(feature = "ext")]
const FLEX_UNSET: u8 = u8::MAX;

/// What [`write_ext_autogrow`] produced, for the command's summary line.
#[cfg(feature = "ext")]
struct AutogrowDone {
    /// Size of the image (or device) once populated.
    bytes: u64,
    inodes: u64,
    blocks: u64,
    sparse: bool,
}

/// Write a new ext volume that grows on demand (`-O autogrow=true`) at
/// `output`.
///
/// No size plan is used: the image starts at the minimal size the
/// formatter lays out (it grows a fresh raw / qcow2 / sparse image to
/// that itself) and grows while `populate` copies the source in, so the
/// result is about as large as its contents. `size` (`--size`) instead
/// creates the image with that much room up front, which the volume
/// grows into before extending the file; a block device, or an
/// raw LUKS container (which cannot grow), is grown into up to its
/// capacity.
#[cfg(feature = "ext")]
fn write_ext_autogrow(
    cmd: &str,
    output: &std::path::Path,
    size: Option<u64>,
    mut format_opts: fstool::fs::ext::FormatOpts,
    is_device: bool,
    create_opts: &fstool::block::CreateOpts,
    populate: impl FnOnce(&mut dyn BlockDevice, &mut Ext) -> fstool::Result<()>,
) -> fstool::Result<AutogrowDone> {
    use fstool::fs::Filesystem;

    let want_size = match size {
        // A device is as large as it is; `create_image` checks the
        // request against it, and 0 always passes.
        _ if is_device => 0,
        Some(s) => s,
        // A zero request inherits the backing image's full virtual size.
        None if create_opts.backing.is_some() => 0,
        None if create_opts.encrypt.is_some() && !fstool::block::is_qcow2_path(output) => {
            return Err(fstool::Error::InvalidArgument(format!(
                "{cmd}: a raw LUKS image cannot grow; give autogrow room to grow \
                 into with --size"
            )));
        }
        // Smaller than any volume: the formatter grows the image to the
        // size it needs.
        None => format_opts.block_size as u64,
    };
    let mut dev = fstool::block::create_image(output, want_size, create_opts)?;
    format_opts.prezeroed = create_opts.is_prezeroed(output);
    let mut ext = Ext::format_with(dev.as_mut(), &format_opts)?;
    populate(dev.as_mut(), &mut ext)?;
    ext.flush(dev.as_mut())?;
    dev.sync()?;
    let st = ext.statfs(dev.as_mut())?;
    Ok(AutogrowDone {
        bytes: dev.total_size(),
        inodes: st.inodes,
        blocks: st.blocks,
        sparse: format_opts.sparse,
    })
}

/// FAT arm of `create` — `fat12`, `fat16`, `fat32` / `vfat`. FAT32's
/// 65 525-cluster floor means even an empty image needs ~33 MiB, so the
/// device capacity (or an explicit --size) is mandatory there; the
/// narrower flavours have correspondingly smaller floors.
#[cfg(feature = "fat")]
fn create_fat(
    fs_type: &str,
    source: Option<&fstool::repack::Source>,
    output: &std::path::Path,
    size_arg: Option<&str>,
    mut bag: fstool::format_opts::OptionMap,
    is_device: bool,
    create_opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    use fstool::fs::fat::Fat32;

    // `-t` picks the flavour; `-O fat_type=` can still override it below.
    let kind = fstool::fs::fat::parse_fat_kind(fs_type)?;
    let name = kind.as_str();

    // Defaults match the old `fat-build` behaviour: 11-byte ASCII
    // label, 0 volume id. Keep the upper-casing + non-printable
    // scrubbing so legacy CLI usage stays bit-identical.
    let label_str = bag
        .take_str("volume_label")
        .unwrap_or_else(|| "NO NAME".into());
    let label_bytes = fat32_label_bytes(&label_str);
    let volume_id = bag.take_u32("volume_id")?.unwrap_or(0);
    let mut fat_opts = fstool::fs::fat::FatFormatOpts::default();
    fat_opts.kind = kind;
    fat_opts.volume_id = volume_id;
    fat_opts.volume_label = label_bytes;
    fat_opts.apply_options(&mut bag)?;
    bag.check_empty(name)?;
    let kind = fat_opts.kind;
    let name = kind.as_str();

    let bytes = if is_device {
        let dev = fstool::block::FileBackend::open(output)?;
        dev.total_size()
    } else if let Some(s) = size_arg {
        fstool::spec::parse_size(s)?
    } else if let Some(src) = source {
        // No --size but a source: size the image to exactly fit the content.
        fstool::analyze::size_for_source(src, name)?.expect("fat has a content-fit size plan")
    } else {
        return Err(fstool::Error::InvalidArgument(format!(
            "create: --size is required for an empty {name} image on a regular file; \
             pass --size or a source directory"
        )));
    };
    let total_sectors: u32 = (bytes / 512).try_into().map_err(|_| {
        fstool::Error::InvalidArgument(format!(
            "create: {name} device size doesn't fit in a u32 sector count"
        ))
    })?;
    let mut dev = fstool::block::create_image(output, bytes, create_opts)?;
    fat_opts.total_sectors = total_sectors;
    let mut fat = Fat32::format(dev.as_mut(), &fat_opts)?;
    if let Some(src) = source {
        fstool::repack::populate_fat32_from_source(dev.as_mut(), &mut fat, src)?;
    }
    fat.flush(dev.as_mut())?;
    dev.sync()?;
    eprintln!(
        "formatted {} bytes ({name}{}, label {:?})",
        bytes,
        if is_device { ", block device" } else { "" },
        label_str
    );
    Ok(())
}

/// exFAT arm of `create`. Routes through [`populate_fs_from_source_dyn`]
/// since exFAT doesn't implement [`FilesystemFactory`] yet.
#[cfg(feature = "exfat")]
fn create_exfat(
    source: Option<&fstool::repack::Source>,
    output: &std::path::Path,
    size_arg: Option<&str>,
    mut bag: fstool::format_opts::OptionMap,
    is_device: bool,
    create_opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    use fstool::fs::exfat::{Exfat, FormatOpts as ExFormat};

    let mut format_opts = ExFormat::default();
    format_opts.apply_options(&mut bag)?;
    bag.check_empty("exfat")?;

    let bytes = resolve_size_for_dev(output, size_arg, is_device, 16 * 1024 * 1024)?;
    let mut dev = fstool::block::create_image(output, bytes, create_opts)?;
    let mut exfat = Exfat::format(dev.as_mut(), &format_opts)?;
    if let Some(src) = source {
        fstool::repack::populate_fs_from_source_dyn(dev.as_mut(), &mut exfat, src)?;
    }
    exfat.flush(dev.as_mut())?;
    dev.sync()?;
    eprintln!(
        "formatted {} bytes (exfat{})",
        bytes,
        if is_device { ", block device" } else { "" }
    );
    Ok(())
}

/// Format + populate any FS that implements [`FilesystemFactory`].
/// `apply` is the per-FS `FormatOpts::apply_options` closure (avoids
/// adding the method to the trait surface).
#[cfg(any(
    feature = "affs",
    feature = "apfs",
    feature = "archive",
    feature = "f2fs",
    feature = "grf",
    feature = "hfs",
    feature = "hfs-plus",
    feature = "iso9660",
    feature = "udf",
    feature = "littlefs",
    feature = "ntfs",
    feature = "cramfs",
    feature = "squashfs",
    feature = "xfs"
))]
#[allow(clippy::too_many_arguments)] // generic dispatcher — each arg is a distinct knob
fn create_via_factory<F>(
    label: &str,
    source: Option<&fstool::repack::Source>,
    output: &std::path::Path,
    size_arg: Option<&str>,
    mut bag: fstool::format_opts::OptionMap,
    is_device: bool,
    create_opts: &fstool::block::CreateOpts,
    mut format_opts: F::FormatOpts,
    apply: impl FnOnce(&mut F::FormatOpts, &mut fstool::format_opts::OptionMap) -> fstool::Result<()>,
    default_min_size: u64,
) -> fstool::Result<()>
where
    F: fstool::fs::FilesystemFactory,
{
    apply(&mut format_opts, &mut bag)?;
    bag.check_empty(label)?;

    // When the user supplied a source but no `--size`, walk it once to
    // pick a size that fits. Without this, a host-dir source always got
    // the 1 MiB `default_min_size` and the writer overran the device on
    // anything larger than empty. We over-provision (`total_file_bytes ×
    // 2 + 64 MiB`) and let the deferred-archive backends (squashfs / iso
    // / grf) truncate via `image_len` after flush; fixed-size FSes just
    // get a comfortable image.
    // Fixed-size block filesystems that allocate against a sized device can be
    // sized exactly by the writer itself. The deferred-archive backends
    // (squashfs / iso / grf / zip / cpio / ar) and APFS instead over-provision
    // and truncate via `image_len` after flush — and squashfs *compresses*, so
    // a zero-data dry run would size them wildly wrong.
    let auto_size = if !is_device
        && size_arg.is_none()
        && let Some(src) = source
    {
        if let Some(mut plan) = F::size_plan(&format_opts) {
            // Phase 1 + 2 of the two-phase builder: walk the static file list
            // through this filesystem's analytic size plan (assign inodes, lay
            // out directories, account free space / superblock / backups) and
            // take its exact computed size.
            let exact = fstool::analyze::plan_size(src, plan.as_mut())?;
            Some(exact.max(default_min_size))
        } else {
            // Archive / streaming backends: a comfortable provision that the
            // writer truncates to its real `image_len` after flush.
            let analysis = fstool::analyze::analyze_source(src, 1024)?;
            Some(
                analysis
                    .total_file_bytes
                    .saturating_mul(2)
                    .saturating_add(64 * 1024 * 1024)
                    .max(default_min_size),
            )
        }
    } else {
        None
    };
    let bytes = match auto_size {
        Some(b) => b,
        None => resolve_size_for_dev(output, size_arg, is_device, default_min_size)?,
    };
    let mut dev = fstool::block::create_image(output, bytes, create_opts)?;
    let mut fs = F::format(dev.as_mut(), &format_opts)?;
    if let Some(src) = source {
        fstool::repack::populate_fs_from_source(dev.as_mut(), &mut fs, src)?;
    }
    fs.flush(dev.as_mut())?;
    dev.sync()?;
    // Archive writers fill a generously-sized sparse file; truncate it
    // to the true archive length (filesystem images return `None`).
    let archive_len = fstool::fs::Filesystem::image_len(&fs);
    let volumes = F::volume_layout(&fs);
    drop(fs);
    drop(dev);
    let final_len = match archive_len {
        Some(len) if !is_device => {
            truncate_output_file(output, len, create_opts)?;
            len
        }
        _ => bytes,
    };
    // A split archive was laid out back to back; cut it into volumes.
    if let Some(vols) = volumes
        && vols.len() > 1
    {
        if is_device {
            return Err(fstool::Error::InvalidArgument(
                "a split archive needs a file destination, not a block device".into(),
            ));
        }
        cut_volumes(output, &vols)?;
        eprintln!(
            "formatted {} bytes ({label}, {} volumes)",
            final_len,
            vols.len()
        );
        return Ok(());
    }
    eprintln!(
        "formatted {} bytes ({label}{})",
        final_len,
        if is_device { ", block device" } else { "" }
    );
    Ok(())
}

/// Cut the linear archive at `output` into the volumes `ranges`
/// describes: `name.z01`, `name.z02`, … for all but the last, which
/// stays at `output` (Info-ZIP / PKZIP naming, read by every zip tool).
/// Stale volumes from an earlier, longer set are removed.
#[cfg(any(
    feature = "affs",
    feature = "apfs",
    feature = "archive",
    feature = "f2fs",
    feature = "grf",
    feature = "hfs",
    feature = "hfs-plus",
    feature = "iso9660",
    feature = "udf",
    feature = "littlefs",
    feature = "ntfs",
    feature = "cramfs",
    feature = "squashfs",
    feature = "xfs"
))]
fn cut_volumes(output: &std::path::Path, ranges: &[(u64, u64)]) -> fstool::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let volume_path = |n: usize| output.with_extension(format!("z{n:02}"));
    let mut src = fstool::block::LockedFile::open(output, false)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut copy_range =
        |dst: &mut std::fs::File, (start, end): (u64, u64)| -> fstool::Result<()> {
            src.seek(SeekFrom::Start(start))?;
            let mut left = end - start;
            while left > 0 {
                let n = (left.min(buf.len() as u64)) as usize;
                src.read_exact(&mut buf[..n])?;
                dst.write_all(&buf[..n])?;
                left -= n as u64;
            }
            Ok(())
        };
    for (i, &range) in ranges[..ranges.len() - 1].iter().enumerate() {
        let mut f = fstool::block::LockedFile::create(volume_path(i + 1))?;
        copy_range(&mut f, range)?;
        f.sync_all()?;
    }
    // The last volume replaces the linear file: write it beside, then
    // rename over.
    let tmp = output.with_extension("zip.part");
    {
        let mut f = fstool::block::LockedFile::create_new(&tmp)?;
        copy_range(&mut f, ranges[ranges.len() - 1])?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, output)?;
    drop(src);
    let mut n = ranges.len();
    while volume_path(n).exists() {
        let _old = fstool::block::LockedFile::open(volume_path(n), false)?;
        std::fs::remove_file(volume_path(n))?;
        n += 1;
    }
    Ok(())
}

/// Truncate an over-provisioned archive output file to its true length.
/// Only plain files can be truncated to a logical byte count.
fn truncate_output_file(
    output: &std::path::Path,
    len: u64,
    opts: &fstool::block::CreateOpts,
) -> fstool::Result<()> {
    use fstool::block::file::is_block_device;
    if opts.encrypt.is_some()
        || is_block_device(output)
        || fstool::block::is_qcow2_path(output)
        || fstool::block::is_sparse_image_path(output)
    {
        return Ok(());
    }
    let f = fstool::block::LockedFile::open(output, false)?;
    f.set_len(len)?;
    Ok(())
}

/// Pick a size for the destination image. Block devices use their
/// capacity; regular files honour --size if given, otherwise fall back
/// to the FS's per-arm minimum (which exists because every FS but ext
/// has a non-trivial floor — FAT32 ~33 MiB, NTFS / XFS / F2FS several
/// MiB, …).
#[cfg(any(
    feature = "exfat",
    feature = "affs",
    feature = "apfs",
    feature = "archive",
    feature = "f2fs",
    feature = "grf",
    feature = "hfs",
    feature = "hfs-plus",
    feature = "iso9660",
    feature = "udf",
    feature = "littlefs",
    feature = "ntfs",
    feature = "cramfs",
    feature = "squashfs",
    feature = "xfs"
))]
fn resolve_size_for_dev(
    output: &std::path::Path,
    size_arg: Option<&str>,
    is_device: bool,
    default_min: u64,
) -> fstool::Result<u64> {
    if is_device {
        let dev = fstool::block::FileBackend::open(output)?;
        return Ok(dev.total_size());
    }
    match size_arg {
        Some(s) => fstool::spec::parse_size(s),
        None => Ok(default_min),
    }
}

/// Pack a label into the 11-byte FAT32 short-label slot: ASCII upper-case,
/// space-padded, non-printable bytes replaced with `_`.
#[cfg(feature = "fat")]
fn fat32_label_bytes(label: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    let upper = label.to_ascii_uppercase();
    for (i, &b) in upper.as_bytes().iter().take(11).enumerate() {
        out[i] = if b.is_ascii() && b >= 0x20 && b != 0x7F {
            b
        } else {
            b'_'
        };
    }
    out
}

/// Parse the `--cluster-size` flag's value into a u32 byte count.
#[cfg(feature = "qcow2")]
fn parse_cluster_size(s: &str) -> fstool::Result<u32> {
    let bytes = fstool::spec::parse_size(s)?;
    let size = u32::try_from(bytes)
        .map_err(|_| fstool::Error::InvalidArgument(format!("--cluster-size {s} exceeds 2 MiB")))?;
    fstool::block::qcow2::header::cluster_bits_for_size(size)
        .map_err(|e| fstool::Error::InvalidArgument(format!("--cluster-size {s}: {e}")))?;
    Ok(size)
}

/// Refuse to format a block device without --force; emit a clear message
/// pointing at the flag.
fn require_force_for_device(
    output: &std::path::Path,
    is_device: bool,
    force: bool,
) -> fstool::Result<()> {
    if is_device && !force {
        return Err(fstool::Error::InvalidArgument(format!(
            "refusing to format block device {} without --force",
            output.display()
        )));
    }
    Ok(())
}

fn print_json(value: &impl serde::Serialize) -> fstool::Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value).map_err(std::io::Error::other)?;
    writeln!(out)?;
    Ok(())
}

fn tree_root(
    target: &fstool::inspect::Target,
    path: &str,
    style: PathStyle,
) -> fstool::Result<String> {
    if style == PathStyle::Unix {
        return Ok(path.to_owned());
    }
    with_target_view(target, |dev| {
        Ok(path_style::to_canonical(
            path,
            fstool::inspect::detect_fs(dev)?,
            style,
        ))
    })
}

fn tree_progress(show: bool) -> impl FnMut(fstool::tree::Progress<'_>) -> bool {
    interrupt::install();
    move |p| {
        if show && (p.bytes == 0 || p.bytes.is_multiple_of(8 << 20)) {
            eprintln!(
                "{} {}  {} bytes",
                p.operation,
                safety::sanitize_name(p.path),
                p.bytes
            );
        }
        !interrupt::interrupted()
    }
}

fn tree_compare(
    source: &str,
    destination: &str,
    password: Option<String>,
    apply: bool,
    json: bool,
    progress: bool,
) -> fstool::Result<()> {
    let a = fstool::inspect::Target::parse(source).with_password(password.clone());
    let b = fstool::inspect::Target::parse(destination).with_password(password);
    let mut cb = tree_progress(progress);
    let changes = if apply {
        fstool::tree::sync(&a, &b, &mut cb)?
    } else {
        fstool::tree::diff(&a, &b, &mut cb)?
    };
    if json {
        print_json(&changes)?;
    } else {
        for change in changes {
            println!(
                "{:?}\t{}",
                change.difference,
                safety::sanitize_name(&change.path)
            );
        }
    }
    Ok(())
}

fn ls(
    image: &str,
    path: &str,
    recursive: bool,
    style: PathStyle,
    password: Option<&str>,
) -> fstool::Result<()> {
    // Compressed-tar archives stream-walk per invocation; bypass the
    // tempfile-spooling BlockDevice path entirely. Tar's separator is `/`, so
    // path-style is a no-op there — pass the path through unchanged.
    #[cfg(feature = "tar")]
    if let Some(algo) = tar_input_codec(image) {
        return ls_tar_stream(image, path, Some(algo), recursive);
    }
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    with_target_view(&target, |dev| {
        let mut fs = fstool::inspect::AnyFs::open_with_password(dev, target.password.as_deref())?;
        let kind = fs.kind();
        let cpath = path_style::to_canonical(path, kind, style);
        let mut out = std::io::stdout().lock();
        if recursive {
            ls_recursive(&mut fs, dev, &cpath, kind, style, &mut out)?;
        } else {
            let entries = fs.list(dev, &cpath)?;
            for e in &entries {
                let _ = writeln!(
                    out,
                    "{}\t{:?}\t{}",
                    e.inode,
                    e.kind,
                    safety::sanitize_name(&path_style::display_name(&e.name, kind, style))
                );
            }
        }
        Ok(())
    })
}

/// Depth-first `ls -R` over an opened filesystem: print the directory under a
/// `path:` header, then recurse into each child directory in listing order.
/// Only `EntryKind::Dir` children are descended (symlinks are never followed,
/// so there are no loops to guard against); `.`/`..` are skipped defensively.
fn ls_recursive(
    fs: &mut fstool::inspect::AnyFs,
    dev: &mut dyn fstool::block::BlockDevice,
    dir: &str,
    kind: fstool::inspect::FsKind,
    style: PathStyle,
    out: &mut impl std::io::Write,
) -> fstool::Result<()> {
    let entries = fs.list(dev, dir)?;
    // `dir` and `e.name` are canonical; translate ONLY for display. The
    // recursion below must keep using the canonical values, or a name with a
    // separator-collision (e.g. HFS "A/ROSE Includes") would be mis-resolved.
    writeln!(
        out,
        "{}:",
        safety::sanitize_name(&path_style::display_path(dir, kind, style))
    )?;
    for e in &entries {
        writeln!(
            out,
            "{}\t{:?}\t{}",
            e.inode,
            e.kind,
            safety::sanitize_name(&path_style::display_name(&e.name, kind, style))
        )?;
    }
    writeln!(out)?;
    for e in &entries {
        if e.kind == fstool::fs::EntryKind::Dir && is_descendable(&e.name) {
            let child = join_image_path(dir, &e.name);
            // Guard against a directory that lists itself as a child (some
            // containers carry a `.`/`/` self-entry) — that would recurse
            // forever.
            if child != dir {
                ls_recursive(fs, dev, &child, kind, style, out)?;
            }
        }
    }
    Ok(())
}

/// Whether a child entry name is a real subdirectory worth descending into:
/// not empty, not the `.`/`..` self/parent links.
fn is_descendable(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".."
}

/// Join an image-internal directory path with a child name, normalising the
/// slash so the root (`/`) doesn't produce a doubled `//`.
fn join_image_path(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// `std::io::copy` with a 256 KiB buffer: `io::copy` pulls 8 KiB at a
/// time, which turns every 8 KiB of a body into a read of the source.
#[cfg(any(feature = "tar", feature = "hfs", feature = "hfs-plus"))]
fn copy_large(r: &mut dyn std::io::Read, w: &mut dyn std::io::Write) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        w.write_all(&buf[..n])?;
        total += n as u64;
    }
}

fn cat(image: &str, path: &str, style: PathStyle, password: Option<&str>) -> fstool::Result<()> {
    #[cfg(feature = "tar")]
    if let Some(algo) = tar_input_codec(image) {
        return cat_tar_stream(image, path, Some(algo));
    }
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    with_target_view(&target, |dev| {
        let mut fs = fstool::inspect::AnyFs::open_with_password(dev, target.password.as_deref())?;
        let cpath = path_style::to_canonical(path, fs.kind(), style);
        let mut out = std::io::stdout().lock();
        fs.copy_file_to(dev, &cpath, &mut out)?;
        Ok(())
    })
}

/// `fstool cat --rsrc`: stream a file's resource fork (HFS / HFS+) instead
/// of its data fork.
#[cfg(any(feature = "hfs", feature = "hfs-plus"))]
fn cat_rsrc(
    image: &str,
    path: &str,
    style: PathStyle,
    password: Option<&str>,
) -> fstool::Result<()> {
    if tar_input_codec(image).is_some() {
        return Err(fstool::Error::Unsupported(
            "cat --rsrc: tar/archive members have no resource fork".into(),
        ));
    }
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    with_target_view(&target, |dev| {
        let mut fs = fstool::inspect::AnyFs::open_with_password(dev, target.password.as_deref())?;
        let cpath = path_style::to_canonical(path, fs.kind(), style);
        let mut out = std::io::stdout().lock();
        let mut r = fs.open_resource_fork_reader(dev, &cpath)?;
        copy_large(&mut r, &mut out)?;
        Ok(())
    })
}

/// `fstool resources` — inventory a classic-HFS file's resource fork, or with
/// `--extract TYPE:ID` dump one resource's raw bytes to stdout.
#[cfg(any(feature = "hfs", feature = "hfs-plus"))]
fn resources_cmd(
    image: &str,
    path: &str,
    extract: Option<&str>,
    style: PathStyle,
    password: Option<&str>,
) -> fstool::Result<()> {
    use fstool::resfork::ResourceFork;
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    with_target_view(&target, |dev| {
        let mut fs = fstool::inspect::AnyFs::open_with_password(dev, target.password.as_deref())?;
        let cpath = path_style::to_canonical(path, fs.kind(), style);
        let raw = fs.read_resource_fork(dev, &cpath)?;
        let total_bytes = raw.len();
        let rf = ResourceFork::parse(raw)?;

        if let Some(spec) = extract {
            let (ostype, id) = parse_resource_spec(spec)?;
            let bytes = rf.resource_bytes(&ostype, id).ok_or_else(|| {
                fstool::Error::InvalidArgument(format!(
                    "resources: no {}:{id} in {path:?}",
                    fstool::resfork::ostype_str(&ostype)
                ))
            })?;
            std::io::stdout().lock().write_all(bytes)?;
        } else {
            print_resources(path, total_bytes, &rf);
        }
        Ok(())
    })
}

/// Parse a `TYPE:ID` selector. TYPE is padded to four bytes with spaces; the ID
/// is the final colon-separated field (so a type containing `:` still works).
#[cfg(any(feature = "hfs", feature = "hfs-plus"))]
fn parse_resource_spec(spec: &str) -> fstool::Result<([u8; 4], i16)> {
    let (ty, id) = spec.rsplit_once(':').ok_or_else(|| {
        fstool::Error::InvalidArgument(format!("resources: expected TYPE:ID, got {spec:?}"))
    })?;
    let id: i16 = id
        .parse()
        .map_err(|_| fstool::Error::InvalidArgument(format!("resources: bad id {id:?}")))?;
    let tb = ty.as_bytes();
    if tb.len() > 4 {
        return Err(fstool::Error::InvalidArgument(format!(
            "resources: type {ty:?} is longer than 4 bytes"
        )));
    }
    let mut ostype = *b"    ";
    ostype[..tb.len()].copy_from_slice(tb);
    Ok((ostype, id))
}

#[cfg(any(feature = "hfs", feature = "hfs-plus"))]
fn print_resources(path: &str, total_bytes: usize, rf: &fstool::resfork::ResourceFork) {
    let types = rf.types();
    let total: usize = types.iter().map(|t| t.items.len()).sum();
    println!("file:          {path}");
    println!(
        "resource fork: {total_bytes} bytes ({} type{}, {total} resource{})",
        types.len(),
        if types.len() == 1 { "" } else { "s" },
        if total == 1 { "" } else { "s" },
    );
    if types.is_empty() {
        return;
    }
    println!();
    println!("TYPE  ID      SIZE      NAME / DECODED");
    for t in types {
        for r in &t.items {
            let data = rf.bytes_of(r);
            let decoded = fstool::resfork::decode_summary(&t.ostype, data);
            let label = match (&r.name, &decoded) {
                (Some(n), Some(d)) => format!("\"{}\"  {d}", safety::sanitize_name(n)),
                (Some(n), None) => format!("\"{}\"", safety::sanitize_name(n)),
                (None, Some(d)) => d.clone(),
                (None, None) => String::new(),
            };
            println!(
                "{:<4}  {:>6}  {:>8}  {}",
                fstool::resfork::ostype_str(&t.ostype),
                r.id,
                r.len,
                label
            );
        }
    }
}

fn analyze_cmd(
    source: &str,
    fs_type: Option<&str>,
    block_size: u32,
    json: bool,
) -> fstool::Result<()> {
    let src = fstool::repack::Source::detect(source)?;
    let analysis = fstool::analyze::analyze_source(&src, block_size)?;
    let fs_types: Vec<&str> = match fs_type {
        Some(t) => vec![t],
        None => fstool::analyze::SIZED_FS_TYPES.to_vec(),
    };
    let report = analysis.report(&fs_types);

    if json {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| fstool::Error::Io(std::io::Error::other(e)))?;
        println!("{s}");
        return Ok(());
    }

    println!("source:    {source}");
    println!("files:     {}", report.files);
    println!("dirs:      {}", report.dirs);
    println!("symlinks:  {}", report.symlinks);
    println!("devices:   {}", report.devices);
    println!("hardlinks: {}", report.hardlinks);
    println!(
        "file data: {} ({} bytes)",
        human_size(report.total_file_bytes),
        report.total_file_bytes
    );
    // The inode estimate and its block size are ext's; the report only
    // carries them in an `ext` build.
    #[cfg(feature = "ext")]
    println!("inodes:    {}", report.inode_count);
    #[cfg(feature = "ext")]
    println!(
        "recommended image size (ext block size {}):",
        report.block_size
    );
    #[cfg(not(feature = "ext"))]
    println!("recommended image size:");
    if report.recommended_size.is_empty() {
        println!("  (none — destination grows/truncates; no fixed size needed)");
    } else {
        for (t, sz) in &report.recommended_size {
            println!("  {t:<8} {} ({sz} bytes)", human_size(*sz));
        }
    }
    Ok(())
}

fn info(image: &str, password: Option<&str>) -> fstool::Result<()> {
    #[cfg(feature = "tar")]
    if let Some(algo) = tar_input_codec(image) {
        return info_tar_stream(image, Some(algo));
    }
    let target = fstool::inspect::Target::parse(image).with_password(password.map(str::to_owned));
    print_container_info(&target.path, password);
    // If the user gave a bare `disk.img` and it carries a partition
    // table, print the table instead of trying to open it as a single
    // filesystem (which would fail).
    if target.partition.is_none() {
        let mut disk = fstool::block::open_image_read_only_with_password(&target.path, password)?;
        if let Some(table) = fstool::inspect::detect_partition_table(disk.as_mut())? {
            print_partition_table(&target.path, disk.total_size(), &table);
            return Ok(());
        }
        // No table — fall through to the bare-FS info below using the
        // already-opened disk.
        let jpath = fstool::inspect::ext_journal_path(&target);
        return fstool::inspect::with_recovered_view(disk.as_mut(), &jpath, |dev, replayed| {
            if replayed {
                note_recovered_view(&target);
            }
            let mut fs =
                fstool::inspect::AnyFs::open_with_password(dev, target.password.as_deref())?;
            print_fs_info(dev, &mut fs);
            Ok(())
        });
    }
    with_target_view(&target, |dev| {
        let mut fs = fstool::inspect::AnyFs::open_with_password(dev, target.password.as_deref())?;
        print_fs_info(dev, &mut fs);
        Ok(())
    })
}

/// Print what the *container* is, before anything about the filesystem
/// inside it: the qcow2 facts `qemu-img info` would show, or the LUKS
/// header's own summary. Silent for a plain raw image, and never fatal —
/// this is a courtesy line, so a container we cannot describe just
/// doesn't get one and the filesystem summary carries on.
fn print_container_info(path: &std::path::Path, password: Option<&str>) {
    #[cfg(feature = "qcow2")]
    if print_qcow2_container_info(path, password) {
        return;
    }
    print_luks_container_info(path, password);
}

/// The qcow2 half. Returns true when it printed, so the caller stops.
#[cfg(feature = "qcow2")]
fn print_qcow2_container_info(path: &std::path::Path, password: Option<&str>) -> bool {
    if !fstool::block::Qcow2Backend::probe(path).unwrap_or(false) {
        return false;
    }
    let opened = match password {
        #[cfg(feature = "qcow2-crypto")]
        Some(pw) => fstool::block::Qcow2Backend::open_encrypted_read_only(path, pw),
        #[cfg(not(feature = "qcow2-crypto"))]
        Some(_) => fstool::block::Qcow2Backend::open_read_only(path),
        None => fstool::block::Qcow2Backend::open_read_only(path),
    };
    let Ok(q) = opened else {
        // It is a qcow2 — we just can't describe it (encrypted, no
        // password). Claiming it isn't one would be worse.
        return true;
    };
    let h = q.header();
    println!("container:         qcow2 v{}", h.version);
    println!("virtual size:      {} bytes", h.size);
    println!("cluster size:      {} bytes", h.cluster_size());
    if let Some(name) = q.backing_file() {
        let name = safety::sanitize_name(name);
        match q.backing_format() {
            Some(fmt) => println!(
                "backing file:      {name} (format {})",
                safety::sanitize_name(fmt)
            ),
            None => println!("backing file:      {name}"),
        }
        if let Ok(chain) = fstool::block::Qcow2Backend::backing_chain(path) {
            for ancestor in chain.iter().skip(1) {
                println!(
                    "backing ancestor:  {}",
                    safety::sanitize_name(&ancestor.to_string_lossy())
                );
            }
        }
    }
    match h.crypt_method {
        0 => {}
        1 => println!("encryption:        AES (legacy; the key is the passphrase)"),
        2 => println!("encryption:        LUKS"),
        other => println!("encryption:        unknown method {other}"),
    }
    println!();
    true
}

/// The LUKS half — a no-op in a build without the `luks` feature, which
/// keeps the caller free of a `cfg` around the call.
#[cfg(feature = "luks")]
fn print_luks_container_info(path: &std::path::Path, password: Option<&str>) {
    let Ok(mut file) = fstool::block::FileBackend::open_read_only(path) else {
        return;
    };
    let Some(version) = fstool::block::luks::probe(&mut file) else {
        return;
    };
    println!("container:         {version}");
    let Some(pw) = password else {
        println!("                   (pass --password to see inside)");
        println!();
        return;
    };
    match fstool::block::luks::LuksBackend::open_read_only(file, pw) {
        Ok(vol) => {
            println!("uuid:              {}", vol.header().uuid());
            if let Ok(c) = vol.header().cipher_spec_string() {
                println!("cipher:            {c}");
            }
            println!("payload offset:    {} bytes", vol.payload_offset());
            println!("payload size:      {} bytes", vol.total_size());
            println!("sector size:       {} bytes", vol.block_size());
        }
        Err(e) => println!("                   (locked: {e})"),
    }
    println!();
}

#[cfg(not(feature = "luks"))]
fn print_luks_container_info(_path: &std::path::Path, _password: Option<&str>) {}

fn print_partition_table(
    path: &std::path::Path,
    total_bytes: u64,
    table: &fstool::inspect::DetectedTable,
) {
    println!("image:             {}", path.display());
    println!("size:              {total_bytes} bytes");
    println!("partition table:   {}", table.label());
    let parts = table.partitions();
    println!("partitions:        {}", parts.len());
    if parts.is_empty() {
        return;
    }
    println!();
    println!("  N  start (LBA)     end (LBA)         size       kind                    name");
    for (i, p) in parts.iter().enumerate() {
        // Attacker-controlled LBA fields: use saturating arithmetic so a
        // crafted table can't panic (debug) or wrap (release). (CLI-4)
        let end = p.start_lba.saturating_add(p.size_lba).saturating_sub(1);
        let bytes = p.size_lba.saturating_mul(512);
        // Partition name is image-supplied: escape control bytes. (CLI-2)
        let name = safety::sanitize_name(p.name.as_deref().unwrap_or(""));
        println!(
            "  {:>2}  {:>11}  {:>13}  {:>10}  {:<22}  {}",
            i + 1,
            p.start_lba,
            end,
            human_size(bytes),
            format!("{:?}", p.kind),
            name
        );
    }
}

#[cfg(feature = "tar")]
fn print_tar_info(dev: &mut dyn fstool::block::BlockDevice, tar: &fstool::fs::tar::Tar) {
    // Tar holds no index — forward-scan the device to summarise it.
    let entries = match tar.entries(dev) {
        Ok(e) => e,
        Err(err) => {
            println!("entries:           <scan failed: {err}>");
            return;
        }
    };
    let entries = &entries;
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut symlinks = 0usize;
    let mut devices = 0usize;
    let mut content_bytes = 0u64;
    let mut total_xattrs = 0usize;
    for e in entries {
        match e.kind {
            fstool::fs::tar::EntryKind::Regular | fstool::fs::tar::EntryKind::HardLink => {
                files += 1;
                content_bytes += e.size;
            }
            fstool::fs::tar::EntryKind::Dir => dirs += 1,
            fstool::fs::tar::EntryKind::Symlink => symlinks += 1,
            fstool::fs::tar::EntryKind::CharDev
            | fstool::fs::tar::EntryKind::BlockDev
            | fstool::fs::tar::EntryKind::Fifo => devices += 1,
        }
        total_xattrs += e.xattrs.len();
    }
    println!("entries:           {}", entries.len());
    println!("  files:           {files}");
    println!("  directories:     {dirs}");
    println!("  symlinks:        {symlinks}");
    println!("  devices/fifos:   {devices}");
    println!("file content:      {content_bytes} bytes");
    println!("xattrs total:      {total_xattrs}");
}

fn human_size(b: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    if b >= GIB {
        format!("{:.2} GiB", b as f64 / GIB as f64)
    } else if b >= MIB {
        format!("{:.2} MiB", b as f64 / MIB as f64)
    } else if b >= KIB {
        format!("{:.2} KiB", b as f64 / KIB as f64)
    } else {
        format!("{b} B")
    }
}

fn print_fs_info(dev: &mut dyn fstool::block::BlockDevice, fs: &mut fstool::inspect::AnyFs) {
    println!("fs kind:           {}", fs.kind_string());
    #[cfg(any(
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
        feature = "udf",
        feature = "littlefs",
        feature = "ntfs",
        feature = "ramfs",
        feature = "cramfs",
        feature = "squashfs",
        feature = "tar",
        feature = "xfs"
    ))]
    match fs {
        #[cfg(feature = "ext")]
        fstool::inspect::AnyFs::Ext(ext) => print_ext_info(ext),
        #[cfg(feature = "fat")]
        fstool::inspect::AnyFs::Fat32(fat) => print_fat_info(fat),
        #[cfg(feature = "tar")]
        fstool::inspect::AnyFs::Tar(tar) => print_tar_info(dev, tar),
        #[cfg(feature = "btrfs")]
        fstool::inspect::AnyFs::Btrfs(btrfs) => {
            println!(
                "  volume name    {}",
                safety::sanitize_name(btrfs.volume_name())
            );
            println!("  sector size    {}", btrfs.sector_size());
            println!("  node size      {}", btrfs.node_size());
        }
        #[cfg(feature = "erofs")]
        fstool::inspect::AnyFs::Erofs(erofs) => {
            println!(
                "  volume name    {}",
                safety::sanitize_name(erofs.volume_name())
            );
            println!("  block size     {}", erofs.block_size());
            println!("  inode count    {}", erofs.inode_count());
        }
        #[cfg(feature = "xfs")]
        fstool::inspect::AnyFs::Xfs(xfs) => print_xfs_info(xfs),
        #[cfg(feature = "exfat")]
        fstool::inspect::AnyFs::Exfat(exfat) => print_exfat_info(exfat),
        #[cfg(feature = "hfs-plus")]
        fstool::inspect::AnyFs::HfsPlus(hfs) => print_hfs_plus_info(hfs),
        #[cfg(feature = "hfs")]
        fstool::inspect::AnyFs::Hfs(hfs) => print_hfs_info(hfs),
        #[cfg(feature = "affs")]
        fstool::inspect::AnyFs::Affs(affs) => print_affs_info(affs),
        #[cfg(feature = "littlefs")]
        fstool::inspect::AnyFs::LittleFs(lfs) => print_littlefs_info(dev, lfs),
        #[cfg(feature = "apfs")]
        fstool::inspect::AnyFs::Apfs(apfs) => print_apfs_info(apfs),
        #[cfg(feature = "ntfs")]
        fstool::inspect::AnyFs::Ntfs(ntfs) => print_ntfs_info(ntfs),
        #[cfg(feature = "f2fs")]
        fstool::inspect::AnyFs::F2fs(f2) => print_f2fs_info(f2),
        #[cfg(feature = "cramfs")]
        fstool::inspect::AnyFs::Cramfs(cr) => print_cramfs_info(dev, cr),
        #[cfg(feature = "squashfs")]
        fstool::inspect::AnyFs::Squashfs(sq) => print_squashfs_info(sq),
        #[cfg(feature = "iso9660")]
        fstool::inspect::AnyFs::Iso9660(iso) => print_iso9660_info(iso),
        #[cfg(feature = "udf")]
        fstool::inspect::AnyFs::Udf(udf) => print_udf_info(udf),
        #[cfg(feature = "grf")]
        fstool::inspect::AnyFs::Grf(grf) => print_grf_info(grf),
        // Archive backends carry no extra summary beyond the kind line
        // above; the `/ listing` below covers their contents.
        #[cfg(feature = "archive")]
        fstool::inspect::AnyFs::Archive(..) => {}
        // ramfs is in-memory with no superblock; the listing covers it.
        #[cfg(feature = "ramfs")]
        fstool::inspect::AnyFs::Ramfs(_) => {}
        // `AnyFs` is `#[non_exhaustive]`; a backend without a dedicated
        // printer just gets the statfs + listing below.
        _ => {}
    }
    println!();
    print_statfs(dev, fs);
    println!();
    println!("/ listing:");
    match fs.list(dev, "/") {
        Ok(entries) => {
            for e in &entries {
                println!(
                    "  {:>10}  {:?}  {}",
                    e.inode,
                    e.kind,
                    safety::sanitize_name(&e.name)
                );
            }
        }
        Err(e) => println!("  (couldn't list /: {e})"),
    }
}

/// Print the unified `statfs` view (the same numbers the FUSE adapter answers
/// `df` with). Backends without a real superblock report zero counts — shown
/// verbatim so the output reflects exactly what `statfs` returns.
fn print_statfs(dev: &mut dyn fstool::block::BlockDevice, fs: &mut fstool::inspect::AnyFs) {
    let s = match fs.statfs(dev) {
        Ok(s) => s,
        Err(e) => {
            println!("statfs:            (unavailable: {e})");
            return;
        }
    };
    let bs = u64::from(s.block_size);
    let used = s.blocks.saturating_sub(s.blocks_free);
    println!("statfs:");
    println!("  block size:      {} bytes", s.block_size);
    println!(
        "  blocks:          {} total, {} free, {} avail  ({} total, {} free)",
        s.blocks,
        s.blocks_free,
        s.blocks_avail,
        human_size(s.blocks * bs),
        human_size(s.blocks_free * bs),
    );
    println!("  used:            {} ({})", used, human_size(used * bs));
    println!(
        "  inodes:          {} total, {} free",
        s.inodes, s.inodes_free
    );
    println!("  name max:        {} bytes", s.name_max);
    if s.blocks == 0 && s.inodes == 0 {
        println!("  (this backend does not report statfs counts)");
    }
}

#[cfg(feature = "ext")]
fn print_ext_info(ext: &Ext) {
    let sb = &ext.sb;
    println!("block size:        {}", sb.block_size());
    println!("blocks total:      {}", sb.blocks_count);
    println!("blocks free:       {}", sb.free_blocks_count);
    println!("inodes total:      {}", sb.inodes_count);
    println!("inodes free:       {}", sb.free_inodes_count);
    println!("blocks per group:  {}", sb.blocks_per_group);
    println!("inodes per group:  {}", sb.inodes_per_group);
    println!("groups:            {}", ext.layout.num_groups());
    println!("first data block:  {}", sb.first_data_block);
    println!("revision:          {}", sb.rev_level);
    println!("first inode:       {}", sb.first_ino);
    println!("inode size:        {}", sb.inode_size);
    println!(
        "feature flags:     compat={:#010x}  incompat={:#010x}  ro_compat={:#010x}",
        sb.feature_compat, sb.feature_incompat, sb.feature_ro_compat
    );
    println!("uuid:              {}", format_uuid(&sb.uuid));
    if ext.is_autogrow() || ext.layout_growth_limit().is_some() {
        println!("grows on demand:   yes (extends the image as fstool adds data)");
    }
    if let Some(u) = ext.external_journal_uuid() {
        // Only a session still open (or one that crashed) leaves the
        // reference behind; a settled image carries none.
        println!(
            "external journal:  {} ({})",
            format_uuid(&u),
            if ext.needs_recovery() {
                "needs recovery"
            } else {
                "write session open, log clean"
            }
        );
    }
}

#[cfg(feature = "fat")]
fn print_fat_info(fat: &fstool::fs::fat::Fat32) {
    let b = fat.boot_sector();
    let label = std::str::from_utf8(&b.volume_label)
        .unwrap_or("?")
        .trim_end();
    println!("sector size:       {}", b.bytes_per_sector);
    println!("sectors / cluster: {}", b.sectors_per_cluster);
    println!("total sectors:     {}", b.total_sectors);
    println!("FAT size (sect):   {}", b.fat_size);
    println!("# of FATs:         {}", b.num_fats);
    println!("reserved sectors:  {}", b.reserved_sector_count);
    println!("data clusters:     {}", b.cluster_count());
    // FAT32 keeps the root as a cluster chain; FAT12/16 keep it in a fixed
    // region, so each flavour has a different thing worth printing.
    if b.kind == fstool::fs::fat::FatKind::Fat32 {
        println!("root cluster:      {}", b.root_cluster);
    } else {
        println!(
            "root entries:      {} ({} sectors, fixed)",
            b.root_entry_count,
            b.root_dir_sectors()
        );
    }
    println!("volume ID:         {:#010x}", b.volume_id);
    println!("volume label:      {label:?}");
}

#[cfg(feature = "xfs")]
fn print_xfs_info(xfs: &fstool::fs::xfs::Xfs) {
    println!("total bytes:       {}", xfs.total_bytes());
    println!("block size:        {}", xfs.block_size());
    println!("inode size:        {}", xfs.inode_size());
    println!("AG count:          {}", xfs.ag_count());
}

#[cfg(feature = "exfat")]
fn print_exfat_info(exfat: &fstool::fs::exfat::Exfat) {
    println!("total bytes:       {}", exfat.total_bytes());
    println!("cluster size:      {}", exfat.cluster_size());
    println!("sectors / cluster: {}", exfat.sectors_per_cluster());
    println!("root cluster:      {}", exfat.root_directory_cluster());
    println!("volume label:      {:?}", exfat.volume_label());
}

#[cfg(feature = "hfs-plus")]
fn print_hfs_plus_info(hfs: &fstool::fs::hfs_plus::HfsPlus) {
    println!("total bytes:       {}", hfs.total_bytes());
    println!("block size:        {}", hfs.block_size());
    println!("volume name:       {:?}", hfs.volume_name());
}

#[cfg(feature = "hfs")]
fn print_hfs_info(hfs: &fstool::fs::hfs::Hfs) {
    println!("volume name:       {:?}", hfs.volume_name);
}

#[cfg(feature = "affs")]
fn print_affs_info(affs: &fstool::fs::affs::Affs) {
    let v = affs.variant();
    println!("volume name:       {:?}", affs.volume_name);
    println!(
        "variant:           {} ({}{}{})",
        v.dos_label(),
        if v.ffs { "FFS" } else { "OFS" },
        if v.intl { "+INTL" } else { "" },
        if v.dircache { "+DC" } else { "" },
    );
}

#[cfg(feature = "littlefs")]
fn print_littlefs_info(
    dev: &mut dyn fstool::block::BlockDevice,
    lfs: &mut fstool::fs::littlefs::LittleFs,
) {
    let (block_size, block_count) = lfs.geometry();
    let (major, minor) = lfs.version();
    println!("disk version:      {major}.{minor}");
    println!("block size:        {block_size}");
    println!("block count:       {block_count}");
    println!("prog size:         {}", lfs.program_size());
    println!("inline max:        {}", lfs.inline_max());
    match lfs.used_blocks(dev) {
        Ok(used) => println!("blocks used:       {used} / {block_count}"),
        Err(e) => println!("blocks used:       <unavailable: {e}>"),
    }
}

#[cfg(feature = "apfs")]
fn print_apfs_info(apfs: &fstool::fs::apfs::Apfs) {
    println!("total bytes:       {}", apfs.total_bytes());
    println!("block size:        {}", apfs.block_size());
    println!("volume name:       {:?}", apfs.volume_name());
}

#[cfg(feature = "ntfs")]
fn print_ntfs_info(ntfs: &fstool::fs::ntfs::Ntfs) {
    println!("total bytes:       {}", ntfs.total_bytes());
    println!("cluster size:      {}", ntfs.cluster_size());
    println!("bytes / sector:    {}", ntfs.bytes_per_sector());
    println!("sectors / cluster: {}", ntfs.sectors_per_cluster());
    println!("MFT record size:   {}", ntfs.mft_record_size());
    println!("volume serial:     {:#018x}", ntfs.volume_serial());
}

#[cfg(feature = "f2fs")]
fn print_f2fs_info(f2: &fstool::fs::f2fs::F2fs) {
    let sb = f2.superblock();
    println!("total bytes:       {}", f2.total_bytes());
    println!("block size:        {}", f2.block_size());
    println!("version:           {}.{}", sb.major_ver, sb.minor_ver);
    println!("block count:       {}", sb.block_count);
    println!("volume name:       {:?}", f2.volume_name());
    println!("note:              write is build-once (a re-opened image is read-only)");
}

#[cfg(feature = "squashfs")]
fn print_squashfs_info(sq: &fstool::fs::squashfs::Squashfs) {
    let sb = sq.superblock();
    println!("total bytes:       {}", sq.total_bytes());
    println!("block size:        {}", sq.block_size());
    println!("compression:       {:?}", sq.compression());
    println!("version:           {}.{}", sb.major, sb.minor);
    println!("inode count:       {}", sb.inode_count);
    println!("note:              write via `repack` only (no in-place mutation)");
}

#[cfg(feature = "cramfs")]
fn print_cramfs_info(dev: &mut dyn fstool::block::BlockDevice, cr: &fstool::fs::cramfs::Cramfs) {
    println!("total bytes:       {}", cr.total_bytes());
    if cr.superblock_offset() != 0 {
        println!("superblock at:     {} (boot pad)", cr.superblock_offset());
    }
    println!("block size:        {}", cr.block_size());
    println!("volume name:       {}", cr.volume_name());
    println!("edition:           {}", cr.edition());
    println!("files:             {}", cr.file_count());
    println!(
        "byte order:        {}",
        if cr.big_endian() {
            "big-endian"
        } else {
            "little-endian"
        }
    );
    match cr.verify_crc(dev) {
        Ok(Some(true)) => println!("crc:               {:#010x} (ok)", cr.superblock().crc),
        Ok(Some(false)) => println!(
            "crc:               {:#010x} (MISMATCH)",
            cr.superblock().crc
        ),
        Ok(None) => println!("crc:               none (version-1 image)"),
        Err(e) => println!("crc:               unreadable: {e}"),
    }
    println!("note:              write via `create` / `repack` only (no in-place mutation)");
}

#[cfg(feature = "iso9660")]
fn print_iso9660_info(iso: &fstool::fs::iso9660::Iso9660) {
    println!("volume id:         {}", iso.volume_id());
    println!("system id:         {}", iso.pvd.system_id);
    println!(
        "volume space (B):  {}",
        u64::from(iso.pvd.volume_space_size) * 2048
    );
    println!("logical block:     {}", iso.pvd.logical_block_size);
    println!("joliet:            {}", iso.joliet.is_some());
    println!("rock ridge:        {}", iso.rock_ridge);
    println!("bootable:          {}", iso.boot.is_some());
    if let Some(boot) = iso.boot.as_ref() {
        println!("  boot platform:   0x{:02x}", boot.default_entry.platform);
        println!("  boot lba:        {}", boot.default_entry.load_rba);
        println!("  boot sectors:    {}", boot.default_entry.sector_count);
    }
}

#[cfg(feature = "udf")]
fn print_udf_info(udf: &fstool::fs::udf::Udf) {
    let Some(info) = udf.info() else { return };
    println!("udf revision:      {}", info.revision_string());
    let rev = |r: Option<u16>| {
        r.map(fstool::fs::udf::format_rev)
            .unwrap_or_else(|| "-".into())
    };
    println!(
        "read/write revs:   min read {}, min write {}, max write {}",
        rev(info.min_read_revision),
        rev(info.min_write_revision),
        rev(info.max_write_revision)
    );
    println!("nsr version:       {}", info.nsr_version);
    println!("block size:        {}", info.block_size);
    println!("total blocks:      {}", info.total_blocks);
    println!("logical volume id: {}", info.logical_volume_id);
    println!("volume id:         {}", info.volume_id);
    println!("volume set id:     {}", info.volume_set_id);
    println!("file set id:       {}", info.file_set_id);
    println!("implementation:    {}", info.implementation_id);
    if let (Some(f), Some(d)) = (info.num_files, info.num_dirs) {
        println!("files / dirs:      {f} / {d}");
    }
    println!(
        "integrity:         {}",
        if info.integrity_open {
            "open"
        } else {
            "closed"
        }
    );
    for p in &info.partitions {
        println!(
            "partition {}:       {:?} number {} start {} length {} access {}",
            p.reference, p.kind, p.number, p.start, p.length, p.access_type
        );
    }
    for w in &info.warnings {
        println!("warning:           {w}");
    }
}

#[cfg(feature = "grf")]
fn print_grf_info(grf: &fstool::fs::grf::Grf) {
    println!("grf version:       {:#x}", grf.version);
    println!("table offset:      {}", grf.table_offset);
    println!("seed:              {}", grf.seed);
    println!("encrypted header:  {}", grf.encrypted_header);
    println!("file count:        {}", grf.entries.len());
    println!("wasted space (B):  {}", grf.wasted_space());
}

#[cfg(feature = "ext")]
fn format_uuid(bytes: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, b) in bytes.iter().enumerate() {
        s.push_str(&format!("{b:02x}"));
        if matches!(i, 3 | 5 | 7 | 9) {
            s.push('-');
        }
    }
    s
}
