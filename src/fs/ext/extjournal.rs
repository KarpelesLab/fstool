//! External JBD2 journal: the journal lives on a separate device (in
//! practice a sparse file next to the image) instead of in inode 8.
//!
//! The device is laid out exactly like `mke2fs -O journal_dev` makes one:
//! an ext superblock at byte 1024 carrying `INCOMPAT_JOURNAL_DEV` and the
//! journal's UUID, then a JBD2 v2 superblock in the following block. Journal
//! block numbers are absolute device blocks. The filesystem references it
//! the way `mke2fs -J device=` / `tune2fs -J device=` do:
//! `COMPAT_HAS_JOURNAL`, `s_journal_inum = 0`, `s_journal_uuid` = the
//! device's UUID, and `s_journal_dev = 0` (no device number: the kernel is
//! pointed at the file with `mount -o journal_path=`, e2fsck with `-j`).
//!
//! The intended life cycle is a *write session*:
//!
//! 1. [`begin_session`] on open: recover a journal left by a crash (see
//!    below), then create a fresh journal file and attach it. While it is
//!    attached every flush commits its metadata as a JBD2 transaction into
//!    the external file, checkpoints it, and marks the log clean.
//! 2. [`end_session`] on a clean close ("settle"): a last flush, then the
//!    journal is detached. `COMPAT_HAS_JOURNAL`, `INCOMPAT_RECOVER` and the
//!    journal UUID are cleared from the superblock and the file is
//!    deleted, so the closed image is a plain, self-contained, journal-less
//!    ext filesystem.
//!
//! A crash inside a commit leaves the image with `has_journal` +
//! `needs_recovery` and the journal's UUID. [`recover`] (and
//! [`begin_session`]) look for the journal file, check that its UUID is the
//! one the superblock names, and replay it. A missing file is refused with
//! an error that says how to repair the image without it.
//!
//! A commit journals the primary superblock along with the metadata (and,
//! on a volume that grows on demand, the superblock backups of groups the
//! flush appended), so a grow is replayed whole or not at all; see
//! the commit path in `Ext::flush`. A transaction never bypasses the log:
//! when one does not fit, the journal file is grown (it is sparse), and a
//! journal device that cannot grow makes the flush fail instead.
//!
//! A crash while settling, after the superblock dropped its reference but
//! before the file was deleted, leaves a stale journal file. [`recover`]
//! and [`begin_session`] delete it when it is provably stale (clean log,
//! or claimed by this filesystem), and leave anything else alone;
//! [`begin_session`], which would replace it, refuses instead.
//!
//! `INCOMPAT_RECOVER` is set only while a commit is between its journal
//! write and its checkpoint: between flushes the attached image is exactly
//! what a cleanly unmounted ext4 with an external journal looks like, so
//! `e2fsck -fn -j <journal> <image>` accepts it as is.

use std::path::{Path, PathBuf};

use super::constants::{self, feature};
use super::jbd2::{self, JournalTarget};
use super::{Ext, write_block_images};
use crate::Result;
use crate::block::BlockDevice;

/// Suffix appended to the image path to name its journal file.
pub const JOURNAL_FILE_SUFFIX: &str = ".journal";

/// JBD2 refuses journals shorter than this many blocks
/// (`JBD2_MIN_JOURNAL_BLOCKS`).
pub const MIN_JOURNAL_BLOCKS: u32 = 1024;

/// Largest journal [`default_journal_blocks`] picks: 2^24 blocks (64 GiB
/// at 4 KiB). The file is sparse; only the blocks a transaction touches
/// take space.
const MAX_DEFAULT_JOURNAL_BLOCKS: u64 = 1 << 24;

/// The only JBD2 incompat feature an attached journal keeps. The writer
/// emits classic 8-byte tags with no checksums, so a log declaring 64-bit
/// or checksummed tags would be misread by the kernel; `revoke` only says
/// revoke records may be present, which replay handles.
const ATTACHABLE_JBD2_INCOMPAT: u32 = 0x1;

/// JBD2 incompat features whose logs replay understands: `revoke`,
/// `64bit` and the v2/v3 checksummed tag layouts. The kernel sets the
/// last three on a journal it mounts for a `metadata_csum` filesystem.
/// Once the log is clean they describe nothing on disk, so attaching
/// drops them (the kernel sets them again on its next mount).
const REPLAYABLE_JBD2_INCOMPAT: u32 = jbd2::JBD2_KNOWN_INCOMPAT;

// Superblock offsets of the journal-reference fields (`s_journal_uuid`,
// `s_journal_dev`), which the typed superblock carries in `raw`.
const SB_OFF_JOURNAL_UUID: usize = 0xD0;
const SB_OFF_JOURNAL_DEV: usize = 0xE4;

// Superblock offsets of `s_feature_incompat` and `s_checksum`.
const SB_OFF_INCOMPAT: usize = 0x60;
const SB_OFF_CHECKSUM: usize = 0x3FC;

// JBD2 superblock offsets not covered by `jbd2::JSB_OFF_*`.
const JSB_OFF_NR_USERS: usize = 0x40;
const JSB_OFF_CHECKSUM_TYPE: usize = 0x50;
const JSB_OFF_CHECKSUM: usize = 0xFC;
const JSB_OFF_USERS: usize = 0x100;

/// An external journal device attached to an [`Ext`].
pub(crate) struct AttachedJournal {
    /// Behind a `Mutex` only so `Ext` stays `Sync` and unwind-safe (a
    /// `Box<dyn BlockDevice>` is neither, and both are part of `Ext`'s
    /// public surface). Every use has `&mut`, so [`Self::dev`] reaches
    /// it through `get_mut` and never locks.
    cell: std::sync::Mutex<Box<dyn BlockDevice>>,
    pub(crate) uuid: [u8; 16],
}

impl AttachedJournal {
    pub(crate) fn new(dev: Box<dyn BlockDevice>, uuid: [u8; 16]) -> Self {
        Self {
            cell: std::sync::Mutex::new(dev),
            uuid,
        }
    }

    /// The journal device. A poisoned lock (a panic mid-commit) still
    /// hands it out: replay is what recovers from an interrupted commit.
    pub(crate) fn dev(&mut self) -> &mut Box<dyn BlockDevice> {
        self.cell
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn into_dev(self) -> Box<dyn BlockDevice> {
        self.cell
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl core::fmt::Debug for AttachedJournal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let size = self.cell.try_lock().ok().map(|d| d.total_size());
        f.debug_struct("AttachedJournal")
            .field("uuid", &self.uuid)
            .field("size", &size)
            .finish()
    }
}

/// The journal file for the image at `image`: the same path with
/// [`JOURNAL_FILE_SUFFIX`] appended (`disk.ext4` → `disk.ext4.journal`).
pub fn journal_path_for(image: &Path) -> PathBuf {
    let mut s = image.as_os_str().to_owned();
    s.push(JOURNAL_FILE_SUFFIX);
    PathBuf::from(s)
}

/// A generous journal size, in blocks, for a filesystem of
/// `fs_blocks` blocks: enough for a transaction rewriting every block of
/// the filesystem (plus its descriptors); at least [`MIN_JOURNAL_BLOCKS`],
/// at most 2^24. A session's journal file grows past it if a transaction
/// ever needs more.
pub fn default_journal_blocks(fs_blocks: u64) -> u32 {
    let want = fs_blocks + fs_blocks / 64 + 64;
    want.clamp(MIN_JOURNAL_BLOCKS as u64, MAX_DEFAULT_JOURNAL_BLOCKS) as u32
}

fn render_uuid(u: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes(*u).hyphenated().to_string()
}

/// Format `dev` as an external journal device with `block_size`-byte
/// blocks and journal UUID `uuid`, covering the whole device (the same
/// layout as `mke2fs -O journal_dev -b <block_size> -U <uuid>`). The
/// device is zeroed first, so no stale log block can be mistaken for a
/// transaction.
pub fn format_journal_device(
    dev: &mut dyn BlockDevice,
    block_size: u32,
    uuid: [u8; 16],
) -> Result<()> {
    if !(1024..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: journal block size {block_size} is not a power of two in 1024..=65536"
        )));
    }
    let bs = block_size as u64;
    let blocks = dev.total_size() / bs;
    let sb_block = jbd2::journal_dev_sb_block(block_size);
    let first = sb_block + 1;
    if blocks < first as u64 + MIN_JOURNAL_BLOCKS as u64 || blocks > u32::MAX as u64 {
        return Err(crate::Error::InvalidArgument(format!(
            "ext: external journal device of {blocks} blocks is out of range \
             (needs {} ..= {})",
            first as u64 + MIN_JOURNAL_BLOCKS as u64,
            u32::MAX
        )));
    }
    dev.zero_range(0, blocks * bs)?;

    // The ext superblock: just enough of one for the kernel, e2fsck and
    // dumpe2fs to recognise a journal device and read its geometry, as
    // mke2fs writes it (no groups, no inodes).
    let mut sb = [0u8; constants::SUPERBLOCK_SIZE];
    let put32 =
        |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put16 =
        |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    put32(&mut sb, 4, blocks as u32); // s_blocks_count
    put32(&mut sb, 20, u32::from(block_size == 1024)); // s_first_data_block
    put32(&mut sb, 24, block_size.trailing_zeros() - 10); // s_log_block_size
    put32(&mut sb, 28, block_size.trailing_zeros() - 10); // s_log_cluster_size
    put32(&mut sb, 32, block_size * 8); // s_blocks_per_group
    put32(&mut sb, 36, block_size * 8); // s_clusters_per_group
    put16(&mut sb, 56, constants::EXT2_MAGIC);
    put16(&mut sb, 58, constants::FS_VALID); // s_state
    put16(&mut sb, 60, 1); // s_errors = continue
    put32(&mut sb, 76, constants::REV_DYNAMIC); // s_rev_level
    put32(&mut sb, 84, constants::FIRST_INO_DYNAMIC); // s_first_ino
    put16(&mut sb, 88, 128); // s_inode_size
    put32(&mut sb, 96, feature::INCOMPAT_JOURNAL_DEV);
    sb[104..120].copy_from_slice(&uuid);
    dev.write_at(constants::SUPERBLOCK_OFFSET, &sb)?;

    // The JBD2 superblock: the log runs from the block after it to the
    // end of the device; no users until a filesystem attaches.
    let mut jsb = vec![0u8; block_size as usize];
    jsb[..12].copy_from_slice(&jbd2::encode_header(jbd2::JBD2_SUPERBLOCK_V2, 0));
    let put_be =
        |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_be_bytes());
    put_be(&mut jsb, jbd2::JSB_OFF_BLOCKSIZE, block_size);
    put_be(&mut jsb, jbd2::JSB_OFF_MAXLEN, blocks as u32);
    put_be(&mut jsb, jbd2::JSB_OFF_FIRST, first);
    put_be(&mut jsb, jbd2::JSB_OFF_SEQUENCE, 1);
    jsb[jbd2::JSB_OFF_UUID..jbd2::JSB_OFF_UUID + 16].copy_from_slice(&uuid);
    dev.write_at(sb_block as u64 * bs, &jsb)?;
    dev.sync()
}

/// Create a sparse journal file at `path` of `blocks` blocks (header
/// included), formatted by [`format_journal_device`] with a fresh random
/// UUID. An existing file is replaced.
pub fn create_journal_file(
    path: &Path,
    block_size: u32,
    blocks: u32,
) -> Result<crate::block::FileBackend> {
    let total = (blocks as u64 + jbd2::journal_dev_sb_block(block_size) as u64 + 1)
        .checked_mul(block_size as u64)
        .ok_or_else(|| crate::Error::InvalidArgument("ext: journal size overflows".into()))?;
    let mut dev = crate::block::FileBackend::create(path, total)?;
    format_journal_device(&mut dev, block_size, *crate::guid::new_v4().as_bytes())?;
    Ok(dev)
}

/// Validate `jdev` as an external journal device for a filesystem with
/// `block_size`-byte blocks. Returns its UUID and journal superblock.
fn read_journal_device(
    jdev: &mut dyn BlockDevice,
    block_size: u32,
) -> Result<([u8; 16], jbd2::JournalSuperblock)> {
    let bs = block_size as u64;
    let sb_block = jbd2::journal_dev_sb_block(block_size) as u64;
    if jdev.total_size() < (sb_block + 1) * bs {
        return Err(crate::Error::InvalidImage(
            "ext: external journal device is too small to hold its superblocks".into(),
        ));
    }
    let mut sb = [0u8; constants::SUPERBLOCK_SIZE];
    jdev.read_at(constants::SUPERBLOCK_OFFSET, &mut sb)?;
    let magic = u16::from_le_bytes([sb[56], sb[57]]);
    let incompat = u32::from_le_bytes(sb[96..100].try_into().unwrap());
    if magic != constants::EXT2_MAGIC || incompat & feature::INCOMPAT_JOURNAL_DEV == 0 {
        return Err(crate::Error::InvalidImage(
            "ext: not an external journal device (no ext superblock with journal_dev)".into(),
        ));
    }
    let log = u32::from_le_bytes(sb[24..28].try_into().unwrap());
    if log > 6 || 1024u32 << log != block_size {
        return Err(crate::Error::InvalidImage(format!(
            "ext: external journal block size (log {log}) does not match the \
             filesystem's {block_size}"
        )));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&sb[104..120]);

    let mut buf = vec![0u8; block_size as usize];
    jdev.read_at(sb_block * bs, &mut buf)?;
    let jsb = jbd2::JournalSuperblock::decode(&buf)?;
    if jsb.blocksize != block_size {
        return Err(crate::Error::InvalidImage(format!(
            "ext: journal blocksize {} != FS blocksize {block_size}",
            jsb.blocksize
        )));
    }
    if (jsb.first as u64) <= sb_block
        || jsb.first >= jsb.maxlen
        || jsb.maxlen as u64 * bs > jdev.total_size()
    {
        return Err(crate::Error::InvalidImage(format!(
            "ext: external journal geometry is inconsistent (first {}, maxlen {}, \
             device {} bytes)",
            jsb.first,
            jsb.maxlen,
            jdev.total_size()
        )));
    }
    Ok((uuid, jsb))
}

impl Ext {
    /// The UUID of the external journal this filesystem's superblock
    /// references (`has_journal` with `s_journal_inum == 0`), or `None`
    /// when it has no journal or an internal one.
    pub fn external_journal_uuid(&self) -> Option<[u8; 16]> {
        if self.sb.feature_compat & feature::COMPAT_HAS_JOURNAL == 0
            || self.sb.feature_incompat & feature::INCOMPAT_JOURNAL_DEV != 0
            || self.sb.journal_inum != 0
        {
            return None;
        }
        let mut u = [0u8; 16];
        u.copy_from_slice(&self.sb.raw[SB_OFF_JOURNAL_UUID..SB_OFF_JOURNAL_UUID + 16]);
        Some(u)
    }

    /// Whether an external journal device is attached (see
    /// [`Self::attach_external_journal`]).
    pub fn has_external_journal(&self) -> bool {
        self.ext_journal.is_some()
    }

    /// Whether the superblock says a journal must be replayed before the
    /// filesystem is consistent (`INCOMPAT_RECOVER`, "needs_recovery").
    pub fn needs_recovery(&self) -> bool {
        self.sb.feature_incompat & feature::INCOMPAT_RECOVER != 0
    }

    /// Attach `jdev`, an external journal device (see
    /// [`format_journal_device`]), and journal every later flush into it.
    ///
    /// If the superblock already references an external journal (the
    /// image was left attached, e.g. by a crash), `jdev` must carry that
    /// journal's UUID, and any committed transactions in it are replayed
    /// first; the return value says whether anything was replayed.
    /// Otherwise the superblock is pointed at `jdev`: `has_journal`,
    /// `s_journal_inum = 0`, `s_journal_uuid` = its UUID. Either way the
    /// superblocks are written before this returns, so a crash from here
    /// on leaves an image that names its journal.
    ///
    /// Refused when a journal is already attached, the image has an
    /// internal journal, or `jdev` is not a journal device for this
    /// filesystem's block size.
    ///
    /// If re-reading the volume after the replay fails, the log is
    /// already marked clean, so attaching again would re-read nothing:
    /// every later attach, write and flush on this handle then fails, as
    /// after [`Self::replay_pending_journal`], and the volume has to be
    /// opened again.
    pub fn attach_external_journal(
        &mut self,
        dev: &mut dyn BlockDevice,
        mut jdev: Box<dyn BlockDevice>,
    ) -> Result<bool> {
        self.check_not_stale_after_replay()?;
        if self.ext_journal.is_some() {
            return Err(crate::Error::InvalidArgument(
                "ext: an external journal is already attached".into(),
            ));
        }
        if self.sb.feature_incompat & feature::INCOMPAT_JOURNAL_DEV != 0 {
            return Err(crate::Error::Unsupported(
                "ext: image is itself an external journal device".into(),
            ));
        }
        if self.sb.feature_compat & feature::COMPAT_HAS_JOURNAL != 0 && self.sb.journal_inum != 0 {
            return Err(crate::Error::Unsupported(format!(
                "ext: image has an internal journal (inode {}); an external journal \
                 can only be attached to a journal-less image",
                self.sb.journal_inum
            )));
        }
        let bs = self.layout.block_size;
        let (uuid, jsb) = read_journal_device(jdev.as_mut(), bs)?;
        let referenced = self.external_journal_uuid();
        if let Some(want) = referenced
            && want != uuid
        {
            return Err(crate::Error::InvalidImage(format!(
                "ext: journal UUID mismatch: the image expects journal {}, the \
                 journal device is {}",
                render_uuid(&want),
                render_uuid(&uuid)
            )));
        }
        // A log this image does not reference belongs to some other
        // filesystem; replaying it would write that filesystem's blocks
        // over this one.
        if referenced.is_none() && jsb.start != 0 {
            return Err(crate::Error::InvalidArgument(format!(
                "ext: journal device {} holds unreplayed transactions of another \
                 filesystem",
                render_uuid(&uuid)
            )));
        }

        // A log in a format replay does not know (fast commits, async
        // commit blocks, ...) is refused before anything is written.
        if jsb.feature_incompat & !REPLAYABLE_JBD2_INCOMPAT != 0 {
            return Err(crate::Error::Unsupported(format!(
                "ext: external journal uses JBD2 incompat features {:#x} that this \
                 implementation cannot replay",
                jsb.feature_incompat & !REPLAYABLE_JBD2_INCOMPAT
            )));
        }

        // Replay whatever a crash left committed. A clean log is a no-op.
        let replayed =
            jbd2::replay_journal_from(self, dev, &mut JournalTarget::Device(jdev.as_mut()))?;
        if replayed {
            self.reload_after_replay(dev, Self::reload_after_external_replay)?;
        }

        // Re-read the (possibly just reset) journal superblock and claim it:
        // the kernel accepts an external journal with exactly one user, and
        // e2fsprogs records that user's filesystem UUID.
        let sb_idx = jbd2::journal_dev_sb_block(bs) as u64;
        let mut jsb_buf = vec![0u8; bs as usize];
        jdev.read_at(sb_idx * bs as u64, &mut jsb_buf)?;
        let jsb = jbd2::JournalSuperblock::decode(&jsb_buf)?;
        if jsb.start != 0 {
            // `s_start` set but no committed transaction behind it (the
            // crash fell inside the first commit): nothing to replay.
            // Start the next transaction on a fresh sequence number so no
            // block of the torn one can pass for part of it.
            jbd2::set_start(&mut jsb_buf, 0);
            jbd2::set_sequence(&mut jsb_buf, jsb.sequence.wrapping_add(1));
        }
        if jsb.feature_incompat & !ATTACHABLE_JBD2_INCOMPAT != 0 {
            // The log is empty, so its tag format is moot: switch it to the
            // classic tags this writer emits, and drop the superblock
            // checksum that came with the checksummed formats.
            let keep = jsb.feature_incompat & ATTACHABLE_JBD2_INCOMPAT;
            jsb_buf[jbd2::JSB_OFF_FEATURE_INCOMPAT..jbd2::JSB_OFF_FEATURE_INCOMPAT + 4]
                .copy_from_slice(&keep.to_be_bytes());
            jsb_buf[JSB_OFF_CHECKSUM_TYPE] = 0;
            jsb_buf[JSB_OFF_CHECKSUM..JSB_OFF_CHECKSUM + 4].fill(0);
        }
        jsb_buf[JSB_OFF_NR_USERS..JSB_OFF_NR_USERS + 4].copy_from_slice(&1u32.to_be_bytes());
        jsb_buf[JSB_OFF_USERS..JSB_OFF_USERS + 16].copy_from_slice(&self.sb.uuid);
        jdev.write_at(sb_idx * bs as u64, &jsb_buf)?;
        jdev.sync()?;

        self.sb.feature_compat |= feature::COMPAT_HAS_JOURNAL;
        self.sb.feature_incompat &= !feature::INCOMPAT_RECOVER;
        self.sb.journal_inum = 0;
        self.sb.raw[SB_OFF_JOURNAL_UUID..SB_OFF_JOURNAL_UUID + 16].copy_from_slice(&uuid);
        self.sb.raw[SB_OFF_JOURNAL_DEV..SB_OFF_JOURNAL_DEV + 4].fill(0);
        self.write_superblocks(dev)?;
        dev.sync()?;
        self.ext_journal = Some(AttachedJournal::new(jdev, uuid));
        Ok(replayed)
    }

    /// Settle and detach the external journal: flush (committing and
    /// checkpointing through the journal), then clear `has_journal`,
    /// `needs_recovery` and the journal UUID from the superblock, leaving
    /// a self-contained journal-less image. Returns the journal device
    /// (now unreferenced; the caller deletes it), or `None` when no
    /// journal was attached.
    pub fn detach_external_journal(
        &mut self,
        dev: &mut dyn BlockDevice,
    ) -> Result<Option<Box<dyn BlockDevice>>> {
        self.check_not_stale_after_replay()?;
        if self.ext_journal.is_none() {
            return Ok(None);
        }
        self.flush(dev)?;
        self.clear_journal_reference(dev)?;
        Ok(self.ext_journal.take().map(AttachedJournal::into_dev))
    }

    /// Drop the superblock's reference to an external journal and write
    /// the superblocks. Only sound when the log holds nothing to replay.
    fn clear_journal_reference(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        // It writes the superblocks from memory.
        self.check_not_stale_after_replay()?;
        self.sb.feature_compat &= !feature::COMPAT_HAS_JOURNAL;
        self.sb.feature_incompat &= !feature::INCOMPAT_RECOVER;
        self.sb.raw[SB_OFF_JOURNAL_UUID..SB_OFF_JOURNAL_UUID + 16].fill(0);
        self.sb.raw[SB_OFF_JOURNAL_DEV..SB_OFF_JOURNAL_DEV + 4].fill(0);
        self.write_superblocks(dev)?;
        dev.sync()
    }

    /// The error for an image that references an external journal which
    /// is not available.
    pub(crate) fn missing_external_journal_error(&self, what: &str) -> crate::Error {
        let uuid = self
            .external_journal_uuid()
            .map(|u| render_uuid(&u))
            .unwrap_or_default();
        crate::Error::InvalidImage(format!(
            "ext: the filesystem needs recovery from its external journal (UUID {uuid}), \
             but {what}. Restore the journal file next to the image (`<image>{JOURNAL_FILE_SUFFIX}`) \
             and open it again, or repair the image without it with \
             `e2fsck -fy <image>` (answer yes to clearing the journal), which loses the \
             interrupted transaction"
        ))
    }

    /// The error for flushing an image that references an external
    /// journal without having it attached: writing around the journal
    /// would leave the superblock naming a log that no longer matches.
    pub(crate) fn unattached_external_journal_error(&self) -> crate::Error {
        let uuid = self
            .external_journal_uuid()
            .map(|u| render_uuid(&u))
            .unwrap_or_default();
        crate::Error::InvalidImage(format!(
            "ext: the image references an external journal (UUID {uuid}) that is not \
             attached; attach it with Ext::attach_external_journal (or \
             extjournal::begin_session), or settle the image with extjournal::recover, \
             before writing"
        ))
    }

    /// Bring the in-memory state up to what replaying an external
    /// journal left on disk. An external commit carries the superblock
    /// (see [`Self::commit_external_journal`]), so a replayed grow
    /// changes the geometry: the superblock and the layout are re-read,
    /// not just the groups.
    pub(crate) fn reload_after_external_replay(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        let mut buf = [0u8; constants::SUPERBLOCK_SIZE];
        dev.read_at(constants::SUPERBLOCK_OFFSET, &mut buf)?;
        let sb = super::superblock::Superblock::decode(&buf)?;
        let old_blocks = self.sb.blocks_count;
        self.layout = super::layout::from_superblock(&sb)?;
        self.sb = sb;
        // The replay extended the device as far as the journaled blocks
        // go; the volume's last blocks (data, inode tables) may lie
        // further, and must be there before anything reads them.
        self.autogrow_after_replay(dev);
        if self.autogrow.as_ref().is_some_and(|a| a.device_can_grow()) {
            self.autogrow_sync_dev(dev)?;
        }
        let need = self.layout.blocks_count as u64 * self.layout.block_size as u64;
        if self.sb.blocks_count > old_blocks && need > dev.total_size() {
            return Err(crate::Error::InvalidImage(format!(
                "ext: after journal replay the filesystem spans {need} bytes, past the end \
                 of the device ({} bytes), which cannot grow; restore the image's length \
                 (e.g. `truncate -s {need} <image>`) and open it again",
                dev.total_size()
            )));
        }
        self.reload_groups_from_disk(dev)
    }

    /// Commit `images` as one transaction into the attached external
    /// journal, then checkpoint them to their home blocks and mark the
    /// log clean. The counterpart of the internal-journal commit in
    /// `flush_metadata`; the caller writes the superblocks afterwards.
    ///
    /// Unlike the internal journal, the transaction also carries the
    /// primary superblock, and the backups of groups appended since the
    /// last flush: a grow changes the block and inode counts together
    /// with the descriptors and bitmaps of the new groups, and a crash
    /// must replay all of it or none. The device already covers the new
    /// groups (`flush_metadata` extends it first), and that is made
    /// durable before the commit.
    pub(crate) fn commit_external_journal(
        &mut self,
        dev: &mut dyn BlockDevice,
        images: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        if images.is_empty() {
            return Ok(());
        }
        // Take the journal out of `self` for the duration, so it can be
        // borrowed mutably alongside `&self`.
        let mut att = self
            .ext_journal
            .take()
            .ok_or_else(|| self.missing_external_journal_error("no journal is attached"))?;
        let r = self.commit_external_inner(dev, att.dev().as_mut(), images);
        self.ext_journal = Some(att);
        r
    }

    /// The superblock blocks an external commit journals, each read from
    /// the device and patched: the primary, flagged `needs_recovery` as
    /// the kernel's journaled copy is, and the backups of groups that
    /// have none on disk yet.
    fn journaled_superblocks(&self, dev: &mut dyn BlockDevice) -> Result<Vec<(u32, Vec<u8>)>> {
        let bs = self.layout.block_size as u64;
        let mut out = Vec::new();
        let mut patch = |blk: u64, off: usize, sb_bytes: &[u8]| -> Result<()> {
            let mut buf = vec![0u8; bs as usize];
            dev.read_at(blk * bs, &mut buf)?;
            buf[off..off + sb_bytes.len()].copy_from_slice(sb_bytes);
            out.push((blk as u32, buf));
            Ok(())
        };
        let mut sb = self.sb.clone();
        sb.feature_incompat |= feature::INCOMPAT_RECOVER;
        patch(
            constants::SUPERBLOCK_OFFSET / bs,
            (constants::SUPERBLOCK_OFFSET % bs) as usize,
            &self.encode_sb(&sb),
        )?;
        // Backups never claim recovery; `write_superblocks` writes them
        // the same way once the commit is done.
        for gi in self.autogrow_unflushed_groups() {
            let g = self.layout.groups[gi];
            if gi == 0 || !g.has_superblock {
                continue;
            }
            let mut copy = self.sb.clone();
            copy.block_group_nr = gi as u16;
            patch(g.start_block as u64, 0, &self.encode_sb(&copy))?;
        }
        Ok(out)
    }

    fn commit_external_inner(
        &mut self,
        dev: &mut dyn BlockDevice,
        jdev: &mut dyn BlockDevice,
        images: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        let bs = self.layout.block_size;
        let sb_images = self.journaled_superblocks(dev)?;
        let total = images.len() + sb_images.len();
        // The log's format is only read below; size for the format with
        // the fewest tags per descriptor so the room made always suffices.
        let first_cap = jbd2::min_tag_capacity(bs, true);
        let next_cap = jbd2::min_tag_capacity(bs, false);
        let n_descs = if total <= first_cap {
            1
        } else {
            1 + (total - first_cap).div_ceil(next_cap)
        };
        // Descriptors, payload, commit block.
        let need = (n_descs + total + 1) as u64;
        // Unlike the internal journal, never fall back to writing around
        // the log: make room for the whole transaction, or refuse.
        ensure_journal_room(jdev, bs, need)?;

        // Ordered mode: file data written straight to the device, the
        // inode tables zeroed for new groups and the device's new length
        // must be durable before the metadata that relies on them is
        // committed.
        dev.sync()?;

        let mut jt = JournalTarget::Device(jdev);
        let sb_idx = jt.sb_index(bs);
        let mut jsb_buf = jt.read_block(self, dev, sb_idx)?;
        let jsb = jbd2::JournalSuperblock::decode(&jsb_buf)?;
        if jsb.blocksize != bs {
            return Err(crate::Error::InvalidImage(format!(
                "ext: journal blocksize {} != FS blocksize {bs}",
                jsb.blocksize
            )));
        }
        // Attaching replays and resets the log, and every commit below
        // ends by marking it clean; a dirty log here means someone else
        // wrote to it.
        if jsb.start != 0 {
            return Err(crate::Error::InvalidImage(format!(
                "ext: external journal has unreplayed transactions (s_start = {})",
                jsb.start
            )));
        }

        // The superblocks go last, in the log and in the checkpoint: the
        // on-disk superblock only shows a grown volume once every block
        // of the grow is in place.
        let blocks: Vec<jbd2::JournalBlock> = images
            .iter()
            .chain(sb_images.iter())
            .map(|(blk, bytes)| jbd2::JournalBlock {
                fs_block: *blk,
                bytes: bytes.clone(),
            })
            .collect();
        let tid = jsb.sequence;
        let start_idx = jsb.first;
        jbd2::write_transaction(
            self,
            dev,
            &mut jt,
            &mut jsb_buf,
            &jsb,
            start_idx,
            tid,
            &blocks,
            self.sb.wtime as u64,
            0,
        )?;
        jt.sync(dev)?;
        // The transaction is durable; point the log at it.
        jbd2::set_start(&mut jsb_buf, start_idx);
        jbd2::set_sequence(&mut jsb_buf, tid);
        jt.write_block(self, dev, sb_idx, &jsb_buf)?;
        jt.sync(dev)?;

        // Before touching any home block, flag the image as needing
        // recovery: the kernel only replays (rather than wipes) a journal
        // when `needs_recovery` is set, and it is what tells fstool and
        // e2fsck that the image is not consistent without the journal.
        // The flag goes on the superblock as it is on disk, not the
        // in-memory one: until the checkpoint lands, the disk must keep
        // describing the volume it holds (the old size, before a grow).
        self.set_on_disk_recover_flag(dev)?;
        dev.sync()?;

        // Checkpoint.
        write_block_images(dev, images, bs)?;
        write_block_images(dev, &sb_images, bs)?;
        dev.sync()?;

        // Mark the log clean; the caller's superblock write clears
        // `needs_recovery`.
        jbd2::set_start(&mut jsb_buf, 0);
        jbd2::set_sequence(&mut jsb_buf, tid.wrapping_add(1));
        jt.write_block(self, dev, sb_idx, &jsb_buf)?;
        jt.sync(dev)?;
        self.sb.feature_incompat &= !feature::INCOMPAT_RECOVER;
        Ok(())
    }

    /// Set `INCOMPAT_RECOVER` in the primary superblock on disk, leaving
    /// every other field as it is there. The internal-journal commit
    /// (`Ext::commit_journal_and_checkpoint`) uses it too.
    pub(super) fn set_on_disk_recover_flag(&self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.patch_on_disk_recover_flag(dev, true)
    }

    /// Clear `INCOMPAT_RECOVER` in the primary superblock on disk, leaving
    /// every other field as it is there. For a recovery that is complete
    /// with nothing to write back: [`Self::replay_pending_journal`] found
    /// the internal log clean under the flag and dropped it in memory
    /// (`fstool settle` uses this rather than a whole flush).
    ///
    /// Refused unless the internal log is clean on disk: clearing the
    /// flag over a dirty log would make Linux discard that log rather
    /// than replay it.
    pub fn clear_on_disk_recover_flag(&self, dev: &mut dyn BlockDevice) -> Result<()> {
        if !jbd2::internal_log_is_clean(self, dev)? {
            return Err(crate::Error::InvalidArgument(
                "ext: needs_recovery can only be cleared over a clean internal journal; \
                 replay the journal first"
                    .into(),
            ));
        }
        self.patch_on_disk_recover_flag(dev, false)
    }

    /// Whether the primary superblock on disk carries `INCOMPAT_RECOVER`.
    /// It can differ from this handle's copy: the internal-journal commit
    /// sets the flag on disk only, and a commit that failed inside its
    /// checkpoint leaves it there.
    pub(super) fn on_disk_recover_flag(&self, dev: &mut dyn BlockDevice) -> Result<bool> {
        let mut raw = [0u8; 4];
        dev.read_at(
            constants::SUPERBLOCK_OFFSET + SB_OFF_INCOMPAT as u64,
            &mut raw,
        )?;
        Ok(u32::from_le_bytes(raw) & feature::INCOMPAT_RECOVER != 0)
    }

    fn patch_on_disk_recover_flag(&self, dev: &mut dyn BlockDevice, set: bool) -> Result<()> {
        let mut raw = [0u8; constants::SUPERBLOCK_SIZE];
        dev.read_at(constants::SUPERBLOCK_OFFSET, &mut raw)?;
        let incompat = u32::from_le_bytes(
            raw[SB_OFF_INCOMPAT..SB_OFF_INCOMPAT + 4]
                .try_into()
                .unwrap(),
        );
        let incompat = if set {
            incompat | feature::INCOMPAT_RECOVER
        } else {
            incompat & !feature::INCOMPAT_RECOVER
        };
        raw[SB_OFF_INCOMPAT..SB_OFF_INCOMPAT + 4].copy_from_slice(&incompat.to_le_bytes());
        if self.has_metadata_csum() {
            let c = super::csum::superblock(&raw);
            raw[SB_OFF_CHECKSUM..SB_OFF_CHECKSUM + 4].copy_from_slice(&c.to_le_bytes());
        }
        dev.write_at(constants::SUPERBLOCK_OFFSET, &raw)
    }
}

/// Make the log of the journal device `jdev` hold at least `need` blocks
/// (one transaction: descriptors, payload and commit block), growing the
/// device when it is short. A session's journal file is sparse, so
/// growing it costs only the blocks a transaction writes. The log is
/// clean between commits, so its geometry can change: `s_maxlen` and the
/// device's own block count move together, as `mke2fs -O journal_dev`
/// would have written them for the larger size.
fn ensure_journal_room(jdev: &mut dyn BlockDevice, block_size: u32, need: u64) -> Result<()> {
    let bs = block_size as u64;
    let sb_idx = jbd2::journal_dev_sb_block(block_size) as u64;
    let mut jsb_buf = vec![0u8; block_size as usize];
    jdev.read_at(sb_idx * bs, &mut jsb_buf)?;
    let jsb = jbd2::JournalSuperblock::decode(&jsb_buf)?;
    let avail = jsb.maxlen.saturating_sub(jsb.first) as u64;
    if need <= avail {
        return Ok(());
    }
    let want = jsb.first as u64 + need;
    // Double rather than grow by the shortfall, so a session of growing
    // transactions does not regrow the file every flush.
    let new_maxlen = want.max(jsb.maxlen as u64 * 2).min(u32::MAX as u64);
    if want > new_maxlen || !jdev.can_grow() {
        return Err(crate::Error::Unsupported(format!(
            "ext: a transaction of {need} blocks does not fit the external journal \
             ({avail} blocks of log) and the journal device cannot grow; attach a \
             larger journal"
        )));
    }
    jdev.grow_to(new_maxlen * bs)?;
    jbd2::set_maxlen(&mut jsb_buf, new_maxlen as u32);
    jdev.write_at(sb_idx * bs, &jsb_buf)?;
    let mut count = [0u8; 4];
    count.copy_from_slice(&(new_maxlen as u32).to_le_bytes());
    // `s_blocks_count` of the journal device's ext superblock.
    jdev.write_at(constants::SUPERBLOCK_OFFSET + 4, &count)?;
    jdev.sync()
}

/// Recover an image whose superblock references an external journal (as
/// a crash leaves it) and settle it back to a plain journal-less image,
/// using the journal file at `journal_path`. Returns whether a transaction
/// was replayed.
///
/// A no-op for an image with no external journal. When the journal file
/// is missing, an image that `needs_recovery` is refused with an error
/// explaining how to repair it; one that does not (the crash fell between
/// two commits, so the log was clean) just has the reference dropped.
pub fn recover(ext: &mut Ext, dev: &mut dyn BlockDevice, journal_path: &Path) -> Result<bool> {
    ext.check_not_stale_after_replay()?;
    if ext.has_external_journal() {
        // Already attached: settle it.
        end_session(ext, dev, journal_path)?;
        return Ok(false);
    }
    let Some(_) = ext.external_journal_uuid() else {
        // Nothing references a journal; a file left at `journal_path` is
        // the leftover of a session that crashed while settling. Leave
        // alone anything that may be another filesystem's journal.
        remove_stale_journal(ext, journal_path, false)?;
        return Ok(false);
    };
    let replayed = attach_existing(ext, dev, journal_path)?;
    if ext.has_external_journal() {
        end_session(ext, dev, journal_path)?;
    }
    Ok(replayed)
}

/// Attach the journal file at `journal_path` that the superblock already
/// references, replaying it. A missing file is handled as [`recover`]
/// describes (in which case nothing is attached).
fn attach_existing(ext: &mut Ext, dev: &mut dyn BlockDevice, journal_path: &Path) -> Result<bool> {
    if !journal_path.exists() {
        if ext.needs_recovery() {
            return Err(ext.missing_external_journal_error(&format!(
                "the journal file {} does not exist",
                journal_path.display()
            )));
        }
        // Clean log: nothing in it the image depends on.
        ext.clear_journal_reference(dev)?;
        return Ok(false);
    }
    let j = crate::block::FileBackend::open(journal_path)?;
    ext.attach_external_journal(dev, Box::new(j))
}

/// Start a write session journaled into the file at `journal_path`.
///
/// First recovers a journal a crash left behind (as [`recover`] does,
/// keeping the recovered journal attached), then, if nothing is attached
/// yet, creates a fresh sparse journal file sized by
/// [`default_journal_blocks`] (at least 2^16 blocks for a volume that
/// grows on demand, whose current size says little about what a session
/// will write) and attaches it. A stale file left at `journal_path` by a
/// crash while settling is deleted first; a file there that may be
/// another filesystem's journal is refused rather than overwritten.
/// Returns whether a transaction was replayed. Close the session with
/// [`end_session`].
pub fn begin_session(
    ext: &mut Ext,
    dev: &mut dyn BlockDevice,
    journal_path: &Path,
) -> Result<bool> {
    ext.check_not_stale_after_replay()?;
    if ext.has_external_journal() {
        return Ok(false);
    }
    let mut replayed = false;
    if ext.external_journal_uuid().is_some() {
        replayed = attach_existing(ext, dev, journal_path)?;
    }
    if !ext.has_external_journal() {
        // About to put a fresh journal at `journal_path`: whatever is
        // there must be a stale leftover of this image, not a journal
        // some other filesystem still needs.
        remove_stale_journal(ext, journal_path, true)?;
        let bs = ext.layout.block_size;
        let blocks = session_journal_blocks(ext);
        let j = create_journal_file(journal_path, bs, blocks)?;
        ext.attach_external_journal(dev, Box::new(j))?;
    }
    Ok(replayed)
}

/// Least journal a session on a volume that grows on demand starts with:
/// 2^16 blocks (256 MiB at 4 KiB, sparse). The volume's size at session
/// start says little about the transactions to come, and a commit grows
/// the file further when one does not fit.
const AUTOGROW_SESSION_JOURNAL_BLOCKS: u64 = 1 << 16;

/// Journal size for a new session on `ext`: [`default_journal_blocks`]
/// of the volume, or of [`AUTOGROW_SESSION_JOURNAL_BLOCKS`] for a small
/// volume that grows on demand.
fn session_journal_blocks(ext: &Ext) -> u32 {
    let mut fs_blocks = ext.sb.blocks_count as u64;
    if ext.is_autogrow() {
        fs_blocks = fs_blocks.max(AUTOGROW_SESSION_JOURNAL_BLOCKS);
    }
    default_journal_blocks(fs_blocks)
}

/// What a file at an image's journal path holds, for an image whose
/// superblock names no journal.
#[derive(Debug, PartialEq, Eq)]
enum StaleJournal {
    /// No file.
    Absent,
    /// Safe to delete: a journal device with a clean log, one claimed by
    /// this filesystem (which no longer references it, so its log is
    /// obsolete), or a file whose headers were never written (a crash
    /// while it was being created).
    Stale,
    /// A journal device with unreplayed transactions of another
    /// filesystem, or a file that is not a journal device at all.
    Foreign(String),
}

fn classify_journal_file(ext: &Ext, path: &Path) -> Result<StaleJournal> {
    if !path.exists() {
        return Ok(StaleJournal::Absent);
    }
    let mut dev = crate::block::FileBackend::open_read_only(path)?;
    let size = dev.total_size();
    // The ext superblock and, for any block size, the JBD2 one.
    let head_len = size.min(3 * 65536) as usize;
    let mut head = vec![0u8; head_len];
    dev.read_at(0, &mut head)?;
    if head.iter().all(|&b| b == 0) {
        return Ok(StaleJournal::Stale);
    }
    let foreign = |why: &str| Ok(StaleJournal::Foreign(format!("{} {why}", path.display())));
    let sb_end = constants::SUPERBLOCK_OFFSET as usize + constants::SUPERBLOCK_SIZE;
    if head.len() < sb_end {
        return foreign("is not an external journal device");
    }
    let sb = &head[constants::SUPERBLOCK_OFFSET as usize..sb_end];
    let magic = u16::from_le_bytes([sb[56], sb[57]]);
    let incompat = u32::from_le_bytes(sb[96..100].try_into().unwrap());
    let log = u32::from_le_bytes(sb[24..28].try_into().unwrap());
    if magic != constants::EXT2_MAGIC || incompat & feature::INCOMPAT_JOURNAL_DEV == 0 || log > 6 {
        return foreign("is not an external journal device");
    }
    let bs = 1024u32 << log;
    let off = jbd2::journal_dev_sb_block(bs) as usize * bs as usize;
    let Some(jsb_buf) = head.get(off..off + bs as usize) else {
        return foreign("is a truncated external journal device");
    };
    let Ok(jsb) = jbd2::JournalSuperblock::decode(jsb_buf) else {
        return foreign("has no valid journal superblock");
    };
    if jsb.start == 0 {
        return Ok(StaleJournal::Stale);
    }
    let users = u32::from_be_bytes(
        jsb_buf[JSB_OFF_NR_USERS..JSB_OFF_NR_USERS + 4]
            .try_into()
            .unwrap(),
    )
    .min(48) as usize;
    let ours = (0..users).any(|i| {
        let at = JSB_OFF_USERS + i * 16;
        jsb_buf.get(at..at + 16) == Some(&ext.sb.uuid[..])
    });
    if ours {
        return Ok(StaleJournal::Stale);
    }
    foreign("holds unreplayed transactions of another filesystem")
}

/// Delete a stale journal file at `path` left by a session that crashed
/// after dropping the superblock's reference and before deleting the
/// file. Only for an image whose superblock names no journal. A file
/// that is not provably stale is left in place, and with `strict` (the
/// caller is about to create a journal there) refused with an error.
fn remove_stale_journal(ext: &Ext, path: &Path, strict: bool) -> Result<()> {
    debug_assert!(ext.external_journal_uuid().is_none());
    match classify_journal_file(ext, path)? {
        StaleJournal::Absent => Ok(()),
        StaleJournal::Stale => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        },
        StaleJournal::Foreign(why) if strict => Err(crate::Error::InvalidArgument(format!(
            "ext: cannot create this image's journal file: {why}; move it out of the way"
        ))),
        StaleJournal::Foreign(_) => Ok(()),
    }
}

/// End a write session: flush, detach the journal (leaving a journal-less
/// image) and delete the journal file at `journal_path`.
pub fn end_session(ext: &mut Ext, dev: &mut dyn BlockDevice, journal_path: &Path) -> Result<()> {
    if let Some(j) = ext.detach_external_journal(dev)? {
        drop(j);
        match std::fs::remove_file(journal_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Open the ext image on `dev` and settle it: recover and detach any
/// external journal it references (see [`recover`]). For a caller that
/// has already closed its session's handle — e.g. after a FUSE unmount —
/// and wants the image left self-contained. Returns whether a
/// transaction was replayed.
pub fn settle_image(dev: &mut dyn BlockDevice, journal_path: &Path) -> Result<bool> {
    let mut ext = Ext::open(dev)?;
    recover(&mut ext, dev, journal_path)
}

/// A crash that stops the filesystem device and its journal device at the
/// same moment. `CrashInject` crashes one device; a commit that goes on
/// writing to the other (here: marking the external log clean after the
/// dropped checkpoint) would leave a pair no real crash can produce.
#[cfg(test)]
pub(crate) mod crash_pair {
    use crate::Result;
    use crate::block::BlockDevice;
    use crate::io::{self, Read, Seek, SeekFrom, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// One device of a crashing pair: drops every write (and sync) once
    /// the shared flag is set. The [`Linked::leader`] sets it when its
    /// write budget runs out.
    pub(crate) struct Linked<B: BlockDevice> {
        inner: B,
        crashed: Arc<AtomicBool>,
        writes_left: Option<u64>,
    }

    impl<B: BlockDevice> Linked<B> {
        /// A device that lets `writes` writes through, then crashes the
        /// pair.
        pub(crate) fn leader(inner: B, writes: u64, crashed: Arc<AtomicBool>) -> Self {
            Self {
                inner,
                crashed,
                writes_left: Some(writes),
            }
        }

        /// A device that stops when its leader crashes.
        pub(crate) fn follower(inner: B, crashed: Arc<AtomicBool>) -> Self {
            Self {
                inner,
                crashed,
                writes_left: None,
            }
        }

        pub(crate) fn into_inner(self) -> B {
            self.inner
        }

        /// Whether a write may go through, spending one of the budget.
        fn admit(&mut self) -> bool {
            if self.crashed.load(Ordering::SeqCst) {
                return false;
            }
            if let Some(n) = self.writes_left.as_mut() {
                if *n == 0 {
                    self.crashed.store(true, Ordering::SeqCst);
                    return false;
                }
                *n -= 1;
            }
            true
        }
    }

    impl<B: BlockDevice> Read for Linked<B> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl<B: BlockDevice> Write for Linked<B> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.admit() {
                return Ok(buf.len());
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    impl<B: BlockDevice> Seek for Linked<B> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl<B: BlockDevice> BlockDevice for Linked<B> {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }
        fn sync(&mut self) -> Result<()> {
            if self.crashed.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.inner.sync()
        }
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            if !self.admit() {
                return Ok(());
            }
            self.inner.write_at(offset, buf)
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.inner.read_at(offset, buf)
        }
        fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
            if !self.admit() {
                return Ok(());
            }
            self.inner.zero_range(offset, len)
        }
        fn can_grow(&self) -> bool {
            self.inner.can_grow()
        }
        fn max_size(&self) -> Option<u64> {
            self.inner.max_size()
        }
        // Growth only adds zeros; refusing it after the crash would turn
        // the rest of the run into errors instead of silent loss.
        fn grow_to(&mut self, new_size: u64) -> Result<()> {
            self.inner.grow_to(new_size)
        }
    }

    /// Everything on `dev`, as a fresh (uncrashed) memory device.
    pub(crate) fn snapshot(dev: &mut dyn BlockDevice) -> crate::block::MemoryBackend {
        let mut bytes = vec![0u8; dev.total_size() as usize];
        dev.read_at(0, &mut bytes).unwrap();
        crate::block::MemoryBackend::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::crash_pair::{Linked, snapshot};
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::ext::regress::{FailRead, changes_not_refused_as_stale};
    use crate::fs::ext::{FormatOpts, FsKind};
    use crate::fs::{FileMeta, FileSource, Filesystem};

    const BS: u32 = 1024;

    /// A freshly formatted external-journal-mode ext4 on a memory device.
    fn fresh_fs() -> (Ext, MemoryBackend) {
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: BS,
            blocks_count: 8192,
            inodes_count: 256,
            uuid: [0x5A; 16],
            external_journal: true,
            ..FormatOpts::default()
        };
        let mut dev = MemoryBackend::new(opts.blocks_count as u64 * BS as u64);
        let ext = Ext::format_with(&mut dev, &opts).unwrap();
        (ext, dev)
    }

    fn journal_dev(uuid: u8) -> MemoryBackend {
        let mut j = MemoryBackend::new(2048 * BS as u64);
        format_journal_device(&mut j, BS, [uuid; 16]).unwrap();
        j
    }

    fn put_file(ext: &mut Ext, dev: &mut dyn BlockDevice, name: &str, body: &[u8]) {
        ext.create_file(
            dev,
            Path::new(name),
            FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(body.to_vec())),
                len: body.len() as u64,
            },
            FileMeta::default(),
        )
        .unwrap();
    }

    fn get_file(ext: &mut Ext, dev: &mut dyn BlockDevice, name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut ext.read_file(dev, Path::new(name)).unwrap(), &mut out)
            .unwrap();
        out
    }

    fn jsb_of(jdev: &mut dyn BlockDevice) -> jbd2::JournalSuperblock {
        let mut buf = vec![0u8; BS as usize];
        jdev.read_at(jbd2::journal_dev_sb_block(BS) as u64 * BS as u64, &mut buf)
            .unwrap();
        jbd2::JournalSuperblock::decode(&buf).unwrap()
    }

    fn on_disk_sb(dev: &mut dyn BlockDevice) -> crate::fs::ext::superblock::Superblock {
        let mut buf = [0u8; constants::SUPERBLOCK_SIZE];
        dev.read_at(constants::SUPERBLOCK_OFFSET, &mut buf).unwrap();
        crate::fs::ext::superblock::Superblock::decode(&buf).unwrap()
    }

    #[test]
    fn external_mode_format_has_no_journal() {
        let (ext, mut dev) = fresh_fs();
        assert_eq!(ext.sb.journal_inum, 0);
        let sb = on_disk_sb(&mut dev);
        assert_eq!(sb.feature_compat & feature::COMPAT_HAS_JOURNAL, 0);
        assert_eq!(sb.journal_inum, 0);
    }

    #[test]
    fn journal_device_layout_matches_mke2fs() {
        let mut j = journal_dev(0x11);
        let mut sb = [0u8; constants::SUPERBLOCK_SIZE];
        j.read_at(constants::SUPERBLOCK_OFFSET, &mut sb).unwrap();
        assert_eq!(u16::from_le_bytes([sb[56], sb[57]]), constants::EXT2_MAGIC);
        assert_ne!(
            u32::from_le_bytes(sb[96..100].try_into().unwrap()) & feature::INCOMPAT_JOURNAL_DEV,
            0
        );
        assert_eq!(&sb[104..120], &[0x11; 16]);
        let jsb = jsb_of(&mut j);
        assert_eq!(jsb.blocksize, BS);
        assert_eq!(jsb.maxlen, 2048);
        // 1 KiB blocks: ext superblock in block 1, JBD2 superblock in
        // block 2, log from block 3.
        assert_eq!(jsb.first, 3);
        assert_eq!(jsb.start, 0);
        assert_eq!(jsb.uuid, [0x11; 16]);
    }

    #[test]
    fn attach_references_the_journal_and_commits_through_it() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x22)))
            .unwrap();
        let sb = on_disk_sb(&mut dev);
        assert_ne!(sb.feature_compat & feature::COMPAT_HAS_JOURNAL, 0);
        assert_eq!(sb.journal_inum, 0);
        assert_eq!(
            &sb.raw[SB_OFF_JOURNAL_UUID..SB_OFF_JOURNAL_UUID + 16],
            &[0x22; 16]
        );
        assert_eq!(ext.external_journal_uuid(), Some([0x22; 16]));

        put_file(&mut ext, &mut dev, "/a.txt", b"hello journal");
        ext.flush(&mut dev).unwrap();

        // The flush went through the journal: the log advanced one
        // transaction and was left clean, and needs_recovery is clear.
        let att = ext.ext_journal.as_mut().unwrap();
        let jsb = jsb_of(att.dev().as_mut());
        assert_eq!(jsb.start, 0);
        assert_eq!(jsb.sequence, 2);
        let mut desc = vec![0u8; BS as usize];
        att.dev()
            .read_at(jsb.first as u64 * BS as u64, &mut desc)
            .unwrap();
        assert_eq!(
            u32::from_be_bytes(desc[0..4].try_into().unwrap()),
            jbd2::JBD2_MAGIC
        );
        assert_eq!(
            u32::from_be_bytes(desc[4..8].try_into().unwrap()),
            jbd2::JBD2_DESCRIPTOR_BLOCK
        );
        // Claimed by exactly this filesystem.
        let mut jsb_buf = vec![0u8; BS as usize];
        att.dev().read_at(2 * BS as u64, &mut jsb_buf).unwrap();
        assert_eq!(
            u32::from_be_bytes(jsb_buf[0x40..0x44].try_into().unwrap()),
            1
        );
        assert_eq!(&jsb_buf[0x100..0x110], &[0x5A; 16]);
        let sb = on_disk_sb(&mut dev);
        assert_eq!(sb.feature_incompat & feature::INCOMPAT_RECOVER, 0);

        let mut re = Ext::open(&mut dev).unwrap();
        assert_eq!(get_file(&mut re, &mut dev, "/a.txt"), b"hello journal");
    }

    /// Crash after the transaction is in the journal and `needs_recovery`
    /// is on disk, before any home block is checkpointed: replaying the
    /// external journal on attach brings the file back.
    fn crashed_image() -> (MemoryBackend, Box<dyn BlockDevice>) {
        let (mut ext, mut dev) = fresh_fs();
        let crashed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let j = Linked::follower(journal_dev(0x33), crashed.clone());
        ext.attach_external_journal(&mut dev, Box::new(j)).unwrap();
        put_file(&mut ext, &mut dev, "/crash.txt", b"survives the crash");
        // The first main-device write of the flush is the superblock
        // carrying needs_recovery; the machine stops right after it, the
        // journal device included.
        let mut cdev = Linked::leader(dev, 1, crashed.clone());
        ext.flush(&mut cdev).unwrap();
        assert!(crashed.load(std::sync::atomic::Ordering::SeqCst));
        let mut jdev = ext.ext_journal.take().unwrap().into_dev();
        (cdev.into_inner(), Box::new(snapshot(jdev.as_mut())))
    }

    #[test]
    fn replay_from_external_journal_after_crash() {
        let (mut dev, mut jdev) = crashed_image();
        let sb = on_disk_sb(&mut dev);
        assert_ne!(sb.feature_incompat & feature::INCOMPAT_RECOVER, 0);
        assert_ne!(jsb_of(jdev.as_mut()).start, 0);

        let mut ext = Ext::open(&mut dev).unwrap();
        assert!(ext.needs_recovery());
        // Without the journal, a write must not go around it.
        assert!(ext.replay_pending_journal(&mut dev).is_err());
        assert!(ext.flush(&mut dev).is_err());

        let replayed = ext.attach_external_journal(&mut dev, jdev).unwrap();
        assert!(replayed);
        assert!(!ext.needs_recovery());
        assert_eq!(
            get_file(&mut ext, &mut dev, "/crash.txt"),
            b"survives the crash"
        );
        let jdev = ext.detach_external_journal(&mut dev).unwrap().unwrap();
        drop(jdev);
        let mut re = Ext::open(&mut dev).unwrap();
        assert_eq!(
            get_file(&mut re, &mut dev, "/crash.txt"),
            b"survives the crash"
        );
    }

    /// Attaching replays the log and marks it clean, then re-reads the
    /// volume. When that re-read fails, attaching the same journal again
    /// replays and re-reads nothing: it must be refused, and so must
    /// every write, or files would be given the blocks and inodes the
    /// replay put in use.
    #[test]
    fn a_failed_reread_while_attaching_refuses_the_handle() {
        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("j");
        let (dev, mut j) = crashed_image();
        let mut log = vec![0u8; j.total_size() as usize];
        j.read_at(0, &mut log).unwrap();
        std::fs::write(&jpath, &log).unwrap();
        let journal = || Box::new(crate::block::FileBackend::open(&jpath).unwrap());

        let mut dev = FailRead {
            inner: dev,
            bytes: 0..0,
        };
        let mut ext = Ext::open(&mut dev).unwrap();
        let gdt = ext.layout.gdt_block_locations(0)[0] as u64 * BS as u64;
        dev.bytes = gdt..gdt + BS as u64;
        let err = ext
            .attach_external_journal(&mut dev, journal())
            .unwrap_err();
        assert!(err.to_string().contains("injected read error"), "{err}");
        dev.bytes = 0..0;
        // The log is clean now: nothing is left to replay.
        assert_eq!(jsb_of(journal().as_mut()).start, 0);

        // The same handle, used again.
        let again = ext.attach_external_journal(&mut dev, journal());
        let attached = ext.has_external_journal();
        let mut create = |dev: &mut FailRead, name: &str| {
            let body = FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(b"another file's body")),
                len: 19,
            };
            ext.create_file(dev, Path::new(name), body, FileMeta::default())
        };
        let created = create(&mut dev, "/other.txt");
        let flushed = ext.flush(&mut dev);
        let begun = begin_session(&mut ext, &mut dev, &jpath);
        let recovered = recover(&mut ext, &mut dev, &jpath);
        // Nor is the journal reference dropped without the journal.
        let cleared = ext.clear_journal_reference(&mut dev);

        // A new handle reads the replayed volume and writes to it.
        let mut dev = dev.inner;
        let mut re = Ext::open(&mut dev).unwrap();
        recover(&mut re, &mut dev, &jpath).unwrap();
        assert_eq!(
            get_file(&mut re, &mut dev, "/crash.txt"),
            b"survives the crash",
            "the replayed file was overwritten"
        );
        assert!(!attached);
        for r in [again.map(drop), created, flushed, begun.map(drop)] {
            let err = r.unwrap_err().to_string();
            assert!(err.contains("open the volume again"), "{err}");
        }
        assert!(recovered.is_err() && cleared.is_err());
        let accepted = changes_not_refused_as_stale(&mut ext, &mut dev, "/crash.txt");
        assert!(accepted.is_empty(), "not refused: {accepted:#?}");
        put_file(&mut re, &mut dev, "/after.txt", b"fresh");
        re.flush(&mut dev).unwrap();
        let mut re = Ext::open(&mut dev).unwrap();
        assert_eq!(
            get_file(&mut re, &mut dev, "/crash.txt"),
            b"survives the crash"
        );
        assert_eq!(get_file(&mut re, &mut dev, "/after.txt"), b"fresh");
    }

    #[test]
    fn attach_refuses_a_journal_with_another_uuid() {
        let (mut dev, _jdev) = crashed_image();
        let mut ext = Ext::open(&mut dev).unwrap();
        let err = ext
            .attach_external_journal(&mut dev, Box::new(journal_dev(0x44)))
            .unwrap_err();
        assert!(err.to_string().contains("UUID mismatch"), "{err}");
        assert!(!ext.has_external_journal());
        // Nothing was changed: still waiting for its own journal.
        assert_ne!(
            on_disk_sb(&mut dev).feature_incompat & feature::INCOMPAT_RECOVER,
            0
        );
    }

    #[test]
    fn missing_journal_file_is_refused_when_recovery_is_needed() {
        let (mut dev, _jdev) = crashed_image();
        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("disk.ext4.journal");
        let mut ext = Ext::open(&mut dev).unwrap();
        let err = recover(&mut ext, &mut dev, &jpath).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("does not exist"), "{msg}");
        assert!(msg.contains("e2fsck"), "{msg}");
        let err = begin_session(&mut ext, &mut dev, &jpath).unwrap_err();
        assert!(err.to_string().contains("e2fsck"));
        assert!(!jpath.exists(), "no fresh journal may replace the lost one");
    }

    #[test]
    fn missing_clean_journal_just_drops_the_reference() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x55)))
            .unwrap();
        put_file(&mut ext, &mut dev, "/b.txt", b"clean");
        ext.flush(&mut dev).unwrap();
        drop(ext); // "crash" between two flushes: the log is clean

        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("gone.journal");
        let mut ext = Ext::open(&mut dev).unwrap();
        assert!(!ext.needs_recovery());
        assert!(!recover(&mut ext, &mut dev, &jpath).unwrap());
        let sb = on_disk_sb(&mut dev);
        assert_eq!(sb.feature_compat & feature::COMPAT_HAS_JOURNAL, 0);
        assert_eq!(get_file(&mut ext, &mut dev, "/b.txt"), b"clean");
    }

    #[test]
    fn detach_leaves_a_journal_less_superblock() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x66)))
            .unwrap();
        put_file(&mut ext, &mut dev, "/c.txt", b"settled");
        // Detach flushes the pending file through the journal first.
        let mut jdev = ext.detach_external_journal(&mut dev).unwrap().unwrap();
        assert_eq!(jsb_of(jdev.as_mut()).sequence, 2);
        assert!(!ext.has_external_journal());
        assert!(ext.detach_external_journal(&mut dev).unwrap().is_none());

        let sb = on_disk_sb(&mut dev);
        assert_eq!(sb.feature_compat & feature::COMPAT_HAS_JOURNAL, 0);
        assert_eq!(sb.feature_incompat & feature::INCOMPAT_RECOVER, 0);
        assert_eq!(sb.journal_inum, 0);
        assert!(
            sb.raw[SB_OFF_JOURNAL_UUID..SB_OFF_JOURNAL_UUID + 16]
                .iter()
                .all(|&b| b == 0)
        );
        assert!(
            sb.raw[SB_OFF_JOURNAL_DEV..SB_OFF_JOURNAL_DEV + 4]
                .iter()
                .all(|&b| b == 0)
        );
        let mut re = Ext::open(&mut dev).unwrap();
        assert_eq!(re.external_journal_uuid(), None);
        assert_eq!(get_file(&mut re, &mut dev, "/c.txt"), b"settled");
        // A plain image flushes without any journal.
        put_file(&mut re, &mut dev, "/d.txt", b"plain");
        re.flush(&mut dev).unwrap();
    }

    #[test]
    fn session_creates_and_deletes_the_sibling_file() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("disk.ext4");
        let jpath = journal_path_for(&image);
        assert_eq!(jpath, dir.path().join("disk.ext4.journal"));

        let (mut ext, mut dev) = fresh_fs();
        assert!(!begin_session(&mut ext, &mut dev, &jpath).unwrap());
        assert!(jpath.exists());
        assert!(ext.has_external_journal());
        put_file(&mut ext, &mut dev, "/e.txt", b"session");
        ext.flush(&mut dev).unwrap();
        end_session(&mut ext, &mut dev, &jpath).unwrap();
        assert!(!jpath.exists());
        assert_eq!(
            on_disk_sb(&mut dev).feature_compat & feature::COMPAT_HAS_JOURNAL,
            0
        );

        // A second session after a crash-free close starts a new journal.
        let mut ext = Ext::open(&mut dev).unwrap();
        begin_session(&mut ext, &mut dev, &jpath).unwrap();
        assert!(jpath.exists());
        drop(ext); // closed without settling
        assert!(settle_image(&mut dev, &jpath).is_ok());
        assert!(!jpath.exists());
        let mut re = Ext::open(&mut dev).unwrap();
        assert_eq!(re.external_journal_uuid(), None);
        assert_eq!(get_file(&mut re, &mut dev, "/e.txt"), b"session");
    }

    #[test]
    fn attach_refuses_an_internal_journal_image() {
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: BS,
            blocks_count: 8192,
            inodes_count: 256,
            ..FormatOpts::default()
        };
        let mut dev = MemoryBackend::new(opts.blocks_count as u64 * BS as u64);
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        assert!(
            ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x77)))
                .is_err()
        );
    }

    #[test]
    fn default_journal_size_is_generous_and_bounded() {
        assert_eq!(default_journal_blocks(10), MIN_JOURNAL_BLOCKS);
        assert!(default_journal_blocks(100_000) > 100_000);
        assert_eq!(default_journal_blocks(u32::MAX as u64), 1 << 24);
    }

    /// `n` block images in the free tail of `fresh_fs`'s volume.
    fn scratch_images(n: u32) -> Vec<(u32, Vec<u8>)> {
        (0..n)
            .map(|i| (4000 + i, vec![(i % 200) as u8 + 1; BS as usize]))
            .collect()
    }

    #[test]
    fn journal_grows_for_a_transaction_that_does_not_fit() {
        let (mut ext, mut dev) = fresh_fs();
        let mut j = MemoryBackend::growable();
        j.grow_to(1100 * BS as u64).unwrap();
        format_journal_device(&mut j, BS, [0x88; 16]).unwrap();
        ext.attach_external_journal(&mut dev, Box::new(j)).unwrap();

        let images = scratch_images(1500);
        ext.commit_external_journal(&mut dev, &images).unwrap();
        // Journaled, not written around the log: the journal grew to hold
        // the transaction, its two headers agree on the new size, and
        // the log advanced one transaction and is clean.
        let att = ext.ext_journal.as_mut().unwrap();
        let jsb = jsb_of(att.dev().as_mut());
        assert!(
            jsb.maxlen as u64 >= jsb.first as u64 + 1500 + 2,
            "{}",
            jsb.maxlen
        );
        assert_eq!(att.dev().total_size(), jsb.maxlen as u64 * BS as u64);
        let mut sb = [0u8; constants::SUPERBLOCK_SIZE];
        att.dev()
            .read_at(constants::SUPERBLOCK_OFFSET, &mut sb)
            .unwrap();
        assert_eq!(u32::from_le_bytes(sb[4..8].try_into().unwrap()), jsb.maxlen);
        assert_eq!(jsb.start, 0);
        assert_eq!(jsb.sequence, 2);
        let (_, jsb_again) = read_journal_device(att.dev().as_mut(), BS).unwrap();
        assert_eq!(jsb_again.maxlen, jsb.maxlen);
        for (blk, bytes) in [&images[0], &images[1499]] {
            let mut got = vec![0u8; BS as usize];
            dev.read_at(*blk as u64 * BS as u64, &mut got).unwrap();
            assert_eq!(&got, bytes);
        }
    }

    #[test]
    fn transaction_too_big_for_a_fixed_journal_is_refused() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x89)))
            .unwrap();
        let images = scratch_images(3000);
        let err = ext.commit_external_journal(&mut dev, &images).unwrap_err();
        assert!(err.to_string().contains("cannot grow"), "{err}");
        // Nothing went around the log.
        let mut got = vec![0xFFu8; BS as usize];
        dev.read_at(4000 * BS as u64, &mut got).unwrap();
        assert!(got.iter().all(|&b| b == 0));
    }

    #[test]
    fn commit_journals_the_superblock() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x8A)))
            .unwrap();
        put_file(&mut ext, &mut dev, "/s.txt", b"sb");
        ext.flush(&mut dev).unwrap();
        // The transaction's last tag is the primary superblock (block 1
        // with 1 KiB blocks), flagged needs_recovery like the kernel's.
        let att = ext.ext_journal.as_mut().unwrap();
        let jsb = jsb_of(att.dev().as_mut());
        let mut desc = vec![0u8; BS as usize];
        att.dev()
            .read_at(jsb.first as u64 * BS as u64, &mut desc)
            .unwrap();
        let (tags, _) = jbd2::parse_descriptor_tags(&desc, BS, jsb.feature_incompat).unwrap();
        let last = tags.last().unwrap();
        assert_eq!(last.fs_block, 1);
        let mut payload = vec![0u8; BS as usize];
        let at = jsb.first as u64 + tags.len() as u64;
        att.dev().read_at(at * BS as u64, &mut payload).unwrap();
        let sb = crate::fs::ext::superblock::Superblock::decode(
            payload[..constants::SUPERBLOCK_SIZE].try_into().unwrap(),
        )
        .unwrap();
        assert_ne!(sb.feature_incompat & feature::INCOMPAT_RECOVER, 0);
        assert_eq!(sb.free_inodes_count, ext.sb.free_inodes_count);
    }

    /// A session that crashed while settling: the superblock no longer
    /// names the journal, but the file is still there.
    fn crashed_while_settling(jpath: &Path) -> (Ext, MemoryBackend) {
        let (mut ext, mut dev) = fresh_fs();
        begin_session(&mut ext, &mut dev, jpath).unwrap();
        put_file(&mut ext, &mut dev, "/kept.txt", b"kept");
        drop(ext.detach_external_journal(&mut dev).unwrap());
        assert!(jpath.exists());
        let ext = Ext::open(&mut dev).unwrap();
        assert_eq!(ext.external_journal_uuid(), None);
        (ext, dev)
    }

    fn file_uuid(path: &Path) -> [u8; 16] {
        let mut j = crate::block::FileBackend::open_read_only(path).unwrap();
        read_journal_device(&mut j, BS).unwrap().0
    }

    #[test]
    fn recover_deletes_a_stale_journal_file() {
        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("disk.ext4.journal");
        let (mut ext, mut dev) = crashed_while_settling(&jpath);
        assert!(!recover(&mut ext, &mut dev, &jpath).unwrap());
        assert!(!jpath.exists());
        assert_eq!(get_file(&mut ext, &mut dev, "/kept.txt"), b"kept");
    }

    #[test]
    fn begin_session_replaces_a_stale_journal_file() {
        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("disk.ext4.journal");
        let (mut ext, mut dev) = crashed_while_settling(&jpath);
        let stale = file_uuid(&jpath);
        begin_session(&mut ext, &mut dev, &jpath).unwrap();
        // The session owns the file's exclusive lock. Inspect its on-disk
        // header via that handle, as a second open must be refused.
        let journal = ext.ext_journal.as_mut().unwrap().dev();
        let fresh = read_journal_device(journal.as_mut(), BS).unwrap().0;
        assert_ne!(stale, fresh);
        assert_eq!(ext.external_journal_uuid(), Some(fresh));
        end_session(&mut ext, &mut dev, &jpath).unwrap();
        assert!(!jpath.exists());
    }

    #[test]
    fn stale_journal_with_a_log_claimed_by_this_fs_is_deleted() {
        // The image dropped its reference (say, `e2fsck -fy` cleared the
        // journal) while the log still held our transactions: obsolete.
        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("disk.ext4.journal");
        let (mut ext, mut dev) = crashed_while_settling(&jpath);
        dirty_log(&jpath, [0x5A; 16]);
        assert!(!recover(&mut ext, &mut dev, &jpath).unwrap());
        assert!(!jpath.exists());
    }

    /// Mark the journal file's log dirty and claimed by `user`.
    fn dirty_log(path: &Path, user: [u8; 16]) {
        let mut j = crate::block::FileBackend::open(path).unwrap();
        let off = jbd2::journal_dev_sb_block(BS) as u64 * BS as u64;
        let mut buf = vec![0u8; BS as usize];
        j.read_at(off, &mut buf).unwrap();
        let first = jbd2::JournalSuperblock::decode(&buf).unwrap().first;
        jbd2::set_start(&mut buf, first);
        buf[JSB_OFF_NR_USERS..JSB_OFF_NR_USERS + 4].copy_from_slice(&1u32.to_be_bytes());
        buf[JSB_OFF_USERS..JSB_OFF_USERS + 16].copy_from_slice(&user);
        j.write_at(off, &buf).unwrap();
        j.sync().unwrap();
    }

    #[test]
    fn foreign_journal_file_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let jpath = dir.path().join("disk.ext4.journal");
        let (mut ext, mut dev) = fresh_fs();
        drop(create_journal_file(&jpath, BS, 1024).unwrap());
        dirty_log(&jpath, [0x99; 16]);
        // Recovery has nothing to do with it and leaves it.
        assert!(!recover(&mut ext, &mut dev, &jpath).unwrap());
        assert!(jpath.exists());
        // A session would overwrite it: refused.
        let err = begin_session(&mut ext, &mut dev, &jpath).unwrap_err();
        assert!(err.to_string().contains("another filesystem"), "{err}");
        assert!(!ext.has_external_journal());
        assert!(jpath.exists());

        // Not a journal at all: also refused; an all-zero leftover of an
        // interrupted creation is not.
        std::fs::write(&jpath, b"some unrelated file").unwrap();
        let err = begin_session(&mut ext, &mut dev, &jpath).unwrap_err();
        assert!(err.to_string().contains("not an external journal"), "{err}");
        std::fs::write(&jpath, vec![0u8; 8192]).unwrap();
        begin_session(&mut ext, &mut dev, &jpath).unwrap();
        end_session(&mut ext, &mut dev, &jpath).unwrap();
        assert!(!jpath.exists());
    }

    const KERNEL_INCOMPAT: u32 =
        0x1 | jbd2::JBD2_FEATURE_INCOMPAT_64BIT | jbd2::JBD2_FEATURE_INCOMPAT_CSUM_V3;

    /// Rewrite the journal superblock of `j` through `f`.
    fn edit_jsb(j: &mut dyn BlockDevice, f: impl FnOnce(&mut [u8])) {
        let off = jbd2::journal_dev_sb_block(BS) as u64 * BS as u64;
        let mut buf = vec![0u8; BS as usize];
        j.read_at(off, &mut buf).unwrap();
        f(&mut buf);
        j.write_at(off, &buf).unwrap();
    }

    fn jsb_raw(j: &mut dyn BlockDevice) -> Vec<u8> {
        let mut buf = vec![0u8; BS as usize];
        j.read_at(jbd2::journal_dev_sb_block(BS) as u64 * BS as u64, &mut buf)
            .unwrap();
        buf
    }

    fn set_incompat(buf: &mut [u8], v: u32) {
        buf[jbd2::JSB_OFF_FEATURE_INCOMPAT..jbd2::JSB_OFF_FEATURE_INCOMPAT + 4]
            .copy_from_slice(&v.to_be_bytes());
    }

    /// A journal the kernel mounted (64bit + checksum v3 tags, superblock
    /// checksum) attaches: its clean log is switched back to classic tags,
    /// and commits go through it.
    #[test]
    fn kernel_mounted_clean_journal_attaches() {
        let (mut ext, mut dev) = fresh_fs();
        let mut j = journal_dev(0x91);
        edit_jsb(&mut j, |b| {
            set_incompat(b, KERNEL_INCOMPAT);
            b[JSB_OFF_CHECKSUM_TYPE] = 4; // crc32c
            b[JSB_OFF_CHECKSUM..JSB_OFF_CHECKSUM + 4].copy_from_slice(&[1, 2, 3, 4]);
        });
        assert!(!ext.attach_external_journal(&mut dev, Box::new(j)).unwrap());
        let att = ext.ext_journal.as_mut().unwrap();
        let raw = jsb_raw(att.dev().as_mut());
        assert_eq!(jsb_of(att.dev().as_mut()).feature_incompat, 0x1);
        assert_eq!(raw[JSB_OFF_CHECKSUM_TYPE], 0);
        assert_eq!(&raw[JSB_OFF_CHECKSUM..JSB_OFF_CHECKSUM + 4], &[0; 4]);
        put_file(&mut ext, &mut dev, "/k.txt", b"after a kernel mount");
        ext.flush(&mut dev).unwrap();
        let mut re = Ext::open(&mut dev).unwrap();
        assert_eq!(
            get_file(&mut re, &mut dev, "/k.txt"),
            b"after a kernel mount"
        );
    }

    /// A crashed kernel transaction in the 64bit + checksum-v3 format
    /// (written by `jbd2::write_transaction`, which follows the journal
    /// superblock's features) on a journal device, with `corrupt` a flipped
    /// byte in its payload.
    fn kernel_format_journal(
        ext: &Ext,
        dev: &mut MemoryBackend,
        corrupt: bool,
    ) -> Box<dyn BlockDevice> {
        let mut j: Box<dyn BlockDevice> = Box::new(journal_dev(0x92));
        let seq = 7u32;
        edit_jsb(j.as_mut(), |b| {
            set_incompat(b, KERNEL_INCOMPAT);
            b[JSB_OFF_CHECKSUM_TYPE] = 4; // crc32c
            jbd2::set_sequence(b, seq); // recomputes s_checksum
        });
        let mut jsb_buf = jsb_raw(j.as_mut());
        let jsb = jbd2::JournalSuperblock::decode(&jsb_buf).unwrap();
        let blocks = [jbd2::JournalBlock {
            fs_block: 4000,
            bytes: vec![0xAB; BS as usize],
        }];
        jbd2::write_transaction(
            ext,
            dev,
            &mut JournalTarget::Device(j.as_mut()),
            &mut jsb_buf,
            &jsb,
            jsb.first,
            seq,
            &blocks,
            1,
            0,
        )
        .unwrap();
        // The descriptor, with a 16-byte v3 tag and a block tail.
        let mut desc = vec![0u8; BS as usize];
        j.read_at(jsb.first as u64 * BS as u64, &mut desc).unwrap();
        let (tags, _) = jbd2::parse_descriptor_tags(&desc, BS, KERNEL_INCOMPAT).unwrap();
        assert_eq!(tags[0].fs_block, 4000);
        assert_ne!(tags[0].csum, 0);
        if corrupt {
            let at = (jsb.first as u64 + 1) * BS as u64 + 5;
            j.write_at(at, &[0x00]).unwrap();
        }
        let off = jbd2::journal_dev_sb_block(BS) as u64 * BS as u64;
        j.write_at(off, &jsb_buf).unwrap();
        j
    }

    /// A crashed kernel transaction in the 64bit + checksum-v3 format is
    /// replayed, then the clean log is switched to classic tags.
    #[test]
    fn kernel_format_log_is_replayed() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x92)))
            .unwrap();
        ext.ext_journal = None;
        let j = kernel_format_journal(&ext, &mut dev, false);

        assert!(ext.attach_external_journal(&mut dev, j).unwrap());
        let mut got = vec![0u8; BS as usize];
        dev.read_at(4000 * BS as u64, &mut got).unwrap();
        assert!(got.iter().all(|&b| b == 0xAB));
        let att = ext.ext_journal.as_mut().unwrap();
        let jsb = jsb_of(att.dev().as_mut());
        assert_eq!(jsb.start, 0);
        assert_eq!(jsb.feature_incompat, 0x1);
        assert_eq!(jsb.sequence, 8);
        // The next commit uses classic tags and replays as such.
        put_file(&mut ext, &mut dev, "/n.txt", b"next");
        ext.flush(&mut dev).unwrap();
    }

    /// The same log with a corrupt payload is not replayed: attaching
    /// fails, naming the transaction.
    #[test]
    fn corrupt_kernel_format_log_is_refused() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x92)))
            .unwrap();
        ext.ext_journal = None;
        let j = kernel_format_journal(&ext, &mut dev, true);

        let err = ext.attach_external_journal(&mut dev, j).unwrap_err();
        assert!(
            err.to_string().contains("transaction 7 is corrupt"),
            "{err}"
        );
        assert!(!ext.has_external_journal());
        let mut got = vec![0u8; BS as usize];
        dev.read_at(4000 * BS as u64, &mut got).unwrap();
        assert!(got.iter().all(|&b| b != 0xAB), "nothing replayed");
    }

    #[test]
    fn unknown_journal_format_is_refused_before_replay() {
        let (mut ext, mut dev) = fresh_fs();
        ext.attach_external_journal(&mut dev, Box::new(journal_dev(0x93)))
            .unwrap();
        let mut j = ext.ext_journal.take().unwrap().into_dev();
        let first = jsb_of(j.as_mut()).first;
        // A fast-commit journal with a (pretend) dirty log.
        edit_jsb(j.as_mut(), |b| {
            set_incompat(b, 0x1 | 0x20);
            jbd2::set_start(b, first);
        });
        let err = ext.attach_external_journal(&mut dev, j).unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
        assert!(!ext.has_external_journal());
    }
}
