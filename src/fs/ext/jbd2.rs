//! JBD2 (ext3/4 journal) on-disk format and transaction commit/replay.
//!
//! fstool's own journals use the simplest flavour of JBD2 transactions:
//!
//! - Journal feature flags are all clear (no `INCOMPAT_64BIT`, no
//!   `INCOMPAT_CSUM_V2/V3`). Tags are the classic 8- (SAME_UUID) or
//!   24-byte (with UUID) `journal_block_tag_s` records, no per-tag
//!   checksum, no descriptor-block tail, no commit-block checksum.
//! - All journaled blocks share the same UUID; the descriptor block
//!   leaves the per-tag UUID set on the first tag only and flips
//!   `JBD2_FLAG_SAME_UUID` on the rest. Since we always use the
//!   filesystem's own UUID (which is also written into the journal
//!   superblock), the kernel/e2fsck accept the transaction.
//! - The commit block is the 32-byte header form: nothing past
//!   `h_commit_nsec` is used.
//!
//! The kernel switches a journal to 64-bit, checksum-v3 tags when it
//! mounts a `metadata_csum` filesystem. The writer follows whatever format
//! the journal superblock declares (see `write_transaction`), and replay
//! reads every format and verifies every checksum the way the kernel's
//! `fs/jbd2/recovery.c` does (see `replay_journal_from`): the journal
//! superblock, descriptor and revoke block tails, data-block tags and
//! commit blocks (v2/v3), and the v1 commit-block crc32.
//!
//! ## Why JBD2 fields are big-endian
//!
//! ext4 metadata is little-endian, but JBD2 was designed to be portable
//! across SPARC mounts (which historically wrote big-endian); the kernel
//! converts every field through `be32_to_cpu` / `be64_to_cpu`. Our
//! encode/decode helpers follow suit.
//!
//! ## Layout summary (all offsets relative to the start of the block)
//!
//! Journal header (12 B), shared prefix of every block type:
//!
//! ```text
//!   0..4    h_magic       = 0xC03B_3998 (BE)
//!   4..8    h_blocktype   = 1=descriptor, 2=commit, 3=SB v1, 4=SB v2,
//!                           5=revocation (BE)
//!   8..12   h_sequence    = transaction id (BE)
//! ```
//!
//! Descriptor block tag (non-CSUM_V3, non-64BIT):
//!
//! ```text
//!   0..4    t_blocknr (low 32 bits) (BE)
//!   4..6    t_checksum (BE, zero when no CSUM_V2)
//!   6..8    t_flags (BE; bit 0=ESCAPE, bit 1=SAME_UUID, bit 3=LAST_TAG)
//!   8..24   tag UUID (omitted when SAME_UUID is set)
//! ```
//!
//! Commit block:
//!
//! ```text
//!   0..12   journal_header
//!   12..16  h_chksum_{type,size,padding[2]}
//!   16..48  h_chksum[8] (zero unless commit-block checksum requested)
//!   48..56  h_commit_sec (BE u64)
//!   56..60  h_commit_nsec (BE u32)
//! ```
//!
//! References: <https://docs.kernel.org/filesystems/ext4/journal.html>

use crate::Result;
use crate::block::BlockDevice;

/// JBD2 magic at offset 0 of every journal block (BE).
pub const JBD2_MAGIC: u32 = 0xC03B_3998;

/// `h_blocktype` constants.
pub const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
pub const JBD2_COMMIT_BLOCK: u32 = 2;
pub const JBD2_SUPERBLOCK_V1: u32 = 3;
pub const JBD2_SUPERBLOCK_V2: u32 = 4;
pub const JBD2_REVOKE_BLOCK: u32 = 5;

/// Descriptor-tag flag bits.
pub const JBD2_FLAG_ESCAPE: u16 = 0x1;
pub const JBD2_FLAG_SAME_UUID: u16 = 0x2;
pub const JBD2_FLAG_LAST_TAG: u16 = 0x8;

/// Journal SB field offsets (big-endian on disk).
pub const JSB_OFF_BLOCKSIZE: usize = 12;
pub const JSB_OFF_MAXLEN: usize = 16;
pub const JSB_OFF_FIRST: usize = 20;
pub const JSB_OFF_SEQUENCE: usize = 24;
pub const JSB_OFF_START: usize = 28;
pub const JSB_OFF_FEATURE_INCOMPAT: usize = 40;
pub const JSB_OFF_UUID: usize = 48;
pub const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x0000_0002;
pub const JBD2_FEATURE_INCOMPAT_CSUM_V2: u32 = 0x0000_0008;
pub const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x0000_0010;

/// `s_feature_compat` (BE u32). Its only defined bit is
/// [`JBD2_FEATURE_COMPAT_CHECKSUM`].
pub(crate) const JSB_OFF_FEATURE_COMPAT: usize = 36;
/// `s_checksum_type` (u8): the algorithm behind the v2/v3 checksums.
const JSB_OFF_CHECKSUM_TYPE: usize = 0x50;
/// `s_checksum` (BE u32): crc32c of the superblock with this field zero.
const JSB_OFF_CHECKSUM: usize = 0xFC;
/// `sizeof(journal_superblock_t)`: the span `s_checksum` covers.
const JSB_CSUM_LEN: usize = 1024;

/// Checksum v1: a crc32 over each transaction's descriptor and data
/// blocks, stored in its commit block. Replaced by `CSUM_V2/V3`, which
/// the kernel refuses to combine with it.
pub(crate) const JBD2_FEATURE_COMPAT_CHECKSUM: u32 = 0x0000_0001;
/// Revoke records may be present.
pub(crate) const JBD2_FEATURE_INCOMPAT_REVOKE: u32 = 0x0000_0001;
/// Incompat features whose logs replay understands. Async commit (commit
/// blocks written without waiting for the data) and fast commits (a
/// second log area replayed after this one) are not among them.
pub(crate) const JBD2_KNOWN_INCOMPAT: u32 = JBD2_FEATURE_INCOMPAT_REVOKE
    | JBD2_FEATURE_INCOMPAT_64BIT
    | JBD2_FEATURE_INCOMPAT_CSUM_V2
    | JBD2_FEATURE_INCOMPAT_CSUM_V3;

/// `s_checksum_type` / `h_chksum_type` values.
const JBD2_CRC32_CHKSUM: u8 = 1;
const JBD2_CRC32C_CHKSUM: u8 = 4;
/// `h_chksum_size` of a v1 (crc32) commit checksum.
const JBD2_CRC32_CHKSUM_SIZE: u8 = 4;

/// Commit block offsets: `h_chksum_type`, `h_chksum_size`, `h_chksum[0]`
/// and `h_commit_sec`.
const COMMIT_OFF_CHKSUM_TYPE: usize = 12;
const COMMIT_OFF_CHKSUM_SIZE: usize = 13;
const COMMIT_OFF_CHKSUM: usize = 16;
const COMMIT_OFF_SEC: usize = 48;

/// The kernel's `jbd2_chksum()`: crc32c continued from `state` with no
/// inversion on either side (Linux's `crc32c()` is the raw register
/// update; JBD2 seeds it with `~0` and stores the register as is) — the
/// same convention as ext4's metadata checksums.
fn jbd2_chksum(state: u32, data: &[u8]) -> u32 {
    super::csum::raw_update(state, data)
}

/// [`jbd2_chksum`] over `block` with the four bytes at `hole` read as zero
/// — how every v2/v3 checksum covers the block that stores it.
fn jbd2_chksum_with_hole(state: u32, block: &[u8], hole: usize) -> u32 {
    let c = jbd2_chksum(state, &block[..hole]);
    let c = jbd2_chksum(c, &[0; 4]);
    jbd2_chksum(c, &block[hole + 4..])
}

/// Table for [`crc32_be`]: the IEEE polynomial, MSB first.
const CRC32_BE_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// The kernel's `crc32_be()`: the IEEE CRC-32 polynomial processed MSB
/// first, raw register in and out. Checksum v1 commit blocks store it,
/// seeded `~0` per transaction.
fn crc32_be(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = (crc << 8) ^ CRC32_BE_TABLE[((crc >> 24) ^ b as u32) as usize];
    }
    crc
}

/// The checksum features of a journal and the seed its v2/v3 checksums
/// start from. Kept apart from [`JournalSuperblock`], whose fields are
/// public API.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LogFormat {
    pub(crate) incompat: u32,
    pub(crate) compat: u32,
    /// `crc32c(~0, s_uuid)`, the kernel's `j_csum_seed`.
    seed: u32,
}

impl LogFormat {
    /// Read the format from a journal superblock block. Does not check
    /// anything; see [`LogFormat::check`].
    pub(crate) fn from_jsb(buf: &[u8]) -> Self {
        let be = |off: usize| u32::from_be_bytes(buf[off..off + 4].try_into().unwrap());
        Self {
            incompat: be(JSB_OFF_FEATURE_INCOMPAT),
            compat: be(JSB_OFF_FEATURE_COMPAT),
            seed: jbd2_chksum(!0, &buf[JSB_OFF_UUID..JSB_OFF_UUID + 16]),
        }
    }

    /// Checksum v2 or v3 (`jbd2_journal_has_csum_v2or3`).
    pub(crate) fn csum_v2or3(&self) -> bool {
        self.incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0
    }

    fn csum_v3(&self) -> bool {
        self.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3 != 0
    }

    /// Checksum v1: a crc32 of the transaction in its commit block. Only
    /// meaningful without v2/v3 ([`LogFormat::check`] refuses both).
    fn csum_v1(&self) -> bool {
        self.compat & JBD2_FEATURE_COMPAT_CHECKSUM != 0 && !self.csum_v2or3()
    }

    /// Validate the journal superblock `buf` the way the kernel's
    /// `journal_get_superblock()` does before it recovers a log: known
    /// incompat features only, not two checksum versions at once, and
    /// with v2/v3 a crc32c checksum type and a matching `s_checksum`.
    pub(crate) fn check(buf: &[u8]) -> Result<Self> {
        let fmt = Self::from_jsb(buf);
        let unknown = fmt.incompat & !JBD2_KNOWN_INCOMPAT;
        if unknown != 0 {
            return Err(crate::Error::Unsupported(format!(
                "ext: journal uses JBD2 incompat features {unknown:#x} that this \
                 implementation cannot replay"
            )));
        }
        if fmt.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2 != 0
            && fmt.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3 != 0
        {
            return Err(crate::Error::InvalidImage(
                "ext: journal superblock declares checksum v2 and v3 at once".into(),
            ));
        }
        if fmt.csum_v2or3() {
            if fmt.compat & JBD2_FEATURE_COMPAT_CHECKSUM != 0 {
                return Err(crate::Error::InvalidImage(
                    "ext: journal superblock declares checksum v1 and v2/v3 at once".into(),
                ));
            }
            let ty = buf[JSB_OFF_CHECKSUM_TYPE];
            if ty != JBD2_CRC32C_CHKSUM {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: journal superblock has unknown checksum type {ty}"
                )));
            }
            if buf.len() < JSB_CSUM_LEN {
                return Err(crate::Error::InvalidImage(
                    "ext: journal superblock block is too short".into(),
                ));
            }
            let stored = u32::from_be_bytes(
                buf[JSB_OFF_CHECKSUM..JSB_OFF_CHECKSUM + 4]
                    .try_into()
                    .unwrap(),
            );
            let want = jbd2_chksum_with_hole(!0, &buf[..JSB_CSUM_LEN], JSB_OFF_CHECKSUM);
            if stored != want {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: journal superblock checksum mismatch (stored {stored:#010x}, \
                     computed {want:#010x}); not replaying a log whose superblock may be \
                     corrupt"
                )));
            }
        }
        Ok(fmt)
    }

    /// `jbd2_descriptor_block_csum_verify`: the `jbd2_journal_block_tail`
    /// of a descriptor or revoke block.
    fn block_tail_ok(&self, block: &[u8]) -> bool {
        if !self.csum_v2or3() {
            return true;
        }
        let at = block.len() - 4;
        let stored = u32::from_be_bytes(block[at..].try_into().unwrap());
        jbd2_chksum_with_hole(self.seed, block, at) == stored
    }

    /// Stamp the block tail of a descriptor or revoke block.
    fn set_block_tail(&self, block: &mut [u8]) {
        if !self.csum_v2or3() {
            return;
        }
        let at = block.len() - 4;
        let c = jbd2_chksum_with_hole(self.seed, block, at);
        block[at..].copy_from_slice(&c.to_be_bytes());
    }

    /// `jbd2_commit_block_csum_verify`: `h_chksum[0]` of a commit block.
    fn commit_ok(&self, block: &[u8]) -> bool {
        if !self.csum_v2or3() {
            return true;
        }
        let stored = u32::from_be_bytes(
            block[COMMIT_OFF_CHKSUM..COMMIT_OFF_CHKSUM + 4]
                .try_into()
                .unwrap(),
        );
        jbd2_chksum_with_hole(self.seed, block, COMMIT_OFF_CHKSUM) == stored
    }

    /// The v2/v3 checksum of one journaled data block (as it sits in the
    /// log, i.e. escaped) of transaction `tid`: `jbd2_block_tag_csum_set`.
    /// v2 tags keep only the low 16 bits.
    fn data_csum(&self, tid: u32, data: &[u8]) -> u32 {
        let c = jbd2_chksum(self.seed, &tid.to_be_bytes());
        let c = jbd2_chksum(c, data);
        if self.csum_v3() { c } else { c & 0xFFFF }
    }
}

/// Recompute `s_checksum` of an encoded journal superblock that declares
/// checksum v2/v3 (the kernel's `jbd2_superblock_csum_set`); a no-op for
/// other journals. Every helper that edits the superblock calls it, so a
/// journal the kernel switched to checksums stays loadable.
fn refresh_jsb_checksum(buf: &mut [u8]) {
    if buf.len() < JSB_CSUM_LEN || !LogFormat::from_jsb(buf).csum_v2or3() {
        return;
    }
    let c = jbd2_chksum_with_hole(!0, &buf[..JSB_CSUM_LEN], JSB_OFF_CHECKSUM);
    buf[JSB_OFF_CHECKSUM..JSB_OFF_CHECKSUM + 4].copy_from_slice(&c.to_be_bytes());
}

/// Decoded view of the parts of the journal superblock we care about.
#[derive(Debug, Clone, Copy)]
pub struct JournalSuperblock {
    pub blocksize: u32,
    pub maxlen: u32,
    pub first: u32,
    pub sequence: u32,
    pub start: u32,
    pub feature_incompat: u32,
    pub uuid: [u8; 16],
}

impl JournalSuperblock {
    /// Parse a journal-SB block. Validates the magic and the SB blocktype.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 64 {
            return Err(crate::Error::InvalidImage(
                "ext: journal SB block shorter than 64 bytes".into(),
            ));
        }
        let magic = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        if magic != JBD2_MAGIC {
            return Err(crate::Error::InvalidImage(format!(
                "ext: bad JBD2 magic {magic:#010x} on journal SB block"
            )));
        }
        let blocktype = u32::from_be_bytes(buf[4..8].try_into().unwrap());
        if blocktype != JBD2_SUPERBLOCK_V1 && blocktype != JBD2_SUPERBLOCK_V2 {
            return Err(crate::Error::InvalidImage(format!(
                "ext: journal SB block has blocktype {blocktype} (expected v1=3 or v2=4)"
            )));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[JSB_OFF_UUID..JSB_OFF_UUID + 16]);
        Ok(Self {
            blocksize: u32::from_be_bytes(
                buf[JSB_OFF_BLOCKSIZE..JSB_OFF_BLOCKSIZE + 4]
                    .try_into()
                    .unwrap(),
            ),
            maxlen: u32::from_be_bytes(buf[JSB_OFF_MAXLEN..JSB_OFF_MAXLEN + 4].try_into().unwrap()),
            first: u32::from_be_bytes(buf[JSB_OFF_FIRST..JSB_OFF_FIRST + 4].try_into().unwrap()),
            sequence: u32::from_be_bytes(
                buf[JSB_OFF_SEQUENCE..JSB_OFF_SEQUENCE + 4]
                    .try_into()
                    .unwrap(),
            ),
            start: u32::from_be_bytes(buf[JSB_OFF_START..JSB_OFF_START + 4].try_into().unwrap()),
            feature_incompat: u32::from_be_bytes(
                buf[JSB_OFF_FEATURE_INCOMPAT..JSB_OFF_FEATURE_INCOMPAT + 4]
                    .try_into()
                    .unwrap(),
            ),
            uuid,
        })
    }

    /// Check the log ring against a journal `journal_blocks` long before
    /// anything walks it, as the kernel's `journal_check_superblock` and
    /// `journal_reset` do: `s_maxlen` may not exceed the journal ("journal
    /// file too short"), `s_first` may not be 0, the superblock's own
    /// block ("Invalid start block of journal"), and the ring must not be
    /// empty, `s_first` at or past `s_maxlen` ("Journal too short").
    /// The ring is `s_first..s_maxlen` (see [`ring_next`]); without this
    /// a transaction could start on the journal superblock, a ring could
    /// wrap onto it, or run past the journal into blocks it does not own.
    pub(crate) fn check_ring(&self, journal_blocks: u64) -> Result<()> {
        if self.maxlen as u64 > journal_blocks {
            return Err(crate::Error::InvalidImage(format!(
                "ext: journal superblock claims {} blocks (s_maxlen) but the journal has \
                 {journal_blocks}",
                self.maxlen
            )));
        }
        if self.first == 0 || self.first >= self.maxlen {
            return Err(crate::Error::InvalidImage(format!(
                "ext: journal log start s_first = {} is outside the ring (1..{})",
                self.first, self.maxlen
            )));
        }
        Ok(())
    }
}

/// Encode a 12-byte journal block header.
pub fn encode_header(blocktype: u32, sequence: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
    out[4..8].copy_from_slice(&blocktype.to_be_bytes());
    out[8..12].copy_from_slice(&sequence.to_be_bytes());
    out
}

/// One block to be journaled: the destination filesystem block number
/// and a snapshot of its post-commit contents.
#[derive(Debug, Clone)]
pub struct JournalBlock {
    pub fs_block: u32,
    pub bytes: Vec<u8>,
}

/// Build the descriptor block bytes (`block_size` long) listing one
/// chunk of a (potentially multi-descriptor) transaction.
///
/// `is_first_descriptor` is true when this is the very first descriptor
/// in the transaction — its first tag carries the 16-byte UUID payload
/// and clears `SAME_UUID`. Continuation descriptors set `SAME_UUID`
/// on every tag, dropping the 16-byte overhead.
///
/// `is_last_descriptor` is true when this is the final descriptor in
/// the transaction — its last tag gets `LAST_TAG` so the reader knows
/// to expect a commit block after this descriptor's data payloads.
/// Continuation descriptors don't set `LAST_TAG`; the reader probes
/// the next block to decide whether to keep walking or finalise.
///
/// Tag capacity is `(bs - 12 - 16) / 8` for the first descriptor and
/// `(bs - 12) / 8` for continuations; see [`descriptor_tag_capacity`].
pub fn encode_descriptor_block(
    block_size: u32,
    sequence: u32,
    blocks: &[JournalBlock],
    uuid: &[u8; 16],
    is_first_descriptor: bool,
    is_last_descriptor: bool,
) -> Vec<u8> {
    let mut out = vec![0u8; block_size as usize];
    out[..12].copy_from_slice(&encode_header(JBD2_DESCRIPTOR_BLOCK, sequence));
    let mut off = 12usize;
    for (i, jb) in blocks.iter().enumerate() {
        let is_very_first_tag = is_first_descriptor && i == 0;
        let is_very_last_tag = is_last_descriptor && i + 1 == blocks.len();
        let mut flags: u16 = 0;
        if !is_very_first_tag {
            flags |= JBD2_FLAG_SAME_UUID;
        }
        if is_very_last_tag {
            flags |= JBD2_FLAG_LAST_TAG;
        }
        // t_blocknr (low 32 bits)
        out[off..off + 4].copy_from_slice(&jb.fs_block.to_be_bytes());
        // t_checksum (low 16, BE) — zero, no CSUM_V2
        out[off + 4..off + 6].copy_from_slice(&0u16.to_be_bytes());
        // t_flags (BE)
        out[off + 6..off + 8].copy_from_slice(&flags.to_be_bytes());
        off += 8;
        if is_very_first_tag {
            out[off..off + 16].copy_from_slice(uuid);
            off += 16;
        }
    }
    out
}

/// Number of tags one descriptor block can hold at `block_size`. The
/// first descriptor in a transaction loses 16 bytes to the UUID
/// payload after its first tag; continuation descriptors don't.
pub fn descriptor_tag_capacity(block_size: u32, is_first_descriptor: bool) -> usize {
    let header = 12usize;
    let uuid_overhead = if is_first_descriptor { 16 } else { 0 };
    (block_size as usize - header - uuid_overhead) / 8
}

/// Build the commit block bytes (`block_size` long). Without any
/// `INCOMPAT_CSUM_*` feature the checksum bytes are left zero — the
/// kernel ignores them when the feature flag is clear. `commit_sec` /
/// `commit_nsec` carry a best-effort wall-clock timestamp for log dumps.
pub fn encode_commit_block(
    block_size: u32,
    sequence: u32,
    commit_sec: u64,
    commit_nsec: u32,
) -> Vec<u8> {
    let mut out = vec![0u8; block_size as usize];
    out[..12].copy_from_slice(&encode_header(JBD2_COMMIT_BLOCK, sequence));
    // 12..14: h_chksum_type / h_chksum_size — zero when no commit csum
    // 14..16: h_padding[2] — zero
    // 16..48: h_chksum[8] (32 bytes) — zero
    out[48..56].copy_from_slice(&commit_sec.to_be_bytes());
    out[56..60].copy_from_slice(&commit_nsec.to_be_bytes());
    out
}

/// Update the journal SB's `s_sequence` field (BE u32 at offset 24).
/// Caller is responsible for writing the buffer back. A superblock with
/// checksum v2/v3 gets its `s_checksum` recomputed.
pub fn set_sequence(buf: &mut [u8], sequence: u32) {
    buf[JSB_OFF_SEQUENCE..JSB_OFF_SEQUENCE + 4].copy_from_slice(&sequence.to_be_bytes());
    refresh_jsb_checksum(buf);
}

/// Update the journal SB's `s_start` field (BE u32 at offset 28). A
/// non-zero value marks the journal as having work to replay starting at
/// that block; zero is the clean-shutdown sentinel.
pub fn set_start(buf: &mut [u8], start: u32) {
    buf[JSB_OFF_START..JSB_OFF_START + 4].copy_from_slice(&start.to_be_bytes());
    refresh_jsb_checksum(buf);
}

/// Set `s_maxlen` (journal length in blocks) in an encoded JBD2 superblock.
pub(crate) fn set_maxlen(buf: &mut [u8], maxlen: u32) {
    buf[JSB_OFF_MAXLEN..JSB_OFF_MAXLEN + 4].copy_from_slice(&maxlen.to_be_bytes());
    refresh_jsb_checksum(buf);
}

/// Size of one descriptor tag (excluding a trailing UUID) for the journal's
/// feature set — the kernel's `journal_tag_bytes()`. Four layouts: classic
/// 8-byte, checksum-v2 10-byte, 64-bit 12-byte, 64-bit + checksum-v2
/// 14-byte, and checksum-v3 a flat 16-byte.
pub(crate) fn journal_tag_bytes(feature_incompat: u32) -> usize {
    if feature_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3 != 0 {
        return 16;
    }
    let csum_v2 = feature_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2 != 0;
    let is_64bit = feature_incompat & JBD2_FEATURE_INCOMPAT_64BIT != 0;
    8 + usize::from(csum_v2) * 2 + usize::from(is_64bit) * 4
}

/// Bytes of a descriptor or revoke block that carry records. With
/// checksum-v2/v3 the last four bytes are a `jbd2_journal_block_tail`
/// checksum and are not part of the record array.
pub(crate) fn descriptor_payload_len(block_size: u32, feature_incompat: u32) -> usize {
    let tail = if feature_incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3)
        != 0
    {
        4
    } else {
        0
    };
    (block_size as usize).saturating_sub(tail)
}

/// Decode one journal descriptor tag from `buf`. Returns
/// `(t_blocknr, t_flags, tag_size_in_bytes_including_uuid)`.
///
/// JBD2 has four tag layouts selected by the journal superblock features:
/// classic 8-byte, 64-bit 12-byte, checksum-v2 10/14-byte, and checksum-v3
/// 16-byte. The UUID follows exactly when `SAME_UUID` is clear.
pub fn decode_tag(buf: &[u8], feature_incompat: u32) -> Result<(u64, u16, usize)> {
    let csum_v3 = feature_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3 != 0;
    let is_64bit = feature_incompat & JBD2_FEATURE_INCOMPAT_64BIT != 0;
    let tag_bytes = journal_tag_bytes(feature_incompat);
    if buf.len() < tag_bytes {
        return Err(crate::Error::InvalidImage(
            "ext: journal descriptor tag past end of block".into(),
        ));
    }
    let block_lo = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as u64;
    let flags = if csum_v3 {
        u32::from_be_bytes(buf[4..8].try_into().unwrap()) as u16
    } else {
        u16::from_be_bytes(buf[6..8].try_into().unwrap())
    };
    let block_hi = if is_64bit {
        // Both layouts put `t_blocknr_high` at offset 8: `journal_block_tag3_t`
        // is {blocknr, flags, blocknr_high, checksum} and `journal_block_tag_t`
        // is {blocknr, checksum, flags, blocknr_high}.
        u32::from_be_bytes(buf[8..12].try_into().unwrap()) as u64
    } else {
        0
    };
    let size = tag_bytes
        + if flags & JBD2_FLAG_SAME_UUID == 0 {
            16
        } else {
            0
        };
    if buf.len() < size {
        return Err(crate::Error::InvalidImage(
            "ext: journal descriptor tag uuid past end of block".into(),
        ));
    }
    Ok(((block_hi << 32) | block_lo, flags, size))
}

/// Read journal-relative block `idx` and return its bytes. Maps through
/// the journal inode's block tree via [`crate::fs::ext::Ext::file_block`].
#[cfg(test)]
pub(crate) fn read_journal_block(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    journal_inode: &super::Inode,
    idx: u32,
) -> Result<Vec<u8>> {
    let phys = ext.file_block(dev, journal_inode, idx)?;
    if phys == 0 {
        return Err(crate::Error::InvalidImage(format!(
            "ext: journal block {idx} unmapped"
        )));
    }
    let bs = ext.layout.block_size as usize;
    let mut buf = vec![0u8; bs];
    dev.read_at(phys as u64 * bs as u64, &mut buf)?;
    Ok(buf)
}

/// Write journal-relative block `idx` from `bytes`.
#[cfg(test)]
pub(crate) fn write_journal_block(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    journal_inode: &super::Inode,
    idx: u32,
    bytes: &[u8],
) -> Result<()> {
    let phys = ext.file_block(dev, journal_inode, idx)?;
    if phys == 0 {
        return Err(crate::Error::InvalidImage(format!(
            "ext: journal block {idx} unmapped"
        )));
    }
    let bs = ext.layout.block_size as u64;
    dev.write_at(phys as u64 * bs, bytes)?;
    Ok(())
}

/// Block number of the JBD2 superblock on an external journal device: the
/// block right after the one holding the ext superblock at byte 1024
/// (e2fsprogs' `ext2fs_journal_sb_start`, the kernel's `sb_block + 1`).
pub(crate) fn journal_dev_sb_block(block_size: u32) -> u32 {
    if block_size == 1024 { 2 } else { 1 }
}

/// Where a JBD2 journal's blocks live.
pub(crate) enum JournalTarget<'j> {
    /// Internal journal: the journal inode on the filesystem device.
    /// Journal block `i` is the inode's logical block `i`; the journal
    /// superblock is block 0.
    Inode(super::Inode),
    /// External journal device (`mke2fs -O journal_dev`). Journal block
    /// numbers are absolute device blocks (the kernel's and e2fsck's
    /// `bmap` is the identity for a device journal), and the journal
    /// superblock sits at [`journal_dev_sb_block`].
    Device(&'j mut dyn BlockDevice),
}

impl JournalTarget<'_> {
    /// Journal block index of the JBD2 superblock.
    pub(crate) fn sb_index(&self, block_size: u32) -> u32 {
        match self {
            Self::Inode(_) => 0,
            Self::Device(_) => journal_dev_sb_block(block_size),
        }
    }

    /// Physical run backing journal block `idx`: `(first block, length)`.
    /// A device journal is one unbroken run.
    fn run(&self, ext: &super::Ext, dev: &mut dyn BlockDevice, idx: u32) -> Result<(u64, u32)> {
        match self {
            Self::Inode(inode) => {
                let run = ext.file_block_run(dev, inode, idx)?;
                if run.phys == 0 {
                    return Err(crate::Error::InvalidImage(format!(
                        "ext: journal block {idx} unmapped"
                    )));
                }
                Ok((run.phys as u64, run.len))
            }
            Self::Device(_) => Ok((idx as u64, u32::MAX - idx)),
        }
    }

    fn read_phys(&mut self, dev: &mut dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<()> {
        match self {
            Self::Inode(_) => dev.read_at(off, buf),
            Self::Device(j) => j.read_at(off, buf),
        }
    }

    fn write_phys(&mut self, dev: &mut dyn BlockDevice, off: u64, buf: &[u8]) -> Result<()> {
        match self {
            Self::Inode(_) => dev.write_at(off, buf),
            Self::Device(j) => j.write_at(off, buf),
        }
    }

    /// Read journal block `idx`.
    pub(crate) fn read_block(
        &mut self,
        ext: &super::Ext,
        dev: &mut dyn BlockDevice,
        idx: u32,
    ) -> Result<Vec<u8>> {
        let bs = ext.layout.block_size as u64;
        let (phys, _) = self.run(ext, dev, idx)?;
        let mut buf = vec![0u8; bs as usize];
        self.read_phys(dev, phys * bs, &mut buf)?;
        Ok(buf)
    }

    /// Write journal block `idx`.
    pub(crate) fn write_block(
        &mut self,
        ext: &super::Ext,
        dev: &mut dyn BlockDevice,
        idx: u32,
        bytes: &[u8],
    ) -> Result<()> {
        let bs = ext.layout.block_size as u64;
        let (phys, _) = self.run(ext, dev, idx)?;
        self.write_phys(dev, phys * bs, bytes)
    }

    /// Flush the device the journal lives on.
    pub(crate) fn sync(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        match self {
            Self::Inode(_) => dev.sync(),
            Self::Device(j) => j.sync(),
        }
    }
}

/// Write `(journal block index, bytes)` pairs in order, merging runs of
/// consecutive indices whose physical blocks are contiguous (one mapping
/// walk per run, see [`crate::fs::ext::Ext::file_block_run`]) into a
/// single device write. Errors on an unmapped journal-inode block.
fn write_journal_blocks(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    jt: &mut JournalTarget<'_>,
    items: &[(u32, &[u8])],
) -> Result<()> {
    /// Most journal blocks merged into one write.
    const MAX_RUN: usize = 256;
    let bs = ext.layout.block_size as usize;
    let mut buf: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < items.len() {
        let idx0 = items[i].0;
        let (phys, run_len) = jt.run(ext, dev, idx0)?;
        let mut j = i + 1;
        while j < items.len()
            && j - i < MAX_RUN
            && ((j - i) as u32) < run_len
            && idx0.checked_add((j - i) as u32) == Some(items[j].0)
            && items[j - 1].1.len() == bs
            && items[j].1.len() == bs
        {
            j += 1;
        }
        let off = phys * bs as u64;
        if j == i + 1 {
            jt.write_phys(dev, off, items[i].1)?;
        } else {
            buf.clear();
            for (_, bytes) in &items[i..j] {
                buf.extend_from_slice(bytes);
            }
            jt.write_phys(dev, off, &buf)?;
        }
        i = j;
    }
    Ok(())
}

/// `true` when transaction id `a` is at or after `b`, accounting for the
/// 32-bit wrap. Mirrors the kernel's `tid_geq()`.
fn tid_geq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// Most journal payload blocks [`replay_journal`] reads with one device
/// read (bounds the run buffer).
const REPLAY_MAX_RUN: usize = 256;

/// One data block staged by a committed transaction.
struct StagedBlock {
    /// Target block on the filesystem.
    fs_block: u64,
    /// Journal ring index holding the payload.
    journal_idx: u32,
    /// Tag flags (only `JBD2_FLAG_ESCAPE` matters at replay time).
    flags: u16,
    /// The tag's checksum of the payload (checksum v2/v3 only).
    csum: u32,
}

/// One committed transaction found during the scan pass.
struct StagedTransaction {
    tid: u32,
    blocks: Vec<StagedBlock>,
    /// Filesystem blocks this transaction revokes.
    revokes: Vec<u64>,
}

/// A committed transaction the log holds but that cannot be trusted, and
/// why. Recovery stops before it.
struct Corrupt {
    tid: u32,
    why: String,
}

/// Map each revoked filesystem block to the highest transaction id in
/// `staged` that revoked it.
fn build_revoke_table(staged: &[StagedTransaction]) -> std::collections::HashMap<u64, u32> {
    let mut table: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    for txn in staged {
        for &b in &txn.revokes {
            table
                .entry(b)
                .and_modify(|t| {
                    if tid_geq(txn.tid, *t) {
                        *t = txn.tid;
                    }
                })
                .or_insert(txn.tid);
        }
    }
    table
}

/// Whether `table` says `fs_block`, journaled by transaction `tid`, was
/// revoked by that or a later transaction (`jbd2_journal_test_revoke`).
fn is_revoked(table: &std::collections::HashMap<u64, u32>, fs_block: u64, tid: u32) -> bool {
    table
        .get(&fs_block)
        .is_some_and(|&revoked_at| tid_geq(revoked_at, tid))
}

/// Read the journal payloads of `blocks` a physically contiguous run at a
/// time (one device read per run instead of one per block) and hand each
/// run to `f` as `(dev, index of its first block in blocks, bytes)`.
fn for_each_payload_run(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    jt: &mut JournalTarget<'_>,
    blocks: &[StagedBlock],
    buf: &mut Vec<u8>,
    mut f: impl FnMut(&mut dyn BlockDevice, usize, &[u8]) -> Result<()>,
) -> Result<()> {
    let bs = ext.layout.block_size as usize;
    let mut i = 0usize;
    while i < blocks.len() {
        // Longest prefix of `blocks[i..]` whose journal payloads are
        // consecutive ring indices backed by contiguous physical blocks
        // (a ring wrap or a fragmented journal ends it).
        let idx0 = blocks[i].journal_idx;
        let (run_phys, run_len) = jt.run(ext, dev, idx0)?;
        let mut j = i + 1;
        while j < blocks.len()
            && j - i < REPLAY_MAX_RUN
            && ((j - i) as u32) < run_len
            && idx0.checked_add((j - i) as u32) == Some(blocks[j].journal_idx)
        {
            j += 1;
        }
        buf.resize((j - i) * bs, 0);
        jt.read_phys(dev, run_phys * bs as u64, buf)?;
        f(dev, i, buf)?;
        i = j;
    }
    Ok(())
}

/// The first transaction in `staged` holding a data block whose v2/v3 tag
/// checksum does not match its payload, with a description of the block.
/// Blocks `table` says are revoked are not checked: they are never
/// written, and the kernel does not check them either.
fn first_bad_data_block(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    jt: &mut JournalTarget<'_>,
    fmt: &LogFormat,
    staged: &[StagedTransaction],
    table: &std::collections::HashMap<u64, u32>,
) -> Result<Option<(usize, String)>> {
    let bs = ext.layout.block_size as usize;
    let mut buf = Vec::new();
    for (t, txn) in staged.iter().enumerate() {
        let mut bad: Option<String> = None;
        for_each_payload_run(ext, dev, jt, &txn.blocks, &mut buf, |_, first, run| {
            for (k, data) in run.chunks_exact(bs).enumerate() {
                let b = &txn.blocks[first + k];
                if bad.is_some() || is_revoked(table, b.fs_block, txn.tid) {
                    continue;
                }
                let got = fmt.data_csum(txn.tid, data);
                if got != b.csum {
                    bad = Some(format!(
                        "the copy of filesystem block {} in journal block {} fails its \
                         checksum (tag {:#x}, data {got:#x})",
                        b.fs_block, b.journal_idx, b.csum
                    ));
                }
            }
            Ok(())
        })?;
        if let Some(why) = bad {
            return Ok(Some((t, why)));
        }
    }
    Ok(None)
}

/// Most lookups [`check_journal_map`] makes in a journal's block map, one
/// per run of contiguous blocks or of holes. e2fsprogs makes journals of
/// at most `JBD2_MAX_JOURNAL_BLOCKS` (10,240,000) blocks (e2fsprogs 1.47.4
/// `lib/ext2fs/kernel-jbd.h:61`, `misc/util.c:292-297`). An
/// indirect-mapped one breaks into a run per indirect block, about 40,000
/// at most with 1 KiB blocks; mke2fs lays an extent-mapped one out in a
/// few hundred extents at most. The cap leaves room for a journal added
/// to fragmented free space, and bounds the walk to that many lookups and
/// the set of runs it keeps to that many entries, however large the
/// filesystem or the journal inode claims to be.
pub(crate) const MAX_JOURNAL_MAP_RUNS: usize = 1 << 18;

/// Check the block map of the internal journal `inode` before anything
/// reads or writes through it, as the kernel does at mount: its extent
/// and indirect checks (`ext4_inode_block_valid`) refuse a block at or
/// below `s_first_data_block` or past the end of the filesystem, and
/// `ext4_setup_system_zone` (`ext4_protect_reserved_inode`) refuses a
/// journal block that is group metadata or that the journal maps twice.
/// Without this, the commit and the replay write wherever a damaged map
/// points: past the filesystem, over the bitmaps and inode tables the
/// journal is protecting, or onto another of the journal's own blocks.
///
/// Each run is checked as the walk reaches it, so the first bad block
/// stops the walk, and a map that breaks into more than
/// [`MAX_JOURNAL_MAP_RUNS`] runs is refused when it gets there.
///
/// Holes are left alone here, as the kernel leaves them to the lookup
/// that uses one (`jbd2_journal_bmap`); `JournalTarget::run` refuses
/// them the same way.
pub(crate) fn check_journal_map(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    inode: &super::Inode,
) -> Result<()> {
    check_journal_map_within(ext, dev, inode, MAX_JOURNAL_MAP_RUNS)
}

/// [`check_journal_map`] with at most `max_runs` map lookups.
pub(crate) fn check_journal_map_within(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    inode: &super::Inode,
    max_runs: usize,
) -> Result<()> {
    let layout = &ext.layout;
    let bs = layout.block_size as u64;
    let fs_blocks = layout.blocks_count as u64;
    // Every journal block is a distinct filesystem block, so a journal is
    // never larger than its filesystem. Refusing one that claims to be
    // leaves no part of the map unchecked.
    let n = inode.file_size().div_ceil(bs);
    if n > fs_blocks {
        return Err(crate::Error::InvalidImage(format!(
            "ext: the journal inode is {n} blocks long, larger than the filesystem \
             ({fs_blocks} blocks)"
        )));
    }
    // The blocks mapped so far, as disjoint ranges `start -> end`
    // (exclusive), touching ones merged: one entry for a contiguous
    // journal.
    let mut mapped: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut lookups = 0usize;
    let mut lblk = 0u64;
    while lblk < n {
        lookups += 1;
        if lookups > max_runs {
            return Err(crate::Error::InvalidImage(format!(
                "ext: the journal's block map breaks into more than {max_runs} runs \
                 before journal block {lblk} of {n}"
            )));
        }
        let run = ext.file_block_run(dev, inode, lblk as u32)?;
        let len = (run.len as u64).min(n - lblk);
        if run.phys != 0 {
            let start = run.phys as u64;
            let end = start + len;
            if start <= layout.first_data_block as u64 || end > fs_blocks {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: journal blocks {lblk}..{} map to blocks {start}..{end}, outside the \
                     filesystem ({fs_blocks} blocks)",
                    lblk + len,
                )));
            }
            // The ranges are disjoint and sorted, so only the last one
            // starting before `end` can reach into `start..end`.
            let below = mapped.range(..end).next_back().map(|(&s, &e)| (s, e));
            if let Some((s, _)) = below.filter(|&(_, e)| e > start) {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: the journal maps block {} twice",
                    s.max(start)
                )));
            }
            let mut merged = (start, end);
            if let Some((s, _)) = below.filter(|&(_, e)| e == start) {
                mapped.remove(&s);
                merged.0 = s;
            }
            if let Some(e) = mapped.remove(&end) {
                merged.1 = e;
            }
            mapped.insert(merged.0, merged.1);
        }
        lblk += len;
    }

    // Does any journal block lie in `start..start+len`?
    let hits = |start: u64, len: u64| {
        mapped
            .range(..start + len)
            .next_back()
            .is_some_and(|(_, &e)| e > start)
    };
    let refuse = |what: String, start: u64| {
        crate::Error::InvalidImage(format!(
            "ext: the journal maps {what} (block {start}) as a journal block"
        ))
    };
    for (gi, g) in layout.groups.iter().enumerate() {
        // The superblock copy, descriptor blocks and reserved GDT blocks at
        // the start of the group: the kernel's system zone takes the same
        // `ext4_num_base_meta_blocks` count from each group's first block.
        let base = layout.base_meta_blocks(gi as u32);
        if base > 0 && hits(g.start_block as u64, base as u64) {
            return Err(refuse(
                format!("group {gi}'s superblock or descriptor blocks"),
                g.start_block as u64,
            ));
        }
        for (what, start, len) in [
            ("block bitmap", g.block_bitmap, 1),
            ("inode bitmap", g.inode_bitmap, 1),
            ("inode table", g.inode_table, layout.inode_table_blocks),
        ] {
            if hits(start as u64, len as u64) {
                return Err(refuse(format!("group {gi}'s {what}"), start as u64));
            }
        }
    }
    Ok(())
}

/// Replay any committed-but-not-checkpointed transactions in the journal.
/// On clean exit (`s_start == 0`) this is a no-op.
///
/// Recovery runs in the two passes JBD2 requires, because a revoke record
/// suppresses replay of blocks from *earlier* transactions and can appear
/// after them in the log:
///
/// 1. **Scan** — walk the log from `s_start`, collecting each committed
///    transaction's tags and building a revoke table mapping a filesystem
///    block to the highest transaction id that revoked it. A transaction
///    with no commit block is partial and is dropped (replay is atomic).
/// 2. **Replay** — apply the staged blocks in transaction order, skipping
///    any block whose revoke id is at or after the transaction replaying
///    it (the kernel's `jbd2_journal_test_revoke` rule). That is what stops
///    stale metadata being written over a block that was since freed and
///    reused as file data.
///
/// Logs with checksums (v1 `COMPAT_CHECKSUM`, v2/v3 `INCOMPAT_CSUM_*`)
/// are verified on the way, the way the kernel's `fs/jbd2/recovery.c`
/// does. A failed check either marks the end of the log (a torn or
/// stale transaction: recovery stops there, successfully) or means a
/// committed transaction is corrupt. In the second case the transactions
/// before it are replayed, the journal is left needing recovery, and an
/// error names the transaction; see [`replay_journal_from`].
///
/// Returns `true` if any work was replayed (caller may need to refresh
/// in-memory bitmaps from disk).
pub(crate) fn replay_journal(ext: &super::Ext, dev: &mut dyn BlockDevice) -> Result<bool> {
    let jino = ext.sb.journal_inum;
    if jino == 0 {
        return Ok(false);
    }
    let journal_inode = ext.read_inode(dev, jino)?;
    replay_journal_from(ext, dev, &mut JournalTarget::Inode(journal_inode))
}

/// Whether the internal journal's log is clean (`s_start == 0`), with
/// the journal superblock checked first the way a replay checks it
/// ([`LogFormat::check`]: known features, and with v2/v3 its checksum)
/// and its block size matching: a corrupt superblock does not count as
/// clean. `false` when the filesystem has no internal journal, its first
/// block is a hole, or the check fails.
pub(crate) fn internal_log_is_clean(ext: &super::Ext, dev: &mut dyn BlockDevice) -> Result<bool> {
    let jino = ext.sb.journal_inum;
    if jino == 0 {
        return Ok(false);
    }
    let journal_inode = ext.read_inode(dev, jino)?;
    let phys = ext.file_block(dev, &journal_inode, 0)?;
    if phys == 0 {
        return Ok(false);
    }
    let bs = ext.layout.block_size as u64;
    let mut buf = vec![0u8; bs as usize];
    dev.read_at(phys as u64 * bs, &mut buf)?;
    let Ok(jsb) = JournalSuperblock::decode(&buf) else {
        return Ok(false);
    };
    Ok(jsb.start == 0 && jsb.blocksize as u64 == bs && LogFormat::check(&buf).is_ok())
}

/// [`replay_journal`] for a journal at `jt` — the internal journal inode or
/// an attached external journal device.
///
/// ## Checksums
///
/// With a dirty log, the journal superblock is checked first (known
/// features, crc32c checksum type, `s_checksum`); a mismatch refuses the
/// whole replay, as the kernel refuses to load such a journal. A clean
/// log is not checked: there is nothing to replay from it.
///
/// During the scan:
///
/// * A descriptor or revoke block whose `jbd2_journal_block_tail` does
///   not match (v2/v3) dooms its transaction; what that means is decided
///   at the transaction's commit block, as the kernel does with
///   `need_check_commit_time`. No commit block (the next block is stale
///   or of another sequence): the transaction was torn by a crash and
///   the log ends before it. A commit block older than the previous
///   transaction's (`h_commit_sec`): a stale block left over from an
///   earlier lap of the ring, also the end of the log. Otherwise the
///   transaction was committed and is corrupt. A descriptor that fails
///   its checksum and whose tags cannot be walked hides where its
///   transaction ends, so the scan cannot rule out a commit after it:
///   that transaction is treated as corrupt too. So is one whose tags
///   do parse when the scan then ends before its commit block but a
///   commit block for it, no older than the previous transaction's, lies
///   further on in the ring: a damaged tag list ended the walk too early
///   (or too late), and the end of the log the scan found is not one.
/// * A commit block whose checksum does not match (`h_chksum[0]` for
///   v2/v3, the crc32 of the descriptor and data blocks for v1) is the
///   same: end of the log when older than its predecessor, else corrupt.
///   The kernel records it as `j_failed_commit` and fails the mount.
///
/// After the scan, with v2/v3, each data block that would be written is
/// checked against its tag's checksum (`jbd2_block_tag_csum_verify`,
/// over the transaction id and the block as logged).
///
/// For a corrupt transaction the kernel's choices vary: a bad commit
/// block replays the transactions before it and then fails the mount, a
/// bad descriptor with a good commit replays nothing, and a bad data
/// block skips only that block and fails the mount after replaying
/// everything else. fstool does one thing in all three cases, the one
/// that never writes an untrusted block: replay every transaction before
/// the corrupt one (each was committed and verified whole, so the image
/// ends up exactly as it was after that transaction), leave the journal
/// superblock as it was (still needing recovery: replaying that prefix
/// again is harmless) and return an error naming the transaction, so
/// that e2fsck can take over.
pub(crate) fn replay_journal_from(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    jt: &mut JournalTarget<'_>,
) -> Result<bool> {
    recover_log(ext, dev, jt, false)
}

/// Discard the internal journal's log without replaying it: what the
/// kernel's `jbd2_journal_wipe` does for a dirty log on a filesystem
/// whose superblock does not say `needs_recovery` (`ext4_load_journal`).
/// The filesystem's own blocks are then the newer state, and the log is
/// a leftover that would be written over them.
///
/// The log is still scanned, as `jbd2_journal_skip_recovery` scans it, to
/// find the last transaction it holds: the journal superblock is marked
/// clean (`s_start = 0`) with `s_sequence` one past that transaction, so
/// no block of the discarded log can pass for part of a later one. No
/// filesystem block is written. A journal superblock or ring that does
/// not check out is an error, and the log is left as it is.
///
/// Returns `true` if there was a log to discard.
pub(crate) fn wipe_internal_log(ext: &super::Ext, dev: &mut dyn BlockDevice) -> Result<bool> {
    let jino = ext.sb.journal_inum;
    if jino == 0 {
        return Ok(false);
    }
    let journal_inode = ext.read_inode(dev, jino)?;
    let phys = ext.file_block(dev, &journal_inode, 0)?;
    if phys == 0 {
        return Ok(false);
    }
    let bs = ext.layout.block_size as u64;
    let mut buf = vec![0u8; bs as usize];
    dev.read_at(phys as u64 * bs, &mut buf)?;
    if JournalSuperblock::decode(&buf)?.start == 0 {
        return Ok(false);
    }
    recover_log(ext, dev, &mut JournalTarget::Inode(journal_inode), true)?;
    Ok(true)
}

/// [`replay_journal_from`], or with `wipe` the scan and the clean mark
/// without the replay between them (see [`wipe_internal_log`]).
fn recover_log(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    jt: &mut JournalTarget<'_>,
    wipe: bool,
) -> Result<bool> {
    let bs = ext.layout.block_size;
    let sb_idx = jt.sb_index(bs);
    let jsb_buf = jt.read_block(ext, dev, sb_idx)?;
    let jsb = JournalSuperblock::decode(&jsb_buf)?;
    if jsb.start == 0 {
        return Ok(false);
    }
    if jsb.blocksize != bs {
        return Err(crate::Error::InvalidImage(format!(
            "ext: journal blocksize {} != FS blocksize {bs}",
            jsb.blocksize
        )));
    }
    let fmt = LogFormat::check(&jsb_buf)?;
    // The internal journal's ring must lie inside the journal inode.
    if let JournalTarget::Inode(inode) = &*jt {
        jsb.check_ring(inode.file_size() / bs as u64)?;
    }
    // Only a dirty log is read or written through the internal journal's
    // map; a clean one uses nothing past its superblock.
    if let JournalTarget::Inode(inode) = &*jt {
        check_journal_map(ext, dev, inode)?;
    }
    // The log starts inside its ring, `s_first..s_maxlen` (see
    // [`ring_next`]). The kernel refuses to read a log block at or past
    // `s_maxlen` ("corrupted journal superblock", `jread`); a start below
    // `s_first` is the journal superblock or a block the ring never
    // reaches. Either way the block there is no log block, and scanning
    // from it would end the log at once and mark it clean.
    if jsb.start < jsb.first || jsb.start >= jsb.maxlen {
        return Err(crate::Error::InvalidImage(format!(
            "ext: journal log start s_start = {} is outside the ring ({}..{})",
            jsb.start, jsb.first, jsb.maxlen
        )));
    }

    // -- pass 1: scan ---------------------------------------------------
    //
    // Collect committed transactions and their revoke records. Nothing is
    // written to the filesystem in this pass.
    let mut idx = jsb.start;
    let mut expected_tid = jsb.sequence;
    let mut staged: Vec<StagedTransaction> = Vec::new();
    let mut corrupt: Option<Corrupt> = None;
    // `h_commit_sec` of the last good commit block. A checksum failure
    // in a transaction whose commit block is older is a stale block from
    // an earlier lap of the ring that happens to carry the expected
    // sequence number (the kernel's `last_trans_commit_time`).
    let mut last_commit_time: u64 = 0;
    // A forged log can chain descriptors that never make forward progress.
    // The usable ring is `first..maxlen`; a scan can never legitimately
    // visit more journal blocks than the ring holds.
    let ring_size = jsb.maxlen.saturating_sub(jsb.first).max(1) as u64;
    let mut blocks_visited: u64 = 0;
    // `(block after it, tid)` of the first descriptor of the transaction
    // being scanned, until its commit block.
    let mut first_descriptor: Option<(u32, u32)> = None;
    // The last log block the scan read: where it ended.
    let mut last_read;
    // The scan ended on a descriptor that fails its checksum and whose
    // tags cannot be walked.
    let mut unreadable_tags = false;
    'transactions: loop {
        let tid = expected_tid;
        let mut pending: Vec<StagedBlock> = Vec::new();
        // Revokes seen in this transaction, held aside until it commits —
        // an uncommitted transaction's records must not affect recovery.
        let mut pending_revokes: Vec<u64> = Vec::new();
        // A descriptor or revoke block of this transaction failed its
        // checksum; decided at the commit block (see above).
        let mut bad_block: Option<&'static str> = None;
        // Checksum v1: crc32 of the descriptor and data blocks so far.
        let mut v1_crc: u32 = !0;
        loop {
            blocks_visited += 1;
            if blocks_visited > ring_size {
                return Err(crate::Error::InvalidImage(
                    "ext4: journal replay exceeded ring size".into(),
                ));
            }
            last_read = idx;
            let block = jt.read_block(ext, dev, idx)?;
            let magic = u32::from_be_bytes(block[0..4].try_into().unwrap());
            if magic != JBD2_MAGIC {
                break 'transactions;
            }
            let blocktype = u32::from_be_bytes(block[4..8].try_into().unwrap());
            let sequence = u32::from_be_bytes(block[8..12].try_into().unwrap());
            if sequence != tid {
                break 'transactions;
            }
            idx = ring_next(idx, &jsb);

            match blocktype {
                JBD2_DESCRIPTOR_BLOCK => {
                    first_descriptor.get_or_insert((idx, tid));
                    if !fmt.block_tail_ok(&block) {
                        bad_block.get_or_insert("a descriptor block fails its checksum");
                    }
                    let tags = match parse_descriptor_tags(&block, bs, fmt.incompat) {
                        Ok((tags, _)) => tags,
                        // With its checksum failed and its tags past
                        // reading, the scan cannot find where this
                        // transaction's data ends. A torn descriptor at
                        // the end of the log looks like this, and so does
                        // a damaged one with a committed transaction after
                        // it. End the scan here; the search below for this
                        // transaction's commit block tells the two apart
                        // (the kernel's `count_tags` walks on regardless
                        // and fails the mount if a newer commit follows).
                        Err(_) if bad_block.is_some() => {
                            unreadable_tags = true;
                            break 'transactions;
                        }
                        Err(e) => return Err(e),
                    };
                    if fmt.csum_v1() {
                        v1_crc = crc32_be(v1_crc, &block);
                    }
                    for tag in tags {
                        blocks_visited += 1;
                        if blocks_visited > ring_size {
                            return Err(crate::Error::InvalidImage(
                                "ext4: journal replay exceeded ring size".into(),
                            ));
                        }
                        if fmt.csum_v1() && bad_block.is_none() {
                            let data = jt.read_block(ext, dev, idx)?;
                            v1_crc = crc32_be(v1_crc, &data);
                        }
                        // Record where the payload lives; pass 2 reads it.
                        pending.push(StagedBlock {
                            fs_block: tag.fs_block,
                            journal_idx: idx,
                            flags: tag.flags,
                            csum: tag.csum,
                        });
                        idx = ring_next(idx, &jsb);
                    }
                }
                JBD2_REVOKE_BLOCK => {
                    if fmt.block_tail_ok(&block) {
                        pending_revokes.extend(parse_revoke_records(&block, bs, fmt.incompat)?);
                    } else {
                        // Its records cannot be trusted, and the
                        // transaction is not replayed either way.
                        bad_block.get_or_insert("a revoke block fails its checksum");
                    }
                }
                JBD2_COMMIT_BLOCK => {
                    first_descriptor = None;
                    let commit_time = u64::from_be_bytes(
                        block[COMMIT_OFF_SEC..COMMIT_OFF_SEC + 8]
                            .try_into()
                            .unwrap(),
                    );
                    let mut commit_bad = !fmt.commit_ok(&block);
                    if fmt.csum_v1() {
                        // A v1 commit block carries the crc32 of its
                        // transaction, or no checksum at all (one written
                        // before the feature was turned on).
                        let ty = block[COMMIT_OFF_CHKSUM_TYPE];
                        let size = block[COMMIT_OFF_CHKSUM_SIZE];
                        let found = u32::from_be_bytes(
                            block[COMMIT_OFF_CHKSUM..COMMIT_OFF_CHKSUM + 4]
                                .try_into()
                                .unwrap(),
                        );
                        let matches = ty == JBD2_CRC32_CHKSUM
                            && size == JBD2_CRC32_CHKSUM_SIZE
                            && found == v1_crc;
                        let unused = ty == 0 && size == 0 && found == 0;
                        commit_bad |= !(matches || unused);
                    }
                    if commit_bad || bad_block.is_some() {
                        if commit_time < last_commit_time {
                            // Stale: the log ended before this block.
                            break 'transactions;
                        }
                        let why = if commit_bad {
                            "its commit block fails its checksum"
                        } else {
                            bad_block.unwrap_or_default()
                        };
                        corrupt = Some(Corrupt {
                            tid,
                            why: why.into(),
                        });
                        break 'transactions;
                    }
                    last_commit_time = commit_time;
                    staged.push(StagedTransaction {
                        tid,
                        blocks: pending,
                        revokes: pending_revokes,
                    });
                    expected_tid = expected_tid.wrapping_add(1);
                    break;
                }
                // Anything else (including a partial transaction whose
                // commit never landed) ends recovery. `pending` and
                // `pending_revokes` are dropped: replay is atomic.
                _ => break 'transactions,
            }
        }
    }
    // The scan ended without finding the commit block of the transaction
    // it was reading. That is the end of the log only if the commit block
    // is nowhere further on: one that is still out there means the
    // transaction was committed, and marking the log clean would drop it
    // for good. Two cases search for it, as far as the log start; a
    // commit block found makes the transaction corrupt, and the log stays
    // pending.
    //
    // - After one of its descriptors: the tag list says where its data
    //   ends, but nothing proves the list undamaged. Checksum v1 and logs
    //   without checksums have no descriptor checksum, and a v2/v3 one can
    //   fail and still parse. A damaged list can stop the walk on one of
    //   the transaction's own payload blocks (which never carry the
    //   journal magic) or carry it past its commit block. Search from the
    //   transaction's first descriptor.
    // - Before any descriptor, with nothing committed before it (the
    //   block at `s_start` itself, typically): a damaged header, a lost
    //   magic or sequence, looks just like a log with nothing in it, which
    //   is marked clean below. Search from the block after the one the
    //   scan ended on. After a committed transaction such a block ends the
    //   log with no search, as in the kernel's scan, so replaying a log
    //   whose last transaction committed reads nothing more.
    //
    // A wipe discards the log whatever it holds: nothing is searched for,
    // and no transaction is replayed or reported corrupt. Only the count
    // of the transactions scanned is kept, in `expected_tid`.
    if wipe {
        staged.clear();
        corrupt = None;
    } else if corrupt.is_none() {
        let lost = match first_descriptor {
            Some((from, tid)) if unreadable_tags => Some((
                from,
                tid,
                "a descriptor block fails its checksum and its tags cannot be read, and \
                 the transaction's commit block is further on in the log",
            )),
            Some((from, tid)) => Some((
                from,
                tid,
                "the scan ended inside it, before the transaction's commit block, which \
                 is further on in the log (a damaged descriptor tag list)",
            )),
            None if staged.is_empty() => Some((
                ring_next(last_read, &jsb),
                expected_tid,
                "a damaged log block ended the scan before the transaction's commit \
                 block, which is further on in the log",
            )),
            None => None,
        };
        if let Some((from, tid, why)) = lost
            && commit_block_ahead(ext, dev, jt, &jsb, from, tid, last_commit_time)?
        {
            corrupt = Some(Corrupt {
                tid,
                why: why.into(),
            });
        }
    }

    // With v2/v3, check every data block that will be written against its
    // tag before writing any. A bad one makes its transaction corrupt;
    // recovery stops before it. Dropping a transaction drops its revokes,
    // which can expose blocks of earlier transactions that were skipped
    // as revoked, so check again until nothing changes (each round only
    // happens on corruption, and the prefix shrinks every time).
    if fmt.csum_v2or3() {
        loop {
            let table = build_revoke_table(&staged);
            match first_bad_data_block(ext, dev, jt, &fmt, &staged, &table)? {
                None => break,
                Some((t, why)) => {
                    corrupt = Some(Corrupt {
                        tid: staged[t].tid,
                        why,
                    });
                    staged.truncate(t);
                }
            }
        }
    }
    let revoke_table = build_revoke_table(&staged);

    let replayed = !staged.is_empty();

    // A committed grow of an autogrow volume journals blocks past the
    // old end of the volume. Their device range was added before the
    // commit, but a crash can lose a length change that was not yet
    // durable, leaving the device shorter than the blocks to replay.
    // Extend it again rather than fail (or, worse, have some backends
    // drop the write); where it cannot grow, say so plainly.
    let mut need_end = 0u64;
    for txn in &staged {
        for b in &txn.blocks {
            if is_revoked(&revoke_table, b.fs_block, txn.tid) {
                continue;
            }
            let end = b
                .fs_block
                .checked_add(1)
                .and_then(|n| n.checked_mul(bs as u64))
                .ok_or_else(|| {
                    crate::Error::InvalidImage(format!(
                        "ext: journal replays block {} beyond any device size",
                        b.fs_block
                    ))
                })?;
            need_end = need_end.max(end);
        }
    }
    let have = dev.total_size();
    if need_end > have {
        let limit = ext
            .autogrow
            .as_ref()
            .filter(|a| a.device_can_grow())
            .map(|a| a.limit_blocks() * bs as u64);
        match limit {
            Some(limit) if need_end <= limit => dev.grow_to(need_end)?,
            _ => {
                return Err(crate::Error::InvalidImage(format!(
                    "ext: the journal replays blocks up to byte {need_end}, past the end of \
                     the device ({have} bytes), and the device cannot grow to cover them. \
                     The image was probably truncated after a crash while it was growing: \
                     restore its length (e.g. `truncate -s {need_end} <image>`) and open \
                     it again"
                )));
            }
        }
    }

    // -- pass 2: replay --------------------------------------------------
    //
    // Now that the whole revoke table is known, apply each committed
    // transaction in order.
    //
    // A descriptor's payload blocks sit at consecutive journal indices,
    // so they are read a physically-contiguous run at a time, and runs of
    // consecutive target blocks land with one write. Blocks are still
    // applied in log order, and a revoked block is never written.
    let bsz = bs as usize;
    let mut run_buf: Vec<u8> = Vec::new();
    let mut out_buf: Vec<u8> = Vec::new();
    for txn in &staged {
        let blocks = &txn.blocks;
        for_each_payload_run(ext, dev, jt, blocks, &mut run_buf, |dev, i, run| {
            // Apply the run's blocks in order, merging writes to
            // consecutive filesystem blocks.
            let mut pending: Option<u64> = None; // first fs block of `out_buf`
            out_buf.clear();
            for (k, data) in run.chunks_exact(bsz).enumerate() {
                let b = &blocks[i + k];
                if is_revoked(&revoke_table, b.fs_block, txn.tid) {
                    // Revoked by this or a later transaction — the block
                    // was freed and may now hold unrelated data. Leave it
                    // alone.
                    continue;
                }
                let extends = matches!(pending, Some(first)
                    if first.checked_add((out_buf.len() / bsz) as u64) == Some(b.fs_block));
                if !extends {
                    if let Some(first) = pending.take() {
                        dev.write_at(first * bs as u64, &out_buf)?;
                    }
                    out_buf.clear();
                    pending = Some(b.fs_block);
                }
                let at = out_buf.len();
                out_buf.extend_from_slice(data);
                if b.flags & JBD2_FLAG_ESCAPE != 0 {
                    out_buf[at..at + 4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
                }
            }
            if let Some(first) = pending {
                dev.write_at(first * bs as u64, &out_buf)?;
            }
            Ok(())
        })?;
    }

    if let Some(c) = corrupt {
        // The journal superblock is left alone: the log still needs
        // recovering, and the prefix just written is replayed again,
        // harmlessly, by whoever does it.
        return Err(crate::Error::InvalidImage(format!(
            "ext: journal transaction {} is corrupt: {}. Replayed the {} committed \
             transaction(s) before it and left the journal needing recovery; run \
             e2fsck on the image to repair it",
            c.tid,
            c.why,
            staged.len()
        )));
    }

    if replayed {
        // Every replayed block must be on disk before the journal stops
        // pointing at it: once the clean mark is durable nothing replays
        // those blocks again, so a crash that kept the mark but lost a
        // home write would lose that write for good. The kernel's
        // `jbd2_journal_recover` ends with the same flush. It is the
        // filesystem device that needs it; an external journal is
        // flushed separately below.
        dev.sync()?;
    }
    // Mark the journal clean: s_start = 0, s_sequence = next-expected
    // tid (so the next mutation reuses a fresh sequence). Clear the
    // FS-level INCOMPAT_RECOVER if it was set (we have, in fact, done
    // the recovery).
    //
    // That holds when the scan found no committed transaction too (a
    // crash before the first commit block landed, or a kernel crash
    // with nothing left in the log): the log was pending, and left so,
    // every later commit refuses it. The kernel's recovery ends with
    // the new log tail written either way. With nothing replayed the
    // sequence moves one past the transaction the scan stopped at, as
    // `jbd2_journal_recover` does, so no block of that torn transaction
    // can pass for part of the next one.
    let next_tid = if replayed {
        expected_tid
    } else {
        expected_tid.wrapping_add(1)
    };
    let mut jsb_new = jsb_buf.clone();
    set_start(&mut jsb_new, 0);
    set_sequence(&mut jsb_new, next_tid);
    jt.write_block(ext, dev, sb_idx, &jsb_new)?;
    // And the clean mark is durable before the log is reused: the
    // next commit overwrites it from `s_first`, and a crash that kept
    // the old `s_start` would then replay a damaged log over blocks
    // already home. The kernel writes it with `REQ_FUA`
    // (`journal_reset`) for the same reason.
    jt.sync(dev)?;
    Ok(replayed)
}

/// Whether a commit block for transaction `tid` sits in the ring from
/// index `from` up to (not including) the log start, with a commit time
/// no older than `not_before` (an older one is a stale block from an
/// earlier lap, as in [`replay_journal_from`]'s scan). Reads at most one
/// lap of the ring.
fn commit_block_ahead(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    jt: &mut JournalTarget<'_>,
    jsb: &JournalSuperblock,
    from: u32,
    tid: u32,
    not_before: u64,
) -> Result<bool> {
    let be32 = |b: &[u8], at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
    let mut idx = from;
    for _ in jsb.first..jsb.maxlen {
        if idx == jsb.start {
            break;
        }
        let block = jt.read_block(ext, dev, idx)?;
        if be32(&block, 0) == JBD2_MAGIC
            && be32(&block, 4) == JBD2_COMMIT_BLOCK
            && be32(&block, 8) == tid
        {
            let sec = u64::from_be_bytes(
                block[COMMIT_OFF_SEC..COMMIT_OFF_SEC + 8]
                    .try_into()
                    .unwrap(),
            );
            if sec >= not_before {
                return Ok(true);
            }
        }
        idx = ring_next(idx, jsb);
    }
    Ok(false)
}

/// Compute the next journal ring index. `idx` wraps from `maxlen - 1` back
/// to `first` (block 0 is the SB; usable log is `first..maxlen`).
pub(crate) fn ring_next(idx: u32, jsb: &JournalSuperblock) -> u32 {
    let next = idx + 1;
    if next >= jsb.maxlen { jsb.first } else { next }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ParsedTag {
    pub fs_block: u64,
    pub flags: u16,
    /// The tag's data-block checksum: 32-bit `t_checksum` of a v3 tag,
    /// 16-bit `t_checksum` of a v2 one, zero without either.
    pub csum: u32,
}

/// Parse a descriptor block's tag array into `(tags, total_count)`.
pub(crate) fn parse_descriptor_tags(
    buf: &[u8],
    block_size: u32,
    feature_incompat: u32,
) -> Result<(Vec<ParsedTag>, usize)> {
    let mut out = Vec::new();
    let mut off = 12usize;
    // Stop when a whole tag no longer fits, exactly as the kernel does —
    // a short trailing slot is the end of the array, not a corrupt journal.
    // Nothing else ends the walk but `LAST_TAG`: a first tag for block 0
    // with no flags is a real tag (the kernel logs block 0, which holds
    // the superblock on a 4 KiB volume), as in the kernel's `count_tags`.
    let limit = descriptor_payload_len(block_size, feature_incompat).min(buf.len());
    let tag_bytes = journal_tag_bytes(feature_incompat);
    while off + tag_bytes <= limit {
        let (fs_block, flags, sz) = decode_tag(&buf[off..], feature_incompat)?;
        let csum = if feature_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3 != 0 {
            // journal_block_tag3_t: {blocknr, flags, blocknr_high, checksum}.
            u32::from_be_bytes(buf[off + 12..off + 16].try_into().unwrap())
        } else if feature_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2 != 0 {
            // journal_block_tag_t: {blocknr, checksum (16), flags, ...}.
            u16::from_be_bytes(buf[off + 4..off + 6].try_into().unwrap()) as u32
        } else {
            0
        };
        out.push(ParsedTag {
            fs_block,
            flags,
            csum,
        });
        off += sz;
        if flags & JBD2_FLAG_LAST_TAG != 0 {
            break;
        }
    }
    let count = out.len();
    Ok((out, count))
}

pub(crate) fn parse_revoke_records(
    buf: &[u8],
    block_size: u32,
    feature_incompat: u32,
) -> Result<Vec<u64>> {
    if buf.len() < 16 {
        return Err(crate::Error::InvalidImage(
            "ext: journal revoke block shorter than header".into(),
        ));
    }
    let count = u32::from_be_bytes(buf[12..16].try_into().unwrap()) as usize;
    let checksum_tail = if feature_incompat
        & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3)
        != 0
    {
        4
    } else {
        0
    };
    let limit = block_size as usize - checksum_tail;
    if count < 16 || count > limit || count > buf.len() {
        return Err(crate::Error::InvalidImage(format!(
            "ext: journal revoke byte count {count} is out of bounds"
        )));
    }
    let record_size = if feature_incompat & JBD2_FEATURE_INCOMPAT_64BIT != 0 {
        8
    } else {
        4
    };
    if !(count - 16).is_multiple_of(record_size) {
        return Err(crate::Error::InvalidImage(
            "ext: journal revoke records are misaligned".into(),
        ));
    }
    let mut records = Vec::with_capacity((count - 16) / record_size);
    for record in buf[16..count].chunks_exact(record_size) {
        records.push(if record_size == 8 {
            u64::from_be_bytes(record.try_into().unwrap())
        } else {
            u32::from_be_bytes(record.try_into().unwrap()) as u64
        });
    }
    Ok(records)
}

/// Tags one descriptor block holds in the log format `fmt` — the
/// feature-aware [`descriptor_tag_capacity`]. The first descriptor of a
/// transaction loses 16 bytes to the UUID after its first tag, and v2/v3
/// lose 4 more to the block tail.
pub(crate) fn tag_capacity(fmt: &LogFormat, block_size: u32, is_first_descriptor: bool) -> usize {
    tag_capacity_for(fmt.incompat, block_size, is_first_descriptor)
}

/// [`tag_capacity`] from the journal superblock's incompat features.
pub(crate) fn tag_capacity_for(incompat: u32, block_size: u32, is_first_descriptor: bool) -> usize {
    let uuid_overhead = if is_first_descriptor { 16 } else { 0 };
    (descriptor_payload_len(block_size, incompat) - 12 - uuid_overhead)
        / journal_tag_bytes(incompat)
}

/// The fewest tags a descriptor holds in any log format this writer
/// emits (checksum-v3: 16-byte tags and a block tail), for sizing a
/// transaction before the journal superblock has been read.
pub(crate) fn min_tag_capacity(block_size: u32, is_first_descriptor: bool) -> usize {
    tag_capacity_for(
        JBD2_FEATURE_INCOMPAT_64BIT | JBD2_FEATURE_INCOMPAT_CSUM_V3,
        block_size,
        is_first_descriptor,
    )
}

/// One tag to encode: target block, flags (`ESCAPE` only; the encoder adds
/// `SAME_UUID` and `LAST_TAG`) and the data checksum (v2/v3).
struct TagSpec {
    fs_block: u64,
    flags: u16,
    csum: u32,
}

/// Encode a descriptor block in the log format `fmt`: the tag layout its
/// features select (classic, 64-bit, v2, v3) and, with v2/v3, the block
/// tail checksum. With no features it matches [`encode_descriptor_block`].
fn encode_descriptor_fmt(
    fmt: &LogFormat,
    block_size: u32,
    sequence: u32,
    tags: &[TagSpec],
    uuid: &[u8; 16],
    is_first_descriptor: bool,
    is_last_descriptor: bool,
) -> Vec<u8> {
    let mut out = vec![0u8; block_size as usize];
    out[..12].copy_from_slice(&encode_header(JBD2_DESCRIPTOR_BLOCK, sequence));
    let tag_bytes = journal_tag_bytes(fmt.incompat);
    let is_64bit = fmt.incompat & JBD2_FEATURE_INCOMPAT_64BIT != 0;
    let mut off = 12usize;
    for (i, t) in tags.iter().enumerate() {
        let is_very_first_tag = is_first_descriptor && i == 0;
        let mut flags = t.flags;
        if !is_very_first_tag {
            flags |= JBD2_FLAG_SAME_UUID;
        }
        if is_last_descriptor && i + 1 == tags.len() {
            flags |= JBD2_FLAG_LAST_TAG;
        }
        let tag = &mut out[off..off + tag_bytes];
        tag[0..4].copy_from_slice(&(t.fs_block as u32).to_be_bytes());
        if fmt.csum_v3() {
            tag[4..8].copy_from_slice(&(flags as u32).to_be_bytes());
            tag[8..12].copy_from_slice(&((t.fs_block >> 32) as u32).to_be_bytes());
            tag[12..16].copy_from_slice(&t.csum.to_be_bytes());
        } else {
            tag[4..6].copy_from_slice(&(t.csum as u16).to_be_bytes());
            tag[6..8].copy_from_slice(&flags.to_be_bytes());
            if is_64bit {
                tag[8..12].copy_from_slice(&((t.fs_block >> 32) as u32).to_be_bytes());
            }
        }
        off += tag_bytes;
        if is_very_first_tag {
            out[off..off + 16].copy_from_slice(uuid);
            off += 16;
        }
    }
    fmt.set_block_tail(&mut out);
    out
}

/// Write a fresh transaction into the journal: descriptor, data payload
/// blocks, commit. Updates the in-memory `jsb` view (the caller is
/// responsible for stamping the new `s_sequence` / `s_start` into the
/// on-disk journal SB at the right moment).
///
/// `jsb_buf` is the live journal-superblock block (read+modified+written
/// here). `start_idx` is the journal block index where this transaction
/// begins.
///
/// The log is written in the format the journal superblock declares —
/// classic tags for fstool's own journals, and for one the kernel
/// switched to 64-bit and checksummed tags (it does so on every mount of
/// a `metadata_csum` filesystem) the matching tags, block tails and
/// commit checksum, so the kernel and e2fsck can recover it. A payload
/// starting with the JBD2 magic is escaped (`JBD2_FLAG_ESCAPE`) so it
/// cannot pass for a journal block.
///
/// Returns the journal block index immediately past the commit block —
/// where the next transaction would start.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_transaction(
    ext: &super::Ext,
    dev: &mut dyn BlockDevice,
    jt: &mut JournalTarget<'_>,
    jsb_buf: &mut [u8],
    jsb: &JournalSuperblock,
    start_idx: u32,
    tid: u32,
    blocks: &[JournalBlock],
    commit_sec: u64,
    commit_nsec: u32,
) -> Result<u32> {
    let bs = ext.layout.block_size;
    let fmt = LogFormat::from_jsb(jsb_buf);
    let first_cap = tag_capacity(&fmt, bs, true);
    let next_cap = tag_capacity(&fmt, bs, false);

    // Total journal blocks: one descriptor per chunk + every data
    // block + one trailing commit. First chunk holds up to `first_cap`
    // tags (it carries the UUID payload), subsequent chunks up to
    // `next_cap` each.
    let n_descs = if blocks.len() <= first_cap {
        // Covers both the empty case (0 data blocks → 1 descriptor
        // carrying just the UUID + commit) and the "fits in the
        // first chunk" case.
        1
    } else {
        1 + (blocks.len() - first_cap).div_ceil(next_cap)
    };
    let need = (n_descs + blocks.len() + 1) as u32;
    let avail = jsb.maxlen.saturating_sub(jsb.first);
    if need > avail {
        return Err(crate::Error::Unsupported(format!(
            "ext: journal too small ({} blocks, transaction needs {need})",
            jsb.maxlen
        )));
    }

    // The payloads as logged: a block starting with the journal magic
    // goes in with those four bytes zeroed and `ESCAPE` on its tag;
    // replay puts the magic back.
    let magic = JBD2_MAGIC.to_be_bytes();
    let payloads: Vec<(u16, std::borrow::Cow<'_, [u8]>)> = blocks
        .iter()
        .map(|jb| {
            debug_assert_eq!(jb.bytes.len(), bs as usize, "journal payload wrong size");
            if jb.bytes.starts_with(&magic) {
                let mut v = jb.bytes.clone();
                v[..4].fill(0);
                (JBD2_FLAG_ESCAPE, std::borrow::Cow::Owned(v))
            } else {
                (0, std::borrow::Cow::Borrowed(&jb.bytes[..]))
            }
        })
        .collect();

    // Lay the transaction out first — (descriptor, its data blocks) per
    // chunk, then the commit — so it can be written a contiguous run of
    // journal blocks at a time rather than one device write per block.
    let mut chunks: Vec<(Vec<u8>, std::ops::Range<usize>)> = Vec::with_capacity(n_descs);
    let mut v1_crc: u32 = !0;
    let mut chunk_start = 0usize;
    let mut is_first_desc = true;
    loop {
        let cap = if is_first_desc { first_cap } else { next_cap };
        let chunk_end = (chunk_start + cap).min(blocks.len());
        let is_last_desc = chunk_end == blocks.len();
        let tags: Vec<TagSpec> = (chunk_start..chunk_end)
            .map(|k| TagSpec {
                fs_block: blocks[k].fs_block as u64,
                flags: payloads[k].0,
                csum: if fmt.csum_v2or3() {
                    fmt.data_csum(tid, &payloads[k].1)
                } else {
                    0
                },
            })
            .collect();
        let desc =
            encode_descriptor_fmt(&fmt, bs, tid, &tags, &jsb.uuid, is_first_desc, is_last_desc);
        if fmt.csum_v1() {
            v1_crc = crc32_be(v1_crc, &desc);
            for (_, data) in &payloads[chunk_start..chunk_end] {
                v1_crc = crc32_be(v1_crc, data);
            }
        }
        chunks.push((desc, chunk_start..chunk_end));
        chunk_start = chunk_end;
        is_first_desc = false;
        // An empty transaction is one empty descriptor and the commit.
        if is_last_desc {
            break;
        }
    }
    let mut commit = encode_commit_block(bs, tid, commit_sec, commit_nsec);
    if fmt.csum_v1() {
        commit[COMMIT_OFF_CHKSUM_TYPE] = JBD2_CRC32_CHKSUM;
        commit[COMMIT_OFF_CHKSUM_SIZE] = JBD2_CRC32_CHKSUM_SIZE;
        commit[COMMIT_OFF_CHKSUM..COMMIT_OFF_CHKSUM + 4].copy_from_slice(&v1_crc.to_be_bytes());
    }
    if fmt.csum_v2or3() {
        let c = jbd2_chksum_with_hole(fmt.seed, &commit, COMMIT_OFF_CHKSUM);
        commit[COMMIT_OFF_CHKSUM..COMMIT_OFF_CHKSUM + 4].copy_from_slice(&c.to_be_bytes());
    }

    let mut items: Vec<(u32, &[u8])> = Vec::with_capacity(need as usize);
    let mut idx = start_idx;
    for (desc, range) in &chunks {
        items.push((idx, desc));
        idx = ring_next(idx, jsb);
        for (_, data) in &payloads[range.clone()] {
            items.push((idx, data));
            idx = ring_next(idx, jsb);
        }
    }
    items.push((idx, &commit));
    let after = ring_next(idx, jsb);
    write_journal_blocks(ext, dev, jt, &items)?;

    // Bump the in-memory copy of the journal SB. Caller writes it back
    // at the right moment (after the commit block hits disk).
    set_start(jsb_buf, start_idx);
    set_sequence(jsb_buf, tid);
    Ok(after)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Transaction sizing follows the log format: a kernel-upgraded v3
    /// journal fits half as many tags per descriptor as a classic one,
    /// and `min_tag_capacity` is never above any format's capacity.
    #[test]
    fn tag_capacity_follows_the_log_format() {
        assert_eq!(tag_capacity_for(0, 4096, true), (4096 - 12 - 16) / 8);
        assert_eq!(
            tag_capacity_for(0, 4096, true),
            descriptor_tag_capacity(4096, true)
        );
        let v3 = JBD2_FEATURE_INCOMPAT_64BIT | JBD2_FEATURE_INCOMPAT_CSUM_V3;
        assert_eq!(tag_capacity_for(v3, 4096, true), (4096 - 4 - 12 - 16) / 16);
        assert_eq!(tag_capacity_for(v3, 4096, false), (4096 - 4 - 12) / 16);
        for incompat in [
            0,
            JBD2_FEATURE_INCOMPAT_64BIT,
            JBD2_FEATURE_INCOMPAT_CSUM_V2,
            JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_64BIT,
            v3,
        ] {
            for first in [true, false] {
                for bs in [1024, 4096] {
                    assert!(min_tag_capacity(bs, first) <= tag_capacity_for(incompat, bs, first));
                }
            }
        }
    }

    #[test]
    fn header_round_trip() {
        let h = encode_header(JBD2_COMMIT_BLOCK, 0x1234_5678);
        assert_eq!(u32::from_be_bytes(h[0..4].try_into().unwrap()), JBD2_MAGIC);
        assert_eq!(
            u32::from_be_bytes(h[4..8].try_into().unwrap()),
            JBD2_COMMIT_BLOCK
        );
        assert_eq!(
            u32::from_be_bytes(h[8..12].try_into().unwrap()),
            0x1234_5678
        );
    }

    #[test]
    fn descriptor_layout() {
        let blocks = vec![
            JournalBlock {
                fs_block: 100,
                bytes: vec![0; 1024],
            },
            JournalBlock {
                fs_block: 200,
                bytes: vec![0; 1024],
            },
        ];
        let uuid = [0xAA; 16];
        let buf = encode_descriptor_block(1024, 7, &blocks, &uuid, true, true);
        // Header.
        assert_eq!(
            u32::from_be_bytes(buf[0..4].try_into().unwrap()),
            JBD2_MAGIC
        );
        assert_eq!(
            u32::from_be_bytes(buf[4..8].try_into().unwrap()),
            JBD2_DESCRIPTOR_BLOCK
        );
        assert_eq!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 7);
        // Tag 0: block 100, no SAME_UUID, no LAST_TAG, UUID embedded.
        assert_eq!(u32::from_be_bytes(buf[12..16].try_into().unwrap()), 100);
        let flags0 = u16::from_be_bytes(buf[18..20].try_into().unwrap());
        assert_eq!(flags0 & JBD2_FLAG_SAME_UUID, 0);
        assert_eq!(flags0 & JBD2_FLAG_LAST_TAG, 0);
        assert_eq!(&buf[20..36], &uuid);
        // Tag 1 starts at offset 36 (12 hdr + 24 tag0). LAST_TAG + SAME_UUID set.
        assert_eq!(u32::from_be_bytes(buf[36..40].try_into().unwrap()), 200);
        let flags1 = u16::from_be_bytes(buf[42..44].try_into().unwrap());
        assert!(flags1 & JBD2_FLAG_SAME_UUID != 0);
        assert!(flags1 & JBD2_FLAG_LAST_TAG != 0);
    }

    #[test]
    fn descriptor_round_trip_parses() {
        let blocks = vec![
            JournalBlock {
                fs_block: 100,
                bytes: vec![0; 1024],
            },
            JournalBlock {
                fs_block: 200,
                bytes: vec![0; 1024],
            },
            JournalBlock {
                fs_block: 300,
                bytes: vec![0; 1024],
            },
        ];
        let uuid = [0x42; 16];
        let buf = encode_descriptor_block(1024, 9, &blocks, &uuid, true, true);
        let (tags, n) = parse_descriptor_tags(&buf, 1024, 0).unwrap();
        assert_eq!(n, 3);
        assert_eq!(tags[0].fs_block, 100);
        assert_eq!(tags[1].fs_block, 200);
        assert_eq!(tags[2].fs_block, 300);
        assert!(tags[2].flags & JBD2_FLAG_LAST_TAG != 0);
    }

    #[test]
    fn continuation_descriptor_first_tag_reuses_uuid() {
        let blocks = [JournalBlock {
            fs_block: 400,
            bytes: vec![0; 1024],
        }];
        let uuid = [0x42; 16];
        let buf = encode_descriptor_block(1024, 9, &blocks, &uuid, false, true);
        let (tags, n) = parse_descriptor_tags(&buf, 1024, 0).unwrap();
        assert_eq!(n, 1);
        assert_eq!(tags[0].fs_block, 400);
        assert!(tags[0].flags & JBD2_FLAG_SAME_UUID != 0);
        assert!(tags[0].flags & JBD2_FLAG_LAST_TAG != 0);
    }

    #[test]
    fn descriptor_without_same_uuid_carries_uuid_after_first_tag() {
        let mut buf = vec![0u8; 1024];
        buf[..12].copy_from_slice(&encode_header(JBD2_DESCRIPTOR_BLOCK, 9));
        buf[12..16].copy_from_slice(&100u32.to_be_bytes());
        buf[18..20].copy_from_slice(&0u16.to_be_bytes());
        buf[20..36].fill(0x11);
        buf[36..40].copy_from_slice(&200u32.to_be_bytes());
        buf[42..44].copy_from_slice(&JBD2_FLAG_LAST_TAG.to_be_bytes());
        buf[44..60].fill(0x22);

        let (tags, n) = parse_descriptor_tags(&buf, 1024, 0).unwrap();
        assert_eq!(n, 2);
        assert_eq!(tags[0].fs_block, 100);
        assert_eq!(tags[1].fs_block, 200);
    }
    #[test]
    fn decodes_kernel_64bit_descriptor_tags() {
        let mut buf = vec![0_u8; 1024];
        buf[..12].copy_from_slice(&encode_header(JBD2_DESCRIPTOR_BLOCK, 9));
        buf[12..16].copy_from_slice(&0x0050_0001_u32.to_be_bytes());
        buf[16..18].copy_from_slice(&0_u16.to_be_bytes());
        buf[18..20].copy_from_slice(&(JBD2_FLAG_SAME_UUID | JBD2_FLAG_LAST_TAG).to_be_bytes());
        buf[20..24].copy_from_slice(&0_u32.to_be_bytes());

        let (tags, n) = parse_descriptor_tags(&buf, 1024, JBD2_FEATURE_INCOMPAT_64BIT).unwrap();
        assert_eq!(n, 1);
        assert_eq!(tags[0].fs_block, 0x0050_0001);
        assert_eq!(tags[0].flags, JBD2_FLAG_SAME_UUID | JBD2_FLAG_LAST_TAG);
    }

    #[test]
    fn commit_layout() {
        let buf = encode_commit_block(1024, 42, 1_234_567, 890);
        assert_eq!(
            u32::from_be_bytes(buf[0..4].try_into().unwrap()),
            JBD2_MAGIC
        );
        assert_eq!(
            u32::from_be_bytes(buf[4..8].try_into().unwrap()),
            JBD2_COMMIT_BLOCK
        );
        assert_eq!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 42);
        // commit_sec at 48..56 (BE u64), commit_nsec at 56..60 (BE u32).
        assert_eq!(
            u64::from_be_bytes(buf[48..56].try_into().unwrap()),
            1_234_567
        );
        assert_eq!(u32::from_be_bytes(buf[56..60].try_into().unwrap()), 890);
    }

    #[test]
    fn decodes_64bit_revoke_records() {
        let mut buf = vec![0_u8; 1024];
        buf[..12].copy_from_slice(&encode_header(JBD2_REVOKE_BLOCK, 9));
        buf[12..16].copy_from_slice(&32_u32.to_be_bytes());
        buf[16..24].copy_from_slice(&0x0000_0001_0050_0001_u64.to_be_bytes());
        buf[24..32].copy_from_slice(&0x0000_0000_0000_0042_u64.to_be_bytes());

        let records = parse_revoke_records(&buf, 1024, JBD2_FEATURE_INCOMPAT_64BIT).unwrap();
        assert_eq!(records, [0x0000_0001_0050_0001, 0x42]);
    }

    #[test]
    fn ring_next_wraps() {
        let jsb = JournalSuperblock {
            blocksize: 1024,
            maxlen: 10,
            first: 1,
            sequence: 1,
            start: 0,
            feature_incompat: 0,
            uuid: [0; 16],
        };
        assert_eq!(ring_next(1, &jsb), 2);
        assert_eq!(ring_next(8, &jsb), 9);
        assert_eq!(ring_next(9, &jsb), 1);
    }
}

#[cfg(test)]
mod revoke_tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::ext::{Ext, FormatOpts, FsKind};

    /// Encode a revoke block naming `blocks` (32-bit records).
    fn encode_revoke_block(block_size: u32, sequence: u32, blocks: &[u32]) -> Vec<u8> {
        let mut out = vec![0u8; block_size as usize];
        out[..12].copy_from_slice(&encode_header(JBD2_REVOKE_BLOCK, sequence));
        let count = 16 + blocks.len() * 4;
        out[12..16].copy_from_slice(&(count as u32).to_be_bytes());
        for (i, &b) in blocks.iter().enumerate() {
            let at = 16 + i * 4;
            out[at..at + 4].copy_from_slice(&b.to_be_bytes());
        }
        out
    }

    /// A journalled ext4 image plus the decoded journal geometry.
    struct Harness {
        dev: MemoryBackend,
        ext: Ext,
        jsb_buf: Vec<u8>,
        jsb: JournalSuperblock,
        journal_inode: crate::fs::ext::Inode,
        bs: u32,
    }

    fn harness() -> Harness {
        let opts = FormatOpts {
            kind: FsKind::Ext4,
            block_size: 1024,
            blocks_count: 4096,
            inodes_count: 128,
            journal_blocks: 64,
            ..FormatOpts::default()
        };
        let total = opts.blocks_count as u64 * opts.block_size as u64;
        let mut dev = MemoryBackend::new(total);
        let mut ext = Ext::format_with(&mut dev, &opts).unwrap();
        ext.flush(&mut dev).unwrap();
        let journal_inode = ext.read_inode(&mut dev, ext.sb.journal_inum).unwrap();
        let jsb_buf = read_journal_block(&ext, &mut dev, &journal_inode, 0).unwrap();
        let jsb = JournalSuperblock::decode(&jsb_buf).unwrap();
        let bs = ext.layout.block_size;
        Harness {
            dev,
            ext,
            jsb_buf,
            jsb,
            journal_inode,
            bs,
        }
    }

    impl Harness {
        fn put(&mut self, idx: u32, bytes: &[u8]) {
            write_journal_block(&self.ext, &mut self.dev, &self.journal_inode, idx, bytes).unwrap();
        }

        /// Point the journal at ring index `start` with first tid `seq`.
        fn arm(&mut self, start: u32, seq: u32) {
            let mut sb = self.jsb_buf.clone();
            set_start(&mut sb, start);
            set_sequence(&mut sb, seq);
            write_journal_block(&self.ext, &mut self.dev, &self.journal_inode, 0, &sb).unwrap();
        }

        fn fs_block(&mut self, blk: u64) -> Vec<u8> {
            let mut buf = vec![0u8; self.bs as usize];
            self.dev.read_at(blk * self.bs as u64, &mut buf).unwrap();
            buf
        }

        fn set_fs_block(&mut self, blk: u64, fill: u8) {
            let buf = vec![fill; self.bs as usize];
            self.dev.write_at(blk * self.bs as u64, &buf).unwrap();
        }
    }

    /// A revoke in a *later* transaction must suppress replay of the same
    /// block from an earlier one. This is the case a single-pass replay
    /// cannot see: transaction N's write is already applied by the time
    /// transaction N+1's revoke record shows up in the log.
    const TARGET: u64 = 3000;
    const UNTOUCHED: u64 = 3001;

    #[test]
    fn revoke_in_a_later_transaction_suppresses_an_earlier_write() {
        let mut h = harness();
        let bs = h.bs;
        let uuid = h.jsb.uuid;
        let first = h.jsb.first;

        // Pre-stamp the target so we can tell "not replayed" from "replayed".
        h.set_fs_block(TARGET, 0x55);
        h.set_fs_block(UNTOUCHED, 0x55);

        // Transaction 100: write TARGET and UNTOUCHED, then commit.
        let blocks = [
            JournalBlock {
                fs_block: TARGET as u32,
                bytes: vec![0xAA; bs as usize],
            },
            JournalBlock {
                fs_block: UNTOUCHED as u32,
                bytes: vec![0xBB; bs as usize],
            },
        ];
        let mut idx = first;
        h.put(
            idx,
            &encode_descriptor_block(bs, 100, &blocks, &uuid, true, true),
        );
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &vec![0xAA; bs as usize]);
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &vec![0xBB; bs as usize]);
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &encode_commit_block(bs, 100, 0, 0));
        idx = ring_next(idx, &h.jsb);

        // Transaction 101: revoke TARGET, then commit. The block was freed
        // and may now hold unrelated data, so 100's copy must not land.
        h.put(idx, &encode_revoke_block(bs, 101, &[TARGET as u32]));
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &encode_commit_block(bs, 101, 0, 0));

        h.arm(first, 100);
        let mut dev = std::mem::replace(&mut h.dev, MemoryBackend::new(0));
        let replayed = replay_journal(&h.ext, &mut dev).unwrap();
        h.dev = dev;
        assert!(replayed);

        assert_eq!(
            h.fs_block(TARGET)[0],
            0x55,
            "a block revoked by a later transaction must not be replayed"
        );
        assert_eq!(
            h.fs_block(UNTOUCHED)[0],
            0xBB,
            "an unrevoked block from the same transaction must still replay"
        );
    }

    /// The converse: a revoke in an *earlier* transaction must not suppress
    /// a write made after it. `tid_geq(revoked_at, txn)` is the whole rule.
    #[test]
    fn revoke_before_the_write_does_not_suppress_it() {
        let mut h = harness();
        let bs = h.bs;
        let uuid = h.jsb.uuid;
        let first = h.jsb.first;
        h.set_fs_block(TARGET, 0x55);

        // Transaction 100: revoke TARGET, commit.
        let mut idx = first;
        h.put(idx, &encode_revoke_block(bs, 100, &[TARGET as u32]));
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &encode_commit_block(bs, 100, 0, 0));
        idx = ring_next(idx, &h.jsb);

        // Transaction 101: write TARGET, commit.
        let blocks = [JournalBlock {
            fs_block: TARGET as u32,
            bytes: vec![0xCC; bs as usize],
        }];
        h.put(
            idx,
            &encode_descriptor_block(bs, 101, &blocks, &uuid, true, true),
        );
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &vec![0xCC; bs as usize]);
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &encode_commit_block(bs, 101, 0, 0));

        h.arm(first, 100);
        let mut dev = std::mem::replace(&mut h.dev, MemoryBackend::new(0));
        replay_journal(&h.ext, &mut dev).unwrap();
        h.dev = dev;

        assert_eq!(
            h.fs_block(TARGET)[0],
            0xCC,
            "a revoke from an earlier transaction must not block a later write"
        );
    }

    /// A transaction whose commit block never landed is not replayed — and
    /// neither are the revoke records it carried.
    #[test]
    fn uncommitted_tail_transaction_is_dropped_entirely() {
        let mut h = harness();
        let bs = h.bs;
        let uuid = h.jsb.uuid;
        let first = h.jsb.first;
        h.set_fs_block(TARGET, 0x55);
        h.set_fs_block(UNTOUCHED, 0x55);

        // Transaction 100: write UNTOUCHED, commit — this one counts.
        let committed = [JournalBlock {
            fs_block: UNTOUCHED as u32,
            bytes: vec![0xBB; bs as usize],
        }];
        let mut idx = first;
        h.put(
            idx,
            &encode_descriptor_block(bs, 100, &committed, &uuid, true, true),
        );
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &vec![0xBB; bs as usize]);
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &encode_commit_block(bs, 100, 0, 0));
        idx = ring_next(idx, &h.jsb);

        // Transaction 101: a descriptor + payload, then nothing. Its write
        // must not land, and its revoke of UNTOUCHED must not take effect.
        let torn = [JournalBlock {
            fs_block: TARGET as u32,
            bytes: vec![0xDD; bs as usize],
        }];
        h.put(idx, &encode_revoke_block(bs, 101, &[UNTOUCHED as u32]));
        idx = ring_next(idx, &h.jsb);
        h.put(
            idx,
            &encode_descriptor_block(bs, 101, &torn, &uuid, true, true),
        );
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &vec![0xDD; bs as usize]);

        h.arm(first, 100);
        let mut dev = std::mem::replace(&mut h.dev, MemoryBackend::new(0));
        replay_journal(&h.ext, &mut dev).unwrap();
        h.dev = dev;

        assert_eq!(
            h.fs_block(TARGET)[0],
            0x55,
            "an uncommitted transaction must not be replayed"
        );
        assert_eq!(
            h.fs_block(UNTOUCHED)[0],
            0xBB,
            "an uncommitted transaction's revoke must not suppress a committed write"
        );
    }

    /// Replay reads a descriptor's payload a contiguous run at a time
    /// and merges writes to consecutive filesystem blocks — while still
    /// applying every block in order and skipping a revoked one.
    #[test]
    fn replay_reads_and_writes_contiguous_runs() {
        use crate::block::test_util::Counting;
        const N: u64 = 32;
        const BASE: u64 = 3000;
        const REVOKED: u64 = BASE + 10;
        let mut h = harness();
        let bs = h.bs;
        let uuid = h.jsb.uuid;
        let first = h.jsb.first;
        for k in 0..N {
            h.set_fs_block(BASE + k, 0x55);
        }

        // Transaction 100: N consecutive target blocks, distinct payloads.
        let blocks: Vec<JournalBlock> = (0..N)
            .map(|k| JournalBlock {
                fs_block: (BASE + k) as u32,
                bytes: vec![k as u8 + 1; bs as usize],
            })
            .collect();
        let mut idx = first;
        h.put(
            idx,
            &encode_descriptor_block(bs, 100, &blocks, &uuid, true, true),
        );
        for b in &blocks {
            idx = ring_next(idx, &h.jsb);
            h.put(idx, &b.bytes);
        }
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &encode_commit_block(bs, 100, 0, 0));
        idx = ring_next(idx, &h.jsb);
        // Transaction 101: revoke one block in the middle of the run.
        h.put(idx, &encode_revoke_block(bs, 101, &[REVOKED as u32]));
        idx = ring_next(idx, &h.jsb);
        h.put(idx, &encode_commit_block(bs, 101, 0, 0));

        h.arm(first, 100);
        let inner = std::mem::replace(&mut h.dev, MemoryBackend::new(0));
        let mut dev = Counting::new(inner);
        assert!(replay_journal(&h.ext, &mut dev).unwrap());
        let (reads, writes) = (dev.reads, dev.writes);
        h.dev = dev.inner;

        for k in 0..N {
            let want = if BASE + k == REVOKED {
                0x55
            } else {
                k as u8 + 1
            };
            assert!(
                h.fs_block(BASE + k).iter().all(|&b| b == want),
                "fs block {} replayed wrong",
                BASE + k
            );
        }
        // Block-at-a-time replay: 32 payload reads + 31 writes. Now: the
        // journal superblock, two descriptors / commits / revoke, and a
        // handful of payload runs; two data writes (split by the revoked
        // block) plus the journal superblock.
        assert!(reads <= 12, "replay issued {reads} reads");
        assert!(writes <= 4, "replay issued {writes} writes");
    }

    /// Forwards to a [`MemoryBackend`], recording each positional write
    /// (by its first block) and each `sync`, in order.
    struct OrderLog {
        inner: MemoryBackend,
        bs: u64,
        log: Vec<String>,
    }

    impl crate::io::Read for OrderLog {
        fn read(&mut self, buf: &mut [u8]) -> crate::io::Result<usize> {
            crate::io::Read::read(&mut self.inner, buf)
        }
    }

    impl crate::io::Write for OrderLog {
        fn write(&mut self, buf: &[u8]) -> crate::io::Result<usize> {
            self.log.push("stream write".into());
            crate::io::Write::write(&mut self.inner, buf)
        }
        fn flush(&mut self) -> crate::io::Result<()> {
            crate::io::Write::flush(&mut self.inner)
        }
    }

    impl crate::io::Seek for OrderLog {
        fn seek(&mut self, pos: crate::io::SeekFrom) -> crate::io::Result<u64> {
            crate::io::Seek::seek(&mut self.inner, pos)
        }
    }

    impl BlockDevice for OrderLog {
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn total_size(&self) -> u64 {
            self.inner.total_size()
        }
        fn sync(&mut self) -> Result<()> {
            self.log.push("sync".into());
            self.inner.sync()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.inner.read_at(offset, buf)
        }
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            self.log.push(format!("write {}", offset / self.bs));
            self.inner.write_at(offset, buf)
        }
    }

    /// Replay flushes the filesystem device after writing the replayed
    /// blocks home and before marking the log clean, then flushes the
    /// clean mark. Without the first flush a crash can make the clean
    /// mark durable while a home write is still lost, and the next open
    /// sees a clean log with nothing to replay.
    #[test]
    fn replay_flushes_home_blocks_before_marking_the_log_clean() {
        let mut h = harness();
        h.set_fs_block(TARGET, 0x55);
        h.set_fs_block(UNTOUCHED, 0x55);
        let (a, b) = (fill(&h, 0xAA), fill(&h, 0xBB));
        let blocks = vec![(TARGET as u32, a), (UNTOUCHED as u32, b)];
        log(&mut h, &[(100, 1, blocks)]);
        let jinode = h.journal_inode;
        let jsb_block = h.ext.file_block(&mut h.dev, &jinode, 0).unwrap() as u64;

        let inner = std::mem::replace(&mut h.dev, MemoryBackend::new(0));
        let mut dev = OrderLog {
            inner,
            bs: h.bs as u64,
            log: Vec::new(),
        };
        assert!(replay_journal(&h.ext, &mut dev).unwrap());
        let order = std::mem::take(&mut dev.log);
        h.dev = dev.inner;

        // TARGET and UNTOUCHED are consecutive: one merged home write.
        assert_eq!(
            order,
            [
                format!("write {TARGET}"),
                "sync".to_string(),
                format!("write {jsb_block}"),
                "sync".to_string(),
            ],
            "home writes, flush, clean mark, flush"
        );
        assert_eq!(h.fs_block(TARGET)[0], 0xAA);
        assert_eq!(h.fs_block(UNTOUCHED)[0], 0xBB);
        let jsb = jsb_now(&mut h);
        assert_eq!((jsb.start, jsb.sequence), (0, 101));
    }

    #[test]
    fn tid_geq_handles_the_32_bit_wrap() {
        assert!(tid_geq(5, 5));
        assert!(tid_geq(6, 5));
        assert!(!tid_geq(5, 6));
        // Wrapped: 1 is "after" u32::MAX.
        assert!(tid_geq(1, u32::MAX));
        assert!(!tid_geq(u32::MAX, 1));
    }

    // -- checksummed logs ---------------------------------------------------

    const V3: u32 =
        JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_64BIT | JBD2_FEATURE_INCOMPAT_CSUM_V3;
    const V2: u32 = JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_CSUM_V2;

    /// Switch the harness journal to the given features, the way the
    /// kernel does when it mounts a `metadata_csum` filesystem.
    fn set_format(h: &mut Harness, compat: u32, incompat: u32) -> LogFormat {
        let b = &mut h.jsb_buf;
        b[JSB_OFF_FEATURE_INCOMPAT..JSB_OFF_FEATURE_INCOMPAT + 4]
            .copy_from_slice(&incompat.to_be_bytes());
        b[JSB_OFF_FEATURE_COMPAT..JSB_OFF_FEATURE_COMPAT + 4]
            .copy_from_slice(&compat.to_be_bytes());
        if incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0 {
            b[JSB_OFF_CHECKSUM_TYPE] = JBD2_CRC32C_CHKSUM;
        }
        refresh_jsb_checksum(b);
        h.jsb = JournalSuperblock::decode(b).unwrap();
        let sb = h.jsb_buf.clone();
        h.put(0, &sb);
        LogFormat::check(&sb).unwrap()
    }

    /// Where one logged transaction sits in the ring.
    #[derive(Debug, Clone, Copy)]
    struct Placed {
        desc: u32,
        /// First payload block; payloads follow in tag order.
        data: u32,
        commit: u32,
    }

    /// Log each `(tid, commit_sec, blocks)` with the production writer,
    /// back to back from `s_first`, then arm the journal at the first.
    /// `(tid, commit_sec, [(fs block, payload)])`.
    type Txn = (u32, u64, Vec<(u32, Vec<u8>)>);

    fn log(h: &mut Harness, txns: &[Txn]) -> Vec<Placed> {
        let mut idx = h.jsb.first;
        let mut out = Vec::new();
        for (tid, sec, blocks) in txns {
            let blocks: Vec<JournalBlock> = blocks
                .iter()
                .map(|(b, bytes)| JournalBlock {
                    fs_block: *b,
                    bytes: bytes.clone(),
                })
                .collect();
            let mut jt = JournalTarget::Inode(h.journal_inode);
            let mut sb = h.jsb_buf.clone();
            let after = write_transaction(
                &h.ext, &mut h.dev, &mut jt, &mut sb, &h.jsb, idx, *tid, &blocks, *sec, 0,
            )
            .unwrap();
            out.push(Placed {
                desc: idx,
                data: idx + 1,
                commit: after - 1,
            });
            idx = after;
        }
        h.arm(h.jsb.first, txns[0].0);
        out
    }

    fn get(h: &mut Harness, idx: u32) -> Vec<u8> {
        read_journal_block(&h.ext, &mut h.dev, &h.journal_inode, idx).unwrap()
    }

    /// Flip one byte of journal block `idx`.
    fn flip(h: &mut Harness, idx: u32, at: usize) {
        let mut b = get(h, idx);
        b[at] ^= 0x40;
        h.put(idx, &b);
    }

    fn replay(h: &mut Harness) -> Result<bool> {
        let mut dev = std::mem::replace(&mut h.dev, MemoryBackend::new(0));
        let r = replay_journal(&h.ext, &mut dev);
        h.dev = dev;
        r
    }

    fn jsb_now(h: &mut Harness) -> JournalSuperblock {
        JournalSuperblock::decode(&get(h, 0)).unwrap()
    }

    fn fill(h: &Harness, v: u8) -> Vec<u8> {
        vec![v; h.bs as usize]
    }

    /// Two transactions: 100 writes TARGET=0xAA and UNTOUCHED=0xBB, 101
    /// writes TARGET=0xCC.
    fn two_txns(h: &mut Harness) -> Vec<Placed> {
        h.set_fs_block(TARGET, 0x55);
        h.set_fs_block(UNTOUCHED, 0x55);
        let (a, b, c) = (fill(h, 0xAA), fill(h, 0xBB), fill(h, 0xCC));
        log(
            h,
            &[
                (100, 1_000, vec![(TARGET as u32, a), (UNTOUCHED as u32, b)]),
                (101, 1_001, vec![(TARGET as u32, c)]),
            ],
        )
    }

    /// Replay must fail naming transaction `tid` for `why`, having
    /// replayed only transaction 100, and leave the journal dirty.
    fn assert_corrupt_101(h: &mut Harness, why: &str) {
        let err = replay(h).unwrap_err().to_string();
        assert!(err.contains("transaction 101 is corrupt"), "{err}");
        assert!(err.contains(why), "{err}");
        assert_eq!(h.fs_block(TARGET)[0], 0xAA, "100 is replayed, 101 is not");
        assert_eq!(h.fs_block(UNTOUCHED)[0], 0xBB);
        assert_ne!(jsb_now(h).start, 0, "the journal still needs recovery");
    }

    #[test]
    fn checksum_primitives_match_the_kernel_conventions() {
        // crc32c("123456789") = 0xE3069283 once framed with ~0 both ways.
        assert_eq!(!jbd2_chksum(!0, b"123456789"), 0xE306_9283);
        // crc32_be is CRC-32/BZIP2 without its final inversion.
        assert_eq!(!crc32_be(!0, b"123456789"), 0xFC89_1918);
    }

    #[test]
    fn v3_log_with_valid_checksums_replays() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        two_txns(&mut h);
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0xCC);
        assert_eq!(h.fs_block(UNTOUCHED)[0], 0xBB);
        let sb = get(&mut h, 0);
        assert_eq!(JournalSuperblock::decode(&sb).unwrap().start, 0);
        assert_eq!(JournalSuperblock::decode(&sb).unwrap().sequence, 102);
        LogFormat::check(&sb).expect("the reset superblock keeps a valid checksum");
    }

    /// A transaction whose first logged block is filesystem block 0 (the
    /// kernel logs it: on a 4 KiB volume it holds the superblock) starts
    /// its descriptor with a tag for block 0 and no flags. That is a tag
    /// like any other: the transaction and the ones after it replay.
    #[test]
    fn a_first_tag_for_block_zero_is_replayed() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        h.set_fs_block(TARGET, 0x55);
        h.set_fs_block(UNTOUCHED, 0x55);
        let (z, a, b) = (fill(&h, 0x11), fill(&h, 0xAA), fill(&h, 0xBB));
        let placed = log(
            &mut h,
            &[
                (100, 1, vec![(0, z.clone()), (TARGET as u32, a)]),
                (101, 2, vec![(UNTOUCHED as u32, b)]),
            ],
        );
        let desc = get(&mut h, placed[0].desc);
        let (first_block, first_flags, _) = decode_tag(&desc[12..], V3).unwrap();
        assert_eq!((first_block, first_flags), (0, 0));

        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(0), z);
        assert_eq!(h.fs_block(TARGET)[0], 0xAA);
        assert_eq!(h.fs_block(UNTOUCHED)[0], 0xBB);
        let jsb = jsb_now(&mut h);
        assert_eq!((jsb.start, jsb.sequence), (0, 102));
    }

    /// A payload that starts with the JBD2 magic is escaped in the log,
    /// checksummed as logged, and restored on replay.
    #[test]
    fn escaped_payload_round_trips_with_checksums() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        let mut magic_block = fill(&h, 0x77);
        magic_block[..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        let placed = log(
            &mut h,
            &[(100, 1, vec![(TARGET as u32, magic_block.clone())])],
        );
        assert_eq!(&get(&mut h, placed[0].data)[..4], &[0; 4]);
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET), magic_block);
    }

    #[test]
    fn flipped_data_byte_stops_replay_before_its_transaction() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        let placed = two_txns(&mut h);
        flip(&mut h, placed[1].data, 100);
        assert_corrupt_101(&mut h, "fails its checksum");
    }

    #[test]
    fn bad_tag_checksum_stops_replay_before_its_transaction() {
        let mut h = harness();
        let fmt = set_format(&mut h, 0, V3);
        let placed = two_txns(&mut h);
        // Corrupt the 32-bit t_checksum of 101's only tag, then re-seal
        // the descriptor so only the tag is wrong.
        let mut d = get(&mut h, placed[1].desc);
        d[12 + 12] ^= 0x01;
        fmt.set_block_tail(&mut d);
        h.put(placed[1].desc, &d);
        assert_corrupt_101(&mut h, "fails its checksum");
    }

    #[test]
    fn bad_descriptor_tail_in_a_committed_transaction_is_corrupt() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        let placed = two_txns(&mut h);
        // An unused byte: the tags still parse, only the tail fails.
        let at = h.bs as usize - 10;
        flip(&mut h, placed[1].desc, at);
        assert_corrupt_101(&mut h, "descriptor block fails its checksum");
    }

    #[test]
    fn bad_commit_checksum_is_corrupt() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        let placed = two_txns(&mut h);
        flip(&mut h, placed[1].commit, 59); // h_commit_nsec
        assert_corrupt_101(&mut h, "commit block fails its checksum");
    }

    /// A crash before 101's commit block landed: the log just ends.
    #[test]
    fn torn_last_transaction_is_dropped_quietly() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        let placed = two_txns(&mut h);
        let zero = fill(&h, 0);
        h.put(placed[1].commit, &zero);
        // Its payload was half written too.
        flip(&mut h, placed[1].data, 7);
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0xAA);
        assert_eq!(h.fs_block(UNTOUCHED)[0], 0xBB);
        assert_eq!(jsb_now(&mut h).start, 0);
    }

    /// A torn descriptor (checksum fails) with no commit after it is the
    /// end of the log too.
    #[test]
    fn torn_descriptor_without_commit_ends_the_log() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        let placed = two_txns(&mut h);
        let zero = fill(&h, 0);
        h.put(placed[1].commit, &zero);
        let at = h.bs as usize - 10;
        flip(&mut h, placed[1].desc, at);
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0xAA);
    }

    /// Zero the tag area of descriptor `idx`, leaving its header: every
    /// tag then names block 0 with no flags, so each carries a UUID, and
    /// on a 1 KiB v3 log the 32nd no longer fits. The tail is zeroed too,
    /// so the checksum fails.
    fn make_tags_unreadable(h: &mut Harness, idx: u32) {
        let mut d = get(h, idx);
        d[12..].fill(0);
        assert!(parse_descriptor_tags(&d, h.bs, V3).is_err());
        h.put(idx, &d);
    }

    /// A descriptor that fails its checksum and whose tags cannot be
    /// walked hides where its transaction ends, so a commit after it
    /// cannot be ruled out. With nothing replayed before it, the log must
    /// stay pending rather than be marked clean.
    #[test]
    fn unreadable_descriptor_keeps_the_log_pending() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        h.set_fs_block(TARGET, 0x55);
        let a = fill(&h, 0xAA);
        let placed = log(&mut h, &[(100, 1_000, vec![(TARGET as u32, a)])]);
        make_tags_unreadable(&mut h, placed[0].desc);
        let err = replay(&mut h).unwrap_err().to_string();
        assert!(err.contains("transaction 100 is corrupt"), "{err}");
        assert!(err.contains("tags cannot be read"), "{err}");
        assert_eq!(h.fs_block(TARGET)[0], 0x55, "nothing replayed");
        let jsb = jsb_now(&mut h);
        assert_eq!((jsb.start, jsb.sequence), (h.jsb.first, 100));
    }

    /// The same descriptor with no commit block after it is a torn write
    /// at the end of the log, as a crash leaves one: the transaction never
    /// committed, so the log ends there and is marked clean, as the
    /// kernel's scan has it.
    #[test]
    fn unreadable_descriptor_without_a_commit_ends_the_log() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        h.set_fs_block(TARGET, 0x55);
        let a = fill(&h, 0xAA);
        let placed = log(&mut h, &[(100, 1_000, vec![(TARGET as u32, a)])]);
        make_tags_unreadable(&mut h, placed[0].desc);
        let zero = vec![0u8; h.bs as usize];
        h.put(placed[0].commit, &zero);
        assert!(!replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0x55, "nothing replayed");
        let jsb = jsb_now(&mut h);
        assert_eq!((jsb.start, jsb.sequence), (0, 101));
    }

    /// A descriptor whose checksum fails but whose tags still parse, to
    /// fewer tags than its transaction logged (a flipped `LAST_TAG` flag
    /// on the first): the walk ends on the transaction's second payload
    /// block, which is no journal block. The commit block further on says
    /// the transaction was committed, so this is no end of the log: the
    /// log must stay pending, not be marked clean with nothing replayed.
    #[test]
    fn short_tag_list_in_a_bad_descriptor_keeps_the_log_pending() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        h.set_fs_block(TARGET, 0x55);
        h.set_fs_block(UNTOUCHED, 0x55);
        let (a, b) = (fill(&h, 0xAA), fill(&h, 0xBB));
        let placed = log(
            &mut h,
            &[(100, 1_000, vec![(TARGET as u32, a), (UNTOUCHED as u32, b)])],
        );
        let mut d = get(&mut h, placed[0].desc);
        // The first v3 tag's `t_flags` is the big-endian u32 at 16..20.
        d[19] |= JBD2_FLAG_LAST_TAG as u8;
        h.put(placed[0].desc, &d);
        assert!(!LogFormat::check(&h.jsb_buf).unwrap().block_tail_ok(&d));
        assert_eq!(parse_descriptor_tags(&d, h.bs, V3).unwrap().0.len(), 1);

        let err = replay(&mut h).unwrap_err().to_string();
        assert!(err.contains("transaction 100 is corrupt"), "{err}");
        assert!(
            err.contains("before the transaction's commit block"),
            "{err}"
        );
        assert_eq!(h.fs_block(TARGET)[0], 0x55, "nothing replayed");
        assert_eq!(h.fs_block(UNTOUCHED)[0], 0x55);
        let jsb = jsb_now(&mut h);
        assert_eq!((jsb.start, jsb.sequence), (h.jsb.first, 100));
    }

    /// The same flipped `LAST_TAG` on a checksum-v1 log and on one with no
    /// checksums: neither has a descriptor checksum to fail, so nothing
    /// flags the descriptor, yet the walk still ends on a payload block
    /// before the commit block. The log must stay pending all the same.
    #[test]
    fn short_tag_list_without_a_descriptor_checksum_keeps_the_log_pending() {
        for compat in [JBD2_FEATURE_COMPAT_CHECKSUM, 0] {
            let mut h = harness();
            set_format(&mut h, compat, JBD2_FEATURE_INCOMPAT_REVOKE);
            h.set_fs_block(TARGET, 0x55);
            h.set_fs_block(UNTOUCHED, 0x55);
            let (a, b) = (fill(&h, 0xAA), fill(&h, 0xBB));
            let placed = log(
                &mut h,
                &[(100, 1_000, vec![(TARGET as u32, a), (UNTOUCHED as u32, b)])],
            );
            let mut d = get(&mut h, placed[0].desc);
            // The first 8-byte tag's `t_flags` is the big-endian u16 at 18..20.
            d[19] |= JBD2_FLAG_LAST_TAG as u8;
            h.put(placed[0].desc, &d);
            assert_eq!(
                parse_descriptor_tags(&d, h.bs, JBD2_FEATURE_INCOMPAT_REVOKE)
                    .unwrap()
                    .0
                    .len(),
                1
            );

            let err = replay(&mut h).unwrap_err().to_string();
            assert!(
                err.contains("transaction 100 is corrupt"),
                "{compat}: {err}"
            );
            assert!(
                err.contains("before the transaction's commit block"),
                "{compat}: {err}"
            );
            assert_eq!(h.fs_block(TARGET)[0], 0x55, "nothing replayed");
            assert_eq!(h.fs_block(UNTOUCHED)[0], 0x55);
            let jsb = jsb_now(&mut h);
            assert_eq!((jsb.start, jsb.sequence), (h.jsb.first, 100));
        }
    }

    /// A damaged magic on the descriptor at `s_start` ends the scan before
    /// anything is staged, on every log format, as if the log were empty.
    /// The commit block further on says the transaction was committed: the
    /// log must stay pending, not be marked clean.
    #[test]
    fn damaged_first_descriptor_magic_before_a_commit_keeps_the_log_pending() {
        for (compat, incompat) in [(0, V3), (JBD2_FEATURE_COMPAT_CHECKSUM, 0), (0, 0)] {
            let mut h = harness();
            set_format(&mut h, compat, incompat);
            h.set_fs_block(TARGET, 0x55);
            let a = fill(&h, 0xAA);
            let placed = log(&mut h, &[(100, 1_000, vec![(TARGET as u32, a)])]);
            assert_eq!(placed[0].desc, h.jsb.first);
            flip(&mut h, placed[0].desc, 0);
            let err = replay(&mut h).unwrap_err().to_string();
            assert!(
                err.contains("transaction 100 is corrupt"),
                "{compat}: {err}"
            );
            assert!(err.contains("a damaged log block"), "{compat}: {err}");
            assert_eq!(h.fs_block(TARGET)[0], 0x55, "nothing replayed");
            let jsb = jsb_now(&mut h);
            assert_eq!((jsb.start, jsb.sequence), (h.jsb.first, 100));
        }
    }

    /// The same after a committed transaction: that one is replayed, the
    /// log stays pending and the error names the next one.
    #[test]
    fn unreadable_descriptor_after_a_committed_transaction_is_corrupt() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        let placed = two_txns(&mut h);
        make_tags_unreadable(&mut h, placed[1].desc);
        assert_corrupt_101(&mut h, "tags cannot be read");
    }

    /// A log start outside the ring `s_first..s_maxlen` is refused before
    /// anything is read from it or written.
    #[test]
    fn replay_refuses_a_log_start_outside_the_ring() {
        // (s_first, s_maxlen, s_start): past the ring, but inside the
        // journal inode; and below it.
        for (first, maxlen, start) in [(1u32, 32u32, 40u32), (1, 32, 32), (8, 64, 4)] {
            let mut h = harness();
            assert!(maxlen <= h.jsb.maxlen && start < h.jsb.maxlen);
            let mut sb = h.jsb_buf.clone();
            sb[JSB_OFF_FIRST..JSB_OFF_FIRST + 4].copy_from_slice(&first.to_be_bytes());
            sb[JSB_OFF_MAXLEN..JSB_OFF_MAXLEN + 4].copy_from_slice(&maxlen.to_be_bytes());
            set_start(&mut sb, start);
            refresh_jsb_checksum(&mut sb);
            h.put(0, &sb);
            let mut before = h.dev.clone();
            let err = replay(&mut h).unwrap_err().to_string();
            assert!(err.contains("outside the ring"), "{err}");
            let mut x = vec![0u8; before.total_size() as usize];
            let mut y = vec![0u8; h.dev.total_size() as usize];
            before.read_at(0, &mut x).unwrap();
            h.dev.read_at(0, &mut y).unwrap();
            assert!(x == y, "the refused replay wrote (s_start {start})");
        }
    }

    /// A commit block older than its predecessor that fails its checksum
    /// is a stale block from an earlier lap of the ring: end of log.
    #[test]
    fn stale_commit_block_ends_the_log() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        h.set_fs_block(TARGET, 0x55);
        let (a, c) = (fill(&h, 0xAA), fill(&h, 0xCC));
        let placed = log(
            &mut h,
            &[
                (100, 1_000, vec![(TARGET as u32, a)]),
                (101, 500, vec![(TARGET as u32, c)]),
            ],
        );
        flip(&mut h, placed[1].commit, 59);
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0xAA);
    }

    #[test]
    fn journal_superblock_checksum_mismatch_is_refused() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        two_txns(&mut h);
        flip(&mut h, 0, JSB_OFF_CHECKSUM);
        let err = replay(&mut h).unwrap_err().to_string();
        assert!(err.contains("superblock checksum mismatch"), "{err}");
        assert_eq!(h.fs_block(TARGET)[0], 0x55, "nothing replayed");
    }

    #[test]
    fn unknown_checksum_type_or_mixed_versions_are_refused() {
        let mut h = harness();
        set_format(&mut h, 0, V3);
        two_txns(&mut h);
        let mut sb = get(&mut h, 0);
        sb[JSB_OFF_CHECKSUM_TYPE] = JBD2_CRC32_CHKSUM;
        refresh_jsb_checksum(&mut sb);
        h.put(0, &sb);
        assert!(replay(&mut h).is_err());
        sb[JSB_OFF_CHECKSUM_TYPE] = JBD2_CRC32C_CHKSUM;
        sb[JSB_OFF_FEATURE_COMPAT + 3] = JBD2_FEATURE_COMPAT_CHECKSUM as u8;
        refresh_jsb_checksum(&mut sb);
        h.put(0, &sb);
        assert!(replay(&mut h).is_err());
        assert_eq!(h.fs_block(TARGET)[0], 0x55, "nothing replayed");
    }

    #[test]
    fn v2_log_replays_and_catches_a_flipped_byte() {
        let mut h = harness();
        set_format(&mut h, 0, V2);
        let placed = two_txns(&mut h);
        let snapshot = h.dev.clone();
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0xCC);

        h.dev = snapshot;
        flip(&mut h, placed[1].data, 0);
        assert_corrupt_101(&mut h, "fails its checksum");
    }

    #[test]
    fn v1_commit_crc_is_checked() {
        let mut h = harness();
        set_format(
            &mut h,
            JBD2_FEATURE_COMPAT_CHECKSUM,
            JBD2_FEATURE_INCOMPAT_REVOKE,
        );
        let placed = two_txns(&mut h);
        let snapshot = h.dev.clone();
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0xCC);

        h.dev = snapshot;
        flip(&mut h, placed[1].data, 0);
        assert_corrupt_101(&mut h, "commit block fails its checksum");
    }

    /// Without any checksum feature a flipped byte goes unnoticed, as it
    /// does in the kernel: the classic format has nothing to check.
    #[test]
    fn classic_log_has_nothing_to_verify() {
        let mut h = harness();
        let placed = two_txns(&mut h);
        flip(&mut h, placed[1].data, 0);
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0xCC ^ 0x40);
    }

    /// A v2/v3 revoke block, 64-bit records, sealed with its tail.
    fn revoke_v3(fmt: &LogFormat, bs: u32, tid: u32, blocks: &[u64]) -> Vec<u8> {
        let mut out = vec![0u8; bs as usize];
        out[..12].copy_from_slice(&encode_header(JBD2_REVOKE_BLOCK, tid));
        let count = 16 + blocks.len() * 8;
        out[12..16].copy_from_slice(&(count as u32).to_be_bytes());
        for (i, &b) in blocks.iter().enumerate() {
            out[16 + i * 8..24 + i * 8].copy_from_slice(&b.to_be_bytes());
        }
        fmt.set_block_tail(&mut out);
        out
    }

    fn commit_v3(fmt: &LogFormat, bs: u32, tid: u32, sec: u64) -> Vec<u8> {
        let mut c = encode_commit_block(bs, tid, sec, 0);
        let sum = jbd2_chksum_with_hole(fmt.seed, &c, COMMIT_OFF_CHKSUM);
        c[COMMIT_OFF_CHKSUM..COMMIT_OFF_CHKSUM + 4].copy_from_slice(&sum.to_be_bytes());
        c
    }

    #[test]
    fn v3_revoke_blocks_are_verified() {
        for corrupt in [false, true] {
            let mut h = harness();
            let fmt = set_format(&mut h, 0, V3);
            let bs = h.bs;
            h.set_fs_block(TARGET, 0x55);
            let a = fill(&h, 0xAA);
            let placed = log(&mut h, &[(100, 1, vec![(TARGET as u32, a)])]);
            // Transaction 101: revoke TARGET, commit.
            let mut rv = revoke_v3(&fmt, bs, 101, &[TARGET]);
            if corrupt {
                rv[16] ^= 0x01;
            }
            h.put(placed[0].commit + 1, &rv);
            h.put(placed[0].commit + 2, &commit_v3(&fmt, bs, 101, 2));
            let r = replay(&mut h);
            if corrupt {
                let err = r.unwrap_err().to_string();
                assert!(err.contains("transaction 101"), "{err}");
                assert!(err.contains("revoke block fails its checksum"), "{err}");
                assert_eq!(h.fs_block(TARGET)[0], 0xAA, "100 replays unrevoked");
            } else {
                assert!(r.unwrap());
                assert_eq!(h.fs_block(TARGET)[0], 0x55, "revoked by 101");
            }
        }
    }

    /// A bad payload of a block a later transaction revokes is never
    /// written, so (like the kernel) replay does not hold it against the
    /// log. Once that later transaction is itself dropped as corrupt the
    /// block would be written after all, and then it does count.
    #[test]
    fn revoked_blocks_are_checked_only_if_they_would_be_written() {
        let mut h = harness();
        let fmt = set_format(&mut h, 0, V3);
        let bs = h.bs;
        h.set_fs_block(TARGET, 0x55);
        h.set_fs_block(UNTOUCHED, 0x55);
        let (a, b) = (fill(&h, 0xAA), fill(&h, 0xBB));
        let placed = log(&mut h, &[(100, 1, vec![(TARGET as u32, a)])]);
        flip(&mut h, placed[0].data, 0);
        // 101 revokes TARGET.
        let at = placed[0].commit + 1;
        h.put(at, &revoke_v3(&fmt, bs, 101, &[TARGET]));
        h.put(at + 1, &commit_v3(&fmt, bs, 101, 2));
        let snapshot = h.dev.clone();
        assert!(replay(&mut h).unwrap());
        assert_eq!(h.fs_block(TARGET)[0], 0x55);

        // Now 101 also logs a corrupt block, then 102 follows.
        h.dev = snapshot;
        let mut jt = JournalTarget::Inode(h.journal_inode);
        let mut sb = h.jsb_buf.clone();
        // Rewrite 101 as revoke + descriptor/data + commit.
        let jsb = h.jsb;
        let after = write_transaction(
            &h.ext,
            &mut h.dev,
            &mut jt,
            &mut sb,
            &jsb,
            at + 1,
            101,
            &[JournalBlock {
                fs_block: UNTOUCHED as u32,
                bytes: b,
            }],
            2,
            0,
        )
        .unwrap();
        // write_transaction's descriptor sits at at+1, its data at at+2.
        assert_eq!(after, at + 4);
        flip(&mut h, at + 2, 0);
        h.arm(h.jsb.first, 100);
        let err = replay(&mut h).unwrap_err().to_string();
        assert!(
            err.contains("transaction 100 is corrupt"),
            "dropping 101 exposes 100's bad block: {err}"
        );
        assert_eq!(h.fs_block(TARGET)[0], 0x55);
        assert_eq!(h.fs_block(UNTOUCHED)[0], 0x55);
    }

    // ── ring bounds in the journal superblock ──

    /// Store `v` in the journal superblock field at `off` (big-endian).
    fn put_jsb(h: &mut Harness, off: usize, v: u32) {
        let mut sb = h.jsb_buf.clone();
        sb[off..off + 4].copy_from_slice(&v.to_be_bytes());
        h.put(0, &sb);
    }

    /// A flush with something to commit is refused, and writes nothing.
    fn assert_flush_refused_without_writing(h: &mut Harness) {
        let mut ext = Ext::open(&mut h.dev).unwrap();
        ext.add_file_to_streaming(
            &mut h.dev,
            crate::fs::ext::constants::INO_ROOT_DIR,
            b"f",
            &mut std::io::Cursor::new(b"data".to_vec()),
            4,
            crate::fs::FileMeta::default(),
        )
        .unwrap();
        let mut before = h.dev.clone();
        let err = ext.flush(&mut h.dev).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
        assert_same_bytes(&mut before, &mut h.dev, "the refused flush wrote");
    }

    fn assert_same_bytes(a: &mut MemoryBackend, b: &mut MemoryBackend, why: &str) {
        let mut x = vec![0u8; a.total_size() as usize];
        let mut y = vec![0u8; b.total_size() as usize];
        a.read_at(0, &mut x).unwrap();
        b.read_at(0, &mut y).unwrap();
        assert!(x == y, "{why}");
    }

    /// `s_first = 0` puts the log on the journal superblock: the commit
    /// used to write its descriptor over it.
    #[test]
    fn a_log_starting_on_the_journal_superblock_is_refused() {
        let mut h = harness();
        put_jsb(&mut h, JSB_OFF_FIRST, 0);
        assert_flush_refused_without_writing(&mut h);
    }

    /// `s_first = s_maxlen` leaves an empty ring: the commit used to find
    /// no room in it and write the update straight to its home blocks,
    /// with no journal protection.
    #[test]
    fn a_log_starting_past_its_ring_is_refused() {
        let mut h = harness();
        let maxlen = h.jsb.maxlen;
        put_jsb(&mut h, JSB_OFF_FIRST, maxlen);
        assert_flush_refused_without_writing(&mut h);
    }

    /// `s_maxlen` one block longer than the journal inode: the ring would
    /// run past the journal. Linux refuses it ("journal file too short").
    #[test]
    fn a_ring_longer_than_the_journal_is_refused() {
        let mut h = harness();
        let len = (h.journal_inode.file_size() / h.bs as u64) as u32;
        assert_eq!(h.jsb.maxlen, len);
        put_jsb(&mut h, JSB_OFF_MAXLEN, len + 1);
        assert_flush_refused_without_writing(&mut h);
    }

    /// Replay checks the ring before walking a dirty log.
    #[test]
    fn replay_refuses_a_log_starting_on_the_journal_superblock() {
        let mut h = harness();
        h.arm(h.jsb.first, h.jsb.sequence);
        let mut sb = read_journal_block(&h.ext, &mut h.dev, &h.journal_inode, 0).unwrap();
        sb[JSB_OFF_FIRST..JSB_OFF_FIRST + 4].copy_from_slice(&0u32.to_be_bytes());
        h.put(0, &sb);
        let mut before = h.dev.clone();
        let err = replay(&mut h).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err:?}");
        assert_same_bytes(&mut before, &mut h.dev, "the refused replay wrote");
    }
}
