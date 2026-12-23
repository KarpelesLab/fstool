//! HFSCompression (`com.apple.decmpfs`) — transparent file compression.
//!
//! When a file's BSD `ownerFlags` carries the `UF_COMPRESSED` bit
//! (`0x20`), its data fork is empty and the logical content lives in
//! the `com.apple.decmpfs` extended attribute (a 16-byte header
//! optionally followed by inline compressed data). For larger files
//! the header points at the file's *resource fork*, which holds a
//! block table + per-block compressed chunks of ≤ 64 KiB each.
//!
//! ## Header layout (`decmpfs_disk_header`, 16 bytes)
//!
//! ```text
//! offset  size  field                 endianness
//! 0       4     compression_magic     LE (bytes "fpmc" = 0x66 0x70 0x6D 0x63)
//! 4       4     compression_type      LE
//! 8       8     uncompressed_size     LE
//! 16      ...   optional inline data
//! ```
//!
//! The whole struct is little-endian, magic included: XNU defines
//! `DECMPFS_MAGIC` as `0x636d7066` (`'cmpf'`), so the bytes on disk read
//! "fpmc". Type field identifies the codec and where the data lives:
//!
//! | type | codec  | location           |
//! |-----:|--------|--------------------|
//! | 1    | none   | xattr (uncompressed)|
//! | 3    | zlib   | xattr (inline)     |
//! | 4    | zlib   | resource fork      |
//! | 7    | LZVN   | xattr (inline)     |
//! | 8    | LZVN   | resource fork      |
//! | 9    | none   | xattr (uncompressed, behind one marker byte) |
//! | 11   | LZFSE  | xattr (inline)     |
//! | 12   | LZFSE  | resource fork      |
//!
//! All of these are decoded. zlib needs the `gzip` Cargo feature and
//! LZFSE the `lzfse` one (both in the default set); without its feature
//! a codec answers [`crate::Error::Unsupported`], naming the feature.
//! LZVN — what current macOS writes — is decoded in the crate and is
//! always available. Any other type (10, 13, 14, …) is `Unsupported`.
//!
//! ## Stored payloads
//!
//! Data that would not shrink is stored as is behind a marker byte: `0xFF`
//! for zlib (inline payload or resource-fork block), `0x06` — the LZVN
//! end-of-stream opcode, so never the start of a stream with content —
//! for LZVN. Such a payload is one byte longer than the data it holds.
//! LZFSE has no marker: its own `bvx-` block stores bytes verbatim.
//!
//! ## Resource fork layout (compression_type = 4)
//!
//! Standard Mac OS resource-fork framing wraps a single "block table"
//! record that lists `(offset, length)` pairs into the resource data
//! area. The data area starts at the `dataOffset` from the 16-byte
//! resource-fork header (offsets 0..16):
//!
//! ```text
//! resource header
//! offset  size  field
//! 0       4     dataOffset   (BE, byte offset to the resource data)
//! 4       4     mapOffset    (BE)
//! 8       4     dataLength   (BE)
//! 12      4     mapLength    (BE)
//!
//! at dataOffset:
//! offset  size  field
//! 0       4     blockCount   (LE)
//! 4       8*N   blockTable   (N × (u32 LE offset, u32 LE length))
//! ```
//!
//! Each block's `offset` is relative to the *block table start*
//! (i.e. the first byte after the resource header's `dataOffset`),
//! and `length` is the on-disk compressed size of that block. Each
//! block decompresses to at most 64 KiB; the final block carries the
//! tail and may be shorter.
//!
//! ## Resource fork layout (compression_type = 8 and 12)
//!
//! The LZVN and LZFSE types drop the resource-fork framing. The fork
//! starts with a table of `N + 1` little-endian `u32` fork offsets for
//! `N` blocks: block `i` is the bytes `offset[i] .. offset[i + 1]`, so
//! the first offset is also the size of the table and the last one the
//! end of the data.

use crate::Result;

#[path = "lzvn.rs"]
mod lzvn;

/// The decmpfs magic, `'cmpf'` as XNU's `DECMPFS_MAGIC` spells it. The
/// header stores it little-endian, so the bytes on disk are "fpmc".
pub const DECMPFS_MAGIC: u32 = 0x636d_7066;

/// The `UF_COMPRESSED` bit in `HFSPlusBSDInfo.ownerFlags`, indicating
/// that the file's payload lives in `com.apple.decmpfs` rather than
/// the data fork. Documented in Darwin's `sys/stat.h`.
pub const UF_COMPRESSED: u8 = 0x20;

/// HFSCompression block size — every compressed block decompresses
/// to at most this many bytes.
pub const HFSCOMPRESS_BLOCK_SIZE: usize = 65_536;

/// Compression types we recognise. Type 9 (uncompressed inline, behind
/// a marker byte) is decoded too, as `Unknown(9)`: the enum is exhaustive,
/// so it cannot grow a variant within a semver-compatible release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionType {
    /// Type 1 — inline, uncompressed.
    Uncompressed,
    /// Type 3 — inline, zlib.
    ZlibAttr,
    /// Type 4 — resource fork, zlib.
    ZlibResource,
    /// Type 7 — inline, LZVN.
    LzvnAttr,
    /// Type 8 — resource fork, LZVN.
    LzvnResource,
    /// Type 11 — inline, LZFSE.
    LzfseAttr,
    /// Type 12 — resource fork, LZFSE.
    LzfseResource,
    /// Anything else — record the numeric tag so the error message is
    /// informative.
    Unknown(u32),
}

impl CompressionType {
    fn from_u32(t: u32) -> Self {
        match t {
            1 => Self::Uncompressed,
            3 => Self::ZlibAttr,
            4 => Self::ZlibResource,
            7 => Self::LzvnAttr,
            8 => Self::LzvnResource,
            11 => Self::LzfseAttr,
            12 => Self::LzfseResource,
            other => Self::Unknown(other),
        }
    }

    /// Whether this codec's data lives in the resource fork rather
    /// than inline in the attribute record.
    pub fn is_resource_fork(self) -> bool {
        matches!(
            self,
            Self::ZlibResource | Self::LzvnResource | Self::LzfseResource
        )
    }
}

/// Decoded decmpfs header.
#[derive(Debug, Clone, Copy)]
pub struct DecmpfsHeader {
    /// Compression codec & data location.
    pub compression_type: CompressionType,
    /// Total uncompressed file size in bytes.
    pub uncompressed_size: u64,
}

impl DecmpfsHeader {
    /// Encoded size of the on-disk header (the inline data — if any —
    /// follows this).
    pub const SIZE: usize = 16;

    /// Decode a `decmpfs_disk_header` from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < Self::SIZE {
            return Err(crate::Error::InvalidImage(
                "hfs+: decmpfs xattr shorter than 16-byte header".into(),
            ));
        }
        // Little-endian like the fields after it: "fpmc" on disk.
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != DECMPFS_MAGIC {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: decmpfs bad magic {magic:#010x} (expected {DECMPFS_MAGIC:#010x})"
            )));
        }
        let compression_type = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let uncompressed_size = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        Ok(Self {
            compression_type: CompressionType::from_u32(compression_type),
            uncompressed_size,
        })
    }
}

/// Decompress the inline payload following a decmpfs header. `tail`
/// is the xattr bytes after the 16-byte header. `expected_len` is the
/// uncompressed_size carried by the header — the decoded output MUST
/// match it byte-for-byte.
///
/// Handles every inline type: 1 and 9 (uncompressed), 3 (zlib), 7 (LZVN)
/// and 11 (LZFSE). A resource-fork type, or one this module does not
/// know, returns `Unsupported`.
pub fn decompress_inline(
    compression_type: CompressionType,
    tail: &[u8],
    expected_len: u64,
) -> Result<Vec<u8>> {
    match compression_type {
        CompressionType::Uncompressed => {
            if tail.len() as u64 != expected_len {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: decmpfs type 1 payload is {} bytes but header says {expected_len}",
                    tail.len()
                )));
            }
            Ok(tail.to_vec())
        }
        CompressionType::ZlibAttr => {
            // As with a resource-fork block, a payload that would not
            // shrink is stored verbatim behind a 0xFF byte (which no zlib
            // header can start with).
            if let [0xFF, raw @ ..] = tail {
                if raw.len() as u64 != expected_len {
                    return Err(crate::Error::InvalidImage(format!(
                        "hfs+: decmpfs type 3 raw payload is {} bytes but header says {expected_len}",
                        raw.len()
                    )));
                }
                return Ok(raw.to_vec());
            }
            let mut out = vec![0u8; inline_len(tail, expected_len, ZLIB_MAX_EXPANSION)?];
            inflate_zlib_into(tail, &mut out)?;
            Ok(out)
        }
        CompressionType::LzvnAttr => {
            // A payload that would not shrink is stored verbatim behind
            // 0x06, the opcode that ends an LZVN stream.
            if let [0x06, raw @ ..] = tail
                && raw.len() as u64 == expected_len
            {
                return Ok(raw.to_vec());
            }
            let mut out = vec![0u8; inline_len(tail, expected_len, lzvn::MAX_EXPANSION)?];
            lzvn_into(tail, &mut out)?;
            Ok(out)
        }
        CompressionType::LzfseAttr => {
            let mut out = vec![0u8; inline_len(tail, expected_len, LZFSE_MAX_EXPANSION)?];
            lzfse_into(tail, &mut out)?;
            Ok(out)
        }
        // Type 9: the file's bytes as they are, after one marker byte
        // (macOS writes 0xCC).
        CompressionType::Unknown(9) => match tail {
            [_, raw @ ..] if raw.len() as u64 == expected_len => Ok(raw.to_vec()),
            _ => Err(crate::Error::InvalidImage(format!(
                "hfs+: decmpfs type 9 payload is {} bytes but header says {expected_len} \
                 (plus a marker byte)",
                tail.len()
            ))),
        },
        CompressionType::Unknown(t) => Err(crate::Error::Unsupported(format!(
            "hfs+: decmpfs unknown compression type {t}"
        ))),
        other => Err(crate::Error::Unsupported(format!(
            "hfs+: decmpfs compression type {other:?} keeps its data in the resource fork, \
             not inline"
        ))),
    }
}

/// Most output bytes one input byte of a deflate stream can stand for.
const ZLIB_MAX_EXPANSION: u64 = 1032;

/// Bound on the expansion of an inline LZFSE payload. The format itself
/// has no useful limit (a match of up to 2359 bytes can cost no bits at
/// all), but Apple's encoder tops out near 1400:1, on a run of zeros.
const LZFSE_MAX_EXPANSION: u64 = 4096;

/// The uncompressed size of an inline payload as a buffer length, once
/// it is known to be one `tail` could decode to: at most `max_expansion`
/// output bytes per input byte. A header claiming more from a few bytes
/// is malformed, not a reason to allocate.
fn inline_len(tail: &[u8], expected_len: u64, max_expansion: u64) -> Result<usize> {
    let plausible = (tail.len() as u64)
        .saturating_mul(max_expansion)
        .saturating_add(64);
    match usize::try_from(expected_len) {
        Ok(len) if expected_len <= plausible => Ok(len),
        _ => Err(crate::Error::InvalidImage(format!(
            "hfs+: decmpfs claims {expected_len} bytes from a {}-byte inline payload",
            tail.len()
        ))),
    }
}

/// Decompress a resource-fork payload (compression types 4, 8 and 12).
///
/// `resource_bytes` is the entire resource fork, exactly as returned
/// by a fork reader. `expected_len` is the uncompressed_size from the
/// decmpfs header.
pub fn decompress_resource_fork(
    compression_type: CompressionType,
    resource_bytes: &[u8],
    expected_len: u64,
) -> Result<Vec<u8>> {
    let rf = resource_bytes;
    let mut read = |off: u64, buf: &mut [u8]| -> Result<()> {
        // `BlockTable` bounds-checks every range against `rf.len()`.
        let off = off as usize;
        buf.copy_from_slice(&rf[off..off + buf.len()]);
        Ok(())
    };
    let table = BlockTable::parse(compression_type, rf.len() as u64, expected_len, &mut read)?;
    let expected = usize::try_from(expected_len).map_err(|_| {
        crate::Error::InvalidImage(format!(
            "hfs+: decmpfs uncompressed size {expected_len} exceeds usize"
        ))
    })?;
    let mut out = vec![0u8; expected];
    let mut scratch = Vec::new();
    for (i, dst) in out.chunks_mut(HFSCOMPRESS_BLOCK_SIZE).enumerate() {
        table.decode_block(i, &mut read, &mut scratch, dst)?;
    }
    Ok(out)
}

/// The block table of a resource-fork decmpfs payload (types 4 / 8 /
/// 12), validated against the fork, so blocks can be decoded one at a
/// time on demand instead of inflating the whole file up front.
///
/// Block `i` holds uncompressed bytes `i × 64 KiB ..` up to the file
/// size; [`Self::block_len`] gives its exact decoded length.
pub(crate) struct BlockTable {
    /// Fork offset the block offsets are relative to.
    table_base: u64,
    /// `(offset, length)` of each block that carries file data, as
    /// stored on disk (offsets relative to `table_base`), already
    /// checked to lie inside the fork.
    blocks: Vec<(u32, u32)>,
    /// Uncompressed file size (the decmpfs header's).
    size: u64,
    /// What the blocks are compressed with.
    codec: BlockCodec,
}

/// The codec of a resource-fork payload's blocks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockCodec {
    Zlib,
    Lzvn,
    Lzfse,
}

impl BlockTable {
    /// Read and validate the resource-fork header and block table of a
    /// `fork_len`-byte resource fork through `read(fork_offset, buf)`.
    /// Applies every check the whole-fork decoder always made: header
    /// and table inside the fork, every block inside the fork, the size
    /// plausible for the block count. Blocks past the end of the data
    /// (which must decode to nothing) are decoded here, once.
    pub(crate) fn parse(
        compression_type: CompressionType,
        fork_len: u64,
        expected_len: u64,
        read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        match compression_type {
            CompressionType::ZlibResource => {}
            CompressionType::LzvnResource => {
                return Self::parse_offsets(BlockCodec::Lzvn, fork_len, expected_len, read);
            }
            CompressionType::LzfseResource => {
                // Fail when the file is opened, not at its first read.
                lzfse_available()?;
                return Self::parse_offsets(BlockCodec::Lzfse, fork_len, expected_len, read);
            }
            other => {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: decmpfs type {other:?} should not point at the resource fork"
                )));
            }
        }
        if fork_len < 16 {
            return Err(crate::Error::InvalidImage(
                "hfs+: decmpfs resource fork shorter than 16-byte header".into(),
            ));
        }
        let mut hdr = [0u8; 16];
        read(0, &mut hdr)?;
        let data_offset = u64::from(u32::from_be_bytes(hdr[0..4].try_into().unwrap()));
        let data_length = u64::from(u32::from_be_bytes(hdr[8..12].try_into().unwrap()));
        if data_offset + data_length > fork_len {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: decmpfs resource data {data_offset}..+{data_length} exceeds fork ({fork_len} bytes)"
            )));
        }
        if data_length < 4 {
            return Err(crate::Error::InvalidImage(
                "hfs+: decmpfs resource data too short for blockCount header".into(),
            ));
        }
        // The layout at `data_offset` is:
        //   data_offset+0  4 bytes  unknown-or-record-length (BE)
        //   data_offset+4  4 bytes  blockCount               (LE)
        //   data_offset+8  8*N      blockTable               (N × (u32 LE off, u32 LE len))
        //   ...           ...       block streams
        // Block offsets are added to `data_offset + 4` to reach the start
        // of each zlib block within the fork.
        let table_base = data_offset + 4;
        if table_base + 4 > fork_len {
            return Err(crate::Error::InvalidImage(
                "hfs+: decmpfs resource block-count past end of fork".into(),
            ));
        }
        let mut cnt = [0u8; 4];
        read(table_base, &mut cnt)?;
        let block_count = u32::from_le_bytes(cnt) as usize;
        if block_count == 0 {
            // No blocks — file must be empty per the header.
            if expected_len != 0 {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: decmpfs resource has 0 blocks but header says {expected_len} bytes"
                )));
            }
            return Ok(Self {
                table_base,
                blocks: Vec::new(),
                size: 0,
                codec: BlockCodec::Zlib,
            });
        }
        let table_off = table_base + 4;
        // At most 2^32 × 8 bytes: no overflow in u64.
        let table_end = table_off + block_count as u64 * 8;
        if table_end > fork_len {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: decmpfs block table extends past resource fork (need {table_end}, have {fork_len})"
            )));
        }
        check_size_fits(expected_len, block_count)?;
        // The table itself lies inside the fork, which the caller bounded
        // by the device size: reading it whole is bounded too.
        let mut raw = vec![0u8; block_count * 8];
        read(table_off, &mut raw)?;
        let mut blocks = Vec::with_capacity(block_count);
        for (i, e) in raw.as_chunks::<8>().0.iter().enumerate() {
            let blk_off = u32::from_le_bytes(e[0..4].try_into().unwrap());
            let blk_len = u32::from_le_bytes(e[4..8].try_into().unwrap());
            if table_base + u64::from(blk_off) + u64::from(blk_len) > fork_len {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: decmpfs block {i} ({blk_off}..+{blk_len}) extends past resource fork"
                )));
            }
            blocks.push((blk_off, blk_len));
        }
        Self {
            table_base,
            blocks,
            size: expected_len,
            codec: BlockCodec::Zlib,
        }
        .checked(read)
    }

    /// [`Self::parse`] for the LZVN / LZFSE layout: no resource-fork
    /// framing, just a table of `N + 1` fork offsets bracketing `N`
    /// blocks, the first of them the size of the table itself.
    fn parse_offsets(
        codec: BlockCodec,
        fork_len: u64,
        expected_len: u64,
        read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        if fork_len < 4 {
            return Err(crate::Error::InvalidImage(
                "hfs+: decmpfs resource fork shorter than its first block offset".into(),
            ));
        }
        let mut first = [0u8; 4];
        read(0, &mut first)?;
        let table_len = u64::from(u32::from_le_bytes(first));
        if table_len < 4 || table_len % 4 != 0 || table_len > fork_len {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: decmpfs block offset table of {table_len} bytes in a {fork_len}-byte \
                 resource fork"
            )));
        }
        let block_count = (table_len / 4 - 1) as usize;
        check_size_fits(expected_len, block_count)?;
        // The table lies inside the fork, which the caller bounded by the
        // device size: reading it whole is bounded too.
        let mut raw = vec![0u8; table_len as usize];
        read(0, &mut raw)?;
        let offsets = raw.as_chunks::<4>().0;
        let mut blocks = Vec::with_capacity(block_count);
        for (i, pair) in offsets.windows(2).enumerate() {
            let start = u32::from_le_bytes(pair[0]);
            let end = u32::from_le_bytes(pair[1]);
            if end < start || u64::from(end) > fork_len {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: decmpfs block {i} ({start}..{end}) is not a range of the \
                     {fork_len}-byte resource fork"
                )));
            }
            blocks.push((start, end - start));
        }
        Self {
            table_base: 0,
            blocks,
            size: expected_len,
            codec,
        }
        .checked(read)
    }

    /// Blocks beyond the file's data must decode to nothing; check them
    /// now so a streaming reader that never reaches them is as strict as
    /// the whole-file decode.
    fn checked(self, read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>) -> Result<Self> {
        let mut scratch = Vec::new();
        for i in self.data_blocks()..self.blocks.len() {
            self.decode_block(i, read, &mut scratch, &mut [])?;
        }
        Ok(self)
    }

    /// Uncompressed file size.
    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    /// Number of blocks that carry file data: `ceil(size / 64 KiB)`.
    fn data_blocks(&self) -> usize {
        self.size.div_ceil(HFSCOMPRESS_BLOCK_SIZE as u64) as usize
    }

    /// Decoded length of block `i`.
    pub(crate) fn block_len(&self, i: usize) -> usize {
        let start = i as u64 * HFSCOMPRESS_BLOCK_SIZE as u64;
        self.size
            .saturating_sub(start)
            .min(HFSCOMPRESS_BLOCK_SIZE as u64) as usize
    }

    /// Decode block `i` into `out`, which must be exactly
    /// [`Self::block_len`]`(i)` bytes. The compressed bytes are read
    /// through `read` into `scratch` (reused between calls); the output
    /// is written straight into `out`, never through a temporary buffer.
    pub(crate) fn decode_block(
        &self,
        i: usize,
        read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
        scratch: &mut Vec<u8>,
        out: &mut [u8],
    ) -> Result<()> {
        let &(blk_off, blk_len) = self.blocks.get(i).ok_or_else(|| {
            crate::Error::InvalidImage(format!("hfs+: decmpfs block {i} past the block table"))
        })?;
        debug_assert_eq!(out.len(), self.block_len(i));
        scratch.clear();
        scratch.resize(blk_len as usize, 0);
        read(self.table_base + u64::from(blk_off), scratch)?;
        let chunk = &scratch[..];
        match self.codec {
            BlockCodec::Zlib => {}
            BlockCodec::Lzvn => {
                // A block that would not shrink is stored verbatim behind
                // 0x06, the opcode that ends an LZVN stream.
                if let [0x06, payload @ ..] = chunk
                    && payload.len() == out.len()
                {
                    out.copy_from_slice(payload);
                    return Ok(());
                }
                return lzvn_into(chunk, out);
            }
            BlockCodec::Lzfse => return lzfse_into(chunk, out),
        }
        // Apple's decmpfs marks a block as "stored verbatim" when its
        // first byte is 0xFF — the rest of the block is the raw
        // uncompressed payload, no zlib wrapper. This shows up on
        // incompressible data and is required for byte-exact reads.
        if let [0xFF, payload @ ..] = chunk {
            if payload.len() != out.len() {
                return Err(crate::Error::InvalidImage(format!(
                    "hfs+: decmpfs raw block {i} is {} bytes but expected {}",
                    payload.len(),
                    out.len()
                )));
            }
            out.copy_from_slice(payload);
            return Ok(());
        }
        inflate_zlib_into(chunk, out)
    }
}

/// Each block decodes to at most [`HFSCOMPRESS_BLOCK_SIZE`] bytes, so a
/// header claiming more than `block_count` of them is malformed (and
/// would otherwise force a huge allocation from a 16-byte header).
fn check_size_fits(expected_len: u64, block_count: usize) -> Result<()> {
    let max_plausible = block_count as u64 * HFSCOMPRESS_BLOCK_SIZE as u64;
    if expected_len > max_plausible {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+: decmpfs uncompressed size {expected_len} exceeds {block_count} blocks \
             × {HFSCOMPRESS_BLOCK_SIZE} bytes ({max_plausible})"
        )));
    }
    Ok(())
}

/// Decode the raw LZVN stream `src` into `out`, which it must fill
/// exactly.
fn lzvn_into(src: &[u8], out: &mut [u8]) -> Result<()> {
    let written = lzvn::decode(src, out)?;
    if written != out.len() {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+: decmpfs LZVN stream decoded to {written} bytes but expected {}",
            out.len()
        )));
    }
    Ok(())
}

/// Whether this build can decode LZFSE; the error names the feature.
fn lzfse_available() -> Result<()> {
    if cfg!(feature = "lzfse") {
        Ok(())
    } else {
        Err(crate::Error::Unsupported(
            "hfs+: decmpfs LZFSE decompression requires the `lzfse` Cargo feature".into(),
        ))
    }
}

/// Decode the LZFSE stream `src` (`bvx2` / `bvx1` / `bvxn` / `bvx-`
/// blocks up to the `bvx$` marker) into `out`, which it must fill
/// exactly: a stream that decodes to fewer or more bytes, or is
/// truncated or corrupt, is an error.
#[cfg(feature = "lzfse")]
fn lzfse_into(src: &[u8], out: &mut [u8]) -> Result<()> {
    decode_exact::<compcol::lzfse::Lzfse>(src, out, "LZFSE").map(|_| ())
}

#[cfg(not(feature = "lzfse"))]
fn lzfse_into(_src: &[u8], _out: &mut [u8]) -> Result<()> {
    lzfse_available()
}

/// Inflate the zlib (RFC 1950) stream `src` into `out`, which it must
/// fill exactly: a stream that decodes to fewer or more bytes, or is
/// truncated or corrupt, is an error.
///
/// The Adler-32 trailer is checked when it is there, but it may be
/// missing altogether: Apple's own compressor (the one behind the
/// installer — the tools inside Xcode.app are stored this way) ends each
/// stream with the last deflate block and writes no checksum.
#[cfg(feature = "gzip")]
fn inflate_zlib_into(src: &[u8], out: &mut [u8]) -> Result<()> {
    let bad = |why: &str| crate::Error::InvalidImage(format!("hfs+: decmpfs zlib stream: {why}"));
    let [cmf, flg, deflate @ ..] = src else {
        return Err(bad("shorter than its header"));
    };
    // Deflate, a header checksum that holds, no preset dictionary.
    if cmf & 0x0f != 8 || u16::from_be_bytes([*cmf, *flg]) % 31 != 0 || flg & 0x20 != 0 {
        return Err(bad("not a zlib header"));
    }
    let used = decode_exact::<compcol::deflate::Deflate>(deflate, out, "zlib")?;
    match deflate[used..] {
        [] => Ok(()),
        [a, b, c, d, ..] => {
            let mut sum = compcol::checksum::Adler32::new();
            sum.update(out);
            if sum.finalize() != u32::from_be_bytes([a, b, c, d]) {
                return Err(bad("checksum mismatch"));
            }
            Ok(())
        }
        _ => Err(bad("truncated checksum")),
    }
}

#[cfg(not(feature = "gzip"))]
fn inflate_zlib_into(_src: &[u8], _out: &mut [u8]) -> Result<()> {
    Err(crate::Error::Unsupported(
        "hfs+: decmpfs zlib decompression requires the `gzip` Cargo feature".into(),
    ))
}

/// Decode the `A` stream `src`, up to its end marker, into `out`, which
/// it must fill exactly; returns how many bytes of `src` the stream took.
/// The decoder writes into `out` itself — no temporary buffer, no copy —
/// so `out` bounds what a hostile stream can produce.
#[cfg(any(feature = "gzip", feature = "lzfse"))]
fn decode_exact<A: compcol::Algorithm>(src: &[u8], out: &mut [u8], codec: &str) -> Result<usize> {
    use compcol::{Decoder, Status};
    let cap = out.len();
    let fail = |why: &dyn core::fmt::Display| {
        crate::Error::InvalidImage(format!("hfs+: decmpfs {codec} stream: {why}"))
    };
    let mut dec = A::decoder();
    // Near the end of `out` the decoder is handed `spare` instead, so it
    // always has room for its next step; whatever lands there past `cap`
    // is the overflow error.
    let mut spare = [0u8; 4096];
    let (mut written, mut consumed) = (0usize, 0usize);
    let mut finishing = false;
    loop {
        let room = cap - written;
        let direct = room >= spare.len();
        let dst: &mut [u8] = if direct {
            &mut out[written..]
        } else {
            &mut spare[..]
        };
        let (p, status) = if finishing {
            dec.finish(dst)
        } else {
            dec.decode(&src[consumed..], dst)
        }
        .map_err(|e| fail(&e))?;
        if !direct {
            if p.written > room {
                return Err(fail(&format_args!("decodes to more than {cap} bytes")));
            }
            out[written..written + p.written].copy_from_slice(&spare[..p.written]);
        }
        written += p.written;
        consumed += p.consumed;
        match status {
            Status::StreamEnd if written == cap => return Ok(consumed),
            Status::StreamEnd => {
                return Err(fail(&format_args!(
                    "decoded to {written} bytes but expected {cap}"
                )));
            }
            _ if finishing && p.written == 0 => {
                return Err(fail(&format_args!(
                    "truncated after {written} of {cap} bytes"
                )));
            }
            Status::OutputFull if p.written == 0 && p.consumed == 0 => {
                return Err(fail(&"decoder made no progress"));
            }
            Status::InputEmpty => finishing = true,
            _ => {}
        }
    }
}

/// Payloads for the LZVN / LZFSE tests here and in the two filesystems.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod test_vectors {
    use super::HFSCOMPRESS_BLOCK_SIZE;

    /// A decmpfs header as macOS writes it: "fpmc", type, size, all LE.
    pub(crate) fn header(ctype: u32, size: u64) -> Vec<u8> {
        let mut x = b"fpmc".to_vec();
        x.extend_from_slice(&ctype.to_le_bytes());
        x.extend_from_slice(&size.to_le_bytes());
        x
    }

    /// 20 000 bytes of "compress me " repeated, and the LZVN stream
    /// macOS 26 (`ditto --hfsCompression`) stored for them as the one
    /// block of a type 8 resource fork.
    pub(crate) fn lzvn_macos() -> (Vec<u8>, Vec<u8>) {
        let plain = b"compress me ".iter().copied().cycle().take(20_000);
        let mut z = b"\xeccompress me \x38\x0c".to_vec();
        z.extend_from_slice(&[0xf0, 0xff].repeat(73));
        z.extend_from_slice(b"\xf0\xb0\xe3ess\x06\0\0\0\0\0\0\0");
        (plain.collect(), z)
    }

    /// A valid LZVN stream for `plain` made of literal runs only.
    pub(crate) fn lzvn_literals(plain: &[u8]) -> Vec<u8> {
        let mut z = Vec::new();
        for run in plain.chunks(271) {
            match run.len() {
                n @ 16.. => z.extend_from_slice(&[0xe0, (n - 16) as u8]),
                n => z.push(0xe0 | n as u8),
            }
            z.extend_from_slice(run);
        }
        z.extend_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);
        z
    }

    /// 5400 bytes of numbered lines, and [`LZFSE_MACOS`], the LZFSE
    /// stream (one `bvx2` block) macOS 26's `compression_tool -encode -a
    /// lzfse` made of them.
    pub(crate) fn lzfse_macos_plain() -> Vec<u8> {
        (0..200)
            .flat_map(|i| format!("line {} of the lzfse vector\n", i % 7).into_bytes())
            .collect()
    }

    #[rustfmt::skip]
    pub(crate) const LZFSE_MACOS: [u8; 214] = [
        0x62, 0x76, 0x78, 0x32, 0x18, 0x15, 0x00, 0x00, 0x24, 0x00, 0x40, 0x01, 0x00, 0x0b, 0x00, 0x30,
        0xbb, 0x6e, 0xea, 0x6e, 0x72, 0x17, 0x00, 0x70, 0xa7, 0x00, 0x00, 0x00, 0x3f, 0x28, 0xc0, 0x0d,
        0x97, 0xbf, 0xc0, 0x04, 0x00, 0x00, 0x80, 0x09, 0x13, 0x60, 0x02, 0x00, 0x00, 0xbf, 0x00, 0x97,
        0x3f, 0xca, 0x3d, 0x00, 0x00, 0xf7, 0x00, 0x00, 0x70, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xc0, 0x13, 0x00, 0x00, 0xc0, 0x87, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xf3,
        0x01, 0x00, 0x00, 0x00, 0x3c, 0x01, 0x4f, 0xc0, 0x13, 0xf0, 0x04, 0x3c, 0x01, 0x4f, 0xc0, 0x13,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x04, 0xf0, 0x5a, 0x7c,
        0x08, 0x3c, 0x01, 0x4f, 0x00, 0x7c, 0x08, 0x3c, 0x01, 0x1f, 0x02, 0x7c, 0x08, 0x4f, 0xc0, 0x87,
        0xc0, 0x13, 0x00, 0x3c, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x90, 0x11, 0xd4, 0xec, 0x1e, 0x84, 0x69,
        0xbb, 0x18, 0xaa, 0x5d, 0xb4, 0x93, 0xbf, 0xdd, 0x7d, 0x7e, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xb8, 0x82, 0xff, 0x9f, 0xc0, 0xff, 0xa7, 0x48, 0x54, 0x28, 0x12, 0x16,
        0x6f, 0x7d, 0x62, 0x76, 0x78, 0x24,
    ];

    /// The `bvxn` (LZVN) block the same tool emits for twenty 'q's: an
    /// input too small for `bvx2`.
    pub(crate) const LZFSE_MACOS_BVXN: &[u8] =
        b"bvxn\x14\0\0\0\x0f\0\0\0\x68\x01\x71\xf9\xe2\x71\x71\x06\0\0\0\0\0\0\0bvx$";

    /// The resource fork of a type 8 / 12 file: the offset table, then
    /// `blocks`, each the encoded form of one 64 KiB block.
    pub(crate) fn offset_fork(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut off = 4 * (blocks.len() as u32 + 1);
        let mut rf = off.to_le_bytes().to_vec();
        for b in blocks {
            off += b.len() as u32;
            rf.extend_from_slice(&off.to_le_bytes());
        }
        rf.extend(blocks.iter().flatten());
        rf
    }

    /// Three blocks of file content, and its type 8 resource fork with
    /// each stored a different way: an LZVN stream of literals, bytes
    /// kept as is behind the 0x06 marker, and the stream macOS wrote.
    pub(crate) fn lzvn_fork() -> (Vec<u8>, Vec<u8>) {
        let bs = HFSCOMPRESS_BLOCK_SIZE;
        let (tail, tail_z) = lzvn_macos();
        let mut plain: Vec<u8> = (0..2 * bs).map(|i| (i * 7 % 253) as u8).collect();
        let rf = offset_fork(&[
            lzvn_literals(&plain[..bs]),
            [&[0x06u8][..], &plain[bs..]].concat(),
            tail_z,
        ]);
        plain.extend_from_slice(&tail);
        (plain, rf)
    }

    /// Two blocks of file content, and its type 12 resource fork: a
    /// block from this crate's encoder and the stream macOS wrote.
    #[cfg(feature = "lzfse")]
    pub(crate) fn lzfse_fork() -> (Vec<u8>, Vec<u8>) {
        let bs = HFSCOMPRESS_BLOCK_SIZE;
        let mut plain: Vec<u8> = (0..bs).map(|i| (i % 97) as u8).collect();
        let first = compcol::vec::compress_to_vec::<compcol::lzfse::Lzfse>(&plain).unwrap();
        let rf = offset_fork(&[first, LZFSE_MACOS.to_vec()]);
        plain.extend_from_slice(&lzfse_macos_plain());
        (plain, rf)
    }
}

#[cfg(test)]
mod tests {
    use super::test_vectors::*;
    use super::*;

    #[test]
    fn header_decode_type_3() {
        // The header is little-endian throughout, magic included.
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&DECMPFS_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&3u32.to_le_bytes());
        buf[8..16].copy_from_slice(&1234u64.to_le_bytes());
        let h = DecmpfsHeader::decode(&buf).unwrap();
        assert_eq!(h.compression_type, CompressionType::ZlibAttr);
        assert_eq!(h.uncompressed_size, 1234);
    }

    /// Issue #95: macOS writes the magic little-endian, so a real
    /// header starts with the bytes "fpmc". "cmpf" (the magic read
    /// big-endian) is not something macOS writes and is rejected.
    #[test]
    fn header_decode_magic_is_fpmc_on_disk() {
        let mut buf = b"fpmc".to_vec();
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&760u64.to_le_bytes());
        let h = DecmpfsHeader::decode(&buf).unwrap();
        assert_eq!(h.compression_type, CompressionType::ZlibAttr);
        assert_eq!(h.uncompressed_size, 760);

        buf[0..4].copy_from_slice(b"cmpf");
        assert!(matches!(
            DecmpfsHeader::decode(&buf),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    #[test]
    fn header_decode_rejects_bad_magic() {
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
        assert!(DecmpfsHeader::decode(&buf).is_err());
    }

    #[test]
    fn header_decode_too_short() {
        assert!(DecmpfsHeader::decode(&[0u8; 8]).is_err());
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn inline_zlib_round_trip() {
        let plain = b"hello hfsplus decmpfs world!".repeat(8);
        let compressed =
            crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
        let out =
            decompress_inline(CompressionType::ZlibAttr, &compressed, plain.len() as u64).unwrap();
        assert_eq!(out, plain);
    }

    /// Apple's installer writes zlib streams with no Adler-32 trailer
    /// (the tools inside Xcode.app are stored that way, inline and in
    /// the resource fork alike): the data is all there, so they read. A
    /// trailer that is present still has to match, and a stream cut
    /// inside its data is still an error.
    #[cfg(feature = "gzip")]
    #[test]
    fn zlib_stream_without_its_trailer_decodes() {
        let plain = b"no checksum after the last deflate block ".repeat(50);
        let n = plain.len() as u64;
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
        let bare = &z[..z.len() - 4];
        let ty = CompressionType::ZlibAttr;
        assert_eq!(decompress_inline(ty, bare, n).unwrap(), plain);
        assert!(decompress_inline(ty, bare, n - 1).is_err());
        assert!(decompress_inline(ty, bare, n + 1).is_err());
        assert!(decompress_inline(ty, &z[..z.len() / 2], n).is_err());
        let mut wrong = z.clone();
        *wrong.last_mut().unwrap() ^= 1;
        assert!(decompress_inline(ty, &wrong, n).is_err());

        // The same stream as the one block of a type 4 resource fork.
        let mut rf = vec![0u8; 256];
        rf[0..4].copy_from_slice(&256u32.to_be_bytes());
        rf[8..12].copy_from_slice(&(16 + bare.len() as u32).to_be_bytes());
        rf.extend_from_slice(&[0; 4]);
        rf.extend_from_slice(&1u32.to_le_bytes());
        rf.extend_from_slice(&12u32.to_le_bytes());
        rf.extend_from_slice(&(bare.len() as u32).to_le_bytes());
        rf.extend_from_slice(bare);
        let ty = CompressionType::ZlibResource;
        assert_eq!(decompress_resource_fork(ty, &rf, n).unwrap(), plain);
        assert!(decompress_resource_fork(ty, &rf, n + 1).is_err());
    }

    #[test]
    fn inline_uncompressed_pass_through() {
        let plain = b"plain text".to_vec();
        let out =
            decompress_inline(CompressionType::Uncompressed, &plain, plain.len() as u64).unwrap();
        assert_eq!(out, plain);
    }

    /// A type 3 payload that starts with 0xFF is the file's bytes stored
    /// verbatim — what macOS writes for a small file zlib cannot shrink.
    #[test]
    fn inline_zlib_raw_marker_pass_through() {
        let mut tail = vec![0xFF];
        tail.extend_from_slice(b"\x00\x01incompressible");
        let out = decompress_inline(CompressionType::ZlibAttr, &tail, 16).unwrap();
        assert_eq!(out, b"\x00\x01incompressible");
        assert!(decompress_inline(CompressionType::ZlibAttr, &tail, 15).is_err());
    }

    /// Issue #96, type 7: an LZVN stream inline in the attribute.
    #[test]
    fn inline_lzvn_decodes() {
        let (plain, z) = lzvn_macos();
        let ty = CompressionType::LzvnAttr;
        assert_eq!(decompress_inline(ty, &z, 20_000).unwrap(), plain);
        // The stream must decode to exactly the header's size.
        assert!(decompress_inline(ty, &z, 19_999).is_err());
        assert!(decompress_inline(ty, &z, 20_001).is_err());
        // Cut short, it is an error rather than a short file.
        assert!(decompress_inline(ty, &z[..z.len() - 12], 20_000).is_err());
        // An empty file is just the end-of-stream marker.
        assert_eq!(decompress_inline(ty, &z[z.len() - 8..], 0).unwrap(), b"");
        // A size the payload cannot reach is refused before any
        // allocation: LZVN expands at most 271 bytes from 2.
        assert!(matches!(
            decompress_inline(ty, &z, 1 << 60),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    /// Type 7 data that would not shrink sits verbatim behind 0x06.
    #[test]
    fn inline_lzvn_raw_marker_pass_through() {
        let ty = CompressionType::LzvnAttr;
        let tail = b"\x06\x00\x01incompressible";
        assert_eq!(
            decompress_inline(ty, tail, 16).unwrap(),
            b"\x00\x01incompressible"
        );
        assert!(decompress_inline(ty, tail, 15).is_err());
        assert!(decompress_inline(ty, tail, 17).is_err());
    }

    /// Type 9, as macOS writes it for a small file nothing shrinks: the
    /// bytes themselves after a 0xCC marker.
    #[test]
    fn inline_type_9_pass_through() {
        let ty = CompressionType::from_u32(9);
        let tail = b"\xcc.so man5/other.5\n";
        assert_eq!(decompress_inline(ty, tail, 17).unwrap(), &tail[1..]);
        assert!(decompress_inline(ty, tail, 18).is_err());
        assert!(decompress_inline(ty, tail, 16).is_err());
        assert!(decompress_inline(ty, &[], 0).is_err());
    }

    /// A type this module has no decoder for stays `Unsupported`.
    #[test]
    fn inline_unknown_type_returns_unsupported() {
        for ty in [10, 13, 14] {
            let r = decompress_inline(CompressionType::from_u32(ty), &[0u8; 4], 4);
            assert!(matches!(r, Err(crate::Error::Unsupported(_))), "type {ty}");
        }
    }

    /// Issue #96, type 11: an LZFSE stream inline in the attribute —
    /// here the `bvx2` and `bvxn` blocks Apple's encoder wrote.
    #[cfg(feature = "lzfse")]
    #[test]
    fn inline_lzfse_decodes() {
        let ty = CompressionType::LzfseAttr;
        let plain = lzfse_macos_plain();
        let n = plain.len() as u64;
        assert_eq!(decompress_inline(ty, &LZFSE_MACOS, n).unwrap(), plain);
        assert_eq!(
            decompress_inline(ty, LZFSE_MACOS_BVXN, 20).unwrap(),
            [b'q'; 20]
        );
        // Exactly the header's size, or an error.
        assert!(decompress_inline(ty, &LZFSE_MACOS, n - 1).is_err());
        assert!(decompress_inline(ty, &LZFSE_MACOS, n + 1).is_err());
        assert!(decompress_inline(ty, LZFSE_MACOS_BVXN, 19).is_err());
        // Truncated and corrupt streams.
        assert!(decompress_inline(ty, &LZFSE_MACOS[..200], n).is_err());
        assert!(decompress_inline(ty, b"not lzfse at all", 16).is_err());
        assert!(decompress_inline(ty, &[], 1).is_err());
        // An implausible size is refused before any allocation.
        assert!(matches!(
            decompress_inline(ty, &LZFSE_MACOS, 1 << 60),
            Err(crate::Error::InvalidImage(_))
        ));
        // A stream compressing far better than deflate could is fine:
        // 1 MiB of zeros, from this crate's encoder.
        let zeros = vec![0u8; 1 << 20];
        let z = compcol::vec::compress_to_vec::<compcol::lzfse::Lzfse>(&zeros).unwrap();
        assert!(decompress_inline(ty, &z, 1 << 20).unwrap() == zeros);
    }

    /// Without the `lzfse` feature both LZFSE types say which feature
    /// would decode them.
    #[cfg(not(feature = "lzfse"))]
    #[test]
    fn lzfse_without_the_feature_names_it() {
        let inline = decompress_inline(CompressionType::LzfseAttr, &LZFSE_MACOS, 5400);
        let fork = offset_fork(&[LZFSE_MACOS.to_vec()]);
        let rf = decompress_resource_fork(CompressionType::LzfseResource, &fork, 5400);
        for r in [inline, rf] {
            match r {
                Err(crate::Error::Unsupported(why)) => assert!(why.contains("`lzfse`"), "{why}"),
                other => panic!("expected Unsupported, got {other:?}"),
            }
        }
    }

    /// Issue #96, type 8: LZVN blocks behind an offset table, one of
    /// them stored verbatim behind the 0x06 marker.
    #[test]
    fn resource_fork_lzvn_decodes() {
        let ty = CompressionType::LzvnResource;
        let (plain, rf) = lzvn_fork();
        let n = plain.len() as u64;
        assert!(decompress_resource_fork(ty, &rf, n).unwrap() == plain);
        // The last block must hold exactly the tail the size implies.
        assert!(decompress_resource_fork(ty, &rf, n - 1).is_err());
        assert!(decompress_resource_fork(ty, &rf, n + 1).is_err());
        // More bytes than the table has blocks for.
        assert!(matches!(
            decompress_resource_fork(ty, &rf, 1 << 40),
            Err(crate::Error::InvalidImage(_))
        ));
        // The fork macOS wrote for a single-block file, table and all.
        let (plain, z) = lzvn_macos();
        let mut rf = b"\x08\0\0\0\xb7\0\0\0".to_vec();
        rf.extend_from_slice(&z);
        assert_eq!(decompress_resource_fork(ty, &rf, 20_000).unwrap(), plain);
        // A fork cut inside its last block.
        assert!(decompress_resource_fork(ty, &rf[..rf.len() - 1], 20_000).is_err());
    }

    /// A malformed offset table is an error, whatever it claims.
    #[test]
    fn resource_fork_offset_table_is_validated() {
        let ty = CompressionType::LzvnResource;
        let block = lzvn_literals(b"0123456789");
        let good = offset_fork(std::slice::from_ref(&block));
        assert_eq!(
            decompress_resource_fork(ty, &good, 10).unwrap(),
            b"0123456789"
        );
        let with = |at: usize, v: u32| {
            let mut rf = good.clone();
            rf[at..at + 4].copy_from_slice(&v.to_le_bytes());
            decompress_resource_fork(ty, &rf, 10)
        };
        // Table size: not a multiple of 4, too small to hold itself,
        // past the end of the fork.
        for first in [6, 0, 3, good.len() as u32 + 4, u32::MAX - 3] {
            assert!(
                matches!(with(0, first), Err(crate::Error::InvalidImage(_))),
                "table size {first}"
            );
        }
        // A block ending past the fork, and one ending before it starts.
        assert!(matches!(
            with(4, good.len() as u32 + 1),
            Err(crate::Error::InvalidImage(_))
        ));
        assert!(matches!(with(4, 7), Err(crate::Error::InvalidImage(_))));
        // Forks too short for even the first offset.
        for len in 0..4 {
            assert!(decompress_resource_fork(ty, &good[..len], 10).is_err());
        }
        // A table with no blocks is an empty file and nothing else.
        let empty = offset_fork(&[]);
        assert_eq!(decompress_resource_fork(ty, &empty, 0).unwrap(), b"");
        assert!(decompress_resource_fork(ty, &empty, 1).is_err());
        // A block past the file's data must decode to nothing.
        let extra = offset_fork(&[block.clone(), lzvn_literals(b"")]);
        assert_eq!(
            decompress_resource_fork(ty, &extra, 10).unwrap(),
            b"0123456789"
        );
        let extra = offset_fork(&[block.clone(), block]);
        assert!(decompress_resource_fork(ty, &extra, 10).is_err());
    }

    /// Issue #96, type 12: LZFSE blocks behind the same offset table.
    #[cfg(feature = "lzfse")]
    #[test]
    fn resource_fork_lzfse_decodes() {
        let ty = CompressionType::LzfseResource;
        let (plain, rf) = lzfse_fork();
        let n = plain.len() as u64;
        assert!(decompress_resource_fork(ty, &rf, n).unwrap() == plain);
        assert!(decompress_resource_fork(ty, &rf, n - 1).is_err());
        assert!(decompress_resource_fork(ty, &rf, n + 1).is_err());
        // An LZVN fork is not an LZFSE one.
        let (plain, rf) = lzvn_fork();
        assert!(decompress_resource_fork(ty, &rf, plain.len() as u64).is_err());
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn resource_fork_zlib_round_trip() {
        // Build a synthesized resource fork with two zlib blocks
        // (forcing the block-table path). First block is 64 KiB,
        // second is the tail.
        let mut plain = Vec::new();
        plain.extend(std::iter::repeat_n(0xABu8, HFSCOMPRESS_BLOCK_SIZE));
        plain.extend_from_slice(b"second block tail of hfscompression test data");
        let block1 = &plain[..HFSCOMPRESS_BLOCK_SIZE];
        let block2 = &plain[HFSCOMPRESS_BLOCK_SIZE..];

        let compress = |data: &[u8]| -> Vec<u8> {
            crate::compression::compress(crate::compression::Algo::Zlib, data).unwrap()
        };
        let c1 = compress(block1);
        let c2 = compress(block2);

        // Block-table layout (relative to table_base = data_offset + 4):
        //   table_off  = 0   -> block_count u32 LE
        //   table_off  = 4   -> N × (u32 off, u32 len), offsets relative to table_base
        //   ...               -> block bytes
        let block_count: u32 = 2;
        let table_size = 4 + 8 * block_count as usize;
        let blk1_off = table_size as u32; // first byte after the table
        let blk2_off = blk1_off + c1.len() as u32;

        let mut rdata = Vec::new();
        // 4-byte wrapper length (some readers ignore this; we set it
        // to the size of the rest of the resource record).
        let inner_size: u32 = (table_size + c1.len() + c2.len()) as u32;
        rdata.extend_from_slice(&inner_size.to_be_bytes());
        // block_count + table
        rdata.extend_from_slice(&block_count.to_le_bytes());
        rdata.extend_from_slice(&blk1_off.to_le_bytes());
        rdata.extend_from_slice(&(c1.len() as u32).to_le_bytes());
        rdata.extend_from_slice(&blk2_off.to_le_bytes());
        rdata.extend_from_slice(&(c2.len() as u32).to_le_bytes());
        rdata.extend_from_slice(&c1);
        rdata.extend_from_slice(&c2);

        // Resource-fork header (16 bytes BE).
        let data_offset: u32 = 256; // Apple's resource-fork header reserves 256 bytes
        let data_length: u32 = rdata.len() as u32;
        let mut rf = Vec::new();
        rf.extend_from_slice(&data_offset.to_be_bytes());
        rf.extend_from_slice(&(data_offset + data_length).to_be_bytes()); // map_offset (we don't use it)
        rf.extend_from_slice(&data_length.to_be_bytes());
        rf.extend_from_slice(&0u32.to_be_bytes()); // map_length
        // Pad up to data_offset
        rf.resize(data_offset as usize, 0);
        rf.extend_from_slice(&rdata);

        let out = decompress_resource_fork(CompressionType::ZlibResource, &rf, plain.len() as u64)
            .unwrap();
        assert_eq!(out.len(), plain.len());
        assert_eq!(out, plain);
    }
}
