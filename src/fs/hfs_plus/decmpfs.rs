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
//! | 11   | LZFSE  | xattr (inline)     |
//! | 12   | LZFSE  | resource fork      |
//!
//! Only zlib (types 3 and 4) is implemented here. The other codecs
//! return [`crate::Error::Unsupported`] when encountered; that's the
//! pragmatic choice given that most real images we care about (Mac OS
//! installer DMGs, Time Machine backups) use zlib for the vast
//! majority of compressed files.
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

use crate::Result;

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

/// Compression types we recognise. Only `ZlibAttr` and `ZlibResource`
/// are decoded; the rest are returned as `Unsupported`.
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
/// Handles only types 3 (zlib inline) and 1 (uncompressed inline);
/// other codecs return `Unsupported`.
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
            decompress_zlib_block(tail, expected_len as usize)
        }
        CompressionType::Unknown(t) => Err(crate::Error::Unsupported(format!(
            "hfs+: decmpfs unknown compression type {t}"
        ))),
        other => Err(crate::Error::Unsupported(format!(
            "hfs+: decmpfs compression type {other:?} not yet implemented"
        ))),
    }
}

/// Decompress a resource-fork payload (compression type 4).
///
/// `resource_bytes` is the entire resource fork, exactly as returned
/// by a fork reader. `expected_len` is the uncompressed_size from the
/// decmpfs header.
pub fn decompress_resource_fork(
    compression_type: CompressionType,
    resource_bytes: &[u8],
    expected_len: u64,
) -> Result<Vec<u8>> {
    match compression_type {
        CompressionType::ZlibResource => decompress_resource_zlib(resource_bytes, expected_len),
        CompressionType::LzvnResource | CompressionType::LzfseResource => {
            Err(crate::Error::Unsupported(format!(
                "hfs+: decmpfs compression type {compression_type:?} not yet implemented"
            )))
        }
        other => Err(crate::Error::InvalidImage(format!(
            "hfs+: decmpfs type {other:?} should not point at the resource fork"
        ))),
    }
}

/// Walk the resource-fork header + block table and inflate each
/// per-block zlib stream straight into its slot of a single contiguous
/// buffer of `expected_len` bytes.
fn decompress_resource_zlib(rf: &[u8], expected_len: u64) -> Result<Vec<u8>> {
    let mut read = |off: u64, buf: &mut [u8]| -> Result<()> {
        // `BlockTable` bounds-checks every range against `rf.len()`.
        let off = off as usize;
        buf.copy_from_slice(&rf[off..off + buf.len()]);
        Ok(())
    };
    let table = BlockTable::parse(
        CompressionType::ZlibResource,
        rf.len() as u64,
        expected_len,
        &mut read,
    )?;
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
            CompressionType::LzvnResource | CompressionType::LzfseResource => {
                return Err(crate::Error::Unsupported(format!(
                    "hfs+: decmpfs compression type {compression_type:?} not yet implemented"
                )));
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
        // Each block inflates to at most HFSCOMPRESS_BLOCK_SIZE bytes, so
        // a header claiming more is malformed (and would otherwise force
        // a huge allocation from a 16-byte header).
        let max_plausible = block_count as u64 * HFSCOMPRESS_BLOCK_SIZE as u64;
        if expected_len > max_plausible {
            return Err(crate::Error::InvalidImage(format!(
                "hfs+: decmpfs uncompressed size {expected_len} exceeds {block_count} blocks \
                 × {HFSCOMPRESS_BLOCK_SIZE} bytes ({max_plausible})"
            )));
        }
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
        let table = Self {
            table_base,
            blocks,
            size: expected_len,
        };
        // Blocks beyond the file's data must decode to nothing; check
        // them now so a streaming reader that never reaches them is as
        // strict as the whole-file decode.
        let mut scratch = Vec::new();
        for i in table.data_blocks()..block_count {
            table.decode_block(i, read, &mut scratch, &mut [])?;
        }
        Ok(table)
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

/// Inflate a zlib (RFC 1950) stream that should produce exactly
/// `target_len` bytes. The decmpfs convention is identical to the
/// DMG zlib path — both route through [`crate::compression`] (compcol's
/// zlib) and gate on the `gzip` feature.
#[cfg(feature = "gzip")]
fn decompress_zlib_block(src: &[u8], target_len: usize) -> Result<Vec<u8>> {
    let out = crate::compression::decompress(crate::compression::Algo::Zlib, src, target_len)?;
    if out.len() != target_len {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+: decmpfs zlib block inflated to {} bytes but expected {target_len}",
            out.len()
        )));
    }
    Ok(out)
}

#[cfg(not(feature = "gzip"))]
fn decompress_zlib_block(_src: &[u8], _target_len: usize) -> Result<Vec<u8>> {
    Err(crate::Error::Unsupported(
        "hfs+: decmpfs zlib decompression requires the `gzip` Cargo feature".into(),
    ))
}

/// Inflate the zlib stream `src` directly into `out`, which it must fill
/// exactly: a stream that decodes to fewer or more bytes, or is
/// truncated or corrupt, is an error (as with [`decompress_zlib_block`]).
/// The decoder writes into `out` itself ([`crate::compression::decompress_into`]):
/// no temporary buffer, no copy.
#[cfg(feature = "gzip")]
fn inflate_zlib_into(src: &[u8], out: &mut [u8]) -> Result<()> {
    let target = out.len();
    let written = crate::compression::decompress_into(crate::compression::Algo::Zlib, src, out)
        .map_err(|e| crate::Error::InvalidImage(format!("hfs+: decmpfs block: {e}")))?;
    if written != target {
        return Err(crate::Error::InvalidImage(format!(
            "hfs+: decmpfs zlib block inflated to {written} bytes but expected {target}"
        )));
    }
    Ok(())
}

#[cfg(not(feature = "gzip"))]
fn inflate_zlib_into(_src: &[u8], _out: &mut [u8]) -> Result<()> {
    Err(crate::Error::Unsupported(
        "hfs+: decmpfs zlib decompression requires the `gzip` Cargo feature".into(),
    ))
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn inline_lzvn_returns_unsupported() {
        // LZVN inline is not yet implemented; we expose an Unsupported
        // error so callers can degrade gracefully.
        let r = decompress_inline(CompressionType::LzvnAttr, &[0u8; 4], 0);
        assert!(matches!(r, Err(crate::Error::Unsupported(_))));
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
