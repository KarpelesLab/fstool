//! Apple Disk Image (DMG) — read-only chunk-decoding backend.
//!
//! ## Status
//!
//! - Detection + 512-byte koly trailer parse.
//! - XML resource-fork plist + per-partition `mish` block decode.
//! - Per-chunk reader for every compressed type real `.dmg` images
//!   use in the wild: zero-fill, raw / uncompressed, zlib, bzip2,
//!   LZFSE, LZMA, and ADC. The four compressed codecs are split out
//!   into the private `codec` module so each one's wiring (and feature gate, when it
//!   has one) sits in a single place.
//!
//! [`DmgBackend`] satisfies the [`BlockDevice`] trait, so dropping it
//! into the existing [`crate::inspect::detect_fs`] / [`crate::inspect::AnyFs`]
//! pipeline transparently exposes whatever filesystem lives inside the
//! image (HFS+, APFS, ISO 9660, …).
//!
//! Writing is a separate, feature-gated encoder (`dmg-write`, plus
//! `dmg-write-zlib` / `dmg-write-bzip2` / `dmg-write-lzma` for the
//! compressed formats): [`UdifWriter`] turns a sector stream into a
//! UDRO / UDCO / UDZO / UDBZ / ULMO / UFBI / UDRW image in a caller-owned
//! sink, with a whole-device or partition-oriented (GPT / APM / MBR)
//! `blkx` map.
//!
//! Container-level inspection and editing, all without decoding or
//! re-encoding a chunk: [`inspect_udif`] (trailers, segments, `blkx`
//! tables, resources, code signature), [`verify_udif`] (the embedded
//! checksums, as `hdiutil verify`), the resource map ([`UdifResources`],
//! in `hdiutil udifderez -xml` form) and, with `dmg-write`,
//! `edit_udif_resources`, `segment_udif` / `join_udif` and
//! `remove_code_signature`. Segmented images (`name.dmg`,
//! `name.002.dmgpart`, …) open through [`DmgBackend::open`] from their
//! first file. Re-encoding operations (conversion, container resize) are
//! in [`crate::block::imageops`].
//!
//! ## File layout (recap)
//!
//! ```text
//!   [ data-fork bytes (compressed chunks) ]
//!   [ XML / binary-plist resource fork    ]   ← table of `mish` blocks
//!   [ 512-byte koly trailer at file end   ]   ← magic, offsets, sector count
//! ```
//!
//! All multi-byte fields in the koly trailer are **big-endian**. We
//! anchor detection on the `koly` magic at `file_size - 512`. Older
//! NDIF (`disk`-magic) images are explicitly out of scope.
//!
//! ## References
//!
//! Apple has never published a formal UDIF spec. The layout in this
//! module follows two public reverse-engineering write-ups:
//!
//! - Jonathan Levin, *DMG file structure* (newosxbook.com).
//! - The `libdmg-hfsplus` project's `dmg.h`, particularly the
//!   `UDIFResourceFile` struct.
//!
//! All offsets and field meanings are public spec; no Apple
//! source / SDK was consulted.

mod codec;
mod container;
pub mod encrypted;
#[cfg(feature = "dmg-write")]
mod layout;
mod mish;
#[cfg(feature = "dmg-write")]
mod ops;
mod plist;
mod policy;
mod pvalue;
mod resources;
mod verify;
#[cfg(feature = "dmg-write")]
mod writer;

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::Result;
use crate::block::BlockDevice;

pub use container::{
    BlkxEntry, CodeSignature, MAX_SEGMENTS, StoredChecksum, UdifInfo, UdifSegment, inspect_udif,
    read_legacy_resource_fork, udif_segment_path,
};
pub use encrypted::{
    ENCRCDSA_MAGIC, ENCRCDSA_V2_HEADER_MIN_BYTES, EncryptedDmgBackend, EncryptedDmgHeader,
    probe as probe_encrypted,
};
pub use mish::{Chunk, ChunkType, Mish};
#[cfg(feature = "dmg-write")]
pub use ops::{
    JoinOptions, ResourceEdit, SegmentOptions, SegmentReport, edit_udif_resources, join_udif,
    remove_code_signature, segment_udif,
};
pub use policy::{LegacyForkPolicy, SignaturePolicy, UdifRewritePolicy};
pub use resources::{BLKX_RESOURCE, UdifResource, UdifResources};
pub use verify::{ChecksumCheck, ChecksumStatus, UdifVerifyReport, verify_udif};
#[cfg(feature = "dmg-write")]
pub(crate) use writer::write_udif_observed;
#[cfg(feature = "dmg-write")]
pub use writer::{
    MAX_MAP_ENTRIES, MAX_WRITE_CHUNK_SECTORS, UdifChecksum, UdifFormat, UdifLayout, UdifMapEntry,
    UdifSummary, UdifWriteOptions, UdifWriter, ZeroRunEncoding, udif_partition_map, write_udif,
    write_udif_from_reader,
};

/// `koly` magic — first four bytes of the 512-byte UDIF trailer.
pub const KOLY_MAGIC: u32 = 0x6B6F_6C79; // "koly"

/// Total size of the trailer (one sector).
pub const KOLY_SIZE: u64 = 512;

/// Fields from the 512-byte UDIF trailer. Multi-byte values are
/// big-endian on disk; this struct holds them in host order after
/// `decode`. Only the fields the reader actually needs are surfaced;
/// the trailer's per-segment / checksum payloads are decoded into raw
/// byte arrays so a caller that wants them can still inspect them.
#[derive(Debug, Clone)]
pub struct KolyTrailer {
    /// `udif_signature` — must equal [`KOLY_MAGIC`].
    pub signature: u32,
    /// `udif_version` — 4 for current images.
    pub version: u32,
    /// `header_size` — typically 512 (the trailer is its own header).
    pub header_size: u32,
    /// `flags` — implementation-defined; carry through verbatim.
    pub flags: u32,
    /// `running_data_fork_offset` — start of the data fork inside this
    /// segment. Zero for single-segment images.
    pub running_data_fork_offset: u64,
    /// `data_fork_offset` — absolute byte offset of the compressed
    /// chunk data within the file.
    pub data_fork_offset: u64,
    /// `data_fork_length` — bytes of compressed data.
    pub data_fork_length: u64,
    /// `rsrc_fork_offset` — absolute byte offset of the legacy NDIF
    /// resource fork. Usually 0 on UDIF.
    pub rsrc_fork_offset: u64,
    /// `rsrc_fork_length`.
    pub rsrc_fork_length: u64,
    /// 1-based segment index of this file in a multi-segment image.
    pub segment_number: u32,
    /// Total segment count.
    pub segment_count: u32,
    /// Stable 16-byte segment identifier shared across all segments of
    /// a multi-segment image.
    pub segment_id: [u8; 16],
    /// CRC over the data fork: `data_checksum_type` (1 = CRC32) +
    /// `data_checksum_size` + `data_checksum[]`.
    pub data_checksum_type: u32,
    pub data_checksum_size: u32,
    pub data_checksum: [u8; 128],
    /// Byte offset + length of the XML / binary-plist resource that
    /// carries the per-chunk `mish` table.
    pub xml_offset: u64,
    pub xml_length: u64,
    /// Master image checksum: same shape as the data checksum.
    pub master_checksum_type: u32,
    pub master_checksum_size: u32,
    pub master_checksum: [u8; 128],
    /// `image_variant` — implementation-defined.
    pub image_variant: u32,
    /// `sector_count` — virtual size in 512-byte sectors. Total virtual
    /// bytes are `sector_count * 512`.
    pub sector_count: u64,
}

impl KolyTrailer {
    /// Decode the 512-byte trailer from a buffer whose first 512 bytes
    /// are the koly block. Returns `Err` if the magic doesn't match or
    /// the version isn't 4 (older NDIF / future versions out of scope).
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < KOLY_SIZE as usize {
            return Err(crate::Error::InvalidImage(
                "dmg: trailer slice shorter than 512 bytes".into(),
            ));
        }
        let signature = u32::from_be_bytes(buf[0x000..0x004].try_into().unwrap());
        if signature != KOLY_MAGIC {
            return Err(crate::Error::InvalidImage(format!(
                "dmg: koly magic mismatch (got {signature:#010x})"
            )));
        }
        let version = u32::from_be_bytes(buf[0x004..0x008].try_into().unwrap());
        if version != 4 {
            return Err(crate::Error::Unsupported(format!(
                "dmg: koly version {version} not supported (only v4)"
            )));
        }
        let mut segment_id = [0u8; 16];
        segment_id.copy_from_slice(&buf[0x040..0x050]);
        let mut data_checksum = [0u8; 128];
        data_checksum.copy_from_slice(&buf[0x058..0x0D8]);
        let mut master_checksum = [0u8; 128];
        master_checksum.copy_from_slice(&buf[0x168..0x1E8]);
        Ok(Self {
            signature,
            version,
            header_size: u32::from_be_bytes(buf[0x008..0x00C].try_into().unwrap()),
            flags: u32::from_be_bytes(buf[0x00C..0x010].try_into().unwrap()),
            running_data_fork_offset: u64::from_be_bytes(buf[0x010..0x018].try_into().unwrap()),
            data_fork_offset: u64::from_be_bytes(buf[0x018..0x020].try_into().unwrap()),
            data_fork_length: u64::from_be_bytes(buf[0x020..0x028].try_into().unwrap()),
            rsrc_fork_offset: u64::from_be_bytes(buf[0x028..0x030].try_into().unwrap()),
            rsrc_fork_length: u64::from_be_bytes(buf[0x030..0x038].try_into().unwrap()),
            segment_number: u32::from_be_bytes(buf[0x038..0x03C].try_into().unwrap()),
            segment_count: u32::from_be_bytes(buf[0x03C..0x040].try_into().unwrap()),
            segment_id,
            data_checksum_type: u32::from_be_bytes(buf[0x050..0x054].try_into().unwrap()),
            data_checksum_size: u32::from_be_bytes(buf[0x054..0x058].try_into().unwrap()),
            data_checksum,
            xml_offset: u64::from_be_bytes(buf[0x0D8..0x0E0].try_into().unwrap()),
            xml_length: u64::from_be_bytes(buf[0x0E0..0x0E8].try_into().unwrap()),
            master_checksum_type: u32::from_be_bytes(buf[0x160..0x164].try_into().unwrap()),
            master_checksum_size: u32::from_be_bytes(buf[0x164..0x168].try_into().unwrap()),
            master_checksum,
            image_variant: u32::from_be_bytes(buf[0x1E8..0x1EC].try_into().unwrap()),
            sector_count: u64::from_be_bytes(buf[0x1EC..0x1F4].try_into().unwrap()),
        })
    }

    /// Serialise the trailer back into its 512-byte on-disk form — the
    /// inverse of [`KolyTrailer::decode`]. Fields are written verbatim
    /// (no validation); reserved bytes are zero.
    pub fn encode(&self) -> [u8; KOLY_SIZE as usize] {
        let mut b = [0u8; KOLY_SIZE as usize];
        b[0x000..0x004].copy_from_slice(&self.signature.to_be_bytes());
        b[0x004..0x008].copy_from_slice(&self.version.to_be_bytes());
        b[0x008..0x00C].copy_from_slice(&self.header_size.to_be_bytes());
        b[0x00C..0x010].copy_from_slice(&self.flags.to_be_bytes());
        b[0x010..0x018].copy_from_slice(&self.running_data_fork_offset.to_be_bytes());
        b[0x018..0x020].copy_from_slice(&self.data_fork_offset.to_be_bytes());
        b[0x020..0x028].copy_from_slice(&self.data_fork_length.to_be_bytes());
        b[0x028..0x030].copy_from_slice(&self.rsrc_fork_offset.to_be_bytes());
        b[0x030..0x038].copy_from_slice(&self.rsrc_fork_length.to_be_bytes());
        b[0x038..0x03C].copy_from_slice(&self.segment_number.to_be_bytes());
        b[0x03C..0x040].copy_from_slice(&self.segment_count.to_be_bytes());
        b[0x040..0x050].copy_from_slice(&self.segment_id);
        b[0x050..0x054].copy_from_slice(&self.data_checksum_type.to_be_bytes());
        b[0x054..0x058].copy_from_slice(&self.data_checksum_size.to_be_bytes());
        b[0x058..0x0D8].copy_from_slice(&self.data_checksum);
        b[0x0D8..0x0E0].copy_from_slice(&self.xml_offset.to_be_bytes());
        b[0x0E0..0x0E8].copy_from_slice(&self.xml_length.to_be_bytes());
        b[0x160..0x164].copy_from_slice(&self.master_checksum_type.to_be_bytes());
        b[0x164..0x168].copy_from_slice(&self.master_checksum_size.to_be_bytes());
        b[0x168..0x1E8].copy_from_slice(&self.master_checksum);
        b[0x1E8..0x1EC].copy_from_slice(&self.image_variant.to_be_bytes());
        b[0x1EC..0x1F4].copy_from_slice(&self.sector_count.to_be_bytes());
        b
    }
}

/// Cheap detector: probe a file's last 512 bytes for the koly trailer.
/// Returns `Ok(true)` only when the magic matches; any I/O failure or
/// size-too-small condition returns `Ok(false)` so callers can fall
/// through to other backends.
pub fn probe(path: &Path) -> Result<bool> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    if meta.len() < KOLY_SIZE {
        return Ok(false);
    }
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };
    let trailer_offset = meta.len() - KOLY_SIZE;
    f.seek(SeekFrom::Start(trailer_offset))?;
    let mut head = [0u8; 4];
    if f.read_exact(&mut head).is_err() {
        return Ok(false);
    }
    Ok(u32::from_be_bytes(head) == KOLY_MAGIC)
}

/// Upper bound on a single chunk's uncompressed sector span (`1<<24`
/// sectors = 8 GiB), checked when the mish tables are loaded. It is what a
/// zero / ignore run or a raw chunk may span — those are read in place and
/// never materialised; a chunk that has to be decoded is held to
/// [`MAX_COMPRESSED_CHUNK_SECTORS`] instead.
const MAX_CHUNK_SECTORS: u64 = 1 << 24;

/// Upper bound on the sector span of a *compressed* chunk, which is
/// decoded into memory whole: `1<<17` sectors = 64 MiB. `hdiutil` writes
/// compressed chunks of 1–2 MiB and this crate's writer 8 MiB at most
/// ([`MAX_WRITE_CHUNK_SECTORS`]), so the cap leaves an 8× margin over
/// anything known to exist while bounding what one chunk can make the
/// reader allocate (and its decoded-chunk cache retain). Below the cap the
/// buffer still only grows with what the decoder actually produces — see
/// [`codec`].
const MAX_COMPRESSED_CHUNK_SECTORS: u64 = 1 << 17;
const _: () = assert!(MAX_COMPRESSED_CHUNK_SECTORS <= MAX_CHUNK_SECTORS);

/// Read-only DMG backend.
///
/// Holds the image's open segment file(s), the decoded trailer and
/// resource plist, and all per-partition mish blocks. [`read_at`] walks
/// the virtual byte range, locates each chunk it intersects in a flat list
/// sorted by virtual-sector start, and emits zero / raw / decompressed
/// bytes. A chunk kind whose codec is compiled out reads as
/// [`crate::Error::Unsupported`].
///
/// A segmented image (`name.dmg`, `name.002.dmgpart`, …) is opened from
/// its first file; the others are found and validated (see
/// [`udif_segment_path`]).
///
/// [`read_at`]: BlockDevice::read_at
pub struct DmgBackend {
    container: container::Container,
    /// Cached virtual size in bytes (`sector_count * 512`).
    virtual_size: u64,
    /// Position of the implicit `Seek` cursor — kept so the `Seek`
    /// impl works the way callers expect from a `BlockDevice`.
    cursor: u64,
    /// All chunks from every mish block, flattened and sorted by
    /// `virtual_sector_start`. The sort is what makes a chunk lookup
    /// a binary search; on a 100 GB image with thousands of chunks
    /// the linear cost would otherwise dominate every read.
    chunks: Vec<Chunk>,
    /// Recently decoded chunks (index into `chunks`, plaintext), most
    /// recent first, so a run of small reads inside one chunk inflates it
    /// once rather than once per read — and a filesystem bouncing between
    /// a few chunks (metadata in one, file data in another) does not
    /// re-inflate each on every switch. Bounded by [`DECODED_CACHE_CHUNKS`]
    /// entries and [`DECODED_CACHE_BYTES`] of plaintext.
    decoded: Vec<(usize, Vec<u8>)>,
    /// A plaintext buffer evicted from `decoded`, kept to decode the next
    /// chunk into (at most [`SPARE_CHUNK_BYTES`]).
    spare: Vec<u8>,
    /// Compressed bytes of the chunk being decoded, reused from chunk to
    /// chunk (at most [`SPARE_CHUNK_BYTES`] kept between decodes).
    payload: Vec<u8>,
}

/// Largest buffer [`DmgBackend`] keeps around for reuse between chunk
/// decodes; real chunks are 1–2 MiB of plaintext, and less compressed.
/// Also the most a chunk decode allocates before its decoder has produced
/// anything (`codec::FIRST_PLAIN_BYTES`).
const SPARE_CHUNK_BYTES: usize = 8 << 20;

/// Most chunks [`DmgBackend`] keeps decoded.
const DECODED_CACHE_CHUNKS: usize = 8;
/// Plaintext bytes past which [`DmgBackend`] drops older decoded chunks.
/// The most recent one is always kept — reads inside it would otherwise
/// decode it again each time — so the cache holds at most this much or one
/// chunk of [`MAX_COMPRESSED_CHUNK_SECTORS`], whichever is larger.
const DECODED_CACHE_BYTES: usize = 32 << 20;

// `DmgBackend` stays `Send`, `Sync` and unwind-safe (it was all of these
// in 0.5.x, holding a plain `File`).
const _: () = {
    const fn assert_auto<
        T: Send + Sync + Unpin + std::panic::UnwindSafe + std::panic::RefUnwindSafe,
    >() {
    }
    assert_auto::<DmgBackend>();
};

impl std::fmt::Debug for DmgBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmgBackend")
            .field("trailer", self.trailer())
            .field("segments", &self.container.segs.len())
            .field("virtual_size", &self.virtual_size)
            .field("chunks", &self.chunks.len())
            .finish_non_exhaustive()
    }
}

impl DmgBackend {
    /// Open a DMG file. Validates the koly trailer, the version field
    /// (must be 4), and loads the resource-fork plist + every mish
    /// block it references. A segmented image is opened from its first
    /// file, and its other segments are found beside it and checked
    /// (same segment ID and count, consecutive numbers, contiguous data
    /// fork). Plists that carry no `blkx` array are refused.
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_container(container::Container::open(path)?)
    }

    /// Open a single-file UDIF image held in any seekable source of `len`
    /// bytes — the plaintext of an [`EncryptedDmgBackend`], an image in
    /// memory, … The source is read on demand.
    pub fn from_reader<R>(src: R, len: u64) -> Result<Self>
    where
        R: Read + Seek + Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe + 'static,
    {
        Self::from_container(container::Container::from_source(Box::new(src), len)?)
    }

    fn from_container(container: container::Container) -> Result<Self> {
        let virtual_size = container
            .info
            .sector_count
            .checked_mul(512)
            .ok_or_else(|| crate::Error::InvalidImage("dmg: sector_count overflows u64".into()))?;
        let mut chunks: Vec<Chunk> = container
            .info
            .blkx
            .iter()
            .flat_map(|b| b.chunks.iter().copied())
            .collect();

        // Zero-length chunks map nothing, and one that shares its start
        // sector with a real chunk would win the "last chunk starting at or
        // before this sector" lookup and make the real one unreachable.
        chunks.retain(|c| c.sector_count != 0);
        if chunks.is_empty() {
            return Err(crate::Error::InvalidImage(
                "dmg: mish tables map no sectors".into(),
            ));
        }
        chunks.sort_by_key(|c| c.virtual_sector_start);

        // Sanity: chunks shouldn't overlap. We don't fail loud on this,
        // but adjacent chunks should be monotonic.
        for w in chunks.windows(2) {
            let prev_end = w[0].virtual_sector_start.saturating_add(w[0].sector_count);
            if w[1].virtual_sector_start < prev_end {
                crate::fstool_log!(
                    warn,
                    "dmg: chunk overlap detected: chunk ending at sector {} > next chunk start {}",
                    prev_end,
                    w[1].virtual_sector_start
                );
            }
        }

        Ok(Self {
            container,
            virtual_size,
            cursor: 0,
            chunks,
            decoded: Vec::new(),
            spare: Vec::new(),
            payload: Vec::new(),
        })
    }

    /// Borrow the decoded trailer (of the first segment) for diagnostics.
    pub fn trailer(&self) -> &KolyTrailer {
        self.container.info.trailer()
    }

    /// Everything the image's trailers and plist say: segments, `blkx`
    /// entries, resources, checksums, code signature.
    pub fn info(&self) -> &UdifInfo {
        &self.container.info
    }

    /// Number of chunks discovered across all mish blocks. Useful
    /// for diagnostics and tests.
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Read bytes of the logical data fork (across segments).
    pub(crate) fn read_fork(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.container.read_fork(off, buf)
    }

    /// Read the raw on-disk bytes of a single chunk's compressed payload
    /// into `buf` (resized to fit, keeping its allocation). The length is
    /// bounded by the data fork: `resolve_offsets` checked every chunk's
    /// extent against it.
    fn read_compressed_payload(&mut self, chunk: &Chunk, buf: &mut Vec<u8>) -> Result<()> {
        let len = usize::try_from(chunk.compressed_length).map_err(|_| {
            crate::Error::InvalidImage("dmg: chunk compressed length overflows usize".into())
        })?;
        buf.resize(len, 0);
        self.container
            .read_fork(chunk.compressed_offset_in_fork, buf)
    }

    /// Decode a single chunk into `out`, which ends up holding exactly its
    /// plaintext (`sector_count * 512` bytes).
    ///
    /// We materialise the whole chunk because chunks are intentionally
    /// small (typically 2 MiB / 4096 sectors at most) — peeking into
    /// arbitrary byte ranges of a deflate stream isn't possible without
    /// running the inflate state machine to that point anyway.
    ///
    /// `out` keeps its allocation and the compressed bytes are staged in
    /// the backend's reused payload buffer, so decoding chunk after chunk
    /// of the same size allocates nothing. On error `out`'s contents are
    /// unspecified.
    pub(crate) fn decode_chunk_into(&mut self, chunk: &Chunk, out: &mut Vec<u8>) -> Result<()> {
        let mut payload = std::mem::take(&mut self.payload);
        let r = self.decode_chunk_with(chunk, &mut payload, out);
        // Keep the payload buffer unless an outsized chunk grew it.
        if payload.capacity() <= SPARE_CHUNK_BYTES {
            self.payload = payload;
        }
        r
    }

    fn decode_chunk_with(
        &mut self,
        chunk: &Chunk,
        payload: &mut Vec<u8>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        // `sector_count` is attacker-controlled with no magnitude bound in the
        // on-disk format. Real chunks are small (typically 4096 sectors /
        // 2 MiB at most); cap well above that so the arithmetic below is
        // sound. Compressed chunks get a much lower cap further down.
        if chunk.sector_count > MAX_CHUNK_SECTORS {
            return Err(crate::Error::InvalidImage(format!(
                "dmg: chunk sector_count {} exceeds maximum {MAX_CHUNK_SECTORS}",
                chunk.sector_count
            )));
        }
        let plain_len = (chunk.sector_count as usize)
            .checked_mul(512)
            .ok_or_else(|| {
                crate::Error::InvalidImage("dmg: chunk plain length overflows usize".into())
            })?;

        let decode: fn(&[u8], &mut Vec<u8>, usize) -> Result<()> = match chunk.kind {
            // Comment / Terminator are filtered during mish parsing.
            ChunkType::Zero | ChunkType::Ignored | ChunkType::Comment | ChunkType::Terminator => {
                out.clear();
                out.resize(plain_len, 0);
                return Ok(());
            }
            ChunkType::Raw => {
                // Check before reading, so a bogus length allocates nothing.
                if chunk.compressed_length != plain_len as u64 {
                    return Err(crate::Error::InvalidImage(format!(
                        "dmg: raw chunk has compressed_length {} but sector_count*512 = {}",
                        chunk.compressed_length, plain_len
                    )));
                }
                return self.read_compressed_payload(chunk, out);
            }
            ChunkType::Zlib => decode_zlib,
            ChunkType::Adc => codec::decode_adc_chunk_into,
            ChunkType::Bz2 => codec::decode_bzip2_into,
            ChunkType::Lzfse => codec::decode_lzfse_into,
            ChunkType::Lzma => codec::decode_lzma_into,
        };
        // A compressed chunk is decoded into memory whole, and its claimed
        // size says nothing about its payload: a few bytes of zlib can
        // claim gigabytes. Refuse spans no real image uses, before reading
        // anything.
        if chunk.sector_count > MAX_COMPRESSED_CHUNK_SECTORS {
            return Err(crate::Error::InvalidImage(format!(
                "dmg: compressed chunk sector_count {} exceeds maximum \
                 {MAX_COMPRESSED_CHUNK_SECTORS}",
                chunk.sector_count
            )));
        }
        self.read_compressed_payload(chunk, payload)?;
        // The decoder sizes `out` itself, growing it as it produces bytes
        // rather than trusting `plain_len` up front; a recycled buffer of
        // the same size is reused as is (the decoder overwrites every
        // byte: it must fill `out` exactly).
        decode(payload, out, plain_len)
    }

    /// The plaintext of chunk `idx`, from the decoded-chunk cache or
    /// freshly decoded into it.
    fn decoded_chunk(&mut self, idx: usize) -> Result<&[u8]> {
        if let Some(pos) = self.decoded.iter().position(|(i, _)| *i == idx) {
            // Move to the front: most recently used.
            self.decoded[..=pos].rotate_right(1);
        } else {
            let chunk = self.chunks[idx];
            // Decode into the buffer of a previously evicted chunk when it
            // suits the size (same-sized chunks, the usual case, then
            // reuse it as is, with no allocation or zero-fill); one far
            // larger than needed stays spare rather than being pinned by
            // a small chunk.
            let need = chunk.sector_count.saturating_mul(512);
            let mut plain = if self.spare.capacity() as u64 <= need.saturating_mul(2) {
                std::mem::take(&mut self.spare)
            } else {
                Vec::new()
            };
            if let Err(e) = self.decode_chunk_into(&chunk, &mut plain) {
                // Keep the buffer for the next decode, unless the failed
                // one grew it outsized.
                if self.spare.capacity() == 0 && plain.capacity() <= SPARE_CHUNK_BYTES {
                    self.spare = plain;
                }
                return Err(e);
            }
            debug_assert_eq!(plain.len() as u64, chunk.sector_count * 512);
            self.decoded.insert(0, (idx, plain));
            // Evict from the back past either bound, always keeping the
            // chunk just decoded. Bytes are counted by allocation, which
            // a reused buffer may hold a little more of than its chunk.
            let mut bytes = 0usize;
            let mut keep = 0usize;
            for (_, p) in &self.decoded {
                bytes += p.capacity();
                if keep > 0 && (keep >= DECODED_CACHE_CHUNKS || bytes > DECODED_CACHE_BYTES) {
                    break;
                }
                keep += 1;
            }
            // Keep the largest evicted buffer for the next decode, unless
            // it is outsized: one huge chunk must not pin its memory.
            for (_, p) in self.decoded.drain(keep..) {
                if p.capacity() <= SPARE_CHUNK_BYTES && p.capacity() > self.spare.capacity() {
                    self.spare = p;
                }
            }
        }
        Ok(&self.decoded[0].1)
    }

    /// Locate the chunk whose virtual-sector span contains `sector`.
    /// Binary-searches the sorted list. Returns `Err(OutOfBounds)`
    /// when the sector lies in an unmapped gap — which shouldn't
    /// happen on a well-formed image but is worth catching.
    fn find_chunk_idx(&self, sector: u64) -> Result<usize> {
        // `partition_point` returns the first index whose start sector
        // is **strictly greater** than `sector`; subtract one to land
        // on the candidate chunk.
        let after = self
            .chunks
            .partition_point(|c| c.virtual_sector_start <= sector);
        if after == 0 {
            return Err(crate::Error::OutOfBounds {
                offset: sector * 512,
                len: 0,
                size: self.virtual_size,
            });
        }
        let idx = after - 1;
        let c = &self.chunks[idx];
        // Saturating add: an overflowing end can only make the span larger, so
        // `sector >= end` stays correct without risking a panic on a malformed
        // chunk whose start + count wraps u64.
        let end = c.virtual_sector_start.saturating_add(c.sector_count);
        if sector >= end {
            return Err(crate::Error::OutOfBounds {
                offset: sector * 512,
                len: 0,
                size: self.virtual_size,
            });
        }
        Ok(idx)
    }
}

/// Inflate `src` as a zlib (RFC 1950) stream into `out`, which ends up
/// holding exactly `plain_len` bytes. Decoded by compcol's zlib behind
/// the `gzip` feature flag — the same flag that gates SquashFS gzip /
/// zlib reads, so any build that can open a SquashFS can also open a zlib
/// DMG.
#[cfg(feature = "gzip")]
fn decode_zlib(src: &[u8], out: &mut Vec<u8>, plain_len: usize) -> Result<()> {
    // `plain_len` is the cap: a stream expanding past it is an error,
    // never a larger allocation; `out` grows only as the stream does.
    codec::decode_chunk_into::<compcol::zlib::Zlib>(src, out, plain_len, "zlib", true)
}

#[cfg(not(feature = "gzip"))]
fn decode_zlib(_src: &[u8], _out: &mut Vec<u8>, _plain_len: usize) -> Result<()> {
    Err(crate::Error::Unsupported(
        "dmg: zlib chunks require the `gzip` Cargo feature (the same one that gates SquashFS gzip)"
            .into(),
    ))
}

impl BlockDevice for DmgBackend {
    fn block_size(&self) -> u32 {
        512
    }

    fn total_size(&self) -> u64 {
        self.virtual_size
    }

    fn sync(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        // Bounds check, matching the trait contract.
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.virtual_size,
            })?;
        if end > self.virtual_size {
            return Err(crate::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.virtual_size,
            });
        }
        if buf.is_empty() {
            return Ok(());
        }

        // Walk one chunk at a time, filling whatever portion of `buf`
        // intersects the chunk's virtual-sector span.
        let mut filled = 0usize;
        let mut cursor = offset;
        while filled < buf.len() {
            let sector = cursor / 512;
            let idx = self.find_chunk_idx(sector)?;
            let chunk = self.chunks[idx];

            // Chunk geometry comes from the (untrusted) mish table; compute
            // its virtual byte span with checked arithmetic so a malformed
            // chunk can't overflow into a bogus in-bounds slice.
            let chunk_byte_start =
                chunk
                    .virtual_sector_start
                    .checked_mul(512)
                    .ok_or(crate::Error::OutOfBounds {
                        offset: chunk.virtual_sector_start,
                        len: 512,
                        size: self.virtual_size,
                    })?;
            let chunk_byte_end = chunk
                .sector_count
                .checked_mul(512)
                .and_then(|span| chunk_byte_start.checked_add(span))
                .ok_or(crate::Error::OutOfBounds {
                    offset: chunk_byte_start,
                    len: chunk.sector_count,
                    size: self.virtual_size,
                })?;

            let local_start = (cursor - chunk_byte_start) as usize;
            let available = (chunk_byte_end - cursor) as usize;
            let want = (buf.len() - filled).min(available);
            let out = &mut buf[filled..filled + want];
            match chunk.kind {
                // Nothing to decode: these read as zeros, and materialising
                // a chunk-sized buffer of them would be pure waste.
                ChunkType::Zero
                | ChunkType::Ignored
                | ChunkType::Comment
                | ChunkType::Terminator => out.fill(0),
                // Stored bytes: read just the slice wanted, in place.
                // Decoding would read (and allocate) the whole chunk.
                ChunkType::Raw => {
                    if chunk.compressed_length != chunk.sector_count.saturating_mul(512) {
                        return Err(crate::Error::InvalidImage(format!(
                            "dmg: raw chunk has compressed_length {} but sector_count*512 = {}",
                            chunk.compressed_length,
                            chunk.sector_count.saturating_mul(512)
                        )));
                    }
                    let at = chunk
                        .compressed_offset_in_fork
                        .checked_add(local_start as u64)
                        .ok_or_else(|| {
                            crate::Error::InvalidImage("dmg: raw chunk offset overflows".into())
                        })?;
                    self.container.read_fork(at, out)?;
                }
                _ => {
                    // Decode the chunk once and keep it: we may take a
                    // partial slice on either end, and the next read is
                    // likely to land in the same chunk.
                    let plain = self.decoded_chunk(idx)?;
                    out.copy_from_slice(&plain[local_start..local_start + want]);
                }
            }

            filled += want;
            cursor += want as u64;
        }
        Ok(())
    }

    fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<()> {
        Err(crate::Error::Unsupported(
            "dmg: read-only container; writes are out of scope".into(),
        ))
    }
}

impl Read for DmgBackend {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cursor >= self.virtual_size {
            return Ok(0);
        }
        let remaining = self.virtual_size - self.cursor;
        let take = (buf.len() as u64).min(remaining) as usize;
        if take == 0 {
            return Ok(0);
        }
        self.read_at(self.cursor, &mut buf[..take])
            .map_err(io::Error::other)?;
        self.cursor += take as u64;
        Ok(take)
    }
}

impl Write for DmgBackend {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("dmg: read-only container"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for DmgBackend {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let total = self.virtual_size;
        let new = match pos {
            SeekFrom::Start(o) => o,
            SeekFrom::Current(d) => (self.cursor as i64).saturating_add(d).max(0) as u64,
            SeekFrom::End(d) => (total as i64).saturating_add(d).max(0) as u64,
        };
        self.cursor = new;
        Ok(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::dmg::mish::{Chunk, ChunkType, encode_mish_for_tests};

    /// Build a minimal koly trailer with the given fields. Big-endian
    /// fields; everything not explicitly set stays zero.
    fn fake_trailer(
        sector_count: u64,
        version: u32,
        data_fork_offset: u64,
        data_fork_length: u64,
        xml_offset: u64,
        xml_length: u64,
    ) -> Vec<u8> {
        let mut v = vec![0u8; KOLY_SIZE as usize];
        v[0x000..0x004].copy_from_slice(&KOLY_MAGIC.to_be_bytes());
        v[0x004..0x008].copy_from_slice(&version.to_be_bytes());
        v[0x008..0x00C].copy_from_slice(&512u32.to_be_bytes());
        v[0x018..0x020].copy_from_slice(&data_fork_offset.to_be_bytes());
        v[0x020..0x028].copy_from_slice(&data_fork_length.to_be_bytes());
        v[0x0D8..0x0E0].copy_from_slice(&xml_offset.to_be_bytes());
        v[0x0E0..0x0E8].copy_from_slice(&xml_length.to_be_bytes());
        v[0x1EC..0x1F4].copy_from_slice(&sector_count.to_be_bytes());
        v
    }

    /// Encode `bytes` as standard-alphabet base64 with `=` padding.
    /// Used only inside this test module to wrap a mish block before
    /// embedding it in the XML plist.
    fn b64_encode(bytes: &[u8]) -> String {
        const ALPHA: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let (a, b, c, len) = match chunk.len() {
                3 => (chunk[0], chunk[1], chunk[2], 3),
                2 => (chunk[0], chunk[1], 0, 2),
                1 => (chunk[0], 0, 0, 1),
                _ => unreachable!(),
            };
            let v = ((a as u32) << 16) | ((b as u32) << 8) | (c as u32);
            out.push(ALPHA[((v >> 18) & 0x3F) as usize] as char);
            out.push(ALPHA[((v >> 12) & 0x3F) as usize] as char);
            if len >= 2 {
                out.push(ALPHA[((v >> 6) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
            if len == 3 {
                out.push(ALPHA[(v & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    /// Build a complete, openable DMG file in `dir` with a single
    /// mish block holding the given chunks + payload. Returns the
    /// path to the synthesised image.
    fn build_test_dmg(
        dir: &std::path::Path,
        sector_count: u64,
        chunks: &[Chunk],
        data_payload: &[u8],
    ) -> std::path::PathBuf {
        build_test_dmg_with_fork_length(dir, sector_count, chunks, data_payload, None)
    }

    /// [`build_test_dmg`] with the trailer's `data_fork_length` overridden
    /// (it is the payload length by default), for hostile-header tests.
    fn build_test_dmg_with_fork_length(
        dir: &std::path::Path,
        sector_count: u64,
        chunks: &[Chunk],
        data_payload: &[u8],
        data_fork_length: Option<u64>,
    ) -> std::path::PathBuf {
        // Layout: [data fork][XML plist][koly trailer].
        let data_offset = 0u64;
        let xml_offset = data_payload.len() as u64;

        let mish_buf = encode_mish_for_tests(0, sector_count, 0, chunks);
        let b64 = b64_encode(&mish_buf);
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>resource-fork</key>
  <dict>
    <key>blkx</key>
    <array>
      <dict>
        <key>Data</key>
        <data>{b64}</data>
      </dict>
    </array>
  </dict>
</dict>
</plist>"#
        );
        let xml_bytes = xml.into_bytes();
        let xml_length = xml_bytes.len() as u64;

        let trailer = fake_trailer(
            sector_count,
            4,
            data_offset,
            data_fork_length.unwrap_or(data_payload.len() as u64),
            xml_offset,
            xml_length,
        );

        let p = dir.join("img.dmg");
        let mut buf = Vec::new();
        buf.extend_from_slice(data_payload);
        buf.extend_from_slice(&xml_bytes);
        buf.extend_from_slice(&trailer);
        std::fs::write(&p, &buf).unwrap();
        p
    }

    #[test]
    fn trailer_encode_is_decode_inverse() {
        let mut buf = vec![0u8; KOLY_SIZE as usize];
        // Fill every field (and the reserved gaps stay zero).
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(1);
        }
        buf[0..4].copy_from_slice(&KOLY_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&4u32.to_be_bytes());
        buf[0x0E8..0x160].fill(0);
        buf[0x1F4..].fill(0);
        let t = KolyTrailer::decode(&buf).unwrap();
        assert_eq!(t.encode().as_slice(), buf.as_slice());
    }

    #[test]
    fn decode_recognises_valid_trailer() {
        let buf = fake_trailer(2048, 4, 0, 0, 0, 0);
        let t = KolyTrailer::decode(&buf).unwrap();
        assert_eq!(t.signature, KOLY_MAGIC);
        assert_eq!(t.version, 4);
        assert_eq!(t.header_size, 512);
        assert_eq!(t.sector_count, 2048);
    }

    #[test]
    fn decode_rejects_wrong_magic() {
        let mut buf = fake_trailer(0, 4, 0, 0, 0, 0);
        buf[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        let err = KolyTrailer::decode(&buf).unwrap_err();
        match err {
            crate::Error::InvalidImage(_) => {}
            _ => panic!("expected InvalidImage, got {err:?}"),
        }
    }

    #[test]
    fn decode_rejects_unknown_version() {
        let buf = fake_trailer(0, 3, 0, 0, 0, 0);
        let err = KolyTrailer::decode(&buf).unwrap_err();
        match err {
            crate::Error::Unsupported(_) => {}
            _ => panic!("expected Unsupported, got {err:?}"),
        }
    }

    #[test]
    fn probe_matches_trailing_koly() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("img.dmg");
        let mut content = vec![0u8; 8192];
        content.extend_from_slice(&fake_trailer(16, 4, 0, 0, 0, 0));
        std::fs::write(&p, &content).unwrap();
        assert!(probe(&p).unwrap());
    }

    #[test]
    fn probe_misses_when_no_trailer() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("not.dmg");
        std::fs::write(&p, vec![0u8; 8192]).unwrap();
        assert!(!probe(&p).unwrap());
    }

    #[test]
    fn open_rejects_a_segment_set_with_missing_parts() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("img.dmg");
        let mut t = fake_trailer(0, 4, 0, 0, 0, 0);
        // segment_number at 0x038, segment_count at 0x03C
        t[0x038..0x03C].copy_from_slice(&1u32.to_be_bytes());
        t[0x03C..0x040].copy_from_slice(&3u32.to_be_bytes());
        let mut content = vec![0u8; 8192];
        content.extend_from_slice(&t);
        std::fs::write(&p, &content).unwrap();
        let err = DmgBackend::open(&p).unwrap_err();
        match err {
            crate::Error::InvalidImage(m) => assert!(m.contains("img.002.dmgpart"), "{m}"),
            _ => panic!("expected InvalidImage, got {err:?}"),
        }
        // A later segment opened on its own points at the first.
        let q = dir.path().join("img.002.dmgpart");
        t[0x038..0x03C].copy_from_slice(&2u32.to_be_bytes());
        let mut content = vec![0u8; 8192];
        content.extend_from_slice(&t);
        std::fs::write(&q, &content).unwrap();
        assert!(matches!(
            DmgBackend::open(&q),
            Err(crate::Error::InvalidArgument(_))
        ));
    }

    /// End-to-end: build a one-chunk raw DMG, open it, read the bytes
    /// back. Pins the data fork + XML plist + koly layout integration.
    #[test]
    fn round_trip_raw_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let mut payload = vec![0u8; 512];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        let chunks = vec![Chunk {
            kind: ChunkType::Raw,
            virtual_sector_start: 0,
            sector_count: 1,
            compressed_offset_in_fork: 0,
            compressed_length: 512,
        }];
        let p = build_test_dmg(dir.path(), 1, &chunks, &payload);

        let mut dmg = DmgBackend::open(&p).unwrap();
        assert_eq!(dmg.total_size(), 512);
        assert_eq!(dmg.chunk_count(), 1);

        let mut out = vec![0u8; 512];
        dmg.read_at(0, &mut out).unwrap();
        assert_eq!(out, payload);

        // Partial read in the middle.
        let mut out2 = vec![0u8; 16];
        dmg.read_at(100, &mut out2).unwrap();
        assert_eq!(out2, &payload[100..116]);
    }

    /// A zero-length chunk that shares its start sector with a real one
    /// (some writers emit such stubs at partition boundaries) used to win
    /// the lookup for that sector and make the real chunk's sectors
    /// unreadable when it sorted after it.
    #[test]
    fn zero_length_chunk_does_not_shadow_a_real_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut payload = vec![0u8; 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let chunks = vec![
            Chunk {
                kind: ChunkType::Raw,
                virtual_sector_start: 0,
                sector_count: 1,
                compressed_offset_in_fork: 0,
                compressed_length: 512,
            },
            Chunk {
                kind: ChunkType::Raw,
                virtual_sector_start: 1,
                sector_count: 1,
                compressed_offset_in_fork: 512,
                compressed_length: 512,
            },
            // The stub: same start as the second chunk, listed after it so a
            // stable sort keeps it later.
            Chunk {
                kind: ChunkType::Zero,
                virtual_sector_start: 1,
                sector_count: 0,
                compressed_offset_in_fork: 0,
                compressed_length: 0,
            },
        ];
        let p = build_test_dmg(dir.path(), 2, &chunks, &payload);
        let mut dmg = DmgBackend::open(&p).unwrap();
        assert_eq!(dmg.chunk_count(), 2, "the stub is dropped");
        let mut out = vec![0u8; 1024];
        dmg.read_at(0, &mut out).unwrap();
        assert_eq!(out, payload);
        let mut second = vec![0u8; 512];
        dmg.read_at(512, &mut second).unwrap();
        assert_eq!(second, &payload[512..]);
    }

    /// A trailer declaring a data fork longer than the file lets every
    /// per-chunk extent check pass; the first read would then allocate a
    /// buffer of the chunk's (hostile) compressed length. Refuse at open.
    #[test]
    fn open_rejects_a_data_fork_longer_than_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Zlib,
            virtual_sector_start: 0,
            sector_count: 1,
            compressed_offset_in_fork: 0,
            compressed_length: 1 << 39,
        }];
        let p = build_test_dmg_with_fork_length(dir.path(), 1, &chunks, &[], Some(1 << 40));
        let err = DmgBackend::open(&p).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err}");
    }

    /// Zero-fill chunks must produce zero bytes without referencing
    /// the data fork at all.
    #[test]
    fn round_trip_zero_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Zero,
            virtual_sector_start: 0,
            sector_count: 4,
            compressed_offset_in_fork: 0,
            compressed_length: 0,
        }];
        let p = build_test_dmg(dir.path(), 4, &chunks, &[]);

        let mut dmg = DmgBackend::open(&p).unwrap();
        assert_eq!(dmg.total_size(), 4 * 512);
        let mut out = vec![0xAAu8; 1024];
        dmg.read_at(256, &mut out).unwrap();
        assert!(out.iter().all(|&b| b == 0));
    }

    /// Zlib chunk: deflate a known payload, embed it, read it back.
    /// Cross-checks the chunk router + the zlib wiring.
    #[cfg(feature = "gzip")]
    #[test]
    fn round_trip_zlib_chunk() {
        let dir = tempfile::tempdir().unwrap();
        // 1024 bytes of varied data so deflate produces a meaningful
        // payload, not just a stored block.
        let mut plain = vec![0u8; 1024];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xFF) as u8;
        }
        let compressed =
            crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Zlib,
            virtual_sector_start: 0,
            sector_count: 2,
            compressed_offset_in_fork: 0,
            compressed_length: compressed.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), 2, &chunks, &compressed);

        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = vec![0u8; 1024];
        dmg.read_at(0, &mut out).unwrap();
        assert_eq!(out, plain);

        // Cross-chunk-boundary read isn't exercised here (only one
        // chunk), but partial-range reads inside the chunk are.
        let mut out2 = vec![0u8; 200];
        dmg.read_at(700, &mut out2).unwrap();
        assert_eq!(out2, &plain[700..900]);
    }

    /// bzip2 chunk end-to-end: pre-generated `bzip2 -z` of a 512-byte
    /// pattern, embedded as a single bz2 chunk, read back through
    /// `read_at`. Pins the codec dispatch + the bzip2-rs reader.
    #[cfg(feature = "dmg-bzip2")]
    #[test]
    fn round_trip_bzip2_chunk() {
        let dir = tempfile::tempdir().unwrap();
        // A 512-byte plaintext we can name (`AB.AB.AB...`). bzip2 of
        // this is generated below at test time by piping into the
        // bzip2-rs companion encoder. Since bzip2-rs is decode-only,
        // we use a pre-baked compressed vector instead.
        // Vector below was generated by `bzip2 -z` on a 512-byte
        // buffer of bytes (i*7+3) & 0xFF, then captured as inline
        // hex. Pure-decode test — no encoder dep required.
        let mut plain = vec![0u8; 512];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xFF) as u8;
        }
        // Generated with bzip2(1) on the same `plain` buffer.
        let compressed: &[u8] = include_bytes!("testdata/pattern_512_i7p3.bz2");

        let chunks = vec![Chunk {
            kind: ChunkType::Bz2,
            virtual_sector_start: 0,
            sector_count: 1,
            compressed_offset_in_fork: 0,
            compressed_length: compressed.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), 1, &chunks, compressed);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = vec![0u8; 512];
        dmg.read_at(0, &mut out).unwrap();
        assert_eq!(out, plain);
    }

    /// LZMA chunk end-to-end: compress on the fly via compcol, embed
    /// the raw-LZMA1 frame as a single chunk, decode through `read_at`.
    #[cfg(feature = "lzma")]
    #[test]
    fn round_trip_lzma_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let mut plain = vec![0u8; 1024];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = ((i ^ (i >> 3)) & 0xFF) as u8;
        }
        let compressed =
            crate::compression::compress(crate::compression::Algo::Lzma, &plain).unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Lzma,
            virtual_sector_start: 0,
            sector_count: 2,
            compressed_offset_in_fork: 0,
            compressed_length: compressed.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), 2, &chunks, &compressed);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = vec![0u8; 1024];
        dmg.read_at(0, &mut out).unwrap();
        assert_eq!(out, plain);
    }

    /// LZFSE chunk end-to-end: compress with the `lzfse_rust` dev-dep (an
    /// independent encoder), embed, and read
    /// back through the production `compcol` LZFSE decoder.
    #[cfg(feature = "dmg-lzfse")]
    #[test]
    fn round_trip_lzfse_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let mut plain = vec![0u8; 4096];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = ((i * 13 + 5) & 0xFF) as u8;
        }
        let mut compressed = Vec::new();
        lzfse_rust::encode_bytes(&plain, &mut compressed).unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Lzfse,
            virtual_sector_start: 0,
            sector_count: 8,
            compressed_offset_in_fork: 0,
            compressed_length: compressed.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), 8, &chunks, &compressed);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = vec![0u8; 4096];
        dmg.read_at(0, &mut out).unwrap();
        assert_eq!(out, plain);
    }

    /// ADC chunk end-to-end: build a tiny ADC stream by hand using
    /// known opcode forms and feed it through the full pipeline.
    /// Plaintext is 512 bytes of `0xAA` — an overlap-run that ADC
    /// encodes as `[literal 0xAA] [short-ref dist=1 len=...]`.
    #[test]
    fn round_trip_adc_chunk() {
        let dir = tempfile::tempdir().unwrap();
        // 512 bytes of 0xAA = one literal byte + many short-ref runs
        // of length 18 each (the max a short-ref encodes).
        // Build the stream as: literal(0xAA) followed by N short-refs
        // of dist=1, length=18, then a final short-ref for the
        // remainder.
        let mut stream: Vec<u8> = Vec::new();
        // Literal: opcode 0x80 (bit 7 set, length 1), data byte 0xAA.
        stream.push(0x80);
        stream.push(0xAA);
        let mut emitted: usize = 1;
        while emitted < 512 {
            let want = (512 - emitted).min(18);
            // short-ref (bits 7 and 6 clear):
            //   op = ((want-3) << 2) | hi_of_dist0
            //      = (want-3) << 2      (dist 1 ⇒ dist-1 = 0)
            // trailing byte = lo_of_dist0 = 0
            let op = ((want - 3) as u8) << 2;
            stream.push(op);
            stream.push(0x00);
            emitted += want;
        }

        let chunks = vec![Chunk {
            kind: ChunkType::Adc,
            virtual_sector_start: 0,
            sector_count: 1,
            compressed_offset_in_fork: 0,
            compressed_length: stream.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), 1, &chunks, &stream);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = vec![0u8; 512];
        dmg.read_at(0, &mut out).unwrap();
        assert!(out.iter().all(|&b| b == 0xAA));
    }

    /// Mixed-chunk image: zero-fill followed by raw followed by zlib.
    /// Exercises the binary-search router on more than one chunk and
    /// confirms the boundary arithmetic for cross-chunk reads.
    #[cfg(feature = "gzip")]
    #[test]
    fn round_trip_mixed_chunks() {
        let dir = tempfile::tempdir().unwrap();

        // Data layout, in sectors:
        //  0..2  zero fill
        //  2..4  raw       (1024 bytes of pattern A)
        //  4..6  zlib      (1024 bytes of pattern B)
        let mut raw_payload = vec![0u8; 1024];
        for (i, b) in raw_payload.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        let mut zlib_plain = vec![0u8; 1024];
        for (i, b) in zlib_plain.iter_mut().enumerate() {
            *b = ((255 - (i & 0xFF)) & 0xFF) as u8;
        }
        let zlib_payload =
            crate::compression::compress(crate::compression::Algo::Zlib, &zlib_plain).unwrap();

        // Data fork = raw_payload || zlib_payload.
        let mut fork = Vec::new();
        let raw_off = fork.len() as u64;
        fork.extend_from_slice(&raw_payload);
        let zlib_off = fork.len() as u64;
        fork.extend_from_slice(&zlib_payload);

        let chunks = vec![
            Chunk {
                kind: ChunkType::Zero,
                virtual_sector_start: 0,
                sector_count: 2,
                compressed_offset_in_fork: 0,
                compressed_length: 0,
            },
            Chunk {
                kind: ChunkType::Raw,
                virtual_sector_start: 2,
                sector_count: 2,
                compressed_offset_in_fork: raw_off,
                compressed_length: 1024,
            },
            Chunk {
                kind: ChunkType::Zlib,
                virtual_sector_start: 4,
                sector_count: 2,
                compressed_offset_in_fork: zlib_off,
                compressed_length: zlib_payload.len() as u64,
            },
        ];
        let p = build_test_dmg(dir.path(), 6, &chunks, &fork);

        let mut dmg = DmgBackend::open(&p).unwrap();
        assert_eq!(dmg.chunk_count(), 3);
        assert_eq!(dmg.total_size(), 6 * 512);

        // Read the whole virtual disk in one shot — exercises the
        // cross-chunk walk in `read_at`.
        let mut out = vec![0xAAu8; 6 * 512];
        dmg.read_at(0, &mut out).unwrap();
        assert!(out[..1024].iter().all(|&b| b == 0), "zero region");
        assert_eq!(&out[1024..2048], raw_payload.as_slice(), "raw region");
        assert_eq!(&out[2048..3072], zlib_plain.as_slice(), "zlib region");

        // Read straddling the raw → zlib boundary.
        let mut out2 = vec![0u8; 32];
        dmg.read_at(2048 - 16, &mut out2).unwrap();
        assert_eq!(&out2[..16], &raw_payload[1008..1024]);
        assert_eq!(&out2[16..], &zlib_plain[..16]);
    }

    /// A seekable in-memory source that counts the bytes read from it.
    struct CountingSrc {
        inner: std::io::Cursor<Vec<u8>>,
        read: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl Read for CountingSrc {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            Ok(n)
        }
    }

    impl Seek for CountingSrc {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    /// Open the image at `p` from memory through a [`CountingSrc`].
    fn open_counting(
        p: &std::path::Path,
    ) -> (DmgBackend, std::sync::Arc<std::sync::atomic::AtomicU64>) {
        let bytes = std::fs::read(p).unwrap();
        let len = bytes.len() as u64;
        let read = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let src = CountingSrc {
            inner: std::io::Cursor::new(bytes),
            read: read.clone(),
        };
        (DmgBackend::from_reader(src, len).unwrap(), read)
    }

    /// A small read inside a big raw chunk reads only those bytes, not
    /// the whole chunk.
    #[test]
    fn raw_chunk_reads_only_the_requested_bytes() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..(2u32 << 20)).map(|i| (i % 249) as u8).collect();
        let chunks = vec![Chunk {
            kind: ChunkType::Raw,
            virtual_sector_start: 0,
            sector_count: 4096,
            compressed_offset_in_fork: 0,
            compressed_length: 2 << 20,
        }];
        let p = build_test_dmg(dir.path(), 4096, &chunks, &payload);
        let (mut dmg, read) = open_counting(&p);
        read.store(0, Ordering::Relaxed);
        let mut out = [0u8; 4096];
        for off in [1u64 << 20, 12_345, (2 << 20) - 4096] {
            dmg.read_at(off, &mut out).unwrap();
            assert_eq!(out, payload[off as usize..off as usize + 4096]);
        }
        assert_eq!(read.load(Ordering::Relaxed), 3 * 4096);
    }

    /// Alternating reads between two compressed chunks inflate each once.
    #[cfg(feature = "gzip")]
    #[test]
    fn alternating_compressed_chunks_decode_once_each() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let a: Vec<u8> = (0..4096u32).map(|i| (i % 7) as u8).collect();
        let b: Vec<u8> = (0..4096u32).map(|i| (i % 11) as u8).collect();
        let za = crate::compression::compress(crate::compression::Algo::Zlib, &a).unwrap();
        let zb = crate::compression::compress(crate::compression::Algo::Zlib, &b).unwrap();
        let mut fork = za.clone();
        fork.extend_from_slice(&zb);
        let chunks = vec![
            Chunk {
                kind: ChunkType::Zlib,
                virtual_sector_start: 0,
                sector_count: 8,
                compressed_offset_in_fork: 0,
                compressed_length: za.len() as u64,
            },
            Chunk {
                kind: ChunkType::Zlib,
                virtual_sector_start: 8,
                sector_count: 8,
                compressed_offset_in_fork: za.len() as u64,
                compressed_length: zb.len() as u64,
            },
        ];
        let p = build_test_dmg(dir.path(), 16, &chunks, &fork);
        let (mut dmg, read) = open_counting(&p);
        read.store(0, Ordering::Relaxed);
        let mut out = [0u8; 16];
        for round in 0..10u64 {
            let o = round * 100;
            dmg.read_at(o, &mut out).unwrap();
            assert_eq!(out, a[o as usize..o as usize + 16]);
            dmg.read_at(4096 + o, &mut out).unwrap();
            assert_eq!(out, b[o as usize..o as usize + 16]);
        }
        assert_eq!(read.load(Ordering::Relaxed), (za.len() + zb.len()) as u64);
    }

    /// Reading through more compressed chunks than the decoded cache
    /// holds returns every chunk's bytes, and once the cache is full a
    /// new chunk is decoded into the buffer of the one just evicted
    /// rather than a fresh allocation.
    #[cfg(feature = "gzip")]
    #[test]
    fn evicted_chunk_buffers_are_reused() {
        let dir = tempfile::tempdir().unwrap();
        let n = DECODED_CACHE_CHUNKS + 4;
        let plains: Vec<Vec<u8>> = (0..n)
            .map(|c| (0..1024u32).map(|i| (i % (7 + c as u32)) as u8).collect())
            .collect();
        let mut fork = Vec::new();
        let mut chunks = Vec::new();
        for (c, p) in plains.iter().enumerate() {
            let z = crate::compression::compress(crate::compression::Algo::Zlib, p).unwrap();
            chunks.push(Chunk {
                kind: ChunkType::Zlib,
                virtual_sector_start: 2 * c as u64,
                sector_count: 2,
                compressed_offset_in_fork: fork.len() as u64,
                compressed_length: z.len() as u64,
            });
            fork.extend_from_slice(&z);
        }
        let p = build_test_dmg(dir.path(), 2 * n as u64, &chunks, &fork);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = vec![0u8; 1024];
        let mut first_ptr = None;
        for (c, plain) in plains.iter().enumerate() {
            dmg.read_at(c as u64 * 1024, &mut out).unwrap();
            assert!(out == *plain, "chunk {c}");
            let ptr = dmg.decoded[0].1.as_ptr();
            match c {
                0 => first_ptr = Some(ptr),
                // Chunk DECODED_CACHE_CHUNKS evicted chunk 0; the next
                // decode takes over its buffer.
                c if c == DECODED_CACHE_CHUNKS + 1 => {
                    assert_eq!(Some(ptr), first_ptr, "evicted buffer not reused");
                }
                _ => {}
            }
        }
        // The whole image still reads back in one go.
        let mut all = vec![0u8; 1024 * n];
        dmg.read_at(0, &mut all).unwrap();
        assert!(all == plains.concat());
    }

    /// A zlib chunk that inflates past its `sector_count * 512` is
    /// refused (the plain length caps the decode), and so is one that
    /// comes up short.
    #[cfg(feature = "gzip")]
    #[test]
    fn zlib_chunk_of_the_wrong_size_is_rejected() {
        let plain: Vec<u8> = (0..1024u32).map(|i| (i % 13) as u8).collect();
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
        for sectors in [1u64, 3] {
            let dir = tempfile::tempdir().unwrap();
            let chunks = vec![Chunk {
                kind: ChunkType::Zlib,
                virtual_sector_start: 0,
                sector_count: sectors,
                compressed_offset_in_fork: 0,
                compressed_length: z.len() as u64,
            }];
            let p = build_test_dmg(dir.path(), sectors, &chunks, &z);
            let mut dmg = DmgBackend::open(&p).unwrap();
            let mut out = vec![0u8; 512];
            let err = dmg.read_at(0, &mut out).unwrap_err();
            assert!(matches!(err, crate::Error::InvalidImage(_)), "{err}");
        }
    }

    /// Issue #113: a compressed chunk claiming far more plaintext than its
    /// payload holds fails without the claimed size being allocated — the
    /// buffer grows with what the decoder produces, and nothing outsized
    /// is kept for reuse afterwards.
    #[cfg(feature = "gzip")]
    #[test]
    fn short_payload_does_not_allocate_the_claimed_chunk_size() {
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &[0u8; 512]).unwrap();
        // ~49 MiB claimed (under every cap), 512 bytes delivered.
        let sectors = 100_000u64;
        let dir = tempfile::tempdir().unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Zlib,
            virtual_sector_start: 0,
            sector_count: sectors,
            compressed_offset_in_fork: 0,
            compressed_length: z.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), sectors, &chunks, &z);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = [0u8; 512];
        let err = dmg.read_at(0, &mut out).unwrap_err();
        assert!(matches!(err, crate::Error::InvalidImage(_)), "{err}");
        assert!(dmg.decoded.is_empty());
        assert!(
            dmg.spare.capacity() <= SPARE_CHUNK_BYTES,
            "decode buffer grew to {} bytes for a 512-byte payload",
            dmg.spare.capacity()
        );
    }

    /// Issue #113's image: one zlib chunk of a few bytes claiming 2^24
    /// sectors (8 GiB). Reading it is refused by the compressed-chunk cap
    /// before any payload is read or buffer sized; the same span as a zero
    /// run, which is never materialised, still reads.
    #[cfg(feature = "gzip")]
    #[test]
    fn compressed_chunk_claiming_gigabytes_is_refused() {
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &[0u8; 512]).unwrap();
        for (kind, sectors) in [
            (ChunkType::Zlib, MAX_CHUNK_SECTORS),
            (ChunkType::Zlib, MAX_COMPRESSED_CHUNK_SECTORS + 1),
            (ChunkType::Adc, MAX_CHUNK_SECTORS),
            (ChunkType::Bz2, MAX_CHUNK_SECTORS),
            (ChunkType::Lzfse, MAX_CHUNK_SECTORS),
            (ChunkType::Lzma, MAX_CHUNK_SECTORS),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let chunks = vec![Chunk {
                kind,
                virtual_sector_start: 0,
                sector_count: sectors,
                compressed_offset_in_fork: 0,
                compressed_length: z.len() as u64,
            }];
            let p = build_test_dmg(dir.path(), sectors, &chunks, &z);
            let (mut dmg, read) = open_counting(&p);
            read.store(0, std::sync::atomic::Ordering::Relaxed);
            let mut out = [0u8; 512];
            let err = dmg.read_at(0, &mut out).unwrap_err();
            assert!(
                matches!(&err, crate::Error::InvalidImage(m) if m.contains("exceeds maximum")),
                "{kind:?}: {err}"
            );
            assert_eq!(read.load(std::sync::atomic::Ordering::Relaxed), 0);
            assert_eq!(dmg.spare.capacity() + dmg.payload.capacity(), 0);
            assert!(dmg.decoded.is_empty());
        }

        let dir = tempfile::tempdir().unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Zero,
            virtual_sector_start: 0,
            sector_count: MAX_CHUNK_SECTORS,
            compressed_offset_in_fork: 0,
            compressed_length: 0,
        }];
        let p = build_test_dmg(dir.path(), MAX_CHUNK_SECTORS, &chunks, &[]);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = [0xAAu8; 512];
        dmg.read_at((MAX_CHUNK_SECTORS - 1) * 512, &mut out)
            .unwrap();
        assert_eq!(out, [0u8; 512]);
    }

    /// A compressed chunk at the cap is still decoded (here: found short,
    /// not refused for its size), and the writer's largest chunk reads
    /// back whole.
    #[cfg(feature = "gzip")]
    #[test]
    fn compressed_chunks_up_to_the_cap_decode() {
        let dir = tempfile::tempdir().unwrap();
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &[0u8; 512]).unwrap();
        let sectors = MAX_COMPRESSED_CHUNK_SECTORS;
        let chunks = vec![Chunk {
            kind: ChunkType::Zlib,
            virtual_sector_start: 0,
            sector_count: sectors,
            compressed_offset_in_fork: 0,
            compressed_length: z.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), sectors, &chunks, &z);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut out = [0u8; 512];
        let err = dmg.read_at(0, &mut out).unwrap_err();
        assert!(
            matches!(&err, crate::Error::InvalidImage(m) if m.contains("inflated to 512 bytes")),
            "{err}"
        );

        // 16 384 sectors (8 MiB): the most `UdifWriter` puts in a chunk.
        let sectors = 16_384u64;
        let plain: Vec<u8> = (0..sectors as usize * 512)
            .map(|i| (i / 1000) as u8)
            .collect();
        let z = crate::compression::compress(crate::compression::Algo::Zlib, &plain).unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Zlib,
            virtual_sector_start: 0,
            sector_count: sectors,
            compressed_offset_in_fork: 0,
            compressed_length: z.len() as u64,
        }];
        let p = build_test_dmg(dir.path(), sectors, &chunks, &z);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut all = vec![0u8; plain.len()];
        dmg.read_at(0, &mut all).unwrap();
        assert!(all == plain);
        assert_eq!(dmg.decoded[0].1.capacity(), plain.len());
    }

    /// Out-of-bounds reads must return `OutOfBounds` rather than
    /// silently returning zero or panicking.
    #[test]
    fn read_at_rejects_out_of_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let chunks = vec![Chunk {
            kind: ChunkType::Zero,
            virtual_sector_start: 0,
            sector_count: 1,
            compressed_offset_in_fork: 0,
            compressed_length: 0,
        }];
        let p = build_test_dmg(dir.path(), 1, &chunks, &[]);
        let mut dmg = DmgBackend::open(&p).unwrap();
        let mut buf = [0u8; 8];
        let err = dmg.read_at(512, &mut buf).unwrap_err();
        match err {
            crate::Error::OutOfBounds { .. } => {}
            _ => panic!("expected OutOfBounds, got {err:?}"),
        }
    }
}
