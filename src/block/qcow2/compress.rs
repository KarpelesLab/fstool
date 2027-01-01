//! qcow2 cluster compression codecs.
//!
//! qcow2 stores each compressed cluster as a self-contained stream:
//! `compression_type = 0` is **raw DEFLATE** (RFC 1951, no zlib/gzip framing)
//! and `compression_type = 1` is a **zstd** frame. qemu compresses (and
//! decompresses) deflate clusters with a 4 KiB sliding window
//! (`deflateInit2(.., -12, ..)` / `inflateInit2(.., -12)`), so the encoder
//! must cap its match distance at 4096 to stay readable by qemu, and the
//! decoder only needs a 4 KiB window — which also bounds per-cluster RAM.
//!
//! The codecs are feature-gated (`gzip` → deflate, `zstd` → zstd); a build
//! without them returns a clean `Unsupported` rather than failing to compile.

use crate::{Error, Result};

/// qcow2 `compression_type` values.
pub const CTYPE_ZLIB: u8 = 0;
pub const CTYPE_ZSTD: u8 = 1;

/// The 4 KiB window qemu uses for qcow2 deflate clusters.
#[cfg(feature = "gzip")]
pub const QCOW2_DEFLATE_WINDOW: usize = 4096;

/// Decompress one compressed cluster's bytes into at most `cluster_size`
/// output bytes. `src` is exactly the compressed payload (`byte_len` bytes
/// read from the host offset). The result is the decoded cluster, which the
/// caller treats as `cluster_size` bytes (shorter output is zero-padded by
/// the caller — qcow2 always compresses full clusters).
pub fn decompress_cluster(ctype: u8, src: &[u8], cluster_size: usize) -> Result<Vec<u8>> {
    match ctype {
        CTYPE_ZLIB => inflate_deflate(src, cluster_size),
        CTYPE_ZSTD => inflate_zstd(src, cluster_size),
        other => Err(Error::Unsupported(format!(
            "qcow2: unknown compression_type {other}"
        ))),
    }
}

// ───────────────────────── bounded decode loop ─────────────────────────

/// Drive a compcol decoder over one compressed cluster, stopping at the first
/// of: a full `cluster_size` of output (the authoritative end — qcow2 always
/// compresses whole clusters), the codec's stream-end, or input exhaustion.
///
/// This is essential because the L2 sector count rounds the stored length up
/// to a 512-byte boundary, so the payload is **zero-padded past the real
/// stream**. Feeding that padding back to the decoder would look like extra
/// (garbage) blocks/frames and could spin or error — so we never do.
#[cfg(any(feature = "gzip", feature = "zstd"))]
fn decode_bounded<D: compcol::Decoder>(
    mut dec: D,
    src: &[u8],
    cluster_size: usize,
) -> Result<Vec<u8>> {
    use compcol::Status;
    let mut out = Vec::with_capacity(cluster_size);
    let mut scratch = vec![0u8; cluster_size.max(4096)];
    let mut consumed = 0usize;
    loop {
        let (p, status) = dec
            .decode(&src[consumed..], &mut scratch)
            .map_err(|e| Error::InvalidImage(format!("qcow2: cluster decode failed: {e}")))?;
        out.extend_from_slice(&scratch[..p.written]);
        consumed += p.consumed;
        if out.len() >= cluster_size {
            out.truncate(cluster_size);
            return Ok(out);
        }
        match status {
            Status::StreamEnd => return Ok(out),
            Status::InputEmpty => break,
            // No forward progress with input still present → the stream ended
            // and the remainder is padding; stop rather than spin.
            Status::OutputFull if p.written == 0 && p.consumed == 0 => break,
            Status::OutputFull => continue,
        }
    }
    loop {
        let (p, status) = dec
            .finish(&mut scratch)
            .map_err(|e| Error::InvalidImage(format!("qcow2: cluster decode failed: {e}")))?;
        out.extend_from_slice(&scratch[..p.written]);
        if out.len() >= cluster_size {
            out.truncate(cluster_size);
            return Ok(out);
        }
        if matches!(status, Status::StreamEnd) || p.written == 0 {
            break;
        }
    }
    Ok(out)
}

// ───────────────────────────── deflate ─────────────────────────────

#[cfg(feature = "gzip")]
fn inflate_deflate(src: &[u8], cluster_size: usize) -> Result<Vec<u8>> {
    use compcol::Algorithm;
    let cfg = compcol::deflate::DecoderConfig::default().with_window_size(QCOW2_DEFLATE_WINDOW);
    decode_bounded(
        compcol::deflate::Deflate::decoder_with(cfg),
        src,
        cluster_size,
    )
}

#[cfg(not(feature = "gzip"))]
fn inflate_deflate(_src: &[u8], _cluster_size: usize) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "qcow2: zlib/deflate-compressed clusters need the `gzip` feature".into(),
    ))
}

// ────────────────────────────── zstd ──────────────────────────────

#[cfg(feature = "zstd")]
fn inflate_zstd(src: &[u8], cluster_size: usize) -> Result<Vec<u8>> {
    use compcol::Algorithm;
    decode_bounded(compcol::zstd::Zstd::decoder(), src, cluster_size)
}

#[cfg(not(feature = "zstd"))]
fn inflate_zstd(_src: &[u8], _cluster_size: usize) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "qcow2: zstd-compressed clusters need the `zstd` feature".into(),
    ))
}

// ───────────────────────── compressed writer ─────────────────────────

/// Drive a compcol encoder over a whole cluster, returning the compressed
/// bytes. Encoding always terminates (finite input).
#[cfg(any(feature = "gzip", feature = "zstd"))]
fn encode_all<E: compcol::Encoder>(mut enc: E, plain: &[u8]) -> Result<Vec<u8>> {
    use compcol::Status;
    let mut out = Vec::with_capacity(plain.len() / 2 + 64);
    let mut scratch = vec![0u8; 64 * 1024];
    let mut consumed = 0usize;
    loop {
        let (p, status) = enc
            .encode(&plain[consumed..], &mut scratch)
            .map_err(|e| Error::Io(std::io::Error::other(format!("qcow2: encode failed: {e}"))))?;
        out.extend_from_slice(&scratch[..p.written]);
        consumed += p.consumed;
        match status {
            Status::StreamEnd => return Ok(out),
            Status::InputEmpty => break,
            Status::OutputFull => continue,
        }
    }
    loop {
        let (p, status) = enc
            .finish(&mut scratch)
            .map_err(|e| Error::Io(std::io::Error::other(format!("qcow2: encode failed: {e}"))))?;
        out.extend_from_slice(&scratch[..p.written]);
        if matches!(status, Status::StreamEnd) || p.written == 0 {
            break;
        }
    }
    Ok(out)
}

/// Compress one full cluster with the chosen codec. Deflate uses the 4 KiB
/// window qemu's inflate requires; zstd uses its default frame.
pub fn compress_cluster(ctype: u8, plain: &[u8], level: u8) -> Result<Vec<u8>> {
    match ctype {
        CTYPE_ZLIB => deflate_encode(plain, level),
        CTYPE_ZSTD => zstd_encode(plain),
        other => Err(Error::Unsupported(format!(
            "qcow2: unknown compression_type {other}"
        ))),
    }
}

#[cfg(feature = "gzip")]
fn deflate_encode(plain: &[u8], level: u8) -> Result<Vec<u8>> {
    use compcol::Algorithm;
    let cfg = compcol::deflate::EncoderConfig::default()
        .with_level(level.clamp(1, 9))
        .with_max_distance(QCOW2_DEFLATE_WINDOW);
    encode_all(compcol::deflate::Deflate::encoder_with(cfg), plain)
}

#[cfg(not(feature = "gzip"))]
fn deflate_encode(_plain: &[u8], _level: u8) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "qcow2: writing zlib-compressed clusters needs the `gzip` feature".into(),
    ))
}

#[cfg(feature = "zstd")]
fn zstd_encode(plain: &[u8]) -> Result<Vec<u8>> {
    use compcol::Algorithm;
    encode_all(compcol::zstd::Zstd::encoder(), plain)
}

#[cfg(not(feature = "zstd"))]
fn zstd_encode(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "qcow2: writing zstd-compressed clusters needs the `zstd` feature".into(),
    ))
}

/// Serialise the whole virtual disk read from `src` into a fresh
/// **compressed** qcow2 v3 image at `path`. Each non-zero cluster is
/// compressed once (all-zero clusters stay unallocated, so the output is
/// sparse; a cluster that does not shrink is stored plain, as qemu does);
/// the compressed payloads are packed byte-granularly and the L1/L2
/// tables, refcount table/blocks, and header are built to match — including
/// exact refcounts for host clusters shared between adjacent compressed
/// clusters, so `qemu-img check` is clean. Returns the output file size.
/// `cluster_size` must be a power of two from 512 B to 2 MiB.
pub fn write_compressed_image(
    src: &mut dyn crate::block::BlockDevice,
    path: &std::path::Path,
    cluster_size: u32,
    ctype: u8,
    level: u8,
) -> Result<u64> {
    crate::block::imageops::write_regular(path, |tmp| {
        write_reserved(src, tmp, cluster_size, ctype, level, |_| Ok(()))
    })
}

/// Keep one partially filled host cluster across plain runs and L2 pages.
/// Reserve its offset before writing anything after it, so already emitted
/// L2 entries never need patching. A dense compressed stream stays sequential.
struct Packer<W> {
    output: W,
    cs: u64,
    /// Aligned write cursor, including space reserved for a displaced tail.
    pos: u64,
    refs: Vec<u16>,
    l2: Vec<u8>,
    tail: Vec<u8>,
    tail_start: u64,
}

impl<W: std::io::Write + std::io::Seek> Packer<W> {
    /// Make room to write an aligned plain cluster or table. Leave any
    /// remaining space in the tail available for later compressed payloads.
    fn reserve_tail(&mut self) -> Result<()> {
        if !self.tail.is_empty() && self.tail_start == self.pos {
            self.pos += self.cs;
            self.output.seek(std::io::SeekFrom::Start(self.pos))?;
        }
        Ok(())
    }

    fn flush_tail(&mut self) -> Result<()> {
        if self.tail.is_empty() {
            return Ok(());
        }
        let displaced = self.tail_start != self.pos;
        if displaced {
            self.output
                .seek(std::io::SeekFrom::Start(self.tail_start))?;
        }
        self.tail.resize(self.cs as usize, 0);
        self.output.write_all(&self.tail)?;
        self.tail.clear();
        if displaced {
            self.output.seek(std::io::SeekFrom::Start(self.pos))?;
        } else {
            self.pos += self.cs;
        }
        Ok(())
    }

    fn push(&mut self, slot: usize, raw: &[u8], compressed: &[u8]) -> Result<()> {
        let len = compressed.len() as u64;
        if len == 0 {
            return Err(Error::Io(std::io::Error::other(
                "qcow2: compressor produced an empty cluster",
            )));
        }
        let shift = 62 - (self.cs.trailing_zeros() - 8);
        if len >= self.cs || self.pos >= (1 << shift) {
            self.reserve_tail()?;
            let entry = self.pos | super::l1l2::COPIED;
            self.l2[slot..slot + 8].copy_from_slice(&entry.to_be_bytes());
            self.output.write_all(raw)?;
            self.refs.push(1);
            self.pos += self.cs;
            return Ok(());
        }
        // A compressed stream can straddle two *adjacent* host clusters.
        // After a plain run or a table, only a complete stream can still
        // fit in the old cluster. Never overflow a 16-bit reference count.
        if !self.tail.is_empty()
            && ((self.tail_start != self.pos && self.tail.len() as u64 + len > self.cs)
                || self.refs[(self.tail_start / self.cs) as usize] == u16::MAX)
        {
            self.flush_tail()?;
        }
        let start = if self.tail.is_empty() {
            self.pos
        } else {
            self.tail_start + self.tail.len() as u64
        };
        let sectors_minus_one = (start + len - 1) / 512 - start / 512;
        let entry = super::l1l2::COMPRESSED | start | (sectors_minus_one << shift);
        self.l2[slot..slot + 8].copy_from_slice(&entry.to_be_bytes());

        let mut rest = compressed;
        while !rest.is_empty() {
            if self.tail.is_empty() {
                self.tail_start = self.pos;
                self.refs.push(1);
            } else {
                self.refs[(self.tail_start / self.cs) as usize] += 1;
            }
            let n = rest.len().min(self.cs as usize - self.tail.len());
            self.tail.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            if self.tail.len() == self.cs as usize {
                self.flush_tail()?;
            }
        }
        Ok(())
    }

    fn finish_table(&mut self, l1: &mut [u8], index: usize) -> Result<()> {
        self.reserve_tail()?;
        let entry = self.pos | super::l1l2::COPIED;
        l1[index * 8..][..8].copy_from_slice(&entry.to_be_bytes());
        self.output.write_all(&self.l2)?;
        self.refs.push(1);
        self.pos += self.cs;
        self.l2.fill(0);
        Ok(())
    }
}

/// Write into an already reserved sibling. The caller publishes only
/// after the final header and all metadata have reached the file.
pub(crate) fn write_reserved(
    src: &mut dyn crate::block::BlockDevice,
    path: &std::path::Path,
    cluster_size: u32,
    ctype: u8,
    level: u8,
    mut progress: impl FnMut(u64) -> Result<()>,
) -> Result<u64> {
    use super::header::{self, Header};
    use std::io::{BufWriter, Seek, SeekFrom, Write};
    let cluster_bits = header::cluster_bits_for_size(cluster_size)?;
    if !matches!(ctype, CTYPE_ZLIB if cfg!(feature = "gzip"))
        && !matches!(ctype, CTYPE_ZSTD if cfg!(feature = "zstd"))
    {
        return Err(Error::Unsupported(format!(
            "qcow2: compression codec {ctype} unavailable in this build"
        )));
    }
    let cs = u64::from(cluster_size);
    let virtual_size = src.total_size();
    let l2_entries = cs / 8;
    let l1_size = virtual_size
        .div_ceil(cs * l2_entries)
        .max(1)
        .next_multiple_of(l2_entries);
    if l1_size > header::MAX_L1_BYTES / 8 {
        return Err(Error::InvalidArgument(
            "qcow2: L1 table too large, use a larger cluster size".into(),
        ));
    }
    let mut l1 = vec![0; (l1_size * 8) as usize];
    let mut file = crate::block::LockedFile::create(path)?;
    file.seek(SeekFrom::Start(cs))?;
    let mut pack = Packer {
        output: BufWriter::with_capacity(1 << 20, &mut file),
        cs,
        pos: cs,
        refs: vec![1],
        l2: vec![0; cs as usize],
        tail: Vec::with_capacity(cs as usize),
        tail_start: 0,
    };
    let mut page = None;
    let mut raw = vec![0; cs as usize];
    let mut off = 0;
    let mut data_end = 0;
    while off < virtual_size {
        if off >= data_end {
            let Some(range) = src.next_data_range(off)? else {
                progress(virtual_size)?;
                break;
            };
            if range.start < off || range.is_empty() || range.end > virtual_size {
                return Err(Error::InvalidImage(
                    "qcow2: invalid source data range".into(),
                ));
            }
            data_end = range.end;
            // Always read a whole guest cluster, even for unaligned extents.
            let start = range.start & !(cs - 1);
            if start > off {
                progress(start)?;
                off = start;
            }
        }
        let len = (virtual_size - off).min(cs) as usize;
        src.read_at(off, &mut raw[..len])?;
        raw[len..].fill(0);
        if raw.iter().any(|&b| b != 0) {
            let vc = off / cs;
            let index = (vc / l2_entries) as usize;
            if let Some(previous) = page
                && previous != index
            {
                pack.finish_table(&mut l1, previous)?;
            }
            page = Some(index);
            let bytes = compress_cluster(ctype, &raw, level)?;
            pack.push((vc % l2_entries) as usize * 8, &raw, &bytes)?;
        }
        off += len as u64;
        progress(off)?;
    }
    pack.flush_tail()?;
    if let Some(last) = page {
        pack.finish_table(&mut l1, last)?;
    }
    // Metadata follows the payloads, so no payload needs to be moved
    // or held in RAM while determining the number of refcount blocks.
    let l1_offset = pack.pos;
    pack.output.write_all(&l1)?;
    let rcb_start = l1_offset + l1.len() as u64;
    let fixed = rcb_start / cs;
    let epb = cs / 2;
    let mut blocks = fixed.div_ceil(epb);
    let tables = loop {
        let tables = blocks.div_ceil(l2_entries);
        let need = (fixed + blocks + tables).div_ceil(epb);
        if blocks == need {
            break tables;
        }
        blocks = need;
    };
    if tables * cs > super::refcount::MAX_REFTABLE_BYTES {
        return Err(Error::Unsupported("qcow2: refcount table too large".into()));
    }
    let rct_offset = rcb_start + blocks * cs;
    let file_len = rct_offset + tables * cs;
    let mut rct = vec![0; (tables * cs) as usize];
    // Every host cluster after the last L2 table holds metadata, with
    // one reference. Unused refcount entries remain zero.
    for i in 0..blocks {
        let offset = rcb_start + i * cs;
        rct[i as usize * 8..][..8].copy_from_slice(&offset.to_be_bytes());
        let start = i * epb;
        let count = (file_len / cs - start).min(epb) as usize;
        raw.fill(0);
        for (j, entry) in raw.as_chunks_mut::<2>().0[..count].iter_mut().enumerate() {
            let rc = pack.refs.get(start as usize + j).copied().unwrap_or(1);
            *entry = rc.to_be_bytes();
        }
        pack.output.write_all(&raw)?;
    }
    pack.output.write_all(&rct)?;
    pack.output.flush()?;
    drop(pack);

    // Header.
    let header = Header {
        version: header::VERSION_V3,
        backing_file_offset: 0,
        backing_file_size: 0,
        cluster_bits,
        size: virtual_size,
        crypt_method: 0,
        l1_size: l1_size as u32,
        l1_table_offset: l1_offset,
        refcount_table_offset: rct_offset,
        refcount_table_clusters: tables as u32,
        nb_snapshots: 0,
        snapshots_offset: 0,
        incompatible_features: if ctype != CTYPE_ZLIB {
            super::header::incompat::COMPRESSION_TYPE
        } else {
            0
        },
        compatible_features: 0,
        autoclear_features: 0,
        refcount_order: 4,
        header_length: if ctype != CTYPE_ZLIB { 112 } else { 104 },
        compression_type: ctype,
        extensions: Vec::new(),
    };

    let mut header_cluster = vec![0u8; cs as usize];
    header_cluster[..header::V3_HEADER_LEN].copy_from_slice(&header.encode_v3());
    if ctype != CTYPE_ZLIB {
        header_cluster[100..104].copy_from_slice(&112u32.to_be_bytes());
        header_cluster[104] = ctype;
    }
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header_cluster)?;
    file.sync_data()?;
    Ok(file_len)
}

#[cfg(test)]
mod tests {
    // Every test here needs a codec; without one the module is empty.
    #[allow(unused_imports)]
    use super::*;

    #[cfg(feature = "gzip")]
    #[test]
    fn deflate_cluster_round_trip_4k_window() {
        // Encode with the 4 KiB-window encoder (qemu-compatible) and decode.
        use compcol::{Algorithm, Encoder};
        let cluster: Vec<u8> = (0..65536u32).map(|i| (i * 31 % 256) as u8).collect();
        let cfg = compcol::deflate::EncoderConfig::default()
            .with_level(6)
            .with_max_distance(QCOW2_DEFLATE_WINDOW);
        let mut enc = compcol::deflate::Deflate::encoder_with(cfg);
        let mut comp = Vec::new();
        let mut scratch = vec![0u8; 64 * 1024];
        let mut consumed = 0;
        loop {
            let (p, status) = enc.encode(&cluster[consumed..], &mut scratch).unwrap();
            comp.extend_from_slice(&scratch[..p.written]);
            consumed += p.consumed;
            if matches!(status, compcol::Status::InputEmpty) && consumed >= cluster.len() {
                break;
            }
        }
        loop {
            let (p, status) = enc.finish(&mut scratch).unwrap();
            comp.extend_from_slice(&scratch[..p.written]);
            if matches!(status, compcol::Status::StreamEnd) || p.written == 0 {
                break;
            }
        }
        let out = decompress_cluster(CTYPE_ZLIB, &comp, cluster.len()).unwrap();
        assert_eq!(out, cluster);
    }
}
