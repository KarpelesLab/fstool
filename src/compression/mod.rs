//! Compression / decompression codecs.
//!
//! Each algorithm sits behind its own Cargo feature flag (`gzip`, `xz`,
//! `lzma`, `lz4`, `zstd`, `lzo`, `bzip2`). All seven are enabled by default; trim
//! the dependency tree by switching `default-features = false` and
//! picking the subset you need.
//!
//! Two API layers:
//!
//! - **Block API** (`decompress` / `compress`): one-shot, in-memory.
//!   Used by SquashFS, whose metablocks are ≤ 8 KiB and whose data
//!   blocks are ≤ 1 MiB. Both sides cap at a configurable maximum so a
//!   corrupt header can't make us allocate gigabytes.
//! - **Stream API** (`make_reader` / `make_writer`): wraps a `Read` or
//!   `Write` in an algorithm-specific codec. Used by streaming tar so a
//!   `.tar.gz` can be walked end-to-end without ever buffering the full
//!   archive.
//!
//! Auto-detection lives in [`detect_magic`]: feed it the first ~6 bytes
//! of an input and it tells you which algorithm the stream uses, or
//! `None` for plain (uncompressed) input.
//!
//! ## Crate choices
//!
//! - **gzip / zlib / xz / zstd / bzip2**: [`compcol`], a uniform pure-Rust codec
//!   collection behind one `Encoder`/`Decoder` trait. The block API rides
//!   `compcol::vec`, the stream API `compcol::io`, and the output cap
//!   `compcol::limit::LimitedDecoder`.
//! - **lz4 / lzo**: compcol too — the raw block codec (`compcol::lz4::block`
//!   / `compcol::lzo::block`) for SquashFS, and `compcol::lz4::frame`
//!   (canonical LZ4 Frame) for `.tar.lz4` streaming.
//! - **lzma**: compcol's `.lzma` (alone) codec, interoperable with
//!   liblzma/`xz` both ways since compcol 0.4.5 (KarpelesLab/compcol#14).

use crate::Result;

/// Which compression algorithm a stream / block is encoded with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algo {
    /// gzip framing: 10-byte header + deflate + 8-byte trailer (crc32 + isize).
    /// Used by `.tar.gz`. The `gzip` feature gates the codec.
    Gzip,
    /// zlib framing: 2-byte header + deflate + 4-byte adler32. SquashFS
    /// labels this "gzip" on disk (compressor id 1) but uses zlib framing.
    /// Same `gzip` feature.
    Zlib,
    Xz,
    Lzma,
    Lz4,
    Zstd,
    Lzo,
    /// bzip2 (`.tar.bz2`, zip method 12). The `bzip2` feature gates the
    /// codec.
    Bzip2,
}

impl Algo {
    /// Short human-readable name (the one used in error messages and CLI
    /// filename extensions: `.tar.gz`, `.tar.zst`, etc.).
    pub fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zlib => "zlib",
            Self::Xz => "xz",
            Self::Lzma => "lzma",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
            Self::Lzo => "lzo",
            Self::Bzip2 => "bzip2",
        }
    }

    /// True when the algorithm's feature flag was enabled at build
    /// time. Always check this before calling the block / stream APIs;
    /// otherwise those return [`crate::Error::Unsupported`].
    pub fn enabled(self) -> bool {
        match self {
            Self::Gzip | Self::Zlib => cfg!(feature = "gzip"),
            Self::Xz => cfg!(feature = "xz"),
            Self::Lzma => cfg!(feature = "lzma"),
            Self::Lz4 => cfg!(feature = "lz4"),
            Self::Zstd => cfg!(feature = "zstd"),
            Self::Lzo => cfg!(feature = "lzo"),
            Self::Bzip2 => cfg!(feature = "bzip2"),
        }
    }

    /// Guess the algorithm from a filename's suffix. Returns `None` for
    /// `.tar` or anything we don't recognise. Used by the CLI to pick a
    /// codec when the user types `fstool repack disk.img out.tar.zst`.
    pub fn from_extension(path: &std::path::Path) -> Option<Self> {
        let s = path.to_string_lossy();
        let lower = s.to_ascii_lowercase();
        if lower.ends_with(".gz") || lower.ends_with(".tgz") {
            Some(Self::Gzip)
        } else if lower.ends_with(".xz") || lower.ends_with(".txz") {
            Some(Self::Xz)
        } else if lower.ends_with(".lzma") {
            Some(Self::Lzma)
        } else if lower.ends_with(".lz4") {
            Some(Self::Lz4)
        } else if lower.ends_with(".zst") || lower.ends_with(".zstd") {
            Some(Self::Zstd)
        } else if lower.ends_with(".lzo") {
            Some(Self::Lzo)
        } else if lower.ends_with(".bz2") || lower.ends_with(".tbz2") || lower.ends_with(".tbz") {
            Some(Self::Bzip2)
        } else {
            None
        }
    }
}

/// Sniff the first few bytes of a stream and decide whether it's
/// compressed and with which algorithm. Returns `None` for plain (no
/// magic match) input. Caller must supply at least 6 bytes for the
/// detection to cover every supported codec.
pub fn detect_magic(prefix: &[u8]) -> Option<Algo> {
    if prefix.len() >= 2 && prefix[0] == 0x1F && prefix[1] == 0x8B {
        return Some(Algo::Gzip);
    }
    if prefix.len() >= 6 && &prefix[0..6] == b"\xfd7zXZ\x00" {
        return Some(Algo::Xz);
    }
    if prefix.len() >= 4 && &prefix[0..4] == b"\x28\xb5\x2f\xfd" {
        return Some(Algo::Zstd);
    }
    if prefix.len() >= 4 && &prefix[0..4] == b"\x04\x22\x4d\x18" {
        return Some(Algo::Lz4);
    }
    // bzip2: "BZh" then the block-size digit '1'..'9'.
    if prefix.len() >= 4 && &prefix[0..3] == b"BZh" && prefix[3].is_ascii_digit() {
        return Some(Algo::Bzip2);
    }
    // Legacy LZMA1 stream: 0x5D 0x00 0x00 then a little-endian dict
    // size. Heuristic, not strict — adjust if a false positive shows up.
    if prefix.len() >= 3 && prefix[0] == 0x5D && prefix[1] == 0x00 && prefix[2] == 0x00 {
        return Some(Algo::Lzma);
    }
    // LZO has no standard framing magic. We can't auto-detect it; the
    // caller must declare the algorithm out-of-band.
    None
}

/// One-shot block decompression. `compressed` is the encoded payload;
/// `max_out` is the largest output we're willing to allocate (so a
/// corrupt header can't pin gigabytes of RAM). On success returns the
/// decoded bytes.
pub fn decompress(algo: Algo, compressed: &[u8], max_out: usize) -> Result<Vec<u8>> {
    match algo {
        Algo::Gzip => decompress_gzip(compressed, max_out),
        Algo::Zlib => decompress_zlib(compressed, max_out),
        Algo::Xz => decompress_xz(compressed, max_out),
        Algo::Lzma => decompress_lzma(compressed, max_out),
        Algo::Lz4 => decompress_lz4(compressed, max_out),
        Algo::Zstd => decompress_zstd(compressed, max_out),
        Algo::Lzo => decompress_lzo(compressed, max_out),
        Algo::Bzip2 => decompress_bzip2(compressed, max_out),
    }
}

/// One-shot block compression. Mostly useful for tests + small fixtures
/// — large producers should reach for [`make_writer`] instead.
pub fn compress(algo: Algo, plain: &[u8]) -> Result<Vec<u8>> {
    match algo {
        Algo::Gzip => compress_gzip(plain),
        Algo::Zlib => compress_zlib(plain),
        Algo::Xz => compress_xz(plain),
        Algo::Lzma => compress_lzma(plain),
        Algo::Lz4 => compress_lz4(plain),
        Algo::Zstd => compress_zstd(plain),
        Algo::Lzo => compress_lzo(plain),
        Algo::Bzip2 => compress_bzip2(plain),
    }
}

/// Block decompression straight into a caller-provided buffer: the
/// decoded payload must fit in `out`, whose length doubles as the output
/// cap (as `max_out` does for [`decompress`]). Returns the number of bytes
/// written to the front of `out`; a payload that would decode past the
/// end of `out` is an error, never silently truncated.
///
/// Unlike [`decompress`], nothing is allocated for the gzip / zlib / xz /
/// lzma / zstd / bzip2 codecs: the decoder writes into `out` directly, so
/// a caller decoding many blocks (a filesystem reading a file block by
/// block) can reuse one buffer for all of them. The lz4 / lzo block
/// codecs only decode into a `Vec`, so for them this costs one temporary
/// allocation, as [`decompress`] does.
pub fn decompress_into(algo: Algo, compressed: &[u8], out: &mut [u8]) -> Result<usize> {
    match algo {
        #[cfg(feature = "gzip")]
        Algo::Gzip => cc_decompress_into::<compcol::gzip::Gzip>(compressed, out),
        #[cfg(feature = "gzip")]
        Algo::Zlib => cc_decompress_into::<compcol::zlib::Zlib>(compressed, out),
        #[cfg(feature = "xz")]
        Algo::Xz => cc_decompress_into::<compcol::xz::Xz>(compressed, out),
        #[cfg(feature = "lzma")]
        Algo::Lzma => cc_decompress_into::<compcol::lzma::Lzma>(compressed, out),
        #[cfg(feature = "zstd")]
        Algo::Zstd => cc_decompress_into::<compcol::zstd::Zstd>(compressed, out),
        #[cfg(feature = "bzip2")]
        Algo::Bzip2 => cc_decompress_into::<compcol::bzip2::Bzip2>(compressed, out),
        // The raw block codecs (and every codec compiled out, which
        // reports the missing feature) go through the Vec path.
        #[allow(unreachable_patterns)]
        _ => {
            let cap = out.len();
            let v = decompress(algo, compressed, cap)?;
            let dst = out.get_mut(..v.len()).ok_or_else(|| {
                crate::Error::InvalidImage(format!(
                    "{} decode failed: payload {} > buffer {cap}",
                    algo.name(),
                    v.len(),
                ))
            })?;
            dst.copy_from_slice(&v);
            Ok(v.len())
        }
    }
}

/// Block compression into a caller-provided, reusable `Vec`: `out` is
/// cleared and then holds exactly the bytes [`compress`] would return for
/// the same input (the encoder is driven identically). Its allocation is
/// kept, so a producer compressing block after block (a SquashFS writer,
/// say) can pass the same `Vec` every time and stop allocating once it
/// has grown to fit the largest block.
pub fn compress_into(algo: Algo, plain: &[u8], out: &mut Vec<u8>) -> Result<()> {
    match algo {
        #[cfg(feature = "gzip")]
        Algo::Gzip => cc_compress_into::<compcol::gzip::Gzip>(plain, out),
        #[cfg(feature = "gzip")]
        Algo::Zlib => cc_compress_into::<compcol::zlib::Zlib>(plain, out),
        #[cfg(feature = "xz")]
        Algo::Xz => cc_compress_into::<compcol::xz::Xz>(plain, out),
        #[cfg(feature = "lzma")]
        Algo::Lzma => cc_compress_into::<compcol::lzma::Lzma>(plain, out),
        #[cfg(feature = "zstd")]
        Algo::Zstd => cc_compress_into::<compcol::zstd::Zstd>(plain, out),
        #[cfg(feature = "bzip2")]
        Algo::Bzip2 => cc_compress_into::<compcol::bzip2::Bzip2>(plain, out),
        // compcol's raw block encoders clear and fill the Vec themselves.
        #[cfg(feature = "lz4")]
        Algo::Lz4 => {
            compcol::lz4::block::encode_block(plain, out);
            Ok(())
        }
        #[cfg(feature = "lzo")]
        Algo::Lzo => {
            compcol::lzo::block::encode_block(plain, out);
            Ok(())
        }
        #[allow(unreachable_patterns)]
        _ => {
            let _ = (plain, &out);
            Err(disabled(algo))
        }
    }
}

/// Wrap a `Read` in an algorithm-specific decompressor.
pub fn make_reader<'a, R: std::io::Read + 'a>(
    algo: Algo,
    reader: R,
) -> Result<Box<dyn std::io::Read + 'a>> {
    match algo {
        Algo::Gzip => make_reader_gzip(reader),
        Algo::Zlib => make_reader_zlib(reader),
        Algo::Xz => make_reader_xz(reader),
        Algo::Lzma => make_reader_lzma(reader),
        Algo::Lz4 => make_reader_lz4(reader),
        Algo::Zstd => make_reader_zstd(reader),
        Algo::Lzo => make_reader_lzo(reader),
        Algo::Bzip2 => make_reader_bzip2(reader),
    }
}

/// Wrap a `Write` in an algorithm-specific compressor. The returned
/// writer **must** be `flush`-ed before being dropped if the codec
/// produces a trailer (gzip, zstd, etc.); the streaming-tar caller
/// handles this.
pub fn make_writer<'a, W: std::io::Write + 'a>(
    algo: Algo,
    writer: W,
) -> Result<Box<dyn std::io::Write + 'a>> {
    match algo {
        Algo::Gzip => make_writer_gzip(writer),
        Algo::Zlib => make_writer_zlib(writer),
        Algo::Xz => make_writer_xz(writer),
        Algo::Lzma => make_writer_lzma(writer),
        Algo::Lz4 => make_writer_lz4(writer),
        Algo::Zstd => make_writer_zstd(writer),
        Algo::Lzo => make_writer_lzo(writer),
        Algo::Bzip2 => make_writer_bzip2(writer),
    }
}

#[allow(dead_code)]
fn disabled(algo: Algo) -> crate::Error {
    crate::Error::Unsupported(format!(
        "{} support is disabled — rebuild fstool with `--features {}`",
        algo.name(),
        algo.name()
    ))
}

// Used by the lz4 / lzo block arms (which decode into a `Vec` and then
// check the size); the streaming compcol arms cap via `LimitedDecoder`.
#[cfg(any(feature = "lz4", feature = "lzo"))]
fn cap_check(buf: &[u8], max_out: usize) -> Result<()> {
    if buf.len() > max_out {
        return Err(crate::Error::InvalidImage(format!(
            "compression: decoded payload {} > cap {max_out}",
            buf.len()
        )));
    }
    Ok(())
}

// ─────────────────────── compcol-backed codecs ───────────────────────
//
// gzip / zlib / xz / lzma / zstd are served by the `compcol` crate behind
// its uniform `Encoder`/`Decoder` traits. These four generic helpers
// adapt compcol to fstool's block + stream API; each per-algorithm arm
// below just instantiates them with the right `compcol::*` marker type.

/// Output window handed to the codec per call by the block helpers — the
/// size `compcol::vec` stages through, so [`cc_compress_into`] makes the
/// very calls [`cc_compress`] does.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
))]
const CC_WINDOW: usize = 64 * 1024;

/// One-shot decompress with a hard output cap (decompression-bomb guard
/// via [`compcol::limit::LimitedDecoder`], which aborts mid-stream rather
/// than allocating the whole payload first).
///
/// Drives the decoder with a manual `decode`/`finish` loop over the whole
/// `src` slice — the same shape as `compcol::vec::decompress_to_vec` —
/// rather than `compcol::io::DecoderReader`, which mishandles end-of-input
/// on some complete streams (e.g. small zlib; KarpelesLab/compcol#17).
///
/// The decoder writes straight into the output `Vec`'s tail, grown one
/// window at a time (a window no larger than the cap needs), rather than
/// through a 64 KiB scratch buffer copied into a growing `Vec`: one
/// allocation instead of two and no copy, and a small block (a SquashFS
/// metablock) allocates only its own size.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
))]
fn cc_decompress<A: compcol::Algorithm>(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    use compcol::{Decoder, Status};
    let fail =
        |e: compcol::Error| crate::Error::InvalidImage(format!("{} decode failed: {e}", A::NAME));
    let mut dec = compcol::limit::LimitedDecoder::new(A::decoder(), max_out as u64);
    // One byte past the cap lets the limiter see (and reject) an overrun.
    let mut window = max_out.saturating_add(1).clamp(512, CC_WINDOW);
    let mut out: Vec<u8> = Vec::new();
    let (mut written, mut consumed) = (0usize, 0usize);
    let mut finishing = false;
    loop {
        if out.len() < written + window {
            out.resize(written + window, 0);
        }
        let dst = &mut out[written..];
        let (p, status) = if finishing {
            dec.finish(dst)
        } else {
            dec.decode(&src[consumed..], dst)
        }
        .map_err(fail)?;
        written += p.written;
        consumed += p.consumed;
        match status {
            Status::StreamEnd => break,
            // A finish call that ends short of the stream end without
            // output: the stream is truncated.
            _ if finishing && p.written == 0 => {
                return Err(crate::Error::InvalidImage(format!(
                    "{} decode failed: truncated stream",
                    A::NAME
                )));
            }
            Status::OutputFull if p.written == 0 && p.consumed == 0 => {
                // The codec wants more room for its next atomic step.
                if window >= 16 * CC_WINDOW {
                    return Err(crate::Error::InvalidImage(format!(
                        "{} decode failed: decoder made no progress",
                        A::NAME
                    )));
                }
                window *= 2;
            }
            Status::InputEmpty => finishing = true,
            _ => {}
        }
    }
    out.truncate(written);
    Ok(out)
}

/// [`decompress_into`] for a compcol stream codec: decode straight into
/// `out`, capped at its length.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
))]
fn cc_decompress_into<A: compcol::Algorithm>(src: &[u8], out: &mut [u8]) -> Result<usize> {
    use compcol::{Decoder, Status};
    let cap = out.len();
    let fail =
        |e: compcol::Error| crate::Error::InvalidImage(format!("{} decode failed: {e}", A::NAME));
    // No `LimitedDecoder`: it would clamp the output slice to the bytes
    // left, and the decoder may refuse a tail too short for its next
    // atomic step. Instead, near the end of `out`, decode into `spare`
    // and copy back what fits; output past `cap` is caught there, and
    // `out` bounds everything else.
    let mut dec = A::decoder();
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
        .map_err(fail)?;
        if !direct {
            if p.written > room {
                return Err(crate::Error::InvalidImage(format!(
                    "{} decode failed: payload larger than the {cap}-byte buffer",
                    A::NAME
                )));
            }
            out[written..written + p.written].copy_from_slice(&spare[..p.written]);
        }
        written += p.written;
        consumed += p.consumed;
        match status {
            Status::StreamEnd => return Ok(written),
            _ if finishing && p.written == 0 => {
                return Err(crate::Error::InvalidImage(format!(
                    "{} decode failed: truncated stream",
                    A::NAME
                )));
            }
            Status::OutputFull if p.written == 0 && p.consumed == 0 => {
                return Err(crate::Error::InvalidImage(format!(
                    "{} decode failed: decoder made no progress",
                    A::NAME
                )));
            }
            Status::InputEmpty => finishing = true,
            _ => {}
        }
    }
}

/// One-shot compress with `A`'s default encoder config.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
))]
fn cc_compress<A: compcol::Algorithm>(plain: &[u8]) -> Result<Vec<u8>> {
    compcol::vec::compress_to_vec::<A>(plain).map_err(cc_encode_error::<A>)
}

#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
))]
fn cc_encode_error<A: compcol::Algorithm>(e: compcol::Error) -> crate::Error {
    crate::Error::Io(std::io::Error::other(format!(
        "{} encode failed: {e}",
        A::NAME
    )))
}

/// [`compress_into`] for a compcol stream codec. Makes exactly the calls
/// `compcol::vec::compress_to_vec` makes — the default config, the same
/// input slices, a [`CC_WINDOW`]-byte output window per call, the same
/// stall checks — so the bytes match [`cc_compress`]; only the window is
/// `out`'s own tail instead of a scratch buffer copied into a fresh `Vec`.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lzma",
    feature = "bzip2"
))]
fn cc_compress_into<A: compcol::Algorithm>(plain: &[u8], out: &mut Vec<u8>) -> Result<()> {
    use compcol::{Encoder, Status};
    let mut enc = A::encoder_with(A::EncoderConfig::default());
    out.clear();
    let mut written = 0usize;
    let mut drive = || -> Result<()> {
        let mut consumed = 0usize;
        while consumed < plain.len() {
            out.resize(written + CC_WINDOW, 0);
            let (p, status) = enc
                .encode(&plain[consumed..], &mut out[written..])
                .map_err(cc_encode_error::<A>)?;
            written += p.written;
            consumed += p.consumed;
            match status {
                Status::InputEmpty | Status::StreamEnd => break,
                // A stalled encoder (no input taken, no output made)
                // would spin forever; compress_to_vec fails the same way.
                Status::OutputFull if p.consumed == 0 && p.written == 0 => {
                    return Err(cc_encode_error::<A>(compcol::Error::Corrupt));
                }
                Status::OutputFull => {}
            }
        }
        loop {
            out.resize(written + CC_WINDOW, 0);
            let (p, status) = enc
                .finish(&mut out[written..])
                .map_err(cc_encode_error::<A>)?;
            written += p.written;
            if matches!(status, Status::StreamEnd) {
                return Ok(());
            }
            if p.written == 0 {
                return Err(cc_encode_error::<A>(compcol::Error::Corrupt));
            }
        }
    };
    let result = drive();
    out.truncate(written);
    result
}

/// Wrap a `Read` in a streaming decompressor for `A`.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lz4",
    feature = "lzma",
    feature = "bzip2"
))]
fn cc_reader<'a, A: compcol::Algorithm, R: std::io::Read + 'a>(r: R) -> Box<dyn std::io::Read + 'a>
where
    A::Decoder: 'a,
{
    Box::new(compcol::io::DecoderReader::new(r, A::decoder()))
}

/// Wrap a `Write` in a streaming compressor for `A`. The encoder flushes
/// its trailer when the returned writer is dropped.
#[cfg(any(
    feature = "gzip",
    feature = "xz",
    feature = "zstd",
    feature = "lz4",
    feature = "lzma",
    feature = "bzip2"
))]
fn cc_writer<'a, A: compcol::Algorithm, W: std::io::Write + 'a>(
    w: W,
) -> Box<dyn std::io::Write + 'a>
where
    A::Encoder: 'a,
{
    Box::new(compcol::io::EncoderWriter::new(w, A::encoder()))
}

// =========================== gzip ===========================

#[cfg(feature = "gzip")]
fn decompress_gzip(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    cc_decompress::<compcol::gzip::Gzip>(src, max_out)
}

#[cfg(not(feature = "gzip"))]
fn decompress_gzip(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Gzip))
}

#[cfg(feature = "gzip")]
fn compress_gzip(plain: &[u8]) -> Result<Vec<u8>> {
    cc_compress::<compcol::gzip::Gzip>(plain)
}

#[cfg(not(feature = "gzip"))]
fn compress_gzip(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Gzip))
}

#[cfg(feature = "gzip")]
fn make_reader_gzip<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(cc_reader::<compcol::gzip::Gzip, _>(r))
}

#[cfg(not(feature = "gzip"))]
fn make_reader_gzip<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Gzip))
}

#[cfg(feature = "gzip")]
fn make_writer_gzip<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(cc_writer::<compcol::gzip::Gzip, _>(w))
}

#[cfg(not(feature = "gzip"))]
fn make_writer_gzip<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Gzip))
}

// =========================== zlib ===========================
// Used by SquashFS (compressor id 1 is labeled "gzip" but really uses
// zlib framing per the on-disk spec). Shares the `gzip` Cargo feature.

#[cfg(feature = "gzip")]
fn decompress_zlib(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    cc_decompress::<compcol::zlib::Zlib>(src, max_out)
}

#[cfg(not(feature = "gzip"))]
fn decompress_zlib(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Zlib))
}

#[cfg(feature = "gzip")]
fn compress_zlib(plain: &[u8]) -> Result<Vec<u8>> {
    cc_compress::<compcol::zlib::Zlib>(plain)
}

#[cfg(not(feature = "gzip"))]
fn compress_zlib(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Zlib))
}

#[cfg(feature = "gzip")]
fn make_reader_zlib<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(cc_reader::<compcol::zlib::Zlib, _>(r))
}

#[cfg(not(feature = "gzip"))]
fn make_reader_zlib<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Zlib))
}

#[cfg(feature = "gzip")]
fn make_writer_zlib<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(cc_writer::<compcol::zlib::Zlib, _>(w))
}

#[cfg(not(feature = "gzip"))]
fn make_writer_zlib<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Zlib))
}

// ============================ xz ============================

#[cfg(feature = "xz")]
fn decompress_xz(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    cc_decompress::<compcol::xz::Xz>(src, max_out)
}

#[cfg(not(feature = "xz"))]
fn decompress_xz(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Xz))
}

#[cfg(feature = "xz")]
fn compress_xz(plain: &[u8]) -> Result<Vec<u8>> {
    cc_compress::<compcol::xz::Xz>(plain)
}

#[cfg(not(feature = "xz"))]
fn compress_xz(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Xz))
}

#[cfg(feature = "xz")]
fn make_reader_xz<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(cc_reader::<compcol::xz::Xz, _>(r))
}

#[cfg(not(feature = "xz"))]
fn make_reader_xz<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Xz))
}

#[cfg(feature = "xz")]
fn make_writer_xz<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(cc_writer::<compcol::xz::Xz, _>(w))
}

#[cfg(not(feature = "xz"))]
fn make_writer_xz<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Xz))
}

// =========================== lzma ===========================
// `.lzma` (alone) format via compcol; interoperable with liblzma/`xz` in
// both directions since compcol 0.4.5 (KarpelesLab/compcol#14).

#[cfg(feature = "lzma")]
fn decompress_lzma(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    cc_decompress::<compcol::lzma::Lzma>(src, max_out)
}

#[cfg(not(feature = "lzma"))]
fn decompress_lzma(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Lzma))
}

#[cfg(feature = "lzma")]
fn compress_lzma(plain: &[u8]) -> Result<Vec<u8>> {
    cc_compress::<compcol::lzma::Lzma>(plain)
}

#[cfg(not(feature = "lzma"))]
fn compress_lzma(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Lzma))
}

#[cfg(feature = "lzma")]
fn make_reader_lzma<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(cc_reader::<compcol::lzma::Lzma, _>(r))
}

#[cfg(not(feature = "lzma"))]
fn make_reader_lzma<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Lzma))
}

#[cfg(feature = "lzma")]
fn make_writer_lzma<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(cc_writer::<compcol::lzma::Lzma, _>(w))
}

#[cfg(not(feature = "lzma"))]
fn make_writer_lzma<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Lzma))
}

// =========================== lz4 ============================

// SquashFS uses the raw LZ4 *block* format (no framing); tar streaming uses
// the canonical LZ4 *frame*. Both via compcol (raw block exposed by #9,
// canonical frame added by #10).

#[cfg(feature = "lz4")]
fn decompress_lz4(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    compcol::lz4::block::decode_block(src, &mut out, max_out)
        .map_err(|e| crate::Error::InvalidImage(format!("lz4 decode failed: {e}")))?;
    cap_check(&out, max_out)?;
    Ok(out)
}

#[cfg(not(feature = "lz4"))]
fn decompress_lz4(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Lz4))
}

#[cfg(feature = "lz4")]
fn compress_lz4(plain: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    compcol::lz4::block::encode_block(plain, &mut out);
    Ok(out)
}

#[cfg(not(feature = "lz4"))]
fn compress_lz4(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Lz4))
}

#[cfg(feature = "lz4")]
fn make_reader_lz4<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(cc_reader::<compcol::lz4::frame::LZ4Frame, _>(r))
}

#[cfg(not(feature = "lz4"))]
fn make_reader_lz4<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Lz4))
}

#[cfg(feature = "lz4")]
fn make_writer_lz4<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(cc_writer::<compcol::lz4::frame::LZ4Frame, _>(w))
}

#[cfg(not(feature = "lz4"))]
fn make_writer_lz4<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Lz4))
}

// =========================== zstd ===========================

#[cfg(feature = "zstd")]
fn decompress_zstd(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    cc_decompress::<compcol::zstd::Zstd>(src, max_out)
}

#[cfg(not(feature = "zstd"))]
fn decompress_zstd(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Zstd))
}

#[cfg(feature = "zstd")]
fn compress_zstd(plain: &[u8]) -> Result<Vec<u8>> {
    cc_compress::<compcol::zstd::Zstd>(plain)
}

#[cfg(not(feature = "zstd"))]
fn compress_zstd(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Zstd))
}

#[cfg(feature = "zstd")]
fn make_reader_zstd<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(cc_reader::<compcol::zstd::Zstd, _>(r))
}

#[cfg(not(feature = "zstd"))]
fn make_reader_zstd<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Zstd))
}

#[cfg(feature = "zstd")]
fn make_writer_zstd<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(cc_writer::<compcol::zstd::Zstd, _>(w))
}

#[cfg(not(feature = "zstd"))]
fn make_writer_zstd<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Zstd))
}

// =========================== lzo ============================
//
// SquashFS uses raw LZO1X blocks (via `compcol::lzo::block`). LZO1X has no
// native frame, so the tar streaming path wraps it in fstool's own tiny
// multi-block frame (see `stream::LzoFrame{Reader,Writer}`).

#[cfg(feature = "lzo")]
fn decompress_lzo(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    compcol::lzo::block::decode_block(src, &mut out, max_out)
        .map_err(|e| crate::Error::InvalidImage(format!("lzo decode failed: {e}")))?;
    cap_check(&out, max_out)?;
    Ok(out)
}

#[cfg(not(feature = "lzo"))]
fn decompress_lzo(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Lzo))
}

#[cfg(feature = "lzo")]
fn compress_lzo(plain: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    compcol::lzo::block::encode_block(plain, &mut out);
    Ok(out)
}

#[cfg(not(feature = "lzo"))]
fn compress_lzo(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Lzo))
}

#[cfg(feature = "lzo")]
fn make_reader_lzo<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(Box::new(stream::LzoFrameReader::new(r)))
}

#[cfg(not(feature = "lzo"))]
fn make_reader_lzo<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Lzo))
}

#[cfg(feature = "lzo")]
fn make_writer_lzo<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(Box::new(stream::LzoFrameWriter::new(w)))
}

#[cfg(not(feature = "lzo"))]
fn make_writer_lzo<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Lzo))
}

// =========================== bzip2 ==========================

#[cfg(feature = "bzip2")]
fn decompress_bzip2(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    cc_decompress::<compcol::bzip2::Bzip2>(src, max_out)
}

#[cfg(not(feature = "bzip2"))]
fn decompress_bzip2(_src: &[u8], _max_out: usize) -> Result<Vec<u8>> {
    Err(disabled(Algo::Bzip2))
}

#[cfg(feature = "bzip2")]
fn compress_bzip2(plain: &[u8]) -> Result<Vec<u8>> {
    cc_compress::<compcol::bzip2::Bzip2>(plain)
}

#[cfg(not(feature = "bzip2"))]
fn compress_bzip2(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(disabled(Algo::Bzip2))
}

#[cfg(feature = "bzip2")]
fn make_reader_bzip2<'a, R: std::io::Read + 'a>(r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Ok(cc_reader::<compcol::bzip2::Bzip2, _>(r))
}

#[cfg(not(feature = "bzip2"))]
fn make_reader_bzip2<'a, R: std::io::Read + 'a>(_r: R) -> Result<Box<dyn std::io::Read + 'a>> {
    Err(disabled(Algo::Bzip2))
}

#[cfg(feature = "bzip2")]
fn make_writer_bzip2<'a, W: std::io::Write + 'a>(w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Ok(cc_writer::<compcol::bzip2::Bzip2, _>(w))
}

#[cfg(not(feature = "bzip2"))]
fn make_writer_bzip2<'a, W: std::io::Write + 'a>(_w: W) -> Result<Box<dyn std::io::Write + 'a>> {
    Err(disabled(Algo::Bzip2))
}

// ====================== streaming adapters ======================

mod stream;

// ====================== path helpers ======================

/// Inspect `path`'s extension and the first 8 bytes of the file. Return
/// the codec if either says compressed; `None` for a plain file.
pub fn detect_path(path: &std::path::Path) -> Result<Option<Algo>> {
    if let Some(algo) = Algo::from_extension(path) {
        return Ok(Some(algo));
    }
    // No extension hint — sniff the magic bytes.
    // A directory (a `.sparsebundle`, say) is never a compressed stream.
    if !path.exists() || path.is_dir() {
        return Ok(None);
    }
    let mut f = std::fs::File::open(path)?;
    let mut head = [0u8; 8];
    use std::io::Read;
    let n = f.read(&mut head)?;
    Ok(detect_magic(&head[..n]))
}

/// Decompress `src` fully into memory. Callers (e.g.
/// [`crate::block::open_image_maybe_compressed`]) wrap the returned bytes in
/// a [`crate::block::MemoryBackend`] to expose a compressed image as a
/// random-access `BlockDevice` — no host temp file, so it works in wasm too.
///
/// The result is the **decompressed** size, held in RAM. For a compressed
/// *archive* (tar/…) prefer [`make_reader`] and stream it; use this only when
/// random access to the whole image is genuinely required.
pub fn decompress_to_memory(src: &std::path::Path, algo: Algo) -> Result<Vec<u8>> {
    let f = std::fs::File::open(src)?;
    let mut reader = make_reader(algo, std::io::BufReader::new(f))?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out)?;
    Ok(out)
}

/// Stream-compress `src` (a plain file path) into `dst` (the final
/// output path), applying `algo`. Used to ship a temp tar archive
/// through the codec before writing the final `.tar.<algo>`.
pub fn compress_file_to_file(
    src: &std::path::Path,
    dst: &std::path::Path,
    algo: Algo,
) -> Result<()> {
    use std::io::{Read, Write};
    let f_in = std::fs::File::open(src)?;
    let mut reader = std::io::BufReader::new(f_in);
    let f_out = std::fs::File::create(dst)?;
    let mut writer = make_writer(algo, std::io::BufWriter::new(f_out))?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_magic_recognises_known_prefixes() {
        assert_eq!(detect_magic(b"\x1f\x8b\x08").unwrap(), Algo::Gzip);
        assert_eq!(detect_magic(b"\xfd7zXZ\x00").unwrap(), Algo::Xz);
        assert_eq!(detect_magic(b"\x28\xb5\x2f\xfd_").unwrap(), Algo::Zstd);
        assert_eq!(detect_magic(b"\x04\x22\x4d\x18_").unwrap(), Algo::Lz4);
        assert_eq!(detect_magic(b"\x5d\x00\x00\x80").unwrap(), Algo::Lzma);
        assert!(detect_magic(b"plain").is_none());
    }

    #[test]
    fn from_extension_picks_codec() {
        let p = std::path::Path::new("/tmp/out.tar.gz");
        assert_eq!(Algo::from_extension(p), Some(Algo::Gzip));
        let p = std::path::Path::new("disk.tar.zst");
        assert_eq!(Algo::from_extension(p), Some(Algo::Zstd));
        let p = std::path::Path::new("plain.tar");
        assert_eq!(Algo::from_extension(p), None);
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn gzip_block_round_trip() {
        let plain: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        let enc = compress(Algo::Gzip, &plain).unwrap();
        let dec = decompress(Algo::Gzip, &enc, 1 << 16).unwrap();
        assert_eq!(dec, plain);
    }

    /// Zlib (SquashFS gzip id-1, DMG/decmpfs) block round-trip, including
    /// the small-and-very-compressible case decoded with an *exact* output
    /// cap — the shape that surfaced the compcol `io::DecoderReader`
    /// end-of-input bug (#17) and is now handled by the manual decode loop.
    #[cfg(feature = "gzip")]
    #[test]
    fn zlib_block_round_trip() {
        for plain in [
            b"hello hfsplus decmpfs world!".repeat(8),
            (0u8..=255).cycle().take(8192).collect(),
            Vec::new(),
        ] {
            let enc = compress(Algo::Zlib, &plain).unwrap();
            // Exact cap (max_out == output length) is the tight case.
            let dec = decompress(Algo::Zlib, &enc, plain.len()).unwrap();
            assert_eq!(dec, plain, "zlib round-trip mismatch (len {})", plain.len());
        }
    }

    #[cfg(feature = "lz4")]
    #[test]
    fn lz4_block_round_trip() {
        let plain: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        let enc = compress(Algo::Lz4, &plain).unwrap();
        let dec = decompress(Algo::Lz4, &enc, 1 << 16).unwrap();
        assert_eq!(dec, plain);
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_block_round_trip() {
        let plain: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        let enc = compress(Algo::Zstd, &plain).unwrap();
        let dec = decompress(Algo::Zstd, &enc, 1 << 16).unwrap();
        assert_eq!(dec, plain);
    }

    #[cfg(feature = "xz")]
    #[test]
    fn xz_block_round_trip() {
        let plain: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        let enc = compress(Algo::Xz, &plain).unwrap();
        let dec = decompress(Algo::Xz, &enc, 1 << 16).unwrap();
        assert_eq!(dec, plain);
    }

    #[cfg(feature = "lzma")]
    #[test]
    fn lzma_block_round_trip() {
        let plain: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        let enc = compress(Algo::Lzma, &plain).unwrap();
        let dec = decompress(Algo::Lzma, &enc, 1 << 16).unwrap();
        assert_eq!(dec, plain);
    }

    #[cfg(feature = "lzo")]
    #[test]
    fn lzo_block_round_trip() {
        // Raw LZO1X block round-trip via compcol; `max_out` is a soft cap.
        let plain: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        let enc = compress(Algo::Lzo, &plain).unwrap();
        let dec = decompress(Algo::Lzo, &enc, plain.len()).unwrap();
        assert_eq!(dec, plain);
    }

    /// Every block codec compiled in.
    fn block_algos() -> Vec<Algo> {
        [
            Algo::Gzip,
            Algo::Zlib,
            Algo::Xz,
            Algo::Lzma,
            Algo::Lz4,
            Algo::Zstd,
            Algo::Lzo,
            Algo::Bzip2,
        ]
        .into_iter()
        .filter(|a| a.enabled())
        .collect()
    }

    /// Payloads: empty, tiny, compressible, and larger than the 64 KiB
    /// window with incompressible stretches (so encoders emit several
    /// windows' worth and decoders refill more than once).
    fn payloads() -> Vec<Vec<u8>> {
        let mut x: u32 = 0x1234_5678;
        let noisy: Vec<u8> = (0..150_000u32)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                if (i / 4096) % 3 == 0 { b'a' } else { x as u8 }
            })
            .collect();
        vec![
            Vec::new(),
            b"x".to_vec(),
            b"hello hfsplus decmpfs world!".repeat(40),
            (0u8..=255).cycle().take(140_000).collect(),
            noisy,
        ]
    }

    /// `compress_into` produces exactly `compress`'s bytes, reuses the
    /// caller's allocation, and `decompress_into` decodes into a caller
    /// buffer: exact fit, roomier buffer (reports the length), and a
    /// buffer one byte short (an error, never a truncated success).
    #[test]
    fn into_variants_match_the_allocating_ones() {
        for algo in block_algos() {
            let mut enc = Vec::new();
            for plain in payloads() {
                if plain.is_empty() && matches!(algo, Algo::Lz4 | Algo::Lzo) {
                    // Raw blocks: an empty block isn't a case their
                    // callers (SquashFS) ever produce.
                    continue;
                }
                compress_into(algo, &plain, &mut enc).unwrap();
                let want = compress(algo, &plain).unwrap();
                assert!(
                    enc == want,
                    "{algo:?}: compress_into differs (len {})",
                    plain.len()
                );
                // A second call with the same input reuses the buffer.
                let ptr = enc.as_ptr();
                compress_into(algo, &plain, &mut enc).unwrap();
                assert!(enc == want);
                assert_eq!(enc.as_ptr(), ptr, "{algo:?}: compress_into reallocated");

                let mut out = vec![0xEEu8; plain.len()];
                let n = decompress_into(algo, &enc, &mut out).unwrap();
                assert_eq!(n, plain.len(), "{algo:?}");
                assert!(out == plain, "{algo:?}: decompress_into exact fit");

                let mut roomy = vec![0xEEu8; plain.len() + 5000];
                let n = decompress_into(algo, &enc, &mut roomy).unwrap();
                assert_eq!(n, plain.len(), "{algo:?}");
                assert!(roomy[..n] == plain[..], "{algo:?}: decompress_into roomy");

                if !plain.is_empty() {
                    let mut short = vec![0u8; plain.len() - 1];
                    assert!(
                        decompress_into(algo, &enc, &mut short).is_err(),
                        "{algo:?}: a short buffer must be an error (len {})",
                        plain.len()
                    );
                }
                // The allocating decoder agrees, at the exact cap (an empty
                // payload gets room to spare: a zero budget is not the case
                // under test).
                let cap = plain.len().max(1);
                assert!(decompress(algo, &enc, cap).unwrap() == plain);
            }
        }
    }

    /// A truncated stream is an error from both decoders.
    #[cfg(feature = "gzip")]
    #[test]
    fn truncated_stream_errors() {
        let plain: Vec<u8> = (0u8..=255).cycle().take(100_000).collect();
        let enc = compress(Algo::Zlib, &plain).unwrap();
        let cut = &enc[..enc.len() / 2];
        assert!(decompress(Algo::Zlib, cut, plain.len()).is_err());
        let mut out = vec![0u8; plain.len()];
        assert!(decompress_into(Algo::Zlib, cut, &mut out).is_err());
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn gzip_stream_round_trip() {
        use std::io::{Read, Write};
        let plain: Vec<u8> = (0u8..=255).cycle().take(16 * 1024).collect();
        let mut compressed = Vec::new();
        {
            let mut w = make_writer(Algo::Gzip, &mut compressed).unwrap();
            w.write_all(&plain).unwrap();
            w.flush().unwrap();
        }
        let mut r = make_reader(Algo::Gzip, &compressed[..]).unwrap();
        let mut decoded = Vec::new();
        r.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_stream_round_trip() {
        use std::io::{Read, Write};
        let plain: Vec<u8> = (0u8..=255).cycle().take(16 * 1024).collect();
        let mut compressed = Vec::new();
        {
            let mut w = make_writer(Algo::Zstd, &mut compressed).unwrap();
            w.write_all(&plain).unwrap();
            w.flush().unwrap();
        }
        let mut r = make_reader(Algo::Zstd, &compressed[..]).unwrap();
        let mut decoded = Vec::new();
        r.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }
}
