//! Per-entry readers for the archive core: a bounded view over the
//! device's compressed byte range, plus codec dispatch.

use std::io::{self, Read, Seek, SeekFrom};

use super::{Crypto, DataLocator, Method};
use crate::Result;
use crate::block::BlockDevice;
use crate::fs::FileReadHandle;

/// Reads exactly `len` bytes from `dev` starting at `offset`, pulling
/// them from the device in large read-ahead chunks (see `BodyWindow`)
/// so a consumer reading 8 KiB at a time (`std::io::copy`) doesn't turn
/// every 8 KiB into a device read. Same shape as tar's `TarFileReader`.
pub struct BoundedDevReader<'a> {
    dev: &'a mut dyn BlockDevice,
    win: BodyWindow,
}

impl<'a> BoundedDevReader<'a> {
    pub fn new(dev: &'a mut dyn BlockDevice, offset: u64, len: u64) -> Self {
        Self {
            dev,
            win: BodyWindow::new(offset, len),
        }
    }
}

impl<'a> Read for BoundedDevReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.win.read(self.dev, buf)
    }
}

/// First / largest chunk a `BodyWindow` reads from the device.
const BODY_CHUNK_MIN: usize = 64 * 1024;
const BODY_CHUNK_MAX: usize = 1024 * 1024;

/// Read-ahead state for one member body: the byte range `[start,
/// start + len)` of the device, read through a logical cursor.
///
/// A small read that misses the buffered chunk refills it with up to
/// `chunk` bytes (never past the member's end), so a run of 8 KiB reads
/// costs one device read per chunk. The chunk starts at 64 KiB and
/// doubles on every sequential refill up to 1 MiB; a seek elsewhere
/// drops it back, so random access doesn't over-read much. Reads of
/// 1 MiB or more bypass the buffer and go straight to the device.
pub(crate) struct BodyWindow {
    start: u64,
    len: u64,
    pos: u64,
    buf: Vec<u8>,
    /// Logical offset and length of what `buf` holds.
    win_start: u64,
    win_len: usize,
    /// Logical offset right after the last device read: a miss there
    /// is a sequential one and keeps the chunk growing.
    next_seq: u64,
    chunk: usize,
}

impl BodyWindow {
    pub(crate) fn new(start: u64, len: u64) -> Self {
        Self {
            start,
            len,
            pos: 0,
            buf: Vec::new(),
            win_start: 0,
            win_len: 0,
            next_seq: 0,
            chunk: BODY_CHUNK_MIN,
        }
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn pos(&self) -> u64 {
        self.pos
    }

    /// Move the cursor (clamped to the end: reads there yield 0 bytes).
    pub(crate) fn set_pos(&mut self, pos: u64) {
        self.pos = pos.min(self.len);
    }

    pub(crate) fn read(&mut self, dev: &mut dyn BlockDevice, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || out.is_empty() {
            return Ok(0);
        }
        let win_end = self.win_start + self.win_len as u64;
        if self.pos >= self.win_start && self.pos < win_end {
            let off = (self.pos - self.win_start) as usize;
            let n = out.len().min(self.win_len - off);
            out[..n].copy_from_slice(&self.buf[off..off + n]);
            self.pos += n as u64;
            return Ok(n);
        }
        if self.pos != self.next_seq {
            self.chunk = BODY_CHUNK_MIN;
        }
        let left = self.len - self.pos;
        if out.len() >= BODY_CHUNK_MAX {
            let n = (out.len() as u64).min(left) as usize;
            dev.read_at(self.start + self.pos, &mut out[..n])
                .map_err(io::Error::other)?;
            self.pos += n as u64;
            self.next_seq = self.pos;
            return Ok(n);
        }
        let want = (self.chunk as u64).min(left) as usize;
        if self.buf.len() < want {
            self.buf.resize(want, 0);
        }
        // Invalidate first so a failed read leaves no stale window.
        self.win_len = 0;
        dev.read_at(self.start + self.pos, &mut self.buf[..want])
            .map_err(io::Error::other)?;
        self.win_start = self.pos;
        self.win_len = want;
        self.next_seq = self.pos + want as u64;
        self.chunk = (self.chunk * 2).min(BODY_CHUNK_MAX);
        let n = out.len().min(want);
        out[..n].copy_from_slice(&self.buf[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}

/// Smallest / largest read a [`ReadAhead`] issues on a miss.
const READAHEAD_MIN: usize = 4 * 1024;
const READAHEAD_MAX: usize = 64 * 1024;

/// Read-ahead window for the header scanners (cpio, ar, zip local
/// headers, lha, arc, sit, lzx, rar).
///
/// Records of small members sit back to back, so one larger read covers
/// many headers, names and symlink targets instead of a device read for
/// each. The read-ahead adapts: a miss at the end of the window or
/// straddling it (the scan walked off it — small members) doubles it, a
/// miss further
/// on (the scan jumped a large body) halves it, so archives of big
/// members don't pay for bytes they skip.
pub(crate) struct ReadAhead {
    buf: Vec<u8>,
    base: u64,
    len: usize,
    readahead: usize,
    total: u64,
}

impl ReadAhead {
    pub(crate) fn new(dev: &dyn BlockDevice) -> Self {
        Self {
            buf: Vec::new(),
            base: 0,
            len: 0,
            readahead: READAHEAD_MIN * 4,
            total: dev.total_size(),
        }
    }

    /// `n` bytes at `pos`. A range past the end of the device fails
    /// exactly like a direct `read_at` would; callers bound `n` before
    /// asking (it sizes the window's buffer).
    pub(crate) fn get(&mut self, dev: &mut dyn BlockDevice, pos: u64, n: usize) -> Result<&[u8]> {
        let end = self.base + self.len as u64;
        if pos >= self.base && pos.saturating_add(n as u64) <= end {
            let off = (pos - self.base) as usize;
            return Ok(&self.buf[off..off + n]);
        }
        // A miss starting inside the window or right at its end is the
        // scan walking off it (a record straddling the end counts too);
        // a miss elsewhere jumped a body.
        self.readahead = if pos >= self.base && pos <= end {
            (self.readahead * 2).min(READAHEAD_MAX)
        } else if self.len == 0 {
            self.readahead
        } else {
            (self.readahead / 2).max(READAHEAD_MIN)
        };
        let avail = self.total.saturating_sub(pos);
        let want = (self.readahead as u64).min(avail).max(n as u64) as usize;
        if self.buf.len() < want {
            self.buf.resize(want, 0);
        }
        // Invalidate first so a failed read leaves no stale window.
        self.len = 0;
        dev.read_at(pos, &mut self.buf[..want])?;
        self.base = pos;
        self.len = want;
        Ok(&self.buf[..n])
    }

    /// `n` bytes at `pos` as an owned buffer: through the window when
    /// they fit in it, else one direct read (callers still bound `n`).
    #[cfg_attr(
        not(any(feature = "lha", feature = "amiga-lzx", feature = "rar")),
        allow(dead_code)
    )]
    pub(crate) fn read_vec(
        &mut self,
        dev: &mut dyn BlockDevice,
        pos: u64,
        n: usize,
    ) -> Result<Vec<u8>> {
        if n <= READAHEAD_MAX {
            return Ok(self.get(dev, pos, n)?.to_vec());
        }
        let mut buf = vec![0u8; n];
        dev.read_at(pos, &mut buf)?;
        Ok(buf)
    }
}

/// Open a streaming reader over an entry's body. Encrypted entries need
/// [`open_with_password`].
pub fn open<'a>(dev: &'a mut dyn BlockDevice, loc: DataLocator) -> Result<Box<dyn Read + 'a>> {
    open_with_password(dev, loc, None)
}

/// Open a streaming reader over one entry's body: the located byte
/// range, decrypted per `loc.crypto` when a `password` is given, then
/// decoded per `loc.method`. The returned reader borrows only `dev`.
///
/// Methods whose codec was compiled out return `Unsupported` naming the
/// feature to enable. The zip-specific methods that carry their
/// parameters out of band (in the central directory rather than the
/// stream) are re-framed here into the self-describing header the
/// compcol codec expects; parameters that live at the start of the
/// body (LZMA's property block) are read from the decrypted stream.
pub fn open_with_password<'a>(
    dev: &'a mut dyn BlockDevice,
    loc: DataLocator,
    password: Option<&[u8]>,
) -> Result<Box<dyn Read + 'a>> {
    let raw = BoundedDevReader::new(dev, loc.offset, loc.compressed_len);
    let body: Box<dyn Read + 'a> = match loc.crypto {
        Crypto::None => Box::new(raw),
        Crypto::ZipCrypto { check } => {
            let pw = password.ok_or_else(crate::fs::archive::zip::crypto::needs_password)?;
            Box::new(crate::fs::archive::zip::crypto::ZipCryptoReader::new(
                raw, pw, check,
            )?)
        }
        Crypto::Aes { key_bits, .. } => {
            let pw = password.ok_or_else(crate::fs::archive::zip::crypto::needs_password)?;
            aes_reader(raw, pw, key_bits, loc.compressed_len)?
        }
    };
    let encrypted = loc.crypto != Crypto::None;
    let decoded = decode(body, &loc).map_err(|e| {
        if encrypted {
            wrong_pass_or_corrupt(e)
        } else {
            e
        }
    })?;
    Ok(match loc.crc32 {
        Some(crc) => Box::new(CrcCheckReader {
            inner: decoded,
            want_crc: crc,
            want_len: loc.uncompressed_len,
            crc: 0,
            len: 0,
            encrypted,
        }),
        None => decoded,
    })
}

/// A decoder that failed to start on a decrypted body: with a weak
/// passphrase check this is most likely a wrong passphrase.
fn wrong_pass_or_corrupt(e: crate::Error) -> crate::Error {
    crate::Error::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("zip: wrong passphrase or corrupt member ({e})"),
    ))
}

/// Checks a member's CRC-32 and length once its decoded stream ends.
///
/// The end of the stream is the only point the whole body has been seen,
/// so a mismatch surfaces as an error from the final `read`. That is what
/// turns a wrong ZipCrypto passphrase which passes the format's one-byte
/// check (about one in 256) into an error rather than garbage.
struct CrcCheckReader<'a> {
    inner: Box<dyn Read + 'a>,
    want_crc: u32,
    want_len: u64,
    crc: u32,
    len: u64,
    encrypted: bool,
}

impl Read for CrcCheckReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // ZipCrypto checks a passphrase against one byte, so a wrong one
        // gets past it about 1 time in 256 and the decoder then trips
        // over garbage before the CRC is reached: say what likely happened.
        let n = match self.inner.read(buf) {
            Err(e) if self.encrypted && e.kind() != io::ErrorKind::Interrupted => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("zip: wrong passphrase or corrupt member ({e})"),
                ));
            }
            r => r?,
        };
        if n > 0 {
            self.crc = crate::crc::crc32_append(self.crc, &buf[..n]);
            self.len += n as u64;
        } else if !buf.is_empty() && (self.crc != self.want_crc || self.len != self.want_len) {
            let cause = if self.encrypted {
                "wrong passphrase or corrupt member"
            } else {
                "corrupt member"
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "zip: CRC-32 / length check failed ({cause}): got {:08x} over {} bytes, \
                     expected {:08x} over {} bytes",
                    self.crc, self.len, self.want_crc, self.want_len
                ),
            ));
        }
        Ok(n)
    }
}

#[cfg(feature = "zip-aes")]
fn aes_reader<'a, R: Read + 'a>(
    r: R,
    pw: &[u8],
    key_bits: u16,
    total: u64,
) -> Result<Box<dyn Read + 'a>> {
    Ok(Box::new(crate::fs::archive::zip::crypto::AesReader::new(
        r, pw, key_bits, total,
    )?))
}

#[cfg(not(feature = "zip-aes"))]
fn aes_reader<'a, R: Read + 'a>(
    _r: R,
    _pw: &[u8],
    _key_bits: u16,
    _total: u64,
) -> Result<Box<dyn Read + 'a>> {
    Err(crate::fs::archive::zip::crypto::aes_disabled())
}

/// Wrap the (decrypted) compressed body in the method's decoder.
fn decode<'a>(body: Box<dyn Read + 'a>, loc: &DataLocator) -> Result<Box<dyn Read + 'a>> {
    match loc.method {
        Method::Stored => Ok(body),
        Method::Deflate => deflate_reader(body),
        Method::Deflate64 => deflate64_reader(body),
        Method::Codec(algo) => crate::compression::make_reader(algo, body),
        Method::ZipLzma { eos } => zip_lzma_reader(body, loc, eos),
        Method::ZipPpmd => Err(zip_ppmd_unsupported()),
        Method::ZipShrink => {
            let hdr = legacy_len(loc)?.to_le_bytes().to_vec();
            zip_shrink_reader(io::Cursor::new(hdr).chain(body))
        }
        Method::ZipReduce(factor) => {
            let mut hdr = vec![factor];
            hdr.extend_from_slice(&legacy_len(loc)?.to_le_bytes());
            zip_reduce_reader(io::Cursor::new(hdr).chain(body))
        }
        Method::ZipImplode {
            large_window,
            lit_tree,
        } => {
            let mut hdr = vec![(large_window as u8) | ((lit_tree as u8) << 1)];
            hdr.extend_from_slice(&legacy_len(loc)?.to_le_bytes());
            zip_implode_reader(io::Cursor::new(hdr).chain(body))
        }
        Method::Unsupported(id) => Err(unsupported_method(id)),
    }
}

/// The PKZIP 1.x codecs carry a 32-bit length; a member that large was
/// never written by PKZIP 1.x, so refuse rather than truncate.
fn legacy_len(loc: &DataLocator) -> Result<u32> {
    u32::try_from(loc.uncompressed_len).map_err(|_| {
        crate::Error::InvalidImage(format!(
            "archive: {}-byte member is too large for a PKZIP 1.x method",
            loc.uncompressed_len
        ))
    })
}

/// Only reachable in a build with some codec feature off.
#[allow(dead_code)]
fn disabled(what: &str, feature: &str) -> crate::Error {
    crate::Error::Unsupported(format!(
        "{what} support is disabled — rebuild with `--features {feature}`"
    ))
}

#[cfg(feature = "gzip")]
fn deflate_reader<'a, R: Read + 'a>(r: R) -> Result<Box<dyn Read + 'a>> {
    use compcol::Algorithm;
    Ok(Box::new(compcol::io::DecoderReader::new(
        r,
        compcol::deflate::Deflate::decoder(),
    )))
}

#[cfg(not(feature = "gzip"))]
fn deflate_reader<'a, R: Read + 'a>(_r: R) -> Result<Box<dyn Read + 'a>> {
    Err(disabled("deflate", "gzip"))
}

#[cfg(feature = "deflate64")]
fn deflate64_reader<'a, R: Read + 'a>(r: R) -> Result<Box<dyn Read + 'a>> {
    use compcol::Algorithm;
    Ok(Box::new(compcol::io::DecoderReader::new(
        r,
        compcol::deflate64::Deflate64::decoder(),
    )))
}

#[cfg(not(feature = "deflate64"))]
fn deflate64_reader<'a, R: Read + 'a>(_r: R) -> Result<Box<dyn Read + 'a>> {
    Err(disabled("deflate64", "deflate64"))
}

/// zip method 14 → compcol's `.lzma` "alone" framing: the 5 property
/// bytes the zip header carries, then an 8-byte size — the declared
/// length, or the "unknown" sentinel when the stream ends with an EOS
/// marker, so the decoder stops on the marker rather than running past
/// it into the next member's bytes.
#[cfg(feature = "lzma")]
fn zip_lzma_reader<'a>(
    mut body: Box<dyn Read + 'a>,
    loc: &DataLocator,
    eos: bool,
) -> Result<Box<dyn Read + 'a>> {
    use compcol::Algorithm;
    let mut zh = [0u8; 4];
    body.read_exact(&mut zh).map_err(|_| {
        crate::Error::InvalidImage("zip: LZMA member shorter than its 4-byte header".into())
    })?;
    let props_len = u16::from_le_bytes([zh[2], zh[3]]) as usize;
    if props_len != 5 {
        return Err(crate::Error::InvalidImage(format!(
            "zip: LZMA member declares a {props_len}-byte properties block (expected 5)"
        )));
    }
    let mut hdr = vec![0u8; 5];
    body.read_exact(&mut hdr).map_err(|_| {
        crate::Error::InvalidImage("zip: LZMA member shorter than its properties block".into())
    })?;
    let size = if eos { u64::MAX } else { loc.uncompressed_len };
    hdr.extend_from_slice(&size.to_le_bytes());
    Ok(Box::new(compcol::io::DecoderReader::new(
        io::Cursor::new(hdr).chain(body),
        compcol::lzma::Lzma::decoder(),
    )))
}

#[cfg(not(feature = "lzma"))]
fn zip_lzma_reader<'a>(
    _body: Box<dyn Read + 'a>,
    _loc: &DataLocator,
    _eos: bool,
) -> Result<Box<dyn Read + 'a>> {
    Err(disabled("lzma", "lzma"))
}

/// zip method 98 is PPMd *variant I* (APPNOTE: "PPMd version I, Rev 1",
/// 7-Zip's `Ppmd8`), whose model and carry-less range coder differ from
/// the variant H that compcol's `ppmd` module decodes. Until compcol
/// gains Ppmd8 the member is indexed and refused here.
fn zip_ppmd_unsupported() -> crate::Error {
    crate::Error::Unsupported(
        "zip: PPMd (method 98) members cannot be decoded — compcol has no PPMd variant I codec"
            .into(),
    )
}

#[cfg(feature = "zip-legacy")]
fn zip_shrink_reader<'a, R: Read + 'a>(r: R) -> Result<Box<dyn Read + 'a>> {
    use compcol::Algorithm;
    Ok(Box::new(compcol::io::DecoderReader::new(
        r,
        compcol::zip_shrink::ZipShrink::decoder(),
    )))
}

#[cfg(feature = "zip-legacy")]
fn zip_reduce_reader<'a, R: Read + 'a>(r: R) -> Result<Box<dyn Read + 'a>> {
    use compcol::Algorithm;
    Ok(Box::new(compcol::io::DecoderReader::new(
        r,
        compcol::zip_reduce::ZipReduce::decoder(),
    )))
}

#[cfg(feature = "zip-legacy")]
fn zip_implode_reader<'a, R: Read + 'a>(r: R) -> Result<Box<dyn Read + 'a>> {
    use compcol::Algorithm;
    Ok(Box::new(compcol::io::DecoderReader::new(
        r,
        compcol::zip_implode::ZipImplode::decoder(),
    )))
}

#[cfg(not(feature = "zip-legacy"))]
fn zip_shrink_reader<'a, R: Read + 'a>(_r: R) -> Result<Box<dyn Read + 'a>> {
    Err(disabled("zip shrink", "zip-legacy"))
}

#[cfg(not(feature = "zip-legacy"))]
fn zip_reduce_reader<'a, R: Read + 'a>(_r: R) -> Result<Box<dyn Read + 'a>> {
    Err(disabled("zip reduce", "zip-legacy"))
}

#[cfg(not(feature = "zip-legacy"))]
fn zip_implode_reader<'a, R: Read + 'a>(_r: R) -> Result<Box<dyn Read + 'a>> {
    Err(disabled("zip implode", "zip-legacy"))
}

fn unsupported_method(id: u16) -> crate::Error {
    crate::Error::Unsupported(format!(
        "archive: compression method {id} is recognised but not supported"
    ))
}

/// Open a random-access (`Read + Seek`) handle over one entry. Only
/// `Stored` members are genuinely seekable — they map to a cheap
/// bounded view over the device.
///
/// A compressed member (Deflate / any codec) is whole-member
/// compressed and can only be read forward from the start, so its
/// seekability would have to be faked by inflating the entire body
/// into RAM. That's dishonest, so we refuse: callers wanting the bytes
/// must stream them forward through [`open`] (`read_file`).
pub fn open_ro<'a>(
    dev: &'a mut dyn BlockDevice,
    loc: DataLocator,
) -> Result<Box<dyn FileReadHandle + 'a>> {
    match loc.method {
        Method::Stored if loc.crypto == Crypto::None => Ok(Box::new(StoredHandle {
            dev,
            win: BodyWindow::new(loc.offset, loc.compressed_len),
        })),
        Method::Unsupported(id) => Err(unsupported_method(id)),
        _ if loc.crypto != Crypto::None => Err(crate::Error::Unsupported(
            "archive: member is encrypted; only forward reads are supported \
             (use read_file / open_file_reader)"
                .into(),
        )),
        _ => Err(crate::Error::Unsupported(
            "archive: member is compressed; only forward reads are supported \
             (use read_file / open_file_reader)"
                .into(),
        )),
    }
}

/// Seekable view over a `Stored` byte range of the device, read through
/// a `BodyWindow`.
struct StoredHandle<'a> {
    dev: &'a mut dyn BlockDevice,
    win: BodyWindow,
}

impl<'a> Read for StoredHandle<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.win.read(self.dev, buf)
    }
}

impl<'a> Seek for StoredHandle<'a> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(n) => n as i64,
            SeekFrom::End(n) => self.win.len() as i64 + n,
            SeekFrom::Current(n) => self.win.pos() as i64 + n,
        };
        if new < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "archive: seek before start",
            ));
        }
        // Clamped at len so seeking past EOF then reading yields 0 bytes.
        self.win.set_pos(new as u64);
        Ok(self.win.pos())
    }
}

impl<'a> FileReadHandle for StoredHandle<'a> {
    fn len(&self) -> u64 {
        self.win.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::block::test_util::Counting;

    /// A device whose byte at offset `i` is `i % 251`.
    fn patterned(len: usize) -> MemoryBackend {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut dev = MemoryBackend::new(len as u64);
        dev.write_at(0, &data).unwrap();
        dev
    }

    fn stored(offset: u64, len: u64) -> DataLocator {
        DataLocator {
            offset,
            compressed_len: len,
            uncompressed_len: len,
            method: Method::Stored,
            crypto: Crypto::None,
            crc32: None,
        }
    }

    fn check(at: u64, b: &[u8]) {
        for (i, &x) in b.iter().enumerate() {
            let off = at as usize + i;
            assert_eq!(x, (off % 251) as u8, "byte {off}");
        }
    }

    #[test]
    fn stored_body_copy_reads_in_large_chunks() {
        const MEMBER: usize = 4 << 20;
        let mut dev = Counting::new(patterned(MEMBER + 4096));
        // A plain writer, so `io::copy` takes its generic path and pulls
        // through an 8 KiB buffer (a `Vec` target reads into its spare
        // capacity instead).
        struct Sink(Vec<u8>);
        impl io::Write for Sink {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut sink = Sink(Vec::new());
        {
            let mut r = open(&mut dev, stored(1000, MEMBER as u64)).unwrap();
            io::copy(&mut r, &mut sink).unwrap();
        }
        let out = sink.0;
        assert_eq!(out.len(), MEMBER);
        check(1000, &out);
        // 64K, 128K, 256K, 512K, then 1 MiB chunks: 8 reads for 4 MiB.
        assert!(
            dev.reads <= 10,
            "4 MiB stored body took {} reads",
            dev.reads
        );
        assert_eq!(dev.read_bytes, MEMBER as u64);
    }

    #[test]
    fn stored_handle_seeks_and_reads_through_the_window() {
        const MEMBER: usize = 3 << 20;
        let mut dev = Counting::new(patterned(MEMBER));
        let mut h = open_ro(&mut dev, stored(0, MEMBER as u64)).unwrap();
        let mut buf = [0u8; 5000];
        for &at in &[0u64, 70_000, 10, (MEMBER - 3000) as u64, 1 << 20, 1 << 20] {
            h.seek(SeekFrom::Start(at)).unwrap();
            let n = h.read(&mut buf).unwrap();
            assert!(n > 0);
            check(at, &buf[..n]);
        }
        // Past the end reads nothing; a seek before the start fails.
        assert_eq!(h.seek(SeekFrom::End(10)).unwrap(), MEMBER as u64);
        assert_eq!(h.read(&mut buf).unwrap(), 0);
        assert!(h.seek(SeekFrom::Current(-(MEMBER as i64) - 1)).is_err());
        // A whole sequential read from 0 is correct too.
        h.seek(SeekFrom::Start(0)).unwrap();
        let mut all = Vec::new();
        h.read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), MEMBER);
        check(0, &all);
    }
}
