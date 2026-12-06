//! 7-Zip (`.7z`) reader.
//!
//! Recognised by `detect_fs` via the `37 7A BC AF 27 1C` signature.
//!
//! With the `sevenz` Cargo feature this is a real **read-only** reader. It
//! parses the 7z container — the 32-byte signature header, the (optionally
//! packed `kEncodedHeader`) end header, `StreamsInfo` (pack info,
//! folders/coders, substreams) and `FilesInfo` (UTF-16 names, empty-stream /
//! empty-file vectors, times, attributes) — and maps every file to its folder
//! substream.
//!
//! A folder is a graph of coders: bind pairs connect coder outputs to coder
//! inputs, the remaining inputs read packed streams, and the one unbound
//! output is the folder's data. The reader validates that graph and turns it
//! into a chain of streaming readers, so multi-coder folders (BCJ + LZMA2,
//! Delta + LZMA2, BCJ2's four inputs, …) decode without buffering whole
//! streams. Coders: **Copy**, **LZMA**, **LZMA2**, **PPMd** (variant H),
//! **BZip2**, **Deflate**, **Delta**, the **BCJ** x86 / **PPC** / **IA64** /
//! **ARM** / **ARMT** / **SPARC** / **ARM64** / **RISC-V** branch filters (all
//! via `compcol`) and **BCJ2** (recombined here, streaming). Solid folders are
//! sliced per substream, decoded from the folder start on demand.
//!
//! Limits: PPMd needs a model size of whole MiB (1..=255) and a folder of at
//! most 64 MiB, as `compcol`'s PPMd framing takes; 7-Zip shrinks the model for
//! small inputs, and such folders read as `Unsupported`.
//!
//! **Encryption** (7zAES, with the `sevenz-aes` feature): open with
//! [`SevenZFs::open_with_password`] (the CLI's `--password` /
//! `--password-file`). The AES coder is one more stage of the coder graph,
//! cut to its unpack size; one key cache per archive means the slow key
//! derivation runs once for the header and every folder. Encrypted files
//! list without a password and fail to read with an `InvalidArgument`
//! "a password is required"; encrypted headers (`-mhe=on`) need it to open
//! at all ("archive headers are encrypted; a password is required"). AES-CBC
//! carries no password check, so a wrong password shows up as a decode
//! failure or a CRC mismatch after decryption, reported as "wrong password"
//! — at open for headers, at read for files. Without the feature, encrypted
//! folders and headers read as `Unsupported`, naming the feature.
//!
//! **CRCs**: the start header, the end header, a packed header's folder CRC
//! and each file's CRC (SubStreamsInfo digests, or the folder CRC for a
//! one-file folder) are verified; a file's CRC is checked as it streams,
//! when its last byte is read. A mismatch is `InvalidImage` (headers) or an
//! `InvalidData` read error (files). Whole-folder CRCs of multi-file folders
//! are not checked (7-Zip records per-file CRCs for those).
//!
//! **Metadata**: kMTime / kATime / kCTime become the entries' times
//! (FILETIME → Unix seconds; before 1970 reads as the epoch, an absent
//! atime / ctime falls back to mtime). kWinAttributes with the `0x8000`
//! Unix extension gives the permission bits and marks symlinks (`S_IFLNK`),
//! whose data stream is the target: `read_symlink` decodes it on demand
//! (at most 64 KiB, through the same folder path as file data, so solid,
//! compressed and encrypted targets work) and `read_file` refuses it as
//! not a regular file, like the other archive readers. Without the Unix
//! bits, modes are 0o755 / 0o644, minus the write bits for read-only.
//! Directories are what the empty-stream / empty-file vectors say, as in
//! 7-Zip. 7z carries no uid / gid or device numbers.
//!
//! Without the `sevenz` feature this stays a detection-only scaffold.

use std::path::Path;

use crate::Result;
use crate::block::BlockDevice;
use crate::fs::archive::ArchiveFs;
use crate::fs::{DirEntry, FileAttrs, FileReadHandle, Filesystem, MutationCapability};

/// 7z filesystem handle.
pub struct SevenZFs {
    fs: ArchiveFs,
    #[cfg(feature = "sevenz")]
    inner: imp::Inner,
}

impl SevenZFs {
    /// Open an archive without a password: encrypted files list but fail
    /// to read, and an archive with encrypted headers fails to open.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with_password(dev, None)
    }

    /// Open an archive, decrypting AES-encrypted headers and files with
    /// `password` (needs the `sevenz-aes` feature). A wrong password is
    /// reported at open for encrypted headers, at read for files.
    #[cfg(feature = "sevenz")]
    pub fn open_with_password(dev: &mut dyn BlockDevice, password: Option<&str>) -> Result<Self> {
        let p = imp::scan(dev, password)?;
        Ok(Self {
            fs: ArchiveFs::from_index(p.index),
            inner: p.inner,
        })
    }

    #[cfg(not(feature = "sevenz"))]
    pub fn open_with_password(_dev: &mut dyn BlockDevice, _password: Option<&str>) -> Result<Self> {
        Ok(Self {
            fs: ArchiveFs::scaffold("7z"),
        })
    }

    pub fn format(_dev: &mut dyn BlockDevice, _opts: &()) -> Result<Self> {
        Err(crate::Error::Unsupported(
            "7z: creating archives is not supported".into(),
        ))
    }
}

impl crate::fs::FilesystemFactory for SevenZFs {
    type FormatOpts = ();
    fn format(dev: &mut dyn BlockDevice, opts: &Self::FormatOpts) -> Result<Self> {
        Self::format(dev, opts)
    }
    fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open(dev)
    }
}

impl Filesystem for SevenZFs {
    fn create_file(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        src: crate::fs::FileSource,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_file(dev, path, src, meta)
    }

    fn create_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_dir(dev, path, meta)
    }

    fn create_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        target: &Path,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_symlink(dev, path, target, meta)
    }

    fn create_device(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
        kind: crate::fs::DeviceKind,
        major: u32,
        minor: u32,
        meta: crate::fs::FileMeta,
    ) -> Result<()> {
        self.fs.create_device(dev, path, kind, major, minor, meta)
    }

    fn remove(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<()> {
        self.fs.remove(dev, path)
    }

    fn list(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<Vec<DirEntry>> {
        self.fs.list(dev, path)
    }

    fn read_file<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn std::io::Read + 'a>> {
        #[cfg(feature = "sevenz")]
        match self.inner.lookup(path)? {
            imp::Lookup::File(loc) => return self.inner.open_file(dev, &loc),
            imp::Lookup::Unsupported(reason) => return Err(crate::Error::Unsupported(reason)),
            imp::Lookup::NotRegular => {}
        }
        self.fs.read_file(dev, path)
    }

    fn open_file_ro<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &Path,
    ) -> Result<Box<dyn FileReadHandle + 'a>> {
        #[cfg(feature = "sevenz")]
        match self.inner.lookup(path)? {
            // A 7z entry lives in a (possibly solid) folder that decodes
            // forward from the folder start — its bytes can't be produced
            // seekably without inflating the whole folder into RAM, which
            // would be faking Seek. Refuse; callers stream via `read_file`.
            imp::Lookup::File(_) => {
                return Err(crate::Error::Unsupported(format!(
                    "7z: {} is compressed; only forward reads are supported",
                    path.display()
                )));
            }
            imp::Lookup::Unsupported(reason) => return Err(crate::Error::Unsupported(reason)),
            imp::Lookup::NotRegular => {}
        }
        self.fs.open_file_ro(dev, path)
    }

    fn flush(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        self.fs.flush(dev)
    }

    fn streams_immediately(&self) -> bool {
        self.fs.streams_immediately()
    }

    fn image_len(&self) -> Option<u64> {
        self.fs.image_len()
    }

    fn mutation_capability(&self) -> MutationCapability {
        self.fs.mutation_capability()
    }

    fn read_symlink(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &Path,
    ) -> Result<std::path::PathBuf> {
        // A symlink's target is its data stream, decoded on demand (it may
        // sit compressed or encrypted inside a solid folder).
        #[cfg(feature = "sevenz")]
        if let Some(target) = self.inner.read_symlink(dev, path)? {
            return Ok(target);
        }
        self.fs.read_symlink(dev, path)
    }

    fn getattr(&mut self, dev: &mut dyn BlockDevice, path: &Path) -> Result<FileAttrs> {
        self.fs.getattr(dev, path)
    }
}

#[cfg(feature = "sevenz")]
mod imp {
    //! 7z container parser + folder coder-graph decode.

    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io::{self, Read};
    use std::path::Path;
    use std::rc::Rc;

    use compcol::Algorithm;

    use crate::block::BlockDevice;
    use crate::fs::archive::{ArchiveEntry, ArchiveIndex, EntryKind};
    use crate::{Error, Result};

    /// Upper bound on the decoded size of an LZMA-packed `kEncodedHeader`.
    /// A real archive's header is tiny; this only exists to stop a malformed
    /// archive from decompression-bombing us at open time.
    const MAX_DECODED_HEADER: u64 = 64 << 20;

    // Property IDs.
    const K_HEADER: u8 = 0x01;
    const K_MAIN_STREAMS_INFO: u8 = 0x04;
    const K_FILES_INFO: u8 = 0x05;
    const K_PACK_INFO: u8 = 0x06;
    const K_UNPACK_INFO: u8 = 0x07;
    const K_SUBSTREAMS_INFO: u8 = 0x08;
    const K_SIZE: u8 = 0x09;
    const K_CRC: u8 = 0x0A;
    const K_FOLDER: u8 = 0x0B;
    const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
    const K_NUM_UNPACK_STREAM: u8 = 0x0D;
    const K_EMPTY_STREAM: u8 = 0x0E;
    const K_EMPTY_FILE: u8 = 0x0F;
    const K_NAME: u8 = 0x11;
    const K_CTIME: u8 = 0x12;
    const K_ATIME: u8 = 0x13;
    const K_MTIME: u8 = 0x14;
    const K_WIN_ATTRIBUTES: u8 = 0x15;
    const K_ENCODED_HEADER: u8 = 0x17;

    /// Most coders a folder may declare. 7-Zip itself refuses more than 64;
    /// real archives use at most four (BCJ2 + three LZMA coders).
    const MAX_CODERS: usize = 64;
    /// Most input (packed-side) or output streams a folder may declare in
    /// total, and per coder. Same bound as [`MAX_CODERS`].
    const MAX_FOLDER_STREAMS: u64 = 64;

    /// Longest symlink target read back from a symlink's data stream
    /// (the same 64 KiB cap the cramfs / UDF readers use).
    const MAX_SYMLINK_TARGET: u64 = 64 << 10;

    /// Seconds between 1601-01-01 (the FILETIME epoch) and 1970-01-01.
    const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;

    // Windows attribute bits (kWinAttributes).
    const ATTR_READONLY: u32 = 0x01;
    /// p7zip / 7-Zip extension: the high 16 bits hold a Unix `st_mode`.
    const ATTR_UNIX_EXTENSION: u32 = 0x8000;

    // Unix file-type bits of that `st_mode`.
    const S_IFMT: u32 = 0o170_000;
    const S_IFLNK: u32 = 0o120_000;

    /// An encrypted folder read without a password. `InvalidArgument`,
    /// like zip's "pass the passphrase" error: the caller can fix it.
    #[cfg(feature = "sevenz-aes")]
    fn needs_password() -> Error {
        Error::InvalidArgument(
            "7z: file is encrypted; a password is required (`--password` / `--password-file`)"
                .into(),
        )
    }

    /// An archive whose headers (file list included) are encrypted,
    /// opened without a password.
    #[cfg(feature = "sevenz-aes")]
    fn header_needs_password() -> Error {
        Error::InvalidArgument(
            "7z: archive headers are encrypted; a password is required \
             (`--password` / `--password-file`)"
                .into(),
        )
    }

    /// The encrypted header failed to decode or its CRC did not match.
    #[cfg(feature = "sevenz-aes")]
    fn header_wrong_password(detail: &str) -> Error {
        Error::InvalidArgument(format!(
            "7z: wrong password for encrypted archive headers ({detail})"
        ))
    }

    /// An encrypted data folder that failed to decode or check out, as the
    /// I/O error a read returns. AES-CBC has no password check of its own;
    /// garbage plaintext shows up as a codec failure or a CRC mismatch.
    fn data_wrong_password(e: &io::Error) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("7z: wrong password, or corrupt encrypted data ({e})"),
        )
    }

    /// Encryption without AES compiled in.
    #[cfg(not(feature = "sevenz-aes"))]
    const NO_AES: &str =
        "7z: encrypted; this build lacks AES decryption (enable the `sevenz-aes` feature)";

    /// One coder inside a folder. `n_in` counts the coder's packed-side
    /// (decoder input) streams, `n_out` its unpacked-side streams — the
    /// order the 7z header writes them in.
    #[derive(Clone)]
    struct Coder {
        id: Vec<u8>,
        n_in: u64,
        n_out: u64,
        attr: Vec<u8>,
    }

    /// A folder = a graph of coders producing one logical output stream.
    ///
    /// Streams are numbered folder-wide: coder `k`'s inputs are
    /// `in_base(k)..in_base(k) + n_in`, likewise for outputs. A bind pair
    /// `(in, out)` feeds input stream `in` from output stream `out`; every
    /// input that is not bound reads a packed stream, listed in `packed` in
    /// pack-stream order. The one output that is not bound is the folder's
    /// result.
    struct Folder {
        coders: Vec<Coder>,
        bind_pairs: Vec<(u64, u64)>,
        packed: Vec<u64>,
        unpack_sizes: Vec<u64>, // one per coder output stream, in order
        /// Index of the main (unbound) output stream, or why the coder
        /// graph cannot be run.
        graph: std::result::Result<usize, String>,
        /// CRC-32 of the folder's whole output, when the header gives one.
        unpack_crc: Option<u32>,
        num_substreams: u64,
        substream_sizes: Vec<u64>, // length == num_substreams
        /// CRC-32 of each substream, when known (length == num_substreams).
        substream_crcs: Vec<Option<u32>>,
    }

    impl Folder {
        fn total_out(&self) -> u64 {
            self.coders.iter().map(|c| c.n_out).sum()
        }
        /// The folder's overall uncompressed size = its main output's size.
        /// (A folder whose graph is invalid falls back to the last output;
        /// it is never decoded, this only keeps the listing sane.)
        fn unpack_size(&self) -> u64 {
            let main = match self.graph {
                Ok(m) => m,
                Err(_) => self.unpack_sizes.len().saturating_sub(1),
            };
            self.unpack_sizes.get(main).copied().unwrap_or(0)
        }
    }

    /// Whether a folder can be decoded.
    #[derive(Clone)]
    enum Decodable {
        Yes,
        /// The pipeline contains a coder that needs a password (AES).
        NeedsPassword,
        No(String),
    }

    /// Precomputed decode info for a folder: its coder graph plus where on
    /// the device each of its packed streams lives.
    struct FolderRun {
        coders: Vec<Coder>,
        /// First folder-wide input-stream index of each coder.
        in_base: Vec<u64>,
        bind_pairs: Vec<(u64, u64)>,
        packed: Vec<u64>,
        /// `(device offset, length)` of each packed stream, parallel to
        /// `packed`.
        packs: Vec<(u64, u64)>,
        unpack_sizes: Vec<u64>,
        /// Main output stream index (== its coder's index; every coder has
        /// exactly one output once the graph is validated).
        main_out: usize,
        /// Cumulative substream offsets within the decoded folder output
        /// (length == num_substreams + 1).
        sub_offsets: Vec<u64>,
        /// CRC-32 of each substream, when known.
        sub_crcs: Vec<Option<u32>>,
        /// CRC-32 of the whole folder output, when known.
        unpack_crc: Option<u32>,
        decodable: Decodable,
    }

    impl FolderRun {
        /// Whether the folder runs through an AES coder: then a decode
        /// failure or a CRC mismatch most likely means a wrong password.
        fn encrypted(&self) -> bool {
            matches!(self.decodable, Decodable::NeedsPassword)
        }
    }

    /// Derived AES keys, one cache per open archive (header + folders).
    #[cfg(feature = "sevenz-aes")]
    type Keys = RefCell<crate::fs::archive::sevenz_aes::KeyCache>;
    /// Without AES there is nothing to cache.
    #[cfg(not(feature = "sevenz-aes"))]
    #[derive(Default)]
    struct Keys {
        _none: (),
    }

    /// Per-read decode context: what a coder may need beyond its own
    /// streams. Only the AES coder consults it.
    pub struct DecodeCtx<'p> {
        #[cfg(feature = "sevenz-aes")]
        password: Option<&'p str>,
        #[cfg(feature = "sevenz-aes")]
        keys: &'p Keys,
        #[cfg(not(feature = "sevenz-aes"))]
        _p: std::marker::PhantomData<&'p ()>,
    }

    impl<'p> DecodeCtx<'p> {
        fn new(password: Option<&'p str>, keys: &'p Keys) -> Self {
            #[cfg(feature = "sevenz-aes")]
            return DecodeCtx { password, keys };
            #[cfg(not(feature = "sevenz-aes"))]
            {
                let _ = (password, keys);
                DecodeCtx {
                    _p: std::marker::PhantomData,
                }
            }
        }

        /// Whether an encrypted folder may be decoded with this context.
        fn check_password(&self) -> Result<()> {
            #[cfg(feature = "sevenz-aes")]
            return match self.password {
                Some(_) => Ok(()),
                None => Err(needs_password()),
            };
            #[cfg(not(feature = "sevenz-aes"))]
            Err(Error::Unsupported(NO_AES.into()))
        }
    }

    /// The coder methods this reader knows about.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Method {
        Copy,
        Lzma,
        Lzma2,
        Bzip2,
        Deflate,
        Ppmd,
        Delta,
        Branch(Branch),
        Bcj2,
        Aes,
    }

    /// Single-stream branch-call filters.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Branch {
        X86,
        Ppc,
        Ia64,
        Arm,
        ArmThumb,
        Sparc,
        Arm64,
        RiscV,
    }

    impl Method {
        /// Map a 7z coder ID (7-Zip's `Methods.txt`) to a method. The branch
        /// filters have both the long `03 03 xx yy` IDs 7-Zip writes and the
        /// short one-byte IDs `Methods.txt` reserves for them.
        fn from_id(id: &[u8]) -> Option<Method> {
            Some(match id {
                [0x00] => Method::Copy,
                [0x21] => Method::Lzma2,
                [0x03, 0x01, 0x01] => Method::Lzma,
                [0x04, 0x02, 0x02] => Method::Bzip2,
                [0x04, 0x01, 0x08] => Method::Deflate,
                [0x03, 0x04, 0x01] => Method::Ppmd,
                [0x03] => Method::Delta,
                [0x03, 0x03, 0x01, 0x03] | [0x04] => Method::Branch(Branch::X86),
                [0x03, 0x03, 0x01, 0x1B] => Method::Bcj2,
                [0x03, 0x03, 0x02, 0x05] | [0x05] => Method::Branch(Branch::Ppc),
                [0x03, 0x03, 0x04, 0x01] | [0x06] => Method::Branch(Branch::Ia64),
                [0x03, 0x03, 0x05, 0x01] | [0x07] => Method::Branch(Branch::Arm),
                [0x03, 0x03, 0x07, 0x01] | [0x08] => Method::Branch(Branch::ArmThumb),
                [0x03, 0x03, 0x08, 0x05] | [0x09] => Method::Branch(Branch::Sparc),
                [0x0A] => Method::Branch(Branch::Arm64),
                [0x0B] => Method::Branch(Branch::RiscV),
                [0x06, 0xF1, 0x07, 0x01] => Method::Aes,
                _ => return None,
            })
        }

        /// Number of input (packed-side) streams the coder takes.
        fn num_inputs(self) -> u64 {
            match self {
                Method::Bcj2 => 4,
                _ => 1,
            }
        }
    }

    /// A file's location: folder + byte slice within the folder output.
    #[derive(Clone)]
    pub struct FileLoc {
        pub folder: usize,
        pub off: u64,
        pub len: u64,
        /// The file's CRC-32, checked once it has been read to the end.
        pub crc: Option<u32>,
    }

    pub enum Entry {
        File(FileLoc),
        Unsupported(String),
        /// A symlink: its data stream is the target (or why that stream
        /// cannot be decoded).
        Symlink(std::result::Result<FileLoc, String>),
    }

    pub enum Lookup {
        File(FileLoc),
        Unsupported(String),
        NotRegular,
    }

    pub struct Inner {
        folders: Vec<FolderRun>,
        files: HashMap<String, Entry>,
        #[cfg(feature = "sevenz-aes")]
        password: Option<String>,
        keys: Keys,
    }

    pub struct Parsed {
        pub index: ArchiveIndex,
        pub inner: Inner,
    }

    // ─── byte-cursor with the 7z number / bitvector primitives ──────────────

    struct Cur<'a> {
        b: &'a [u8],
        p: usize,
    }
    impl<'a> Cur<'a> {
        fn new(b: &'a [u8]) -> Self {
            Cur { b, p: 0 }
        }
        fn byte(&mut self) -> Result<u8> {
            let v = *self
                .b
                .get(self.p)
                .ok_or_else(|| Error::InvalidImage("7z: truncated header".into()))?;
            self.p += 1;
            Ok(v)
        }
        fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
            let s = self
                .p
                .checked_add(n)
                .and_then(|end| self.b.get(self.p..end))
                .ok_or_else(|| Error::InvalidImage("7z: truncated header field".into()))?;
            self.p += n;
            Ok(s)
        }
        /// 7z variable-length number (REAL_UINT64).
        fn num(&mut self) -> Result<u64> {
            let first = self.byte()?;
            let mut mask = 0x80u8;
            let mut val = 0u64;
            for i in 0..8 {
                if first & mask == 0 {
                    val |= ((first & (mask.wrapping_sub(1))) as u64) << (8 * i);
                    return Ok(val);
                }
                val |= (self.byte()? as u64) << (8 * i);
                mask >>= 1;
            }
            Ok(val)
        }
        fn usize_num(&mut self) -> Result<usize> {
            let n = self.num()?;
            usize::try_from(n).map_err(|_| Error::InvalidImage("7z: number too large".into()))
        }
        /// Bytes left in the header buffer after the cursor.
        fn remaining(&self) -> usize {
            self.b.len().saturating_sub(self.p)
        }
        /// Read a count and reject it if it could not possibly be backed by
        /// the header bytes that remain. Each counted element consumes at
        /// least one further header byte (a `num()` is ≥1 byte, a coder is
        /// ≥1 byte, …), so a count exceeding the remaining length is an
        /// attacker-inflated value and would only drive a huge allocation.
        fn bounded_count(&mut self) -> Result<usize> {
            let n = self.usize_num()?;
            if n > self.remaining() {
                return Err(Error::InvalidImage("7z: count exceeds header size".into()));
            }
            Ok(n)
        }
        /// Read a bit vector of `n` bits (MSB first within each byte).
        fn bits(&mut self, n: usize) -> Result<Vec<bool>> {
            // A bitvector of n bits is backed by ceil(n/8) header bytes;
            // reject an inflated count before allocating n bools.
            if n.div_ceil(8) > self.remaining() {
                return Err(Error::InvalidImage(
                    "7z: bitvector exceeds header size".into(),
                ));
            }
            let mut out = Vec::with_capacity(n);
            let mut cur = 0u8;
            let mut mask = 0u8;
            for _ in 0..n {
                if mask == 0 {
                    cur = self.byte()?;
                    mask = 0x80;
                }
                out.push(cur & mask != 0);
                mask >>= 1;
            }
            Ok(out)
        }
    }

    fn read_at(dev: &mut dyn BlockDevice, off: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        dev.read_at(off, &mut buf)?;
        Ok(buf)
    }

    // ─── StreamsInfo parsing ────────────────────────────────────────────────

    struct StreamsInfo {
        pack_pos: u64,
        pack_sizes: Vec<u64>,
        folders: Vec<Folder>,
    }

    fn parse_streams_info(c: &mut Cur) -> Result<StreamsInfo> {
        let mut pack_pos = 0u64;
        let mut pack_sizes = Vec::new();
        let mut folders: Vec<Folder> = Vec::new();

        let mut id = c.byte()?;
        if id == K_PACK_INFO {
            pack_pos = c.num()?;
            let n = c.bounded_count()?;
            loop {
                let pid = c.byte()?;
                if pid == K_SIZE {
                    pack_sizes = (0..n).map(|_| c.num()).collect::<Result<_>>()?;
                } else if pid == 0 {
                    break;
                } else {
                    // skip kCRC etc. inside packinfo — not expected, bail.
                    return Err(Error::InvalidImage(
                        "7z: unexpected packinfo property".into(),
                    ));
                }
            }
            id = c.byte()?;
        }
        if id == K_UNPACK_INFO {
            let fid = c.byte()?;
            if fid != K_FOLDER {
                return Err(Error::InvalidImage("7z: expected kFolder".into()));
            }
            let num_folders = c.bounded_count()?;
            let external = c.byte()?;
            if external != 0 {
                return Err(Error::Unsupported(
                    "7z: external folder definitions not supported".into(),
                ));
            }
            for _ in 0..num_folders {
                folders.push(parse_folder(c)?);
            }
            // kCodersUnpackSize: one size per output stream across all folders.
            let usid = c.byte()?;
            if usid != K_CODERS_UNPACK_SIZE {
                return Err(Error::InvalidImage("7z: expected kCodersUnpackSize".into()));
            }
            for f in folders.iter_mut() {
                let n_out = f.total_out() as usize;
                // Each output size is a `num()` consuming ≥1 header byte.
                if n_out > c.remaining() {
                    return Err(Error::InvalidImage(
                        "7z: coder unpack-size count exceeds header size".into(),
                    ));
                }
                f.unpack_sizes = (0..n_out).map(|_| c.num()).collect::<Result<_>>()?;
            }
            // Optional kCRC then kEnd.
            loop {
                let pid = c.byte()?;
                if pid == 0 {
                    break;
                } else if pid == K_CRC {
                    let crcs = read_digests(c, folders.len())?;
                    for (f, crc) in folders.iter_mut().zip(crcs) {
                        f.unpack_crc = crc;
                    }
                } else {
                    return Err(Error::InvalidImage(
                        "7z: unexpected unpackinfo property".into(),
                    ));
                }
            }
            id = c.byte()?;
        }

        // Default: one substream per folder, sized to the folder's unpack
        // size, its CRC the folder's.
        for f in folders.iter_mut() {
            f.num_substreams = 1;
            f.substream_sizes = vec![f.unpack_size()];
            f.substream_crcs = vec![f.unpack_crc];
        }

        if id == K_SUBSTREAMS_INFO {
            parse_substreams_info(c, &mut folders)?;
            id = c.byte()?;
        }
        if id != 0 {
            return Err(Error::InvalidImage(
                "7z: expected kEnd of StreamsInfo".into(),
            ));
        }
        Ok(StreamsInfo {
            pack_pos,
            pack_sizes,
            folders,
        })
    }

    fn parse_folder(c: &mut Cur) -> Result<Folder> {
        let num_coders = c.bounded_count()?;
        if num_coders == 0 || num_coders > MAX_CODERS {
            return Err(Error::InvalidImage(format!(
                "7z: folder declares {num_coders} coders"
            )));
        }
        let mut coders = Vec::with_capacity(num_coders);
        for _ in 0..num_coders {
            let flag = c.byte()?;
            let id_size = (flag & 0x0F) as usize;
            let id = c.bytes(id_size)?.to_vec();
            let (n_in, n_out) = if flag & 0x10 != 0 {
                (c.num()?, c.num()?)
            } else {
                (1, 1)
            };
            if n_in > MAX_FOLDER_STREAMS || n_out > MAX_FOLDER_STREAMS {
                return Err(Error::InvalidImage(
                    "7z: coder declares too many streams".into(),
                ));
            }
            let attr = if flag & 0x20 != 0 {
                let ps = c.usize_num()?;
                c.bytes(ps)?.to_vec()
            } else {
                Vec::new()
            };
            coders.push(Coder {
                id,
                n_in,
                n_out,
                attr,
            });
        }
        // Per-coder counts are capped above, so these sums cannot overflow
        // (64 coders × 64 streams).
        let total_out: u64 = coders.iter().map(|c| c.n_out).sum();
        let total_in: u64 = coders.iter().map(|c| c.n_in).sum();
        if total_in > MAX_FOLDER_STREAMS || total_out > MAX_FOLDER_STREAMS {
            return Err(Error::InvalidImage(
                "7z: folder declares too many streams".into(),
            ));
        }
        // A folder with no output streams is malformed; the bind-pair count
        // is `total_out - 1`, which would underflow (panic in debug) here.
        if total_out == 0 {
            return Err(Error::InvalidImage(
                "7z: folder has no output streams".into(),
            ));
        }
        let num_bind_pairs = total_out - 1;
        // Each bind pair is two `num()`s (≥1 byte each); reject an inflated
        // count before looping over attacker-controlled iterations.
        if num_bind_pairs > c.remaining() as u64 {
            return Err(Error::InvalidImage(
                "7z: bind-pair count exceeds header size".into(),
            ));
        }
        let mut bind_pairs = Vec::with_capacity(num_bind_pairs as usize);
        for _ in 0..num_bind_pairs {
            let in_index = c.num()?;
            let out_index = c.num()?;
            bind_pairs.push((in_index, out_index));
        }
        let num_packed = total_in.checked_sub(num_bind_pairs).ok_or_else(|| {
            Error::InvalidImage("7z: bind pairs exceed coder input streams".into())
        })?;
        if num_packed == 0 {
            return Err(Error::InvalidImage(
                "7z: folder has no packed stream".into(),
            ));
        }
        let packed = if num_packed == 1 {
            // Implicit: the one input stream no bind pair feeds. (If there
            // is none, `u64::MAX` keeps the pack accounting right and the
            // graph check below rejects the folder.)
            let free = (0..total_in).find(|i| !bind_pairs.iter().any(|bp| bp.0 == *i));
            vec![free.unwrap_or(u64::MAX)]
        } else {
            (0..num_packed).map(|_| c.num()).collect::<Result<_>>()?
        };
        let graph = check_graph(&coders, &bind_pairs, &packed);
        Ok(Folder {
            coders,
            bind_pairs,
            packed,
            unpack_sizes: Vec::new(),
            graph,
            unpack_crc: None,
            num_substreams: 1,
            substream_sizes: Vec::new(),
            substream_crcs: Vec::new(),
        })
    }

    /// First folder-wide input-stream index of each coder.
    fn in_bases(coders: &[Coder]) -> Vec<u64> {
        let mut acc = 0u64;
        coders
            .iter()
            .map(|c| {
                let base = acc;
                acc += c.n_in;
                base
            })
            .collect()
    }

    /// Validate a folder's coder graph (7zFormat.txt: coders, bind pairs,
    /// packed streams) and return its main output stream index.
    ///
    /// Requires every coder to have exactly one output (all real 7z coders
    /// do, and 7-Zip itself refuses anything else), so an output-stream
    /// index is also a coder index. Then: every bind pair and packed-stream
    /// index is in range and used once, exactly one output is unbound, and
    /// following bind pairs from that output reaches every coder without a
    /// cycle — which also bounds the reader-construction recursion by the
    /// coder count.
    fn check_graph(
        coders: &[Coder],
        bind_pairs: &[(u64, u64)],
        packed: &[u64],
    ) -> std::result::Result<usize, String> {
        if let Some(c) = coders.iter().find(|c| c.n_out != 1) {
            return Err(format!(
                "7z: coder {} with {} output streams not supported",
                hex(&c.id),
                c.n_out
            ));
        }
        let total_in: u64 = coders.iter().map(|c| c.n_in).sum();
        let total_out = coders.len() as u64;
        let mut in_used = vec![false; total_in as usize];
        let mut out_used = vec![false; total_out as usize];
        for &(i, o) in bind_pairs {
            if i >= total_in || o >= total_out {
                return Err("7z: bind pair stream index out of range".into());
            }
            if in_used[i as usize] || out_used[o as usize] {
                return Err("7z: stream bound twice in folder".into());
            }
            in_used[i as usize] = true;
            out_used[o as usize] = true;
        }
        for &p in packed {
            if p >= total_in || in_used[p as usize] {
                return Err("7z: bad packed stream index in folder".into());
            }
            in_used[p as usize] = true;
        }
        let mut unbound = (0..total_out as usize).filter(|&o| !out_used[o]);
        let main = match (unbound.next(), unbound.next()) {
            (Some(m), None) => m,
            _ => return Err("7z: folder has no single main output stream".into()),
        };
        // Walk the graph from the main coder; every coder must be reached
        // exactly once.
        let bases = in_bases(coders);
        let mut seen = vec![false; coders.len()];
        let mut stack = vec![main];
        while let Some(ci) = stack.pop() {
            if std::mem::replace(&mut seen[ci], true) {
                return Err("7z: folder coder graph has a cycle".into());
            }
            for k in 0..coders[ci].n_in {
                let in_index = bases[ci] + k;
                if let Some(&(_, o)) = bind_pairs.iter().find(|bp| bp.0 == in_index) {
                    stack.push(o as usize);
                }
            }
        }
        if seen.iter().any(|s| !s) {
            return Err("7z: folder coder graph is disconnected".into());
        }
        Ok(main)
    }

    fn parse_substreams_info(c: &mut Cur, folders: &mut [Folder]) -> Result<()> {
        let mut id = c.byte()?;
        if id == K_NUM_UNPACK_STREAM {
            for f in folders.iter_mut() {
                let n = c.num()?;
                // Each substream beyond the first costs a `num()` size entry
                // (≥1 header byte); reject a wildly inflated count up front so
                // the later `with_capacity(n)` can't be driven to OOM.
                if n > c.remaining() as u64 + 1 {
                    return Err(Error::InvalidImage(
                        "7z: substream count exceeds header size".into(),
                    ));
                }
                f.num_substreams = n;
            }
            id = c.byte()?;
        }
        // kSize: for each folder with >1 substream, all-but-last sizes; the
        // last is the remainder of the folder's unpack size.
        // (When num_substreams == 1, the single size IS the folder size.)
        for f in folders.iter_mut() {
            let total = f.unpack_size();
            let n = f.num_substreams;
            if n == 0 {
                f.substream_sizes = Vec::new();
                f.substream_crcs = Vec::new();
                continue;
            }
            let mut sizes = Vec::with_capacity(n as usize);
            let mut sum = 0u64;
            if id == K_SIZE {
                for _ in 0..n - 1 {
                    let s = c.num()?;
                    sum = sum.checked_add(s).ok_or_else(|| {
                        Error::InvalidImage("7z: substream sizes overflow".into())
                    })?;
                    sizes.push(s);
                }
            }
            sizes.push(total.saturating_sub(sum));
            f.substream_sizes = sizes;
            // A lone substream is the whole folder: it inherits the folder
            // CRC, which the digest list below then leaves out.
            f.substream_crcs = if n == 1 {
                vec![f.unpack_crc]
            } else {
                vec![None; n as usize]
            };
        }
        if id == K_SIZE {
            id = c.byte()?;
        }
        // An optional kCRC then kEnd. The digests cover, in order, every
        // substream whose CRC is not already known from its folder.
        loop {
            if id == 0 {
                break;
            } else if id == K_CRC {
                let unknown = |f: &Folder| !(f.num_substreams == 1 && f.unpack_crc.is_some());
                let total: usize = folders
                    .iter()
                    .filter(|f| unknown(f))
                    .map(|f| f.num_substreams as usize)
                    .sum();
                let mut crcs = read_digests(c, total)?.into_iter();
                for f in folders.iter_mut().filter(|f| unknown(f)) {
                    for slot in f.substream_crcs.iter_mut() {
                        *slot = crcs.next().flatten();
                    }
                }
            } else {
                return Err(Error::InvalidImage(
                    "7z: unexpected substreams property".into(),
                ));
            }
            id = c.byte()?;
        }
        Ok(())
    }

    /// A 7z digest list: a "defined" bit vector (or an all-defined byte)
    /// over `n` streams, then a little-endian CRC-32 per defined stream.
    fn read_digests(c: &mut Cur, n: usize) -> Result<Vec<Option<u32>>> {
        // Check the all-defined case before allocating `n` flags: each
        // defined stream costs four header bytes.
        let all = c.byte()? != 0;
        if all && n > c.remaining() / 4 {
            return Err(Error::InvalidImage("7z: digests exceed header size".into()));
        }
        let defined = if all { vec![true; n] } else { c.bits(n)? };
        let ndef = defined.iter().filter(|&&d| d).count();
        if ndef > c.remaining() / 4 {
            return Err(Error::InvalidImage("7z: digests exceed header size".into()));
        }
        defined
            .into_iter()
            .map(|d| {
                Ok(if d {
                    Some(u32::from_le_bytes(c.bytes(4)?.try_into().unwrap()))
                } else {
                    None
                })
            })
            .collect()
    }

    // ─── folder decode: coder graph → reader pipeline ───────────────────────

    /// The device, shared by the readers of a folder's packed streams (BCJ2
    /// folders read four packed streams side by side).
    type SharedDev<'a> = Rc<RefCell<&'a mut dyn BlockDevice>>;

    /// Reads exactly one packed stream: `remaining` bytes at `offset`,
    /// through `read_at` on the shared device.
    struct PackReader<'a> {
        dev: SharedDev<'a>,
        offset: u64,
        remaining: u64,
    }

    impl Read for PackReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.remaining == 0 || buf.is_empty() {
                return Ok(0);
            }
            let want = (buf.len() as u64).min(self.remaining) as usize;
            self.dev
                .borrow_mut()
                .read_at(self.offset, &mut buf[..want])
                .map_err(io::Error::other)?;
            self.offset += want as u64;
            self.remaining -= want as u64;
            Ok(want)
        }
    }

    /// Build a reader over a folder's whole decompressed output (its main
    /// output stream), streaming: each coder pulls from its inputs on
    /// demand, nothing is buffered beyond the codecs' own windows.
    fn folder_output_reader<'a>(
        dev: &'a mut dyn BlockDevice,
        run: &FolderRun,
        ctx: &DecodeCtx,
    ) -> Result<Box<dyn Read + 'a>> {
        match &run.decodable {
            Decodable::Yes => {}
            Decodable::NeedsPassword => ctx.check_password()?,
            Decodable::No(reason) => return Err(Error::Unsupported(reason.clone())),
        }
        let dev: SharedDev<'a> = Rc::new(RefCell::new(dev));
        coder_output(&dev, run, run.main_out, ctx)
    }

    /// Reader over coder `ci`'s (single) output stream: its inputs are the
    /// outputs of the coders bound to them, or packed streams. The graph was
    /// validated acyclic with ≤ [`MAX_CODERS`] coders, so the recursion is
    /// bounded.
    fn coder_output<'a>(
        dev: &SharedDev<'a>,
        run: &FolderRun,
        ci: usize,
        ctx: &DecodeCtx,
    ) -> Result<Box<dyn Read + 'a>> {
        let coder = &run.coders[ci];
        let mut inputs: Vec<Box<dyn Read + 'a>> = Vec::with_capacity(coder.n_in as usize);
        for k in 0..coder.n_in {
            let in_index = run.in_base[ci] + k;
            if let Some(&(_, out)) = run.bind_pairs.iter().find(|bp| bp.0 == in_index) {
                inputs.push(coder_output(dev, run, out as usize, ctx)?);
            } else {
                let j = run
                    .packed
                    .iter()
                    .position(|&p| p == in_index)
                    .ok_or_else(|| Error::InvalidImage("7z: unbound coder input".into()))?;
                let (offset, len) = run.packs[j];
                inputs.push(Box::new(PackReader {
                    dev: Rc::clone(dev),
                    offset,
                    remaining: len,
                }));
            }
        }
        let out_size = run.unpack_sizes[ci];
        let r = build_coder(coder, inputs, out_size, ctx)?;
        // Each coder yields exactly its declared output size: a codec that
        // runs past it is cut off, one that stops short is an error.
        Ok(Box::new(LimitReader {
            inner: r,
            remaining: out_size,
        }))
    }

    /// Wrap a compcol decoder as a reader over `input`.
    fn dec<'a, D: compcol::Decoder + 'a>(input: Box<dyn Read + 'a>, d: D) -> Box<dyn Read + 'a> {
        Box::new(compcol::io::DecoderReader::new(input, d))
    }

    /// Construct one coder's decoder over its input streams.
    ///
    /// This is the per-coder hook: anything a coder needs beyond its own
    /// streams and properties comes from `ctx` (only the AES coder, which
    /// wants the password and the archive's key cache).
    fn build_coder<'a>(
        coder: &Coder,
        inputs: Vec<Box<dyn Read + 'a>>,
        out_size: u64,
        ctx: &DecodeCtx,
    ) -> Result<Box<dyn Read + 'a>> {
        let method = Method::from_id(&coder.id).ok_or_else(|| {
            Error::Unsupported(format!("7z: coder {} not supported", hex(&coder.id)))
        })?;
        if inputs.len() as u64 != method.num_inputs() {
            return Err(Error::InvalidImage(format!(
                "7z: coder {} has {} inputs",
                hex(&coder.id),
                inputs.len()
            )));
        }
        let attr = coder.attr.as_slice();
        let mut inputs = inputs.into_iter();
        let input = inputs.next().expect("every coder has an input");
        Ok(match method {
            Method::Copy => input,
            // LZMA: synthesize a `.lzma`-alone header (5 props + 8-byte size)
            // from the coder attributes + the coder's unpack size.
            Method::Lzma => {
                if attr.len() < 5 {
                    return Err(Error::InvalidImage("7z: LZMA props too short".into()));
                }
                // No match can reach before the start of the stream, so a
                // declared dictionary larger than the output is never used:
                // clamp it so the decoder's dictionary cap judges the data
                // actually there.
                let dict = u32::from_le_bytes(attr[1..5].try_into().unwrap());
                let dict = clamp_dict(dict as u64, out_size) as u32;
                let mut header = Vec::with_capacity(13);
                header.push(attr[0]);
                header.extend_from_slice(&dict.to_le_bytes());
                header.extend_from_slice(&out_size.to_le_bytes());
                let framed = io::Cursor::new(header).chain(input);
                dec(Box::new(framed), compcol::lzma::Lzma::decoder())
            }
            Method::Lzma2 => {
                let &[code, ..] = attr else {
                    return Err(Error::InvalidImage("7z: LZMA2 props missing".into()));
                };
                let dict = clamp_dict(lzma2_dict_size(code)?, out_size);
                let cfg = compcol::lzma2::DecoderConfig::with_dict_size(
                    usize::try_from(dict).unwrap_or(usize::MAX),
                );
                dec(input, compcol::lzma2::Lzma2::decoder_with(cfg))
            }
            Method::Bzip2 => dec(input, compcol::bzip2::Bzip2::decoder()),
            Method::Deflate => dec(input, compcol::deflate::Deflate::decoder()),
            Method::Ppmd => {
                if attr.len() < 5 {
                    return Err(Error::InvalidImage("7z: PPMd props too short".into()));
                }
                let order = attr[0];
                let mem = u32::from_le_bytes(attr[1..5].try_into().unwrap());
                // compcol's PPMd framing names the model size in whole MiB
                // (1..=255); 7-Zip shrinks the model for small inputs (to
                // e.g. 2^17 bytes), which that framing cannot express.
                let mem_mb = mem >> 20;
                if mem & 0xF_FFFF != 0 || !(1..=255).contains(&mem_mb) {
                    return Err(Error::Unsupported(format!(
                        "7z: PPMd model size of {mem} bytes not supported \
                         (decoder takes whole MiB, 1..=255)"
                    )));
                }
                // compcol decodes a PPMd stream whole into memory and caps
                // that at 64 MiB.
                if out_size > PPMD_MAX_OUTPUT {
                    return Err(Error::Unsupported(
                        "7z: PPMd folders over 64 MiB not supported".into(),
                    ));
                }
                let mut header = Vec::with_capacity(11);
                header.extend_from_slice(&[order, mem_mb as u8, 0]);
                header.extend_from_slice(&out_size.to_le_bytes());
                let framed = io::Cursor::new(header).chain(input);
                dec(Box::new(framed), compcol::ppmd::Ppmd::decoder())
            }
            Method::Delta => {
                let &[d] = attr else {
                    return Err(Error::InvalidImage("7z: Delta props must be 1 byte".into()));
                };
                dec(input, compcol::delta::Decoder::new(d as usize + 1))
            }
            Method::Branch(arch) => {
                use compcol::bcj;
                let start_offset = match *attr {
                    [] => 0,
                    [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
                    _ => {
                        return Err(Error::InvalidImage(
                            "7z: branch filter props must be 0 or 4 bytes".into(),
                        ));
                    }
                };
                let cfg = bcj::Config { start_offset };
                match arch {
                    Branch::X86 => dec(input, bcj::X86Decoder::new(cfg)),
                    Branch::Ppc => dec(input, bcj::PpcDecoder::new(cfg)),
                    Branch::Ia64 => dec(input, bcj::Ia64Decoder::new(cfg)),
                    Branch::Arm => dec(input, bcj::ArmDecoder::new(cfg)),
                    Branch::ArmThumb => dec(input, bcj::ArmThumbDecoder::new(cfg)),
                    Branch::Sparc => dec(input, bcj::SparcDecoder::new(cfg)),
                    Branch::Arm64 => dec(input, bcj::Arm64Decoder::new(cfg)),
                    Branch::RiscV => dec(input, bcj::RiscVDecoder::new(cfg)),
                }
            }
            Method::Bcj2 => {
                let mut next = || inputs.next().expect("BCJ2 has four inputs");
                let (call, jump, rc) = (next(), next(), next());
                Box::new(Bcj2Reader::new(input, call, jump, rc, out_size))
            }
            // 7zAES: AES-256-CBC over the packed stream. The plaintext is
            // zero-padded to a whole block; `coder_output` cuts it to the
            // coder's unpack size.
            #[cfg(feature = "sevenz-aes")]
            Method::Aes => {
                use crate::fs::archive::sevenz_aes;
                let pw = ctx.password.ok_or_else(needs_password)?;
                let props = sevenz_aes::AesProps::parse(attr)?;
                let key = ctx.keys.borrow_mut().key(&props, pw)?;
                Box::new(sevenz_aes::decrypt_reader(input, key, props.iv()))
            }
            #[cfg(not(feature = "sevenz-aes"))]
            Method::Aes => {
                let _ = (ctx, input);
                return Err(Error::Unsupported(NO_AES.into()));
            }
        })
    }

    /// Largest PPMd folder compcol will decode (it buffers the whole output).
    const PPMD_MAX_OUTPUT: u64 = 64 << 20;

    /// The dictionary size a 7z LZMA2 property byte encodes (the same code
    /// as xz's LZMA2 filter property): `2^(n/2 + 12)` or `3·2^(n/2 + 11)`,
    /// 40 meaning 4 GiB − 1.
    fn lzma2_dict_size(code: u8) -> Result<u64> {
        match code {
            0..=39 => Ok((2 | (code as u64 & 1)) << (code / 2 + 11)),
            40 => Ok(u32::MAX as u64),
            _ => Err(Error::InvalidImage(format!(
                "7z: bad LZMA2 dictionary property {code}"
            ))),
        }
    }

    /// Clamp a declared dictionary size to the stream's output size (never
    /// below the 4 KiB format minimum).
    fn clamp_dict(dict: u64, out_size: u64) -> u64 {
        dict.min(out_size.max(4096))
    }

    /// One input stream read a byte at a time through a buffer.
    struct ByteSrc<'a> {
        inner: Box<dyn Read + 'a>,
        buf: Box<[u8]>,
        pos: usize,
        len: usize,
        what: &'static str,
    }

    impl<'a> ByteSrc<'a> {
        fn new(inner: Box<dyn Read + 'a>, what: &'static str) -> Self {
            Self {
                inner,
                buf: vec![0u8; 16 * 1024].into_boxed_slice(),
                pos: 0,
                len: 0,
                what,
            }
        }

        fn byte(&mut self) -> io::Result<u8> {
            while self.pos == self.len {
                match self.inner.read(&mut self.buf) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("7z: BCJ2 {} stream truncated", self.what),
                        ));
                    }
                    Ok(n) => {
                        self.pos = 0;
                        self.len = n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            Ok(b)
        }
    }

    /// Streaming BCJ2 decoder (7-Zip method `0303011B`): recombines the
    /// x86 code split across four streams.
    ///
    /// * **main** carries every byte except the 4-byte operands of the
    ///   converted branches;
    /// * **call** / **jump** carry those operands for `E8` (CALL) and for
    ///   `E9` / `0F 8x` (JMP / Jcc), as big-endian absolute addresses;
    /// * **rc** is a range-coded bit per branch candidate saying whether it
    ///   was converted, with an adaptive probability per opcode kind
    ///   (`0F 8x`, `E9`, and `E8` keyed by the byte before it).
    ///
    /// A converted operand is restored as `absolute − (position after the
    /// operand)`, little-endian. A candidate that is the very last output
    /// byte carries no bit. compcol's `bcj2::decode` works on whole slices
    /// only; this does the same job in O(1) memory per stream.
    struct Bcj2Reader<'a> {
        main: ByteSrc<'a>,
        call: ByteSrc<'a>,
        jump: ByteSrc<'a>,
        rc: ByteSrc<'a>,
        rc_started: bool,
        range: u32,
        code: u32,
        probs: [u16; 2 + 256],
        prev: u8,
        pos: u64,
        out_size: u64,
        operand: [u8; 4],
        operand_at: usize,
    }

    impl<'a> Bcj2Reader<'a> {
        fn new(
            main: Box<dyn Read + 'a>,
            call: Box<dyn Read + 'a>,
            jump: Box<dyn Read + 'a>,
            rc: Box<dyn Read + 'a>,
            out_size: u64,
        ) -> Self {
            Self {
                main: ByteSrc::new(main, "main"),
                call: ByteSrc::new(call, "call"),
                jump: ByteSrc::new(jump, "jump"),
                rc: ByteSrc::new(rc, "rc"),
                rc_started: false,
                range: 0,
                code: 0,
                probs: [1024; 2 + 256],
                prev: 0,
                pos: 0,
                out_size,
                operand: [0; 4],
                operand_at: 4,
            }
        }

        /// Decode one bit with the adaptive probability `probs[idx]` (11-bit
        /// probabilities, shift-5 adaptation, normalised before each bit).
        fn bit(&mut self, idx: usize) -> io::Result<bool> {
            if !self.rc_started {
                // Five priming bytes; the first only fills the coder's
                // carry slot and is always 0 from a real encoder.
                self.rc.byte()?;
                for _ in 0..4 {
                    self.code = (self.code << 8) | self.rc.byte()? as u32;
                }
                self.range = u32::MAX;
                self.rc_started = true;
            }
            if self.range < 1 << 24 {
                self.range <<= 8;
                self.code = (self.code << 8) | self.rc.byte()? as u32;
            }
            let p = self.probs[idx] as u32;
            let bound = (self.range >> 11) * p;
            if self.code < bound {
                self.range = bound;
                self.probs[idx] = (p + ((2048 - p) >> 5)) as u16;
                Ok(false)
            } else {
                self.range -= bound;
                self.code -= bound;
                self.probs[idx] = (p - (p >> 5)) as u16;
                Ok(true)
            }
        }
    }

    impl Read for Bcj2Reader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut n = 0;
            while n < buf.len() {
                if self.operand_at < 4 {
                    buf[n] = self.operand[self.operand_at];
                    self.operand_at += 1;
                    n += 1;
                    continue;
                }
                if self.pos == self.out_size {
                    break;
                }
                let b = self.main.byte()?;
                buf[n] = b;
                n += 1;
                self.pos += 1;
                let prev = std::mem::replace(&mut self.prev, b);
                let idx = match b {
                    0xE8 => 2 + prev as usize,
                    0xE9 => 1,
                    0x80..=0x8F if prev == 0x0F => 0,
                    _ => continue,
                };
                if self.pos == self.out_size || !self.bit(idx)? {
                    continue;
                }
                if self.out_size - self.pos < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "7z: BCJ2 branch operand runs past the end",
                    ));
                }
                let src = if b == 0xE8 {
                    &mut self.call
                } else {
                    &mut self.jump
                };
                let mut abs = 0u32;
                for _ in 0..4 {
                    abs = (abs << 8) | src.byte()? as u32;
                }
                // Positions are modular 32-bit, as the format defines.
                let dest = abs.wrapping_sub((self.pos as u32).wrapping_add(4));
                self.operand = dest.to_le_bytes();
                self.operand_at = 0;
                self.pos += 4;
                self.prev = (dest >> 24) as u8;
            }
            Ok(n)
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A BCJ2 decoder over in-memory streams (tests only).
    #[cfg(test)]
    pub fn bcj2_reader_for_test(
        main: Vec<u8>,
        call: Vec<u8>,
        jump: Vec<u8>,
        rc: Vec<u8>,
        out_size: u64,
    ) -> impl Read {
        let b = |v: Vec<u8>| -> Box<dyn Read> { Box::new(io::Cursor::new(v)) };
        Bcj2Reader::new(b(main), b(call), b(jump), b(rc), out_size)
    }

    impl Inner {
        /// Hex coder IDs of every folder, in header order (tests only).
        #[cfg(test)]
        pub fn folder_coder_ids(&self) -> Vec<Vec<String>> {
            self.folders
                .iter()
                .map(|f| f.coders.iter().map(|c| hex(&c.id)).collect())
                .collect()
        }

        pub fn lookup(&self, path: &Path) -> Result<Lookup> {
            let s = path
                .to_str()
                .ok_or_else(|| Error::InvalidArgument("7z: non-UTF-8 path".into()))?;
            let key = crate::fs::archive::tree::normalise_path(s);
            Ok(match self.files.get(&key) {
                Some(Entry::File(loc)) => Lookup::File(loc.clone()),
                Some(Entry::Unsupported(r)) => Lookup::Unsupported(r.clone()),
                Some(Entry::Symlink(_)) | None => Lookup::NotRegular,
            })
        }

        /// The target of the symlink at `path`, decoded from its data
        /// stream; `None` when `path` is not a symlink with a stream.
        pub fn read_symlink(
            &self,
            dev: &mut dyn BlockDevice,
            path: &Path,
        ) -> Result<Option<std::path::PathBuf>> {
            let Some(key) = path.to_str().map(crate::fs::archive::tree::normalise_path) else {
                return Ok(None);
            };
            let loc = match self.files.get(&key) {
                Some(Entry::Symlink(Ok(loc))) => loc.clone(),
                Some(Entry::Symlink(Err(reason))) => {
                    return Err(Error::Unsupported(reason.clone()));
                }
                _ => return Ok(None),
            };
            if loc.len > MAX_SYMLINK_TARGET {
                return Err(Error::InvalidImage(format!(
                    "7z: symlink {key:?} target is {} bytes (max {MAX_SYMLINK_TARGET})",
                    loc.len
                )));
            }
            let mut raw = Vec::with_capacity(loc.len as usize);
            self.open_file(dev, &loc)?
                .read_to_end(&mut raw)
                .map_err(Error::Io)?;
            let target = String::from_utf8(raw).map_err(|_| {
                Error::InvalidImage(format!("7z: symlink {key:?} target is not UTF-8"))
            })?;
            Ok(Some(target.into()))
        }

        pub fn open_file<'a>(
            &self,
            dev: &'a mut dyn BlockDevice,
            loc: &FileLoc,
        ) -> Result<Box<dyn Read + 'a>> {
            // Zero-length members (kEmptyStream + kEmptyFile) own no folder
            // at all; `loc.folder` is a sentinel there, never an index.
            if loc.len == 0 {
                return Ok(Box::new(io::empty()));
            }
            let run = self
                .folders
                .get(loc.folder)
                .ok_or_else(|| Error::InvalidImage("7z: file references missing folder".into()))?;
            #[cfg(feature = "sevenz-aes")]
            let password = self.password.as_deref();
            #[cfg(not(feature = "sevenz-aes"))]
            let password = None;
            let ctx = DecodeCtx::new(password, &self.keys);
            let encrypted = run.encrypted();
            let mut r = folder_output_reader(dev, run, &ctx)?;
            if let Err(e) = skip_exact(&mut *r, loc.off) {
                return Err(Error::Io(if encrypted && is_decode_failure(&e) {
                    data_wrong_password(&e)
                } else {
                    e
                }));
            }
            let body = CrcReader {
                inner: LimitReader {
                    inner: r,
                    remaining: loc.len,
                },
                remaining: loc.len,
                crc: 0,
                expect: loc.crc,
            };
            Ok(if encrypted {
                Box::new(PasswordGuard { inner: body })
            } else {
                Box::new(body)
            })
        }
    }

    // ─── top-level scan ─────────────────────────────────────────────────────

    pub fn scan(dev: &mut dyn BlockDevice, password: Option<&str>) -> Result<Parsed> {
        let dev_len = dev.total_size();
        let sig = read_at(dev, 0, 32)?;
        if &sig[0..6] != b"7z\xBC\xAF\x27\x1C" {
            return Err(Error::InvalidImage("7z: bad signature".into()));
        }
        if crate::crc::crc32(&sig[12..32]) != u32::from_le_bytes(sig[8..12].try_into().unwrap()) {
            return Err(Error::InvalidImage("7z: start header CRC mismatch".into()));
        }
        let keys = Keys::default();
        let finish = |index: ArchiveIndex, folders, files, keys| Parsed {
            index,
            inner: Inner {
                folders,
                files,
                #[cfg(feature = "sevenz-aes")]
                password: password.map(str::to_owned),
                keys,
            },
        };
        let next_off = u64::from_le_bytes(sig[12..20].try_into().unwrap());
        let next_size = u64::from_le_bytes(sig[20..28].try_into().unwrap());
        let header_at = 32u64
            .checked_add(next_off)
            .ok_or_else(|| Error::InvalidImage("7z: header offset overflow".into()))?;
        if next_size == 0 {
            // Empty archive.
            return Ok(finish(
                ArchiveIndex::new("7z"),
                Vec::new(),
                HashMap::new(),
                keys,
            ));
        }
        // `header_at + next_size` can wrap on a crafted start header; compare
        // against the space left instead so the check cannot be bypassed.
        if header_at > dev_len || next_size > dev_len - header_at {
            return Err(Error::InvalidImage("7z: header past end of file".into()));
        }
        let mut header = read_at(dev, header_at, next_size as usize)?;
        if crate::crc::crc32(&header) != u32::from_le_bytes(sig[28..32].try_into().unwrap()) {
            return Err(Error::InvalidImage("7z: end header CRC mismatch".into()));
        }

        // The end header may be a packed (LZMA, and/or AES-encrypted)
        // `kEncodedHeader`; decode it to recover the real `kHeader` bytes.
        if header.first() == Some(&K_ENCODED_HEADER) {
            let mut c = Cur::new(&header[1..]);
            let si = parse_streams_info(&mut c)?;
            let runs = build_runs(&si, dev_len)?;
            if runs.len() != 1 {
                return Err(Error::Unsupported(
                    "7z: multi-folder encoded header not supported".into(),
                ));
            }
            let run = &runs[0];
            let encrypted = run.encrypted();
            #[cfg(feature = "sevenz-aes")]
            if encrypted && password.is_none() {
                return Err(header_needs_password());
            }
            let ctx = DecodeCtx::new(password, &keys);
            let mut r = folder_output_reader(dev, run, &ctx)?;
            // The folder declares its own unpack size; decoding to that size
            // unbounded is a decompression bomb at open time. Cap the decoded
            // header and reject anything that would exceed the cap.
            let mut decoded = Vec::new();
            match (&mut r)
                .take(MAX_DECODED_HEADER + 1)
                .read_to_end(&mut decoded)
            {
                Ok(_) => {}
                Err(e) if is_decode_failure(&e) => {
                    return Err(header_failure(encrypted, &e.to_string()));
                }
                Err(e) => return Err(Error::Io(e)),
            }
            drop(r);
            if decoded.len() as u64 > MAX_DECODED_HEADER {
                return Err(Error::InvalidImage(
                    "7z: encoded header decodes too large".into(),
                ));
            }
            if let Some(want) = run.unpack_crc
                && crate::crc::crc32(&decoded) != want
            {
                return Err(header_failure(encrypted, "CRC mismatch"));
            }
            header = decoded;
        }

        let mut index = ArchiveIndex::new("7z");
        let mut files: HashMap<String, Entry> = HashMap::new();

        let mut c = Cur::new(&header);
        if c.byte()? != K_HEADER {
            return Err(Error::InvalidImage("7z: expected kHeader".into()));
        }

        let mut streams: Option<StreamsInfo> = None;
        let mut runs: Vec<FolderRun> = Vec::new();

        // Walk the kHeader properties.
        loop {
            let id = c.byte()?;
            match id {
                0 => break,
                K_MAIN_STREAMS_INFO => {
                    let si = parse_streams_info(&mut c)?;
                    runs = build_runs(&si, dev_len)?;
                    streams = Some(si);
                }
                K_FILES_INFO => {
                    build_files(&mut c, streams.as_ref(), &runs, &mut index, &mut files)?;
                }
                _ => {
                    // kArchiveProperties / kAdditionalStreamsInfo etc. — these
                    // appear before the streams we handle; bail rather than
                    // misparse.
                    return Err(Error::Unsupported(format!(
                        "7z: header property {id:#x} not supported"
                    )));
                }
            }
        }

        Ok(finish(index, runs, files, keys))
    }

    /// A packed header that would not decode or failed its CRC: with an
    /// AES coder in the way that is a wrong password, otherwise damage.
    fn header_failure(encrypted: bool, detail: &str) -> Error {
        #[cfg(feature = "sevenz-aes")]
        if encrypted {
            return header_wrong_password(detail);
        }
        let _ = encrypted;
        Error::InvalidImage(format!("7z: packed header: {detail}"))
    }

    /// Whether a read error came from decoding (a codec rejecting its
    /// input, a stream ending short, a CRC mismatch) rather than from the
    /// device: the failures garbage plaintext produces.
    fn is_decode_failure(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
        ) || e.get_ref().is_some_and(|i| i.is::<compcol::Error>())
    }

    /// Precompute each folder's packed-stream locations + decodability.
    fn build_runs(si: &StreamsInfo, dev_len: u64) -> Result<Vec<FolderRun>> {
        let base = 32u64
            .checked_add(si.pack_pos)
            .ok_or_else(|| Error::InvalidImage("7z: pack position overflow".into()))?;
        // Prefix sums of pack sizes give each pack stream's offset.
        let mut pack_off = Vec::with_capacity(si.pack_sizes.len() + 1);
        let mut acc = base;
        pack_off.push(acc);
        for &s in &si.pack_sizes {
            acc = acc
                .checked_add(s)
                .ok_or_else(|| Error::InvalidImage("7z: pack size overflow".into()))?;
            pack_off.push(acc);
        }

        let mut runs = Vec::with_capacity(si.folders.len());
        let mut pack_idx = 0usize;
        for f in &si.folders {
            // This folder's packed streams are the next `packed.len()` pack
            // streams, in order.
            let num_packed = f.packed.len();
            let mut packs = Vec::with_capacity(num_packed);
            let mut missing = false;
            for k in pack_idx..pack_idx + num_packed {
                match (pack_off.get(k), si.pack_sizes.get(k)) {
                    (Some(&off), Some(&len)) => packs.push((off, len)),
                    _ => missing = true,
                }
            }
            pack_idx += num_packed;

            // Cumulative substream offsets within the folder output.
            let mut sub_offsets = Vec::with_capacity(f.substream_sizes.len() + 1);
            let mut o = 0u64;
            sub_offsets.push(0);
            for &s in &f.substream_sizes {
                o = o.saturating_add(s);
                sub_offsets.push(o);
            }

            let decodable = match &f.graph {
                Err(reason) => Decodable::No(reason.clone()),
                Ok(_) if missing => Decodable::No("7z: folder pack stream missing".into()),
                // Pack offsets are prefix sums checked against overflow
                // above, so `off + len` cannot wrap.
                Ok(_) if packs.iter().any(|&(off, len)| off + len > dev_len) => {
                    Decodable::No("7z: folder pack data past end of file".into())
                }
                Ok(_) => coders_decodable(&f.coders),
            };

            runs.push(FolderRun {
                coders: f.coders.clone(),
                in_base: in_bases(&f.coders),
                bind_pairs: f.bind_pairs.clone(),
                packed: f.packed.clone(),
                packs,
                unpack_sizes: f.unpack_sizes.clone(),
                main_out: *f.graph.as_ref().unwrap_or(&0),
                sub_offsets,
                sub_crcs: f.substream_crcs.clone(),
                unpack_crc: f.unpack_crc,
                decodable,
            });
        }
        Ok(runs)
    }

    /// Whether every coder of a (structurally valid) folder is one this
    /// reader can run with the right number of inputs. Coder properties are
    /// checked when the decoder is built.
    fn coders_decodable(coders: &[Coder]) -> Decodable {
        let mut needs_password = false;
        for c in coders {
            let Some(method) = Method::from_id(&c.id) else {
                return Decodable::No(format!("7z: coder {} not supported", hex(&c.id)));
            };
            if c.n_in != method.num_inputs() {
                return Decodable::No(format!(
                    "7z: coder {} declares {} input streams",
                    hex(&c.id),
                    c.n_in
                ));
            }
            needs_password |= method == Method::Aes;
        }
        if needs_password {
            Decodable::NeedsPassword
        } else {
            Decodable::Yes
        }
    }

    /// Parse FilesInfo and map stream-bearing files to folder substreams.
    fn build_files(
        c: &mut Cur,
        streams: Option<&StreamsInfo>,
        runs: &[FolderRun],
        index: &mut ArchiveIndex,
        files: &mut HashMap<String, Entry>,
    ) -> Result<()> {
        let num_files = c.bounded_count()?;
        let mut empty_stream = vec![false; num_files];
        let mut empty_file: Vec<bool> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut meta = FilesMeta {
            mtime: vec![None; num_files],
            atime: vec![None; num_files],
            ctime: vec![None; num_files],
            attrs: vec![None; num_files],
        };

        loop {
            let prop = c.byte()?;
            if prop == 0 {
                break;
            }
            let size = c.usize_num()?;
            // A property's declared size must fit in the header that remains;
            // `c.p + size` must not wrap and must not run past the buffer.
            if size > c.remaining() {
                return Err(Error::InvalidImage(
                    "7z: file property exceeds header size".into(),
                ));
            }
            let end = c.p + size;
            match prop {
                K_EMPTY_STREAM => {
                    empty_stream = c.bits(num_files)?;
                }
                K_EMPTY_FILE => {
                    let n_empty = empty_stream.iter().filter(|&&e| e).count();
                    empty_file = c.bits(n_empty)?;
                }
                K_NAME => {
                    let external = c.byte()?;
                    if external != 0 {
                        return Err(Error::Unsupported(
                            "7z: external names not supported".into(),
                        ));
                    }
                    let n = end.checked_sub(c.p).ok_or_else(|| {
                        Error::InvalidImage("7z: kName property too short".into())
                    })?;
                    let raw = c.bytes(n)?;
                    names = decode_names(raw, num_files)?;
                }
                K_CTIME | K_ATIME | K_MTIME => {
                    if let Some(v) = per_file_values(c, num_files, end, 8)? {
                        let slot = match prop {
                            K_CTIME => &mut meta.ctime,
                            K_ATIME => &mut meta.atime,
                            _ => &mut meta.mtime,
                        };
                        *slot = v.into_iter().map(|t| t.map(filetime_to_unix)).collect();
                    }
                }
                K_WIN_ATTRIBUTES => {
                    if let Some(v) = per_file_values(c, num_files, end, 4)? {
                        meta.attrs = v.into_iter().map(|a| a.map(|a| a as u32)).collect();
                    }
                }
                _ => {
                    // kDummy / kStartPos / …
                    c.bytes(end - c.p)?;
                }
            }
            // Resync to the declared property end (defensive).
            c.p = end;
        }

        if names.len() != num_files {
            return Err(Error::InvalidImage("7z: name count mismatch".into()));
        }

        // Build a flat list of substreams (folder, offset, len) in order.
        struct Sub {
            folder: usize,
            off: u64,
            len: u64,
            crc: Option<u32>,
        }
        let mut subs: Vec<Sub> = Vec::new();
        if let Some(si) = streams {
            for (fi, f) in si.folders.iter().enumerate() {
                let run = &runs[fi];
                for (si2, &len) in f.substream_sizes.iter().enumerate() {
                    subs.push(Sub {
                        folder: fi,
                        off: run.sub_offsets[si2],
                        len,
                        crc: run.sub_crcs.get(si2).copied().flatten(),
                    });
                }
            }
        }

        let mut empty_idx = 0usize;
        let mut sub_idx = 0usize;
        for i in 0..num_files {
            let path = crate::fs::archive::tree::normalise_path(&names[i]);
            // Whether this is a directory, its size, and where its bytes
            // are (or why they cannot be decoded).
            let (is_dir, size, loc) = if empty_stream[i] {
                let is_empty_file = empty_file.get(empty_idx).copied().unwrap_or(false);
                empty_idx += 1;
                let loc = FileLoc {
                    folder: usize::MAX, // never indexed: `len == 0`
                    off: 0,
                    len: 0,
                    crc: None,
                };
                (!is_empty_file, 0, Ok(loc))
            } else {
                let sub = subs
                    .get(sub_idx)
                    .ok_or_else(|| Error::InvalidImage("7z: more files than substreams".into()))?;
                sub_idx += 1;
                let loc = match &runs[sub.folder].decodable {
                    Decodable::No(reason) => Err(reason.clone()),
                    // Decodable, or needs a password: `open_file` reports
                    // the latter per read.
                    _ => Ok(FileLoc {
                        folder: sub.folder,
                        off: sub.off,
                        len: sub.len,
                        crc: sub.crc,
                    }),
                };
                (false, sub.len, loc)
            };
            if path == "/" {
                continue;
            }

            let unix = meta.attrs[i]
                .filter(|a| a & ATTR_UNIX_EXTENSION != 0)
                .map(|a| a >> 16);
            // The empty-stream / empty-file vectors decide what is a
            // directory (as 7-Zip does); the Unix type bits only single out
            // symlinks, whose data stream holds the target.
            let kind = if is_dir {
                EntryKind::Dir
            } else if !empty_stream[i] && unix.is_some_and(|m| m & S_IFMT == S_IFLNK) {
                EntryKind::Symlink
            } else {
                EntryKind::Regular
            };
            let mut e = if kind == EntryKind::Dir {
                ArchiveEntry::dir(path.clone())
            } else {
                ArchiveEntry::regular(
                    path.clone(),
                    crate::fs::archive::DataLocator {
                        offset: 0,
                        compressed_len: 0,
                        uncompressed_len: size,
                        method: crate::fs::archive::Method::Stored,
                        crypto: crate::fs::archive::Crypto::None,
                        crc32: None,
                    },
                )
            };
            e.kind = kind;
            e.mode = entry_mode(kind, meta.attrs[i], unix);
            e.mtime = meta.mtime[i].unwrap_or(0);
            e.atime = meta.atime[i].unwrap_or(0);
            e.ctime = meta.ctime[i].unwrap_or(0);
            match kind {
                EntryKind::Dir => {}
                EntryKind::Symlink => {
                    e.data = None;
                    files.insert(path, Entry::Symlink(loc));
                }
                _ => {
                    let entry = match loc {
                        Ok(loc) => Entry::File(loc),
                        Err(reason) => Entry::Unsupported(reason),
                    };
                    files.insert(path, entry);
                }
            }
            index.push(e);
        }
        Ok(())
    }

    /// Per-file metadata from the FilesInfo time / attribute properties,
    /// one slot per file (`None` = not recorded).
    struct FilesMeta {
        /// Unix seconds.
        mtime: Vec<Option<u64>>,
        atime: Vec<Option<u64>>,
        ctime: Vec<Option<u64>>,
        /// kWinAttributes: Windows bits low, Unix `st_mode` high (0x8000).
        attrs: Vec<Option<u32>>,
    }

    /// A FilesInfo "defined" vector: an all-defined byte, else one bit per
    /// file.
    fn defined_vector(c: &mut Cur, n: usize) -> Result<Vec<bool>> {
        if c.byte()? != 0 {
            Ok(vec![true; n])
        } else {
            c.bits(n)
        }
    }

    /// The per-file values of a kCTime / kATime / kMTime (`width` 8) or
    /// kWinAttributes (`width` 4) property ending at `end`: a defined
    /// vector, the External byte, then one little-endian value per defined
    /// file. `None` when the values live in an additional stream (External),
    /// which no archiver writes; the property is then ignored.
    fn per_file_values(
        c: &mut Cur,
        n: usize,
        end: usize,
        width: usize,
    ) -> Result<Option<Vec<Option<u64>>>> {
        let defined = defined_vector(c, n)?;
        if c.byte()? != 0 {
            return Ok(None);
        }
        let count = defined.iter().filter(|&&d| d).count();
        if count
            .checked_mul(width)
            .is_none_or(|b| b > end.saturating_sub(c.p))
        {
            return Err(Error::InvalidImage(
                "7z: time / attribute values exceed their property".into(),
            ));
        }
        let mut out = Vec::with_capacity(n);
        for d in defined {
            out.push(if d {
                let mut v = [0u8; 8];
                v[..width].copy_from_slice(c.bytes(width)?);
                Some(u64::from_le_bytes(v))
            } else {
                None
            });
        }
        Ok(Some(out))
    }

    /// FILETIME (100 ns ticks since 1601-01-01) → Unix seconds, clamped to
    /// what `FileAttrs` holds: times before 1970 read as the epoch, times
    /// past 2106 as `u32::MAX`.
    fn filetime_to_unix(ft: u64) -> u64 {
        (ft / 10_000_000)
            .saturating_sub(FILETIME_UNIX_OFFSET)
            .min(u64::from(u32::MAX))
    }

    /// Permission bits for an entry: the Unix mode when the attributes carry
    /// one (and it has any permission bits), else 0o755 / 0o644 like zip's
    /// MS-DOS entries, without the write bits when read-only is set.
    fn entry_mode(kind: EntryKind, attrs: Option<u32>, unix: Option<u32>) -> u16 {
        if let Some(m) = unix.map(|m| m & 0o7777).filter(|&m| m != 0) {
            return m as u16;
        }
        let base = match kind {
            EntryKind::Dir => 0o755,
            EntryKind::Symlink => 0o777,
            _ => 0o644,
        };
        if attrs.is_some_and(|a| a & ATTR_READONLY != 0) {
            base & !0o222
        } else {
            base
        }
    }

    /// UTF-16LE, NUL-terminated, back-slash separated names → forward-slash
    /// normalised component strings.
    fn decode_names(raw: &[u8], num_files: usize) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(num_files);
        let mut units: Vec<u16> = Vec::new();
        let mut i = 0;
        while i + 1 < raw.len() {
            let u = u16::from_le_bytes([raw[i], raw[i + 1]]);
            i += 2;
            if u == 0 {
                let s: String = String::from_utf16_lossy(&units)
                    .chars()
                    .map(|ch| if ch == '\\' { '/' } else { ch })
                    .collect();
                out.push(s);
                units.clear();
            } else {
                units.push(u);
            }
        }
        Ok(out)
    }

    /// Read and discard exactly `n` bytes.
    fn skip_exact(r: &mut dyn Read, mut n: u64) -> io::Result<()> {
        let mut scratch = [0u8; 64 * 1024];
        while n > 0 {
            let want = n.min(scratch.len() as u64) as usize;
            let got = match r.read(&mut scratch[..want]) {
                Ok(g) => g,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if got == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "7z: folder stream ended early",
                ));
            }
            n -= got as u64;
        }
        Ok(())
    }

    /// Checks a file's CRC-32 as it streams past: once the last of its
    /// `remaining` bytes has been read, a mismatch fails that read.
    struct CrcReader<R> {
        inner: R,
        remaining: u64,
        crc: u32,
        expect: Option<u32>,
    }
    impl<R: Read> Read for CrcReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            let Some(want) = self.expect else {
                return Ok(n);
            };
            if n == 0 {
                return Ok(0);
            }
            self.crc = crate::crc::crc32_append(self.crc, &buf[..n]);
            self.remaining = self.remaining.saturating_sub(n as u64);
            if self.remaining == 0 && self.crc != want {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "7z: CRC mismatch (stored {want:08x}, computed {:08x})",
                        self.crc
                    ),
                ));
            }
            Ok(n)
        }
    }

    /// Wraps the reader of an encrypted file: decode failures and CRC
    /// mismatches read as a likely wrong password.
    struct PasswordGuard<R> {
        inner: R,
    }
    impl<R: Read> Read for PasswordGuard<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf).map_err(|e| {
                if is_decode_failure(&e) {
                    data_wrong_password(&e)
                } else {
                    e
                }
            })
        }
    }

    /// Caps an owned boxed reader to exactly `remaining` bytes: it stops
    /// there, and an inner stream that ends sooner is an error.
    pub struct LimitReader<'a> {
        inner: Box<dyn Read + 'a>,
        remaining: u64,
    }
    impl Read for LimitReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Ok(0);
            }
            let want = (buf.len() as u64).min(self.remaining) as usize;
            let n = self.inner.read(&mut buf[..want])?;
            if n == 0 && want > 0 {
                // The stream promised `remaining` more bytes; ending here
                // is truncation, not a clean EOF.
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "7z: stream ended before its declared size",
                ));
            }
            self.remaining -= n as u64;
            Ok(n)
        }
    }
}

#[cfg(all(test, feature = "sevenz"))]
mod tests {
    use std::io::Read;
    use std::path::Path;

    use super::*;
    use crate::block::MemoryBackend;

    fn hello() -> Vec<u8> {
        b"Hello, 7z reader!\n".repeat(3)
    }
    fn lorem() -> Vec<u8> {
        b"Lorem ipsum dolor sit amet. ".repeat(40)
    }

    fn dev_from(bytes: &[u8]) -> MemoryBackend {
        let mut dev = MemoryBackend::new(bytes.len().max(1) as u64);
        dev.write_at(0, bytes).unwrap();
        dev
    }

    fn read_file(arc: &[u8], path: &str) -> Result<Vec<u8>> {
        let mut dev = dev_from(arc);
        let mut fs = SevenZFs::open(&mut dev)?;
        let mut r = fs.read_file(&mut dev, Path::new(path))?;
        let mut out = Vec::new();
        r.read_to_end(&mut out).map_err(crate::Error::from)?;
        Ok(out)
    }

    fn names(arc: &[u8]) -> Vec<String> {
        let mut dev = dev_from(arc);
        let mut fs = SevenZFs::open(&mut dev).unwrap();
        fs.list(&mut dev, Path::new("/"))
            .unwrap()
            .iter()
            .map(|e| e.name.clone())
            .collect()
    }

    /// Copy folders with an uncompressed (`-mhc=off`) header.
    #[test]
    fn copy_uncompressed_header() {
        let arc = include_bytes!("testdata/copy_nohc.7z");
        assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
        assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
    }

    /// Copy folders with a compressed (LZMA `kEncodedHeader`) end header —
    /// exercises the header-decode bootstrap.
    #[test]
    fn copy_compressed_header() {
        let arc = include_bytes!("testdata/copy_hc.7z");
        assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
        assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
    }

    /// LZMA, solid (both files in one folder) with a compressed header —
    /// exercises LZMA decode + substream slicing.
    #[test]
    fn lzma_solid() {
        let arc = include_bytes!("testdata/lzma.7z");
        assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
        assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
        let n = names(arc);
        assert!(
            n.iter().any(|x| x == "hello.txt") && n.iter().any(|x| x == "lorem.txt"),
            "{n:?}"
        );
    }

    /// BZip2 and Deflate single-coder folders decode via compcol.
    #[test]
    fn bzip2_and_deflate() {
        for arc in [
            &include_bytes!("testdata/bzip2.7z")[..],
            &include_bytes!("testdata/deflate.7z")[..],
        ] {
            assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
            assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
        }
    }

    /// Deterministic stand-in for machine code, seeded with the branch
    /// patterns every filter looks for (x86 E8/E9/0F 85 rel32, ARM64 BL,
    /// ARM BL, PPC bl, SPARC call, RISC-V jal) between filler words. The
    /// fixtures' `code.bin` was generated with this exact recipe (an LCG,
    /// first `n` bytes).
    fn synth_code(n: usize) -> Vec<u8> {
        let mut s: u32 = 0x1234_5678;
        let mut next = || {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            s >> 8
        };
        let mut out = Vec::with_capacity(n + 8);
        while out.len() < n {
            let r = next() % 10;
            let v = next();
            match r {
                0 => {
                    out.push(0xE8);
                    out.extend_from_slice(&(v % 8192).to_le_bytes());
                }
                1 => {
                    out.push(0xE9);
                    out.extend_from_slice(&(v % 8192).to_le_bytes());
                }
                2 => {
                    out.extend_from_slice(&[0x0F, 0x85]);
                    out.extend_from_slice(&(v % 8192).to_le_bytes());
                }
                3 => out.extend_from_slice(&(0x9400_0000 | (v & 0x3FF)).to_le_bytes()),
                4 => out.extend_from_slice(&(0xEB00_0000 | (v & 0x3FF)).to_le_bytes()),
                5 => out.extend_from_slice(&(0x4800_0001 | ((v & 0x3FF) << 2)).to_be_bytes()),
                6 => out.extend_from_slice(&(0x4000_0000 | (v & 0x3FF)).to_be_bytes()),
                7 => out.extend_from_slice(&(0x0000_00EF | ((v & 0x3FF) << 21)).to_le_bytes()),
                _ => out.extend((0..4).map(|i| 0x41 + ((v >> (4 * i)) & 15) as u8)),
            }
        }
        out.truncate(n);
        out
    }

    fn code() -> Vec<u8> {
        synth_code(4096)
    }

    /// The coder IDs of every folder, in header order.
    fn folder_coder_ids(arc: &[u8]) -> Vec<Vec<String>> {
        let mut dev = dev_from(arc);
        let p = imp::scan(&mut dev, None).unwrap();
        p.inner.folder_coder_ids()
    }

    /// LZMA2 (coder 21, the 7-Zip default), solid with a compressed header.
    #[test]
    fn lzma2_solid() {
        let arc = include_bytes!("testdata/lzma2.7z");
        assert_eq!(folder_coder_ids(arc), vec![vec!["21".to_string()]]);
        assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
        assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
    }

    /// Solid LZMA2 folder with three members, and the same files one folder
    /// each (`-ms=off`).
    #[test]
    fn lzma2_solid_and_non_solid_multi_file() {
        let solid = include_bytes!("testdata/solid_multi.7z");
        let split = include_bytes!("testdata/lzma2_nonsolid.7z");
        assert_eq!(folder_coder_ids(solid).len(), 1);
        assert_eq!(folder_coder_ids(split).len(), 3);
        for arc in [&solid[..], &split[..]] {
            assert_eq!(read_file(arc, "/hello.txt").unwrap(), hello());
            assert_eq!(read_file(arc, "/lorem.txt").unwrap(), lorem());
            assert_eq!(read_file(arc, "/code.bin").unwrap(), code());
        }
    }

    /// Two-coder pipelines: a branch filter (or Delta) bound to LZMA2. Also
    /// pins the coder IDs 7-Zip writes for each filter — and that it lists
    /// the filter *last*, so the main output is not coder 0.
    #[test]
    fn filter_plus_lzma2_pipelines() {
        let cases: [(&[u8], &str); 9] = [
            (include_bytes!("testdata/bcj_lzma2.7z"), "03030103"),
            (include_bytes!("testdata/ppc.7z"), "03030205"),
            (include_bytes!("testdata/ia64.7z"), "03030401"),
            (include_bytes!("testdata/arm.7z"), "03030501"),
            (include_bytes!("testdata/armt.7z"), "03030701"),
            (include_bytes!("testdata/sparc.7z"), "03030805"),
            (include_bytes!("testdata/arm64.7z"), "0a"),
            (include_bytes!("testdata/riscv.7z"), "0b"),
            (include_bytes!("testdata/delta.7z"), "03"),
        ];
        for (arc, filter) in cases {
            assert_eq!(
                folder_coder_ids(arc),
                vec![vec!["21".to_string(), filter.to_string()]],
                "filter {filter}"
            );
            assert_eq!(
                read_file(arc, "/code.bin").unwrap(),
                code(),
                "filter {filter}"
            );
        }
        // The BCJ fixture is solid: the second member is sliced from the
        // filtered folder output.
        let bcj = include_bytes!("testdata/bcj_lzma2.7z");
        assert_eq!(read_file(bcj, "/hello.txt").unwrap(), hello());
    }

    /// BCJ2: a four-input coder fed by three LZMA-family coders and one raw
    /// packed stream (4 packed streams, 3 bind pairs).
    #[test]
    fn bcj2_four_input_graph() {
        let arc = include_bytes!("testdata/bcj2.7z");
        assert_eq!(
            folder_coder_ids(arc),
            vec![vec![
                "030101".to_string(),
                "030101".to_string(),
                "21".to_string(),
                "0303011b".to_string(),
            ]]
        );
        assert_eq!(read_file(arc, "/code.bin").unwrap(), code());
        // A branch opcode as the very last byte carries no control bit.
        let mut tail = code()[..2000].to_vec();
        tail.push(0xE8);
        let arc = include_bytes!("testdata/bcj2_tail.7z");
        assert_eq!(read_file(arc, "/tail.bin").unwrap(), tail);
    }

    /// The streaming BCJ2 decoder agrees with compcol's slice decoder on
    /// compcol-encoded streams far larger than its read buffers, read in
    /// awkward chunk sizes.
    #[test]
    fn bcj2_streaming_matches_compcol() {
        let data = synth_code(300_000);
        let (main, call, jump, rc) = compcol::bcj2::encode(&data);
        assert_eq!(
            compcol::bcj2::decode(&main, &call, &jump, &rc, data.len()).unwrap(),
            data
        );
        for chunk in [1usize, 3, 4096, 100_000] {
            let mut r = imp::bcj2_reader_for_test(
                main.clone(),
                call.clone(),
                jump.clone(),
                rc.clone(),
                data.len() as u64,
            );
            let mut out = Vec::new();
            let mut buf = vec![0u8; chunk];
            loop {
                let n = r.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            assert!(out == data, "chunk {chunk}");
        }
        // Truncated call stream: an error, not short output.
        let mut r = imp::bcj2_reader_for_test(
            main,
            call[..call.len() - 1].to_vec(),
            jump,
            rc,
            data.len() as u64,
        );
        assert!(r.read_to_end(&mut Vec::new()).is_err());
    }

    /// PPMd (variant H) with a whole-MiB model decodes.
    #[test]
    fn ppmd() {
        let arc = include_bytes!("testdata/ppmd.7z");
        assert_eq!(folder_coder_ids(arc), vec![vec!["030401".to_string()]]);
        assert_eq!(read_file(arc, "/code.bin").unwrap(), code());
    }

    /// 7-Zip shrinks the PPMd model for small inputs (here to 2^17 bytes);
    /// compcol's PPMd framing only takes whole MiB, so that reads as a
    /// clean `Unsupported` while listing still works.
    #[test]
    fn ppmd_sub_mib_model_is_unsupported() {
        let arc = include_bytes!("testdata/ppmd_smallmem.7z");
        assert_eq!(names(arc).len(), 3);
        let err = read_file(arc, "/hello.txt").unwrap_err();
        assert!(
            matches!(&err, crate::Error::Unsupported(m) if m.contains("PPMd")),
            "{err:?}"
        );
    }

    /// `read_file`, opening the archive with `password`.
    fn read_file_pw(arc: &[u8], path: &str, password: Option<&str>) -> Result<Vec<u8>> {
        let mut dev = dev_from(arc);
        let mut fs = SevenZFs::open_with_password(&mut dev, password)?;
        let mut r = fs.read_file(&mut dev, Path::new(path))?;
        let mut out = Vec::new();
        r.read_to_end(&mut out).map_err(crate::Error::from)?;
        Ok(out)
    }

    /// Without the `sevenz-aes` feature, AES folders list, then read as a
    /// clean `Unsupported` naming the feature; an encrypted header fails
    /// at open the same way.
    #[cfg(not(feature = "sevenz-aes"))]
    #[test]
    fn aes_without_feature_is_unsupported() {
        let arc = include_bytes!("testdata/aes_lzma2.7z");
        assert_eq!(names(arc), vec!["hello.txt".to_string()]);
        for pw in [None, Some("secret")] {
            let err = read_file_pw(arc, "/hello.txt", pw).unwrap_err();
            assert!(
                matches!(&err, crate::Error::Unsupported(m) if m.contains("sevenz-aes")),
                "{err:?}"
            );
        }
        let arc = include_bytes!("testdata/aes_header.7z");
        let err = read_file_pw(arc, "/hello.txt", Some("secret")).unwrap_err();
        assert!(
            matches!(&err, crate::Error::Unsupported(m) if m.contains("sevenz-aes")),
            "{err:?}"
        );
    }

    /// The text of the AES fixtures' `hello.txt` (aes_copy*).
    #[cfg(feature = "sevenz-aes")]
    const AES_HELLO: &[u8] = b"Hello, 7zAES world! This is a test of AES-256 in 7z.\n";

    #[cfg(feature = "sevenz-aes")]
    fn assert_needs_password(err: &crate::Error, what: &str) {
        assert!(
            matches!(err, crate::Error::InvalidArgument(m) if m.contains(what)
                && m.contains("password is required")),
            "{err:?}"
        );
    }

    #[cfg(feature = "sevenz-aes")]
    fn assert_wrong_password(err: &crate::Error) {
        let msg = err.to_string();
        assert!(msg.contains("wrong password"), "{err:?}");
    }

    /// Encrypted data, plain headers (`-mhe=off`): the file lists without
    /// a password, reads byte-exact with the right one, reports
    /// "password is required" without one and "wrong password" (at read)
    /// with the wrong one. Covers [7zAES, Copy] and [7zAES, LZMA2]
    /// folders and a non-BMP password.
    #[cfg(feature = "sevenz-aes")]
    #[test]
    fn aes_data_with_password() {
        let cases: [(&[u8], &str, Vec<u8>); 3] = [
            (
                include_bytes!("testdata/aes_copy.7z"),
                "Secret123",
                AES_HELLO.to_vec(),
            ),
            (
                include_bytes!("testdata/aes_copy_unicode.7z"),
                "pä€🔑",
                AES_HELLO.to_vec(),
            ),
            (include_bytes!("testdata/aes_lzma2.7z"), "secret", hello()),
        ];
        for (arc, pw, want) in cases {
            assert_eq!(names(arc), vec!["hello.txt".to_string()]);
            assert_eq!(
                read_file_pw(arc, "/hello.txt", Some(pw)).unwrap(),
                want,
                "{pw}"
            );
            assert_needs_password(
                &read_file(arc, "/hello.txt").unwrap_err(),
                "file is encrypted",
            );
            // Opening works with a wrong password (the header is plain);
            // reading fails.
            let err = read_file_pw(arc, "/hello.txt", Some("not it")).unwrap_err();
            assert_wrong_password(&err);
        }
    }

    /// Encrypted headers (`-mhe=on`): opening needs the password, a wrong
    /// one fails at open, the right one lists and reads.
    #[cfg(feature = "sevenz-aes")]
    #[test]
    fn aes_header_with_password() {
        let cases: [(&[u8], &str, Vec<u8>); 2] = [
            // Header folder: a lone 7zAES coder.
            (
                include_bytes!("testdata/aes_copy_hdr.7z"),
                "Secret123",
                AES_HELLO.to_vec(),
            ),
            // Header folder: [7zAES, LZMA].
            (include_bytes!("testdata/aes_header.7z"), "secret", hello()),
        ];
        for (arc, pw, want) in cases {
            let mut dev = dev_from(arc);
            match SevenZFs::open(&mut dev) {
                Err(e) => assert_needs_password(&e, "headers are encrypted"),
                Ok(_) => panic!("opened an encrypted-header archive without a password"),
            }
            match SevenZFs::open_with_password(&mut dev, Some("not it")) {
                Err(e) => {
                    assert!(matches!(e, crate::Error::InvalidArgument(_)), "{e:?}");
                    assert_wrong_password(&e);
                }
                Ok(_) => panic!("opened an encrypted-header archive with a wrong password"),
            }
            let mut fs = SevenZFs::open_with_password(&mut dev, Some(pw)).unwrap();
            let listed: Vec<String> = fs
                .list(&mut dev, Path::new("/"))
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert_eq!(listed, vec!["hello.txt".to_string()]);
            let mut out = Vec::new();
            fs.read_file(&mut dev, Path::new("/hello.txt"))
                .unwrap()
                .read_to_end(&mut out)
                .unwrap();
            assert_eq!(out, want);
        }
    }

    /// A flipped data byte in a Copy folder fails the file's CRC once it
    /// has been read to the end — an `InvalidData` I/O error.
    #[test]
    fn crc_mismatch_is_detected() {
        let mut arc = include_bytes!("testdata/copy_nohc.7z").to_vec();
        assert_eq!(&arc[32..37], b"Hello");
        arc[32] ^= 0x20;
        let err = read_file(&arc, "/hello.txt").unwrap_err();
        match &err {
            crate::Error::Io(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{e}");
                assert!(e.to_string().contains("CRC mismatch"), "{e}");
            }
            e => panic!("expected a CRC error, got {e:?}"),
        }
        // The other member is untouched.
        assert_eq!(read_file(&arc, "/lorem.txt").unwrap(), lorem());
    }

    /// A damaged end header fails its start-header CRC.
    #[test]
    fn header_crc_mismatch_is_detected() {
        let mut arc = include_bytes!("testdata/copy_nohc.7z").to_vec();
        let last = arc.len() - 2;
        arc[last] ^= 1;
        let mut dev = dev_from(&arc);
        assert!(matches!(
            SevenZFs::open(&mut dev),
            Err(crate::Error::InvalidImage(m)) if m.contains("CRC")
        ));
    }

    /// Cross-check against the reference `7z` tool when installed.
    #[test]
    fn matches_7z_reference() {
        use std::process::Command;
        if Command::new("7z").arg("--help").output().is_err() {
            eprintln!("skipping: 7z not installed");
            return;
        }
        let arc = include_bytes!("testdata/lzma.7z");
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(tmp.as_file_mut(), arc).unwrap();
        for name in ["hello.txt", "lorem.txt"] {
            let out = Command::new("7z")
                .args(["x", "-so", tmp.path().to_str().unwrap(), name])
                .output()
                .unwrap();
            // `7z x -so` behaves inconsistently across platforms/builds; only
            // cross-check when the reference tool actually produced the file.
            if !out.status.success() {
                eprintln!("skipping: `7z x -so` unavailable here");
                return;
            }
            assert_eq!(
                read_file(arc, &format!("/{name}")).unwrap(),
                out.stdout,
                "reader vs 7z mismatch for {name}"
            );
        }
    }

    /// Build a 7z start header pointing at `header` (uncompressed kHeader
    /// bytes placed right after the 32-byte signature), with valid CRCs.
    fn with_header(header: &[u8]) -> Vec<u8> {
        with_header_at(0, header.len() as u64, header)
    }

    fn with_header_at(next_off: u64, next_size: u64, header: &[u8]) -> Vec<u8> {
        let mut v = b"7z\xBC\xAF\x27\x1C\x00\x04".to_vec();
        let mut start = Vec::with_capacity(20);
        start.extend_from_slice(&next_off.to_le_bytes());
        start.extend_from_slice(&next_size.to_le_bytes());
        start.extend_from_slice(&crate::crc::crc32(header).to_le_bytes());
        v.extend_from_slice(&crate::crc::crc32(&start).to_le_bytes());
        v.extend_from_slice(&start);
        v.extend_from_slice(header);
        v
    }

    /// A zero-length member is recorded with a sentinel folder index; reading
    /// it used to index `folders[usize::MAX]` and panic.
    #[test]
    fn empty_member_reads_as_empty() {
        let header: Vec<u8> = vec![
            0x01, // kHeader
            0x05, // kFilesInfo
            0x01, // numFiles = 1
            0x0E, 0x01, 0x80, // kEmptyStream: [true]
            0x0F, 0x01, 0x80, // kEmptyFile: [true]
            0x11, 0x05, 0x00, b'a', 0x00, 0x00, 0x00, // kName: "a\0"
            0x00, // end of file properties
            0x00, // end of kHeader
        ];
        let arc = with_header(&header);
        assert_eq!(names(&arc), vec!["a".to_string()]);
        assert_eq!(read_file(&arc, "/a").unwrap(), Vec::<u8>::new());
    }

    /// `header_at + next_size` wrapping past zero must not bypass the
    /// "header inside the file" check.
    #[test]
    fn header_offset_overflow_is_rejected() {
        let arc = with_header_at(u64::MAX - 40, 100, &[0u8; 64]);
        let mut dev = dev_from(&arc);
        assert!(matches!(
            SevenZFs::open(&mut dev),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    /// A FilesInfo property whose size would wrap the cursor must be a clean
    /// error, not an arithmetic panic / out-of-range slice.
    #[test]
    fn files_info_property_size_overflow_is_rejected() {
        let mut header: Vec<u8> = vec![
            0x01, // kHeader
            0x05, // kFilesInfo
            0x01, // numFiles = 1
            0x0E, // kEmptyStream with an absurd size (REAL_UINT64 = u64::MAX)
            0xFF,
        ];
        header.extend_from_slice(&u64::MAX.to_le_bytes());
        header.extend_from_slice(&[0x80, 0x00, 0x00]);
        let arc = with_header(&header);
        let mut dev = dev_from(&arc);
        assert!(matches!(
            SevenZFs::open(&mut dev),
            Err(crate::Error::InvalidImage(_))
        ));

        // A kName property shorter than its mandatory `external` byte.
        let header: Vec<u8> = vec![
            0x01, 0x05, 0x01, // kHeader, kFilesInfo, numFiles = 1
            0x0E, 0x01, 0x80, // kEmptyStream: [true]
            0x11, 0x00, // kName with size 0
            0x00, 0x00,
        ];
        let arc = with_header(&header);
        let mut dev = dev_from(&arc);
        assert!(SevenZFs::open(&mut dev).is_err());
    }

    /// A kHeader with one file `a` in one folder made of `folder` (the
    /// coder records + bind pairs + packed-stream indices) whose
    /// `unpack_sizes` are given, reading `n_packs` one-byte pack streams.
    fn one_folder_header(folder: &[u8], n_packs: u8, unpack_sizes: &[u8]) -> Vec<u8> {
        let mut h = vec![0x01, 0x04]; // kHeader, kMainStreamsInfo
        h.extend_from_slice(&[0x06, 0x00, n_packs, 0x09]); // kPackInfo, pos 0, n, kSize
        h.extend(std::iter::repeat_n(0x01, n_packs as usize));
        h.push(0x00);
        h.extend_from_slice(&[0x07, 0x0B, 0x01, 0x00]); // kUnpackInfo, kFolder, 1, inline
        h.extend_from_slice(folder);
        h.push(0x0C); // kCodersUnpackSize
        h.extend_from_slice(unpack_sizes);
        h.extend_from_slice(&[0x00, 0x00]); // end UnpackInfo, end StreamsInfo
        h.extend_from_slice(&[0x05, 0x01, 0x11, 0x05, 0x00, b'a', 0x00, 0x00, 0x00, 0x00]);
        h.push(0x00);
        h
    }

    /// A coder graph that does not reach every coder (here a Copy coder
    /// bound to itself) lists, then reads as `Unsupported` — no recursion,
    /// no panic.
    #[test]
    fn self_bound_coder_graph_is_rejected() {
        // Two Copy coders; bind pair in0 <- out0 (coder 0 feeds itself);
        // the implicit packed stream is in1, the main output out1.
        let folder = [0x02, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00];
        let arc = with_header(&one_folder_header(&folder, 1, &[0x01, 0x01]));
        assert_eq!(names(&arc), vec!["a".to_string()]);
        let err = read_file(&arc, "/a").unwrap_err();
        assert!(
            matches!(&err, crate::Error::Unsupported(m) if m.contains("graph")),
            "{err:?}"
        );
    }

    /// A bind pair and a packed-stream index naming input streams that do
    /// not exist — rejected, never used as indices.
    #[test]
    fn bad_bind_and_packed_indices_are_rejected() {
        // Coder 0: a 2-in/1-out complex record (flag 0x11), coder 1: Copy.
        // Bind pair in5 <- out1, packed streams in0 and in9 (3 inputs).
        let folder = [
            0x02, 0x11, 0x00, 0x02, 0x01, 0x01, 0x00, 0x05, 0x01, 0x00, 0x09,
        ];
        let arc = with_header(&one_folder_header(&folder, 2, &[0x01, 0x01]));
        let err = read_file(&arc, "/a").unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err:?}");
    }

    /// More coders than any real folder has is refused at open.
    #[test]
    fn too_many_coders_is_rejected() {
        let mut folder = vec![65u8];
        folder.extend(std::iter::repeat_n([0x01, 0x00], 65).flatten());
        let mut header = one_folder_header(&folder, 1, &[0x01; 65]);
        header.extend_from_slice(&[0u8; 64]);
        let arc = with_header(&header);
        let mut dev = dev_from(&arc);
        assert!(matches!(
            SevenZFs::open(&mut dev),
            Err(crate::Error::InvalidImage(_))
        ));
    }

    // ─── metadata: times, modes, symlinks ───────────────────────────────

    fn attrs(arc: &[u8], password: Option<&str>, path: &str) -> FileAttrs {
        let mut dev = dev_from(arc);
        let mut fs = SevenZFs::open_with_password(&mut dev, password).unwrap();
        fs.getattr(&mut dev, Path::new(path)).unwrap()
    }

    fn kinds(arc: &[u8], dir: &str) -> Vec<(String, crate::fs::EntryKind)> {
        let mut dev = dev_from(arc);
        let mut fs = SevenZFs::open(&mut dev).unwrap();
        let mut v: Vec<_> = fs
            .list(&mut dev, Path::new(dir))
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.kind))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// An archive from the repo's own writer: a directory with its own
    /// mode and times, a 0600 file, a read-only file, an empty file, an
    /// empty directory and a symlink.
    #[cfg(feature = "sevenz-write")]
    fn written(opts: crate::fs::archive::sevenz_write::SevenZWriteOpts) -> Vec<u8> {
        use crate::fs::FileMeta;
        use crate::fs::archive::ArchiveBuilder;
        use crate::fs::archive::sevenz_write::SevenZWriter;

        let meta = |mode, mtime, atime, ctime| FileMeta {
            mode,
            mtime,
            atime,
            ctime,
            ..FileMeta::default()
        };
        let mut dev = MemoryBackend::growable();
        let mut w = SevenZWriter::new(opts);
        w.add_dir(
            &mut dev,
            "/d",
            meta(0o750, 1_000_000_000, 1_100_000_000, 1_200_000_000),
        )
        .unwrap();
        let body = hello();
        w.add_file_streaming(
            &mut dev,
            "/d/f.txt",
            &mut &body[..],
            body.len() as u64,
            meta(0o600, 1_700_000_000, 0, 0),
        )
        .unwrap();
        w.add_file_streaming(
            &mut dev,
            "/ro.txt",
            &mut &b"ro"[..],
            2,
            meta(0o444, 5, 0, 0),
        )
        .unwrap();
        w.add_file_streaming(
            &mut dev,
            "/empty.txt",
            &mut &b""[..],
            0,
            meta(0o640, 6, 0, 0),
        )
        .unwrap();
        w.add_dir(&mut dev, "/void", meta(0o700, 7, 0, 0)).unwrap();
        w.add_symlink(&mut dev, "/link", "d/f.txt", meta(0o777, 8, 0, 0))
            .unwrap();
        w.finish(&mut dev).unwrap();
        let len = w.position() as usize;
        let mut v = dev.into_bytes();
        v.truncate(len);
        v
    }

    #[cfg(feature = "sevenz-write")]
    fn check_written(arc: &[u8], password: Option<&str>) {
        use crate::fs::EntryKind as K;

        let a = attrs(arc, password, "/d");
        assert_eq!((a.kind, a.mode), (K::Dir, 0o750));
        assert_eq!(
            (a.mtime, a.atime, a.ctime),
            (1_000_000_000, 1_100_000_000, 1_200_000_000)
        );
        let a = attrs(arc, password, "/d/f.txt");
        assert_eq!((a.kind, a.mode, a.size), (K::Regular, 0o600, 54));
        // No atime / ctime recorded: both fall back to mtime.
        assert_eq!(
            (a.mtime, a.atime, a.ctime),
            (1_700_000_000, 1_700_000_000, 1_700_000_000)
        );
        let a = attrs(arc, password, "/ro.txt");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Regular, 0o444, 5));
        let a = attrs(arc, password, "/empty.txt");
        assert_eq!((a.kind, a.mode, a.size, a.mtime), (K::Regular, 0o640, 0, 6));
        let a = attrs(arc, password, "/void");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Dir, 0o700, 7));
        let a = attrs(arc, password, "/link");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Symlink, 0o777, 8));

        let mut dev = dev_from(arc);
        let mut fs = SevenZFs::open_with_password(&mut dev, password).unwrap();
        assert_eq!(
            fs.read_symlink(&mut dev, Path::new("/link")).unwrap(),
            Path::new("d/f.txt")
        );
        // A symlink is not a regular file, as with the other archives;
        // and a regular file is not a symlink.
        assert!(fs.read_file(&mut dev, Path::new("/link")).is_err());
        assert!(fs.read_symlink(&mut dev, Path::new("/ro.txt")).is_err());
        assert!(fs.list(&mut dev, Path::new("/void")).unwrap().is_empty());
        let mut out = Vec::new();
        fs.read_file(&mut dev, Path::new("/d/f.txt"))
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, hello());
    }

    /// Modes, all three times and symlinks written by `sevenz_write` read
    /// back, through Copy and solid LZMA2 folders.
    #[cfg(feature = "sevenz-write")]
    #[test]
    fn metadata_round_trip() {
        use crate::fs::EntryKind as K;
        use crate::fs::archive::sevenz_write::{SevenZCompression, SevenZWriteOpts};

        for compression in [SevenZCompression::Copy, SevenZCompression::Lzma2] {
            let arc = written(SevenZWriteOpts {
                compression,
                ..SevenZWriteOpts::default()
            });
            check_written(&arc, None);
            assert_eq!(
                kinds(&arc, "/"),
                vec![
                    ("d".into(), K::Dir),
                    ("empty.txt".into(), K::Regular),
                    ("link".into(), K::Symlink),
                    ("ro.txt".into(), K::Regular),
                    ("void".into(), K::Dir),
                ]
            );
        }
    }

    /// A symlink target inside an encrypted folder decodes with the
    /// password, and asks for it without.
    #[cfg(all(feature = "sevenz-write", feature = "sevenz-aes"))]
    #[test]
    fn encrypted_symlink_target() {
        use crate::fs::archive::sevenz_write::SevenZWriteOpts;

        for encrypt_header in [false, true] {
            let arc = written(SevenZWriteOpts {
                password: Some("pw".into()),
                encrypt_header,
                ..SevenZWriteOpts::default()
            });
            check_written(&arc, Some("pw"));
            if !encrypt_header {
                let mut dev = dev_from(&arc);
                let mut fs = SevenZFs::open(&mut dev).unwrap();
                let err = fs.read_symlink(&mut dev, Path::new("/link")).unwrap_err();
                assert_needs_password(&err, "file is encrypted");
            }
        }
    }

    /// `7zz a -snl -mtc=on -mta=on` of a tree touched to fixed times: a
    /// 0640 file, a read-only file, an empty directory and a symlink.
    #[test]
    fn metadata_from_7zz() {
        use crate::fs::EntryKind as K;

        let arc = include_bytes!("testdata/meta_7zz.7z");
        const T: u32 = 981_173_106; // 2001-02-03 04:05:06 UTC
        let a = attrs(arc, None, "/dir");
        assert_eq!(
            (a.kind, a.mode, a.mtime, a.atime),
            (K::Dir, 0o755, 946_684_798, 946_684_798)
        );
        assert!(a.ctime > T, "creation time recorded");
        let a = attrs(arc, None, "/dir/empty");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Dir, 0o755, T));
        let a = attrs(arc, None, "/dir/file.txt");
        assert_eq!(
            (a.kind, a.mode, a.size, a.mtime),
            (K::Regular, 0o640, 15, T)
        );
        let a = attrs(arc, None, "/ro.txt");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Regular, 0o444, T));
        let a = attrs(arc, None, "/link");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Symlink, 0o777, T));

        let mut dev = dev_from(arc);
        let mut fs = SevenZFs::open(&mut dev).unwrap();
        assert_eq!(
            fs.read_symlink(&mut dev, Path::new("/link")).unwrap(),
            Path::new("dir/file.txt")
        );
        assert_eq!(
            kinds(arc, "/"),
            vec![
                ("dir".into(), K::Dir),
                ("link".into(), K::Symlink),
                ("ro.txt".into(), K::Regular),
            ]
        );
        assert_eq!(
            read_file(arc, "/dir/file.txt").unwrap(),
            b"hello metadata\n"
        );
    }

    /// Windows-only attributes (no Unix extension): directory and file
    /// modes derive from the type, read-only drops the write bits. Times
    /// defined for some files only; a pre-1970 FILETIME reads as the epoch.
    #[test]
    fn dos_attributes_and_partial_times() {
        use crate::fs::EntryKind as K;

        let ft = |unix: u64| ((unix + 11_644_473_600) * 10_000_000).to_le_bytes();
        let mut header: Vec<u8> = vec![
            0x01, // kHeader
            0x05, // kFilesInfo
            0x03, // numFiles = 3: dir "d", empty file "r", empty file "w"
            0x0E, 0x01, 0xE0, // kEmptyStream: [1, 1, 1]
            0x0F, 0x01, 0x60, // kEmptyFile: [0, 1, 1]
            0x11, 0x0D, 0x00, b'd', 0, 0, 0, b'r', 0, 0, 0, b'w', 0, 0, 0, // kName
        ];
        // kMTime: defined for "d" and "w" only.
        header.extend_from_slice(&[0x14, 2 + 1 + 16, 0x00, 0xA0, 0x00]);
        header.extend_from_slice(&ft(1_234_567_890));
        header.extend_from_slice(&1_000_000_000u64.to_le_bytes()); // 1604: before 1970
        // kWinAttributes: all defined.
        header.extend_from_slice(&[0x15, 2 + 12, 0x01, 0x00]);
        for a in [0x10u32, 0x01 | 0x20, 0x20] {
            header.extend_from_slice(&a.to_le_bytes());
        }
        header.extend_from_slice(&[0x00, 0x00]);
        let arc = with_header(&header);

        let a = attrs(&arc, None, "/d");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Dir, 0o755, 1_234_567_890));
        let a = attrs(&arc, None, "/r");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Regular, 0o444, 0));
        let a = attrs(&arc, None, "/w");
        assert_eq!((a.kind, a.mode, a.mtime), (K::Regular, 0o644, 0));
    }

    /// A time property declaring more values than it holds is malformed.
    #[test]
    fn short_time_property_is_rejected() {
        let header: Vec<u8> = vec![
            0x01, 0x05, 0x01, // kHeader, kFilesInfo, numFiles = 1
            0x0E, 0x01, 0x80, // kEmptyStream: [true]
            0x11, 0x05, 0x00, b'a', 0x00, 0x00, 0x00, // kName: "a"
            0x14, 0x06, 0x01, 0x00, 0, 0, 0, 0, // kMTime: all defined, 4 of 8 bytes
            0x00, 0x00,
        ];
        let arc = with_header(&header);
        let mut dev = dev_from(&arc);
        assert!(matches!(
            SevenZFs::open(&mut dev),
            Err(crate::Error::InvalidImage(_))
        ));
    }
}
