//! LUKS — the Linux Unified Key Setup, as a [`BlockDevice`].
//!
//! A LUKS volume is a header plus an encrypted payload. The header stores
//! the volume's *master key* several times over, each copy wrapped under a
//! different passphrase, so a passphrase can be changed or revoked without
//! re-encrypting a single payload byte. [`LuksBackend::open`] walks the
//! keyslots, recovers the master key, and from then on presents the
//! decrypted payload as an ordinary block device — reads decrypt, writes
//! re-encrypt, and every layer above (partition table, filesystem) is
//! none the wiser.
//!
//! ```no_run
//! use fstool::block::{BlockDevice, FileBackend, luks::LuksBackend};
//!
//! let disk = FileBackend::open("secret.img")?;
//! let mut vol = LuksBackend::open(disk, "correct horse battery staple")?;
//! let mut buf = [0u8; 512];
//! vol.read_at(0, &mut buf)?;      // plaintext
//! # Ok::<(), fstool::Error>(())
//! ```
//!
//! ## What is supported
//!
//! - **LUKS1** ([`v1`]) and **LUKS2** ([`v2`]) — detected from the version
//!   field behind the shared `"LUKS\xba\xbe"` magic.
//! - **Unlock** with a passphrase (every keyslot is tried), or directly
//!   with a master key via [`LuksBackend::open_with_master_key`].
//! - **Read and write in place.** Writes stay within the existing payload
//!   and never touch the header, so a volume opened here can still be
//!   opened by `cryptsetup`.
//! - **Format** a fresh volume — see [`format()`].
//! - Ciphers, modes and IV generators as far as [`crypt`] implements them
//!   (AES/Camellia/ARIA/SM4 in XTS/CBC/CTR/ECB).
//!
//! ## What is not
//!
//! - **Keyslot management** — adding, changing or killing a passphrase on
//!   an existing volume. [`format()`] writes a single slot 0.
//! - **`--integrity` volumes**, which put a `dm-integrity` layer under the
//!   crypt layer, and volumes mid online-re-encryption. Both are refused
//!   on open rather than misread.
//! - **Detached headers** (`cryptsetup --header`). The header is expected
//!   at offset 0 of the device handed in.
//!
//! ## IV numbering
//!
//! Payload sectors are numbered for the IV generator as dm-crypt numbers
//! them when `cryptsetup open` maps the volume: in 512-byte units
//! ([`IvNumbering::DmCrypt`]). fstool 0.6.1 and earlier numbered them in
//! whole sectors from the LUKS2 segment's `iv_tweak`
//! ([`IvNumbering::Legacy`]). The two agree for 512-byte sectors with
//! `iv_tweak` 0, the only kind `fstool`'s CLI formats; elsewhere data
//! written by those releases reads as garbage under the default, and
//! nothing in the header says which numbering wrote it. Reads use the
//! selected numbering. A write under the wrong one would leave a volume
//! that neither numbering reads whole (and a write to part of a sector
//! would also destroy the rest of that sector), so on a volume where the
//! two numberings differ every write is refused, before anything is
//! written, until the caller picks one with
//! [`LuksBackend::set_iv_numbering`] (or, for every volume the process
//! opens, [`set_default_iv_numbering`]). A volume [`format()`] creates
//! needs no choice.
//!
//! ## A caution about `sync`
//!
//! None of these modes authenticate (see [`crypt`]). A garbled sector
//! decrypts to garbage rather than raising an error, exactly as it does
//! under dm-crypt.

pub mod af;
pub mod crypt;
pub mod format;
pub mod hash;
pub mod v1;
pub mod v2;

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU8, Ordering};

use crate::Result;

use super::BlockDevice;
use crypt::SectorCipher;

pub use format::{FormatOpts, KdfChoice, format};

/// How [`LuksBackend`] numbers payload sectors for the IV generator. See
/// the module's "IV numbering" section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum IvNumbering {
    /// dm-crypt's numbering when `cryptsetup open` maps a LUKS volume: the
    /// IV sector of payload sector `n` is `n * (sector_size / 512)`, with
    /// no offset. What Linux reads and writes, and the default.
    #[default]
    DmCrypt,
    /// fstool 0.6.1 and earlier: the IV sector of payload sector `n` is
    /// the LUKS2 segment's `iv_tweak` (0 for LUKS1) plus `n`, in whole
    /// sectors. Only for reading, or rewriting, data those releases wrote
    /// to a volume with sectors above 512 bytes or a nonzero `iv_tweak`.
    Legacy,
}

/// The process-wide [`IvNumbering`] that [`set_default_iv_numbering`]
/// picked: 0 for none, else 1 + the variant.
static DEFAULT_IV_NUMBERING: AtomicU8 = AtomicU8::new(0);

/// Pick the [`IvNumbering`] of every [`LuksBackend`] this process unlocks
/// from now on, as if [`LuksBackend::set_iv_numbering`] were called on each
/// right after it opened; `None`, the default, leaves the choice open (see
/// the module's "IV numbering" section). [`format()`] still numbers a new
/// volume as dm-crypt does.
///
/// This is for an application whose user picks the numbering and that
/// unlocks volumes through the generic openers
/// ([`open_image_with_password`](crate::block::open_image_with_password)
/// and the rest), as the `fstool` CLI does for `--luks-iv-numbering`. It
/// applies to the whole process: code that holds its own [`LuksBackend`]
/// should call [`LuksBackend::set_iv_numbering`] instead.
pub fn set_default_iv_numbering(numbering: Option<IvNumbering>) {
    let v = match numbering {
        None => 0,
        Some(IvNumbering::DmCrypt) => 1,
        Some(IvNumbering::Legacy) => 2,
    };
    DEFAULT_IV_NUMBERING.store(v, Ordering::Relaxed);
}

/// What [`set_default_iv_numbering`] last picked.
fn default_iv_numbering() -> Option<IvNumbering> {
    match DEFAULT_IV_NUMBERING.load(Ordering::Relaxed) {
        1 => Some(IvNumbering::DmCrypt),
        2 => Some(IvNumbering::Legacy),
        _ => None,
    }
}

/// Which on-disk format a volume uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// LUKS1 — one 592-byte big-endian header, eight fixed keyslots.
    V1,
    /// LUKS2 — a binary header pair plus JSON metadata.
    V2,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Version::V1 => "LUKS1",
            Version::V2 => "LUKS2",
        })
    }
}

/// The decoded header, whichever version it turned out to be.
#[derive(Debug, Clone)]
pub enum Header {
    V1(Box<v1::Header>),
    V2 {
        /// The authoritative binary header copy (highest valid `seqid`).
        bin: Box<v2::BinHeader>,
        meta: Box<v2::Metadata>,
    },
}

impl Header {
    pub fn version(&self) -> Version {
        match self {
            Header::V1(_) => Version::V1,
            Header::V2 { .. } => Version::V2,
        }
    }

    /// The volume UUID as stored in the header.
    pub fn uuid(&self) -> &str {
        match self {
            Header::V1(h) => &h.uuid,
            Header::V2 { bin, .. } => &bin.uuid,
        }
    }

    /// The payload's dm-crypt cipher string, e.g. `"aes-xts-plain64"`.
    pub fn cipher_spec_string(&self) -> Result<String> {
        match self {
            Header::V1(h) => Ok(h.cipher_spec_string()),
            Header::V2 { meta, .. } => Ok(meta.data_segment()?.1.encryption.clone()),
        }
    }
}

/// Peek at `buf` (at least 8 bytes from offset 0 of a device) and report
/// which LUKS version it is, if any.
pub fn detect(buf: &[u8]) -> Option<Version> {
    if buf.len() < 8 || buf[0..6] != v1::LUKS_MAGIC {
        return None;
    }
    match u16::from_be_bytes([buf[6], buf[7]]) {
        1 => Some(Version::V1),
        2 => Some(Version::V2),
        _ => None,
    }
}

/// Read the head of `dev` and report which LUKS version it holds.
///
/// Any I/O failure or short device reads as "not LUKS" so callers can fall
/// through to other backends.
///
/// When offset 0 carries no magic the LUKS2 spare header's own offset is
/// checked too: a volume whose primary header was destroyed is still a
/// LUKS volume, and refusing to recognise it would mean the spare — whose
/// entire purpose is to survive that — never got consulted.
pub fn probe<B: BlockDevice + ?Sized>(dev: &mut B) -> Option<Version> {
    let mut head = [0u8; 8];
    if dev.read_at(0, &mut head).is_ok()
        && let Some(v) = detect(&head)
    {
        return Some(v);
    }
    let mut spare = [0u8; 8];
    dev.read_at(v2::DEFAULT_HDR_BYTES, &mut spare).ok()?;
    (spare[0..6] == v2::MAGIC_2ND && u16::from_be_bytes([spare[6], spare[7]]) == 2)
        .then_some(Version::V2)
}

/// Master key material that is wiped when it goes out of scope.
///
/// Not a security guarantee — a `Vec` can be reallocated behind our back
/// and the OS may have paged the old copy out — but it keeps the key from
/// lingering in a freed heap block for the rest of the process's life,
/// which is the case that actually bites.
#[derive(Clone)]
pub struct MasterKey(Vec<u8>);

impl MasterKey {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        // `write_volatile` through a raw pointer would be stronger, but the
        // crate denies `unsafe`; a plain fill plus a black-box read is what
        // safe Rust can promise.
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MasterKey({} bytes, redacted)", self.0.len())
    }
}

/// An unlocked LUKS volume presented as a plaintext [`BlockDevice`].
///
/// Offset 0 of this device is the first byte of the decrypted payload; its
/// [`total_size`](BlockDevice::total_size) is the payload's length, not the
/// underlying container's.
pub struct LuksBackend<B: BlockDevice> {
    inner: B,
    header: Header,
    cipher: SectorCipher,
    /// Byte offset of the payload within `inner`.
    payload_offset: u64,
    /// Payload length in bytes, a whole number of cipher sectors.
    payload_size: u64,
    /// LUKS2's `iv_tweak` (always 0 for LUKS1), used only by
    /// [`IvNumbering::Legacy`].
    iv_tweak: u64,
    iv_numbering: IvNumbering,
    /// The caller picked `iv_numbering` (or the volume was just
    /// formatted), so writes may go out where the two numberings differ.
    iv_numbering_chosen: bool,
    master_key: MasterKey,
    cursor: u64,
    read_only: bool,
    /// Reused bounce buffer for partial sectors and for encrypting a
    /// write's whole sectors out of place (at most [`CHUNK_BYTES`]).
    scratch: Vec<u8>,
}

impl<B: BlockDevice> std::fmt::Debug for LuksBackend<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LuksBackend")
            .field("version", &self.header.version())
            .field("uuid", &self.header.uuid())
            .field("cipher", &self.cipher)
            .field("payload_offset", &self.payload_offset)
            .field("payload_size", &self.payload_size)
            .finish()
    }
}

/// Cap on how much ciphertext one read/write pass buffers, so a
/// whole-device copy doesn't allocate the whole device.
const CHUNK_BYTES: u64 = 1 << 20;

impl<B: BlockDevice> LuksBackend<B> {
    /// Unlock `dev` with `passphrase`, trying every keyslot in turn.
    ///
    /// Returns [`crate::Error::InvalidArgument`] when no slot accepts the
    /// passphrase — the same answer for "wrong passphrase" and "this slot
    /// was never populated", because the two are indistinguishable without
    /// the key.
    pub fn open(dev: B, passphrase: &str) -> Result<Self> {
        Self::open_inner(dev, Some(passphrase.as_bytes()), None, false)
    }

    /// Like [`open`](Self::open) but refuses writes.
    pub fn open_read_only(dev: B, passphrase: &str) -> Result<Self> {
        Self::open_inner(dev, Some(passphrase.as_bytes()), None, true)
    }

    /// Unlock with a master key taken from elsewhere — a key file, a
    /// `cryptsetup luksDump --dump-master-key`, or the caller's own
    /// [`format()`] run. The key is still checked against the header's
    /// digest, so a wrong key is rejected rather than silently producing
    /// garbage.
    pub fn open_with_master_key(dev: B, master_key: &[u8]) -> Result<Self> {
        Self::open_inner(dev, None, Some(master_key), false)
    }

    fn open_inner(
        mut dev: B,
        passphrase: Option<&[u8]>,
        master_key: Option<&[u8]>,
        read_only: bool,
    ) -> Result<Self> {
        let (header, mk, payload_offset, payload_size, iv_tweak, cipher_spec, sector_size) =
            match probe(&mut dev) {
                Some(Version::V1) => Self::unlock_v1(&mut dev, passphrase, master_key)?,
                Some(Version::V2) => Self::unlock_v2(&mut dev, passphrase, master_key)?,
                None => {
                    return Err(crate::Error::InvalidImage(
                        "luks: bad magic (not a LUKS volume)".into(),
                    ));
                }
            };

        let cipher = SectorCipher::new(cipher_spec, mk.as_bytes(), sector_size)?;
        let picked = default_iv_numbering();
        Ok(Self {
            inner: dev,
            header,
            cipher,
            payload_offset,
            payload_size,
            iv_tweak,
            iv_numbering: picked.unwrap_or_default(),
            iv_numbering_chosen: picked.is_some(),
            master_key: mk,
            cursor: 0,
            read_only,
            scratch: Vec::new(),
        })
    }

    #[allow(clippy::type_complexity)]
    fn unlock_v1(
        dev: &mut B,
        passphrase: Option<&[u8]>,
        master_key: Option<&[u8]>,
    ) -> Result<(Header, MasterKey, u64, u64, u64, crypt::CipherSpec, u32)> {
        let mut raw = vec![0u8; v1::PHDR_BYTES];
        dev.read_at(0, &mut raw)?;
        let h = v1::Header::decode(&raw)?;

        let mk = if let Some(key) = master_key {
            if key.len() != h.key_bytes as usize {
                return Err(crate::Error::InvalidArgument(format!(
                    "luks1: master key is {} bytes, the header declares {}",
                    key.len(),
                    h.key_bytes
                )));
            }
            if !h.verify_master_key(key)? {
                return Err(crate::Error::InvalidArgument(
                    "luks1: master key does not match the header digest".into(),
                ));
            }
            MasterKey::new(key.to_vec())
        } else {
            let passphrase = passphrase.expect("open_inner passes one of the two");
            let mut found = None;
            for i in 0..v1::NUM_KEYS {
                if !h.slots[i].is_enabled() {
                    continue;
                }
                let (off, len) = h.slot_material_extent(i);
                let mut material = vec![0u8; len as usize];
                dev.read_at(off, &mut material)?;
                if let Some(mk) = h.unlock_slot(i, passphrase, &mut material)? {
                    found = Some(mk);
                    break;
                }
            }
            MasterKey::new(found.ok_or_else(|| {
                crate::Error::InvalidArgument("luks1: no keyslot accepted the passphrase".into())
            })?)
        };

        let payload_offset = h.payload_offset_bytes();
        let device_size = dev.total_size();
        if payload_offset >= device_size {
            return Err(crate::Error::InvalidImage(format!(
                "luks1: payload starts at {payload_offset} but the device is {device_size} bytes"
            )));
        }
        // A trailing partial sector is not addressable through the cipher.
        let payload_size = (device_size - payload_offset) / 512 * 512;
        let spec = h.cipher_spec()?;
        // LUKS1 always maps the payload with dm-crypt's iv_offset at 0, so
        // the first payload sector is sector 0 for the IV generator.
        Ok((
            Header::V1(Box::new(h)),
            mk,
            payload_offset,
            payload_size,
            0,
            spec,
            512,
        ))
    }

    #[allow(clippy::type_complexity)]
    fn unlock_v2(
        dev: &mut B,
        passphrase: Option<&[u8]>,
        master_key: Option<&[u8]>,
    ) -> Result<(Header, MasterKey, u64, u64, u64, crypt::CipherSpec, u32)> {
        let (bin, meta) = Self::load_v2_metadata(dev)?;
        meta.check_supported()?;

        let (seg_id, seg) = meta.data_segment()?;
        let seg_id = seg_id.to_owned();
        let seg = seg.clone();

        // Try each keyslot; a candidate master key counts only if a digest
        // covering this segment accepts it.
        let mut found: Option<Vec<u8>> = None;
        if let Some(key) = master_key {
            if !Self::v2_digest_accepts(&meta, &seg_id, key)? {
                return Err(crate::Error::InvalidArgument(
                    "luks2: master key does not match any digest for the data segment".into(),
                ));
            }
            found = Some(key.to_vec());
        } else {
            let passphrase = passphrase.expect("open_inner passes one of the two");
            for (id, slot) in &meta.keyslots {
                if slot.kind != "luks2" {
                    continue;
                }
                let (off, len) = slot.material_extent()?;
                let mut material = vec![0u8; len as usize];
                dev.read_at(off, &mut material)?;
                let candidate = match slot.unwrap_master_key(passphrase, &mut material) {
                    Ok(k) => k,
                    // A slot whose KDF or area cipher we can't drive should
                    // not abort the search — another slot may open fine.
                    Err(crate::Error::Unsupported(_)) => continue,
                    Err(e) => return Err(e),
                };
                if Self::v2_slot_digest_accepts(&meta, id, &seg_id, &candidate)? {
                    found = Some(candidate);
                    break;
                }
            }
        }
        let mk = MasterKey::new(found.ok_or_else(|| {
            crate::Error::InvalidArgument("luks2: no keyslot accepted the passphrase".into())
        })?);

        let device_size = dev.total_size();
        if seg.offset >= device_size {
            return Err(crate::Error::InvalidImage(format!(
                "luks2: segment starts at {} but the device is {device_size} bytes",
                seg.offset
            )));
        }
        let avail = device_size - seg.offset;
        let declared = seg.size_bytes()?.unwrap_or(avail);
        if declared > avail {
            return Err(crate::Error::InvalidImage(format!(
                "luks2: segment declares {declared} bytes but only {avail} are on the device"
            )));
        }
        // Validated before use: `sector_size` is a divisor below, and a
        // header claiming 0 would panic rather than fail.
        seg.validate()?;
        let sector_size = seg.sector_size;
        let payload_size = declared / sector_size as u64 * sector_size as u64;
        let spec = seg.cipher_spec(mk.len())?;
        let iv_tweak = seg.iv_tweak;
        let payload_offset = seg.offset;

        Ok((
            Header::V2 {
                bin: Box::new(bin),
                meta: Box::new(meta),
            },
            mk,
            payload_offset,
            payload_size,
            iv_tweak,
            spec,
            sector_size,
        ))
    }

    /// Load the authoritative LUKS2 header: of the two copies, the one
    /// with the highest `seqid` whose checksum verifies.
    fn load_v2_metadata(dev: &mut B) -> Result<(v2::BinHeader, v2::Metadata)> {
        let mut best: Option<(v2::BinHeader, v2::Metadata)> = None;
        let mut first_error: Option<crate::Error> = None;

        // The primary copy is at 0; the secondary follows it, so its
        // offset is the primary's own hdr_size. When the primary's binary
        // header is itself unreadable that number is lost, so the default
        // 16 KiB is always tried too — otherwise a damaged primary would
        // take the spare down with it, which is the one thing the spare
        // exists to prevent.
        let mut offsets = vec![0u64, v2::DEFAULT_HDR_BYTES];
        let mut primary_head = [0u8; v2::BIN_HDR_BYTES];
        if dev.read_at(0, &mut primary_head).is_ok()
            && let Ok(h) = v2::BinHeader::decode(&primary_head)
            && !offsets.contains(&h.hdr_size)
        {
            offsets.push(h.hdr_size);
        }

        for off in offsets {
            match Self::load_v2_copy(dev, off) {
                Ok((bin, meta)) => {
                    let better = best.as_ref().is_none_or(|(b, _)| bin.seqid > b.seqid);
                    if better {
                        best = Some((bin, meta));
                    }
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }

        best.ok_or_else(|| {
            first_error.unwrap_or_else(|| {
                crate::Error::InvalidImage("luks2: neither header copy is usable".into())
            })
        })
    }

    fn load_v2_copy(dev: &mut B, offset: u64) -> Result<(v2::BinHeader, v2::Metadata)> {
        let mut head = [0u8; v2::BIN_HDR_BYTES];
        dev.read_at(offset, &mut head)?;
        let bin = v2::BinHeader::decode(&head)?;
        if bin.hdr_offset != offset {
            return Err(crate::Error::InvalidImage(format!(
                "luks2: header copy at {offset} claims to live at {}",
                bin.hdr_offset
            )));
        }
        let mut region = vec![0u8; bin.hdr_size as usize];
        dev.read_at(offset, &mut region)?;
        if !v2::verify_checksum(&bin, &region)? {
            return Err(crate::Error::InvalidImage(format!(
                "luks2: header copy at {offset} fails its {} checksum",
                bin.checksum_alg
            )));
        }
        let meta = v2::Metadata::parse(v2::json_text(&region)?)?;
        Ok((bin, meta))
    }

    /// Does a digest that covers `slot_id` *and* `seg_id` accept `mk`?
    fn v2_slot_digest_accepts(
        meta: &v2::Metadata,
        slot_id: &str,
        seg_id: &str,
        mk: &[u8],
    ) -> Result<bool> {
        for d in meta.digests.values() {
            if !d.keyslots.iter().any(|k| k == slot_id) {
                continue;
            }
            if !d.segments.iter().any(|s| s == seg_id) {
                continue;
            }
            if d.matches(mk)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Does any digest covering `seg_id` accept `mk`? Used on the
    /// master-key path, where there is no keyslot to tie the check to.
    fn v2_digest_accepts(meta: &v2::Metadata, seg_id: &str, mk: &[u8]) -> Result<bool> {
        for d in meta.digests.values() {
            if !d.segments.iter().any(|s| s == seg_id) {
                continue;
            }
            if d.matches(mk)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The decoded header, for diagnostics.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Which LUKS version this volume uses.
    pub fn version(&self) -> Version {
        self.header.version()
    }

    /// The master key. Handle with care — it opens the volume without a
    /// passphrase (see [`open_with_master_key`](Self::open_with_master_key)).
    pub fn master_key(&self) -> &MasterKey {
        &self.master_key
    }

    /// Byte offset of the encrypted payload within the container.
    pub fn payload_offset(&self) -> u64 {
        self.payload_offset
    }

    /// The keyed cipher, for diagnostics.
    pub fn cipher(&self) -> &SectorCipher {
        &self.cipher
    }

    /// How payload sectors are numbered for the IV generator.
    pub fn iv_numbering(&self) -> IvNumbering {
        self.iv_numbering
    }

    /// Number payload sectors with `numbering` from now on, and allow
    /// writes on a volume where the two numberings differ (see the
    /// module's "IV numbering" section). Pick
    /// [`IvNumbering::Legacy`] to read data fstool 0.6.1 or earlier wrote
    /// to a volume with sectors above 512 bytes or a nonzero `iv_tweak`,
    /// and [`IvNumbering::DmCrypt`] for a volume Linux or a newer fstool
    /// wrote.
    pub fn set_iv_numbering(&mut self, numbering: IvNumbering) {
        self.iv_numbering = numbering;
        self.iv_numbering_chosen = true;
    }

    /// Consume the backend and hand back the container device.
    pub fn into_inner(self) -> B {
        self.inner
    }

    fn bounds(&self, offset: u64, len: u64) -> Result<u64> {
        let size = self.payload_size;
        let end = offset
            .checked_add(len)
            .ok_or(crate::Error::OutOfBounds { offset, len, size })?;
        if end > size {
            return Err(crate::Error::OutOfBounds { offset, len, size });
        }
        Ok(end)
    }

    /// Make `scratch` at least `len` bytes long.
    fn scratch(&mut self, len: usize) -> &mut [u8] {
        if self.scratch.len() < len {
            self.scratch.resize(len, 0);
        }
        &mut self.scratch[..len]
    }

    /// The IV sector of payload sector `sector` (in `sector_size` units)
    /// under [`IvNumbering::DmCrypt`].
    ///
    /// cryptsetup activates an at-rest LUKS1 or LUKS2 volume with dm-crypt
    /// `iv_offset` 0 (a LUKS2 segment's `iv_tweak` is used only by
    /// re-encryption, which `open` refuses) and without the
    /// `iv_large_sectors` option, so dm-crypt numbers IVs in 512-byte
    /// units: the IV sector of a sector is its payload byte offset / 512,
    /// and with 4096-byte sectors consecutive sectors are 8 apart.
    /// [`SectorCipher::encrypt_iv512`] steps the following sectors of a
    /// multi-sector buffer the same way. `sector` lies inside the payload,
    /// so the product stays below `payload_size / 512`.
    fn iv_sector(&self, sector: u64) -> u64 {
        sector * (self.cipher.sector_size() as u64 / 512).max(1)
    }

    /// The IV sector of payload sector `sector` under
    /// [`IvNumbering::Legacy`].
    fn legacy_iv_sector(&self, sector: u64) -> Result<u64> {
        self.iv_tweak.checked_add(sector).ok_or_else(|| {
            crate::Error::InvalidImage(format!(
                "luks: iv_tweak {} + sector {sector} overflows",
                self.iv_tweak
            ))
        })
    }

    /// Decrypt whole sectors starting at payload sector `sector`.
    fn decrypt_sectors(&self, sector: u64, buf: &mut [u8]) -> Result<()> {
        match self.iv_numbering {
            IvNumbering::DmCrypt => self.cipher.decrypt_iv512(self.iv_sector(sector), buf),
            IvNumbering::Legacy => self.cipher.decrypt(self.legacy_iv_sector(sector)?, buf),
        }
    }

    /// Encrypt whole sectors starting at payload sector `sector`.
    fn encrypt_sectors(&self, sector: u64, buf: &mut [u8]) -> Result<()> {
        match self.iv_numbering {
            IvNumbering::DmCrypt => self.cipher.encrypt_iv512(self.iv_sector(sector), buf),
            IvNumbering::Legacy => self.cipher.encrypt(self.legacy_iv_sector(sector)?, buf),
        }
    }

    /// Refuse any write while no numbering was picked and the two give
    /// some payload sector different IVs: written under the wrong one,
    /// the volume would hold sectors of both numberings, and neither would
    /// read it whole. Under either numbering a sector's IV is a one-to-one
    /// function of a value affine in the sector number, modulo 2^64 (2^32
    /// for `plain`; `benbi` shifts it first), so two numberings that agree
    /// on sectors 0 and 1 agree on every sector. A volume with one sector
    /// has only sector 0 to compare.
    fn check_write(&self) -> Result<()> {
        if self.iv_numbering_chosen {
            return Ok(());
        }
        let sectors = self.payload_size / self.cipher.sector_size() as u64;
        let differ = (0..sectors.min(2)).any(|s| match self.legacy_iv_sector(s) {
            Ok(legacy) => !self.cipher.same_iv_as_iv512(legacy, self.iv_sector(s)),
            Err(_) => true,
        });
        if !differ {
            return Ok(());
        }
        Err(crate::Error::Unsupported(
            "luks: on this volume fstool 0.6.1 and earlier numbered the payload IVs \
             differently from dm-crypt, and nothing in the header says which wrote it; a \
             write under the wrong numbering would leave sectors of both. Call \
             LuksBackend::set_iv_numbering before writing (IvNumbering::DmCrypt for a \
             volume Linux or a newer fstool wrote, IvNumbering::Legacy for older fstool \
             data; `--luks-iv-numbering dm-crypt|legacy` on the fstool command line)"
                .into(),
        ))
    }

    /// Read and decrypt the single sector `sector` into `scratch[..ss]`.
    fn read_sector_to_scratch(&mut self, sector: u64) -> Result<()> {
        let ss = self.cipher.sector_size() as usize;
        let at = self.payload_offset + sector * ss as u64;
        self.scratch(ss);
        let scratch = &mut self.scratch[..ss];
        self.inner.read_at(at, scratch)?;
        let mut sector_buf = std::mem::take(&mut self.scratch);
        let r = self.decrypt_sectors(sector, &mut sector_buf[..ss]);
        self.scratch = sector_buf;
        r
    }

    /// Decrypt `[offset, offset + buf.len())` of the payload into `buf`.
    ///
    /// Whole sectors are read straight into `buf` and decrypted in place;
    /// only a partial first or last sector goes through the bounce buffer.
    fn read_plain(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.bounds(offset, buf.len() as u64)?;
        let ss = self.cipher.sector_size() as u64;
        let mut done = 0usize;
        while done < buf.len() {
            let cur = offset + done as u64;
            let sector = cur / ss;
            let skew = (cur - sector * ss) as usize;
            let left = buf.len() - done;
            if skew != 0 || (left as u64) < ss {
                // The last sector of the payload is a whole sector by
                // construction, so the read never runs past the container.
                self.read_sector_to_scratch(sector)?;
                let take = (ss as usize - skew).min(left);
                buf[done..done + take].copy_from_slice(&self.scratch[skew..skew + take]);
                done += take;
            } else {
                let n = left - left % ss as usize;
                let out = &mut buf[done..done + n];
                self.inner.read_at(self.payload_offset + sector * ss, out)?;
                self.decrypt_sectors(sector, out)?;
                done += n;
            }
        }
        Ok(())
    }

    /// Encrypt `buf` into `[offset, offset + buf.len())` of the payload.
    ///
    /// A write that starts or ends mid-sector reads that one sector back
    /// first: the cipher works on whole sectors, so the untouched bytes
    /// have to be re-encrypted alongside the new ones. The whole sectors
    /// in between are encrypted out of place in bounded batches and never
    /// read.
    fn write_plain(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if self.read_only {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "LuksBackend opened read-only — write refused",
            )));
        }
        self.bounds(offset, buf.len() as u64)?;
        self.check_write()?;
        let ss = self.cipher.sector_size() as u64;
        let mut done = 0usize;
        while done < buf.len() {
            let cur = offset + done as u64;
            let sector = cur / ss;
            let skew = (cur - sector * ss) as usize;
            let left = buf.len() - done;
            let at = self.payload_offset + sector * ss;
            let take = if skew != 0 || (left as u64) < ss {
                // Read-modify-write of one partial sector, the first or
                // the last.
                self.read_sector_to_scratch(sector)?;
                let take = (ss as usize - skew).min(left);
                self.scratch[skew..skew + take].copy_from_slice(&buf[done..done + take]);
                take
            } else {
                // Whole sectors, encrypted from a copy; capped so a huge
                // write doesn't allocate a huge buffer.
                let n = (left - left % ss as usize).min(CHUNK_BYTES.max(ss) as usize);
                self.scratch(n).copy_from_slice(&buf[done..done + n]);
                n
            };
            let span = (take + skew).div_ceil(ss as usize) * ss as usize;
            let mut scratch = std::mem::take(&mut self.scratch);
            let r = self
                .encrypt_sectors(sector, &mut scratch[..span])
                .and_then(|()| self.inner.write_at(at, &scratch[..span]));
            self.scratch = scratch;
            r?;
            done += take;
        }
        Ok(())
    }
}

impl<B: BlockDevice> Read for LuksBackend<B> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.payload_size.saturating_sub(self.cursor);
        let n = (buf.len() as u64).min(remaining) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.read_plain(self.cursor, &mut buf[..n])
            .map_err(io::Error::other)?;
        self.cursor += n as u64;
        Ok(n)
    }
}

impl<B: BlockDevice> Write for LuksBackend<B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let remaining = self.payload_size.saturating_sub(self.cursor);
        let n = (buf.len() as u64).min(remaining) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.write_plain(self.cursor, &buf[..n])
            .map_err(io::Error::other)?;
        self.cursor += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<B: BlockDevice> Seek for LuksBackend<B> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::End(n) => self
                .payload_size
                .checked_add_signed(n)
                .ok_or_else(|| io::Error::other("luks: seek past i64 bounds"))?,
            SeekFrom::Current(n) => self
                .cursor
                .checked_add_signed(n)
                .ok_or_else(|| io::Error::other("luks: seek past i64 bounds"))?,
        };
        self.cursor = new;
        Ok(self.cursor)
    }
}

impl<B: BlockDevice> BlockDevice for LuksBackend<B> {
    fn block_size(&self) -> u32 {
        self.cipher.sector_size()
    }

    fn total_size(&self) -> u64 {
        self.payload_size
    }

    fn sync(&mut self) -> Result<()> {
        self.inner.sync()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.read_plain(offset, buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        self.write_plain(offset, buf)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
        // Encrypted zeros are not zeros on disk, so there is no sparse
        // shortcut here: every covered sector must actually be written.
        if len == 0 {
            return Ok(());
        }
        self.bounds(offset, len)?;
        let zero = vec![0u8; len.min(CHUNK_BYTES) as usize];
        let mut written = 0u64;
        while written < len {
            let n = (len - written).min(CHUNK_BYTES) as usize;
            self.write_plain(offset + written, &zero[..n])?;
            written += n as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;

    /// Format a small volume in memory, then reopen it and check the
    /// plaintext survives a round trip.
    fn round_trip(opts: FormatOpts, passphrase: &str) {
        let dev = MemoryBackend::new(8 * 1024 * 1024);
        let mut vol = format(dev, passphrase, &opts).unwrap();

        let payload = vol.total_size();
        assert!(payload > 0);

        let pattern: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        vol.write_at(0, &pattern).unwrap();
        vol.write_at(payload - 512, &pattern[..512]).unwrap();
        // A deliberately unaligned write, to exercise read-modify-write.
        vol.write_at(1234, b"unaligned payload bytes").unwrap();
        vol.sync().unwrap();

        let dev = vol.into_inner();
        let mut vol = LuksBackend::open(dev, passphrase).unwrap();
        assert_eq!(vol.total_size(), payload);

        let mut buf = vec![0u8; 4096];
        vol.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf[..1234], &pattern[..1234]);
        assert_eq!(&buf[1234..1234 + 23], b"unaligned payload bytes");
        let mut tail = [0u8; 512];
        vol.read_at(payload - 512, &mut tail).unwrap();
        assert_eq!(&tail[..], &pattern[..512]);
    }

    #[test]
    fn luks2_round_trips() {
        round_trip(FormatOpts::fast_for_tests(), "hunter2");
    }

    #[test]
    fn luks1_round_trips() {
        let mut opts = FormatOpts::fast_for_tests();
        opts.version = Version::V1;
        round_trip(opts, "hunter2");
    }

    #[test]
    fn luks1_cbc_essiv_round_trips() {
        let mut opts = FormatOpts::fast_for_tests();
        opts.version = Version::V1;
        opts.cipher = "aes-cbc-essiv:sha256".into();
        opts.key_bytes = 32;
        round_trip(opts, "hunter2");
    }

    #[test]
    fn luks2_4k_sectors_round_trip() {
        let mut opts = FormatOpts::fast_for_tests();
        opts.sector_size = 4096;
        round_trip(opts, "hunter2");
    }

    /// dm-crypt numbers IVs in 512-byte units even for 4096-byte sectors
    /// (cryptsetup never sets `iv_large_sectors` for LUKS), so payload
    /// sector 1 of a 4096-byte-sector volume is encrypted with IV 8.
    #[test]
    fn large_sectors_use_512_byte_iv_units_like_dm_crypt() {
        let mut opts = FormatOpts::fast_for_tests();
        opts.sector_size = 4096;
        let mut vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let plain: Vec<u8> = (0..4096).map(|i| (i * 7 % 256) as u8).collect();
        vol.write_at(4096, &plain).unwrap();
        let off = vol.payload_offset();
        let mk = vol.master_key().as_bytes().to_vec();
        let mut dev = vol.into_inner();
        let mut raw = vec![0u8; 4096];
        dev.read_at(off + 4096, &mut raw).unwrap();
        let spec = crypt::CipherSpec::parse("aes-xts-plain64", mk.len()).unwrap();
        let c = SectorCipher::new(spec, &mk, 4096).unwrap();
        // Through the plain sector-numbered path too (the one the IEEE
        // 1619 vectors pin): a single sector with plain64 IV 8.
        let mut again = raw.clone();
        c.decrypt(8, &mut again).unwrap();
        assert_eq!(again, plain);
        c.decrypt_iv512(8, &mut raw).unwrap();
        assert_eq!(raw, plain);
    }

    /// A LUKS2 segment's `iv_tweak` is not added: cryptsetup activates an
    /// at-rest volume with dm-crypt `iv_offset` 0. Data written before the
    /// header is given `iv_tweak = 8` reads back unchanged afterwards.
    #[test]
    fn a_segment_iv_tweak_is_not_added() {
        let mut opts = FormatOpts::fast_for_tests();
        opts.sector_size = 4096;
        let mut vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let plain: Vec<u8> = (0..8192).map(|i| (i * 5 % 256) as u8).collect();
        vol.write_at(4096, &plain).unwrap();
        let mut dev = vol.into_inner();
        set_segment_iv_tweak(&mut dev, 8);
        let mut vol = LuksBackend::open(dev, "pw").unwrap();
        let mut back = vec![0u8; 8192];
        vol.read_at(4096, &mut back).unwrap();
        assert_eq!(back, plain);
    }

    /// Rewrite both LUKS2 header copies with the segment's `iv_tweak`.
    fn set_segment_iv_tweak(dev: &mut MemoryBackend, iv_tweak: u64) {
        let mut at = 0u64;
        for _ in 0..2 {
            let mut region = vec![0u8; v2::DEFAULT_HDR_BYTES as usize];
            dev.read_at(at, &mut region).unwrap();
            let bin = v2::BinHeader::decode(&region).unwrap();
            let mut meta = v2::Metadata::parse(v2::json_text(&region).unwrap()).unwrap();
            for seg in meta.segments.values_mut() {
                seg.iv_tweak = iv_tweak;
            }
            let sealed = v2::seal(&bin, &meta.to_json().unwrap()).unwrap();
            dev.write_at(at, &sealed).unwrap();
            at += bin.hdr_size;
        }
    }

    /// A 4096-byte-sector volume with `iv_tweak` 3 whose payload sectors 1
    /// and 2 hold `plain`, encrypted as fstool 0.6.1 did: IV sectors
    /// `3 + 1` and `3 + 2`. Returns the reopened volume (no numbering
    /// picked) and `plain`.
    fn volume_written_by_0_6_1() -> (LuksBackend<MemoryBackend>, Vec<u8>) {
        let mut opts = FormatOpts::fast_for_tests();
        opts.sector_size = 4096;
        let vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let off = vol.payload_offset();
        let mk = vol.master_key().as_bytes().to_vec();
        let mut dev = vol.into_inner();
        set_segment_iv_tweak(&mut dev, 3);
        let plain: Vec<u8> = (0..8192).map(|i| (i * 11 % 256) as u8).collect();
        let spec = crypt::CipherSpec::parse("aes-xts-plain64", mk.len()).unwrap();
        let mut ct = plain.clone();
        SectorCipher::new(spec, &mk, 4096)
            .unwrap()
            .encrypt(3 + 1, &mut ct)
            .unwrap();
        dev.write_at(off + 4096, &ct).unwrap();
        (LuksBackend::open(dev, "pw").unwrap(), plain)
    }

    /// `IvNumbering::Legacy` reads what fstool 0.6.1 wrote; the default
    /// dm-crypt numbering does not.
    #[test]
    fn legacy_numbering_reads_what_0_6_1_wrote() {
        let (mut vol, plain) = volume_written_by_0_6_1();
        assert_eq!(vol.iv_numbering(), IvNumbering::DmCrypt);
        let mut back = vec![0u8; 8192];
        vol.read_at(4096, &mut back).unwrap();
        assert_ne!(back, plain);
        vol.set_iv_numbering(IvNumbering::Legacy);
        vol.read_at(4096, &mut back).unwrap();
        assert_eq!(back, plain);
        // And writes back the same way, a partial sector included.
        vol.write_at(4096 + 100, &[0xEE; 50]).unwrap();
        vol.read_at(4096, &mut back).unwrap();
        let mut want = plain.clone();
        want[100..150].fill(0xEE);
        assert_eq!(back, want);
    }

    /// Until a numbering is picked, every write is refused where the two
    /// numberings differ, whole sectors included, and leaves the volume
    /// byte for byte as it was: written under the wrong numbering, the
    /// volume would hold sectors of both. Reads, and volumes where the two
    /// agree, are not affected.
    #[test]
    fn writes_need_a_numbering_where_the_two_differ() {
        let raw = |vol: &mut LuksBackend<MemoryBackend>| {
            let mut raw = vec![0u8; 8 * 1024 * 1024];
            vol.inner.read_at(0, &mut raw).unwrap();
            raw
        };
        let (mut vol, plain) = volume_written_by_0_6_1();
        let before = raw(&mut vol);
        let refused = |r: Result<()>| {
            let err = r.unwrap_err();
            assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
        };
        refused(vol.write_at(4096, &[0xEE; 4096]));
        refused(vol.write_at(4096 + 100, &[0xEE; 50]));
        refused(vol.zero_range(4096, CHUNK_BYTES + 100));
        assert!(
            raw(&mut vol) == before,
            "a refused write changed the volume"
        );
        let mut back = vec![0u8; 8192];
        vol.read_at(4096, &mut back).unwrap();

        // Picking the numbering that wrote the data makes every write safe.
        vol.set_iv_numbering(IvNumbering::Legacy);
        vol.write_at(4096 + 100, &[0xEE; 50]).unwrap();
        vol.read_at(4096, &mut back).unwrap();
        assert_eq!(&back[..100], &plain[..100]);
        assert_eq!(&back[150..], &plain[150..]);

        // So does picking dm-crypt's, on a fresh reopen; and without
        // iv_tweak, 4096-byte sectors still number differently from sector
        // 1 on.
        let mut opts = FormatOpts::fast_for_tests();
        opts.sector_size = 4096;
        let vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let mut vol = LuksBackend::open(vol.into_inner(), "pw").unwrap();
        refused(vol.write_at(0, &[3; 4096]));
        vol.set_iv_numbering(IvNumbering::DmCrypt);
        vol.write_at(4096, &[3; 4096]).unwrap();
        let mut sector = vec![0u8; 4096];
        vol.read_at(4096, &mut sector).unwrap();
        assert!(sector.iter().all(|&b| b == 3));

        // A 4096-byte-sector volume with one payload sector has only sector
        // 0, which both number 0: no choice is needed.
        let offset = vol.payload_offset();
        let vol = format(MemoryBackend::new(offset + 4096), "pw", &opts).unwrap();
        let mut vol = LuksBackend::open(vol.into_inner(), "pw").unwrap();
        assert_eq!(vol.total_size(), 4096);
        vol.write_at(100, &[5; 50]).unwrap();
        vol.read_at(0, &mut sector).unwrap();
        assert!(sector[100..150].iter().all(|&b| b == 5));

        // With 512-byte sectors the two numberings agree everywhere.
        let vol = format(
            MemoryBackend::new(8 * 1024 * 1024),
            "pw",
            &FormatOpts::fast_for_tests(),
        )
        .unwrap();
        let mut vol = LuksBackend::open(vol.into_inner(), "pw").unwrap();
        vol.write_at(4096 + 100, &[4; 50]).unwrap();
        vol.zero_range(0, 4096).unwrap();
    }

    #[test]
    fn wrong_passphrase_is_refused() {
        for version in [Version::V1, Version::V2] {
            let mut opts = FormatOpts::fast_for_tests();
            opts.version = version;
            let vol = format(MemoryBackend::new(8 * 1024 * 1024), "right", &opts).unwrap();
            let dev = vol.into_inner();
            let err = LuksBackend::open(dev, "wrong").unwrap_err();
            assert!(
                matches!(err, crate::Error::InvalidArgument(_)),
                "{version:?}: {err}"
            );
        }
    }

    #[test]
    fn ciphertext_on_disk_is_not_the_plaintext() {
        let opts = FormatOpts::fast_for_tests();
        let mut vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let offset = vol.payload_offset();
        vol.write_at(0, &[0xAAu8; 4096]).unwrap();
        let mut dev = vol.into_inner();

        let mut raw = [0u8; 4096];
        dev.read_at(offset, &mut raw).unwrap();
        assert!(
            raw.iter().any(|&b| b != 0xAA),
            "payload stored in the clear"
        );
        // Two identical plaintext sectors must not produce identical
        // ciphertext — that is what the per-sector IV buys.
        assert_ne!(&raw[..512], &raw[512..1024]);
    }

    #[test]
    fn master_key_unlocks_without_the_passphrase() {
        let opts = FormatOpts::fast_for_tests();
        let vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let mk = vol.master_key().as_bytes().to_vec();
        let dev = vol.into_inner();

        let vol = LuksBackend::open_with_master_key(dev, &mk).unwrap();
        assert_eq!(vol.master_key().as_bytes(), &mk[..]);
        let dev = vol.into_inner();

        let mut wrong = mk.clone();
        wrong[0] ^= 0xff;
        assert!(LuksBackend::open_with_master_key(dev, &wrong).is_err());
    }

    #[test]
    fn probe_recognises_both_versions() {
        for (version, expect) in [(Version::V1, Version::V1), (Version::V2, Version::V2)] {
            let mut opts = FormatOpts::fast_for_tests();
            opts.version = version;
            let vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
            let mut dev = vol.into_inner();
            assert_eq!(probe(&mut dev), Some(expect));
        }
        let mut plain = MemoryBackend::new(65536);
        assert_eq!(probe(&mut plain), None);
    }

    #[test]
    fn read_only_refuses_writes() {
        let opts = FormatOpts::fast_for_tests();
        let vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let dev = vol.into_inner();
        let mut vol = LuksBackend::open_read_only(dev, "pw").unwrap();
        let err = vol.write_at(0, b"nope").unwrap_err();
        assert!(matches!(err, crate::Error::Io(_)));
        // Reads still work.
        let mut buf = [0u8; 512];
        vol.read_at(0, &mut buf).unwrap();
    }

    #[test]
    fn out_of_bounds_is_rejected() {
        let opts = FormatOpts::fast_for_tests();
        let mut vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let size = vol.total_size();
        let mut buf = [0u8; 16];
        assert!(matches!(
            vol.read_at(size, &mut buf),
            Err(crate::Error::OutOfBounds { .. })
        ));
        assert!(matches!(
            vol.write_at(size - 8, &[0u8; 16]),
            Err(crate::Error::OutOfBounds { .. })
        ));
    }

    /// A large read must be split into bounded chunks and still come back
    /// byte-identical.
    #[test]
    fn multi_chunk_io_round_trips() {
        let opts = FormatOpts::fast_for_tests();
        let mut vol = format(MemoryBackend::new(16 * 1024 * 1024), "pw", &opts).unwrap();
        let len = (3 * CHUNK_BYTES as usize).min(vol.total_size() as usize);
        let data: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) % 256) as u8).collect();
        vol.write_at(0, &data).unwrap();
        let mut back = vec![0u8; len];
        vol.read_at(0, &mut back).unwrap();
        assert_eq!(back, data);
    }

    /// Partial sectors cost one sector of read-back each, and whole
    /// sectors move in one call with no read-back at all.
    #[test]
    fn io_reads_back_only_partial_sectors() {
        use crate::block::test_util::Counting;
        let opts = FormatOpts::fast_for_tests();
        let mut vol = format(
            Counting::new(MemoryBackend::new(8 * 1024 * 1024)),
            "pw",
            &opts,
        )
        .unwrap();
        let ss = vol.block_size() as u64;
        let data: Vec<u8> = (0..65_536u32).map(|i| (i * 13 % 253) as u8).collect();
        // A known background, since the fresh payload decrypts to noise.
        vol.write_at(0, &[0x5au8; 70_000 / 4096 * 4096 + 4096])
            .unwrap();

        // Unaligned write: head and tail sectors read back, nothing else.
        vol.inner.reset();
        vol.write_at(100, &data).unwrap();
        assert!(vol.inner.read_bytes <= 2 * ss, "{}", vol.inner.read_bytes);
        assert!(vol.inner.reads <= 2);
        assert!(vol.inner.writes <= 3);
        assert_eq!(vol.inner.written_bytes, 65_536 + ss);

        // Aligned write: no read-back, one call.
        vol.inner.reset();
        vol.write_at(131_072, &data).unwrap();
        assert_eq!((vol.inner.reads, vol.inner.writes), (0, 1));

        // Aligned read: one call, exactly the bytes asked for.
        vol.inner.reset();
        let mut back = vec![0u8; data.len()];
        vol.read_at(131_072, &mut back).unwrap();
        assert_eq!(back, data);
        assert_eq!((vol.inner.reads, vol.inner.read_bytes), (1, 65_536));

        // Unaligned read: at most head + middle + tail.
        vol.inner.reset();
        vol.read_at(100, &mut back).unwrap();
        assert_eq!(back, data);
        assert!(vol.inner.reads <= 3);
        assert!(vol.inner.read_bytes <= 65_536 + ss);

        // Bytes around the unaligned write survived its read-modify-write.
        let mut edge = [0xffu8; 100];
        vol.read_at(0, &mut edge).unwrap();
        assert!(edge.iter().all(|&b| b == 0x5a));
        let mut after = [0xffu8; 10];
        vol.read_at(100 + 65_536, &mut after).unwrap();
        assert!(after.iter().all(|&b| b == 0x5a));
    }

    #[test]
    fn zero_range_clears_the_plaintext() {
        let opts = FormatOpts::fast_for_tests();
        let mut vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        vol.write_at(0, &[0xffu8; 8192]).unwrap();
        vol.zero_range(512, 4096).unwrap();
        let mut buf = [0u8; 8192];
        vol.read_at(0, &mut buf).unwrap();
        assert!(buf[..512].iter().all(|&b| b == 0xff));
        assert!(buf[512..4608].iter().all(|&b| b == 0));
        assert!(buf[4608..].iter().all(|&b| b == 0xff));
    }

    /// A LUKS2 volume must still open when the *primary* binary header is
    /// destroyed outright — that is what the spare copy is for.
    #[test]
    fn opens_from_the_spare_when_the_primary_header_is_destroyed() {
        let opts = FormatOpts::fast_for_tests();
        let vol = format(MemoryBackend::new(8 * 1024 * 1024), "pw", &opts).unwrap();
        let mut dev = vol.into_inner();
        // Wipe the whole primary binary header, magic included.
        dev.write_at(0, &vec![0u8; v2::BIN_HDR_BYTES]).unwrap();

        let vol = LuksBackend::open(dev, "pw").unwrap();
        assert_eq!(vol.version(), Version::V2);
    }

    #[test]
    fn version_displays_as_the_format_name() {
        assert_eq!(Version::V1.to_string(), "LUKS1");
        assert_eq!(Version::V2.to_string(), "LUKS2");
    }

    #[test]
    fn master_key_debug_does_not_leak() {
        let k = MasterKey::new(vec![1, 2, 3, 4]);
        assert_eq!(format!("{k:?}"), "MasterKey(4 bytes, redacted)");
    }
}
