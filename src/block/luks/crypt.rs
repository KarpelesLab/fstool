//! Sector-addressed disk encryption — the cipher engine shared by LUKS
//! and qcow2.
//!
//! Full-disk encryption schemes all have the same shape: the volume is cut
//! into fixed-size *sectors*, each sector is encrypted independently, and
//! the sector's index feeds an *IV generator* so identical plaintext at
//! different offsets encrypts differently. dm-crypt (and therefore LUKS)
//! spells the whole arrangement as one string:
//!
//! ```text
//!     aes    -    xts   -   plain64
//!     ^^^         ^^^       ^^^^^^^
//!     cipher      mode      IV generator
//! ```
//!
//! [`CipherSpec::parse`] turns that string into a spec, and
//! [`SectorCipher::new`] keys it. From then on the caller works in whole
//! sectors: [`SectorCipher::decrypt`] and [`SectorCipher::encrypt`] take a
//! buffer of *n* consecutive sectors plus the index of the first one.
//!
//! ## What is implemented
//!
//! - **Ciphers** — the four 128-bit-block ciphers `purecrypto` provides:
//!   `aes`, `camellia`, `aria` (128/192/256-bit keys each) and `sm4`
//!   (128-bit). `serpent` and `twofish` are recognised well enough to
//!   produce a precise [`crate::Error::Unsupported`] rather than a
//!   confusing parse failure.
//! - **Modes** — `xts` (the modern default; the key is split in half into
//!   a data key and a tweak key), `cbc`, `ctr` and `ecb`.
//! - **IV generators** — `plain`, `plain64`, `plain64be`, `benbi`,
//!   `null`, and `essiv:<hash>` for `sha1` / `sha256` / `sha512` /
//!   `ripemd160`. Under XTS the generated IV *is* the tweak block, as in
//!   dm-crypt — so `aes-xts-plain64` is the bare sector index, while
//!   `aes-xts-plain` wraps at 2^32 sectors and `plain64be`, `benbi`,
//!   `essiv` and `null` each tweak differently.
//!
//! ## Integrity
//!
//! None of these modes authenticate. A corrupted or tampered sector
//! decrypts to garbage rather than failing — exactly as it does under
//! dm-crypt. LUKS's own integrity story (`--integrity`, the `dm-integrity`
//! layer underneath) is a separate on-disk format and is not implemented;
//! [`crate::block::luks`] rejects volumes that ask for it.

use purecrypto::cipher::{
    Aes128, Aes192, Aes256, Aria128, Aria192, Aria256, Camellia128, Camellia192, Camellia256, Cbc,
    Ctr, Sm4, Xts,
};
use purecrypto::hash::HashAlgorithm;

use super::hash;
use crate::Result;

/// The block cipher underneath the mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    /// AES (Rijndael), 128/192/256-bit keys. The cryptsetup default.
    Aes,
    /// Camellia, 128/192/256-bit keys.
    Camellia,
    /// ARIA, 128/192/256-bit keys.
    Aria,
    /// SM4, 128-bit keys only.
    Sm4,
}

impl Algo {
    fn name(self) -> &'static str {
        match self {
            Algo::Aes => "aes",
            Algo::Camellia => "camellia",
            Algo::Aria => "aria",
            Algo::Sm4 => "sm4",
        }
    }
}

/// Chaining mode applied within a sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// XEX-based tweaked codebook with ciphertext stealing (IEEE 1619).
    /// Consumes *twice* the cipher's key length: the first half keys the
    /// data cipher, the second half the tweak cipher.
    Xts,
    /// Cipher block chaining, restarted at every sector with the IV the
    /// generator produces.
    Cbc,
    /// Counter mode, seeded per sector from the IV generator.
    Ctr,
    /// Raw ECB — no IV at all. Present because dm-crypt accepts it; it
    /// leaks plaintext equality between blocks and should not be chosen
    /// for anything new.
    Ecb,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Xts => "xts",
            Mode::Cbc => "cbc",
            Mode::Ctr => "ctr",
            Mode::Ecb => "ecb",
        }
    }
}

/// How the per-sector IV is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IvGen {
    /// 32-bit little-endian sector index in the first 4 bytes, rest zero.
    Plain,
    /// 64-bit little-endian sector index in the first 8 bytes, rest zero.
    Plain64,
    /// 64-bit big-endian sector index in the *last* 8 bytes, rest zero.
    Plain64Be,
    /// `(sector << shift) + 1` big-endian in the last 8 bytes, where
    /// `shift = log2(sector_size / 16)`. Numbers each cipher block of the
    /// volume from 1 rather than each sector.
    Benbi,
    /// All-zero IV.
    Null,
    /// Encrypted salt-sector IV: `IV = E_salt(plain64)` where the salt key
    /// is `hash(master_key)`. The digest length therefore has to be a legal
    /// key length for the cipher — `essiv:sha256` with AES, in practice.
    Essiv(HashAlgorithm),
}

impl IvGen {
    fn name(self) -> String {
        match self {
            IvGen::Plain => "plain".into(),
            IvGen::Plain64 => "plain64".into(),
            IvGen::Plain64Be => "plain64be".into(),
            IvGen::Benbi => "benbi".into(),
            IvGen::Null => "null".into(),
            IvGen::Essiv(h) => format!("essiv:{}", h.name()),
        }
    }
}

/// A parsed `cipher-mode-ivgen` specification plus its key length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherSpec {
    pub algo: Algo,
    pub mode: Mode,
    pub ivgen: IvGen,
    /// Total key length in bytes, as the container records it. For XTS
    /// this counts *both* halves.
    pub key_bytes: usize,
}

impl CipherSpec {
    /// Parse a dm-crypt cipher string — `"aes-xts-plain64"`,
    /// `"aes-cbc-essiv:sha256"`, `"aes-ecb"` — together with the key
    /// length the container declares.
    ///
    /// LUKS1 splits the string in two on disk (`cipher-name` = `"aes"`,
    /// `cipher-mode` = `"xts-plain64"`); join them with a `-` and pass the
    /// result here. LUKS2 and qcow2 already store it joined.
    pub fn parse(spec: &str, key_bytes: usize) -> Result<Self> {
        let mut parts = spec.split('-');
        let cipher = parts.next().unwrap_or("");
        let mode = parts.next().unwrap_or("");
        // The IV generator may itself contain a `-` (none in practice, but
        // `essiv:sha256` does contain a `:`), so take everything left.
        let ivspec: Vec<&str> = parts.collect();
        let ivspec = ivspec.join("-");

        let algo = match cipher {
            "aes" => Algo::Aes,
            "camellia" => Algo::Camellia,
            "aria" => Algo::Aria,
            "sm4" => Algo::Sm4,
            "serpent" | "twofish" | "cast5" | "cast6" | "blowfish" => {
                return Err(crate::Error::Unsupported(format!(
                    "crypt: cipher `{cipher}` is not implemented (purecrypto offers \
                     aes, camellia, aria and sm4)"
                )));
            }
            other => {
                return Err(crate::Error::Unsupported(format!(
                    "crypt: unknown cipher `{other}` in spec `{spec}`"
                )));
            }
        };

        let mode = match mode {
            "xts" => Mode::Xts,
            "cbc" => Mode::Cbc,
            "ctr" => Mode::Ctr,
            "ecb" => Mode::Ecb,
            "lrw" | "xex" => {
                return Err(crate::Error::Unsupported(format!(
                    "crypt: mode `{mode}` is not implemented"
                )));
            }
            other => {
                return Err(crate::Error::Unsupported(format!(
                    "crypt: unknown mode `{other}` in spec `{spec}`"
                )));
            }
        };

        // ECB takes no IV generator; every other mode requires one, except
        // XTS, where a missing one means the plain64 tweak (the bare sector
        // index) that `aes-xts` has always meant here.
        let ivgen = match ivspec.as_str() {
            "" if mode == Mode::Ecb => IvGen::Null,
            "" if mode == Mode::Xts => IvGen::Plain64,
            "" => {
                return Err(crate::Error::InvalidImage(format!(
                    "crypt: spec `{spec}` names mode `{}` but no IV generator",
                    mode.name()
                )));
            }
            "plain" => IvGen::Plain,
            "plain64" => IvGen::Plain64,
            "plain64be" => IvGen::Plain64Be,
            "benbi" => IvGen::Benbi,
            "null" => IvGen::Null,
            other => match other.strip_prefix("essiv:") {
                Some(h) => IvGen::Essiv(hash::parse(h)?),
                None => {
                    return Err(crate::Error::Unsupported(format!(
                        "crypt: unknown IV generator `{other}` in spec `{spec}`"
                    )));
                }
            },
        };

        let spec = Self {
            algo,
            mode,
            ivgen,
            key_bytes,
        };
        spec.validate_key_len()?;
        Ok(spec)
    }

    /// Render back to the dm-crypt string this spec parsed from.
    pub fn to_spec_string(&self) -> String {
        match self.mode {
            Mode::Ecb => format!("{}-ecb", self.algo.name()),
            _ => format!(
                "{}-{}-{}",
                self.algo.name(),
                self.mode.name(),
                self.ivgen.name()
            ),
        }
    }

    /// The key length one cipher instance consumes — half of `key_bytes`
    /// under XTS, all of it otherwise.
    fn cipher_key_bytes(&self) -> usize {
        match self.mode {
            Mode::Xts => self.key_bytes / 2,
            _ => self.key_bytes,
        }
    }

    fn validate_key_len(&self) -> Result<()> {
        if matches!(self.mode, Mode::Xts) && !self.key_bytes.is_multiple_of(2) {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: XTS needs an even key length, got {} bytes",
                self.key_bytes
            )));
        }
        let per = self.cipher_key_bytes();
        let ok = match self.algo {
            Algo::Aes | Algo::Camellia | Algo::Aria => matches!(per, 16 | 24 | 32),
            Algo::Sm4 => per == 16,
        };
        if !ok {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: {} does not take a {}-byte key (total key length {})",
                self.algo.name(),
                per,
                self.key_bytes
            )));
        }
        Ok(())
    }
}

// One `purecrypto` block cipher per (algorithm, key length) pair, plus the
// XTS wrapper around the same set. `Xts<C>` is generic over a *sized*
// `BlockCipher`, and `BlockCipher` carries associated consts so it is not
// object safe — hence a pair of parallel enums generated from one table
// rather than a `Box<dyn BlockCipher>`.
macro_rules! block_ciphers {
    ($( $variant:ident => ($ty:ty, $algo:expr, $klen:literal) ),+ $(,)?) => {
        /// A keyed block cipher, one variant per (algorithm, key length).
        enum Block { $( $variant($ty), )+ }

        /// An XTS context over the same set. Holds two independently keyed
        /// ciphers of the same type (data key, tweak key).
        enum XtsCipher { $( $variant(Xts<$ty>), )+ }

        impl Block {
            fn new(algo: Algo, key: &[u8]) -> Result<Self> {
                $(
                    if algo == $algo && key.len() == $klen {
                        let k: &[u8; $klen] = key.try_into().expect("length just checked");
                        return Ok(Block::$variant(<$ty>::new(k)));
                    }
                )+
                Err(crate::Error::InvalidImage(format!(
                    "crypt: {} does not take a {}-byte key",
                    algo.name(),
                    key.len()
                )))
            }

            fn encrypt_block(&self, b: &mut [u8; 16]) {
                use purecrypto::cipher::BlockCipher as _;
                match self { $( Block::$variant(c) => c.encrypt_block(b), )+ }
            }

            fn decrypt_block(&self, b: &mut [u8; 16]) {
                use purecrypto::cipher::BlockCipher as _;
                match self { $( Block::$variant(c) => c.decrypt_block(b), )+ }
            }

            /// A fresh CBC chain seeded with `iv`. The keyed cipher is
            /// cheap to clone (it is just the expanded key schedule), and
            /// every sector needs its own chain.
            fn cbc(&self, iv: &[u8; 16]) -> CbcCtx {
                match self { $( Block::$variant(c) => CbcCtx::$variant(Cbc::new(c.clone(), iv)), )+ }
            }

            /// A fresh CTR stream seeded with `iv`.
            fn ctr(&self, iv: &[u8; 16]) -> CtrCtx {
                match self { $( Block::$variant(c) => CtrCtx::$variant(Ctr::new(c.clone(), iv)), )+ }
            }
        }

        /// A per-sector CBC chain.
        enum CbcCtx { $( $variant(Cbc<$ty>), )+ }
        /// A per-sector CTR stream.
        enum CtrCtx { $( $variant(Ctr<$ty>), )+ }

        impl CbcCtx {
            fn encrypt(&mut self, buf: &mut [u8]) -> Result<()> {
                match self { $( CbcCtx::$variant(c) => c.encrypt(buf).map_err(cbc_err), )+ }
            }
            fn decrypt(&mut self, buf: &mut [u8]) -> Result<()> {
                match self { $( CbcCtx::$variant(c) => c.decrypt(buf).map_err(cbc_err), )+ }
            }
        }

        impl CtrCtx {
            fn apply(&mut self, buf: &mut [u8]) {
                match self { $( CtrCtx::$variant(c) => c.apply_keystream(buf), )+ }
            }
        }

        impl XtsCipher {
            fn new(algo: Algo, data_key: &[u8], tweak_key: &[u8]) -> Result<Self> {
                $(
                    if algo == $algo && data_key.len() == $klen && tweak_key.len() == $klen {
                        let d: &[u8; $klen] = data_key.try_into().expect("length just checked");
                        let t: &[u8; $klen] = tweak_key.try_into().expect("length just checked");
                        return Ok(XtsCipher::$variant(Xts::new(<$ty>::new(d), <$ty>::new(t))));
                    }
                )+
                Err(crate::Error::InvalidImage(format!(
                    "crypt: {}-xts does not take {}-byte half-keys",
                    algo.name(),
                    data_key.len()
                )))
            }

            fn encrypt_sector(&self, index: u128, buf: &mut [u8]) -> Result<()> {
                match self {
                    $( XtsCipher::$variant(c) => c.encrypt_sector(index, buf).map_err(xts_err), )+
                }
            }

            fn decrypt_sector(&self, index: u128, buf: &mut [u8]) -> Result<()> {
                match self {
                    $( XtsCipher::$variant(c) => c.decrypt_sector(index, buf).map_err(xts_err), )+
                }
            }
        }
    };
}

block_ciphers! {
    Aes128 => (Aes128, Algo::Aes, 16),
    Aes192 => (Aes192, Algo::Aes, 24),
    Aes256 => (Aes256, Algo::Aes, 32),
    Camellia128 => (Camellia128, Algo::Camellia, 16),
    Camellia192 => (Camellia192, Algo::Camellia, 24),
    Camellia256 => (Camellia256, Algo::Camellia, 32),
    Aria128 => (Aria128, Algo::Aria, 16),
    Aria192 => (Aria192, Algo::Aria, 24),
    Aria256 => (Aria256, Algo::Aria, 32),
    Sm4 => (Sm4, Algo::Sm4, 16),
}

fn cbc_err(e: purecrypto::cipher::InvalidLength) -> crate::Error {
    crate::Error::InvalidImage(format!("crypt: cbc: {e}"))
}

fn xts_err(e: purecrypto::cipher::InvalidLength) -> crate::Error {
    crate::Error::InvalidImage(format!("crypt: xts: {e}"))
}

/// Keyed engine over one [`CipherSpec`], addressed in whole sectors.
pub struct SectorCipher {
    spec: CipherSpec,
    sector_size: u32,
    /// XTS context, or `None` for the chaining modes.
    xts: Option<XtsCipher>,
    /// Data cipher for CBC / CTR / ECB, or `None` under XTS.
    block: Option<Block>,
    /// ESSIV salt cipher, keyed with `hash(master_key)`.
    essiv: Option<Block>,
    /// `log2(sector_size / 16)` — the `benbi` generator's shift.
    benbi_shift: u32,
}

impl std::fmt::Debug for SectorCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SectorCipher")
            .field("spec", &self.spec.to_spec_string())
            .field("key_bytes", &self.spec.key_bytes)
            .field("sector_size", &self.sector_size)
            .finish()
    }
}

impl SectorCipher {
    /// Key the engine. `key.len()` must equal `spec.key_bytes`, and
    /// `sector_size` must be a power of two of at least 16 bytes (the
    /// cipher block size).
    pub fn new(spec: CipherSpec, key: &[u8], sector_size: u32) -> Result<Self> {
        if key.len() != spec.key_bytes {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: key is {} bytes, spec declares {}",
                key.len(),
                spec.key_bytes
            )));
        }
        if !sector_size.is_power_of_two() || sector_size < 16 {
            return Err(crate::Error::InvalidImage(format!(
                "crypt: sector size {sector_size} must be a power of two ≥ 16"
            )));
        }

        let (xts, block) = match spec.mode {
            Mode::Xts => {
                let half = spec.key_bytes / 2;
                (
                    Some(XtsCipher::new(spec.algo, &key[..half], &key[half..])?),
                    None,
                )
            }
            _ => (None, Some(Block::new(spec.algo, key)?)),
        };

        // ESSIV keys a second cipher instance with the digest of the master
        // key, so the digest length has to be a legal key length for the
        // algorithm. cryptsetup enforces the same pairing.
        let essiv = match spec.ivgen {
            IvGen::Essiv(h) => {
                let salt = h.digest(key);
                Some(Block::new(spec.algo, salt.as_slice()).map_err(|_| {
                    crate::Error::Unsupported(format!(
                        "crypt: essiv:{} yields a {}-byte salt key, which {} does not accept",
                        h.name(),
                        salt.len(),
                        spec.algo.name()
                    ))
                })?)
            }
            _ => None,
        };

        Ok(Self {
            spec,
            sector_size,
            xts,
            block,
            essiv,
            benbi_shift: (sector_size / 16).trailing_zeros(),
        })
    }

    /// The spec this engine was keyed from.
    pub fn spec(&self) -> &CipherSpec {
        &self.spec
    }

    /// Sector size in bytes.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Build the 16-byte IV for `sector`, with `benbi_shift` for the
    /// `benbi` generator.
    fn iv(&self, sector: u64, benbi_shift: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        match self.spec.ivgen {
            IvGen::Null => {}
            IvGen::Plain => iv[..4].copy_from_slice(&(sector as u32).to_le_bytes()),
            IvGen::Plain64 => iv[..8].copy_from_slice(&sector.to_le_bytes()),
            IvGen::Plain64Be => iv[8..].copy_from_slice(&sector.to_be_bytes()),
            IvGen::Benbi => {
                // dm-crypt numbers cipher blocks from 1 across the volume.
                let val = (sector << benbi_shift).wrapping_add(1);
                iv[8..].copy_from_slice(&val.to_be_bytes());
            }
            IvGen::Essiv(_) => {
                iv[..8].copy_from_slice(&sector.to_le_bytes());
                self.essiv
                    .as_ref()
                    .expect("essiv cipher keyed alongside the ivgen")
                    .encrypt_block(&mut iv);
            }
        }
        iv
    }

    /// Decrypt `buf` in place. `buf` holds whole consecutive sectors
    /// starting at `first_sector`; its length must be a multiple of
    /// [`sector_size`](Self::sector_size).
    pub fn decrypt(&self, first_sector: u64, buf: &mut [u8]) -> Result<()> {
        self.apply(first_sector, buf, false, 1, self.benbi_shift)
    }

    /// Encrypt `buf` in place. Mirrors [`decrypt`](Self::decrypt).
    pub fn encrypt(&self, first_sector: u64, buf: &mut [u8]) -> Result<()> {
        self.apply(first_sector, buf, true, 1, self.benbi_shift)
    }

    /// Decrypt `buf` in place, numbering its sectors as dm-crypt does for a
    /// LUKS payload (no `iv_large_sectors`): `first_iv_sector` counts
    /// 512-byte units (the sector at payload byte `o` is `o / 512`),
    /// consecutive sectors are `sector_size / 512` apart, and `benbi`
    /// shifts by `9 - log2(16) = 5`. For sectors of 512 bytes this is the
    /// same numbering as [`decrypt`](Self::decrypt); below 512 bytes, a
    /// size dm-crypt does not have, it falls back to it.
    pub(crate) fn decrypt_iv512(&self, first_iv_sector: u64, buf: &mut [u8]) -> Result<()> {
        let (step, shift) = self.iv512_numbering();
        self.apply(first_iv_sector, buf, false, step, shift)
    }

    /// Encrypt `buf` in place. Mirrors [`decrypt_iv512`](Self::decrypt_iv512).
    pub(crate) fn encrypt_iv512(&self, first_iv_sector: u64, buf: &mut [u8]) -> Result<()> {
        let (step, shift) = self.iv512_numbering();
        self.apply(first_iv_sector, buf, true, step, shift)
    }

    /// Whether a sector gets the same IV as IV sector `sector` under
    /// [`encrypt`](Self::encrypt)'s numbering and as IV sector
    /// `iv512_sector` under [`encrypt_iv512`](Self::encrypt_iv512)'s: then
    /// both encrypt it the same way. Always true for `ecb`, which takes no
    /// IV, and for the `null` generator.
    pub(crate) fn same_iv_as_iv512(&self, sector: u64, iv512_sector: u64) -> bool {
        if self.spec.mode == Mode::Ecb {
            return true;
        }
        let (_, shift) = self.iv512_numbering();
        self.iv(sector, self.benbi_shift) == self.iv(iv512_sector, shift)
    }

    /// The IV step between consecutive sectors and the `benbi` shift of
    /// dm-crypt's 512-byte numbering (Linux 6.18.66
    /// `drivers/md/dm-crypt.c:1593`, and `:414-434` for a 16-byte-block
    /// transform).
    fn iv512_numbering(&self) -> (u64, u32) {
        if self.sector_size < 512 {
            (1, self.benbi_shift)
        } else {
            (self.sector_size as u64 / 512, 5)
        }
    }

    fn apply(
        &self,
        first_sector: u64,
        buf: &mut [u8],
        encrypt: bool,
        step: u64,
        benbi_shift: u32,
    ) -> Result<()> {
        let ss = self.sector_size as usize;
        if !buf.len().is_multiple_of(ss) {
            return Err(crate::Error::InvalidArgument(format!(
                "crypt: buffer of {} bytes is not a whole number of {ss}-byte sectors",
                buf.len()
            )));
        }
        for (i, sector) in buf.chunks_exact_mut(ss).enumerate() {
            let index = (i as u64)
                .checked_mul(step)
                .and_then(|o| first_sector.checked_add(o))
                .ok_or_else(|| {
                    crate::Error::InvalidArgument("crypt: sector index overflows u64".into())
                })?;
            self.apply_one(index, sector, encrypt, benbi_shift)?;
        }
        Ok(())
    }

    fn apply_one(
        &self,
        index: u64,
        sector: &mut [u8],
        encrypt: bool,
        benbi_shift: u32,
    ) -> Result<()> {
        match self.spec.mode {
            Mode::Xts => {
                // dm-crypt hands the generated IV to XTS as its tweak block,
                // so the generator matters here as much as under CBC:
                // `plain` wraps at 2^32 sectors, `plain64be` and `benbi`
                // place the counter differently, `essiv` encrypts it and
                // `null` uses one tweak throughout. purecrypto builds its
                // tweak from the little-endian bytes of the index, so
                // reading the IV back that way feeds it verbatim — and
                // leaves `plain64` bit-identical to the bare sector index.
                let tweak = u128::from_le_bytes(self.iv(index, benbi_shift));
                let xts = self.xts.as_ref().expect("xts keyed for Mode::Xts");
                if encrypt {
                    xts.encrypt_sector(tweak, sector)
                } else {
                    xts.decrypt_sector(tweak, sector)
                }
            }
            Mode::Cbc => {
                let iv = self.iv(index, benbi_shift);
                let block = self.block.as_ref().expect("block keyed for Mode::Cbc");
                let mut ctx = block.cbc(&iv);
                if encrypt {
                    ctx.encrypt(sector)
                } else {
                    ctx.decrypt(sector)
                }
            }
            Mode::Ctr => {
                let iv = self.iv(index, benbi_shift);
                let block = self.block.as_ref().expect("block keyed for Mode::Ctr");
                // CTR is its own inverse.
                block.ctr(&iv).apply(sector);
                Ok(())
            }
            Mode::Ecb => {
                let block = self.block.as_ref().expect("block keyed for Mode::Ecb");
                if !sector.len().is_multiple_of(16) {
                    return Err(crate::Error::InvalidArgument(
                        "crypt: ecb needs whole 16-byte blocks".into(),
                    ));
                }
                // The length check above leaves no remainder.
                let (blocks, _) = sector.as_chunks_mut::<16>();
                for b in blocks {
                    if encrypt {
                        block.encrypt_block(b);
                    } else {
                        block.decrypt_block(b);
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_common_specs() {
        let s = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        assert_eq!(s.algo, Algo::Aes);
        assert_eq!(s.mode, Mode::Xts);
        assert_eq!(s.ivgen, IvGen::Plain64);
        assert_eq!(s.to_spec_string(), "aes-xts-plain64");

        let s = CipherSpec::parse("aes-cbc-essiv:sha256", 32).unwrap();
        assert_eq!(s.mode, Mode::Cbc);
        assert_eq!(s.ivgen, IvGen::Essiv(HashAlgorithm::Sha256));
        assert_eq!(s.to_spec_string(), "aes-cbc-essiv:sha256");

        let s = CipherSpec::parse("aes-ecb", 32).unwrap();
        assert_eq!(s.mode, Mode::Ecb);
        assert_eq!(s.to_spec_string(), "aes-ecb");
    }

    #[test]
    fn rejects_ciphers_purecrypto_lacks() {
        let err = CipherSpec::parse("serpent-xts-plain64", 64).unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
        let err = CipherSpec::parse("twofish-cbc-essiv:sha256", 32).unwrap_err();
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
    }

    #[test]
    fn rejects_mismatched_key_lengths() {
        // XTS halves the key, so 32 total is AES-128 per half — fine.
        assert!(CipherSpec::parse("aes-xts-plain64", 32).is_ok());
        // 48 total halves to 24 (AES-192) — legal for AES.
        assert!(CipherSpec::parse("aes-xts-plain64", 48).is_ok());
        // 40 halves to 20, which is no AES key length.
        assert!(CipherSpec::parse("aes-xts-plain64", 40).is_err());
        // Odd totals cannot be halved at all.
        assert!(CipherSpec::parse("aes-xts-plain64", 33).is_err());
        // SM4 is 128-bit only.
        assert!(CipherSpec::parse("sm4-cbc-plain64", 32).is_err());
        assert!(CipherSpec::parse("sm4-cbc-plain64", 16).is_ok());
    }

    /// Every mode must round-trip a multi-sector buffer.
    #[test]
    fn round_trips_every_mode() {
        for (spec_str, key_len) in [
            ("aes-xts-plain64", 64),
            ("aes-xts-plain64", 32),
            ("aes-cbc-essiv:sha256", 32),
            ("aes-cbc-plain64", 16),
            ("aes-cbc-plain", 32),
            ("aes-cbc-plain64be", 32),
            ("aes-cbc-benbi", 32),
            ("aes-ctr-plain64", 32),
            ("aes-ecb", 32),
            ("camellia-xts-plain64", 64),
            ("aria-cbc-plain64", 32),
            ("sm4-cbc-plain64", 16),
        ] {
            let spec = CipherSpec::parse(spec_str, key_len).unwrap();
            let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let c = SectorCipher::new(spec, &key, 512).unwrap();

            let plain: Vec<u8> = (0..512 * 3).map(|i| (i % 251) as u8).collect();
            let mut buf = plain.clone();
            c.encrypt(9, &mut buf).unwrap();
            assert_ne!(buf, plain, "{spec_str} left the plaintext alone");
            c.decrypt(9, &mut buf).unwrap();
            assert_eq!(buf, plain, "{spec_str} failed to round-trip");
        }
    }

    /// The sector index must actually reach the cipher: the same plaintext
    /// at two sector indices has to encrypt differently. (ECB is the
    /// deliberate exception — it has no IV at all.)
    #[test]
    fn sector_index_diversifies_ciphertext() {
        for (spec_str, key_len) in [
            ("aes-xts-plain64", 64),
            ("aes-cbc-essiv:sha256", 32),
            ("aes-cbc-plain64", 32),
            ("aes-cbc-plain", 32),
            ("aes-cbc-plain64be", 32),
            ("aes-cbc-benbi", 32),
            ("aes-ctr-plain64", 32),
        ] {
            let spec = CipherSpec::parse(spec_str, key_len).unwrap();
            let key = vec![0x5au8; key_len];
            let c = SectorCipher::new(spec, &key, 512).unwrap();
            let mut a = vec![0u8; 512];
            let mut b = vec![0u8; 512];
            c.encrypt(0, &mut a).unwrap();
            c.encrypt(1, &mut b).unwrap();
            assert_ne!(a, b, "{spec_str} ignored the sector index");
        }
    }

    /// A wrong key must not decrypt to the original plaintext.
    #[test]
    fn wrong_key_does_not_recover_plaintext() {
        let spec = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        let plain = vec![0xa5u8; 512];
        let mut buf = plain.clone();
        SectorCipher::new(spec.clone(), &[1u8; 64], 512)
            .unwrap()
            .encrypt(0, &mut buf)
            .unwrap();
        SectorCipher::new(spec, &[2u8; 64], 512)
            .unwrap()
            .decrypt(0, &mut buf)
            .unwrap();
        assert_ne!(buf, plain);
    }

    #[test]
    fn rejects_partial_sector_buffers() {
        let spec = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        let c = SectorCipher::new(spec, &[0u8; 64], 512).unwrap();
        let mut buf = vec![0u8; 500];
        assert!(matches!(
            c.encrypt(0, &mut buf),
            Err(crate::Error::InvalidArgument(_))
        ));
    }

    /// The IV generator drives the XTS tweak, as it does in dm-crypt. It
    /// used to be ignored, so every XTS spec but `plain64` (and `plain`
    /// below 2^32 sectors) decrypted a real volume to garbage.
    #[test]
    fn xts_honours_the_iv_generator() {
        let key: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(13).wrapping_add(5))
            .collect();
        let enc = |spec: &str, sector: u64| {
            let c = SectorCipher::new(CipherSpec::parse(spec, 64).unwrap(), &key, 512).unwrap();
            let mut buf = vec![0u8; 512];
            c.encrypt(sector, &mut buf).unwrap();
            buf
        };
        // A bare `aes-xts` is plain64, and plain64 is the bare sector index
        // — the same bytes purecrypto produces from the index directly.
        assert_eq!(enc("aes-xts", 7), enc("aes-xts-plain64", 7));
        let direct = {
            use purecrypto::cipher::{Aes256, Xts};
            let d: &[u8; 32] = key[..32].try_into().unwrap();
            let t: &[u8; 32] = key[32..].try_into().unwrap();
            let x = Xts::new(Aes256::new(d), Aes256::new(t));
            let mut buf = vec![0u8; 512];
            x.encrypt_sector(7, &mut buf).unwrap();
            buf
        };
        assert_eq!(enc("aes-xts-plain64", 7), direct);

        // `plain` is the 32-bit generator: equal below 2^32, wrapping above.
        assert_eq!(enc("aes-xts-plain", 7), enc("aes-xts-plain64", 7));
        assert_eq!(enc("aes-xts-plain", 1 << 32), enc("aes-xts-plain64", 0));
        assert_ne!(enc("aes-xts-plain64", 1 << 32), enc("aes-xts-plain64", 0));

        // The other generators place (or transform) the counter differently.
        for spec in [
            "aes-xts-plain64be",
            "aes-xts-benbi",
            "aes-xts-essiv:sha256",
            "aes-xts-null",
        ] {
            assert_ne!(enc(spec, 1), enc("aes-xts-plain64", 1), "{spec} was inert");
        }
        // `null` is one tweak for the whole volume.
        assert_eq!(enc("aes-xts-null", 1), enc("aes-xts-null", 99));
        // `plain64be` at sector 1 sets the IV's last byte, i.e. tweak 1 << 120.
        let direct_be = {
            use purecrypto::cipher::{Aes256, Xts};
            let d: &[u8; 32] = key[..32].try_into().unwrap();
            let t: &[u8; 32] = key[32..].try_into().unwrap();
            let x = Xts::new(Aes256::new(d), Aes256::new(t));
            let mut buf = vec![0u8; 512];
            x.encrypt_sector(1u128 << 120, &mut buf).unwrap();
            buf
        };
        assert_eq!(enc("aes-xts-plain64be", 1), direct_be);
    }

    /// dm-crypt's `benbi` IV is `(iv_sector << (9 - log2(16))) + 1`
    /// big-endian in the last 8 bytes, with the IV sector in 512-byte units
    /// for every encryption sector size. The 512-byte numbering must not
    /// scale the counter a second time; the public numbering keeps its own
    /// shift.
    #[test]
    fn benbi_counts_cipher_blocks_from_512_byte_iv_sectors() {
        for ss in [512u32, 4096] {
            let spec = CipherSpec::parse("aes-cbc-benbi", 32).unwrap();
            let c = SectorCipher::new(spec, &[3u8; 32], ss).unwrap();
            let (_, shift) = c.iv512_numbering();
            let iv = c.iv(8, shift);
            assert_eq!(iv[..8], [0u8; 8], "sector size {ss}");
            assert_eq!(iv[8..], ((8u64 << 5) + 1).to_be_bytes(), "sector size {ss}");
        }
        let spec = CipherSpec::parse("aes-cbc-benbi", 32).unwrap();
        let c = SectorCipher::new(spec, &[3u8; 32], 4096).unwrap();
        assert_eq!(c.iv(1, c.benbi_shift)[8..], ((1u64 << 8) + 1).to_be_bytes());
    }

    /// Under the 512-byte numbering, several sectors in one call step
    /// their IV sectors by `sector_size / 512`, as dm-crypt numbers them;
    /// the public `encrypt` keeps stepping by one sector.
    #[test]
    fn multi_sector_calls_step_iv_sectors_in_512_byte_units() {
        let spec = CipherSpec::parse("aes-xts-plain64", 64).unwrap();
        let c = SectorCipher::new(spec, &[9u8; 64], 4096).unwrap();
        let mut both = vec![0u8; 8192];
        c.encrypt_iv512(8, &mut both).unwrap();
        let mut second = vec![0u8; 4096];
        c.encrypt_iv512(16, &mut second).unwrap();
        assert_eq!(both[4096..], second[..]);

        let mut both = vec![0u8; 8192];
        c.encrypt(1, &mut both).unwrap();
        let mut second = vec![0u8; 4096];
        c.encrypt(2, &mut second).unwrap();
        assert_eq!(both[4096..], second[..]);
    }

    /// Below 512 bytes the 512-byte numbering falls back to the public one
    /// (whole sectors, `benbi` shift `log2(sector_size / 16)`), so both
    /// decrypt what fstool 0.5.4 wrote at those sizes: this is
    /// ciphertext 0.5.4 wrote with `aes-cbc-benbi`, key bytes 0..32, two
    /// sectors from sector 1, plaintext byte `i` = `i * 7 + 1`.
    #[test]
    fn benbi_below_512_bytes_still_decrypts_0_5_4_ciphertext() {
        const CT: [(u32, &str); 3] = [
            (
                16,
                "0fb84caea39771df8e1f6466f658a8786c8fb28a63fdc9af6475e0ca375884fb",
            ),
            (
                32,
                "3245f8767fdbf98d50aa3c1ced39b5187507cb0d1205d9327fc74e67364ff713\
                 6b6dcc8eaf6fb4b3822412c53a16b82ccfc967cfb35ec03211c4155d2dc5bf11",
            ),
            (
                256,
                "3becec3ab0ecaa2ba8723e5d59cf0659f778576e1e656f8437df66a9278e1d5e\
                 2f063c5c3d8ff1ca9839e4e9a29e4e653506f637a6a8cc8d8829c1e8eb814249\
                 a96e22a09a92b8ee0ff90e4fd1c439a7da5360a3ad300fb96bf95f8eaafd787e\
                 123d36cdcf38bf892c48fd83f1c995601adde6878ec667541316c6a162afeb7a\
                 463399f17a5ca10c0b93778d331dd0717a4784f8a203f910d26a2c1a550dd33a\
                 54550c240d3ba2a0a11c13dcab1c3c0db85b6d59f51351c53d91b8d49c86d91b\
                 3204b2cd829cb3d440752119efd4de2bd8d793a8d8a8433f9b347075b52e4695\
                 f71dcffb32ef66acac466f09450baa42f3780c3dc388725f17315933bc4bc5c8\
                 32bda3fac744cd85ddafd88f8d6aaaedb1276fc78c21930da31f195792c5b539\
                 19d1f2f6a94cfcfce2bbcf603d952e92da240f1a64f1e185c6f0d455a0562657\
                 9adf17491783916d900117dbb66520242815ba739cc75bd9471cbee528dd35d8\
                 d2e66ff16ab1d9ea04203b5b0c2dd0a4b49e5d27010aa1ad5794e37e2a5b237c\
                 56659fe5eb36c1a8281f6d1057a26fb897f9fe356745f3dd8d7b532255a8b355\
                 9d86daf8908af0c4e3bc8486a1f9e0bb7fa541ac0e6a7ddf0d9fe8e9cbee3fe9\
                 a00aa0adcc11abfad6f4c98ca3b3269bd4fc7e96873bb1d5f53324c97c47e922\
                 d087dcf54257d66aaf91c3e103ff442b18fda1061bfce492a20eeabf215367c0",
            ),
        ];
        let key: Vec<u8> = (0u8..32).collect();
        for (ss, hex) in CT {
            let mut buf: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            assert_eq!(buf.len(), 2 * ss as usize);
            let spec = CipherSpec::parse("aes-cbc-benbi", 32).unwrap();
            let c = SectorCipher::new(spec, &key, ss).unwrap();
            let mut buf512 = buf.clone();
            c.decrypt(1, &mut buf).unwrap();
            c.decrypt_iv512(1, &mut buf512).unwrap();
            let want: Vec<u8> = (0..2 * ss as usize).map(|i| (i * 7 + 1) as u8).collect();
            assert_eq!(buf, want, "sector size {ss}");
            assert_eq!(buf512, want, "sector size {ss}, 512-byte numbering");
        }
    }

    /// IEEE 1619-2007 XTS-AES-128 vector 1 (all-zero key, tweak 0), via the
    /// `aes-xts-plain64` spec — pins our sector-index → tweak wiring to the
    /// published vector, not just to our own round-trip.
    #[test]
    fn matches_ieee1619_xts_vector() {
        let spec = CipherSpec::parse("aes-xts-plain64", 32).unwrap();
        let c = SectorCipher::new(spec, &[0u8; 32], 32).unwrap();
        let mut buf = [0u8; 32];
        c.encrypt(0, &mut buf).unwrap();
        // 917cf69ebd68b2ec9b9fe9a3eadda692 cd43d2f59598ed858c02c2652fbf922e
        let expect = [
            0x91, 0x7c, 0xf6, 0x9e, 0xbd, 0x68, 0xb2, 0xec, 0x9b, 0x9f, 0xe9, 0xa3, 0xea, 0xdd,
            0xa6, 0x92, 0xcd, 0x43, 0xd2, 0xf5, 0x95, 0x98, 0xed, 0x85, 0x8c, 0x02, 0xc2, 0x65,
            0x2f, 0xbf, 0x92, 0x2e,
        ];
        assert_eq!(buf, expect);
    }
}
