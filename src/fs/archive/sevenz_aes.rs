//! 7-Zip's AES-256 coder ("7zAES", method id `06 F1 07 01`).
//!
//! A standalone decryption stage for the 7z coder pipeline. Implemented
//! from the publicly documented behaviour of the format:
//!
//! * **Coder properties** — byte 0 holds `NumCyclesPower` in its low six
//!   bits, bit 7 flags a salt and bit 6 flags an IV. When either flag is
//!   set, byte 1 carries two extra-size nibbles (high = salt, low = IV),
//!   so `salt_len = bit7 + (b1 >> 4)` and `iv_len = bit6 + (b1 & 0x0F)`.
//!   The salt bytes then the IV bytes follow. The IV is zero-padded to
//!   16 bytes. With neither flag set, the properties are the single byte.
//! * **Key derivation** — the password is encoded as UTF-16LE with no
//!   terminator. `NumCyclesPower == 0x3F` selects a "raw" key: `salt ||
//!   password`, zero-padded or truncated to 32 bytes. Otherwise the key is
//!   one SHA-256 over `2^NumCyclesPower` repetitions of `salt || password
//!   || counter`, where `counter` is the round index as a little-endian
//!   `u64`.
//! * **Cipher** — AES-256-CBC with that key and IV, no padding scheme.
//!   The packed stream is a whole number of 16-byte blocks; the plaintext
//!   is zero-padded up to the block boundary, and the folder's unpack size
//!   for this coder says where the real data ends.
//!
//! AES-CBC carries no integrity check, so a wrong password is **not**
//! detected here: it decrypts to garbage. The caller notices through the
//! next stage failing (an LZMA / LZMA2 decode error) or the folder / file
//! CRC mismatching, and should report that as a likely wrong password.
//!
//! Deriving a key costs `2^NumCyclesPower` SHA-256 updates (2^19 by
//! default — a noticeable fraction of a second), and every folder of an
//! archive normally shares the same salt and cycle count, so callers
//! should derive once per `(salt, cycles, password)` — see [`KeyCache`].

use std::collections::HashMap;
use std::io::{self, Read};

use purecrypto::cipher::{Aes256, Cbc};
use purecrypto::hash::{Digest, Sha256};

use crate::{Error, Result};

/// The 7z method id of this coder, as stored in a folder's coder record.
pub const METHOD_ID: [u8; 4] = [0x06, 0xF1, 0x07, 0x01];

/// The `NumCyclesPower` value selecting the raw-key mode (no hashing).
pub const RAW_KEY_CYCLES: u8 = 0x3F;

/// Largest `NumCyclesPower` we agree to hash (`0x3F` aside). 7-Zip writes
/// 19; 24 is 32x that. Anything above is refused so a hostile archive
/// can't keep us hashing for hours.
pub const MAX_CYCLES_POWER: u8 = 24;

/// AES block size, also the IV length.
const BLOCK: usize = 16;

/// Ciphertext buffered per refill by [`AesCbcReader`].
const CHUNK: usize = 16 * 1024;

/// Parsed 7zAES coder properties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AesProps {
    cycles_power: u8,
    salt: Vec<u8>,
    iv: [u8; BLOCK],
}

impl AesProps {
    /// Parse the coder-properties blob of a 7zAES coder.
    ///
    /// Fails on truncated or over-long properties and on a
    /// `NumCyclesPower` above [`MAX_CYCLES_POWER`] (other than the raw-key
    /// value [`RAW_KEY_CYCLES`]).
    pub fn parse(props: &[u8]) -> Result<Self> {
        let &b0 = props
            .first()
            .ok_or_else(|| bad("empty coder properties".into()))?;
        let cycles_power = b0 & 0x3F;
        if cycles_power > MAX_CYCLES_POWER && cycles_power != RAW_KEY_CYCLES {
            return Err(Error::Unsupported(format!(
                "7z: AES key-derivation cycle power {cycles_power} exceeds the limit of \
                 {MAX_CYCLES_POWER}"
            )));
        }
        if b0 & 0xC0 == 0 {
            if props.len() != 1 {
                return Err(bad(format!(
                    "{} coder-property bytes, expected 1 when no salt or IV is present",
                    props.len()
                )));
            }
            return Ok(Self {
                cycles_power,
                salt: Vec::new(),
                iv: [0; BLOCK],
            });
        }
        let &b1 = props
            .get(1)
            .ok_or_else(|| bad("coder properties truncated after the first byte".into()))?;
        let salt_len = usize::from(b0 >> 7) + usize::from(b1 >> 4);
        let iv_len = usize::from((b0 >> 6) & 1) + usize::from(b1 & 0x0F);
        let want = 2 + salt_len + iv_len;
        if props.len() != want {
            return Err(bad(format!(
                "{} coder-property bytes, expected {want} (salt {salt_len}, IV {iv_len})",
                props.len()
            )));
        }
        let salt = props[2..2 + salt_len].to_vec();
        let mut iv = [0u8; BLOCK];
        iv[..iv_len].copy_from_slice(&props[2 + salt_len..]);
        Ok(Self {
            cycles_power,
            salt,
            iv,
        })
    }

    /// `NumCyclesPower`: the key is hashed over `2^cycles_power` rounds,
    /// or taken raw when this equals [`RAW_KEY_CYCLES`].
    pub fn cycles_power(&self) -> u8 {
        self.cycles_power
    }

    /// The key-derivation salt (0–16 bytes; 7-Zip writes none).
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// The CBC IV, zero-padded to 16 bytes.
    pub fn iv(&self) -> [u8; 16] {
        self.iv
    }
}

fn bad(msg: String) -> Error {
    Error::InvalidImage(format!("7z: AES coder: {msg}"))
}

/// The password as 7-Zip feeds it to the KDF: UTF-16LE, no terminator.
fn password_bytes(password: &str) -> Vec<u8> {
    password.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Derive the AES-256 key for `props` and `password`.
///
/// Costs `2^cycles_power` SHA-256 updates; cache the result (see
/// [`KeyCache`]). Errors only if `props` was built with an out-of-range
/// cycle power, which [`AesProps::parse`] already rejects.
pub fn derive_key(props: &AesProps, password: &str) -> Result<[u8; 32]> {
    let pw = password_bytes(password);
    let mut key = [0u8; 32];
    if props.cycles_power == RAW_KEY_CYCLES {
        for (k, b) in key.iter_mut().zip(props.salt.iter().chain(pw.iter())) {
            *k = *b;
        }
        return Ok(key);
    }
    if props.cycles_power > MAX_CYCLES_POWER {
        return Err(Error::Unsupported(format!(
            "7z: AES key-derivation cycle power {} exceeds the limit of {MAX_CYCLES_POWER}",
            props.cycles_power
        )));
    }
    // One buffer per round: salt || password || counter (u64 LE), with the
    // counter rewritten in place.
    let mut round = Vec::with_capacity(props.salt.len() + pw.len() + 8);
    round.extend_from_slice(&props.salt);
    round.extend_from_slice(&pw);
    let ctr_at = round.len();
    round.extend_from_slice(&[0u8; 8]);
    let mut h = Sha256::new();
    for i in 0..1u64 << props.cycles_power {
        round[ctr_at..].copy_from_slice(&i.to_le_bytes());
        h.update(&round);
    }
    key.copy_from_slice(h.finalize().as_ref());
    Ok(key)
}

/// Memoises [`derive_key`] per `(salt, cycles, password)`.
///
/// An archive usually uses one salt and cycle count for all its folders
/// (and its encrypted header), so one cache per open archive turns the
/// per-folder cost into a lookup.
#[derive(Default)]
pub struct KeyCache {
    keys: HashMap<(Vec<u8>, u8, String), [u8; 32]>,
}

impl KeyCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the cached key for `props` + `password`, deriving it on
    /// first use.
    pub fn key(&mut self, props: &AesProps, password: &str) -> Result<[u8; 32]> {
        let id = (props.salt.clone(), props.cycles_power, password.to_owned());
        if let Some(k) = self.keys.get(&id) {
            return Ok(*k);
        }
        let k = derive_key(props, password)?;
        self.keys.insert(id, k);
        Ok(k)
    }
}

impl std::fmt::Debug for KeyCache {
    // Never print keys or passwords.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyCache")
            .field("entries", &self.keys.len())
            .finish()
    }
}

/// Wrap `inner` (the packed, encrypted stream) in an AES-256-CBC
/// decrypting reader. See [`AesCbcReader`].
pub fn decrypt_reader<R: Read>(inner: R, key: [u8; 32], iv: [u8; 16]) -> AesCbcReader<R> {
    AesCbcReader::new(inner, key, iv)
}

/// Streaming AES-256-CBC decryptor with no padding removal.
///
/// Decrypts whole blocks as ciphertext arrives, buffering at most
/// 16 KiB. The output is the full decrypted stream including the
/// trailing zero padding; the consumer stops at the coder's unpack size
/// (e.g. via [`Read::take`]). If `inner` ends partway through a block, a
/// read fails with [`io::ErrorKind::UnexpectedEof`].
pub struct AesCbcReader<R> {
    inner: R,
    cbc: Cbc<Aes256>,
    buf: Box<[u8; CHUNK]>,
    /// Plaintext ready to hand out: `buf[pos..end]`.
    pos: usize,
    end: usize,
    /// Undecrypted ciphertext of a partial block: `buf[end..end + tail]`.
    tail: usize,
}

impl<R: Read> AesCbcReader<R> {
    /// See [`decrypt_reader`].
    pub fn new(inner: R, key: [u8; 32], iv: [u8; 16]) -> Self {
        Self {
            inner,
            cbc: Cbc::new(Aes256::new(&key), &iv),
            buf: Box::new([0u8; CHUNK]),
            pos: 0,
            end: 0,
            tail: 0,
        }
    }

    /// Give back the wrapped stream.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Refill `buf` with freshly decrypted plaintext. Returns `false` at a
    /// clean end of stream.
    fn refill(&mut self) -> io::Result<bool> {
        self.buf.copy_within(self.end..self.end + self.tail, 0);
        let mut filled = self.tail;
        self.pos = 0;
        self.end = 0;
        self.tail = 0;
        while filled < BLOCK {
            let n = match self.inner.read(&mut self.buf[filled..]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.tail = filled;
                    return Err(e);
                }
            };
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("7z: AES stream ends inside a block ({filled} stray bytes)"),
                ));
            }
            filled += n;
        }
        let whole = filled & !(BLOCK - 1);
        self.cbc
            .decrypt(&mut self.buf[..whole])
            .expect("whole number of blocks");
        self.end = whole;
        self.tail = filled - whole;
        Ok(true)
    }
}

impl<R: Read> Read for AesCbcReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.end && !self.refill()? {
            return Ok(0);
        }
        let n = out.len().min(self.end - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R> std::fmt::Debug for AesCbcReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AesCbcReader")
            .field("buffered", &(self.end - self.pos))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &[u8] = b"Hello, 7zAES world! This is a test of AES-256 in 7z.\n";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Pull the 7zAES coder properties out of a 7z header blob: the
    /// coder record is `flags(0x24) 06 F1 07 01 size props...`.
    fn find_props(hdr: &[u8]) -> AesProps {
        let pat = [0x24, 0x06, 0xF1, 0x07, 0x01];
        let at = hdr
            .windows(pat.len())
            .position(|w| w == pat)
            .expect("7zAES coder record")
            + pat.len();
        let len = usize::from(hdr[at]);
        AesProps::parse(&hdr[at + 1..at + 1 + len]).unwrap()
    }

    fn decrypt_all(ct: &[u8], key: [u8; 32], iv: [u8; 16]) -> Vec<u8> {
        let mut out = Vec::new();
        decrypt_reader(ct, key, iv).read_to_end(&mut out).unwrap();
        out
    }

    /// The packed stream starts right after the 32-byte signature header;
    /// the next-header offset/size live at bytes 12..28.
    fn split(arc: &[u8]) -> (&[u8], &[u8]) {
        let off = u64::from_le_bytes(arc[12..20].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(arc[20..28].try_into().unwrap()) as usize;
        (&arc[32..32 + off], &arc[32 + off..32 + off + len])
    }

    #[test]
    fn parse_salt_and_iv_flags() {
        // No salt, no IV: a lone byte.
        let p = AesProps::parse(&[19]).unwrap();
        assert_eq!(p.cycles_power(), 19);
        assert!(p.salt().is_empty());
        assert_eq!(p.iv(), [0; 16]);

        // IV only (what 7-Zip writes): 0x40 | 19, IV extra 15 → 16 bytes.
        let mut v = vec![0x40 | 19, 0x0F];
        v.extend(1..=16u8);
        let p = AesProps::parse(&v).unwrap();
        assert!(p.salt().is_empty());
        assert_eq!(p.iv().to_vec(), (1..=16u8).collect::<Vec<_>>());

        // Salt 1 + 2 = 3 bytes, IV 1 + 3 = 4 bytes, zero-padded.
        let v = [0xC0 | 7, 0x23, 0xA, 0xB, 0xC, 1, 2, 3, 4];
        let p = AesProps::parse(&v).unwrap();
        assert_eq!(p.cycles_power(), 7);
        assert_eq!(p.salt(), &[0xA, 0xB, 0xC]);
        assert_eq!(p.iv(), [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        // Salt only, 16 bytes.
        let mut v = vec![0x80 | 5, 0xF0];
        v.extend([9u8; 16]);
        let p = AesProps::parse(&v).unwrap();
        assert_eq!(p.salt(), &[9u8; 16]);
        assert_eq!(p.iv(), [0; 16]);
    }

    #[test]
    fn parse_rejects_malformed() {
        assert!(AesProps::parse(&[]).is_err());
        // Flags set but no size byte.
        assert!(AesProps::parse(&[0x40 | 19]).is_err());
        // IV declared as 16 bytes, only 15 present.
        let mut v = vec![0x40 | 19, 0x0F];
        v.extend([0u8; 15]);
        assert!(AesProps::parse(&v).is_err());
        // One byte too many.
        v.extend([0u8; 2]);
        assert!(AesProps::parse(&v).is_err());
        // Trailing junk without flags.
        assert!(AesProps::parse(&[19, 0]).is_err());
    }

    #[test]
    fn parse_caps_cycles() {
        assert!(AesProps::parse(&[MAX_CYCLES_POWER]).is_ok());
        for c in MAX_CYCLES_POWER + 1..RAW_KEY_CYCLES {
            let e = AesProps::parse(&[c]).unwrap_err();
            assert!(matches!(e, Error::Unsupported(_)), "{c}: {e:?}");
        }
        assert_eq!(
            AesProps::parse(&[RAW_KEY_CYCLES]).unwrap().cycles_power(),
            RAW_KEY_CYCLES
        );
    }

    #[test]
    fn raw_key_mode() {
        // salt "AB" || UTF-16LE "xy", zero-padded.
        let p = AesProps::parse(&[0x80 | RAW_KEY_CYCLES, 0x10, b'A', b'B']).unwrap();
        let k = derive_key(&p, "xy").unwrap();
        let mut want = [0u8; 32];
        want[..6].copy_from_slice(b"ABx\0y\0");
        assert_eq!(k, want);
        // Truncated at 32 bytes: 20 chars of password = 40 bytes.
        let k = derive_key(&p, "0123456789abcdefghij").unwrap();
        let want: Vec<u8> = b"AB"
            .iter()
            .copied()
            .chain(
                "0123456789abcdefghij"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes),
            )
            .take(32)
            .collect();
        assert_eq!(k.to_vec(), want);
    }

    /// Expected values computed independently with Python's hashlib.
    #[test]
    fn derive_known_answers() {
        let p = AesProps::parse(&[0]).unwrap();
        assert_eq!(
            derive_key(&p, "").unwrap().to_vec(),
            hex("af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc")
        );
        let mut v = vec![0x80 | 4, 0xF0];
        v.extend(0..16u8);
        let p = AesProps::parse(&v).unwrap();
        assert_eq!(
            derive_key(&p, "abc").unwrap().to_vec(),
            hex("262153aed08512436d1560a363186e36d8999d18e7ad9749bf53c40a74439f7b")
        );
        // Non-BMP character → UTF-16 surrogate pair.
        let p = AesProps::parse(&[0x80 | 10, 0x10, 1, 2]).unwrap();
        assert_eq!(
            derive_key(&p, "pä€🔑").unwrap().to_vec(),
            hex("17d32904075a5b4df80fc404927f6dc8221d9b3593cf45dff36a5faa9936ef34")
        );
    }

    #[test]
    fn cache_derives_once_per_identity() {
        let mut cache = KeyCache::new();
        let p = AesProps::parse(&[3]).unwrap();
        let a = cache.key(&p, "pw").unwrap();
        assert_eq!(a, derive_key(&p, "pw").unwrap());
        assert_eq!(cache.key(&p, "pw").unwrap(), a);
        assert_ne!(cache.key(&p, "other").unwrap(), a);
        assert_eq!(cache.keys.len(), 2);
        assert!(!format!("{cache:?}").contains("pw"));
    }

    /// Reader that hands out at most `step` bytes per call.
    struct Dribble<'a> {
        data: &'a [u8],
        step: usize,
    }
    impl Read for Dribble<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(out.len()).min(self.data.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn reader_streams_across_chunks() {
        let key = [7u8; 32];
        let iv = [3u8; 16];
        let plain: Vec<u8> = (0..CHUNK * 2 + 4 * BLOCK)
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let mut ct = plain.clone();
        Cbc::new(Aes256::new(&key), &iv).encrypt(&mut ct).unwrap();

        assert_eq!(decrypt_all(&ct, key, iv), plain);
        for step in [1, 5, 16, 17, 1000, CHUNK + 3] {
            let mut r = decrypt_reader(Dribble { data: &ct, step }, key, iv);
            let mut out = Vec::new();
            let mut small = [0u8; 13];
            loop {
                let n = r.read(&mut small).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&small[..n]);
            }
            assert_eq!(out, plain, "step {step}");
        }
    }

    #[test]
    fn reader_rejects_partial_block() {
        let mut out = Vec::new();
        let e = decrypt_reader(&[0u8; 20][..], [0; 32], [0; 16])
            .read_to_end(&mut out)
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        let mut out = Vec::new();
        let n = decrypt_reader(&[][..], [0; 32], [0; 16])
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(n, 0);
    }

    /// `7zz a -pSecret123 -mhe=off -m0=Copy`: folder = [7zAES, Copy].
    #[test]
    fn real_archive_copy() {
        let arc = include_bytes!("testdata/aes_copy.7z");
        let (packed, hdr) = split(arc);
        let props = find_props(hdr);
        assert_eq!(props.cycles_power(), 19);
        assert!(props.salt().is_empty());
        let key = derive_key(&props, "Secret123").unwrap();
        assert_eq!(
            key.to_vec(),
            hex("16bb2df51ab66e61d6961c9f14a86eb3dadad881235bffe29a8a3b2f140e8d55")
        );
        assert_eq!(packed.len(), 64);
        let out = decrypt_all(packed, key, props.iv());
        assert_eq!(&out[..HELLO.len()], HELLO);
        assert!(out[HELLO.len()..].iter().all(|&b| b == 0));

        // A wrong password decrypts to garbage, without an error.
        let bad = derive_key(&props, "secret123").unwrap();
        assert_ne!(&decrypt_all(packed, bad, props.iv())[..HELLO.len()], HELLO);
    }

    /// Password with a non-BMP character (UTF-16 surrogate pair).
    #[test]
    fn real_archive_unicode_password() {
        let arc = include_bytes!("testdata/aes_copy_unicode.7z");
        let (packed, hdr) = split(arc);
        let props = find_props(hdr);
        let key = derive_key(&props, "pä€🔑").unwrap();
        assert_eq!(&decrypt_all(packed, key, props.iv())[..HELLO.len()], HELLO);
    }

    /// `-mhe=on`: the next header is a kEncodedHeader whose single folder
    /// is a lone 7zAES coder over the plain header; decrypting it yields a
    /// kHeader (0x01) record holding the file name.
    #[test]
    fn real_archive_encrypted_header() {
        let arc = include_bytes!("testdata/aes_copy_hdr.7z");
        let (_, enc) = split(arc);
        // kEncodedHeader, kPackInfo, packPos, 1 stream, kSize, size, kEnd —
        // all small enough for one-byte 7z numbers here.
        assert_eq!(&enc[..2], &[0x17, 0x06]);
        let pack_pos = usize::from(enc[2]);
        assert_eq!(&enc[3..5], &[0x01, 0x09]);
        let pack_size = usize::from(enc[5]);
        let props = find_props(enc);
        let key = derive_key(&props, "Secret123").unwrap();
        let mut keys = KeyCache::new();
        assert_eq!(keys.key(&props, "Secret123").unwrap(), key);

        let ct = &arc[32 + pack_pos..32 + pack_pos + pack_size];
        let hdr = decrypt_all(ct, key, props.iv());
        assert_eq!(hdr[0], 0x01, "kHeader");
        let name: Vec<u8> = "hello.txt"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(hdr.windows(name.len()).any(|w| w == name));

        // The file data folder sits at pack position 0 and is encrypted
        // with the same key (same empty salt, same cycles).
        let data = decrypt_all(&arc[32..32 + pack_pos], key, find_props(&hdr).iv());
        assert_eq!(&data[..HELLO.len()], HELLO);
    }
}

// ─── encryption (writer side) ──────────────────────────────────────────

/// `NumCyclesPower` 7-Zip writes by default (2^19 SHA-256 rounds).
pub const DEFAULT_CYCLES_POWER: u8 = 19;

impl AesProps {
    /// Properties for a new encrypted coder: `cycles_power` KDF rounds
    /// (≤ [`MAX_CYCLES_POWER`]), `salt` (0–16 bytes; 7-Zip writes none)
    /// and a 16-byte `iv`.
    pub fn new(cycles_power: u8, salt: &[u8], iv: [u8; BLOCK]) -> Result<Self> {
        if cycles_power > MAX_CYCLES_POWER {
            return Err(Error::InvalidArgument(format!(
                "7z: AES key-derivation cycle power {cycles_power} exceeds {MAX_CYCLES_POWER}"
            )));
        }
        if salt.len() > 16 {
            return Err(Error::InvalidArgument(format!(
                "7z: AES salt of {} bytes (at most 16)",
                salt.len()
            )));
        }
        Ok(Self {
            cycles_power,
            salt: salt.to_vec(),
            iv,
        })
    }

    /// What 7-Zip writes: [`DEFAULT_CYCLES_POWER`], no salt, and a fresh
    /// random IV from the operating system's CSPRNG.
    pub fn random() -> Self {
        Self {
            cycles_power: DEFAULT_CYCLES_POWER,
            salt: Vec::new(),
            iv: random_iv(),
        }
    }

    /// The same KDF parameters (cycles and salt, hence the same key) with
    /// a fresh random IV — one per encrypted folder.
    pub fn with_random_iv(&self) -> Self {
        Self {
            iv: random_iv(),
            ..self.clone()
        }
    }

    /// Serialise as the coder-properties blob [`AesProps::parse`] reads.
    /// The IV is always written in full (16 bytes), as 7-Zip does.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b0 = self.cycles_power | 0x40;
        let mut b1 = (BLOCK - 1) as u8;
        if !self.salt.is_empty() {
            b0 |= 0x80;
            b1 |= ((self.salt.len() - 1) as u8) << 4;
        }
        let mut v = Vec::with_capacity(2 + self.salt.len() + BLOCK);
        v.extend_from_slice(&[b0, b1]);
        v.extend_from_slice(&self.salt);
        v.extend_from_slice(&self.iv);
        v
    }
}

/// 16 bytes from the operating system's CSPRNG (`purecrypto`'s `OsRng`).
fn random_iv() -> [u8; BLOCK] {
    let mut iv = [0u8; BLOCK];
    purecrypto::rng::RngCore::fill_bytes(&mut purecrypto::rng::OsRng, &mut iv);
    iv
}

/// Push-style AES-256-CBC encryptor producing a 7zAES pack stream.
///
/// [`update`](Self::update) appends the ciphertext of every completed
/// 16-byte block; [`finish`](Self::finish) zero-pads the last partial
/// block. The plaintext length (the coder's unpack size) is the caller's
/// to record — the ciphertext is that rounded up to a block multiple.
pub struct AesCbcEncryptor {
    cbc: Cbc<Aes256>,
    tail: [u8; BLOCK],
    tail_len: usize,
}

impl AesCbcEncryptor {
    /// Encryptor for `key` (see [`derive_key`]) and `iv`.
    pub fn new(key: [u8; 32], iv: [u8; BLOCK]) -> Self {
        Self {
            cbc: Cbc::new(Aes256::new(&key), &iv),
            tail: [0; BLOCK],
            tail_len: 0,
        }
    }

    /// Encrypt `data`, appending whole ciphertext blocks to `out`.
    pub fn update(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        if self.tail_len > 0 {
            let n = (BLOCK - self.tail_len).min(data.len());
            self.tail[self.tail_len..self.tail_len + n].copy_from_slice(&data[..n]);
            self.tail_len += n;
            data = &data[n..];
            if self.tail_len < BLOCK {
                return;
            }
            let start = out.len();
            out.extend_from_slice(&self.tail);
            self.cbc.encrypt(&mut out[start..]).expect("one block");
            self.tail_len = 0;
        }
        let whole = data.len() & !(BLOCK - 1);
        if whole > 0 {
            let start = out.len();
            out.extend_from_slice(&data[..whole]);
            self.cbc.encrypt(&mut out[start..]).expect("whole blocks");
        }
        let rest = &data[whole..];
        self.tail[..rest.len()].copy_from_slice(rest);
        self.tail_len = rest.len();
    }

    /// Zero-pad and encrypt the final partial block, if any.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.tail_len == 0 {
            return;
        }
        self.tail[self.tail_len..].fill(0);
        let start = out.len();
        out.extend_from_slice(&self.tail);
        self.cbc.encrypt(&mut out[start..]).expect("one block");
        self.tail_len = 0;
    }
}

impl std::fmt::Debug for AesCbcEncryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AesCbcEncryptor")
            .field("buffered", &self.tail_len)
            .finish_non_exhaustive()
    }
}

/// Encrypt a whole buffer, zero-padded to a block multiple.
pub fn encrypt_all(data: &[u8], key: [u8; 32], iv: [u8; BLOCK]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + BLOCK);
    let mut e = AesCbcEncryptor::new(key, iv);
    e.update(data, &mut out);
    e.finish(&mut out);
    out
}

#[cfg(test)]
mod encrypt_tests {
    use super::*;

    #[test]
    fn props_serialize_roundtrip() {
        let p = AesProps::random();
        let b = p.to_bytes();
        assert_eq!(b.len(), 18);
        assert_eq!(&b[..2], &[0x53, 0x0F]); // what 7zz writes
        assert_eq!(AesProps::parse(&b).unwrap(), p);
        assert_ne!(p.with_random_iv().iv(), p.iv());
        assert_eq!(p.with_random_iv().cycles_power(), 19);

        let p = AesProps::new(7, &[1, 2, 3], [9; 16]).unwrap();
        let b = p.to_bytes();
        assert_eq!(&b[..2], &[0xC7, 0x2F]);
        assert_eq!(AesProps::parse(&b).unwrap(), p);
        let p = AesProps::new(0, &[5; 16], [0; 16]).unwrap();
        assert_eq!(AesProps::parse(&p.to_bytes()).unwrap(), p);

        assert!(AesProps::new(MAX_CYCLES_POWER + 1, &[], [0; 16]).is_err());
        assert!(AesProps::new(19, &[0; 17], [0; 16]).is_err());
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let props = AesProps::new(4, &[], [0x5A; 16]).unwrap();
        let key = derive_key(&props, "pä€🔑").unwrap();
        for len in [0usize, 1, 15, 16, 17, 100, CHUNK * 2 + 5] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 13 % 251) as u8).collect();
            // Streamed in uneven pieces.
            let mut enc = AesCbcEncryptor::new(key, props.iv());
            let mut ct = Vec::new();
            for piece in plain.chunks(7) {
                enc.update(piece, &mut ct);
            }
            enc.finish(&mut ct);
            assert_eq!(ct.len(), len.div_ceil(BLOCK) * BLOCK, "{len}");
            assert_eq!(ct, encrypt_all(&plain, key, props.iv()), "{len}");
            let mut out = Vec::new();
            decrypt_reader(&ct[..], key, props.iv())
                .read_to_end(&mut out)
                .unwrap();
            assert_eq!(&out[..len], &plain[..], "{len}");
            assert!(out[len..].iter().all(|&b| b == 0));
        }
    }
}
