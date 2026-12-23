//! Raw LZVN stream decoder, for decmpfs types 7 and 8.
//!
//! LZVN is a byte-oriented LZ77 format: a stream of opcodes, each naming
//! a run of literal bytes (which follow the opcode), a match to copy from
//! earlier output, or both. decmpfs stores the bare stream — not the
//! `bvxn` block an LZFSE container wraps it in — so it is decoded here,
//! with no dependency and no Cargo feature.
//!
//! ## Opcodes
//!
//! `L` is a literal count, `M` a match length, `D` a match distance. The
//! "previous distance" forms reuse the `D` of the last match.
//!
//! ```text
//! LLMMMDDD DDDDDDDD            small distance   L 0-3, M 3-10, D 11 bits
//! LLMMM111 DDDDDDDD DDDDDDDD   large distance   L 0-3, M 3-10, D 16 bits LE
//! LLMMM110                     previous distance (LL != 00)
//! 101LLMMM DDDDDDMM DDDDDDDD   medium distance  L 0-3, M 3-34, D 14 bits
//! 1110LLLL                     small literal    L 1-15
//! 11100000 LLLLLLLL            large literal    L 16-271
//! 1111MMMM                     small match      M 1-15, previous distance
//! 11110000 MMMMMMMM            large match      M 16-271, previous distance
//! 00000110 + 7 bytes           end of stream
//! 00001110, 00010110           no-op
//! ```
//!
//! `0x1e`, `0x26`, `0x2e`, `0x36`, `0x3e`, `0x70..=0x7f` and
//! `0xd0..=0xdf` are undefined.

use crate::Result;

/// Most output bytes one input byte can stand for: a two-byte large
/// match yields 271. Callers use it to refuse an uncompressed size the
/// payload cannot possibly reach before allocating for it.
pub(super) const MAX_EXPANSION: u64 = 136;

fn bad(what: &str) -> crate::Error {
    crate::Error::InvalidImage(format!("hfs+: decmpfs LZVN stream: {what}"))
}

/// Decode the LZVN stream `src` into the front of `out`, returning the
/// number of bytes written. Decoding stops at the end-of-stream opcode or
/// at the end of `src`. A stream that would write past the end of `out`,
/// a match reaching before the start of the output, an undefined opcode
/// and an opcode cut short by the end of `src` are all errors.
pub(super) fn decode(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let (mut sp, mut dp, mut dist) = (0usize, 0usize, 0usize);
    while let Some(&op) = src.get(sp) {
        let operand = |i: usize| {
            src.get(sp + i)
                .map(|&b| usize::from(b))
                .ok_or_else(|| bad("truncated opcode"))
        };
        let low = usize::from(op);
        // (opcode length, literal count, match length)
        let (hdr, lit, mat) = match op {
            0x06 => {
                if src.len() - sp < 8 {
                    return Err(bad("truncated end-of-stream marker"));
                }
                return Ok(dp);
            }
            0x0e | 0x16 => {
                sp += 1;
                continue;
            }
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => {
                return Err(bad("undefined opcode"));
            }
            0xe0 => (2, operand(1)? + 16, 0),
            0xe1..=0xef => (1, low & 0xf, 0),
            0xf0 => (2, 0, operand(1)? + 16),
            0xf1..=0xff => (1, 0, low & 0xf),
            0xa0..=0xbf => {
                let (b1, b2) = (operand(1)?, operand(2)?);
                dist = (b1 >> 2) | (b2 << 6);
                (3, (low >> 3) & 3, (((low & 7) << 2) | (b1 & 3)) + 3)
            }
            _ => {
                let hdr = match low & 7 {
                    6 => 1,
                    7 => {
                        dist = operand(1)? | (operand(2)? << 8);
                        3
                    }
                    hi => {
                        dist = (hi << 8) | operand(1)?;
                        2
                    }
                };
                (hdr, low >> 6, ((low >> 3) & 7) + 3)
            }
        };
        sp += hdr;
        if lit > 0 {
            let from = src
                .get(sp..sp + lit)
                .ok_or_else(|| bad("truncated literal run"))?;
            out.get_mut(dp..dp + lit)
                .ok_or_else(|| bad("output larger than the expected size"))?
                .copy_from_slice(from);
            sp += lit;
            dp += lit;
        }
        if mat > 0 {
            if dist == 0 || dist > dp {
                return Err(bad("match reaches before the start of the output"));
            }
            if mat > out.len() - dp {
                return Err(bad("output larger than the expected size"));
            }
            if dist >= mat {
                out.copy_within(dp - dist..dp - dist + mat, dp);
            } else {
                // Source and destination overlap: the match repeats the
                // last `dist` bytes, so it has to be copied in order.
                for i in dp..dp + mat {
                    out[i] = out[i - dist];
                }
            }
            dp += mat;
        }
    }
    Ok(dp)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EOS: [u8; 8] = [0x06, 0, 0, 0, 0, 0, 0, 0];

    fn run(src: &[u8], len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        let n = decode(src, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// The one chunk of the resource fork macOS 26 (`ditto
    /// --hfsCompression`) wrote for a 20 000-byte file of "compress me "
    /// repeated: a small literal, a small-distance match, large matches
    /// at the previous distance and a closing literal.
    #[test]
    fn decodes_a_stream_written_by_macos() {
        let mut src = b"\xeccompress me \x38\x0c".to_vec();
        src.extend_from_slice(&[0xf0, 0xff].repeat(73));
        src.extend_from_slice(b"\xf0\xb0\xe3ess");
        src.extend_from_slice(&EOS);
        let plain: Vec<u8> = b"compress me "
            .iter()
            .copied()
            .cycle()
            .take(20_000)
            .collect();
        assert_eq!(run(&src, plain.len()).unwrap(), plain);
        // One byte short of room is an error, not a truncated result.
        assert!(run(&src, plain.len() - 1).is_err());

        // The `bvxn` payload `compression_tool -encode -a lzfse` emits for
        // twenty 'q's.
        let src = b"\x68\x01\x71\xf9\xe2\x71\x71\x06\0\0\0\0\0\0\0";
        assert_eq!(run(src, 20).unwrap(), [b'q'; 20]);
    }

    /// Every opcode form, checked by hand against the layout above.
    #[test]
    fn every_opcode_form() {
        let mut src = Vec::new();
        let mut want = Vec::new();
        // Large literal: 16 + 4 = 20 bytes.
        src.extend_from_slice(&[0xe0, 4]);
        let lit: Vec<u8> = (b'a'..b'a' + 20).collect();
        src.extend_from_slice(&lit);
        want.extend_from_slice(&lit);
        // Small distance: L=1 ("X"), M=3+2=5, D=20 -> "bcdef".
        src.extend_from_slice(&[(1 << 6) | (2 << 3), 20, b'X']);
        want.extend_from_slice(b"Xbcdef");
        // Previous distance: L=2 ("YZ"), M=3 at D=20 -> "ijk".
        src.extend_from_slice(&[(2 << 6) | 6, b'Y', b'Z']);
        want.extend_from_slice(b"YZijk");
        // No-ops change nothing.
        src.extend_from_slice(&[0x0e, 0x16]);
        // Large distance: L=0, M=4, D=31 (the whole output so far) -> "abcd".
        src.extend_from_slice(&[(1 << 3) | 7, 31, 0]);
        want.extend_from_slice(b"abcd");
        // Medium distance: L=1 ("!"), M=(2<<2|1)+3=12, D=2 -> an
        // overlapping copy of the last two bytes, "d!" × 6.
        src.extend_from_slice(&[0xa0 | (1 << 3) | 2, (2 << 2) | 1, 0, b'!']);
        want.extend_from_slice(b"!d!d!d!d!d!d!");
        // Small match: M=3 at the previous distance (2).
        src.push(0xf3);
        want.extend_from_slice(b"d!d");
        // Large match: M=16+1 at the previous distance.
        src.extend_from_slice(&[0xf0, 1]);
        want.extend_from_slice(b"!d!d!d!d!d!d!d!d!");
        // Small literal.
        src.extend_from_slice(b"\xe3end");
        want.extend_from_slice(b"end");
        src.extend_from_slice(&EOS);
        // Bytes after the end-of-stream marker are not decoded.
        src.extend_from_slice(b"\xe3xyz");
        assert_eq!(run(&src, want.len()).unwrap(), want);
        assert_eq!(run(&src, want.len() + 9).unwrap(), want);
    }

    /// Arbitrary bytes decode or fail; they never panic or write past
    /// the buffer they were given.
    #[test]
    fn arbitrary_streams_do_not_panic() {
        let mut seed = 0x9e37_79b9u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..20_000 {
            let src: Vec<u8> = (0..next() % 48).map(|_| (next() >> 8) as u8).collect();
            let mut out = vec![0xAAu8; 512];
            let room = (next() % 400) as usize;
            if let Ok(n) = decode(&src, &mut out[..room]) {
                assert!(n <= room);
            }
            assert!(out[room..].iter().all(|&b| b == 0xAA));
        }
    }

    /// Streams from an independent LZVN encoder (compcol's, which emits
    /// a `bvxn` block for a small input) decode to what went in.
    #[cfg(feature = "lzfse")]
    #[test]
    fn decodes_streams_from_another_encoder() {
        let mut seed = 12345u32;
        let mut covered = 0;
        for len in [1usize, 7, 64, 300, 1000, 2500, 4000] {
            // Text-like data with repeats at several distances.
            let plain: Vec<u8> = (0..len)
                .map(|i| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    if i % 97 < 60 {
                        b'a' + (i % 13) as u8
                    } else {
                        (seed >> 28) as u8 + b'0'
                    }
                })
                .collect();
            let z = compcol::vec::compress_to_vec::<compcol::lzfse::Lzfse>(&plain).unwrap();
            if &z[..4] != b"bvxn" {
                continue;
            }
            assert_eq!(z[4..8], (len as u32).to_le_bytes());
            let payload = u32::from_le_bytes(z[8..12].try_into().unwrap()) as usize;
            assert_eq!(run(&z[12..12 + payload], len).unwrap(), plain, "len {len}");
            covered += 1;
        }
        assert!(covered >= 3, "only {covered} inputs came out as LZVN");
    }

    #[test]
    fn malformed_streams_are_errors() {
        // Undefined opcodes.
        for op in [0x1e, 0x26, 0x2e, 0x36, 0x3e, 0x70, 0x7f, 0xd0, 0xdf] {
            assert!(run(&[op, 0, 0, 0], 64).is_err(), "opcode {op:#x}");
        }
        // A match before any output, and one reaching before its start.
        assert!(run(&[0xf3], 64).is_err());
        assert!(run(&[0x00, 1], 64).is_err());
        assert!(run(b"\xe2ab\x00\x03", 64).is_err());
        // A zero distance.
        assert!(run(b"\xe2ab\x00\x00", 64).is_err());
        // Opcodes and literal runs cut short.
        assert!(run(&[0xe0], 64).is_err());
        assert!(run(&[0xf0], 64).is_err());
        assert!(run(b"\xe4ab", 64).is_err());
        assert!(run(b"\xe2ab\x07\x01", 64).is_err());
        assert!(run(b"\xe2ab\xa0\x04", 64).is_err());
        assert!(run(&[0x06, 0, 0], 64).is_err());
        // Literals or a match past the end of the output buffer.
        assert!(run(b"\xe3abc", 2).is_err());
        assert!(run(b"\xe2ab\x08\x02", 5).is_err());
        // Without an end marker the stream ends with its input.
        assert_eq!(run(b"\xe2ab\x08\x02", 6).unwrap(), b"ababab");
        assert_eq!(run(&[], 4).unwrap(), b"");
    }
}
