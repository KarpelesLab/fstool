//! Random identifiers — GPT disk / partition GUIDs, LUKS UUIDs, UDIF
//! segment IDs, and the zip encryption header bytes — without pulling a
//! random-number crate into every `std` build.
//!
//! On native targets the randomness comes from the standard library
//! itself: every [`RandomState`] carries SipHash keys that `std` seeds
//! from the operating system once per thread and advances for each new
//! instance, so hashing a per-thread counter under a fresh one yields 64
//! bits that are unpredictable without those keys and distinct across
//! calls, threads and processes. That is what an identifier needs —
//! uniqueness, not secrecy — and it costs no dependency (`uuid`'s own
//! `v4` generator would bring `getrandom` and, through it, `libc`).
//! Key material is not generated here: LUKS keys, DMG keys and the like
//! come from `purecrypto`'s `OsRng`.
//!
//! On `wasm32` the standard library has no OS randomness to seed its keys
//! with, so there the bytes come from `uuid`'s browser-backed v4 generator
//! instead (the target-specific `uuid` dependency in `Cargo.toml`).

use uuid::Uuid;

/// Fill `buf` with random bytes (see the module note for what "random"
/// promises here).
pub(crate) fn fill_random(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(8) {
        let word = random_u64().to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
}

/// A random (version 4, RFC 9562 variant) UUID — a drop-in for
/// `Uuid::new_v4()`.
pub(crate) fn new_v4() -> Uuid {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

#[cfg(not(target_arch = "wasm32"))]
fn random_u64() -> u64 {
    use std::cell::Cell;
    use std::hash::{BuildHasher, Hasher, RandomState};

    thread_local! {
        static COUNTER: Cell<u64> = const { Cell::new(0) };
    }
    let n = COUNTER.with(|c| {
        let n = c.get();
        c.set(n.wrapping_add(1));
        n
    });
    let mut h = RandomState::new().build_hasher();
    h.write_u64(n);
    h.finish()
}

#[cfg(target_arch = "wasm32")]
fn random_u64() -> u64 {
    // Each half carries a few fixed version / variant bits; folding the
    // halves together lands every one of them on a random bit.
    let (hi, lo) = Uuid::new_v4().as_u64_pair();
    hi ^ lo.rotate_left(32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_shape() {
        let u = new_v4();
        assert_eq!(u.get_version(), Some(uuid::Version::Random));
        assert_eq!(u.get_variant(), uuid::Variant::RFC4122);
    }

    #[test]
    fn distinct() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10_000 {
            assert!(seen.insert(new_v4()));
        }
    }

    #[test]
    fn fills_odd_lengths() {
        for n in [0, 1, 7, 8, 9, 12, 33] {
            let mut buf = vec![0u8; n];
            fill_random(&mut buf);
            if n >= 8 {
                assert!(buf.iter().any(|&b| b != 0));
            }
        }
    }
}
