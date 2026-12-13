//! Optional digest of the immediate backing image's logical bytes. A
//! private header extension keeps the delta and its expected digest
//! together, including during atomic publication.

use super::{BlockDevice, Header};
use crate::{Error, Result};

// "FSPH" (fstool parent hash). The payload is exactly 32 SHA-256 bytes.
pub(super) const PARENT_SHA256: u32 = u32::from_be_bytes(*b"FSPH");

pub(super) fn expected(header: &Header) -> Result<Option<String>> {
    let mut records = header.extensions.iter().filter(|e| e.kind == PARENT_SHA256);
    let Some(ext) = records.next() else {
        return Ok(None);
    };
    if ext.data.len() != 32 || records.next().is_some() || header.backing_file_size == 0 {
        return Err(Error::InvalidImage(
            "qcow2: invalid parent SHA-256 extension".into(),
        ));
    }
    Ok(Some(crate::block::imageops::to_hex(&ext.data)))
}

#[cfg(feature = "qcow2-crypto")]
pub(super) fn compute(dev: &mut dyn BlockDevice) -> Result<[u8; 32]> {
    use purecrypto::hash::{Digest, Sha256};
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; crate::block::imageops::COPY_CHUNK];
    let mut offset = 0;
    while offset < dev.total_size() {
        let n = (dev.total_size() - offset).min(buf.len() as u64) as usize;
        dev.read_at(offset, &mut buf[..n])?;
        hash.update(&buf[..n]);
        offset += n as u64;
    }
    Ok(hash.finalize())
}

#[cfg(not(feature = "qcow2-crypto"))]
pub(super) fn compute(_dev: &mut dyn BlockDevice) -> Result<[u8; 32]> {
    Err(Error::Unsupported(
        "qcow2: parent SHA-256 requires the qcow2-crypto feature".into(),
    ))
}

/// Parent verification for an incremental backup. The digest covers all
/// logical bytes of the named checkpoint, including data inherited from
/// earlier layers. Computing it requires the `qcow2-crypto` feature.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParentDigest<'a> {
    /// Check any embedded digest. Accept an older delta without one.
    #[default]
    IfPresent,
    /// Require and check the delta's own parent digest.
    Required,
    /// Check against a separately trusted SHA-256 (64 hexadecimal digits).
    /// This also works on a delta created without an embedded digest.
    Expected(&'a str),
}
