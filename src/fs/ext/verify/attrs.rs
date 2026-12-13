//! Bounds, ownership and checksums for inline and block xattrs.

use super::super::{inode, xattr};
use super::{Code, Inode, Location, Result, Truncation, Walk, k, le16, le32};

impl Walk<'_> {
    pub(super) fn attributes<'a>(
        &mut self,
        ino: u32,
        item: &Inode,
        slot: &'a [u8],
    ) -> Result<Option<&'a [u8]>> {
        let loc = Location::structure("xattrs").object(ino.into());
        let mut data = None;
        if slot.len() >= inode::INODE_BASE_SIZE + 2 {
            let extra = usize::from(le16(slot, inode::INODE_BASE_SIZE));
            let start = inode::INODE_BASE_SIZE + extra;
            if start > slot.len() || !extra.is_multiple_of(4) {
                self.c.error(
                    Code::RecordInvalid,
                    loc.clone(),
                    "invalid extended inode size",
                );
            } else if start + 4 <= slot.len() && le32(slot, start) == xattr::MAGIC {
                data = self.values(&slot[start + 4..], 0, &loc);
            }
        }
        if item.flags & k::EXT4_INLINE_DATA_FL != 0
            && data.is_none_or(|d| item.file_size() > (60 + d.len()) as u64)
        {
            self.c.error(
                Code::RecordInvalid,
                loc.clone(),
                "missing or truncated inline system.data",
            );
        }
        let block = u64::from(item.file_acl) | (u64::from(le16(slot, 118)) << 32);
        if block == 0 {
            return Ok(data);
        }
        if let Some(count) = self.shared_attrs.get_mut(&block) {
            if *count == 0 {
                self.c.error(
                    Code::LinkCountMismatch,
                    loc.blocks(block, 1),
                    "too many references to xattr block",
                );
            } else {
                *count -= 1;
            }
            return Ok(data);
        }
        if !self.claim(block, 1, loc.clone(), false) || !self.c.take_node() {
            return Ok(data);
        }
        let loc = loc.blocks(block, 1);
        let mut buf = self.read_node(block)?;
        let refs = le32(&buf, 4);
        if le32(&buf, 0) != xattr::MAGIC || refs == 0 || le32(&buf, 8) != 1 {
            self.c
                .error(Code::RecordInvalid, loc, "invalid external xattr header");
            return Ok(data);
        }
        if refs > 1 {
            // Only shared blocks need an entry. Charge map storage to
            // the same budget as the graph and ownership bitmap.
            if self.budget < 64 {
                self.c.report.truncate(Truncation::Memory);
                return Ok(data);
            }
            self.budget -= 64;
            self.shared_attrs.insert(block, refs - 1);
        }
        if let Some(seed) = self.seed {
            let checksum = le32(&buf, 16);
            xattr::stamp_checksum(&mut buf, seed, block);
            if le32(&buf, 16) != checksum {
                self.c.error(
                    Code::ChecksumMismatch,
                    loc.clone(),
                    "external xattr checksum mismatch",
                );
            }
        }
        self.values(&buf, xattr::HEADER_SIZE, &loc);
        Ok(data)
    }

    /// Names grow forward, values occupy aligned ranges at the back.
    /// An ACL can have an empty suffix, so only four zero bytes end the list.
    fn values<'a>(&mut self, bytes: &'a [u8], mut pos: usize, loc: &Location) -> Option<&'a [u8]> {
        let mut data = None;
        let mut ranges = Vec::new();
        while pos + 4 <= bytes.len() {
            if le32(bytes, pos) == 0 {
                ranges.sort_unstable();
                let mut boundary = pos + 4;
                for (start, end) in ranges {
                    if start < boundary {
                        self.c.error(
                            Code::RecordInvalid,
                            loc.clone(),
                            "overlapping xattr values or entries",
                        );
                        return None;
                    }
                    boundary = end;
                }
                return data;
            }
            if !self.c.take_record() {
                return None;
            }
            let name = pos + xattr::ENTRY_HEADER_SIZE;
            let end = name + usize::from(bytes[pos]);
            if end > bytes.len() || bytes[name..end].contains(&0) {
                break;
            }
            if le32(bytes, pos + 4) != 0 {
                self.c.error(
                    Code::Unsupported,
                    loc.clone(),
                    "external EA-inode values cannot be verified",
                );
                return None;
            }
            let start = usize::from(le16(bytes, pos + 2));
            let size = le32(bytes, pos + 8) as usize;
            if !start.is_multiple_of(4) || start > bytes.len() || size > bytes.len() - start {
                break;
            }
            if size != 0 {
                ranges.push((start, start + size));
            }
            if bytes[pos + 1] == 7 && &bytes[name..end] == b"data" {
                data = Some(&bytes[start..start + size]);
            }
            pos = end.next_multiple_of(4);
        }
        self.c.error(
            Code::RecordInvalid,
            loc.clone(),
            "invalid xattr entry, value range or terminator",
        );
        None
    }
}
