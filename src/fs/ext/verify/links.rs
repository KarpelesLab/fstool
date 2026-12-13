//! Directory links and reachability. Keep one compact record per live
//! inode. Each non-root directory must have one parent, so a parent walk
//! proves reachability without retaining the directory entries themselves.

use super::{Code, Collector, Location, Walk, f, group, k, le32};

#[derive(Default)]
struct Node {
    ino: u32,
    references: u32,
    parent: u32,
    dotdot: u32,
    links: u16,
    is_dir: bool,
    duplicate_parent: bool,
    mark: Mark,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Mark {
    #[default]
    Unknown,
    Visiting,
    Reached,
    Disconnected,
}

#[derive(Default)]
pub(super) struct Links {
    nodes: Vec<Node>,
}

impl Links {
    fn index(&self, ino: u32) -> Option<usize> {
        self.nodes.binary_search_by_key(&ino, |n| n.ino).ok()
    }

    /// Only namespace inodes, excluding journal, quota and orphan files.
    pub(super) fn contains(&self, ino: u32) -> bool {
        self.index(ino).is_some()
    }

    pub(super) fn inode(&mut self, ino: u32, links: u16, is_dir: bool) {
        if let Some(i) = self.index(ino) {
            self.nodes[i].links = links;
            self.nodes[i].is_dir = is_dir;
        }
    }

    pub(super) fn entry(&mut self, owner: u32, target: u32, name: &[u8]) {
        if name == b".."
            && let Some(i) = self.index(owner)
        {
            self.nodes[i].dotdot = target;
        }
        let Some(i) = self.index(target) else { return };
        let node = &mut self.nodes[i];
        node.references = node.references.saturating_add(1);
        if name != b"." && name != b".." {
            if node.parent == 0 {
                node.parent = owner;
            } else {
                node.duplicate_parent = true;
            }
        }
    }

    /// Mark an entire path in two passes. Each directory is visited at
    /// most twice, including in loops and detached subtrees.
    fn mark(&mut self, start: usize) {
        let mut cursor = Some(start);
        let mut result = Mark::Disconnected;
        while let Some(i) = cursor {
            match self.nodes[i].mark {
                Mark::Reached => {
                    result = Mark::Reached;
                    break;
                }
                Mark::Unknown if self.nodes[i].is_dir => {
                    self.nodes[i].mark = Mark::Visiting;
                    cursor = self.index(self.nodes[i].parent);
                }
                _ => break,
            }
        }
        cursor = Some(start);
        while let Some(i) = cursor {
            if self.nodes[i].mark != Mark::Visiting {
                break;
            }
            self.nodes[i].mark = result;
            cursor = self.index(self.nodes[i].parent);
        }
    }

    pub(super) fn check(&mut self, c: &mut Collector, dir_nlink: bool) {
        if let Some(i) = self.index(k::INO_ROOT_DIR) {
            self.nodes[i].mark = Mark::Reached;
        }
        for i in 0..self.nodes.len() {
            if self.nodes[i].is_dir {
                self.mark(i);
            }
            let n = &self.nodes[i];
            let loc = Location::structure("inode").object(n.ino.into());
            let root = n.ino == k::INO_ROOT_DIR;
            if !root && (n.parent == 0 || n.mark == Mark::Disconnected) {
                c.error(
                    Code::OrphanRecord,
                    loc.clone(),
                    "inode unreachable from the root directory",
                );
            }
            if n.is_dir
                && (n.duplicate_parent
                    || (root && n.parent != 0)
                    || (!root && n.dotdot != n.parent))
            {
                c.error(
                    Code::RecordInvalid,
                    loc.clone(),
                    "directory has multiple parents or '..' disagrees with its parent",
                );
            }
            // With dir_nlink, one represents an unknown, overflowing
            // link count for a large directory.
            if !(dir_nlink && n.is_dir && n.links == 1) && u32::from(n.links) != n.references {
                c.error(
                    Code::LinkCountMismatch,
                    loc,
                    format!(
                        "inode records {} links but directories reference it {} times",
                        n.links, n.references
                    ),
                );
            }
        }
    }
}

impl Walk<'_> {
    pub(super) fn prepare_links(&mut self, budget: u64, max_records: u64) -> bool {
        let sb = &self.sb;
        let live = u64::from(sb.inodes_count - sb.free_inodes_count);
        if live.saturating_sub(u64::from(sb.first_ino)) > max_records {
            self.c.report.truncate(super::Truncation::Records);
            return false;
        }
        let bytes = live * size_of::<Node>() as u64;
        if bytes > budget || self.links.nodes.try_reserve_exact(live as usize).is_err() {
            self.c.report.truncate(super::Truncation::Memory);
            return false;
        }
        self.budget = budget - bytes;
        let ipg = sb.inodes_per_group;
        let mut hidden = [sb.journal_inum, 0, 0, 0, 0];
        if sb.feature_ro_compat & f::RO_COMPAT_QUOTA != 0 {
            hidden[1] = le32(&sb.raw, 0x240);
            hidden[2] = le32(&sb.raw, 0x244);
            hidden[3] = le32(&sb.raw, 0x26c);
        }
        const COMPAT_ORPHAN_FILE: u32 = 0x1000;
        if sb.feature_compat & COMPAT_ORPHAN_FILE != 0 {
            hidden[4] = le32(&sb.raw, 0x280);
        }
        for (i, state) in self.groups.iter().enumerate() {
            let end = super::super::last_set_bit(&state.inode_bitmap, ipg).map_or(0, |b| b + 1);
            for bit in 0..end {
                if !group::test_bit(&state.inode_bitmap, bit) {
                    continue;
                }
                let ino = i as u32 * ipg + bit + 1;
                if ino == k::INO_ROOT_DIR || (ino >= sb.first_ino && !hidden.contains(&ino)) {
                    self.links.nodes.push(Node {
                        ino,
                        ..Node::default()
                    });
                }
            }
        }
        true
    }
}
