//! Content-fit sizing for the hosted exFAT formatter.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};

use super::FormatOpts;
use super::dir::ENTRY_SIZE;
use super::upcase_table::UPCASE_TABLE_LEN;
use crate::fs::{FsSizePlan, split_parent_name};

/// Names consume a primary entry, a stream entry and one filename entry
/// per fifteen UTF-16 units. Directory entries can span cluster boundaries.
pub(super) struct ExfatSizePlan {
    cluster: u64,
    sector: u64,
    dirs: BTreeMap<String, u64>,
    // An exFAT hard link has to be materialized as a second copy.
    files: BTreeMap<String, u64>,
}

impl ExfatSizePlan {
    pub(super) fn new(opts: &FormatOpts) -> Option<Self> {
        let sector = opts.bytes_per_sector_shift;
        let shift = sector.checked_add(opts.sectors_per_cluster_shift)?;
        if !(9..=12).contains(&sector) || shift > 25 {
            return None;
        }
        let root_slots = 2 + u64::from(!opts.volume_label.is_empty());
        Some(Self {
            cluster: 1 << shift,
            sector: 1 << sector,
            dirs: BTreeMap::from([("/".to_string(), root_slots)]),
            files: BTreeMap::new(),
        })
    }

    fn charge_parent(&mut self, path: &str) {
        let (parent, name) = split_parent_name(path);
        let slots = 2 + name.encode_utf16().count().div_ceil(15) as u64;
        if let Some(n) = self.dirs.get_mut(parent) {
            *n += slots;
        } else {
            self.dirs.insert(parent.to_string(), slots);
        }
    }
}

impl FsSizePlan for ExfatSizePlan {
    fn add_dir(&mut self, path: &str) {
        if path != "/" {
            self.charge_parent(path);
            self.dirs.entry(path.to_string()).or_default();
        }
    }

    fn add_file(&mut self, path: &str, len: u64) {
        self.charge_parent(path);
        if len > 0 {
            self.files.insert(path.to_string(), len);
        }
    }

    fn add_hardlink(&mut self, path: &str, target: &str) {
        self.add_file(path, self.files.get(target).copied().unwrap_or(0));
    }

    // These have no exFAT representation.
    fn add_symlink(&mut self, _: &str, _: &str) {}
    fn add_device(&mut self, _: &str) {}

    fn total_size(&self) -> u64 {
        let cb = self.cluster;
        let content = self
            .dirs
            .values()
            .map(|slots| (slots * ENTRY_SIZE as u64).div_ceil(cb).max(1))
            .chain(self.files.values().map(|len| len.div_ceil(cb)))
            .fold(0u64, u64::saturating_add);
        // At least the root and two spare data clusters. The bitmap
        // covers itself: B clusters cover B * 8 * cb bits, of which B
        // describe the bitmap. Solve for B without iterating.
        let base = content
            .max(3)
            .saturating_add((UPCASE_TABLE_LEN as u64).div_ceil(cb));
        let clusters = base.saturating_add(base.div_ceil(8 * cb - 1));
        let fat = clusters.saturating_add(2).saturating_mul(4);
        let prefix = (32 * self.sector).saturating_add(fat).div_ceil(cb);
        prefix
            .saturating_add(clusters)
            .saturating_mul(cb)
            .max(1 << 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::exfat::{Exfat, format::compute_geometry};
    use crate::fs::{Filesystem, FilesystemFactory};

    #[test]
    fn size_covers_long_names_directory_growth_and_materialized_links() {
        for shift in [0, 3, 6] {
            let opts = FormatOpts {
                sectors_per_cluster_shift: shift,
                volume_label: "Sample".into(),
                ..Default::default()
            };
            let mut plan = <Exfat as FilesystemFactory>::size_plan(&opts).unwrap();
            let big = 1_321_001u64;
            plan.add_dir("/d");
            plan.add_dir("/empty");
            plan.add_file("/d/body", big);
            plan.add_hardlink("/copy", "/d/body");
            let names: alloc::vec::Vec<_> = (0..200)
                .map(|i| alloc::format!("/d/a-very-long-name-🗂-{i}"))
                .collect();
            for name in &names {
                plan.add_file(name, 0);
            }
            let size = plan.total_size();
            let g = compute_geometry(size, &opts).unwrap();
            assert!(compute_geometry(size - 512, &opts).unwrap().cluster_count < g.cluster_count);
            let mut dev = MemoryBackend::new(size);
            let mut fs = <Exfat as FilesystemFactory>::format(&mut dev, &opts).unwrap();
            fs.create_dir(&mut dev, "/d", 0).unwrap();
            fs.create_dir(&mut dev, "/empty", 0).unwrap();
            for name in &names {
                fs.create_file(&mut dev, name, &mut crate::io::empty(), 0, 0)
                    .unwrap();
            }
            let payload = alloc::vec![42; big as usize];
            for name in ["/d/body", "/copy"] {
                fs.create_file(&mut dev, name, &mut payload.as_slice(), big, 0)
                    .unwrap();
            }
            fs.flush(&mut dev).unwrap();
            let mut fs = <Exfat as FilesystemFactory>::open(&mut dev).unwrap();
            assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, 0);
        }
    }
}
