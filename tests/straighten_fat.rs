#![cfg(feature = "fat")]

use fstool::fs::fat::{Error, FatKind, FormatOpts, SectorDriver, Timestamp, Volume};
use fstool::fs::{StraightenOpts, StraightenStatus};

const FILE: &str = "/nested/An embedded track with a long name.wav";
const START: u64 = 7;
const DRY: StraightenOpts = StraightenOpts { dry_run: true };

#[derive(Debug)]
struct Card {
    bytes: Vec<u8>,
    sector: u32,
    // Each flush starts a new group of writes.
    epoch: usize,
    writes: Vec<(usize, u64)>,
    fail: Option<u64>,
}

impl SectorDriver for Card {
    type Error = &'static str;
    fn sector_size(&self) -> u32 {
        self.sector
    }
    fn sector_count(&self) -> u64 {
        self.bytes.len() as u64 / self.sector as u64
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), Self::Error> {
        let at = lba as usize * self.sector as usize;
        buf.copy_from_slice(&self.bytes[at..at + buf.len()]);
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), Self::Error> {
        if self.fail == Some(lba) {
            return Err("injected failure");
        }
        self.writes.push((self.epoch, lba));
        let at = lba as usize * self.sector as usize;
        self.bytes[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Self::Error> {
        self.epoch += 1;
        Ok(())
    }
}

type Vol = Volume<Card, 4096>;

fn fragmented(kind: FatKind, sector: u32) -> (Vol, Vec<u8>) {
    let total = match kind {
        FatKind::Fat12 => 2880,
        FatKind::Fat16 => 8192,
        FatKind::Fat32 => 70000,
    };
    let mut opts = FormatOpts::default();
    opts.kind = Some(kind);
    opts.cluster_size = Some(sector);
    let card = Card {
        bytes: vec![0; ((total + START) * u64::from(sector)) as usize],
        sector,
        epoch: 0,
        writes: Vec::new(),
        fail: None,
    };
    let mut vol = Vol::format_at(card, START, total, &opts).unwrap();
    let cs = vol.cluster_bytes() as usize;
    let data: Vec<_> = (0..2 * cs + 17).map(|n| (n % 251) as u8).collect();
    vol.set_time(Timestamp::from_ymd_hms(2024, 2, 29, 15, 32, 10));
    vol.create_dir("/nested").unwrap();
    let mut file = vol.create_file(FILE).unwrap();
    file.write_all(&mut vol, &data[..cs]).unwrap();
    file.flush(&mut vol).unwrap();
    let mut other = vol.create_file("/other").unwrap();
    other.write_all(&mut vol, b"keep").unwrap();
    other.flush(&mut vol).unwrap();
    file.write_all(&mut vol, &data[cs..]).unwrap();
    file.flush(&mut vol).unwrap();
    vol.create_file("/empty").unwrap();
    vol.flush().unwrap();
    let mut card = vol.unmount().unwrap();
    // Preserve unrelated bytes in the short entry, including FAT12/16
    // high-word bytes that OS/2 used for extended attributes.
    if kind != FatKind::Fat32 {
        let slot = short_slot(&card, data.len());
        card.bytes[slot + 20..slot + 22].copy_from_slice(&0xabcdu16.to_le_bytes());
    }
    card.writes.clear();
    card.epoch = 0;
    (Vol::mount_at(card, START).unwrap(), data)
}

fn short_slot(card: &Card, len: usize) -> usize {
    card.bytes
        .as_chunks::<32>()
        .0
        .iter()
        .position(|slot| slot[11] == 0x20 && slot[28..32] == (len as u32).to_le_bytes())
        .expect("regular file entry")
        * 32
}

fn check_fs(bytes: &[u8]) {
    let path = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(path.path(), bytes).unwrap();
    if let Ok(run) = std::process::Command::new("fsck.fat")
        .arg("-n")
        .arg(path.path())
        .output()
    {
        assert!(
            run.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }
}

#[test]
fn driver_moves_all_fat_widths_preserving_metadata_and_partition_offsets() {
    for (kind, sector) in [
        (FatKind::Fat12, 512),
        (FatKind::Fat16, 512),
        (FatKind::Fat32, 512),
        (FatKind::Fat12, 4096),
    ] {
        let (mut vol, data) = fragmented(kind, sector);
        let geom = *vol.geometry();
        let free = vol.free_clusters().unwrap();
        let before = vol.metadata(FILE).unwrap();
        let slot = short_slot(vol.driver(), data.len());
        let original = vol.driver().bytes[slot..slot + 32].to_vec();
        let dry = vol.straighten_with(FILE, &DRY).unwrap();
        assert_eq!(dry.status, StraightenStatus::WouldMove);
        assert_eq!((dry.clusters, dry.fragments), (3, 2));
        assert_eq!(dry.valid_data_length, data.len() as u64);
        assert_ne!(dry.original_offset, dry.offset);
        assert_eq!(dry.contiguous_range(), None);
        assert_eq!(
            vol.straighten("/empty").unwrap().status,
            StraightenStatus::Empty
        );
        assert_eq!(vol.straighten("/nested"), Err(Error::IsADirectory));
        assert_eq!(
            vol.straighten("/other").unwrap().status,
            StraightenStatus::AlreadyContiguous
        );
        assert!(vol.driver().writes.is_empty());

        let moved = vol.straighten(FILE).unwrap();
        assert_eq!(moved.status, StraightenStatus::Moved);
        assert_eq!(moved.offset, dry.offset);
        let off = moved.offset.unwrap();
        assert_eq!(moved.contiguous_range(), Some(off..off + data.len() as u64));
        let start = (START * u64::from(sector)) as usize;
        let dst = start + off as usize;
        let card = vol.driver();
        assert_eq!(&card.bytes[dst..dst + data.len()], data);
        assert!(
            card.bytes[dst + data.len()..dst + 3 * sector as usize]
                .iter()
                .all(|&b| b == 0)
        );
        for (i, &byte) in original.iter().enumerate() {
            if (26..28).contains(&i) || (kind == FatKind::Fat32 && (20..22).contains(&i)) {
                continue;
            }
            assert_eq!(card.bytes[slot + i], byte);
        }
        let dir_sector = (slot / sector as usize) as u64;
        assert_eq!(
            card.writes
                .iter()
                .filter(|(_, lba)| *lba == dir_sector)
                .copied()
                .collect::<Vec<_>>(),
            [(1, dir_sector)]
        );
        assert!(card.writes.contains(&(0, dst as u64 / sector as u64)));
        let fat = start + geom.reserved_sectors as usize * sector as usize;
        let len = geom.fat_sectors as usize * sector as usize;
        assert_eq!(
            &card.bytes[fat..fat + len],
            &card.bytes[fat + len..fat + 2 * len]
        );
        for copy in 0..2 {
            let first = START + u64::from(geom.reserved_sectors + copy * geom.fat_sectors);
            assert!(card.writes.contains(&(0, first)));
            assert!(card.writes.contains(&(2, first)));
        }
        if kind == FatKind::Fat32 {
            for sector_id in [1, 7] {
                let at = start + sector_id * sector as usize + 488;
                assert_eq!(&card.bytes[at..at + 4], &free.to_le_bytes());
            }
        }
        let n = card.writes.len();
        assert_eq!(vol.free_clusters().unwrap(), free);
        assert_eq!(vol.metadata(FILE).unwrap().modified, before.modified);
        assert_eq!(
            vol.straighten(FILE).unwrap().status,
            StraightenStatus::AlreadyContiguous
        );
        assert_eq!(vol.driver().writes.len(), n);
        let card = vol.unmount().unwrap();
        check_fs(&card.bytes[start..]);
        let mut vol = Vol::mount_at(card, START).unwrap();
        let mut file = vol.open_file(FILE).unwrap();
        let mut bytes = vec![0; data.len()];
        file.read_exact(&mut vol, &mut bytes).unwrap();
        assert_eq!(bytes, data);
        let mut other = vol.open_file("/other").unwrap();
        let mut kept = [0; 4];
        other.read_exact(&mut vol, &mut kept).unwrap();
        assert_eq!(&kept, b"keep");
    }
}

#[test]
fn enough_separate_free_clusters_but_no_run() {
    let (mut vol, _) = fragmented(FatKind::Fat12, 512);
    for name in ["a", "b", "c", "d"] {
        let mut file = vol.create_file(name).unwrap();
        file.write_all(&mut vol, b"x").unwrap();
        file.flush(&mut vol).unwrap();
    }
    let bytes = (vol.free_clusters().unwrap() - 1) * vol.cluster_bytes();
    let mut filler = vol.create_file("fill").unwrap();
    filler.set_len(&mut vol, bytes).unwrap();
    filler.flush(&mut vol).unwrap();
    vol.remove_file("a").unwrap();
    vol.remove_file("c").unwrap();
    vol.flush().unwrap();
    assert_eq!(vol.free_clusters().unwrap(), 3);
    vol.driver_mut().writes.clear();
    for opts in [DRY, StraightenOpts::default()] {
        let result = vol.straighten_with(FILE, &opts).unwrap();
        assert_eq!(result.status, StraightenStatus::NoSpace);
        assert_eq!(result.offset, None);
        assert_eq!(result.fragments, 2);
    }
    assert!(vol.driver().writes.is_empty());
}

#[test]
fn malformed_chains_are_refused_before_any_write() {
    let (mut vol, _) = fragmented(FatKind::Fat16, 512);
    let g = *vol.geometry();
    let old = vol
        .straighten_with(FILE, &DRY)
        .unwrap()
        .original_offset
        .unwrap();
    let first = (old / 512 - u64::from(g.first_data_sector)) as u16 + 2;
    let pos = (START as usize + g.reserved_sectors as usize) * 512 + first as usize * 2;
    let mut card = vol.unmount().unwrap();
    for next in [0, 1, first, 0xfff0, 0xfff7, 0xffff] {
        card.bytes[pos..pos + 2].copy_from_slice(&next.to_le_bytes());
        let mut vol = Vol::mount_at(card, START).unwrap();
        assert_eq!(vol.straighten(FILE), Err(Error::CorruptChain));
        assert!(vol.driver().writes.is_empty());
        card = vol.unmount().unwrap();
    }
}

#[test]
fn failed_copy_leaves_original_chain_and_free_space_intact() {
    let (mut vol, data) = fragmented(FatKind::Fat12, 512);
    let dry = vol.straighten_with(FILE, &DRY).unwrap();
    let free = vol.free_clusters().unwrap();
    vol.driver_mut().fail = Some(START + dry.offset.unwrap() / 512 + 1);
    assert_eq!(vol.straighten(FILE), Err(Error::Io("injected failure")));
    assert_eq!(vol.free_clusters().unwrap(), free);
    assert_eq!(vol.straighten_with(FILE, &DRY).unwrap(), dry);
    let mut file = vol.open_file(FILE).unwrap();
    let mut bytes = vec![0; data.len()];
    file.read_exact(&mut vol, &mut bytes).unwrap();
    assert_eq!(bytes, data);
}

#[cfg(feature = "std")]
#[test]
fn hosted_move_refreshes_fat_for_reads_and_later_allocations() -> fstool::Result<()> {
    use fstool::block::MemoryBackend;
    use fstool::fs::fat::{Fat32, FatFormatOpts};
    use fstool::fs::{FileMeta, FileSource, Filesystem, OpenFlags};
    use std::io::{Cursor, Read, Seek, SeekFrom, Write};
    use std::path::Path;

    let mut dev = MemoryBackend::new(48 << 20);
    let mut opts = FatFormatOpts::default();
    opts.total_sectors = 48 * 1024 * 1024 / 512;
    let mut fs = Fat32::format(&mut dev, &opts)?;
    fs.create_dir(&mut dev, Path::new("/nested"), FileMeta::default())?;
    let cs = fs.boot_sector().sectors_per_cluster as usize * 512;
    let path = Path::new(FILE);
    let create = |fs: &mut Fat32, dev: &mut MemoryBackend, name: &Path, len: usize| {
        fs.create_file(
            dev,
            name,
            FileSource::Reader {
                reader: Box::new(Cursor::new(vec![0x37; len])),
                len: len as u64,
            },
            FileMeta::default(),
        )
    };
    create(&mut fs, &mut dev, path, cs)?;
    create(&mut fs, &mut dev, Path::new("blocker"), cs)?;
    fs.flush(&mut dev)?;

    let mut fs = Fat32::open(&mut dev)?;
    {
        let mut handle = fs.open_file_rw(&mut dev, path, OpenFlags::default(), None)?;
        handle.seek(SeekFrom::End(0))?;
        handle.write_all(&vec![0xa5; cs + 1])?;
        handle.sync()?;
    }
    fs.flush(&mut dev)?;
    let before = fs.getattr(&mut dev, path)?;
    let plan = fs.straighten_with(&mut dev, path, &DRY)?;
    assert_eq!(plan.status, StraightenStatus::WouldMove);
    let report = fs.straighten(&mut dev, path)?;
    assert_eq!(report.status, StraightenStatus::Moved);
    assert_eq!(report.offset, plan.offset);
    let after = fs.getattr(&mut dev, path)?;
    assert_eq!(after.mtime, before.mtime);
    assert_eq!(after.size, before.size);
    // Fill both the former chain and space past the destination. A stale
    // hosted FAT would give the file's new clusters to this allocation.
    create(&mut fs, &mut dev, Path::new("later"), cs * 12)?;
    fs.flush(&mut dev)?;
    let mut fs = Fat32::open(&mut dev)?;
    let mut data = Vec::new();
    fs.read_file(&mut dev, path)?.read_to_end(&mut data)?;
    assert_eq!(data, [vec![0x37; cs], vec![0xa5; cs + 1]].concat());
    let start = report.offset.unwrap() as usize;
    assert_eq!(&dev.as_slice()[start..start + data.len()], data);
    assert_eq!(
        fs.straighten(&mut dev, path)?.status,
        StraightenStatus::AlreadyContiguous
    );
    check_fs(dev.as_slice());
    Ok(())
}

#[cfg(feature = "std")]
#[test]
fn active_fat_survives_relocation_and_hosted_reopen() -> fstool::Result<()> {
    use fstool::block::MemoryBackend;
    use fstool::fs::Filesystem;
    use fstool::fs::fat::Fat32;
    use std::io::Read;
    use std::path::Path;

    let (vol, data) = fragmented(FatKind::Fat32, 512);
    let g = *vol.geometry();
    let mut bytes = vol.unmount().unwrap().bytes;
    bytes.drain(..START as usize * 512);
    for boot in [0, 6] {
        bytes[boot * 512 + 40] = 0x81; // only FAT number 1 is live
    }
    let fat = g.reserved_sectors as usize * 512;
    let end = fat + g.fat_sectors as usize * 512;
    bytes[fat..end].fill(0);
    let mut dev = MemoryBackend::from_bytes(bytes);
    let mut fs = Fat32::open(&mut dev)?;
    let report = fs.straighten(&mut dev, Path::new(FILE))?;
    assert_eq!(report.status, StraightenStatus::Moved);
    fs.add_file_from_reader(&mut dev, "later", &mut &b"after"[..], 5, 0)?;
    fs.flush(&mut dev)?;
    assert_eq!(dev.as_slice()[40], 0x81);
    assert!(dev.as_slice()[fat..end].iter().all(|&n| n == 0));
    let mut fs = Fat32::open(&mut dev)?;
    let mut contents = Vec::new();
    fs.read_file(&mut dev, Path::new(FILE))?
        .read_to_end(&mut contents)?;
    assert_eq!(contents, data);
    Ok(())
}

#[test]
fn extents_free_stats_and_placement_limits() {
    use fstool::fs::Placement;
    let (mut vol, data) = fragmented(FatKind::Fat32, 512);
    let stats = vol.free_space_stats().unwrap();
    assert_eq!(stats.runs, stats.histogram.iter().sum::<u64>());
    assert_eq!(stats.free_bytes, vol.free_bytes().unwrap());
    let mut extents = Vec::new();
    let layout = vol.visit_extents(FILE, &mut |r| extents.push(r)).unwrap();
    assert_eq!(layout.fragments, 2);
    assert_eq!(layout.file_size, data.len() as u64);
    for extent in extents {
        let start = (START * 512 + extent.offset) as usize;
        let logical = extent.file_offset as usize;
        assert_eq!(
            &vol.driver().bytes[start..start + extent.length as usize],
            &data[logical..logical + extent.length as usize]
        );
    }
    let mut p = Placement {
        alignment: 4096,
        min_offset: 1 << 20,
        end: Some((1 << 20) + 1535),
    };
    assert_eq!(
        vol.straighten_in(FILE, p, &Default::default())
            .unwrap()
            .status,
        StraightenStatus::NoSpace
    );
    p.alignment = 3;
    assert!(vol.straighten_in(FILE, p, &DRY).is_err());
    assert!(vol.driver().writes.is_empty());
    p.alignment = 4096;
    p.end = Some((1 << 20) + 1536);
    assert_eq!(
        vol.straighten_in(FILE, p, &Default::default())
            .unwrap()
            .offset,
        Some(1 << 20)
    );
    assert_eq!(
        vol.straighten_in(FILE, p, &DRY).unwrap().status,
        StraightenStatus::AlreadyContiguous
    );
    assert_eq!(vol.free_space_stats().unwrap().free_bytes, stats.free_bytes);
}
