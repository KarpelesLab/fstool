#![cfg(feature = "exfat")]

use fstool::device::SectorDriver;
use fstool::fs::exfat::{Error, Timestamp, Volume, VolumeFormatOpts};
use fstool::fs::{StraightenOpts, StraightenStatus};

const PATH: &str = "/logs/a long fragmented log file.bin";
const SECTOR: usize = 512;
const CLUSTER: usize = 4096;
const VALID: usize = CLUSTER + 131;
const LENGTH: usize = 2 * CLUSTER + 33;
const PLAN: StraightenOpts = StraightenOpts { dry_run: true };

struct Card {
    bytes: Vec<u8>,
    writes: usize,
    flushes: usize,
    fail_flush: Option<usize>,
}

impl SectorDriver for Card {
    type Error = &'static str;

    fn sector_size(&self) -> u32 {
        SECTOR as u32
    }

    fn sector_count(&self) -> u64 {
        (self.bytes.len() / SECTOR) as u64
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), Self::Error> {
        let start = lba as usize * SECTOR;
        buf.copy_from_slice(&self.bytes[start..start + buf.len()]);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), Self::Error> {
        let start = lba as usize * SECTOR;
        self.bytes[start..start + buf.len()].copy_from_slice(buf);
        self.writes += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.flushes += 1;
        if Some(self.flushes) == self.fail_flush {
            return Err("injected flush failure");
        }
        Ok(())
    }
}

type Vol = Volume<Card, SECTOR>;

fn fragmented(part_lba: usize) -> Vol {
    let sectors = 4096;
    let card = Card {
        // Dirty unused space so a copied uninitialised tail is observable.
        bytes: vec![0xc7; (part_lba + sectors) * SECTOR],
        writes: 0,
        flushes: 0,
        fail_flush: None,
    };
    let mut vol = Vol::format_at(
        card,
        part_lba as u64,
        sectors as u64,
        &VolumeFormatOpts::default(),
    )
    .unwrap();
    assert_eq!(vol.cluster_bytes() as usize, CLUSTER);
    vol.set_time(Timestamp::from_ymd_hms(2021, 2, 3, 4, 5, 6));
    vol.create_dir("/logs").unwrap();
    let mut file = vol.create_file(PATH).unwrap();
    file.write_all(&mut vol, &[0x41; CLUSTER]).unwrap();
    file.flush(&mut vol).unwrap();
    let mut blocker = vol.create_file("/blocker").unwrap();
    blocker.write_all(&mut vol, &[0x42; CLUSTER]).unwrap();
    blocker.flush(&mut vol).unwrap();
    file.write_all(&mut vol, &[0x43; VALID - CLUSTER]).unwrap();
    file.set_len(&mut vol, LENGTH as u64).unwrap();
    vol.set_time(Timestamp::from_ymd_hms(2026, 3, 4, 5, 6, 7));
    vol
}

fn expected() -> Vec<u8> {
    let mut bytes = vec![0x41; CLUSTER];
    bytes.resize(VALID, 0x43);
    bytes.resize(LENGTH, 0);
    bytes
}

fn read(vol: &mut Vol, path: &str) -> Vec<u8> {
    let mut f = vol.open_file(path).unwrap();
    let mut data = vec![0; f.len() as usize];
    f.read_exact(vol, &mut data).unwrap();
    data
}

#[test]
fn partition_offsets_metadata_tail_and_remount() {
    const PART: usize = 61;
    let mut vol = fragmented(PART);
    let before = vol.metadata(PATH).unwrap();
    let free = vol.free_clusters().unwrap();
    let writes = vol.driver().writes;
    let plan = vol.straighten_with(PATH, &PLAN).unwrap();
    assert_eq!(plan.status, StraightenStatus::WouldMove);
    assert_eq!(vol.driver().writes, writes);
    assert_eq!(plan.file_size, LENGTH as u64);
    assert_eq!(plan.valid_data_length, VALID as u64);
    assert_eq!(plan.cluster_size, CLUSTER as u32);
    assert_eq!((plan.clusters, plan.fragments), (3, 2));
    assert_ne!(plan.offset, plan.original_offset);
    assert_eq!(plan.contiguous_range(), None);

    let moved = vol.straighten(PATH).unwrap();
    assert_eq!(moved.status, StraightenStatus::Moved);
    assert_eq!(moved.offset, plan.offset);
    let range = moved.contiguous_range().unwrap();
    let at = PART * SECTOR + range.start as usize;
    assert_eq!(&vol.driver().bytes[at..at + LENGTH], expected());
    assert!(
        vol.driver().bytes[at + LENGTH..at + 3 * CLUSTER]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(vol.free_clusters().unwrap(), free);
    assert_eq!(vol.metadata(PATH).unwrap(), before);
    assert_eq!(read(&mut vol, "/blocker"), vec![0x42; CLUSTER]);

    let mut vol = Vol::mount_at(vol.unmount().unwrap(), PART as u64).unwrap();
    assert!(vol.open_file(PATH).unwrap().is_contiguous());
    assert_eq!(read(&mut vol, PATH), expected());
    let writes = vol.driver().writes;
    let again = vol.straighten(PATH).unwrap();
    assert_eq!(again.status, StraightenStatus::AlreadyContiguous);
    assert_eq!(again.offset, moved.offset);
    assert_eq!(again.fragments, 1);
    assert_eq!(again.valid_data_length, VALID as u64);
    assert_eq!(again.contiguous_range(), None);
    assert_eq!(
        again.valid_data_range(),
        Some(range.start..range.start + VALID as u64)
    );
    assert_eq!(vol.driver().writes, writes);
}

#[test]
fn no_fat_chain_occupancy_across_bitmap_sectors() {
    let card = Card {
        bytes: vec![0; 3 << 20],
        writes: 0,
        flushes: 0,
        fail_flush: None,
    };
    let mut opts = VolumeFormatOpts::default();
    opts.cluster_size = Some(SECTOR as u32);
    let mut vol = Vol::format(card, &opts).unwrap();
    // Come within two bits of the next bitmap page after interleaving
    // two files. Moving the first then reserves bits on both pages.
    let pad = 4087 - vol.used_clusters().unwrap();
    let mut filler = vol.create_file("/pad").unwrap();
    filler
        .set_len(&mut vol, u64::from(pad) * SECTOR as u64)
        .unwrap();
    let mut a = vol.create_file("/a").unwrap();
    let mut b = vol.create_file("/b").unwrap();
    a.write_all(&mut vol, &[1; SECTOR]).unwrap();
    b.write_all(&mut vol, &[2; SECTOR]).unwrap();
    a.write_all(&mut vol, &[1; 2 * SECTOR]).unwrap();
    b.write_all(&mut vol, &[2; 3 * SECTOR]).unwrap();
    a.flush(&mut vol).unwrap();
    b.flush(&mut vol).unwrap();
    let heap = sector_at(&vol.driver().bytes, 88);
    let first = vol.straighten("/a").unwrap();
    assert_eq!(first.status, StraightenStatus::Moved);
    assert_eq!(first.offset.unwrap() as usize, heap + 4094 * SECTOR);
    // The FAT alone would report /a's new clusters as unoccupied.
    let second = vol.straighten("/b").unwrap();
    assert_eq!(second.status, StraightenStatus::Moved);
    assert_eq!(second.offset.unwrap() as usize, heap + 4097 * SECTOR);
    assert_eq!(read(&mut vol, "/a"), vec![1; 3 * SECTOR]);
    assert_eq!(read(&mut vol, "/b"), vec![2; 4 * SECTOR]);
}

#[test]
fn empty_contiguous_directory_and_no_separate_run_do_not_write() {
    let mut vol = fragmented(0);
    vol.create_file("/empty").unwrap();
    let mut filler = vol.create_file("/fill").unwrap();
    let size = vol.free_bytes().unwrap() - 2 * CLUSTER as u64;
    filler.set_len(&mut vol, size).unwrap();
    assert_eq!(vol.free_clusters().unwrap(), 2);
    let writes = vol.driver().writes;
    assert_eq!(vol.straighten("/"), Err(Error::IsADirectory));
    assert_eq!(vol.straighten("/logs"), Err(Error::IsADirectory));
    let empty = vol.straighten("/empty").unwrap();
    assert_eq!(empty.status, StraightenStatus::Empty);
    assert_eq!((empty.offset, empty.original_offset), (None, None));
    let contiguous = vol.straighten("/blocker").unwrap();
    assert_eq!(contiguous.status, StraightenStatus::AlreadyContiguous);
    assert!(contiguous.contiguous_range().is_some());
    let no_space = vol.straighten(PATH).unwrap();
    assert_eq!(no_space.status, StraightenStatus::NoSpace);
    assert!(no_space.original_offset.is_some());
    assert_eq!(no_space.offset, None);
    assert_eq!(read(&mut vol, PATH), expected());
    assert_eq!(vol.driver().writes, writes);
}

fn sector_at(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize * SECTOR
}

#[test]
fn refuses_short_cyclic_and_unallocated_chains_without_writing() {
    for failure in 0..3 {
        let mut vol = fragmented(0);
        let plan = vol.straighten_with(PATH, &PLAN).unwrap();
        let mut card = vol.unmount().unwrap();
        let heap = sector_at(&card.bytes, 88);
        let bit = (plan.original_offset.unwrap() as usize - heap) / CLUSTER;
        let first = bit + 2;
        let fat = sector_at(&card.bytes, 80) + first * 4;
        match failure {
            0 => card.bytes[fat..fat + 4].copy_from_slice(&u32::MAX.to_le_bytes()),
            1 => card.bytes[fat..fat + 4].copy_from_slice(&(first as u32).to_le_bytes()),
            _ => card.bytes[heap + bit / 8] &= !(1 << (bit % 8)),
        }
        let writes = card.writes;
        let mut vol = Vol::mount(card).unwrap();
        assert_eq!(vol.straighten(PATH), Err(Error::CorruptChain));
        assert_eq!(vol.driver().writes, writes);
    }
}

#[test]
fn source_stays_allocated_until_new_entry_is_durable() {
    for phase in [1, 2] {
        let mut vol = fragmented(0);
        let free = vol.free_clusters().unwrap();
        let flushes = vol.driver().flushes;
        vol.driver_mut().fail_flush = Some(flushes + phase);
        assert_eq!(
            vol.straighten(PATH),
            Err(Error::Io("injected flush failure"))
        );
        let mut vol = Vol::mount(vol.unmount().unwrap()).unwrap();
        // First barrier precedes publication. The second precedes release.
        assert_eq!(vol.open_file(PATH).unwrap().is_contiguous(), phase == 2);
        assert_eq!(vol.free_clusters().unwrap(), free - 3);
        assert_eq!(read(&mut vol, PATH), expected());
    }
}

#[cfg(feature = "std")]
#[test]
fn hosted_move_refreshes_allocator_and_passes_fsck() {
    use fstool::block::MemoryBackend;
    use fstool::fs::Filesystem;
    use fstool::fs::exfat::Exfat;
    use std::path::Path;
    use std::process::Command;

    let mut dev = MemoryBackend::from_bytes(fragmented(0).unmount().unwrap().bytes);
    let mut fs = Exfat::open(&mut dev).unwrap();
    let plan = fs
        .straighten_with(&mut dev, Path::new(PATH), &PLAN)
        .unwrap();
    assert_eq!(plan.status, StraightenStatus::WouldMove);
    let report = fs.straighten(&mut dev, Path::new(PATH)).unwrap();
    assert_eq!(report.status, StraightenStatus::Moved);
    assert_eq!(report.offset, plan.offset);
    let data = vec![0x9c; 8 * CLUSTER];
    fs.create_file(&mut dev, "/new", &mut data.as_slice(), data.len() as u64, 0)
        .unwrap();
    let saved = dev.as_slice().to_vec();
    assert!(
        fs.straighten_with(&mut dev, Path::new(PATH), &PLAN)
            .is_err()
    );
    assert!(dev.as_slice() == saved);
    fs.flush(&mut dev).unwrap();
    let at = report.offset.unwrap() as usize;
    assert_eq!(&dev.as_slice()[at..at + LENGTH], expected());
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), dev.as_slice()).unwrap();
    let result = Command::new("fsck.exfat")
        .arg("-n")
        .arg(image.path())
        .output();
    if matches!(&result, Err(err) if err.kind() == std::io::ErrorKind::NotFound) {
        return;
    }
    let out = result.unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn aligned_relocation_preserves_no_fat_chain_and_initialized_prefix() {
    use fstool::fs::Placement;
    let mut vol = fragmented(7);
    vol.flush().unwrap();
    let before = vol.free_space_stats().unwrap();
    let mut extents = Vec::new();
    let layout = vol.visit_extents(PATH, &mut |r| extents.push(r)).unwrap();
    assert_eq!(layout.fragments, 2);
    assert_eq!(extents[1].file_offset, CLUSTER as u64);
    assert_eq!(extents[1].valid_bytes, (VALID - CLUSTER) as u64);
    assert_eq!(extents[1].length, (LENGTH - CLUSTER) as u64);
    // The second move must copy and free a NoFatChain source.
    for min_offset in [256 << 10, 512 << 10] {
        let p = Placement {
            alignment: 65536,
            min_offset,
            end: Some(min_offset + 65536),
        };
        let plan = vol.straighten_in(PATH, p, &PLAN).unwrap();
        assert_eq!(plan.status, StraightenStatus::WouldMove);
        assert_eq!(plan.offset, Some(min_offset));
        let moved = vol.straighten_in(PATH, p, &Default::default()).unwrap();
        assert_eq!(moved.status, StraightenStatus::Moved);
        assert_eq!(moved.offset, plan.offset);
        assert_eq!(
            vol.free_space_stats().unwrap().free_bytes,
            before.free_bytes
        );
        assert_eq!(read(&mut vol, PATH), expected());
        let start = 7 * SECTOR + min_offset as usize;
        assert_eq!(&vol.driver().bytes[start..start + LENGTH], expected());
    }
}
