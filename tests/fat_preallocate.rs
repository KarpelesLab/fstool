#![cfg(feature = "fat")]

use fstool::fs::Placement;
use fstool::fs::fat::{Error, FatKind, FormatOpts, SectorDriver, Volume};

const KINDS: [FatKind; 3] = [FatKind::Fat12, FatKind::Fat16, FatKind::Fat32];
const START: u64 = 7;
const NAME: &str = "/logs/June recording with a long name.wav";

#[derive(Debug)]
struct Card {
    data: Vec<u8>,
    writes: u32,
    fail: Option<u64>,
}

impl SectorDriver for Card {
    type Error = &'static str;
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.data.len() as u64 / 512
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), Self::Error> {
        let pos = lba as usize * 512;
        buf.copy_from_slice(&self.data[pos..pos + buf.len()]);
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), Self::Error> {
        if self.fail == Some(lba) {
            self.fail = None;
            return Err("injected");
        }
        self.writes += 1;
        let pos = lba as usize * 512;
        self.data[pos..pos + buf.len()].copy_from_slice(buf);
        Ok(())
    }
}

type Vol = Volume<Card, 512>;

fn fresh(kind: FatKind) -> Vol {
    let sectors = match kind {
        FatKind::Fat12 => 2880,
        FatKind::Fat16 => 8192,
        FatKind::Fat32 => 70000,
    };
    let card = Card {
        data: vec![0x9a; ((sectors + START) * 512) as usize],
        writes: 0,
        fail: None,
    };
    let mut opts = FormatOpts::default();
    opts.kind = Some(kind);
    opts.cluster_size = Some(512);
    opts.root_entries = 16;
    let mut vol = Vol::format_at(card, START, sectors, &opts).unwrap();
    vol.create_dir("/logs").unwrap();
    vol.flush().unwrap();
    vol
}

fn remount(vol: Vol) -> Vol {
    Vol::mount_at(vol.unmount().unwrap(), START).unwrap()
}

#[test]
fn contiguous_creation_zeros_cluster_slack_and_obeys_partition_relative_alignment() {
    for kind in KINDS {
        let mut vol = fresh(kind);
        let free = vol.free_clusters().unwrap();
        let start = u64::from(vol.geometry().first_data_sector * 512 + 1024).next_multiple_of(4096);
        let plan = Placement {
            alignment: 4096,
            min_offset: start - 1,
            end: Some(start + 1536),
        };
        let before = vol.driver().writes;
        let short = Placement {
            end: Some(start + 1535),
            ..plan
        };
        assert_eq!(
            vol.create_contiguous_in(NAME, 1025, short),
            Err(Error::NoSpace)
        );
        assert!(matches!(
            vol.create_contiguous_in(
                NAME,
                1025,
                Placement {
                    alignment: 3,
                    ..plan
                }
            ),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(
            vol.create_contiguous_in(NAME, 1 << 32, plan),
            Err(Error::FileTooLarge)
        );
        assert_eq!(vol.driver().writes, before);
        assert!(!vol.exists(NAME).unwrap());
        vol.create_contiguous_in(NAME, 1025, plan).unwrap();
        let mut vol = remount(vol);
        assert_eq!(vol.free_clusters().unwrap(), free - 3);
        let mut extents = Vec::new();
        let layout = vol.visit_extents(NAME, &mut |r| extents.push(r)).unwrap();
        assert_eq!(layout.file_size, 1025);
        assert_eq!(layout.fragments, 1);
        assert_eq!(extents[0].offset, start);
        let pos = (START * 512 + start) as usize;
        assert_eq!(vol.driver().data[pos..pos + 1536], [0; 1536]);
        let before = vol.driver().writes;
        assert_eq!(
            vol.create_contiguous_in(NAME, 0, plan),
            Err(Error::AlreadyExists)
        );
        assert_eq!(
            vol.create_contiguous_in("/logs/other", 1, plan),
            Err(Error::NoSpace)
        );
        assert_eq!(vol.driver().writes, before);
        vol.create_contiguous_in("/logs/empty", 0, plan).unwrap();
        assert_eq!(vol.open_file("/logs/empty").unwrap().first_cluster(), 0);
        assert_eq!(vol.free_clusters().unwrap(), free - 3);
    }
}

#[test]
fn growth_preserves_file_and_can_be_fragmented() {
    for kind in KINDS {
        let mut vol = fresh(kind);
        let mut file = vol.create_file(NAME).unwrap();
        file.write_all(&mut vol, b"prefix").unwrap();
        file.flush(&mut vol).unwrap();
        let mut other = vol.create_file("/other").unwrap();
        other.write_all(&mut vol, b"keep").unwrap();
        other.flush(&mut vol).unwrap();
        let before = vol.free_clusters().unwrap();
        vol.preallocate(NAME, 1539).unwrap();
        let mut vol = remount(vol);
        let layout = vol.visit_extents(NAME, &mut |_| {}).unwrap();
        assert_eq!(layout.fragments, 2);
        assert_eq!(vol.free_clusters().unwrap(), before - 3);
        let writes = vol.driver().writes;
        for size in [0, 6, 1539] {
            vol.preallocate(NAME, size).unwrap();
        }
        assert_eq!(vol.preallocate("/missing", 1), Err(Error::NotFound));
        assert_eq!(vol.preallocate("/logs", 0), Err(Error::IsADirectory));
        assert_eq!(vol.preallocate(NAME, 1 << 32), Err(Error::FileTooLarge));
        assert_eq!(vol.driver().writes, writes);
        let mut buf = [0; 1539];
        vol.open_file(NAME)
            .unwrap()
            .read_exact(&mut vol, &mut buf)
            .unwrap();
        assert_eq!(&buf[..6], b"prefix");
        assert!(buf[6..].iter().all(|&b| b == 0));
        vol.open_file("/other")
            .unwrap()
            .read_exact(&mut vol, &mut buf[..4])
            .unwrap();
        assert_eq!(&buf[..4], b"keep");
    }
}

#[test]
fn failed_reservation_does_not_publish_or_leak() {
    let mut vol = fresh(FatKind::Fat12);
    let free = vol.free_clusters().unwrap();
    let first = vol.free_space_stats().unwrap().largest_offset.unwrap() / 512;
    for lba in [
        first + START + 1,
        START + u64::from(vol.geometry().reserved_sectors),
    ] {
        vol.driver_mut().fail = Some(lba);
        assert_eq!(
            vol.create_contiguous_in(NAME, 1536, Placement::default()),
            Err(Error::Io("injected"))
        );
        vol = remount(vol);
        assert!(!vol.exists(NAME).unwrap());
        assert_eq!(vol.free_clusters().unwrap(), free);
    }
    for i in 0..15 {
        vol.create_file(&format!("/F{i}")).unwrap();
    }
    assert_eq!(
        vol.create_contiguous_in("/other", 1024, Placement::default()),
        Err(Error::DirectoryFull)
    );
    let mut vol = remount(vol);
    assert_eq!(vol.free_clusters().unwrap(), free);
    assert!(!vol.exists("/other").unwrap());
    assert_eq!(
        vol.preallocate("/F0", u64::from(free + 1) * 512),
        Err(Error::NoSpace)
    );
    assert_eq!(vol.free_clusters().unwrap(), free);
    assert_eq!(vol.metadata("/F0").unwrap().len, 0);
}
