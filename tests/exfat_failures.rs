#![cfg(feature = "exfat")]

use fstool::device::SectorDriver;
use fstool::fs::exfat::{Error, Volume, VolumeFormatOpts};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

const CB: u64 = 4096;

#[derive(Clone)]
struct Card {
    bytes: Cursor<Vec<u8>>,
    fail_after: Option<usize>,
}

impl Card {
    fn new() -> Self {
        Self {
            bytes: Cursor::new(vec![0x9c; 2 << 20]),
            fail_after: None,
        }
    }
}

impl Read for Card {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.bytes.read(b)
    }
}
impl Seek for Card {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.bytes.seek(pos)
    }
}
impl Write for Card {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if let Some(n) = self.fail_after {
            self.fail_after = n.checked_sub(1);
            if n == 0 {
                return Err(io::Error::other("injected write failure"));
            }
        }
        self.bytes.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl SectorDriver for Card {
    type Error = io::Error;
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.bytes.get_ref().len() as u64 / 512
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        self.seek(SeekFrom::Start(lba * 512))?;
        self.read_exact(buf)
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> io::Result<()> {
        self.seek(SeekFrom::Start(lba * 512))?;
        self.write_all(buf)
    }
}
type Vol = Volume<Card, 512>;

#[test]
fn driver_no_space_restores_an_existing_chain_and_empty_file() {
    let mut vol = Vol::format(Card::new(), &VolumeFormatOpts::default()).unwrap();
    let mut existing = vol.create_file("/a").unwrap();
    existing.write_all(&mut vol, b"original").unwrap();
    existing.flush(&mut vol).unwrap();
    let mut empty = vol.create_file("/empty").unwrap();
    let free = vol.free_bytes().unwrap();
    assert!(matches!(
        empty.set_len(&mut vol, free + CB),
        Err(Error::NoSpace)
    ));
    assert_eq!(empty.len(), 0);
    assert_eq!(vol.free_bytes().unwrap(), free);
    existing.seek(free + CB);
    assert!(matches!(
        existing.write(&mut vol, b"!"),
        Err(Error::NoSpace)
    ));
    assert_eq!(existing.len(), 8);
    assert_eq!(vol.free_bytes().unwrap(), free);
    let mut vol = Vol::mount(vol.unmount().unwrap()).unwrap();
    assert_eq!(vol.straighten("/a").unwrap().clusters, 1);
    assert_eq!(vol.straighten("/empty").unwrap().clusters, 0);
    empty = vol.open_file("/empty").unwrap();
    empty.set_len(&mut vol, free).unwrap();
    assert_eq!(vol.free_clusters().unwrap(), 0);
}

#[test]
fn failed_extension_of_a_contiguous_file_releases_temporary_fat_links() {
    let mut vol = Vol::format(Card::new(), &VolumeFormatOpts::default()).unwrap();
    let mut f = vol.create_file("/a").unwrap();
    f.set_len(&mut vol, CB).unwrap();
    let mut b = vol.create_file("/b").unwrap();
    b.set_len(&mut vol, CB).unwrap();
    f.set_len(&mut vol, CB * 2).unwrap();
    assert!(vol.straighten("/a").unwrap().contiguous_range().is_some());
    let mut f = vol.open_file("/a").unwrap();
    assert!(f.is_contiguous());
    let too_big = vol.free_bytes().unwrap() + 3 * CB;
    assert!(matches!(f.set_len(&mut vol, too_big), Err(Error::NoSpace)));
    assert!(f.is_contiguous());
    vol.remove_file("/a").unwrap();
    let full = vol.free_bytes().unwrap() + CB;
    b.set_len(&mut vol, full).unwrap();
    assert_eq!(vol.free_clusters().unwrap(), 0);
}

#[test]
fn driver_write_faults_leave_no_unpublished_allocation() {
    let mut vol = Vol::format(Card::new(), &VolumeFormatOpts::default()).unwrap();
    let mut file = vol.create_file("/a").unwrap();
    file.write_all(&mut vol, b"original").unwrap();
    file.flush(&mut vol).unwrap();
    let free = vol.free_clusters().unwrap();
    let original = vol.unmount().unwrap();
    for op in 0..3 {
        let mut succeeded = false;
        for n in 0..32 {
            let mut vol = Vol::mount(original.clone()).unwrap();
            let mut file = vol.open_file("/a").unwrap();
            vol.driver_mut().fail_after = Some(n);
            let result = match op {
                0 => vol.create_dir("/child").map(|_| ()),
                1 => file.set_len(&mut vol, 3 * CB),
                _ => {
                    file.seek(2 * CB);
                    file.write_all(&mut vol, &[7; 512])
                }
            };
            match result {
                Ok(()) => {
                    succeeded = true;
                    break;
                }
                Err(Error::Io(_)) => {}
                e => panic!("unexpected failure on operation {op} after {n} writes: {e:?}"),
            }
            let mut vol = Vol::mount(vol.unmount().unwrap()).unwrap();
            assert_eq!(
                vol.free_clusters().unwrap(),
                free,
                "operation {op}, fault {n}"
            );
            assert!(!vol.exists("/child").unwrap());
            assert_eq!(vol.straighten("/a").unwrap().clusters, 1);
            let mut buf = [0; 8];
            vol.open_file("/a")
                .unwrap()
                .read_exact(&mut vol, &mut buf)
                .unwrap();
            assert_eq!(&buf, b"original");
        }
        assert!(succeeded);
    }
}

#[cfg(feature = "std")]
mod hosted {
    use super::*;
    use fstool::block::BlockDevice;
    use fstool::fs::exfat::{Exfat, FormatOpts};
    use fstool::fs::{Filesystem, OpenFlags};
    use std::path::Path;

    impl BlockDevice for Card {
        fn block_size(&self) -> u32 {
            512
        }
        fn total_size(&self) -> u64 {
            self.bytes.get_ref().len() as u64
        }
        fn sync(&mut self) -> fstool::Result<()> {
            Ok(())
        }
    }

    fn new() -> (Card, Exfat) {
        let mut card = Card::new();
        let fs = Exfat::format(&mut card, &FormatOpts::default()).unwrap();
        (card, fs)
    }

    #[test]
    fn short_input_write_error_directory_failure_and_full_disk_release_space() {
        let (mut card, mut fs) = new();
        let stats = fs.statfs(&mut card).unwrap();
        assert_eq!(stats.block_size, CB as u32);
        assert_eq!(stats.blocks_avail, stats.blocks_free);
        assert!(stats.blocks_free < stats.blocks);
        let free = stats.blocks_free;
        let root = fs.root_directory_cluster();
        for len in [70_000, (free + 1) * CB, u64::MAX] {
            assert!(
                fs.create_file_in(
                    &mut card,
                    root,
                    "retry",
                    &mut io::repeat(7).take(65536),
                    len,
                    0
                )
                .is_err()
            );
            assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, free);
        }
        // Fail the first and second data writes and zeroing the tail.
        for n in 0..3 {
            card.fail_after = Some(n);
            assert!(
                fs.create_file_in(&mut card, root, "retry", &mut io::repeat(7), 70_000, 0)
                    .is_err()
            );
            assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, free);
        }
        card.fail_after = Some(0);
        assert!(fs.create_dir_in(&mut card, root, "retry", 0).is_err());
        assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, free);
        fs.create_file_in(&mut card, root, "retry", &mut io::repeat(7), 2 * CB, 0)
            .unwrap();
        assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, free - 2);
        fs.flush(&mut card).unwrap();
        let mut vol = Vol::mount(card).unwrap();
        assert_eq!(vol.free_clusters().unwrap() as u64, free - 2);
        assert_eq!(vol.straighten("/retry").unwrap().clusters, 2);
    }

    #[test]
    fn failed_extensions_preserve_lengths_and_no_stale_data_after_retry() {
        let (mut card, mut fs) = new();
        fs.create_file(&mut card, "/log", &mut &b"old"[..], 3, 0)
            .unwrap();
        fs.flush(&mut card).unwrap();
        let free = fs.statfs(&mut card).unwrap().blocks_free;
        for op in 0..5 {
            card.fail_after = match op {
                0 | 1 => Some(op),
                2 => Some(0),
                _ => None,
            };
            let mut h = fs
                .open_file_rw(&mut card, Path::new("/log"), OpenFlags::default(), None)
                .unwrap();
            match op {
                0 | 1 => {
                    h.seek(SeekFrom::Start(3 * CB)).unwrap();
                    assert!(h.write_all(&[7; 512]).is_err());
                }
                2 => assert!(h.set_len(3 * CB).is_err()),
                3 => assert!(h.set_len((free + 2) * CB).is_err()),
                _ => {
                    h.seek(SeekFrom::Start(u64::MAX)).unwrap();
                    assert!(h.write_all(b"x").is_err());
                }
            }
            assert_eq!(h.len(), 3);
            h.sync().unwrap();
            drop(h);
            assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, free);
            fs = Exfat::open(&mut card).unwrap();
            assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, free);
        }
        let mut h = fs
            .open_file_rw(&mut card, Path::new("/log"), OpenFlags::default(), None)
            .unwrap();
        h.set_len(2 * CB).unwrap();
        h.sync().unwrap();
        drop(h);
        let mut vol = Vol::mount(card).unwrap();
        let mut bytes = vec![1; 2 * CB as usize];
        vol.open_file("/log")
            .unwrap()
            .read_exact(&mut vol, &mut bytes)
            .unwrap();
        assert_eq!(&bytes[..3], b"old");
        assert!(bytes[3..].iter().all(|&b| b == 0));
    }

    #[test]
    fn directory_reservation_and_failed_flush_are_retryable() {
        let (mut card, mut fs) = new();
        let initial = fs.statfs(&mut card).unwrap().blocks_free;
        fs.create_dir(&mut card, "/d", 0).unwrap();
        for i in 0..43 {
            fs.create_file(&mut card, &format!("/d/f{i}"), &mut io::empty(), 0, 0)
                .unwrap();
        }
        // 43 three-slot entries cross the 4096-byte cluster boundary.
        assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, initial - 2);
        card.fail_after = Some(1);
        assert!(fs.flush(&mut card).is_err());
        fs.flush(&mut card).unwrap();
        let mut fs = Exfat::open(&mut card).unwrap();
        assert_eq!(fs.list(&mut card, Path::new("/d")).unwrap().len(), 43);
        assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, initial - 2);
        let bytes = (initial - 2) * CB;
        fs.create_file(&mut card, "/last", &mut io::repeat(0), bytes, 0)
            .unwrap();
        // Growing /d a second time would need another cluster.
        for i in 43..85 {
            fs.create_file(&mut card, &format!("/d/f{i}"), &mut io::empty(), 0, 0)
                .unwrap();
        }
        assert!(
            fs.create_file(&mut card, "/d/refused", &mut io::empty(), 0, 0)
                .is_err()
        );
        fs.flush(&mut card).unwrap();
        let mut fs = Exfat::open(&mut card).unwrap();
        assert_eq!(fs.list(&mut card, Path::new("/d")).unwrap().len(), 85);
        assert_eq!(fs.statfs(&mut card).unwrap().blocks_free, 0);
    }
}

#[test]
fn contiguous_creation_honors_exact_placement_without_overwriting() {
    use fstool::fs::Placement;
    let mut vol = Vol::format(Card::new(), &VolumeFormatOpts::default()).unwrap();
    let first = 512 * 1024;
    let place = Placement {
        alignment: 65536,
        min_offset: first - 2,
        end: Some(first + 2 * CB),
    };
    let initial = vol.free_clusters().unwrap();
    assert!(matches!(
        vol.create_contiguous_in("/oversize", 2 * CB + 1, place),
        Err(Error::NoSpace)
    ));
    assert!(matches!(
        vol.create_contiguous_in(
            "/bad",
            CB,
            Placement {
                alignment: 3,
                ..place
            }
        ),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        vol.create_contiguous_in("/huge", u64::MAX, place),
        Err(Error::NoSpace)
    ));
    assert_eq!(vol.free_clusters().unwrap(), initial);
    vol.create_contiguous_in("/new", CB + 1, place).unwrap();
    assert!(matches!(
        vol.create_contiguous_in("/NEW", 1, place),
        Err(Error::AlreadyExists)
    ));
    assert!(matches!(
        vol.create_contiguous_in("/other", 1, place),
        Err(Error::NoSpace)
    ));
    vol.create_contiguous_in("/empty", 0, place).unwrap();
    let mut vol = Vol::mount(vol.unmount().unwrap()).unwrap();
    assert_eq!(vol.free_clusters().unwrap(), initial - 2);
    assert!(vol.open_file("/new").unwrap().is_contiguous());
    let report = vol.straighten("/new").unwrap();
    assert_eq!(report.contiguous_range(), Some(first..first + CB + 1));
    assert!(
        vol.driver().bytes.get_ref()[first as usize..(first + 2 * CB) as usize]
            .iter()
            .all(|&b| b == 0)
    );
}

#[test]
fn preallocate_preserves_data_and_initializes_unwritten_tail() {
    let mut vol = Vol::format(Card::new(), &VolumeFormatOpts::default()).unwrap();
    let mut f = vol.create_file("/a").unwrap();
    f.write_all(&mut vol, b"known").unwrap();
    f.set_len(&mut vol, CB - 1).unwrap();
    vol.create_contiguous_in("/blocker", CB, Default::default())
        .unwrap();
    vol.preallocate("/a", 3 * CB + 5).unwrap();
    vol.preallocate("/a", 1).unwrap();
    let mut vol = Vol::mount(vol.unmount().unwrap()).unwrap();
    let mut runs = Vec::new();
    let summary = vol.visit_extents("/a", &mut |e| runs.push(e)).unwrap();
    assert_eq!(summary.file_size, 3 * CB + 5);
    assert_eq!(summary.valid_data_length, summary.file_size);
    assert_eq!(runs.len(), 2);
    let bytes = vol.driver().bytes.get_ref();
    let mut raw = Vec::new();
    for r in runs {
        raw.extend_from_slice(&bytes[r.offset as usize..(r.offset + r.length) as usize]);
    }
    assert_eq!(&raw[..5], b"known");
    assert!(raw[5..].iter().all(|&b| b == 0));
    assert!(matches!(
        vol.preallocate("/missing", CB),
        Err(Error::NotFound)
    ));
    assert!(matches!(vol.preallocate("/", CB), Err(Error::IsADirectory)));
}

#[test]
fn preallocation_write_faults_restore_free_space() {
    let mut vol = Vol::format(Card::new(), &VolumeFormatOpts::default()).unwrap();
    vol.create_contiguous_in("/a", CB, Default::default())
        .unwrap();
    let free = vol.free_clusters().unwrap();
    let original = vol.unmount().unwrap();
    for create in [true, false] {
        let mut succeeded = false;
        for n in 0..32 {
            let mut vol = Vol::mount(original.clone()).unwrap();
            vol.driver_mut().fail_after = Some(n);
            let r = if create {
                vol.create_contiguous_in("/b", CB, Default::default())
            } else {
                vol.preallocate("/a", 2 * CB)
            };
            match r {
                Ok(()) => {
                    succeeded = true;
                    break;
                }
                Err(Error::Io(_)) => {}
                e => panic!("unexpected failure after {n} writes: {e:?}"),
            }
            let mut vol = Vol::mount(vol.unmount().unwrap()).unwrap();
            assert_eq!(
                vol.free_clusters().unwrap(),
                free,
                "create={create}, fault={n}"
            );
            assert!(!vol.exists("/b").unwrap());
            let f = vol.open_file("/a").unwrap();
            assert_eq!(f.len(), CB);
            assert!(f.is_contiguous());
        }
        assert!(succeeded);
    }
}
