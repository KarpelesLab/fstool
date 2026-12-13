#![cfg(feature = "fat")]

use fstool::fs::fat::{Error, FatKind, FormatOpts, SectorDriver, Volume};
use std::io::Cursor;

const KINDS: [FatKind; 3] = [FatKind::Fat12, FatKind::Fat16, FatKind::Fat32];

#[derive(Clone, Debug)]
struct Card {
    data: Cursor<Vec<u8>>,
    fail_after: Option<usize>,
}

impl Card {
    fn new(kind: FatKind) -> Self {
        let sectors = match kind {
            FatKind::Fat12 => 2880,
            FatKind::Fat16 => 8192,
            FatKind::Fat32 => 70000,
        };
        Self {
            data: Cursor::new(vec![0; sectors * 512]),
            fail_after: None,
        }
    }

    fn check_write(&mut self) -> Result<(), &'static str> {
        if let Some(skip) = &mut self.fail_after {
            if *skip == 0 {
                self.fail_after = None;
                return Err("injected");
            }
            *skip -= 1;
        }
        Ok(())
    }
}

impl SectorDriver for Card {
    type Error = &'static str;
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.data.get_ref().len() as u64 / 512
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), Self::Error> {
        let at = lba as usize * 512;
        buf.copy_from_slice(&self.data.get_ref()[at..at + buf.len()]);
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), Self::Error> {
        self.check_write()?;
        let at = lba as usize * 512;
        self.data.get_mut()[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
}

type Vol = Volume<Card, 512>;

fn fresh(kind: FatKind) -> Vol {
    let mut opts = FormatOpts::default();
    opts.cluster_size = Some(512);
    opts.kind = Some(kind);
    Vol::format(Card::new(kind), &opts).unwrap()
}

fn remount(vol: Vol) -> Vol {
    let g = *vol.geometry();
    let card = vol.unmount().unwrap();
    let at = g.reserved_sectors as usize * 512;
    let n = g.fat_sectors as usize * 512;
    let data = card.data.get_ref();
    assert_eq!(&data[at..at + n], &data[at + n..at + 2 * n]);
    Vol::mount(card).unwrap()
}

#[test]
fn growing_and_seeking_over_recycled_clusters_never_exposes_old_data() {
    for kind in KINDS {
        let mut vol = fresh(kind);
        let mut old = vol.create_file("/old").unwrap();
        old.write_all(&mut vol, &[0x67; 5 * 512]).unwrap();
        old.flush(&mut vol).unwrap();
        vol.remove_file("/old").unwrap();
        let mut file = vol.create_file("/new").unwrap();
        file.set_len(&mut vol, 1024).unwrap();
        assert_eq!(file.first_cluster(), old.first_cluster());
        file.seek(&mut vol, 2048).unwrap();
        file.write_all(&mut vol, b"!").unwrap();
        file.flush(&mut vol).unwrap();
        let mut vol = remount(vol);
        let mut data = [0; 2049];
        vol.open_file("/new")
            .unwrap()
            .read_exact(&mut vol, &mut data)
            .unwrap();
        assert_eq!(data[..2048], [0; 2048]);
        assert_eq!(data[2048], b'!');
    }
}

#[test]
fn driver_extension_errors_release_new_clusters_and_restore_handle() {
    for kind in KINDS {
        let mut vol = fresh(kind);
        let mut file = vol.create_file("/f").unwrap();
        let free = vol.free_clusters().unwrap();
        for len in [0, 512] {
            file.set_len(&mut vol, len).unwrap();
            file.flush(&mut vol).unwrap();
            file.seek_to_end(&mut vol).unwrap();
            let before = file;
            let remaining = free - len / 512;
            vol.driver_mut().fail_after = Some(0);
            assert_eq!(
                file.write_all(&mut vol, &[0xb6; 1536]),
                Err(Error::Io("injected"))
            );
            assert_eq!(file, before);
            assert_eq!(vol.free_clusters().unwrap(), remaining);
            vol.driver_mut().fail_after = Some(0);
            assert_eq!(
                file.set_len(&mut vol, len + 2048),
                Err(Error::Io("injected"))
            );
            assert_eq!(file, before);
            assert_eq!(vol.free_clusters().unwrap(), remaining);
            file.flush(&mut vol).unwrap();
        }
        let mut vol = remount(vol);
        assert_eq!(vol.free_clusters().unwrap(), free - 1);
        assert_eq!(vol.metadata("/f").unwrap().len, 512);
    }
}

#[test]
fn failed_driver_directory_growth_and_disk_full_allow_retry() {
    let mut vol = fresh(FatKind::Fat12);
    vol.create_dir("/dir").unwrap();
    // Leave one slot before the extension. The long name spans three sectors.
    for i in 0..13 {
        vol.create_file(&format!("/dir/F{i}")).unwrap();
    }
    let free = vol.free_clusters().unwrap();
    let mut fill = vol.create_file("/fill").unwrap();
    assert_eq!(
        fill.write_all(&mut vol, &vec![1; (free + 1) as usize * 512]),
        Err(Error::NoSpace)
    );
    assert_eq!(fill.first_cluster(), 0);
    assert_eq!(vol.free_clusters().unwrap(), free);
    fill.set_len(&mut vol, (free - 1) * 512).unwrap();
    let name = format!("/dir/{}", "a".repeat(255));
    assert_eq!(vol.create_file(&name), Err(Error::NoSpace));
    assert_eq!(vol.free_clusters().unwrap(), 1);
    fill.set_len(&mut vol, 0).unwrap();
    fill.flush(&mut vol).unwrap();
    let base = vol.unmount().unwrap();
    // Fail each write in turn, including the old parent sector and a
    // partially emitted LFN. The first success ends the sweep.
    for skip in 0..20 {
        let mut vol = Vol::mount(base.clone()).unwrap();
        vol.driver_mut().fail_after = Some(skip);
        match vol.create_dir(&name) {
            Ok(_) => {
                assert!(skip >= 3);
                return;
            }
            Err(Error::Io("injected")) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(vol.free_clusters().unwrap(), free, "skip {skip}");
        let mut vol = remount(vol);
        assert!(!vol.exists(&name).unwrap());
        assert_eq!(vol.free_clusters().unwrap(), free);
        vol.create_dir(&name).unwrap();
        assert!(vol.metadata(&name).unwrap().is_dir());
    }
    panic!("never reached successful directory creation")
}

#[test]
fn failed_mirror_flush_keeps_the_pending_copy() {
    let mut vol = fresh(FatKind::Fat16);
    let mut f = vol.create_file("/file").unwrap();
    f.write_all(&mut vol, &[1; 512]).unwrap();
    vol.driver_mut().fail_after = Some(0);
    assert_eq!(vol.flush(), Err(Error::Io("injected")));
    f.flush(&mut vol).unwrap();
    let mut vol = remount(vol);
    assert_eq!(vol.metadata("/file").unwrap().len, 512);
}

#[cfg(feature = "std")]
mod hosted {
    use super::*;
    use fstool::block::BlockDevice;
    use fstool::fs::fat::{Fat32, FatFormatOpts, verify::verify};
    use fstool::fs::{Filesystem, OpenFlags};
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::path::Path;

    impl Read for Card {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.data.read(buf)
        }
    }
    impl Seek for Card {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.data.seek(pos)
        }
    }
    impl Write for Card {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.check_write().map_err(io::Error::other)?;
            self.data.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl BlockDevice for Card {
        fn block_size(&self) -> u32 {
            512
        }
        fn total_size(&self) -> u64 {
            self.sector_count() * 512
        }
        fn sync(&mut self) -> fstool::Result<()> {
            Ok(())
        }
    }

    fn new_fs(kind: FatKind) -> (Card, Fat32) {
        let mut dev = Card::new(kind);
        let mut opts = FatFormatOpts::default();
        opts.kind = kind;
        opts.total_sectors = dev.sector_count() as u32;
        opts.root_entries = Some(16);
        opts.volume_label = *b"ROLLBACK   ";
        let fs = Fat32::format(&mut dev, &opts).unwrap();
        (dev, fs)
    }

    fn clean(fs: &mut Fat32, dev: &mut Card) {
        fs.flush(dev).unwrap();
        let report = verify(dev, &Default::default()).unwrap();
        assert!(report.is_clean(), "{report:?}");
    }

    #[test]
    fn short_stream_and_device_errors_leave_no_unpublished_allocations() {
        for kind in KINDS {
            let (mut dev, mut fs) = new_fs(kind);
            let stats = fs.statfs(&mut dev).unwrap();
            assert_eq!(stats.block_size, 512);
            assert_eq!(stats.blocks, u64::from(fs.boot_sector().cluster_count()));
            assert_eq!(
                stats.blocks_avail,
                stats.blocks - u64::from(kind == FatKind::Fat32)
            );
            // Fail after the first 1 MiB transfer so actual data has landed.
            let size = (1 << 20) + 17;
            assert!(
                fs.add_file_from_reader(&mut dev, "/X", &mut io::repeat(4).take(size - 1), size, 0)
                    .is_err()
            );
            assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, stats.blocks_free);
            dev.fail_after = Some(1);
            assert!(
                fs.add_file_from_reader(&mut dev, "/X", &mut io::repeat(5), size, 0)
                    .is_err()
            );
            assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, stats.blocks_free);
            dev.fail_after = Some(0);
            assert!(fs.add_dir(&mut dev, "/X", 0).is_err());
            assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, stats.blocks_free);
            clean(&mut fs, &mut dev);
            assert!(fs.list(&mut dev, Path::new("/")).unwrap().is_empty());
            fs.add_dir(&mut dev, "/X", 0).unwrap();
            fs.add_file_from_reader(&mut dev, "/X/file", &mut &b"ok"[..], 2, 0)
                .unwrap();
            assert_eq!(
                fs.statfs(&mut dev).unwrap().blocks_free,
                stats.blocks_free - 2
            );
            clean(&mut fs, &mut dev);
            let mut reopened = Fat32::open(&mut dev).unwrap();
            assert_eq!(
                reopened.statfs(&mut dev).unwrap().blocks_free,
                stats.blocks_free - 2
            );
        }
    }

    #[test]
    fn handle_growth_failure_restores_previous_size_and_chain() {
        for len in [0, 512] {
            for (resize, skip) in [(true, 0), (true, 1), (false, 0), (false, 1)] {
                let (mut dev, mut fs) = new_fs(FatKind::Fat16);
                fs.add_file_from_reader(&mut dev, "/A", &mut io::repeat(8), len, 0)
                    .unwrap();
                fs.flush(&mut dev).unwrap();
                let before = fs.statfs(&mut dev).unwrap();
                dev.fail_after = Some(skip);
                let path = Path::new("/A");
                {
                    let mut h = fs
                        .open_file_rw(&mut dev, path, OpenFlags::default(), None)
                        .unwrap();
                    if resize {
                        assert!(h.set_len(len + 513).is_err());
                    } else {
                        h.seek(SeekFrom::End(0)).unwrap();
                        assert!(h.write_all(&[1; 513]).is_err());
                    }
                    assert_eq!(h.len(), len);
                }
                assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, before.blocks_free);
                clean(&mut fs, &mut dev);
                assert_eq!(fs.getattr(&mut dev, path).unwrap().size, len);
            }
        }
    }

    #[test]
    fn directory_batches_can_retry_after_partial_append_without_duplicates() {
        let (mut dev, mut fs) = new_fs(FatKind::Fat32);
        for name in ["/A", "/B"] {
            fs.add_dir(&mut dev, name, 0).unwrap();
        }
        fs.flush(&mut dev).unwrap();
        let free = fs.statfs(&mut dev).unwrap().blocks_free;
        for i in 0..20 {
            fs.add_file_from_reader(&mut dev, &format!("/A/F{i}"), &mut io::repeat(7), 512, 0)
                .unwrap();
        }
        fs.add_file_from_reader(&mut dev, "/B/X", &mut io::empty(), 0, 0)
            .unwrap();
        let expected = free - 21;
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, expected);
        dev.fail_after = Some(1);
        assert!(fs.flush(&mut dev).is_err());
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, expected);
        clean(&mut fs, &mut dev);
        let mut fs = Fat32::open(&mut dev).unwrap();
        assert_eq!(fs.list(&mut dev, Path::new("/A")).unwrap().len(), 20);
        assert_eq!(fs.list(&mut dev, Path::new("/B")).unwrap().len(), 1);
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, expected);
    }

    #[test]
    fn failed_eviction_keeps_the_victim_and_releases_the_new_chain() {
        let (mut dev, mut fs) = new_fs(FatKind::Fat32);
        for i in 0..65 {
            fs.add_dir(&mut dev, &format!("/D{i}"), 0).unwrap();
        }
        fs.flush(&mut dev).unwrap();
        for i in 0..64 {
            fs.add_file_from_reader(&mut dev, &format!("/D{i}/A"), &mut io::repeat(1), 1, 0)
                .unwrap();
        }
        let free = fs.statfs(&mut dev).unwrap().blocks_free;
        dev.fail_after = Some(1); // file data succeeds, victim directory fails
        assert!(
            fs.add_file_from_reader(&mut dev, "/D64/B", &mut io::repeat(2), 1, 0)
                .is_err()
        );
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, free);
        fs.add_file_from_reader(&mut dev, "/D64/B", &mut io::repeat(3), 1, 0)
            .unwrap();
        clean(&mut fs, &mut dev);
        for i in 0..65 {
            assert_eq!(
                fs.list(&mut dev, Path::new(&format!("/D{i}")))
                    .unwrap()
                    .len(),
                1
            );
        }
        dev.fail_after = Some(0);
        assert!(fs.remove(&mut dev, "/D64/B").is_err());
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, free - 1);
        clean(&mut fs, &mut dev);
    }

    #[test]
    fn fixed_root_and_pending_directory_growth_cannot_be_overbooked() {
        let (mut dev, mut fs) = new_fs(FatKind::Fat12);
        fs.add_dir(&mut dev, "/A", 0).unwrap();
        for i in 0..14 {
            fs.add_file_from_reader(&mut dev, &format!("/F{i}"), &mut io::empty(), 0, 0)
                .unwrap();
        }
        let free = fs.statfs(&mut dev).unwrap().blocks_free;
        assert!(fs.add_dir(&mut dev, "/X", 0).is_err());
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, free);
        for i in 0..15 {
            fs.add_file_from_reader(&mut dev, &format!("/A/F{i}"), &mut io::empty(), 0, 0)
                .unwrap();
        }
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, free - 1);
        assert!(
            fs.add_file_from_reader(&mut dev, "/A/X", &mut io::repeat(1), free * 512, 0)
                .is_err()
        );
        fs.add_file_from_reader(&mut dev, "/A/X", &mut io::repeat(1), (free - 1) * 512, 0)
            .unwrap();
        assert_eq!(fs.statfs(&mut dev).unwrap().blocks_free, 0);
        clean(&mut fs, &mut dev);
    }
}
