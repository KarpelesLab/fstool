//! Cut power immediately before each write and flush. This models atomic
//! sectors with ordered persistence. Torn sectors need filesystem repair.
#![cfg(feature = "fat")]

use fstool::device::SectorDriver;
use fstool::fs::volume::{self, FormatAs, Volume, VolumeFile};
use fstool::fs::{Placement, StraightenStatus};
use std::cell::Cell;

struct Card<'a> {
    data: &'a mut [u8],
    count: &'a Cell<usize>,
    stop: usize,
}
impl Card<'_> {
    fn boundary(&self) -> Result<(), ()> {
        if self.stop == self.count.get() {
            return Err(());
        }
        self.count.set(self.count.get() + 1);
        Ok(())
    }
}
impl SectorDriver for Card<'_> {
    type Error = ();
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.data.len() as u64 / 512
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        let off = lba as usize * 512;
        buf.copy_from_slice(&self.data[off..off + buf.len()]);
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), ()> {
        self.boundary()?;
        let off = lba as usize * 512;
        self.data[off..off + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), ()> {
        self.boundary()
    }
}

#[test]
fn every_placement_write_and_flush_boundary() {
    let mut opts = fstool::fs::fat::FormatOpts::default();
    opts.kind = Some(fstool::fs::fat::FatKind::Fat32);
    for how in [
        FormatAs::Fat(opts),
        #[cfg(feature = "exfat")]
        FormatAs::Exfat(Default::default()),
    ] {
        let mut seed = vec![0x57; 70000 * 512];
        let count = Cell::new(0);
        let card = Card {
            data: &mut seed,
            count: &count,
            stop: usize::MAX,
        };
        let mut volume = volume::format::<_, 512, 4096>(card, 0, 70000, how).unwrap();
        let cs = volume.statfs().unwrap().block_size as usize;
        let body: Vec<_> = (0..cs + 17).map(|n| (n % 237) as u8).collect();
        let mut file = volume.create_file("/boot").unwrap();
        file.write_all(&mut volume, &body[..cs]).unwrap();
        file.flush(&mut volume).unwrap();
        let mut other = volume.create_file("/keep").unwrap();
        other.write_all(&mut volume, b"guard").unwrap();
        other.flush(&mut volume).unwrap();
        file.write_all(&mut volume, &body[cs..]).unwrap();
        file.flush(&mut volume).unwrap();
        volume.unmount().unwrap();

        for new_file in [false, true] {
            let mut total = 0;
            // Run once without failure to count boundaries, then fail at each one.
            let mut data = seed.clone();
            for step in 0.. {
                let stop = if step == 0 { usize::MAX } else { step - 1 };
                if step > 0 && stop >= total {
                    break;
                }
                data.copy_from_slice(&seed);
                count.set(0);
                let card = Card {
                    data: &mut data,
                    count: &count,
                    stop,
                };
                let mut vol = volume::mount::<_, 512, 4096>(card).unwrap();
                let p = Placement {
                    alignment: 65536,
                    min_offset: 4 << 20,
                    end: None,
                };
                let result = if new_file {
                    vol.create_contiguous_in("/blank", cs as u64 + 43, p)
                } else {
                    vol.straighten_in("/boot", p, &Default::default())
                        .map(|r| assert_eq!(r.status, StraightenStatus::Moved))
                };
                if step == 0 {
                    result.unwrap();
                    total = count.get();
                    assert!(total > 3);
                } else {
                    assert!(result.is_err());
                }
                drop(vol);
                let mut after = volume::mount::<_, 512, 4096>(Card {
                    data: &mut data,
                    count: &count,
                    stop: usize::MAX,
                })
                .unwrap();
                for (name, expected) in [("/boot", body.as_slice()), ("/keep", b"guard".as_slice())]
                {
                    let mut f = after.open_file(name).unwrap();
                    let mut buf = vec![0; after.metadata(name).unwrap().len() as usize];
                    f.read_exact(&mut after, &mut buf).unwrap();
                    assert_eq!(&buf, expected, "{how:?} step {step}");
                }
                if new_file && after.exists("/blank").unwrap() {
                    let mut f = after.open_file("/blank").unwrap();
                    let mut buf = vec![1; cs + 43];
                    f.read_exact(&mut after, &mut buf).unwrap();
                    assert!(buf.iter().all(|&b| b == 0));
                }
            }
        }
    }
}
