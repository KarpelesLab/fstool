//! Run with cargo run --example straighten --no-default-features --features exfat
//! The host emulates a memory card. The filesystem driver needs no heap.

use fstool::device::SectorDriver;
use fstool::fs::fat::{FatKind, FormatOpts};
use fstool::fs::volume::{self, AnyError, FormatAs, Straighten, Volume, VolumeFile};
use fstool::fs::{StraightenOpts, StraightenReport, StraightenStatus};
use std::convert::Infallible;

const FILE: &str = "/boot.bin";
const PARTITION_LBA: u64 = 2048;
const SECTORS: u64 = 70_000;

// This part also works on a microcontroller with a mounted FAT or exFAT driver.
fn prepare<V: Straighten>(volume: &mut V) -> Result<StraightenReport, V::Error> {
    let plan = volume.straighten_with(FILE, &StraightenOpts { dry_run: true })?;
    if plan.status == StraightenStatus::WouldMove {
        volume.straighten(FILE)
    } else {
        Ok(plan)
    }
}

fn demo(how: FormatAs<'_>) -> Result<(), AnyError<Infallible>> {
    let card = Card(vec![0; (PARTITION_LBA + SECTORS) as usize * 512]);
    let mut vol = volume::format::<_, 512, 4096>(card, PARTITION_LBA, SECTORS, how)?;
    let cluster = vol.statfs()?.block_size as usize;
    let data: Vec<_> = (0..cluster + 31).map(|i| (i % 251) as u8).collect();
    {
        // Put a different file in the cluster after the first one.
        let mut boot = vol.create_file(FILE)?;
        boot.write_all(&mut vol, &data[..cluster])?;
        boot.flush(&mut vol)?;
        let mut log = vol.create_file("/log")?;
        log.write_all(&mut vol, b"started")?;
        log.flush(&mut vol)?;
        boot.write_all(&mut vol, &data[cluster..])?;
        boot.flush(&mut vol)?;
    }

    let report = prepare(&mut vol)?;
    println!("{:?}  {report:?}", vol.fs_type());
    assert_eq!(report.status, StraightenStatus::Moved);
    assert_eq!(report.fragments, 2);

    let range = report.contiguous_range().unwrap();
    let card = vol.unmount()?;
    // Read the file as one range on the card, skipping the partition prefix.
    let base = PARTITION_LBA as usize * 512;
    assert_eq!(
        &card.0[base + range.start as usize..base + range.end as usize],
        data
    );
    Ok(())
}

fn main() -> Result<(), AnyError<Infallible>> {
    let mut opts = FormatOpts::default();
    opts.kind = Some(FatKind::Fat32);
    demo(FormatAs::Fat(opts))?;
    #[cfg(feature = "exfat")]
    demo(FormatAs::Exfat(Default::default()))?;
    Ok(())
}

// Only the host simulation needs a Vec. Replace this with the SD driver.
struct Card(Vec<u8>);

impl SectorDriver for Card {
    type Error = Infallible;
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.0.len() as u64 / 512
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), Infallible> {
        let start = lba as usize * 512;
        buf.copy_from_slice(&self.0[start..start + buf.len()]);
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), Infallible> {
        let start = lba as usize * 512;
        self.0[start..start + buf.len()].copy_from_slice(buf);
        Ok(())
    }
}
