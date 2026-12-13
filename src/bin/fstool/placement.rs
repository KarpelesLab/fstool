//! Command-line access to FAT-family file placement.
use fstool::fs::Placement;
use fstool::inspect::{self, AnyFs, FsKind, Target};
use fstool::path_style::{PathStyle, to_canonical};
use fstool::{Result, spec::parse_size};

#[derive(clap::Args, Debug)]
pub struct Bounds {
    /// Align the start to this power of two, in volume-relative bytes.
    #[arg(long, default_value = "1")]
    align: String,
    /// Earliest permitted start, in volume-relative bytes.
    #[arg(long, default_value = "0")]
    min_offset: String,
    /// Exclusive upper byte limit, including cluster padding.
    #[arg(long)]
    end: Option<String>,
}

impl Bounds {
    pub fn parse(&self) -> Result<Placement> {
        Ok(Placement {
            alignment: parse_size(&self.align)?,
            min_offset: parse_size(&self.min_offset)?,
            end: self.end.as_deref().map(parse_size).transpose()?,
        })
    }
}

#[derive(clap::Args, Debug)]
pub struct FileArgs {
    /// Image or device, optionally with a one-based partition.
    #[arg(value_name = "IMAGE[:N]")]
    image: String,
    /// Absolute file path in the selected filesystem.
    #[arg(value_name = "FILE")]
    path: String,
    /// Print the resulting layout as JSON.
    #[arg(long)]
    json: bool,
}

impl FileArgs {
    pub fn run(
        self,
        style: PathStyle,
        password: Option<String>,
        allocation: Option<(u64, Option<Placement>)>,
    ) -> Result<()> {
        let target = Target::parse(&self.image).with_password(password);
        let path = to_canonical(&self.path, FsKind::Fat32, style);
        let path = std::path::Path::new(&path);
        let layout = if let Some((size, bounds)) = allocation {
            inspect::reject_compressed_for_mutation(&target)?;
            inspect::with_target_device(&target, |dev| {
                let mut fs = AnyFs::open(dev)?;
                if let Some(p) = bounds {
                    fs.create_contiguous_in(dev, path, size, p)?;
                } else {
                    fs.preallocate(dev, path, size)?;
                }
                fs.file_layout(dev, path)
            })?
        } else {
            target.file_layout(path)?
        };
        if self.json {
            return super::print_json(&layout);
        }
        println!(
            "{} bytes in {} runs",
            layout.summary.file_size, layout.summary.fragments
        );
        println!("file offset\tvolume offset\tlength\tvalid bytes");
        for run in layout.extents {
            println!(
                "{}\t{}\t{}\t{}",
                run.file_offset, run.offset, run.length, run.valid_bytes
            );
        }
        Ok(())
    }
}
