//! Offline snapshot management. Each output operation creates a fresh file.

use clap::Subcommand;
use fstool::Result;
use fstool::block::Qcow2Backend;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Action {
    /// Show the current image, its parent and each older ancestor in order.
    List {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check backing files, mappings, refcounts and pending recovery.
    Verify { image: PathBuf },
    /// Create an equivalent qcow2 overlay using a different parent.
    Rebase {
        image: PathBuf,
        #[arg(long, value_name = "IMAGE")]
        new_base: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Combine this layer and its parent in a fresh qcow2 file.
    Merge {
        image: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Flatten the entire chain into an independent raw or qcow2 file.
    Export {
        image: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Report potentially changed guest byte ranges since a backing ancestor.
    Changes {
        image: PathBuf,
        #[arg(long, value_name = "ANCESTOR")]
        since: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Save a qcow2 delta that needs only the named checkpoint and its parents.
    Backup {
        image: PathBuf,
        #[arg(long, value_name = "ANCESTOR")]
        since: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Restore a backup and its checkpoint to an independent raw or qcow2 file.
    Restore {
        delta: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value)
            .map_err(|e| fstool::Error::Io(std::io::Error::other(e)))?
    );
    Ok(())
}

pub fn run(action: Action) -> Result<()> {
    match action {
        Action::List { image, json } => {
            let chain = Qcow2Backend::inspect_chain(image)?;
            if json {
                return print_json(&chain);
            }
            for (depth, layer) in chain.iter().enumerate() {
                println!(
                    "{depth}  {}  {} bytes  {}",
                    layer.format,
                    layer.virtual_size,
                    layer.path.display()
                );
            }
        }
        Action::Verify { image } => {
            Qcow2Backend::verify_chain(&image)?;
            println!("{} and its backing chain verified", image.display());
        }
        Action::Rebase {
            image,
            new_base,
            output,
        } => Qcow2Backend::rebase(image, new_base, output)?,
        Action::Merge { image, output } => Qcow2Backend::merge(image, output)?,
        Action::Export { image, output } => Qcow2Backend::export(image, output)?,
        Action::Changes { image, since, json } => {
            let changes = Qcow2Backend::changed_ranges(image, since)?;
            if json {
                return print_json(&changes);
            }
            println!(
                "{} → {} virtual bytes, {} potentially changed bytes",
                changes.previous_bytes, changes.virtual_bytes, changes.changed_bytes
            );
            for range in changes.ranges {
                println!("{}..{}", range.start, range.end);
            }
        }
        Action::Backup {
            image,
            since,
            output,
        } => {
            let changes = Qcow2Backend::backup(image, &since, &output)?;
            eprintln!(
                "{} covers {} changed bytes. Keep {} and its parents unchanged.",
                output.display(),
                changes.changed_bytes,
                since.display()
            );
        }
        Action::Restore { delta, output } => Qcow2Backend::restore(delta, output)?,
    }
    Ok(())
}
