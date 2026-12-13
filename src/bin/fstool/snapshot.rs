//! Offline snapshot management. Each output operation creates a fresh file.

use clap::Subcommand;
use fstool::Result;
use fstool::block::Qcow2Backend;
use fstool::block::qcow2::ParentDigest;
use std::path::PathBuf;

#[derive(Debug, clap::Args)]
pub struct DigestArgs {
    /// Require an embedded SHA-256 digest of the immediate parent.
    #[arg(long, conflicts_with = "expected_parent_sha256")]
    require_parent_sha256: bool,
    /// Verify the logical parent against a separately trusted SHA-256.
    #[arg(long, value_name = "HEX")]
    expected_parent_sha256: Option<String>,
}

impl DigestArgs {
    fn policy(&self) -> ParentDigest<'_> {
        match self.expected_parent_sha256.as_deref() {
            Some(expected) => ParentDigest::Expected(expected),
            None if self.require_parent_sha256 => ParentDigest::Required,
            None => ParentDigest::IfPresent,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum InternalAction {
    /// List saved disks without opening backing files.
    List {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Save the first disk-only snapshot. fstool then opens the image read-only.
    Create { image: PathBuf, name: String },
    /// Extract a saved disk to a new standalone raw or qcow2 image.
    Export {
        image: PathBuf,
        #[arg(value_name = "NAME_OR_ID")]
        selector: String,
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum Action {
    /// Manage internal snapshots stored inside a qcow2 image.
    Internal {
        #[command(subcommand)]
        action: InternalAction,
    },
    /// Show the current image, its parent and each older ancestor in order.
    List {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check backing files, mappings, refcounts and pending recovery.
    Verify {
        image: PathBuf,
        #[command(flatten)]
        digest: DigestArgs,
    },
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
        /// Read the entire checkpoint and embed its SHA-256 (qcow2-crypto).
        #[arg(long)]
        parent_sha256: bool,
        #[arg(long, value_name = "ANCESTOR")]
        since: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Restore a backup and its checkpoint to an independent raw or qcow2 file.
    Restore {
        delta: PathBuf,
        #[command(flatten)]
        digest: DigestArgs,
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
        Action::Internal { action } => match action {
            InternalAction::List { image, json } => {
                let snapshots = Qcow2Backend::internal_snapshots(image)?;
                if json {
                    return print_json(&snapshots);
                }
                for saved in snapshots {
                    println!(
                        "ID {:?}  {:?}  {} bytes  created {}.{:09}  VM state {} bytes",
                        saved.id,
                        saved.name,
                        saved.virtual_size,
                        saved.date_sec,
                        saved.date_nsec,
                        saved.vm_state_size
                    );
                }
            }
            InternalAction::Create { image, name } => {
                let saved = Qcow2Backend::create_internal_snapshot(&image, &name)?;
                println!(
                    "Saved {:?} (ID {:?}). fstool now opens {} read-only.",
                    saved.name,
                    saved.id,
                    image.display()
                );
            }
            InternalAction::Export {
                image,
                selector,
                output,
            } => {
                Qcow2Backend::export_internal_snapshot(image, &selector, output)?;
            }
        },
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
                if let Some(hash) = &layer.parent_sha256 {
                    println!("   parent SHA-256 {hash}");
                }
            }
        }
        Action::Verify { image, digest } => {
            Qcow2Backend::verify_chain_with_digest(&image, digest.policy())?;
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
            parent_sha256,
            since,
            output,
        } => {
            let changes = if parent_sha256 {
                Qcow2Backend::backup_with_digest(image, &since, &output)?
            } else {
                Qcow2Backend::backup(image, &since, &output)?
            };
            eprintln!(
                "{} covers {} changed bytes. Keep {} and its parents unchanged.",
                output.display(),
                changes.changed_bytes,
                since.display()
            );
        }
        Action::Restore {
            delta,
            output,
            digest,
        } => Qcow2Backend::restore_with_digest(delta, output, digest.policy())?,
    }
    Ok(())
}
