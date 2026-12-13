//! Downstream uses of the published 0.6.0 API.
#![cfg(feature = "std")]

use fstool::block::imageops::ImageKind;
use fstool::fs::verify::DiagCode;

#[test]
fn published_discriminants_match_0_6_0() {
    let published = [
        ImageKind::Raw,
        ImageKind::Udif,
        ImageKind::SparseImage,
        ImageKind::SparseBundle,
        ImageKind::Qcow2,
        ImageKind::Other,
    ];
    for (n, variant) in published.into_iter().enumerate() {
        assert_eq!(variant as usize, n, "{variant:?}");
    }
    let published = [
        DiagCode::HeaderUnreadable,
        DiagCode::HeaderFieldInvalid,
        DiagCode::VolumeLargerThanDevice,
        DiagCode::AlternateHeaderMissing,
        DiagCode::AlternateHeaderMismatch,
        DiagCode::VolumeDirty,
        DiagCode::VolumeInconsistent,
        DiagCode::JournalNotEmpty,
        DiagCode::JournalInvalid,
        DiagCode::ExtentOutOfRange,
        DiagCode::ExtentOverlap,
        DiagCode::ForkSizeMismatch,
        DiagCode::ForkExtentsInvalid,
        DiagCode::BitmapInvalid,
        DiagCode::BitmapLeakedBlocks,
        DiagCode::BitmapMissingAllocation,
        DiagCode::FreeCountMismatch,
        DiagCode::ReservedBlockFree,
        DiagCode::BTreeHeaderInvalid,
        DiagCode::BTreeNodeInvalid,
        DiagCode::BTreeRecordOffsets,
        DiagCode::BTreeKeyInvalid,
        DiagCode::BTreeKeyOrder,
        DiagCode::BTreeIndexKeyMismatch,
        DiagCode::BTreeSiblingLink,
        DiagCode::BTreeHeaderMismatch,
        DiagCode::BTreeNodeMap,
        DiagCode::RecordInvalid,
        DiagCode::ThreadMissing,
        DiagCode::ThreadMismatch,
        DiagCode::DuplicateId,
        DiagCode::IdOutOfRange,
        DiagCode::ValenceMismatch,
        DiagCode::CountMismatch,
        DiagCode::OrphanRecord,
        DiagCode::LinkCountMismatch,
        DiagCode::RootMissing,
        DiagCode::ChainInvalid,
        DiagCode::TableCopiesDiffer,
        DiagCode::Unsupported,
    ];
    for (n, variant) in published.into_iter().enumerate() {
        assert_eq!(variant as usize, n, "{variant:?}");
    }
}

#[cfg(any(feature = "ext", feature = "fat"))]
#[test]
fn image_builder_remains_copy_and_usable_in_owned_configuration() {
    use fstool::{Image, ImageBuilder};

    #[derive(Clone, Copy)]
    struct Config {
        builder: ImageBuilder,
    }

    fn configured() -> ImageBuilder {
        Image::builder().raw().max_size(64 << 20)
    }

    let config = Config {
        builder: configured(),
    };
    let passphrase = String::from("borrowed passphrase");
    let borrowed = config.builder.password(&passphrase).partition(0).raw();
    assert!(!format!("{borrowed:?}").contains(&passphrase));
    let _: ImageBuilder = config.builder.partition(1);
}
