//! Capacity and verification for open Image handles.

use super::*;

impl Image {
    /// Inspect this open volume without flushing or closing it. Read-only
    /// qcow2 handles scan allocated clusters for the reclamation estimate.
    pub fn stats(&mut self) -> Result<ImageStats> {
        let mut result = ImageStats::base(
            &self.path,
            if self.source.kind == ImageKind::Raw && self.source.encrypted {
                "luks"
            } else {
                self.source.kind.name()
            },
            self.source.encrypted,
            self.source.partition,
            self.virtual_size(),
            self.read_only,
        )?;
        result.filesystem = Some(self.filesystem());
        result.free_bytes = Some(self.statfs()?.free_bytes());
        result.growth_limit = self.growth_limit();
        #[cfg(feature = "ext")]
        if self.read_only
            && let Some(ext) = self.volume.ext()
        {
            result.growth_limit = result.layout_limit(Some(self.source.limit), ext);
        }
        Ok(result)
    }

    /// List resolved backing paths from immediate parent to oldest base.
    /// Raw images and standalone containers return an empty vector.
    pub fn backing_chain(&self) -> Result<Vec<PathBuf>> {
        self.source.backing_chain(&self.path)
    }

    /// Run the bounded native ext, FAT or exFAT verifier on the last committed filesystem
    /// metadata. Call [`Self::flush`] first to include pending edits.
    /// This method does not write or repair the volume.
    pub fn verify_with(
        &mut self,
        opts: &crate::fs::verify::VerifyOpts,
    ) -> Result<crate::fs::verify::VerifyReport> {
        match &self.volume {
            #[cfg(feature = "ext")]
            Volume::Ext(_) => crate::fs::ext::verify::verify(&mut self.dev, opts),
            #[cfg(feature = "fat")]
            Volume::Fat(_) => crate::fs::fat::verify::verify(&mut self.dev, opts),
            #[cfg(feature = "exfat")]
            Volume::Exfat(_) => crate::fs::exfat::verify::verify(&mut self.dev, opts),
        }
    }

    /// Check the last committed filesystem metadata with the default limits.
    /// Returns an error on any defect or incomplete check. For detailed
    /// findings use [`Self::verify_with`].
    /// This does not validate qcow2 reference counts.
    pub fn verify(&mut self) -> Result<()> {
        let report = self.verify_with(&Default::default())?;
        if let Some(error) = report.errors().next() {
            return Err(Error::InvalidImage(error.to_string()));
        }
        if !report.is_clean() {
            return Err(Error::InvalidImage(format!(
                "image: verification incomplete ({:?})",
                report.truncated
            )));
        }
        Ok(())
    }
}
