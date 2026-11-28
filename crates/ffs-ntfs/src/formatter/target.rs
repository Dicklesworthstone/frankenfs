//! Bind native image publication to the opened regular file and its directory.

use std::fs::{self, File, Metadata, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use asupersync::Cx;
use ffs_block::ByteDevice;
use ffs_error::{FfsError, Result};
use ffs_types::ByteOffset;

use crate::reader::checkpoint;

pub(crate) struct ImageOutput {
    file: File,
    directory: File,
    path: PathBuf,
    len: u64,
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn changed() -> FfsError {
    FfsError::Corruption {
        block: 0,
        detail: "NTFS output no longer names the admitted image and directory".into(),
    }
}

// Detect changes by uncooperative writers while validation and publication use this file.
pub(crate) struct ImageObservation<'a> {
    output: &'a ImageOutput,
    metadata: Metadata,
}

impl ImageObservation<'_> {
    pub(crate) fn verify(&self) -> Result<()> {
        let current = self.output.observe()?.metadata;
        let previous = &self.metadata;
        if current.mtime() != previous.mtime()
            || current.mtime_nsec() != previous.mtime_nsec()
            || current.ctime() != previous.ctime()
            || current.ctime_nsec() != previous.ctime_nsec()
        {
            return Err(FfsError::Corruption {
                block: 0,
                detail: "NTFS output changed during readback or boot publication".into(),
            });
        }
        Ok(())
    }
}

impl ImageOutput {
    pub(crate) fn open(path: &Path, len: u64, existing: Option<&Metadata>) -> Result<Self> {
        if existing.is_some_and(|meta| !meta.is_file()) {
            return Err(FfsError::UnsupportedFeature(
                "NTFS output must be a regular offline image file".into(),
            ));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(parent(path))?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(existing.is_none())
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let opened = file.metadata()?;
        if !opened.is_file() || existing.is_some_and(|expected| !same_file(expected, &opened)) {
            return Err(changed());
        }
        file.try_lock()
            .map_err(|e| FfsError::Io(std::io::Error::other(e)))?;
        let target = Self {
            file,
            directory,
            path: path.to_owned(),
            len,
        };
        target.verify_name()?;
        if existing.is_some() {
            // Truncating to zero first also clears old bytes on a same-size reformat.
            target.file.set_len(0)?;
        }
        target.file.set_len(len)?;
        Ok(target)
    }

    fn verify_name(&self) -> Result<()> {
        let named = fs::symlink_metadata(&self.path)?;
        if !named.is_file()
            || !same_file(&named, &self.file.metadata()?)
            || !same_file(
                &fs::metadata(parent(&self.path))?,
                &self.directory.metadata()?,
            )
        {
            return Err(changed());
        }
        Ok(())
    }

    pub(crate) fn observe(&self) -> Result<ImageObservation<'_>> {
        self.verify_name()?;
        let metadata = self.file.metadata()?;
        if metadata.len() != self.len {
            return Err(FfsError::Corruption {
                block: 0,
                detail: "NTFS output length changed during image creation".into(),
            });
        }
        Ok(ImageObservation {
            output: self,
            metadata,
        })
    }

    pub(crate) fn sync_directory(&self) -> Result<()> {
        self.verify_name()?;
        self.directory.sync_all()?;
        Ok(())
    }
}

impl ByteDevice for ImageOutput {
    fn len_bytes(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, data: &mut [u8]) -> Result<()> {
        checkpoint(cx)?;
        self.file.read_exact_at(data, offset.0)?;
        checkpoint(cx)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, data: &[u8]) -> Result<()> {
        checkpoint(cx)?;
        self.file.write_all_at(data, offset.0)?;
        checkpoint(cx)
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        checkpoint(cx)?;
        self.file.sync_all()?;
        checkpoint(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrite_refuses_replaced_target_before_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target.img");
        let saved = dir.path().join("original.img");
        fs::write(&path, b"original image").unwrap();
        let expected = fs::symlink_metadata(&path).unwrap();
        fs::rename(&path, &saved).unwrap();
        fs::write(&path, b"replacement image").unwrap();

        assert!(matches!(
            ImageOutput::open(&path, 4096, Some(&expected)),
            Err(FfsError::Corruption { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), b"replacement image");
        assert_eq!(fs::read(&saved).unwrap(), b"original image");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directory_barrier_error_reaches_caller_after_file_sync() {
        let dir = tempfile::tempdir().unwrap();
        let mut output = ImageOutput::open(&dir.path().join("output.img"), 4096, None).unwrap();
        output.file.sync_all().unwrap();
        // An O_PATH descriptor has the right identity but rejects fsync with EBADF.
        output.directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(dir.path())
            .unwrap();
        assert!(matches!(
            output.sync_directory(),
            Err(FfsError::Io(error)) if error.raw_os_error() == Some(libc::EBADF)
        ));
    }
}
