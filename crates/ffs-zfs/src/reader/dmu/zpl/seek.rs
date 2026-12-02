//! Logical sparse seeks over committed DMU trees and recovered file contents.
//!
//! Committed allocation comes from native hole pointers, never from compressed
//! sizes or zero-filled payloads. Files with volatile ZIL data edits report all
//! bytes before recovered EOF as data: their committed pointers no longer
//! describe the visible contents. Untouched files keep exact native hole seeks.

use super::{Cx, Kind, Result, Zpl, checkpoint, unsupported};
use ffs_core::SeekWhence;
use ffs_error::FfsError;

impl Zpl {
    /// Find logical data/hole boundaries in this immutable head/snapshot.
    /// Budget exhaustion, bad metadata and cancellation remain errors, never
    /// "no more data". Zero-filled allocated and embedded blocks count as data.
    /// Files with recovered data edits conservatively report data up to EOF;
    /// native block allocation is used only while it describes the visible file.
    pub fn seek(&mut self, cx: &Cx, number: u64, offset: u64, whence: SeekWhence) -> Result<u64> {
        checkpoint(cx)?;
        let want_data = match whence {
            SeekWhence::Data => true,
            SeekWhence::Hole => false,
            _ => {
                return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                    libc::EINVAL,
                )));
            }
        };
        let (object, metadata) = self.file(cx, number)?;
        if metadata.kind != Kind::Regular {
            return Err(unsupported("ZPL seek requires a regular file"));
        }
        if self
            .zil_overlay
            .as_ref()
            .is_some_and(|overlay| overlay.file_edits.contains_key(&number))
        {
            // A recovered write may fill a committed hole. Newly created
            // objects have only a placeholder dnode, not a native data tree.
            // Consulting either tree could make sparse copies omit log data.
            // lseek(2) permits conservative all-data reporting; preserve the
            // recovered EOF without claiming a physical allocation map.
            checkpoint(cx)?;
            if offset >= metadata.size {
                return Err(FfsError::Io(std::io::Error::from_raw_os_error(libc::ENXIO)));
            }
            return Ok(if want_data { offset } else { metadata.size });
        }
        self.objects
            .seek_data_hole(cx, &object, metadata.size, offset, want_data)
    }
}
