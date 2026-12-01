//! Explicit, bounded host-file input for native ZFS wrapping keys.
//! Shared by the six-format CLI and the `ffs-zfs` companion. Dataset
//! `keylocation` properties never authorize opening a host path or URL.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};
use ffs_block::FileByteDevice;
use ffs_ondisk::zfs::crypto::{ZFS_WRAPPING_KEY_LEN, scrub_bytes};
use ffs_zfs::ZfsKeyMaterial;

// OpenZFS zfsprops(7): raw keys are 32 bytes, hex keys 64 characters,
// and passphrases 8..=512 bytes. Allow one CRLF after a passphrase and
// bounded surrounding whitespace for hex input.
const MAX_PASSPHRASE_BYTES: usize = 512;
const MAX_TEXT_FILE_BYTES: usize = MAX_PASSPHRASE_BYTES + 2;

struct SecretBytes(Vec<u8>);

impl Drop for SecretBytes {
    fn drop(&mut self) {
        scrub_bytes(&mut self.0);
    }
}

fn read_secret(path: &Path, max_bytes: usize) -> Result<SecretBytes> {
    // Open nonblocking, then validate the retained descriptor as a regular
    // file. A FIFO/device supplied as a key must not hang or stream forever.
    let device = FileByteDevice::open_regular_read_only(path)
        .with_context(|| format!("opening regular ZFS key file {}", path.display()))?;
    let mut bytes = SecretBytes(Vec::with_capacity(max_bytes + 1));
    let limit = u64::try_from(max_bytes + 1).expect("key input limit fits u64");
    device
        .file()
        .as_ref()
        .take(limit)
        .read_to_end(&mut bytes.0)
        .with_context(|| format!("reading ZFS key file {}", path.display()))?;
    if bytes.0.len() > max_bytes {
        bail!(
            "ZFS key file {} exceeds the {max_bytes}-byte input limit",
            path.display()
        );
    }
    Ok(bytes)
}

pub fn load_key_material_from_files(
    raw_file: Option<&Path>,
    hex_file: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<Option<ZfsKeyMaterial>> {
    match (raw_file, hex_file, passphrase_file) {
        (None, None, None) => Ok(None),
        (Some(path), None, None) => {
            let bytes = read_secret(path, ZFS_WRAPPING_KEY_LEN)?;
            if bytes.0.len() != ZFS_WRAPPING_KEY_LEN {
                bail!(
                    "raw ZFS key file {} must be exactly {ZFS_WRAPPING_KEY_LEN} bytes",
                    path.display()
                );
            }
            let mut key = [0_u8; ZFS_WRAPPING_KEY_LEN];
            key.copy_from_slice(&bytes.0);
            Ok(Some(ZfsKeyMaterial::Raw(key)))
        }
        (None, Some(path), None) => {
            let bytes = read_secret(path, MAX_TEXT_FILE_BYTES)?;
            let text = std::str::from_utf8(&bytes.0)
                .ok()
                .map(str::trim)
                .filter(|s| {
                    s.len() == ZFS_WRAPPING_KEY_LEN * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .with_context(|| {
                    format!(
                        "hex ZFS key file {} must contain exactly 64 ASCII hexadecimal characters",
                        path.display()
                    )
                })?;
            Ok(Some(ZfsKeyMaterial::Hex(text.to_owned())))
        }
        (None, None, Some(path)) => {
            let mut bytes = read_secret(path, MAX_TEXT_FILE_BYTES)?;
            if bytes.0.last() == Some(&b'\n') {
                bytes.0.pop();
                if bytes.0.last() == Some(&b'\r') {
                    bytes.0.pop();
                }
            }
            if !(8..=MAX_PASSPHRASE_BYTES).contains(&bytes.0.len()) {
                bail!(
                    "ZFS passphrase file {} must contain 8 to 512 bytes after removing one trailing newline",
                    path.display()
                );
            }
            Ok(Some(ZfsKeyMaterial::Passphrase(std::mem::take(
                &mut bytes.0,
            ))))
        }
        _ => bail!("specify at most one ZFS key source file"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_preserve_raw_hex_and_passphrase_formats_without_debug_disclosure() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        std::fs::write(&path, [0xD7; 32]).unwrap();
        let material = load_key_material_from_files(Some(&path), None, None).unwrap();
        assert!(
            matches!(material.as_ref(), Some(ZfsKeyMaterial::Raw(bytes)) if *bytes == [0xD7; 32])
        );
        assert!(format!("{material:?}").contains("<redacted>"));

        let hex = "5A".repeat(32);
        std::fs::write(&path, format!("  {hex}\r\n")).unwrap();
        let material = load_key_material_from_files(None, Some(&path), None).unwrap();
        assert!(matches!(material.as_ref(), Some(ZfsKeyMaterial::Hex(value)) if value == &hex));
        assert!(!format!("{material:?}").contains(&hex));

        let passphrase = b"explicit secret phrase";
        std::fs::write(&path, [passphrase.as_slice(), b"\r\n"].concat()).unwrap();
        let material = load_key_material_from_files(None, None, Some(&path)).unwrap();
        assert!(
            matches!(material.as_ref(), Some(ZfsKeyMaterial::Passphrase(value)) if value == passphrase)
        );
        assert!(!format!("{material:?}").contains("explicit secret phrase"));
        std::fs::write(&path, [vec![b'x'; 512], b"\r\n".to_vec()].concat()).unwrap();
        let material = load_key_material_from_files(None, None, Some(&path)).unwrap();
        assert!(
            matches!(material.as_ref(), Some(ZfsKeyMaterial::Passphrase(value)) if value.len() == 512)
        );
    }

    #[test]
    fn key_file_errors_are_bounded_redacted_and_validate_conflicts_before_io() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing");
        let error = load_key_material_from_files(Some(&missing), Some(&missing), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("at most one"));
        assert!(
            load_key_material_from_files(None, None, None)
                .unwrap()
                .is_none()
        );
        assert!(load_key_material_from_files(Some(directory.path()), None, None).is_err());

        let path = directory.path().join("key");
        for bytes in [vec![0xD7; 31], vec![0xD7; 33]] {
            std::fs::write(&path, bytes).unwrap();
            assert!(load_key_material_from_files(Some(&path), None, None).is_err());
        }
        for bytes in [
            b"private-invalid-hex".repeat(4),
            vec![b'g'; 64],
            vec![0xFF; 64],
        ] {
            std::fs::write(&path, bytes).unwrap();
            let error = load_key_material_from_files(None, Some(&path), None)
                .unwrap_err()
                .to_string();
            assert!(!error.contains("private-invalid-hex"));
            assert!(error.contains("64 ASCII hexadecimal"));
        }
        for length in [7, 513, 1024 * 1024] {
            std::fs::write(&path, vec![b'p'; length]).unwrap();
            assert!(load_key_material_from_files(None, None, Some(&path)).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_file_loader_refuses_special_files_without_reading_them() {
        // `/dev/zero` is infinite; descriptor admission must reject it before
        // any bytes are read. No unbounded read or secret allocation is allowed.
        assert!(load_key_material_from_files(Some(Path::new("/dev/zero")), None, None).is_err());
    }
}
