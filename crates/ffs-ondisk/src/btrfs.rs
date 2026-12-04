#![forbid(unsafe_code)]

use ffs_types as crc32c;
use ffs_types::{
    BTRFS_MAGIC, BTRFS_SUPER_INFO_OFFSET, BTRFS_SUPER_INFO_SIZE, ParseError, read_fixed,
    read_le_u16, read_le_u32, read_le_u64, trim_nul_padded,
};
use serde::{Deserialize, Serialize};
use smallvec::{SmallVec, smallvec};
use std::cmp::Ordering;

const BTRFS_HEADER_SIZE: usize = 101;
const BTRFS_ITEM_SIZE: usize = 25;
/// Size of a btrfs_key_ptr on disk (key:17 + blockptr:u64 + generation:u64).
const BTRFS_KEY_PTR_SIZE: usize = 33;
/// Maximum tree depth in btrfs (kernel enforces 8 levels, 0-7).
const BTRFS_MAX_LEVEL: u8 = 7;
const BTRFS_MAX_SUPERBLOCK_SIZE_FIELD: u32 = 256 * 1024;
const BTRFS_SUPER_LABEL_OFFSET: usize = 0x12B;
const BTRFS_SUPER_LABEL_LEN: usize = 256;
const BTRFS_SYS_CHUNK_ARRAY_MAX_U32: u32 = 2048;
const BTRFS_SYS_CHUNK_ARRAY_OFFSET: usize = 0x32B;
const BTRFS_SYS_CHUNK_ARRAY_MAX: usize = BTRFS_SYS_CHUNK_ARRAY_MAX_U32 as usize;
/// Size of a btrfs_disk_key on disk (objectid:u64 + type:u8 + offset:u64).
const BTRFS_DISK_KEY_SIZE: usize = 17;
/// Minimum chunk size: header fields before the stripe array (48 bytes).
const BTRFS_CHUNK_FIXED_SIZE: usize = 48;
/// Size of one btrfs_stripe on disk (devid:u64 + offset:u64 + dev_uuid:16).
const BTRFS_STRIPE_SIZE: usize = 32;
/// Smallest encoded sys-chunk entry: one key, one chunk header, one stripe.
const BTRFS_SYS_CHUNK_MIN_ENTRY_SIZE: usize =
    BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE + BTRFS_STRIPE_SIZE;
/// Objectid every CHUNK_ITEM is keyed under.
///
/// Also the `chunk_objectid` every DEV_EXTENT points back at. Public because
/// chunk ALLOCATION lives a crate up (bd-a136s) and must key its new items
/// identically to the ones parsed here.
pub const BTRFS_FIRST_CHUNK_TREE_OBJECTID: u64 = 256;
/// Item type for chunk tree entries in sys_chunk_array.
const BTRFS_CHUNK_ITEM_KEY: u8 = 228;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsSuperblock {
    pub csum: [u8; 32],
    pub fsid: [u8; 16],
    pub bytenr: u64,
    pub flags: u64,
    pub magic: u64,
    pub generation: u64,
    pub root: u64,
    pub chunk_root: u64,
    pub chunk_root_generation: u64,
    pub log_root: u64,
    pub total_bytes: u64,
    pub bytes_used: u64,
    pub root_dir_objectid: u64,
    pub num_devices: u64,
    pub sectorsize: u32,
    pub nodesize: u32,
    pub stripesize: u32,
    pub compat_flags: u64,
    pub compat_ro_flags: u64,
    pub incompat_flags: u64,
    pub csum_type: u16,
    pub root_level: u8,
    pub chunk_root_level: u8,
    pub log_root_level: u8,
    pub label: String,
    pub sys_chunk_array_size: u32,
    pub sys_chunk_array: Vec<u8>,
}

impl BtrfsSuperblock {
    /// Whether this device is an immutable seed (Linux superblock flag bit 32).
    #[must_use]
    pub const fn is_seeding(&self) -> bool {
        self.flags & (1_u64 << 32) != 0
    }

    /// Typed view of `incompat_flags`.
    #[must_use]
    pub const fn incompat_features(&self) -> BtrfsIncompatFeatures {
        BtrfsIncompatFeatures(self.incompat_flags)
    }

    /// Typed view of `compat_ro_flags`.
    #[must_use]
    pub const fn compat_ro_features(&self) -> BtrfsCompatRoFeatures {
        BtrfsCompatRoFeatures(self.compat_ro_flags)
    }

    /// Mount-time feature gate: may FrankenFS read this filesystem at all?
    ///
    /// btrfs defines an incompat bit as one a reader **must not** mount without
    /// implementing, because it changes how existing structures are encoded. So
    /// the failure this prevents is not "cannot open" — it is opening
    /// successfully and returning wrong bytes. Nothing checked these flags
    /// before this bead, which meant a filesystem using a feature invented after
    /// this reader was written would mount and be silently misread.
    ///
    /// Read-only-compat flags are deliberately NOT checked here; see
    /// [`Self::validate_features_writable_v1`].
    ///
    /// # Errors
    /// [`ParseError::InvalidField`] naming `incompat_flags` when any set bit is
    /// outside [`BtrfsIncompatFeatures::IMPLEMENTED`].
    pub fn validate_features_v1(&self) -> Result<(), ParseError> {
        if self.incompat_features().unsupported_bits() != 0 {
            return Err(ParseError::InvalidField {
                field: "incompat_flags",
                reason: "btrfs incompatible features this build does not implement",
            });
        }
        Ok(())
    }

    /// Additional gate for a READ-WRITE mount.
    ///
    /// A read-only-compat feature may be safely ignored by a reader but not by a
    /// writer: writing without maintaining it produces an image the kernel
    /// rejects. Splitting the two gates is what lets a `-O block-group-tree`
    /// filesystem still be mounted read-only, which is the entire purpose of the
    /// compat_ro class.
    ///
    /// # Errors
    /// [`ParseError::InvalidField`] naming `compat_ro_flags` when any set bit is
    /// outside [`BtrfsCompatRoFeatures::IMPLEMENTED`].
    pub fn validate_features_writable_v1(&self) -> Result<(), ParseError> {
        if self.compat_ro_features().unsupported_bits() != 0 {
            return Err(ParseError::InvalidField {
                field: "compat_ro_flags",
                reason: "btrfs read-only-compatible features this build cannot maintain \
                         across a write; mount read-only instead",
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    pub fn parse_superblock_region(region: &[u8]) -> Result<Self, ParseError> {
        if region.len() < BTRFS_SUPER_INFO_SIZE {
            return Err(ParseError::InsufficientData {
                needed: BTRFS_SUPER_INFO_SIZE,
                offset: 0,
                actual: region.len(),
            });
        }

        let magic = read_le_u64(region, 0x40)?;
        if magic != BTRFS_MAGIC {
            return Err(ParseError::InvalidMagic {
                expected: BTRFS_MAGIC,
                actual: magic,
            });
        }

        let sectorsize = read_le_u32(region, 0x90)?;
        let nodesize = read_le_u32(region, 0x94)?;
        let stripesize = read_le_u32(region, 0x9C)?;
        let total_bytes = read_le_u64(region, 0x70)?;
        let bytes_used = read_le_u64(region, 0x78)?;
        let num_devices = read_le_u64(region, 0x88)?;

        // Validate sectorsize: must be non-zero and power-of-two, 4K typical
        if sectorsize == 0 || !sectorsize.is_power_of_two() {
            return Err(ParseError::InvalidField {
                field: "sectorsize",
                reason: "must be non-zero power of two",
            });
        }
        // Validate nodesize: must be non-zero and power-of-two, typically 4K-64K
        if nodesize == 0 || !nodesize.is_power_of_two() {
            return Err(ParseError::InvalidField {
                field: "nodesize",
                reason: "must be non-zero power of two",
            });
        }
        // Validate stripesize: must be non-zero and power-of-two when set
        if stripesize != 0 && !stripesize.is_power_of_two() {
            return Err(ParseError::InvalidField {
                field: "stripesize",
                reason: "must be zero or power of two",
            });
        }
        // Sane upper bounds (256K for sector/stripe, 256K for node)
        if sectorsize > BTRFS_MAX_SUPERBLOCK_SIZE_FIELD {
            return Err(ParseError::InvalidField {
                field: "sectorsize",
                reason: "exceeds 256K upper bound",
            });
        }
        if nodesize > BTRFS_MAX_SUPERBLOCK_SIZE_FIELD {
            return Err(ParseError::InvalidField {
                field: "nodesize",
                reason: "exceeds 256K upper bound",
            });
        }
        if stripesize > BTRFS_MAX_SUPERBLOCK_SIZE_FIELD {
            return Err(ParseError::InvalidField {
                field: "stripesize",
                reason: "exceeds 256K upper bound",
            });
        }
        if total_bytes == 0 {
            return Err(ParseError::InvalidField {
                field: "total_bytes",
                reason: "must be non-zero",
            });
        }
        if bytes_used > total_bytes {
            return Err(ParseError::InvalidField {
                field: "bytes_used",
                reason: "exceeds total_bytes",
            });
        }
        if num_devices == 0 {
            return Err(ParseError::InvalidField {
                field: "num_devices",
                reason: "must be non-zero",
            });
        }

        let root_level = region[0xC6];
        let chunk_root_level = region[0xC7];
        let log_root_level = region[0xC8];
        validate_superblock_tree_level("root_level", root_level)?;
        validate_superblock_tree_level("chunk_root_level", chunk_root_level)?;
        validate_superblock_tree_level("log_root_level", log_root_level)?;
        let csum_type = read_le_u16(region, 0xC4)?;
        validate_supported_csum_type(csum_type)?;

        // Parse sys_chunk_array_size and validate
        let sys_chunk_array_size = read_le_u32(region, 0xA0)?;
        let sys_array_len =
            usize::try_from(sys_chunk_array_size).map_err(|_| ParseError::IntegerConversion {
                field: "sys_chunk_array_size",
            })?;
        if sys_array_len > BTRFS_SYS_CHUNK_ARRAY_MAX {
            return Err(ParseError::InvalidField {
                field: "sys_chunk_array_size",
                reason: "exceeds 2048 byte limit",
            });
        }

        // Extract sys_chunk_array bytes
        let array_end = BTRFS_SYS_CHUNK_ARRAY_OFFSET
            .checked_add(sys_array_len)
            .ok_or(ParseError::InvalidField {
                field: "sys_chunk_array",
                reason: "offset overflow",
            })?;
        if array_end > region.len() {
            return Err(ParseError::InsufficientData {
                needed: array_end,
                offset: BTRFS_SYS_CHUNK_ARRAY_OFFSET,
                actual: region.len(),
            });
        }
        let sys_chunk_array = region[BTRFS_SYS_CHUNK_ARRAY_OFFSET..array_end].to_vec();

        Ok(Self {
            csum: read_fixed::<32>(region, 0x00)?,
            fsid: read_fixed::<16>(region, 0x20)?,
            bytenr: read_le_u64(region, 0x30)?,
            flags: read_le_u64(region, 0x38)?,
            magic,
            generation: read_le_u64(region, 0x48)?,
            root: read_le_u64(region, 0x50)?,
            chunk_root: read_le_u64(region, 0x58)?,
            chunk_root_generation: read_le_u64(region, 0xA4)?,
            log_root: read_le_u64(region, 0x60)?,
            total_bytes,
            bytes_used,
            root_dir_objectid: read_le_u64(region, 0x80)?,
            num_devices,
            sectorsize,
            nodesize,
            stripesize,
            compat_flags: read_le_u64(region, 0xAC)?,
            compat_ro_flags: read_le_u64(region, 0xB4)?,
            incompat_flags: read_le_u64(region, 0xBC)?,
            csum_type,
            root_level,
            chunk_root_level,
            log_root_level,
            label: trim_nul_padded(&read_fixed::<BTRFS_SUPER_LABEL_LEN>(
                region,
                BTRFS_SUPER_LABEL_OFFSET,
            )?),
            sys_chunk_array_size,
            sys_chunk_array,
        })
    }

    pub fn parse_from_image(image: &[u8]) -> Result<Self, ParseError> {
        let end = BTRFS_SUPER_INFO_OFFSET
            .checked_add(BTRFS_SUPER_INFO_SIZE)
            .ok_or(ParseError::InvalidField {
                field: "superblock_offset",
                reason: "overflow",
            })?;

        if image.len() < end {
            return Err(ParseError::InsufficientData {
                needed: BTRFS_SUPER_INFO_SIZE,
                offset: BTRFS_SUPER_INFO_OFFSET,
                actual: image.len().saturating_sub(BTRFS_SUPER_INFO_OFFSET),
            });
        }

        Self::parse_superblock_region(&image[BTRFS_SUPER_INFO_OFFSET..end])
    }

    /// Serialize this superblock to on-disk format (4096 bytes).
    ///
    /// Writes all fields to their kernel-defined offsets and computes
    /// the CRC32C checksum over bytes [0x20..4096).
    ///
    /// # Errors
    /// Refuses a `sys_chunk_array` longer than
    /// `BTRFS_SYS_CHUNK_ARRAY_MAX` (2048) rather than truncating it (bd-q4qr8).
    ///
    /// ⚠️ THIS USED TO CLAMP WITH `.min(BTRFS_SYS_CHUNK_ARRAY_MAX)` AND THAT WAS
    /// A CORRUPTION BUG. sys_chunk_array entries are a 17-byte key plus a
    /// 48-byte chunk plus 32 bytes per stripe — 97 for the single-stripe case —
    /// and nothing aligns 97 to 2048, so the clamp cut the array MID-ENTRY: 21
    /// entries occupy 2037 bytes and a 22nd was cut 11 bytes in, leaving a
    /// truncated disk key. That is not "one chunk missing". The kernel
    /// bootstraps the chunk tree from this array ALONE, before any tree is
    /// readable, so a trailing partial entry is a parse failure in the first
    /// thing it reads — "not a btrfs filesystem" on a filesystem that was fine a
    /// moment earlier. Our own `parse_sys_chunk_array` fails the same way, so we
    /// would not mount our own image either.
    ///
    /// Failing closed is the only safe behaviour: a superblock that cannot be
    /// represented must not be written. `append_sys_chunk_entry` refuses a full
    /// array for the same reason, which is what keeps this error unreachable in
    /// practice.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ParseError> {
        let mut buf = vec![0u8; BTRFS_SUPER_INFO_SIZE];

        // fsid at 0x20
        buf[0x20..0x30].copy_from_slice(&self.fsid);
        // bytenr at 0x30
        buf[0x30..0x38].copy_from_slice(&self.bytenr.to_le_bytes());
        // flags at 0x38
        buf[0x38..0x40].copy_from_slice(&self.flags.to_le_bytes());
        // magic at 0x40
        buf[0x40..0x48].copy_from_slice(&self.magic.to_le_bytes());
        // generation at 0x48
        buf[0x48..0x50].copy_from_slice(&self.generation.to_le_bytes());
        // root at 0x50
        buf[0x50..0x58].copy_from_slice(&self.root.to_le_bytes());
        // chunk_root at 0x58
        buf[0x58..0x60].copy_from_slice(&self.chunk_root.to_le_bytes());
        // log_root at 0x60
        buf[0x60..0x68].copy_from_slice(&self.log_root.to_le_bytes());
        // total_bytes at 0x70
        buf[0x70..0x78].copy_from_slice(&self.total_bytes.to_le_bytes());
        // bytes_used at 0x78
        buf[0x78..0x80].copy_from_slice(&self.bytes_used.to_le_bytes());
        // root_dir_objectid at 0x80
        buf[0x80..0x88].copy_from_slice(&self.root_dir_objectid.to_le_bytes());
        // num_devices at 0x88
        buf[0x88..0x90].copy_from_slice(&self.num_devices.to_le_bytes());
        // sectorsize at 0x90
        buf[0x90..0x94].copy_from_slice(&self.sectorsize.to_le_bytes());
        // nodesize at 0x94
        buf[0x94..0x98].copy_from_slice(&self.nodesize.to_le_bytes());
        // leaf_size at 0x98 (deprecated, same as nodesize)
        buf[0x98..0x9C].copy_from_slice(&self.nodesize.to_le_bytes());
        // stripesize at 0x9C
        buf[0x9C..0xA0].copy_from_slice(&self.stripesize.to_le_bytes());
        let array_len = self.sys_chunk_array.len();
        if array_len > BTRFS_SYS_CHUNK_ARRAY_MAX {
            return Err(ParseError::InvalidField {
                field: "sys_chunk_array",
                reason: "exceeds 2048 byte limit; refusing rather than truncating mid-entry",
            });
        }
        let array_size = u32::try_from(array_len).map_err(|_| ParseError::IntegerConversion {
            field: "sys_chunk_array_size",
        })?;

        // sys_chunk_array_size at 0xA0
        buf[0xA0..0xA4].copy_from_slice(&array_size.to_le_bytes());
        // chunk_root_generation at 0xA4
        buf[0xA4..0xAC].copy_from_slice(&self.chunk_root_generation.to_le_bytes());
        // compat_flags at 0xAC
        buf[0xAC..0xB4].copy_from_slice(&self.compat_flags.to_le_bytes());
        // compat_ro_flags at 0xB4
        buf[0xB4..0xBC].copy_from_slice(&self.compat_ro_flags.to_le_bytes());
        // incompat_flags at 0xBC
        buf[0xBC..0xC4].copy_from_slice(&self.incompat_flags.to_le_bytes());
        // csum_type at 0xC4
        buf[0xC4..0xC6].copy_from_slice(&self.csum_type.to_le_bytes());
        // root_level at 0xC6
        buf[0xC6] = self.root_level;
        // chunk_root_level at 0xC7
        buf[0xC7] = self.chunk_root_level;
        // log_root_level at 0xC8
        buf[0xC8] = self.log_root_level;
        // label at 0x12B (256 bytes, null-padded)
        let label_bytes = self.label.as_bytes();
        let label_len = label_bytes.len().min(BTRFS_SUPER_LABEL_LEN - 1);
        buf[BTRFS_SUPER_LABEL_OFFSET..BTRFS_SUPER_LABEL_OFFSET + label_len]
            .copy_from_slice(&label_bytes[..label_len]);
        // sys_chunk_array at 0x32B
        buf[BTRFS_SYS_CHUNK_ARRAY_OFFSET..BTRFS_SYS_CHUNK_ARRAY_OFFSET + array_len]
            .copy_from_slice(&self.sys_chunk_array[..array_len]);

        // Compute the superblock's declared checksum over [0x20..4096) and store at [0x00..0x20).
        validate_supported_csum_type(self.csum_type)?;
        let csum_size = btrfs_csum_size(self.csum_type).expect("validated checksum type");
        let csum = btrfs_csum(self.csum_type, &buf[0x20..]).expect("validated checksum type");
        buf[..0x20].fill(0);
        buf[..csum_size].copy_from_slice(&csum[..csum_size]);

        Ok(buf)
    }

    /// Update an existing superblock blob in-place for a new commit.
    ///
    /// Patches root, root_level, generation, and recomputes checksum.
    pub fn patch_commit(data: &mut [u8], root: u64, root_level: u8, generation: u64) {
        // root at 0x50
        data[0x50..0x58].copy_from_slice(&root.to_le_bytes());
        // root_level at 0xC6
        data[0xC6] = root_level;
        // generation at 0x48
        data[0x48..0x50].copy_from_slice(&generation.to_le_bytes());
        // chunk_root_generation at 0xA4
        data[0xA4..0xAC].copy_from_slice(&generation.to_le_bytes());
        // Recompute checksum using the superblock's own csum_type (0xC4).
        let csum_type = u16::from_le_bytes([data[0xC4], data[0xC5]]);
        data[..0x20].fill(0);
        if let (Some(csum_size), Some(csum)) = (
            btrfs_csum_size(csum_type),
            btrfs_csum(csum_type, &data[0x20..]),
        ) {
            data[..csum_size].copy_from_slice(&csum[..csum_size]);
        } else {
            let csum = ffs_types::crc32c(&data[0x20..]);
            data[0..4].copy_from_slice(&csum.to_le_bytes());
        }
    }

    /// Patch an existing superblock blob to publish a TREE LOG (bd-jhuob).
    ///
    /// ⚠️ IN PLACE, ON THE BYTES READ FROM DISK — never rebuilt with
    /// [`Self::to_bytes`], and this is measured rather than stylistic. `to_bytes`
    /// writes the fields this struct models and ZEROES everything else, including
    /// the `dev_item` embedded at 0x65. A superblock published that way is
    /// rejected by the kernel outright:
    ///
    /// ```text
    /// BTRFS error: dev_item UUID does not match metadata fsid:
    ///              7edb9d6b-... != 00000000-0000-0000-0000-000000000000
    /// BTRFS error: superblock contains fatal errors
    /// BTRFS error: open_ctree failed: -22
    /// ```
    ///
    /// which is exactly what an image carrying a tree log this crate wrote
    /// produced when handed to a kernel mount. The full-commit path has always
    /// patched in place for this reason; the tree-log path did not, and the
    /// difference was invisible until something other than us read the result.
    ///
    /// ⚠️ IT PATCHES EXACTLY TWO FIELDS, and the ones it does NOT touch are the
    /// point. A log commit publishes a log; it does not complete a transaction.
    ///
    /// `generation` (0x48) describes the ROOT TREE at `root` (0x50), and a log
    /// commit rewrites neither. Advancing it says the root tree was rewritten when
    /// it was not, and the kernel checks:
    ///
    /// ```text
    /// BTRFS error: parent transid verify failed on logical 32440320
    ///              mirror 1 wanted 14 found 10
    /// BTRFS warning: couldn't read tree root
    /// BTRFS error: open_ctree failed: -5
    /// ```
    ///
    /// Also measured, on the image produced once the `dev_item` fault above was
    /// fixed: 14 was the superblock's generation after four fsyncs each bumped it,
    /// 10 was the generation of the root tree it still pointed at.
    ///
    /// `bytes_used` (0x78) is left alone for the same reason. The log's blocks are
    /// not in the on-disk extent tree yet — they are recorded there by the next
    /// full commit, which recomputes this field from the extent items (bd-4cxkd).
    /// Counting them early makes the superblock disagree with the extent tree it
    /// points at, for as long as the log exists.
    ///
    /// The log tree's own nodes carry `generation + 1`: they belong to the running
    /// transaction, which is precisely the one this field says has not committed.
    ///
    /// Patches `log_root` (0x60) and `log_root_level` (0xC8), then recomputes the
    /// filesystem's checksum over [0x20..4096]. Rejects short regions and
    /// unsupported checksum types before changing any bytes.
    pub fn patch_tree_log_commit(
        data: &mut [u8],
        log_root: u64,
        log_root_level: u8,
    ) -> Result<(), ParseError> {
        let actual = data.len();
        let data = data
            .get_mut(..BTRFS_SUPER_INFO_SIZE)
            .ok_or(ParseError::InsufficientData {
                needed: BTRFS_SUPER_INFO_SIZE,
                offset: 0,
                actual,
            })?;
        let csum_type = read_le_u16(data, 0xC4)?;
        validate_supported_csum_type(csum_type)?;
        let csum_size = btrfs_csum_size(csum_type).expect("validated checksum type");
        data[0x60..0x68].copy_from_slice(&log_root.to_le_bytes());
        data[0xC8] = log_root_level;
        let csum = btrfs_csum(csum_type, &data[0x20..]).expect("validated checksum type");
        data[..csum_size].copy_from_slice(&csum[..csum_size]);
        Ok(())
    }
}

fn validate_superblock_tree_level(field: &'static str, level: u8) -> Result<(), ParseError> {
    if level > BTRFS_MAX_LEVEL {
        return Err(ParseError::InvalidField {
            field,
            reason: "exceeds btrfs max tree level",
        });
    }
    Ok(())
}

fn validate_supported_csum_type(csum_type: u16) -> Result<(), ParseError> {
    if btrfs_csum_size(csum_type).is_some() {
        return Ok(());
    }
    Err(ParseError::InvalidField {
        field: "csum_type",
        reason: "unknown btrfs checksum type: CRC32C (0), XXHASH64 (1), SHA256 (2) and \
                 BLAKE2b (3) are the algorithms btrfs defines",
    })
}

/// Width of the on-disk `csum` field at the front of a btrfs superblock and of
/// every tree block (kernel `BTRFS_CSUM_SIZE`). The digest occupies a prefix of
/// it and the remaining bytes are zero.
pub const BTRFS_CSUM_FIELD_SIZE: usize = 32;

/// On-disk digest width for `csum_type`, or `None` for a value that is not a
/// btrfs checksum algorithm.
///
/// btrfs has carried four checksum algorithms since kernel 5.5. The width is not
/// merely how many bytes to compare: in the csum tree it is the STRIDE of the
/// packed per-sector array, so a reader that assumes 4 bytes on an xxhash64
/// filesystem indexes into the middle of a neighbouring sector's checksum.
/// SHA256 and BLAKE2b-256 fill the whole 32-byte field.
///
/// An unknown value returns `None` and is refused rather than guessed, because
/// computing the wrong digest and reporting the resulting mismatch as
/// corruption is worse than declining to read the filesystem.
#[must_use]
pub const fn btrfs_csum_size(csum_type: u16) -> Option<usize> {
    match csum_type {
        ffs_types::BTRFS_CSUM_TYPE_CRC32C => Some(4),
        ffs_types::BTRFS_CSUM_TYPE_XXHASH64 => Some(8),
        ffs_types::BTRFS_CSUM_TYPE_SHA256 | ffs_types::BTRFS_CSUM_TYPE_BLAKE2B => Some(32),
        _ => None,
    }
}

/// The btrfs checksum of `bytes` under `csum_type`, little-endian, in the low
/// [`btrfs_csum_size`] bytes; the rest of the field is zero, exactly as btrfs
/// stores it.
///
/// This is THE digest primitive for the format — superblocks, tree blocks and
/// data sectors all use it, differing only in which bytes they cover. Having one
/// implementation is what keeps the metadata and data paths from drifting onto
/// different algorithms for the same filesystem.
#[must_use]
pub fn btrfs_csum(csum_type: u16, bytes: &[u8]) -> Option<[u8; BTRFS_CSUM_FIELD_SIZE]> {
    let mut out = [0_u8; BTRFS_CSUM_FIELD_SIZE];
    match csum_type {
        ffs_types::BTRFS_CSUM_TYPE_CRC32C => {
            out[..4].copy_from_slice(&crc32c::crc32c(bytes).to_le_bytes());
        }
        ffs_types::BTRFS_CSUM_TYPE_XXHASH64 => {
            // btrfs seeds xxh64 with 0.
            out[..8].copy_from_slice(&xxhash_rust::xxh64::xxh64(bytes, 0).to_le_bytes());
        }
        ffs_types::BTRFS_CSUM_TYPE_SHA256 => {
            use sha2::Digest as _;
            out.copy_from_slice(&sha2::Sha256::digest(bytes));
        }
        ffs_types::BTRFS_CSUM_TYPE_BLAKE2B => {
            // The kernel's "blake2b-256": unkeyed BLAKE2b with a 32-byte
            // digest length in its parameter block (not a truncated -512).
            use blake2::Digest as _;
            out.copy_from_slice(&blake2::Blake2b::<blake2::digest::consts::U32>::digest(
                bytes,
            ));
        }
        _ => return None,
    }
    Some(out)
}

/// Compare a stored btrfs checksum against the one `bytes` actually hashes to.
///
/// btrfs has supported four checksum algorithms since kernel 5.5 and `mkfs.btrfs`
/// will produce any of them; the type lives in the superblock at `0xC4` and applies
/// to the superblock and every tree block. A reader that assumes CRC32C does not
/// merely fail to mount an XXHASH64 filesystem — if it ignores the type it will
/// happily "verify" one algorithm's bytes with another's, which is why the checksum
/// field is compared here at its ALGORITHM-SPECIFIC WIDTH rather than always as a
/// `u32`:
///
/// * CRC32C stores a 4-byte little-endian value in `csum[0..4]`;
/// * XXHASH64 stores an 8-byte little-endian value in `csum[0..8]`.
///
/// Reading only the low 4 bytes of an XXH64 sum would compare a quarter of the
/// digest and accept a corrupt block roughly one time in 2^32 more often than it
/// should. The remaining bytes of the 32-byte field are zero in both cases.
fn btrfs_checksum_matches(
    stored_field: &[u8],
    bytes: &[u8],
    csum_type: u16,
) -> Result<bool, ParseError> {
    let csum_size = btrfs_csum_size(csum_type).ok_or(ParseError::InvalidField {
        field: "csum_type",
        reason: "unsupported btrfs checksum type",
    })?;
    if stored_field.len() < csum_size {
        return Err(ParseError::InsufficientData {
            needed: csum_size,
            offset: 0,
            actual: stored_field.len(),
        });
    }
    let computed = btrfs_csum(csum_type, bytes).ok_or(ParseError::InvalidField {
        field: "csum_type",
        reason: "unsupported btrfs checksum type",
    })?;
    Ok(computed[..csum_size] == stored_field[..csum_size])
}

// ── btrfs feature flags ─────────────────────────────────────────────────────

/// btrfs incompatible feature flags (`super.incompat_flags`, offset `0xBC`).
///
/// Bit values pinned to `BTRFS_FEATURE_INCOMPAT_*` in `/usr/include/linux/btrfs.h`
/// (kernel 6.17 uapi), read on this box; see
/// `btrfs_incompat_bits_match_kernel_header`.
///
/// The name states the contract: a reader that does not implement an incompat
/// feature **must not mount the filesystem at all**, because the feature changes
/// how existing structures are encoded rather than adding ignorable ones. Reading
/// such an image "successfully" means returning wrong data, not degraded data.
/// Note bit 15 is genuinely unassigned — `SIMPLE_QUOTA` is bit 16.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsIncompatFeatures(pub u64);

impl BtrfsIncompatFeatures {
    pub const MIXED_BACKREF: Self = Self(1 << 0);
    pub const DEFAULT_SUBVOL: Self = Self(1 << 1);
    pub const MIXED_GROUPS: Self = Self(1 << 2);
    pub const COMPRESS_LZO: Self = Self(1 << 3);
    pub const COMPRESS_ZSTD: Self = Self(1 << 4);
    pub const BIG_METADATA: Self = Self(1 << 5);
    pub const EXTENDED_IREF: Self = Self(1 << 6);
    pub const RAID56: Self = Self(1 << 7);
    pub const SKINNY_METADATA: Self = Self(1 << 8);
    pub const NO_HOLES: Self = Self(1 << 9);
    pub const METADATA_UUID: Self = Self(1 << 10);
    pub const RAID1C34: Self = Self(1 << 11);
    pub const ZONED: Self = Self(1 << 12);
    pub const EXTENT_TREE_V2: Self = Self(1 << 13);
    pub const RAID_STRIPE_TREE: Self = Self(1 << 14);
    pub const SIMPLE_QUOTA: Self = Self(1 << 16);

    const KNOWN: &[(u64, &'static str)] = &[
        (1 << 0, "MIXED_BACKREF"),
        (1 << 1, "DEFAULT_SUBVOL"),
        (1 << 2, "MIXED_GROUPS"),
        (1 << 3, "COMPRESS_LZO"),
        (1 << 4, "COMPRESS_ZSTD"),
        (1 << 5, "BIG_METADATA"),
        (1 << 6, "EXTENDED_IREF"),
        (1 << 7, "RAID56"),
        (1 << 8, "SKINNY_METADATA"),
        (1 << 9, "NO_HOLES"),
        (1 << 10, "METADATA_UUID"),
        (1 << 11, "RAID1C34"),
        (1 << 12, "ZONED"),
        (1 << 13, "EXTENT_TREE_V2"),
        (1 << 14, "RAID_STRIPE_TREE"),
        (1 << 16, "SIMPLE_QUOTA"),
    ];

    /// The incompat features FrankenFS actually implements.
    ///
    /// This is **not** the kernel's `BTRFS_FEATURE_INCOMPAT_SUPP`. Each bit is
    /// here because code in this workspace reads the structures it changes:
    ///
    /// * `MIXED_BACKREF`, `BIG_METADATA` — the modern on-disk shape every
    ///   `mkfs.btrfs` produces; the whole reader assumes it.
    /// * `DEFAULT_SUBVOL` — `BtrfsContext::subvol_objectid` resolves a non-FS_TREE
    ///   default subvolume.
    /// * `MIXED_GROUPS` — mixed `DATA|METADATA` block groups are allocated from
    ///   correctly (`ffs-btrfs` bd-s0ogm coverage).
    /// * `COMPRESS_LZO` / `COMPRESS_ZSTD` — both decompressors are on the read
    ///   path in `ffs-core` beside zlib.
    /// * `EXTENDED_IREF` — classic inode refs spill into native hash-keyed
    ///   `INODE_EXTREF` records; lookup, link, unlink and rename preserve their
    ///   parent, directory index and collision neighbors.
    /// * `SKINNY_METADATA` — `METADATA_ITEM` (type 169) is parsed in the extent
    ///   tree.
    /// * `NO_HOLES` — implicit holes are handled, and so is the older explicit
    ///   `disk_bytenr == 0` form.
    /// * `RAID56`, `RAID1C34` — the chunk mapper resolves these profiles'
    ///   stripes.
    ///
    /// DELIBERATELY ABSENT, because nothing in this workspace reads them — each
    /// was previously advertised as supported by
    /// `BTRFS_IOC_GET_SUPPORTED_FEATURES`, which is what this bead corrects:
    ///
    /// * `ZONED` — no zoned code at all; the superblock's zone size is not even
    ///   parsed.
    /// * `METADATA_UUID` — tree blocks carry `metadata_uuid` rather than `fsid`
    ///   under this feature, and every fsid comparison here uses `fsid`, so the
    ///   filesystem would fail block-by-block instead of once at mount.
    /// * `SIMPLE_QUOTA` — the qgroup ioctl surface exists, the squota on-disk
    ///   accounting does not.
    /// * `EXTENT_TREE_V2`, `RAID_STRIPE_TREE` — no reader, and both were missing
    ///   from this workspace's constant list entirely before this bead.
    pub const IMPLEMENTED: Self = Self(
        Self::MIXED_BACKREF.0
            | Self::DEFAULT_SUBVOL.0
            | Self::MIXED_GROUPS.0
            | Self::COMPRESS_LZO.0
            | Self::COMPRESS_ZSTD.0
            | Self::BIG_METADATA.0
            | Self::EXTENDED_IREF.0
            | Self::RAID56.0
            | Self::SKINNY_METADATA.0
            | Self::NO_HOLES.0
            | Self::RAID1C34.0,
    );

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }

    /// Names of all set flags; unknown bits are not included (see
    /// [`Self::unknown_bits`]).
    #[must_use]
    pub fn describe(self) -> Vec<&'static str> {
        btrfs_describe_flags(self.0, Self::KNOWN)
    }

    /// Bits set here that no named constant covers — features invented after
    /// this table was written.
    #[must_use]
    pub fn unknown_bits(self) -> u64 {
        let known: u64 = Self::KNOWN.iter().map(|(bit, _)| bit).fold(0, |a, b| a | b);
        self.0 & !known
    }

    /// Bits that would make this filesystem unreadable to FrankenFS: everything
    /// set that [`Self::IMPLEMENTED`] does not cover, named or not.
    #[must_use]
    pub const fn unsupported_bits(self) -> u64 {
        self.0 & !Self::IMPLEMENTED.0
    }
}

impl std::fmt::Display for BtrfsIncompatFeatures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        btrfs_format_flags(f, self.0, Self::KNOWN)
    }
}

/// btrfs read-only-compatible feature flags (`super.compat_ro_flags`, `0xB4`).
///
/// Bit values pinned to `BTRFS_FEATURE_COMPAT_RO_*` in
/// `/usr/include/linux/btrfs.h`; see `btrfs_compat_ro_bits_match_kernel_header`.
///
/// The contract is weaker than incompat and the difference is the whole point of
/// the class: a reader that does not implement one of these may still mount the
/// filesystem **read-only**, because the feature only affects structures that
/// writers must maintain. Mounting such an image read-write means writing an
/// image the kernel will reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsCompatRoFeatures(pub u64);

impl BtrfsCompatRoFeatures {
    pub const FREE_SPACE_TREE: Self = Self(1 << 0);
    pub const FREE_SPACE_TREE_VALID: Self = Self(1 << 1);
    pub const VERITY: Self = Self(1 << 2);
    pub const BLOCK_GROUP_TREE: Self = Self(1 << 3);

    const KNOWN: &[(u64, &'static str)] = &[
        (1 << 0, "FREE_SPACE_TREE"),
        (1 << 1, "FREE_SPACE_TREE_VALID"),
        (1 << 2, "VERITY"),
        (1 << 3, "BLOCK_GROUP_TREE"),
    ];

    /// The read-only-compat features FrankenFS can maintain across a WRITE.
    ///
    /// The free-space tree is built and its `_VALID` bit is managed on commit.
    ///
    /// `VERITY` and `BLOCK_GROUP_TREE` are absent. `BLOCK_GROUP_TREE` is the
    /// consequential one: it moves `BLOCK_GROUP_ITEM`s out of the extent tree
    /// into their own tree (objectid 11), and this workspace has the objectid
    /// as a pinned constant with NO reader — so a `-O block-group-tree`
    /// filesystem would find no block groups in the extent tree and, mounted
    /// read-write, would write its block-group items into the wrong tree.
    /// Read-only is still correct and is still allowed, which is exactly what
    /// the compat_ro class is for.
    pub const IMPLEMENTED: Self = Self(Self::FREE_SPACE_TREE.0 | Self::FREE_SPACE_TREE_VALID.0);

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }

    #[must_use]
    pub fn describe(self) -> Vec<&'static str> {
        btrfs_describe_flags(self.0, Self::KNOWN)
    }

    #[must_use]
    pub fn unknown_bits(self) -> u64 {
        let known: u64 = Self::KNOWN.iter().map(|(bit, _)| bit).fold(0, |a, b| a | b);
        self.0 & !known
    }

    /// Bits that block a READ-WRITE mount. A read-only mount ignores these.
    #[must_use]
    pub const fn unsupported_bits(self) -> u64 {
        self.0 & !Self::IMPLEMENTED.0
    }
}

impl std::fmt::Display for BtrfsCompatRoFeatures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        btrfs_format_flags(f, self.0, Self::KNOWN)
    }
}

fn btrfs_describe_flags(bits: u64, known: &[(u64, &'static str)]) -> Vec<&'static str> {
    known
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

/// Pipe-separated flag names, with any unnamed bits appended as hex, so a
/// diagnostic about a feature invented after this table still identifies it.
fn btrfs_format_flags(
    f: &mut std::fmt::Formatter<'_>,
    bits: u64,
    known: &[(u64, &'static str)],
) -> std::fmt::Result {
    if bits == 0 {
        return write!(f, "(none)");
    }
    let mut first = true;
    for (bit, name) in known {
        if bits & bit != 0 {
            if !first {
                write!(f, "|")?;
            }
            write!(f, "{name}")?;
            first = false;
        }
    }
    let known_mask: u64 = known.iter().map(|(bit, _)| bit).fold(0, |a, b| a | b);
    let unknown = bits & !known_mask;
    if unknown != 0 {
        if !first {
            write!(f, "|")?;
        }
        write!(f, "{unknown:#x}")?;
    }
    Ok(())
}

// ── sys_chunk_array entry types ──────────────────────────────────────────────

/// A single stripe within a btrfs chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsStripe {
    pub devid: u64,
    pub offset: u64,
    pub dev_uuid: [u8; 16],
}

/// A parsed entry from the superblock's sys_chunk_array.
///
/// Each entry consists of a `btrfs_disk_key` followed by a `btrfs_chunk`
/// (which embeds one or more `btrfs_stripe` entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsChunkEntry {
    pub key: BtrfsKey,
    pub length: u64,
    pub owner: u64,
    pub stripe_len: u64,
    pub chunk_type: u64,
    pub io_align: u32,
    pub io_width: u32,
    pub sector_size: u32,
    pub num_stripes: u16,
    pub sub_stripes: u16,
    pub stripes: Vec<BtrfsStripe>,
}

#[derive(Debug, Clone, Copy)]
struct BtrfsChunkHeader {
    length: u64,
    owner: u64,
    stripe_len: u64,
    chunk_type: u64,
    io_align: u32,
    io_width: u32,
    sector_size: u32,
    num_stripes: u16,
    sub_stripes: u16,
}

fn parse_sys_chunk_key(data: &[u8], cur: &mut usize) -> Result<BtrfsKey, ParseError> {
    if *cur + BTRFS_DISK_KEY_SIZE > data.len() {
        return Err(ParseError::InsufficientData {
            needed: BTRFS_DISK_KEY_SIZE,
            offset: *cur,
            actual: data.len() - *cur,
        });
    }

    let key = BtrfsKey {
        objectid: read_le_u64(data, *cur)?,
        item_type: data[*cur + 8],
        offset: read_le_u64(data, *cur + 9)?,
    };
    if key.item_type != BTRFS_CHUNK_ITEM_KEY {
        return Err(ParseError::InvalidField {
            field: "sys_chunk_key_type",
            reason: "expected CHUNK_ITEM_KEY",
        });
    }
    if key.objectid != BTRFS_FIRST_CHUNK_TREE_OBJECTID {
        return Err(ParseError::InvalidField {
            field: "sys_chunk_key_objectid",
            reason: "expected first chunk tree objectid",
        });
    }
    *cur += BTRFS_DISK_KEY_SIZE;
    Ok(key)
}

fn parse_chunk_header(data: &[u8], cur: &mut usize) -> Result<BtrfsChunkHeader, ParseError> {
    if *cur + BTRFS_CHUNK_FIXED_SIZE > data.len() {
        return Err(ParseError::InsufficientData {
            needed: BTRFS_CHUNK_FIXED_SIZE,
            offset: *cur,
            actual: data.len() - *cur,
        });
    }

    let header = BtrfsChunkHeader {
        length: read_le_u64(data, *cur)?,
        owner: read_le_u64(data, *cur + 8)?,
        stripe_len: read_le_u64(data, *cur + 16)?,
        chunk_type: read_le_u64(data, *cur + 24)?,
        io_align: read_le_u32(data, *cur + 32)?,
        io_width: read_le_u32(data, *cur + 36)?,
        sector_size: read_le_u32(data, *cur + 40)?,
        num_stripes: read_le_u16(data, *cur + 44)?,
        sub_stripes: read_le_u16(data, *cur + 46)?,
    };
    *cur += BTRFS_CHUNK_FIXED_SIZE;

    let raid_bits = header.chunk_type & chunk_type_flags::RAID_MASK;
    if raid_bits.count_ones() > 1 {
        return Err(ParseError::InvalidField {
            field: "chunk_type",
            reason: "multiple RAID profiles set",
        });
    }
    if header.length == 0 {
        return Err(ParseError::InvalidField {
            field: "chunk_length",
            reason: "chunk has zero length",
        });
    }
    if header.stripe_len == 0 {
        return Err(ParseError::InvalidField {
            field: "stripe_len",
            reason: "chunk has zero stripe length",
        });
    }
    if header.num_stripes == 0 {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "chunk must have at least one stripe",
        });
    }

    Ok(header)
}

fn parse_chunk_stripes(
    data: &[u8],
    cur: &mut usize,
    num_stripes: u16,
) -> Result<Vec<BtrfsStripe>, ParseError> {
    let stripes_count = usize::from(num_stripes);
    let stripes_bytes =
        stripes_count
            .checked_mul(BTRFS_STRIPE_SIZE)
            .ok_or(ParseError::InvalidField {
                field: "num_stripes",
                reason: "stripe count overflow",
            })?;

    if *cur + stripes_bytes > data.len() {
        return Err(ParseError::InsufficientData {
            needed: stripes_bytes,
            offset: *cur,
            actual: data.len() - *cur,
        });
    }

    let mut stripes = Vec::with_capacity(stripes_count);
    for _ in 0..stripes_count {
        let devid = read_le_u64(data, *cur)?;
        if devid == 0 {
            return Err(ParseError::InvalidField {
                field: "stripe_devid",
                reason: "must be non-zero",
            });
        }
        stripes.push(BtrfsStripe {
            devid,
            offset: read_le_u64(data, *cur + 8)?,
            dev_uuid: read_fixed::<16>(data, *cur + 16)?,
        });
        *cur += BTRFS_STRIPE_SIZE;
    }
    Ok(stripes)
}

/// Parse all entries from a sys_chunk_array byte slice.
///
/// The array contains alternating `btrfs_disk_key` + `btrfs_chunk` entries.
/// Each chunk embeds `num_stripes` stripe descriptors.
fn parse_sys_chunk_array_inner(
    data: &[u8],
    preallocate_entries: bool,
) -> Result<Vec<BtrfsChunkEntry>, ParseError> {
    let mut entries = if preallocate_entries {
        Vec::with_capacity(data.len() / BTRFS_SYS_CHUNK_MIN_ENTRY_SIZE)
    } else {
        Vec::new()
    };
    let mut cur = 0_usize;

    while cur < data.len() {
        let key = parse_sys_chunk_key(data, &mut cur)?;
        let header = parse_chunk_header(data, &mut cur)?;
        let stripes = parse_chunk_stripes(data, &mut cur, header.num_stripes)?;

        let entry = BtrfsChunkEntry {
            key,
            length: header.length,
            owner: header.owner,
            stripe_len: header.stripe_len,
            chunk_type: header.chunk_type,
            io_align: header.io_align,
            io_width: header.io_width,
            sector_size: header.sector_size,
            num_stripes: header.num_stripes,
            sub_stripes: header.sub_stripes,
            stripes,
        };
        let profile = BtrfsRaidProfile::from_chunk_type(entry.chunk_type);
        match profile {
            BtrfsRaidProfile::Single
            | BtrfsRaidProfile::Dup
            | BtrfsRaidProfile::Raid1
            | BtrfsRaidProfile::Raid1C3
            | BtrfsRaidProfile::Raid1C4 => validate_mirror_stripes(&entry, profile)?,
            _ => {}
        }
        entries.push(entry);
    }

    Ok(entries)
}

/// Parses the packed Btrfs system chunk array from a superblock.
///
/// The array contains alternating `btrfs_disk_key` + `btrfs_chunk` entries.
/// Each chunk embeds `num_stripes` stripe descriptors.
pub fn parse_sys_chunk_array(data: &[u8]) -> Result<Vec<BtrfsChunkEntry>, ParseError> {
    parse_sys_chunk_array_inner(data, false)
}

/// Benchmark-only old/new switch for the outer sys-chunk entry allocation.
#[doc(hidden)]
pub fn bench_parse_sys_chunk_array(
    data: &[u8],
    preallocate_entries: bool,
) -> Result<Vec<BtrfsChunkEntry>, ParseError> {
    parse_sys_chunk_array_inner(data, preallocate_entries)
}

// ── Logical → physical mapping ──────────────────────────────────────────────

/// Result of a logical-to-physical bytenr mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtrfsPhysicalMapping {
    pub devid: u64,
    pub physical: u64,
}

/// Map a logical byte address to a physical (device, offset) pair using
/// only the sys_chunk_array entries.
///
/// This is the bootstrap mapping needed to read the chunk tree and root
/// tree from a single-device btrfs image. For multi-device or RAID
/// layouts, the full chunk tree is required.
///
/// Returns `Ok(Some(mapping))` if the logical address is covered,
/// `Ok(None)` if no chunk covers it, or `Err` on malformed data.
/// Resolve `logical` within a single chunk, returning `None` when the chunk
/// does not cover it. Extracted so [`map_logical_to_physical`] can share the
/// per-chunk logic between its linear and binary-search paths.
fn chunk_physical(
    chunk: &BtrfsChunkEntry,
    logical: u64,
) -> Result<Option<BtrfsPhysicalMapping>, ParseError> {
    let chunk_start = chunk.key.offset;
    let chunk_end = chunk_start
        .checked_add(chunk.length)
        .ok_or(ParseError::InvalidField {
            field: "chunk_length",
            reason: "logical range overflow",
        })?;
    if logical < chunk_start || logical >= chunk_end {
        return Ok(None);
    }
    let profile = BtrfsRaidProfile::from_chunk_type(chunk.chunk_type);
    match profile {
        BtrfsRaidProfile::Single | BtrfsRaidProfile::Dup => {
            validate_mirror_stripes(chunk, profile)?;
        }
        _ => {
            return Err(ParseError::InvalidField {
                field: "chunk_type",
                reason: "multi-device RAID profile not supported",
            });
        }
    }
    let offset_within = logical - chunk_start;
    // Use the first stripe (single-device assumption).
    let stripe = chunk.stripes.first().ok_or(ParseError::InvalidField {
        field: "stripes",
        reason: "chunk has no stripes",
    })?;
    let physical = stripe
        .offset
        .checked_add(offset_within)
        .ok_or(ParseError::InvalidField {
            field: "stripe_offset",
            reason: "physical address overflow",
        })?;
    Ok(Some(BtrfsPhysicalMapping {
        devid: stripe.devid,
        physical,
    }))
}

/// Below this chunk count the linear scan is used. Bootstrap `sys_chunk_array`
/// lists are tiny and not necessarily sorted; large lists only ever come from
/// `walk_chunk_tree`, which sorts by `key.offset`.
const CHUNK_MAP_BINARY_SEARCH_THRESHOLD: usize = 16;

pub fn map_logical_to_physical(
    chunks: &[BtrfsChunkEntry],
    logical: u64,
) -> Result<Option<BtrfsPhysicalMapping>, ParseError> {
    // Chunks cover disjoint logical ranges. For a large (sorted-by-key.offset)
    // chunk list the covering chunk is the last one whose start is <= `logical`,
    // so binary-search to that single candidate instead of scanning every chunk
    // on every logical->physical mapping (every tree-node + data-block read).
    // O(chunks) -> O(log chunks) (bd-6u6xb). Small bootstrap lists keep the
    // linear scan (correct regardless of order, cheap at that size).
    if chunks.len() > CHUNK_MAP_BINARY_SEARCH_THRESHOLD {
        let pp = chunks.partition_point(|c| c.key.offset <= logical);
        if pp == 0 {
            return Ok(None);
        }
        return chunk_physical(&chunks[pp - 1], logical);
    }
    for chunk in chunks {
        if let Some(mapping) = chunk_physical(chunk, logical)? {
            return Ok(Some(mapping));
        }
    }
    Ok(None)
}

// ── RAID profiles ───────────────────────────────────────────────────────────

/// Btrfs chunk type flags for RAID profiles (from `include/uapi/linux/btrfs.h`).
pub mod chunk_type_flags {
    /// Data chunk.
    pub const BTRFS_BLOCK_GROUP_DATA: u64 = 1 << 0;
    /// System chunk (bootstrap).
    pub const BTRFS_BLOCK_GROUP_SYSTEM: u64 = 1 << 1;
    /// Metadata chunk.
    pub const BTRFS_BLOCK_GROUP_METADATA: u64 = 1 << 2;

    // RAID profile bits (bit 3+)
    /// RAID0: striped across N devices (no redundancy).
    pub const BTRFS_BLOCK_GROUP_RAID0: u64 = 1 << 3;
    /// RAID1: mirrored on 2 devices.
    pub const BTRFS_BLOCK_GROUP_RAID1: u64 = 1 << 4;
    /// DUP: duplicate on same device (not multi-device).
    pub const BTRFS_BLOCK_GROUP_DUP: u64 = 1 << 5;
    /// RAID10: striped mirrors (N/2 stripes, each mirrored).
    pub const BTRFS_BLOCK_GROUP_RAID10: u64 = 1 << 6;
    /// RAID5: striped with single parity.
    pub const BTRFS_BLOCK_GROUP_RAID5: u64 = 1 << 7;
    /// RAID6: striped with double parity.
    pub const BTRFS_BLOCK_GROUP_RAID6: u64 = 1 << 8;
    /// RAID1C3: mirrored on 3 devices.
    pub const BTRFS_BLOCK_GROUP_RAID1C3: u64 = 1 << 9;
    /// RAID1C4: mirrored on 4 devices.
    pub const BTRFS_BLOCK_GROUP_RAID1C4: u64 = 1 << 10;

    /// Mask for RAID profile bits.
    pub const RAID_MASK: u64 = BTRFS_BLOCK_GROUP_RAID0
        | BTRFS_BLOCK_GROUP_RAID1
        | BTRFS_BLOCK_GROUP_DUP
        | BTRFS_BLOCK_GROUP_RAID10
        | BTRFS_BLOCK_GROUP_RAID5
        | BTRFS_BLOCK_GROUP_RAID6
        | BTRFS_BLOCK_GROUP_RAID1C3
        | BTRFS_BLOCK_GROUP_RAID1C4;
}

/// Identified RAID profile for a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BtrfsRaidProfile {
    /// Single device / no RAID (linear mapping).
    Single,
    /// Duplicate on same device.
    Dup,
    /// RAID0: striped, no redundancy.
    Raid0,
    /// RAID1: mirrored on 2 devices.
    Raid1,
    /// RAID1C3: mirrored on 3 devices.
    Raid1C3,
    /// RAID1C4: mirrored on 4 devices.
    Raid1C4,
    /// RAID10: striped mirrors.
    Raid10,
    /// RAID5: single parity.
    Raid5,
    /// RAID6: double parity.
    Raid6,
}

impl BtrfsRaidProfile {
    /// Identify the RAID profile from chunk_type flags.
    #[must_use]
    pub fn from_chunk_type(chunk_type: u64) -> Self {
        use chunk_type_flags::{
            BTRFS_BLOCK_GROUP_DUP, BTRFS_BLOCK_GROUP_RAID0, BTRFS_BLOCK_GROUP_RAID1,
            BTRFS_BLOCK_GROUP_RAID1C3, BTRFS_BLOCK_GROUP_RAID1C4, BTRFS_BLOCK_GROUP_RAID5,
            BTRFS_BLOCK_GROUP_RAID6, BTRFS_BLOCK_GROUP_RAID10, RAID_MASK,
        };
        let raid_bits = chunk_type & RAID_MASK;
        if raid_bits & BTRFS_BLOCK_GROUP_RAID0 != 0 {
            Self::Raid0
        } else if raid_bits & BTRFS_BLOCK_GROUP_RAID1 != 0 {
            Self::Raid1
        } else if raid_bits & BTRFS_BLOCK_GROUP_RAID1C3 != 0 {
            Self::Raid1C3
        } else if raid_bits & BTRFS_BLOCK_GROUP_RAID1C4 != 0 {
            Self::Raid1C4
        } else if raid_bits & BTRFS_BLOCK_GROUP_RAID10 != 0 {
            Self::Raid10
        } else if raid_bits & BTRFS_BLOCK_GROUP_RAID5 != 0 {
            Self::Raid5
        } else if raid_bits & BTRFS_BLOCK_GROUP_RAID6 != 0 {
            Self::Raid6
        } else if raid_bits & BTRFS_BLOCK_GROUP_DUP != 0 {
            Self::Dup
        } else {
            Self::Single
        }
    }

    /// Number of data copies available for reads (mirrors).
    #[must_use]
    pub const fn data_copies(self) -> u16 {
        match self {
            Self::Single | Self::Raid0 | Self::Raid5 | Self::Raid6 => 1,
            Self::Dup | Self::Raid1 | Self::Raid10 => 2,
            Self::Raid1C3 => 3,
            Self::Raid1C4 => 4,
        }
    }

    /// Whether this profile provides redundancy (can tolerate device loss).
    #[must_use]
    pub const fn is_redundant(self) -> bool {
        self.data_copies() > 1 || matches!(self, Self::Raid5 | Self::Raid6)
    }
}

/// Result of multi-device logical-to-physical stripe resolution.
///
/// Returns all readable stripes for a given logical address, enabling
/// the caller to select a device (round-robin, failover, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsStripeMapping {
    /// RAID profile of the chunk.
    pub profile: BtrfsRaidProfile,
    /// Contiguous bytes readable from these physical locations before a chunk
    /// or striped-profile stripe boundary requires another mapping.
    pub contiguous_len: u64,
    /// All readable stripes (device, physical offset) for this logical address.
    /// For RAID1: 2 entries (either can serve the read).
    /// For RAID0: 1 entry (the stripe owning this offset).
    /// For Single: 1 entry.
    /// The common one-to-four-stripe cases stay inline; permissive mirror and
    /// RAID10 layouts with more stripes spill without changing ordering.
    pub stripes: SmallVec<[BtrfsPhysicalMapping; 4]>,
}

/// Map a logical byte address to all readable stripe locations.
///
/// Unlike [`map_logical_to_physical`] which assumes single-device, this
/// function resolves the full stripe layout for the matching chunk,
/// enabling multi-device reads and failover.
pub fn map_logical_to_stripes(
    chunks: &[BtrfsChunkEntry],
    logical: u64,
) -> Result<Option<BtrfsStripeMapping>, ParseError> {
    // Chunks cover disjoint logical ranges; large (sorted-by-key.offset) lists
    // from `walk_chunk_tree` let us binary-search to the single covering chunk
    // (last one whose start is <= `logical`) instead of scanning every chunk on
    // every logical->stripe resolution. O(chunks) -> O(log chunks), the stripe
    // dual of `map_logical_to_physical` (bd-6tygu / bd-6u6xb). Small bootstrap
    // lists keep the linear scan (correct regardless of order, cheap at size).
    if chunks.len() > CHUNK_MAP_BINARY_SEARCH_THRESHOLD {
        let pp = chunks.partition_point(|c| c.key.offset <= logical);
        if pp == 0 {
            return Ok(None);
        }
        return chunk_stripes(&chunks[pp - 1], logical);
    }
    for chunk in chunks {
        if let Some(mapping) = chunk_stripes(chunk, logical)? {
            return Ok(Some(mapping));
        }
    }
    Ok(None)
}

/// Resolve `logical` to its stripe mapping within a single chunk, returning
/// `None` when the chunk does not cover it. Extracted so
/// [`map_logical_to_stripes`] can share the per-chunk logic between its linear
/// and binary-search paths.
fn chunk_stripes(
    chunk: &BtrfsChunkEntry,
    logical: u64,
) -> Result<Option<BtrfsStripeMapping>, ParseError> {
    let chunk_start = chunk.key.offset;
    let chunk_end = chunk_start
        .checked_add(chunk.length)
        .ok_or(ParseError::InvalidField {
            field: "chunk_length",
            reason: "logical range overflow",
        })?;
    if logical < chunk_start || logical >= chunk_end {
        return Ok(None);
    }
    let offset_within = logical - chunk_start;
    let profile = BtrfsRaidProfile::from_chunk_type(chunk.chunk_type);
    let stripes = resolve_chunk_stripes(chunk, offset_within, profile)?;
    let chunk_remaining = chunk_end - logical;
    let contiguous_len = match profile {
        BtrfsRaidProfile::Raid0
        | BtrfsRaidProfile::Raid10
        | BtrfsRaidProfile::Raid5
        | BtrfsRaidProfile::Raid6 => {
            // Successful stripe resolution above already requires stripe_len > 0.
            chunk_remaining.min(chunk.stripe_len - offset_within % chunk.stripe_len)
        }
        _ => chunk_remaining,
    };
    Ok(Some(BtrfsStripeMapping {
        profile,
        contiguous_len,
        stripes,
    }))
}

/// Resolve stripe mappings for a single chunk at the given offset.
fn resolve_chunk_stripes(
    chunk: &BtrfsChunkEntry,
    offset_within: u64,
    profile: BtrfsRaidProfile,
) -> Result<SmallVec<[BtrfsPhysicalMapping; 4]>, ParseError> {
    match profile {
        BtrfsRaidProfile::Single
        | BtrfsRaidProfile::Dup
        | BtrfsRaidProfile::Raid1
        | BtrfsRaidProfile::Raid1C3
        | BtrfsRaidProfile::Raid1C4 => resolve_mirror_stripes(chunk, offset_within, profile),
        BtrfsRaidProfile::Raid0 => resolve_raid0_stripe(chunk, offset_within),
        BtrfsRaidProfile::Raid10 => resolve_raid10_stripes(chunk, offset_within),
        BtrfsRaidProfile::Raid5 | BtrfsRaidProfile::Raid6 => {
            resolve_raid56_stripe(chunk, offset_within, profile)
        }
    }
}

fn validate_stripe_count(chunk: &BtrfsChunkEntry) -> Result<usize, ParseError> {
    let count = usize::from(chunk.num_stripes);
    if count == 0 {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "chunk must have at least one stripe",
        });
    }
    if count != chunk.stripes.len() {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "num_stripes does not match stripe list length",
        });
    }
    Ok(count)
}

fn validate_mirror_stripes(
    chunk: &BtrfsChunkEntry,
    profile: BtrfsRaidProfile,
) -> Result<(), ParseError> {
    let count = validate_stripe_count(chunk)?;
    let required = match profile {
        BtrfsRaidProfile::Dup | BtrfsRaidProfile::Raid1 => 2,
        BtrfsRaidProfile::Raid1C3 => 3,
        BtrfsRaidProfile::Raid1C4 => 4,
        _ => 1,
    };
    if profile == BtrfsRaidProfile::Single && count != 1 {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "single chunk must have exactly one stripe",
        });
    }
    if profile != BtrfsRaidProfile::Single && count < required {
        let reason = match profile {
            BtrfsRaidProfile::Dup => "DUP chunk must have at least two stripes",
            BtrfsRaidProfile::Raid1 => "RAID1 chunk must have at least two stripes",
            BtrfsRaidProfile::Raid1C3 => "RAID1C3 chunk must have at least three stripes",
            BtrfsRaidProfile::Raid1C4 => "RAID1C4 chunk must have at least four stripes",
            _ => "mirror chunk has insufficient stripes",
        };
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason,
        });
    }
    if profile == BtrfsRaidProfile::Dup {
        let first = chunk.stripes.first().ok_or(ParseError::InvalidField {
            field: "stripes",
            reason: "chunk has no stripes",
        })?;
        if chunk
            .stripes
            .iter()
            .any(|stripe| stripe.devid != first.devid)
        {
            return Err(ParseError::InvalidField {
                field: "stripe_devid",
                reason: "DUP chunk must use a single device",
            });
        }
    }
    Ok(())
}

/// Mirror profiles (Single/DUP/RAID1/RAID1C3/RAID1C4): all stripes are copies.
fn resolve_mirror_stripes(
    chunk: &BtrfsChunkEntry,
    offset_within: u64,
    profile: BtrfsRaidProfile,
) -> Result<SmallVec<[BtrfsPhysicalMapping; 4]>, ParseError> {
    validate_mirror_stripes(chunk, profile)?;
    chunk
        .stripes
        .iter()
        .map(|s| stripe_physical(s, offset_within))
        .collect()
}

/// RAID0: data is striped across devices.
fn resolve_raid0_stripe(
    chunk: &BtrfsChunkEntry,
    offset_within: u64,
) -> Result<SmallVec<[BtrfsPhysicalMapping; 4]>, ParseError> {
    let stripe_len = require_nonzero_stripe_len(chunk, "RAID0")?;
    validate_stripe_count(chunk)?;
    let num = u64::from(chunk.num_stripes);
    let stripe_idx = (offset_within / stripe_len) % num;
    let offset_in_stripe = offset_within % stripe_len;
    let stripe_nr = offset_within
        / stripe_len
            .checked_mul(num)
            .ok_or(ParseError::InvalidField {
                field: "stripe_len",
                reason: "RAID0 stripe_len * num_stripes overflow",
            })?;
    let idx = usize::try_from(stripe_idx).unwrap_or(usize::MAX);
    let s = chunk.stripes.get(idx).ok_or(ParseError::InvalidField {
        field: "stripe_index",
        reason: "stripe index out of range",
    })?;
    Ok(smallvec![stripe_physical_at(
        s,
        stripe_nr,
        stripe_len,
        offset_in_stripe,
    )?])
}

/// RAID10: striped mirrors (sub_stripes mirrors per data stripe).
fn resolve_raid10_stripes(
    chunk: &BtrfsChunkEntry,
    offset_within: u64,
) -> Result<SmallVec<[BtrfsPhysicalMapping; 4]>, ParseError> {
    let stripe_len = require_nonzero_stripe_len(chunk, "RAID10")?;
    validate_stripe_count(chunk)?;
    if chunk.sub_stripes == 0 {
        return Err(ParseError::InvalidField {
            field: "sub_stripes",
            reason: "RAID10 requires non-zero sub_stripes",
        });
    }
    let sub = u64::from(chunk.sub_stripes);
    let num = u64::from(chunk.num_stripes);
    if num % sub != 0 {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "RAID10 num_stripes not divisible by sub_stripes",
        });
    }
    let data_stripes = num / sub;
    if data_stripes == 0 {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "RAID10 has zero data stripes",
        });
    }
    let stripe_idx = (offset_within / stripe_len) % data_stripes;
    let offset_in_stripe = offset_within % stripe_len;
    let stripe_nr = offset_within
        / stripe_len
            .checked_mul(data_stripes)
            .ok_or(ParseError::InvalidField {
                field: "stripe_len",
                reason: "RAID10 stripe_len * data_stripes overflow",
            })?;
    let base = stripe_idx
        .checked_mul(sub)
        .ok_or(ParseError::InvalidField {
            field: "stripe_index",
            reason: "RAID10 stripe index overflow",
        })?;
    let base_usize = usize::try_from(base).map_err(|_| ParseError::InvalidField {
        field: "stripe_index",
        reason: "RAID10 stripe index overflow",
    })?;
    let sub_usize = usize::try_from(sub).map_err(|_| ParseError::InvalidField {
        field: "sub_stripes",
        reason: "RAID10 sub_stripes exceeds addressable range",
    })?;
    let stripe_off = stripe_nr
        .checked_mul(stripe_len)
        .and_then(|v| v.checked_add(offset_in_stripe))
        .ok_or(ParseError::InvalidField {
            field: "stripe_offset",
            reason: "stripe offset overflow",
        })?;

    let mut stripes = SmallVec::with_capacity(sub_usize);
    for m in 0..sub_usize {
        let idx = base_usize.checked_add(m).ok_or(ParseError::InvalidField {
            field: "stripe_index",
            reason: "stripe index overflow",
        })?;
        let s = chunk.stripes.get(idx).ok_or(ParseError::InvalidField {
            field: "stripe_index",
            reason: "stripe index out of range",
        })?;
        let physical = s
            .offset
            .checked_add(stripe_off)
            .ok_or(ParseError::InvalidField {
                field: "stripe_offset",
                reason: "physical address overflow",
            })?;
        stripes.push(BtrfsPhysicalMapping {
            devid: s.devid,
            physical,
        });
    }
    Ok(stripes)
}

/// RAID5/6: return the data stripe (parity stripes excluded).
///
/// Linux `map_blocks_raid56_read` rotates the ordered data slots forward by
/// one device per row. Selecting non-parity devices in sorted order loses
/// that ordering when the row wraps. This does not reconstruct missing data.
fn resolve_raid56_stripe(
    chunk: &BtrfsChunkEntry,
    offset_within: u64,
    profile: BtrfsRaidProfile,
) -> Result<SmallVec<[BtrfsPhysicalMapping; 4]>, ParseError> {
    let stripe_len = require_nonzero_stripe_len(chunk, "RAID5/6")?;
    validate_stripe_count(chunk)?;
    let num = u64::from(chunk.num_stripes);
    let parity_count: u64 = if profile == BtrfsRaidProfile::Raid6 {
        2
    } else {
        1
    };
    let min_stripes = parity_count + 2;
    if num < min_stripes {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "RAID5/6 requires at least two data stripes plus parity",
        });
    }
    let data_stripes = num.saturating_sub(parity_count);
    if data_stripes == 0 {
        return Err(ParseError::InvalidField {
            field: "num_stripes",
            reason: "RAID5/6 has no data stripes",
        });
    }
    let stripe_idx = (offset_within / stripe_len) % data_stripes;
    let offset_in_stripe = offset_within % stripe_len;
    let stripe_nr = offset_within
        / stripe_len
            .checked_mul(data_stripes)
            .ok_or(ParseError::InvalidField {
                field: "stripe_len",
                reason: "RAID5/6 stripe_len * data_stripes overflow",
            })?;

    // Reduce the row first so the addition is bounded by twice num_stripes.
    let actual_idx = ((stripe_nr % num) + stripe_idx) % num;

    let idx = usize::try_from(actual_idx).unwrap_or(usize::MAX);
    let s = chunk.stripes.get(idx).ok_or(ParseError::InvalidField {
        field: "stripe_index",
        reason: "stripe index out of range",
    })?;
    Ok(smallvec![stripe_physical_at(
        s,
        stripe_nr,
        stripe_len,
        offset_in_stripe,
    )?])
}

fn require_nonzero_stripe_len(chunk: &BtrfsChunkEntry, _label: &str) -> Result<u64, ParseError> {
    if chunk.stripe_len == 0 {
        return Err(ParseError::InvalidField {
            field: "stripe_len",
            reason: "chunk has zero stripe length",
        });
    }
    Ok(chunk.stripe_len)
}

/// The full stripe row of a RAID5/6 chunk for one logical address.
///
/// [`resolve_raid56_stripe`] answers "which slot holds this logical data" and
/// deliberately excludes parity; a DEGRADED reader needs the whole row to
/// rebuild a missing data slot from its survivors (bd-hk5w3). `data_slots` is
/// in logical order — `data_slots[j]` holds logical stripe `j` of the row —
/// and `parity_slots` is `[P]` for RAID5, `[P, Q]` for RAID6. Every physical
/// address already includes [`BtrfsRaid56Row::offset_in_stripe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsRaid56Row {
    /// Physical locations of the row's data slots, in logical order.
    pub data_slots: Vec<BtrfsPhysicalMapping>,
    /// Physical locations of the parity slots: `[P]` (RAID5) or `[P, Q]`
    /// (RAID6). P is the XOR of all data slots of the row.
    pub parity_slots: Vec<BtrfsPhysicalMapping>,
    /// Indices into `chunk.stripes` holding the data slots (row-rotated).
    pub data_device_idx: Vec<usize>,
    /// Indices into `chunk.stripes` holding the parity slots.
    pub parity_device_idx: Vec<usize>,
    /// Row number (`offset_within / (stripe_len * data_stripes)`).
    pub stripe_nr: u64,
    /// Bytes of this logical address that lie within the row's stripe.
    pub offset_in_stripe: u64,
    pub stripe_len: u64,
    /// Number of parity slots (1 for RAID5, 2 for RAID6).
    pub parity_count: u64,
}

/// Resolve the full RAID5/6 stripe row (data slots in logical order plus the
/// parity slots) covering `logical`, or `None` when no chunk covers it.
///
/// Row layout is the same ordered rotation Linux `map_blocks_raid56_read`
/// uses (and [`resolve_raid56_stripe`] implements for the data slot alone):
/// row `stripe_nr` places logical slot `j` on device index
/// `((stripe_nr % num) + j) % num`, and the `parity_count` parity slots take
/// the device indices that follow.
pub fn resolve_raid56_row(
    chunks: &[BtrfsChunkEntry],
    logical: u64,
) -> Result<Option<BtrfsRaid56Row>, ParseError> {
    let covering = {
        let candidate = if chunks.len() > CHUNK_MAP_BINARY_SEARCH_THRESHOLD {
            let pp = chunks.partition_point(|c| c.key.offset <= logical);
            pp.checked_sub(1).map(|i| &chunks[i])
        } else {
            None
        };
        match candidate {
            Some(c) if logical < c.key.offset.saturating_add(c.length) => Some(c),
            _ => chunks.iter().find(|c| {
                logical >= c.key.offset && logical < c.key.offset.saturating_add(c.length)
            }),
        }
    };
    let Some(chunk) = covering else {
        return Ok(None);
    };
    let profile = BtrfsRaidProfile::from_chunk_type(chunk.chunk_type);
    if !matches!(profile, BtrfsRaidProfile::Raid5 | BtrfsRaidProfile::Raid6) {
        return Ok(None);
    }
    let offset_within = logical - chunk.key.offset;
    let stripe_len = require_nonzero_stripe_len(chunk, "RAID5/6")?;
    validate_stripe_count(chunk)?;
    let num = u64::from(chunk.num_stripes);
    let parity_count: u64 = if profile == BtrfsRaidProfile::Raid6 {
        2
    } else {
        1
    };
    let data_stripes =
        num.checked_sub(parity_count)
            .filter(|d| *d >= 2)
            .ok_or(ParseError::InvalidField {
                field: "num_stripes",
                reason: "RAID5/6 requires at least two data stripes plus parity",
            })?;
    let stripe_nr = offset_within
        / stripe_len
            .checked_mul(data_stripes)
            .ok_or(ParseError::InvalidField {
                field: "stripe_len",
                reason: "RAID5/6 stripe_len * data_stripes overflow",
            })?;
    let offset_in_stripe = offset_within % stripe_len;
    let rotate = stripe_nr % num;

    let mut data_slots = Vec::with_capacity(usize::try_from(data_stripes).unwrap_or(0));
    let mut data_device_idx = Vec::with_capacity(data_slots.capacity());
    for j in 0..data_stripes {
        let idx = usize::try_from((rotate + j) % num).unwrap_or(usize::MAX);
        let s = chunk.stripes.get(idx).ok_or(ParseError::InvalidField {
            field: "stripe_index",
            reason: "stripe index out of range",
        })?;
        data_slots.push(stripe_physical_at(
            s,
            stripe_nr,
            stripe_len,
            offset_in_stripe,
        )?);
        data_device_idx.push(idx);
    }
    let mut parity_slots = Vec::with_capacity(usize::try_from(parity_count).unwrap_or(0));
    let mut parity_device_idx = Vec::with_capacity(parity_slots.capacity());
    for k in 0..parity_count {
        let idx = usize::try_from((rotate + data_stripes + k) % num).unwrap_or(usize::MAX);
        let s = chunk.stripes.get(idx).ok_or(ParseError::InvalidField {
            field: "stripe_index",
            reason: "parity stripe index out of range",
        })?;
        parity_slots.push(stripe_physical_at(
            s,
            stripe_nr,
            stripe_len,
            offset_in_stripe,
        )?);
        parity_device_idx.push(idx);
    }

    Ok(Some(BtrfsRaid56Row {
        data_slots,
        parity_slots,
        data_device_idx,
        parity_device_idx,
        stripe_nr,
        offset_in_stripe,
        stripe_len,
        parity_count,
    }))
}

fn stripe_physical(
    s: &BtrfsStripe,
    offset_within: u64,
) -> Result<BtrfsPhysicalMapping, ParseError> {
    Ok(BtrfsPhysicalMapping {
        devid: s.devid,
        physical: s
            .offset
            .checked_add(offset_within)
            .ok_or(ParseError::InvalidField {
                field: "stripe_offset",
                reason: "physical address overflow",
            })?,
    })
}

/// GF(256) arithmetic for btrfs RAID6 (bd-hk5w3): polynomial
/// x^8 + x^4 + x^3 + x^2 + 1 (0x11D), generator element 2 — the same field
/// lib/raid6 uses, so the Q coefficients solved from kernel-written fixtures
/// (Q = g^0·D0 ⊕ g^1·D1 ⊕ … for the row's data slots, empirically confirmed)
/// compose with these helpers.
struct BtrfsRaid56Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

impl BtrfsRaid56Gf {
    const fn new() -> Self {
        let mut exp = [0_u8; 512];
        let mut log = [0_u8; 256];
        let mut x = 1_usize;
        let mut i = 0;
        while i < 255 {
            exp[i] = x as u8;
            log[x] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11D;
            }
            i += 1;
        }
        while i < 512 {
            exp[i] = exp[i - 255];
            i += 1;
        }
        Self { exp, log }
    }
}

/// Multiply two GF(256) elements.
#[must_use]
pub fn btrfs_raid56_gmul(a: u8, b: u8) -> u8 {
    static GF: std::sync::LazyLock<BtrfsRaid56Gf> = std::sync::LazyLock::new(BtrfsRaid56Gf::new);
    if a == 0 || b == 0 {
        0
    } else {
        GF.exp[usize::from(GF.log[usize::from(a)]) + usize::from(GF.log[usize::from(b)])]
    }
}

/// Divide `a` by nonzero `b` in GF(256).
#[must_use]
pub fn btrfs_raid56_gdiv(a: u8, b: u8) -> u8 {
    static GF: std::sync::LazyLock<BtrfsRaid56Gf> = std::sync::LazyLock::new(BtrfsRaid56Gf::new);
    if a == 0 {
        0
    } else {
        GF.exp[(usize::from(GF.log[usize::from(a)]) + 255 - usize::from(GF.log[usize::from(b)]))
            % 255]
    }
}

/// Generator-element power: g^n (n reduced mod 255), g = 2.
#[must_use]
pub fn btrfs_raid56_gexp(n: usize) -> u8 {
    static GF: std::sync::LazyLock<BtrfsRaid56Gf> = std::sync::LazyLock::new(BtrfsRaid56Gf::new);
    GF.exp[n % 255]
}

fn stripe_physical_at(
    s: &BtrfsStripe,
    stripe_nr: u64,
    stripe_len: u64,
    offset_in_stripe: u64,
) -> Result<BtrfsPhysicalMapping, ParseError> {
    let stripe_offset = stripe_nr
        .checked_mul(stripe_len)
        .and_then(|v| v.checked_add(offset_in_stripe))
        .ok_or(ParseError::InvalidField {
            field: "stripe_offset",
            reason: "stripe offset overflow",
        })?;
    let physical = s
        .offset
        .checked_add(stripe_offset)
        .ok_or(ParseError::InvalidField {
            field: "stripe_offset",
            reason: "physical address overflow",
        })?;
    Ok(BtrfsPhysicalMapping {
        devid: s.devid,
        physical,
    })
}

// ── DEV_ITEM parsing ────────────────────────────────────────────────────────

/// Parsed btrfs device item (from the device tree or superblock).
///
/// Contains device identification and capacity information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsDevItem {
    /// Device ID (matches BtrfsStripe::devid).
    pub devid: u64,
    /// Total bytes on this device.
    pub total_bytes: u64,
    /// Bytes used on this device.
    pub bytes_used: u64,
    /// I/O alignment for this device.
    pub io_align: u32,
    /// I/O width for this device.
    pub io_width: u32,
    /// Sector size of this device.
    pub sector_size: u32,
    /// Device type (0 = regular).
    pub dev_type: u64,
    /// Generation when this item was last updated.
    pub generation: u64,
    /// Byte offset of the start of data on device.
    pub start_offset: u64,
    /// Device group (for RAID assignment).
    pub dev_group: u32,
    /// Seek speed classification.
    pub seek_speed: u8,
    /// Bandwidth classification.
    pub bandwidth: u8,
    /// Device UUID.
    pub uuid: [u8; 16],
    /// Filesystem UUID.
    pub fsid: [u8; 16],
}

/// Size of a btrfs_dev_item on disk (98 bytes).
///
/// Public because a caller updating the DEV_ITEM's `bytes_used` (bd-a136s)
/// needs to size the buffer it writes into.
pub const BTRFS_DEV_ITEM_SIZE: usize = 98;

/// Parse a DEV_ITEM from raw leaf data.
pub fn parse_dev_item(data: &[u8]) -> Result<BtrfsDevItem, ParseError> {
    if data.len() < BTRFS_DEV_ITEM_SIZE {
        return Err(ParseError::InsufficientData {
            needed: BTRFS_DEV_ITEM_SIZE,
            offset: 0,
            actual: data.len(),
        });
    }

    let devid = read_le_u64(data, 0)?;
    let total_bytes = read_le_u64(data, 8)?;
    let bytes_used = read_le_u64(data, 16)?;
    if devid == 0 {
        return Err(ParseError::InvalidField {
            field: "devid",
            reason: "must be non-zero",
        });
    }
    if total_bytes == 0 {
        return Err(ParseError::InvalidField {
            field: "total_bytes",
            reason: "must be non-zero",
        });
    }
    if bytes_used > total_bytes {
        return Err(ParseError::InvalidField {
            field: "bytes_used",
            reason: "exceeds total_bytes",
        });
    }

    Ok(BtrfsDevItem {
        devid,
        total_bytes,
        bytes_used,
        io_align: read_le_u32(data, 24)?,
        io_width: read_le_u32(data, 28)?,
        sector_size: read_le_u32(data, 32)?,
        dev_type: read_le_u64(data, 36)?,
        generation: read_le_u64(data, 44)?,
        start_offset: read_le_u64(data, 52)?,
        dev_group: read_le_u32(data, 60)?,
        seek_speed: data[64],
        bandwidth: data[65],
        uuid: read_fixed::<16>(data, 66)?,
        fsid: read_fixed::<16>(data, 82)?,
    })
}

// ── CHUNK_ITEM / DEV_EXTENT / DEV_ITEM serialization (bd-a136s) ─────────────
//
// Writers for the three on-disk structures a chunk allocation must create. The
// crate has carried parsers for all three since mount was read-only; growing a
// filesystem needs the other direction.
//
// ⚠️ EVERY WRITER HERE VALIDATES WHAT ITS PARSER VALIDATES, and refuses rather
// than emitting bytes its own parser would reject. That is not defensive
// styling: these bytes are judged by `btrfs check` and by the kernel's mount
// path, where a malformed chunk is not a parse error but an unmountable
// filesystem. A serializer that can produce input its own parser rejects is a
// silent corruption generator, so the round-trip is a type-level property here,
// enforced by refusal.

/// Byte length of a serialized `btrfs_dev_extent`.
pub const BTRFS_DEV_EXTENT_SIZE: usize = 48;

/// Key type of a `DEV_EXTENT` item — a device-tree record of which physical
/// range of a device backs which chunk. Its key is
/// `(objectid = devid, type = DEV_EXTENT, offset = physical start)`.
pub const BTRFS_DEV_EXTENT_KEY: u8 = 204;

/// Key type of a `DEV_ITEM`, which lives under objectid
/// [`BTRFS_DEV_ITEMS_OBJECTID`] in the chunk tree.
pub const BTRFS_DEV_ITEM_KEY: u8 = 216;

/// Objectid the chunk tree files `DEV_ITEM`s under.
pub const BTRFS_DEV_ITEMS_OBJECTID: u64 = 1;

/// The reverse map of a chunk: the physical range on one device that backs it.
///
/// A chunk's stripes say "this logical range lives at this physical offset on
/// device N"; the `DEV_EXTENT` says the same thing filed under the device, and
/// `btrfs check` cross-checks the two. Allocating a chunk without writing the
/// matching dev extents produces exactly the "chunk ... is not found in dev
/// extent" complaint, so the two are written together or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsDevExtent {
    /// Objectid of the tree owning the chunk (always the chunk tree, 3).
    pub chunk_tree: u64,
    /// Objectid of the chunk this extent backs (always
    /// `BTRFS_FIRST_CHUNK_TREE_OBJECTID`).
    pub chunk_objectid: u64,
    /// Logical start of the chunk this extent backs.
    pub chunk_offset: u64,
    /// Length of the physical range.
    pub length: u64,
    /// UUID of the chunk tree.
    pub chunk_tree_uuid: [u8; 16],
}

impl BtrfsDevExtent {
    /// Serialize into the 48-byte on-disk form.
    ///
    /// # Errors
    /// Returns [`ParseError::InvalidField`] for a zero `length`, which would
    /// describe a device extent backing nothing, and
    /// [`ParseError::InsufficientData`] if `buf` is too short.
    pub fn write_to_bytes(&self, buf: &mut [u8]) -> Result<(), ParseError> {
        if buf.len() < BTRFS_DEV_EXTENT_SIZE {
            return Err(ParseError::InsufficientData {
                needed: BTRFS_DEV_EXTENT_SIZE,
                offset: 0,
                actual: buf.len(),
            });
        }
        if self.length == 0 {
            return Err(ParseError::InvalidField {
                field: "dev_extent_length",
                reason: "must be non-zero",
            });
        }
        buf[0..8].copy_from_slice(&self.chunk_tree.to_le_bytes());
        buf[8..16].copy_from_slice(&self.chunk_objectid.to_le_bytes());
        buf[16..24].copy_from_slice(&self.chunk_offset.to_le_bytes());
        buf[24..32].copy_from_slice(&self.length.to_le_bytes());
        buf[32..48].copy_from_slice(&self.chunk_tree_uuid);
        Ok(())
    }

    /// Serialize into a fresh 48-byte vector.
    ///
    /// # Errors
    /// As [`Self::write_to_bytes`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, ParseError> {
        let mut buf = vec![0_u8; BTRFS_DEV_EXTENT_SIZE];
        self.write_to_bytes(&mut buf)?;
        Ok(buf)
    }
}

/// Parse a `DEV_EXTENT` item from raw leaf data.
///
/// # Errors
/// Returns [`ParseError::InsufficientData`] if `data` is shorter than 48 bytes,
/// or [`ParseError::InvalidField`] for a zero length.
pub fn parse_dev_extent(data: &[u8]) -> Result<BtrfsDevExtent, ParseError> {
    if data.len() < BTRFS_DEV_EXTENT_SIZE {
        return Err(ParseError::InsufficientData {
            needed: BTRFS_DEV_EXTENT_SIZE,
            offset: 0,
            actual: data.len(),
        });
    }
    let length = read_le_u64(data, 24)?;
    if length == 0 {
        return Err(ParseError::InvalidField {
            field: "dev_extent_length",
            reason: "must be non-zero",
        });
    }
    Ok(BtrfsDevExtent {
        chunk_tree: read_le_u64(data, 0)?,
        chunk_objectid: read_le_u64(data, 8)?,
        chunk_offset: read_le_u64(data, 16)?,
        length,
        chunk_tree_uuid: read_fixed::<16>(data, 32)?,
    })
}

impl BtrfsDevItem {
    /// Serialize into the 98-byte on-disk form.
    ///
    /// # Errors
    /// Mirrors [`parse_dev_item`]'s invariants exactly — zero `devid`, zero
    /// `total_bytes`, or `bytes_used` exceeding `total_bytes` are refused, the
    /// last being the one a chunk allocation can actually get wrong: growing the
    /// filesystem must raise `bytes_used` by the chunk's device footprint, and
    /// letting it pass `total_bytes` would claim more of the device than exists.
    pub fn write_to_bytes(&self, buf: &mut [u8]) -> Result<(), ParseError> {
        if buf.len() < BTRFS_DEV_ITEM_SIZE {
            return Err(ParseError::InsufficientData {
                needed: BTRFS_DEV_ITEM_SIZE,
                offset: 0,
                actual: buf.len(),
            });
        }
        if self.devid == 0 {
            return Err(ParseError::InvalidField {
                field: "devid",
                reason: "must be non-zero",
            });
        }
        if self.total_bytes == 0 {
            return Err(ParseError::InvalidField {
                field: "total_bytes",
                reason: "must be non-zero",
            });
        }
        if self.bytes_used > self.total_bytes {
            return Err(ParseError::InvalidField {
                field: "bytes_used",
                reason: "exceeds total_bytes",
            });
        }
        buf[0..8].copy_from_slice(&self.devid.to_le_bytes());
        buf[8..16].copy_from_slice(&self.total_bytes.to_le_bytes());
        buf[16..24].copy_from_slice(&self.bytes_used.to_le_bytes());
        buf[24..28].copy_from_slice(&self.io_align.to_le_bytes());
        buf[28..32].copy_from_slice(&self.io_width.to_le_bytes());
        buf[32..36].copy_from_slice(&self.sector_size.to_le_bytes());
        buf[36..44].copy_from_slice(&self.dev_type.to_le_bytes());
        buf[44..52].copy_from_slice(&self.generation.to_le_bytes());
        buf[52..60].copy_from_slice(&self.start_offset.to_le_bytes());
        buf[60..64].copy_from_slice(&self.dev_group.to_le_bytes());
        buf[64] = self.seek_speed;
        buf[65] = self.bandwidth;
        buf[66..82].copy_from_slice(&self.uuid);
        buf[82..98].copy_from_slice(&self.fsid);
        Ok(())
    }
}

impl BtrfsChunkEntry {
    /// Bytes this entry occupies in a `sys_chunk_array`: disk key + chunk header
    /// + one stripe per stripe.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE + self.stripes.len() * BTRFS_STRIPE_SIZE
    }

    /// Bytes this chunk occupies as a `CHUNK_ITEM` leaf VALUE — the same layout
    /// without the leading disk key, because in the chunk tree the key is the
    /// item's own key rather than embedded in its value. The `sys_chunk_array`
    /// is the only place the key is inline, which is why there are two forms.
    #[must_use]
    pub fn item_len(&self) -> usize {
        BTRFS_CHUNK_FIXED_SIZE + self.stripes.len() * BTRFS_STRIPE_SIZE
    }

    /// Validate exactly what [`parse_sys_chunk_array`] validates.
    ///
    /// # Errors
    /// Returns [`ParseError::InvalidField`] on a stripe count that disagrees
    /// with the stripe vector, a zero length / stripe_len / devid, more than one
    /// RAID profile bit, or a key that is not a `CHUNK_ITEM` under the first
    /// chunk-tree objectid.
    fn validate(&self) -> Result<(), ParseError> {
        // `num_stripes` and `stripes` can disagree, and silently writing
        // `stripes.len()` over the field would hide the caller's bug in a
        // structure nothing reads back until mount. Refuse instead.
        if usize::from(self.num_stripes) != self.stripes.len() {
            return Err(ParseError::InvalidField {
                field: "num_stripes",
                reason: "disagrees with the stripe list",
            });
        }
        if self.num_stripes == 0 {
            return Err(ParseError::InvalidField {
                field: "num_stripes",
                reason: "chunk must have at least one stripe",
            });
        }
        if self.length == 0 {
            return Err(ParseError::InvalidField {
                field: "chunk_length",
                reason: "chunk has zero length",
            });
        }
        if self.stripe_len == 0 {
            return Err(ParseError::InvalidField {
                field: "stripe_len",
                reason: "chunk has zero stripe length",
            });
        }
        if (self.chunk_type & chunk_type_flags::RAID_MASK).count_ones() > 1 {
            return Err(ParseError::InvalidField {
                field: "chunk_type",
                reason: "multiple RAID profiles set",
            });
        }
        if self.stripes.iter().any(|stripe| stripe.devid == 0) {
            return Err(ParseError::InvalidField {
                field: "stripe_devid",
                reason: "must be non-zero",
            });
        }
        Ok(())
    }

    /// Serialize the chunk body — header + stripes, no key — as a `CHUNK_ITEM`
    /// leaf value.
    ///
    /// # Errors
    /// As [`Self::validate`].
    pub fn to_item_bytes(&self) -> Result<Vec<u8>, ParseError> {
        self.validate()?;
        let mut buf = Vec::with_capacity(self.item_len());
        buf.extend_from_slice(&self.length.to_le_bytes());
        buf.extend_from_slice(&self.owner.to_le_bytes());
        buf.extend_from_slice(&self.stripe_len.to_le_bytes());
        buf.extend_from_slice(&self.chunk_type.to_le_bytes());
        buf.extend_from_slice(&self.io_align.to_le_bytes());
        buf.extend_from_slice(&self.io_width.to_le_bytes());
        buf.extend_from_slice(&self.sector_size.to_le_bytes());
        buf.extend_from_slice(&self.num_stripes.to_le_bytes());
        buf.extend_from_slice(&self.sub_stripes.to_le_bytes());
        for stripe in &self.stripes {
            buf.extend_from_slice(&stripe.devid.to_le_bytes());
            buf.extend_from_slice(&stripe.offset.to_le_bytes());
            buf.extend_from_slice(&stripe.dev_uuid);
        }
        Ok(buf)
    }

    /// Serialize as a `sys_chunk_array` entry: inline disk key followed by the
    /// chunk body.
    ///
    /// # Errors
    /// As [`Self::validate`], plus a key that `parse_sys_chunk_array` would
    /// reject — the array is read by the KERNEL before any tree is available, so
    /// a bad key here is an unmountable filesystem rather than a bad lookup.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ParseError> {
        if self.key.item_type != BTRFS_CHUNK_ITEM_KEY {
            return Err(ParseError::InvalidField {
                field: "sys_chunk_key_type",
                reason: "expected CHUNK_ITEM_KEY",
            });
        }
        if self.key.objectid != BTRFS_FIRST_CHUNK_TREE_OBJECTID {
            return Err(ParseError::InvalidField {
                field: "sys_chunk_key_objectid",
                reason: "expected first chunk tree objectid",
            });
        }
        let body = self.to_item_bytes()?;
        let mut buf = Vec::with_capacity(self.encoded_len());
        buf.extend_from_slice(&self.key.objectid.to_le_bytes());
        buf.push(self.key.item_type);
        buf.extend_from_slice(&self.key.offset.to_le_bytes());
        buf.extend_from_slice(&body);
        Ok(buf)
    }
}

impl BtrfsSuperblock {
    /// Append a SYSTEM chunk to the `sys_chunk_array` (bd-a136s).
    ///
    /// The kernel bootstraps the chunk tree from this array alone: before any
    /// tree is readable it must already be able to map the chunk tree's own
    /// logical address to a physical one. So a newly allocated SYSTEM chunk that
    /// never reaches this array leaves a filesystem that mounts today, from the
    /// old array, and fails the moment the chunk tree grows into the new chunk.
    ///
    /// Only system chunks belong here, and that is enforced rather than assumed.
    /// The array is 2048 bytes TOTAL for the life of the filesystem, so spending
    /// any of it on a metadata or data chunk — which live in the chunk tree and
    /// are found by walking it — is not merely redundant, it consumes a resource
    /// that cannot be reclaimed without a rewrite.
    ///
    /// # Errors
    /// Returns [`ParseError::InvalidField`] when the entry is not a system chunk,
    /// when the array has no room, or when the entry itself will not serialize.
    ///
    /// ⚠️ THE FULL-ARRAY CASE MUST REFUSE, and this is why it is a hard error
    /// rather than a best-effort append: [`Self::to_bytes`] clamps the array with
    /// `.min(BTRFS_SYS_CHUNK_ARRAY_MAX)`, so an oversized array is silently
    /// TRUNCATED on the way to disk — mid-entry, since entries are 97+ bytes and
    /// nothing aligns them to the limit. That produces a superblock whose array
    /// ends in a partial chunk, which is an unmountable filesystem rather than a
    /// dropped chunk. Refusing here is what keeps that path unreachable.
    pub fn append_sys_chunk_entry(&mut self, entry: &BtrfsChunkEntry) -> Result<(), ParseError> {
        if entry.chunk_type & chunk_type_flags::BTRFS_BLOCK_GROUP_SYSTEM == 0 {
            return Err(ParseError::InvalidField {
                field: "sys_chunk_array",
                reason: "only SYSTEM chunks belong in the superblock chunk array",
            });
        }
        let bytes = entry.to_bytes()?;
        let new_len = self.sys_chunk_array.len().checked_add(bytes.len()).ok_or(
            ParseError::InvalidField {
                field: "sys_chunk_array",
                reason: "array length overflow",
            },
        )?;
        if new_len > BTRFS_SYS_CHUNK_ARRAY_MAX {
            return Err(ParseError::InvalidField {
                field: "sys_chunk_array",
                reason: "no room for another system chunk",
            });
        }
        self.sys_chunk_array.extend_from_slice(&bytes);
        // `sys_chunk_array_size` is a SEPARATE field from the array itself, and
        // leaving it stale would make the in-memory superblock disagree with its
        // own array. `to_bytes` derives the on-disk size field from the array's
        // length so the written superblock would still be right, which is
        // exactly what makes a stale field here easy to miss: only a reader of
        // the parsed struct sees it. `new_len` is already bounded by
        // `BTRFS_SYS_CHUNK_ARRAY_MAX`, so the conversion cannot fail.
        self.sys_chunk_array_size =
            u32::try_from(new_len).map_err(|_| ParseError::IntegerConversion {
                field: "sys_chunk_array_size",
            })?;
        Ok(())
    }

    /// Bytes still free in the `sys_chunk_array`.
    ///
    /// A caller sizing a system chunk needs this BEFORE it allocates: the chunk
    /// is useless if it cannot be recorded, and by then the space is committed.
    #[must_use]
    pub fn sys_chunk_array_free(&self) -> usize {
        BTRFS_SYS_CHUNK_ARRAY_MAX.saturating_sub(self.sys_chunk_array.len())
    }
}

// ── Device space accounting for chunk allocation (bd-a136s) ────────────────

/// The physical ranges of one device that existing chunks already occupy,
/// sorted and coalesced.
///
/// Allocating a new chunk means choosing a physical offset on a device that no
/// existing chunk covers. Getting that wrong does not fail loudly — it writes a
/// new chunk on top of a live one — so the derivation refuses every layout it
/// does not model exactly rather than approximating one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceOccupancy {
    ranges: Vec<(u64, u64)>,
}

impl DeviceOccupancy {
    /// Derive the occupied physical ranges of device `devid` from the chunk map.
    ///
    /// # Errors
    /// Returns [`ParseError::InvalidField`] for any chunk whose profile this does
    /// not model — every STRIPED profile (RAID0/10/5/6), where a stripe covers a
    /// FRACTION of the chunk length that depends on the profile and the stripe
    /// count. Assuming the mirror rule for those would understate each stripe's
    /// physical footprint and hand out space that is in use, so they are refused
    /// until they are modelled. Mirror profiles (Single, DUP, RAID1, RAID1C3,
    /// RAID1C4) all place a full `length` at every stripe, which is the case a
    /// single-device filesystem needs.
    pub fn from_chunks(devid: u64, chunks: &[BtrfsChunkEntry]) -> Result<Self, ParseError> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for chunk in chunks {
            let profile = BtrfsRaidProfile::from_chunk_type(chunk.chunk_type);
            match profile {
                BtrfsRaidProfile::Single
                | BtrfsRaidProfile::Dup
                | BtrfsRaidProfile::Raid1
                | BtrfsRaidProfile::Raid1C3
                | BtrfsRaidProfile::Raid1C4 => {}
                BtrfsRaidProfile::Raid0
                | BtrfsRaidProfile::Raid10
                | BtrfsRaidProfile::Raid5
                | BtrfsRaidProfile::Raid6 => {
                    return Err(ParseError::InvalidField {
                        field: "chunk_type",
                        reason: "striped profile: per-stripe physical length not modelled",
                    });
                }
            }
            for stripe in &chunk.stripes {
                if stripe.devid != devid {
                    continue;
                }
                // Validated, not stored: a stripe whose physical range overflows
                // the address space cannot be reasoned about, and treating it as
                // absent would make its bytes look free.
                stripe
                    .offset
                    .checked_add(chunk.length)
                    .ok_or(ParseError::InvalidField {
                        field: "stripe_offset",
                        reason: "physical range overflow",
                    })?;
                ranges.push((stripe.offset, chunk.length));
            }
        }
        ranges.sort_unstable();
        Ok(Self {
            ranges: coalesce_device_ranges(ranges),
        })
    }

    /// The occupied ranges, sorted by start and non-overlapping.
    #[must_use]
    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    /// Total occupied bytes on the device.
    #[must_use]
    pub fn occupied_bytes(&self) -> u64 {
        self.ranges
            .iter()
            .fold(0_u64, |total, (_, len)| total.saturating_add(*len))
    }

    /// The largest contiguous free run at or above `min_offset` and below
    /// `dev_total_bytes`.
    ///
    /// This is what a chunk SIZING decision needs: [`Self::find_free`] answers
    /// "does this length fit and where", but a sizing policy has to clamp its
    /// target to what the device can actually give before it has a length to ask
    /// about.
    ///
    /// The two must agree, and their agreement is a test: `find_free(n)` returns
    /// `Some` exactly when `largest_free_run() >= n`. They walk the same ranges
    /// with the same bounds, so a divergence means one of them has a bound the
    /// other does not — which is how a sizing policy ends up choosing a length
    /// that then cannot be placed.
    #[must_use]
    pub fn largest_free_run(&self, min_offset: u64, dev_total_bytes: u64) -> u64 {
        let mut cursor = min_offset;
        let mut best = 0_u64;
        for &(start, len) in &self.ranges {
            let Some(end) = start.checked_add(len) else {
                return best;
            };
            if end <= cursor {
                continue;
            }
            if start > cursor {
                // Clamped to the device end so a chunk recorded past it — a
                // corrupt or shrunk device — cannot inflate the run below it.
                best = best.max(start.min(dev_total_bytes).saturating_sub(cursor));
            }
            cursor = cursor.max(end);
        }
        best.max(dev_total_bytes.saturating_sub(cursor))
    }

    /// Lowest physical offset at or above `min_offset` where `length` contiguous
    /// bytes fit below `dev_total_bytes`, or `None` when the device has no such
    /// gap.
    ///
    /// `min_offset` fences off the device's reserved head — the superblock copies
    /// and the bootstrap region — which no chunk may overlap. `None` is the
    /// honest answer for "this device is full", and is what must turn into the
    /// caller's decision to fail rather than into a smaller chunk: a chunk
    /// shorter than asked for is a different allocation, not a fallback.
    #[must_use]
    pub fn find_free(&self, length: u64, min_offset: u64, dev_total_bytes: u64) -> Option<u64> {
        if length == 0 {
            return None;
        }
        let mut cursor = min_offset;
        for &(start, len) in &self.ranges {
            let end = start.checked_add(len)?;
            if end <= cursor {
                continue;
            }
            if start >= cursor {
                let gap = start.checked_sub(cursor)?;
                // The device bound is checked here too, not only on the tail: a
                // chunk that already runs past `dev_total_bytes` (a corrupt or
                // shrunk device) must not make the gap below it look usable.
                if gap >= length && cursor.checked_add(length)? <= dev_total_bytes {
                    return Some(cursor);
                }
            }
            cursor = cursor.max(end);
        }
        // The tail past the last occupied range.
        let tail_end = cursor.checked_add(length)?;
        if tail_end <= dev_total_bytes {
            Some(cursor)
        } else {
            None
        }
    }
}

/// Physical offsets of the btrfs superblock copies, in device bytes.
///
/// btrfs writes a mirror only where the device actually covers the offset, so a
/// small device has fewer than three.
///
/// ⚠️ PROVENANCE: these are not in the UAPI headers — they live in
/// `fs/btrfs/ctree.h` (`BTRFS_SUPER_MIRROR_MAX`, `BTRFS_SUPER_MIRROR_SHIFT`) and
/// are not verifiable on this box. They are corroborated by TWO independent
/// copies already in this workspace that agree with each other and with these:
/// `ffs-repair/src/scrub.rs` (`BTRFS_SUPER_MIRROR_OFFSETS`) and
/// `ffs-cli/src/cmd_repair.rs` (`btrfs_super_mirror_offsets`). A third copy is a
/// smell; deduplicating it means editing two crates that are not this change's
/// subject, so it is filed rather than done here.
pub const BTRFS_SUPER_MIRROR_OFFSETS: [u64; 3] = [
    BTRFS_SUPER_INFO_OFFSET as u64, // 64 KiB — primary
    0x0400_0000,                    // 64 MiB
    0x40_0000_0000,                 // 256 GiB
];

impl DeviceOccupancy {
    /// Mark `[start, start + len)` as occupied even though no chunk covers it.
    ///
    /// Re-sorts and re-coalesces, because [`Self::find_free`] walks the ranges
    /// assuming they are disjoint and ascending and a reservation can land
    /// anywhere.
    pub fn reserve(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.ranges.push((start, len));
        self.ranges.sort_unstable();
        let merged = std::mem::take(&mut self.ranges);
        self.ranges = coalesce_device_ranges(merged);
    }

    /// Fence off every superblock copy this device is large enough to carry.
    ///
    /// ⚠️ A CHUNK PLACED OVER A SUPERBLOCK MIRROR IS AN UNMOUNTABLE FILESYSTEM,
    /// and it fails in the worst possible way: the image mounts and works until
    /// the kernel next writes that mirror, at which point 4 KiB in the middle of
    /// a live chunk is overwritten with a superblock — or our chunk write
    /// destroys the mirror and `btrfs check` reports a superblock that will not
    /// validate. Nothing about the chunk map records that these bytes are
    /// special, so an allocator that only consults the chunk map WILL hand them
    /// out; kernel btrfs solves the same problem by excluding the super stripes
    /// from every block group's free space.
    ///
    /// The primary at 64 KiB is normally below the reserved head a caller passes
    /// as `min_offset`, but it is reserved anyway rather than assumed: the head
    /// is a caller's parameter and this is a property of the format.
    pub fn reserve_superblock_mirrors(&mut self, device_total_bytes: u64) {
        let size = BTRFS_SUPER_INFO_SIZE as u64;
        for offset in BTRFS_SUPER_MIRROR_OFFSETS {
            let Some(end) = offset.checked_add(size) else {
                continue;
            };
            // btrfs writes a mirror only where the device covers it in full, so
            // a partially covered offset is not a mirror and must not be fenced
            // — fencing it would lose real space on every small device.
            if end <= device_total_bytes {
                self.reserve(offset, size);
            }
        }
    }
}

/// Merge sorted, possibly overlapping physical ranges into disjoint ones.
///
/// Mirror profiles put two stripes of the SAME chunk on one device (DUP), and
/// nothing forbids two chunks from abutting, so the input can touch or overlap.
/// `find_free` walks the list assuming it is disjoint and ascending, which is
/// why this runs first.
fn coalesce_device_ranges(sorted: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (start, len) in sorted {
        if len == 0 {
            continue;
        }
        let Some(end) = start.checked_add(len) else {
            // A range that overflows the address space cannot be represented;
            // keeping it out of the map would make its bytes look free, so clamp
            // it to the end of the space instead.
            merged.push((start, u64::MAX - start));
            continue;
        };
        match merged.last_mut() {
            Some((prev_start, prev_len)) if start <= prev_start.saturating_add(*prev_len) => {
                let prev_end = prev_start.saturating_add(*prev_len);
                if end > prev_end {
                    *prev_len = end - *prev_start;
                }
            }
            _ => merged.push((start, len)),
        }
    }
    merged
}

// ── Tree node types ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsKey {
    pub objectid: u64,
    pub item_type: u8,
    pub offset: u64,
}

fn btrfs_key_cmp(lhs: &BtrfsKey, rhs: &BtrfsKey) -> Ordering {
    lhs.objectid
        .cmp(&rhs.objectid)
        .then_with(|| lhs.item_type.cmp(&rhs.item_type))
        .then_with(|| lhs.offset.cmp(&rhs.offset))
}

fn validate_next_key(
    previous: Option<BtrfsKey>,
    current: BtrfsKey,
    field: &'static str,
    reason: &'static str,
) -> Result<(), ParseError> {
    if let Some(previous) = previous
        && btrfs_key_cmp(&previous, &current) != Ordering::Less
    {
        return Err(ParseError::InvalidField { field, reason });
    }
    Ok(())
}

fn parse_ordered_key(
    block: &[u8],
    base: usize,
    previous_key: &mut Option<BtrfsKey>,
    field: &'static str,
    reason: &'static str,
) -> Result<BtrfsKey, ParseError> {
    let key = BtrfsKey {
        objectid: read_le_u64(block, base)?,
        item_type: block[base + 8],
        offset: read_le_u64(block, base + 9)?,
    };
    validate_next_key(*previous_key, key, field, reason)?;
    *previous_key = Some(key);
    Ok(key)
}

fn checked_item_table_end(
    nritems: usize,
    item_size: usize,
    field: &'static str,
) -> Result<usize, ParseError> {
    let item_table_bytes = nritems
        .checked_mul(item_size)
        .ok_or(ParseError::InvalidField {
            field,
            reason: "overflow",
        })?;
    BTRFS_HEADER_SIZE
        .checked_add(item_table_bytes)
        .ok_or(ParseError::InvalidField {
            field,
            reason: "overflow",
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsHeader {
    pub csum: [u8; 32],
    pub fsid: [u8; 16],
    pub bytenr: u64,
    pub flags: u64,
    pub chunk_tree_uuid: [u8; 16],
    pub generation: u64,
    pub owner: u64,
    pub nritems: u32,
    pub level: u8,
}

impl BtrfsHeader {
    pub fn parse_from_block(block: &[u8]) -> Result<Self, ParseError> {
        if block.len() < BTRFS_HEADER_SIZE {
            return Err(ParseError::InsufficientData {
                needed: BTRFS_HEADER_SIZE,
                offset: 0,
                actual: block.len(),
            });
        }

        Ok(Self {
            csum: read_fixed::<32>(block, 0x00)?,
            fsid: read_fixed::<16>(block, 0x20)?,
            bytenr: read_le_u64(block, 0x30)?,
            flags: read_le_u64(block, 0x38)?,
            chunk_tree_uuid: read_fixed::<16>(block, 0x40)?,
            generation: read_le_u64(block, 0x50)?,
            owner: read_le_u64(block, 0x58)?,
            nritems: read_le_u32(block, 0x60)?,
            level: block[0x64],
        })
    }

    /// Validate the header against the block it was parsed from.
    ///
    /// Checks:
    /// - `bytenr` matches `expected_bytenr` (if provided).
    /// - `nritems` fits within the block, considering item size (leaf vs internal).
    /// - `level` does not exceed `BTRFS_MAX_LEVEL`.
    pub fn validate(
        &self,
        block_size: usize,
        expected_bytenr: Option<u64>,
    ) -> Result<(), ParseError> {
        if let Some(expected) = expected_bytenr
            && self.bytenr != expected
        {
            return Err(ParseError::InvalidField {
                field: "bytenr",
                reason: "header bytenr does not match expected",
            });
        }

        if self.level > BTRFS_MAX_LEVEL {
            return Err(ParseError::InvalidField {
                field: "level",
                reason: "exceeds maximum tree depth",
            });
        }

        let payload_space = block_size.saturating_sub(BTRFS_HEADER_SIZE);
        let item_size = if self.level == 0 {
            BTRFS_ITEM_SIZE
        } else {
            BTRFS_KEY_PTR_SIZE
        };
        let max_items = payload_space / item_size;
        let nritems = usize::try_from(self.nritems)
            .map_err(|_| ParseError::IntegerConversion { field: "nritems" })?;

        if nritems > max_items {
            return Err(ParseError::InvalidField {
                field: "nritems",
                reason: "item count exceeds block capacity",
            });
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsItem {
    pub key: BtrfsKey,
    /// Absolute byte offset of this item's payload within the block.
    ///
    /// On disk, btrfs leaf item offsets are stored relative to the 101-byte
    /// leaf header. The parser normalizes them to absolute block offsets so
    /// callers can slice payload bytes directly.
    pub data_offset: u32,
    pub data_size: u32,
}

/// An internal (non-leaf) node item: a key paired with a child block pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsKeyPtr {
    pub key: BtrfsKey,
    pub blockptr: u64,
    pub generation: u64,
}

/// A u64 mask with bits `[lo, hi)` set (`0 <= lo < hi <= 64`).
#[inline]
fn word_range_mask(lo: usize, hi: usize) -> u64 {
    let high = if hi >= 64 {
        u64::MAX
    } else {
        (1_u64 << hi) - 1
    };
    let low = (1_u64 << lo) - 1;
    high & !low
}

/// Test whether byte range `[start, end)` intersects any already-set bit in the
/// coverage bitset; if it does not, set the range and return `false`. Returns
/// `true` on the first intersection without mutating the bitset. `start < end`
/// and the range must lie within `bits.len() * 64`.
fn payload_range_collides(bits: &mut [u64], start: usize, end: usize) -> bool {
    let first_word = start / 64;
    let last_word = (end - 1) / 64;
    let first_mask = word_range_mask(start % 64, 64);
    let last_mask = word_range_mask(0, (end - 1) % 64 + 1);

    if first_word == last_word {
        let mask = first_mask & last_mask;
        if bits[first_word] & mask != 0 {
            return true;
        }
        bits[first_word] |= mask;
        return false;
    }

    // Check every covered word before mutating any, so a collision leaves the
    // bitset untouched (the caller errors out immediately).
    if bits[first_word] & first_mask != 0 || bits[last_word] & last_mask != 0 {
        return true;
    }
    if bits[first_word + 1..last_word].iter().any(|&w| w != 0) {
        return true;
    }

    bits[first_word] |= first_mask;
    bits[last_word] |= last_mask;
    for word in &mut bits[first_word + 1..last_word] {
        *word = u64::MAX;
    }
    false
}

fn seed_payload_coverage_from_items(
    bits: &mut [u64],
    items: &[BtrfsItem],
) -> Result<(), ParseError> {
    for item in items {
        let size = usize::try_from(item.data_size)
            .map_err(|_| ParseError::IntegerConversion { field: "item_size" })?;
        if size == 0 {
            continue;
        }
        let start =
            usize::try_from(item.data_offset).map_err(|_| ParseError::IntegerConversion {
                field: "item_offset",
            })?;
        let end = start.checked_add(size).ok_or(ParseError::InvalidField {
            field: "item_offset",
            reason: "overflow",
        })?;
        if payload_range_collides(bits, start, end) {
            return Err(ParseError::InvalidField {
                field: "item_offset",
                reason: "item payload overlaps another item",
            });
        }
    }
    Ok(())
}

pub fn parse_leaf_items(block: &[u8]) -> Result<(BtrfsHeader, Vec<BtrfsItem>), ParseError> {
    let header = BtrfsHeader::parse_from_block(block)?;
    if header.level != 0 {
        return Err(ParseError::InvalidField {
            field: "level",
            reason: "expected leaf level 0",
        });
    }

    header.validate(block.len(), None)?;

    let nritems = usize::try_from(header.nritems)
        .map_err(|_| ParseError::IntegerConversion { field: "nritems" })?;

    let items_end = checked_item_table_end(nritems, BTRFS_ITEM_SIZE, "items")?;

    if block.len() < items_end {
        return Err(ParseError::InsufficientData {
            needed: items_end,
            offset: BTRFS_HEADER_SIZE,
            actual: block.len().saturating_sub(BTRFS_HEADER_SIZE),
        });
    }

    // Kernel-written leaves pack payloads monotonically downward from the block
    // end. Track that canonical shape with O(1) state and lazily allocate the
    // byte-granular coverage bitset only if a noncanonical payload order appears.
    // The fallback replays already accepted items into the same exact bitset
    // checker, so arbitrary valid/invalid leaves keep the old overlap semantics.
    let mut payload_coverage: Option<Vec<u64>> = None;
    let mut lowest_payload_start = block.len();
    let mut items: Vec<BtrfsItem> = Vec::with_capacity(nritems);
    let mut previous_key = None;
    let item_table = &block[BTRFS_HEADER_SIZE..items_end];
    let (item_rows, _) = item_table.as_chunks::<BTRFS_ITEM_SIZE>();
    for item in item_rows {
        let key = parse_ordered_key(
            item,
            0,
            &mut previous_key,
            "item_key",
            "leaf item keys not strictly increasing",
        )?;

        // On disk, leaf payload offsets are relative to the leaf header. Normalize
        // them to absolute block offsets for callers.
        let raw_data_offset = read_le_u32(item, 17)?;
        let header_size =
            u32::try_from(BTRFS_HEADER_SIZE).map_err(|_| ParseError::IntegerConversion {
                field: "header_size",
            })?;
        let data_offset =
            raw_data_offset
                .checked_add(header_size)
                .ok_or(ParseError::InvalidField {
                    field: "item_offset",
                    reason: "overflow",
                })?;
        let data_size = read_le_u32(item, 21)?;

        let data_offset_usize =
            usize::try_from(data_offset).map_err(|_| ParseError::IntegerConversion {
                field: "item_offset",
            })?;
        let data_size_usize = usize::try_from(data_size)
            .map_err(|_| ParseError::IntegerConversion { field: "item_size" })?;
        if data_offset_usize < items_end {
            return Err(ParseError::InvalidField {
                field: "item_offset",
                reason: "item payload overlaps header/item table",
            });
        }
        let data_end =
            data_offset_usize
                .checked_add(data_size_usize)
                .ok_or(ParseError::InvalidField {
                    field: "item_offset",
                    reason: "overflow",
                })?;

        if data_end > block.len() {
            return Err(ParseError::InvalidField {
                field: "item_offset",
                reason: "item points outside block",
            });
        }

        if data_size_usize > 0 {
            if let Some(coverage) = payload_coverage.as_mut() {
                if payload_range_collides(coverage, data_offset_usize, data_end) {
                    return Err(ParseError::InvalidField {
                        field: "item_offset",
                        reason: "item payload overlaps another item",
                    });
                }
            } else if data_end <= lowest_payload_start {
                lowest_payload_start = data_offset_usize;
            } else {
                let mut coverage = vec![0_u64; block.len().div_ceil(64)];
                seed_payload_coverage_from_items(&mut coverage, &items)?;
                if payload_range_collides(&mut coverage, data_offset_usize, data_end) {
                    return Err(ParseError::InvalidField {
                        field: "item_offset",
                        reason: "item payload overlaps another item",
                    });
                }
                payload_coverage = Some(coverage);
            }
        }

        items.push(BtrfsItem {
            key,
            data_offset,
            data_size,
        });
    }

    Ok((header, items))
}

/// Parse a btrfs internal (non-leaf) node, returning the header and key-pointer items.
///
/// Internal nodes (level > 0) contain `btrfs_key_ptr` entries that point
/// to child blocks. Each entry is 33 bytes: key (17) + blockptr (8) + generation (8).
pub fn parse_internal_items(block: &[u8]) -> Result<(BtrfsHeader, Vec<BtrfsKeyPtr>), ParseError> {
    let header = BtrfsHeader::parse_from_block(block)?;
    if header.level == 0 {
        return Err(ParseError::InvalidField {
            field: "level",
            reason: "expected internal node (level > 0)",
        });
    }

    header.validate(block.len(), None)?;

    let nritems = usize::try_from(header.nritems)
        .map_err(|_| ParseError::IntegerConversion { field: "nritems" })?;

    let table_end = checked_item_table_end(nritems, BTRFS_KEY_PTR_SIZE, "key_ptrs")?;

    if block.len() < table_end {
        return Err(ParseError::InsufficientData {
            needed: table_end,
            offset: BTRFS_HEADER_SIZE,
            actual: block.len().saturating_sub(BTRFS_HEADER_SIZE),
        });
    }

    let mut ptrs = Vec::with_capacity(nritems);
    let mut previous_key = None;
    let key_ptr_table = &block[BTRFS_HEADER_SIZE..table_end];
    let (key_ptr_rows, _) = key_ptr_table.as_chunks::<BTRFS_KEY_PTR_SIZE>();
    for key_ptr in key_ptr_rows {
        let key = parse_ordered_key(
            key_ptr,
            0,
            &mut previous_key,
            "key_ptrs.key",
            "internal item keys not strictly increasing",
        )?;

        let blockptr = read_le_u64(key_ptr, 17)?;
        let generation = read_le_u64(key_ptr, 25)?;

        if blockptr == 0 {
            return Err(ParseError::InvalidField {
                field: "blockptr",
                reason: "child block pointer is zero",
            });
        }

        ptrs.push(BtrfsKeyPtr {
            key,
            blockptr,
            generation,
        });
    }

    Ok((header, ptrs))
}

// ── Checksum verification ───────────────────────────────────────────────────

/// Verify the checksum of a btrfs superblock.
///
/// The checksum covers `region[0x20..BTRFS_SUPER_INFO_SIZE]` (everything after the
/// 32-byte `csum` field) and is stored little-endian at the front of that field, at
/// the width its algorithm produces. The algorithm is named by the superblock's own
/// `csum_type` at `0xC4`, so this function reads it rather than taking it.
///
/// CRC32C (0) and XXHASH64 (1) are implemented; SHA256 (2) and BLAKE2b (3) are
/// refused rather than verified with the wrong algorithm.
pub fn verify_superblock_checksum(region: &[u8]) -> Result<(), ParseError> {
    if region.len() < BTRFS_SUPER_INFO_SIZE {
        return Err(ParseError::InsufficientData {
            needed: BTRFS_SUPER_INFO_SIZE,
            offset: 0,
            actual: region.len(),
        });
    }

    let csum_type = read_le_u16(region, 0xC4)?;
    validate_supported_csum_type(csum_type)?;

    if !btrfs_checksum_matches(region, &region[0x20..BTRFS_SUPER_INFO_SIZE], csum_type)? {
        return Err(ParseError::InvalidField {
            field: "superblock_csum",
            reason: "superblock checksum mismatch",
        });
    }

    Ok(())
}

/// Verify the checksum of a btrfs tree block (leaf or internal node).
///
/// The checksum covers `block[0x20..block.len()]` (everything after the 32-byte
/// `csum` field in the header) and is stored little-endian at the front of that
/// field, at the width its algorithm produces.
///
/// `csum_type` comes from the superblock at `0xC4` and applies to every tree block
/// in the filesystem. CRC32C (0) and XXHASH64 (1) are implemented; SHA256 (2) and
/// BLAKE2b (3) are refused rather than verified with the wrong algorithm.
pub fn verify_tree_block_checksum(block: &[u8], csum_type: u16) -> Result<(), ParseError> {
    if block.len() < BTRFS_HEADER_SIZE {
        return Err(ParseError::InsufficientData {
            needed: BTRFS_HEADER_SIZE,
            offset: 0,
            actual: block.len(),
        });
    }

    validate_supported_csum_type(csum_type)?;

    if !btrfs_checksum_matches(block, &block[0x20..], csum_type)? {
        return Err(ParseError::InvalidField {
            field: "tree_block_csum",
            reason: "tree block checksum mismatch",
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn set_valid_superblock_device_accounting(sb: &mut [u8]) {
        sb[0x70..0x78].copy_from_slice(&1_000_000_u64.to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&123_456_u64.to_le_bytes());
        sb[0x88..0x90].copy_from_slice(&1_u64.to_le_bytes());
    }

    #[test]
    fn parse_superblock_smoke() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x30..0x38].copy_from_slice(&(BTRFS_SUPER_INFO_OFFSET as u64).to_le_bytes());
        sb[0x48..0x50].copy_from_slice(&9_u64.to_le_bytes());
        sb[0x50..0x58].copy_from_slice(&4096_u64.to_le_bytes());
        sb[0x58..0x60].copy_from_slice(&8192_u64.to_le_bytes());
        sb[0x60..0x68].copy_from_slice(&12288_u64.to_le_bytes());
        sb[0xA4..0xAC].copy_from_slice(&11_u64.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&1_000_000_u64.to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&123_456_u64.to_le_bytes());
        sb[0x80..0x88].copy_from_slice(&6_u64.to_le_bytes());
        sb[0x88..0x90].copy_from_slice(&1_u64.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&65536_u32.to_le_bytes());
        sb[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        sb[0xC6] = 0;
        sb[0xC7] = 1;
        sb[0xC8] = 2;
        sb[BTRFS_SUPER_LABEL_OFFSET..BTRFS_SUPER_LABEL_OFFSET + 3].copy_from_slice(b"ffs");

        let parsed = BtrfsSuperblock::parse_superblock_region(&sb).expect("superblock parse");
        assert_eq!(parsed.magic, BTRFS_MAGIC);
        assert_eq!(parsed.generation, 9);
        assert_eq!(parsed.chunk_root_generation, 11);
        assert_eq!(parsed.sectorsize, 4096);
        assert_eq!(parsed.nodesize, 16384);
        assert_eq!(parsed.csum_type, ffs_types::BTRFS_CSUM_TYPE_CRC32C);
        assert_eq!(parsed.label, "ffs");
    }

    #[test]
    fn superblock_to_bytes_roundtrip_preserves_chunk_root_generation() {
        let sb = BtrfsSuperblock {
            csum: [0; 32],
            fsid: [0x11; 16],
            bytenr: BTRFS_SUPER_INFO_OFFSET as u64,
            flags: 0,
            magic: BTRFS_MAGIC,
            generation: 100,
            root: 0x10000,
            chunk_root: 0x20000,
            chunk_root_generation: 77,
            log_root: 0,
            total_bytes: 1_000_000_000,
            bytes_used: 500_000,
            root_dir_objectid: 6,
            num_devices: 1,
            sectorsize: 4096,
            nodesize: 16384,
            stripesize: 4096,
            compat_flags: 0,
            compat_ro_flags: 0,
            incompat_flags: 0,
            csum_type: ffs_types::BTRFS_CSUM_TYPE_CRC32C,
            root_level: 0,
            chunk_root_level: 1,
            log_root_level: 0,
            label: "testfs".to_string(),
            sys_chunk_array_size: 0,
            sys_chunk_array: vec![],
        };
        let serialized = sb.to_bytes().expect("superblock serializes");
        assert_eq!(serialized.len(), BTRFS_SUPER_INFO_SIZE);

        verify_superblock_checksum(&serialized).expect("checksum valid");
        let parsed =
            BtrfsSuperblock::parse_superblock_region(&serialized).expect("roundtrip parse");
        assert_eq!(parsed.fsid, sb.fsid);
        assert_eq!(parsed.generation, sb.generation);
        assert_eq!(parsed.root, sb.root);
        assert_eq!(parsed.chunk_root, sb.chunk_root);
        assert_eq!(parsed.chunk_root_generation, sb.chunk_root_generation);
        assert_eq!(
            u64::from_le_bytes(serialized[0xA4..0xAC].try_into().expect("chunk root gen")),
            sb.chunk_root_generation
        );
        assert_eq!(parsed.sectorsize, sb.sectorsize);
        assert_eq!(parsed.nodesize, sb.nodesize);
        assert_eq!(parsed.label, sb.label);
    }

    /// A log commit must leave the ROOT TREE's description alone (bd-jhuob).
    ///
    /// Both halves of this were kernel-refusal findings, not review comments: a
    /// rebuilt superblock zeroed `dev_item` (open_ctree -22), and once that was
    /// fixed, an advanced `generation` made the kernel demand transid 14 from a
    /// root tree still at 10 (open_ctree -5). So the assertion that matters here
    /// is the NEGATIVE one — the bytes outside the two log fields are identical.
    #[test]
    fn superblock_tree_log_patch_touches_only_the_log_fields_bd_jhuob() {
        let mut data = vec![0_u8; 4096];
        // Fill with a recognisable pattern so any stray write shows up, then set
        // the fields a log commit is (wrongly) tempted to move.
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = u8::try_from(index % 251).expect("modulo 251 fits u8");
        }
        data[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        data[0x48..0x50].copy_from_slice(&10_u64.to_le_bytes()); // generation
        data[0x78..0x80].copy_from_slice(&100_000_u64.to_le_bytes()); // bytes_used
        data[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        let before = data.clone();

        BtrfsSuperblock::patch_tree_log_commit(&mut data, 0x1F00_0000, 0).unwrap();

        assert_eq!(
            u64::from_le_bytes(data[0x60..0x68].try_into().expect("8 bytes")),
            0x1F00_0000,
            "log_root must be published"
        );
        assert_eq!(data[0xC8], 0, "log_root_level must be published");
        assert_eq!(
            u64::from_le_bytes(data[0x48..0x50].try_into().expect("8 bytes")),
            10,
            "generation describes the root tree, which a log commit does not rewrite"
        );
        assert_eq!(
            u64::from_le_bytes(data[0x78..0x80].try_into().expect("8 bytes")),
            100_000,
            "bytes_used is recomputed by the next full commit, not advanced here"
        );

        // Everything except csum[0..4], log_root, log_root_level is byte-identical.
        // dev_item at 0x65 is inside this range: that is the -22 refusal, fenced.
        for (offset, (old, new)) in before.iter().zip(data.iter()).enumerate() {
            let is_patched = (0x60..0x68).contains(&offset) || offset == 0xC8;
            let is_csum = offset < 4;
            assert!(
                is_patched || is_csum || old == new,
                "byte {offset:#x} changed: {old:#x} -> {new:#x}"
            );
        }

        let csum = ffs_types::crc32c(&data[0x20..]);
        assert_eq!(
            data[0..4],
            csum.to_le_bytes()[..],
            "the checksum must cover the patched bytes"
        );
    }

    #[test]
    fn superblock_tree_log_patch_uses_declared_checksum() {
        for csum_type in [
            ffs_types::BTRFS_CSUM_TYPE_CRC32C,
            ffs_types::BTRFS_CSUM_TYPE_XXHASH64,
            ffs_types::BTRFS_CSUM_TYPE_SHA256,
            ffs_types::BTRFS_CSUM_TYPE_BLAKE2B,
        ] {
            let mut data = vec![0xA7; BTRFS_SUPER_INFO_SIZE + 32];
            data[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
            let before = data.clone();
            BtrfsSuperblock::patch_tree_log_commit(&mut data, 0x1F00_0000, 1).unwrap();
            verify_superblock_checksum(&data[..BTRFS_SUPER_INFO_SIZE]).unwrap();
            let width = btrfs_csum_size(csum_type).unwrap();
            for (offset, (&old, &new)) in before.iter().zip(&data).enumerate() {
                if offset >= width && !(0x60..0x68).contains(&offset) && offset != 0xC8 {
                    assert_eq!(new, old, "type={csum_type}, offset={offset:#x}");
                }
            }
            assert_eq!(&data[0x60..0x68], &0x1F00_0000_u64.to_le_bytes());
            assert_eq!(data[0xC8], 1);
            data[0x60] ^= 1;
            assert!(verify_superblock_checksum(&data[..BTRFS_SUPER_INFO_SIZE]).is_err());
        }
        for mut invalid in [
            vec![0; BTRFS_SUPER_INFO_SIZE - 1],
            vec![0; BTRFS_SUPER_INFO_SIZE],
        ] {
            invalid[0xC4..0xC6].copy_from_slice(&u16::MAX.to_le_bytes());
            let before = invalid.clone();
            assert!(BtrfsSuperblock::patch_tree_log_commit(&mut invalid, 4096, 0).is_err());
            assert_eq!(invalid, before);
        }
    }

    #[test]
    fn superblock_patch_commit_updates_fields() {
        let sb = BtrfsSuperblock {
            csum: [0; 32],
            fsid: [0x22; 16],
            bytenr: BTRFS_SUPER_INFO_OFFSET as u64,
            flags: 0,
            magic: BTRFS_MAGIC,
            generation: 50,
            root: 0x1000,
            chunk_root: 0x2000,
            chunk_root_generation: 50,
            log_root: 0,
            total_bytes: 1_000_000_000,
            bytes_used: 100_000,
            root_dir_objectid: 6,
            num_devices: 1,
            sectorsize: 4096,
            nodesize: 16384,
            stripesize: 4096,
            compat_flags: 0,
            compat_ro_flags: 0,
            incompat_flags: 0,
            csum_type: ffs_types::BTRFS_CSUM_TYPE_CRC32C,
            root_level: 0,
            chunk_root_level: 0,
            log_root_level: 0,
            label: String::new(),
            sys_chunk_array_size: 0,
            sys_chunk_array: vec![],
        };
        let mut data = sb.to_bytes().expect("superblock serializes");

        BtrfsSuperblock::patch_commit(&mut data, 0x3000, 1, 100);
        verify_superblock_checksum(&data).expect("patched checksum valid");
        let patched = BtrfsSuperblock::parse_superblock_region(&data).expect("parse patched");
        assert_eq!(patched.root, 0x3000);
        assert_eq!(patched.root_level, 1);
        assert_eq!(patched.generation, 100);
        assert_eq!(patched.chunk_root_generation, 100);
        assert_eq!(patched.fsid, sb.fsid);
    }

    /// bd-a136s. The chunk writer must reproduce, BYTE FOR BYTE, the on-disk
    /// entry the parser read.
    ///
    /// This is the strongest check available without a mount, and it is stronger
    /// than a struct round-trip (`to_bytes` then parse, compare fields): that
    /// direction passes even if writer and parser share the same wrong offset,
    /// because the error cancels. Starting from BYTES that the existing parser
    /// already accepts, and requiring the writer to reproduce them exactly,
    /// cannot cancel — a swapped field or a wrong offset moves a byte.
    ///
    /// The fixture is the crate's own representative superblock, so these are the
    /// bytes a real `sys_chunk_array` carries.
    #[test]
    fn chunk_entry_writer_reproduces_the_bytes_it_parsed_bd_a136s() {
        let sb = BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
            .expect("sb parse");
        let original = &sb.sys_chunk_array[..97];
        let entries = parse_sys_chunk_array(original).expect("chunk parse");
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];

        assert_eq!(
            entry.encoded_len(),
            97,
            "disk key (17) + chunk header (48) + one stripe (32)"
        );
        let written = entry.to_bytes().expect("serialize");
        assert_eq!(
            written, original,
            "the sys_chunk_array entry must serialize back to the bytes it was read from"
        );

        // The item form is the same bytes without the leading 17-byte disk key —
        // that difference is the whole reason there are two forms, so it is
        // asserted rather than assumed.
        let item = entry.to_item_bytes().expect("serialize item");
        assert_eq!(item.len(), entry.item_len());
        assert_eq!(
            item,
            &original[BTRFS_DISK_KEY_SIZE..],
            "the CHUNK_ITEM leaf value is the entry without its inline key"
        );
    }

    /// bd-a136s. A writer that can emit bytes its own parser rejects is a silent
    /// corruption generator: nothing reads a chunk back until the kernel mounts
    /// the filesystem, at which point the failure is "not a btrfs filesystem".
    /// So every invariant the parser enforces is enforced on the way out too.
    #[test]
    fn chunk_entry_writer_refuses_what_its_parser_would_reject_bd_a136s() {
        let sb = BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
            .expect("sb parse");
        let good =
            parse_sys_chunk_array(&sb.sys_chunk_array[..97]).expect("chunk parse")[0].clone();
        good.to_bytes().expect("the fixture must serialize");

        // A stripe count that disagrees with the stripe list. Writing
        // `stripes.len()` over the field would "work" and hide the caller's bug
        // in a structure nothing reads back until mount.
        let mut mismatched = good.clone();
        mismatched.num_stripes = 2;
        assert!(
            mismatched.to_bytes().is_err(),
            "num_stripes disagreeing with the stripe list must be refused, not silently corrected"
        );

        let mut zero_length = good.clone();
        zero_length.length = 0;
        assert!(
            zero_length.to_bytes().is_err(),
            "a zero-length chunk backs nothing"
        );

        let mut zero_stripe_len = good.clone();
        zero_stripe_len.stripe_len = 0;
        assert!(
            zero_stripe_len.to_bytes().is_err(),
            "a zero stripe_len divides by zero"
        );

        // Two RAID profile bits at once — the parser rejects it, so the writer
        // must not be able to create it.
        let mut two_profiles = good.clone();
        two_profiles.chunk_type |= chunk_type_flags::RAID_MASK;
        assert!(
            two_profiles.to_bytes().is_err(),
            "multiple RAID profile bits must be refused"
        );

        let mut zero_devid = good.clone();
        zero_devid.stripes[0].devid = 0;
        assert!(
            zero_devid.to_bytes().is_err(),
            "a stripe must name a device"
        );

        // The key is only inline in the sys_chunk_array, and the KERNEL reads
        // that array before any tree is available — a bad key here is an
        // unmountable filesystem, not a failed lookup. The item form carries no
        // key, so it must still succeed for the same entry.
        let mut wrong_key = good;
        wrong_key.key.item_type = BTRFS_CHUNK_ITEM_KEY.wrapping_add(1);
        assert!(
            wrong_key.to_bytes().is_err(),
            "a non-CHUNK_ITEM key must be refused"
        );
        wrong_key
            .to_item_bytes()
            .expect("the item form carries no key and must still serialize");
    }

    /// bd-a136s. `DEV_EXTENT` is the reverse map of a chunk — the physical range
    /// on a device, filed under the device. `btrfs check` cross-checks it against
    /// the chunk's stripes, so a chunk allocation that writes one and not the
    /// other produces "chunk ... is not found in dev extent".
    #[test]
    fn dev_extent_round_trips_through_its_own_parser_bd_a136s() {
        let extent = BtrfsDevExtent {
            chunk_tree: 3,
            chunk_objectid: BTRFS_FIRST_CHUNK_TREE_OBJECTID,
            chunk_offset: 0x100_0000,
            length: 8 * 1024 * 1024,
            chunk_tree_uuid: [0x5A; 16],
        };
        let bytes = extent.to_bytes().expect("serialize");
        assert_eq!(bytes.len(), BTRFS_DEV_EXTENT_SIZE);
        assert_eq!(parse_dev_extent(&bytes).expect("parse"), extent);

        // Byte-level pinning of the layout, so a field reordering is caught here
        // rather than by a kernel that will not mount the result.
        assert_eq!(&bytes[0..8], &3_u64.to_le_bytes()[..]);
        assert_eq!(&bytes[16..24], &0x100_0000_u64.to_le_bytes()[..]);
        assert_eq!(&bytes[24..32], &(8 * 1024 * 1024_u64).to_le_bytes()[..]);
        assert_eq!(&bytes[32..48], &[0x5A_u8; 16][..]);

        let mut zero_len = extent;
        zero_len.length = 0;
        assert!(
            zero_len.to_bytes().is_err(),
            "a zero-length dev extent backs nothing"
        );

        let mut short = [0_u8; BTRFS_DEV_EXTENT_SIZE - 1];
        assert!(
            extent.write_to_bytes(&mut short).is_err(),
            "a short buffer must be refused, not partially written"
        );
    }

    /// bd-a136s. The DEV_ITEM writer exists so a chunk allocation can raise
    /// `bytes_used` by the chunk's device footprint. That is the one field it
    /// mutates and the one that can be got wrong, so the `bytes_used <=
    /// total_bytes` invariant is enforced on the way out, exactly as
    /// `parse_dev_item` enforces it on the way in.
    #[test]
    fn dev_item_writer_round_trips_and_bounds_bytes_used_bd_a136s() {
        let item = BtrfsDevItem {
            devid: 1,
            total_bytes: 512 * 1024 * 1024,
            bytes_used: 64 * 1024 * 1024,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            dev_type: 0,
            generation: 7,
            start_offset: 0,
            dev_group: 0,
            seek_speed: 10,
            bandwidth: 20,
            uuid: [0xA5; 16],
            fsid: [0x3C; 16],
        };
        let mut buf = [0_u8; BTRFS_DEV_ITEM_SIZE];
        item.write_to_bytes(&mut buf).expect("serialize");
        assert_eq!(parse_dev_item(&buf).expect("parse"), item);

        // Growing the filesystem raises bytes_used; it must never pass
        // total_bytes, which would claim more of the device than exists.
        let mut overcommitted = item.clone();
        overcommitted.bytes_used = item.total_bytes + 1;
        assert!(
            overcommitted.write_to_bytes(&mut buf).is_err(),
            "bytes_used past total_bytes must be refused — this is the field a chunk \
             allocation mutates"
        );

        // Exactly full is legal: a device with no unallocated space left is a
        // valid device, and refusing it would refuse the last chunk.
        let mut exactly_full = item.clone();
        exactly_full.bytes_used = item.total_bytes;
        exactly_full
            .write_to_bytes(&mut buf)
            .expect("a fully allocated device is valid");
    }

    fn chunk_at(
        logical: u64,
        length: u64,
        chunk_type: u64,
        stripes: &[(u64, u64)],
    ) -> BtrfsChunkEntry {
        BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: BTRFS_FIRST_CHUNK_TREE_OBJECTID,
                item_type: BTRFS_CHUNK_ITEM_KEY,
                offset: logical,
            },
            length,
            owner: 2,
            stripe_len: 65536,
            chunk_type,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: u16::try_from(stripes.len()).expect("stripe count fits"),
            sub_stripes: 0,
            stripes: stripes
                .iter()
                .map(|&(devid, offset)| BtrfsStripe {
                    devid,
                    offset,
                    dev_uuid: [0; 16],
                })
                .collect(),
        }
    }

    /// bd-a136s. A chunk allocation picks a physical offset on a device, and
    /// picking one that an existing chunk already covers does not fail loudly —
    /// it writes a new chunk on top of a live one. So the gap finder is asserted
    /// against overlap directly, not just for plausible answers.
    #[test]
    fn device_occupancy_finds_a_gap_that_overlaps_nothing_bd_a136s() {
        use chunk_type_flags::{BTRFS_BLOCK_GROUP_DATA, BTRFS_BLOCK_GROUP_METADATA};
        const MB: u64 = 1024 * 1024;

        // Two chunks on device 1 with a 4 MiB hole between them, and one chunk on
        // a different device that must be ignored entirely.
        let chunks = vec![
            chunk_at(0, 8 * MB, BTRFS_BLOCK_GROUP_METADATA, &[(1, MB)]),
            chunk_at(8 * MB, 8 * MB, BTRFS_BLOCK_GROUP_DATA, &[(1, 13 * MB)]),
            chunk_at(16 * MB, 8 * MB, BTRFS_BLOCK_GROUP_DATA, &[(2, MB)]),
        ];
        let occ = DeviceOccupancy::from_chunks(1, &chunks).expect("derive");
        assert_eq!(
            occ.ranges(),
            &[(MB, 8 * MB), (13 * MB, 8 * MB)][..],
            "device 2's chunk must not appear in device 1's occupancy"
        );
        assert_eq!(occ.occupied_bytes(), 16 * MB);

        // A 4 MiB request fits exactly in the hole at 9 MiB.
        assert_eq!(occ.find_free(4 * MB, 0, 64 * MB), Some(9 * MB));
        // A 5 MiB request does not fit the hole and must go past the tail.
        assert_eq!(occ.find_free(5 * MB, 0, 64 * MB), Some(21 * MB));

        // Whatever it returns must overlap nothing — asserted mechanically,
        // because "looks right" is how an off-by-one gets committed here.
        for length in [MB, 3 * MB, 4 * MB, 5 * MB, 16 * MB] {
            let Some(offset) = occ.find_free(length, 0, 64 * MB) else {
                continue;
            };
            let end = offset + length;
            for &(start, len) in occ.ranges() {
                assert!(
                    end <= start || offset >= start + len,
                    "allocation [{offset}, {end}) overlaps live chunk [{start}, {})",
                    start + len
                );
            }
            assert!(end <= 64 * MB, "allocation must stay on the device");
        }
    }

    /// bd-a136s. `min_offset` fences off the device's reserved head — superblock
    /// copies and the bootstrap region — and the device bound fences off the
    /// tail. Both are the difference between a valid filesystem and one the
    /// kernel refuses to mount.
    #[test]
    fn device_occupancy_respects_the_reserved_head_and_the_device_end_bd_a136s() {
        use chunk_type_flags::BTRFS_BLOCK_GROUP_METADATA;
        const MB: u64 = 1024 * 1024;

        let empty = DeviceOccupancy::from_chunks(1, &[]).expect("derive");
        assert_eq!(empty.ranges(), [] as [(u64, u64); 0]);
        assert_eq!(empty.occupied_bytes(), 0);
        // An empty device still may not allocate below the reserved head.
        assert_eq!(empty.find_free(8 * MB, MB, 64 * MB), Some(MB));
        // Exactly filling the device is legal; one byte more is not.
        assert_eq!(empty.find_free(63 * MB, MB, 64 * MB), Some(MB));
        assert_eq!(empty.find_free(63 * MB + 1, MB, 64 * MB), None);
        // A zero-length chunk backs nothing and is never an answer.
        assert_eq!(empty.find_free(0, MB, 64 * MB), None);

        // A device with no room left reports None rather than a smaller offset:
        // a chunk shorter than asked for is a different allocation, not a
        // fallback, and silently shrinking it would corrupt the caller's sizing.
        let full = DeviceOccupancy::from_chunks(
            1,
            &[chunk_at(0, 63 * MB, BTRFS_BLOCK_GROUP_METADATA, &[(1, MB)])],
        )
        .expect("derive");
        assert_eq!(full.find_free(MB, MB, 64 * MB), None);
    }

    /// bd-a136s. DUP puts two stripes of the SAME chunk on ONE device, so a
    /// device's occupancy list can contain touching or overlapping ranges before
    /// it is coalesced — and `find_free` walks it assuming disjoint ascending
    /// ranges. This is the case that makes the coalescing load-bearing rather
    /// than tidy.
    #[test]
    fn device_occupancy_coalesces_dup_and_abutting_chunks_bd_a136s() {
        use chunk_type_flags::{BTRFS_BLOCK_GROUP_DUP, BTRFS_BLOCK_GROUP_METADATA};
        const MB: u64 = 1024 * 1024;

        // DUP: one chunk, two stripes on device 1, and they abut.
        let dup = chunk_at(
            0,
            8 * MB,
            BTRFS_BLOCK_GROUP_METADATA | BTRFS_BLOCK_GROUP_DUP,
            &[(1, MB), (1, 9 * MB)],
        );
        // A second chunk starting exactly where the DUP copies end.
        let abutting = chunk_at(8 * MB, 4 * MB, BTRFS_BLOCK_GROUP_METADATA, &[(1, 17 * MB)]);

        let occ = DeviceOccupancy::from_chunks(1, &[dup, abutting]).expect("derive");
        assert_eq!(
            occ.ranges(),
            &[(MB, 20 * MB)][..],
            "two abutting DUP stripes plus an abutting chunk are one contiguous run"
        );
        assert_eq!(occ.find_free(4 * MB, 0, 64 * MB), Some(21 * MB));
    }

    /// bd-a136s. A striped profile puts a FRACTION of the chunk length on each
    /// device, and the fraction depends on the profile and the stripe count.
    /// Applying the mirror rule to one would understate its physical footprint
    /// and hand out space that is in use — a silent overwrite of live data — so
    /// the unmodelled profiles are refused, not approximated.
    #[test]
    fn device_occupancy_refuses_striped_profiles_it_does_not_model_bd_a136s() {
        use chunk_type_flags::{
            BTRFS_BLOCK_GROUP_DATA, BTRFS_BLOCK_GROUP_RAID0, BTRFS_BLOCK_GROUP_RAID5,
            BTRFS_BLOCK_GROUP_RAID6, BTRFS_BLOCK_GROUP_RAID10,
        };
        const MB: u64 = 1024 * 1024;

        for profile in [
            BTRFS_BLOCK_GROUP_RAID0,
            BTRFS_BLOCK_GROUP_RAID10,
            BTRFS_BLOCK_GROUP_RAID5,
            BTRFS_BLOCK_GROUP_RAID6,
        ] {
            let chunk = chunk_at(
                0,
                8 * MB,
                BTRFS_BLOCK_GROUP_DATA | profile,
                &[(1, MB), (2, MB)],
            );
            assert!(
                DeviceOccupancy::from_chunks(1, &[chunk]).is_err(),
                "striped profile {profile:#x} must be refused until its per-stripe \
                 length is modelled — approximating it hands out live space"
            );
        }
    }

    /// bd-a136s. `largest_free_run` and `find_free` must agree, because a sizing
    /// policy clamps its target to the former and then asks the latter to place
    /// that length. If the two disagree by even one byte, sizing chooses a chunk
    /// that cannot be placed — an allocation that fails after the size decision
    /// is already made.
    ///
    /// The agreement is asserted as an equivalence over a swept length rather
    /// than at a few hand-picked points, because the failure is an off-by-one at
    /// a boundary and hand-picked points are exactly what misses those.
    #[test]
    fn largest_free_run_agrees_with_find_free_bd_a136s() {
        use chunk_type_flags::{BTRFS_BLOCK_GROUP_DATA, BTRFS_BLOCK_GROUP_METADATA};
        const MB: u64 = 1024 * 1024;
        const DEV: u64 = 64 * MB;

        let chunks = vec![
            chunk_at(0, 8 * MB, BTRFS_BLOCK_GROUP_METADATA, &[(1, MB)]),
            chunk_at(8 * MB, 8 * MB, BTRFS_BLOCK_GROUP_DATA, &[(1, 13 * MB)]),
        ];
        let occ = DeviceOccupancy::from_chunks(1, &chunks).expect("derive");

        // Occupied: [1 MiB, 9 MiB) and [13 MiB, 21 MiB). Free at or above 0:
        // [0, 1 MiB) = 1 MiB, [9, 13) = 4 MiB, and the tail [21, 64) = 43 MiB.
        assert_eq!(occ.largest_free_run(0, DEV), 43 * MB);

        for length_mb in 0..48_u64 {
            let length = length_mb * MB;
            let fits = occ.find_free(length, 0, DEV).is_some();
            let expected = length > 0 && length <= occ.largest_free_run(0, DEV);
            assert_eq!(
                fits,
                expected,
                "find_free and largest_free_run disagree at {length_mb} MiB: \
                 find_free says {fits}, largest run is {} MiB",
                occ.largest_free_run(0, DEV) / MB
            );
        }

        // The reserved head moves both answers together.
        assert_eq!(occ.largest_free_run(MB, DEV), 43 * MB);
        assert_eq!(occ.largest_free_run(22 * MB, DEV), 42 * MB);

        // A device with nothing free reports zero, not the tail past its end.
        let full = DeviceOccupancy::from_chunks(
            1,
            &[chunk_at(0, DEV, BTRFS_BLOCK_GROUP_METADATA, &[(1, 0)])],
        )
        .expect("derive");
        assert_eq!(full.largest_free_run(0, DEV), 0);
        assert_eq!(full.find_free(MB, 0, DEV), None);

        // An empty device is one free run of everything above the reserved head.
        let empty = DeviceOccupancy::default();
        assert_eq!(empty.largest_free_run(MB, DEV), DEV - MB);
    }

    /// bd-a136s. Appending a system chunk to the superblock array must produce an
    /// array the PARSER still reads, with the existing entry untouched.
    ///
    /// This is the highest-stakes write in chunk allocation: the kernel maps the
    /// chunk tree's own logical address through this array before any tree is
    /// readable, so a malformed array is not a lost chunk, it is a filesystem
    /// that will not mount.
    #[test]
    fn appending_a_system_chunk_keeps_the_array_parseable_bd_a136s() {
        use chunk_type_flags::{BTRFS_BLOCK_GROUP_METADATA, BTRFS_BLOCK_GROUP_SYSTEM};
        const MB: u64 = 1024 * 1024;

        let mut sb =
            BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
                .expect("sb parse");
        let original = sb.sys_chunk_array.clone();
        assert_eq!(original.len(), 97);

        let entry = chunk_at(32 * MB, 8 * MB, BTRFS_BLOCK_GROUP_SYSTEM, &[(1, 24 * MB)]);
        sb.append_sys_chunk_entry(&entry).expect("append");

        // The existing entry is byte-for-byte untouched — an append that rewrote
        // or shifted it would still parse, and would remap live data.
        assert_eq!(&sb.sys_chunk_array[..97], &original[..]);
        assert_eq!(sb.sys_chunk_array.len(), 97 + entry.encoded_len());
        // The size FIELD must track the array, or a reader of the parsed struct
        // sees a superblock that disagrees with itself. `to_bytes` derives the
        // on-disk value from the array length, so only this in-memory field can
        // go stale — which is what makes it easy to miss.
        assert_eq!(
            usize::try_from(sb.sys_chunk_array_size).expect("array size fits usize"),
            sb.sys_chunk_array.len(),
            "sys_chunk_array_size must track the array it describes"
        );

        // And the whole array still parses, into both entries in order.
        let entries = parse_sys_chunk_array(&sb.sys_chunk_array).expect("reparse");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key.offset, 0x100_0000);
        assert_eq!(
            entries[1], entry,
            "the appended entry must round-trip exactly"
        );

        // Through the real superblock writer and back. If THIS assertion is the
        // one that fails, look at `to_bytes`/`parse_superblock_region` rather
        // than at the append — the array assertions above already passed.
        let rebuilt = BtrfsSuperblock::parse_superblock_region(
            &sb.to_bytes().expect("superblock serializes"),
        )
        .expect("superblock round-trip");
        assert_eq!(rebuilt.sys_chunk_array, sb.sys_chunk_array);
        assert_eq!(
            parse_sys_chunk_array(&rebuilt.sys_chunk_array)
                .expect("reparse after round-trip")
                .len(),
            2
        );

        // Non-system chunks are refused. They live in the chunk tree and are
        // found by walking it; the array is 2048 bytes for the life of the
        // filesystem and cannot be reclaimed without a rewrite.
        let metadata = chunk_at(64 * MB, 8 * MB, BTRFS_BLOCK_GROUP_METADATA, &[(1, 40 * MB)]);
        assert!(
            sb.append_sys_chunk_entry(&metadata).is_err(),
            "only SYSTEM chunks belong in the superblock array"
        );
    }

    /// bd-a136s. A full array must REFUSE, not truncate.
    ///
    /// `BtrfsSuperblock::to_bytes` clamps the array with
    /// `.min(BTRFS_SYS_CHUNK_ARRAY_MAX)`, so an oversized array is silently cut
    /// on the way to disk — and cut MID-ENTRY, since entries are 97 bytes and
    /// nothing aligns them to 2048. The result is a superblock whose array ends
    /// in a partial chunk: an unmountable filesystem, not a dropped chunk. This
    /// test is what keeps that path unreachable from the supported API.
    #[test]
    fn a_full_sys_chunk_array_refuses_rather_than_truncating_bd_a136s() {
        use chunk_type_flags::BTRFS_BLOCK_GROUP_SYSTEM;
        const MB: u64 = 1024 * 1024;

        let mut sb =
            BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
                .expect("sb parse");
        sb.sys_chunk_array.clear();
        assert_eq!(sb.sys_chunk_array_free(), 2048);

        // Fill it. Each entry is 97 bytes, so 21 fit (2037) and the 22nd does not.
        let mut appended = 0_u64;
        loop {
            let entry = chunk_at(
                (appended + 1) * 32 * MB,
                8 * MB,
                BTRFS_BLOCK_GROUP_SYSTEM,
                &[(1, (appended + 1) * 8 * MB)],
            );
            if sb.append_sys_chunk_entry(&entry).is_err() {
                break;
            }
            appended += 1;
            assert!(
                appended < 64,
                "the array must fill and refuse, not grow forever"
            );
        }

        assert_eq!(appended, 21_u64, "97-byte entries: 21 fit in 2048 bytes");
        assert!(
            sb.sys_chunk_array.len() <= 2048,
            "the array must never exceed the on-disk limit, since to_bytes would \
             truncate it mid-entry rather than reject it"
        );
        assert_eq!(sb.sys_chunk_array_free(), 2048 - 21 * 97);

        // What is there still parses — a refusal must not have left a partial
        // entry behind.
        assert_eq!(
            parse_sys_chunk_array(&sb.sys_chunk_array)
                .expect("a refused append must leave the array intact")
                .len(),
            21
        );
    }

    /// bd-a136s. A chunk placed over a superblock mirror is an unmountable
    /// filesystem, and it fails late: the image works until the kernel next
    /// writes that mirror, then 4 KiB in the middle of a live chunk becomes a
    /// superblock. Nothing in the chunk map says those bytes are special, so an
    /// allocator that consults only the chunk map WILL hand them out.
    #[test]
    fn superblock_mirrors_are_never_handed_out_bd_a136s() {
        const MB: u64 = 1024 * 1024;
        const DEV: u64 = 128 * MB;

        let mut occ = DeviceOccupancy::default();
        occ.reserve_superblock_mirrors(DEV);

        // Two mirrors fit in 128 MiB: the primary at 64 KiB and the backup at
        // 64 MiB. The 256 GiB one does not, and reserving it would lose real
        // space on every small device.
        assert_eq!(
            occ.ranges(),
            &[
                (BTRFS_SUPER_INFO_OFFSET as u64, BTRFS_SUPER_INFO_SIZE as u64),
                (0x0400_0000, BTRFS_SUPER_INFO_SIZE as u64),
            ][..]
        );

        // Sweep placements and require that none overlaps any mirror. The
        // interesting sizes are the ones whose natural placement STRADDLES a
        // mirror rather than starting on one.
        for length in [4096, 64 * 1024, MB, 8 * MB, 32 * MB, 60 * MB] {
            let Some(offset) = occ.find_free(length, 0, DEV) else {
                continue;
            };
            for mirror in BTRFS_SUPER_MIRROR_OFFSETS {
                let mirror_end = mirror + BTRFS_SUPER_INFO_SIZE as u64;
                assert!(
                    offset + length <= mirror || offset >= mirror_end,
                    "a {length}-byte chunk at {offset} straddles the superblock mirror \
                     at {mirror}"
                );
            }
        }

        // A device too small for the 64 MiB backup reserves only the primary.
        let mut small = DeviceOccupancy::default();
        small.reserve_superblock_mirrors(32 * MB);
        assert_eq!(small.ranges().len(), 1);

        // A device that covers the backup only PARTIALLY does not reserve it:
        // btrfs writes a mirror only where the device covers it in full.
        let mut partial = DeviceOccupancy::default();
        partial.reserve_superblock_mirrors(0x0400_0000 + 2048);
        assert_eq!(partial.ranges().len(), 1);
        let mut exact = DeviceOccupancy::default();
        exact.reserve_superblock_mirrors(0x0400_0000 + BTRFS_SUPER_INFO_SIZE as u64);
        assert_eq!(exact.ranges().len(), 2, "a device covering it exactly does");
    }

    /// bd-a136s. `reserve` has to re-sort and re-coalesce, because `find_free`
    /// walks the ranges assuming they are disjoint and ascending while a
    /// reservation can land anywhere — including inside or across a chunk that
    /// is already recorded.
    #[test]
    fn reserving_merges_into_the_existing_ranges_bd_a136s() {
        use chunk_type_flags::BTRFS_BLOCK_GROUP_METADATA;
        const MB: u64 = 1024 * 1024;

        let chunks = vec![chunk_at(
            0,
            8 * MB,
            BTRFS_BLOCK_GROUP_METADATA,
            &[(1, 16 * MB)],
        )];
        let mut occ = DeviceOccupancy::from_chunks(1, &chunks).expect("derive");

        // Below everything already there.
        occ.reserve(MB, 4096);
        // Abutting the chunk's start, which must merge rather than sit beside it.
        occ.reserve(15 * MB, MB);
        assert_eq!(
            occ.ranges(),
            &[(MB, 4096), (15 * MB, 9 * MB)][..],
            "an abutting reservation merges; a distant one does not"
        );

        // Wholly inside an existing range: a no-op, not a duplicate.
        occ.reserve(17 * MB, MB);
        assert_eq!(occ.ranges(), &[(MB, 4096), (15 * MB, 9 * MB)][..]);

        // Zero length is ignored rather than inserted as an empty range that
        // `find_free` would have to skip.
        occ.reserve(40 * MB, 0);
        assert_eq!(occ.ranges().len(), 2);
    }

    /// bd-q4qr8. `to_bytes` must REFUSE an oversized `sys_chunk_array`, not
    /// truncate it.
    ///
    /// The old code clamped with `.min(BTRFS_SYS_CHUNK_ARRAY_MAX)`. Entries are
    /// 97 bytes for the single-stripe case and nothing aligns 97 to 2048, so the
    /// clamp cut MID-ENTRY — 21 entries occupy 2037 bytes and a 22nd was cut 11
    /// bytes in, leaving a truncated disk key. The kernel bootstraps the chunk
    /// tree from this array ALONE, before any tree is readable, so that is not
    /// "one chunk missing": it is a parse failure in the first thing the kernel
    /// reads, on a filesystem that was fine a moment earlier.
    #[test]
    fn to_bytes_refuses_an_oversized_sys_chunk_array_bd_q4qr8() {
        // 22 whole 97-byte entries is 2134 bytes against the format's 2048-byte
        // sys_chunk_array — stated rather than asserted, because an assertion over
        // two literals is one clippy rightly refuses in either form.
        let mut sb =
            BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
                .expect("sb parse");

        // Exactly at the limit is fine: refusing it would refuse a legal
        // superblock.
        sb.sys_chunk_array = vec![0_u8; 2048];
        sb.sys_chunk_array_size = 2048;
        let at_limit = sb.to_bytes().expect("a full array is legal");
        assert_eq!(at_limit.len(), BTRFS_SUPER_INFO_SIZE);
        assert_eq!(
            u32::from_le_bytes(at_limit[0xA0..0xA4].try_into().expect("4 bytes")),
            2048
        );

        // One byte over must be an error, not a shorter array.
        sb.sys_chunk_array = vec![0_u8; 2049];
        assert!(
            sb.to_bytes().is_err(),
            "an oversized array must refuse; truncating it writes a superblock the \
             kernel cannot parse"
        );

        // And a realistically oversized one — 22 whole 97-byte entries, which is
        // how this is actually reached — is refused for the same reason rather
        // than being cut back to 21.
        sb.sys_chunk_array = vec![0_u8; 22 * 97];
        assert!(sb.to_bytes().is_err());
    }

    fn representative_sys_chunk_superblock() -> [u8; BTRFS_SUPER_INFO_SIZE] {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        set_valid_superblock_device_accounting(&mut sb);
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&65536_u32.to_le_bytes());
        sb[BTRFS_SUPER_LABEL_OFFSET..BTRFS_SUPER_LABEL_OFFSET + 4].copy_from_slice(b"gold");

        // Build a sys_chunk_array entry: disk_key (17) + chunk_fixed (48) + 1 stripe (32) = 97.
        let entry_size: u32 = 97;
        sb[0xA0..0xA4].copy_from_slice(&entry_size.to_le_bytes());

        let base = BTRFS_SYS_CHUNK_ARRAY_OFFSET;
        // disk_key: objectid=256, type=228 (CHUNK_ITEM_KEY), offset=16 MiB.
        sb[base..base + 8].copy_from_slice(&256_u64.to_le_bytes());
        sb[base + 8] = 228;
        sb[base + 9..base + 17].copy_from_slice(&0x100_0000_u64.to_le_bytes());

        // chunk: length=8 MiB, owner=2, stripe_len=64 KiB, type=2 (SYSTEM).
        let c = base + 17;
        sb[c..c + 8].copy_from_slice(&(8 * 1024 * 1024_u64).to_le_bytes());
        sb[c + 8..c + 16].copy_from_slice(&2_u64.to_le_bytes());
        sb[c + 16..c + 24].copy_from_slice(&(64 * 1024_u64).to_le_bytes());
        sb[c + 24..c + 32].copy_from_slice(&2_u64.to_le_bytes());
        sb[c + 32..c + 36].copy_from_slice(&4096_u32.to_le_bytes());
        sb[c + 36..c + 40].copy_from_slice(&4096_u32.to_le_bytes());
        sb[c + 40..c + 44].copy_from_slice(&4096_u32.to_le_bytes());
        sb[c + 44..c + 46].copy_from_slice(&1_u16.to_le_bytes());
        sb[c + 46..c + 48].copy_from_slice(&0_u16.to_le_bytes());

        // stripe: devid=1, physical offset=2 MiB, uuid=zeros.
        let s = c + 48;
        sb[s..s + 8].copy_from_slice(&1_u64.to_le_bytes());
        sb[s + 8..s + 16].copy_from_slice(&0x20_0000_u64.to_le_bytes());
        sb
    }

    #[test]
    fn superblock_sys_chunk_array_parsed() {
        let parsed =
            BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
                .expect("sb parse");
        assert_eq!(parsed.sys_chunk_array_size, 97);
        assert_eq!(parsed.sys_chunk_array.len(), 97);

        let entries = parse_sys_chunk_array(&parsed.sys_chunk_array).expect("chunk parse");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key.objectid, 256);
        assert_eq!(entries[0].key.item_type, 228);
        assert_eq!(entries[0].key.offset, 0x100_0000);
        assert_eq!(entries[0].length, 8 * 1024 * 1024);
        assert_eq!(entries[0].num_stripes, 1);
        assert_eq!(entries[0].stripes[0].devid, 1);
        assert_eq!(entries[0].stripes[0].offset, 0x20_0000);
    }

    #[test]
    fn representative_sys_chunk_mapping_exact_golden_contract() {
        let parsed =
            BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
                .expect("sb parse");
        let entries = parse_sys_chunk_array(&parsed.sys_chunk_array).expect("chunk parse");
        let entry = &entries[0];
        let mapping = map_logical_to_physical(&entries, 0x108_0000)
            .expect("mapping should succeed")
            .expect("should find a mapping");

        let actual = format!(
            concat!(
                "superblock\n",
                "  label={}\n",
                "  sectorsize={}\n",
                "  nodesize={}\n",
                "  stripesize={}\n",
                "  sys_chunk_array_size={}\n",
                "entry\n",
                "  key.objectid={}\n",
                "  key.item_type={}\n",
                "  key.offset_hex=0x{:x}\n",
                "  length_hex=0x{:x}\n",
                "  owner={}\n",
                "  stripe_len_hex=0x{:x}\n",
                "  chunk_type={}\n",
                "  io_align={}\n",
                "  io_width={}\n",
                "  sector_size={}\n",
                "  num_stripes={}\n",
                "  sub_stripes={}\n",
                "  first_stripe.devid={}\n",
                "  first_stripe.offset_hex=0x{:x}\n",
                "lookup\n",
                "  logical_hex=0x1080000\n",
                "  mapping.devid={}\n",
                "  mapping.physical_hex=0x{:x}"
            ),
            parsed.label,
            parsed.sectorsize,
            parsed.nodesize,
            parsed.stripesize,
            parsed.sys_chunk_array_size,
            entry.key.objectid,
            entry.key.item_type,
            entry.key.offset,
            entry.length,
            entry.owner,
            entry.stripe_len,
            entry.chunk_type,
            entry.io_align,
            entry.io_width,
            entry.sector_size,
            entry.num_stripes,
            entry.sub_stripes,
            entry.stripes[0].devid,
            entry.stripes[0].offset,
            mapping.devid,
            mapping.physical,
        );

        assert_eq!(
            actual,
            concat!(
                "superblock\n",
                "  label=gold\n",
                "  sectorsize=4096\n",
                "  nodesize=16384\n",
                "  stripesize=65536\n",
                "  sys_chunk_array_size=97\n",
                "entry\n",
                "  key.objectid=256\n",
                "  key.item_type=228\n",
                "  key.offset_hex=0x1000000\n",
                "  length_hex=0x800000\n",
                "  owner=2\n",
                "  stripe_len_hex=0x10000\n",
                "  chunk_type=2\n",
                "  io_align=4096\n",
                "  io_width=4096\n",
                "  sector_size=4096\n",
                "  num_stripes=1\n",
                "  sub_stripes=0\n",
                "  first_stripe.devid=1\n",
                "  first_stripe.offset_hex=0x200000\n",
                "lookup\n",
                "  logical_hex=0x1080000\n",
                "  mapping.devid=1\n",
                "  mapping.physical_hex=0x280000"
            )
        );
    }

    #[test]
    fn superblock_rejects_non_power_of_two_sectorsize() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&3000_u32.to_le_bytes()); // not power of 2
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "sectorsize",
                    ..
                }
            ),
            "expected sectorsize error, got: {err:?}"
        );
    }

    #[test]
    fn superblock_rejects_non_power_of_two_nodesize() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&5000_u32.to_le_bytes()); // not power of 2
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "nodesize",
                    ..
                }
            ),
            "expected nodesize error, got: {err:?}"
        );
    }

    /// Every btrfs feature bit is pinned to the kernel uapi header.
    #[test]
    fn btrfs_incompat_bits_match_kernel_header_bd_btfeat() {
        // Pinned to /usr/include/linux/btrfs.h (kernel 6.17 uapi), read on this
        // box. A wrong bit here does not fail loudly — it silently gates the
        // wrong feature, so the mount either refuses a filesystem it can read or
        // accepts one it cannot.
        //   #define BTRFS_FEATURE_INCOMPAT_MIXED_BACKREF     (1ULL << 0)
        //   #define BTRFS_FEATURE_INCOMPAT_DEFAULT_SUBVOL    (1ULL << 1)
        //   #define BTRFS_FEATURE_INCOMPAT_MIXED_GROUPS      (1ULL << 2)
        //   #define BTRFS_FEATURE_INCOMPAT_COMPRESS_LZO      (1ULL << 3)
        //   #define BTRFS_FEATURE_INCOMPAT_COMPRESS_ZSTD     (1ULL << 4)
        //   #define BTRFS_FEATURE_INCOMPAT_BIG_METADATA      (1ULL << 5)
        //   #define BTRFS_FEATURE_INCOMPAT_EXTENDED_IREF     (1ULL << 6)
        //   #define BTRFS_FEATURE_INCOMPAT_RAID56            (1ULL << 7)
        //   #define BTRFS_FEATURE_INCOMPAT_SKINNY_METADATA   (1ULL << 8)
        //   #define BTRFS_FEATURE_INCOMPAT_NO_HOLES          (1ULL << 9)
        //   #define BTRFS_FEATURE_INCOMPAT_METADATA_UUID     (1ULL << 10)
        //   #define BTRFS_FEATURE_INCOMPAT_RAID1C34          (1ULL << 11)
        //   #define BTRFS_FEATURE_INCOMPAT_ZONED             (1ULL << 12)
        //   #define BTRFS_FEATURE_INCOMPAT_EXTENT_TREE_V2    (1ULL << 13)
        //   #define BTRFS_FEATURE_INCOMPAT_RAID_STRIPE_TREE  (1ULL << 14)
        //   #define BTRFS_FEATURE_INCOMPAT_SIMPLE_QUOTA      (1ULL << 16)
        use BtrfsIncompatFeatures as I;
        assert_eq!(I::MIXED_BACKREF.0, 1 << 0);
        assert_eq!(I::DEFAULT_SUBVOL.0, 1 << 1);
        assert_eq!(I::MIXED_GROUPS.0, 1 << 2);
        assert_eq!(I::COMPRESS_LZO.0, 1 << 3);
        assert_eq!(I::COMPRESS_ZSTD.0, 1 << 4);
        assert_eq!(I::BIG_METADATA.0, 1 << 5);
        assert_eq!(I::EXTENDED_IREF.0, 1 << 6);
        assert_eq!(I::RAID56.0, 1 << 7);
        assert_eq!(I::SKINNY_METADATA.0, 1 << 8);
        assert_eq!(I::NO_HOLES.0, 1 << 9);
        assert_eq!(I::METADATA_UUID.0, 1 << 10);
        assert_eq!(I::RAID1C34.0, 1 << 11);
        assert_eq!(I::ZONED.0, 1 << 12);
        assert_eq!(I::EXTENT_TREE_V2.0, 1 << 13);
        assert_eq!(I::RAID_STRIPE_TREE.0, 1 << 14);
        assert_eq!(I::SIMPLE_QUOTA.0, 1 << 16);

        // Bit 15 is genuinely unassigned upstream — SIMPLE_QUOTA is 16, not 15.
        // Stated as a test because "off by one" is the single most likely way
        // this table goes wrong, and it would go wrong silently.
        assert_eq!(
            I(1 << 15).unknown_bits(),
            1 << 15,
            "bit 15 must remain unnamed; SIMPLE_QUOTA is bit 16"
        );

        use BtrfsCompatRoFeatures as R;
        //   #define BTRFS_FEATURE_COMPAT_RO_FREE_SPACE_TREE        (1ULL << 0)
        //   #define BTRFS_FEATURE_COMPAT_RO_FREE_SPACE_TREE_VALID  (1ULL << 1)
        //   #define BTRFS_FEATURE_COMPAT_RO_VERITY                 (1ULL << 2)
        //   #define BTRFS_FEATURE_COMPAT_RO_BLOCK_GROUP_TREE       (1ULL << 3)
        assert_eq!(R::FREE_SPACE_TREE.0, 1 << 0);
        assert_eq!(R::FREE_SPACE_TREE_VALID.0, 1 << 1);
        assert_eq!(R::VERITY.0, 1 << 2);
        assert_eq!(R::BLOCK_GROUP_TREE.0, 1 << 3);
    }

    /// The IMPLEMENTED masks must be SUBSETS of what the kernel defines.
    ///
    /// A bit in `IMPLEMENTED` that no named constant covers would mean claiming
    /// a feature that does not exist — and, worse, would make `unsupported_bits`
    /// silently pass it through the mount gate.
    #[test]
    fn implemented_masks_are_subsets_of_known_bits_bd_btfeat() {
        assert_eq!(
            BtrfsIncompatFeatures::IMPLEMENTED.unknown_bits(),
            0,
            "IMPLEMENTED must not claim a bit the kernel does not define"
        );
        assert_eq!(
            BtrfsCompatRoFeatures::IMPLEMENTED.unknown_bits(),
            0,
            "IMPLEMENTED must not claim a bit the kernel does not define"
        );
        // And the features we deliberately do NOT implement must be excluded —
        // each of these was advertised as supported before this bead.
        for absent in [
            BtrfsIncompatFeatures::ZONED,
            BtrfsIncompatFeatures::METADATA_UUID,
            BtrfsIncompatFeatures::SIMPLE_QUOTA,
            BtrfsIncompatFeatures::EXTENT_TREE_V2,
            BtrfsIncompatFeatures::RAID_STRIPE_TREE,
        ] {
            assert!(
                !BtrfsIncompatFeatures::IMPLEMENTED.contains(absent),
                "{absent} has no reader in this workspace and must not be claimed"
            );
        }
        for absent in [
            BtrfsCompatRoFeatures::VERITY,
            BtrfsCompatRoFeatures::BLOCK_GROUP_TREE,
        ] {
            assert!(
                !BtrfsCompatRoFeatures::IMPLEMENTED.contains(absent),
                "{absent} cannot be maintained across a write and must not be claimed"
            );
        }
    }

    /// PLANTED NEGATIVE: a gate written as "reject only bits I have NAMED"
    /// accepts this. It must be REJECTED.
    ///
    /// This is the single most likely way to write this check wrong, because it
    /// reads as thorough: enumerate the features, reject the ones you know you
    /// lack. But an incompat bit invented AFTER this table was written is
    /// exactly the case the btrfs incompat contract exists for — an unknown bit
    /// is the strongest possible reason to refuse, not a reason to shrug.
    ///
    /// `unsupported_bits` is therefore `& !IMPLEMENTED`, never `& KNOWN_BAD`.
    #[test]
    fn an_unknown_future_incompat_bit_is_refused_bd_btfeat() {
        let mut sb = supported_feature_superblock();
        // Bit 40: not defined by any kernel this table knows about.
        sb[0xBC..0xC4].copy_from_slice(&(1_u64 << 40).to_le_bytes());
        let parsed = BtrfsSuperblock::parse_superblock_region(&sb).expect("sb parses");

        assert_eq!(parsed.incompat_features().unknown_bits(), 1 << 40);
        assert_eq!(
            parsed.incompat_features().unsupported_bits(),
            1 << 40,
            "an unnamed bit must count as UNSUPPORTED, not merely unknown"
        );
        let err = parsed
            .validate_features_v1()
            .expect_err("a future incompat feature must refuse the mount");
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "incompat_flags",
                    ..
                }
            ),
            "expected an incompat_flags refusal, got {err:?}"
        );
    }

    /// PLANTED NEGATIVE: a gate that treats compat_ro like incompat REFUSES this
    /// filesystem outright. It must MOUNT — read-only.
    ///
    /// The inverse error to the one above, and just as wrong: `BLOCK_GROUP_TREE`
    /// is read-only-compatible precisely so a reader that ignores it can still
    /// read the filesystem. Refusing it at mount would deny access to data we
    /// can read perfectly well. The refusal belongs on the WRITE path only.
    #[test]
    fn an_unsupported_compat_ro_feature_still_reads_bd_btfeat() {
        let mut sb = supported_feature_superblock();
        sb[0xB4..0xBC].copy_from_slice(&BtrfsCompatRoFeatures::BLOCK_GROUP_TREE.0.to_le_bytes());
        let parsed = BtrfsSuperblock::parse_superblock_region(&sb).expect("sb parses");

        parsed
            .validate_features_v1()
            .expect("a read-only-compat feature must NOT block a read mount");
        let err = parsed
            .validate_features_writable_v1()
            .expect_err("...but it must block a WRITE mount");
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "compat_ro_flags",
                    ..
                }
            ),
            "expected a compat_ro_flags refusal, got {err:?}"
        );
    }

    /// A filesystem using only implemented features passes both gates — the
    /// arm that stops this bead from being "refuse everything".
    #[test]
    fn an_ordinary_mkfs_filesystem_passes_both_gates_bd_btfeat() {
        let mut sb = supported_feature_superblock();
        // What a default `mkfs.btrfs` actually sets today.
        let typical = BtrfsIncompatFeatures::MIXED_BACKREF.0
            | BtrfsIncompatFeatures::DEFAULT_SUBVOL.0
            | BtrfsIncompatFeatures::BIG_METADATA.0
            | BtrfsIncompatFeatures::EXTENDED_IREF.0
            | BtrfsIncompatFeatures::SKINNY_METADATA.0
            | BtrfsIncompatFeatures::NO_HOLES.0;
        sb[0xBC..0xC4].copy_from_slice(&typical.to_le_bytes());
        sb[0xB4..0xBC].copy_from_slice(
            &(BtrfsCompatRoFeatures::FREE_SPACE_TREE.0
                | BtrfsCompatRoFeatures::FREE_SPACE_TREE_VALID.0)
                .to_le_bytes(),
        );
        let parsed = BtrfsSuperblock::parse_superblock_region(&sb).expect("sb parses");

        parsed.validate_features_v1().expect("read gate");
        parsed
            .validate_features_writable_v1()
            .expect("write gate: free-space tree is maintained across commit");
        assert_eq!(parsed.incompat_features().unknown_bits(), 0);
    }

    /// A diagnostic must NAME the feature, including one it has no name for.
    ///
    /// "unsupported feature 0x10000000000" sends an operator to a hex table;
    /// "ZONED" sends them to the right answer. And an unnamed bit still has to
    /// appear, or the message silently omits the reason for the refusal.
    #[test]
    fn feature_display_names_known_bits_and_shows_unknown_ones_bd_btfeat() {
        assert_eq!(BtrfsIncompatFeatures(0).to_string(), "(none)");
        assert_eq!(
            BtrfsIncompatFeatures(
                BtrfsIncompatFeatures::ZONED.0 | BtrfsIncompatFeatures::NO_HOLES.0
            )
            .to_string(),
            "NO_HOLES|ZONED"
        );
        assert_eq!(
            BtrfsIncompatFeatures(BtrfsIncompatFeatures::NO_HOLES.0 | (1 << 40)).to_string(),
            "NO_HOLES|0x10000000000",
            "an unnamed bit must still be reported, in hex"
        );
        assert_eq!(
            BtrfsCompatRoFeatures(BtrfsCompatRoFeatures::BLOCK_GROUP_TREE.0).to_string(),
            "BLOCK_GROUP_TREE"
        );
    }

    /// A minimal superblock that parses, with both feature fields zeroed so a
    /// test can set exactly the bits it is about.
    fn supported_feature_superblock() -> [u8; BTRFS_SUPER_INFO_SIZE] {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        set_valid_superblock_device_accounting(&mut sb);
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb
    }

    /// The superblock parser refuses the checksum algorithms FrankenFS does not
    /// implement — and, since csum-type parity landed, ACCEPTS the one it does.
    ///
    /// This test used `csum_type = 1` (XXHASH64) as its example of "unsupported",
    /// which was true when it was written and is exactly the limitation bd-btcsum
    /// removed. Pointing it at SHA256/BLAKE2b keeps the refusal covered, and the
    /// acceptance arm below is what stops the gate quietly narrowing again.
    #[test]
    fn superblock_rejects_unsupported_csum_type() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        set_valid_superblock_device_accounting(&mut sb);
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());

        for csum_type in [4, 9, u16::MAX] {
            sb[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(
                matches!(
                    err,
                    ParseError::InvalidField {
                        field: "csum_type",
                        ..
                    }
                ),
                "csum_type {csum_type} must be refused, got: {err:?}"
            );
        }

        for csum_type in [
            ffs_types::BTRFS_CSUM_TYPE_CRC32C,
            ffs_types::BTRFS_CSUM_TYPE_XXHASH64,
            ffs_types::BTRFS_CSUM_TYPE_SHA256,
            ffs_types::BTRFS_CSUM_TYPE_BLAKE2B,
        ] {
            sb[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
            let parsed = BtrfsSuperblock::parse_superblock_region(&sb)
                .expect("an implemented checksum algorithm must parse");
            assert_eq!(parsed.csum_type, csum_type);
        }
    }

    #[test]
    fn superblock_rejects_zero_total_bytes() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&0_u64.to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&0_u64.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "total_bytes",
                reason: "must be non-zero",
            }
        );
    }

    #[test]
    fn superblock_rejects_bytes_used_above_total() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&4096_u64.to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&4097_u64.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "bytes_used",
                reason: "exceeds total_bytes",
            }
        );
    }

    #[test]
    fn superblock_rejects_zero_num_devices() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&4096_u64.to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&0_u64.to_le_bytes());
        sb[0x88..0x90].copy_from_slice(&0_u64.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "num_devices",
                reason: "must be non-zero",
            }
        );
    }

    #[test]
    fn map_logical_to_physical_hit() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000, // logical start = 16 MiB
            },
            length: 0x80_0000, // 8 MiB
            owner: 2,
            stripe_len: 0x1_0000,
            chunk_type: 2,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 1,
            sub_stripes: 0,
            stripes: vec![BtrfsStripe {
                devid: 1,
                offset: 0x20_0000, // physical start = 2 MiB
                dev_uuid: [0; 16],
            }],
        }];

        // Hit: logical 16.5 MiB → physical 2.5 MiB
        let result = map_logical_to_physical(&chunks, 0x108_0000).expect("mapping should succeed");
        let mapping = result.expect("should find a mapping");
        assert_eq!(mapping.devid, 1);
        assert_eq!(mapping.physical, 0x28_0000);
    }

    fn raid56_row_chunk(num_stripes: u16, stripe_len: u64, raid6: bool) -> BtrfsChunkEntry {
        BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000,
            },
            length: stripe_len * u64::from(num_stripes) * 8,
            owner: 2,
            stripe_len,
            chunk_type: if raid6 { 1 << 8 } else { 1 << 7 },
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes,
            sub_stripes: 0,
            stripes: (1..=u64::from(num_stripes))
                .map(|devid| BtrfsStripe {
                    devid,
                    offset: 0x20_0000 + devid * 0x100_0000,
                    dev_uuid: [0; 16],
                })
                .collect(),
        }
    }

    // bd-hk5w3: the row resolver must reproduce the Linux ordered rotation —
    // row r places logical slot j on device ((r % num) + j) % num and the
    // parity slots follow — because reconstruction XORs exactly the surviving
    // slots of THAT row.
    #[test]
    fn resolve_raid56_row_rotates_raid5_data_and_parity() {
        let chunk = raid56_row_chunk(3, 0x1000, false);
        for r in 0_u64..4 {
            let offset = 0x100_0000 + r * 0x2000 + 0x10;
            let row = resolve_raid56_row(std::slice::from_ref(&chunk), offset)
                .expect("resolution succeeds")
                .expect("logical is inside the chunk");
            let expected_data: Vec<usize> = [(r % 3), ((r + 1) % 3)]
                .iter()
                .map(|d| *d as usize)
                .collect();
            let expected_parity: Vec<usize> = [((r + 2) % 3) as usize].to_vec();
            assert_eq!(row.data_device_idx, expected_data, "row {r}");
            assert_eq!(row.parity_device_idx, expected_parity, "row {r}");
            assert_eq!(row.parity_slots.len(), 1, "RAID5 has one parity slot");
            assert_eq!(row.offset_in_stripe, 0x10);
            for (slot, idx) in row.data_slots.iter().chain(row.parity_slots.iter()).zip(
                row.data_device_idx
                    .iter()
                    .chain(row.parity_device_idx.iter()),
            ) {
                assert_eq!(slot.devid, chunk.stripes[*idx].devid);
                let expected =
                    0x20_0000 + chunk.stripes[*idx].devid * 0x100_0000 + r * 0x1000 + 0x10;
                assert_eq!(slot.physical, expected, "row {r} slot on device {idx}");
            }
        }
    }

    #[test]
    fn resolve_raid56_row_rotates_raid6_dual_parity() {
        let chunk = raid56_row_chunk(4, 0x1000, true);
        // Linux f011c2b2 doc example: 4-device RAID6 rows are [0,1], [1,2],
        // [2,3], [3,0] with the two parity slots following each.
        let expected = [
            ([0_usize, 1], [2_usize, 3]),
            ([1, 2], [3, 0]),
            ([2, 3], [0, 1]),
            ([3, 0], [1, 2]),
        ];
        for (r, (data, parity)) in expected.iter().enumerate() {
            let offset = 0x100_0000 + r as u64 * 0x2000;
            let row = resolve_raid56_row(std::slice::from_ref(&chunk), offset)
                .expect("resolution succeeds")
                .expect("logical is inside the chunk");
            assert_eq!(row.data_device_idx, *data, "row {r}");
            assert_eq!(row.parity_device_idx, *parity, "row {r}");
            assert_eq!(row.parity_slots.len(), 2, "RAID6 has P and Q");
        }
    }

    #[test]
    fn resolve_raid56_row_none_for_non_raid56_and_outside_chunk() {
        let mut chunk = raid56_row_chunk(3, 0x1000, false);
        chunk.chunk_type = 1; // single
        assert!(
            resolve_raid56_row(std::slice::from_ref(&chunk), 0x100_0010)
                .unwrap()
                .is_none()
        );
        chunk.chunk_type = 1 << 7;
        assert!(
            resolve_raid56_row(
                std::slice::from_ref(&chunk),
                0x100_0000 + 0x1000 * 3 * 8 + 8
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn map_logical_to_physical_rejects_physical_address_overflow() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0,
            },
            length: 8,
            owner: 2,
            stripe_len: 4,
            chunk_type: chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 1,
            sub_stripes: 0,
            stripes: vec![BtrfsStripe {
                devid: 1,
                offset: u64::MAX - 3,
                dev_uuid: [0; 16],
            }],
        }];

        let boundary = map_logical_to_physical(&chunks, 3)
            .expect("boundary mapping should be valid")
            .expect("chunk should cover boundary logical address");
        assert_eq!(boundary.physical, u64::MAX);

        let err = map_logical_to_physical(&chunks, 4).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_offset",
                reason: "physical address overflow",
            }
        );
    }

    #[test]
    fn map_logical_rejects_overflowing_chunk_range() {
        let chunk = BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: u64::MAX - 3,
            },
            length: 8,
            owner: 2,
            stripe_len: 4,
            chunk_type: chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 1,
            sub_stripes: 0,
            stripes: vec![BtrfsStripe {
                devid: 1,
                offset: 0,
                dev_uuid: [0; 16],
            }],
        };

        for err in [
            map_logical_to_physical(std::slice::from_ref(&chunk), u64::MAX - 3).unwrap_err(),
            map_logical_to_stripes(&[chunk], u64::MAX - 3).unwrap_err(),
        ] {
            assert_eq!(
                err,
                ParseError::InvalidField {
                    field: "chunk_length",
                    reason: "logical range overflow",
                }
            );
        }
    }

    #[test]
    fn map_logical_to_stripes_rejects_physical_address_overflow() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0,
            },
            length: 8,
            owner: 2,
            stripe_len: 4,
            chunk_type: chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 1,
            sub_stripes: 0,
            stripes: vec![BtrfsStripe {
                devid: 1,
                offset: u64::MAX - 3,
                dev_uuid: [0; 16],
            }],
        }];

        let boundary = map_logical_to_stripes(&chunks, 3)
            .expect("boundary stripe mapping should be valid")
            .expect("chunk should cover boundary logical address");
        assert_eq!(boundary.profile, BtrfsRaidProfile::Single);
        assert_eq!(boundary.stripes.len(), 1);
        assert_eq!(boundary.stripes[0].physical, u64::MAX);

        let err = map_logical_to_stripes(&chunks, 4).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_offset",
                reason: "physical address overflow",
            }
        );
    }

    #[test]
    fn map_logical_to_physical_miss() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000,
            },
            length: 0x80_0000,
            owner: 2,
            stripe_len: 0x1_0000,
            chunk_type: 2,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 1,
            sub_stripes: 0,
            stripes: vec![BtrfsStripe {
                devid: 1,
                offset: 0x20_0000,
                dev_uuid: [0; 16],
            }],
        }];

        // Miss: logical address outside the chunk range
        let result = map_logical_to_physical(&chunks, 0x200_0000).expect("no error");
        assert!(result.is_none());
    }

    #[test]
    fn map_logical_to_physical_rejects_multi_device_profile() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000,
            },
            length: 0x80_0000,
            owner: 2,
            stripe_len: 0x1_0000,
            chunk_type: chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 2,
            sub_stripes: 0,
            stripes: vec![
                BtrfsStripe {
                    devid: 1,
                    offset: 0x20_0000,
                    dev_uuid: [0; 16],
                },
                BtrfsStripe {
                    devid: 2,
                    offset: 0x30_0000,
                    dev_uuid: [0; 16],
                },
            ],
        }];

        let err = map_logical_to_physical(&chunks, 0x100_0000).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "chunk_type",
                ..
            }
        ));
    }

    #[test]
    fn map_logical_to_physical_rejects_single_with_multiple_stripes() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000,
            },
            length: 0x80_0000,
            owner: 2,
            stripe_len: 0x1_0000,
            chunk_type: chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 2,
            sub_stripes: 0,
            stripes: vec![
                BtrfsStripe {
                    devid: 1,
                    offset: 0x20_0000,
                    dev_uuid: [0; 16],
                },
                BtrfsStripe {
                    devid: 1,
                    offset: 0x28_0000,
                    dev_uuid: [0; 16],
                },
            ],
        }];

        let err = map_logical_to_physical(&chunks, 0x100_0000).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn map_logical_to_physical_rejects_dup_with_mixed_devices() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000,
            },
            length: 0x80_0000,
            owner: 2,
            stripe_len: 0x1_0000,
            chunk_type: chunk_type_flags::BTRFS_BLOCK_GROUP_DUP,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 2,
            sub_stripes: 0,
            stripes: vec![
                BtrfsStripe {
                    devid: 1,
                    offset: 0x20_0000,
                    dev_uuid: [0; 16],
                },
                BtrfsStripe {
                    devid: 2,
                    offset: 0x28_0000,
                    dev_uuid: [0; 16],
                },
            ],
        }];

        let err = map_logical_to_physical(&chunks, 0x100_0000).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "stripe_devid",
                ..
            }
        ));
    }

    #[test]
    fn map_logical_to_physical_empty_chunks() {
        let result = map_logical_to_physical(&[], 0x1000).expect("no error");
        assert!(result.is_none());
    }

    #[test]
    fn parse_sys_chunk_array_empty() {
        let entries = parse_sys_chunk_array(&[]).expect("empty array is valid");
        assert_eq!(entries, [] as [BtrfsChunkEntry; 0]);
    }

    #[test]
    fn parse_sys_chunk_array_truncated_key() {
        let data = [0_u8; 10]; // too short for a disk_key
        let err = parse_sys_chunk_array(&data).unwrap_err();
        assert!(matches!(err, ParseError::InsufficientData { .. }));
    }

    #[test]
    fn parse_sys_chunk_array_rejects_non_chunk_item_key() {
        let key = BtrfsKey {
            objectid: BTRFS_FIRST_CHUNK_TREE_OBJECTID,
            item_type: BTRFS_CHUNK_ITEM_KEY.wrapping_add(1),
            offset: 0,
        };
        let data = build_sys_chunk_entry(key, 1);
        let err = parse_sys_chunk_array(&data).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "sys_chunk_key_type",
                ..
            }
        ));
    }

    #[test]
    fn parse_sys_chunk_array_rejects_unexpected_objectid() {
        let key = BtrfsKey {
            objectid: BTRFS_FIRST_CHUNK_TREE_OBJECTID + 1,
            item_type: BTRFS_CHUNK_ITEM_KEY,
            offset: 0,
        };
        let data = build_sys_chunk_entry(key, 1);
        let err = parse_sys_chunk_array(&data).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "sys_chunk_key_objectid",
                ..
            }
        ));
    }

    #[test]
    fn parse_sys_chunk_array_rejects_multiple_raid_profiles() {
        let mut data = vec![0_u8; BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE + BTRFS_STRIPE_SIZE];
        data[0..8].copy_from_slice(&256_u64.to_le_bytes());
        data[8] = 228;
        data[9..17].copy_from_slice(&0_u64.to_le_bytes());
        let c = BTRFS_DISK_KEY_SIZE;
        data[c..c + 8].copy_from_slice(&4096_u64.to_le_bytes());
        data[c + 8..c + 16].copy_from_slice(&2_u64.to_le_bytes());
        data[c + 16..c + 24].copy_from_slice(&4096_u64.to_le_bytes());
        let chunk_type = chunk_type_flags::BTRFS_BLOCK_GROUP_DATA
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1;
        data[c + 24..c + 32].copy_from_slice(&chunk_type.to_le_bytes());
        data[c + 32..c + 36].copy_from_slice(&4096_u32.to_le_bytes());
        data[c + 36..c + 40].copy_from_slice(&4096_u32.to_le_bytes());
        data[c + 40..c + 44].copy_from_slice(&4096_u32.to_le_bytes());
        data[c + 44..c + 46].copy_from_slice(&1_u16.to_le_bytes());
        data[c + 46..c + 48].copy_from_slice(&0_u16.to_le_bytes());
        let s = c + BTRFS_CHUNK_FIXED_SIZE;
        data[s..s + 8].copy_from_slice(&1_u64.to_le_bytes());
        data[s + 8..s + 16].copy_from_slice(&0_u64.to_le_bytes());

        let err = parse_sys_chunk_array(&data).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "chunk_type",
                ..
            }
        ));
    }

    #[test]
    fn parse_sys_chunk_array_rejects_invalid_mirror_stripe_layouts() {
        let key = BtrfsKey {
            objectid: BTRFS_FIRST_CHUNK_TREE_OBJECTID,
            item_type: BTRFS_CHUNK_ITEM_KEY,
            offset: 0,
        };
        let c = BTRFS_DISK_KEY_SIZE;

        let mut single_extra = build_sys_chunk_entry(key, 2);
        single_extra[c + 24..c + 32]
            .copy_from_slice(&chunk_type_flags::BTRFS_BLOCK_GROUP_DATA.to_le_bytes());
        let err = parse_sys_chunk_array(&single_extra).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                reason: "single chunk must have exactly one stripe",
            }
        );

        let mut raid1_too_few = build_sys_chunk_entry(key, 1);
        raid1_too_few[c + 24..c + 32].copy_from_slice(
            &(chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1)
                .to_le_bytes(),
        );
        let err = parse_sys_chunk_array(&raid1_too_few).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                reason: "RAID1 chunk must have at least two stripes",
            }
        );

        let mut dup_mixed = build_sys_chunk_entry(key, 2);
        dup_mixed[c + 24..c + 32].copy_from_slice(
            &(chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_DUP)
                .to_le_bytes(),
        );
        let err = parse_sys_chunk_array(&dup_mixed).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_devid",
                reason: "DUP chunk must use a single device",
            }
        );
    }

    #[test]
    fn checked_item_table_end_rejects_overflow() {
        // Reasonable item counts compute a valid end past the header.
        assert!(checked_item_table_end(0, BTRFS_ITEM_SIZE, "items").is_ok());
        assert!(checked_item_table_end(100, BTRFS_ITEM_SIZE, "items").is_ok());
        // A count that overflows usize when multiplied by the item size is
        // rejected, so a corrupt header cannot drive a huge allocation.
        let err = checked_item_table_end(usize::MAX, BTRFS_ITEM_SIZE, "items").unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    reason: "overflow",
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn parse_leaf_items_smoke() {
        let mut block = vec![0_u8; 512];

        block[0x60..0x64].copy_from_slice(&1_u32.to_le_bytes());
        block[0x64] = 0;

        // first item at header+0
        let base = BTRFS_HEADER_SIZE;
        block[base..base + 8].copy_from_slice(&123_u64.to_le_bytes());
        block[base + 8] = 42;
        block[base + 9..base + 17].copy_from_slice(&999_u64.to_le_bytes());
        block[base + 17..base + 21]
            .copy_from_slice(&(400_u32 - u32::try_from(BTRFS_HEADER_SIZE).unwrap()).to_le_bytes());
        block[base + 21..base + 25].copy_from_slice(&8_u32.to_le_bytes());

        let (_, items) = parse_leaf_items(&block).expect("leaf parse");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].key.objectid, 123);
        assert_eq!(items[0].key.item_type, 42);
        assert_eq!(items[0].key.offset, 999);
        assert_eq!(items[0].data_offset, 400);
        assert_eq!(items[0].data_size, 8);
    }

    #[test]
    fn parse_leaf_items_rejects_unsorted_keys() {
        let mut block = make_block(512, 2, 0);
        let header_size = u32::try_from(BTRFS_HEADER_SIZE).expect("header size fits");

        let b0 = BTRFS_HEADER_SIZE;
        block[b0..b0 + 8].copy_from_slice(&2_u64.to_le_bytes());
        block[b0 + 8] = 1;
        block[b0 + 9..b0 + 17].copy_from_slice(&0_u64.to_le_bytes());
        block[b0 + 17..b0 + 21].copy_from_slice(&(300_u32 - header_size).to_le_bytes());
        block[b0 + 21..b0 + 25].copy_from_slice(&4_u32.to_le_bytes());

        let b1 = BTRFS_HEADER_SIZE + BTRFS_ITEM_SIZE;
        block[b1..b1 + 8].copy_from_slice(&1_u64.to_le_bytes());
        block[b1 + 8] = 1;
        block[b1 + 9..b1 + 17].copy_from_slice(&0_u64.to_le_bytes());
        block[b1 + 17..b1 + 21].copy_from_slice(&(320_u32 - header_size).to_le_bytes());
        block[b1 + 21..b1 + 25].copy_from_slice(&4_u32.to_le_bytes());

        let err = parse_leaf_items(&block).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "item_key",
                reason: "leaf item keys not strictly increasing",
            }
        );
    }

    /// Helper: build a minimal valid block with a header (zeros except nritems + level).
    fn make_block(size: usize, nritems: u32, level: u8) -> Vec<u8> {
        let mut block = vec![0_u8; size];
        block[0x60..0x64].copy_from_slice(&nritems.to_le_bytes());
        block[0x64] = level;
        block
    }

    #[test]
    fn parse_internal_items_smoke() {
        let mut block = make_block(4096, 2, 1);

        // Item 0: key(256, 132, 0) → blockptr=0x4000, gen=10
        let b0 = BTRFS_HEADER_SIZE;
        block[b0..b0 + 8].copy_from_slice(&256_u64.to_le_bytes());
        block[b0 + 8] = 132;
        block[b0 + 9..b0 + 17].copy_from_slice(&0_u64.to_le_bytes());
        block[b0 + 17..b0 + 25].copy_from_slice(&0x4000_u64.to_le_bytes());
        block[b0 + 25..b0 + 33].copy_from_slice(&10_u64.to_le_bytes());

        // Item 1: key(512, 132, 100) → blockptr=0x8000, gen=10
        let b1 = BTRFS_HEADER_SIZE + BTRFS_KEY_PTR_SIZE;
        block[b1..b1 + 8].copy_from_slice(&512_u64.to_le_bytes());
        block[b1 + 8] = 132;
        block[b1 + 9..b1 + 17].copy_from_slice(&100_u64.to_le_bytes());
        block[b1 + 17..b1 + 25].copy_from_slice(&0x8000_u64.to_le_bytes());
        block[b1 + 25..b1 + 33].copy_from_slice(&10_u64.to_le_bytes());

        let (header, ptrs) = parse_internal_items(&block).expect("internal parse");
        assert_eq!(header.level, 1);
        assert_eq!(ptrs.len(), 2);
        assert_eq!(ptrs[0].key.objectid, 256);
        assert_eq!(ptrs[0].blockptr, 0x4000);
        assert_eq!(ptrs[0].generation, 10);
        assert_eq!(ptrs[1].key.objectid, 512);
        assert_eq!(ptrs[1].blockptr, 0x8000);
    }

    #[test]
    fn parse_internal_items_rejects_unsorted_keys() {
        let mut block = make_block(4096, 2, 1);

        let b0 = BTRFS_HEADER_SIZE;
        block[b0..b0 + 8].copy_from_slice(&2_u64.to_le_bytes());
        block[b0 + 8] = 1;
        block[b0 + 9..b0 + 17].copy_from_slice(&0_u64.to_le_bytes());
        block[b0 + 17..b0 + 25].copy_from_slice(&0x4000_u64.to_le_bytes());
        block[b0 + 25..b0 + 33].copy_from_slice(&10_u64.to_le_bytes());

        let b1 = BTRFS_HEADER_SIZE + BTRFS_KEY_PTR_SIZE;
        block[b1..b1 + 8].copy_from_slice(&1_u64.to_le_bytes());
        block[b1 + 8] = 1;
        block[b1 + 9..b1 + 17].copy_from_slice(&0_u64.to_le_bytes());
        block[b1 + 17..b1 + 25].copy_from_slice(&0x8000_u64.to_le_bytes());
        block[b1 + 25..b1 + 33].copy_from_slice(&10_u64.to_le_bytes());

        let err = parse_internal_items(&block).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "key_ptrs.key",
                reason: "internal item keys not strictly increasing",
            }
        );
    }

    #[test]
    fn parse_internal_items_rejects_leaf() {
        let block = make_block(4096, 0, 0);
        let err = parse_internal_items(&block).unwrap_err();
        assert!(
            matches!(err, ParseError::InvalidField { field: "level", .. }),
            "expected level error, got: {err:?}"
        );
    }

    #[test]
    fn parse_internal_items_rejects_zero_blockptr() {
        let mut block = make_block(4096, 1, 1);
        // key is valid but blockptr is zero
        let b0 = BTRFS_HEADER_SIZE;
        block[b0..b0 + 8].copy_from_slice(&256_u64.to_le_bytes());
        block[b0 + 8] = 132;
        // blockptr stays zero (from make_block)

        let err = parse_internal_items(&block).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "blockptr",
                    ..
                }
            ),
            "expected blockptr error, got: {err:?}"
        );
    }

    /// bd-ormcf — Kernel-conformance pin for the btrfs_super_block
    /// field offsets per fs/btrfs/btrfs_tree.h. Each field is stamped
    /// with a UNIQUE non-zero magic at its canonical kernel offset,
    /// then a single BtrfsSuperblock::parse_superblock_region call
    /// must round-trip every field. The btrfs superblock is the entry
    /// point for every mount/probe; a regression that drifted any
    /// single offset would silently corrupt the bootstrap state and
    /// either fail to mount or mount with wrong tree pointers.
    ///
    /// Sister kernel pins: bd-latwe (BtrfsHeader), bd-na4cc
    /// (BtrfsDevItem), bd-h117q (size constants), bd-2zmia (slot
    /// layouts), bd-swwp0 (parse_extent_data), bd-nzs5f
    /// (parse_inode_item), bd-xbqdw (parse_root_item).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn btrfs_super_block_kernel_offsets_match_btrfs_tree_h() {
        // 32-byte csum and 16-byte fsid: distinct first/last bytes so
        // a slice-direction drift surfaces.
        let mut csum = [0_u8; 32];
        csum[0] = 0xC1;
        csum[31] = 0xC2;
        let mut fsid = [0_u8; 16];
        fsid[0] = 0xF1;
        fsid[15] = 0xF2;

        // Distinct non-zero magics. Constraints:
        //   bytes_used must be <= total_bytes
        //   sectorsize / nodesize must be non-zero power-of-two <= 256K
        //   stripesize must be 0 or power-of-two <= 256K
        //   root_level / chunk_root_level / log_root_level must be <= 7
        //   csum_type must be 0..=3
        //   sys_chunk_array_size must be <= 2048
        //   magic must equal BTRFS_MAGIC
        let bytenr = 0x3030_3030_3030_3030_u64;
        let flags = 0x3838_3838_3838_3838_u64;
        let generation = 0x4848_4848_4848_4848_u64;
        let root = 0x5050_5050_5050_5050_u64;
        let chunk_root = 0x5858_5858_5858_5858_u64;
        let log_root = 0x6060_6060_6060_6060_u64;
        let total_bytes = 0x7070_7070_7070_7070_u64;
        let bytes_used = 0x0000_0000_0000_0010_u64; // small, < total_bytes
        let root_dir_objectid = 0x8080_8080_8080_8080_u64;
        let num_devices = 0x8888_8888_8888_8888_u64;
        let sectorsize: u32 = 0x1000; // 4096
        let nodesize: u32 = 0x4000; // 16384
        let stripesize: u32 = 0x10000; // 65536
        let sys_chunk_array_size: u32 = 0; // no payload to satisfy bounds easily
        let compat_flags = 0xACAC_ACAC_ACAC_ACAC_u64;
        let compat_ro_flags = 0xB4B4_B4B4_B4B4_B4B4_u64;
        let incompat_flags = 0xBCBC_BCBC_BCBC_BCBC_u64;
        let csum_type: u16 = ffs_types::BTRFS_CSUM_TYPE_CRC32C;
        let root_level: u8 = 0x05;
        let chunk_root_level: u8 = 0x06;
        let log_root_level: u8 = 0x07;
        let label_seed: &[u8] = b"FRANKEN-PIN";

        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x00..0x20].copy_from_slice(&csum);
        sb[0x20..0x30].copy_from_slice(&fsid);
        sb[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
        sb[0x38..0x40].copy_from_slice(&flags.to_le_bytes());
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x48..0x50].copy_from_slice(&generation.to_le_bytes());
        sb[0x50..0x58].copy_from_slice(&root.to_le_bytes());
        sb[0x58..0x60].copy_from_slice(&chunk_root.to_le_bytes());
        sb[0x60..0x68].copy_from_slice(&log_root.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&total_bytes.to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&bytes_used.to_le_bytes());
        sb[0x80..0x88].copy_from_slice(&root_dir_objectid.to_le_bytes());
        sb[0x88..0x90].copy_from_slice(&num_devices.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&sectorsize.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&nodesize.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&stripesize.to_le_bytes());
        sb[0xA0..0xA4].copy_from_slice(&sys_chunk_array_size.to_le_bytes());
        sb[0xAC..0xB4].copy_from_slice(&compat_flags.to_le_bytes());
        sb[0xB4..0xBC].copy_from_slice(&compat_ro_flags.to_le_bytes());
        sb[0xBC..0xC4].copy_from_slice(&incompat_flags.to_le_bytes());
        sb[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
        sb[0xC6] = root_level;
        sb[0xC7] = chunk_root_level;
        sb[0xC8] = log_root_level;
        sb[BTRFS_SUPER_LABEL_OFFSET..BTRFS_SUPER_LABEL_OFFSET + label_seed.len()]
            .copy_from_slice(label_seed);

        let parsed =
            BtrfsSuperblock::parse_superblock_region(&sb).expect("kernel-stamped sb must parse");

        assert_eq!(parsed.csum, csum, "csum @ 0x00..0x20");
        assert_eq!(parsed.fsid, fsid, "fsid @ 0x20..0x30");
        assert_eq!(parsed.bytenr, bytenr, "bytenr @ 0x30..0x38");
        assert_eq!(parsed.flags, flags, "flags @ 0x38..0x40");
        assert_eq!(parsed.magic, BTRFS_MAGIC, "magic @ 0x40..0x48");
        assert_eq!(parsed.generation, generation, "generation @ 0x48..0x50");
        assert_eq!(parsed.root, root, "root @ 0x50..0x58");
        assert_eq!(parsed.chunk_root, chunk_root, "chunk_root @ 0x58..0x60");
        assert_eq!(parsed.log_root, log_root, "log_root @ 0x60..0x68");
        assert_eq!(parsed.total_bytes, total_bytes, "total_bytes @ 0x70..0x78");
        assert_eq!(parsed.bytes_used, bytes_used, "bytes_used @ 0x78..0x80");
        assert_eq!(
            parsed.root_dir_objectid, root_dir_objectid,
            "root_dir_objectid @ 0x80..0x88"
        );
        assert_eq!(parsed.num_devices, num_devices, "num_devices @ 0x88..0x90");
        assert_eq!(parsed.sectorsize, sectorsize, "sectorsize @ 0x90..0x94");
        assert_eq!(parsed.nodesize, nodesize, "nodesize @ 0x94..0x98");
        assert_eq!(parsed.stripesize, stripesize, "stripesize @ 0x9C..0xA0");
        assert_eq!(
            parsed.sys_chunk_array_size, sys_chunk_array_size,
            "sys_chunk_array_size @ 0xA0..0xA4"
        );
        assert_eq!(
            parsed.compat_flags, compat_flags,
            "compat_flags @ 0xAC..0xB4"
        );
        assert_eq!(
            parsed.compat_ro_flags, compat_ro_flags,
            "compat_ro_flags @ 0xB4..0xBC"
        );
        assert_eq!(
            parsed.incompat_flags, incompat_flags,
            "incompat_flags @ 0xBC..0xC4"
        );
        assert_eq!(parsed.csum_type, csum_type, "csum_type @ 0xC4..0xC6");
        assert_eq!(parsed.root_level, root_level, "root_level @ 0xC6");
        assert_eq!(
            parsed.chunk_root_level, chunk_root_level,
            "chunk_root_level @ 0xC7"
        );
        assert_eq!(
            parsed.log_root_level, log_root_level,
            "log_root_level @ 0xC8"
        );
        assert_eq!(
            parsed.label,
            std::str::from_utf8(label_seed).unwrap(),
            "label @ BTRFS_SUPER_LABEL_OFFSET (0x12B)"
        );
    }

    /// bd-2zmia — Kernel-conformance pin for the btrfs_key_ptr slot
    /// field offsets per fs/btrfs/ctree.h. parse_internal_items reads
    /// each slot at BTRFS_HEADER_SIZE + idx*BTRFS_KEY_PTR_SIZE with
    /// disk_key (objectid u64@0, type u8@8, offset u64@9) + blockptr
    /// u64@17 + generation u64@25. Each field is stamped with a UNIQUE
    /// non-zero magic; a regression that drifted any offset would
    /// mis-route key↔blockptr silently — and parse_internal_items runs
    /// on every walk_tree internal-node descent.
    ///
    /// Sister pins: bd-latwe (BtrfsHeader fields), bd-h117q (size
    /// constants), bd-na4cc (BtrfsDevItem fields), bd-nzs5f
    /// (parse_inode_item), bd-xbqdw (parse_root_item), bd-kelr0
    /// (parse_inode_refs), bd-m9u35 (parse_root_ref), bd-swwp0
    /// (parse_extent_data).
    /// bd-usqb3 — Kernel-conformance pin for parse_chunk_header field
    /// offsets per fs/btrfs/btrfs_tree.h (struct btrfs_chunk, 48-byte
    /// fixed header). Each of 9 fields is stamped with a UNIQUE
    /// non-zero magic at its canonical kernel offset, then a single
    /// parse_sys_chunk_array call must round-trip every field. The
    /// 48-byte chunk header is read on every mount/probe of every
    /// multi-device btrfs filesystem (via parse_sys_chunk_array) and
    /// on every walk_chunk_tree descent (via parse_chunk_item, which
    /// shares parse_chunk_header). A regression that drifted any
    /// offset would mis-route chunk_type-vs-io_align silently.
    ///
    /// Sister pins: bd-latwe (BtrfsHeader), bd-na4cc (BtrfsDevItem),
    /// bd-ormcf (BtrfsSuperblock), bd-2zmia (slot layouts), bd-h117q
    /// (size constants).
    #[test]
    fn parse_chunk_header_kernel_offsets_match_btrfs_tree_h() {
        // sys_chunk_array entry layout: btrfs_disk_key (17) +
        // btrfs_chunk_fixed (48) + 1 btrfs_stripe (32) = 97 bytes.
        let mut data = vec![0_u8; 17 + 48 + 32];

        // Distinct non-zero magics. Constraints from parser:
        //   key.objectid == BTRFS_FIRST_CHUNK_TREE_OBJECTID (256)
        //   key.item_type == BTRFS_CHUNK_ITEM_KEY (228)
        //   chunk_type RAID-bits.count_ones() <= 1 (use 0 RAID bits)
        //   length, stripe_len, num_stripes != 0
        //   stripe.devid != 0
        let length = 0x0010_0000_u64; // 1 MiB chunk
        let owner = 0x8888_8888_8888_8888_u64;
        let stripe_len = 0x0001_0000_u64; // 64 KiB
        // chunk_type = DATA (single-device, no RAID bits) so
        // RAID_MASK & chunk_type == 0 (passes count_ones <= 1).
        let chunk_type = chunk_type_flags::BTRFS_BLOCK_GROUP_DATA;
        let io_align: u32 = 0x2020_2020;
        let io_width: u32 = 0x2424_2424;
        let sector_size: u32 = 0x2828_2828;
        let num_stripes: u16 = 1; // must match the trailing stripe count
        let sub_stripes: u16 = 0x2E2E;

        // disk_key @ 0..17
        data[0..8].copy_from_slice(&BTRFS_FIRST_CHUNK_TREE_OBJECTID.to_le_bytes());
        data[8] = BTRFS_CHUNK_ITEM_KEY;
        data[9..17].copy_from_slice(&0x0000_0000_0000_0010_u64.to_le_bytes());

        // chunk_header @ 17..65 (= 17 + 48)
        let base = 17;
        data[base..base + 8].copy_from_slice(&length.to_le_bytes());
        data[base + 8..base + 16].copy_from_slice(&owner.to_le_bytes());
        data[base + 16..base + 24].copy_from_slice(&stripe_len.to_le_bytes());
        data[base + 24..base + 32].copy_from_slice(&chunk_type.to_le_bytes());
        data[base + 32..base + 36].copy_from_slice(&io_align.to_le_bytes());
        data[base + 36..base + 40].copy_from_slice(&io_width.to_le_bytes());
        data[base + 40..base + 44].copy_from_slice(&sector_size.to_le_bytes());
        data[base + 44..base + 46].copy_from_slice(&num_stripes.to_le_bytes());
        data[base + 46..base + 48].copy_from_slice(&sub_stripes.to_le_bytes());

        // stripe @ 65..97: devid u64 + offset u64 + dev_uuid[16]
        let stripe_devid = 0x4141_4141_4141_4141_u64;
        let stripe_offset = 0x4949_4949_4949_4949_u64;
        let mut stripe_uuid = [0_u8; 16];
        stripe_uuid[0] = 0x51;
        stripe_uuid[15] = 0x60;
        let s_base = base + 48;
        data[s_base..s_base + 8].copy_from_slice(&stripe_devid.to_le_bytes());
        data[s_base + 8..s_base + 16].copy_from_slice(&stripe_offset.to_le_bytes());
        data[s_base + 16..s_base + 32].copy_from_slice(&stripe_uuid);

        let entries = parse_sys_chunk_array(&data).expect("kernel-stamped chunk must parse");
        assert_eq!(entries.len(), 1, "exactly one chunk entry");

        let entry = &entries[0];
        // chunk_header fields.
        assert_eq!(entry.length, length, "length @ chunk_base+0");
        assert_eq!(entry.owner, owner, "owner @ chunk_base+8");
        assert_eq!(entry.stripe_len, stripe_len, "stripe_len @ chunk_base+16");
        assert_eq!(entry.chunk_type, chunk_type, "chunk_type @ chunk_base+24");
        assert_eq!(entry.io_align, io_align, "io_align @ chunk_base+32");
        assert_eq!(entry.io_width, io_width, "io_width @ chunk_base+36");
        assert_eq!(
            entry.sector_size, sector_size,
            "sector_size @ chunk_base+40"
        );
        assert_eq!(
            entry.num_stripes, num_stripes,
            "num_stripes @ chunk_base+44"
        );
        assert_eq!(
            entry.sub_stripes, sub_stripes,
            "sub_stripes @ chunk_base+46"
        );
        // Embedded stripe fields.
        assert_eq!(entry.stripes.len(), 1);
        assert_eq!(
            entry.stripes[0].devid, stripe_devid,
            "stripe.devid @ stripe_base+0"
        );
        assert_eq!(
            entry.stripes[0].offset, stripe_offset,
            "stripe.offset @ stripe_base+8"
        );
        assert_eq!(
            entry.stripes[0].dev_uuid, stripe_uuid,
            "stripe.dev_uuid @ stripe_base+16..32"
        );
        // Size-arithmetic checks: BTRFS_CHUNK_FIXED_SIZE = 48,
        // BTRFS_STRIPE_SIZE = 32, sum + disk_key (17) = 97 bytes.
        assert_eq!(BTRFS_CHUNK_FIXED_SIZE, 48);
        assert_eq!(BTRFS_STRIPE_SIZE, 32);
    }

    #[test]
    fn parse_internal_items_kernel_slot_offsets_match_ctree_h() {
        // 4096-byte block, 1 slot, level=1 (internal node).
        let mut block = make_block(4096, 1, 1);

        // Distinct non-zero magics so an offset drift produces a
        // cross-field collision. item_type byte chosen to be unique
        // among all bytes in the slot region.
        let objectid = 0x1111_1111_1111_1111_u64;
        let item_type = 0x33_u8;
        let key_offset = 0x4444_4444_4444_4444_u64;
        let blockptr = 0x5555_5555_5555_5555_u64;
        let generation = 0x6666_6666_6666_6666_u64;

        let base = BTRFS_HEADER_SIZE;
        block[base..base + 8].copy_from_slice(&objectid.to_le_bytes());
        block[base + 8] = item_type;
        block[base + 9..base + 17].copy_from_slice(&key_offset.to_le_bytes());
        block[base + 17..base + 25].copy_from_slice(&blockptr.to_le_bytes());
        block[base + 25..base + 33].copy_from_slice(&generation.to_le_bytes());

        let (_header, ptrs) =
            parse_internal_items(&block).expect("kernel-stamped internal node must parse");

        assert_eq!(ptrs.len(), 1);
        let ptr = &ptrs[0];
        assert_eq!(ptr.key.objectid, objectid, "key.objectid @ slot+0..8");
        assert_eq!(ptr.key.item_type, item_type, "key.item_type @ slot+8");
        assert_eq!(ptr.key.offset, key_offset, "key.offset @ slot+9..17");
        assert_eq!(ptr.blockptr, blockptr, "blockptr @ slot+17..25");
        assert_eq!(ptr.generation, generation, "generation @ slot+25..33");
    }

    /// bd-2zmia — Kernel-conformance pin for the btrfs_item slot field
    /// offsets per fs/btrfs/ctree.h. parse_leaf_items reads each slot
    /// at BTRFS_HEADER_SIZE + idx*BTRFS_ITEM_SIZE with disk_key
    /// (objectid u64@0, type u8@8, offset u64@9) + payload_offset
    /// u32@17 (relative to leaf header — parser normalizes to absolute)
    /// + payload_size u32@21. Each field is stamped with a UNIQUE
    ///   non-zero magic. parse_leaf_items runs on every walk_tree
    ///   leaf-node read — the most heavily-trafficked btrfs parser.
    ///
    /// Companion to parse_internal_items_kernel_slot_offsets_match_ctree_h.
    #[test]
    fn parse_leaf_items_kernel_slot_offsets_match_ctree_h() {
        // 4096-byte block, 1 slot, level=0 (leaf node).
        let mut block = make_block(4096, 1, 0);

        let objectid = 0x1111_1111_1111_1111_u64;
        let item_type = 0x33_u8;
        let key_offset = 0x4444_4444_4444_4444_u64;
        // raw payload offset is leaf-relative; pick a value such that
        // (HEADER_SIZE + raw_offset) lands inside the block AND outside
        // the items table (items_end = HEADER + 1*ITEM_SIZE = 126).
        // Using raw_offset = 1024 → absolute payload @ 1125, payload
        // ends at 1125+8 = 1133 (≤ 4096). Distinct value so a drift
        // surfaces.
        let raw_data_offset: u32 = 1024;
        let data_size: u32 = 8;

        let base = BTRFS_HEADER_SIZE;
        block[base..base + 8].copy_from_slice(&objectid.to_le_bytes());
        block[base + 8] = item_type;
        block[base + 9..base + 17].copy_from_slice(&key_offset.to_le_bytes());
        block[base + 17..base + 21].copy_from_slice(&raw_data_offset.to_le_bytes());
        block[base + 21..base + 25].copy_from_slice(&data_size.to_le_bytes());

        let (_header, items) = parse_leaf_items(&block).expect("kernel-stamped leaf must parse");

        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.key.objectid, objectid, "key.objectid @ slot+0..8");
        assert_eq!(item.key.item_type, item_type, "key.item_type @ slot+8");
        assert_eq!(item.key.offset, key_offset, "key.offset @ slot+9..17");
        // Parser normalizes leaf-relative payload offset to absolute
        // by adding BTRFS_HEADER_SIZE.
        let header_size_u32 = u32::try_from(BTRFS_HEADER_SIZE).unwrap();
        assert_eq!(
            item.data_offset,
            raw_data_offset + header_size_u32,
            "data_offset @ slot+17..21 normalized = raw + HEADER_SIZE"
        );
        assert_eq!(item.data_size, data_size, "data_size @ slot+21..25");
    }

    /// bd-h117q — Kernel-conformance pin for the btrfs btree size
    /// constants used for byte-offset arithmetic in parse_leaf_items,
    /// parse_internal_items, parse_chunk_item, and
    /// BtrfsHeader::parse_from_block. Each constant must equal the
    /// canonical sizeof(struct *) per fs/btrfs/ctree.h. A regression
    /// that drifted any size by ±4 bytes (one field-width) would
    /// mis-align every leaf-slot or internal-slot read, silently
    /// corrupting every walk_tree call.
    ///
    /// Sister pins: bd-latwe (BtrfsHeader field offsets), bd-na4cc
    /// (BtrfsDevItem field offsets), bd-7dhr1 (BtrfsExtentItem
    /// canonical bytes).
    #[test]
    fn btrfs_btree_size_constants_match_ctree_h() {
        // struct btrfs_header per fs/btrfs/ctree.h:
        //   csum[32] + fsid[16] + bytenr u64 + flags u64 +
        //   chunk_tree_uuid[16] + generation u64 + owner u64 +
        //   nritems u32 + level u8 = 32+16+8+8+16+8+8+4+1 = 101
        assert_eq!(
            BTRFS_HEADER_SIZE, 101,
            "BTRFS_HEADER_SIZE must equal sizeof(struct btrfs_header) = 101"
        );
        // struct btrfs_disk_key per fs/btrfs/ctree.h:
        //   objectid u64 + type u8 + offset u64 = 8+1+8 = 17
        assert_eq!(
            BTRFS_DISK_KEY_SIZE, 17,
            "BTRFS_DISK_KEY_SIZE must equal sizeof(struct btrfs_disk_key) = 17"
        );
        // struct btrfs_item per fs/btrfs/ctree.h:
        //   key (struct btrfs_disk_key, 17) + offset u32 + size u32
        //   = 17+4+4 = 25
        assert_eq!(
            BTRFS_ITEM_SIZE, 25,
            "BTRFS_ITEM_SIZE must equal sizeof(struct btrfs_item) = 25"
        );
        assert_eq!(
            BTRFS_ITEM_SIZE,
            BTRFS_DISK_KEY_SIZE + 4 + 4,
            "BTRFS_ITEM_SIZE must equal disk_key + offset(u32) + size(u32)"
        );
        // struct btrfs_key_ptr per fs/btrfs/ctree.h:
        //   key (struct btrfs_disk_key, 17) + blockptr u64 + generation u64
        //   = 17+8+8 = 33
        assert_eq!(
            BTRFS_KEY_PTR_SIZE, 33,
            "BTRFS_KEY_PTR_SIZE must equal sizeof(struct btrfs_key_ptr) = 33"
        );
        assert_eq!(
            BTRFS_KEY_PTR_SIZE,
            BTRFS_DISK_KEY_SIZE + 8 + 8,
            "BTRFS_KEY_PTR_SIZE must equal disk_key + blockptr(u64) + generation(u64)"
        );
    }

    /// bd-latwe — Kernel-conformance pin for the btrfs_header field
    /// offsets per fs/btrfs/ctree.h (struct btrfs_header, 101 bytes).
    /// Each field is stamped with a UNIQUE non-zero magic at its
    /// canonical kernel offset, then a single
    /// BtrfsHeader::parse_from_block call must round-trip every field.
    /// A regression that drifted any single offset by ±4 bytes (one
    /// field-width) would mis-route bytenr↔flags or generation↔owner
    /// silently — and BtrfsHeader is parsed at the start of every
    /// btrfs btree node (every walk_tree call, every leaf_items /
    /// internal_items parse, every checksum verification).
    ///
    /// Sister kernel-offset pins: bd-na4cc (BtrfsDevItem), bd-xbqdw
    /// (parse_root_item), bd-nzs5f (parse_inode_item), bd-kelr0
    /// (parse_inode_refs), bd-m9u35 (parse_root_ref), bd-swwp0
    /// (parse_extent_data).
    #[test]
    fn btrfs_header_parse_from_block_kernel_offsets_match_ctree_h() {
        // 32-byte csum: distinct first/last bytes so a slice-direction
        // drift surfaces (catches subtle [u8; N] reverse).
        let mut csum = [0_u8; 32];
        csum[0] = 0x11;
        csum[31] = 0x12;
        // 16-byte fsid and chunk_tree_uuid: distinct first/last bytes.
        let mut fsid = [0_u8; 16];
        fsid[0] = 0x21;
        fsid[15] = 0x22;
        let mut chunk_tree_uuid = [0_u8; 16];
        chunk_tree_uuid[0] = 0x41;
        chunk_tree_uuid[15] = 0x42;
        // Distinct non-zero u64/u32/u8 magics.
        let bytenr = 0x3333_3333_3333_3333_u64;
        let flags = 0x3838_3838_3838_3838_u64;
        let generation = 0x5050_5050_5050_5050_u64;
        let owner = 0x5858_5858_5858_5858_u64;
        let nritems = 0x6060_6060_u32;
        // level must be ≤ BTRFS_MAX_LEVEL (7) for validate(); use 7
        // so a drift to a different byte-position would surface as a
        // different value (the 0x64 byte is unique).
        let level: u8 = 0x07;

        let mut block = vec![0_u8; BTRFS_HEADER_SIZE];
        block[0x00..0x20].copy_from_slice(&csum);
        block[0x20..0x30].copy_from_slice(&fsid);
        block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
        block[0x38..0x40].copy_from_slice(&flags.to_le_bytes());
        block[0x40..0x50].copy_from_slice(&chunk_tree_uuid);
        block[0x50..0x58].copy_from_slice(&generation.to_le_bytes());
        block[0x58..0x60].copy_from_slice(&owner.to_le_bytes());
        block[0x60..0x64].copy_from_slice(&nritems.to_le_bytes());
        block[0x64] = level;

        let header =
            BtrfsHeader::parse_from_block(&block).expect("kernel-stamped header must parse");

        assert_eq!(header.csum, csum, "csum @ offset 0x00..0x20");
        assert_eq!(header.fsid, fsid, "fsid @ offset 0x20..0x30");
        assert_eq!(header.bytenr, bytenr, "bytenr @ offset 0x30..0x38");
        assert_eq!(header.flags, flags, "flags @ offset 0x38..0x40");
        assert_eq!(
            header.chunk_tree_uuid, chunk_tree_uuid,
            "chunk_tree_uuid @ offset 0x40..0x50"
        );
        assert_eq!(
            header.generation, generation,
            "generation @ offset 0x50..0x58"
        );
        assert_eq!(header.owner, owner, "owner @ offset 0x58..0x60");
        assert_eq!(header.nritems, nritems, "nritems @ offset 0x60..0x64");
        assert_eq!(header.level, level, "level @ offset 0x64");
        // Total: 0x65 = 101 bytes = BTRFS_HEADER_SIZE.
        assert_eq!(BTRFS_HEADER_SIZE, 0x65);
    }

    #[test]
    fn header_validate_bytenr_mismatch() {
        let block = make_block(4096, 0, 0);
        let header = BtrfsHeader::parse_from_block(&block).expect("parse");
        // header.bytenr is 0, expected 0x1000
        let err = header.validate(4096, Some(0x1000)).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "bytenr",
                    ..
                }
            ),
            "expected bytenr error, got: {err:?}"
        );
    }

    #[test]
    fn header_validate_bytenr_match() {
        let mut block = make_block(4096, 0, 0);
        block[0x30..0x38].copy_from_slice(&0x1_0000_u64.to_le_bytes());
        let header = BtrfsHeader::parse_from_block(&block).expect("parse");
        header.validate(4096, Some(0x1_0000)).expect("should match");
    }

    #[test]
    fn header_validate_nritems_overflow_leaf() {
        // A 4096-byte block can hold (4096-101)/25 = 159 leaf items max.
        let block = make_block(4096, 200, 0);
        let header = BtrfsHeader::parse_from_block(&block).expect("parse");
        let err = header.validate(4096, None).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "nritems",
                    ..
                }
            ),
            "expected nritems error, got: {err:?}"
        );
    }

    #[test]
    fn header_validate_nritems_overflow_internal() {
        // A 4096-byte block can hold (4096-101)/33 = 121 internal items max.
        let block = make_block(4096, 130, 1);
        let header = BtrfsHeader::parse_from_block(&block).expect("parse");
        let err = header.validate(4096, None).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "nritems",
                    ..
                }
            ),
            "expected nritems error, got: {err:?}"
        );
    }

    #[test]
    fn header_validate_level_too_high() {
        let block = make_block(4096, 0, 8); // max is 7
        let header = BtrfsHeader::parse_from_block(&block).expect("parse");
        let err = header.validate(4096, None).unwrap_err();
        assert!(
            matches!(err, ParseError::InvalidField { field: "level", .. }),
            "expected level error, got: {err:?}"
        );
    }

    #[test]
    fn parse_leaf_items_rejects_out_of_bounds_data() {
        let mut block = make_block(512, 1, 0);
        let base = BTRFS_HEADER_SIZE;
        block[base..base + 8].copy_from_slice(&1_u64.to_le_bytes());
        block[base + 8] = 1;
        // data_offset = 600 absolute, data_size = 10 — well beyond the 512-byte block
        block[base + 17..base + 21]
            .copy_from_slice(&(600_u32 - u32::try_from(BTRFS_HEADER_SIZE).unwrap()).to_le_bytes());
        block[base + 21..base + 25].copy_from_slice(&10_u32.to_le_bytes());

        let err = parse_leaf_items(&block).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "item_offset",
                    ..
                }
            ),
            "expected item_offset error, got: {err:?}"
        );
    }

    #[test]
    fn parse_leaf_items_rejects_overlapping_payload() {
        let mut block = make_block(512, 1, 0);
        let base = BTRFS_HEADER_SIZE;
        block[base..base + 8].copy_from_slice(&1_u64.to_le_bytes());
        block[base + 8] = 1;
        block[base + 9..base + 17].copy_from_slice(&0_u64.to_le_bytes());
        // raw_data_offset = 0 → absolute offset = header_size (overlaps item table)
        block[base + 17..base + 21].copy_from_slice(&0_u32.to_le_bytes());
        block[base + 21..base + 25].copy_from_slice(&4_u32.to_le_bytes());

        let err = parse_leaf_items(&block).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "item_offset",
                    ..
                }
            ),
            "expected item_offset error, got: {err:?}"
        );
    }

    #[test]
    fn parse_leaf_items_rejects_zero_length_payload_in_header() {
        let mut block = make_block(512, 1, 0);
        let base = BTRFS_HEADER_SIZE;
        block[base..base + 8].copy_from_slice(&1_u64.to_le_bytes());
        block[base + 8] = 1;
        block[base + 9..base + 17].copy_from_slice(&0_u64.to_le_bytes());
        // raw_data_offset = 0 → absolute offset = header_size (inside item table)
        block[base + 17..base + 21].copy_from_slice(&0_u32.to_le_bytes());
        // data_size = 0 to exercise zero-length validation
        block[base + 21..base + 25].copy_from_slice(&0_u32.to_le_bytes());

        let err = parse_leaf_items(&block).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "item_offset",
                    ..
                }
            ),
            "expected item_offset error, got: {err:?}"
        );
    }

    #[test]
    fn parse_leaf_items_rejects_overlapping_payloads() {
        let mut block = make_block(512, 2, 0);
        let base = BTRFS_HEADER_SIZE;
        let header_size = u32::try_from(BTRFS_HEADER_SIZE).expect("header size fits");

        // Item 0.
        block[base..base + 8].copy_from_slice(&1_u64.to_le_bytes());
        block[base + 8] = 1;
        block[base + 9..base + 17].copy_from_slice(&0_u64.to_le_bytes());
        let item0_offset = 200_u32;
        block[base + 17..base + 21].copy_from_slice(&(item0_offset - header_size).to_le_bytes());
        block[base + 21..base + 25].copy_from_slice(&20_u32.to_le_bytes());

        // Item 1 overlaps item 0 payload.
        let b1 = BTRFS_HEADER_SIZE + BTRFS_ITEM_SIZE;
        block[b1..b1 + 8].copy_from_slice(&2_u64.to_le_bytes());
        block[b1 + 8] = 2;
        block[b1 + 9..b1 + 17].copy_from_slice(&0_u64.to_le_bytes());
        let item1_offset = 210_u32; // overlaps 200..220
        block[b1 + 17..b1 + 21].copy_from_slice(&(item1_offset - header_size).to_le_bytes());
        block[b1 + 21..b1 + 25].copy_from_slice(&10_u32.to_le_bytes());

        let err = parse_leaf_items(&block).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "item_offset",
                    ..
                }
            ),
            "expected item_offset error, got: {err:?}"
        );
    }

    #[test]
    fn parse_leaf_items_accepts_noncanonical_nonoverlap_payload_order_bd_xmh5g_384() {
        let mut block = make_block(512, 2, 0);
        let base = BTRFS_HEADER_SIZE;
        let header_size = u32::try_from(BTRFS_HEADER_SIZE).expect("header size fits");

        // Item 0 sits lower in the block.
        block[base..base + 8].copy_from_slice(&1_u64.to_le_bytes());
        block[base + 8] = 1;
        block[base + 9..base + 17].copy_from_slice(&0_u64.to_le_bytes());
        let item0_offset = 200_u32;
        block[base + 17..base + 21].copy_from_slice(&(item0_offset - header_size).to_le_bytes());
        block[base + 21..base + 25].copy_from_slice(&10_u32.to_le_bytes());

        // Item 1 is non-overlapping but higher than item 0. That violates the
        // canonical downward-packing fast path and must fall back to exact
        // bitset coverage instead of being rejected as a layout assumption.
        let b1 = BTRFS_HEADER_SIZE + BTRFS_ITEM_SIZE;
        block[b1..b1 + 8].copy_from_slice(&2_u64.to_le_bytes());
        block[b1 + 8] = 2;
        block[b1 + 9..b1 + 17].copy_from_slice(&0_u64.to_le_bytes());
        let item1_offset = 300_u32;
        block[b1 + 17..b1 + 21].copy_from_slice(&(item1_offset - header_size).to_le_bytes());
        block[b1 + 21..b1 + 25].copy_from_slice(&10_u32.to_le_bytes());

        let (_, items) = parse_leaf_items(&block).expect("non-overlapping payloads parse");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].data_offset, item0_offset);
        assert_eq!(items[1].data_offset, item1_offset);
    }

    #[test]
    fn parse_internal_items_block_too_small() {
        // Block is too small to hold the declared items
        let mut block = make_block(140, 2, 1);
        // Need 101 + 2*33 = 167 bytes, but only have 140
        // Put a valid blockptr for item 0 so we fail on size not on blockptr
        let b0 = BTRFS_HEADER_SIZE;
        block[b0 + 17..b0 + 25].copy_from_slice(&0x4000_u64.to_le_bytes());

        let err = parse_internal_items(&block).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "nritems",
                    ..
                }
            ),
            "expected nritems error, got: {err:?}"
        );
    }

    // ── Checksum verification tests ──────────────────────────────────

    /// Build a valid superblock with correct CRC32C checksum.
    fn make_checksummed_sb() -> Vec<u8> {
        let mut sb = vec![0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes()); // sectorsize
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes()); // nodesize
        sb[0xC4..0xC6].copy_from_slice(&0_u16.to_le_bytes()); // csum_type=CRC32C
        // Compute CRC32C over bytes[0x20..4096] and store in bytes[0..4]
        let csum = crc32c::crc32c(&sb[0x20..BTRFS_SUPER_INFO_SIZE]);
        sb[0..4].copy_from_slice(&csum.to_le_bytes());
        sb
    }

    #[test]
    fn verify_superblock_checksum_valid() {
        let sb = make_checksummed_sb();
        verify_superblock_checksum(&sb).expect("valid checksum");
    }

    #[test]
    fn verify_superblock_checksum_corrupt() {
        let mut sb = make_checksummed_sb();
        // Flip a bit in the payload
        sb[0x50] ^= 0x01;
        let err = verify_superblock_checksum(&sb).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "superblock_csum",
                    ..
                }
            ),
            "expected checksum mismatch, got: {err:?}"
        );
    }

    /// An unimplemented algorithm is refused as an ALGORITHM, not reported as a
    /// checksum mismatch.
    ///
    /// The distinction is the whole point: "I cannot check this filesystem"
    /// and "this filesystem is corrupt" call for different operator responses,
    /// and a verifier that computes crc32c over a sha256 image reports the
    /// second while meaning the first. This test used XXHASH64 as its example
    /// before that algorithm was implemented (bd-csum-parity).
    #[test]
    fn verify_superblock_checksum_unsupported_type() {
        for csum_type in [4_u16, 9] {
            let mut sb = make_checksummed_sb();
            sb[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
            let err = verify_superblock_checksum(&sb).unwrap_err();
            assert!(
                matches!(
                    err,
                    ParseError::InvalidField {
                        field: "csum_type",
                        ..
                    }
                ),
                "csum_type {csum_type} must be refused as unsupported, got: {err:?}"
            );
        }
    }

    /// PLANTED NEGATIVE at the superblock: crc32c bytes under an XXHASH64
    /// `csum_type` must be REJECTED.
    ///
    /// `make_checksummed_sb` stamps a valid CRC32C sum. Declaring the filesystem
    /// XXHASH64 leaves those bytes untouched, so a verifier that ignores
    /// `csum_type` accepts a superblock the kernel refuses — and a superblock is
    /// the one block where "accepted by us, refused by the kernel" means the
    /// whole filesystem.
    #[test]
    fn crc32c_superblock_is_rejected_under_xxhash64_bd_csum_parity() {
        let mut sb = make_checksummed_sb();
        sb[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_XXHASH64.to_le_bytes());
        let err = verify_superblock_checksum(&sb)
            .expect_err("a CRC32C sum must not satisfy an XXHASH64 superblock");
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "superblock_csum",
                    ..
                }
            ),
            "expected a checksum mismatch, got: {err:?}"
        );

        // And the same superblock, stamped for the algorithm it declares, verifies.
        let region_csum =
            xxhash_rust::xxh64::xxh64(&sb[0x20..BTRFS_SUPER_INFO_SIZE], 0).to_le_bytes();
        sb[0..8].copy_from_slice(&region_csum);
        verify_superblock_checksum(&sb)
            .expect("an xxhash64-stamped superblock must verify as xxhash64");
    }

    /// btrfs csum-type parity: an XXHASH64 filesystem must verify with XXH64.
    ///
    /// mainline btrfs has supported four checksum algorithms since 5.5, and the
    /// format tool emits this one on demand; a CRC32C-only reader cannot open such
    /// an image at all. This is the positive half.
    #[test]
    fn xxhash64_tree_block_verifies_bd_csum_parity() {
        let mut block = vec![0_u8; 16384];
        block[0x64] = 0;
        block[0x60..0x64].copy_from_slice(&0_u32.to_le_bytes());
        let csum = xxhash_rust::xxh64::xxh64(&block[0x20..], 0);
        block[0..8].copy_from_slice(&csum.to_le_bytes());
        verify_tree_block_checksum(&block, ffs_types::BTRFS_CSUM_TYPE_XXHASH64)
            .expect("XXHASH64 tree block must verify under csum_type 1");
    }

    /// PLANTED NEGATIVE: a naive reader that ignores `csum_type` and always runs
    /// CRC32C accepts this block. It must be REJECTED.
    ///
    /// The bytes carry a perfectly valid CRC32C sum, and the caller declares the
    /// filesystem to be XXHASH64. Verifying with the wrong algorithm is not a
    /// harmless mismatch — it is how a reader silently "validates" an image whose
    /// integrity it never actually checked.
    #[test]
    fn crc32c_bytes_are_rejected_under_xxhash64_bd_csum_parity() {
        let mut block = vec![0_u8; 16384];
        block[0x64] = 0;
        let crc = crc32c::crc32c(&block[0x20..]);
        block[0..4].copy_from_slice(&crc.to_le_bytes());
        let err = verify_tree_block_checksum(&block, ffs_types::BTRFS_CSUM_TYPE_XXHASH64)
            .expect_err("a CRC32C sum must not satisfy an XXHASH64 filesystem");
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "tree_block_csum",
                    ..
                }
            ),
            "expected a checksum mismatch, got {err:?}"
        );
    }

    /// PLANTED NEGATIVE: a reader that compares the stored checksum as a `u32`
    /// accepts this block. It must be REJECTED.
    ///
    /// The low four bytes of the stored field are the CORRECT XXH64 digest; only the
    /// high four are corrupted. Comparing at `u32` width — the natural mistake when
    /// the CRC32C path already reads `read_le_u32` — checks a quarter of the digest
    /// and lets this through, weakening detection by a factor of 2^32.
    #[test]
    fn truncated_xxhash64_comparison_is_rejected_bd_csum_parity() {
        let mut block = vec![0_u8; 16384];
        block[0x64] = 0;
        let csum = xxhash_rust::xxh64::xxh64(&block[0x20..], 0);
        let mut raw = csum.to_le_bytes();
        raw[4] ^= 0xFF; // corrupt ONLY the high half
        block[0..8].copy_from_slice(&raw);
        let err = verify_tree_block_checksum(&block, ffs_types::BTRFS_CSUM_TYPE_XXHASH64)
            .expect_err("a checksum differing only above the low 32 bits must be rejected");
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "tree_block_csum",
                    ..
                }
            ),
            "expected a checksum mismatch, got {err:?}"
        );
    }

    /// SHA256 and BLAKE2b-256 (kernel "sha256" and "blake2b-256") fill the
    /// whole 32-byte field, and a tree block checksummed with either verifies.
    /// Known answers for "abc" are the FIPS 180-2 SHA-256 vector and the
    /// BLAKE2b-256 vector (32-byte digest length, unkeyed).
    #[test]
    fn sha256_and_blake2b_match_known_answers() {
        let hex = |bytes: &[u8]| {
            bytes.iter().fold(String::new(), |mut out, b| {
                use std::fmt::Write as _;
                let _ = write!(out, "{b:02x}");
                out
            })
        };
        let sha = btrfs_csum(ffs_types::BTRFS_CSUM_TYPE_SHA256, b"abc").expect("sha256");
        assert_eq!(
            hex(&sha),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let b2 = btrfs_csum(ffs_types::BTRFS_CSUM_TYPE_BLAKE2B, b"abc").expect("blake2b");
        assert_eq!(
            hex(&b2),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
        for csum_type in [
            ffs_types::BTRFS_CSUM_TYPE_SHA256,
            ffs_types::BTRFS_CSUM_TYPE_BLAKE2B,
        ] {
            assert_eq!(btrfs_csum_size(csum_type), Some(32));
            let mut block = vec![0x5A_u8; 16384];
            let csum = btrfs_csum(csum_type, &block[0x20..]).expect("digest");
            block[..32].copy_from_slice(&csum);
            verify_tree_block_checksum(&block, csum_type).expect("checksummed block verifies");
            block[100] ^= 1;
            assert!(verify_tree_block_checksum(&block, csum_type).is_err());
        }
    }

    /// A value that is not a btrfs checksum algorithm must still fail CLOSED
    /// and say so (SHA256 and BLAKE2b, refused here before they were
    /// implemented, are covered by `sha256_and_blake2b_match_known_answers`).
    #[test]
    fn unknown_csum_types_are_refused_not_guessed_bd_csum_parity() {
        let mut block = vec![0_u8; 16384];
        block[0x64] = 0;
        let crc = crc32c::crc32c(&block[0x20..]);
        block[0..4].copy_from_slice(&crc.to_le_bytes());
        for csum_type in [4, 9] {
            let err = verify_tree_block_checksum(&block, csum_type)
                .expect_err("unknown checksum types must be refused, never assumed CRC32C");
            assert!(
                matches!(
                    err,
                    ParseError::InvalidField {
                        field: "csum_type",
                        ..
                    }
                ),
                "expected an unsupported-csum_type refusal, got {err:?}"
            );
        }
    }

    #[test]
    fn verify_tree_block_checksum_valid() {
        let mut block = vec![0_u8; 16384]; // nodesize=16K
        // Set up a minimal header
        block[0x64] = 0; // level=0 (leaf)
        block[0x60..0x64].copy_from_slice(&0_u32.to_le_bytes()); // nritems=0
        // Compute CRC32C over bytes[0x20..] and store in [0..4]
        let csum = crc32c::crc32c(&block[0x20..]);
        block[0..4].copy_from_slice(&csum.to_le_bytes());
        verify_tree_block_checksum(&block, 0).expect("valid tree block checksum");
    }

    #[test]
    fn verify_tree_block_checksum_corrupt() {
        let mut block = vec![0_u8; 16384];
        let csum = crc32c::crc32c(&block[0x20..]);
        block[0..4].copy_from_slice(&csum.to_le_bytes());
        // Corrupt a byte
        block[0x30] ^= 0xFF;
        let err = verify_tree_block_checksum(&block, 0).unwrap_err();
        assert!(
            matches!(
                err,
                ParseError::InvalidField {
                    field: "tree_block_csum",
                    ..
                }
            ),
            "expected tree block checksum mismatch, got: {err:?}"
        );
    }

    // ── Edge-case tests (SilverWaterfall) ─────────────────────────────

    #[test]
    fn parse_from_image_too_small() {
        // Image is smaller than BTRFS_SUPER_INFO_OFFSET + BTRFS_SUPER_INFO_SIZE
        let image = vec![0_u8; BTRFS_SUPER_INFO_OFFSET + 100];
        let err = BtrfsSuperblock::parse_from_image(&image).unwrap_err();
        assert!(matches!(err, ParseError::InsufficientData { .. }));
    }

    #[test]
    fn parse_from_image_happy_path() {
        // Build a valid superblock at the correct offset
        let mut image = vec![0_u8; BTRFS_SUPER_INFO_OFFSET + BTRFS_SUPER_INFO_SIZE];
        let sb_region = &mut image[BTRFS_SUPER_INFO_OFFSET..];
        sb_region[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        set_valid_superblock_device_accounting(sb_region);
        sb_region[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb_region[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb_region[0x9C..0xA0].copy_from_slice(&4096_u32.to_le_bytes());
        sb_region[0x48..0x50].copy_from_slice(&42_u64.to_le_bytes());

        let parsed = BtrfsSuperblock::parse_from_image(&image).expect("parse from image");
        assert_eq!(parsed.magic, BTRFS_MAGIC);
        assert_eq!(parsed.generation, 42);
    }

    #[test]
    fn btrfs_key_equality_and_copy() {
        let k1 = BtrfsKey {
            objectid: 256,
            item_type: 132,
            offset: 0,
        };
        let k2 = k1; // Copy
        assert_eq!(k1, k2);

        let k3 = BtrfsKey {
            objectid: 256,
            item_type: 133,
            offset: 0,
        };
        assert_ne!(k1, k3);
    }

    #[test]
    fn btrfs_physical_mapping_equality_and_copy() {
        let m1 = BtrfsPhysicalMapping {
            devid: 1,
            physical: 0x4000,
        };
        let m2 = m1; // Copy
        assert_eq!(m1, m2);

        let m3 = BtrfsPhysicalMapping {
            devid: 2,
            physical: 0x4000,
        };
        assert_ne!(m1, m3);
    }

    #[test]
    fn header_parse_exactly_minimum_size() {
        let block = vec![0_u8; BTRFS_HEADER_SIZE];
        let header = BtrfsHeader::parse_from_block(&block).expect("parse at exact size");
        assert_eq!(header.level, 0);
        assert_eq!(header.nritems, 0);
    }

    #[test]
    fn header_parse_too_small() {
        let block = vec![0_u8; BTRFS_HEADER_SIZE - 1];
        let err = BtrfsHeader::parse_from_block(&block).unwrap_err();
        assert!(matches!(err, ParseError::InsufficientData { .. }));
    }

    #[test]
    fn superblock_rejects_oversized_sys_chunk_array() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        set_valid_superblock_device_accounting(&mut sb);
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&4096_u32.to_le_bytes());
        // Set sys_chunk_array_size to max+1
        let bad_size = u32::try_from(BTRFS_SYS_CHUNK_ARRAY_MAX).expect("fits u32") + 1;
        sb[0xA0..0xA4].copy_from_slice(&bad_size.to_le_bytes());
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "sys_chunk_array_size",
                ..
            }
        ));
    }

    #[test]
    fn map_logical_at_exact_chunk_start() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000,
            },
            length: 0x80_0000,
            owner: 2,
            stripe_len: 0x1_0000,
            chunk_type: 2,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 1,
            sub_stripes: 0,
            stripes: vec![BtrfsStripe {
                devid: 1,
                offset: 0x20_0000,
                dev_uuid: [0; 16],
            }],
        }];

        // Exact start should hit
        let result = map_logical_to_physical(&chunks, 0x100_0000).expect("no error");
        let mapping = result.expect("should hit at start");
        assert_eq!(mapping.physical, 0x20_0000);
    }

    #[test]
    fn map_logical_at_last_byte_of_chunk() {
        let chunks = vec![BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 256,
                item_type: 228,
                offset: 0x100_0000,
            },
            length: 0x80_0000,
            owner: 2,
            stripe_len: 0x1_0000,
            chunk_type: 2,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes: 1,
            sub_stripes: 0,
            stripes: vec![BtrfsStripe {
                devid: 1,
                offset: 0x20_0000,
                dev_uuid: [0; 16],
            }],
        }];

        // Last valid address = start + length - 1
        let last_valid = 0x100_0000 + 0x80_0000 - 1;
        let result = map_logical_to_physical(&chunks, last_valid).expect("no error");
        let mapping = result.expect("should hit at last byte");
        assert_eq!(mapping.physical, 0x20_0000 + 0x80_0000 - 1);

        // One past end should miss
        let past_end = 0x100_0000 + 0x80_0000;
        let result = map_logical_to_physical(&chunks, past_end).expect("no error");
        assert!(result.is_none());
    }

    #[test]
    fn map_logical_multiple_chunks_selects_correct() {
        let chunks = vec![
            BtrfsChunkEntry {
                key: BtrfsKey {
                    objectid: 256,
                    item_type: 228,
                    offset: 0x100_0000,
                },
                length: 0x80_0000,
                owner: 2,
                stripe_len: 0x1_0000,
                chunk_type: 2,
                io_align: 4096,
                io_width: 4096,
                sector_size: 4096,
                num_stripes: 1,
                sub_stripes: 0,
                stripes: vec![BtrfsStripe {
                    devid: 1,
                    offset: 0x20_0000,
                    dev_uuid: [0; 16],
                }],
            },
            BtrfsChunkEntry {
                key: BtrfsKey {
                    objectid: 256,
                    item_type: 228,
                    offset: 0x200_0000,
                },
                length: 0x40_0000,
                owner: 2,
                stripe_len: 0x1_0000,
                chunk_type: 1,
                io_align: 4096,
                io_width: 4096,
                sector_size: 4096,
                num_stripes: 1,
                sub_stripes: 0,
                stripes: vec![BtrfsStripe {
                    devid: 2,
                    offset: 0xA0_0000,
                    dev_uuid: [0xFF; 16],
                }],
            },
        ];

        // Address in second chunk
        let result = map_logical_to_physical(&chunks, 0x210_0000).expect("no error");
        let mapping = result.expect("should hit second chunk");
        assert_eq!(mapping.devid, 2);
        assert_eq!(mapping.physical, 0xB0_0000);
    }

    #[test]
    fn verify_tree_block_checksum_at_minimum_size() {
        let mut block = vec![0_u8; BTRFS_HEADER_SIZE];
        let csum = crc32c::crc32c(&block[0x20..]);
        block[0..4].copy_from_slice(&csum.to_le_bytes());
        verify_tree_block_checksum(&block, 0).expect("valid at min size");
    }

    #[test]
    fn verify_tree_block_checksum_too_small() {
        let block = vec![0_u8; BTRFS_HEADER_SIZE - 1];
        let err = verify_tree_block_checksum(&block, 0).unwrap_err();
        assert!(matches!(err, ParseError::InsufficientData { .. }));
    }

    #[test]
    fn parse_sys_chunk_array_truncated_chunk_header() {
        // Just enough for a key but not enough for the chunk header
        let mut data = vec![0_u8; BTRFS_DISK_KEY_SIZE + 10];
        data[0..8].copy_from_slice(&256_u64.to_le_bytes());
        data[8] = 228;
        let err = parse_sys_chunk_array(&data).unwrap_err();
        assert!(matches!(err, ParseError::InsufficientData { .. }));
    }

    #[test]
    fn parse_sys_chunk_array_truncated_stripes() {
        // Key + chunk fixed header, but not enough for the stripes
        let mut data = vec![0_u8; BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE];
        data[0..8].copy_from_slice(&256_u64.to_le_bytes());
        data[8] = 228;
        let c = BTRFS_DISK_KEY_SIZE;
        data[c..c + 8].copy_from_slice(&1_u64.to_le_bytes()); // length
        data[c + 16..c + 24].copy_from_slice(&4096_u64.to_le_bytes()); // stripe_len
        data[c + 44..c + 46].copy_from_slice(&2_u16.to_le_bytes()); // num_stripes=2
        let err = parse_sys_chunk_array(&data).unwrap_err();
        assert!(matches!(err, ParseError::InsufficientData { .. }));
    }

    #[test]
    fn header_validate_with_no_expected_bytenr() {
        let block = make_block(4096, 0, 0);
        let header = BtrfsHeader::parse_from_block(&block).expect("parse");
        // Should succeed with None for expected_bytenr
        header.validate(4096, None).expect("should pass");
    }

    #[test]
    fn superblock_rejects_zero_sectorsize() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&0_u32.to_le_bytes()); // zero sectorsize
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "sectorsize",
                ..
            }
        ));
    }

    #[test]
    fn superblock_rejects_zero_nodesize() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&0_u32.to_le_bytes()); // zero nodesize
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "nodesize",
                ..
            }
        ));
    }

    #[test]
    fn superblock_rejects_tree_levels_above_max() {
        for (offset, field) in [
            (0xC6, "root_level"),
            (0xC7, "chunk_root_level"),
            (0xC8, "log_root_level"),
        ] {
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            set_valid_superblock_device_accounting(&mut sb);
            sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
            sb[offset] = BTRFS_MAX_LEVEL + 1;

            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert_eq!(
                err,
                ParseError::InvalidField {
                    field,
                    reason: "exceeds btrfs max tree level",
                }
            );
        }
    }

    #[test]
    fn superblock_allows_zero_stripesize() {
        // Zero stripesize is explicitly allowed (not power-of-two check)
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        set_valid_superblock_device_accounting(&mut sb);
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&0_u32.to_le_bytes()); // zero stripesize
        let parsed = BtrfsSuperblock::parse_superblock_region(&sb).expect("zero stripesize ok");
        assert_eq!(parsed.stripesize, 0);
    }

    #[test]
    fn superblock_rejects_oversized_stripesize() {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&524_288_u32.to_le_bytes());
        let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripesize",
                reason: "exceeds 256K upper bound",
            }
        );
    }

    #[test]
    fn leaf_items_zero_nritems() {
        let block = make_block(512, 0, 0);
        let (header, items) = parse_leaf_items(&block).expect("empty leaf");
        assert_eq!(header.nritems, 0);
        assert_eq!(items, [] as [BtrfsItem; 0]);
    }

    const REPRESENTATIVE_BTRFS_SUPERBLOCK_DEBUG_GOLDEN: &str = concat!(
        "BtrfsSuperblock { csum: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ",
        "fsid: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ",
        "bytenr: 0, flags: 0, magic: 5575266562640200287, generation: 0, root: 0, chunk_root: 0, ",
        "chunk_root_generation: 0, log_root: 0, total_bytes: 1000000, bytes_used: 123456, root_dir_objectid: 0, num_devices: 1, ",
        "sectorsize: 4096, nodesize: 16384, stripesize: 4096, compat_flags: 0, compat_ro_flags: 0, ",
        "incompat_flags: 0, csum_type: 0, root_level: 0, chunk_root_level: 0, log_root_level: 0, ",
        "label: \"\", sys_chunk_array_size: 0, sys_chunk_array: [] }",
    );

    fn representative_btrfs_superblock() -> BtrfsSuperblock {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        set_valid_superblock_device_accounting(&mut sb);
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&4096_u32.to_le_bytes());
        BtrfsSuperblock::parse_superblock_region(&sb).expect("parse")
    }

    #[test]
    fn superblock_debug_and_clone() {
        let parsed = representative_btrfs_superblock();
        let cloned = parsed.clone();
        assert_eq!(parsed, cloned);
        let dbg = format!("{parsed:?}");
        assert_eq!(dbg, REPRESENTATIVE_BTRFS_SUPERBLOCK_DEBUG_GOLDEN);
    }

    #[test]
    fn header_max_valid_level() {
        let block = make_block(4096, 0, BTRFS_MAX_LEVEL);
        let header = BtrfsHeader::parse_from_block(&block).expect("parse");
        header.validate(4096, None).expect("max level ok");
        assert_eq!(header.level, 7);
    }

    #[test]
    fn key_ptr_debug_and_copy() {
        let kp = BtrfsKeyPtr {
            key: BtrfsKey {
                objectid: 1,
                item_type: 2,
                offset: 3,
            },
            blockptr: 0x4000,
            generation: 10,
        };
        let kp2 = kp; // Copy
        assert_eq!(kp, kp2);
        let dbg = format!("{kp:?}");
        assert_eq!(
            dbg,
            "BtrfsKeyPtr { key: BtrfsKey { objectid: 1, item_type: 2, offset: 3 }, blockptr: 16384, generation: 10 }"
        );
    }

    fn make_proptest_valid_btrfs_superblock(
        sectorsize: u32,
        nodesize: u32,
        sys_chunk_array: &[u8],
    ) -> [u8; BTRFS_SUPER_INFO_SIZE] {
        let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
        let sys_chunk_len_u32 =
            u32::try_from(sys_chunk_array.len()).expect("sys_chunk_array length fits in u32");

        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x30..0x38].copy_from_slice(&(BTRFS_SUPER_INFO_OFFSET as u64).to_le_bytes());
        sb[0x48..0x50].copy_from_slice(&1_u64.to_le_bytes());
        sb[0x50..0x58].copy_from_slice(&0x1000_u64.to_le_bytes());
        sb[0x58..0x60].copy_from_slice(&0x2000_u64.to_le_bytes());
        sb[0x60..0x68].copy_from_slice(&0_u64.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&1_000_000_u64.to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&123_456_u64.to_le_bytes());
        sb[0x80..0x88].copy_from_slice(&6_u64.to_le_bytes());
        sb[0x88..0x90].copy_from_slice(&1_u64.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&sectorsize.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&nodesize.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&sectorsize.to_le_bytes());
        sb[0xA0..0xA4].copy_from_slice(&sys_chunk_len_u32.to_le_bytes());

        let array_end = BTRFS_SYS_CHUNK_ARRAY_OFFSET + sys_chunk_array.len();
        sb[BTRFS_SYS_CHUNK_ARRAY_OFFSET..array_end].copy_from_slice(sys_chunk_array);
        sb
    }

    fn make_proptest_header_block(block_size: usize, nritems: u32, level: u8) -> Vec<u8> {
        let mut block = vec![0_u8; block_size.max(BTRFS_HEADER_SIZE)];
        block[0x30..0x38].copy_from_slice(&0x1000_u64.to_le_bytes());
        block[0x60..0x64].copy_from_slice(&nritems.to_le_bytes());
        block[0x64] = level;
        block
    }

    fn write_disk_key(buf: &mut [u8], base: usize, key: BtrfsKey) {
        buf[base..base + 8].copy_from_slice(&key.objectid.to_le_bytes());
        buf[base + 8] = key.item_type;
        buf[base + 9..base + 17].copy_from_slice(&key.offset.to_le_bytes());
    }

    fn build_sys_chunk_entry(key: BtrfsKey, num_stripes: u16) -> Vec<u8> {
        let stripes_count = usize::from(num_stripes);
        let entry_len =
            BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE + stripes_count * BTRFS_STRIPE_SIZE;
        let mut data = vec![0_u8; entry_len];
        write_disk_key(&mut data, 0, key);

        let chunk_base = BTRFS_DISK_KEY_SIZE;
        data[chunk_base..chunk_base + 8].copy_from_slice(&0x10000_u64.to_le_bytes());
        data[chunk_base + 8..chunk_base + 16].copy_from_slice(&2_u64.to_le_bytes());
        data[chunk_base + 16..chunk_base + 24].copy_from_slice(&0x1000_u64.to_le_bytes());
        data[chunk_base + 24..chunk_base + 32]
            .copy_from_slice(&chunk_type_flags::BTRFS_BLOCK_GROUP_SYSTEM.to_le_bytes());
        data[chunk_base + 32..chunk_base + 36].copy_from_slice(&4096_u32.to_le_bytes());
        data[chunk_base + 36..chunk_base + 40].copy_from_slice(&4096_u32.to_le_bytes());
        data[chunk_base + 40..chunk_base + 44].copy_from_slice(&4096_u32.to_le_bytes());
        data[chunk_base + 44..chunk_base + 46].copy_from_slice(&num_stripes.to_le_bytes());
        data[chunk_base + 46..chunk_base + 48].copy_from_slice(&0_u16.to_le_bytes());

        let mut stripe_base = chunk_base + BTRFS_CHUNK_FIXED_SIZE;
        for stripe_idx in 0..stripes_count {
            let devid = u64::try_from(stripe_idx + 1).expect("stripe index fits in u64");
            data[stripe_base..stripe_base + 8].copy_from_slice(&devid.to_le_bytes());
            data[stripe_base + 8..stripe_base + 16]
                .copy_from_slice(&(stripe_idx as u64 * 0x2000).to_le_bytes());
            stripe_base += BTRFS_STRIPE_SIZE;
        }

        data
    }

    // Reproduce any failing case with:
    // PROPTEST_CASES=1 PROPTEST_SEED=<seed> cargo test -p ffs-ondisk <test_name> -- --nocapture
    proptest! {
        /// Full-struct round-trip: parsing a serialized `BtrfsSuperblock` must
        /// recover EVERY field except `csum` (which `to_bytes` recomputes as
        /// CRC32C over the rest of the block). Generates random superblocks whose
        /// fields satisfy the parser's validation (valid power-of-two geometry,
        /// non-zero total_bytes/num_devices, bytes_used <= total_bytes, tree
        /// levels in range, supported csum type, nul-free label, size-matched
        /// sys_chunk_array). Catches any field written to or read from a
        /// mismatched on-disk offset, or dropped from one side of the codec
        /// (bd-xmh5g.201).
        #[test]
        #[allow(clippy::too_many_arguments)]
        fn btrfs_proptest_superblock_to_bytes_parse_roundtrip(
            fsid in any::<[u8; 16]>(),
            bytenr in any::<u64>(),
            flags in any::<u64>(),
            generation in any::<u64>(),
            root in any::<u64>(),
            chunk_root in any::<u64>(),
            chunk_root_generation in any::<u64>(),
            log_root in any::<u64>(),
            total_bytes in 1_u64..=u64::MAX,
            bytes_used_raw in any::<u64>(),
            root_dir_objectid in any::<u64>(),
            num_devices in 1_u64..=u64::MAX,
            sector_shift in 9_u32..=17,
            node_shift in 9_u32..=17,
            stripe_choice in 0_u32..=9,
            compat_flags in any::<u64>(),
            compat_ro_flags in any::<u64>(),
            incompat_flags in any::<u64>(),
            root_level in 0_u8..=7,
            chunk_root_level in 0_u8..=7,
            log_root_level in 0_u8..=7,
            label in "[a-zA-Z0-9_]{0,15}",
            sys_chunk_array in proptest::collection::vec(any::<u8>(), 0..=64),
        ) {
            let sectorsize = 1_u32 << sector_shift;
            let nodesize = 1_u32 << node_shift;
            let stripesize = if stripe_choice == 0 {
                0
            } else {
                1_u32 << (8 + stripe_choice)
            };
            let bytes_used = bytes_used_raw.min(total_bytes);
            let sys_chunk_array_size =
                u32::try_from(sys_chunk_array.len()).expect("len fits u32");

            let mut sb = BtrfsSuperblock {
                csum: [0_u8; 32],
                fsid,
                bytenr,
                flags,
                magic: BTRFS_MAGIC,
                generation,
                root,
                chunk_root,
                chunk_root_generation,
                log_root,
                total_bytes,
                bytes_used,
                root_dir_objectid,
                num_devices,
                sectorsize,
                nodesize,
                stripesize,
                compat_flags,
                compat_ro_flags,
                incompat_flags,
                csum_type: ffs_types::BTRFS_CSUM_TYPE_CRC32C,
                root_level,
                chunk_root_level,
                log_root_level,
                label,
                sys_chunk_array_size,
                sys_chunk_array,
            };

            let bytes = sb.to_bytes().expect("superblock serializes");
            prop_assert_eq!(bytes.len(), BTRFS_SUPER_INFO_SIZE);
            let parsed = BtrfsSuperblock::parse_superblock_region(&bytes)
                .expect("a serialized valid superblock must re-parse");

            // `csum` is recomputed by `to_bytes`, not a round-trip input.
            sb.csum = parsed.csum;
            prop_assert_eq!(parsed, sb);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Serializer canonicalization: `sys_chunk_array_size` on disk must
        /// describe the payload bytes actually emitted, not a stale public field
        /// value carried by the in-memory struct (bd-6wubw).
        #[test]
        fn btrfs_proptest_superblock_to_bytes_canonicalizes_sys_chunk_array_size(
            sys_chunk_array in proptest::collection::vec(
                any::<u8>(),
                0..=(BTRFS_SYS_CHUNK_ARRAY_MAX + 64),
            ),
            stale_size in any::<u32>(),
        ) {
            let mut sb = representative_btrfs_superblock();
            sb.sys_chunk_array_size = stale_size;
            sb.sys_chunk_array = sys_chunk_array;

            // bd-q4qr8: an array LONGER than the on-disk limit is now REFUSED, not
            // silently truncated. This branch is the half of the old assertion that
            // encoded the corruption: entries are 97 bytes and nothing aligns them
            // to 2048, so clamping cut mid-entry and produced a superblock whose
            // array ends in a partial disk key — which the kernel, bootstrapping
            // the chunk map from this array alone, reads as "not a btrfs
            // filesystem". bd-6wubw's actual property (the size field describes the
            // payload emitted, not a stale struct field) is unaffected and is still
            // asserted below for every representable array.
            if sb.sys_chunk_array.len() > BTRFS_SYS_CHUNK_ARRAY_MAX {
                prop_assert!(
                    sb.to_bytes().is_err(),
                    "an oversized sys_chunk_array must refuse rather than truncate"
                );
                return Ok(());
            }

            let serialized = sb.to_bytes().expect("superblock serializes");
            let expected_len = sb.sys_chunk_array.len();
            let expected_size =
                u32::try_from(expected_len).expect("sys_chunk_array max fits in u32");
            let serialized_size = u32::from_le_bytes(
                serialized[0xA0..0xA4]
                    .try_into()
                    .expect("sys_chunk_array_size field is four bytes"),
            );
            prop_assert_eq!(serialized_size, expected_size);

            let parsed = BtrfsSuperblock::parse_superblock_region(&serialized)
                .expect("canonical serialized superblock must re-parse");
            prop_assert_eq!(parsed.sys_chunk_array_size, expected_size);
            prop_assert_eq!(
                parsed.sys_chunk_array.as_slice(),
                &sb.sys_chunk_array[..expected_len],
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Isomorphism oracle for the `parse_leaf_items` payload-overlap check
        /// after replacing the O(N^2) all-pairs scan with an O(log N) BTreeMap
        /// neighbour probe: build a leaf with strictly-increasing keys and
        /// in-bounds payloads (so the only possible failure is payload overlap),
        /// then assert the parser's accept/reject decision and parsed items
        /// match a brute-force all-pairs overlap reference exactly.
        #[test]
        fn btrfs_proptest_parse_leaf_overlap_matches_bruteforce(
            raw in proptest::collection::vec((0_u32..4000, 0_u32..300), 1..=48),
        ) {
            const BLOCK_SIZE: usize = 4096;
            let nritems = raw.len();
            let items_end = BTRFS_HEADER_SIZE + nritems * BTRFS_ITEM_SIZE;
            // Skip degenerate shapes with no room for payloads.
            prop_assume!(items_end < BLOCK_SIZE);
            let region_len = BLOCK_SIZE - items_end;
            let header_size = u32::try_from(BTRFS_HEADER_SIZE).unwrap();

            // Derive in-bounds (offset, size) per item from the raw values.
            let mut ranges: Vec<(usize, usize)> = Vec::new(); // size>0 only, in item order
            let mut block = make_block(BLOCK_SIZE, u32::try_from(nritems).unwrap(), 0);
            for (idx, (raw_off, raw_size)) in raw.iter().copied().enumerate() {
                let off = (raw_off as usize) % region_len;
                let max_size = region_len - off;
                let size = (raw_size as usize) % (max_size + 1);
                let data_offset_abs = items_end + off;
                let base = BTRFS_HEADER_SIZE + idx * BTRFS_ITEM_SIZE;
                block[base..base + 8].copy_from_slice(&(idx as u64).to_le_bytes());
                block[base + 8] = 1; // item_type
                block[base + 9..base + 17].copy_from_slice(&0_u64.to_le_bytes());
                let data_offset_rel = u32::try_from(data_offset_abs).unwrap() - header_size;
                block[base + 17..base + 21].copy_from_slice(&data_offset_rel.to_le_bytes());
                block[base + 21..base + 25]
                    .copy_from_slice(&u32::try_from(size).unwrap().to_le_bytes());
                if size > 0 {
                    ranges.push((data_offset_abs, data_offset_abs + size));
                }
            }

            // Brute-force reference: any pair of size>0 payloads overlapping.
            let mut expect_reject = false;
            'outer: for i in 0..ranges.len() {
                for j in (i + 1)..ranges.len() {
                    let (a, b) = (ranges[i], ranges[j]);
                    if a.0 < b.1 && b.0 < a.1 {
                        expect_reject = true;
                        break 'outer;
                    }
                }
            }

            let parsed = parse_leaf_items(&block);
            prop_assert_eq!(parsed.is_err(), expect_reject);
            if let Ok((_, items)) = parsed {
                prop_assert_eq!(items.len(), nritems);
                for (idx, item) in items.iter().enumerate() {
                    prop_assert_eq!(item.key.objectid, idx as u64);
                }
            } else if let Err(err) = parsed {
                prop_assert_eq!(
                    err,
                    ParseError::InvalidField {
                        field: "item_offset",
                        reason: "item payload overlaps another item",
                    }
                );
            }
        }

        #[test]
        fn btrfs_proptest_parse_superblock_region_no_panic(
            region in proptest::collection::vec(any::<u8>(), 0..=(BTRFS_SUPER_INFO_SIZE * 2)),
        ) {
            let _ = BtrfsSuperblock::parse_superblock_region(&region);
        }

        #[test]
        fn btrfs_proptest_parse_from_image_no_panic(
            image in proptest::collection::vec(
                any::<u8>(),
                0..=(BTRFS_SUPER_INFO_OFFSET + BTRFS_SUPER_INFO_SIZE + 256),
            ),
        ) {
            let _ = BtrfsSuperblock::parse_from_image(&image);
        }

        // bd-vvkfy — Determinism MR for BtrfsSuperblock::parse_from_image.
        // parse_from_image is the image-level mount entry point: it
        // seeks to BTRFS_SUPER_INFO_OFFSET (65536) and parses the
        // superblock region. Sister parse_superblock_region (slice-
        // level entry) has its own determinism MR via bd-hlrcn; this
        // pins the image-level wrapper. A regression that introduced
        // non-deterministic mount-time bootstrap state would surface
        // here.
        #[test]
        fn btrfs_proptest_parse_from_image_determinism(
            image in proptest::collection::vec(
                any::<u8>(),
                0..=(BTRFS_SUPER_INFO_OFFSET + BTRFS_SUPER_INFO_SIZE + 256),
            ),
        ) {
            let a = BtrfsSuperblock::parse_from_image(&image);
            let b = BtrfsSuperblock::parse_from_image(&image);
            prop_assert_eq!(a, b);
        }

        #[test]
        fn btrfs_proptest_parse_sys_chunk_array_no_panic(
            data in proptest::collection::vec(any::<u8>(), 0..=BTRFS_SYS_CHUNK_ARRAY_MAX),
        ) {
            let _ = parse_sys_chunk_array(&data);
        }

        #[test]
        fn btrfs_proptest_parse_leaf_items_no_panic(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
        ) {
            let _ = parse_leaf_items(&block);
        }

        #[test]
        fn btrfs_proptest_parse_internal_items_no_panic(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
        ) {
            let _ = parse_internal_items(&block);
        }

        #[test]
        fn btrfs_proptest_header_parse_validate_no_panic(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
        ) {
            if let Ok(header) = BtrfsHeader::parse_from_block(&block) {
                let _ = header.validate(block.len(), None);
            }
        }

        // bd-xbmxq — Determinism MR for BtrfsHeader::validate composition.
        // validate is invoked after parse_from_block on every btrfs
        // tree-block read to gate level/nritems/bytenr correctness.
        // parse_from_block alone has its own determinism MR
        // (btrfs_proptest_btrfs_header_parse_from_block_determinism); this
        // pins the parse+validate composition. A regression that introduced
        // non-deterministic state in validate (e.g., HashMap-keyed dispatch
        // on block_size, allocator-address-keyed comparison) would silently
        // corrupt the gating decision on tree-block reads.
        #[test]
        fn btrfs_proptest_header_parse_validate_determinism(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
            expected_bytenr in prop_oneof![Just(None::<u64>), any::<u64>().prop_map(Some)],
        ) {
            let parse_a = BtrfsHeader::parse_from_block(&block);
            let parse_b = BtrfsHeader::parse_from_block(&block);
            prop_assert_eq!(&parse_a, &parse_b);
            if let Ok(header) = parse_a {
                let validate_a = header.validate(block.len(), expected_bytenr);
                let validate_b = header.validate(block.len(), expected_bytenr);
                prop_assert_eq!(validate_a, validate_b);
            }
        }

        #[test]
        fn btrfs_proptest_structured_superblock_size_invariants(
            sector_shift in 12_u32..=18,
            node_shift in 12_u32..=18,
        ) {
            let sectorsize = 1_u32 << sector_shift;
            let nodesize = 1_u32 << node_shift;
            let sb = make_proptest_valid_btrfs_superblock(sectorsize, nodesize, &[]);
            let parsed = BtrfsSuperblock::parse_superblock_region(&sb).expect("parse structured btrfs superblock");
            prop_assert!(parsed.sectorsize.is_power_of_two());
            prop_assert!(parsed.nodesize.is_power_of_two());
            prop_assert!(parsed.sectorsize <= 256 * 1024);
            prop_assert!(parsed.nodesize <= 256 * 1024);
        }

        #[test]
        fn btrfs_proptest_structured_sys_chunk_array_round_trip(
            sys_chunk_array in proptest::collection::vec(any::<u8>(), 0..=128),
        ) {
            let sb = make_proptest_valid_btrfs_superblock(4096, 16384, &sys_chunk_array);
            let parsed = BtrfsSuperblock::parse_superblock_region(&sb).expect("parse structured btrfs superblock");
            prop_assert_eq!(usize::try_from(parsed.sys_chunk_array_size).ok(), Some(sys_chunk_array.len()));
            prop_assert_eq!(parsed.sys_chunk_array, sys_chunk_array);
        }

        #[test]
        fn btrfs_proptest_header_validate_leaf_capacity(nritems in 0_u32..=159) {
            let block_size = 4096_usize;
            let block = make_proptest_header_block(block_size, nritems, 0);
            let header = BtrfsHeader::parse_from_block(&block).expect("parse header");
            prop_assert!(header.validate(block_size, Some(0x1000)).is_ok());
        }

        #[test]
        fn btrfs_proptest_header_validate_internal_capacity(
            nritems in 0_u32..=121,
            level in 1_u8..=BTRFS_MAX_LEVEL,
        ) {
            let block_size = 4096_usize;
            let block = make_proptest_header_block(block_size, nritems, level);
            let header = BtrfsHeader::parse_from_block(&block).expect("parse header");
            prop_assert!(header.validate(block_size, Some(0x1000)).is_ok());
        }

        #[test]
        fn btrfs_proptest_parse_from_image_matches_region_parser(
            sector_shift in 12_u32..=16,
            node_shift in 12_u32..=16,
            sys_chunk_array in proptest::collection::vec(any::<u8>(), 0..=128),
            prefix in proptest::collection::vec(any::<u8>(), BTRFS_SUPER_INFO_OFFSET..=BTRFS_SUPER_INFO_OFFSET),
            suffix in proptest::collection::vec(any::<u8>(), 0..=1024),
        ) {
            let sectorsize = 1_u32 << sector_shift;
            let nodesize = 1_u32 << node_shift;
            let sb = make_proptest_valid_btrfs_superblock(sectorsize, nodesize, &sys_chunk_array);
            let from_region = BtrfsSuperblock::parse_superblock_region(&sb).expect("structured region parse");

            let mut image = prefix;
            image.extend_from_slice(&sb);
            image.extend_from_slice(&suffix);

            let from_image = BtrfsSuperblock::parse_from_image(&image).expect("structured image parse");
            prop_assert_eq!(from_image, from_region);
        }

        #[test]
        fn btrfs_proptest_leaf_items_structured_key_roundtrip(
            n_items in 1_usize..=8,
            bytenr in any::<u64>(),
            item_types in proptest::collection::vec(any::<u8>(), 8),
            key_offsets in proptest::collection::vec(any::<u64>(), 8),
        ) {
            let mut block = vec![0_u8; 4096];
            block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
            let n_items_u32 = u32::try_from(n_items).expect("bounded n_items fits in u32");
            block[0x60..0x64].copy_from_slice(&n_items_u32.to_le_bytes());
            block[0x64] = 0;

            let data_offset_abs = u32::try_from(BTRFS_HEADER_SIZE + n_items * BTRFS_ITEM_SIZE)
                .expect("leaf item table endpoint fits in u32");
            let data_offset_rel = data_offset_abs
                .checked_sub(u32::try_from(BTRFS_HEADER_SIZE).expect("header size fits"))
                .expect("table endpoint always exceeds header size");

            for i in 0..n_items {
                let base = BTRFS_HEADER_SIZE + i * BTRFS_ITEM_SIZE;
                let key = BtrfsKey {
                    objectid: u64::try_from(i).expect("bounded item index fits in u64"),
                    item_type: item_types[i],
                    offset: key_offsets[i],
                };
                write_disk_key(&mut block, base, key);
                block[base + 17..base + 21].copy_from_slice(&data_offset_rel.to_le_bytes());
                block[base + 21..base + 25].copy_from_slice(&0_u32.to_le_bytes());
            }

            let (header, items) = parse_leaf_items(&block).expect("structured leaf parse");
            prop_assert_eq!(usize::try_from(header.nritems).ok(), Some(n_items));
            prop_assert_eq!(items.len(), n_items);

            for i in 0..n_items {
                prop_assert_eq!(
                    items[i].key.objectid,
                    u64::try_from(i).expect("bounded item index fits in u64")
                );
                prop_assert_eq!(items[i].key.item_type, item_types[i]);
                prop_assert_eq!(items[i].key.offset, key_offsets[i]);
                prop_assert_eq!(items[i].data_offset, data_offset_abs);
                prop_assert_eq!(items[i].data_size, 0);
            }
        }

        #[test]
        fn btrfs_proptest_internal_items_structured_roundtrip(
            n_items in 1_usize..=8,
            level in 1_u8..=BTRFS_MAX_LEVEL,
            bytenr in any::<u64>(),
            item_types in proptest::collection::vec(any::<u8>(), 8),
            key_offsets in proptest::collection::vec(any::<u64>(), 8),
            blockptrs in proptest::collection::vec(1_u64..=u64::MAX, 8),
            generations in proptest::collection::vec(any::<u64>(), 8),
        ) {
            let mut block = vec![0_u8; 4096];
            block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
            let n_items_u32 = u32::try_from(n_items).expect("bounded n_items fits in u32");
            block[0x60..0x64].copy_from_slice(&n_items_u32.to_le_bytes());
            block[0x64] = level;

            for i in 0..n_items {
                let base = BTRFS_HEADER_SIZE + i * BTRFS_KEY_PTR_SIZE;
                let key = BtrfsKey {
                    objectid: u64::try_from(i).expect("bounded item index fits in u64"),
                    item_type: item_types[i],
                    offset: key_offsets[i],
                };
                write_disk_key(&mut block, base, key);
                block[base + 17..base + 25].copy_from_slice(&blockptrs[i].to_le_bytes());
                block[base + 25..base + 33].copy_from_slice(&generations[i].to_le_bytes());
            }

            let (header, ptrs) = parse_internal_items(&block).expect("structured internal parse");
            prop_assert_eq!(header.level, level);
            prop_assert_eq!(usize::try_from(header.nritems).ok(), Some(n_items));
            prop_assert_eq!(ptrs.len(), n_items);

            for i in 0..n_items {
                prop_assert_eq!(
                    ptrs[i].key.objectid,
                    u64::try_from(i).expect("bounded item index fits in u64")
                );
                prop_assert_eq!(ptrs[i].key.item_type, item_types[i]);
                prop_assert_eq!(ptrs[i].key.offset, key_offsets[i]);
                prop_assert_eq!(ptrs[i].blockptr, blockptrs[i]);
                prop_assert_eq!(ptrs[i].generation, generations[i]);
            }
        }

        #[test]
        fn btrfs_proptest_sys_chunk_array_structured_single_entry_roundtrip(
            key_offset in any::<u64>(),
            length in 1_u64..=1_000_000_u64,
            owner in any::<u64>(),
            stripe_len in 1_u64..=1_000_000_u64,
            chunk_type in any::<u64>(),
            io_align in any::<u32>(),
            io_width in any::<u32>(),
            sector_size in 1_u32..=65536_u32,
            num_stripes in 1_u16..=4_u16,
            sub_stripes in any::<u16>(),
            devids in proptest::collection::vec(any::<u64>(), 4),
            offsets in proptest::collection::vec(any::<u64>(), 4),
        ) {
            let raid_bits = chunk_type & chunk_type_flags::RAID_MASK;
            let raid_bit = if raid_bits == 0 {
                0
            } else {
                1_u64 << raid_bits.trailing_zeros()
            };
            let sanitized_chunk_type = (chunk_type & !chunk_type_flags::RAID_MASK) | raid_bit;
            let profile = BtrfsRaidProfile::from_chunk_type(sanitized_chunk_type);
            let valid_num_stripes = match profile {
                BtrfsRaidProfile::Single => 1,
                BtrfsRaidProfile::Dup | BtrfsRaidProfile::Raid1 => num_stripes.max(2),
                BtrfsRaidProfile::Raid1C3 => num_stripes.max(3),
                BtrfsRaidProfile::Raid1C4 => 4,
                _ => num_stripes,
            };
            let stripes_count = usize::from(valid_num_stripes);
            let entry_len = BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE + stripes_count * BTRFS_STRIPE_SIZE;
            let mut data = vec![0_u8; entry_len];

            let key = BtrfsKey {
                objectid: BTRFS_FIRST_CHUNK_TREE_OBJECTID,
                item_type: BTRFS_CHUNK_ITEM_KEY,
                offset: key_offset,
            };
            write_disk_key(&mut data, 0, key);

            let chunk_base = BTRFS_DISK_KEY_SIZE;
            data[chunk_base..chunk_base + 8].copy_from_slice(&length.to_le_bytes());
            data[chunk_base + 8..chunk_base + 16].copy_from_slice(&owner.to_le_bytes());
            data[chunk_base + 16..chunk_base + 24].copy_from_slice(&stripe_len.to_le_bytes());
            data[chunk_base + 24..chunk_base + 32].copy_from_slice(&sanitized_chunk_type.to_le_bytes());
            data[chunk_base + 32..chunk_base + 36].copy_from_slice(&io_align.to_le_bytes());
            data[chunk_base + 36..chunk_base + 40].copy_from_slice(&io_width.to_le_bytes());
            data[chunk_base + 40..chunk_base + 44].copy_from_slice(&sector_size.to_le_bytes());
            data[chunk_base + 44..chunk_base + 46].copy_from_slice(&valid_num_stripes.to_le_bytes());
            data[chunk_base + 46..chunk_base + 48].copy_from_slice(&sub_stripes.to_le_bytes());

            let mut stripe_base = chunk_base + BTRFS_CHUNK_FIXED_SIZE;
            for i in 0..stripes_count {
                let devid = if profile == BtrfsRaidProfile::Dup {
                    devids[0].saturating_add(1)
                } else {
                    devids[i].saturating_add(1)
                };
                data[stripe_base..stripe_base + 8].copy_from_slice(&devid.to_le_bytes());
                data[stripe_base + 8..stripe_base + 16].copy_from_slice(&offsets[i].to_le_bytes());
                stripe_base += BTRFS_STRIPE_SIZE;
            }

            let parsed = parse_sys_chunk_array(&data).expect("structured sys_chunk parse");
            prop_assert_eq!(parsed.len(), 1);
            let entry = &parsed[0];
            prop_assert_eq!(entry.key, key);
            prop_assert_eq!(entry.length, length);
            prop_assert_eq!(entry.owner, owner);
            prop_assert_eq!(entry.stripe_len, stripe_len);
            prop_assert_eq!(entry.chunk_type, sanitized_chunk_type);
            prop_assert_eq!(entry.io_align, io_align);
            prop_assert_eq!(entry.io_width, io_width);
            prop_assert_eq!(entry.sector_size, sector_size);
            prop_assert_eq!(entry.num_stripes, valid_num_stripes);
            prop_assert_eq!(entry.sub_stripes, sub_stripes);
            prop_assert_eq!(entry.stripes.len(), stripes_count);
            for i in 0..stripes_count {
                let expected_devid = if profile == BtrfsRaidProfile::Dup {
                    devids[0].saturating_add(1)
                } else {
                    devids[i].saturating_add(1)
                };
                prop_assert_eq!(entry.stripes[i].devid, expected_devid);
                prop_assert_eq!(entry.stripes[i].offset, offsets[i]);
            }
        }

        #[test]
        fn btrfs_proptest_map_logical_to_physical_single_chunk(
            chunk_start in 0_u64..=1_000_000_u64,
            length in 1_u64..=1_000_000_u64,
            stripe_devid in any::<u64>(),
            stripe_offset in 0_u64..=1_000_000_u64,
            delta in 0_u64..=1_000_000_u64,
        ) {
            prop_assume!(delta < length);
            let logical = chunk_start.checked_add(delta).expect("bounded logical address");
            let physical = stripe_offset.checked_add(delta).expect("bounded physical address");
            let chunk = BtrfsChunkEntry {
                key: BtrfsKey {
                    objectid: 256,
                    item_type: 228,
                    offset: chunk_start,
                },
                length,
                owner: 2,
                stripe_len: 64 * 1024,
                chunk_type: 1,
                io_align: 4096,
                io_width: 4096,
                sector_size: 4096,
                num_stripes: 1,
                sub_stripes: 1,
                stripes: vec![BtrfsStripe {
                    devid: stripe_devid,
                    offset: stripe_offset,
                    dev_uuid: [0_u8; 16],
                }],
            };

            let mapped = map_logical_to_physical(&[chunk], logical).expect("map should succeed");
            prop_assert_eq!(
                mapped,
                Some(BtrfsPhysicalMapping {
                    devid: stripe_devid,
                    physical,
                })
            );
        }

        /// The binary-search fast path (chunks.len() > 16) must agree with an
        /// independent linear scan for hits, gaps, and out-of-range logicals.
        /// All other map tests use <= 2 chunks, so the partition_point path
        /// (bd-6u6xb) was never exercised before.
        #[test]
        fn btrfs_proptest_map_logical_to_physical_binary_path_matches_linear(
            specs in proptest::collection::vec(
                (1_u64..=1000, 0_u64..=500, 0_u64..=10_000_000),
                17..=24,
            ),
            probe in 0_u64..=40_000,
        ) {
            // Build disjoint, ascending-by-offset Single chunks. With 17..=24
            // entries the list always exceeds CHUNK_MAP_BINARY_SEARCH_THRESHOLD.
            let mut chunks = Vec::new();
            let mut next_start = 0_u64;
            for (length, gap, stripe_offset) in &specs {
                next_start += gap;
                let start = next_start;
                chunks.push(BtrfsChunkEntry {
                    key: BtrfsKey { objectid: 256, item_type: 228, offset: start },
                    length: *length,
                    owner: 2,
                    stripe_len: 64 * 1024,
                    chunk_type: 1,
                    io_align: 4096,
                    io_width: 4096,
                    sector_size: 4096,
                    num_stripes: 1,
                    sub_stripes: 1,
                    stripes: vec![BtrfsStripe {
                        devid: 1,
                        offset: *stripe_offset,
                        dev_uuid: [0_u8; 16],
                    }],
                });
                next_start += length;
            }
            prop_assert!(chunks.len() > 16);

            let logical = probe;
            // Independent reference: the single covering chunk, if any.
            let expected = chunks
                .iter()
                .find(|c| logical >= c.key.offset && logical < c.key.offset + c.length)
                .map(|c| BtrfsPhysicalMapping {
                    devid: c.stripes[0].devid,
                    physical: c.stripes[0].offset + (logical - c.key.offset),
                });

            let got = map_logical_to_physical(&chunks, logical).expect("map should succeed");
            prop_assert_eq!(got, expected);
        }

        /// Stripe dual of the previous test: map_logical_to_stripes has the same
        /// binary-search fast path (chunks.len() > 16) and the same small-list
        /// test coverage gap. Compare its result against a linear scan using the
        /// shared chunk_stripes resolver, isolating the partition_point logic.
        #[test]
        fn btrfs_proptest_map_logical_to_stripes_binary_path_matches_linear(
            specs in proptest::collection::vec(
                (1_u64..=1000, 0_u64..=500, 0_u64..=10_000_000),
                17..=24,
            ),
            probe in 0_u64..=40_000,
        ) {
            let mut chunks = Vec::new();
            let mut next_start = 0_u64;
            for (length, gap, stripe_offset) in &specs {
                next_start += gap;
                let start = next_start;
                chunks.push(BtrfsChunkEntry {
                    key: BtrfsKey { objectid: 256, item_type: 228, offset: start },
                    length: *length,
                    owner: 2,
                    stripe_len: 64 * 1024,
                    chunk_type: 1,
                    io_align: 4096,
                    io_width: 4096,
                    sector_size: 4096,
                    num_stripes: 1,
                    sub_stripes: 1,
                    stripes: vec![BtrfsStripe {
                        devid: 1,
                        offset: *stripe_offset,
                        dev_uuid: [0_u8; 16],
                    }],
                });
                next_start += length;
            }
            prop_assert!(chunks.len() > 16);

            // Linear-scan reference via the same per-chunk resolver both paths
            // call, so any mismatch is purely a selection (partition_point) bug.
            let logical = probe;
            let mut expected = None;
            for chunk in &chunks {
                if let Some(mapping) = chunk_stripes(chunk, logical).expect("chunk_stripes") {
                    expected = Some(mapping);
                    break;
                }
            }

            let got = map_logical_to_stripes(&chunks, logical).expect("map should succeed");
            prop_assert_eq!(got, expected);
        }

        #[test]
        fn btrfs_proptest_logical_mapping_translation_covariant(
            chunk_start in 0_u64..=1_000_000_u64,
            length in 1_u64..=1_000_000_u64,
            stripe_offset in 0_u64..=1_000_000_u64,
            logical_shift in 0_u64..=1_000_000_u64,
            physical_shift in 0_u64..=1_000_000_u64,
            delta in 0_u64..=1_000_000_u64,
        ) {
            prop_assume!(delta < length);

            let logical = chunk_start
                .checked_add(delta)
                .expect("bounded logical address");
            let shifted_start = chunk_start
                .checked_add(logical_shift)
                .expect("bounded shifted chunk start");
            let shifted_logical = shifted_start
                .checked_add(delta)
                .expect("bounded shifted logical address");
            let shifted_offset = stripe_offset
                .checked_add(physical_shift)
                .expect("bounded shifted stripe offset");

            let chunks = vec![make_chunk(
                chunk_start,
                length,
                64 * 1024,
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
                vec![stripe(7, stripe_offset)],
                0,
            )];
            let shifted_chunks = vec![make_chunk(
                shifted_start,
                length,
                64 * 1024,
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
                vec![stripe(7, shifted_offset)],
                0,
            )];

            let base_physical =
                map_logical_to_physical(&chunks, logical).expect("map should succeed");
            let shifted_physical = map_logical_to_physical(&shifted_chunks, shifted_logical)
                .expect("shifted map should succeed");
            let base_stripes = map_logical_to_stripes(&chunks, logical)
                .expect("stripe map should succeed")
                .expect("logical should be covered");
            let shifted_stripes = map_logical_to_stripes(&shifted_chunks, shifted_logical)
                .expect("shifted stripe map should succeed")
                .expect("shifted logical should be covered");

            prop_assert_eq!(
                base_physical,
                Some(BtrfsPhysicalMapping {
                    devid: 7,
                    physical: stripe_offset
                        .checked_add(delta)
                        .expect("bounded base physical address"),
                })
            );
            prop_assert_eq!(
                shifted_physical,
                Some(BtrfsPhysicalMapping {
                    devid: 7,
                    physical: shifted_offset
                        .checked_add(delta)
                        .expect("bounded shifted physical address"),
                })
            );
            prop_assert_eq!(base_stripes.profile, shifted_stripes.profile);
            prop_assert_eq!(base_stripes.stripes.len(), shifted_stripes.stripes.len());
            for (base, shifted) in base_stripes.stripes.iter().zip(&shifted_stripes.stripes) {
                prop_assert_eq!(shifted.devid, base.devid);
                prop_assert_eq!(
                    shifted.physical,
                    base.physical
                        .checked_add(physical_shift)
                        .expect("bounded translated stripe physical")
                );
            }
        }

        #[test]
        fn btrfs_proptest_mapping_chunk_order_permutation_invariant(
            first_start in 0_u64..=1_000_000_u64,
            first_length in 1_u64..=1_000_000_u64,
            gap in 1_u64..=1_000_000_u64,
            second_length in 1_u64..=1_000_000_u64,
            first_offset in 0_u64..=1_000_000_u64,
            second_offset in 0_u64..=1_000_000_u64,
            delta in 0_u64..=1_000_000_u64,
            query_second in any::<bool>(),
        ) {
            let first_end = first_start
                .checked_add(first_length)
                .expect("bounded first chunk end");
            let second_start = first_end
                .checked_add(gap)
                .expect("bounded second chunk start");
            let target_start = if query_second { second_start } else { first_start };
            let target_length = if query_second { second_length } else { first_length };
            prop_assume!(delta < target_length);

            let logical = target_start
                .checked_add(delta)
                .expect("bounded query logical address");

            let first_chunk = make_chunk(
                first_start,
                first_length,
                64 * 1024,
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
                vec![stripe(11, first_offset)],
                0,
            );
            let second_chunk = make_chunk(
                second_start,
                second_length,
                64 * 1024,
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
                vec![stripe(22, second_offset)],
                0,
            );

            let ordered = vec![first_chunk.clone(), second_chunk.clone()];
            let permuted = vec![second_chunk, first_chunk];

            prop_assert_eq!(
                map_logical_to_physical(&ordered, logical),
                map_logical_to_physical(&permuted, logical)
            );
            prop_assert_eq!(
                map_logical_to_stripes(&ordered, logical),
                map_logical_to_stripes(&permuted, logical)
            );
        }

        #[test]
        fn btrfs_proptest_dup_primary_mapping_matches_single(
            chunk_start in 0_u64..=1_000_000_u64,
            length in 1_u64..=1_000_000_u64,
            first_offset in 0_u64..=1_000_000_u64,
            second_offset in 0_u64..=1_000_000_u64,
            delta in 0_u64..=1_000_000_u64,
        ) {
            prop_assume!(delta < length);

            let logical = chunk_start
                .checked_add(delta)
                .expect("bounded logical address");
            let single_chunk = vec![make_chunk(
                chunk_start,
                length,
                64 * 1024,
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
                vec![stripe(5, first_offset)],
                0,
            )];
            let dup_chunk = vec![make_chunk(
                chunk_start,
                length,
                64 * 1024,
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_DUP,
                vec![stripe(5, first_offset), stripe(5, second_offset)],
                0,
            )];

            let single_physical = map_logical_to_physical(&single_chunk, logical)
                .expect("single map should succeed")
                .expect("single chunk should cover the logical address");
            let dup_physical = map_logical_to_physical(&dup_chunk, logical)
                .expect("dup map should succeed")
                .expect("dup chunk should cover the logical address");
            let single_stripes = map_logical_to_stripes(&single_chunk, logical)
                .expect("single stripe map should succeed")
                .expect("single chunk should cover the logical address");
            let dup_stripes = map_logical_to_stripes(&dup_chunk, logical)
                .expect("dup stripe map should succeed")
                .expect("dup chunk should cover the logical address");

            prop_assert_eq!(dup_physical, single_physical);
            prop_assert_eq!(single_stripes.profile, BtrfsRaidProfile::Single);
            prop_assert_eq!(dup_stripes.profile, BtrfsRaidProfile::Dup);
            prop_assert_eq!(single_stripes.stripes.len(), 1);
            prop_assert_eq!(dup_stripes.stripes.len(), 2);
            prop_assert_eq!(dup_stripes.stripes[0], single_stripes.stripes[0]);
            prop_assert_eq!(
                dup_stripes.stripes[1],
                BtrfsPhysicalMapping {
                    devid: 5,
                    physical: second_offset
                        .checked_add(delta)
                        .expect("bounded dup replica physical")
                }
            );
        }

        #[test]
        fn btrfs_proptest_superblock_checksum_roundtrip_with_tamper_detection(
            sector_shift in 12_u32..=16,
            node_shift in 12_u32..=16,
            sys_chunk_array in proptest::collection::vec(any::<u8>(), 0..=64),
            flip_index in 0x20_usize..BTRFS_SUPER_INFO_SIZE,
        ) {
            let sectorsize = 1_u32 << sector_shift;
            let nodesize = 1_u32 << node_shift;
            let mut sb = make_proptest_valid_btrfs_superblock(sectorsize, nodesize, &sys_chunk_array);
            sb[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
            let csum = crc32c::crc32c(&sb[0x20..]);
            sb[0..4].copy_from_slice(&csum.to_le_bytes());

            verify_superblock_checksum(&sb).expect("checksum should verify before tamper");
            sb[flip_index] ^= 0x01;
            prop_assert!(verify_superblock_checksum(&sb).is_err());
        }

        #[test]
        fn btrfs_proptest_tree_block_checksum_roundtrip_with_tamper_detection(
            block_len in 256_usize..=4096_usize,
            seed in any::<u8>(),
            flip_index in 0x20_usize..4096_usize,
        ) {
            prop_assume!(flip_index < block_len);
            let mut block = vec![seed; block_len];
            let csum = crc32c::crc32c(&block[0x20..]);
            block[0..4].copy_from_slice(&csum.to_le_bytes());
            verify_tree_block_checksum(&block, ffs_types::BTRFS_CSUM_TYPE_CRC32C)
                .expect("tree block checksum should verify before tamper");

            block[flip_index] ^= 0x80;
            prop_assert!(
                verify_tree_block_checksum(&block, ffs_types::BTRFS_CSUM_TYPE_CRC32C).is_err()
            );
        }

        #[test]
        fn btrfs_proptest_header_validate_bytenr_match_contract(
            bytenr in any::<u64>(),
            expected in any::<u64>(),
        ) {
            let mut block = make_proptest_header_block(4096, 0, 0);
            block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
            let header = BtrfsHeader::parse_from_block(&block).expect("parse header");

            let result = header.validate(block.len(), Some(expected));
            if bytenr == expected {
                prop_assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(ParseError::InvalidField {
                        field: "bytenr",
                        ..
                    })
                ));
            }
        }

        #[test]
        fn btrfs_proptest_header_validate_rejects_levels_above_max(level in (BTRFS_MAX_LEVEL + 1)..=u8::MAX) {
            let block = make_proptest_header_block(4096, 0, level);
            let header = BtrfsHeader::parse_from_block(&block).expect("parse header");
            assert!(matches!(
                header.validate(block.len(), None),
                Err(ParseError::InvalidField {
                    field: "level",
                    ..
                })
            ));
        }

        #[test]
        fn btrfs_proptest_superblock_rejects_invalid_non_power_of_two_stripesize(
            stripesize in 1_u32..=200_000_u32,
        ) {
            prop_assume!(!stripesize.is_power_of_two());
            let mut sb = make_proptest_valid_btrfs_superblock(4096, 16384, &[]);
            sb[0x9C..0xA0].copy_from_slice(&stripesize.to_le_bytes());
            assert!(matches!(
                BtrfsSuperblock::parse_superblock_region(&sb),
                Err(ParseError::InvalidField {
                    field: "stripesize",
                    ..
                })
            ));
        }

        // ── Additional semantic / roundtrip proptest tests (GreenSnow) ──

        /// Superblock field preservation: construct a valid SB with random
        /// field values, parse it, verify all scalar fields are preserved.
        #[test]
        fn btrfs_proptest_superblock_fields_preserved(
            sector_shift in 12_u32..=17,
            node_shift in 12_u32..=17,
            generation in any::<u64>(),
            root in any::<u64>(),
            chunk_root in any::<u64>(),
            log_root in any::<u64>(),
            total_bytes in 1_u64..=u64::MAX,
            bytes_used_seed in any::<u64>(),
            root_dir_objectid in any::<u64>(),
            num_devices in 1_u64..=u64::MAX,
            compat_flags in any::<u64>(),
            compat_ro_flags in any::<u64>(),
            incompat_flags in any::<u64>(),
            root_level in 0_u8..=BTRFS_MAX_LEVEL,
            chunk_root_level in 0_u8..=BTRFS_MAX_LEVEL,
            log_root_level in 0_u8..=BTRFS_MAX_LEVEL,
        ) {
            let sectorsize = 1_u32 << sector_shift;
            let nodesize = 1_u32 << node_shift;
            let csum_type = ffs_types::BTRFS_CSUM_TYPE_CRC32C;
            let bytes_used = if total_bytes == u64::MAX {
                bytes_used_seed
            } else {
                bytes_used_seed % (total_bytes + 1)
            };
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            sb[0x48..0x50].copy_from_slice(&generation.to_le_bytes());
            sb[0x50..0x58].copy_from_slice(&root.to_le_bytes());
            sb[0x58..0x60].copy_from_slice(&chunk_root.to_le_bytes());
            sb[0x60..0x68].copy_from_slice(&log_root.to_le_bytes());
            sb[0x70..0x78].copy_from_slice(&total_bytes.to_le_bytes());
            sb[0x78..0x80].copy_from_slice(&bytes_used.to_le_bytes());
            sb[0x80..0x88].copy_from_slice(&root_dir_objectid.to_le_bytes());
            sb[0x88..0x90].copy_from_slice(&num_devices.to_le_bytes());
            sb[0x90..0x94].copy_from_slice(&sectorsize.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&nodesize.to_le_bytes());
            sb[0x9C..0xA0].copy_from_slice(&sectorsize.to_le_bytes()); // stripesize
            sb[0xAC..0xB4].copy_from_slice(&compat_flags.to_le_bytes());
            sb[0xB4..0xBC].copy_from_slice(&compat_ro_flags.to_le_bytes());
            sb[0xBC..0xC4].copy_from_slice(&incompat_flags.to_le_bytes());
            sb[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
            sb[0xC6] = root_level;
            sb[0xC7] = chunk_root_level;
            sb[0xC8] = log_root_level;

            let parsed = BtrfsSuperblock::parse_superblock_region(&sb)
                .expect("parse structured sb");
            prop_assert_eq!(parsed.magic, BTRFS_MAGIC);
            prop_assert_eq!(parsed.generation, generation);
            prop_assert_eq!(parsed.root, root);
            prop_assert_eq!(parsed.chunk_root, chunk_root);
            prop_assert_eq!(parsed.log_root, log_root);
            prop_assert_eq!(parsed.total_bytes, total_bytes);
            prop_assert_eq!(parsed.bytes_used, bytes_used);
            prop_assert_eq!(parsed.root_dir_objectid, root_dir_objectid);
            prop_assert_eq!(parsed.num_devices, num_devices);
            prop_assert_eq!(parsed.sectorsize, sectorsize);
            prop_assert_eq!(parsed.nodesize, nodesize);
            prop_assert_eq!(parsed.stripesize, sectorsize);
            prop_assert_eq!(parsed.compat_flags, compat_flags);
            prop_assert_eq!(parsed.compat_ro_flags, compat_ro_flags);
            prop_assert_eq!(parsed.incompat_flags, incompat_flags);
            prop_assert_eq!(parsed.csum_type, csum_type);
            prop_assert_eq!(parsed.root_level, root_level);
            prop_assert_eq!(parsed.chunk_root_level, chunk_root_level);
            prop_assert_eq!(parsed.log_root_level, log_root_level);
        }

        /// Superblock label preservation: random ASCII labels survive roundtrip.
        #[test]
        fn btrfs_proptest_superblock_label_preserved(
            label_bytes in proptest::collection::vec(0x21_u8..=0x7E, 0..=64),
        ) {
            let expected_label = String::from_utf8(label_bytes.clone())
                .unwrap_or_default();
            let mut sb = make_proptest_valid_btrfs_superblock(4096, 16384, &[]);
            for (i, &b) in label_bytes.iter().enumerate() {
                if i < BTRFS_SUPER_LABEL_LEN {
                    sb[BTRFS_SUPER_LABEL_OFFSET + i] = b;
                }
            }
            if label_bytes.len() < BTRFS_SUPER_LABEL_LEN {
                sb[BTRFS_SUPER_LABEL_OFFSET + label_bytes.len()] = 0;
            }

            let parsed = BtrfsSuperblock::parse_superblock_region(&sb)
                .expect("parse sb with label");
            prop_assert_eq!(parsed.label, expected_label);
        }

        /// BtrfsKey roundtrip via leaf item: write key bytes, parse, verify.
        #[test]
        fn btrfs_proptest_key_roundtrip_via_leaf(
            objectid in any::<u64>(),
            item_type in any::<u8>(),
            offset in any::<u64>(),
        ) {
            let mut block = vec![0_u8; 512];
            block[0x60..0x64].copy_from_slice(&1_u32.to_le_bytes());
            block[0x64] = 0; // leaf
            let base = BTRFS_HEADER_SIZE;
            let key = BtrfsKey { objectid, item_type, offset };
            write_disk_key(&mut block, base, key);
            block[base + 17..base + 21]
                .copy_from_slice(&(200_u32 - u32::try_from(BTRFS_HEADER_SIZE).unwrap()).to_le_bytes());
            block[base + 21..base + 25].copy_from_slice(&8_u32.to_le_bytes());

            let (_, items) = parse_leaf_items(&block).expect("parse leaf");
            prop_assert_eq!(items[0].key.objectid, objectid);
            prop_assert_eq!(items[0].key.item_type, item_type);
            prop_assert_eq!(items[0].key.offset, offset);
        }

        /// BtrfsHeader field preservation: random fields, parse, verify all.
        #[test]
        fn btrfs_proptest_header_fields_preserved(
            csum in proptest::collection::vec(any::<u8>(), 32..=32),
            fsid in proptest::collection::vec(any::<u8>(), 16..=16),
            bytenr in any::<u64>(),
            flags in any::<u64>(),
            chunk_tree_uuid in proptest::collection::vec(any::<u8>(), 16..=16),
            generation in any::<u64>(),
            owner in any::<u64>(),
            nritems in 0_u32..=10,
            level in 0_u8..=BTRFS_MAX_LEVEL,
        ) {
            let mut block = vec![0_u8; 4096];
            block[0x00..0x20].copy_from_slice(&csum);
            block[0x20..0x30].copy_from_slice(&fsid);
            block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
            block[0x38..0x40].copy_from_slice(&flags.to_le_bytes());
            block[0x40..0x50].copy_from_slice(&chunk_tree_uuid);
            block[0x50..0x58].copy_from_slice(&generation.to_le_bytes());
            block[0x58..0x60].copy_from_slice(&owner.to_le_bytes());
            block[0x60..0x64].copy_from_slice(&nritems.to_le_bytes());
            block[0x64] = level;

            let header = BtrfsHeader::parse_from_block(&block)
                .expect("parse header");
            prop_assert_eq!(&header.csum, csum.as_slice());
            prop_assert_eq!(&header.fsid, fsid.as_slice());
            prop_assert_eq!(header.bytenr, bytenr);
            prop_assert_eq!(header.flags, flags);
            prop_assert_eq!(&header.chunk_tree_uuid, chunk_tree_uuid.as_slice());
            prop_assert_eq!(header.generation, generation);
            prop_assert_eq!(header.owner, owner);
            prop_assert_eq!(header.nritems, nritems);
            prop_assert_eq!(header.level, level);
        }

        /// map_logical_to_physical miss: address outside any chunk returns None.
        #[test]
        fn btrfs_proptest_logical_to_physical_miss(
            chunk_start in 0x1000_u64..=0xFFFF_FFFF,
            chunk_length in 1_u64..=0x100_0000,
        ) {
            let chunks = vec![BtrfsChunkEntry {
                key: BtrfsKey {
                    objectid: 256,
                    item_type: 228,
                    offset: chunk_start,
                },
                length: chunk_length,
                owner: 2,
                stripe_len: 0x1_0000,
                chunk_type: 2,
                io_align: 4096,
                io_width: 4096,
                sector_size: 4096,
                num_stripes: 1,
                sub_stripes: 0,
                stripes: vec![BtrfsStripe {
                    devid: 1,
                    offset: 0,
                    dev_uuid: [0; 16],
                }],
            }];

            // Address before chunk start
            if chunk_start > 0 {
                let result = map_logical_to_physical(&chunks, chunk_start - 1)
                    .expect("no error");
                prop_assert!(result.is_none(), "Address before chunk should miss");
            }

            // Address at chunk_start + length (one past end)
            if let Some(end) = chunk_start.checked_add(chunk_length) {
                let result = map_logical_to_physical(&chunks, end)
                    .expect("no error");
                prop_assert!(result.is_none(), "Address at chunk end should miss");
            }
        }

        /// Superblock rejects zero sectorsize.
        #[test]
        fn btrfs_proptest_superblock_rejects_zero_sectorsize(
            nodesize_shift in 12_u32..=17,
        ) {
            let nodesize = 1_u32 << nodesize_shift;
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            sb[0x90..0x94].copy_from_slice(&0_u32.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&nodesize.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(matches!(
                err,
                ParseError::InvalidField { field: "sectorsize", .. }
            ));
        }

        /// Superblock rejects zero nodesize.
        #[test]
        fn btrfs_proptest_superblock_rejects_zero_nodesize(
            sectorsize_shift in 12_u32..=17,
        ) {
            let sectorsize = 1_u32 << sectorsize_shift;
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            sb[0x90..0x94].copy_from_slice(&sectorsize.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&0_u32.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(matches!(
                err,
                ParseError::InvalidField { field: "nodesize", .. }
            ));
        }

        /// Superblock rejects sectorsize > 256K.
        #[test]
        fn btrfs_proptest_superblock_rejects_oversized_sectorsize(
            shift in 19_u32..=30,
        ) {
            let sectorsize = 1_u32 << shift;
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            sb[0x90..0x94].copy_from_slice(&sectorsize.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(matches!(
                err,
                ParseError::InvalidField { field: "sectorsize", .. }
            ));
        }

        /// Superblock rejects nodesize > 256K.
        #[test]
        fn btrfs_proptest_superblock_rejects_oversized_nodesize(
            shift in 19_u32..=30,
        ) {
            let nodesize = 1_u32 << shift;
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&nodesize.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(matches!(
                err,
                ParseError::InvalidField { field: "nodesize", .. }
            ));
        }

        /// Superblock rejects nonzero stripesize > 256K.
        #[test]
        fn btrfs_proptest_superblock_rejects_oversized_stripesize(
            shift in 19_u32..=30,
        ) {
            let stripesize = 1_u32 << shift;
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
            sb[0x9C..0xA0].copy_from_slice(&stripesize.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(matches!(
                err,
                ParseError::InvalidField { field: "stripesize", .. }
            ));
        }

        /// Header validate rejects nritems above leaf capacity.
        #[test]
        fn btrfs_proptest_header_validate_rejects_overflow_leaf(
            nritems in 160_u32..=500,
        ) {
            let block = make_proptest_header_block(4096, nritems, 0);
            let header = BtrfsHeader::parse_from_block(&block)
                .expect("parse");
            let result = header.validate(4096, None);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "nritems", .. }
            ));
        }

        /// Header validate rejects nritems above internal capacity.
        #[test]
        fn btrfs_proptest_header_validate_rejects_overflow_internal(
            nritems in 122_u32..=500,
            level in 1_u8..=BTRFS_MAX_LEVEL,
        ) {
            let block = make_proptest_header_block(4096, nritems, level);
            let header = BtrfsHeader::parse_from_block(&block)
                .expect("parse");
            let result = header.validate(4096, None);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "nritems", .. }
            ));
        }

        /// parse_leaf_items rejects blocks with level > 0.
        #[test]
        fn btrfs_proptest_parse_leaf_rejects_nonzero_level(
            level in 1_u8..=BTRFS_MAX_LEVEL,
        ) {
            let block = make_proptest_header_block(4096, 0, level);
            let result = parse_leaf_items(&block);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "level", .. }
            ));
        }

        /// parse_internal_items rejects blocks with level == 0.
        #[test]
        fn btrfs_proptest_parse_internal_rejects_level_zero(
            nritems in 0_u32..=10,
        ) {
            let block = make_proptest_header_block(4096, nritems, 0);
            let result = parse_internal_items(&block);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "level", .. }
            ));
        }

        /// verify_tree_block_checksum rejects unsupported csum_type.
        #[test]
        fn btrfs_proptest_tree_block_checksum_rejects_unsupported_type(
            csum_type in 1_u16..=u16::MAX,
        ) {
            let block = vec![0_u8; 4096];
            let result = verify_tree_block_checksum(&block, csum_type);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "csum_type", .. }
            ));
        }

        /// verify_superblock_checksum rejects too-short regions.
        #[test]
        fn btrfs_proptest_superblock_checksum_rejects_short_region(
            len in 0_usize..BTRFS_SUPER_INFO_SIZE,
        ) {
            let region = vec![0_u8; len];
            let result = verify_superblock_checksum(&region);
            prop_assert!(result.is_err());
        }

        /// Superblock rejects wrong magic.
        #[test]
        fn btrfs_proptest_superblock_rejects_wrong_magic(
            magic in any::<u64>().prop_filter("not btrfs magic", |m| *m != BTRFS_MAGIC),
        ) {
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&magic.to_le_bytes());
            sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(matches!(err, ParseError::InvalidMagic { .. }));
        }

        /// parse_sys_chunk_array rejects zero num_stripes.
        #[test]
        fn btrfs_proptest_sys_chunk_array_rejects_zero_stripes(
            key_offset in any::<u64>(),
        ) {
            let mut data = vec![0_u8; BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE];
            data[0..8].copy_from_slice(&BTRFS_FIRST_CHUNK_TREE_OBJECTID.to_le_bytes());
            data[8] = BTRFS_CHUNK_ITEM_KEY;
            data[9..17].copy_from_slice(&key_offset.to_le_bytes());
            let c = BTRFS_DISK_KEY_SIZE;
            data[c..c + 8].copy_from_slice(&1_u64.to_le_bytes());
            data[c + 16..c + 24].copy_from_slice(&4096_u64.to_le_bytes());
            // num_stripes at c+44..c+46 stays 0
            let result = parse_sys_chunk_array(&data);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "num_stripes", .. }
            ));
        }

        /// parse_sys_chunk_array rejects zero chunk length.
        #[test]
        fn btrfs_proptest_sys_chunk_array_rejects_zero_chunk_length(
            key_offset in any::<u64>(),
        ) {
            let mut data = vec![0_u8; BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE];
            data[0..8].copy_from_slice(&BTRFS_FIRST_CHUNK_TREE_OBJECTID.to_le_bytes());
            data[8] = BTRFS_CHUNK_ITEM_KEY;
            data[9..17].copy_from_slice(&key_offset.to_le_bytes());
            let c = BTRFS_DISK_KEY_SIZE;
            data[c + 16..c + 24].copy_from_slice(&4096_u64.to_le_bytes());
            data[c + 44..c + 46].copy_from_slice(&1_u16.to_le_bytes());
            let result = parse_sys_chunk_array(&data);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "chunk_length", .. }
            ));
        }

        /// parse_sys_chunk_array rejects zero stripe_len.
        #[test]
        fn btrfs_proptest_sys_chunk_array_rejects_zero_stripe_len(
            key_offset in any::<u64>(),
        ) {
            let mut data = vec![0_u8; BTRFS_DISK_KEY_SIZE + BTRFS_CHUNK_FIXED_SIZE];
            data[0..8].copy_from_slice(&BTRFS_FIRST_CHUNK_TREE_OBJECTID.to_le_bytes());
            data[8] = BTRFS_CHUNK_ITEM_KEY;
            data[9..17].copy_from_slice(&key_offset.to_le_bytes());
            let c = BTRFS_DISK_KEY_SIZE;
            data[c..c + 8].copy_from_slice(&1_u64.to_le_bytes());
            data[c + 16..c + 24].copy_from_slice(&0_u64.to_le_bytes());
            data[c + 44..c + 46].copy_from_slice(&1_u16.to_le_bytes());
            let result = parse_sys_chunk_array(&data);
            prop_assert!(result.is_err());
            assert!(matches!(
                result.unwrap_err(),
                ParseError::InvalidField { field: "stripe_len", .. }
            ));
        }

        /// Superblock rejects sys_chunk_array_size > 2048.
        #[test]
        fn btrfs_proptest_superblock_rejects_oversized_sys_chunk_array(
            excess in 1_u32..=1000,
        ) {
            let mut sb = [0_u8; BTRFS_SUPER_INFO_SIZE];
            sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
            set_valid_superblock_device_accounting(&mut sb);
            sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes());
            sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes());
            sb[0x9C..0xA0].copy_from_slice(&4096_u32.to_le_bytes());
            let max_sys_chunk_array_size =
                u32::try_from(BTRFS_SYS_CHUNK_ARRAY_MAX).expect("constant fits in u32");
            let bad_size = max_sys_chunk_array_size + excess;
            sb[0xA0..0xA4].copy_from_slice(&bad_size.to_le_bytes());
            let err = BtrfsSuperblock::parse_superblock_region(&sb).unwrap_err();
            assert!(matches!(
                err,
                ParseError::InvalidField { field: "sys_chunk_array_size", .. }
            ));
        }

        // ── parse_dev_item metamorphic relations (bd-t2nrx) ───────────

        /// MR-1 — `parse_dev_item` never panics on arbitrary bytes of
        /// any length. Existing fixed-input tests cover a handful of
        /// hand-crafted negative cases; this proptest exercises the
        /// full input space [0, 256] bytes wide.
        #[test]
        fn btrfs_proptest_parse_dev_item_no_panic(
            data in proptest::collection::vec(any::<u8>(), 0..=256),
        ) {
            let _ = parse_dev_item(&data);
        }

        /// MR-2 — Tail-invariance: `parse_dev_item` reads exactly the
        /// first 98 bytes (BTRFS_DEV_ITEM_SIZE). For any valid input,
        /// appending arbitrary suffix bytes MUST yield the same parse
        /// result. A regression that hashed or dispatched on tail
        /// bytes would slip past the fixed-input tests.
        #[test]
        fn btrfs_proptest_parse_dev_item_tail_invariance(
            devid in 1_u64..=u64::MAX,
            total_bytes in 1_u64..=u64::MAX,
            bytes_used_pct in 0_u32..=100,
            io_align in any::<u32>(),
            io_width in any::<u32>(),
            sector_size in any::<u32>(),
            dev_type in any::<u64>(),
            generation in any::<u64>(),
            start_offset in any::<u64>(),
            dev_group in any::<u32>(),
            seek_speed in any::<u8>(),
            bandwidth in any::<u8>(),
            uuid in proptest::array::uniform16(any::<u8>()),
            fsid in proptest::array::uniform16(any::<u8>()),
            tail in proptest::collection::vec(any::<u8>(), 0..=128),
        ) {
            // bytes_used must be <= total_bytes per parse_dev_item's
            // accounting check (l. 1098). Compute it as a percentage.
            let bytes_used = total_bytes / 100 * u64::from(bytes_used_pct);

            let mut buf = [0_u8; BTRFS_DEV_ITEM_SIZE];
            buf[0..8].copy_from_slice(&devid.to_le_bytes());
            buf[8..16].copy_from_slice(&total_bytes.to_le_bytes());
            buf[16..24].copy_from_slice(&bytes_used.to_le_bytes());
            buf[24..28].copy_from_slice(&io_align.to_le_bytes());
            buf[28..32].copy_from_slice(&io_width.to_le_bytes());
            buf[32..36].copy_from_slice(&sector_size.to_le_bytes());
            buf[36..44].copy_from_slice(&dev_type.to_le_bytes());
            buf[44..52].copy_from_slice(&generation.to_le_bytes());
            buf[52..60].copy_from_slice(&start_offset.to_le_bytes());
            buf[60..64].copy_from_slice(&dev_group.to_le_bytes());
            buf[64] = seek_speed;
            buf[65] = bandwidth;
            buf[66..82].copy_from_slice(&uuid);
            buf[82..98].copy_from_slice(&fsid);

            let parsed_canonical =
                parse_dev_item(&buf).expect("canonical 98-byte payload must parse");

            let mut extended = buf.to_vec();
            extended.extend_from_slice(&tail);
            let parsed_extended = parse_dev_item(&extended)
                .expect("extended payload must parse since the parser ignores bytes >= 98");

            prop_assert_eq!(
                parsed_canonical, parsed_extended,
                "parse_dev_item must ignore bytes at offset >= 98"
            );
        }

        /// MR-3 — Field round-trip / byte-offset contract: every
        /// documented field offset is honored. Pins the 98-byte
        /// layout so any future drift in the offset table surfaces
        /// here rather than corrupting btrfs multi-device reads.
        #[test]
        fn btrfs_proptest_parse_dev_item_field_offsets(
            devid in 1_u64..=u64::MAX,
            total_bytes in 1_u64..=u64::MAX,
            bytes_used_pct in 0_u32..=100,
            io_align in any::<u32>(),
            io_width in any::<u32>(),
            sector_size in any::<u32>(),
            dev_type in any::<u64>(),
            generation in any::<u64>(),
            start_offset in any::<u64>(),
            dev_group in any::<u32>(),
            seek_speed in any::<u8>(),
            bandwidth in any::<u8>(),
            uuid in proptest::array::uniform16(any::<u8>()),
            fsid in proptest::array::uniform16(any::<u8>()),
        ) {
            let bytes_used = total_bytes / 100 * u64::from(bytes_used_pct);

            let mut buf = [0_u8; BTRFS_DEV_ITEM_SIZE];
            buf[0..8].copy_from_slice(&devid.to_le_bytes());
            buf[8..16].copy_from_slice(&total_bytes.to_le_bytes());
            buf[16..24].copy_from_slice(&bytes_used.to_le_bytes());
            buf[24..28].copy_from_slice(&io_align.to_le_bytes());
            buf[28..32].copy_from_slice(&io_width.to_le_bytes());
            buf[32..36].copy_from_slice(&sector_size.to_le_bytes());
            buf[36..44].copy_from_slice(&dev_type.to_le_bytes());
            buf[44..52].copy_from_slice(&generation.to_le_bytes());
            buf[52..60].copy_from_slice(&start_offset.to_le_bytes());
            buf[60..64].copy_from_slice(&dev_group.to_le_bytes());
            buf[64] = seek_speed;
            buf[65] = bandwidth;
            buf[66..82].copy_from_slice(&uuid);
            buf[82..98].copy_from_slice(&fsid);

            let item = parse_dev_item(&buf).expect("synthesised payload must parse");
            prop_assert_eq!(item.devid, devid);
            prop_assert_eq!(item.total_bytes, total_bytes);
            prop_assert_eq!(item.bytes_used, bytes_used);
            prop_assert_eq!(item.io_align, io_align);
            prop_assert_eq!(item.io_width, io_width);
            prop_assert_eq!(item.sector_size, sector_size);
            prop_assert_eq!(item.dev_type, dev_type);
            prop_assert_eq!(item.generation, generation);
            prop_assert_eq!(item.start_offset, start_offset);
            prop_assert_eq!(item.dev_group, dev_group);
            prop_assert_eq!(item.seek_speed, seek_speed);
            prop_assert_eq!(item.bandwidth, bandwidth);
            prop_assert_eq!(item.uuid, uuid);
            prop_assert_eq!(item.fsid, fsid);
        }

        // bd-kansf — Metamorphic relations for BtrfsRaidProfile.
        // Each MR pins a specific algebraic law of the chunk-type ->
        // RAID classification used by every read path on a multi-
        // device btrfs filesystem.

        /// MR1 — Determinism: same input always classifies the same.
        #[test]
        fn btrfs_proptest_raid_profile_determinism(chunk_type in any::<u64>()) {
            let a = BtrfsRaidProfile::from_chunk_type(chunk_type);
            let b = BtrfsRaidProfile::from_chunk_type(chunk_type);
            prop_assert_eq!(a, b);
        }

        /// MR2 — Non-RAID-bit invariance: only bits in RAID_MASK
        /// affect the classification. Toggling DATA / METADATA /
        /// SYSTEM bits MUST NOT change the profile.
        #[test]
        fn btrfs_proptest_raid_profile_only_raid_bits_matter(
            raid_bits in any::<u64>(),
            non_raid_bits in any::<u64>(),
        ) {
            let raid = raid_bits & chunk_type_flags::RAID_MASK;
            let non_raid = non_raid_bits & !chunk_type_flags::RAID_MASK;
            let p_clean = BtrfsRaidProfile::from_chunk_type(raid);
            let p_dirty = BtrfsRaidProfile::from_chunk_type(raid | non_raid);
            prop_assert_eq!(p_clean, p_dirty);
        }

        /// MR3 — Single is the default: clearing all RAID bits MUST
        /// give Single.
        #[test]
        fn btrfs_proptest_raid_profile_single_is_default(chunk_type in any::<u64>()) {
            let cleared = chunk_type & !chunk_type_flags::RAID_MASK;
            prop_assert_eq!(
                BtrfsRaidProfile::from_chunk_type(cleared),
                BtrfsRaidProfile::Single
            );
        }

        /// MR4 — data_copies bounds: 1 ≤ data_copies ≤ 4 for all
        /// classifiable chunk_type values.
        #[test]
        fn btrfs_proptest_raid_profile_data_copies_bounded(chunk_type in any::<u64>()) {
            let copies = BtrfsRaidProfile::from_chunk_type(chunk_type).data_copies();
            prop_assert!((1..=4).contains(&copies));
        }

        /// MR5 — Redundancy contract: is_redundant ⇔ (data_copies > 1
        /// OR profile in {Raid5, Raid6}). Pins the parity-vs-mirror
        /// duality.
        #[test]
        fn btrfs_proptest_raid_profile_redundancy_contract(chunk_type in any::<u64>()) {
            let p = BtrfsRaidProfile::from_chunk_type(chunk_type);
            let mirror_redundant = p.data_copies() > 1;
            let parity_redundant = matches!(p, BtrfsRaidProfile::Raid5 | BtrfsRaidProfile::Raid6);
            prop_assert_eq!(p.is_redundant(), mirror_redundant || parity_redundant);
        }

        /// MR6 — Priority order: when multiple RAID bits are set,
        /// the cascade is RAID0 > RAID1 > RAID1C3 > RAID1C4 > RAID10
        /// > RAID5 > RAID6 > DUP > Single. Set every RAID bit and
        /// verify the result is Raid0 (highest priority). Then walk
        /// down the cascade by clearing one bit at a time.
        #[test]
        fn btrfs_proptest_raid_profile_priority_cascade(extra_bits in any::<u64>()) {
            use chunk_type_flags::{
                BTRFS_BLOCK_GROUP_DUP, BTRFS_BLOCK_GROUP_RAID0, BTRFS_BLOCK_GROUP_RAID1,
                BTRFS_BLOCK_GROUP_RAID1C3, BTRFS_BLOCK_GROUP_RAID1C4, BTRFS_BLOCK_GROUP_RAID5,
                BTRFS_BLOCK_GROUP_RAID6, RAID_MASK,
            };
            // Carry arbitrary non-RAID bits through (covered by MR2,
            // but proves the cascade is robust to noise).
            let noise = extra_bits & !RAID_MASK;
            let cascade: [(u64, BtrfsRaidProfile); 8] = [
                (RAID_MASK, BtrfsRaidProfile::Raid0),
                (RAID_MASK & !BTRFS_BLOCK_GROUP_RAID0, BtrfsRaidProfile::Raid1),
                (
                    RAID_MASK & !(BTRFS_BLOCK_GROUP_RAID0 | BTRFS_BLOCK_GROUP_RAID1),
                    BtrfsRaidProfile::Raid1C3,
                ),
                (
                    RAID_MASK
                        & !(BTRFS_BLOCK_GROUP_RAID0
                            | BTRFS_BLOCK_GROUP_RAID1
                            | BTRFS_BLOCK_GROUP_RAID1C3),
                    BtrfsRaidProfile::Raid1C4,
                ),
                (
                    RAID_MASK
                        & !(BTRFS_BLOCK_GROUP_RAID0
                            | BTRFS_BLOCK_GROUP_RAID1
                            | BTRFS_BLOCK_GROUP_RAID1C3
                            | BTRFS_BLOCK_GROUP_RAID1C4),
                    BtrfsRaidProfile::Raid10,
                ),
                (
                    BTRFS_BLOCK_GROUP_RAID5 | BTRFS_BLOCK_GROUP_RAID6 | BTRFS_BLOCK_GROUP_DUP,
                    BtrfsRaidProfile::Raid5,
                ),
                (
                    BTRFS_BLOCK_GROUP_RAID6 | BTRFS_BLOCK_GROUP_DUP,
                    BtrfsRaidProfile::Raid6,
                ),
                (BTRFS_BLOCK_GROUP_DUP, BtrfsRaidProfile::Dup),
            ];
            for (input, expected) in cascade {
                prop_assert_eq!(
                    BtrfsRaidProfile::from_chunk_type(input | noise),
                    expected
                );
            }
        }

        // bd-xqf12 — Determinism MR for parse_dev_item. Sister
        // btrfs parsers (parse_xattr_items / parse_extent_data /
        // parse_inode_refs / parse_root_ref / parse_root_item /
        // parse_inode_item) all have determinism MR proptests.
        // parse_dev_item runs on every btrfs superblock parse +
        // every walk_chunk_tree DEV_ITEM read. A regression
        // introducing a hash-iteration or allocator-address
        // dependency would silently surface only under specific
        // scheduling.
        #[test]
        fn btrfs_proptest_parse_dev_item_determinism(
            devid_seed in 1_u64..=u64::MAX,
            total_bytes in 1_u64..=u64::MAX,
            io_align in any::<u32>(),
            io_width in any::<u32>(),
            sector_size in any::<u32>(),
            dev_type in any::<u64>(),
            generation in any::<u64>(),
            start_offset in any::<u64>(),
            dev_group in any::<u32>(),
            seek_speed in any::<u8>(),
            bandwidth in any::<u8>(),
            uuid in proptest::array::uniform16(any::<u8>()),
            fsid in proptest::array::uniform16(any::<u8>()),
        ) {
            // bytes_used <= total_bytes per parser invariant.
            let bytes_used = devid_seed % (total_bytes.saturating_add(1)).max(1);
            let mut data = vec![0_u8; 98];
            data[0..8].copy_from_slice(&devid_seed.to_le_bytes());
            data[8..16].copy_from_slice(&total_bytes.to_le_bytes());
            data[16..24].copy_from_slice(&bytes_used.to_le_bytes());
            data[24..28].copy_from_slice(&io_align.to_le_bytes());
            data[28..32].copy_from_slice(&io_width.to_le_bytes());
            data[32..36].copy_from_slice(&sector_size.to_le_bytes());
            data[36..44].copy_from_slice(&dev_type.to_le_bytes());
            data[44..52].copy_from_slice(&generation.to_le_bytes());
            data[52..60].copy_from_slice(&start_offset.to_le_bytes());
            data[60..64].copy_from_slice(&dev_group.to_le_bytes());
            data[64] = seek_speed;
            data[65] = bandwidth;
            data[66..82].copy_from_slice(&uuid);
            data[82..98].copy_from_slice(&fsid);

            let a = parse_dev_item(&data).expect("first parse");
            let b = parse_dev_item(&data).expect("second parse");
            prop_assert_eq!(a, b);
        }

        // bd-edl7j — Determinism MR for parse_leaf_items. Sister
        // btrfs parsers (parse_root_item / parse_root_ref /
        // parse_inode_item / parse_inode_refs / parse_dev_item) all
        // have determinism MR proptests. parse_leaf_items runs on
        // every walk_tree leaf-node read and is the most heavily-
        // trafficked btrfs parser. A regression that introduced a
        // HashMap iteration, allocator-address dependency, or any
        // non-deterministic per-call state would silently surface
        // only under specific scheduling. The MR fuzzes arbitrary
        // bytes (most rejected as Err) but Ok and Err results must
        // be identical across two calls.
        #[test]
        fn btrfs_proptest_parse_leaf_items_determinism(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
        ) {
            let a = parse_leaf_items(&block);
            let b = parse_leaf_items(&block);
            prop_assert_eq!(a, b);
        }

        // bd-edl7j — Companion determinism MR for parse_internal_items
        // (the btree-node sibling of parse_leaf_items). Same rationale
        // as above; both code paths share the BtrfsHeader prefix +
        // bounds-checking arithmetic, but the item-vs-keyptr fork has
        // independent state.
        #[test]
        fn btrfs_proptest_parse_internal_items_determinism(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
        ) {
            let a = parse_internal_items(&block);
            let b = parse_internal_items(&block);
            prop_assert_eq!(a, b);
        }

        // bd-vnlja — Determinism MR for parse_sys_chunk_array. This
        // bootstraps the chunk-tree mapping from the superblock; every
        // subsequent logical→physical address translation depends on
        // its output. A non-determinism regression here would corrupt
        // the entire chunk index in ways that surface only under
        // specific scheduling. Sister parsers (parse_root_item,
        // parse_root_ref, parse_inode_item, parse_inode_refs,
        // parse_dev_item, parse_leaf_items, parse_internal_items) all
        // have determinism MRs; this closes the gap for the highest-
        // leverage chunk parser.
        #[test]
        fn btrfs_proptest_parse_sys_chunk_array_determinism(
            data in proptest::collection::vec(any::<u8>(), 0..=BTRFS_SYS_CHUNK_ARRAY_MAX),
        ) {
            let a = parse_sys_chunk_array(&data);
            let b = parse_sys_chunk_array(&data);
            prop_assert_eq!(a, b);
        }

        // bd-hlrcn — Determinism MR for
        // BtrfsSuperblock::parse_superblock_region. The btrfs superblock
        // is the entry point for every mount/probe; non-determinism
        // here would silently corrupt mount-time bootstrap state.
        // Sized at BTRFS_SUPER_INFO_SIZE..=BTRFS_SUPER_INFO_SIZE so the
        // proptest fuzzes only the byte content, not the buffer length.
        // Sister parsers all have determinism MRs.
        #[test]
        fn btrfs_proptest_btrfs_superblock_parse_superblock_region_determinism(
            region in proptest::collection::vec(any::<u8>(), BTRFS_SUPER_INFO_SIZE..=BTRFS_SUPER_INFO_SIZE),
        ) {
            let a = BtrfsSuperblock::parse_superblock_region(&region);
            let b = BtrfsSuperblock::parse_superblock_region(&region);
            prop_assert_eq!(a, b);
        }

        // bd-hlrcn — Determinism MR for BtrfsHeader::parse_from_block.
        // BtrfsHeader is parsed at the start of every btrfs btree node
        // (every walk_tree call, every leaf_items / internal_items
        // parse, every checksum verification).
        #[test]
        fn btrfs_proptest_btrfs_header_parse_from_block_determinism(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
        ) {
            let a = BtrfsHeader::parse_from_block(&block);
            let b = BtrfsHeader::parse_from_block(&block);
            prop_assert_eq!(a, b);
        }

        // bd-begr3 — Determinism MR for verify_superblock_checksum.
        // verify_superblock_checksum is invoked on every btrfs mount
        // and reads csum_type at offset 0xC4 to dispatch (currently
        // only CRC32C is supported but the dispatcher branches across
        // 4 types). Sister ext4 verify_*_checksum trio has bd-0g4j6
        // determinism MRs; this closes the btrfs side.
        #[test]
        fn btrfs_proptest_verify_superblock_checksum_determinism(
            region in proptest::collection::vec(any::<u8>(), 0..=BTRFS_SUPER_INFO_SIZE),
        ) {
            let a = verify_superblock_checksum(&region);
            let b = verify_superblock_checksum(&region);
            prop_assert_eq!(a, b);
        }

        // bd-begr3 — Determinism MR for verify_tree_block_checksum.
        // verify_tree_block_checksum is invoked on every btrfs leaf
        // and internal node read. Takes an explicit csum_type argument
        // (cycled over the 4 valid values to exercise the dispatch
        // branches in validate_supported_csum_type).
        #[test]
        fn btrfs_proptest_verify_tree_block_checksum_determinism(
            block in proptest::collection::vec(any::<u8>(), 0..=4096),
            csum_type in prop_oneof![
                Just(ffs_types::BTRFS_CSUM_TYPE_CRC32C),
                Just(ffs_types::BTRFS_CSUM_TYPE_XXHASH64),
                Just(ffs_types::BTRFS_CSUM_TYPE_SHA256),
                Just(ffs_types::BTRFS_CSUM_TYPE_BLAKE2B),
                any::<u16>(),
            ],
        ) {
            let a = verify_tree_block_checksum(&block, csum_type);
            let b = verify_tree_block_checksum(&block, csum_type);
            prop_assert_eq!(a, b);
        }

        // bd-f1k5j — btrfs_key_cmp total-order laws.
        // btrfs_key_cmp is the foundational lex ordering on
        // (objectid, item_type, offset) used by validate_next_key to
        // enforce strict-monotonic key ordering on every parsed btree
        // leaf and internal node. Pin the total-order axioms:

        // Reflexivity: cmp(a, a) == Equal.
        #[test]
        fn btrfs_proptest_key_cmp_reflexive(
            oid in any::<u64>(), ty in any::<u8>(), off in any::<u64>(),
        ) {
            let a = super::BtrfsKey { objectid: oid, item_type: ty, offset: off };
            prop_assert_eq!(super::btrfs_key_cmp(&a, &a), std::cmp::Ordering::Equal);
        }

        // Antisymmetry: cmp(a, b) == cmp(b, a).reverse() for any pair.
        #[test]
        fn btrfs_proptest_key_cmp_antisymmetric(
            a_oid in any::<u64>(), a_ty in any::<u8>(), a_off in any::<u64>(),
            b_oid in any::<u64>(), b_ty in any::<u8>(), b_off in any::<u64>(),
        ) {
            let a = super::BtrfsKey { objectid: a_oid, item_type: a_ty, offset: a_off };
            let b = super::BtrfsKey { objectid: b_oid, item_type: b_ty, offset: b_off };
            prop_assert_eq!(super::btrfs_key_cmp(&a, &b), super::btrfs_key_cmp(&b, &a).reverse());
        }

        // Transitivity: if a < b and b < c then a < c.
        #[test]
        fn btrfs_proptest_key_cmp_transitive(
            a_oid in any::<u64>(), a_ty in any::<u8>(), a_off in any::<u64>(),
            b_oid in any::<u64>(), b_ty in any::<u8>(), b_off in any::<u64>(),
            c_oid in any::<u64>(), c_ty in any::<u8>(), c_off in any::<u64>(),
        ) {
            use std::cmp::Ordering::Less;
            let a = super::BtrfsKey { objectid: a_oid, item_type: a_ty, offset: a_off };
            let b = super::BtrfsKey { objectid: b_oid, item_type: b_ty, offset: b_off };
            let c = super::BtrfsKey { objectid: c_oid, item_type: c_ty, offset: c_off };
            if super::btrfs_key_cmp(&a, &b) == Less && super::btrfs_key_cmp(&b, &c) == Less {
                prop_assert_eq!(super::btrfs_key_cmp(&a, &c), Less);
            }
        }

        // Field-priority hierarchy: objectid dominates item_type, item_type
        // dominates offset. Pins the lexicographic priority order.
        #[test]
        fn btrfs_proptest_key_cmp_objectid_dominates(
            oid_lo in any::<u64>(),
            oid_delta in 1_u64..,
            ty_a in any::<u8>(),
            ty_b in any::<u8>(),
            off_a in any::<u64>(),
            off_b in any::<u64>(),
        ) {
            let oid_hi = oid_lo.wrapping_add(oid_delta);
            // Skip wrap; we need strictly oid_lo < oid_hi.
            prop_assume!(oid_lo < oid_hi);
            let a = super::BtrfsKey { objectid: oid_lo, item_type: ty_a, offset: off_a };
            let b = super::BtrfsKey { objectid: oid_hi, item_type: ty_b, offset: off_b };
            prop_assert_eq!(super::btrfs_key_cmp(&a, &b), std::cmp::Ordering::Less,
                "lower objectid must always sort first regardless of item_type/offset");
        }

        #[test]
        fn btrfs_proptest_key_cmp_item_type_dominates_offset(
            oid in any::<u64>(),
            ty_lo in any::<u8>(),
            ty_delta in 1_u8..,
            off_a in any::<u64>(),
            off_b in any::<u64>(),
        ) {
            let ty_hi = ty_lo.wrapping_add(ty_delta);
            prop_assume!(ty_lo < ty_hi);
            let a = super::BtrfsKey { objectid: oid, item_type: ty_lo, offset: off_a };
            let b = super::BtrfsKey { objectid: oid, item_type: ty_hi, offset: off_b };
            prop_assert_eq!(super::btrfs_key_cmp(&a, &b), std::cmp::Ordering::Less,
                "lower item_type must sort first when objectid is equal, regardless of offset");
        }
    }

    // ── RAID profile identification ────────────────────────────────

    /// bd-6uu7j — Kernel-conformance pin for btrfs chunk/block-group
    /// flag bits from `include/uapi/linux/btrfs_tree.h`.
    #[test]
    fn btrfs_chunk_type_flags_match_kernel_header() {
        let flags = [
            (
                "BTRFS_BLOCK_GROUP_DATA",
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
                0x0001_u64,
            ),
            (
                "BTRFS_BLOCK_GROUP_SYSTEM",
                chunk_type_flags::BTRFS_BLOCK_GROUP_SYSTEM,
                0x0002,
            ),
            (
                "BTRFS_BLOCK_GROUP_METADATA",
                chunk_type_flags::BTRFS_BLOCK_GROUP_METADATA,
                0x0004,
            ),
            (
                "BTRFS_BLOCK_GROUP_RAID0",
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
                0x0008,
            ),
            (
                "BTRFS_BLOCK_GROUP_RAID1",
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1,
                0x0010,
            ),
            (
                "BTRFS_BLOCK_GROUP_DUP",
                chunk_type_flags::BTRFS_BLOCK_GROUP_DUP,
                0x0020,
            ),
            (
                "BTRFS_BLOCK_GROUP_RAID10",
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10,
                0x0040,
            ),
            (
                "BTRFS_BLOCK_GROUP_RAID5",
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5,
                0x0080,
            ),
            (
                "BTRFS_BLOCK_GROUP_RAID6",
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID6,
                0x0100,
            ),
            (
                "BTRFS_BLOCK_GROUP_RAID1C3",
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C3,
                0x0200,
            ),
            (
                "BTRFS_BLOCK_GROUP_RAID1C4",
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C4,
                0x0400,
            ),
        ];

        for &(name, actual, expected) in &flags {
            assert_eq!(actual, expected, "{name} must match the kernel value");
            assert!(
                actual.is_power_of_two(),
                "{name} must be a single power-of-two bit"
            );
        }

        for (idx, &(left_name, left, _)) in flags.iter().enumerate() {
            for &(right_name, right, _) in &flags[idx + 1..] {
                assert_eq!(
                    left & right,
                    0,
                    "{left_name} and {right_name} must not share bits"
                );
            }
        }

        let expected_raid_mask = chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1
            | chunk_type_flags::BTRFS_BLOCK_GROUP_DUP
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID6
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C3
            | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C4;
        assert_eq!(chunk_type_flags::RAID_MASK, expected_raid_mask);
        assert_eq!(chunk_type_flags::RAID_MASK, 0x07F8);
    }

    /// bd-pvbgz — Kernel-conformance pin for the 7 on-disk btrfs
    /// struct sizes from `include/uapi/linux/btrfs_tree.h`.
    ///
    /// Each constant equals `sizeof(struct ...)` under
    /// `__attribute__((packed))`. Drift in any value would silently
    /// mis-stride every leaf/internal-node walk and mis-locate every
    /// chunk descriptor on a btrfs filesystem, with NO panic — just
    /// silent on-disk corruption.
    ///
    /// The test pins both the canonical struct size AND the
    /// field-by-field sum, so a developer who shrinks/grows a const
    /// without updating the field assignments (or vice versa) fails
    /// the test. Pairs with bd-6uu7j (chunk_type flags) and bd-f0q7n
    /// (item keys) — those pin SCALAR macro values; this pins
    /// STRUCT byte-sizes.
    #[test]
    fn btrfs_on_disk_struct_sizes_match_kernel_header() {
        // struct btrfs_disk_key {
        //     __le64 objectid;   // 8
        //     __u8   type;       // 1
        //     __le64 offset;     // 8
        // } = 17 bytes packed.
        assert_eq!(BTRFS_DISK_KEY_SIZE, 17, "btrfs_disk_key sizeof");
        assert_eq!(BTRFS_DISK_KEY_SIZE, 8 + 1 + 8);

        // struct btrfs_header {
        //     u8     csum[32];           // 32
        //     u8     fsid[16];           // 16
        //     __le64 bytenr;             //  8
        //     __le64 flags;              //  8
        //     u8     chunk_tree_uuid[16];// 16
        //     __le64 generation;         //  8
        //     __le64 owner;              //  8
        //     __le32 nritems;            //  4
        //     u8     level;              //  1
        // } = 101 bytes packed.
        assert_eq!(BTRFS_HEADER_SIZE, 101, "btrfs_header sizeof");
        assert_eq!(BTRFS_HEADER_SIZE, 32 + 16 + 8 + 8 + 16 + 8 + 8 + 4 + 1);

        // struct btrfs_item {
        //     struct btrfs_disk_key key; // 17
        //     __le32 offset;             //  4
        //     __le32 size;               //  4
        // } = 25 bytes packed.
        assert_eq!(BTRFS_ITEM_SIZE, 25, "btrfs_item sizeof");
        assert_eq!(BTRFS_ITEM_SIZE, BTRFS_DISK_KEY_SIZE + 4 + 4);

        // struct btrfs_key_ptr {
        //     struct btrfs_disk_key key; // 17
        //     __le64 blockptr;           //  8
        //     __le64 generation;         //  8
        // } = 33 bytes packed.
        assert_eq!(BTRFS_KEY_PTR_SIZE, 33, "btrfs_key_ptr sizeof");
        assert_eq!(BTRFS_KEY_PTR_SIZE, BTRFS_DISK_KEY_SIZE + 8 + 8);

        // struct btrfs_stripe {
        //     __le64 devid;              //  8
        //     __le64 offset;             //  8
        //     u8     dev_uuid[16];       // 16
        // } = 32 bytes packed.
        assert_eq!(BTRFS_STRIPE_SIZE, 32, "btrfs_stripe sizeof");
        assert_eq!(BTRFS_STRIPE_SIZE, 8 + 8 + 16);

        // struct btrfs_chunk fixed prefix (the trailing stripe[1]
        // array is variable-length and not part of the fixed size):
        //     __le64 length;             //  8
        //     __le64 owner;              //  8
        //     __le64 stripe_len;         //  8
        //     __le64 type;               //  8
        //     __le32 io_align;           //  4
        //     __le32 io_width;           //  4
        //     __le32 sector_size;        //  4
        //     __le16 num_stripes;        //  2
        //     __le16 sub_stripes;        //  2
        // = 48 bytes packed (excluding stripe[]).
        assert_eq!(BTRFS_CHUNK_FIXED_SIZE, 48, "btrfs_chunk fixed prefix");
        assert_eq!(BTRFS_CHUNK_FIXED_SIZE, 8 + 8 + 8 + 8 + 4 + 4 + 4 + 2 + 2);

        // struct btrfs_dev_item {
        //     __le64 devid;          //  8
        //     __le64 total_bytes;    //  8
        //     __le64 bytes_used;     //  8
        //     __le32 io_align;       //  4
        //     __le32 io_width;       //  4
        //     __le32 sector_size;    //  4
        //     __le64 type;           //  8
        //     __le64 generation;     //  8
        //     __le64 start_offset;   //  8
        //     __le32 dev_group;      //  4
        //     u8     seek_speed;     //  1
        //     u8     bandwidth;      //  1
        //     u8     uuid[16];       // 16
        //     u8     fsid[16];       // 16
        // } = 98 bytes packed.
        assert_eq!(BTRFS_DEV_ITEM_SIZE, 98, "btrfs_dev_item sizeof");
        assert_eq!(
            BTRFS_DEV_ITEM_SIZE,
            8 + 8 + 8 + 4 + 4 + 4 + 8 + 8 + 8 + 4 + 1 + 1 + 16 + 16
        );
    }

    #[test]
    fn raid_profile_single() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_DATA),
            BtrfsRaidProfile::Single
        );
    }

    #[test]
    fn raid_profile_dup() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_DUP
            ),
            BtrfsRaidProfile::Dup
        );
    }

    #[test]
    fn raid_profile_raid0() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0),
            BtrfsRaidProfile::Raid0
        );
    }

    #[test]
    fn raid_profile_raid1() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1),
            BtrfsRaidProfile::Raid1
        );
    }

    #[test]
    fn raid_profile_raid10() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10),
            BtrfsRaidProfile::Raid10
        );
    }

    #[test]
    fn raid_profile_raid5() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5),
            BtrfsRaidProfile::Raid5
        );
    }

    #[test]
    fn raid_profile_raid6() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_RAID6),
            BtrfsRaidProfile::Raid6
        );
    }

    #[test]
    fn raid_profile_raid1c3() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C3),
            BtrfsRaidProfile::Raid1C3
        );
    }

    #[test]
    fn raid_profile_raid1c4() {
        assert_eq!(
            BtrfsRaidProfile::from_chunk_type(chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C4),
            BtrfsRaidProfile::Raid1C4
        );
    }

    #[test]
    fn raid_profile_data_copies() {
        assert_eq!(BtrfsRaidProfile::Single.data_copies(), 1);
        assert_eq!(BtrfsRaidProfile::Dup.data_copies(), 2);
        assert_eq!(BtrfsRaidProfile::Raid0.data_copies(), 1);
        assert_eq!(BtrfsRaidProfile::Raid1.data_copies(), 2);
        assert_eq!(BtrfsRaidProfile::Raid1C3.data_copies(), 3);
        assert_eq!(BtrfsRaidProfile::Raid1C4.data_copies(), 4);
        assert_eq!(BtrfsRaidProfile::Raid10.data_copies(), 2);
        assert_eq!(BtrfsRaidProfile::Raid5.data_copies(), 1);
        assert_eq!(BtrfsRaidProfile::Raid6.data_copies(), 1);
    }

    #[test]
    fn validate_mirror_stripes_rejects_insufficient_raid1c3_and_raid1c4() {
        let make_chunk = |num: u16| BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 0,
                item_type: 0,
                offset: 0,
            },
            length: 0,
            owner: 0,
            stripe_len: 0,
            chunk_type: 0,
            io_align: 0,
            io_width: 0,
            sector_size: 0,
            num_stripes: num,
            sub_stripes: 0,
            stripes: (0..num)
                .map(|i| BtrfsStripe {
                    devid: u64::from(i),
                    offset: 0,
                    dev_uuid: [0; 16],
                })
                .collect(),
        };

        // RAID1C3 needs >= 3 stripes; 2 is rejected with the profile-specific reason.
        let err = super::validate_mirror_stripes(&make_chunk(2), BtrfsRaidProfile::Raid1C3)
            .expect_err("RAID1C3 with 2 stripes must be rejected");
        assert!(
            matches!(err, ParseError::InvalidField { reason, .. } if reason.contains("at least three stripes")),
            "got {err:?}",
        );

        // RAID1C4 needs >= 4 stripes; 3 is rejected.
        let err = super::validate_mirror_stripes(&make_chunk(3), BtrfsRaidProfile::Raid1C4)
            .expect_err("RAID1C4 with 3 stripes must be rejected");
        assert!(
            matches!(err, ParseError::InvalidField { reason, .. } if reason.contains("at least four stripes")),
            "got {err:?}",
        );

        // The minimum valid stripe counts must pass.
        assert!(super::validate_mirror_stripes(&make_chunk(3), BtrfsRaidProfile::Raid1C3).is_ok());
        assert!(super::validate_mirror_stripes(&make_chunk(4), BtrfsRaidProfile::Raid1C4).is_ok());
    }

    #[test]
    fn validate_superblock_tree_level_rejects_above_max() {
        // Levels 0..=BTRFS_MAX_LEVEL (7) are accepted; 8+ are rejected with the
        // field name preserved. Distinct from the tree-node header level check.
        assert!(super::validate_superblock_tree_level("root_level", 0).is_ok());
        assert!(
            super::validate_superblock_tree_level("root_level", super::BTRFS_MAX_LEVEL).is_ok()
        );

        let err =
            super::validate_superblock_tree_level("chunk_root_level", super::BTRFS_MAX_LEVEL + 1)
                .expect_err("level above max must be rejected");
        assert!(
            matches!(err, ParseError::InvalidField { field, reason }
                if field == "chunk_root_level" && reason.contains("exceeds btrfs max tree level")),
            "got {err:?}",
        );

        assert!(super::validate_superblock_tree_level("log_root_level", u8::MAX).is_err());
    }

    #[test]
    fn raid_profile_redundancy() {
        assert!(!BtrfsRaidProfile::Single.is_redundant());
        assert!(!BtrfsRaidProfile::Raid0.is_redundant());
        assert!(BtrfsRaidProfile::Dup.is_redundant());
        assert!(BtrfsRaidProfile::Raid1.is_redundant());
        assert!(BtrfsRaidProfile::Raid5.is_redundant());
        assert!(BtrfsRaidProfile::Raid6.is_redundant());
        assert!(BtrfsRaidProfile::Raid10.is_redundant());
    }

    // ── Stripe resolution ──────────────────────────────────────────

    fn make_chunk(
        offset: u64,
        length: u64,
        stripe_len: u64,
        chunk_type: u64,
        stripes: Vec<BtrfsStripe>,
        sub_stripes: u16,
    ) -> BtrfsChunkEntry {
        let num_stripes = u16::try_from(stripes.len()).expect("test stripes length fits in u16");
        BtrfsChunkEntry {
            key: BtrfsKey {
                objectid: 0x100,
                item_type: 228,
                offset,
            },
            length,
            owner: 2,
            stripe_len,
            chunk_type,
            io_align: 4096,
            io_width: 4096,
            sector_size: 4096,
            num_stripes,
            sub_stripes,
            stripes,
        }
    }

    fn stripe(devid: u64, offset: u64) -> BtrfsStripe {
        BtrfsStripe {
            devid,
            offset,
            dev_uuid: [0; 16],
        }
    }

    #[test]
    fn stripe_resolve_single() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
            vec![stripe(1, 0x10_0000)],
            0,
        )];
        let result = map_logical_to_stripes(&chunks, 4096).unwrap().unwrap();
        assert_eq!(result.profile, BtrfsRaidProfile::Single);
        assert_eq!(result.stripes.len(), 1);
        assert_eq!(result.stripes[0].devid, 1);
        assert_eq!(result.stripes[0].physical, 0x10_0000 + 4096);
    }

    #[test]
    fn stripe_resolve_raid1_returns_both_mirrors() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        )];
        let result = map_logical_to_stripes(&chunks, 4096).unwrap().unwrap();
        assert_eq!(result.profile, BtrfsRaidProfile::Raid1);
        assert_eq!(result.stripes.len(), 2);
        assert_eq!(result.stripes[0].devid, 1);
        assert_eq!(result.stripes[1].devid, 2);
        assert_eq!(result.stripes[0].physical, 0x10_0000 + 4096);
        assert_eq!(result.stripes[1].physical, 0x20_0000 + 4096);
    }

    #[test]
    fn stripe_resolve_raid1_spills_without_reordering_extra_mirrors() {
        let source_stripes: Vec<_> = (1_u64..=6)
            .map(|devid| stripe(devid, devid * 0x10_0000))
            .collect();
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65_536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1,
            source_stripes,
            0,
        )];

        let result = map_logical_to_stripes(&chunks, 4096).unwrap().unwrap();
        assert!(result.stripes.spilled());
        assert_eq!(result.stripes.len(), 6);
        for (index, mapping) in result.stripes.iter().enumerate() {
            let devid = u64::try_from(index).unwrap() + 1;
            assert_eq!(mapping.devid, devid);
            assert_eq!(mapping.physical, devid * 0x10_0000 + 4096);
        }
    }

    #[test]
    fn stripe_resolve_raid1c3_returns_all_mirrors() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C3,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
            ],
            0,
        )];
        let result = map_logical_to_stripes(&chunks, 4096).unwrap().unwrap();
        assert_eq!(result.profile, BtrfsRaidProfile::Raid1C3);
        assert_eq!(result.stripes.len(), 3);
        assert_eq!(result.stripes[0].devid, 1);
        assert_eq!(result.stripes[1].devid, 2);
        assert_eq!(result.stripes[2].devid, 3);
        assert_eq!(result.stripes[0].physical, 0x10_0000 + 4096);
        assert_eq!(result.stripes[1].physical, 0x20_0000 + 4096);
        assert_eq!(result.stripes[2].physical, 0x30_0000 + 4096);
    }

    #[test]
    fn stripe_resolve_raid1c4_returns_all_mirrors() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1C4,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
                stripe(4, 0x40_0000),
            ],
            0,
        )];
        let result = map_logical_to_stripes(&chunks, 8192).unwrap().unwrap();
        assert_eq!(result.profile, BtrfsRaidProfile::Raid1C4);
        assert_eq!(result.stripes.len(), 4);
        assert_eq!(result.stripes[0].devid, 1);
        assert_eq!(result.stripes[1].devid, 2);
        assert_eq!(result.stripes[2].devid, 3);
        assert_eq!(result.stripes[3].devid, 4);
        assert_eq!(result.stripes[0].physical, 0x10_0000 + 8192);
        assert_eq!(result.stripes[1].physical, 0x20_0000 + 8192);
        assert_eq!(result.stripes[2].physical, 0x30_0000 + 8192);
        assert_eq!(result.stripes[3].physical, 0x40_0000 + 8192);
    }

    #[test]
    fn stripe_resolve_dup_returns_copies_on_same_device() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_DUP,
            vec![stripe(1, 0x10_0000), stripe(1, 0x20_0000)],
            0,
        )];
        let result = map_logical_to_stripes(&chunks, 4096).unwrap().unwrap();
        assert_eq!(result.profile, BtrfsRaidProfile::Dup);
        assert_eq!(result.stripes.len(), 2);
        assert_eq!(result.stripes[0].devid, 1);
        assert_eq!(result.stripes[1].devid, 1);
    }

    #[test]
    fn stripe_resolve_dup_rejects_mixed_devices() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_DUP,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        )];
        let err = map_logical_to_stripes(&chunks, 4096).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "stripe_devid",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid0_selects_correct_stripe() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        )];
        // offset 0 -> stripe 0 (dev 1)
        let r0 = map_logical_to_stripes(&chunks, 0).unwrap().unwrap();
        assert_eq!(r0.stripes.len(), 1);
        assert_eq!(r0.stripes[0].devid, 1);

        // offset 65536 -> stripe 1 (dev 2)
        let r1 = map_logical_to_stripes(&chunks, 65536).unwrap().unwrap();
        assert_eq!(r1.stripes.len(), 1);
        assert_eq!(r1.stripes[0].devid, 2);
    }

    #[test]
    fn stripe_resolve_single_rejects_multiple_stripes() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
            vec![stripe(1, 0x10_0000), stripe(1, 0x20_0000)],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 4096).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid1_rejects_too_few_stripes() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID1,
            vec![stripe(1, 0x10_0000)],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 4096).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid0_rejects_zero_stripes() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
            vec![],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid0_rejects_mismatched_stripe_count() {
        let mut chunk = make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        );
        chunk.num_stripes = 3;

        let err = map_logical_to_stripes(&[chunk], 0).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid0_rejects_zero_stripe_len() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            0,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_len",
                reason: "chunk has zero stripe length",
            }
        );
    }

    #[test]
    fn stripe_resolve_raid0_rejects_stripe_len_product_overflow() {
        let chunks = vec![make_chunk(
            0,
            u64::MAX,
            u64::MAX,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_len",
                reason: "RAID0 stripe_len * num_stripes overflow",
            }
        );
    }

    #[test]
    fn stripe_resolve_raid0_rejects_physical_address_overflow() {
        let chunks = vec![make_chunk(
            0,
            16,
            1,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID0,
            vec![stripe(1, u64::MAX - 1), stripe(2, 0)],
            0,
        )];

        let boundary = map_logical_to_stripes(&chunks, 2)
            .expect("boundary stripe mapping should be valid")
            .expect("chunk should cover boundary logical address");
        assert_eq!(boundary.stripes.len(), 1);
        assert_eq!(boundary.stripes[0].devid, 1);
        assert_eq!(boundary.stripes[0].physical, u64::MAX);

        let err = map_logical_to_stripes(&chunks, 4).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_offset",
                reason: "physical address overflow",
            }
        );
    }

    #[test]
    fn stripe_resolve_raid10_rejects_zero_sub_stripes() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "sub_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid10_rejects_non_divisible_stripes() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
            ],
            2,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid10_returns_selected_mirror_pair() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
                stripe(4, 0x40_0000),
            ],
            2,
        )];

        let mapping = map_logical_to_stripes(&chunks, 65_536)
            .expect("RAID10 mirror pair should map")
            .expect("chunk should cover logical address");
        assert_eq!(mapping.profile, BtrfsRaidProfile::Raid10);
        assert_eq!(mapping.stripes.len(), 2);
        assert_eq!(mapping.stripes[0].devid, 3);
        assert_eq!(mapping.stripes[0].physical, 0x30_0000);
        assert_eq!(mapping.stripes[1].devid, 4);
        assert_eq!(mapping.stripes[1].physical, 0x40_0000);
    }

    #[test]
    fn stripe_resolve_raid10_rejects_stripe_len_product_overflow() {
        let chunks = vec![make_chunk(
            0,
            u64::MAX,
            u64::MAX,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            1,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_len",
                reason: "RAID10 stripe_len * data_stripes overflow",
            }
        );
    }

    #[test]
    fn stripe_resolve_raid10_overflow_reports_error() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            4096,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID10,
            vec![stripe(1, u64::MAX - 1), stripe(2, 0x20_0000)],
            1,
        )];

        let err = map_logical_to_stripes(&chunks, 10).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "stripe_offset",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid5_rejects_too_few_stripes() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5,
            vec![stripe(1, 0x10_0000), stripe(2, 0x20_0000)],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid6_rejects_too_few_stripes() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID6,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
            ],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert!(matches!(
            err,
            ParseError::InvalidField {
                field: "num_stripes",
                ..
            }
        ));
    }

    #[test]
    fn stripe_resolve_raid5_rejects_stripe_len_product_overflow() {
        let chunks = vec![make_chunk(
            0,
            u64::MAX,
            u64::MAX,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
            ],
            0,
        )];

        let err = map_logical_to_stripes(&chunks, 0).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_len",
                reason: "RAID5/6 stripe_len * data_stripes overflow",
            }
        );
    }

    #[test]
    fn stripe_resolve_raid5_rejects_physical_address_overflow() {
        let chunks = vec![make_chunk(
            0,
            16,
            1,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5,
            vec![
                stripe(1, u64::MAX - 2),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
            ],
            0,
        )];

        // Device 1 holds the second data slot in row 2, then the first in row 3.
        let boundary = map_logical_to_stripes(&chunks, 5)
            .expect("boundary stripe mapping should be valid")
            .expect("chunk should cover boundary logical address");
        assert_eq!(boundary.stripes.len(), 1);
        assert_eq!(boundary.stripes[0].devid, 1);
        assert_eq!(boundary.stripes[0].physical, u64::MAX);

        let err = map_logical_to_stripes(&chunks, 6).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "stripe_offset",
                reason: "physical address overflow",
            }
        );
    }

    #[test]
    fn stripe_resolve_raid5_rotates_data_order() {
        let chunks = vec![make_chunk(
            0,
            65536 * 2 * 4,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
            ],
            0,
        )];

        // Row 1: data uses devices 2 then 3; parity is on device 1.
        let data0 = map_logical_to_stripes(&chunks, 131_072)
            .expect("RAID5 row 1 data stripe 0 should map")
            .expect("chunk should cover logical address");
        assert_eq!(data0.profile, BtrfsRaidProfile::Raid5);
        assert_eq!(data0.stripes.len(), 1);
        assert_eq!(data0.stripes[0].devid, 2);
        assert_eq!(data0.stripes[0].physical, 0x20_0000 + 65_536);

        let data1 = map_logical_to_stripes(&chunks, 196_608)
            .expect("RAID5 row 1 data stripe 1 should map")
            .expect("chunk should cover logical address");
        assert_eq!(data1.stripes.len(), 1);
        assert_eq!(data1.stripes[0].devid, 3);
        assert_eq!(data1.stripes[0].physical, 0x30_0000 + 65_536);
    }

    #[test]
    fn stripe_resolve_raid6_parity_wraparound() {
        // 4 devices, RAID6 (2 parity), stripe_len=65536
        // The ordered data slots wrap from the last device to the first.
        let chunks = vec![make_chunk(
            0,
            // Large enough to cover multiple stripe rows
            65536 * 2 * 8, // data_stripes=2, 8 rows
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | chunk_type_flags::BTRFS_BLOCK_GROUP_RAID6,
            vec![
                stripe(1, 0x10_0000),
                stripe(2, 0x20_0000),
                stripe(3, 0x30_0000),
                stripe(4, 0x40_0000),
            ],
            0,
        )];

        // Row 3: data is on devices 4 then 1; parity is on devices 2 and 3.
        // offset for row 3, data stripe 0 = 3 * 65536 * 2 + 0 = 393216
        let r = map_logical_to_stripes(&chunks, 393_216).unwrap().unwrap();
        assert_eq!(r.profile, BtrfsRaidProfile::Raid6);
        assert_eq!(r.stripes.len(), 1);
        // Must not select a parity device.
        assert_ne!(r.stripes[0].devid, 2, "stripe_nr=3: device 2 holds parity");
        assert_eq!(
            r.stripes[0].devid, 4,
            "stripe_nr=3, data_idx=0: should map to device 4"
        );

        // Row 3, data stripe 1 = 393216 + 65536 = 458752
        let r2 = map_logical_to_stripes(&chunks, 458_752).unwrap().unwrap();
        assert_eq!(
            r2.stripes[0].devid, 1,
            "stripe_nr=3, data_idx=1: should map to device 1"
        );
    }

    #[test]
    fn stripe_resolve_raid56_complete_rotation_cycles() {
        // Fixed ordered-device vectors from the Linux RAID56 layout contract.
        // Include three data slots so this cannot pass by swapping a pair.
        let cases: &[(u64, &[&[u64]])] = &[
            (
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5,
                &[&[1, 2], &[2, 3], &[3, 1]],
            ),
            (
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID6,
                &[&[1, 2], &[2, 3], &[3, 4], &[4, 1]],
            ),
            (
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID5,
                &[&[1, 2, 3], &[2, 3, 4], &[3, 4, 1], &[4, 1, 2]],
            ),
            (
                chunk_type_flags::BTRFS_BLOCK_GROUP_RAID6,
                &[&[1, 2, 3], &[2, 3, 4], &[3, 4, 5], &[4, 5, 1], &[5, 1, 2]],
            ),
        ];
        for &(profile, rows) in cases {
            let device_count = u64::try_from(rows.len()).unwrap();
            let data_count = u64::try_from(rows[0].len()).unwrap();
            let chunks = [make_chunk(
                4096,
                64 * data_count * device_count * 2,
                64,
                chunk_type_flags::BTRFS_BLOCK_GROUP_DATA | profile,
                (1..=device_count)
                    .map(|id| stripe(id, id * 65536))
                    .collect(),
                0,
            )];
            for (row, devices) in rows.iter().cycle().take(rows.len() * 2).enumerate() {
                let row = u64::try_from(row).unwrap();
                for (slot, &device) in devices.iter().enumerate() {
                    let slot = u64::try_from(slot).unwrap();
                    for within in [0, 1, 63] {
                        let logical = 4096 + (row * data_count + slot) * 64 + within;
                        let mapped = map_logical_to_stripes(&chunks, logical).unwrap().unwrap();
                        assert_eq!(mapped.stripes.len(), 1);
                        assert_eq!(mapped.stripes[0].devid, device, "row={row} slot={slot}");
                        assert_eq!(
                            mapped.stripes[0].physical,
                            device * 65536 + row * 64 + within
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn stripe_resolve_no_match_returns_none() {
        let chunks = vec![make_chunk(
            0,
            1_048_576,
            65536,
            chunk_type_flags::BTRFS_BLOCK_GROUP_DATA,
            vec![stripe(1, 0)],
            0,
        )];
        let result = map_logical_to_stripes(&chunks, 2_000_000).unwrap();
        assert!(result.is_none());
    }

    // ── DEV_ITEM parsing ───────────────────────────────────────────

    #[test]
    fn parse_dev_item_valid() {
        let mut data = vec![0u8; 98];
        // devid = 1
        data[0..8].copy_from_slice(&1_u64.to_le_bytes());
        // total_bytes = 1GB
        data[8..16].copy_from_slice(&(1024 * 1024 * 1024_u64).to_le_bytes());
        // bytes_used = 500MB
        data[16..24].copy_from_slice(&(500 * 1024 * 1024_u64).to_le_bytes());
        // sector_size = 4096
        data[32..36].copy_from_slice(&4096_u32.to_le_bytes());

        let item = parse_dev_item(&data).unwrap();
        assert_eq!(item.devid, 1);
        assert_eq!(item.total_bytes, 1024 * 1024 * 1024);
        assert_eq!(item.bytes_used, 500 * 1024 * 1024);
        assert_eq!(item.sector_size, 4096);
    }

    /// bd-na4cc — Kernel-conformance pin for parse_dev_item field
    /// offsets per fs/btrfs/btrfs_tree.h struct btrfs_dev_item.
    ///
    ///   devid        u64 @0..8
    ///   total_bytes  u64 @8..16
    ///   bytes_used   u64 @16..24
    ///   io_align     u32 @24..28
    ///   io_width     u32 @28..32
    ///   sector_size  u32 @32..36
    ///   dev_type     u64 @36..44
    ///   generation   u64 @44..52
    ///   start_offset u64 @52..60
    ///   dev_group    u32 @60..64
    ///   seek_speed   u8  @64
    ///   bandwidth    u8  @65
    ///   uuid         [u8;16] @66..82
    ///   fsid         [u8;16] @82..98
    /// (98 bytes total = BTRFS_DEV_ITEM_SIZE)
    ///
    /// Existing parse_dev_item_valid only verifies devid /
    /// total_bytes / bytes_used / sector_size — the other 9 fields
    /// (io_align, io_width, dev_type, generation, start_offset,
    /// dev_group, seek_speed, bandwidth, uuid, fsid) are not
    /// pinned at their offsets. A regression that drifted any of
    /// those would silently corrupt every DEV_ITEM read on btrfs
    /// mount.
    ///
    /// Stamp each addressable field with a distinct non-zero
    /// magic so any single-field offset drift produces a cross-
    /// field collision.
    #[test]
    fn parse_dev_item_kernel_offsets_match_btrfs_tree_h() {
        let mut data = vec![0_u8; 98];

        let devid = 0x1111_1111_1111_1111_u64;
        let total_bytes = 0x2222_2222_2222_2222_u64;
        let bytes_used = 0x1111_1111_1111_1110_u64; // < total_bytes
        let io_align: u32 = 0x4444_4444;
        let io_width: u32 = 0x5555_5555;
        let sector_size: u32 = 0x6666_6666;
        let dev_type = 0x7777_7777_7777_7777_u64;
        let generation = 0x8888_8888_8888_8888_u64;
        let start_offset = 0x9999_9999_9999_9999_u64;
        let dev_group: u32 = 0xAAAA_AAAA;
        let seek_speed: u8 = 0xBB;
        let bandwidth: u8 = 0xCC;
        let uuid: [u8; 16] = [0xDD; 16];
        let fsid: [u8; 16] = [0xEE; 16];

        data[0..8].copy_from_slice(&devid.to_le_bytes());
        data[8..16].copy_from_slice(&total_bytes.to_le_bytes());
        data[16..24].copy_from_slice(&bytes_used.to_le_bytes());
        data[24..28].copy_from_slice(&io_align.to_le_bytes());
        data[28..32].copy_from_slice(&io_width.to_le_bytes());
        data[32..36].copy_from_slice(&sector_size.to_le_bytes());
        data[36..44].copy_from_slice(&dev_type.to_le_bytes());
        data[44..52].copy_from_slice(&generation.to_le_bytes());
        data[52..60].copy_from_slice(&start_offset.to_le_bytes());
        data[60..64].copy_from_slice(&dev_group.to_le_bytes());
        data[64] = seek_speed;
        data[65] = bandwidth;
        data[66..82].copy_from_slice(&uuid);
        data[82..98].copy_from_slice(&fsid);

        let parsed = parse_dev_item(&data).expect("kernel-stamped dev_item must parse");

        assert_eq!(parsed.devid, devid, "devid @0..8");
        assert_eq!(parsed.total_bytes, total_bytes, "total_bytes @8..16");
        assert_eq!(parsed.bytes_used, bytes_used, "bytes_used @16..24");
        assert_eq!(parsed.io_align, io_align, "io_align @24..28");
        assert_eq!(parsed.io_width, io_width, "io_width @28..32");
        assert_eq!(parsed.sector_size, sector_size, "sector_size @32..36");
        assert_eq!(parsed.dev_type, dev_type, "dev_type @36..44");
        assert_eq!(parsed.generation, generation, "generation @44..52");
        assert_eq!(parsed.start_offset, start_offset, "start_offset @52..60");
        assert_eq!(parsed.dev_group, dev_group, "dev_group @60..64");
        assert_eq!(parsed.seek_speed, seek_speed, "seek_speed @64");
        assert_eq!(parsed.bandwidth, bandwidth, "bandwidth @65");
        assert_eq!(parsed.uuid, uuid, "uuid @66..82");
        assert_eq!(parsed.fsid, fsid, "fsid @82..98");
    }

    #[test]
    fn parse_dev_item_rejects_bytes_used_above_total() {
        let mut data = vec![0u8; 98];
        data[0..8].copy_from_slice(&1_u64.to_le_bytes());
        data[8..16].copy_from_slice(&4096_u64.to_le_bytes());
        data[16..24].copy_from_slice(&8192_u64.to_le_bytes());

        let err = parse_dev_item(&data).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "bytes_used",
                reason: "exceeds total_bytes",
            }
        );
    }

    #[test]
    fn parse_dev_item_rejects_zero_devid() {
        let mut data = vec![0u8; 98];
        data[8..16].copy_from_slice(&4096_u64.to_le_bytes());
        data[16..24].copy_from_slice(&2048_u64.to_le_bytes());

        let err = parse_dev_item(&data).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "devid",
                reason: "must be non-zero",
            }
        );
    }

    #[test]
    fn parse_dev_item_rejects_zero_total_bytes() {
        let mut data = vec![0u8; 98];
        data[0..8].copy_from_slice(&1_u64.to_le_bytes());
        let err = parse_dev_item(&data).unwrap_err();
        assert_eq!(
            err,
            ParseError::InvalidField {
                field: "total_bytes",
                reason: "must be non-zero",
            }
        );
    }

    #[test]
    fn parse_dev_item_too_short() {
        let data = vec![0u8; 50];
        let err = parse_dev_item(&data).unwrap_err();
        assert!(matches!(err, ParseError::InsufficientData { .. }));
    }

    #[test]
    fn btrfs_superblock_to_bytes_and_patch_commit_preserve_xxhash64_checksum() {
        let mut sb =
            BtrfsSuperblock::parse_superblock_region(&representative_sys_chunk_superblock())
                .unwrap();
        sb.csum_type = 1; // XXHASH64
        let mut bytes = sb.to_bytes().expect("serialize xxhash64 superblock");
        verify_superblock_checksum(&bytes).expect("to_bytes xxhash64 checksum must verify");
        let parsed = BtrfsSuperblock::parse_superblock_region(&bytes).expect("parse xxhash64 sb");
        assert_eq!(parsed.csum_type, 1);

        BtrfsSuperblock::patch_commit(&mut bytes, sb.root + 16_384, 1, sb.generation + 1);
        verify_superblock_checksum(&bytes).expect("patch_commit xxhash64 checksum must verify");
        let patched = BtrfsSuperblock::parse_superblock_region(&bytes).expect("parse patched sb");
        assert_eq!(patched.generation, sb.generation + 1);
        assert_eq!(patched.root, sb.root + 16_384);
        assert_eq!(patched.csum_type, 1);
    }
}
