//! Native ZFS label, uberblock and block decoding (OpenZFS 2.3 layout).
//!
//! Pure, bounded parsing. A checked uberblock is a candidate, NOT an imported
//! pool: topology, configuration, features and the complete MOS still matter.
//! Sources: OpenZFS spa.h, vdev_impl.h, uberblock_impl.h, zio_checksum.c.

pub mod crypto;
pub mod draid;
pub mod features;
pub mod gang;
pub mod indirect;
pub mod nvlist;
pub mod raidz;
pub mod scan;
pub mod send_stream;

use ffs_types::ParseError;
use flate2::{Decompress, FlushDecompress, Status};
use sha2::{Digest, Sha256, Sha512_256};
#[cfg(feature = "zstd")]
use zstd::zstd_safe::{self, DCtx, DParameter};

pub const LABEL_BYTES: u64 = 256 * 1024;
pub const LABEL_CONFIG_OFFSET: u64 = 16 * 1024;
pub const LABEL_CONFIG_BYTES: usize = 112 * 1024;
pub const UBERBLOCK_RING_OFFSET: u64 = 128 * 1024;
pub const UBERBLOCK_RING_BYTES: usize = 128 * 1024;
pub const DATA_OFFSET: u64 = 4 * 1024 * 1024;
/// Explicit read-profile bound; not the maximum size of the native format.
pub const MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;
/// Embedded DATA uses every pointer word except properties and logical birth.
pub const EMBEDDED_PAYLOAD_BYTES: usize = 14 * 8;
const ECK_MAGIC: u64 = 0x0210_da7a_b10c_7a11;
const UBER_MAGIC: u64 = 0x00ba_b10c;
pub const MMP_MAGIC: u64 = 0x0000_0000_a11c_ea11;

fn invalid(reason: &'static str) -> ParseError {
    ParseError::InvalidField {
        field: "zfs",
        reason,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub fn u64(self, bytes: &[u8], offset: usize) -> Result<u64, ParseError> {
        let end = offset
            .checked_add(8)
            .ok_or_else(|| invalid("word offset overflow"))?;
        let raw: [u8; 8] = bytes
            .get(offset..end)
            .ok_or_else(|| invalid("truncated 64-bit word"))?
            .try_into()
            .map_err(|_| invalid("truncated 64-bit word"))?;
        Ok(match self {
            Self::Little => u64::from_le_bytes(raw),
            Self::Big => u64::from_be_bytes(raw),
        })
    }
    #[must_use]
    pub const fn encode(self, word: u64) -> [u8; 8] {
        match self {
            Self::Little => word.to_le_bytes(),
            Self::Big => word.to_be_bytes(),
        }
    }
}

/// Label positions use the selected leaf's length, never the enclosing image's.
pub fn label_offsets(leaf_bytes: u64) -> Result<[u64; 4], ParseError> {
    let aligned = leaf_bytes / LABEL_BYTES * LABEL_BYTES;
    if aligned < DATA_OFFSET + 2 * LABEL_BYTES {
        return Err(invalid("leaf is too short for labels and boot area"));
    }
    Ok([
        0,
        LABEL_BYTES,
        aligned - 2 * LABEL_BYTES,
        aligned - LABEL_BYTES,
    ])
}

pub fn uberblock_bytes(ashift: u8) -> Result<usize, ParseError> {
    if !(9..=16).contains(&ashift) {
        return Err(invalid("unsupported leaf ashift"));
    }
    Ok(1_usize << ashift.clamp(10, 13))
}

/// Native SHA256 represents the digest as four big-endian numeric words even
/// when the structure containing those words is stored little-endian.
fn sha_words(bytes: &[u8]) -> [u64; 4] {
    let digest = Sha256::digest(bytes);
    std::array::from_fn(|index| {
        let at = index * 8;
        u64::from_be_bytes(std::array::from_fn(|i| digest[at + i]))
    })
}

/// OpenZFS SHA512/256 stores standard digest bytes directly in native words.
/// Each word follows the producing block's payload order, not its container.
fn sha512_words(bytes: &[u8], order: Endian) -> [u64; 4] {
    let digest = Sha512_256::digest(bytes);
    std::array::from_fn(|index| {
        let raw = std::array::from_fn(|i| digest[index * 8 + i]);
        match order {
            Endian::Little => u64::from_le_bytes(raw),
            Endian::Big => u64::from_be_bytes(raw),
        }
    })
}

pub fn checksum(bytes: &[u8], algorithm: u8, order: Endian) -> Result<[u64; 4], ParseError> {
    if bytes.len() > MAX_BLOCK_BYTES {
        return Err(invalid("checksum input exceeds block budget"));
    }
    match algorithm {
        8 => Ok(sha_words(bytes)),
        11 => Ok(sha512_words(bytes, order)),
        7 => {
            if !bytes.len().is_multiple_of(4) {
                return Err(invalid("unaligned Fletcher4 input"));
            }
            let mut sum = [0_u64; 4];
            for word in bytes.as_chunks::<4>().0 {
                let raw = [word[0], word[1], word[2], word[3]];
                let value = match order {
                    Endian::Little => u32::from_le_bytes(raw),
                    Endian::Big => u32::from_be_bytes(raw),
                };
                sum[0] = sum[0].wrapping_add(u64::from(value));
                for i in 1..4 {
                    sum[i] = sum[i].wrapping_add(sum[i - 1]);
                }
            }
            Ok(sum)
        }
        6 => {
            if !bytes.len().is_multiple_of(16) {
                return Err(invalid("unaligned Fletcher2 input"));
            }
            let mut sum = [0_u64; 4];
            for words in bytes.as_chunks::<16>().0 {
                sum[0] = sum[0].wrapping_add(order.u64(words, 0)?);
                sum[1] = sum[1].wrapping_add(order.u64(words, 8)?);
                sum[2] = sum[2].wrapping_add(sum[0]);
                sum[3] = sum[3].wrapping_add(sum[1]);
            }
            Ok(sum)
        }
        _ => Err(invalid("checksum is disabled, inherited or unsupported")),
    }
}

/// Verify an offset-salted label/uberblock checksum without modifying input.
/// `offset` is relative to the selected vdev, not the host file/partition base.
pub fn verify_label_checksum(bytes: &[u8], offset: u64) -> Result<Endian, ParseError> {
    if bytes.len() < 40 || bytes.len() > LABEL_CONFIG_BYTES {
        return Err(invalid("invalid embedded-checksum span"));
    }
    let tail = bytes.len() - 40;
    let order = if Endian::Little.u64(bytes, tail)? == ECK_MAGIC {
        Endian::Little
    } else if Endian::Big.u64(bytes, tail)? == ECK_MAGIC {
        Endian::Big
    } else {
        return Err(invalid("missing embedded checksum magic"));
    };
    let mut expected = [0; 4];
    for (i, value) in expected.iter_mut().enumerate() {
        *value = order.u64(bytes, tail + 8 + i * 8)?;
    }
    let mut hash = Sha256::new();
    hash.update(&bytes[..tail + 8]);
    hash.update(order.encode(offset));
    hash.update([0_u8; 24]);
    let digest = hash.finalize();
    let actual: [u64; 4] = std::array::from_fn(|index| {
        u64::from_be_bytes(std::array::from_fn(|i| digest[index * 8 + i]))
    });
    if expected != actual {
        return Err(invalid("label checksum or offset verifier mismatch"));
    }
    Ok(order)
}

/// Stamp an offset-salted SHA-256 embedded checksum (`zio_eck_t`) onto the
/// trailing 40 bytes of a vdev label configuration or uberblock slot.
/// `offset` is relative to the selected vdev, not the host file/partition base.
pub fn stamp_label_checksum(
    bytes: &mut [u8],
    offset: u64,
    order: Endian,
) -> Result<(), ParseError> {
    if bytes.len() < 40 || bytes.len() > LABEL_CONFIG_BYTES {
        return Err(invalid("invalid embedded-checksum span"));
    }
    let tail = bytes.len() - 40;
    bytes[tail..tail + 8].copy_from_slice(&order.encode(ECK_MAGIC));
    let mut hash = Sha256::new();
    hash.update(&bytes[..tail + 8]);
    hash.update(order.encode(offset));
    hash.update([0_u8; 24]);
    let digest = hash.finalize();
    for index in 0..4 {
        let word = u64::from_be_bytes(std::array::from_fn(|i| digest[index * 8 + i]));
        let at = tail + 8 + index * 8;
        bytes[at..at + 8].copy_from_slice(&order.encode(word));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dva {
    pub vdev: u32,
    pub offset: u64,
    pub allocated_bytes: u64,
    pub gang: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPointer {
    words: [u64; 16],
}

impl BlockPointer {
    pub fn parse(raw: &[u8], order: Endian) -> Result<Self, ParseError> {
        if raw.len() != 128 {
            return Err(invalid("block pointer must contain exactly 128 bytes"));
        }
        let mut words = [0; 16];
        for (i, word) in words.iter_mut().enumerate() {
            *word = order.u64(raw, i * 8)?;
        }
        let result = Self { words };
        if result.logical_bytes() > MAX_BLOCK_BYTES {
            return Err(invalid("logical block exceeds read budget"));
        }
        Ok(result)
    }
    #[must_use]
    pub fn logical_bytes(&self) -> usize {
        if self.embedded() {
            ((self.words[6] & 0x01ff_ffff) + 1) as usize
        } else {
            (((self.words[6] & 0xffff) + 1) * 512) as usize
        }
    }
    /// Bytes to read from a DVA. Embedded payloads occupy no physical block.
    #[must_use]
    pub fn physical_bytes(&self) -> usize {
        if self.embedded() {
            0 // BP_GET_PSIZE: embedded data has no separately allocated block.
        } else {
            ((((self.words[6] >> 16) & 0xffff) + 1) * 512) as usize
        }
    }
    #[must_use]
    pub const fn embedded(&self) -> bool {
        self.words[6] & (1 << 39) != 0
    }
    #[must_use]
    pub const fn protected(&self) -> bool {
        self.words[6] & (1 << 61) != 0
    }
    /// Raw 64-bit word (`0..16`) of this block pointer in native logical value form.
    #[must_use]
    pub const fn raw_word(&self, index: usize) -> u64 {
        self.words[index]
    }
    /// True when this pointer addresses an encrypted level-0 block (`BP_IS_PROTECTED`
    /// with `level == 0` and an encrypted `dmu_object_type_t`), where `DVA2` stores
    /// `(salt, IV1)` and the upper 32 bits of `words[11]` store `IV2`.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.protected() && self.level() == 0 && crypto::dmu_ot_is_encrypted(self.object_type())
    }
    /// True when this pointer is protected (`BP_IS_PROTECTED`) and authenticated via
    /// MAC/HMAC rather than encrypted (`level > 0`, `DMU_OT_OBJSET`, or non-encrypted L0).
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.protected() && !self.is_encrypted()
    }
    /// Legacy ZFS deduplication bit (`BP_IS_DEDUP`, bit 62 of `blk_prop`).
    #[must_use]
    pub const fn dedup(&self) -> bool {
        self.words[6] & (1 << 62) != 0
    }
    #[must_use]
    pub fn hole(&self) -> bool {
        !self.embedded() && self.words[..6].iter().all(|word| *word == 0)
    }
    #[must_use]
    pub const fn compression(&self) -> u8 {
        ((self.words[6] >> 32) & 0x7f) as u8
    }
    #[must_use]
    pub const fn checksum_type(&self) -> u8 {
        if self.embedded() {
            2 // ZIO_CHECKSUM_OFF: integrity is supplied by the containing block.
        } else {
            ((self.words[6] >> 40) & 0xff) as u8
        }
    }
    #[must_use]
    pub const fn object_type(&self) -> u8 {
        ((self.words[6] >> 48) & 0xff) as u8
    }
    #[must_use]
    pub const fn level(&self) -> u8 {
        ((self.words[6] >> 56) & 0x1f) as u8
    }
    #[must_use]
    pub const fn birth(&self) -> u64 {
        self.words[10]
    }
    #[must_use]
    pub const fn fill(&self) -> u64 {
        if self.is_encrypted() {
            self.words[11] & 0xffff_ffff
        } else {
            self.words[11]
        }
    }
    #[must_use]
    pub const fn checksum_words(&self) -> [u64; 4] {
        [
            self.words[12],
            self.words[13],
            self.words[14],
            self.words[15],
        ]
    }
    #[must_use]
    pub const fn hole_pointer() -> Self {
        Self { words: [0; 16] }
    }
    pub fn born_hole(
        logical_bytes: usize,
        object_type: u8,
        level: u8,
        birth: u64,
    ) -> Result<Self, ParseError> {
        if !(512..=MAX_BLOCK_BYTES).contains(&logical_bytes)
            || !logical_bytes.is_multiple_of(512)
            || level > 31
            || birth == 0
        {
            return Err(invalid("invalid born-hole geometry, level or birth"));
        }
        let lsize_sectors = (logical_bytes / 512) as u64;
        if lsize_sectors > 0x1_0000 {
            return Err(invalid("born-hole logical size exceeds 16-bit sector span"));
        }
        let mut words = [0_u64; 16];
        words[6] = (lsize_sectors - 1) | (u64::from(object_type) << 48) | (u64::from(level) << 56);
        words[10] = birth;
        Ok(Self { words })
    }
    #[must_use]
    pub fn encode(&self, order: Endian) -> [u8; 128] {
        let mut raw = [0_u8; 128];
        for (index, word) in self.words.iter().enumerate() {
            raw[index * 8..index * 8 + 8].copy_from_slice(&order.encode(*word));
        }
        raw
    }
    pub fn new_regular(spec: &RegularBlockSpec<'_>) -> Result<Self, ParseError> {
        if spec.dvas.is_empty() || spec.dvas.len() > 3 {
            return Err(invalid("regular block requires one through three DVAs"));
        }
        if !(512..=MAX_BLOCK_BYTES).contains(&spec.logical_bytes)
            || !spec.logical_bytes.is_multiple_of(512)
            || spec.physical.len() < 512
            || spec.physical.len() > spec.logical_bytes
            || !spec.physical.len().is_multiple_of(512)
        {
            return Err(invalid("invalid regular block logical or physical size"));
        }
        let lsize_sectors = (spec.logical_bytes / 512) as u64;
        let psize_sectors = (spec.physical.len() / 512) as u64;
        if lsize_sectors > 0x1_0000 || psize_sectors > 0x1_0000 {
            return Err(invalid(
                "regular block exceeds standard 32 MiB blkptr sector field",
            ));
        }
        if spec.compression == 2 && spec.physical.len() != spec.logical_bytes {
            return Err(invalid("uncompressed block sizes disagree"));
        }
        if !matches!(spec.compression, 2 | 3 | 5..=16)
            || !matches!(spec.checksum_type, 6..=8 | 11)
            || spec.level > 31
            || spec.birth == 0
        {
            return Err(invalid(
                "unsupported block compression, checksum, level or zero birth",
            ));
        }
        let mut words = [0_u64; 16];
        for (index, dva) in spec.dvas.iter().enumerate() {
            if dva.gang
                || dva.vdev > 0x00ff_ffff
                || dva.allocated_bytes < spec.physical.len() as u64
                || !dva.allocated_bytes.is_multiple_of(512)
                || (dva.allocated_bytes / 512) == 0
                || (dva.allocated_bytes / 512) > 0x00ff_ffff
                || !dva.offset.is_multiple_of(512)
                || (dva.offset / 512) >> 63 != 0
            {
                return Err(invalid("invalid regular DVA geometry or alignment"));
            }
            words[index * 2] =
                (u64::from(dva.vdev) << 32) | ((dva.allocated_bytes / 512) & 0x00ff_ffff);
            words[index * 2 + 1] = (dva.offset / 512) & 0x7fff_ffff_ffff_ffff;
        }
        words[6] = (lsize_sectors - 1)
            | ((psize_sectors - 1) << 16)
            | ((u64::from(spec.compression) & 0x7f) << 32)
            | (u64::from(spec.checksum_type) << 40)
            | (u64::from(spec.object_type) << 48)
            | ((u64::from(spec.level) & 0x1f) << 56)
            | (u64::from(spec.payload_order == Endian::Little) << 63);
        words[10] = spec.birth;
        words[11] = spec.fill;
        let cksum = checksum(spec.physical, spec.checksum_type, spec.payload_order)?;
        words[12..16].copy_from_slice(&cksum);
        Ok(Self { words })
    }

    /// Construct a protected (`BP_IS_PROTECTED`, bit 61) encrypted or authenticated block pointer.
    pub fn new_protected(spec: &ProtectedBlockSpec<'_>) -> Result<Self, ParseError> {
        let is_encrypted = spec.level == 0 && crypto::dmu_ot_is_encrypted(spec.object_type);
        let max_dvas = if is_encrypted { 2 } else { 3 };
        if spec.dvas.is_empty() || spec.dvas.len() > max_dvas {
            return Err(invalid(
                "protected block requires 1..=2 DVAs (encrypted) or 1..=3 DVAs (authenticated)",
            ));
        }
        if !(512..=MAX_BLOCK_BYTES).contains(&spec.logical_bytes)
            || !spec.logical_bytes.is_multiple_of(512)
            || spec.physical.len() < 512
            || spec.physical.len() > spec.logical_bytes
            || !spec.physical.len().is_multiple_of(512)
        {
            return Err(invalid("invalid protected block logical or physical size"));
        }
        let lsize_sectors = (spec.logical_bytes / 512) as u64;
        let psize_sectors = (spec.physical.len() / 512) as u64;
        if lsize_sectors > 0x1_0000 || psize_sectors > 0x1_0000 {
            return Err(invalid(
                "protected block exceeds standard 32 MiB blkptr sector field",
            ));
        }
        if spec.compression == 2 && spec.physical.len() != spec.logical_bytes {
            return Err(invalid("uncompressed protected block sizes disagree"));
        }
        if !matches!(spec.compression, 2 | 3 | 5..=16)
            || !matches!(spec.checksum_type, 6..=8 | 11)
            || spec.level > 31
            || spec.birth == 0
        {
            return Err(invalid(
                "unsupported protected block compression, checksum, level or zero birth",
            ));
        }
        let mut words = [0_u64; 16];
        for (index, dva) in spec.dvas.iter().enumerate() {
            if dva.gang
                || dva.vdev > 0x00ff_ffff
                || dva.allocated_bytes < spec.physical.len() as u64
                || !dva.allocated_bytes.is_multiple_of(512)
                || (dva.allocated_bytes / 512) == 0
                || (dva.allocated_bytes / 512) > 0x00ff_ffff
                || !dva.offset.is_multiple_of(512)
                || (dva.offset / 512) >> 63 != 0
            {
                return Err(invalid("invalid protected DVA geometry or alignment"));
            }
            words[index * 2] =
                (u64::from(dva.vdev) << 32) | ((dva.allocated_bytes / 512) & 0x00ff_ffff);
            words[index * 2 + 1] = (dva.offset / 512) & 0x7fff_ffff_ffff_ffff;
        }
        words[6] = (lsize_sectors - 1)
            | ((psize_sectors - 1) << 16)
            | ((u64::from(spec.compression) & 0x7f) << 32)
            | (u64::from(spec.checksum_type) << 40)
            | (u64::from(spec.object_type) << 48)
            | ((u64::from(spec.level) & 0x1f) << 56)
            | (1_u64 << 61)
            | (u64::from(spec.payload_order == Endian::Little) << 63);
        words[10] = spec.birth;
        if is_encrypted {
            let (Some(salt), Some(iv)) = (spec.salt, spec.iv) else {
                return Err(invalid("encrypted L0 block requires explicit salt and IV"));
            };
            if spec.fill > u64::from(u32::MAX) {
                return Err(invalid("encrypted L0 block fill overflows 32 bits"));
            }
            let (w4, w5, iv2) = crypto::encode_crypt_salt_iv(&salt, &iv, spec.payload_order);
            words[4] = w4;
            words[5] = w5;
            words[11] = (u64::from(iv2) << 32) | spec.fill;
        } else {
            if spec.salt.is_some() || spec.iv.is_some() {
                return Err(invalid(
                    "authenticated non-encrypted block must not carry salt or IV",
                ));
            }
            words[11] = spec.fill;
        }
        let cksum = crypto::compute_protected_checksum_words(
            spec.physical,
            spec.checksum_type,
            spec.payload_order,
            spec.object_type,
            spec.mac,
        )?;
        words[12..16].copy_from_slice(&cksum);
        Ok(Self { words })
    }
    #[must_use]
    pub const fn payload_order(&self) -> Endian {
        if self.words[6] >> 63 == 0 {
            Endian::Big
        } else {
            Endian::Little
        }
    }

    /// Decode `BP_EMBEDDED_TYPE_DATA` from an already verified containing block.
    /// This is not an independent integrity check: callers must validate the
    /// parent checksum, feature admission, object type, size and birth ceiling.
    ///
    /// OpenZFS zfs-2.3.0 spa.h and blkptr.c pack bytes into the low bits of each
    /// numeric payload word, regardless of container or logical payload order.
    /// Only words 6 (properties) and 10 (logical birth) are not payload words.
    /// Native DNODE/OBJSET types cannot embed because their fill counts are
    /// required by the metadata tree (OpenZFS zfs-2.3.0 `DMU_OT_HAS_FILL`).
    pub fn decode_embedded(&self) -> Result<Vec<u8>, ParseError> {
        if !self.embedded()
            || self.protected()
            || self.words[6] & (1_u64 << 62) != 0
            || self.level() != 0
            || matches!(self.object_type(), 10 | 11)
            || self.birth() == 0
        {
            return Err(invalid("invalid embedded DATA flags, type, level or birth"));
        }
        if (self.words[6] >> 40) & 0xff != 0 {
            return Err(invalid(
                "reserved or redacted embedded subtype is unsupported",
            ));
        }
        let packed = (((self.words[6] >> 25) & 0x7f) + 1) as usize;
        if packed > EMBEDDED_PAYLOAD_BYTES || packed > self.logical_bytes() {
            return Err(invalid(
                "embedded payload exceeds pointer capacity or logical size",
            ));
        }
        let mut payload = [0_u8; EMBEDDED_PAYLOAD_BYTES];
        let mut at = 0;
        for (index, word) in self.words.iter().enumerate() {
            if index != 6 && index != 10 {
                payload[at..at + 8].copy_from_slice(&word.to_le_bytes());
                at += 8;
            }
        }
        decompress(&payload[..packed], self.compression(), self.logical_bytes())
    }

    /// Extract the raw (still-compressed) packed payload bytes and `logical_bytes`
    /// from an embedded `BP_EMBEDDED_TYPE_DATA` pointer without decompressing.
    pub fn raw_embedded_bytes(&self) -> Result<(Vec<u8>, usize), ParseError> {
        if !self.embedded()
            || self.protected()
            || self.words[6] & (1_u64 << 62) != 0
            || self.level() != 0
            || matches!(self.object_type(), 10 | 11)
            || self.birth() == 0
        {
            return Err(invalid("invalid embedded DATA flags, type, level or birth"));
        }
        if (self.words[6] >> 40) & 0xff != 0 {
            return Err(invalid(
                "reserved or redacted embedded subtype is unsupported",
            ));
        }
        let packed = (((self.words[6] >> 25) & 0x7f) + 1) as usize;
        if packed > EMBEDDED_PAYLOAD_BYTES || packed > self.logical_bytes() {
            return Err(invalid(
                "embedded payload exceeds pointer capacity or logical size",
            ));
        }
        let mut payload = [0_u8; EMBEDDED_PAYLOAD_BYTES];
        let mut at = 0;
        for (index, word) in self.words.iter().enumerate() {
            if index != 6 && index != 10 {
                payload[at..at + 8].copy_from_slice(&word.to_le_bytes());
                at += 8;
            }
        }
        Ok((payload[..packed].to_vec(), self.logical_bytes()))
    }

    /// Encode a `BP_EMBEDDED_TYPE_DATA` block pointer from packed payload bytes
    /// (`1..=112` bytes), inverse of [`Self::decode_embedded`] and [`Self::raw_embedded_bytes`].
    pub fn encode_embedded_data(
        payload: &[u8],
        logical_bytes: usize,
        compression: u8,
        object_type: u8,
        payload_order: Endian,
        birth: u64,
    ) -> Result<Self, ParseError> {
        if payload.is_empty()
            || payload.len() > EMBEDDED_PAYLOAD_BYTES
            || payload.len() > logical_bytes
            || logical_bytes > MAX_BLOCK_BYTES
            || matches!(object_type, 10 | 11)
            || birth == 0
            || !matches!(compression, 2 | 3 | 5..=16)
        {
            return Err(invalid("invalid embedded DATA block parameters"));
        }
        let mut padded = [0_u8; EMBEDDED_PAYLOAD_BYTES];
        padded[..payload.len()].copy_from_slice(payload);
        let mut words = [0_u64; 16];
        let mut at = 0;
        for (index, word) in words.iter_mut().enumerate() {
            if index != 6 && index != 10 {
                let chunk: [u8; 8] = [
                    padded[at],
                    padded[at + 1],
                    padded[at + 2],
                    padded[at + 3],
                    padded[at + 4],
                    padded[at + 5],
                    padded[at + 6],
                    padded[at + 7],
                ];
                *word = u64::from_le_bytes(chunk);
                at += 8;
            }
        }
        let lsize_m1 = u64::try_from(logical_bytes - 1)
            .map_err(|_| invalid("embedded logical size overflow"))?;
        let psize_m1 = u64::try_from(payload.len() - 1)
            .map_err(|_| invalid("embedded physical size overflow"))?;
        let byteorder_bit = u64::from(payload_order == Endian::Little) << 63;
        words[6] = (lsize_m1 & 0x01ff_ffff)
            | ((psize_m1 & 0x7f) << 25)
            | (u64::from(compression & 0x7f) << 32)
            | (1_u64 << 39)
            | (u64::from(object_type) << 48)
            | byteorder_bit;
        words[10] = birth;
        let bp = Self { words };
        let (rt, rt_lsize) = bp.raw_embedded_bytes()?;
        if rt.as_slice() != payload || rt_lsize != logical_bytes {
            return Err(invalid("embedded DATA roundtrip verification failed"));
        }
        Ok(bp)
    }

    fn parse_dva_slots(&self, max_slots: usize) -> Result<Vec<Dva>, ParseError> {
        if self.words[7] != 0 || self.words[8] != 0 || self.birth() == 0 {
            return Err(invalid("noncanonical block padding or birth"));
        }
        if self.physical_bytes() > self.logical_bytes() {
            return Err(invalid("physical block exceeds logical block size"));
        }
        if !matches!(self.checksum_type(), 6..=8 | 11)
            || !matches!(self.compression(), 2 | 3 | 5..=16)
        {
            return Err(invalid("unsupported block checksum or compression"));
        }
        if self.compression() == 2 && self.physical_bytes() != self.logical_bytes() {
            return Err(invalid("uncompressed block sizes disagree"));
        }
        let mut result = Vec::with_capacity(max_slots);
        let mut ended = false;
        for i in 0..max_slots {
            let first = self.words[i * 2];
            let second = self.words[i * 2 + 1];
            if first == 0 && second == 0 {
                ended = true;
                continue;
            }
            if ended || first & 0xff00_0000_ff00_0000 != 0 || first.trailing_zeros() >= 24 {
                return Err(invalid("invalid or noncontiguous DVA slots"));
            }
            let offset = (second & 0x7fff_ffff_ffff_ffff)
                .checked_mul(512)
                .ok_or_else(|| invalid("DVA offset overflow"))?;
            result.push(Dva {
                vdev: ((first >> 32) & 0x00ff_ffff) as u32,
                offset,
                allocated_bytes: (first & 0x00ff_ffff) * 512,
                gang: second >> 63 != 0,
            });
        }
        if result.is_empty() {
            return Err(invalid("block pointer has no DVA"));
        }
        Ok(result)
    }

    /// Admission for the ordinary unencrypted single-leaf block pipeline.
    /// Hole size requires DMU context; embedded/gang blocks use other pipelines.
    pub fn regular_dvas(&self) -> Result<Vec<Dva>, ParseError> {
        if self.embedded() || self.protected() || self.hole() {
            return Err(invalid(
                "embedded, protected or context-sized hole block is not a regular block",
            ));
        }
        self.parse_dva_slots(3)
    }

    /// Admission for protected (`BP_IS_PROTECTED`) encrypted or authenticated blocks.
    /// Encrypted L0 blocks use at most 2 DVA slots because slot 2 stores `(salt, IV1)`.
    pub fn protected_dvas(&self) -> Result<Vec<Dva>, ParseError> {
        if self.embedded() || !self.protected() || self.hole() {
            return Err(invalid(
                "expected non-embedded, non-hole protected block pointer",
            ));
        }
        let max_slots = if self.is_encrypted() { 2 } else { 3 };
        self.parse_dva_slots(max_slots)
    }

    /// Parse DVA slots for either an unencrypted regular block or a protected block.
    pub fn data_dvas(&self) -> Result<Vec<Dva>, ParseError> {
        if self.protected() {
            self.protected_dvas()
        } else {
            self.regular_dvas()
        }
    }

    /// Check physical bytes (including allocation padding inside PSIZE) before
    /// decoding. No partial or unchecked logical bytes escape on failure.
    /// Embedded pointers accept no physical bytes and require a checked parent.
    /// Protected pointers MUST go through the authenticated crypto pipeline.
    pub fn decode(&self, physical: &[u8]) -> Result<Vec<u8>, ParseError> {
        if self.protected() {
            return Err(invalid(
                "protected block must be decoded via authenticated crypto pipeline",
            ));
        }
        if self.embedded() {
            if !physical.is_empty() {
                return Err(invalid("embedded data must not consume physical bytes"));
            }
            return self.decode_embedded();
        }
        self.verify_physical(physical)?;
        decompress(physical, self.compression(), self.logical_bytes())
    }
}

#[derive(Debug, Clone)]
pub struct ProtectedBlockSpec<'a> {
    pub dvas: &'a [Dva],
    pub logical_bytes: usize,
    pub physical: &'a [u8],
    pub compression: u8,
    pub checksum_type: u8,
    pub object_type: u8,
    pub level: u8,
    pub payload_order: Endian,
    pub birth: u64,
    pub fill: u64,
    pub salt: Option<[u8; crypto::ZIO_DATA_SALT_LEN]>,
    pub iv: Option<[u8; crypto::ZIO_DATA_IV_LEN]>,
    pub mac: [u8; crypto::ZIO_DATA_MAC_LEN],
}

#[derive(Debug, Clone)]
pub struct RegularBlockSpec<'a> {
    pub dvas: &'a [Dva],
    pub logical_bytes: usize,
    pub physical: &'a [u8],
    pub compression: u8,
    pub checksum_type: u8,
    pub object_type: u8,
    pub level: u8,
    pub payload_order: Endian,
    pub birth: u64,
    pub fill: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UberblockMmpInfo {
    pub software_version: u64,
    pub mmp_magic: u64,
    pub mmp_delay: u64,
    pub mmp_config: u64,
}

impl UberblockMmpInfo {
    pub fn parse(raw: &[u8], vdev_offset: u64) -> Result<Self, ParseError> {
        if !matches!(raw.len(), 1024 | 2048 | 4096 | 8192) {
            return Err(invalid("invalid uberblock slot size"));
        }
        let order = verify_label_checksum(raw, vdev_offset)?;
        if order.u64(raw, 0)? != UBER_MAGIC {
            return Err(invalid("invalid uberblock magic"));
        }
        Ok(Self {
            software_version: order.u64(raw, 168)?,
            mmp_magic: order.u64(raw, 176)?,
            mmp_delay: order.u64(raw, 184)?,
            mmp_config: order.u64(raw, 192)?,
        })
    }

    #[must_use]
    pub const fn has_active_mmp(&self) -> bool {
        self.mmp_delay != 0 || (self.mmp_magic == MMP_MAGIC && (self.mmp_config & 0xffff) != 0)
    }
}

#[derive(Debug, Clone)]
pub struct Uberblock {
    pub order: Endian,
    pub version: u64,
    pub txg: u64,
    pub guid_sum: u64,
    pub timestamp: u64,
    pub root: BlockPointer,
    /// OpenZFS `ub_checkpoint_txg` (offset 200): TXG of active pool checkpoint, or `0`.
    pub checkpoint_txg: u64,
    /// OpenZFS `ub_raidz_reflow_info` (offset 208): packed RAIDZ expansion reflow state/offset.
    pub raidz_reflow_info: u64,
}
impl Uberblock {
    pub fn parse(raw: &[u8], vdev_offset: u64) -> Result<Self, ParseError> {
        if !matches!(raw.len(), 1024 | 2048 | 4096 | 8192) {
            return Err(invalid("invalid uberblock slot size"));
        }
        let order = verify_label_checksum(raw, vdev_offset)?;
        if order.u64(raw, 0)? != UBER_MAGIC {
            return Err(invalid("invalid uberblock magic"));
        }
        let version = order.u64(raw, 8)?;
        let txg = order.u64(raw, 16)?;
        if !(1..=28).contains(&version) && version != 5000 {
            return Err(invalid("unsupported pool version"));
        }
        if txg == 0 {
            return Err(invalid("uninitialized uberblock"));
        }
        let root = BlockPointer::parse(&raw[40..168], order)?;
        if root.hole()
            || root.embedded()
            || root.protected()
            || root.object_type() != 11
            || root.level() != 0
            || root.birth() == 0
            || root.birth() > txg
        {
            return Err(invalid(
                "uberblock has an invalid or unsupported MOS root pointer",
            ));
        }
        Ok(Self {
            order,
            version,
            txg,
            guid_sum: order.u64(raw, 24)?,
            timestamp: order.u64(raw, 32)?,
            root,
            checkpoint_txg: order.u64(raw, 200)?,
            raidz_reflow_info: order.u64(raw, 208)?,
        })
    }

    pub fn encode(&self, slot_bytes: usize, vdev_offset: u64) -> Result<Vec<u8>, ParseError> {
        let software_version = if self.version == 5000 {
            5000
        } else {
            self.version
        };
        self.encode_with_meta(slot_bytes, vdev_offset, software_version, 0, 0)
    }

    pub fn encode_with_meta(
        &self,
        slot_bytes: usize,
        vdev_offset: u64,
        software_version: u64,
        mmp_magic: u64,
        mmp_config: u64,
    ) -> Result<Vec<u8>, ParseError> {
        if !matches!(slot_bytes, 1024 | 2048 | 4096 | 8192) {
            return Err(invalid("invalid uberblock slot size"));
        }
        if !(1..=28).contains(&self.version) && self.version != 5000 {
            return Err(invalid("unsupported pool version"));
        }
        if self.txg == 0
            || self.root.hole()
            || self.root.embedded()
            || self.root.protected()
            || self.root.object_type() != 11
            || self.root.level() != 0
            || self.root.birth() == 0
            || self.root.birth() > self.txg
        {
            return Err(invalid("uberblock has an invalid TXG or MOS root pointer"));
        }
        if mmp_magic == MMP_MAGIC && (mmp_config & 0xffff) != 0 {
            return Err(invalid(
                "refusing to encode active MMP sequence in uberblock",
            ));
        }
        let mut raw = vec![0_u8; slot_bytes];
        raw[0..8].copy_from_slice(&self.order.encode(UBER_MAGIC));
        raw[8..16].copy_from_slice(&self.order.encode(self.version));
        raw[16..24].copy_from_slice(&self.order.encode(self.txg));
        raw[24..32].copy_from_slice(&self.order.encode(self.guid_sum));
        raw[32..40].copy_from_slice(&self.order.encode(self.timestamp));
        raw[40..168].copy_from_slice(&self.root.encode(self.order));
        raw[168..176].copy_from_slice(&self.order.encode(software_version));
        raw[176..184].copy_from_slice(&self.order.encode(mmp_magic));
        raw[184..192].copy_from_slice(&self.order.encode(0));
        raw[192..200].copy_from_slice(&self.order.encode(mmp_config & !0xffff));
        raw[200..208].copy_from_slice(&self.order.encode(self.checkpoint_txg));
        raw[208..216].copy_from_slice(&self.order.encode(self.raidz_reflow_info));
        stamp_label_checksum(&mut raw, vdev_offset, self.order)?;
        let _ = Self::parse(&raw, vdev_offset)?;
        Ok(raw)
    }
}

/// Decode only explicitly implemented native codecs, with exact output length.
pub fn decompress(
    input: &[u8],
    compression: u8,
    output_bytes: usize,
) -> Result<Vec<u8>, ParseError> {
    if output_bytes == 0 || output_bytes > MAX_BLOCK_BYTES || input.len() > MAX_BLOCK_BYTES {
        return Err(invalid("invalid transform size budget"));
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(output_bytes)
        .map_err(|_| invalid("decompression allocation failed"))?;
    match compression {
        2 => {
            if input.len() != output_bytes {
                return Err(invalid("uncompressed length mismatch"));
            }
            output.extend_from_slice(input);
        }
        3 => {
            let mut at = 0;
            while output.len() < output_bytes {
                let map = *input.get(at).ok_or_else(|| invalid("truncated LZJB map"))?;
                at += 1;
                for bit in 0..8 {
                    if output.len() == output_bytes {
                        break;
                    }
                    let first = *input
                        .get(at)
                        .ok_or_else(|| invalid("truncated LZJB token"))?;
                    at += 1;
                    if map & (1 << bit) == 0 {
                        output.push(first);
                    } else {
                        let second = *input
                            .get(at)
                            .ok_or_else(|| invalid("truncated LZJB match"))?;
                        at += 1;
                        let distance = ((usize::from(first) & 3) << 8) | usize::from(second);
                        let length = usize::from(first >> 2) + 3;
                        copy_match(&mut output, distance, length, output_bytes)?;
                    }
                }
            }
        }
        5..=13 => {
            // Native gzip-1 through gzip-9 use zlib framing and Adler-32,
            // not gzip members. Decode into exactly the admitted LSIZE:
            // Finish must reach END and verify the trailer even when the
            // output buffer is full. Bytes after that first stream are
            // allocation padding, already covered by the caller's checksum.
            output.resize(output_bytes, 0);
            let mut decoder = Decompress::new(true);
            let status = decoder
                .decompress(input, &mut output, FlushDecompress::Finish)
                .map_err(|_| invalid("invalid ZFS gzip zlib stream"))?;
            if status != Status::StreamEnd || decoder.total_out() != output_bytes as u64 {
                return Err(invalid(
                    "incomplete ZFS gzip stream or logical length mismatch",
                ));
            }
        }
        14 => {
            // OpenZFS zle.c uses parameter 64. Reaching the logical block
            // length ends the stream; physical padding belongs to the
            // caller's checksum and is not interpreted as more tokens.
            let mut at = 0;
            while output.len() < output_bytes {
                let token = *input
                    .get(at)
                    .ok_or_else(|| invalid("truncated ZLE token"))?;
                at += 1;
                let length = if token < 64 {
                    usize::from(token) + 1
                } else {
                    usize::from(token) - 63
                };
                if length > output_bytes - output.len() {
                    return Err(invalid("ZLE run exceeds output bound"));
                }
                if token < 64 {
                    let end = at + length;
                    output.extend_from_slice(
                        input
                            .get(at..end)
                            .ok_or_else(|| invalid("truncated ZLE literals"))?,
                    );
                    at = end;
                } else {
                    output.resize(output.len() + length, 0);
                }
            }
        }
        15 => {
            let header: [u8; 4] = input
                .get(..4)
                .ok_or_else(|| invalid("missing ZFS LZ4 length"))?
                .try_into()
                .map_err(|_| invalid("missing ZFS LZ4 length"))?;
            let packed = usize::try_from(u32::from_be_bytes(header))
                .map_err(|_| invalid("LZ4 length overflow"))?;
            let end = packed
                .checked_add(4)
                .ok_or_else(|| invalid("LZ4 length overflow"))?;
            let data = input
                .get(4..end)
                .filter(|data| !data.is_empty())
                .ok_or_else(|| invalid("truncated ZFS LZ4 input"))?;
            let mut at = 0;
            while at < data.len() {
                let token = data[at];
                at += 1;
                let literals = lz4_length(data, &mut at, usize::from(token >> 4))?;
                if literals > output_bytes - output.len() {
                    return Err(invalid("LZ4 literals exceed output bound"));
                }
                let end = at
                    .checked_add(literals)
                    .ok_or_else(|| invalid("LZ4 literal length overflow"))?;
                output.extend_from_slice(
                    data.get(at..end)
                        .ok_or_else(|| invalid("truncated LZ4 literals"))?,
                );
                at = end;
                if at == data.len() {
                    break;
                }
                let pair = data
                    .get(at..at + 2)
                    .ok_or_else(|| invalid("truncated LZ4 offset"))?;
                let distance = usize::from(u16::from_le_bytes([pair[0], pair[1]]));
                at += 2;
                let length = lz4_length(data, &mut at, usize::from(token & 15))?
                    .checked_add(4)
                    .ok_or_else(|| invalid("LZ4 match length overflow"))?;
                copy_match(&mut output, distance, length, output_bytes)?;
            }
        }
        16 => {
            output.resize(output_bytes, 0);
            decompress_zstd(input, &mut output)?;
        }
        _ => return Err(invalid("unsupported compression algorithm")),
    }
    if output.len() != output_bytes {
        return Err(invalid(
            "decompression did not reconstruct the complete logical block",
        ));
    }
    Ok(output)
}

// Decode these sizes before libzstd parses the header: its helper rejects very
// large windows first and uses the largest u64 values as status sentinels.
// A stored content size must never become an absent size through that API.
#[cfg(feature = "zstd")]
fn zstd_frame_sizes(payload: &[u8]) -> Result<(u64, Option<u64>), ParseError> {
    let descriptor = *payload
        .first()
        .ok_or_else(|| invalid("missing Zstandard frame descriptor"))?;
    let single_segment = descriptor & 0x20 != 0;
    let dictionary_width = match descriptor & 3 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let encoded_length = match descriptor >> 6 {
        0 => usize::from(single_segment),
        flag => 1_usize << flag,
    };
    let field_start = 1 + usize::from(!single_segment) + dictionary_width;
    let field = payload
        .get(field_start..field_start + encoded_length)
        .ok_or_else(|| invalid("truncated Zstandard frame header"))?;
    let content_size = if field.is_empty() {
        None
    } else {
        let mut bytes = [0; 8];
        bytes[..encoded_length].copy_from_slice(field);
        let size = u64::from_le_bytes(bytes);
        Some(if encoded_length == 2 {
            size + 256
        } else {
            size
        })
    };
    let window = if single_segment {
        content_size.ok_or_else(|| invalid("missing Zstandard single-segment size"))?
    } else {
        let descriptor = *payload
            .get(1)
            .ok_or_else(|| invalid("missing Zstandard window descriptor"))?;
        let base = 1_u64 << (10 + u32::from(descriptor >> 3));
        base + (base / 8) * u64::from(descriptor & 7)
    };
    Ok((window, content_size))
}

#[cfg(not(feature = "zstd"))]
fn decompress_zstd(_input: &[u8], _output: &mut [u8]) -> Result<(), ParseError> {
    Err(invalid("built without Zstandard"))
}

/// OpenZFS zfs-2.3.0 zstd.h/zfs_zstd.c: an eight-byte native wrapper
/// followed by one magicless Zstandard frame. The wrapper is always big-endian.
#[cfg(feature = "zstd")]
fn decompress_zstd(input: &[u8], output: &mut [u8]) -> Result<(), ParseError> {
    let header = input
        .get(..8)
        .ok_or_else(|| invalid("missing ZFS Zstandard header"))?;
    let packed = usize::try_from(u32::from_be_bytes([
        header[0], header[1], header[2], header[3],
    ]))
    .map_err(|_| invalid("Zstandard length overflow"))?;
    let end = packed
        .checked_add(8)
        .ok_or_else(|| invalid("Zstandard length overflow"))?;
    let payload = input
        .get(8..end)
        .filter(|data| !data.is_empty())
        .ok_or_else(|| invalid("truncated ZFS Zstandard input"))?;

    // Native historical bitfields have four admitted layouts. Match the
    // upstream first-zero-byte rule from low to high numeric byte, rather
    // than guessing a producer-version cutoff. The version is informational;
    // only the native level enum is required for decoding.
    let level = match header[4..8].iter().rev().position(|&byte| byte == 0) {
        Some(0 | 2) => header[4],
        Some(1 | 3) => header[7],
        _ => 0,
    };
    if !matches!(level, 1..=19 | 103..=123) {
        return Err(invalid("invalid ZFS Zstandard compression level"));
    }

    // Bulk decoding need not apply the streaming window limit. Check the raw
    // advertised sizes before even copying the frame or constructing a context.
    let (window, declared_size) = zstd_frame_sizes(payload)?;
    if window > MAX_BLOCK_BYTES as u64 {
        return Err(invalid("Zstandard window exceeds read budget"));
    }
    if declared_size.is_some_and(|size| size != output.len() as u64) {
        return Err(invalid(
            "Zstandard content size disagrees with logical length",
        ));
    }

    // Restoring the fixed magic permits the stable safe decoder API without
    // experimental format parameters. This copy stays within the input budget.
    let frame_bytes = packed
        .checked_add(4)
        .ok_or_else(|| invalid("Zstandard frame length overflow"))?;
    let mut frame = Vec::new();
    frame
        .try_reserve_exact(frame_bytes)
        .map_err(|_| invalid("Zstandard frame allocation failed"))?;
    frame.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    frame.extend_from_slice(payload);
    let content_size = zstd_safe::get_frame_content_size(&frame)
        .map_err(|_| invalid("invalid Zstandard frame header"))?;

    if content_size.is_some_and(|size| size != output.len() as u64) {
        return Err(invalid(
            "Zstandard content size disagrees with logical length",
        ));
    }
    let frame_size = zstd_safe::find_frame_compressed_size(&frame)
        .map_err(|_| invalid("incomplete or invalid Zstandard frame"))?;
    if frame_size != frame.len() {
        return Err(invalid(
            "Zstandard native length contains trailing frame data",
        ));
    }
    let mut decoder =
        DCtx::try_create().ok_or_else(|| invalid("Zstandard context allocation failed"))?;
    decoder
        .set_parameter(DParameter::WindowLogMax(MAX_BLOCK_BYTES.ilog2()))
        .map_err(|_| invalid("Zstandard window limit could not be set"))?;
    let bytes_written = decoder
        .decompress(output, &frame)
        .map_err(|_| invalid("invalid Zstandard compressed data"))?;
    if bytes_written != output.len() {
        return Err(invalid("Zstandard logical length mismatch"));
    }
    Ok(())
}

fn lz4_length(input: &[u8], at: &mut usize, mut length: usize) -> Result<usize, ParseError> {
    if length == 15 {
        loop {
            let next = *input
                .get(*at)
                .ok_or_else(|| invalid("truncated LZ4 length extension"))?;
            *at += 1;
            length = length
                .checked_add(usize::from(next))
                .filter(|len| *len <= MAX_BLOCK_BYTES)
                .ok_or_else(|| invalid("LZ4 length exceeds read budget"))?;
            if next != 255 {
                break;
            }
        }
    }
    Ok(length)
}
fn copy_match(
    output: &mut Vec<u8>,
    distance: usize,
    length: usize,
    limit: usize,
) -> Result<(), ParseError> {
    if distance == 0 || distance > output.len() || length > limit - output.len() {
        return Err(invalid(
            "invalid compression backreference or output overrun",
        ));
    }
    for _ in 0..length {
        output.push(output[output.len() - distance]);
    }
    Ok(())
}

#[cfg(test)]
mod gzip_tests;

#[cfg(test)]
mod sha512_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod zle_tests;

#[cfg(all(test, feature = "zstd"))]
mod zstd_tests;

#[cfg(test)]
mod embedded_tests {
    use super::*;

    fn pointer(payload: &[u8], logical: usize, codec: u8, order: Endian) -> BlockPointer {
        assert!(!payload.is_empty() && payload.len() <= 112);
        let mut words = [0_u64; 16];
        let mut at = 0;
        for (index, word) in words.iter_mut().enumerate() {
            if index != 6 && index != 10 {
                let mut packed = [0_u8; 8];
                for byte in &mut packed {
                    if let Some(value) = payload.get(at) {
                        *byte = *value;
                    }
                    at += 1;
                }
                *word = u64::from_le_bytes(packed);
            }
        }
        words[6] = (logical as u64 - 1)
            | ((payload.len() as u64 - 1) << 25)
            | (u64::from(codec) << 32)
            | (1_u64 << 39)
            | (19_u64 << 48);
        words[10] = 7;
        let mut raw = [0_u8; 128];
        for (index, word) in words.iter().enumerate() {
            raw[index * 8..index * 8 + 8].copy_from_slice(&order.encode(*word));
        }
        BlockPointer::parse(&raw, order).unwrap()
    }

    #[test]
    fn embedded_bytes_cross_both_nonpayload_words_in_either_container_order() {
        for length in 1..=112 {
            let expected: Vec<u8> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
            for order in [Endian::Little, Endian::Big] {
                let mut bp = pointer(&expected, length, 2, order);
                for payload_order in [Endian::Big, Endian::Little] {
                    bp.words[6] &= !(1_u64 << 63);
                    if payload_order == Endian::Little {
                        bp.words[6] |= 1_u64 << 63;
                    }
                    assert_eq!(bp.payload_order(), payload_order);
                    assert_eq!(bp.decode_embedded().unwrap(), expected);
                    assert_eq!(bp.decode(&[]).unwrap(), expected);
                    assert_eq!(bp.physical_bytes(), 0);
                    assert_eq!(bp.checksum_type(), 2);
                    assert!(!bp.hole());
                    assert!(bp.regular_dvas().is_err());
                    assert!(bp.decode(&[0]).is_err());
                }
            }
        }
    }

    #[test]
    fn embedded_lz4_reconstructs_a_full_logical_sector() {
        // One A, a 506-byte distance-one match, and five final literals.
        let payload = [
            0, 0, 0, 12, 0x1f, b'A', 1, 0, 255, 232, 0x50, b'A', b'A', b'A', b'A', b'A',
        ];
        for order in [Endian::Little, Endian::Big] {
            let bp = pointer(&payload, 512, 15, order);
            assert_eq!(bp.decode_embedded().unwrap(), vec![b'A'; 512]);
            let short = pointer(&payload[..payload.len() - 1], 512, 15, order);
            assert!(short.decode_embedded().is_err());
            let overrun = pointer(&payload, 511, 15, order);
            assert!(overrun.decode_embedded().is_err());
        }
    }

    #[test]
    fn embedded_rejects_unsupported_layouts_and_never_treats_redaction_as_zeroes() {
        let good = pointer(b"payload", 7, 2, Endian::Little);
        for flags in [
            1_u64 << 40,
            2_u64 << 40,
            1_u64 << 56,
            1_u64 << 61,
            1_u64 << 62,
        ] {
            let mut bp = good.clone();
            bp.words[6] |= flags;
            assert!(bp.decode_embedded().is_err());
        }
        let mut bp = good.clone();
        bp.words[10] = 0;
        assert!(bp.decode_embedded().is_err());
        bp = good.clone();
        bp.words[6] &= !(1_u64 << 39);
        assert!(bp.decode_embedded().is_err());
        bp = good;
        bp.words[6] = (bp.words[6] & !(0x7f_u64 << 25)) | (112_u64 << 25);
        assert!(bp.decode_embedded().is_err());
        assert!(
            pointer(b"payload", 8, 2, Endian::Little)
                .decode_embedded()
                .is_err()
        );
        assert!(
            pointer(b"payload", 7, 1, Endian::Little)
                .decode_embedded()
                .is_err()
        );
    }

    #[test]
    fn regular_block_pointer_and_uberblock_encode_roundtrip_across_endians_and_checksums() {
        let payload: Vec<u8> = (0..4096_u32).map(|i| (i * 37 + 11) as u8).collect();
        let dvas = [
            Dva {
                vdev: 0,
                offset: 65_536,
                allocated_bytes: 4096,
                gang: false,
            },
            Dva {
                vdev: 0,
                offset: 131_072,
                allocated_bytes: 4096,
                gang: false,
            },
        ];
        for container in [Endian::Little, Endian::Big] {
            for payload_order in [Endian::Little, Endian::Big] {
                for cksum in [7_u8, 8_u8, 11_u8] {
                    let bp = BlockPointer::new_regular(&RegularBlockSpec {
                        dvas: &dvas,
                        logical_bytes: 4096,
                        physical: &payload,
                        compression: 2,
                        checksum_type: cksum,
                        object_type: 11,
                        level: 0,
                        payload_order,
                        birth: 77,
                        fill: 14,
                    })
                    .unwrap();
                    let encoded_bp = bp.encode(container);
                    let decoded_bp = BlockPointer::parse(&encoded_bp, container).unwrap();
                    assert_eq!(decoded_bp, bp);
                    assert_eq!(decoded_bp.fill(), 14);
                    assert_eq!(decoded_bp.birth(), 77);
                    assert_eq!(decoded_bp.regular_dvas().unwrap(), dvas);
                    assert_eq!(decoded_bp.decode(&payload).unwrap(), payload);

                    let ub = Uberblock {
                        order: container,
                        version: 5000,
                        txg: 78,
                        guid_sum: 0x1234_5678_9abc_def0,
                        timestamp: 1_731_000_000,
                        root: bp.clone(),
                        checkpoint_txg: 70,
                        raidz_reflow_info: (1_u64 << 55) | 16,
                    };
                    let vdev_offset = UBERBLOCK_RING_OFFSET + 3 * 4096;
                    let slot = ub
                        .encode_with_meta(4096, vdev_offset, 5000, MMP_MAGIC, 0x0064_000a_0000)
                        .unwrap();
                    assert_eq!(
                        verify_label_checksum(&slot, vdev_offset).unwrap(),
                        container
                    );
                    assert!(verify_label_checksum(&slot, vdev_offset + 4096).is_err());
                    let parsed_ub = Uberblock::parse(&slot, vdev_offset).unwrap();
                    assert_eq!(parsed_ub.txg, 78);
                    assert_eq!(parsed_ub.guid_sum, ub.guid_sum);
                    assert_eq!(parsed_ub.root, bp);
                    assert_eq!(parsed_ub.checkpoint_txg, 70);
                    assert_eq!(parsed_ub.raidz_reflow_info, (1_u64 << 55) | 16);
                    let mmp = UberblockMmpInfo::parse(&slot, vdev_offset).unwrap();
                    assert!(!mmp.has_active_mmp());

                    // Active MMP sequence must be refused on encode and detected on parse.
                    assert!(
                        ub.encode_with_meta(4096, vdev_offset, 5000, MMP_MAGIC, 1)
                            .is_err()
                    );
                    let mut active_slot = slot;
                    active_slot[184..192].copy_from_slice(&container.encode(100_000_000));
                    stamp_label_checksum(&mut active_slot, vdev_offset, container).unwrap();
                    assert!(
                        UberblockMmpInfo::parse(&active_slot, vdev_offset)
                            .unwrap()
                            .has_active_mmp()
                    );
                }
            }
            let hole = BlockPointer::born_hole(16_384, 19, 1, 55).unwrap();
            let parsed_hole = BlockPointer::parse(&hole.encode(container), container).unwrap();
            assert!(parsed_hole.hole());
            assert_eq!(parsed_hole.birth(), 55);
            assert_eq!(parsed_hole.object_type(), 19);
            assert_eq!(parsed_hole.level(), 1);
            assert_eq!(parsed_hole.logical_bytes(), 16_384);
        }
    }
}
