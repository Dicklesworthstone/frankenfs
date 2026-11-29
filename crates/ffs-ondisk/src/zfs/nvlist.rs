//! Bounded XDR nvlist decoding for native vdev labels and SA xattrs.
//! OpenZFS module/nvpair/nvpair.c defines the wire representation. Encoded and
//! decoded sizes are not trusted allocation requests. Unknown scalar/array
//! types remain opaque; a consumer must require the type of every used field.

use super::{LABEL_CONFIG_BYTES, ParseError, invalid};
use std::collections::BTreeMap;

const MAX_ITEMS: usize = 8192;
const MAX_DEPTH: usize = 16;
const MAX_BYTE_ARRAY: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Boolean(bool),
    /// Native DATA_TYPE_UINT32 (6), retained separately from UINT64.
    Unsigned32(u32),
    /// Native DATA_TYPE_UINT64 (8).
    Unsigned(u64),
    String(String),
    Bytes(Vec<u8>),
    /// Native DATA_TYPE_UINT8_ARRAY (26), distinct from opaque BYTE_ARRAY (10).
    UnsignedBytes(Vec<u8>),
    List(NvList),
    Lists(Vec<NvList>),
    UnsignedArray(Vec<u64>),
    Opaque {
        kind: u32,
        elements: u32,
        bytes: Vec<u8>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvList {
    pub fields: BTreeMap<String, Value>,
}

impl NvList {
    /// Label allocations may contain padding after the packed nvlist.
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        Self::parse_prefix(input).map(|(list, _)| list)
    }

    /// SA values contain exactly one packed nvlist, without label padding.
    pub fn parse_exact(input: &[u8]) -> Result<Self, ParseError> {
        let (list, consumed) = Self::parse_prefix(input)?;
        if consumed != input.len() {
            return Err(invalid("bytes after packed nvlist terminator"));
        }
        Ok(list)
    }

    fn parse_prefix(input: &[u8]) -> Result<(Self, usize), ParseError> {
        if input.len() > LABEL_CONFIG_BYTES
            || input.len() < 20
            || input[0] != 1
            || input[1] > 1
            || input[2..4] != [0, 0]
        {
            return Err(invalid("invalid XDR nvlist envelope or byte budget"));
        }
        let mut cursor = Cursor {
            bytes: &input[4..],
            at: 0,
        };
        let mut budget = MAX_ITEMS;
        let list = cursor.list(0, &mut budget)?;
        Ok((list, cursor.at + 4))
    }
    /// Read a numeric configuration field accepting either unsigned width.
    /// Use [`Self::uint64`] when the native protocol requires UINT64 exactly.
    #[must_use]
    pub fn unsigned(&self, name: &str) -> Option<u64> {
        match self.fields.get(name) {
            Some(Value::Unsigned32(value)) => Some(u64::from(*value)),
            Some(Value::Unsigned(value)) => Some(*value),
            _ => None,
        }
    }
    /// Read a native DATA_TYPE_UINT64 scalar without accepting another width.
    #[must_use]
    pub fn uint64(&self, name: &str) -> Option<u64> {
        match self.fields.get(name) {
            Some(Value::Unsigned(value)) => Some(*value),
            _ => None,
        }
    }
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.fields.get(name) {
            Some(Value::String(value)) => Some(value.as_str()),
            _ => None,
        }
    }
    #[must_use]
    pub fn list(&self, name: &str) -> Option<&Self> {
        match self.fields.get(name) {
            Some(Value::List(value)) => Some(value),
            _ => None,
        }
    }

    /// Encode this `NvList` in OpenZFS XDR wire format (`NV_ENCODE_XDR = 1`,
    /// `NV_UNIQUE_NAME = 1`), suitable for `ZPL_DXATTR` system attributes and
    /// verified via [`Self::parse_exact`].
    pub fn encode_xdr(&self) -> Result<Vec<u8>, ParseError> {
        let mut out = vec![1_u8, 1, 0, 0];
        let mut budget = MAX_ITEMS;
        self.encode_nested_into(&mut out, 0, &mut budget)?;
        if out.len() > LABEL_CONFIG_BYTES {
            return Err(invalid("encoded XDR nvlist exceeds byte budget"));
        }
        let _ = Self::parse_exact(&out)?;
        Ok(out)
    }

    fn encode_nested_into(
        &self,
        out: &mut Vec<u8>,
        depth: usize,
        budget: &mut usize,
    ) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(invalid("XDR nvlist exceeds nesting budget"));
        }
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&1_u32.to_be_bytes()); // NV_UNIQUE_NAME
        for (name, value) in &self.fields {
            if name.is_empty() || name.len() > 4096 || name.as_bytes().contains(&0) {
                return Err(invalid("invalid XDR nvpair name"));
            }
            *budget = budget
                .checked_sub(1)
                .ok_or_else(|| invalid("nvlist item budget exceeded"))?;
            let mut pair = vec![0_u8; 8];
            push_xdr_string(&mut pair, name);
            let val_decoded = match value {
                Value::Boolean(true) => {
                    pair.extend_from_slice(&1_u32.to_be_bytes());
                    pair.extend_from_slice(&0_u32.to_be_bytes());
                    0_usize
                }
                Value::Boolean(false) => {
                    pair.extend_from_slice(&21_u32.to_be_bytes());
                    pair.extend_from_slice(&1_u32.to_be_bytes());
                    pair.extend_from_slice(&0_u32.to_be_bytes());
                    8_usize
                }
                Value::Unsigned32(v) => {
                    pair.extend_from_slice(&6_u32.to_be_bytes());
                    pair.extend_from_slice(&1_u32.to_be_bytes());
                    pair.extend_from_slice(&v.to_be_bytes());
                    8_usize
                }
                Value::Unsigned(v) => {
                    pair.extend_from_slice(&8_u32.to_be_bytes());
                    pair.extend_from_slice(&1_u32.to_be_bytes());
                    pair.extend_from_slice(&v.to_be_bytes());
                    8_usize
                }
                Value::String(s) => {
                    if s.len() > 4096 || s.as_bytes().contains(&0) {
                        return Err(invalid("invalid XDR string value"));
                    }
                    pair.extend_from_slice(&9_u32.to_be_bytes());
                    pair.extend_from_slice(&1_u32.to_be_bytes());
                    push_xdr_string(&mut pair, s);
                    (s.len() + 1).next_multiple_of(8)
                }
                Value::Bytes(bytes) => {
                    if bytes.len() > MAX_BYTE_ARRAY {
                        return Err(invalid("XDR byte array exceeds budget"));
                    }
                    let count = u32::try_from(bytes.len())
                        .map_err(|_| invalid("XDR byte array length overflow"))?;
                    pair.extend_from_slice(&10_u32.to_be_bytes());
                    pair.extend_from_slice(&count.to_be_bytes());
                    pair.extend_from_slice(bytes);
                    pair.resize(pair.len().next_multiple_of(4), 0);
                    bytes.len().next_multiple_of(8)
                }
                Value::UnsignedBytes(bytes) => {
                    if bytes.len() > MAX_BYTE_ARRAY {
                        return Err(invalid("XDR uint8 array exceeds budget"));
                    }
                    let count = u32::try_from(bytes.len())
                        .map_err(|_| invalid("XDR uint8 array length overflow"))?;
                    pair.extend_from_slice(&26_u32.to_be_bytes());
                    pair.extend_from_slice(&count.to_be_bytes());
                    if count != 0 {
                        pair.extend_from_slice(&count.to_be_bytes());
                        // The OpenZFS kernel xdr_char encodes an unsigned byte
                        // in a zero-extended XDR word, including values >=128.
                        for &byte in bytes {
                            pair.extend_from_slice(&u32::from(byte).to_be_bytes());
                        }
                    }
                    bytes.len().next_multiple_of(8)
                }
                Value::List(sub) => {
                    pair.extend_from_slice(&19_u32.to_be_bytes());
                    pair.extend_from_slice(&1_u32.to_be_bytes());
                    sub.encode_nested_into(&mut pair, depth + 1, budget)?;
                    // The decoded value contains one nvlist_t, not the encoded
                    // contents of all its child nvpairs (nvpair.c i_get_value_size).
                    24
                }
                Value::Lists(subs) => {
                    if subs.len() > *budget {
                        return Err(invalid("nvlist array exceeds remaining work budget"));
                    }
                    *budget -= subs.len();
                    let count = u32::try_from(subs.len())
                        .map_err(|_| invalid("XDR nvlist array length overflow"))?;
                    pair.extend_from_slice(&20_u32.to_be_bytes());
                    pair.extend_from_slice(&count.to_be_bytes());
                    for sub in subs {
                        sub.encode_nested_into(&mut pair, depth + 1, budget)?;
                    }
                    // Each element reserves a uint64 pointer and one nvlist_t.
                    subs.len() * 32
                }
                Value::UnsignedArray(vals) => {
                    if vals.len() > MAX_ITEMS {
                        return Err(invalid("XDR unsigned array exceeds budget"));
                    }
                    let count = u32::try_from(vals.len())
                        .map_err(|_| invalid("XDR array count overflow"))?;
                    pair.extend_from_slice(&16_u32.to_be_bytes());
                    pair.extend_from_slice(&count.to_be_bytes());
                    if count != 0 {
                        pair.extend_from_slice(&count.to_be_bytes());
                        for &v in vals {
                            pair.extend_from_slice(&v.to_be_bytes());
                        }
                    }
                    vals.len() * 8
                }
                Value::Opaque {
                    kind,
                    elements,
                    bytes,
                } => {
                    if !bytes.len().is_multiple_of(4) {
                        return Err(invalid("opaque XDR payload is not 4-byte aligned"));
                    }
                    pair.extend_from_slice(&kind.to_be_bytes());
                    pair.extend_from_slice(&elements.to_be_bytes());
                    pair.extend_from_slice(bytes);
                    bytes.len().next_multiple_of(8)
                }
            };
            let encoded_len =
                u32::try_from(pair.len()).map_err(|_| invalid("nvpair encoded size overflow"))?;
            let decoded_len = u32::try_from(
                16_usize
                    .saturating_add((name.len() + 1).next_multiple_of(8))
                    .saturating_add(val_decoded),
            )
            .map_err(|_| invalid("nvpair decoded size overflow"))?;
            pair[0..4].copy_from_slice(&encoded_len.to_be_bytes());
            pair[4..8].copy_from_slice(&decoded_len.to_be_bytes());
            out.extend_from_slice(&pair);
        }
        out.extend_from_slice(&[0_u8; 8]);
        Ok(())
    }
}

fn push_xdr_string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.resize(out.len().next_multiple_of(4), 0);
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], ParseError> {
        let end = self
            .at
            .checked_add(length)
            .ok_or_else(|| invalid("XDR span overflow"))?;
        let bytes = self
            .bytes
            .get(self.at..end)
            .ok_or_else(|| invalid("truncated XDR field"))?;
        self.at = end;
        Ok(bytes)
    }
    fn word(&mut self) -> Result<u32, ParseError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    fn wide(&mut self) -> Result<u64, ParseError> {
        Ok((u64::from(self.word()?) << 32) | u64::from(self.word()?))
    }
    fn string(&mut self) -> Result<String, ParseError> {
        let length =
            usize::try_from(self.word()?).map_err(|_| invalid("XDR string length overflow"))?;
        if length > 4096 {
            return Err(invalid("XDR string exceeds read profile"));
        }
        let bytes = self.take(length)?;
        if bytes.contains(&0) {
            return Err(invalid("NUL inside XDR string"));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| invalid("XDR config string is not UTF-8"))?
            .to_owned();
        if self
            .take((4 - length % 4) % 4)?
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(invalid("nonzero XDR string padding"));
        }
        Ok(text)
    }
    fn list(&mut self, depth: usize, budget: &mut usize) -> Result<NvList, ParseError> {
        if depth > MAX_DEPTH || self.word()? != 0 || self.word()? & !3 != 0 {
            return Err(invalid("unsupported nvlist version, flags or nesting"));
        }
        let mut fields = BTreeMap::new();
        loop {
            let length =
                usize::try_from(self.word()?).map_err(|_| invalid("nvpair length overflow"))?;
            let decoded = self.word()?;
            if length == 0 && decoded == 0 {
                return Ok(NvList { fields });
            }
            if length < 24
                || !length.is_multiple_of(4)
                || !(16..=8 * 1024 * 1024).contains(&decoded)
            {
                return Err(invalid("invalid nvpair encoded or decoded size"));
            }
            *budget = budget
                .checked_sub(1)
                .ok_or_else(|| invalid("nvlist item budget exceeded"))?;
            let bytes = self.take(length - 8)?;
            let mut pair = Cursor { bytes, at: 0 };
            let name = pair.string()?;
            if name.is_empty() {
                return Err(invalid("empty nvpair name"));
            }
            let kind = pair.word()?;
            let elements = pair.word()?;
            let limit = if matches!(kind, 10 | 26) {
                MAX_BYTE_ARRAY
            } else {
                MAX_ITEMS
            };
            if elements as usize > limit {
                return Err(invalid("nvpair element budget exceeded"));
            }
            let value = match (kind, elements) {
                (1, 0) => Value::Boolean(true),
                (21, 1) => {
                    let value = pair.word()?;
                    if value > 1 {
                        return Err(invalid("invalid nvpair boolean"));
                    }
                    Value::Boolean(value == 1)
                }
                (6, 1) => Value::Unsigned32(pair.word()?),
                (8, 1) => Value::Unsigned(pair.wide()?),
                (9, 1) => Value::String(pair.string()?),
                (10, count) => {
                    // DATA_TYPE_BYTE_ARRAY uses xdr_opaque: unlike numeric
                    // arrays, it has no repeated count before the bytes.
                    let count = count as usize;
                    let bytes = pair.take(count)?.to_vec();
                    if pair
                        .take((4 - count % 4) % 4)?
                        .iter()
                        .any(|byte| *byte != 0)
                    {
                        return Err(invalid("nonzero XDR byte-array padding"));
                    }
                    Value::Bytes(bytes)
                }
                (26, count) => {
                    if count != 0 && pair.word()? != count {
                        return Err(invalid("XDR uint8 array counts disagree"));
                    }
                    let mut bytes = Vec::new();
                    for _ in 0..count {
                        let value = pair.word()?;
                        // Accept the native xdr_char representations from
                        // signed- and unsigned-char architectures, with no
                        // truncation of other out-of-range integers.
                        if value > 255 && value < 0xffff_ff80 {
                            return Err(invalid("XDR uint8 array value exceeds one byte"));
                        }
                        bytes.push(value.to_be_bytes()[3]);
                    }
                    Value::UnsignedBytes(bytes)
                }
                (19, 1) => Value::List(pair.list(depth + 1, budget)?),
                (20, count) => {
                    if count as usize > *budget {
                        return Err(invalid("nvlist array exceeds remaining work budget"));
                    }
                    *budget -= count as usize;
                    let mut lists = Vec::new();
                    for _ in 0..count {
                        lists.push(pair.list(depth + 1, budget)?);
                    }
                    Value::Lists(lists)
                }
                (14 | 16, count) => {
                    if count != 0 && pair.word()? != count {
                        return Err(invalid("XDR array counts disagree"));
                    }
                    let mut values = Vec::new();
                    for _ in 0..count {
                        values.push(if kind == 16 {
                            pair.wide()?
                        } else {
                            u64::from(pair.word()?)
                        });
                    }
                    Value::UnsignedArray(values)
                }
                (1 | 6 | 8 | 9 | 19 | 21, _) => {
                    return Err(invalid("scalar nvpair has invalid element count"));
                }
                _ => {
                    let bytes = pair.take(pair.bytes.len() - pair.at)?.to_vec();
                    Value::Opaque {
                        kind,
                        elements,
                        bytes,
                    }
                }
            };
            if pair.at != pair.bytes.len() || fields.insert(name, value).is_some() {
                return Err(invalid("nvpair span mismatch or duplicate name"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn string(value: &str) -> Vec<u8> {
        let mut out = (value.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(value.as_bytes());
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }
    fn pair(name: &str, kind: u32, count: u32, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 8];
        bytes.extend_from_slice(&string(name));
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes.extend_from_slice(value);
        let length = bytes.len() as u32;
        bytes[..4].copy_from_slice(&length.to_be_bytes());
        bytes[4..8].copy_from_slice(&64_u32.to_be_bytes());
        bytes
    }
    fn nested(pairs: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0, 0, 0, 0, 0, 0, 0, 1];
        for pair in pairs {
            bytes.extend_from_slice(pair);
        }
        bytes.extend_from_slice(&[0; 8]);
        bytes
    }
    fn packed(pairs: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![1, 1, 0, 0];
        bytes.extend_from_slice(&nested(pairs));
        bytes
    }
    #[test]
    fn native_scalar_nested_and_array_fields() {
        let tree = nested(&[
            pair("type", 9, 1, &string("file")),
            pair("ashift", 8, 1, &12_u64.to_be_bytes()),
        ]);
        let mut array = 2_u32.to_be_bytes().to_vec();
        array.extend_from_slice(&42_u64.to_be_bytes());
        array.extend_from_slice(&99_u64.to_be_bytes());
        let raw = packed(&[
            pair("pool_guid", 8, 1, &123_u64.to_be_bytes()),
            pair("vdev_tree", 19, 1, &tree),
            pair("children", 20, 1, &tree),
            pair("stats", 16, 2, &array),
        ]);
        let list = NvList::parse(&raw).unwrap();
        assert_eq!(list.unsigned("pool_guid"), Some(123));
        assert_eq!(list.list("vdev_tree").unwrap().text("type"), Some("file"));
        assert_eq!(list.list("vdev_tree").unwrap().unsigned("ashift"), Some(12));
        assert_eq!(list.fields["stats"], Value::UnsignedArray(vec![42, 99]));
        let mut wrong_endian = raw;
        wrong_endian[1] = 0;
        assert_eq!(NvList::parse(&wrong_endian).unwrap(), list); // XDR remains big-endian.
    }
    #[test]
    fn truncation_counts_lengths_and_duplicate_keys_fail() {
        let value = pair("guid", 8, 1, &123_u64.to_be_bytes());
        let raw = packed(std::slice::from_ref(&value));
        for end in 0..raw.len() {
            assert!(NvList::parse(&raw[..end]).is_err(), "{end}");
        }
        assert!(NvList::parse(&packed(&[value.clone(), value])).is_err());
        assert!(NvList::parse(&packed(&[pair("guid", 8, 2, &[0; 8])])).is_err());
        for offset in [12, 16, 20] {
            let mut bad = raw.clone();
            bad[offset..offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            assert!(NvList::parse(&bad).is_err());
        }
        let mut bad = raw.clone();
        bad[0] = 0;
        assert!(NvList::parse(&bad).is_err());
        let mut bad = raw;
        bad[4] = 1;
        assert!(NvList::parse(&bad).is_err());
    }

    #[test]
    fn unsigned_scalar_width_survives_decode_and_reencode() {
        // Build wire pairs independently of the encoder: UINT32 and UINT64
        // must remain distinct even when they contain the same numeric value.
        let raw = packed(&[
            pair("narrow", 6, 1, &u32::MAX.to_be_bytes()),
            pair("wide", 8, 1, &u64::from(u32::MAX).to_be_bytes()),
        ]);
        let list = NvList::parse_exact(&raw).unwrap();
        assert_eq!(list.fields["narrow"], Value::Unsigned32(u32::MAX));
        assert_eq!(list.fields["wide"], Value::Unsigned(u64::from(u32::MAX)));
        assert_eq!(list.unsigned("narrow"), Some(u64::from(u32::MAX)));
        assert_eq!(list.unsigned("wide"), Some(u64::from(u32::MAX)));
        assert_eq!(list.uint64("narrow"), None);
        assert_eq!(list.uint64("wide"), Some(u64::from(u32::MAX)));
        assert_eq!(list.uint64("missing"), None);

        let encoded = list.encode_xdr().unwrap();
        assert_eq!(NvList::parse_exact(&encoded).unwrap(), list);
        // The first pair has a six-byte name padded to eight bytes. Inspect
        // the actual kind/count/value words, not just our round-trip parser.
        assert_eq!(&encoded[32..36], &6_u32.to_be_bytes());
        assert_eq!(&encoded[36..40], &1_u32.to_be_bytes());
        assert_eq!(&encoded[40..44], &u32::MAX.to_be_bytes());
        // Native decoded storage uses an eight-byte-aligned value allocation.
        assert_eq!(&encoded[16..20], &32_u32.to_be_bytes());
    }
    #[test]
    fn nested_lists_cannot_escape_pair_spans_or_depth_budget() {
        let mut child = nested(&[]);
        for _ in 0..18 {
            child = nested(&[pair("child", 19, 1, &child)]);
        }
        assert!(NvList::parse(&packed(&[pair("tree", 19, 1, &child)])).is_err());
        let truncated = nested(&[])[..8].to_vec();
        assert!(
            NvList::parse(&packed(&[
                pair("tree", 19, 1, &truncated),
                pair("guid", 8, 1, &[0; 8])
            ]))
            .is_err()
        );
        assert!(NvList::parse(&packed(&[pair("flag", 21, 1, &2_u32.to_be_bytes())])).is_err());
    }

    #[test]
    fn native_uint8_array_wire_vector_preserves_type_counts_and_high_bytes() {
        // OpenZFS nvpair.c + kernel spl-xdr.c: UINT8_ARRAY uses a repeated
        // array count and one zero-extended XDR word per byte. The 44-byte
        // encoded pair occupies 32 decoded bytes, independently of XDR size.
        let raw = [
            1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 44, 0, 0, 0, 32, 0, 0, 0, 1, b'k', 0, 0,
            0, 0, 0, 0, 26, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 0, 128, 0, 0,
            0, 255, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let decoded = NvList::parse_exact(&raw).unwrap();
        assert_eq!(
            decoded.fields["k"],
            Value::UnsignedBytes(vec![0, 127, 128, 255])
        );
        assert_eq!(decoded.encode_xdr().unwrap(), raw);
        for end in 0..raw.len() {
            assert!(NvList::parse_exact(&raw[..end]).is_err(), "{end}");
        }
        let mut bad_count = raw;
        bad_count[39] = 3;
        assert!(NvList::parse_exact(&bad_count).is_err());
        let mut bad_value = raw;
        bad_value[52..56].copy_from_slice(&256_u32.to_be_bytes());
        assert!(NvList::parse_exact(&bad_value).is_err());

        // Some userspace XDR implementations sign-extend xdr_char. Preserve
        // those bytes on input, then normalize output for the kernel decoder.
        let mut userspace = raw;
        userspace[48..52].copy_from_slice(&(-128_i32).to_be_bytes());
        userspace[52..56].copy_from_slice(&(-1_i32).to_be_bytes());
        assert_eq!(NvList::parse_exact(&userspace).unwrap(), decoded);
        let empty = NvList {
            fields: BTreeMap::from([("k".to_owned(), Value::UnsignedBytes(Vec::new()))]),
        };
        assert_eq!(
            NvList::parse_exact(&empty.encode_xdr().unwrap()).unwrap(),
            empty
        );
    }

    #[test]
    fn native_decoded_sizes_follow_nvlist_structures_not_nested_wire_lengths() {
        let child = NvList {
            fields: BTreeMap::from([(
                "long_child_value".to_owned(),
                Value::Bytes(vec![0x8d; 256]),
            )]),
        };
        for (value, expected_decoded) in [
            (Value::Boolean(false), 32_u32),
            (Value::List(child.clone()), 48),
            (Value::Lists(Vec::new()), 24),
            (Value::Lists(vec![child.clone()]), 56),
            (Value::Lists(vec![child.clone(), child]), 88),
        ] {
            let nvl = NvList {
                fields: BTreeMap::from([("k".to_owned(), value)]),
            };
            let encoded = nvl.encode_xdr().unwrap();
            // Native nvpair header16 + aligned name8, then bool8, nvlist_t24,
            // or count * (pointer8 + nvlist_t24), irrespective of child bytes.
            assert_eq!(
                u32::from_be_bytes(encoded[16..20].try_into().unwrap()),
                expected_decoded
            );
            assert_eq!(NvList::parse_exact(&encoded).unwrap(), nvl);
        }
    }

    #[test]
    fn native_byte_array_golden_is_opaque_and_preserves_binary_bytes() {
        // OpenZFS nvs_xdr_nvp_op: eight name bytes, type 10, three opaque
        // bytes and one pad byte. The native decoded nvpair occupies 40 bytes.
        let raw = [
            1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 32, 0, 0, 0, 40, 0, 0, 0, 8, b'u', b's',
            b'e', b'r', b'.', b'b', b'i', b'n', 0, 0, 0, 10, 0, 0, 0, 3, 0, 255, 65, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ];
        assert_eq!(
            NvList::parse_exact(&raw).unwrap().fields["user.bin"],
            Value::Bytes(vec![0, 255, 65])
        );
        for end in 0..raw.len() {
            assert!(NvList::parse_exact(&raw[..end]).is_err(), "{end}");
        }
        let mut bad = raw;
        bad[43] = 1;
        assert!(NvList::parse_exact(&bad).is_err());
        let mut bad = raw;
        bad[39] = 8;
        assert!(NvList::parse_exact(&bad).is_err());
    }

    #[test]
    fn byte_array_budget_is_bytes_and_exact_values_reject_tails() {
        for size in [0, 8193, MAX_BYTE_ARRAY] {
            let mut bytes = vec![0x9b; size];
            bytes.resize(size.next_multiple_of(4), 0);
            let raw = packed(&[pair("user.value", 10, size as u32, &bytes)]);
            let decoded = NvList::parse_exact(&raw).unwrap();
            assert_eq!(decoded.fields["user.value"], Value::Bytes(vec![0x9b; size]));
            let mut padded = raw;
            padded.extend_from_slice(&[0; 8]);
            assert_eq!(NvList::parse(&padded).unwrap(), decoded);
            assert!(NvList::parse_exact(&padded).is_err());
        }
        let oversized = vec![0; (MAX_BYTE_ARRAY + 1).next_multiple_of(4)];
        assert!(
            NvList::parse_exact(&packed(&[pair(
                "user.large",
                10,
                (MAX_BYTE_ARRAY + 1) as u32,
                &oversized
            )]))
            .is_err()
        );
        assert!(NvList::parse_exact(&packed(&[pair("numeric", 14, 8193, &[])])).is_err());
    }
}
