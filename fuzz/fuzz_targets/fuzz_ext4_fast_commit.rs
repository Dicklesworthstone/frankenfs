#![no_main]

use ffs_error::FfsError;
use ffs_journal::{FcDelRange, FcDentry, FcExtentRange, FcOperation, replay_fast_commit};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 4096;
const MAX_NAME_LEN: usize = 255;

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn next_u8(&mut self) -> u8 {
        let byte = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos = self.pos.saturating_add(1);
        byte
    }

    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes([
            self.next_u8(),
            self.next_u8(),
            self.next_u8(),
            self.next_u8(),
        ])
    }

    fn next_u16(&mut self) -> u16 {
        u16::from_le_bytes([self.next_u8(), self.next_u8()])
    }
}

fn build_fc_tag(tag_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut tag = Vec::with_capacity(4 + payload.len());
    tag.extend_from_slice(&tag_type.to_le_bytes());
    let payload_len = u16::try_from(payload.len()).expect("fuzz payload length fits u16");
    tag.extend_from_slice(&payload_len.to_le_bytes());
    tag.extend_from_slice(payload);
    tag
}

/// Appends the TAIL that commits `tags`: the cycle's number, the raw crc32c
/// from 0 over every tag before it and its own header and number, and then
/// `padding` bytes that fill the block.
fn seal(mut tags: Vec<u8>, tid: u32, padding: usize) -> Vec<u8> {
    let mut payload = tid.to_le_bytes().to_vec();
    payload.resize(8 + padding, 0xA5);
    let tail = tags.len();
    tags.extend(build_fc_tag(8, &payload));
    let crc = !crc32c::crc32c_append(!0, &tags[..tail + 8]);
    tags[tail + 8..tail + 12].copy_from_slice(&crc.to_le_bytes());
    tags
}

fn build_dentry_payload(cursor: &mut ByteCursor<'_>, boundary: bool) -> (Vec<u8>, FcDentry) {
    let parent_ino = cursor.next_u32();
    let ino = cursor.next_u32();
    let name_len = if boundary {
        MAX_NAME_LEN
    } else {
        1 + usize::from(cursor.next_u8()) % MAX_NAME_LEN
    };
    let name: Vec<_> = (0..name_len).map(|_| cursor.next_u8()).collect();
    let mut payload = Vec::with_capacity(8 + name.len());
    payload.extend_from_slice(&parent_ino.to_le_bytes());
    payload.extend_from_slice(&ino.to_le_bytes());
    payload.extend_from_slice(&name);
    (
        payload,
        FcDentry {
            parent_ino,
            ino,
            name,
        },
    )
}

fn build_extent_payload(cursor: &mut ByteCursor<'_>, boundary: bool) -> (Vec<u8>, FcExtentRange) {
    let ino = cursor.next_u32();
    let logical_block = cursor.next_u32();
    let ee_len = if boundary {
        u16::MAX
    } else {
        cursor.next_u16().max(1)
    };
    let high = if boundary {
        u16::MAX
    } else {
        cursor.next_u16()
    };
    let low = cursor.next_u32();
    let unwritten = ee_len > 32768;
    let range = FcExtentRange {
        ino,
        logical_block,
        len: u32::from(if unwritten { ee_len - 32768 } else { ee_len }),
        physical_block: (u64::from(high) << 32) | u64::from(low),
        unwritten,
    };
    let mut payload = Vec::with_capacity(16);
    payload.extend_from_slice(&range.ino.to_le_bytes());
    payload.extend_from_slice(&range.logical_block.to_le_bytes());
    payload.extend_from_slice(&ee_len.to_le_bytes());
    payload.extend_from_slice(&high.to_le_bytes());
    payload.extend_from_slice(&low.to_le_bytes());
    (payload, range)
}

fn build_del_range_payload(cursor: &mut ByteCursor<'_>) -> (Vec<u8>, FcDelRange) {
    let range = FcDelRange {
        ino: cursor.next_u32(),
        logical_block: cursor.next_u32(),
        len: cursor.next_u32(),
    };
    let mut payload = Vec::with_capacity(12);
    payload.extend_from_slice(&range.ino.to_le_bytes());
    payload.extend_from_slice(&range.logical_block.to_le_bytes());
    payload.extend_from_slice(&range.len.to_le_bytes());
    (payload, range)
}

/// A HEAD and one operation, still without the TAIL that commits them.
fn build_structured_commit(
    data: &[u8],
    operation_selector: u8,
    inode_size: u16,
    boundary: bool,
) -> (Vec<u8>, FcOperation, u32) {
    let mut cursor = ByteCursor::new(data);
    let tid = cursor.next_u32();
    let mut stream = Vec::new();
    let mut head_payload = vec![0; 4];
    head_payload.extend_from_slice(&tid.to_le_bytes());
    stream.extend(build_fc_tag(9, &head_payload));

    let expected = match operation_selector {
        0 => {
            let ino = cursor.next_u32();
            let body_len = if boundary {
                usize::from(inode_size)
            } else {
                128
            };
            let body: Vec<_> = (0..body_len).map(|_| cursor.next_u8()).collect();
            let mut payload = ino.to_le_bytes().to_vec();
            payload.extend_from_slice(&body);
            stream.extend(build_fc_tag(6, &payload));
            FcOperation::InodeUpdate(ino, body)
        }
        1 => {
            let (payload, range) = build_extent_payload(&mut cursor, boundary);
            stream.extend(build_fc_tag(1, &payload));
            FcOperation::AddRange(range)
        }
        2 => {
            let (payload, range) = build_del_range_payload(&mut cursor);
            stream.extend(build_fc_tag(2, &payload));
            FcOperation::DelRange(range)
        }
        3 => {
            let (payload, dentry) = build_dentry_payload(&mut cursor, boundary);
            stream.extend(build_fc_tag(3, &payload));
            FcOperation::Create(dentry)
        }
        4 => {
            let (payload, dentry) = build_dentry_payload(&mut cursor, boundary);
            stream.extend(build_fc_tag(4, &payload));
            FcOperation::Link(dentry)
        }
        _ => {
            let (payload, dentry) = build_dentry_payload(&mut cursor, boundary);
            stream.extend(build_fc_tag(5, &payload));
            FcOperation::Unlink(dentry)
        }
    };

    (stream, expected, tid)
}

fn assert_clean_structured_commit(
    stream: &[u8],
    expected: &FcOperation,
    tid: u32,
    inode_size: u16,
) {
    let result = replay_fast_commit(stream, MAX_INPUT_BYTES, inode_size)
        .expect("structured fast-commit stream replays");
    assert_eq!(result.transactions_found, 1);
    assert_eq!(result.last_tid, tid);
    assert_eq!(result.blocks_scanned, 1);
    assert_eq!(result.incomplete_transactions, 0);
    assert!(!result.fallback_required);
    assert_eq!(result.operations.as_slice(), std::slice::from_ref(expected));
}

fn assert_structured_padding_oracles(
    tags: &[u8],
    expected: &FcOperation,
    tid: u32,
    inode_size: u16,
) {
    let stream = seal(tags.to_vec(), tid, 0);
    // What follows the last TAIL is not committed, whatever it is: nothing, or
    // what a cut write or an earlier cycle left there.
    for follows in [&[0_u8; 32][..], &[0xAB, 0xCD, 0xEF], &[0xA5; 64]] {
        let mut followed = stream.clone();
        followed.extend_from_slice(follows);
        assert_clean_structured_commit(&followed, expected, tid, inode_size);
    }

    // Insert an actual PAD TLV after the 12-byte HEAD record. Its contents
    // must not change the operation or commit metadata.
    let mut tag_padded = tags[..12].to_vec();
    tag_padded.extend(build_fc_tag(7, &[0xA5; 17]));
    tag_padded.extend_from_slice(&tags[12..]);
    assert_clean_structured_commit(&seal(tag_padded, tid, 0), expected, tid, inode_size);

    // TAIL has an eight-byte minimum, unlike the fixed-size HEAD. Extra
    // bytes inside its declared payload are valid block-filling padding.
    for padding in [1, 32, 255] {
        let padded_tail = seal(tags.to_vec(), tid, padding);
        assert_clean_structured_commit(&padded_tail, expected, tid, inode_size);
    }
}

fn assert_malformed_tlv_lengths(inode_size: u16) {
    // A known record with a bad length is corruption when a valid TAIL commits
    // it, and the end of the stream when none does.
    for (tag, lengths) in [
        (9, vec![7, 9]),
        (8, vec![0, 7]),
        (1, vec![15, 17]),
        (2, vec![11, 13]),
        (3, vec![8, 264]),
        (4, vec![8, 264]),
        (5, vec![8, 264]),
        (6, vec![4, 131, usize::from(inode_size) + 5]),
    ] {
        for len in lengths {
            let mut stream = build_fc_tag(9, &[0; 8]);
            stream.extend(build_fc_tag(tag, &vec![0; len]));
            assert_commits_nothing(&stream, inode_size);
            assert!(
                matches!(
                    replay_fast_commit(&seal(stream, 0, 0), MAX_INPUT_BYTES, inode_size),
                    Err(FfsError::Corruption { .. })
                ),
                "complete tag {tag} with payload length {len} must be corruption"
            );
        }
    }
}

/// One transaction that no TAIL commits: none of it is replayed, and the mount
/// goes on without it.
fn assert_commits_nothing(stream: &[u8], inode_size: u16) {
    let result = replay_fast_commit(stream, MAX_INPUT_BYTES, inode_size)
        .expect("a cut transaction ends the stream");
    assert!(result.operations.is_empty());
    assert_eq!(result.transactions_found, 0);
    assert!(!result.fallback_required);
}

fn assert_torn_transaction_commits_nothing(tags: &[u8], tid: u32, inode_size: u16) {
    assert_commits_nothing(tags, inode_size);
    // A part of the TAIL is missing, a bit has changed, or it belongs to
    // another cycle.
    let sealed = seal(tags.to_vec(), tid, 0);
    assert_commits_nothing(&sealed[..sealed.len() - 1], inode_size);
    let mut changed = sealed;
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_commits_nothing(&changed, inode_size);
    assert_commits_nothing(&seal(tags.to_vec(), tid.wrapping_add(1), 0), inode_size);
}

fn assert_arbitrary_replay_determinism(data: &[u8], inode_size: u16) {
    let first = replay_fast_commit(data, MAX_INPUT_BYTES, inode_size);
    let second = replay_fast_commit(data, MAX_INPUT_BYTES, inode_size);
    assert_eq!(
        first.is_ok(),
        second.is_ok(),
        "fast-commit replay changed success/error classification for identical input"
    );

    match (first, second) {
        (Ok(first), Ok(second)) => {
            assert_eq!(
                first, second,
                "fast-commit replay should be deterministic for successful parses"
            );

            // Only the first transaction of a cycle has a HEAD, and only that is
            // counted as scanned.
            assert!(
                first.transactions_found == 0 || first.blocks_scanned > 0,
                "nothing is committed before the first HEAD"
            );
            assert!(
                first.incomplete_transactions <= first.blocks_scanned,
                "a transaction is discarded only at the next HEAD or at the end"
            );
            assert!(
                first.operations.is_empty() || first.transactions_found > 0,
                "replayed operations require at least one committed transaction"
            );

            if first.transactions_found == 0 {
                assert_eq!(
                    first.last_tid, 0,
                    "without a committed transaction there must be no replayed tid"
                );
                assert!(
                    first.operations.is_empty(),
                    "operations should only be committed after a valid TAIL tag"
                );
            }
        }
        (Err(first), Err(second)) => {
            assert_eq!(
                first.to_string(),
                second.to_string(),
                "fast-commit replay should deterministically reject the same malformed input"
            );
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => {}
    };
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    // Even empty smoke input exercises all six operations and both supported
    // inode-size boundaries. This is parser evidence, not kernel CRC/TID or
    // crash-recovery certification.
    for inode_size in [128, 256] {
        for selector in 0..6 {
            for boundary in [false, true] {
                let (tags, expected, tid) =
                    build_structured_commit(data, selector, inode_size, boundary);
                assert_structured_padding_oracles(&tags, &expected, tid, inode_size);
                assert_torn_transaction_commits_nothing(&tags, tid, inode_size);
            }
        }
        assert_malformed_tlv_lengths(inode_size);
        assert_arbitrary_replay_determinism(data, inode_size);
        // ee_len=32768 is written, while 32769 is unwritten length one.
        // Keep both sides of this non-bitmask boundary in every smoke run.
        for encoded_len in [32768_u16, 32769] {
            let mut extent_seed = [0xFF; 20];
            extent_seed[12..14].copy_from_slice(&encoded_len.to_le_bytes());
            let (tags, expected, tid) = build_structured_commit(&extent_seed, 1, inode_size, false);
            assert_clean_structured_commit(&seal(tags, tid, 0), &expected, tid, inode_size);
        }
    }
});
