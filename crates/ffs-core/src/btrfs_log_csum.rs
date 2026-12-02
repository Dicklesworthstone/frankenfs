//! Native tree-log checksums replace sectors, which can split a packed checksum item.

use crate::{BtrfsCsumItems, BtrfsKey, BtrfsLeafEntry, FfsError};
use ffs_btrfs::{BTRFS_EXTENT_CSUM_OBJECTID, BTRFS_ITEM_EXTENT_CSUM};

fn checksum_end(offset: u64, bytes: usize, sector: u64, width: usize) -> Result<u64, FfsError> {
    let fail = || FfsError::Corruption {
        block: offset,
        detail: "invalid btrfs checksum item range in tree-log recovery".into(),
    };
    if sector == 0 || !offset.is_multiple_of(sector) || bytes == 0 || !bytes.is_multiple_of(width) {
        return Err(fail());
    }
    u64::try_from(bytes / width)
        .ok()
        .and_then(|count| count.checked_mul(sector))
        .and_then(|length| offset.checked_add(length))
        .ok_or_else(fail)
}

pub(super) struct LoggedChecksums<'a> {
    /// (native item, exclusive end of its sector range), sorted by bytenr.
    pub(super) items: Vec<(&'a BtrfsLeafEntry, u64)>,
    sector: u64,
    width: usize,
}

impl<'a> LoggedChecksums<'a> {
    pub(super) fn new(
        log: &'a [BtrfsLeafEntry],
        sectorsize: u32,
        csum_type: u16,
    ) -> Result<Self, FfsError> {
        let sector = u64::from(sectorsize);
        let width = ffs_btrfs::btrfs_data_csum_size(csum_type).ok_or_else(|| {
            FfsError::UnsupportedFeature(format!("unknown btrfs checksum type {csum_type}"))
        })?;
        let mut items = Vec::new();
        for entry in log
            .iter()
            .filter(|entry| entry.key.objectid == BTRFS_EXTENT_CSUM_OBJECTID)
        {
            if entry.key.item_type != BTRFS_ITEM_EXTENT_CSUM {
                return Err(FfsError::Corruption {
                    block: entry.key.offset,
                    detail: "invalid key in the btrfs tree-log checksum namespace".into(),
                });
            }
            let end = checksum_end(entry.key.offset, entry.data.len(), sector, width)?;
            items.push((entry, end));
        }
        items.sort_unstable_by_key(|(entry, _)| entry.key.offset);
        if let Some(pair) = items
            .windows(2)
            .find(|pair| pair[0].1 > pair[1].0.key.offset)
        {
            return Err(FfsError::Corruption {
                block: pair[1].0.key.offset,
                detail: "overlapping btrfs tree-log checksum items".into(),
            });
        }
        Ok(Self {
            items,
            sector,
            width,
        })
    }

    /// Preserve committed prefixes and suffixes outside each logged sector range.
    /// In particular a short logged item at an existing key cannot hide its tail.
    pub(super) fn overlay(&self, committed: BtrfsCsumItems) -> Result<BtrfsCsumItems, FfsError> {
        if self.items.is_empty() {
            return Ok(committed);
        }
        let mut merged = Vec::with_capacity(committed.len() + self.items.len());
        for (key, data) in committed {
            if key.objectid != BTRFS_EXTENT_CSUM_OBJECTID || key.item_type != BTRFS_ITEM_EXTENT_CSUM
            {
                merged.push((key, data));
                continue;
            }
            let start = key.offset;
            let end = checksum_end(start, data.len(), self.sector, self.width)?;
            let first = self.items.partition_point(|(_, log_end)| *log_end <= start);
            let overlap = &self.items[first..];
            if overlap
                .first()
                .is_none_or(|(entry, _)| entry.key.offset >= end)
            {
                merged.push((key, data));
                continue;
            }
            // Both endpoints are within this native item's checked range, so
            // the packed byte indices are bounded by data.len().
            let index = |offset: u64| {
                usize::try_from((offset - start) / self.sector)
                    .expect("sector count is bounded by the original payload")
                    * self.width
            };
            let mut cursor = start;
            for &(entry, log_end) in overlap
                .iter()
                .take_while(|(entry, _)| entry.key.offset < end)
            {
                if entry.key.offset > cursor {
                    merged.push((
                        BtrfsKey {
                            offset: cursor,
                            ..key
                        },
                        data[index(cursor)..index(entry.key.offset)].to_vec(),
                    ));
                }
                cursor = log_end;
            }
            if cursor < end {
                merged.push((
                    BtrfsKey {
                        offset: cursor,
                        ..key
                    },
                    data[index(cursor)..].to_vec(),
                ));
            }
        }
        merged.extend(
            self.items
                .iter()
                .map(|(entry, _)| (entry.key, entry.data.clone())),
        );
        merged.sort_unstable_by_key(|(key, _)| key.offset);
        Ok(merged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(first: u64, sectors: &[u8], width: usize) -> BtrfsLeafEntry {
        BtrfsLeafEntry {
            key: BtrfsKey {
                objectid: BTRFS_EXTENT_CSUM_OBJECTID,
                item_type: BTRFS_ITEM_EXTENT_CSUM,
                offset: first * 4096,
            },
            data: sectors
                .iter()
                .flat_map(|&value| std::iter::repeat_n(value, width))
                .collect(),
        }
    }

    #[test]
    fn log_replaces_only_covered_sectors_across_packed_items() {
        for (algorithm, width) in [(0, 4), (1, 8), (2, 32), (3, 32)] {
            let base = [item(1, &[1, 2, 3, 4, 5], width), item(6, &[6, 7, 8], width)];
            let log = [
                item(9, &[19], width),
                item(2, &[12], width),
                item(5, &[15, 16], width),
            ];
            let view = LoggedChecksums::new(&log, 4096, algorithm)
                .unwrap()
                .overlay(
                    base.into_iter()
                        .map(|entry| (entry.key, entry.data))
                        .collect(),
                )
                .unwrap();
            for (i, value) in [1, 12, 3, 4, 15, 16, 7, 8, 19].into_iter().enumerate() {
                let address = (i as u64 + 1) * 4096;
                assert_eq!(
                    ffs_btrfs::lookup_data_block_csum(&view, address, 4096, width),
                    Some(&vec![value; width][..])
                );
            }
            assert!(ffs_btrfs::lookup_data_block_csum(&view, 10 * 4096, 4096, width).is_none());
        }
    }

    #[test]
    fn reject_conflicting_partial_and_misaligned_log_checksums() {
        let mut entry = item(2, &[7, 8], 4);
        assert!(LoggedChecksums::new(&[entry.clone(), item(3, &[9], 4)], 4096, 0).is_err());
        entry.key.offset += 1;
        assert!(LoggedChecksums::new(&[entry.clone()], 4096, 0).is_err());
        entry.key.offset -= 1;
        entry.data.pop();
        assert!(LoggedChecksums::new(&[entry], 4096, 0).is_err());
    }
}
