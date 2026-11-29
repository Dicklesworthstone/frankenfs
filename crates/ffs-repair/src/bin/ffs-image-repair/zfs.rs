//! Native membership and checkpoint selection for offline ZFS protection.

use super::{ExtractedNativeSet, StorageSetMemberSpec, checked_slice_len};
use ffs_error::{FfsError, Result};
use ffs_ondisk::zfs::nvlist::{NvList, Value};
use ffs_ondisk::zfs::{
    DATA_OFFSET, LABEL_CONFIG_BYTES, LABEL_CONFIG_OFFSET, UBERBLOCK_RING_BYTES,
    UBERBLOCK_RING_OFFSET, Uberblock, label_offsets, uberblock_bytes, verify_label_checksum,
};
use ffs_repair::sidecar::{MemberRole, NativeCommitBinding, StorageSetTopology};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

#[derive(Debug, PartialEq, Eq)]
struct Top {
    id: u64,
    guid: u64,
    kind: String,
    ashift: u8,
    asize: u64,
    tree: NvList,
    member_bytes: u64,
    children: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
struct Member {
    pool: u64,
    leaf: u64,
    version: u64,
    txg: u64,
    top_count: u64,
    state: u64,
    read_features: Option<NvList>,
    top: Top,
}

fn format_error(detail: &str) -> FfsError {
    FfsError::Format(format!("ZFS protection: {detail}"))
}

fn number(list: &NvList, key: &str) -> Result<u64> {
    list.unsigned(key)
        .ok_or_else(|| format_error(&format!("missing native {key}")))
}

fn guid(list: &NvList, key: &str) -> Result<u64> {
    let value = number(list, key)?;
    if value == 0 {
        return Err(format_error(&format!("zero native {key}")));
    }
    Ok(value)
}

fn normal_vdev(tree: &NvList) -> bool {
    [
        "is_log",
        "is_spare",
        "not_present",
        "offline",
        "faulted",
        "removed",
        "removing",
        "degraded",
        "unspare",
        "is_hole",
        "resilver_txg",
        "rebuild_txg",
        "resilver_defer",
    ]
    .iter()
    .all(|&key| {
        matches!(
            tree.fields.get(key),
            None | Some(Value::Unsigned(0) | Value::Unsigned32(0))
        )
    })
}

impl Member {
    fn from_config(config: &NvList) -> Result<Self> {
        let tree = config
            .list("vdev_tree")
            .ok_or_else(|| format_error("missing vdev_tree"))?;
        let kind = tree
            .text("type")
            .ok_or_else(|| format_error("missing vdev type"))?;
        let version = number(config, "version")?;
        let txg = number(config, "txg")?;
        let state = number(config, "state")?;
        if state > 1
            || txg == 0
            || (!(1..=28).contains(&version) && version != 5000)
            || config.fields.contains_key("hole_array")
        {
            return Err(format_error(
                "uninitialized or unsupported pool configuration",
            ));
        }
        let read_features = config.list("features_for_read").cloned();
        if version == 5000 && read_features.is_none() {
            return Err(format_error("missing native read-feature catalog"));
        }
        let leaf = guid(config, "guid")?;
        let top_guid = guid(tree, "guid")?;
        if top_guid != guid(config, "top_guid")? {
            return Err(format_error("top GUID disagrees with the vdev tree"));
        }
        if !normal_vdev(tree) || tree.fields.contains_key("allocation_bias") {
            return Err(format_error(
                "separate log or allocation-class vdev requires native split-device protection",
            ));
        }
        let children = match (kind, tree.fields.get("children")) {
            ("disk" | "file", None) if leaf == top_guid => vec![leaf],
            ("mirror" | "raidz" | "draid", Some(Value::Lists(children))) if children.len() >= 2 => {
                let mut members = Vec::with_capacity(children.len());
                for (index, child) in children.iter().enumerate() {
                    if !normal_vdev(child)
                        || !matches!(child.text("type"), Some("disk" | "file"))
                        || child.fields.contains_key("children")
                        || usize::try_from(number(child, "id")?).ok() != Some(index)
                    {
                        return Err(format_error("invalid physical child type or slot"));
                    }
                    members.push(guid(child, "guid")?);
                }
                if !members.contains(&leaf) {
                    return Err(format_error("member GUID is absent from its vdev tree"));
                }
                members
            }
            _ => {
                return Err(format_error(
                    "unsupported or inconsistent physical vdev tree",
                ));
            }
        };
        let ashift =
            u8::try_from(number(tree, "ashift")?).map_err(|_| format_error("invalid ashift"))?;
        uberblock_bytes(ashift).map_err(|err| format_error(&err.to_string()))?;
        let asize = number(tree, "asize")?;
        if asize == 0 || !asize.is_multiple_of(1_u64 << ashift) {
            return Err(format_error("invalid top-level allocation size"));
        }
        let parity = tree.unsigned("nparity");
        if matches!(kind, "raidz" | "draid")
            && !parity.is_some_and(|n| (1..=3).contains(&n) && (n as usize) < children.len())
        {
            return Err(format_error("invalid native parity or column count"));
        }
        let sector = 1_u64 << ashift;
        let width = match kind {
            "raidz" => {
                // A changing RAIDZ layout needs per-generation import authority.
                // Seal a stable pool only; do not combine old and new column maps.
                if tree.fields.contains_key("raidz_expanding") {
                    return Err(format_error(
                        "complete RAIDZ expansion before offline protection",
                    ));
                }
                if let Some(history) = tree.fields.get("raidz_expand_txgs") {
                    let Value::UnsignedArray(epochs) = history else {
                        return Err(format_error("invalid RAIDZ expansion history"));
                    };
                    if epochs.len() + parity.unwrap_or(0) as usize >= children.len()
                        || epochs.first() == Some(&0)
                        || epochs.windows(2).any(|w| w[0] >= w[1])
                        || epochs.last().is_some_and(|epoch| *epoch > txg)
                    {
                        return Err(format_error("invalid RAIDZ expansion history"));
                    }
                }
                children.len()
            }
            "draid" => {
                let as_usize =
                    |n| usize::try_from(n).map_err(|_| format_error("dRAID geometry overflow"));
                let cfg = ffs_ondisk::zfs::draid::DraidConfig::new(
                    children.len(),
                    as_usize(number(tree, "draid_ndata")?)?,
                    as_usize(number(tree, "nparity")?)?,
                    as_usize(tree.unsigned("draid_nspares").unwrap_or(0))?,
                    as_usize(number(tree, "draid_ngroups")?)?,
                    ashift,
                )
                .map_err(|err| format_error(&err.to_string()))?;
                cfg.ndisks()
            }
            _ => 1,
        };
        let member_bytes = (asize / sector).div_ceil(width as u64) * sector;
        Ok(Self {
            pool: guid(config, "pool_guid")?,
            leaf,
            version,
            txg,
            state,
            read_features,
            top_count: number(config, "vdev_children")?,
            top: Top {
                id: number(tree, "id")?,
                guid: top_guid,
                kind: kind.to_owned(),
                ashift,
                asize,
                tree: tree.clone(),
                member_bytes,
                children,
            },
        })
    }
}

/// Every configured slot and physical leaf must appear exactly once, even when
/// the pool could be read degraded. Parity protection covers the entire set.
fn verified_guid_sum(members: &[Member]) -> Result<u64> {
    let first = members
        .first()
        .ok_or_else(|| format_error("empty storage set"))?;
    let mut tops = BTreeMap::new();
    let mut supplied = BTreeSet::new();
    for member in members {
        if member.pool != first.pool
            || member.version != first.version
            || member.state != first.state
            || member.read_features != first.read_features
            || member.top_count != first.top_count
            || member.top.id >= first.top_count
            || !supplied.insert(member.leaf)
        {
            return Err(format_error(
                "inconsistent pool, top-level slot count, or duplicate leaf",
            ));
        }
        if let Some(other) = tops.insert(member.top.id, (member.txg, &member.top))
            && other != (member.txg, &member.top)
        {
            return Err(format_error(
                "labels disagree on their shared top-level vdev",
            ));
        }
    }
    if usize::try_from(first.top_count).ok() != Some(tops.len()) {
        return Err(format_error("a required top-level vdev is missing"));
    }
    let mut identities = BTreeSet::from([first.pool]);
    let mut expected = BTreeSet::new();
    for (_, top) in tops.into_values() {
        if !identities.insert(top.guid) {
            return Err(format_error(
                "top-level GUID aliases another native identity",
            ));
        }
        for &child in &top.children {
            if !expected.insert(child) || (top.children.len() > 1 && !identities.insert(child)) {
                return Err(format_error("duplicate or aliased physical leaf GUID"));
            }
        }
    }
    if supplied != expected {
        return Err(format_error(
            "supply every physical child of every top-level vdev",
        ));
    }
    Ok(identities.into_iter().fold(0_u64, u64::wrapping_add))
}

fn read_label(
    file: &mut File,
    base: u64,
    offsets: [u64; 4],
    buf: &mut [u8],
) -> Result<Option<Member>> {
    let mut selected: Option<Member> = None;
    for offset in offsets {
        let config_offset = offset + LABEL_CONFIG_OFFSET;
        file.seek(SeekFrom::Start(base + config_offset))?;
        if file.read_exact(buf).is_err() || verify_label_checksum(buf, config_offset).is_err() {
            continue;
        }
        let config =
            NvList::parse(&buf[..buf.len() - 40]).map_err(|err| format_error(&err.to_string()))?;
        let member = Member::from_config(&config)?;
        if selected.as_ref().is_some_and(|old| old != &member) {
            return Err(format_error(
                "valid label copies disagree; seal a stable native configuration",
            ));
        }
        selected = Some(member);
    }
    Ok(selected)
}

pub(super) fn extract(specs: &mut [StorageSetMemberSpec]) -> Result<Option<ExtractedNativeSet>> {
    let mut files = Vec::new();
    let mut members = Vec::new();
    let mut config = vec![0; LABEL_CONFIG_BYTES];
    for spec in specs.iter() {
        if spec.role != MemberRole::Data {
            return Err(format_error(
                "separate log and special devices require native split-device protection",
            ));
        }
        let mut file = File::open(&spec.image_path)?;
        let len = checked_slice_len(file.metadata()?.len(), spec.offset, spec.length)?;
        let selected = match label_offsets(len) {
            Ok(offsets) => read_label(&mut file, spec.offset, offsets, &mut config)?
                .map(|member| (offsets, member)),
            Err(_) => None,
        };
        let Some((offsets, member)) = selected else {
            if specs.len() == 1 {
                return Ok(None);
            }
            return Err(format_error(
                "every supplied member requires a checksum-valid label",
            ));
        };
        // The third label is the end of the physical allocation area.
        if member.top.member_bytes > offsets[2] - DATA_OFFSET {
            return Err(format_error(
                "top-level allocation exceeds the supplied leaf",
            ));
        }
        files.push((file, spec.offset, offsets));
        members.push(member);
    }
    let guid_sum = verified_guid_sum(&members)?;
    let first = &members[0];
    let config_txg = members.iter().map(|m| m.txg).max().unwrap_or(first.txg);
    let mut candidates = Vec::new();
    let mut ring = vec![0; UBERBLOCK_RING_BYTES];
    for ((mut file, base, offsets), member) in files.into_iter().zip(&members) {
        let slot_bytes =
            uberblock_bytes(member.top.ashift).map_err(|err| format_error(&err.to_string()))?;
        for offset in offsets {
            let ring_offset = offset + UBERBLOCK_RING_OFFSET;
            file.seek(SeekFrom::Start(base + ring_offset))?;
            if file.read_exact(&mut ring).is_err() {
                continue;
            }
            for (slot, raw) in ring.chunks_exact(slot_bytes).enumerate() {
                let offset = ring_offset + (slot * slot_bytes) as u64;
                if let Ok(ub) = Uberblock::parse(raw, offset)
                    && ub.guid_sum == guid_sum
                    && ub.version == first.version
                    && ub.txg != 0
                    && ub.txg >= config_txg
                {
                    candidates.push((slot, ub));
                }
            }
        }
    }
    candidates.sort_by(|(_, a), (_, b)| (b.txg, b.timestamp).cmp(&(a.txg, a.timestamp)));
    for pair in candidates.windows(2) {
        let a = &pair[0].1;
        let b = &pair[1].1;
        if a.txg == b.txg
            && (a.root != b.root
                || (a.timestamp == b.timestamp
                    && (a.checkpoint_txg != b.checkpoint_txg
                        || a.raidz_reflow_info != b.raidz_reflow_info)))
        {
            return Err(format_error(
                "checksum-valid uberblocks conflict within one TXG",
            ));
        }
    }
    let (slot, ub) = candidates
        .into_iter()
        .next()
        .ok_or_else(|| format_error("no uberblock matches the complete pool configuration"))?;
    if ub.raidz_reflow_info != 0 {
        let history = first.top.tree.fields.get("raidz_expand_txgs");
        let reflow = ffs_ondisk::zfs::raidz::expand::RaidzReflowInfo::decode(ub.raidz_reflow_info)
            .map_err(|err| format_error(&err.to_string()))?;
        if first.top_count != 1
            || first.top.kind != "raidz"
            || !matches!(history, Some(Value::UnsignedArray(epochs)) if !epochs.is_empty())
            || reflow.use_scratch()
        {
            return Err(format_error(
                "uberblock requires an unverified RAIDZ reflow layout",
            ));
        }
    }
    let topology_hint = if first.top_count == 1 && members.len() == 1 {
        StorageSetTopology::ZfsSingleLeaf
    } else if first.top_count == 1 && first.top.kind == "mirror" {
        StorageSetTopology::ZfsMirror {
            width: u8::try_from(members.len())
                .map_err(|_| format_error("mirror width overflow"))?,
        }
    } else {
        StorageSetTopology::ZfsMultiMemberReadOnly {
            vdev_children: u32::try_from(first.top_count)
                .map_err(|_| format_error("vdev count overflow"))?,
            member_count: u32::try_from(members.len())
                .map_err(|_| format_error("member count overflow"))?,
        }
    };
    let binding = NativeCommitBinding::Zfs {
        pool_guid: first.pool,
        top_guid: first.top.guid,
        member_guids: members.iter().map(|m| m.leaf).collect(),
        guid_sum,
        version: first.version,
        ashift: first.top.ashift,
        asize: first.top.asize,
        label_txg: config_txg,
        committed_txg: ub.txg,
        published_slot: u32::try_from(slot).map_err(|_| format_error("uberblock slot overflow"))?,
        root_bp_blake3: *blake3::hash(format!("{:?}", ub.root).as_bytes()).as_bytes(),
        generation: ub.txg,
        operation_digest: [0; 32],
    };
    for (spec, member) in specs.iter_mut().zip(members) {
        spec.native_member_id = [0; 16];
        spec.native_member_id[..8].copy_from_slice(&member.leaf.to_le_bytes());
    }
    Ok(Some(ExtractedNativeSet {
        binding,
        topology_hint: Some(topology_hint),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ffs_ondisk::zfs::{BlockPointer, Dva, Endian, RegularBlockSpec, stamp_label_checksum};
    use std::os::unix::fs::FileExt;
    use std::path::Path;

    fn list(fields: impl IntoIterator<Item = (&'static str, Value)>) -> NvList {
        NvList {
            fields: fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        }
    }

    fn label(id: u64, top: u64, guids: &[u64], leaf: u64, count: u64) -> NvList {
        let mut tree = list([
            ("id", Value::Unsigned(id)),
            ("guid", Value::Unsigned(top)),
            ("ashift", Value::Unsigned(12)),
            ("asize", Value::Unsigned(1024 * 1024)),
            (
                "type",
                Value::String(if guids.len() == 1 { "file" } else { "mirror" }.into()),
            ),
        ]);
        if guids.len() > 1 {
            let children = guids
                .iter()
                .enumerate()
                .map(|(id, guid)| {
                    list([
                        ("id", Value::Unsigned(id as u64)),
                        ("guid", Value::Unsigned(*guid)),
                        ("type", Value::String("file".into())),
                    ])
                })
                .collect();
            tree.fields
                .insert("children".into(), Value::Lists(children));
        }
        list([
            ("pool_guid", Value::Unsigned(7)),
            ("state", Value::Unsigned(1)),
            ("features_for_read", Value::List(list([]))),
            ("version", Value::Unsigned(5000)),
            ("txg", Value::Unsigned(8)),
            ("vdev_children", Value::Unsigned(count)),
            ("guid", Value::Unsigned(leaf)),
            ("top_guid", Value::Unsigned(top)),
            ("vdev_tree", Value::List(tree)),
        ])
    }

    fn image(
        dir: &Path,
        leaf: u64,
        config: &NvList,
        slots: &[(u64, u64, u64)],
    ) -> StorageSetMemberSpec {
        let path = dir.join(leaf.to_string());
        let length = 8 * 1024 * 1024;
        let base = 32768;
        let file = File::create(&path).unwrap();
        file.set_len(base + length + 4096).unwrap();
        let offsets = label_offsets(length).unwrap();
        let config_at = offsets[1] + LABEL_CONFIG_OFFSET;
        let xdr = config.encode_xdr().unwrap();
        let mut buf = vec![0; LABEL_CONFIG_BYTES];
        buf[..xdr.len()].copy_from_slice(&xdr);
        stamp_label_checksum(&mut buf, config_at, Endian::Little).unwrap();
        file.write_all_at(&buf, base + config_at).unwrap();
        for (slot, &(txg, guid_sum, root_offset)) in slots.iter().enumerate() {
            let root = BlockPointer::new_regular(&RegularBlockSpec {
                dvas: &[Dva {
                    vdev: 0,
                    offset: root_offset,
                    allocated_bytes: 4096,
                    gang: false,
                }],
                logical_bytes: 4096,
                physical: &[0; 4096],
                compression: 2,
                checksum_type: 7,
                object_type: 11,
                level: 0,
                payload_order: Endian::Little,
                birth: 1,
                fill: 1,
            })
            .unwrap();
            let ub = Uberblock {
                order: Endian::Little,
                version: 5000,
                txg,
                guid_sum,
                timestamp: txg + slot as u64,
                root,
                checkpoint_txg: 0,
                raidz_reflow_info: 0,
            };
            // A good ring may survive next to an unreadable config.
            let at = offsets[2] + UBERBLOCK_RING_OFFSET + slot as u64 * 4096;
            file.write_all_at(&ub.encode(4096, at).unwrap(), base + at)
                .unwrap();
        }
        StorageSetMemberSpec {
            role: MemberRole::Data,
            image_path: path,
            sidecar_path: dir.join(format!("{leaf}.rq")),
            native_member_id: [0; 16],
            offset: base,
            length: Some(length),
        }
    }

    #[test]
    fn striped_mirror_requires_every_native_guid_and_picks_matching_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        // A two-way mirror striped with a standalone file. Count the latter
        // exactly once, even though its top and leaf share a GUID.
        let sum = 7 + 11 + 21 + 22 + 31;
        let slots = [(7, sum, 4096), (9, sum, 4096), (15, sum + 1, 8192)];
        let left = image(tmp.path(), 21, &label(0, 11, &[21, 22], 21, 2), &slots);
        let right = image(tmp.path(), 22, &label(0, 11, &[21, 22], 22, 2), &slots);
        let disk = image(tmp.path(), 31, &label(1, 31, &[31], 31, 2), &slots);
        for mut set in [
            vec![left.clone(), right.clone()],
            vec![disk.clone(), left.clone()],
            vec![left.clone(), left.clone(), disk.clone()],
        ] {
            assert!(extract(&mut set).is_err());
            assert!(set.iter().all(|m| m.native_member_id == [0; 16]));
        }
        let mut all = [disk, right, left];
        let bound = extract(&mut all).unwrap().unwrap();
        assert!(
            matches!(bound.binding, NativeCommitBinding::Zfs { committed_txg: 9, guid_sum, .. } if guid_sum == sum)
        );
        assert_eq!(
            bound.topology_hint,
            Some(StorageSetTopology::ZfsMultiMemberReadOnly {
                vdev_children: 2,
                member_count: 3
            })
        );
        assert_eq!(&all[0].native_member_id[..8], &31_u64.to_le_bytes());
    }

    #[test]
    fn parity_groups_bind_all_columns_and_refuse_short_devices() {
        let tmp = tempfile::tempdir().unwrap();
        let guids = [21, 22, 23, 24];
        let sum = 7 + 11 + guids.iter().sum::<u64>();
        for kind in ["raidz", "draid"] {
            let make = |asize: u64| {
                guids
                    .iter()
                    .map(|&leaf| {
                        let mut config = label(0, 11, &guids, leaf, 1);
                        let Value::List(tree) = config.fields.get_mut("vdev_tree").unwrap() else {
                            unreachable!()
                        };
                        tree.fields
                            .insert("type".into(), Value::String(kind.into()));
                        tree.fields.insert("asize".into(), Value::Unsigned(asize));
                        tree.fields.insert("nparity".into(), Value::Unsigned(1));
                        if kind == "draid" {
                            tree.fields.insert("draid_ndata".into(), Value::Unsigned(1));
                            tree.fields
                                .insert("draid_ngroups".into(), Value::Unsigned(2));
                        }
                        image(tmp.path(), leaf, &config, &[(9, sum, 4096)])
                    })
                    .collect::<Vec<_>>()
            };
            let mut members = make(4 * 1024 * 1024);
            assert!(matches!(
                extract(&mut members).unwrap().unwrap().binding,
                NativeCommitBinding::Zfs {
                    committed_txg: 9,
                    ..
                }
            ));
            assert!(extract(&mut members[..3]).is_err());
            assert!(extract(&mut make(32 * 1024 * 1024)).is_err());
        }
    }

    #[test]
    fn disagreeing_valid_label_copies_do_not_publish_member_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let config = label(0, 31, &[31], 31, 1);
        let mut member = image(tmp.path(), 31, &config, &[(9, 38, 4096)]);
        let mut changed = config;
        changed.fields.insert("txg".into(), Value::Unsigned(9));
        let data = changed.encode_xdr().unwrap();
        let mut buf = vec![0; LABEL_CONFIG_BYTES];
        buf[..data.len()].copy_from_slice(&data);
        stamp_label_checksum(&mut buf, LABEL_CONFIG_OFFSET, Endian::Little).unwrap();
        let file = File::options()
            .write(true)
            .open(&member.image_path)
            .unwrap();
        file.write_all_at(&buf, member.offset + LABEL_CONFIG_OFFSET)
            .unwrap();
        assert!(extract(std::slice::from_mut(&mut member)).is_err());
        assert_eq!(member.native_member_id, [0; 16]);
    }

    #[test]
    fn refuse_divergent_roots_stale_rings_and_invented_members() {
        let tmp = tempfile::tempdir().unwrap();
        let sum = 7 + 31;
        let single = label(0, 31, &[31], 31, 1);
        for slots in [
            vec![(9, sum, 4096), (9, sum, 8192)],
            vec![(7, sum, 4096)],
            vec![(12, sum + 1, 4096)],
        ] {
            let mut only = [image(tmp.path(), 31, &single, &slots)];
            assert!(extract(&mut only).is_err());
            assert_eq!(only[0].native_member_id, [0; 16]);
        }
        for config in [
            label(0, 11, &[21, 22], 0, 1),
            label(0, 11, &[21, 22], 23, 1),
        ] {
            let mut only = [image(tmp.path(), 23, &config, &[])];
            assert!(extract(&mut only).is_err());
        }
        let mut only = [image(
            tmp.path(),
            31,
            &single,
            &[(8, sum, 4096), (8, sum, 8192), (9, sum, 4096)],
        )];
        assert!(extract(&mut only).is_err());
    }
}
