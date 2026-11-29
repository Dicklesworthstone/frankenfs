use super::*;

fn put16(raw: &mut [u8], at: usize, value: u16, order: Endian) {
    let bytes = match order {
        Endian::Little => value.to_le_bytes(),
        Endian::Big => value.to_be_bytes(),
    };
    raw[at..at + 2].copy_from_slice(&bytes);
}
fn legacy(order: Endian, mode: u64, size: u64) -> Vec<u8> {
    let mut raw = vec![0; 264];
    for (at, value) in [
        (0, u64::MAX),
        (8, 999_999_999),
        (16, 1_700_000_000),
        (24, 123),
        (64, 77),
        (72, mode),
        (80, size),
        (88, 2),
        (96, 2),
        (128, 1000),
        (136, 100),
    ] {
        raw[at..at + 8].copy_from_slice(&order.encode(value));
    }
    raw
}
fn entry(name: &str, width: u8, values: Vec<u64>) -> Entry {
    Entry {
        name: name.as_bytes().to_vec(),
        integer_bytes: width,
        values,
        collision: 0,
    }
}
fn registration(name: &str, id: u16, length: u16, swap: u8) -> Entry {
    entry(
        name,
        8,
        vec![u64::from(id) | (u64::from(swap) << 16) | (u64::from(length) << 24)],
    )
}
fn attributes(order: Endian, mode: u64, size: u64) -> Vec<(u16, Vec<u8>)> {
    let raw = legacy(order, mode, size);
    // Deliberately not enum/legacy order; field offsets are independent inputs.
    [
        (6, 80, 8),
        (3, 48, 16),
        (0, 0, 16),
        (12, 128, 8),
        (13, 136, 8),
        (5, 72, 8),
        (2, 32, 16),
        (4, 64, 8),
        (8, 96, 8),
        (1, 16, 16),
        (11, 120, 8),
        (7, 88, 8),
    ]
    .into_iter()
    .map(|(id, at, len)| (id, raw[at..at + len].to_vec()))
    .collect()
}
fn layout(id: u16, attrs: &[(u16, Vec<u8>)]) -> Entry {
    entry(
        &id.to_string(),
        2,
        attrs.iter().map(|(id, _)| u64::from(*id)).collect(),
    )
}
fn packed(id: u16, attrs: &[(u16, Vec<u8>)], variables: &[u16], order: Endian) -> Vec<u8> {
    let lengths: Vec<_> = attrs
        .iter()
        .filter(|(id, _)| variables.contains(id))
        .map(|(_, bytes)| bytes.len())
        .collect();
    let header = (6 + lengths.len() * 2).div_ceil(8) * 8;
    let mut raw = vec![0; header];
    raw[..4].copy_from_slice(match order {
        Endian::Little => &[0x5a, 0x50, 0x2f, 0],
        Endian::Big => &[0, 0x2f, 0x50, 0x5a],
    });
    put16(&mut raw, 4, id | ((header as u16 / 8) << 10), order);
    for (i, length) in lengths.iter().enumerate() {
        put16(&mut raw, 6 + i * 2, *length as u16, order);
    }
    for (_, bytes) in attrs {
        raw.extend_from_slice(bytes);
        raw.resize(raw.len().div_ceil(8) * 8, 0xCC); // Padding is not an attribute.
    }
    raw
}

#[test]
fn legacy_reclamation_ownership_retains_native_references_and_checks_bounds() {
    for order in [Endian::Little, Endian::Big] {
        let mut raw = legacy(order, 0o100_640, 17);
        assert_eq!(
            ReclamationOwnership::legacy(&raw, order).unwrap(),
            ReclamationOwnership {
                xattr_directory: 0,
                external_acl_object: 0,
                project_id: 0,
            }
        );
        raw[104..112].copy_from_slice(&order.encode(42));
        raw[176..184].copy_from_slice(&order.encode(0x0001_0203));
        assert_eq!(
            ReclamationOwnership::legacy(&raw, order).unwrap(),
            ReclamationOwnership {
                xattr_directory: 42,
                external_acl_object: 0x0001_0203,
                project_id: 0,
            }
        );
        for length in [0, 104, 176, 183, 263] {
            assert!(ReclamationOwnership::legacy(&raw[..length], order).is_err());
        }
        raw[176..184].copy_from_slice(&order.encode(OBJECT_LIMIT));
        assert!(ReclamationOwnership::legacy(&raw, order).is_err());
        raw[176..184].copy_from_slice(&order.encode(0));
        raw[104..112].copy_from_slice(&order.encode(OBJECT_LIMIT));
        assert!(ReclamationOwnership::legacy(&raw, order).is_err());
    }
}

#[test]
fn sa_reclamation_ownership_uses_each_buffer_byte_order_and_native_layout() {
    for (bonus_order, spill_order) in [(Endian::Little, Endian::Big), (Endian::Big, Endian::Little)]
    {
        let bonus_attrs = vec![
            (42, bonus_order.encode(9001).to_vec()),
            (9, bonus_order.encode(73).to_vec()),
        ];
        let mut acl = vec![0; 88];
        acl[..8].copy_from_slice(&spill_order.encode(0x0001_0203));
        let spill_attrs = vec![(15, acl)];
        let registry = SaRegistry::from_zaps(
            &[registration("ZPL_PROJID", 42, 8, 0)],
            &[layout(2, &bonus_attrs), layout(3, &spill_attrs)],
        )
        .unwrap();
        let bonus = packed(2, &bonus_attrs, &[], bonus_order);
        let spill = packed(3, &spill_attrs, &[], spill_order);
        let decoded = registry.decode(&bonus, Some(&spill)).unwrap();
        assert_eq!(
            decoded.reclamation_ownership().unwrap(),
            ReclamationOwnership {
                xattr_directory: 73,
                external_acl_object: 0x0001_0203,
                project_id: 9001,
            }
        );

        let mut invalid_acl = vec![0; 88];
        invalid_acl[..8].copy_from_slice(&spill_order.encode(OBJECT_LIMIT));
        let spill = packed(3, &[(15, invalid_acl)], &[], spill_order);
        assert!(
            registry
                .decode(&bonus, Some(&spill))
                .unwrap()
                .reclamation_ownership()
                .is_err()
        );
    }
}

#[test]
fn sa_reclamation_ownership_defaults_absent_fields_but_rejects_mistyped_project_ids() {
    let empty_registry = SaRegistry::from_zaps(&[], &[]).unwrap();
    let empty = empty_registry
        .decode(&packed(1, &[], &[], Endian::Little), None)
        .unwrap();
    assert_eq!(
        empty.reclamation_ownership().unwrap(),
        ReclamationOwnership {
            xattr_directory: 0,
            external_acl_object: 0,
            project_id: 0,
        }
    );
    for (length, swap) in [(4, 1), (16, 0), (8, 3)] {
        let attrs = vec![(42, vec![0; usize::from(length)])];
        let registry = SaRegistry::from_zaps(
            &[registration("ZPL_PROJID", 42, length, swap)],
            &[layout(2, &attrs)],
        )
        .unwrap();
        assert!(
            registry
                .decode(&packed(2, &attrs, &[], Endian::Little), None)
                .unwrap()
                .reclamation_ownership()
                .is_err()
        );
    }
}

#[test]
fn legacy_metadata_retains_native_times_ids_and_inline_links_in_both_orders() {
    for order in [Endian::Little, Endian::Big] {
        let raw = legacy(order, 0o100_640, 17);
        let value = Metadata::legacy(&raw, order).unwrap();
        assert_eq!(
            (
                value.kind,
                value.mode,
                value.size,
                value.parent,
                value.links
            ),
            (Kind::Regular, 0o100_640, 17, 2, 2)
        );
        assert_eq!((value.uid, value.gid, value.generation), (1000, 100, 77));
        assert_eq!(
            value.times[0],
            Timestamp {
                seconds: -1,
                nanos: 999_999_999
            }
        );
        assert_eq!(
            value.times[1],
            Timestamp {
                seconds: 1_700_000_000,
                nanos: 123
            }
        );
        let mut link = legacy(order, 0o120_777, 7);
        assert!(
            Metadata::legacy(&link, order)
                .unwrap()
                .inline_symlink
                .is_none()
        );
        link.extend_from_slice(b"../file");
        assert_eq!(
            Metadata::legacy(&link, order)
                .unwrap()
                .inline_symlink
                .unwrap(),
            b"../file"
        );
    }
}
#[test]
fn legacy_special_metadata_preserves_native_rdev_across_updates() {
    for order in [Endian::Little, Endian::Big] {
        for (mode, kind) in [
            (0o010_640, Kind::Fifo),
            (0o020_640, Kind::CharDevice),
            (0o060_640, Kind::BlockDevice),
            (0o140_640, Kind::Socket),
        ] {
            for rdev in [0, 0x0010_0003, 0x0081_2345, u64::MAX] {
                let mut raw = legacy(order, mode, 0);
                raw[112..120].copy_from_slice(&order.encode(rdev));
                raw[104..112].copy_from_slice(&order.encode(42));
                let mut metadata = Metadata::legacy(&raw, order).unwrap();
                assert_eq!((metadata.kind, metadata.rdev), (kind, rdev));
                metadata.mode = (mode & !0o777) | 0o600;
                let encoded = metadata.encode_legacy(Some(&raw), order).unwrap();
                assert_eq!(Metadata::legacy(&encoded, order).unwrap(), metadata);
                assert_eq!(&encoded[104..120], &raw[104..120]);
            }
        }
    }
}

#[test]
fn sa_device_metadata_requires_native_rdev_and_preserves_its_buffer_order() {
    for (bonus_order, spill_order) in [(Endian::Little, Endian::Big), (Endian::Big, Endian::Little)]
    {
        for mode in [0o020_640, 0o060_640] {
            let bonus_attrs = attributes(bonus_order, mode, 0);
            let spill_attrs = [(10, spill_order.encode(0x0081_2345).to_vec())];
            let registry =
                SaRegistry::from_zaps(&[], &[layout(2, &bonus_attrs), layout(3, &spill_attrs)])
                    .unwrap();
            let bonus = packed(2, &bonus_attrs, &[], bonus_order);
            let spill = packed(3, &spill_attrs, &[], spill_order);
            assert!(registry.decode(&bonus, None).unwrap().metadata().is_err());
            let mut metadata = registry
                .decode(&bonus, Some(&spill))
                .unwrap()
                .metadata()
                .unwrap();
            assert_eq!(metadata.rdev, 0x0081_2345);
            metadata.times[0].seconds += 1;
            let (updated_bonus, updated_spill) = registry
                .encode_updated_bonus_and_spill(&bonus, Some(&spill), &metadata)
                .unwrap();
            let updated = registry
                .decode(&updated_bonus, updated_spill.as_deref())
                .unwrap();
            assert_eq!(updated.metadata().unwrap(), metadata);
            assert_eq!(updated_spill.unwrap(), spill);

            for (length, swap) in [(4, 0), (16, 0), (8, 3)] {
                let mut mistyped = registry.decode(&bonus, Some(&spill)).unwrap();
                let value = mistyped.values.get_mut(b"ZPL_RDEV".as_slice()).unwrap();
                value.bytes.resize(length, 0);
                value.swap = swap;
                assert!(mistyped.metadata().is_err());
            }
        }
        // RDEV is not required for ordinary files, FIFOs or sockets.
        for mode in [0o100_640, 0o010_640, 0o140_640] {
            let attrs = attributes(bonus_order, mode, 0);
            let registry = SaRegistry::from_zaps(&[], &[layout(2, &attrs)]).unwrap();
            assert_eq!(
                registry
                    .decode(&packed(2, &attrs, &[], bonus_order), None)
                    .unwrap()
                    .metadata()
                    .unwrap()
                    .rdev,
                0
            );
        }
    }
}

#[test]
fn legacy_malformed_fields_and_truncation_never_publish_metadata() {
    for end in 0..264 {
        assert!(Metadata::legacy(&vec![0; end], Endian::Little).is_err());
    }
    let raw = legacy(Endian::Little, 0o100_600, 1);
    for (at, value) in [
        (8, 1_000_000_000_u64),
        (64, 0),
        (72, 0o030_000),
        (72, 0x1_8000),
        (88, 0),
        (88, 1 << 48),
    ] {
        let mut bad = raw.clone();
        bad[at..at + 8].copy_from_slice(&value.to_le_bytes());
        assert!(
            Metadata::legacy(&bad, Endian::Little).is_err(),
            "{at} {value}"
        );
    }
}
#[test]
fn native_directory_tags_do_not_become_part_of_object_identity() {
    assert_eq!(
        directory_reference((8 << 60) | 0x0385).unwrap(),
        (901, Some(Kind::Regular))
    );
    assert_eq!(directory_reference(901).unwrap(), (901, None));
    for value in [0, 8 << 60, (1 << 48) | 0x0385, (3 << 60) | 0x0385] {
        assert!(directory_reference(value).is_err());
    }
}
#[test]
fn sa_reordered_layout_and_dynamic_registration_decode_without_fixed_offsets() {
    for order in [Endian::Little, Endian::Big] {
        let mut attrs = attributes(order, 0o120_777, 7);
        attrs.insert(1, (47, b"../file".to_vec()));
        attrs.insert(2, (300, vec![9, 8, 7]));
        let registry = SaRegistry::from_zaps(
            &[
                registration("ZPL_SYMLINK", 47, 0, 3),
                registration("application:bytes", 300, 0, 3),
            ],
            &[layout(42, &attrs)],
        )
        .unwrap();
        let bytes = packed(42, &attrs, &[47, 300], order);
        assert_eq!(word16(&bytes, 4, order).unwrap() >> 10, 2); // Two lengths require 16-byte header.
        let value = registry.decode(&bytes, None).unwrap().metadata().unwrap();
        assert_eq!(value.inline_symlink.unwrap(), b"../file");
        assert_eq!(
            (
                value.size,
                value.uid,
                value.generation,
                value.times[0].seconds
            ),
            (7, 1000, 77, -1)
        );
    }
}
#[test]
fn bonus_and_spill_use_independent_layouts_and_value_byte_orders() {
    let bonus_attrs = attributes(Endian::Little, 0o100_640, 17);
    let spill_attrs = attributes(Endian::Big, 0o100_640, 17);
    let registry = SaRegistry::from_zaps(
        &[],
        &[layout(2, &bonus_attrs[..5]), layout(3, &spill_attrs[5..])],
    )
    .unwrap();
    let bonus = packed(2, &bonus_attrs[..5], &[], Endian::Little);
    let spill = packed(3, &spill_attrs[5..], &[], Endian::Big);
    let value = registry
        .decode(&bonus, Some(&spill))
        .unwrap()
        .metadata()
        .unwrap();
    assert_eq!(
        value,
        Metadata::legacy(&legacy(Endian::Little, 0o100_640, 17), Endian::Little).unwrap()
    );
    assert!(registry.decode(&bonus, Some(&bonus)).is_err());
    assert!(registry.decode(&bonus, None).unwrap().metadata().is_err());
}

#[test]
fn project_accounting_owner_requires_a_scalar_and_preserves_native_byte_order() {
    for order in [Endian::Little, Endian::Big] {
        let core = attributes(order, 0o100_640, 17);
        let project = vec![(47, order.encode(0x1234_5678_90ab_cdef).to_vec())];
        let registry = SaRegistry::from_zaps(
            &[registration("ZPL_PROJID", 47, 8, 0)],
            &[layout(2, &core), layout(3, &project)],
        )
        .unwrap();
        let bonus = packed(2, &core, &[], order);
        let project_bytes = packed(3, &project, &[], order);
        assert_eq!(
            registry.decode(&bonus, None).unwrap().project_id().unwrap(),
            0
        );
        let mut flagged = core.clone();
        flagged.iter_mut().find(|(id, _)| *id == 11).unwrap().1 =
            order.encode(0x0000_8000_0000_0000).to_vec();
        let missing_project = packed(2, &flagged, &[], order);
        assert!(
            registry
                .decode(&missing_project, None)
                .unwrap()
                .project_id()
                .is_err()
        );
        for (bonus, spill) in [
            (project_bytes.as_slice(), None),
            (bonus.as_slice(), Some(project_bytes.as_slice())),
        ] {
            assert_eq!(
                registry.decode(bonus, spill).unwrap().project_id().unwrap(),
                0x1234_5678_90ab_cdef
            );
        }
        for (length, swap) in [(16, 0), (8, 3)] {
            let malformed = vec![(47, vec![0_u8; usize::from(length)])];
            let registry = SaRegistry::from_zaps(
                &[registration("ZPL_PROJID", 47, length, swap)],
                &[layout(3, &malformed)],
            )
            .unwrap();
            let bytes = packed(3, &malformed, &[], order);
            assert!(registry.decode(&bytes, None).unwrap().project_id().is_err());
        }
    }
}

#[test]
fn explicit_project_creation_builds_complete_metadata_without_parent_storage_owners() {
    for order in [Endian::Little, Endian::Big] {
        let mut core = attributes(order, 0o040_755, 2);
        let mtime = core.remove(core.iter().position(|(id, _)| *id == 1).unwrap());
        core.iter_mut().find(|(id, _)| *id == 11).unwrap().1 =
            order.encode(0x0000_c000_0000_0000).to_vec();
        core.push((9, order.encode(73).to_vec()));
        let mut external_acl = vec![0_u8; 88];
        external_acl[..8].copy_from_slice(&order.encode(99));
        core.push((15, external_acl));
        core.push((48, vec![0xab; 32]));
        let spill = [mtime, (47, order.encode(42).to_vec())];
        let mut registrations = vec![
            registration("ZPL_PROJID", 47, 8, 0),
            registration("ZPL_SCANSTAMP", 48, 32, 2),
        ];
        let mut layouts = vec![layout(2, &core), layout(3, &spill)];
        let mut registry = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
        let parent_bonus = packed(2, &core, &[], order);
        let parent_spill = packed(3, &spill, &[], order);
        let original_parent = parent_bonus.clone();
        let mut child = registry
            .decode(&parent_bonus, Some(&parent_spill))
            .unwrap()
            .metadata()
            .unwrap();
        child.kind = Kind::Regular;
        child.mode = 0o100_640;
        child.size = 0;
        child.links = 1;
        child.parent = 17;
        child.generation = 81;
        // The encoder must supply PROJID even when the caller only carries
        // the requested inheritance policy. Parent owners are never copied.
        child.flags = 0x0000_4000_0000_0000;
        let bonus = registry
            .encode_new_with_project(
                &mut registrations,
                &mut layouts,
                &parent_bonus,
                &child,
                Some(42),
            )
            .unwrap();
        let persisted_registry = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
        let decoded = persisted_registry.decode(&bonus, None).unwrap();
        child.flags |= 0x0000_8000_0000_0000;
        assert_eq!(decoded.metadata().unwrap(), child);
        assert_eq!(decoded.project_id().unwrap(), 42);
        // Independent of our registry decoder: OpenZFS zfs-2.3.0
        // zpl_get_file_info uses these fixed offsets from sys/zfs_sa.h.
        let header_bytes = usize::from(word16(&bonus, 4, order).unwrap() >> 10) * 8;
        for (offset, expected) in [
            (16, child.generation),
            (24, child.uid),
            (32, child.gid),
            (48, child.flags),
            (128, 42),
        ] {
            assert_eq!(order.u64(&bonus, header_bytes + offset).unwrap(), expected);
        }
        assert_eq!(
            decoded.reclamation_ownership().unwrap(),
            ReclamationOwnership {
                xattr_directory: 0,
                external_acl_object: 0,
                project_id: 42,
            }
        );
        assert!(!decoded.values.contains_key(b"ZPL_SCANSTAMP".as_slice()));
        assert!(!decoded.values.contains_key(b"ZPL_ZNODE_ACL".as_slice()));
        assert!(decoded.values.contains_key(b"ZPL_DACL_ACES".as_slice()));
        assert_eq!(parent_bonus, original_parent);
        assert_eq!(
            persisted_registry
                .decode(&parent_bonus, Some(&parent_spill))
                .unwrap()
                .reclamation_ownership()
                .unwrap(),
            ReclamationOwnership {
                xattr_directory: 73,
                external_acl_object: 99,
                project_id: 42,
            }
        );
    }
}

#[test]
fn explicit_project_creation_rejects_mistyped_registration_and_symlink_ownership() {
    let order = Endian::Little;
    let core = attributes(order, 0o040_755, 2);
    let bonus = packed(2, &core, &[], order);
    for (length, swap) in [(16, 0), (8, 3)] {
        let mut registrations = vec![registration("ZPL_PROJID", 47, length, swap)];
        let mut layouts = vec![layout(2, &core)];
        let mut registry = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
        let metadata = registry.decode(&bonus, None).unwrap().metadata().unwrap();
        assert!(
            registry
                .encode_new_with_project(
                    &mut registrations,
                    &mut layouts,
                    &bonus,
                    &metadata,
                    Some(42),
                )
                .is_err()
        );
    }
    let mut registrations = Vec::new();
    let mut layouts = vec![layout(2, &core)];
    let mut registry = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
    let mut link = registry.decode(&bonus, None).unwrap().metadata().unwrap();
    link.kind = Kind::Symlink;
    link.mode = 0o120_777;
    link.size = 3;
    link.inline_symlink = Some(b"dst".to_vec());
    assert!(
        registry
            .encode_new_with_project(&mut registrations, &mut layouts, &bonus, &link, Some(42),)
            .is_err()
    );
}

#[test]
fn invalid_registrations_layouts_and_ambiguous_catalogs_are_refused() {
    for entries in [
        vec![registration("ZPL_SIZE", 17, 8, 0)],
        vec![registration("other", 6, 8, 0)],
        vec![registration("other", 17, 8, 9)],
        vec![
            registration("other", 17, 8, 0),
            registration("other", 18, 8, 0),
        ],
        vec![
            registration("other", 17, 8, 0),
            registration("third", 17, 8, 0),
        ],
        vec![entry("bad", 8, vec![1 << 48])],
    ] {
        assert!(SaRegistry::from_zaps(&entries, &[]).is_err());
    }
    for item in [
        entry("0", 2, vec![]),
        entry("02", 2, vec![0]),
        entry("1024", 2, vec![]),
        entry("2", 8, vec![0]),
        entry("2", 2, vec![999]),
        entry("2", 2, vec![0, 0]),
    ] {
        assert!(SaRegistry::from_zaps(&[], &[item]).is_err());
    }
    assert!(SaRegistry::from_zaps(&[registration("ZPL_SIZE", 6, 8, 0)], &[]).is_ok());
}
#[test]
fn sa_buffer_bounds_are_checked_even_for_unconsumed_attributes() {
    let attrs = vec![(47, vec![1, 2, 3]), (6, 17_u64.to_le_bytes().to_vec())];
    let registry =
        SaRegistry::from_zaps(&[registration("unknown", 47, 0, 3)], &[layout(2, &attrs)]).unwrap();
    let bytes = packed(2, &attrs, &[47], Endian::Little);
    for end in 1..bytes.len() {
        assert!(registry.decode(&bytes[..end], None).is_err(), "{end}");
    }
    for (at, value) in [(0, 0_u8), (4, 99), (5, 0), (6, 255)] {
        let mut bad = bytes.clone();
        bad[at] = value;
        assert!(registry.decode(&bad, None).is_err(), "{at}");
    }
    assert!(registry.decode(&vec![0; SA_BYTES + 1], None).is_err());
}
#[test]
fn symlink_type_and_length_cannot_be_changed_by_an_optional_attribute() {
    let mut attrs = attributes(Endian::Little, 0o100_600, 3);
    attrs.push((47, b"abc".to_vec()));
    let registry = SaRegistry::from_zaps(
        &[registration("ZPL_SYMLINK", 47, 0, 3)],
        &[layout(2, &attrs)],
    )
    .unwrap();
    assert!(
        registry
            .decode(&packed(2, &attrs, &[47], Endian::Little), None)
            .unwrap()
            .metadata()
            .is_err()
    );
    attrs = attributes(Endian::Little, 0o120_777, 4);
    attrs.push((47, b"abc".to_vec()));
    assert!(
        registry
            .decode(&packed(2, &attrs, &[47], Endian::Little), None)
            .unwrap()
            .metadata()
            .is_err()
    );
}

fn xdr_xattrs(fields: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = vec![1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for (name, value) in fields {
        let mut pair = vec![0; 8];
        pair.extend_from_slice(&(name.len() as u32).to_be_bytes());
        pair.extend_from_slice(name.as_bytes());
        pair.resize(pair.len().next_multiple_of(4), 0);
        pair.extend_from_slice(&10_u32.to_be_bytes());
        pair.extend_from_slice(&(value.len() as u32).to_be_bytes());
        pair.extend_from_slice(value);
        pair.resize(pair.len().next_multiple_of(4), 0);
        let encoded = pair.len() as u32;
        pair[..4].copy_from_slice(&encoded.to_be_bytes());
        let decoded = (16 + name.len() + 1).next_multiple_of(8) + value.len().next_multiple_of(8);
        pair[4..8].copy_from_slice(&(decoded as u32).to_be_bytes());
        out.extend_from_slice(&pair);
    }
    out.extend_from_slice(&[0; 8]);
    out
}

#[test]
fn xattr_sources_decode_legacy_pointer_and_dynamic_sa_bytes_in_both_orders() {
    for order in [Endian::Little, Endian::Big] {
        let mut raw = legacy(order, 0o100_640, 17);
        assert_eq!(XattrSources::legacy(&raw, order).unwrap().directory, 0);
        raw[104..112].copy_from_slice(&order.encode(901));
        let source = XattrSources::legacy(&raw, order).unwrap();
        assert_eq!(source.directory, 901);
        assert!(source.inline.is_empty());
        raw[104..112].copy_from_slice(&order.encode(1 << 48));
        assert!(XattrSources::legacy(&raw, order).is_err());
        assert!(XattrSources::legacy(&raw[..263], order).is_err());

        let bonus_attrs = attributes(order, 0o100_640, 17);
        let other_order = if order == Endian::Little {
            Endian::Big
        } else {
            Endian::Little
        };
        let spill_attrs = vec![
            (
                423,
                xdr_xattrs(&[("user.bin", &[0, 255, 65]), ("empty", &[])]),
            ),
            (9, other_order.encode(901).to_vec()),
        ];
        let registry = SaRegistry::from_zaps(
            &[registration("ZPL_DXATTR", 423, 0, 3)],
            &[layout(2, &bonus_attrs), layout(3, &spill_attrs)],
        )
        .unwrap();
        let bonus = packed(2, &bonus_attrs, &[], order);
        assert_eq!(
            registry
                .decode(&bonus, None)
                .unwrap()
                .xattrs()
                .unwrap()
                .directory,
            0
        );
        let spill = packed(3, &spill_attrs, &[423], other_order);
        let decoded = registry.decode(&bonus, Some(&spill)).unwrap();
        assert_eq!(decoded.metadata().unwrap().size, 17);
        let source = decoded.xattrs().unwrap();
        assert_eq!(source.directory, 901);
        assert_eq!(source.inline["user.bin"], [0, 255, 65]);
        assert_eq!(source.inline["empty"], [] as [u8; 0]);
    }
}

#[test]
fn dxattr_values_reject_wrong_native_types_duplicates_tails_and_bounds() {
    let good = xdr_xattrs(&[("user.bin", &[0, 255, 65])]);
    let mut wrong_kind = good.clone();
    wrong_kind[32..36].copy_from_slice(&23_u32.to_be_bytes()); // UINT8_ARRAY is not BYTE_ARRAY.
    let mut trailing = good.clone();
    trailing.extend_from_slice(&[0; 8]);
    let mut corrupt_pad = good.clone();
    corrupt_pad[43] = 1;
    for bytes in [
        wrong_kind,
        trailing,
        corrupt_pad,
        good[..good.len() - 1].to_vec(),
        xdr_xattrs(&[("same", &[]), ("same", &[])]),
        xdr_xattrs(&[(&"x".repeat(256), &[])]),
    ] {
        let attrs = vec![(61, bytes)];
        let registry = SaRegistry::from_zaps(
            &[registration("ZPL_DXATTR", 61, 0, 3)],
            &[layout(2, &attrs)],
        )
        .unwrap();
        assert!(
            registry
                .decode(&packed(2, &attrs, &[61], Endian::Little), None)
                .unwrap()
                .xattrs()
                .is_err()
        );
    }
    let attrs = vec![(61, good)];
    let registry = SaRegistry::from_zaps(
        &[registration("ZPL_DXATTR", 61, 0, 4)],
        &[layout(2, &attrs)],
    )
    .unwrap();
    assert!(
        registry
            .decode(&packed(2, &attrs, &[61], Endian::Little), None)
            .unwrap()
            .xattrs()
            .is_err()
    );
    let attrs = vec![(9, (1_u64 << 48).to_le_bytes().to_vec())];
    let registry = SaRegistry::from_zaps(&[], &[layout(2, &attrs)]).unwrap();
    assert!(
        registry
            .decode(&packed(2, &attrs, &[], Endian::Little), None)
            .unwrap()
            .xattrs()
            .is_err()
    );
}

#[test]
fn external_acl_ownership_obeys_sa_order_and_native_object_bounds() {
    let empty = SaRegistry::from_zaps(&[], &[]).unwrap();
    assert_eq!(
        empty
            .decode(&[], None)
            .unwrap()
            .external_acl_object()
            .unwrap(),
        0
    );
    for order in [Endian::Little, Endian::Big] {
        for object in [0, 42, OBJECT_LIMIT - 1, OBJECT_LIMIT] {
            let mut acl = vec![0_u8; 88];
            acl[..8].copy_from_slice(&order.encode(object));
            let attributes = [(15, acl)];
            let registry = SaRegistry::from_zaps(&[], &[layout(2, &attributes)]).unwrap();
            let bytes = packed(2, &attributes, &[], order);
            for spill in [false, true] {
                let decoded = if spill {
                    registry.decode(&[], Some(&bytes))
                } else {
                    registry.decode(&bytes, None)
                }
                .unwrap();
                if object == OBJECT_LIMIT {
                    assert!(decoded.external_acl_object().is_err());
                } else {
                    assert_eq!(decoded.external_acl_object().unwrap(), object);
                }
            }
        }
    }
}

#[test]
fn directory_reference_legacy_bonus_and_sa_bonus_encoders_roundtrip_and_preserve_extras() {
    for order in [Endian::Little, Endian::Big] {
        let dir_ref = encode_directory_reference(42, Kind::Directory).unwrap();
        assert_eq!(
            directory_reference(dir_ref).unwrap(),
            (42, Some(Kind::Directory))
        );
        assert!(encode_directory_reference(0, Kind::Regular).is_err());
        assert!(encode_directory_reference(1 << 48, Kind::Regular).is_err());

        // Legacy v4 encode preserves zp_xattr (offset 104) while updating Metadata
        let mut prev_legacy = legacy(order, 0o100_640, 17);
        prev_legacy[104..112].copy_from_slice(&order.encode(777));
        let mut meta = Metadata::legacy(&prev_legacy, order).unwrap();
        meta.size = 4096;
        meta.mode = 0o100_600;
        let encoded_legacy = meta.encode_legacy(Some(&prev_legacy), order).unwrap();
        assert_eq!(Metadata::legacy(&encoded_legacy, order).unwrap(), meta);
        assert_eq!(
            XattrSources::legacy(&encoded_legacy, order)
                .unwrap()
                .directory,
            777
        );

        // SA v5 update + template creation with dynamic ZPL_PROJID, ZPL_DACL_COUNT, ZPL_DACL_ACES
        let mut template_attrs = attributes(order, 0o040_755, 2);
        template_attrs.push((20, order.encode(99).to_vec())); // ZPL_PROJID
        template_attrs.push((21, order.encode(3).to_vec())); // ZPL_DACL_COUNT
        template_attrs.push((22, vec![0x11; 24])); // ZPL_DACL_ACES (variable length)
        let mut xattr_attrs = template_attrs.clone();
        xattr_attrs.push((23, xdr_xattrs(&[("user.keep", b"val")])));

        let registry = SaRegistry::from_zaps(
            &[
                registration("ZPL_PROJID", 20, 8, 0),
                registration("ZPL_DACL_COUNT", 21, 8, 0),
                registration("ZPL_DACL_ACES", 22, 0, 4),
                registration("ZPL_DXATTR", 23, 0, 3),
            ],
            &[layout(2, &template_attrs), layout(3, &xattr_attrs)],
        )
        .unwrap();

        let parent_with_xattr = packed(3, &xattr_attrs, &[22, 23], order);
        let mut updated_parent_meta = registry
            .decode(&parent_with_xattr, None)
            .unwrap()
            .metadata()
            .unwrap();
        updated_parent_meta.size = 5;
        updated_parent_meta.links = 3;
        let (reencoded_parent, spill) = registry
            .encode_updated_bonus_and_spill(&parent_with_xattr, None, &updated_parent_meta)
            .unwrap();
        assert!(spill.is_none());
        let decoded_parent = registry.decode(&reencoded_parent, None).unwrap();
        assert_eq!(decoded_parent.metadata().unwrap(), updated_parent_meta);
        assert_eq!(decoded_parent.project_id().unwrap(), 99);
        assert_eq!(
            decoded_parent
                .xattrs()
                .unwrap()
                .inline
                .get("user.keep")
                .map(Vec::as_slice),
            Some(b"val".as_slice())
        );

        // Creating a new child file from parent_with_xattr chooses layout 2 (without ZPL_DXATTR)
        let mut child_meta = updated_parent_meta.clone();
        child_meta.kind = Kind::Regular;
        child_meta.mode = 0o100_644;
        child_meta.size = 0;
        child_meta.links = 1;
        child_meta.parent = 3;
        let child_bonus = registry
            .encode_new_from_template(&parent_with_xattr, &child_meta)
            .unwrap();
        let decoded_child = registry.decode(&child_bonus, None).unwrap();
        assert_eq!(decoded_child.metadata().unwrap(), child_meta);
        assert!(decoded_child.xattrs().unwrap().inline.is_empty());
        assert_eq!(decoded_child.project_id().unwrap(), 0);

        // Chmod/chown trivial DACL rebuild must agree with OpenZFS SA_ACL (swap == 4)
        // on ZPL_DACL_ACES, and reject any registry whose ZPL_DACL_ACES swap disagrees.
        let mut reg_entries = vec![
            registration("ZPL_PROJID", 20, 8, 0),
            registration("ZPL_DACL_COUNT", 21, 8, 0),
            registration("ZPL_DACL_ACES", 22, 0, 4),
            registration("ZPL_DXATTR", 23, 0, 3),
        ];
        let mut layout_entries = vec![layout(2, &template_attrs), layout(3, &xattr_attrs)];
        let mut mutable_registry = registry.clone();
        child_meta.mode = 0o100_600;
        child_meta.uid = 1234;
        child_meta.gid = 5678;
        let (chmod_bonus, chmod_spill) = mutable_registry
            .encode_updated_with_options(
                &mut reg_entries,
                &mut layout_entries,
                &child_bonus,
                None,
                &child_meta,
                true,
                None,
                None,
                None,
                320,
                256,
            )
            .expect("rebuild trivial DACL against OpenZFS SA_ACL (swap == 4)");
        assert!(chmod_spill.is_none());
        assert_eq!(
            mutable_registry
                .decode(&chmod_bonus, None)
                .unwrap()
                .metadata()
                .unwrap(),
            child_meta
        );

        let mut wrong_swap_registry = SaRegistry::from_zaps(
            &[
                registration("ZPL_PROJID", 20, 8, 0),
                registration("ZPL_DACL_COUNT", 21, 8, 0),
                registration("ZPL_DACL_ACES", 22, 0, 2),
            ],
            &[layout(2, &template_attrs)],
        )
        .unwrap();
        assert!(
            wrong_swap_registry
                .encode_updated_with_options(
                    &mut Vec::new(),
                    &mut vec![layout(2, &template_attrs)],
                    &child_bonus,
                    None,
                    &child_meta,
                    true,
                    None,
                    None,
                    None,
                    320,
                    256,
                )
                .is_err()
        );
    }
}

#[test]
fn trivial_acl_matches_posix_class_precedence_for_all_modes() {
    // Evaluate the serialized ACE sequence independently of its encoder. An
    // owner can also belong to the owning group; POSIX still selects only the
    // owner class, while NFSv4 ACEs match every applicable principal in order.
    fn grants(raw: &[u8], order: Endian, owner: bool, group: bool, requested: u32) -> bool {
        let mut remaining = requested;
        for &ace in raw.as_chunks::<8>().0 {
            let (kind, flags, mask) = match order {
                Endian::Little => (
                    u16::from_le_bytes([ace[0], ace[1]]),
                    u16::from_le_bytes([ace[2], ace[3]]),
                    u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]),
                ),
                Endian::Big => (
                    u16::from_be_bytes([ace[0], ace[1]]),
                    u16::from_be_bytes([ace[2], ace[3]]),
                    u32::from_be_bytes([ace[4], ace[5], ace[6], ace[7]]),
                ),
            };
            let applies = match flags {
                0x1000 => owner,
                0x2040 => group,
                0x4000 => true,
                _ => panic!("unexpected principal flags {flags:#x}"),
            };
            assert!(kind <= 1, "only allow and deny ACEs encode a mode");
            if !applies {
                continue;
            }
            if kind == 1 && remaining & mask != 0 {
                return false;
            }
            if kind == 0 {
                remaining &= !mask;
                if remaining == 0 {
                    return true;
                }
            }
        }
        remaining == 0
    }

    for order in [Endian::Little, Endian::Big] {
        for is_dir in [false, true] {
            for sticky in [0_u64, 0o1000] {
                for mode in 0_u64..=0o777 {
                    for aces in [
                        encode_trivial_nfsv4_aces(mode | sticky, is_dir, order),
                        acl::NativeAcl::trivial(mode | sticky, is_dir).encode_v1(order),
                    ] {
                        assert!(aces.len().is_multiple_of(8));
                        assert!((24..=48).contains(&aces.len()));
                        for (owner, group) in
                            [(true, false), (true, true), (false, true), (false, false)]
                        {
                            let shift = match (owner, group) {
                                (true, _) => 6,
                                (false, true) => 3,
                                (false, false) => 0,
                            };
                            let permissions = (mode >> shift) & 7;
                            for rwx in 1_u32..=7 {
                                let mut requested = 0;
                                if rwx & 4 != 0 {
                                    requested |= 0x01; // READ_DATA / LIST_DIRECTORY
                                }
                                if rwx & 2 != 0 {
                                    requested |= 0x06; // WRITE_DATA and APPEND_DATA
                                    if is_dir {
                                        requested |= 0x40; // DELETE_CHILD
                                    }
                                }
                                if rwx & 1 != 0 {
                                    requested |= 0x20; // EXECUTE / SEARCH
                                }
                                assert_eq!(
                                    grants(&aces, order, owner, group, requested),
                                    permissions & u64::from(rwx) == u64::from(rwx),
                                    "mode={mode:o}, sticky={sticky:o}, directory={is_dir}, owner={owner}, group={group}, request={rwx:o}, order={order:?}",
                                );
                            }
                            // OpenZFS always allows metadata/ACL reads. Only the
                            // owner receives metadata/ACL/ownership write rights.
                            assert!(grants(&aces, order, owner, group, 0x0012_0088));
                            assert_eq!(grants(&aces, order, owner, group, 0x000c_0110), owner);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn trivial_acl_create_and_chmod_store_actual_ace_counts() {
    for order in [Endian::Little, Endian::Big] {
        let parent_attrs = attributes(order, 0o100_644, 0);
        let mut layouts = vec![layout(2, &parent_attrs)];
        let mut registrations = Vec::new();
        let mut registry = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
        let parent = packed(2, &parent_attrs, &[], order);
        let mut metadata = registry.decode(&parent, None).unwrap().metadata().unwrap();
        for (mode, expected_count) in [(0o100_604, 5), (0o100_040, 4), (0o100_640, 3)] {
            metadata.mode = mode;
            let (bonus, spill) = registry
                .encode_updated_with_options(
                    &mut registrations,
                    &mut layouts,
                    &parent,
                    None,
                    &metadata,
                    true,
                    None,
                    None,
                    None,
                    320,
                    256,
                )
                .unwrap();
            assert!(spill.is_none());
            let changed = registry.decode(&bonus, None).unwrap();
            assert_eq!(changed.integer("ZPL_DACL_COUNT").unwrap(), expected_count);
            assert_eq!(
                changed.values[b"ZPL_DACL_ACES".as_slice()].bytes.len() as u64,
                expected_count * 8,
            );
            let fresh = registry
                .encode_new_from_template(&bonus, &metadata)
                .unwrap();
            let created = registry.decode(&fresh, None).unwrap();
            assert_eq!(created.integer("ZPL_DACL_COUNT").unwrap(), expected_count);
            assert_eq!(
                created.values[b"ZPL_DACL_ACES".as_slice()].bytes.len() as u64,
                expected_count * 8,
            );
            let legacy_bonus = metadata
                .encode_legacy_with_options(None, order, None, true)
                .unwrap();
            let size_bytes: [u8; 4] = legacy_bonus[184..188].try_into().unwrap();
            let count_bytes: [u8; 2] = legacy_bonus[190..192].try_into().unwrap();
            let (size, count) = match order {
                Endian::Little => (
                    u32::from_le_bytes(size_bytes),
                    u16::from_le_bytes(count_bytes),
                ),
                Endian::Big => (
                    u32::from_be_bytes(size_bytes),
                    u16::from_be_bytes(count_bytes),
                ),
            };
            assert_eq!(u64::from(count), expected_count);
            assert_eq!(u64::from(size), expected_count * 8);
            assert_eq!(
                &legacy_bonus[192..192 + size as usize],
                created.values[b"ZPL_DACL_ACES".as_slice()].bytes.as_slice(),
            );
        }
    }
}

#[test]
fn special_node_sa_creation_stores_native_device_ids_with_inline_and_spilled_acls() {
    use super::acl::{Ace, AceKind, NativeAcl, Principal};

    for order in [Endian::Little, Endian::Big] {
        for (kind, rdev) in [
            (Kind::Fifo, 0),
            (Kind::Socket, 0),
            (Kind::CharDevice, 0xffff_ffff),
            (Kind::BlockDevice, 0x0081_2345),
        ] {
            for spilled in [false, true] {
                let parent_attrs = attributes(order, 0o040_755, 2);
                let mut layouts = vec![layout(2, &parent_attrs)];
                let mut registrations = Vec::new();
                let mut registry = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
                let parent = packed(2, &parent_attrs, &[], order);
                let mut metadata = registry.decode(&parent, None).unwrap().metadata().unwrap();
                metadata.kind = kind;
                metadata.mode = (kind.to_tag() << 12) | 0o640;
                metadata.size = 0;
                metadata.links = 1;
                metadata.rdev = rdev;
                let mut entries = NativeAcl::trivial(metadata.mode, false).aces().to_vec();
                if spilled {
                    entries.extend((0..18).map(|index| Ace {
                        kind: AceKind::Allow,
                        flags: acl::INHERITED,
                        access_mask: 0x01,
                        principal: Principal::User(0x0000_0007_0000_0000 + index),
                    }));
                }
                let native = NativeAcl::new(entries).unwrap();
                let (mode, flags) =
                    native.ownership_mode(kind, metadata.mode, metadata.uid, metadata.gid);
                metadata.mode = mode;
                metadata.flags = flags;
                let (bonus, spill) = registry
                    .encode_new_with_acl(
                        &mut registrations,
                        &mut layouts,
                        &parent,
                        &metadata,
                        None,
                        &native,
                        320,
                        192,
                    )
                    .unwrap();
                assert_eq!(spill.is_some(), spilled);
                assert!(bonus.len() <= if spilled { 192 } else { 320 });
                // Native fixed ownership offsets, independent of registration IDs.
                assert_eq!(order.u64(&bonus, 8 + 24).unwrap(), metadata.uid);
                assert_eq!(order.u64(&bonus, 8 + 32).unwrap(), metadata.gid);
                if matches!(kind, Kind::CharDevice | Kind::BlockDevice) {
                    // RDEV follows the four times and LINKS when PROJID is absent.
                    assert_eq!(order.u64(&bonus, 8 + 128).unwrap(), rdev);
                }
                let reopened = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
                let decoded = reopened.decode(&bonus, spill.as_deref()).unwrap();
                assert_eq!(decoded.metadata().unwrap(), metadata);
                assert_eq!(decoded.project_id().unwrap(), 0);
                assert_eq!(decoded.native_acl().unwrap().unwrap(), native);
                assert_eq!(
                    decoded.values.contains_key(b"ZPL_RDEV".as_slice()),
                    matches!(kind, Kind::CharDevice | Kind::BlockDevice)
                );
                assert_eq!(
                    decoded.reclamation_ownership().unwrap().external_acl_object,
                    0
                );
                metadata.uid += 1;
                metadata.gid += 1;
                let (updated, updated_spill) = reopened
                    .encode_updated_bonus_and_spill(&bonus, spill.as_deref(), &metadata)
                    .unwrap();
                assert_eq!(
                    reopened
                        .decode(&updated, updated_spill.as_deref())
                        .unwrap()
                        .metadata()
                        .unwrap(),
                    metadata
                );
            }
        }
    }
}

#[test]
fn native_acl_creation_and_chmod_split_spills_preserve_quota_offsets_and_fuid_counts() {
    use super::acl::{Ace, AceKind, AclMode, NativeAcl, Principal};

    for order in [Endian::Little, Endian::Big] {
        let parent_attrs = attributes(order, 0o040_755, 2);
        let mut layouts = vec![layout(2, &parent_attrs)];
        let mut registrations = Vec::new();
        let mut registry = SaRegistry::from_zaps(&registrations, &layouts).unwrap();
        let parent = packed(2, &parent_attrs, &[], order);
        let mut metadata = registry.decode(&parent, None).unwrap().metadata().unwrap();
        metadata.flags = (1 << 47) | acl::ZFS_INHERIT_ACE;
        let native = NativeAcl::new(
            (0..18)
                .map(|index| Ace {
                    kind: if index == 0 {
                        AceKind::Deny
                    } else {
                        AceKind::Allow
                    },
                    flags: 3,
                    access_mask: if index == 0 { 0x20 } else { 0x27 },
                    principal: Principal::User(0x0000_0007_0000_0000 + index),
                })
                .collect(),
        )
        .unwrap();
        let (bonus, spill) = registry
            .encode_new_with_acl(
                &mut registrations,
                &mut layouts,
                &parent,
                &metadata,
                Some(42),
                &native,
                320,
                192,
            )
            .unwrap();
        assert!(bonus.len() <= 192);
        assert!(spill.is_some());
        // Fixed native zpl_get_file_info ownership offsets follow an 8-byte header.
        assert_eq!(order.u64(&bonus, 8 + 24).unwrap(), metadata.uid);
        assert_eq!(order.u64(&bonus, 8 + 32).unwrap(), metadata.gid);
        let decoded = registry.decode(&bonus, spill.as_deref()).unwrap();
        assert_eq!(decoded.metadata().unwrap(), metadata);
        assert_eq!(decoded.project_id().unwrap(), 42);
        assert_eq!(decoded.integer("ZPL_DACL_COUNT").unwrap(), 18);
        assert_eq!(decoded.native_acl().unwrap().unwrap(), native);
        assert_eq!(
            decoded.values[b"ZPL_DACL_ACES".as_slice()].bytes.len(),
            18 * 16
        );
        assert_eq!(
            decoded.reclamation_ownership().unwrap().external_acl_object,
            0
        );

        let changed = native
            .chmod(
                Kind::Directory,
                0o040_640,
                metadata.uid,
                metadata.gid,
                AclMode::Passthrough,
            )
            .unwrap();
        metadata.mode = changed.mode;
        metadata.flags = (metadata.flags & !acl::COMPUTED_FLAGS) | changed.flags;
        let (updated, updated_spill) = registry
            .encode_updated_with_options(
                &mut registrations,
                &mut layouts,
                &bonus,
                spill.as_deref(),
                &metadata,
                false,
                Some(&changed.acl),
                None,
                None,
                320,
                192,
            )
            .unwrap();
        assert!(updated_spill.is_some());
        let decoded = registry.decode(&updated, updated_spill.as_deref()).unwrap();
        assert_eq!(decoded.native_acl().unwrap().unwrap(), changed.acl);
        assert_eq!(decoded.project_id().unwrap(), 42);
        assert_eq!(decoded.metadata().unwrap(), metadata);
    }
}
