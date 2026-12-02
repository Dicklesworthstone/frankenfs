//! Native directory-creation controls using the shared pending/durable fixture.

use super::*;

fn mark_chain_end(image: &Image, kind: FatKind, cluster: u32) {
    let end = if kind == FatKind::Fat16 {
        0xFFFF
    } else {
        0x0FFF_FFFF
    };
    let volume = image.volume();
    let copies = volume.copies();
    let width = kind.entry_bytes() as usize;
    let mut state = image.device.state.lock().unwrap();
    for copy in copies {
        let at = image.base + image.geometry.entry_offset(copy, cluster).unwrap();
        let mut raw = [0; 4];
        state.read(at, &mut raw[..width]);
        let mask = if kind == FatKind::Fat16 {
            0xFFFF
        } else {
            0x0FFF_FFFF
        };
        let updated = (u32::from_le_bytes(raw) & !mask) | end;
        state.put(at, &updated.to_le_bytes()[..width]);
    }
}

fn add_subdirectory(image: &Image, kind: FatKind, cluster: u32) {
    mark_chain_end(image, kind, cluster);
    let mut state = image.device.state.lock().unwrap();
    let mut parent = short_entry(b"SUB        ", cluster, 0);
    parent[11] = 0x10;
    state.put(image.root + 32, &parent);
    state.put(image.root + 64, &[0; 32]);

    let mut dot = short_entry(b".          ", cluster, 0);
    dot[11] = 0x10;
    let mut dotdot = short_entry(b"..         ", 0, 0);
    dotdot[11] = 0x10;
    let start = image.base + image.geometry.cluster_offset(cluster).unwrap();
    state.put(start, &dot);
    state.put(start + 32, &dotdot);
    state.put(start + 64, &[0; 32]);
    state.persist();
}

fn raw_cluster(kind: FatKind, entry: &[u8]) -> u32 {
    let low = u32::from(u16::from_le_bytes([entry[26], entry[27]]));
    if kind == FatKind::Fat32 {
        low | (u32::from(u16::from_le_bytes([entry[20], entry[21]]) & 0x0FFF) << 16)
    } else {
        low
    }
}

#[test]
fn mkdir_root_and_nested_long_names_initialize_dot_and_dotdot() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for sector in [512, 4096] {
            let image = Image::new(kind, sector, kind == FatKind::Fat32);
            let volume = image.volume();
            let before = volume.check(&cx).unwrap();
            let plan =
                mkdir::DirectoryCreation::prepare(&cx, &volume, "/Release notes 🦀", NOW).unwrap();
            let cluster = plan.directory_cluster;
            plan.execute(&cx, &volume).unwrap();

            let reopened = image.volume();
            let entry = reopened.resolve(&cx, "/Release notes 🦀").unwrap().unwrap();
            assert!(entry.native.is_directory());
            assert_eq!(entry.native.first_cluster, cluster);
            assert!(
                reopened
                    .list(&cx, Directory::Cluster(cluster))
                    .unwrap()
                    .is_empty()
            );
            let raw = image.bytes(
                image.base + image.geometry.cluster_offset(cluster).unwrap(),
                64,
            );
            assert_eq!(&raw[..11], b".          ");
            assert_eq!(raw_cluster(kind, &raw[..32]), cluster);
            assert_eq!(&raw[32..43], b"..         ");
            assert_eq!(raw_cluster(kind, &raw[32..64]), 0);
            let after = reopened.check(&cx).unwrap();
            assert!(after.clean);
            assert_eq!(after.files, before.files);
            assert_eq!(after.directories, before.directories + 1);

            image.guards();

            let nested_image = Image::new(kind, sector, kind == FatKind::Fat32);
            add_subdirectory(&nested_image, kind, 8);
            let volume = nested_image.volume();
            let nested =
                mkdir::DirectoryCreation::prepare(&cx, &volume, "/SUB/Child folder", NOW).unwrap();
            let child = nested.directory_cluster;
            nested.execute(&cx, &volume).unwrap();
            let reopened = nested_image.volume();
            let raw = nested_image.bytes(
                nested_image.base + nested_image.geometry.cluster_offset(child).unwrap(),
                64,
            );
            assert_eq!(raw_cluster(kind, &raw[..32]), child);
            assert_eq!(raw_cluster(kind, &raw[32..64]), 8);
            assert!(reopened.check(&cx).unwrap().clean);
            nested_image.guards();
        }
    }
}

#[test]
fn mkdir_full_fat32_root_grows_parent_and_preserves_existing_sector() {
    let cx = Cx::for_testing();
    let image = Image::new(FatKind::Fat32, 512, true);
    {
        let mut state = image.device.state.lock().unwrap();
        for index in 1..16 {
            let name = format!("F{index:07}TXT");
            state.put(
                image.root + index * 32,
                &short_entry(name.as_bytes().try_into().unwrap(), 0, 0),
            );
        }
        state.persist();
    }
    let volume = image.volume();
    let before = volume.check(&cx).unwrap();
    let first_sector = image.bytes(image.root, 512);
    let plan =
        mkdir::DirectoryCreation::prepare(&cx, &volume, "/A long directory name", NOW).unwrap();
    let parent_clusters = plan.namespace.directory_clusters();
    assert!(parent_clusters >= 1);
    plan.execute(&cx, &volume).unwrap();

    let reopened = image.volume();
    let entry = reopened
        .resolve(&cx, "/A long directory name")
        .unwrap()
        .unwrap();
    assert!(entry.native.is_directory());
    assert_eq!(image.bytes(image.root, 512), first_sector);
    let after = reopened.check(&cx).unwrap();
    assert!(after.clean);
    assert_eq!(
        before.free_clusters - after.free_clusters,
        1 + parent_clusters as u64
    );
    assert_eq!(after.directories, before.directories + 1);
    image.guards();
}

#[test]
fn mkdir_collision_fixed_root_and_cancellation_refuse_without_writes() {
    let cx = Cx::for_testing();
    let image = Image::new(FatKind::Fat16, 512, false);
    let volume = image.volume();
    for path in ["/KEEP.BIN", "/keep.bin", "/", "/../BAD"] {
        assert!(mkdir::DirectoryCreation::prepare(&cx, &volume, path, NOW).is_err());
    }
    assert_eq!(image.device.state.lock().unwrap().operations, 0);

    let (_, length) = image.geometry.fixed_root().unwrap();
    {
        let mut state = image.device.state.lock().unwrap();
        for index in 1..length / 32 {
            let name = format!("F{index:07}TXT");
            state.put(
                image.root + index * 32,
                &short_entry(name.as_bytes().try_into().unwrap(), 0, 0),
            );
        }
        state.persist();
    }
    assert!(volume.check(&cx).unwrap().clean);
    assert!(mkdir::DirectoryCreation::prepare(&cx, &volume, "/NEW-DIR", NOW).is_err());
    assert_eq!(image.device.state.lock().unwrap().operations, 0);

    let cancelled = Cx::for_testing();
    cancelled.cancel_with(
        asupersync::types::CancelKind::User,
        Some("mkdir cancellation control"),
    );
    assert!(mkdir::DirectoryCreation::prepare(&cancelled, &volume, "/CANCEL", NOW).is_err());
    assert_eq!(image.device.state.lock().unwrap().operations, 0);
    image.guards();
}

fn rename_target(image: &Image, name: &str) -> (u64, usize) {
    let cx = Cx::for_testing();
    let native = names::NativeName::plan(&cx, &image.volume(), Directory::Root, name).unwrap();
    let count = native.long_slots();
    mark_chain_end(image, image.geometry.kind(), 8);
    let mut entry = short_entry(&native.short, 8, 4);
    entry[12] = native.flags;
    let start = image.root + 32;
    let mut state = image.device.state.lock().unwrap();
    for index in 0..count {
        state.put(start + index as u64 * 32, &native.slot(count - index));
    }
    let short = start + count as u64 * 32;
    state.put(short, &entry);
    state.put(short + 32, &[0; 32]);
    state.put(
        image.base + image.geometry.cluster_offset(8).unwrap(),
        b"OLD!",
    );
    state.persist();
    (short, count)
}

#[test]
fn rename_rejects_native_subtree_cycles_through_case_alias_and_dot_paths() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let image = Image::new(kind, 512, false);
        let volume = image.volume();
        mkdir::mkdir_in_volume(&cx, &volume, "/Source directory", NOW, false).unwrap();
        mkdir::mkdir_in_volume(&cx, &volume, "/Source directory/Child", NOW, false).unwrap();
        let source = volume.resolve(&cx, "/Source directory").unwrap().unwrap();
        let alias = source.short_alias().unwrap();
        let before = image.device.state.lock().unwrap().clone();
        for path in [
            "/source directory/moved".to_owned(),
            format!("/{alias}/moved"),
            format!("//./{}/./Child/moved", alias.to_lowercase()),
            "/Source directory/Child/DEEP".to_owned(),
        ] {
            for dry_run in [true, false] {
                let error =
                    mkdir::rename_in_volume(&cx, &volume, "/Source directory", &path, dry_run)
                        .unwrap_err();
                assert!(format!("{error:#}").contains("subtree"), "{error:#}");
                let after = image.device.state.lock().unwrap();
                assert_eq!(after.operations, before.operations);
                assert_eq!(after.durable, before.durable);
                assert_eq!(after.pending, before.pending);
            }
        }
        assert!(volume.check(&cx).unwrap().clean);
        image.guards();
    }
}

/// Build the deep native namespace directly so test setup does not itself
/// depend on hundreds of successful mutations. Every cluster has its own FAT
/// chain and dot records; the ordinary checker validates the finished fixture.
/// Both directory and file leaves matter: the checker can consider a file at
/// depth 257 allocated correctly even though the public resolver cannot reach it.
fn deep_rename_image(kind: FatKind, directory_leaf: bool) -> Image {
    let image = Image::new(kind, 512, kind == FatKind::Fat32);
    for cluster in [8, 9].into_iter().chain(20..275).chain([300, 301]) {
        mark_chain_end(&image, kind, cluster);
    }
    let directory_record = |name: &[u8; 11], cluster| {
        let mut record = short_entry(name, cluster, 0);
        record[11] = 0x10;
        record
    };
    {
        let mut state = image.device.state.lock().unwrap();
        state.put(image.root + 32, &directory_record(b"SOURCE     ", 8));
        state.put(image.root + 64, &directory_record(b"P          ", 20));
        state.put(image.root + 96, &[0; 32]);
        let mut initialize = |cluster, parent, children: &[[u8; 32]]| {
            let start = image.base + image.geometry.cluster_offset(cluster).unwrap();
            state.put(start, &directory_record(b".          ", cluster));
            state.put(start + 32, &directory_record(b"..         ", parent));
            for (index, child) in children.iter().enumerate() {
                state.put(start + 64 + index as u64 * 32, child);
            }
            state.put(start + 64 + children.len() as u64 * 32, &[0; 32]);
        };
        let leaf = if directory_leaf {
            directory_record(b"LEAF       ", 9)
        } else {
            short_entry(b"LEAF       ", 9, 4)
        };
        initialize(8, 0, &[leaf]);
        if directory_leaf {
            initialize(9, 8, &[]);
        }
        for index in 0..255_u32 {
            let cluster = 20 + index;
            let mut children = Vec::with_capacity(2);
            if index < 254 {
                children.push(directory_record(b"P          ", cluster + 1));
            }
            if index >= 253 {
                children.push(directory_record(b"TARGET     ", 300 + index - 253));
            }
            initialize(cluster, if index == 0 { 0 } else { cluster - 1 }, &children);
        }
        initialize(300, 273, &[]);
        initialize(301, 274, &[]);
        if !directory_leaf {
            state.put(
                image.base + image.geometry.cluster_offset(9).unwrap(),
                b"TAIL",
            );
        }
        state.persist();
    }
    let report = image.volume().check(&Cx::for_testing()).unwrap();
    assert!(
        report.clean && report.complete && report.namespace_complete,
        "{report:?}"
    );
    image
}

fn assert_rename_image_unchanged(image: &Image, before: &State) {
    let after = image.device.state.lock().unwrap();
    assert_eq!(
        after.operations, before.operations,
        "no backing write or sync"
    );
    assert_eq!(after.durable, before.durable);
    assert_eq!(after.pending, before.pending);
}

fn assert_moved_leaf(image: &Image, path: &str, directory_leaf: bool) {
    let reopened = image.volume();
    let leaf = reopened.resolve(&Cx::for_testing(), path).unwrap().unwrap();
    assert_eq!(leaf.native.first_cluster, 9);
    assert_eq!(leaf.native.is_directory(), directory_leaf);
    if directory_leaf {
        assert!(
            reopened
                .list(&Cx::for_testing(), leaf.directory().unwrap())
                .unwrap()
                .is_empty()
        );
    } else {
        assert_eq!(contents(&reopened, path), b"TAIL");
    }
    let after = reopened.check(&Cx::for_testing()).unwrap();
    assert!(
        after.clean && after.complete && after.namespace_complete,
        "{after:?}"
    );
    image.guards();
}

#[test]
fn rename_subtree_depth_refusal_preserves_native_state_and_mount() {
    use crate::filesystem::FatFs;
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for directory_leaf in [false, true] {
            let image = deep_rename_image(kind, directory_leaf);
            let volume = image.volume();
            let deep = format!("{}/MOVED", "/P".repeat(255));
            let before = image.device.state.lock().unwrap().clone();
            for dry_run in [true, false] {
                let error =
                    mkdir::rename_in_volume(&cx, &volume, "/SOURCE", &deep, dry_run).unwrap_err();
                assert!(matches!(
                    error.downcast_ref::<FfsError>(),
                    Some(FfsError::NameTooLong)
                ));
                assert_rename_image_unchanged(&image, &before);
            }

            // Exercise the public writable adapter, including its mutation
            // observer. A deterministic refusal must not latch mount failure.
            let fs = FatFs::new_with_mode(&cx, image.volume(), 1000, 1000, true).unwrap();
            let mut scope = RequestScope::empty();
            let root = InodeNumber(1);
            let source = fs
                .lookup(&cx, &mut scope, root, OsStr::new("SOURCE"))
                .unwrap();
            let mut parent = root;
            let mut boundary_parent = root;
            for depth in 1..=255 {
                parent = fs
                    .lookup(&cx, &mut scope, parent, OsStr::new("P"))
                    .unwrap()
                    .ino;
                if depth == 254 {
                    boundary_parent = parent;
                }
            }
            for flags in [0, libc::RENAME_NOREPLACE] {
                let error = fs
                    .rename2(
                        &cx,
                        &mut scope,
                        root,
                        OsStr::new("SOURCE"),
                        parent,
                        OsStr::new("MOVED"),
                        flags,
                    )
                    .unwrap_err();
                assert_eq!(error.to_errno(), libc::ENAMETOOLONG);
                assert_rename_image_unchanged(&image, &before);
            }
            fs.rename(
                &cx,
                &mut scope,
                root,
                OsStr::new("SOURCE"),
                boundary_parent,
                OsStr::new("MOVED"),
            )
            .unwrap();
            assert_eq!(
                fs.lookup(&cx, &mut scope, boundary_parent, OsStr::new("MOVED"))
                    .unwrap()
                    .ino,
                source.ino,
            );
            // Exactly 256 components remains supported, including real bytes
            // from a newly reopened reader and the directory's new '..' link.
            let leaf = format!("{}/MOVED/LEAF", "/P".repeat(254));
            assert_moved_leaf(&image, &leaf, directory_leaf);
            let dotdot = image.bytes(
                image.base + image.geometry.cluster_offset(8).unwrap() + 32,
                32,
            );
            assert_eq!(raw_cluster(kind, &dotdot), 273);
            assert!(matches!(
                image.volume().resolve(&cx, "/SOURCE"),
                Err(FfsError::NotFound(_))
            ));
        }
    }
}

#[test]
fn rename_subtree_depth_exchange_checks_both_directions_and_exact_boundary() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for directory_leaf in [false, true] {
            let image = deep_rename_image(kind, directory_leaf);
            let volume = image.volume();
            let target = format!("{}/TARGET", "/P".repeat(255));
            let before = image.device.state.lock().unwrap().clone();
            for (from, to) in [("/SOURCE", target.as_str()), (target.as_str(), "/SOURCE")] {
                for dry_run in [true, false] {
                    let error = volume.rename_exchange(&cx, from, to, dry_run).unwrap_err();
                    assert!(matches!(
                        error.downcast_ref::<FfsError>(),
                        Some(FfsError::NameTooLong)
                    ));
                    assert_rename_image_unchanged(&image, &before);
                }
            }
            // Redundant separators, dot components and folded spellings do
            // not consume native depth; the operation still resolves at 256.
            let boundary = format!("//./{}/./target", "p/".repeat(253) + "p");
            volume
                .rename_exchange(&cx, "/SOURCE", &boundary, false)
                .unwrap();
            let leaf = format!("{}/TARGET/LEAF", "/P".repeat(254));
            assert_moved_leaf(&image, &leaf, directory_leaf);
            assert_eq!(
                volume
                    .resolve(&cx, "/SOURCE")
                    .unwrap()
                    .unwrap()
                    .native
                    .first_cluster,
                300
            );
            volume
                .rename_exchange(&cx, &boundary, "/SOURCE", false)
                .unwrap();
            let after = image.device.state.lock().unwrap();
            assert_eq!(
                after.durable, before.durable,
                "inverse exchange restores native bytes"
            );
            assert_eq!(after.pending, before.pending);
        }
    }
}

#[test]
fn rename_subtree_depth_malformed_cycles_and_aliases_refuse_without_writes() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for fault in ["cycle", "alias", "invalid-cluster"] {
            let image = deep_rename_image(kind, true);
            let first = image.base + image.geometry.cluster_offset(8).unwrap();
            {
                let mut state = image.device.state.lock().unwrap();
                let cluster = match fault {
                    "cycle" => 8,
                    "alias" => 9,
                    _ => 1,
                };
                let mut broken = short_entry(b"BROKEN     ", cluster, 0);
                broken[11] = 0x10;
                // Leave one valid child first, then fail on the later record.
                state.put(first + 96, &broken);
                state.put(first + 128, &[0; 32]);
                state.persist();
            }
            let before = image.device.state.lock().unwrap().clone();
            let volume = image.volume();
            let target = format!("{}/TARGET", "/P".repeat(254));
            for dry_run in [true, false] {
                assert!(
                    mkdir::rename_in_volume(&cx, &volume, "/SOURCE", "/P/MOVED", dry_run).is_err()
                );
                assert_rename_image_unchanged(&image, &before);
                for (from, to) in [("/SOURCE", target.as_str()), (target.as_str(), "/SOURCE")] {
                    assert!(volume.rename_exchange(&cx, from, to, dry_run).is_err());
                    assert_rename_image_unchanged(&image, &before);
                }
            }
            image.guards();
        }
    }
}

#[test]
fn rename_replacement_keeps_destination_lfn_and_matches_dry_run() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for sector in [512, 4096] {
            for active in [false, true] {
                if kind == FatKind::Fat16 && active {
                    continue;
                }
                let image = Image::new(kind, sector, active);
                let (short, count) = rename_target(&image, "Existing long destination.txt");
                let volume = image.volume();
                let old_target = volume
                    .resolve(&cx, "/Existing long destination.txt")
                    .unwrap()
                    .unwrap();
                let alias_path = format!("/{}", old_target.short_alias().unwrap());
                let lfn = image.bytes(image.root + 32, count * 32);
                let before = volume.check(&cx).unwrap();
                let snapshot = image.device.state.lock().unwrap().clone();
                let dry =
                    mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", &alias_path, true).unwrap();
                {
                    let state = image.device.state.lock().unwrap();
                    assert_eq!(state.operations, snapshot.operations);
                    assert_eq!(state.durable, snapshot.durable);
                    assert_eq!(state.pending, snapshot.pending);
                }
                let result =
                    mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", &alias_path, false).unwrap();
                assert_eq!(dry["new_entry_offset"], result["new_entry_offset"]);
                assert_eq!(dry["free_clusters_after"], result["free_clusters_after"]);
                assert_eq!(result["new_entry_offset"], short - image.base);
                assert_eq!(result["replaced_existing"], true);
                assert_eq!(result["released_clusters"], 1);
                assert_eq!(image.bytes(image.root + 32, count * 32), lfn);
                assert_eq!(contents(&volume, "/Existing long destination.txt"), b"SAFE");
                assert_eq!(contents(&volume, &alias_path), b"SAFE");
                assert!(matches!(
                    volume.resolve(&cx, "/KEEP.BIN"),
                    Err(FfsError::NotFound(_))
                ));
                let after = volume.check(&cx).unwrap();
                assert!(after.clean && after.complete && after.namespace_complete);
                assert_eq!(after.files, before.files - 1);
                assert_eq!(after.free_clusters, before.free_clusters + 1);
                for copy in 0..2 {
                    let at = image.base + image.geometry.entry_offset(copy, 8).unwrap();
                    let width = kind.entry_bytes() as usize;
                    let mut old = [0; 4];
                    snapshot.read(at, &mut old[..width]);
                    let mut new = [0; 4];
                    new[..width].copy_from_slice(&image.bytes(at, width));
                    let mask = if kind == FatKind::Fat16 {
                        0xFFFF
                    } else {
                        0x0FFF_FFFF
                    };
                    let old = u32::from_le_bytes(old);
                    let new = u32::from_le_bytes(new);
                    if active && copy == 0 {
                        assert_eq!(new, old, "inactive FAT must remain untouched");
                    } else {
                        assert_eq!(new & mask, 0);
                        assert_eq!(new & !mask, old & !mask);
                    }
                }
                image.guards();
            }
        }
    }
}

#[test]
fn rename_replacement_uses_existing_slot_in_full_native_directories() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let image = Image::new(kind, 512, false);
        let (short, _) = rename_target(&image, "TARGET.BIN");
        let bytes = image.geometry.fixed_root().map_or_else(
            || u64::from(image.geometry.cluster_bytes()),
            |(_, length)| length,
        );
        {
            let mut state = image.device.state.lock().unwrap();
            for index in 2..bytes / 32 {
                let name = format!("F{index:07}TXT");
                state.put(
                    image.root + index * 32,
                    &short_entry(name.as_bytes().try_into().unwrap(), 0, 0),
                );
            }
            state.persist();
        }
        let volume = image.volume();
        let before = volume.check(&cx).unwrap();
        assert!(before.clean);
        let report =
            mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", "/TARGET.BIN", false).unwrap();
        assert_eq!(report["new_entry_offset"], short - image.base);
        assert_eq!(contents(&volume, "/TARGET.BIN"), b"SAFE");
        let after = volume.check(&cx).unwrap();
        assert!(after.clean);
        assert_eq!(after.free_clusters, before.free_clusters + 1);
        image.guards();
    }
}

#[test]
fn rename_directory_replacement_preserves_children_and_parent_reserved_bits() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let image = Image::new(kind, 512, false);
        let volume = image.volume();
        for path in ["/SOURCE", "/SOURCE/Child", "/PARENT", "/PARENT/TARGET"] {
            mkdir::mkdir_in_volume(&cx, &volume, path, NOW, false).unwrap();
        }
        let source = volume.resolve(&cx, "/SOURCE").unwrap().unwrap();
        let parent = volume.resolve(&cx, "/PARENT").unwrap().unwrap();
        let target = volume.resolve(&cx, "/PARENT/TARGET").unwrap().unwrap();
        let at = image.base
            + image
                .geometry
                .cluster_offset(source.native.first_cluster)
                .unwrap()
            + 32;
        let reserved = if kind == FatKind::Fat16 {
            0xBEEF_u16
        } else {
            0xA000
        };
        {
            let mut state = image.device.state.lock().unwrap();
            state.put(at + 20, &reserved.to_le_bytes());
            state.persist();
        }
        let before = volume.check(&cx).unwrap();
        assert!(before.clean);
        let report =
            mkdir::rename_in_volume(&cx, &volume, "/SOURCE", "/PARENT/TARGET", false).unwrap();
        assert_eq!(report["new_entry_offset"], target.offset);
        let moved = volume.resolve(&cx, "/PARENT/TARGET").unwrap().unwrap();
        assert_eq!(moved.native.first_cluster, source.native.first_cluster);
        assert!(
            volume
                .resolve(&cx, "/PARENT/TARGET/Child")
                .unwrap()
                .unwrap()
                .native
                .is_directory()
        );
        let dotdot = image.bytes(at, 32);
        assert_eq!(raw_cluster(kind, &dotdot), parent.native.first_cluster);
        assert_eq!(u16::from_le_bytes([dotdot[20], dotdot[21]]), reserved);
        let after = volume.check(&cx).unwrap();
        assert!(after.clean);
        assert_eq!(after.directories, before.directories - 1);
        assert_eq!(after.free_clusters, before.free_clusters + 1);
        image.guards();
    }
}

#[test]
fn rename_preflight_refusals_preserve_both_names_and_all_native_bytes() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let image = Image::new(kind, 512, false);
        let (short, _) = rename_target(&image, "TARGET.BIN");
        let volume = image.volume();
        mkdir::mkdir_in_volume(&cx, &volume, "/DIR", NOW, false).unwrap();
        {
            let mut state = image.device.state.lock().unwrap();
            state.put(short + 11, &[0x21]);
            state.persist();
        }
        let before = image.device.state.lock().unwrap().clone();
        for path in [
            "/TARGET.BIN",
            "/DIR",
            "/bad:name",
            "/NUL",
            "/DIR/../TARGET.BIN",
        ] {
            for dry in [true, false] {
                assert!(mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", path, dry).is_err());
                let state = image.device.state.lock().unwrap();
                assert_eq!(state.operations, before.operations);
                assert_eq!(state.durable, before.durable);
                assert_eq!(state.pending, before.pending);
            }
        }
        assert_eq!(contents(&volume, "/TARGET.BIN"), b"OLD!");
        assert_eq!(contents(&volume, "/KEEP.BIN"), b"SAFE");
        image.guards();
    }
}

#[test]
fn rename_directory_rejects_nonempty_target_without_mutation() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let image = Image::new(kind, 512, false);
        let volume = image.volume();
        for path in ["/SOURCE", "/TARGET", "/TARGET/Child"] {
            mkdir::mkdir_in_volume(&cx, &volume, path, NOW, false).unwrap();
        }
        let before = image.device.state.lock().unwrap().clone();
        for dry in [true, false] {
            let error =
                mkdir::rename_in_volume(&cx, &volume, "/SOURCE", "/TARGET", dry).unwrap_err();
            assert!(matches!(
                error.downcast_ref::<FfsError>(),
                Some(FfsError::NotEmpty)
            ));
            let state = image.device.state.lock().unwrap();
            assert_eq!(state.operations, before.operations);
            assert_eq!(state.durable, before.durable);
            assert_eq!(state.pending, before.pending);
        }
        image.guards();
    }
}

#[test]
fn rename_to_new_long_name_preserves_file_chain_and_metadata() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let image = Image::new(kind, 512, false);
        let volume = image.volume();
        let before = volume.check(&cx).unwrap();
        let original = image.bytes(image.root, 32);
        let dry = mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", "/A new long name.txt", true)
            .unwrap();
        assert_eq!(image.device.state.lock().unwrap().operations, 0);
        let result =
            mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", "/A new long name.txt", false)
                .unwrap();
        assert_eq!(dry["new_entry_offset"], result["new_entry_offset"]);
        let entry = volume
            .resolve(&cx, "/A new long name.txt")
            .unwrap()
            .unwrap();
        let raw = image.bytes(image.base + entry.offset, 32);
        assert_eq!(raw[11], original[11]);
        assert_eq!(&raw[13..], &original[13..]);
        assert_eq!(contents(&volume, "/A new long name.txt"), b"SAFE");
        let after = volume.check(&cx).unwrap();
        assert!(after.clean);
        assert_eq!(after.files, before.files);
        assert_eq!(after.free_clusters, before.free_clusters);
        image.guards();
    }
}

#[test]
fn rename_fault_boundaries_never_reclaim_a_still_live_destination() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let control = Image::new(kind, 512, false);
        rename_target(&control, "TARGET.BIN");
        mkdir::rename_in_volume(&cx, &control.volume(), "/KEEP.BIN", "/TARGET.BIN", false).unwrap();
        let operations = control.device.state.lock().unwrap().operations;
        assert!(operations > 8);
        for fail in 1..=operations {
            for tear in [0, 1, 31, 511] {
                let image = Image::new(kind, 512, false);
                let (short, _) = rename_target(&image, "TARGET.BIN");
                let volume = image.volume();
                {
                    let mut state = image.device.state.lock().unwrap();
                    state.fail = Some(fail);
                    state.tear = tear;
                }
                let error =
                    mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", "/TARGET.BIN", false)
                        .unwrap_err();
                assert!(format!("{error:#}").contains("no rollback or atomicity"));
                let state = image.device.state.lock().unwrap().clone();
                for retain_pending in [false, true] {
                    let mut crashed = state.clone();
                    if retain_pending {
                        crashed.persist();
                    } else {
                        crashed.pending.clear();
                    }
                    let mut entry = [0; 32];
                    crashed.read(short, &mut entry);
                    for copy in 0..2 {
                        let mut old_fat = [0; 4];
                        let width = kind.entry_bytes() as usize;
                        let at = image.base + image.geometry.entry_offset(copy, 8).unwrap();
                        crashed.read(at, &mut old_fat[..width]);
                        if entry[0] != 0 && entry[0] != 0xE5 && raw_cluster(kind, &entry) == 8 {
                            assert_ne!(
                                kind.decode_entry(u32::from_le_bytes(old_fat)),
                                FatEntry::Free,
                                "live replaced chain was freed: {kind:?}, fail={fail}, tear={tear}"
                            );
                        }
                        let at = image.base + image.geometry.entry_offset(copy, 5).unwrap();
                        crashed.read(at, &mut old_fat[..width]);
                        assert_eq!(
                            kind.decode_entry(u32::from_le_bytes(old_fat)),
                            FatEntry::End
                        );
                    }
                    let mut payload = [0; 4];
                    crashed.read(
                        image.base + image.geometry.cluster_offset(5).unwrap(),
                        &mut payload,
                    );
                    assert_eq!(&payload, b"SAFE");
                    crashed.read(
                        image.base + image.geometry.cluster_offset(8).unwrap(),
                        &mut payload,
                    );
                    assert_eq!(&payload, b"OLD!");
                }
                image.guards();
            }
        }
    }
}

/// Model an acknowledged write that loses a selected native tombstone. Reads
/// continue to return the actual device state, rather than the intended bytes.
struct LostRetirement {
    device: Device,
    slot: u64,
    dropped: Arc<std::sync::atomic::AtomicUsize>,
}

/// Persist a prefix of the first write that would install a different live
/// short record, then fail. Earlier barriers and the untouched suffix survive.
struct TornBinding {
    device: Device,
    slot: u64,
    prefix: usize,
}

impl ByteDevice for TornBinding {
    fn len_bytes(&self) -> u64 {
        self.device.len_bytes()
    }

    fn read_exact_at(
        &self,
        cx: &Cx,
        offset: ByteOffset,
        bytes: &mut [u8],
    ) -> ffs_error::Result<()> {
        self.device.read_exact_at(cx, offset, bytes)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, bytes: &[u8]) -> ffs_error::Result<()> {
        if let Some(relative) = self.slot.checked_sub(offset.0)
            && relative + 32 <= bytes.len() as u64
        {
            let start = relative as usize;
            let proposed = &bytes[start..start + 32];
            let mut state = self.device.state.lock().unwrap();
            let mut previous = [0; 32];
            state.read(self.slot, &mut previous);
            if !matches!(proposed[0], 0 | 0xE5) && proposed != previous {
                state.put(offset.0, &bytes[..start + self.prefix]);
                state.persist();
                return Err(io::Error::other("torn live binding").into());
            }
        }
        self.device.write_all_at(cx, offset, bytes)
    }

    fn sync(&self, cx: &Cx) -> ffs_error::Result<()> {
        self.device.sync(cx)
    }
}

#[test]
fn torn_live_binding_cannot_publish_mixed_directory_or_file_metadata() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for overwrite in [false, true] {
            let image = Image::new(kind, 512, false);
            let slot = image.root + 32;
            let (expected, prefix) = if overwrite {
                assert_eq!(rename_target(&image, "TARGET.BIN").0, slot);
                let mut state = image.device.state.lock().unwrap();
                state.put(slot + 28, &1_u32.to_le_bytes());
                state.persist();
                let mut expected = [0; 32];
                state.read(image.root, &mut expected);
                expected[..11].copy_from_slice(b"TARGET  BIN");
                // A one-step live overwrite would expose the source head
                // with the old target's length.
                (expected, 28)
            } else {
                let mut stale = short_entry(b"STALE   BIN", 5, 4);
                stale[0] = 0;
                {
                    let mut dev_state = image.device.state.lock().unwrap();
                    dev_state.put(slot, &stale);
                    dev_state.persist();
                }
                let control = Image::new(kind, 512, false);
                mkdir::mkdir_in_volume(&cx, &control.volume(), "/NEW", NOW, false).unwrap();
                // A one-step mkdir would make the old file record live.
                (control.bytes(control.root + 32, 32).try_into().unwrap(), 1)
            };
            let volume = FatVolume::from_device(
                &cx,
                Box::new(TornBinding {
                    device: image.device.clone(),
                    slot,
                    prefix,
                }),
                image.base,
                image.geometry.volume_bytes(),
            )
            .unwrap();
            let result = if overwrite {
                mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", "/TARGET.BIN", false)
            } else {
                mkdir::mkdir_in_volume(&cx, &volume, "/NEW", NOW, false)
            };
            assert!(format!("{:#}", result.unwrap_err()).contains("torn live binding"));
            assert_eq!(image.bytes(slot, 32), expected);
            assert_eq!(contents(&volume, "/KEEP.BIN"), b"SAFE");
            if overwrite {
                assert_eq!(contents(&volume, "/TARGET.BIN"), b"SAFE");
            } else {
                let directory = volume.resolve(&cx, "/NEW").unwrap().unwrap();
                assert!(
                    volume
                        .list(&cx, directory.directory().unwrap())
                        .unwrap()
                        .is_empty()
                );
            }
            image.guards();
        }
    }
}

#[test]
fn torn_rename_binding_preserves_exact_alias_spelling_and_payload() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        // An 8.3 rename reuses the existing slot. Mixed case needs an LFN
        // and relocates the first root entry because nothing precedes it.
        for (name, relocated) in [("/NEXT.BIN", false), ("/Keep.bin", true)] {
            let control = Image::new(kind, 512, false);
            let ordinary = control.volume();
            mkdir::rename_in_volume(&cx, &ordinary, "/KEEP.BIN", name, false).unwrap();
            let entry = ordinary.resolve(&cx, name).unwrap().unwrap();
            let slot = control.base + entry.offset;
            assert_eq!(slot != control.root, relocated);
            let expected = control.bytes(slot, 32);

            let image = Image::new(kind, 512, false);
            let volume = FatVolume::from_device(
                &cx,
                Box::new(TornBinding {
                    device: image.device.clone(),
                    slot,
                    prefix: 1,
                }),
                image.base,
                image.geometry.volume_bytes(),
            )
            .unwrap();
            let error =
                mkdir::rename_in_volume(&cx, &volume, "/KEEP.BIN", name, false).unwrap_err();
            assert!(format!("{error:#}").contains("torn live binding"));
            assert_eq!(image.bytes(slot, 32), expected);
            assert_eq!(
                volume.resolve(&cx, name).unwrap().unwrap().name().unwrap(),
                &name[1..]
            );
            assert_eq!(contents(&volume, name), b"SAFE");
            image.guards();
        }
    }
}

impl ByteDevice for LostRetirement {
    fn len_bytes(&self) -> u64 {
        self.device.len_bytes()
    }

    fn read_exact_at(
        &self,
        cx: &Cx,
        offset: ByteOffset,
        bytes: &mut [u8],
    ) -> ffs_error::Result<()> {
        self.device.read_exact_at(cx, offset, bytes)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, bytes: &[u8]) -> ffs_error::Result<()> {
        checkpoint(cx)?;
        if let Some(relative) = self.slot.checked_sub(offset.0)
            && relative < bytes.len() as u64
            && bytes[relative as usize] == 0xE5
        {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Ok(());
        }
        self.device.write_all_at(cx, offset, bytes)
    }

    fn sync(&self, cx: &Cx) -> ffs_error::Result<()> {
        self.device.sync(cx)
    }
}

fn retirement_fixture(kind: FatKind, sector: u32, directory: bool) -> (Image, String) {
    let image = Image::new(kind, sector, kind == FatKind::Fat32);
    let path = if directory {
        let path = "/Empty long directory";
        mkdir::mkdir_in_volume(&Cx::for_testing(), &image.volume(), path, NOW, false).unwrap();
        path.to_owned()
    } else {
        rename_target(&image, "Retired long file.bin");
        "/Retired long file.bin".to_owned()
    };
    image.device.state.lock().unwrap().operations = 0;
    (image, path)
}

fn retire(
    cx: &Cx,
    volume: &FatVolume,
    path: &str,
    operation: &str,
    dry_run: bool,
) -> anyhow::Result<serde_json::Value> {
    match operation {
        "unlink" => mkdir::unlink_in_volume(cx, volume, path, dry_run),
        "rmdir" => mkdir::rmdir_in_volume(cx, volume, path, dry_run),
        "rename" => mkdir::rename_in_volume(cx, volume, path, "/KEEP.BIN", dry_run),
        _ => panic!("unknown retirement test operation"),
    }
}

#[test]
fn retirement_preserves_native_metadata_and_reclaims_only_after_verified_deletion() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for sector in [512, 4096] {
            for operation in ["unlink", "rmdir"] {
                let (image, path) = retirement_fixture(kind, sector, operation == "rmdir");
                let volume = image.volume();
                let entry = volume.resolve(&cx, &path).unwrap().unwrap();
                let long_count = entry.native.long_name.as_ref().unwrap().len().div_ceil(13);
                let start = image.base + entry.offset - long_count as u64 * 32;
                let before_slots = image.bytes(start, (long_count + 1) * 32);
                let before = volume.check(&cx).unwrap();
                let dry = retire(&cx, &volume, &path, operation, true).unwrap();
                assert_eq!(image.device.state.lock().unwrap().operations, 0);
                assert_eq!(image.bytes(start, before_slots.len()), before_slots);
                let result = retire(&cx, &volume, &path, operation, false).unwrap();
                assert_eq!(dry["free_clusters_after"], result["free_clusters_after"]);
                for (index, original) in before_slots.as_chunks::<32>().0.iter().enumerate() {
                    let actual = image.bytes(start + index as u64 * 32, 32);
                    assert_eq!(actual[0], 0xE5);
                    assert_eq!(&actual[1..], &original[1..]);
                }
                assert!(matches!(
                    volume.resolve(&cx, &path),
                    Err(FfsError::NotFound(_))
                ));
                let after = volume.check(&cx).unwrap();
                assert!(after.clean && after.complete && after.namespace_complete);
                assert_eq!(after.free_clusters, before.free_clusters + 1);
                assert_eq!(after.files, before.files - u64::from(operation == "unlink"));
                assert_eq!(
                    after.directories,
                    before.directories - u64::from(operation == "rmdir")
                );
                image.guards();
            }
        }
    }
}

#[test]
fn retirement_lost_acknowledged_short_and_long_writes_never_release_allocation() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for sector in [512, 4096] {
            for operation in ["unlink", "rmdir", "rename"] {
                for lose_short in [true, false] {
                    let (image, path) = retirement_fixture(kind, sector, operation == "rmdir");
                    let ordinary = image.volume();
                    let entry = ordinary.resolve(&cx, &path).unwrap().unwrap();
                    let long_count = entry.native.long_name.as_ref().unwrap().len().div_ceil(13);
                    let first_long = image.base + entry.offset - long_count as u64 * 32;
                    let slot = if lose_short {
                        image.base + entry.offset
                    } else {
                        first_long
                    };
                    let snapshot = image.device.state.lock().unwrap().clone();
                    let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    let volume = FatVolume::from_device(
                        &cx,
                        Box::new(LostRetirement {
                            device: image.device.clone(),
                            slot,
                            dropped: Arc::clone(&dropped),
                        }),
                        image.base,
                        image.geometry.volume_bytes(),
                    )
                    .unwrap();
                    let error = retire(&cx, &volume, &path, operation, false).unwrap_err();
                    assert!(
                        format!("{error:#}").contains("retirement readback failed"),
                        "{error:#}"
                    );
                    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst) > 0);
                    assert!(validate_boot_state(&cx, &ordinary).is_err());
                    let width = kind.entry_bytes() as usize;
                    for cluster in [entry.native.first_cluster, 5] {
                        for copy in 0..2 {
                            let at =
                                image.base + image.geometry.entry_offset(copy, cluster).unwrap();
                            let mut old = vec![0; width];
                            snapshot.read(at, &mut old);
                            assert_eq!(
                                image.bytes(at, width),
                                old,
                                "{operation} released a chain after a lost tombstone write"
                            );
                        }
                    }
                    if lose_short {
                        let mut old = [0; 32];
                        snapshot.read(image.base + entry.offset, &mut old);
                        assert_eq!(image.bytes(image.base + entry.offset, 32), old);
                        let mut original_lfn = vec![0; long_count * 32];
                        snapshot.read(first_long, &mut original_lfn);
                        assert_eq!(
                            image.bytes(first_long, original_lfn.len()),
                            original_lfn,
                            "long names must survive an unverified short-entry deletion"
                        );
                    } else {
                        assert_eq!(image.bytes(image.base + entry.offset, 1), [0xE5]);
                    }
                    image.guards();
                }
            }
        }
    }
}

#[test]
fn retirement_write_and_flush_cuts_never_leave_live_entries_in_free_clusters() {
    let cx = Cx::for_testing();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for operation in ["unlink", "rmdir"] {
            let (control, path) = retirement_fixture(kind, 512, operation == "rmdir");
            retire(&cx, &control.volume(), &path, operation, false).unwrap();
            let operations = control.device.state.lock().unwrap().operations;
            for fail in 1..=operations {
                for tear in [0, 1, 31, 511] {
                    let (image, path) = retirement_fixture(kind, 512, operation == "rmdir");
                    let volume = image.volume();
                    let entry = volume.resolve(&cx, &path).unwrap().unwrap();
                    {
                        let mut state = image.device.state.lock().unwrap();
                        state.fail = Some(fail);
                        state.tear = tear;
                    }
                    assert!(retire(&cx, &volume, &path, operation, false).is_err());
                    let state = image.device.state.lock().unwrap().clone();
                    for retain_pending in [false, true] {
                        let mut crashed = state.clone();
                        if retain_pending {
                            crashed.persist();
                        } else {
                            crashed.pending.clear();
                        }
                        let mut short = [0; 32];
                        crashed.read(image.base + entry.offset, &mut short);
                        if short[0] != 0xE5 && short[0] != 0 {
                            let cluster = raw_cluster(kind, &short);
                            assert_eq!(cluster, entry.native.first_cluster);
                            for copy in volume.copies() {
                                let mut fat = [0; 4];
                                let width = kind.entry_bytes() as usize;
                                let at = image.base
                                    + image.geometry.entry_offset(copy, cluster).unwrap();
                                crashed.read(at, &mut fat[..width]);
                                assert_eq!(
                                    kind.decode_entry(u32::from_le_bytes(fat)),
                                    FatEntry::End,
                                    "{operation} left a live entry on free storage: {kind:?}, fail={fail}, tear={tear}"
                                );
                            }
                        }
                    }
                    image.guards();
                }
            }
        }
    }
}

#[test]
fn retirement_cancelled_requests_preserve_all_namespace_and_allocation_bytes() {
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        for operation in ["unlink", "rmdir", "rename"] {
            let (image, path) = retirement_fixture(kind, 512, operation == "rmdir");
            let volume = image.volume();
            let before = image.device.state.lock().unwrap().clone();
            let cx = Cx::for_testing();
            cx.cancel_with(
                asupersync::types::CancelKind::User,
                Some("cancel removal before mutation"),
            );
            assert!(retire(&cx, &volume, &path, operation, false).is_err());
            let after = image.device.state.lock().unwrap();
            assert_eq!(after.operations, 0);
            assert_eq!(after.durable, before.durable);
            assert_eq!(after.pending, before.pending);
        }
    }
}
