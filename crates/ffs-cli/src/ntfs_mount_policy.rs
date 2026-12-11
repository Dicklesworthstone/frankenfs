//! Explicit NTFS mount identity policy shared by the unified and native CLIs.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use ffs_ntfs::security_policy::{NtfsSidMap, NtfsSidPolicy};
use ffs_ondisk::ntfs_security::NtfsSid;

fn parse_mappings(specs: &[String], flag: &str) -> Result<BTreeMap<u32, NtfsSid>> {
    let mut mappings = BTreeMap::new();
    for spec in specs {
        let (id, sid) = spec
            .split_once('=')
            .with_context(|| format!("invalid --{flag} {spec:?} (expected <id>=<SID>)"))?;
        let id = id
            .parse::<u32>()
            .with_context(|| format!("invalid numeric ID in --{flag} {spec:?}"))?;
        let sid = NtfsSid::parse_str(sid.trim())
            .with_context(|| format!("invalid SID in --{flag} {spec:?}"))?;
        if let Some(previous) = mappings.insert(id, sid.clone())
            && previous != sid
        {
            bail!("conflicting --{flag} entries for ID {id}");
        }
        if mappings
            .iter()
            .any(|(&other_id, other_sid)| other_id != id && *other_sid == sid)
        {
            bail!("--{flag} maps the same SID to more than one ID");
        }
    }
    Ok(mappings)
}

/// Build the explicit host identity policy before opening a writable image.
/// Mapping is opt-in, and DACL enforcement is independently opt-in. Either
/// enforcement or an explicit mapping also enables native SID projection.
pub fn build_mount_sid_policy(
    uid: u32,
    gid: u32,
    sid_map: bool,
    enforce_acl: bool,
    uid_maps: &[String],
    gid_maps: &[String],
) -> Result<NtfsSidPolicy> {
    if !sid_map && !enforce_acl && uid_maps.is_empty() && gid_maps.is_empty() {
        return Ok(NtfsSidPolicy::Synthetic { uid, gid });
    }
    let map = NtfsSidMap {
        enforce_acl,
        fallback_uid: uid,
        fallback_gid: gid,
        uid_to_sid: parse_mappings(uid_maps, "uid-map")?,
        gid_to_sid: parse_mappings(gid_maps, "gid-map")?,
        ..NtfsSidMap::default()
    };
    Ok(NtfsSidPolicy::Mapped {
        caller_uid: uid,
        caller_gid: gid,
        map,
    })
}

/// Native NTFS currently evaluates a mount's fixed caller identity. Keep mapped
/// mounts owner-only until per-request credentials can supply distinct tokens.
pub fn restrict_mount_to_caller(
    policy: &NtfsSidPolicy,
    options: &mut ffs_fuse::MountOptions,
) -> Result<()> {
    if matches!(policy, NtfsSidPolicy::Mapped { .. }) {
        if options.allow_other {
            bail!(
                "NTFS SID/ACL mounts cannot use --allow-other: native policy uses the mount caller's identity"
            );
        }
        // fusermount3 can add allow_other implicitly for auto_unmount.
        options.auto_unmount = false;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_default_and_independent_mapping_and_enforcement() {
        assert_eq!(
            build_mount_sid_policy(1001, 2000, false, false, &[], &[]).unwrap(),
            NtfsSidPolicy::Synthetic {
                uid: 1001,
                gid: 2000
            }
        );
        for (sid_map, enforce_acl) in [(true, false), (false, true), (true, true)] {
            let NtfsSidPolicy::Mapped {
                caller_uid,
                caller_gid,
                map,
            } = build_mount_sid_policy(1001, 2000, sid_map, enforce_acl, &[], &[]).unwrap()
            else {
                panic!("explicit mount policy must be mapped")
            };
            assert_eq!((caller_uid, caller_gid), (1001, 2000));
            assert_eq!((map.fallback_uid, map.fallback_gid), (1001, 2000));
            assert_eq!(map.enforce_acl, enforce_acl);
            assert_eq!(
                map.sid_for_uid(1001).unwrap(),
                NtfsSid::parse_str("S-1-5-88-1-1001").unwrap()
            );
            assert_eq!(
                map.sid_for_gid(2000).unwrap(),
                NtfsSid::parse_str("S-1-5-88-2-2000").unwrap()
            );
        }
    }

    #[test]
    fn explicit_maps_activate_projection_and_preserve_canonical_sids() {
        let users = vec!["1001=S-1-0x5-21-42-1001".into()];
        let groups = vec!["2000=S-1-5-32-545".into()];
        let NtfsSidPolicy::Mapped { map, .. } =
            build_mount_sid_policy(1001, 2000, false, false, &users, &groups).unwrap()
        else {
            panic!("explicit mappings enable projection")
        };
        assert!(!map.enforce_acl);
        let user = NtfsSid::parse_str("S-1-5-21-42-1001").unwrap();
        let group = NtfsSid::parse_str("S-1-5-32-545").unwrap();
        assert_eq!(map.sid_for_uid(1001).unwrap(), user);
        assert_eq!(map.uid_for_sid(&user), 1001);
        assert_eq!(map.sid_for_gid(2000).unwrap(), group);
        assert_eq!(map.gid_for_sid(&group), 2000);
    }

    #[test]
    fn invalid_and_ambiguous_mappings_are_rejected() {
        let too_many_subauthorities = format!("1001=S-1-5{}", "-1".repeat(16));
        for spec in [
            "1001",
            "bad=S-1-5-18",
            "4294967296=S-1-5-18",
            "1001=S-2-5-18",
            "1001=S-1-281474976710656-1",
            "1001=S-1-5-4294967296",
            too_many_subauthorities.as_str(),
        ] {
            let maps = vec![spec.to_owned()];
            for (users, groups) in [(maps.as_slice(), &[][..]), (&[][..], maps.as_slice())] {
                assert!(
                    build_mount_sid_policy(1001, 2000, false, false, users, groups).is_err(),
                    "invalid mapping admitted: {spec}"
                );
            }
        }
        for maps in [
            vec!["1001=S-1-5-18".into(), "1001=S-1-5-19".into()],
            vec!["1001=S-1-5-18".into(), "1002=S-1-5-18".into()],
        ] {
            assert!(build_mount_sid_policy(1001, 2000, false, false, &maps, &[]).is_err());
            assert!(build_mount_sid_policy(1001, 2000, false, false, &[], &maps).is_err());
        }
    }

    #[test]
    fn mapped_mounts_refuse_shared_access_and_implicit_auto_unmount() {
        for enforce_acl in [false, true] {
            let policy = build_mount_sid_policy(1001, 2000, true, enforce_acl, &[], &[]).unwrap();
            let mut options = ffs_fuse::MountOptions::default();
            restrict_mount_to_caller(&policy, &mut options).unwrap();
            assert!(!options.allow_other);
            assert!(!options.auto_unmount);
            options.allow_other = true;
            assert!(restrict_mount_to_caller(&policy, &mut options).is_err());
        }
        let mut options = ffs_fuse::MountOptions {
            allow_other: true,
            ..Default::default()
        };
        restrict_mount_to_caller(
            &NtfsSidPolicy::Synthetic {
                uid: 1001,
                gid: 2000,
            },
            &mut options,
        )
        .unwrap();
        assert!(options.allow_other);
        assert!(options.auto_unmount);
    }
}
