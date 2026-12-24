//! Extra declarative tests covering lock drift, projection validation, and
//! graph edge cases.

use indoc::formatdoc;
use pm_core::{
    CoreError, EnvMode, LayoutRule, LockedPackage, LockedSigner, Lockfile, Manifest, PackageSource,
    Projection, ProjectionRegistry, ProjectionSpec, presets,
};
use rstest::rstest;

fn valid_hash(ch: char) -> String {
    ch.to_string().repeat(64)
}

fn valid_sha(ch: char) -> String {
    ch.to_string().repeat(40)
}

fn sample_signer(scheme: &str) -> LockedSigner {
    LockedSigner {
        scheme: scheme.to_owned(),
        issuer: Some("https://token.actions.githubusercontent.com".to_owned()),
        key_id: "repo:org/pkg:ref:refs/heads/main".to_owned(),
        pin_workflow: true,
        repository_id: Some("12345".to_owned()),
        signed_project: Some("github.com/org/pkg".to_owned()),
        fingerprint: Some("ps1_aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        attested_by: Some("vendor".to_owned()),
        list_sequence: None,
    }
}

fn base_packslip_lock() -> LockedPackage {
    LockedPackage {
        source: "packslip:github.com/org/pkg".to_owned(),
        version: "1.0.0".to_owned(),
        projection: "nu".to_owned(),
        mount: "pkg".to_owned(),
        resource: None,
        subpath: None,
        resource_subpath: None,
        strip_prefix: None,
        signer: Some(sample_signer("sigstore-oidc")),
        archive_sha256: Some(valid_hash('a')),
        source_commit: None,
        manifest_digest: None,
        tree_blake3: valid_hash('b'),
        dependencies: Vec::new(),
    }
}

#[test]
fn detects_every_manifest_to_lock_drift_field() {
    let manifest_raw = formatdoc! {r#"
        [packages.pkg]
        source = "packslip:github.com/org/pkg"
        version = "2.0.0"
        projection = "assets"
        mount = "other"
        resource = "asset/pkg"
        subpath = "sub"
        strip_prefix = false
        fingerprint = "ps1_bbbbbbbbbbbbbbbbbbbbbbbbbb"
    "#};
    let manifest = Manifest::parse(&manifest_raw).expect("manifest parses");
    let mut lock = Lockfile::new();
    let mut entry = base_packslip_lock();
    entry.source = "packslip:github.com/other/pkg".to_owned();
    lock.packages.insert("pkg".to_owned(), entry);

    let drifts = lock
        .verify_matches_manifest(&manifest)
        .expect_err("all drifted fields must be reported");
    let mut reasons = drifts.iter().map(ToString::to_string).collect::<Vec<_>>();
    reasons.sort();
    assert_eq!(
        reasons,
        vec![
            "package 'pkg': mount changed from 'pkg' to 'other'",
            "package 'pkg': projection changed from 'nu' to 'assets'",
            r#"package 'pkg': resource changed from None to Some("asset/pkg")"#,
            r#"package 'pkg': signer fingerprint changed from Some("ps1_aaaaaaaaaaaaaaaaaaaaaaaaaa") to 'ps1_bbbbbbbbbbbbbbbbbbbbbbbbbb'"#,
            "package 'pkg': source changed from 'packslip:github.com/other/pkg' to 'packslip:github.com/org/pkg'",
            "package 'pkg': strip_prefix changed from true to false",
            r#"package 'pkg': subpath changed from None to Some("sub")"#,
            "package 'pkg': version changed from '1.0.0' to '2.0.0'",
        ]
    );

    let pubkey_raw = formatdoc! {r#"
        [packages.pkg]
        source = "packslip:github.com/org/pkg"
        version = "1.0.0"
        projection = "nu"
        pubkey = "RWQf6LRCGA9i53mlYecO4KsT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
    "#};
    let pubkey_manifest = Manifest::parse(&pubkey_raw).expect("pubkey manifest parses");
    let pubkey_drifts = lock
        .verify_matches_manifest(&pubkey_manifest)
        .expect_err("pubkey mismatch must fail");
    assert!(pubkey_drifts.iter().any(
        |d| d.reason == "manifest pins 'pubkey' but pm.lock is not signed with 'sigstore-key'"
    ));
}

#[rstest]
#[case::unpinned_oci(
    indoc::indoc! {r#"
        [packages.p]
        source = "oci:ghcr.io/org/pkg:latest"
        projection = "nu"
    "#},
    "oci source must include '@sha256:<digest>'"
)]
#[case::unpinned_git(
    indoc::indoc! {r#"
        [packages.p]
        source = "git:https://github.com/org/pkg.git"
        rev = "main"
        projection = "nu"
    "#},
    "git source must pin a 40-hex commit SHA"
)]
fn flags_unpinned_sources_in_drift_check(#[case] raw: &str, #[case] expected: &str) {
    let manifest = Manifest::parse(raw).expect("manifest parses");
    let lock = Lockfile::new();
    let drifts = lock
        .verify_matches_manifest(&manifest)
        .expect_err("unpinned source must fail");
    assert!(
        drifts.iter().any(|d| d.reason.contains(expected)),
        "expected {expected:?} in {drifts:?}"
    );
}

#[rstest]
#[case::bad_tree_blake3("bad-hash", Some("a"), None, None, "tree_blake3")]
#[case::bad_archive_sha("b", Some("bad"), None, None, "archive_sha256")]
#[case::bad_source_commit("b", Some("a"), Some("bad"), None, "source_commit")]
#[case::bad_manifest_digest("b", Some("a"), None, Some("bad"), "manifest_digest")]
fn rejects_invalid_lock_digests(
    #[case] tree_ch: &str,
    #[case] archive: Option<&str>,
    #[case] commit: Option<&str>,
    #[case] manifest_digest: Option<&str>,
    #[case] expected_field: &str,
) {
    let mut lock = Lockfile::new();
    let mut entry = base_packslip_lock();
    entry.tree_blake3 = if tree_ch.len() == 1 {
        valid_hash(tree_ch.chars().next().expect("char"))
    } else {
        tree_ch.to_owned()
    };
    entry.archive_sha256 = archive.map(|s| {
        if s.len() == 1 {
            valid_hash(s.chars().next().expect("char"))
        } else {
            s.to_owned()
        }
    });
    entry.source_commit = commit.map(str::to_owned);
    entry.manifest_digest = manifest_digest.map(str::to_owned);
    lock.packages.insert("pkg".to_owned(), entry);

    let err = lock.validate().expect_err("invalid digest must fail");
    assert!(
        err.to_string().contains(expected_field),
        "expected {expected_field} in {err}"
    );
}

fn assert_invalid_pin(err: &CoreError) {
    assert!(
        matches!(
            err,
            CoreError::InvalidPin {
                package: _,
                reason: _
            }
        ),
        "{err}"
    );
}

fn assert_nested_conflict(err: &CoreError) {
    assert!(
        matches!(
            err,
            CoreError::NestedConflict {
                package: _,
                requester: _,
                reason: _
            }
        ),
        "{err}"
    );
}

#[test]
fn rejects_missing_lock_pins_for_each_source() {
    // Packslip missing signer.
    let mut l1 = Lockfile::new();
    let mut e1 = base_packslip_lock();
    e1.signer = None;
    l1.packages.insert("p".to_owned(), e1);
    let err = l1.validate().expect_err("missing signer must fail");
    assert_invalid_pin(&err);

    // Packslip missing both archive_sha256 and source_commit.
    let mut l2 = Lockfile::new();
    let mut e2 = base_packslip_lock();
    e2.archive_sha256 = None;
    e2.source_commit = None;
    l2.packages.insert("p".to_owned(), e2);
    let err = l2
        .validate()
        .expect_err("missing archive_sha256 and source_commit must fail");
    assert_invalid_pin(&err);

    // OCI missing manifest_digest.
    let mut l3 = Lockfile::new();
    let mut e3 = base_packslip_lock();
    e3.source = format!("oci:ghcr.io/org/pkg@sha256:{}", valid_hash('c'));
    e3.manifest_digest = None;
    l3.packages.insert("p".to_owned(), e3);
    let err = l3
        .validate()
        .expect_err("missing manifest_digest must fail");
    assert_invalid_pin(&err);

    // Git non-SHA version.
    let mut l4 = Lockfile::new();
    let mut e4 = base_packslip_lock();
    e4.source = "git:https://github.com/org/pkg.git".to_owned();
    e4.version = "main".to_owned();
    e4.signer = None;
    l4.packages.insert("p".to_owned(), e4);
    let err = l4.validate().expect_err("non-sha git version must fail");
    assert_invalid_pin(&err);

    // Valid Git entry passes.
    let mut l5 = Lockfile::new();
    let mut e5 = base_packslip_lock();
    e5.source = "git:https://github.com/org/pkg.git".to_owned();
    e5.version = valid_sha('d');
    e5.signer = None;
    l5.packages.insert("p".to_owned(), e5);
    l5.validate().expect("valid git lock passes");
}

#[rstest]
#[case::bad_shorthand(r#"layout = "bogus""#)]
#[case::missing_kind(r#"layout = { ext = "nu" }"#)]
#[case::duplicate_kind(r#"layout = { kind = "file", kind = "any" }"#)]
#[case::extra_on_file(r#"layout = { kind = "file", ext = "nu" }"#)]
#[case::unknown_on_file_or_entry(
    r#"layout = { kind = "file-or-entry", ext = "nu", entry = "m", required = ["a"] }"#
)]
#[case::extra_on_dir_with(r#"layout = { kind = "directory-with", ext = "nu", required = ["a"] }"#)]
#[case::unknown_kind(r#"layout = { kind = "symlink" }"#)]
#[case::unknown_field(r#"layout = { kind = "any", bogus = true }"#)]
fn rejects_malformed_layout_rules(#[case] layout_line: &str) {
    let raw = formatdoc! {r#"
        [projections.custom]
        dir = "custom"
        {layout_line}
    "#};
    let err = Manifest::parse(&raw).expect_err("malformed layout rule must fail");
    assert!(matches!(err, CoreError::ManifestParse(_)), "{err}");
}

#[rstest]
#[case::any(LayoutRule::Any)]
#[case::file(LayoutRule::File)]
#[case::directory(LayoutRule::Directory)]
#[case::file_or_entry(LayoutRule::FileOrEntry { ext: "nu".to_owned(), entry: "mod.nu".to_owned() })]
#[case::directory_with(LayoutRule::DirectoryWith { required: vec!["SKILL.md".to_owned()] })]
fn serializes_and_reparses_all_layout_rules(#[case] layout: LayoutRule) {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Wrapper {
        layout: LayoutRule,
    }
    let mut reg = ProjectionRegistry::with_builtins();
    let spec = ProjectionSpec {
        dir: "custom-dir".to_owned(),
        resource_prefix: Some("custom".to_owned()),
        env_var: Some("CUSTOM_DIRS".to_owned()),
        env_mode: EnvMode::Prepend,
        layout: layout.clone(),
    };
    reg.register("custom", &spec).expect("register ok");
    let proj = reg.get("custom").expect("exists");
    assert_eq!(proj.layout, layout);

    let encoded = toml::to_string(&Wrapper {
        layout: layout.clone(),
    })
    .expect("serialize");
    let back: Wrapper = toml::from_str(&encoded).expect("deserialize");
    assert_eq!(back.layout, layout);
}

#[test]
fn rejects_invalid_projection_fields_and_conflicts() {
    let mut reg = ProjectionRegistry::with_builtins();

    // Conflicting merge with built-in preset.
    let mut bad_nu = presets::nu();
    bad_nu.dir = "other-nu".to_owned();
    let err = reg
        .merge_checked(&bad_nu)
        .expect_err("conflicting builtin merge must fail");
    assert!(
        matches!(err, CoreError::InvalidProjection { name: _, reason: _ }),
        "{err}"
    );

    // Identical merge is a no-op.
    reg.merge_checked(&presets::nu()).expect("identical ok");

    // Merge new valid projection.
    let custom = Projection {
        name: "templates".to_owned(),
        dir: "templates".to_owned(),
        resource_prefix: Some("tpl".to_owned()),
        env_var: Some("TPL_DIR".to_owned()),
        env_mode: EnvMode::Set,
        layout: LayoutRule::Directory,
    };
    reg.merge_checked(&custom).expect("new projection ok");

    // Duplicate directory with another projection.
    let dup_dir = ProjectionSpec {
        dir: "templates".to_owned(),
        resource_prefix: None,
        env_var: None,
        env_mode: EnvMode::Set,
        layout: LayoutRule::Any,
    };
    let err = reg
        .register("other", &dup_dir)
        .expect_err("duplicate projection dir must fail");
    assert!(
        matches!(
            err,
            CoreError::DuplicateProjectionDir {
                first: _,
                second: _,
                dir: _
            }
        ),
        "{err}"
    );
}

#[rstest]
#[case::bad_name("BadName", "ok", None, None, LayoutRule::Any)]
#[case::empty_dir("ok", "", None, None, LayoutRule::Any)]
#[case::abs_dir("ok", "/abs", None, None, LayoutRule::Any)]
#[case::backslash_dir("ok", "a\\b", None, None, LayoutRule::Any)]
#[case::double_slash_dir("ok", "a//b", None, None, LayoutRule::Any)]
#[case::parent_dir("ok", "../up", None, None, LayoutRule::Any)]
#[case::ctrl_dir("ok", "bad\tctrl", None, None, LayoutRule::Any)]
#[case::bad_prefix("ok", "d1", Some("BadPrefix"), None, LayoutRule::Any)]
#[case::lower_env("ok", "d2", None, Some("lower_var"), LayoutRule::Any)]
#[case::dot_ext(
    "ok",
    "d3",
    None,
    None,
    LayoutRule::FileOrEntry {
        ext: ".nu".to_owned(),
        entry: "mod.nu".to_owned(),
    }
)]
#[case::empty_required(
    "ok",
    "d4",
    None,
    None,
    LayoutRule::DirectoryWith {
        required: Vec::new(),
    }
)]
fn rejects_invalid_projection_specs(
    #[case] name: &str,
    #[case] dir: &str,
    #[case] prefix: Option<&str>,
    #[case] env_var: Option<&str>,
    #[case] layout: LayoutRule,
) {
    let mut reg = ProjectionRegistry::with_builtins();
    let spec = ProjectionSpec {
        dir: dir.to_owned(),
        resource_prefix: prefix.map(str::to_owned),
        env_var: env_var.map(str::to_owned),
        env_mode: EnvMode::Set,
        layout,
    };
    let err = reg
        .register(name, &spec)
        .expect_err("invalid projection spec must fail");
    assert!(
        matches!(err, CoreError::InvalidProjection { name: _, reason: _ }),
        "expected InvalidProjection for {name}/{dir}, got {err}"
    );
}

#[rstest]
#[case::both(Some("res/a"), Some("sub/b"), Some("res/a/sub/b"))]
#[case::base_empty(Some("/"), Some("sub/b"), Some("sub/b"))]
#[case::extra_empty(Some("res/a"), Some("/"), Some("res/a"))]
#[case::base_only(Some("res/a/"), None, Some("res/a"))]
#[case::extra_only(None, Some("/sub/"), Some("sub"))]
#[case::neither(None, None, None)]
fn combines_effective_subpath(
    #[case] resource_subpath: Option<&str>,
    #[case] subpath: Option<&str>,
    #[case] expected: Option<&str>,
) {
    let mut entry = base_packslip_lock();
    entry.resource_subpath = resource_subpath.map(str::to_owned);
    entry.subpath = subpath.map(str::to_owned);
    assert_eq!(entry.effective_subpath().as_deref(), expected);
}

#[test]
fn rejects_lockfile_invalid_paths_duplicate_mounts_and_bad_version() {
    let mut bad_ver = Lockfile::new();
    bad_ver.version = 99;
    let err = bad_ver
        .validate()
        .expect_err("unsupported version rejected");
    assert!(
        matches!(
            err,
            CoreError::UnsupportedLockVersion {
                found: 99,
                expected: _
            }
        ),
        "{err}"
    );

    let mut bad_mount = Lockfile::new();
    let mut e_mount = base_packslip_lock();
    e_mount.mount = "../escape".to_owned();
    bad_mount.packages.insert("p".to_owned(), e_mount);
    let err = bad_mount.validate().expect_err("bad mount rejected");
    assert!(
        matches!(
            err,
            CoreError::InvalidRelativePath {
                package: _,
                field: "mount",
                path: _,
                reason: _
            }
        ),
        "{err}"
    );

    let mut bad_sub = Lockfile::new();
    let mut e_sub = base_packslip_lock();
    e_sub.subpath = Some("../escape".to_owned());
    bad_sub.packages.insert("p".to_owned(), e_sub);
    let err = bad_sub.validate().expect_err("bad subpath rejected");
    assert!(
        matches!(
            err,
            CoreError::InvalidRelativePath {
                field: "subpath",
                package: _,
                path: _,
                reason: _
            }
        ),
        "{err}"
    );

    let mut bad_res_sub = Lockfile::new();
    let mut entry_res = base_packslip_lock();
    entry_res.resource_subpath = Some("/abs".to_owned());
    bad_res_sub.packages.insert("p".to_owned(), entry_res);
    let err = bad_res_sub
        .validate()
        .expect_err("bad resource_subpath rejected");
    assert!(
        matches!(
            err,
            CoreError::InvalidRelativePath {
                field: "resource_subpath",
                package: _,
                path: _,
                reason: _
            }
        ),
        "{err}"
    );

    let mut dup = Lockfile::new();
    let e1 = base_packslip_lock();
    let e2 = base_packslip_lock();
    dup.packages.insert("a".to_owned(), e1);
    dup.packages.insert("b".to_owned(), e2);
    let err = dup.validate().expect_err("duplicate lock mount rejected");
    assert!(
        matches!(
            err,
            CoreError::MountConflict {
                projection: _,
                mount: _,
                first: _,
                second: _
            }
        ),
        "{err}"
    );
}

#[test]
fn resolves_nested_graph_mount_clash() {
    let sha_a = valid_sha('a');
    let root_raw = formatdoc! {r#"
        [packages.parent]
        source = "git:https://github.com/org/parent.git"
        rev = "{sha_a}"
        projection = "nu"

        [packages.sibling]
        source = "git:https://github.com/org/sibling.git"
        rev = "{sha_a}"
        projection = "nu"
        mount = "shared"
    "#};
    let root = Manifest::parse(&root_raw).expect("root parses");

    // Mount clash from nested package.
    let nested_clash = formatdoc! {r#"
        [packages.other]
        source = "git:https://github.com/org/other.git"
        rev = "{sha_a}"
        projection = "nu"
        mount = "shared"
    "#};
    let err = pm_core::resolve_graph(&root, |pkg| {
        if pkg.key == "parent" {
            Ok(Some(Manifest::parse(&nested_clash).expect("nested")))
        } else {
            Ok(None)
        }
    })
    .expect_err("nested mount clash rejected");
    assert!(
        matches!(
            err,
            CoreError::MountConflict {
                projection: _,
                mount: _,
                first: _,
                second: _
            }
        ),
        "{err}"
    );
}

#[test]
fn resolves_nested_graph_package_conflicts() {
    let sha_a = valid_sha('a');
    let sha_b = valid_sha('b');
    let root_raw = formatdoc! {r#"
        [packages.parent]
        source = "git:https://github.com/org/parent.git"
        rev = "{sha_a}"
        projection = "nu"

        [packages.sibling]
        source = "git:https://github.com/org/sibling.git"
        rev = "{sha_a}"
        projection = "nu"
        mount = "shared"
    "#};
    let root = Manifest::parse(&root_raw).expect("root parses");

    // Version conflict on shared package key.
    let nested_conflict = formatdoc! {r#"
        [packages.sibling]
        source = "git:https://github.com/org/sibling.git"
        rev = "{sha_b}"
        projection = "nu"
        mount = "shared"
    "#};
    let err = pm_core::resolve_graph(&root, |pkg| {
        if pkg.key == "parent" {
            Ok(Some(Manifest::parse(&nested_conflict).expect("nested")))
        } else {
            Ok(None)
        }
    })
    .expect_err("nested rev conflict rejected");
    assert_nested_conflict(&err);

    // Source conflict on shared package key.
    let nested_source = formatdoc! {r#"
        [packages.sibling]
        source = "git:https://github.com/org/other.git"
        rev = "{sha_a}"
        projection = "nu"
        mount = "shared"
    "#};
    let err = pm_core::resolve_graph(&root, |pkg| {
        if pkg.key == "parent" {
            Ok(Some(Manifest::parse(&nested_source).expect("nested")))
        } else {
            Ok(None)
        }
    })
    .expect_err("nested source conflict rejected");
    assert_nested_conflict(&err);

    // Projection/mount and subpath mismatch branches.
    let nested_proj = formatdoc! {r#"
        [packages.sibling]
        source = "git:https://github.com/org/sibling.git"
        rev = "{sha_a}"
        projection = "assets"
        mount = "shared"
    "#};
    let err = pm_core::resolve_graph(&root, |pkg| {
        if pkg.key == "parent" {
            Ok(Some(Manifest::parse(&nested_proj).expect("nested")))
        } else {
            Ok(None)
        }
    })
    .expect_err("nested projection conflict rejected");
    assert_nested_conflict(&err);

    let nested_sub = formatdoc! {r#"
        [packages.sibling]
        source = "git:https://github.com/org/sibling.git"
        rev = "{sha_a}"
        projection = "nu"
        mount = "shared"
        subpath = "extra"
    "#};
    let err = pm_core::resolve_graph(&root, |pkg| {
        if pkg.key == "parent" {
            Ok(Some(Manifest::parse(&nested_sub).expect("nested")))
        } else {
            Ok(None)
        }
    })
    .expect_err("nested subpath conflict rejected");
    assert_nested_conflict(&err);
}

#[rstest]
#[case::empty("")]
#[case::unknown_scheme("ftp:example.invalid/a")]
#[case::empty_packslip("packslip:")]
#[case::empty_git("git:")]
#[case::empty_oci("oci:")]
#[case::bad_oci_digest("oci:ghcr.io/org/pkg@sha256:short")]
fn rejects_invalid_package_sources(#[case] raw: &str) {
    let err = PackageSource::parse("p", raw).expect_err("invalid source rejected");
    assert!(
        matches!(
            err,
            CoreError::InvalidSource {
                package: _,
                source_spec: _,
                reason: _
            }
        ),
        "{err}"
    );
}
