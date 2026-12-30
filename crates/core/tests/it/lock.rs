//! Tests for `pm.lock` output and drift checks.

use indoc::indoc;
use pm_core::{CoreError, LOCKFILE_VERSION, LockedPackage, LockedSigner, Lockfile, Manifest};

fn sample_hash(byte: &str) -> String {
    byte.repeat(64)
}

fn sample_lockfile() -> Lockfile {
    let mut lock = Lockfile::new();
    lock.packages.insert(
        "zeta".to_owned(),
        LockedPackage {
            source: "packslip:github.com/example/zeta".to_owned(),
            version: "1.2.3".to_owned(),
            projection: "nu".to_owned(),
            mount: "zeta".to_owned(),
            resource: Some("nu-module/zeta".to_owned()),
            subpath: None,
            resource_subpath: None,
            strip_prefix: None,
            signer: Some(LockedSigner {
                scheme: "sigstore-oidc".to_owned(),
                issuer: Some("https://token.actions.githubusercontent.com".to_owned()),
                key_id:
                    "https://github.com/example/zeta/.github/workflows/release.yml@refs/tags/v1.2.3"
                        .to_owned(),
                pin_workflow: true,
                repository_id: Some("12345".to_owned()),
                signed_project: Some("github.com/example/zeta".to_owned()),
                fingerprint: None,
                attested_by: Some("vendor".to_owned()),
                list_sequence: None,
            }),
            archive_sha256: Some(sample_hash("a")),
            source_commit: None,
            manifest_digest: None,
            tree_blake3: sample_hash("b"),
            dependencies: vec!["alpha".to_owned()],
        },
    );
    lock.packages.insert(
        "alpha".to_owned(),
        LockedPackage {
            source: "git:https://github.com/example/alpha.git".to_owned(),
            version: "1".repeat(40),
            projection: "assets".to_owned(),
            mount: "alpha".to_owned(),
            resource: None,
            subpath: Some("data".to_owned()),
            resource_subpath: None,
            strip_prefix: Some(false),
            signer: None,
            archive_sha256: None,
            source_commit: None,
            manifest_digest: None,
            tree_blake3: sample_hash("c"),
            dependencies: Vec::new(),
        },
    );
    lock
}

#[test]
fn lockfile_serialization_is_deterministic_and_roundtrips() {
    let lock = sample_lockfile();
    let first = lock.to_toml_string().expect("first serialize");
    let parsed = Lockfile::parse(&first).expect("parse serialized lockfile");
    let second = parsed.to_toml_string().expect("second serialize");

    assert_eq!(parsed.version, LOCKFILE_VERSION);
    assert_eq!(first, second);
    assert!(
        first.find("[packages.alpha]").expect("alpha key")
            < first.find("[packages.zeta]").expect("zeta key"),
        "packages must be emitted in sorted key order"
    );
}

#[test]
fn rejects_unsupported_lockfile_version() {
    let raw = indoc! {r"
        version = 2

        [packages]
    "};

    let err = Lockfile::parse(raw).expect_err("version 2 must fail");
    assert!(matches!(
        err,
        CoreError::UnsupportedLockVersion {
            found: 2,
            expected: 1
        }
    ));
}

#[test]
fn detects_manifest_drift_and_unpinned_sources() {
    let lock = sample_lockfile();

    let matching_manifest_toml = indoc! {r#"
        [packages.zeta]
        source = "packslip:github.com/example/zeta"
        version = "1.2.3"
        projection = "nu"
        mount = "zeta"
        resource = "nu-module/zeta"
    "#};
    let matching_manifest = Manifest::parse(matching_manifest_toml).expect("matching manifest");
    lock.verify_matches_manifest(&matching_manifest)
        .expect("matching manifest with locked transitive dep must pass");

    let padded_version_manifest = Manifest::parse(indoc! {r#"
        [packages.zeta]
        source = "packslip:github.com/example/zeta"
        version = " 1.2.3 "
        projection = "nu"
        mount = "zeta"
        resource = "nu-module/zeta"
    "#})
    .expect("padded concrete version parses");
    lock.verify_matches_manifest(&padded_version_manifest)
        .expect("whitespace-padded concrete version must match trimmed lock version");

    let drifted_manifest_toml = indoc! {r#"
        [packages.zeta]
        source = "packslip:github.com/example/zeta"
        version = "1.2.4"
        projection = "nu"
        mount = "zeta"
        resource = "nu-module/zeta"
    "#};
    let drifted = Manifest::parse(drifted_manifest_toml).expect("drifted manifest");
    let drifts = lock
        .verify_matches_manifest(&drifted)
        .expect_err("version bump must be reported as drift");
    assert!(drifts.iter().any(|d| d.package == "zeta"));

    let unpinned_git = indoc! {r#"
        [packages.alpha]
        source = "git:https://github.com/example/alpha.git"
        rev = "main"
        projection = "assets"
        subpath = "data"
        strip_prefix = false
    "#};
    let unpinned = Manifest::parse(unpinned_git).expect("manifest parses unlocked");
    let git_drifts = lock
        .verify_matches_manifest(&unpinned)
        .expect_err("branch ref must fail under --locked");
    assert!(
        git_drifts
            .iter()
            .any(|d| d.package == "alpha" && d.reason.contains("40-hex"))
    );
}

#[test]
fn locked_rejects_floating_packslip_and_omitted_git_rev() {
    let lock = sample_lockfile();

    let floating_latest = Manifest::parse(indoc! {r#"
        [packages.zeta]
        source = "packslip:github.com/example/zeta"
        version = "latest"
        projection = "nu"
        mount = "zeta"
        resource = "nu-module/zeta"
    "#})
    .expect("version = latest parses unlocked");
    let latest_drifts = lock
        .verify_matches_manifest(&floating_latest)
        .expect_err("version = latest must fail under --locked");
    assert_eq!(latest_drifts.len(), 1);
    assert_eq!(
        latest_drifts[0].reason,
        "packslip source must pin a concrete 'version' under --locked"
    );

    let omitted_version = Manifest::parse(indoc! {r#"
        [packages.zeta]
        source = "packslip:github.com/example/zeta"
        projection = "nu"
        mount = "zeta"
        resource = "nu-module/zeta"
    "#})
    .expect("omitted packslip version parses unlocked");
    let omitted_drifts = lock
        .verify_matches_manifest(&omitted_version)
        .expect_err("omitted version must fail under --locked");
    assert_eq!(omitted_drifts.len(), 1);
    assert_eq!(
        omitted_drifts[0].reason,
        "packslip source must pin a concrete 'version' under --locked"
    );

    let omitted_rev = Manifest::parse(indoc! {r#"
        [packages.alpha]
        source = "git:https://github.com/example/alpha.git"
        projection = "assets"
        subpath = "data"
        strip_prefix = false
    "#})
    .expect("omitted git rev parses unlocked");
    let omitted_git_drifts = lock
        .verify_matches_manifest(&omitted_rev)
        .expect_err("omitted git rev must fail under --locked");
    let alpha_drift = omitted_git_drifts
        .iter()
        .find(|d| d.package == "alpha")
        .expect("alpha drift present");
    assert_eq!(
        alpha_drift.reason,
        "git source must pin a 40-hex commit SHA under --locked"
    );
}
