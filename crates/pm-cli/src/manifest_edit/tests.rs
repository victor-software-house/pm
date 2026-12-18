//! Unit tests for comment-preserving `pm.toml` edits.

use std::collections::BTreeMap;

use ctl_fixture::suite;
use indoc::indoc;
use rstest::rstest;

use super::{resolve_package_key, stage_add_package, stage_remove_package, stage_update_versions};
use crate::cli::AddArgs;

fn base_add(source: &str) -> AddArgs {
    AddArgs {
        source: source.to_owned(),
        projection: "nu".to_owned(),
        name: None,
        version: None,
        rev: None,
        mount: None,
        resource: None,
        subpath: None,
        fingerprint: None,
        pubkey: None,
        no_strip_prefix: false,
        local: false,
    }
}

#[rstest]
#[case::explicit_name("git:https://x/y.git", Some("my-pkg"), None, "my-pkg")]
#[case::mount_fallback("git:https://x/y.git", None, Some("dir/mod"), "dir-mod")]
#[case::git_suffix("git:https://github.com/org/my_lib.git", None, None, "my_lib")]
#[case::oci_digest(
    "oci:ghcr.io/org/tool@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    None,
    None,
    "tool"
)]
#[case::empty_fallback("git:///", None, None, "package")]
fn resolves_package_keys(
    #[case] source: &str,
    #[case] name: Option<&str>,
    #[case] mount: Option<&str>,
    #[case] expected: &str,
) {
    let mut args = base_add(source);
    args.name = name.map(str::to_owned);
    args.mount = mount.map(str::to_owned);
    assert_eq!(resolve_package_key(&args), expected);
}

#[test]
fn stages_add_all_fields_remove_and_errors() {
    let suite = suite!();
    let root = suite.scenario("edit-all");
    let manifest = root.join("pm.toml");

    let mut args = base_add("packslip:github.com/org/demo");
    args.version = Some("1.0.0".to_owned());
    args.mount = Some("demo".to_owned());
    args.resource = Some("nu-module/demo".to_owned());
    args.subpath = Some("sub".to_owned());
    args.fingerprint = Some("ps1_aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned());
    args.no_strip_prefix = true;

    let added = stage_add_package(&manifest, "demo", &args).expect("add ok");
    assert_eq!(added.manifest.packages["demo"].strip_prefix, Some(false));
    let err = stage_add_package(&manifest, "bad/key", &args).expect_err("bad key must fail");
    assert_eq!(err.to_string(), "invalid package key 'bad/key'");

    let mut pubkey_args = base_add("packslip:github.com/org/demo");
    pubkey_args.version = Some("1.0.0".to_owned());
    pubkey_args.pubkey =
        Some("RWQf6LRCGA9i53mlYecO4KsT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3".to_owned());
    let added_pubkey = stage_add_package(&manifest, "demo", &pubkey_args).expect("pubkey add ok");
    assert!(added_pubkey.manifest.packages["demo"].pubkey.is_some());

    let missing_tbl = root.file("empty.toml", "[settings]\n");
    let err = stage_remove_package(&missing_tbl, "demo").expect_err("missing table must fail");
    assert_eq!(err.to_string(), "package 'demo' not found in pm.toml");

    let with_pkg = root.file("with.toml", &added.rendered);
    let err = stage_remove_package(&with_pkg, "nope").expect_err("missing package must fail");
    assert_eq!(
        err.to_string(),
        format!("package 'nope' not found in {}", with_pkg.display())
    );
    let removed = stage_remove_package(&with_pkg, "demo").expect("remove ok");
    assert!(removed.manifest.packages.is_empty());
}

#[test]
fn updates_inline_table_package_versions_preserving_comments() {
    let suite = suite!();
    let root = suite.scenario("inline-update");
    let manifest = root.file(
        "pm.toml",
        indoc! {r#"
            # keep comment
            [packages]
            demo = { source = "packslip:github.com/org/demo", version = "1.0.0", projection = "nu" }
        "#},
    );
    let mut updates = BTreeMap::new();
    updates.insert("demo".to_owned(), "1.2.3".to_owned());
    let staged = stage_update_versions(&manifest, &updates).expect("inline table update ok");
    assert!(staged.rendered.contains("# keep comment"));
    assert_eq!(
        staged.manifest.packages["demo"].version.as_deref(),
        Some("1.2.3")
    );

    updates.insert("missing".to_owned(), "2.0.0".to_owned());
    let err = stage_update_versions(&manifest, &updates).expect_err("missing package must fail");
    assert_eq!(err.to_string(), "package 'missing' not found in pm.toml");

    let bad_toml = root.file("bad.toml", "not valid = [");
    let err = stage_update_versions(&bad_toml, &updates).expect_err("bad toml fails");
    assert!(
        err.to_string()
            .starts_with(&format!("failed to parse {}", bad_toml.display())),
        "{err}"
    );
    let err = stage_remove_package(&bad_toml, "demo").expect_err("bad toml remove fails");
    assert!(
        err.to_string()
            .starts_with(&format!("failed to parse {}", bad_toml.display())),
        "{err}"
    );

    let non_table = root.file("nontbl.toml", "packages = 123\n");
    let err = stage_update_versions(&non_table, &updates).expect_err("non-table packages fails");
    assert_eq!(err.to_string(), "pm.toml key 'packages' is not a table");
    let err = stage_remove_package(&non_table, "demo").expect_err("non-table remove fails");
    assert_eq!(err.to_string(), "package 'demo' not found in pm.toml");

    let missing_file = root.join("nope.toml");
    let err = stage_update_versions(&missing_file, &updates).expect_err("missing file fails");
    assert!(
        err.to_string()
            .starts_with(&format!("failed to read {}", missing_file.display())),
        "{err}"
    );
    let err = stage_remove_package(&missing_file, "demo").expect_err("missing file remove fails");
    assert!(
        err.to_string()
            .starts_with(&format!("failed to read {}", missing_file.display())),
        "{err}"
    );
}
