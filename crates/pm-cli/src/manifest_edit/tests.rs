//! Unit tests for comment-preserving `pm.toml` edits.

use std::collections::BTreeMap;

use ctl_fixture::suite;
use indoc::indoc;

use super::stage_update_versions;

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
    let _ = stage_update_versions(&manifest, &updates).expect_err("missing package must fail");
}
