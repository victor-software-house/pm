//! CLI error snapshot tests.

use ctl_fixture::suite;
use indoc::indoc;
use rstest::rstest;

use crate::common::TestEnv;

#[rstest]
#[case::pretty_invalid_manifest(&["lock", "--color", "never"], "invalid_manifest_pretty", 2)]
#[case::json_invalid_manifest(&["lock", "--json"], "invalid_manifest_json", 2)]
fn invalid_manifest_renders_structured_diagnostic_with_span(
    #[case] args: &[&str],
    #[case] snapshot_name: &str,
    #[case] expected_exit: i32,
) {
    let suite = suite!();
    let env = TestEnv::new(&suite, snapshot_name);
    env.root.file(
        "project/pm.toml",
        indoc! {r#"
            [packages.demo]
            source = "git:https://example.test/acme/demo.git"
            unknown_key = true
            projection = "nu"
        "#},
    );

    let out = env.pm(args).expect("run pm lock on invalid manifest");
    assert_eq!(out.status.code(), Some(expected_exit));
    assert!(out.stdout.is_empty(), "stderr-only error output");

    let stderr = String::from_utf8_lossy(&out.stderr);
    let root_pattern = regex_escape(&env.project_dir.display().to_string());
    insta::with_settings!({
        omit_expression => true,
        filters => vec![(root_pattern.as_str(), "<project>")],
    }, {
        insta::assert_snapshot!(snapshot_name, stderr);
    });
}

fn regex_escape(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}
