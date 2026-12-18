//! Unit tests for `pm env`.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::PathBuf;

use ctl_core::shell::Shell;
use pm_core::EnvMode;
use pm_store::EnvBinding;
use rstest::rstest;

use super::{detect_env_shell, format_env_bindings, merge_env_bindings};
use crate::cli::EnvShell;

#[rstest]
#[case::nu_env(Some("0.105.0"), Some(Shell::Zsh), EnvShell::Nu)]
#[case::fish_parent(None, Some(Shell::Fish), EnvShell::Fish)]
#[case::zsh_parent(None, Some(Shell::Zsh), EnvShell::Sh)]
#[case::bash_parent(None, Some(Shell::Bash), EnvShell::Sh)]
#[case::unknown_parent(None, None, EnvShell::Sh)]
fn detects_shell(
    #[case] nu_version: Option<&str>,
    #[case] running: Option<Shell>,
    #[case] expected: EnvShell,
) {
    assert_eq!(
        detect_env_shell(nu_version.map(OsStr::new), running),
        expected
    );
}

#[rstest]
#[case::sh_set(EnvShell::Sh, EnvMode::Set, &["/a/nu"], "export MY_DIRS='/a/nu'")]
#[case::sh_append(
    EnvShell::Sh,
    EnvMode::Append,
    &["/a/nu", "/b/nu"],
    r#"export MY_DIRS="${MY_DIRS:+${MY_DIRS}:}"'/a/nu:/b/nu'"#
)]
#[case::sh_prepend(
    EnvShell::Sh,
    EnvMode::Prepend,
    &["/a/nu"],
    r#"export MY_DIRS='/a/nu'"${MY_DIRS:+:${MY_DIRS}}""#
)]
#[case::nu_set(EnvShell::Nu, EnvMode::Set, &["/a/nu"], "$env.MY_DIRS = '/a/nu'")]
#[case::nu_append_single(
    EnvShell::Nu,
    EnvMode::Append,
    &["/a/nu"],
    "$env.MY_DIRS = ($env.MY_DIRS? | default [] | append '/a/nu' | uniq)"
)]
#[case::nu_append_multi(
    EnvShell::Nu,
    EnvMode::Append,
    &["/a/nu", "/b/nu"],
    "$env.MY_DIRS = ($env.MY_DIRS? | default [] | append ['/a/nu', '/b/nu'] | uniq)"
)]
#[case::nu_prepend_single(
    EnvShell::Nu,
    EnvMode::Prepend,
    &["/a/nu"],
    "$env.MY_DIRS = ($env.MY_DIRS? | default [] | prepend '/a/nu' | uniq)"
)]
#[case::fish_set(EnvShell::Fish, EnvMode::Set, &["/a/nu"], "set -gx MY_DIRS '/a/nu'")]
#[case::fish_append(
    EnvShell::Fish,
    EnvMode::Append,
    &["/a/nu", "/b/nu"],
    "set -gxa MY_DIRS '/a/nu' '/b/nu'"
)]
#[case::fish_prepend(
    EnvShell::Fish,
    EnvMode::Prepend,
    &["/a/nu"],
    "set -gxp MY_DIRS '/a/nu'"
)]
fn formats_modes_across_shells(
    #[case] shell: EnvShell,
    #[case] mode: EnvMode,
    #[case] paths: &[&str],
    #[case] expected: &str,
) {
    let mut bindings = BTreeMap::new();
    bindings.insert(
        "MY_DIRS".to_owned(),
        EnvBinding {
            var: "MY_DIRS".to_owned(),
            mode,
            paths: paths.iter().map(PathBuf::from).collect(),
        },
    );
    let rendered = format_env_bindings(&bindings, shell).expect("format ok");
    assert_eq!(rendered, expected);
}

#[test]
fn merges_global_under_project_bindings() {
    let mut project = BTreeMap::new();
    project.insert(
        "NU_LIB_DIRS".to_owned(),
        EnvBinding {
            var: "NU_LIB_DIRS".to_owned(),
            mode: EnvMode::Append,
            paths: vec![PathBuf::from("/proj/nu")],
        },
    );
    project.insert(
        "SINGLE_VAR".to_owned(),
        EnvBinding {
            var: "SINGLE_VAR".to_owned(),
            mode: EnvMode::Set,
            paths: vec![PathBuf::from("/proj/single")],
        },
    );

    let mut global = BTreeMap::new();
    global.insert(
        "NU_LIB_DIRS".to_owned(),
        EnvBinding {
            var: "NU_LIB_DIRS".to_owned(),
            mode: EnvMode::Append,
            paths: vec![PathBuf::from("/proj/nu"), PathBuf::from("/global/nu")],
        },
    );
    global.insert(
        "SINGLE_VAR".to_owned(),
        EnvBinding {
            var: "SINGLE_VAR".to_owned(),
            mode: EnvMode::Set,
            paths: vec![PathBuf::from("/global/single")],
        },
    );
    global.insert(
        "GLOBAL_ONLY".to_owned(),
        EnvBinding {
            var: "GLOBAL_ONLY".to_owned(),
            mode: EnvMode::Set,
            paths: vec![PathBuf::from("/global/only")],
        },
    );

    let merged = merge_env_bindings(project, global);
    assert_eq!(
        merged["NU_LIB_DIRS"].paths,
        vec![PathBuf::from("/proj/nu"), PathBuf::from("/global/nu")]
    );
    assert_eq!(
        merged["SINGLE_VAR"].paths,
        vec![PathBuf::from("/proj/single")]
    );
    assert_eq!(
        merged["GLOBAL_ONLY"].paths,
        vec![PathBuf::from("/global/only")]
    );
}
