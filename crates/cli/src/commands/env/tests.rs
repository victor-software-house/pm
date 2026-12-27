//! Unit tests for `pm env` shell detection.

use std::ffi::OsStr;

use ctl_core::shell::Shell;
use rstest::rstest;

use super::detect_env_shell;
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
