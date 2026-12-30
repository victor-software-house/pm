//! Shared `ctl-fixture` harness for `pm-cli` integration tests.

use std::{
    cell::RefCell,
    fs::{self, Permissions},
    io,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use ctl_fixture::{Root, Suite, TestRepo};
use insta::{Settings, internals::SettingsBindDropGuard};
use rstest::fixture;

/// Shared `insta` snapshot settings masking dynamic SHAs, BLAKE3 hashes, and
/// loopback ports for CLI tests.
#[fixture]
pub(crate) fn cli_snapshots() -> SettingsBindDropGuard {
    let mut settings = Settings::clone_current();
    settings.add_filter(r"\b[0-9a-f]{64}\b", "<blake3>");
    settings.add_filter(r"\b[0-9a-f]{40}\b", "<sha>");
    settings.add_filter(r"127\.0\.0\.1:\d+", "127.0.0.1:<port>");
    settings.set_omit_expression(true);
    settings.bind_to_scope()
}

/// Isolated project, store, state, and config directories for one scenario.
pub(crate) struct TestEnv<'suite> {
    pub(crate) root: Root<'suite>,
    pub(crate) project_dir: PathBuf,
    pub(crate) store_dir: PathBuf,
    pub(crate) state_dir: PathBuf,
    pub(crate) config_dir: PathBuf,
    repos: RefCell<Vec<TestRepo<'suite>>>,
}

impl<'suite> TestEnv<'suite> {
    /// Creates an isolated test layout under `suite`.
    pub(crate) fn new(suite: &'suite Suite, name: &str) -> Self {
        let root = suite.scenario(name);
        let project_dir = root.dir("project");
        let store_dir = root.join("data/pm/store");
        let state_dir = root.join("state/pm");
        let config_dir = root.dir("config");
        Self {
            root,
            project_dir,
            store_dir,
            state_dir,
            config_dir,
            repos: RefCell::new(Vec::new()),
        }
    }

    /// Runs the compiled `pm` binary inside `cwd` with scrubbed env vars.
    pub(crate) fn pm_in(&self, cwd: &Path, args: &[&str]) -> io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_pm"))
            .current_dir(cwd)
            .args(args)
            .env("PM_STORE_DIR", &self.store_dir)
            .env("PM_STATE_DIR", &self.state_dir)
            .env("XDG_CONFIG_HOME", &self.config_dir)
            .env_remove("PM_OFFLINE")
            .env_remove("PM_LOCKED")
            .env_remove("PM_LOCAL")
            .env_remove("PM_GLOBAL")
            .env_remove("PM_FORMAT")
            .env_remove("NU_VERSION")
            .env_remove("GITHUB_ACTIONS")
            .output()
    }

    /// Runs the compiled `pm` binary inside `self.project_dir`.
    pub(crate) fn pm(&self, args: &[&str]) -> io::Result<Output> {
        self.pm_in(&self.project_dir, args)
    }

    /// Runs `pm` dynamic fish completion inside `self.project_dir`.
    pub(crate) fn complete(&self, args: &[&str]) -> io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_pm"))
            .current_dir(&self.project_dir)
            .args(args)
            .env("COMPLETE", "fish")
            .env("PM_STORE_DIR", &self.store_dir)
            .env("PM_STATE_DIR", &self.state_dir)
            .env("XDG_CONFIG_HOME", &self.config_dir)
            .output()
    }

    /// Creates a local Git fixture repository via `ctl_fixture::TestRepo`.
    pub(crate) fn create_git_repo(
        &self,
        suite: &'suite Suite,
        name: &str,
        files: &[(&str, &str)],
    ) -> (String, String) {
        let repo = TestRepo::init_branch(suite.scenario(name), "main");
        for (rel, body) in files {
            repo.file(rel, *body);
        }
        let sha = repo.commit("initial");
        let url = repo.path().display().to_string();
        self.repos.borrow_mut().push(repo);
        (url, sha)
    }
}

/// Asserts `out` exited 0 and returns UTF-8 stdout.
pub(crate) fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (status {:?}): stdout={:?}, stderr={:?}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Makes a read-only store file writable and overwrites it for tamper tests.
pub(crate) fn make_writable_and_corrupt(file: &Path) -> io::Result<()> {
    if let Some(parent) = file.parent() {
        fs::set_permissions(parent, Permissions::from_mode(0o755))?;
    }
    fs::set_permissions(file, Permissions::from_mode(0o644))?;
    fs::write(file, "tampered content\n")
}
