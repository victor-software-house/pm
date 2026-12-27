//! Declarative tests for `pm env`, `pm init`, `pm sync --check`, `pm outdated`,
//! and `pm update`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use ctl_fixture::{Root, TestRepo, suite};
use indoc::formatdoc;
use pm_core::Lockfile;
use rstest::rstest;
use serde_json::Value;

fn pm_cmd(root: &Root<'_>, cwd: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pm"));
    cmd.current_dir(cwd)
        .args(args)
        .env("PM_STORE_DIR", root.join("data").join("pm").join("store"))
        .env("PM_STATE_DIR", root.join("state").join("pm"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env_remove("PM_OFFLINE")
        .env_remove("PM_LOCKED")
        .env_remove("PM_LOCAL")
        .env_remove("PM_GLOBAL")
        .env_remove("PM_FORMAT")
        .env_remove("NU_VERSION");
    cmd
}

#[expect(
    clippy::expect_used,
    reason = "integration test helper runs the compiled pm binary"
)]
fn run_pm(root: &Root<'_>, cwd: &Path, args: &[&str]) -> Output {
    pm_cmd(root, cwd, args).output().expect("pm executes")
}

#[rstest]
#[case::default_root(&[], "pm.toml", r#"layout = "state""#)]
#[case::config_dir(&["--config-dir"], ".config/pm.toml", r#"layout = "state""#)]
#[case::local_layout(&["--local"], "pm.toml", r#"layout = "local""#)]
fn init_writes_valid_manifest(
    #[case] flags: &[&str],
    #[case] expected_rel: &str,
    #[case] expected_layout: &str,
) {
    let suite = suite!();
    let root = suite.scenario("init");
    let proj = root.dir("proj");

    let mut args = vec!["init"];
    args.extend_from_slice(flags);
    let out = run_pm(&root, &proj, &args);
    assert!(
        out.status.success(),
        "pm init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let created = proj.join(expected_rel);
    assert!(created.is_file(), "expected {}", created.display());
    let text = fs::read_to_string(&created).expect("read manifest");
    assert!(text.contains(expected_layout));

    // Re-running without --force fails with exit 2.
    let dup = run_pm(&root, &proj, &args);
    assert_eq!(dup.status.code(), Some(2));

    // Sibling path without --force also fails with exit 2.
    let sibling_args: &[&str] =
        if expected_rel == "pm.toml" { &["init", "--config-dir"] } else { &["init"] };
    let sib = run_pm(&root, &proj, sibling_args);
    assert_eq!(sib.status.code(), Some(2));

    // --force overwrites.
    let mut force_args = args;
    force_args.push("--force");
    let forced = run_pm(&root, &proj, &force_args);
    assert!(forced.status.success());
}

#[test]
fn env_composes_global_and_project_and_supports_shells() {
    let suite = suite!();
    let root = suite.scenario("env-compose");
    let proj = root.dir("proj");
    let _global_dir = root.dir("config/pm");

    let repo_global = TestRepo::init_branch(suite.scenario("global-nu"), "main");
    let global_sha = repo_global
        .file("mod.nu", "export def g [] { 'g' }\n")
        .commit("global init");
    let repo_proj = TestRepo::init_branch(suite.scenario("proj-nu"), "main");
    let proj_sha = repo_proj
        .file("mod.nu", "export def p [] { 'p' }\n")
        .commit("proj init");

    root.file(
        "config/pm/pm.toml",
        formatdoc! {r#"
            [packages.gnu]
            source = "git:{}"
            rev = "{global_sha}"
            projection = "nu"
        "#, repo_global.path().display()},
    );
    root.file(
        "proj/pm.toml",
        formatdoc! {r#"
            [packages.pnu]
            source = "git:{}"
            rev = "{proj_sha}"
            projection = "nu"
        "#, repo_proj.path().display()},
    );

    assert!(run_pm(&root, &proj, &["--global", "sync"]).status.success());
    assert!(run_pm(&root, &proj, &["sync", "--local"]).status.success());

    let sh_merged = run_pm(&root, &proj, &["env", "--shell", "sh", "--local"]);
    assert!(sh_merged.status.success());
    let sh_text = String::from_utf8_lossy(&sh_merged.stdout);
    let expected_proj_nu = proj.join(".pm/nu").display().to_string();

    // Live /bin/sh eval when NU_LIB_DIRS is unset vs already set.
    let script = format!(r#"{}; printf '%s' "$NU_LIB_DIRS""#, sh_text.trim_end());
    let eval_unset = Command::new("/bin/sh")
        .args(["-c", &script])
        .env_remove("NU_LIB_DIRS")
        .output()
        .expect("sh unset eval");
    assert!(
        eval_unset.status.success(),
        "sh eval failed: {}",
        String::from_utf8_lossy(&eval_unset.stderr)
    );
    let unset_val = String::from_utf8_lossy(&eval_unset.stdout);
    let unset_parts: Vec<&str> = unset_val.split(':').collect();
    assert_eq!(
        unset_parts.len(),
        2,
        "expected project:global, got {unset_val}"
    );
    assert_eq!(unset_parts[0], expected_proj_nu);
    assert!(
        unset_parts[1].ends_with("/nu"),
        "global path: {}",
        unset_parts[1]
    );

    let eval_set = Command::new("/bin/sh")
        .args(["-c", &script])
        .env("NU_LIB_DIRS", "/existing/nu")
        .output()
        .expect("sh set eval");
    assert!(eval_set.status.success());
    let set_val = String::from_utf8_lossy(&eval_set.stdout);
    assert_eq!(set_val, format!("/existing/nu:{unset_val}"));

    // --no-global omits the global root path.
    let no_global = run_pm(
        &root,
        &proj,
        &["env", "--shell", "json", "--local", "--no-global"],
    );
    assert!(no_global.status.success());
    let parsed: Value = serde_json::from_slice(&no_global.stdout).expect("json");
    assert_eq!(parsed["NU_LIB_DIRS"], expected_proj_nu);

    // Fish syntax and NU_VERSION auto-detection.
    let fish_out = run_pm(&root, &proj, &["env", "--shell", "fish", "--local"]);
    assert!(fish_out.status.success());
    assert!(String::from_utf8_lossy(&fish_out.stdout).starts_with("set -gxa NU_LIB_DIRS "));

    let auto_nu = pm_cmd(&root, &proj, &["env", "--local"])
        .env("NU_VERSION", "0.105.0")
        .output()
        .expect("auto nu");
    assert!(auto_nu.status.success());
    assert!(String::from_utf8_lossy(&auto_nu.stdout).contains("$env.NU_LIB_DIRS = "));
}

#[test]
fn sync_check_reports_clean_and_detects_missing_lock_and_broken_link() {
    let suite = suite!();
    let root = suite.scenario("sync-check");
    let proj = root.dir("proj");

    let repo = TestRepo::init_branch(suite.scenario("check-repo"), "main");
    let sha = repo
        .file("mod.nu", "export def ok [] { true }\n")
        .commit("init");
    root.file(
        "proj/pm.toml",
        formatdoc! {r#"
            [packages.checker]
            source = "git:{}"
            rev = "{sha}"
            projection = "nu"
        "#, repo.path().display()},
    );

    // Missing lockfile fails read-only check without creating pm.lock.
    let no_lock = run_pm(&root, &proj, &["sync", "--check", "--local"]);
    assert_eq!(no_lock.status.code(), Some(1));
    assert!(!proj.join("pm.lock").exists());

    // After sync, check succeeds.
    assert!(run_pm(&root, &proj, &["sync", "--local"]).status.success());
    let clean = run_pm(&root, &proj, &["sync", "--check", "--local"]);
    assert!(
        clean.status.success(),
        "expected clean check: {}",
        String::from_utf8_lossy(&clean.stderr)
    );

    // Removing the projected symlink fails check without restoring it.
    let link_path = proj.join(".pm/nu/checker");
    fs::remove_file(&link_path).expect("remove symlink");
    let broken = run_pm(&root, &proj, &["sync", "--check", "--local"]);
    assert_eq!(broken.status.code(), Some(1));
    assert!(!link_path.exists());
}

#[test]
fn outdated_and_update_track_mutable_git_branch() {
    let suite = suite!();
    let root = suite.scenario("update-git");
    let proj = root.dir("proj");

    let repo = TestRepo::init_branch(suite.scenario("branch-repo"), "main");
    let first_sha = repo
        .file("mod.nu", "export def rev [] { 'one' }\n")
        .commit("one");
    root.file(
        "proj/pm.toml",
        formatdoc! {r#"
            [packages.tracker]
            source = "git:{}"
            rev = "main"
            projection = "nu"
        "#, repo.path().display()},
    );

    assert!(run_pm(&root, &proj, &["sync", "--local"]).status.success());

    let up_to_date = run_pm(&root, &proj, &["outdated", "--check"]);
    assert!(up_to_date.status.success());

    // Offline rejected for outdated and update.
    let off_out = pm_cmd(&root, &proj, &["outdated"])
        .env("PM_OFFLINE", "1")
        .output()
        .expect("offline outdated");
    assert_eq!(off_out.status.code(), Some(1));

    // Advance branch upstream.
    let second_sha = repo
        .file("mod.nu", "export def rev [] { 'two' }\n")
        .commit("two");
    assert_ne!(first_sha, second_sha);

    let outdated = run_pm(&root, &proj, &["outdated", "--check"]);
    assert_eq!(outdated.status.code(), Some(1));

    // --dry-run previews without modifying pm.lock.
    let lock_before = fs::read_to_string(proj.join("pm.lock")).expect("read lock before");
    let dry = run_pm(&root, &proj, &["update", "--dry-run", "--local"]);
    assert!(dry.status.success());
    let lock_after_dry = fs::read_to_string(proj.join("pm.lock")).expect("read lock after dry");
    assert_eq!(lock_before, lock_after_dry);

    // Apply update advances pm.lock and symlink target.
    let applied = run_pm(&root, &proj, &["update", "--local"]);
    assert!(
        applied.status.success(),
        "pm update failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let lock_updated = fs::read_to_string(proj.join("pm.lock")).expect("read lock updated");
    assert!(lock_updated.contains(&second_sha));

    let clean = run_pm(&root, &proj, &["outdated", "--check"]);
    assert!(clean.status.success());
}

#[test]
fn update_filter_keeps_unselected_git_branch_pinned() {
    let suite = suite!();
    let root = suite.scenario("update-filter");
    let proj = root.dir("proj");

    let alpha = TestRepo::init_branch(suite.scenario("alpha"), "main");
    let _alpha_v1 = alpha.file("mod.nu", "export def a [] { 1 }\n").commit("a1");
    let beta = TestRepo::init_branch(suite.scenario("beta"), "main");
    let beta_v1 = beta.file("mod.nu", "export def b [] { 1 }\n").commit("b1");

    root.file(
        "proj/pm.toml",
        formatdoc! {r#"
            [packages.alpha]
            source = "git:{}"
            rev = "main"
            projection = "nu"

            [packages.beta]
            source = "git:{}"
            rev = "main"
            projection = "nu"
        "#, alpha.path().display(), beta.path().display()},
    );

    assert!(run_pm(&root, &proj, &["sync", "--local"]).status.success());

    let alpha_v2 = alpha.file("mod.nu", "export def a [] { 2 }\n").commit("a2");
    let _beta_v2 = beta.file("mod.nu", "export def b [] { 2 }\n").commit("b2");

    let out = run_pm(&root, &proj, &["update", "alpha", "--local"]);
    assert!(
        out.status.success(),
        "pm update alpha failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lock = fs::read_to_string(proj.join("pm.lock")).expect("read pm.lock");
    let parsed = Lockfile::parse(&lock).expect("parse pm.lock");
    assert_eq!(parsed.packages["alpha"].version, alpha_v2);
    assert_eq!(parsed.packages["beta"].version, beta_v1);
}

#[test]
fn cli_reports_errors_for_existing_init_drifted_check_and_unknown_filters() {
    let suite = suite!();
    let root = suite.scenario("cli-edges");
    let proj = root.dir("proj");

    let repo = TestRepo::init_branch(suite.scenario("edge-repo"), "main");
    let sha = repo
        .file("mod.nu", "export def e [] { 1 }\n")
        .commit("init");
    root.file(
        "proj/pm.toml",
        formatdoc! {r#"
            [packages.edge]
            source = "git:{}"
            rev = "{sha}"
            projection = "nu"
        "#, repo.path().display()},
    );

    // init fails when pm.toml already exists.
    assert!(!run_pm(&root, &proj, &["init"]).status.success());

    // Initial sync succeeds, then list/path/outdated/update edge cases run.
    assert!(run_pm(&root, &proj, &["sync", "--local"]).status.success());
    let listed = run_pm(&root, &proj, &["list", "--format", "json"]);
    assert!(listed.status.success());
    assert!(!run_pm(&root, &proj, &["path", "unknown"]).status.success());

    let outdated_pinned = run_pm(&root, &proj, &["outdated", "--format", "json"]);
    assert!(outdated_pinned.status.success());
    assert!(!run_pm(&root, &proj, &["outdated", "nope"]).status.success());

    let update_noop = run_pm(&root, &proj, &["update", "--local"]);
    assert!(update_noop.status.success());
    assert!(!run_pm(&root, &proj, &["update", "nope"]).status.success());

    // Drifting pm.toml fails read-only sync --check.
    let sha2 = repo.file("mod.nu", "export def e [] { 2 }\n").commit("two");
    root.file(
        "proj/pm.toml",
        formatdoc! {r#"
            [packages.edge]
            source = "git:{}"
            rev = "{sha2}"
            projection = "nu"
        "#, repo.path().display()},
    );
    assert!(
        !run_pm(&root, &proj, &["sync", "--check", "--local"])
            .status
            .success()
    );
    assert!(
        !run_pm(&root, &proj, &["lock", "--offline"])
            .status
            .success()
    );
    let _ = run_pm(&root, &proj, &["store", "status", "--format", "json"]);
    let _ = run_pm(&root, &proj, &["store", "gc", "--dry-run"]);
}

#[test]
fn sync_resolves_nested_manifest_dependencies_and_custom_projections() {
    let suite = suite!();
    let root = suite.scenario("nested-sync");
    let proj = root.dir("proj");

    let child = TestRepo::init_branch(suite.scenario("child"), "main");
    let child_sha = child
        .file("mod.nu", "export def c [] { 'child' }\n")
        .commit("child init");

    let parent = TestRepo::init_branch(suite.scenario("parent"), "main");
    let parent_sha = parent
        .file("mod.nu", "export def p [] { 'parent' }\n")
        .file(
            "pm.toml",
            formatdoc! {r#"
                [projections.snippets]
                dir = "snippets"
                layout = "any"

                [packages.child]
                source = "git:{}"
                rev = "{child_sha}"
                projection = "nu"
            "#, child.path().display()},
        )
        .commit("parent init");

    root.file(
        "proj/pm.toml",
        formatdoc! {r#"
            [packages.parent]
            source = "git:{}"
            rev = "{parent_sha}"
            projection = "nu"
        "#, parent.path().display()},
    );

    let synced = run_pm(&root, &proj, &["sync", "--local"]);
    assert!(
        synced.status.success(),
        "nested sync failed: {}",
        String::from_utf8_lossy(&synced.stderr)
    );
    let lock_text = fs::read_to_string(proj.join("pm.lock")).expect("read pm.lock");
    let lock = Lockfile::parse(&lock_text).expect("parse pm.lock");
    assert_eq!(lock.packages["parent"].dependencies, vec!["child"]);
    assert_eq!(lock.packages["child"].version, child_sha);

    let offline = run_pm(&root, &proj, &["sync", "--locked", "--offline", "--local"]);
    assert!(offline.status.success());

    let verify_ok = run_pm(&root, &proj, &["verify", "--format", "json"]);
    assert!(verify_ok.status.success());
    let gc_apply = run_pm(&root, &proj, &["store", "gc", "--format", "json"]);
    assert!(gc_apply.status.success());
    let bad_add = run_pm(
        &root,
        &proj,
        &["add", "ftp:invalid/pkg", "--projection", "nu"],
    );
    assert!(!bad_add.status.success());
}
