//! End-to-end integration tests for the `pm` CLI binary.

mod common;
mod diagnostics;
mod surface;
mod verbs;

use std::{collections::BTreeMap, fs, process::Command};

use ctl_fixture::suite;
use indoc::{formatdoc, indoc};
use insta::internals::SettingsBindDropGuard;
use rstest::rstest;
use serde_json::Value;

use self::common::{TestEnv, assert_ok, cli_snapshots, make_writable_and_corrupt};

#[test]
fn offline_locked_sync_drift_rejection_and_verify_tamper_detection() {
    let suite = suite!();
    let env = TestEnv::new(&suite, "sync-verify");
    let (repo_url, sha) = env.create_git_repo(
        &suite,
        "nu-lib",
        &[("mod.nu", "export def hello [] { 'hi' }\n")],
    );

    let manifest = formatdoc! {r#"
        [packages.vsh-nu]
        source = "git:{repo_url}"
        rev = "{sha}"
        projection = "nu"
        mount = "vsh"
    "#};
    env.root.file("project/pm.toml", &manifest);

    // Lock populates store and writes deterministic pm.lock.
    let lock_out = env.pm(&["lock", "--json"]).expect("run pm lock");
    let lock_json: Value = serde_json::from_str(&assert_ok(&lock_out, "pm lock")).expect("json");
    assert_eq!(lock_json["package_count"], 1);
    let lock_bytes = fs::read(env.project_dir.join("pm.lock")).expect("read pm.lock");

    // Warm-store offline --locked sync succeeds with zero network and clean
    // project dir.
    let sync_out = env
        .pm(&["sync", "--locked", "--offline", "--json"])
        .expect("run pm sync");
    let sync_json: Value = serde_json::from_str(&assert_ok(&sync_out, "pm sync")).expect("json");
    assert_eq!(sync_json["fetched_count"], 0);
    assert_eq!(sync_json["link_count"], 1);
    assert!(!env.project_dir.join(".pm").exists());

    // Verify and list report healthy store entry.
    assert_ok(&env.pm(&["verify"]).expect("run verify"), "pm verify");
    let list_out = env.pm(&["list", "--json"]).expect("run list");
    let list_json: Value = serde_json::from_str(&assert_ok(&list_out, "pm list")).expect("json");
    assert_eq!(list_json["packages"][0]["store"], "present");
    let tree_hash = list_json["packages"][0]["tree_blake3"]
        .as_str()
        .expect("tree hash")
        .to_owned();

    // Manifest drift under --locked fails without modifying pm.lock.
    let drifted = manifest.replace(r#"mount = "vsh""#, r#"mount = "changed""#);
    env.root.file("project/pm.toml", drifted);
    let drift_out = env
        .pm(&["sync", "--locked", "--offline", "--json"])
        .expect("run drift sync");
    assert_eq!(drift_out.status.code(), Some(1));
    let drift_err: Value = serde_json::from_slice(&drift_out.stderr).expect("drift stderr json");
    assert_eq!(drift_err["error"]["kind"], "pm.runtime");
    assert!(
        drift_err["error"]["message"]
            .as_str()
            .is_some_and(|msg| msg.starts_with("pm.lock does not match pm.toml:")),
        "drift error must explain mismatch: {drift_err}"
    );
    assert_eq!(
        fs::read(env.project_dir.join("pm.lock")).expect("lock unchanged"),
        lock_bytes
    );

    // Tampered store file fails pm verify with exit code 1.
    env.root.file("project/pm.toml", &manifest);
    let stored_file = env.store_dir.join(&tree_hash).join("mod.nu");
    make_writable_and_corrupt(&stored_file).expect("corrupt stored file");
    let verify_out = env.pm(&["verify", "--json"]).expect("run tampered verify");
    assert_eq!(verify_out.status.code(), Some(1));
    let verify_err: Value = serde_json::from_slice(&verify_out.stderr).expect("verify stderr json");
    assert_eq!(verify_err["failed_count"], 1, "{verify_err}");
    assert_eq!(
        verify_err["packages"][0]["package"], "vsh-nu",
        "{verify_err}"
    );
    assert_eq!(verify_err["packages"][0]["ok"], false, "{verify_err}");
}

#[test]
fn custom_projection_env_shells_path_and_optional_nushell_import() {
    let suite = suite!();
    let env = TestEnv::new(&suite, "custom-proj");
    let (nu_repo, nu_sha) = env.create_git_repo(
        &suite,
        "nu-mod",
        &[("mod.nu", "export def hello [] { 'hi' }\n")],
    );
    let (schema_repo, schema_sha) = env.create_git_repo(&suite, "schemas", &[("v1.json", "{}\n")]);

    let manifest = formatdoc! {r#"
        [projections.schemas]
        dir = "schemas"
        resource_prefix = "schema"
        env_var = "SCHEMA_DIRS"

        [packages.vsh-nu]
        source = "git:{nu_repo}"
        rev = "{nu_sha}"
        projection = "nu"
        mount = "vsh"

        [packages.api-schemas]
        source = "git:{schema_repo}"
        rev = "{schema_sha}"
        projection = "schemas"
    "#};
    env.root.file("project/pm.toml", manifest);

    assert_ok(
        &env.pm(&["sync", "--local"]).expect("sync local"),
        "pm sync --local",
    );
    assert!(env.project_dir.join(".pm/nu/vsh/mod.nu").is_file());
    assert!(
        env.project_dir
            .join(".pm/schemas/api-schemas/v1.json")
            .is_file()
    );

    let env_json_raw = assert_ok(
        &env.pm(&["env", "--shell", "json", "--local"])
            .expect("env json"),
        "env json",
    );
    let env_map: BTreeMap<String, String> = serde_json::from_str(&env_json_raw).expect("env map");
    assert!(env_map["NU_LIB_DIRS"].ends_with(".pm/nu"));
    assert!(env_map["SCHEMA_DIRS"].ends_with(".pm/schemas"));

    let env_sh = assert_ok(
        &env.pm(&["env", "--shell", "sh", "--local"])
            .expect("env sh"),
        "env sh",
    );
    let expected_nu = env.project_dir.join(".pm/nu").display().to_string();
    let expected_schemas = env.project_dir.join(".pm/schemas").display().to_string();
    let expected_sh = formatdoc! {r#"
        export NU_LIB_DIRS="${{NU_LIB_DIRS:+${{NU_LIB_DIRS}}:}}"'{expected_nu}'
        export SCHEMA_DIRS='{expected_schemas}'
    "#};
    assert_eq!(env_sh.trim_end(), expected_sh.trim_end());

    let env_nu = assert_ok(
        &env.pm(&["env", "--shell", "nu", "--local"])
            .expect("env nu"),
        "env nu",
    );
    let expected_nu_script = formatdoc! {"
        $env.NU_LIB_DIRS = ($env.NU_LIB_DIRS? | default [] | append '{expected_nu}' | uniq)
        $env.SCHEMA_DIRS = '{expected_schemas}'
    "};
    assert_eq!(env_nu.trim_end(), expected_nu_script.trim_end());

    let proj_path = assert_ok(
        &env.pm(&["path", "--projection", "schemas", "--local"])
            .expect("path proj"),
        "path --projection",
    );
    assert!(proj_path.trim().ends_with(".pm/schemas"));
    let pkg_path = assert_ok(
        &env.pm(&["path", "api-schemas", "--local"])
            .expect("path pkg"),
        "path pkg",
    );
    assert!(pkg_path.trim().ends_with(".pm/schemas/api-schemas"));

    if let Ok(nu_check) = Command::new("nu").arg("--version").output()
        && nu_check.status.success()
    {
        let nu_env_file = env.root.file("pm-env.nu", format!("{env_nu}\n"));
        let nu_cfg_file = env.root.file("pm-config.nu", "");
        let nu_out = Command::new("nu")
            .env("XDG_CONFIG_HOME", &env.config_dir)
            .arg("--env-config")
            .arg(&nu_env_file)
            .arg("--config")
            .arg(&nu_cfg_file)
            .arg("-c")
            .arg("use vsh; vsh hello")
            .output()
            .expect("run nu");
        assert_eq!(assert_ok(&nu_out, "nu use vsh").trim(), "hi");
    }
}

#[test]
fn add_remove_preserves_comments_and_store_gc_reclaims_unused_trees() {
    let suite = suite!();
    let env = TestEnv::new(&suite, "add-remove-gc");
    let (repo_url, sha) = env.create_git_repo(
        &suite,
        "helper",
        &[("mod.nu", "export def ok [] { true }\n")],
    );

    let initial = indoc! {r#"
        # Top-level manifest comment
        [settings]
        layout = "state" # keep worktree clean
    "#};
    env.root.file("project/pm.toml", initial);

    let add_out = env
        .pm(&[
            "add",
            &format!("git:{repo_url}"),
            "--projection",
            "nu",
            "--rev",
            &sha,
            "--mount",
            "helper",
            "--json",
        ])
        .expect("run pm add");
    let add_json: Value = serde_json::from_str(&assert_ok(&add_out, "pm add")).expect("json");
    assert_eq!(add_json["fetched_count"], 1);

    let after_add = env.root.read("project/pm.toml");
    let expected_add = formatdoc! {r#"
        # Top-level manifest comment
        [settings]
        layout = "state" # keep worktree clean

        [packages.helper]
        source = "git:{repo_url}"
        rev = "{sha}"
        projection = "nu"
        mount = "helper"
    "#};
    assert_eq!(after_add.trim_end(), expected_add.trim_end());

    let status_out = env
        .pm(&["store", "status", "--json"])
        .expect("run store status");
    let status_json: Value =
        serde_json::from_str(&assert_ok(&status_out, "store status")).expect("json");
    assert_eq!(status_json["tree_count"], 1);
    assert_eq!(status_json["live_tree_count"], 1);
    assert_eq!(status_json["unreferenced_tree_count"], 0);

    assert_ok(
        &env.pm(&["remove", "helper"]).expect("run remove"),
        "pm remove",
    );
    let after_remove = env.root.read("project/pm.toml");
    assert!(after_remove.starts_with(initial.trim_end()));
    assert!(!after_remove.contains("[packages.helper]"));

    let dry_out = env
        .pm(&["store", "gc", "--dry-run", "--json"])
        .expect("run dry gc");
    let dry_gc: Value =
        serde_json::from_str(&assert_ok(&dry_out, "store gc --dry-run")).expect("json");
    assert_eq!(dry_gc["dry_run"], true);
    assert_eq!(dry_gc["removed_trees"].as_array().map(Vec::len), Some(1));

    let apply_out = env.pm(&["store", "gc", "--json"]).expect("run apply gc");
    let apply_gc: Value = serde_json::from_str(&assert_ok(&apply_out, "store gc")).expect("json");
    assert_eq!(apply_gc["dry_run"], false);
    assert_eq!(apply_gc["removed_trees"].as_array().map(Vec::len), Some(1));

    let after_out = env
        .pm(&["store", "status", "--json"])
        .expect("run after status");
    let after_status: Value =
        serde_json::from_str(&assert_ok(&after_out, "store status after gc")).expect("json");
    assert_eq!(after_status["tree_count"], 0);
}

#[test]
fn failed_add_preserves_manifest_and_resync_counts_only_new_trees() {
    let suite = suite!();
    let env = TestEnv::new(&suite, "failed-add");
    let (repo_url, sha) = env.create_git_repo(
        &suite,
        "helper",
        &[("mod.nu", "export def ok [] { true }\n")],
    );
    env.root.file(
        "project/pm.toml",
        indoc! {r#"
            [settings]
            layout = "state"
        "#},
    );

    let add_out = env
        .pm(&[
            "add",
            &format!("git:{repo_url}"),
            "--projection",
            "nu",
            "--rev",
            &sha,
            "--mount",
            "helper",
            "--json",
        ])
        .expect("run pm add");
    let add_json: Value = serde_json::from_str(&assert_ok(&add_out, "pm add")).expect("json");
    assert_eq!(add_json["fetched_count"], 1);
    let saved_manifest = env.root.read("project/pm.toml");

    // Unlocked online re-sync reports 0 fetched when all trees already exist.
    let resync_out = env.pm(&["sync", "--json"]).expect("run online resync");
    let resync_json: Value =
        serde_json::from_str(&assert_ok(&resync_out, "pm sync resync")).expect("json");
    assert_eq!(resync_json["fetched_count"], 0);

    // Failed add leaves pm.toml and pm.lock unchanged.
    let bad_add = env
        .pm(&[
            "add",
            "git:file:///nonexistent/pm-missing-repo.git",
            "--projection",
            "nu",
            "--rev",
            &sha,
            "--mount",
            "broken",
        ])
        .expect("run bad pm add");
    assert!(!bad_add.status.success());
    assert_eq!(env.root.read("project/pm.toml"), saved_manifest);
    assert_ok(
        &env.pm(&["sync", "--locked", "--offline"])
            .expect("locked offline sync after failed add"),
        "sync --locked --offline after failed add",
    );
}

#[test]
fn global_profile_usage_exit_codes_completion_and_usage_spec() {
    let suite = suite!();
    let env = TestEnv::new(&suite, "global-usage");
    let (repo_url, sha) =
        env.create_git_repo(&suite, "global-skill", &[("SKILL.md", "# Global skill\n")]);

    env.root.file(
        "config/pm/pm.toml",
        formatdoc! {r#"
            [packages.global-skill]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "skills"
        "#},
    );

    assert_ok(
        &env.pm(&["--global", "sync"]).expect("global sync"),
        "pm --global sync",
    );
    assert!(env.config_dir.join("pm/pm.lock").is_file());

    // Invalid manifest returns exit code 2.
    env.root.file("project/pm.toml", "unknown_top_key = 1\n");
    let bad_out = env.pm(&["lock"]).expect("run bad lock");
    assert_eq!(bad_out.status.code(), Some(2));

    // Completion and --usage-spec succeed.
    let comp = assert_ok(
        &env.pm(&["completion", "zsh"]).expect("completion"),
        "completion zsh",
    );
    assert!(
        comp.starts_with("#compdef pm"),
        "zsh completion must start with #compdef pm"
    );
    let usage = assert_ok(
        &env.pm(&["--usage-spec"]).expect("usage spec"),
        "--usage-spec",
    );
    assert!(usage.contains("cmd sync "));
}

#[test]
fn describe_and_skill_surface() {
    let suite = suite!();
    let env = TestEnv::new(&suite, "describe-skill");

    let describe_out = assert_ok(
        &env.pm(&["describe", "--format", "json"])
            .expect("run pm describe"),
        "pm describe --format json",
    );
    let catalog: Value = serde_json::from_str(&describe_out).expect("parse describe json");
    assert_eq!(catalog["name"], "pm");
    let mut command_names: Vec<&str> = catalog["commands"]
        .as_array()
        .expect("commands array")
        .iter()
        .filter_map(|entry| entry["mcp_name"].as_str())
        .collect();
    command_names.sort_unstable();
    assert!(
        command_names.binary_search(&"init").is_ok(),
        "{command_names:?}"
    );
    assert!(
        command_names.binary_search(&"outdated").is_ok(),
        "{command_names:?}"
    );
    assert!(
        command_names.binary_search(&"store_gc").is_ok(),
        "{command_names:?}"
    );
    assert!(
        command_names.binary_search(&"sync").is_ok(),
        "{command_names:?}"
    );
    assert!(
        command_names.binary_search(&"update").is_ok(),
        "{command_names:?}"
    );

    let sync_out = assert_ok(
        &env.pm(&["describe", "sync", "--format", "json"])
            .expect("run pm describe sync"),
        "pm describe sync --format json",
    );
    let sync_doc: Value = serde_json::from_str(&sync_out).expect("parse describe sync json");
    assert_eq!(sync_doc["hints"]["idempotent"], true);

    let skill_first = assert_ok(&env.pm(&["skill"]).expect("run pm skill"), "pm skill");
    let skill_second = assert_ok(
        &env.pm(&["skill"]).expect("run pm skill twice"),
        "pm skill second",
    );
    assert_eq!(skill_first, skill_second);
    assert_eq!(skill_first.lines().next(), Some("# pm"));

    let stub = assert_ok(
        &env.pm(&["skill", "--stub"]).expect("run pm skill --stub"),
        "pm skill --stub",
    );
    assert!(stub.starts_with(indoc! {"
        ---
        name: pm
    "}));
    assert!(stub.lines().any(|line| line == "## Live guide"));

    let topic = assert_ok(
        &env.pm(&["skill", "projections"])
            .expect("run pm skill projections"),
        "pm skill projections",
    );
    assert!(topic.lines().any(|line| line == "# pm skill: projections"));
}

#[rstest]
fn dynamic_completions_resolve_projections_and_packages(
    #[from(cli_snapshots)] _snapshots: SettingsBindDropGuard,
) {
    let suite = suite!();
    let env = TestEnv::new(&suite, "completions");
    let (repo_url, sha) =
        env.create_git_repo(&suite, "kiban-rules", &[("rules/main.luau", "return {}\n")]);

    env.root.file(
        "project/pm.toml",
        formatdoc! {r#"
            [projections.custom-schemas]
            dir = "schemas"
            env_var = "PM_SCHEMAS_DIR"

            [packages.kiban-rules]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "kiban"
        "#},
    );

    let proj_matches = assert_ok(
        &env.complete(&["--", "pm", "add", "--projection", "custom"])
            .expect("complete proj"),
        "dynamic proj completion",
    );
    insta::assert_snapshot!(
        proj_matches.trim(),
        @"custom-schemas\tPM_SCHEMAS_DIR (schemas)"
    );

    let preset_matches = assert_ok(
        &env.complete(&["--", "pm", "path", "--projection", "ki"])
            .expect("complete preset"),
        "dynamic preset completion",
    );
    insta::assert_snapshot!(
        preset_matches.trim(),
        @"kiban\tKIBAN_PACKS_DIR (kiban)"
    );

    let pkg_matches = assert_ok(
        &env.complete(&["--", "pm", "remove", "kiban"])
            .expect("complete pkg"),
        "dynamic pkg completion",
    );
    insta::assert_snapshot!(pkg_matches.trim(), @"kiban-rules\tkiban");

    env.root.file(
        "config/pm/pm.toml",
        formatdoc! {r#"
            [packages.global-pack]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "kiban"
        "#},
    );
    let global_matches = assert_ok(
        &env.complete(&["--", "pm", "-g", "remove", "global"])
            .expect("complete global"),
        "dynamic global completion",
    );
    insta::assert_snapshot!(global_matches.trim(), @"global-pack\tkiban");

    let alt_manifest = env.root.file(
        "alt-project/pm.toml",
        formatdoc! {r#"
            [packages.alt-pack]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "assets"
        "#},
    );
    let alt_path = alt_manifest.to_string_lossy().into_owned();
    let manifest_matches = assert_ok(
        &env.complete(&["--", "pm", "--manifest", &alt_path, "remove", "alt"])
            .expect("complete alt"),
        "dynamic alt completion",
    );
    insta::assert_snapshot!(manifest_matches.trim(), @"alt-pack\tassets");
}

#[test]
fn upward_config_dir_discovery_and_conflict_rejection() {
    let suite = suite!();
    let env = TestEnv::new(&suite, "upward-discovery");
    let (repo_url, sha) =
        env.create_git_repo(&suite, "nested-skill", &[("SKILL.md", "# Nested\n")]);

    env.root.dir("project/.git");
    env.root.file(
        "project/.config/pm.toml",
        formatdoc! {r#"
            [packages.nested-skill]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "skills"
        "#},
    );
    let subdir = env.root.dir("project/crates/app");

    let sync_out = env
        .pm_in(&subdir, &["sync", "--local", "--json"])
        .expect("run nested pm sync");
    let sync_json: Value =
        serde_json::from_str(&assert_ok(&sync_out, "nested .config/pm.toml sync")).expect("json");
    assert_eq!(sync_json["package_count"], 1);
    assert!(env.project_dir.join(".config/pm.lock").is_file());
    assert!(
        env.project_dir
            .join(".pm/skills/nested-skill/SKILL.md")
            .is_file()
    );
    assert!(!env.project_dir.join(".config/.pm").exists());

    env.root.file("project/pm.toml", "[packages]\n");
    let conflict_out = env.pm_in(&subdir, &["lock"]).expect("run conflicting lock");
    assert_eq!(conflict_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&conflict_out.stderr).contains("multiple config files found"));

    let empty_dir = env.root.dir("outside-project");
    let store_out = env
        .pm_in(&empty_dir, &["store", "status", "--json"])
        .expect("run store status outside project");
    let _ = assert_ok(&store_out, "store status outside project");
}
