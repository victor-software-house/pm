//! End-to-end integration tests for the `pm` CLI binary.

mod verbs;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::{fs, io};

use indoc::{formatdoc, indoc};
use serde_json::Value;
use tempfile::TempDir;

struct TestEnv {
    temp: TempDir,
    project_dir: PathBuf,
    store_dir: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
}

impl TestEnv {
    fn new() -> io::Result<Self> {
        let temp = TempDir::new()?;
        let project_dir = temp.path().join("project");
        let store_dir = temp.path().join("data").join("pm").join("store");
        let state_dir = temp.path().join("state").join("pm");
        let config_dir = temp.path().join("config");
        fs::create_dir_all(&project_dir)?;
        fs::create_dir_all(&config_dir)?;
        Ok(Self {
            temp,
            project_dir,
            store_dir,
            state_dir,
            config_dir,
        })
    }

    fn pm(&self, args: &[&str]) -> io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_pm"))
            .current_dir(&self.project_dir)
            .args(args)
            .env("PM_STORE_DIR", &self.store_dir)
            .env("PM_STATE_DIR", &self.state_dir)
            .env("XDG_CONFIG_HOME", &self.config_dir)
            .env_remove("PM_OFFLINE")
            .env_remove("PM_LOCKED")
            .env_remove("PM_LOCAL")
            .env_remove("PM_GLOBAL")
            .env_remove("PM_FORMAT")
            .output()
    }

    fn create_git_repo(&self, name: &str, files: &[(&str, &str)]) -> io::Result<(String, String)> {
        let repo_dir = self.temp.path().join("repos").join(name);
        fs::create_dir_all(&repo_dir)?;
        for (rel, body) in files {
            let target = repo_dir.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&target, body)?;
        }

        let run = |args: &[&str]| -> io::Result<String> {
            let out = Command::new("git")
                .current_dir(&repo_dir)
                .args(args)
                .output()?;
            if !out.status.success() {
                return Err(io::Error::other(format!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        };

        run(&["init", "--quiet", "--initial-branch=main"])?;
        run(&["config", "user.email", "test@example.com"])?;
        run(&["config", "user.name", "Test"])?;
        run(&["add", "."])?;
        run(&["commit", "--quiet", "-m", "initial"])?;
        let sha = run(&["rev-parse", "HEAD"])?;
        Ok((repo_dir.display().to_string(), sha))
    }
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (status {:?}): stdout={:?}, stderr={:?}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn make_writable_and_corrupt(file: &Path) -> io::Result<()> {
    if let Some(parent) = file.parent() {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    }
    fs::set_permissions(file, fs::Permissions::from_mode(0o644))?;
    fs::write(file, "tampered content\n")
}

#[test]
fn offline_locked_sync_drift_rejection_and_verify_tamper_detection() {
    let env = TestEnv::new().expect("test env");
    let (repo_url, sha) = env
        .create_git_repo("nu-lib", &[("mod.nu", "export def hello [] { 'hi' }\n")])
        .expect("git fixture");

    let manifest = formatdoc! {r#"
        [packages.vsh-nu]
        source = "git:{repo_url}"
        rev = "{sha}"
        projection = "nu"
        mount = "vsh"
    "#};
    let manifest_path = env.project_dir.join("pm.toml");
    fs::write(&manifest_path, &manifest).expect("write pm.toml");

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
    fs::write(&manifest_path, drifted).expect("write drifted pm.toml");
    let drift_out = env
        .pm(&["sync", "--locked", "--offline"])
        .expect("run drift sync");
    assert_eq!(drift_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&drift_out.stderr).contains("vsh-nu"),
        "stderr must name drifted package"
    );
    assert_eq!(
        fs::read(env.project_dir.join("pm.lock")).expect("lock unchanged"),
        lock_bytes
    );

    // Tampered store file fails pm verify with exit code 1.
    fs::write(&manifest_path, &manifest).expect("restore pm.toml");
    let stored_file = env.store_dir.join(&tree_hash).join("mod.nu");
    make_writable_and_corrupt(&stored_file).expect("corrupt stored file");
    let verify_out = env.pm(&["verify"]).expect("run tampered verify");
    assert_eq!(verify_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&verify_out.stderr).contains("vsh-nu"),
        "verify stderr must name tampered package"
    );
}

#[test]
fn custom_projection_env_shells_path_and_optional_nushell_import() {
    let env = TestEnv::new().expect("test env");
    let (nu_repo, nu_sha) = env
        .create_git_repo("nu-mod", &[("mod.nu", "export def hello [] { 'hi' }\n")])
        .expect("nu repo");
    let (schema_repo, schema_sha) = env
        .create_git_repo("schemas", &[("v1.json", "{}\n")])
        .expect("schema repo");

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
    fs::write(env.project_dir.join("pm.toml"), manifest).expect("write pm.toml");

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
    assert!(env_sh.contains(r#"export NU_LIB_DIRS="${NU_LIB_DIRS:+${NU_LIB_DIRS}:}"'"#));
    assert!(env_sh.contains("export SCHEMA_DIRS='"));

    let env_nu = assert_ok(
        &env.pm(&["env", "--shell", "nu", "--local"])
            .expect("env nu"),
        "env nu",
    );
    assert!(env_nu.contains("$env.NU_LIB_DIRS = ($env.NU_LIB_DIRS? | default [] | append '"));
    assert!(env_nu.contains("$env.SCHEMA_DIRS = '"));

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
        let nu_env_file = env.temp.path().join("pm-env.nu");
        fs::write(&nu_env_file, format!("{env_nu}\n")).expect("write nu env");
        let nu_out = Command::new("nu")
            .arg("-n")
            .arg("--env-config")
            .arg(&nu_env_file)
            .arg("-c")
            .arg("use vsh; vsh hello")
            .output()
            .expect("run nu");
        assert_eq!(assert_ok(&nu_out, "nu -n use vsh").trim(), "hi");
    }
}

#[test]
fn add_remove_preserves_comments_and_store_gc_reclaims_unused_trees() {
    let env = TestEnv::new().expect("test env");
    let (repo_url, sha) = env
        .create_git_repo("helper", &[("mod.nu", "export def ok [] { true }\n")])
        .expect("git fixture");

    let initial = indoc! {r#"
        # Top-level manifest comment
        [settings]
        layout = "state" # keep worktree clean
    "#};
    let manifest_path = env.project_dir.join("pm.toml");
    fs::write(&manifest_path, initial).expect("write pm.toml");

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

    let after_add = fs::read_to_string(&manifest_path).expect("read pm.toml");
    assert!(after_add.contains("# Top-level manifest comment"));
    assert!(after_add.contains("# keep worktree clean"));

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
    let after_remove = fs::read_to_string(&manifest_path).expect("read pm.toml");
    assert!(after_remove.contains("# Top-level manifest comment"));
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
    let env = TestEnv::new().expect("test env");
    let (repo_url, sha) = env
        .create_git_repo("helper", &[("mod.nu", "export def ok [] { true }\n")])
        .expect("git fixture");
    let manifest_path = env.project_dir.join("pm.toml");
    fs::write(
        &manifest_path,
        indoc! {r#"
            [settings]
            layout = "state"
        "#},
    )
    .expect("write pm.toml");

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
    let saved_manifest = fs::read_to_string(&manifest_path).expect("read pm.toml");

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
    assert_eq!(
        fs::read_to_string(&manifest_path).expect("read pm.toml after failed add"),
        saved_manifest
    );
    assert_ok(
        &env.pm(&["sync", "--locked", "--offline"])
            .expect("locked offline sync after failed add"),
        "sync --locked --offline after failed add",
    );
}

#[test]
fn global_profile_usage_exit_codes_completion_and_usage_spec() {
    let env = TestEnv::new().expect("test env");
    let (repo_url, sha) = env
        .create_git_repo("global-skill", &[("SKILL.md", "# Global skill\n")])
        .expect("git fixture");

    let global_dir = env.config_dir.join("pm");
    fs::create_dir_all(&global_dir).expect("create global dir");
    fs::write(
        global_dir.join("pm.toml"),
        formatdoc! {r#"
            [packages.global-skill]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "skills"
        "#},
    )
    .expect("write global pm.toml");

    assert_ok(
        &env.pm(&["--global", "sync"]).expect("global sync"),
        "pm --global sync",
    );
    assert!(global_dir.join("pm.lock").is_file());

    // Invalid manifest returns exit code 2.
    fs::write(env.project_dir.join("pm.toml"), "unknown_top_key = 1\n").expect("write bad toml");
    let bad_out = env.pm(&["lock"]).expect("run bad lock");
    assert_eq!(bad_out.status.code(), Some(2));

    // Completion and --usage-spec succeed.
    let comp = assert_ok(
        &env.pm(&["completion", "zsh"]).expect("completion"),
        "completion zsh",
    );
    assert!(comp.contains("pm"), "zsh completion must mention pm");
    let usage = assert_ok(
        &env.pm(&["--usage-spec"]).expect("usage spec"),
        "--usage-spec",
    );
    assert!(usage.contains("sync"));
    assert!(usage.contains("verify"));
}

#[test]
fn describe_and_skill_surface() {
    let env = TestEnv::new().expect("test env");

    let describe_out = assert_ok(
        &env.pm(&["describe", "--format", "json"])
            .expect("run pm describe"),
        "pm describe --format json",
    );
    let catalog: Value = serde_json::from_str(&describe_out).expect("parse describe json");
    assert_eq!(catalog["name"], "pm");
    let command_names: Vec<&str> = catalog["commands"]
        .as_array()
        .expect("commands array")
        .iter()
        .filter_map(|entry| entry["mcp_name"].as_str())
        .collect();
    assert!(command_names.contains(&"sync"));
    assert!(command_names.contains(&"store_gc"));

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
    assert!(skill_first.starts_with(indoc! {"
        ---
        name: pm
    "}));
    assert!(skill_first.contains("## Triggers"));
    assert!(skill_first.contains("| `pm sync` |"));
}

#[test]
fn dynamic_completions_resolve_projections_and_packages() {
    let env = TestEnv::new().expect("test env");
    let (repo_url, sha) = env
        .create_git_repo("kiban-rules", &[("rules/main.luau", "return {}\n")])
        .expect("git fixture");

    fs::write(
        env.project_dir.join("pm.toml"),
        formatdoc! {r#"
            [projections.custom-schemas]
            dir = "schemas"
            env_var = "PM_SCHEMAS_DIR"

            [packages.kiban-rules]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "kiban"
        "#},
    )
    .expect("write pm.toml");

    let run_complete = |args: &[&str]| -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_pm"))
            .current_dir(&env.project_dir)
            .args(args)
            .env("COMPLETE", "fish")
            .env("PM_STORE_DIR", &env.store_dir)
            .env("PM_STATE_DIR", &env.state_dir)
            .env("XDG_CONFIG_HOME", &env.config_dir)
            .output()
            .expect("run completion");
        assert_ok(&out, "dynamic completion")
    };

    let proj_matches = run_complete(&["--", "pm", "add", "--projection", "custom"]);
    assert!(proj_matches.contains("custom-schemas\tPM_SCHEMAS_DIR (schemas)"));
    assert!(!proj_matches.contains("skills\t"));

    let preset_matches = run_complete(&["--", "pm", "path", "--projection", "ki"]);
    assert!(preset_matches.contains("kiban\tKIBAN_PACKS_DIR (kiban)"));

    let pkg_matches = run_complete(&["--", "pm", "remove", "kiban"]);
    assert!(pkg_matches.contains("kiban-rules\tkiban"));

    let global_dir = env.config_dir.join("pm");
    fs::create_dir_all(&global_dir).expect("create global dir");
    fs::write(
        global_dir.join("pm.toml"),
        formatdoc! {r#"
            [packages.global-pack]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "kiban"
        "#},
    )
    .expect("write global pm.toml");
    let global_matches = run_complete(&["--", "pm", "-g", "remove", "global"]);
    assert!(global_matches.contains("global-pack\tkiban"));
    assert!(!global_matches.contains("kiban-rules"));

    let alt_dir = env.temp.path().join("alt-project");
    fs::create_dir_all(&alt_dir).expect("create alt dir");
    let alt_manifest = alt_dir.join("pm.toml");
    fs::write(
        &alt_manifest,
        formatdoc! {r#"
            [packages.alt-pack]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "assets"
        "#},
    )
    .expect("write alt pm.toml");
    let alt_path = alt_manifest.to_string_lossy().into_owned();
    let manifest_matches = run_complete(&["--", "pm", "--manifest", &alt_path, "remove", "alt"]);
    assert!(manifest_matches.contains("alt-pack\tassets"));
    assert!(!manifest_matches.contains("kiban-rules"));
}

#[test]
fn upward_config_dir_discovery_and_conflict_rejection() {
    let env = TestEnv::new().expect("test env");
    let (repo_url, sha) = env
        .create_git_repo("nested-skill", &[("SKILL.md", "# Nested\n")])
        .expect("git fixture");

    fs::create_dir_all(env.project_dir.join(".git")).expect("create git marker");
    fs::create_dir_all(env.project_dir.join(".config")).expect("create config dir");
    fs::write(
        env.project_dir.join(".config/pm.toml"),
        formatdoc! {r#"
            [packages.nested-skill]
            source = "git:{repo_url}"
            rev = "{sha}"
            projection = "skills"
        "#},
    )
    .expect("write .config/pm.toml");

    let subdir = env.project_dir.join("crates/app");
    fs::create_dir_all(&subdir).expect("create nested subdir");

    let sync_out = Command::new(env!("CARGO_BIN_EXE_pm"))
        .current_dir(&subdir)
        .args(["sync", "--local", "--json"])
        .env("PM_STORE_DIR", &env.store_dir)
        .env("PM_STATE_DIR", &env.state_dir)
        .env("XDG_CONFIG_HOME", &env.config_dir)
        .output()
        .expect("run nested pm sync");
    let sync_json: Value =
        serde_json::from_str(&assert_ok(&sync_out, "nested .config/pm.toml sync")).expect("json");
    assert_eq!(sync_json["package_count"], 1);
    assert!(
        env.project_dir.join(".config/pm.lock").is_file(),
        "lockfile sits beside .config/pm.toml"
    );
    assert!(
        env.project_dir
            .join(".pm/skills/nested-skill/SKILL.md")
            .is_file(),
        "--local mounts at project root above .config/"
    );
    assert!(
        !env.project_dir.join(".config/.pm").exists(),
        ".config must not receive .pm"
    );

    fs::write(env.project_dir.join("pm.toml"), "[packages]\n").expect("write conflicting root");
    let conflict_out = Command::new(env!("CARGO_BIN_EXE_pm"))
        .current_dir(&subdir)
        .args(["lock"])
        .env("PM_STORE_DIR", &env.store_dir)
        .env("PM_STATE_DIR", &env.state_dir)
        .env("XDG_CONFIG_HOME", &env.config_dir)
        .output()
        .expect("run conflicting lock");
    assert_eq!(conflict_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&conflict_out.stderr).contains("multiple config files found"));

    let empty_dir = env.temp.path().join("outside-project");
    fs::create_dir_all(&empty_dir).expect("create empty dir");
    let store_out = Command::new(env!("CARGO_BIN_EXE_pm"))
        .current_dir(&empty_dir)
        .args(["store", "status", "--json"])
        .env("PM_STORE_DIR", &env.store_dir)
        .env("PM_STATE_DIR", &env.state_dir)
        .env("XDG_CONFIG_HOME", &env.config_dir)
        .output()
        .expect("run store status outside project");
    let _ = assert_ok(&store_out, "store status outside project");
}
