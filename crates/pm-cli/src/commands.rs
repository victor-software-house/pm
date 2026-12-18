//! Command handlers and concrete backend wiring for `pm`.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::Result;
use pm_fetch::{FetchEngine, HttpTransport, ReqwestTransport, SourceFetcher};
use pm_store::{
    FsStore, GcMode, StorePaths, TreeStore, active_env_vars, store_gc, store_status, verify_tree,
};

use crate::cli::{
    AddArgs, Cli, Command, EnvArgs, EnvShell, PathArgs, RemoveArgs, StoreArgs, StoreCommand,
    SyncArgs,
};
use crate::context::{
    LockMode, ManifestLookup, OfflineMode, PlacementChoice, ProfileTarget, ProjectContext,
    discover_store_paths, load_lockfile, load_manifest, load_optional_lockfile, runtime_error,
    usage_error,
};
use crate::manifest_edit::{
    StagedManifest, resolve_package_key, stage_add_package, stage_remove_package, write_text_atomic,
};
use crate::presentation::{
    EnvReport, ListReport, ListRow, LockReport, PathReport, Report, StoreGcReport,
    StoreStatusReport, SyncReport, VerifyReport, VerifyRow,
};
use crate::workspace::{
    SyncOutcome, WorkspaceBackend, inspect_active_mounts, lock_workspace, sync_workspace,
};

struct LiveBackend {
    store: FsStore,
    fetcher: FetchEngine,
    transport: OnceCell<ReqwestTransport>,
}

impl LiveBackend {
    fn new(ctx: &ProjectContext) -> Self {
        Self {
            store: FsStore::new(ctx.paths.clone()),
            fetcher: FetchEngine,
            transport: OnceCell::new(),
        }
    }
}

impl WorkspaceBackend for LiveBackend {
    fn store(&self) -> &dyn TreeStore {
        &self.store
    }

    fn fetcher(&self) -> &dyn SourceFetcher {
        &self.fetcher
    }

    fn transport(&self) -> Result<&dyn HttpTransport> {
        if let Some(client) = self.transport.get() {
            let transport: &dyn HttpTransport = client;
            return Ok(transport);
        }
        let built = ReqwestTransport::from_env()
            .map_err(|err| runtime_error(format!("failed to initialize HTTP client: {err}")))?;
        let _ = self.transport.set(built);
        let client = self
            .transport
            .get()
            .ok_or_else(|| runtime_error("HTTP client failed to initialize"))?;
        let transport: &dyn HttpTransport = client;
        Ok(transport)
    }
}

/// Dispatches the parsed [`Cli`] into a typed [`Report`].
pub(crate) fn execute(cli: Cli) -> Result<Report> {
    let target = if cli.global {
        ProfileTarget::Global
    } else {
        ProfileTarget::Project(cli.manifest)
    };

    match cli.command {
        Command::Completion(command) => Ok(Report::Script(command.script("pm")?)),
        Command::Lock => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)?;
            run_lock(&ctx).map(Report::Lock)
        }
        Command::Sync(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)?;
            run_sync(&ctx, &args).map(Report::Sync)
        }
        Command::Add(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::DefaultInCwd)?;
            run_add(&ctx, &args).map(Report::Sync)
        }
        Command::Remove(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)?;
            run_remove(&ctx, &args).map(Report::Sync)
        }
        Command::Env(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)?;
            run_env(&ctx, &args).map(Report::Env)
        }
        Command::Path(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)?;
            run_path(&ctx, &args).map(Report::Path)
        }
        Command::List => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)?;
            run_list(&ctx).map(Report::List)
        }
        Command::Verify => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)?;
            run_verify(&ctx).map(Report::Verify)
        }
        Command::Store(args) => {
            let paths = discover_store_paths()?;
            run_store(&paths, &args)
        }
    }
}

fn run_lock(ctx: &ProjectContext) -> Result<LockReport> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let offline = OfflineMode::from_env();
    let backend = LiveBackend::new(ctx);
    let outcome = lock_workspace(ctx, &manifest, offline, &backend)?;
    Ok(LockReport {
        lockfile_path: ctx.lock_path.display().to_string(),
        package_count: outcome.lockfile.packages.len(),
    })
}

fn run_sync(ctx: &ProjectContext, args: &SyncArgs) -> Result<SyncReport> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let lock_mode = if args.locked { LockMode::Locked } else { LockMode::Unlocked };
    let offline = if args.offline { OfflineMode::Offline } else { OfflineMode::from_env() };
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let backend = LiveBackend::new(ctx);
    let outcome = sync_workspace(ctx, &manifest, lock_mode, offline, placement, &backend)?;
    Ok(sync_report(&outcome))
}

fn run_add(ctx: &ProjectContext, args: &AddArgs) -> Result<SyncReport> {
    let key = resolve_package_key(args);
    let staged = stage_add_package(&ctx.manifest_path, &key, args)?;
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    commit_manifest_change(ctx, &staged, placement)
}

fn run_remove(ctx: &ProjectContext, args: &RemoveArgs) -> Result<SyncReport> {
    let staged = stage_remove_package(&ctx.manifest_path, &args.name)?;
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    commit_manifest_change(ctx, &staged, placement)
}

enum PriorLock {
    Present(String),
    Absent,
    Unreadable,
}

fn read_prior_lock(lock_path: &Path) -> PriorLock {
    match fs::read_to_string(lock_path) {
        Ok(text) => PriorLock::Present(text),
        Err(err) if err.kind() == ErrorKind::NotFound => PriorLock::Absent,
        Err(_) => PriorLock::Unreadable,
    }
}

fn commit_manifest_change(
    ctx: &ProjectContext,
    staged: &StagedManifest,
    placement: PlacementChoice,
) -> Result<SyncReport> {
    let prior_lock = read_prior_lock(&ctx.lock_path);
    let offline = OfflineMode::from_env();
    let backend = LiveBackend::new(ctx);
    let outcome = match sync_workspace(
        ctx,
        &staged.manifest,
        LockMode::Unlocked,
        offline,
        placement,
        &backend,
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            restore_lockfile(&ctx.lock_path, &prior_lock);
            return Err(err);
        }
    };
    if let Err(err) = write_text_atomic(&ctx.manifest_path, &staged.rendered) {
        restore_lockfile(&ctx.lock_path, &prior_lock);
        return Err(err);
    }
    Ok(sync_report(&outcome))
}

fn restore_lockfile(lock_path: &Path, prior: &PriorLock) {
    match prior {
        PriorLock::Present(text) => {
            let _ = write_text_atomic(lock_path, text);
        }
        PriorLock::Absent => {
            let _ = fs::remove_file(lock_path);
        }
        PriorLock::Unreadable => {}
    }
}

fn sync_report(outcome: &SyncOutcome) -> SyncReport {
    SyncReport {
        root_dir: outcome.root.root_dir.display().to_string(),
        package_count: outcome.lockfile.packages.len(),
        link_count: outcome.root.links.len(),
        fetched_count: outcome.fetched_count,
        env_vars: stringify_path_map(&outcome.root.env_vars),
    }
}

fn run_env(ctx: &ProjectContext, args: &EnvArgs) -> Result<EnvReport> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let (root_dir, mounts, _) = inspect_active_mounts(ctx, &manifest, placement)?;
    let vars = stringify_path_map(&active_env_vars(&root_dir, &mounts));
    let text = format_env_script(&vars, args.shell)?;
    Ok(EnvReport {
        shell: args.shell,
        root_dir: root_dir.display().to_string(),
        vars,
        text,
    })
}

fn run_path(ctx: &ProjectContext, args: &PathArgs) -> Result<PathReport> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let (root_dir, mounts, projections) = inspect_active_mounts(ctx, &manifest, placement)?;

    if let Some(proj_name) = &args.projection {
        let proj = projections
            .get(proj_name)
            .ok_or_else(|| usage_error(format!("unknown projection '{proj_name}'")))?;
        return Ok(PathReport {
            path: root_dir.join(&proj.dir).display().to_string(),
        });
    }

    if let Some(pkg_name) = &args.name {
        let lockfile = load_optional_lockfile(&ctx.lock_path)?;
        if let Some(lock) = lockfile
            && let Some(entry) = lock.packages.get(pkg_name)
        {
            let proj = projections
                .get(&entry.projection)
                .ok_or_else(|| usage_error(format!("unknown projection '{}'", entry.projection)))?;
            return Ok(PathReport {
                path: root_dir
                    .join(&proj.dir)
                    .join(&entry.mount)
                    .display()
                    .to_string(),
            });
        }

        if let Some(spec) = manifest.packages.get(pkg_name) {
            let proj = projections
                .get(&spec.projection)
                .ok_or_else(|| usage_error(format!("unknown projection '{}'", spec.projection)))?;
            return Ok(PathReport {
                path: root_dir
                    .join(&proj.dir)
                    .join(spec.effective_mount(pkg_name))
                    .display()
                    .to_string(),
            });
        }

        if let Some(found) = mounts.iter().find(|item| item.mount == *pkg_name) {
            return Ok(PathReport {
                path: root_dir
                    .join(&found.projection.dir)
                    .join(&found.mount)
                    .display()
                    .to_string(),
            });
        }

        return Err(usage_error(format!("package '{pkg_name}' not found")));
    }

    Ok(PathReport {
        path: root_dir.display().to_string(),
    })
}

fn run_list(ctx: &ProjectContext) -> Result<ListReport> {
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    if let Some(lock) = lockfile {
        let rows = lock
            .packages
            .iter()
            .map(|(key, entry)| {
                let present = ctx.paths.tree_path(&entry.tree_blake3).exists();
                ListRow {
                    package: key.clone(),
                    projection: entry.projection.clone(),
                    mount: entry.mount.clone(),
                    version: entry.version.clone(),
                    store: if present { "present" } else { "missing" }.to_owned(),
                    tree_blake3: entry.tree_blake3.clone(),
                }
            })
            .collect();
        return Ok(ListReport {
            locked: true,
            packages: rows,
        });
    }

    let manifest = load_manifest(&ctx.manifest_path)?;
    let rows = manifest
        .packages
        .iter()
        .map(|(key, spec)| ListRow {
            package: key.clone(),
            projection: spec.projection.clone(),
            mount: spec.effective_mount(key).to_owned(),
            version: spec
                .version
                .clone()
                .or_else(|| spec.rev.clone())
                .unwrap_or_else(|| "-".to_owned()),
            store: "unlocked".to_owned(),
            tree_blake3: String::new(),
        })
        .collect();
    Ok(ListReport {
        locked: false,
        packages: rows,
    })
}

fn run_verify(ctx: &ProjectContext) -> Result<VerifyReport> {
    let lockfile = load_lockfile(&ctx.lock_path)?;
    let mut rows = Vec::with_capacity(lockfile.packages.len());
    let mut failed_count: usize = 0;

    for (key, entry) in &lockfile.packages {
        match verify_tree(&ctx.paths, &entry.tree_blake3) {
            Ok(_) => rows.push(VerifyRow {
                package: key.clone(),
                tree_blake3: entry.tree_blake3.clone(),
                ok: true,
                detail: "verified".to_owned(),
            }),
            Err(err) => {
                failed_count = failed_count.saturating_add(1);
                rows.push(VerifyRow {
                    package: key.clone(),
                    tree_blake3: entry.tree_blake3.clone(),
                    ok: false,
                    detail: err.to_string(),
                });
            }
        }
    }

    Ok(VerifyReport {
        verified_count: rows.len().saturating_sub(failed_count),
        failed_count,
        packages: rows,
    })
}

fn run_store(paths: &StorePaths, args: &StoreArgs) -> Result<Report> {
    match &args.command {
        StoreCommand::Status => {
            let status = store_status(paths)
                .map_err(|err| runtime_error(format!("failed to scan store: {err}")))?;
            Ok(Report::StoreStatus(StoreStatusReport {
                store_dir: status.store_dir.display().to_string(),
                tree_count: status.tree_count,
                total_bytes: status.total_bytes,
                live_root_count: status.live_root_count,
                live_tree_count: status.live_tree_count,
                unreferenced_tree_count: status.unreferenced_tree_count,
                reclaimable_bytes: status.reclaimable_bytes,
            }))
        }
        StoreCommand::Gc(gc_args) => {
            let mode = if gc_args.dry_run.dry_run { GcMode::DryRun } else { GcMode::Apply };
            let report = store_gc(paths, mode)
                .map_err(|err| runtime_error(format!("store gc failed: {err}")))?;
            Ok(Report::StoreGc(StoreGcReport {
                dry_run: gc_args.dry_run.dry_run,
                removed_trees: report.removed_trees,
                reclaimed_bytes: report.reclaimed_bytes,
                pruned_roots: report.pruned_roots,
                live_trees: report.live_trees,
            }))
        }
    }
}

fn stringify_path_map(vars: &BTreeMap<String, PathBuf>) -> BTreeMap<String, String> {
    vars.iter()
        .map(|(key, path)| (key.clone(), path.display().to_string()))
        .collect()
}

fn format_env_script(vars: &BTreeMap<String, String>, shell: EnvShell) -> Result<String> {
    match shell {
        EnvShell::Json => serde_json::to_string_pretty(vars)
            .map_err(|err| runtime_error(format!("failed to encode env JSON: {err}"))),
        EnvShell::Sh => {
            let lines: Vec<String> = vars
                .iter()
                .map(|(key, val)| format!("export {key}={}", quote_posix(val)))
                .collect();
            Ok(lines.join("\n"))
        }
        EnvShell::Nu => {
            let lines: Vec<String> = vars
                .iter()
                .map(|(key, val)| {
                    let quoted = quote_nushell(val);
                    if key == "NU_LIB_DIRS" {
                        format!(
                            "$env.NU_LIB_DIRS = ($env.NU_LIB_DIRS? | default [] | append {quoted} | uniq)"
                        )
                    } else {
                        format!("$env.{key} = {quoted}")
                    }
                })
                .collect();
            Ok(lines.join("\n"))
        }
    }
}

fn quote_posix(raw: &str) -> String {
    let escaped = raw.replace('\'', r"'\''");
    format!("'{escaped}'")
}

fn quote_nushell(raw: &str) -> String {
    if !raw.contains('\'') {
        return format!("'{raw}'");
    }
    let escaped = raw.replace('\\', r"\\").replace('"', r#"\""#);
    format!(r#""{escaped}""#)
}
