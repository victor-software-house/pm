//! Thin CLI command wrappers over `pm-sdk`.

mod env;

use std::collections::BTreeMap;
use std::num::NonZeroU8;
use std::path::PathBuf;

use anyhow::{Error, Result};
use ctl_core::app::CommandError;
use pm_core::LayoutMode;
use pm_sdk::{
    AddPackageSpec, DryRunMode, InitOptions, LiveBackend, LockMode, ManifestLookup, OfflineMode,
    OverwriteMode, PathQuery, PlacementChoice, ProfileTarget, ProjectContext, SdkError,
    SyncOutcome, add_package, check_workspace, discover_store_paths, init_manifest, list_packages,
    load_manifest, lock_workspace, outdated_packages, remove_package, resolve_path, sync_workspace,
    update_packages, verify_workspace,
};
use pm_store::{GcMode, StorePaths, store_gc, store_status};

use crate::cli::{
    AddArgs, Cli, Command, InitArgs, OutdatedArgs, PathArgs, RemoveArgs, StoreArgs, StoreCommand,
    SyncArgs, UpdateArgs,
};
use crate::presentation::{
    InitReport, ListReport, ListRow, LockReport, OutdatedReport, OutdatedRow, PathReport, Report,
    StoreGcReport, StoreStatusReport, SyncCheckReport, SyncReport, UpdateReport, UpdateRow,
    VerifyReport, VerifyRow,
};

const USAGE_EXIT_CODE: NonZeroU8 = NonZeroU8::MIN.saturating_add(1);

pub(super) fn map_sdk_error(err: SdkError) -> Error {
    match err {
        SdkError::Usage(msg) => Error::new(
            CommandError::new(msg)
                .code("usage")
                .exit_code(USAGE_EXIT_CODE),
        ),
        SdkError::Core(inner) => Error::new(
            CommandError::new(inner.to_string())
                .code("usage")
                .exit_code(USAGE_EXIT_CODE),
        ),
        SdkError::Runtime(msg) => Error::new(CommandError::new(msg).code("runtime")),
        SdkError::Store(inner) => Error::new(CommandError::new(inner.to_string()).code("runtime")),
        SdkError::Fetch(inner) => Error::new(CommandError::new(inner.to_string()).code("runtime")),
    }
}

fn runtime_error(message: impl Into<String>) -> Error {
    Error::new(CommandError::new(message).code("runtime"))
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
        Command::Init(args) => run_init(target, &args).map(Report::Init),
        Command::Lock => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            run_lock(&ctx).map(Report::Lock)
        }
        Command::Sync(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            if args.check {
                run_sync_check(&ctx, &args).map(Report::SyncCheck)
            } else {
                run_sync(&ctx, &args).map(Report::Sync)
            }
        }
        Command::Add(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::DefaultInCwd)
                .map_err(map_sdk_error)?;
            run_add(&ctx, &args).map(Report::Sync)
        }
        Command::Remove(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            run_remove(&ctx, &args).map(Report::Sync)
        }
        Command::Outdated(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            run_outdated(&ctx, &args).map(Report::Outdated)
        }
        Command::Update(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            run_update(&ctx, &args).map(Report::Update)
        }
        Command::Env(args) => {
            let ctx = ProjectContext::discover(target.clone(), ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            env::run_env(&ctx, &target, &args).map(Report::Env)
        }
        Command::Path(args) => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            run_path(&ctx, &args).map(Report::Path)
        }
        Command::List => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            run_list(&ctx).map(Report::List)
        }
        Command::Verify => {
            let ctx = ProjectContext::discover(target, ManifestLookup::RequireExisting)
                .map_err(map_sdk_error)?;
            run_verify(&ctx).map(Report::Verify)
        }
        Command::Store(args) => {
            let paths = discover_store_paths().map_err(map_sdk_error)?;
            run_store(&paths, &args)
        }
    }
}

fn run_init(target: ProfileTarget, args: &InitArgs) -> Result<InitReport> {
    let mut options = InitOptions::default()
        .with_layout(if args.local { LayoutMode::Local } else { LayoutMode::State })
        .with_overwrite(if args.force {
            OverwriteMode::Force
        } else {
            OverwriteMode::RefuseExisting
        });
    if args.config_dir {
        options = options.with_config_dir();
    }
    let outcome = init_manifest(target, options).map_err(map_sdk_error)?;
    Ok(InitReport {
        manifest_path: outcome.manifest_path.display().to_string(),
        layout: outcome.layout.as_str().to_owned(),
        created: true,
    })
}

fn run_lock(ctx: &ProjectContext) -> Result<LockReport> {
    let manifest = load_manifest(&ctx.manifest_path).map_err(map_sdk_error)?;
    let offline = OfflineMode::from_env();
    let backend = LiveBackend::new(ctx);
    let outcome = lock_workspace(ctx, &manifest, offline, &backend).map_err(map_sdk_error)?;
    Ok(LockReport {
        lockfile_path: ctx.lock_path.display().to_string(),
        package_count: outcome.lockfile.packages.len(),
    })
}

fn run_sync(ctx: &ProjectContext, args: &SyncArgs) -> Result<SyncReport> {
    let manifest = load_manifest(&ctx.manifest_path).map_err(map_sdk_error)?;
    let lock_mode = if args.locked { LockMode::Locked } else { LockMode::Unlocked };
    let offline = if args.offline { OfflineMode::Offline } else { OfflineMode::from_env() };
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let backend = LiveBackend::new(ctx);
    let outcome = sync_workspace(ctx, &manifest, lock_mode, offline, placement, &backend)
        .map_err(map_sdk_error)?;
    Ok(sync_report(&outcome))
}

fn run_sync_check(ctx: &ProjectContext, args: &SyncArgs) -> Result<SyncCheckReport> {
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let outcome = check_workspace(ctx, placement).map_err(map_sdk_error)?;
    Ok(SyncCheckReport {
        ok: outcome.is_ok(),
        root_dir: outcome.root_dir.display().to_string(),
        issues: outcome.issues,
    })
}

fn run_add(ctx: &ProjectContext, args: &AddArgs) -> Result<SyncReport> {
    let spec = AddPackageSpec {
        source: args.source.clone(),
        projection: args.projection.clone(),
        name: args.name.clone(),
        version: args.version.clone(),
        rev: args.rev.clone(),
        mount: args.mount.clone(),
        resource: args.resource.clone(),
        subpath: args.subpath.clone(),
        fingerprint: args.fingerprint.clone(),
        pubkey: args.pubkey.clone(),
        strip_prefix: args.no_strip_prefix.then_some(false),
    };
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let backend = LiveBackend::new(ctx);
    let outcome = add_package(ctx, &spec, placement, OfflineMode::from_env(), &backend)
        .map_err(map_sdk_error)?;
    Ok(sync_report(&outcome))
}

fn run_remove(ctx: &ProjectContext, args: &RemoveArgs) -> Result<SyncReport> {
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let backend = LiveBackend::new(ctx);
    let outcome = remove_package(
        ctx,
        &args.name,
        placement,
        OfflineMode::from_env(),
        &backend,
    )
    .map_err(map_sdk_error)?;
    Ok(sync_report(&outcome))
}

fn run_outdated(ctx: &ProjectContext, args: &OutdatedArgs) -> Result<OutdatedReport> {
    let backend = LiveBackend::new(ctx);
    let outcome = outdated_packages(ctx, &args.packages, OfflineMode::from_env(), &backend)
        .map_err(map_sdk_error)?;
    Ok(OutdatedReport {
        outdated_count: outcome.outdated_count,
        check: args.check,
        packages: outcome
            .packages
            .into_iter()
            .map(|row| OutdatedRow {
                package: row.package,
                current: row.current,
                latest: row.latest,
                status: row.status.as_str().to_owned(),
            })
            .collect(),
    })
}

fn run_update(ctx: &ProjectContext, args: &UpdateArgs) -> Result<UpdateReport> {
    let dry_run = if args.dry_run.dry_run { DryRunMode::DryRun } else { DryRunMode::Apply };
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let backend = LiveBackend::new(ctx);
    let outcome = update_packages(
        ctx,
        &args.packages,
        dry_run,
        placement,
        OfflineMode::from_env(),
        &backend,
    )
    .map_err(map_sdk_error)?;
    Ok(UpdateReport {
        dry_run: outcome.dry_run,
        updated_count: outcome.updated_count,
        packages: outcome
            .packages
            .into_iter()
            .map(|row| UpdateRow {
                package: row.package,
                from: row.from,
                to: row.to,
                status: row.status.as_str().to_owned(),
            })
            .collect(),
    })
}

fn run_path(ctx: &ProjectContext, args: &PathArgs) -> Result<PathReport> {
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let query = match (args.projection.as_deref(), args.name.as_deref()) {
        (Some(proj), _) => PathQuery::Projection(proj),
        (None, Some(name)) => PathQuery::Package(name),
        (None, None) => PathQuery::Root,
    };
    let path = resolve_path(ctx, placement, query).map_err(map_sdk_error)?;
    Ok(PathReport {
        path: path.display().to_string(),
    })
}

fn run_list(ctx: &ProjectContext) -> Result<ListReport> {
    let outcome = list_packages(ctx).map_err(map_sdk_error)?;
    Ok(ListReport {
        locked: outcome.locked,
        packages: outcome
            .packages
            .into_iter()
            .map(|row| ListRow {
                package: row.package,
                projection: row.projection,
                mount: row.mount,
                version: row.version,
                store: row.store.as_str().to_owned(),
                tree_blake3: row.tree_blake3,
            })
            .collect(),
    })
}

fn run_verify(ctx: &ProjectContext) -> Result<VerifyReport> {
    let outcome = verify_workspace(ctx).map_err(map_sdk_error)?;
    Ok(VerifyReport {
        verified_count: outcome.verified_count,
        failed_count: outcome.failed_count,
        packages: outcome
            .packages
            .into_iter()
            .map(|row| VerifyRow {
                package: row.package,
                tree_blake3: row.tree_blake3,
                ok: row.ok,
                detail: row.detail,
            })
            .collect(),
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

fn sync_report(outcome: &SyncOutcome) -> SyncReport {
    SyncReport {
        root_dir: outcome.root.root_dir.display().to_string(),
        package_count: outcome.lockfile.packages.len(),
        link_count: outcome.root.links.len(),
        fetched_count: outcome.fetched_count,
        env_vars: stringify_path_map(&outcome.root.env_vars),
    }
}

fn stringify_path_map(vars: &BTreeMap<String, PathBuf>) -> BTreeMap<String, String> {
    vars.iter()
        .map(|(key, path)| (key.clone(), path.display().to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use pm_core::CoreError;
    use pm_sdk::fetch::FetchError;
    use pm_store::StoreError;
    use rstest::rstest;

    use super::{SdkError, map_sdk_error};

    #[rstest]
    #[case::usage(SdkError::usage("bad arg"), "bad arg")]
    #[case::runtime(SdkError::runtime("net down"), "net down")]
    #[case::core(
        SdkError::Core(CoreError::InvalidPin {
            package: "demo".to_owned(),
            reason: "missing version".to_owned(),
        }),
        "package 'demo' has invalid pin: missing version"
    )]
    #[case::store(
        SdkError::Store(StoreError::MissingHome),
        "cannot locate store directories: HOME is not set"
    )]
    #[case::fetch(
        SdkError::Fetch(FetchError::BackendDisabled { scheme: "git" }),
        "source backend 'git' is not enabled in this build of pm-fetch"
    )]
    fn maps_every_sdk_error_variant(#[case] err: SdkError, #[case] expected: &str) {
        assert_eq!(map_sdk_error(err).to_string(), expected);
    }
}
