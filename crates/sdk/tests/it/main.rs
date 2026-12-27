//! End-to-end integration tests for `pm-sdk` without invoking `pm-cli`.

use std::path::PathBuf;

use ctl_fixture::suite;
#[cfg(all(feature = "yaml", feature = "json"))]
use indoc::indoc;
use pm_sdk::core::{LockedPackage, ResolvedPackage};
use pm_sdk::fetch::{
    FetchContext, FetchError, FetchedPackage, HttpResponse, HttpTransport, LatestVersion,
    SourceFetcher,
};
use pm_sdk::store::{FsStore, StorePaths, TreeStore};
use pm_sdk::{
    AddPackageSpec, EnvShell, GlobalProfileMode, LockMode, OfflineMode, PackageStatus, PathQuery,
    PlacementChoice, ProfileTarget, ProjectContext, SdkError, StorePresence, UpdateStatus,
    WorkspaceBackend, add_package, check_workspace, list_packages, load_manifest, remove_package,
    resolve_env, resolve_path, sync_workspace, verify_workspace,
};

struct StubHttp;

impl HttpTransport for StubHttp {
    fn get(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        _max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        Err(FetchError::HttpStatus {
            url: url.to_owned(),
            status: 404,
        })
    }
}

struct StubBackend {
    store: FsStore,
    http: StubHttp,
    source_dir: PathBuf,
}

impl SourceFetcher for StubBackend {
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        _prev: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        let stored = ctx.store.ingest_directory(&self.source_dir)?;
        let locked = LockedPackage {
            source: pkg.raw_source.clone(),
            version: pkg.rev.clone().unwrap_or_else(|| "a".repeat(40)),
            projection: pkg.projection.name.clone(),
            mount: pkg.mount.clone(),
            resource: pkg.resource.clone(),
            subpath: pkg.subpath.clone(),
            resource_subpath: None,
            strip_prefix: pkg.strip_prefix,
            signer: None,
            archive_sha256: None,
            source_commit: None,
            manifest_digest: None,
            tree_blake3: stored.tree_blake3.clone(),
            dependencies: Vec::new(),
        };
        Ok(FetchedPackage { stored, locked })
    }

    fn latest(
        &self,
        _pkg: &ResolvedPackage,
        _prev: Option<&LockedPackage>,
        _ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError> {
        Ok(LatestVersion::Pinned)
    }
}

impl WorkspaceBackend for StubBackend {
    fn store(&self) -> &dyn TreeStore {
        &self.store
    }

    fn fetcher(&self) -> &dyn SourceFetcher {
        self
    }

    fn transport(&self) -> Result<&dyn HttpTransport, SdkError> {
        Ok(&self.http)
    }
}

#[test]
fn embeds_add_sync_check_verify_list_path_env_and_remove_through_pm_sdk() {
    let suite = suite!();
    let root = suite.scenario("sdk-embed");
    let proj = root.dir("proj");
    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );
    let ctx = ProjectContext::builder()
        .manifest_path(proj.join("pm.toml"))
        .lock_path(proj.join("pm.lock"))
        .project_root(proj)
        .paths(paths.clone())
        .build();
    let source_dir = root.dir("fixture-nu-mod");
    root.file("fixture-nu-mod/mod.nu", "export def greet [] { 'hi' }\n");
    let backend = StubBackend {
        store: FsStore::new(paths),
        http: StubHttp,
        source_dir,
    };

    let sha = "a".repeat(40);
    let spec = AddPackageSpec::builder()
        .source("git:https://github.com/example/demo.git")
        .projection("nu")
        .name("demo")
        .rev(sha)
        .build();

    let added = add_package(
        &ctx,
        &spec,
        PlacementChoice::ForceLocal,
        OfflineMode::Online,
        &backend,
    )
    .expect("add_package succeeds");
    assert_eq!(added.fetched_count, 1);
    assert!(ctx.manifest_path.is_file(), "pm.toml written");
    assert!(ctx.lock_path.is_file(), "pm.lock written");

    let manifest = load_manifest(&ctx.manifest_path).expect("load_manifest ok");
    let offline_sync = sync_workspace(
        &ctx,
        &manifest,
        LockMode::Locked,
        OfflineMode::Offline,
        PlacementChoice::ForceLocal,
        &backend,
    )
    .expect("locked offline sync succeeds");
    assert_eq!(offline_sync.fetched_count, 0);

    let check = check_workspace(&ctx, PlacementChoice::ForceLocal).expect("check_workspace ok");
    assert!(check.is_ok(), "unexpected check issues: {:?}", check.issues);

    let verified = verify_workspace(&ctx).expect("verify_workspace ok");
    assert_eq!(verified.verified_count, 1);
    assert_eq!(verified.failed_count, 0);

    let listed = list_packages(&ctx).expect("list_packages ok");
    assert!(listed.locked);
    assert_eq!(listed.packages.len(), 1);
    assert_eq!(listed.packages[0].store, StorePresence::Present);

    let pkg_path = resolve_path(
        &ctx,
        PlacementChoice::ForceLocal,
        PathQuery::Package("demo"),
    )
    .expect("resolve_path ok");
    assert!(pkg_path.ends_with("nu/demo"));

    let env_out = resolve_env(
        &ctx,
        &ProfileTarget::Project(Some(ctx.manifest_path.clone())),
        PlacementChoice::ForceLocal,
        GlobalProfileMode::SkipGlobal,
        EnvShell::Nu,
    )
    .expect("resolve_env ok");
    assert!(env_out.vars.contains_key("NU_LIB_DIRS"));
    assert!(env_out.text.contains("$env.NU_LIB_DIRS"));

    let removed = remove_package(
        &ctx,
        "demo",
        PlacementChoice::ForceLocal,
        OfflineMode::Online,
        &backend,
    )
    .expect("remove_package ok");
    assert!(removed.lockfile.packages.is_empty());

    assert_eq!(PackageStatus::UpToDate.as_str(), "up-to-date");
    assert_eq!(UpdateStatus::WouldUpdate.as_str(), "would-update");
    assert_eq!(UpdateStatus::UpToDate.as_str(), "up-to-date");
}

#[cfg(all(feature = "yaml", feature = "json"))]
#[test]
fn loads_yaml_and_json_manifests_via_pm_sdk() {
    let suite = suite!();
    let root = suite.scenario("sdk-multi-format");
    let yaml_path = root.file(
        "pm.yaml",
        indoc! {r#"
            packages:
              demo:
                source: packslip:github.com/example/demo
                version: 1.0.0
                projection: nu
        "#},
    );
    let yaml_manifest = load_manifest(&yaml_path).expect("yaml manifest loads");
    assert_eq!(yaml_manifest.packages["demo"].projection, "nu");

    let json_path = root.file(
        "pm.json",
        r#"{"packages":{"demo":{"source":"packslip:github.com/example/demo","version":"1.0.0","projection":"assets"}}}"#,
    );
    let json_manifest = load_manifest(&json_path).expect("json manifest loads");
    assert_eq!(json_manifest.packages["demo"].projection, "assets");
}
