//! Tests for lock, sync, and mount checks.

use std::cell::Cell;

use ctl_fixture::{Root, suite};
use indoc::formatdoc;
use pm_core::{LockedPackage, Lockfile, Manifest, presets};
use pm_fetch::{
    FetchContext, FetchError, FetchedPackage, HttpResponse, HttpTransport, LatestVersion,
    SourceFetcher,
};
use pm_store::{ArchiveFormat, FsStore, StorePaths, StripPrefix};

use super::{
    WorkspaceBackend, build_projection_mounts, inspect_active_mounts, lock_workspace,
    resolved_package_from_lock, sync_workspace,
};
use crate::context::{LockMode, OfflineMode, PlacementChoice, ProjectContext};

struct StubTransport;

impl HttpTransport for StubTransport {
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

enum StubMode {
    OkCreated,
    Fail,
    WrongHash,
}

struct StubBackend {
    store: FsStore,
    transport: StubTransport,
    mode: StubMode,
    calls: Cell<usize>,
}

impl StubBackend {
    fn new(paths: StorePaths, mode: StubMode) -> Self {
        Self {
            store: FsStore::new(paths),
            transport: StubTransport,
            mode,
            calls: Cell::new(0),
        }
    }
}

impl SourceFetcher for StubBackend {
    fn fetch(
        &self,
        pkg: &pm_core::ResolvedPackage,
        _previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        self.calls.set(self.calls.get().saturating_add(1));
        match self.mode {
            StubMode::Fail => Err(FetchError::HttpStatus {
                url: pkg.raw_source.clone(),
                status: 500,
            }),
            StubMode::OkCreated | StubMode::WrongHash => {
                let stored = ctx.store.ingest_archive_bytes(
                    b"export def x [] { 1 }\n",
                    ArchiveFormat::RawFile,
                    StripPrefix::Keep,
                )?;
                let hash = if matches!(self.mode, StubMode::WrongHash) {
                    "f".repeat(64)
                } else {
                    stored.tree_blake3.clone()
                };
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
                    tree_blake3: hash,
                    dependencies: Vec::new(),
                };
                Ok(FetchedPackage { stored, locked })
            }
        }
    }

    fn latest(
        &self,
        _pkg: &pm_core::ResolvedPackage,
        _previous_lock: Option<&LockedPackage>,
        _ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError> {
        Ok(LatestVersion::Pinned)
    }
}

impl WorkspaceBackend for StubBackend {
    fn store(&self) -> &dyn pm_store::TreeStore {
        &self.store
    }

    fn fetcher(&self) -> &dyn SourceFetcher {
        self
    }

    fn transport(&self) -> anyhow::Result<&dyn HttpTransport> {
        Ok(&self.transport)
    }
}

fn make_ctx(root: &Root<'_>, manifest_body: &str) -> (ProjectContext, Manifest) {
    let proj = root.dir("proj");
    let manifest_path = root.file("proj/pm.toml", manifest_body);
    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );
    let manifest = Manifest::parse(manifest_body).expect("manifest parses");
    let ctx = ProjectContext {
        project_root: proj.clone(),
        manifest_path,
        lock_path: proj.join("pm.lock"),
        paths,
    };
    (ctx, manifest)
}

#[test]
fn locks_hydrates_and_rejects_offline_drift_and_hash_mismatch() {
    let suite = suite!();
    let root = suite.scenario("ws-happy");
    let sha = "a".repeat(40);
    let body = formatdoc! {r#"
        [packages.alpha]
        source = "git:https://github.com/org/alpha.git"
        rev = "{sha}"
        projection = "assets"
    "#};
    let (ctx, manifest) = make_ctx(&root, &body);

    // Offline lock fails.
    let fail_backend = StubBackend::new(ctx.paths.clone(), StubMode::Fail);
    let err = lock_workspace(&ctx, &manifest, OfflineMode::Offline, &fail_backend)
        .expect_err("offline lock refused");
    assert_eq!(
        err.to_string(),
        "pm lock requires network access unless using pm sync --locked --offline"
    );

    // Fetch error surfaces cleanly.
    let err = lock_workspace(&ctx, &manifest, OfflineMode::Online, &fail_backend)
        .expect_err("fetch failure propagated");
    assert_eq!(
        err.to_string(),
        "HTTP 500 for 'git:https://github.com/org/alpha.git'"
    );

    // Online sync locks, writes pm.lock, and creates symlink root.
    let ok_backend = StubBackend::new(ctx.paths.clone(), StubMode::OkCreated);
    let outcome = sync_workspace(
        &ctx,
        &manifest,
        LockMode::Unlocked,
        OfflineMode::Online,
        PlacementChoice::ForceLocal,
        &ok_backend,
    )
    .expect("sync ok");
    assert_eq!(outcome.fetched_count, 1);

    // inspect_active_mounts reads existing lockfile.
    let (_root_dir, mounts, _reg) =
        inspect_active_mounts(&ctx, &manifest, PlacementChoice::ForceLocal)
            .expect("inspect with lock");
    assert_eq!(mounts.len(), 1);

    // Drift detection fails locked sync.
    let drifted_body = formatdoc! {r#"
        [packages.alpha]
        source = "git:https://github.com/org/alpha.git"
        rev = "{}"
        projection = "assets"
    "#, "b".repeat(40)};
    let drifted = Manifest::parse(&drifted_body).expect("drifted parses");
    let err = sync_workspace(
        &ctx,
        &drifted,
        LockMode::Locked,
        OfflineMode::Online,
        PlacementChoice::ForceLocal,
        &ok_backend,
    )
    .expect_err("drift rejected");
    assert!(err.to_string().contains("alpha"), "{err}");
}

#[test]
fn handles_missing_store_tree_offline_and_mismatch_on_hydrate() {
    let suite = suite!();
    let root = suite.scenario("ws-hydrate");
    let sha = "c".repeat(40);
    let body = formatdoc! {r#"
        [packages.alpha]
        source = "git:https://github.com/org/alpha.git"
        rev = "{sha}"
        projection = "nu"
    "#};
    let (ctx, manifest) = make_ctx(&root, &body);

    // Inspect without lockfile falls back to manifest specs.
    let (_dir, mounts, reg) = inspect_active_mounts(&ctx, &manifest, PlacementChoice::ForceLocal)
        .expect("inspect without lock");
    assert_eq!(mounts.len(), 1);

    let mut lock = Lockfile::new();
    let entry = LockedPackage {
        source: "git:https://github.com/org/alpha.git".to_owned(),
        version: sha,
        projection: "nu".to_owned(),
        mount: "alpha".to_owned(),
        resource: None,
        subpath: None,
        resource_subpath: None,
        strip_prefix: None,
        signer: None,
        archive_sha256: None,
        source_commit: None,
        manifest_digest: None,
        tree_blake3: "d".repeat(64),
        dependencies: Vec::new(),
    };
    lock.packages.insert("alpha".to_owned(), entry.clone());
    root.file(
        "proj/pm.lock",
        lock.to_toml_string().expect("serialize lock"),
    );

    let backend_wrong = StubBackend::new(ctx.paths.clone(), StubMode::WrongHash);
    let err = sync_workspace(
        &ctx,
        &manifest,
        LockMode::Locked,
        OfflineMode::Offline,
        PlacementChoice::ForceLocal,
        &backend_wrong,
    )
    .expect_err("offline missing tree fails");
    assert_eq!(
        err.to_string(),
        "offline sync cannot fetch missing store trees for packages: alpha"
    );

    let err = sync_workspace(
        &ctx,
        &manifest,
        LockMode::Locked,
        OfflineMode::Online,
        PlacementChoice::ForceLocal,
        &backend_wrong,
    )
    .expect_err("hydrated tree hash mismatch fails");
    assert!(
        err.to_string()
            .starts_with("package 'alpha' hash mismatch: pm.lock expects "),
        "{err}"
    );

    // Unknown projection fails mount build and resolved_package_from_lock.
    let mut bad_entry = entry.clone();
    bad_entry.projection = "unknown".to_owned();
    let mut bad_lock = Lockfile::new();
    bad_lock
        .packages
        .insert("alpha".to_owned(), bad_entry.clone());
    let err = build_projection_mounts(&bad_lock, &reg).expect_err("unknown projection rejected");
    assert_eq!(
        err.to_string(),
        "locked package 'alpha' references unknown projection 'unknown'"
    );
    let err = resolved_package_from_lock("alpha", &bad_entry, &manifest, &reg)
        .expect_err("unknown projection rejected");
    assert_eq!(
        err.to_string(),
        "package 'alpha' references unknown projection 'unknown'"
    );

    // Packslip and OCI lock entries map version/rev correctly.
    let mut ps_entry = entry.clone();
    ps_entry.source = "packslip:github.com/org/alpha".to_owned();
    ps_entry.version = "1.2.3".to_owned();
    let ps = resolved_package_from_lock("alpha", &ps_entry, &manifest, &reg).expect("packslip ok");
    assert_eq!(ps.version.as_deref(), Some("1.2.3"));
    assert_eq!(ps.rev, None);

    let mut oci_entry = entry;
    oci_entry.source = format!("oci:ghcr.io/org/alpha@sha256:{}", "e".repeat(64));
    oci_entry.version = format!("sha256:{}", "e".repeat(64));
    let oci = resolved_package_from_lock("alpha", &oci_entry, &manifest, &reg).expect("oci ok");
    assert_eq!(oci.version, None);
    assert_eq!(oci.rev, None);
    assert_eq!(presets::nu().name, oci.projection.name);
}
