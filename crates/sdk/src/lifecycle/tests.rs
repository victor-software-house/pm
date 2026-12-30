//! Tests for selective update pinning and upstream checks.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

use ctl_fixture::suite;
use indoc::indoc;
use pm_core::{
    LockedPackage, LockedSigner, Lockfile, Manifest, PackageSource, PackageSpec,
    ProjectionRegistry, ResolvedPackage, Settings,
};
use pm_fetch::{
    FetchContext, FetchError, FetchedPackage, HttpResponse, HttpTransport, LatestVersion,
    SourceFetcher,
};
use pm_store::{FsStore, StorePaths, TreeStore};

use super::{
    DryRunMode, UpdateStatus, preserved_keys, update_packages,
    upstream::{UpstreamCheck, check_upstream_versions, select_packages},
};
use crate::{
    context::{OfflineMode, PlacementChoice, ProjectContext},
    error::SdkError,
    workspace::{WorkspaceBackend, apply_locked_pin},
};

fn pkg_spec(
    source: &str,
    version: Option<&str>,
    rev: Option<&str>,
    projection: &str,
) -> PackageSpec {
    PackageSpec {
        source: source.to_owned(),
        version: version.map(str::to_owned),
        rev: rev.map(str::to_owned),
        projection: projection.to_owned(),
        mount: None,
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
    }
}

fn locked_entry(source: String, version: String, tree: &str) -> LockedPackage {
    LockedPackage {
        source,
        version,
        projection: "nu".to_owned(),
        mount: "m".to_owned(),
        resource: None,
        subpath: None,
        resource_subpath: None,
        strip_prefix: None,
        signer: None,
        archive_sha256: None,
        source_commit: None,
        manifest_digest: None,
        tree_blake3: tree.to_owned(),
        dependencies: Vec::new(),
    }
}

fn resolved_pkg(
    key: &str,
    raw_source: &str,
    version: Option<&str>,
    rev: Option<&str>,
) -> ResolvedPackage {
    let source = PackageSource::parse(key, raw_source).expect("parse source");
    let projection = ProjectionRegistry::with_builtins()
        .get("nu")
        .expect("builtin nu projection")
        .clone();
    ResolvedPackage::builder()
        .key(key.to_owned())
        .raw_source(source.as_canonical_string())
        .source(source)
        .maybe_version(version.map(str::to_owned))
        .maybe_rev(rev.map(str::to_owned))
        .projection(projection)
        .mount(key.to_owned())
        .build()
}

#[test]
fn apply_locked_pin_preserves_git_oci_and_floating_packslip_only() {
    let sha = "a".repeat(40);
    let digest = format!("sha256:{}", "b".repeat(64));
    let tree = "c".repeat(64);

    let git_pkg = resolved_pkg(
        "gitpkg",
        "git:https://github.com/org/gitpkg.git",
        None,
        Some("main"),
    );
    let git_locked = locked_entry(git_pkg.raw_source.clone(), sha.clone(), &tree);
    assert_eq!(
        apply_locked_pin(&git_pkg, &git_locked).rev.as_deref(),
        Some(sha.as_str())
    );

    let oci_pkg = resolved_pkg("ocipkg", "oci:ghcr.io/org/ocipkg:latest", None, None);
    let oci_locked = locked_entry(
        format!("oci:ghcr.io/org/ocipkg:latest@{digest}"),
        digest.clone(),
        &tree,
    );
    assert_eq!(
        apply_locked_pin(&oci_pkg, &oci_locked).raw_source,
        format!("oci:ghcr.io/org/ocipkg:latest@{digest}")
    );

    let oci_new_tag = resolved_pkg("ocipkg", "oci:ghcr.io/org/ocipkg:v2", None, None);
    assert_eq!(
        apply_locked_pin(&oci_new_tag, &oci_locked).raw_source,
        "oci:ghcr.io/org/ocipkg:v2"
    );

    let git_moved_url = resolved_pkg(
        "gitpkg",
        "git:https://github.com/org/other.git",
        None,
        Some("main"),
    );
    assert_eq!(
        apply_locked_pin(&git_moved_url, &git_locked).rev.as_deref(),
        Some("main")
    );
    let other_sha = "d".repeat(40);
    let git_new_sha = resolved_pkg(
        "gitpkg",
        "git:https://github.com/org/gitpkg.git",
        None,
        Some(other_sha.as_str()),
    );
    assert_eq!(
        apply_locked_pin(&git_new_sha, &git_locked).rev.as_deref(),
        Some(other_sha.as_str())
    );

    let ps_omitted = resolved_pkg("pspkg", "packslip:github.com/org/pspkg", None, None);
    let ps_locked = locked_entry(ps_omitted.raw_source.clone(), "1.2.3".to_owned(), &tree);
    assert_eq!(
        apply_locked_pin(&ps_omitted, &ps_locked).version.as_deref(),
        Some("1.2.3")
    );

    let ps_latest = resolved_pkg(
        "pslatest",
        "packslip:github.com/org/pslatest",
        Some("latest"),
        None,
    );
    let ps_latest_locked = locked_entry(ps_latest.raw_source.clone(), "2.3.4".to_owned(), &tree);
    assert_eq!(
        apply_locked_pin(&ps_latest, &ps_latest_locked)
            .version
            .as_deref(),
        Some("2.3.4")
    );

    let ps_concrete = resolved_pkg(
        "pspin",
        "packslip:github.com/org/pspin",
        Some("3.0.0"),
        None,
    );
    let ps_concrete_locked =
        locked_entry(ps_concrete.raw_source.clone(), "1.0.0".to_owned(), &tree);
    assert_eq!(
        apply_locked_pin(&ps_concrete, &ps_concrete_locked)
            .version
            .as_deref(),
        Some("3.0.0")
    );
}

struct MockHttp;

impl HttpTransport for MockHttp {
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

struct MockBackend {
    store: FsStore,
    http: MockHttp,
}

impl SourceFetcher for MockBackend {
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        _prev: Option<&LockedPackage>,
        _ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        Err(FetchError::HttpStatus {
            url: pkg.raw_source.clone(),
            status: 500,
        })
    }

    fn latest(
        &self,
        pkg: &ResolvedPackage,
        _prev: Option<&LockedPackage>,
        _ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError> {
        match pkg.key.as_str() {
            "ps_up" => Ok(LatestVersion::Resolved("2.0.0".to_owned())),
            "ps_old" => Ok(LatestVersion::Resolved("0.5.0".to_owned())),
            "git_mov" => Ok(LatestVersion::Resolved("b".repeat(40))),
            _ => Ok(LatestVersion::Pinned),
        }
    }
}

impl WorkspaceBackend for MockBackend {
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
fn checks_upstream_semver_upgrades_no_downgrades_and_select_packages() {
    let suite = suite!();
    let root = suite.scenario("upstream-check");
    let proj = root.dir("proj");
    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );
    let ctx = ProjectContext {
        manifest_path: proj.join("pm.toml"),
        lock_path: proj.join("pm.lock"),
        project_root: proj,
        paths: paths.clone(),
    };
    let mut packages = BTreeMap::new();
    packages.insert(
        "ps_up".to_owned(),
        pkg_spec("packslip:github.com/org/up", Some("1.0.0"), None, "nu"),
    );
    packages.insert(
        "ps_old".to_owned(),
        pkg_spec("packslip:github.com/org/old", Some("1.0.0"), None, "nu"),
    );
    packages.insert(
        "git_mov".to_owned(),
        pkg_spec(
            "git:https://github.com/org/mov.git",
            None,
            Some("main"),
            "nu",
        ),
    );
    packages.insert(
        "oci_pin".to_owned(),
        pkg_spec(
            &format!("oci:ghcr.io/org/pin@sha256:{}", "d".repeat(64)),
            None,
            None,
            "assets",
        ),
    );
    let manifest = Manifest {
        settings: Settings::default(),
        projections: BTreeMap::new(),
        packages,
    };
    let all = select_packages(&manifest, &[]).expect("select all");
    assert_eq!(all.len(), 4);
    let err = select_packages(&manifest, &["missing".to_owned()]).expect_err("unknown fails");
    assert!(err.to_string().contains("missing"), "{err}");

    let backend = MockBackend {
        store: FsStore::new(paths),
        http: MockHttp,
    };
    let checks = check_upstream_versions(&ctx, &manifest, None, &all, &backend).expect("checks ok");
    let by_key: BTreeMap<&str, &UpstreamCheck> =
        checks.iter().map(|c| (c.key.as_str(), c)).collect();
    assert!(by_key["ps_up"].is_outdated);
    assert!(!by_key["ps_up"].is_floating);
    assert!(!by_key["ps_old"].is_outdated);
    assert!(by_key["git_mov"].is_outdated);
    assert!(by_key["git_mov"].is_floating);
    assert!(by_key["oci_pin"].is_pinned);
    assert!(!by_key["oci_pin"].is_outdated);
}

struct FloatingBackend {
    store: FsStore,
    http: MockHttp,
    source_dir: PathBuf,
    per_package_dirs: BTreeMap<String, PathBuf>,
}

impl FloatingBackend {
    fn new(store: FsStore, source_dir: PathBuf) -> Self {
        Self {
            store,
            http: MockHttp,
            source_dir,
            per_package_dirs: BTreeMap::new(),
        }
    }
}

impl SourceFetcher for FloatingBackend {
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        _prev: Option<&LockedPackage>,
        _ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        let dir = self
            .per_package_dirs
            .get(&pkg.key)
            .unwrap_or(&self.source_dir);
        let stored = self.store.ingest_directory(dir)?;
        let version = match (pkg.key.as_str(), pkg.version.as_deref()) {
            (_, Some(ver)) if ver != "latest" => ver.to_owned(),
            ("ps_held", _) => "1.9.5".to_owned(),
            _ => "2.0.0".to_owned(),
        };
        let locked = LockedPackage::builder()
            .source(pkg.raw_source.clone())
            .version(version)
            .projection(pkg.projection.name.clone())
            .mount(pkg.mount.clone())
            .signer(LockedSigner {
                scheme: "sigstore-key".to_owned(),
                issuer: None,
                key_id: "0000".to_owned(),
                pin_workflow: false,
                repository_id: None,
                signed_project: Some(format!("github.com/org/{}", pkg.key)),
                fingerprint: None,
                attested_by: Some("test".to_owned()),
                list_sequence: None,
            })
            .archive_sha256("a".repeat(64))
            .tree_blake3(stored.tree_blake3.clone())
            .build();
        Ok(FetchedPackage { stored, locked })
    }

    fn latest(
        &self,
        pkg: &ResolvedPackage,
        _prev: Option<&LockedPackage>,
        _ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError> {
        let ver = if pkg.key == "ps_held" { "1.9.5" } else { "2.0.0" };
        Ok(LatestVersion::Resolved(ver.to_owned()))
    }
}

impl WorkspaceBackend for FloatingBackend {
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
fn update_packages_keeps_floating_packslip_in_manifest_and_updates_lock() {
    let suite = suite!();
    let root = suite.scenario("floating-update");
    let proj = root.dir("proj");
    let source_dir = root.dir("pkg-src");
    root.file("pkg-src/mod.nu", "export def v [] { 2 }\n");
    root.file(
        "proj/pm.toml",
        indoc! {r#"
            [packages.ps_float]
            source = "packslip:github.com/org/float"
            version = "latest"
            projection = "nu"
        "#},
    );
    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );
    let ctx = ProjectContext {
        manifest_path: proj.join("pm.toml"),
        lock_path: proj.join("pm.lock"),
        project_root: proj,
        paths: paths.clone(),
    };
    let backend = FloatingBackend::new(FsStore::new(paths), source_dir);

    let outcome = update_packages(
        &ctx,
        &[],
        DryRunMode::Apply,
        PlacementChoice::ForceLocal,
        OfflineMode::Online,
        &backend,
    )
    .expect("floating update succeeds");
    assert_eq!(outcome.updated_count, 1);
    assert_eq!(outcome.packages[0].status, UpdateStatus::Updated);

    let manifest_after =
        Manifest::parse(&fs::read_to_string(&ctx.manifest_path).expect("read pm.toml"))
            .expect("parse pm.toml");
    assert_eq!(
        manifest_after.packages["ps_float"].version.as_deref(),
        Some("latest")
    );
    let lock_after = Lockfile::parse(&fs::read_to_string(&ctx.lock_path).expect("read pm.lock"))
        .expect("parse pm.lock");
    assert_eq!(lock_after.packages["ps_float"].version, "2.0.0");
}

fn locked_packslip(name: &str, version: &str) -> LockedPackage {
    LockedPackage {
        signer: Some(LockedSigner {
            scheme: "sigstore-key".to_owned(),
            issuer: None,
            key_id: "0000".to_owned(),
            pin_workflow: false,
            repository_id: None,
            signed_project: Some(format!("github.com/org/{name}")),
            fingerprint: None,
            attested_by: Some("test".to_owned()),
            list_sequence: None,
        }),
        archive_sha256: Some("a".repeat(64)),
        mount: name.to_owned(),
        ..locked_entry(
            format!("packslip:github.com/org/{name}"),
            version.to_owned(),
            &"c".repeat(64),
        )
    }
}

#[test]
fn update_packages_never_downgrades_non_outdated_floating_packslip() {
    let suite = suite!();
    let root = suite.scenario("floating-no-downgrade");
    let proj = root.dir("proj");
    let source_dir = root.dir("pkg-src");
    root.file("pkg-src/mod.nu", "export def v [] { 2 }\n");
    root.file(
        "proj/pm.toml",
        indoc! {r#"
            [packages.ps_float]
            source = "packslip:github.com/org/ps_float"
            version = "latest"
            projection = "nu"

            [packages.ps_held]
            source = "packslip:github.com/org/ps_held"
            version = "latest"
            projection = "nu"
        "#},
    );
    let mut initial_lock = Lockfile::new();
    initial_lock.packages = BTreeMap::from([
        ("ps_float".to_owned(), locked_packslip("ps_float", "1.0.0")),
        ("ps_held".to_owned(), locked_packslip("ps_held", "2.0.0")),
    ]);
    root.file(
        "proj/pm.lock",
        initial_lock.to_toml_string().expect("serialize lock"),
    );

    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );
    let ctx = ProjectContext {
        manifest_path: proj.join("pm.toml"),
        lock_path: proj.join("pm.lock"),
        project_root: proj,
        paths: paths.clone(),
    };
    let backend = FloatingBackend::new(FsStore::new(paths), source_dir);

    let outcome = update_packages(
        &ctx,
        &[],
        DryRunMode::Apply,
        PlacementChoice::ForceLocal,
        OfflineMode::Online,
        &backend,
    )
    .expect("update succeeds without downgrading ps_held");
    assert_eq!(outcome.updated_count, 1);

    let lock_after = Lockfile::parse(&fs::read_to_string(&ctx.lock_path).expect("read pm.lock"))
        .expect("parse pm.lock");
    assert_eq!(lock_after.packages["ps_float"].version, "2.0.0");
    assert_eq!(lock_after.packages["ps_held"].version, "2.0.0");
}

#[test]
fn update_packages_deduplicates_nested_floating_dep_when_preserving_locked_pin() {
    let suite = suite!();
    let root = suite.scenario("nested-floating-pin");
    let proj = root.dir("proj");
    let held_dir = root.dir("held-src");
    let parent_dir = root.dir("parent-src");
    root.file("held-src/mod.nu", "export def held [] { 2 }\n");
    root.file("parent-src/mod.nu", "export def parent [] { 2 }\n");
    root.file(
        "parent-src/pm.toml",
        indoc! {r#"
            [packages.ps_held]
            source = "packslip:github.com/org/ps_held"
            projection = "nu"
        "#},
    );
    root.file(
        "proj/pm.toml",
        indoc! {r#"
            [packages.ps_concrete]
            source = "packslip:github.com/org/ps_concrete"
            version = "1.0.0"
            projection = "nu"

            [packages.ps_held]
            source = "packslip:github.com/org/ps_held"
            version = "latest"
            projection = "nu"
        "#},
    );
    let mut initial_lock = Lockfile::new();
    initial_lock.packages = BTreeMap::from([
        (
            "ps_concrete".to_owned(),
            locked_packslip("ps_concrete", "1.0.0"),
        ),
        ("ps_held".to_owned(), locked_packslip("ps_held", "2.0.0")),
    ]);
    root.file(
        "proj/pm.lock",
        initial_lock.to_toml_string().expect("serialize lock"),
    );

    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );
    let ctx = ProjectContext {
        manifest_path: proj.join("pm.toml"),
        lock_path: proj.join("pm.lock"),
        project_root: proj,
        paths: paths.clone(),
    };
    let mut backend = FloatingBackend::new(FsStore::new(paths), held_dir);
    backend
        .per_package_dirs
        .insert("ps_concrete".to_owned(), parent_dir);

    let outcome = update_packages(
        &ctx,
        &[],
        DryRunMode::Apply,
        PlacementChoice::ForceLocal,
        OfflineMode::Online,
        &backend,
    )
    .expect("update deduplicates nested floating dep without conflict");
    assert_eq!(outcome.updated_count, 1);

    let lock_after = Lockfile::parse(&fs::read_to_string(&ctx.lock_path).expect("read pm.lock"))
        .expect("parse pm.lock");
    assert_eq!(lock_after.packages["ps_concrete"].version, "2.0.0");
    assert_eq!(lock_after.packages["ps_held"].version, "2.0.0");
    assert_eq!(
        lock_after.packages["ps_concrete"].dependencies,
        vec!["ps_held".to_owned()]
    );
}

#[test]
fn preserved_keys_exempts_transitive_deps_on_full_and_targeted_updates() {
    let manifest = Manifest {
        settings: Settings::default(),
        projections: BTreeMap::new(),
        packages: BTreeMap::from([
            (
                "app_a".to_owned(),
                pkg_spec("packslip:github.com/org/app_a", Some("latest"), None, "nu"),
            ),
            (
                "app_b".to_owned(),
                pkg_spec("packslip:github.com/org/app_b", Some("latest"), None, "nu"),
            ),
        ]),
    };
    let mut lock = Lockfile::new();
    let mut a_lock = locked_packslip("app_a", "1.0.0");
    a_lock.dependencies = vec!["dep_a".to_owned()];
    let mut b_lock = locked_packslip("app_b", "1.0.0");
    b_lock.dependencies = vec!["dep_b".to_owned()];
    lock.packages = BTreeMap::from([
        ("app_a".to_owned(), a_lock),
        ("app_b".to_owned(), b_lock),
        ("dep_a".to_owned(), locked_packslip("dep_a", "1.0.0")),
        ("dep_b".to_owned(), locked_packslip("dep_b", "1.0.0")),
    ]);
    let refresh = BTreeSet::from(["app_a".to_owned()]);

    let full = preserved_keys(&manifest, Some(&lock), &[], &refresh);
    assert_eq!(full, BTreeSet::from(["app_b".to_owned()]));

    let targeted = preserved_keys(&manifest, Some(&lock), &["app_a".to_owned()], &refresh);
    assert_eq!(
        targeted,
        BTreeSet::from(["app_b".to_owned(), "dep_b".to_owned()])
    );
}
