//! Tests for selective update pinning and upstream checks.

use std::collections::BTreeMap;

use ctl_fixture::suite;
use pm_core::{LockedPackage, Lockfile, Manifest, PackageSpec, ResolvedPackage, Settings};
use pm_fetch::{
    FetchContext, FetchError, FetchedPackage, HttpResponse, HttpTransport, LatestVersion,
    SourceFetcher,
};
use pm_store::{FsStore, StorePaths, TreeStore};

use super::upstream::{
    UpstreamCheck, check_upstream_versions, pin_unselected_packages, select_packages,
};
use crate::context::ProjectContext;
use crate::error::SdkError;
use crate::workspace::WorkspaceBackend;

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

#[test]
fn pins_unselected_git_oci_and_unversioned_packslip_packages() {
    let sha = "a".repeat(40);
    let digest = format!("sha256:{}", "b".repeat(64));
    let tree = "c".repeat(64);
    let mut packages = BTreeMap::new();
    packages.insert(
        "sel".to_owned(),
        pkg_spec(
            "git:https://github.com/org/sel.git",
            None,
            Some("main"),
            "nu",
        ),
    );
    packages.insert(
        "gitpkg".to_owned(),
        pkg_spec(
            "git:https://github.com/org/gitpkg.git",
            None,
            Some("main"),
            "nu",
        ),
    );
    packages.insert(
        "ocipkg".to_owned(),
        pkg_spec("oci:ghcr.io/org/ocipkg:latest", None, None, "assets"),
    );
    packages.insert(
        "pspkg".to_owned(),
        pkg_spec("packslip:github.com/org/pspkg", None, None, "nu"),
    );
    let manifest = Manifest {
        settings: Settings::default(),
        projections: BTreeMap::new(),
        packages,
    };

    let mut lock = Lockfile::new();
    let base = |source: String, version: String| LockedPackage {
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
        tree_blake3: tree.clone(),
        dependencies: Vec::new(),
    };
    lock.packages.insert(
        "sel".to_owned(),
        base("git:https://github.com/org/sel.git".to_owned(), sha.clone()),
    );
    lock.packages.insert(
        "gitpkg".to_owned(),
        base(
            "git:https://github.com/org/gitpkg.git".to_owned(),
            sha.clone(),
        ),
    );
    lock.packages.insert(
        "ocipkg".to_owned(),
        base(format!("oci:ghcr.io/org/ocipkg@{digest}"), digest.clone()),
    );
    lock.packages.insert(
        "pspkg".to_owned(),
        base(
            "packslip:github.com/org/pspkg".to_owned(),
            "1.2.3".to_owned(),
        ),
    );

    let pinned = pin_unselected_packages(&manifest, Some(&lock), &["sel".to_owned()]);
    assert_eq!(pinned.packages["sel"].rev.as_deref(), Some("main"));
    assert_eq!(pinned.packages["gitpkg"].rev.as_deref(), Some(sha.as_str()));
    assert_eq!(
        pinned.packages["ocipkg"].source,
        format!("oci:ghcr.io/org/ocipkg@{digest}")
    );
    assert_eq!(pinned.packages["pspkg"].version.as_deref(), Some("1.2.3"));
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
    assert!(!by_key["ps_old"].is_outdated);
    assert!(by_key["git_mov"].is_outdated);
    assert!(by_key["oci_pin"].is_pinned);
    assert!(!by_key["oci_pin"].is_outdated);
}
