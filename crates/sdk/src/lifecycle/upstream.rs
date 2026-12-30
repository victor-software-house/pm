//! Upstream checks and pin helpers for updates.

use pm_core::{Lockfile, Manifest, PackageSource, ResolvedPackage, is_floating_packslip_version};
#[cfg(feature = "packslip")]
use pm_fetch::is_newer_semver;
use pm_fetch::{FetchContext, LatestVersion, MirrorConfig, PinPolicy};

use crate::{
    context::ProjectContext,
    error::SdkError,
    workspace::{WorkspaceBackend, hydrate::build_fetch_options},
};

#[derive(Debug, Clone, Copy)]
pub(super) enum SourceScheme {
    Packslip,
    Git,
    Oci,
}

pub(super) struct UpstreamCheck {
    pub(super) key: String,
    pub(super) source_scheme: SourceScheme,
    pub(super) current: String,
    pub(super) latest: String,
    pub(super) is_pinned: bool,
    pub(super) is_outdated: bool,
    pub(super) is_floating: bool,
}

pub(super) fn pin_unselected_packages(
    manifest: &Manifest,
    lockfile: Option<&Lockfile>,
    selected: &[String],
) -> Manifest {
    let Some(lock) = lockfile else {
        return manifest.clone();
    };
    let mut pinned = manifest.clone();
    for (key, spec) in &mut pinned.packages {
        if selected.iter().any(|item| item == key) {
            continue;
        }
        let Some(locked) = lock.packages.get(key) else {
            continue;
        };
        if spec.source.starts_with("git:") {
            spec.rev = Some(locked.version.clone());
        } else if spec.source.starts_with("oci:") {
            spec.source.clone_from(&locked.source);
        } else if is_floating_packslip_version(spec.version.as_deref()) {
            spec.version = Some(locked.version.clone());
        }
    }
    pinned
}

pub(super) fn select_packages(
    manifest: &Manifest,
    requested: &[String],
) -> Result<Vec<String>, SdkError> {
    if requested.is_empty() {
        return Ok(manifest.packages.keys().cloned().collect());
    }
    for name in requested {
        if !manifest.packages.contains_key(name) {
            return Err(SdkError::usage(format!(
                "package '{name}' not found in pm.toml"
            )));
        }
    }
    Ok(requested.to_vec())
}

pub(super) fn check_upstream_versions(
    ctx: &ProjectContext,
    manifest: &Manifest,
    lockfile: Option<&Lockfile>,
    selected: &[String],
    backend: &dyn WorkspaceBackend,
) -> Result<Vec<UpstreamCheck>, SdkError> {
    let projections = manifest
        .projection_registry()
        .map_err(|err| SdkError::usage(err.to_string()))?;
    let mirror = MirrorConfig::from_settings_and_env(
        &manifest.settings.mirrors,
        &manifest.settings.url_replacements,
    );
    let tuf_cache = ctx.tuf_cache_path();
    let options = build_fetch_options(&mirror, PinPolicy::AllowResolve, &tuf_cache);
    let transport = backend.transport()?;
    let fetch_ctx = FetchContext {
        transport,
        store: backend.store(),
        options: &options,
    };

    let mut out = Vec::with_capacity(selected.len());
    for key in selected {
        let spec = manifest
            .packages
            .get(key)
            .ok_or_else(|| SdkError::usage(format!("package '{key}' not found in pm.toml")))?;
        let source = spec
            .parsed_source(key)
            .map_err(|err| SdkError::usage(err.to_string()))?;
        let projection = projections.get(&spec.projection).cloned().ok_or_else(|| {
            SdkError::usage(format!(
                "package '{key}' references unknown projection '{}'",
                spec.projection
            ))
        })?;
        let source_scheme = match &source {
            PackageSource::Packslip { project: _ } => SourceScheme::Packslip,
            PackageSource::Git { url: _ } => SourceScheme::Git,
            PackageSource::Oci {
                reference: _,
                digest: _,
            } => SourceScheme::Oci,
        };
        let resolved = ResolvedPackage::builder()
            .key(key.clone())
            .raw_source(source.as_canonical_string())
            .source(source)
            .maybe_version(spec.version.clone())
            .maybe_rev(spec.rev.clone())
            .projection(projection)
            .mount(spec.effective_mount(key).to_owned())
            .maybe_resource(spec.resource.clone())
            .maybe_subpath(spec.subpath.clone())
            .maybe_fingerprint(spec.fingerprint.clone())
            .maybe_pubkey(spec.pubkey.clone())
            .build()
            .with_strip_prefix(spec.strip_prefix);
        let prev_lock = lockfile.and_then(|lock| lock.packages.get(key));
        let current = prev_lock
            .map(|entry| entry.version.clone())
            .or_else(|| spec.version.clone())
            .or_else(|| spec.rev.clone())
            .unwrap_or_else(|| "-".to_owned());

        let result = backend
            .fetcher()
            .latest(&resolved, prev_lock, &fetch_ctx)
            .map_err(|err| {
                SdkError::runtime(format!("failed to check latest for '{key}': {err}"))
            })?;
        let (latest, is_pinned, is_outdated) = match result {
            LatestVersion::Pinned => (current.clone(), true, false),
            LatestVersion::Resolved(latest_ver) => {
                let outdated = match source_scheme {
                    SourceScheme::Packslip => {
                        #[cfg(feature = "packslip")]
                        {
                            is_newer_semver(&latest_ver, &current)
                        }
                        #[cfg(not(feature = "packslip"))]
                        {
                            latest_ver != current
                        }
                    }
                    SourceScheme::Git => latest_ver != current,
                    SourceScheme::Oci => false,
                };
                (latest_ver, false, outdated)
            }
        };
        let is_floating = match source_scheme {
            SourceScheme::Packslip => is_floating_packslip_version(spec.version.as_deref()),
            SourceScheme::Git => true,
            SourceScheme::Oci => false,
        };
        out.push(UpstreamCheck {
            key: key.clone(),
            source_scheme,
            current,
            latest,
            is_pinned,
            is_outdated,
            is_floating,
        });
    }
    Ok(out)
}
