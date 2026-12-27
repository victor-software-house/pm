//! Sigstore trust-root loading with optional live refresh and offline cache.
//!
//! Uses The Update Framework (TUF) behind one private helper so the public API
//! stays sync.

#[cfg(feature = "tuf-root")]
use std::fs::{self, OpenOptions};
#[cfg(feature = "tuf-root")]
use std::path::Path;

#[cfg(feature = "tuf-root")]
use bok::EnumStr;
#[cfg(feature = "tuf-root")]
use jiff::Timestamp;
use packslip::sigstore;
#[cfg(feature = "tuf-root")]
use packslip::trust_root::{HttpRepository, refresh};
#[cfg(feature = "tuf-root")]
use sigstore_trust_root::SigstoreInstance;
use sigstore_trust_root::TrustedRoot;
#[cfg(feature = "tuf-root")]
use tokio::runtime::Builder as RuntimeBuilder;

use crate::error::FetchError;

/// Controls whether a cached trust root may use the network.
#[cfg(feature = "tuf-root")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum TufMode {
    /// Refresh from the Sigstore trust repository and update the cache.
    #[default]
    Online,
    /// Replay an unexpired cache without making network requests.
    Offline,
}

/// Source of the Sigstore trusted root used during `packslip` verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrustRootSource<'a> {
    /// Embedded Sigstore production trust root shipped inside `packslip`.
    #[default]
    Embedded,
    /// Caller-supplied `trusted_root.json` contents (for tests or private
    /// roots).
    CustomJson(&'a str),
    /// Live refresh authenticated against Sigstore's pinned root and cached at
    /// `cache_path` for offline replay.
    #[cfg(feature = "tuf-root")]
    TufCached {
        /// File path where signed trust-root metadata is cached.
        cache_path: &'a Path,
        /// Whether to refresh over the network or replay offline only.
        mode: TufMode,
    },
}

/// Loads a verified Sigstore [`TrustedRoot`] from `source`.
///
/// # Errors
///
/// Returns [`FetchError::TrustRoot`] if the embedded root, custom JSON, or
/// cached root refresh fails.
pub(super) fn load_trusted_root(source: TrustRootSource<'_>) -> Result<TrustedRoot, FetchError> {
    match source {
        TrustRootSource::Embedded => {
            sigstore::trusted_root(None).map_err(|err| FetchError::TrustRoot {
                reason: err.to_string(),
            })
        }
        TrustRootSource::CustomJson(json) => {
            sigstore::trusted_root(Some(json)).map_err(|err| FetchError::TrustRoot {
                reason: err.to_string(),
            })
        }
        #[cfg(feature = "tuf-root")]
        TrustRootSource::TufCached { cache_path, mode } => refresh_tuf_root(cache_path, mode),
    }
}

#[cfg(feature = "tuf-root")]
fn refresh_tuf_root(cache_path: &Path, mode: TufMode) -> Result<TrustedRoot, FetchError> {
    let parent = cache_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| FetchError::io(parent, err))?;

    let lock_path = parent.join(".tuf-root.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|err| FetchError::io(&lock_path, err))?;

    let offline = match mode {
        TufMode::Offline => {
            lock_file
                .lock_shared()
                .map_err(|err| FetchError::io(&lock_path, err))?;
            true
        }
        TufMode::Online => {
            lock_file
                .lock()
                .map_err(|err| FetchError::io(&lock_path, err))?;
            false
        }
    };

    let (repository, network_failed) =
        HttpRepository::production().map_err(|err| FetchError::TrustRoot {
            reason: err.to_string(),
        })?;
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| FetchError::TrustRoot {
            reason: format!("failed to start TUF runtime: {err}"),
        })?;

    let result = runtime
        .block_on(refresh(
            repository,
            network_failed,
            SigstoreInstance::PublicGood.tuf_root(),
            cache_path,
            offline,
            Timestamp::now(),
        ))
        .map_err(|err| FetchError::TrustRoot {
            reason: err.to_string(),
        });
    drop(lock_file);
    result
}
