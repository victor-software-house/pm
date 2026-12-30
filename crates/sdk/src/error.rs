//! Error types returned by `pm-sdk`.

use std::path::PathBuf;

#[cfg(any(feature = "toml", feature = "yaml", feature = "json"))]
use ctl_input::InputError;
use pm_core::CoreError;
use pm_fetch::FetchError;
use pm_store::StoreError;
use thiserror::Error;

/// Error returned by `pm-sdk` calls.
#[derive(Debug, Error)]
pub enum SdkError {
    /// Bad input, manifest rule error, or missing key.
    #[error("{0}")]
    Usage(String),
    /// Runtime, hash check, network, or disk failure.
    #[error("{0}")]
    Runtime(String),
    /// Manifest parse, validation, or config discovery error from `ctl-input`.
    #[cfg(any(feature = "toml", feature = "yaml", feature = "json"))]
    #[error(transparent)]
    Input(#[from] Box<InputError>),
    /// Manifest at `path` failed domain validation.
    #[error("invalid manifest {}: {source}", path.display())]
    InvalidManifest {
        /// Path to the manifest that failed validation.
        path: PathBuf,
        /// Underlying validation error from `pm-core`.
        #[source]
        source: CoreError,
    },
    /// Manifest, lockfile, or graph error from `pm-core`.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// Store, extract, link, or clean error from `pm-store`.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Source fetch or check error from `pm-fetch`.
    #[error(transparent)]
    Fetch(#[from] FetchError),
}

impl SdkError {
    /// Builds a usage or manifest error.
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    /// Builds a runtime or check error.
    #[must_use]
    pub fn runtime(message: impl Into<String>) -> Self {
        Self::Runtime(message.into())
    }

    /// Returns `true` for bad usage or manifest input rather than a runtime
    /// error.
    #[must_use]
    pub const fn is_usage(&self) -> bool {
        #[cfg(any(feature = "toml", feature = "yaml", feature = "json"))]
        {
            matches!(
                self,
                Self::Usage(_)
                    | Self::Core(_)
                    | Self::Input(_)
                    | Self::InvalidManifest { path: _, source: _ }
            )
        }
        #[cfg(not(any(feature = "toml", feature = "yaml", feature = "json")))]
        {
            matches!(
                self,
                Self::Usage(_) | Self::Core(_) | Self::InvalidManifest { path: _, source: _ }
            )
        }
    }
}
