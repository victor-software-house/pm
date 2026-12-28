//! Package source URIs and hash checks.

use std::fmt;

use crate::error::CoreError;

/// Verified upstream origin declared in `pm.toml` and `pm.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSource {
    /// Signed `packslip` v1 project
    /// (`packslip:<host>/<owner>/<repo>[/<subpath>]`).
    Packslip {
        /// Canonical project identifier (for example `github.com/owner/repo`).
        project: String,
    },
    /// OCI artifact reference (`oci:<registry>/<repo>[@sha256:<64-hex>]`).
    Oci {
        /// Registry and repository path (optional tag when unlocked).
        reference: String,
        /// Optional pinned digest (`sha256:<64-hex>`).
        digest: Option<String>,
    },
    /// Git repository URL (`git:<url>`).
    Git {
        /// Repository URL or local test fixture path.
        url: String,
    },
}

impl PackageSource {
    /// Parses a `source` string for `package`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidSource`] when the scheme is missing or
    /// unsupported, or when the URI body or OCI digest is malformed.
    pub fn parse(package: &str, raw: &str) -> Result<Self, CoreError> {
        let make_err = |reason: &str| CoreError::InvalidSource {
            package: package.to_owned(),
            source_spec: raw.to_owned(),
            reason: reason.to_owned(),
        };

        match raw.split_once(':') {
            Some(("packslip", project)) => parse_packslip_source(project, &make_err),
            Some(("oci", oci_ref)) => parse_oci_source(oci_ref, &make_err),
            Some(("git", url)) => {
                let trimmed = url.trim();
                if trimmed.is_empty() {
                    Err(make_err("git source URL must not be empty"))
                } else {
                    Ok(Self::Git {
                        url: trimmed.to_owned(),
                    })
                }
            }
            _ => Err(make_err(
                "unsupported source scheme; expected 'packslip:', 'oci:', or 'git:'",
            )),
        }
    }

    /// Returns the canonical serialized source string.
    #[must_use]
    pub fn as_canonical_string(&self) -> String {
        self.to_string()
    }
}

fn parse_packslip_source(
    project: &str,
    make_err: &impl Fn(&str) -> CoreError,
) -> Result<PackageSource, CoreError> {
    let trimmed = project.trim();
    let host = trimmed.split('/').next().unwrap_or_default();
    let valid_host = !host.is_empty() && (host.contains('.') || host == "localhost");
    if trimmed.is_empty()
        || !valid_host
        || trimmed.contains("://")
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains("//")
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(make_err(
            "packslip source must be 'packslip:<host>[/<path>]' without scheme",
        ));
    }
    Ok(PackageSource::Packslip {
        project: trimmed.to_owned(),
    })
}

fn parse_oci_source(
    oci_ref: &str,
    make_err: &impl Fn(&str) -> CoreError,
) -> Result<PackageSource, CoreError> {
    let trimmed = oci_ref.trim();
    if trimmed.is_empty() || trimmed.contains("://") || !trimmed.contains('/') {
        return Err(make_err(
            "oci source must be 'oci:<registry>/<repo>[@sha256:<64-hex>]'",
        ));
    }
    match trimmed.split_once('@') {
        None => Ok(PackageSource::Oci {
            reference: trimmed.to_owned(),
            digest: None,
        }),
        Some(("", _)) => Err(make_err("oci reference before '@' must not be empty")),
        Some((_, digest)) if !is_valid_sha256_digest(digest) => {
            Err(make_err("oci digest must be 'sha256:<64 lowercase hex>'"))
        }
        Some((reference, digest)) => Ok(PackageSource::Oci {
            reference: reference.to_owned(),
            digest: Some(digest.to_owned()),
        }),
    }
}

impl fmt::Display for PackageSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packslip { project } => write!(f, "packslip:{project}"),
            Self::Oci { reference, digest } => match digest {
                Some(pin) => write!(f, "oci:{reference}@{pin}"),
                None => write!(f, "oci:{reference}"),
            },
            Self::Git { url } => write!(f, "git:{url}"),
        }
    }
}

/// Returns true if `value` is a 40-char lowercase hex Git SHA-1.
#[must_use]
pub fn is_valid_git_commit_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(is_lower_hex)
}

/// Returns true if `value` is a 64-char lowercase hex hash.
#[must_use]
pub fn is_valid_hex_hash64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(is_lower_hex)
}

/// Returns true if `value` matches `sha256:<64 lowercase hex>`.
#[must_use]
pub fn is_valid_sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(is_valid_hex_hash64)
}

const fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
}
