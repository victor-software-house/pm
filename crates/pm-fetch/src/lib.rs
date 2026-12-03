//! Verified `packslip` v1, OCI digest, and pinned Git fetchers for `pm`.

use pm_core::Projection;

/// Default `packslip` v1 resource prefix configured on `projection`, if any.
#[must_use]
pub fn default_resource_prefix(projection: &Projection) -> Option<&str> {
    projection.resource_prefix.as_deref()
}
