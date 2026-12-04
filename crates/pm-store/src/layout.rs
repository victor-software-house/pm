//! Projection [`LayoutRule`] checks run on store targets before linking.

use std::fs;
use std::path::Path;

use pm_core::LayoutRule;

use crate::error::StoreError;

/// Checks that `target` satisfies `rule` for `mount`.
///
/// # Errors
///
/// Returns [`StoreError::LayoutViolation`] if `target` fails `rule`, or
/// [`StoreError::Io`] on OS errors.
pub fn validate_layout(target: &Path, mount: &str, rule: &LayoutRule) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(target).map_err(|err| StoreError::io(target, err))?;
    let fail = |reason: String| StoreError::LayoutViolation {
        mount: mount.to_owned(),
        path: target.to_path_buf(),
        reason,
    };

    match rule {
        LayoutRule::Any if meta.file_type().is_file() || meta.file_type().is_dir() => Ok(()),
        LayoutRule::Any => Err(fail("expected a regular file or directory".to_owned())),
        LayoutRule::File if meta.file_type().is_file() => Ok(()),
        LayoutRule::File => Err(fail("expected a single file".to_owned())),
        LayoutRule::Directory if meta.file_type().is_dir() => Ok(()),
        LayoutRule::Directory => Err(fail("expected a directory".to_owned())),
        LayoutRule::FileOrEntry { ext, entry } => {
            if meta.file_type().is_file() {
                let suffix = format!(".{ext}");
                let mount_matches = mount.ends_with(&suffix);
                let file_matches = target
                    .extension()
                    .and_then(|os| os.to_str())
                    .is_some_and(|found| found == ext);
                if mount_matches || file_matches {
                    return Ok(());
                }
                return Err(fail(format!("expected file ending in '.{ext}'")));
            }
            if meta.file_type().is_dir() {
                let entry_path = target.join(entry);
                let ok = fs::metadata(&entry_path).is_ok_and(|meta| meta.is_file());
                if ok {
                    return Ok(());
                }
                return Err(fail(format!("directory is missing '{entry}'")));
            }
            Err(fail(format!(
                "expected a '.{ext}' file or directory containing '{entry}'"
            )))
        }
        LayoutRule::DirectoryWith { required } => {
            if !meta.file_type().is_dir() {
                return Err(fail("expected a directory".to_owned()));
            }
            let canon_root = fs::canonicalize(target).map_err(|err| StoreError::io(target, err))?;
            for rel in required {
                let req_path = target.join(rel);
                let req_meta = fs::metadata(&req_path).map_err(|err| {
                    fail(format!("directory is missing required file '{rel}': {err}"))
                })?;
                if !req_meta.is_file() {
                    return Err(fail(format!("required path '{rel}' is not a regular file")));
                }
                let canon_req =
                    fs::canonicalize(&req_path).map_err(|err| StoreError::io(&req_path, err))?;
                if !canon_req.starts_with(&canon_root) {
                    return Err(fail(format!(
                        "required file '{rel}' escapes the store directory"
                    )));
                }
            }
            Ok(())
        }
    }
}
