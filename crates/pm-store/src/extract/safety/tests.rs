//! Unit tests for archive path checks, symlink bounds, and extract budgets.

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use ctl_fixture::suite;
use rstest::rstest;

use super::{
    ExtractBudget, apply_exec_mode, copy_bounded, create_safe_dir_all, prepare_parent_for_write,
    resolve_stripped_root, sanitize_archive_path, validate_safe_symlink, write_regular_file,
};
use crate::{StoreError, StripPrefix};

#[rstest]
#[case::simple("a/b.txt", Some("a/b.txt"))]
#[case::curdir("./a/./b.txt", Some("a/b.txt"))]
#[case::empty("./", None)]
fn accepts_safe_archive_paths(#[case] raw: &str, #[case] expected: Option<&str>) {
    let got = sanitize_archive_path(Path::new(raw), raw).expect("safe path");
    assert_eq!(got.as_deref(), expected.map(Path::new));
}

#[rstest]
#[case::nul("a\0b")]
#[case::backslash("a\\b")]
#[case::absolute("/etc/passwd")]
#[case::parent("../escape")]
fn rejects_unsafe_archive_paths(#[case] raw: &str) {
    let err = sanitize_archive_path(Path::new(raw), raw).expect_err("unsafe path rejected");
    assert!(
        matches!(
            err,
            StoreError::UnsafeArchiveEntry {
                entry: _,
                reason: _
            }
        ),
        "{err}"
    );
}

#[rstest]
#[case::same_dir("sub/link", "file.txt", true)]
#[case::sibling_dir("a/b/link", "../c/file.txt", true)]
#[case::absolute("a/link", "/etc/passwd", false)]
#[case::escape_root("a/link", "../../outside", false)]
fn validates_symlink_targets(#[case] entry: &str, #[case] target: &str, #[case] valid: bool) {
    let got = validate_safe_symlink(Path::new(entry), Path::new(target), entry);
    if valid {
        got.expect("valid symlink");
    } else {
        let err = got.expect_err("escaping symlink rejected");
        assert!(
            matches!(
                err,
                StoreError::UnsafeArchiveEntry {
                    entry: _,
                    reason: _
                }
            ),
            "{err}"
        );
    }
}

#[test]
fn checks_safe_dirs_duplicates_modes_and_strip_root() {
    let suite = suite!();
    let root = suite.scenario("safety");
    let dest = root.dir("dest");
    root.file("dest/blocker", "not a dir\n");

    let err = create_safe_dir_all(&dest, Path::new("blocker/child"))
        .expect_err("cannot traverse regular file");
    assert!(
        matches!(
            err,
            StoreError::UnsafeArchiveEntry {
                entry: _,
                reason: _
            }
        ),
        "{err}"
    );
    let err = prepare_parent_for_write(&dest, Path::new("blocker"))
        .expect_err("duplicate entry rejected");
    assert!(
        matches!(
            err,
            StoreError::UnsafeArchiveEntry {
                entry: _,
                reason: _
            }
        ),
        "{err}"
    );

    let target = prepare_parent_for_write(&dest, Path::new("bin/run.sh")).expect("new path ok");
    write_regular_file(&target, b"#!/bin/sh\n", 0o755).expect("write exec ok");
    assert_eq!(
        fs::metadata(&target).expect("meta").permissions().mode() & 0o777,
        0o755
    );
    apply_exec_mode(&target, 0o644).expect("chmod 644 ok");
    assert_eq!(
        fs::metadata(&target).expect("meta").permissions().mode() & 0o777,
        0o644
    );

    let single = root.dir("single");
    let inner = root.dir("single/pkg");
    root.file("single/pkg/a.txt", "a\n");
    assert_eq!(
        resolve_stripped_root(&single, StripPrefix::Auto).expect("auto strip"),
        inner
    );
    assert_eq!(
        resolve_stripped_root(&single, StripPrefix::Keep).expect("keep root"),
        single
    );

    let multi = root.dir("multi");
    root.file("multi/a.txt", "a\n");
    root.file("multi/b.txt", "b\n");
    assert_eq!(
        resolve_stripped_root(&multi, StripPrefix::Auto).expect("no strip for multi"),
        multi
    );

    let sym_only = root.dir("sym-only");
    symlink(&inner, sym_only.join("link")).expect("symlink dir");
    assert_eq!(
        resolve_stripped_root(&sym_only, StripPrefix::Auto).expect("symlink not stripped"),
        sym_only
    );

    let mut budget = ExtractBudget::new();
    budget.count_entry().expect("first entry ok");
    let mut out = Vec::new();
    let mut total = 0_u64;
    copy_bounded(&mut Cursor::new(b"hello"), &mut out, &mut total, &target).expect("copy ok");
    assert_eq!(out, b"hello");
    assert_eq!(total, 5);
}
