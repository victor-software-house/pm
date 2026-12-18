//! Unit tests for safe `gix` tree writes.

use std::fs;

use ctl_fixture::suite;
use gix::objs::tree::{Entry, EntryKind};
use gix::objs::{Blob, Tree};

use super::{materialize_tree, write_pending_symlinks};

#[test]
fn rejects_duplicate_and_symlink_blob_entries_without_overwrite() {
    let suite = suite!();
    let root = suite.scenario("git-tree-safety");
    let repo = gix::init_bare(root.join("repo.git")).expect("init bare");

    let sentinel = root.join("sentinel.txt");
    fs::write(&sentinel, "untouched\n").expect("write sentinel");

    let blob_oid = repo
        .write_object(Blob {
            data: b"pwned\n".to_vec(),
        })
        .expect("write blob");
    let link_oid = repo
        .write_object(Blob {
            data: sentinel.display().to_string().into_bytes(),
        })
        .expect("write link blob");

    // Symlink followed by regular blob of same name cannot overwrite sentinel.
    let symlink_blob_oid = repo
        .write_object(Tree {
            entries: vec![
                Entry {
                    mode: EntryKind::Link.into(),
                    filename: "x".into(),
                    oid: link_oid.detach(),
                },
                Entry {
                    mode: EntryKind::Blob.into(),
                    filename: "x".into(),
                    oid: blob_oid.detach(),
                },
            ],
        })
        .expect("write symlink-blob tree");
    let symlink_blob_tree = repo
        .find_tree(symlink_blob_oid)
        .expect("find symlink-blob tree");
    let stage_sym = root.join("stage-sym");
    fs::create_dir(&stage_sym).expect("mkdir stage sym");
    let mut written_sym = 0_u64;
    let mut pending_sym = Vec::new();
    let sym_err = materialize_tree(
        &repo,
        &symlink_blob_tree,
        &stage_sym,
        "local",
        0,
        &mut written_sym,
        &mut pending_sym,
    )
    .expect_err("duplicate symlink and blob entry must fail");
    assert!(sym_err.to_string().contains("duplicate git tree entry"));
    assert_eq!(
        fs::read_to_string(&sentinel).expect("read sentinel"),
        "untouched\n"
    );

    // Distinct case names (`Foo` and `foo`) are fine on case-sensitive disks.
    // `create_new` stops overwrites on case-insensitive ones.
    let case_tree_oid = repo
        .write_object(Tree {
            entries: vec![
                Entry {
                    mode: EntryKind::Blob.into(),
                    filename: "Foo".into(),
                    oid: blob_oid.detach(),
                },
                Entry {
                    mode: EntryKind::Blob.into(),
                    filename: "foo".into(),
                    oid: blob_oid.detach(),
                },
            ],
        })
        .expect("write case tree");
    let case_tree = repo.find_tree(case_tree_oid).expect("find case tree");
    let stage_case = root.join("stage-case");
    fs::create_dir(&stage_case).expect("mkdir stage case");
    let mut written_case = 0_u64;
    let mut pending_case = Vec::new();
    let case_res = materialize_tree(
        &repo,
        &case_tree,
        &stage_case,
        "local",
        0,
        &mut written_case,
        &mut pending_case,
    );
    if let Err(err) = case_res {
        assert!(
            !err.to_string().contains("duplicate git tree entry"),
            "case-variant names must not trigger duplicate-entry check: {err}"
        );
    }

    // Deferred symlink creation refuses to replace an existing file.
    let existing = stage_sym.join("existing");
    fs::write(&existing, "keep\n").expect("write existing");
    let defer_err = write_pending_symlinks("local", &[(existing, b"target".to_vec())])
        .expect_err("deferred symlink must refuse existing path");
    assert!(defer_err.to_string().contains("already exists"));
}
