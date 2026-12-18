//! Unit tests for safe `gix` tree writes.

use std::fs;

use ctl_fixture::suite;
use gix::objs::tree::{Entry, EntryKind};
use gix::objs::{Blob, Tree};

use super::{materialize_tree, write_pending_symlinks};

#[test]
fn rejects_case_colliding_and_symlink_blob_entries_without_overwrite() {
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

    // Case-colliding entry names (`Foo` and `foo`).
    let colliding_tree_oid = repo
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
        .expect("write colliding tree");
    let colliding_tree = repo
        .find_tree(colliding_tree_oid)
        .expect("find colliding tree");
    let stage_colliding = root.join("stage-colliding");
    fs::create_dir(&stage_colliding).expect("mkdir stage");
    let mut written = 0_u64;
    let mut pending = Vec::new();
    let err = materialize_tree(
        &repo,
        &colliding_tree,
        &stage_colliding,
        "local",
        0,
        &mut written,
        &mut pending,
    )
    .expect_err("case-colliding entries must be rejected");
    assert!(err.to_string().contains("duplicate or colliding"));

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
    assert!(sym_err.to_string().contains("duplicate or colliding"));
    assert_eq!(
        fs::read_to_string(&sentinel).expect("read sentinel"),
        "untouched\n"
    );

    // Deferred symlink creation refuses to replace an existing file.
    let existing = stage_sym.join("existing");
    fs::write(&existing, "keep\n").expect("write existing");
    let defer_err = write_pending_symlinks("local", &[(existing, b"target".to_vec())])
        .expect_err("deferred symlink must refuse existing path");
    assert!(defer_err.to_string().contains("already exists"));
}
