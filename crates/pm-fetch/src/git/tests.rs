//! Unit tests for safe `gix` tree writes.

use ctl_fixture::suite;
use gix::objs::tree::{Entry, EntryKind};
use gix::objs::{Blob, Tree};

use super::{materialize_tree, write_pending_symlinks};
use crate::FetchError;

#[test]
fn rejects_duplicate_and_symlink_blob_entries_without_overwrite() {
    let suite = suite!();
    let root = suite.scenario("git-tree-safety");
    let repo = gix::init_bare(root.join("repo.git")).expect("init bare");

    let sentinel = root.file("sentinel.txt", "untouched\n");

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
    let stage_sym = root.dir("stage-sym");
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
    assert!(
        matches!(
            sym_err,
            FetchError::GitCommand { url: _, command: _, ref reason }
                if reason == "duplicate git tree entry 'x'"
        ),
        "{sym_err}"
    );
    assert_eq!(root.read("sentinel.txt"), "untouched\n");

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
    let stage_case = root.dir("stage-case");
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
            !matches!(
                err,
                FetchError::GitCommand { url: _, command: _, ref reason }
                    if reason.starts_with("duplicate git tree entry")
            ),
            "case-variant names must not trigger duplicate-entry check: {err}"
        );
    }
}

#[test]
fn deferred_symlink_refuses_existing_path() {
    let suite = suite!();
    let root = suite.scenario("git-symlink-existing");
    let existing = root.file("existing", "keep\n");
    let expected_reason = format!("symlink path '{}' already exists", existing.display());
    let defer_err = write_pending_symlinks("local", &[(existing, b"target".to_vec())])
        .expect_err("deferred symlink must refuse existing path");
    assert!(
        matches!(
            defer_err,
            FetchError::GitCommand { url: _, command: _, ref reason } if reason == &expected_reason
        ),
        "{defer_err}"
    );
}

#[test]
fn materialize_tree_handles_exec_blob_valid_symlink_and_rejects_submodule() {
    let suite = suite!();
    let root = suite.scenario("git-tree-kinds");
    let repo = gix::init_bare(root.join("repo.git")).expect("init bare");

    let script_oid = repo
        .write_object(Blob {
            data: b"#!/bin/sh\n".to_vec(),
        })
        .expect("write script");
    let data_oid = repo
        .write_object(Blob {
            data: b"hello\n".to_vec(),
        })
        .expect("write data");
    let rel_link_oid = repo
        .write_object(Blob {
            data: b"data.txt".to_vec(),
        })
        .expect("write rel link");
    let sub_oid = repo
        .write_object(Tree {
            entries: vec![
                Entry {
                    mode: EntryKind::Link.into(),
                    filename: "alias.txt".into(),
                    oid: rel_link_oid.detach(),
                },
                Entry {
                    mode: EntryKind::Blob.into(),
                    filename: "data.txt".into(),
                    oid: data_oid.detach(),
                },
            ],
        })
        .expect("write sub tree");
    let root_oid = repo
        .write_object(Tree {
            entries: vec![
                Entry {
                    mode: EntryKind::BlobExecutable.into(),
                    filename: "run.sh".into(),
                    oid: script_oid.detach(),
                },
                Entry {
                    mode: EntryKind::Tree.into(),
                    filename: "sub".into(),
                    oid: sub_oid.detach(),
                },
            ],
        })
        .expect("write root tree");
    let root_tree = repo.find_tree(root_oid).expect("find root tree");
    let stage = root.dir("stage");
    let mut written = 0_u64;
    let mut pending = Vec::new();
    materialize_tree(
        &repo,
        &root_tree,
        &stage,
        "local",
        0,
        &mut written,
        &mut pending,
    )
    .expect("materialize ok");
    write_pending_symlinks("local", &pending).expect("symlinks ok");
    assert!(stage.join("run.sh").is_file());
    assert!(stage.join("sub/alias.txt").is_symlink());

    // Submodule (gitlink) entry is rejected.
    let gitlink_oid = repo
        .write_object(Tree {
            entries: vec![Entry {
                mode: EntryKind::Commit.into(),
                filename: "vendor".into(),
                oid: script_oid.detach(),
            }],
        })
        .expect("write gitlink tree");
    let gitlink_tree = repo.find_tree(gitlink_oid).expect("find gitlink tree");
    let stage_bad = root.dir("stage-bad");
    let mut written_bad = 0_u64;
    let mut pending_bad = Vec::new();
    materialize_tree(
        &repo,
        &gitlink_tree,
        &stage_bad,
        "local",
        0,
        &mut written_bad,
        &mut pending_bad,
    )
    .expect("submodule skipped safely");
    assert!(!stage_bad.join("vendor").exists());
}
