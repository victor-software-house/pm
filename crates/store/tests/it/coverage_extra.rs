//! Tests for layouts, files, paths, and cleanup.

use std::io::{self, Cursor, Error as IoError, Write as _};
use std::os::unix::fs::symlink;

use ctl_fixture::{Root, fixture, suite};
use flate2::Compression;
use flate2::write::GzEncoder;
use pm_core::{LayoutRule, presets};
use pm_store::{
    ArchiveFormat, FsStore, GcMode, ProjectionMount, RootPlacement, StoreError, StorePaths,
    StripPrefix, TreeStore as _, hash_tree, ingest_archive_bytes, ingest_archive_file,
    ingest_directory, manifest_hash, materialize_root, remove_readonly_tree, store_gc,
    store_status, tree_size_bytes, validate_layout, verify_tree, write_atomic_file,
};
use rstest::rstest;
use tar::{Builder, EntryType, Header};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn store_paths(root: &Root<'_>) -> StorePaths {
    StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    )
}

fn make_tar_bytes(entries: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let mut builder = Builder::new(Vec::new());
    for (name, body) in entries {
        let mut header = Header::new_gnu();
        header.set_size(u64::try_from(body.len()).map_err(IoError::other)?);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, *name, *body)?;
    }
    builder.into_inner()
}

fn make_tar_gz_bytes(entries: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = Builder::new(encoder);
    for (name, body) in entries {
        let mut header = Header::new_gnu();
        header.set_size(u64::try_from(body.len()).map_err(IoError::other)?);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, *name, *body)?;
    }
    let mut gz = builder.into_inner()?;
    gz.flush()?;
    gz.finish()
}

#[test]
fn validates_valid_layout_rules() {
    let suite = suite!();
    let root = suite.scenario("layouts-valid");
    let plain_file = root.file("mod.nu", "export def hi [] { 'hi' }\n");
    let other_file = root.file("notes.txt", "hello\n");
    let good_dir = root.dir("good-dir");
    root.file("good-dir/mod.nu", "export def ok [] { true }\n");
    root.file("good-dir/SKILL.md", "# skill\n");

    let file_or_entry = LayoutRule::FileOrEntry {
        ext: "nu".to_owned(),
        entry: "mod.nu".to_owned(),
    };
    let dir_with_skill = LayoutRule::DirectoryWith {
        required: vec!["SKILL.md".to_owned()],
    };

    validate_layout(&plain_file, "m", &LayoutRule::Any).expect("any file");
    validate_layout(&good_dir, "m", &LayoutRule::Any).expect("any dir");
    validate_layout(&plain_file, "m", &LayoutRule::File).expect("file");
    validate_layout(&good_dir, "m", &LayoutRule::Directory).expect("dir");
    validate_layout(&plain_file, "m", &file_or_entry).expect("file ext matches");
    validate_layout(&other_file, "helper.nu", &file_or_entry).expect("mount ext matches");
    validate_layout(&good_dir, "m", &file_or_entry).expect("dir entry matches");
    validate_layout(&good_dir, "m", &dir_with_skill).expect("dir with required");
}

fn assert_layout_violation(err: &StoreError) {
    assert!(
        matches!(
            err,
            StoreError::LayoutViolation {
                mount: _,
                path: _,
                reason: _
            }
        ),
        "{err}"
    );
}

#[test]
fn rejects_invalid_layout_rules() {
    let suite = suite!();
    let root = suite.scenario("layouts-invalid");
    let plain_file = root.file("mod.nu", "export def hi [] { 'hi' }\n");
    let other_file = root.file("notes.txt", "hello\n");
    let good_dir = root.dir("good-dir");
    root.file("good-dir/mod.nu", "export def ok [] { true }\n");
    let empty_dir = root.dir("empty-dir");
    let dir_with_subdir = root.dir("dir-sub");
    root.dir("dir-sub/SKILL.md");
    let link_path = root.join("sym");
    symlink(&plain_file, &link_path).expect("symlink");

    let file_or_entry = LayoutRule::FileOrEntry {
        ext: "nu".to_owned(),
        entry: "mod.nu".to_owned(),
    };
    let dir_with_skill = LayoutRule::DirectoryWith {
        required: vec!["SKILL.md".to_owned()],
    };

    let err = validate_layout(&link_path, "m", &LayoutRule::Any).expect_err("symlink rejected");
    assert_layout_violation(&err);
    let err = validate_layout(&good_dir, "m", &LayoutRule::File).expect_err("dir not file");
    assert_layout_violation(&err);
    let err = validate_layout(&plain_file, "m", &LayoutRule::Directory).expect_err("file not dir");
    assert_layout_violation(&err);
    let err = validate_layout(&other_file, "m", &file_or_entry).expect_err("bad ext");
    assert_layout_violation(&err);
    let err = validate_layout(&empty_dir, "m", &file_or_entry).expect_err("missing entry");
    assert_layout_violation(&err);
    let err = validate_layout(&link_path, "m", &file_or_entry).expect_err("symlink entry");
    assert_layout_violation(&err);
    let err = validate_layout(&plain_file, "m", &dir_with_skill).expect_err("file not dir-with");
    assert_layout_violation(&err);
    let err = validate_layout(&empty_dir, "m", &dir_with_skill).expect_err("missing required");
    assert_layout_violation(&err);
    let err =
        validate_layout(&dir_with_subdir, "m", &dir_with_skill).expect_err("required is subdir");
    assert_layout_violation(&err);
}

#[rstest]
#[case::tar(ArchiveFormat::Tar)]
#[case::tar_gz(ArchiveFormat::TarGz)]
#[case::zip(ArchiveFormat::Zip)]
#[case::raw(ArchiveFormat::RawFile)]
fn ingests_archives_from_file_and_directory(#[case] format: ArchiveFormat) {
    let suite = suite!();
    let root = suite.scenario("file-ingest");
    let paths = store_paths(&root);
    let store = FsStore::new(paths.clone());

    let bytes = match format {
        ArchiveFormat::Tar => make_tar_bytes(&[("pkg/a.txt", b"tar\n")]).expect("tar"),
        ArchiveFormat::TarGz => make_tar_gz_bytes(&[("pkg/a.txt", b"gz\n")]).expect("gz"),
        ArchiveFormat::Zip => {
            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cur);
                zw.start_file("pkg/a.txt", SimpleFileOptions::default())
                    .expect("start");
                zw.write_all(b"zip\n").expect("write");
                zw.finish().expect("finish");
            }
            cur.into_inner()
        }
        ArchiveFormat::RawFile => b"raw\n".to_vec(),
        ArchiveFormat::TarZst | ArchiveFormat::TarXz => Vec::new(),
    };
    let archive_path = root.file("input.bin", &bytes);
    let stored = ingest_archive_file(&paths, &archive_path, format, StripPrefix::Auto)
        .expect("file ingest ok");
    assert!(store.contains(&stored.tree_blake3));

    let xz_path = root.file("sample.tar.xz", fixture!("sample.tar.xz").bytes());
    let xz_stored = ingest_archive_file(&paths, &xz_path, ArchiveFormat::TarXz, StripPrefix::Auto)
        .expect("xz file ingest ok");
    assert!(xz_stored.path.join("hello.txt").is_file());

    let dir_src = root.dir("src-dir");
    root.file("src-dir/file.txt", "dir\n");
    let dir_stored = ingest_directory(&paths, &dir_src).expect("dir ingest ok");
    assert!(dir_stored.path.join("file.txt").is_file());

    // Bad archive bytes fail.
    let err = ingest_archive_bytes(&paths, b"not-gzip", ArchiveFormat::TarGz, StripPrefix::Auto)
        .expect_err("invalid gzip rejected");
    assert!(
        matches!(err, StoreError::InvalidArchive { reason: _ }),
        "{err}"
    );
    let err = ingest_archive_bytes(
        &paths,
        b"not-zstd",
        ArchiveFormat::TarZst,
        StripPrefix::Auto,
    )
    .expect_err("invalid zstd rejected");
    assert!(
        matches!(err, StoreError::InvalidArchive { reason: _ }),
        "{err}"
    );
    let err = ingest_archive_bytes(&paths, b"not-xz", ArchiveFormat::TarXz, StripPrefix::Auto)
        .expect_err("invalid xz rejected");
    assert!(
        matches!(err, StoreError::InvalidArchive { reason: _ }),
        "{err}"
    );
    let err = ingest_archive_bytes(&paths, b"not-zip", ArchiveFormat::Zip, StripPrefix::Auto)
        .expect_err("invalid zip rejected");
    assert!(
        matches!(err, StoreError::InvalidArchive { reason: _ }),
        "{err}"
    );
}

#[test]
fn gc_prunes_dead_gcroots_and_status_handles_empty_store() {
    let suite = suite!();
    let root = suite.scenario("gc-prune");
    let paths = store_paths(&root);
    paths.ensure_dirs().expect("ensure dirs");

    let empty_status = store_status(&paths).expect("empty status");
    assert_eq!(empty_status.tree_count, 0);

    // Dead link is pruned.
    let dead_link = paths.gcroots.join("dead-root");
    symlink(root.join("nonexistent-env"), &dead_link).expect("dead symlink");
    let gc_report = store_gc(&paths, GcMode::Apply).expect("gc apply");
    assert_eq!(gc_report.pruned_roots, 1);
    assert!(!dead_link.exists());

    // Hash stays the same.
    let manifest_a = root.file("proj/pm.toml", "[packages]\n");
    let h1 = manifest_hash(&manifest_a).expect("hash1");
    let h2 = manifest_hash(&manifest_a).expect("hash2");
    assert_eq!(h1, h2);

    // Write a local root and check live counts.
    let dir_src = root.dir("pkg");
    root.file("pkg/mod.nu", "export def x [] { 1 }\n");
    let stored = ingest_directory(&paths, &dir_src).expect("ingest");
    let proj_dir = root.dir("proj");
    let _ = materialize_root(
        &paths,
        &RootPlacement::Local {
            project_root: proj_dir,
        },
        &[ProjectionMount {
            projection: presets::nu(),
            mount: "x".to_owned(),
            tree_blake3: stored.tree_blake3,
            subpath: None,
        }],
    )
    .expect("materialize");
    let live_status = store_status(&paths).expect("live status");
    assert_eq!(live_status.live_root_count, 1);
    assert_eq!(live_status.live_tree_count, 1);
}

#[test]
fn handles_tar_symlinks_exec_modes_hash_helpers_and_store_paths() {
    let suite = suite!();
    let root = suite.scenario("tar-rich");
    let paths = store_paths(&root);
    paths.ensure_dirs().expect("ensure dirs");

    let mut builder = Builder::new(Vec::new());
    let mut script_hdr = Header::new_gnu();
    let script = b"#!/bin/sh\n";
    script_hdr.set_size(u64::try_from(script.len()).expect("len"));
    script_hdr.set_mode(0o755);
    script_hdr.set_cksum();
    builder
        .append_data(&mut script_hdr, "pkg/bin/run.sh", &script[..])
        .expect("append script");

    let mut file_hdr = Header::new_gnu();
    let body = b"hello\n";
    file_hdr.set_size(u64::try_from(body.len()).expect("len"));
    file_hdr.set_mode(0o644);
    file_hdr.set_cksum();
    builder
        .append_data(&mut file_hdr, "pkg/docs/readme.txt", &body[..])
        .expect("append file");

    let mut link_hdr = Header::new_gnu();
    link_hdr.set_entry_type(EntryType::Symlink);
    link_hdr.set_size(0);
    link_hdr.set_mode(0o777);
    link_hdr.set_cksum();
    builder
        .append_link(&mut link_hdr, "pkg/docs/latest.txt", "readme.txt")
        .expect("append symlink");

    let tar_bytes = builder.into_inner().expect("finish tar");
    let stripped = ingest_archive_bytes(&paths, &tar_bytes, ArchiveFormat::Tar, StripPrefix::Auto)
        .expect("ingest auto");
    let kept = ingest_archive_bytes(&paths, &tar_bytes, ArchiveFormat::Tar, StripPrefix::Keep)
        .expect("ingest keep");
    assert_ne!(stripped.tree_blake3, kept.tree_blake3);
    assert!(stripped.path.join("bin/run.sh").is_file());
    assert!(stripped.path.join("docs/latest.txt").is_symlink());
    assert_eq!(
        hash_tree(&stripped.path).expect("hash tree"),
        stripped.tree_blake3
    );
    assert!(
        tree_size_bytes(&stripped.path).expect("tree size")
            >= u64::try_from(script.len()).expect("len")
    );
    assert_eq!(
        verify_tree(&paths, &stripped.tree_blake3).expect("verify ok"),
        stripped.path
    );
    let err = verify_tree(&paths, &"0".repeat(64)).expect_err("missing tree fails");
    assert!(
        matches!(err, StoreError::TreeNotFound { tree_blake3: _ }),
        "{err}"
    );

    let copy_dst = root.join("copy");
    assert!(paths.tree_path(&stripped.tree_blake3).is_dir());
    assert!(paths.lock_path("abc").ends_with("abc.lock"));
    assert!(paths.global_manifest_path().ends_with("pm.toml"));
    assert!(paths.global_lock_path().ends_with("pm.lock"));
    assert!(
        paths
            .env_root_for_manifest(&root.file("m/pm.toml", "[packages]\n"))
            .expect("env root")
            .starts_with(&paths.env)
    );

    let atomic_target = copy_dst.join("nested/state.txt");
    write_atomic_file(&atomic_target, b"ok\n").expect("atomic write");
    assert!(atomic_target.is_file());

    remove_readonly_tree(&kept.path).expect("remove readonly tree");
    assert!(!kept.path.exists());
}

#[test]
fn zip_rejects_traversal_and_preserves_exec_entry() {
    let suite = suite!();
    let root = suite.scenario("zip-exec");
    let paths = store_paths(&root);

    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        zw.start_file(
            "pkg/bin/tool",
            SimpleFileOptions::default().unix_permissions(0o755),
        )
        .expect("start exec");
        zw.write_all(b"#!/bin/sh\n").expect("write exec");
        zw.start_file("pkg/sub/data.txt", SimpleFileOptions::default())
            .expect("start data");
        zw.write_all(b"data\n").expect("write data");
        zw.finish().expect("finish zip");
    }
    let stored = ingest_archive_bytes(&paths, cur.get_ref(), ArchiveFormat::Zip, StripPrefix::Auto)
        .expect("zip ingest ok");
    assert!(stored.path.join("bin/tool").is_file());
    assert!(stored.path.join("sub/data.txt").is_file());

    let mut bad = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut bad);
        zw.start_file("../evil.txt", SimpleFileOptions::default())
            .expect("start bad");
        zw.write_all(b"bad\n").expect("write bad");
        zw.finish().expect("finish bad");
    }
    let err = ingest_archive_bytes(&paths, bad.get_ref(), ArchiveFormat::Zip, StripPrefix::Keep)
        .expect_err("zip traversal rejected");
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

#[test]
fn ingest_directory_copies_nested_symlink_and_rejects_escape() {
    let suite = suite!();
    let root = suite.scenario("dir-symlinks");
    let paths = store_paths(&root);

    let good = root.dir("good");
    root.dir("good/sub");
    root.file("good/sub/data.txt", "nested\n");
    symlink("data.txt", good.join("sub/alias.txt")).expect("relative symlink");
    let stored = ingest_directory(&paths, &good).expect("dir with relative symlink ok");
    assert!(stored.path.join("sub/alias.txt").is_symlink());

    let bad = root.dir("bad");
    root.file("bad/a.txt", "a\n");
    symlink("../../outside", bad.join("escape.txt")).expect("escaping symlink");
    let err = ingest_directory(&paths, &bad).expect_err("escaping symlink rejected");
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

    // Check trait ingest, missing delete, and missing hash.
    let store = FsStore::new(paths.clone());
    let via_trait = store.ingest_directory(&good).expect("trait ingest dir ok");
    assert_eq!(via_trait.tree_blake3, stored.tree_blake3);
    remove_readonly_tree(&root.join("does-not-exist")).expect("remove missing is ok");
    let missing_manifest = root.join("missing/pm.toml");
    assert_eq!(
        manifest_hash(&missing_manifest)
            .expect("hash missing")
            .len(),
        32
    );
    let _ = store_gc(&paths, GcMode::DryRun).expect("dry gc ok");

    // Reject a required link outside the root.
    let esc_dir = root.dir("esc-layout");
    root.file("outside.md", "secret\n");
    symlink(root.join("outside.md"), esc_dir.join("SKILL.md")).expect("escape link");
    let err = validate_layout(
        &esc_dir,
        "esc",
        &LayoutRule::DirectoryWith {
            required: vec!["SKILL.md".to_owned()],
        },
    )
    .expect_err("escaping required file rejected");
    assert!(
        matches!(
            err,
            StoreError::LayoutViolation {
                mount: _,
                path: _,
                reason: _
            }
        ),
        "{err}"
    );
}
