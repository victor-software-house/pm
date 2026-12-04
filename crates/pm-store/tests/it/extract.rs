//! Tests for safe archive extract, read-only modes, locks, and hash checks.

use std::io::{Cursor, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::{fs, thread};

use flate2::Compression;
use flate2::write::GzEncoder;
use indoc::indoc;
use pm_store::{
    ArchiveFormat, CommitOutcome, StoreError, StorePaths, StripPrefix, hash_tree,
    ingest_archive_bytes, verify_tree,
};
use tar::{Builder, EntryType, Header};
use tempfile::TempDir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn test_store(temp: &TempDir) -> StorePaths {
    StorePaths::from_roots(
        &temp.path().join("data"),
        &temp.path().join("state"),
        &temp.path().join("config"),
    )
}

fn build_tar_gz(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = Builder::new(encoder);
    for (name, bytes, mode) in files {
        let mut header = Header::new_gnu();
        header.set_size(u64::try_from(bytes.len()).expect("len fits u64"));
        header.set_mode(*mode);
        header.set_cksum();
        builder
            .append_data(&mut header, *name, *bytes)
            .expect("append tar entry");
    }
    builder
        .into_inner()
        .expect("finish tar")
        .finish()
        .expect("finish gzip")
}

fn build_raw_tar_with_raw_header(
    entry_name: &[u8],
    entry_type: EntryType,
    link_name: Option<&[u8]>,
) -> Vec<u8> {
    let mut header = Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_size(0);
    header.set_mode(0o644);
    let raw = header.as_mut_bytes();
    raw[..entry_name.len()].copy_from_slice(entry_name);
    if let Some(link) = link_name {
        raw[157..157 + link.len()].copy_from_slice(link);
    }
    header.set_cksum();

    let mut out = Vec::new();
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&[0_u8; 1024]);
    out
}

#[test]
fn extracts_tar_gz_readonly_and_strips_prefix() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_store(&temp);
    let run_script = indoc! {"
        #!/bin/sh
        echo ok
    "};
    let archive = build_tar_gz(&[
        (
            "pkg-1.0.0/mod.nu",
            b"export def ping [] { 'pong' }\n",
            0o644,
        ),
        ("pkg-1.0.0/bin/run.sh", run_script.as_bytes(), 0o755),
    ]);

    let first = ingest_archive_bytes(&paths, &archive, ArchiveFormat::TarGz, StripPrefix::Auto)
        .expect("extract tar.gz");
    assert_eq!(first.outcome, CommitOutcome::Created);
    assert!(first.path.join("mod.nu").is_file());
    assert!(!first.path.join("pkg-1.0.0").exists());

    let mod_mode = fs::symlink_metadata(first.path.join("mod.nu"))
        .expect("mod.nu meta")
        .permissions()
        .mode()
        & 0o777;
    let bin_mode = fs::symlink_metadata(first.path.join("bin/run.sh"))
        .expect("run.sh meta")
        .permissions()
        .mode()
        & 0o777;
    let dir_mode = fs::symlink_metadata(&first.path)
        .expect("root meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mod_mode, 0o444);
    assert_eq!(bin_mode, 0o555);
    assert_eq!(dir_mode, 0o555);

    let second = ingest_archive_bytes(&paths, &archive, ArchiveFormat::TarGz, StripPrefix::Auto)
        .expect("second extract reuses tree");
    assert_eq!(second.outcome, CommitOutcome::Reused);
    assert_eq!(first.tree_blake3, second.tree_blake3);
    assert_eq!(
        verify_tree(&paths, &first.tree_blake3).expect("verify"),
        first.path
    );
}

#[test]
fn extracts_zip_archive_and_detects_tampering() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_store(&temp);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().unix_permissions(0o644);
        writer
            .start_file("skill-pack/SKILL.md", opts)
            .expect("start zip file");
        writer
            .write_all(b"# Example Skill\n")
            .expect("write zip body");
        writer.finish().expect("finish zip");
    }

    let bytes = cursor.into_inner();
    assert_eq!(
        ArchiveFormat::detect("skill.zip", &bytes),
        ArchiveFormat::Zip
    );

    let stored = ingest_archive_bytes(&paths, &bytes, ArchiveFormat::Zip, StripPrefix::Auto)
        .expect("extract zip");
    assert!(stored.path.join("SKILL.md").is_file());

    let expected = hash_tree(&stored.path).expect("hash");
    assert_eq!(expected, stored.tree_blake3);

    fs::set_permissions(&stored.path, fs::Permissions::from_mode(0o755)).expect("chmod dir");
    let skill_path = stored.path.join("SKILL.md");
    fs::set_permissions(&skill_path, fs::Permissions::from_mode(0o644)).expect("chmod file");
    fs::write(&skill_path, b"# Tampered\n").expect("tamper file");

    let err = verify_tree(&paths, &stored.tree_blake3).expect_err("tampered store must fail");
    assert!(matches!(
        err,
        StoreError::HashMismatch {
            path: _,
            expected: _,
            found: _,
        }
    ));
}

#[test]
fn rejects_traversal_absolute_hardlink_and_escaping_symlink() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_store(&temp);

    let traversal_tar = build_raw_tar_with_raw_header(b"../escape.txt", EntryType::Regular, None);
    let err = ingest_archive_bytes(
        &paths,
        &traversal_tar,
        ArchiveFormat::Tar,
        StripPrefix::Keep,
    )
    .expect_err("traversal must fail");
    assert!(matches!(
        err,
        StoreError::UnsafeArchiveEntry {
            entry: _,
            reason: _,
        }
    ));

    let abs_tar = build_raw_tar_with_raw_header(b"/etc/passwd", EntryType::Regular, None);
    let err = ingest_archive_bytes(&paths, &abs_tar, ArchiveFormat::Tar, StripPrefix::Keep)
        .expect_err("absolute path must fail");
    assert!(matches!(
        err,
        StoreError::UnsafeArchiveEntry {
            entry: _,
            reason: _,
        }
    ));

    let hardlink_tar = build_raw_tar_with_raw_header(b"a.txt", EntryType::Link, Some(b"b.txt"));
    let err = ingest_archive_bytes(&paths, &hardlink_tar, ArchiveFormat::Tar, StripPrefix::Keep)
        .expect_err("hardlink must fail");
    assert!(matches!(
        err,
        StoreError::UnsafeArchiveEntry {
            entry: _,
            reason: _,
        }
    ));

    let escape_link =
        build_raw_tar_with_raw_header(b"sub/link", EntryType::Symlink, Some(b"../../outside"));
    let err = ingest_archive_bytes(&paths, &escape_link, ArchiveFormat::Tar, StripPrefix::Keep)
        .expect_err("escaping symlink must fail");
    assert!(matches!(
        err,
        StoreError::UnsafeArchiveEntry {
            entry: _,
            reason: _,
        }
    ));

    assert!(
        is_dir_empty(&paths.staging_dir),
        "staging directory must stay clean after failed extracts"
    );
}

#[test]
fn concurrent_ingest_of_same_archive_is_safe() {
    let temp = TempDir::new().expect("tempdir");
    let paths = Arc::new(test_store(&temp));
    let archive = Arc::new(build_tar_gz(&[(
        "mod-1/mod.nu",
        b"export def answer [] { 42 }\n",
        0o644,
    )]));

    let handles: Vec<_> = (0..6)
        .map(|_| {
            let paths = Arc::clone(&paths);
            let archive = Arc::clone(&archive);
            thread::spawn(move || {
                ingest_archive_bytes(&paths, &archive, ArchiveFormat::TarGz, StripPrefix::Auto)
                    .expect("concurrent ingest succeeds")
            })
        })
        .collect();

    let hashes: Vec<String> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread join").tree_blake3)
        .collect();
    for hash in &hashes {
        assert_eq!(hash, &hashes[0]);
    }
    verify_tree(&paths, &hashes[0]).expect("final tree verifies");
}

fn is_dir_empty(dir: &Path) -> bool {
    fs::read_dir(dir)
        .map(|mut iter| iter.next().is_none())
        .unwrap_or(true)
}
