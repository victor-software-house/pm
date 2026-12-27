//! Tests for safe archive extract, read-only modes, locks, and hash checks.

use std::fs::{self, Permissions};
use std::io::{self, Cursor, Error as IoError, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use ctl_fixture::{Root, suite};
use flate2::Compression;
use flate2::write::GzEncoder;
use indoc::indoc;
use pm_store::{
    ArchiveFormat, CommitOutcome, StoreError, StorePaths, StripPrefix, hash_tree,
    ingest_archive_bytes, verify_tree,
};
use tar::{Builder, EntryType, Header};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn test_store(root: &Root<'_>) -> StorePaths {
    StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    )
}

fn tamper_store_file(dir: &Path, rel: &str, body: &[u8]) -> io::Result<()> {
    fs::set_permissions(dir, Permissions::from_mode(0o755))?;
    let path = dir.join(rel);
    fs::set_permissions(&path, Permissions::from_mode(0o644))?;
    fs::write(&path, body)
}

fn build_tar_gz(files: &[(&str, &[u8], u32)]) -> io::Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = Builder::new(encoder);
    for (name, bytes, mode) in files {
        let mut header = Header::new_gnu();
        let len = u64::try_from(bytes.len()).map_err(IoError::other)?;
        header.set_size(len);
        header.set_mode(*mode);
        header.set_cksum();
        builder.append_data(&mut header, *name, *bytes)?;
    }
    builder.into_inner()?.finish()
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
    let suite = suite!();
    let root = suite.scenario("tar-gz");
    let paths = test_store(&root);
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
    ])
    .expect("build tar.gz");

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
    let suite = suite!();
    let root = suite.scenario("zip");
    let paths = test_store(&root);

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

    tamper_store_file(&stored.path, "SKILL.md", b"# Tampered\n").expect("tamper file");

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
    let suite = suite!();
    let root = suite.scenario("unsafe");
    let paths = test_store(&root);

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
        is_dir_empty(&paths.staging),
        "staging directory must stay clean after failed extracts"
    );
}

#[test]
fn concurrent_ingest_of_same_archive_is_safe() {
    let suite = suite!();
    let root = suite.scenario("concurrent");
    let paths = Arc::new(test_store(&root));
    let archive = Arc::new(
        build_tar_gz(&[("mod-1/mod.nu", b"export def answer [] { 42 }\n", 0o644)])
            .expect("build tar.gz"),
    );

    let mut handles = Vec::with_capacity(6);
    for _ in 0..6 {
        let paths = Arc::clone(&paths);
        let archive = Arc::clone(&archive);
        handles.push(thread::spawn(move || {
            ingest_archive_bytes(&paths, &archive, ArchiveFormat::TarGz, StripPrefix::Auto)
                .expect("concurrent ingest succeeds")
        }));
    }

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
    fs::read_dir(dir).map_or(true, |mut iter| iter.next().is_none())
}

fn wrap_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    assert!(
        payload.len() < (1 << 20),
        "raw zstd block fits in 1 MiB window"
    );
    let len = u32::try_from(payload.len()).unwrap_or(0);
    let block_header = (len << 3) | 1;
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x50]);
    out.extend_from_slice(&block_header.to_le_bytes()[..3]);
    out.extend_from_slice(payload);
    out
}

#[rstest::rstest]
#[case::tar_zst_ext("pkg.tar.zst", &[], ArchiveFormat::TarZst)]
#[case::tzst_ext("pkg.tzst", &[], ArchiveFormat::TarZst)]
#[case::zstd_magic("blob", &[0x28, 0xb5, 0x2f, 0xfd], ArchiveFormat::TarZst)]
#[case::tar_xz_ext("pkg.tar.xz", &[], ArchiveFormat::TarXz)]
#[case::txz_ext("pkg.txz", &[], ArchiveFormat::TarXz)]
#[case::xz_magic("blob", &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], ArchiveFormat::TarXz)]
#[case::tar_gz_ext("pkg.tar.gz", &[], ArchiveFormat::TarGz)]
#[case::tgz_ext("pkg.tgz", &[], ArchiveFormat::TarGz)]
#[case::gzip_magic("blob", &[0x1f, 0x8b], ArchiveFormat::TarGz)]
#[case::tar_ext("pkg.tar", &[], ArchiveFormat::Tar)]
#[case::zip_ext("pkg.zip", &[], ArchiveFormat::Zip)]
#[case::raw_fallback("notes.txt", b"plain", ArchiveFormat::RawFile)]
fn detects_archive_formats(
    #[case] name: &str,
    #[case] head: &[u8],
    #[case] expected: ArchiveFormat,
) {
    assert_eq!(ArchiveFormat::detect(name, head), expected);
}

#[test]
fn extracts_tar_zst_and_tar_xz_archives() {
    let suite = suite!();
    let scenario = suite.scenario("archives");
    let paths = test_store(&scenario);

    let mut tar_buf = Builder::new(Vec::new());
    let content = b"zstd ok\n";
    let mut header = Header::new_gnu();
    header.set_size(u64::try_from(content.len()).expect("len"));
    header.set_mode(0o644);
    header.set_cksum();
    tar_buf
        .append_data(&mut header, "pkg/hello.txt", &content[..])
        .expect("append zstd entry");
    let raw_tar = tar_buf.into_inner().expect("finish tar");
    let zstd_archive = wrap_zstd_raw_frame(&raw_tar);

    let zstd_tree = ingest_archive_bytes(
        &paths,
        &zstd_archive,
        ArchiveFormat::TarZst,
        StripPrefix::Auto,
    )
    .expect("extract tar.zst");
    insta::assert_snapshot!(
        fs::read_to_string(zstd_tree.path.join("hello.txt")).expect("read zstd file"),
        @"zstd ok"
    );

    let xz_bytes = ctl_fixture::fixture!("sample.tar.xz").bytes();
    let xz_tree = ingest_archive_bytes(&paths, &xz_bytes, ArchiveFormat::TarXz, StripPrefix::Auto)
        .expect("extract tar.xz");
    insta::assert_snapshot!(
        fs::read_to_string(xz_tree.path.join("hello.txt")).expect("read xz file"),
        @"xz ok"
    );
}
