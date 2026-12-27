//! Unit tests for core `pm-store` ingest without archive features.

#[cfg(any(feature = "tar", feature = "zip"))]
use std::io::Cursor;

use ctl_fixture::suite;

#[cfg(any(feature = "tar", feature = "zip"))]
use super::extract_archive_reader;
#[cfg(not(feature = "zip"))]
use super::ingest_archive_file;
use super::{ArchiveFormat, StripPrefix, ingest_archive_bytes, ingest_directory};
use crate::StoreError;
use crate::paths::StorePaths;

#[test]
fn ingests_raw_file_and_directory_without_archive_codecs() {
    let suite = suite!();
    let root = suite.scenario("store-core-only");
    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );

    let raw = ingest_archive_bytes(
        &paths,
        b"hello\n",
        ArchiveFormat::RawFile,
        StripPrefix::Keep,
    )
    .expect("raw file ingest succeeds");
    assert!(raw.path.is_file());

    let src = root.dir("src");
    root.file("src/mod.nu", "export def hi [] { 1 }\n");
    let dir = ingest_directory(&paths, &src).expect("directory ingest succeeds");
    assert!(dir.path.is_dir());
}

#[cfg(not(feature = "zip"))]
#[test]
fn rejects_disabled_zip_codec_with_structured_error() {
    let suite = suite!();
    let root = suite.scenario("store-no-zip");
    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );

    let err = ingest_archive_bytes(&paths, b"PK\x03\x04", ArchiveFormat::Zip, StripPrefix::Auto)
        .expect_err("disabled zip format must fail");
    assert!(
        matches!(
            err,
            StoreError::UnsupportedArchiveFormat {
                format: "zip",
                feature: "zip"
            }
        ),
        "{err}"
    );

    let file_err = ingest_archive_file(
        &paths,
        &root.join("missing.zip"),
        ArchiveFormat::Zip,
        StripPrefix::Auto,
    )
    .expect_err("disabled zip file must fail before open");
    assert!(
        matches!(
            file_err,
            StoreError::UnsupportedArchiveFormat {
                format: "zip",
                feature: "zip"
            }
        ),
        "{file_err}"
    );
}

#[cfg(any(feature = "tar", feature = "zip"))]
#[test]
fn archive_reader_rejects_raw_file_format() {
    let suite = suite!();
    let root = suite.scenario("store-raw-reader");
    let stage = root.dir("stage");
    let err = extract_archive_reader(
        &stage,
        Cursor::new(b"plain"),
        ArchiveFormat::RawFile,
        StripPrefix::Keep,
    )
    .expect_err("raw file format is rejected by archive reader");
    assert!(
        matches!(err, StoreError::InvalidArchive { reason: _ }),
        "{err}"
    );
}
