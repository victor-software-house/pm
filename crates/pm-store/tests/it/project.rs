//! Tests for symlink roots, layout rules, atomic swap, and store cleanup.

use std::fs;
use std::io::{self, Write as _};

use flate2::Compression;
use flate2::write::GzEncoder;
use pm_core::{LayoutRule, Projection, presets};
use pm_store::{
    ArchiveFormat, GcMode, ProjectionMount, RootPlacement, StoreError, StorePaths, StripPrefix,
    ingest_archive_bytes, materialize_root, store_gc, store_status,
};
use tar::{Builder, Header};
use tempfile::TempDir;

fn test_store(temp: &TempDir) -> StorePaths {
    StorePaths::from_roots(
        &temp.path().join("data"),
        &temp.path().join("state"),
        &temp.path().join("config"),
    )
}

fn build_tar_gz(files: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = Builder::new(encoder);
    for (name, bytes) in files {
        let mut header = Header::new_gnu();
        let len = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        header.set_size(len);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, *name, *bytes)?;
    }
    let mut gz = builder.into_inner()?;
    gz.flush()?;
    gz.finish()
}

#[test]
fn projects_symlinks_only_and_exports_custom_env_vars() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_store(&temp);

    let nu_tar =
        build_tar_gz(&[("vsh-0.1/mod.nu", b"export def ok [] { true }\n")]).expect("build nu tar");
    let nu_tree = ingest_archive_bytes(&paths, &nu_tar, ArchiveFormat::TarGz, StripPrefix::Auto)
        .expect("nu store");

    let schema_tar = build_tar_gz(&[("schemas-1.0/v1.json", b"{}\n")]).expect("build schema tar");
    let schema_tree =
        ingest_archive_bytes(&paths, &schema_tar, ArchiveFormat::TarGz, StripPrefix::Auto)
            .expect("schema store");

    let custom_proj = Projection {
        name: "schemas".to_owned(),
        dir: "schemas".to_owned(),
        resource_prefix: Some("schema".to_owned()),
        env_var: Some("SCHEMA_DIRS".to_owned()),
        env_mode: pm_core::EnvMode::Set,
        layout: LayoutRule::Directory,
    };

    let manifest_path = temp.path().join("proj").join("pm.toml");
    fs::create_dir_all(manifest_path.parent().expect("parent")).expect("mkdir");
    fs::write(&manifest_path, b"").expect("touch manifest");

    let mounts = vec![
        ProjectionMount {
            projection: presets::nu(),
            mount: "vsh".to_owned(),
            tree_blake3: nu_tree.tree_blake3,
            subpath: None,
        },
        ProjectionMount {
            projection: custom_proj,
            mount: "api".to_owned(),
            tree_blake3: schema_tree.tree_blake3,
            subpath: None,
        },
    ];

    let materialized = materialize_root(&paths, &RootPlacement::State { manifest_path }, &mounts)
        .expect("materialize root");

    assert_eq!(
        materialized.env_vars.get("NU_LIB_DIRS"),
        Some(&materialized.root_dir.join("nu"))
    );
    assert_eq!(
        materialized.env_vars.get("SCHEMA_DIRS"),
        Some(&materialized.root_dir.join("schemas"))
    );
    assert!(!materialized.env_vars.contains_key("KIBAN_PACKS_DIR"));

    for link in &materialized.links {
        let meta = fs::symlink_metadata(&link.link_path).expect("link meta");
        assert!(meta.file_type().is_symlink(), "mount must be a symlink");
        assert!(
            link.target_path
                .starts_with(fs::canonicalize(&paths.store).expect("store"))
        );
    }
}

#[test]
fn enforces_layout_rules_on_projection() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_store(&temp);

    let bad_skill_tar =
        build_tar_gz(&[("bad-skill/README.md", b"# Missing SKILL.md\n")]).expect("build skill tar");
    let bad_tree = ingest_archive_bytes(
        &paths,
        &bad_skill_tar,
        ArchiveFormat::TarGz,
        StripPrefix::Auto,
    )
    .expect("ingest");

    let project_dir = temp.path().join("repo");
    fs::create_dir_all(&project_dir).expect("mkdir");

    let err = materialize_root(
        &paths,
        &RootPlacement::Local {
            project_root: project_dir,
        },
        &[ProjectionMount {
            projection: presets::skills(),
            mount: "broken".to_owned(),
            tree_blake3: bad_tree.tree_blake3,
            subpath: None,
        }],
    )
    .expect_err("missing SKILL.md must fail layout check");

    assert!(matches!(
        err,
        StoreError::LayoutViolation {
            mount: _,
            path: _,
            reason: _,
        }
    ));
}

#[test]
fn atomic_swap_and_gc_dry_run_and_apply() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_store(&temp);

    let v1_tar =
        build_tar_gz(&[("mod-v1/mod.nu", b"export def ver [] { 1 }\n")]).expect("build v1 tar");
    let v2_tar =
        build_tar_gz(&[("mod-v2/mod.nu", b"export def ver [] { 2 }\n")]).expect("build v2 tar");
    let v1 =
        ingest_archive_bytes(&paths, &v1_tar, ArchiveFormat::TarGz, StripPrefix::Auto).expect("v1");
    let v2 =
        ingest_archive_bytes(&paths, &v2_tar, ArchiveFormat::TarGz, StripPrefix::Auto).expect("v2");

    let project_dir = temp.path().join("workspace");
    fs::create_dir_all(&project_dir).expect("mkdir");
    let placement = RootPlacement::Local {
        project_root: project_dir,
    };

    materialize_root(
        &paths,
        &placement,
        &[ProjectionMount {
            projection: presets::nu(),
            mount: "demo".to_owned(),
            tree_blake3: v1.tree_blake3.clone(),
            subpath: None,
        }],
    )
    .expect("sync v1");

    let root = materialize_root(
        &paths,
        &placement,
        &[ProjectionMount {
            projection: presets::nu(),
            mount: "demo".to_owned(),
            tree_blake3: v2.tree_blake3.clone(),
            subpath: None,
        }],
    )
    .expect("swap to v2");

    let content = fs::read_to_string(root.root_dir.join("nu/demo/mod.nu")).expect("read mod.nu");
    assert!(content.contains('2'));

    let status = store_status(&paths).expect("status");
    assert_eq!(status.tree_count, 2);
    assert_eq!(status.live_tree_count, 1);
    assert_eq!(status.unreferenced_tree_count, 1);

    let dry = store_gc(&paths, GcMode::DryRun).expect("dry gc");
    assert_eq!(dry.removed_trees, vec![v1.tree_blake3.clone()]);
    assert!(paths.tree_path(&v1.tree_blake3).exists());

    let applied = store_gc(&paths, GcMode::Apply).expect("apply gc");
    assert_eq!(applied.removed_trees, vec![v1.tree_blake3.clone()]);
    assert!(!paths.tree_path(&v1.tree_blake3).exists());
    assert!(paths.tree_path(&v2.tree_blake3).exists());
}
