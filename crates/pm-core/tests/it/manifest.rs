//! Tests for `pm.toml`, presets, custom roots, and sources.

use indoc::{formatdoc, indoc};
use pm_core::{CoreError, LayoutMode, LayoutRule, Manifest, PackageSource, presets};

#[test]
fn parses_builtin_and_custom_projections() {
    let raw = indoc! {r#"
        [settings]
        layout = "state"

        [projections.schemas]
        dir = "schemas"
        resource_prefix = "schema"
        env_var = "SCHEMA_DIRS"
        layout = "directory"

        [packages.vsh_nu]
        source = "packslip:github.com/example/nu-lib"
        version = "0.4.2"
        projection = "nu"
        mount = "vsh"

        [packages.api_schemas]
        source = "packslip:github.com/example/schemas"
        version = "1.0.0"
        projection = "schemas"
        mount = "api"
    "#};

    let manifest = Manifest::parse(raw).expect("valid manifest must parse");
    assert_eq!(manifest.settings.layout, LayoutMode::State);

    let registry = manifest.projection_registry().expect("registry builds");
    assert_eq!(registry.get("nu"), Some(&presets::nu()));
    assert_eq!(registry.get("kiban"), Some(&presets::kiban()));
    assert_eq!(registry.get("skills"), Some(&presets::skills()));
    assert_eq!(registry.get("assets"), Some(&presets::assets()));

    let schemas = registry.get("schemas").expect("custom schemas projection");
    assert_eq!(schemas.dir, "schemas");
    assert_eq!(schemas.resource_prefix.as_deref(), Some("schema"));
    assert_eq!(schemas.env_var.as_deref(), Some("SCHEMA_DIRS"));
    assert_eq!(schemas.layout, LayoutRule::Directory);
}

#[test]
fn parses_structured_layout_rules() {
    let raw = indoc! {r#"
        [projections.prompts]
        dir = "prompts"
        layout = { kind = "directory-with", required = ["PROMPT.md"] }

        [packages.release_prompt]
        source = "packslip:github.com/example/prompts"
        version = "0.1.0"
        projection = "prompts"
    "#};

    let manifest = Manifest::parse(raw).expect("structured layout must parse");
    let registry = manifest.projection_registry().expect("registry");
    let prompts = registry.get("prompts").expect("prompts projection");
    assert_eq!(
        prompts.layout,
        LayoutRule::DirectoryWith {
            required: vec!["PROMPT.md".to_owned()],
        }
    );
}

#[test]
fn rejects_unknown_manifest_fields() {
    let raw = indoc! {r#"
        [packages.vsh_nu]
        source = "packslip:github.com/example/nu-lib"
        version = "0.1.0"
        projection = "nu"
        typo_key = true
    "#};

    let err = Manifest::parse(raw).expect_err("unknown field must fail");
    assert!(matches!(err, CoreError::ManifestParse(_)));
}

#[test]
fn rejects_unknown_projection() {
    let raw = indoc! {r#"
        [packages.custom_item]
        source = "packslip:github.com/example/assets"
        version = "1.0.0"
        projection = "undeclared"
    "#};

    let err = Manifest::parse(raw).expect_err("undeclared projection must fail");
    assert!(matches!(
        err,
        CoreError::UnknownProjection {
            package: _,
            ref projection,
        } if projection == "undeclared"
    ));
}

#[test]
fn rejects_traversal_and_absolute_mounts() {
    for bad_mount in ["../outside", "/abs/path", "nested/../escape", "a\\b", ""] {
        let raw = formatdoc! {r#"
            [packages.vsh_nu]
            source = "packslip:github.com/example/nu-lib"
            version = "0.1.0"
            projection = "nu"
            mount = "{bad_mount}"
        "#};
        let err = Manifest::parse(&raw).expect_err("unsafe mount must fail");
        assert!(
            matches!(
                err,
                CoreError::InvalidRelativePath {
                    package: _,
                    field: "mount",
                    path: _,
                    reason: _,
                }
            ),
            "unexpected error for mount '{bad_mount}': {err}"
        );
    }
}

#[test]
fn rejects_duplicate_mount_in_same_projection() {
    let raw = indoc! {r#"
        [packages.first_lib]
        source = "packslip:github.com/example/first"
        version = "1.0.0"
        projection = "nu"
        mount = "shared"

        [packages.second_lib]
        source = "packslip:github.com/example/second"
        version = "1.0.0"
        projection = "nu"
        mount = "shared"
    "#};

    let err = Manifest::parse(raw).expect_err("duplicate mount must fail");
    assert!(matches!(
        err,
        CoreError::MountConflict {
            ref projection,
            ref mount,
            first: _,
            second: _,
        } if projection == "nu" && mount == "shared"
    ));
}

#[test]
fn allows_same_mount_in_different_projections() {
    let raw = indoc! {r#"
        [packages.kiban_skill]
        source = "packslip:github.com/example/kiban"
        version = "0.2.0"
        projection = "skills"
        mount = "kiban"

        [packages.kiban_pack]
        source = "packslip:github.com/example/kiban"
        version = "0.2.0"
        projection = "kiban"
        mount = "kiban"
    "#};

    let manifest = Manifest::parse(raw).expect("different projections may share mount name");
    assert_eq!(manifest.packages.len(), 2);
}

#[test]
fn parses_packslip_oci_and_git_sources() {
    let packslip =
        PackageSource::parse("pkg", "packslip:github.com/example/repo").expect("packslip source");
    assert_eq!(
        packslip.as_canonical_string(),
        "packslip:github.com/example/repo"
    );

    let digest = format!("sha256:{}", "a".repeat(64));
    let oci_raw = format!("oci:ghcr.io/example/pack@{digest}");
    let oci = PackageSource::parse("pkg", &oci_raw).expect("oci source");
    assert_eq!(oci.as_canonical_string(), oci_raw);

    let git =
        PackageSource::parse("pkg", "git:https://github.com/example/repo.git").expect("git source");
    assert_eq!(
        git.as_canonical_string(),
        "git:https://github.com/example/repo.git"
    );

    let bad = PackageSource::parse("pkg", "http://example.com/archive.tar.gz")
        .expect_err("http scheme must be rejected");
    assert!(matches!(
        bad,
        CoreError::InvalidSource {
            package: _,
            source_spec: _,
            reason: _,
        }
    ));
}
