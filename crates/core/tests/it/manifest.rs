//! Tests for `pm.toml`, presets, custom roots, and sources.

use std::fmt::Write as _;

use indoc::{formatdoc, indoc};
use pm_core::{CoreError, EnvMode, LayoutMode, LayoutRule, Manifest, PackageSource, presets};
use rstest::rstest;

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

#[rstest]
#[case::parent("../outside")]
#[case::absolute("/abs/path")]
#[case::nested_parent("nested/../escape")]
#[case::backslash("a\\b")]
#[case::empty("")]
fn rejects_traversal_and_absolute_mounts(#[case] bad_mount: &str) {
    let raw = formatdoc! {r#"
        [packages.vsh_nu]
        source = "packslip:github.com/example/nu-lib"
        version = "0.1.0"
        projection = "nu"
        mount = '{bad_mount}'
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

    let domain = PackageSource::parse("pkg", "packslip:mise.jdx.dev").expect("bare host packslip");
    assert_eq!(domain.as_canonical_string(), "packslip:mise.jdx.dev");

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

#[test]
fn validates_packslip_fingerprint_and_pubkey_pins() {
    let valid_fp = indoc! {r#"
        [packages.mise]
        source = "packslip:mise.jdx.dev"
        version = "2026.1.0"
        projection = "skills"
        fingerprint = "ps1_snirenkjwr7m5ozgcufameodnm"
    "#};
    let manifest = Manifest::parse(valid_fp).expect("valid fingerprint parses");
    assert_eq!(
        manifest.packages["mise"].fingerprint.as_deref(),
        Some("ps1_snirenkjwr7m5ozgcufameodnm")
    );

    let both = indoc! {r#"
        [packages.mise]
        source = "packslip:mise.jdx.dev"
        version = "2026.1.0"
        projection = "skills"
        fingerprint = "ps1_snirenkjwr7m5ozgcufameodnm"
        pubkey = "RWQf6LRCGA9i53mlYecO4KsT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
    "#};
    assert!(matches!(
        Manifest::parse(both).expect_err("both pins must fail"),
        CoreError::InvalidPin {
            package: _,
            reason: _,
        }
    ));

    let bad_fp = indoc! {r#"
        [packages.mise]
        source = "packslip:mise.jdx.dev"
        version = "2026.1.0"
        projection = "skills"
        fingerprint = "not_a_fingerprint"
    "#};
    assert!(matches!(
        Manifest::parse(bad_fp).expect_err("bad fingerprint must fail"),
        CoreError::InvalidPin {
            package: _,
            reason: _,
        }
    ));
}

#[rstest::rstest]
#[case::literal_prefix(r#""https://github.com/org/" = "https://mirror.example/gh/""#)]
#[case::regex_capture(r#"'regex:^https://ghcr\.io/(v2/org/.*)$' = "https://mirror.example/$1""#)]
fn accepts_valid_url_replacements(#[case] entry: &str) {
    let raw = formatdoc! {r"
        [settings.url_replacements]
        {entry}
    "};
    let manifest = Manifest::parse(&raw).expect("valid url_replacements parses");
    assert_eq!(manifest.settings.url_replacements.len(), 1);
}

#[rstest::rstest]
#[case::empty_key(
    r#""" = "https://mirror.example/""#,
    "invalid mirror mapping '' -> 'https://mirror.example/': url_replacements key must not be empty"
)]
#[case::empty_regex(
    r#""regex:   " = "https://mirror.example/""#,
    "invalid mirror mapping 'regex:   ' -> 'https://mirror.example/': regex url_replacements pattern must not be empty"
)]
#[case::invalid_regex(
    r#""regex:[unclosed" = "https://mirror.example/""#,
    "invalid mirror mapping 'regex:[unclosed' -> 'https://mirror.example/': invalid url_replacements regex: non-empty character class has no closing bracket"
)]
fn rejects_invalid_url_replacements(#[case] entry: &str, #[case] expected: &str) {
    let raw = formatdoc! {r"
        [settings.url_replacements]
        {entry}
    "};
    let err = Manifest::parse(&raw).expect_err("invalid url_replacements must fail");
    assert_eq!(err.to_string(), expected);
}

#[test]
fn snapshots_empty_url_replacement_error() {
    let raw = indoc! {r#"
        [settings.url_replacements]
        "" = "https://mirror.example/"
    "#};
    let err = Manifest::parse(raw).expect_err("empty key must fail");
    insta::assert_snapshot!(
        err.to_string(),
        @"invalid mirror mapping '' -> 'https://mirror.example/': url_replacements key must not be empty"
    );
}

#[rstest::rstest]
#[case::nu(presets::nu(), EnvMode::Append)]
#[case::kiban(presets::kiban(), EnvMode::Set)]
#[case::skills(presets::skills(), EnvMode::Set)]
#[case::assets(presets::assets(), EnvMode::Set)]
fn builtin_presets_declare_expected_env_mode(
    #[case] projection: pm_core::Projection,
    #[case] expected: EnvMode,
) {
    assert_eq!(projection.env_mode, expected);
}

#[rstest::rstest]
#[case::default_set("", EnvMode::Set)]
#[case::explicit_set(r#"env_mode = "set""#, EnvMode::Set)]
#[case::append(r#"env_mode = "append""#, EnvMode::Append)]
#[case::prepend(r#"env_mode = "prepend""#, EnvMode::Prepend)]
fn parses_and_roundtrips_custom_projection_env_mode(
    #[case] env_mode_line: &str,
    #[case] expected: EnvMode,
) {
    let raw = formatdoc! {r#"
        [projections.schemas]
        dir = "schemas"
        env_var = "SCHEMA_DIRS"
        {env_mode_line}
    "#};
    let manifest = Manifest::parse(&raw).expect("custom env_mode parses");
    let registry = manifest
        .projection_registry()
        .expect("projection registry builds");
    let proj = registry.get("schemas").expect("schemas projection exists");
    assert_eq!(proj.env_mode, expected);

    let encoded = manifest.to_toml_string().expect("manifest re-encodes");
    let reparsed = Manifest::parse(&encoded).expect("re-encoded manifest parses");
    assert_eq!(reparsed.projections["schemas"].env_mode, expected);
}

#[cfg(feature = "toml")]
#[test]
fn parses_toml_manifest_with_ctl_input() {
    let raw = indoc! {r#"
        [packages.demo]
        source = "packslip:github.com/example/demo"
        version = "1.0.0"
        projection = "nu"
    "#};
    let manifest = Manifest::parse_toml(raw).expect("toml parses via ctl-input");
    assert_eq!(manifest.packages["demo"].version.as_deref(), Some("1.0.0"));

    let err = Manifest::parse_toml(indoc! {r"
        [packages.demo]
        unknown_key = 1
    "})
    .expect_err("unknown key fails");
    assert!(
        matches!(
            err,
            CoreError::ManifestInput {
                format: "toml",
                detail: _,
            }
        ),
        "{err}"
    );
}

#[cfg(feature = "yaml")]
#[test]
fn parses_yaml_manifest_with_ctl_input() {
    let raw = indoc! {r"
        packages:
          demo:
            source: packslip:github.com/example/demo
            version: 1.0.0
            projection: nu
    "};
    let manifest = Manifest::parse_yaml(raw).expect("yaml parses via ctl-input");
    assert_eq!(manifest.packages["demo"].version.as_deref(), Some("1.0.0"));

    let err = Manifest::parse_yaml(indoc! {r"
        packages:
          demo:
            bad_key: true
    "})
    .expect_err("unknown yaml key fails");
    assert!(
        matches!(
            err,
            CoreError::ManifestInput {
                format: "yaml",
                detail: _,
            }
        ),
        "{err}"
    );
}

#[cfg(feature = "json")]
#[test]
fn parses_json_manifest_with_ctl_input() {
    let raw = indoc! {r#"
        {
          "packages": {
            "demo": {
              "source": "packslip:github.com/example/demo",
              "version": "1.0.0",
              "projection": "nu"
            }
          }
        }
    "#};
    let manifest = Manifest::parse_json(raw).expect("json parses via ctl-input");
    assert_eq!(manifest.packages["demo"].version.as_deref(), Some("1.0.0"));

    let err = Manifest::parse_json(r#"{"packages":{"demo":{"bad_key":1}}}"#)
        .expect_err("unknown json key fails");
    assert!(
        matches!(
            err,
            CoreError::ManifestInput {
                format: "json",
                detail: _,
            }
        ),
        "{err}"
    );
}

#[test]
fn bok_builders_enums_and_toml_presets_roundtrip() {
    use std::str::FromStr as _;

    use pm_core::{LayoutMode, PackageSpec, Projection, Settings};

    assert_eq!(LayoutMode::State.as_str(), "state");
    assert_eq!(LayoutMode::Local.as_str(), "local");
    assert_eq!(LayoutMode::from_str("local"), Ok(LayoutMode::Local));
    assert_eq!(EnvMode::Append.as_str(), "append");
    assert_eq!(EnvMode::from_str("prepend"), Ok(EnvMode::Prepend));

    let settings = Settings::default()
        .with_layout(LayoutMode::Local)
        .with_mirrors([("https://github.com/org/", "https://mirror.example/gh/")]);
    assert_eq!(settings.layout, LayoutMode::Local);
    assert_eq!(settings.mirrors.len(), 1);

    let spec = PackageSpec::builder()
        .source("packslip:github.com/example/demo")
        .version("1.2.3")
        .projection("nu")
        .mount("demo")
        .build()
        .with_strip_prefix(Some(false));
    assert!(!spec.should_strip_prefix());
    assert_eq!(spec.effective_mount("fallback"), "demo");

    let custom = Projection::builder()
        .name("schemas")
        .dir("schemas")
        .env_var("PM_SCHEMAS_DIR")
        .env_mode(EnvMode::Prepend)
        .build();
    assert_eq!(custom.env_mode, EnvMode::Prepend);

    let builtins = presets::builtins();
    let names: Vec<&str> = builtins.iter().map(|proj| proj.name.as_str()).collect();
    assert_eq!(names, vec!["nu", "kiban", "skills", "assets"]);
}

#[rstest]
#[case::oci_with_rev(
    "oci:ghcr.io/example/pack@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    &[r#"rev = "deadbeef""#],
    "not 'rev'"
)]
#[case::oci_with_fingerprint(
    "oci:ghcr.io/example/pack@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    &[r#"fingerprint = "ps1_aaaaaaaaaaaaaaaaaaaaaaaaaa""#],
    "does not accept 'fingerprint' or 'pubkey'"
)]
#[case::git_with_empty_rev(
    "git:https://github.com/example/pack.git",
    &[r#"rev = "   ""#],
    "must not be empty"
)]
#[case::packslip_with_empty_version(
    "packslip:github.com/example/pack",
    &[r#"version = "   ""#],
    "must not be empty"
)]
#[case::git_with_fingerprint(
    "git:https://github.com/example/pack.git",
    &[
        r#"rev = "0123456789abcdef0123456789abcdef01234567""#,
        r#"fingerprint = "ps1_aaaaaaaaaaaaaaaaaaaaaaaaaa""#,
    ],
    "does not accept 'fingerprint' or 'pubkey'"
)]
fn rejects_invalid_oci_and_git_source_pins(
    #[case] source: &str,
    #[case] extra: &[&str],
    #[case] expected: &str,
) {
    let mut raw = formatdoc! {r#"
        [packages.demo]
        source = "{source}"
        projection = "nu"
    "#};
    for line in extra {
        raw.push_str(line);
        raw.push('\n');
    }
    let err = Manifest::parse(&raw).expect_err("invalid pin must be rejected");
    assert!(
        matches!(err, CoreError::InvalidPin { ref package, ref reason } if package == "demo" && reason.contains(expected)),
        "expected InvalidPin containing {expected:?}, got: {err}"
    );
}

#[rstest]
#[case::packslip_omitted_version("packslip:github.com/example/pack", None, None)]
#[case::packslip_latest_version("packslip:github.com/example/pack", Some("latest"), None)]
#[case::packslip_latest_uppercase("packslip:github.com/example/pack", Some("LATEST"), None)]
#[case::git_omitted_rev("git:https://github.com/example/pack.git", None, None)]
fn accepts_floating_packslip_and_git_pins(
    #[case] source: &str,
    #[case] version: Option<&str>,
    #[case] rev: Option<&str>,
) {
    let mut raw = formatdoc! {r#"
        [packages.demo]
        source = "{source}"
        projection = "nu"
    "#};
    if let Some(ver) = version {
        let _ = writeln!(raw, r#"version = "{ver}""#);
    }
    if let Some(r) = rev {
        let _ = writeln!(raw, r#"rev = "{r}""#);
    }
    let manifest = Manifest::parse(&raw).expect("floating pin must parse");
    let pkg = manifest.packages.get("demo").expect("demo present");
    assert_eq!(pkg.version.as_deref(), version);
    assert_eq!(pkg.rev.as_deref(), rev);
}
