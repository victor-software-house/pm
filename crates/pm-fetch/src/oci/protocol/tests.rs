//! Tests for OCI layers, index picks, and auth URLs.

use std::collections::HashMap;
use std::str::FromStr as _;

use oci_spec::image::{Arch, Descriptor, Digest, MediaType, Os, Platform};
use pm_store::ArchiveFormat;
use rstest::rstest;

use super::{
    detect_oci_layer_format, encode_basic_header, is_basic_challenge, parse_bearer_challenge_url,
    select_index_entry, url_authority,
};
use crate::oci::{OciTransport, RegistryCredential};

fn make_descriptor(media: &str, title: Option<&str>, os: Option<Os>) -> Descriptor {
    let digest =
        Digest::from_str("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("digest");
    let mut desc = Descriptor::new(MediaType::Other(media.to_owned()), 10_u64, digest);
    if let Some(name) = title {
        let mut ann = HashMap::new();
        ann.insert("org.opencontainers.image.title".to_owned(), name.to_owned());
        desc.set_annotations(Some(ann));
    }
    if let Some(os_val) = os {
        let mut plat = Platform::default();
        plat.set_os(os_val);
        plat.set_architecture(Arch::Other("unknown".to_owned()));
        desc.set_platform(Some(plat));
    }
    desc
}

#[rstest]
#[case::tar_gzip(
    "application/vnd.oci.image.layer.v1.tar+gzip",
    None,
    ArchiveFormat::TarGz
)]
#[case::tar_zstd(
    "application/vnd.oci.image.layer.v1.tar+zstd",
    None,
    ArchiveFormat::TarZst
)]
#[case::tar_xz(
    "application/vnd.oci.image.layer.v1.tar+xz",
    None,
    ArchiveFormat::TarXz
)]
#[case::tar("application/x-tar", None, ArchiveFormat::Tar)]
#[case::zip("application/zip", None, ArchiveFormat::Zip)]
#[case::title_fallback("application/octet-stream", Some("pkg.tar.zst"), ArchiveFormat::TarZst)]
fn detects_layer_formats_from_media_type_and_title(
    #[case] media: &str,
    #[case] title: Option<&str>,
    #[case] expected: ArchiveFormat,
) {
    let desc = make_descriptor(media, title, None);
    assert_eq!(detect_oci_layer_format(&desc, b""), expected);
}

#[test]
fn selects_unknown_platform_or_single_index_entry() {
    let linux = make_descriptor(
        "application/vnd.oci.image.manifest.v1+json",
        None,
        Some(Os::Linux),
    );
    let unknown = make_descriptor(
        "application/vnd.oci.image.manifest.v1+json",
        None,
        Some(Os::Other("unknown".to_owned())),
    );
    assert!(select_index_entry(&[linux.clone(), unknown]).is_some());
    assert!(select_index_entry(&[linux]).is_some());
    assert!(select_index_entry(&[]).is_none());
}

#[test]
fn parses_auth_helpers_and_rejects_unsafe_bearer_realm() {
    assert!(is_basic_challenge(r#"Basic realm="reg""#));
    assert!(is_basic_challenge(r#"basic realm="reg""#));
    assert!(!is_basic_challenge(
        r#"Bearer realm="https://ghcr.io/token""#
    ));

    assert_eq!(
        url_authority("https://user:pass@GHCR.IO:443/v2/org/pkg"),
        Some("ghcr.io:443".to_owned())
    );
    assert_eq!(
        parse_bearer_challenge_url(
            r#"Bearer realm="http://evil.example/token",service="ghcr.io""#,
            OciTransport::HttpsOnly,
        ),
        None
    );
    assert_eq!(
        parse_bearer_challenge_url(
            r#"Bearer realm="https://ghcr.io/token?foo=1",service="ghcr.io",scope="repository:o/p:pull""#,
            OciTransport::HttpsOnly,
        ),
        Some("https://ghcr.io/token?foo=1&service=ghcr.io&scope=repository:o/p:pull".to_owned())
    );

    let tok_cred = RegistryCredential::IdentityToken("tok".to_owned());
    assert_eq!(format!("{tok_cred:?}"), r#"IdentityToken("<redacted>")"#);
    assert!(encode_basic_header(&tok_cred).starts_with("Basic "));

    let user_cred = RegistryCredential::UsernamePassword {
        username: "u".to_owned(),
        password: "p".to_owned(),
    };
    assert_eq!(
        format!("{user_cred:?}"),
        r#"UsernamePassword { username: "u", password: "<redacted>" }"#
    );
    assert!(encode_basic_header(&user_cred).starts_with("Basic "));
    assert_eq!(
        url_authority("http://localhost:5000/v2/a"),
        Some("localhost:5000".to_owned())
    );
    assert_eq!(url_authority("not-a-url"), None);
    assert_eq!(
        url_authority("https://ghcr.io/v2/a"),
        Some("ghcr.io".to_owned())
    );
    assert_eq!(
        parse_bearer_challenge_url(r#"Bearer service="s""#, OciTransport::HttpsOnly),
        None
    );
    assert_eq!(
        parse_bearer_challenge_url(
            r#"Bearer realm="http://127.0.0.1:5000/token""#,
            OciTransport::AllowHttpForLoopback,
        ),
        Some("http://127.0.0.1:5000/token".to_owned())
    );
    assert_eq!(
        parse_bearer_challenge_url(
            r#"Bearer realm="http://evil.example/token""#,
            OciTransport::AllowHttpForLoopback,
        ),
        None
    );
}
