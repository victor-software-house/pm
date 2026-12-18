//! Tests for `pm-fetch` packslip, OCI, and Git fetchers.

mod git;
mod http_auth;
mod oci;
mod packslip_source;

use std::collections::BTreeMap;
use std::io::{self, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use ctl_fixture::Root;
use packslip::dsse::{Envelope, IN_TOTO_PAYLOAD_TYPE};
use packslip::minisign::SecretKey;
use packslip::sigstore::key_hint;
use pm_fetch::{FetchError, HttpResponse, HttpTransport};
use pm_store::{FsStore, StorePaths};
use serde_json::{Value, json};
use tempfile::TempDir;

pub(crate) fn test_store(temp: &TempDir) -> (StorePaths, FsStore) {
    let paths = StorePaths::from_roots(
        &temp.path().join("data"),
        &temp.path().join("state"),
        &temp.path().join("config"),
    );
    let store = FsStore::new(paths.clone());
    (paths, store)
}

pub(crate) fn test_store_in(root: &Root<'_>) -> (StorePaths, FsStore) {
    let paths = StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    );
    let store = FsStore::new(paths.clone());
    (paths, store)
}

/// Pure in-memory [`HttpTransport`] proving protocol code works without TCP.
pub(crate) struct InMemoryTransport {
    routes: BTreeMap<String, MockResponse>,
}

impl InMemoryTransport {
    pub(crate) fn new(routes: impl IntoIterator<Item = (String, MockResponse)>) -> Self {
        Self {
            routes: routes.into_iter().collect(),
        }
    }
}

impl HttpTransport for InMemoryTransport {
    fn get(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        let Some(resp) = self.routes.get(url) else {
            return Ok(HttpResponse {
                status: 404,
                headers: BTreeMap::new(),
                body: Vec::new(),
            });
        };
        let actual = u64::try_from(resp.body.len()).unwrap_or(u64::MAX);
        if actual > max_bytes {
            return Err(FetchError::ResponseTooLarge {
                url: url.to_owned(),
                limit: max_bytes,
            });
        }
        let headers = resp
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        Ok(HttpResponse {
            status: resp.status,
            headers,
            body: resp.body.clone(),
        })
    }
}

/// Builds a plain POSIX tar in memory for tests.
pub(crate) fn build_tar(files: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for (name, data) in files {
        let mut header = [0_u8; 512];
        let name_bytes = name.as_bytes();
        if name_bytes.len() > 100 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tar test entry name exceeds 100 bytes",
            ));
        }
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        write_octal(&mut header[100..108], 0o644);
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        let size = u64::try_from(data.len()).map_err(io::Error::other)?;
        write_octal(&mut header[124..136], size);
        write_octal(&mut header[136..148], 0);
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        write_octal(&mut header[148..155], checksum);
        header[155] = b' ';

        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    out.resize(out.len() + 1024, 0);
    Ok(out)
}

fn write_octal(slot: &mut [u8], value: u64) {
    let width = slot.len().saturating_sub(1);
    let formatted = format!("{value:0width$o}");
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(width);
    slot[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    if let Some(last) = slot.last_mut() {
        *last = 0;
    }
}

/// Signs a JSON statement into a Sigstore v0.3 bundle for tests.
pub(crate) fn sign_bundle(statement: &Value, secret: &SecretKey) -> io::Result<String> {
    let payload_bytes = serde_json::to_vec(statement).map_err(io::Error::other)?;
    let envelope = Envelope::sign(IN_TOTO_PAYLOAD_TYPE, &payload_bytes, secret);
    let sig_b64 = envelope
        .signatures
        .first()
        .map(|entry| entry.sig.as_str())
        .ok_or_else(|| io::Error::other("missing DSSE signature"))?;
    let bundle = json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "publicKey": {
                "hint": key_hint(&secret.public_key()),
            },
            "tlogEntries": [],
        },
        "dsseEnvelope": {
            "payloadType": IN_TOTO_PAYLOAD_TYPE,
            "payload": envelope.payload,
            "signatures": [
                {
                    "sig": sig_b64,
                    "keyid": "",
                }
            ],
        },
    });
    serde_json::to_string(&bundle).map_err(io::Error::other)
}

#[derive(Debug, Clone)]
pub(crate) struct MockResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl MockResponse {
    pub(crate) fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: vec![(
                "Content-Type".to_owned(),
                "application/octet-stream".to_owned(),
            )],
            body,
        }
    }

    pub(crate) fn ok_json(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body,
        }
    }

    pub(crate) const fn not_found() -> Self {
        Self {
            status: 404,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

pub(crate) struct MockHttpServer {
    pub(crate) base_url: String,
    pub(crate) host_port: String,
    handle: Option<JoinHandle<()>>,
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

type RouteHandler = dyn Fn(&str, &BTreeMap<String, String>) -> MockResponse + Send + Sync;

/// Starts a local HTTP server that answers `expected_requests` calls.
pub(crate) fn spawn_http_server<F>(
    expected_requests: usize,
    handler: F,
) -> io::Result<MockHttpServer>
where
    F: Fn(&str, &BTreeMap<String, String>) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let host_port = format!("127.0.0.1:{}", addr.port());
    let base_url = format!("http://{host_port}");
    let handler: Arc<RouteHandler> = Arc::new(handler);

    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0_u8; 8192];
            let Ok(read) = stream.read(&mut buf) else {
                break;
            };
            let req_text = String::from_utf8_lossy(&buf[..read]);
            let mut lines = req_text.lines();
            let path = lines
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let mut headers = BTreeMap::new();
            for line in lines {
                if line.is_empty() {
                    break;
                }
                if let Some((name, val)) = line.split_once(':') {
                    headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
                }
            }

            let resp = handler(path, &headers);
            let reason = match resp.status {
                200 => "OK",
                401 => "Unauthorized",
                404 => "Not Found",
                _ => "Error",
            };
            let mut wire = format!(
                "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                resp.status,
                resp.body.len()
            );
            for (k, v) in &resp.headers {
                wire.push_str(k);
                wire.push_str(": ");
                wire.push_str(v);
                wire.push_str("\r\n");
            }
            wire.push_str("\r\n");
            let _ = stream.write_all(wire.as_bytes());
            let _ = stream.write_all(&resp.body);
            let _ = stream.flush();
        }
    });

    Ok(MockHttpServer {
        base_url,
        host_port,
        handle: Some(handle),
    })
}
