//! `alpha-runtime` against the in-process node acting as the keyed capture's CVM: the runtime
//! holds the capture's P-256 key, its quote source hands out the captured quote for the
//! `report_data` that CVM quoted over, and both clocks are pinned to the instant the capture's
//! nonce was minted — so `POST /v1/attest/nonce` returns that nonce and the attestation is the
//! real one (`DATABASE_URL`; skipped without it).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alpha_client::log::rfc3339;
use alpha_client::runtime::RuntimeSocket;
use alpha_client::tls::{self, Pin};
use alpha_client::{Client, Error as ClientError};
use alpha_core::{AppId, ComposeHash, KeyId, context};
use alpha_kms::certs;
use alpha_runtime::{
    Config, Delivery, Error, EvidenceSource, Exit, KmsRevisions, Runtime, Secrets, proxy,
};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use common::*;
use p256::ecdsa::SigningKey as P256Key;
use p256::pkcs8::DecodePrivateKey;
use rcgen::PublicKeyData;
use reqwest::StatusCode;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, HandshakeKind, ServerConfig};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

#[derive(Debug)]
struct PinnedTime(SystemTime);

impl TimeProvider for PinnedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(
            self.0.duration_since(UNIX_EPOCH).ok()?,
        ))
    }
}

fn pinned_time(t: SystemTime) -> alpha_client::TimeProvider {
    Arc::new(PinnedTime(t))
}

async fn nonce_clock_harness() -> Option<Harness> {
    let now = nonce_minted_at(KEYED);
    harness_with_clock(Arc::new(move || now)).await
}

fn ca_spki_sha256(ca_pem: &str) -> [u8; 32] {
    tls::spki_sha256(&tls::cert_from_pem(ca_pem).unwrap()).unwrap()
}

/// The capture's quote, handed out only for the `report_data` the capture's CVM quoted over.
fn capture_evidence() -> EvidenceSource {
    let quoted: Vec<u8> = hex::decode(text(KEYED, "report_data.instance.hex").trim()).unwrap();
    Arc::new(move |report_data| {
        if report_data.as_slice() != quoted.as_slice() {
            return Err("report_data is not what the capture's CVM quoted over".into());
        }
        Ok(alpha_attest::InstanceEvidence::Dstack(evidence(
            KEYED, "instance",
        )))
    })
}

fn config(h: &Harness, endpoints: Vec<String>) -> Config {
    Config {
        kms_ca_spki_sha256: ca_spki_sha256(&h.ca_pem),
        kms_revisions: KmsRevisions::Listed(vec![h.node.compose_hash]),
        kms_endpoints: endpoints,
        secrets: Secrets::new(),
        tls_upstream: None,
        tls_callers: Vec::new(),
        tls_ready: None,
        public: None,
        inference: None,
    }
}

fn config_with_secrets(h: &Harness, endpoints: Vec<String>, secrets: &str) -> Config {
    Config {
        secrets: alpha_runtime::parse_secrets(Some(secrets)).unwrap(),
        ..config(h, endpoints)
    }
}

/// A fresh secrets root holding one directory per listed service, as the mounted volumes.
fn secrets_root(services: &[&str]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("alpha-secrets-{}", uuid::Uuid::now_v7()));
    for service in services {
        std::fs::create_dir_all(root.join(service)).unwrap();
    }
    root
}

fn mode(path: &std::path::Path) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(path).unwrap().permissions()) & 0o777
}

/// A runtime holding the capture's key and compose, its clock settable by the test.
fn start_runtime(h: &Harness, config: Config) -> (Arc<Runtime>, Arc<Mutex<SystemTime>>) {
    start_runtime_with_compose(h, config, text(KEYED, "app-compose.json"))
}

fn start_runtime_with_compose(
    h: &Harness,
    config: Config,
    app_compose: String,
) -> (Arc<Runtime>, Arc<Mutex<SystemTime>>) {
    let key = P256Key::from_pkcs8_der(&read(KEYED, "runtime.key.pkcs8.der")).unwrap();
    let clock = Arc::new(Mutex::new(h.now()));
    let shared = Arc::clone(&clock);
    let runtime = Runtime::new(
        config,
        &key,
        Arc::new(move || *shared.lock().unwrap()),
        capture_evidence(),
        pinned_time(h.now()),
        Some(alpha_runtime::RevisionText::Compose(app_compose)),
    )
    .unwrap();
    (runtime, clock)
}

async fn app_with_secret(
    h: &Harness,
    value: &[u8],
) -> (AppId, ComposeHash, (KeyId, ed25519_dalek::SigningKey)) {
    let admin = h.register_key(&h.root, 21).await;
    let app = AppId::mint();
    let hash = h.insert_capture_revision(app, &admin).await;
    let (status, reply) = h
        .put_secret(&format!("{app}.model-key"), &[app], value, h.now(), &admin)
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    (app, hash, admin)
}

/// The runtime served on a unix socket, as the tenant's containers see it.
struct Socket {
    path: PathBuf,
    /// The secrets root `run` writes into, with a `web` directory.
    secrets: PathBuf,
    task: tokio::task::JoinHandle<Exit>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Socket {
    fn start(runtime: Arc<Runtime>) -> Self {
        Self::serve(runtime, None)
    }

    /// As [`Socket::start`], with the Endpoint listening on a free local port.
    async fn with_endpoint(runtime: Arc<Runtime>) -> (Self, SocketAddr) {
        let local = "127.0.0.1:0".parse().unwrap();
        let endpoint = proxy::Endpoint::bind(Arc::clone(&runtime), runtime.config(), local)
            .await
            .unwrap()
            .expect("the config names an upstream");
        let addr = endpoint.local_addr().unwrap();
        (Self::serve(runtime, Some(endpoint)), addr)
    }

    fn serve(runtime: Arc<Runtime>, tls: Option<proxy::Endpoint>) -> Self {
        // Short: a unix socket path is capped at 104 bytes on macOS; the random tail of the
        // UUID, not the timestamp head, keeps parallel tests apart.
        let path = std::env::temp_dir().join(format!(
            "alpha-{}.sock",
            &uuid::Uuid::now_v7().simple().to_string()[24..]
        ));
        let secrets = secrets_root(&["web"]);
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(alpha_runtime::run::run(
            runtime,
            listener,
            secrets.clone(),
            tls,
            None,
            async move {
                let _ = rx.await;
            },
        ));
        Self {
            path,
            secrets,
            task,
            shutdown: Some(tx),
        }
    }

    /// One HTTP/1.1 request by hand: status and JSON body.
    async fn get(&self, route: &str) -> (u16, Value) {
        let mut stream = UnixStream::connect(&self.path).await.unwrap();
        stream
            .write_all(
                format!("GET {route} HTTP/1.1\r\nHost: alpha\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let reply = String::from_utf8(bytes).unwrap();
        let (head, body) = reply.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap_or(Value::Null))
    }

    async fn stop(mut self) -> Exit {
        let _ = self.shutdown.take().unwrap().send(());
        (&mut self.task).await.unwrap()
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir_all(&self.secrets);
    }
}

const BODY: &str = "hello from the service\n";
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A plain service on `listener`: `BODY` for an HTTP/1.1 request, `101` and then an echo for a
/// WebSocket upgrade, and for an HTTP/2 preface the bytes it received, sent on the channel.
fn plain_service(listener: TcpListener) -> mpsc::UnboundedReceiver<Vec<u8>> {
    let (seen, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                    if head.starts_with(b"PRI ") {
                        if head.len() >= H2_PREFACE.len() {
                            let _ = seen.send(head);
                            return;
                        }
                    } else if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                if head.contains("upgrade: websocket") {
                    tcp.write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    let (mut read, mut write) = tcp.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                } else {
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                        BODY.len()
                    );
                    let _ = tcp.write_all(reply.as_bytes()).await;
                    let _ = tcp.shutdown().await;
                }
            });
        }
    });
    received
}

async fn start_plain_service() -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (port, plain_service(listener))
}

fn config_with_upstream(h: &Harness, port: u16) -> Config {
    Config {
        tls_upstream: Some(format!("localhost:{port}")),
        ..config(h, vec![h.url.clone()])
    }
}

/// The platform's client: TLS 1.3, `X25519MLKEM768` only, the KMS CA pinned.
fn hybrid_client(h: &Harness) -> ClientConfig {
    tls::client_config(
        Some(Pin::Ca(tls::cert_from_pem(&h.ca_pem).unwrap())),
        None,
        pinned_time(h.now()),
    )
    .unwrap()
}

async fn connect(
    addr: SocketAddr,
    config: &Arc<ClientConfig>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    TlsConnector::from(Arc::clone(config))
        .connect(ServerName::try_from("app.example").unwrap(), tcp)
        .await
}

/// Sends a WebSocket upgrade and reads the `101` head.
async fn upgrade(tls: &mut TlsStream<TcpStream>) {
    tls.write_all(
        b"GET /ws HTTP/1.1\r\nHost: app\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        tls.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101 "), "{head:?}");
}

async fn echo(tls: &mut TlsStream<TcpStream>, frame: &[u8]) {
    tls.write_all(frame).await.unwrap();
    let mut back = vec![0u8; frame.len()];
    tls.read_exact(&mut back).await.unwrap();
    assert_eq!(back, frame);
}

/// Polls every 200 ms for up to 15 s until `path` holds `value`.
async fn wait_for_file(path: &std::path::Path, value: &[u8]) {
    for _ in 0..75 {
        if std::fs::read(path).is_ok_and(|v| v == value) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{} did not get its value within 15 s", path.display());
}

#[tokio::test]
async fn runtime_attests_with_the_captures_key_and_serves_the_three_routes() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, hash, admin) = app_with_secret(&h, b"v1").await;
    let (runtime, clock) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    let attested = runtime.attest().await.unwrap();
    assert_eq!(attested.identity.compose_hash, hash);
    assert_eq!(attested.not_after, h.now() + certs::LEAF_TTL);
    let socket = Socket::start(Arc::clone(&runtime));

    let (status, identity) = socket.get("/v1/identity").await;
    assert_eq!(status, 200, "{identity}");
    assert_eq!(identity["app_id"], json!(app));
    assert_eq!(identity["org_id"], json!(h.org));
    assert_eq!(identity["compose_hash"], json!(hash));
    assert_eq!(
        identity["app_compose"],
        json!(text(KEYED, "app-compose.json"))
    );
    assert_eq!(identity["attestation_result"]["verdict"], "verified");
    assert_eq!(
        identity["attestation_result"]["revision"]["compose_hash"],
        json!(hash)
    );
    let chain = identity["certificate_chain"].as_array().unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1], json!(h.ca_pem));
    let leaf = tls::cert_from_pem(chain[0].as_str().unwrap()).unwrap();
    let sans = tls::parse_instance_sans(&tls::uri_sans(&leaf).unwrap()).unwrap();
    assert_eq!(
        (sans.org_id, sans.app_id, sans.compose_hash),
        (h.org, app, hash)
    );
    let result = &identity["attestation_result"];
    let appraisal = alpha_channel::cert::leaf_appraisal(&leaf).unwrap().unwrap();
    assert_eq!(json!(appraisal.tcb_status), result["tcb_status"]);
    assert_eq!(json!(appraisal.advisories), result["advisories"]);
    assert_eq!(json!(appraisal.policy_version), result["policy_version"]);
    assert_eq!(json!(appraisal.os_image), result["os_image"]);
    assert_eq!(
        tls::spki_of(&leaf).unwrap(),
        read(KEYED, "runtime_spki.der")
    );
    assert_eq!(
        BASE64_URL_SAFE_NO_PAD
            .decode(identity["tls_private_key"].as_str().unwrap())
            .unwrap(),
        read(KEYED, "runtime.key.pkcs8.der")
    );

    let (status, health) = socket.get("/healthz").await;
    assert_eq!(status, 200);
    assert_eq!(
        health,
        json!({ "attested": true, "cert_not_after": rfc3339(h.now() + certs::LEAF_TTL) })
    );

    // Secrets over mTLS with the leaf, cached with it: a later put is not seen until renewal.
    let model_key = format!("/v1/secrets/{app}.model-key");
    let (status, secret) = socket.get(&model_key).await;
    assert_eq!(status, 200, "{secret}");
    assert_eq!(secret["value"], json!(b64(b"v1")));
    let (status, reply) = h
        .put_secret(
            &format!("{app}.model-key"),
            &[app],
            b"v2",
            h.now() + Duration::from_secs(1),
            &admin,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (_, secret) = socket.get(&model_key).await;
    assert_eq!(secret["value"], json!(b64(b"v1")), "cached");
    let (status, reply) = socket.get("/v1/secrets/other").await;
    assert_eq!((status, code(&reply)), (404, "not_found"), "{reply}");
    assert!(reply["error"]["request_id"].is_string());
    let (status, reply) = socket.get("/nope").await;
    assert_eq!((status, code(&reply)), (404, "not_found"));

    // Past not_after nothing is served, cache included; a renewal brings a new leaf and cache.
    *clock.lock().unwrap() = h.now() + certs::LEAF_TTL + Duration::from_secs(1);
    let (_, health) = socket.get("/healthz").await;
    assert_eq!(health["attested"], false);
    for route in ["/v1/identity", model_key.as_str()] {
        let (status, reply) = socket.get(route).await;
        assert_eq!((status, code(&reply)), (503, "not_attested"), "{route}");
    }
    *clock.lock().unwrap() = h.now();
    runtime.attest().await.unwrap();
    let (status, secret) = socket.get(&model_key).await;
    assert_eq!(status, 200, "{secret}");
    assert_eq!(secret["value"], json!(b64(b"v2")));

    assert_eq!(socket.stop().await, Exit::Drained);
    assert_eq!(Exit::Drained.code(), 0);
}

/// The tenant's backend: the KMS CA as the only root, the host name unchecked, the Revision
/// read from the leaf's SAN URI after the handshake — rustls, webpki and x509-parser only.
#[derive(Debug)]
struct CaOnly(Vec<rustls::pki_types::TrustAnchor<'static>>);

impl ServerCertVerifier for CaOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        webpki::EndEntityCert::try_from(end_entity)
            .map_err(|e| rustls::Error::General(e.to_string()))?
            .verify_for_usage(
                aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .all,
                &self.0,
                intermediates,
                now,
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn backend_client(
    ca_der: &[u8],
    now: SystemTime,
    provider: rustls::crypto::CryptoProvider,
) -> TlsConnector {
    let anchor = webpki::anchor_from_trusted_cert(&CertificateDer::from(ca_der.to_vec()))
        .unwrap()
        .to_owned();
    let config = ClientConfig::builder_with_details(Arc::new(provider), pinned_time(now))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaOnly(vec![anchor])))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn revision_san(leaf: &[u8]) -> ComposeHash {
    let (_, cert) = X509Certificate::from_der(leaf).unwrap();
    cert.extensions()
        .iter()
        .filter_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => Some(&san.general_names),
            _ => None,
        })
        .flatten()
        .find_map(|name| match name {
            GeneralName::URI(uri) => uri
                .strip_prefix("urn:alphacompute:revision:")
                .map(|h| h.parse().unwrap()),
            _ => None,
        })
        .unwrap()
}

/// A TLS listener on `chain` and `key` that answers one line and counts completed handshakes.
async fn tls_listener(
    chain: Vec<CertificateDer<'static>>,
    pkcs8: Vec<u8>,
) -> (String, Arc<AtomicUsize>) {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let completed = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&completed);
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = tls.write_all(b"hello from the app\n").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (format!("127.0.0.1:{}", addr.port()), completed)
}

#[tokio::test]
async fn tenant_backend_pins_the_kms_ca_and_reads_the_revision_from_the_san() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (_, hash, _) = app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    runtime.attest().await.unwrap();
    let identity = alpha_runtime::socket::identity_json(&runtime).unwrap();

    // The App terminates TLS on the key and chain from the socket.
    let chain: Vec<CertificateDer<'static>> = identity["certificate_chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pem| tls::cert_from_pem(pem.as_str().unwrap()).unwrap())
        .collect();
    let pkcs8 = BASE64_URL_SAFE_NO_PAD
        .decode(identity["tls_private_key"].as_str().unwrap())
        .unwrap();
    let (addr, _) = tls_listener(chain, pkcs8).await;

    let ca_der = tls::cert_from_pem(&h.ca_pem).unwrap().to_vec();
    let tcp = TcpStream::connect(&addr).await.unwrap();
    let mut tls = backend_client(&ca_der, h.now(), aws_lc_rs::default_provider())
        .connect(ServerName::try_from("app.example").unwrap(), tcp)
        .await
        .unwrap();
    let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    assert_eq!(revision_san(&leaf), hash);
    let mut line = String::new();
    tls.read_to_string(&mut line).await.unwrap();
    assert_eq!(line, "hello from the app\n");

    // Another CA as the root, or the leaf's own hour over, and the backend does not connect.
    let (_, other_ca) = certs::new_ca(h.now()).unwrap();
    let tcp = TcpStream::connect(&addr).await.unwrap();
    assert!(
        backend_client(&other_ca, h.now(), aws_lc_rs::default_provider())
            .connect(ServerName::try_from("app.example").unwrap(), tcp)
            .await
            .is_err()
    );
    let tcp = TcpStream::connect(&addr).await.unwrap();
    assert!(
        backend_client(
            &ca_der,
            h.now() + certs::LEAF_TTL + Duration::from_secs(1),
            aws_lc_rs::default_provider(),
        )
        .connect(ServerName::try_from("app.example").unwrap(), tcp)
        .await
        .is_err()
    );
}

/// A tenant-shaped caller: `RuntimeSocket` for identity and a Secret over the real socket,
/// `InstanceCert` and `server_config` to serve the Endpoint, the same CA-pinned client the
/// tenant backend above uses to accept a hybrid handshake and read the Revision back off it.
#[tokio::test]
async fn a_tenant_serves_its_endpoint_with_the_runtime_identity() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, hash, _) = app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    runtime.attest().await.unwrap();
    let socket = Socket::start(Arc::clone(&runtime));

    let client = RuntimeSocket::at(&socket.path);
    let identity = client.identity().await.unwrap();
    assert_eq!(identity.app_id, app);
    assert_eq!(identity.compose_hash, hash);
    assert_eq!(
        identity.app_compose.as_deref(),
        Some(text(KEYED, "app-compose.json").as_str())
    );

    let secret = client.secret(&format!("{app}.model-key")).await.unwrap();
    assert_eq!(secret.as_slice(), b"v1");

    let health = client.healthz().await.unwrap();
    assert!(health.attested);

    // The App terminates TLS with `InstanceCert` and `server_config` — the new helpers.
    let cert = Arc::new(tls::InstanceCert::new(&identity).unwrap());
    let acceptor = TlsAcceptor::from(tls::server_config(cert).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let _ = tls.write_all(b"hello from the app\n").await;
        let _ = tls.shutdown().await;
    });

    let ca_der = tls::cert_from_pem(&h.ca_pem).unwrap().to_vec();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = backend_client(&ca_der, h.now(), aws_lc_rs::default_provider())
        .connect(ServerName::try_from("app.example").unwrap(), tcp)
        .await
        .unwrap();
    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .unwrap()
        .name();
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
    let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    assert_eq!(revision_san(&leaf), hash);
    let mut line = String::new();
    tls.read_to_string(&mut line).await.unwrap();
    assert_eq!(line, "hello from the app\n");

    socket.stop().await;
}

/// The demonstration App end to end: its key reaches it through the runtime socket, derived for
/// its App, a client pinning the KMS CA reads the Instance's identity and an HMAC under that key,
/// and without the runtime the App stops claiming the key.
#[tokio::test]
async fn a_demonstration_app_proves_its_identity_with_its_derived_key() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let admin = h.register_key(&h.root, 21).await;
    let app = AppId::mint();
    let hash = h.insert_capture_revision(app, &admin).await;
    let (runtime, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    runtime.attest().await.unwrap();
    let socket = Socket::start(Arc::clone(&runtime));

    let identity = RuntimeSocket::at(&socket.path).identity().await.unwrap();
    let cert = Arc::new(tls::InstanceCert::new(&identity).unwrap());
    let state = alpha_cpu_app::AppState::new(RuntimeSocket::at(&socket.path), &identity);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(tls::serve(
        listener,
        tls::server_config(cert).unwrap(),
        alpha_cpu_app::router(Arc::new(state)),
        std::future::pending(),
    ));

    let pinned = tls::client_config(
        Some(Pin::Ca(tls::cert_from_pem(&h.ca_pem).unwrap())),
        None,
        pinned_time(h.now()),
    )
    .unwrap();
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(pinned)
        .build()
        .unwrap();

    let health = client
        .get(format!("{url}/healthz?challenge=fresh"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health.json::<Value>().await.unwrap(),
        json!({
            "schema_version": 1,
            "ready": true,
            "secret_access": true,
            "org_id": h.org,
            "app_id": app,
            "compose_hash": hash,
            "challenge": "fresh",
        })
    );

    let answer: Value = client
        .post(format!("{url}/v1/hmac"))
        .body("tenant data")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    use hmac::{Hmac, KeyInit, Mac};
    let key = h.app_key(app, alpha_cpu_app::KEY_PURPOSE);
    let mut expected = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
    expected.update(b"tenant data");
    assert_eq!(
        answer,
        json!({ "hmac_sha256": hex::encode(expected.finalize().into_bytes()) })
    );
    let derived = h.audit("key.derive").await;
    assert!(!derived.is_empty());
    assert!(derived.iter().all(|(_, outcome, _)| outcome == "ok"));

    socket.stop().await;
    for request in [
        client.get(format!("{url}/healthz?challenge=later")),
        client.post(format!("{url}/v1/hmac")).body("tenant data"),
    ] {
        assert_eq!(
            request.send().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}

/// The App's key comes from the KMS through the socket, one derivation per purpose while the
/// leaf lasts, and it is the key the KMS derives from the organization's anchor and the App.
#[tokio::test]
async fn a_tenant_receives_its_app_key_through_the_runtime() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, _, _) = app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    runtime.attest().await.unwrap();
    let socket = Socket::start(Arc::clone(&runtime));

    let client = RuntimeSocket::at(&socket.path);
    let first = client.key("connectors").await.unwrap();
    let second = client.key("connectors").await.unwrap();
    assert_eq!(*first, *second);
    assert_eq!(*first, h.app_key(app, "connectors"));
    let other = client.key("other").await.unwrap();
    assert_ne!(*other, *first);
    assert_eq!(*other, h.app_key(app, "other"));
    let derived = h.audit("key.derive").await;
    assert_eq!(derived.len(), 2, "the second read is served from the cache");
    assert!(derived.iter().all(|(_, outcome, _)| outcome == "ok"));

    // Past the cache's bound a key is derived again on every read instead of kept.
    for i in 2..=alpha_runtime::CACHED_KEYS {
        client.key(&format!("p{i}")).await.unwrap();
    }
    let beyond = format!("p{}", alpha_runtime::CACHED_KEYS + 1);
    let reads = h.audit("key.derive").await.len();
    assert_eq!(*client.key(&beyond).await.unwrap(), h.app_key(app, &beyond));
    client.key(&beyond).await.unwrap();
    client.key("connectors").await.unwrap();
    assert_eq!(h.audit("key.derive").await.len(), reads + 2);

    socket.stop().await;
}

#[tokio::test]
async fn a_wrapped_endpoint_is_served_with_the_instance_leaf() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, hash, _) = app_with_secret(&h, b"v1").await;
    let (port, _) = start_plain_service().await;
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;

    let mut config = hybrid_client(&h);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = connect(addr, &Arc::new(config)).await.unwrap();
    let conn = tls.get_ref().1;
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(conn.alpn_protocol(), None);
    let chain = conn.peer_certificates().unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1], tls::cert_from_pem(&h.ca_pem).unwrap());
    let sans = tls::parse_instance_sans(&tls::uri_sans(&chain[0]).unwrap()).unwrap();
    assert_eq!(
        (sans.org_id, sans.app_id, sans.compose_hash),
        (h.org, app, hash)
    );

    let reply = get_body(tls).await;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(reply.ends_with(BODY), "{reply}");

    assert_eq!(socket.stop().await, Exit::Drained);
}

/// Whether `config` gets the service's body through the Endpoint; a refusal may come as a failed
/// handshake or as a closed connection after it.
async fn served(addr: SocketAddr, config: &Arc<ClientConfig>) -> bool {
    let Ok(mut tls) = connect(addr, config).await else {
        return false;
    };
    if tls
        .write_all(b"GET / HTTP/1.1\r\nHost: app\r\nConnection: close\r\n\r\n")
        .await
        .is_err()
    {
        return false;
    }
    let mut reply = Vec::new();
    let _ = tls.read_to_end(&mut reply).await;
    reply.ends_with(BODY.as_bytes())
}

/// A plain-HTTP `GET <path>` on `addr`: the status and the body.
async fn probe_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: kubelet\r\nConnection: close\r\n\r\n");
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    tcp.read_to_string(&mut reply).await.unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    (
        head.split(' ').nth(1).unwrap().parse().unwrap(),
        body.to_owned(),
    )
}

#[tokio::test]
async fn a_caller_pinned_endpoint_serves_only_listed_apps_and_answers_ready_in_plain_http() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, _, _) = app_with_secret(&h, b"v1").await;
    let (port, _) = start_plain_service().await;
    let local = "127.0.0.1:0".parse().unwrap();
    // A runtime of the App, its Endpoint pinned to `callers`.
    let pinned = |callers: Vec<AppId>, tls_ready: Option<String>| {
        let h = &h;
        async move {
            let config = Config {
                tls_callers: callers,
                tls_ready,
                ..config_with_upstream(h, port)
            };
            let (runtime, _) = start_runtime(h, config);
            let probe = proxy::serve_probe(Arc::clone(&runtime), local)
                .await
                .unwrap();
            runtime.attest().await.unwrap();
            let endpoint = proxy::Endpoint::bind(Arc::clone(&runtime), runtime.config(), local)
                .await
                .unwrap()
                .unwrap();
            let addrs = (endpoint.local_addr().unwrap(), probe);
            (
                Arc::clone(&runtime),
                Socket::serve(runtime, Some(endpoint)),
                addrs,
            )
        }
    };
    let (runtime, socket, (addr, probe)) = pinned(vec![app], Some("/".into())).await;
    let (_, other_socket, (other_addr, other_probe)) = pinned(vec![AppId::mint()], None).await;

    let ca = tls::cert_from_pem(&h.ca_pem).unwrap();
    let as_instance = |identity| {
        Arc::new(
            tls::client_config(Some(Pin::Ca(ca.clone())), identity, pinned_time(h.now())).unwrap(),
        )
    };
    // The App's real Instance leaf under the KMS CA: listed by one Endpoint, not by the other.
    let leaf = || tls::Identity {
        chain: runtime
            .attested()
            .unwrap()
            .chain_pem
            .iter()
            .map(|pem| tls::cert_from_pem(pem).unwrap().to_vec())
            .collect(),
        pkcs8: runtime.tls_private_key().to_vec(),
    };
    assert!(served(addr, &as_instance(Some(leaf()))).await);
    assert!(!served(other_addr, &as_instance(Some(leaf()))).await);
    assert!(!served(addr, &as_instance(None)).await);
    assert_eq!(probe_get(probe, "/ready").await.0, 200);
    assert_eq!(
        probe_get(other_probe, "/ready").await.0,
        200,
        "no readiness path: the leaf alone"
    );
    let (status, chain) = probe_get(probe, "/leaf").await;
    assert_eq!(status, 200);
    let presented = tls::cert_from_pem(&runtime.attested().unwrap().chain_pem[0]).unwrap();
    let pem = x509_parser::pem::Pem::iter_from_buffer(chain.as_bytes())
        .map(|pem| pem.unwrap().contents)
        .collect::<Vec<_>>();
    assert_eq!(
        pem,
        [
            presented.to_vec(),
            tls::cert_from_pem(&h.ca_pem).unwrap().to_vec()
        ]
    );

    assert_eq!(socket.stop().await, Exit::Drained);
    assert_eq!(other_socket.stop().await, Exit::Drained);
}

#[tokio::test]
async fn a_refused_first_attestation_is_retried_and_named_by_ready() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, 1));
    let probe = proxy::serve_probe(Arc::clone(&runtime), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let first = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move { runtime.attest_first().await }
    });
    let refused = (503, "attestation_unknown".to_owned());
    tokio::time::timeout(Duration::from_secs(30), async {
        while probe_get(probe, "/ready").await != refused {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the refusal reaches /ready");
    assert_eq!(probe_get(probe, "/leaf").await.0, 503);

    app_with_secret(&h, b"v1").await;
    tokio::time::timeout(Duration::from_secs(90), first)
        .await
        .expect("the retry attests once the Revision exists")
        .unwrap()
        .unwrap();
    assert_eq!(probe_get(probe, "/ready").await, (200, String::new()));
}

#[tokio::test]
async fn a_client_without_the_hybrid_group_is_refused() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let (port, _) = start_plain_service().await;
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;

    let ca_der = tls::cert_from_pem(&h.ca_pem).unwrap().to_vec();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = backend_client(&ca_der, h.now(), aws_lc_rs::default_provider())
        .connect(ServerName::try_from("app.example").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::X25519MLKEM768,
        "a client offering both groups gets the hybrid one"
    );

    let classical = rustls::crypto::CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    };
    let tcp = TcpStream::connect(addr).await.unwrap();
    let refused = backend_client(&ca_der, h.now(), classical)
        .connect(ServerName::try_from("app.example").unwrap(), tcp)
        .await;
    assert!(refused.is_err());

    assert_eq!(socket.stop().await, Exit::Drained);
}

#[tokio::test]
async fn a_websocket_upgrade_and_an_h2_preface_pass_through() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let (port, mut received) = start_plain_service().await;
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;
    let client = Arc::new(hybrid_client(&h));

    let mut ws = connect(addr, &client).await.unwrap();
    upgrade(&mut ws).await;
    echo(&mut ws, b"\x81\x05hello").await;
    echo(&mut ws, &[0u8, 1, 2, 255, 254, b'\r', b'\n']).await;

    let mut h2 = connect(addr, &client).await.unwrap();
    h2.write_all(H2_PREFACE).await.unwrap();
    let seen = tokio::time::timeout(Duration::from_secs(5), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seen, H2_PREFACE);

    drop(ws);
    drop(h2);
    assert_eq!(socket.stop().await, Exit::Drained);
}

fn leaf_serial(tls: &TlsStream<TcpStream>) -> Vec<u8> {
    let leaf = &tls.get_ref().1.peer_certificates().unwrap()[0];
    X509Certificate::from_der(leaf)
        .unwrap()
        .1
        .raw_serial()
        .to_vec()
}

/// The connection ends within `within`: EOF or an error, never data.
async fn closed(tls: &mut TlsStream<TcpStream>, within: Duration) {
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(within, tls.read(&mut byte))
        .await
        .expect("the connection stayed open");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

async fn get_body(mut tls: TlsStream<TcpStream>) -> String {
    tls.write_all(b"GET / HTTP/1.1\r\nHost: app\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply = String::new();
    tls.read_to_string(&mut reply).await.unwrap();
    reply
}

/// An inference front serving the runtime's own leaf, so the KMS CA and the capture's Revision
/// pin it, and requiring a client leaf of that CA. For each request it sends the client leaf
/// and the request bytes, streams one event, and ends the stream once `release` fires.
async fn inference_front(
    h: &Harness,
    served: Arc<rustls::sign::CertifiedKey>,
    release: tokio::sync::oneshot::Receiver<()>,
) -> (String, mpsc::UnboundedReceiver<(Vec<u8>, String)>) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(tls::cert_from_pem(&h.ca_pem).unwrap()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        tls::provider(),
    )
    .build()
    .unwrap();
    let config = ServerConfig::builder_with_details(tls::provider(), pinned_time(h.now()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(served)));
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (seen, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut release = Some(release);
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].to_vec();
            let mut request = Vec::new();
            while !request.ends_with(INFERENCE_BODY.as_bytes()) {
                let mut chunk = [0u8; 1024];
                let n = tls.read(&mut chunk).await.unwrap();
                assert_ne!(n, 0, "the request body did not arrive");
                request.extend_from_slice(&chunk[..n]);
            }
            seen.send((leaf, String::from_utf8(request).unwrap()))
                .unwrap();
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n\
                  data: one\n\n",
            )
            .await
            .unwrap();
            let _ = release.take().unwrap().await;
            tls.write_all(b"data: [DONE]\n\n").await.unwrap();
            let _ = tls.shutdown().await;
        }
    });
    (url, requests)
}

const INFERENCE_BODY: &str = r#"{"model":"own","stream":true}"#;

/// A runtime attested with the inference front at `url` pinned to `revision`, and its forwarder
/// on a free local port.
async fn forwarder(h: &Harness, url: &str, revision: ComposeHash) -> (Arc<Runtime>, SocketAddr) {
    let config = Config {
        inference: Some(alpha_runtime::InferenceFront {
            url: url.to_owned(),
            revisions: vec![revision],
        }),
        ..config(h, vec![h.url.clone()])
    };
    let (runtime, _) = start_runtime(h, config);
    runtime.attest().await.unwrap();
    let forwarder = alpha_runtime::inference::Forwarder::bind(
        Arc::clone(&runtime),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap()
    .expect("the config names a front");
    let addr = forwarder.local_addr().unwrap();
    tokio::spawn(forwarder.serve(std::future::pending()));
    (runtime, addr)
}

async fn post_completion(addr: SocketAddr, path: &str) -> TcpStream {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer sk-from-the-sdk\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n\
         {INFERENCE_BODY}",
        INFERENCE_BODY.len()
    );
    tcp.write_all(request.as_bytes()).await.unwrap();
    tcp
}

#[tokio::test]
async fn the_inference_forwarder_presents_the_leaf_without_the_apps_bearer_and_streams() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (_, hash, _) = app_with_secret(&h, b"v1").await;
    // Another Instance of the capture's Revision stands in for the front.
    let (front, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    let served = Arc::clone(&front.attest().await.unwrap().certified);
    let (release, released) = tokio::sync::oneshot::channel();
    let (url, mut requests) = inference_front(&h, served, released).await;
    let (runtime, addr) = forwarder(&h, &url, hash).await;

    let mut app = post_completion(addr, "/v1/chat/completions").await;
    let mut reply = Vec::new();
    while !String::from_utf8_lossy(&reply).contains("data: one") {
        let mut chunk = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(5), app.read(&mut chunk))
            .await
            .expect("the first event is not held back until the stream ends")
            .unwrap();
        assert_ne!(n, 0);
        reply.extend_from_slice(&chunk[..n]);
    }
    let (leaf, request) = requests.recv().await.unwrap();
    assert_eq!(
        leaf,
        runtime.attested().unwrap().certified.cert[0].to_vec(),
        "the front is shown the forwarding runtime's own leaf"
    );
    assert!(
        request.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        !request.to_ascii_lowercase().contains("authorization"),
        "{request}"
    );
    assert!(!request.contains("sk-from-the-sdk"), "{request}");

    release.send(()).unwrap();
    app.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8(reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(reply.contains("text/event-stream"), "{reply}");
    assert!(reply.contains("data: [DONE]"), "{reply}");

    for path in ["/health", "/v1/../health", "/v1/%2e%2e/health"] {
        let mut other = post_completion(addr, path).await;
        let mut reply = String::new();
        other.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 404 "), "{path}: {reply}");
    }
    assert!(requests.try_recv().is_err());
}

#[tokio::test]
async fn the_inference_forwarder_refuses_a_front_of_an_unpinned_revision() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let (front, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    let served = Arc::clone(&front.attest().await.unwrap().certified);
    let (_release, released) = tokio::sync::oneshot::channel();
    let (url, mut requests) = inference_front(&h, served, released).await;
    let (_, addr) = forwarder(&h, &url, alpha_core::compose_hash("another front")).await;

    let mut app = post_completion(addr, "/v1/chat/completions").await;
    let mut reply = String::new();
    app.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 502 "), "{reply}");
    let (_, body) = reply.split_once("\r\n\r\n").unwrap();
    let error: Value = serde_json::from_str(body).unwrap();
    assert_eq!(error["error"]["code"], "front_unreachable", "{reply}");
    assert!(requests.try_recv().is_err(), "the front saw a request");
}

#[tokio::test]
async fn the_endpoint_serves_a_renewed_leaf_without_dropping_open_connections() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let (port, _) = start_plain_service().await;
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;
    // rustls' default client keeps a session cache and resumes whenever the server lets it.
    let client = Arc::new(hybrid_client(&h));

    let mut a = connect(addr, &client).await.unwrap();
    upgrade(&mut a).await;
    echo(&mut a, b"before the renewal").await;

    runtime.attest().await.unwrap();
    let mut b = connect(addr, &client).await.unwrap();
    assert_ne!(leaf_serial(&b), leaf_serial(&a));
    assert_eq!(b.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
    upgrade(&mut b).await;
    echo(&mut b, b"on the new leaf").await;

    echo(&mut a, b"after the renewal").await;

    let c = connect(addr, &client).await.unwrap();
    assert_eq!(c.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(leaf_serial(&c), leaf_serial(&b));

    drop((a, b, c));
    assert_eq!(socket.stop().await, Exit::Drained);
}

#[tokio::test]
async fn an_expired_leaf_is_not_served() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let (port, _) = start_plain_service().await;
    let (runtime, clock) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;
    // The client's clock stays at the leaf's birth, so only the runtime can refuse.
    let client = Arc::new(hybrid_client(&h));

    *clock.lock().unwrap() = h.now() + certs::LEAF_TTL + Duration::from_secs(1);
    assert!(connect(addr, &client).await.is_err());

    *clock.lock().unwrap() = h.now();
    runtime.attest().await.unwrap();
    assert!(
        get_body(connect(addr, &client).await.unwrap())
            .await
            .ends_with(BODY)
    );

    assert_eq!(socket.stop().await, Exit::Drained);
}

#[tokio::test]
async fn an_unreachable_upstream_closes_the_connection_and_the_proxy_keeps_serving() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let spare = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = spare.local_addr().unwrap().port();
    drop(spare);
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;
    let client = Arc::new(hybrid_client(&h));

    let mut tls = connect(addr, &client).await.unwrap();
    closed(&mut tls, Duration::from_secs(12)).await;

    plain_service(TcpListener::bind(("127.0.0.1", port)).await.unwrap());
    assert!(
        get_body(connect(addr, &client).await.unwrap())
            .await
            .ends_with(BODY)
    );

    assert_eq!(socket.stop().await, Exit::Drained);
}

#[tokio::test]
async fn a_revoked_revision_closes_proxied_connections() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (_, hash, admin) = app_with_secret(&h, b"v1").await;
    let (port, _) = start_plain_service().await;
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (mut socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;
    let client = Arc::new(hybrid_client(&h));
    let mut ws = connect(addr, &client).await.unwrap();
    upgrade(&mut ws).await;
    echo(&mut ws, b"open").await;

    let payload = json!({ "compose_hash": hash, "issued_at": rfc3339(h.now()) });
    let (status, reply) = h
        .post(
            &format!("/v1/revisions/{hash}/revoke"),
            h.signed(context::CONTROL, payload, &admin),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, reply) = socket.get("/v1/secrets/other").await;
    assert_eq!((status, code(&reply)), (409, "revision_revoked"), "{reply}");

    let exit = tokio::time::timeout(Duration::from_secs(5), &mut socket.task)
        .await
        .expect("a revocation does not wait for proxied connections")
        .unwrap();
    assert_eq!(exit, Exit::Revoked);
    closed(&mut ws, Duration::from_secs(5)).await;
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn sigterm_drains_then_closes() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let (port, _) = start_plain_service().await;
    let (runtime, _) = start_runtime(&h, config_with_upstream(&h, port));
    runtime.attest().await.unwrap();
    let (mut socket, addr) = Socket::with_endpoint(Arc::clone(&runtime)).await;
    let client = Arc::new(hybrid_client(&h));
    let mut idle = connect(addr, &client).await.unwrap();
    upgrade(&mut idle).await;
    echo(&mut idle, b"open").await;

    let _ = socket.shutdown.take().unwrap().send(());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(TcpStream::connect(addr).await.is_err(), "still accepting");
    echo(&mut idle, b"draining").await;

    let exit = tokio::time::timeout(Duration::from_secs(12), &mut socket.task)
        .await
        .expect("the drain is bounded")
        .unwrap();
    assert_eq!(exit, Exit::Drained);
    closed(&mut idle, Duration::from_secs(1)).await;
}

/// The wrap's output is what the runtime parses, binds and dials.
#[test]
fn the_wrap_and_the_runtime_agree_on_the_endpoint() {
    let compose = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/manifest/08-wrap/app-compose.json"
    ))
    .unwrap();
    let services = alpha_channel::compose::services(&compose).unwrap();
    let runtime = &services["alpha-runtime"];
    assert_eq!(runtime.ports, [format!("443:{}", alpha_runtime::TLS_PORT)]);
    assert!(services["web"].ports.is_empty());

    let env = |name: &str| runtime.environment.get(name).map(String::as_str);
    let config = Config::parse(
        env("ALPHACOMPUTE_KMS_CA_SPKI_SHA256").unwrap(),
        KmsRevisions::parse(env("ALPHACOMPUTE_KMS_REVISIONS"), None, None).unwrap(),
        env("ALPHACOMPUTE_KMS_ENDPOINTS").unwrap(),
        env("ALPHACOMPUTE_SECRETS"),
        env("ALPHACOMPUTE_TLS_UPSTREAM"),
        None,
        None,
    )
    .unwrap();
    assert_eq!(config.tls_upstream.as_deref(), Some("web:80"));
}

#[tokio::test]
async fn runtime_refuses_another_ca_or_an_unlisted_revision_and_tries_the_next_endpoint() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;

    // An impostor: a listener under another CA whose leaf carries the real node's Revision.
    let (other_key, other_ca) = certs::new_ca(h.now()).unwrap();
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = certs::issue_leaf(
        &certs::key_pair(&other_key).unwrap(),
        &other_ca,
        &server_key.subject_public_key_info(),
        certs::node_sans(h.node.compose_hash),
        None,
        h.now(),
    )
    .unwrap();
    let (addr, handshakes) = tls_listener(
        vec![leaf.into(), other_ca.clone().into()],
        server_key.serialize_der(),
    )
    .await;
    let impostor = format!("https://{addr}");
    let connect_error = |result: Result<Arc<alpha_runtime::Attested>, Error>| {
        let Err(err) = result else {
            panic!("the runtime attested");
        };
        assert!(matches!(err, Error::Kms(ClientError::Connect(_))), "{err}");
    };

    // Pinned to the real CA, the impostor never completes a handshake ...
    let (runtime, _) = start_runtime(&h, config(&h, vec![impostor.clone()]));
    connect_error(runtime.attest().await);
    assert_eq!(handshakes.load(Ordering::SeqCst), 0);
    // ... and is walked past to the real node.
    let (runtime, _) = start_runtime(&h, config(&h, vec![impostor.clone(), h.url.clone()]));
    runtime.attest().await.unwrap();
    assert_eq!(handshakes.load(Ordering::SeqCst), 0);

    // An Instance leaf from the real CA whose Revision is the node's own: not a node's leaf.
    let keys = h.node.intermediates().unwrap();
    let posing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let posing_leaf = certs::issue_leaf(
        &keys.ca_key().unwrap(),
        &keys.ca_cert_der,
        &posing_key.subject_public_key_info(),
        certs::instance_sans(
            alpha_core::OrgId::mint(),
            alpha_core::AppId::mint(),
            &"0".repeat(64),
            h.node.compose_hash,
        ),
        None,
        h.now(),
    )
    .unwrap();
    let (addr, posing_handshakes) = tls_listener(
        vec![posing_leaf.into(), keys.ca_cert_der.clone().into()],
        posing_key.serialize_der(),
    )
    .await;
    let (runtime, _) = start_runtime(&h, config(&h, vec![format!("https://{addr}")]));
    connect_error(runtime.attest().await);
    assert_eq!(posing_handshakes.load(Ordering::SeqCst), 0);

    // Pinned to the impostor's CA, the handshake completes (the pin anchors on the presented
    // chain by SPKI) and the real node is the one refused.
    let mut pinned_to_impostor = config(&h, vec![impostor.clone()]);
    pinned_to_impostor.kms_ca_spki_sha256 = tls::spki_sha256(&other_ca).unwrap();
    let (runtime, _) = start_runtime(&h, pinned_to_impostor.clone());
    connect_error(runtime.attest().await);
    assert!(handshakes.load(Ordering::SeqCst) >= 1);
    pinned_to_impostor.kms_endpoints = vec![h.url.clone()];
    let (runtime, _) = start_runtime(&h, pinned_to_impostor);
    connect_error(runtime.attest().await);

    // The right CA but the node's Revision unlisted: refused before any request.
    let mut unlisted = config(&h, vec![h.url.clone()]);
    unlisted.kms_revisions = KmsRevisions::Listed(vec![alpha_core::compose_hash("other")]);
    let (runtime, _) = start_runtime(&h, unlisted);
    connect_error(runtime.attest().await);
    assert_eq!(
        h.audit("attest").await.len(),
        1,
        "one attestation reached the node"
    );
}

#[tokio::test]
async fn a_document_pinned_runtime_follows_kms_revisions_and_never_goes_back() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let base = h.release.document.read().unwrap().clone();
    let serve = |version: u64, revision: ComposeHash| {
        let mut document = base.clone();
        document["version"] = json!(version);
        document["kms_revisions"] =
            json!([{ "compose_hash": revision, "build": "b", "source_url": "u" }]);
        h.release.set(document);
    };
    let runtime = |min_version| {
        start_runtime(
            &h,
            Config {
                kms_revisions: KmsRevisions::Document {
                    url: h.release.url.clone(),
                    min_version,
                    keys: Arc::new(h.release.key.verifying_key().into()),
                },
                ..config(&h, vec![h.url.clone()])
            },
        )
        .0
    };
    let refused = |result: Result<Arc<alpha_runtime::Attested>, Error>| {
        let Err(err) = result else {
            panic!("the runtime attested");
        };
        assert!(matches!(err, Error::Kms(ClientError::Connect(_))), "{err}");
    };
    let other = alpha_core::compose_hash("other");

    serve(10, h.node.compose_hash);
    let pinned = runtime(10);
    pinned.attest().await.unwrap();
    // A new document that drops the node's build reaches the running process.
    serve(11, other);
    refused(pinned.attest().await);
    // The older document that still lists it is not taken back.
    serve(10, h.node.compose_hash);
    refused(pinned.attest().await);
    serve(12, h.node.compose_hash);
    pinned.attest().await.unwrap();

    // A fresh process holds nothing yet, so only its measured floor stops a replay.
    serve(10, h.node.compose_hash);
    let Err(Error::Platform(m)) = runtime(11).attest().await else {
        panic!("a document below the floor was accepted");
    };
    assert!(m.contains("version 10 is below 11"), "{m}");
    runtime(10).attest().await.unwrap();
}

#[tokio::test]
async fn client_certificate_validity_follows_the_time_provider() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let pin = || Pin::CaSpkiAndRevisions(ca_spki_sha256(&h.ca_pem), vec![h.node.compose_hash]);
    let at = |t: SystemTime| Client::configured(vec![h.url.clone()], pin(), None, pinned_time(t));
    assert!(at(h.now()).unwrap().ready().await.is_ok());
    assert!(
        at(h.now() + certs::LEAF_TTL - Duration::from_secs(1))
            .unwrap()
            .ready()
            .await
            .is_ok()
    );
    for t in [
        h.now() - Duration::from_secs(1),
        h.now() + certs::LEAF_TTL + Duration::from_secs(1),
    ] {
        assert!(matches!(
            at(t).unwrap().ready().await.unwrap_err(),
            ClientError::Connect(_)
        ));
    }
}

#[tokio::test]
async fn a_compose_that_is_not_the_attested_revision_is_refused() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let other = text(KEYED, "app-compose.json").replacen('{', "{ ", 1);
    let (runtime, _) = start_runtime_with_compose(&h, config(&h, vec![h.url.clone()]), other);
    let Err(err) = runtime.attest().await else {
        panic!("attested with a compose that is not the leaf's Revision");
    };
    assert!(matches!(err, Error::Certificate(_)), "{err}");
    assert!(err.to_string().contains("app_compose"), "{err}");
    assert!(runtime.last().is_none());

    let socket = Socket::start(runtime);
    let (status, reply) = socket.get("/v1/identity").await;
    assert_eq!((status, code(&reply)), (503, "not_attested"), "{reply}");
}

#[tokio::test]
async fn revoked_revision_ends_the_runtime_with_78() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, hash, admin) = app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    runtime.attest().await.unwrap();
    let mut socket = Socket::start(Arc::clone(&runtime));
    let model_key = format!("/v1/secrets/{app}.model-key");
    let (status, _) = socket.get(&model_key).await;
    assert_eq!(status, 200);

    let payload = json!({ "compose_hash": hash, "issued_at": rfc3339(h.now()) });
    let (status, reply) = h
        .post(
            &format!("/v1/revisions/{hash}/revoke"),
            h.signed(context::CONTROL, payload, &admin),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    // The cached secret is still served; the next call that reaches the KMS is refused and
    // the runtime ends itself.
    let (status, _) = socket.get(&model_key).await;
    assert_eq!(status, 200);
    let (status, reply) = socket.get("/v1/secrets/other").await;
    assert_eq!((status, code(&reply)), (409, "revision_revoked"), "{reply}");
    assert!(runtime.is_revoked());
    let exit = (&mut socket.task).await.unwrap();
    assert_eq!(exit, Exit::Revoked);
    assert_eq!(exit.code(), 78);

    // Revoked at birth: the first attestation is the decision.
    let (runtime, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    let Err(err) = runtime.attest().await else {
        panic!("a revoked revision attested");
    };
    assert!(err.revoked(), "{err}");
    assert_eq!(err.exit_code(), 78);
    assert!(runtime.is_revoked());
}

#[tokio::test]
async fn a_revoked_revision_is_refused_its_key_and_ends_the_runtime_with_78() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (_, hash, admin) = app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(&h, config(&h, vec![h.url.clone()]));
    runtime.attest().await.unwrap();
    let mut socket = Socket::start(Arc::clone(&runtime));
    let (status, _) = socket.get("/v1/keys/connectors").await;
    assert_eq!(status, 200);

    let payload = json!({ "compose_hash": hash, "issued_at": rfc3339(h.now()) });
    let (status, reply) = h
        .post(
            &format!("/v1/revisions/{hash}/revoke"),
            h.signed(context::CONTROL, payload, &admin),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let (status, _) = socket.get("/v1/keys/connectors").await;
    assert_eq!(status, 200, "the cached key is still served");
    let (status, reply) = socket.get("/v1/keys/other").await;
    assert_eq!((status, code(&reply)), (409, "revision_revoked"), "{reply}");
    assert!(runtime.is_revoked());
    let exit = (&mut socket.task).await.unwrap();
    assert_eq!(exit.code(), 78);
}

#[tokio::test]
async fn secret_files_are_written_after_attestation_for_declaring_services_only() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(
        &h,
        config_with_secrets(
            &h,
            vec![h.url.clone()],
            r#"{"web":["model-key"],"worker":["model-key"]}"#,
        ),
    );
    let root = secrets_root(&["web", "worker", "idle"]);
    runtime.attest().await.unwrap();
    assert_eq!(runtime.deliver(&root).await, Delivery::Complete);
    for service in ["web", "worker"] {
        let file = root.join(service).join("model-key");
        assert_eq!(std::fs::read(&file).unwrap(), b"v1", "{}", file.display());
        assert_eq!(mode(&file), 0o444, "{}", file.display());
        assert!(!root.join(service).join(".model-key.tmp").exists());
    }
    assert_eq!(std::fs::read_dir(root.join("idle")).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&root);
}

/// The organization holds the declared name both bare and under the App, so a runtime that
/// fetched the bare name would write the other value.
#[tokio::test]
async fn a_declared_secret_is_read_under_the_apps_own_name() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, _, admin) = app_with_secret(&h, b"v1").await;
    for (name, value) in [
        ("shared".to_owned(), &b"bare"[..]),
        (format!("{app}.shared"), &b"scoped"[..]),
    ] {
        let (status, reply) = h.put_secret(&name, &[app], value, h.now(), &admin).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
    }
    let (runtime, _) = start_runtime(
        &h,
        config_with_secrets(&h, vec![h.url.clone()], r#"{"web":["shared"]}"#),
    );
    let root = secrets_root(&["web"]);
    runtime.attest().await.unwrap();
    assert_eq!(runtime.deliver(&root).await, Delivery::Complete);
    assert_eq!(
        std::fs::read(root.join("web").join("shared")).unwrap(),
        b"scoped"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn secret_files_wait_for_a_missing_secret_and_follow_a_renewal() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, _, admin) = app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(
        &h,
        config_with_secrets(&h, vec![h.url.clone()], r#"{"web":["model-key","later"]}"#),
    );
    let root = secrets_root(&["web"]);
    let web = root.join("web");
    runtime.attest().await.unwrap();
    assert_eq!(
        runtime.deliver(&root).await,
        Delivery::Incomplete(vec!["later".into()])
    );
    assert_eq!(std::fs::read(web.join("model-key")).unwrap(), b"v1");
    assert!(!web.join("later").exists());

    let (status, reply) = h
        .put_secret(&format!("{app}.later"), &[app], b"l1", h.now(), &admin)
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(runtime.deliver(&root).await, Delivery::Complete);
    assert_eq!(std::fs::read(web.join("later")).unwrap(), b"l1");

    // A changed value is served from the leaf's cache until the next renewal empties it.
    let (status, reply) = h
        .put_secret(
            &format!("{app}.model-key"),
            &[app],
            b"v2",
            h.now() + Duration::from_secs(1),
            &admin,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(runtime.deliver(&root).await, Delivery::Complete);
    assert_eq!(std::fs::read(web.join("model-key")).unwrap(), b"v1");
    runtime.attest().await.unwrap();
    assert_eq!(runtime.deliver(&root).await, Delivery::Complete);
    assert_eq!(std::fs::read(web.join("model-key")).unwrap(), b"v2");
    assert_eq!(mode(&web.join("model-key")), 0o444);
    assert_eq!(
        std::fs::read_dir(&web).unwrap().count(),
        2,
        "no temp file left"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn secret_files_are_written_by_the_running_runtime() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, _, admin) = app_with_secret(&h, b"v1").await;
    let (runtime, _) = start_runtime(
        &h,
        config_with_secrets(&h, vec![h.url.clone()], r#"{"web":["model-key","later"]}"#),
    );
    runtime.attest().await.unwrap();
    let socket = Socket::start(runtime);
    let web = socket.secrets.join("web");
    wait_for_file(&web.join("model-key"), b"v1").await;

    let (status, reply) = h
        .put_secret(&format!("{app}.later"), &[app], b"l1", h.now(), &admin)
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    wait_for_file(&web.join("later"), b"l1").await;

    let (status, health) = socket.get("/healthz").await;
    assert_eq!((status, &health["attested"]), (200, &json!(true)));
    let (status, secret) = socket.get(&format!("/v1/secrets/{app}.later")).await;
    assert_eq!(status, 200, "{secret}");
    assert_eq!(secret["value"], json!(b64(b"l1")));
    assert_eq!(socket.stop().await, Exit::Drained);
}

#[tokio::test]
async fn a_revoked_revision_gets_no_new_secret_files() {
    let Some(h) = nonce_clock_harness().await else {
        return;
    };
    let (app, hash, admin) = app_with_secret(&h, b"v1").await;
    let secrets = r#"{"web":["model-key","later"]}"#;
    let (runtime, _) = start_runtime(&h, config_with_secrets(&h, vec![h.url.clone()], secrets));
    let root = secrets_root(&["web"]);
    let web = root.join("web");
    runtime.attest().await.unwrap();
    assert_eq!(
        runtime.deliver(&root).await,
        Delivery::Incomplete(vec!["later".into()])
    );

    let payload = json!({ "compose_hash": hash, "issued_at": rfc3339(h.now()) });
    let (status, reply) = h
        .post(
            &format!("/v1/revisions/{hash}/revoke"),
            h.signed(context::CONTROL, payload, &admin),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, reply) = h
        .put_secret(&format!("{app}.later"), &[app], b"l1", h.now(), &admin)
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    assert_eq!(runtime.deliver(&root).await, Delivery::Revoked);
    assert!(runtime.is_revoked());
    assert!(!web.join("later").exists());
    assert_eq!(std::fs::read(web.join("model-key")).unwrap(), b"v1");
    assert_eq!(runtime.deliver(&root).await, Delivery::Revoked);

    // Revoked at birth: nothing is ever written.
    let (runtime, _) = start_runtime(&h, config_with_secrets(&h, vec![h.url.clone()], secrets));
    let Err(err) = runtime.attest().await else {
        panic!("a revoked revision attested");
    };
    assert_eq!(err.exit_code(), 78);
    let fresh = secrets_root(&["web"]);
    assert_eq!(runtime.deliver(&fresh).await, Delivery::Revoked);
    assert_eq!(std::fs::read_dir(fresh.join("web")).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fresh);
}
