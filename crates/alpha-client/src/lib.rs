//! Client for the three APIs of `alpha-kms`: a list of endpoints tried in turn on a connection
//! failure or a 5xx (never on a 4xx), one pinned TLS configuration, typed bodies for every route,
//! the error envelope as one error, and the signing helper for the Control bodies.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
#[cfg(feature = "acme")]
pub mod acme;
pub mod log;
pub mod metrics;
pub mod platform;
pub mod runtime;
pub mod tls;

use alpha_attest::{AttestationResult, InstanceEvidence};
use alpha_core::{
    AppId, ComposeHash, KeyId, OrgId, PrincipalId, SecretId, context, signing_digest,
};
use alpha_crypto::{PublicKey, Sealed};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use p256::ecdsa::signature::Verifier;
use p256::pkcs8::DecodePublicKey;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

pub use tls::{Identity, Pin};

pub type TimeProvider = Arc<dyn rustls::time_provider::TimeProvider>;

pub fn system_time_provider() -> TimeProvider {
    Arc::new(rustls::time_provider::DefaultTimeProvider)
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The KMS error envelope `{ "error": { code, message, request_id } }`.
    #[error(transparent)]
    Api(ApiError),
    /// No endpoint answered.
    #[error("{0}")]
    Connect(String),
    /// A pin, a body or a reply that does not have the expected shape.
    #[error("{0}")]
    Invalid(String),
}

impl From<alpha_channel::Error> for Error {
    fn from(e: alpha_channel::Error) -> Self {
        Error::Invalid(e.to_string())
    }
}

#[derive(Debug, Deserialize, thiserror::Error)]
#[error("{code}: {message} (request {request_id})")]
pub struct ApiError {
    pub code: String,
    pub message: String,
    pub request_id: String,
    /// The HTTP status the envelope came with.
    #[serde(skip)]
    pub status: u16,
}

#[derive(Deserialize)]
struct Envelope {
    error: ApiError,
}

/// The wire codes of the KMS and the runtime socket, so that a peer's code reaches a log line
/// only as one of ours.
const CODES: [&str; 14] = [
    "malformed",
    "signature_invalid",
    "nonce_invalid",
    "cert_invalid",
    "attestation_failed",
    "attestation_unknown",
    "policy_denied",
    "revision_revoked",
    "already_exists",
    "not_found",
    "rate_limited",
    "sealed",
    "internal",
    "not_attested",
];

impl Error {
    /// The error as a closed code: a peer's code outside [`CODES`] is `other`.
    pub fn kind(&self) -> &'static str {
        match self {
            Error::Api(e) => CODES
                .into_iter()
                .find(|code| *code == e.code)
                .unwrap_or("other"),
            Error::Connect(_) => "unreachable",
            Error::Invalid(_) => "invalid",
        }
    }
}

pub(crate) fn api_error(endpoint: &str, status: reqwest::StatusCode, bytes: &[u8]) -> Error {
    match serde_json::from_slice::<Envelope>(bytes) {
        Ok(envelope) => Error::Api(ApiError {
            status: status.as_u16(),
            ..envelope.error
        }),
        Err(_) => Error::Invalid(format!("{endpoint}: {status} without an error envelope")),
    }
}

/// `{ "key_id", "algorithm": "ed25519", "signature" }`; `key_id` is absent only on an
/// organization's root key registration, whose signer is not in the roster yet.
/// `authenticator_data` and `client_data_json` (base64url) carry a WebAuthn assertion and are
/// absent for `ed25519`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureObject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<KeyId>,
    pub algorithm: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_data_json: Option<String>,
}

/// The body of every Control mutation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub payload: Value,
    pub signature: SignatureObject,
}

/// Route 3 alone carries the value beside the signed document.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutSecretBody {
    pub payload: Value,
    pub signature: SignatureObject,
    pub value: String,
}

pub fn sign(ctx: &str, payload: Value, key_id: KeyId, key: &SigningKey) -> Result<Signed, Error> {
    sign_as(ctx, payload, Some(key_id), key)
}

/// A document a key signs for itself: the organization's root key registration, whose signer
/// the roster does not know yet.
pub fn sign_self(ctx: &str, payload: Value, key: &SigningKey) -> Result<Signed, Error> {
    sign_as(ctx, payload, None, key)
}

fn sign_as(
    ctx: &str,
    payload: Value,
    key_id: Option<KeyId>,
    key: &SigningKey,
) -> Result<Signed, Error> {
    let digest = signing_digest(ctx, &payload)
        .map_err(|e| Error::Invalid(format!("payload does not canonicalize: {e}")))?;
    Ok(Signed {
        payload,
        signature: SignatureObject {
            key_id,
            algorithm: "ed25519".into(),
            signature: BASE64_URL_SAFE_NO_PAD.encode(key.sign(&digest).to_bytes()),
            authenticator_data: None,
            client_data_json: None,
        },
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ready {
    pub sealed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Nonce {
    pub nonce: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestRequest {
    pub runtime_pubkey: String,
    pub nonce: String,
    pub evidence: InstanceEvidence,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestReply {
    pub certificate_chain: Vec<String>,
    pub not_after: String,
    pub attestation_result: AttestationResult,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Secret {
    pub value: String,
    pub content_sha256: String,
    pub issued_at: String,
}

/// `POST /v1/keys/derive`: 32 bytes, base64url.
#[derive(Clone, Serialize, Deserialize)]
pub struct DerivedKey {
    pub key: zeroize::Zeroizing<String>,
}

impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedKey")
            .field("key", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevisionRegistered {
    pub compose_hash: ComposeHash,
    pub app_id: AppId,
    pub org_id: OrgId,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevisionRevoked {
    pub compose_hash: ComposeHash,
    pub revoked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretPut {
    pub id: SecretId,
    pub name: String,
    pub app_ids: Vec<AppId>,
    pub content_sha256: String,
    pub issued_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretDeleted {
    pub name: String,
    pub deleted_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyRegistered {
    pub id: KeyId,
    pub principal_id: PrincipalId,
    pub org_id: OrgId,
    /// Only a root key registration answers with the stored key: it is how the organization
    /// learns whose root key holds its identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyRevoked {
    pub key_id: KeyId,
    pub revoked_at: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
}

/// `GET /v1/node/evidence`: the node's evidence in the shape an Instance sends, beside
/// `runtime_pubkey` (the P-256 SPKI DER) and its X-Wing key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "WireNodeEvidence")]
pub struct NodeEvidence {
    #[serde(flatten)]
    pub evidence: InstanceEvidence,
    pub runtime_pubkey: String,
    pub xwing_pubkey: PublicKey,
    pub compose_hash: ComposeHash,
}

/// A node built before Kata nodes names no `format`; its evidence is dstack. Only this reply
/// gets the default: `/v1/attest` and `join` bodies must name their format.
#[derive(Deserialize)]
struct WireNodeEvidence {
    #[serde(flatten)]
    evidence: serde_json::Map<String, Value>,
    runtime_pubkey: String,
    xwing_pubkey: PublicKey,
    compose_hash: ComposeHash,
}

impl TryFrom<WireNodeEvidence> for NodeEvidence {
    type Error = serde_json::Error;

    fn try_from(mut wire: WireNodeEvidence) -> Result<Self, Self::Error> {
        wire.evidence
            .entry("format")
            .or_insert_with(|| alpha_attest::EVIDENCE_FORMAT.into());
        Ok(Self {
            evidence: serde_json::from_value(Value::Object(wire.evidence))?,
            runtime_pubkey: wire.runtime_pubkey,
            xwing_pubkey: wire.xwing_pubkey,
            compose_hash: wire.compose_hash,
        })
    }
}

impl NodeEvidence {
    pub fn runtime_spki(&self) -> Result<Vec<u8>, Error> {
        decode("runtime_pubkey", &self.runtime_pubkey)
    }
}

/// A presented bearer against the expected one, compared by SHA-256 digest in constant time so
/// neither the value nor its length shows in the timing. An empty expected bearer matches nothing:
/// a Secret stored empty must not open the route to an empty token.
pub fn bearer_matches(presented: &[u8], expected: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    if expected.is_empty() {
        return false;
    }
    let (a, b) = (Sha256::digest(presented), Sha256::digest(expected));
    a.iter()
        .zip(b.iter())
        .fold(0u8, |diff, (x, y)| diff | (x ^ y))
        == 0
}

pub fn decode(field: &str, text: &str) -> Result<Vec<u8>, Error> {
    BASE64_URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Error::Invalid(format!("{field}: not base64url")))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapRequest {
    pub body_hpke: Sealed,
}

/// What `alpha bootstrap` seals to the node.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapBody {
    pub custodians: [PublicKey; 3],
    /// The node login role's one-time genesis password; a Kata node takes it only from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_password: Option<String>,
}

/// The reply as received; `payload` is typed only after its signature has been checked.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapReply {
    pub payload: Value,
    pub signature: NodeSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSignature {
    pub algorithm: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapPayload {
    pub shares_hpke: Vec<Sealed>,
    pub kms_ca_pem: String,
}

impl BootstrapReply {
    /// ECDSA P-256 (r‖s) by the node's runtime key over `signing_digest(NODE_BOOTSTRAP, payload)`.
    pub fn verify(&self, runtime_spki: &[u8]) -> Result<BootstrapPayload, Error> {
        let refuse = |m: &str| Error::Invalid(format!("bootstrap reply: {m}"));
        if self.signature.algorithm != "ecdsa-p256" {
            return Err(refuse("algorithm is not ecdsa-p256"));
        }
        let key = p256::ecdsa::VerifyingKey::from_public_key_der(runtime_spki)
            .map_err(|_| refuse("runtime_pubkey is not a P-256 SPKI"))?;
        let signature = decode("signature", &self.signature.signature)
            .ok()
            .and_then(|b| p256::ecdsa::Signature::from_slice(&b).ok())
            .ok_or_else(|| refuse("signature is not r‖s"))?;
        let digest = signing_digest(context::NODE_BOOTSTRAP, &self.payload)
            .map_err(|e| refuse(&format!("payload does not canonicalize: {e}")))?;
        key.verify(&digest, &signature)
            .map_err(|_| refuse("signature does not verify under the node's runtime key"))?;
        serde_json::from_value(self.payload.clone()).map_err(|e| refuse(&e.to_string()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsealRequest {
    pub share_hpke: Sealed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnsealReply {
    pub sealed: bool,
    pub shares: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    pub nonce: String,
    pub evidence: InstanceEvidence,
    pub xwing_pubkey: PublicKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinReply {
    pub tenant_kek_root: String,
    pub ca_key: String,
    pub ca_cert: String,
    /// The password a Kata peer reaches the database with; a Phala node sends none.
    #[serde(default)]
    pub database_password: Option<String>,
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Covers the slowest route: appraising evidence fetches PCS collateral through a PCCS whose
/// cache may be cold, and a sealed node generates a quote to answer the evidence route.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// A KMS reply: the largest are a Kata node's evidence, which carries init-data of up to
/// 1 MiB in base64, and a Secret, whose value came in under the KMS's 2 MiB request limit.
const REPLY_CAP: usize = 4 << 20;

/// Every HTTP client this crate builds: no connection or reply may hold a caller forever.
pub fn http() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
}

/// A builder for a connection pinned to `pin` (none: any chain, as the caller then checks the
/// peer itself). It follows no redirect, which would leave the pinned peer, and uses no proxy.
/// It sets no timeout: each caller picks its own.
///
/// # Errors
/// Fails when `pin` is malformed.
pub fn pinned_client(pin: Option<Pin>) -> Result<reqwest::ClientBuilder, Error> {
    Ok(outbound(tls::client_config(
        pin,
        None,
        system_time_provider(),
    )?))
}

/// As [`pinned_client`], presenting whatever `cert` resolves at each handshake, with `time` as
/// the clock certificate validity is judged by.
///
/// # Errors
/// Fails when `pin` is malformed.
pub fn renewing_client(
    pin: Pin,
    cert: Arc<dyn rustls::client::ResolvesClientCert>,
    time: TimeProvider,
) -> Result<reqwest::ClientBuilder, Error> {
    Ok(outbound(tls::renewing_client_config(pin, cert, time)?))
}

fn outbound(config: rustls::ClientConfig) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
}

/// A redirect would leave the pinned peer.
fn pinned_http(config: rustls::ClientConfig) -> reqwest::ClientBuilder {
    http()
        .tls_backend_preconfigured(config)
        .redirect(reqwest::redirect::Policy::none())
}

pub async fn read_capped(mut response: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if chunk.len() > cap.saturating_sub(body.len()) {
            return Err(format!("reply over {cap} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The responder every NVIDIA certificate names in its AIA.
pub const NVIDIA_OCSP_URL: &str = "https://ocsp.ndis.nvidia.com/";

/// The answer of the OCSP responder at `url` to the DER `request`. An error here is the
/// transport's, not a verdict on the certificate.
pub async fn fetch_ocsp(
    http: &reqwest::Client,
    url: &str,
    request: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let response = http
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
        .body(request)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| e.to_string())?;
    // NVIDIA's answers are about a kilobyte.
    read_capped(response, 64 << 10).await
}

pub struct Client {
    endpoints: Vec<String>,
    http: reqwest::Client,
}

impl Client {
    pub fn new(endpoints: Vec<String>, pin: Pin) -> Result<Self, Error> {
        Self::with_identity(endpoints, pin, None)
    }

    pub fn with_identity(
        endpoints: Vec<String>,
        pin: Pin,
        identity: Option<Identity>,
    ) -> Result<Self, Error> {
        Self::configured(endpoints, pin, identity, system_time_provider())
    }

    /// Everything the constructors above default: `time` is the clock the server's
    /// certificate validity is judged by.
    pub fn configured(
        endpoints: Vec<String>,
        pin: Pin,
        identity: Option<Identity>,
        time: TimeProvider,
    ) -> Result<Self, Error> {
        if endpoints.is_empty() {
            return Err(Error::Invalid("no endpoints".into()));
        }
        let http = pinned_http(tls::client_config(Some(pin), identity, time)?)
            .build()
            .map_err(|e| Error::Invalid(format!("http client: {e}")))?;
        Ok(Self {
            endpoints: endpoints
                .into_iter()
                .map(|e| e.trim_end_matches('/').to_owned())
                .collect(),
            http,
        })
    }

    /// Walks the endpoints: a connection failure, an unreadable reply or a 5xx moves to the next
    /// one, a 4xx is final.
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, Error> {
        let mut last = Error::Connect("no endpoints".into());
        for endpoint in &self.endpoints {
            let mut request = self
                .http
                .request(method.clone(), format!("{endpoint}{path}"));
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = match request.send().await {
                Ok(r) => r,
                Err(e) => {
                    last = Error::Connect(format!("{endpoint}: {e}"));
                    continue;
                }
            };
            let status = response.status();
            let bytes = match read_capped(response, REPLY_CAP).await {
                Ok(bytes) => bytes,
                Err(e) => {
                    last = Error::Connect(format!("{endpoint}: {e}"));
                    continue;
                }
            };
            if status.is_success() {
                return serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Invalid(format!("{method} {path}: reply: {e}")));
            }
            last = api_error(endpoint, status, &bytes);
            if !status.is_server_error() {
                return Err(last);
            }
        }
        Err(last)
    }

    async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, Error> {
        self.request(Method::POST, path, Some(&json!(body))).await
    }

    pub async fn ready(&self) -> Result<Ready, Error> {
        self.request(Method::GET, "/ready", None).await
    }

    // Instance API

    pub async fn attest_nonce(&self) -> Result<Nonce, Error> {
        self.request(Method::POST, "/v1/attest/nonce", None).await
    }

    pub async fn attest(&self, body: &AttestRequest) -> Result<AttestReply, Error> {
        self.post("/v1/attest", body).await
    }

    pub async fn get_secret(&self, name: &str) -> Result<Secret, Error> {
        self.request(Method::GET, &format!("/v1/secrets/{name}"), None)
            .await
    }

    pub async fn derive_key(&self, purpose: &str) -> Result<DerivedKey, Error> {
        self.post("/v1/keys/derive", &json!({ "purpose": purpose }))
            .await
    }

    // Control API

    pub async fn register_revision(&self, body: &Signed) -> Result<RevisionRegistered, Error> {
        self.post("/v1/revisions", body).await
    }

    pub async fn revoke_revision(
        &self,
        compose_hash: ComposeHash,
        body: &Signed,
    ) -> Result<RevisionRevoked, Error> {
        self.post(&format!("/v1/revisions/{compose_hash}/revoke"), body)
            .await
    }

    pub async fn put_secret(&self, name: &str, body: &PutSecretBody) -> Result<SecretPut, Error> {
        self.request(
            Method::PUT,
            &format!("/v1/secrets/{name}"),
            Some(&json!(body)),
        )
        .await
    }

    pub async fn delete_secret(&self, name: &str, body: &Signed) -> Result<SecretDeleted, Error> {
        self.post(&format!("/v1/secrets/{name}/delete"), body).await
    }

    pub async fn register_key(&self, body: &Signed) -> Result<KeyRegistered, Error> {
        self.post("/v1/keys", body).await
    }

    pub async fn revoke_key(&self, key_id: KeyId, body: &Signed) -> Result<KeyRevoked, Error> {
        self.post(&format!("/v1/keys/{key_id}/revoke"), body).await
    }

    // Node API; the evidence route is [`fetch_node_evidence`], the pin comes from its reply.

    pub async fn bootstrap(&self, body: &BootstrapRequest) -> Result<BootstrapReply, Error> {
        self.post("/v1/node/bootstrap", body).await
    }

    pub async fn unseal(&self, body: &UnsealRequest) -> Result<UnsealReply, Error> {
        self.post("/v1/node/unseal", body).await
    }

    pub async fn join(&self, body: &JoinRequest) -> Result<JoinReply, Error> {
        self.post("/v1/node/join", body).await
    }
}

/// What one handshake against an App's Endpoint proved. The Instance's leaf is issued by the
/// KMS CA, lives an hour and names its Revision in the second URI SAN, so the handshake is the
/// readable form of the attestation verdict: no route is asked, and
/// checking it needs no key of ours.
#[derive(Debug)]
pub enum Probe {
    /// A leaf chaining to the KMS CA carried the Revision asked about.
    Attested(tls::InstanceSans),
    /// A leaf chaining to the KMS CA carried a different Revision: during an in-place deploy the
    /// previous Instance answers until the new one has attested.
    OtherRevision(tls::InstanceSans),
    /// Nothing the KMS CA vouches for answered: still booting, still attesting, or not ours.
    Silent(String),
}

/// One attempt, with its own short timeout; the deadline over many attempts is the caller's.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Handshake with `url`, pinning the chain to the KMS CA and reading the Revision out of the
/// leaf.
pub async fn probe_instance(
    url: &str,
    kms_ca_pem: &str,
    expected: &ComposeHash,
    time: TimeProvider,
) -> Result<Probe, Error> {
    Ok(match instance_leaf(url, kms_ca_pem, time).await? {
        Err(why) => Probe::Silent(why),
        Ok((sans, _)) if sans.compose_hash == *expected => Probe::Attested(sans),
        Ok((sans, _)) => Probe::OtherRevision(sans),
    })
}

/// The SANs and the DER of the Instance leaf `url` presents under the KMS CA pin, or why no
/// handshake completed. Any HTTP answer means the handshake completed, so the status is not
/// looked at.
pub async fn instance_leaf(
    url: &str,
    kms_ca_pem: &str,
    time: TimeProvider,
) -> Result<Result<(tls::InstanceSans, Vec<u8>), String>, Error> {
    let ca = tls::cert_from_pem(kms_ca_pem)?;
    let http = pinned_http(tls::client_config(Some(Pin::Ca(ca)), None, time)?)
        .tls_info(true)
        .timeout(PROBE_TIMEOUT)
        .build()
        .map_err(|e| Error::Invalid(format!("http client: {e}")))?;
    let response = match http.get(url).send().await {
        Ok(response) => response,
        Err(e) => return Ok(Err(format!("{url}: {e}"))),
    };
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate().map(<[u8]>::to_vec))
        .ok_or_else(|| Error::Invalid("no server certificate on the connection".into()))?;
    Ok(Ok((
        tls::parse_instance_sans(&tls::uri_sans(&leaf)?)?,
        leaf,
    )))
}

/// A sealed node's evidence over an unpinned connection, together with the SPKI the server
/// proved possession of: the quote authenticates the node, and the caller must check that
/// this SPKI is the attested `runtime_pubkey` before anything is sealed to the node.
pub async fn fetch_node_evidence(
    endpoint: &str,
    nonce: &[u8; 32],
) -> Result<(NodeEvidence, Vec<u8>), Error> {
    let endpoint = endpoint.trim_end_matches('/');
    let http = pinned_http(tls::client_config(None, None, system_time_provider())?)
        .tls_info(true)
        .build()
        .map_err(|e| Error::Invalid(format!("http client: {e}")))?;
    let response = http
        .get(format!(
            "{endpoint}/v1/node/evidence?nonce={}",
            BASE64_URL_SAFE_NO_PAD.encode(nonce)
        ))
        .send()
        .await
        .map_err(|e| Error::Connect(format!("{endpoint}: {e}")))?;
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate().map(<[u8]>::to_vec))
        .ok_or_else(|| Error::Invalid("no server certificate on the connection".into()))?;
    let spki = tls::spki_of(&leaf)?;
    let status = response.status();
    let bytes = read_capped(response, REPLY_CAP)
        .await
        .map_err(|e| Error::Connect(format!("{endpoint}: {e}")))?;
    if !status.is_success() {
        return Err(api_error(endpoint, status, &bytes));
    }
    let evidence = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Invalid(format!("node evidence: {e}")))?;
    Ok((evidence, spki))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_bearer_matches_only_itself() {
        assert!(super::bearer_matches(b"right", b"right"));
        assert!(!super::bearer_matches(b"right", b"wrong"));
        assert!(!super::bearer_matches(b"right", b"right-longer"));
        assert!(!super::bearer_matches(b"", b"right"));
    }

    #[test]
    fn an_empty_expected_bearer_matches_nothing() {
        assert!(!super::bearer_matches(b"", b""));
        assert!(!super::bearer_matches(b"right", b""));
    }

    use super::*;

    fn round_trip(text: &str) -> serde_json::Result<String> {
        serde_json::to_string(&serde_json::from_str::<SignatureObject>(text)?)
    }

    #[test]
    fn a_signature_object_without_webauthn_fields_keeps_its_bytes() {
        for text in [
            r#"{"key_id":"01920000-0000-7000-8000-000000000001","algorithm":"ed25519","signature":"AAAA"}"#,
            r#"{"algorithm":"ed25519","signature":"AAAA"}"#,
        ] {
            assert_eq!(round_trip(text).unwrap(), text);
        }
    }

    #[test]
    fn a_signature_object_admits_the_webauthn_fields_and_nothing_else() {
        let text = r#"{"key_id":"01920000-0000-7000-8000-000000000001","algorithm":"ed25519","signature":"AAAA","authenticator_data":"AAAA","client_data_json":"e30"}"#;
        assert_eq!(round_trip(text).unwrap(), text);
        assert!(round_trip(r#"{"algorithm":"ed25519","signature":"AAAA","extra":1}"#).is_err());
    }

    #[test]
    fn a_control_reply_keeps_a_receipt_whose_shape_grew() {
        let receipt = json!({"document": {}, "signature": {}, "certificate_chain": [], "new": 1});
        let reply: RevisionRevoked = serde_json::from_value(json!({
            "compose_hash": format!("sha256:{}", "0".repeat(64)),
            "revoked_at": "2026-06-01T00:00:00Z",
            "receipt": receipt,
        }))
        .unwrap();
        assert_eq!(reply.receipt, Some(receipt));
    }

    #[test]
    fn bootstrap_reply_is_typed_only_after_its_signature_verifies() {
        use p256::ecdsa::signature::Signer as _;
        use p256::pkcs8::EncodePublicKey;
        let node = p256::ecdsa::SigningKey::from_bytes((&[3u8; 32]).into()).unwrap();
        let spki = node.verifying_key().to_public_key_der().unwrap().into_vec();
        let payload = serde_json::json!({
            "shares_hpke": [], "kms_ca_pem": "pem"
        });
        let sig: p256::ecdsa::Signature =
            node.sign(&signing_digest(context::NODE_BOOTSTRAP, &payload).unwrap());
        let reply = BootstrapReply {
            payload: payload.clone(),
            signature: NodeSignature {
                algorithm: "ecdsa-p256".into(),
                signature: BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes()),
            },
        };
        assert_eq!(reply.verify(&spki).unwrap().kms_ca_pem, "pem");
        let other = p256::ecdsa::SigningKey::from_bytes((&[4u8; 32]).into()).unwrap();
        let other_spki = other
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .into_vec();
        assert!(reply.verify(&other_spki).is_err());
        let mut tampered = reply.clone();
        tampered.payload["kms_ca_pem"] = serde_json::json!("other");
        assert!(tampered.verify(&spki).is_err());
        let mut alg = reply.clone();
        alg.signature.algorithm = "ed25519".into();
        assert!(alg.verify(&spki).is_err());
    }
}
