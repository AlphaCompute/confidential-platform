//! The Node API: evidence, bootstrap on an empty database, unseal from two shares, join from the
//! other node, and the start rule.

use std::sync::Arc;

use alpha_attest::{InstanceEvidence, report_data};
use alpha_client::tls::PeerCerts;
use alpha_client::{Client, Identity, JoinRequest, NodeEvidence, Pin, UnsealRequest};
use alpha_core::{context, signing_digest};
use alpha_crypto::{INFO_NODE_BOOTSTRAP, INFO_UNSEAL_SHARE, Sealed};
use axum::Json;
use axum::extract::{Extension, Query, State};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vsss_rs::Gf256;
use zeroize::Zeroizing;

use crate::audit;
use crate::body::Body;
use crate::error::ApiError;
use crate::instance::{check_nonce, decode32};
use crate::keys::{self, aead_open, aead_seal};
use crate::{Intermediates, Node, Phase, certs, random};

fn runtime_spki_sha256(node: &Node) -> [u8; 32] {
    Sha256::digest(&node.runtime_spki).into()
}

#[derive(Deserialize)]
pub struct NonceQuery {
    pub nonce: String,
}

pub async fn evidence(
    State(node): State<Arc<Node>>,
    Query(query): Query<NonceQuery>,
) -> Result<Json<NodeEvidence>, ApiError> {
    let nonce = decode32("nonce", &query.nonce)?;
    let xwing = node.xwing_public();
    let rd = report_data(&node.runtime_spki, &nonce, Some(xwing.as_bytes()));
    Ok(Json(NodeEvidence {
        evidence: node.evidence(&rd)?,
        runtime_pubkey: BASE64_URL_SAFE_NO_PAD.encode(&node.runtime_spki),
        xwing_pubkey: xwing,
        compose_hash: node.compose_hash,
    }))
}

pub use alpha_client::{BootstrapBody, BootstrapRequest};

pub async fn bootstrap(
    State(node): State<Arc<Node>>,
    Body(request, _): Body<BootstrapRequest>,
) -> Result<Json<Value>, ApiError> {
    if !node.is_sealed() {
        return Err(ApiError::new("already_exists", "node is already serving"));
    }
    let aad = runtime_spki_sha256(&node);
    let body = alpha_crypto::open(
        node.xwing_key(),
        INFO_NODE_BOOTSTRAP,
        &aad,
        &request.body_hpke,
    )
    .map_err(|e| ApiError::malformed(format!("body_hpke: {e}")))?;
    let body: BootstrapBody =
        serde_json::from_slice(&body).map_err(|e| ApiError::malformed(format!("body: {e}")))?;
    let now = node.now();
    if node.is_kata() {
        let password = body.database_password.ok_or_else(|| {
            ApiError::malformed("database_password: a Kata node takes its genesis password here")
        })?;
        node.use_database_password(Zeroizing::new(password));
    }

    let root = root_kek(&node)?;
    let tenant_kek_root = Zeroizing::new(random()?);
    let (ca_key_der, ca_cert_der) = certs::new_ca(now)?;
    let ca_key_der = Zeroizing::new(ca_key_der);
    let mut tx = node.begin().await?;
    let inserted = sqlx::query!(
        "insert into intermediate_keys (purpose, wrapped, public_part) values
           ('tenant-kek-root', $1, null), ('ca', $2, $3) on conflict (purpose) do nothing",
        aead_seal(&root, b"tenant-kek-root", tenant_kek_root.as_slice())?,
        aead_seal(&root, b"ca", &ca_key_der)?,
        ca_cert_der,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted != 2 {
        return Err(ApiError::new("already_exists", "database is not empty"));
    }
    audit::node("node.bootstrap", "ok", json!({}))
        .insert(&mut *tx)
        .await?;
    let password = if node.is_kata() {
        Some(set_role_password(&mut *tx, &root).await?)
    } else {
        None
    };
    tx.commit().await?;
    if let Some(password) = password {
        node.use_database_password(password);
    }

    let shares = Gf256::split_bytes(
        2,
        3,
        root.as_slice(),
        rand_core::UnwrapErr(getrandom::SysRng),
    )
    .map_err(|e| ApiError::internal(format!("shamir: {e:?}")))?;
    let shares_hpke: Vec<Sealed> = shares
        .iter()
        .zip(&body.custodians)
        .map(|(share, custodian)| alpha_crypto::seal(custodian, INFO_UNSEAL_SHARE, &aad, share))
        .collect::<Result<_, _>>()
        .map_err(|e| ApiError::internal(format!("seal share: {e}")))?;
    drop(root);
    let keys = Intermediates {
        tenant_kek_root,
        ca_key_der,
        ca_cert_der,
    };
    let payload = json!({
        "shares_hpke": shares_hpke,
        "kms_ca_pem": keys.ca_pem(),
    });
    let digest = signing_digest(context::NODE_BOOTSTRAP, &payload)
        .map_err(|e| ApiError::internal(format!("payload: {e}")))?;
    node.start_serving(keys)?;
    on_database(&node).await;
    let signature: p256::ecdsa::Signature = node.runtime_key.sign(&digest);
    Ok(Json(json!({
        "payload": payload,
        "signature": {
            "algorithm": "ecdsa-p256",
            "signature": BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        },
    })))
}

fn root_kek(_node: &Node) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    #[cfg(feature = "dev-root")]
    if let Some(root) = _node.dev_root_kek() {
        return Ok(root.clone());
    }
    Ok(Zeroizing::new(random()?))
}

/// The login role's password becomes the one derived from `root`, sent as a SCRAM verifier.
async fn set_role_password(
    conn: impl sqlx::PgExecutor<'_>,
    root: &[u8; 32],
) -> Result<Zeroizing<String>, ApiError> {
    let password = keys::database_password(root)?;
    let verifier = keys::scram_verifier(&password, &random::<16>()?)?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "alter role current_user password '{verifier}'"
    )))
    .execute(conn)
    .await?;
    Ok(password)
}

/// Unseal and the dev root: on Kata the root is also the database credential, and the role is
/// set to it again once the unwrap has proved the root.
pub async fn serve_from_root(node: &Node, root: &[u8; 32]) -> Result<(), ApiError> {
    if node.is_kata() {
        node.use_database_password(keys::database_password(root)?);
    }
    let keys = unwrap_intermediates(node, root).await?;
    if node.is_kata() {
        set_role_password(node.executor(), root).await?;
    }
    node.start_serving(keys)?;
    on_database(node).await;
    Ok(())
}

/// A Kata node fetched the platform document without the database while sealed; now the stored
/// row bounds it.
async fn on_database(node: &Node) {
    if node.is_kata() {
        crate::platform::start(node).await;
    }
}

/// Unwraps both rows under `root`.
pub async fn unwrap_intermediates(node: &Node, root: &[u8; 32]) -> Result<Intermediates, ApiError> {
    let unwrap = |purpose: &str, wrapped: Option<Vec<u8>>| {
        wrapped
            .and_then(|w| aead_open(root, purpose.as_bytes(), &w))
            .ok_or_else(|| {
                ApiError::malformed(format!("{purpose} does not unwrap under this root"))
            })
    };
    let tenant = sqlx::query_scalar!(
        "select wrapped from intermediate_keys where purpose = 'tenant-kek-root'"
    )
    .fetch_optional(node.executor())
    .await?;
    let ca =
        sqlx::query!("select wrapped, public_part from intermediate_keys where purpose = 'ca'")
            .fetch_optional(node.executor())
            .await?;
    let tenant_kek_root = <[u8; 32]>::try_from(unwrap("tenant-kek-root", tenant)?.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| ApiError::internal("tenant-kek-root is not 32 bytes"))?;
    let ca_key_der = unwrap("ca", ca.as_ref().map(|r| r.wrapped.clone()))?;
    Ok(Intermediates {
        tenant_kek_root,
        ca_key_der,
        ca_cert_der: ca.and_then(|r| r.public_part).unwrap_or_default(),
    })
}

pub async fn unseal(
    State(node): State<Arc<Node>>,
    Body(request, _): Body<UnsealRequest>,
) -> Result<Json<Value>, ApiError> {
    let aad = runtime_spki_sha256(&node);
    let share = alpha_crypto::open(
        node.xwing_key(),
        INFO_UNSEAL_SHARE,
        &aad,
        &request.share_hpke,
    )
    .map_err(|e| ApiError::malformed(format!("share_hpke: {e}")))?;
    let collected = {
        let mut phase = node.phase.write();
        let Phase::Sealed { shares } = &mut *phase else {
            return Err(ApiError::new("already_exists", "node is already serving"));
        };
        if !shares.contains(&*share) {
            shares.push(share.to_vec());
        }
        shares.clone()
    };
    if collected.len() < 2 {
        return Ok(Json(json!({ "sealed": true, "shares": collected.len() })));
    }
    let outcome = async {
        let root = Gf256::combine_bytes(&collected)
            .ok()
            .and_then(|r| <[u8; 32]>::try_from(r.as_slice()).ok())
            .map(Zeroizing::new)
            .ok_or_else(|| ApiError::malformed("shares do not combine"))?;
        serve_from_root(&node, &root).await
    }
    .await;
    if let Err(e) = outcome {
        if let Phase::Sealed { shares } = &mut *node.phase.write() {
            shares.clear();
        }
        // On Kata a wrong root is also a wrong database password: keep the refusal, not that.
        if audit::node("node.unseal", "denied", e.details())
            .insert(node.executor())
            .await
            .is_err()
        {
            alpha_client::error!("audit_insert_failed", action = "node.unseal");
        }
        return Err(e);
    }
    audit::node("node.unseal", "ok", json!({}))
        .insert(node.executor())
        .await?;
    Ok(Json(json!({ "sealed": false, "shares": 2 })))
}

pub async fn join(
    State(node): State<Arc<Node>>,
    Extension(peer): Extension<PeerCerts>,
    Body(request, _): Body<JoinRequest>,
) -> Result<Json<Value>, ApiError> {
    let leaf = peer
        .0
        .first()
        .ok_or_else(|| ApiError::new("cert_invalid", "no client certificate"))?;
    let spki = certs::spki_of(leaf)?;
    let actor = keys::sha256_hex(&spki);
    let result = join_inner(&node, &spki, &request).await;
    let (outcome, details) = match &result {
        Ok(compose_hash) => (
            "ok",
            json!({ "runtime_pubkey_sha256": actor, "compose_hash": compose_hash }),
        ),
        Err(e) => (e.outcome(), e.details()),
    };
    audit::node("node.join", outcome, details)
        .insert(node.executor())
        .await?;
    result?;
    let keys = node.intermediates()?;
    Ok(Json(json!({
        "tenant_kek_root": BASE64_URL_SAFE_NO_PAD.encode(keys.tenant_kek_root.as_slice()),
        "ca_key": BASE64_URL_SAFE_NO_PAD.encode(keys.ca_key_der.as_slice()),
        "ca_cert": BASE64_URL_SAFE_NO_PAD.encode(&keys.ca_cert_der),
        "database_password": node.database_password().as_deref(),
    })))
}

async fn join_inner(
    node: &Node,
    spki: &[u8],
    request: &JoinRequest,
) -> Result<alpha_core::ComposeHash, ApiError> {
    node.intermediates()?;
    let now = node.now();
    let nonce = decode32("nonce", &request.nonce)?;
    check_nonce(&node.nonce_key, &nonce, now)?;
    let doc = node
        .platform_document()
        .ok_or_else(|| ApiError::new("attestation_unknown", "no platform document"))?;
    let collateral = node.fetch_collateral(request.evidence.quote()).await?;
    let appraised = request.evidence.appraise(
        &nonce,
        spki,
        Some(request.xwing_pubkey.as_bytes()),
        &doc,
        &collateral,
        now,
    )?;
    // A Kata joiner's database address is a pinned literal of its init-data, so the Revision
    // already names the database; it has no credential to write the row with before this reply.
    if matches!(request.evidence, InstanceEvidence::Kata(_)) {
        return Ok(appraised.compose_hash);
    }
    let requested = sqlx::query_scalar!(
        "select exists(select 1 from audit_log
           where action = 'node.join.request' and outcome = 'ok'
             and details->>'runtime_pubkey_sha256' = $1
             and ts > now() - interval '10 minutes')",
        keys::sha256_hex(spki),
    )
    .fetch_one(node.executor())
    .await?;
    if !requested.unwrap_or(false) {
        return Err(ApiError::new(
            "not_found",
            "no node.join.request in the last 10 minutes",
        ));
    }
    Ok(appraised.compose_hash)
}

/// The start rule: sealed → the first endpoint whose `/ready` is 200 gets a
/// `node.join.request` row and a join; nothing ready → wait for unseal.
pub async fn try_join(node: &Node) -> Result<(), ApiError> {
    let doc = node
        .platform_document()
        .ok_or_else(|| ApiError::internal("no platform document to pin the other node"))?;
    for endpoint in node.kms_endpoints() {
        // One node per client: the nonce is bound to the node that minted it.
        let client = join_client(node, endpoint, &doc.kms_ca_pem, &doc.kms_revisions)?;
        if !client.ready().await.is_ok_and(|r| !r.sealed) {
            continue;
        }
        match join_via(node, &client, endpoint, doc.version).await {
            Ok(()) => return Ok(()),
            Err(e) => alpha_client::warn!(
                "join_failed",
                endpoint = alpha_client::log::Field::text(endpoint),
                error = e.code,
            ),
        }
    }
    Err(ApiError::internal("no ready node to join"))
}

async fn join_via(
    node: &Node,
    client: &Client,
    endpoint: &str,
    pinned_version: u64,
) -> Result<(), ApiError> {
    let http = |e: alpha_client::Error| ApiError::internal(format!("join: {e}"));
    let nonce_text = client.attest_nonce().await.map_err(http)?.nonce;
    let nonce = decode32("nonce", &nonce_text)?;
    if !node.is_kata() {
        audit::node(
            "node.join.request",
            "ok",
            json!({ "runtime_pubkey_sha256": keys::sha256_hex(&node.runtime_spki), "endpoint": endpoint }),
        )
        .insert(node.executor())
        .await?;
    }
    let xwing = node.xwing_public();
    let rd = report_data(&node.runtime_spki, &nonce, Some(xwing.as_bytes()));
    let reply = client
        .join(&JoinRequest {
            nonce: nonce_text,
            evidence: node.evidence(&rd)?,
            xwing_pubkey: xwing,
        })
        .await
        .map_err(http)?;
    let field = |name: &str, text: &str| {
        alpha_client::decode(name, text).map_err(|e| ApiError::internal(format!("join reply: {e}")))
    };
    let tenant_kek_root = Zeroizing::new(
        <[u8; 32]>::try_from(field("tenant_kek_root", &reply.tenant_kek_root)?.as_slice())
            .map_err(|_| ApiError::internal("join reply: tenant_kek_root"))?,
    );
    if node.is_kata() {
        let password = reply
            .database_password
            .ok_or_else(|| ApiError::internal("join reply: no database_password"))?;
        node.use_database_password(Zeroizing::new(password));
        // The peer was pinned by a document fetched without the database; one older than the
        // stored row may be a replay naming a retired Revision, so nothing from it is used.
        let stored = crate::platform::load_stored(node).await?;
        if stored.is_some_and(|s| s.document.version > pinned_version) {
            return Err(ApiError::internal(
                "the other node was pinned by a platform document older than the stored one",
            ));
        }
    }
    node.start_serving(Intermediates {
        tenant_kek_root,
        ca_key_der: Zeroizing::new(field("ca_key", &reply.ca_key)?),
        ca_cert_der: field("ca_cert", &reply.ca_cert)?,
    })?;
    on_database(node).await;
    Ok(())
}

/// An HTTPS client for the other node: our self-signed runtime certificate as identity, the
/// server pinned to `kms_ca_pem` and to a Revision in `kms_revisions`.
fn join_client(
    node: &Node,
    endpoint: &str,
    kms_ca_pem: &str,
    revisions: &[alpha_attest::KmsRevision],
) -> Result<Client, ApiError> {
    let internal = |e: alpha_client::Error| ApiError::internal(e.to_string());
    let ca = alpha_client::tls::cert_from_pem(kms_ca_pem).map_err(internal)?;
    let pin = Pin::CaAndRevisions(ca, revisions.iter().map(|r| r.compose_hash).collect());
    let cert = certs::self_signed(&certs::key_pair(node.runtime_pkcs8())?, node.now())?;
    let identity = Identity {
        chain: vec![cert],
        pkcs8: node.runtime_pkcs8().to_vec(),
    };
    Client::with_identity(vec![endpoint.to_owned()], pin, Some(identity)).map_err(internal)
}
