//! The Control API: six mutations, each `{payload, signature}`, the organization taken from the key,
//! idempotent as the table says, one transaction with its audit row; every success carries the
//! node's receipt.

use std::sync::Arc;

use alpha_attest::PlatformDocument;
use alpha_core::{AppId, ComposeHash, KeyId, OrgId, PrincipalId, SecretId, context};
use axum::Json;
use axum::extract::{Path, State};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::pkcs8::DecodePublicKey;
use p256::pkcs8::EncodePublicKey;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgTransaction;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::Audit;
use crate::body::Body;
use crate::error::ApiError;
use crate::keys::{self, Chain, SignatureObject};
use alpha_client::log::rfc3339;

use crate::{Intermediates, Node};

/// A `revisions` row with what the checks need; exactly one of `compose` and `init_data` is set.
pub struct RevisionRow {
    pub app_id: Uuid,
    pub org_id: Uuid,
    pub compose: Option<String>,
    pub init_data: Option<String>,
    pub created_by_key: Uuid,
    pub signature: Value,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl RevisionRow {
    /// The signed bytes and the document their signature covers.
    pub(crate) fn signed(&self, compose_hash: ComposeHash) -> Result<(&str, Value), ApiError> {
        match (&self.compose, &self.init_data) {
            (Some(compose), None) => Ok((
                compose,
                json!({ "app_id": self.app_id, "compose": compose }),
            )),
            (None, Some(init_data)) => Ok((
                init_data,
                json!({ "app_id": self.app_id, "init_data": init_data, "digest": compose_hash }),
            )),
            _ => Err(ApiError::signature_invalid(
                "revision is neither a compose nor an init-data",
            )),
        }
    }
}

pub async fn load_revision(
    exec: impl sqlx::PgExecutor<'_>,
    compose_hash: ComposeHash,
) -> Result<Option<RevisionRow>, ApiError> {
    Ok(sqlx::query_as!(
        RevisionRow,
        "select app_id, org_id, compose, init_data, created_by_key, signature, created_at, revoked_at
         from revisions where compose_hash = $1",
        compose_hash.as_bytes().as_slice()
    )
    .fetch_optional(exec)
    .await?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub payload: Value,
    pub signature: SignatureObject,
}

/// Route 3 alone carries the value beside the signed document, in the clear or sealed to a node's
/// channel, and exactly one of the two.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutBody {
    pub payload: Value,
    pub signature: SignatureObject,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub sealed: Option<alpha_channel::secret::Sealed>,
}

const ISSUED_AT_WINDOW: Duration = Duration::minutes(5);

fn within_window(at: DateTime<Utc>, now: DateTime<Utc>) -> Result<DateTime<Utc>, ApiError> {
    if at.signed_duration_since(now).abs() > ISSUED_AT_WINDOW {
        return Err(ApiError::malformed("issued_at is outside ±5 minutes"));
    }
    Ok(at)
}

fn payload<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, ApiError> {
    serde_json::from_value(value.clone()).map_err(|e| ApiError::malformed(format!("payload: {e}")))
}

/// The signer must be active with a chain to the anchor; the signature covers `payload`.
async fn authorize(
    node: &Node,
    keys: &Intermediates,
    ctx: &str,
    body: &Signed,
    signed_at: DateTime<Utc>,
) -> Result<Chain, ApiError> {
    let doc = node.platform_document();
    let signer = doc.as_deref().and_then(|d| d.signer.as_ref());
    keys::check_shape(&body.signature)?;
    let chain = keys::verify_signed(
        node.executor(),
        &keys.tenant_kek_root,
        &body.signature,
        ctx,
        &body.payload,
        signed_at,
        signer,
    )
    .await?;
    if chain.key.revoked_at.is_some() {
        return Err(ApiError::signature_invalid("signing key is revoked"));
    }
    Ok(chain)
}

async fn audited(
    tx: &mut PgTransaction<'_>,
    chain: &Chain,
    action: &str,
    object: String,
    details: Value,
) -> Result<(), ApiError> {
    Audit {
        org_id: Some(chain.key.org_id),
        object: Some(object),
        details,
        ..Audit::new("principal", &chain.key.id.to_string(), action)
    }
    .insert(&mut **tx)
    .await?;
    Ok(())
}

async fn lock(tx: &mut PgTransaction<'_>, key: String) -> Result<(), ApiError> {
    sqlx::query!("select pg_advisory_xact_lock(hashtext($1))", key)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn created(inserted: Result<DateTime<Utc>, sqlx::Error>) -> Result<DateTime<Utc>, ApiError> {
    match inserted {
        Ok(t) => Ok(t),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(ApiError::new(
            "already_exists",
            "public_key is already registered",
        )),
        Err(e) => Err(e.into()),
    }
}

async fn denied(node: &Node, key_id: Option<KeyId>, action: &str, error: &ApiError) {
    let actor = key_id.map_or_else(|| "unregistered".to_owned(), |k| k.to_string());
    let _ = Audit {
        outcome: error.outcome(),
        details: error.details(),
        ..Audit::new("principal", &actor, action)
    }
    .insert(node.executor())
    .await;
}

fn receipted(
    node: &Node,
    route: &str,
    request: &Value,
    response: Value,
) -> Result<Value, ApiError> {
    let Value::Object(mut fields) = response else {
        return Err(ApiError::internal("a Control response is not an object"));
    };
    let receipt = node.receipt(route, request, Value::Object(fields.clone()))?;
    fields.insert("receipt".into(), receipt);
    Ok(Value::Object(fields))
}

/// A receipt that cannot be built is not audited as denied: the mutation and its row committed.
macro_rules! audited_route {
    ($node:expr, $body:expr, $request:expr, $action:literal, $inner:expr) => {{
        let result = $inner.await;
        if let Err(e) = &result {
            denied(&$node, $body.signature.key_id, $action, e).await;
        }
        result
            .and_then(|response| receipted(&$node, $action, &$request, response))
            .map(Json)
    }};
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevisionPayload {
    app_id: AppId,
    compose: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitDataRevisionPayload {
    app_id: AppId,
    init_data: String,
    digest: ComposeHash,
}

/// A compose Revision or a Kata init-data Revision, as the `revisions` row holds it: digest, App,
/// compose, init-data.
fn revision_payload(
    value: &Value,
    doc: Option<&PlatformDocument>,
) -> Result<(ComposeHash, AppId, Option<String>, Option<String>), ApiError> {
    if value.get("init_data").is_none() {
        let p: RevisionPayload = payload(value)?;
        let hash = alpha_core::check_registration(&p.compose, p.app_id)?;
        return Ok((hash, p.app_id, Some(p.compose), None));
    }
    let p: InitDataRevisionPayload = payload(value)?;
    let init_data = alpha_core::InitData::parse(p.init_data.clone())
        .map_err(|e| ApiError::malformed(e.to_string()))?;
    if init_data.app_id() != Some(p.app_id) {
        return Err(ApiError::malformed(format!(
            "init-data [data] app_id is not the app_id {}",
            p.app_id
        )));
    }
    let digest = init_data.digest();
    if digest != p.digest {
        return Err(ApiError::malformed(format!(
            "digest is not the init-data's {digest}"
        )));
    }
    check_kata_policy(&init_data, doc, "malformed")?;
    Ok((digest, p.app_id, None, Some(p.init_data)))
}

/// An init-data passes only under the agent policy the current platform document pins, at
/// registration and again on every attestation, so a Revision stored under an earlier pin, or
/// before any, gets no leaf once the pin moves. `miss` is the code for a policy off the pin; no
/// pin at all is always `policy_denied`.
pub(crate) fn check_kata_policy(
    init_data: &alpha_core::InitData,
    doc: Option<&PlatformDocument>,
    miss: &'static str,
) -> Result<(), ApiError> {
    let (pinned, kms_ca_pem) = doc
        .and_then(|d| Some((d.kata_policy.as_ref()?, d.kms_ca_pem.as_str())))
        .ok_or_else(|| {
            ApiError::new(
                "policy_denied",
                "the platform document pins no Kata agent policy",
            )
        })?;
    init_data
        .check_policy(pinned, kms_ca_pem)
        .map_err(|e| ApiError::new(miss, e.to_string()))
}

pub async fn register_revision(
    State(node): State<Arc<Node>>,
    Body(body, request): Body<Signed>,
) -> Result<Json<Value>, ApiError> {
    audited_route!(node, body, request, "revision.register", async {
        let keys = node.intermediates()?;
        let doc = node.platform_document();
        let chain = authorize(&node, &keys, context::REVISION, &body, node.now_utc()).await?;
        let (compose_hash, app_id, compose, init_data) =
            revision_payload(&body.payload, doc.as_deref())?;
        let org_id = chain.key.org_id;
        let mut tx = node.begin().await?;
        if let Some(existing) = load_revision(&mut *tx, compose_hash).await? {
            if existing.org_id != org_id {
                return Err(ApiError::not_found("no such revision"));
            }
            return Ok(revision_json(
                compose_hash,
                existing.app_id,
                org_id,
                existing.created_at,
            ));
        }
        lock(&mut tx, app_id.to_string()).await?;
        let other_org = sqlx::query_scalar!(
            "select exists(select 1 from revisions where app_id = $1 and org_id <> $2)",
            Uuid::from(app_id),
            org_id
        )
        .fetch_one(&mut *tx)
        .await?;
        if other_org.unwrap_or(false) {
            return Err(ApiError::not_found("app belongs to another organization"));
        }
        let created_at = sqlx::query_scalar!(
            "insert into revisions (compose_hash, app_id, org_id, compose, init_data, created_by_key, signature)
             values ($1, $2, $3, $4, $5, $6, $7) returning created_at",
            compose_hash.as_bytes().as_slice(),
            Uuid::from(app_id),
            org_id,
            compose,
            init_data,
            chain.key.id,
            json!(body.signature),
        )
        .fetch_one(&mut *tx)
        .await?;
        audited(
            &mut tx,
            &chain,
            "revision.register",
            format!("revision:{compose_hash}"),
            json!({ "app_id": app_id }),
        )
        .await?;
        tx.commit().await?;
        Ok(revision_json(
            compose_hash,
            app_id.into(),
            org_id,
            created_at,
        ))
    })
}

fn revision_json(
    hash: ComposeHash,
    app_id: Uuid,
    org_id: Uuid,
    created_at: DateTime<Utc>,
) -> Value {
    json!({
        "compose_hash": hash,
        "app_id": app_id,
        "org_id": org_id,
        "created_at": rfc3339(created_at.into()),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRevisionPayload {
    compose_hash: ComposeHash,
    issued_at: DateTime<Utc>,
}

pub async fn revoke_revision(
    State(node): State<Arc<Node>>,
    Path(path_hash): Path<String>,
    Body(body, request): Body<Signed>,
) -> Result<Json<Value>, ApiError> {
    audited_route!(node, body, request, "revision.revoke", async {
        let keys = node.intermediates()?;
        let p: RevokeRevisionPayload = payload(&body.payload)?;
        if path_hash != p.compose_hash.to_string() {
            return Err(ApiError::malformed("path and payload compose_hash differ"));
        }
        let at = within_window(p.issued_at, node.now_utc())?;
        let chain = authorize(&node, &keys, context::CONTROL, &body, at).await?;
        let mut tx = node.begin().await?;
        lock(&mut tx, format!("revision:{}", p.compose_hash)).await?;
        let revision = load_revision(&mut *tx, p.compose_hash)
            .await?
            .filter(|r| r.org_id == chain.key.org_id)
            .ok_or_else(|| ApiError::not_found("no such revision"))?;
        let revoked_at = match revision.revoked_at {
            Some(t) => t,
            None => {
                let t = sqlx::query_scalar!(
                    "update revisions set revoked_at = now() where compose_hash = $1 returning revoked_at",
                    p.compose_hash.as_bytes().as_slice()
                )
                .fetch_one(&mut *tx)
                .await?
                .ok_or_else(|| ApiError::internal("revoked_at was not set"))?;
                audited(
                    &mut tx,
                    &chain,
                    "revision.revoke",
                    format!("revision:{}", p.compose_hash),
                    json!({}),
                )
                .await?;
                t
            }
        };
        tx.commit().await?;
        Ok(json!({ "compose_hash": p.compose_hash, "revoked_at": rfc3339(revoked_at.into()) }))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretPayload {
    pub name: String,
    pub app_ids: Vec<AppId>,
    pub content_sha256: String,
    pub issued_at: DateTime<Utc>,
}

pub async fn put_secret(
    State(node): State<Arc<Node>>,
    Path(name): Path<String>,
    Body(
        PutBody {
            payload: document,
            signature,
            value,
            sealed,
        },
        request,
    ): Body<PutBody>,
) -> Result<Json<Value>, ApiError> {
    let body = Signed {
        payload: document,
        signature,
    };
    audited_route!(node, body, request, "secret.put", async {
        let keys = node.intermediates()?;
        let p: SecretPayload = payload(&body.payload)?;
        if p.name != name {
            return Err(ApiError::malformed("path and payload name differ"));
        }
        if p.app_ids.is_empty() {
            return Err(ApiError::malformed("app_ids is empty"));
        }
        // On the parsed body, because `"value": null` deserializes to `None` beside `sealed`.
        if request.get("value").is_some() == request.get("sealed").is_some() {
            return Err(ApiError::malformed("exactly one of value and sealed"));
        }
        let (sealed_for, value) = match (&value, &sealed) {
            (Some(value), None) => (
                None,
                Zeroizing::new(
                    BASE64_URL_SAFE_NO_PAD
                        .decode(value)
                        .map_err(|_| ApiError::malformed("value: expected base64url"))?,
                ),
            ),
            (None, Some(sealed)) => {
                let (channel, c2s) =
                    crate::channel::open_ticket(&keys.tenant_kek_root, &sealed.ticket, node.now())?;
                let (sealed_for, value) = alpha_channel::secret::open(
                    &channel,
                    &c2s,
                    &sealed.frame,
                    &name,
                    &body.payload,
                )
                .map_err(|e| ApiError::malformed(format!("sealed: {e}")))?;
                (Some(sealed_for), value)
            }
            _ => return Err(ApiError::malformed("exactly one of value and sealed")),
        };
        let content_sha256: [u8; 32] = p
            .content_sha256
            .strip_prefix("sha256:")
            .and_then(alpha_core::hex_bytes)
            .ok_or_else(|| ApiError::malformed("content_sha256: expected sha256:<hex>"))?;
        if value.len() < alpha_core::SECRET_SALT_LEN {
            return Err(ApiError::malformed(
                "value: expected the salt before the value",
            ));
        }
        if Sha256::digest(&value).as_slice() != content_sha256 {
            return Err(ApiError::malformed("content_sha256 does not match value"));
        }
        let at = within_window(p.issued_at, node.now_utc())?;
        let chain = authorize(&node, &keys, context::SECRET, &body, at).await?;
        let org_id = chain.key.org_id;
        // The payload names no organization, so a key of any organization can sign a verbatim copy
        // of it; the organization sealed beside the value is what keeps it with its owner.
        if sealed_for.is_some_and(|sealed_for| Uuid::from(sealed_for) != org_id) {
            return Err(ApiError::malformed(
                "sealed: the value was sealed for another organization",
            ));
        }
        let app_ids: Vec<Uuid> = p.app_ids.iter().map(|a| Uuid::from(*a)).collect();
        let mut tx = node.begin().await?;
        lock(&mut tx, format!("{org_id}/{name}")).await?;
        let foreign = sqlx::query_scalar!(
            "select exists(select 1 from revisions where app_id = any($1) and org_id <> $2)",
            &app_ids,
            org_id
        )
        .fetch_one(&mut *tx)
        .await?;
        if foreign.unwrap_or(false) {
            return Err(ApiError::not_found(
                "an app belongs to another organization",
            ));
        }
        let existing = sqlx::query!(
            "select id, issued_at from secrets where org_id = $1 and name = $2",
            org_id,
            name
        )
        .fetch_optional(&mut *tx)
        .await?;
        let id = match &existing {
            Some(row) if row.issued_at >= at => {
                return Err(ApiError::new(
                    "already_exists",
                    "a put with a later issued_at is stored",
                ));
            }
            Some(row) => row.id,
            None => SecretId::mint().into(),
        };
        let org_key = keys::org_key(&keys.tenant_kek_root, org_id.into(), &chain.anchor_spki)?;
        let ciphertext =
            alpha_crypto::aead_seal(&org_key, &keys::secret_aad(id, &body.payload)?, &value)?;
        sqlx::query!(
            "insert into secrets (id, org_id, name, app_ids, ciphertext, content_sha256, document, signed_by_key, signature, issued_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             on conflict (org_id, name) do update set app_ids = $4, ciphertext = $5, content_sha256 = $6,
               document = $7, signed_by_key = $8, signature = $9, issued_at = $10, deleted_at = null",
            id,
            org_id,
            name,
            &app_ids,
            ciphertext,
            content_sha256.as_slice(),
            body.payload,
            chain.key.id,
            json!(body.signature),
            at,
        )
        .execute(&mut *tx)
        .await?;
        audited(
            &mut tx,
            &chain,
            "secret.put",
            format!("secret:{name}"),
            json!({ "app_ids": app_ids }),
        )
        .await?;
        tx.commit().await?;
        Ok(json!({
            "id": id, "name": name, "org_id": org_id, "app_ids": app_ids,
            "content_sha256": p.content_sha256, "issued_at": rfc3339(at.into()),
        }))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteSecretPayload {
    name: String,
    issued_at: DateTime<Utc>,
}

/// The value is erased but the row stays, with the delete's `issued_at`, so a put replayed
/// within the window is still older than what is stored.
pub async fn delete_secret(
    State(node): State<Arc<Node>>,
    Path(name): Path<String>,
    Body(body, request): Body<Signed>,
) -> Result<Json<Value>, ApiError> {
    audited_route!(node, body, request, "secret.delete", async {
        let keys = node.intermediates()?;
        let p: DeleteSecretPayload = payload(&body.payload)?;
        if p.name != name {
            return Err(ApiError::malformed("path and payload name differ"));
        }
        let at = within_window(p.issued_at, node.now_utc())?;
        let chain = authorize(&node, &keys, context::CONTROL, &body, at).await?;
        let org_id = chain.key.org_id;
        let mut tx = node.begin().await?;
        lock(&mut tx, format!("{org_id}/{name}")).await?;
        let row = sqlx::query!(
            "select issued_at, document, deleted_at from secrets where org_id = $1 and name = $2",
            org_id,
            name
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("no such secret"))?;
        let deleted_at = match row.deleted_at {
            Some(t) if row.document == body.payload => t,
            _ if row.issued_at >= at => {
                return Err(ApiError::new(
                    "already_exists",
                    "a put or delete with a later issued_at is stored",
                ));
            }
            Some(_) => return Err(ApiError::not_found("no such secret")),
            None => {
                let t = sqlx::query_scalar!(
                    r#"update secrets set app_ids = '{}', ciphertext = '', content_sha256 = '',
                       document = $3, signed_by_key = $4, signature = $5, issued_at = $6, deleted_at = now()
                     where org_id = $1 and name = $2 returning deleted_at as "deleted_at!""#,
                    org_id,
                    name,
                    body.payload,
                    chain.key.id,
                    json!(body.signature),
                    at,
                )
                .fetch_one(&mut *tx)
                .await?;
                audited(
                    &mut tx,
                    &chain,
                    "secret.delete",
                    format!("secret:{name}"),
                    json!({}),
                )
                .await?;
                t
            }
        };
        tx.commit().await?;
        Ok(json!({ "name": name, "deleted_at": rfc3339(deleted_at.into()) }))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyPayload {
    principal_id: PrincipalId,
    public_key: String,
    #[serde(rename = "label")]
    _label: String,
    issued_at: DateTime<Utc>,
}

/// The degenerate registration: the organization's own identifier, because the signer is not in
/// the roster and cannot be asked which organization it belongs to.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootKeyPayload {
    org_id: OrgId,
    principal_id: PrincipalId,
    public_key: String,
    #[serde(rename = "label")]
    _label: String,
    issued_at: DateTime<Utc>,
}

fn registered_spki(public_key: &str) -> Result<Vec<u8>, ApiError> {
    let spki = BASE64_URL_SAFE_NO_PAD
        .decode(public_key)
        .map_err(|_| ApiError::malformed("public_key: not base64url"))?;
    if ed25519_dalek::VerifyingKey::from_public_key_der(&spki).is_ok() {
        return Ok(spki);
    }
    let p256 = p256::PublicKey::from_public_key_der(&spki)
        .map_err(|_| ApiError::malformed("public_key: not an Ed25519 or P-256 SPKI"))?;
    // Refused rather than normalized: two encodings of one key would occupy two rows of
    // `unique (public_key)` and claim two organizations.
    if p256.to_public_key_der().ok().as_ref().map(|d| d.as_bytes()) != Some(spki.as_slice()) {
        return Err(ApiError::malformed(
            "public_key: a P-256 SPKI must carry an uncompressed point on the named curve",
        ));
    }
    Ok(spki)
}

/// A missing `key_id` is the organization's root key registering itself; anything else is a
/// key an existing one endorses.
pub async fn register_key(
    State(node): State<Arc<Node>>,
    Body(body, request): Body<Signed>,
) -> Result<Json<Value>, ApiError> {
    audited_route!(node, body, request, "key.register", async {
        let keys = node.intermediates()?;
        match body.signature.key_id {
            Some(_) => register_endorsed_key(&node, &keys, &body).await,
            None => register_root_key(&node, &keys, &body).await,
        }
    })
}

async fn register_endorsed_key(
    node: &Node,
    keys: &Intermediates,
    body: &Signed,
) -> Result<Value, ApiError> {
    let p: KeyPayload = payload(&body.payload)?;
    let spki = registered_spki(&p.public_key)?;
    let at = within_window(p.issued_at, node.now_utc())?;
    let chain = authorize(node, keys, context::PRINCIPAL_KEY, body, at).await?;
    let id: Uuid = KeyId::mint().into();
    let mut tx = node.begin().await?;
    let inserted = sqlx::query_scalar!(
        "insert into principal_keys (id, org_id, principal_id, public_key, document, registered_by_key, signature)
         values ($1, $2, $3, $4, $5, $6, $7) returning created_at",
        id,
        chain.key.org_id,
        Uuid::from(p.principal_id),
        spki,
        body.payload,
        chain.key.id,
        json!(body.signature),
    )
    .fetch_one(&mut *tx)
    .await;
    let created_at = created(inserted)?;
    audited(
        &mut tx,
        &chain,
        "key.register",
        format!("key:{id}"),
        json!({ "principal_id": p.principal_id }),
    )
    .await?;
    tx.commit().await?;
    Ok(json!({
        "id": id, "principal_id": p.principal_id, "org_id": chain.key.org_id,
        "created_at": rfc3339(created_at.into()),
    }))
}

/// Nobody authorizes this: the organization claims its identifier once, and afterwards the only
/// question the route answers is whose key is stored against it — its own document back means
/// its own key, `already_exists` means somebody else claimed it first.
async fn register_root_key(
    node: &Node,
    keys: &Intermediates,
    body: &Signed,
) -> Result<Value, ApiError> {
    let p: RootKeyPayload = payload(&body.payload)?;
    let spki = registered_spki(&p.public_key)?;
    within_window(p.issued_at, node.now_utc())?;
    let doc = node.platform_document();
    let signer = doc.as_deref().and_then(|d| d.signer.as_ref());
    keys::check_shape(&body.signature)?;
    let digest = alpha_core::signing_digest(context::ORG_ROOT_KEY, &body.payload)
        .map_err(|e| ApiError::malformed(format!("payload: {e}")))?;
    keys::verify_signature(&spki, &digest, &body.signature, signer)?;
    let org_id = Uuid::from(p.org_id);
    let mut tx = node.begin().await?;
    lock(&mut tx, org_id.to_string()).await?;
    let claimed = sqlx::query!(
        "select id, principal_id, public_key, created_at from principal_keys
         where org_id = $1 and registered_by_key is null",
        org_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(row) = claimed {
        if row.public_key != spki {
            return Err(ApiError::new(
                "already_exists",
                "org_id is registered to another root key",
            ));
        }
        return Ok(root_key_json(
            row.id,
            row.principal_id,
            org_id,
            &row.public_key,
            row.created_at,
        ));
    }
    let id: Uuid = KeyId::mint().into();
    let check = keys::anchor_check(&keys.tenant_kek_root, p.org_id, &spki)?;
    let inserted = sqlx::query_scalar!(
        "insert into principal_keys (id, org_id, principal_id, public_key, document, signature, anchor_check)
         values ($1, $2, $3, $4, $5, $6, $7) returning created_at",
        id,
        org_id,
        Uuid::from(p.principal_id),
        spki,
        body.payload,
        json!(body.signature),
        check.as_slice(),
    )
    .fetch_one(&mut *tx)
    .await;
    let created_at = created(inserted)?;
    Audit {
        org_id: Some(org_id),
        object: Some(format!("key:{id}")),
        details: json!({ "principal_id": p.principal_id, "root": true }),
        ..Audit::new("principal", &id.to_string(), "key.register")
    }
    .insert(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(root_key_json(
        id,
        Uuid::from(p.principal_id),
        org_id,
        &spki,
        created_at,
    ))
}

fn root_key_json(
    id: Uuid,
    principal_id: Uuid,
    org_id: Uuid,
    spki: &[u8],
    created_at: DateTime<Utc>,
) -> Value {
    json!({
        "id": id,
        "principal_id": principal_id,
        "org_id": org_id,
        "public_key": BASE64_URL_SAFE_NO_PAD.encode(spki),
        "created_at": rfc3339(created_at.into()),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeKeyPayload {
    key_id: KeyId,
    reason: String,
    issued_at: DateTime<Utc>,
}

pub async fn revoke_key(
    State(node): State<Arc<Node>>,
    Path(path_id): Path<String>,
    Body(body, request): Body<Signed>,
) -> Result<Json<Value>, ApiError> {
    audited_route!(node, body, request, "key.revoke", async {
        let keys = node.intermediates()?;
        let p: RevokeKeyPayload = payload(&body.payload)?;
        if path_id != p.key_id.to_string() {
            return Err(ApiError::malformed("path and payload key_id differ"));
        }
        if !matches!(p.reason.as_str(), "retired" | "compromised") {
            return Err(ApiError::malformed(
                "reason: expected retired or compromised",
            ));
        }
        let at = within_window(p.issued_at, node.now_utc())?;
        let chain = authorize(&node, &keys, context::CONTROL, &body, at).await?;
        let mut tx = node.begin().await?;
        lock(&mut tx, format!("key:{}", p.key_id)).await?;
        let target = keys::load_key(&mut *tx, p.key_id.into())
            .await?
            .filter(|k| k.org_id == chain.key.org_id)
            .ok_or_else(|| ApiError::not_found("no such key"))?;
        let (revoked_at, reason) = match (target.revoked_at, target.revocation_reason) {
            (Some(t), Some(reason)) if reason == "retired" && p.reason == "compromised" => {
                sqlx::query!(
                    "update principal_keys set revocation_reason = 'compromised' where id = $1",
                    target.id,
                )
                .execute(&mut *tx)
                .await?;
                audited(
                    &mut tx,
                    &chain,
                    "key.revoke",
                    format!("key:{}", target.id),
                    json!({ "reason": p.reason }),
                )
                .await?;
                (t, p.reason.clone())
            }
            (Some(t), Some(reason)) => (t, reason),
            _ => {
                let t = sqlx::query_scalar!(
                    "update principal_keys set revoked_at = now(), revocation_reason = $2::principal_key_revocation
                     where id = $1 returning revoked_at",
                    target.id,
                    p.reason as _,
                )
                .fetch_one(&mut *tx)
                .await?
                .ok_or_else(|| ApiError::internal("revoked_at was not set"))?;
                audited(
                    &mut tx,
                    &chain,
                    "key.revoke",
                    format!("key:{}", target.id),
                    json!({ "reason": p.reason }),
                )
                .await?;
                (t, p.reason.clone())
            }
        };
        tx.commit().await?;
        Ok(
            json!({ "key_id": target.id, "revoked_at": rfc3339(revoked_at.into()), "reason": reason }),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registered_key_is_ed25519_or_an_uncompressed_p256_spki() {
        use ed25519_dalek::pkcs8::EncodePublicKey as _;
        let b64 = |bytes: &[u8]| BASE64_URL_SAFE_NO_PAD.encode(bytes);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32])
            .verifying_key()
            .to_public_key_der()
            .unwrap();
        assert_eq!(
            registered_spki(&b64(ed25519.as_bytes())).unwrap(),
            ed25519.as_bytes()
        );

        let captured = b64(&crate::webauthn::tests::spki(
            &crate::webauthn::tests::vector(),
        ));
        let uncompressed = registered_spki(&captured).unwrap();
        assert_eq!(b64(&uncompressed), captured);

        // SEQUENCE { algorithm identifier, BIT STRING { 0x02|0x03 ‖ x } }: the same key, compressed.
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        let point = p256::PublicKey::from_public_key_der(&uncompressed)
            .unwrap()
            .to_sec1_point(true);
        let compressed = [
            &[0x30, 0x39][..],
            &uncompressed[2..23],
            &[0x03, 0x22, 0x00],
            point.as_bytes(),
        ]
        .concat();
        assert_eq!(
            p256::PublicKey::from_public_key_der(&compressed).unwrap(),
            p256::PublicKey::from_public_key_der(&uncompressed).unwrap()
        );
        let e = registered_spki(&b64(&compressed)).unwrap_err();
        assert_eq!(e.code, "malformed");
        assert!(e.message.contains("uncompressed point"), "{}", e.message);

        let e = registered_spki(&b64(&[0x5a; 91])).unwrap_err();
        assert_eq!(e.code, "malformed");
    }
}
