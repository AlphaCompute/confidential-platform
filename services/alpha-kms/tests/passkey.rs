//! Passkey signatures against a real Postgres (`DATABASE_URL`; skipped without it).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::sync::Arc;
use std::time::SystemTime;

use alpha_client::log::rfc3339;
use alpha_core::{AppId, ComposeHash, KeyId, OrgId, PrincipalId, context};
use alpha_kms::platform;
use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

fn origin() -> String {
    webauthn_vector()["origin"].as_str().unwrap().to_owned()
}

/// Publishes the document as `version` with a signer on `origins`, or without a signer if none.
async fn set_signer(h: &Harness, version: u64, origins: &[&str]) {
    let mut doc = platform_document(KEYED);
    doc["version"] = json!(version);
    if let Some(api_origin) = origins.first() {
        doc["signer"] = json!({
            "origins": origins,
            "rp_id": webauthn_vector()["rp_id"],
            "bundle_sha256": format!("sha256:{}", "0".repeat(64)),
            "api_origin": api_origin,
        });
    }
    h.release.set(doc);
    platform::reload(&h.node).await.unwrap();
}

struct PasskeyOrg {
    org: OrgId,
    root: (KeyId, Passkey),
    admin: (KeyId, Passkey),
}

fn registered(reply: &Value) -> KeyId {
    reply["id"].as_str().unwrap().parse().unwrap()
}

/// A fresh organization claimed by passkey `seed`, which registers passkey `seed + 1` as admin.
async fn passkey_org(h: &Harness, seed: u8) -> PasskeyOrg {
    let org = OrgId::mint();
    let root = Passkey::new(seed);
    let (status, reply) = h.post("/v1/keys", root.claim(org, h.now())).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let root = (registered(&reply), root);

    let admin = Passkey::new(seed + 1);
    let body = root.1.signed(
        context::PRINCIPAL_KEY,
        json!({ "principal_id": PrincipalId::mint(), "public_key": admin.spki_b64(),
                "label": "admin passkey", "issued_at": rfc3339(h.now()) }),
        Some(root.0),
    );
    let (status, reply) = h.post("/v1/keys", body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    PasskeyOrg {
        org,
        root,
        admin: (registered(&reply), admin),
    }
}

fn put_body(
    name: &str,
    app_ids: &[AppId],
    value: &[u8],
    issued_at: SystemTime,
    signer: &(KeyId, Passkey),
) -> Value {
    let mut body = signer.1.signed(
        context::SECRET,
        put_payload(name, app_ids, value, issued_at),
        Some(signer.0),
    );
    body["value"] = json!(b64(&salted(value)));
    body
}

async fn put(h: &Harness, name: &str, body: Value) -> (StatusCode, Value) {
    h.call(reqwest::Method::PUT, &format!("/v1/secrets/{name}"), body)
        .await
}

fn assertion_body(assertion: &Value, key_id: Option<&Value>) -> Value {
    let mut signature = json!({
        "algorithm": "webauthn-es256",
        "signature": assertion["signature"],
        "authenticator_data": assertion["authenticator_data"],
        "client_data_json": assertion["client_data_json"],
    });
    if let Some(key_id) = key_id {
        signature["key_id"] = key_id.clone();
    }
    json!({ "payload": assertion["payload"], "signature": signature })
}

#[tokio::test]
async fn a_device_passkey_claims_its_organization_and_registers_a_key() {
    let v = webauthn_vector();
    let (a0, a1) = (&v["assertions"][0], &v["assertions"][1]);
    let at: SystemTime =
        chrono::DateTime::parse_from_rfc3339(a0["payload"]["issued_at"].as_str().unwrap())
            .unwrap()
            .into();
    let Some(h) = harness_with_clock(Arc::new(move || at)).await else {
        return;
    };
    let org: Uuid = a0["payload"]["org_id"].as_str().unwrap().parse().unwrap();
    let claim = assertion_body(a0, None);

    let message = refused(h.post("/v1/keys", claim.clone()).await, "signature_invalid");
    assert!(message.contains("no signer"), "{message}");
    let rows =
        sqlx::query_scalar::<_, i64>("select count(*) from principal_keys where org_id = $1")
            .bind(org)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(rows, 0);
    assert_eq!(denied(&h, "key.register").await, "signature_invalid");

    set_signer(&h, 2, &[&origin()]).await;

    let (status, root) = h.post("/v1/keys", claim.clone()).await;
    assert_eq!(status, StatusCode::OK, "{root}");
    verified(
        &h,
        &root,
        "key.register",
        &claim,
        json!({ "org_id": org, "public_key": v["credential"]["spki"] }),
    );
    let (status, again) = h.post("/v1/keys", claim.clone()).await;
    assert_eq!((status, &again["id"]), (StatusCode::OK, &root["id"]));

    let endorsed = assertion_body(a1, Some(&root["id"]));
    let (status, second) = h.post("/v1/keys", endorsed.clone()).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    verified(
        &h,
        &second,
        "key.register",
        &endorsed,
        json!({ "principal_id": a1["payload"]["principal_id"], "org_id": org }),
    );

    let second_id = Uuid::from(registered(&second));
    let keys = h.node.intermediates().unwrap();
    let doc = h.node.platform_document().unwrap();
    let chain = alpha_kms::keys::walk_chain(
        &h.pool,
        &keys.tenant_kek_root,
        second_id,
        h.node.now_utc(),
        doc.signer.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(json!(b64(&chain.anchor_spki)), v["credential"]["spki"]);
    assert_eq!(
        json!(b64(&chain.key.public_key)),
        a1["payload"]["public_key"]
    );
    let refused = alpha_kms::keys::walk_chain(
        &h.pool,
        &keys.tenant_kek_root,
        second_id,
        h.node.now_utc(),
        None,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(refused.code, "signature_invalid");
}

#[tokio::test]
async fn a_passkey_signed_revision_attests_reads_its_secret_and_derives_its_key() {
    let Some(h) = harness().await else {
        return;
    };
    let (PasskeyOrg { org, root, .. }, app, _) = passkey_app(&h, 61).await;

    let (status, reply) = h.attest(KEYED).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(
        reply["attestation_result"]["revision"]["org_id"],
        json!(org)
    );

    let instance = h.instance_client().await;
    let (status, secret) = send(instance.get(format!("{}/v1/secrets/passkey-secret", h.url))).await;
    assert_eq!(status, StatusCode::OK, "{secret}");
    assert_eq!(secret["value"], json!(b64(b"passkey value")));

    let (status, derived) = derive(&h, &instance, json!({ "purpose": "hmac" })).await;
    assert_eq!(status, StatusCode::OK, "{derived}");
    let intermediates = h.node.intermediates().unwrap();
    let org_key =
        alpha_kms::keys::org_key(&intermediates.tenant_kek_root, org, &root.1.spki()).unwrap();
    let app_key = alpha_kms::keys::app_key(&org_key, app, "hmac").unwrap();
    assert_eq!(derived["key"], json!(b64(app_key.as_slice())));
}

#[tokio::test]
async fn a_second_passkey_signs_every_control_route() {
    let Some(h) = harness().await else {
        return;
    };
    set_signer(&h, 2, &[&origin()]).await;
    let PasskeyOrg { org, admin, .. } = passkey_org(&h, 63).await;
    let by_admin = |ctx: &str, payload: Value| admin.1.signed(ctx, payload, Some(admin.0));

    let (payload, expected) = canonical_compose();
    let hash = &expected["compose_hash"];
    let body = by_admin(context::REVISION, payload);
    for _ in 0..2 {
        let (status, reply) = h.post("/v1/revisions", body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        verified(
            &h,
            &reply,
            "revision.register",
            &body,
            json!({ "compose_hash": hash, "org_id": org }),
        );
    }

    let path = format!("/v1/revisions/{}/revoke", hash.as_str().unwrap());
    let body = by_admin(
        context::CONTROL,
        json!({ "compose_hash": hash, "issued_at": rfc3339(h.now()) }),
    );
    let (status, first) = h.post(&path, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    verified(
        &h,
        &first,
        "revision.revoke",
        &body,
        json!({ "compose_hash": hash }),
    );
    let (status, again) = h.post(&path, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    verified(
        &h,
        &again,
        "revision.revoke",
        &body,
        json!({ "compose_hash": hash, "revoked_at": first["revoked_at"] }),
    );

    let app = AppId::mint();
    let body = put_body("passkey-value", &[app], b"by value", h.now(), &admin);
    let (status, reply) = put(&h, "passkey-value", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    verified(
        &h,
        &reply,
        "secret.put",
        &body,
        json!({ "name": "passkey-value", "org_id": org }),
    );

    let payload = put_payload("passkey-sealed", &[app], b"sealed", h.now());
    let sealed = h.sealed(&payload, org, &salted(b"sealed")).await;
    let mut body = by_admin(context::SECRET, payload);
    body["sealed"] = sealed;
    let (status, reply) = put(&h, "passkey-sealed", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    verified(
        &h,
        &reply,
        "secret.put",
        &body,
        json!({ "name": "passkey-sealed", "org_id": org }),
    );

    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&[65u8; 32]);
    let principal_id = PrincipalId::mint();
    let body = by_admin(
        context::PRINCIPAL_KEY,
        json!({ "principal_id": principal_id, "public_key": spki_b64(&ed25519),
                "label": "ed25519 under a passkey", "issued_at": rfc3339(h.now()) }),
    );
    let (status, reply) = h.post("/v1/keys", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    verified(
        &h,
        &reply,
        "key.register",
        &body,
        json!({ "principal_id": principal_id, "org_id": org }),
    );
    let ed25519 = (registered(&reply), ed25519);
    let (status, reply) = h
        .put_secret("passkey-chain", &[app], b"chained", h.now(), &ed25519)
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let path = format!("/v1/keys/{}/revoke", ed25519.0);
    let body = by_admin(
        context::CONTROL,
        json!({ "key_id": ed25519.0, "reason": "retired", "issued_at": rfc3339(h.now()) }),
    );
    let (status, first) = h.post(&path, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    verified(
        &h,
        &first,
        "key.revoke",
        &body,
        json!({ "key_id": ed25519.0, "reason": "retired" }),
    );
    let (status, again) = h.post(&path, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    verified(
        &h,
        &again,
        "key.revoke",
        &body,
        json!({ "key_id": ed25519.0, "revoked_at": first["revoked_at"] }),
    );
}

/// Under a document whose signer lists the vector's origin: a passkey organization, the keyed
/// capture as a Revision of its App signed by its admin, and `passkey-secret` put for that App.
async fn passkey_app(h: &Harness, seed: u8) -> (PasskeyOrg, AppId, ComposeHash) {
    set_signer(h, 2, &[&origin()]).await;
    let org = passkey_org(h, seed).await;
    let app = AppId::mint();
    let compose = text(KEYED, "app-compose.json");
    let signature = org.admin.1.signature(
        context::REVISION,
        &json!({ "app_id": app, "compose": compose }),
        Some(org.admin.0),
    );
    let hash = h
        .insert_signed_revision(org.org, app, compose, org.admin.0, signature)
        .await;
    let body = put_body(
        "passkey-secret",
        &[app],
        b"passkey value",
        h.now(),
        &org.admin,
    );
    let (status, reply) = put(h, "passkey-secret", body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    (org, app, hash)
}

/// Asserts a 400 with `expected` and no receipt, and returns the message.
fn refused((status, reply): (StatusCode, Value), expected: &str) -> String {
    assert_eq!(
        (status, code(&reply)),
        (StatusCode::BAD_REQUEST, expected),
        "{reply}"
    );
    assert!(reply.get("receipt").is_none(), "{reply}");
    reply["error"]["message"].as_str().unwrap().to_owned()
}

/// Asserts the last `action` audit row was denied and returns its code.
async fn denied(h: &Harness, action: &str) -> Value {
    let (_, outcome, details) = h.audit(action).await.pop().unwrap();
    assert_eq!(outcome, "denied", "{details}");
    details["code"].clone()
}

#[tokio::test]
async fn without_a_signer_no_passkey_signature_verifies_anywhere() {
    let Some(h) = harness().await else {
        return;
    };
    let (PasskeyOrg { admin, .. }, app, hash) = passkey_app(&h, 71).await;
    let instance = h.instance_client().await;
    let by_admin = |ctx: &str, payload: Value| admin.1.signed(ctx, payload, Some(admin.0));
    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&[73u8; 32]);
    let (status, reply) = h
        .post(
            "/v1/keys",
            by_admin(
                context::PRINCIPAL_KEY,
                json!({ "principal_id": PrincipalId::mint(), "public_key": spki_b64(&ed25519),
                        "label": "ed25519 under a passkey", "issued_at": rfc3339(h.now()) }),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let ed25519 = (registered(&reply), ed25519);

    set_signer(&h, 3, &[]).await;
    let no_signer = |reply| {
        let message = refused(reply, "signature_invalid");
        assert!(message.contains("no signer"), "{message}");
    };

    let (payload, _) = canonical_compose();
    no_signer(
        h.post("/v1/revisions", by_admin(context::REVISION, payload))
            .await,
    );
    no_signer(
        h.post(
            &format!("/v1/revisions/{hash}/revoke"),
            by_admin(
                context::CONTROL,
                json!({ "compose_hash": hash, "issued_at": rfc3339(h.now()) }),
            ),
        )
        .await,
    );
    no_signer(
        put(
            &h,
            "no-signer",
            put_body("no-signer", &[app], b"refused", h.now(), &admin),
        )
        .await,
    );
    no_signer(
        h.post(
            "/v1/keys",
            by_admin(
                context::PRINCIPAL_KEY,
                json!({ "principal_id": PrincipalId::mint(),
                        "public_key": Passkey::new(75).spki_b64(),
                        "label": "refused", "issued_at": rfc3339(h.now()) }),
            ),
        )
        .await,
    );
    no_signer(
        h.post(
            &format!("/v1/keys/{}/revoke", ed25519.0),
            by_admin(
                context::CONTROL,
                json!({ "key_id": ed25519.0, "reason": "retired", "issued_at": rfc3339(h.now()) }),
            ),
        )
        .await,
    );
    no_signer(
        h.post("/v1/keys", Passkey::new(77).claim(OrgId::mint(), h.now()))
            .await,
    );
    no_signer(
        h.put_secret("ed25519-no-signer", &[app], b"refused", h.now(), &ed25519)
            .await,
    );
    assert_eq!(denied(&h, "secret.put").await, "signature_invalid");

    no_signer(h.attest(KEYED).await);
    no_signer(send(instance.get(format!("{}/v1/secrets/passkey-secret", h.url))).await);
    no_signer(derive(&h, &instance, json!({ "purpose": "hmac" })).await);

    h.register_key(&h.root, 90).await;
    assert_eq!(h.secrets_named("no-signer").await, 0);
    assert_eq!(h.secrets_named("ed25519-no-signer").await, 0);
}

#[tokio::test]
async fn a_passkey_signature_on_an_origin_the_document_dropped_no_longer_verifies() {
    let Some(h) = harness().await else {
        return;
    };
    let (PasskeyOrg { admin, .. }, app, _) = passkey_app(&h, 81).await;
    let other = "https://localhost:9443";

    set_signer(&h, 3, &[other]).await;
    let message = refused(
        put(
            &h,
            "dropped-origin",
            put_body("dropped-origin", &[app], b"refused", h.now(), &admin),
        )
        .await,
        "signature_invalid",
    );
    assert!(message.contains("signer.origins"), "{message}");
    let message = refused(h.attest(KEYED).await, "signature_invalid");
    assert!(message.contains("signer.origins"), "{message}");

    set_signer(&h, 4, &[other, &origin()]).await;
    let later = h.now() + std::time::Duration::from_secs(1);
    let (status, reply) = put(
        &h,
        "dropped-origin",
        put_body("dropped-origin", &[app], b"restored", later, &admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, reply) = h.attest(KEYED).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

#[tokio::test]
async fn another_organizations_passkey_or_a_grafted_link_does_not_sign() {
    let Some(h) = harness().await else {
        return;
    };
    set_signer(&h, 2, &[&origin()]).await;
    let x = passkey_org(&h, 66).await;
    let y = passkey_org(&h, 68).await;
    let app = AppId::mint();

    let mut body = x.admin.1.signed(
        context::SECRET,
        put_payload("across", &[app], b"refused", h.now()),
        Some(y.root.0),
    );
    body["value"] = json!(b64(&salted(b"refused")));
    refused(put(&h, "across", body).await, "signature_invalid");

    // Would pass if the chain walk stopped verifying each link's registration under its parent.
    sqlx::query("update principal_keys set org_id = $1, registered_by_key = $2 where id = $3")
        .bind(Uuid::from(y.org))
        .bind(Uuid::from(y.root.0))
        .bind(Uuid::from(x.admin.0))
        .execute(&h.pool)
        .await
        .unwrap();
    let message = refused(
        put(
            &h,
            "grafted",
            put_body("grafted", &[app], b"refused", h.now(), &x.admin),
        )
        .await,
        "signature_invalid",
    );
    assert!(
        message.contains("not registered by its parent"),
        "{message}"
    );

    assert_eq!(h.secrets_named("across").await, 0);
    assert_eq!(h.secrets_named("grafted").await, 0);
}

#[tokio::test]
async fn a_stored_passkey_signature_without_its_assertion_fields_is_invalid_not_malformed() {
    let Some(h) = harness().await else {
        return;
    };
    let (PasskeyOrg { admin, .. }, app, hash) = passkey_app(&h, 85).await;

    sqlx::query(
        "update revisions set signature = signature - 'client_data_json' where compose_hash = $1",
    )
    .bind(hash.as_bytes().as_slice())
    .execute(&h.pool)
    .await
    .unwrap();
    refused(h.attest(KEYED).await, "signature_invalid");

    sqlx::query(
        "update principal_keys set signature = signature - 'authenticator_data' where id = $1",
    )
    .bind(Uuid::from(admin.0))
    .execute(&h.pool)
    .await
    .unwrap();
    refused(
        put(
            &h,
            "stripped",
            put_body("stripped", &[app], b"refused", h.now(), &admin),
        )
        .await,
        "signature_invalid",
    );
    assert_eq!(h.secrets_named("stripped").await, 0);
}

#[tokio::test]
async fn a_passkey_body_without_its_assertion_fields_is_malformed() {
    let Some(h) = harness().await else {
        return;
    };
    set_signer(&h, 2, &[&origin()]).await;
    let PasskeyOrg { admin, .. } = passkey_org(&h, 87).await;
    let app = AppId::mint();

    for field in ["client_data_json", "authenticator_data"] {
        let mut body = put_body("shapeless", &[app], b"refused", h.now(), &admin);
        body["signature"].as_object_mut().unwrap().remove(field);
        refused(put(&h, "shapeless", body).await, "malformed");
        assert_eq!(denied(&h, "secret.put").await, "malformed", "{field}");
    }
    assert_eq!(h.secrets_named("shapeless").await, 0);

    let mut claim = Passkey::new(89).claim(OrgId::mint(), h.now());
    let signature = claim["signature"].as_object_mut().unwrap();
    signature.remove("client_data_json");
    signature.remove("authenticator_data");
    refused(h.post("/v1/keys", claim).await, "malformed");
    assert_eq!(denied(&h, "key.register").await, "malformed");
}

#[tokio::test]
async fn concurrent_key_revocations_settle_on_compromised_with_one_audit_per_change() {
    let Some(h) = harness().await else {
        return;
    };
    for seed in 20..28 {
        let (id, _) = h.register_key(&h.root, seed).await;
        let h = &h;
        let revoke = |reason: &str| {
            let payload = json!({ "key_id": id, "reason": reason, "issued_at": rfc3339(h.now()) });
            let body = h.signed(context::CONTROL, payload, &h.root);
            let path = format!("/v1/keys/{id}/revoke");
            async move { h.post(&path, body).await }
        };
        let ((s1, r1), (s2, r2)) = tokio::join!(revoke("compromised"), revoke("retired"));
        assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK), "{r1} {r2}");
        let stored: String =
            sqlx::query_scalar("select revocation_reason::text from principal_keys where id = $1")
                .bind(id.to_string().parse::<Uuid>().unwrap())
                .fetch_one(&h.pool)
                .await
                .unwrap();
        assert_eq!(stored, "compromised");
        assert_eq!(r1["reason"], "compromised");
        assert!(r2["reason"] == "compromised" || r2["reason"] == "retired");
        assert_eq!(r1["revoked_at"], r2["revoked_at"]);
        let audits: i64 = sqlx::query_scalar(
            "select count(*) from audit_log where action = 'key.revoke' and object = $1",
        )
        .bind(format!("key:{id}"))
        .fetch_one(&h.pool)
        .await
        .unwrap();
        assert_eq!(audits, if r2["reason"] == "retired" { 2 } else { 1 });
    }
}
