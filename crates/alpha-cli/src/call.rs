//! `alpha call <route>`: one signed Control body, the path derived from the payload.

use crate::Error;
use std::time::SystemTime;

use alpha_client::log::rfc3339;
use alpha_client::{Client, PutSecretBody, sign, sign_self};
use alpha_core::{ComposeHash, KeyId, OrgId, PrincipalId, SECRET_SALT_LEN, context};
use alpha_crypto::random;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePublicKey;
use reqwest::Method;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use alpha_channel::sha256_label;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Route {
    RegisterRevision,
    RevokeRevision,
    PutSecret,
    DeleteSecret,
    RegisterKey,
    RevokeKey,
}

impl Route {
    pub(crate) fn context(self) -> &'static str {
        match self {
            Self::RegisterRevision => context::REVISION,
            Self::RevokeRevision | Self::DeleteSecret | Self::RevokeKey => context::CONTROL,
            Self::PutSecret => context::SECRET,
            Self::RegisterKey => context::PRINCIPAL_KEY,
        }
    }
}

fn field<'a>(payload: &'a Value, name: &str) -> Result<&'a str, Error> {
    payload[name]
        .as_str()
        .ok_or_else(|| Error::invalid(format!("payload has no {name}")))
}

/// Fills `issued_at` when the payload lacks it (and, for a secret, `content_sha256` over a fresh
/// salt and the value), signs under the route's context (or `ctx`) and sends. The reply is
/// printed as received.
pub async fn run(
    client: &Client,
    route: Route,
    ctx: Option<&str>,
    signer: (KeyId, &SigningKey),
    mut payload: Value,
    value: Option<&[u8]>,
    now: SystemTime,
) -> Result<Value, Error> {
    let object = payload
        .as_object_mut()
        .ok_or_else(|| Error::invalid("payload is not a JSON object"))?;
    if route != Route::RegisterRevision && !object.contains_key("issued_at") {
        object.insert("issued_at".into(), json!(rfc3339(now)));
    }
    let salted = match (route, value) {
        (Route::PutSecret, Some(value)) => {
            if object.contains_key("content_sha256") {
                return Err(Error::invalid("content_sha256 is computed from --value"));
            }
            let salted = Zeroizing::new(
                [
                    random::<SECRET_SALT_LEN>()
                        .map_err(Error::other)?
                        .as_slice(),
                    value,
                ]
                .concat(),
            );
            object.insert("content_sha256".into(), json!(sha256_label(&salted)));
            Some(salted)
        }
        (Route::PutSecret, None) => return Err(Error::invalid("put-secret needs --value")),
        (_, Some(_)) => return Err(Error::invalid("--value is only for put-secret")),
        (_, None) => None,
    };
    let signed = sign(ctx.unwrap_or(route.context()), payload, signer.0, signer.1)?;
    let (method, path, body) = match route {
        Route::RegisterRevision => (Method::POST, "/v1/revisions".to_owned(), json!(signed)),
        Route::RevokeRevision => {
            let hash: ComposeHash = field(&signed.payload, "compose_hash")?
                .parse()
                .map_err(Error::context("compose_hash"))?;
            (
                Method::POST,
                format!("/v1/revisions/{hash}/revoke"),
                json!(signed),
            )
        }
        Route::PutSecret => {
            let name = field(&signed.payload, "name")?.to_owned();
            let body = PutSecretBody {
                payload: signed.payload,
                signature: signed.signature,
                value: BASE64_URL_SAFE_NO_PAD.encode(
                    salted
                        .as_deref()
                        .ok_or_else(|| Error::invalid("put-secret needs --value"))?,
                ),
            };
            (Method::PUT, format!("/v1/secrets/{name}"), json!(body))
        }
        Route::DeleteSecret => {
            let name = field(&signed.payload, "name")?.to_owned();
            (
                Method::POST,
                format!("/v1/secrets/{name}/delete"),
                json!(signed),
            )
        }
        Route::RegisterKey => (Method::POST, "/v1/keys".to_owned(), json!(signed)),
        Route::RevokeKey => {
            let id: KeyId = field(&signed.payload, "key_id")?
                .parse()
                .map_err(Error::context("key_id"))?;
            (Method::POST, format!("/v1/keys/{id}/revoke"), json!(signed))
        }
    };
    client
        .request(method, &path, Some(&body))
        .await
        .map_err(Error::from)
}

/// The organization's root key, which signs its own registration because the roster does not
/// know it yet. Sending the same document again is how the organization reads back whose root
/// key holds its identifier: its own reply, or `already_exists`.
pub async fn root_key(
    client: &Client,
    org_id: OrgId,
    principal_id: PrincipalId,
    label: &str,
    key: &SigningKey,
    now: SystemTime,
) -> Result<Value, Error> {
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .map_err(Error::context("spki"))?;
    let payload = json!({
        "org_id": org_id,
        "principal_id": principal_id,
        "public_key": BASE64_URL_SAFE_NO_PAD.encode(spki.as_bytes()),
        "label": label,
        "issued_at": rfc3339(now),
    });
    let signed = sign_self(context::ORG_ROOT_KEY, payload, key)?;
    client
        .request(Method::POST, "/v1/keys", Some(&json!(signed)))
        .await
        .map_err(Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_parse_and_name_their_context() {
        use clap::ValueEnum;
        let parse = |s| Route::from_str(s, false);
        assert_eq!(parse("put-secret").unwrap().context(), context::SECRET);
        assert_eq!(parse("revoke-key").unwrap().context(), context::CONTROL);
        assert!(parse("secrets").is_err());
    }
}
