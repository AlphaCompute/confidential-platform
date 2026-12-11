use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::ComposeHash;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsRevision {
    pub compose_hash: ComposeHash,
    pub build: String,
    pub source_url: String,
}

/// The Kata agent policy every init-data Revision must carry, as
/// [`InitData::check_policy`](crate::InitData::check_policy) reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KataPolicy {
    pub rules_sha256: ComposeHash,
    pub data_sha256: ComposeHash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SignerFields")]
pub struct Signer {
    pub origins: Vec<String>,
    pub rp_id: String,
    pub bundle_sha256: String,
    pub api_origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Oidc>,
}

/// The identity provider the signer page sends an owner to before a root claim. Only the
/// release-signed document names it, so the service that issues tickets cannot send an owner's
/// sign-in to a page of its choosing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oidc {
    pub authorization_endpoint: String,
    pub client_id: String,
}

#[derive(Deserialize)]
struct SignerFields {
    origins: Vec<String>,
    rp_id: String,
    bundle_sha256: String,
    api_origin: String,
    #[serde(default)]
    oidc: Option<Oidc>,
}

impl TryFrom<SignerFields> for Signer {
    type Error = String;

    fn try_from(f: SignerFields) -> Result<Self, Self::Error> {
        if !is_host(&f.rp_id) {
            return Err(format!(
                "signer.rp_id {:?} is not a lowercase host",
                f.rp_id
            ));
        }
        if f.origins.is_empty() {
            return Err("signer.origins is empty".into());
        }
        for origin in &f.origins {
            let on_rp_id = origin_host(origin)
                .and_then(|host| host.strip_suffix(f.rp_id.as_str()))
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
            if !on_rp_id {
                return Err(format!(
                    "signer.origins {origin:?} is not an https origin on {:?}",
                    f.rp_id
                ));
            }
        }
        if origin_host(&f.api_origin).is_none() {
            return Err(format!(
                "signer.api_origin {:?} is not an https origin",
                f.api_origin
            ));
        }
        if f.bundle_sha256
            .strip_prefix("sha256:")
            .and_then(crate::hex_bytes::<32>)
            .is_none()
        {
            return Err(format!(
                "signer.bundle_sha256 {:?} is not sha256:<64 lowercase hex>",
                f.bundle_sha256
            ));
        }
        if let Some(o) = &f.oidc {
            let endpoint = &o.authorization_endpoint;
            let https = endpoint
                .strip_prefix("https://")
                .map(|rest| rest.split_once('/').map_or(rest, |(host, _)| host))
                .map(|host| {
                    host.strip_suffix(":443")
                        .filter(|h| !h.contains(':'))
                        .unwrap_or(host)
                })
                .is_some_and(|host| origin_host(&format!("https://{host}")).is_some());
            if !https || endpoint.contains(['?', '#']) || o.client_id.is_empty() {
                return Err(format!(
                    "signer.oidc {o:?} needs an https authorization_endpoint without query or fragment and a client_id"
                ));
            }
        }
        Ok(Self {
            origins: f.origins,
            rp_id: f.rp_id,
            bundle_sha256: f.bundle_sha256,
            api_origin: f.api_origin,
            oidc: f.oidc,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CatalogKeyFields")]
pub struct CatalogKey {
    pub algorithm: String,
    pub public_key: String,
}

impl CatalogKey {
    pub fn verifying_key(&self) -> Option<ed25519_dalek::VerifyingKey> {
        if self.algorithm != "ed25519" {
            return None;
        }
        BASE64_URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
            .filter(|k| !k.is_weak())
    }
}

impl From<&ed25519_dalek::VerifyingKey> for CatalogKey {
    fn from(key: &ed25519_dalek::VerifyingKey) -> Self {
        Self {
            algorithm: "ed25519".into(),
            public_key: BASE64_URL_SAFE_NO_PAD.encode(key.to_bytes()),
        }
    }
}

#[derive(Deserialize)]
struct CatalogKeyFields {
    algorithm: String,
    public_key: String,
}

impl TryFrom<CatalogKeyFields> for CatalogKey {
    type Error = String;

    fn try_from(f: CatalogKeyFields) -> Result<Self, Self::Error> {
        if f.algorithm != "ed25519" {
            return Err(format!("catalog_key.algorithm {:?}", f.algorithm));
        }
        let key = Self {
            algorithm: f.algorithm,
            public_key: f.public_key,
        };
        if key.verifying_key().is_none() {
            return Err(format!(
                "catalog_key.public_key {:?} is not an Ed25519 public key in base64url",
                key.public_key
            ));
        }
        Ok(key)
    }
}

/// The host of a serialized `https` origin. A non-canonical origin is refused rather than
/// normalized, because the passkey check later compares origins byte for byte.
fn origin_host(origin: &str) -> Option<&str> {
    let rest = origin.strip_prefix("https://")?;
    let host = match rest.split_once(':') {
        None => rest,
        Some((host, port)) => {
            // `u16` parsing takes `+443` and `0443`, and a browser serializes neither of them,
            // nor the default port.
            if port.starts_with('0')
                || !port.bytes().all(|b| b.is_ascii_digit())
                || !matches!(port.parse::<u16>(), Ok(p) if p != 443)
            {
                return None;
            }
            host
        }
    };
    is_host(host).then_some(host)
}

fn is_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes.first() != Some(&b'-')
                && bytes.last() != Some(&b'-')
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        })
        && host.rsplit('.').next().is_some_and(|tld| {
            tld.bytes().any(|b| b.is_ascii_lowercase())
                && !tld
                    .strip_prefix("0x")
                    .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        })
}

#[cfg(test)]
mod tests {
    use base64::prelude::{BASE64_STANDARD_NO_PAD, BASE64_URL_SAFE};
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};

    use super::*;

    fn signer_on(rp_id: &str, field: &str, value: Value) -> Result<Signer, serde_json::Error> {
        let mut s = json!({
            "origins": [format!("https://{rp_id}")],
            "rp_id": rp_id,
            "bundle_sha256": format!("sha256:{}", "0".repeat(64)),
            "api_origin": "https://api.example"
        });
        s[field] = value;
        serde_json::from_value(s)
    }

    fn signer(field: &str, value: Value) -> Result<Signer, serde_json::Error> {
        signer_on("sign.example", field, value)
    }

    fn public_key() -> [u8; 32] {
        SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes()
    }

    fn catalog_key(algorithm: &str, public_key: &str) -> Result<CatalogKey, serde_json::Error> {
        serde_json::from_value(json!({ "algorithm": algorithm, "public_key": public_key }))
    }

    #[test]
    fn origin_is_a_serialized_https_origin() {
        for ok in [
            "https://api.example",
            "https://api.example:1",
            "https://api.example:65535",
            "https://api.example:8443",
            "https://localhost",
        ] {
            assert!(signer("api_origin", json!(ok)).is_ok(), "{ok:?}");
        }
        for bad in [
            "http://api.example",
            "https://API.example",
            "https://api.example/",
            "https://api.example/v1",
            "https://api.example?x",
            "https://api.example#x",
            "https://u@api.example",
            "https://api.example:",
            "https://api.example:0",
            "https://api.example:443",
            "https://api.example:+443",
            "https://api.example:0443",
            "https://api.example:65536",
            "https://api.example:99999999999999999999",
            "https://127.0.0.1",
            "https://[::1]",
            "https://api.example.",
            "https://-a.example",
            "https://a..example",
            "https://",
            "",
        ] {
            assert!(signer("api_origin", json!(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn signer_origins_sit_on_rp_id_at_a_label_boundary() {
        for ok in [
            "https://sign.example",
            "https://a.sign.example",
            "https://a.b.sign.example:8443",
        ] {
            assert!(signer("origins", json!([ok])).is_ok(), "{ok:?}");
        }
        for bad in [
            "https://evilsign.example",
            "https://sign.example.evil",
            "https://example",
            "https://other.example",
        ] {
            assert!(signer("origins", json!([bad])).is_err(), "{bad:?}");
        }
        for ok in ["https://localhost:8443", "https://localhost"] {
            assert!(
                signer_on("localhost", "origins", json!([ok])).is_ok(),
                "{ok:?}"
            );
        }
        assert!(signer_on("localhost", "origins", json!(["http://localhost:8443"])).is_err());
        for bad in [
            "",
            "Sign.example",
            "sign.example.",
            "127.0.0.1",
            "https://sign.example",
        ] {
            assert!(signer("rp_id", json!(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn signer_oidc_names_an_https_endpoint_and_a_client() {
        let oidc = |endpoint: &str, client: &str| {
            signer(
                "oidc",
                json!({ "authorization_endpoint": endpoint, "client_id": client }),
            )
        };
        assert!(oidc("https://id.example/authorize", "signer").is_ok());
        assert!(oidc("https://id.example:443/authorize", "signer").is_ok());
        assert!(
            signer("api_origin", json!("https://api.example"))
                .unwrap()
                .oidc
                .is_none()
        );
        for (endpoint, client) in [
            ("http://id.example/authorize", "signer"),
            ("https://id.example/authorize?x=1", "signer"),
            ("https://ID.example/authorize", "signer"),
            ("https://id.example:8443:443/authorize", "signer"),
            ("https://id.example:443:443/authorize", "signer"),
            ("https://id.0x7f/authorize", "signer"),
            ("https://id.example/authorize", ""),
        ] {
            assert!(oidc(endpoint, client).is_err(), "{endpoint:?} {client:?}");
        }
    }

    #[test]
    fn signer_refuses_empty_origins_and_bad_bundle_hashes() {
        assert!(signer("origins", json!([])).is_err());
        assert!(signer("origins", json!(["https://sign.example"])).is_ok());
        for bad in [
            format!("sha256:{}", "0".repeat(63)),
            format!("sha256:{}", "0".repeat(65)),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "g".repeat(64)),
            "0".repeat(64),
        ] {
            assert!(signer("bundle_sha256", json!(bad)).is_err(), "{bad:?}");
        }
        let good = format!("sha256:{}", "0".repeat(64));
        assert!(signer("bundle_sha256", json!(good)).is_ok());
    }

    #[test]
    fn signer_keeps_origin_order_and_duplicates_and_tolerates_unknown_fields() {
        let b = "https://b.sign.example";
        let a = "https://a.sign.example";
        assert_eq!(
            signer("origins", json!([b, a, b])).unwrap().origins,
            [b, a, b]
        );
        assert!(signer("later", json!(1)).is_ok());
        let key = json!({
            "algorithm": "ed25519",
            "public_key": BASE64_URL_SAFE_NO_PAD.encode(public_key()),
            "later": 1
        });
        assert!(serde_json::from_value::<CatalogKey>(key).is_ok());
    }

    #[test]
    fn catalog_key_is_an_ed25519_public_key_in_base64url() {
        let good = BASE64_URL_SAFE_NO_PAD.encode(public_key());
        assert_eq!(catalog_key("ed25519", &good).unwrap().public_key, good);
        let standard = BASE64_STANDARD_NO_PAD.encode(public_key());
        assert!(standard.contains('+') || standard.contains('/'));
        for (algorithm, public_key) in [
            ("ml-dsa", good.clone()),
            ("Ed25519", good.clone()),
            (
                "ed25519",
                BASE64_URL_SAFE_NO_PAD.encode(&public_key()[..31]),
            ),
            (
                "ed25519",
                BASE64_URL_SAFE_NO_PAD.encode([&public_key()[..], &[0]].concat()),
            ),
            ("ed25519", BASE64_URL_SAFE.encode(public_key())),
            ("ed25519", standard),
            ("ed25519", BASE64_URL_SAFE_NO_PAD.encode([0u8; 32])),
            ("ed25519", BASE64_URL_SAFE_NO_PAD.encode([7u8; 32])),
        ] {
            assert!(
                catalog_key(algorithm, &public_key).is_err(),
                "{algorithm:?} {public_key:?}"
            );
        }
    }
}
