//! `alpha sign`: one release signature added to the artifact of a platform document, and
//! `--check`, which verifies one under the compiled-in key set and prints the pins a tenant puts
//! in its compose.

use crate::Error;
use std::time::SystemTime;

use alpha_attest::PlatformDocument;
use alpha_client::platform::{self, ReleaseKeys, SignedDocument};
use alpha_core::{ComposeHash, InitData};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::Value;

/// One more signature on the artifact, by a key of the set that has not signed it yet.
/// Signing garbage is refused: the document must already be a platform document. Every
/// `kms_revisions` entry must be one of the supplied node Revisions, a dstack compose or a Kata
/// init-data; the KMS sees only a Kata node's digest, so its init-data must pass the document's
/// own `kata_policy` here, as a tenant's does at registration.
pub fn sign(
    mut artifact: SignedDocument,
    key: &SigningKey,
    keys: &ReleaseKeys,
    composes: &[String],
    init_data: &[String],
) -> Result<SignedDocument, Error> {
    validate(&artifact, composes, init_data)?;
    let before = platform::count_signatures(&artifact, keys).map_err(Error::other)?;
    artifact.add_signature(key).map_err(Error::other)?;
    counted_once_more(&artifact, keys, before)?;
    Ok(artifact)
}

/// A signature by a key outside the set is skipped when counting, so a signing key that is not in
/// the set would otherwise pass.
fn counted_once_more(
    artifact: &SignedDocument,
    keys: &ReleaseKeys,
    before: usize,
) -> Result<(), Error> {
    let after = platform::count_signatures(artifact, keys).map_err(Error::other)?;
    if after.checked_sub(before) != Some(1) {
        return Err(Error::invalid(
            "the signing key is not in the release key set",
        ));
    }
    Ok(())
}

/// `sign` with a signature made outside this process, over the `digest` of the artifact, by one
/// key of the set; the checks are `sign`'s.
///
/// # Errors
/// `sign`'s, or the signature verifies under no key of the set.
pub fn attach(
    mut artifact: SignedDocument,
    signature: &[u8],
    keys: &ReleaseKeys,
    composes: &[String],
    init_data: &[String],
) -> Result<SignedDocument, Error> {
    validate(&artifact, composes, init_data)?;
    let before = platform::count_signatures(&artifact, keys).map_err(Error::other)?;
    artifact
        .attach_signature(keys, signature)
        .map_err(Error::other)?;
    counted_once_more(&artifact, keys, before)?;
    Ok(artifact)
}

/// The document is a platform document and `kms_revisions` is exactly the supplied bytes.
///
/// # Errors
/// The document is malformed or `kms_revisions` and the supplied bytes differ.
pub fn validate(
    artifact: &SignedDocument,
    composes: &[String],
    init_data: &[String],
) -> Result<(), Error> {
    let doc = serde_json::from_value::<PlatformDocument>(artifact.document.clone())
        .map_err(Error::context("document"))?;
    let mut supplied = Vec::new();
    for compose in composes {
        // An init-data is TOML, so it cannot pass as a compose and skip the policy check.
        alpha_core::parse(compose.as_bytes()).map_err(Error::context("compose"))?;
        supplied.push(alpha_core::compose_hash(compose));
    }
    for toml in init_data {
        let init_data = InitData::parse(toml.clone()).map_err(Error::other)?;
        let digest = init_data.digest();
        let pinned = doc
            .kata_policy
            .as_ref()
            .ok_or_else(|| Error::invalid("the document pins no kata_policy for an init-data"))?;
        init_data
            .check_policy(pinned, &doc.kms_ca_pem)
            .map_err(Error::context(format!("init-data {digest}")))?;
        supplied.push(digest);
    }
    let listed: Vec<ComposeHash> = doc.kms_revisions.iter().map(|r| r.compose_hash).collect();
    if let Some(extra) = supplied.iter().find(|d| !listed.contains(d)) {
        return Err(Error::invalid(format!("{extra} is not in kms_revisions")));
    }
    if let Some(missing) = listed.iter().find(|d| !supplied.contains(d)) {
        return Err(Error::invalid(format!(
            "kms_revisions {missing}: no compose or init-data supplied"
        )));
    }
    Ok(())
}

/// A platform document as a new artifact nobody has signed yet, anything else as
/// `{document, signatures}`. The document is tried first: it allows unknown fields, so a field
/// named `signatures` does not make it an artifact.
pub fn artifact(input: Value) -> Result<SignedDocument, Error> {
    match serde_json::from_value::<PlatformDocument>(input.clone()) {
        Ok(_) => Ok(SignedDocument {
            document: input,
            signatures: Vec::new(),
        }),
        Err(e) if input.get("document").is_none() => Err(Error::invalid(format!("document: {e}"))),
        Err(_) => serde_json::from_value(input).map_err(Error::context("artifact")),
    }
}

/// What a signature would change, one line per changed value: `- /path: old` and `+ /path: new`
/// against the published `previous` artifact, which must carry the version one below the
/// document's and at least one signature by a key of the set: at a move to a larger set the
/// published document carries only the old keys' signatures, and it is only the baseline here. Without one the document must be the genesis document, version 1, and every value
/// is new.
pub fn diff(
    previous: Option<&SignedDocument>,
    document: &Value,
    keys: &ReleaseKeys,
    now: SystemTime,
) -> Result<String, Error> {
    let empty = Value::Object(Default::default());
    let version = document.get("version").and_then(Value::as_u64);
    let old = match previous {
        Some(previous) => {
            let baseline = keys.with_threshold(1).map_err(Error::other)?;
            let old =
                platform::verify(previous, &baseline, now).map_err(Error::context("previous"))?;
            if version != old.version.checked_add(1) {
                return Err(Error::invalid(format!(
                    "document: version must be the previous {} plus one",
                    old.version
                )));
            }
            &previous.document
        }
        None if version == Some(1) => &empty,
        None => {
            return Err(Error::invalid(
                "document: only version 1 can be signed without --previous",
            ));
        }
    };
    let mut lines = Vec::new();
    changes("", Some(old), Some(document), &mut lines);
    Ok(lines.join("\n"))
}

/// `None` is an absent value, so adding or removing a `null` still shows. Keys are written as JSON
/// pointer segments; keys and values come from whoever wrote the document, so both go through
/// `printable` before they reach the next signer's terminal.
fn changes(path: &str, old: Option<&Value>, new: Option<&Value>, out: &mut Vec<String>) {
    match (old, new) {
        (Some(Value::Object(a)), Some(Value::Object(b))) => {
            for k in a.keys().chain(b.keys().filter(|k| !a.contains_key(*k))) {
                let segment = k.replace('~', "~0").replace('/', "~1");
                let path = format!("{path}/{}", printable(&segment));
                changes(&path, a.get(k), b.get(k), out);
            }
        }
        (Some(Value::Array(a)), Some(Value::Array(b))) => {
            for i in 0..a.len().max(b.len()) {
                changes(&format!("{path}/{i}"), a.get(i), b.get(i), out);
            }
        }
        _ if old == new => {}
        _ => {
            if let Some(old) = old {
                out.push(format!("- {path}: {}", printable(&old.to_string())));
            }
            if let Some(new) = new {
                out.push(format!("+ {path}: {}", printable(&new.to_string())));
            }
        }
    }
}

/// Control characters (C0, DEL, C1) and bidirectional formatting characters as `\u{…}`: JSON
/// leaves C1 and the bidi controls as they are, and a terminal acts on them.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// `ALPHACOMPUTE_KMS_CA_SPKI_SHA256` and `ALPHACOMPUTE_KMS_REVISIONS`, from a verified artifact.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub version: u64,
    pub kms_ca_spki_sha256: Option<String>,
    pub kms_revisions: Vec<ComposeHash>,
}

pub fn check(
    artifact: &SignedDocument,
    keys: &ReleaseKeys,
    now: SystemTime,
) -> Result<Summary, Error> {
    let document = platform::verify(artifact, keys, now).map_err(Error::other)?;
    alpha_channel::platform::refuse_stale(&document.issued_at, now).map_err(Error::other)?;
    Ok(Summary {
        version: document.version,
        kms_ca_spki_sha256: ca_spki_sha256(&document.kms_ca_pem)?,
        kms_revisions: document
            .kms_revisions
            .iter()
            .map(|r| r.compose_hash)
            .collect(),
    })
}

/// `None` for the day-0 document that has no CA yet.
pub fn ca_spki_sha256(kms_ca_pem: &str) -> Result<Option<String>, Error> {
    if kms_ca_pem.trim().is_empty() {
        return Ok(None);
    }
    let der = alpha_client::tls::cert_from_pem(kms_ca_pem).map_err(Error::other)?;
    let spki = alpha_client::tls::spki_of(&der).map_err(Error::other)?;
    Ok(Some(alpha_channel::sha256_label(&spki)))
}

#[cfg(test)]
pub(crate) fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + std::time::Duration::from_hours(497_448)
}

#[cfg(test)]
pub(crate) fn document(version: u64, kms_ca_pem: &str, hash: ComposeHash) -> Value {
    serde_json::json!({
        "version": version, "issued_at": "2026-09-14T00:00:00Z",
        "policy": { "tcb_statuses": ["UpToDate"], "tolerated_advisories": [] },
        "reference_values": [], "kms_ca_pem": kms_ca_pem,
        "kms_revisions": [{ "compose_hash": hash, "build": "b", "source_url": "u" }]
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn sign_then_check_prints_the_pins() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let hash = alpha_core::compose_hash("{}");
        let document = document(4, "", hash);
        let compose = ["{}".to_owned()];
        assert!(artifact(json!({"version": 1})).is_err());
        let garbage = SignedDocument {
            document: json!({"version": 1}),
            signatures: Vec::new(),
        };
        assert!(sign(garbage, &key, &key.verifying_key().into(), &compose, &[]).is_err());
        let artifact = sign(
            artifact(document).unwrap(),
            &key,
            &key.verifying_key().into(),
            &compose,
            &[],
        )
        .unwrap();
        let summary = check(&artifact, &key.verifying_key().into(), now()).unwrap();
        assert_eq!(
            summary,
            Summary {
                version: 4,
                kms_ca_spki_sha256: None,
                kms_revisions: vec![hash]
            }
        );
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(check(&artifact, &other.verifying_key().into(), now()).is_err());
        assert!(ca_spki_sha256("not a pem").is_err());
    }

    #[test]
    fn an_attached_signature_equals_the_one_made_by_the_key_and_a_stranger_is_refused() {
        use ed25519_dalek::Signer as _;

        let (a, b, stranger) = (
            SigningKey::from_bytes(&[1u8; 32]),
            SigningKey::from_bytes(&[2u8; 32]),
            SigningKey::from_bytes(&[3u8; 32]),
        );
        let keys = ReleaseKeys::new(vec![a.verifying_key(), b.verifying_key()], 2).unwrap();
        let compose = ["{}".to_owned()];
        let new = || artifact(document(2, "", alpha_core::compose_hash("{}"))).unwrap();
        let by_a = sign(new(), &a, &keys, &compose, &[]).unwrap();
        let digest = by_a.digest().unwrap();
        assert_eq!(digest, new().digest().unwrap());

        let attached = attach(new(), &a.sign(&digest).to_bytes(), &keys, &compose, &[]).unwrap();
        assert_eq!(attached.signatures, by_a.signatures);

        let both = attach(
            by_a.clone(),
            &b.sign(&digest).to_bytes(),
            &keys,
            &compose,
            &[],
        );
        assert_eq!(both.unwrap().signatures.len(), 2);
        let twice = attach(
            by_a.clone(),
            &a.sign(&digest).to_bytes(),
            &keys,
            &compose,
            &[],
        );
        assert!(twice.unwrap_err().to_string().contains("already signed"));
        let foreign = stranger.sign(&digest).to_bytes();
        assert!(attach(new(), &foreign, &keys, &compose, &[]).is_err());
        assert!(attach(new(), &foreign[..63], &keys, &compose, &[]).is_err());
        assert!(attach(new(), &a.sign(&digest).to_bytes(), &keys, &[], &[]).is_err());
    }

    #[test]
    fn sign_refuses_a_document_whose_signer_breaks_a_rule() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let mut document = document(4, "", alpha_core::compose_hash("{}"));
        document["signer"] = json!({
            "origins": ["https://sign.example"],
            "rp_id": "sign.example",
            "bundle_sha256": format!("sha256:{}", "0".repeat(64)),
            "api_origin": "https://api.example"
        });
        let compose = ["{}".to_owned()];
        assert!(
            sign(
                artifact(document.clone()).unwrap(),
                &key,
                &key.verifying_key().into(),
                &compose,
                &[]
            )
            .is_ok()
        );
        document["signer"]["origins"][0] = json!("https://sign.example/path");
        let err = artifact(document).unwrap_err();
        assert!(err.to_string().starts_with("document:"), "{err}");
    }

    #[test]
    fn sign_checks_a_kata_node_init_data_against_the_document() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let k3 = include_str!("../../../testdata/attest/b300-kata-4.0.0/k3-app.toml");
        let mut document: Value = serde_json::from_str(include_str!(
            "../../../testdata/attest/b300-kata-4.0.0/platform-document.json"
        ))
        .unwrap();
        document["kms_revisions"] = json!([{
            "compose_hash": alpha_core::compose_hash(k3), "build": "b", "source_url": "u"
        }]);
        let init_data = [k3.to_owned()];
        assert!(
            sign(
                artifact(document.clone()).unwrap(),
                &key,
                &key.verifying_key().into(),
                &[],
                &init_data
            )
            .is_ok()
        );

        let err = sign(
            artifact(document.clone()).unwrap(),
            &key,
            &key.verifying_key().into(),
            &[],
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("no compose or init-data"), "{err}");
        let err = sign(
            artifact(document.clone()).unwrap(),
            &key,
            &key.verifying_key().into(),
            &init_data,
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().starts_with("compose:"), "{err}");

        document["kata_policy"]["rules_sha256"] = json!(format!("sha256:{}", "0".repeat(64)));
        let err = sign(
            artifact(document).unwrap(),
            &key,
            &key.verifying_key().into(),
            &[],
            &init_data,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not the pinned rules"), "{err}");
    }

    #[test]
    fn signers_add_to_one_artifact_after_seeing_the_diff() {
        let [a, b, c] = [1u8, 2, 3].map(|n| SigningKey::from_bytes(&[n; 32]));
        let keys = ReleaseKeys::new(
            vec![a.verifying_key(), b.verifying_key(), c.verifying_key()],
            2,
        )
        .unwrap();
        let hash = alpha_core::compose_hash("{}");
        let compose = ["{}".to_owned()];
        let v1 = document(1, "", hash);
        let half = sign(artifact(v1.clone()).unwrap(), &a, &keys, &compose, &[]).unwrap();
        assert!(check(&half, &keys, now()).is_err());
        assert!(sign(half.clone(), &a, &keys, &compose, &[]).is_err());
        let stranger = SigningKey::from_bytes(&[4u8; 32]);
        assert!(sign(half.clone(), &stranger, &keys, &compose, &[]).is_err());
        let published = sign(half, &c, &keys, &compose, &[]).unwrap();
        assert_eq!(check(&published, &keys, now()).unwrap().version, 1);

        let mut v2 = v1.clone();
        v2["version"] = json!(2);
        v2["policy"]["tolerated_advisories"] = json!(["INTEL-SA-00837"]);
        let shown = diff(Some(&published), &v2, &keys, now()).unwrap();
        assert_eq!(
            shown,
            "- /version: 1\n+ /version: 2\n+ /policy/tolerated_advisories/0: \"INTEL-SA-00837\""
        );
        let err = diff(Some(&published), &v1, &keys, now()).unwrap_err();
        assert!(err.to_string().contains("the previous 1 plus one"), "{err}");
        let mut skip = v2.clone();
        skip["version"] = json!(3);
        assert!(diff(Some(&published), &skip, &keys, now()).is_err());
        assert!(
            diff(None, &v1, &keys, now())
                .unwrap()
                .contains("+ /version: 1")
        );
        let err = diff(None, &v2, &keys, now()).unwrap_err();
        assert!(err.to_string().contains("without --previous"), "{err}");

        let mut v3 = v1;
        v3["version"] = json!(2);
        v3["hidden\n+ /x"] = json!(null);
        v3["policy"]["note"] = json!("\u{9b}2J\u{202e}");
        let shown = diff(Some(&published), &v3, &keys, now()).unwrap();
        assert!(shown.contains("+ /hidden\\u{a}+ ~1x: null"), "{shown}");
        assert!(
            shown.contains("+ /policy/note: \"\\u{9b}2J\\u{202e}\""),
            "{shown}"
        );

        let mut fields = v2.clone();
        fields["signatures"] = json!([]);
        assert_eq!(artifact(fields.clone()).unwrap().document, fields);
    }

    #[test]
    fn check_refuses_a_stale_document_but_diff_accepts_a_stale_previous() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let keys: ReleaseKeys = key.verifying_key().into();
        let hash = alpha_core::compose_hash("{}");
        let compose = ["{}".to_owned()];
        let old = sign(
            artifact(document(1, "", hash)).unwrap(),
            &key,
            &keys,
            &compose,
            &[],
        )
        .unwrap();
        let later = now() + std::time::Duration::from_hours(181 * 24);
        assert!(
            check(&old, &keys, later)
                .unwrap_err()
                .to_string()
                .contains("too old")
        );
        diff(Some(&old), &document(2, "", hash), &keys, later).unwrap();
    }

    #[test]
    fn a_previous_signed_by_the_smaller_set_is_a_baseline_but_the_new_document_needs_the_threshold()
    {
        let [a, b, c] = [1u8, 2, 3].map(|n| SigningKey::from_bytes(&[n; 32]));
        let old_set: ReleaseKeys = a.verifying_key().into();
        let keys = ReleaseKeys::new(
            vec![a.verifying_key(), b.verifying_key(), c.verifying_key()],
            2,
        )
        .unwrap();
        let hash = alpha_core::compose_hash("{}");
        let compose = ["{}".to_owned()];
        let previous = sign(
            artifact(document(1, "", hash)).unwrap(),
            &a,
            &old_set,
            &compose,
            &[],
        )
        .unwrap();
        assert!(check(&previous, &keys, now()).is_err());
        let next = document(2, "", hash);
        diff(Some(&previous), &next, &keys, now()).unwrap();
        let by_a = sign(artifact(next).unwrap(), &a, &keys, &compose, &[]).unwrap();
        assert!(check(&by_a, &keys, now()).is_err());
        let by_ab = sign(by_a, &b, &keys, &compose, &[]).unwrap();
        assert_eq!(check(&by_ab, &keys, now()).unwrap().version, 2);

        let stranger = SigningKey::from_bytes(&[4u8; 32]);
        let unsigned = artifact(document(1, "", hash)).unwrap();
        let by_stranger = SignedDocument {
            signatures: sign(
                unsigned,
                &stranger,
                &stranger.verifying_key().into(),
                &compose,
                &[],
            )
            .unwrap()
            .signatures,
            ..previous
        };
        assert!(diff(Some(&by_stranger), &document(2, "", hash), &keys, now()).is_err());
    }
}
