//! `alpha deploy --wait` asks nothing: it hands the KMS CA to a TLS handshake and reads the
//! Revision out of the leaf the Instance presents. These serve a real Instance leaf and check
//! that the three answers are told apart.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::time::Duration;

use alpha_client::tls::cert_from_pem;
use alpha_client::{Client, Pin, Probe, probe_instance, system_time_provider};
use alpha_core::{AppId, compose_hash};
use axum::Router;
use common::Ca;

#[tokio::test]
async fn a_leaf_from_the_ca_naming_the_revision_is_the_verdict() {
    let hash = compose_hash("{\"name\":\"deployed\"}");
    let ca = Ca::new();
    let url = ca
        .instance_serving(AppId::mint(), hash, Router::new())
        .await;
    let ca_pem = ca.pem();
    let Probe::Attested(sans) = probe_instance(&url, &ca_pem, &hash, system_time_provider())
        .await
        .unwrap()
    else {
        panic!("the Instance serving this Revision was not recognised");
    };
    assert_eq!(sans.compose_hash, hash);
}

#[tokio::test]
async fn the_previous_revision_still_serving_is_not_a_failure() {
    let running = compose_hash("{\"name\":\"previous\"}");
    let ca = Ca::new();
    let url = ca
        .instance_serving(AppId::mint(), running, Router::new())
        .await;
    let ca_pem = ca.pem();
    let deploying = compose_hash("{\"name\":\"next\"}");
    let Probe::OtherRevision(sans) =
        probe_instance(&url, &ca_pem, &deploying, system_time_provider())
            .await
            .unwrap()
    else {
        panic!("a different Revision must be told apart from the one deployed");
    };
    assert_eq!(sans.compose_hash, running);
}

#[tokio::test]
async fn nothing_listening_is_silence_and_the_wait_ends_at_its_deadline() {
    let hash = compose_hash("{}");
    let ca_pem = Ca::new().pem();
    // Port 1 on loopback: nothing of ours answers there.
    let dead = "https://127.0.0.1:1";
    assert!(matches!(
        probe_instance(dead, &ca_pem, &hash, system_time_provider())
            .await
            .unwrap(),
        Probe::Silent(_)
    ));
    let message = alpha_cli::instances::wait_for_attestation(dead, &ca_pem, hash, Duration::ZERO)
        .await
        .unwrap_err();
    assert!(message.to_string().contains("did not attest"), "{message}");
}

#[tokio::test]
async fn a_certificate_from_another_ca_is_never_a_verdict() {
    let hash = compose_hash("{}");
    let url = Ca::new()
        .instance_serving(AppId::mint(), hash, Router::new())
        .await;
    let other_pem = Ca::new().pem();
    assert!(matches!(
        probe_instance(&url, &other_pem, &hash, system_time_provider())
            .await
            .unwrap(),
        Probe::Silent(_)
    ));
}

/// The CA that signs node leaves also signs Instance leaves, and both carry the server-auth EKU.
/// A client that pins only the CA therefore accepts an attested tenant Instance in place of a
/// node — which, for the admin's client, would hand it a secret value. The admin pin names the
/// KMS identity and the allowed node Revisions for exactly that reason.
#[tokio::test]
async fn the_admin_pin_refuses_an_instance_standing_in_for_a_node() {
    let hash = compose_hash("{\"name\":\"a tenant app\"}");
    let ca = Ca::new();
    let url = ca
        .instance_serving(AppId::mint(), hash, Router::new())
        .await;
    let ca_pem = ca.pem();
    let ca = cert_from_pem(&ca_pem).unwrap();

    // Pinning the CA alone: the handshake completes and the Instance answers the request, so the
    // failure is the 404 of a route it does not serve, not the certificate.
    let ca_only = Client::new(vec![url.clone()], Pin::Ca(ca.clone())).unwrap();
    assert!(
        matches!(ca_only.ready().await, Err(alpha_client::Error::Invalid(_))),
        "an Instance leaf passes a CA-only pin, which is what makes the admin pin necessary"
    );

    // The admin's pin: the same certificate never gets to answer.
    let admin = Client::new(vec![url], Pin::CaAndRevisions(ca, vec![hash])).unwrap();
    assert!(
        matches!(admin.ready().await, Err(alpha_client::Error::Connect(_))),
        "an Instance leaf must be refused during the handshake"
    );
}
