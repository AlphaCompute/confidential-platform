use std::collections::BTreeMap;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use alpha_attest::PlatformDocument;
use alpha_cli::call::Route;
use alpha_cli::deploy::wrap;
use alpha_cli::instances::Shroud;
use alpha_cli::keyfile::{self, Algorithm};
use alpha_cli::request::Call;
use alpha_cli::{coco, instances, node, sign};
use alpha_client::platform::SignedDocument;
use alpha_client::{Client, Pin};
use alpha_core::{AppId, InitData, KeyId, OrgId, PrincipalId};
use alpha_crypto::PublicKey;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};

/// The alphacompute CLI: keys, Control calls, the platform document, deploys, and the
/// custodians' bootstrap and unseal.
#[derive(Parser)]
#[command(name = "alpha", version)]
struct Cli {
    #[command(flatten)]
    config: Config,
    #[command(subcommand)]
    command: Command,
}

/// Everything from flags or `ALPHACOMPUTE_*`; each command asks for what it needs.
#[derive(Args)]
struct Config {
    /// Comma-separated KMS endpoints, tried in turn.
    #[arg(
        long,
        global = true,
        env = "ALPHACOMPUTE_KMS_ENDPOINTS",
        value_delimiter = ','
    )]
    endpoints: Vec<String>,
    /// The release-signed platform document.
    #[arg(long, global = true, env = "ALPHACOMPUTE_PLATFORM_DOCUMENT_URL")]
    platform_document_url: Option<String>,
    /// PCCS for DCAP collateral.
    #[arg(
        long,
        global = true,
        env = "ALPHACOMPUTE_PCCS_URL",
        default_value = "https://api.trustedservices.intel.com"
    )]
    pccs_url: String,
    #[arg(long, global = true, env = "ALPHACOMPUTE_SHROUD_URL")]
    shroud_url: Option<String>,
    #[arg(
        long,
        global = true,
        env = "ALPHACOMPUTE_SHROUD_API_KEY",
        hide_env_values = true
    )]
    shroud_api_key: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// A new key under a passphrase; prints the public key for registration.
    Keygen {
        /// Ed25519 admin key (prints its SPKI DER, base64url).
        #[arg(
            long,
            conflicts_with = "custodian",
            required_unless_present = "custodian"
        )]
        admin: bool,
        /// X-Wing custodian key (prints its 1216-byte public key, base64url).
        #[arg(long)]
        custodian: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// One signed Control call; the path comes from the payload.
    Call {
        route: Route,
        /// Signing context; defaults to the route's.
        #[arg(long)]
        context: Option<String>,
        /// Admin key file.
        #[arg(long)]
        key: PathBuf,
        /// The key's id in the KMS roster.
        // ponytail: the key file does not record its roster id; the admin keeps it from the
        // registration or bootstrap reply. Record it in the file when the second admin asks.
        #[arg(long)]
        key_id: KeyId,
        /// put-secret only: file holding the secret's bytes.
        #[arg(long)]
        value: Option<PathBuf>,
        payload: PathBuf,
    },
    /// Register the organization's root key, which signs for itself and claims the
    /// organization's identifier once and for all.
    RegisterRootKey {
        /// The key to register; it signs its own registration.
        #[arg(long)]
        key: PathBuf,
        /// The organization's identifier, as the console shows it.
        #[arg(long)]
        org_id: OrgId,
        /// The Principal the key acts for.
        #[arg(long)]
        principal_id: PrincipalId,
        #[arg(long, default_value = "root key")]
        label: String,
    },
    /// Add one release signature to a platform document or its artifact, or check an artifact.
    Sign {
        #[arg(
            long,
            conflicts_with_all = ["check", "digest", "attach"],
            required_unless_present_any = ["check", "digest", "attach"]
        )]
        release_key: Option<PathBuf>,
        /// Print the hex of the 32 bytes a release key must sign, after the same checks as
        /// signing; the key signs them outside `alpha`, then `--attach` adds the signature.
        #[arg(long, conflicts_with_all = ["check", "attach"])]
        digest: bool,
        /// With `--digest`, also write the 32 bytes raw to this file.
        #[arg(long, requires = "digest")]
        digest_out: Option<PathBuf>,
        /// A raw 64-byte Ed25519 signature over the digest, by a key of the compiled-in set.
        #[arg(long, conflicts_with = "check")]
        attach: Option<PathBuf>,
        /// Verify with the compiled-in key set and print version, CA SPKI hash and Revisions.
        #[arg(long)]
        check: bool,
        /// The published artifact this version replaces; the changes against it are shown on
        /// stderr before the passphrase is asked.
        #[arg(long, conflicts_with = "check")]
        previous: Option<PathBuf>,
        /// A dstack node's `app-compose.json`; one per such `kms_revisions` entry.
        #[arg(long, conflicts_with = "check")]
        compose: Vec<PathBuf>,
        /// A Kata node's init-data TOML; one per such `kms_revisions` entry.
        #[arg(long, conflicts_with = "check")]
        init_data: Vec<PathBuf>,
        document: PathBuf,
    },
    /// Tenant YAML, or the output of `alpha compose wrap` → Revision → shroud-go deploy.
    Deploy {
        /// Register the Revision and stop before shroud-go.
        #[arg(long)]
        register_only: bool,
        /// After deploying, probe every copy shroud-go returned, all within this many seconds,
        /// and fail unless each answers with a leaf from the KMS CA naming this Revision.
        #[arg(long, value_name = "SECONDS")]
        wait: Option<u64>,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        key_id: KeyId,
        /// The JSON `alpha compose wrap` printed; its compose is registered and deployed byte for
        /// byte.
        #[arg(long, conflicts_with = "app", requires_all = ["cpu", "memory_mib"])]
        compose: Option<PathBuf>,
        /// The CVM's CPU count, for a wrapped compose.
        #[arg(long, requires = "compose", conflicts_with = "app")]
        cpu: Option<u64>,
        /// The CVM's memory, for a wrapped compose.
        #[arg(long, requires = "compose", conflicts_with = "app")]
        memory_mib: Option<u64>,
        /// The Pod `alpha coco render` wrote; its init-data is registered and the file deployed
        /// as it is, sized by its own limits.
        #[arg(long, conflicts_with_all = ["app", "compose"])]
        pod: Option<PathBuf>,
        #[arg(required_unless_present_any = ["compose", "pod"])]
        app: Option<PathBuf>,
    },
    /// A customer's plain docker-compose as a Revision.
    Compose {
        #[command(subcommand)]
        command: ComposeCommand,
    },
    /// A tenant's Kata pod spec as a Revision.
    Coco {
        #[command(subcommand)]
        command: CocoCommand,
    },
    /// Catalog entries signed with the catalog key.
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },
    /// An App's running copies through shroud-go.
    Instances {
        #[arg(long)]
        app: AppId,
        #[command(subcommand)]
        command: InstancesCommand,
    },
    /// One HTTP request to one or every live copy of an App, each checked first to present a
    /// leaf from the KMS CA naming this App; prints `{"responses": [...]}`, one per copy.
    Request {
        #[arg(long)]
        app: AppId,
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        instance: Option<uuid::Uuid>,
        /// Every copy shroud-go lists, running or draining.
        #[arg(long)]
        all: bool,
        /// File holding the bearer the App's route expects; never taken from the command line.
        #[arg(long)]
        bearer_file: PathBuf,
        /// JSON request body.
        #[arg(long)]
        body: Option<String>,
        method: reqwest::Method,
        path: String,
    },
    /// Check an Endpoint against the platform document: an App's Instance by its leaf from the
    /// KMS CA, or a KMS node by fresh evidence. Exits non-zero on any failed check.
    Verify {
        #[arg(
            long,
            conflicts_with = "kms_node",
            required_unless_present = "kms_node"
        )]
        app: Option<AppId>,
        /// The Revision v2 the tenant signed: it must be the leaf's Revision and pass the
        /// document's `kata_policy`.
        #[arg(long, requires = "app")]
        init_data: Option<PathBuf>,
        /// Also check the browser-trusted certificate on the URL's name: it passes only when an
        /// Instance of the same App and Revision signed a binding for its key.
        #[arg(long, requires = "app")]
        public: bool,
        #[arg(long)]
        kms_node: bool,
        url: String,
    },
    /// Hand one custodian's share to an attested sealed node.
    Unseal {
        #[arg(long)]
        share: PathBuf,
        /// Custodian key file.
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        endpoint: String,
    },
    /// Genesis on an empty database: three custodian public keys.
    Bootstrap {
        /// Three files, each holding a custodian's public key as `keygen --custodian` printed it.
        #[arg(long, value_delimiter = ',', num_args = 3)]
        custodians: Vec<PathBuf>,
        /// A file holding the node login role's one-time genesis password. A Kata node needs it
        /// (sealed to the node like the rest of the body) and replaces it with one only nodes know.
        #[arg(long)]
        database_password_file: Option<PathBuf>,
        #[arg(long)]
        endpoint: String,
    },
}

#[derive(Subcommand)]
enum ComposeCommand {
    /// Prints `{compose_hash, compose, secrets}`: the App's `app-compose.json` with
    /// `alpha-runtime` added, and the secret names whose values the App needs.
    Wrap {
        #[arg(long)]
        app_id: AppId,
        /// The signed platform document, as `alpha sign --check` reads it; the KMS pins come from
        /// it once it verifies under the compiled-in release key set.
        #[arg(long)]
        platform: PathBuf,
        /// The `alpha-runtime` image, pinned as `<image>@sha256:<digest>`.
        #[arg(long)]
        runtime_image: String,
        /// Refuse every tag instead of asking its registry for the digest.
        #[arg(long)]
        no_resolve: bool,
        compose: PathBuf,
    },
}

#[derive(Subcommand)]
enum CocoCommand {
    /// Writes the spec with its pod's init-data annotation to `--out` and prints
    /// `{revision, init_data, annotation, rules_sha256, policy_data_sha256}`.
    Render {
        #[arg(long)]
        app_id: AppId,
        /// `opt/kata` of the extracted kata-tools-static-4.0.0-amd64.tar.zst: genpolicy, its
        /// rules and settings, each checked against its release digest.
        #[arg(long)]
        kata: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// The Secret of this App the guest pulls private images with, a Docker `config.json`; the
        /// guest fetches it from the KMS under `kms_ca_pem` of the platform document.
        #[arg(long)]
        registry_auth: Option<String>,
        /// An in-cluster forward proxy, `http://host[:port]`, the guest pulls every image
        /// through (CONNECT, TLS end to end), so the pod's egress needs only that proxy. Like
        /// `--registry-auth`, it takes the KMS CA from the platform document.
        #[arg(long)]
        pull_proxy: Option<String>,
        /// The pod's declared network openings, a TOML file of `[[ingress]]` and `[[egress]]`
        /// entries (protocol, port, cidr, justification); without it the pod is network-dark.
        #[arg(long)]
        network: Option<PathBuf>,
        /// A Pod, or a StatefulSet or Deployment rendered for its pod template, whose images are all pinned
        /// `@sha256:` and whose supplementalGroups are explicit.
        pod: PathBuf,
    },
    /// Prints `{mrtd, rtmr1, rtmr2}` of a Kata TD booting these artifacts, for the platform
    /// document's Kata reference values. RTMR0 depends on the VM shape and is captured instead.
    Measure {
        /// The TDVF image, `share/ovmf/OVMF.inteltdx.fd` of the kata-static tarball.
        #[arg(long)]
        firmware: PathBuf,
        /// The runtime class's `kernel`, e.g. `share/kata-containers/vmlinuz-6.18.35-200`.
        #[arg(long)]
        kernel: PathBuf,
        /// The guest command line exactly as Kata passes it to QEMU's `-append`.
        #[arg(long)]
        cmdline: String,
    },
    /// Prints the platform document's `GpuReference` for the GPU that signed this evidence: its
    /// identity and FWID as it reports them, each measurement block as NVIDIA's signed RIMs list
    /// it. Refuses unless both RIMs verify to NVIDIA's RIM root and list every block it reports,
    /// and NVIDIA's OCSP responder reports each certificate that signs them `good`.
    GpuReference {
        /// The SPDM GET_MEASUREMENTS request and signed response, as NVML returns them.
        #[arg(long)]
        evidence: PathBuf,
        /// The device certificate chain in PEM, leaf first, as NVML returns it.
        #[arg(long)]
        certificate_chain: PathBuf,
        /// The XML of `NV_GPU_CC_DRIVER_<chip>_<driver version>` from NVIDIA's RIM service, or of
        /// `NV_GPU_DRIVER_GH100_<driver version>` for a Hopper.
        #[arg(long)]
        driver_rim: PathBuf,
        /// The XML of `NV_GPU_VBIOS_<project>_<project SKU>_<chip SKU>_<VBIOS version>`.
        #[arg(long)]
        vbios_rim: PathBuf,
        /// Prints a reference for a GPU in protected-PCIe mode, although nothing attests its
        /// NVSwitches or checks its switch PDIs against them.
        #[arg(long)]
        accept_unattested_nvswitch: bool,
    },
}

#[derive(Subcommand)]
enum CatalogCommand {
    /// The Pod `alpha coco render --app-id 00000000-0000-0000-0000-000000000000` wrote → signed
    /// entry, written as `<template hash hex>.json`.
    Sign {
        #[arg(long)]
        id: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        title: String,
        /// The catalog key: an Ed25519 key file from `alpha keygen --admin`.
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
        pod: PathBuf,
    },
}

#[derive(Subcommand)]
enum InstancesCommand {
    /// The App's live copies, running and draining.
    List,
    /// Start one more copy of the App's current Revision.
    Add {
        /// The copy's CPU count; defaults to the shape of the last deploy.
        #[arg(long, requires = "memory_mib")]
        cpu: Option<u64>,
        #[arg(long, requires = "cpu")]
        memory_mib: Option<u64>,
        /// Probe the new copy's Endpoint for this many seconds and fail unless it answers with
        /// a leaf from the KMS CA naming the App's Revision.
        #[arg(long, value_name = "SECONDS")]
        wait: Option<u64>,
    },
    /// Stop one copy: drain it by default, so its chats finish first.
    Stop {
        instance: uuid::Uuid,
        /// Delete the copy now, ending its chats.
        #[arg(long, conflicts_with = "drain_seconds")]
        force: bool,
        /// How long the copy may drain before shroud-go stops it; shroud-go's default is an
        /// hour.
        #[arg(long, value_name = "SECONDS")]
        drain_seconds: Option<u64>,
    },
}

enum Exit {
    Refused(String),
    Usage(String),
    /// Printed like a success, but some part of it failed.
    Partial(Value),
}

impl From<String> for Exit {
    fn from(message: String) -> Self {
        Self::Refused(message)
    }
}

impl From<alpha_cli::Error> for Exit {
    fn from(e: alpha_cli::Error) -> Self {
        Self::Refused(e.to_string())
    }
}

impl From<alpha_client::Error> for Exit {
    fn from(e: alpha_client::Error) -> Self {
        Self::Refused(e.to_string())
    }
}

fn need<T>(value: Option<T>, flag: &str) -> Result<T, Exit> {
    value.ok_or_else(|| Exit::Usage(format!("--{flag} (or ALPHACOMPUTE_*) is required")))
}

/// Prompted on the terminal; one line of stdin when stdin is a pipe.
fn passphrase(prompt: &str) -> Result<Vec<u8>, Exit> {
    let read = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)
    } else {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map(|_| line.trim_end_matches(['\r', '\n']).to_owned())
    };
    read.map(String::into_bytes)
        .map_err(|e| Exit::Refused(format!("passphrase: {e}")))
}

fn read_file(path: &Path) -> Result<Vec<u8>, Exit> {
    fs::read(path).map_err(|e| Exit::Usage(format!("{}: {e}", path.display())))
}

fn read_text(path: &Path) -> Result<String, Exit> {
    fs::read_to_string(path).map_err(|e| Exit::Usage(format!("{}: {e}", path.display())))
}

fn read_json(path: &Path) -> Result<Value, Exit> {
    let text = read_file(path)?;
    serde_json::from_slice(&text).map_err(|e| Exit::Usage(format!("{}: {e}", path.display())))
}

fn signed_document(value: Value) -> Result<SignedDocument, Exit> {
    serde_json::from_value(value).map_err(|e| Exit::Refused(format!("artifact: {e}")))
}

fn shroud(config: &Config) -> Result<Shroud, Exit> {
    Ok(Shroud {
        url: need(config.shroud_url.clone(), "shroud-url")?,
        api_key: need(config.shroud_api_key.clone(), "shroud-api-key")?,
    })
}

fn read_spec(path: &Path) -> Result<alpha_cli::deploy::AppSpec, Exit> {
    let text = read_text(path)?;
    alpha_cli::deploy::parse(&text).map_err(|e| Exit::Usage(format!("{}: {e}", path.display())))
}

fn read_ed25519(path: &Path) -> Result<ed25519_dalek::SigningKey, Exit> {
    Ok(keyfile::read(path, &passphrase("passphrase: ")?)?.ed25519()?)
}

async fn platform_document(config: &Config, now: SystemTime) -> Result<PlatformDocument, Exit> {
    let url = need(
        config.platform_document_url.as_deref(),
        "platform-document-url",
    )?;
    let (signed, doc) =
        alpha_client::platform::fetch_verified(url, &alpha_cli::release_keys()?, || now).await?;
    alpha_channel::platform::refuse_stale(&doc.issued_at, now).map_err(|e| e.to_string())?;
    let state = alpha_cli::platform::state_file()?;
    alpha_cli::platform::remember(&state, url, &signed.document, doc.version)?;
    Ok(doc)
}

/// The admin's pin is `kms_ca_pem` of the platform document fetched and verified now.
/// The document is kept because `deploy --wait` pins the Endpoint to the same `kms_ca_pem`
/// and must not fetch it twice.
async fn admin_client_and_document(
    config: &Config,
    now: SystemTime,
) -> Result<(Client, PlatformDocument), Exit> {
    let doc = platform_document(config, now).await?;
    let ca = alpha_client::tls::cert_from_pem(&doc.kms_ca_pem)?;
    if config.endpoints.is_empty() {
        return Err(Exit::Usage(
            "--endpoints (or ALPHACOMPUTE_KMS_ENDPOINTS) is required".into(),
        ));
    }
    // The CA also issues Instance leaves with the server-auth EKU, so a chain to it alone would
    // let any attested tenant Instance stand in for a node and receive a secret value.
    let revisions = doc.kms_revisions.iter().map(|r| r.compose_hash).collect();
    Ok((
        Client::new(config.endpoints.clone(), Pin::CaAndRevisions(ca, revisions))?,
        doc,
    ))
}

async fn run(cli: Cli) -> Result<Value, Exit> {
    let now = SystemTime::now();
    let config = &cli.config;
    match cli.command {
        Command::Keygen { custodian, out, .. } => {
            let algorithm = if custodian {
                Algorithm::XWing
            } else {
                Algorithm::Ed25519
            };
            let pass = passphrase("new passphrase: ")?;
            if pass != passphrase("again: ")? {
                return Err(Exit::Refused("passphrases differ".into()));
            }
            let key = keyfile::generate(algorithm, &out, &pass)?;
            Ok(json!({ "file": out, "public_key": key.public_key_text()? }))
        }
        Command::Call {
            route,
            context,
            key,
            key_id,
            value,
            payload,
        } => {
            let payload = read_json(&payload)?;
            let value = value.map(|p| read_file(&p)).transpose()?;
            let key = read_ed25519(&key)?;
            let client = admin_client_and_document(config, now).await?.0;
            Ok(alpha_cli::call::run(
                &client,
                route,
                context.as_deref(),
                (key_id, &key),
                payload,
                value.as_deref(),
                now,
            )
            .await?)
        }
        Command::RegisterRootKey {
            key,
            org_id,
            principal_id,
            label,
        } => {
            let key = read_ed25519(&key)?;
            let client = admin_client_and_document(config, now).await?.0;
            Ok(alpha_cli::call::root_key(&client, org_id, principal_id, &label, &key, now).await?)
        }
        Command::Sign {
            release_key,
            digest,
            digest_out,
            attach,
            check,
            previous,
            compose,
            init_data,
            document,
        } => {
            let document = read_json(&document)?;
            if check {
                let artifact = signed_document(document)?;
                let summary = sign::check(&artifact, &alpha_cli::release_keys()?, now)?;
                return Ok(json!(summary));
            }
            let read = |paths: Vec<PathBuf>| {
                paths
                    .iter()
                    .map(|p| read_text(p))
                    .collect::<Result<Vec<_>, _>>()
            };
            let (compose, init_data) = (read(compose)?, read(init_data)?);
            let previous = previous
                .map(|p| read_json(&p).and_then(|v| Ok(sign::artifact(v)?)))
                .transpose()?;
            let keys = alpha_cli::release_keys()?;
            let artifact = sign::artifact(document)?;
            let changes = sign::diff(previous.as_ref(), &artifact.document, &keys, now)?;
            eprintln!("changes against the previous version:\n{changes}");
            if digest {
                sign::validate(&artifact, &compose, &init_data)?;
                alpha_channel::platform::count_signatures(&artifact, &keys)
                    .map_err(|e| e.to_string())?;
                let digest = artifact.digest().map_err(|e| e.to_string())?;
                if let Some(path) = digest_out {
                    fs::write(&path, digest)
                        .map_err(|e| Exit::Usage(format!("{}: {e}", path.display())))?;
                }
                return Ok(json!({ "digest": hex::encode(digest) }));
            }
            if let Some(path) = attach {
                let signature = read_file(&path)?;
                return Ok(json!(sign::attach(
                    artifact, &signature, &keys, &compose, &init_data
                )?));
            }
            let key = read_ed25519(&need(release_key, "release-key")?)?;
            Ok(json!(sign::sign(
                artifact, &key, &keys, &compose, &init_data
            )?))
        }
        Command::Deploy {
            register_only,
            wait,
            key,
            key_id,
            compose,
            cpu,
            memory_mib,
            pod,
            app,
        } => {
            let (app_id, revision, deploy) = if let Some(path) = pod {
                let usage =
                    |e: &dyn std::fmt::Display| Exit::Usage(format!("{}: {e}", path.display()));
                let pod = fs::read_to_string(&path).map_err(|e| usage(&e))?;
                let (app_id, digest, init_data) =
                    coco::rendered_init_data(&pod).map_err(|e| usage(&e))?;
                let revision =
                    json!({ "app_id": app_id, "init_data": init_data, "digest": digest });
                (
                    app_id,
                    revision,
                    serde_json::Map::from_iter([("pod".into(), pod.into())]),
                )
            } else {
                let (app_id, compose, resources) = match (compose, app) {
                    (Some(path), _) => {
                        let (app_id, compose) = wrap::wrapped(&read_json(&path)?)?;
                        let resources = json!({ "cpu": cpu, "memory_mib": memory_mib });
                        (app_id, compose, resources)
                    }
                    (None, Some(app)) => {
                        let spec = read_spec(&app)?;
                        (
                            spec.app_id,
                            alpha_cli::deploy::compose(&spec)?,
                            spec.resources,
                        )
                    }
                    (None, None) => {
                        return Err(Exit::Usage("give an app spec or --compose".into()));
                    }
                };
                let revision = json!({ "app_id": app_id, "compose": compose });
                let deploy = serde_json::Map::from_iter([
                    ("resources".into(), resources),
                    ("compose".into(), compose.into()),
                ]);
                (app_id, revision, deploy)
            };
            let shroud = if register_only {
                None
            } else {
                Some(shroud(config)?)
            };
            let key = read_ed25519(&key)?;
            let (client, doc) = admin_client_and_document(config, now).await?;
            let wait = wait.map(|secs| (Duration::from_secs(secs), doc.kms_ca_pem.as_str()));
            Ok(alpha_cli::deploy::deploy_revision(
                &client,
                app_id,
                revision,
                deploy,
                (key_id, &key),
                shroud.as_ref(),
                wait,
            )
            .await?)
        }
        Command::Compose {
            command:
                ComposeCommand::Wrap {
                    app_id,
                    platform,
                    runtime_image,
                    no_resolve,
                    compose,
                },
        } => {
            let bytes = read_file(&compose)?;
            let plain = wrap::parse(&bytes)?;
            let artifact = signed_document(read_json(&platform)?)?;
            let runtime =
                wrap::runtime(&artifact, &alpha_cli::release_keys()?, now, &runtime_image)?;
            let digests = if no_resolve {
                BTreeMap::new()
            } else {
                let http = wrap::registry_client_builder()
                    .build()
                    .map_err(|e| Exit::Refused(format!("registry client: {e}")))?;
                wrap::resolve_all(&http, &plain).await?
            };
            Ok(json!(wrap::wrap(plain, &digests, app_id, &runtime)?))
        }
        Command::Coco {
            command:
                CocoCommand::Render {
                    app_id,
                    kata,
                    out,
                    registry_auth,
                    pull_proxy,
                    network,
                    pod,
                },
        } => {
            let bytes = read_file(&pod)?;
            let pod = coco::parse(&bytes)?;
            let policy = coco::Kata::read(&kata)?.genpolicy(&pod)?;
            let network = network.map(|p| read_text(&p)).transpose()?;
            let kms_ca_pem = match (&registry_auth, &pull_proxy) {
                (None, None) => None,
                _ => Some(platform_document(config, now).await?.kms_ca_pem),
            };
            let rendered = coco::render(
                pod,
                app_id,
                &policy,
                kms_ca_pem.as_deref().map(|kms_ca_pem| coco::GuestPull {
                    credential: registry_auth.as_deref(),
                    pull_proxy: pull_proxy.as_deref(),
                    kms_ca_pem,
                }),
                network.as_deref(),
            )?;
            fs::write(&out, &rendered.pod)
                .map_err(|e| Exit::Refused(format!("{}: {e}", out.display())))?;
            Ok(json!(rendered))
        }
        Command::Coco {
            command:
                CocoCommand::Measure {
                    firmware,
                    kernel,
                    cmdline,
                },
        } => Ok(json!({
            "mrtd": coco::measure::mrtd(&read_file(&firmware)?)?,
            "rtmr1": coco::measure::rtmr1(&read_file(&kernel)?)?,
            "rtmr2": coco::measure::rtmr2(&cmdline),
        })),
        Command::Coco {
            command:
                CocoCommand::GpuReference {
                    evidence,
                    certificate_chain,
                    driver_rim,
                    vbios_rim,
                    accept_unattested_nvswitch,
                },
        } => {
            let evidence = alpha_attest::GpuEvidence {
                evidence: read_file(&evidence)?,
                certificate_chain: read_file(&certificate_chain)?,
            };
            let (reference, signers) = alpha_attest::gpu_reference(
                &evidence,
                &read_file(&driver_rim)?,
                &read_file(&vbios_rim)?,
                SystemTime::now(),
                accept_unattested_nvswitch,
            )
            .map_err(|e| e.to_string())?;
            if accept_unattested_nvswitch && reference.feature_flag == 2 {
                eprintln!(
                    "warning: protected-PCIe mode; NVSwitch evidence and the switch PDI cross-check are not verified, so NVLink traffic between GPUs is not protected"
                );
            }
            let http = alpha_client::http()
                .build()
                .map_err(|e| format!("http client: {e}"))?;
            for signer in &signers {
                let nonce = alpha_crypto::random().map_err(|e| e.to_string())?;
                let request = signer.request(&nonce).map_err(|e| e.to_string())?;
                let answer =
                    alpha_client::fetch_ocsp(&http, alpha_client::NVIDIA_OCSP_URL, request)
                        .await
                        .map_err(|e| format!("ocsp: {e}"))?;
                signer
                    .check(&answer, &nonce, SystemTime::now())
                    .map_err(|e| e.to_string())?;
            }
            Ok(json!(reference))
        }
        Command::Catalog {
            command:
                CatalogCommand::Sign {
                    id,
                    version,
                    title,
                    key,
                    out_dir,
                    pod,
                },
        } => {
            let rendered = read_text(&pod)?;
            let key = read_ed25519(&key)?;
            let file = alpha_cli::catalog::sign(&rendered, &id, &version, &title, &key)?;
            let path = out_dir.join(alpha_cli::catalog::file_name(&file));
            fs::write(&path, alpha_cli::catalog::file_bytes(&file)?)
                .map_err(|e| Exit::Refused(format!("{}: {e}", path.display())))?;
            Ok(json!({
                "file": path,
                "template_sha256": file.entry.template_sha256,
                "catalog_key": alpha_core::CatalogKey::from(&key.verifying_key()),
            }))
        }
        Command::Instances { app, command } => {
            let shroud = shroud(config)?;
            match command {
                InstancesCommand::List => Ok(instances::list(&shroud, app).await?),
                InstancesCommand::Add {
                    cpu,
                    memory_mib,
                    wait,
                } => {
                    let resources = cpu
                        .zip(memory_mib)
                        .map(|(cpu, memory_mib)| json!({ "cpu": cpu, "memory_mib": memory_mib }));
                    let wait = match wait {
                        Some(s) => Some((
                            Duration::from_secs(s),
                            platform_document(config, now).await?.kms_ca_pem,
                        )),
                        None => None,
                    };
                    let wait = wait.as_ref().map(|(d, pem)| (*d, pem.as_str()));
                    Ok(instances::add(&shroud, app, resources, wait).await?)
                }
                InstancesCommand::Stop {
                    instance,
                    force,
                    drain_seconds,
                } => Ok(instances::stop(&shroud, app, instance, force, drain_seconds).await?),
            }
        }
        Command::Request {
            app,
            instance,
            all: _,
            bearer_file,
            body,
            method,
            path,
        } => {
            let shroud = shroud(config)?;
            let bearer = read_text(&bearer_file)?;
            let bearer = bearer.trim();
            if bearer.is_empty() {
                return Err(Exit::Usage(format!("{} is empty", bearer_file.display())));
            }
            // The path is appended to the copy's URL, so without the slash it could extend the host.
            if !path.starts_with('/') {
                return Err(Exit::Usage(format!("{path} does not start with /")));
            }
            let body = body
                .map(|b| serde_json::from_str::<Value>(&b))
                .transpose()
                .map_err(|e| Exit::Usage(format!("--body: {e}")))?;
            let call = Call {
                method,
                path: &path,
                bearer,
                body: body.as_ref(),
            };
            let doc = platform_document(config, now).await?;
            let (out, failed) =
                alpha_cli::request::run(&shroud, app, instance, &doc.kms_ca_pem, &call).await?;
            if failed {
                return Err(Exit::Partial(out));
            }
            Ok(out)
        }
        Command::Verify {
            app,
            init_data,
            public,
            kms_node: _,
            url,
        } => {
            let init_data = init_data
                .map(|path| {
                    InitData::parse(read_text(&path)?)
                        .map_err(|e| Exit::Usage(format!("{}: {e}", path.display())))
                })
                .transpose()?;
            let doc = platform_document(config, now).await?;
            Ok(match app {
                Some(app) => {
                    alpha_cli::verify::instance(&url, app, init_data.as_ref(), public, &doc).await?
                }
                None => alpha_cli::verify::kms_node(&url, &config.pccs_url, &doc, now).await?,
            })
        }
        Command::Unseal {
            share,
            key,
            endpoint,
        } => {
            let remembered = node::ShareFile::read(&share)?.platform_document_version;
            let doc = platform_document(config, now).await?;
            let custodian = keyfile::read(&key, &passphrase("passphrase: ")?)?.xwing()?;
            let (identity, client) =
                node::attested_node(&endpoint, &config.pccs_url, &doc, Some(remembered), now)
                    .await?;
            let reply = node::unseal(&client, &identity, &share, &custodian, doc.version).await?;
            Ok(json!(reply))
        }
        Command::Bootstrap {
            custodians,
            database_password_file,
            endpoint,
        } => {
            let database_password = database_password_file
                .map(|path| {
                    let text = read_text(&path)?;
                    match text.trim() {
                        "" => Err(Exit::Usage(format!("{}: empty", path.display()))),
                        password => Ok(password.to_owned()),
                    }
                })
                .transpose()?;
            let mut keys = Vec::new();
            for path in &custodians {
                let text = read_text(path)?;
                let bytes = BASE64_URL_SAFE_NO_PAD
                    .decode(text.trim())
                    .map_err(|_| Exit::Usage(format!("{}: not base64url", path.display())))?;
                keys.push(
                    PublicKey::try_from(bytes.as_slice())
                        .map_err(|e| Exit::Usage(format!("{}: {e}", path.display())))?,
                );
            }
            let custodians: [PublicKey; 3] = keys
                .try_into()
                .map_err(|_| Exit::Usage("--custodians takes exactly three files".into()))?;
            let doc = platform_document(config, now).await?;
            let (identity, client) =
                node::attested_node(&endpoint, &config.pccs_url, &doc, None, now).await?;
            Ok(node::bootstrap(
                &client,
                &identity,
                custodians,
                database_password,
                doc.version,
                Path::new("."),
            )
            .await?)
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(value) => println!("{value:#}"),
        Err(Exit::Refused(message)) => {
            eprintln!("alpha: {message}");
            std::process::exit(1);
        }
        Err(Exit::Usage(message)) => {
            eprintln!("alpha: {message}");
            std::process::exit(2);
        }
        Err(Exit::Partial(value)) => {
            println!("{value:#}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::Cli;

    #[test]
    fn stop_takes_force_or_a_drain_not_both() {
        let stop = |flags: &[&str]| {
            let args = [
                "alpha",
                "instances",
                "--app",
                "0199a1b2-0000-7000-8000-000000000001",
            ];
            Cli::try_parse_from(
                args.iter()
                    .chain(&["stop", "0199a1b2-0000-7000-8000-000000000002"])
                    .chain(flags),
            )
            .is_ok()
        };
        assert!(stop(&[]));
        assert!(stop(&["--force"]));
        assert!(stop(&["--drain-seconds", "60"]));
        assert!(!stop(&["--force", "--drain-seconds", "60"]));
    }

    #[test]
    fn catalog_sign_takes_its_flags() {
        let sign = |flags: &[&str]| {
            let args = ["alpha", "catalog", "sign"];
            Cli::try_parse_from(args.iter().chain(flags).chain(&["pod.yaml"])).is_ok()
        };
        let all = [
            "--id",
            "cpu-app",
            "--version",
            "1",
            "--title",
            "CPU App",
            "--key",
            "k",
        ];
        assert!(sign(&all));
        assert!(sign(&[&all[..], &["--out-dir", "d"]].concat()));
        assert!(!sign(&all[2..]));
        assert_eq!(
            Cli::try_parse_from(["alpha", "--version"])
                .err()
                .map(|e| e.kind()),
            Some(clap::error::ErrorKind::DisplayVersion)
        );
    }

    #[test]
    fn compose_wrap_parses() {
        let image = format!("r@sha256:{}", "7d".repeat(32));
        let wrap = |flags: &[&str]| {
            let args = ["alpha", "compose", "wrap"];
            Cli::try_parse_from(args.iter().chain(flags).chain(&["c.yaml"])).is_ok()
        };
        let app = ["--app-id", "0199a1b2-0000-7000-8000-000000000001"];
        let platform = ["--platform", "p.json"];
        let runtime = ["--runtime-image", image.as_str()];
        assert!(wrap(&[&app[..], &platform, &runtime].concat()));
        assert!(wrap(
            &[&app[..], &platform, &runtime, &["--no-resolve"]].concat()
        ));
        assert!(!wrap(&[&app[..], &runtime].concat()));
        assert!(!wrap(&[&app[..], &platform].concat()));
        assert!(!wrap(
            &[&["--app-id", "not-a-uuid"][..], &platform, &runtime].concat()
        ));
    }

    #[test]
    fn deploy_takes_a_spec_or_a_wrapped_compose() {
        let deploy = |flags: &[&str]| {
            let args = [
                "alpha",
                "deploy",
                "--key",
                "k",
                "--key-id",
                "0199a1b2-0000-7000-8000-000000000001",
            ];
            Cli::try_parse_from(args.iter().chain(flags)).is_ok()
        };
        let wrapped = ["--compose", "w.json", "--cpu", "1", "--memory-mib", "2048"];
        assert!(deploy(&["app.yaml"]));
        assert!(deploy(&wrapped));
        assert!(deploy(&[&wrapped[..], &["--register-only"]].concat()));
        assert!(deploy(&[&wrapped[..], &["--wait", "60"]].concat()));
        assert!(!deploy(&[&wrapped[..], &["app.yaml"]].concat()));
        assert!(!deploy(&["--compose", "w.json", "--memory-mib", "2048"]));
        assert!(!deploy(&["--cpu", "1", "--memory-mib", "2048", "app.yaml"]));
        assert!(deploy(&["--pod", "app.yaml", "--wait", "60"]));
        assert!(!deploy(&["--pod", "app.yaml", "app.yaml"]));
        assert!(!deploy(&[&wrapped[..], &["--pod", "app.yaml"]].concat()));
        assert!(!deploy(&[]));
    }
}
