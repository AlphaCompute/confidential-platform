# alpha-inference

The platform's inference front: an App of its own. A model listed in `MODEL_SERVERS` goes to our own attested model server; every other allowlisted model goes to RedPill, and only after a live check of RedPill's gateway attestation, run in this service's own measured code, has passed for that model within the last minute; any error, timeout or mismatch answers `upstream_unverified` and sends nothing.

## Configuration (environment only)

| Variable | Meaning |
|---|---|
| `MODELS` | comma-separated model ids allowed through; the first is the default for `/ready` |
| `MODEL_SERVERS` | optional JSON object, model id → `{"url": "https://host[:port]", "revisions": ["sha256:…"]}`: the allowlisted models our own model servers serve, and the Revisions of each server's App this front talks to |
| `UPSTREAM_URL` | RedPill's OpenAI-compatible base, `/v1` included, `https://` only (e.g. `https://api.redpill.ai/v1`) |
| `PCCS_URL` | PCCS for DCAP collateral, fetched at most once a minute per model (`https://` only) |
| `UPSTREAM_POLICY` | JSON of `alpha_attest::Policy` (`tcb_statuses`, `tolerated_advisories`) the report's quote must satisfy |
| `DATABASE_URL_SECRET` | optional, default `database-url`: the name of the Secret that holds the Postgres URL; Secret names are unique per organization, so two Apps that need different URLs use different names |
| `APP_CONCURRENCY_PER_ORG` | optional, default 4: completions the Apps of one organization may have in flight at once on this replica |

The three `UPSTREAM_*`/`PCCS_*` variables are required only when some model in `MODELS` is not in `MODEL_SERVERS`.

Secrets, released only to this App's Revision: `database-url` (the front's own Postgres database), `admin-bearer` (compared by SHA-256 digest on the key routes), `caller-bearer` (one bearer shared by callers without an API key, compared the same way) and, only when some model goes to RedPill, `redpill-api-key` (RedPill's own key; never sent to any other App, never released to a caller).

## API keys

A tenant's key is `sk-alpha-<id>_<secret>`: the key's UUIDv7 and 32 random bytes, both in lowercase hex. The front shows it once, in the reply that creates it. The database is untrusted storage, so a row holds no key: only `HMAC-SHA256(K, "alphacompute/inference/api-key/v1" ‖ id ‖ org_id ‖ secret)`, with `K` the App's key for purpose `api-keys`, the same for every Revision. A reader of the database learns no key; a writer can neither add one nor move one to another organization. A writer can still clear `revoked_at` and so revive a revoked key. Every `/v1` request reads its key's row, so a revocation holds on the next request on every replica.

## App callers

A request with no bearer, over a connection whose client presented an Instance leaf chained to the KMS CA, is an App's: its organization and App come from the leaf's `alphacompute://<org>/<app>/<key>` SAN. The leaf is checked in the handshake; a leaf of another CA fails it, and a leaf without an Instance's SANs answers `401`. An App reaches only the models of `MODEL_SERVERS`, never RedPill nor an organization's registered server: any other model answers `404 model_not_found`, and `/v1/models` lists only ours. Each organization has at most `APP_CONCURRENCY_PER_ORG` completions in flight on a replica, until the answer's body ends; one more answers `429 rate_limit_exceeded`. The slots are per replica, so N replicas admit N times the cap.

## Usage

Every completion an API key or an App sends that an upstream answers adds one row to `usage`: the key or the App, its organization, the model, `prompt_tokens` and `completion_tokens` from the answer's `usage`, and when it started. Rows carry no prompt or answer text; several replicas only append. For a stream the front sets `stream_options.include_usage`, so the model server or RedPill ends it with a chunk that has `usage` and empty `choices`, which the caller receives too. The front relays the bytes as they come and keeps only the current SSE event (a whole answer up to 4 MiB); the row is written when the answer's body is dropped, finished or cut. A stream the caller cuts before its usage chunk, or a whole answer over 4 MiB, gets a row without token counts. A row whose insert fails three times is lost. On SIGTERM the front waits up to ten seconds, after the connections drain, for the rows still being written. Completions under `caller-bearer` are not counted.

`alpha-inference migrate` runs the migrations in `migrations/` and stops; a normal start runs them too.

## Our own model servers

A model server is an App whose Instances serve an OpenAI-compatible API behind a KMS-issued leaf. The KMS appraised the Instance before issuing that leaf, so the TLS handshake is the check: the connection is pinned to the KMS CA of this front's own chain and to one of the model's `revisions`, and a server presenting anything else never receives a request byte. The front presents its own Instance leaf (renewed in place) as its client certificate, so the server admits callers by App; there is no shared bearer. `/v1/models` on the server is probed at most every ten seconds (one probe in flight per model, five-second timeout) for `GET /v1/models/{model}` and `/ready`; completions do not wait on it.

Every completion, to either kind of upstream, ends after ten minutes, the streamed answer included: far above any caller's own deadline, so the front never cuts an answer a caller still waits for, while a server that stopped sending cannot hold the connection forever.

## An organization's model servers

A model that only one organization uses needs no new Revision of the front. The admin registers it in the table `model_servers`, keyed by organization and model, so two organizations can each have a model of the same name. A row's MAC under `K` covers every column, so a database writer can neither add a row nor point one at another server. Only the keys of the row's organization see the model; `caller-bearer` sees only `MODELS`. A row cannot shadow a model of `MODELS`.

Each request reads its row by primary key and checks its MAC, so a changed or deleted row takes effect on the next request on every replica. A replica keeps one pinned client per row. The pin is the KMS CA, one of the row's `revisions`, and the row's organization in the server leaf's SAN. So not even the admin bearer can send an organization's prompts to an App of another organization.

The row's `url` is a stable name, never a pod address: one Kubernetes Service per model server, `https://<service>.<namespace>.svc:8443`. The deployer creates that Service. A pod that restarts at the same Revision needs nothing; a new Revision of the model server is a new `PUT`. The model server's `alpha-runtime` sets `ALPHACOMPUTE_TLS_CALLER_APPS` to the front's App id, so no other App reaches the model, and `ALPHACOMPUTE_TLS_UPSTREAM_READY=/health` for the kubelet's probe. A client without an Instance leaf of the front, `alpha verify` included, is then refused at the handshake.

## Routes


- `GET /v1/models` — our own models and, for an API key, its organization's (`owned_by: "alphacompute"`), then the allowlisted entries of RedPill's public listing (bare `{id, object}` when RedPill lists none of them). No gateway check: it carries no conversation.
- `GET /v1/models/{model}` — `200 {"id","object":"model","owned_by"}` (`alphacompute` once its server's probe passed, `redpill` once the gateway check has passed within the last minute); `404 model_not_found` outside the allowlist and the caller's organization's models; `502 upstream` for a model server that failed its probe; `502 upstream_unverified` otherwise.
- `POST /v1/chat/completions` — the body forwarded unchanged (but see Usage), status/content-type/stream relayed: to our own model server over the pinned mTLS connection, without the caller's bearer; or to RedPill over the connection the gateway check pinned, the caller's bearer replaced by the RedPill key. `404 model_not_found` outside the allowlist and the caller's organization's models, checked before any upstream contact; `400 invalid_request` for an API key's request whose `stream` is not a boolean; `502 upstream_unverified` when the gateway check fails; `502 upstream` when the pinned connection fails, refuses the server, or times out.
- `GET /v1/usage` — for an API key, its sums per model: `[{model, requests, prompt_tokens, completion_tokens}]`; `404 not_found` for `caller-bearer`.
- `GET /admin/usage?from=…&to=…[&org_id=…]` — the billing export: sums per `org_id`, `key_id` or `app_id` (the other is `null`), `model` and `hour` (of the start, UTC) for `from <= start < to`, both RFC 3339.
- `POST /admin/orgs/{org_id}/keys` `{"name"}` — `201 {id, key, name, created_at}`, the only reply that carries the key; a name of 1 to 128 bytes.
- `PUT /admin/orgs/{org_id}/models/{model}` `{"url", "revisions"}` — `204`; registers or replaces the organization's model server; `400 invalid_request` for a model of `MODELS`, a model name over 256 bytes, a `url` that is not an https origin, or no Revision.
- `DELETE /admin/orgs/{org_id}/models/{model}` — `204`; `404 not_found` when the organization has no such model.
- `GET /admin/orgs/{org_id}/keys` — `[{id, name, created_at, revoked_at}]`.
- `DELETE /admin/keys/{id}` — `204`, again `204` for a revoked key; `404 not_found` for an unknown one.
- The `/admin` routes need `admin-bearer`; every `/v1` route needs a live API key, `caller-bearer` or an App's leaf.
- `GET /healthz` (process only) and `GET /ready` (200 once the database answers and the default model's server passes its probe or its gateway check passes) need no bearer.

Errors are OpenAI-shaped: `{"error":{"message","type","code"}}`; the `upstream_unverified` message is always "The model provider did not pass verification, so nothing was sent."

## The gateway check

Before forwarding any request for a model, and at most once a minute per model: a fresh 32-byte nonce; `GET {UPSTREAM_URL}/attestation/report?model=<m>&nonce=<nonce>&signing_algo=ecdsa&version=2`, read over an unpinned connection that never carries the RedPill key; the returned TDX quote verified with `alpha_attest::verify_quote` against PCCS collateral and `UPSTREAM_POLICY`; and a check that `report_data` equals `SHA-256(signing address ‖ SHA-256(the connection's own observed TLS key)) ‖ nonce` — binding the quote to the actual connection this process made, not to anything the report claims about itself. A pass pins every forwarding connection for that model to that exact key until the check expires; a failed refetch clears even a previously good result.

**What this proves:** the specific TDX-attested CVM whose certificate terminated this session to RedPill produced a fresh, Intel-PCS-verifying quote bound to this nonce and this TLS session.

**What this leaves open:** the quote covers RedPill's gateway CVM (reports zero GPUs), not the GPU host actually running the model; no specific completion is bound to the attested key (RedPill's per-completion signature endpoint is untested); RedPill's own routing behind its gateway is trusted. The product page and chat window must not claim more than this.

## Tests

`cargo test -p alpha-inference` runs the golden and failure-mode tests: `check_report` against a real captured RedPill report (`testdata/redpill/`) and against it mutated (wrong nonce, wrong SPKI, a tampered quote byte, a policy that denies the TCB status, expired collateral); every way the report endpoint can fail (refused, non-2xx, timeout, non-JSON, a missing field); the 60-second reuse window and refetch on expiry; two concurrent checks on a cold model sharing one fetch; SPKI pinning on the forwarding connection; routing between our own model servers and RedPill, a model server of another Revision or CA refused before any request byte, and the completion timeout; the key routes (only the admin bearer; with `DATABASE_URL` set, a fresh database per test: a key admits its caller until it is revoked or its row's organization is rewritten; a key's whole and streamed completions through a stand-in model server show in `/v1/usage` and `/admin/usage`, the shared bearer's stream is relayed as asked for, an App's completion shows under its `app_id`); an App by its leaf (only our own models, a KMS node's leaf refused, the per-organization cap until the answer's body is dropped); an organization's model servers (with `DATABASE_URL` set: only that organization's keys reach or list its model, a row pointing at another organization's server is refused before any request byte, and a row altered in the database is not found); the usage of a stream split across reads, of a cut stream and of an over-long answer; and the router (bearer required before any upstream contact, a model outside the allowlist refused before any upstream contact, `Config::build`'s refusals).

The live test proves the whole front end to end against the real RedPill API and is `#[ignore]`d unless a key is present:

```sh
REDPILL_API_KEY="$(cat path/to/key)" cargo test -p alpha-inference -- --include-ignored
```

It never prints the key, and no test data under `testdata/redpill/` carries one — every fixture there came from a keyless `GET`.
