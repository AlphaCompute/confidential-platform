# signer page

The page an organization opens to claim itself with passkeys, to approve or decline a launch, and
to revoke a Revision.
It runs `alpha-channel` as wasm, verifies the release-signed platform document with the key
compiled into that wasm, and signs only what it has verified itself. It is static: plain
JavaScript in classic scripts, one stylesheet, one font and the wasm, with no host name inside, so the same
bytes can be served from any origin the platform document lists under `signer.origins`. The
passkeys belong to the document's `signer.rp_id`, which is `sign.alphacompute.cc` in production.

## Tickets

Every link carries one `alpha-control` ticket in its fragment, and a person who has a code instead
types it on the bare page, which reads `GET /v1/tickets/by-code/{code}` (`{kind, ticket}`). The
page reads `GET /v1/tickets/{ticket}`, which always answers `kind` (`claim`, `approve` or `revoke`; a page opened for one kind refuses a ticket of another), `state` (`open`, `done`, `declined` or `expired`), `expires_at`, `server_time`,
`org_id`, `org_name` and `credentials` (`[{credential_id, key_id}]`, the organization's
passkeys). It sends each signed body to `POST /v1/tickets/{ticket}/kms/{op}`, which relays it to
the KMS and returns the KMS's answer and receipt; the page accepts a step only when that receipt
verifies. Errors are `{"error": {"code"}}`; `ticket_not_found`, `ticket_expired`, `ticket_closed`
and `session_refused` are the service's, and any other code is the KMS's.

## Claim

A ticket alone never adds a key. A `claim` ticket adds `rooted`; for a rooted organization
`principal_id`, the principal of the key to add; and for an organization without a root
`owner_email`, but no principal.
To root the organization the owner first signs in: the page sends the person to the identity
provider that the platform document names in `signer.oidc` (`{authorization_endpoint,
client_id}`), never one a ticket names, with an authorization code request and PKCE. Without
`signer.oidc` the page offers no root. It keeps the verifier in the tab's
`sessionStorage` under the request's `state`, and on the return to the same path posts
`{code, code_verifier, redirect_uri}` to `POST /v1/tickets/{ticket}/session`. `alpha-control`
redeems the code, checks that the ID token is the owner's, and answers `{session, principal_id}`:
`session` is 32 random bytes as base64url, which the tab keeps and sends as the
`Alpha-Claim-Session` header of the `kms/root` relay, and `alpha-control` refuses a root relay
without it. So another holder of the ticket cannot root the organization once the owner has signed
in elsewhere. Only then does the page create a passkey, state "You, `<owner email>`,
are making this passkey the root key of `<organization>`", sign the `org-root-key` document with
it and relay it (`kms/root`). A key added to a rooted organization is signed by one of its
passkeys and relayed as `kms/key`; the page offers a second passkey after a root, and checks each
new passkey with a local assertion.
A relay of `kms/root` is never sent twice to a rooted ticket: `alpha-control` records the step and
refuses a repeat with `ticket_closed`. If the tab lost the reply, the next read lists the tab's
passkey among `credentials`, and the page takes its `key_id` from there.

## Approve

An `approve` ticket adds `app_id`, `slug`, `title`, `compose_hash`, `catalog_template_sha256`,
`secrets` (`[{name, set: true}]`, the Secrets the relay already put) and `predecessor`
(`{compose_hash, revision}` of the App's registered Revision that this one replaces, or `null`). The
page fetches the catalog entry `catalog/<64 hex>.json` next to itself, verifies it under the
`catalog_key` of the platform document, renders it for the ticket's App and slug in wasm, and
refuses unless the init-data hashes to `compose_hash`. It shows the full image references, the
published ports, volumes, Secrets and network openings, and, when there is a predecessor, what the
new Revision adds or changes against it, parsed from predecessor bytes that hash to the
predecessor's `compose_hash`.

Each step is signed by a passkey of the organization and relayed: a `secret` for each Secret the
person fills in (preceded by `kms/channel`, which opens the sealed channel to a KMS node), then
`revision`, which registers the ticket's Revision, then `revoke` of the predecessor unless the
person ticks "keep". The relay takes a `revoke` only for the predecessor and only after the
Revision is registered. The page says "Approved" only after the receipts of the registration, and of
the predecessor's revocation when it is asked, verify. A ticket whose predecessor is kept stays open
until it expires. `POST /v1/tickets/{ticket}/decline` closes a ticket before its Revision is registered.

## Revoke

A `revoke` ticket adds `app_id`, `title` and `revisions`, the one Revision to revoke. The page
signs `{compose_hash, issued_at}` under the `control` context, relays it as `kms/revoke`, and says
"Revoked" once the receipt verifies.

## Building

```
web/signer/build.sh web/signer/dist
```

That page carries the production release key and does not build until the key ceremony has
replaced `crates/alpha-channel/release-keys/prod.pub`; `FEATURES=dev web/signer/build.sh …` builds
the dev stand's page with `release-keys/dev.pub`.

It needs the toolchain in `rust-toolchain.toml`, `openssl`, and the `wasm-bindgen` CLI at the
version `crates/alpha-channel` pins (`cargo install wasm-bindgen-cli --version 0.2.128 --locked`).
The output directory must be empty or absent, and receives eight files:

- `index.html`, which loads the stylesheet and both scripts with `integrity="sha256-…"`;
- `alpha_channel-<hex>.js`, the wasm-bindgen glue built for `--target no-modules`;
- `alpha_channel_bg-<hex>.wasm`, which the page script fetches with its integrity;
- `page-<hex>.js` and `style-<hex>.css`;
- `public_sans-<hex>.woff2`, which the page script fetches with its integrity and adds as a
  `FontFace`, because an `@font-face` source cannot carry one;
- `headers`, the response headers the host must send;
- `OFL.txt`, the license of the font, which the host need not serve.

The font is Public Sans Regular (from `fonts/`), under the SIL Open Font License 1.1 in
`fonts/OFL.txt`. Headings use the system's serif faces; no font of unknown license is bundled.

Every `<hex>` is the first 16 hex digits of the file's SHA-256. The script prints
`bundle_sha256 sha256:<hex>`, the SHA-256 of `index.html`, and the commit it was built from.
`index.html` pins both scripts and the stylesheet, and the page script pins the wasm and the font,
so that one hash covers every byte the page runs or draws with.

## Comparing `bundle_sha256`

The platform document names the page it trusts as `signer.bundle_sha256`. To check a served page,
check out the commit it was built from, run the build, and compare the printed `bundle_sha256`
with the document's value and with the SHA-256 of the `index.html` the host serves. The build is
reproducible: paths are remapped and nothing time-dependent is written. It is reproducible per
host, not across hosts: a macOS build gives a different wasm, so rebuild on x86_64 Linux with the
toolchain in `rust-toolchain.toml`, as CI does, to compare with a published `bundle_sha256`.

## Serving

The page lives at `<origin>/claim#<ticket>`, `<origin>/approve#<ticket>`, `<origin>/revoke#<ticket>`
and, for a typed code, `<origin>/`; a host may put them under one path prefix, such as `/sign/`.
All serve the same `index.html`, which picks its mode
from the last path segment; the ticket stays in
the fragment, so it never reaches a server. The identity provider sends an owner back to
`<origin><prefix>/claim` (`<origin>/claim` without a prefix, `<origin>/sign/claim` under `/sign/`),
so that URL is the OIDC client's redirect URI. The assets are served next to the page, with
the types `text/javascript`, `application/wasm`, `text/css` and `font/woff2`, and may be cached forever because
their names change with their content. `platform.json` beside the page is the release-signed platform
document, and `catalog/<64 hex>.json` serves each catalog entry under the SHA-256 of its template. Every response carries each line of `headers` verbatim; the policy there
forbids framing, inline code, string evaluation and any other origin. `connect-src 'self'` holds
only while the document's `api_origin` is the page's own origin; a host whose API lives on another
origin adds it to `connect-src`, or every call fails as unavailable. The session and root calls
also send a CORS preflight to that origin, which alpha-control does not answer; serve the page and
the API from one origin, or have the API ingress allow the signer origin, the `GET`, `POST` and
`OPTIONS` methods and the `Content-Type` and `Alpha-Claim-Session` headers.

## Tests

```
SIGNER_DIST=web/signer/dist node --test web/signer/test/*.test.js
web/signer/test/smoke.sh web/signer/dist
```

The Node tests need Node 22 or later and nothing else. `test/harness.js` loads the built glue,
wasm and page script into one `vm` context with a fake DOM, a virtual clock, a fake alpha-control,
a software passkey, and KMS receipts signed with the test node key in `testdata/channel`, so every
document, digest, request body and receipt check runs through the real wasm. The flows start from
an injected platform view, because the release key compiled into the wasm cannot sign a test
document; the bootstrap tests use the real release-signed `testdata/channel/platform-document.json`.

CI's `signer` job builds the bundle twice, the second time from an empty target directory, fails
unless the two outputs are byte-identical, runs both test commands, writes `bundle_sha256` to the
job summary and uploads the bundle as the artifact `signer-bundle`.

The smoke test serves the bundle with `test/serve.py`, the same routes and headers a host must
give, checks the headers and content types, and loads `/sign/claim` in headless Chrome
(`$CHROME`, or `google-chrome`, `chromium` or the macOS application) through `test/render.py`. The
test platform document verifies but names no signer, so the page must end on "This page is not
served from an AlphaCompute signer address."; with one byte of the page script changed, its
integrity check must stop it before that. The page that ran must also have loaded its font and met no Content Security Policy violation. It prints `SMOKE_OK` when all of this holds.
