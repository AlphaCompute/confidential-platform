"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  FOREIGN_LEAF,
  NOT_CONFIRMED,
  SoftwareAuthenticator,
  approvalApi,
  contextDigest,
  failed,
  ids,
  loadPage,
  mintReceipt,
  sha256,
  testView,
  testdata,
} = require("./harness.js");

const APPROVED = "Approved. You can close this tab.";
const CATALOG_REFUSED =
  "The catalog entry for this launch is not signed by AlphaCompute. Nothing was signed.";
const CATALOG = JSON.parse(testdata("catalog/expected.json"));
const VALID = testdata("catalog/valid.json");
const TEMPLATE = JSON.parse(VALID).entry.template_sha256;
const INIT_DATA = testdata("catalog/init-data.toml");
const OLD_DIGEST = "5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8";

function organization() {
  const laptop = new SoftwareAuthenticator();
  const a = laptop.enroll();
  const b = laptop.enroll();
  laptop.prefer = b.id;
  const credentials = [
    { credential_id: a.id, key_id: "01920000-0000-7000-8000-00000000000a" },
    { credential_id: b.id, key_id: "01920000-0000-7000-8000-00000000000b" },
  ];
  return { laptop, credentials };
}

async function approvalPage(apiOptions = {}, files = { [`${TEMPLATE.slice(7)}.json`]: VALID }) {
  const { laptop, credentials } = organization();
  const api = approvalApi({
    app_id: CATALOG.app_id,
    slug: CATALOG.slug,
    compose_hash: CATALOG.compose_hash,
    catalog_template_sha256: TEMPLATE,
    credentials,
    ...apiOptions,
  });
  const view = testView();
  view.view.kata_policy = JSON.parse(testdata("attest/b300-kata-4.0.0/platform-document.json")).kata_policy;
  const page = await loadPage({
    routes: api.routes,
    authenticator: laptop,
    path: "/sign/approve",
    catalog: files,
  });
  await page.startApproval(undefined, view);
  return { api, page, laptop, credentials };
}

const predecessor = () => {
  const revision = INIT_DATA.replaceAll(OLD_DIGEST, "a".repeat(64));
  return { compose_hash: `sha256:${sha256(revision).toString("hex")}`, revision };
};

test("a catalog Revision is registered with the key of the organization and approved on its receipt", async () => {
  const { api, page, laptop, credentials } = await approvalPage();
  const text = page.text();
  for (const line of ["Confidential container, version 1", "Machine: 1 vCPU, 2048 MiB", `Revision: ${CATALOG.compose_hash}`]) {
    assert.ok(text.includes(line), `${line}\n${text}`);
  }
  await page.click("Approve with passkey");
  const got = laptop.log[0];
  assert.deepEqual(ids(got.options.allowCredentials), credentials.map((c) => c.credential_id));
  const payload = { app_id: CATALOG.app_id, digest: CATALOG.compose_hash, init_data: INIT_DATA };
  const wasm = page.wasm();
  assert.deepEqual(
    Buffer.from(got.options.challenge),
    contextDigest("alphacompute/revision/v1", wasm.canonicalJson(JSON.stringify(payload))),
  );
  const [sent] = api.sent.revision;
  assert.deepEqual(sent.body.payload, payload);
  assert.equal(sent.body.signature.key_id, credentials[1].key_id);
  assert.ok(page.text().includes(APPROVED), page.text());
});

test("a receipt that does not verify leaves the Revision unapproved", async () => {
  const { api, page } = await approvalPage();
  api.receipt.revision = (text, response) =>
    mintReceipt("revision.register", text, response, { leaf: FOREIGN_LEAF });
  await page.click("Approve with passkey");
  assert.ok(page.text().includes(NOT_CONFIRMED), page.text());
  assert.ok(!page.text().includes(APPROVED));
});

test("a catalog entry that does not verify is refused before any passkey prompt", async () => {
  const bad = Object.keys(CATALOG.vectors).filter((n) => CATALOG.vectors[n] !== "ok");
  const files = [...bad.map((n) => ({ [`${TEMPLATE.slice(7)}.json`]: testdata(`catalog/${n}`) })), {}];
  for (const found of files) {
    const { page, laptop } = await approvalPage({}, found);
    assert.equal(page.text(), CATALOG_REFUSED);
    assert.equal(laptop.log.length, 0);
  }
  const other = await approvalPage({ slug: "other" });
  assert.ok(other.page.text().includes("does not match what it would run"), other.page.text());
});

test("the previous Revision is diffed and revoked after the new one is registered", async () => {
  const before = predecessor();
  const { api, page, laptop } = await approvalPage({ predecessor: before });
  const text = page.text();
  assert.ok(text.includes(`Previous: ${before.compose_hash}`), text);
  assert.ok(text.includes(`image public.ecr.aws/docker/library/alpine@sha256:${"a".repeat(64)} → `), text);
  await page.click("Approve with passkey");
  assert.equal(api.sent.revoke.length, 0);
  assert.ok(!page.text().includes(APPROVED));
  await page.click(`Sign 2 of 2: revoke the previous Revision ${before.compose_hash}`);
  const [sent] = api.sent.revoke;
  assert.deepEqual(Object.keys(sent.body.payload).sort(), ["compose_hash", "issued_at"]);
  assert.equal(sent.body.payload.compose_hash, before.compose_hash);
  assert.deepEqual(
    Buffer.from(laptop.log[1].options.challenge),
    contextDigest("alphacompute/control/v1", page.wasm().canonicalJson(JSON.stringify(sent.body.payload))),
  );
  assert.ok(page.text().includes(APPROVED), page.text());
  assert.equal(api.state, "done");
});

test("keeping the previous Revision signs nothing but the registration", async () => {
  const before = predecessor();
  const { api, page } = await approvalPage({ predecessor: before });
  page.find((n) => n.id === "keep-predecessor").checked = true;
  await page.click("Approve with passkey");
  assert.equal(api.sent.revoke.length, 0);
  assert.ok(page.text().includes(APPROVED), page.text());
});

test("a predecessor whose bytes do not hash to its name is refused", async () => {
  const { page, laptop } = await approvalPage({
    predecessor: { ...predecessor(), compose_hash: `sha256:${"0".repeat(64)}` },
  });
  assert.ok(page.text().includes("does not match what it would run"), page.text());
  assert.equal(laptop.log.length, 0);
});

test("Decline closes the ticket", async () => {
  const { api, page } = await approvalPage();
  await page.click("Decline");
  assert.equal(api.state, "declined");
  assert.ok(page.text().includes("Declined."), page.text());
});

test("a ticket the relay has closed or that has no passkey of the organization stops the page", async () => {
  const closed = await approvalPage({ state: "done" });
  assert.equal(closed.page.text(), "This link was already used, declined or closed.");
  const unrooted = await approvalPage({ credentials: [] });
  assert.ok(unrooted.page.text().includes("This organization has no passkey yet."), unrooted.page.text());
  const down = await approvalPage({ read: failed(503, "unavailable") });
  assert.equal(down.page.text(), "The service is unavailable. Try again in a minute.");
});
