"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  FOREIGN_LEAF,
  NOT_CONFIRMED,
  SoftwareAuthenticator,
  contextDigest,
  failed,
  loadPage,
  mintReceipt,
  revocationApi,
} = require("./harness.js");

const REVOKED = "Revoked. You can close this tab.";
const RECEIPT_TIME = "2026-06-01T00:00:00Z";

async function revocationPage(apiOptions = {}) {
  const laptop = new SoftwareAuthenticator();
  const key = laptop.enroll();
  const credentials = [{ credential_id: key.id, key_id: "01920000-0000-7000-8000-00000000000a" }];
  const api = revocationApi({ credentials, ...apiOptions });
  const page = await loadPage({ routes: api.routes, authenticator: laptop, path: "/sign/revoke" });
  await page.startRevocation();
  return { api, page, laptop, credentials };
}

test("a Revision is revoked with a signed control document and shown revoked on its receipt", async () => {
  const { api, page, laptop } = await revocationPage();
  const [hash] = api.revisions;
  assert.ok(page.text().includes(`To revoke: ${hash}`), page.text());
  await page.click("Revoke with passkey");
  const [sent] = api.sent.revoke;
  assert.equal(sent.body.payload.compose_hash, hash);
  assert.deepEqual(
    Buffer.from(laptop.log[0].options.challenge),
    contextDigest("alphacompute/control/v1", page.wasm().canonicalJson(JSON.stringify(sent.body.payload))),
  );
  assert.ok(page.text().includes(`Revoked at ${RECEIPT_TIME}: ${hash}`), page.text());
  assert.ok(page.text().includes(REVOKED), page.text());
});

test("a receipt that does not verify leaves the Revision to revoke", async () => {
  const { api, page } = await revocationPage();
  api.receipt.revoke = (text, response) =>
    mintReceipt("revision.revoke", text, response, { leaf: FOREIGN_LEAF });
  await page.click("Revoke with passkey");
  assert.ok(page.text().includes(NOT_CONFIRMED), page.text());
  assert.ok(!page.text().includes(REVOKED));
  assert.deepEqual(page.buttons(), ["Revoke with passkey"]);
});

test("a ticket that cannot be read or is closed stops the page", async () => {
  const closed = await revocationPage({ state: "done" });
  assert.equal(closed.page.text(), "This link was already used, declined or closed.");
  const missing = await revocationPage({ read: failed(404, "ticket_not_found") });
  assert.equal(missing.page.text(), "This link is not valid.");
});
