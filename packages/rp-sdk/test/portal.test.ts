import assert from "node:assert/strict";
import test from "node:test";

import { HttpVerifierTransport, PortalVerifierClient, type PortalVerifierTransport, VERIFIER_OUTCOMES } from "@bg-open-wallet/rp-sdk";

const ID = "A".repeat(43);
const NOW = Date.parse("2026-08-22T22:40:00Z");
const REQUEST = { channel: "ONLINE_OPENID4VP", requestedClaims: ["given_name", "family_name", "personal_administrative_number"] };
const CLAIMS = { given_name: "Test", family_name: "Synthetic", personal_administrative_number: "SYN-0001" };
const ENGAGEMENT = `openid4vp://?client_id=x509_hash%3A${ID}&request_uri=https%3A%2F%2Fegov-login.rp.bg-open-wallet.test%2Foid4vp%2Frequest%2F${ID}`;

function fixture() {
  let session = { requestId: ID, channel: REQUEST.channel, engagement: ENGAGEMENT, expiresAt: new Date(NOW + 300_000).toISOString() };
  let result: unknown = null;
  const transport: PortalVerifierTransport = {
    async start() { return session; },
    async session() { return session; },
    async takeResult() { return result; },
    async cancel() {},
  };
  return { client: new PortalVerifierClient(transport, () => NOW), editSession(value: Partial<typeof session>) { session = { ...session, ...value }; },
    respond(value: unknown) { result = value; } };
}

test("portal SDK binds signed-request handoff and enforces the five-minute deadline", async () => {
  const { client, editSession } = fixture();
  const session = await client.start(REQUEST);
  assert.deepEqual(await client.session(ID), session);
  assert.equal(session.engagement, ENGAGEMENT);
  editSession({ engagement: ENGAGEMENT.replace("egov-login.rp.", "unknown.") });
  await assert.rejects(client.start(REQUEST), /BACKEND_PAYLOAD_REJECTED/);
  editSession({ engagement: ENGAGEMENT, expiresAt: new Date(NOW + 300_001).toISOString() });
  await assert.rejects(client.start(REQUEST), /BACKEND_PAYLOAD_REJECTED/);
  editSession({ expiresAt: new Date(NOW).toISOString() });
  await assert.rejects(client.session(ID), /REQUEST_EXPIRED/);
});

test("portal SDK delivers exact backend states and refuses unbound, overdisclosed or missing results", async () => {
  const { client, respond } = fixture();
  await assert.rejects(client.takeResult(ID, REQUEST), /RESULT_PENDING/);
  for (const state of VERIFIER_OUTCOMES) {
    respond({ requestId: ID, state, findingCodes: [], claims: state === "VALID" ? CLAIMS : {} });
    const result = await client.takeResult(ID, REQUEST);
    assert.equal(result.outcome, state);
    assert.deepEqual(result.claims, state === "VALID" ? CLAIMS : undefined);
  }
  respond({ requestId: "B".repeat(43), state: "VALID", findingCodes: [], claims: CLAIMS });
  await assert.rejects(client.takeResult(ID, REQUEST), /RESULT_BINDING_REJECTED/);
  respond({ requestId: ID, state: "VALID", findingCodes: [], claims: { ...CLAIMS, exact_age: "18" } });
  await assert.rejects(client.takeResult(ID, REQUEST), /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  respond({ requestId: ID, state: "SUCCESS", findingCodes: [], claims: CLAIMS });
  await assert.rejects(client.takeResult(ID, REQUEST), /BACKEND_PAYLOAD_REJECTED/);
});

test("HTTP transport requires a secure origin and a canonical run scope", () => {
  const run = "A".repeat(22);
  const token = "T".repeat(32);
  assert.doesNotThrow(() => new HttpVerifierTransport("https://verifier.example.test", run, token));
  assert.doesNotThrow(() => new HttpVerifierTransport("http://127.0.0.1:9090", run, token));
  assert.throws(() => new HttpVerifierTransport("http://verifier.example.test", run, token), /BACKEND_CONFIGURATION_REJECTED/);
  assert.throws(() => new HttpVerifierTransport("https://verifier.example.test/redirect", run, token), /BACKEND_CONFIGURATION_REJECTED/);
  assert.throws(() => new HttpVerifierTransport("https://verifier.example.test", "bad-run", token), /BACKEND_CONFIGURATION_REJECTED/);
});
