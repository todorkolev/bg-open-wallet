import assert from "node:assert/strict";
import test from "node:test";

import { HttpVerifierTransport } from "../../../packages/rp-sdk/src/index.ts";
import { ReferenceVerifierApplication } from "../src/application.ts";
import { FilePortalRequests } from "../src/session-store.ts";
import { AGE, listen, LOGIN, post, RUN_ID, temporaryStore } from "./portal-fixture.ts";

const { BGOW_VERIFIER_SMOKE_SERVICE: service, BGOW_VERIFIER_SMOKE_DRIVER: driver,
  BGOW_VERIFIER_SMOKE_TOKEN: token, BGOW_VERIFIER_SMOKE_NOW: initialNow } = process.env;
assert.ok(service && driver && token && initialNow, "start through the SVC-VERIFIER loopback suite");

async function callback(path: string, response: string) {
  return fetch(service! + path, { method: "POST", body: new URLSearchParams({ response }) });
}

async function control(path: string, body?: unknown) {
  const response = await fetch(driver! + path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
  assert.equal(response.status, 200);
  return response.text();
}

test("BGOW-001.92 real portal, SDK, signed request, wallet handoff and backend result smoke", async (t) => {
  let now = Date.parse(initialNow!);
  const persistence = temporaryStore();
  t.after(persistence.close);
  const backend = new HttpVerifierTransport(service!, RUN_ID, token!);
  const app = () => new ReferenceVerifierApplication({ backend,
    requestStore: new FilePortalRequests(persistence.directory, RUN_ID), now: () => now, runId: RUN_ID });
  const first = await listen(app());
  const restarted = await listen(app());
  t.after(restarted.close);

  async function start(mode: "valid" | "invalid" | "unknown", portal = restarted.base) {
    const start = await post(portal, "/api/presentations?lang=en", LOGIN);
    assert.equal(start.response.status, 201, JSON.stringify(start.value));
    assert.equal(start.value.expiresAt, now + 300_000);
    assert.match(start.value.rendered, /id="qr-payload"/);
    const handoff = new URL(start.value.engagement);
    assert.equal(handoff.protocol, "openid4vp:");
    const uri = new URL(handoff.searchParams.get("request_uri")!);
    assert.equal(uri.origin, "https://egov-login.rp.bg-open-wallet.test");
    assert.notEqual(uri.pathname.split("/").at(-1), start.value.reference);
    const artifact = await fetch(service! + uri.pathname);
    assert.equal(artifact.status, 200);
    assert.equal(artifact.headers.get("content-type"), "application/oauth-authz-req+jwt");
    const jar = await artifact.text();
    const jarBody = JSON.parse(Buffer.from(jar.split(".")[1], "base64url").toString("utf8"));
    assert.equal(jarBody.client_id, handoff.searchParams.get("client_id"));
    assert.equal(jarBody.response_mode, "direct_post.jwt");
    const path = new URL(jarBody.response_uri).pathname;
    return { reference: start.value.reference as string, response: await control("/wallet", { jar, mode }), path, requestPath: uri.pathname };
  }

  let valid;
  try { valid = await start("valid", first.base); } finally { await first.close(); }
  const resumed = await post(restarted.base, "/api/presentation-session", { useCaseId: LOGIN.useCaseId, reference: valid.reference });
  assert.equal(resumed.response.status, 200);
  const pending = await post(restarted.base, "/api/presentation-results", { reference: valid.reference });
  assert.equal(pending.response.status, 202);
  assert.equal(Object.hasOwn(pending.value, "result"), false);
  const submitted = await callback(valid.path, valid.response);
  assert.equal(submitted.status, 200);
  assert.deepEqual(await submitted.json(), {});
  assert.equal((await fetch(service! + valid.requestPath)).status, 410);
  const preDeliveryReplay = await callback(valid.path, valid.response);
  assert.equal(preDeliveryReplay.status, 409);
  assert.deepEqual(await preDeliveryReplay.json(), { error: "RESPONSE_REPLAY" });

  const both = await Promise.all([1, 2].map(() => post(restarted.base, "/api/presentation-results?lang=en", { reference: valid.reference })));
  const [ok] = both.filter((reply) => reply.response.status === 200);
  assert.equal(both.filter((reply) => reply.response.status === 200).length, 1);
  assert.equal(ok.value.result.outcome, "VALID");
  assert.deepEqual(ok.value.result.claims, { family_name: "Synthetic", given_name: "Person", personal_administrative_number: "SYN-0001" });
  assert.match(ok.value.rendered, /data-outcome="VALID">Valid presentation/);
  assert.match(ok.value.rendered, /<dd>Synthetic<\/dd>/);
  const postDeliveryReplay = await callback(valid.path, valid.response);
  assert.equal(postDeliveryReplay.status, 409);
  assert.deepEqual(await postDeliveryReplay.json(), { error: "RESPONSE_REPLAY" });

  for (const [mode, expected, finding] of [["invalid", "INVALID", "NONCE_MISMATCH"], ["unknown", "INDETERMINATE", "STATUS_UNKNOWN"]] as const) {
    const session = await start(mode);
    assert.equal((await callback(session.path, session.response)).status, 200);
    const result = await post(restarted.base, "/api/presentation-results?lang=bg", { reference: session.reference });
    assert.equal(result.response.status, 200);
    assert.equal(result.value.result.outcome, expected);
    assert.ok(result.value.result.findingCodes.includes(finding), JSON.stringify(result.value.result));
    assert.equal(Object.hasOwn(result.value.result, "claims"), false);
    assert.match(result.value.rendered, new RegExp(`data-outcome="${expected}"`));
  }

  const missingRp = await post(restarted.base, "/api/presentations", AGE);
  assert.equal(missingRp.response.status, 403);
  assert.equal(missingRp.value.error, "RP_REVOKED");
  const expired = await start("valid");
  await control("/advance");
  now += 301_000;
  const late = await callback(expired.path, expired.response);
  assert.equal(late.status, 410);
  assert.deepEqual(await late.json(), { error: "REQUEST_EXPIRED" });
  const revoked = await start("valid");
  await control("/suspend");
  const refused = await callback(revoked.path, revoked.response);
  assert.equal(refused.status, 403);
  assert.deepEqual(await refused.json(), { error: "RP_REVOKED" });
  const blocked = await post(restarted.base, "/api/presentations", LOGIN);
  assert.equal(blocked.response.status, 403);
  assert.equal(blocked.value.error, "RP_REVOKED");
  assert.equal(Object.hasOwn(blocked.value, "result"), false);
  const wrongRun = new HttpVerifierTransport(service!, `${"B".repeat(21)}Q`, token!);
  await assert.rejects(wrongRun.start({ channel: LOGIN.channel, requestedClaims: LOGIN.requestedClaims }), /RP_REVOKED/);
});
