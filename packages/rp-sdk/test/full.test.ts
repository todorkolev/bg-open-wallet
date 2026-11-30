import assert from "node:assert/strict";
import test from "node:test";
import { forwardBrowserPresentation, PortalVerifierClient, requireExactStartRequest } from "../src/index.ts";

const requestId = "A".repeat(43);
const now = Date.parse("2026-08-22T22:40:00Z");
const expiry = new Date(now + 60_000).toISOString();
const profile = "SYNTHETIC_FULL_V1";
const age = { channel: "AGE_AT_LEAST_18_V1", requestedClaims: ["age_at_least_18"] };
const browser = { channel: "BROWSER_INTERMEDIARY", requestedClaims: ["given_name", "member"] };
const intermediary = "https://egov-login.rp.bg-open-wallet.test";
const origin = "https://membership.rp.bg-open-wallet.test";
const findings = {
  proof_cryptography: "VALID",
  holder_binding: "EXPERIMENTAL_NOT_APPROVED",
  status: "NOT_EVALUATED_SYNTHETIC_ONLY",
  overall: "NON_PRODUCTION",
};
const ageResponse = {
  requestId, state: "INDETERMINATE", age_at_least_18: true, profile_id: "bg.openwallet.zkp.age-over-18.mdoc",
  profile_version: 1, findings,
};
const browserSession = {
  requestId, channel: browser.channel, expiresAt: expiry, engagement: `${intermediary}/oid4vp/request/${requestId}`,
};

function client(result: unknown) {
  return new PortalVerifierClient({
    async start() { return browserSession; },
    async session() { return browserSession; },
    async takeResult() { return result; },
    async cancel() {},
  }, () => now, profile);
}

test("FULL lanes are selected explicitly and carry exact scoped requests", async () => {
  for (const request of [age, browser]) {
    assert.throws(() => requireExactStartRequest(request), /UNSUPPORTED_ROUTE_BEFORE_REQUEST/);
    assert.doesNotThrow(() => requireExactStartRequest(request, profile));
  }
  assert.throws(() => requireExactStartRequest({ ...age, requestedClaims: ["birth_date"] }, profile), /CLAIM_NOT_ALLOWED/);
  assert.throws(() => requireExactStartRequest({ ...browser, requestedClaims: ["given_name", "given_name", "member"] }, profile),
    /CLAIM_ALLOWLIST_REJECTED/);
  assert.deepEqual(await client(null).start(browser), browserSession);
});

test("valid age cryptography remains indeterminate with the four findings", async () => {
  const result = await client(ageResponse).takeResult(requestId, age);
  assert.equal(result.outcome, "INDETERMINATE");
  assert.equal(result.claims, undefined);
  assert.deepEqual(result.ageProof?.findings, findings);
  assert.equal(result.ageProof?.age_at_least_18, true);
  for (const state of ["INVALID", "UNSUPPORTED"]) {
    assert.equal((await client({ requestId, state, findingCodes: ["AGE_REFUSED"], claims: {} })
      .takeResult(requestId, age)).outcome, state);
  }
});

test("SDK refuses age business success and unknown output fields", async () => {
  await assert.rejects(client({ ...ageResponse, state: "VALID" }).takeResult(requestId, age), /AGE_PROOF_OUTCOME_REJECTED/);
  await assert.rejects(client({ requestId, state: "VALID", findingCodes: [], claims: { age_at_least_18: true } })
    .takeResult(requestId, age), /AGE_PROOF_OUTCOME_REJECTED/);
  await assert.rejects(client(ageResponse).takeResult(requestId, browser), /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  for (const key of ["credential_id", "issuer_signature", "mso", "holder_public_key", "status_list_index",
    "proof_digest", "device_fingerprint", "birth_date"]) {
    await assert.rejects(client({ ...ageResponse, [key]: "private" }).takeResult(requestId, age),
      /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  }
  await assert.rejects(client({ ...ageResponse, findings: { ...findings, status: "VALID" } }).takeResult(requestId, age),
    /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
});

test("combined browser result requires both claims and rejects partial success", async () => {
  const result = { requestId, state: "VALID", findingCodes: ["COMBINED_VALIDATED"] };
  assert.deepEqual((await client({ ...result, claims: { given_name: "Demo", member: true } })
    .takeResult(requestId, browser)).claims, { given_name: "Demo", member: true });
  await assert.rejects(client({ ...result, claims: { given_name: "Demo" } }).takeResult(requestId, browser),
    /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  await assert.rejects(client({ ...result, state: "INVALID", claims: { given_name: "Demo" } }).takeResult(requestId, browser),
    /NON_SUCCESS_CLAIMS_REJECTED/);
});

const jar = "aaa.bbb.ccc";
const request = () => new Response(jar, { headers: { "content-length": String(jar.length),
  "content-type": "application/oauth-authz-req+jwt" } });

test("browser forwards a signed request and only the encrypted response", async () => {
  const calls: string[] = [];
  const send = (async (url: string, options: RequestInit) => {
    assert.equal(options.credentials, "omit");
    assert.equal(options.cache, "no-store");
    calls.push(url);
    if (calls.length === 1) return request();
    assert.equal(options.method, "POST");
    assert.equal(String(options.body), "response=aaa..bbb.ccc.ddd");
    return new Response(null, { status: 204 });
  }) as typeof fetch;
  await forwardBrowserPresentation(browserSession, {
    async get(options) {
      assert.deepEqual(options.digital.requests, [{ protocol: "openid4vp-v1-signed", data: { request: jar } }]);
      return { protocol: "openid4vp-v1-signed", data: { response: "aaa..bbb.ccc.ddd" } };
    },
  }, async () => { assert.fail("unexpected browser cancellation"); }, { origin, fetch: send, now: () => now });
  assert.deepEqual(calls, [browserSession.engagement, `${intermediary}/oid4vp/browser-response/${requestId}`]);
});

test("browser rejects origin substitution and never forwards plaintext", async () => {
  const terminated: string[] = [];
  let calls = 0;
  const send = (async () => { calls++; return request(); }) as typeof fetch;
  const credentials = { async get() { return { protocol: "openid4vp-v1-signed", data: { vp_token: "raw" } }; } };
  const terminate = async (id: string) => { terminated.push(id); };
  await assert.rejects(forwardBrowserPresentation(browserSession, credentials, terminate,
    { origin: intermediary, fetch: send, now: () => now }), /BROWSER_ORIGIN_MISMATCH/);
  assert.equal(calls, 0);
  await assert.rejects(forwardBrowserPresentation(browserSession, credentials, terminate,
    { origin, fetch: send, now: () => now }), /BROWSER_PRESENTATION_TERMINAL/);
  assert.equal(calls, 1);
  assert.deepEqual(terminated, [requestId]);
});

test("uncertain browser forward terminates once without retry", async () => {
  const terminated: string[] = [];
  let calls = 0;
  const send = (async () => { if (++calls === 1) return request(); throw new Error("connection lost"); }) as typeof fetch;
  await assert.rejects(forwardBrowserPresentation(browserSession, {
    async get() { return { protocol: "openid4vp-v1-signed", data: { response: "aaa..bbb.ccc.ddd" } }; },
  }, async (id) => { terminated.push(id); }, { origin, fetch: send, now: () => now }), /BROWSER_PRESENTATION_TERMINAL/);
  assert.equal(calls, 2);
  assert.deepEqual(terminated, [requestId]);
});

test("browser forward rejects oversized JAR stream even when content-length is small", async () => {
  const terminated: string[] = [];
  const oversized = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(40_000).fill(0x61));
      controller.enqueue(new Uint8Array(40_000).fill(0x61));
      controller.close();
    },
  });
  const send = (async () => new Response(oversized, {
    status: 200,
    headers: { "content-type": "application/oauth-authz-req+jwt", "content-length": "12" },
  })) as typeof fetch;
  await assert.rejects(forwardBrowserPresentation(browserSession, {
    async get() { throw new Error("must not invoke credentials.get"); },
  }, async (id) => { terminated.push(id); }, { origin, fetch: send, now: () => now }), /BROWSER_PRESENTATION_TERMINAL/);
  assert.deepEqual(terminated, [requestId]);
});
