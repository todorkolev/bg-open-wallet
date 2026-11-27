import assert from "node:assert/strict";
import test from "node:test";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { HttpVerifierTransport } from "../../../packages/rp-sdk/src/index.ts";

const { BGOW_VERIFIER_SMOKE_SERVICE: service, BGOW_VERIFIER_SMOKE_DRIVER: driver,
  BGOW_VERIFIER_SMOKE_TOKEN: token, BGOW_VERIFIER_SMOKE_NOW: initialNow } = process.env;
assert.ok(service && driver && token && initialNow, "start through the SVC-VERIFIER loopback suite");
const runId = "AAAAAAAAAAAAAAAAAAAAAA";
const intent = { useCaseId: "RP-SYN-EGOV-LOGIN" };
const channel = "ONLINE_OPENID4VP";
const requestedClaims = ["family_name", "given_name", "personal_administrative_number"];
const origin = "https://verifier.bg-open-wallet.test";
const forwarded = { origin, "x-forwarded-host": new URL(origin).host, "x-forwarded-proto": "https" };
const requests = "/api/portal/requests";

async function control(path: string, body?: unknown) {
  const response = await fetch(driver! + path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
  assert.equal(response.status, 200);
  return response.text();
}

test("the RP SDK transport uses the protected verifier control API", async () => {
  const sdk = new HttpVerifierTransport(service!, runId, token!);
  const request = await sdk.start({ channel, requestedClaims });
  assert.equal(request.channel, channel);
  await sdk.cancel(request.requestId);
  const wrongRun = new HttpVerifierTransport(service!, "B".repeat(21) + "Q", token!);
  await assert.rejects(wrongRun.start({ channel, requestedClaims }), /RP_REVOKED/);
});

test("the local launcher refuses the wrong run or bearer before listening", async () => {
  const launcher = fileURLToPath(new URL("../../../scripts/demo/run-synthetic-stack.mjs", import.meta.url));
  const endpoint = service! + "/v1/presentations/ready";
  const ready = await fetch(endpoint, { headers: { authorization: "Bearer " + token, "x-bgow-run": runId } });
  assert.equal(ready.status, 200);
  assert.deepEqual(await ready.json(), { runId });
  const launch = promisify(execFile);
  for (const [selectedRun, selectedToken] of [["B".repeat(21) + "Q", token!], [runId, token === "x".repeat(43) ? "y".repeat(43) : "x".repeat(43)]]) {
    await assert.rejects(launch(process.execPath, [launcher, "--port-base", "0"], {
      env: { ...process.env, BGOW_VERIFIER_BACKEND_URL: service, BGOW_VERIFIER_RUN_ID: selectedRun,
        BGOW_VERIFIER_BACKEND_TOKEN: selectedToken },
      timeout: 8_000,
    }), { code: 1, stdout: "", stderr: /External verifier rejected the configured run or token/ });
  }
});

test("Kotlin Verifier BFF resumes a signed wallet handoff across cold backend reconstruction and delivers its result once", async () => {
  let now = Date.parse(initialNow!);
  let base = service!;
  const session = await fetch(base + "/auth/portal/session", { method: "POST", headers: forwarded });
  assert.equal(session.status, 200);
  const cookie = session.headers.get("set-cookie")!;
  assert.match(cookie, /^__Host-bgow-verifier=[\w-]{43}; Path=\/; Max-Age=900; HttpOnly; Secure; SameSite=Strict$/);
  const headers = { ...forwarded, cookie: cookie.split(";")[0], "x-csrf-token": (await session.json()).csrfToken };
  const api = (path: string, method = "GET", input?: unknown) => fetch(base + path, {
    method, headers: input === undefined ? headers : { ...headers, "content-type": "application/json" },
    body: input === undefined ? undefined : JSON.stringify(input),
  });
  const callback = (path: string, response: string) => fetch(base + path, {
    method: "POST", body: new URLSearchParams({ response }),
  });

  async function start(mode: "valid" | "invalid" | "unknown") {
    const reply = await api(requests, "POST", intent);
    assert.equal(reply.status, 201);
    const request = await reply.json();
    assert.equal(request.state, "PENDING");
    assert.equal(Date.parse(request.expiresAt), now + 300_000);
    const handoff = new URL(request.engagement);
    assert.equal(handoff.protocol, "openid4vp:");
    const uri = new URL(handoff.searchParams.get("request_uri")!);
    assert.equal(uri.origin, "https://egov-login.rp.bg-open-wallet.test");
    assert.equal(uri.pathname.split("/").at(-1), request.requestId);
    const artifact = await fetch(base + uri.pathname);
    assert.equal(artifact.status, 200);
    assert.equal(artifact.headers.get("content-type"), "application/oauth-authz-req+jwt");
    const jar = await artifact.text();
    const jarBody = JSON.parse(Buffer.from(jar.split(".")[1], "base64url").toString("utf8"));
    assert.equal(jarBody.client_id, handoff.searchParams.get("client_id"));
    assert.equal(jarBody.response_mode, "direct_post.jwt");
    const path = new URL(jarBody.response_uri).pathname;
    return { owned: requests + "/" + request.requestId, response: await control("/wallet", { jar, mode }), path, requestPath: uri.pathname };
  }

  const valid = await start("valid");
  async function restart() {
    const previous = base;
    base = "http://127.0.0.1:" + JSON.parse(await control("/restart")).port;
    assert.notEqual(base, previous);
    await assert.rejects(fetch(previous + "/api/portal/capabilities"));
  }
  await restart();
  assert.equal((await (await api(valid.owned)).json()).state, "PENDING");
  const submitted = await callback(valid.path, valid.response);
  assert.equal(submitted.status, 200);
  assert.deepEqual(await submitted.json(), {});
  assert.equal((await fetch(base + valid.requestPath)).status, 410);
  const verifyReplay = async () => {
    const replay = await callback(valid.path, valid.response);
    assert.equal(replay.status, 409);
    assert.deepEqual(await replay.json(), { error: "RESPONSE_REPLAY" });
  };
  await verifyReplay();
  await restart();
  const both = await Promise.all([api(valid.owned), api(valid.owned)]);
  assert.deepEqual(both.map((reply) => reply.status).sort(), [200, 409]);
  const ok = await both.find((reply) => reply.ok)!.json();
  assert.equal(ok.state, "VALID");
  assert.deepEqual(ok.claims, { family_name: "Synthetic", given_name: "Person", personal_administrative_number: "SYN-0001" });
  assert.equal((await both.find((reply) => !reply.ok)!.json()).error, "RESULT_ALREADY_DELIVERED");
  await restart();
  const alreadyDelivered = await api(valid.owned);
  assert.equal(alreadyDelivered.status, 409);
  assert.equal((await alreadyDelivered.json()).error, "RESULT_ALREADY_DELIVERED");
  await verifyReplay();

  for (const [mode, state, finding] of [["invalid", "INVALID", "NONCE_MISMATCH"], ["unknown", "INDETERMINATE", "STATUS_UNKNOWN"]] as const) {
    const request = await start(mode);
    assert.equal((await callback(request.path, request.response)).status, 200);
    const reply = await api(request.owned);
    assert.equal(reply.status, 200);
    const result = await reply.json();
    assert.equal(result.state, state);
    assert.ok(result.findingCodes.includes(finding));
    assert.deepEqual(result.claims, {});
  }

  const cancelled = await start("valid");
  assert.equal((await api(cancelled.owned + "/cancel", "POST")).status, 204);
  assert.equal((await fetch(base + cancelled.requestPath)).status, 410);
  const expired = await start("valid");
  await control("/advance");
  now += 301_000;
  const late = await callback(expired.path, expired.response);
  assert.equal(late.status, 410);
  assert.deepEqual(await late.json(), { error: "REQUEST_EXPIRED" });
  assert.equal((await (await api(expired.owned)).json()).state, "EXPIRED");
  const revoked = await start("valid");
  await control("/suspend");
  const refused = await callback(revoked.path, revoked.response);
  assert.equal(refused.status, 403);
  assert.deepEqual(await refused.json(), { error: "RP_REVOKED" });
  assert.deepEqual(await (await api(requests, "POST", intent)).json(), { state: "RP_REVOKED" });
});
