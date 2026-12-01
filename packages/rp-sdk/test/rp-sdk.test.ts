import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ACTIVE_ROUTE_CLAIMS,
  ACTIVE_ROUTE_IDS,
  RpVerifierClient,
  VERIFIER_OUTCOMES,
  VERIFIER_STATES,
  VerifierClientError,
  mapVerifierState,
  type MinimizedVerifierResponse,
  type SessionGuard,
  type StartRequest,
  type VerifierState,
  type VerifierTransport,
} from "@bg-open-wallet/rp-sdk";

const EXPECTED_OUTCOMES = ["VALID", "INVALID", "INDETERMINATE", "UNSUPPORTED"] as const;
const EXPECTED_ACTIVE_ROUTES = ["ONLINE_OPENID4VP", "PROXIMITY_ISO_18013_5"] as const;
const EXPECTED_ACTIVE_CLAIMS = {
  ONLINE_OPENID4VP: ["family_name", "given_name", "personal_administrative_number"],
  PROXIMITY_ISO_18013_5: ["age_over_18"],
} as const;
const REPOSITORY_ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const EXPECTED_STATES: readonly VerifierState[] = [
  "VALID",
  "SYNTAX_INVALID",
  "SIGNATURE_INVALID",
  "CHAIN_INVALID",
  "TIME_INVALID",
  "STATUS_INVALID",
  "BINDING_INVALID",
  "POLICY_INVALID",
  "REVOKED",
  "TRUST_UNKNOWN",
  "STATUS_UNKNOWN",
  "TIME_UNCERTAIN",
  "DEPENDENCY_FAILURE",
  "STALE",
  "WARNING",
  "UNSUPPORTED_FORMAT",
  "UNSUPPORTED_PROFILE",
  "UNSUPPORTED_CHANNEL",
  "UNSUPPORTED_ZKP",
  "UNSUPPORTED_REPRESENTATION",
  "UNSUPPORTED_PAYMENT_SCA",
];

function fixture() {
  let transportCalls = 0;
  let guardCalls = 0;
  let response: MinimizedVerifierResponse = {
    requestId: "request-1",
    state: "VALID",
    findingCodes: [],
    claims: { family_name: "SYNTHETIC" },
  };
  const transport: VerifierTransport = {
    async start() {
      transportCalls += 1;
      return { requestId: "request-1", expiresAt: "2026-08-22T22:05:00Z", engagement: "openid4vp://" };
    },
    async takeResult() {
      transportCalls += 1;
      return response;
    },
  };
  const guard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() { guardCalls += 1; },
    consume() { guardCalls += 1; },
  };
  return {
    client: new RpVerifierClient(transport, guard),
    calls: () => ({ transportCalls, guardCalls }),
    respond(value: MinimizedVerifierResponse) { response = value; },
  };
}

test("SDK manifest has zero dependencies and root execution reachability", async () => {
  const sdk = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const root = JSON.parse(await readFile(`${REPOSITORY_ROOT}/package.json`, "utf8"));
  assert.deepEqual(sdk.dependencies, {});
  assert.deepEqual(sdk.devDependencies, {});
  // BGOW-001.130 registers the operator-portal frontend, the PKG-TESTKIT
  // mailbox viewer and the iOS web rendering package. The SDK is still reached
  // through the root test script rather than as a workspace of its own.
  assert.deepEqual(root.workspaces, [
    "apps/ios-wallet", "apps/operator-portal", "build-logic/node-foundation", "packages/testkit",
  ]);
  assert.equal(root.workspaces.includes("packages/rp-sdk"), false);
  assert.match(root.scripts["test:unit"], /find \"\$sdk_test_root\" -type f -name '\*\.test\.ts'/);
  assert.match(root.scripts["test:unit"], /\$sdk_test_root\/\*\*\/\*\.test\.ts/);
  assert.match(root.scripts["test:unit"], /SDK_TEST_FILE_COUNT/);
  assert.match(root.scripts["test:unit"], /SDK_TEST_COUNT/);
  assert.doesNotMatch(JSON.stringify(sdk).toLowerCase(), /react/);
});

test("route allowlist rejects every disabled channel and pseudonym substitute before effects", async () => {
  assert.deepEqual([...ACTIVE_ROUTE_IDS].sort(), [...EXPECTED_ACTIVE_ROUTES].sort());
  assert.deepEqual(ACTIVE_ROUTE_CLAIMS, EXPECTED_ACTIVE_CLAIMS);
  const disabledAttempts: readonly StartRequest[] = [
    { channel: "BROWSER_DC_API", requestedClaims: ["family_name"] },
    { channel: "COMBINED_PRESENTATION", requestedClaims: ["family_name"] },
    { channel: "INTERMEDIARY", requestedClaims: ["family_name"] },
    { channel: "ZKP", requestedClaims: ["age_over_18"] },
    { channel: "REPRESENTATION", requestedClaims: ["family_name"] },
    { channel: "PAYMENT_SCA", requestedClaims: ["family_name"] },
    { channel: "NEW_UNREVIEWED_ROUTE", requestedClaims: ["family_name"] },
  ];
  const substitutions = ["pseudonym", "pid", "account_key", "unit_key", "protocol_metadata"];
  const subject = fixture();
  for (const attempt of disabledAttempts) await assert.rejects(subject.client.start(attempt), /UNSUPPORTED_ROUTE_BEFORE_REQUEST/);
  for (const substitute of substitutions) {
    await assert.rejects(
      subject.client.start({
        channel: "ONLINE_OPENID4VP",
        requestedClaims: [...EXPECTED_ACTIVE_CLAIMS.ONLINE_OPENID4VP, substitute],
      }),
      new RegExp(`CLAIM_NOT_ALLOWED:${substitute}`),
    );
  }
  await assert.rejects(
    subject.client.start({
      channel: "ONLINE_OPENID4VP",
      requestedClaims: ["family_name", "given_name", "personal_administrative_number"],
      protocol_metadata: "substitute",
    } as StartRequest),
    /REQUEST_SHAPE_REJECTED/,
  );
  assert.deepEqual(subject.calls(), { transportCalls: 0, guardCalls: 0 });
});

test("outcome oracle is complete and never coerces non-success to valid", async () => {
  assert.deepEqual([...VERIFIER_OUTCOMES], [...EXPECTED_OUTCOMES]);
  assert.deepEqual([...VERIFIER_STATES], [...EXPECTED_STATES]);
  const expected = new Map<VerifierState, string>();
  expected.set("VALID", "VALID");
  for (const state of [
    "SYNTAX_INVALID", "SIGNATURE_INVALID", "CHAIN_INVALID", "TIME_INVALID", "STATUS_INVALID",
    "BINDING_INVALID", "POLICY_INVALID", "REVOKED",
  ] as const) expected.set(state, "INVALID");
  for (const state of [
    "TRUST_UNKNOWN", "STATUS_UNKNOWN", "TIME_UNCERTAIN", "DEPENDENCY_FAILURE", "STALE", "WARNING",
  ] as const) expected.set(state, "INDETERMINATE");
  for (const state of [
    "UNSUPPORTED_FORMAT", "UNSUPPORTED_PROFILE", "UNSUPPORTED_CHANNEL", "UNSUPPORTED_ZKP",
    "UNSUPPORTED_REPRESENTATION", "UNSUPPORTED_PAYMENT_SCA",
  ] as const) expected.set(state, "UNSUPPORTED");
  assert.deepEqual(new Set(expected.keys()), new Set(EXPECTED_STATES));
  for (const state of EXPECTED_STATES) assert.equal(mapVerifierState(state), expected.get(state));
  assert.deepEqual(EXPECTED_STATES.filter((state) => mapVerifierState(state) === "VALID"), ["VALID"]);
  assert.throws(
    () => mapVerifierState("FUTURE_UNREVIEWED_STATE" as VerifierState),
    /UNKNOWN_VERIFIER_STATE/,
  );

  const subject = fixture();
  subject.respond({ requestId: "request-1", state: "WARNING", findingCodes: ["STALE_INPUT"], claims: { family_name: "forbidden" } });
  const result = await subject.client.takeResult("request-1");
  assert.equal(result.outcome, "INDETERMINATE");
  assert.equal("claims" in result, false);
});

test("guard profile rejects persistence and TTL drift before transport", () => {
  const transport: VerifierTransport = {
    async start() { throw new Error("must not run"); },
    async takeResult() { throw new Error("must not run"); },
  };
  const wrong: SessionGuard = {
    profile: { requestTtlSeconds: 301, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: true },
    create() {},
    consume() {},
  };
  assert.throws(() => new RpVerifierClient(transport, wrong), /SESSION_GUARD_PROFILE_REJECTED/);
});

test("takeResult enforces claim allowlist and freezes VERIFIER_STATES", async () => {
  assert.equal(Object.isFrozen(VERIFIER_STATES), true);
  const subject = fixture();
  let consumed = 0;
  const guardedClient = new RpVerifierClient({
    async start() { throw new Error("unused"); },
    async takeResult() {
      return { requestId: "request-1", state: "VALID", findingCodes: [], claims: { unexpected_claim: "leak" } };
    },
  }, {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() {},
    consume() { consumed += 1; },
  });
  await assert.rejects(guardedClient.takeResult("request-1"), /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  assert.equal(consumed, 0);
  void subject;
});

test("RpVerifierClient validates StartResponse, rejects duplicate active requestId, caps far-future expiresAt and bounds map size", async () => {
  let now = Date.parse("2026-08-22T22:00:00Z");
  let nextStart: unknown = {
    requestId: "req-1",
    expiresAt: "2099-01-01T00:00:00Z",
    engagement: "openid4vp://?request_uri=https://rp.example.test/req-1",
  };
  let createCalls = 0;
  const active = new Set<string>();
  const transport: VerifierTransport = {
    async start() { return nextStart as any; },
    async takeResult(requestId) {
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  };
  const guard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create(requestId) { createCalls += 1; active.add(requestId); },
    consume(requestId) { active.delete(requestId); },
    isActive(requestId) { return active.has(requestId); },
  };
  const client = new RpVerifierClient(transport, guard, () => now);
  const ageReq: StartRequest = { channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };

  // Invalid StartResponse shapes must be rejected before guard.create.
  for (const invalid of [
    null,
    { requestId: "", expiresAt: "2026-08-22T22:05:00Z", engagement: "openid4vp://" },
    { requestId: "   ", expiresAt: "2026-08-22T22:05:00Z", engagement: "openid4vp://" },
    { requestId: "req-bad-exp", expiresAt: "not-a-date", engagement: "openid4vp://" },
    { requestId: "req-no-eng", expiresAt: "2026-08-22T22:05:00Z", engagement: "" },
  ]) {
    nextStart = invalid;
    await assert.rejects(client.start(ageReq), /START_RESPONSE_REJECTED/);
  }
  assert.equal(createCalls, 0);

  // Valid start with far-future expiresAt must be accepted, duplicate active requestId rejected.
  nextStart = {
    requestId: "req-pin",
    expiresAt: "2099-01-01T00:00:00Z",
    engagement: "openid4vp://?request_uri=https://rp.example.test/req-pin",
  };
  await client.start(ageReq);
  assert.equal(createCalls, 1);
  await assert.rejects(client.start(ageReq), /DUPLICATE_REQUEST_BINDING_REJECTED/);
  assert.equal(createCalls, 1);

  // Far-future expiresAt must be capped at requestTtlSeconds + resultTtlSeconds (1200s), not year 2099.
  now += 1_200_000;
  await assert.rejects(client.takeResult("req-pin"), /RESULT_BINDING_REJECTED/);

  // Capacity bound (4,096) fails closed when full and recovers after expiration eviction.
  const capGuard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() {},
    consume() {},
  };
  let seq = 0;
  const capClient = new RpVerifierClient({
    async start() {
      seq += 1;
      return {
        requestId: `cap-${seq}`,
        expiresAt: new Date(now + 300_000).toISOString(),
        engagement: `openid4vp://?id=${seq}`,
      };
    },
    async takeResult(requestId) {
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  }, capGuard, () => now);

  for (let i = 0; i < 4_096; i++) {
    await capClient.start(ageReq);
  }
  await assert.rejects(capClient.start(ageReq), /SESSION_GUARD_CAPACITY_EXCEEDED/);
  now += 1_200_000;
  const afterEviction = await capClient.start(ageReq);
  assert.equal(afterEviction.requestId, `cap-${seq}`);
});

test("RpVerifierClient guards concurrent takeResult calls against TOCTOU replay", async () => {
  let takeCalls = 0;
  let consumeCalls = 0;
  let releaseTake!: () => void;
  const gate = new Promise<void>((resolve) => { releaseTake = resolve; });
  const active = new Set<string>();
  const guard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create(requestId) { active.add(requestId); },
    consume(requestId) { consumeCalls += 1; active.delete(requestId); },
    isActive(requestId) { return active.has(requestId); },
  };
  const transport: VerifierTransport = {
    async start() {
      return {
        requestId: "req-race",
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        engagement: "openid4vp://?id=req-race",
      };
    },
    async takeResult(requestId) {
      takeCalls += 1;
      await gate;
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  };
  const client = new RpVerifierClient(transport, guard);
  await client.start({ channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] });

  const first = client.takeResult("req-race");
  const second = client.takeResult("req-race");
  await assert.rejects(second, /RESULT_BINDING_REJECTED/);
  releaseTake();
  const result = await first;
  assert.equal(result.outcome, "VALID");
  assert.equal(takeCalls, 1);
  assert.equal(consumeCalls, 1);
  await assert.rejects(client.takeResult("req-race"), /RESULT_BINDING_REJECTED/);
});

test("RpVerifierClient passes capped expiresAt to guard and blocks retry bypass after expiry", async () => {
  let now = Date.parse("2026-08-22T22:00:00Z");
  const created: Array<{ requestId: string; expiresAt: string }> = [];
  const consumed: string[] = [];
  let transportTakeCalls = 0;

  // Guard intentionally omits isActive (and uses a no-op consume) to prove client-side
  // tombstones prevent falling through to unbound claims on repeated retries.
  const guard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create(requestId, expiresAt) { created.push({ requestId, expiresAt }); },
    consume(requestId) { consumed.push(requestId); },
  };
  const transport: VerifierTransport = {
    async start() {
      return {
        requestId: "req-far-future",
        expiresAt: "2099-01-01T00:00:00Z",
        engagement: "openid4vp://?request_uri=https://rp.example.test/req-far-future",
      };
    },
    async takeResult(requestId) {
      transportTakeCalls += 1;
      // Attacker attempts to swap in ONLINE_OPENID4VP claims for a PROXIMITY request.
      return {
        requestId,
        state: "VALID",
        findingCodes: [],
        claims: { family_name: "SYNTHETIC", given_name: "USER", personal_administrative_number: "SYN-0001" },
      };
    },
  };

  const client = new RpVerifierClient(transport, guard, () => now);
  const ageReq: StartRequest = { channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };
  await client.start(ageReq);

  assert.equal(created.length, 1);
  assert.equal(created[0].requestId, "req-far-future");
  assert.equal(Date.parse(created[0].expiresAt), now + 1_200_000, "guard.create must receive capped expiry");

  // Advance clock past the 1200s cap.
  now += 1_200_000;
  await assert.rejects(client.takeResult("req-far-future"), /RESULT_BINDING_REJECTED/);
  // Second retry MUST still fail and never fall through to unbound fallback.
  await assert.rejects(client.takeResult("req-far-future"), /RESULT_BINDING_REJECTED/);
  // Re-starting the same expired requestId while tombstoned is also rejected.
  await assert.rejects(client.start(ageReq), /DUPLICATE_REQUEST_BINDING_REJECTED/);
  assert.equal(transportTakeCalls, 0);
  assert.deepEqual(consumed, ["req-far-future"]);
});

test("RpVerifierClient blocks expired requestId even after another start() or takeResult() prunes it", async () => {
  let now = Date.parse("2026-08-22T22:00:00Z");
  const active = new Set<string>();
  const consumed: string[] = [];
  let seq = 0;
  let takeCallsForReq1 = 0;

  const guard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create(requestId) { active.add(requestId); },
    consume(requestId) { consumed.push(requestId); active.delete(requestId); },
    isActive(requestId) { return active.has(requestId); },
  };
  const transport: VerifierTransport = {
    async start() {
      seq += 1;
      return {
        requestId: `req-${seq}`,
        expiresAt: "2099-01-01T00:00:00Z",
        engagement: `openid4vp://?request_uri=https://rp.example.test/req-${seq}`,
      };
    },
    async takeResult(requestId) {
      if (requestId === "req-1") takeCallsForReq1 += 1;
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  };

  const client = new RpVerifierClient(transport, guard, () => now);
  const ageReq: StartRequest = { channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };

  // Start req-1, then advance clock past cap.
  await client.start(ageReq);
  now += 1_200_000;

  // Another start() and takeResult() trigger pruneExpiredBindings before req-1 is ever taken.
  const started2 = await client.start(ageReq);
  assert.equal(started2.requestId, "req-2");
  const result2 = await client.takeResult("req-2");
  assert.equal(result2.outcome, "VALID");

  // 1st takeResult("req-1") MUST STILL fail with RESULT_BINDING_REJECTED!
  await assert.rejects(client.takeResult("req-1"), /RESULT_BINDING_REJECTED/);
  assert.equal(takeCallsForReq1, 0);
  assert.ok(consumed.includes("req-1"), "pruned expired binding must best-effort consume in guard");

  // Also verify pruning without isActive on guard still blocks req-1 on 1st takeResult via tombstone.
  let noIsActiveSeq = 0;
  let noIsActiveReq1Calls = 0;
  const noIsActiveClient = new RpVerifierClient({
    async start() {
      noIsActiveSeq += 1;
      return {
        requestId: `unbound-${noIsActiveSeq}`,
        expiresAt: "2099-01-01T00:00:00Z",
        engagement: `openid4vp://?id=${noIsActiveSeq}`,
      };
    },
    async takeResult(requestId) {
      if (requestId === "unbound-1") noIsActiveReq1Calls += 1;
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  }, {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() {},
    consume() { throw new Error("guard consume failed"); },
  }, () => now);

  await noIsActiveClient.start(ageReq);
  now += 1_200_000;
  await noIsActiveClient.start(ageReq); // prunes unbound-1
  await assert.rejects(noIsActiveClient.takeResult("unbound-1"), /RESULT_BINDING_REJECTED/);
  await assert.rejects(noIsActiveClient.takeResult("unbound-1"), /RESULT_BINDING_REJECTED/);
  assert.equal(noIsActiveReq1Calls, 0);
});

test("RpVerifierClient returns capped StartResponse without extra properties and rejects in-flight expiry", async () => {
  let now = Date.parse("2026-08-22T22:00:00Z");
  const consumed: string[] = [];
  const guard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() {},
    consume(requestId) { consumed.push(requestId); },
  };
  const transport: VerifierTransport = {
    async start() {
      return {
        requestId: "req-inflight",
        expiresAt: "2099-01-01T00:00:00Z",
        engagement: "openid4vp://?id=req-inflight",
        injected: "must-not-leak",
      } as StartResponse;
    },
    async takeResult(requestId) {
      // Simulate transport stalling past the 1200s expiry cap while request is in-flight.
      now += 1_200_000;
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  };
  const client = new RpVerifierClient(transport, guard, () => now);
  const started = await client.start({ channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] });
  assert.equal(Date.parse(started.expiresAt), now + 1_200_000);
  assert.deepEqual(Object.keys(started).sort(), ["engagement", "expiresAt", "requestId"]);

  await assert.rejects(client.takeResult("req-inflight"), /RESULT_BINDING_REJECTED/);
  // Subsequent retry must also stay tombstoned.
  await assert.rejects(client.takeResult("req-inflight"), /RESULT_BINDING_REJECTED/);
  assert.deepEqual(consumed, ["req-inflight"]);
});

test("RpVerifierClient records replay tombstone after normal consumption and rejects past expiresAt", async () => {
  let now = Date.parse("2026-08-22T22:00:00Z");
  let takeCalls = 0;
  let nextExpiry = "2026-08-22T22:05:00Z";
  const guard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() {},
    consume() {},
  };
  const transport: VerifierTransport = {
    async start() {
      return {
        requestId: "req-once",
        expiresAt: nextExpiry,
        engagement: "openid4vp://?id=req-once",
      };
    },
    async takeResult(requestId) {
      takeCalls += 1;
      if (takeCalls === 1) {
        return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
      }
      return {
        requestId,
        state: "VALID",
        findingCodes: [],
        claims: { family_name: "SYNTHETIC", given_name: "USER", personal_administrative_number: "SYN-0001" },
      };
    },
  };
  const client = new RpVerifierClient(transport, guard, () => now);
  const ageReq: StartRequest = { channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };

  // Already-expired StartResponse (<= now) is rejected.
  nextExpiry = "2020-01-01T00:00:00Z";
  await assert.rejects(client.start(ageReq), /START_RESPONSE_REJECTED/);
  nextExpiry = "2026-08-22T22:00:00Z";
  await assert.rejects(client.start(ageReq), /START_RESPONSE_REJECTED/);

  // Valid start & single consumption succeeds.
  nextExpiry = "2026-08-22T22:05:00Z";
  await client.start(ageReq);
  const first = await client.takeResult("req-once");
  assert.equal(first.outcome, "VALID");
  assert.deepEqual(first.claims, { age_over_18: true });

  // Second takeResult and immediate re-start within 24h replay window are both rejected via tombstone.
  await assert.rejects(client.takeResult("req-once"), /RESULT_BINDING_REJECTED/);
  await assert.rejects(client.start(ageReq), /DUPLICATE_REQUEST_BINDING_REJECTED/);
  assert.equal(takeCalls, 1);

  // Once replay TTL passes, the tombstone expires cleanly.
  now += 2_000_000 + 86_400_000;
  nextExpiry = new Date(now + 300_000).toISOString();
  const restarted = await client.start(ageReq);
  assert.equal(restarted.requestId, "req-once");
});

test("RpVerifierClient never evicts unexpired replay tombstones and fails closed on replay capacity overflow", async () => {
  let now = Date.parse("2026-08-22T22:00:00Z");
  const ageReq: StartRequest = { channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };

  // 1) Default replay tombstone capacity exceeds MAX_GUARD_BINDINGS (4,096): unexpired tombstones are never evicted.
  let seq = 0;
  let takeCallsForFirst = 0;
  const noIsActiveGuard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() {},
    consume() {},
  };
  const largeClient = new RpVerifierClient({
    async start() {
      seq += 1;
      return {
        requestId: `bulk-${seq}`,
        expiresAt: new Date(now + 300_000).toISOString(),
        engagement: `openid4vp://?id=bulk-${seq}`,
      };
    },
    async takeResult(requestId) {
      if (requestId === "bulk-1") takeCallsForFirst += 1;
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  }, noIsActiveGuard, () => now);

  for (let i = 0; i < 4_200; i++) {
    const started = await largeClient.start(ageReq);
    await largeClient.takeResult(started.requestId);
  }
  assert.equal(takeCallsForFirst, 1);
  // bulk-1 must STILL be protected by its unexpired replay tombstone after 4,200 subsequent tombstones.
  await assert.rejects(largeClient.takeResult("bulk-1"), /RESULT_BINDING_REJECTED/);
  assert.equal(takeCallsForFirst, 1);

  // 2) When replay tombstone capacity is exhausted by unexpired entries, fail closed with VerifierClientError
  //    without evicting existing live tombstones; recover cleanly once tombstones genuinely expire.
  let smallSeq = 0;
  let createCalls = 0;
  const smallGuard: SessionGuard = {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() { createCalls += 1; },
    consume() {},
  };
  const smallClient = new RpVerifierClient({
    async start() {
      smallSeq += 1;
      return {
        requestId: `cap-replay-${smallSeq}`,
        expiresAt: new Date(now + 300_000).toISOString(),
        engagement: `openid4vp://?id=cap-replay-${smallSeq}`,
      };
    },
    async takeResult(requestId) {
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  }, smallGuard, () => now, { maxReplayTombstones: 3 });

  for (let i = 0; i < 3; i++) {
    const started = await smallClient.start(ageReq);
    await smallClient.takeResult(started.requestId);
  }
  assert.equal(createCalls, 3);

  // 4th start fails closed with VerifierClientError(REPLAY_GUARD_CAPACITY_EXCEEDED) before calling guard.create.
  await assert.rejects(
    smallClient.start(ageReq),
    (err: unknown) => err instanceof VerifierClientError && err.code === "REPLAY_GUARD_CAPACITY_EXCEEDED",
  );
  assert.equal(createCalls, 3);

  // All 3 live tombstones remain intact (none evicted).
  for (const id of ["cap-replay-1", "cap-replay-2", "cap-replay-3"]) {
    await assert.rejects(smallClient.takeResult(id), /RESULT_BINDING_REJECTED/);
  }

  // Concurrent active request when replay table fills before takeResult also fails closed without evicting.
  let raceSeq = 0;
  const raceClient = new RpVerifierClient({
    async start() {
      raceSeq += 1;
      return {
        requestId: `race-${raceSeq}`,
        expiresAt: new Date(now + 300_000).toISOString(),
        engagement: `openid4vp://?id=race-${raceSeq}`,
      };
    },
    async takeResult(requestId) {
      return { requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    },
  }, {
    profile: { requestTtlSeconds: 300, resultTtlSeconds: 900, replayTtlSeconds: 86_400, backup: false },
    create() {},
    consume() {},
  }, () => now, { maxReplayTombstones: 2 });

  const r1 = await raceClient.start(ageReq);
  const r2 = await raceClient.start(ageReq);
  const r3 = await raceClient.start(ageReq);
  await raceClient.takeResult(r1.requestId);
  await raceClient.takeResult(r2.requestId);
  await assert.rejects(
    raceClient.takeResult(r3.requestId),
    (err: unknown) => err instanceof VerifierClientError && err.code === "REPLAY_GUARD_CAPACITY_EXCEEDED",
  );
  // Existing live tombstones r1 and r2 must still block replay.
  await assert.rejects(raceClient.takeResult(r1.requestId), /RESULT_BINDING_REJECTED/);
  await assert.rejects(raceClient.takeResult(r2.requestId), /RESULT_BINDING_REJECTED/);

  // Advance past replay TTL (15m result TTL + 24h replay TTL) -> expired tombstones are pruned and start succeeds again.
  now += 2_000_000 + 86_400_000;
  const recovered = await smallClient.start(ageReq);
  assert.equal(recovered.requestId, `cap-replay-${smallSeq}`);
});
