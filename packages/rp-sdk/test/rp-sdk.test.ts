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
