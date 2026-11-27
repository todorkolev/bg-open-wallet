import assert from "node:assert/strict";
import test from "node:test";

import { PortalVerifierClient } from "../../../packages/rp-sdk/src/index.ts";

const requestId = "B".repeat(43);
const age = { channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };

test("AC4 disabled channels reject before entropy request or state", async () => {
  let starts = 0;
  const client = new PortalVerifierClient({
    async start() { starts++; throw new Error("transport called"); },
    async session() { throw new Error("unexpected session lookup"); },
    async takeResult() { throw new Error("unexpected result lookup"); },
    async cancel() { throw new Error("unexpected cancellation"); },
  });
  for (const channel of ["ZKP", "BROWSER_INTERMEDIARY", "PAYMENT_SCA"]) {
    await assert.rejects(client.start({ channel, requestedClaims: age.requestedClaims }), /UNSUPPORTED_ROUTE_BEFORE_REQUEST/);
  }
  assert.equal(starts, 0);
});

test("SDK rejects overdisclosure, a false age predicate and claims on non-success", async () => {
  let result: unknown;
  const client = new PortalVerifierClient({
    async start() { throw new Error("unexpected start"); },
    async session() { throw new Error("unexpected session lookup"); },
    async takeResult() { return result; },
    async cancel() { throw new Error("unexpected cancellation"); },
  });
  const valid = { requestId, state: "VALID", findingCodes: [] };
  result = { ...valid, claims: { age_over_18: true, birth_date: "2000-01-01" } };
  await assert.rejects(client.takeResult(requestId, age), /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  result = { ...valid, claims: { age_over_18: false } };
  await assert.rejects(client.takeResult(requestId, age), /BACKEND_PAYLOAD_REJECTED/);
  result = { ...valid, state: "INDETERMINATE", findingCodes: ["STALE"], claims: { age_over_18: true } };
  await assert.rejects(client.takeResult(requestId, age), /NON_SUCCESS_CLAIMS_REJECTED/);
});
