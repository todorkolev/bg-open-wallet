import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { PortalVerifierTransport, StartRequest, VerifierExecutionProfile } from "../../../packages/rp-sdk/src/index.ts";
import { ReferenceVerifierApplication } from "../src/application.ts";
import { E2E_PROFILE } from "../src/profile.ts";
import { FilePortalRequests } from "../src/session-store.ts";
import { createVerifierServer } from "../src/server.ts";

export const RUN_ID = "A".repeat(22);
export const REQUEST_ID = "B".repeat(43);
export const AGE = { useCaseId: "RP-SYN-AGE-CHECK", channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };
export const LOGIN = { useCaseId: "RP-SYN-EGOV-LOGIN", channel: "ONLINE_OPENID4VP",
  requestedClaims: ["family_name", "given_name", "personal_administrative_number"] };
export const ENGAGEMENT = `openid4vp://?client_id=x509_hash%3A${"C".repeat(43)}&request_uri=https%3A%2F%2Fegov-login.rp.bg-open-wallet.test%2Foid4vp%2Frequest%2F${REQUEST_ID}`;
export const AGE_PROOF = { useCaseId: "RP-SYN-DEMO-MEMBERSHIP-B", channel: "AGE_AT_LEAST_18_V1", requestedClaims: ["age_at_least_18"] };
export const MEMBERSHIP = { useCaseId: "RP-SYN-DEMO-MEMBERSHIP-A", channel: "BROWSER_INTERMEDIARY", requestedClaims: ["given_name", "member"] };
export const RP_ORIGIN = "https://membership.rp.bg-open-wallet.test";
export const INTERMEDIARY_ORIGIN = "https://egov-login.rp.bg-open-wallet.test";
export const BROWSER_ENGAGEMENT = `${INTERMEDIARY_ORIGIN}/oid4vp/request/${REQUEST_ID}`;
export const AGE_PROOF_DATA = {
  age_at_least_18: true,
  profile_id: "bg.openwallet.zkp.age-over-18.mdoc",
  profile_version: 1,
  findings: {
    proof_cryptography: "VALID",
    holder_binding: "EXPERIMENTAL_NOT_APPROVED",
    status: "NOT_EVALUATED_SYNTHETIC_ONLY",
    overall: "NON_PRODUCTION",
  },
} as const;
export const AGE_PROOF_RESULT = { requestId: REQUEST_ID, state: "INDETERMINATE", ...AGE_PROOF_DATA } as const;

const ENGAGEMENTS: Readonly<Record<string, string>> = {
  [LOGIN.channel]: ENGAGEMENT,
  [AGE_PROOF.channel]: ENGAGEMENT.replace("egov-login.", "membership."),
  [MEMBERSHIP.channel]: BROWSER_ENGAGEMENT,
};

export function temporaryStore(runId = RUN_ID) {
  const root = process.env.BGOW_VERIFIER_TEST_TMP ?? tmpdir();
  mkdirSync(root, { recursive: true });
  const directory = mkdtempSync(join(root, "verifier-"));
  return { directory, store: new FilePortalRequests(directory, runId), close: () => rmSync(directory, { recursive: true, force: true }) };
}

export function fixture(now: () => number = Date.now, runId = RUN_ID, profile: VerifierExecutionProfile = E2E_PROFILE) {
  const persistence = temporaryStore(runId);
  let session: unknown;
  let result: unknown = null;
  let resultCalls = 0;
  let cancelCalls = 0;
  const starts: StartRequest[] = [];
  let startFailure: Error | undefined;
  let resultFailure: Error | undefined;
  let cancellation: Promise<void> | undefined;
  const backend: PortalVerifierTransport = {
    async start(request) {
      starts.push(request);
      if (startFailure) throw startFailure;
      const { channel } = request;
      session = { requestId: REQUEST_ID, channel, expiresAt: new Date(now() + 300_000).toISOString(),
        engagement: ENGAGEMENTS[channel] ?? "" };
      return session;
    },
    async session() { return session; },
    async takeResult() { resultCalls++; if (resultFailure) throw resultFailure; return result; },
    async cancel() { cancelCalls++; await cancellation; session = undefined; },
  };
  const application = new ReferenceVerifierApplication({ backend, requestStore: persistence.store, now, runId, profile });
  return { application, backend, ...persistence, starts, calls: () => starts.length, resultCalls: () => resultCalls,
    cancelCalls: () => cancelCalls, respond(value: unknown) { result = value; resultFailure = undefined; },
    refuseStart(error?: Error) { startFailure = error; }, refuseResult(error: Error) { resultFailure = error; },
    deferCancellation(pending: Promise<void>) { cancellation = pending; } };
}

export async function listen(application: ReferenceVerifierApplication) {
  const server = createVerifierServer(application);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("TEST_SERVER_ADDRESS_MISSING");
  return { base: `http://127.0.0.1:${address.port}`, close: () => new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }) };
}

export async function post(base: string, path: string, value: unknown) {
  const response = await fetch(`${base}${path}`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: typeof value === "string" ? value : JSON.stringify(value),
  });
  return { response, value: await response.json() };
}
