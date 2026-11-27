import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { type PortalVerifierTransport } from "../../../packages/rp-sdk/src/index.ts";
import { ReferenceVerifierApplication } from "../src/application.ts";
import { FilePortalRequests } from "../src/session-store.ts";
import { createVerifierServer } from "../src/server.ts";

export const RUN_ID = "A".repeat(22);
export const REQUEST_ID = "B".repeat(43);
export const AGE = { useCaseId: "RP-SYN-AGE-CHECK", channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };
export const LOGIN = { useCaseId: "RP-SYN-EGOV-LOGIN", channel: "ONLINE_OPENID4VP",
  requestedClaims: ["family_name", "given_name", "personal_administrative_number"] };
export const ENGAGEMENT = `openid4vp://?client_id=x509_hash%3A${"C".repeat(43)}&request_uri=https%3A%2F%2Fegov-login.rp.bg-open-wallet.test%2Foid4vp%2Frequest%2F${REQUEST_ID}`;

export function temporaryStore(runId = RUN_ID) {
  const root = process.env.BGOW_VERIFIER_TEST_TMP ?? tmpdir();
  mkdirSync(root, { recursive: true });
  const directory = mkdtempSync(join(root, "verifier-"));
  return { directory, store: new FilePortalRequests(directory, runId), close: () => rmSync(directory, { recursive: true, force: true }) };
}

export function fixture(now: () => number = Date.now, runId = RUN_ID) {
  const persistence = temporaryStore(runId);
  let session: unknown;
  let result: unknown = null;
  let startCalls = 0;
  let startFailure: Error | undefined;
  let resultFailure: Error | undefined;
  const backend: PortalVerifierTransport = {
    async start({ channel }) {
      startCalls += 1;
      if (startFailure) throw startFailure;
      session = { requestId: REQUEST_ID, channel, expiresAt: new Date(now() + 300_000).toISOString(),
        engagement: channel === LOGIN.channel ? ENGAGEMENT : "" };
      return session;
    },
    async session() { return session; },
    async takeResult() { if (resultFailure) throw resultFailure; return result; },
    async cancel() { session = undefined; },
  };
  const application = new ReferenceVerifierApplication({ backend, requestStore: persistence.store, now, runId });
  return { application, backend, ...persistence, calls: () => startCalls, respond(value: unknown) { result = value; resultFailure = undefined; },
    refuseStart(error?: Error) { startFailure = error; }, refuseResult(error: Error) { resultFailure = error; } };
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
