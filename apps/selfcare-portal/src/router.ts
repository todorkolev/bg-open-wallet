import { createHash, randomBytes } from "node:crypto";

import { NOTICE_PROFILE, RIGHTS_STATES, SUPPORT_PROFILE, type RightsState } from "./profile.ts";
import { OpaqueReceiptStore, type OpaqueReceipt } from "./receipts.ts";

export interface RouterEntropy {
  opaque(bytes: number): string;
}

const systemEntropy: RouterEntropy = Object.freeze({
  opaque(bytes: number): string {
    return randomBytes(bytes).toString("base64url");
  },
});

interface PurposeHandle {
  readonly controllerDigest: string;
  readonly expiresAt: number;
  readonly handle: string;
  readonly purpose: "NOTICE" | "RIGHTS" | "SUPPORT";
  readonly scopeDigest: string;
  readonly state: string;
}

function digest(namespace: string, value: string): string {
  return createHash("sha256").update(`${namespace}\0${value}`).digest("hex");
}

export class PurposeBoundRouter {
  readonly #handles = new Map<string, PurposeHandle>();
  readonly #entropy: RouterEntropy;
  readonly #now: () => number;
  readonly #receipts: OpaqueReceiptStore;

  constructor(
    entropy: RouterEntropy = systemEntropy,
    now: () => number = Date.now,
    receipts = new OpaqueReceiptStore(),
  ) {
    this.#entropy = entropy;
    this.#now = now;
    this.#receipts = receipts;
  }

  notice(): Readonly<{
    acknowledgementWithinMilliseconds: number;
    enqueueWithinMilliseconds: number;
    maximumAttempts: number;
    payloadTtlMilliseconds: number;
    receipt: OpaqueReceipt;
    receiptMetadataTtlMilliseconds: number;
    retrySeconds: readonly number[];
    sink: string;
    template: string;
    terminalWithinMilliseconds: number;
  }> {
    const handle = this.#issue("synthetic-mailbox", "NOTICE", "QUEUED", NOTICE_PROFILE.payloadTtlMilliseconds);
    return Object.freeze({
      ...NOTICE_PROFILE,
      receipt: this.#receipts.issue("synthetic-mailbox", handle.state),
    });
  }

  support(runScope: string): Readonly<{ handle: string; metadataTtlMilliseconds: number; payloadTtlMilliseconds: number; state: string }> {
    if (!/^run-[a-z0-9]{8,64}$/.test(runScope)) throw new Error("SUPPORT_RUN_SCOPE_REJECTED");
    const value = this.#issue("support", "SUPPORT", "QUEUED", SUPPORT_PROFILE.payloadTtlMilliseconds, runScope);
    return Object.freeze({
      handle: value.handle,
      metadataTtlMilliseconds: SUPPORT_PROFILE.metadataTtlMilliseconds,
      payloadTtlMilliseconds: SUPPORT_PROFILE.payloadTtlMilliseconds,
      state: value.state,
    });
  }

  rights(controller: string, state: RightsState = "intake"): Readonly<{ handle: string; receipt: OpaqueReceipt; state: RightsState }> {
    if (!RIGHTS_STATES.includes(state)) throw new Error("RIGHTS_STATE_REJECTED");
    const value = this.#issue(controller, "RIGHTS", state, SUPPORT_PROFILE.payloadTtlMilliseconds);
    return Object.freeze({ handle: value.handle, receipt: this.#receipts.issue(controller, state), state });
  }

  recordRightsDisposition(controller: string, handle: string, state: RightsState, returnedData?: unknown): OpaqueReceipt {
    if (returnedData !== undefined) throw new Error("RIGHTS_RETURNED_DATA_CACHE_PROHIBITED");
    if (!RIGHTS_STATES.includes(state)) throw new Error("RIGHTS_STATE_REJECTED");
    const value = this.#handles.get(handle);
    if (value === undefined || value.controllerDigest !== digest("controller", controller) || value.purpose !== "RIGHTS") {
      throw new Error("RIGHTS_CONTROLLER_SCOPE_REJECTED");
    }
    if (this.#now() >= value.expiresAt) throw new Error("RIGHTS_HANDLE_EXPIRED");
    this.#handles.delete(handle);
    return this.#receipts.issue(controller, state);
  }

  snapshot(): Readonly<{ handles: readonly Readonly<PurposeHandle>[]; receipts: ReturnType<OpaqueReceiptStore["snapshot"]> }> {
    return Object.freeze({
      handles: Object.freeze([...this.#handles.values()].map((value) => Object.freeze({ ...value }))),
      receipts: this.#receipts.snapshot(),
    });
  }

  #issue(
    controller: string,
    purpose: PurposeHandle["purpose"],
    state: string,
    ttl: number,
    scope = controller,
  ): PurposeHandle {
    if (!/^[a-z][a-z0-9-]{2,63}$/.test(controller)) throw new Error("ROUTE_CONTROLLER_REJECTED");
    const handle = `h_${this.#entropy.opaque(16)}`;
    if (this.#handles.has(handle)) throw new Error("ENTROPY_COLLISION_REJECTED");
    const value = Object.freeze({
      controllerDigest: digest("controller", controller),
      expiresAt: this.#now() + ttl,
      handle,
      purpose,
      scopeDigest: digest("scope", scope),
      state,
    });
    this.#handles.set(handle, value);
    return value;
  }
}
