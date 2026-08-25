import { createHash, randomBytes } from "node:crypto";

import { registeredUseCase, type RegisteredUseCase } from "./profile.ts";

export const ACTIVE_CHANNELS = Object.freeze(["ONLINE_OPENID4VP", "PROXIMITY_ISO_18013_5"] as const);
export const RESULT_STATES = Object.freeze([
  "VALID", "INVALID", "INDETERMINATE", "UNSUPPORTED",
] as const);

export type ResultState = (typeof RESULT_STATES)[number];

export interface PresentationStart {
  readonly useCaseId: string;
  readonly channel: string;
  readonly requestedClaims: readonly string[];
}

export interface MinimizedResult {
  readonly requestId: string;
  readonly state: ResultState;
  readonly findingCodes: readonly string[];
  readonly claims?: Readonly<Record<string, string | boolean>>;
}

interface ActiveRequest {
  readonly expiresAt: number;
  readonly policyDigest: string;
  readonly requestId: string;
  readonly useCaseId: string;
}

interface AssistedReference {
  readonly expiresAt: number;
  readonly reference: string;
  readonly runScope: string;
  readonly useCaseId: string;
}

interface ReplayDigest {
  readonly digest: string;
  readonly expiresAt: number;
}

export interface StoredStateSnapshot {
  readonly activeRequests: readonly Readonly<ActiveRequest>[];
  readonly assistedReferences: readonly Readonly<AssistedReference>[];
  readonly replayDigests: readonly Readonly<ReplayDigest>[];
}

export interface VerifierEntropy {
  opaque(bytes: number): string;
}

const systemEntropy: VerifierEntropy = Object.freeze({
  opaque(bytes: number): string {
    return randomBytes(bytes).toString("base64url");
  },
});

function exactKeys(value: Record<string, unknown>, expected: readonly string[], refusal: string): void {
  if (JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...expected].sort())) throw new Error(refusal);
}

function record(value: unknown, refusal: string): Record<string, unknown> {
  if (value === null || Array.isArray(value) || typeof value !== "object") throw new Error(refusal);
  return value as Record<string, unknown>;
}

function policyDigest(useCase: RegisteredUseCase): string {
  return createHash("sha256").update(JSON.stringify({
    intendedUse: useCase.intendedUse,
    lawfulBasis: useCase.lawfulBasis,
    requestedClaims: useCase.requestedClaims,
    rpId: useCase.rpId,
  })).digest("hex");
}

function resultDigest(result: MinimizedResult): string {
  return createHash("sha256").update(JSON.stringify({
    claims: result.claims ?? {},
    findingCodes: [...result.findingCodes].sort(),
    requestId: result.requestId,
    state: result.state,
  })).digest("hex");
}

export class ReferenceVerifierApplication {
  readonly #activeRequests = new Map<string, ActiveRequest>();
  readonly #assistedReferences = new Map<string, AssistedReference>();
  readonly #replayDigests = new Map<string, ReplayDigest>();
  readonly #entropy: VerifierEntropy;
  readonly #now: () => number;

  constructor(entropy: VerifierEntropy = systemEntropy, now: () => number = Date.now) {
    this.#entropy = entropy;
    this.#now = now;
  }

  start(input: PresentationStart): ActiveRequest {
    const candidate = record(input, "REQUEST_SHAPE_REJECTED");
    exactKeys(candidate, ["channel", "requestedClaims", "useCaseId"], "REQUEST_SHAPE_REJECTED");
    const useCase = registeredUseCase(input.useCaseId);
    if (!ACTIVE_CHANNELS.includes(input.channel as (typeof ACTIVE_CHANNELS)[number])) {
      throw new Error("UNSUPPORTED_CHANNEL_BEFORE_REQUEST_OR_STATE");
    }
    if (input.channel !== useCase.channel) throw new Error("CHANNEL_DOWNGRADE_REJECTED");
    if (!Array.isArray(input.requestedClaims) || input.requestedClaims.some((claim) => typeof claim !== "string")) {
      throw new Error("REQUEST_CLAIMS_SHAPE_REJECTED");
    }
    const unique = new Set(input.requestedClaims);
    if (unique.size !== input.requestedClaims.length) throw new Error("REQUEST_CLAIMS_REJECTED");
    if (JSON.stringify([...unique].sort()) !== JSON.stringify([...useCase.requestedClaims].sort())) {
      throw new Error("REQUEST_CLAIMS_REJECTED");
    }
    const requestId = this.#entropy.opaque(16);
    if (this.#activeRequests.has(requestId)) throw new Error("ENTROPY_COLLISION_REJECTED");
    const request = Object.freeze({
      expiresAt: this.#now() + 300_000,
      policyDigest: policyDigest(useCase),
      requestId,
      useCaseId: useCase.useCaseId,
    });
    this.#activeRequests.set(requestId, request);
    return request;
  }

  cancel(requestId: string): void {
    if (!this.#activeRequests.delete(requestId)) throw new Error("REQUEST_NOT_FOUND");
  }

  acceptMinimizedResult(value: MinimizedResult): Readonly<MinimizedResult> {
    const candidate = record(value, "RESULT_SHAPE_REJECTED");
    const expectedKeys = value.claims === undefined
      ? ["findingCodes", "requestId", "state"]
      : ["claims", "findingCodes", "requestId", "state"];
    exactKeys(candidate, expectedKeys, "RESULT_SHAPE_REJECTED");
    const request = this.#activeRequests.get(value.requestId);
    if (request === undefined) throw new Error("REQUEST_NOT_FOUND_OR_REPLAYED");
    if (this.#now() >= request.expiresAt) {
      this.#activeRequests.delete(value.requestId);
      throw new Error("REQUEST_EXPIRED");
    }
    if (!RESULT_STATES.includes(value.state)) throw new Error("RESULT_STATE_REJECTED");
    if (!Array.isArray(value.findingCodes) || value.findingCodes.some((code) => typeof code !== "string")) {
      throw new Error("RESULT_FINDINGS_REJECTED");
    }
    const useCase = registeredUseCase(request.useCaseId);
    const claims = value.claims === undefined ? {} : record(value.claims, "RESULT_CLAIMS_REJECTED");
    const claimKeys = Object.keys(claims);
    if (value.state !== "VALID" && claimKeys.length !== 0) throw new Error("NON_SUCCESS_CLAIMS_REJECTED");
    if (claimKeys.some((claim) => !useCase.requestedClaims.includes(claim))) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
    if (value.state === "VALID" && JSON.stringify(claimKeys.sort()) !== JSON.stringify([...useCase.requestedClaims].sort())) {
      throw new Error("RESULT_CLAIM_SET_REJECTED");
    }
    if (useCase.useCaseId === "RP-SYN-AGE-CHECK" && claims.age_over_18 !== true) {
      throw new Error("AGE_RESULT_NOT_TRUE_REJECTED");
    }
    const digest = resultDigest(value);
    if (this.#replayDigests.has(digest)) throw new Error("RESULT_REPLAY_REJECTED");
    this.#activeRequests.delete(value.requestId);
    this.#replayDigests.set(digest, Object.freeze({ digest, expiresAt: this.#now() + 86_400_000 }));
    return Object.freeze({
      requestId: value.requestId,
      state: value.state,
      findingCodes: Object.freeze([...value.findingCodes]),
      ...(value.state === "VALID" ? { claims: Object.freeze({ ...claims }) } : {}),
    });
  }

  issueAssistedReference(useCaseId: string, runScope: string): AssistedReference {
    registeredUseCase(useCaseId);
    if (!/^run-[a-z0-9]{8,64}$/.test(runScope)) throw new Error("ASSISTED_RUN_SCOPE_REJECTED");
    const reference = this.#entropy.opaque(16);
    if (this.#assistedReferences.has(reference)) throw new Error("ENTROPY_COLLISION_REJECTED");
    const state = Object.freeze({ expiresAt: this.#now() + 300_000, reference, runScope, useCaseId });
    this.#assistedReferences.set(reference, state);
    return state;
  }

  assistedUseCase(reference: string): RegisteredUseCase {
    const state = this.#assistedReferences.get(reference);
    if (state === undefined || this.#now() >= state.expiresAt) {
      this.#assistedReferences.delete(reference);
      throw new Error("ASSISTED_REFERENCE_GONE");
    }
    return registeredUseCase(state.useCaseId);
  }

  completeAssisted(reference: string): "TEST_ONLY_ALTERNATIVE_COMPLETED" {
    this.assistedUseCase(reference);
    this.#assistedReferences.delete(reference);
    return "TEST_ONLY_ALTERNATIVE_COMPLETED";
  }

  purgeExpired(): void {
    const now = this.#now();
    for (const [key, state] of this.#activeRequests) if (now >= state.expiresAt) this.#activeRequests.delete(key);
    for (const [key, state] of this.#assistedReferences) if (now >= state.expiresAt) this.#assistedReferences.delete(key);
    for (const [key, state] of this.#replayDigests) if (now >= state.expiresAt) this.#replayDigests.delete(key);
  }

  storedStateSnapshot(): StoredStateSnapshot {
    return Object.freeze({
      activeRequests: Object.freeze([...this.#activeRequests.values()].map((value) => Object.freeze({ ...value }))),
      assistedReferences: Object.freeze([...this.#assistedReferences.values()].map((value) => Object.freeze({ ...value }))),
      replayDigests: Object.freeze([...this.#replayDigests.values()].map((value) => Object.freeze({ ...value }))),
    });
  }
}
