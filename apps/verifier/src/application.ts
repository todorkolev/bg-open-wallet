import { randomBytes } from "node:crypto";
import {
  ACTIVE_ROUTE_IDS, HttpVerifierTransport, PortalVerifierClient, VERIFIER_OUTCOMES, VerifierBackendError,
  requireRequestId, type PortalSession, type PortalVerifierTransport, type RpResult, type VerifierExecutionProfile,
} from "../../../packages/rp-sdk/src/index.ts";

import { AGE_PROOF_CHANNEL, BROWSER_CHANNEL, E2E_PROFILE, FULL_PROFILE, registeredUseCase, type RegisteredUseCase } from "./profile.ts";
import { FilePortalRequests, type PortalRequestStore } from "./session-store.ts";

export const ACTIVE_CHANNELS = ACTIVE_ROUTE_IDS;
export const RESULT_STATES = VERIFIER_OUTCOMES;
export type ResultState = (typeof RESULT_STATES)[number];

export interface PresentationStart {
  readonly useCaseId: string;
  readonly channel: string;
  readonly requestedClaims: readonly string[];
}

export interface PortalWaiting {
  readonly reference: string;
  readonly expiresAt: number;
  readonly engagement: string;
  readonly browserSession?: PortalSession;
}

interface AssistedReference {
  readonly expiresAt: number;
  readonly reference: string;
  readonly runScope: string;
  readonly useCaseId: string;
}

export interface VerifierEntropy { opaque(bytes: number): string }
const systemEntropy: VerifierEntropy = { opaque: (bytes) => randomBytes(bytes).toString("base64url") };

interface ApplicationOptions {
  readonly backend?: PortalVerifierTransport;
  readonly requestStore?: PortalRequestStore;
  readonly entropy?: VerifierEntropy;
  readonly now?: () => number;
  readonly runId?: string;
  readonly profile?: VerifierExecutionProfile;
}

export function exactRecord(value: unknown, keys: readonly string[], error = "MALFORMED_INPUT_REJECTED"): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value) ||
      Object.keys(value).length !== keys.length || keys.some((key) => !Object.hasOwn(value, key))) throw new Error(error);
  return value as Record<string, unknown>;
}

export function configuredVerifierApplication(env = process.env): ReferenceVerifierApplication {
  const { BGOW_VERIFIER_BACKEND_URL: url, BGOW_VERIFIER_RUN_ID: runId,
    BGOW_VERIFIER_BACKEND_TOKEN: token, BGOW_VERIFIER_SESSION_DIR: directory,
    BGOW_VERIFIER_PROFILE: profile = E2E_PROFILE } = env;
  if (profile !== E2E_PROFILE && profile !== FULL_PROFILE) throw new Error("BACKEND_CONFIGURATION_REJECTED");
  if (url === undefined && runId === undefined && token === undefined && directory === undefined) {
    return new ReferenceVerifierApplication({ profile });
  }
  if (!url || !runId || !token || !directory) throw new Error("BACKEND_CONFIGURATION_REJECTED");
  return new ReferenceVerifierApplication({
    backend: new HttpVerifierTransport(url, runId, token), requestStore: new FilePortalRequests(directory, runId), runId, profile,
  });
}

export class ReferenceVerifierApplication {
  readonly profile: VerifierExecutionProfile;
  readonly #assistedReferences = new Map<string, AssistedReference>();
  readonly #entropy: VerifierEntropy;
  readonly #now: () => number;
  readonly #backend?: PortalVerifierClient;
  readonly #store?: PortalRequestStore;
  readonly #runId: string;

  constructor({ backend, requestStore, entropy = systemEntropy, now = Date.now, runId = "run-verifierdemo",
    profile = E2E_PROFILE }: ApplicationOptions = {}) {
    if (backend && !requestStore) throw new Error("PORTAL_STORE_CONFIGURATION_REJECTED");
    this.#entropy = entropy;
    this.#now = now;
    this.#runId = runId;
    this.profile = profile;
    this.#backend = backend && new PortalVerifierClient(backend, now, profile);
    this.#store = requestStore;
  }

  async start(input: unknown): Promise<PortalWaiting> {
    const { useCaseId, channel, requestedClaims } = exactRecord(input, ["useCaseId", "channel", "requestedClaims"], "REQUEST_SHAPE_REJECTED");
    if (typeof useCaseId !== "string") throw new Error("UNREGISTERED_USE_CASE_REJECTED");
    const useCase = registeredUseCase(useCaseId, this.profile);
    const fullChannel = this.profile === FULL_PROFILE && (channel === BROWSER_CHANNEL || channel === AGE_PROOF_CHANNEL);
    if (typeof channel !== "string" || (!ACTIVE_CHANNELS.includes(channel) && !fullChannel)) {
      throw new Error("UNSUPPORTED_CHANNEL_BEFORE_REQUEST_OR_STATE");
    }
    if (channel !== useCase.channel) throw new Error("CHANNEL_DOWNGRADE_REJECTED");
    if (!Array.isArray(requestedClaims) || requestedClaims.some((claim) => typeof claim !== "string")) throw new Error("REQUEST_CLAIMS_SHAPE_REJECTED");
    const unique = new Set(requestedClaims);
    if (unique.size !== requestedClaims.length || unique.size !== useCase.requestedClaims.length ||
        useCase.requestedClaims.some((claim) => !unique.has(claim))) throw new Error("REQUEST_CLAIMS_REJECTED");
    const { backend, store } = this.#dependencies();
    const session = await backend.start({ channel, requestedClaims });
    try {
      const reference = this.#entropy.opaque(32);
      requireRequestId(reference);
      const waiting = this.#waiting(reference, session);
      store.create(reference, { useCaseId, requestId: session.requestId, expiresAt: waiting.expiresAt });
      return waiting;
    } catch (error) {
      await backend.cancel(session.requestId).catch(() => {});
      throw error;
    }
  }

  async waiting(reference: string, useCaseId: string): Promise<PortalWaiting> {
    const { backend, request } = this.#active(reference);
    if (request.useCaseId !== useCaseId) throw new Error("RESULT_BINDING_REJECTED");
    const session = await backend.session(request.requestId);
    if (session.channel !== registeredUseCase(useCaseId, this.profile).channel || Date.parse(session.expiresAt) !== request.expiresAt) {
      throw new Error("RESULT_BINDING_REJECTED");
    }
    return this.#waiting(reference, session);
  }

  async takeResult(reference: string): Promise<{ result: RpResult; useCaseId: string }> {
    const { backend, store, request } = this.#active(reference);
    const useCase = registeredUseCase(request.useCaseId, this.profile);
    try {
      const result = await backend.takeResult(request.requestId, { channel: useCase.channel, requestedClaims: useCase.requestedClaims });
      store.delete(reference);
      return { result, useCaseId: useCase.useCaseId };
    } catch (error) {
      if (error instanceof VerifierBackendError && [403, 404, 409, 410].includes(error.status)) store.delete(reference);
      throw error;
    }
  }

  async cancel(reference: string): Promise<void> {
    const { backend, store, request } = this.#active(reference);
    await backend.cancel(request.requestId);
    store.delete(reference);
  }

  #dependencies() {
    if (!this.#backend || !this.#store) throw new VerifierBackendError("BACKEND_UNAVAILABLE", 503);
    return { backend: this.#backend, store: this.#store };
  }

  #active(reference: string) {
    requireRequestId(reference);
    const { backend, store } = this.#dependencies();
    const request = store.get(reference);
    if (request === undefined) throw new VerifierBackendError("REQUEST_NOT_FOUND", 404);
    if (request.expiresAt <= this.#now()) {
      store.delete(reference);
      throw new VerifierBackendError("REQUEST_EXPIRED", 410);
    }
    return { backend, store, request };
  }

  #waiting(reference: string, session: PortalSession): PortalWaiting {
    const expiresAt = Date.parse(session.expiresAt);
    if (session.channel === BROWSER_CHANNEL) return { reference, expiresAt, engagement: "", browserSession: session };
    return { reference, expiresAt, engagement: session.engagement };
  }

  issueAssistedReference(useCaseId: string, runScope = this.#runId): AssistedReference {
    registeredUseCase(useCaseId, this.profile);
    if (!/^run-[a-z0-9]{8,64}$/.test(runScope) && !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(runScope)) throw new Error("ASSISTED_RUN_SCOPE_REJECTED");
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
    return registeredUseCase(state.useCaseId, this.profile);
  }

  completeAssisted(reference: string): "TEST_ONLY_ALTERNATIVE_COMPLETED" {
    this.assistedUseCase(reference);
    this.#assistedReferences.delete(reference);
    return "TEST_ONLY_ALTERNATIVE_COMPLETED";
  }

  purgeExpired(): void {
    const now = this.#now();
    this.#store?.purgeExpired(now);
    for (const [key, state] of this.#assistedReferences) if (now >= state.expiresAt) this.#assistedReferences.delete(key);
  }

  storedAssistedReferences(): readonly AssistedReference[] {
    return Object.freeze([...this.#assistedReferences.values()]);
  }
}
