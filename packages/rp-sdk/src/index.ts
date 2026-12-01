export const VERIFIER_OUTCOMES = Object.freeze([
  "VALID",
  "INVALID",
  "INDETERMINATE",
  "UNSUPPORTED",
] as const);

export type VerifierOutcome = (typeof VERIFIER_OUTCOMES)[number];

export const VERIFIER_STATES = Object.freeze([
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
] as const);

export type VerifierState = (typeof VERIFIER_STATES)[number];

export interface SessionGuardProfile {
  requestTtlSeconds: number;
  resultTtlSeconds: number;
  replayTtlSeconds: number;
  backup: boolean;
}

export interface SessionGuard {
  readonly profile: SessionGuardProfile;
  create(requestId: string, expiresAt: string): void;
  consume(requestId: string): void;
  isActive?(requestId: string): boolean;
}

export interface StartRequest {
  channel: string;
  requestedClaims: readonly string[];
  transactionData?: string;
}

export interface StartResponse {
  requestId: string;
  expiresAt: string;
  engagement: string;
}

export interface MinimizedVerifierResponse {
  requestId: string;
  state: VerifierState;
  findingCodes: readonly string[];
  claims: Readonly<Record<string, string | boolean>>;
}

export interface RpResult {
  requestId: string;
  outcome: VerifierOutcome;
  findingCodes: readonly string[];
  claims?: Readonly<Record<string, string | boolean>>;
  ageProof?: AgeProofPresentation;
}

export interface AgeProofPresentation {
  readonly age_at_least_18: true;
  readonly profile_id: "bg.openwallet.zkp.age-over-18.mdoc";
  readonly profile_version: 1;
  readonly findings: Readonly<{
    proof_cryptography: "VALID";
    holder_binding: "EXPERIMENTAL_NOT_APPROVED";
    status: "NOT_EVALUATED_SYNTHETIC_ONLY";
    overall: "NON_PRODUCTION";
  }>;
}

export type VerifierExecutionProfile = "SYNTHETIC_E2E_V1" | "SYNTHETIC_FULL_V1";

export interface VerifierTransport {
  start(request: Readonly<StartRequest>): Promise<StartResponse>;
  takeResult(requestId: string): Promise<MinimizedVerifierResponse>;
}

export const ACTIVE_ROUTE_CLAIMS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  ONLINE_OPENID4VP: Object.freeze(["family_name", "given_name", "personal_administrative_number"]),
  PROXIMITY_ISO_18013_5: Object.freeze(["age_over_18"]),
});

const ROUTES: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze(
  Object.fromEntries(Object.entries(ACTIVE_ROUTE_CLAIMS).map(([route, claims]) => [route, new Set(claims)])),
);

export const ACTIVE_ROUTE_IDS: readonly string[] = Object.freeze(Object.keys(ROUTES));

export class VerifierClientError extends Error {
  readonly code: string;

  constructor(code: string) {
    super(code);
    this.name = "VerifierClientError";
    this.code = code;
  }
}

export interface RpVerifierClientOptions {
  readonly maxReplayTombstones?: number;
}

const FULL_ROUTES: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  BROWSER_INTERMEDIARY: new Set(["given_name", "member"]),
  AGE_AT_LEAST_18_V1: new Set(["age_at_least_18"]),
  SYNTHETIC_TS12_SCA: new Set<string>(),
  SYNTHETIC_MDL_CAR_RENTAL: new Set(["driving_privileges", "document_number", "expiry_date"]),
  SYNTHETIC_EHIC_HEALTH: new Set(["personal_administrative_number", "document_number", "authentic_source", "ending_date"]),
});

function requireGuardProfile(profile: SessionGuardProfile): void {
  if (
    profile.requestTtlSeconds !== 300 ||
    profile.resultTtlSeconds !== 900 ||
    profile.replayTtlSeconds !== 86_400 ||
    profile.backup !== false
  ) {
    throw new Error("SESSION_GUARD_PROFILE_REJECTED");
  }
}

export function requireExactStartRequest(
  request: StartRequest,
  profile: VerifierExecutionProfile = "SYNTHETIC_E2E_V1",
): void {
  if (typeof request !== "object" || request === null || Array.isArray(request)) throw new Error("REQUEST_SHAPE_REJECTED");
  const keys = Object.keys(request).sort();
  const payment = profile === "SYNTHETIC_FULL_V1" && request.channel === "SYNTHETIC_TS12_SCA";
  if (keys.join(",") !== (payment ? "channel,requestedClaims,transactionData" : "channel,requestedClaims") ||
      typeof request.channel !== "string" || !Array.isArray(request.requestedClaims) ||
      request.requestedClaims.some((claim) => typeof claim !== "string")) {
    throw new Error("REQUEST_SHAPE_REJECTED");
  }
  if (payment && (typeof request.transactionData !== "string" ||
      !/^[A-Za-z0-9_-]{1,65000}$/.test(request.transactionData))) throw new Error("REQUEST_SHAPE_REJECTED");
  const allowed = Object.hasOwn(ROUTES, request.channel) ? ROUTES[request.channel] :
    profile === "SYNTHETIC_FULL_V1" && Object.hasOwn(FULL_ROUTES, request.channel) ? FULL_ROUTES[request.channel] : undefined;
  if (allowed === undefined) throw new Error("UNSUPPORTED_ROUTE_BEFORE_REQUEST");
  const claims = new Set(request.requestedClaims);
  if (claims.size !== request.requestedClaims.length) throw new Error("CLAIM_ALLOWLIST_REJECTED");
  const forbidden = [...claims].filter((claim) => !allowed.has(claim)).sort();
  if (forbidden.length > 0) throw new Error(`CLAIM_NOT_ALLOWED:${forbidden.join(",")}`);
  if (claims.size !== allowed.size) throw new Error("CLAIM_SET_MISMATCH");
}

export function mapVerifierState(state: VerifierState): VerifierOutcome {
  switch (state) {
    case "VALID":
      return "VALID";
    case "SYNTAX_INVALID":
    case "SIGNATURE_INVALID":
    case "CHAIN_INVALID":
    case "TIME_INVALID":
    case "STATUS_INVALID":
    case "BINDING_INVALID":
    case "POLICY_INVALID":
    case "REVOKED":
      return "INVALID";
    case "TRUST_UNKNOWN":
    case "STATUS_UNKNOWN":
    case "TIME_UNCERTAIN":
    case "DEPENDENCY_FAILURE":
    case "STALE":
    case "WARNING":
      return "INDETERMINATE";
    case "UNSUPPORTED_FORMAT":
    case "UNSUPPORTED_PROFILE":
    case "UNSUPPORTED_CHANNEL":
    case "UNSUPPORTED_ZKP":
    case "UNSUPPORTED_REPRESENTATION":
    case "UNSUPPORTED_PAYMENT_SCA":
      return "UNSUPPORTED";
    default: {
      const unsupportedState: never = state;
      throw new Error(`UNKNOWN_VERIFIER_STATE:${String(unsupportedState)}`);
    }
  }
}

interface BoundRequest {
  readonly claims: ReadonlySet<string>;
  readonly expiresAtMs: number;
}

const MAX_GUARD_BINDINGS = 4_096;
export const MAX_REPLAY_TOMBSTONES = 65_536;
const GUARD_BINDINGS = new WeakMap<SessionGuard, Map<string, BoundRequest>>();
const GUARD_IN_FLIGHT = new WeakMap<SessionGuard, Set<string>>();
const GUARD_EXPIRED = new WeakMap<SessionGuard, Map<string, number>>();

function guardBindingsFor(guard: SessionGuard): Map<string, BoundRequest> {
  let map = GUARD_BINDINGS.get(guard);
  if (!map) {
    map = new Map<string, BoundRequest>();
    GUARD_BINDINGS.set(guard, map);
  }
  return map;
}

function guardInFlightFor(guard: SessionGuard): Set<string> {
  let set = GUARD_IN_FLIGHT.get(guard);
  if (!set) {
    set = new Set<string>();
    GUARD_IN_FLIGHT.set(guard, set);
  }
  return set;
}

function guardExpiredFor(guard: SessionGuard): Map<string, number> {
  let map = GUARD_EXPIRED.get(guard);
  if (!map) {
    map = new Map<string, number>();
    GUARD_EXPIRED.set(guard, map);
  }
  return map;
}

function pruneExpiredTombstones(expired: Map<string, number>, nowMs: number): void {
  for (const [id, untilMs] of expired) {
    if (untilMs <= nowMs) expired.delete(id);
  }
}

function recordReplayTombstone(
  guard: SessionGuard,
  expired: Map<string, number>,
  id: string,
  anchorMs: number,
  nowMs: number,
  maxReplayTombstones: number,
): void {
  pruneExpiredTombstones(expired, nowMs);
  const replayTtlMs = guard.profile.replayTtlSeconds * 1000;
  const untilMs = Math.max(anchorMs, nowMs) + replayTtlMs;
  const alreadyPresent = expired.has(id);
  if (!alreadyPresent && expired.size >= maxReplayTombstones) {
    throw new VerifierClientError("REPLAY_GUARD_CAPACITY_EXCEEDED");
  }
  if (alreadyPresent) expired.delete(id);
  expired.set(id, untilMs);
}

function recordExpiredBinding(
  guard: SessionGuard,
  expired: Map<string, number>,
  id: string,
  expiresAtMs: number,
  nowMs: number,
  maxReplayTombstones: number,
): void {
  recordReplayTombstone(guard, expired, id, expiresAtMs, nowMs, maxReplayTombstones);
  try {
    guard.consume(id);
  } catch {
    // Best-effort consumption in the underlying guard; tombstone still blocks replay.
  }
}

function pruneExpiredBindings(
  guard: SessionGuard,
  bindings: Map<string, BoundRequest>,
  expired: Map<string, number>,
  inFlight: Set<string>,
  nowMs: number,
  maxReplayTombstones: number,
): void {
  pruneExpiredTombstones(expired, nowMs);
  for (const [id, entry] of bindings) {
    if (!inFlight.has(id) && entry.expiresAtMs <= nowMs) {
      recordExpiredBinding(guard, expired, id, entry.expiresAtMs, nowMs, maxReplayTombstones);
      bindings.delete(id);
    }
  }
}

export class RpVerifierClient {
  private readonly transport: VerifierTransport;
  private readonly guard: SessionGuard;
  private readonly now: () => number;
  private readonly maxReplayTombstones: number;

  constructor(
    transport: VerifierTransport,
    guard: SessionGuard,
    now: () => number = Date.now,
    options?: RpVerifierClientOptions,
  ) {
    requireGuardProfile(guard.profile);
    const maxReplayTombstones = options?.maxReplayTombstones ?? MAX_REPLAY_TOMBSTONES;
    if (!Number.isSafeInteger(maxReplayTombstones) || maxReplayTombstones < 1) {
      throw new VerifierClientError("REPLAY_GUARD_CAPACITY_INVALID");
    }
    this.transport = transport;
    this.guard = guard;
    this.now = now;
    this.maxReplayTombstones = maxReplayTombstones;
  }

  async start(request: StartRequest): Promise<StartResponse> {
    requireExactStartRequest(request);
    const channel = request.channel;
    const requestedClaims = Object.freeze([...request.requestedClaims]);
    const frozenRequest: StartRequest = Object.freeze({ channel, requestedClaims });
    const response = await this.transport.start(frozenRequest);
    if (
      typeof response !== "object" || response === null || Array.isArray(response) ||
      typeof response.requestId !== "string" || response.requestId.trim().length === 0 ||
      response.requestId.length > 256 ||
      typeof response.expiresAt !== "string" ||
      typeof response.engagement !== "string" || response.engagement.length === 0
    ) {
      throw new Error("START_RESPONSE_REJECTED");
    }
    const nowMs = this.now();
    const parsedExpiry = Date.parse(response.expiresAt);
    if (!Number.isFinite(parsedExpiry) || parsedExpiry <= nowMs) {
      throw new Error("START_RESPONSE_REJECTED");
    }
    const bindings = guardBindingsFor(this.guard);
    const inFlight = guardInFlightFor(this.guard);
    const expired = guardExpiredFor(this.guard);
    pruneExpiredBindings(this.guard, bindings, expired, inFlight, nowMs, this.maxReplayTombstones);
    if (bindings.has(response.requestId) || inFlight.has(response.requestId) || expired.has(response.requestId)) {
      throw new Error("DUPLICATE_REQUEST_BINDING_REJECTED");
    }
    if (bindings.size >= MAX_GUARD_BINDINGS) {
      throw new Error("SESSION_GUARD_CAPACITY_EXCEEDED");
    }
    if (expired.size >= this.maxReplayTombstones) {
      throw new VerifierClientError("REPLAY_GUARD_CAPACITY_EXCEEDED");
    }
    const requestTtlMs = this.guard.profile.requestTtlSeconds * 1000;
    const resultTtlMs = this.guard.profile.resultTtlSeconds * 1000;
    const maxExpiresAtMs = nowMs + requestTtlMs + resultTtlMs;
    const expiresAtMs = Math.min(Math.max(parsedExpiry, nowMs + resultTtlMs), maxExpiresAtMs);
    const effectiveExpiresAt = parsedExpiry > maxExpiresAtMs ? new Date(expiresAtMs).toISOString() : response.expiresAt;
    this.guard.create(response.requestId, effectiveExpiresAt);
    bindings.set(response.requestId, { claims: new Set(requestedClaims), expiresAtMs });
    return Object.freeze({
      requestId: response.requestId,
      expiresAt: effectiveExpiresAt,
      engagement: response.engagement,
    });
  }

  async takeResult(requestId: string): Promise<RpResult> {
    if (typeof requestId !== "string" || requestId.trim().length === 0) {
      throw new Error("RESULT_BINDING_REJECTED");
    }
    const inFlight = guardInFlightFor(this.guard);
    if (inFlight.has(requestId)) {
      throw new Error("RESULT_BINDING_REJECTED");
    }
    const bindings = guardBindingsFor(this.guard);
    const expired = guardExpiredFor(this.guard);
    const nowMs = this.now();
    pruneExpiredBindings(this.guard, bindings, expired, inFlight, nowMs, this.maxReplayTombstones);
    if (expired.has(requestId)) {
      throw new Error("RESULT_BINDING_REJECTED");
    }
    if (typeof this.guard.isActive === "function" && !this.guard.isActive(requestId)) {
      throw new Error("RESULT_BINDING_REJECTED");
    }
    if (expired.size >= this.maxReplayTombstones) {
      throw new VerifierClientError("REPLAY_GUARD_CAPACITY_EXCEEDED");
    }
    const bound = bindings.get(requestId);
    inFlight.add(requestId);
    try {
      const response = await this.transport.takeResult(requestId);
      const completedAtMs = this.now();
      if (bound && bound.expiresAtMs <= completedAtMs) {
        recordExpiredBinding(this.guard, expired, requestId, bound.expiresAtMs, completedAtMs, this.maxReplayTombstones);
        bindings.delete(requestId);
        throw new Error("RESULT_BINDING_REJECTED");
      }
      if (typeof response !== "object" || response === null || Array.isArray(response)) {
        throw new Error("RESULT_SHAPE_REJECTED");
      }
      if (response.requestId !== requestId) throw new Error("RESULT_BINDING_REJECTED");
      if (!Array.isArray(response.findingCodes) || response.findingCodes.some((code) => typeof code !== "string") ||
          typeof response.claims !== "object" || response.claims === null || Array.isArray(response.claims)) {
        throw new Error("RESULT_SHAPE_REJECTED");
      }
      if (Object.hasOwn(response, "ageProof") || Object.hasOwn(response, "age_at_least_18") ||
          Object.hasOwn(response.claims, "age_at_least_18")) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
      const outcome = mapVerifierState(response.state);
      const claimEntries = Object.entries(response.claims);
      const allowedClaims = bound?.claims ?? new Set(Object.values(ACTIVE_ROUTE_CLAIMS).flat());
      for (const [key, value] of claimEntries) {
        if (!allowedClaims.has(key)) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
        const expectedType = key === "age_over_18" ? "boolean" : "string";
        if (typeof value !== expectedType) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
      }
      if (outcome === "VALID") {
        if (bound) {
          if (claimEntries.length !== bound.claims.size) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
        } else {
          if (claimEntries.length === 0) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
          const keys = claimEntries.map(([key]) => key);
          const matchesRoute = Object.values(ACTIVE_ROUTE_CLAIMS).some((routeClaims) =>
            keys.length === routeClaims.length && routeClaims.every((claim) => keys.includes(claim)));
          if (!matchesRoute) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
        }
        for (const [key, value] of claimEntries) {
          if (key === "age_over_18" ? value !== true : typeof value !== "string" || value.length === 0 || value.length > 256) {
            throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
          }
        }
      }
      pruneExpiredTombstones(expired, completedAtMs);
      if (!expired.has(requestId) && expired.size >= this.maxReplayTombstones) {
        throw new VerifierClientError("REPLAY_GUARD_CAPACITY_EXCEEDED");
      }
      this.guard.consume(requestId);
      bindings.delete(requestId);
      recordReplayTombstone(this.guard, expired, requestId, bound?.expiresAtMs ?? completedAtMs, completedAtMs, this.maxReplayTombstones);
      const result: RpResult = {
        requestId,
        outcome,
        findingCodes: Object.freeze([...response.findingCodes]),
      };
      if (outcome === "VALID") result.claims = Object.freeze({ ...response.claims });
      return Object.freeze(result);
    } finally {
      inFlight.delete(requestId);
    }
  }
}

export * from "./portal.ts";
export * from "./browser.ts";
