export const VERIFIER_OUTCOMES = Object.freeze([
  "VALID",
  "INVALID",
  "INDETERMINATE",
  "UNSUPPORTED",
] as const);

export type VerifierOutcome = (typeof VERIFIER_OUTCOMES)[number];

export const VERIFIER_STATES = [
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
] as const;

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

const FULL_ROUTES: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  BROWSER_INTERMEDIARY: new Set(["given_name", "member"]),
  AGE_AT_LEAST_18_V1: new Set(["age_at_least_18"]),
  SYNTHETIC_TS12_SCA: new Set<string>(),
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

export class RpVerifierClient {
  private readonly transport: VerifierTransport;
  private readonly guard: SessionGuard;

  constructor(
    transport: VerifierTransport,
    guard: SessionGuard,
  ) {
    requireGuardProfile(guard.profile);
    this.transport = transport;
    this.guard = guard;
  }

  async start(request: StartRequest): Promise<StartResponse> {
    requireExactStartRequest(request);
    const response = await this.transport.start(Object.freeze({
      channel: request.channel,
      requestedClaims: Object.freeze([...request.requestedClaims]),
    }));
    this.guard.create(response.requestId, response.expiresAt);
    return Object.freeze({ ...response });
  }

  async takeResult(requestId: string): Promise<RpResult> {
    const response = await this.transport.takeResult(requestId);
    if (response.requestId !== requestId) throw new Error("RESULT_BINDING_REJECTED");
    if (Object.hasOwn(response, "ageProof") || Object.hasOwn(response, "age_at_least_18") ||
        Object.hasOwn(response.claims, "age_at_least_18")) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
    const outcome = mapVerifierState(response.state);
    this.guard.consume(requestId);
    const result: RpResult = {
      requestId,
      outcome,
      findingCodes: Object.freeze([...response.findingCodes]),
    };
    if (outcome === "VALID") result.claims = Object.freeze({ ...response.claims });
    return Object.freeze(result);
  }
}

export * from "./portal.ts";
export * from "./browser.ts";
