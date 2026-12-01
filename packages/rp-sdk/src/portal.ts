import { VERIFIER_OUTCOMES, requireExactStartRequest, type AgeProofPresentation, type RpResult, type StartRequest, type StartResponse, type VerifierExecutionProfile } from "./index.ts";

export interface PortalSession extends StartResponse {
  readonly channel: string;
}

export interface PortalVerifierTransport {
  start(request: StartRequest): Promise<unknown>;
  session(requestId: string): Promise<unknown>;
  takeResult(requestId: string): Promise<unknown>;
  cancel(requestId: string): Promise<void>;
}

export class VerifierBackendError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status: number) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

const BACKEND_CODES = new Set([
  "RP_REVOKED", "REQUEST_NOT_FOUND", "REQUEST_EXPIRED", "REQUEST_TERMINAL", "RESPONSE_REPLAY",
  "RESPONSE_ENCRYPTION_INVALID", "RESULT_PENDING", "RESULT_EXPIRED", "RESULT_ALREADY_DELIVERED",
  "UNSUPPORTED_ROUTE", "CLAIM_NOT_ALLOWED", "POLICY_MISMATCH", "MALFORMED_INPUT_REJECTED",
  "INTERMEDIARY_MISMATCH", "BROWSER_ORIGIN_MISMATCH", "EXPIRED_CONSENT", "PSP_OUTAGE", "WRONG_PAYMENT_POLICY",
  "UNSUPPORTED_IN_CURRENT_CONTEXT",
]);

const MAX_BACKEND_RESPONSE_BYTES = 65_536;
const MEDIA_TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const MEDIA_QUOTED = String.raw`"(?:[\t\x20-\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t\x20-\x7e\x80-\xff])*"`;
const JSON_MEDIA_TYPE = new RegExp(
  `^application/json(?:[ \t]*;[ \t]*${MEDIA_TOKEN}=(?:${MEDIA_TOKEN}|${MEDIA_QUOTED}))*[ \t]*$`, "i",
);

async function readBackendJson(response: Response): Promise<unknown> {
  if (!JSON_MEDIA_TYPE.test(response.headers.get("content-type") ?? "")) {
    void response.body?.cancel().catch(() => {});
    throw new Error("invalid backend content type");
  }
  if (response.body === null) throw new Error("missing backend body");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_BACKEND_RESPONSE_BYTES) throw new Error("backend body is too large");
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } catch (failure) {
    void reader.cancel().catch(() => {});
    throw failure;
  } finally {
    reader.releaseLock();
  }
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("BACKEND_PAYLOAD_REJECTED");
  return value as Record<string, unknown>;
}

export function requireRequestId(value: unknown): asserts value is string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value)) throw new Error("MALFORMED_INPUT_REJECTED");
}

function readSession(value: unknown, now: number, profile: VerifierExecutionProfile): PortalSession {
  const { requestId, channel, engagement, expiresAt } = record(value);
  requireRequestId(requestId);
  const expiry = typeof expiresAt === "string" ? Date.parse(expiresAt) : NaN;
  if (!Number.isFinite(expiry) || expiry > now + 300_000) throw new Error("BACKEND_PAYLOAD_REJECTED");
  if (expiry <= now) throw new VerifierBackendError("REQUEST_EXPIRED", 410);
  const full = profile === "SYNTHETIC_FULL_V1";
  const origin = channel === "ONLINE_OPENID4VP" ? "https://egov-login.rp.bg-open-wallet.test" :
    full && channel === "AGE_AT_LEAST_18_V1" ? "https://membership.rp.bg-open-wallet.test" :
    full && channel === "SYNTHETIC_TS12_SCA" ? "https://payment.rp.bg-open-wallet.test" :
    full && channel === "SYNTHETIC_MDL_CAR_RENTAL" ? "https://car-rental.rp.bg-open-wallet.test" :
    full && channel === "SYNTHETIC_EHIC_HEALTH" ? "https://eu-health.rp.bg-open-wallet.test" : null;
  if (origin !== null) {
    if (typeof engagement !== "string" || !engagement.startsWith("openid4vp://?") ||
        /[\x00-\x1f\x7f#]/.test(engagement)) throw new Error("BACKEND_PAYLOAD_REJECTED");
    const url = new URL(engagement);
    if (url.hash) throw new Error("BACKEND_PAYLOAD_REJECTED");
    const query = url.searchParams;
    const requestUri = query.get("request_uri");
    if (query.size !== 2 || !/^x509_hash:[A-Za-z0-9_-]{43}$/.test(query.get("client_id") ?? "") ||
        requestUri !== `${origin}/oid4vp/request/${requestId}`) {
      throw new Error("BACKEND_PAYLOAD_REJECTED");
    }
  } else if (full && channel === "BROWSER_INTERMEDIARY") {
    if (engagement !== `https://egov-login.rp.bg-open-wallet.test/oid4vp/request/${requestId}`) {
      throw new Error("BACKEND_PAYLOAD_REJECTED");
    }
  } else if (channel !== "PROXIMITY_ISO_18013_5" || engagement !== "") {
    throw new Error("BACKEND_PAYLOAD_REJECTED");
  }
  return Object.freeze({ requestId, channel, engagement, expiresAt: expiresAt as string });
}

export class PortalVerifierClient {
  #transport: PortalVerifierTransport;
  #now: () => number;
  #profile: VerifierExecutionProfile;

  constructor(
    transport: PortalVerifierTransport,
    now: () => number = Date.now,
    profile: VerifierExecutionProfile = "SYNTHETIC_E2E_V1",
  ) {
    this.#transport = transport;
    this.#now = now;
    this.#profile = profile;
  }

  async start(request: StartRequest): Promise<PortalSession> {
    requireExactStartRequest(request, this.#profile);
    const expectedChannel = request.channel;
    const frozenRequest: StartRequest = Object.freeze({
      channel: expectedChannel,
      requestedClaims: Object.freeze([...request.requestedClaims]),
      ...(request.transactionData !== undefined ? { transactionData: request.transactionData } : {}),
    });
    const session = readSession(await this.#transport.start(frozenRequest), this.#now(), this.#profile);
    if (session.channel !== expectedChannel) throw new Error("BACKEND_PAYLOAD_REJECTED");
    return session;
  }

  async session(requestId: string): Promise<PortalSession> {
    requireRequestId(requestId);
    const session = readSession(await this.#transport.session(requestId), this.#now(), this.#profile);
    if (session.requestId !== requestId) throw new Error("RESULT_BINDING_REJECTED");
    return session;
  }

  async takeResult(requestId: string, request: StartRequest): Promise<RpResult> {
    requireRequestId(requestId);
    requireExactStartRequest(request, this.#profile);
    const expectedChannel = request.channel;
    const expectedClaims = Object.freeze([...request.requestedClaims]);
    const response = await this.#transport.takeResult(requestId);
    if (response === null) throw new VerifierBackendError("RESULT_PENDING", 202);
    const wire = record(response);
    const { requestId: id, state, findingCodes, claims } = wire;
    if (id !== requestId) throw new Error("RESULT_BINDING_REJECTED");
    const ageRoute = expectedChannel === "AGE_AT_LEAST_18_V1";
    if (Object.hasOwn(wire, "age_at_least_18")) {
      if (!ageRoute) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
      return readAgeProof(requestId, wire);
    }
    if (ageRoute && (state === "VALID" || state === "INDETERMINATE")) {
      throw new Error("AGE_PROOF_OUTCOME_REJECTED");
    }
    if (!exactKeys(wire, ["requestId", "state", "findingCodes", "claims"])) throw new Error("BACKEND_PAYLOAD_REJECTED");
    const outcome = VERIFIER_OUTCOMES.find((known) => known === state);
    if (outcome === undefined || !Array.isArray(findingCodes) ||
        findingCodes.some((code) => typeof code !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(code))) {
      throw new Error("BACKEND_PAYLOAD_REJECTED");
    }
    const wireClaims = record(claims);
    if (outcome !== "VALID") {
      if (Object.keys(wireClaims).length !== 0) throw new Error("NON_SUCCESS_CLAIMS_REJECTED");
      return Object.freeze({ requestId, outcome, findingCodes: Object.freeze([...findingCodes]) });
    }
    const keys = Object.keys(wireClaims);
    if (keys.length !== expectedClaims.length || keys.some((key) => !expectedClaims.includes(key))) {
      throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
    }
    const minimized: Record<string, string | boolean> = {};
    for (const key of expectedClaims) {
      const entry = wireClaims[key];
      if ((key === "age_over_18" || key === "member") ? entry !== true : typeof entry !== "string" || entry.length === 0 || entry.length > 256) {
        throw new Error("BACKEND_PAYLOAD_REJECTED");
      }
      minimized[key] = entry as string | boolean;
    }
    return Object.freeze({ requestId, outcome, findingCodes: Object.freeze([...findingCodes]), claims: Object.freeze(minimized) });
  }

  async cancel(requestId: string): Promise<void> {
    requireRequestId(requestId);
    await this.#transport.cancel(requestId);
  }
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function readAgeProof(requestId: string, value: Record<string, unknown>): RpResult {
  if (value.state !== "INDETERMINATE") throw new Error("AGE_PROOF_OUTCOME_REJECTED");
  if (!exactKeys(value, ["requestId", "state", "age_at_least_18", "profile_id", "profile_version", "findings"]) ||
      value.age_at_least_18 !== true || value.profile_id !== "bg.openwallet.zkp.age-over-18.mdoc" ||
      value.profile_version !== 1) throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
  const findings = record(value.findings);
  if (!exactKeys(findings, ["proof_cryptography", "holder_binding", "status", "overall"]) ||
      findings.proof_cryptography !== "VALID" || findings.holder_binding !== "EXPERIMENTAL_NOT_APPROVED" ||
      findings.status !== "NOT_EVALUATED_SYNTHETIC_ONLY" || findings.overall !== "NON_PRODUCTION") {
    throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
  }
  const ageProof: AgeProofPresentation = Object.freeze({
    age_at_least_18: true,
    profile_id: value.profile_id,
    profile_version: 1,
    findings: Object.freeze({
      proof_cryptography: findings.proof_cryptography,
      holder_binding: findings.holder_binding,
      status: findings.status,
      overall: findings.overall,
    }),
  });
  return Object.freeze({ requestId, outcome: "INDETERMINATE", findingCodes: Object.freeze(["AGE_PROOF_NON_PRODUCTION"]), ageProof });
}

export class HttpVerifierTransport implements PortalVerifierTransport {
  #origin: string;
  #headers: Record<string, string>;

  constructor(origin: string, runId: string, token: string) {
    const url = new URL(origin);
    const loopback = ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname);
    if ((url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
        url.href !== `${url.origin}/` || !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(runId) || !/^[A-Za-z0-9_-]{32,256}$/.test(token)) {
      throw new Error("BACKEND_CONFIGURATION_REJECTED");
    }
    this.#origin = url.origin;
    this.#headers = { authorization: `Bearer ${token}`, "x-bgow-run": runId };
  }

  start(request: StartRequest): Promise<unknown> { return this.#send("/v1/presentations", "POST", request); }
  session(requestId: string): Promise<unknown> {
    requireRequestId(requestId);
    return this.#send(`/v1/presentations/${requestId}`, "GET");
  }

  takeResult(requestId: string): Promise<unknown> {
    requireRequestId(requestId);
    return this.#send(`/v1/presentations/${requestId}/result`, "POST");
  }

  async cancel(requestId: string): Promise<void> {
    requireRequestId(requestId);
    await this.#send(`/v1/presentations/${requestId}`, "DELETE");
  }

  async #send(path: string, method: string, value?: unknown): Promise<unknown> {
    try {
      const response = await fetch(this.#origin + path, {
        method,
        headers: { ...this.#headers, ...(value === undefined ? {} : { "content-type": "application/json" }) },
        ...(value === undefined ? {} : { body: JSON.stringify(value) }),
        signal: AbortSignal.timeout(5_000),
        redirect: "error",
        cache: "no-store",
      });
      if (response.status === 202 || response.status === 204) {
        void response.body?.cancel().catch(() => {});
        return null;
      }
      const data = await readBackendJson(response);
      if (response.ok) return data;
      const { error } = record(data);
      if (typeof error === "string" && BACKEND_CODES.has(error)) throw new VerifierBackendError(error, response.status);
      throw new Error("unknown backend refusal");
    } catch (failure) {
      if (failure instanceof VerifierBackendError) throw failure;
      throw new VerifierBackendError("BACKEND_UNAVAILABLE", 503);
    }
  }
}
