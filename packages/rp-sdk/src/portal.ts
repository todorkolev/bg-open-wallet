import { VERIFIER_OUTCOMES, requireExactStartRequest, type RpResult, type StartRequest, type StartResponse } from "./index.ts";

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
]);

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("BACKEND_PAYLOAD_REJECTED");
  return value as Record<string, unknown>;
}

export function requireRequestId(value: unknown): asserts value is string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value)) throw new Error("MALFORMED_INPUT_REJECTED");
}

function readSession(value: unknown, now: number): PortalSession {
  const { requestId, channel, engagement, expiresAt } = record(value);
  requireRequestId(requestId);
  const expiry = typeof expiresAt === "string" ? Date.parse(expiresAt) : NaN;
  if (!Number.isFinite(expiry) || expiry > now + 300_000) throw new Error("BACKEND_PAYLOAD_REJECTED");
  if (expiry <= now) throw new VerifierBackendError("REQUEST_EXPIRED", 410);
  if (channel === "ONLINE_OPENID4VP") {
    if (typeof engagement !== "string" || !engagement.startsWith("openid4vp://?")) throw new Error("BACKEND_PAYLOAD_REJECTED");
    const url = new URL(engagement);
    if (url.hash) throw new Error("BACKEND_PAYLOAD_REJECTED");
    const query = url.searchParams;
    const requestUri = query.get("request_uri");
    if (query.size !== 2 || !/^x509_hash:[A-Za-z0-9_-]{43}$/.test(query.get("client_id") ?? "") ||
        requestUri !== `https://egov-login.rp.bg-open-wallet.test/oid4vp/request/${requestId}`) {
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

  constructor(transport: PortalVerifierTransport, now: () => number = Date.now) {
    this.#transport = transport;
    this.#now = now;
  }

  async start(request: StartRequest): Promise<PortalSession> {
    requireExactStartRequest(request);
    const session = readSession(await this.#transport.start(request), this.#now());
    if (session.channel !== request.channel) throw new Error("BACKEND_PAYLOAD_REJECTED");
    return session;
  }

  async session(requestId: string): Promise<PortalSession> {
    requireRequestId(requestId);
    const session = readSession(await this.#transport.session(requestId), this.#now());
    if (session.requestId !== requestId) throw new Error("RESULT_BINDING_REJECTED");
    return session;
  }

  async takeResult(requestId: string, request: StartRequest): Promise<RpResult> {
    requireRequestId(requestId);
    requireExactStartRequest(request);
    const response = await this.#transport.takeResult(requestId);
    if (response === null) throw new VerifierBackendError("RESULT_PENDING", 202);
    const { requestId: id, state, findingCodes, claims } = record(response);
    if (id !== requestId) throw new Error("RESULT_BINDING_REJECTED");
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
    if (keys.length !== request.requestedClaims.length || keys.some((key) => !request.requestedClaims.includes(key))) {
      throw new Error("RESULT_PRIVACY_ALLOWLIST_REJECTED");
    }
    const minimized: Record<string, string | boolean> = {};
    for (const key of request.requestedClaims) {
      const entry = wireClaims[key];
      if (key === "age_over_18" ? entry !== true : typeof entry !== "string" || entry.length === 0 || entry.length > 256) {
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
      if (response.status === 202 || response.status === 204) return null;
      if (!response.headers.get("content-type")?.startsWith("application/json")) throw new Error("invalid backend content type");
      const data = await response.json();
      if (response.ok) return data;
      if (typeof data?.error === "string" && BACKEND_CODES.has(data.error)) throw new VerifierBackendError(data.error, response.status);
      throw new Error("unknown backend refusal");
    } catch (failure) {
      if (failure instanceof VerifierBackendError) throw failure;
      throw new VerifierBackendError("BACKEND_UNAVAILABLE", 503);
    }
  }
}
