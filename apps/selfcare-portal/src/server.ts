import { createServer, type IncomingMessage, type ServerResponse } from "node:http";

import { SelfCareApplication } from "./application.ts";
import { EXTERNAL_RECOVERY_FACTORS, type RecoveryRequest } from "./recovery-policy.ts";
import { RIGHTS_STATES, SCREEN_PATHS, WEBAUTHN_PROFILE, type Locale, type RightsState } from "./profile.ts";
import { CLIENT_SCRIPT, renderScreen, renderFullScreen, renderFullRightsScreen } from "./render.ts";
import { FULL_CLIENT_SCRIPT } from "./full-client.ts";
import { FULL_OPERATIONS, fullProvider, type FullProvider } from "./full-provider.ts";
import type { WebAuthnAssertion } from "./webauthn.ts";

const MAXIMUM_BODY_BYTES = 65_536;
const EXPECTED_REFUSALS = new Set([
  "ACCOUNT_LOCKED", "ASSERTION_REJECTED", "AUTHENTICATION_INPUT_REJECTED",
  "CHALLENGE_BINDING_REJECTED", "CHALLENGE_CANCELLED", "CHALLENGE_EXPIRED",
  "CHALLENGE_NOT_ACTIVE", "CHALLENGE_REPLAYED", "CSRF_REJECTED",
  "MALFORMED_INPUT_REJECTED", "ORIGIN_REJECTED", "RECOVERY_FACTOR_REJECTED",
  "RECOVERY_INDEPENDENT_WEBAUTHN_REQUIRED", "RECOVERY_KIND_REJECTED", "RECOVERY_LIFECYCLE_BINDING_REJECTED",
  "RECOVERY_TERMINAL_PREREQUISITE_REQUIRED", "RECOVERY_UNIT_OVERLAP_PROHIBITED", "RIGHTS_CONTROLLER_SCOPE_REJECTED",
  "RIGHTS_HANDLE_EXPIRED", "RIGHTS_STATE_REJECTED", "ROUTE_CONTROLLER_REJECTED",
  "SESSION_EXPIRED", "SESSION_REJECTED", "SOURCE_RATE_LIMITED",
  "SUPPORT_RUN_SCOPE_REJECTED", "WEBAUTHN_CLIENT_DATA_REJECTED",
]);

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): void {
  if (JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...expected].sort())) {
    throw new Error("MALFORMED_INPUT_REJECTED");
  }
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || Array.isArray(value) || typeof value !== "object") throw new Error("MALFORMED_INPUT_REJECTED");
  return value as Record<string, unknown>;
}

async function body(request: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    if (size > MAXIMUM_BODY_BYTES) throw new Error("MALFORMED_INPUT_REJECTED");
    chunks.push(bytes);
  }
  if (size === 0) throw new Error("MALFORMED_INPUT_REJECTED");
  try {
    return object(JSON.parse(Buffer.concat(chunks).toString("utf8")));
  } catch {
    throw new Error("MALFORMED_INPUT_REJECTED");
  }
}

const sharedHeaders = Object.freeze({
  "cache-control": "no-store",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
});

function json(response: ServerResponse, status: number, value: unknown): void {
  response.writeHead(status, { ...sharedHeaders, "content-type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(value));
}

function html(response: ServerResponse, value: string): void {
  response.writeHead(200, {
    ...sharedHeaders,
    "content-security-policy": "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "content-type": "text/html; charset=utf-8",
  });
  response.end(value);
}

function locale(url: URL): Locale {
  return url.searchParams.get("lang") === "en" ? "en" : "bg";
}

function source(request: IncomingMessage): string {
  return request.socket.remoteAddress ?? "unknown-source";
}

function bearer(request: IncomingMessage): string | undefined {
  const authorization = request.headers.authorization;
  return authorization?.startsWith("Bearer ") ? authorization.slice(7) : undefined;
}

function csrf(request: IncomingMessage): string | undefined {
  const value = request.headers["x-csrf-token"];
  return typeof value === "string" ? value : undefined;
}

function recoveryRequest(value: Record<string, unknown>): RecoveryRequest {
  const expected = value.lostUnitPrerequisite === undefined
    ? ["activationKind", "factors", "lostUnitOverlap"]
    : ["activationKind", "factors", "lostUnitOverlap", "lostUnitPrerequisite"];
  exactKeys(value, expected);
  if (typeof value.activationKind !== "string" || typeof value.lostUnitOverlap !== "boolean" || !Array.isArray(value.factors)) {
    throw new Error("MALFORMED_INPUT_REJECTED");
  }
  if (value.factors.some((factor) => typeof factor !== "string" || !EXTERNAL_RECOVERY_FACTORS.includes(factor as never))) {
    throw new Error("RECOVERY_FACTOR_REJECTED");
  }
  if (value.lostUnitPrerequisite !== undefined && typeof value.lostUnitPrerequisite !== "string") {
    throw new Error("MALFORMED_INPUT_REJECTED");
  }
  return value as unknown as RecoveryRequest;
}

export function createSelfCareServer(application = new SelfCareApplication(), provider?: FullProvider) {
  return createServer(async (request, response) => {
    try {
      let url: URL;
      try {
        url = new URL(request.url ?? "/", "http://127.0.0.1");
      } catch {
        json(response, 400, { error: "MALFORMED_INPUT_REJECTED" });
        return;
      }
      if (provider !== undefined) {
        if (request.method === "GET" && ["/", "/enroll", "/status", "/multi-unit", "/migration"].includes(url.pathname)) {
          html(response, renderFullScreen(locale(url), url.pathname));
          return;
        }
        if (request.method === "GET" && url.pathname === "/rights") {
          html(response, renderFullRightsScreen(locale(url)));
          return;
        }
        if (request.method === "GET" && url.pathname === "/full.js") {
          response.writeHead(200, { ...sharedHeaders, "content-type": "text/javascript; charset=utf-8" });
          response.end(FULL_CLIENT_SCRIPT);
          return;
        }
        if (request.method === "POST") {
          const operation = FULL_OPERATIONS.find((item) => url.pathname === "/api/full/" + item);
          if (operation !== undefined) {
            if (request.headersDistinct.origin?.length !== 1 || request.headers.origin !== WEBAUTHN_PROFILE.allowedOrigins[0]) {
              throw new Error("ORIGIN_REJECTED");
            }
            if (request.headers["content-type"] !== "application/json") throw new Error("MALFORMED_INPUT_REJECTED");
            const input = await body(request);
            const result = await provider.request(operation, input, {
              authorization: request.headersDistinct.authorization?.length === 1 ? request.headers.authorization : undefined,
              csrf: request.headersDistinct["x-csrf-token"]?.length === 1 ? csrf(request) : undefined,
            }).catch(() => ({ status: 503, value: { error: "AUTHORITY_UNAVAILABLE" } }));
            json(response, result.status, result.value);
            return;
          }
        }
        // Rights intake remains accessible independently of a wallet or holder session.
        if (!["/api/rights", "/app.js"].includes(url.pathname)) {
          json(response, 404, { error: "ROUTE_NOT_FOUND" });
          return;
        }
      }
      if (request.method === "GET" && SCREEN_PATHS.includes(url.pathname as never)) {
        html(response, renderScreen({
          path: url.pathname as (typeof SCREEN_PATHS)[number],
          locale: locale(url),
        }));
        return;
      }
      if (request.method === "GET" && url.pathname === "/app.js") {
        response.writeHead(200, { "cache-control": "no-store", "content-type": "text/javascript; charset=utf-8" });
        response.end(CLIENT_SCRIPT);
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/auth/challenges") {
        const value = await body(request);
        exactKeys(value, ["accountReference"]);
        if (typeof value.accountReference !== "string") throw new Error("MALFORMED_INPUT_REJECTED");
        json(response, 201, application.beginAuthentication(value.accountReference, source(request)));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/auth/assertions") {
        const value = await body(request);
        exactKeys(value, ["accountReference", "assertion"]);
        if (typeof value.accountReference !== "string") throw new Error("MALFORMED_INPUT_REJECTED");
        json(response, 200, application.completeAuthentication(
          value.accountReference, source(request), object(value.assertion) as unknown as WebAuthnAssertion,
        ));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/auth/cancellations") {
        const value = await body(request);
        exactKeys(value, ["challenge"]);
        if (typeof value.challenge !== "string") throw new Error("MALFORMED_INPUT_REJECTED");
        application.cancelAuthentication(value.challenge);
        json(response, 200, { state: "CANCELLED" });
        return;
      }
      if (request.method === "GET" && url.pathname === "/api/units") {
        const sessionId = bearer(request);
        if (sessionId === undefined) throw new Error("SESSION_REJECTED");
        json(response, 200, { units: application.listUnits(sessionId) });
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/lifecycle-actions") {
        const value = await body(request);
        exactKeys(value, ["action"]);
        if (value.action !== "HOLD" && value.action !== "REVOKE") throw new Error("MALFORMED_INPUT_REJECTED");
        const sessionId = bearer(request);
        if (sessionId === undefined) throw new Error("SESSION_REJECTED");
        json(response, 202, application.lifecycleAction(sessionId, csrf(request) ?? "", value.action));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/recovery") {
        const value = recoveryRequest(await body(request));
        json(response, 202, application.recovery(bearer(request), csrf(request), value));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/notices") {
        const value = await body(request);
        exactKeys(value, []);
        const sessionId = bearer(request);
        if (sessionId === undefined) throw new Error("SESSION_REJECTED");
        json(response, 202, application.notice(sessionId, csrf(request) ?? ""));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/support") {
        const value = await body(request);
        exactKeys(value, ["runScope"]);
        if (typeof value.runScope !== "string") throw new Error("MALFORMED_INPUT_REJECTED");
        const sessionId = bearer(request);
        if (sessionId === undefined) throw new Error("SESSION_REJECTED");
        json(response, 202, application.support(sessionId, csrf(request) ?? "", value.runScope));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/rights") {
        const value = await body(request);
        const expected = provider !== undefined || value.state === undefined ? ["controller"] : ["controller", "state"];
        exactKeys(value, expected);
        if (typeof value.controller !== "string" ||
            (value.state !== undefined && (typeof value.state !== "string" || !RIGHTS_STATES.includes(value.state as never)))) {
          throw new Error("MALFORMED_INPUT_REJECTED");
        }
        json(response, 202, application.rights(value.controller, value.state as RightsState | undefined));
        return;
      }
      json(response, 404, { error: "ROUTE_NOT_FOUND" });
    } catch (error) {
      if (error instanceof Error && EXPECTED_REFUSALS.has(error.message)) {
        json(response, 400, { error: error.message });
      } else {
        json(response, 503, { error: "AUTHORITY_UNAVAILABLE" });
      }
    }
  });
}

if (import.meta.main) {
  const provider = fullProvider(process.env.BGOW_EXECUTION_OVERLAY, process.env.BGOW_SELFCARE_WALLET_PROVIDER_URL);
  createSelfCareServer(undefined, provider).listen(Number(process.env.PORT ?? 8080), "0.0.0.0");
}
