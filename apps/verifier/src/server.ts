import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import { VerifierBackendError } from "../../../packages/rp-sdk/src/index.ts";

import { configuredVerifierApplication, exactRecord, type PortalWaiting } from "./application.ts";
import { ASSISTED_CLIENT_SCRIPT, CLIENT_SCRIPT, renderAssisted, renderFailure, renderHome, renderTypedResult, renderWaiting } from "./render.ts";
import { AGE_PROOF_CHANNEL, BROWSER_CHANNEL, BROWSER_INTERMEDIARY, FULL_PROFILE, registeredUseCase, type Locale } from "./profile.ts";

const MAXIMUM_BODY_BYTES = 16_384;
const BROWSER_MODULES = new Map(["browser.ts", "portal.ts", "index.ts"].map((file) => [
  `/rp-sdk/${file}`, new URL(`../../../packages/rp-sdk/src/${file}`, import.meta.url),
]));

async function body(request: IncomingMessage): Promise<unknown> {
  if (request.headers["content-type"]?.split(";", 1)[0] !== "application/json") throw new Error("MALFORMED_INPUT_REJECTED");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    if (size > MAXIMUM_BODY_BYTES) throw new Error("MALFORMED_INPUT_REJECTED");
    chunks.push(bytes);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error("MALFORMED_INPUT_REJECTED");
  }
}

function send(response: ServerResponse, status: number, type: string, value: string, browser = false): void {
  const connect = browser ? `'self' ${BROWSER_INTERMEDIARY.origin}` : "'self'";
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-security-policy": `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src ${connect}; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`,
    "content-type": `${type}; charset=utf-8`,
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
  });
  response.end(value);
}

function json(response: ServerResponse, status: number, value: unknown): void {
  send(response, status, "application/json", JSON.stringify(value));
}

function waiting(response: ServerResponse, status: number, value: PortalWaiting, language: Locale): void {
  json(response, status, { ...value, rendered: renderWaiting(value, language) });
}

const INVALID_INPUT = new Set([
  "MALFORMED_INPUT_REJECTED", "REQUEST_SHAPE_REJECTED", "REQUEST_CLAIMS_SHAPE_REJECTED", "REQUEST_CLAIMS_REJECTED",
  "UNREGISTERED_USE_CASE_REJECTED", "UNSUPPORTED_CHANNEL_BEFORE_REQUEST_OR_STATE", "CHANNEL_DOWNGRADE_REJECTED",
  "ASSISTED_REFERENCE_GONE", "ASSISTED_RUN_SCOPE_REJECTED", "RESULT_BINDING_REJECTED",
]);

function string(value: unknown): string {
  if (typeof value !== "string") throw new Error("MALFORMED_INPUT_REJECTED");
  return value;
}

export function createVerifierServer(application = configuredVerifierApplication()) {
  const server = createServer(async (request, response) => {
    let language: Locale = "bg";
    try {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      language = url.searchParams.get("lang") === "en" ? "en" : "bg";
      if (request.method === "GET") {
        if (url.pathname === "/") {
          const useCase = registeredUseCase(url.searchParams.get("use_case") ?? "RP-SYN-EGOV-LOGIN", application.profile);
          return send(response, 200, "text/html", renderHome(useCase.useCaseId, language, application.profile), useCase.channel === BROWSER_CHANNEL);
        }
        if (url.pathname.startsWith("/assisted/")) {
          const reference = decodeURIComponent(url.pathname.slice("/assisted/".length));
          return send(response, 200, "text/html", renderAssisted(application.assistedUseCase(reference).useCaseId, reference, language, application.profile));
        }
        if (url.pathname === "/app.js" || url.pathname === "/assisted.js") {
          return send(response, 200, "text/javascript", url.pathname === "/app.js" ? CLIENT_SCRIPT : ASSISTED_CLIENT_SCRIPT);
        }
        const module = BROWSER_MODULES.get(url.pathname);
        if (module && application.profile === FULL_PROFILE) {
          return send(response, 200, "text/javascript", stripTypeScriptTypes(await readFile(module, "utf8")));
        }
      }
      if (request.method === "POST" && url.pathname.startsWith("/api/")) {
        // The browser sends JSON. A cross-origin page cannot read the capability or make this call without a preflight.
        if (request.headers["sec-fetch-site"] && request.headers["sec-fetch-site"] !== "same-origin") throw new Error("MALFORMED_INPUT_REJECTED");
        const input = await body(request);
        switch (url.pathname) {
          case "/api/presentations":
            return waiting(response, 201, await application.start(input), language);
          case "/api/presentation-session": {
            const { reference, useCaseId } = exactRecord(input, ["reference", "useCaseId"]);
            return waiting(response, 200, await application.waiting(string(reference), string(useCaseId)), language);
          }
          case "/api/presentation-results": {
            const { reference } = exactRecord(input, ["reference"]);
            const { result, useCaseId } = await application.takeResult(string(reference));
            const rendered = renderTypedResult(result, useCaseId, language, application.profile);
            const { channel } = registeredUseCase(useCaseId, application.profile);
            const { requestId, ...findings } = result;
            const publicResult = result.ageProof ? { outcome: result.outcome, ageProof: result.ageProof } :
              channel === BROWSER_CHANNEL || channel === AGE_PROOF_CHANNEL ? findings : result;
            return json(response, 200, { result: publicResult, rendered });
          }
          case "/api/presentation-cancellations": {
            const { reference } = exactRecord(input, ["reference"]);
            await application.cancel(string(reference));
            return json(response, 200, { state: "CANCELLED" });
          }
          case "/api/assisted-references": {
            const hasScope = typeof input === "object" && input !== null && Object.hasOwn(input, "runScope");
            const { useCaseId, runScope } = exactRecord(input, hasScope ? ["useCaseId", "runScope"] : ["useCaseId"]);
            return json(response, 201, application.issueAssistedReference(string(useCaseId), hasScope ? string(runScope) : undefined));
          }
          case "/api/assisted-completions": {
            const { reference } = exactRecord(input, ["reference"]);
            return json(response, 200, { result: application.completeAssisted(string(reference)) });
          }
        }
      }
      json(response, 404, { error: "ROUTE_NOT_FOUND" });
    } catch (failure) {
      const invalid = failure instanceof Error && INVALID_INPUT.has(failure.message);
      const status = failure instanceof VerifierBackendError ? failure.status : invalid ? 400 : 503;
      const error = failure instanceof VerifierBackendError ? failure.code : invalid ? failure.message : "BACKEND_UNAVAILABLE";
      json(response, status, { error, ...(status === 202 ? {} : { rendered: renderFailure(error, status, language) }) });
    }
  });
  const purge = setInterval(() => {
    try { application.purgeExpired(); } catch { /* A store failure must not create a successful result. */ }
  }, 1_000).unref();
  server.on("close", () => clearInterval(purge));
  return server;
}

if (import.meta.main) {
  const port = Number(process.env.PORT ?? "8080");
  if (!Number.isInteger(port) || port < 1 || port > 65_535) throw new Error("PORTAL_PORT_REJECTED");
  createVerifierServer().listen(port, process.env.BGOW_VERIFIER_LISTEN_HOST ?? "127.0.0.1");
}
