import { createServer, type IncomingMessage, type ServerResponse } from "node:http";

import { ReferenceVerifierApplication, type MinimizedResult, type PresentationStart } from "./application.ts";
import { ASSISTED_CLIENT_SCRIPT, CLIENT_SCRIPT, renderAssisted, renderHome, renderTypedResult } from "./render.ts";
import type { Locale } from "./profile.ts";

const MAXIMUM_BODY_BYTES = 65_536;

async function body(request: IncomingMessage): Promise<unknown> {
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
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error("MALFORMED_INPUT_REJECTED");
  }
}

function json(response: ServerResponse, status: number, value: unknown): void {
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-type": "application/json; charset=utf-8",
    "x-content-type-options": "nosniff",
  });
  response.end(JSON.stringify(value));
}

function html(response: ServerResponse, value: string): void {
  response.writeHead(200, {
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'",
    "content-type": "text/html; charset=utf-8",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
  });
  response.end(value);
}

function locale(url: URL): Locale {
  return url.searchParams.get("lang") === "en" ? "en" : "bg";
}

export function createVerifierServer(application = new ReferenceVerifierApplication()) {
  return createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    try {
      if (request.method === "GET" && url.pathname === "/") {
        html(response, renderHome(url.searchParams.get("use_case") ?? "RP-SYN-EGOV-LOGIN", locale(url)));
        return;
      }
      if (request.method === "GET" && url.pathname.startsWith("/assisted/")) {
        const reference = decodeURIComponent(url.pathname.slice("/assisted/".length));
        html(response, renderAssisted(application.assistedUseCase(reference).useCaseId, reference, locale(url)));
        return;
      }
      if (request.method === "GET" && url.pathname === "/app.js") {
        response.writeHead(200, { "cache-control": "no-store", "content-type": "text/javascript; charset=utf-8" });
        response.end(CLIENT_SCRIPT);
        return;
      }
      if (request.method === "GET" && url.pathname === "/assisted.js") {
        response.writeHead(200, { "cache-control": "no-store", "content-type": "text/javascript; charset=utf-8" });
        response.end(ASSISTED_CLIENT_SCRIPT);
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/presentations") {
        json(response, 201, application.start(await body(request) as PresentationStart));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/presentation-results") {
        const result = application.acceptMinimizedResult(await body(request) as MinimizedResult);
        json(response, 200, { result, rendered: renderTypedResult(result.state, locale(url)) });
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/presentation-cancellations") {
        const value = await body(request) as { requestId?: unknown };
        if (typeof value.requestId !== "string" || Object.keys(value).length !== 1) throw new Error("MALFORMED_INPUT_REJECTED");
        application.cancel(value.requestId);
        json(response, 200, { state: "CANCELLED" });
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/assisted-references") {
        const value = await body(request) as { runScope?: unknown; useCaseId?: unknown };
        if (typeof value.runScope !== "string" || typeof value.useCaseId !== "string" || Object.keys(value).length !== 2) {
          throw new Error("MALFORMED_INPUT_REJECTED");
        }
        json(response, 201, application.issueAssistedReference(value.useCaseId, value.runScope));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/assisted-completions") {
        const value = await body(request) as { reference?: unknown };
        if (typeof value.reference !== "string" || Object.keys(value).length !== 1) throw new Error("MALFORMED_INPUT_REJECTED");
        json(response, 200, { result: application.completeAssisted(value.reference) });
        return;
      }
      json(response, 404, { error: "ROUTE_NOT_FOUND" });
    } catch (error) {
      json(response, 400, { error: error instanceof Error ? error.message : "REQUEST_REJECTED" });
    }
  });
}
