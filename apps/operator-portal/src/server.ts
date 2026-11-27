import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { ModuleBackend, parseCommand, parseFilter } from "./backend.ts";
import { Keycloak, randomId, type Clock, type Login, type Oidc } from "./oidc.ts";
import { MODULES, Refusal, SESSION_TTL, moduleConfig, type Identity, type Locale, type Module } from "./profile.ts";
import { renderPage, type ViewState } from "./render.ts";

const CSS = readFileSync(new URL("./style.css", import.meta.url));
const CLIENT = readFileSync(new URL("./session.js", import.meta.url));
const MAX_AUTH_RECORDS = 1_000;
const LOGIN_TTL = 120;
const nowInSeconds = () => Math.floor(Date.now() / 1000);

const HEADERS = {
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "strict-transport-security": "max-age=31536000",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
};

type Session = {
  identity: Identity;
  csrf: string;
  expiresAt: number;
  expiryReason: "MFA_EXPIRED" | "MFA_STALE" | "SESSION_EXPIRED";
  abort: AbortController;
};
type Transaction = Login & { expiresAt: number; priorSession?: string };

function cookie(request: IncomingMessage, name: string): string | undefined {
  const values = (request.headers.cookie ?? "").split(";").map(pair => pair.trim().split("="))
    .filter(([key]) => key === name);
  if (values.length > 1 || values.length === 1 && !/^[A-Za-z0-9_-]{43}$/.test(values[0][1] ?? "")) {
    throw new Refusal("SESSION_REFUSED", 401);
  }
  return values[0]?.[1];
}

function setCookie(name: string, value: string, ttl: number, sameSite = "Strict"): string {
  return `${name}=${value}; Max-Age=${ttl}; Path=/; HttpOnly; Secure; SameSite=${sameSite}`;
}

function send(response: ServerResponse, status: number, value: string | Buffer, media: string, headers = {}) {
  response.writeHead(status, { ...HEADERS, "content-type": media, ...headers });
  response.end(value);
}

async function form(request: IncomingMessage): Promise<URLSearchParams> {
  if (request.headers["content-type"]?.split(";")[0] !== "application/x-www-form-urlencoded") {
    throw new Refusal("INVALID_INPUT", 400);
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 18_000) throw new Refusal("INVALID_INPUT", 400);
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

function validCsrf(expected: string, fields: URLSearchParams): boolean {
  const supplied = fields.get("csrf");
  if (fields.getAll("csrf").length !== 1 || supplied === null || !/^[A-Za-z0-9_-]{43}$/.test(supplied)) return false;
  return timingSafeEqual(Buffer.from(supplied), Buffer.from(expected));
}

export function createOperatorServer(id: Module, oidc: Oidc, backend: ModuleBackend, clock: Clock = nowInSeconds) {
  const config = moduleConfig(id);
  const host = new URL(config.origin).host;
  const loginCookie = `${config.cookie}-login`;
  const sessions = new Map<string, Session>();
  const transactions = new Map<string, Transaction>();
  const usedTokens = new Map<string, number>();

  function remove(key: string): void {
    const session = sessions.get(key);
    sessions.delete(key);
    session?.abort.abort();
  }

  function sweep(): void {
    const now = clock();
    for (const [key, session] of sessions) if (session.expiresAt <= now) remove(key);
    for (const [key, login] of transactions) if (login.expiresAt <= now) transactions.delete(key);
    for (const [key, expiry] of usedTokens) if (expiry <= now) usedTokens.delete(key);
  }

  let closed = false;
  function teardown() {
    closed = true;
    for (const key of sessions.keys()) remove(key);
    transactions.clear();
    usedTokens.clear();
  }

  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, async (request, response) => {
    const method = request.method ?? "";
    let locale: Locale = "bg";
    let requestSession: Session | undefined;
    let sessionKey: string | undefined;
    let responseCookies: string[] = [];
    const html = (status: number, page: Omit<Parameters<typeof renderPage>[0], "config" | "locale">) =>
      send(response, status, renderPage({ config, locale, ...page }), "text/html; charset=utf-8",
        responseCookies.length ? { "set-cookie": responseCookies } : {});
    const redirect = (location: string) => send(response, 303, "", "text/plain; charset=utf-8", {
      location, ...(responseCookies.length ? { "set-cookie": responseCookies } : {}),
    });
    const sessionView = (session: Session) => ({
      csrf: session.csrf, roles: session.identity.roles, remaining: Math.max(0, session.expiresAt - clock()),
    });
    function assertCurrent(session: Session) {
      if (session.expiresAt <= clock()) {
        remove(sessionKey!);
        throw new Refusal(session.expiryReason, 401);
      }
      if (session.abort.signal.aborted) throw new Refusal("SESSION_REFUSED", 401);
    }

    try {
      const raw = request.url ?? "";
      if (request.headers.host !== host || !raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) {
        throw new Refusal("ROUTE_REFUSED", 404);
      }
      if (closed) throw new Refusal("BACKEND_UNAVAILABLE", 503);
      const url = new URL(raw, config.origin);
      const { pathname, searchParams } = url;
      locale = searchParams.get("lang") === "en" ? "en" : "bg";
      const localUrl = () => `${config.path}?lang=${locale}`;
      if (pathname === "/health" && method === "GET") {
        send(response, 200, '{"available":true}', "application/json");
        return;
      }
      if (pathname === "/" && method === "GET") return redirect(localUrl());
      if (pathname === `${config.path}/style.css` && method === "GET") {
        send(response, 200, CSS, "text/css; charset=utf-8");
        return;
      }
      if (pathname === `${config.path}/session.js` && method === "GET") {
        send(response, 200, CLIENT, "text/javascript; charset=utf-8");
        return;
      }

      sessionKey = cookie(request, config.cookie);
      // A foreign module credential must never turn into a successful anonymous request.
      if ((request.headers.cookie ?? "").split(";").some(pair => {
        const name = pair.trim().split("=")[0];
        return name.startsWith("__Host-operator-") && name !== config.cookie && name !== loginCookie;
      })) throw new Refusal("MODULE_BINDING_REJECTED");
      // Browser routes authenticate solely with the module's own opaque session cookie.
      if (request.headers.authorization !== undefined) throw new Refusal("MODULE_BINDING_REJECTED");

      if (pathname === `${config.path}/login` && method === "GET") {
        sweep();
        if (transactions.size >= MAX_AUTH_RECORDS) throw new Refusal("IAM_UNAVAILABLE", 503);
        const previous = cookie(request, loginCookie);
        if (previous) transactions.delete(previous);
        const login = {
          state: randomId(), nonce: randomId(), verifier: randomId(), expiresAt: clock() + LOGIN_TTL,
          locale, priorSession: sessionKey && sessions.has(sessionKey) ? sessionKey : undefined,
        };
        const location = oidc.authorization(login);
        transactions.set(login.state, login);
        responseCookies = [setCookie(loginCookie, login.state, LOGIN_TTL, "Lax")];
        return redirect(location);
      }
      if (pathname === `${config.path}/callback` && method === "GET") {
        const state = searchParams.get("state");
        const loginKey = cookie(request, loginCookie);
        const login = loginKey === undefined ? undefined : transactions.get(loginKey);
        responseCookies = [setCookie(loginCookie, "", 0, "Lax")];
        if (login) transactions.delete(loginKey!);
        if (!login || state !== loginKey || searchParams.getAll("state").length !== 1) {
          throw new Refusal("LOGIN_REFUSED", 401);
        }
        locale = login.locale;
        if (login.expiresAt <= clock()) throw new Refusal("LOGIN_REFUSED", 401);
        const code = searchParams.get("code");
        if (!code || searchParams.getAll("code").length !== 1 || code.length > 2_048 || searchParams.has("error")) {
          throw new Refusal("LOGIN_REFUSED", 401);
        }
        const result = await oidc.exchange(code, login);
        sweep();
        if (closed || sessions.size >= MAX_AUTH_RECORDS || usedTokens.size >= MAX_AUTH_RECORDS) {
          throw new Refusal("IAM_UNAVAILABLE", 503);
        }
        if (login.priorSession && !sessions.has(login.priorSession)) throw new Refusal("LOGIN_REFUSED", 401);
        if (usedTokens.has(result.replayId)) throw new Refusal("TOKEN_REPLAYED", 401);
        const expiresAt = Math.min(result.identity.expiresAt, clock() + SESSION_TTL);
        const ttl = expiresAt - clock();
        if (ttl <= 0) throw new Refusal(result.identity.expiryReason, 401);
        if (sessionKey) remove(sessionKey);
        if (login.priorSession) remove(login.priorSession);
        const key = randomId();
        sessions.set(key, {
          identity: result.identity, csrf: randomId(), expiresAt, abort: new AbortController(),
          expiryReason: expiresAt < result.identity.expiresAt ? "SESSION_EXPIRED" : result.identity.expiryReason,
        });
        usedTokens.set(result.replayId, result.identity.expiresAt);
        responseCookies.push(setCookie(config.cookie, key, ttl));
        return redirect(localUrl());
      }

      requestSession = sessionKey === undefined ? undefined : sessions.get(sessionKey);
      if (requestSession !== undefined) assertCurrent(requestSession);
      sweep();
      if (sessionKey && !requestSession) throw new Refusal("SESSION_EXPIRED", 401);
      if (method === "GET" && pathname === config.path) {
        if (!requestSession) return html(200, { state: "signed-out" });
        const filter = parseFilter(searchParams, id);
        const tables = await backend.read(requestSession.identity, filter, requestSession.abort.signal);
        assertCurrent(requestSession);
        return html(200, {
          state: tables.some(table => table.rows.length) ? "populated" : "empty",
          session: sessionView(requestSession), tables, filter,
        });
      }
      const logout = method === "POST" && pathname === `${config.path}/logout`;
      if (requestSession?.identity.roles.includes("AUDITOR") && !["GET", "HEAD", "OPTIONS"].includes(method) && !logout) {
        throw new Refusal("AUDITOR_WRITE_DENIED");
      }
      if (!logout && (pathname !== `${config.path}/actions` || method !== "POST")) {
        throw new Refusal("ROUTE_REFUSED", 404);
      }
      if (!requestSession) throw new Refusal("SESSION_REFUSED", 401);
      if (request.headers.origin !== config.origin) throw new Refusal("ORIGIN_REFUSED");
      const fields = await form(request);
      assertCurrent(requestSession);
      if (!validCsrf(requestSession.csrf, fields)) throw new Refusal("CSRF_REFUSED");
      if (logout) {
        if (fields.size !== 1) throw new Refusal("INVALID_INPUT", 400);
        remove(sessionKey!);
        const pending = cookie(request, loginCookie);
        if (pending) transactions.delete(pending);
        if (request.socket.writable) {
          responseCookies = [setCookie(config.cookie, "", 0), setCookie(loginCookie, "", 0, "Lax")];
          send(response, 200, renderPage({ config, locale, state: "signed-out", code: "SIGNED_OUT" }),
            "text/html; charset=utf-8", { "set-cookie": responseCookies, "clear-site-data": '"cache", "storage"' });
        }
        return;
      }
      const command = parseCommand(fields, id, requestSession.identity.roles);
      const receipt = await backend.submit(requestSession.identity, command, requestSession.abort.signal);
      assertCurrent(requestSession);
      const status = { COMMITTED: 200, PENDING: 202, FAILED: 409 }[receipt.state];
      return html(status, { state: receipt.state === "FAILED" ? "refused" : "populated", session: sessionView(requestSession), receipt });
    } catch (error) {
      const failure = error instanceof Refusal ? error : new Refusal("BACKEND_UNAVAILABLE", 503);
      const expired = ["SESSION_EXPIRED", "MFA_EXPIRED", "MFA_STALE"].includes(failure.code);
      const current = requestSession && !requestSession.abort.signal.aborted && requestSession.expiresAt > clock();
      if ((!current && sessionKey && failure.status === 401) || (expired && sessionKey)) {
        responseCookies.push(setCookie(config.cookie, "", 0));
      }
      const state: ViewState = expired ? "expired" : failure.status >= 500 ? "error" : "refused";
      if (request.headers.accept === "application/json") {
        return send(response, failure.status, JSON.stringify({ error: failure.code }), "application/json",
          responseCookies.length ? { "set-cookie": responseCookies } : {});
      }
      return html(failure.status, { state, code: failure.code, session: current ? sessionView(requestSession!) : undefined });
    }
  });
  const timer = setInterval(sweep, 1_000).unref();
  server.on("close", () => { clearInterval(timer); teardown(); });
  return { server, teardown };
}

if (import.meta.main) {
  const { OPERATOR_MODULE, OPERATOR_ISSUER, OPERATOR_BACKEND_ORIGIN, OPERATOR_PORT } = process.env;
  if (!OPERATOR_MODULE || !Object.hasOwn(MODULES, OPERATOR_MODULE) || !OPERATOR_ISSUER || !OPERATOR_BACKEND_ORIGIN) {
    throw new Error("OPERATOR_MODULE_ISSUER_AND_BACKEND_REQUIRED");
  }
  const id = OPERATOR_MODULE as Module;
  if (!OPERATOR_ISSUER.startsWith("https://") || !OPERATOR_BACKEND_ORIGIN.startsWith("https://") ||
      process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") throw new Error("SECURE_TRANSPORT_REQUIRED");
  const port = Number(OPERATOR_PORT ?? 8080);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) throw new Error("OPERATOR_PORT_INVALID");
  const { server, teardown } = createOperatorServer(id,
    new Keycloak(OPERATOR_ISSUER, moduleConfig(id), nowInSeconds), new ModuleBackend(id, OPERATOR_BACKEND_ORIGIN));
  server.listen(port, "0.0.0.0");
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.once(signal, () => {
      teardown();
      server.close();
      server.closeAllConnections();
    });
  }
}
