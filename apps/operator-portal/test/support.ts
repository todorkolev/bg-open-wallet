import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { request } from "node:http";
import { ModuleBackend } from "../src/backend.ts";
import { Keycloak, moduleIdentity } from "../src/oidc.ts";
import { MFA_ACR, moduleConfig, type Module, type Role } from "../src/profile.ts";
import { createOperatorServer } from "../src/server.ts";

export const EPOCH = 1_800_000_000;
export const STAMP = "2027-01-15T08:00:00Z";
export const HOP_ID = "hop_0123456789abcdef0123456789abcdef";
export const DIGEST = "a".repeat(64);
export const AUDIT_EVENT = {
  hopId: HOP_ID, occurredAt: STAMP, event: "ACCESS_CHECKED", outcome: "ALLOWED",
  subject: "private@example.test", payload: "sensitive payload", globalId: "global-request-canary",
};
export const EMPTY = {
  audit: { events: [] },
  "rp-registrar": { relyingParties: [], changes: [] },
  "provider-registrar": { providers: [], catalogue: [], changes: [] },
  incident: { incidents: [], changes: [] },
  approval: { changes: [] },
};
export const POPULATED = {
  audit: { events: [AUDIT_EVENT] },
  "rp-registrar": { relyingParties: [
    { reference: "RP-DEMO", version: 1, status: "REGISTERED", admission: "ADMITTED" },
  ], changes: [] },
  "provider-registrar": {
    providers: [{ reference: "P-DEMO", version: 1, category: "DEMO_ISSUER", status: "REGISTERED",
      transport: "NOT_ELIGIBLE", publication: "PUBLISHED" }],
    catalogue: [{ reference: "CAT-DEMO", version: 1, releaseDigest: DIGEST, snapshotDigest: DIGEST,
      provenance: "RELEASE_BOUND_PINNED_SYNTHETIC_FIXTURE", trust: "SYNTHETIC_ALLOWLISTED", qualification: "NOT_QUALIFIED" }],
    changes: [],
  },
  incident: { incidents: [{ reference: "INC-DEMO", version: 1, finding: "CONFIRMED", assessment: "AFFECTED",
    decision: "DECISION_PENDING", approval: "PENDING", execution: "PENDING", dispatch: "NOT_SENT", deadline: STAMP }], changes: [] },
  approval: { changes: [{ reference: "REL-DEMO", version: 1, action: "REQUEST_RELEASE", purpose: "SYNTHETIC_RELEASE",
    changeDigest: DIGEST, expiresAt: STAMP, state: "PENDING" }] },
};

const issuer = "https://keycloak.example.test/realms/operators";
const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...keys.publicKey.export({ format: "jwk" }), kid: "fixture-key", alg: "RS256", use: "sig" };
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

export function jwt(claims: object): string {
  const body = `${encode({ alg: "RS256", kid: jwk.kid })}.${encode(claims)}`;
  return `${body}.${sign("RSA-SHA256", Buffer.from(body), keys.privateKey).toString("base64url")}`;
}

export function claims(id: Module, roles: readonly Role[], now = EPOCH) {
  const config = moduleConfig(id);
  return {
    iss: issuer, sub: `synthetic-${roles.join("-")}`,
    jti: randomUUID(), aud: config.audience, azp: config.audience, typ: "Bearer",
    iat: now, exp: now + 900, auth_time: now - 1, acr: MFA_ACR,
    scope: `openid ${config.scope}`, operator_permission: config.permission, operator_roles: roles,
    operator_mfa: { result: "VERIFIED", scope: config.scope, audience: config.audience,
      verified_at: now - 1, expires_at: now + 240 },
  };
}

export const command = (csrf: string, action: string, reference: string, version: number, extra = {}) =>
  new URLSearchParams({ csrf, action, reference, version: String(version), approval: "a.b.c", ...extra }).toString();

export function csrf(html: string): string {
  const value = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
  assert.ok(value, "missing CSRF token");
  return value;
}

export async function harness(id: Module, initial: unknown = EMPTY[id]) {
  const config = moduleConfig(id);
  const clock = { now: EPOCH };
  const state = {
    tokenPatch: {} as Record<string, unknown>,
    idPatch: {} as Record<string, unknown>,
    corruptSignature: false,
    outage: false,
    rows: initial,
    checkedReads: 0,
    posts: [] as Record<string, unknown>[],
    post: (_value: Record<string, unknown>, _roles: readonly Role[]) =>
      Response.json({ state: "PENDING", reference: "CHANGE-123", reason: "APPROVAL_REQUIRED" }, { status: 202 }),
  };
  let nonce = "";
  let challenge = "";
  let roles: readonly Role[] = [];
  const oidcTransport: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith("/certs")) return Response.json({ keys: [jwk] });
    assert.ok(url.pathname.endsWith("/token"));
    const params = init?.body as URLSearchParams;
    assert.equal(params.get("grant_type"), "authorization_code");
    assert.equal(params.get("client_id"), config.audience);
    assert.equal(params.get("redirect_uri"), `${config.origin}${config.path}/callback`);
    assert.equal(createHash("sha256").update(params.get("code_verifier")!).digest("base64url"), challenge);
    const access = { ...claims(id, roles, clock.now), ...state.tokenPatch };
    const token = jwt(access);
    return Response.json({
      access_token: state.corruptSignature ? token.replace(/\.[^.]+$/, ".fake") : token,
      id_token: jwt({ ...claims(id, roles, clock.now), nonce, typ: "ID", ...state.idPatch }),
    });
  };

  const peerTransport: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const token = new Headers(init?.headers).get("authorization")!.slice(7);
    const [header, payload, signature] = token.split(".");
    assert.ok(verify("RSA-SHA256", Buffer.from(`${header}.${payload}`), keys.publicKey, Buffer.from(signature, "base64url")));
    const identity = moduleIdentity(JSON.parse(Buffer.from(payload, "base64url").toString()), token, config, clock.now);
    assert.equal(url.origin, `https://${id}.backend.example.test`);
    assert.equal(init?.redirect, "error");
    if (state.outage) return new Response(null, { status: 503 });
    if (init?.method === "POST") {
      assert.equal(url.pathname, `/v1/operator/${id}/changes`);
      const value = JSON.parse(String(init.body));
      state.posts.push(value);
      return state.post(value, identity.roles);
    }
    state.checkedReads++;
    assert.equal(url.pathname, `/v1/operator/${id}`);
    if (id === "audit") {
      const events = (state.rows as typeof POPULATED.audit).events.filter(event =>
        (!url.searchParams.has("event") || event.event === url.searchParams.get("event")) &&
        (!url.searchParams.has("outcome") || event.outcome === url.searchParams.get("outcome")));
      return Response.json({ events });
    }
    return Response.json(state.rows);
  };
  const peer = new ModuleBackend(id, `https://${id}.backend.example.test`, peerTransport, () => clock.now);
  const { server, teardown } = createOperatorServer(id, new Keycloak(issuer, config, () => clock.now, oidcTransport),
    peer, () => clock.now);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const { port } = address;

  function call(path = config.path, options: { method?: string; cookie?: string; body?: string; origin?: string; accept?: string;
    authorization?: string; host?: string } = {}) {
    return new Promise<{ status: number; headers: import("node:http").IncomingHttpHeaders; text: string }>((resolve, reject) => {
      const { method = "GET", cookie, body, origin, accept, authorization, host } = options;
      const outgoing = request({ host: "127.0.0.1", port, path, method, headers: {
        host: host ?? new URL(config.origin).host,
        ...(cookie ? { cookie } : {}), ...(origin ? { origin } : {}), ...(accept ? { accept } : {}),
        ...(authorization ? { authorization } : {}),
        ...(body ? { "content-type": "application/x-www-form-urlencoded", "content-length": Buffer.byteLength(body) } : {}),
      } }, response => {
        const chunks: Buffer[] = [];
        response.on("data", chunk => chunks.push(chunk));
        response.on("end", () => resolve({ status: response.statusCode!, headers: response.headers,
          text: Buffer.concat(chunks).toString() }));
      });
      outgoing.on("error", reject);
      outgoing.end(body);
    });
  }

  async function start(locale = "en", existing?: string) {
    const begin = await call(`${config.path}/login?lang=${locale}`, { cookie: existing });
    assert.equal(begin.status, 303);
    const redirect = new URL(begin.headers.location!);
    nonce = redirect.searchParams.get("nonce")!;
    challenge = redirect.searchParams.get("code_challenge")!;
    assert.equal(redirect.searchParams.get("code_challenge_method"), "S256");
    assert.equal(redirect.searchParams.get("acr_values"), MFA_ACR);
    assert.equal(redirect.searchParams.get("prompt"), "login");
    assert.equal(redirect.searchParams.get("kc_locale"), locale);
    assert.match(begin.headers["set-cookie"]![0], /HttpOnly; Secure; SameSite=Lax/);
    return { loginCookie: begin.headers["set-cookie"]![0].split(";")[0], state: redirect.searchParams.get("state")! };
  }

  async function finish(login: Awaited<ReturnType<typeof start>>, selected: readonly Role[], stateParam = login.state) {
    roles = selected;
    const callback = `${config.path}/callback?code=synthetic-auth-code&state=${stateParam}`;
    const response = await call(callback, { cookie: login.loginCookie });
    return { response, cookie: response.headers["set-cookie"]?.find(value => value.startsWith(`${config.cookie}=`))?.split(";")[0],
      callback };
  }

  return { config, clock, state, peer, call, start, finish, teardown,
    login: async (selected: readonly Role[], locale = "en") => finish(await start(locale), selected),
    close: () => new Promise<void>(resolve => { teardown(); server.close(() => resolve()); server.closeAllConnections(); }),
    data: (cookie: string, locale = "en") => call(`${config.path}?lang=${locale}`, { cookie }),
    apply: (cookie: string, body: string, origin = config.origin) => call(`${config.path}/actions?lang=en`, {
      cookie, body, origin, method: "POST",
    }),
  };
}
