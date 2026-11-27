import { createHash, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify } from "node:crypto";
import { createServer } from "node:http";
import { moduleIdentity } from "../../apps/operator-portal/src/oidc.ts";
import { MODULES, MFA_ACR, moduleConfig } from "../../apps/operator-portal/src/profile.ts";
import { requireExactStartRequest } from "../../packages/rp-sdk/src/index.ts";

export const HOST = "127.0.0.1";
export const MODULE_IDS = Object.keys(MODULES);
export const ISSUER = "https://demo-identity.bg-open-wallet.test/realms/operators";
const OIDC_PATH = new URL(ISSUER).pathname + "/protocol/openid-connect";
export const SYNTHETIC = "SYNTHETIC TEST / NOT CERTIFIED";
export const opaque = (bytes = 32) => randomBytes(bytes).toString("base64url");
export const seconds = () => Math.floor(Date.now() / 1000);
export const operatorOrigin = (id, port) => `http://${id}.localhost:${port}`;
export const backendOrigin = (id) => `https://${id}.demo-operator.bg-open-wallet.test`;

export const ACCOUNTS = Object.freeze({
  maker: ["MAKER"],
  checker: ["CHECKER"],
  "key-custodian": ["KEY_CUSTODIAN"],
  auditor: ["AUDITOR"],
  registrar: ["REGISTRAR", "MAKER"],
  "registrar-checker": ["REGISTRAR", "CHECKER"],
  "registrar-only": ["REGISTRAR"],
});

const READ_MODELS = {
  audit: { events: [{ hopId: "hop_0123456789abcdef0123456789abcdef",
    occurredAt: "2026-01-01T00:00:00Z", event: "ACCESS_CHECKED", outcome: "ALLOWED" }] },
  "rp-registrar": { relyingParties: [{ reference: "RP-SYNTHETIC", version: 1, status: "REGISTERED",
    admission: "ADMITTED" }], changes: [] },
  "provider-registrar": { providers: [{ reference: "PROVIDER-SYNTHETIC", version: 1, category: "DEMO_ISSUER",
    status: "REGISTERED", transport: "NOT_ELIGIBLE", publication: "PUBLISHED" }], catalogue: [], changes: [] },
  incident: { incidents: [{ reference: "INCIDENT-SYNTHETIC", version: 1, finding: "CONFIRMED",
    assessment: "AFFECTED", decision: "DECISION_PENDING", approval: "PENDING", execution: "PENDING",
    dispatch: "NOT_SENT", deadline: "2099-01-01T00:00:00Z" }], changes: [] },
  approval: { changes: [{ reference: "APPROVAL-SYNTHETIC", version: 1, action: "REQUEST_RELEASE",
    purpose: "SYNTHETIC_RELEASE", changeDigest: "a".repeat(64), expiresAt: "2099-01-01T00:00:00Z",
    state: "PENDING" }] },
};

export function reply(response, status, body, headers = {}) {
  response.writeHead(status, { "cache-control": "no-store",
    ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers });
  response.end(typeof body === "string" ? body : JSON.stringify(body));
}

function refuse(response, status, error) {
  reply(response, status, { error });
}

async function read(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 16_384) throw new Error("Request exceeded fixture limit");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const decode = (value) => JSON.parse(Buffer.from(value, "base64url").toString("utf8"));

function signingKey(alg, pair) {
  const jwk = { ...pair.publicKey.export({ format: "jwk" }), kid: `demo-${alg}`, alg, use: "sig" };
  const parameters = (key) => alg === "ES256" ? { key, dsaEncoding: "ieee-p1363" } : key;
  return {
    jwk,
    token(claims, headerAlg = alg, corrupt = false) {
      const input = `${encode({ alg: headerAlg, kid: jwk.kid })}.${encode(claims)}`;
      const signature = sign("sha256", Buffer.from(input), parameters(pair.privateKey));
      if (corrupt) signature[0] ^= 1;
      return `${input}.${signature.toString("base64url")}`;
    },
    claims(token) {
      const [header, body, signature, extra] = token.split(".");
      if (extra !== undefined || decode(header).alg !== alg || decode(header).kid !== jwk.kid ||
          !verify("sha256", Buffer.from(`${header}.${body}`), parameters(pair.publicKey), Buffer.from(signature, "base64url"))) {
        throw new Error("Invalid fixture token");
      }
      return decode(body);
    },
  };
}

export function createOperatorPeers({ smoke }) {
  const keys = {
    ES256: signingKey("ES256", generateKeyPairSync("ec", { namedCurve: "prime256v1" })),
    RS256: signingKey("RS256", generateKeyPairSync("rsa", { modulusLength: 2048 })),
  };
  const codes = new Map();
  const configs = Object.fromEntries(MODULE_IDS.map((id) => [moduleConfig(id).audience, moduleConfig(id)]));

  function authorize(url, response, port) {
    const params = url.searchParams;
    const config = Object.hasOwn(configs, params.get("client_id")) ? configs[params.get("client_id")] : undefined;
    const validOpaque = (name) => /^[\w-]{43}$/.test(params.get(name) ?? "");
    if (!config || params.get("redirect_uri") !== `${config.origin}${config.path}/callback` ||
        params.get("scope") !== `openid ${config.scope}` || params.get("response_type") !== "code" ||
        params.get("code_challenge_method") !== "S256" || params.get("acr_values") !== MFA_ACR ||
        !validOpaque("code_challenge") || !validOpaque("state") || !validOpaque("nonce")) {
      return refuse(response, 400, "INVALID_FIXTURE_AUTHORIZATION");
    }
    const account = params.get("account");
    if (account === null) {
      const locale = params.get("kc_locale") === "en" ? "en" : "bg";
      const title = locale === "en" ? "Choose a synthetic account" : "Изберете тестов профил";
      const links = Object.entries(ACCOUNTS).map(([name, roles]) => {
        const query = new URLSearchParams(params);
        query.set("account", name);
        return `<li><a href="/oidc/auth?${query.toString().replaceAll("&", "&amp;")}">${name} (${roles.join(", ")})</a></li>`;
      }).join("");
      return reply(response, 200, `<!doctype html><html lang="${locale}"><meta charset="utf-8"><title>${title}</title><h1>${title}</h1><p lang="en">${SYNTHETIC}</p><ul>${links}</ul></html>`, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        "referrer-policy": "no-referrer",
      });
    }
    const variant = params.get("fixture") ?? "ES256";
    if (!Object.hasOwn(ACCOUNTS, account) ||
        !(variant === "ES256" || smoke && ["RS256", "unsupported", "bad-signature", "wrong-audience"].includes(variant))) {
      return refuse(response, 400, "INVALID_FIXTURE_ACCOUNT");
    }
    const now = seconds();
    for (const [code, entry] of codes) if (entry.exp <= now) codes.delete(code);
    if (codes.size >= 1_000) return refuse(response, 503, "FIXTURE_BUSY");
    const code = opaque();
    codes.set(code, { config, account, variant, challenge: params.get("code_challenge"),
      nonce: params.get("nonce"), exp: now + 120 });
    const query = new URLSearchParams({ state: params.get("state"), code });
    reply(response, 303, undefined, { location: `${operatorOrigin(config.id, port)}${config.path}/callback?${query}` });
  }

  async function token(request, response) {
    const input = new URLSearchParams(await read(request));
    const code = input.get("code");
    const entry = codes.get(code);
    const now = seconds();
    if (!entry || entry.exp <= now || input.get("grant_type") !== "authorization_code" ||
        input.get("client_id") !== entry.config.audience ||
        input.get("redirect_uri") !== `${entry.config.origin}${entry.config.path}/callback` ||
        createHash("sha256").update(input.get("code_verifier") ?? "").digest("base64url") !== entry.challenge) {
      return refuse(response, 400, "INVALID_FIXTURE_GRANT");
    }
    codes.delete(code);
    const { config, account, nonce, variant } = entry;
    const common = { iss: ISSUER, sub: `demo-${account}`, iat: now, exp: now + 300,
      aud: config.audience, azp: config.audience };
    const access = { ...common, typ: "Bearer", jti: opaque(), auth_time: now, acr: MFA_ACR,
      scope: `openid ${config.scope}`, operator_permission: config.permission, operator_roles: ACCOUNTS[account],
      operator_mfa: { result: "VERIFIED", scope: config.scope, audience: config.audience,
        verified_at: now, expires_at: now + 240 } };
    const alg = variant === "RS256" ? "RS256" : "ES256";
    const signer = keys[alg];
    const id = { ...common, nonce, typ: "ID", aud: variant === "wrong-audience" ? "wrong-module" : common.aud };
    reply(response, 200, {
      id_token: signer.token(id),
      access_token: signer.token(access, variant === "unsupported" ? "HS256" : alg, variant === "bad-signature"),
    });
  }

  function operatorBackend(request, response, id, params) {
    const access = /^Bearer ([^.]+\.[^.]+\.[^.]+)$/.exec(request.headers.authorization ?? "")?.[1];
    try {
      const alg = decode(access.split(".")[0]).alg;
      if (!Object.hasOwn(keys, alg)) throw new Error("Invalid fixture algorithm");
      const claims = keys[alg].claims(access);
      if (claims.iss !== ISSUER || claims.typ !== "Bearer") throw new Error("Invalid fixture claims");
      moduleIdentity(claims, access, moduleConfig(id), seconds());
    } catch {
      return refuse(response, 403, "FIXTURE_ACCESS_REFUSED");
    }
    if (request.method !== "GET") return refuse(response, 503, "FIXTURE_READ_ONLY");
    const projection = id === "audit"
      ? { events: READ_MODELS.audit.events.filter((event) =>
        ["event", "outcome"].every((key) => !params.has(key) || params.get(key) === event[key])) }
      : READ_MODELS[id];
    reply(response, 200, projection);
  }

  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url, "http://localhost");
      if (request.method === "POST" && url.pathname === OIDC_PATH + "/token") return await token(request, response);
      if (request.method === "GET" && url.pathname === OIDC_PATH + "/certs") {
        return reply(response, 200, { keys: Object.values(keys).map((key) => key.jwk) });
      }
      const id = /^\/v1\/operator\/([a-z-]+)(?:\/changes)?$/.exec(url.pathname)?.[1];
      if (MODULE_IDS.includes(id)) return operatorBackend(request, response, id, url.searchParams);
      return refuse(response, 404, "ROUTE_NOT_FOUND");
    } catch {
      refuse(response, 400, "INVALID_FIXTURE_REQUEST");
    }
  });

  function transport(origin, loopback) {
    return (input, options) => {
      const url = new URL(input);
      if (url.origin !== origin) throw new Error("Demo peer origin refused");
      return fetch(loopback + url.pathname + url.search, options);
    };
  }

  return { server, transport, authorize, oidcPath: OIDC_PATH + "/auth" };
}

// A transport fixture for the real portal and RP SDK. It never validates a credential or emits a verdict.
export function createVerifierPeer({ runId, token }) {
  const sessions = new Map();
  const authorization = Buffer.from(`Bearer ${token}`);
  return createServer(async (request, response) => {
    const bearer = Buffer.from(request.headers.authorization ?? "");
    if (bearer.length !== authorization.length || !timingSafeEqual(bearer, authorization) ||
        request.headers["x-bgow-run"] !== runId) return refuse(response, 403, "RP_REVOKED");
    const path = /^\/v1\/presentations(?:\/([\w-]{43})(\/result)?)?$/.exec(request.url);
    if (!path) return refuse(response, 404, "ROUTE_NOT_FOUND");
    const [, id, result] = path;
    const now = Date.now();
    for (const [key, session] of sessions) if (Date.parse(session.expiresAt) <= now) sessions.delete(key);
    if (!id && request.method === "POST") {
      try {
        const input = JSON.parse(await read(request));
        requireExactStartRequest(input);
        if (sessions.size >= 1_000) return refuse(response, 503, "BACKEND_UNAVAILABLE");
        const requestId = opaque();
        const { channel } = input;
        const query = new URLSearchParams({ client_id: `x509_hash:${opaque()}`,
          request_uri: `https://egov-login.rp.bg-open-wallet.test/oid4vp/request/${requestId}` });
        const session = { requestId, channel, expiresAt: new Date(now + 300_000).toISOString(),
          engagement: channel === "ONLINE_OPENID4VP" ? `openid4vp://?${query}` : "" };
        sessions.set(requestId, session);
        return reply(response, 201, session);
      } catch {
        return refuse(response, 400, "MALFORMED_INPUT_REJECTED");
      }
    }
    const session = sessions.get(id);
    if (!session) return refuse(response, 404, "REQUEST_NOT_FOUND");
    if (result && request.method === "POST") return reply(response, 202);
    if (!result && request.method === "GET") return reply(response, 200, session);
    if (!result && request.method === "DELETE") {
      sessions.delete(id);
      return reply(response, 204);
    }
    refuse(response, 405, "METHOD_NOT_ALLOWED");
  });
}
