import { createHash, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify } from "node:crypto";
import { createServer } from "node:https";

export const HOST = "127.0.0.1";
const modules = {
  audit: ["audit", "audit.read"],
  "rp-registrar": ["rp-registrar", "rp.lifecycle"],
  "provider-registrar": ["provider-registrar", "provider.lifecycle"],
  incident: ["incident-review", "incident.review"],
  approval: ["approval", "privileged.approval"],
};
export const MODULE_IDS = Object.keys(modules);
export const MODULE_COPY = Object.freeze({
  audit: {
    bg: { title: "Одитен преглед", description: "Преглед на одитните събития и резултатите от проверките за достъп." },
    en: { title: "Audit viewer", description: "Inspect audit events and access check outcomes." },
  },
  "rp-registrar": {
    bg: { title: "Регистър на доверяващите се страни", description: "Прегледайте статуса в регистъра и решението за допускане от проверяващата услуга." },
    en: { title: "Relying party registrar", description: "Inspect registry status and the admission decision from the verifier service." },
  },
  "provider-registrar": {
    bg: { title: "Регистър на доставчиците", description: "Прегледайте регистрацията, разписката за предаване и публикуването." },
    en: { title: "Provider registrar", description: "Review the registration, delivery receipt and publication." },
  },
  incident: {
    bg: { title: "Управление на инциденти", description: "Проследете констатациите, решенията, изпълнението и изпращането на уведомления." },
    en: { title: "Incident review", description: "Track findings, decisions, execution and dispatch." },
  },
  approval: {
    bg: { title: "Одобрения на привилегировани операции", description: "Проверете предложената промяна, целта и срока ѝ преди одобрение." },
    en: { title: "Privileged approvals", description: "Inspect the proposed change, purpose and expiry before approving." },
  },
});

const ACCOUNT_COPY = Object.freeze({
  maker: {
    bg: { label: "Инициатор", description: "Подготвя и подава заявки за промени." },
    en: { label: "Maker", description: "Prepares and submits change requests." },
  },
  checker: {
    bg: { label: "Проверяващ", description: "Преглежда и одобрява подадени промени." },
    en: { label: "Checker", description: "Reviews and approves submitted changes." },
  },
  "key-custodian": {
    bg: { label: "Пазител на ключове", description: "Участва в операции с ключове и одобрения." },
    en: { label: "Key custodian", description: "Handles privileged key operations and approvals." },
  },
  auditor: {
    bg: { label: "Одитор", description: "Само преглед на одитни събития." },
    en: { label: "Auditor", description: "Read-only access to audit events." },
  },
  registrar: {
    bg: { label: "Регистратор — инициатор", description: "Подава промени в регистрите." },
    en: { label: "Registrar maker", description: "Submits registry changes." },
  },
  "registrar-checker": {
    bg: { label: "Регистратор — проверяващ", description: "Одобрява промени в регистрите." },
    en: { label: "Registrar checker", description: "Approves registry changes." },
  },
  "registrar-only": {
    bg: { label: "Само регистратор", description: "Непълна комбинация от роли — за проверка на отказ." },
    en: { label: "Registrar only", description: "Incomplete role pair — tests access refusal." },
  },
});

const PICKER_STYLE = `
:root { color-scheme: light; font: 100%/1.6 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #15243b; background: #f5f7fc; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 54rem; padding: 1.25rem 1rem 2rem; }
header, main { border-radius: 1rem; padding: clamp(1.05rem, 3vw, 1.6rem); margin-bottom: 1rem; }
header { background: #13264a; color: #fff; border: 1px solid #0d1b36; }
header h1 { font-size: clamp(1.35rem, 3.8vw, 1.85rem); margin: 0 0 .35rem; line-height: 1.2; color: #fff; }
header p { margin: 0; color: #dce8ff; }
main { background: #fff; border: 1px solid #cbd5e6; box-shadow: 0 8px 24px rgba(19, 38, 74, .06); }
h2 { font-size: 1.15rem; margin: 1.25rem 0 .65rem; color: #13264a; }
section:first-of-type h2 { margin-top: 0; }
.module-box { padding: .85rem 1rem; border-radius: .75rem; background: #f8fafe; border: 1px solid #cbd5e6; margin-bottom: 1.15rem; }
.module-box p { margin: .25rem 0 0; color: #455470; }
ul { list-style: none; padding: 0; margin: 0; display: grid; gap: .65rem; }
li a { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .4rem 1rem; padding: .85rem 1rem; border-radius: .75rem; border: 1px solid #cbd5e6; background: #f8fafe; color: #15243b; text-decoration: none; }
li a:hover { background: #dce8ff; border-color: #234477; }
.account-main { display: flex; flex-direction: column; gap: .15rem; }
.account-name { font-weight: 700; color: #234477; }
.account-desc { font-size: .92rem; color: #455470; }
.badge { display: inline-block; padding: .18rem .65rem; border-radius: 999px; font-size: .82rem; font-weight: 650; }
.badge-allowed { background: #d8f0e7; color: #123e33; }
.badge-refused { background: #fde8e8; color: #7f1d1d; }
.back-link { display: inline-flex; align-items: center; min-height: 2.75rem; padding: 0 .95rem; margin-top: 1.25rem; border: 1px solid #234477; border-radius: .6rem; background: #fff; color: #234477; font-weight: 650; text-decoration: none; }
.back-link:hover { background: #dce8ff; color: #132b52; }
:focus-visible { outline: .2rem solid #1d6fa5; outline-offset: .2rem; }
`;
const PICKER_CSP = `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'sha256-${createHash("sha256").update(PICKER_STYLE).digest("base64")}'`;

function moduleAllowsRoles(id, roles) {
  const set = new Set(roles);
  if (set.has("AUDITOR")) return id === "audit" && set.size === 1;
  if (id === "audit" || (set.has("MAKER") && set.has("CHECKER"))) return false;
  if (set.has("KEY_CUSTODIAN")) return id === "approval" && set.size === 1;
  if (id === "rp-registrar" || id === "provider-registrar") {
    return set.has("REGISTRAR") && (set.has("MAKER") || set.has("CHECKER"));
  }
  return set.size === 1 && (set.has("MAKER") || set.has("CHECKER"));
}
const MFA_ACR = "urn:bg-open-wallet:synthetic:phishing-resistant";
const REALM = "/realms/operators";
const OIDC_PATH = REALM + "/protocol/openid-connect";

export function moduleConfig(id) {
  const [hostLabel, permission] = modules[id];
  return {
    id, origin: `https://${hostLabel}.operator.bg-open-wallet.test`,
    path: `/modules/${id}`, api: `/api/modules/${id}`, auth: `/auth/${id}`,
    audience: `app-operator-${id}`, scope: `operator:${id}`, permission, cookie: `__Host-operator-${id}`,
  };
}

export const SYNTHETIC = "SYNTHETIC TEST / NOT CERTIFIED";
export const opaque = (bytes = 32) => randomBytes(bytes).toString("base64url");
export const seconds = () => Math.floor(Date.now() / 1000);
export const operatorOrigin = (id, port) => `http://${id}.localhost:${port}`;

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
  response.writeHead(status, {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    ...(body === undefined ? {} : { "content-type": "application/json" }),
    ...headers,
  });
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

export function createOperatorPeers({ smoke, tls, writable = false }) {
  const state = { empty: false, outage: false, ttl: 240, submitted: null };
  const origin = () => `https://${HOST}:${server.address().port}`;
  const issuer = () => origin() + REALM;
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
    if (!config || params.get("redirect_uri") !== `${config.origin}${config.auth}/callback` ||
        params.get("scope") !== `openid ${config.scope}` || params.get("response_type") !== "code" ||
        params.get("code_challenge_method") !== "S256" || params.get("acr_values") !== MFA_ACR ||
        !validOpaque("code_challenge") || !validOpaque("state") || !validOpaque("nonce")) {
      return refuse(response, 400, "INVALID_FIXTURE_AUTHORIZATION");
    }
    const account = params.get("account");
    if (account === null) {
      const locale = params.get("kc_locale") === "en" ? "en" : "bg";
      const title = locale === "en" ? "Choose a synthetic account" : "Изберете тестов профил";
      const mod = MODULE_COPY[config.id][locale];
      const heading = locale === "en" ? `Signing in to: ${mod.title}` : `Вход в модул: ${mod.title}`;
      const allowedHeading = locale === "en" ? "Authorized accounts for this module" : "Оторизирани профили за този модул";
      const refusedHeading = locale === "en" ? "Refusal test accounts" : "Профили за проверка на отказ";
      const allowedBadge = locale === "en" ? "Authorized" : "Разрешен";
      const refusedBadge = locale === "en" ? "Expected refusal" : "Очакван отказ";
      const cancelLabel = locale === "en" ? "Cancel and return to module" : "Отказ и връщане към модула";
      const renderAccount = ([name, roles], allowed) => {
        const query = new URLSearchParams(params);
        query.set("account", name);
        const info = ACCOUNT_COPY[name][locale];
        const badgeClass = allowed ? "badge badge-allowed" : "badge badge-refused";
        const badgeText = allowed ? allowedBadge : refusedBadge;
        return `<li><a href="/oidc/auth?${query.toString().replaceAll("&", "&amp;")}"><span class="account-main"><span class="account-name">${info.label} (${roles.join(", ")})</span><span class="account-desc">${info.description}</span></span><span class="${badgeClass}">${badgeText}</span></a></li>`;
      };
      const entries = Object.entries(ACCOUNTS);
      const allowedLinks = entries.filter(([, roles]) => moduleAllowsRoles(config.id, roles)).map((entry) => renderAccount(entry, true)).join("");
      const refusedLinks = entries.filter(([, roles]) => !moduleAllowsRoles(config.id, roles)).map((entry) => renderAccount(entry, false)).join("");
      const backHref = `${operatorOrigin(config.id, port)}${config.path}?lang=${locale}`;
      return reply(response, 200, `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><style>${PICKER_STYLE}</style></head><body><header><h1>${title}</h1><p>${heading}</p></header><main><div class="module-box"><strong>${mod.title}</strong><p>${mod.description}</p></div><section aria-labelledby="allowed-accounts"><h2 id="allowed-accounts">${allowedHeading}</h2><ul>${allowedLinks}</ul></section><section aria-labelledby="refused-accounts"><h2 id="refused-accounts">${refusedHeading}</h2><ul>${refusedLinks}</ul></section><a class="back-link" href="${backHref}">${cancelLabel}</a></main></body></html>`, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": PICKER_CSP,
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
    reply(response, 303, undefined, { location: `${operatorOrigin(config.id, port)}${config.auth}/callback?${query}` });
  }

  async function token(request, response) {
    const input = new URLSearchParams(await read(request));
    const code = input.get("code");
    const entry = code ? codes.get(code) : undefined;
    if (entry) codes.delete(code);
    const now = seconds();
    const verifier = input.get("code_verifier") ?? "";
    const validVerifier = /^[A-Za-z0-9._~-]{43,128}$/.test(verifier);
    const computedChallenge = createHash("sha256").update(verifier).digest();
    const expectedChallenge = Buffer.from(entry?.challenge ?? "", "base64url");
    const challengeMatches = validVerifier && computedChallenge.length === expectedChallenge.length &&
      timingSafeEqual(computedChallenge, expectedChallenge);
    if (!entry || entry.exp <= now || input.get("grant_type") !== "authorization_code" ||
      input.get("client_id") !== entry.config.audience ||
      input.get("redirect_uri") !== `${entry.config.origin}${entry.config.auth}/callback` ||
      !challengeMatches) {
      return refuse(response, 400, "INVALID_FIXTURE_GRANT");
    }
    const { config, account, nonce, variant } = entry;
    const common = { iss: issuer(), sub: `demo-${account}`, iat: now, exp: now + 300,
      aud: config.audience, azp: config.audience };
    const access = { ...common, typ: "Bearer", jti: opaque(), auth_time: now, acr: MFA_ACR,
      scope: `openid ${config.scope}`, operator_permission: config.permission, operator_roles: ACCOUNTS[account],
      operator_mfa: { result: "VERIFIED", scope: config.scope, audience: config.audience,
        verified_at: now, expires_at: now + state.ttl } };
    const alg = variant === "RS256" ? "RS256" : "ES256";
    const signer = keys[alg];
    const id = { ...common, nonce, typ: "ID", aud: variant === "wrong-audience" ? "wrong-module" : common.aud };
    reply(response, 200, {
      id_token: signer.token(id),
      access_token: signer.token(access, variant === "unsupported" ? "HS256" : alg, variant === "bad-signature"),
    });
  }

  async function operatorBackend(request, response, id, params) {
    const access = /^Bearer ([^.]+\.[^.]+\.[^.]+)$/.exec(request.headers.authorization ?? "")?.[1];
    try {
      const alg = decode(access.split(".")[0]).alg;
      if (!Object.hasOwn(keys, alg)) throw new Error("Invalid fixture algorithm");
      const claims = keys[alg].claims(access);
      if (claims.iss !== issuer() || claims.typ !== "Bearer") throw new Error("Invalid fixture claims");
      const config = moduleConfig(id);
      if (claims.aud !== config.audience || claims.scope !== `openid ${config.scope}` ||
          claims.operator_permission !== config.permission || seconds() >= claims.exp ||
          seconds() >= claims.operator_mfa.expires_at) throw new Error("Invalid fixture binding");
    } catch {
      return refuse(response, 403, "FIXTURE_ACCESS_REFUSED");
    }
    if (state.outage) return refuse(response, 503, "FIXTURE_UNAVAILABLE");
    if (request.method !== "GET") {
      if (!writable || id !== "rp-registrar" || request.method !== "POST") return refuse(response, 503, "FIXTURE_READ_ONLY");
      state.submitted = JSON.parse(await read(request));
      return reply(response, 202, { state: "PENDING", reference: "CHANGE-SECOND", reason: "UNRECOGNIZED_RECEIPT_REASON" });
    }
    if (state.empty) return reply(response, 200, Object.fromEntries(Object.keys(READ_MODELS[id]).map(key => [key, []])));
    if (writable && id === "rp-registrar") return reply(response, 200, { relyingParties: [
      { reference: "RP-FIRST", version: 4, status: "REGISTERED", admission: "ADMITTED" },
      { reference: "RP-SECOND", version: 7, status: "REGISTERED", admission: "ADMITTED" },
    ], changes: [] });
    const projection = id === "audit"
      ? { events: READ_MODELS.audit.events.filter((event) =>
        ["event", "outcome"].every((key) => !params.has(key) || params.get(key) === event[key])) }
      : READ_MODELS[id];
    reply(response, 200, projection);
  }

  const server = createServer({ ...tls, requestTimeout: 15_000, headersTimeout: 10_000 }, async (request, response) => {
    try {
      const url = new URL(request.url, "http://localhost");
      if (request.method === "POST" && url.pathname === OIDC_PATH + "/token") return await token(request, response);
      if (request.method === "GET" && url.pathname === OIDC_PATH + "/certs") {
        return reply(response, 200, { keys: Object.values(keys).map((key) => key.jwk) });
      }
      const id = /^\/v1\/operator\/([a-z-]+)(?:\/changes)?$/.exec(url.pathname)?.[1];
      if (MODULE_IDS.includes(id)) return await operatorBackend(request, response, id, url.searchParams);
      return refuse(response, 404, "ROUTE_NOT_FOUND");
    } catch {
      refuse(response, 400, "INVALID_FIXTURE_REQUEST");
    }
  });

  return { server, state, origin, issuer, authorize, oidcPath: OIDC_PATH + "/auth" };
}
