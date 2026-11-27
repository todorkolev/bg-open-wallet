import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { request } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { READ_ACTION, SINK, TEMPLATE } from "../../packages/testkit/demo/mailbox.mjs";
import { fixtureRequest, PROFILE, TRANSACTIONS } from "../../packages/testkit/demo/payment.mjs";
import { canonicalize } from "../../packages/testkit/onboarding/oracle/evaluator/jcs.mjs";
import { selfcarePages } from "../../integration/accessibility/portal-http.mjs";
import { HOST, moduleConfig, MODULE_IDS, opaque, operatorOrigin } from "./local-peers.mjs";

const LANGUAGES = ["bg", "en"];
function exchange(url, { method = "GET", headers = {}, body, signal }) {
  // The real Host header selects the virtual host while the connection stays on 127.0.0.1.
  assert.ok(url.protocol === "http:" && (url.hostname === HOST || url.hostname.endsWith(".localhost")));
  return new Promise((resolve, reject) => {
    const outgoing = request({ hostname: HOST, port: url.port, path: url.pathname + url.search,
      method, headers: { host: url.host, ...headers }, signal, timeout: 6_000 }, (response) => {
      let text = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { text += chunk; });
      response.on("error", reject);
      response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, text }));
    });
    outgoing.on("error", reject);
    outgoing.on("timeout", () => outgoing.destroy(new Error("HTTP request timed out")));
    outgoing.end(body);
  });
}

function status(response, expected) {
  assert.equal(response.status, expected, `HTTP ${response.status}, expected ${expected}`);
  assert.match(response.headers["cache-control"], /^no-store(?:, private)?$/);
}

function json(response, expected) {
  status(response, expected);
  assert.match(response.headers["content-type"], /^application\/json/);
  return JSON.parse(response.text);
}

function page(response, lang, heading, expected = 200) {
  status(response, expected);
  assert.match(response.headers["content-type"], /^text\/html/);
  assert.match(response.text, new RegExp(`<html lang="${lang}"`));
  assert.ok(response.text.includes(heading), `Missing localized content: ${heading}`);
  assert.doesNotMatch(response.text, /SYNTHETIC TEST \/ NOT CERTIFIED|САМО ЗА СИНТЕТИЧНИ ТЕСТОВЕ/);
  assert.doesNotMatch(response.text, /(?:eudi[-_ ]wallet[-_ ]?)?trust[-_ ]*mark|<img\b[^>]*\b(?:badge|logo)/iu,
    "Unexpected trust mark or badge");
  const directives = (response.headers["content-security-policy"] ?? "").split(";")
    .map((line) => line.trim().split(/\s+/)).filter(([name]) => name)
    .map(([name, ...values]) => [name, values]);
  const csp = new Map(directives);
  assert.equal(csp.size, directives.length, "Duplicate CSP directive");
  for (const name of csp.keys()) {
    assert.ok(["default-src", "frame-ancestors", "base-uri", "form-action",
      "script-src", "style-src", "connect-src"].includes(name), `Unexpected CSP directive: ${name}`);
  }
  for (const directive of ["default-src", "frame-ancestors", "base-uri"]) {
    assert.deepEqual(csp.get(directive), ["'none'"], directive);
  }
  assert.deepEqual(csp.get("form-action"), ["'self'"]);
  for (const directive of ["script-src", "style-src", "connect-src"]) {
    const allowed = directive === "style-src"
      ? /^(?:'self'|'unsafe-inline'|'sha256-[A-Za-z0-9+/=]+')$/
      : /^(?:'self'|'sha256-[A-Za-z0-9+/=]+')$/;
    for (const value of csp.get(directive) ?? []) assert.match(value, allowed, directive);
  }
}

function field(html, name) {
  const value = new RegExp(`name="${name}" value="([^"]+)"`).exec(html)?.[1];
  assert.ok(value, `Missing form field ${name}`);
  return value;
}

function cookie(response, name) {
  const value = response.headers["set-cookie"]?.find((entry) => entry.startsWith(name + "="));
  assert.ok(value, `Missing cookie ${name}`);
  assert.match(value, /; Secure(?:;|$)/i);
  assert.match(value, /; HttpOnly(?:;|$)/i);
  return value.split(";")[0];
}

function outcomes(html, wallet, psp, payment) {
  for (const [scope, value] of Object.entries({ wallet, psp, payment })) {
    assert.ok(html.includes(`id="${scope}-outcome" data-outcome="${value}"`), `Unexpected ${scope} outcome`);
  }
}

export async function smokeStack({ origins, operatorPort, mailboxKey, signal }) {
  const results = [];
  const run = async (surface, check, exercise) => {
    signal.throwIfAborted();
    try {
      await exercise();
      results.push({ surface, check, result: "PASS" });
    } catch (error) {
      signal.throwIfAborted();
      const detail = error instanceof assert.AssertionError ? error.message.split("\n")[0] : error.message;
      results.push({ surface, check, result: "FAIL", detail });
    }
  };
  const call = (origin, path, options) => exchange(new URL(path, origin), { ...options, signal });
  const postJson = (origin, path, body, headers = {}) => call(origin, path, {
    method: "POST", body: canonicalize(body), headers: { "content-type": "application/json", ...headers },
  });
  const postForm = (origin, path, body, headers = {}) => call(origin, path, {
    method: "POST", body: new URLSearchParams(body).toString(),
    headers: { origin, "content-type": "application/x-www-form-urlencoded", ...headers },
  });
  const moduleURL = (id) => operatorOrigin(id, operatorPort);

  for (const [index, lang] of LANGUAGES.entries()) {
    await run("Verifier", `${lang.toUpperCase()} static shell and safety headers`, async () => {
      await staticPage(origins.verifier, `/?lang=${lang}`, "auth/portal/session");
    });
    await run("Operator", `${lang.toUpperCase()} all five module shells and safety headers`, async () => {
      for (const id of MODULE_IDS) {
        await staticPage(moduleURL(id), `${moduleConfig(id).path}?lang=${lang}`, "sign-in-button");
      }
    });
    await run("Self-care", `${lang.toUpperCase()} all six screens and safety headers`, async () => {
      for (const path of selfcarePages) await staticPage(origins.selfcare, `${path}?lang=${lang}`, "/auth/selfcare/");
    });
    await run("Mailbox", `${lang.toUpperCase()} viewer page and safety headers`, async () => {
      page(await call(origins.mailbox, `/?lang=${lang}`), lang, ["Пощенска кутия", "Mailbox"][index]);
    });
    await run("PSP", `${lang.toUpperCase()} demo page and safety headers`, async () => {
      page(await call(origins.payment, `/?lang=${lang}`), lang,
        ["Потвърждение на платежна операция", "Payment authorization"][index]);
    });
  }

  async function staticPage(base, path, marker) {
    const document = await call(base, path);
    status(document, 200);
    assert.match(document.headers["content-type"], /^text\/html/);
    assert.match(document.headers["content-security-policy"], /script-src 'self'/);
    assert.match(document.headers["content-security-policy"], /frame-ancestors 'none'/);
    assert.match(document.text, /<main(?: |>|\n)/);
    assert.doesNotMatch(document.text, /SYNTHETIC TEST \/ NOT CERTIFIED|trust[-_ ]*mark/i);
    const script = await call(base, "/app.js");
    assert.equal(script.status, 200);
    assert.ok(script.text.includes(marker));
    assert.ok(script.text.includes("Български") || script.text.includes("Сесията"));
  }

  const requests = "/api/portal/requests";
  const intent = { useCaseId: "RP-SYN-EGOV-LOGIN" };
  async function verifierSession() {
    const origin = origins.verifier;
    const response = await call(origin, "/auth/portal/session", { method: "POST", headers: { origin } });
    const name = cookie(response, "__Host-bgow-verifier");
    return { origin, cookie: name, "x-csrf-token": json(response, 200).csrfToken };
  }

  await run("Verifier", "Create, poll and cancel a signed presentation", async () => {
    const headers = await verifierSession();
    const origin = origins.verifier;
    const waiting = json(await postJson(origin, requests, intent, headers), 201);
    assert.match(waiting.requestId, /^[A-Za-z0-9_-]{43}$/);
    assert.match(waiting.engagement, /^openid4vp:\/\/\?/);
    assert.ok(Date.parse(waiting.expiresAt) > Date.now());
    const owned = requests + "/" + waiting.requestId;
    assert.deepEqual(json(await call(origin, owned, { headers }), 200), { requestId: waiting.requestId, state: "PENDING" });
    status(await call(origin, owned + "/cancel", { method: "POST", headers }), 204);
    assert.equal(json(await call(origin, owned, { headers }), 409).error, "REQUEST_TERMINAL");
  });
  await run("Local clocks", "New Verifier and Self-Care requests advance with wall time", async () => {
    const origin = origins.selfcare;
    const headers = await verifierSession();
    const expiries = async () => {
      const { expiresAt } = json(await postJson(origins.verifier, requests, intent, headers), 201);
      const { expiresAt: selfcareExpiry } = json(await postJson(origin, "/auth/selfcare/start",
        { accountReference: opaque(16) }, { origin }), 200);
      return [Date.parse(expiresAt), selfcareExpiry];
    };
    const first = await expiries();
    await delay(1_100, undefined, { signal });
    const second = await expiries();
    for (const [index, expiresAt] of second.entries()) {
      assert.ok(expiresAt >= first[index] + 1_000, "request expiry must advance with the real clock");
    }
  });
  await run("Verifier", "Reject client-submitted verdict and claim injection", async () => {
    const headers = await verifierSession();
    for (const fields of [{ verdict: "VALID" }, { requestedClaims: ["date_of_birth"] }]) {
      const response = await postJson(origins.verifier, requests, { ...intent, ...fields }, headers);
      assert.equal(json(response, 400).error, "REQUEST_REJECTED");
    }
  });

  async function signIn(id, account, fixture = "ES256") {
    const origin = moduleURL(id);
    const config = moduleConfig(id);
    const begin = await call(origin, `${config.auth}/login?lang=en`);
    status(begin, 303);
    const login = cookie(begin, config.cookie + "-login");
    const oidc = new URL(begin.headers.location);
    assert.equal(oidc.origin, origins.operator);
    assert.equal(oidc.pathname, "/oidc/auth");
    assert.equal(oidc.searchParams.get("code_challenge_method"), "S256");
    const entry = await call(oidc.origin, oidc.pathname + oidc.search);
    page(entry, "en", "Choose a synthetic account");
    oidc.searchParams.set("account", account);
    oidc.searchParams.set("fixture", fixture);
    const grant = await call(oidc.origin, oidc.pathname + oidc.search);
    status(grant, 303);
    const callback = new URL(grant.headers.location);
    assert.equal(callback.origin, origin);
    assert.equal(callback.pathname, config.auth + "/callback");
    return call(origin, callback.pathname + callback.search, { headers: { cookie: login, accept: "application/json" } });
  }

  async function session(id, account, fixture) {
    const loggedIn = await signIn(id, account, fixture);
    status(loggedIn, 303);
    const auth = cookie(loggedIn, moduleConfig(id).cookie);
    const headers = { cookie: auth };
    const api = moduleConfig(id).api;
    const { csrf } = json(await call(moduleURL(id), api + "/session", { headers }), 200);
    const data = json(await call(moduleURL(id), api + "/view", { headers }), 200);
    assert.ok(data.tables.some(table => table.rows.length > 0), "Missing authenticated fixture projection");
    return { auth, csrf };
  }

  await run("Operator", "Loopback index links to each isolated module", async () => {
    const index = await call(origins.operator, "/");
    page(index, "bg", "Операторски портал");
    for (const id of MODULE_IDS) assert.ok(index.text.includes(moduleURL(id) + moduleConfig(id).path));
  });

  const roleCases = [
    ["MAKER", "maker", ["incident", "approval"]],
    ["CHECKER", "checker", ["incident", "approval"]],
    ["KEY_CUSTODIAN", "key-custodian", ["approval"]],
    ["AUDITOR", "auditor", ["audit"]],
    ["REGISTRAR", "registrar", ["rp-registrar", "provider-registrar"]],
  ];
  for (const [role, account, allowed] of roleCases) {
    await run("Operator", `${role} role and session isolation across all five modules`, async () => {
      const sessions = await Promise.all(allowed.map((id) => session(id, account)));
      for (const id of MODULE_IDS) {
        if (!allowed.includes(id)) assert.equal(json(await signIn(id, account), 403).error, "ROLE_REFUSED");
        for (const [index, allowedId] of allowed.entries()) {
          if (id === allowedId) continue;
          const foreign = await call(moduleURL(id), moduleConfig(id).api + "/session", {
            headers: { cookie: sessions[index].auth, accept: "application/json" },
          });
          assert.equal(json(foreign, 403).error, "MODULE_BINDING_REJECTED");
        }
      }
    });
  }
  await run("Operator", "Provider registrar scoped read and REGISTRAR alone refused", async () => {
    await session("provider-registrar", "registrar-checker");
    assert.equal(json(await signIn("provider-registrar", "registrar-only"), 403).error, "ROLE_REFUSED");
  });
  await run("Operator", "AUDITOR cannot write with a valid session and CSRF token", async () => {
    const { auth, csrf } = await session("audit", "auditor");
    const response = await postForm(moduleURL("audit"), "/api/modules/audit/changes",
      { csrf, action: "TRIAGE" }, { cookie: auth, accept: "application/json" });
    assert.equal(json(response, 403).error, "AUDITOR_WRITE_DENIED");
  });
  await run("Operator", "Accept signed ES256 and RS256 OIDC login", async () => {
    await session("incident", "maker", "ES256");
    await session("incident", "checker", "RS256");
  });
  await run("Operator", "Reject unsupported OIDC algorithm, bad signature and audience", async () => {
    for (const fixture of ["unsupported", "bad-signature"]) {
      assert.equal(json(await signIn("incident", "maker", fixture), 401).error, "TOKEN_REFUSED");
    }
    assert.equal(json(await signIn("incident", "maker", "wrong-audience"), 403).error, "MODULE_BINDING_REJECTED");
  });

  await run("Self-care", "WebAuthn challenge and unauthenticated unit refusal", async () => {
    const origin = origins.selfcare;
    const challenge = json(await postJson(origin, "/auth/selfcare/start", { accountReference: opaque(16) }, { origin }), 200);
    assert.match(challenge.challenge, /^[A-Za-z0-9_-]{43}$/);
    assert.ok(challenge.expiresAt > Date.now());
    assert.deepEqual(json(await postJson(origin, "/auth/selfcare/cancel", { challenge: challenge.challenge }, { origin }), 200),
      { state: "CANCELLED" });
    assert.equal(json(await call(origin, "/api/selfcare/units"), 401).error, "SESSION_REJECTED");
    assert.equal(json(await postJson(origin, "/auth/selfcare/start", { accountReference: opaque(16) },
      { origin: origins.verifier }), 403).error, "ORIGIN_REJECTED");
  });

  await run("Self-care", "Signed-out rights intake and local mailbox address", async () => {
    const origin = origins.selfcare;
    const rights = "/api/selfcare/rights";
    const input = { controller: "pid-issuer" };
    const receipt = await postJson(origin, rights, input, { origin });
    assert.equal(receipt.headers["set-cookie"], undefined);
    assert.equal(receipt.headers["cache-control"], "no-store, private");
    const value = json(receipt, 202);
    assert.deepEqual(value, { ...input, state: "intake", receipt: value.receipt });
    assert.match(value.receipt, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(json(await postJson(origin, rights, { ...input, state: "completed" }, { origin }), 400).error,
      "REQUEST_REJECTED");
    assert.equal(json(await call(origin, "/api/selfcare/config"), 200).mailboxUrl, origins.mailbox);
  });

  const browser = async (origin, app) => {
    const response = await call(origin, "/?lang=en");
    status(response, 200);
    const auth = cookie(response, `__Host-bgow-${app}-session`);
    const csrf = field(response.text, "csrf");
    return (path, value) => postForm(origin, path + "?lang=en", { csrf, ...value }, { cookie: auth });
  };

  await run("Mailbox", "Deliver notice, read with 256-bit challenge, refuse replay", async () => {
    const machine = (path, value) => postJson(origins.mailbox, path, value, { authorization: `Bearer ${mailboxKey}` });
    const binding = { run_id: opaque(16), destination: opaque(16), read_action: READ_ACTION };
    const stamp = new Date().toISOString();
    const input = { contract_id: "CTR-015", profile: SINK, run_id: binding.run_id, destination: binding.destination,
      template_id: TEMPLATE, committed_at: stamp, queued_at: stamp };
    assert.deepEqual(json(await machine("/api/notice", input), 202), { state: "QUEUED", attempts: 0 });
    let receipt;
    for (let attempt = 0; attempt < 20; attempt++) {
      receipt = json(await machine("/api/receipt", binding), 200);
      if (receipt.state === "DELIVERED") break;
      await delay(100, undefined, { signal });
    }
    assert.deepEqual(receipt, { state: "DELIVERED", attempts: 1 });
    const issued = await machine("/api/challenge", binding);
    const { challenge, expires_at: expiresAt } = json(issued, 201);
    assert.match(challenge, /^[A-Za-z0-9_-]{43}$/);
    const bytes = Buffer.from(challenge, "base64url");
    assert.equal(bytes.length, 32);
    assert.equal(bytes.toString("base64url"), challenge);
    assert.ok(Date.parse(expiresAt) > Date.now());
    assert.equal(issued.headers.location, undefined);
    const read = await browser(origins.mailbox, "mailbox");
    const access = { ...binding, challenge };
    const notice = await read("/read", access);
    page(notice, "en", "This device's access to the wallet has been permanently revoked.");
    assert.ok(!notice.text.includes(challenge));
    assert.equal(notice.headers.location, undefined);
    const replay = await read("/read", access);
    page(replay, "en", "Access to the notice was refused.", 403);
    assert.doesNotMatch(replay.text, /id="notice-body"/);
    assert.ok(!replay.text.includes(challenge));
    assert.equal(json(await machine("/api/challenge", binding), 409).error, "refused");
  });

  async function transaction(post, type) {
    const response = await post("/start", { profile: PROFILE, transaction_type: type });
    page(response, "en", "Next action", 201);
    const id = field(response.text, "id");
    const binding = field(response.text, "binding");
    const credential = "synthetic-sca-attestation";
    const expected = canonicalize({ type: TRANSACTIONS[type].type, payload: fixtureRequest(type, id).payload,
      credential_ids: [credential], transaction_data_hashes_alg: ["sha-256"] });
    const payload = /id="authorized-payload" lang="en">([^<]+)/.exec(response.text)?.[1];
    assert.ok(payload, "Missing authorization payload");
    assert.equal(payload.replaceAll("&quot;", '"').replaceAll("&#39;", "'").replaceAll("&amp;", "&"), expected);
    assert.equal(binding, createHash("sha256").update(Buffer.from(expected).toString("base64url")).digest("hex"));
    outcomes(response.text, "PENDING", "PENDING", "NOT_STARTED");
    return (stage, outcome) => post("/outcome", { id, binding, stage, outcome });
  }

  for (const type of Object.keys(TRANSACTIONS)) {
    await run("PSP", `${type}: bound payload and independent wallet, PSP, payment states`, async () => {
      const action = await transaction(await browser(origins.payment, "payment"), type);
      status(await action("psp", "ACK"), 409);
      status(await action("payment", "SETTLED"), 409);
      const wallet = await action("wallet", "VALID");
      status(wallet, 200);
      outcomes(wallet.text, "VALID", "PENDING", "NOT_STARTED");
      status(await action("payment", "SETTLED"), 409);
      const psp = await action("psp", "ACK");
      status(psp, 200);
      outcomes(psp.text, "VALID", "ACK", "NOT_STARTED");
      const settlement = await action("payment", "SETTLED");
      if (type === "PAYMENT") {
        status(settlement, 200);
        outcomes(settlement.text, "VALID", "ACK", "SETTLED");
        status(await action("payment", "DECLINED"), 409);
      } else status(settlement, 409);
    });
  }
  await run("PSP", "Wallet cancellation, PSP outage and payment decline stay distinct", async () => {
    const post = await browser(origins.payment, "payment");
    const cancelled = await transaction(post, "PAYMENT");
    const cancellation = await cancelled("wallet", "CANCELLED");
    status(cancellation, 200);
    outcomes(cancellation.text, "CANCELLED", "PENDING", "NOT_STARTED");
    const unavailable = await transaction(post, "PAYMENT");
    status(await unavailable("wallet", "VALID"), 200);
    const outage = await unavailable("psp", "OUTAGE");
    status(outage, 200);
    outcomes(outage.text, "VALID", "OUTAGE", "NOT_STARTED");
    status(await unavailable("payment", "SETTLED"), 409);
    const declined = await transaction(post, "PAYMENT");
    status(await declined("wallet", "VALID"), 200);
    status(await declined("psp", "ACK"), 200);
    const decline = await declined("payment", "DECLINED");
    status(decline, 200);
    outcomes(decline.text, "VALID", "ACK", "DECLINED");
  });

  const passed = results.filter(({ result }) => result === "PASS").length;
  console.log("| Result | Surface | Live HTTP check |");
  console.log("| --- | --- | --- |");
  for (const { result, surface, check, detail } of results) {
    const diagnostic = detail ? ` (${detail.replaceAll("|", "\\|").replace(/\s+/g, " ")})` : "";
    console.log(`| ${result} | ${surface} | ${check}${diagnostic} |`);
  }
  console.log(`\nLive HTTP smoke: ${passed}/${results.length} passed, ${results.length - passed} failed.`);
  return passed === results.length;
}
