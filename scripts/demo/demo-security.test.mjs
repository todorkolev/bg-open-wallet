import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import vm from "node:vm";

import { stopChrome, toCdpResponseHeaders } from "../../integration/accessibility/browser-suite.mjs";
import { startPortalFixture } from "../../integration/accessibility/portal-fixtures.mjs";
import { portalHttp } from "../../integration/accessibility/portal-http.mjs";
import { createOperatorPeers, HOST, moduleConfig, opaque, operatorOrigin } from "./local-peers.mjs";
import { closeServer, listen, operatorEdge, startOperatorStack } from "./operator-stack.mjs";
import { localPortal } from "./run-synthetic-stack.mjs";

const run = promisify(execFile);

function httpExchange({ port, path, method = "GET", headers = {}, body }) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ hostname: HOST, port, path, method, headers }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("error", reject);
      res.on("end", () => resolve({
        status: res.statusCode,
        headers: res.headers,
        text: Buffer.concat(chunks).toString("utf8"),
      }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

function httpsExchange({ port, path, method = "POST", headers = {}, body }) {
  return new Promise((resolve, reject) => {
    const req = httpsRequest({ hostname: HOST, port, path, method, headers, rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("error", reject);
      res.on("end", () => resolve({
        status: res.statusCode,
        headers: res.headers,
        text: Buffer.concat(chunks).toString("utf8"),
      }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function createTlsFixture(t) {
  const dir = await mkdtemp(join(tmpdir(), "bgow-demo-sec-"));
  const p12 = join(dir, "peer.p12");
  const password = "changeit";
  await run("keytool", [
    "-genkeypair", "-alias", "peer", "-storetype", "PKCS12", "-storepass", password,
    "-keystore", p12, "-dname", "CN=Local peer", "-keyalg", "EC", "-groupname", "secp256r1",
    "-validity", "1", "-ext", "SAN=ip:127.0.0.1",
  ]);
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { pfx: await readFile(p12), passphrase: password };
}

test("operatorEdge fixes framing headers, caps /login upstream body at 16 KiB, and validates authorizationUrl", async (t) => {
  const tls = await createTlsFixture(t);
  const peers = createOperatorPeers({ smoke: false, tls });
  await listen(peers.server);
  t.after(() => closeServer(peers.server));

  let upstreamMode = "valid-chunked";
  const fakeModule = createServer((req, res) => {
    if (upstreamMode === "valid-chunked") {
      // Deliberately emit chunked transfer-encoding + fake content-encoding to verify proxy strips them.
      res.writeHead(200, {
        "content-type": "application/json",
        "transfer-encoding": "chunked",
        "content-encoding": "identity",
      });
      res.end(JSON.stringify({
        authorizationUrl: `${peers.origin()}${peers.oidcPath}?client_id=app-operator-audit&state=abc`,
      }));
    } else if (upstreamMode === "oversized") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        authorizationUrl: `${peers.origin()}${peers.oidcPath}?pad=${"A".repeat(20_000)}`,
      }));
    } else if (upstreamMode === "bad-url") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        authorizationUrl: "https://evil.attacker.test/phish?state=abc",
      }));
    }
  });
  await listen(fakeModule);
  t.after(() => closeServer(fakeModule));

  const edge = operatorEdge(peers, new Map([["audit", fakeModule.address().port]]));
  await listen(edge);
  t.after(() => closeServer(edge));
  const edgePort = edge.address().port;
  const auditHost = new URL(operatorOrigin("audit", edgePort)).host;

  // 1. Valid login rewrite strips transfer-encoding & content-encoding and sets exact content-length.
  const ok = await httpExchange({
    port: edgePort,
    path: "/auth/audit/login?lang=en",
    headers: { host: auditHost },
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers["transfer-encoding"], undefined);
  assert.equal(ok.headers["content-encoding"], undefined);
  assert.equal(Number(ok.headers["content-length"]), Buffer.byteLength(ok.text));
  assert.deepEqual(JSON.parse(ok.text), {
    authorizationUrl: `http://${HOST}:${edgePort}/oidc/auth?client_id=app-operator-audit&state=abc`,
  });

  // 2. Oversized login response (>16 KiB) fails closed with 502.
  upstreamMode = "oversized";
  const tooBig = await httpExchange({
    port: edgePort,
    path: "/auth/audit/login?lang=en",
    headers: { host: auditHost },
  });
  assert.equal(tooBig.status, 502);

  // 3. Unexpected authorizationUrl origin/path fails closed with 502.
  upstreamMode = "bad-url";
  const badUrl = await httpExchange({
    port: edgePort,
    path: "/auth/audit/login?lang=en",
    headers: { host: auditHost },
  });
  assert.equal(badUrl.status, 502);
});

test("operator demo pages emit nosniff & X-Frame-Options DENY, burn OAuth codes on failed redemption, and validate PKCE verifier format", async (t) => {
  const tls = await createTlsFixture(t);
  const peers = createOperatorPeers({ smoke: false, tls });
  await listen(peers.server);
  t.after(() => closeServer(peers.server));

  const edge = operatorEdge(peers, new Map());
  await listen(edge);
  t.after(() => closeServer(edge));
  const edgePort = edge.address().port;
  const peersPort = peers.server.address().port;
  const cfg = moduleConfig("audit");

  // Index page security headers.
  const index = await httpExchange({ port: edgePort, path: "/?lang=en", headers: { host: `${HOST}:${edgePort}` } });
  assert.equal(index.status, 200);
  assert.equal(index.headers["x-content-type-options"], "nosniff");
  assert.equal(index.headers["x-frame-options"], "DENY");
  assert.equal(index.headers["cache-control"], "no-store");

  // OIDC picker security headers.
  const validVerifier = "A".repeat(43);
  const challenge = createHash("sha256").update(validVerifier).digest("base64url");
  const authParams = new URLSearchParams({
    client_id: cfg.audience,
    redirect_uri: `${cfg.origin}${cfg.auth}/callback`,
    scope: `openid ${cfg.scope}`,
    response_type: "code",
    code_challenge_method: "S256",
    code_challenge: challenge,
    state: opaque(),
    nonce: opaque(),
    acr_values: "urn:bg-open-wallet:synthetic:phishing-resistant",
  });
  const picker = await httpExchange({
    port: edgePort,
    path: `/oidc/auth?${authParams}`,
    headers: { host: `${HOST}:${edgePort}` },
  });
  assert.equal(picker.status, 200);
  assert.equal(picker.headers["x-content-type-options"], "nosniff");
  assert.equal(picker.headers["x-frame-options"], "DENY");
  assert.equal(picker.headers["cache-control"], "no-store");

  // Issue an authorization code, attempt failed redemption with wrong verifier, then verify code is burned.
  authParams.set("account", "auditor");
  const grant = await httpExchange({
    port: edgePort,
    path: `/oidc/auth?${authParams}`,
    headers: { host: `${HOST}:${edgePort}` },
  });
  assert.equal(grant.status, 303);
  const code = new URL(grant.headers.location).searchParams.get("code");
  assert.ok(code);

  const tokenPath = "/realms/operators/protocol/openid-connect/token";
  const failedAttempt = await httpsExchange({
    port: peersPort,
    path: tokenPath,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: cfg.audience,
      redirect_uri: `${cfg.origin}${cfg.auth}/callback`,
      code_verifier: "B".repeat(43),
    }).toString(),
  });
  assert.equal(failedAttempt.status, 400);
  assert.equal(failedAttempt.headers["x-content-type-options"], "nosniff");
  assert.equal(failedAttempt.headers["x-frame-options"], "DENY");

  // Retrying with the RIGHT verifier must still fail because code was burned on first attempt (RFC 6749 §10.5).
  const retryValid = await httpsExchange({
    port: peersPort,
    path: tokenPath,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: cfg.audience,
      redirect_uri: `${cfg.origin}${cfg.auth}/callback`,
      code_verifier: validVerifier,
    }).toString(),
  });
  assert.equal(retryValid.status, 400);

  // PKCE code_verifier format validation: short verifier (<43 chars) fails even if SHA-256 challenge matches!
  const shortVerifier = "short";
  const shortChallenge = createHash("sha256").update(shortVerifier).digest("base64url");
  authParams.set("code_challenge", shortChallenge);
  const shortGrant = await httpExchange({
    port: edgePort,
    path: `/oidc/auth?${authParams}`,
    headers: { host: `${HOST}:${edgePort}` },
  });
  const shortCode = new URL(shortGrant.headers.location).searchParams.get("code");
  const shortRedeem = await httpsExchange({
    port: peersPort,
    path: tokenPath,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: shortCode,
      client_id: cfg.audience,
      redirect_uri: `${cfg.origin}${cfg.auth}/callback`,
      code_verifier: shortVerifier,
    }).toString(),
  });
  assert.equal(shortRedeem.status, 400);
});

test("portalHttp preserves multiple Set-Cookie headers and localPortal replies 413 cleanly without socket reset", async (t) => {
  const upstream = createServer((req, res) => {
    if (req.url === "/api/portal/multi") {
      res.writeHead(200, {
        "content-type": "application/json",
        "set-cookie": [
          "__Host-bgow-verifier=aaa; Path=/; HttpOnly; Secure; SameSite=Strict",
          "__Host-extra=bbb; Path=/; HttpOnly; Secure; SameSite=Strict",
        ],
      });
      res.end('{"ok":true}');
      return;
    }
    res.writeHead(200, {
      "content-type": "application/json",
      "set-cookie": "__Host-bgow-verifier=single; Path=/; HttpOnly; Secure; SameSite=Strict",
    });
    res.end('{"ok":true}');
  });
  await listen(upstream);
  t.after(() => closeServer(upstream));
  const upstreamOrigin = `http://${HOST}:${upstream.address().port}`;

  // Direct portalHttp check: multi Set-Cookie preserved as array; single preserved as string.
  const forward = portalHttp("verifier", upstreamOrigin);
  const multi = await forward("/api/portal/multi", "GET", new Headers());
  assert.deepEqual(multi.headers["set-cookie"], [
    "__Host-bgow-verifier=aaa; Path=/; HttpOnly; Secure; SameSite=Strict",
    "__Host-extra=bbb; Path=/; HttpOnly; Secure; SameSite=Strict",
  ]);
  const cdpHeaders = toCdpResponseHeaders(multi.headers);
  assert.ok(cdpHeaders.every((entry) => typeof entry.name === "string" && typeof entry.value === "string"));
  assert.deepEqual(
    cdpHeaders.filter((entry) => entry.name === "set-cookie"),
    [
      { name: "set-cookie", value: "__Host-bgow-verifier=aaa; Path=/; HttpOnly; Secure; SameSite=Strict" },
      { name: "set-cookie", value: "__Host-extra=bbb; Path=/; HttpOnly; Secure; SameSite=Strict" },
    ],
  );
  const single = await forward("/api/portal/single", "GET", new Headers());
  assert.equal(single.headers["set-cookie"], "__Host-bgow-verifier=single; Path=/; HttpOnly; Secure; SameSite=Strict");

  // Full HTTP check through localPortal: both Set-Cookie headers arrive intact and >64 KiB POST yields clean 413.
  const edge = localPortal("verifier", upstreamOrigin);
  await listen(edge);
  t.after(() => closeServer(edge));
  const edgePort = edge.address().port;

  const proxied = await httpExchange({
    port: edgePort,
    path: "/api/portal/multi",
    headers: { host: `${HOST}:${edgePort}` },
  });
  assert.equal(proxied.status, 200);
  assert.deepEqual(proxied.headers["set-cookie"], [
    "__Host-bgow-verifier=aaa; Path=/; HttpOnly; Secure; SameSite=Strict",
    "__Host-extra=bbb; Path=/; HttpOnly; Secure; SameSite=Strict",
  ]);

  const oversized = await httpExchange({
    port: edgePort,
    path: "/api/portal/requests",
    method: "POST",
    headers: {
      host: `${HOST}:${edgePort}`,
      "content-type": "application/json",
    },
    body: Buffer.alloc(128 * 1024, 0x61),
  });
  assert.equal(oversized.status, 413);
  assert.equal(oversized.headers.connection, "close");
});

function createStubNode(tag = "div", id = "") {
  const listeners = new Map();
  const attrs = new Map();
  const children = [];
  const node = {
    tagName: tag.toUpperCase(),
    id,
    textContent: "",
    value: "",
    type: "text",
    name: "",
    href: "",
    hidden: false,
    disabled: false,
    readOnly: false,
    open: false,
    className: "",
    dataset: {},
    options: [],
    elements: {},
    children,
    classList: {
      toggle() {},
      add() {},
      remove() {},
    },
    get firstElementChild() { return children[0] ?? null; },
    add(opt) { this.options.push(opt); },
    append(...items) {
      for (const item of items) {
        children.push(item);
        if (item && typeof item === "object" && item.name) this.elements[item.name] = item;
      }
    },
    prepend(...items) { children.unshift(...items); },
    replaceChildren(...items) { children.length = 0; this.append(...items); },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    removeAttribute(k) { attrs.delete(k); },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(event) {
      for (const fn of listeners.get(event.type) ?? []) fn(event);
    },
    focus() {},
    contains() { return false; },
    closest() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    createTHead() { return { insertRow: () => createStubNode("tr") }; },
    createTBody() { return { insertRow: () => createStubNode("tr") }; },
    insertRow() { return createStubNode("tr"); },
  };
  return node;
}

test("Operator Portal guards NaN session expiry and defers locale switch during command submission", async () => {
  const source = await readFile(new URL("../../apps/operator-portal/static/app.js", import.meta.url), "utf8");
  const nodes = new Map();
  const getById = (id) => {
    if (!nodes.has(id)) nodes.set(id, createStubNode("div", id));
    return nodes.get(id);
  };
  const timers = [];
  const doc = {
    documentElement: { lang: "bg" },
    title: "",
    activeElement: null,
    getElementById: getById,
    createElement: (tag) => createStubNode(tag),
    createTextNode: (t) => ({ textContent: t }),
    querySelectorAll: () => [],
    addEventListener() {},
  };
  let fetchHandler = async () => new Response(JSON.stringify({ remaining: Number.NaN, roles: [], filters: {}, commands: [] }), { status: 200 });
  const context = vm.createContext({
    document: doc,
    window: { addEventListener() {} },
    location: { search: "", pathname: "/modules/audit", hostname: "audit.operator.bg-open-wallet.test", href: "https://audit.operator.bg-open-wallet.test/modules/audit" },
    history: { state: null, replaceState() {} },
    performance: { now: () => 1000 },
    URLSearchParams,
    URL,
    FormData: class { constructor() {} [Symbol.iterator]() { return [][Symbol.iterator](); } },
    Option: class { constructor(text, value) { this.text = text; this.value = value; } },
    Event: class { constructor(type) { this.type = type; } },
    AbortController,
    TextDecoder,
    setTimeout: (fn, ms) => { timers.push(ms); return timers.length; },
    clearTimeout() {},
    fetch: (...args) => fetchHandler(...args),
  });
  vm.runInContext(source, context);
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(getById("sign-in").hidden, false, "NaN remaining must fail closed to signed-out");
  assert.equal(timers.length, 0, "NaN remaining must not schedule setTimeout");
  assert.match(source, /if \(submittingCommand\)/, "switchLocale must guard active command submission");
  assert.match(source, /!Number\.isFinite\(remaining\) \|\| remaining <= 0/);
});

test("Self-Care Portal restricts non-loopback http mailboxUrl, blocks function-property error codes, clears activation secret on start/failure, and guards pageActive after enroll", async () => {
  const source = await readFile(new URL("../../apps/selfcare-portal/static/app.js", import.meta.url), "utf8");
  const nodes = new Map();
  const getById = (id) => {
    if (!nodes.has(id)) nodes.set(id, createStubNode("div", id));
    return nodes.get(id);
  };
  for (const id of ["enroll", "login", "lifecycle", "activation", "migration", "rights-form"]) {
    const form = getById(id);
    form.reset = () => {
      if (id === "activation") { getById("activation-attempt").value = ""; getById("activation-secret").value = ""; }
      if (id === "enroll") { getById("enroll-account").value = ""; getById("enroll-attempt").value = ""; getById("enroll-secret").value = ""; }
    };
  }
  getById("toggle-activation-secret").setAttribute("aria-controls", "activation-secret");
  getById("toggle-enroll-secret").setAttribute("aria-controls", "enroll-secret");
  getById("scope").value = "TRANSACTION_LOG";
  const pageNav = createStubNode("nav", "page-nav");
  const winListeners = new Map();
  const doc = {
    documentElement: { lang: "en" },
    title: "",
    getElementById: getById,
    createElement: (tag) => createStubNode(tag),
    querySelector: (sel) => (sel === ".page-nav" ? pageNav : null),
    querySelectorAll: () => [],
    addEventListener() {},
  };

  let fetchImpl = async () => new Response(JSON.stringify({}), { status: 200 });
  const context = vm.createContext({
    document: doc,
    window: {
      addEventListener(type, fn) {
        if (!winListeners.has(type)) winListeners.set(type, []);
        winListeners.get(type).push(fn);
      },
    },
    navigator: { credentials: { get: async () => null, create: async () => null } },
    PublicKeyCredential: class {},
    location: { search: "?lang=en", pathname: "/", hostname: "selfcare.bg-open-wallet.test", origin: "https://selfcare.bg-open-wallet.test", href: "https://selfcare.bg-open-wallet.test/?lang=en" },
    history: { state: null, replaceState() {}, pushState() {} },
    URLSearchParams,
    URL,
    Option: class { constructor(text, value) { this.text = text; this.value = value; } },
    AbortController,
    AbortSignal,
    DOMException,
    TextDecoder,
    atob,
    btoa,
    setTimeout,
    clearTimeout,
    fetch: (...args) => fetchImpl(...args),
  });
  vm.runInContext(source, context);

  // 1. Mailbox URL restriction: non-loopback http rejected; loopback http and https allowed.
  assert.equal(vm.runInContext('isAllowedMailboxUrl(new URL("http://evil.example.test/"))', context), false);
  assert.equal(vm.runInContext('isAllowedMailboxUrl(new URL("https://user:pass@mailbox.example.test/"))', context), false);
  assert.equal(vm.runInContext('isAllowedMailboxUrl(new URL("https://mailbox.example.test/"))', context), true);
  assert.equal(vm.runInContext('isAllowedMailboxUrl(new URL("http://127.0.0.1:4104/"))', context), true);
  assert.equal(vm.runInContext('isAllowedMailboxUrl(new URL("http://[::1]:4104/"))', context), true);
  assert.equal(vm.runInContext('isAllowedMailboxUrl(new URL("http://localhost:4104/"))', context), true);

  // 2. Function-property error lookup never renders JS function source.
  assert.equal(vm.runInContext('hasCopyText("confirmTarget")', context), false);
  assert.equal(vm.runInContext('hasCopyText("rightsReceived")', context), false);
  assert.equal(vm.runInContext('hasCopyText("toString")', context), false);
  assert.equal(vm.runInContext('hasCopyText("SESSION_EXPIRED")', context), true);
  fetchImpl = async () => new Response(JSON.stringify({ error: "confirmTarget" }), { status: 400 });
  getById("rights-form").dispatchEvent({ type: "submit", preventDefault() {} });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(getById("error").textContent, "The action could not be completed. Check the status before trying again.");
  assert.ok(!getById("error").textContent.includes("=>"));

  // 3. Activation secret is cleared & hidden immediately after /activation/start even on error.
  vm.runInContext('session = { csrfToken: "tok", expiresAt: Date.now() + 60000 };', context);
  getById("activation-attempt").value = "A".repeat(22);
  getById("activation-secret").value = "S".repeat(43);
  getById("activation-secret").type = "text";
  fetchImpl = async () => new Response(JSON.stringify({ error: "ACTIVATION_REFUSED" }), { status: 403 });
  getById("activation").dispatchEvent({ type: "submit", preventDefault() {} });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(getById("activation-secret").value, "", "activation secret must be cleared on failure");
  assert.equal(getById("activation-secret").type, "password", "activation secret visibility must reset to password");

  // 4. Stale pageActive after async enroll cancels orphaned challenge and does not mutate enrollment state.
  let resolveStart;
  const cancelledUrls = [];
  fetchImpl = async (url) => {
    if (String(url).endsWith("enrollment/start")) {
      return new Promise((resolve) => { resolveStart = resolve; });
    }
    cancelledUrls.push(String(url));
    return new Response(JSON.stringify({ state: "CANCELLED" }), { status: 200 });
  };
  getById("enroll-account").value = "A".repeat(22);
  getById("enroll-attempt").value = "B".repeat(22);
  getById("enroll-secret").value = "C".repeat(43);
  getById("enroll").dispatchEvent({ type: "submit", preventDefault() {} });
  await new Promise((resolve) => setTimeout(resolve, 10));
  // Fire pagehide while enrollment/start is in flight!
  for (const fn of winListeners.get("pagehide") ?? []) fn();
  resolveStart(new Response(JSON.stringify({
    challenge: "D".repeat(43),
    confirmation: "E".repeat(43),
    csrfToken: "csrf-1",
    expiresAt: Date.now() + 60_000,
  }), { status: 200 }));
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(vm.runInContext("enrollment", context), undefined, "enrollment must stay undefined after pagehide");
  assert.equal(cancelledUrls.some((u) => u.endsWith("enrollment/cancel")), true, "orphaned enrollment challenge should be cancelled");
});

test("startOperatorStack handles spawn ENOENT without leaking temp TLS keys", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "bgow-demo-004-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const fakeBuildRoot = join(dir, "build");
  await mkdir(join(fakeBuildRoot, "apps/operator-portal/build/operator-bff"), { recursive: true });
  const fakeJavaHome = join(dir, "java-home");
  await mkdir(join(fakeJavaHome, "bin"), { recursive: true });
  const { stdout: keytoolPath } = await run("which", ["keytool"]);
  await symlink(keytoolPath.trim(), join(fakeJavaHome, "bin/keytool"));

  const before = new Set((await readdir(tmpdir())).filter((name) => name.startsWith("bgow-demo-operator-")));
  const previousJavaHome = process.env.JAVA_HOME;
  process.env.JAVA_HOME = fakeJavaHome;
  t.after(() => {
    if (previousJavaHome === undefined) delete process.env.JAVA_HOME;
    else process.env.JAVA_HOME = previousJavaHome;
  });

  await assert.rejects(
    () => startOperatorStack({ buildRoot: fakeBuildRoot }),
    (error) => error?.code === "ENOENT",
  );
  const leaked = (await readdir(tmpdir())).filter((name) => name.startsWith("bgow-demo-operator-") && !before.has(name));
  assert.deepEqual(leaked, [], "temp TLS directory must be cleaned up after spawn ENOENT");
});

test("stopChrome skips wait for exited processes, escalates SIGTERM to SIGKILL, and removes profiles", async () => {
  // 1. Already exited process completes immediately and removes profile.
  const exitedProfile = await mkdtemp(join(tmpdir(), "bgow-demo-005-exited-"));
  const exited = spawn(process.execPath, ["-e", "process.exit(0)"]);
  await once(exited, "exit");
  let cdpClosed = false;
  const start = Date.now();
  await stopChrome({ browser: exited, cdp: { close() { cdpClosed = true; } }, profile: exitedProfile });
  assert.equal(cdpClosed, true);
  assert.ok(Date.now() - start < 1_000, "stopChrome must not wait 2s when browser already exited");
  assert.equal(existsSync(exitedProfile), false, "profile directory must be removed");

  // 2. Process ignoring SIGTERM is terminated with SIGKILL and profile is removed.
  const stubbornProfile = await mkdtemp(join(tmpdir(), "bgow-demo-005-sigkill-"));
  const stubborn = spawn(process.execPath, [
    "-e",
    "process.on('SIGTERM', () => {}); console.log('READY'); setInterval(() => {}, 10_000);",
  ], { stdio: ["ignore", "pipe", "ignore"] });
  await once(stubborn.stdout, "data");
  await stopChrome({ browser: stubborn, cdp: { close() {} }, profile: stubbornProfile });
  assert.equal(stubborn.signalCode, "SIGKILL", "stopChrome must escalate to SIGKILL after timeout");
  assert.equal(existsSync(stubbornProfile), false, "profile directory must be removed after SIGKILL");

  // 3. Failed spawn (pid: undefined) removes temp profile immediately without waiting or killing.
  const noPidProfile = await mkdtemp(join(tmpdir(), "bgow-demo-005-nopid-"));
  let killCalled = false;
  const noPidStart = Date.now();
  await stopChrome({
    browser: {
      pid: undefined,
      exitCode: null,
      signalCode: null,
      kill() { killCalled = true; return false; },
      once() { throw new Error("must not register exit listener when pid is undefined"); },
      off() {},
    },
    cdp: { close() {} },
    profile: noPidProfile,
  });
  assert.equal(killCalled, false, "stopChrome must not call kill when pid is undefined");
  assert.ok(Date.now() - noPidStart < 1_000, "stopChrome must not wait when pid is undefined");
  assert.equal(existsSync(noPidProfile), false, "profile directory must be removed when pid is undefined");

  // 4. Process whose kill('SIGTERM') returns false does not wait for an exit event.
  const deadSignalProfile = await mkdtemp(join(tmpdir(), "bgow-demo-005-killfalse-"));
  const deadSignalStart = Date.now();
  await stopChrome({
    browser: {
      pid: 999_999,
      exitCode: null,
      signalCode: null,
      kill() { return false; },
      once() { throw new Error("must not await exit when kill('SIGTERM') returns false"); },
      off() {},
    },
    cdp: { close() {} },
    profile: deadSignalProfile,
  });
  assert.ok(Date.now() - deadSignalStart < 1_000, "stopChrome must not wait when kill returns false");
  assert.equal(existsSync(deadSignalProfile), false, "profile directory must be removed when kill returns false");
});

test("startPortalFixture honors AbortSignal before spawn and during startup", async (t) => {
  // 1. Already-aborted signal rejects immediately before spawning.
  const aborted = new AbortController();
  aborted.abort("SIGINT");
  await assert.rejects(
    () => startPortalFixture("selfcare", "/nonexistent-root", { signal: aborted.signal }),
    (error) => error === "SIGINT",
  );

  // 2. Abort during startup kills child promptly instead of waiting 25s.
  const dir = await mkdtemp(join(tmpdir(), "bgow-demo-007-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const fakeBuildRoot = join(dir, "build");
  await mkdir(join(fakeBuildRoot, "services/wallet-provider/build"), { recursive: true });
  await writeFile(join(fakeBuildRoot, "services/wallet-provider/build/portal-fixture-classpath.txt"), "/tmp\n");
  const fakeJavaHome = join(dir, "java-home");
  await mkdir(join(fakeJavaHome, "bin"), { recursive: true });
  const fakeJava = join(fakeJavaHome, "bin/java");
  await writeFile(fakeJava, "#!/bin/sh\nexec sleep 30\n");
  await chmod(fakeJava, 0o755);

  const previousJavaHome = process.env.JAVA_HOME;
  process.env.JAVA_HOME = fakeJavaHome;
  t.after(() => {
    if (previousJavaHome === undefined) delete process.env.JAVA_HOME;
    else process.env.JAVA_HOME = previousJavaHome;
  });

  const controller = new AbortController();
  const startedAt = Date.now();
  setTimeout(() => controller.abort("SIGTERM"), 100);
  await assert.rejects(
    () => startPortalFixture("selfcare", fakeBuildRoot, { interactive: true, signal: controller.signal }),
  );
  assert.ok(Date.now() - startedAt < 5_000, "startPortalFixture must abort promptly on signal");
});
