import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { mkdir, readFile } from "node:fs/promises";
import { request } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import test from "node:test";
import type { Readable, Writable } from "node:stream";

import { SelfCareApplication, type SelfCareAuthority } from "../src/application.ts";
import { verifyRootAxePin } from "../src/axe-pin.ts";
import { ChallengeSessionStore } from "../src/challenge-session-store.ts";
import { HOLDER_LIFECYCLE_PROFILE, SCREEN_PATHS, WEBAUTHN_PROFILE } from "../src/profile.ts";
import { fullProvider, type FullProvider } from "../src/full-provider.ts";
import { createSelfCareServer } from "../src/server.ts";
import { VirtualAuthenticator, type CredentialResolver } from "../src/webauthn.ts";

const BROWSER_WORK = process.env.BGOW_SELFCARE_BROWSER_WORK_ROOT ?? "/work";
const CHROME_PATH = process.env.BGOW_SELFCARE_CHROME ??
  "/work/web-dependencies/browser/chrome-headless-shell-linux64/chrome-headless-shell";
const CHROME_LIBRARY_PATH = "/work/web-dependencies/runtime/usr/lib/x86_64-linux-gnu:/work/web-dependencies/browser/chrome-headless-shell-linux64";
const EXPECTED_AXE_VERSION = "4.10.3";
const EXPECTED_AXE_INTEGRITY = "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==";
const ACCOUNT = "a_b3BhcXVlX2FjY291bnQ";

class Cdp {
  readonly #input: Writable;
  readonly #output: Readable;
  #nextId = 1;
  readonly #events = new Map<string, (params: any) => void>();
  readonly #pending = new Map<number, { reject(reason: unknown): void; resolve(value: unknown): void }>();

  constructor(input: Writable, output: Readable) {
    this.#input = input;
    this.#output = output;
    let buffered = "";
    output.setEncoding("utf8").on("data", (chunk: string) => {
      buffered += chunk;
      let end = buffered.indexOf("\0");
      while (end !== -1) {
        this.#receive(JSON.parse(buffered.slice(0, end)));
        buffered = buffered.slice(end + 1);
        end = buffered.indexOf("\0");
      }
    });
  }

  #receive(message: any): void {
    if (typeof message.id !== "number") {
      this.#events.get(message.method)?.(message.params);
      return;
    }
    const pending = this.#pending.get(message.id);
    if (pending === undefined) return;
    this.#pending.delete(message.id);
    if (message.error !== undefined) pending.reject(new Error(JSON.stringify(message.error)));
    else pending.resolve(message.result);
  }

  send(method: string, params: Record<string, unknown> = {}, sessionId?: string): Promise<any> {
    const id = this.#nextId++;
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error("CDP timed out: " + method));
      }, 10_000);
      this.#pending.set(id, {
        resolve(value) { clearTimeout(timeout); resolve(value); },
        reject(error) { clearTimeout(timeout); reject(error); },
      });
      this.#input.write(JSON.stringify({ id, method, params, ...(sessionId === undefined ? {} : { sessionId }) }) + "\0");
    });
  }

  on(method: string, callback: (params: any) => void): void { this.#events.set(method, callback); }

  close(): void {
    this.#input.destroy();
    this.#output.destroy();
  }
}

async function launchChrome(): Promise<{ cdp: Cdp; process: ChildProcess; sessionId: string }> {
  const env = { ...process.env, HOME: join(BROWSER_WORK, "web-dependencies/home"), LD_LIBRARY_PATH: CHROME_LIBRARY_PATH };
  await mkdir(env.HOME, { recursive: true });
  assert.match(execFileSync(CHROME_PATH, ["--version"], { env, encoding: "utf8" }), /\b152\.0\.7977\.54\s*$/);
  const browser = spawn(CHROME_PATH, [
    "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-proxy-server",
    "--remote-debugging-pipe", "--disable-background-networking", "about:blank",
  ], { env, stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
  const cdp = new Cdp(browser.stdio[3] as Writable, browser.stdio[4] as Readable);
  const { targetInfos } = await cdp.send("Target.getTargets");
  const page = targetInfos.find((target: { type: string }) => target.type === "page");
  assert.ok(page, "Chromium must open an active initial page");
  const { targetId } = page;
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Page.enable", {}, sessionId);
  return { cdp, process: browser, sessionId };
}

async function navigate(cdp: Cdp, sessionId: string, url: string): Promise<void> {
  const result = await cdp.send("Page.navigate", { url }, sessionId);
  assert.equal(result.errorText, undefined, result.errorText);
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const result = await cdp.send("Runtime.evaluate", { expression: "document.readyState", returnByValue: true }, sessionId);
    if (result.result.value === "complete") return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error("PAGE_LOAD_TIMEOUT");
}

async function axeViolations(cdp: Cdp, sessionId: string, axeSource: string): Promise<unknown[]> {
  await cdp.send("Runtime.evaluate", { expression: axeSource }, sessionId);
  const evaluated = await cdp.send("Runtime.evaluate", {
    awaitPromise: true,
    expression: "axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}}).then(r=>r.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target)})))",
    returnByValue: true,
  }, sessionId);
  if (evaluated.exceptionDetails !== undefined) throw new Error(JSON.stringify(evaluated.exceptionDetails));
  return evaluated.result.value;
}

function testAuthority(): SelfCareAuthority {
  return Object.freeze({
    listUnits() { return Object.freeze([{ unitReference: "u_T1hBTFdBTExFVF9VTklU", state: "OPERATIONAL" as const }]); },
    lifecycleAction() { return Object.freeze({ state: "PENDING" as const }); },
  });
}

function testResolver(authenticator: VirtualAuthenticator): CredentialResolver {
  return Object.freeze({
    resolve(accountReference: string, credentialId: string) {
      return accountReference === ACCOUNT && credentialId === authenticator.credential.credentialId
        ? authenticator.credential : undefined;
    },
  });
}

function fixture(
  now = Date.parse("2026-08-28T12:00:00Z"),
  authority: SelfCareAuthority = testAuthority(),
) {
  let current = now;
  const authenticator = new VirtualAuthenticator();
  const store = new ChallengeSessionStore(undefined, () => current, testResolver(authenticator));
  const application = new SelfCareApplication({ authority, store });
  const server = createSelfCareServer(application);
  return { application, authenticator, server, store, advance(milliseconds: number) { current += milliseconds; } };
}

async function listen(server: ReturnType<typeof createSelfCareServer>): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address !== null && typeof address !== "string");
  return `http://127.0.0.1:${address.port}`;
}

async function post(base: string, path: string, value: unknown, headers: Record<string, string> = {}) {
  const response = await fetch(`${base}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: typeof value === "string" ? value : JSON.stringify(value),
  });
  return { response, value: await response.json() as Record<string, any> };
}

async function begin(base: string) {
  return post(base, "/api/auth/challenges", { accountReference: ACCOUNT });
}

async function authenticate(base: string, authenticator: VirtualAuthenticator) {
  const challenge = await begin(base);
  return post(base, "/api/auth/assertions", {
    accountReference: ACCOUNT,
    assertion: authenticator.assertion(challenge.value.challenge),
  });
}

test("malformed request targets return a generic 400 and leave Self-Care available", async (t) => {
  const server = createSelfCareServer();
  t.after(() => server.close());
  const base = await listen(server);
  const result = await new Promise<{ status?: number; cache?: string; body: string }>((resolve, reject) => {
    const call = request(base, { path: "//[invalid" }, (response) => {
      let body = "";
      response.setEncoding("utf8").on("data", (chunk) => { body += chunk; });
      response.on("error", reject);
      response.on("end", () => resolve({ status: response.statusCode, cache: response.headers["cache-control"], body }));
    });
    call.on("error", reject);
    call.end();
  });
  assert.deepEqual(result, { status: 400, cache: "no-store", body: '{"error":"MALFORMED_INPUT_REJECTED"}' });
  assert.equal((await fetch(base)).status, 200);
});

test("AC4 sealed browser runs exact root axe pin over every Bulgarian and English self-care screen", async (t) => {
  const pin = await verifyRootAxePin(process.env.BGOW_AXE_CORE_VERSION);
  assert.equal(pin.version, EXPECTED_AXE_VERSION);
  assert.equal(pin.integrity, EXPECTED_AXE_INTEGRITY);
  const rootRequire = createRequire(new URL("../../../package.json", import.meta.url));
  const installed = rootRequire("axe-core/package.json") as { version: string };
  assert.equal(installed.version, EXPECTED_AXE_VERSION);
  const axeSource = await readFile(rootRequire.resolve("axe-core/axe.min.js"), "utf8");
  const subject = fixture();
  const base = await listen(subject.server);
  const chrome = await launchChrome();
  try {
    for (const path of SCREEN_PATHS) {
      for (const locale of ["bg", "en"] as const) {
        await navigate(chrome.cdp, chrome.sessionId, `${base}${path}?lang=${locale}`);
        if (path === "/status") {
          assert.equal(await evaluate(chrome, "document.querySelector('option[value=HOLD], option[value=REVOKE]')"), null);
          assert.equal(await evaluate(chrome, "document.getElementById('device-actions-heading').textContent"),
            locale === "bg" ? "Устройства" : "Devices");
        }
        assert.deepEqual(await axeViolations(chrome.cdp, chrome.sessionId, axeSource), [], `${path}?lang=${locale}`);
      }
    }
  } finally {
    chrome.cdp.close();
    chrome.process.kill("SIGTERM");
    subject.server.close();
  }
  t.diagnostic(`baseline axe scans: ${SCREEN_PATHS.length * 2}, violations: 0`);
});

test("AC4 absent migration and simultaneous multi-unit routes return 404 without state", async () => {
  const subject = fixture();
  const base = await listen(subject.server);
  try {
    for (const path of ["/migration", "/multi-unit", "/api/migration", "/api/multi-unit"]) {
      const response = await fetch(`${base}${path}`);
      assert.equal(response.status, 404, path);
      assert.deepEqual(await response.json(), { error: "ROUTE_NOT_FOUND" });
    }
    assert.deepEqual(subject.application.snapshot().security, { challenges: [], sessions: [] });
  } finally { subject.server.close(); }
});

test("AC4 CSRF attack rejects and protected response headers are no-store, no-referrer and nosniff", async () => {
  const subject = fixture();
  const base = await listen(subject.server);
  try {
    const authenticated = await authenticate(base, subject.authenticator);
    const attacked = await post(base, "/api/lifecycle-actions", { action: "REVOKE" }, {
      authorization: `Bearer ${authenticated.value.sessionId}`,
      "x-csrf-token": "attacker-token",
    });
    assert.equal(attacked.response.status, 400);
    assert.equal(attacked.value.error, "CSRF_REJECTED");
    assert.equal(attacked.response.headers.get("cache-control"), "no-store");
    assert.equal(attacked.response.headers.get("referrer-policy"), "no-referrer");
    assert.equal(attacked.response.headers.get("x-content-type-options"), "nosniff");
    const recovery = await post(base, "/api/recovery", {
      activationKind: "INITIAL", factors: [], lostUnitOverlap: false,
    }, { authorization: `Bearer ${authenticated.value.sessionId}` });
    assert.equal(recovery.response.status, 400);
    assert.equal(recovery.value.error, "CSRF_REJECTED");
  } finally { subject.server.close(); }
});

test("AC1 phishing and replay attacks reject with constant-shape assertion failure and one-use challenge", async () => {
  const phishing = fixture();
  const phishingBase = await listen(phishing.server);
  try {
    const challenge = await begin(phishingBase);
    const attacked = await post(phishingBase, "/api/auth/assertions", {
      accountReference: ACCOUNT,
      assertion: phishing.authenticator.assertion(challenge.value.challenge, { origin: "https://phishing.bg-open-wallet.test" }),
    });
    assert.equal(attacked.value.error, "ASSERTION_REJECTED");
  } finally { phishing.server.close(); }

  const replay = fixture();
  const replayBase = await listen(replay.server);
  try {
    const challenge = await begin(replayBase);
    const assertion = replay.authenticator.assertion(challenge.value.challenge);
    const accepted = await post(replayBase, "/api/auth/assertions", { accountReference: ACCOUNT, assertion });
    assert.equal(accepted.response.status, 200);
    const attacked = await post(replayBase, "/api/auth/assertions", { accountReference: ACCOUNT, assertion });
    assert.equal(attacked.value.error, "CHALLENGE_REPLAYED");
  } finally { replay.server.close(); }
});

test("AC1 lockout attack reaches exact fifth-failure threshold and blocks a valid assertion", async () => {
  const subject = fixture();
  const base = await listen(subject.server);
  try {
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const challenge = await begin(base);
      const attacked = await post(base, "/api/auth/assertions", {
        accountReference: ACCOUNT,
        assertion: subject.authenticator.assertion(challenge.value.challenge, { origin: "https://phishing.bg-open-wallet.test" }),
      });
      assert.equal(attacked.value.error, attempt === 5 ? "ACCOUNT_LOCKED" : "ASSERTION_REJECTED");
    }
    const challenge = await begin(base);
    const blocked = await post(base, "/api/auth/assertions", {
      accountReference: ACCOUNT, assertion: subject.authenticator.assertion(challenge.value.challenge),
    });
    assert.equal(blocked.value.error, "ACCOUNT_LOCKED");
  } finally { subject.server.close(); }
});

test("AC4 expiry and cancellation attacks cannot complete their assertions", async () => {
  const expiring = fixture();
  const expiryBase = await listen(expiring.server);
  try {
    const challenge = await begin(expiryBase);
    expiring.advance(300_000);
    const attacked = await post(expiryBase, "/api/auth/assertions", {
      accountReference: ACCOUNT, assertion: expiring.authenticator.assertion(challenge.value.challenge),
    });
    assert.equal(attacked.value.error, "CHALLENGE_EXPIRED");
  } finally { expiring.server.close(); }

  const cancelled = fixture();
  const cancellationBase = await listen(cancelled.server);
  try {
    const challenge = await begin(cancellationBase);
    const cancellation = await post(cancellationBase, "/api/auth/cancellations", { challenge: challenge.value.challenge });
    assert.deepEqual(cancellation.value, { state: "CANCELLED" });
    const attacked = await post(cancellationBase, "/api/auth/assertions", {
      accountReference: ACCOUNT, assertion: cancelled.authenticator.assertion(challenge.value.challenge),
    });
    assert.equal(attacked.value.error, "CHALLENGE_CANCELLED");
  } finally { cancelled.server.close(); }
});

test("AC2 lifecycle payload-leak attack leaves only opaque unit state and receipt", async () => {
  const overBroadUnit = {
    unitReference: "u_T1hBTFdBTExFVF9VTklU",
    state: "OPERATIONAL" as const,
    credential: "LEAKED_CREDENTIAL",
    history: [{ presentation: "LEAKED_HISTORY" }],
    secret: "LEAKED_SECRET",
    pid: "LEAKED_PID",
    egn: "LEAKED_EGN",
    reusable: "LEAKED_REUSABLE",
    key: "LEAKED_KEY",
  };
  const overBroadAuthority: SelfCareAuthority = Object.freeze({
    listUnits() { return Object.freeze([overBroadUnit]); },
    lifecycleAction() { return Object.freeze({ state: "PENDING" as const, secret: "LEAKED_SECRET" }); },
  });
  const subject = fixture(Date.parse("2026-08-28T12:00:00Z"), overBroadAuthority);
  const base = await listen(subject.server);
  try {
    const authenticated = await authenticate(base, subject.authenticator);
    const headers = {
      authorization: `Bearer ${authenticated.value.sessionId}`,
      "x-csrf-token": authenticated.value.csrfToken,
    };
    const unitsResponse = await fetch(`${base}/api/units`, { headers: { authorization: headers.authorization } });
    const units = await unitsResponse.json();
    assert.deepEqual(units, {
      units: [{ unitReference: "u_T1hBTFdBTExFVF9VTklU", state: "OPERATIONAL" }],
    });
    const action = await post(base, "/api/lifecycle-actions", { action: "REVOKE" }, headers);
    assert.equal(action.response.status, 202);
    assert.deepEqual(Object.keys(action.value).sort(), ["receipt", "state"]);
    const serialized = JSON.stringify({ units, action: action.value }).toLowerCase();
    for (const forbidden of ["credential", "history", "private", "pid", "egn", "reusable", "key", "secret"]) {
      assert.equal(serialized.includes(forbidden), false, `API leaked ${forbidden}`);
    }
  } finally { subject.server.close(); }
});

test("AC3 notice, support and account-independent controller rights APIs stay purpose-bound and payload-minimal", async () => {
  const subject = fixture();
  const base = await listen(subject.server);
  try {
    const authenticated = await authenticate(base, subject.authenticator);
    const headers = {
      authorization: `Bearer ${authenticated.value.sessionId}`,
      "x-csrf-token": authenticated.value.csrfToken,
    };
    const notice = await post(base, "/api/notices", {}, headers);
    assert.equal(notice.value.template, "UNIT_REVOKED_BG_EN_V1");
    assert.deepEqual(notice.value.retrySeconds, [0, 60, 300, 900, 3_600]);
    const support = await post(base, "/api/support", { runScope: "run-abcdefgh" }, headers);
    assert.equal(support.value.payloadTtlMilliseconds, 86_400_000);
    const rights = await post(base, "/api/rights", { controller: "controller-one", state: "intake" });
    assert.equal(rights.response.status, 202);
    assert.equal(rights.value.state, "intake");
    const serialized = JSON.stringify({ notice: notice.value, support: support.value, rights: rights.value }).toLowerCase();
    for (const forbidden of ["wallet", "credential", "activity", "returneddata", "returned_data", "stable-origin"]) {
      assert.equal(serialized.includes(forbidden), false, `handoff API leaked ${forbidden}`);
    }
  } finally { subject.server.close(); }
});

test("AC5 every non-WebAuthn recovery factor set is rejected and valid session exercises each lifecycle kind", async () => {
  const subject = fixture();
  const base = await listen(subject.server);
  const factors = ["SMS", "EMAIL", "STATIC_CODE", "LOST_UNIT"] as const;
  try {
    for (let mask = 0; mask < 2 ** factors.length; mask += 1) {
      const selected = factors.filter((_, index) => (mask & (1 << index)) !== 0);
      const attacked = await post(base, "/api/recovery", {
        activationKind: "INITIAL", factors: selected, lostUnitOverlap: false,
      });
      assert.equal(attacked.value.error, "RECOVERY_INDEPENDENT_WEBAUTHN_REQUIRED", selected.join("+") || "EMPTY");
    }
    const injected = await post(base, "/api/recovery", {
      activationKind: "INITIAL", factors: ["WEBAUTHN"], lostUnitOverlap: false,
    });
    assert.equal(injected.value.error, "RECOVERY_FACTOR_REJECTED");

    const unverified = subject.store.createUnverifiedSession(ACCOUNT);
    const provenanceAttack = await post(base, "/api/recovery", {
      activationKind: "INITIAL", factors: [], lostUnitOverlap: false,
    }, {
      authorization: `Bearer ${unverified.sessionId}`,
      "x-csrf-token": unverified.csrfToken,
    });
    assert.equal(provenanceAttack.response.status, 400);
    assert.equal(provenanceAttack.value.error, "RECOVERY_INDEPENDENT_WEBAUTHN_REQUIRED");

    const authenticated = await authenticate(base, subject.authenticator);
    const headers = {
      authorization: `Bearer ${authenticated.value.sessionId}`,
      "x-csrf-token": authenticated.value.csrfToken,
    };
    for (const activationKind of ["INITIAL", "ORDINARY_REISSUANCE"] as const) {
      const accepted = await post(base, "/api/recovery", { activationKind, factors: [], lostUnitOverlap: false }, headers);
      assert.equal(accepted.response.status, 202);
      assert.equal(accepted.value.result, "AUTHORIZED");
    }
    const replacement = await post(base, "/api/recovery", {
      activationKind: "LOST_UNIT_REPLACEMENT",
      factors: ["LOST_UNIT"],
      lostUnitOverlap: false,
      lostUnitPrerequisite: "COMPLETE_UNIT_TERMINAL_WIA_KA_INVALID_OUTBOX_COMMIT",
    }, headers);
    assert.equal(replacement.value.result, "AUTHORIZED");
    assert.equal(replacement.value.privateKeyRestore, "PROHIBITED");
    assert.equal(HOLDER_LIFECYCLE_PROFILE.terminalRevocation, "IRREVERSIBLE");
  } finally { subject.server.close(); }
});

const FULL_ORIGIN = WEBAUTHN_PROFILE.allowedOrigins[0];
const DEMO_ACCOUNT = Buffer.alloc(16, 1).toString("base64url");
const DEMO_ATTEMPT = Buffer.alloc(16, 2).toString("base64url");
const DEMO_BINDING = Buffer.alloc(32, 3).toString("base64url");

test("legacy BFF returns a generic 503 when its provider throws unexpectedly", async (t) => {
  let calls = 0;
  const server = createSelfCareServer(undefined, {
    async request() {
      calls++;
      throw new Error("private upstream diagnostic");
    },
  });
  t.after(() => server.close());
  const origin = await listen(server);
  const result = await post(origin, "/api/full/auth/start", { accountReference: DEMO_ACCOUNT }, { origin: FULL_ORIGIN });
  assert.equal(calls, 1);
  assert.equal(result.response.status, 503);
  assert.equal(result.response.headers.get("cache-control"), "no-store");
  assert.deepEqual(result.value, { error: "AUTHORITY_UNAVAILABLE" });
});

test("FULL routes are absent off profile and check the exact browser Origin before forwarding CSRF", async () => {
  const ordinary = createSelfCareServer(undefined, fullProvider("SYNTHETIC_E2E_V1", "http://wallet-provider"));
  const requests: unknown[] = [];
  const full = createSelfCareServer(undefined, {
    async request(operation, value, headers) {
      requests.push({ operation, value, headers });
      return { status: 400, value: { error: "ENROLLMENT_REFUSED" } };
    },
  });
  const [defaultUrl, fullUrl] = await Promise.all([listen(ordinary), listen(full)]);
  try {
    for (const path of ["/enroll", "/multi-unit", "/migration"]) {
      assert.equal((await fetch(defaultUrl + path)).status, 404);
      assert.equal((await fetch(fullUrl + path)).status, 200);
    }
    for (const operation of ["enrollment/start", "activation/start", "activation/complete"]) {
      assert.equal((await post(defaultUrl, "/api/full/" + operation, {}, { origin: FULL_ORIGIN })).response.status, 404);
    }
    assert.equal((await fetch(defaultUrl + "/full.js")).status, 404);
    const rights = await post(fullUrl, "/api/rights", { controller: "controller-one" });
    assert.equal(rights.response.status, 202);
    assert.equal(rights.value.state, "intake");
    const claimed = await post(fullUrl, "/api/rights", { controller: "controller-one", state: "completed" });
    assert.equal(claimed.response.status, 400);
    assert.equal((await post(fullUrl, "/api/notices", {})).response.status, 404);
    for (const origin of ["https://bg-open-wallet.test", FULL_ORIGIN + ":444", "null"]) {
      const result = await post(fullUrl, "/api/full/enrollment/complete", {}, { origin });
      assert.deepEqual(result.value, { error: "ORIGIN_REJECTED" });
    }
    assert.deepEqual((await post(fullUrl, "/api/full/enrollment/complete", {})).value, { error: "ORIGIN_REJECTED" });
    assert.deepEqual(requests, []);
    const forwarded = await post(fullUrl, "/api/full/enrollment/complete", { challenge: "challenge" }, {
      origin: FULL_ORIGIN, "x-csrf-token": "csrf",
    });
    assert.equal(forwarded.response.headers.get("cache-control"), "no-store");
    assert.deepEqual(requests, [{
      operation: "enrollment/complete", value: { challenge: "challenge" },
      headers: { authorization: undefined, csrf: "csrf" },
    }]);
  } finally {
    ordinary.close();
    full.close();
  }
});

async function evaluate(chrome: Awaited<ReturnType<typeof launchChrome>>, expression: string) {
  const evaluation = await chrome.cdp.send("Runtime.evaluate", {
    expression, returnByValue: true, userGesture: true,
  }, chrome.sessionId);
  assert.equal(evaluation.exceptionDetails, undefined, JSON.stringify(evaluation.exceptionDetails));
  return evaluation.result.value;
}

async function expectText(chrome: Awaited<ReturnType<typeof launchChrome>>, id: string, expected: string) {
  let actual = "";
  for (let attempt = 0; attempt < 120; attempt += 1) {
    actual = await evaluate(chrome, `document.getElementById(${JSON.stringify(id)}).textContent`);
    if (actual === expected) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  const error = await evaluate(chrome, 'document.getElementById("error")?.textContent');
  assert.equal(actual, expected, error || undefined);
}

test("FULL Bulgarian and English enrollment, multi-unit and migration states pass pinned browser axe", async (t) => {
  const pin = await verifyRootAxePin(process.env.BGOW_AXE_CORE_VERSION);
  assert.equal(pin.version, EXPECTED_AXE_VERSION);
  assert.equal(pin.integrity, EXPECTED_AXE_INTEGRITY);
  const rootRequire = createRequire(new URL("../../../package.json", import.meta.url));
  assert.equal(rootRequire("axe-core/package.json").version, EXPECTED_AXE_VERSION);
  const axeSource = await readFile(rootRequire.resolve("axe-core/axe.min.js"), "utf8");
  let scenario: "ready" | "expired" | "refused" | "error" = "ready";
  let unitScenario: "ready" | "empty" | "unknown" | "replacement" | "error" | "expired" = "ready";
  let activationScenario: "ready" | "error" | "expired" | "refused" = "ready";
  const firstUnit = Buffer.alloc(16, 7).toString("base64url");
  const secondUnit = Buffer.alloc(16, 8).toString("base64url");
  let revoked = false;
  let target: string | undefined;
  let auditCount = 0;
  let credentialId: string | undefined;
  function assertClientData(value: Record<string, unknown>) {
    const grease = "other_keys_can_be_added_here";
    if (grease in value) assert.equal(typeof value[grease], "string");
    assert.deepEqual(Object.keys(value).filter((key) => key !== grease).sort(), ["challenge", "crossOrigin", "origin", "type"]);
  }
  const provider: FullProvider = {
    async request(operation, value, headers) {
      if (operation === "enrollment/start") {
        if (scenario === "refused") return { status: 400, value: { error: "ENROLLMENT_REFUSED" } };
        if (scenario === "error") return { status: 503, value: { error: "AUTHORITY_UNAVAILABLE" } };
        assert.deepEqual(value, {
          accountReference: DEMO_ACCOUNT, attemptId: DEMO_ATTEMPT, bindingSecret: DEMO_BINDING,
        });
        return {
          status: 200,
          value: {
            challenge: Buffer.alloc(32, 4).toString("base64url"),
            confirmation: Buffer.alloc(32, 5).toString("base64url"),
            csrfToken: "enrollment-csrf",
            expiresAt: Date.now() + (scenario === "expired" ? -1 : 30_000),
          },
        };
      }
      if (operation === "enrollment/complete") {
        assert.equal(headers.csrf, "enrollment-csrf");
        assert.equal(value.credentialId, value.confirmationCredentialId);
        assert.equal(typeof value.attestationObject, "string");
        const registration = JSON.parse(Buffer.from(String(value.clientDataJSON), "base64url").toString());
        assertClientData(registration);
        assert.equal(registration.crossOrigin, false);
        assert.equal(registration.type, "webauthn.create");
        assert.equal(registration.origin, FULL_ORIGIN);
        const confirmation = JSON.parse(Buffer.from(String(value.confirmationClientDataJSON), "base64url").toString());
        assertClientData(confirmation);
        assert.equal(confirmation.crossOrigin, false);
        assert.equal(confirmation.type, "webauthn.get");
        assert.equal(confirmation.challenge, Buffer.alloc(32, 5).toString("base64url"));
        assert.equal(confirmation.origin, FULL_ORIGIN);
        assert.equal((Buffer.from(String(value.confirmationAuthenticatorData), "base64url")[32] & 4), 4);
        credentialId = String(value.credentialId);
        return { status: 200, value: { state: "ENROLLED" } };
      }
      if (operation === "enrollment/cancel") return { status: 200, value: { state: "CANCELLED" } };
      if (operation === "auth/start" || operation === "lifecycle/start") {
        if (operation === "lifecycle/start") {
          assert.equal(headers.csrf, "session-csrf");
          target = String(value.unitReference);
          if (value.action === "HOLD") return { status: 400, value: { error: "UNIT_REFERENCE_REJECTED" } };
        }
        return { status: 200, value: { challenge: Buffer.alloc(32, 6).toString("base64url"), expiresAt: Date.now() + 15_000 } };
      }
      if (operation === "auth/complete") {
        assert.equal(value.credentialId, credentialId);
        return { status: 200, value: { sessionId: "session", csrfToken: "session-csrf", expiresAt: Date.now() + 90_000 } };
      }
      if (operation === "units") {
        if (unitScenario === "error") return { status: 503, value: { error: "AUTHORITY_UNAVAILABLE" } };
        if (unitScenario === "expired") return { status: 400, value: { error: "SESSION_EXPIRED" } };
        return { status: 200, value: { units: unitScenario === "empty" ? [] : [
          ...(unitScenario === "replacement" ? [] : [{ unitReference: firstUnit, state: "OPERATIONAL" }]),
          { unitReference: secondUnit, state: unitScenario === "unknown" ? "UNRECOGNIZED" : revoked ? "REVOKED" : "OPERATIONAL" },
        ] } };
      }
      if (operation === "activation/start") {
        assert.deepEqual(value, { attemptId: DEMO_ATTEMPT, bindingSecret: DEMO_BINDING });
        assert.equal(headers.csrf, "session-csrf");
        if (activationScenario === "error") return { status: 503, value: { error: "AUTHORITY_UNAVAILABLE" } };
        if (activationScenario === "expired") return { status: 400, value: { error: "ENROLLMENT_EXPIRED" } };
        if (activationScenario === "refused") return { status: 400, value: { error: "ENROLLMENT_REFUSED" } };
        return { status: 200, value: { challenge: Buffer.alloc(32, 7).toString("base64url"), expiresAt: Date.now() + 15_000 } };
      }
      if (operation === "activation/complete") {
        assert.equal(headers.authorization, "Bearer session");
        assert.equal(value.credentialId, credentialId);
        assert.equal(JSON.parse(Buffer.from(String(value.clientDataJSON), "base64url").toString()).challenge, value.challenge);
        return { status: 200, value: { state: "ACTIVATION_APPROVED", unitReference: secondUnit } };
      }
      assert.equal(operation, "lifecycle/complete");
      assert.equal(headers.authorization, "Bearer session");
      assert.equal(headers.csrf, "session-csrf");
      assert.equal(value.credentialId, credentialId);
      assert.equal(target, secondUnit);
      revoked = true;
      return { status: 200, value: { state: "REVOKED", receipt: "receipt" } };
    },
  };
  const server = createSelfCareServer(undefined, provider);
  const base = await listen(server);
  const chrome = await launchChrome();
  let proxyError: unknown;
  try {
    chrome.cdp.on("Fetch.requestPaused", ({ requestId, request }) => {
      void (async () => {
        try {
          const headers = new Headers(request.headers);
          headers.delete("host");
          const response = await fetch(base + request.url.slice(FULL_ORIGIN.length), {
            method: request.method, body: request.postData, headers,
          });
          const responseHeaders = [...response.headers].map(([name, value]) => ({ name, value }));
          await chrome.cdp.send("Fetch.fulfillRequest", {
            requestId, responseCode: response.status, responseHeaders,
            body: Buffer.from(await response.arrayBuffer()).toString("base64"),
          }, chrome.sessionId);
        } catch (error) {
          proxyError = error;
          await chrome.cdp.send("Fetch.failRequest", { requestId, errorReason: "Failed" }, chrome.sessionId);
        }
      })();
    });
    await chrome.cdp.send("Fetch.enable", { patterns: [{ urlPattern: FULL_ORIGIN + "/*" }] }, chrome.sessionId);
    await chrome.cdp.send("WebAuthn.enable", {}, chrome.sessionId);
    const prepare = async () => {
      await evaluate(chrome, `
        document.getElementById("enrollment-account").value = ${JSON.stringify(DEMO_ACCOUNT)};
        document.getElementById("attempt-id").value = ${JSON.stringify(DEMO_ATTEMPT)};
        document.getElementById("binding-secret").value = ${JSON.stringify(DEMO_BINDING)};
        document.getElementById("enrollment-prepare").click();`);
    };
    for (const locale of ["bg", "en"] as const) {
      const { authenticatorId } = await chrome.cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true,
      } }, chrome.sessionId);
      const expected = locale === "bg" ? {
        ready: "Записването е подготвено. Създайте ключа за достъп.",
        enrolled: "Ключът за възстановяване е записан.",
        authReady: "Входът е подготвен. Потвърдете с ключа си.",
        signedIn: "Влязохте с независимия си ключ за достъп.",
        revoked: "Достъпът до портфейла от това устройство е окончателно прекратен.",
        expired: "Записването изтече. Подгответе го отново.",
        refused: "Записването е отказано. Проверете данните за активиране.",
        error: "Връзката с доставчика прекъсна. Проверете състоянието, преди да повторите действието.",
        emptyUnits: "Няма устройства за този профил.",
        unitsLoaded: "Състоянията на устройствата са обновени.",
        unitRefused: "Изберете устройство от актуалния списък.",
        sessionExpired: "Защитената сесия изтече. Влезте отново.",
        approved: "Активирането е потвърдено. Довършете го в новия портфейл.",
      } : {
        ready: "Enrollment is ready. Create your passkey.",
        enrolled: "Your recovery passkey is saved.",
        authReady: "Sign-in is ready. Confirm with your passkey.",
        signedIn: "You signed in with your independent passkey.",
        revoked: "This device's access to the wallet has been permanently revoked.",
        expired: "Enrollment expired. Prepare it again.",
        refused: "Enrollment was refused. Check your activation details.",
        error: "The provider connection was interrupted. Check the status before trying the action again.",
        emptyUnits: "There are no devices for this account.",
        unitsLoaded: "Device statuses are up to date.",
        unitRefused: "Choose a device from the current list.",
        sessionExpired: "Your protected session expired. Sign in again.",
        approved: "Activation approved. Finish activating in the new wallet.",
      };
      const audit = async (state: string) => {
        assert.deepEqual(await axeViolations(chrome.cdp, chrome.sessionId, axeSource), [], `${locale}/${state}`);
        auditCount++;
      };
      const login = async () => {
        await evaluate(chrome, `
          document.getElementById('full-account').value = ${JSON.stringify(DEMO_ACCOUNT)};
          document.getElementById('full-auth-prepare').click();`);
        await expectText(chrome, "status", expected.authReady);
        await evaluate(chrome, "document.getElementById('full-auth-confirm').click()");
        await expectText(chrome, "status", expected.signedIn);
      };
      revoked = false;
      unitScenario = "ready";
      await navigate(chrome.cdp, chrome.sessionId, `${FULL_ORIGIN}/enroll?lang=${locale}`);
      assert.equal(await evaluate(chrome, "document.documentElement.lang"), locale);
      assert.doesNotMatch(await evaluate(chrome, "document.body.textContent"), /SYNTHETIC TEST \/ NOT CERTIFIED/);
      await audit("empty");

      scenario = "ready";
      await prepare();
      await expectText(chrome, "status", expected.ready);
      assert.equal(await evaluate(chrome, "document.activeElement.id"), "enrollment-create");
      assert.equal(await evaluate(chrome, "document.getElementById('binding-secret').value"), "");
      await audit("challenge-ready");

      await evaluate(chrome, "document.getElementById('enrollment-create').click()");
      await expectText(chrome, "status", expected.enrolled);
      assert.equal(await evaluate(chrome, "document.getElementById('enrollment-next').hidden"), false);
      await audit("enrolled");

      await login();
      await evaluate(chrome, "document.getElementById('full-load-unit').click()");
      await expectText(chrome, "status", expected.unitsLoaded);
      await audit("populated");

      await evaluate(chrome, `
        document.getElementById("full-unit-reference").value = ${JSON.stringify(secondUnit)};
        document.getElementById("full-action").value = "REVOKE";
        document.getElementById("full-unit-reference").dispatchEvent(new Event("change"));
        document.querySelector("#full-lifecycle-form button").click();`);
      await expectText(chrome, "status", expected.revoked);
      assert.equal(await evaluate(chrome, "document.getElementById('mailbox-link').hidden"), false);
      await audit("lifecycle-completed");

      for (const state of ["expired", "refused", "error"] as const) {
        scenario = state;
        await navigate(chrome.cdp, chrome.sessionId, `${FULL_ORIGIN}/enroll?lang=${locale}&scenario=${state}`);
        await prepare();
        await expectText(chrome, "error", expected[state]);
        await audit(state);
      }
      assert.equal(await evaluate(chrome, "localStorage.length + sessionStorage.length"), 0);

      await navigate(chrome.cdp, chrome.sessionId, `${FULL_ORIGIN}/multi-unit?lang=${locale}`);
      await login();
      revoked = false;
      unitScenario = "empty";
      const load = () => evaluate(chrome, `document.getElementById('status').textContent = "";
        document.getElementById('full-load-unit').click();`);
      await load();
      await expectText(chrome, "status", expected.emptyUnits);
      await audit("multi-unit/empty");

      unitScenario = "ready";
      await load();
      await expectText(chrome, "status", expected.unitsLoaded);
      assert.deepEqual(await evaluate(chrome,
        "Array.from(document.querySelectorAll('#full-unit-list code'), node => node.textContent)"), [firstUnit, secondUnit]);
      assert.deepEqual(await evaluate(chrome,
        "Array.from(document.querySelector('#full-unit-reference').options, node => node.value)"), ["", firstUnit, secondUnit]);
      await audit("multi-unit/populated");

      unitScenario = "unknown";
      await load();
      await expectText(chrome, "status", expected.unitsLoaded);
      const unknown = await evaluate(chrome, "document.querySelector('#full-unit-list [data-state=UNRECOGNIZED]').textContent");
      assert.ok(unknown.includes(locale === "bg" ? "Неизвестно състояние" : "Unknown status"));
      assert.doesNotMatch(unknown, /UNRECOGNIZED/);
      unitScenario = "ready";

      const selected = () => evaluate(chrome, "document.querySelector('#full-unit-reference').value");
      assert.equal(await selected(), "");
      await evaluate(chrome, `document.querySelector('#full-unit-reference').value = ${JSON.stringify(firstUnit)};
        document.querySelector('#full-unit-reference').dispatchEvent(new Event('change'));`);
      await load();
      await expectText(chrome, "status", expected.unitsLoaded);
      assert.equal(await selected(), firstUnit);
      assert.match(await evaluate(chrome, "document.querySelector('#full-action-summary').textContent"), new RegExp(firstUnit));
      unitScenario = "replacement";
      await load();
      await expectText(chrome, "status", expected.unitsLoaded);
      assert.equal(await evaluate(chrome, "document.querySelector('#full-unit-reference').options.length"), 2);
      assert.equal(await selected(), "");
      assert.equal(await evaluate(chrome, "document.querySelector('#full-action-confirm').disabled"), true);
      unitScenario = "ready";
      await load();
      await expectText(chrome, "status", expected.unitsLoaded);
      assert.equal(await evaluate(chrome, "document.querySelector('#full-unit-reference').options.length"), 3);

      await evaluate(chrome, `
        document.getElementById("full-unit-reference").value = ${JSON.stringify(firstUnit)};
        document.getElementById("full-action").value = "HOLD";
        document.getElementById("full-unit-reference").dispatchEvent(new Event("change"));
        document.querySelector("#full-lifecycle-form button").click();`);
      await expectText(chrome, "error", expected.unitRefused);
      await audit("multi-unit/refused");
      unitScenario = "error";
      await load();
      await expectText(chrome, "error", expected.error);
      await audit("multi-unit/error");
      unitScenario = "expired";
      await load();
      await expectText(chrome, "error", expected.sessionExpired);
      assert.equal(await evaluate(chrome, "document.getElementById('device-controls').hidden"), true);
      await audit("multi-unit/expired");

      await navigate(chrome.cdp, chrome.sessionId, `${FULL_ORIGIN}/migration?lang=${locale}`);
      assert.equal(await evaluate(chrome, "document.querySelectorAll('#scope-heading + ol li').length"), 3);
      await login();
      assert.equal(await evaluate(chrome, "document.getElementById('activation-receipt').hidden"), true);
      await audit("migration/empty");
      const approve = () => evaluate(chrome, `
        document.getElementById("additional-attempt").value = ${JSON.stringify(DEMO_ATTEMPT)};
        document.getElementById("additional-binding").value = ${JSON.stringify(DEMO_BINDING)};
        document.querySelector("#additional-activation-form button").click();`);
      activationScenario = "ready";
      await approve();
      await expectText(chrome, "status", expected.approved);
      assert.equal(await evaluate(chrome, "document.getElementById('activation-unit-reference').textContent"), secondUnit);
      assert.equal(await evaluate(chrome, "document.getElementById('activation-receipt').hidden"), false);
      await audit("migration/populated");
      for (const state of ["error", "refused", "expired"] as const) {
        activationScenario = state;
        await approve();
        await expectText(chrome, "error", expected[state]);
        assert.equal(await evaluate(chrome, "document.getElementById('activation-receipt').hidden"), true);
        assert.equal(await evaluate(chrome, "document.getElementById('additional-binding').value"), "");
        await audit(`migration/${state}`);
      }
      assert.equal(await evaluate(chrome, "localStorage.length + sessionStorage.length"), 0);
      await navigate(chrome.cdp, chrome.sessionId, `${FULL_ORIGIN}/rights?lang=${locale}`);
      assert.equal(await evaluate(chrome, "document.querySelector('#authentication-form, #rights-state') === null"), true);
      await audit("independent-rights-intake");
      assert.equal(proxyError, undefined);
      await chrome.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId }, chrome.sessionId);
    }
    assert.equal(auditCount, 38);
    t.diagnostic(`${auditCount} axe scans passed, including 20 multi-unit and migration scans`);
  } finally {
    chrome.cdp.close();
    chrome.process.kill("SIGTERM");
    server.close();
  }
});
