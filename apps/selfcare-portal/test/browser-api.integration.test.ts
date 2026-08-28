import assert from "node:assert/strict";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import test from "node:test";

import { SelfCareApplication, type SelfCareAuthority } from "../src/application.ts";
import { verifyRootAxePin } from "../src/axe-pin.ts";
import { ChallengeSessionStore } from "../src/challenge-session-store.ts";
import { HOLDER_LIFECYCLE_PROFILE, SCREEN_PATHS } from "../src/profile.ts";
import { createSelfCareServer } from "../src/server.ts";
import { VirtualAuthenticator, type CredentialResolver } from "../src/webauthn.ts";

const CHROME_PATH = "/work/web-dependencies/browser/chrome-headless-shell-linux64/chrome-headless-shell";
const CHROME_LIBRARY_PATH = "/work/web-dependencies/runtime/usr/lib/x86_64-linux-gnu:/work/web-dependencies/browser/chrome-headless-shell-linux64";
const EXPECTED_AXE_VERSION = "4.10.3";
const EXPECTED_AXE_INTEGRITY = "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==";
const ACCOUNT = "a_b3BhcXVlX2FjY291bnQ";

class Cdp {
  readonly #socket: WebSocket;
  #nextId = 1;
  readonly #pending = new Map<number, { reject(reason: unknown): void; resolve(value: unknown): void }>();

  private constructor(socket: WebSocket) {
    this.#socket = socket;
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data));
      if (typeof message.id !== "number") return;
      const pending = this.#pending.get(message.id);
      if (pending === undefined) return;
      this.#pending.delete(message.id);
      if (message.error !== undefined) pending.reject(new Error(JSON.stringify(message.error)));
      else pending.resolve(message.result);
    });
  }

  static async connect(url: string): Promise<Cdp> {
    const socket = new WebSocket(url);
    await new Promise<void>((resolve, reject) => {
      socket.addEventListener("open", () => resolve(), { once: true });
      socket.addEventListener("error", () => reject(new Error("CDP_SOCKET_OPEN_REJECTED")), { once: true });
    });
    return new Cdp(socket);
  }

  send(method: string, params: Record<string, unknown> = {}, sessionId?: string): Promise<any> {
    const id = this.#nextId++;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      this.#socket.send(JSON.stringify({ id, method, params, ...(sessionId === undefined ? {} : { sessionId }) }));
    });
  }

  close(): void { this.#socket.close(); }
}

async function launchChrome(): Promise<{ cdp: Cdp; process: ChildProcessWithoutNullStreams; sessionId: string }> {
  const browser = spawn(CHROME_PATH, [
    "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-proxy-server",
    "--remote-debugging-port=0", "--remote-allow-origins=*",
    `--user-data-dir=/work/selfcare-browser-profile-${process.pid}`, "about:blank",
  ], { env: { ...process.env, HOME: "/work/web-dependencies/home", LD_LIBRARY_PATH: CHROME_LIBRARY_PATH } });
  const webSocketUrl = await new Promise<string>((resolve, reject) => {
    let output = "";
    const timeout = setTimeout(() => reject(new Error(`CHROME_START_TIMEOUT:${output}`)), 15_000);
    browser.stderr.on("data", (chunk) => {
      output += String(chunk);
      const match = /DevTools listening on (ws:\/\/[^\s]+)/.exec(output);
      if (match !== null) { clearTimeout(timeout); resolve(match[1]); }
    });
    browser.once("exit", (code) => { clearTimeout(timeout); reject(new Error(`CHROME_EXITED:${code}:${output}`)); });
  });
  const cdp = await Cdp.connect(webSocketUrl);
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Page.enable", {}, sessionId);
  return { cdp, process: browser, sessionId };
}

async function navigate(cdp: Cdp, sessionId: string, url: string): Promise<void> {
  await cdp.send("Page.navigate", { url }, sessionId);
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

test("AC4 sealed browser runs exact root axe pin over every Bulgarian and English self-care screen", async () => {
  const pin = await verifyRootAxePin(process.env.BGOW_AXE_CORE_VERSION);
  assert.equal(pin.version, EXPECTED_AXE_VERSION);
  assert.equal(pin.integrity, EXPECTED_AXE_INTEGRITY);
  const rootRequire = createRequire(join(process.cwd(), "package.json"));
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
        assert.deepEqual(await axeViolations(chrome.cdp, chrome.sessionId, axeSource), [], `${path}?lang=${locale}`);
      }
    }
  } finally {
    chrome.cdp.close();
    chrome.process.kill("SIGTERM");
    subject.server.close();
  }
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
