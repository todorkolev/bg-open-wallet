import assert from "node:assert/strict";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import test from "node:test";

import { ReferenceVerifierApplication, type VerifierEntropy } from "../src/application.ts";
import { verifyRootAxePin } from "../src/axe-pin.ts";
import { createVerifierServer } from "../src/server.ts";

const CHROME_PATH = "/work/web-dependencies/browser/chrome-headless-shell-linux64/chrome-headless-shell";
const CHROME_LIBRARY_PATH = "/work/web-dependencies/runtime/usr/lib/x86_64-linux-gnu:/work/web-dependencies/browser/chrome-headless-shell-linux64";
const EXPECTED_USE_CASE_IDS = ["RP-SYN-EGOV-LOGIN", "RP-SYN-AGE-CHECK"] as const;
const EXPECTED_AXE_VERSION = "4.10.3";
const EXPECTED_AXE_INTEGRITY = "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==";
const EXPECTED_RESULT_STATES = ["VALID", "INVALID", "INDETERMINATE", "UNSUPPORTED"] as const;

class CountingEntropy implements VerifierEntropy {
  calls = 0;
  opaque(): string {
    this.calls += 1;
    return `integration-${this.calls.toString().padStart(16, "0")}`;
  }
}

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
    "--remote-debugging-port=0", "--remote-allow-origins=*", "--user-data-dir=/work/verifier-browser-profile",
    "about:blank",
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

async function post(base: string, path: string, value: unknown) {
  const response = await fetch(`${base}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof value === "string" ? value : JSON.stringify(value),
  });
  return { response, value: await response.json() as Record<string, any> };
}

test("AC4 sealed provisioned browser runs exact root axe pin over both verifier and assisted fixtures", async () => {
  const pin = await verifyRootAxePin(process.env.BGOW_AXE_CORE_VERSION);
  assert.equal(pin.version, EXPECTED_AXE_VERSION);
  assert.equal(pin.integrity, EXPECTED_AXE_INTEGRITY);
  const rootRequire = createRequire(join(process.cwd(), "package.json"));
  const installed = rootRequire("axe-core/package.json") as { version: string };
  assert.equal(installed.version, EXPECTED_AXE_VERSION);
  const axeSource = await readFile(rootRequire.resolve("axe-core/axe.min.js"), "utf8");

  const application = new ReferenceVerifierApplication();
  const server = createVerifierServer(application);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address !== null && typeof address !== "string");
  const base = `http://127.0.0.1:${address.port}`;
  const chrome = await launchChrome();
  try {
    for (const useCaseId of EXPECTED_USE_CASE_IDS) {
      for (const locale of ["bg", "en"] as const) {
        await navigate(chrome.cdp, chrome.sessionId, `${base}/?use_case=${useCaseId}&lang=${locale}`);
        assert.deepEqual(await axeViolations(chrome.cdp, chrome.sessionId, axeSource), []);
      }
      const reference = application.issueAssistedReference(useCaseId, "run-browser01");
      for (const locale of ["bg", "en"] as const) {
        await navigate(chrome.cdp, chrome.sessionId, `${base}/assisted/${reference.reference}?lang=${locale}`);
        assert.deepEqual(await axeViolations(chrome.cdp, chrome.sessionId, axeSource), []);
      }
    }
  } finally {
    chrome.cdp.close();
    chrome.process.kill("SIGTERM");
    server.close();
  }
});

test("AC1 typed result API renders every state in the requested locale", async () => {
  const application = new ReferenceVerifierApplication();
  const server = createVerifierServer(application);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address !== null && typeof address !== "string");
  const base = `http://127.0.0.1:${address.port}`;
  try {
    for (const locale of ["bg", "en"] as const) {
      const expectedPrefix = locale === "bg" ? "Типизиран резултат: " : "Typed result: ";
      const otherPrefix = locale === "bg" ? "Typed result: " : "Типизиран резултат: ";
      for (const state of EXPECTED_RESULT_STATES) {
        const started = await post(base, "/api/presentations", {
          useCaseId: "RP-SYN-EGOV-LOGIN",
          channel: "ONLINE_OPENID4VP",
          requestedClaims: ["family_name", "given_name", "personal_administrative_number"],
        });
        const completed = await post(base, `/api/presentation-results?lang=${locale}`, {
          requestId: started.value.requestId,
          state,
          findingCodes: [],
          ...(state === "VALID" ? { claims: {
            family_name: "Synthetic",
            given_name: "Person",
            personal_administrative_number: "SYN-0001",
          } } : {}),
        });
        assert.equal(completed.response.status, 200);
        assert.ok(completed.value.rendered.includes(`${expectedPrefix}${state}`));
        assert.equal(completed.value.rendered.includes(`${otherPrefix}${state}`), false);
      }
    }
  } finally {
    server.close();
  }
});

test("AC4 local API integration covers disabled channels expiry cancellation replay malformed input and privacy leakage", async () => {
  let now = Date.parse("2026-08-24T12:00:00Z");
  const entropy = new CountingEntropy();
  const application = new ReferenceVerifierApplication(entropy, () => now);
  const server = createVerifierServer(application);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address !== null && typeof address !== "string");
  const base = `http://127.0.0.1:${address.port}`;
  try {
    const disabled = await post(base, "/api/presentations", {
      useCaseId: "RP-SYN-EGOV-LOGIN",
      channel: "BROWSER_DC_API",
      requestedClaims: ["family_name", "given_name", "personal_administrative_number"],
    });
    assert.equal(disabled.response.status, 400);
    assert.equal(disabled.value.error, "UNSUPPORTED_CHANNEL_BEFORE_REQUEST_OR_STATE");
    assert.equal(entropy.calls, 0);
    assert.deepEqual(application.storedStateSnapshot(), { activeRequests: [], assistedReferences: [], replayDigests: [] });

    const malformed = await post(base, "/api/presentations", "{not-json");
    assert.equal(malformed.response.status, 400);
    assert.equal(malformed.value.error, "MALFORMED_INPUT_REJECTED");
    assert.equal(entropy.calls, 0);

    const expiring = await post(base, "/api/presentations", {
      useCaseId: "RP-SYN-AGE-CHECK", channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"],
    });
    now += 300_000;
    const expired = await post(base, "/api/presentation-results", {
      requestId: expiring.value.requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true },
    });
    assert.equal(expired.value.error, "REQUEST_EXPIRED");

    const cancellable = await post(base, "/api/presentations", {
      useCaseId: "RP-SYN-AGE-CHECK", channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"],
    });
    const cancelled = await post(base, "/api/presentation-cancellations", { requestId: cancellable.value.requestId });
    assert.deepEqual(cancelled.value, { state: "CANCELLED" });
    const afterCancellation = await post(base, "/api/presentation-results", {
      requestId: cancellable.value.requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true },
    });
    assert.equal(afterCancellation.value.error, "REQUEST_NOT_FOUND_OR_REPLAYED");

    const accepted = await post(base, "/api/presentations", {
      useCaseId: "RP-SYN-AGE-CHECK", channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"],
    });
    const result = { requestId: accepted.value.requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true } };
    const completed = await post(base, "/api/presentation-results", result);
    assert.equal(completed.response.status, 200);
    assert.equal(completed.value.result.state, "VALID");
    const serialized = JSON.stringify({ response: completed.value, stored: application.storedStateSnapshot() }).toLowerCase();
    for (const forbidden of ["birth_date", "exact_age", "credential", "wallet_id", "subject_id", "raw_response"]) {
      assert.equal(serialized.includes(forbidden), false, `API or state leaked ${forbidden}`);
    }
    const replay = await post(base, "/api/presentation-results", result);
    assert.equal(replay.value.error, "REQUEST_NOT_FOUND_OR_REPLAYED");
  } finally {
    server.close();
  }
});
