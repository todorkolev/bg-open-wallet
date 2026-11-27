import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { tmpdir } from "node:os";
import test from "node:test";

import { HttpVerifierTransport, VerifierBackendError } from "../../../packages/rp-sdk/src/index.ts";
import { ReferenceVerifierApplication } from "../src/application.ts";
import { verifyRootAxePin } from "../src/axe-pin.ts";
import { FULL_PROFILE, MEMBERSHIP_TYPE } from "../src/profile.ts";
import {
  AGE, AGE_PROOF, AGE_PROOF_DATA, AGE_PROOF_RESULT, BROWSER_ENGAGEMENT, fixture, INTERMEDIARY_ORIGIN,
  listen, LOGIN, MEMBERSHIP, post, REQUEST_ID, RP_ORIGIN, RUN_ID, temporaryStore,
} from "./portal-fixture.ts";

const WEB_ROOT = process.env.BGOW_VERIFIER_TEST_WEB_ROOT ?? "/work/web-dependencies";
const CHROME_DIRECTORY = join(WEB_ROOT, "browser", "chrome-headless-shell-linux64");
const CHROME_PATH = join(CHROME_DIRECTORY, "chrome-headless-shell");
const CHROME_LIBRARY_PATH = `${join(WEB_ROOT, "runtime/usr/lib/x86_64-linux-gnu")}:${CHROME_DIRECTORY}`;
const EXPECTED_AXE_VERSION = "4.10.3";
const EXPECTED_AXE_INTEGRITY = "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==";
const EXPECTED_RESULT_STATES = ["VALID", "INVALID", "INDETERMINATE", "UNSUPPORTED"] as const;
const SYNTHETIC_CLAIMS = { family_name: "<Synthetic>", given_name: "Person", personal_administrative_number: "SYN-0001" };
const MEMBERSHIP_CLAIMS = { given_name: "<Synthetic>", member: true };
const JAR = "signed.synthetic.request";
const ENCRYPTED_RESPONSE = "header..iv.ciphertext.tag";

class Cdp {
  readonly #socket: WebSocket;
  #nextId = 1;
  readonly #pending = new Map<number, { reject(reason: unknown): void; resolve(value: unknown): void; timeout: NodeJS.Timeout }>();
  readonly #listeners = new Map<string, (params: any) => void>();

  private constructor(socket: WebSocket) {
    this.#socket = socket;
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data));
      if (typeof message.id !== "number") {
        this.#listeners.get(message.method)?.(message.params);
        return;
      }
      const pending = this.#pending.get(message.id);
      if (pending === undefined) return;
      this.#pending.delete(message.id);
      clearTimeout(pending.timeout);
      if (message.error !== undefined) pending.reject(new Error(JSON.stringify(message.error)));
      else pending.resolve(message.result);
    });
  }

  on(method: string, handler: (params: any) => void): void {
    this.#listeners.set(method, handler);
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
      const timeout = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`CDP_COMMAND_TIMEOUT: ${method}`));
      }, 10_000);
      this.#pending.set(id, { resolve, reject, timeout });
      this.#socket.send(JSON.stringify({ id, method, params, ...(sessionId === undefined ? {} : { sessionId }) }));
    });
  }

  close(): void {
    for (const pending of this.#pending.values()) {
      clearTimeout(pending.timeout);
      pending.reject(new Error("CDP_CLOSED"));
    }
    this.#pending.clear();
    this.#socket.close();
  }
}

async function launchChrome(): Promise<{ cdp: Cdp; process: ChildProcessWithoutNullStreams; sessionId: string; profile: string }> {
  const version = spawnSync(CHROME_PATH, ["--version"], { encoding: "utf8", env: { ...process.env, LD_LIBRARY_PATH: CHROME_LIBRARY_PATH } });
  assert.equal(version.stdout?.trim(), "Google Chrome for Testing 152.0.7977.54", version.error?.message);
  const profile = await mkdtemp(join(tmpdir(), "verifier-chrome-"));
  const browser = spawn(CHROME_PATH, [
    "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-proxy-server",
    "--remote-debugging-port=0", "--remote-allow-origins=*",
    "about:blank",
  ], { env: { ...process.env, TMPDIR: profile, LD_LIBRARY_PATH: CHROME_LIBRARY_PATH } });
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
  return { cdp, process: browser, sessionId, profile };
}

async function navigate(cdp: Cdp, sessionId: string, url: string): Promise<void> {
  const navigation = await cdp.send("Page.navigate", { url }, sessionId).catch((error) => {
    throw new Error(`Could not navigate to ${url}`, { cause: error });
  });
  assert.equal(navigation.errorText, undefined);
  await waitFor(cdp, sessionId, `location.href === ${JSON.stringify(url)} && document.readyState === "complete"`);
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

async function evaluate(cdp: Cdp, sessionId: string, expression: string, userGesture = false) {
  const reply = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, userGesture }, sessionId);
  if (reply.exceptionDetails) throw new Error(JSON.stringify(reply.exceptionDetails));
  return reply.result.value;
}

async function waitFor(cdp: Cdp, sessionId: string, expression: string): Promise<void> {
  for (let attempt = 0; attempt < 150; attempt++) {
    if (await evaluate(cdp, sessionId, expression)) return;
    await new Promise((resolve) => setTimeout(resolve, 30));
  }
  throw new Error(`PAGE_STATE_TIMEOUT: ${expression}`);
}

type PausedRequest = {
  requestId: string;
  request: { url: string; method: string; headers: Record<string, string>; postData?: string };
};

async function connectSyntheticBrowserActors(cdp: Cdp, sessionId: string, portalBase: string) {
  const forwards: string[] = [];
  const failures: unknown[] = [];
  const cors = { "access-control-allow-origin": RP_ORIGIN, "cache-control": "no-store" };
  async function route({ requestId, request }: PausedRequest) {
    const url = new URL(request.url);
    let status = 200;
    let headers: Headers;
    let body: string;
    if (url.origin === RP_ORIGIN) {
      const reply = await fetch(portalBase + url.pathname + url.search, {
        method: request.method,
        ...(request.postData === undefined ? {} : {
          body: request.postData,
          headers: { "content-type": "application/json", "sec-fetch-site": "same-origin" },
        }),
      });
      status = reply.status;
      headers = reply.headers;
      body = await reply.text();
    } else {
      assert.equal(url.origin, INTERMEDIARY_ORIGIN);
      if (request.method === "GET") {
        assert.equal(url.href, BROWSER_ENGAGEMENT);
        body = JAR;
        headers = new Headers({ ...cors, "content-type": "application/oauth-authz-req+jwt" });
      } else {
        assert.equal(request.method, "POST");
        assert.equal(url.pathname, `/oid4vp/browser-response/${REQUEST_ID}`);
        assert.equal(request.postData, `response=${ENCRYPTED_RESPONSE}`);
        forwards.push(request.postData);
        body = "{}";
        headers = new Headers({ ...cors, "content-type": "application/json" });
      }
    }
    const responseHeaders = [...headers].filter(([name]) =>
      ["access-control-allow-origin", "cache-control", "content-security-policy", "content-type", "referrer-policy", "x-content-type-options"].includes(name)
    ).map(([name, value]) => ({ name, value }));
    responseHeaders.push({ name: "content-length", value: String(Buffer.byteLength(body)) });
    await cdp.send("Fetch.fulfillRequest", {
      requestId, responseCode: status, responseHeaders, body: Buffer.from(body).toString("base64"),
    }, sessionId);
  }
  cdp.on("Fetch.requestPaused", (paused: PausedRequest) => {
    void route(paused).catch(async (error) => {
      failures.push(error);
      await cdp.send("Fetch.failRequest", { requestId: paused.requestId, errorReason: "Failed" }, sessionId).catch(() => {});
    });
  });
  await cdp.send("Fetch.enable", { patterns: [
    { urlPattern: RP_ORIGIN + "/*" }, { urlPattern: INTERMEDIARY_ORIGIN + "/*" },
  ] }, sessionId);
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
    if (location.origin === ${JSON.stringify(RP_ORIGIN)}) {
      globalThis.DigitalCredential = class {};
      Object.defineProperty(navigator.credentials, "get", { value: async ({ digital, mediation, signal }) => {
        if (globalThis.refuseCredential) throw new DOMException("Declined", "NotAllowedError");
        const request = digital.requests[0];
        if (digital.requests.length !== 1 || request.protocol !== "openid4vp-v1-signed" ||
            request.data.request !== ${JSON.stringify(JAR)} || mediation !== "required" || !(signal instanceof AbortSignal)) {
          throw new Error("UNEXPECTED_BROWSER_CREDENTIAL_REQUEST");
        }
        return { protocol: request.protocol, data: { response: ${JSON.stringify(ENCRYPTED_RESPONSE)} } };
      } });
    }
  ` }, sessionId);
  return { forwards, failures };
}

test("pinned axe covers legacy and FULL verifier screens in BG and EN", async (t) => {
  const pin = await verifyRootAxePin(process.env.BGOW_AXE_CORE_VERSION);
  assert.equal(pin.version, EXPECTED_AXE_VERSION);
  assert.equal(pin.integrity, EXPECTED_AXE_INTEGRITY);
  const rootRequire = createRequire(join(process.cwd(), "package.json"));
  const installed = rootRequire("axe-core/package.json") as { version: string };
  assert.equal(installed.version, EXPECTED_AXE_VERSION);
  const axeSource = await readFile(rootRequire.resolve("axe-core/axe.min.js"), "utf8");

  const subject = fixture(Date.now, RUN_ID, FULL_PROFILE);
  t.after(subject.close);
  const portal = await listen(subject.application);
  t.after(portal.close);
  const chrome = await launchChrome();
  t.after(async () => {
    chrome.cdp.close();
    const stopped = new Promise((resolve) => chrome.process.once("exit", resolve));
    const kill = setTimeout(() => chrome.process.kill("SIGKILL"), 2_000);
    chrome.process.kill("SIGTERM");
    await stopped;
    clearTimeout(kill);
    await rm(chrome.profile, { recursive: true, force: true });
  });
  const { cdp, sessionId } = chrome;
  let actors: Awaited<ReturnType<typeof connectSyntheticBrowserActors>> | undefined;
  let scans = 0;
  async function scan(state: string, locale: string) {
    assert.equal(await evaluate(cdp, sessionId, "document.documentElement.lang"), locale);
    assert.equal(await evaluate(cdp, sessionId, "!!document.querySelector('header h1') && !!document.querySelector('main [role=status][aria-live=polite]') && !!document.querySelector('footer')"), true);
    assert.match(await evaluate(cdp, sessionId, "document.querySelector('.notice').textContent"), /SYNTHETIC TEST \/ NOT CERTIFIED/);
    assert.deepEqual(await axeViolations(cdp, sessionId, axeSource), [], `${locale}/${state}`);
    scans++;
  }
  async function click(id: string) {
    await evaluate(cdp, sessionId, `document.querySelector('#${id}').click()`, true);
  }
  async function expectText(selector: string, text: string) {
    await waitFor(cdp, sessionId, `document.querySelector(${JSON.stringify(selector)})?.textContent.includes(${JSON.stringify(text)})`);
  }
  for (const locale of ["bg", "en"] as const) {
    for (const useCase of [LOGIN, AGE]) {
      const url = `${portal.base}/?use_case=${useCase.useCaseId}&lang=${locale}`;
      await navigate(cdp, sessionId, url);
      await scan(`empty/${useCase.useCaseId}`, locale);
      await click("start");
      await expectText("#waiting-heading", locale === "bg" ? "Изчакваме портфейла" : "Waiting for the wallet");
      await scan(`waiting/${useCase.useCaseId}`, locale);
      if (useCase === LOGIN) {
        assert.equal(await evaluate(cdp, sessionId, `document.querySelector('#qr-payload').textContent === document.querySelector('a[href^="openid4vp:"]').getAttribute('href')`), true);
      } else {
        assert.equal(await evaluate(cdp, sessionId, `document.querySelector('a[href^="openid4vp:"]') === null`), true);
      }
      await click("cancel");
      await waitFor(cdp, sessionId, "!document.querySelector('#start').disabled");
      const reference = subject.application.issueAssistedReference(useCase.useCaseId, "run-browser01");
      await navigate(cdp, sessionId, `${portal.base}/assisted/${reference.reference}?lang=${locale}`);
      await scan(`assisted/${useCase.useCaseId}`, locale);
    }

    await navigate(cdp, sessionId, `${portal.base}/?lang=${locale}`);
    for (const state of EXPECTED_RESULT_STATES) {
      subject.respond({ requestId: REQUEST_ID, state, findingCodes: [], claims: state === "VALID" ? SYNTHETIC_CLAIMS : {} });
      await click("start");
      await expectText("#result-heading", (locale === "bg" ? "Типизиран резултат: " : "Typed result: ") + state);
      if (state === "VALID") await expectText("#result dd", "<Synthetic>");
      await scan(state, locale);
      subject.respond(null);
    }
    await click("start");
    await expectText("#waiting-heading", locale === "bg" ? "Изчакваме портфейла" : "Waiting for the wallet");
    await evaluate(cdp, sessionId, "window.savedNow = Date.now; Date.now = () => window.savedNow() + 301000");
    await expectText("#failure-heading", locale === "bg" ? "Срокът на заявката изтече" : "The request has expired");
    await evaluate(cdp, sessionId, "Date.now = window.savedNow");
    await scan("expired", locale);
    for (const [code, status] of [["BACKEND_UNAVAILABLE", 503], ["RP_REVOKED", 403]] as const) {
      subject.refuseStart(new VerifierBackendError(code, status));
      await click("start");
      await expectText("#result code", code);
      await scan(code, locale);
    }
    subject.refuseStart();

    for (const useCase of [AGE_PROOF, MEMBERSHIP]) {
      const browser = useCase === MEMBERSHIP;
      if (browser) actors ??= await connectSyntheticBrowserActors(cdp, sessionId, portal.base);
      const origin = browser ? RP_ORIGIN : portal.base;
      const heading = locale === "bg" ? "Типизиран резултат: " : "Typed result: ";
      const waiting = locale === "bg" ? "Изчакваме портфейла" : "Waiting for the wallet";
      await navigate(cdp, sessionId, `${origin}/?use_case=${useCase.useCaseId}&lang=${locale}`);
      await scan(`${useCase.channel}/empty`, locale);
      await click("start");
      await expectText("#waiting-heading", waiting);
      await scan(`${useCase.channel}/waiting`, locale);
      if (browser) {
        assert.equal(await evaluate(cdp, sessionId, "sessionStorage.length === 0 && localStorage.length === 0"), true);
        assert.equal(await evaluate(cdp, sessionId, "document.querySelector('#qr-payload') === null"), true);
        assert.equal(await evaluate(cdp, sessionId, "window.refuseCredential = true"), true);
        const cancelled = subject.cancelCalls();
        await click("browser-continue");
        await expectText("#result code", "BROWSER_PRESENTATION_TERMINAL");
        assert.equal(subject.cancelCalls(), cancelled + 1);
        await scan("browser/credential-refused", locale);
        await evaluate(cdp, sessionId, "window.refuseCredential = false");
      } else {
        await click("cancel");
        await waitFor(cdp, sessionId, "!document.querySelector('#start').disabled");
      }

      const outcomes = browser ? EXPECTED_RESULT_STATES : ["INDETERMINATE", "INVALID", "UNSUPPORTED"] as const;
      for (const state of outcomes) {
        const wire = !browser && state === "INDETERMINATE" ? AGE_PROOF_RESULT :
          { requestId: REQUEST_ID, state, findingCodes: [], claims: state === "VALID" ? MEMBERSHIP_CLAIMS : {} };
        subject.respond(wire);
        const reads = subject.resultCalls();
        const forwards = actors?.forwards.length ?? 0;
        await click("start");
        await expectText("#waiting-heading", waiting);
        if (browser) {
          assert.equal(subject.resultCalls(), reads);
          await click("browser-continue");
        }
        await expectText("#result-heading", heading + state);
        if (!browser && state === "INDETERMINATE") {
          assert.deepEqual(await evaluate(cdp, sessionId, "Array.from(document.querySelectorAll('#result dd'), e => e.textContent)"),
            ["true", ...Object.values(AGE_PROOF_DATA.findings)]);
          assert.equal(await evaluate(cdp, sessionId, "document.activeElement.id"), "result-heading");
        }
        if (browser) {
          assert.equal(actors?.forwards.length, forwards + 1);
          assert.equal(await evaluate(cdp, sessionId, "sessionStorage.length === 0 && localStorage.length === 0"), true);
          const result = await evaluate(cdp, sessionId, "document.querySelector('#result').innerHTML");
          assert.doesNotMatch(result, /ciphertext|vp_token|personal_administrative_number/);
          if (state === "VALID") {
            assert.match(result, /&lt;Synthetic&gt;/);
            assert.match(result, /<code lang="en">true<\/code>/);
          } else {
            assert.doesNotMatch(result, /Synthetic&gt;|<dd>/);
          }
        }
        await scan(`${useCase.channel}/${state}`, locale);
        subject.respond(null);
      }

      await click("start");
      await expectText("#waiting-heading", waiting);
      await evaluate(cdp, sessionId, "window.savedNow = Date.now; Date.now = () => window.savedNow() + 301000");
      await expectText("#result code", "REQUEST_EXPIRED");
      await evaluate(cdp, sessionId, "Date.now = window.savedNow");
      await scan(`${useCase.channel}/expired`, locale);
      for (const [code, status] of [["BACKEND_UNAVAILABLE", 503], ["RP_REVOKED", 403]] as const) {
        subject.refuseStart(new VerifierBackendError(code, status));
        await click("start");
        await expectText("#result code", code);
        await scan(`${useCase.channel}/${code}`, locale);
      }
      subject.refuseStart();
    }
  }
  assert.ok(actors);
  assert.deepEqual(actors.failures, []);
  assert.equal(actors.forwards.length, 8);
  assert.equal(scans, 62);
  t.diagnostic(`axe scans: ${scans}, violations: 0`);
});

test("the portal has no result without a reachable backend and rejects client-supplied verdicts", async (t) => {
  const persistence = temporaryStore();
  t.after(persistence.close);
  const offline = await listen(new ReferenceVerifierApplication());
  await offline.close();
  const application = new ReferenceVerifierApplication({
    backend: new HttpVerifierTransport(offline.base, RUN_ID, "T".repeat(32)), requestStore: persistence.store,
  });
  const portal = await listen(application);
  t.after(portal.close);
  const absent = await post(portal.base, "/api/presentations?lang=en", LOGIN);
  assert.equal(absent.response.status, 503);
  assert.equal(absent.value.error, "BACKEND_UNAVAILABLE");
  assert.equal(Object.hasOwn(absent.value, "result"), false);
  assert.equal(Object.hasOwn(absent.value, "reference"), false);
  const noSession = await post(portal.base, "/api/presentation-results", { reference: REQUEST_ID });
  assert.equal(noSession.value.error, "REQUEST_NOT_FOUND");
  const forged = await post(portal.base, "/api/presentation-results", {
    requestId: REQUEST_ID, state: "VALID", findingCodes: [], claims: SYNTHETIC_CLAIMS,
  });
  assert.equal(forged.response.status, 400);
  assert.equal(forged.value.error, "MALFORMED_INPUT_REJECTED");
  for (const reply of [absent, noSession, forged]) assert.equal(Object.hasOwn(reply.value, "result"), false);
});

test("portal API refuses malformed input, disabled channels and a backend refusal after request creation", async (t) => {
  const subject = fixture();
  t.after(subject.close);
  const portal = await listen(subject.application);
  t.after(portal.close);
  const disabled = await post(portal.base, "/api/presentations", { ...LOGIN, channel: "BROWSER_DC_API" });
  assert.equal(disabled.response.status, 400);
  assert.equal(disabled.value.error, "UNSUPPORTED_CHANNEL_BEFORE_REQUEST_OR_STATE");
  const malformed = await post(portal.base, "/api/presentations", "{not-json");
  assert.equal(malformed.response.status, 400);
  assert.equal(malformed.value.error, "MALFORMED_INPUT_REJECTED");
  assert.equal(subject.calls(), 0);

  const started = await post(portal.base, "/api/presentations", LOGIN);
  assert.equal(started.response.status, 201);
  const pending = await post(portal.base, "/api/presentation-results", { reference: started.value.reference });
  assert.equal(pending.response.status, 202);
  assert.deepEqual(pending.value, { error: "RESULT_PENDING" });
  const publicId = await post(portal.base, "/api/presentation-results", { reference: REQUEST_ID });
  assert.equal(publicId.response.status, 404);
  subject.refuseResult(new VerifierBackendError("RP_REVOKED", 403));
  const refused = await post(portal.base, "/api/presentation-results?lang=en", { reference: started.value.reference });
  assert.equal(refused.response.status, 403);
  assert.equal(refused.value.error, "RP_REVOKED");
  assert.equal(Object.hasOwn(refused.value, "result"), false);
});

test("FULL portal HTML and HTTP expose only the scoped actors, claims and typed results in BG and EN", async (t) => {
  const subject = fixture(Date.now, RUN_ID, FULL_PROFILE);
  t.after(subject.close);
  const { base, close } = await listen(subject.application);
  t.after(close);
  for (const [locale, ageName, memberName, endActor, intermediary] of [
    ["bg", "Доказателство за навършени 18 години (AgeAtLeast18V1)",
      "Представяне през браузър и посредник за проверка на членство", "Крайна доверяваща се страна (RP)", "Посредник"],
    ["en", "Over-18 predicate proof (AgeAtLeast18V1)",
      "Browser/intermediary presentation for generic membership", "End relying party (RP)", "Intermediary"],
  ] as const) {
    const home = await fetch(`${base}/?lang=${locale}`);
    const homeHtml = await home.text();
    assert.equal(home.status, 200);
    assert.ok(homeHtml.includes(ageName) && homeHtml.includes(memberName));
    assert.match(homeHtml, /SYNTHETIC TEST \/ NOT CERTIFIED/);
    assert.doesNotMatch(homeHtml, /Trust Mark|analytics|tracking/);
    assert.match(home.headers.get("content-security-policy") ?? "", /connect-src 'self';/);
    const member = await fetch(`${base}/?lang=${locale}&use_case=${MEMBERSHIP.useCaseId}`);
    const memberHtml = await member.text();
    assert.match(member.headers.get("content-security-policy") ?? "", /connect-src 'self' https:\/\/egov-login\.rp\.bg-open-wallet\.test;/);
    assert.ok(memberHtml.includes(`<dt>${endActor}</dt>`));
    assert.ok(memberHtml.includes(`<dt>${intermediary}</dt><dd><code>rp-syn-browser-intermediary</code></dd>`));
    assert.ok(memberHtml.includes(MEMBERSHIP_TYPE));

    const startEndpoint = `/api/presentations?lang=${locale}`;
    const resultEndpoint = `/api/presentation-results?lang=${locale}`;
    const age = await post(base, startEndpoint, AGE_PROOF);
    assert.equal(age.response.status, 201);
    assert.match(age.value.rendered, /openid4vp:/);
    assert.doesNotMatch(age.value.rendered, /browser-continue/);
    subject.respond(AGE_PROOF_RESULT);
    const verifiedAge = await post(base, resultEndpoint, { reference: age.value.reference });
    assert.equal(verifiedAge.response.status, 200);
    assert.equal(verifiedAge.response.headers.get("cache-control"), "no-store");
    assert.deepEqual(verifiedAge.value.result, { outcome: "INDETERMINATE", ageProof: AGE_PROOF_DATA });
    assert.match(verifiedAge.value.rendered, /INDETERMINATE<\/h2>/);
    for (const [field, value] of Object.entries({ age_at_least_18: true, ...AGE_PROOF_DATA.findings })) {
      assert.ok(verifiedAge.value.rendered.includes(`>${field}</code></dt><dd><code lang="en">${value}</code>`));
    }
    assert.doesNotMatch(JSON.stringify(verifiedAge.value), /birth_date|credential_id|issuer_id|holder_key|\bAPPROVED\b/);
    assert.equal(JSON.stringify(verifiedAge.value).includes(REQUEST_ID), false);
    const replay = await post(base, resultEndpoint, { reference: age.value.reference });
    assert.equal(replay.response.status, 404);

    const forgedAge = await post(base, startEndpoint, AGE_PROOF);
    subject.respond({ ...AGE_PROOF_RESULT, state: "VALID" });
    const forbidden = await post(base, resultEndpoint, { reference: forgedAge.value.reference });
    assert.equal(forbidden.response.status, 503);
    assert.equal(Object.hasOwn(forbidden.value, "result"), false);
    assert.doesNotMatch(forbidden.value.rendered, /age_at_least_18|VALID/);

    const calls = subject.calls();
    const outOfScope = await post(base, startEndpoint, { ...MEMBERSHIP, requestedClaims: ["given_name", "member", "family_name"] });
    assert.equal(outOfScope.response.status, 400);
    assert.equal(outOfScope.value.error, "REQUEST_CLAIMS_REJECTED");
    assert.equal(subject.calls(), calls);
    for (const state of EXPECTED_RESULT_STATES) {
      const started = await post(base, startEndpoint, MEMBERSHIP);
      assert.equal(started.response.status, 201);
      assert.equal(started.value.browserSession.engagement, BROWSER_ENGAGEMENT);
      assert.match(started.value.rendered, /id="browser-continue"/);
      assert.doesNotMatch(started.value.rendered, /openid4vp:|oid4vp\/request|qr-payload/);
      const findingCodes = state === "INVALID" ? ["POLICY_INVALID"] : [];
      subject.respond({ requestId: REQUEST_ID, state, findingCodes, claims: state === "VALID" ? MEMBERSHIP_CLAIMS : {} });
      const received = await post(base, resultEndpoint, { reference: started.value.reference });
      assert.equal(received.response.status, 200);
      assert.deepEqual(received.value.result, { outcome: state, findingCodes, ...(state === "VALID" ? { claims: MEMBERSHIP_CLAIMS } : {}) });
      assert.ok(received.value.rendered.includes(`${state}</h2>`));
      if (state === "INVALID") {
        assert.match(received.value.rendered, /POLICY_INVALID/);
        assert.doesNotMatch(received.value.rendered, /<dd>/);
      }
    }
  }
});
