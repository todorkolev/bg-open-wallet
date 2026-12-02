import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

test("Self-care portal enforces header focus contrast, bounded fetch timeouts and pagehide abort", () => {
  const style = readFileSync(new URL("../static/style.css", import.meta.url), "utf8");
  const script = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");

  // F-03: WCAG 2.2 AA contrast on header :focus-visible outline
  assert.match(style, /header\s+:focus-visible\s*\{[^}]*outline-color:\s*(#93c5fd|#ffffff|#fff)\b/i);

  // F-04: bounded AbortSignal.timeout(15_000) combined with page-lifecycle AbortController
  assert.ok(script.includes("const FETCH_TIMEOUT_MS = 15_000;"));
  assert.ok(script.includes("let pageController = new AbortController();"));
  assert.ok(script.includes("const signal = AbortSignal.any([pageController.signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)]);"));
  assert.ok(script.includes("pageController.abort();"));
  assert.ok(script.includes("if (pageController.signal.aborted) pageController = new AbortController();"));
});

test("Self-care portal Nginx configs and runtime compose enforce body limit, proxy timeouts and container caps", () => {
  const nginx = readFileSync(new URL("../nginx.conf", import.meta.url), "utf8");
  const portalNginx = readFileSync(new URL("../../../services/wallet-provider/portal-nginx.conf", import.meta.url), "utf8");
  const runtime = readFileSync(new URL("../runtime.synthetic-full.yml", import.meta.url), "utf8");

  for (const [name, config] of [["apps/selfcare-portal/nginx.conf", nginx], ["services/wallet-provider/portal-nginx.conf", portalNginx]]) {
    assert.match(config, /\bclient_max_body_size\s+64k;/, `${name}: missing client_max_body_size 64k`);
    assert.match(config, /\bproxy_connect_timeout\s+10s;/, `${name}: missing proxy_connect_timeout`);
    assert.match(config, /\bproxy_read_timeout\s+30s;/, `${name}: missing proxy_read_timeout`);
    assert.match(config, /\bproxy_send_timeout\s+30s;/, `${name}: missing proxy_send_timeout`);
  }

  assert.match(runtime, /\/tmp:uid=101,gid=101,mode=0700,size=16m/);
  assert.match(runtime, /\bpids_limit:\s*64\b/);
  assert.match(runtime, /\bmem_limit:\s*256m\b/);
  assert.match(runtime, /\bcpus:\s*0\.5\b/);
});

test("Passkey enrollment and login use the RP ID verified by the same-origin config endpoint", async () => {
  const script = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
  for (const [hostname, rpId] of [
    ["selfcare.staging.wallet.egov.bg", "selfcare.staging.wallet.egov.bg"],
    ["selfcare.wallet.egov.bg", "selfcare.wallet.egov.bg"],
    ["selfcare.wallet.egov.bg", "foreign.wallet.egov.bg"],
    ["selfcare.wallet.egov.bg", undefined],
  ]) {
    const callbacks = new Map<string, () => void>();
    const elements = new Map<string, ReturnType<typeof element>>();
    function element(id: string) {
      return {
        value: id === "scope" ? "TRANSACTION_LOG" : "YQ",
        textContent: "",
        options: [] as unknown[],
        dataset: {},
        classList: { toggle() {} },
        addEventListener(event: string, handler: (event: Event) => void) {
          callbacks.set(`${id}:${event}`, () => handler(new Event(event)));
        },
        append() {}, replaceChildren(...options: unknown[]) { this.options = options; },
        querySelector() {}, setAttribute() {}, getAttribute() {}, removeAttribute() {}, focus() {},
      };
    }
    const getElement = (id: string) => {
      if (!elements.has(id)) elements.set(id, element(id));
      return elements.get(id)!;
    };
    const location = new URL(`https://${hostname}/?lang=en`);
    const requests: string[] = [];
    const passkeys: { method: string; rpId: string }[] = [];
    runInNewContext(script, {
      AbortController, AbortSignal, Date, DOMException, URLSearchParams, atob, btoa,
      location, window: { location, addEventListener() {} },
      document: {
        documentElement: {}, addEventListener() {},
        getElementById: getElement, querySelector: getElement, querySelectorAll: () => [],
      },
      Option: class {}, PublicKeyCredential: class {},
      navigator: { credentials: {
        async create({ publicKey }: CredentialCreationOptions) {
          passkeys.push({ method: "create", rpId: publicKey!.rp.id! });
          return null;
        },
        async get({ publicKey }: CredentialRequestOptions) {
          passkeys.push({ method: "get", rpId: publicKey!.rpId! });
          return null;
        },
      } },
      async fetch(path: string, options: RequestInit) {
        requests.push(`${options.method} ${path}`);
        return { ok: true, text: async () => JSON.stringify(
          path.endsWith("/config") ? { rpId } : { challenge: "YQ", expiresAt: Date.now() + 60_000 },
        ) };
      },
    });
    const events = hostname === rpId
      ? ["enroll:submit", "confirm-enroll:click", "login:submit", "confirm-login:click"]
      : ["enroll:submit", "login:submit"];
    for (const event of events) {
      callbacks.get(event)!();
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    if (hostname === rpId) {
      assert.deepEqual(passkeys, [{ method: "create", rpId }, { method: "get", rpId }]);
      assert.deepEqual(requests, [
        "GET /api/selfcare/config", "POST /api/selfcare/enrollment/start", "POST /api/selfcare/enrollment/cancel",
        "GET /api/selfcare/config", "POST /auth/selfcare/start", "POST /auth/selfcare/cancel",
      ]);
    } else {
      assert.deepEqual(requests, ["GET /api/selfcare/config", "GET /api/selfcare/config"]);
      assert.deepEqual(passkeys, []);
      assert.match(getElement("error").textContent, /official self-care portal host/);
    }
  }
});
