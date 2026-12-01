import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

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
