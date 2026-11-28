import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { test } from "node:test";
import { exactAxeSource } from "../../../integration/accessibility/axe-pin.mjs";
import { moduleConfig, operatorOrigin } from "../../../scripts/demo/local-peers.mjs";
import { startOperatorStack } from "../../../scripts/demo/operator-stack.mjs";

const browserDirectory = join(process.env.BGOW_ACCESSIBILITY_WORK_ROOT ?? "/work",
  "web-dependencies/browser/chrome-headless-shell-linux64");

async function browser(t) {
  const chrome = spawn(process.env.OPERATOR_CHROME ??
    join(browserDirectory, "chrome-headless-shell"), [
    "--headless", "--no-sandbox", "--no-zygote", "--single-process", "--disable-gpu",
    "--disable-dev-shm-usage", "--no-proxy-server", "--remote-debugging-pipe",
    "about:blank",
  ], {
    stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH ??
        `/work/web-dependencies/runtime/usr/lib/x86_64-linux-gnu:${browserDirectory}`,
    },
  });
  let diagnostics = "";
  chrome.stderr.setEncoding("utf8").on("data", chunk => { diagnostics = (diagnostics + chunk).slice(-2000); });
  const stopped = new Promise(resolve => { chrome.on("exit", resolve); chrome.on("error", resolve); });
  t.after(async () => {
    chrome.kill();
    await stopped;
  });
  const input = chrome.stdio[3];
  const output = chrome.stdio[4];
  let sequence = 0;
  let buffer = "";
  const pending = new Map();
  output.setEncoding("utf8").on("data", chunk => {
    const messages = (buffer + chunk).split("\0");
    buffer = messages.pop();
    for (const entry of messages) {
      const message = JSON.parse(entry);
      const request = pending.get(message.id);
      if (!request) continue;
      pending.delete(message.id);
      clearTimeout(request.timer);
      if (message.error) request.reject(new Error(JSON.stringify(message.error)));
      else request.resolve(message.result);
    }
  });
  const command = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`CDP command timed out: ${method}\n${diagnostics}`));
    }, 8_000);
    pending.set(id, { resolve, reject, timer });
    input.write(JSON.stringify({ id, method, params, sessionId }) + "\0", error => {
      if (!error) return;
      pending.delete(id);
      clearTimeout(timer);
      reject(error);
    });
  });
  const { targetId } = await command("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await command("Target.attachToTarget", { targetId, flatten: true });
  const send = (method, params) => command(method, params, sessionId);
  const run = async expression => {
    const result = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
    return result.result.value;
  };
  await send("Page.enable");
  return { run, send };
}

const accounts = {
  audit: "auditor", "rp-registrar": "registrar", "provider-registrar": "registrar",
  incident: "maker", approval: "maker",
};

async function wait(chrome, expression, label = expression) {
  for (let i = 0; i < 360; i++) {
    if (await chrome.run(expression)) return;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.fail(label + ": " + await chrome.run("document.body.innerText"));
}

const workspace = "(document.querySelector('#workspace')?.hidden === false)";
const rows = "Boolean(document.querySelector('#tables tbody tr'))";
const status = "(document.querySelector('#status')?.textContent ?? '')";

async function open(chrome, stack, id, locale) {
  const page = operatorOrigin(id, stack.port) + moduleConfig(id).path + "?lang=" + locale;
  const response = await chrome.send("Page.navigate", { url: page });
  assert.equal(response.errorText, undefined);
  await wait(chrome, `location.href === ${JSON.stringify(page)} && document.readyState === 'complete'`);
  assert.equal(await chrome.run("document.documentElement.lang"), locale);
  return page;
}

async function login(chrome, id, account = accounts[id]) {
  await chrome.run("document.querySelector('#sign-in-button').click()");
  await wait(chrome, "location.pathname === '/oidc/auth' && document.querySelector('a')");
  await chrome.run(`[...document.links].find(link => new URL(link.href).searchParams.get('account') === ${JSON.stringify(account)}).click()`);
}

async function scan(chrome, source, label) {
  await chrome.run(source + "; true");
  const violations = await chrome.run(`axe.run(document, { runOnly: { type: "tag",
    values: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] }
  }).then(result => result.violations.map(violation => [violation.id, violation.nodes.map(node => node.target)]))`);
  assert.deepEqual(violations, [], label);
}

test("pinned axe scans all five Kotlin Operator modules in both languages and six states", { timeout: 180_000 }, async t => {
  const source = await exactAxeSource();
  const stack = await startOperatorStack({ smoke: true });
  t.after(stack.close);
  const chrome = await browser(t);
  const state = stack.peers.state;
  for (const id of Object.keys(accounts)) for (const locale of ["bg", "en"]) {
    await t.test(`${id} ${locale}`, async () => {
      await chrome.send("Network.clearBrowserCookies");
      Object.assign(state, { empty: true, outage: false, ttl: 240 });
      const page = await open(chrome, stack, id, locale);
      await wait(chrome, `!${workspace} && ${status} === ''`);
      await scan(chrome, source, "signed out");
      await login(chrome, id);
      await wait(chrome, `location.href === ${JSON.stringify(page)} && ${workspace} && ${status} === ''`);
      assert.equal(await chrome.run(rows), false);
      await scan(chrome, source, "empty");
      state.empty = false;
      await open(chrome, stack, id, locale);
      await wait(chrome, rows);
      await scan(chrome, source, "populated");
      await chrome.send("Emulation.setDeviceMetricsOverride", { width: 320, height: 900, deviceScaleFactor: 2, mobile: false });
      await chrome.send("Emulation.setPageScaleFactor", { pageScaleFactor: 2 });
      assert.equal(await chrome.run("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), true);
      await chrome.send("Emulation.setPageScaleFactor", { pageScaleFactor: 1 });
      await chrome.send("Emulation.clearDeviceMetricsOverride");
      state.outage = true;
      await open(chrome, stack, id, locale);
      await wait(chrome, `${workspace} && ${status}.includes(${JSON.stringify(locale === "bg" ? "недостъпна" : "unavailable")})`);
      await scan(chrome, source, "peer outage");
      state.outage = false;
      const foreign = id === "audit" ? "approval" : "audit";
      const { success } = await chrome.send("Network.setCookie", {
        name: moduleConfig(foreign).cookie, value: "A".repeat(43), url: page, secure: true, path: "/",
      });
      assert.equal(success, true);
      await open(chrome, stack, id, locale);
      await wait(chrome, `!${workspace} && ${status}.includes(${JSON.stringify(locale === "bg" ? "модул" : "module")})`);
      await scan(chrome, source, "module refused");
      await chrome.send("Network.clearBrowserCookies");
      state.ttl = 5;
      await open(chrome, stack, id, locale);
      await login(chrome, id);
      await wait(chrome, workspace);
      await wait(chrome, `!${workspace} && ${status}.includes(${JSON.stringify(locale === "bg" ? "изтекла" : "expired")})`);
      await scan(chrome, source, "expired");
    });
  }
  t.diagnostic("axe scans: 60");
});

test("Operator binds a writable command to the selected record version", { timeout: 60_000 }, async t => {
  const source = await exactAxeSource();
  const chrome = await browser(t);
  const id = "rp-registrar";
  const readOnly = await startOperatorStack();
  try {
    await open(chrome, readOnly, id, "en");
    await login(chrome, id);
    await wait(chrome, rows);
    assert.equal(await chrome.run("document.querySelector('#read-only').textContent"), "This module is read-only.");
    assert.equal(await chrome.run("document.querySelector('#command-forms form') === null"), true);
  } finally { await readOnly.close(); }
  await chrome.send("Network.clearBrowserCookies");
  const stack = await startOperatorStack({ writable: true });
  t.after(stack.close);
  await open(chrome, stack, id, "en");
  await login(chrome, id);
  await wait(chrome, "Boolean(document.querySelector('#command-forms form select'))");
  await chrome.run(`window.suspension = [...document.querySelectorAll("#command-forms form")].find(
    form => form.querySelector("button").textContent === "Request suspension"
  )` + "; true");
  assert.equal(await chrome.run("document.querySelector('#read-only').hidden"), true);
  await chrome.run("window.suspension.closest('details').open = true");
  assert.equal(await chrome.run("window.suspension.querySelector('button').disabled"), true);
  assert.equal(await chrome.run("window.suspension.querySelector('button').textContent"), "Request suspension");
  await chrome.run(`{
    const select = window.suspension.querySelector("select");
    select.value = "RP-SECOND";
    select.dispatchEvent(new Event("change"));
  }`);
  assert.deepEqual(await chrome.run(`Array.from(window.suspension.querySelectorAll('[name=reference], [name=version]'), input =>
    [input.value, input.readOnly])`), [["RP-SECOND", true], ["7", true]]);
  await scan(chrome, source, "writable command");
  await chrome.run(`{
    window.suspension.querySelector("[name=approval]").value = "fixture.payload.signature";
    window.suspension.querySelector("button").click();
  }`);
  await wait(chrome, "document.querySelector('#receipt').dataset.state === 'PENDING'");
  const receipt = await chrome.run("document.querySelector('#receipt').textContent");
  assert.match(receipt, /receiver outcome is unconfirmed/i);
  assert.doesNotMatch(receipt, /UNRECOGNIZED_RECEIPT_REASON/);
  assert.deepEqual(stack.peers.state.submitted, {
    action: "SUSPEND_RP", reference: "RP-SECOND", version: 7, approval: "fixture.payload.signature",
  });
});

test("checker can inspect the signed maker command before approving", { timeout: 60_000 }, async t => {
  const source = await exactAxeSource();
  const stack = await startOperatorStack({ writable: true });
  t.after(stack.close);
  const chrome = await browser(t);
  const artifact = "b".repeat(64);
  const expiry = "2099-01-01T00:00:00Z";
  const maker = { action: "REQUEST_RELEASE", digest: artifact, expiresAt: expiry,
    purpose: "SYNTHETIC_RELEASE", reference: "refresh", version: 12 };
  const digest = createHash("sha256").update(JSON.stringify(maker)).digest("hex");
  const pending = { reference: "CHANGE-FOR-CHECKER", version: 1, action: maker.action,
    purpose: maker.purpose, changeDigest: digest, expiresAt: expiry, state: "PENDING",
    targetRef: maker.reference, targetVersion: maker.version, artifactDigest: artifact, targetExpiresAt: expiry,
    approval: "private.proof.data" };
  const server = stack.peers.server;
  const [fixture] = server.listeners("request");
  server.off("request", fixture);
  server.on("request", (request, response) => {
    if (request.url === "/v1/operator/approval" && request.method === "GET") {
      assert.match(request.headers.authorization, /^Bearer /);
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ changes: [pending] }));
    } else fixture(request, response);
  });

  for (const locale of ["en", "bg"]) {
    await chrome.send("Network.clearBrowserCookies");
    await open(chrome, stack, "approval", locale);
    await login(chrome, "approval", "checker");
    await wait(chrome, "Boolean(document.querySelector('#command-forms form select'))");
    await chrome.run(`{
      const form = document.querySelector("#command-forms form");
      form.closest("details").open = true;
      const select = form.querySelector("select");
      select.value = "CHANGE-FOR-CHECKER";
      select.dispatchEvent(new Event("change"));
    }`);
    const values = await chrome.run("[...document.querySelectorAll('.command-preview dd')].map(node => node.textContent)");
    for (const value of [maker.reference, String(maker.version), artifact, expiry, digest]) assert.ok(values.includes(value));
    assert.ok(!values.includes("private.proof.data"));
    assert.ok(!values.includes("Refresh records"));
    assert.ok(!values.includes("Обнови записите"));
    assert.equal(await chrome.run("document.querySelector('#command-forms input[name=version]').value"), "1");
    await scan(chrome, source, `checker preview ${locale}`);
  }
});
