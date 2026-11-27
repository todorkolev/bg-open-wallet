import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { POPULATED, harness } from "./support.ts";

const archivePath = "/dependencies/web/npm/axe-core-4.10.3.tgz";
const axeVersion = "4.10.3";
const axeIntegrity = "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==";

async function axeSource() {
  const lock = JSON.parse(await readFile(new URL("../../../package-lock.json", import.meta.url), "utf8"));
  const pin = lock.packages["node_modules/axe-core"];
  assert.equal(pin.version, axeVersion);
  assert.equal(pin.integrity, axeIntegrity);
  assert.equal(pin.resolved, `file:${archivePath}`);
  const path = process.env.OPERATOR_AXE_ARCHIVE ?? archivePath;
  const archive = await readFile(path);
  assert.equal(`sha512-${createHash("sha512").update(archive).digest("base64")}`, axeIntegrity);
  return execFileSync("tar", ["-xOf", path, "package/axe.min.js"], { encoding: "utf8" });
}

async function browser(t) {
  const chrome = spawn(process.env.OPERATOR_CHROME ??
    "/work/web-dependencies/browser/chrome-headless-shell-linux64/chrome-headless-shell", [
    "--headless", "--no-sandbox", "--no-zygote", "--single-process", "--disable-gpu",
    "--disable-dev-shm-usage", "--no-proxy-server", "--remote-debugging-pipe",
    "about:blank",
  ], {
    stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH ??
        "/work/web-dependencies/runtime/usr/lib/x86_64-linux-gnu:/work/web-dependencies/browser/chrome-headless-shell-linux64",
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

const roles = {
  audit: ["AUDITOR"],
  "rp-registrar": ["REGISTRAR", "MAKER"],
  "provider-registrar": ["REGISTRAR", "MAKER"],
  incident: ["MAKER"],
  approval: ["MAKER"],
};

test("pinned axe scans all five modules in both languages and six states", { timeout: 120_000 }, async t => {
  const source = await axeSource();
  const chrome = await browser(t);
  const pages = new Map([["/__axe.js", {
    status: 200, text: source,
    headers: { "content-type": "text/javascript", "content-security-policy": "default-src 'none'" },
  }]]);
  const server = createServer((request, response) => {
    const page = pages.get(request.url);
    response.writeHead(page?.status ?? 404, page ? {
      "content-type": page.headers["content-type"],
      "content-security-policy": page.headers["content-security-policy"],
      "cache-control": "no-store",
    } : {});
    response.end(page?.text ?? "");
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.close(); server.closeAllConnections(); });
  const base = `http://127.0.0.1:${server.address().port}`;

  for (const [id, selected] of Object.entries(roles)) {
    for (const locale of ["bg", "en"]) {
      await t.test(`${id} ${locale}`, async () => {
        const app = await harness(id);
        try {
          const { path } = app.config;
          for (const asset of ["style.css", "session.js"]) pages.set(`${path}/${asset}`, await app.call(`${path}/${asset}`));
          const shell = await app.call(`${path}?lang=${locale}`);
          const { cookie } = await app.login(selected, locale);
          const empty = await app.data(cookie, locale);
          app.state.rows = POPULATED[id];
          const populated = await app.data(cookie, locale);
          app.state.outage = true;
          const error = await app.data(cookie, locale);
          const refused = await app.call(`${path}?lang=${locale}`, { authorization: "Bearer foreign" });
          app.clock.now += 241;
          const expired = await app.data(cookie, locale);
          for (const [state, page] of Object.entries({ shell, empty, populated, error, refused, expired })) {
            assert.equal(page.status, { shell: 200, empty: 200, populated: 200, error: 503, refused: 403, expired: 401 }[state]);
            const fixturePath = `${path}?lang=${locale}&state=${state}`;
            pages.set(fixturePath, page);
            const url = base + fixturePath;
            const navigation = await chrome.send("Page.navigate", { url });
            assert.equal(navigation.errorText, undefined);
            const ready = `location.href === ${JSON.stringify(url)} && document.readyState === "complete"`;
            for (let attempt = 0; attempt < 80 && !await chrome.run(ready); attempt++) {
              await new Promise(resolve => setTimeout(resolve, 25));
            }
            assert.ok(await chrome.run(ready), `browser failed to load ${fixturePath}`);
            assert.equal(await chrome.run("document.documentElement.lang"), locale);
            if (state === "populated") {
              await chrome.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
              await chrome.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
              assert.ok(await chrome.run('document.activeElement.classList.contains("skip")'), "skip link must be first in focus order");
            }
            await chrome.run(`new Promise((resolve, reject) => {
              const script = document.createElement("script");
              script.src = "/__axe.js";
              script.onload = () => resolve(true);
              script.onerror = () => reject(new Error("axe script failed to load"));
              document.head.append(script);
            })`);
            const result = await chrome.run(`(async () => {
              document.querySelectorAll("details").forEach(detail => { detail.open = true; });
              const result = await axe.run(document, { runOnly: {
                type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"],
              } });
              return { version: axe.version, violations: result.violations.map(item => ({
                id: item.id, nodes: item.nodes.map(node => node.target),
              })) };
            })()`);
            assert.equal(result.version, axeVersion);
            assert.deepEqual(result.violations, [], `${id}/${locale}/${state}`);
            if (state === "populated") {
              await chrome.send("Emulation.setDeviceMetricsOverride", { width: 360, height: 800, deviceScaleFactor: 1, mobile: true });
              try {
                assert.ok(await chrome.run("document.documentElement.scrollWidth <= innerWidth"), "mobile layout must keep overflow inside tables");
              } finally {
                await chrome.send("Emulation.clearDeviceMetricsOverride");
              }
            }
          }
        } finally {
          await app.close();
        }
      });
    }
  }
});

test("static Operator hides writes for a read-only peer and binds writable commands to the selected record version", { timeout: 30_000 }, async (t) => {
  const chrome = await browser(t);
  const axe = await axeSource();
  const assets = new Map(await Promise.all([
    ["/modules/rp-registrar", "index.html", "text/html"], ["/style.css", "style.css", "text/css"],
    ["/app.js", "app.js", "text/javascript"],
  ].map(async ([path, file, media]) => [path, { body: await readFile(new URL(`../static/${file}`, import.meta.url)), media }])));
  assets.set("/__axe.js", { body: axe, media: "text/javascript" });
  let writable = false;
  let submitted;
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://127.0.0.1").pathname;
    const asset = assets.get(path);
    if (asset) return response.writeHead(200, { "content-type": asset.media }).end(asset.body);
    const json = (status, value) => response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    if (path === "/api/modules/rp-registrar/session") return json(200, {
      roles: ["REGISTRAR", "MAKER"], remaining: 60, csrf: "fixture",
      commands: writable ? [{ action: "SUSPEND_RP", fields: [] }] : [], filters: {}, options: {},
    });
    if (path === "/api/modules/rp-registrar/view") return json(200, { tables: [{
      kind: "relyingParties", fields: ["reference", "version", "status", "admission"], rows: [
        { reference: "RP-FIRST", version: 4, status: "REGISTERED", admission: "ADMITTED" },
        { reference: "RP-SECOND", version: 7, status: "REGISTERED", admission: "ADMITTED" },
      ],
    }] });
    if (path === "/api/modules/rp-registrar/changes") {
      const bytes = [];
      for await (const chunk of request) bytes.push(chunk);
      submitted = Object.fromEntries(new URLSearchParams(Buffer.concat(bytes).toString()));
      return json(202, { state: "PENDING", reference: "CHANGE-SECOND", reason: "UNRECOGNIZED_RECEIPT_REASON" });
    }
    json(404, { error: "ROUTE_REFUSED" });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.close(); server.closeAllConnections(); });
  const base = `http://127.0.0.1:${server.address().port}/modules/rp-registrar?lang=en`;
  const wait = async (expression) => {
    for (let i = 0; i < 100; i++) {
      if (await chrome.run(expression)) return;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.fail(expression);
  };
  await chrome.send("Page.navigate", { url: base });
  await wait("document.querySelector('#tables tbody') && !document.getElementById('workspace').hidden");
  assert.equal(await chrome.run("document.querySelector('#read-only').textContent"), "This module is read-only.");
  assert.equal(await chrome.run("document.querySelector('#command-forms form') === null"), true);

  writable = true;
  await chrome.send("Page.navigate", { url: base + "&writable" });
  await wait("Boolean(document.querySelector('#command-forms form'))");
  assert.equal(await chrome.run("document.getElementById('read-only').hidden"), true);
  await chrome.run("document.querySelector('#command-forms details').open = true");
  assert.equal(await chrome.run("document.querySelector('#command-forms button').disabled"), true);
  assert.equal(await chrome.run("document.querySelector('#command-forms button').textContent"), "Request suspension");
  await chrome.run(`{
    const select = document.querySelector("#command-forms select");
    select.value = "RP-SECOND";
    select.dispatchEvent(new Event("change"));
  }`);
  assert.deepEqual(await chrome.run(`Array.from(document.querySelectorAll('[name=reference],[name=version]'), input =>
    [input.value, input.readOnly])`), [["RP-SECOND", true], ["7", true]]);
  await chrome.run(`new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "/__axe.js";
    script.onload = resolve;
    script.onerror = reject;
    document.head.append(script);
  })`);
  assert.deepEqual(await chrome.run(`axe.run(document, { runOnly: {
    type: "tag", values: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"],
  } }).then(result => result.violations.map(violation => violation.id))`), []);
  await chrome.run(`{
    document.querySelector("[name=approval]").value = "fixture-approval";
    document.querySelector("#command-forms button").click();
  }`);
  await wait("document.querySelector('#receipt').dataset.state === 'PENDING'");
  const receipt = await chrome.run("document.querySelector('#receipt').textContent");
  assert.match(receipt, /No further details are available\./);
  assert.doesNotMatch(receipt, /UNRECOGNIZED_RECEIPT_REASON/);
  assert.deepEqual(submitted, {
    action: "SUSPEND_RP", reference: "RP-SECOND", version: "7", csrf: "fixture", approval: "fixture-approval",
  });
  t.diagnostic("static axe scans: 1, violations: 0");
});
