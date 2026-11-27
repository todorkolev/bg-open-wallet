import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { delivered, subject } from "./test-fixture.mjs";
import { TRANSACTIONS } from "./payment.mjs";

const ROOT = new URL("../../../", import.meta.url);
const MANIFEST = JSON.parse(await readFile(new URL("scripts/build/web-dependencies.manifest.json", ROOT)));
const WEB = process.env.BGOW_TESTKIT_WEB_ROOT ?? "/work/web-dependencies";
const CHROME = process.env.BGOW_TESTKIT_CHROME ?? join(WEB, "browser", MANIFEST.browser.executable);

async function until(check) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(50);
  }
  assert.fail("Browser did not reach the expected state.");
}

async function chrome(t, observed) {
  const libraryPath = [join(WEB, "runtime/usr/lib/x86_64-linux-gnu"), dirname(CHROME)].join(":");
  const env = { ...process.env, LD_LIBRARY_PATH: libraryPath };
  const version = spawnSync(CHROME, ["--version"], { env, encoding: "utf8" });
  assert.equal(version.stdout?.trim(), `Google Chrome for Testing ${MANIFEST.browser.version}`, version.error?.message);
  const profile = await mkdtemp(join(tmpdir(), "bgow-testkit-chrome-"));
  const processHandle = spawn(CHROME, [
    "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-proxy-server",
    "--remote-debugging-port=0", "--password-store=basic", `--user-data-dir=${profile}`, "about:blank",
  ], { env, stdio: "ignore" });
  t.after(async () => {
    if (processHandle.exitCode === null && processHandle.signalCode === null) {
      const stopped = once(processHandle, "exit");
      processHandle.kill("SIGTERM");
      await stopped;
    }
    await rm(profile, { recursive: true, force: true });
  });
  const port = await until(async () => {
    const config = await readFile(join(profile, "DevToolsActivePort"), "utf8").catch(() => "");
    const [candidate] = config.split("\n");
    return /^\d+$/.test(candidate) ? candidate : undefined;
  });
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const socket = new WebSocket(targets.find(({ type }) => type === "page").webSocketDebuggerUrl);
  t.after(() => socket.close());
  await new Promise((resolveSocket, reject) => {
    socket.addEventListener("open", resolveSocket, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });
  const pending = new Map();
  let sequence = 0;
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    const entry = pending.get(message.id);
    if (entry) {
      clearTimeout(entry.timeout);
      pending.delete(message.id);
      if (message.error) entry.reject(new Error(message.error.message));
      else entry.resolve(message.result);
    }
    if (message.method === "Network.requestWillBeSent") {
      const { url, method, headers } = message.params.request;
      observed.requests.push({ url, method, headers });
    }
    if (message.method === "Network.requestWillBeSentExtraInfo") {
      observed.headers.push(message.params.headers);
    }
    if (message.method === "Runtime.consoleAPICalled" || message.method === "Log.entryAdded") {
      observed.logs.push(JSON.stringify(message.params));
    }
  });
  function command(method, params = {}) {
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Browser command timed out: ${method}`));
      }, 10_000);
      pending.set(id, { resolve, reject, timeout });
      socket.send(JSON.stringify({ id, method, params }));
    });
  }
  await command("Page.enable");
  await command("Network.enable");
  await command("Runtime.enable");
  await command("Log.enable");
  async function evaluate(expression) {
    const result = await command("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (result.exceptionDetails) throw new Error("Browser script failed.");
    return result.result.value;
  }
  return {
    evaluate, command,
    async go(url) {
      const result = await command("Page.navigate", { url });
      assert.equal(result.errorText, undefined);
      await until(() => evaluate(`location.href === ${JSON.stringify(url)} && document.readyState === "complete"`));
    },
    async state(state) {
      await until(() => evaluate(`document.querySelector("main")?.dataset.state === ${JSON.stringify(state)}`));
    },
  };
}

async function axeSource() {
  const rootRequire = createRequire(new URL("package.json", ROOT));
  const requireAxe = process.env.BGOW_TESTKIT_AXE_ROOT
    ? createRequire(resolve(process.env.BGOW_TESTKIT_AXE_ROOT, "package.json")) : rootRequire;
  const lock = JSON.parse(await readFile(new URL("package-lock.json", ROOT)));
  const axe = MANIFEST.npm_packages.find(({ name }) => name === "axe-core");
  assert.equal(lock.packages[""].devDependencies["axe-core"], axe.version);
  assert.equal(lock.packages["node_modules/axe-core"].integrity, axe.integrity);
  assert.equal(requireAxe("axe-core/package.json").version, axe.version);
  return await readFile(requireAxe.resolve("axe-core/axe.min.js"), "utf8");
}

test("pinned axe and browser smoke cover 16 payment and 10 mailbox states across BG and EN", { timeout: 60_000 }, async (t) => {
  const observed = { requests: [], headers: [], logs: [] };
  const serverLogs = ["log", "info", "debug", "warn", "error"].map((method) => t.mock.method(console, method, () => {}));
  const axe = await axeSource();
  const mailbox = await subject(t, "mailbox");
  const payment = await subject(t, "payment");
  const browser = await chrome(t, observed);
  const challenges = [];
  const scans = [];
  const evaluate = browser.evaluate;

  async function scan(app, lang, state, type = "") {
    await browser.state(state);
    assert.equal(await evaluate("document.documentElement.lang"), lang);
    assert.doesNotMatch(await evaluate("document.body.textContent"), /SYNTHETIC TEST \/ NOT CERTIFIED/);
    assert.equal(await evaluate("document.querySelectorAll('header h1, main [role=status]').length"), 2);
    await evaluate(`${axe}\nvoid 0`);
    const violations = await evaluate(`axe.run(document, {
      runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] },
    }).then((result) => result.violations.map(({id, nodes}) => ({id, nodes: nodes.map(({target}) => target)})))`);
    assert.deepEqual(violations, [], `${app}/${lang}/${state}/${type}`);
    scans.push([app, lang, state, type]);
  }

  async function read(access) {
    const inputs = JSON.stringify({ run_id: access.run_id, destination: access.destination, challenge: access.challenge });
    await evaluate(`for (const [id, value] of Object.entries(${inputs})) document.getElementById(id).value = value;
      document.querySelector("main button").click(); true`);
  }

  for (const lang of ["bg", "en"]) {
    const notice = await delivered(mailbox);
    const expired = await delivered(mailbox);
    challenges.push(notice.challenge, expired.challenge);
    const mailboxUrl = `${mailbox.origin}/?lang=${lang}`;
    await browser.go(mailboxUrl);
    await scan("mailbox", lang, "empty");
    const other = lang === "bg" ? "en" : "bg";
    const switchTo = (language) => evaluate(`document.querySelector('[data-locale][lang="${language}"]').click(); true`);
    await evaluate(`document.querySelector('#run_id').value = ${JSON.stringify(notice.run_id)}`);
    await switchTo(other);
    assert.equal(await evaluate("document.querySelector('#run_id').value"), notice.run_id);
    await switchTo(lang);
    const history = (await browser.command("Page.getNavigationHistory")).entries.length;
    await read(notice);
    await scan("mailbox", lang, "populated");
    assert.equal(await evaluate("document.querySelector('#notice-body').textContent"), lang === "bg"
      ? "Достъпът до портфейла от това устройство е окончателно прекратен."
      : "This device's access to the wallet has been permanently revoked.");
    await switchTo(other);
    assert.equal(await evaluate("!!document.querySelector('#notice-body')"), true);
    await switchTo(lang);
    assert.match(await evaluate("document.querySelector('article a').textContent"), /Прочети друго известие|Read another notice/);
    assert.equal(await evaluate("location.href"), mailboxUrl);
    assert.equal((await browser.command("Page.getNavigationHistory")).entries.length, history);
    await browser.go(mailboxUrl);
    await read(notice);
    await scan("mailbox", lang, "refused");
    assert.equal(await evaluate("document.querySelector('#challenge').value"), "");
    mailbox.advance(300_000);
    await read(expired);
    await scan("mailbox", lang, "expired");
    assert.match(await evaluate("document.querySelector('main [role=status]').textContent"),
      lang === "bg" ? /Поискайте нов код/ : /Ask the sender for a new code/);
    await browser.go(`${mailbox.origin}/missing?lang=${lang}`);
    await scan("mailbox", lang, "error");
    assert.equal(await evaluate("document.querySelector('main .recovery').getAttribute('href')"), `/?lang=${lang}`);

    const storage = await evaluate(`Promise.all([
      Promise.resolve({local: {...localStorage}, session: {...sessionStorage}, cookie: document.cookie}),
      indexedDB.databases(), caches.keys(), navigator.serviceWorker.getRegistrations(),
    ])`);
    assert.deepEqual(storage, [{ local: {}, session: {}, cookie: "" }, [], [], []]);

    const paymentUrl = `${payment.origin}/?lang=${lang}`;
    await browser.go(paymentUrl);
    await scan("payment", lang, "empty");
    for (const type of Object.keys(TRANSACTIONS)) {
      await browser.go(paymentUrl);
      await evaluate(`document.querySelector('select').value = ${JSON.stringify(type)};
        document.querySelector("main button").click(); true`);
      await scan("payment", lang, "populated", type);
      assert.equal(await evaluate("document.querySelectorAll('#wallet-outcome,#psp-outcome,#payment-outcome').length"), 3);
      if (type === "PAYMENT") {
        assert.ok((await evaluate("document.querySelector('.key-facts').textContent")).includes(
          lang === "bg" ? "Примерен търговец" : "Demo Merchant"));
      }
      const details = await evaluate("document.querySelector('#authorized-payload').textContent");
      await switchTo(other);
      assert.equal(await evaluate("document.querySelector('#authorized-payload').textContent"), details);
      assert.equal(await evaluate("document.querySelector('main details').open"), false);
      await switchTo(lang);
    }

    await evaluate(`document.querySelector('button[value="VALID"]').click(); true`);
    await until(() => evaluate("document.querySelector('#wallet-outcome')?.dataset.outcome === 'VALID'"));
    assert.equal(await evaluate("document.querySelector('#payment-outcome').dataset.outcome"), "NOT_STARTED");
    await evaluate(`document.querySelector('button[value="ACK"]').click(); true`);
    await until(() => evaluate("document.querySelector('#psp-outcome')?.dataset.outcome === 'ACK'"));
    assert.deepEqual(await evaluate(`['wallet', 'psp', 'payment'].map((id) => document.getElementById(id + '-outcome').textContent)`),
      lang === "bg" ? ["Потвърдено в портфейла", "Потвърдено от доставчика", "Не се извършва плащане"]
        : ["Confirmed in the wallet", "Acknowledged by the provider", "No payment is made"]);
    await switchTo(other);
    assert.match(await evaluate("document.querySelector('main a').textContent"), /Започни друга операция|Start another operation/);
    await browser.go(paymentUrl);
    await evaluate(`document.querySelector("main button").click(); true`);
    await browser.state("populated");
    payment.advance(300_000);
    await evaluate(`document.querySelector('button[value="VALID"]').click(); true`);
    await scan("payment", lang, "expired");
    await evaluate(`document.querySelector('[name=profile]').value = 'unapproved';
      document.querySelector('main button').click(); true`);
    await scan("payment", lang, "refused");
    await browser.go(`${payment.origin}/missing?lang=${lang}`);
    await scan("payment", lang, "error");
    assert.equal(await evaluate("document.querySelector('main .recovery').getAttribute('href')"), `/?lang=${lang}`);
  }

  assert.equal(scans.length, 26);
  const requests = observed.requests.filter(({ url }) => !url.endsWith("/favicon.ico"));
  const reads = requests.filter(({ url, method }) => url.includes("/read?") && method === "POST");
  assert.equal(reads.length, 6);
  const cookies = await browser.command("Network.getAllCookies");
  assert.ok(cookies.cookies.length > 0);
  assert.ok(cookies.cookies.every(({ session, httpOnly, secure, sameSite }) => session && httpOnly && secure && sameSite === "Strict"));
  const history = await browser.command("Page.getNavigationHistory");
  for (const challenge of challenges) {
    assert.ok(!JSON.stringify([requests, observed.headers, history]).includes(challenge), "challenge absent from paths and Referer");
    assert.ok(!JSON.stringify(cookies).includes(challenge), "challenge absent from cookies");
    assert.ok(!observed.logs.some((entry) => entry.includes(challenge)), "challenge absent from browser logs");
  }
  assert.ok(serverLogs.every((entry) => entry.mock.callCount() === 0), "demo handlers emit no server logs");
  assert.ok(requests.every(({ url }) => [mailbox.origin, payment.origin].includes(new URL(url).origin)));
});
