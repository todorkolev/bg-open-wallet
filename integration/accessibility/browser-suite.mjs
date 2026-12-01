import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { exactAxeSource } from "./axe-pin.mjs";
import { preparePortalFixtures, repositoryRoot as defaultRoot, startPortalFixture } from "./portal-fixtures.mjs";
import { portalHosts, portalHttp, selfcarePages } from "./portal-http.mjs";

const repositoryRoot = process.argv[2]?.startsWith("--") ? defaultRoot : process.argv[2] ?? defaultRoot;
const selectedIndex = process.argv.indexOf("--test");
const selected = selectedIndex < 0 ? undefined : process.argv[selectedIndex + 1];

const WORK_ROOT = process.env.BGOW_ACCESSIBILITY_WORK_ROOT ?? "/work";
const WEB_RUNTIME = join(WORK_ROOT, "web-dependencies");
const CHROME_DIRECTORY = join(WEB_RUNTIME, "browser/chrome-headless-shell-linux64");
const CHROME_PATH = join(CHROME_DIRECTORY, "chrome-headless-shell");
const CHROME_LIBRARY_PATH = `${join(WEB_RUNTIME, "runtime/usr/lib/x86_64-linux-gnu")}:${CHROME_DIRECTORY}`;
const LOCALES = ["bg", "en"];
const PID = "RP-SYN-EGOV-LOGIN";

function assert(condition, reason) {
  if (!condition) throw new Error(reason);
}

class Cdp {
  #socket;
  #nextId = 1;
  #pending = new Map();
  onRequest;

  constructor(socket) {
    this.#socket = socket;
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data));
      if (message.method === "Fetch.requestPaused") this.onRequest?.(message.params);
      if (typeof message.id !== "number") return;
      const pending = this.#pending.get(message.id);
      if (pending === undefined) return;
      this.#pending.delete(message.id);
      clearTimeout(pending.timeout);
      if (message.error !== undefined) pending.reject(new Error(JSON.stringify(message.error)));
      else pending.resolve(message.result);
    });
  }

  static async connect(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve, { once: true });
      socket.addEventListener("error", () => reject(new Error("CDP_SOCKET_OPEN_REJECTED")), { once: true });
    });
    return new Cdp(socket);
  }

  send(method, params = {}, sessionId) {
    const id = this.#nextId++;
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`CDP_TIMEOUT:${method}`));
      }, 10_000);
      this.#pending.set(id, { resolve, reject, timeout });
      this.#socket.send(JSON.stringify({ id, method, params, ...(sessionId === undefined ? {} : { sessionId }) }));
    });
  }

  close() {
    for (const pending of this.#pending.values()) {
      clearTimeout(pending.timeout);
      pending.reject(new Error("CDP_CLOSED"));
    }
    this.#pending.clear();
    this.#socket.close();
  }
}

async function launchChrome() {
  const env = { ...process.env, HOME: join(WEB_RUNTIME, "home"), LD_LIBRARY_PATH: CHROME_LIBRARY_PATH };
  const manifest = JSON.parse(await readFile(join(repositoryRoot, "scripts/build/web-dependencies.manifest.json"), "utf8"));
  const version = execFileSync(CHROME_PATH, ["--version"], { env, encoding: "utf8" }).trim();
  assert(version === `Google Chrome for Testing ${manifest.browser.version}`, `CHROME_VERSION_MISMATCH:${version}`);
  const profile = mkdtempSync(join(WORK_ROOT, "accessibility-browser-"));
  let browser;
  let cdp;
  try {
    browser = spawn(CHROME_PATH, [
      "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-proxy-server",
      "--remote-debugging-port=0", "--remote-allow-origins=*", "about:blank",
    ], { env: { ...env, TMPDIR: profile } });
    const webSocketUrl = await new Promise((resolve, reject) => {
      let output = "";
      const onData = (chunk) => {
        output += String(chunk);
        const match = /DevTools listening on (ws:\/\/[^\s]+)/.exec(output);
        if (match !== null) {
          cleanup();
          browser.stderr.resume();
          resolve(match[1]);
        }
      };
      const onExit = (code) => {
        cleanup();
        reject(new Error(`CHROME_EXITED:${code}:${output}`));
      };
      const onError = (error) => {
        cleanup();
        reject(error);
      };
      const timeout = setTimeout(() => {
        cleanup();
        reject(new Error(`CHROME_START_TIMEOUT:${output}`));
      }, 15_000);
      const cleanup = () => {
        clearTimeout(timeout);
        browser.stderr.off("data", onData);
        browser.off("exit", onExit);
        browser.off("error", onError);
      };
      browser.stderr.on("data", onData);
      browser.once("exit", onExit);
      browser.once("error", onError);
    });
    cdp = await Cdp.connect(webSocketUrl);
    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    await cdp.send("Page.enable", {}, sessionId);
    return { browser, cdp, profile, sessionId };
  } catch (error) {
    await stopChrome({ browser, cdp, profile });
    throw error;
  }
}

export async function stopChrome(chrome) {
  chrome.cdp?.close();
  if (chrome.browser?.pid != null && chrome.browser.exitCode === null && chrome.browser.signalCode === null) {
    const signalled = chrome.browser.kill("SIGTERM");
    if (signalled && chrome.browser.exitCode === null && chrome.browser.signalCode === null) {
      await new Promise((resolve) => {
        const onExit = () => { clearTimeout(timeout); resolve(); };
        const timeout = setTimeout(() => {
          chrome.browser.off("exit", onExit);
          if (chrome.browser.exitCode === null && chrome.browser.signalCode === null) {
            chrome.browser.kill("SIGKILL");
            const killFallback = setTimeout(resolve, 1_000);
            killFallback.unref();
            chrome.browser.once("exit", () => { clearTimeout(killFallback); resolve(); });
          } else {
            resolve();
          }
        }, 2_000);
        chrome.browser.once("exit", onExit);
      });
    }
  }
  if (chrome.profile) rmSync(chrome.profile, { recursive: true, force: true });
}

export function toCdpResponseHeaders(headers) {
  return Object.entries(headers).flatMap(([name, value]) =>
    Array.isArray(value) ? value.map((entry) => ({ name, value: String(entry) })) : [{ name, value: String(value) }],
  );
}

async function connectPortals(chrome, fixtures) {
  const routes = new Map(Object.entries(fixtures).map(([name, fixture]) =>
    [portalHosts[name], portalHttp(name, fixture.base, repositoryRoot)]));
  chrome.cdp.onRequest = async request => {
    const path = new URL(request.request.url);
    try {
      const route = routes.get(path.host);
      assert(route, "UNROUTED_BROWSER_REQUEST");
      const reply = await route(path.pathname + path.search, request.request.method,
        new Headers(request.request.headers), request.request.postData);
      chrome.observeRequest?.(path, request.request, reply.status);
      const responseHeaders = toCdpResponseHeaders(reply.headers);
      await chrome.cdp.send("Fetch.fulfillRequest", {
        requestId: request.requestId, responseCode: reply.status, responseHeaders,
        body: Buffer.from(reply.body).toString("base64"),
      }, chrome.sessionId);
    } catch (error) {
      chrome.fixtureError ??= error;
      await chrome.cdp.send("Fetch.failRequest", { requestId: request.requestId, errorReason: "Failed" }, chrome.sessionId)
        .catch(() => {});
    }
  };
  await chrome.cdp.send("Fetch.enable", {
    patterns: [...routes.keys()].map(host => ({ urlPattern: `https://${host}/*` })),
  }, chrome.sessionId);
}

async function navigate(chrome, url) {
  const navigation = await chrome.cdp.send("Page.navigate", { url }, chrome.sessionId);
  assert(!navigation.errorText, `PAGE_NAVIGATION_FAILED:${navigation.errorText}`);
  await waitFor(chrome, `location.href===${JSON.stringify(url)} && document.readyState==='complete'`, "PAGE_LOAD_TIMEOUT");
}

async function evaluate(chrome, expression) {
  const result = await chrome.cdp.send("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  }, chrome.sessionId);
  if (result.exceptionDetails !== undefined) throw new Error(`BROWSER_EVALUATION_FAILED:${JSON.stringify(result.exceptionDetails)}`);
  return result.result.value;
}

async function waitFor(chrome, expression, reason, attempts = 160) {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (chrome.fixtureError) throw chrome.fixtureError;
    if (await evaluate(chrome, expression)) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(reason);
}

async function press(chrome, key, code, virtualKeyCode) {
  await chrome.cdp.send("Input.dispatchKeyEvent", {
    type: "rawKeyDown", key, code, windowsVirtualKeyCode: virtualKeyCode,
  }, chrome.sessionId);
  if (key === "Enter") {
    await chrome.cdp.send("Input.dispatchKeyEvent", {
      type: "char", key, code, text: "\r", unmodifiedText: "\r", windowsVirtualKeyCode: virtualKeyCode,
    }, chrome.sessionId);
  }
  await chrome.cdp.send("Input.dispatchKeyEvent", {
    type: "keyUp", key, code, windowsVirtualKeyCode: virtualKeyCode,
  }, chrome.sessionId);
}

async function pressEnter(chrome, selector) {
  const focused = await evaluate(chrome, `(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e)return false;e.focus();return document.activeElement===e;})()`);
  assert(focused, `KEYBOARD_TARGET_NOT_FOCUSABLE:${selector}`);
  await press(chrome, "Enter", "Enter", 13);
}

let axeScans = 0;

async function axeAudit(chrome, axeSource, label) {
  const evaluated = await chrome.cdp.send("Runtime.evaluate", { expression: axeSource }, chrome.sessionId);
  assert(!evaluated.exceptionDetails, `AXE_SOURCE_EVALUATION_FAILED:${label}`);
  const violations = await evaluate(chrome,
    "axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}})" +
    ".then(r=>r.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target)})))",
  );
  assert(Array.isArray(violations) && violations.length === 0, `AXE_VIOLATIONS:${label}:${JSON.stringify(violations)}`);
  axeScans++;
}

async function keyboardOrderAudit(chrome, label) {
  const expected = await evaluate(chrome, `(()=>{
    const selector='a[href],button,input,select,textarea,[tabindex]';
    const all=[...document.querySelectorAll(selector)];
    let index=0;const enabled=[];
    for(const element of all){
      element.dataset.accessibilityOrder=String(index++);
      const style=getComputedStyle(element);const rect=element.getBoundingClientRect();
      if(!element.disabled&&element.tabIndex>=0&&style.visibility!=='hidden'&&style.display!=='none'&&rect.width>0&&rect.height>0){enabled.push(element.dataset.accessibilityOrder);}
    }
    document.body.tabIndex=-1;document.body.focus();return enabled;
  })()`);
  const actual = [];
  for (let index = 0; index < expected.length; index += 1) {
    await press(chrome, "Tab", "Tab", 9);
    actual.push(await evaluate(chrome, "document.activeElement?.dataset?.accessibilityOrder??'MISSING'"));
  }
  assert(JSON.stringify(actual) === JSON.stringify(expected), `KEYBOARD_FOCUS_ORDER:${label}:expected=${expected}:actual=${actual}`);
}

async function reflowZoomContrastAudit(chrome, profile, label) {
  await chrome.cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1280, height: 900, deviceScaleFactor: 1, mobile: false,
  }, chrome.sessionId);
  await chrome.cdp.send("Emulation.setPageScaleFactor", { pageScaleFactor: 1 }, chrome.sessionId);
  const beforeText = await evaluate(chrome, "document.body.innerText");
  try {
  await chrome.cdp.send("Emulation.setDeviceMetricsOverride", {
    width: profile.reflow, height: 1200, deviceScaleFactor: 2, mobile: false,
  }, chrome.sessionId);
  await chrome.cdp.send("Emulation.setPageScaleFactor", { pageScaleFactor: profile.zoom / 100 }, chrome.sessionId);
  const layout = await evaluate(chrome, `(()=>({
    innerWidth:window.innerWidth,
    clientWidth:document.documentElement.clientWidth,
    documentScrollWidth:document.documentElement.scrollWidth,
    bodyScrollWidth:document.body.scrollWidth,
    text:document.body.innerText,
    scale:visualViewport.scale,
    clipped:[...document.querySelectorAll('body *')].filter(e=>{
      const s=getComputedStyle(e),r=e.getBoundingClientRect();
      return s.display!=='none'&&s.visibility!=='hidden'&&r.width>0&&r.right>document.documentElement.clientWidth+1;
    }).map(e=>e.tagName+'#'+e.id).slice(0,20)
  }))()`);
  assert(layout.innerWidth === profile.reflow, `REFLOW_VIEWPORT_WIDTH:${label}:${layout.innerWidth}`);
  assert(layout.documentScrollWidth <= layout.clientWidth && layout.bodyScrollWidth <= layout.clientWidth,
    `HORIZONTAL_SCROLL:${label}:${JSON.stringify(layout)}`);
  assert(layout.text === beforeText, `REFLOW_CONTENT_LOSS:${label}`);
  assert(Math.abs(layout.scale - profile.zoom / 100) < 0.01, `ZOOM_SCALE:${label}:${layout.scale}`);
  assert(layout.clipped.length === 0, `REFLOW_CLIPPED_CONTENT:${label}:${layout.clipped}`);

  const contrast = await evaluate(chrome, `(()=>{
    const parse=value=>{const m=value.match(/rgba?\\(([^)]+)\\)/);if(!m)return null;const p=m[1].split(/[ ,/]+/).map(Number);return {r:p[0],g:p[1],b:p[2],a:p.length>3?p[3]:1};};
    const lum=c=>{const channel=v=>{v/=255;return v<=.04045?v/12.92:Math.pow((v+.055)/1.055,2.4);};return .2126*channel(c.r)+.7152*channel(c.g)+.0722*channel(c.b);};
    const ratio=(a,b)=>{const x=lum(a),y=lum(b);return (Math.max(x,y)+.05)/(Math.min(x,y)+.05);};
    const background=element=>{let e=element;while(e){const c=parse(getComputedStyle(e).backgroundColor);if(c&&c.a>0.99)return c;e=e.parentElement;}return {r:255,g:255,b:255,a:1};};
    const failures=[];
    for(const element of document.querySelectorAll('body *')){
      const direct=[...element.childNodes].some(n=>n.nodeType===Node.TEXT_NODE&&n.textContent.trim());
      const s=getComputedStyle(element),r=element.getBoundingClientRect();
      if(!direct||s.display==='none'||s.visibility==='hidden'||r.width===0||r.height===0)continue;
      const fg=parse(s.color),bg=background(element);if(!fg)continue;
      const size=parseFloat(s.fontSize),weight=parseInt(s.fontWeight,10)||400;
      const large=size>=24||(size>=18.66&&weight>=700);const minimum=large?${profile.largeContrast}:${profile.normalContrast};
      const actual=ratio(fg,bg);if(actual+0.001<minimum)failures.push({element:element.tagName+'#'+element.id,actual,minimum,text:element.textContent.trim().slice(0,60)});
    }
    return failures;
  })()`);
  assert(contrast.length === 0, `CONTRAST_FAILURE:${label}:${JSON.stringify(contrast)}`);
  } finally {
    await chrome.cdp.send("Emulation.setPageScaleFactor", { pageScaleFactor: 1 }, chrome.sessionId);
    await chrome.cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1280, height: 900, deviceScaleFactor: 1, mobile: false,
    }, chrome.sessionId);
  }
}

async function accessibilityTreeAudit(chrome, label) {
  const tree = await chrome.cdp.send("Accessibility.getFullAXTree", {}, chrome.sessionId);
  const controlRoles = new Set(["button", "link", "textbox", "combobox", "checkbox"]);
  const controls = tree.nodes.filter((node) => controlRoles.has(node.role?.value) && !node.ignored);
  assert(controls.length > 0, `AX_CONTROLS_MISSING:${label}`);
  const unnamed = controls.filter((node) => typeof node.name?.value !== "string" || node.name.value.trim() === "");
  assert(unnamed.length === 0, `AX_ACCESSIBLE_NAME_MISSING:${label}:${JSON.stringify(unnamed.map((n) => n.role?.value))}`);
  const status = tree.nodes.filter((node) => node.role?.value === "status" && !node.ignored);
  assert(status.length > 0, `AX_STATUS_MISSING:${label}`);
  const disabledDom = await evaluate(chrome, "[...document.querySelectorAll('button:disabled,input:disabled,select:disabled,textarea:disabled')].filter(e=>e.getClientRects().length).length");
  const disabledAx = controls.filter((node) => node.properties?.some((property) => property.name === "disabled" && property.value?.value === true)).length;
  assert(disabledAx >= disabledDom, `AX_DISABLED_STATE_MISSING:${label}:dom=${disabledDom}:ax=${disabledAx}`);
}

async function noColourOnlyAudit(chrome, label) {
  const failures = await evaluate(chrome, `(()=>{
    const failures=[];
    for(const e of document.querySelectorAll('[aria-current],[aria-invalid],[disabled],[role="status"],[role="alert"],[role="note"]')){
      const id=e.id?document.querySelector('label[for="'+CSS.escape(e.id)+'"]')?.textContent:'';
      const semantic=e.hasAttribute('aria-current')||e.hasAttribute('aria-invalid')||e.hasAttribute('disabled')||e.hasAttribute('role');
      const named=(e.getAttribute('aria-label')||e.textContent||id||'').trim().length>0;
      const emptyLiveRegion=['status','alert'].includes(e.getAttribute('role'))&&!named;
      if(!e.getClientRects().length)continue;
      if(!emptyLiveRegion&&(!semantic||!named))failures.push('unnamed:'+e.tagName+'#'+e.id);
    }
    const status=document.querySelector('#status');
    if(status&&(status.getAttribute('role')!=='status'||status.getAttribute('aria-live')!=='polite'))failures.push('status-semantic');
    const notice=document.querySelector('.notice');
    if(notice&&(notice.getAttribute('role')!=='note'||!notice.textContent.trim()))failures.push('notice-semantic');
    const navigation=document.querySelector('main nav');
    if(navigation&&!navigation.querySelector('[aria-current="page"]'))failures.push('current-page-semantic');
    return failures;
  })()`);
  assert(failures.length === 0, `COLOUR_ONLY_CUE:${label}:${failures}`);
}

async function fullPageAudit(chrome, profile, label) {
  await keyboardOrderAudit(chrome, label);
  await accessibilityTreeAudit(chrome, label);
  await noColourOnlyAudit(chrome, label);
  await reflowZoomContrastAudit(chrome, profile, label);
}

async function canonicalProfile() {
  const yaml = await readFile(join(repositoryRoot, "baseline/test-profiles/onboarding-synthetic-v1.yaml"), "utf8");
  const section = yaml.slice(yaml.indexOf("accessibility:\n")).split(/\n(?=\S)/, 1)[0];
  const scalar = (name) => {
    const match = new RegExp(`^  ${name}: ([^\\n]+)$`, "m").exec(section);
    assert(match !== null, `CANON_WEB_SCALAR_MISSING:${name}`);
    return Number(match[1]);
  };
  return {
    reflow: scalar("web_reflow_css_pixels"),
    zoom: scalar("web_zoom_percent"),
    normalContrast: scalar("normal_text_contrast_minimum"),
    largeContrast: scalar("large_text_contrast_minimum"),
  };
}

const origin = name => "https://" + portalHosts[name];
const url = (name, path, locale) => origin(name) + path + "?lang=" + locale;
let fixturesRoot;

async function withBrowser(names, run, options) {
  const fixtures = {};
  let chrome;
  try {
    for (const name of names) fixtures[name] = await startPortalFixture(name, fixturesRoot, options);
    chrome = await launchChrome();
    await connectPortals(chrome, fixtures);
    await run(chrome, fixtures);
    if (chrome.fixtureError) throw chrome.fixtureError;
  } finally {
    try {
      if (chrome) await stopChrome(chrome);
    } finally {
      await Promise.all(Object.values(fixtures).map(fixture => fixture.close()));
    }
  }
}

async function openPage(chrome, name, path, locale) {
  await navigate(chrome, url(name, path, locale));
  await waitFor(chrome, `document.documentElement.lang === '${locale}'`, "LOCALE_MISSING");
  if (name === "verifier") await waitFor(chrome, "!document.querySelector('#start').disabled", "VERIFIER_CAPABILITIES");
  if (name === "selfcare" && path === "/notices") {
    await waitFor(chrome, "!document.querySelector('#notices-mailbox-link').hidden", "SELFCARE_MAILBOX_READY");
  }
}

async function auditPages(chrome, audit) {
  for (const locale of LOCALES) {
    for (const path of selfcarePages) {
      await openPage(chrome, "selfcare", path, locale);
      assert(await evaluate(chrome, `document.querySelector('[aria-current="page"]').pathname === '${path}'`), "SELFCARE_ACTIVE_PAGE");
      assert(await evaluate(chrome, "document.querySelectorAll('h1').length >= 1 && localStorage.length + sessionStorage.length === 0"), "SELFCARE_PRIVACY");
      await audit(`selfcare:${path}:${locale}`);
    }
    await openPage(chrome, "verifier", "/", locale);
    assert(await evaluate(chrome, `document.querySelector('#use-case').value === '${PID}'`), "VERIFIER_USE_CASE");
    await audit(`verifier:${locale}`);
    await pressEnter(chrome, "#decline");
    await waitFor(chrome, "!document.querySelector('#assisted').hidden", "ASSISTED_KEYBOARD_DECLINE");
    await audit(`assisted:${locale}`);
    await pressEnter(chrome, "#complete-assisted");
    const completed = locale === "bg" ? "Завършихте алтернативата." : "You completed the alternative.";
    await waitFor(chrome, `document.querySelector('#status').textContent === ${JSON.stringify(completed)}`, "ASSISTED_KEYBOARD_COMPLETE");
  }
}

async function runAxePinAndRules() {
  const source = await exactAxeSource();
  await withBrowser(["selfcare", "verifier"], chrome => auditPages(chrome, label => axeAudit(chrome, source, label)));
}

async function runKeyboardReflowZoomContrastAx() {
  const profile = await canonicalProfile();
  await withBrowser(["selfcare", "verifier"], chrome => auditPages(chrome, label => fullPageAudit(chrome, profile, label)));
}

async function enter(chrome, values) {
  await evaluate(chrome, `Object.entries(${JSON.stringify(values)}).forEach(([id, value]) => { document.getElementById(id).value = value; })`);
}

async function runDynamicStateErrorTimeoutNoColour() {
  const axe = await exactAxeSource();
  for (const locale of LOCALES) {
    await withBrowser(["selfcare"], async (chrome, { selfcare }) => {
      const send = (method, args) => chrome.cdp.send(method, args, chrome.sessionId);
      await send("WebAuthn.enable", {});
      await send("WebAuthn.addVirtualAuthenticator", { options: {
        protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true,
      } });
      let completedAssertion;
      chrome.observeRequest = (path, request, status) => {
        if (path.pathname === "/auth/selfcare/complete" && status === 200) completedAssertion = request.postData;
      };
      await openPage(chrome, "selfcare", "/recovery", locale);
      await enter(chrome, { "enroll-account": selfcare.account, "enroll-attempt": selfcare.attempt, "enroll-secret": selfcare.secret });
      await pressEnter(chrome, "#enroll button[type=submit]");
      await waitFor(chrome, "!document.querySelector('#confirm-enroll').disabled", "ENROLLMENT_NOT_PREPARED");
      await axeAudit(chrome, axe, `enrollment:${locale}`);
      await pressEnter(chrome, "#confirm-enroll");
      await waitFor(chrome, "document.querySelector('#status').textContent && !document.querySelector('#enroll-attempt').value", "ENROLLMENT_NOT_COMPLETED");
      assert(await evaluate(chrome, "document.querySelector('#error').textContent === ''"), "ENROLLMENT_FAILED");
      await selfcare.command("activate");
      await enter(chrome, { "login-account": selfcare.account });
      await pressEnter(chrome, "#login button[type=submit]");
      await waitFor(chrome, "!document.querySelector('#confirm-login').disabled", "LOGIN_NOT_PREPARED");
      await pressEnter(chrome, "#cancel-login");
      await waitFor(chrome, "document.querySelector('#cancel-login').disabled && document.activeElement.id === 'login-account'", "LOGIN_NOT_CANCELLED");
      await pressEnter(chrome, "#login button[type=submit]");
      await waitFor(chrome, "!document.querySelector('#confirm-login').disabled", "LOGIN_NOT_REPREPARED");
      await pressEnter(chrome, "#confirm-login");
      await waitFor(chrome, "document.querySelector('#units-list [data-state=OPERATIONAL]')", "NO_OPERATIONAL_UNIT");
      assert(completedAssertion, "BROWSER_ASSERTION_NOT_OBSERVED");
      const forward = portalHttp("selfcare", selfcare.base, repositoryRoot);
      for (const [assertionOrigin, status, error] of [
        [origin("verifier"), 403, "ORIGIN_REJECTED"],
        [origin("selfcare"), 400, "ASSERTION_REJECTED"],
      ]) {
        const response = await forward("/auth/selfcare/complete", "POST",
          new Headers({ origin: assertionOrigin, "content-type": "application/json" }), completedAssertion);
        assert(response.status === status && JSON.parse(response.body).error === error, error + "_NOT_ENFORCED");
      }
      completedAssertion = undefined;
      await axeAudit(chrome, axe, `devices:${locale}`);
      await pressEnter(chrome, "#migration button[type=submit]");
      await waitFor(chrome, "document.querySelector('#migration-steps li')", "MIGRATION_GUIDANCE_MISSING");
      await enter(chrome, { unit: selfcare.unit, action: "HOLD" });
      await evaluate(chrome, "document.querySelector('#unit').dispatchEvent(new Event('change'))");
      await pressEnter(chrome, "#confirm-action");
      await waitFor(chrome, "document.querySelector('#units-list [data-state=HELD]')", "HOLD_DID_NOT_COMMIT");
      assert(await evaluate(chrome, "/^[A-Za-z0-9_-]{22,43}$/.test(document.querySelector('#operation-receipt').textContent)"), "OPAQUE_RECEIPT_MISSING");
      await axeAudit(chrome, axe, `receipt:${locale}`);
      await selfcare.command("expire");
      await pressEnter(chrome, "#load-units");
      await waitFor(chrome, "document.querySelector('#protected').hidden && document.querySelector('#error').textContent", "EXPIRY_NOT_ANNOUNCED");
      const announced = await evaluate(chrome, "document.querySelector('#error').textContent");
      const tree = await send("Accessibility.getFullAXTree", {});
      assert(tree.nodes.some(node => node.role?.value === "alert" && !node.ignored) &&
        tree.nodes.some(node => node.name?.value === announced), "AX_DYNAMIC_ERROR_NOT_EXPOSED");
      assert(await evaluate(chrome, "document.querySelector('#units-list').children.length === 0 && !document.querySelector('#operation-receipt').textContent && localStorage.length + sessionStorage.length === 0"),
        "EXPIRED_UI_RETAINED_PROTECTED_STATE");
      await noColourOnlyAudit(chrome, `expired:${locale}`);
    });
  }
}

async function runVerifierHandoff() {
  const axe = await exactAxeSource();
  await withBrowser(["verifier"], async (chrome, { verifier }) => {
    for (const locale of LOCALES) {
      await openPage(chrome, "verifier", "/", locale);
      const waiting = "document.querySelector('#wallet-qr svg') && !document.querySelector('#engagement').hidden";
      const start = async () => {
        await pressEnter(chrome, "#start");
        await waitFor(chrome, waiting, "NO_SIGNED_HANDOFF");
        const payload = await evaluate(chrome, "document.querySelector('#payload').textContent");
        const signed = new URL(new URL(payload).searchParams.get("request_uri"));
        assert(signed.origin === "https://egov-login.rp.bg-open-wallet.test", "HANDOFF_AUTHORITY");
        return signed.pathname.split("/").at(-1);
      };
      for (const [mode, state] of [["valid", "VALID"], ["invalid", "INVALID"], ["unknown", "INDETERMINATE"]]) {
        const id = await start();
        await axeAudit(chrome, axe, `verifier:${locale}:waiting`);
        await verifier.command(`result ${id} ${mode}`);
        await waitFor(chrome, `document.querySelector('#result').dataset.state === '${state}'`, `RESULT_MISSING:${state}`);
        assert(await evaluate(chrome, "document.querySelector('#engagement').hidden && !document.querySelector('#wallet-qr svg')"), "TERMINAL_HANDOFF_LEAK");
        await axeAudit(chrome, axe, `verifier:${locale}:${state}`);
      }
      await evaluate(chrome, `{
        const fetchReal = window.fetch;
        window.fetch = (path, options) => {
          if (path.startsWith("/api/portal/requests/") && options.method === "GET") {
            return Promise.reject(new TypeError("Fixture network failure"));
          }
          return fetchReal(path, options);
        };
        window.restoreFetch = () => window.fetch = fetchReal;
      }`);
      await start();
      await waitFor(chrome, "!document.querySelector('#retry').hidden", "POLL_ERROR_MISSING");
      assert(await evaluate(chrome, waiting), "POLL_ERROR_CLEARED_HANDOFF");
      await axeAudit(chrome, axe, `verifier:${locale}:poll-error`);
      await evaluate(chrome, "window.restoreFetch()");
      await pressEnter(chrome, "#cancel");
      await waitFor(chrome, "document.querySelector('#engagement').hidden && !document.querySelector('#wallet-qr svg')", "CANCELLATION_RETAINED_HANDOFF");
      await evaluate(chrome, `{
        const real = window.fetch;
        let release;
        const stall = new Promise(resolve => { release = resolve; });
        window.fetch = async (path, options) => {
          if (path.endsWith("/cancel")) await stall;
          const response = await real(path, options);
          if (path !== "/api/portal/requests" || options.method !== "POST" || !response.ok) return response;
          const handoff = await response.json();
          handoff.expiresAt = new Date(Date.now() + 2_000).toISOString();
          return Response.json(handoff, { status: response.status });
        };
        window.releaseCancellation = () => { window.fetch = real; release(); };
      }`);
      await start();
      await pressEnter(chrome, "#cancel");
      await waitFor(chrome, "document.querySelector('#cancel').disabled", "CANCELLATION_NOT_PENDING");
      await waitFor(chrome, "document.querySelector('#result').dataset.state === 'EXPIRED'", "HANDOFF_DID_NOT_EXPIRE");
      assert(await evaluate(chrome, "document.querySelector('#engagement').hidden && localStorage.length + sessionStorage.length === 0"), "EXPIRED_HANDOFF_RETAINED");
      await evaluate(chrome, "window.releaseCancellation()");
      await axeAudit(chrome, axe, `verifier:${locale}:expired`);
    }
  });
}

async function runSelfCarePublicIntake() {
  const axe = await exactAxeSource();
  const mailboxUrl = "http://127.0.0.1:49317/";
  await withBrowser(["selfcare"], async (chrome) => {
    for (const locale of LOCALES) {
      await openPage(chrome, "selfcare", "/rights", locale);
      await enter(chrome, { controller: "pid-issuer" });
      await pressEnter(chrome, "#submit-rights");
      await waitFor(chrome, "document.querySelector('#status').textContent.match(/[A-Za-z0-9_-]{43}$/)",
        "SELFCARE_RIGHTS_RECEIPT");
      await axeAudit(chrome, axe, `selfcare:rights-receipt:${locale}`);
      await openPage(chrome, "selfcare", "/notices", locale);
      await waitFor(chrome, `document.querySelector('#notices-mailbox-link').href === '${mailboxUrl}?lang=${locale}'`,
        "SELFCARE_CONFIGURED_MAILBOX");
    }
  }, { mailboxUrl });
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(process.argv[1]));
  } catch {
    return false;
  }
}

if (isDirectRun()) {
  fixturesRoot = await preparePortalFixtures(["selfcare", "verifier"]);
  const tests = [
    ["web-axe-pin-and-rules", runAxePinAndRules],
    ["web-keyboard-reflow-zoom-contrast-ax", runKeyboardReflowZoomContrastAx],
    ["web-dynamic-state-error-timeout-no-colour", runDynamicStateErrorTimeoutNoColour],
    ["web-verifier-handoff", runVerifierHandoff],
    ["web-selfcare-public-intake", runSelfCarePublicIntake],
  ];
  const runnable = selected === undefined ? tests : tests.filter(([name]) => name === selected);
  assert(runnable.length > 0, `UNKNOWN_WEB_ACCESSIBILITY_TEST:${selected ?? "all"}`);
  for (const [name, test] of runnable) {
    await test();
    console.log(`ACCESSIBILITY_TEST PASS ${name}`);
  }
  console.log(`WEB_ACCESSIBILITY PASS tests=${runnable.length} axe_scans=${axeScans}`);
}
