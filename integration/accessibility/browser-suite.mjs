import { createHash } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const repositoryRoot = process.argv[2];
if (repositoryRoot === undefined) throw new Error("REPOSITORY_ROOT_MISSING");
const selectedIndex = process.argv.indexOf("--test");
const selected = selectedIndex < 0 ? undefined : process.argv[selectedIndex + 1];

const WORK_ROOT = process.env.BGOW_ACCESSIBILITY_WORK_ROOT ?? "/work";
const WEB_RUNTIME = join(WORK_ROOT, "web-dependencies");
const CHROME_DIRECTORY = join(WEB_RUNTIME, "browser/chrome-headless-shell-linux64");
const CHROME_PATH = join(CHROME_DIRECTORY, "chrome-headless-shell");
const CHROME_LIBRARY_PATH = `${join(WEB_RUNTIME, "runtime/usr/lib/x86_64-linux-gnu")}:${CHROME_DIRECTORY}`;
const WEB_DEPENDENCIES = process.env.BGOW_ACCESSIBILITY_WEB_DEPENDENCIES ?? "/dependencies/web";
const AXE_ARCHIVE = join(WEB_DEPENDENCIES, "npm/axe-core-4.10.3.tgz");
const EXPECTED_AXE_VERSION = "4.10.3";
const EXPECTED_AXE_INTEGRITY = "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==";
const SELFCARE_PATHS = ["/", "/status", "/recovery", "/notices", "/support", "/rights"];
const USE_CASES = ["RP-SYN-EGOV-LOGIN", "RP-SYN-AGE-CHECK"];
const LOCALES = ["bg", "en"];

function assert(condition, reason) {
  if (!condition) throw new Error(reason);
}

function moduleUrl(relative) {
  return pathToFileURL(join(repositoryRoot, relative)).href;
}

const { createSelfCareServer } = await import(moduleUrl("apps/selfcare-portal/src/server.ts"));
const { ChallengeSessionStore } = await import(moduleUrl("apps/selfcare-portal/src/challenge-session-store.ts"));
const { VirtualAuthenticator } = await import(moduleUrl("apps/selfcare-portal/src/webauthn.ts"));
const { CLIENT_SCRIPT: SELFCARE_CLIENT_SCRIPT } = await import(moduleUrl("apps/selfcare-portal/src/render.ts"));
const { ReferenceVerifierApplication } = await import(moduleUrl("apps/verifier/src/application.ts"));
const { createVerifierServer } = await import(moduleUrl("apps/verifier/src/server.ts"));

async function exactAxeSource() {
  try {
    await stat(WEB_DEPENDENCIES);
  } catch {
    throw new Error(`WEB_DEPENDENCY_MOUNT_MISSING:${WEB_DEPENDENCIES}`);
  }
  const lock = JSON.parse(await readFile(join(repositoryRoot, "package-lock.json"), "utf8"));
  const entry = lock.packages?.["node_modules/axe-core"];
  assert(entry?.version === EXPECTED_AXE_VERSION, "AXE_LOCK_VERSION_MISMATCH");
  assert(entry?.integrity === EXPECTED_AXE_INTEGRITY, "AXE_LOCK_INTEGRITY_MISMATCH");
  assert(entry?.resolved === "file:/dependencies/web/npm/axe-core-4.10.3.tgz", "AXE_LOCK_RESOLUTION_MISMATCH");
  const archive = await readFile(AXE_ARCHIVE);
  const integrity = `sha512-${createHash("sha512").update(archive).digest("base64")}`;
  assert(integrity === entry.integrity, "AXE_ARCHIVE_INTEGRITY_MISMATCH");
  const source = execFileSync("tar", ["-xOf", AXE_ARCHIVE, "package/axe.min.js"], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  assert(source.includes(`version=\"${EXPECTED_AXE_VERSION}\"`) || source.includes(EXPECTED_AXE_VERSION), "AXE_SOURCE_VERSION_MISSING");
  return source;
}

class Cdp {
  #socket;
  #nextId = 1;
  #pending = new Map();

  constructor(socket) {
    this.#socket = socket;
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data));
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
  const browser = spawn(CHROME_PATH, [
    "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-proxy-server",
    "--remote-debugging-port=0", "--remote-allow-origins=*", "about:blank",
  ], { env: { ...env, TMPDIR: profile } });
  const webSocketUrl = await new Promise((resolve, reject) => {
    let output = "";
    const timeout = setTimeout(() => reject(new Error(`CHROME_START_TIMEOUT:${output}`)), 15_000);
    browser.stderr.on("data", (chunk) => {
      output += String(chunk);
      const match = /DevTools listening on (ws:\/\/[^\s]+)/.exec(output);
      if (match !== null) {
        clearTimeout(timeout);
        resolve(match[1]);
      }
    });
    browser.once("exit", (code) => {
      clearTimeout(timeout);
      reject(new Error(`CHROME_EXITED:${code}:${output}`));
    });
  });
  const cdp = await Cdp.connect(webSocketUrl);
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Page.enable", {}, sessionId);
  return { browser, cdp, profile, sessionId };
}

async function stopChrome(chrome) {
  chrome.cdp.close();
  chrome.browser.kill("SIGTERM");
  await new Promise((resolve) => {
    const timeout = setTimeout(resolve, 2_000);
    chrome.browser.once("exit", () => { clearTimeout(timeout); resolve(); });
  });
  execFileSync("find", [chrome.profile, "-depth", "-delete"]);
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address !== null && typeof address !== "string", "SERVER_ADDRESS_MISSING");
  return `http://127.0.0.1:${address.port}`;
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

async function axeAudit(chrome, axeSource, label) {
  const evaluated = await chrome.cdp.send("Runtime.evaluate", { expression: axeSource }, chrome.sessionId);
  assert(!evaluated.exceptionDetails, `AXE_SOURCE_EVALUATION_FAILED:${label}`);
  const violations = await evaluate(chrome,
    "axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}})" +
    ".then(r=>r.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target)})))",
  );
  assert(Array.isArray(violations) && violations.length === 0, `AXE_VIOLATIONS:${label}:${JSON.stringify(violations)}`);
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
  const beforeText = await evaluate(chrome, "document.body.innerText");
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
  const disabledDom = await evaluate(chrome, "document.querySelectorAll('button:disabled,input:disabled,select:disabled,textarea:disabled').length");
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
      const emptyLiveRegion=e.getAttribute('role')==='status'&&!named;
      if(!emptyLiveRegion&&(!semantic||!named))failures.push('unnamed:'+e.tagName+'#'+e.id);
    }
    const status=document.querySelector('#status');
    if(status&&(status.getAttribute('role')!=='status'||status.getAttribute('aria-live')!=='polite'))failures.push('status-semantic');
    const notice=document.querySelector('.notice');
    if(notice&&(notice.getAttribute('role')!=='note'||!notice.textContent.trim()))failures.push('notice-semantic');
    const navigation=document.querySelector('nav');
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

async function pagesFixture() {
  const selfCareServer = createSelfCareServer();
  const verifierApplication = new ReferenceVerifierApplication();
  const verifierServer = createVerifierServer(verifierApplication);
  const selfCareBase = await listen(selfCareServer);
  const verifierBase = await listen(verifierServer);
  const pages = [];
  for (const path of SELFCARE_PATHS) for (const locale of LOCALES) {
    pages.push({ label: `selfcare:${path}:${locale}`, url: `${selfCareBase}${path}?lang=${locale}`, kind: "selfcare" });
  }
  for (const useCase of USE_CASES) {
    for (const locale of LOCALES) {
      pages.push({
        label: `verifier:${useCase}:${locale}`,
        url: `${verifierBase}/?use_case=${useCase}&lang=${locale}`,
        kind: "verifier",
      });
    }
    for (const locale of LOCALES) {
      const runScope = `run-${useCase.toLowerCase().replaceAll(/[^a-z0-9]/g, "")}${locale}`;
      const reference = verifierApplication.issueAssistedReference(useCase, runScope);
      pages.push({
        label: `assisted:${useCase}:${locale}`,
        url: `${verifierBase}/assisted/${reference.reference}?lang=${locale}`,
        kind: "assisted",
      });
    }
  }
  return {
    pages,
    close() { selfCareServer.close(); verifierServer.close(); },
  };
}

async function runAxePinAndRules() {
  const axeSource = await exactAxeSource();
  const fixture = await pagesFixture();
  const chrome = await launchChrome();
  try {
    for (const page of fixture.pages) {
      await navigate(chrome, page.url);
      await axeAudit(chrome, axeSource, page.label);
    }
  } finally {
    await stopChrome(chrome);
    fixture.close();
  }
}

async function operatePageByKeyboard(chrome, page) {
  const url = new URL(page.url);
  const bg = url.searchParams.get("lang") === "bg";
  if (page.kind === "selfcare") {
    await evaluate(chrome, "document.querySelector('#account-reference').value='synthetic-accessibility-account'");
    await pressEnter(chrome, "#prepare-authentication");
    await waitFor(chrome, "!document.querySelector('#cancel-authentication').disabled", `SELFCARE_DYNAMIC_STATUS:${page.label}`);
    await pressEnter(chrome, "#cancel-authentication");
    await waitFor(chrome, "document.querySelector('#cancel-authentication').disabled", `SELFCARE_KEYBOARD_CANCEL:${page.label}`);
    if (url.pathname === "/status") {
      assert(await evaluate(chrome, "!document.querySelector('option[value=HOLD], option[value=REVOKE]')"),
        `SELFCARE_UNTARGETED_DEVICE_ACTION:${page.label}`);
    }
    if (url.pathname === "/rights") {
      await pressEnter(chrome, "#rights-form button");
      await waitFor(chrome, "!document.querySelector('#outcome-panel').hidden", `SELFCARE_KEYBOARD_RIGHTS:${page.label}`);
    }
  } else if (page.kind === "verifier") {
    await pressEnter(chrome, "#start");
    await waitFor(chrome, "document.querySelector('#result #failure-heading')!==null", `VERIFIER_KEYBOARD_START:${page.label}`);
    await navigate(chrome, page.url);
    await pressEnter(chrome, "#decline");
    await waitFor(chrome, "location.pathname.startsWith('/assisted/')", `VERIFIER_KEYBOARD_DECLINE:${page.label}`);
  } else {
    await pressEnter(chrome, "#complete-assisted");
    const completed = bg ? "Завършихте алтернативата." : "You completed the alternative.";
    await waitFor(chrome, `document.querySelector('#status').textContent === ${JSON.stringify(completed)}`, `ASSISTED_KEYBOARD_COMPLETE:${page.label}`);
  }
}

async function runKeyboardReflowZoomContrastAx() {
  const profile = await canonicalProfile();
  const fixture = await pagesFixture();
  const chrome = await launchChrome();
  try {
    for (const page of fixture.pages) {
      await navigate(chrome, page.url);
      await fullPageAudit(chrome, profile, page.label);
      await operatePageByKeyboard(chrome, page);
    }
  } finally {
    await stopChrome(chrome);
    fixture.close();
  }
}

async function runDynamicStateErrorTimeoutNoColour() {
  let now = Date.parse("2026-08-31T12:00:00Z");
  const authenticator = new VirtualAuthenticator();
  const resolver = Object.freeze({
    resolve(accountReference, credentialId) {
      return accountReference === "timeout-account" && credentialId === authenticator.credential.credentialId
        ? authenticator.credential : undefined;
    },
  });
  const store = new ChallengeSessionStore(undefined, () => now, resolver);
  const challenge = store.issueChallenge("timeout-account", "127.0.0.1");
  const session = store.completeAuthentication("timeout-account", "127.0.0.1", authenticator.assertion(challenge.challenge));
  assert(store.authorizeRecovery(session.sessionId).verifiedWebAuthnAssertion, "TIMEOUT_CONTROL_SESSION_NOT_ACTIVE");
  now += 900_000;
  let timeoutReason = "";
  try { store.authorizeRecovery(session.sessionId); } catch (error) { timeoutReason = error.message; }
  assert(timeoutReason === "SESSION_EXPIRED", `TIMEOUT_REASON_MISMATCH:${timeoutReason}`);
  assert(SELFCARE_CLIENT_SCRIPT.includes("expiryTimer=setTimeout") && SELFCARE_CLIENT_SCRIPT.includes("clearProtected(text.expired)"),
    "TIMEOUT_UI_CLEARING_MISSING");

  const server = createSelfCareServer();
  const base = await listen(server);
  const chrome = await launchChrome();
  try {
    for (const locale of LOCALES) {
      await navigate(chrome, `${base}/support?lang=${locale}`);
      const initial = await evaluate(chrome, `(()=>({
        status:document.querySelector('#status').textContent,
        disabled:document.querySelector('#support-form button').disabled,
        ariaLive:document.querySelector('#status').getAttribute('aria-live')
      }))()`);
      assert(initial.status.length > 0 && initial.disabled && initial.ariaLive === "polite", `STATE_SEMANTICS:${locale}`);
      await evaluate(chrome, "document.querySelector('#support-form button').disabled=false");
      await pressEnter(chrome, "#support-form button");
      const expired = locale === "bg" ? "Защитената сесия изтече." : "The protected session expired.";
      await waitFor(chrome, `document.querySelector('#status').textContent === ${JSON.stringify(expired)}`, `ERROR_DYNAMIC_TEXT:${locale}`);
      const tree = await chrome.cdp.send("Accessibility.getFullAXTree", {}, chrome.sessionId);
      const hasStatus = tree.nodes.some((node) => node.role?.value === "status" && !node.ignored);
      const hasErrorText = tree.nodes.some((node) => String(node.name?.value).includes(expired));
      const exposed = hasStatus && hasErrorText;
      assert(exposed, `AX_DYNAMIC_ERROR_NOT_EXPOSED:${locale}`);
      await noColourOnlyAudit(chrome, `dynamic:${locale}`);
    }
  } finally {
    await stopChrome(chrome);
    server.close();
  }
}

const tests = [
  ["web-axe-pin-and-rules", runAxePinAndRules],
  ["web-keyboard-reflow-zoom-contrast-ax", runKeyboardReflowZoomContrastAx],
  ["web-dynamic-state-error-timeout-no-colour", runDynamicStateErrorTimeoutNoColour],
];
const runnable = selected === undefined ? tests : tests.filter(([name]) => name === selected);
assert(runnable.length > 0, `UNKNOWN_WEB_ACCESSIBILITY_TEST:${selected ?? "all"}`);
for (const [name, test] of runnable) {
  await test();
  console.log(`ACCESSIBILITY_TEST PASS ${name}`);
}
console.log(`WEB_ACCESSIBILITY PASS tests=${runnable.length}`);
