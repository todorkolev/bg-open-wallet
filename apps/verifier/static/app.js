const copy = {
  bg: {
    skip: "Към съдържанието", title: "Проверка с портфейл", choose: "Изберете проверка", useCase: "Вид проверка",
    pid: "Вход с PID", age: "Доказателство за навършени 18 години", membership: "Членство чрез браузър и посредник",
    pidScope: "Вход в синтетична електронна услуга. Заявката изисква собствено и фамилно име и синтетичен административен номер.",
    ageScope: "Заявката изисква доказателство за навършени 18 години без дата на раждане. Тестовият резултат не може да одобри операция.",
    membershipScope: "Синтетичната услуга за членство изисква собствено име от PID и потвърждение за членство. Посредник е синтетичната електронна услуга за вход.",
    membershipSite: "Към сайта за проверка на членство", start: "Създай заявка", waiting: "Изчакваме портфейла",
    expires: "Заявката изтича в", open: "Отвори портфейла", openBrowser: "Избери удостоверения в браузъра",
    payload: "Данни за QR код", cancel: "Отмени заявката", cancelled: "Заявката е отменена.", result: "Резултат", state: "Състояние",
    unavailable: "Връзката прекъсна. Опитайте отново.", browserUnavailable: "Браузърът не поддържа представяне на цифрови удостоверения.",
    terminal: "Заявката приключи. Създайте нова за повторна проверка.",
    PENDING: "Изчаква отговор", VALID: "Валидна", INVALID: "Невалидна", INDETERMINATE: "Неопределена",
    UNSUPPORTED: "Проверката не се поддържа", EXPIRED: "Срокът на заявката изтече", RP_REVOKED: "Регистрацията на проверителя е оттеглена",
    proof_cryptography: "Криптографско доказателство", holder_binding: "Обвързване с притежателя",
    status: "Проверка на статуса", overall: "Обща оценка", family_name: "Фамилно име", given_name: "Собствено име",
    personal_administrative_number: "Синтетичен административен номер", member: "Членство", yes: "Да", no: "Не",
    EXPERIMENTAL_NOT_APPROVED: "Експериментално, без одобрение",
    NOT_EVALUATED_SYNTHETIC_ONLY: "Без оценка на статуса в синтетичния тест", NON_PRODUCTION: "Само за тестова среда",
  },
  en: {
    skip: "Skip to content", title: "Verify with a wallet", choose: "Choose a verification", useCase: "Verification type",
    pid: "PID sign-in", age: "Proof of age 18 or over", membership: "Browser membership via an intermediary",
    pidScope: "Sign in to a synthetic e-government service. The request asks for a given name, family name and synthetic administrative number.",
    ageScope: "The request asks for proof of age 18 or over without a birth date. The test result cannot approve an operation.",
    membershipScope: "The synthetic membership service asks for a given name from PID and proof of membership. The synthetic e-government sign-in service acts as intermediary.",
    membershipSite: "Go to the membership verification site", start: "Create request", waiting: "Waiting for the wallet",
    expires: "The request expires at", open: "Open wallet", openBrowser: "Choose credentials in the browser",
    payload: "QR payload", cancel: "Cancel request", cancelled: "Request cancelled.", result: "Result", state: "Status",
    unavailable: "The connection was interrupted. Try again.", browserUnavailable: "This browser does not support digital credential presentation.",
    terminal: "The request has ended. Create a new request to check again.",
    PENDING: "Awaiting a response", VALID: "Valid", INVALID: "Invalid", INDETERMINATE: "Indeterminate",
    UNSUPPORTED: "Verification unavailable", EXPIRED: "The request expired", RP_REVOKED: "Verifier registration revoked",
    proof_cryptography: "Proof cryptography", holder_binding: "Holder binding",
    status: "Status evaluation", overall: "Overall assessment", family_name: "Family name", given_name: "Given name",
    personal_administrative_number: "Synthetic administrative number", member: "Membership", yes: "Yes", no: "No",
    EXPERIMENTAL_NOT_APPROVED: "Experimental, unapproved",
    NOT_EVALUATED_SYNTHETIC_ONLY: "Status unevaluated in the synthetic test", NON_PRODUCTION: "Test environment only",
  },
};

const membershipOrigin = "https://membership.rp.bg-open-wallet.test";
const intermediary = "https://egov-login.rp.bg-open-wallet.test";
const membership = "RP-SYN-DEMO-MEMBERSHIP-A";
const age = "RP-SYN-DEMO-MEMBERSHIP-B";
const protocol = "openid4vp-v1-signed";
const requestPath = "/api/portal/requests";
const $ = (id) => document.getElementById(id);

let locale = new URLSearchParams(location.search).get("lang") === "en" ? "en" : "bg";
let csrf;
let active;
let result;
let notice;
let failure;
let busy = false;
let pollTimer;

function translate() {
  const language = copy[locale];
  document.documentElement.lang = locale;
  document.title = language.title;
  $("language").lang = locale === "bg" ? "en" : "bg";
  $("language").textContent = locale === "bg" ? "English" : "Български";
  document.querySelectorAll("[data-copy]").forEach((node) => { node.textContent = language[node.dataset.copy]; });
  $("status").textContent = language[notice] ?? "";
  $("error").textContent = language[failure] ?? "";
  if (active) $("deadline").textContent = new Date(active.expiresAt).toLocaleTimeString(locale);
  if (result) showResult(result);
  showControls();
}

function showControls() {
  const selected = $("use-case").value;
  const otherOrigin = selected === membership && location.origin !== membershipOrigin;
  const scope = selected === membership ? "membershipScope" : selected === age ? "ageScope" : "pidScope";
  $("scope").textContent = copy[locale][scope];
  $("membership-site").hidden = !otherOrigin;
  $("membership-site").href = membershipOrigin + "/?lang=" + locale + "#membership";
  $("start").hidden = otherOrigin;
  $("start").disabled = busy || Boolean(active);
  $("use-case").disabled = busy || Boolean(active);
}

function setMessage(status, error) {
  notice = status;
  failure = error;
  $("status").textContent = copy[locale][status] ?? "";
  $("error").textContent = copy[locale][error] ?? "";
}

async function api(path, method, body, signal) {
  const headers = {};
  if (csrf) headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method, headers, signal, credentials: "same-origin", redirect: "error", cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 204) return;
  const reply = await response.json();
  if (response.ok || reply.state) return reply;
  throw new Error(reply.error);
}

function showResult(value) {
  const labels = copy[locale];
  const rows = { state: value.state, ...value.findings, ...value.claims };
  $("findings").replaceChildren();
  for (const [key, detail] of Object.entries(rows)) {
    const term = document.createElement("dt");
    const definition = document.createElement("dd");
    term.textContent = Object.hasOwn(labels, key) ? labels[key] : key;
    const isClaim = value.claims && Object.hasOwn(value.claims, key);
    const display = !isClaim && Object.hasOwn(labels, detail) ? labels[detail] : detail;
    definition.textContent = typeof detail === "boolean" ? labels[detail ? "yes" : "no"] : display;
    $("findings").append(term, definition);
  }
  $("result").hidden = false;
}

function finish(value) {
  clearTimeout(pollTimer);
  active?.controller.abort();
  active = undefined;
  $("wallet").removeAttribute("href");
  $("wallet").hidden = true;
  $("wallet-payload").hidden = true;
  $("wallet-payload").open = false;
  $("payload").textContent = "";
  $("browser").hidden = true;
  $("engagement").hidden = true;
  result = value;
  $("result").hidden = !value;
  if (value) showResult(value);
  else $("findings").replaceChildren();
  showControls();
}

async function poll(request) {
  try {
    const value = await api(requestPath + "/" + request.requestId, "GET", undefined, request.controller.signal);
    if (active !== request || request.cancelling) return;
    if (value.state === "PENDING") {
      pollTimer = setTimeout(() => poll(request), 1200);
      return;
    }
    finish(value);
    setMessage(value.state);
  } catch (error) {
    if (active !== request || request.cancelling) return;
    finish();
    setMessage(undefined, error.message === "RESULT_ALREADY_DELIVERED" ? "terminal" : "unavailable");
  }
}

async function signedRequest(request) {
  const expected = intermediary + "/oid4vp/request/" + request.requestId;
  if (request.engagement !== expected) throw new Error("unavailable");
  const response = await fetch(expected, {
    credentials: "omit", cache: "no-store", redirect: "error", signal: request.controller.signal,
  });
  const length = Number(response.headers.get("content-length"));
  if (!response.ok || response.headers.get("content-type") !== "application/oauth-authz-req+jwt" ||
      !Number.isSafeInteger(length) || length < 1 || length > 65536) throw new Error("unavailable");
  const jar = await response.text();
  if (jar.length !== length || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jar)) throw new Error("unavailable");
  return jar;
}

async function cancel(request, status = "cancelled") {
  if (active !== request || request.cancelling) return;
  request.cancelling = true;
  request.controller.abort();
  $("cancel").disabled = true;
  try {
    const value = await api(requestPath + "/" + request.requestId + "/cancel", "POST");
    finish(value);
    setMessage(value?.state ?? status);
  } catch (error) {
    finish();
    setMessage(undefined, error.message === "RESULT_ALREADY_DELIVERED" ? "terminal" : "unavailable");
  } finally {
    $("cancel").disabled = false;
  }
}

$("request").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy || active) return;
  finish();
  setMessage();
  const useCaseId = $("use-case").value;
  if (useCaseId === membership && (!globalThis.DigitalCredential || !navigator.credentials?.get)) {
    setMessage(undefined, "browserUnavailable");
    return;
  }
  busy = true;
  showControls();
  try {
    ({ csrfToken: csrf } = await api("/auth/portal/session", "POST"));
    const value = await api(requestPath, "POST", { useCaseId });
    if (value.state !== "PENDING") {
      finish(value);
      setMessage(value.state);
      return;
    }
    const request = { ...value, controller: new AbortController() };
    active = request;
    if (value.channel === "BROWSER_INTERMEDIARY") {
      request.jar = await signedRequest(request);
      $("browser").hidden = false;
      $("browser").disabled = false;
    } else {
      const target = new URL(value.engagement);
      if (target.protocol !== "openid4vp:") throw new Error("unavailable");
      $("wallet").href = target.href;
      $("wallet").hidden = false;
      $("payload").textContent = target.href;
      $("wallet-payload").hidden = false;
    }
    $("deadline").dateTime = request.expiresAt;
    $("deadline").textContent = new Date(request.expiresAt).toLocaleTimeString(locale);
    $("engagement").hidden = false;
    setMessage("PENDING");
    (value.channel === "BROWSER_INTERMEDIARY" ? $("browser") : $("wallet")).focus();
    pollTimer = setTimeout(() => poll(request), 1200);
  } catch {
    if (active) await cancel(active, "terminal");
    else setMessage(undefined, "unavailable");
  } finally {
    busy = false;
    showControls();
  }
});

$("browser").addEventListener("click", async () => {
  const request = active;
  if (!request?.jar || request.cancelling) return;
  $("browser").disabled = true;
  try {
    const remaining = Date.parse(request.expiresAt) - Date.now();
    if (location.origin !== membershipOrigin || remaining <= 0 || remaining > 300000) throw new Error();
    const signal = AbortSignal.any([request.controller.signal, AbortSignal.timeout(remaining)]);
    const credential = await navigator.credentials.get({
      digital: { requests: [{ protocol, data: { request: request.jar } }] }, mediation: "required", signal,
    });
    const compact = credential?.data?.response;
    if (credential?.protocol !== protocol || Object.keys(credential.data).length !== 1 || typeof compact !== "string" ||
        compact.length > 65527 || !/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(compact)) throw new Error();
    const response = await fetch(intermediary + "/oid4vp/browser-response/" + request.requestId, {
      method: "POST", body: new URLSearchParams({ response: compact }),
      redirect: "error", credentials: "omit", cache: "no-store", signal,
    });
    if (!response.ok) throw new Error();
  } catch {
    if (active === request) await cancel(request, "terminal");
  }
});

$("cancel").addEventListener("click", () => { if (active) void cancel(active); });
$("language").addEventListener("click", () => { locale = locale === "bg" ? "en" : "bg"; translate(); });
$("use-case").addEventListener("change", showControls);
if (location.origin === membershipOrigin || location.hash === "#membership") $("use-case").value = membership;
window.addEventListener("pagehide", () => { finish(); setMessage(); csrf = undefined; });
translate();
