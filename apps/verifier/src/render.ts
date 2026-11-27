import type { RpResult } from "../../../packages/rp-sdk/src/index.ts";
import type { PortalWaiting } from "./application.ts";
import { REGISTERED_USE_CASE_IDS, registeredUseCase, type Locale, type RegisteredUseCase } from "./profile.ts";

const labels = Object.freeze({
  bg: Object.freeze({
    alternative: "Достъпна тестова алтернатива",
    basis: "Декларирано основание",
    complete: "Завърши тестовата алтернатива",
    controller: "Деклариран администратор",
    disclosure: "Поискана информация",
    language: "English",
    purpose: "Цел",
    recipient: "Получател",
    retention: "Срок за изтриване",
    start: "Продължи с портфейл",
    decline: "Откажи портфейла и използвай достъпната алтернатива",
    synthetic: "Само синтетичен тест — не е реална услуга или правно одобрение.",
    title: "Референтен проверител",
    cases: "Тестови услуги",
    busy: "Създаваме заявката…",
    waiting: "Изчакваме портфейла",
    open: "Отвори портфейла на това устройство",
    qr: "Данни за QR код",
    lifetime: "Заявката е валидна до пет минути.",
    remaining: "Оставащо време",
    localReader: "Продължи в локалния четец. Покажи на четеца QR кода от портфейла.",
    expired: "Срокът на заявката изтече",
    refused: "Заявката е отказана",
    error: "Проверката не е достъпна",
    retry: "Създай нова заявка от тази страница.",
    yes: "Да",
    no: "Не",
    cancel: "Отмени заявката",
    cancelled: "Заявката е отменена.",
  }),
  en: Object.freeze({
    alternative: "Accessible test alternative",
    basis: "Declared basis",
    complete: "Complete the test alternative",
    controller: "Declared controller",
    disclosure: "Requested information",
    language: "Български",
    purpose: "Purpose",
    recipient: "Recipient",
    retention: "Deletion deadline",
    start: "Continue with wallet",
    decline: "Decline the wallet and use the accessible alternative",
    synthetic: "Synthetic test only — not a real service or legal approval.",
    title: "Reference verifier",
    cases: "Test services",
    busy: "Creating the request…",
    waiting: "Waiting for the wallet",
    open: "Open the wallet on this device",
    qr: "QR payload",
    lifetime: "The request is valid for up to five minutes.",
    remaining: "Time remaining",
    localReader: "Continue in the local reader. Show the QR code from the wallet to the reader.",
    expired: "The request has expired",
    refused: "The request was refused",
    error: "Verification is unavailable",
    retry: "Create a new request from this page.",
    yes: "Yes",
    no: "No",
    cancel: "Cancel request",
    cancelled: "The request was cancelled.",
  }),
});

const style = `
:root{color-scheme:light;font-family:system-ui,sans-serif;background:#f7f8fa;color:#17202a}
*{box-sizing:border-box}body{margin:0;font-size:1rem;line-height:1.55}header,main,footer{max-width:58rem;margin:auto;padding:1rem}
header{background:#14213d;color:#fff;max-width:none}header>div{max-width:56rem;margin:auto}h1,h2{line-height:1.2}
.notice{border:.2rem solid #865600;background:#fff4cf;color:#3b2700;padding:1rem;font-weight:700}
.card{background:#fff;border:.125rem solid #52616b;border-radius:.5rem;padding:1rem;margin:1rem 0;overflow-wrap:anywhere}
dt{font-weight:700;margin-top:.8rem}dd{margin-left:0}.actions{display:flex;flex-wrap:wrap;gap:.8rem;margin-top:1.5rem}
button,a.button{appearance:none;border:.15rem solid #123c69;border-radius:.3rem;background:#123c69;color:#fff;padding:.75rem 1rem;font:inherit;font-weight:700;text-decoration:none;cursor:pointer}
button.secondary{background:#fff;color:#123c69}button:hover,a.button:hover{background:#091f38;color:#fff}
button:focus-visible,a:focus-visible{outline:.25rem solid #ffbf00;outline-offset:.2rem}#status{min-height:2rem;font-weight:700}
.heading{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem 1rem}
header a.button{background:#fff;color:#14213d}.notice strong{display:block}nav ul{display:flex;flex-wrap:wrap;gap:.5rem 1.5rem;padding:0;list-style:none}
a{color:#123c69;text-underline-offset:.18em}a[aria-current]{font-weight:700}button:disabled{cursor:wait;opacity:.7}
.notice,.card{border-width:1px}h2{font-size:clamp(1.25rem,2.5vw,1.6rem);margin-top:0}summary{cursor:pointer;margin:1rem 0 .5rem}#countdown{font-variant-numeric:tabular-nums}#result .card{margin-bottom:2rem}
@media(max-width:320px){header,main,footer{padding:.75rem}.actions{display:block}.actions>*{display:block;width:100%;margin:.6rem 0}}
`;

function escape(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

function details(useCase: RegisteredUseCase, locale: Locale): string {
  const text = useCase[locale];
  const copy = labels[locale];
  return `<section class="card" aria-labelledby="request-heading">
    <h2 id="request-heading">${escape(text.legalName)}</h2>
    <dl>
      <dt>${copy.purpose}</dt><dd>${escape(text.purpose)}</dd>
      <dt>${copy.disclosure}</dt><dd><ul>${text.disclosureLabels.map((item) => `<li>${escape(item)}</li>`).join("")}</ul></dd>
      <dt>${copy.controller}</dt><dd>${escape(text.controller)}</dd>
      <dt>${copy.basis}</dt><dd><code>${useCase.lawfulBasis}</code> — <code>${useCase.lawfulBasisSource}</code></dd>
      <dt>${copy.recipient}</dt><dd>${escape(text.recipient)}</dd>
      <dt>${copy.retention}</dt><dd><code>${useCase.retention}</code></dd>
    </dl>
  </section>`;
}

function document(locale: Locale, title: string, body: string, script = "", currentUseCase?: string): string {
  const other: Locale = locale === "bg" ? "en" : "bg";
  const languageHref = `?lang=${other}${currentUseCase ? `&amp;use_case=${encodeURIComponent(currentUseCase)}` : ""}`;
  return `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(title)}</title><style>${style}</style></head>
  <body><header><div class="heading"><h1>${labels[locale].title}</h1><a class="button" lang="${other}" hreflang="${other}" href="${languageHref}">${labels[locale].language}</a></div></header>${body}<footer><p>${labels[locale].synthetic}</p></footer>${script}</body></html>`;
}

function notice(locale: Locale): string {
  return `<p class="notice" role="note"><strong lang="en">SYNTHETIC TEST / NOT CERTIFIED</strong>${labels[locale].synthetic}</p>`;
}

export function renderHome(useCaseId: string, locale: Locale): string {
  const useCase = registeredUseCase(useCaseId);
  const copy = labels[locale];
  const services = REGISTERED_USE_CASE_IDS.map((id) => `<li><a href="?lang=${locale}&amp;use_case=${id}"${id === useCaseId ? ' aria-current="page"' : ""}>${escape(registeredUseCase(id)[locale].legalName)}</a></li>`).join("");
  return document(locale, useCase[locale].legalName, `<main id="main">${notice(locale)}
    <nav aria-label="${copy.cases}"><ul>${services}</ul></nav>${details(useCase, locale)}
    <div class="actions" aria-label="${copy.title}"><button id="start" type="button">${copy.start}</button><button id="decline" class="secondary" type="button">${copy.decline}</button></div>
    <p id="status" role="status" aria-live="polite"></p><div id="result" aria-live="polite"></div>
    <template id="network-error">${renderFailure("BACKEND_UNAVAILABLE", 503, locale)}</template>
    <template id="expired-error">${renderFailure("REQUEST_EXPIRED", 410, locale)}</template></main>`,
  `<script type="module" src="/app.js" data-use-case="${useCase.useCaseId}" data-channel="${useCase.channel}" data-claims="${useCase.requestedClaims.join(",")}" data-locale="${locale}" data-busy="${copy.busy}" data-cancelled="${copy.cancelled}"></script>`, useCaseId);
}

export function renderAssisted(useCaseId: string, reference: string, locale: Locale): string {
  const useCase = registeredUseCase(useCaseId);
  const copy = labels[locale];
  return document(locale, `${copy.alternative} — ${useCase[locale].legalName}`, `<main id="main">${notice(locale)}
    <h2>${copy.alternative}</h2>${details(useCase, locale)}
    <p><code>synthetic-assisted-web-v1</code></p>
    <div class="actions"><button id="complete-assisted" type="button">${copy.complete}</button></div>
    <p id="status" role="status" aria-live="polite"></p></main>`,
  `<script type="module" src="/assisted.js" data-reference="${escape(reference)}"></script>`);
}

export function renderWaiting(waiting: PortalWaiting, locale: Locale): string {
  const copy = labels[locale];
  const engagement = waiting.engagement ? `<div class="actions"><a class="button" href="${escape(waiting.engagement)}">${copy.open}</a></div>
    <details><summary>${copy.qr}</summary><code id="qr-payload">${escape(waiting.engagement)}</code></details>` : `<p>${copy.localReader}</p>`;
  return `<section class="card" aria-labelledby="waiting-heading" data-expires="${waiting.expiresAt}">
    <h2 id="waiting-heading" tabindex="-1">${copy.waiting}</h2><p>${copy.lifetime}</p>
    <p>${copy.remaining} <time id="countdown" role="timer" aria-live="off">05:00</time></p>
    ${engagement}<div class="actions"><button id="cancel" class="secondary" type="button">${copy.cancel}</button></div></section>`;
}

export function renderTypedResult(result: RpResult, useCaseId: string, locale: Locale): string {
  const description = locale === "bg" ? `Типизиран резултат: ${result.outcome}` : `Typed result: ${result.outcome}`;
  const useCase = registeredUseCase(useCaseId);
  const fields = useCase.requestedClaims.map((claim, index) => {
    const value = result.claims?.[claim];
    if (value === undefined) return "";
    const text = typeof value === "boolean" ? (value ? labels[locale].yes : labels[locale].no) : value;
    return `<dt>${escape(useCase[locale].disclosureLabels[index])}</dt><dd>${escape(text)}</dd>`;
  }).join("");
  const findings = result.findingCodes.map((code) => `<li><code>${escape(code)}</code></li>`).join("");
  return `<section class="card" aria-labelledby="result-heading"><h2 id="result-heading" tabindex="-1">${escape(description)}</h2>${fields ? `<dl>${fields}</dl>` : ""}${findings ? `<ul>${findings}</ul>` : ""}</section>`;
}

const refusalMessages: Readonly<Record<string, Readonly<Record<Locale, string>>>> = {
  RP_REVOKED: { bg: "Услугата няма активна регистрация за тази проверка.", en: "The service lacks an active registration for this verification." },
  RESPONSE_REPLAY: { bg: "Отговорът вече е използван.", en: "This response has already been used." },
  RESULT_ALREADY_DELIVERED: { bg: "Резултатът вече е получен.", en: "The result has already been retrieved." },
  REQUEST_NOT_FOUND: { bg: "Заявката вече не е достъпна.", en: "This request is no longer available." },
};

export function renderFailure(reason: string, status: number, locale: Locale): string {
  const copy = labels[locale];
  const title = status === 410 ? copy.expired : status >= 500 ? copy.error : copy.refused;
  const message = refusalMessages[reason]?.[locale];
  return `<section class="card" aria-labelledby="failure-heading"><h2 id="failure-heading" tabindex="-1">${title}</h2>
    ${message ? `<p>${message}</p>` : ""}<p>${copy.retry}</p><p><code>${escape(reason)}</code></p></section>`;
}

export const CLIENT_SCRIPT = `
const script = document.querySelector('script[src="/app.js"]');
const status = document.querySelector('#status');
const result = document.querySelector('#result');
const start = document.querySelector('#start');
const decline = document.querySelector('#decline');
const { useCase, channel, claims, locale, busy, cancelled } = script.dataset;
const key = 'verifier:' + useCase;
let reference, deadline, timer, pollTimer;

function stopWaiting() {
  reference = undefined;
  sessionStorage.removeItem(key);
  clearTimeout(pollTimer);
  clearInterval(timer);
  start.disabled = false;
  decline.disabled = false;
}

function show(markup, focus = false) {
  result.innerHTML = markup;
  if (focus) result.querySelector('h2')?.focus();
}

async function post(path, input) {
  try {
    const response = await fetch(path + '?lang=' + locale, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
    return { status: response.status, body: await response.json() };
  } catch {
    return { status: 503, body: { rendered: document.querySelector('#network-error').innerHTML } };
  }
}

function finish(body) {
  stopWaiting();
  status.textContent = '';
  show(body.rendered, true);
}

async function poll(active) {
  const response = await post('/api/presentation-results', { reference: active });
  if (reference !== active) return;
  if (response.status === 202) {
    if (Date.now() >= deadline) finish({ rendered: document.querySelector('#expired-error').innerHTML });
    else pollTimer = setTimeout(() => poll(active), 1000);
    return;
  }
  finish(response.body);
}

function wait(body) {
  reference = body.reference;
  deadline = body.expiresAt;
  sessionStorage.setItem(key, reference);
  status.textContent = '';
  show(body.rendered, true);
  const active = reference;
  const countdown = document.querySelector('#countdown');
  const tick = () => {
    const seconds = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    countdown.textContent = String(Math.floor(seconds / 60)).padStart(2, '0') + ':' + String(seconds % 60).padStart(2, '0');
    if (seconds === 0) finish({ rendered: document.querySelector('#expired-error').innerHTML });
  };
  timer = setInterval(tick, 250);
  tick();
  if (reference !== active) return;
  if (body.engagement) pollTimer = setTimeout(() => poll(active), 1000);
  document.querySelector('#cancel').addEventListener('click', async (event) => {
    event.currentTarget.disabled = true;
    clearTimeout(pollTimer);
    clearInterval(timer);
    reference = undefined;
    const response = await post('/api/presentation-cancellations', { reference: active });
    if (response.status !== 200) return finish(response.body);
    stopWaiting();
    result.replaceChildren();
    status.textContent = cancelled;
    start.focus();
  });
}

start.addEventListener('click', async () => {
  result.replaceChildren();
  start.disabled = true;
  decline.disabled = true;
  status.textContent = busy;
  const response = await post('/api/presentations', { useCaseId: useCase, channel, requestedClaims: claims.split(',') });
  if (response.status === 201) wait(response.body);
  else finish(response.body);
});

decline.addEventListener('click', async () => {
  const response = await post('/api/assisted-references', { useCaseId: useCase });
  if (response.status === 201) location.assign('/assisted/' + encodeURIComponent(response.body.reference) + '?lang=' + locale);
  else finish(response.body);
});

const savedReference = sessionStorage.getItem(key);
if (savedReference) {
  start.disabled = true;
  decline.disabled = true;
  const response = await post('/api/presentation-session', { useCaseId: useCase, reference: savedReference });
  if (response.status === 200) wait(response.body);
  else finish(response.body);
}
`;

export const ASSISTED_CLIENT_SCRIPT = `
const script=document.querySelector('script[src="/assisted.js"]');const status=document.querySelector('#status');
document.querySelector('#complete-assisted').addEventListener('click',async()=>{const response=await fetch('/api/assisted-completions',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({reference:script.dataset.reference})});const body=await response.json();status.textContent=response.ok?body.result:body.error;});
`;
