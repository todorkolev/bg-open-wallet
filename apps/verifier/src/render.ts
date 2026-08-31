import { registeredUseCase, type Locale, type RegisteredUseCase } from "./profile.ts";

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

function document(locale: Locale, title: string, body: string, script = ""): string {
  const other: Locale = locale === "bg" ? "en" : "bg";
  return `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(title)}</title><style>${style}</style></head>
  <body><header><div><h1>${labels[locale].title}</h1><a class="button" hreflang="${other}" href="?lang=${other}">${labels[locale].language}</a></div></header>${body}<footer><p>${labels[locale].synthetic}</p></footer>${script}</body></html>`;
}

export function renderHome(useCaseId: string, locale: Locale): string {
  const useCase = registeredUseCase(useCaseId);
  const copy = labels[locale];
  return document(locale, useCase[locale].legalName, `<main id="main"><p class="notice" role="note">${copy.synthetic}</p>${details(useCase, locale)}
    <div class="actions" aria-label="${copy.title}"><button id="start" type="button">${copy.start}</button><button id="decline" class="secondary" type="button">${copy.decline}</button></div>
    <p id="status" role="status" aria-live="polite"></p><div id="result"></div></main>`,
  `<script type="module" src="/app.js" data-use-case="${useCase.useCaseId}" data-channel="${useCase.channel}" data-claims="${useCase.requestedClaims.join(",")}" data-locale="${locale}"></script>`);
}

export function renderAssisted(useCaseId: string, reference: string, locale: Locale): string {
  const useCase = registeredUseCase(useCaseId);
  const copy = labels[locale];
  return document(locale, `${copy.alternative} — ${useCase[locale].legalName}`, `<main id="main"><p class="notice" role="note">${copy.synthetic}</p>
    <h2>${copy.alternative}</h2>${details(useCase, locale)}
    <p><code>synthetic-assisted-web-v1</code></p>
    <div class="actions"><button id="complete-assisted" type="button">${copy.complete}</button></div>
    <p id="status" role="status" aria-live="polite"></p></main>`,
  `<script type="module" src="/assisted.js" data-reference="${escape(reference)}"></script>`);
}

export function renderTypedResult(state: string, locale: Locale): string {
  const description = locale === "bg" ? `Типизиран резултат: ${state}` : `Typed result: ${state}`;
  return `<section class="card" role="status" aria-live="polite"><h2>${escape(description)}</h2></section>`;
}

export const CLIENT_SCRIPT = `
const script=document.querySelector('script[src="/app.js"]');const status=document.querySelector('#status');const result=document.querySelector('#result');
const request={useCaseId:script.dataset.useCase,channel:script.dataset.channel,requestedClaims:script.dataset.claims.split(',')};
document.querySelector('#start').addEventListener('click',async()=>{result.replaceChildren();const response=await fetch('/api/presentations',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(request)});const body=await response.json();if(!response.ok){status.textContent=body.error;return;}const claims=Object.fromEntries(request.requestedClaims.map(claim=>[claim,claim==='age_over_18'?true:'SYNTHETIC_TEST_VALUE']));const completedResponse=await fetch('/api/presentation-results?lang='+encodeURIComponent(script.dataset.locale),{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({requestId:body.requestId,state:'VALID',findingCodes:[],claims})});const completed=await completedResponse.json();if(!completedResponse.ok){status.textContent=completed.error;return;}status.textContent='';result.innerHTML=completed.rendered;});
document.querySelector('#decline').addEventListener('click',async()=>{const response=await fetch('/api/assisted-references',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({useCaseId:request.useCaseId,runScope:'run-browser01'})});const body=await response.json();if(response.ok)location.assign('/assisted/'+encodeURIComponent(body.reference)+'?lang='+script.dataset.locale);else status.textContent=body.error;});
`;

export const ASSISTED_CLIENT_SCRIPT = `
const script=document.querySelector('script[src="/assisted.js"]');const status=document.querySelector('#status');
document.querySelector('#complete-assisted').addEventListener('click',async()=>{const response=await fetch('/api/assisted-completions',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({reference:script.dataset.reference})});const body=await response.json();status.textContent=response.ok?body.result:body.error;});
`;
