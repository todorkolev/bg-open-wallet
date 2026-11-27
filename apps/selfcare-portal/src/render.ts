import { LABELS, RIGHTS_STATES, SCREEN_PATHS, type Locale } from "./profile.ts";

const style = `
:root{color-scheme:light;font-family:system-ui,sans-serif;background:#f5f7fa;color:#17202a}
*{box-sizing:border-box}body{margin:0;font-size:1rem;line-height:1.55}header,main,footer{max-width:60rem;margin:auto;padding:1rem}
header{background:#17324d;color:#fff;max-width:none}header>div{max-width:58rem;margin:auto}h1,h2,h3{line-height:1.2}
.notice{border:.2rem solid #865600;background:#fff4cf;color:#3b2700;padding:1rem;font-weight:700}
.card{background:#fff;border:.125rem solid #52616b;border-radius:.5rem;padding:1rem;margin:1rem 0;overflow-wrap:anywhere}
nav ul{display:flex;flex-wrap:wrap;gap:.6rem;list-style:none;padding:0}a{color:#064f83;font-weight:700}header a{color:#fff}
form,.actions{display:grid;gap:.8rem}.actions{grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));margin-top:1rem}
label,legend{font-weight:700}fieldset{border:.1rem solid #52616b;padding:1rem}fieldset label{display:block;font-weight:400;margin:.35rem 0}
input,select,button{font:inherit}input,select{width:100%;max-width:36rem;border:.125rem solid #52616b;border-radius:.25rem;padding:.65rem;background:#fff;color:#17202a}
input[type="checkbox"]{width:auto;margin-right:.5rem}button{border:.15rem solid #123c69;border-radius:.3rem;background:#123c69;color:#fff;padding:.75rem 1rem;font-weight:700;cursor:pointer}
button.secondary{background:#fff;color:#123c69}button:disabled{background:#d6dce1;border-color:#68737d;color:#29333b;cursor:not-allowed}
header a:focus-visible{outline:.25rem solid #ffbf00;outline-offset:.2rem}main a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:.25rem solid #8a3b00;outline-offset:.2rem}
#status{min-height:2rem;font-weight:700}pre{white-space:pre-wrap;overflow-wrap:anywhere}
.unit-inventory{padding-inline-start:1.5rem}.unit-inventory li{padding:.5rem 0}.unit-inventory li+li{border-top:1px solid #b6bec7}
.unit-inventory code,#activation-receipt code{font-size:.9em}.unit-reference{display:block}
@media(max-width:320px){header,main,footer{padding:.75rem}nav li{width:100%}.actions{display:block}.actions>*{display:block;width:100%;margin:.6rem 0}}
`;

const screenCopy = Object.freeze({
  "/": ["homeHeading", "homeBody"],
  "/status": ["statusHeading", "statusBody"],
  "/recovery": ["recoveryHeading", "recoveryBody"],
  "/notices": ["noticesHeading", "noticesBody"],
  "/support": ["supportHeading", "supportBody"],
  "/rights": ["rightsHeading", "rightsBody"],
} as const);

const pathLabels = Object.freeze({
  bg: Object.freeze(["Начало", "Устройство", "Възстановяване", "Известия", "Помощ", "Права"]),
  en: Object.freeze(["Home", "Device", "Recovery", "Notices", "Support", "Rights"]),
});

const controls = Object.freeze({
  bg: Object.freeze({
    account: "Непрозрачна препратка към профил",
    action: "Действие с устройството",
    activation: "Вид активиране",
    authenticate: "Потвърди с независим ключ за достъп",
    authentication: "Защитена сесия",
    cancel: "Отмени започнатото потвърждение",
    controller: "Идентификатор на администратора",
    factors: "Допълнителни фактори",
    hold: "Постави в изчакване",
    lostOverlap: "Изгубеното устройство все още е активно",
    notice: "Постави синтетичното известие в опашката",
    outcome: "Резултат от действието",
    prepare: "Започни потвърждение",
    recovery: "Поискай възстановяване",
    revoke: "Прекрати устройството",
    rights: "Подай искане към администратора",
    runScope: "Обхват на синтетичното изпълнение",
    sendAction: "Изпрати действието",
    state: "Етап на искането",
    support: "Създай заявка за помощ",
    units: "Зареди състоянието на устройството",
  }),
  en: Object.freeze({
    account: "Opaque account reference",
    action: "Device action",
    activation: "Activation kind",
    authenticate: "Confirm with an independent passkey",
    authentication: "Protected session",
    cancel: "Cancel the pending confirmation",
    controller: "Controller identifier",
    factors: "Additional factors",
    hold: "Place on hold",
    lostOverlap: "The lost device is still active",
    notice: "Queue the synthetic notice",
    outcome: "Action result",
    prepare: "Start confirmation",
    recovery: "Request recovery",
    revoke: "Revoke the device",
    rights: "Submit the controller request",
    runScope: "Synthetic run scope",
    sendAction: "Send device action",
    state: "Request stage",
    support: "Create support request",
    units: "Load device status",
  }),
});

function escape(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

function authenticationControls(locale: Locale): string {
  const copy = controls[locale];
  return `<section class="card" aria-labelledby="authentication-heading"><h2 id="authentication-heading">${copy.authentication}</h2>
    <form id="authentication-form" aria-describedby="status"><label for="account-reference">${copy.account}</label>
      <input id="account-reference" name="accountReference" required autocomplete="username">
      <div class="actions"><button id="prepare-authentication" type="submit">${copy.prepare}</button>
      <button id="complete-authentication" type="button" disabled>${copy.authenticate}</button>
      <button id="cancel-authentication" class="secondary" type="button" disabled>${copy.cancel}</button></div>
    </form></section>`;
}

function statusControls(locale: Locale): string {
  const copy = controls[locale];
  return `<section class="card" aria-labelledby="device-actions-heading"><h2 id="device-actions-heading">${copy.action}</h2>
    <div class="actions"><button id="load-units" type="button" data-session-required disabled>${copy.units}</button></div>
    <form id="lifecycle-form" aria-describedby="status"><label for="lifecycle-action">${copy.action}</label>
      <select id="lifecycle-action" name="action"><option value="HOLD">${copy.hold}</option><option value="REVOKE">${copy.revoke}</option></select>
      <button type="submit" data-session-required disabled>${copy.sendAction}</button></form></section>`;
}

function recoveryControls(locale: Locale): string {
  const copy = controls[locale];
  return `<section class="card" aria-labelledby="recovery-actions-heading"><h2 id="recovery-actions-heading">${copy.recovery}</h2>
    <form id="recovery-form" aria-describedby="status"><label for="activation-kind">${copy.activation}</label>
      <select id="activation-kind" name="activationKind"><option value="INITIAL">INITIAL</option><option value="ORDINARY_REISSUANCE">ORDINARY_REISSUANCE</option><option value="LOST_UNIT_REPLACEMENT">LOST_UNIT_REPLACEMENT</option></select>
      <fieldset><legend>${copy.factors}</legend>${["SMS", "EMAIL", "STATIC_CODE", "LOST_UNIT"].map((factor) =>
        `<label><input type="checkbox" name="factor" value="${factor}">${factor}</label>`).join("")}</fieldset>
      <label><input id="lost-unit-overlap" type="checkbox" name="lostUnitOverlap">${copy.lostOverlap}</label>
      <button type="submit" data-session-required disabled>${copy.recovery}</button></form></section>`;
}

function noticesControls(locale: Locale): string {
  const copy = controls[locale];
  return `<section class="card" aria-labelledby="notice-actions-heading"><h2 id="notice-actions-heading">${copy.notice}</h2>
    <button id="send-notice" type="button" data-session-required disabled>${copy.notice}</button></section>`;
}

function supportControls(locale: Locale): string {
  const copy = controls[locale];
  return `<section class="card" aria-labelledby="support-actions-heading"><h2 id="support-actions-heading">${copy.support}</h2>
    <form id="support-form" aria-describedby="status"><label for="run-scope">${copy.runScope}</label>
      <input id="run-scope" name="runScope" value="run-browser01" pattern="run-[a-z0-9]{8,64}" required>
      <button type="submit" data-session-required disabled>${copy.support}</button></form></section>`;
}

function rightsControls(locale: Locale, intakeOnly = false): string {
  const copy = controls[locale];
  return `<section class="card" aria-labelledby="rights-actions-heading"><h2 id="rights-actions-heading">${copy.rights}</h2>
    <form id="rights-form" aria-describedby="status"><label for="controller">${copy.controller}</label>
      <input id="controller" name="controller" value="controller-one" pattern="[a-z][a-z0-9-]{2,63}" required>
      ${intakeOnly ? "" : `<label for="rights-state">${copy.state}</label><select id="rights-state" name="state">${RIGHTS_STATES.map((state) => `<option value="${state}">${state}</option>`).join("")}</select>`}
      <button type="submit">${copy.rights}</button></form></section>`;
}

function pageControls(path: (typeof SCREEN_PATHS)[number], locale: Locale): string {
  if (path === "/status") return statusControls(locale);
  if (path === "/recovery") return recoveryControls(locale);
  if (path === "/notices") return noticesControls(locale);
  if (path === "/support") return supportControls(locale);
  if (path === "/rights") return rightsControls(locale);
  return "";
}

export interface ScreenRenderInput {
  readonly path: (typeof SCREEN_PATHS)[number];
  readonly locale: Locale;
  readonly [serverSuppliedField: string]: unknown;
}

export function renderScreen(input: ScreenRenderInput): string {
  const { locale, path } = input;
  const copy = LABELS[locale];
  const [headingKey, bodyKey] = screenCopy[path];
  const heading = copy[headingKey];
  const body = copy[bodyKey];
  const other: Locale = locale === "bg" ? "en" : "bg";
  const navigation = SCREEN_PATHS.map((item, index) =>
    `<li><a${item === path ? ' aria-current="page"' : ""} href="${item}?lang=${locale}">${pathLabels[locale][index]}</a></li>`).join("");
  return `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${escape(heading)} — ${copy.title}</title><style>${style}</style></head>
  <body><header><div><h1>${copy.title}</h1><a hreflang="${other}" href="${path}?lang=${other}">${copy.language}</a></div></header>
  <main id="main"><nav aria-label="${copy.navigation}"><ul>${navigation}</ul></nav><p class="notice" role="note">${copy.synthetic}</p>
  <section class="card" aria-labelledby="screen-heading"><h2 id="screen-heading">${escape(heading)}</h2><p>${escape(body)}</p></section>
  ${authenticationControls(locale)}${pageControls(path, locale)}
  <p id="status" role="status" aria-live="polite">${locale === "bg" ? "Готово за защитено действие" : "Ready for a protected action"}</p>
  <section id="outcome-panel" class="card" role="region" aria-labelledby="outcome-heading" hidden><h2 id="outcome-heading">${controls[locale].outcome}</h2><ul id="unit-list" hidden></ul><pre id="outcome"></pre></section></main>
  <footer><p>${copy.synthetic}</p></footer><script type="module" src="/app.js" data-locale="${locale}" data-path="${path}"></script></body></html>`;
}

export const CLIENT_SCRIPT = `
const script=document.querySelector('script[src="/app.js"]');
const locale=script.dataset.locale==='en'?'en':'bg';
const text={bg:{cancelled:'Потвърждението е отменено.',challenge:'Потвърждението е подготвено.',error:'Действието е отказано:',expired:'Защитената сесия изтече.',ready:'Защитената сесия е готова.',success:'Действието завърши.'},en:{cancelled:'Confirmation cancelled.',challenge:'Confirmation is ready.',error:'Action refused:',expired:'The protected session expired.',ready:'The protected session is ready.',success:'Action completed.'}}[locale];
const status=document.querySelector('#status');const outcomePanel=document.querySelector('#outcome-panel');const outcome=document.querySelector('#outcome');const unitList=document.querySelector('#unit-list');
const authenticationForm=document.querySelector('#authentication-form');const account=document.querySelector('#account-reference');const completeButton=document.querySelector('#complete-authentication');const cancelButton=document.querySelector('#cancel-authentication');
let challengeState=null;let session=null;let expiryTimer;
const sensitivePaths=new Set(['/status','/recovery','/notices','/support']);
function base64urlBytes(value){const normalized=value.replaceAll('-','+').replaceAll('_','/');const binary=atob(normalized+'==='.slice((normalized.length+3)%4));return Uint8Array.from(binary,character=>character.charCodeAt(0));}
function base64url(value){let binary='';for(const byte of new Uint8Array(value))binary+=String.fromCharCode(byte);return btoa(binary).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');}
function show(value,message=text.success){outcomePanel.hidden=false;unitList.hidden=true;outcome.textContent=JSON.stringify(value,null,2);status.textContent=message;}
function clearProtected(message=''){if(sensitivePaths.has(script.dataset.path)){outcomePanel.hidden=true;outcome.textContent='';unitList.hidden=true;unitList.replaceChildren();}status.textContent=message;}
function setSession(value){session={sessionId:value.sessionId,csrfToken:value.csrfToken,expiresAt:value.expiresAt};document.querySelectorAll('[data-session-required]').forEach(control=>{control.disabled=false;});clearTimeout(expiryTimer);expiryTimer=setTimeout(()=>{session=null;document.querySelectorAll('[data-session-required]').forEach(control=>{control.disabled=true;});clearProtected(text.expired);},Math.max(0,value.expiresAt-Date.now()));}
async function send(path,options={}){const response=await fetch(path,options);const body=await response.json();if(!response.ok){if(body.error==='SESSION_EXPIRED'||body.error==='SESSION_REJECTED'){session=null;document.querySelectorAll('[data-session-required]').forEach(control=>{control.disabled=true;});clearProtected();}throw new Error(body.error||'REQUEST_REJECTED');}return body;}
function jsonOptions(value,protectedRequest=false,bearerOnly=false){const headers={'content-type':'application/json'};if(protectedRequest||bearerOnly){if(session===null)throw new Error('SESSION_REJECTED');headers.authorization='Bearer '+session.sessionId;if(protectedRequest)headers['x-csrf-token']=session.csrfToken;}return {method:'POST',headers,body:JSON.stringify(value)};}
async function perform(action){try{await action();}catch(error){status.textContent=text.error+' '+(error instanceof Error?error.message:'REQUEST_REJECTED');}}
authenticationForm?.addEventListener('submit',event=>{event.preventDefault();perform(async()=>{const body=await send('/api/auth/challenges',jsonOptions({accountReference:account.value}));challengeState={accountReference:account.value,challenge:body.challenge,publicKey:body.publicKey};completeButton.disabled=false;cancelButton.disabled=false;status.textContent=text.challenge;});});
cancelButton?.addEventListener('click',()=>perform(async()=>{await send('/api/auth/cancellations',jsonOptions({challenge:challengeState.challenge}));challengeState=null;completeButton.disabled=true;cancelButton.disabled=true;status.textContent=text.cancelled;}));
completeButton?.addEventListener('click',()=>perform(async()=>{if(challengeState===null)throw new Error('CHALLENGE_NOT_ACTIVE');const publicKey={...challengeState.publicKey,challenge:base64urlBytes(challengeState.publicKey.challenge),allowCredentials:challengeState.publicKey.allowCredentials.map(item=>({...item,id:base64urlBytes(item.id)}))};const credential=await navigator.credentials.get({publicKey});if(credential===null)throw new Error('ASSERTION_REJECTED');const assertion={authenticatorData:base64url(credential.response.authenticatorData),clientDataJSON:base64url(credential.response.clientDataJSON),credentialId:base64url(credential.rawId),signature:base64url(credential.response.signature)};const body=await send('/api/auth/assertions',jsonOptions({accountReference:challengeState.accountReference,assertion}));challengeState=null;completeButton.disabled=true;cancelButton.disabled=true;setSession(body);status.textContent=text.ready;}));
document.querySelector('#load-units')?.addEventListener('click',()=>perform(async()=>{clearProtected();if(session===null)throw new Error('SESSION_REJECTED');const body=await send('/api/units',{headers:{authorization:'Bearer '+session.sessionId}});unitList.replaceChildren(...body.units.map(unit=>{const item=document.createElement('li');item.textContent=unit.unitReference+' — '+unit.state;return item;}));outcomePanel.hidden=false;unitList.hidden=false;outcome.textContent='';status.textContent=text.success;}));
document.querySelector('#lifecycle-form')?.addEventListener('submit',event=>{event.preventDefault();perform(async()=>{clearProtected();const action=document.querySelector('#lifecycle-action').value;show(await send('/api/lifecycle-actions',jsonOptions({action},true)));});});
document.querySelector('#recovery-form')?.addEventListener('submit',event=>{event.preventDefault();perform(async()=>{clearProtected();const activationKind=document.querySelector('#activation-kind').value;const request={activationKind,factors:[...document.querySelectorAll('input[name="factor"]:checked')].map(input=>input.value),lostUnitOverlap:document.querySelector('#lost-unit-overlap').checked};if(activationKind==='LOST_UNIT_REPLACEMENT')request.lostUnitPrerequisite='COMPLETE_UNIT_TERMINAL_WIA_KA_INVALID_OUTBOX_COMMIT';show(await send('/api/recovery',jsonOptions(request,true)));});});
document.querySelector('#send-notice')?.addEventListener('click',()=>perform(async()=>{clearProtected();show(await send('/api/notices',jsonOptions({},true)));}));
document.querySelector('#support-form')?.addEventListener('submit',event=>{event.preventDefault();perform(async()=>{clearProtected();show(await send('/api/support',jsonOptions({runScope:document.querySelector('#run-scope').value},true)));});});
document.querySelector('#rights-form')?.addEventListener('submit',event=>{event.preventDefault();perform(async()=>{show(await send('/api/rights',jsonOptions({controller:document.querySelector('#controller').value,state:document.querySelector('#rights-state')?.value})));});});
`;

export function renderFullScreen(locale: Locale, path = "/enroll"): string {
  const other = locale === "bg" ? "en" : "bg";
  const migration = path === "/migration";
  const inventory = path === "/multi-unit" || path === "/status";
  const copy = locale === "bg" ? {
    language: "English", title: "Грижа за портфейла",
    heading: "Настройте независим ключ за възстановяване",
    details: "Използвайте данните от започнатото активиране. Изберете ключ за достъп, който ще остане достъпен, ако загубите устройството с портфейла. След създаването потвърдете с новия ключ.",
    activate: "След записването на ключа завършете активирането в портфейла. После влезте тук с ключа си.",
    account: "Препратка към профила", attempt: "Идентификатор на активирането", secret: "Код за свързване от портфейла",
    prepare: "Подготви записване", create: "Създай ключ за достъп", cancel: "Отмени",
    signIn: "Вход с ключ за достъп",
    startSignIn: "Подготви вход", confirmSignIn: "Потвърди входа",
    device: "Устройства на портфейла", load: "Провери устройствата",
    selectUnit: "Устройство за действието", unitPlaceholder: "Изберете устройство",
    activateUnit: "Потвърдете активиране на ново устройство",
    activationDetails: "Започнете активиране в новия портфейл. Въведете идентификатора и кода от него, след което потвърдете с независимия си ключ за достъп.",
    activationConfirm: "Потвърди с ключ за достъп",
    activationReceipt: "Потвърждение за активиране",
    migration: "Прехвърляне към ново устройство",
    scopeHeading: "Изберете какво да прехвърлите",
    scopeSteps: [
      "В стария портфейл изберете кои записи да включите в шифрования TS10 файл. За допустимите удостоверения изберете само данни за преиздаване или пълно прехвърляне.",
      "Новият портфейл създава свои ключове. Частните ключове остават на устройството, което ги е създало. Издателят преиздава удостоверенията, обвързани с устройство.",
      "Потвърдете активирането тук с независимия си ключ за достъп. Довършете активирането и отворете шифрования файл в новия портфейл. Там ще видите резултата за всеки запис.",
    ],
    action: "Действие при загубено устройство", hold: "Временно блокиране",
    revoke: "Окончателно прекратяване", confirmAction: "Потвърди действието с ключа",
    mailbox: "Отвори синтетичната пощенска кутия",
  } : {
    language: "Български", title: "Wallet self-care",
    heading: "Set up an independent recovery passkey",
    details: "Use the details from your pending activation. Choose a passkey you can still access if you lose the device that holds your wallet. After creating it, confirm with your new passkey.",
    activate: "After saving the passkey, finish activation in the wallet. Then sign in here with your passkey.",
    account: "Account reference", attempt: "Activation identifier", secret: "Binding code from your wallet",
    prepare: "Prepare enrollment", create: "Create passkey", cancel: "Cancel",
    signIn: "Sign in with a passkey",
    startSignIn: "Prepare sign-in", confirmSignIn: "Confirm sign-in",
    device: "Wallet Units", load: "Check Wallet Units",
    selectUnit: "Wallet Unit for this action", unitPlaceholder: "Select a Wallet Unit",
    activateUnit: "Approve activation of a fresh Wallet Unit",
    activationDetails: "Start activation in the new wallet. Enter its activation identifier and binding code, then confirm with your independent recovery passkey.",
    activationConfirm: "Confirm with your passkey",
    activationReceipt: "Activation confirmation",
    migration: "Move to a new Wallet Unit",
    scopeHeading: "Choose what to move",
    scopeSteps: [
      "In the old wallet, choose the items to include in the encrypted TS10 file. For eligible credentials, choose either metadata for reissuance or full transfer.",
      "The new wallet creates its own keys. Private keys stay on the device that created them. The issuer reissues device-bound credentials.",
      "Use your independent recovery passkey here to approve activation. Finish activating the new wallet and open the encrypted file there. The new wallet shows the result for each item.",
    ],
    action: "Action for a lost device", hold: "Temporarily hold the unit",
    revoke: "Permanently revoke the unit", confirmAction: "Confirm the action with your passkey",
    mailbox: "Open the synthetic mailbox",
  };
  const title = migration ? copy.migration : inventory ? copy.device : copy.title;
  return `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="referrer" content="no-referrer"><title>${title}</title><style>${style}</style></head>
    <body><header><div><h1>${title}</h1><nav aria-label="${LABELS[locale].navigation}"><ul>
      <li><a href="/enroll?lang=${locale}">${copy.title}</a></li>
      <li><a href="/multi-unit?lang=${locale}"${inventory ? ' aria-current="page"' : ""}>${copy.device}</a></li>
      <li><a href="/migration?lang=${locale}"${migration ? ' aria-current="page"' : ""}>${copy.migration}</a></li>
      <li><a lang="${other}" hreflang="${other}" href="${path}?lang=${other}">${copy.language}</a></li>
    </ul></nav></div></header>
    <main id="main"><p class="notice" role="note"><span lang="en">SYNTHETIC TEST / NOT CERTIFIED</span></p>
      ${migration ? `<section class="card" aria-labelledby="scope-heading"><h2 id="scope-heading">${copy.scopeHeading}</h2>
        <ol>${copy.scopeSteps.map((step) => `<li><p>${step}</p></li>`).join("")}</ol></section>` : ""}
      ${migration || inventory ? "" : `<p><a href="/rights?lang=${locale}">${LABELS[locale].rightsHeading}</a></p>
      <section class="card" aria-labelledby="enrollment-heading"><h2 id="enrollment-heading">${copy.heading}</h2><p>${copy.details}</p>
        <form id="enrollment-form" method="post" action="/enroll" aria-describedby="status">
          <label for="enrollment-account">${copy.account}</label><input id="enrollment-account" name="account" required maxlength="22" autocomplete="off">
          <label for="attempt-id">${copy.attempt}</label><input id="attempt-id" name="attempt" required maxlength="22" autocomplete="off">
          <label for="binding-secret">${copy.secret}</label><input id="binding-secret" name="secret" type="password" required maxlength="43" autocomplete="off">
          <div class="actions"><button type="submit" id="enrollment-prepare">${copy.prepare}</button>
            <button id="enrollment-create" type="button" disabled>${copy.create}</button>
            <button id="enrollment-cancel" type="button" class="secondary" disabled>${copy.cancel}</button></div>
        </form><p id="enrollment-next" hidden>${copy.activate}</p>
      </section>`}
      <section class="card" aria-labelledby="authentication-heading"><h2 id="authentication-heading">${copy.signIn}</h2>
        <form id="full-auth-form" aria-describedby="status">
          <label for="full-account">${copy.account}</label><input id="full-account" name="account" required maxlength="22" autocomplete="username">
          <div class="actions"><button id="full-auth-prepare" type="submit">${copy.startSignIn}</button>
            <button id="full-auth-confirm" type="button" disabled>${copy.confirmSignIn}</button></div>
        </form>
      </section>
      ${migration ? "" : `<section class="card" id="device-controls" aria-labelledby="device-heading" hidden><h2 id="device-heading">${copy.device}</h2>
        <button id="full-load-unit" type="button">${copy.load}</button>
        <ul id="full-unit-list" class="unit-inventory" hidden></ul>
        <p id="full-unit-empty" hidden></p>
        <form id="full-lifecycle-form" aria-describedby="status" hidden>
          <label for="full-unit-reference">${copy.selectUnit}</label>
          <select id="full-unit-reference" name="unitReference" required>
            <option value="">${copy.unitPlaceholder}</option>
          </select>
          <label for="full-action">${copy.action}</label>
          <select id="full-action" name="action"><option value="HOLD">${copy.hold}</option><option value="REVOKE">${copy.revoke}</option></select>
          <button type="submit">${copy.confirmAction}</button></form>
        <p id="unit-outcome" hidden></p>
        <a id="mailbox-link" href="https://mailbox.bg-open-wallet.test" hidden>${copy.mailbox}</a>
      </section>`}
      <section class="card" id="activation-controls" aria-labelledby="activation-heading" hidden>
        <h2 id="activation-heading">${copy.activateUnit}</h2><p>${copy.activationDetails}</p>
        <form id="additional-activation-form" aria-describedby="status">
          <label for="additional-attempt">${copy.attempt}</label>
          <input id="additional-attempt" name="attempt" required maxlength="22" autocomplete="off">
          <label for="additional-binding">${copy.secret}</label>
          <input id="additional-binding" name="binding" type="password" required maxlength="43" autocomplete="off">
          <button type="submit">${copy.activationConfirm}</button>
        </form>
        <section id="activation-receipt" aria-labelledby="activation-receipt-heading" hidden>
          <h3 id="activation-receipt-heading">${copy.activationReceipt}</h3><p id="activation-outcome"></p>
          <code id="activation-unit-reference"></code>
        </section>
      </section>
      <p id="status" role="status" aria-live="polite" aria-atomic="true"></p>
      <p id="error" role="alert" aria-live="assertive" aria-atomic="true"></p>
    </main><footer><p>${LABELS[locale].synthetic}</p></footer>
    <script type="module" src="/full.js"></script></body></html>`;
}

export function renderFullRightsScreen(locale: Locale): string {
  const copy = LABELS[locale];
  return `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="referrer" content="no-referrer"><title>${copy.rightsHeading}</title><style>${style}</style></head>
    <body><header><div><h1>${copy.rightsHeading}</h1><a href="/enroll?lang=${locale}">${copy.title}</a></div></header>
    <main id="main"><p class="notice" role="note"><span lang="en">SYNTHETIC TEST / NOT CERTIFIED</span></p>
      <p>${copy.rightsBody}</p>${rightsControls(locale, true)}
      <p id="status" role="status" aria-live="polite"></p>
      <section id="outcome-panel" class="card" aria-labelledby="outcome-heading" hidden><h2 id="outcome-heading">${controls[locale].outcome}</h2>
        <ul id="unit-list" hidden></ul><pre id="outcome"></pre></section></main>
    <script type="module" src="/app.js" data-locale="${locale}" data-path="/rights"></script></body></html>`;
}
