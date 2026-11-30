import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { canonicalize } from "../onboarding/oracle/evaluator/jcs.mjs";
import {
  browserForms, escapeHtml, exactKeys, hidden, HttpError, page, viewCsp, readForm, readJson, send, sha256, viewError,
} from "./http.mjs";

export const PAYMENT_ORIGIN = "https://payment.rp.bg-open-wallet.test";
export const PROFILE = "synthetic-ts12-sca-v1";
const TRANSACTION_TTL = 5 * 60_000;
const ACTIVE_LIMIT = 1024;
const OWNER_LIMIT = 8;
const SOURCE_LIMIT = 64;
const RETENTION_LIMIT = 4096;
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const PAYMENT = {
  currency: "EUR", amount: 42,
  payee: { name: "Synthetic Demo Merchant", id: "SYNTHETIC-PAYEE-001" },
};

// The demo admits one synthetic scenario per TS12 type. In particular, no
// caller-supplied personal data or provider endpoint can enter a transaction.
export const TRANSACTIONS = Object.freeze({
  PAYMENT: {
    type: "urn:eudi:sca:payment:1",
    schemaSha256: "fbc788b6d39941ae969e49208ce91129dd1558ccd780175ce4a68958aa97df24",
    payload: PAYMENT,
  },
  LOGIN_RISK_TRANSACTION: {
    type: "urn:eudi:sca:login_risk_transaction:1",
    schemaSha256: "b1ac923b1df7707fb58b35737b27bee80834c01f581a4335a805dfc33bf3ba20",
    payload: { service: "Synthetic Demo Banking", action: "Sign in to the demo account" },
  },
  ACCOUNT_ACCESS: {
    type: "urn:eudi:sca:account_access:1",
    schemaSha256: "b11cb79168eb9bdf64b365b2b27f815d5455833567f9b4ab3ccabc1889e94cad",
    payload: {
      aisp: {
        legal_name: "Synthetic Demo AISP", brand_name: "Demo Account Viewer", domain_name: "payment.rp.bg-open-wallet.test",
      },
      description: "Read the demo account balance only",
    },
  },
  E_MANDATE: {
    type: "urn:eudi:sca:emandate:1",
    schemaSha256: "7e27182efc4a479d7051884aade820dc6a4f1957728ef87f9e101b1d925a5034",
    payload: {
      reference_number: "SYNTHETIC-MANDATE-001", creditor_id: "SYNTHETIC-CREDITOR-001",
      purpose: "Authorize a sample recurring debit mandate",
      payment_payload: PAYMENT,
    },
  },
});

function definition(type) {
  if (typeof type !== "string" || !Object.hasOwn(TRANSACTIONS, type)) throw new HttpError(422);
  return TRANSACTIONS[type];
}

export function fixtureRequest(type, transactionId = randomUUID()) {
  const { payload } = definition(type);
  const fixture = structuredClone(payload);
  if (fixture.payment_payload) fixture.payment_payload.transaction_id = transactionId;
  return {
    profile: PROFILE, transaction_type: type,
    payload: { ...fixture, transaction_id: transactionId },
  };
}

function admit(input) {
  if (!exactKeys(input, ["profile", "transaction_type", "payload"]) || input.profile !== PROFILE
      || typeof input.payload?.transaction_id !== "string" || !ID.test(input.payload.transaction_id)) {
    throw new HttpError(422);
  }
  const expected = fixtureRequest(input.transaction_type, input.payload.transaction_id);
  if (canonicalize(input.payload) !== canonicalize(expected.payload)) throw new HttpError(422);
  return expected;
}

export function createPaymentDemo({ now = Date.now } = {}) {
  const transactions = new Map();
  const expired = new Map();

  function tick(time = now()) {
    for (const [id, record] of expired) {
      if (time >= record.until) expired.delete(id);
    }
    for (const [id, { owner, expiresAt }] of transactions) {
      if (time < expiresAt) continue;
      transactions.delete(id);
      const until = expiresAt + TRANSACTION_TTL;
      if (time < until) expired.set(id, { owner, until });
    }
    while (expired.size > RETENTION_LIMIT) {
      expired.delete(expired.keys().next().value);
    }
  }

  return {
    tick,
    start(input, owner, source) {
      const { transaction_type: type, payload } = admit(input);
      const time = now();
      tick(time);
      const id = payload.transaction_id;
      if (transactions.has(id) || expired.has(id)) throw new HttpError(409);
      if (transactions.size >= ACTIVE_LIMIT) throw new HttpError(503);
      let ownerCount = 0;
      let sourceCount = 0;
      for (const record of transactions.values()) {
        if (record.owner === owner) ownerCount++;
        if (record.source === source) sourceCount++;
      }
      if (ownerCount >= OWNER_LIMIT || sourceCount >= SOURCE_LIMIT) throw new HttpError(429);
      const schema = definition(type);
      const authorized = {
        type: schema.type,
        credential_ids: ["synthetic-sca-attestation"],
        transaction_data_hashes_alg: ["sha-256"],
        payload,
      };
      const encoded = Buffer.from(canonicalize(authorized), "utf-8").toString("base64url");
      const transaction = {
        id, type, authorized, binding: sha256(encoded), schemaSha256: schema.schemaSha256,
        wallet: "PENDING", psp: "PENDING", payment: "NOT_STARTED",
      };
      transactions.set(id, { owner, source, expiresAt: time + TRANSACTION_TTL, transaction });
      return structuredClone(transaction);
    },
    change({ id, binding, stage, outcome }, owner) {
      tick();
      const record = transactions.get(id);
      if (!record && expired.get(id)?.owner === owner) throw new HttpError(410);
      if (!record || record.owner !== owner) throw new HttpError(403);
      const transaction = record.transaction;
      if (transaction.binding !== binding) throw new HttpError(422);
      switch (stage) {
        case "wallet":
          if (!["VALID", "REFUSED", "CANCELLED"].includes(outcome) || transaction.wallet !== "PENDING") {
            throw new HttpError(409);
          }
          transaction.wallet = outcome;
          break;
        case "psp":
          if (!["ACK", "OUTAGE"].includes(outcome) || transaction.wallet !== "VALID" || transaction.psp !== "PENDING") {
            throw new HttpError(409);
          }
          transaction.psp = outcome;
          break;
        case "payment":
          if (!["SETTLED", "DECLINED"].includes(outcome) || transaction.type !== "PAYMENT"
              || transaction.wallet !== "VALID" || transaction.psp !== "ACK" || transaction.payment !== "NOT_STARTED") {
            throw new HttpError(409);
          }
          transaction.payment = outcome;
          break;
        default:
          throw new HttpError(422);
      }
      return structuredClone(transaction);
    },
  };
}

const COPY = {
  bg: {
    title: "Потвърждение на платежна операция", empty: "Изберете вид операция.", typeLabel: "Вид операция",
    intro: "Преминете стъпка по стъпка през потвърждението в портфейла, отговора на доставчика и резултата от плащането с примерни данни.",
    populated: "",
    error: "Заявката не може да бъде обработена.",
    tooMany: "Достигнат е лимитът за активни операции. Изчакайте текущите да изтекат и опитайте отново.",
    busy: "Услугата временно е натоварена. Опитайте отново след малко.",
    expired: "Срокът на операцията изтече. Започнете нова.",
    refused: "Тази операция е отказана.",
    sessionExpired: "Сесията на браузъра е изтекла или е невалидна. Върнете се на началната страница, за да започнете нова.",
    conflict: "Тази стъпка вече е изпълнена или не е валидна за текущото състояние на операцията.",
    start: "Започни операция", transaction: "Идентификатор на операцията",
    another: "Започни друга операция", home: "Към началната страница", stage: "Текущ етап", next: "Следващо действие", done: "Операцията е приключена",
    nextWallet: "Изберете резултат в портфейла.", nextPsp: "Отбележете отговора на доставчика.",
    nextPayment: "Отбележете дали плащането е окончателно изпълнено.", nextDone: "Няма следващи стъпки. Можете да започнете друга операция.",
    exact: "Технически данни на операцията", hash: "SHA-256 на кодираните данни",
    wallet: "Потвърждение в портфейла", psp: "Отговор от доставчика",
    payment: "Изпълнение на плащането", amount: "Сума", payee: "Получател", merchant: "Примерен търговец",
    service: "Услуга", demoService: "Примерно онлайн банкиране",
    provider: "Доставчик", demoAisp: "Примерен преглед на сметки",
    mandateReference: "Референция на мандата",
    reference: "Справочен номер", serviceProvider: "Услуга / Доставчик", scope: "Обхват",
    noPayment: "Не се извършва плащане", pspNotRequested: "Не е изпратено", paymentNotExecuted: "Не се извършва",
    types: {
      PAYMENT: "Потвърждение на плащане", LOGIN_RISK_TRANSACTION: "Вход с оценка на риска",
      ACCOUNT_ACCESS: "Достъп до сметка", E_MANDATE: "Електронен мандат",
    },
    scopes: {
      LOGIN_RISK_TRANSACTION: "Вход в примерния профил", ACCOUNT_ACCESS: "Само преглед на салдото на примерната сметка",
      E_MANDATE: "Разрешаване на примерен мандат за периодичен директен дебит",
    },
    actions: { VALID: "Потвърди в портфейла", REFUSED: "Откажи в портфейла", CANCELLED: "Отмени заявката",
      ACK: "Отбележи потвърждение от доставчика", OUTAGE: "Отбележи недостъпен доставчик",
      SETTLED: "Отбележи като окончателно изпълнено", DECLINED: "Отбележи отказано плащане" },
    outcomes: { PENDING: "Изчаква", NOT_STARTED: "Плащането още не е започнало", VALID: "Потвърдено в портфейла",
      REFUSED: "Отказано в портфейла", CANCELLED: "Заявката е отменена", ACK: "Потвърдено от доставчика",
      OUTAGE: "Доставчикът е недостъпен", SETTLED: "Плащането е окончателно изпълнено", DECLINED: "Плащането е отказано" },
  },
  en: {
    title: "Payment authorization", empty: "Choose the operation type.", typeLabel: "Operation type",
    intro: "Step through wallet confirmation, provider acknowledgement, and payment settlement outcomes using sample values.",
    populated: "",
    error: "The request could not be processed.",
    tooMany: "Too many active operations. Wait for existing ones to expire and try again.",
    busy: "The service is temporarily busy. Please try again shortly.",
    expired: "This operation has expired. Start a new one.",
    refused: "The operation was refused.",
    sessionExpired: "Your browser session has expired or is invalid. Return to the start page to begin again.",
    conflict: "This step has already been completed or is not valid for the current operation state.",
    start: "Start operation", transaction: "Transaction identifier", exact: "Technical transaction details",
    another: "Start another operation", home: "Return to the start page", stage: "Current stage", next: "Next action", done: "Operation finished",
    nextWallet: "Choose the wallet outcome.", nextPsp: "Record the provider response.",
    nextPayment: "Record whether the payment settled.", nextDone: "No further steps. You can start another operation.",
    hash: "SHA-256 of the encoded transaction data",
    wallet: "Wallet confirmation", psp: "Provider response", payment: "Payment status",
    amount: "Amount", payee: "Payee", merchant: "Demo Merchant",
    service: "Service", demoService: "Demo Banking",
    provider: "Provider", demoAisp: "Demo Account Viewer",
    mandateReference: "Mandate reference",
    reference: "Reference", serviceProvider: "Service / Provider", scope: "Scope",
    noPayment: "No payment is made", pspNotRequested: "Not requested", paymentNotExecuted: "Not executed",
    types: {
      PAYMENT: "Payment confirmation", LOGIN_RISK_TRANSACTION: "Risk-based login",
      ACCOUNT_ACCESS: "Account access", E_MANDATE: "Electronic mandate",
    },
    scopes: {
      LOGIN_RISK_TRANSACTION: "Sign in to the demo account", ACCOUNT_ACCESS: "Read the demo account balance only",
      E_MANDATE: "Authorize a sample recurring debit mandate",
    },
    actions: { VALID: "Confirm in the wallet", REFUSED: "Refuse in the wallet", CANCELLED: "Cancel request",
      ACK: "Record provider acknowledgement", OUTAGE: "Record provider outage", SETTLED: "Mark as settled", DECLINED: "Mark as declined" },
    outcomes: { PENDING: "Awaiting response", NOT_STARTED: "Payment has not started", VALID: "Confirmed in the wallet",
      REFUSED: "Refused in the wallet", CANCELLED: "Request cancelled", ACK: "Acknowledged by the provider",
      OUTAGE: "Provider is unavailable", SETTLED: "Payment settled", DECLINED: "Payment declined" },
  },
};

const DANGER_OUTCOMES = new Set(["REFUSED", "CANCELLED", "OUTAGE", "DECLINED"]);
const field = (title, value) => `<dt>${title}</dt><dd>${escapeHtml(value)}</dd>`;

function actionStage({ wallet, psp, payment, type }) {
  if (wallet === "PENDING") return "wallet";
  if (wallet === "VALID" && psp === "PENDING") return "psp";
  if (type === "PAYMENT" && psp === "ACK" && payment === "NOT_STARTED") return "payment";
  return "done";
}

function transactionDetails(copy, lang, transaction, stage) {
  const { payload } = transaction.authorized;
  const payment = transaction.type === "PAYMENT" ? payload : payload.payment_payload;
  const amount = payment && Intl.NumberFormat(lang, { style: "currency", currency: payment.currency }).format(payment.amount);
  const next = { wallet: copy.nextWallet, psp: copy.nextPsp, payment: copy.nextPayment, done: copy.nextDone };
  const facts = [];
  if (payment) {
    facts.push(`<div>${field(copy.amount, amount)}</div>`, `<div>${field(copy.payee, copy.merchant)}</div>`);
  }
  if (transaction.type === "LOGIN_RISK_TRANSACTION") {
    facts.push(`<div>${field(copy.service, copy.demoService)}</div>`, `<div>${field(copy.scope, copy.scopes.LOGIN_RISK_TRANSACTION)}</div>`);
  } else if (transaction.type === "ACCOUNT_ACCESS") {
    facts.push(`<div>${field(copy.provider, copy.demoAisp)}</div>`, `<div>${field(copy.scope, copy.scopes.ACCOUNT_ACCESS)}</div>`);
  } else if (transaction.type === "E_MANDATE") {
    facts.push(`<div>${field(copy.mandateReference, payload.reference_number)}</div>`, `<div>${field(copy.scope, copy.scopes.E_MANDATE)}</div>`);
  }
  facts.push(`<div>${field(copy.stage, copy[stage])}</div>`, `<div>${field(copy.next, next[stage])}</div>`);
  return `<section aria-labelledby="details"><h2 id="details">${copy.types[transaction.type]}</h2>
<dl class="key-facts">
${facts.join("")}</dl>
</section>`;
}

function technicalDetails(copy, transaction) {
  const { payload } = transaction.authorized;
  const payment = transaction.type === "PAYMENT" ? payload : payload.payment_payload;
  const hasReference = Boolean(payload.reference_number ?? payment?.payee.id);
  const identifierLabel = hasReference ? copy.reference : copy.serviceProvider;
  const identifierValue = payload.reference_number ?? payment?.payee.id ?? payload.aisp?.domain_name ?? payload.service;
  return `<details id="technical-details"><summary>${copy.exact}</summary>
<dl>${field(copy.transaction, transaction.id)}
${field(identifierLabel, identifierValue)}
</dl>
<pre id="authorized-payload" lang="en">${escapeHtml(canonicalize(transaction.authorized))}</pre>
<dl>${field(copy.hash, transaction.binding)}</dl></details>`;
}

function outcomes(copy, lang, csrf, transaction, stage) {
  const { id, binding, wallet, psp, payment, type } = transaction;
  const controls = (stage, label, choices) => choices.length === 0 ? "" : `
<form method="post" action="/outcome?lang=${lang}">
${hidden("csrf", csrf)}${hidden("id", id)}${hidden("binding", binding)}${hidden("stage", stage)}
<fieldset><legend>${label}</legend>
<div class="actions">${choices.map((choice) => `<button${DANGER_OUTCOMES.has(choice) ? ' class="danger"' : ""} name="outcome" value="${choice}">${copy.actions[choice]}</button>`).join("")}</div>
</fieldset></form>`;
  const result = (name, value, label, description = copy.outcomes[value]) => `<div><dt>${label}</dt>
<dd id="${name}-outcome" data-outcome="${value}">${description}</dd></div>`;
  const pspDescription = stage === "done" && psp === "PENDING" ? copy.pspNotRequested : copy.outcomes[psp];
  const paymentDescription = type !== "PAYMENT"
    ? copy.noPayment
    : stage === "done" && payment === "NOT_STARTED"
      ? copy.paymentNotExecuted
      : copy.outcomes[payment];
  return `<div role="status"><dl class="results">
${result("wallet", wallet, copy.wallet)}
${result("psp", psp, copy.psp, pspDescription)}
${result("payment", payment, copy.payment, paymentDescription)}
</dl></div>
${controls("wallet", copy.wallet, stage === "wallet" ? ["VALID", "REFUSED", "CANCELLED"] : [])}
${controls("psp", copy.psp, stage === "psp" ? ["ACK", "OUTAGE"] : [])}
${controls("payment", copy.payment, stage === "payment" ? ["SETTLED", "DECLINED"] : [])}
<a class="recovery" href="/?lang=${lang}">${copy.another}</a>`;
}

function render(lang, state, csrf, transaction, messageKey = state) {
  const view = (lang) => {
    const copy = COPY[lang];
    const start = csrf ? `${state === "empty" ? `<p>${copy.intro}</p>\n` : ""}<form method="post" action="/start?lang=${lang}">
${hidden("csrf", csrf)}${hidden("profile", PROFILE)}
<label for="transaction-type">${copy.typeLabel}</label>
<div class="start-row"><select id="transaction-type" name="transaction_type" required>
${Object.entries(copy.types).map(([value, label]) => `<option value="${value}">${label}</option>`).join("")}
</select><button>${copy.start}</button></div></form>` : `<a class="recovery" href="/?lang=${lang}">${copy.home}</a>`;
    const stage = transaction ? actionStage(transaction) : undefined;
    const content = transaction
      ? transactionDetails(copy, lang, transaction, stage) + outcomes(copy, lang, csrf, transaction, stage) + technicalDetails(copy, transaction)
      : start;
    return { title: copy.title, message: copy[messageKey], content };
  };
  return page({ lang, state, view });
}

function address(value) {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.replace(/^::ffff:(?=\d)/i, "").toLowerCase();
}

function forwardedClient(header) {
  if (typeof header !== "string") return undefined;
  const parts = header.split(",").map((part) => part.trim()).filter(Boolean);
  return parts.length > 0 ? address(parts[parts.length - 1]) : undefined;
}

export function createPaymentHandler({
  origin = PAYMENT_ORIGIN, now = Date.now, demo = createPaymentDemo({ now }),
  trustedProxy = process.env.BGOW_PAYMENT_TRUSTED_PROXY,
} = {}) {
  if (trustedProxy !== undefined && !isIP(trustedProxy)) throw new Error("Invalid Payment proxy address");
  const proxy = address(trustedProxy);
  function source(request) {
    const peer = address(request.socket.remoteAddress);
    const client = proxy && peer === proxy ? forwardedClient(request.headers["x-forwarded-for"]) : peer;
    if (!isIP(client)) throw new HttpError(400);
    return client;
  }
  const browser = browserForms(origin, now, "__Host-bgow-payment-session");
  const viewHeaders = [viewCsp()];
  const sendView = (response, status, ...args) => send(response, status, render(...args), "text/html", viewHeaders);
  return async (request, response) => {
    let lang = "bg";
    let csrf;
    try {
      const route = browser.route(request);
      lang = route.lang;
      if (route.path === "/" && request.method === "GET") {
        csrf = browser.csrf(browser.open(request, response));
        return sendView(response, 200, lang, "empty", csrf);
      }
      if (request.method !== "POST" || !["/start", "/outcome"].includes(route.path)) throw new HttpError(404);
      browser.checkOrigin(request);
      if (route.path === "/start" && request.headers["content-type"]?.split(";")[0].trim().toLowerCase() === "application/json") {
        const owner = browser.verify(request, request.headers["x-csrf-token"]);
        csrf = request.headers["x-csrf-token"];
        return sendView(response, 201, lang, "populated", csrf, demo.start(await readJson(request), owner, source(request)));
      }
      const { csrf: submitted, ...form } = await readForm(request);
      const owner = browser.verify(request, submitted);
      csrf = submitted;
      if (route.path === "/start") {
        if (!exactKeys(form, ["profile", "transaction_type"]) || form.profile !== PROFILE) throw new HttpError(422);
        const transaction = demo.start(fixtureRequest(form.transaction_type), owner, source(request));
        return sendView(response, 201, lang, "populated", csrf, transaction);
      }
      if (!exactKeys(form, ["id", "binding", "stage", "outcome"])) throw new HttpError(422);
      return sendView(response, 200, lang, "populated", csrf, demo.change(form, owner));
    } catch (error) {
      const { status, state } = viewError(error);
      const messageKey = status === 429 ? "tooMany"
        : status === 503 ? "busy"
        : status === 403 && !csrf ? "sessionExpired"
        : status === 409 ? "conflict"
        : state;
      return sendView(response, status, lang, state, csrf, undefined, messageKey);
    }
  };
}
