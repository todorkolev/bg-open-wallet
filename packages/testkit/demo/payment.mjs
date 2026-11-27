import { randomUUID } from "node:crypto";
import { canonicalize } from "../onboarding/oracle/evaluator/jcs.mjs";
import {
  browserForms, escapeHtml, exactKeys, hidden, HttpError, page, readForm, readJson, send, sha256, viewError,
} from "./http.mjs";

export const PAYMENT_ORIGIN = "https://payment.rp.bg-open-wallet.test";
export const PROFILE = "synthetic-ts12-sca-v1";
const TRANSACTION_TTL = 5 * 60_000;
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
      purpose: "Authorize a synthetic recurring debit mandate",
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

  function tick() {
    const time = now();
    for (const [id, record] of transactions) {
      if (time >= record.expiresAt + TRANSACTION_TTL) transactions.delete(id);
      else if (time >= record.expiresAt) record.transaction = undefined;
    }
  }

  return {
    tick,
    start(input, owner) {
      const { transaction_type: type, payload } = admit(input);
      tick();
      const id = payload.transaction_id;
      if (transactions.has(id)) throw new HttpError(409);
      if (transactions.size >= 1024) throw new HttpError(503);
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
      transactions.set(id, { owner, expiresAt: now() + TRANSACTION_TTL, transaction });
      return structuredClone(transaction);
    },
    change({ id, binding, stage, outcome }, owner) {
      tick();
      const record = transactions.get(id);
      if (!record || record.owner !== owner) throw new HttpError(403);
      const transaction = record.transaction;
      if (!transaction) throw new HttpError(410);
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
    title: "Тестова платежна автентикация", empty: "Изберете операция от TS12.",
    populated: "Прегледайте данните и симулирайте резултатите от операцията.",
    error: "Заявката не може да бъде обработена.", expired: "Срокът на операцията изтече. Започнете нова.",
    refused: "Операцията е отказана от тестовия профил.", start: "Започни операция",
    review: "Данни за потвърждение", transaction: "Идентификатор на операцията",
    exact: "Точни данни за обвързване", hash: "SHA-256 на кодираните данни",
    wallet: "Резултат от автентикацията в портфейла", psp: "Потвърждение от доставчика",
    payment: "Приемане или сетълмент на плащането", amount: "Сума", payee: "Получател",
    reference: "Референция", scope: "Обхват", noPayment: "Тази операция не нарежда плащане.",
    types: {
      PAYMENT: "Потвърждение на плащане", LOGIN_RISK_TRANSACTION: "Вход с оценка на риска",
      ACCOUNT_ACCESS: "Достъп до сметка", E_MANDATE: "Електронен мандат",
    },
    scopes: {
      LOGIN_RISK_TRANSACTION: "Вход в тестовата сметка", ACCOUNT_ACCESS: "Само преглед на салдото на тестовата сметка",
      E_MANDATE: "Разрешаване на тестов мандат за периодичен директен дебит",
    },
    actions: { VALID: "Успешна автентикация", REFUSED: "Отказ на портфейла", CANCELLED: "Отмяна от потребителя",
      ACK: "Потвърждение от доставчика", OUTAGE: "Недостъпен доставчик", SETTLED: "Сетълмент", DECLINED: "Отказ на плащането" },
  },
  en: {
    title: "Synthetic payment authentication", empty: "Choose a TS12 operation.",
    populated: "Review the bound data and simulate the operation outcomes.",
    error: "The request could not be processed.", expired: "This operation has expired. Start a new one.",
    refused: "The synthetic profile refused the operation.", start: "Start operation",
    review: "Data to authorize", transaction: "Transaction identifier", exact: "Exact data to bind",
    hash: "SHA-256 of the encoded transaction data",
    wallet: "Wallet authentication result", psp: "PSP acknowledgement", payment: "Payment acceptance or settlement",
    amount: "Amount", payee: "Payee", reference: "Reference", scope: "Scope",
    noPayment: "This operation does not initiate a payment.",
    types: {
      PAYMENT: "Payment confirmation", LOGIN_RISK_TRANSACTION: "Risk-based login",
      ACCOUNT_ACCESS: "Account access", E_MANDATE: "Electronic mandate",
    },
    scopes: {
      LOGIN_RISK_TRANSACTION: "Sign in to the demo account", ACCOUNT_ACCESS: "Read the demo account balance only",
      E_MANDATE: "Authorize a synthetic recurring debit mandate",
    },
    actions: { VALID: "Successful authentication", REFUSED: "Wallet refusal", CANCELLED: "User cancellation",
      ACK: "PSP acknowledgement", OUTAGE: "PSP outage", SETTLED: "Settle payment", DECLINED: "Decline payment" },
  },
};

function transactionDetails(copy, lang, transaction) {
  const { payload } = transaction.authorized;
  const payment = transaction.type === "PAYMENT" ? payload : payload.payment_payload;
  const field = (title, value) => `<dt>${title}</dt><dd>${escapeHtml(value)}</dd>`;
  const amount = payment && Intl.NumberFormat(lang, { style: "currency", currency: payment.currency }).format(payment.amount);
  return `<section aria-labelledby="details"><h2 id="details">${copy.review} · ${copy.types[transaction.type]}</h2>
<dl>${field(copy.transaction, transaction.id)}
${copy.scopes[transaction.type] ? field(copy.scope, copy.scopes[transaction.type]) : ""}
${payment ? field(copy.amount, amount) + field(copy.payee, payment.payee.name) : ""}
${field(copy.reference, payload.reference_number ?? payment?.payee.id ?? payload.aisp?.domain_name ?? payload.service)}
</dl>
<details open><summary>${copy.exact}</summary><pre id="authorized-payload" lang="en">${escapeHtml(canonicalize(transaction.authorized))}</pre>
<dl>${field(copy.hash, transaction.binding)}</dl></details></section>`;
}

function outcomes(copy, lang, csrf, transaction) {
  const { id, binding, wallet, psp, payment, type } = transaction;
  const controls = (stage, label, choices) => choices.length === 0 ? "" : `
<form method="post" action="/outcome?lang=${lang}">
${hidden("csrf", csrf)}${hidden("id", id)}${hidden("binding", binding)}${hidden("stage", stage)}
<fieldset><legend>${label}</legend>
${choices.map((choice) => `<button name="outcome" value="${choice}">${copy.actions[choice]}</button>`).join("")}
</fieldset></form>`;
  return `<dl>
<dt>${copy.wallet}</dt><dd id="wallet-outcome" lang="en">${wallet}</dd>
<dt>${copy.psp}</dt><dd id="psp-outcome" lang="en">${psp}</dd>
<dt>${copy.payment}</dt><dd id="payment-outcome" lang="en">${payment}</dd>
</dl>
${type === "PAYMENT" ? "" : `<p>${copy.noPayment}</p>`}
${controls("wallet", copy.wallet, wallet === "PENDING" ? ["VALID", "REFUSED", "CANCELLED"] : [])}
${controls("psp", copy.psp, wallet === "VALID" && psp === "PENDING" ? ["ACK", "OUTAGE"] : [])}
${controls("payment", copy.payment, type === "PAYMENT" && psp === "ACK" && payment === "NOT_STARTED" ? ["SETTLED", "DECLINED"] : [])}`;
}

function render(lang, state, csrf, transaction) {
  const copy = COPY[lang];
  const start = csrf && `<form method="post" action="/start?lang=${lang}">
${hidden("csrf", csrf)}${hidden("profile", PROFILE)}
<label for="transaction-type">${copy.empty}</label>
<select id="transaction-type" name="transaction_type" required>
${Object.entries(copy.types).map(([value, label]) => `<option value="${value}">${label}</option>`).join("")}
</select> <button>${copy.start}</button></form>`;
  const content = transaction ? transactionDetails(copy, lang, transaction) + outcomes(copy, lang, csrf, transaction) : start;
  return page({ lang, state, title: copy.title, message: copy[state], content });
}

export function createPaymentHandler({ origin = PAYMENT_ORIGIN, now = Date.now, demo = createPaymentDemo({ now }) } = {}) {
  const browser = browserForms(origin, now);
  return async (request, response) => {
    let lang = "bg";
    let csrf;
    try {
      const route = browser.route(request);
      lang = route.lang;
      if (route.path === "/" && request.method === "GET") {
        csrf = browser.csrf(browser.open(request, response));
        return send(response, 200, render(lang, "empty", csrf));
      }
      if (request.method !== "POST" || !["/start", "/outcome"].includes(route.path)) throw new HttpError(404);
      browser.checkOrigin(request);
      if (route.path === "/start" && request.headers["content-type"]?.split(";")[0].trim() === "application/json") {
        const owner = browser.verify(request, request.headers["x-csrf-token"]);
        csrf = request.headers["x-csrf-token"];
        return send(response, 201, render(lang, "populated", csrf, demo.start(await readJson(request), owner)));
      }
      const { csrf: submitted, ...form } = await readForm(request);
      const owner = browser.verify(request, submitted);
      csrf = submitted;
      if (route.path === "/start") {
        if (!exactKeys(form, ["profile", "transaction_type"]) || form.profile !== PROFILE) throw new HttpError(422);
        const transaction = demo.start(fixtureRequest(form.transaction_type), owner);
        return send(response, 201, render(lang, "populated", csrf, transaction));
      }
      if (!exactKeys(form, ["id", "binding", "stage", "outcome"])) throw new HttpError(422);
      return send(response, 200, render(lang, "populated", csrf, demo.change(form, owner)));
    } catch (error) {
      const { status, state } = viewError(error);
      return send(response, status, render(lang, state, csrf));
    }
  };
}
