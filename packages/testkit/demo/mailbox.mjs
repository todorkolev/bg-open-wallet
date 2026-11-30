import { timingSafeEqual } from "node:crypto";
import {
  browserForms, exactKeys, hidden, HttpError, isOpaque, machineAuthorized,
  opaque, page, readForm, readJson, viewCsp, send, sendJson, sha256, viewError,
} from "./http.mjs";

export const MAILBOX_ORIGIN = "https://mailbox.bg-open-wallet.test";
export const SINK = "synthetic-notification-sink-v1";
export const TEMPLATE = "UNIT_REVOKED_BG_EN_V1";
export const READ_ACTION = "READ_LIFECYCLE_NOTICE";
const CHALLENGE_TTL = 5 * 60_000;
const DAY = 24 * 60 * 60_000;
const ACK_TIMEOUT = 30_000;
const RETRY_DELAYS = [0, 60_000, 300_000, 900_000, 3_600_000];
const BINDING_FIELDS = ["run_id", "destination", "read_action"];

function validBinding({ run_id, destination, read_action }) {
  return isOpaque(run_id, 16) && isOpaque(destination, 16) && read_action === READ_ACTION;
}

function instant(text) {
  if (typeof text !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(text)) return NaN;
  const ms = Date.parse(text);
  const normalized = text.includes(".") ? text : text.replace("Z", ".000Z");
  return Number.isFinite(ms) && new Date(ms).toISOString() === normalized ? ms : NaN;
}

function noticeKey({ run_id, destination }) {
  return sha256(`CTR-015:\0${run_id}\0${destination}`);
}

function challengeDigest(binding, challenge) {
  return sha256(`CTR-015:\0${noticeKey(binding)}\0${binding.read_action}\0${challenge}`);
}

function receipt(record) {
  return { state: record.state, attempts: record.attempts };
}

/** A bounded volatile sink. The handoff callback receives no unit or user data. */
export function createMailbox({ now = Date.now, handoff = () => true } = {}) {
  const records = new Map();

  function fail(record, time) {
    record.attempt = undefined;
    if (record.attempts === RETRY_DELAYS.length) {
      record.state = "FAILED_FINAL";
      return;
    }
    record.state = "FAILED_RETRYABLE";
    record.nextAttempt = time + RETRY_DELAYS[record.attempts];
  }

  function tick() {
    const time = now();
    for (const [key, record] of records) {
      if (time >= record.receiptUntil) {
        records.delete(key);
        continue;
      }
      if (time >= record.payloadUntil) {
        if (record.payload) {
          record.state = ["DELIVERED", "FAILED_FINAL"].includes(record.state) ? "DELETED" : "EXPIRED";
          record.payload = undefined;
          record.attempt = undefined;
          record.nextAttempt = undefined;
          record.queuedAt = undefined;
        }
        continue;
      }
      if (record.attempt && time >= record.attempt.until) fail(record, record.attempt.until);
      if (["QUEUED", "FAILED_RETRYABLE"].includes(record.state) && time >= record.nextAttempt) {
        record.state = "HANDED_OFF";
        const attempt = { until: Math.min(time + ACK_TIMEOUT, record.payloadUntil) };
        record.attempt = attempt;
        record.attempts++;
        record.nextAttempt = undefined;
        const finish = (delivered) => {
          const finishedAt = now();
          if (record.attempt !== attempt || finishedAt >= attempt.until) return;
          if (delivered === true) {
            record.attempt = undefined;
            record.state = "DELIVERED";
          } else {
            fail(record, finishedAt);
          }
        };
        const delivery = { template_id: record.payload.template, attempt_number: record.attempts };
        Promise.resolve().then(() => handoff(delivery)).then(finish, () => finish(false));
      }
    }
  }

  return {
    tick,
    enqueue(input) {
      if (!exactKeys(input, ["contract_id", "profile", "run_id", "destination", "template_id", "committed_at", "queued_at"])
          || input.contract_id !== "CTR-015" || input.profile !== SINK || input.template_id !== TEMPLATE
          || !validBinding({ ...input, read_action: READ_ACTION })) throw new HttpError(422);
      const committedAt = instant(input.committed_at);
      const queuedAt = instant(input.queued_at);
      const time = now();
      if (!(committedAt <= queuedAt && queuedAt <= time && queuedAt - committedAt <= 60_000
          && time < committedAt + DAY)) throw new HttpError(422);
      tick();
      const key = noticeKey(input);
      const previous = records.get(key);
      if (previous) {
        if (previous.payloadUntil !== committedAt + DAY || previous.queuedAt !== queuedAt) throw new HttpError(409);
        return receipt(previous);
      }
      if (records.size >= 1024) throw new HttpError(503);
      const record = {
        payload: { template: TEMPLATE }, payloadUntil: committedAt + DAY, receiptUntil: committedAt + 30 * DAY,
        state: "QUEUED", queuedAt, nextAttempt: queuedAt, attempts: 0,
      };
      records.set(key, record);
      return receipt(record);
    },
    receipt(binding) {
      tick();
      const record = records.get(noticeKey(binding));
      if (!record) throw new HttpError(404);
      return receipt(record);
    },
    issue(binding) {
      tick();
      const record = records.get(noticeKey(binding));
      const existing = record?.payload?.challenge;
      if (record?.state !== "DELIVERED" || (existing && (existing.consumed || now() < existing.expiresAt))) {
        throw new HttpError(409);
      }
      const challenge = opaque(32);
      const expiresAt = Math.min(now() + CHALLENGE_TTL, record.payloadUntil);
      record.payload.challenge = { digest: challengeDigest(binding, challenge), expiresAt };
      return { challenge, expires_at: new Date(expiresAt).toISOString() };
    },
    read(binding, challenge) {
      tick();
      const record = records.get(noticeKey(binding));
      const expected = record?.payload?.challenge;
      if (!validBinding(binding) || !isOpaque(challenge, 32) || !expected || expected.consumed
          || typeof expected.digest !== "string"
          || !timingSafeEqual(Buffer.from(challengeDigest(binding, challenge), "hex"), Buffer.from(expected.digest, "hex"))) {
        throw new HttpError(403);
      }
      if (now() >= expected.expiresAt) throw new HttpError(410);
      expected.consumed = true;
      expected.digest = undefined;
      return { template: record.payload.template, state: record.state };
    },
  };
}

const COPY = {
  bg: {
    title: "Пощенска кутия", empty: "Въведете данните за еднократен прочит, които сте получили от подателя.",
    populated: "Еднократното известие е отворено.",
    refused: "Достъпът до известието е отказан.",
    sessionExpired: "Достъпът до известието е отказан. Сесията на браузъра е изтекла — върнете се на началната страница и опитайте отново.",
    expired: "Срокът на еднократния код изтече. Поискайте нов код от подателя на известието.",
    error: "Заявката не може да бъде обработена.", run: "Код на сесията",
    destination: "Код на пощенската кутия", challenge: "Еднократен код",
    hint22: "22 знака", hint43: "43 знака",
    read: "Прочети известието", checking: "Проверка…",
    heading: "Известие за прекратен достъп", notice: "Достъпът до портфейла от това устройство е окончателно прекратен.",
    oneTimeWarning: "Това известие се показва само веднъж и не може да бъде отворено отново със същия код.",
    another: "Прочети друго известие", home: "Към началната страница",
    effect: "Прочитането на известието не възстановява портфейла.",
  },
  en: {
    title: "Mailbox", empty: "Enter the one-time reading details you received from the sender.",
    populated: "One-time notice opened.",
    refused: "Access to the notice was refused.",
    sessionExpired: "Access to the notice was refused. Your browser session has expired — return to the start page and try again.",
    expired: "The one-time code has expired. Ask the sender for a new code.",
    error: "The request could not be processed.", run: "Session code", destination: "Mailbox code",
    challenge: "One-time code", hint22: "22 characters", hint43: "43 characters",
    read: "Read notice", checking: "Checking…", heading: "Revocation notice",
    notice: "This device's access to the wallet has been permanently revoked.",
    oneTimeWarning: "This notice is shown once and cannot be reopened with the same code.",
    another: "Read another notice", home: "Return to the start page",
    effect: "Reading this notice does not restore the wallet.",
  },
};

// Fetch keeps the challenge out of document navigation history and clears the
// field before awaiting the response. The form writes no client-side state.
const READ_SCRIPT = `
function enableRead() {
  const form = document.querySelector("main form");
  if (!form) return;
  const button = form.querySelector("button");
  if (form.dataset.ready) return;
  button.disabled = false;
  form.dataset.ready = "true";
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (button.disabled) return;
    const fields = new FormData(form);
    for (const name of ["run_id", "destination", "challenge"]) {
      const value = fields.get(name);
      if (typeof value === "string") fields.set(name, value.trim());
    }
    const body = new URLSearchParams(fields);
    form.reset();
    button.disabled = true;
    button.textContent = form.dataset.checking;
    form.closest("main").setAttribute("aria-busy", "true");
    try {
      const result = await fetch(form.action, {
        method: "POST", body, cache: "no-store", credentials: "same-origin", redirect: "error",
      });
      const reader = result.body ? result.body.getReader() : null;
      let html = "";
      if (reader) {
        const decoder = new TextDecoder("utf-8", { fatal: true });
        let bytes = 0;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            bytes += value.byteLength;
            if (bytes > 131072) throw new Error("oversized mailbox response");
            html += decoder.decode(value, { stream: true });
          }
          html += decoder.decode();
        } catch (err) {
          void reader.cancel().catch(() => {});
          throw err;
        } finally {
          reader.releaseLock();
        }
      } else {
        html = await result.text();
        if (html.length > 131072) throw new Error("oversized mailbox response");
      }
      const doc = new DOMParser().parseFromString(html, "text/html");
      const main = doc.querySelector("main");
      const alternate = doc.querySelector("#alternate");
      if (!main || !alternate) throw new Error("malformed mailbox response");
      document.querySelector("main").replaceWith(main);
      document.querySelector("#alternate").replaceWith(alternate);
      enableRead();
      main.focus();
    } catch {
      const main = document.querySelector("main");
      main.removeAttribute("aria-busy");
      main.querySelector("[role=status]").textContent = form.dataset.error;
      main.dataset.state = "error";
      const altMain = document.querySelector("#alternate")?.content?.firstElementChild;
      const altForm = altMain?.querySelector("form");
      if (altMain && altForm) {
        altMain.removeAttribute("aria-busy");
        const altStatus = altMain.querySelector("[role=status]");
        if (altStatus) altStatus.textContent = altForm.dataset.error;
        altMain.dataset.state = "error";
        const altButton = altForm.querySelector("button");
        if (altButton) altButton.textContent = altForm.dataset.read;
      }
      main.focus();
      button.textContent = form.dataset.read;
      button.disabled = false;
    }
  });
}
document.addEventListener("translated", enableRead);
enableRead();
`;
const VIEW_CSP = [viewCsp(READ_SCRIPT), "connect-src 'self'"];

function render(lang, state, csrf, notice, messageKey = state) {
  const view = (lang) => {
    const copy = COPY[lang];
    const content = notice
    ? `<article aria-labelledby="notice"><h2 id="notice">${copy.heading}</h2>
<p id="notice-body">${copy.notice}</p><p>${copy.effect}</p><p class="notice-banner">${copy.oneTimeWarning}</p><a class="recovery" href="/?lang=${lang}">${copy.another}</a></article>`
    : csrf && `<form action="/read?lang=${lang}" method="post" autocomplete="off" data-error="${copy.error}" data-checking="${copy.checking}" data-read="${copy.read}">
${hidden("csrf", csrf)}${hidden("read_action", READ_ACTION)}
<label for="run_id">${copy.run}</label>
<p id="run_id-hint" class="hint">${copy.hint22}</p>
<input id="run_id" name="run_id" class="code-input" aria-describedby="run_id-hint" required minlength="22" maxlength="26" spellcheck="false" autocapitalize="off">
<label for="destination">${copy.destination}</label>
<p id="destination-hint" class="hint">${copy.hint22}</p>
<input id="destination" name="destination" class="code-input" aria-describedby="destination-hint" required minlength="22" maxlength="26" spellcheck="false" autocapitalize="off">
<label for="challenge">${copy.challenge}</label>
<p id="challenge-hint" class="hint">${copy.hint43}</p>
<input id="challenge" name="challenge" type="password" class="code-input" aria-describedby="challenge-hint" required minlength="43" maxlength="47" autocomplete="off" spellcheck="false">
<div><button disabled>${copy.read}</button></div></form>
<noscript>${lang === "bg" ? "Еднократният прочит изисква JavaScript." : "One-time reading requires JavaScript."}</noscript>`;
    return { title: copy.title, message: copy[messageKey], content: content || `<a class="recovery" href="/?lang=${lang}">${copy.home}</a>` };
  };
  return page({ lang, state, view, script: READ_SCRIPT });
}

export function createMailboxHandler({ origin = MAILBOX_ORIGIN, key, now = Date.now, mailbox = createMailbox({ now }) } = {}) {
  const browser = browserForms(origin, now, "__Host-bgow-mailbox-session");
  return async (request, response) => {
    let lang = "bg";
    let api = false;
    let csrf;
    try {
      const route = browser.route(request);
      lang = route.lang;
      api = route.path.startsWith("/api/");
      if (api && request.method === "POST") {
        machineAuthorized(request, key);
        const input = await readJson(request);
        if (route.path === "/api/notice") return sendJson(response, 202, mailbox.enqueue(input));
        if (!exactKeys(input, BINDING_FIELDS) || !validBinding(input)) throw new HttpError(422);
        if (route.path === "/api/receipt") return sendJson(response, 200, mailbox.receipt(input));
        if (route.path === "/api/challenge") return sendJson(response, 201, mailbox.issue(input));
      }
      if (route.path === "/" && request.method === "GET") {
        csrf = browser.csrf(browser.open(request, response));
        return send(response, 200, render(lang, "empty", csrf), "text/html", VIEW_CSP);
      }
      if (route.path === "/read" && request.method === "POST") {
        browser.checkOrigin(request);
        const { csrf: submitted, challenge, ...binding } = await readForm(request);
        browser.verify(request, submitted);
        csrf = submitted;
        if (!exactKeys(binding, BINDING_FIELDS)) throw new HttpError(422);
        return send(response, 200, render(lang, "populated", undefined, mailbox.read(binding, challenge)), "text/html", VIEW_CSP);
      }
      throw new HttpError(404);
    } catch (error) {
      const { status, state } = viewError(error);
      if (api) return sendJson(response, status, { error: state });
      const messageKey = status === 403 && !csrf ? "sessionExpired" : state;
      return send(response, status, render(lang, state, csrf, undefined, messageKey), "text/html", VIEW_CSP);
    }
  };
}
