import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { canonicalize } from "../onboarding/oracle/evaluator/jcs.mjs";

const STYLE = `
:root { color-scheme: light; font: 100%/1.6 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #15243b; background: #f5f7fc; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 54rem; padding: 1.25rem 1rem 2rem; }
header, main { border-radius: 1rem; padding: clamp(1.05rem, 3vw, 1.6rem); margin-bottom: 1rem; }
header { background: #13264a; color: #fff; border: 1px solid #0d1b36; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: .6rem 1rem; }
main { background: #fff; border: 1px solid #cbd5e6; box-shadow: 0 8px 24px rgba(19, 38, 74, .06); }
h1, h2 { line-height: 1.2; margin-block: 0 .75rem; letter-spacing: -.02em; }
header h1 { font-size: clamp(1.35rem, 3.8vw, 1.85rem); margin: 0; color: #fff; }
nav { display: flex; gap: .5rem; flex-wrap: wrap; }
header a { display: inline-flex; align-items: center; min-height: 2.5rem; padding: .25rem .85rem; border-radius: 999px; border: 1px solid #6b8cc7; background: #1e3a6d; color: #fff; text-decoration: none; font-weight: 600; }
header a:hover { background: #2c4f8e; }
header [aria-current="page"] { background: #e0eafd; color: #13264a; border-color: #e0eafd; font-weight: 750; }
a { color: #234477; text-underline-offset: .18em; }
main > p[role="status"] { padding: .7rem .95rem; border-radius: .7rem; background: #dce8ff; color: #132b52; border: 1px solid #b8cff8; font-weight: 600; margin-top: 0; }
main[data-state="refused"] > p[role="status"], main[data-state="error"] > p[role="status"], main[data-state="expired"] > p[role="status"] { background: #fde8e8; color: #7f1d1d; border-color: #f5bcbc; }
main[data-state="populated"] > p[role="status"] { background: #d8f0e7; color: #123e33; border-color: #9ed7c2; }
.hint { margin: .25rem 0 .4rem; font-size: .9rem; color: #455470; }
.code-input { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; letter-spacing: .02em; }
.start-row { display: flex; flex-wrap: wrap; align-items: center; gap: .6rem; margin-top: .45rem; }
.start-row button { margin-block: 0; }
.notice-banner { margin-top: .85rem; padding: .7rem .95rem; border-radius: .7rem; background: #fff7e6; color: #5c3a00; border: 1px solid #e6c68a; font-weight: 550; }
noscript { display: block; margin-top: .85rem; padding: .7rem .95rem; border-radius: .7rem; background: #fde8e8; color: #7f1d1d; border: 1px solid #f5bcbc; font-weight: 600; }
label, dt { display: block; font-weight: 650; margin-top: .75rem; color: #15243b; }
dd { margin-inline-start: 0; overflow-wrap: anywhere; }
input, select, button { box-sizing: border-box; max-width: 100%; font: inherit; min-height: 2.75rem; padding: .5rem .85rem; border: 1px solid #657591; border-radius: .55rem; }
input, select { background: #fff; color: #15243b; }
input { width: 28rem; }
button { margin-block: .75rem .25rem; color: #fff; background: #234477; border-color: #234477; font-weight: 650; cursor: pointer; }
button:hover:not(:disabled) { background: #1b355f; border-color: #1b355f; }
button.danger { background: #fff; color: #7f1d1d; border-color: #991b1b; }
button.danger:hover:not(:disabled) { background: #fde8e8; border-color: #7f1d1d; }
button:disabled { background: #e4eaf5; color: #455470; border-color: #cbd5e6; cursor: default; }
.actions { display: flex; flex-wrap: wrap; gap: .55rem; }
.key-facts, .results { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .75rem 1.4rem; margin-block: .85rem; }
.key-facts { padding: 1rem; background: #f8fafe; border: 1px solid #cbd5e6; border-radius: .8rem; }
.key-facts dt, .results dt { margin: 0; font-size: .88rem; color: #455470; }
.key-facts dd { font-size: 1.08rem; font-weight: 650; color: #15243b; }
.results { grid-template-columns: repeat(3, minmax(0, 1fr)); padding: .9rem 0; border-block: 1px solid #cbd5e6; }
.results > div { padding: .7rem .85rem; background: #f8fafe; border: 1px solid #cbd5e6; border-radius: .75rem; }
.results dd { margin-top: .35rem; font-weight: 650; display: inline-block; padding: .16rem .6rem; border-radius: 999px; background: #edf1f8; color: #15243b; }
.results dd[data-outcome="VALID"], .results dd[data-outcome="ACK"], .results dd[data-outcome="SETTLED"] { background: #d8f0e7; color: #123e33; }
.results dd[data-outcome="REFUSED"], .results dd[data-outcome="CANCELLED"], .results dd[data-outcome="OUTAGE"], .results dd[data-outcome="DECLINED"] { background: #fde8e8; color: #7f1d1d; }
details { margin-top: 1rem; padding: .65rem .9rem; background: #f8fafe; border: 1px solid #cbd5e6; border-radius: .75rem; }
@media (max-width: 33rem) { .key-facts, .results { grid-template-columns: 1fr; } }
:focus-visible { outline: .2rem solid #1d6fa5; outline-offset: .2rem; }
summary { cursor: pointer; font-weight: 650; color: #234477; }
.recovery { display: inline-flex; align-items: center; min-height: 2.75rem; padding: 0 .95rem; margin-top: .5rem;
  border: 1px solid #234477; border-radius: .6rem; background: #fff; color: #234477; font-weight: 650; text-decoration: none; }
.recovery:hover { background: #dce8ff; color: #132b52; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #edf1f8; color: #15243b; padding: .85rem; border-radius: .6rem; }
fieldset { border: 1px solid #cbd5e6; border-radius: .85rem; padding: .9rem 1.05rem; margin: 1rem 0; background: #f8fafe; }
legend { font-weight: 700; color: #13264a; padding-inline: .35rem; }
`;

const CSP = [
  "default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'",
  "form-action 'self'", `style-src 'sha256-${createHash("sha256").update(STYLE).digest("base64")}'`,
];
const SESSION_TTL = 15 * 60_000;

export class HttpError extends Error {
  constructor(status) {
    super(`HTTP ${status}`);
    this.status = status;
  }
}

export const sha256 = (value) => createHash("sha256").update(value).digest("hex");
export const opaque = (bytes) => randomBytes(bytes).toString("base64url");
export const isOpaque = (value, bytes) => {
  if (typeof value !== "string" || value.length !== Math.ceil(bytes * 4 / 3)) return false;
  const decoded = Buffer.from(value, "base64url");
  return decoded.length === bytes && decoded.toString("base64url") === value;
};

export function exactKeys(value, keys) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function equal(left, right) {
  return typeof left === "string" && typeof right === "string"
    && timingSafeEqual(Buffer.from(sha256(left), "hex"), Buffer.from(sha256(right), "hex"));
}

export function target(request, authority) {
  if (request.headers.host !== authority) throw new HttpError(421);
  if (request.url === "/favicon.ico") throw new HttpError(404);
  const match = /^(\/[a-z/-]*)(?:\?lang=(bg|en))?$/.exec(request.url ?? "");
  if (!match) throw new HttpError(400);
  return { path: match[1], lang: match[2] ?? "bg" };
}

export function scriptDigest(script) {
  return `'sha256-${createHash("sha256").update(script).digest("base64")}'`;
}

export function send(response, status, body, type = "text/html", additions = []) {
  response.writeHead(status, {
    "Content-Type": `${type}; charset=utf-8`,
    "Content-Security-Policy": [...CSP, ...additions].join("; "),
    "Cache-Control": "no-store",
    "Referrer-Policy": "strict-origin",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
  response.end(body);
}

export const sendJson = (response, status, value) => send(response, status, JSON.stringify(value), "application/json");

export async function readBody(request, type) {
  if (request.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== type) throw new HttpError(415);
  const chunks = [];
  let size = 0;
  // Keep the socket alive long enough to send a generic 413 on an oversized body.
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > 4096) {
      request.resume();
      throw new HttpError(413);
    }
    chunks.push(chunk);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
  } catch {
    throw new HttpError(400);
  }
}

export async function readJson(request) {
  const body = await readBody(request, "application/json");
  try {
    const value = JSON.parse(body);
    // Canonical wire input rejects ambiguous duplicate members and lossy numbers.
    if (canonicalize(value) === body) return value;
  } catch {
    // Return only the boundary error, including when parsing fails.
  }
  throw new HttpError(400);
}

export async function readForm(request) {
  const fields = [...new URLSearchParams(await readBody(request, "application/x-www-form-urlencoded"))];
  const form = Object.fromEntries(fields);
  if (Object.keys(form).length !== fields.length) throw new HttpError(400);
  return form;
}

export function machineAuthorized(request, key) {
  if (!key || request.headers.origin !== undefined || request.headers["sec-fetch-site"] !== undefined
      || !equal(request.headers.authorization, `Bearer ${key}`)) throw new HttpError(403);
}

export function browserForms(origin, now, cookieName) {
  const config = new URL(origin);
  if (config.origin !== origin) throw new TypeError("Configure an exact demo origin.");
  const { host } = config;
  const key = randomBytes(32);
  const sign = (value) => createHmac("sha256", key).update(value).digest("base64url");

  function session(request) {
    const matches = (request.headers.cookie ?? "")
      .split(";")
      .map((part) => part.trim())
      .filter((part) => part.startsWith(`${cookieName}=`));
    if (matches.length !== 1) return;
    const token = matches[0].slice(cookieName.length + 1);
    const match = /^([A-Za-z0-9_-]{43})\.(\d{1,15})\.([A-Za-z0-9_-]{43})$/.exec(token);
    if (!match) return;
    const [, id, expires, signature] = match;
    if (now() < Number(expires) && equal(signature, sign(`${id}.${expires}`))) return token;
  }

  return {
    route(request) { return target(request, host); },
    open(request, response) {
      const existing = session(request);
      if (existing) return existing;
      const value = `${opaque(32)}.${now() + SESSION_TTL}`;
      const token = `${value}.${sign(value)}`;
      response.setHeader("Set-Cookie", `${cookieName}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict`);
      return token;
    },
    checkOrigin(request) {
      if (request.headers.origin !== origin || ![undefined, "same-origin"].includes(request.headers["sec-fetch-site"])) {
        throw new HttpError(403);
      }
    },
    verify(request, csrf) {
      const token = session(request);
      if (!token || !equal(csrf, sign(`form:${token}`))) throw new HttpError(403);
      return sha256(token);
    },
    csrf(token) { return sign(`form:${token}`); },
  };
}

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
}

export const hidden = (name, value) => `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`;

const LOCALE_SCRIPT = `
function swapLanguage() {
  const current = document.querySelector("main");
  const template = document.querySelector("#alternate");
  const replacement = template.content.firstElementChild;
  for (const control of current.querySelectorAll("input:not([type=hidden]), select")) {
    const translated = replacement.querySelector("#" + CSS.escape(control.id));
    if (translated) {
      translated.value = control.value;
      if (control.type === "password") control.value = "";
    }
  }
  for (const detail of current.querySelectorAll("details[id]")) {
    const translated = replacement.querySelector("#" + CSS.escape(detail.id));
    if (translated) translated.open = detail.open;
  }
  current.replaceWith(replacement);
  template.content.replaceChildren(current);
  const lang = replacement.lang;
  document.documentElement.lang = lang;
  document.title = replacement.dataset.title;
  document.querySelector("h1").textContent = replacement.dataset.title;
  document.querySelector("nav").setAttribute("aria-label", lang === "bg" ? "Език" : "Language");
  for (const link of document.querySelectorAll("[data-locale]")) {
    if (link.lang === lang) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (location.pathname === "/") {
    history.replaceState(null, "", "/?lang=" + lang);
  }
  replacement.dispatchEvent(new Event("translated", { bubbles: true }));
}
document.querySelector("nav").addEventListener("click", (event) => {
  const link = event.target.closest("[data-locale]");
  if (!link) return;
  event.preventDefault();
  if (link.lang !== document.documentElement.lang && !document.querySelector("main").hasAttribute("aria-busy")) swapLanguage();
});
`;

export function page({ lang, state, view, script = "" }) {
  const other = lang === "bg" ? "en" : "bg";
  const main = (locale) => {
    const { title, message, content } = view(locale);
    return `<main lang="${locale}" data-title="${title}" data-state="${state}" tabindex="-1">
${message ? `<p role="status">${message}</p>` : ""}
${content}
</main>`;
  };
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${view(lang).title}</title><style>${STYLE}</style>
</head>
<body>
<header>
<h1>${view(lang).title}</h1>
<nav aria-label="${lang === "bg" ? "Език" : "Language"}">
<a href="/?lang=bg" lang="bg" data-locale${lang === "bg" ? ' aria-current="page"' : ""}>Български</a>
<a href="/?lang=en" lang="en" data-locale${lang === "en" ? ' aria-current="page"' : ""}>English</a>
</nav>
</header>
${main(lang)}
<template id="alternate">${main(other)}</template>
<script>${LOCALE_SCRIPT}</script>
${script ? `<script>${script}</script>` : ""}
</body></html>`;
}

export function viewCsp(...scripts) {
  return `script-src ${[LOCALE_SCRIPT, ...scripts].map(scriptDigest).join(" ")}`;
}

export function viewError(error) {
  const status = error instanceof HttpError ? error.status : 500;
  const state = status === 410 ? "expired" : [403, 409, 422].includes(status) ? "refused" : "error";
  return { status, state };
}
