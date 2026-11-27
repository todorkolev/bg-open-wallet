import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { canonicalize } from "../onboarding/oracle/evaluator/jcs.mjs";

const STYLE = `
:root { color-scheme: light; font: 100%/1.6 system-ui, sans-serif; color: #152d2a; background: #f2f7f5; }
body { margin: 0 auto; max-width: 52rem; padding: 1.5rem; }
header, main { background: white; border: 1px solid #768b84; border-radius: .75rem; padding: clamp(1rem, 4vw, 2rem); margin-bottom: 1rem; }
h1, h2 { line-height: 1.2; margin-block: 0 .75rem; }
.banner { font-weight: 700; color: #234e46; }
nav { display: flex; gap: 1rem; flex-wrap: wrap; }
a { color: #005c4b; }
label, dt { display: block; font-weight: 700; margin-top: .75rem; }
dd { margin-inline-start: 0; overflow-wrap: anywhere; }
input, select, button { box-sizing: border-box; max-width: 100%; font: inherit; padding: .55rem .8rem; border: 1px solid #48665f; border-radius: .4rem; }
input { width: 28rem; }
button { margin-block: .75rem .25rem; color: white; background: #005747; cursor: pointer; }
button + button { margin-inline-start: .5rem; }
:focus-visible { outline: .2rem solid #a13e02; outline-offset: .2rem; }
summary { cursor: pointer; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #edf4f1; padding: .75rem; }
fieldset { border: 1px solid #768b84; margin: 1rem 0; }
legend { font-weight: 700; }
`;

const CSP = [
  "default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'",
  "form-action 'self'", `style-src 'sha256-${createHash("sha256").update(STYLE).digest("base64")}'`,
];
const COOKIE = "__Host-bgow-demo-form";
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
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
  response.end(body);
}

export const sendJson = (response, status, value) => send(response, status, JSON.stringify(value), "application/json");

export async function readBody(request, type) {
  if (request.headers["content-type"]?.split(";")[0].trim() !== type) throw new HttpError(415);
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

export function browserForms(origin, now) {
  const config = new URL(origin);
  if (config.origin !== origin) throw new TypeError("Configure an exact demo origin.");
  const { host } = config;
  const key = randomBytes(32);
  const sign = (value) => createHmac("sha256", key).update(value).digest("base64url");

  function session(request) {
    const token = request.headers.cookie?.split("; ").find((part) => part.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1);
    const match = /^([A-Za-z0-9_-]{43})\.(\d{13})\.([A-Za-z0-9_-]{43})$/.exec(token ?? "");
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
      response.setHeader("Set-Cookie", `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict`);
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

export function page({ lang, title, state, message, content = "", script = "" }) {
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title><style>${STYLE}</style>
</head>
<body>
<header>
<p class="banner" lang="en">SYNTHETIC TEST / NOT CERTIFIED</p>
<h1>${title}</h1>
<nav aria-label="${lang === "bg" ? "Език" : "Language"}">
<a href="/?lang=bg" lang="bg"${lang === "bg" ? ' aria-current="page"' : ""}>Български</a>
<a href="/?lang=en" lang="en"${lang === "en" ? ' aria-current="page"' : ""}>English</a>
</nav>
</header>
<main data-state="${state}" tabindex="-1">
<p role="status">${message}</p>
${content}
</main>
${script ? `<script>${script}</script>` : ""}
</body></html>`;
}

export function viewError(error) {
  const status = error instanceof HttpError ? error.status : 500;
  const state = status === 410 ? "expired" : [403, 409, 422].includes(status) ? "refused" : "error";
  return { status, state };
}
