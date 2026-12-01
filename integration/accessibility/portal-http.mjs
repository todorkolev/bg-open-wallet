import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { repositoryRoot } from "./portal-fixtures.mjs";

export const portalHosts = {
  verifier: "verifier.bg-open-wallet.test",
  selfcare: "selfcare.bg-open-wallet.test",
};
export const selfcarePages = ["/", "/status", "/recovery", "/notices", "/support", "/rights"];
const assets = new Map([["/index.html", "text/html"], ["/app.js", "text/javascript"], ["/style.css", "text/css"]]);

export async function verifyPortalBackend({ backend, runId, token }, signal) {
  const response = await fetch(backend + "/v1/presentations/ready", {
    headers: { authorization: "Bearer " + token, "x-bgow-run": runId },
    redirect: "error",
    signal: AbortSignal.any([signal, AbortSignal.timeout(8_000)]),
  });
  if (response.status !== 200) {
    await response.body?.cancel().catch(() => {});
    throw new Error("External verifier rejected the configured run or token.");
  }
  const body = await readBoundedBytes(response, 65_536);
  const parsed = JSON.parse(body.toString("utf8"));
  if (parsed?.runId !== runId) {
    throw new Error("External verifier rejected the configured run or token.");
  }
}

const portalCookies = {
  verifier: "__Host-bgow-verifier",
  selfcare: "__Host-bgow-selfcare",
};
const MAX_UPSTREAM_BODY_BYTES = 1_048_576;

async function readBoundedBytes(response, limit) {
  if (!response.body) {
    const buffer = Buffer.from(await response.arrayBuffer());
    if (buffer.length > limit) throw new Error("UPSTREAM_RESPONSE_TOO_LARGE");
    return buffer;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel().catch(() => {});
        throw new Error("UPSTREAM_RESPONSE_TOO_LARGE");
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks, total);
  } finally {
    reader.releaseLock();
  }
}

export function portalHttp(name, upstream, root = repositoryRoot) {
  const host = portalHosts[name];
  const expectedCookie = portalCookies[name];
  const component = name === "verifier" ? name : "selfcare-portal";
  const pages = name === "verifier" ? ["/"] : selfcarePages;
  const headers = {
    "cache-control": "no-store, private", "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff", "x-frame-options": "DENY",
    "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  };
  return async (path, method, incoming, body) => {
    const url = new URL(path, "https://" + host);
    const asset = pages.includes(url.pathname) ? "/index.html" : url.pathname;
    if (assets.has(asset) && method === "GET") {
      return {
        status: 200, headers: { ...headers, "content-type": assets.get(asset) + "; charset=utf-8" },
        body: await readFile(join(root, "apps", component, "static", asset)),
      };
    }
    const route = name === "selfcare" ? /^\/(?:api|auth)\/selfcare\// : /^\/(?:api|auth)\/portal\//;
    if (!route.test(url.pathname)) return { status: 404, headers, body: "" };
    const forwarded = new Headers();
    for (const key of ["content-type", "x-csrf-token", "origin"]) {
      const value = incoming.get(key);
      if (value !== null) forwarded.set(key, value);
    }
    const rawCookie = incoming.get("cookie");
    if (rawCookie !== null && expectedCookie) {
      const matching = rawCookie.split(";").map((part) => part.trim()).filter((part) => part.startsWith(expectedCookie + "="));
      if (matching.length > 0) forwarded.set("cookie", matching.join("; "));
    }
    forwarded.set("x-forwarded-host", host);
    forwarded.set("x-forwarded-proto", "https");
    const response = await fetch(upstream + url.pathname + url.search, {
      method, body, headers: forwarded, redirect: "manual", signal: AbortSignal.timeout(8_000),
    });
    const responseBody = await readBoundedBytes(response, MAX_UPSTREAM_BODY_BYTES);
    const responseHeaders = Object.fromEntries(response.headers);
    const setCookies = response.headers.getSetCookie?.() ?? [];
    if (setCookies.length > 1) {
      responseHeaders["set-cookie"] = setCookies;
    } else if (setCookies.length === 1) {
      responseHeaders["set-cookie"] = setCookies[0];
    } else {
      delete responseHeaders["set-cookie"];
    }
    delete responseHeaders["content-encoding"];
    delete responseHeaders["transfer-encoding"];
    delete responseHeaders["content-length"];
    responseHeaders["content-length"] = String(responseBody.length);
    return { status: response.status, headers: responseHeaders, body: responseBody };
  };
}
