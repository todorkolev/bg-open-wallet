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
  if (response.status !== 200 || (await response.json()).runId !== runId) {
    await response.body?.cancel().catch(() => {});
    throw new Error("External verifier rejected the configured run or token.");
  }
}

export function portalHttp(name, upstream, root = repositoryRoot) {
  const host = portalHosts[name];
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
    for (const key of ["content-type", "cookie", "x-csrf-token", "origin"]) {
      const value = incoming.get(key);
      if (value !== null) forwarded.set(key, value);
    }
    forwarded.set("x-forwarded-host", host);
    forwarded.set("x-forwarded-proto", "https");
    const response = await fetch(upstream + url.pathname + url.search, {
      method, body, headers: forwarded, redirect: "manual", signal: AbortSignal.timeout(8_000),
    });
    return { status: response.status, headers: Object.fromEntries(response.headers), body: Buffer.from(await response.arrayBuffer()) };
  };
}
