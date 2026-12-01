import { requireRequestId, type PortalSession } from "./portal.ts";

const BROWSER_PROTOCOL = "openid4vp-v1-signed";
const INTERMEDIARY_ORIGIN = "https://egov-login.rp.bg-open-wallet.test";
const RP_ORIGIN = "https://membership.rp.bg-open-wallet.test";
const MEDIA_TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const MEDIA_QUOTED = String.raw`"(?:[\t\x20-\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t\x20-\x7e\x80-\xff])*"`;
const JAR_MEDIA_TYPE = new RegExp(
  `^application/oauth-authz-req\\+jwt(?:[ \t]*;[ \t]*${MEDIA_TOKEN}=(?:${MEDIA_TOKEN}|${MEDIA_QUOTED}))*[ \t]*$`, "i",
);
const MAX_BODY = 65_536;

export interface BrowserDigitalCredentials {
  get(options: Readonly<{
    digital: { requests: readonly [{ protocol: typeof BROWSER_PROTOCOL; data: { request: string } }] };
    mediation: "required";
    signal: AbortSignal;
  }>): Promise<unknown>;
}

/** Runs one browser-authorized forward. The browser sees ciphertext and the
 * result is delivered only through the final RP's protected verifier channel.
 */
export async function forwardBrowserPresentation(
  session: PortalSession,
  credentials: BrowserDigitalCredentials,
  terminate: (id: string) => Promise<void>,
  environment: { origin: string; fetch: typeof fetch; now?: () => number; signal?: AbortSignal } = {
    origin: globalThis.location?.origin ?? "", fetch: globalThis.fetch.bind(globalThis),
  },
): Promise<void> {
  requireRequestId(session.requestId);
  const requestPath = `/oid4vp/request/${session.requestId}`;
  if (session.channel !== "BROWSER_INTERMEDIARY" || environment.origin !== RP_ORIGIN ||
      session.engagement !== INTERMEDIARY_ORIGIN + requestPath) throw new Error("BROWSER_ORIGIN_MISMATCH");
  const remaining = Date.parse(session.expiresAt) - (environment.now ?? Date.now)();
  if (!Number.isFinite(remaining) || remaining <= 0 || remaining > 300_000) throw new Error("REQUEST_EXPIRED");
  const timeout = AbortSignal.timeout(Math.ceil(remaining));
  const signal = environment.signal === undefined ? timeout : AbortSignal.any([timeout, environment.signal]);
  const options: RequestInit = { signal, redirect: "error", cache: "no-store", credentials: "omit" };
  try {
    const request = await environment.fetch(session.engagement, options);
    const contentLengthHeader = request.headers.get("content-length");
    const length = contentLengthHeader === null ? null : Number(contentLengthHeader);
    if (!request.ok || !JAR_MEDIA_TYPE.test(request.headers.get("content-type") ?? "") ||
        (contentLengthHeader !== null &&
          (!/^\d+$/.test(contentLengthHeader.trim()) || !Number.isSafeInteger(length) || length! <= 0 || length! > MAX_BODY))) {
      void request.body?.cancel().catch(() => {});
      throw new Error("REQUEST_JAR_REJECTED");
    }
    const jar = await readBoundedAscii(request, MAX_BODY);
    if (jar.length === 0 || (length !== null && jar.length !== length) ||
        !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jar)) {
      throw new Error("REQUEST_JAR_REJECTED");
    }
    const credential = await credentials.get({
      digital: { requests: [{ protocol: BROWSER_PROTOCOL, data: { request: jar } }] },
      mediation: "required", signal,
    });
    const compact = encryptedReply(credential);
    const callback = `${INTERMEDIARY_ORIGIN}/oid4vp/browser-response/${session.requestId}`;
    const reply = await environment.fetch(callback, {
      ...options, method: "POST", body: new URLSearchParams({ response: compact }),
    });
    void reply.body?.cancel().catch(() => {});
    if (!reply.ok) throw new Error("BROWSER_FORWARD_REFUSED");
  } catch {
    try { await terminate(session.requestId); } catch { /* verifier expiry closes unreachable sessions */ }
    throw new Error("BROWSER_PRESENTATION_TERMINAL");
  }
}

function encryptedReply(value: unknown): string {
  if (typeof value !== "object" || value === null || !("protocol" in value) || value.protocol !== BROWSER_PROTOCOL ||
      !("data" in value) || typeof value.data !== "object" || value.data === null || !("response" in value.data) ||
      Object.keys(value.data).length !== 1 || typeof value.data.response !== "string" ||
      value.data.response.length > MAX_BODY - 9 ||
      !/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value.data.response)) {
    throw new Error("BROWSER_ENCRYPTED_RESPONSE_REQUIRED");
  }
  return value.data.response;
}

async function readBoundedAscii(response: Response, maxBytes: number): Promise<string> {
  if (response.body === null) {
    const text = await response.text();
    if (text.length > maxBytes) throw new Error("REQUEST_JAR_REJECTED");
    return text;
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxBytes) throw new Error("REQUEST_JAR_REJECTED");
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  } catch (failure) {
    void reader.cancel().catch(() => {});
    throw failure;
  } finally {
    reader.releaseLock();
  }
}
