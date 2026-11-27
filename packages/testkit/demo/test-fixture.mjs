import assert from "node:assert/strict";
import { createServer } from "node:http";
import { canonicalize } from "../onboarding/oracle/evaluator/jcs.mjs";
import { opaque } from "./http.mjs";
import { createMailbox, createMailboxHandler, READ_ACTION, SINK, TEMPLATE } from "./mailbox.mjs";
import { createPaymentDemo, createPaymentHandler } from "./payment.mjs";

const START = Date.parse("2026-08-20T09:00:00Z");

export async function subject(t, app, options = {}) {
  let time = START;
  const now = () => time;
  const key = opaque(32);
  const store = app === "mailbox" ? createMailbox({ now, ...options }) : createPaymentDemo({ now });
  let handler;
  const server = createServer((request, response) => handler(request, response));
  await new Promise((resolve, reject) => server.listen(0, "127.0.0.1", resolve).once("error", reject));
  t.after(() => new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())));
  const origin = `http://127.0.0.1:${server.address().port}`;
  handler = app === "mailbox"
    ? createMailboxHandler({ origin, key, now, mailbox: store })
    : createPaymentHandler({ origin, now, demo: store });

  return {
    origin, now, store,
    advance(ms) { time += ms; },
    get(path) { return fetch(origin + path); },
    machine(path, input, headers = {}) {
      return fetch(origin + path, {
        method: "POST",
        headers: { authorization: `Bearer ${key}`, "content-type": "application/json", ...headers },
        body: typeof input === "string" ? input : canonicalize(input),
      });
    },
    async browser(lang = "en") {
      const response = await fetch(`${origin}/?lang=${lang}`);
      const cookie = response.headers.get("set-cookie").split(";")[0];
      const csrf = (await response.text()).match(/name="csrf" value="([^"]+)"/)[1];
      return {
        csrf, cookie,
        post(path, input, headers = {}) {
          return fetch(`${origin}${path}?lang=${lang}`, {
            method: "POST", body: new URLSearchParams({ csrf, ...input }), headers: { origin, cookie, ...headers },
          });
        },
        postJson(path, input) {
          return fetch(`${origin}${path}?lang=${lang}`, {
            method: "POST", body: canonicalize(input),
            headers: { origin, cookie, "x-csrf-token": csrf, "content-type": "application/json" },
          });
        },
      };
    },
  };
}

export function noticeInput(now) {
  return {
    contract_id: "CTR-015", profile: SINK, run_id: opaque(16), destination: opaque(16),
    template_id: TEMPLATE, committed_at: new Date(now).toISOString(), queued_at: new Date(now).toISOString(),
  };
}

export async function delivered(app) {
  const input = noticeInput(app.now());
  const response = await app.machine("/api/notice", input);
  assert.equal(response.status, 202);
  assert.deepEqual(await response.json(), { state: "QUEUED", attempts: 0 });
  app.store.tick();
  await new Promise(setImmediate);
  const binding = { run_id: input.run_id, destination: input.destination, read_action: READ_ACTION };
  const receipt = await app.machine("/api/receipt", binding);
  assert.equal(receipt.status, 200);
  assert.deepEqual(await receipt.json(), { state: "DELIVERED", attempts: 1 });
  const issued = await app.machine("/api/challenge", binding);
  assert.equal(issued.status, 201);
  assert.equal(issued.headers.get("cache-control"), "no-store");
  assert.equal(issued.headers.get("location"), null);
  const { challenge, expires_at } = await issued.json();
  assert.match(challenge, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(Buffer.from(challenge, "base64url").length, 32);
  assert.equal(Date.parse(expires_at) - app.now(), 300_000);
  return { ...binding, challenge };
}
