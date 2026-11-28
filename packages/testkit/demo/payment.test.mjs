import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { canonicalize } from "../onboarding/oracle/evaluator/jcs.mjs";
import { sha256 } from "./http.mjs";
import { createPaymentDemo, fixtureRequest, PROFILE, TRANSACTIONS } from "./payment.mjs";
import { subject } from "./test-fixture.mjs";

const ROOT = new URL("../../../", import.meta.url);
const API = new URL("upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/docs/technical-specifications/api/", ROOT);
const authorization = (html) => html.match(/id="authorized-payload" lang="en">([^<]+)/)[1]
  .replaceAll("&quot;", '"').replaceAll("&#39;", "'").replaceAll("&amp;", "&");
const field = (html, name) => html.match(new RegExp(`name="${name}" value="([^"]+)"`))[1];
const authorizedField = (html, id) => html.match(new RegExp(`id="${id}-outcome" data-outcome="([^"]+)"`))[1];

function assertOutcomes(html, wallet, psp, payment) {
  assert.deepEqual(["wallet", "psp", "payment"].map((id) => authorizedField(html, id)), [wallet, psp, payment]);
}

async function start(browser, type = "PAYMENT") {
  const response = await browser.post("/start", { profile: PROFILE, transaction_type: type });
  assert.equal(response.status, 201);
  const html = await response.text();
  return { html, common: { id: field(html, "id"), binding: field(html, "binding") } };
}

test("payment demo's four schema digests and type names match the local TS12 and CTR-033 pins", async () => {
  const contract = JSON.parse(await readFile(new URL("packages/contracts/payment-sca/v1/full/contract.schema.json", ROOT)));
  assert.deepEqual(Object.keys(TRANSACTIONS), contract.properties.request_sca_authorization.properties.transaction_type.enum);
  for (const [name, fixture] of Object.entries(TRANSACTIONS)) {
    const bytes = await readFile(new URL(`ts12-${fixture.type.replaceAll(":", "-")}-data-model.json`, API));
    assert.equal(sha256(bytes), fixture.schemaSha256, name);
    const schema = JSON.parse(bytes);
    const payload = fixtureRequest(name).payload;
    assert.ok(schema.required.every((property) => Object.hasOwn(payload, property)));
    assert.ok(Object.keys(payload).every((property) => Object.hasOwn(schema.properties, property)));
  }
});

test("visiting Mailbox on the same host preserves the Payment session", async (t) => {
  const payment = await subject(t, "payment");
  const mailbox = await subject(t, "mailbox");
  const jar = new Map();
  const store = (cookie) => jar.set(cookie.split("=")[0], cookie);
  const cookies = () => [...jar.values()].join("; ");
  const buyer = await payment.browser();
  store(buyer.cookie);
  const visit = await fetch(mailbox.origin + "/", { headers: { cookie: cookies() } });
  assert.equal(visit.status, 200);
  store(visit.headers.get("set-cookie").split(";")[0]);
  assert.equal(jar.size, 2);
  const response = await buyer.post("/start", { profile: PROFILE, transaction_type: "PAYMENT" }, { cookie: cookies() });
  assert.equal(response.status, 201);
});

for (const [type, metadata] of Object.entries(TRANSACTIONS)) {
  test(`${type} starts with the exact authorized payload and consistent binding`, async (t) => {
    const app = await subject(t, "payment");
    const browser = await app.browser();
    const { html, common } = await start(browser, type);
    const request = fixtureRequest(type, common.id);
    const encodedJson = authorization(html);
    const authorized = {
      type: metadata.type, payload: request.payload,
      credential_ids: ["synthetic-sca-attestation"], transaction_data_hashes_alg: ["sha-256"],
    };
    assert.equal(encodedJson, canonicalize(authorized));
    assert.equal(common.binding, sha256(Buffer.from(encodedJson).toString("base64url")));
    assertOutcomes(html, "PENDING", "PENDING", "NOT_STARTED");
    assert.doesNotMatch(html, /SYNTHETIC TEST \/ NOT CERTIFIED/);
  });

  test(`${type} refuses missing dynamic-linking data before allocating a transaction`, async (t) => {
    const app = await subject(t, "payment");
    const browser = await app.browser();
    const valid = fixtureRequest(type);
    for (const missing of Object.keys(valid.payload)) {
      const invalid = structuredClone(valid);
      delete invalid.payload[missing];
      const rejected = await browser.postJson("/start", invalid);
      assert.equal(rejected.status, 422, missing);
      assert.doesNotMatch(await rejected.text(), /authorized-payload|wallet-outcome/);
    }
    for (const wrong of [
      { ...valid, profile: "production" }, { ...valid, transaction_type: "UNSUPPORTED" },
      { ...valid, payload: { ...valid.payload, account_history: "real-data" } },
    ]) assert.equal((await browser.postJson("/start", wrong)).status, 422);
    assert.equal((await browser.postJson("/start", valid)).status, 201);
    assert.equal((await browser.postJson("/start", valid)).status, 409);
  });
}

test("wallet validity leaves acknowledgement pending and settlement untouched until two separate actions", async (t) => {
  const app = await subject(t, "payment");
  const browser = await app.browser();
  const { common } = await start(browser);
  const action = (stage, outcome, fields = {}) => browser.post("/outcome", { ...common, stage, outcome, ...fields });
  assert.equal((await action("payment", "SETTLED")).status, 409);
  assert.equal((await action("psp", "ACK")).status, 409);
  assert.equal((await action("wallet", "VALID", { binding: "changed" })).status, 422);
  const authentication = await action("wallet", "VALID");
  assert.equal(authentication.status, 200);
  assertOutcomes(await authentication.text(), "VALID", "PENDING", "NOT_STARTED");
  assert.equal((await action("wallet", "CANCELLED")).status, 409);
  assert.equal((await action("payment", "SETTLED")).status, 409);
  const acknowledged = await (await action("psp", "ACK")).text();
  assertOutcomes(acknowledged, "VALID", "ACK", "NOT_STARTED");
  assert.match(acknowledged, />Mark as settled<\/button>/);
  assert.match(acknowledged, />Отбележи като окончателно изпълнено<\/button>/);
  const settled = await (await action("payment", "SETTLED")).text();
  assertOutcomes(settled, "VALID", "ACK", "SETTLED");
  assert.match(settled, /data-outcome="SETTLED">Payment settled<\/dd>/);
  assert.match(settled, /data-outcome="SETTLED">Плащането е окончателно изпълнено<\/dd>/);
  assert.doesNotMatch(settled, /Mark as settled|Отбележи като окончателно изпълнено/);
  assert.equal((await action("payment", "DECLINED")).status, 409);
});

test("cancellation, wallet refusal, PSP outage, and payment decline are distinct outcomes", async (t) => {
  const app = await subject(t, "payment");
  const browser = await app.browser();
  for (const [wallet, psp, payment] of [
    ["CANCELLED", "PENDING", "NOT_STARTED"],
    ["REFUSED", "PENDING", "NOT_STARTED"],
    ["VALID", "OUTAGE", "NOT_STARTED"],
    ["VALID", "ACK", "DECLINED"],
  ]) {
    const { common } = await start(browser);
    const action = (stage, outcome) => browser.post("/outcome", { ...common, stage, outcome });
    let result = await action("wallet", wallet);
    if (psp !== "PENDING") result = await action("psp", psp);
    if (payment !== "NOT_STARTED") result = await action("payment", payment);
    assert.equal(result.status, 200);
    assertOutcomes(await result.text(), wallet, psp, payment);
    assert.equal((await action("payment", "SETTLED")).status, 409);
  }
});

test("non-payment requests never become settlement requests even after PSP acknowledgement", async (t) => {
  const app = await subject(t, "payment");
  const browser = await app.browser();
  for (const type of ["LOGIN_RISK_TRANSACTION", "ACCOUNT_ACCESS", "E_MANDATE"]) {
    const { common } = await start(browser, type);
    await browser.post("/outcome", { ...common, stage: "wallet", outcome: "VALID" });
    const ack = await browser.post("/outcome", { ...common, stage: "psp", outcome: "ACK" });
    const html = await ack.text();
    assertOutcomes(html, "VALID", "ACK", "NOT_STARTED");
    assert.match(html, /data-outcome="NOT_STARTED">No payment is made<\/dd>/);
    assert.match(html, /data-outcome="NOT_STARTED">Не се извършва плащане<\/dd>/);
    assert.equal((await browser.post("/outcome", { ...common, stage: "payment", outcome: "SETTLED" })).status, 409);
  }
});

test("expired payment sessions lose their payload and foreign browser sessions cannot act", async (t) => {
  const app = await subject(t, "payment");
  const browser = await app.browser();
  const other = await app.browser();
  const { common } = await start(browser);
  const input = { ...common, stage: "wallet", outcome: "VALID" };
  assert.equal((await other.post("/outcome", input)).status, 403);
  assert.equal((await browser.post("/outcome", input, { origin: "https://wrong.test" })).status, 403);
  app.advance(5 * 60_000);
  const expiry = await browser.post("/outcome", input);
  assert.equal(expiry.status, 410);
  assert.doesNotMatch(await expiry.text(), /authorized-payload|Synthetic Demo Merchant/);
  app.advance(10 * 60_000);
  const expiredSession = await browser.post("/outcome", input);
  assert.equal(expiredSession.status, 403);
  const html = await expiredSession.text();
  assert.match(html, /<a class="recovery" href="\/\?lang=bg">Към началната страница<\/a>/);
  assert.match(html, /<a class="recovery" href="\/\?lang=en">Return to the start page<\/a>/);
  assert.doesNotMatch(html, /<form|name="csrf"|authorized-payload|Synthetic Demo Merchant|Примерен търговец/);
});

test("one browser's payment quota leaves room for another and expires independently of receipts", async (t) => {
  const app = await subject(t, "payment");
  const first = await app.browser();
  const second = await app.browser();
  const { common } = await start(first);
  for (let index = 1; index < 8; index++) await start(first);
  const input = { profile: PROFILE, transaction_type: "PAYMENT" };
  assert.equal((await first.post("/start", input)).status, 429);
  assert.equal((await first.postJson("/start", fixtureRequest("PAYMENT"))).status, 429);
  await start(second);

  app.advance(5 * 60_000);
  assert.equal((await first.post("/outcome", { ...common, stage: "wallet", outcome: "VALID" })).status, 410);
  assert.equal((await first.postJson("/start", fixtureRequest("PAYMENT", common.id))).status, 409);
  await start(first);
});

test("payment source quota is shared across owners and ignores forwarding from direct clients", async (t) => {
  const app = await subject(t, "payment");
  const owners = await Promise.all(Array.from({ length: 9 }, () => app.browser()));
  const input = { profile: PROFILE, transaction_type: "PAYMENT" };
  for (const owner of owners.slice(0, 8)) {
    for (let index = 0; index < 8; index++) await start(owner);
  }
  assert.equal((await owners[8].post("/start", input, { "x-forwarded-for": "192.0.2.42" })).status, 429);
  assert.doesNotThrow(() => app.store.start(fixtureRequest("PAYMENT"), "independent-owner", "192.0.2.43"));
});

test("retained payment expiry receipts leave the full global active pool available", () => {
  let clock = 0;
  const demo = createPaymentDemo({ now: () => clock });
  const open = (index) => demo.start(fixtureRequest("PAYMENT"), `owner-${index}`, `source-${index}`);
  const first = open(0);
  for (let index = 1; index < 1024; index++) open(index);
  assert.throws(() => open(1024), { status: 503 });
  clock += 5 * 60_000;
  for (let index = 0; index < 1024; index++) open(index);
  assert.throws(() => open(1024), { status: 503 });
  assert.throws(() => demo.change(first, "owner-0"), { status: 410 });
});
