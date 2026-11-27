import assert from "node:assert/strict";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { MODULES, moduleConfig, type Module, type Role } from "../src/profile.ts";
import { renderPage } from "../src/render.ts";
import { AUDIT_EVENT, DIGEST, EPOCH, HOP_ID, POPULATED, STAMP, claims, command, csrf, harness, jwt } from "./support.ts";

const fixtures = [
  ["audit", ["AUDITOR"]],
  ["rp-registrar", ["REGISTRAR", "MAKER"]],
  ["provider-registrar", ["REGISTRAR", "CHECKER"]],
  ["incident", ["CHECKER"]],
  ["approval", ["KEY_CUSTODIAN"]],
  ["approval", ["MAKER"]],
] as const satisfies readonly (readonly [Module, readonly Role[]])[];

test("operator receipts localize refusals and unknown reasons in both languages", () => {
  for (const [locale, refused, fallback, submit] of [
    ["bg", "Нямате разрешение за това действие.", "Подробности за резултата липсват.", "Изпрати за одобрение"],
    ["en", "You are not authorized to perform this action.", "No further details are available.", "Submit for approval"],
  ] as const) {
    const render = (reason: string) => renderPage({
      config: moduleConfig("approval"), locale, state: "populated",
      session: { csrf: "fixture", roles: ["MAKER"], remaining: 60 },
      receipt: { state: "FAILED", reason },
    });
    assert.ok(render("ACTION_REFUSED").includes(refused));
    assert.ok(render("ACTION_REFUSED").includes(`<button type="submit">${submit}</button>`));
    const unknown = render("UNRECOGNIZED_RECEIPT_REASON");
    assert.ok(unknown.includes(fallback));
    assert.doesNotMatch(unknown, /UNRECOGNIZED_RECEIPT_REASON/);
  }
});

for (const [id, roles] of fixtures) {
  test(`Keycloak signs in ${roles.join("+")} to ${id} with an isolated module cookie`, async t => {
    const app = await harness(id, POPULATED[id]);
    t.after(app.close);
    const { response, cookie } = await app.login(roles);
    assert.equal(response.status, 303, response.text);
    const session = response.headers["set-cookie"]!.at(-1)!;
    assert.match(session, /Path=\/; HttpOnly; Secure; SameSite=Strict/);
    assert.doesNotMatch(session, /Domain=/i);
    assert.ok(Number(/Max-Age=(\d+)/.exec(session)![1]) <= 900);
    assert.equal(response.headers.location, `${app.config.path}?lang=en`);
    const view = await app.data(cookie!);
    assert.equal(view.status, 200, view.text);
    assert.equal(app.state.checkedReads, 1);
    for (const other of Object.keys(MODULES).filter(other => other !== id) as Module[]) {
      const foreign = moduleConfig(other);
      assert.doesNotMatch(view.text, new RegExp(foreign.path));
      assert.equal((await app.call(foreign.path, { cookie })).status, 404);
      assert.equal((await app.call(app.config.path, { cookie, host: new URL(foreign.origin).host })).status, 404);
    }
  });
}

test("AUDITOR filters payload-free events and receives 403 on every module write verb", async t => {
  const app = await harness("audit", POPULATED.audit);
  t.after(app.close);
  const { cookie } = await app.login(["AUDITOR"]);
  const allowed = await app.call(`${app.config.path}?lang=en&event=ACCESS_CHECKED&outcome=ALLOWED`, { cookie });
  assert.equal(allowed.status, 200);
  assert.match(allowed.text, new RegExp(HOP_ID));
  assert.match(allowed.text, new RegExp(STAMP));
  for (const canary of [AUDIT_EVENT.subject, AUDIT_EVENT.payload, AUDIT_EVENT.globalId]) {
    assert.ok(!allowed.text.includes(canary));
  }
  const empty = await app.call(`${app.config.path}?lang=en&outcome=REFUSED`, { cookie });
  assert.equal(empty.status, 200);
  assert.match(empty.text, /No records to display/);
  for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
    const refused = await app.call(`${app.config.path}/actions`, { cookie, method, accept: "application/json" });
    assert.equal(refused.status, 403);
    assert.deepEqual(JSON.parse(refused.text), { error: "AUDITOR_WRITE_DENIED" });
  }
  assert.equal(app.state.posts.length, 0);
  app.state.rows = { events: [{ ...AUDIT_EVENT, hopId: AUDIT_EVENT.subject }] };
  assert.equal((await app.data(cookie!)).status, 503);
});

test("cookie replay by foreign name or renamed value, bearer replay and wrong-audience claims all fail", async t => {
  const audit = await harness("audit");
  const incident = await harness("incident");
  t.after(audit.close);
  t.after(incident.close);
  const { cookie } = await audit.login(["AUDITOR"]);
  const bad = await incident.call(incident.config.path, { cookie, accept: "application/json" });
  assert.equal(bad.status, 403);
  assert.match(bad.text, /MODULE_BINDING_REJECTED/);
  const renamed = await incident.call(incident.config.path, { cookie: cookie!.replace(audit.config.cookie, incident.config.cookie) });
  assert.equal(renamed.status, 401);
  const token = jwt(claims("audit", ["AUDITOR"]));
  assert.equal((await incident.call(incident.config.path, { authorization: `Bearer ${token}` })).status, 403);
  incident.state.tokenPatch = { aud: audit.config.audience, azp: audit.config.audience };
  const { response } = await incident.login(["MAKER"]);
  assert.equal(response.status, 403);
  assert.match(response.text, /MODULE_BINDING_REJECTED/);
  assert.equal(incident.state.checkedReads, 0);
});

const sample = claims("incident", ["MAKER"]);
for (const [reason, patch] of [
  ["MFA_MISSING", { operator_mfa: undefined }],
  ["MFA_FAILED", { operator_mfa: { ...sample.operator_mfa, result: "FAILED" } }],
  ["MFA_FAILED", { acr: "password" }],
  ["MFA_EXPIRED", { operator_mfa: { ...sample.operator_mfa, expires_at: EPOCH } }],
  ["MFA_STALE", { auth_time: EPOCH - 301, operator_mfa: { ...sample.operator_mfa, verified_at: EPOCH - 301 } }],
  ["MFA_BINDING_REJECTED", { operator_mfa: claims("approval", ["MAKER"]).operator_mfa }],
] as const) {
  test(`signed Keycloak response refuses ${reason} before reading or mutating backend data`, async t => {
    const app = await harness("incident");
    t.after(app.close);
    app.state.tokenPatch = patch;
    const { response, cookie } = await app.login(["MAKER"]);
    assert.equal(response.status, 403);
    assert.match(response.text, new RegExp(reason));
    assert.equal(cookie, undefined);
    assert.equal(app.state.checkedReads, 0);
    assert.equal(app.state.posts.length, 0);
  });
}

test("callback requires state and nonce, valid signature and one-use authorization", async t => {
  const app = await harness("approval");
  t.after(app.close);
  const login = await app.start();
  const bad = await app.finish(login, ["MAKER"], "mismatched-state");
  assert.equal(bad.response.status, 401);
  app.state.idPatch = { nonce: "foreign" };
  assert.equal((await app.finish(login, ["MAKER"])).response.status, 401);
  app.state.idPatch = {};
  assert.equal((await app.finish(login, ["MAKER"])).response.status, 401);
  app.state.corruptSignature = true;
  assert.match((await app.login(["MAKER"])).response.text, /TOKEN_REFUSED/);
  app.state.corruptSignature = false;
  app.state.tokenPatch = { jti: "fixed-synthetic-token-id" };
  assert.equal((await app.login(["MAKER"])).response.status, 303);
  assert.match((await app.login(["MAKER"])).response.text, /TOKEN_REPLAYED/);
});

test("refuses mismatched and conflicting canonical roles before any backend call", async t => {
  const app = await harness("rp-registrar");
  t.after(app.close);
  for (const roles of [["AUDITOR"], ["MAKER"], ["REGISTRAR"], ["REGISTRAR", "MAKER", "CHECKER"]] as const) {
    const { response } = await app.login(roles);
    assert.equal(response.status, 403);
    assert.match(response.text, /ROLE_REFUSED/);
  }
  assert.equal(app.state.checkedReads, 0);
});

test("CSRF, origin, logout, MFA expiry and teardown purge access and send no-store/CSP", async t => {
  const app = await harness("incident", POPULATED.incident);
  t.after(app.close);
  const { cookie } = await app.login(["MAKER"]);
  const before = await app.data(cookie!);
  assert.match(before.text, /INC-DEMO/);
  for (const [body, origin, error] of [
    [command("bad", "TRIAGE", "INC-DEMO", 1), app.config.origin, "CSRF_REFUSED"],
    [command(csrf(before.text), "TRIAGE", "INC-DEMO", 1), "https://foreign.test", "ORIGIN_REFUSED"],
  ]) assert.match((await app.apply(cookie!, body, origin)).text, new RegExp(error));
  assert.equal(app.state.posts.length, 0);
  assert.equal(before.headers["cache-control"], "no-store");
  assert.equal(before.headers["referrer-policy"], "no-referrer");
  assert.match(String(before.headers["content-security-policy"]), /default-src 'none'.*form-action 'self'.*frame-ancestors 'none'/);
  assert.doesNotMatch(String(before.headers["content-security-policy"]), /unsafe/);
  for (const path of [`${app.config.path}/style.css`, `${app.config.path}/session.js`]) {
    assert.equal((await app.call(path)).headers["cache-control"], "no-store");
  }
  const logoutPath = `${app.config.path}/logout?lang=en`;
  const bad = await app.call(logoutPath, { cookie, method: "POST", origin: app.config.origin, body: "csrf=invalid" });
  assert.equal(bad.status, 403);
  const logout = await app.call(logoutPath, { cookie, method: "POST", origin: app.config.origin,
    body: new URLSearchParams({ csrf: csrf(before.text) }).toString() });
  assert.equal(logout.status, 200);
  assert.match(logout.headers["set-cookie"]![0], /Max-Age=0/);
  assert.doesNotMatch(logout.text + (await app.data(cookie!)).text, /INC-DEMO/);
  const next = await app.login(["MAKER"]);
  app.clock.now += 240;
  const expired = await app.data(next.cookie!);
  assert.equal(expired.status, 401);
  assert.match(expired.text, /MFA_EXPIRED/);
  assert.doesNotMatch(expired.text, /INC-DEMO/);
  const last = await app.login(["MAKER"]);
  app.teardown();
  assert.equal((await app.data(last.cookie!)).status, 503);
  assert.equal(app.state.checkedReads, 1);
  const script = await readFile(new URL("../src/session.js", import.meta.url), "utf8");
  assert.match(script, /pagehide.*replaceChildren/);
  assert.doesNotMatch(script + before.text, /localStorage|sessionStorage|analytics|https:\/\//i);
});

test("RP proposals stay pending until a distinct checker commits, with verifier projection reflected", async t => {
  const app = await harness("rp-registrar");
  t.after(app.close);
  const maker = (await app.login(["MAKER", "REGISTRAR"])).cookie!;
  const checker = (await app.login(["CHECKER", "REGISTRAR"])).cookie!;
  let pending = "";
  let version = 0;
  let status = "REGISTERED";
  const makersKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const checkersKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const exactCommand = (action: string, version: number) => ({ action, version, reference: "RP-DEMO", scope: app.config.scope });
  function approval(action: string, version: number, side: "MAKER" | "CHECKER") {
    const header = encode({ alg: "ES256", kid: side });
    const payload = encode({ ...exactCommand(action, version), side });
    const signingInput = `${header}.${payload}`;
    const signature = sign("sha256", Buffer.from(signingInput), {
      key: side === "MAKER" ? makersKey.privateKey : checkersKey.privateKey, dsaEncoding: "ieee-p1363",
    });
    return `${signingInput}.${signature.toString("base64url")}`;
  }
  function checkApproval(token: unknown, side: "MAKER" | "CHECKER", action: string) {
    const [header, payload, signature] = String(token).split(".");
    return payload === encode({ ...exactCommand(action, version), side }) && verify("sha256", Buffer.from(`${header}.${payload}`), {
      key: side === "MAKER" ? makersKey.publicKey : checkersKey.publicKey, dsaEncoding: "ieee-p1363",
    }, Buffer.from(signature, "base64url"));
  }
  app.state.post = (input, roles) => {
    if (input.version !== version) return Response.json({ reason: "STALE_VERSION" }, { status: 409 });
    if (roles.includes("MAKER")) {
      if (!checkApproval(input.approval, "MAKER", String(input.action))) {
        return Response.json({ reason: "INVALID_APPROVAL" }, { status: 403 });
      }
      pending = String(input.action);
      return Response.json({ state: "PENDING", reference: "CHANGE-RP" }, { status: 202 });
    }
    if (pending === "") return Response.json({ reason: "APPROVAL_REQUIRED" }, { status: 403 });
    if (!checkApproval(input.approval, "CHECKER", pending)) return Response.json({ reason: "INVALID_APPROVAL" }, { status: 403 });
    status = pending === "SUSPEND_RP" ? "SUSPENDED" : "REGISTERED";
    app.state.rows = { relyingParties: [{ reference: "RP-DEMO", version: ++version, status,
      admission: status === "SUSPENDED" ? "RP_REVOKED" : "ADMITTED" }], changes: [] };
    pending = "";
    return Response.json({ state: "COMMITTED", reference: "CHANGE-RP", auditReference: HOP_ID });
  };
  const makerCsrf = csrf((await app.data(maker)).text);
  const checkerCsrf = csrf((await app.data(checker)).text);
  assert.equal((await app.apply(maker, command(makerCsrf, "APPROVE_CHANGE", "CHANGE-RP", version))).status, 403);
  for (const action of ["REGISTER_RP", "SUSPEND_RP", "REINSTATE_RP"]) {
    const makerJws = approval(action, version, "MAKER");
    const request = await app.apply(maker, command(makerCsrf, action, "RP-DEMO", version, { approval: makerJws }));
    assert.equal(request.status, 202);
    assert.match(request.text, /class="state pending"/);
    const substitution = await app.apply(checker, command(checkerCsrf, "APPROVE_CHANGE", "CHANGE-RP", version, { approval: makerJws }));
    assert.equal(substitution.status, 409);
    assert.match(substitution.text, /The approval is invalid/);
    const checkerJws = approval(action, version, "CHECKER");
    const result = await app.apply(checker, command(checkerCsrf, "APPROVE_CHANGE", "CHANGE-RP", version, { approval: checkerJws }));
    assert.equal(result.status, 200);
    assert.equal(app.state.posts.at(-1)?.approval, checkerJws);
    assert.match(result.text, /class="state committed"/);
    const view = await app.data(maker);
    assert.match(view.text, action === "SUSPEND_RP" ? /Suspended.*Admission revoked/s : /Registered.*Admitted/s);
  }
  const stale = await app.apply(checker, command(checkerCsrf, "APPROVE_CHANGE", "CHANGE-RP", 0));
  assert.equal(stale.status, 409);
  assert.match(stale.text, /The version is stale/);
});

test("provider registration and release-bound catalogue separate TS2 receipt, publication and trust", async t => {
  const app = await harness("provider-registrar", POPULATED["provider-registrar"]);
  t.after(app.close);
  const maker = (await app.login(["MAKER", "REGISTRAR"])).cookie!;
  const checker = (await app.login(["CHECKER", "REGISTRAR"])).cookie!;
  const view = await app.data(maker);
  const makerCsrf = csrf(view.text);
  assert.match(view.text, /Delivery receipt/);
  assert.match(view.text, /Simulated publication/);
  assert.match(view.text, /Common catalogue/);
  assert.match(view.text, /Unqualified/);
  assert.match(view.text, new RegExp(DIGEST));
  app.state.post = input => input.category === "QEAA" ? Response.json({ reason: "CATEGORY_NOT_ELIGIBLE" }, { status: 409 })
    : input.action === "APPROVE_CHANGE" ? Response.json({ state: "COMMITTED", reference: "PROVIDER-CHANGE",
      auditReference: HOP_ID, reason: "LOCAL_DISCOVERY_ONLY" })
    : Response.json({ state: "PENDING", reference: "PROVIDER-CHANGE" }, { status: 202 });
  assert.equal((await app.apply(maker, command(makerCsrf, "REGISTER_PROVIDER", "DEMO-ISSUER", 0, { category: "DEMO_ISSUER" }))).status, 202);
  const local = await app.apply(checker, command(csrf((await app.data(checker)).text), "APPROVE_CHANGE", "PROVIDER-CHANGE", 0));
  assert.match(local.text, /Local discovery only/);
  assert.match((await app.apply(maker, command(makerCsrf, "REGISTER_PROVIDER", "QEAA-DEMO", 0, { category: "QEAA" }))).text,
    /category is ineligible/);
  assert.equal((await app.apply(maker, command(makerCsrf, "PUBLISH_SNAPSHOT", "CAT-DEMO", 1,
    { digest: DIGEST, purpose: "CATALOGUE_UPDATE", expiresAt: STAMP }))).status, 202);
});

test("incident and governance represent pending, failures, committed receipts and ambiguous writes distinctly", async t => {
  for (const id of ["incident", "approval"] as const) {
    const app = await harness(id, POPULATED[id]);
    t.after(app.close);
    const maker = (await app.login(["MAKER"])).cookie!;
    const checker = (await app.login(["CHECKER"])).cookie!;
    const makerCsrf = csrf((await app.data(maker)).text);
    const checkerCsrf = csrf((await app.data(checker)).text);
    const action = id === "incident" ? "TRIAGE" : "REQUEST_RELEASE";
    const fields = id === "incident" ? {} : { digest: DIGEST, purpose: "SYNTHETIC_RELEASE", expiresAt: STAMP };
    assert.equal((await app.apply(maker, command(makerCsrf, action, "REQUEST-123", 1, fields))).status, 202);
    const approve = command(checkerCsrf, "APPROVE_CHANGE", "CHANGE-123", 1);
    app.state.outage = true;
    const outage = await app.apply(checker, approve);
    assert.equal(outage.status, 202);
    assert.match(outage.text, /outcome is unconfirmed/);
    assert.doesNotMatch(outage.text, /class="state committed"/);
    app.state.outage = false;
    for (const reason of ["AUTHORITY_REQUIRED", "SAME_PRINCIPAL", "SAME_KEY", "APPROVAL_REPLAYED", "BREAK_GLASS_EXPIRED"]) {
      app.state.post = () => Response.json({ reason }, { status: 409 });
      const refused = await app.apply(checker, approve);
      assert.equal(refused.status, 409);
      assert.match(refused.text, /class="state failed"/);
    }
    app.state.post = () => Response.json({ state: "COMMITTED", reference: "CHANGE-123" });
    assert.equal((await app.apply(checker, approve)).status, 202);
    app.state.post = () => Response.json({ state: "COMMITTED", reference: "CHANGE-123", auditReference: HOP_ID });
    assert.equal((await app.apply(maker, command(makerCsrf, action, "REQUEST-123", 1, fields))).status, 202);
    const committed = await app.apply(checker, approve);
    assert.equal(committed.status, 200);
    assert.match(committed.text, new RegExp(HOP_ID));
  }
});

for (const [id, roles] of fixtures.slice(0, 5) as readonly (readonly [Module, readonly Role[]])[]) {
  for (const locale of ["bg", "en"]) {
    test(`${id} renders landmarks, feedback and labelled controls in ${locale} for all five view states`, async t => {
      const app = await harness(id);
      t.after(app.close);
      const { cookie } = await app.login(roles, locale);
      const empty = await app.data(cookie!, locale);
      assert.match(empty.text, new RegExp(locale === "bg" ? "Няма записи" : "No records"));
      app.state.rows = POPULATED[id];
      const filled = await app.data(cookie!, locale);
      assert.match(filled.text, /scope="col"/);
      app.state.outage = true;
      const error = await app.data(cookie!, locale);
      assert.equal(error.status, 503);
      const refused = await app.call(`${app.config.path}?lang=${locale}`, { authorization: "Bearer foreign" });
      assert.equal(refused.status, 403);
      app.clock.now += 241;
      const expired = await app.data(cookie!, locale);
      assert.equal(expired.status, 401);
      for (const response of [empty, filled, error, refused, expired]) {
        assert.match(response.text, new RegExp(`<html lang="${locale}">`));
        assert.match(response.text, /<header>.*aria-label=.*<main id="main" tabindex="-1">.*<h1>/s);
        assert.match(response.text, /class="skip" href="#main"/);
        assert.match(response.text, /aria-live="(polite|assertive)"/);
        assert.doesNotMatch(response.text, /СИНТЕТИЧНИ ТЕСТОВЕ|SYNTHETIC TEST \/ NOT CERTIFIED/);
        assert.doesNotMatch(response.text, /Trust Mark|<script(?! src)/i);
        for (const label of response.text.matchAll(/<label for="([^"]+)">/g)) assert.ok(response.text.includes(`id="${label[1]}"`));
      }
    });
  }
}
