import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  ACTIVE_CHANNELS,
  configuredVerifierApplication,
  ReferenceVerifierApplication,
  RESULT_STATES,
} from "../src/application.ts";
import { AXE_CORE_PIN, assertExactAxePin, verifyRootAxePin } from "../src/axe-pin.ts";
import { FULL_PROFILE, REGISTERED_USE_CASES, REGISTERED_USE_CASE_IDS } from "../src/profile.ts";
import { CLIENT_SCRIPT, renderAssisted, renderFailure, renderHome, renderTypedResult, renderWaiting } from "../src/render.ts";
import { FilePortalRequests } from "../src/session-store.ts";
import {
  AGE, AGE_PROOF, AGE_PROOF_DATA, AGE_PROOF_RESULT, BROWSER_ENGAGEMENT, ENGAGEMENT,
  fixture, LOGIN, MEMBERSHIP, REQUEST_ID, RUN_ID,
} from "./portal-fixture.ts";

const EXPECTED_USE_CASE_IDS = ["RP-SYN-EGOV-LOGIN", "RP-SYN-AGE-CHECK"] as const;
const EXPECTED_CHANNELS = ["ONLINE_OPENID4VP", "PROXIMITY_ISO_18013_5"] as const;
const EXPECTED_RESULT_STATES = ["VALID", "INVALID", "INDETERMINATE", "UNSUPPORTED"] as const;
const EXPECTED_CLAIMS = Object.freeze({
  "RP-SYN-EGOV-LOGIN": ["family_name", "given_name", "personal_administrative_number"],
  "RP-SYN-AGE-CHECK": ["age_over_18"],
});
const EXPECTED_PRESENTATION_TEXT = Object.freeze({
  "RP-SYN-EGOV-LOGIN": Object.freeze({
    bg: Object.freeze({
      purpose: "Вход в електронната услуга",
      disclosureLabels: Object.freeze(["Фамилно име", "Собствено име", "Синтетичен административен номер"]),
      controller: "Администратор на услугата за вход",
      recipient: "Електронна услуга за вход",
    }),
    en: Object.freeze({
      purpose: "Sign in to the e-government service",
      disclosureLabels: Object.freeze(["Family name", "Given name", "Synthetic administrative number"]),
      controller: "Sign-in service controller",
      recipient: "e-Government Sign-In Service",
    }),
  }),
  "RP-SYN-AGE-CHECK": Object.freeze({
    bg: Object.freeze({
      purpose: "Проверка само дали лицето е навършило 18 години",
      disclosureLabels: Object.freeze(["Навършени 18 години — да или не"]),
      controller: "Администратор на проверката за възраст",
      recipient: "Терминал за проверка на възраст",
    }),
    en: Object.freeze({
      purpose: "Verify only whether the person is at least 18 years old",
      disclosureLabels: Object.freeze(["Over 18 — yes or no"]),
      controller: "Proof-of-age check controller",
      recipient: "Proof-of-age terminal",
    }),
  }),
});
const DISABLED_CHANNELS = Object.freeze([
  "BROWSER_DC_API", "COMBINED_PRESENTATION", "INTERMEDIARY", "ZKP", "REPRESENTATION",
  "PAYMENT_SCA", "CROSS_DEVICE", "REMOTE_MDOC", "NFC", "WIFI_AWARE", "BLE_L2CAP",
  "REVERSE_RETRIEVAL", "SERVER_RETRIEVAL", "UNREVIEWED_CHANNEL",
]);
test("AC1 renders exact registered purposes disclosures and typed states accessibly", () => {
  assert.deepEqual(REGISTERED_USE_CASE_IDS, EXPECTED_USE_CASE_IDS);
  assert.deepEqual(ACTIVE_CHANNELS, EXPECTED_CHANNELS);
  assert.deepEqual(RESULT_STATES, EXPECTED_RESULT_STATES);
  for (const useCaseId of EXPECTED_USE_CASE_IDS) {
    const registered = REGISTERED_USE_CASES[useCaseId];
    assert.deepEqual(registered.requestedClaims, EXPECTED_CLAIMS[useCaseId]);
    for (const locale of ["bg", "en"] as const) {
      const expected = EXPECTED_PRESENTATION_TEXT[useCaseId][locale];
      assert.equal(registered[locale].purpose, expected.purpose);
      assert.deepEqual(registered[locale].disclosureLabels, expected.disclosureLabels);
      assert.equal(registered[locale].controller, expected.controller);
      assert.equal(registered[locale].recipient, expected.recipient);
      const html = renderHome(useCaseId, locale);
      assert.match(html, new RegExp(`html lang="${locale}"`));
      assert.ok(html.includes(expected.purpose));
      for (const label of expected.disclosureLabels) assert.ok(html.includes(label));
      assert.ok(html.includes(expected.controller));
      assert.ok(html.includes(expected.recipient));
      assert.match(html, /<main id="main">/);
      assert.match(html, /role="status" aria-live="polite"/);
      assert.doesNotMatch(html, /SYNTHETIC TEST|ONE_TIME_DELIVERY_DELETE|NOT_APPLICABLE_SYNTHETIC/);
      assert.equal(registered.lawfulBasis, "NOT_APPLICABLE_SYNTHETIC");
      assert.equal(registered.lawfulBasisSource, "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL");
    }
  }
  for (const state of EXPECTED_RESULT_STATES) {
    assert.ok(renderTypedResult({ requestId: REQUEST_ID, outcome: state, findingCodes: [] }, LOGIN.useCaseId, "bg").includes(`data-outcome="${state}"`));
    assert.ok(renderTypedResult({ requestId: REQUEST_ID, outcome: state, findingCodes: [] }, LOGIN.useCaseId, "en").includes(`data-outcome="${state}"`));
  }
});

test("persisted portal sessions retain only run-scoped correlation and survive a portal restart", async (t) => {
  const subject = fixture();
  t.after(subject.close);
  const completed = await subject.application.start(AGE);
  subject.respond({ requestId: REQUEST_ID, state: "VALID", findingCodes: [], claims: { age_over_18: true } });
  await subject.application.takeResult(completed.reference);
  const active = await subject.application.start(AGE);
  const directory = join(subject.directory, RUN_ID);
  const files = await readdir(directory);
  assert.equal(files.length, 1);
  assert.notEqual(files[0], active.reference);
  const stored = JSON.parse(await readFile(join(directory, files[0]), "utf8"));
  assert.deepEqual(Object.keys(stored).sort(), ["expiresAt", "requestId", "useCaseId"]);
  assert.notEqual(active.reference, REQUEST_ID);
  assert.notEqual(active.reference, completed.reference);
  const restarted = new ReferenceVerifierApplication({ backend: subject.backend, requestStore: new FilePortalRequests(subject.directory, RUN_ID) });
  assert.deepEqual(await restarted.waiting(active.reference, AGE.useCaseId), active);
  const otherRun = new ReferenceVerifierApplication({ backend: subject.backend, requestStore: new FilePortalRequests(subject.directory, "B".repeat(21) + "Q") });
  await assert.rejects(otherRun.waiting(active.reference, AGE.useCaseId), /REQUEST_NOT_FOUND/);
});

test("SDK rejects overdisclosure, a false age predicate and claims on non-success", async (t) => {
  const subject = fixture();
  t.after(subject.close);
  const started = await subject.application.start(AGE);
  subject.respond({ requestId: REQUEST_ID, state: "VALID", findingCodes: [], claims: { age_over_18: true, birth_date: "2000-01-01" } });
  await assert.rejects(subject.application.takeResult(started.reference), /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  subject.respond({ requestId: REQUEST_ID, state: "VALID", findingCodes: [], claims: { age_over_18: false } });
  await assert.rejects(subject.application.takeResult(started.reference), /BACKEND_PAYLOAD_REJECTED/);
  subject.respond({ requestId: REQUEST_ID, state: "INDETERMINATE", findingCodes: ["STALE"], claims: { age_over_18: true } });
  await assert.rejects(subject.application.takeResult(started.reference), /NON_SUCCESS_CLAIMS_REJECTED/);
});

test("waiting, error, expired and refused copy is localized with accessible headings and timers", () => {
  for (const [locale, waiting, error, expired, refused] of [
    ["bg", "Изчакваме портфейла", "Проверката не е достъпна", "Срокът на заявката изтече", "Заявката е отказана"],
    ["en", "Waiting for the wallet", "Verification is unavailable", "The request has expired", "The request was refused"],
  ] as const) {
    const waitingHtml = renderWaiting({ reference: REQUEST_ID, expiresAt: 300_000, engagement: ENGAGEMENT }, locale);
    assert.ok(waitingHtml.includes(waiting));
    assert.match(waitingHtml, /href="openid4vp:\/\/\?/);
    assert.match(waitingHtml, /id="qr-payload"/);
    assert.match(waitingHtml, /role="timer" aria-live="off">05:00/);
    for (const [code, status, heading] of [["BACKEND_UNAVAILABLE", 503, error], ["REQUEST_EXPIRED", 410, expired],
      ["RP_REVOKED", 403, refused], ["RESPONSE_REPLAY", 409, refused]] as const) {
      const html = renderFailure(code, status, locale);
      assert.ok(html.includes(heading) && html.includes(code));
      assert.match(html, /aria-labelledby="failure-heading"/);
    }
  }
  assert.doesNotMatch(CLIENT_SCRIPT, /SYNTHETIC_TEST_VALUE|\bVALID\b/);
});

test("AC3 assisted route is one-time decline-originated and equivalent for both literal fixtures", () => {
  const application = new ReferenceVerifierApplication();
  for (const useCaseId of EXPECTED_USE_CASE_IDS) {
    const reference = application.issueAssistedReference(useCaseId, "run-assisted01");
    const useCase = application.assistedUseCase(reference.reference);
    assert.equal(useCase.useCaseId, useCaseId);
    for (const locale of ["bg", "en"] as const) {
      const expected = EXPECTED_PRESENTATION_TEXT[useCaseId][locale];
      const home = renderHome(useCaseId, locale);
      const assisted = renderAssisted(useCaseId, reference.reference, locale);
      assert.ok(home.includes(expected.purpose) && assisted.includes(expected.purpose));
      for (const disclosure of expected.disclosureLabels) {
        assert.ok(home.includes(disclosure) && assisted.includes(disclosure));
      }
      assert.match(home, /id="decline"/);
      assert.match(assisted, /synthetic-assisted-web-v1/);
    }
    assert.equal(application.completeAssisted(reference.reference), "TEST_ONLY_ALTERNATIVE_COMPLETED");
    assert.throws(() => application.completeAssisted(reference.reference), /ASSISTED_REFERENCE_GONE/);
  }
  const serialized = JSON.stringify(application.storedAssistedReferences()).toLowerCase();
  for (const forbidden of ["wallet", "credential", "identity", "subject"]) assert.equal(serialized.includes(forbidden), false);
});

test("AC4 disabled channels reject before backend request or state", async (t) => {
  const subject = fixture();
  t.after(subject.close);
  assert.deepEqual(ACTIVE_CHANNELS, EXPECTED_CHANNELS);
  for (const channel of DISABLED_CHANNELS) {
    await assert.rejects(subject.application.start({
      useCaseId: "RP-SYN-EGOV-LOGIN",
      channel,
      requestedClaims: [...EXPECTED_CLAIMS["RP-SYN-EGOV-LOGIN"]],
    }), /UNSUPPORTED_CHANNEL_BEFORE_REQUEST_OR_STATE/);
  }
  assert.equal(subject.calls(), 0);
  assert.deepEqual(await readdir(join(subject.directory, RUN_ID)), []);
});

test("AC4 root axe declaration is exact and floating runtime or altered integrity rejects", async () => {
  const expectedPin = {
    version: "4.10.3",
    resolved: "file:/dependencies/web/npm/axe-core-4.10.3.tgz",
    integrity: "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==",
    dev: true,
    license: "MPL-2.0",
    engines: { node: ">=4" },
  };
  assert.deepEqual(AXE_CORE_PIN, expectedPin);
  assert.deepEqual(await verifyRootAxePin(), expectedPin);
  await assert.rejects(verifyRootAxePin("4.10.3"), /AXE_RUNTIME_SELECTION_REJECTED/);
  const manifest = JSON.parse(await readFile(new URL("../../../package.json", import.meta.url), "utf8"));
  const lock = JSON.parse(await readFile(new URL("../../../package-lock.json", import.meta.url), "utf8"));
  for (const floating of ["^4.10.3", "~4.10.3", ">=4.10.3", "latest", "*"]) {
    const candidate = structuredClone(manifest);
    candidate.devDependencies["axe-core"] = floating;
    assert.throws(() => assertExactAxePin(candidate, lock), /AXE_FLOATING_OR_MISMATCHED_SPEC_REJECTED/);
  }
  const runtime = structuredClone(manifest);
  runtime.dependencies = { "axe-core": "4.10.3" };
  assert.throws(() => assertExactAxePin(runtime, lock), /AXE_MANIFEST_RUNTIME_DEPENDENCY_REJECTED/);
  const altered = structuredClone(lock);
  altered.packages["node_modules/axe-core"].integrity = `sha512-${"A".repeat(88)}`;
  assert.throws(() => assertExactAxePin(manifest, altered), /AXE_LOCK_ENTRY_REJECTED/);
});

test("AC4 expiry, cancellation, malformed input and one-time portal delivery fail closed", async (t) => {
  let now = Date.now();
  const subject = fixture(() => now);
  t.after(subject.close);
  const expiring = await subject.application.start(AGE);
  now += 300_000;
  await assert.rejects(subject.application.takeResult(expiring.reference), /REQUEST_EXPIRED/);

  const cancellable = await subject.application.start(AGE);
  await subject.application.cancel(cancellable.reference);
  await assert.rejects(subject.application.takeResult(cancellable.reference), /REQUEST_NOT_FOUND/);

  await assert.rejects(subject.application.start({ ...AGE, extra: true }), /REQUEST_SHAPE_REJECTED/);
  assert.equal(subject.calls(), 2);

  const active = await subject.application.start(AGE);
  subject.respond({ requestId: REQUEST_ID, state: "VALID", findingCodes: [], claims: { age_over_18: true } });
  await subject.application.takeResult(active.reference);
  await assert.rejects(subject.application.takeResult(active.reference), /REQUEST_NOT_FOUND/);
});

test("FULL profile admits only the registered age and combined membership claims", async (t) => {
  const e2e = fixture();
  const full = fixture(Date.now, RUN_ID, FULL_PROFILE);
  t.after(e2e.close);
  t.after(full.close);
  assert.equal(configuredVerifierApplication({ BGOW_VERIFIER_PROFILE: FULL_PROFILE }).profile, FULL_PROFILE);
  assert.throws(() => configuredVerifierApplication({ BGOW_VERIFIER_PROFILE: "FULL" }), /BACKEND_CONFIGURATION_REJECTED/);
  for (const request of [AGE_PROOF, MEMBERSHIP]) {
    await assert.rejects(e2e.application.start(request), /UNREGISTERED_USE_CASE_REJECTED/);
    assert.throws(() => renderHome(request.useCaseId, "en"), /UNREGISTERED_USE_CASE_REJECTED/);
    await assert.rejects(full.application.start({ ...request, channel: LOGIN.channel }), /CHANNEL_DOWNGRADE_REJECTED/);
    await assert.rejects(full.application.start({ ...request, requestedClaims: [...request.requestedClaims, "birth_date"] }), /REQUEST_CLAIMS_REJECTED/);
  }
  await assert.rejects(full.application.start({ ...MEMBERSHIP, requestedClaims: ["member"] }), /REQUEST_CLAIMS_REJECTED/);
  await assert.rejects(full.application.start({ ...MEMBERSHIP, useCaseId: "RP-SYN-BROWSER-INTERMEDIARY" }), /UNREGISTERED_USE_CASE_REJECTED/);
  assert.equal(e2e.calls(), 0);
  assert.equal(full.calls(), 0);

  const waiting = await full.application.start(MEMBERSHIP);
  assert.deepEqual(full.starts, [{ channel: "BROWSER_INTERMEDIARY", requestedClaims: ["given_name", "member"] }]);
  assert.equal(waiting.engagement, "");
  assert.equal(waiting.browserSession?.engagement, BROWSER_ENGAGEMENT);
  assert.deepEqual(await full.application.waiting(waiting.reference, MEMBERSHIP.useCaseId), waiting);
  await assert.rejects(full.application.waiting(waiting.reference, AGE_PROOF.useCaseId), /RESULT_BINDING_REJECTED/);
  await full.application.cancel(waiting.reference);
});

test("the age proof stays INDETERMINATE and rejects acceptance and extra disclosure", async (t) => {
  const subject = fixture(Date.now, RUN_ID, FULL_PROFILE);
  t.after(subject.close);
  const started = await subject.application.start(AGE_PROOF);
  assert.deepEqual(subject.starts, [{ channel: "AGE_AT_LEAST_18_V1", requestedClaims: ["age_at_least_18"] }]);
  for (const [wire, expected] of [
    [{ ...AGE_PROOF_RESULT, state: "VALID" }, /AGE_PROOF_OUTCOME_REJECTED/],
    [{ requestId: REQUEST_ID, state: "VALID", findingCodes: [], claims: { age_at_least_18: true } }, /AGE_PROOF_OUTCOME_REJECTED/],
    [{ requestId: REQUEST_ID, state: "INDETERMINATE", findingCodes: [], claims: {} }, /AGE_PROOF_OUTCOME_REJECTED/],
    [{ ...AGE_PROOF_RESULT, birth_date: "2000-01-01" }, /RESULT_PRIVACY_ALLOWLIST_REJECTED/],
    [{ ...AGE_PROOF_RESULT, age_at_least_18: false }, /RESULT_PRIVACY_ALLOWLIST_REJECTED/],
    [{ ...AGE_PROOF_RESULT, findings: { ...AGE_PROOF_DATA.findings, holder_key: "stable" } }, /RESULT_PRIVACY_ALLOWLIST_REJECTED/],
    [{ ...AGE_PROOF_RESULT, findings: { ...AGE_PROOF_DATA.findings, overall: "APPROVED" } }, /RESULT_PRIVACY_ALLOWLIST_REJECTED/],
  ] as const) {
    subject.respond(wire);
    await assert.rejects(subject.application.takeResult(started.reference), expected);
  }
  subject.respond(AGE_PROOF_RESULT);
  const { result } = await subject.application.takeResult(started.reference);
  assert.equal(result.outcome, "INDETERMINATE");
  assert.deepEqual(result.ageProof, AGE_PROOF_DATA);
  assert.equal(Object.hasOwn(result, "claims"), false);
  assert.throws(() => renderTypedResult({ ...result, outcome: "VALID" }, AGE_PROOF.useCaseId, "en", FULL_PROFILE), /AGE_PROOF_OUTCOME_REJECTED/);
  for (const locale of ["bg", "en"] as const) {
    const html = renderTypedResult(result, AGE_PROOF.useCaseId, locale, FULL_PROFILE);
    assert.match(html, /data-outcome="INDETERMINATE"/);
    assert.equal((html.match(/<dt\b/g) ?? []).length, 5);
    assert.doesNotMatch(html, new RegExp(`result: VALID|резултат: VALID|AGE_PROOF_NON_PRODUCTION|profile_id|birth_date|holder_key|${REQUEST_ID}`));
  }
});
