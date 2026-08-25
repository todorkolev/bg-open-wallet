import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  ACTIVE_CHANNELS,
  ReferenceVerifierApplication,
  RESULT_STATES,
  type StoredStateSnapshot,
  type VerifierEntropy,
} from "../src/application.ts";
import { AXE_CORE_PIN, assertExactAxePin, verifyRootAxePin } from "../src/axe-pin.ts";
import { REGISTERED_USE_CASES, REGISTERED_USE_CASE_IDS } from "../src/profile.ts";
import { renderAssisted, renderHome, renderTypedResult } from "../src/render.ts";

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
      purpose: "Вход в изолирана синтетична електронна услуга",
      disclosureLabels: Object.freeze(["Фамилно име", "Собствено име", "Синтетичен административен номер"]),
      controller: "Синтетичен администратор на услугата за вход — тест",
      recipient: "Синтетична услуга за вход — тест",
    }),
    en: Object.freeze({
      purpose: "Sign in to an isolated synthetic e-government service",
      disclosureLabels: Object.freeze(["Family name", "Given name", "Synthetic administrative number"]),
      controller: "Synthetic controller for the login service — test",
      recipient: "Synthetic login service — test",
    }),
  }),
  "RP-SYN-AGE-CHECK": Object.freeze({
    bg: Object.freeze({
      purpose: "Проверка само дали лицето е навършило 18 години",
      disclosureLabels: Object.freeze(["Навършени 18 години — да или не"]),
      controller: "Синтетичен администратор на проверката за възраст — тест",
      recipient: "Синтетичен терминал за проверка на възраст — тест",
    }),
    en: Object.freeze({
      purpose: "Verify only whether the person is at least 18 years old",
      disclosureLabels: Object.freeze(["Over 18 — yes or no"]),
      controller: "Synthetic controller for the proof-of-age check — test",
      recipient: "Synthetic proof-of-age terminal — test",
    }),
  }),
});
const DISABLED_CHANNELS = Object.freeze([
  "BROWSER_DC_API", "COMBINED_PRESENTATION", "INTERMEDIARY", "ZKP", "REPRESENTATION",
  "PAYMENT_SCA", "CROSS_DEVICE", "REMOTE_MDOC", "NFC", "WIFI_AWARE", "BLE_L2CAP",
  "REVERSE_RETRIEVAL", "SERVER_RETRIEVAL", "UNREVIEWED_CHANNEL",
]);
const EXPECTED_STORED_STATE_FIELDS = Object.freeze({
  activeRequests: ["expiresAt", "policyDigest", "requestId", "useCaseId"],
  assistedReferences: ["expiresAt", "reference", "runScope", "useCaseId"],
  replayDigests: ["digest", "expiresAt"],
});

class CountingEntropy implements VerifierEntropy {
  calls = 0;
  opaque(): string {
    this.calls += 1;
    return `opaque-${this.calls.toString().padStart(16, "0")}`;
  }
}

function fixture() {
  let now = Date.parse("2026-08-24T12:00:00Z");
  const entropy = new CountingEntropy();
  const application = new ReferenceVerifierApplication(entropy, () => now);
  return { application, entropy, advance(milliseconds: number) { now += milliseconds; } };
}

function inventory(snapshot: StoredStateSnapshot) {
  return Object.fromEntries(Object.entries(snapshot).map(([store, rows]) => [
    store,
    [...new Set((rows as readonly Record<string, unknown>[]).flatMap((row) => Object.keys(row)))].sort(),
  ]));
}

function startAge(application: ReferenceVerifierApplication) {
  return application.start({
    useCaseId: "RP-SYN-AGE-CHECK",
    channel: "PROXIMITY_ISO_18013_5",
    requestedClaims: ["age_over_18"],
  });
}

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
    }
  }
  for (const state of EXPECTED_RESULT_STATES) {
    assert.ok(renderTypedResult(state, "bg").includes(`Типизиран резултат: ${state}`));
    assert.ok(renderTypedResult(state, "en").includes(`Typed result: ${state}`));
  }
});

test("AC1 stored-state inventory is an exact allowlist with no raw response result or stable subject identifier", () => {
  const subject = fixture();
  const active = startAge(subject.application);
  subject.application.issueAssistedReference("RP-SYN-EGOV-LOGIN", "run-unit0001");
  subject.application.acceptMinimizedResult({
    requestId: active.requestId,
    state: "VALID",
    findingCodes: [],
    claims: { age_over_18: true },
  });
  const stillActive = startAge(subject.application);
  const snapshot = subject.application.storedStateSnapshot();
  assert.deepEqual(Object.keys(snapshot).sort(), Object.keys(EXPECTED_STORED_STATE_FIELDS).sort());
  assert.deepEqual(inventory(snapshot), EXPECTED_STORED_STATE_FIELDS);
  const serialized = JSON.stringify(snapshot).toLowerCase();
  for (const forbidden of [
    "rawresponse", "raw_response", "resultstate", "result_state", "claims", "birth_date", "exact_age",
    "subject_id", "wallet_id", "credential_id", "account_id", "device_id", "cross_session",
  ]) assert.equal(serialized.includes(forbidden), false, `stored state contains ${forbidden}`);
  const second = startAge(subject.application);
  assert.notEqual(active.requestId, second.requestId);
  assert.notEqual(stillActive.requestId, second.requestId);
});

test("AC1 result privacy allowlist and non-success claim guards reject", () => {
  const subject = fixture();
  const rawDisclosure = startAge(subject.application);
  assert.throws(() => subject.application.acceptMinimizedResult({
    requestId: rawDisclosure.requestId,
    state: "VALID",
    findingCodes: [],
    claims: { age_over_18: true, birth_date: "2000-01-01" },
  }), /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  const falsePredicate = startAge(subject.application);
  assert.throws(() => subject.application.acceptMinimizedResult({
    requestId: falsePredicate.requestId,
    state: "VALID",
    findingCodes: [],
    claims: { age_over_18: false },
  }), /AGE_RESULT_NOT_TRUE_REJECTED/);
  const warning = startAge(subject.application);
  assert.throws(() => subject.application.acceptMinimizedResult({
    requestId: warning.requestId,
    state: "INDETERMINATE",
    findingCodes: ["STALE"],
    claims: { age_over_18: true },
  }), /NON_SUCCESS_CLAIMS_REJECTED/);
});

test("AC3 assisted route is one-time decline-originated and equivalent for both literal fixtures", () => {
  const subject = fixture();
  for (const useCaseId of EXPECTED_USE_CASE_IDS) {
    const reference = subject.application.issueAssistedReference(useCaseId, "run-assisted01");
    const useCase = subject.application.assistedUseCase(reference.reference);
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
    assert.equal(subject.application.completeAssisted(reference.reference), "TEST_ONLY_ALTERNATIVE_COMPLETED");
    assert.throws(() => subject.application.completeAssisted(reference.reference), /ASSISTED_REFERENCE_GONE/);
  }
  const serialized = JSON.stringify(subject.application.storedStateSnapshot()).toLowerCase();
  for (const forbidden of ["wallet", "credential", "identity", "subject"]) assert.equal(serialized.includes(forbidden), false);
});

test("AC4 disabled channels reject before entropy request or state", () => {
  const subject = fixture();
  assert.deepEqual(ACTIVE_CHANNELS, EXPECTED_CHANNELS);
  for (const channel of DISABLED_CHANNELS) {
    assert.throws(() => subject.application.start({
      useCaseId: "RP-SYN-EGOV-LOGIN",
      channel,
      requestedClaims: [...EXPECTED_CLAIMS["RP-SYN-EGOV-LOGIN"]],
    }), /UNSUPPORTED_CHANNEL_BEFORE_REQUEST_OR_STATE/);
  }
  assert.equal(subject.entropy.calls, 0);
  assert.deepEqual(subject.application.storedStateSnapshot(), {
    activeRequests: [], assistedReferences: [], replayDigests: [],
  });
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

test("AC4 expiry cancellation malformed and replay state transitions fail closed", () => {
  const expired = fixture();
  const expiredRequest = startAge(expired.application);
  expired.advance(300_000);
  assert.throws(() => expired.application.acceptMinimizedResult({
    requestId: expiredRequest.requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true },
  }), /REQUEST_EXPIRED/);
  assert.deepEqual(expired.application.storedStateSnapshot().activeRequests, []);

  const cancelled = fixture();
  const cancelledRequest = startAge(cancelled.application);
  cancelled.application.cancel(cancelledRequest.requestId);
  assert.throws(() => cancelled.application.acceptMinimizedResult({
    requestId: cancelledRequest.requestId, state: "VALID", findingCodes: [], claims: { age_over_18: true },
  }), /REQUEST_NOT_FOUND_OR_REPLAYED/);

  const malformed = fixture();
  assert.throws(() => malformed.application.start({
    useCaseId: "RP-SYN-AGE-CHECK", channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"], extra: true,
  } as never), /REQUEST_SHAPE_REJECTED/);
  assert.equal(malformed.entropy.calls, 0);

  const replay = fixture();
  const request = startAge(replay.application);
  const result = { requestId: request.requestId, state: "VALID" as const, findingCodes: [], claims: { age_over_18: true } };
  replay.application.acceptMinimizedResult(result);
  assert.throws(() => replay.application.acceptMinimizedResult(result), /REQUEST_NOT_FOUND_OR_REPLAYED/);
});
