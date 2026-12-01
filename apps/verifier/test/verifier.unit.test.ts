import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { PortalVerifierClient } from "../../../packages/rp-sdk/src/index.ts";
import { validateImmediateCreationResult, validateResultForRequest } from "../static/app.js";

const requestId = "B".repeat(43);
const age = { channel: "PROXIMITY_ISO_18013_5", requestedClaims: ["age_over_18"] };

test("AC4 disabled channels reject before entropy request or state", async () => {
  let starts = 0;
  const client = new PortalVerifierClient({
    async start() { starts++; throw new Error("transport called"); },
    async session() { throw new Error("unexpected session lookup"); },
    async takeResult() { throw new Error("unexpected result lookup"); },
    async cancel() { throw new Error("unexpected cancellation"); },
  });
  for (const channel of ["ZKP", "BROWSER_INTERMEDIARY", "PAYMENT_SCA"]) {
    await assert.rejects(client.start({ channel, requestedClaims: age.requestedClaims }), /UNSUPPORTED_ROUTE_BEFORE_REQUEST/);
  }
  assert.equal(starts, 0);
});

test("SDK rejects overdisclosure, a false age predicate and claims on non-success", async () => {
  let result: unknown;
  const client = new PortalVerifierClient({
    async start() { throw new Error("unexpected start"); },
    async session() { throw new Error("unexpected session lookup"); },
    async takeResult() { return result; },
    async cancel() { throw new Error("unexpected cancellation"); },
  });
  const valid = { requestId, state: "VALID", findingCodes: [] };
  result = { ...valid, claims: { age_over_18: true, birth_date: "2000-01-01" } };
  await assert.rejects(client.takeResult(requestId, age), /RESULT_PRIVACY_ALLOWLIST_REJECTED/);
  result = { ...valid, claims: { age_over_18: false } };
  await assert.rejects(client.takeResult(requestId, age), /BACKEND_PAYLOAD_REJECTED/);
  result = { ...valid, state: "INDETERMINATE", findingCodes: ["STALE"], claims: { age_over_18: true } };
  await assert.rejects(client.takeResult(requestId, age), /NON_SUCCESS_CLAIMS_REJECTED/);
});

test("Verifier portal UI declares plain-language BG/EN copy, disclosure metadata and exact claim allowlists for car rental and EU healthcare", () => {
  const script = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
  for (const required of [
    '"RP-SYN-CAR-RENTAL-MDL"',
    '"RP-SYN-EU-HEALTH-EHIC"',
    'mdl: "Наем на автомобил (Шофьорска книжка)"',
    'mdl: "Car rental (Driving licence)"',
    'ehic: "Здравно обслужване в ЕС (Европейска здравна карта)"',
    'ehic: "EU healthcare coverage (European Health Card)"',
    'mdl: "rp-syn-car-rental-mdl"',
    'ehic: "rp-syn-eu-health-ehic"',
    'mdl: new Set(["driving_privileges", "document_number", "expiry_date"])',
    'ehic: new Set(["personal_administrative_number", "document_number", "authentic_source", "ending_date"])',
    'driving_privileges: "Категории за управление"',
    'driving_privileges: "Driving categories"',
    'document_number: "Номер на документа"',
    'document_number: "Document number"',
    'expiry_date: "Валиден до"',
    'expiry_date: "Expiry date"',
    'authentic_source: "Осигурителна институция"',
    'authentic_source: "Competent institution"',
    'ending_date: "Срок на валидност"',
    'ending_date: "Valid until"',
    'UNSUPPORTED_ZKP: "Анонимната проверка за възраст не се поддържа."',
    'UNSUPPORTED_ZKP: "Anonymous age verification is not supported."',
  ]) {
    assert.ok(script.includes(required), `Missing portal UI entry: ${required}`);
  }
  assert.doesNotMatch(script, /mdl:\s*"[^"]*\bmDL\b/);
  assert.doesNotMatch(script, /ehic:\s*"[^"]*\bEHIC\b/);
  assert.ok(!script.includes("localStorage") && !script.includes("sessionStorage") && !script.includes("innerHTML"));
  assert.ok(script.includes("validateImmediateCreationResult(value, useCaseId)"));
});

test("Verifier portal validates immediate non-PENDING creation responses fail-closed", () => {
  const pidUseCase = "RP-SYN-EGOV-LOGIN";
  const ageUseCase = "RP-SYN-DEMO-MEMBERSHIP-B";

  // Legitimate immediate terminal failure responses are accepted.
  assert.equal(validateImmediateCreationResult({ state: "RP_REVOKED" }, pidUseCase), true);
  assert.equal(validateImmediateCreationResult({ state: "UNSUPPORTED", findingCodes: ["UNSUPPORTED_ZKP"] }, ageUseCase), true);
  assert.equal(validateImmediateCreationResult({ state: "INVALID", claims: {} }, pidUseCase), true);

  // Immediate VALID or ZKP age proof on creation must always be rejected.
  assert.equal(validateImmediateCreationResult({
    requestId,
    state: "VALID",
    claims: { family_name: "Test", given_name: "User", personal_administrative_number: "123" },
  }, pidUseCase), false);
  assert.equal(validateImmediateCreationResult({
    requestId,
    state: "INDETERMINATE",
    age_at_least_18: true,
    profile_id: "bg.openwallet.zkp.age-over-18.mdoc",
    profile_version: 1,
    findings: {
      proof_cryptography: "VALID",
      holder_binding: "EXPERIMENTAL_NOT_APPROVED",
      status: "NOT_EVALUATED_SYNTHETIC_ONLY",
      overall: "NON_PRODUCTION",
    },
  }, ageUseCase), false);

  // Malformed immediate responses (leaked claims, unexpected findings, unknown state, non-string requestId) are rejected.
  assert.equal(validateImmediateCreationResult({ state: "RP_REVOKED", claims: { family_name: "Leak" } }, pidUseCase), false);
  assert.equal(validateImmediateCreationResult({ state: "INVALID", findings: { injected: "x" } }, pidUseCase), false);
  assert.equal(validateImmediateCreationResult({ state: "UNKNOWN_STATE" }, pidUseCase), false);
  assert.equal(validateImmediateCreationResult({ state: "RP_REVOKED", requestId: 123 as any }, pidUseCase), false);
  assert.equal(validateImmediateCreationResult(null, pidUseCase), false);

  // Regular validateResultForRequest rejects VALID without a non-empty string requestId.
  assert.equal(validateResultForRequest({
    state: "VALID",
    claims: { family_name: "Test", given_name: "User", personal_administrative_number: "123" },
  }, { requestId: undefined, useCaseId: pidUseCase }), false);
});

test("Verifier portal satisfies focus contrast, bounded fetch timeouts, focus recovery and Bulgarian EGN/LNCH copy", () => {
  const script = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");
  const style = readFileSync(new URL("../static/style.css", import.meta.url), "utf8");

  // F-03: header focus outline contrast against --navy (#13264a)
  assert.match(style, /header\s+:focus-visible\s*\{[^}]*outline-color:\s*(#93c5fd|#ffffff|#fff)\b/i);

  // F-04: bounded fetch timeout combined with page-lifecycle AbortController in api()
  assert.ok(script.includes("const FETCH_TIMEOUT_MS = 15_000;"));
  assert.ok(script.includes("let pageController = new AbortController();"));
  assert.ok(script.includes("const signals = [pageController.signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)];"));
  assert.ok(script.includes("AbortSignal.any(signals)"));
  assert.ok(script.includes("pageController.abort();"));

  // F-07: busy is cleared before cancel/focus recovery and cancel fallback restores focus to #start
  assert.match(script, /const pending = active;\s*busy = false;\s*if \(pending\) \{\s*await cancel\(pending, "terminal"\);\s*\} else \{\s*showControls\(\);\s*setMessage\(undefined, "unavailable"\);\s*\$\("start"\)\.focus\(\);\s*\}/);
  assert.match(script, /\} else \{\s*finish\(\);\s*setMessage\(undefined, "unavailable"\);\s*\$\("start"\)\.focus\(\);\s*\}/);

  // F-09: Bulgarian disclosure labels match ЕГН / ЛНЧ consistently
  assert.ok(script.includes('"Фамилно име, собствено име и ЕГН / ЛНЧ"'));
  assert.ok(script.includes('"Номер на здравната карта, осигурителна институция, ЕГН / ЛНЧ и срок на валидност"'));
  assert.ok(!script.includes("личен административен номер"));
  assert.ok(!script.includes("личен идентификатор"));
});
