import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { SelfCareApplication, type SelfCareAuthority } from "../src/application.ts";
import { AXE_CORE_PIN, assertExactAxePin, verifyRootAxePin } from "../src/axe-pin.ts";
import { ChallengeSessionStore, type SecurityEntropy } from "../src/challenge-session-store.ts";
import {
  HOLDER_LIFECYCLE_PROFILE,
  LABELS,
  NOTICE_PROFILE,
  RIGHTS_STATES,
  SCREEN_PATHS,
  SUPPORT_PROFILE,
  WEBAUTHN_PROFILE,
  WORKLOAD_AUTHORITY,
} from "../src/profile.ts";
import { authorizeRecovery, type ExternalRecoveryFactor, type RecoveryRequest } from "../src/recovery-policy.ts";
import { OpaqueReceiptStore, type ReceiptEntropy } from "../src/receipts.ts";
import { renderScreen, type ScreenRenderInput } from "../src/render.ts";
import { PurposeBoundRouter, type RouterEntropy } from "../src/router.ts";
import {
  VirtualAuthenticator,
  verifyWebAuthnAssertion,
  type CredentialResolver,
  type WebAuthnCredential,
} from "../src/webauthn.ts";

const EXPECTED_WEBAUTHN = Object.freeze({
  specification: "WEB_AUTHENTICATION_LEVEL_2_2021_04_08",
  rpId: "selfcare.bg-open-wallet.test",
  allowedOrigins: ["https://selfcare.bg-open-wallet.test"],
  userVerification: "REQUIRED",
  userVerificationRequirement: "required",
  discoverableCredential: "REQUIRED",
  attestation: "NONE_SYNTHETIC",
  attestationConveyance: "none",
  algorithm: "ES256",
  curve: "P-256",
  challengeEntropyBits: 256,
  challengeTtlMilliseconds: 300_000,
  sessionTtlMilliseconds: 900_000,
  accountFailureWindowMilliseconds: 900_000,
  maximumFailedAssertionsPerAccount: 5,
  sourceAttemptWindowMilliseconds: 900_000,
  maximumAttemptsPerSource: 20,
  lockoutMilliseconds: 1_800_000,
  accountEnumeration: "prohibited",
});
const EXPECTED_LIFECYCLE = Object.freeze({
  maximumOperationalWalletUnits: 1,
  replacement: "ONE_FOR_ONE_AFTER_TERMINAL_REVOCATION",
  minimumIndependentCredentials: 1,
  recommendedIndependentCredentials: 2,
  smsOrEmailOnlyRecovery: "PROHIBITED",
  privateKeyRestore: "PROHIBITED",
  lostUnitPrerequisite: "COMPLETE_UNIT_TERMINAL_WIA_KA_INVALID_OUTBOX_COMMIT",
  lostUnitOverlap: "PROHIBITED",
  terminalRevocation: "IRREVERSIBLE",
  activationKinds: ["INITIAL", "ORDINARY_REISSUANCE", "LOST_UNIT_REPLACEMENT"],
});
const FORBIDDEN_RECEIPT_SUBSTRINGS = [
  "credential", "history", "private", "pid", "egn", "reusable", "key", "secret",
] as const;

class CountingEntropy implements SecurityEntropy, ReceiptEntropy, RouterEntropy {
  calls: number[] = [];
  #counter = 0;
  bytes(length: number): Buffer {
    this.calls.push(length);
    this.#counter += 1;
    const value = Buffer.alloc(length);
    value.writeUInt32BE(this.#counter, Math.max(0, length - 4));
    return value;
  }
  opaque(bytes: number): string { return this.bytes(bytes).toString("base64url"); }
}

function clockFixture() {
  let now = Date.parse("2026-08-28T12:00:00Z");
  const entropy = new CountingEntropy();
  const store = new ChallengeSessionStore(entropy, () => now);
  return { entropy, store, advance(milliseconds: number) { now += milliseconds; } };
}

function resolver(accountReference: string, authenticator: VirtualAuthenticator): CredentialResolver {
  return Object.freeze({
    resolve(account: string, credentialId: string) {
      return account === accountReference && credentialId === authenticator.credential.credentialId
        ? authenticator.credential
        : undefined;
    },
  });
}

function authority(): SelfCareAuthority {
  return Object.freeze({
    listUnits() { return Object.freeze([{ unitReference: "u_T1hBTFdBTExFVF9VTklU", state: "OPERATIONAL" as const }]); },
    lifecycleAction() { return Object.freeze({ state: "PENDING" as const }); },
  });
}

function authenticatedApplication() {
  const account = "a_b3BhcXVlX2FjY291bnQ";
  const source = "source-unit";
  const authenticator = new VirtualAuthenticator();
  const application = new SelfCareApplication({ authority: authority(), resolver: resolver(account, authenticator) });
  const challenge = application.beginAuthentication(account, source).challenge;
  const session = application.completeAuthentication(account, source, authenticator.assertion(challenge));
  return { account, application, authenticator, session, source };
}

function combinations<T>(values: readonly T[]): T[][] {
  return Array.from({ length: 2 ** values.length }, (_, mask) =>
    values.filter((_, index) => (mask & (1 << index)) !== 0));
}

interface SensitiveRenderedValue {
  readonly label: string;
  readonly value: string;
}

const STRUCTURAL_LEAK_SIGNALS =
  /localStorage|sessionStorage|analytics|document\.referrer|referrerState|account(?:Exists|_exists)|UNKNOWN_ACCOUNT|ACCOUNT_NOT_FOUND/i;
const ALLOWLISTED_OPAQUE_RENDER_FIELDS = new Set(["receipt", "unitReference"]);

function htmlEscape(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

function normalizeRenderedHtmlForLeakSearch(html: string): string {
  return html
    .replace(/<!--([\s\S]*?)-->/g, "$1")
    .replace(/<[^>]*>/g, (tag) => [...tag.matchAll(
      /\s+[^\s=/>]+(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g,
    )].map((match) => match[1] ?? match[2] ?? match[3] ?? "").join(""))
    .replace(/\s+/g, "");
}

type SentinelSet = "A" | "B";

function renderInputSentinel(field: string, set: SentinelSet): string {
  const source = `${field}|bgow-render-input|0123456789|${field}`;
  const bits = [...Buffer.from(source, "utf8")]
    .map((byte) => byte.toString(2).padStart(8, "0")).join("");
  return set === "A" ? bits : bits.replaceAll("0", "8").replaceAll("1", "9");
}

function renderWithInputSentinels(
  path: (typeof SCREEN_PATHS)[number],
  locale: "bg" | "en",
  selectSet: (field: string) => SentinelSet,
): { readonly accessedFields: ReadonlySet<string>; readonly html: string } {
  const accessedFields = new Set<string>();
  const input = new Proxy({ path, locale } as ScreenRenderInput, {
    get(target, property, receiver) {
      if (typeof property !== "string" || property === "path" || property === "locale") {
        return Reflect.get(target, property, receiver);
      }
      accessedFields.add(property);
      return renderInputSentinel(property, selectSet(property));
    },
    has(target, property) {
      return typeof property === "string" || Reflect.has(target, property);
    },
  });
  return { accessedFields, html: renderScreen(input) };
}

function firstDifferingOffset(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index += 1) {
    if (left[index] !== right[index]) return index;
  }
  return left.length === right.length ? -1 : limit;
}

function differingSpans(left: string, right: string): readonly { readonly start: number; readonly end: number }[] {
  if (left.length !== right.length) {
    const start = firstDifferingOffset(left, right);
    return start === -1 ? [] : [{ start, end: Math.max(left.length, right.length) }];
  }
  const spans: { start: number; end: number }[] = [];
  let start = -1;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index] && start === -1) start = index;
    if (left[index] === right[index] && start !== -1) {
      spans.push({ start, end: index });
      start = -1;
    }
  }
  if (start !== -1) spans.push({ start, end: left.length });
  return spans;
}

function assertOnlyAllowlistedRendererInputDiffs(
  path: (typeof SCREEN_PATHS)[number],
  locale: "bg" | "en",
): void {
  const setA = renderWithInputSentinels(path, locale, () => "A");
  const setB = renderWithInputSentinels(path, locale, () => "B");
  const accessedFields = new Set([...setA.accessedFields, ...setB.accessedFields]);
  const allowlistedSetB = renderWithInputSentinels(
    path,
    locale,
    (field) => ALLOWLISTED_OPAQUE_RENDER_FIELDS.has(field) ? "B" : "A",
  );
  for (const field of allowlistedSetB.accessedFields) accessedFields.add(field);
  assert.equal(
    new Set([...accessedFields].map((field) => renderInputSentinel(field, "A"))).size,
    accessedFields.size,
    "every renderer input must have a distinct set-A sentinel",
  );
  assert.equal(
    new Set([...accessedFields].map((field) => renderInputSentinel(field, "B"))).size,
    accessedFields.size,
    "every renderer input must have a distinct set-B sentinel",
  );

  const unallowlistedRenderedFields = [...accessedFields]
    .filter((field) => !ALLOWLISTED_OPAQUE_RENDER_FIELDS.has(field))
    .filter((field) => {
      const fieldSetB = renderWithInputSentinels(path, locale, (candidate) => candidate === field ? "B" : "A");
      return fieldSetB.html !== setA.html
        || normalizeRenderedHtmlForLeakSearch(fieldSetB.html) !== normalizeRenderedHtmlForLeakSearch(setA.html);
    })
    .sort();
  const allSetBRenderings = [setB.html, normalizeRenderedHtmlForLeakSearch(setB.html)];
  const allowlistedSetBRenderings = [
    allowlistedSetB.html,
    normalizeRenderedHtmlForLeakSearch(allowlistedSetB.html),
  ];
  const differingOffset = firstDifferingOffset(allSetBRenderings[0], allowlistedSetBRenderings[0]);
  const allDifferingSpans = allSetBRenderings.map((rendering, index) =>
    differingSpans(index === 0 ? setA.html : normalizeRenderedHtmlForLeakSearch(setA.html), rendering));
  const allowlistedDifferingSpans = allowlistedSetBRenderings.map((rendering, index) =>
    differingSpans(index === 0 ? setA.html : normalizeRenderedHtmlForLeakSearch(setA.html), rendering));
  const assertionMessage = `diff-derived renderer inventory contains unallowlisted server field(s): ${
    unallowlistedRenderedFields.join(", ") || "combined/unknown"
  }; first differing raw-HTML offset: ${differingOffset}`;

  assert.deepEqual(
    allDifferingSpans,
    allowlistedDifferingSpans,
    assertionMessage,
  );
  assert.deepEqual(allSetBRenderings, allowlistedSetBRenderings, assertionMessage);
}

function assertRenderedHtmlIsOpaque(
  html: string,
  sensitiveValues: readonly SensitiveRenderedValue[],
  approvedScriptTag: string,
): void {
  assert.equal(STRUCTURAL_LEAK_SIGNALS.test(html), false, "rendered HTML contains a structural leak signal");
  assert.deepEqual(html.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) ?? [], [approvedScriptTag]);
  const searchableHtml = new Map<string, string>([
    ["raw HTML", html.toLocaleLowerCase("en-US")],
    ["normalized HTML", normalizeRenderedHtmlForLeakSearch(html).toLocaleLowerCase("en-US")],
  ]);
  for (const sensitive of sensitiveValues) {
    const forms = new Map<string, string>([
      ["raw", sensitive.value],
      ["HTML-escaped", htmlEscape(sensitive.value)],
      ["URL-encoded", encodeURIComponent(sensitive.value)],
      ["base64url", Buffer.from(sensitive.value, "utf8").toString("base64url")],
    ]);
    for (const [form, value] of forms) {
      for (const [search, candidate] of searchableHtml) {
        assert.equal(
          candidate.includes(value.toLocaleLowerCase("en-US")),
          false,
          `rendered HTML contains ${sensitive.label} in ${form} form in ${search}`,
        );
      }
    }
  }
}

test("AC1 canon constants equal independent DEC-029 and onboarding literals", () => {
  assert.deepEqual(WEBAUTHN_PROFILE, EXPECTED_WEBAUTHN);
  assert.deepEqual(HOLDER_LIFECYCLE_PROFILE, EXPECTED_LIFECYCLE);
  assert.equal(Buffer.from("selfcare.bg-open-wallet.test").length > 0, true);
});

test("AC1 challenge is 256-bit single-use, expires at five minutes, and session expires at fifteen minutes", () => {
  const fixture = clockFixture();
  const first = fixture.store.issueChallenge("opaque-account", "source-a");
  assert.equal(Buffer.from(first.challenge, "base64url").length, 32);
  assert.equal(first.expiresAt, Date.parse("2026-08-28T12:05:00Z"));
  fixture.store.consumeChallenge(first.challenge, "opaque-account", "source-a");
  assert.throws(() => fixture.store.consumeChallenge(first.challenge, "opaque-account", "source-a"), /CHALLENGE_REPLAYED/);

  const expiring = fixture.store.issueChallenge("opaque-account", "source-a");
  fixture.advance(300_000);
  assert.throws(() => fixture.store.consumeChallenge(expiring.challenge, "opaque-account", "source-a"), /CHALLENGE_EXPIRED/);
  const session = fixture.store.createUnverifiedSession("opaque-account");
  assert.equal(session.expiresAt, Date.parse("2026-08-28T12:20:00Z"));
  assert.equal(fixture.store.authorizeRecovery(
    session.sessionId, session.csrfToken,
  ).verifiedWebAuthnAssertion, false);
  assert.throws(() => fixture.store.authorize(session.sessionId, session.csrfToken), /SESSION_REJECTED/);
  fixture.advance(900_000);
  assert.throws(() => fixture.store.authorizeRecovery(session.sessionId), /SESSION_EXPIRED/);
  assert.ok(fixture.entropy.calls.includes(32), "challenge and CSRF entropy use 32 octets");
});

test("AC1 cancellation, five-failure account lockout, thirty-minute unlock, and twenty-attempt source cap fail closed", () => {
  const cancelled = clockFixture();
  const challenge = cancelled.store.issueChallenge("opaque-account", "source-a");
  cancelled.store.cancelChallenge(challenge.challenge);
  assert.throws(() => cancelled.store.consumeChallenge(challenge.challenge, "opaque-account", "source-a"), /CHALLENGE_CANCELLED/);

  const locked = clockFixture();
  for (let attempt = 1; attempt <= 5; attempt += 1) {
    assert.throws(
      () => locked.store.recordAssertionFailure("opaque-account"),
      attempt === 5 ? /ACCOUNT_LOCKED/ : /ASSERTION_REJECTED/,
    );
  }
  const lockedChallenge = locked.store.issueChallenge("opaque-account", "source-a");
  assert.throws(() => locked.store.consumeChallenge(lockedChallenge.challenge, "opaque-account", "source-a"), /ACCOUNT_LOCKED/);
  locked.advance(1_800_000);
  const unlockedChallenge = locked.store.issueChallenge("opaque-account", "source-a");
  locked.store.consumeChallenge(unlockedChallenge.challenge, "opaque-account", "source-a");

  const capped = clockFixture();
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const issued = capped.store.issueChallenge("opaque-account", "source-a");
    capped.store.consumeChallenge(issued.challenge, "opaque-account", "source-a");
  }
  const blocked = capped.store.issueChallenge("opaque-account", "source-a");
  assert.throws(() => capped.store.consumeChallenge(blocked.challenge, "opaque-account", "source-a"), /SOURCE_RATE_LIMITED/);
});

test("AC1 ES256 P-256 assertion succeeds while P-384, wrong RP, wrong origin and missing UV each reject for its named reason", () => {
  const authenticator = new VirtualAuthenticator();
  const challenge = Buffer.alloc(32, 7).toString("base64url");
  verifyWebAuthnAssertion(authenticator.assertion(challenge), challenge, authenticator.credential);
  assert.throws(
    () => verifyWebAuthnAssertion(authenticator.assertion(challenge, { rpId: "phishing.bg-open-wallet.test" }), challenge, authenticator.credential),
    /WEBAUTHN_RP_ID_REJECTED/,
  );
  assert.throws(
    () => verifyWebAuthnAssertion(authenticator.assertion(challenge, { origin: "https:\/\/phishing.bg-open-wallet.test" }), challenge, authenticator.credential),
    /WEBAUTHN_ORIGIN_REJECTED/,
  );
  assert.throws(
    () => verifyWebAuthnAssertion(authenticator.assertion(challenge, { userVerified: false }), challenge, authenticator.credential),
    /WEBAUTHN_USER_VERIFICATION_REQUIRED/,
  );
  const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const selfLabelled: WebAuthnCredential = {
    ...authenticator.credential,
    algorithm: -7,
    curve: "P-384",
    publicKeyJwk: p384.publicKey.export({ format: "jwk" }),
  };
  assert.throws(
    () => verifyWebAuthnAssertion(authenticator.assertion(challenge), challenge, selfLabelled),
    /WEBAUTHN_ES256_P256_REQUIRED/,
  );
});

test("AC2 challenge responses are constant-shape before lookup and status/action receipts remain opaque", () => {
  const subject = authenticatedApplication();
  const known = subject.application.beginAuthentication(subject.account, "shape-a");
  const unknown = subject.application.beginAuthentication("a_unknown", "shape-b");
  assert.deepEqual(Object.keys(known), Object.keys(unknown));
  assert.deepEqual(Object.keys(known.publicKey), Object.keys(unknown.publicKey));
  assert.equal(Buffer.from(known.challenge, "base64url").length, Buffer.from(unknown.challenge, "base64url").length);

  const units = subject.application.listUnits(subject.session.sessionId);
  const action = subject.application.lifecycleAction(subject.session.sessionId, subject.session.csrfToken, "REVOKE");
  const serialized = JSON.stringify({ action, units, snapshot: subject.application.snapshot() }).toLowerCase();
  for (const forbidden of FORBIDDEN_RECEIPT_SUBSTRINGS) {
    assert.equal(serialized.includes(forbidden), false, `opaque state contains ${forbidden}`);
  }
  const security = subject.application.snapshot().security;
  assert.equal(security.sessions.some((session) => "csrfToken" in session || "sessionId" in session), false);
  assert.equal(security.challenges.some((challenge) => "challenge" in challenge), false);
  assert.equal(HOLDER_LIFECYCLE_PROFILE.privateKeyRestore, "PROHIBITED");
});

test("AC2 over-broad authority unit payload is reduced to the explicit opaque DTO allowlist", () => {
  const account = "a_b3BhcXVlX2FjY291bnQ";
  const source = "source-over-broad";
  const authenticator = new VirtualAuthenticator();
  const overBroadUnit = {
    unitReference: "u_b3Zlcl9icm9hZF91bml0",
    state: "REVOKED" as const,
    credential: "LEAKED_CREDENTIAL",
    history: [{ presentation: "LEAKED_HISTORY" }],
    secret: "LEAKED_SECRET",
    pid: "LEAKED_PID",
    egn: "LEAKED_EGN",
    reusable: "LEAKED_REUSABLE",
    key: "LEAKED_KEY",
  };
  const overBroadAuthority: SelfCareAuthority = Object.freeze({
    listUnits() { return Object.freeze([overBroadUnit]); },
    lifecycleAction() { return Object.freeze({ state: "PENDING" as const, secret: "LEAKED_SECRET" }); },
  });
  const application = new SelfCareApplication({
    authority: overBroadAuthority,
    resolver: resolver(account, authenticator),
  });
  const challenge = application.beginAuthentication(account, source);
  const session = application.completeAuthentication(account, source, authenticator.assertion(challenge.challenge));
  const units = application.listUnits(session.sessionId);
  const action = application.lifecycleAction(session.sessionId, session.csrfToken, "REVOKE");
  assert.deepEqual(units, [{ unitReference: "u_b3Zlcl9icm9hZF91bml0", state: "REVOKED" }]);
  assert.deepEqual(Object.keys(action).sort(), ["receipt", "state"]);
  for (const forbidden of FORBIDDEN_RECEIPT_SUBSTRINGS) {
    assert.equal(JSON.stringify({ action, units }).toLowerCase().includes(forbidden), false, `authority DTO leaked ${forbidden}`);
  }
});

test("AC2 per-controller receipt namespaces are one-time and cannot cross controller boundaries", () => {
  const entropy = new CountingEntropy();
  const receipts = new OpaqueReceiptStore(entropy);
  const issued = receipts.issue("controller-one", "PENDING");
  assert.deepEqual(receipts.consume("controller-one", issued.receipt), issued);
  assert.throws(() => receipts.consume("controller-one", issued.receipt), /RECEIPT_REPLAY_REJECTED/);
  const second = receipts.issue("controller-one", "PENDING");
  assert.throws(() => receipts.consume("controller-two", second.receipt), /RECEIPT_SCOPE_REJECTED/);
});

test("AC2 portal authentication remains independent when the authoritative unit is already revoked", () => {
  const account = "a_b3BhcXVlX2FjY291bnQ";
  const authenticator = new VirtualAuthenticator();
  const revokedAuthority: SelfCareAuthority = Object.freeze({
    listUnits() { return Object.freeze([{ unitReference: "u_cmV2b2tlZF91bml0", state: "REVOKED" as const }]); },
    lifecycleAction() { return Object.freeze({ state: "PENDING" as const }); },
  });
  const application = new SelfCareApplication({ authority: revokedAuthority, resolver: resolver(account, authenticator) });
  const challenge = application.beginAuthentication(account, "source-revoked");
  const session = application.completeAuthentication(account, "source-revoked", authenticator.assertion(challenge.challenge));
  assert.deepEqual(application.listUnits(session.sessionId), [{ unitReference: "u_cmV2b2tlZF91bml0", state: "REVOKED" }]);
});

test("AC3 notice, support and rights routing matches independent literals without returned-data or cross-controller cache", () => {
  assert.deepEqual(NOTICE_PROFILE, {
    sink: "synthetic-notification-sink-v1",
    template: "UNIT_REVOKED_BG_EN_V1",
    enqueueWithinMilliseconds: 60_000,
    acknowledgementWithinMilliseconds: 30_000,
    retrySeconds: [0, 60, 300, 900, 3_600],
    maximumAttempts: 5,
    terminalWithinMilliseconds: 86_400_000,
    payloadTtlMilliseconds: 86_400_000,
    receiptMetadataTtlMilliseconds: 2_592_000_000,
  });
  assert.deepEqual(SUPPORT_PROFILE, {
    adapter: "ADP-SUPPORT",
    payloadTtlMilliseconds: 86_400_000,
    metadataTtlMilliseconds: 2_592_000_000,
    backup: "PROHIBITED",
    crossCaseGraph: "PROHIBITED",
  });
  assert.deepEqual(RIGHTS_STATES, [
    "intake", "verification", "scoped", "store", "processor", "backup",
    "partial", "retained", "completed",
  ]);
  assert.equal(WORKLOAD_AUTHORITY, "CTR-035_WORKLOAD_ONLY_NOT_HOLDER_AUTHENTICATION");
  const entropy = new CountingEntropy();
  const router = new PurposeBoundRouter(entropy, () => Date.parse("2026-08-28T12:00:00Z"), new OpaqueReceiptStore(entropy));
  const notice = router.notice();
  assert.equal(notice.template, "UNIT_REVOKED_BG_EN_V1");
  assert.deepEqual(notice.retrySeconds, [0, 60, 300, 900, 3_600]);
  const support = router.support("run-abcdefgh");
  assert.equal(support.payloadTtlMilliseconds, 86_400_000);
  const firstSupportScope = router.snapshot().handles.find((handle) => handle.handle === support.handle)?.scopeDigest;
  const secondSupport = router.support("run-ijklmnop");
  const secondSupportScope = router.snapshot().handles.find((handle) => handle.handle === secondSupport.handle)?.scopeDigest;
  assert.match(firstSupportScope ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(firstSupportScope, secondSupportScope);
  assert.equal(JSON.stringify(router.snapshot()).includes("run-abcdefgh"), false);
  const rights = router.rights("controller-one");
  assert.throws(
    () => router.recordRightsDisposition("controller-one", rights.handle, "completed", { returned: "payload" }),
    /RIGHTS_RETURNED_DATA_CACHE_PROHIBITED/,
  );
  assert.throws(
    () => router.recordRightsDisposition("controller-two", rights.handle, "completed"),
    /RIGHTS_CONTROLLER_SCOPE_REJECTED/,
  );
  router.recordRightsDisposition("controller-one", rights.handle, "partial");
  const serialized = JSON.stringify(router.snapshot()).toLowerCase();
  for (const forbidden of ["wallet", "credential", "activity", "returneddata", "returned_data", "stable-origin"]) {
    assert.equal(serialized.includes(forbidden), false, `router cache contains ${forbidden}`);
  }
});

test("AC4 all bilingual screens are accessible structures with no storage, analytics, sensitive leakage or referrer carry", () => {
  const accountReference = "a_b3BhcXVlX2FjY291bnQ";
  const source = "source-render-opacity";
  const authenticatorKeys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const authenticator = new VirtualAuthenticator("synthetic-independent-passkey", authenticatorKeys);
  const application = new SelfCareApplication({ authority: authority(), resolver: resolver(accountReference, authenticator) });
  const challenge = application.beginAuthentication(accountReference, source);
  const assertion = authenticator.assertion(challenge.challenge);
  const session = application.completeAuthentication(accountReference, source, assertion);
  const unit = application.listUnits(session.sessionId)[0];
  const action = application.lifecycleAction(session.sessionId, session.csrfToken, "REVOKE");
  const otherControllerRouter = new PurposeBoundRouter(new CountingEntropy());
  const otherController = otherControllerRouter.rights("controller-two");
  const privateJwk = authenticatorKeys.privateKey.export({ format: "jwk" });
  const historyBytes = Buffer.from(JSON.stringify({ event: "PRESENTATION", outcome: "ACCEPTED", sequence: 77 }));
  const rawPayloadBytes = Buffer.from(assertion.clientDataJSON, "base64url");
  const sensitiveValues: readonly SensitiveRenderedValue[] = [
    { label: "WebAuthn credential id", value: authenticator.credential.credentialId },
    { label: "account reference", value: accountReference },
    { label: "session id", value: session.sessionId },
    { label: "CSRF token", value: session.csrfToken },
    { label: "another controller receipt", value: otherController.receipt.receipt },
    { label: "another controller handle", value: otherController.handle },
    { label: "private key material", value: privateJwk.d ?? assert.fail("fixture private key is missing d") },
    { label: "presentation-history bytes", value: historyBytes.toString("utf8") },
    { label: "raw-payload bytes", value: rawPayloadBytes.toString("utf8") },
    { label: "unit reference", value: unit.unitReference },
    { label: "own-controller action receipt", value: action.receipt },
  ];
  assert.deepEqual(SCREEN_PATHS, ["/", "/status", "/recovery", "/notices", "/support", "/rights"]);
  for (const path of SCREEN_PATHS) {
    for (const locale of ["bg", "en"] as const) {
      const html = renderScreen({ path, locale });
      assert.match(html, new RegExp(`<html lang="${locale}"`));
      assert.match(html, /<main id="main">/);
      assert.match(html, /role="status" aria-live="polite"/);
      assert.match(html, /<meta name="referrer" content="no-referrer">/);
      // BGOW-001.40 AC#2 mandates "expose only OPAQUE unit status/action receipts";
      // ACC-055 says "lists only opaque unit records": opacity, not absence, is the property.
      const approvedScriptTag = `<script type="module" src="/app.js" data-locale="${locale}" data-path="${path}"></script>`;
      assertRenderedHtmlIsOpaque(html, sensitiveValues, approvedScriptTag);
      assertOnlyAllowlistedRendererInputDiffs(path, locale);
      assert.ok(!html.includes(LABELS[locale].synthetic));
    }
  }

  const probePage = renderScreen({ path: "/", locale: "en" });
  const approvedProbeScript = '<script type="module" src="/app.js" data-locale="en" data-path="/"></script>';
  const injectProbe = (fragment: string) => probePage.replace(approvedProbeScript, `${fragment}${approvedProbeScript}`);
  for (const [name, fragment] of [
    ["hyphenated credential field", `<output data-credential-id="${authenticator.credential.credentialId}"></output>`],
    ["hyphenated private-key field", `<output data-private-key="${privateJwk.d}"></output>`],
    ["echoed accountReference", `<output data-account-reference="${accountReference}"></output>`],
    ["another controller's real receipt", `<output>${otherController.receipt.receipt}</output>`],
    ["original localStorage leak class", "<output>localStorage.session=value</output>"],
    ["original sessionStorage leak class", "<output>sessionStorage.session=value</output>"],
    ["original analytics leak class", "<output>analytics.send=value</output>"],
    ["original accountReference leak class", `<output>${accountReference}</output>`],
    ["original unitReference leak class", `<output>${unit.unitReference}</output>`],
    ["original receipt leak class", `<output>${action.receipt}</output>`],
    ["actual session id", `<output>${session.sessionId}</output>`],
    ["actual CSRF token", `<output>${session.csrfToken}</output>`],
    ["original unapproved script leak class", "<script>leak()</script>"],
    ["anti-enumeration UNKNOWN_ACCOUNT", "<output>UNKNOWN_ACCOUNT</output>"],
    ["anti-enumeration ACCOUNT_NOT_FOUND", "<output>ACCOUNT_NOT_FOUND</output>"],
    ["anti-enumeration accountExists", "<output>accountExists=true</output>"],
    ["referrer state", "<output>document.referrer</output>"],
    ["HTML-escaped raw payload", `<output>${htmlEscape(rawPayloadBytes.toString("utf8"))}</output>`],
    ["URL-encoded presentation history", `<output>${encodeURIComponent(historyBytes.toString("utf8"))}</output>`],
    ["base64url presentation history", `<output>${historyBytes.toString("base64url")}</output>`],
    ["data-* credential location", `<output data-value="${authenticator.credential.credentialId}"></output>`],
    ["comment controller-handle location", `<!--${otherController.handle}-->`],
    ["title unit-reference location", `<title>${unit.unitReference}</title>`],
  ] as const) {
    assert.throws(
      () => assertRenderedHtmlIsOpaque(injectProbe(fragment), sensitiveValues, approvedProbeScript),
      undefined,
      `leak probe was not rejected: ${name}`,
    );
  }

  const credentialSplit = Math.floor(authenticator.credential.credentialId.length / 2);
  const [credentialFirst, credentialSecond] = [
    authenticator.credential.credentialId.slice(0, credentialSplit),
    authenticator.credential.credentialId.slice(credentialSplit),
  ];
  assert.throws(
    () => assertRenderedHtmlIsOpaque(injectProbe(
      `<output data-first="${credentialFirst}" data-second="${credentialSecond}"></output>`,
    ), sensitiveValues, approvedProbeScript),
    /rendered HTML contains WebAuthn credential id in raw form in normalized HTML/,
    "credential split across two adjacent attributes was not rejected",
  );
  assert.throws(
    () => assertRenderedHtmlIsOpaque(injectProbe(
      `<output>${credentialFirst}</output><output>${credentialSecond}</output>`,
    ), sensitiveValues, approvedProbeScript),
    /rendered HTML contains WebAuthn credential id in raw form in normalized HTML/,
    "credential split across an element boundary was not rejected",
  );

  // Contiguous value checks still have encoding/transform limits. The differential assertion above
  // derives its inventory from every server field the real renderer reads and rejects output changes
  // caused by fields outside the opaque unit-reference/action-receipt allowlist, even when fragmented.
});

test("AC4 root axe pin and marker package remain exact with no component runtime dependency or workspace", async () => {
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
  const root = JSON.parse(await readFile(new URL("../../../package.json", import.meta.url), "utf8"));
  const lock = JSON.parse(await readFile(new URL("../../../package-lock.json", import.meta.url), "utf8"));
  const marker = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  // BGOW-001.130 registers the operator-portal frontend, the PKG-TESTKIT
  // mailbox viewer and the iOS web rendering package as root npm workspaces.
  // The self-care marker package stays outside that closure, and none of the
  // four workspaces adds a runtime dependency to the root lock.
  assert.deepEqual(root.workspaces, [
    "apps/ios-wallet", "apps/operator-portal", "build-logic/node-foundation", "packages/testkit",
  ]);
  assert.equal(root.workspaces.includes("apps/selfcare-portal"), false);
  assert.deepEqual(Object.keys(lock.packages).sort(), [
    "", "apps/ios-wallet", "apps/operator-portal", "build-logic/node-foundation",
    "node_modules/@bg-open-wallet/build-foundation", "node_modules/@bg-open-wallet/ios-wallet",
    "node_modules/@bg-open-wallet/operator-portal", "node_modules/@bg-open-wallet/testkit",
    "node_modules/axe-core", "packages/testkit",
  ]);
  assert.deepEqual(Object.keys(marker).sort(), ["engines", "license", "name", "private", "type", "version"]);
  assert.equal("dependencies" in marker || "devDependencies" in marker || "scripts" in marker, false);
  const altered = structuredClone(lock);
  altered.packages["node_modules/axe-core"].integrity = `sha512-${"A".repeat(88)}`;
  assert.throws(() => assertExactAxePin(root, altered), /AXE_LOCK_ENTRY_REJECTED/);
});

test("AC4 CSRF guard rejects while valid token permits the authoritative pending action", () => {
  const subject = authenticatedApplication();
  assert.throws(
    () => subject.application.lifecycleAction(subject.session.sessionId, "attacker-token", "HOLD"),
    /CSRF_REJECTED/,
  );
  assert.throws(
    () => subject.application.recovery(subject.session.sessionId, undefined, {
      activationKind: "INITIAL", factors: [], lostUnitOverlap: false,
    }),
    /CSRF_REJECTED/,
  );
  assert.equal(subject.application.lifecycleAction(
    subject.session.sessionId, subject.session.csrfToken, "HOLD",
  ).state, "PENDING");
});

test("AC5 every SMS, email, static-code and lost-unit combination without WebAuthn rejects closed", () => {
  const factors = ["SMS", "EMAIL", "STATIC_CODE", "LOST_UNIT"] as const;
  for (const set of combinations(factors)) {
    const request: RecoveryRequest = { activationKind: "INITIAL", factors: set, lostUnitOverlap: false };
    assert.throws(() => authorizeRecovery(request, false), /RECOVERY_INDEPENDENT_WEBAUTHN_REQUIRED/,
      `non-WebAuthn factor set unexpectedly authorized: ${set.join("+") || "EMPTY"}`);
  }
  assert.throws(() => authorizeRecovery({
    activationKind: "INITIAL", factors: ["WEBAUTHN" as ExternalRecoveryFactor], lostUnitOverlap: false,
  }, true), /RECOVERY_FACTOR_REJECTED/);
});

test("AC5 valid independent WebAuthn session exercises all lifecycle kinds and exact lost-unit prerequisite", () => {
  const subject = authenticatedApplication();
  for (const activationKind of ["INITIAL", "ORDINARY_REISSUANCE"] as const) {
    assert.deepEqual(subject.application.recovery(subject.session.sessionId, subject.session.csrfToken, {
      activationKind, factors: [], lostUnitOverlap: false,
    }), { result: "AUTHORIZED", activationKind, privateKeyRestore: "PROHIBITED" });
  }
  const lost: RecoveryRequest = {
    activationKind: "LOST_UNIT_REPLACEMENT",
    factors: ["LOST_UNIT"],
    lostUnitOverlap: false,
    lostUnitPrerequisite: "COMPLETE_UNIT_TERMINAL_WIA_KA_INVALID_OUTBOX_COMMIT",
  };
  assert.deepEqual(subject.application.recovery(subject.session.sessionId, subject.session.csrfToken, lost), {
    result: "AUTHORIZED", activationKind: "LOST_UNIT_REPLACEMENT", privateKeyRestore: "PROHIBITED",
  });
  assert.throws(() => authorizeRecovery({ ...lost, lostUnitOverlap: true }, true), /RECOVERY_UNIT_OVERLAP_PROHIBITED/);
  assert.throws(() => authorizeRecovery({ ...lost, lostUnitPrerequisite: "PARTIAL" }, true), /RECOVERY_TERMINAL_PREREQUISITE_REQUIRED/);
});

test("AC5 unverified session provenance cannot authorize recovery", () => {
  const store = new ChallengeSessionStore();
  const application = new SelfCareApplication({ store });
  const session = store.createUnverifiedSession("a_unverified");
  assert.equal("store" in application, false, "session store is not exposed by the application");
  assert.throws(() => application.recovery(session.sessionId, session.csrfToken, {
    activationKind: "INITIAL", factors: [], lostUnitOverlap: false,
  }), /RECOVERY_INDEPENDENT_WEBAUTHN_REQUIRED/);
});
