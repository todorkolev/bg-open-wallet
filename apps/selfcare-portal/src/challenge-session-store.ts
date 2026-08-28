import { createHash, randomBytes } from "node:crypto";

import { WEBAUTHN_PROFILE } from "./profile.ts";
import { verifyWebAuthnAssertion, type CredentialResolver, type WebAuthnAssertion } from "./webauthn.ts";

export interface SecurityEntropy {
  bytes(length: number): Buffer;
}

const systemEntropy: SecurityEntropy = Object.freeze({
  bytes(length: number): Buffer {
    return randomBytes(length);
  },
});

interface ChallengeState {
  readonly accountDigest: string;
  readonly challenge: string;
  readonly expiresAt: number;
  readonly sourceDigest: string;
  state: "ACTIVE" | "CANCELLED" | "USED";
}

interface SessionState {
  readonly accountDigest: string;
  readonly csrfToken: string;
  readonly expiresAt: number;
  readonly sessionId: string;
  readonly verifiedWebAuthnAssertion: boolean;
}

interface FailureState {
  failures: number[];
  lockedUntil?: number;
}

export interface SessionAuthorization {
  readonly accountDigest: string;
  readonly expiresAt: number;
  readonly verifiedWebAuthnAssertion: boolean;
}

const unavailableResolver: CredentialResolver = Object.freeze({ resolve() { return undefined; } });

function digest(namespace: string, value: string): string {
  return createHash("sha256").update(`${namespace}\0${value}`).digest("hex");
}

function opaque(entropy: SecurityEntropy, bytes: number): string {
  return entropy.bytes(bytes).toString("base64url");
}

export class ChallengeSessionStore {
  readonly #challenges = new Map<string, ChallengeState>();
  readonly #sessions = new Map<string, SessionState>();
  readonly #failures = new Map<string, FailureState>();
  readonly #sourceAttempts = new Map<string, number[]>();
  readonly #entropy: SecurityEntropy;
  readonly #now: () => number;
  readonly #resolver: CredentialResolver;

  constructor(
    entropy: SecurityEntropy = systemEntropy,
    now: () => number = Date.now,
    resolver: CredentialResolver = unavailableResolver,
  ) {
    this.#entropy = entropy;
    this.#now = now;
    this.#resolver = resolver;
  }

  issueChallenge(accountReference: string, source: string): Readonly<{ challenge: string; expiresAt: number }> {
    if (accountReference.length === 0 || source.length === 0) throw new Error("AUTHENTICATION_INPUT_REJECTED");
    const challenge = opaque(this.#entropy, WEBAUTHN_PROFILE.challengeEntropyBits / 8);
    if (this.#challenges.has(challenge)) throw new Error("ENTROPY_COLLISION_REJECTED");
    const state: ChallengeState = {
      accountDigest: digest("account", accountReference),
      challenge,
      expiresAt: this.#now() + WEBAUTHN_PROFILE.challengeTtlMilliseconds,
      sourceDigest: digest("source", source),
      state: "ACTIVE",
    };
    this.#challenges.set(challenge, state);
    return Object.freeze({ challenge, expiresAt: state.expiresAt });
  }

  consumeChallenge(challenge: string, accountReference: string, source: string): Readonly<{ accountDigest: string }> {
    const accountDigest = digest("account", accountReference);
    const sourceDigest = digest("source", source);
    this.#recordSourceAttempt(sourceDigest);
    this.#assertAccountAvailable(accountDigest);
    const state = this.#challenges.get(challenge);
    if (state === undefined || state.accountDigest !== accountDigest || state.sourceDigest !== sourceDigest) {
      throw new Error("CHALLENGE_BINDING_REJECTED");
    }
    if (state.state === "CANCELLED") throw new Error("CHALLENGE_CANCELLED");
    if (state.state === "USED") throw new Error("CHALLENGE_REPLAYED");
    if (this.#now() >= state.expiresAt) {
      state.state = "USED";
      throw new Error("CHALLENGE_EXPIRED");
    }
    state.state = "USED";
    return Object.freeze({ accountDigest });
  }

  cancelChallenge(challenge: string): void {
    const state = this.#challenges.get(challenge);
    if (state === undefined || state.state !== "ACTIVE") throw new Error("CHALLENGE_NOT_ACTIVE");
    state.state = "CANCELLED";
  }

  recordAssertionFailure(accountReference: string, refusal = "ASSERTION_REJECTED"): never {
    const key = digest("account", accountReference);
    const now = this.#now();
    const state = this.#failures.get(key) ?? { failures: [] };
    state.failures = state.failures.filter((time) => now - time < WEBAUTHN_PROFILE.accountFailureWindowMilliseconds);
    state.failures.push(now);
    if (state.failures.length >= WEBAUTHN_PROFILE.maximumFailedAssertionsPerAccount) {
      state.lockedUntil = now + WEBAUTHN_PROFILE.lockoutMilliseconds;
      this.#failures.set(key, state);
      throw new Error("ACCOUNT_LOCKED");
    }
    this.#failures.set(key, state);
    throw new Error(refusal);
  }

  clearAssertionFailures(accountReference: string): void {
    this.#failures.delete(digest("account", accountReference));
  }

  completeAuthentication(accountReference: string, source: string, assertion: WebAuthnAssertion) {
    const clientData = Buffer.from(assertion.clientDataJSON ?? "", "base64url");
    let challenge = "";
    try {
      const parsed = JSON.parse(clientData.toString("utf8")) as { challenge?: unknown };
      if (typeof parsed.challenge === "string") challenge = parsed.challenge;
    } catch {
      throw new Error("WEBAUTHN_CLIENT_DATA_REJECTED");
    }
    this.consumeChallenge(challenge, accountReference, source);
    const credential = this.#resolver.resolve(accountReference, assertion.credentialId);
    try {
      if (credential === undefined) throw new Error("ASSERTION_REJECTED");
      verifyWebAuthnAssertion(assertion, challenge, credential);
    } catch {
      // The public response is deliberately constant across unknown accounts,
      // credentials, signatures, origins and RP bindings.
      this.recordAssertionFailure(accountReference);
    }
    this.clearAssertionFailures(accountReference);
    return this.#createSession(accountReference, true);
  }

  createUnverifiedSession(accountReference: string): Readonly<{ csrfToken: string; expiresAt: number; sessionId: string }> {
    return this.#createSession(accountReference, false);
  }

  authorize(sessionId: string, csrfToken?: string): SessionAuthorization {
    const authorization = this.authorizeRecovery(sessionId, csrfToken);
    if (!authorization.verifiedWebAuthnAssertion) throw new Error("SESSION_REJECTED");
    return authorization;
  }

  authorizeRecovery(sessionId: string, csrfToken?: string): SessionAuthorization {
    const state = this.#sessions.get(sessionId);
    if (state === undefined) throw new Error("SESSION_REJECTED");
    if (this.#now() >= state.expiresAt) {
      this.#sessions.delete(sessionId);
      throw new Error("SESSION_EXPIRED");
    }
    if (csrfToken !== undefined && csrfToken !== state.csrfToken) throw new Error("CSRF_REJECTED");
    return Object.freeze({
      accountDigest: state.accountDigest,
      expiresAt: state.expiresAt,
      verifiedWebAuthnAssertion: state.verifiedWebAuthnAssertion,
    });
  }

  #createSession(
    accountReference: string,
    verifiedWebAuthnAssertion: boolean,
  ): Readonly<{ csrfToken: string; expiresAt: number; sessionId: string }> {
    const sessionId = opaque(this.#entropy, 16);
    const csrfToken = opaque(this.#entropy, 32);
    if (this.#sessions.has(sessionId)) throw new Error("ENTROPY_COLLISION_REJECTED");
    const state: SessionState = {
      accountDigest: digest("account", accountReference),
      csrfToken,
      expiresAt: this.#now() + WEBAUTHN_PROFILE.sessionTtlMilliseconds,
      sessionId,
      verifiedWebAuthnAssertion,
    };
    this.#sessions.set(sessionId, state);
    return Object.freeze({ csrfToken, expiresAt: state.expiresAt, sessionId });
  }

  purgeExpired(): void {
    const now = this.#now();
    for (const [key, value] of this.#challenges) if (now >= value.expiresAt) this.#challenges.delete(key);
    for (const [key, value] of this.#sessions) if (now >= value.expiresAt) this.#sessions.delete(key);
    for (const [key, value] of this.#failures) {
      if ((value.lockedUntil ?? 0) <= now && value.failures.every((time) => now - time >= WEBAUTHN_PROFILE.accountFailureWindowMilliseconds)) {
        this.#failures.delete(key);
      }
    }
    for (const [key, times] of this.#sourceAttempts) {
      const active = times.filter((time) => now - time < WEBAUTHN_PROFILE.sourceAttemptWindowMilliseconds);
      if (active.length === 0) this.#sourceAttempts.delete(key); else this.#sourceAttempts.set(key, active);
    }
  }

  snapshot(): Readonly<{
    challenges: readonly Readonly<Pick<ChallengeState, "accountDigest" | "expiresAt" | "sourceDigest" | "state">>[];
    sessions: readonly Readonly<Pick<SessionState, "accountDigest" | "expiresAt" | "verifiedWebAuthnAssertion">>[];
  }> {
    return Object.freeze({
      challenges: Object.freeze([...this.#challenges.values()].map((value) => Object.freeze({
        accountDigest: value.accountDigest,
        expiresAt: value.expiresAt,
        sourceDigest: value.sourceDigest,
        state: value.state,
      }))),
      sessions: Object.freeze([...this.#sessions.values()].map((value) => Object.freeze({
        accountDigest: value.accountDigest,
        expiresAt: value.expiresAt,
        verifiedWebAuthnAssertion: value.verifiedWebAuthnAssertion,
      }))),
    });
  }

  #assertAccountAvailable(accountDigest: string): void {
    const state = this.#failures.get(accountDigest);
    if (state?.lockedUntil !== undefined && this.#now() < state.lockedUntil) throw new Error("ACCOUNT_LOCKED");
  }

  #recordSourceAttempt(sourceDigest: string): void {
    const now = this.#now();
    const attempts = (this.#sourceAttempts.get(sourceDigest) ?? [])
      .filter((time) => now - time < WEBAUTHN_PROFILE.sourceAttemptWindowMilliseconds);
    if (attempts.length >= WEBAUTHN_PROFILE.maximumAttemptsPerSource) throw new Error("SOURCE_RATE_LIMITED");
    attempts.push(now);
    this.#sourceAttempts.set(sourceDigest, attempts);
  }
}
