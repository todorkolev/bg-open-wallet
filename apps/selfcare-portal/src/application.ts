import { ChallengeSessionStore } from "./challenge-session-store.ts";
import { authorizeRecovery, type RecoveryRequest } from "./recovery-policy.ts";
import { OpaqueReceiptStore, type OpaqueReceipt } from "./receipts.ts";
import { PurposeBoundRouter } from "./router.ts";
import { type CredentialResolver, type WebAuthnAssertion } from "./webauthn.ts";
import { WEBAUTHN_PROFILE } from "./profile.ts";
import type { RightsState } from "./profile.ts";

export interface AuthoritativeUnit {
  readonly state: "INSTALLED" | "OPERATIONAL" | "VALID" | "REVOKED" | "PENDING";
  readonly unitReference: string;
}

export interface SelfCareAuthority {
  listUnits(accountDigest: string): readonly AuthoritativeUnit[];
  lifecycleAction(accountDigest: string, action: "HOLD" | "REVOKE"): Readonly<{ state: "PENDING" | "ACCEPTED" }>;
}

const UNIT_STATES = Object.freeze(["INSTALLED", "OPERATIONAL", "VALID", "REVOKED", "PENDING"] as const);
const LIFECYCLE_STATES = Object.freeze(["PENDING", "ACCEPTED"] as const);

function unitDto(value: unknown): AuthoritativeUnit {
  if (value === null || Array.isArray(value) || typeof value !== "object") throw new Error("AUTHORITY_PAYLOAD_REJECTED");
  const unit = value as Record<string, unknown>;
  if (typeof unit.unitReference !== "string" || !UNIT_STATES.includes(unit.state as never)) {
    throw new Error("AUTHORITY_PAYLOAD_REJECTED");
  }
  return Object.freeze({ unitReference: unit.unitReference, state: unit.state as AuthoritativeUnit["state"] });
}

function lifecycleState(value: unknown): "PENDING" | "ACCEPTED" {
  if (!LIFECYCLE_STATES.includes(value as never)) throw new Error("AUTHORITY_PAYLOAD_REJECTED");
  return value as "PENDING" | "ACCEPTED";
}

const unavailableAuthority: SelfCareAuthority = Object.freeze({
  listUnits() { throw new Error("AUTHORITY_UNAVAILABLE"); },
  lifecycleAction() { throw new Error("AUTHORITY_UNAVAILABLE_PENDING"); },
});

export class SelfCareApplication {
  readonly router: PurposeBoundRouter;
  readonly #authority: SelfCareAuthority;
  readonly #receipts: OpaqueReceiptStore;
  readonly #store: ChallengeSessionStore;

  constructor(options: Readonly<{
    authority?: SelfCareAuthority;
    receipts?: OpaqueReceiptStore;
    resolver?: CredentialResolver;
    router?: PurposeBoundRouter;
    store?: ChallengeSessionStore;
  }> = {}) {
    this.#store = options.store ?? new ChallengeSessionStore(undefined, undefined, options.resolver);
    this.router = options.router ?? new PurposeBoundRouter();
    this.#authority = options.authority ?? unavailableAuthority;
    this.#receipts = options.receipts ?? new OpaqueReceiptStore();
  }

  beginAuthentication(accountReference: string, source: string) {
    const issued = this.#store.issueChallenge(accountReference, source);
    return Object.freeze({
      challenge: issued.challenge,
      expiresAt: issued.expiresAt,
      publicKey: Object.freeze({
        allowCredentials: Object.freeze([]),
        attestation: WEBAUTHN_PROFILE.attestationConveyance,
        challenge: issued.challenge,
        rpId: WEBAUTHN_PROFILE.rpId,
        timeout: WEBAUTHN_PROFILE.challengeTtlMilliseconds,
        userVerification: WEBAUTHN_PROFILE.userVerificationRequirement,
      }),
    });
  }

  completeAuthentication(accountReference: string, source: string, assertion: WebAuthnAssertion) {
    return this.#store.completeAuthentication(accountReference, source, assertion);
  }

  cancelAuthentication(challenge: string): void {
    this.#store.cancelChallenge(challenge);
  }

  listUnits(sessionId: string): readonly AuthoritativeUnit[] {
    const authorization = this.#store.authorize(sessionId);
    return Object.freeze(this.#authority.listUnits(authorization.accountDigest).map(unitDto));
  }

  lifecycleAction(sessionId: string, csrfToken: string, action: "HOLD" | "REVOKE"): OpaqueReceipt {
    const authorization = this.#store.authorize(sessionId, csrfToken);
    const result = this.#authority.lifecycleAction(authorization.accountDigest, action);
    return this.#receipts.issue("wallet-provider", lifecycleState(result.state));
  }

  recovery(sessionId: string | undefined, csrfToken: string | undefined, request: RecoveryRequest) {
    if (sessionId === undefined) return authorizeRecovery(request, false);
    const authorization = this.#store.authorizeRecovery(sessionId, csrfToken ?? "");
    return authorizeRecovery(request, authorization.verifiedWebAuthnAssertion);
  }

  notice(sessionId: string, csrfToken: string) {
    this.#store.authorize(sessionId, csrfToken);
    return this.router.notice();
  }

  support(sessionId: string, csrfToken: string, runScope: string) {
    this.#store.authorize(sessionId, csrfToken);
    return this.router.support(runScope);
  }

  rights(controller: string, state: RightsState = "intake") {
    return this.router.rights(controller, state);
  }

  snapshot() {
    return Object.freeze({ receipts: this.#receipts.snapshot(), routes: this.router.snapshot(), security: this.#store.snapshot() });
  }
}
