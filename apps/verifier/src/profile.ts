import type { VerifierExecutionProfile } from "../../../packages/rp-sdk/src/index.ts";

export type Locale = "bg" | "en";

export const E2E_PROFILE = "SYNTHETIC_E2E_V1";
export const FULL_PROFILE = "SYNTHETIC_FULL_V1";
export const AGE_PROOF_CHANNEL = "AGE_AT_LEAST_18_V1";
export const BROWSER_CHANNEL = "BROWSER_INTERMEDIARY";

export const BROWSER_INTERMEDIARY = Object.freeze({
  rpId: "rp-syn-browser-intermediary",
  origin: "https://egov-login.rp.bg-open-wallet.test",
});
export const MEMBERSHIP_TYPE = "urn:bg-open-wallet:synthetic:demo-membership:1";

export interface UseCaseText {
  readonly legalName: string;
  readonly purpose: string;
  readonly controller: string;
  readonly recipient: string;
  readonly disclosureLabels: readonly string[];
}

export interface RegisteredUseCase {
  readonly useCaseId: string;
  readonly rpId: string;
  readonly channel: "ONLINE_OPENID4VP" | "PROXIMITY_ISO_18013_5" | typeof AGE_PROOF_CHANNEL | typeof BROWSER_CHANNEL;
  readonly intendedUse: string;
  readonly requestedClaims: readonly string[];
  readonly lawfulBasis: "NOT_APPLICABLE_SYNTHETIC";
  readonly lawfulBasisSource: "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL";
  readonly retention: string;
  readonly bg: UseCaseText;
  readonly en: UseCaseText;
}

export const REGISTERED_USE_CASES: Readonly<Record<string, RegisteredUseCase>> = Object.freeze({
  "RP-SYN-EGOV-LOGIN": Object.freeze({
    useCaseId: "RP-SYN-EGOV-LOGIN",
    rpId: "rp-syn-egov-login",
    channel: "ONLINE_OPENID4VP",
    intendedUse: "SYNTHETIC_EGOV_ACCOUNT_LOGIN",
    requestedClaims: Object.freeze(["family_name", "given_name", "personal_administrative_number"]),
    lawfulBasis: "NOT_APPLICABLE_SYNTHETIC",
    lawfulBasisSource: "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL",
    retention: "ONE_TIME_DELIVERY_DELETE_MAX_15_MINUTES_NO_BACKUP",
    bg: Object.freeze({
      legalName: "Електронна услуга за вход",
      purpose: "Вход в електронната услуга",
      controller: "Администратор на услугата за вход",
      recipient: "Електронна услуга за вход",
      disclosureLabels: Object.freeze(["Фамилно име", "Собствено име", "Синтетичен административен номер"]),
    }),
    en: Object.freeze({
      legalName: "e-Government Sign-In Service",
      purpose: "Sign in to the e-government service",
      controller: "Sign-in service controller",
      recipient: "e-Government Sign-In Service",
      disclosureLabels: Object.freeze(["Family name", "Given name", "Synthetic administrative number"]),
    }),
  }),
  "RP-SYN-AGE-CHECK": Object.freeze({
    useCaseId: "RP-SYN-AGE-CHECK",
    rpId: "rp-syn-age-check",
    channel: "PROXIMITY_ISO_18013_5",
    intendedUse: "SYNTHETIC_AGE_OVER_18_CHECK",
    requestedClaims: Object.freeze(["age_over_18"]),
    lawfulBasis: "NOT_APPLICABLE_SYNTHETIC",
    lawfulBasisSource: "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL",
    retention: "LOCAL_TYPED_BOOLEAN_DELETE_MAX_15_MINUTES_NO_BACKUP",
    bg: Object.freeze({
      legalName: "Проверка за навършени 18 години",
      purpose: "Проверка само дали лицето е навършило 18 години",
      controller: "Администратор на проверката за възраст",
      recipient: "Терминал за проверка на възраст",
      disclosureLabels: Object.freeze(["Навършени 18 години — да или не"]),
    }),
    en: Object.freeze({
      legalName: "Proof-of-age verifier",
      purpose: "Verify only whether the person is at least 18 years old",
      controller: "Proof-of-age check controller",
      recipient: "Proof-of-age terminal",
      disclosureLabels: Object.freeze(["Over 18 — yes or no"]),
    }),
  }),
});

export const REGISTERED_USE_CASE_IDS = Object.freeze(Object.keys(REGISTERED_USE_CASES));

const fullUseCases: Readonly<Record<string, RegisteredUseCase>> = Object.freeze({
  "RP-SYN-DEMO-MEMBERSHIP-B": Object.freeze({
    useCaseId: "RP-SYN-DEMO-MEMBERSHIP-B",
    rpId: "rp-syn-demo-membership-b",
    channel: AGE_PROOF_CHANNEL,
    intendedUse: "SYNTHETIC_DEMO_MEMBERSHIP",
    requestedClaims: Object.freeze(["age_at_least_18"]),
    lawfulBasis: "NOT_APPLICABLE_SYNTHETIC",
    lawfulBasisSource: "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL",
    retention: "ONE_TIME_DELIVERY_DELETE_MAX_15_MINUTES_NO_BACKUP",
    bg: Object.freeze({
      legalName: "Доказателство за навършени 18 години",
      purpose: "Провери само дали лицето е навършило 18 години",
      controller: "Услуга за членство B",
      recipient: "Услуга за членство B",
      disclosureLabels: Object.freeze(["Навършени 18 години"]),
    }),
    en: Object.freeze({
      legalName: "Proof of age 18 or over",
      purpose: "Verify only whether the person is at least 18 years old",
      controller: "Membership service B",
      recipient: "Membership service B",
      disclosureLabels: Object.freeze(["At least 18 years old"]),
    }),
  }),
  "RP-SYN-DEMO-MEMBERSHIP-A": Object.freeze({
    useCaseId: "RP-SYN-DEMO-MEMBERSHIP-A",
    rpId: "rp-syn-demo-membership-a",
    channel: BROWSER_CHANNEL,
    intendedUse: "SYNTHETIC_DEMO_MEMBERSHIP",
    requestedClaims: Object.freeze(["given_name", "member"]),
    lawfulBasis: "NOT_APPLICABLE_SYNTHETIC",
    lawfulBasisSource: "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL",
    retention: "ONE_TIME_DELIVERY_DELETE_MAX_15_MINUTES_NO_BACKUP",
    bg: Object.freeze({
      legalName: "Проверка на членство през браузъра",
      purpose: "Провери членство чрез комбинирано представяне на собствено име и потвърждение за членство",
      controller: "Услуга за членство A",
      recipient: "Услуга за членство A",
      disclosureLabels: Object.freeze(["Собствено име", "Членство"]),
    }),
    en: Object.freeze({
      legalName: "Browser membership verification",
      purpose: "Verify membership using a combined presentation of given name and membership status",
      controller: "Membership service A",
      recipient: "Membership service A",
      disclosureLabels: Object.freeze(["Given name", "Membership"]),
    }),
  }),
});

const allUseCases = Object.freeze({ ...REGISTERED_USE_CASES, ...fullUseCases });
const allUseCaseIds = Object.freeze(Object.keys(allUseCases));

export function availableUseCaseIds(profile: VerifierExecutionProfile): readonly string[] {
  return profile === FULL_PROFILE ? allUseCaseIds : REGISTERED_USE_CASE_IDS;
}

export function registeredUseCase(useCaseId: string, profile: VerifierExecutionProfile = E2E_PROFILE): RegisteredUseCase {
  const cases = profile === FULL_PROFILE ? allUseCases : REGISTERED_USE_CASES;
  const value = Object.hasOwn(cases, useCaseId) ? cases[useCaseId] : undefined;
  if (value === undefined) throw new Error("UNREGISTERED_USE_CASE_REJECTED");
  return value;
}
