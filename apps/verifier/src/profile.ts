export type Locale = "bg" | "en";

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
  readonly channel: "ONLINE_OPENID4VP" | "PROXIMITY_ISO_18013_5";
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
      legalName: "Синтетична електронна услуга за вход — тест",
      purpose: "Вход в изолирана синтетична електронна услуга",
      controller: "Синтетичен администратор на услугата за вход — тест",
      recipient: "Синтетична услуга за вход — тест",
      disclosureLabels: Object.freeze(["Фамилно име", "Собствено име", "Синтетичен административен номер"]),
    }),
    en: Object.freeze({
      legalName: "Synthetic e-government login service — test",
      purpose: "Sign in to an isolated synthetic e-government service",
      controller: "Synthetic controller for the login service — test",
      recipient: "Synthetic login service — test",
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
      legalName: "Синтетичен проверител на възраст — тест",
      purpose: "Проверка само дали лицето е навършило 18 години",
      controller: "Синтетичен администратор на проверката за възраст — тест",
      recipient: "Синтетичен терминал за проверка на възраст — тест",
      disclosureLabels: Object.freeze(["Навършени 18 години — да или не"]),
    }),
    en: Object.freeze({
      legalName: "Synthetic proof-of-age verifier — test",
      purpose: "Verify only whether the person is at least 18 years old",
      controller: "Synthetic controller for the proof-of-age check — test",
      recipient: "Synthetic proof-of-age terminal — test",
      disclosureLabels: Object.freeze(["Over 18 — yes or no"]),
    }),
  }),
});

export const REGISTERED_USE_CASE_IDS = Object.freeze(Object.keys(REGISTERED_USE_CASES));

export function registeredUseCase(useCaseId: string): RegisteredUseCase {
  const value = Object.hasOwn(REGISTERED_USE_CASES, useCaseId) ? REGISTERED_USE_CASES[useCaseId] : undefined;
  if (value === undefined) throw new Error("UNREGISTERED_USE_CASE_REJECTED");
  return value;
}
