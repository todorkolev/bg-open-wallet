export type Locale = "bg" | "en";

export const WEBAUTHN_PROFILE = Object.freeze({
  specification: "WEB_AUTHENTICATION_LEVEL_2_2021_04_08",
  rpId: "selfcare.bg-open-wallet.test",
  allowedOrigins: Object.freeze(["https://selfcare.bg-open-wallet.test"]),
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

export const HOLDER_LIFECYCLE_PROFILE = Object.freeze({
  maximumOperationalWalletUnits: 1,
  replacement: "ONE_FOR_ONE_AFTER_TERMINAL_REVOCATION",
  minimumIndependentCredentials: 1,
  recommendedIndependentCredentials: 2,
  smsOrEmailOnlyRecovery: "PROHIBITED",
  privateKeyRestore: "PROHIBITED",
  lostUnitPrerequisite: "COMPLETE_UNIT_TERMINAL_WIA_KA_INVALID_OUTBOX_COMMIT",
  lostUnitOverlap: "PROHIBITED",
  terminalRevocation: "IRREVERSIBLE",
  activationKinds: Object.freeze(["INITIAL", "ORDINARY_REISSUANCE", "LOST_UNIT_REPLACEMENT"] as const),
});

export const NOTICE_PROFILE = Object.freeze({
  sink: "synthetic-notification-sink-v1",
  template: "UNIT_REVOKED_BG_EN_V1",
  enqueueWithinMilliseconds: 60_000,
  acknowledgementWithinMilliseconds: 30_000,
  retrySeconds: Object.freeze([0, 60, 300, 900, 3_600]),
  maximumAttempts: 5,
  terminalWithinMilliseconds: 86_400_000,
  payloadTtlMilliseconds: 86_400_000,
  receiptMetadataTtlMilliseconds: 2_592_000_000,
});

export const SUPPORT_PROFILE = Object.freeze({
  adapter: "ADP-SUPPORT",
  payloadTtlMilliseconds: 86_400_000,
  metadataTtlMilliseconds: 2_592_000_000,
  backup: "PROHIBITED",
  crossCaseGraph: "PROHIBITED",
});

export const RIGHTS_STATES = Object.freeze([
  "intake", "verification", "scoped", "store", "processor", "backup",
  "partial", "retained", "completed",
] as const);

export const WORKLOAD_AUTHORITY = "CTR-035_WORKLOAD_ONLY_NOT_HOLDER_AUTHENTICATION" as const;

export type RightsState = (typeof RIGHTS_STATES)[number];

export const SCREEN_PATHS = Object.freeze(["/", "/status", "/recovery", "/notices", "/support", "/rights"] as const);

export const LABELS = Object.freeze({
  bg: Object.freeze({
    language: "English",
    title: "Независима грижа за портфейла",
    synthetic: "Само синтетичен тест — не е реална услуга, доставка или правно одобрение.",
    homeHeading: "Защитен достъп без изгубеното устройство",
    homeBody: "Влезте с независим ключ за достъп, за да управлявате едно устройство.",
    statusHeading: "Състояние на устройството",
    statusBody: "Показват се само непрозрачни препратки и авторитетни състояния.",
    recoveryHeading: "Възстановяване и замяна",
    recoveryBody: "Независимо WebAuthn потвърждение е задължително. Частен ключ не се възстановява.",
    noticesHeading: "Известие за прекратено устройство",
    noticesBody: "Статичен двуезичен текст и еднократна препратка към синтетична пощенска кутия.",
    supportHeading: "Техническа помощ и сигнал за сигурност",
    supportBody: "Изберете изрично минималната информация за синтетичния канал за помощ.",
    rightsHeading: "Права при конкретен администратор",
    rightsBody: "Изберете администратор и обхват. Резултатите не се обединяват между администратори.",
    navigation: "Основна навигация",
  }),
  en: Object.freeze({
    language: "Български",
    title: "Independent wallet self-care",
    synthetic: "Synthetic test only — not a real service, delivery, or legal approval.",
    homeHeading: "Secure access without the lost device",
    homeBody: "Sign in with an independent passkey to manage one device.",
    statusHeading: "Device status",
    statusBody: "Only opaque references and authoritative states are shown.",
    recoveryHeading: "Recovery and replacement",
    recoveryBody: "Independent WebAuthn verification is mandatory. No private key is restored.",
    noticesHeading: "Terminal device notice",
    noticesBody: "Static bilingual text and a one-time reference to the synthetic mailbox.",
    supportHeading: "Technical support and security report",
    supportBody: "Explicitly select the minimum information for the synthetic support route.",
    rightsHeading: "Rights with a specific controller",
    rightsBody: "Choose a controller and scope. Results are never joined across controllers.",
    navigation: "Primary navigation",
  }),
});
