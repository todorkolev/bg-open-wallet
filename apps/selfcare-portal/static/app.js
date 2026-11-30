const copy = {
  bg: {
    statusTitle: "Състояние на устройството", recoveryTitle: "Възстановяване и замяна",
    homeIntro: "Управлявайте свързаните устройства, временното блокиране, прекратяването на достъпа и прехвърлянето към ново устройство.",
    statusIntro: "Прегледайте състоянието на свързаните устройства и блокирайте или прекратете достъпа при загубено устройство.",
    recoveryIntro: "Настройте независим ключ за възстановяване, вижте указанията за прехвърляне и потвърдете активирането на ново устройство.",
    noticesTitle: "Известия", supportTitle: "Техническа помощ", operationReceipt: "Номер на действието",
    noticesIntro: "За да прочетете известие за прекратен достъп, отворете пощенската кутия с еднократния код.",
    supportIntro: "За техническа помощ или сигнал за сигурност използвайте контакта, публикуван от доставчика на портфейла.",
    supportPrivacy: "Споделете само необходимото за случая. Пазете ключовете за достъп и кодовете за свързване в тайна.",
    skip: "Към съдържанието", brand: "Български цифров портфейл", language: "Език", title: "Управление на портфейла", signIn: "Вход с ключ за достъп", account: "Код на профила",
    prepareLogin: "Подготви вход", confirmLogin: "Потвърди с ключ за достъп", enroll: "Настройте независим ключ за възстановяване",
    enrollDetails: "Използвайте данните от започнатото активиране. Изберете ключ за достъп, който ще остане достъпен, ако загубите устройството с портфейла.",
    attempt: "Номер на активирането", secret: "Код за свързване от портфейла", prepareEnroll: "Подготви записване",
    confirmEnroll: "Създай ключ за достъп", cancel: "Отмени", units: "Устройства", logout: "Излез",
    refresh: "Обнови устройствата", selectUnit: "Устройство за действието", selectPlaceholder: "Изберете устройство",
    action: "Действие при загубено устройство", hold: "Блокирай достъпа временно", revoke: "Спри достъпа от това устройство",
    revokeDetails: "Действието засяга само избраното устройство. Окончателното прекратяване е необратимо.",
    confirmAction: "Потвърди действието с ключ за достъп", migration: "Прехвърляне към ново устройство",
    migrationDetails: "Изберете вид запис за указания. Изборът на конкретните записи и криптирането на файла за прехвърляне се извършват в стария портфейл.",
    scope: "Записи за прехвърляне", log: "Дневник на действията", deviceBound: "Удостоверение, обвързано с устройство",
    transferable: "Прехвърляемо удостоверение", mode: "Начин на прехвърляне", guidance: "Покажи указания",
    SELECTED_ENTRIES: "Избрани записи", METADATA_FOR_REISSUANCE: "Данни за преиздаване", FULL_TRANSFER: "Пълно прехвърляне",
    SELECT_LOG_ENTRIES_IN_SOURCE: "Изберете записи от дневника в стария портфейл.",
    SELECT_METADATA_FOR_ISSUER_REISSUANCE: "Изберете данните, нужни на издателя за преиздаване на удостоверението на новото устройство.",
    SELECT_ELIGIBLE_CREDENTIAL_FOR_FULL_TRANSFER: "Изберете допустимо удостоверение за пълно прехвърляне.",
    EXPORT_ENCRYPTED_TS10_ON_SOURCE: "Създайте криптиран файл за прехвърляне в стария портфейл. Частните ключове остават на устройството, което ги е създало.",
    APPROVE_FRESH_UNIT_WITH_PASSKEY: "Потвърдете активирането на новото устройство с независимия ключ за достъп.",
    IMPORT_AND_CHECK_PER_ITEM_RESULTS_ON_DESTINATION: "Отворете криптирания файл за прехвърляне в новия портфейл и проверете резултата за всеки запис.",
    activation: "Потвърдете активирането на ново устройство", confirmActivation: "Потвърди активирането с ключ за достъп",
    authReady: "Входът е подготвен. Потвърдете с ключа си.", signedIn: "Влязохте с независимия си ключ.", signedOut: "Излязохте от защитената сесия.",
    enrollmentReady: "Записването е подготвено. Създайте ключ за достъп.", cancelled: "Действието е отменено.",
    enrolled: "Ключът е записан. Завършете активирането в портфейла и влезте тук с ключа си.",
    loaded: "Състоянията на устройствата са обновени.", empty: "Няма устройства за този профил.",
    unknownStatus: "Неизвестно състояние",
    INSTALLED: "Инсталирано", OPERATIONAL: "Активно", VALID: "Валидно", HELD: "Временно блокирано", REVOKED: "Окончателно прекратено",
    PENDING: "Действието се обработва.", ACTIVATION_APPROVED: "Активирането е потвърдено. Довършете го в новия портфейл.",
    home: "Управление на портфейла", rights: "Права върху личните данни", navigation: "Раздели",
    rightsIntro: "За достъп, поправка или изтриване на личните ви данни се обърнете към администратора, който ги обработва.",
    rightsNext: "Можете да подадете искане в тестовата среда без вход или портфейл.",
    rightsController: "Администратор на личните данни", chooseController: "Изберете администратор",
    walletController: "Доставчик на портфейла", pidController: "Издател на данни за самоличност",
    egovController: "Тестова електронна услуга", submitRights: "Подай искане",
    rightsReceived: (receipt) => `Искането е получено. Входящ номер: ${receipt}`,
    RIGHTS_CONTROLLER_REJECTED: "Изберете администратор от списъка.",
    mailboxUnavailable: "Връзката към пощенската кутия е недостъпна.",
    operation: "Резултат от действието", operationAction: "Действие", operationOutcome: "Резултат", operationNext: "Следваща стъпка",
    mailbox: "Отвори пощенската кутия", readNotice: "Използвайте еднократния код от известието, за да го прочетете в пощенската кутия.",
    checkStatus: "Можете да обновите списъка, за да проверите състоянието на устройството.",
    confirmTarget: (action, unit) => `Потвърждавате „${action}“ за устройство ${unit}.`,
    PROFILE_DISABLED: "Управлението на портфейла в момента е недостъпно.",
    ASSERTION_REJECTED: "Потвърждението е отказано. Подгответе ново потвърждение.",
    ENROLLMENT_REFUSED: "Записването е отказано. Проверете данните за активиране.",
    ENROLLMENT_EXPIRED: "Срокът за записване изтече. Подгответе го отново.",
    SESSION_EXPIRED: "Защитената сесия изтече. Влезте отново.", SOURCE_RATE_LIMITED: "Твърде много опити. Опитайте по-късно.",
    UNIT_REFERENCE_REJECTED: "Обновете списъка и изберете устройство.", UNIT_TERMINAL: "Устройството вече е окончателно прекратено.",
    error: "Действието не завърши. Проверете състоянието, преди да опитате отново.",
    passkeyUnavailable: "За тази стъпка е необходим браузър с поддръжка на ключове за достъп.",
  },
  en: {
    statusTitle: "Device status", recoveryTitle: "Recovery and replacement",
    homeIntro: "Manage linked devices, temporary hold, access revocation and moving to a new device.",
    statusIntro: "Check the status of linked devices and temporarily hold or revoke access for a lost device.",
    recoveryIntro: "Set up an independent recovery passkey, review transfer guidance and approve activation of a new device.",
    noticesTitle: "Notices", supportTitle: "Technical support", operationReceipt: "Action reference",
    noticesIntro: "To read a notice of revoked access, open the mailbox with the one-time code.",
    supportIntro: "For technical help or to report a security issue, use the contact published by your wallet provider.",
    supportPrivacy: "Share only the details needed for the case. Keep passkeys and linking codes private.",
    skip: "Skip to content", brand: "BG Open Wallet", language: "Language", title: "Manage your wallet", signIn: "Sign in with a passkey", account: "Account reference",
    prepareLogin: "Prepare sign-in", confirmLogin: "Confirm with a passkey", enroll: "Set up an independent recovery passkey",
    enrollDetails: "Use the details from your pending activation. Choose a passkey you can still access if you lose the device that holds your wallet.",
    attempt: "Activation reference", secret: "Linking code from your wallet", prepareEnroll: "Prepare enrollment",
    confirmEnroll: "Create passkey", cancel: "Cancel", units: "Devices", logout: "Sign out",
    refresh: "Refresh devices", selectUnit: "Device for this action", selectPlaceholder: "Choose a device",
    action: "Action for a lost device", hold: "Temporarily block access from this device", revoke: "Revoke access from this device",
    revokeDetails: "This action applies to the selected device only. Permanent revocation cannot be undone.",
    confirmAction: "Confirm the action with a passkey", migration: "Move to a new device",
    migrationDetails: "Choose a record type for guidance. Select individual records and encrypt the transfer file in your old wallet.",
    scope: "Records to move", log: "Transaction log", deviceBound: "Device-bound credential", transferable: "Transferable credential",
    mode: "Transfer choice", guidance: "Show guidance", SELECTED_ENTRIES: "Selected entries",
    METADATA_FOR_REISSUANCE: "Metadata for reissuance", FULL_TRANSFER: "Full transfer",
    SELECT_LOG_ENTRIES_IN_SOURCE: "Select transaction log entries in your old wallet.",
    SELECT_METADATA_FOR_ISSUER_REISSUANCE: "Select the metadata the issuer needs to reissue the credential to your new device.",
    SELECT_ELIGIBLE_CREDENTIAL_FOR_FULL_TRANSFER: "Select an eligible credential for full transfer.",
    EXPORT_ENCRYPTED_TS10_ON_SOURCE: "Create an encrypted transfer file in your old wallet. Private keys stay on the device that created them.",
    APPROVE_FRESH_UNIT_WITH_PASSKEY: "Use your independent recovery passkey to approve activation of the new device.",
    IMPORT_AND_CHECK_PER_ITEM_RESULTS_ON_DESTINATION: "Open the encrypted transfer file in your new wallet and check the result for each item.",
    activation: "Approve activation of a new device", confirmActivation: "Approve activation with a passkey",
    authReady: "Sign-in is ready. Confirm with your passkey.", signedIn: "You signed in with your independent passkey.",
    signedOut: "You signed out of your protected session.", enrollmentReady: "Enrollment is ready. Create your passkey.",
    cancelled: "Action cancelled.", enrolled: "Your passkey is saved. Finish activation in the wallet, then sign in here.",
    loaded: "Device statuses are up to date.", empty: "There are no devices for this account.",
    unknownStatus: "Unknown status",
    INSTALLED: "Installed", OPERATIONAL: "Operational", VALID: "Valid", HELD: "Temporarily held", REVOKED: "Permanently revoked",
    PENDING: "The action is still processing.", ACTIVATION_APPROVED: "Activation approved. Finish activating in the new wallet.",
    home: "Manage your wallet", rights: "Personal data rights", navigation: "Sections",
    rightsIntro: "To access, correct or delete your personal data, contact the controller that processes it.",
    rightsNext: "You can submit a request in this test environment without signing in or using a wallet.",
    rightsController: "Data controller", chooseController: "Choose a controller",
    walletController: "Wallet provider", pidController: "Identity data issuer",
    egovController: "Test e-government service", submitRights: "Submit request",
    rightsReceived: (receipt) => `Your request was received for review. Receipt reference: ${receipt}`,
    RIGHTS_CONTROLLER_REJECTED: "Choose a controller from the list.",
    mailboxUnavailable: "The mailbox link is unavailable.",
    operation: "Action result", operationAction: "Action", operationOutcome: "Outcome", operationNext: "Next step",
    mailbox: "Open the mailbox", readNotice: "Use the one-time code from the sender to read the notice in the mailbox.",
    checkStatus: "Refresh the device list to check the device status.",
    confirmTarget: (action, unit) => `Confirm “${action}” for device ${unit}.`,
    PROFILE_DISABLED: "Wallet management is currently unavailable.",
    ASSERTION_REJECTED: "The confirmation was refused. Prepare a new confirmation.",
    ENROLLMENT_REFUSED: "Enrollment was refused. Check your activation details.", ENROLLMENT_EXPIRED: "Enrollment expired. Prepare it again.",
    SESSION_EXPIRED: "Your protected session expired. Sign in again.", SOURCE_RATE_LIMITED: "Too many attempts. Try again later.",
    UNIT_REFERENCE_REJECTED: "Refresh the list and choose a device.", UNIT_TERMINAL: "This device has already been permanently revoked.",
    error: "The action could not be completed. Check the status before trying again.",
    passkeyUnavailable: "This step requires a browser that supports passkeys.",
  },
};

const deviceStates = new Set(["INSTALLED", "OPERATIONAL", "VALID", "HELD", "REVOKED", "PENDING"]);
const rpId = "selfcare.bg-open-wallet.test";
const api = "/api/selfcare/";
const auth = "/auth/selfcare/";
const $ = (id) => document.getElementById(id);
const modes = {
  TRANSACTION_LOG: ["SELECTED_ENTRIES"],
  DEVICE_BOUND_CREDENTIAL: ["METADATA_FOR_REISSUANCE"],
  TRANSFERABLE_CREDENTIAL: ["METADATA_FOR_REISSUANCE", "FULL_TRANSFER"],
};
let locale = new URLSearchParams(location.search).get("lang") === "en" ? "en" : "bg";
let enrollment;
let login;
let session;
let expiryTimer;
let inventory = [];
let steps = [];
let notice;
let failure;
let busy = false;
let pageActive = true;
let operation;
let rightsReceipt;
let mailboxUrl;
const pages = {
  "/": ["home", "title", "homeIntro"],
  "/status": ["status", "statusTitle", "statusIntro"],
  "/recovery": ["recovery", "recoveryTitle", "recoveryIntro"],
  "/notices": ["notices", "noticesTitle"],
  "/support": ["support", "supportTitle"],
  "/rights": ["rights", "rights"],
};
const publicViews = ["rights", "notices", "support"];
let page;
let title;
let intro;

function orderSections(container, first, second) {
  if (container.firstElementChild !== first) container.append(first, second);
}

function applyRoute(pathname, moveFocus = false) {
  [page, title, intro] = pages[pathname] ?? pages["/"];
  const isPublic = publicViews.includes(page);
  $("wallet-view").hidden = isPublic;
  for (const view of publicViews) $(view + "-view").hidden = view !== page;
  for (const [, [view]] of Object.entries(pages)) {
    const link = $(view + "-link");
    if (view === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (!isPublic) {
    $("wallet-heading").dataset.copy = title;
    $("wallet-intro").dataset.copy = intro;
    if (page === "recovery") {
      orderSections($("signed-out"), $("enroll-section"), $("sign-in"));
      orderSections($("protected"), $("migration-section"), $("units-section"));
    } else {
      orderSections($("signed-out"), $("sign-in"), $("enroll-section"));
      orderSections($("protected"), $("units-section"), $("migration-section"));
    }
    $("sign-in").classList.toggle("section-active", page === "status");
    $("enroll-section").classList.toggle("section-active", page === "recovery");
    $("units-section").classList.toggle("section-active", page === "status");
    $("migration-section").classList.toggle("section-active", page === "recovery");
  }
  translate();
  if (page === "notices" && !mailboxUrl) void loadMailbox();
  if (moveFocus) $(isPublic ? page + "-heading" : "wallet-heading").focus();
}

function translate() {
  document.documentElement.lang = locale;
  document.title = copy[locale][title];
  for (const [path, [view]] of Object.entries(pages)) $(view + "-link").href = path + "?lang=" + locale;
  renderMailbox();
  document.querySelectorAll("[data-label]").forEach((node) => node.setAttribute("aria-label", copy[locale][node.dataset.label]));
  $("language").lang = locale === "bg" ? "en" : "bg";
  $("language").textContent = locale === "bg" ? "English" : "Български";
  document.querySelectorAll("[data-copy]").forEach((node) => { node.textContent = copy[locale][node.dataset.copy]; });
  setMessage(notice, failure);
  renderUnits();
  renderOperation();
  renderSteps();
  renderModes();
}

function renderMailbox() {
  if (mailboxUrl) {
    mailboxUrl.searchParams.set("lang", locale);
    $("mailbox-link").href = $("notices-mailbox-link").href = mailboxUrl.href;
  }
  $("mailbox-link").hidden = !mailboxUrl || operation?.state !== "REVOKED";
  $("notices-mailbox-link").hidden = !mailboxUrl;
}

async function loadMailbox() {
  try {
    const value = await send(api + "config");
    const url = new URL(value.mailboxUrl);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error();
    mailboxUrl = url;
    renderMailbox();
  } catch {
    if (page === "notices") setMessage(undefined, "mailboxUnavailable");
  }
}

$("rights-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    const controller = $("controller");
    const selected = controller.value;
    controller.disabled = $("submit-rights").disabled = true;
    try {
      const value = await send(api + "rights", { controller: selected });
      if (value.controller !== selected || value.state !== "intake" || !/^[A-Za-z0-9_-]{43}$/.test(value.receipt)) {
        throw new Error("error");
      }
      if (!pageActive || page !== "rights") return;
      rightsReceipt = value.receipt;
      setMessage("rightsReceived");
    } finally {
      controller.disabled = $("submit-rights").disabled = false;
    }
  });
});

function setMessage(status, error) {
  notice = status;
  failure = error;
  $("status").textContent = status === "rightsReceived" ? copy[locale].rightsReceived(rightsReceipt) : copy[locale][status] ?? "";
  $("error").textContent = copy[locale][error] ?? "";
}

function bytes(value) {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (char) => char.charCodeAt(0));
}

function base64url(value) {
  const binary = Array.from(new Uint8Array(value), (byte) => String.fromCharCode(byte)).join("");
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function timeout(issued) {
  const left = issued.expiresAt - Date.now();
  if (left <= 0) throw new Error("CHALLENGE_EXPIRED");
  return left;
}

async function readBoundedJson(response, limit = 131072) {
  if (!response.body) {
    const text = await response.text();
    if (text.length > limit) throw new Error("error");
    return JSON.parse(text);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > limit) throw new Error("error");
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
}

async function send(path, body, csrfToken) {
  const headers = {};
  const method = body === undefined ? "GET" : "POST";
  if (method === "POST") headers["Content-Type"] = "application/json";
  if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const response = await fetch(path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    credentials: path === api + "rights" || path === api + "config" ? "omit" : "same-origin", redirect: "error", cache: "no-store",
  });
  const value = await readBoundedJson(response);
  if (!response.ok) throw new Error(value.error);
  return value;
}

async function perform(action) {
  if (busy) return;
  busy = true;
  try {
    await action();
  } catch (error) {
    const code = error.message;
    if (["NotAllowedError", "AbortError"].includes(error.name)) {
      setMessage("cancelled");
    } else if (["SESSION_REJECTED", "SESSION_EXPIRED", "CSRF_REJECTED"].includes(code)) {
      clearSession();
      setMessage(undefined, "SESSION_EXPIRED");
    } else {
      setMessage(undefined, code === "CHALLENGE_EXPIRED" ? "ASSERTION_REJECTED" : Object.hasOwn(copy[locale], code) ? code : "error");
    }
  } finally {
    busy = false;
  }
}

function requirePasskeys() {
  if (location.hostname !== rpId || !globalThis.PublicKeyCredential || !navigator.credentials) {
    throw new Error("passkeyUnavailable");
  }
}

async function assertion(issued, allowCredentials = []) {
  requirePasskeys();
  const credential = await navigator.credentials.get({ publicKey: {
    challenge: bytes(issued.challenge), rpId, userVerification: "required", allowCredentials, timeout: timeout(issued),
  } });
  if (!credential) throw new Error("ASSERTION_REJECTED");
  return {
    challenge: issued.challenge, credentialId: base64url(credential.rawId),
    clientDataJSON: base64url(credential.response.clientDataJSON),
    authenticatorData: base64url(credential.response.authenticatorData), signature: base64url(credential.response.signature),
  };
}

function clearEnrollment() {
  enrollment = undefined;
  $("confirm-enroll").disabled = true;
  $("cancel-enroll").disabled = true;
}

function cancelEnrollment(issued) {
  return send(api + "enrollment/cancel", { ...issued.binding, challenge: issued.challenge }, issued.csrfToken);
}

$("enroll").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    requirePasskeys();
    if (enrollment) {
      const previous = enrollment;
      clearEnrollment();
      if (previous.expiresAt > Date.now()) await cancelEnrollment(previous);
    }
    const binding = { accountReference: $("enroll-account").value, attemptId: $("enroll-attempt").value };
    const bindingSecret = $("enroll-secret").value;
    $("enroll-secret").value = "";
    const issued = await send(api + "enrollment/start", { ...binding, bindingSecret });
    if (issued.state === "ENROLLED") {
      $("enroll").reset();
      $("login-account").value = binding.accountReference;
      setMessage("enrolled");
      $("login-account").focus();
      return;
    }
    enrollment = { ...issued, binding };
    $("confirm-enroll").disabled = false;
    $("cancel-enroll").disabled = false;
    setMessage("enrollmentReady");
    $("confirm-enroll").focus();
  });
});

$("cancel-enroll").addEventListener("click", () => void perform(async () => {
  const issued = enrollment;
  if (!issued) return;
  clearEnrollment();
  await cancelEnrollment(issued);
  setMessage("cancelled");
}));

$("confirm-enroll").addEventListener("click", () => void perform(async () => {
  const issued = enrollment;
  if (!issued) return;
  clearEnrollment();
  let credential;
  let proof;
  try {
    const account = issued.binding.accountReference;
    credential = await navigator.credentials.create({ publicKey: {
      challenge: bytes(issued.challenge), rp: { id: rpId, name: "BG Open Wallet" },
      user: { id: bytes(account), name: account, displayName: account },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      attestation: "none", timeout: timeout(issued),
    } });
    if (!credential) throw new DOMException("", "NotAllowedError");
    proof = await assertion({ challenge: issued.confirmation, expiresAt: issued.expiresAt }, [{ type: "public-key", id: credential.rawId }]);
  } catch (error) {
    await cancelEnrollment(issued).catch(() => {});
    throw error;
  }
  await send(api + "enrollment/complete", {
    ...issued.binding, challenge: issued.challenge, credentialId: base64url(credential.rawId),
    clientDataJSON: base64url(credential.response.clientDataJSON), attestationObject: base64url(credential.response.attestationObject),
    confirmationCredentialId: proof.credentialId, confirmationClientDataJSON: proof.clientDataJSON,
    confirmationAuthenticatorData: proof.authenticatorData, confirmationSignature: proof.signature,
  }, issued.csrfToken);
  $("enroll").reset();
  $("login-account").value = issued.binding.accountReference;
  setMessage("enrolled");
  $("login-account").focus();
}));

function clearSession() {
  clearTimeout(expiryTimer);
  if (enrollment) {
    const pending = enrollment;
    clearEnrollment();
    if (pending.expiresAt > Date.now()) void cancelEnrollment(pending).catch(() => {});
  }
  $("enroll").reset();
  session = undefined;
  inventory = [];
  steps = [];
  operation = undefined;
  renderOperation();
  $("protected").hidden = true;
  $("sign-in").hidden = false;
  $("enroll-section").hidden = false;
  $("activation").reset();
  renderUnits();
  renderSteps();
}

$("login").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    requirePasskeys();
    if (login) {
      const previous = login;
      login = undefined;
      $("confirm-login").disabled = $("cancel-login").disabled = true;
      if (previous.expiresAt > Date.now()) await send(auth + "cancel", { challenge: previous.challenge }).catch(() => {});
    }
    const issued = await send(auth + "start", { accountReference: $("login-account").value });
    if (!pageActive) return;
    login = issued;
    $("confirm-login").disabled = $("cancel-login").disabled = false;
    setMessage("authReady");
    $("confirm-login").focus();
  });
});

$("cancel-login").addEventListener("click", () => void perform(async () => {
  const issued = login;
  if (!issued) return;
  login = undefined;
  $("confirm-login").disabled = $("cancel-login").disabled = true;
  await send(auth + "cancel", { challenge: issued.challenge });
  setMessage("cancelled");
  $("login-account").focus();
}));

$("confirm-login").addEventListener("click", () => void perform(async () => {
  const issued = login;
  if (!issued) return;
  login = undefined;
  $("confirm-login").disabled = $("cancel-login").disabled = true;
  let proof;
  try {
    proof = await assertion(issued);
  } catch (error) {
    await send(auth + "cancel", { challenge: issued.challenge }).catch(() => {});
    throw error;
  }
  const nextSession = await send(auth + "complete", proof);
  if (!pageActive || !Number.isFinite(nextSession.expiresAt)) return;
  clearSession();
  session = nextSession;
  $("login").reset();
  $("sign-in").hidden = true;
  $("enroll-section").hidden = true;
  $("protected").hidden = false;
  expiryTimer = setTimeout(() => {
    clearSession();
    setMessage(undefined, "SESSION_EXPIRED");
    $("login-account").focus();
  }, Math.max(0, session.expiresAt - Date.now()));
  $("load-units").focus();
  setMessage("signedIn");
  await loadUnits(session);
}));

async function loadUnits(current) {
  if (!current) return;
  const value = await send(api + "units", undefined, current.csrfToken);
  if (current !== session) return;
  inventory = value.units;
  renderUnits();
}

function deviceStatus(state) {
  const words = copy[locale];
  return deviceStates.has(state) ? words[state] : words.unknownStatus;
}

function renderUnits() {
  const unitSelect = $("unit");
  const selection = unitSelect.value;
  unitSelect.replaceChildren(new Option(copy[locale].selectPlaceholder, ""));
  $("units-list").replaceChildren();
  for (const { unitReference, state } of inventory) {
    const item = document.createElement("li");
    const reference = document.createElement("code");
    reference.textContent = unitReference;
    const statusText = document.createElement("span");
    statusText.textContent = deviceStatus(state);
    item.dataset.state = state;
    item.append(reference, " ", statusText);
    $("units-list").append(item);
    if (state !== "REVOKED") unitSelect.add(new Option(unitReference, unitReference));
  }
  if ([...unitSelect.options].some((option) => option.value === selection)) unitSelect.value = selection;
  else unitSelect.value = "";
  $("units-empty").hidden = inventory.length !== 0;
  renderActionSummary();
  $("lifecycle").hidden = unitSelect.options.length === 1;
}

function actionLabel(action) {
  return copy[locale][action === "REVOKE" ? "revoke" : "hold"];
}

function renderActionSummary() {
  const reference = $("unit").value;
  const summary = $("action-summary");
  summary.hidden = !reference;
  summary.textContent = reference ? copy[locale].confirmTarget(actionLabel($("action").value), reference) : "";
  $("confirm-action").disabled = !reference || $("unit").disabled;
}

function renderOperation() {
  $("operation").hidden = !operation;
  renderMailbox();
  $("operation-action").textContent = operation ? actionLabel(operation.action) + " · " + operation.unitReference : "";
  $("operation-receipt").textContent = operation?.receipt ?? "";
  $("operation-outcome").textContent = operation ? deviceStatus(operation.state) : "";
  $("operation-next").textContent = operation ? copy[locale][operation.state === "REVOKED" ? "readNotice" : "checkStatus"] : "";
}

$("unit").addEventListener("change", renderActionSummary);
$("action").addEventListener("change", renderActionSummary);

$("load-units").addEventListener("click", () => void perform(async () => {
  await loadUnits(session);
  if (session) setMessage(inventory.length ? "loaded" : "empty");
}));

$("logout").addEventListener("click", async () => {
  const current = session;
  if (!current) return;
  try {
    await send(auth + "logout", {}, current.csrfToken);
    clearSession();
    $("login-account").focus();
    setMessage("signedOut");
  } catch (error) {
    const code = error?.message;
    if (["SESSION_REJECTED", "SESSION_EXPIRED"].includes(code)) {
      clearSession();
      $("login-account").focus();
      setMessage("signedOut");
    } else {
      setMessage(undefined, code && Object.hasOwn(copy[locale], code) ? code : "error");
    }
  }
});

async function authorize(operation, input) {
  const current = session;
  if (!current) throw new Error("SESSION_EXPIRED");
  const issued = await send(api + operation + "/start", input, current.csrfToken);
  if (!pageActive || current !== session) throw new Error("SESSION_EXPIRED");
  const proof = await assertion(issued);
  if (!pageActive || current !== session) throw new Error("SESSION_EXPIRED");
  const outcome = await send(api + operation + "/complete", proof, current.csrfToken);
  if (!pageActive || current !== session) throw new Error("SESSION_EXPIRED");
  return outcome;
}

$("lifecycle").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    const unitReference = $("unit").value;
    const action = $("action").value;
    if (!unitReference || !inventory.some((unit) => unit.unitReference === unitReference && unit.state !== "REVOKED")) {
      throw new Error("UNIT_REFERENCE_REJECTED");
    }
    renderActionSummary();
    $("unit").disabled = $("action").disabled = $("confirm-action").disabled = true;
    try {
      const outcome = await authorize("lifecycle", { unitReference, action });
      operation = { unitReference, action, state: outcome.state, receipt: outcome.receipt };
      renderOperation();
      if (outcome.state === "REVOKED") void loadMailbox();
      setMessage(deviceStates.has(outcome.state) ? outcome.state : "unknownStatus");
      await loadUnits(session);
    } finally {
      $("unit").disabled = $("action").disabled = false;
      renderActionSummary();
    }
  });
});

$("activation").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    const input = { attemptId: $("activation-attempt").value, bindingSecret: $("activation-secret").value };
    $("activation-secret").value = "";
    const outcome = await authorize("activation", input);
    $("activation").reset();
    setMessage(outcome.state);
  });
});

function renderModes() {
  const select = $("mode");
  const selected = select.value;
  const options = modes[$("scope").value];
  select.replaceChildren(...options.map((mode) => new Option(copy[locale][mode], mode)));
  if (options.includes(selected)) select.value = selected;
}

function renderSteps() {
  $("migration-steps").replaceChildren(...steps.map((step) => {
    const li = document.createElement("li");
    li.textContent = copy[locale][step];
    return li;
  }));
  $("migration-steps").hidden = steps.length === 0;
}

function clearGuidance() {
  steps = [];
  renderSteps();
}
$("scope").addEventListener("change", () => { renderModes(); clearGuidance(); });
$("mode").addEventListener("change", clearGuidance);
$("migration").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    const current = session;
    if (!current) return;
    const scope = $("scope").value;
    const transferMode = $("mode").value;
    const value = await send(api + "migration/guidance", { scope, transferMode }, current.csrfToken);
    if (session !== current || scope !== $("scope").value || transferMode !== $("mode").value) return;
    steps = value.steps;
    renderSteps();
  });
});

document.querySelector(".page-nav").addEventListener("click", (event) => {
  const link = event.target.closest("a[href]");
  if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const target = new URL(link.href, location.href);
  if (target.origin !== location.origin || !Object.hasOwn(pages, target.pathname)) return;
  event.preventDefault();
  const nextSearch = "?lang=" + locale;
  if (location.pathname !== target.pathname || location.search !== nextSearch) {
    history.pushState({ page: pages[target.pathname][0] }, "", target.pathname + nextSearch);
  }
  setMessage();
  applyRoute(target.pathname, true);
});
window.addEventListener("popstate", () => {
  locale = new URLSearchParams(location.search).get("lang") === "en" ? "en" : "bg";
  setMessage();
  applyRoute(location.pathname, true);
});
$("language").addEventListener("click", () => {
  locale = locale === "bg" ? "en" : "bg";
  history.replaceState(history.state, "", location.pathname + "?lang=" + locale);
  translate();
});
document.addEventListener("visibilitychange", () => {
  if (session && Date.now() >= session.expiresAt) {
    clearSession();
    setMessage(undefined, "SESSION_EXPIRED");
    $("login-account").focus();
  }
});
window.addEventListener("pageshow", () => { pageActive = true; });
window.addEventListener("pagehide", () => {
  pageActive = false;
  clearSession();
  clearEnrollment();
  login = undefined;
  $("confirm-login").disabled = $("cancel-login").disabled = true;
  $("login").reset();
  $("enroll").reset();
  rightsReceipt = undefined;
  $("rights-form").reset();
  setMessage();
});
applyRoute(location.pathname);
