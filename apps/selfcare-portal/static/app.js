const copy = {
  bg: {
    statusTitle: "Състояние на устройството", recoveryTitle: "Възстановяване и замяна",
    homeIntro: "Управлявайте свързаните устройства, временното блокиране, прекратяването на достъпа и прехвърлянето към ново устройство.",
    statusIntro: "Прегледайте състоянието на свързаните устройства и блокирайте или прекратете достъпа при загубено устройство.",
    recoveryIntro: "Настройте независим ключ за възстановяване, вижте указанията за прехвърляне и потвърдете активирането на ново устройство.",
    statusSignInNote: "Влезте с независимия си ключ за достъп по-долу, за да видите състоянието на устройствата си.",
    signedInBar: "Защитената сесия е активна.",
    noticesTitle: "Известия", supportTitle: "Техническа помощ", operationReceipt: "Номер на действието",
    noticesIntro: "За да прочетете известие за прекратен достъп, отворете пощенската кутия с еднократния код.",
    supportIntro: "За техническа помощ или сигнал за сигурност използвайте контакта, публикуван от доставчика на портфейла.",
    supportPrivacy: "Споделете само необходимото за случая. Пазете ключовете за достъп и кодовете за свързване в тайна.",
    skip: "Към съдържанието", brand: "Български цифров портфейл", language: "Език", title: "Управление на портфейла", signIn: "Вход с ключ за достъп", account: "Код на профила",
    hint22: "22 знака (букви, цифри, „-“ или „_“).",
    hint43: "43 знака (букви, цифри, „-“ или „_“).",
    show: "Покажи", hide: "Скрий", showSecretLabel: "Покажи кода за свързване", hideSecretLabel: "Скрий кода за свързване",
    copy: "Копирай", copied: "Копирано",
    working: "Обработка…", signingOut: "Излизане…",
    prepareLogin: "Подготви вход", confirmLogin: "Потвърди с ключ за достъп", enroll: "Настройте независим ключ за възстановяване",
    enrollDetails: "Използвайте данните от започнатото активиране. Изберете ключ за достъп, който ще остане достъпен, ако загубите устройството с портфейла.",
    attempt: "Номер на активирането", secret: "Код за свързване от портфейла", prepareEnroll: "Подготви записване",
    confirmEnroll: "Създай ключ за достъп", cancel: "Отмени", units: "Устройства", logout: "Излез",
    refresh: "Обнови устройствата", selectUnit: "Устройство за действието", selectPlaceholder: "Изберете устройство",
    action: "Действие при загубено устройство", hold: "Блокирай достъпа временно", revoke: "Прекрати достъпа окончателно",
    alreadyHeld: "Това устройство вече е временно блокирано. Можете само да прекратите достъпа окончателно.",
    allRevoked: "Всички устройства за този профил вече са окончателно прекратени.",
    revokeDetails: "Действието засяга само избраното устройство. Окончателното прекратяване е необратимо.",
    confirmAction: "Потвърди действието с ключ за достъп", migration: "Прехвърляне към ново устройство",
    migrationDetails: "Изберете вид запис за указания. Изборът на конкретните записи и криптирането на файла за прехвърляне се извършват в стария портфейл.",
    scope: "Записи за прехвърляне", log: "Дневник на действията", deviceBound: "Удостоверение, обвързано с устройство",
    transferable: "Прехвърляемо удостоверение", mode: "Начин на прехвърляне", guidance: "Покажи указания",
    singleModeNote: "За този вид записи се поддържа един начин на прехвърляне.",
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
    rightsNext: "Можете да подадете искане в тестовата среда без вход или портфейл. След подаване запазете входящия номер за справка.",
    rightsController: "Администратор на личните данни", chooseController: "Изберете администратор",
    walletController: "Доставчик на портфейла", pidController: "Издател на данни за самоличност",
    egovController: "Тестова електронна услуга", submitRights: "Подай искане",
    rightsReceiptHeading: "Подадено искане",
    rightsReceiptSave: "Запазете входящия номер за справка при кореспонденция с администратора.",
    rightsReceived: (receipt) => `Искането е получено. Входящ номер: ${receipt}`,
    RIGHTS_CONTROLLER_REJECTED: "Изберете администратор от списъка.",
    mailboxUnavailable: "Връзката към пощенската кутия е недостъпна.",
    operation: "Резултат от действието", operationAction: "Действие", operationOutcome: "Резултат", operationNext: "Следваща стъпка",
    mailbox: "Отвори пощенската кутия", readNotice: "Използвайте еднократния код от изпращача, за да прочетете известието в пощенската кутия.",
    checkStatus: "Можете да обновите списъка, за да проверите състоянието на устройството.",
    confirmTarget: (action, unit) => `Потвърждавате „${action}“ за устройство ${unit}.`,
    confirmRevokeTarget: (action, unit) => `Внимание: потвърждавате „${action}“ за устройство ${unit}. Това действие е необратимо.`,
    PROFILE_DISABLED: "Управлението на портфейла в момента е недостъпно.",
    ASSERTION_REJECTED: "Потвърждението е отказано. Подгответе ново потвърждение.",
    ENROLLMENT_REFUSED: "Записването е отказано. Проверете данните за активиране.",
    ENROLLMENT_EXPIRED: "Срокът за записване изтече. Подгответе го отново.",
    ACTIVATION_REFUSED: "Потвърждаването на активирането е отказано. Проверете номера на активирането и кода за свързване.",
    ACTIVATION_EXPIRED: "Срокът за активиране изтече. Започнете ново активиране в портфейла.",
    SESSION_EXPIRED: "Защитената сесия изтече. Влезте отново.", SOURCE_RATE_LIMITED: "Твърде много опити. Опитайте по-късно.",
    UNIT_REFERENCE_REJECTED: "Обновете списъка и изберете устройство.", UNIT_TERMINAL: "Устройството вече е окончателно прекратено.",
    error: "Действието не завърши. Проверете състоянието, преди да опитате отново.",
    passkeyWrongHost: "Ключовете за достъп работят само на официалния адрес на портала.",
    passkeyUnavailable: "За тази стъпка е необходим браузър с поддръжка на ключове за достъп.",
  },
  en: {
    statusTitle: "Device status", recoveryTitle: "Recovery and replacement",
    homeIntro: "Manage linked devices, temporary hold, access revocation and moving to a new device.",
    statusIntro: "Check the status of linked devices and temporarily hold or revoke access for a lost device.",
    recoveryIntro: "Set up an independent recovery passkey, review transfer guidance and approve activation of a new device.",
    statusSignInNote: "Sign in with your independent passkey below to view your device statuses.",
    signedInBar: "Protected session active.",
    noticesTitle: "Notices", supportTitle: "Technical support", operationReceipt: "Action reference",
    noticesIntro: "To read a notice of revoked access, open the mailbox with the one-time code.",
    supportIntro: "For technical help or to report a security issue, use the contact published by your wallet provider.",
    supportPrivacy: "Share only the details needed for the case. Keep passkeys and linking codes private.",
    skip: "Skip to content", brand: "BG Open Wallet", language: "Language", title: "Manage your wallet", signIn: "Sign in with a passkey", account: "Account reference",
    hint22: "22 characters (letters, digits, “-” or “_”).",
    hint43: "43 characters (letters, digits, “-” or “_”).",
    show: "Show", hide: "Hide", showSecretLabel: "Show linking code", hideSecretLabel: "Hide linking code",
    copy: "Copy", copied: "Copied",
    working: "Working…", signingOut: "Signing out…",
    prepareLogin: "Prepare sign-in", confirmLogin: "Confirm with a passkey", enroll: "Set up an independent recovery passkey",
    enrollDetails: "Use the details from your pending activation. Choose a passkey you can still access if you lose the device that holds your wallet.",
    attempt: "Activation reference", secret: "Linking code from your wallet", prepareEnroll: "Prepare enrollment",
    confirmEnroll: "Create passkey", cancel: "Cancel", units: "Devices", logout: "Sign out",
    refresh: "Refresh devices", selectUnit: "Device for this action", selectPlaceholder: "Choose a device",
    action: "Action for a lost device", hold: "Temporarily block access from this device", revoke: "Permanently revoke access",
    alreadyHeld: "This device is already temporarily held. Only permanent revocation is available.",
    allRevoked: "All devices for this account have already been permanently revoked.",
    revokeDetails: "This action applies to the selected device only. Permanent revocation cannot be undone.",
    confirmAction: "Confirm the action with a passkey", migration: "Move to a new device",
    migrationDetails: "Choose a record type for guidance. Select individual records and encrypt the transfer file in your old wallet.",
    scope: "Records to move", log: "Transaction log", deviceBound: "Device-bound credential", transferable: "Transferable credential",
    mode: "Transfer choice", guidance: "Show guidance",
    singleModeNote: "Only one transfer mode is supported for this record type.",
    SELECTED_ENTRIES: "Selected entries",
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
    rightsNext: "You can submit a request in this test environment without signing in or using a wallet. Save the receipt reference after submitting.",
    rightsController: "Data controller", chooseController: "Choose a controller",
    walletController: "Wallet provider", pidController: "Identity data issuer",
    egovController: "Test e-government service", submitRights: "Submit request",
    rightsReceiptHeading: "Request submitted",
    rightsReceiptSave: "Save this receipt reference for follow-up with the data controller.",
    rightsReceived: (receipt) => `Your request was received for review. Receipt reference: ${receipt}`,
    RIGHTS_CONTROLLER_REJECTED: "Choose a controller from the list.",
    mailboxUnavailable: "The mailbox link is unavailable.",
    operation: "Action result", operationAction: "Action", operationOutcome: "Outcome", operationNext: "Next step",
    mailbox: "Open the mailbox", readNotice: "Use the one-time code from the sender to read the notice in the mailbox.",
    checkStatus: "Refresh the device list to check the device status.",
    confirmTarget: (action, unit) => `Confirm “${action}” for device ${unit}.`,
    confirmRevokeTarget: (action, unit) => `Warning: confirm “${action}” for device ${unit}. This cannot be undone.`,
    PROFILE_DISABLED: "Wallet management is currently unavailable.",
    ASSERTION_REJECTED: "The confirmation was refused. Prepare a new confirmation.",
    ENROLLMENT_REFUSED: "Enrollment was refused. Check your activation details.", ENROLLMENT_EXPIRED: "Enrollment expired. Prepare it again.",
    ACTIVATION_REFUSED: "Activation approval was refused. Check your activation reference and linking code.",
    ACTIVATION_EXPIRED: "The activation expired. Start a new activation in your wallet.",
    SESSION_EXPIRED: "Your protected session expired. Sign in again.", SOURCE_RATE_LIMITED: "Too many attempts. Try again later.",
    UNIT_REFERENCE_REJECTED: "Refresh the list and choose a device.", UNIT_TERMINAL: "This device has already been permanently revoked.",
    error: "The action could not be completed. Check the status before trying again.",
    passkeyWrongHost: "Passkeys only work on the official self-care portal host.",
    passkeyUnavailable: "This step requires a browser that supports passkeys.",
  },
};

const deviceStates = new Set(["INSTALLED", "OPERATIONAL", "VALID", "HELD", "REVOKED", "PENDING"]);
const api = "/api/selfcare/";
const auth = "/auth/selfcare/";
const FETCH_TIMEOUT_MS = 15_000;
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
let pageController = new AbortController();
let operation;
let rightsReceipt;
let mailboxUrl;
let configuredRpId;
const copyTimers = new Map();
const copiedButtons = new Set();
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
    $("status-signin-note").hidden = page !== "status";
    if (page === "recovery") {
      orderSections($("signed-out-sections"), $("enroll-section"), $("sign-in"));
      orderSections($("protected-sections"), $("migration-section"), $("units-section"));
    } else {
      orderSections($("signed-out-sections"), $("sign-in"), $("enroll-section"));
      orderSections($("protected-sections"), $("units-section"), $("migration-section"));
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

function updateToggleButton(button) {
  const input = $(button.getAttribute("aria-controls"));
  const visible = input?.type === "text";
  button.setAttribute("aria-pressed", visible ? "true" : "false");
  button.textContent = copy[locale][visible ? "hide" : "show"];
  button.setAttribute("aria-label", copy[locale][visible ? "hideSecretLabel" : "showSecretLabel"]);
}

function resetSecretVisibility(inputId, buttonId) {
  const input = $(inputId);
  const button = $(buttonId);
  if (input) input.type = "password";
  if (button) updateToggleButton(button);
}

function setupCodeInputs() {
  for (const input of document.querySelectorAll(".code-input")) {
    input.addEventListener("paste", (event) => {
      if (input.readOnly || input.disabled) return;
      const pasted = event.clipboardData?.getData("text");
      if (typeof pasted !== "string") return;
      event.preventDefault();
      const cleaned = pasted.replace(/\s+/g, "").slice(0, input.maxLength > 0 ? input.maxLength : undefined);
      const start = input.selectionStart ?? input.value.length;
      const end = input.selectionEnd ?? input.value.length;
      const merged = (input.value.slice(0, start) + cleaned + input.value.slice(end))
        .slice(0, input.maxLength > 0 ? input.maxLength : undefined);
      input.value = merged;
      const caret = Math.min(start + cleaned.length, merged.length);
      input.setSelectionRange(caret, caret);
    });
    input.addEventListener("input", () => {
      const trimmed = input.value.replace(/\s+/g, "");
      if (trimmed !== input.value) input.value = trimmed;
    });
  }
  for (const button of document.querySelectorAll(".toggle-secret")) {
    updateToggleButton(button);
    button.addEventListener("click", () => {
      const input = $(button.getAttribute("aria-controls"));
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
      updateToggleButton(button);
    });
  }
}

function bindCopyButton(buttonId, sourceId) {
  const button = $(buttonId);
  button.addEventListener("click", async () => {
    const value = $(sourceId).textContent;
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      copiedButtons.add(buttonId);
      button.textContent = copy[locale].copied;
      clearTimeout(copyTimers.get(buttonId));
      copyTimers.set(buttonId, setTimeout(() => {
        copiedButtons.delete(buttonId);
        button.textContent = copy[locale].copy;
      }, 2000));
    } catch {
      // Clipboard API unavailable; code remains selectable.
    }
  });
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
  for (const button of document.querySelectorAll(".toggle-secret")) updateToggleButton(button);
  for (const buttonId of copiedButtons) {
    const button = $(buttonId);
    if (button) button.textContent = copy[locale].copied;
  }
  setMessage(notice, failure);
  renderUnits();
  renderOperation();
  renderRightsReceipt();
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

function isAllowedMailboxUrl(url) {
  if (url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" &&
    (url.hostname === "127.0.0.1" || url.hostname === "[::1]" || url.hostname === "localhost");
}

function hasCopyText(key) {
  return typeof key === "string" &&
    Object.prototype.hasOwnProperty.call(copy[locale], key) &&
    typeof copy[locale][key] === "string";
}

async function loadMailbox(surfaceError = false) {
  try {
    const value = await send(api + "config");
    if (!pageActive) return;
    const url = new URL(value.mailboxUrl);
    if (!isAllowedMailboxUrl(url)) throw new Error();
    mailboxUrl = url;
    renderMailbox();
  } catch {
    if (!pageActive) return;
    if (page === "notices" || surfaceError) setMessage(surfaceError ? notice : undefined, "mailboxUnavailable");
  }
}

function renderRightsReceipt() {
  $("rights-receipt").textContent = rightsReceipt ?? "";
  $("rights-receipt-panel").hidden = !rightsReceipt;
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
      renderRightsReceipt();
      setMessage("rightsReceived");
    } finally {
      controller.disabled = $("submit-rights").disabled = false;
    }
  }, $("submit-rights"));
});

function setMessage(status, error) {
  notice = status;
  failure = error;
  $("status").textContent = status === "rightsReceived"
    ? copy[locale].rightsReceived(rightsReceipt)
    : (hasCopyText(status) ? copy[locale][status] : "");
  $("error").textContent = hasCopyText(error) ? copy[locale][error] : "";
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
  const signal = AbortSignal.any([pageController.signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)]);
  const response = await fetch(path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal,
    credentials: path === api + "rights" || path === api + "config" ? "omit" : "same-origin", redirect: "error", cache: "no-store",
  });
  const value = await readBoundedJson(response);
  if (!response.ok) throw new Error(value.error);
  return value;
}

async function perform(action, busyButton, { disableButton = false } = {}) {
  if (busy) return;
  busy = true;
  if (busyButton) {
    busyButton.setAttribute("aria-busy", "true");
    if (disableButton) busyButton.disabled = true;
  }
  setMessage("working");
  try {
    await action();
  } catch (error) {
    if (!pageActive) return;
    const code = error.message;
    if (["NotAllowedError", "AbortError"].includes(error.name)) {
      setMessage("cancelled");
    } else if (["SESSION_REJECTED", "SESSION_EXPIRED", "CSRF_REJECTED"].includes(code)) {
      clearSession();
      setMessage(undefined, "SESSION_EXPIRED");
    } else {
      setMessage(undefined, code === "CHALLENGE_EXPIRED" ? "ASSERTION_REJECTED" : hasCopyText(code) ? code : "error");
    }
  } finally {
    busy = false;
    if (busyButton) {
      busyButton.removeAttribute("aria-busy");
      if (disableButton) busyButton.disabled = false;
    }
  }
}

function requirePasskeys() {
  const hostname = window.location.hostname;
  if (!hostname || configuredRpId !== hostname) throw new Error("passkeyWrongHost");
  if (!globalThis.PublicKeyCredential || !navigator.credentials) throw new Error("passkeyUnavailable");
  return hostname;
}

async function preparePasskeys() {
  const config = await send(api + "config");
  configuredRpId = config.rpId;
  requirePasskeys();
}

async function assertion(issued, allowCredentials = []) {
  const rpId = requirePasskeys();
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

function setEnrollmentPrepared(prepared) {
  $("prepare-enroll").classList.toggle("secondary", prepared);
  $("enroll-account").readOnly = prepared;
  $("enroll-attempt").readOnly = prepared;
  $("enroll-secret").readOnly = prepared;
  $("confirm-enroll").disabled = !prepared;
  $("cancel-enroll").disabled = !prepared;
}

function clearEnrollment() {
  enrollment = undefined;
  setEnrollmentPrepared(false);
}

function setLoginPrepared(prepared) {
  $("prepare-login").classList.toggle("secondary", prepared);
  $("login-account").readOnly = prepared;
  $("confirm-login").disabled = !prepared;
  $("cancel-login").disabled = !prepared;
}

function clearLogin() {
  login = undefined;
  setLoginPrepared(false);
}

function cancelEnrollment(issued) {
  return send(api + "enrollment/cancel", { ...issued.binding, challenge: issued.challenge }, issued.csrfToken);
}

$("enroll").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    await preparePasskeys();
    if (enrollment) {
      const previous = enrollment;
      clearEnrollment();
      if (previous.expiresAt > Date.now()) await cancelEnrollment(previous);
      if (!pageActive) return;
    }
    const accountValue = $("enroll-account").value.trim();
    const attemptValue = $("enroll-attempt").value.trim();
    const bindingSecret = $("enroll-secret").value.trim();
    $("enroll-account").value = accountValue;
    $("enroll-attempt").value = attemptValue;
    $("enroll-secret").value = bindingSecret;
    const binding = { accountReference: accountValue, attemptId: attemptValue };
    let issued;
    try {
      issued = await send(api + "enrollment/start", { ...binding, bindingSecret });
    } finally {
      $("enroll-secret").value = "";
      resetSecretVisibility("enroll-secret", "toggle-enroll-secret");
    }
    if (!pageActive) {
      if (issued.state !== "ENROLLED") void cancelEnrollment({ ...issued, binding }).catch(() => {});
      return;
    }
    if (issued.state === "ENROLLED") {
      $("enroll").reset();
      $("login-account").value = binding.accountReference;
      setMessage("enrolled");
      $("login-account").focus();
      return;
    }
    enrollment = { ...issued, binding };
    setEnrollmentPrepared(true);
    setMessage("enrollmentReady");
    $("confirm-enroll").focus();
  }, $("prepare-enroll"), { disableButton: true });
});

$("cancel-enroll").addEventListener("click", () => void perform(async () => {
  const issued = enrollment;
  if (!issued) return;
  clearEnrollment();
  await cancelEnrollment(issued);
  if (!pageActive) return;
  setMessage("cancelled");
  $("enroll-account").focus();
}));

$("confirm-enroll").addEventListener("click", () => void perform(async () => {
  const issued = enrollment;
  if (!issued) return;
  clearEnrollment();
  let credential;
  let proof;
  try {
    const rpId = requirePasskeys();
    const account = issued.binding.accountReference;
    credential = await navigator.credentials.create({ publicKey: {
      challenge: bytes(issued.challenge), rp: { id: rpId, name: "BG Open Wallet" },
      user: { id: bytes(account), name: account, displayName: account },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      attestation: "none", timeout: timeout(issued),
    } });
    if (!pageActive || !credential) throw new DOMException("", "NotAllowedError");
    proof = await assertion({ challenge: issued.confirmation, expiresAt: issued.expiresAt }, [{ type: "public-key", id: credential.rawId }]);
    if (!pageActive) throw new DOMException("", "AbortError");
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
  if (!pageActive) return;
  $("enroll").reset();
  resetSecretVisibility("enroll-secret", "toggle-enroll-secret");
  $("login-account").value = issued.binding.accountReference;
  setMessage("enrolled");
  $("login-account").focus();
}, $("confirm-enroll")));

function clearSession() {
  clearTimeout(expiryTimer);
  if (enrollment) {
    const pending = enrollment;
    clearEnrollment();
    if (pending.expiresAt > Date.now()) void cancelEnrollment(pending).catch(() => {});
  }
  clearLogin();
  $("enroll").reset();
  resetSecretVisibility("enroll-secret", "toggle-enroll-secret");
  session = undefined;
  inventory = [];
  steps = [];
  operation = undefined;
  renderOperation();
  $("protected").hidden = true;
  $("signed-out").hidden = false;
  $("sign-in").hidden = false;
  $("enroll-section").hidden = false;
  $("activation").reset();
  resetSecretVisibility("activation-secret", "toggle-activation-secret");
  renderUnits();
  renderSteps();
}

$("login").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    await preparePasskeys();
    if (login) {
      const previous = login;
      clearLogin();
      if (previous.expiresAt > Date.now()) await send(auth + "cancel", { challenge: previous.challenge }).catch(() => {});
    }
    const accountReference = $("login-account").value.trim();
    $("login-account").value = accountReference;
    const issued = await send(auth + "start", { accountReference });
    if (!pageActive) return;
    login = issued;
    setLoginPrepared(true);
    setMessage("authReady");
    $("confirm-login").focus();
  }, $("prepare-login"), { disableButton: true });
});

$("cancel-login").addEventListener("click", () => void perform(async () => {
  const issued = login;
  if (!issued) return;
  clearLogin();
  await send(auth + "cancel", { challenge: issued.challenge });
  setMessage("cancelled");
  $("login-account").focus();
}));

$("confirm-login").addEventListener("click", () => void perform(async () => {
  const issued = login;
  if (!issued) return;
  clearLogin();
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
  $("signed-out").hidden = true;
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
}, $("confirm-login")));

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
    if (state !== "REVOKED") unitSelect.add(new Option(`${unitReference} (${deviceStatus(state)})`, unitReference));
  }
  if ([...unitSelect.options].some((option) => option.value === selection)) unitSelect.value = selection;
  else unitSelect.value = "";
  $("units-empty").hidden = inventory.length !== 0;
  const allRevoked = inventory.length > 0 && unitSelect.options.length === 1;
  $("units-all-revoked").hidden = !allRevoked;
  renderActionSummary();
  $("lifecycle").hidden = unitSelect.options.length === 1;
}

function actionLabel(action) {
  return copy[locale][action === "REVOKE" ? "revoke" : "hold"];
}

function renderActionSummary() {
  const reference = $("unit").value;
  const selectedUnit = inventory.find((unit) => unit.unitReference === reference);
  const isHeld = selectedUnit?.state === "HELD";
  const holdOption = $("action").querySelector('option[value="HOLD"]');
  if (holdOption) holdOption.disabled = isHeld;
  if (isHeld && $("action").value === "HOLD") $("action").value = "REVOKE";
  $("hold-disabled-hint").hidden = !isHeld;
  const isRevoke = $("action").value === "REVOKE";
  const summary = $("action-summary");
  summary.hidden = !reference;
  summary.dataset.danger = isRevoke ? "true" : "false";
  summary.textContent = reference
    ? copy[locale][isRevoke ? "confirmRevokeTarget" : "confirmTarget"](actionLabel($("action").value), reference)
    : "";
  $("confirm-action").classList.toggle("danger", isRevoke);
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
}, $("load-units"), { disableButton: true }));

$("logout").addEventListener("click", async () => {
  const current = session;
  if (!current || $("logout").disabled) return;
  $("logout").disabled = true;
  $("logout").setAttribute("aria-busy", "true");
  setMessage("signingOut");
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
      setMessage(undefined, hasCopyText(code) ? code : "error");
    }
  } finally {
    $("logout").disabled = false;
    $("logout").removeAttribute("aria-busy");
  }
});

async function authorize(operationName, input, onStartSettled) {
  const current = session;
  if (!current) throw new Error("SESSION_EXPIRED");
  let issued;
  try {
    issued = await send(api + operationName + "/start", input, current.csrfToken);
  } finally {
    onStartSettled?.();
  }
  if (!pageActive || current !== session) throw new Error("SESSION_EXPIRED");
  const proof = await assertion(issued);
  if (!pageActive || current !== session) throw new Error("SESSION_EXPIRED");
  const outcome = await send(api + operationName + "/complete", proof, current.csrfToken);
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
      setMessage(deviceStates.has(outcome.state) ? outcome.state : "unknownStatus");
      if (outcome.state === "REVOKED") await loadMailbox(true);
      await loadUnits(session);
    } finally {
      $("unit").disabled = $("action").disabled = false;
      renderActionSummary();
    }
  }, $("confirm-action"));
});

$("activation").addEventListener("submit", (event) => {
  event.preventDefault();
  void perform(async () => {
    const attemptId = $("activation-attempt").value.trim();
    const bindingSecret = $("activation-secret").value.trim();
    $("activation-attempt").value = attemptId;
    $("activation-secret").value = bindingSecret;
    const clearActivationSecret = () => {
      $("activation-secret").value = "";
      resetSecretVisibility("activation-secret", "toggle-activation-secret");
    };
    let outcome;
    try {
      outcome = await authorize("activation", { attemptId, bindingSecret }, clearActivationSecret);
    } catch (error) {
      clearActivationSecret();
      if (error?.message === "ENROLLMENT_REFUSED") throw new Error("ACTIVATION_REFUSED");
      if (error?.message === "ENROLLMENT_EXPIRED") throw new Error("ACTIVATION_EXPIRED");
      throw error;
    }
    $("activation").reset();
    clearActivationSecret();
    setMessage(hasCopyText(outcome.state) ? outcome.state : "ACTIVATION_APPROVED");
    await loadUnits(session);
  }, $("confirm-activation"), { disableButton: true });
});

function renderModes() {
  const select = $("mode");
  const selected = select.value;
  const options = modes[$("scope").value];
  select.replaceChildren(...options.map((mode) => new Option(copy[locale][mode], mode)));
  if (options.includes(selected)) select.value = selected;
  $("mode-note").hidden = options.length > 1;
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
    setMessage();
  }, $("show-guidance"), { disableButton: true });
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
window.addEventListener("pageshow", () => {
  pageActive = true;
  if (pageController.signal.aborted) pageController = new AbortController();
});
window.addEventListener("pagehide", () => {
  pageActive = false;
  pageController.abort();
  clearSession();
  clearEnrollment();
  clearLogin();
  $("login").reset();
  $("enroll").reset();
  resetSecretVisibility("enroll-secret", "toggle-enroll-secret");
  resetSecretVisibility("activation-secret", "toggle-activation-secret");
  rightsReceipt = undefined;
  renderRightsReceipt();
  $("rights-form").reset();
  setMessage();
});
setupCodeInputs();
bindCopyButton("copy-operation-receipt", "operation-receipt");
bindCopyButton("copy-rights-receipt", "rights-receipt");
applyRoute(location.pathname);
