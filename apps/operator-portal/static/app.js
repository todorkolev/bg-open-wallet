const copy = {
  portal: ["Операторски портал", "Operator portal"],
  brand: ["Български цифров портфейл", "BG Open Wallet"],
  skip: ["Към основното съдържание", "Skip to main content"],
  language: ["Език", "Language"],
  login: ["Вход в модула", "Sign in to the module"],
  logout: ["Изход", "Sign out"],
  signedOut: ["Излязохте от модула.", "You signed out of the module."],
  signIn: ["Влезте с разрешение за този модул и потвърдете самоличността си с устойчив на фишинг метод.",
    "Sign in with access to this module and verify your identity with a phishing-resistant method."],
  audit: ["Одитен преглед", "Audit viewer"],
  "audit.help": ["Номерата на събитията са валидни само в услугата, която ги е издала.", "Event references are valid only in the service that issued them."],
  "rp-registrar": ["Регистър на доверяващите се страни", "Relying party registrar"],
  "rp-registrar.help": ["Прегледайте статуса в регистъра и решението за допускане от проверяващата услуга.",
    "Inspect registry status and the admission decision from the verifier service."],
  "provider-registrar": ["Регистър на доставчиците", "Provider registrar"],
  "provider-registrar.help": ["Прегледайте регистрацията, разписката за предаване и публикуването.",
    "Review the registration, delivery receipt and publication."],
  incident: ["Управление на инциденти", "Incident review"],
  "incident.help": ["Проследете констатациите, решенията, изпълнението и изпращането на уведомления.",
    "Track findings, decisions, execution and dispatch."],
  "approval": ["Одобрения на привилегировани операции", "Privileged approvals"],
  "approval.help": ["Проверете предложената промяна, целта и срока ѝ преди одобрение.",
    "Inspect the proposed change, purpose and expiry before approving."],
  records: ["Показани записи", "Records shown"],
  readOnly: ["Този модул е достъпен само за преглед.", "This module is read-only."],
  chooseRecord: ["Изберете запис", "Choose a record"],
  noRecord: ["Няма подходящи записи за това действие.", "There are no eligible records for this action."],
  BACKEND_READ_ONLY: ["Тази услуга е достъпна само за преглед.", "The service is read-only."],
  empty: ["Няма записи за показване.", "No records to display."],
  filters: ["Филтри за събития", "Event filters"],
  all: ["Всички", "All"],
  apply: ["Приложи филтрите", "Apply filters"],
  changes: ["Опашка за одобрения", "Approval queue"],
  events: ["Одитни събития", "Audit events"],
  relyingParties: ["Доверяващи се страни", "Relying parties"],
  providers: ["Доставчици", "Providers"],
  catalogue: ["Общ каталог", "Common catalogue"],
  incidents: ["Инциденти", "Incidents"],
  hopId: ["Номер на събитието в тази услуга", "Event reference in this service"],
  occurredAt: ["Време (UTC)", "Time (UTC)"],
  event: ["Събитие", "Event"],
  outcome: ["Резултат", "Outcome"],
  reference: ["Справочен номер", "Reference"],
  version: ["Версия", "Version"],
  status: ["Статус", "Status"],
  targetRef: ["Цел на командата", "Command target"],
  targetVersion: ["Версия на целта", "Target version"],
  targetCategory: ["Категория на доставчика", "Provider category"],
  artifactDigest: ["Отпечатък на артефакта", "Artifact digest"],
  targetExpiresAt: ["Срок на командата", "Command expiry"],
  admission: ["Допускане от проверяващата услуга", "Verifier admission"],
  category: ["Категория", "Category"],
  transport: ["Разписка за предаване", "Delivery receipt"],
  publication: ["Симулирано публикуване", "Simulated publication"],
  releaseDigest: ["Отпечатък на изданието", "Release digest"],
  snapshotDigest: ["Отпечатък на версията", "Snapshot digest"],
  provenance: ["Произход", "Provenance"],
  trust: ["Статус на доверие", "Trust status"],
  qualification: ["Квалификация", "Qualification"],
  finding: ["Констатация", "Finding"],
  assessment: ["Оценка", "Assessment"],
  decision: ["Решение", "Decision"],
  approvalSignature: ["Подписано одобрение (JWS)", "Signed approval (JWS)"],
  approvalStatus: ["Одобрение", "Approval"],
  execution: ["Изпълнение", "Execution"],
  dispatch: ["Изпращане", "Dispatch"],
  deadline: ["Краен срок (UTC)", "Deadline (UTC)"],
  action: ["Действие", "Action"],
  purpose: ["Цел", "Purpose"],
  registryCommand: ["Команда към регистъра", "Registry command"],
  registryDigest: ["Отпечатък на командата към регистъра", "Registry command digest"],
  changeDigest: ["Отпечатък на промяната (SHA-256)", "Change digest (SHA-256)"],
  expiresAt: ["Валидно до (UTC)", "Expires at (UTC)"],
  expiryExample: ["Валидно до (UTC, напр. 2026-12-01T10:00:00Z)", "Expires at (UTC, e.g. 2026-12-01T10:00:00Z)"],
  state: ["Състояние", "State"],
  command: ["Действия", "Actions"],
  commandHelp: ["Въведете подписаното от вас одобрение за точната промяна.",
    "Enter your signed approval for the exact change."],
  commandHelpCreate: ["Въведете подписаното от вас одобрение за точната промяна. Нов запис започва с версия 0.",
    "Enter your signed approval for the exact change. Use version 0 for a new record."],
  "submit.REGISTER_RP": ["Подай заявка за регистрация", "Submit registration request"],
  "submit.SUSPEND_RP": ["Поискай спиране на регистрацията", "Request suspension"],
  "submit.REINSTATE_RP": ["Поискай възстановяване на регистрацията", "Request reinstatement"],
  "submit.REGISTER_PROVIDER": ["Подай заявка за регистрация на доставчик", "Submit provider registration request"],
  "submit.PUBLISH_SNAPSHOT": ["Поискай публикуване на версията", "Request publication"],
  "submit.APPROVE_CHANGE": ["Одобри промяната", "Approve change"],
  "submit.TRIAGE": ["Изпрати оценката за одобрение", "Submit assessment for approval"],
  "submit.CONTAIN": ["Поискай ограничаване на инцидента", "Request incident containment"],
  "submit.REQUEST_REVOCATION_NOTICE": ["Поискай уведомление за отнемане", "Request a revocation notice"],
  "submit.REQUEST_RELEASE": ["Изпрати за одобрение", "Submit for approval"],
  "submit.REQUEST_CATALOGUE_CHANGE": ["Изпрати промяната за одобрение", "Submit catalogue change for approval"],
  "submit.REQUEST_KEY_ACTION": ["Изпрати операцията с ключ за одобрение", "Submit key operation for approval"],
  receipt: ["Резултат от изпращането", "Submission result"],
  receiptReasonUnknown: ["Подробности за резултата липсват.", "No further details are available."],
  auditReference: ["Номер на одитното събитие в тази услуга", "Audit event reference in this service"],
  denied: ["Достъпът е отказан.", "Access was refused."],
  expired: ["Сесията е изтекла. Влезте отново.", "Your session expired. Sign in again."],
  error: ["Услугата временно е недостъпна.", "The service is temporarily unavailable."],
  invalid: ["Проверете попълнените полета.", "Check the form fields."],
  PENDING: ["Очаква потвърждение", "Pending"],
  FAILED: ["Неуспешно", "Failed"],
  COMMITTED: ["Потвърдено", "Committed"],
  ACCESS_CHECKED: ["Проверен достъп", "Access checked"],
  OPERATION_REQUESTED: ["Поискано действие", "Operation requested"],
  OPERATION_DECIDED: ["Взето решение", "Operation decided"],
  OPERATION_EXECUTED: ["Изпълнено действие", "Operation executed"],
  ALLOWED: ["Разрешено", "Allowed"],
  REFUSED: ["Отказано", "Refused"],
  REGISTERED: ["Регистриран", "Registered"],
  SUSPENDED: ["Спрян", "Suspended"],
  CANCELLED: ["Прекратен", "Cancelled"],
  ADMITTED: ["Допуснат", "Admitted"],
  RP_REVOKED: ["Допускането е отнето", "Admission revoked"],
  WRP_REGISTRAR: ["Регистратор на доверяващи се страни", "WRP registrar"],
  WALLET_PROVIDER: ["Доставчик на портфейл", "Wallet provider"],
  PID_PROVIDER: ["Доставчик на данни за идентификация", "PID provider"],
  RP_ACCESS_CA: ["Орган за сертификати за достъп", "RP access CA"],
  DEMO_ISSUER: ["Демонстрационен издател", "Demo issuer"],
  QTSP: ["Доставчик на квалифицирани удостоверителни услуги", "Qualified trust service provider"],
  QEAA: ["Квалифицирано удостоверение за атрибути", "Qualified electronic attestation of attributes"],
  UNREGISTERED: ["Нерегистриран", "Unregistered"],
  PENDING_ACTIVATION: ["Очаква активиране", "Pending activation"],
  APPLICATION_PENDING: ["Заявлението се разглежда", "Application pending"],
  WITHDRAWN: ["Оттеглен", "Withdrawn"],
  NOT_ELIGIBLE: ["Не отговаря на условията", "Ineligible"],
  NOT_SENT: ["Не е изпратено", "Not sent"],
  RECEIVED: ["Получено", "Received"],
  REJECTED: ["Отхвърлено", "Rejected"],
  UNKNOWN: ["Неизвестно", "Unknown"],
  NOT_PUBLISHED: ["Не е публикувано", "Unpublished"],
  PUBLISHED: ["Публикувано", "Published"],
  RELEASE_BOUND_PINNED_SYNTHETIC_FIXTURE: ["Тестови данни, обвързани с изданието", "Release-bound synthetic fixture"],
  SYNTHETIC_PROVIDER_PROJECTION: ["Справка от синтетичния регистър", "Synthetic registry projection"],
  SYNTHETIC_ALLOWLISTED: ["Разрешен за синтетични тестове", "Allowlisted for synthetic testing"],
  EXPERIMENTAL: ["Експериментален", "Experimental"],
  NOT_APPLICABLE_SYNTHETIC: ["Неприложима за тестови данни", "Not applicable to synthetic data"],
  NOT_QUALIFIED: ["Без квалификация", "Unqualified"],
  POSSIBLE_COMPROMISE: ["Възможен пробив", "Possible compromise"],
  CONTROL_DEGRADATION: ["Влошаване на контрола", "Control degradation"],
  ISOLATE_SYNTHETIC_CONTROL: ["Изолиране на синтетичния контрол", "Isolate synthetic control"],
  KEEP_MONITORING: ["Продължаване на наблюдението", "Keep monitoring"],
  REPORTED: ["Докладвано", "Reported"],
  CONFIRMED: ["Потвърдено", "Confirmed"],
  DISMISSED: ["Отхвърлено", "Dismissed"],
  UNDETERMINED: ["Неустановено", "Undetermined"],
  AFFECTED: ["Засегнато", "Affected"],
  NOT_AFFECTED: ["Незасегнато", "Unaffected"],
  DECISION_PENDING: ["Очаква решение", "Decision pending"],
  REVOKE: ["Отнемане", "Revocation"],
  NO_ACTION: ["Без действие", "No action"],
  QUEUED: ["На опашка", "Queued"],
  HANDED_OFF: ["Предадено", "Handed off"],
  REGISTER_RP: ["Регистрация на доверяваща се страна", "Register relying party"],
  SUSPEND_RP: ["Спиране на регистрация", "Suspend registration"],
  REINSTATE_RP: ["Възстановяване на регистрация", "Reinstate registration"],
  REGISTER_PROVIDER: ["Регистрация на доставчик", "Register provider"],
  PUBLISH_SNAPSHOT: ["Заявка за публикуване на версия", "Request snapshot publication"],
  APPROVE_CHANGE: ["Одобрение на промяна", "Approve change"],
  TRIAGE: ["Оценка на инцидент", "Triage incident"],
  CONTAIN: ["Ограничаване на инцидент", "Contain incident"],
  REQUEST_REVOCATION_NOTICE: ["Заявка за уведомление за отнемане", "Request revocation notice"],
  REQUEST_RELEASE: ["Заявка за издание", "Request release"],
  REQUEST_CATALOGUE_CHANGE: ["Заявка за промяна в каталога", "Request catalogue change"],
  REQUEST_KEY_ACTION: ["Заявка за операция с ключ", "Request key operation"],
  INCIDENT_RESPONSE: ["Реакция при инцидент", "Incident response"],
  KEY_LIFECYCLE: ["Жизнен цикъл на ключ", "Key lifecycle"],
  SYNTHETIC_RELEASE: ["Тестово издание", "Synthetic release"],
  CATALOGUE_UPDATE: ["Обновяване на каталога", "Catalogue update"],
  LOCAL_DISCOVERY_ONLY: ["Достъпен само в местния каталог", "Local discovery only"],
  CATEGORY_NOT_ELIGIBLE: ["Категорията е недопустима.", "The category is ineligible."],
  STALE_VERSION: ["Версията е остаряла. Обновете прегледа.", "The version is stale. Refresh the view."],
  BACKEND_UNAVAILABLE: ["Изходът остава непотвърден поради недостъпна услуга.", "The outcome is unconfirmed because the service is unavailable."],
  RECEIVER_OUTCOME_UNKNOWN: ["Изходът при получателя е непотвърден.", "The receiver outcome is unconfirmed."],
  APPROVAL_REQUIRED: ["Необходимо е второ одобрение.", "A second approval is required."],
  ROLE_CONFLICT: ["Ролите са в конфликт.", "The roles conflict."],
  PACKAGE_REJECTED: ["Заявлението е отхвърлено.", "The application package was rejected."],
  AUTHORITY_REQUIRED: ["Изисква се решение от компетентния орган.", "A decision from the responsible authority is required."],
  BREAK_GLASS_EXPIRED: ["Извънредният достъп е изтекъл.", "Emergency access expired."],
  APPROVAL_EXPIRED: ["Одобрението е изтекло.", "The approval expired."],
  APPROVAL_REPLAYED: ["Одобрението вече е използвано.", "The approval was already used."],
  SAME_PRINCIPAL: ["Изискват се две различни лица.", "Two distinct principals are required."],
  SAME_KEY: ["Изискват се два различни ключа.", "Two distinct keys are required."],
  APPROVAL_ROLE_CONFLATION: ["Изискват се различни роли за заявяване и одобрение.", "The proposer and approver must have different roles."],
  INVALID_APPROVAL: ["Одобрението е невалидно.", "The approval is invalid."],
  MISSING_APPROVAL: ["Липсва одобрение.", "An approval is missing."],
  IDEMPOTENCY_CONFLICT: ["Заявката е в конфликт с вече подадена заявка.", "The request conflicts with a previous submission."],
  CATALOGUE_SNAPSHOT_UNAVAILABLE: ["Версията на каталога е недостъпна.", "The catalogue snapshot is unavailable."],
  CATALOGUE_SNAPSHOT_STALE: ["Версията на каталога е остаряла.", "The catalogue snapshot is stale."],
  CATALOGUE_SNAPSHOT_ROLLBACK: ["Отказано е връщане към предходна версия на каталога.", "A catalogue rollback was refused."],
  MFA_MISSING: ["Липсва потвърждение за многофакторна автентикация.", "Multi-factor authentication evidence is missing."],
  MFA_FAILED: ["Многофакторната автентикация е неуспешна.", "Multi-factor authentication failed."],
  MFA_EXPIRED: ["Многофакторното потвърждение е изтекло.", "Multi-factor authentication evidence expired."],
  MFA_STALE: ["Необходимо е ново многофакторно потвърждение.", "Fresh multi-factor authentication is required."],
  MFA_BINDING_REJECTED: ["Многофакторното потвърждение е за друг модул.", "Multi-factor authentication evidence is bound to another module."],
  MODULE_BINDING_REJECTED: ["Удостоверението е за друг модул.", "The credential is bound to another module."],
  signInTitle: ["Вход в модула", "Module sign-in"],
  loading: ["Зареждане…", "Loading…"],
  submitting: ["Изпращане…", "Submitting…"],
  signingOut: ["Излизане…", "Signing out…"],
  unknownModule: ["Отворете адреса на вашия операторски модул.", "Open the address for your operator module."],
  refresh: ["Обнови записите", "Refresh records"],
  resetFilters: ["Нулирай", "Reset filters"],
  copy: ["Копирай", "Copy"],
  copied: ["Копирано", "Copied"],
  copyField: ["Копирай", "Copy"],
  activeRoles: ["Активни роли", "Active roles"],
  sessionUntil: ["Сесия до", "Session until"],
  MAKER: ["Заявител (Maker)", "Maker"],
  CHECKER: ["Одобрител (Checker)", "Checker"],
  KEY_CUSTODIAN: ["Пазител на ключове", "Key custodian"],
  AUDITOR: ["Одитор", "Auditor"],
  REGISTRAR: ["Регистратор", "Registrar"],
  hintReference: ["Уникален идентификатор на записа.", "Unique record identifier."],
  hintDigest: ["64 малки шестнадесетични знака (0–9, a–f).", "64 lowercase hexadecimal characters (0–9, a–f)."],
  hintExpiresAt: ["UTC формат ISO-8601, напр. 2026-12-01T10:00:00Z.", "UTC ISO-8601 format, e.g. 2026-12-01T10:00:00Z."],
  hintApproval: ["Компактен подписан JWS токен (header.payload.signature).", "Compact signed JWS token (header.payload.signature)."],
  SOURCE_RATE_LIMITED: ["Твърде много заявки. Изчакайте малко и опитайте отново.", "Too many requests. Wait a moment and try again."],
  CSRF_REFUSED: ["Потвърждението на сесията е невалидно. Обновете страницата.", "The session confirmation is invalid. Reload the page."],
  AUDITOR_WRITE_DENIED: ["Одиторите имат достъп само за четене.", "Auditors have read-only access."],
  ACTION_REFUSED: ["Нямате разрешение за това действие.", "You are not authorized to perform this action."],
};

const params = new URLSearchParams(location.search);
let locale = params.get("lang") === "en" ? "en" : "bg";
const text = (key) => Object.hasOwn(copy, key) ? copy[key][locale === "bg" ? 0 : 1] : String(key);
const enumFields = new Set([
  "action", "admission", "approval", "assessment", "category", "decision", "dispatch", "event", "execution",
  "finding", "outcome", "provenance", "publication", "purpose", "qualification", "state", "status",
  "targetCategory", "transport", "trust",
]);
const monoFields = new Set([
  "artifactDigest", "releaseDigest", "snapshotDigest", "registryDigest", "changeDigest", "hopId", "reference", "targetRef",
]);
const copyablePreviewFields = new Set(["targetRef", "artifactDigest", "registryDigest", "changeDigest"]);
const createActions = new Set(["REGISTER_RP", "REGISTER_PROVIDER", "TRIAGE"]);
const displayValue = (field, value) => enumFields.has(field) ? text(value) : String(value);
const find = (id) => document.getElementById(id);
const labels = { expiresAt: "expiryExample", digest: "changeDigest" };
const fieldHints = {
  reference: { hint: "hintReference", placeholder: "RP-EXAMPLE-01" },
  digest: { hint: "hintDigest", placeholder: "64 hex (0-9, a-f)" },
  expiresAt: { hint: "hintExpiresAt", placeholder: "2026-12-01T10:00:00Z" },
  approval: { hint: "hintApproval", placeholder: "header.payload.signature" },
};
const hostModule = { audit: "audit", "rp-registrar": "rp-registrar", "provider-registrar": "provider-registrar",
  "incident-review": "incident", approval: "approval" };
const pathModule = /^\/modules\/([a-z-]+)$/.exec(location.pathname)?.[1];
const candidate = pathModule ?? hostModule[location.hostname.split(".")[0]];
const moduleId = Object.values(hostModule).includes(candidate) ? candidate : null;
const api = `/api/modules/${moduleId}`;
const auth = `/auth/${moduleId}`;
const status = find("status");
const login = find("sign-in-button");
const logout = find("sign-out");
const refreshButton = find("refresh-records");
const roleBadges = find("role-badges");
const sessionExpiry = find("session-expiry");
const commandHelp = find("command-help");
const filters = find("filters");
const tables = find("tables");
const commands = find("commands");
const forms = find("command-forms");
const receipt = find("receipt");
let session;
let expiryTimer;
let requestVersion = 0;
let submittingCommand = false;
let pendingLocale = null;
let lastView = null;
let lastReceipt = null;
let statusState = { key: null, tone: "info" };
let fieldHintCounter = 0;

function updateLanguageChrome() {
  document.documentElement.lang = locale;
  for (const node of document.querySelectorAll("[data-copy]")) node.textContent = text(node.dataset.copy);
  find("module-description").hidden = !moduleId;
  find("languages").setAttribute("aria-label", text("language"));
  for (const language of ["bg", "en"]) {
    const anchor = find(`language-${language}`);
    const fallbackPath = location.pathname.replace(/^\/+/, "/");
    anchor.href = `${moduleId ? `/modules/${moduleId}` : fallbackPath}?lang=${language}`;
    if (language === locale) anchor.setAttribute("aria-current", "true");
    else anchor.removeAttribute("aria-current");
  }
  if (moduleId) {
    find("module-title").textContent = text(moduleId);
    find("module-description").textContent = text(`${moduleId}.help`);
    document.title = `${text(moduleId)} | ${text("portal")}`;
  } else {
    document.title = `${text("portal")} | ${text("brand")}`;
  }
}

function element(tag, content) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  return node;
}

function makeCopyButton(value, fieldLabel) {
  const button = element("button", text("copy"));
  button.type = "button";
  button.className = "secondary copy-btn";
  const defaultLabel = `${text("copyField")}: ${fieldLabel}`;
  const copiedLabel = `${text("copied")}: ${fieldLabel}`;
  button.setAttribute("aria-label", defaultLabel);
  let timer;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(String(value));
      button.textContent = text("copied");
      button.setAttribute("aria-label", copiedLabel);
      if (status) {
        statusState = { key: null, tone: "info" };
        delete status.dataset.tone;
        status.textContent = copiedLabel;
      }
      clearTimeout(timer);
      timer = setTimeout(() => {
        button.textContent = text("copy");
        button.setAttribute("aria-label", defaultLabel);
      }, 2000);
    } catch {
      // Clipboard API unavailable; text remains selectable.
    }
  });
  return button;
}

function message(key, tone = "info") {
  statusState = { key: key ?? null, tone };
  status.textContent = key ? text(key) : "";
  if (key && tone === "error") status.dataset.tone = "error";
  else delete status.dataset.tone;
}

async function readBoundedJson(response, limit = 524288) {
  if (!response.body) {
    const bodyText = await response.text();
    if (bodyText.length > limit) throw Object.assign(new Error("error"), { status: 502 });
    return JSON.parse(bodyText);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let bodyText = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > limit) throw Object.assign(new Error("error"), { status: 502 });
      bodyText += decoder.decode(value, { stream: true });
    }
    return JSON.parse(bodyText + decoder.decode());
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
}

async function request(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    headers: { Accept: "application/json" },
    ...options,
  });
  const data = await readBoundedJson(response);
  if (!response.ok && !(response.status === 409 && data.state === "FAILED")) {
    throw Object.assign(new Error(data.error), { status: response.status });
  }
  return data;
}

function errorMessage(error) {
  if (error.status === 429 || error.message === "SOURCE_RATE_LIMITED") return "SOURCE_RATE_LIMITED";
  if (error.status === 400) return "invalid";
  if (error.status === 403) return Object.hasOwn(copy, error.message) ? error.message : "denied";
  return "error";
}

function renderSessionMeta() {
  roleBadges.replaceChildren();
  if (!session) {
    sessionExpiry.hidden = true;
    sessionExpiry.textContent = "";
    return;
  }
  roleBadges.setAttribute("aria-label", text("activeRoles"));
  const roles = Array.isArray(session.roles) ? session.roles : [];
  for (const role of roles) {
    const pill = element("span", text(role));
    pill.className = "role-badge";
    roleBadges.append(pill);
  }
  if (Number.isFinite(session.expiresAtWall)) {
    const time = new Date(session.expiresAtWall).toLocaleTimeString(locale);
    sessionExpiry.textContent = `${text("sessionUntil")}: ${time}`;
    sessionExpiry.hidden = false;
  } else {
    sessionExpiry.hidden = true;
    sessionExpiry.textContent = "";
  }
}

function updateCommandHelp() {
  const hasCreate = Boolean(session?.commands?.some((command) => createActions.has(command.action)));
  commandHelp.dataset.copy = hasCreate ? "commandHelpCreate" : "commandHelp";
  commandHelp.textContent = text(commandHelp.dataset.copy);
}

function clearSession() {
  session?.controller.abort();
  session = undefined;
  pendingLocale = null;
  lastView = null;
  lastReceipt = null;
  ++requestVersion;
  clearTimeout(expiryTimer);
  roleBadges.replaceChildren();
  sessionExpiry.hidden = true;
  sessionExpiry.textContent = "";
  filters.replaceChildren();
  tables.replaceChildren();
  forms.replaceChildren();
  receipt.replaceChildren();
  delete receipt.dataset.state;
  find("workspace").hidden = true;
  logout.hidden = true;
}

function signedOut(key, restoreFocus = false, tone = "info") {
  const restore = restoreFocus && (find("workspace").contains(document.activeElement) || document.activeElement === logout);
  clearSession();
  find("sign-in").hidden = false;
  message(key, tone);
  if (restore) login.focus();
}

function handleError(error, active) {
  if (session !== active || error.name === "AbortError") return;
  if (error.status === 401) signedOut("expired", true, "error");
  else message(errorMessage(error), "error");
}

function selectField(name, items, includeAll = false) {
  const group = element("div");
  const label = element("label", text(name));
  const select = element("select");
  select.name = name;
  if (includeAll) select.add(new Option(text("all"), ""));
  for (const option of items) select.add(new Option(text(option), option));
  label.append(select);
  group.append(label);
  return group;
}

function showFilters(values, preserved = null) {
  filters.replaceChildren();
  filters.hidden = !Object.keys(values).length;
  if (filters.hidden) return;
  filters.setAttribute("aria-label", text("filters"));
  for (const [key, items] of Object.entries(values)) {
    const field = selectField(key, items, true);
    const select = field.querySelector("select");
    if (preserved && preserved.has(key)) select.value = preserved.get(key);
    filters.append(field);
  }
  const actions = element("div");
  actions.className = "filter-actions";
  const applyButton = element("button", text("apply"));
  applyButton.type = "submit";
  const resetButton = element("button", text("resetFilters"));
  resetButton.type = "button";
  resetButton.className = "secondary";
  resetButton.addEventListener("click", () => {
    if (submittingCommand) return;
    for (const select of filters.querySelectorAll("select")) select.value = "";
    void loadView();
  });
  actions.append(applyButton, resetButton);
  filters.append(actions);
}

function renderTable({ kind, fields, rows }) {
  const section = element("section");
  const heading = element("h2", text(kind));
  heading.id = `table-${kind}`;
  section.append(heading);
  if (!rows.length) {
    section.append(element("p", text("empty")));
    return section;
  }
  section.append(element("p", `${text("records")}: ${rows.length}`));
  const frame = element("div");
  frame.className = "table-wrap";
  frame.setAttribute("role", "region");
  frame.setAttribute("aria-labelledby", heading.id);
  frame.tabIndex = 0;

  const table = element("table");
  table.setAttribute("aria-labelledby", heading.id);
  const header = table.createTHead().insertRow();
  for (const field of fields) {
    const column = element("th", text(field === "approval" ? "approvalStatus" : field));
    column.scope = "col";
    header.append(column);
  }
  const okStates = new Set(["ALLOWED", "ADMITTED", "REGISTERED", "COMMITTED", "PUBLISHED", "RECEIVED", "HANDED_OFF"]);
  const badStates = new Set(["REFUSED", "SUSPENDED", "CANCELLED", "RP_REVOKED", "FAILED", "REJECTED", "WITHDRAWN", "REVOKE", "CONFIRMED"]);
  const warnStates = new Set(["PENDING", "PENDING_ACTIVATION", "APPLICATION_PENDING", "QUEUED", "DECISION_PENDING", "POSSIBLE_COMPROMISE", "CONTROL_DEGRADATION"]);
  const badgeFields = new Set([
    "outcome", "status", "state", "admission", "publication", "approval", "dispatch",
    "finding", "decision", "execution", "transport",
  ]);
  const body = table.createTBody();
  for (const row of rows) {
    const line = body.insertRow();
    fields.forEach((field, index) => {
      const value = row[field];
      if (index === 0) {
        const label = element("th");
        label.scope = "row";
        if (monoFields.has(field)) label.append(element("code", String(value)));
        else label.textContent = String(value);
        line.append(label);
        return;
      }
      const textValue = displayValue(field, value);
      if (badgeFields.has(field) && (okStates.has(value) || badStates.has(value) || warnStates.has(value))) {
        const cell = element("td");
        const pill = element("span", textValue);
        pill.className = "badge " + (okStates.has(value) ? "badge-ok" : badStates.has(value) ? "badge-bad" : "badge-warn");
        cell.append(pill);
        line.append(cell);
      } else if (monoFields.has(field) || (typeof value === "string" && /^[a-f0-9]{64}$/.test(value))) {
        const cell = element("td");
        cell.append(element("code", textValue));
        line.append(cell);
      } else {
        line.append(element("td", textValue));
      }
    });
  }
  frame.append(table);
  section.append(frame);
  return section;
}

function setNavigationControlsDisabled(disabled) {
  refreshButton.disabled = disabled;
  for (const control of filters.querySelectorAll("select, button")) {
    control.disabled = disabled;
  }
}

async function loadView({ allowDuringSubmit = false } = {}) {
  const active = session;
  if (!active || (submittingCommand && !allowDuringSubmit)) return;
  const version = ++requestVersion;
  const query = new URLSearchParams();
  for (const control of filters.querySelectorAll("select[name]")) {
    query.append(control.name, control.value);
  }
  refreshButton.disabled = true;
  refreshButton.setAttribute("aria-busy", "true");
  message("loading");
  try {
    const view = await request(`${api}/view?${query}`, { signal: active.controller.signal });
    if (session !== active || version !== requestVersion || (submittingCommand && !allowDuringSubmit)) return;
    lastView = view;
    tables.replaceChildren(...view.tables.map(renderTable));
    forms.replaceChildren(...active.commands.map((command) => renderCommand(command, active, view.tables)));
    message();
  } catch (error) {
    if (version === requestVersion && !(submittingCommand && !allowDuringSubmit)) {
      lastView = null;
      tables.replaceChildren();
      forms.replaceChildren();
      handleError(error, active);
    }
  } finally {
    if (version === requestVersion) {
      refreshButton.disabled = submittingCommand;
      refreshButton.removeAttribute("aria-busy");
    }
  }
}

function inputField(name) {
  const group = element("div");
  const labelKey = name === "approval" ? "approvalSignature" : (labels[name] ?? name);
  const label = element("label", text(labelKey));
  const control = element(name === "approval" ? "textarea" : "input");
  control.name = name;
  control.required = true;
  if (name === "approval") {
    control.rows = 3;
    control.maxLength = 8192;
    control.spellcheck = false;
    control.className = "mono";
  } else if (name === "version") {
    control.type = "number";
    control.min = "0";
    control.max = String(Number.MAX_SAFE_INTEGER);
    control.step = "1";
  } else {
    control.maxLength = { reference: 96, digest: 64, expiresAt: 24 }[name];
    control.spellcheck = false;
    if (name === "digest") {
      control.pattern = "[a-f0-9]{64}";
      control.className = "mono";
    } else if (name === "expiresAt" || name === "reference") {
      control.className = "mono";
    }
  }
  const meta = fieldHints[name];
  if (meta) {
    control.placeholder = meta.placeholder;
    const hintId = `hint-${name}-${++fieldHintCounter}`;
    const hint = element("span", text(meta.hint));
    hint.id = hintId;
    hint.className = "field-hint";
    control.setAttribute("aria-describedby", hintId);
    label.append(control, hint);
  } else {
    label.append(control);
  }
  group.append(label);
  return group;
}

function renderReceipt(result) {
  lastReceipt = result;
  const phase = element("strong", text(result.state));
  phase.className = "receipt-state";
  receipt.dataset.state = result.state;
  const heading = element("h3", text("receipt"));
  receipt.replaceChildren(heading, phase);
  if (result.reason) receipt.append(element("p", text(Object.hasOwn(copy, result.reason) ? result.reason : "receiptReasonUnknown")));
  for (const key of ["reference", "auditReference"]) {
    if (result[key]) {
      const line = element("p");
      line.className = "receipt-line";
      const labelText = text(key);
      line.append(document.createTextNode(`${labelText}: `), element("code", result[key]), makeCopyButton(result[key], labelText));
      receipt.append(line);
    }
  }
  const refresh = element("button", text("refresh"));
  refresh.type = "button";
  refresh.className = "secondary";
  refresh.addEventListener("click", () => {
    if (submittingCommand) return;
    void loadView();
  });
  receipt.append(refresh);
}

const recordTables = {
  SUSPEND_RP: "relyingParties", REINSTATE_RP: "relyingParties",
  CONTAIN: "incidents", REQUEST_REVOCATION_NOTICE: "incidents",
  APPROVE_CHANGE: "changes",
};

function eligibleRecord(action, row) {
  if (action === "APPROVE_CHANGE") return row.state === "PENDING";
  if (action === "SUSPEND_RP") return row.status === "REGISTERED";
  if (action === "REINSTATE_RP") return row.status === "SUSPENDED";
  return true;
}

function recordOptionLabel(row) {
  const stateField = row.status !== undefined ? "status" : (row.state !== undefined ? "state" : null);
  const parts = [row.reference];
  if (stateField) parts.push(displayValue(stateField, row[stateField]));
  if (row.version !== undefined) parts.push(`v${row.version}`);
  return parts.length > 1 ? `${parts[0]} — ${parts.slice(1).join(" · ")}` : parts[0];
}

function bindRecord(form, action, rows, submit) {
  const reference = form.elements.reference;
  const version = form.elements.version;
  const select = element("select");
  const label = element("label", text("chooseRecord"));
  label.append(select);
  select.add(new Option(text("chooseRecord"), ""));
  const candidates = rows.filter((row) => eligibleRecord(action, row));
  for (const row of candidates) select.add(new Option(recordOptionLabel(row), row.reference));
  form.prepend(label);
  reference.readOnly = true;
  reference.placeholder = "";
  version.readOnly = true;
  submit.disabled = true;
  if (!candidates.length) {
    form.prepend(element("p", text("noRecord")));
    select.disabled = true;
    for (const control of form.elements) {
      if (control !== reference && control !== version && control !== select) control.disabled = true;
    }
  }
  const preview = element("dl");
  preview.className = "command-preview";
  preview.setAttribute("aria-live", "polite");
  if (action === "APPROVE_CHANGE") label.after(preview);
  select.addEventListener("change", () => {
    const target = candidates.find((row) => row.reference === select.value);
    reference.value = target?.reference ?? "";
    version.value = target?.version ?? "";
    submit.disabled = !target;
    if (action === "APPROVE_CHANGE") {
      preview.replaceChildren();
      for (const field of ["action", "targetRef", "targetVersion", "targetCategory", "purpose",
        "artifactDigest", "targetExpiresAt", "registryCommand", "registryDigest", "changeDigest"]) {
        if (target?.[field] !== undefined) {
          const term = element("dt");
          const fieldLabel = text(field);
          term.append(element("span", fieldLabel));
          const rawValue = displayValue(field, target[field]);
          if (copyablePreviewFields.has(field)) term.append(makeCopyButton(rawValue, fieldLabel));
          const def = element("dd", rawValue);
          if (monoFields.has(field)) def.className = "mono";
          preview.append(term, def);
        }
      }
    }
  });
  return select;
}

function renderCommand(command, active, views) {
  const detail = element("details");
  detail.dataset.action = command.action;
  const form = element("form");
  form.autocomplete = "off";
  form.setAttribute("aria-label", text(command.action));
  for (const name of ["reference", "version", ...command.fields, "approval"]) {
    form.append(active.options[name] ? selectField(name, active.options[name]) : inputField(name));
  }
  const submit = element("button", text(`submit.${command.action}`));
  submit.type = "submit";
  form.append(submit);
  const kind = recordTables[command.action];
  const target = kind ? bindRecord(form, command.action, views.find((view) => view.kind === kind)?.rows ?? [], submit) : undefined;
  if (createActions.has(command.action)) form.elements.version.value = "0";
  detail.append(element("summary", text(command.action)), form);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (session !== active || submit.disabled || submittingCommand) return;
    submittingCommand = true;
    ++requestVersion;
    refreshButton.removeAttribute("aria-busy");
    setNavigationControlsDisabled(true);
    const body = new URLSearchParams(new FormData(form));
    body.set("action", command.action);
    body.set("csrf", active.csrf);
    const submitButtons = [...forms.querySelectorAll('button[type="submit"]')];
    for (const button of submitButtons) button.disabled = true;
    submit.setAttribute("aria-busy", "true");
    if (target) target.disabled = true;
    receipt.replaceChildren();
    delete receipt.dataset.state;
    lastReceipt = null;
    message("submitting");
    try {
      const result = await request(`${api}/changes`, { method: "POST", body, signal: active.controller.signal });
      if (session !== active) return;
      renderReceipt(result);
      if (result.state !== "FAILED") {
        form.elements.approval.value = "";
        if (!target) {
          form.reset();
          if (createActions.has(command.action)) form.elements.version.value = "0";
        }
      }
      message();
      if (result.state === "COMMITTED") {
        await loadView({ allowDuringSubmit: true });
        if (session !== active) return;
      }
      receipt.focus();
    } catch (error) {
      handleError(error, active);
    } finally {
      submittingCommand = false;
      setNavigationControlsDisabled(false);
      submit.removeAttribute("aria-busy");
      if (target) target.disabled = target.options.length <= 1;
      for (const button of submitButtons) {
        if (!button.isConnected) continue;
        const ownerForm = button.closest("form");
        const ownerTarget = ownerForm?.querySelector("select:not([name])");
        button.disabled = Boolean(ownerTarget && (ownerTarget.options.length <= 1 || !ownerTarget.value));
      }
      const next = pendingLocale;
      pendingLocale = null;
      if (next && session === active) switchLocale(next.nextLocale, next.href);
    }
  });
  return detail;
}

function captureFormStates() {
  const states = new Map();
  for (const detail of forms.querySelectorAll("details[data-action]")) {
    const form = detail.querySelector("form");
    const targetSelect = form?.querySelector("select:not([name])");
    const values = new Map();
    if (form) {
      for (const control of form.elements) {
        if (control.name) values.set(control.name, control.value);
      }
    }
    states.set(detail.dataset.action, {
      open: detail.open,
      target: targetSelect?.value ?? "",
      values,
    });
  }
  return states;
}

function restoreFormStates(states) {
  for (const detail of forms.querySelectorAll("details[data-action]")) {
    const saved = states.get(detail.dataset.action);
    if (!saved) continue;
    detail.open = saved.open;
    const form = detail.querySelector("form");
    if (!form) continue;
    const targetSelect = form.querySelector("select:not([name])");
    if (targetSelect && saved.target && [...targetSelect.options].some((option) => option.value === saved.target)) {
      targetSelect.value = saved.target;
      targetSelect.dispatchEvent(new Event("change"));
    }
    for (const [name, value] of saved.values) {
      const control = form.elements[name];
      if (control && !control.readOnly) control.value = value;
    }
  }
}

function switchLocale(nextLocale, href) {
  if (submittingCommand) {
    pendingLocale = { nextLocale, href };
    return;
  }
  if (nextLocale === locale) return;
  const savedFilters = session && !filters.hidden ? new FormData(filters) : null;
  const savedForms = session ? captureFormStates() : null;
  locale = nextLocale;
  history.replaceState(history.state, "", href);
  updateLanguageChrome();
  message(statusState.key, statusState.tone);
  if (session) {
    renderSessionMeta();
    updateCommandHelp();
    showFilters(session.filters, savedFilters);
    if (lastView) {
      tables.replaceChildren(...lastView.tables.map(renderTable));
      forms.replaceChildren(...session.commands.map((command) => renderCommand(command, session, lastView.tables)));
      if (savedForms) restoreFormStates(savedForms);
    }
    if (lastReceipt) renderReceipt(lastReceipt);
  }
}

async function begin() {
  const version = ++requestVersion;
  if (!moduleId) {
    message("unknownModule");
    return;
  }
  message("loading");
  const started = performance.now();
  try {
    const result = await request(`${api}/session`);
    if (version !== requestVersion) return;
    const remainingSeconds = result?.remaining;
    const deadline = typeof remainingSeconds === "number" ? started + remainingSeconds * 1000 : NaN;
    const remaining = deadline - performance.now();
    if (!Number.isFinite(remaining) || remaining <= 0) {
      signedOut("expired", false, "error");
      return;
    }
    const expiresAtWall = Date.now() + remaining;
    session = { ...result, controller: new AbortController(), deadline, expiresAtWall };
    expiryTimer = setTimeout(() => signedOut("expired", true, "error"), remaining);
    find("sign-in").hidden = true;
    find("workspace").hidden = false;
    logout.hidden = false;
    renderSessionMeta();
    updateCommandHelp();
    showFilters(session.filters);
    commands.hidden = !session.commands.length;
    find("read-only").hidden = session.commands.length > 0;
    await loadView();
  } catch (error) {
    if (version !== requestVersion) return;
    if (error.status === 401) {
      const isInitial = error.message === "SESSION_REFUSED";
      signedOut(isInitial ? null : "expired", false, isInitial ? "info" : "error");
    } else {
      signedOut(errorMessage(error), false, "error");
    }
  }
}

refreshButton.addEventListener("click", () => {
  if (submittingCommand) return;
  void loadView();
});

for (const language of ["bg", "en"]) {
  find(`language-${language}`).addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    switchLocale(language, event.currentTarget.href);
  });
}

filters.addEventListener("submit", (event) => {
  event.preventDefault();
  if (submittingCommand) return;
  void loadView();
});

login.addEventListener("click", async () => {
  login.disabled = true;
  login.setAttribute("aria-busy", "true");
  message("loading");
  try {
    const result = await request(`${auth}/login?lang=${locale}`);
    const destination = new URL(result.authorizationUrl);
    const isLoopbackHttp = destination.protocol === "http:" &&
      (destination.hostname === "127.0.0.1" || destination.hostname === "[::1]" || destination.hostname === "localhost");
    if ((destination.protocol !== "https:" && !isLoopbackHttp) || destination.username || destination.password) {
      throw new Error("invalid");
    }
    location.assign(destination.href);
  } catch (error) {
    message(errorMessage(error), "error");
    login.disabled = false;
    login.removeAttribute("aria-busy");
  }
});

const logoutChannel = typeof BroadcastChannel === "function" ? new BroadcastChannel("bgow-operator-session") : null;
logoutChannel?.addEventListener("message", (event) => {
  if (event.data?.type === "logout" && session) signedOut("signedOut", false);
});

logout.addEventListener("click", async () => {
  const active = session;
  if (!active) return;
  logout.disabled = true;
  logout.setAttribute("aria-busy", "true");
  message("signingOut");
  try {
    await request(`${auth}/logout`, { method: "POST", body: new URLSearchParams({ csrf: active.csrf }),
      signal: active.controller.signal });
    try { logoutChannel?.postMessage({ type: "logout" }); } catch {}
    if (session === active) signedOut("signedOut", true);
  } catch (error) {
    handleError(error, active);
  } finally {
    logout.disabled = false;
    logout.removeAttribute("aria-busy");
  }
});

document.addEventListener("visibilitychange", () => {
  if (session && (!Number.isFinite(session.deadline) || performance.now() >= session.deadline)) {
    signedOut("expired", true, "error");
  }
});
window.addEventListener("pagehide", clearSession);
window.addEventListener("pageshow", (event) => {
  if (!event.persisted) return;
  login.disabled = false;
  login.removeAttribute("aria-busy");
  void begin();
});

updateLanguageChrome();
void begin();
