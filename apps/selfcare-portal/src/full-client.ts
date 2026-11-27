import { WEBAUTHN_PROFILE } from "./profile.ts";

const messages = {
  bg: {
    enrollmentReady: "Записването е подготвено. Създайте ключа за достъп.",
    enrolled: "Ключът за възстановяване е записан.",
    cancelled: "Записването е отменено.",
    enrollmentExpired: "Записването изтече. Подгответе го отново.",
    enrollmentRefused: "Записването е отказано. Проверете данните за активиране.",
    authReady: "Входът е подготвен. Потвърдете с ключа си.",
    signedIn: "Влязохте с независимия си ключ за достъп.",
    assertionRejected: "Потвърждението е отказано. Опитайте отново.",
    sessionExpired: "Защитената сесия изтече. Влезте отново.",
    unavailable: "Връзката с доставчика прекъсна. Проверете състоянието, преди да повторите действието.",
    error: "Действието не можа да бъде завършено.",
    rateLimited: "Твърде много опити. Опитайте по-късно.",
    unitsEmpty: "Няма устройства за този профил.",
    unitsLoaded: "Състоянията на устройствата са обновени.",
    unit: "Устройство",
    target: "Потвърдете действието за устройство",
    checkStatus: "Обновете списъка, за да проверите състоянието.",
    readNotice: "Използвайте еднократния код от известието в пощенската кутия.",
    unitRejected: "Изберете устройство от актуалния списък.",
    activationApproved: "Активирането е потвърдено. Довършете го в новия портфейл.",
    unknownStatus: "Неизвестно състояние",
    states: {
      INSTALLED: "Инсталирано", OPERATIONAL: "Активно", VALID: "Валидно",
      HELD: "Устройството е временно блокирано.",
      REVOKED: "Достъпът до портфейла от това устройство е окончателно прекратен.",
      PENDING: "Действието още се обработва.",
    },
  },
  en: {
    enrollmentReady: "Enrollment is ready. Create your passkey.",
    enrolled: "Your recovery passkey is saved.",
    cancelled: "Enrollment was cancelled.",
    enrollmentExpired: "Enrollment expired. Prepare it again.",
    enrollmentRefused: "Enrollment was refused. Check your activation details.",
    authReady: "Sign-in is ready. Confirm with your passkey.",
    signedIn: "You signed in with your independent passkey.",
    assertionRejected: "Confirmation was refused. Try again.",
    sessionExpired: "Your protected session expired. Sign in again.",
    unavailable: "The provider connection was interrupted. Check the status before trying the action again.",
    error: "The action could not be completed.",
    rateLimited: "Too many attempts. Try again later.",
    unitsEmpty: "There are no devices for this account.",
    unitsLoaded: "Device statuses are up to date.",
    unit: "Device",
    target: "Confirm this action for device",
    checkStatus: "Refresh the device list to check the status.",
    readNotice: "Use the one-time code from the sender to read the notice in the mailbox.",
    unitRejected: "Choose a device from the current list.",
    activationApproved: "Activation approved. Finish activating in the new wallet.",
    unknownStatus: "Unknown status",
    states: {
      INSTALLED: "Installed", OPERATIONAL: "Operational", VALID: "Valid",
      HELD: "This device is temporarily held.",
      REVOKED: "This device's access to the wallet has been permanently revoked.",
      PENDING: "The action is still being processed.",
    },
  },
};

export const FULL_CLIENT_SCRIPT = `
const copy = ${JSON.stringify(messages)}[document.documentElement.lang];
const deviceStatus = (state) => Object.hasOwn(copy.states, state) ? copy.states[state] : copy.unknownStatus;
const profile = ${JSON.stringify(WEBAUTHN_PROFILE)};
const element = (id) => document.getElementById(id);
const enrollmentForm = element("enrollment-form");
const prepare = element("enrollment-prepare");
const create = element("enrollment-create");
const cancel = element("enrollment-cancel");
const enrolNext = element("enrollment-next");
const authForm = element("full-auth-form");
const authPrepare = element("full-auth-prepare");
const authConfirm = element("full-auth-confirm");
const deviceControls = element("device-controls");
const inventory = element("full-unit-list");
const emptyInventory = element("full-unit-empty");
const unitSelect = element("full-unit-reference");
const lifecycleForm = element("full-lifecycle-form");
const outcome = element("unit-outcome");
const mailboxLink = element("mailbox-link");
const activationControls = element("activation-controls");
const activationForm = element("additional-activation-form");
const receipt = element("activation-receipt");

let enrollment;
let login;
let session;
let enrollmentTimer;
let sessionTimer;
let busy = false;

function status(message) {
  element("error").textContent = "";
  element("status").textContent = message;
}

function alert(message) {
  element("status").textContent = "";
  element("error").textContent = message;
}

function bytes(value) {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (char) => char.charCodeAt(0));
}

function base64url(value) {
  const binary = Array.from(new Uint8Array(value), (byte) => String.fromCharCode(byte)).join("");
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function resetEnrollment() {
  window.clearTimeout(enrollmentTimer);
  enrollment = undefined;
  if (create) create.disabled = true;
  if (cancel) cancel.disabled = true;
}

function clearUnits() {
  if (!inventory) return;
  inventory.replaceChildren();
  inventory.hidden = true;
  emptyInventory.hidden = true;
  unitSelect.length = 1;
  lifecycleForm.hidden = true;
  updateTarget();
}

function clearReceipt() {
  receipt.hidden = true;
  element("activation-outcome").textContent = "";
  element("activation-unit-reference").textContent = "";
}

function resetSession() {
  window.clearTimeout(sessionTimer);
  session = undefined;
  if (deviceControls) {
    deviceControls.hidden = true;
    outcome.hidden = true;
    for (const id of ["unit-action", "unit-result", "unit-next"]) element(id).textContent = "";
    mailboxLink.hidden = true;
    clearUnits();
  }
  activationControls.hidden = true;
  activationForm.reset();
  clearReceipt();
}

async function send(operation, value, { csrfToken, sessionId } = {}) {
  const headers = { "content-type": "application/json" };
  if (csrfToken) headers["x-csrf-token"] = csrfToken;
  if (sessionId) headers.authorization = "Bearer " + sessionId;
  const response = await fetch("/api/full/" + operation, {
    method: "POST", headers, body: JSON.stringify(value),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

async function perform(action) {
  if (busy) return;
  busy = true;
  try {
    await action();
  } catch (error) {
    const messages = {
      ENROLLMENT_EXPIRED: copy.enrollmentExpired,
      ENROLLMENT_REFUSED: copy.enrollmentRefused,
      ASSERTION_REJECTED: copy.assertionRejected,
      CHALLENGE_EXPIRED: copy.assertionRejected,
      SESSION_EXPIRED: copy.sessionExpired,
      SESSION_REJECTED: copy.sessionExpired,
      AUTHORITY_UNAVAILABLE: copy.unavailable,
      SOURCE_RATE_LIMITED: copy.rateLimited,
      UNIT_TERMINAL: copy.states.REVOKED,
      UNIT_REFERENCE_REQUIRED: copy.unitRejected,
      UNIT_REFERENCE_REJECTED: copy.unitRejected,
    };
    if (["SESSION_EXPIRED", "SESSION_REJECTED"].includes(error.message)) resetSession();
    alert(messages[error.message] ?? copy.error);
  } finally {
    busy = false;
  }
}

function cancelEnrollment(current) {
  return send("enrollment/cancel", { ...current.binding, challenge: current.challenge }, current);
}

enrollmentForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  perform(async () => {
    const prior = enrollment;
    resetEnrollment();
    if (prior) await cancelEnrollment(prior);
    enrolNext.hidden = true;
    const binding = {
      accountReference: element("enrollment-account").value,
      attemptId: element("attempt-id").value,
    };
    const secretField = element("binding-secret");
    const bindingSecret = secretField.value;
    secretField.value = "";
    const issued = await send("enrollment/start", { ...binding, bindingSecret });
    enrollment = { ...issued, binding };
    create.disabled = false;
    cancel.disabled = false;
    status(copy.enrollmentReady);
    create.focus();
    enrollmentTimer = window.setTimeout(() => {
      resetEnrollment();
      alert(copy.enrollmentExpired);
      prepare.focus();
    }, Math.max(0, issued.expiresAt - Date.now()));
  });
});

cancel?.addEventListener("click", () => perform(async () => {
  const current = enrollment;
  if (!current) return;
  resetEnrollment();
  await cancelEnrollment(current);
  status(copy.cancelled);
  prepare.focus();
}));

create?.addEventListener("click", () => perform(async () => {
  const current = enrollment;
  if (!current) return;
  resetEnrollment();
  let credential;
  let confirmation;
  try {
    credential = await navigator.credentials.create({ publicKey: {
      challenge: bytes(current.challenge),
      rp: { id: profile.rpId, name: "BG Open Wallet" },
      user: {
        id: bytes(current.binding.accountReference),
        name: current.binding.accountReference,
        displayName: current.binding.accountReference,
      },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      attestation: "none",
      timeout: Math.max(1, current.expiresAt - Date.now()),
    } });
    if (!credential) throw new DOMException("", "NotAllowedError");
    confirmation = await assertion({
      challenge: current.confirmation, expiresAt: current.expiresAt,
    }, [{ type: "public-key", id: credential.rawId }]);
  } catch (error) {
    await cancelEnrollment(current);
    if (error.name !== "NotAllowedError" && error.name !== "AbortError") throw error;
  }
  if (!credential || !confirmation) {
    status(copy.cancelled);
    prepare.focus();
    return;
  }
  await send("enrollment/complete", {
    ...current.binding,
    challenge: current.challenge,
    credentialId: base64url(credential.rawId),
    clientDataJSON: base64url(credential.response.clientDataJSON),
    attestationObject: base64url(credential.response.attestationObject),
    confirmationCredentialId: confirmation.credentialId,
    confirmationClientDataJSON: confirmation.clientDataJSON,
    confirmationAuthenticatorData: confirmation.authenticatorData,
    confirmationSignature: confirmation.signature,
  }, current);
  enrollmentForm.reset();
  element("full-account").value = current.binding.accountReference;
  enrolNext.hidden = false;
  status(copy.enrolled);
  authPrepare.focus();
}));

async function assertion(issued, allowCredentials = []) {
  const credential = await navigator.credentials.get({ publicKey: {
    challenge: bytes(issued.challenge), rpId: profile.rpId, userVerification: "required", allowCredentials,
    timeout: Math.max(1, issued.expiresAt - Date.now()),
  } });
  if (!credential) throw new Error("ASSERTION_REJECTED");
  return {
    challenge: issued.challenge,
    credentialId: base64url(credential.rawId),
    clientDataJSON: base64url(credential.response.clientDataJSON),
    authenticatorData: base64url(credential.response.authenticatorData),
    signature: base64url(credential.response.signature),
  };
}

authForm.addEventListener("submit", (event) => {
  event.preventDefault();
  perform(async () => {
    resetSession();
    login = undefined;
    authConfirm.disabled = true;
    login = await send("auth/start", {
      accountReference: element("full-account").value,
    });
    authConfirm.disabled = false;
    status(copy.authReady);
    authConfirm.focus();
  });
});

authConfirm.addEventListener("click", () => perform(async () => {
  if (!login) return;
  const current = login;
  login = undefined;
  authConfirm.disabled = true;
  session = await send("auth/complete", await assertion(current));
  if (deviceControls) deviceControls.hidden = false;
  activationControls.hidden = false;
  status(copy.signedIn);
  (element("full-load-unit") ?? element("additional-attempt")).focus();
  sessionTimer = window.setTimeout(() => {
    resetSession();
    alert(copy.sessionExpired);
    authPrepare.focus();
  }, Math.max(0, session.expiresAt - Date.now()));
}));

function actionLabel() {
  return element("full-action").selectedOptions[0].textContent;
}

function updateTarget() {
  if (!unitSelect) return;
  const target = element("full-action-summary");
  target.hidden = !unitSelect.value;
  target.textContent = unitSelect.value ? actionLabel() + " · " + copy.target + " " + unitSelect.value : "";
  element("full-action-confirm").disabled = !unitSelect.value || unitSelect.disabled;
}

unitSelect?.addEventListener("change", updateTarget);
element("full-action")?.addEventListener("change", updateTarget);

function showOutcome(result, action, unitReference) {
  const label = deviceStatus(result.state);
  element("unit-action").textContent = action + " · " + unitReference;
  element("unit-result").textContent = label;
  element("unit-next").textContent = result.state === "REVOKED" ? copy.readNotice : copy.checkStatus;
  outcome.hidden = false;
  mailboxLink.hidden = result.state !== "REVOKED";
  status(label);
}

async function loadUnits(current) {
  const result = await send("units", {}, current);
  if (session !== current) throw new Error("SESSION_EXPIRED");
  const selected = unitSelect.value;
  clearUnits();
  result.units.forEach((unit, index) => {
    const label = copy.unit + " " + (index + 1);
    const item = document.createElement("li");
    const reference = document.createElement("code");
    reference.className = "unit-reference";
    reference.textContent = unit.unitReference;
    item.dataset.state = unit.state;
    item.append(label + " · " + deviceStatus(unit.state), reference);
    inventory.append(item);
    if (unit.state !== "REVOKED") {
      const option = new Option(label + " · " + unit.unitReference, unit.unitReference);
      unitSelect.add(option);
    }
  });
  if (Array.from(unitSelect.options).some((option) => option.value === selected)) unitSelect.value = selected;
  else unitSelect.value = "";
  updateTarget();
  inventory.hidden = result.units.length === 0;
  emptyInventory.textContent = copy.unitsEmpty;
  emptyInventory.hidden = result.units.length !== 0;
  lifecycleForm.hidden = unitSelect.length === 1;
  return result.units.length;
}

element("full-load-unit")?.addEventListener("click", () => perform(async () => {
  if (!session) return;
  status(await loadUnits(session) ? copy.unitsLoaded : copy.unitsEmpty);
}));

lifecycleForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  perform(async () => {
    if (!session) return;
    const current = session;
    const actionSelect = element("full-action");
    const action = actionSelect.value;
    const unitReference = unitSelect.value;
    if (!unitReference) throw new Error("UNIT_REFERENCE_REJECTED");
    const label = actionLabel();
    updateTarget();
    unitSelect.disabled = actionSelect.disabled = element("full-action-confirm").disabled = true;
    try {
      const challenge = await send("lifecycle/start", { action, unitReference }, current);
      const confirmation = await assertion(challenge);
      if (session !== current) throw new Error("SESSION_EXPIRED");
      const result = await send("lifecycle/complete", confirmation, current);
      if (session !== current) throw new Error("SESSION_EXPIRED");
      showOutcome(result, label, unitReference);
      element("full-load-unit").focus();
      await loadUnits(current);
    } finally {
      unitSelect.disabled = actionSelect.disabled = false;
      updateTarget();
    }
  });
});

activationForm.addEventListener("submit", (event) => {
  event.preventDefault();
  perform(async () => {
    if (!session) return;
    const current = session;
    clearReceipt();
    const attemptId = element("additional-attempt").value;
    const binding = element("additional-binding");
    const bindingSecret = binding.value;
    binding.value = "";
    const issued = await send("activation/start", { attemptId, bindingSecret }, current);
    const confirmation = await assertion(issued);
    if (session !== current) throw new Error("SESSION_EXPIRED");
    const result = await send("activation/complete", confirmation, current);
    if (session !== current) throw new Error("SESSION_EXPIRED");
    if (result.state !== "ACTIVATION_APPROVED") throw new Error("ENROLLMENT_REFUSED");
    activationForm.reset();
    element("activation-outcome").textContent = copy.activationApproved;
    element("activation-unit-reference").textContent = result.unitReference;
    receipt.hidden = false;
    status(copy.activationApproved);
  });
});

window.addEventListener("pagehide", () => {
  resetSession();
  resetEnrollment();
  enrollmentForm?.reset();
  login = undefined;
  authConfirm.disabled = true;
});
`;
