// QR Model 2, byte mode, error correction L. Block groups from ISO/IEC 18004.
const blockGroups = [
  [[1, 26, 19]], [[1, 44, 34]], [[1, 70, 55]], [[1, 100, 80]], [[1, 134, 108]],
  [[2, 86, 68]], [[2, 98, 78]], [[2, 121, 97]], [[2, 146, 116]], [[2, 86, 68], [2, 87, 69]],
  [[4, 101, 81]], [[2, 116, 92], [2, 117, 93]], [[4, 133, 107]],
  [[3, 145, 115], [1, 146, 116]], [[5, 109, 87], [1, 110, 88]],
  [[5, 122, 98], [1, 123, 99]], [[1, 135, 107], [5, 136, 108]],
  [[5, 150, 120], [1, 151, 121]], [[3, 141, 113], [4, 142, 114]],
  [[3, 135, 107], [5, 136, 108]],
];
const alignment = [
  [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42],
  [6, 26, 46], [6, 28, 50], [6, 30, 54], [6, 32, 58], [6, 34, 62],
  [6, 26, 46, 66], [6, 26, 48, 70], [6, 26, 50, 74], [6, 30, 54, 78],
  [6, 30, 56, 82], [6, 30, 58, 86], [6, 34, 62, 90],
];

function capacity(groups) {
  return groups.reduce((sum, [count, , data]) => sum + count * data, 0);
}

function multiply(x, y) {
  let result = 0;
  while (y) {
    if (y & 1) result ^= x;
    y >>>= 1;
    x = (x << 1) ^ (x & 128 ? 0x11d : 0);
  }
  return result;
}

function generator(degree) {
  let polynomial = [1];
  let root = 1;
  for (let i = 0; i < degree; i++) {
    const next = [1];
    for (let j = 1; j <= polynomial.length; j++) {
      next.push((polynomial[j] ?? 0) ^ multiply(polynomial[j - 1], root));
    }
    polynomial = next;
    root = multiply(root, 2);
  }
  return polynomial;
}

function remainder(data, polynomial) {
  const buffer = [...data, ...Array(polynomial.length - 1).fill(0)];
  for (let i = 0; i < data.length; i++) {
    const factor = buffer[i];
    for (let j = 0; j < polynomial.length; j++) buffer[i + j] ^= multiply(polynomial[j], factor);
  }
  return buffer.slice(data.length);
}

function codewords(bytes, version, groups) {
  const limit = capacity(groups);
  const bits = [];
  const append = (value, width) => {
    for (let bit = width - 1; bit >= 0; bit--) bits.push((value >>> bit) & 1);
  };
  append(4, 4);
  append(bytes.length, version < 10 ? 8 : 16);
  for (const byte of bytes) append(byte, 8);
  append(0, Math.min(4, limit * 8 - bits.length));
  while (bits.length % 8) bits.push(0);

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    data.push(bits.slice(i, i + 8).reduce((value, bit) => (value << 1) | bit, 0));
  }
  for (let pad = 0; data.length < limit; pad++) data.push(pad % 2 === 0 ? 236 : 17);

  const degree = groups[0][1] - groups[0][2];
  const polynomial = generator(degree);
  const blocks = [];
  let offset = 0;
  for (const [count, , length] of groups) {
    for (let i = 0; i < count; i++) {
      blocks.push(data.slice(offset, offset + length));
      offset += length;
    }
  }
  const checksums = blocks.map((block) => remainder(block, polynomial));
  const interleave = (parts) => {
    const output = [];
    for (let i = 0; i < parts.at(-1).length; i++) {
      for (const part of parts) if (i < part.length) output.push(part[i]);
    }
    return output;
  };
  return [...interleave(blocks), ...interleave(checksums)];
}

function bch(value, polynomial, shift) {
  let rest = value;
  for (let i = 0; i < shift; i++) rest = (rest << 1) ^ (rest >>> (shift - 1) ? polynomial : 0);
  return (value << shift) | rest;
}

const masks = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0,
  (x, y) => (x * y) % 2 + (x * y) % 3 === 0,
  (x, y) => ((x * y) % 2 + (x * y) % 3) % 2 === 0,
  (x, y) => ((x + y) % 2 + (x * y) % 3) % 2 === 0,
];

function format(matrix, mask) {
  const size = matrix.length;
  const bits = bch(8 | mask, 0x537, 10) ^ 0x5412;
  const bit = (i) => (bits >>> i) & 1;
  for (let i = 0; i < 15; i++) {
    if (i < 6) matrix[i][8] = bit(i);
    else if (i < 8) matrix[i + 1][8] = bit(i);
    else matrix[8][i === 8 ? 7 : 14 - i] = bit(i);
    if (i < 8) matrix[8][size - 1 - i] = bit(i);
    else matrix[size - 15 + i][8] = bit(i);
  }
  matrix[size - 8][8] = 1;
}

function functions(version) {
  const size = version * 4 + 17;
  const matrix = Array.from({ length: size }, () => Array(size).fill(null));
  for (let i = 0; i < size; i++) matrix[i][6] = matrix[6][i] = 1 - (i % 2);
  function pattern(cx, cy, radius, dark) {
    for (let y = -radius; y <= radius; y++) {
      for (let x = -radius; x <= radius; x++) {
        if (matrix[cy + y]?.[cx + x] !== undefined) {
          matrix[cy + y][cx + x] = Number(dark(Math.max(Math.abs(x), Math.abs(y))));
        }
      }
    }
  }
  const far = size - 4;
  for (const [x, y] of [[3, 3], [far, 3], [3, far]]) pattern(x, y, 4, (d) => d !== 2 && d !== 4);
  const positions = alignment[version - 1];
  const last = positions.at(-1);
  for (const y of positions) {
    for (const x of positions) {
      if ((x === 6 && (y === 6 || y === last)) || (x === last && y === 6)) continue;
      pattern(x, y, 2, (d) => d !== 1);
    }
  }
  format(matrix, 0);
  if (version >= 7) {
    const bits = bch(version, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const x = size - 11 + i % 3;
      const y = Math.floor(i / 3);
      matrix[y][x] = matrix[x][y] = (bits >>> i) & 1;
    }
  }
  return matrix;
}

function penalty(matrix) {
  const size = matrix.length;
  let score = 0;
  let dark = 0;
  function linePenalty(line) {
    let value = 0;
    let run = 1;
    for (let i = 1; i < size; i++) {
      run = line[i] === line[i - 1] ? run + 1 : 1;
      if (run >= 5) value += run === 5 ? 3 : 1;
    }
    const padded = "0000" + line.join("") + "0000";
    for (let i = 0; i + 11 <= padded.length; i++) {
      const pattern = padded.slice(i, i + 11);
      if (pattern === "00001011101" || pattern === "10111010000") value += 40;
    }
    return value;
  }
  for (let y = 0; y < size; y++) {
    score += linePenalty(matrix[y]) + linePenalty(matrix.map((row) => row[y]));
    for (let x = 0; x < size; x++) {
      const module = matrix[y][x];
      dark += module;
      if (x > 0 && y > 0 && module === matrix[y - 1][x] &&
          module === matrix[y][x - 1] && module === matrix[y - 1][x - 1]) score += 3;
    }
  }
  return score + Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
}

function encode(value) {
  const bytes = new TextEncoder().encode(value);
  const version = blockGroups.findIndex((groups, i) => bytes.length + (i < 9 ? 2 : 3) <= capacity(groups)) + 1;
  if (!version) throw new RangeError("Wallet engagement is too long for the QR code");
  const data = codewords(bytes, version, blockGroups[version - 1]);
  const base = functions(version);
  const size = base.length;
  const positions = [];
  let upward = true;
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right--;
    for (let i = 0; i < size; i++) {
      const y = upward ? size - 1 - i : i;
      for (const x of [right, right - 1]) if (base[y][x] === null) positions.push([x, y]);
    }
    upward = !upward;
  }
  let best;
  let lowest = Infinity;
  for (const [mask, applies] of masks.entries()) {
    const matrix = base.map((row) => row.slice());
    for (const [i, [x, y]] of positions.entries()) {
      const bit = ((data[i >>> 3] ?? 0) >>> (7 - i % 8)) & 1;
      matrix[y][x] = bit ^ Number(applies(x, y));
    }
    format(matrix, mask);
    const score = penalty(matrix);
    if (score < lowest) {
      best = matrix;
      lowest = score;
    }
  }
  return best;
}

export function walletQrSvg(engagement, label) {
  const matrix = encode(engagement);
  const size = matrix.length + 8;
  const modules = [];
  for (const [y, row] of matrix.entries()) {
    for (const [x, dark] of row.entries()) if (dark) modules.push(`M${x + 4} ${y + 4}h1v1h-1z`);
  }
  const accessibleLabel = label
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
  return `<svg class="wallet-qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="220" height="220" shape-rendering="crispEdges" role="img" aria-label="${accessibleLabel}"><rect width="${size}" height="${size}" fill="#fff"/><path fill="#151515" d="${modules.join("")}"/></svg>`;
}

const membership = "RP-SYN-DEMO-MEMBERSHIP-A";
const age = "RP-SYN-DEMO-MEMBERSHIP-B";
const mdl = "RP-SYN-CAR-RENTAL-MDL";
const ehic = "RP-SYN-EU-HEALTH-EHIC";
const useCases = {
  "RP-SYN-EGOV-LOGIN": "pid",
  [age]: "age",
  [membership]: "membership",
  [mdl]: "mdl",
  [ehic]: "ehic",
};
const allowedClaimsByUseCase = {
  pid: new Set(["family_name", "given_name", "personal_administrative_number"]),
  age: new Set(["age_over_18"]),
  membership: new Set(["given_name", "member"]),
  mdl: new Set(["driving_privileges", "document_number", "expiry_date"]),
  ehic: new Set(["personal_administrative_number", "document_number", "authentic_source", "ending_date"]),
};
const nonSuccessStates = new Set(["INVALID", "INDETERMINATE", "UNSUPPORTED", "EXPIRED", "RP_REVOKED"]);

export function validateResultForRequest(value, request) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (value.requestId !== undefined && (typeof value.requestId !== "string" || value.requestId !== request.requestId)) return false;
  const key = useCases[request.useCaseId];
  const allowedClaims = allowedClaimsByUseCase[key];
  if (!allowedClaims) return false;
  if (value.age_at_least_18 !== undefined) {
    const f = value.findings;
    return typeof value.requestId === "string" && value.requestId.length > 0 && value.requestId === request.requestId &&
      key === "age" && value.state === "INDETERMINATE" && value.age_at_least_18 === true && value.claims === undefined &&
      value.profile_id === "bg.openwallet.zkp.age-over-18.mdoc" && value.profile_version === 1 &&
      Boolean(f && typeof f === "object" && !Array.isArray(f) &&
        Object.keys(f).length === 4 &&
        f.proof_cryptography === "VALID" && f.holder_binding === "EXPERIMENTAL_NOT_APPROVED" &&
        f.status === "NOT_EVALUATED_SYNTHETIC_ONLY" && f.overall === "NON_PRODUCTION");
  }
  if (value.findings !== undefined) return false;
  if (value.state !== "VALID") {
    if (!nonSuccessStates.has(value.state)) return false;
    return value.claims === undefined ||
      (typeof value.claims === "object" && value.claims !== null && !Array.isArray(value.claims) &&
        Object.keys(value.claims).length === 0);
  }
  if (key === "age") return false;
  if (typeof value.requestId !== "string" || value.requestId.length === 0 || value.requestId !== request.requestId) return false;
  if (!value.claims || typeof value.claims !== "object" || Array.isArray(value.claims)) return false;
  const entries = Object.entries(value.claims);
  if (entries.length !== allowedClaims.size) return false;
  for (const [claimKey, claimValue] of entries) {
    if (!allowedClaims.has(claimKey)) return false;
    if (claimKey === "age_over_18" || claimKey === "member") {
      if (claimValue !== true) return false;
    } else if (typeof claimValue !== "string" || claimValue.length === 0 || claimValue.length > 256) {
      return false;
    }
  }
  return true;
}

export function validateImmediateCreationResult(value, useCaseId) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (value.state === "VALID" || value.age_at_least_18 !== undefined) return false;
  return validateResultForRequest(value, { requestId: value.requestId, useCaseId });
}

// Only the static page initializes the browser controller. The legacy renderer imports the QR encoder.
if (typeof document !== "undefined") await initializePortal();

async function initializePortal() {
  const copy = {
    bg: {
      skip: "Към съдържанието", brand: "Български цифров портфейл", language: "Език", title: "Проверка с портфейл", choose: "Изберете проверка", useCase: "Вид проверка",
      stepChoose: "1. Избор", stepWallet: "2. Портфейл", stepResult: "3. Резултат",
      pid: "Вход с данни за самоличност", age: "Доказателство за навършени 18 години", membership: "Членство чрез браузър и посредник",
      mdl: "Наем на автомобил (Шофьорска книжка)", ehic: "Здравно обслужване в ЕС (Европейска здравна карта)",
      membershipSite: "Към сайта за проверка на членство",
      membershipNote: "Тази проверка се стартира от сайта на услугата за членство.",
      start: "Продължи с портфейл", waiting: "Изчакваме портфейла",
      decline: "Избери вариант без портфейл", assisted: "Достъпна алтернатива",
      assistedHelp: "Можете да продължите без портфейл и без да предоставяте лични данни.",
      completeAssisted: "Продължи без портфейл", assistedDone: "Завършихте алтернативата.", back: "Назад",
      purpose: "Цел", controller: "Деклариран администратор", recipient: "Услуга, която ще получи данните",
      intermediary: "Посредник", intermediaryName: "Електронна услуга за вход (посредник)", attributes: "Поискани данни",
      basis: "Законово основание за електронна идентификация", basisText: "За тази тестова услуга не е декларирано законово основание.",
      retention: "Срок за изтриване", retentionText: "Резултатът се предоставя веднъж и се изтрива до 15 минути без резервно копие.",
      scan: "Сканирайте QR кода с портфейла на телефона си или използвайте „Отвори в портфейла“, ако портфейлът е на това устройство.",
      qr: "QR код за отваряне на заявката в портфейла",
      retry: "Провери отново", tryAgain: "Опитай отново", copy: "Копирай", copied: "Копирано",
      loadingStart: "Създаване на заявка…", loadingAssisted: "Отваряне на алтернативата…", loadingCancel: "Отменяне на заявката…",
      pollingError: "Връзката прекъсна. Заявката остава активна до посочения час.",
      expires: "Заявката изтича в", open: "Отвори в портфейла", openBrowser: "Избери удостоверения в браузъра",
      browserCancelled: "Изборът в браузъра беше отменен. Можете да опитате отново, докато заявката е активна.",
      payload: "Данни за QR код", cancel: "Отмени заявката", cancelled: "Заявката е отменена.", result: "Резултат", state: "Състояние",
      reason: "Подробности", unconfirmed: "Непотвърдено",
      validResult: "Проверката е успешна. Можете да прегледате резултата по-долу.",
      unavailable: "Връзката прекъсна. Опитайте отново.", browserUnavailable: "Браузърът не поддържа представяне на цифрови удостоверения.",
      terminal: "Заявката приключи. Създайте нова за повторна проверка.",
      PENDING: "Изчаква отговор", VALID: "Валидна", INVALID: "Невалидна", INDETERMINATE: "Резултатът не може да бъде потвърден",
      UNSUPPORTED: "Проверката не се поддържа", EXPIRED: "Срокът на заявката изтече", RP_REVOKED: "Регистрацията на проверителя е оттеглена",
      age_at_least_18: "Навършени 18 години", age_over_18: "Навършени 18 години",
      STATUS_UNKNOWN: "Статусът на удостоверението не е потвърден.",
      proof_cryptography: "Криптографско доказателство", holder_binding: "Обвързване с притежателя",
      status: "Проверка на статуса", overall: "Обща оценка", family_name: "Фамилно име", given_name: "Собствено име",
      personal_administrative_number: "ЕГН / ЛНЧ", member: "Членство",
      driving_privileges: "Категории за управление", document_number: "Номер на документа",
      expiry_date: "Валиден до", authentic_source: "Осигурителна институция", ending_date: "Срок на валидност",
      yes: "Да", no: "Не",
      EXPERIMENTAL_NOT_APPROVED: "Експериментално, без одобрение",
      NOT_EVALUATED_SYNTHETIC_ONLY: "Статусът не се проверява в тестовата среда", NON_PRODUCTION: "Само за тестова среда",
    },
    en: {
      skip: "Skip to content", brand: "BG Open Wallet", language: "Language", title: "Verify with a wallet", choose: "Choose a verification", useCase: "Verification type",
      stepChoose: "1. Choose", stepWallet: "2. Wallet", stepResult: "3. Result",
      pid: "Sign in with identity details", age: "Proof of age: 18 or older", membership: "Browser membership via an intermediary",
      mdl: "Car rental (Driving licence)", ehic: "EU healthcare coverage (European Health Card)",
      membershipSite: "Go to the membership verification site",
      membershipNote: "This verification must be started from the membership service site.",
      start: "Continue with wallet", waiting: "Waiting for the wallet",
      decline: "Choose an option without a wallet", assisted: "Accessible alternative",
      assistedHelp: "You can continue without a wallet and without sharing personal data.",
      completeAssisted: "Continue without a wallet", assistedDone: "You completed the alternative.", back: "Back",
      purpose: "Purpose", controller: "Declared controller", recipient: "Service receiving your data",
      intermediary: "Intermediary", intermediaryName: "e-Government Sign-In Service (intermediary)", attributes: "Requested information",
      basis: "Statutory basis for electronic identification", basisText: "No statutory basis is declared for this test service.",
      retention: "Deletion deadline", retentionText: "Delivered once and deleted within 15 minutes with no backup.",
      scan: "Scan the QR code with the wallet on your phone, or use “Open in wallet” if your wallet is on this device.",
      qr: "QR code for opening this request in a wallet",
      retry: "Check again", tryAgain: "Try again", copy: "Copy", copied: "Copied",
      loadingStart: "Creating request…", loadingAssisted: "Opening alternative…", loadingCancel: "Cancelling request…",
      pollingError: "The connection was interrupted. The request is active until the indicated time.",
      expires: "The request expires at", open: "Open in wallet", openBrowser: "Choose credentials in the browser",
      browserCancelled: "Browser selection was cancelled. You can try again while the request is active.",
      payload: "QR payload", cancel: "Cancel request", cancelled: "Request cancelled.", result: "Result", state: "Status",
      reason: "Details", unconfirmed: "Unconfirmed",
      validResult: "Verification succeeded. You can review the result below.",
      unavailable: "The connection was interrupted. Try again.", browserUnavailable: "This browser does not support digital credential presentation.",
      terminal: "The request has ended. Create a new request to check again.",
      PENDING: "Awaiting a response", VALID: "Valid", INVALID: "Invalid", INDETERMINATE: "The result could not be confirmed",
      UNSUPPORTED: "Verification unavailable", EXPIRED: "The request expired", RP_REVOKED: "Verifier registration revoked",
      age_at_least_18: "18 or older", age_over_18: "18 or older",
      STATUS_UNKNOWN: "Credential status could not be confirmed.",
      proof_cryptography: "Proof cryptography", holder_binding: "Holder binding",
      status: "Status evaluation", overall: "Overall assessment", family_name: "Family name", given_name: "Given name",
      personal_administrative_number: "Personal ID number", member: "Membership",
      driving_privileges: "Driving categories", document_number: "Document number",
      expiry_date: "Expiry date", authentic_source: "Competent institution", ending_date: "Valid until",
      yes: "Yes", no: "No",
      EXPERIMENTAL_NOT_APPROVED: "Experimental, unapproved",
      NOT_EVALUATED_SYNTHETIC_ONLY: "Status not evaluated in the test environment", NON_PRODUCTION: "Test environment only",
    },
  };

  const findingCodeLabels = {
    bg: {
      NONCE_MISMATCH: "Еднократният код (nonce) не съвпада със заявката.",
      AUDIENCE_MISMATCH: "Представянето е насочено към друг получател.",
      REPLAYED: "Отговорът вече е използван.",
      SIGNATURE_FAILED: "Подписът на удостоверението е невалиден.",
      SIGNATURE_INVALID: "Подписът на удостоверението е невалиден.",
      CHAIN_FAILED: "Веригата на доверие не може да бъде проверена.",
      CHAIN_INVALID: "Веригата на доверие е невалидна.",
      BINDING_FAILED: "Обвързването с притежателя е неуспешно.",
      BINDING_INVALID: "Обвързването с притежателя е невалидно.",
      DEVICE_KEY_BINDING: "Обвързването с ключа на устройството е невалидно.",
      REVOKED: "Удостоверението е отнето.",
      STATUS_SUSPENDED: "Удостоверението е временно спряно.",
      STATUS_INVALID: "Статусът на удостоверението е невалиден.",
      STATUS_UNKNOWN: "Статусът на удостоверението не е потвърден.",
      EXPIRED: "Срокът на валидност е изтекъл.",
      NOT_YET_VALID: "Удостоверението все още не е валидно.",
      TIME_INVALID: "Времевите данни на удостоверението са невалидни.",
      TIME_UNCERTAIN: "Валидността във времето не може да бъде потвърдена.",
      TRUST_UNKNOWN: "Издателят не може да бъде потвърден като доверен.",
      DEPENDENCY_FAILURE: "Зависима услуга за проверка е временно недостъпна.",
      PSP_OUTAGE: "Услугата на доставчика на платежни услуги е временно недостъпна.",
      STALE: "Данните за проверка са остарели.",
      POLICY_INVALID: "Представянето не отговаря на политиката за проверка.",
      SYNTAX_INVALID: "Форматът на представянето е невалиден.",
      DISCLOSURE_DIGEST: "Разкритите данни не съвпадат с подписания отпечатък.",
      SD_HASH: "Отпечатъкът на представянето е невалиден.",
      WRONG_FORMAT: "Форматът на удостоверението не се поддържа.",
      WRONG_PROFILE: "Профилът на удостоверението не съответства на заявката.",
      UNSUPPORTED_FORMAT: "Форматът не се поддържа.",
      UNSUPPORTED_PROFILE: "Профилът не се поддържа.",
      UNSUPPORTED_CHANNEL: "Каналът за проверка не се поддържа.",
      UNSUPPORTED_ZKP: "Анонимната проверка за възраст не се поддържа.",
      UNSUPPORTED_REPRESENTATION: "Представянето не се поддържа.",
      UNSUPPORTED_PAYMENT_SCA: "Платежното потвърждение не се поддържа.",
    },
    en: {
      NONCE_MISMATCH: "The response nonce does not match the request.",
      AUDIENCE_MISMATCH: "The presentation was issued for a different recipient.",
      REPLAYED: "This response has already been used.",
      SIGNATURE_FAILED: "The credential signature is invalid.",
      SIGNATURE_INVALID: "The credential signature is invalid.",
      CHAIN_FAILED: "The trust chain could not be verified.",
      CHAIN_INVALID: "The trust chain is invalid.",
      BINDING_FAILED: "Holder binding verification failed.",
      BINDING_INVALID: "Holder binding is invalid.",
      DEVICE_KEY_BINDING: "Device key binding is invalid.",
      REVOKED: "The credential has been revoked.",
      STATUS_SUSPENDED: "The credential is suspended.",
      STATUS_INVALID: "Credential status is invalid.",
      STATUS_UNKNOWN: "Credential status could not be confirmed.",
      EXPIRED: "The credential has expired.",
      NOT_YET_VALID: "The credential is not yet valid.",
      TIME_INVALID: "Credential validity period is invalid.",
      TIME_UNCERTAIN: "Credential validity time could not be confirmed.",
      TRUST_UNKNOWN: "The issuer trust status could not be confirmed.",
      DEPENDENCY_FAILURE: "A verification dependency is temporarily unavailable.",
      PSP_OUTAGE: "The payment service provider is temporarily unavailable.",
      STALE: "Verification status data is stale.",
      POLICY_INVALID: "The presentation does not satisfy the verification policy.",
      SYNTAX_INVALID: "The presentation syntax is invalid.",
      DISCLOSURE_DIGEST: "The disclosed claims do not match the signed digest.",
      SD_HASH: "The presentation digest is invalid.",
      WRONG_FORMAT: "The credential format is not supported.",
      WRONG_PROFILE: "The credential profile does not match the request.",
      UNSUPPORTED_FORMAT: "This format is not supported.",
      UNSUPPORTED_PROFILE: "This profile is not supported.",
      UNSUPPORTED_CHANNEL: "This verification channel is not supported.",
      UNSUPPORTED_ZKP: "Anonymous age verification is not supported.",
      UNSUPPORTED_REPRESENTATION: "This representation is not supported.",
      UNSUPPORTED_PAYMENT_SCA: "Payment authentication is not supported.",
    },
  };
  const informationalFindingCodes = new Set(["VALIDATED", "COMBINED_VALIDATED", "SCA_AUTHENTICATED"]);

  const disclosure = {
    bg: {
      pid: ["Електронна услуга за вход", "Вход в електронната услуга.", "Администратор на услугата за вход", "Електронна услуга за вход", "Фамилно име, собствено име и ЕГН / ЛНЧ"],
      age: ["Доказателство за навършени 18 години", "Проверка само дали лицето е навършило 18 години.", "Услуга за членство Б", "Услуга за членство Б", "Навършени 18 години"],
      membership: ["Проверка на членство през браузъра", "Проверка на членството чрез собствено име и потвърждение за членство.", "Услуга за членство А", "Услуга за членство А", "Собствено име и потвърждение за членство"],
      mdl: ["Наем на автомобил (Шофьорска книжка)", "Проверка на правоспособност за управление на автомобил (категория B).", "Примерна компания за отдаване на автомобили", "Примерна компания за отдаване на автомобили", "Категории за управление, номер на книжката и срок на валидност"],
      ehic: ["Здравно обслужване в ЕС (Европейска здравна карта)", "Потвърждение на здравноосигурителни права при спешна медицинска помощ в ЕС.", "Примерно лечебно заведение в ЕС", "Примерно лечебно заведение в ЕС", "Номер на здравната карта, осигурителна институция, ЕГН / ЛНЧ и срок на валидност"],
    },
    en: {
      pid: ["e-Government Sign-In Service", "Sign in to the e-government service.", "Sign-in service controller", "e-Government Sign-In Service", "Family name, given name and personal administrative number"],
      age: ["Proof of age: 18 or older", "Verify only whether the person is 18 or older.", "Membership service B", "Membership service B", "18 or older"],
      membership: ["Browser membership verification", "Verify membership using the person's given name and membership status.", "Membership service A", "Membership service A", "Given name and confirmation of membership"],
      mdl: ["Car rental (Driving licence)", "Verify driving licence categories and validity for vehicle rental.", "Sample Car Rental Service", "Sample Car Rental Service", "Driving categories, licence number, and expiry date"],
      ehic: ["EU healthcare coverage (European Health Card)", "Confirm European Health Insurance Card coverage for emergency care.", "Sample EU Healthcare Provider", "Sample EU Healthcare Provider", "Health card number, competent institution, personal identifier, and expiry date"],
    },
  };

  const membershipOrigin = "https://membership.rp.bg-open-wallet.test";
  const intermediary = "https://egov-login.rp.bg-open-wallet.test";
  const terminalErrors = new Set([
    "RESULT_ALREADY_DELIVERED", "REQUEST_TERMINAL", "REQUEST_NOT_FOUND", "SESSION_REJECTED",
    "RESPONSE_ENCRYPTION_INVALID", "BROWSER_ORIGIN_MISMATCH",
  ]);
  const protocol = "openid4vp-v1-signed";
  const requestPath = "/api/portal/requests";
  const FETCH_TIMEOUT_MS = 15_000;
  const $ = (id) => document.getElementById(id);

  let locale = new URLSearchParams(location.search).get("lang") === "en" ? "en" : "bg";
  let csrf;
  let active;
  let result;
  let notice;
  let noticeTone;
  let failure;
  let busy = false;
  let pollTimer;
  let expiryTimer;
  let resultTimer;
  let copyTimer;
  let payloadCopied = false;
  let resultDeadline = 0;
  let assisted;
  let ready = false;
  let canUseAlternative = false;
  let pageActive = true;
  let pageController = new AbortController();

  function translate() {
    const language = copy[locale];
    document.documentElement.lang = locale;
    document.title = language.title;
    $("language-nav").setAttribute("aria-label", language.language);
    $("language").lang = locale === "bg" ? "en" : "bg";
    $("language").textContent = locale === "bg" ? "English" : "Български";
    document.querySelectorAll("[data-copy]").forEach((node) => { node.textContent = language[node.dataset.copy]; });
    $("copy-payload").textContent = language[payloadCopied ? "copied" : "copy"];
    applyMessage();
    if (active) $("deadline").textContent = new Date(active.expiresAt).toLocaleTimeString(locale);
    $("wallet-qr").querySelector("svg")?.setAttribute("aria-label", language.qr);
    if (result) showResult(result);
    showControls();
  }

  function showControls() {
    const selected = $("use-case").value;
    const otherOrigin = selected === membership && location.origin !== membershipOrigin;
    const kind = useCases[selected] ?? "pid";
    const fields = ["service-name", "purpose", "controller", "recipient", "attributes"];
    fields.forEach((id, index) => { $(id).textContent = disclosure[locale][kind][index]; });
    $("basis").textContent = copy[locale].basisText;
    $("retention").textContent = copy[locale].retentionText;
    $("recipient").dataset.rp = {
      pid: "rp-syn-egov-login", age: "rp-syn-demo-membership-b", membership: "rp-syn-demo-membership-a",
      mdl: "rp-syn-car-rental-mdl", ehic: "rp-syn-eu-health-ehic",
    }[kind];
    $("intermediary-label").hidden = $("intermediary").hidden = selected !== membership;
    $("intermediary").textContent = copy[locale].intermediaryName;
    const disclosurePanel = $("disclosure");
    disclosurePanel.hidden = !selected;
    const disclosureParent = assisted ? $("assisted") : $("request");
    if (disclosurePanel.parentElement !== disclosureParent) {
      if (assisted) $("assisted-heading").after(disclosurePanel);
      else $("membership-note").before(disclosurePanel);
    }
    $("membership-note").hidden = !otherOrigin;
    $("membership-site").hidden = !otherOrigin;
    $("membership-site").href = membershipOrigin + "/?lang=" + locale + "#membership";
    $("start").hidden = otherOrigin;
    $("request-panel").hidden = Boolean(active || assisted);
    $("start").disabled = !ready || !selected || busy || Boolean(active || assisted);
    $("decline").hidden = ready && !canUseAlternative;
    $("decline").disabled = $("start").disabled;
    $("use-case").disabled = $("start").disabled;
    const progress = $("progress-steps");
    if (progress) progress.hidden = Boolean(assisted);
    const step = result ? 3 : active ? 2 : 1;
    for (let i = 1; i <= 3; i++) {
      const node = $("step-" + i);
      if (!node) continue;
      const isTerminalStep = i === 3 && Boolean(result);
      node.classList.toggle("active", i === step && !isTerminalStep);
      node.classList.toggle("done", (i < step && (i !== 2 || !result || result.state === "VALID")) ||
        (isTerminalStep && result.state === "VALID"));
      node.classList.toggle("failed", isTerminalStep && result.state !== "VALID");
    }
  }

  function applyMessage() {
    const statusNode = $("status");
    statusNode.textContent = copy[locale][notice] ?? "";
    if (notice && noticeTone) statusNode.dataset.tone = noticeTone;
    else delete statusNode.dataset.tone;
    $("error").textContent = copy[locale][failure] ?? "";
  }

  function setMessage(status, error, tone) {
    notice = status;
    noticeTone = tone;
    failure = error;
    applyMessage();
  }

  function showOutcomeMessage(value) {
    if (!value) return;
    if (value.state === "VALID") setMessage("validResult", undefined, "ok");
    else if (value.state === "INDETERMINATE" || value.state === "UNSUPPORTED") setMessage(value.state, undefined, "warn");
    else setMessage(undefined, value.state);
  }

  async function api(path, method, body, signal) {
    const headers = {};
    if (csrf) headers["X-CSRF-Token"] = csrf;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const signals = [pageController.signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)];
    if (signal) signals.push(signal);
    const response = await fetch(path, {
      method, headers, signal: AbortSignal.any(signals), credentials: "same-origin", redirect: "error", cache: "no-store",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (response.status === 204) {
      void response.body?.cancel().catch(() => {});
      return;
    }
    const reply = JSON.parse(await readBoundedText(response, 65536));
    if (response.ok || reply.state) return reply;
    throw new Error(reply.error);
  }

  function formatFindingCodes(codes) {
    if (!Array.isArray(codes) || codes.length === 0) return "";
    const map = findingCodeLabels[locale];
    const items = [];
    for (const code of codes) {
      if (informationalFindingCodes.has(code) || code === "STATUS_UNKNOWN") continue;
      const text = Object.hasOwn(map, code) ? map[code] : copy[locale].unconfirmed;
      if (!items.includes(text)) items.push(text);
    }
    return items.join(" ");
  }

  function showResult(value) {
    const labels = copy[locale];
    const rows = { state: value.state };
    for (const [key, detail] of Object.entries({ ...value.findings, ...value.claims })) {
      if (key !== "state") rows[key] = detail;
    }
    if (value.age_at_least_18 === true) rows.age_at_least_18 = true;
    if (value.findingCodes?.includes("STATUS_UNKNOWN")) rows.status = "STATUS_UNKNOWN";
    const formattedReasons = value.state !== "VALID" ? formatFindingCodes(value.findingCodes) : "";
    if (formattedReasons) rows.reason = formattedReasons;
    $("findings").replaceChildren();
    for (const [key, detail] of Object.entries(rows)) {
      const term = document.createElement("dt");
      const definition = document.createElement("dd");
      if (!Object.hasOwn(labels, key)) continue;
      term.textContent = labels[key];
      const isClaim = value.claims && Object.hasOwn(value.claims, key);
      let display;
      if (key === "reason") display = detail;
      else if (typeof detail === "boolean") display = labels[detail ? "yes" : "no"];
      else if (isClaim) display = detail;
      else if (Object.hasOwn(labels, detail)) display = labels[detail];
      else if (Object.hasOwn(findingCodeLabels[locale], detail)) display = findingCodeLabels[locale][detail];
      else display = labels.unconfirmed;
      definition.textContent = display;
      term.dataset.field = key;
      if (key !== "reason" && (!isClaim || typeof detail === "boolean")) definition.dataset.value = detail;
      $("findings").append(term, definition);
    }
    $("result").dataset.state = value.state;
    $("result").hidden = false;
  }

  function resetCopyState() {
    clearTimeout(copyTimer);
    payloadCopied = false;
    $("copy-payload").textContent = copy[locale].copy;
  }

  function finish(value) {
    clearTimeout(pollTimer);
    clearTimeout(expiryTimer);
    clearTimeout(resultTimer);
    resetCopyState();
    resultDeadline = 0;
    active?.controller.abort();
    active = undefined;
    $("wallet-qr").replaceChildren();
    $("scan").hidden = true;
    $("retry").hidden = true;
    $("wallet").removeAttribute("href");
    $("wallet").hidden = true;
    $("wallet-payload").hidden = true;
    $("wallet-payload").open = false;
    $("payload").textContent = "";
    $("browser").hidden = true;
    $("engagement").hidden = true;
    result = value;
    $("result").hidden = !value;
    if (!value) delete $("result").dataset.state;
    if (value) {
      showResult(value);
      resultDeadline = Date.now() + 15 * 60 * 1000;
      resultTimer = setTimeout(() => {
        finish();
        setMessage("terminal");
      }, 15 * 60 * 1000);
    } else {
      $("findings").replaceChildren();
    }
    showControls();
  }

  function expire() {
    finish({ state: "EXPIRED" });
    showOutcomeMessage({ state: "EXPIRED" });
    $("result-heading").focus();
  }

  async function poll(request) {
    if (active !== request || request.cancelling || request.polling) return;
    if (Date.now() >= Date.parse(request.expiresAt)) return expire();
    request.polling = true;
    $("retry").hidden = true;
    try {
      const value = await api(requestPath + "/" + request.requestId, "GET", undefined, request.controller.signal);
      if (active !== request || request.cancelling) return;
      if (value.state === "PENDING") {
        setMessage("PENDING");
        pollTimer = setTimeout(() => poll(request), 1200);
        return;
      }
      if (!validateResultForRequest(value, request)) {
        finish();
        setMessage(undefined, "unavailable");
        return;
      }
      finish(value);
      showOutcomeMessage(value);
      $("result-heading").focus();
    } catch (error) {
      if (active !== request || request.cancelling) return;
      if (terminalErrors.has(error.message)) {
        finish();
        setMessage(undefined, "terminal");
      } else {
        $("retry").hidden = false;
        setMessage("PENDING", "pollingError");
      }
    } finally {
      request.polling = false;
    }
  }

  async function readBoundedText(response, limit) {
    if (!response.body) {
      const text = await response.text();
      if (text.length > limit) throw new Error("unavailable");
      return text;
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
        if (bytes > limit) throw new Error("unavailable");
        text += decoder.decode(value, { stream: true });
      }
      return text + decoder.decode();
    } catch (error) {
      void reader.cancel().catch(() => {});
      throw error;
    } finally {
      reader.releaseLock();
    }
  }

  async function signedRequest(request, remaining) {
    const expected = intermediary + "/oid4vp/request/" + request.requestId;
    if (request.engagement !== expected || !Number.isFinite(remaining) || remaining <= 0) throw new Error("unavailable");
    const signal = AbortSignal.any([request.controller.signal, AbortSignal.timeout(Math.ceil(remaining))]);
    const response = await fetch(expected, {
      credentials: "omit", cache: "no-store", redirect: "error", signal,
    });
    const length = Number(response.headers.get("content-length"));
    if (!response.ok || response.headers.get("content-type") !== "application/oauth-authz-req+jwt" ||
        !Number.isSafeInteger(length) || length < 1 || length > 65536) {
      void response.body?.cancel().catch(() => {});
      throw new Error("unavailable");
    }
    const jar = await readBoundedText(response, 65536);
    if (jar.length !== length || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jar)) throw new Error("unavailable");
    return jar;
  }

  async function cancel(request, status = "cancelled") {
    if (active !== request || request.cancelling) return;
    request.cancelling = true;
    request.controller.abort();
    $("cancel").disabled = true;
    setMessage("loadingCancel");
    try {
      const value = await api(requestPath + "/" + request.requestId + "/cancel", "POST");
      if (active !== request) return;
      if (value && !validateResultForRequest(value, request)) {
        finish();
        setMessage(undefined, "unavailable");
        $("start").focus();
        return;
      }
      finish(value);
      if (value) showOutcomeMessage(value);
      else setMessage(status);
      $(value ? "result-heading" : "start").focus();
    } catch (error) {
      if (active !== request) return;
      if (terminalErrors.has(error.message)) {
        finish();
        setMessage(undefined, "terminal");
        $("start").focus();
      } else if (!$("engagement").hidden) {
        request.cancelling = false;
        request.controller = new AbortController();
        $("retry").hidden = false;
        setMessage("PENDING", "pollingError");
      } else {
        finish();
        setMessage(undefined, "unavailable");
        $("start").focus();
      }
    } finally {
      $("cancel").disabled = false;
    }
  }

  $("request").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!pageActive || busy || active || assisted) return;
    finish();
    setMessage();
    const useCaseId = $("use-case").value;
    if (useCaseId === membership && (!globalThis.DigitalCredential || !navigator.credentials?.get)) {
      setMessage(undefined, "browserUnavailable");
      return;
    }
    busy = true;
    showControls();
    setMessage("loadingStart");
    try {
      ({ csrfToken: csrf } = await api("/auth/portal/session", "POST"));
      if (!pageActive) return;
      const value = await api(requestPath, "POST", { useCaseId });
      if (!pageActive) return;
      if (value.state !== "PENDING") {
        if (!validateImmediateCreationResult(value, useCaseId)) {
          throw new Error("unavailable");
        }
        finish(value);
        showOutcomeMessage(value);
        $("result-heading").focus();
        return;
      }
      const expiresAtMs = Date.parse(value.expiresAt);
      if (typeof value.requestId !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.requestId) || !Number.isFinite(expiresAtMs)) {
        throw new Error("unavailable");
      }
      const request = { ...value, useCaseId, controller: new AbortController() };
      active = request;
      const remaining = expiresAtMs - Date.now();
      if (remaining <= 0) {
        expire();
        return;
      }
      expiryTimer = setTimeout(expire, remaining);
      if (value.channel === "BROWSER_INTERMEDIARY") {
        request.jar = await signedRequest(request, remaining);
        if (!pageActive || active !== request) return;
        $("browser").hidden = false;
        $("browser").disabled = false;
      } else {
        const target = new URL(value.engagement);
        if (target.protocol !== "openid4vp:") throw new Error("unavailable");
        const svg = new DOMParser().parseFromString(walletQrSvg(value.engagement, copy[locale].qr), "image/svg+xml");
        $("wallet-qr").replaceChildren(svg.documentElement);
        $("scan").hidden = false;
        $("wallet").href = value.engagement;
        $("wallet").hidden = false;
        $("payload").textContent = value.engagement;
        $("wallet-payload").hidden = false;
      }
      $("deadline").dateTime = request.expiresAt;
      $("deadline").textContent = new Date(expiresAtMs).toLocaleTimeString(locale);
      $("engagement").hidden = false;
      setMessage("PENDING");
      (value.channel === "BROWSER_INTERMEDIARY" ? $("browser") : $("wallet")).focus();
      pollTimer = setTimeout(() => poll(request), 1200);
    } catch {
      if (!pageActive) return;
      const pending = active;
      busy = false;
      if (pending) {
        await cancel(pending, "terminal");
      } else {
        showControls();
        setMessage(undefined, "unavailable");
        $("start").focus();
      }
    } finally {
      busy = false;
      showControls();
    }
  });

  $("browser").addEventListener("click", async () => {
    const request = active;
    if (!request?.jar || request.cancelling) return;
    $("browser").disabled = true;
    try {
      const remaining = Date.parse(request.expiresAt) - Date.now();
      if (location.origin !== membershipOrigin || !Number.isFinite(remaining) || remaining <= 0) throw new Error();
      const signal = AbortSignal.any([request.controller.signal, AbortSignal.timeout(remaining)]);
      const credential = await navigator.credentials.get({
        digital: { requests: [{ protocol, data: { request: request.jar } }] }, mediation: "required", signal,
      });
      const compact = credential?.data?.response;
      if (credential?.protocol !== protocol || Object.keys(credential.data).length !== 1 || typeof compact !== "string" ||
          compact.length > 65527 || !/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(compact)) throw new Error();
      const response = await fetch(intermediary + "/oid4vp/browser-response/" + request.requestId, {
        method: "POST", body: new URLSearchParams({ response: compact }),
        redirect: "error", credentials: "omit", cache: "no-store", signal,
      });
      void response.body?.cancel().catch(() => {});
      if (!response.ok) throw new Error();
    } catch (error) {
      if (active !== request || request.cancelling) return;
      if (error?.name === "AbortError" || error?.name === "NotAllowedError") {
        if (Date.now() < Date.parse(request.expiresAt)) {
          $("browser").disabled = false;
          setMessage("browserCancelled");
          $("browser").focus();
        }
        return;
      }
      await cancel(request, "terminal");
    }
  });

  $("retry").addEventListener("click", () => { if (active) void poll(active); });
  $("copy-payload").addEventListener("click", async () => {
    const value = $("payload").textContent;
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      payloadCopied = true;
      $("copy-payload").textContent = copy[locale].copied;
      clearTimeout(copyTimer);
      copyTimer = setTimeout(resetCopyState, 2000);
    } catch {
      // Clipboard API unavailable; payload text remains selectable in #payload.
    }
  });

  function closeAlternative() {
    assisted = undefined;
    $("assisted").hidden = true;
    setMessage();
    showControls();
    $("decline").focus();
  }

  $("decline").addEventListener("click", async () => {
    if (!pageActive || busy || active || assisted) return;
    busy = true;
    finish();
    setMessage("loadingAssisted");
    showControls();
    try {
      ({ csrfToken: csrf } = await api("/auth/portal/session", "POST"));
      if (!pageActive) return;
      const alternative = await api("/api/portal/assisted/start", "POST", { useCaseId: $("use-case").value });
      if (!pageActive) return;
      assisted = alternative;
      $("assisted").hidden = false;
      setMessage();
      $("complete-assisted").focus();
    } catch {
      if (!pageActive) return;
      setMessage(undefined, "unavailable");
    } finally {
      busy = false;
      showControls();
    }
  });

  $("leave-assisted").addEventListener("click", closeAlternative);
  $("complete-assisted").addEventListener("click", async (event) => {
    const current = assisted;
    if (!pageActive || !current) return;
    const button = event.currentTarget;
    button.disabled = true;
    $("leave-assisted").disabled = true;
    try {
      await api("/api/portal/assisted/complete", "POST", { reference: current.reference });
      if (!pageActive || assisted !== current) return;
      closeAlternative();
      setMessage("assistedDone", undefined, "ok");
    } catch (error) {
      if (!pageActive) return;
      if (error?.message === "ASSISTED_REFERENCE_GONE") {
        closeAlternative();
        setMessage(undefined, "EXPIRED");
      } else {
        setMessage(undefined, "unavailable");
      }
    } finally {
      button.disabled = false;
      $("leave-assisted").disabled = false;
    }
  });

  $("cancel").addEventListener("click", () => { if (active) void cancel(active); });
  $("language").addEventListener("click", () => {
    locale = locale === "bg" ? "en" : "bg";
    const nextUrl = new URL(location.href);
    nextUrl.searchParams.set("lang", locale);
    history.replaceState(history.state, "", nextUrl.pathname + nextUrl.search + nextUrl.hash);
    translate();
  });
  $("use-case").addEventListener("change", () => {
    if (result) finish();
    else showControls();
    setMessage();
  });
  document.addEventListener("visibilitychange", () => {
    if (result && resultDeadline > 0 && Date.now() >= resultDeadline) {
      finish();
      setMessage("terminal");
    }
  });
  window.addEventListener("pageshow", () => {
    pageActive = true;
    if (pageController.signal.aborted) pageController = new AbortController();
  });
  window.addEventListener("pagehide", () => {
    pageActive = false;
    pageController.abort();
    assisted = undefined;
    finish();
    $("assisted").hidden = true;
    setMessage();
    csrf = undefined;
  });

  async function loadCapabilities() {
    const retryButton = $("retry-capabilities");
    retryButton.disabled = true;
    $("capabilities-retry").hidden = true;
    setMessage();
    try {
      const capabilities = await api("/api/portal/capabilities", "GET");
      if (!pageActive) return;
      const select = $("use-case");
      select.replaceChildren();
      for (const [id, label] of Object.entries(useCases)) {
        if (!capabilities.useCases.includes(id)) continue;
        const option = new Option(copy[locale][label], id);
        option.dataset.copy = label;
        select.add(option);
      }
      if ((location.origin === membershipOrigin || location.hash === "#membership") && capabilities.useCases.includes(membership)) {
        select.value = membership;
      }
      canUseAlternative = capabilities.assisted === true;
      ready = true;
      showControls();
    } catch {
      if (!pageActive) return;
      ready = false;
      $("capabilities-retry").hidden = false;
      setMessage(undefined, "unavailable");
      showControls();
    } finally {
      retryButton.disabled = false;
    }
  }

  $("retry-capabilities").addEventListener("click", () => { void loadCapabilities(); });
  translate();
  await loadCapabilities();
}
