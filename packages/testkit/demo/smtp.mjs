import net from "node:net";
import tls from "node:tls";
import { randomUUID } from "node:crypto";

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_TIMEOUT_MS = 2_147_483_647;
const MAX_BUFFER_BYTES = 65_536;
const MAX_LINE_BYTES = 8_192;
const MAX_RESPONSE_LINES = 64;
const MAX_ADDR_LENGTH = 254;
const MAX_LOCAL_PART_LENGTH = 64;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);
const SAFE_ADDR = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const SMTP_ENV_KEYS = [
  "BGOW_SMTP_FROM",
  "BGOW_SMTP_TO",
  "BGOW_SMTP_PORT",
  "BGOW_SMTP_USER",
  "BGOW_SMTP_PASS",
  "BGOW_SMTP_SECURE",
];

const TEMPLATES = Object.freeze({
  UNIT_REVOKED_BG_EN_V1: {
    subject: "BG Open Wallet: Известие за прекратен достъп / Wallet access revoked",
    body: [
      "BG Open Wallet — Известие за сигурност",
      "",
      "Достъпът до портфейла от това устройство е окончателно прекратен.",
      "Прочитането на това известие не възстановява портфейла.",
      "",
      "---",
      "",
      "BG Open Wallet — Security notice",
      "",
      "This device's access to the wallet has been permanently revoked.",
      "Reading this notice does not restore the wallet.",
    ].join("\r\n"),
  },
});

function isSafeAddr(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_ADDR_LENGTH) return false;
  const at = value.indexOf("@");
  if (at < 1 || at > MAX_LOCAL_PART_LENGTH) return false;
  return SAFE_ADDR.test(value);
}

function sanitizeHeader(value) {
  return String(value ?? "").replace(/[\x00-\x1F\x7F]+/g, " ").trim();
}

function encodeSubject(subject) {
  const clean = sanitizeHeader(subject);
  if (/^[\x20-\x7E]*$/.test(clean)) return clean;
  return `=?UTF-8?B?${Buffer.from(clean, "utf-8").toString("base64")}?=`;
}

function dotStuff(text) {
  return String(text ?? "").replace(/\r\n|\r|\n/g, "\r\n").replace(/(^|\r\n)\./g, "$1..");
}

function exceedsPendingLineLimit(buf) {
  const nlIdx = buf.indexOf(0x0a);
  if (nlIdx !== -1) {
    const end = nlIdx > 0 && buf[nlIdx - 1] === 0x0d ? nlIdx - 1 : nlIdx;
    return end > MAX_LINE_BYTES;
  }
  return buf.length > MAX_LINE_BYTES + 1 || (buf.length === MAX_LINE_BYTES + 1 && buf[buf.length - 1] !== 0x0d);
}

function createLineReader(socket) {
  let buffer = Buffer.alloc(0);
  let closed = false;
  let detached = false;
  let failure;
  const waiters = [];

  function fail(err) {
    if (!failure) failure = err;
    buffer = Buffer.alloc(0);
    socket.destroy();
    flush();
  }

  function flush() {
    while (waiters.length > 0) {
      if (failure) {
        waiters.shift().reject(failure);
        continue;
      }
      if (exceedsPendingLineLimit(buffer)) {
        fail(new Error("SMTP response line exceeded limit"));
        continue;
      }
      const idx = buffer.indexOf(0x0a);
      if (idx !== -1) {
        const end = idx > 0 && buffer[idx - 1] === 0x0d ? idx - 1 : idx;
        const line = buffer.subarray(0, end).toString("utf-8");
        buffer = buffer.subarray(idx + 1);
        waiters.shift().resolve(line);
      } else if (closed) {
        waiters.shift().reject(new Error("SMTP connection closed unexpectedly"));
      } else {
        break;
      }
    }
  }

  const onData = (chunk) => {
    if (detached || failure) return;
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf-8");
    if (buffer.length + bytes.length > MAX_BUFFER_BYTES) {
      fail(new Error("SMTP response buffer exceeded limit"));
      return;
    }
    buffer = buffer.length === 0 ? bytes : Buffer.concat([buffer, bytes]);
    if (exceedsPendingLineLimit(buffer)) {
      fail(new Error("SMTP response line exceeded limit"));
      return;
    }
    flush();
  };
  const onError = (err) => {
    if (detached) return;
    if (!failure) failure = err;
    flush();
  };
  const onClose = () => {
    if (detached) return;
    closed = true;
    flush();
  };

  socket.on("data", onData);
  socket.on("error", onError);
  socket.on("close", onClose);

  return {
    detach() {
      if (detached) return;
      detached = true;
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onClose);
    },
    hasBufferedBytes() {
      return buffer.length > 0;
    },
    async readResponse() {
      const lines = [];
      let code = 0;
      let totalBytes = 0;
      while (true) {
        const line = await new Promise((resolve, reject) => {
          waiters.push({ resolve, reject });
          flush();
        });
        totalBytes += Buffer.byteLength(line, "utf-8");
        if (totalBytes > MAX_BUFFER_BYTES) {
          socket.destroy();
          throw new Error("SMTP response buffer exceeded limit");
        }
        const match = /^(\d{3})(?:([ -])(.*))?$/.exec(line);
        if (!match) {
          socket.destroy();
          throw new Error("Malformed SMTP response");
        }
        const lineCode = Number(match[1]);
        if (code === 0) {
          code = lineCode;
        } else if (lineCode !== code) {
          socket.destroy();
          throw new Error("Inconsistent SMTP multiline response code");
        }
        const separator = match[2] ?? " ";
        lines.push(match[3] ?? "");
        if (separator === " ") return { code, lines };
        if (lines.length >= MAX_RESPONSE_LINES) {
          socket.destroy();
          throw new Error("SMTP response exceeded maximum line count");
        }
      }
    },
  };
}

function expectCode(response, expected, { redact = false } = {}) {
  const allowed = Array.isArray(expected) ? expected : [expected];
  if (!allowed.includes(response.code)) {
    throw new Error(
      redact
        ? `SMTP authentication failed (status ${response.code})`
        : `SMTP error ${response.code}: ${response.lines.join(" ")}`
    );
  }
  return response;
}

function writeAll(socket, data) {
  return new Promise((resolve, reject) => {
    socket.write(data, "utf-8", (err) => (err ? reject(err) : resolve()));
  });
}

function buildMessage({ from, to, subject, body, host }) {
  const domain = sanitizeHeader(host).replace(/[^A-Za-z0-9.-]/g, "") || "localhost";
  const headers = [
    `From: <${from}>`,
    `To: <${to}>`,
    `Subject: ${encodeSubject(subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${randomUUID()}@${domain}>`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: 8bit",
  ];
  return `${headers.join("\r\n")}\r\n\r\n${dotStuff(body)}\r\n.\r\n`;
}

function tlsOptions(host, rejectUnauthorized, ca) {
  const options = { rejectUnauthorized, ca };
  if (!net.isIP(host)) options.servername = host;
  return options;
}

function waitForConnect(sock, event) {
  return new Promise((resolve, reject) => {
    const cleanup = () => {
      sock.off(event, onConnect);
      sock.off("error", onError);
      sock.off("close", onClose);
    };
    const onConnect = () => {
      cleanup();
      resolve();
    };
    const onError = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error("SMTP connection closed during handshake"));
    };
    sock.once(event, onConnect);
    sock.once("error", onError);
    sock.once("close", onClose);
  });
}

function validateSmtpConfig({
  host,
  port,
  from,
  to,
  user,
  pass,
  secure = "starttls",
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  if (!host || typeof host !== "string" || host.trim() !== host || /[\x00-\x20\x7f]/.test(host)) {
    throw new Error("SMTP host is required");
  }
  if (!isSafeAddr(from)) throw new Error("Invalid SMTP from address");
  if (!isSafeAddr(to)) throw new Error("Invalid SMTP to address");
  const mode = String(secure).toLowerCase();
  if (!["tls", "starttls", "plain"].includes(mode)) throw new Error("Invalid SMTP security mode");
  if (mode === "plain" && !LOOPBACK_HOSTS.has(host.toLowerCase())) {
    throw new Error("Plaintext SMTP is only permitted for loopback hosts; use tls or starttls");
  }
  const resolvedPort = Number(port ?? (mode === "tls" ? 465 : 587));
  if (!Number.isInteger(resolvedPort) || resolvedPort < 1 || resolvedPort > 65535) {
    throw new Error("Invalid SMTP port");
  }
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new Error("Invalid SMTP timeoutMs");
  }
  if (user !== undefined && (typeof user !== "string" || /[\0\r\n]/.test(user))) {
    throw new Error("Invalid SMTP credentials");
  }
  if (pass !== undefined && (typeof pass !== "string" || /[\0\r\n]/.test(pass))) {
    throw new Error("Invalid SMTP credentials");
  }
  return { host, resolvedPort, from, to, user, pass, mode, timeoutMs };
}

export async function sendSmtpMail({
  host,
  port,
  from,
  to,
  subject,
  body,
  user,
  pass,
  secure = "starttls",
  timeoutMs = DEFAULT_TIMEOUT_MS,
  rejectUnauthorized = true,
  ca,
}) {
  const { mode, resolvedPort } = validateSmtpConfig({
    host,
    port,
    from,
    to,
    user,
    pass,
    secure,
    timeoutMs,
  });

  let socket = mode === "tls"
    ? tls.connect({ host, port: resolvedPort, ...tlsOptions(host, rejectUnauthorized, ca) })
    : net.connect({ host, port: resolvedPort });

  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("SMTP operation timed out"));
    }, timeoutMs);
    timer.unref?.();
  });

  const run = async () => {
    await waitForConnect(socket, mode === "tls" ? "secureConnect" : "connect");
    let reader = createLineReader(socket);
    const command = async (line, expected, options) => {
      await writeAll(socket, `${line}\r\n`);
      return expectCode(await reader.readResponse(), expected, options);
    };

    expectCode(await reader.readResponse(), 220);
    const ehloHost = "bg-open-wallet.local";
    let ehlo = await command(`EHLO ${ehloHost}`, 250);

    if (mode === "starttls") {
      if (!ehlo.lines.some((line) => /^STARTTLS(?:\s|$)/i.test(line.trim()))) {
        throw new Error("SMTP server does not advertise STARTTLS");
      }
      await command("STARTTLS", 220);
      reader.detach();
      if (reader.hasBufferedBytes() || socket.readableLength > 0) {
        socket.destroy();
        throw new Error("Unexpected buffered plaintext bytes after STARTTLS");
      }
      const upgraded = tls.connect({ socket, host, ...tlsOptions(host, rejectUnauthorized, ca) });
      socket = upgraded;
      await waitForConnect(upgraded, "secureConnect");
      reader = createLineReader(socket);
      ehlo = await command(`EHLO ${ehloHost}`, 250);
    }

    if (user !== undefined && user !== "") {
      const advertisesAuthPlain = ehlo.lines.some((line) => {
        const match = /^AUTH(?:=|\s+)(.+)$/i.exec(line.trim());
        if (!match) return false;
        return match[1].trim().split(/\s+/).some((mech) => mech.toUpperCase() === "PLAIN");
      });
      if (!advertisesAuthPlain) {
        throw new Error("SMTP server does not advertise AUTH PLAIN");
      }
      const secret = pass ?? "";
      const token = Buffer.from(`\0${user}\0${secret}`, "utf-8").toString("base64");
      await command(`AUTH PLAIN ${token}`, 235, { redact: true });
    }

    await command(`MAIL FROM:<${from}>`, 250);
    await command(`RCPT TO:<${to}>`, [250, 251]);
    await command("DATA", 354);
    await writeAll(socket, buildMessage({ from, to, subject, body, host }));
    expectCode(await reader.readResponse(), 250);
    try {
      await command("QUIT", 221);
    } catch {
      // Ignore disconnect after 250 DATA acceptance.
    }
  };

  const work = run();
  work.catch(() => {});
  try {
    await Promise.race([work, timeoutPromise]);
  } finally {
    clearTimeout(timer);
    socket.destroy();
  }
}

export function createSmtpHandoff(env = process.env) {
  const host = env.BGOW_SMTP_HOST?.trim();
  if (!host) {
    if (SMTP_ENV_KEYS.some((key) => Boolean(env[key]?.trim()))) {
      throw new Error("BGOW_SMTP_HOST is required when other BGOW_SMTP_* settings are configured.");
    }
    return undefined;
  }
  const from = env.BGOW_SMTP_FROM?.trim();
  const to = env.BGOW_SMTP_TO?.trim();
  if (!from || !to) {
    throw new Error("BGOW_SMTP_FROM and BGOW_SMTP_TO are required when BGOW_SMTP_HOST is set.");
  }
  const rawPort = env.BGOW_SMTP_PORT?.trim();
  let port;
  if (rawPort) {
    if (!/^\d+$/.test(rawPort)) throw new Error("Invalid SMTP port");
    port = Number(rawPort);
  }
  const secure = env.BGOW_SMTP_SECURE?.trim() || (rawPort === "465" ? "tls" : "starttls");
  const config = {
    host,
    port,
    from,
    to,
    user: env.BGOW_SMTP_USER,
    pass: env.BGOW_SMTP_PASS,
    secure,
  };
  validateSmtpConfig(config);
  return async (delivery) => {
    const templateId = delivery?.template_id;
    if (typeof templateId !== "string" || !Object.hasOwn(TEMPLATES, templateId)) return false;
    const template = TEMPLATES[templateId];
    try {
      await sendSmtpMail({ ...config, subject: template.subject, body: template.body });
      return true;
    } catch {
      return false;
    }
  };
}
