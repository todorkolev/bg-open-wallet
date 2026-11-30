import net from "node:net";
import tls from "node:tls";
import { randomUUID } from "node:crypto";

const DEFAULT_TIMEOUT_MS = 15_000;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);
const SAFE_ADDR = /^[^\r\n<>@\s]+@[^\r\n<>@\s]+$/;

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

function sanitizeHeader(value) {
  return String(value ?? "").replace(/[\r\n]+/g, " ").trim();
}

function encodeSubject(subject) {
  const clean = sanitizeHeader(subject);
  if (/^[\x20-\x7E]*$/.test(clean)) return clean;
  return `=?UTF-8?B?${Buffer.from(clean, "utf-8").toString("base64")}?=`;
}

function dotStuff(text) {
  return text.replace(/\r?\n/g, "\r\n").replace(/(^|\r\n)\./g, "$1..");
}

function createLineReader(socket) {
  let buffer = "";
  let closed = false;
  let failure;
  const waiters = [];

  function flush() {
    while (waiters.length > 0) {
      const idx = buffer.indexOf("\n");
      if (idx !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, "");
        buffer = buffer.slice(idx + 1);
        waiters.shift().resolve(line);
      } else if (failure) {
        waiters.shift().reject(failure);
      } else if (closed) {
        waiters.shift().reject(new Error("SMTP connection closed unexpectedly"));
      } else {
        break;
      }
    }
  }

  socket.on("data", (chunk) => {
    buffer += chunk.toString("utf-8");
    flush();
  });
  socket.on("error", (err) => {
    failure = err;
    flush();
  });
  socket.on("close", () => {
    closed = true;
    flush();
  });

  return {
    async readResponse() {
      const lines = [];
      let code = 0;
      while (true) {
        const line = await new Promise((resolve, reject) => {
          waiters.push({ resolve, reject });
          flush();
        });
        const match = /^(\d{3})([ -])(.*)$/.exec(line);
        if (!match) throw new Error(`Malformed SMTP response: ${line}`);
        code = Number(match[1]);
        lines.push(match[3]);
        if (match[2] === " ") return { code, lines };
      }
    },
  };
}

function expectCode(response, expected) {
  const allowed = Array.isArray(expected) ? expected : [expected];
  if (!allowed.includes(response.code)) {
    throw new Error(`SMTP error ${response.code}: ${response.lines.join(" ")}`);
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
  if (!host || typeof host !== "string") throw new Error("SMTP host is required");
  if (!SAFE_ADDR.test(from ?? "")) throw new Error("Invalid SMTP from address");
  if (!SAFE_ADDR.test(to ?? "")) throw new Error("Invalid SMTP to address");
  const mode = String(secure).toLowerCase();
  if (!["tls", "starttls", "plain"].includes(mode)) throw new Error("Invalid SMTP security mode");
  if (mode === "plain" && !LOOPBACK_HOSTS.has(host.toLowerCase())) {
    throw new Error("Plaintext SMTP is only permitted for loopback hosts; use tls or starttls");
  }
  const resolvedPort = Number(port ?? (mode === "tls" ? 465 : 587));
  if (!Number.isInteger(resolvedPort) || resolvedPort < 1 || resolvedPort > 65535) {
    throw new Error("Invalid SMTP port");
  }

  let socket = mode === "tls"
    ? tls.connect({ host, port: resolvedPort, servername: host, rejectUnauthorized, ca })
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
    await new Promise((resolve, reject) => {
      const event = mode === "tls" ? "secureConnect" : "connect";
      socket.once(event, resolve);
      socket.once("error", reject);
    });
    let reader = createLineReader(socket);
    const command = async (line, expected) => {
      await writeAll(socket, `${line}\r\n`);
      return expectCode(await reader.readResponse(), expected);
    };

    expectCode(await reader.readResponse(), 220);
    const ehloHost = "bg-open-wallet.local";
    let ehlo = await command(`EHLO ${ehloHost}`, 250);

    if (mode === "starttls") {
      if (!ehlo.lines.some((line) => /^STARTTLS\b/i.test(line))) {
        throw new Error("SMTP server does not advertise STARTTLS");
      }
      await command("STARTTLS", 220);
      const upgraded = tls.connect({ socket, servername: host, rejectUnauthorized, ca });
      await new Promise((resolve, reject) => {
        upgraded.once("secureConnect", resolve);
        upgraded.once("error", reject);
      });
      socket = upgraded;
      reader = createLineReader(socket);
      ehlo = await command(`EHLO ${ehloHost}`, 250);
    }

    if (user !== undefined && user !== "") {
      const secret = pass ?? "";
      const token = Buffer.from(`\0${user}\0${secret}`, "utf-8").toString("base64");
      await command(`AUTH PLAIN ${token}`, 235);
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

  try {
    await Promise.race([run(), timeoutPromise]);
  } finally {
    clearTimeout(timer);
    socket.destroy();
  }
}

export function createSmtpHandoff(env = process.env) {
  const host = env.BGOW_SMTP_HOST?.trim();
  if (!host) return undefined;
  const from = env.BGOW_SMTP_FROM?.trim();
  const to = env.BGOW_SMTP_TO?.trim();
  if (!from || !to) {
    throw new Error("BGOW_SMTP_FROM and BGOW_SMTP_TO are required when BGOW_SMTP_HOST is set.");
  }
  const secure = env.BGOW_SMTP_SECURE?.trim() || (env.BGOW_SMTP_PORT === "465" ? "tls" : "starttls");
  const config = {
    host,
    port: env.BGOW_SMTP_PORT ? Number(env.BGOW_SMTP_PORT) : undefined,
    from,
    to,
    user: env.BGOW_SMTP_USER,
    pass: env.BGOW_SMTP_PASS,
    secure,
  };
  return async (delivery) => {
    const template = TEMPLATES[delivery.template_id];
    if (!template) return false;
    try {
      await sendSmtpMail({ ...config, subject: template.subject, body: template.body });
      return true;
    } catch {
      return false;
    }
  };
}
