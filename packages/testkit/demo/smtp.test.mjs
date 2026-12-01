import assert from "node:assert/strict";
import crypto from "node:crypto";
import net from "node:net";
import test from "node:test";
import tls from "node:tls";
import { createSmtpHandoff, sendSmtpMail } from "./smtp.mjs";

function derLen(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  let n = length;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag, body) {
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}

function derSeq(...items) {
  return derTlv(0x30, Buffer.concat(items));
}

function derSet(...items) {
  return derTlv(0x31, Buffer.concat(items));
}

function derInt(bytes) {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
  let slice = bytes.subarray(start);
  if (slice[0] & 0x80) slice = Buffer.concat([Buffer.from([0x00]), slice]);
  return derTlv(0x02, slice);
}

function derOid(oid) {
  const parts = oid.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i];
    const encoded = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...encoded);
  }
  return derTlv(0x06, Buffer.from(out));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, "0");
  const str = `${pad(date.getUTCFullYear() % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(str, "ascii"));
}

function createSelfSignedCert({ cn, dnsSans = [], ipSans = [] }) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const sigAlg = derSeq(derOid("1.2.840.10045.4.3.2"));
  const name = derSeq(derSet(derSeq(derOid("2.5.4.3"), derTlv(0x0c, Buffer.from(cn, "utf8")))));
  const now = Date.now();
  const validity = derSeq(derUtcTime(new Date(now - 60_000)), derUtcTime(new Date(now + 86_400_000)));
  const serial = crypto.randomBytes(8);
  serial[0] &= 0x7f;
  serial[0] |= 0x01;

  const sanEntries = [
    ...dnsSans.map((dns) => derTlv(0x82, Buffer.from(dns, "ascii"))),
    ...ipSans.map((ip) => derTlv(0x87, Buffer.from(ip.split(".").map(Number)))),
  ];
  const extensions = [
    derSeq(derOid("2.5.29.19"), derTlv(0x01, Buffer.from([0xff])), derTlv(0x04, derSeq(derTlv(0x01, Buffer.from([0xff]))))),
  ];
  if (sanEntries.length > 0) {
    extensions.push(derSeq(derOid("2.5.29.17"), derTlv(0x04, derSeq(...sanEntries))));
  }

  const tbs = derSeq(
    derTlv(0xa0, derInt(Buffer.from([2]))),
    derInt(serial),
    sigAlg,
    name,
    validity,
    name,
    spki,
    derTlv(0xa3, derSeq(...extensions)),
  );
  const sig = crypto.sign("sha256", tbs, privateKey);
  const certDer = derSeq(tbs, sigAlg, derTlv(0x03, Buffer.concat([Buffer.from([0x00]), sig])));
  const b64 = certDer.toString("base64").replace(/.{1,64}/g, "$&\n").trimEnd();
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
  };
}

async function startStarttlsSmtp(t, { key, cert }) {
  let delivered = false;
  const tlsSockets = new Set();
  const smtp = await startScriptedSmtp(t, (socket) => {
    let buf = "";
    const onPlainData = (chunk) => {
      buf += chunk.toString("utf-8");
      while (true) {
        const idx = buf.indexOf("\r\n");
        if (idx === -1) break;
        const cmd = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        if (/^EHLO\b/i.test(cmd)) {
          socket.write("250-127.0.0.1\r\n250 STARTTLS\r\n");
        } else if (/^STARTTLS$/i.test(cmd)) {
          socket.off("data", onPlainData);
          socket.write("220 Ready for TLS\r\n");
          const tlsSocket = new tls.TLSSocket(socket, { isServer: true, key, cert });
          tlsSockets.add(tlsSocket);
          tlsSocket.on("close", () => tlsSockets.delete(tlsSocket));
          tlsSocket.on("error", () => {});
          let tlsBuf = "";
          let inData = false;
          tlsSocket.on("data", (tlsChunk) => {
            tlsBuf += tlsChunk.toString("utf-8");
            while (true) {
              if (inData) {
                const endIdx = tlsBuf.indexOf("\r\n.\r\n");
                if (endIdx === -1) break;
                tlsBuf = tlsBuf.slice(endIdx + 5);
                inData = false;
                delivered = true;
                tlsSocket.write("250 OK\r\n");
                continue;
              }
              const nl = tlsBuf.indexOf("\r\n");
              if (nl === -1) break;
              const tlsCmd = tlsBuf.slice(0, nl);
              tlsBuf = tlsBuf.slice(nl + 2);
              if (/^EHLO\b/i.test(tlsCmd)) tlsSocket.write("250 127.0.0.1\r\n");
              else if (/^MAIL FROM:/i.test(tlsCmd)) tlsSocket.write("250 OK\r\n");
              else if (/^RCPT TO:/i.test(tlsCmd)) tlsSocket.write("250 OK\r\n");
              else if (/^DATA$/i.test(tlsCmd)) { inData = true; tlsSocket.write("354 Go\r\n"); }
              else if (/^QUIT$/i.test(tlsCmd)) { tlsSocket.write("221 Bye\r\n"); tlsSocket.end(); }
            }
          });
          return;
        }
      }
    };
    socket.on("data", onPlainData);
    socket.write("220 127.0.0.1 ESMTP\r\n");
  });
  t.after(() => {
    for (const sock of tlsSockets) sock.destroy();
  });
  return { port: smtp.port, wasDelivered: () => delivered };
}

async function startScriptedSmtp(t, onConnection) {
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    onConnection(socket);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  });
  return { port: server.address().port };
}

test("SMTP line reader rejects oversized response line and destroys socket", async (t) => {
  let closed = false;
  const smtp = await startScriptedSmtp(t, (socket) => {
    socket.on("close", () => { closed = true; });
    socket.write(`220 ${"A".repeat(9_000)}\r\n`);
  });
  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: smtp.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      secure: "plain",
    }),
    /SMTP response line exceeded limit/,
  );
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(closed, true);
});

test("SMTP line reader rejects oversized buffered payload (>64 KiB) and destroys socket", async (t) => {
  let closed = false;
  const smtp = await startScriptedSmtp(t, (socket) => {
    socket.on("close", () => { closed = true; });
    // Send >65,536 bytes using 10 lines of 7,000 bytes each (under both 8 KiB/line and 64-line limits)
    // in a single burst so the buffer limit triggers specifically.
    const line = `220-${"B".repeat(7_000)}\r\n`;
    socket.write(Buffer.from(line.repeat(10), "utf-8"));
  });
  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: smtp.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      secure: "plain",
    }),
    /SMTP response buffer exceeded limit/,
  );
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(closed, true);
});

test("SMTP readResponse rejects multiline responses exceeding 64 lines and accepts exact 64 lines", async (t) => {
  const tooMany = await startScriptedSmtp(t, (socket) => {
    const lines = [];
    for (let i = 0; i < 64; i++) lines.push(`220-line-${i}\r\n`);
    lines.push("220 final\r\n");
    socket.write(lines.join(""));
  });
  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: tooMany.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      secure: "plain",
    }),
    /SMTP response exceeded maximum line count/,
  );

  let completed = false;
  const exact64 = await startScriptedSmtp(t, (socket) => {
    let buf = "";
    let inData = false;
    const banner = [];
    for (let i = 0; i < 63; i++) banner.push(`220-line-${i}\r\n`);
    banner.push("220\r\n"); // Also verifies bare 3-digit final code.
    socket.write(banner.join(""));
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf-8");
      while (true) {
        if (inData) {
          const endIdx = buf.indexOf("\r\n.\r\n");
          if (endIdx === -1) break;
          buf = buf.slice(endIdx + 5);
          inData = false;
          completed = true;
          socket.write("250\r\n");
          continue;
        }
        const idx = buf.indexOf("\r\n");
        if (idx === -1) break;
        const cmd = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        if (/^EHLO\b/i.test(cmd)) socket.write("250\r\n");
        else if (/^MAIL FROM:/i.test(cmd)) socket.write("250\r\n");
        else if (/^RCPT TO:/i.test(cmd)) socket.write("250\r\n");
        else if (/^DATA$/i.test(cmd)) { inData = true; socket.write("354\r\n"); }
        else if (/^QUIT$/i.test(cmd)) { socket.write("221\r\n"); socket.end(); }
      }
    });
  });
  await sendSmtpMail({
    host: "127.0.0.1",
    port: exact64.port,
    from: "noreply@bg-open-wallet.test",
    to: "holder@bg-open-wallet.test",
    subject: "Bare codes",
    body: "Hello",
    secure: "plain",
  });
  assert.equal(completed, true);
});

test("SMTP readResponse rejects inconsistent multiline reply codes", async (t) => {
  const smtp = await startScriptedSmtp(t, (socket) => {
    socket.write("220-greeting\r\n250 mismatched\r\n");
  });
  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: smtp.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      secure: "plain",
    }),
    /Inconsistent SMTP multiline response code/,
  );
});

test("SMTP dot-stuffing normalizes bare CR to prevent SMTP smuggling", async (t) => {
  const commands = [];
  let rawData = "";
  const smtp = await startScriptedSmtp(t, (socket) => {
    let buf = "";
    let inData = false;
    socket.write("220 127.0.0.1 ESMTP\r\n");
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf-8");
      while (true) {
        if (inData) {
          const endIdx = buf.indexOf("\r\n.\r\n");
          if (endIdx === -1) break;
          rawData = buf.slice(0, endIdx);
          buf = buf.slice(endIdx + 5);
          inData = false;
          socket.write("250 OK\r\n");
          continue;
        }
        const idx = buf.indexOf("\r\n");
        if (idx === -1) break;
        const cmd = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        commands.push(cmd);
        if (/^EHLO\b/i.test(cmd)) socket.write("250 127.0.0.1\r\n");
        else if (/^MAIL FROM:/i.test(cmd)) socket.write("250 OK\r\n");
        else if (/^RCPT TO:/i.test(cmd)) socket.write("250 OK\r\n");
        else if (/^DATA$/i.test(cmd)) { inData = true; socket.write("354 Go\r\n"); }
        else if (/^QUIT$/i.test(cmd)) { socket.write("221 Bye\r\n"); socket.end(); }
      }
    });
  });

  await sendSmtpMail({
    host: "127.0.0.1",
    port: smtp.port,
    from: "noreply@bg-open-wallet.test",
    to: "holder@bg-open-wallet.test",
    subject: "Smuggling test",
    body: "line1\r.\rMAIL FROM:<evil@attacker.test>\r\n.second\n.third",
    secure: "plain",
  });

  assert.deepEqual(commands, [
    "EHLO bg-open-wallet.local",
    "MAIL FROM:<noreply@bg-open-wallet.test>",
    "RCPT TO:<holder@bg-open-wallet.test>",
    "DATA",
    "QUIT",
  ]);
  assert.ok(!rawData.includes("\r\n.\r\n"), "smuggled terminator must be dot-stuffed");
  assert.ok(!/(^|[^\r])\n|\r([^\n]|$)/.test(rawData), "all line endings must be CRLF");
  assert.ok(rawData.includes("line1\r\n..\r\nMAIL FROM:<evil@attacker.test>\r\n..second\r\n..third"));
});

test("SMTP address, credential, and timeoutMs validation fails closed", async () => {
  const base = {
    host: "127.0.0.1",
    port: 2525,
    from: "noreply@bg-open-wallet.test",
    to: "holder@bg-open-wallet.test",
    subject: "Test",
    body: "Body",
    secure: "plain",
  };

  for (const badAddr of [
    "",
    "no-at-sign",
    "a\x00b@example.test",
    "a\x07b@example.test",
    "a\x7fb@example.test",
    "a b@example.test",
    "a<b@example.test",
    "a>b@example.test",
    "a;b@example.test",
    "üser@example.test",
    `${"a".repeat(65)}@example.test`,
    `a@${"b".repeat(253)}`,
    ".leading@example.test",
    "double..dot@example.test",
  ]) {
    await assert.rejects(() => sendSmtpMail({ ...base, from: badAddr }), /Invalid SMTP from address/, badAddr);
    await assert.rejects(() => sendSmtpMail({ ...base, to: badAddr }), /Invalid SMTP to address/, badAddr);
  }

  for (const badCred of ["user\0name", "user\r\nname", "user\nname", "user\rname"]) {
    await assert.rejects(() => sendSmtpMail({ ...base, user: badCred, pass: "ok" }), /Invalid SMTP credentials/);
    await assert.rejects(() => sendSmtpMail({ ...base, user: "ok", pass: badCred }), /Invalid SMTP credentials/);
  }

  for (const badTimeout of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, "5000", 2_147_483_648]) {
    await assert.rejects(() => sendSmtpMail({ ...base, timeoutMs: badTimeout }), /Invalid SMTP timeoutMs/);
  }
});

test("SMTP requires AUTH PLAIN advertisement and redacts AUTH error replies", async (t) => {
  const seenCommands = [];
  const noAuth = await startScriptedSmtp(t, (socket) => {
    let buf = "";
    socket.write("220 127.0.0.1 ESMTP\r\n");
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf-8");
      const idx = buf.indexOf("\r\n");
      if (idx === -1) return;
      const cmd = buf.slice(0, idx);
      buf = buf.slice(idx + 2);
      seenCommands.push(cmd);
      if (/^EHLO\b/i.test(cmd)) socket.write("250-127.0.0.1\r\n250 AUTH LOGIN XOAUTH2\r\n");
    });
  });

  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: noAuth.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      user: "demo-user",
      pass: "super-secret-pass",
      secure: "plain",
    }),
    /SMTP server does not advertise AUTH PLAIN/,
  );
  assert.deepEqual(seenCommands, ["EHLO bg-open-wallet.local"]);

  const echoingAuthFailure = await startScriptedSmtp(t, (socket) => {
    let buf = "";
    socket.write("220 127.0.0.1 ESMTP\r\n");
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf-8");
      while (true) {
        const idx = buf.indexOf("\r\n");
        if (idx === -1) break;
        const cmd = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        if (/^EHLO\b/i.test(cmd)) socket.write("250-127.0.0.1\r\n250 AUTH PLAIN\r\n");
        else if (/^AUTH PLAIN\b/i.test(cmd)) socket.write(`535 5.7.8 Rejected token ${cmd}\r\n`);
      }
    });
  });

  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: echoingAuthFailure.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      user: "demo-user",
      pass: "super-secret-pass",
      secure: "plain",
    }),
    (error) => {
      assert.match(error.message, /SMTP authentication failed \(status 535\)/);
      assert.ok(!error.message.includes("AUTH PLAIN"));
      assert.ok(!error.message.includes("super-secret-pass"));
      return true;
    },
  );
});

test("STARTTLS rejects pipelined plaintext bytes after 220 (CVE-2011-0411)", async (t) => {
  const smtp = await startScriptedSmtp(t, (socket) => {
    let buf = "";
    socket.write("220 127.0.0.1 ESMTP\r\n");
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf-8");
      while (true) {
        const idx = buf.indexOf("\r\n");
        if (idx === -1) break;
        const cmd = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        if (/^EHLO\b/i.test(cmd)) socket.write("250-127.0.0.1\r\n250 STARTTLS\r\n");
        else if (/^STARTTLS$/i.test(cmd)) socket.write("220 Ready for TLS\r\n250-INJECTED\r\n");
      }
    });
  });

  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: smtp.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      secure: "starttls",
    }),
    /Unexpected buffered plaintext bytes after STARTTLS/,
  );
});

test("STARTTLS omits SNI servername for IP hosts and destroys upgraded TLS socket on handshake timeout", async (t) => {
  let serverSocketClosed = false;
  const smtp = await startScriptedSmtp(t, (socket) => {
    let buf = "";
    let upgraded = false;
    socket.on("close", () => { serverSocketClosed = true; });
    socket.write("220 127.0.0.1 ESMTP\r\n");
    socket.on("data", (chunk) => {
      if (upgraded) return; // Stall TLS handshake indefinitely.
      buf += chunk.toString("utf-8");
      while (true) {
        const idx = buf.indexOf("\r\n");
        if (idx === -1) break;
        const cmd = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        if (/^EHLO\b/i.test(cmd)) socket.write("250-127.0.0.1\r\n250 STARTTLS\r\n");
        else if (/^STARTTLS$/i.test(cmd)) {
          upgraded = true;
          socket.write("220 Ready for TLS\r\n");
        }
      }
    });
  });

  const warnings = [];
  const onWarning = (warning) => warnings.push(warning);
  process.on("warning", onWarning);
  t.after(() => process.off("warning", onWarning));

  const seenTlsOptions = [];
  const origConnect = tls.connect;
  t.mock.method(tls, "connect", (options, ...rest) => {
    seenTlsOptions.push({ ...options });
    return origConnect.call(tls, options, ...rest);
  });

  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: smtp.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "Test",
      body: "Body",
      secure: "starttls",
      timeoutMs: 120,
      rejectUnauthorized: false,
    }),
    /SMTP operation timed out/,
  );

  assert.equal(seenTlsOptions.length, 1);
  assert.equal(seenTlsOptions[0].host, "127.0.0.1", "IP host must be passed to tls.connect for cert verification");
  assert.equal("servername" in seenTlsOptions[0], false, "IP host must not set TLS SNI servername");
  assert.equal(warnings.some((w) => w.code === "DEP0123"), false, "must not trigger Node DEP0123");
  await new Promise((resolve) => setTimeout(resolve, 40));
  assert.equal(serverSocketClosed, true, "upgraded TLS socket must be destroyed on handshake timeout");
});

test("STARTTLS on 127.0.0.1 accepts CA-trusted IP:127.0.0.1 SAN cert with zero DEP0123 warnings", async (t) => {
  const { key, cert } = createSelfSignedCert({ cn: "127.0.0.1", ipSans: ["127.0.0.1"] });
  const smtp = await startStarttlsSmtp(t, { key, cert });

  const warnings = [];
  const onWarning = (warning) => warnings.push(warning);
  process.on("warning", onWarning);
  t.after(() => process.off("warning", onWarning));

  await sendSmtpMail({
    host: "127.0.0.1",
    port: smtp.port,
    from: "noreply@bg-open-wallet.test",
    to: "holder@bg-open-wallet.test",
    subject: "STARTTLS IP SAN",
    body: "Verified over IP SAN",
    secure: "starttls",
    rejectUnauthorized: true,
    ca: cert,
  });

  assert.equal(smtp.wasDelivered(), true);
  assert.equal(warnings.some((w) => w.code === "DEP0123"), false, "must not trigger Node DEP0123");
});

test("STARTTLS on 127.0.0.1 rejects CA-trusted CN=localhost / DNS:localhost cert lacking IP:127.0.0.1 SAN", async (t) => {
  const { key, cert } = createSelfSignedCert({ cn: "localhost", dnsSans: ["localhost"] });
  const smtp = await startStarttlsSmtp(t, { key, cert });

  await assert.rejects(
    () => sendSmtpMail({
      host: "127.0.0.1",
      port: smtp.port,
      from: "noreply@bg-open-wallet.test",
      to: "holder@bg-open-wallet.test",
      subject: "STARTTLS Mismatch",
      body: "Must be rejected",
      secure: "starttls",
      rejectUnauthorized: true,
      ca: cert,
    }),
    (error) => {
      assert.equal(error.code, "ERR_TLS_CERT_ALTNAME_INVALID");
      assert.match(error.message, /127\.0\.0\.1/);
      return true;
    },
  );
  assert.equal(smtp.wasDelivered(), false);
});

test("createSmtpHandoff preserves disabled state when unconfigured, trims port 465, and fails fast on misconfiguration", async (t) => {
  assert.equal(createSmtpHandoff({}), undefined);
  assert.equal(createSmtpHandoff({ BGOW_SMTP_HOST: "   " }), undefined);

  assert.throws(
    () => createSmtpHandoff({ BGOW_SMTP_FROM: "noreply@bg-open-wallet.test" }),
    /BGOW_SMTP_HOST is required/,
  );
  assert.throws(
    () => createSmtpHandoff({
      BGOW_SMTP_HOST: "smtp.example.test",
      BGOW_SMTP_FROM: "bad-address",
      BGOW_SMTP_TO: "holder@bg-open-wallet.test",
    }),
    /Invalid SMTP from address/,
  );
  assert.throws(
    () => createSmtpHandoff({
      BGOW_SMTP_HOST: "smtp.example.test",
      BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
      BGOW_SMTP_TO: "holder@bg-open-wallet.test",
      BGOW_SMTP_SECURE: "plain",
    }),
    /Plaintext SMTP is only permitted for loopback hosts/,
  );
  assert.throws(
    () => createSmtpHandoff({
      BGOW_SMTP_HOST: "smtp.example.test",
      BGOW_SMTP_PORT: "99999",
      BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
      BGOW_SMTP_TO: "holder@bg-open-wallet.test",
    }),
    /Invalid SMTP port/,
  );
  assert.throws(
    () => createSmtpHandoff({
      BGOW_SMTP_HOST: "smtp.example.test",
      BGOW_SMTP_PORT: "465abc",
      BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
      BGOW_SMTP_TO: "holder@bg-open-wallet.test",
    }),
    /Invalid SMTP port/,
  );
  assert.throws(
    () => createSmtpHandoff({
      BGOW_SMTP_HOST: "smtp.example.test",
      BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
      BGOW_SMTP_TO: "holder@bg-open-wallet.test",
      BGOW_SMTP_USER: "user",
      BGOW_SMTP_PASS: "pass\0word",
    }),
    /Invalid SMTP credentials/,
  );

  // Port " 465 " with whitespace should trim and select direct TLS (not starttls).
  const tlsCalls = [];
  t.mock.method(tls, "connect", (options) => {
    tlsCalls.push({ ...options });
    const fake = new net.Socket();
    queueMicrotask(() => fake.emit("error", new Error("synthetic stop")));
    return fake;
  });
  const handoff = createSmtpHandoff({
    BGOW_SMTP_HOST: "smtp.example.test",
    BGOW_SMTP_PORT: " 465 ",
    BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
    BGOW_SMTP_TO: "holder@bg-open-wallet.test",
  });
  assert.equal(typeof handoff, "function");
  const ok = await handoff({ template_id: "UNIT_REVOKED_BG_EN_V1" });
  assert.equal(ok, false);
  assert.equal(tlsCalls.length, 1);
  assert.equal(tlsCalls[0].port, 465);
  assert.equal(tlsCalls[0].servername, "smtp.example.test");
});

test("createSmtpHandoff rejects prototype property template_ids without attempting mail delivery", async (t) => {
  let connectAttempts = 0;
  t.mock.method(tls, "connect", () => {
    connectAttempts += 1;
    throw new Error("must not attempt TLS connection");
  });
  t.mock.method(net, "connect", () => {
    connectAttempts += 1;
    throw new Error("must not attempt TCP connection");
  });

  const handoff = createSmtpHandoff({
    BGOW_SMTP_HOST: "smtp.example.test",
    BGOW_SMTP_PORT: "587",
    BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
    BGOW_SMTP_TO: "holder@bg-open-wallet.test",
  });
  assert.equal(typeof handoff, "function");

  for (const delivery of [
    { template_id: "toString" },
    { template_id: "constructor" },
    { template_id: "__proto__" },
    { template_id: "valueOf" },
    { template_id: 123 },
    {},
    null,
    undefined,
  ]) {
    assert.equal(await handoff(delivery), false);
  }
  assert.equal(connectAttempts, 0);
});
