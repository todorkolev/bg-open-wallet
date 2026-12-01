import assert from "node:assert/strict";
import net from "node:net";
import test from "node:test";
import tls from "node:tls";
import { createSmtpHandoff, sendSmtpMail } from "./smtp.mjs";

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
  assert.equal("servername" in seenTlsOptions[0], false, "IP host must not set TLS SNI servername");
  assert.equal(warnings.some((w) => w.code === "DEP0123"), false, "must not trigger Node DEP0123");
  await new Promise((resolve) => setTimeout(resolve, 40));
  assert.equal(serverSocketClosed, true, "upgraded TLS socket must be destroyed on handshake timeout");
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
