import assert from "node:assert/strict";
import net from "node:net";
import test from "node:test";
import { createMailbox, READ_ACTION } from "./mailbox.mjs";
import { createSmtpHandoff, sendSmtpMail } from "./smtp.mjs";
import { opaque } from "./http.mjs";
import { delivered, noticeInput, subject } from "./test-fixture.mjs";

const DAY = 86_400_000;
const start = Date.parse("2026-08-20T09:00:00Z");
const flush = () => new Promise(setImmediate);
const content = /notice-body|This device's access to the wallet has been permanently revoked|Достъпът до портфейла от това устройство е окончателно прекратен/;
const bindingFor = ({ run_id, destination }) => ({ run_id, destination, read_action: READ_ACTION });

test("CTR-015 rejects private fields, content injection, malformed destinations and wrong profiles", async (t) => {
  const app = await subject(t, "mailbox");
  const input = noticeInput(app.now());
  for (const key of ["unit_key", "credentials", "pid", "rp_identity", "history", "subject", "body"]) {
    const response = await app.machine("/api/notice", { ...input, [key]: "PRIVATE-CANARY" });
    assert.equal(response.status, 422, key);
    assert.doesNotMatch(await response.text(), /PRIVATE-CANARY/);
  }
  for (const change of [
    { template_id: "SYNTHETIC_USER_NOTICE" }, { destination: "someone@example.test" },
    { contract_id: "CTR-030" }, { run_id: { credential: "canary" } },
    { profile: "production" }, { queued_at: "2026-02-31T09:00:00Z" },
    { committed_at: new Date(app.now() - 60_001).toISOString() },
    { queued_at: new Date(app.now() + 1).toISOString() },
  ]) assert.equal((await app.machine("/api/notice", { ...input, ...change })).status, 422);
  assert.equal((await app.machine("/api/notice", '{"profile":"first","profile":"second"}')).status, 400);
  assert.equal((await app.machine("/api/notice", "X".repeat(4097))).status, 413);
  assert.equal((await app.machine("/api/notice", input, { authorization: "Bearer wrong" })).status, 403);
  assert.equal((await app.machine("/api/notice", input, { origin: app.origin })).status, 403);
  assert.equal((await app.machine("/api/receipt", bindingFor(input))).status, 404);
  assert.equal((await app.machine("/api/notice", {
    ...input, committed_at: new Date(app.now() - 60_000).toISOString(),
  })).status, 202);
});

test("CTR-015 observes the five attempt delays and deletes failed payload without a backup", async () => {
  let time = start;
  const attempts = [];
  const mailbox = createMailbox({ now: () => time, handoff: (attempt) => {
    attempts.push({ offset: time - start, ...attempt });
    return false;
  } });
  const input = noticeInput(time);
  const binding = bindingFor(input);
  assert.deepEqual(mailbox.enqueue(input), { state: "QUEUED", attempts: 0 });
  const offsets = [0, 60_000, 360_000, 1_260_000, 4_860_000];
  for (const [index, offset] of offsets.entries()) {
    if (index > 0) {
      time = start + offset - 1;
      mailbox.tick();
      assert.equal(attempts.length, index);
    }
    time = start + offset;
    mailbox.tick();
    assert.deepEqual(mailbox.receipt(binding), { state: "HANDED_OFF", attempts: index + 1 });
    await flush();
    assert.equal(mailbox.receipt(binding).state, index === 4 ? "FAILED_FINAL" : "FAILED_RETRYABLE");
  }
  assert.deepEqual(attempts.map(({ offset }) => offset), offsets);
  assert.deepEqual(offsets.map((offset, i) => offset - (offsets[i - 1] ?? 0)), [0, 60_000, 300_000, 900_000, 3_600_000]);
  assert.deepEqual(attempts.map(({ attempt_number }) => attempt_number), [1, 2, 3, 4, 5]);
  assert.deepEqual(mailbox.enqueue(input), { state: "FAILED_FINAL", attempts: 5 });
  assert.throws(() => mailbox.enqueue({
    ...input, committed_at: new Date(start - 1).toISOString(),
  }), { status: 409 });
  time = start + DAY;
  assert.deepEqual(mailbox.receipt(binding), { state: "DELETED", attempts: 5 });
  assert.throws(() => mailbox.issue(binding), { status: 409 });
  time = start + 30 * DAY - 1;
  assert.equal(mailbox.receipt(binding).state, "DELETED");
  time++;
  assert.throws(() => mailbox.receipt(binding), { status: 404 });
});

test("CTR-015 times out a missing acknowledgement and ignores a late success", async () => {
  let time = start;
  let acknowledge;
  const mailbox = createMailbox({
    now: () => time, handoff: () => new Promise((resolve) => { acknowledge = resolve; }),
  });
  const input = noticeInput(time);
  const binding = bindingFor(input);
  mailbox.enqueue(input);
  mailbox.tick();
  await flush();
  time += 29_999;
  assert.equal(mailbox.receipt(binding).state, "HANDED_OFF");
  time++;
  assert.equal(mailbox.receipt(binding).state, "FAILED_RETRYABLE");
  acknowledge(true);
  await flush();
  assert.equal(mailbox.receipt(binding).state, "FAILED_RETRYABLE");
  time = start + DAY;
  assert.equal(mailbox.receipt(binding).state, "EXPIRED");
});

test("CTR-015 delivered payload and its challenge disappear by 24 hours", async () => {
  let time = start;
  const mailbox = createMailbox({ now: () => time });
  const input = noticeInput(time);
  const binding = bindingFor(input);
  mailbox.enqueue(input);
  mailbox.tick();
  await flush();
  time += DAY - 1;
  const { challenge, expires_at } = mailbox.issue(binding);
  assert.equal(Date.parse(expires_at), start + DAY);
  time++;
  assert.equal(mailbox.receipt(binding).state, "DELETED");
  assert.throws(() => mailbox.read(binding, challenge), { status: 403 });
});

async function assertRefusal(response, state, status, original) {
  assert.equal(response.status, status);
  const html = await response.text();
  assert.match(html, new RegExp(`data-state="${state}"`));
  assert.doesNotMatch(html, content);
  assert.ok(!html.includes(original));
  assert.equal(response.headers.get("set-cookie"), null);
  return html;
}

test("consumed challenge reveals zero content", async (t) => {
  const app = await subject(t, "mailbox");
  const access = await delivered(app);
  const browser = await app.browser();
  const attempts = await Promise.all([browser.post("/read", access), browser.post("/read", access)]);
  assert.deepEqual(attempts.map((r) => r.status).sort(), [200, 403]);
  const ok = await attempts.find((r) => r.ok).text();
  assert.match(ok, content);
  assert.ok(!ok.includes(access.challenge));
  await assertRefusal(attempts.find((r) => !r.ok), "refused", 403, access.challenge);
  const { challenge, ...binding } = access;
  assert.equal((await app.machine("/api/challenge", binding)).status, 409);
  assert.deepEqual(await (await app.machine("/api/receipt", binding)).json(), { state: "DELIVERED", attempts: 1 });
});

test("expired challenge reveals zero content", async (t) => {
  const app = await subject(t, "mailbox");
  const access = await delivered(app);
  const browser = await app.browser();
  app.advance(300_000);
  const html = await assertRefusal(await browser.post("/read", access), "expired", 410, access.challenge);
  assert.match(html, /Ask the sender for a new code\./);
  assert.match(html, /Поискайте нов код от подателя на известието\./);
});

test("an expired Mailbox session offers a localized return link without a form or hidden data", async (t) => {
  const app = await subject(t, "mailbox");
  const access = await delivered(app);
  const browser = await app.browser("bg");
  app.advance(15 * 60_000);
  const html = await assertRefusal(await browser.post("/read", access), "refused", 403, access.challenge);
  assert.match(html, /<a class="recovery" href="\/\?lang=bg">Към началната страница<\/a>/);
  assert.match(html, /<a class="recovery" href="\/\?lang=en">Return to the start page<\/a>/);
  assert.doesNotMatch(html, /<form|name="csrf"/);
});

test("wrong run reveals zero content", async (t) => {
  const app = await subject(t, "mailbox");
  const access = await delivered(app);
  const browser = await app.browser();
  await assertRefusal(await browser.post("/read", { ...access, run_id: opaque(16) }), "refused", 403, access.challenge);
  assert.equal((await browser.post("/read", access)).status, 200);
});

test("wrong destination reveals zero content", async (t) => {
  const app = await subject(t, "mailbox");
  const access = await delivered(app);
  const browser = await app.browser();
  await assertRefusal(await browser.post("/read", { ...access, destination: opaque(16) }), "refused", 403, access.challenge);
  assert.equal((await browser.post("/read", access)).status, 200);
});

test("guessed challenge reveals zero content", async (t) => {
  const app = await subject(t, "mailbox");
  const access = await delivered(app);
  const browser = await app.browser();
  await assertRefusal(await browser.post("/read", { ...access, challenge: opaque(32) }), "refused", 403, access.challenge);
  assert.equal((await browser.post("/read", access)).status, 200);
});

test("mailbox binds Origin, CSRF, authority and read action and exposes no lookup surface", async (t) => {
  const app = await subject(t, "mailbox");
  const access = await delivered(app);
  const browser = await app.browser();
  for (const headers of [
    { origin: "null" }, { origin: "https://other.test" }, { cookie: "" }, { "sec-fetch-site": "cross-site" },
  ]) await assertRefusal(await browser.post("/read", access, headers), "refused", 403, access.challenge);
  for (const override of [{ csrf: "" }, { read_action: "RESET_ACCOUNT" }]) {
    await assertRefusal(await browser.post("/read", { ...access, ...override }), "refused", 403, access.challenge);
  }
  for (const path of ["/mailboxes", "/search", "/api/notice"]) assert.equal((await app.get(path)).status, 404);
  const result = await browser.post("/read", access);
  assert.equal(result.status, 200);
  assert.equal(result.headers.get("cache-control"), "no-store");
  assert.equal(result.headers.get("referrer-policy"), "strict-origin");
  assert.match(result.headers.get("content-security-policy"), /default-src 'none'.*frame-ancestors 'none'.*form-action 'self'/);
  for (const header of ["set-cookie", "location", "access-control-allow-origin"]) assert.equal(result.headers.get(header), null);
  assert.ok(!(await result.text()).includes(access.challenge));
});

async function startMockSmtp(t, { rejectRcpt = false } = {}) {
  const commands = [];
  let messageData = "";
  const sockets = new Set();
  let resolveDone;
  const done = new Promise((resolve) => { resolveDone = resolve; });

  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = "";
    let inData = false;
    socket.write("220 127.0.0.1 ESMTP\r\n");
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf-8");
      while (true) {
        if (inData) {
          const endIdx = buffer.indexOf("\r\n.\r\n");
          if (endIdx === -1) break;
          messageData = buffer.slice(0, endIdx);
          buffer = buffer.slice(endIdx + 5);
          inData = false;
          socket.write("250 2.0.0 OK queued\r\n");
          resolveDone();
          continue;
        }
        const lineIdx = buffer.indexOf("\r\n");
        if (lineIdx === -1) break;
        const line = buffer.slice(0, lineIdx);
        buffer = buffer.slice(lineIdx + 2);
        commands.push(line);
        if (/^EHLO\b/i.test(line)) {
          socket.write("250-127.0.0.1\r\n250 AUTH PLAIN\r\n");
        } else if (/^AUTH PLAIN\b/i.test(line)) {
          socket.write("235 2.7.0 Authentication successful\r\n");
        } else if (/^MAIL FROM:/i.test(line)) {
          socket.write("250 2.1.0 OK\r\n");
        } else if (/^RCPT TO:/i.test(line)) {
          if (rejectRcpt) {
            socket.write("550 5.1.1 Mailbox unavailable\r\n");
            resolveDone();
          } else {
            socket.write("250 2.1.5 OK\r\n");
          }
        } else if (/^DATA$/i.test(line)) {
          inData = true;
          socket.write("354 End data with <CR><LF>.<CR><LF>\r\n");
        } else if (/^QUIT$/i.test(line)) {
          socket.write("221 2.0.0 Bye\r\n");
          socket.end();
        } else {
          socket.write("502 Command not implemented\r\n");
        }
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  });
  return { port: server.address().port, commands, getMessage: () => messageData, done };
}

test("SMTP handoff delivers bilingual notice over real loopback SMTP with AUTH PLAIN", async (t) => {
  const smtp = await startMockSmtp(t);
  let time = start;
  const handoff = createSmtpHandoff({
    BGOW_SMTP_HOST: "127.0.0.1",
    BGOW_SMTP_PORT: String(smtp.port),
    BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
    BGOW_SMTP_TO: "holder@bg-open-wallet.test",
    BGOW_SMTP_USER: "demo-user",
    BGOW_SMTP_PASS: "demo-secret",
    BGOW_SMTP_SECURE: "plain",
  });
  const mailbox = createMailbox({ now: () => time, handoff });
  const input = noticeInput(time);
  const binding = bindingFor(input);
  mailbox.enqueue(input);
  mailbox.tick();
  await smtp.done;
  for (let i = 0; i < 20 && mailbox.receipt(binding).state === "HANDED_OFF"; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.deepEqual(mailbox.receipt(binding), { state: "DELIVERED", attempts: 1 });
  const expectedAuth = `AUTH PLAIN ${Buffer.from("\0demo-user\0demo-secret", "utf-8").toString("base64")}`;
  assert.equal(smtp.commands[0], "EHLO bg-open-wallet.local");
  assert.equal(smtp.commands[1], expectedAuth);
  assert.equal(smtp.commands[2], "MAIL FROM:<noreply@bg-open-wallet.test>");
  assert.equal(smtp.commands[3], "RCPT TO:<holder@bg-open-wallet.test>");
  assert.equal(smtp.commands[4], "DATA");
  const message = smtp.getMessage();
  assert.match(message, /From: <noreply@bg-open-wallet\.test>/);
  assert.match(message, /To: <holder@bg-open-wallet\.test>/);
  assert.match(message, /Subject: =\?UTF-8\?B\?/);
  assert.ok(message.includes("Достъпът до портфейла от това устройство е окончателно прекратен."));
  assert.ok(message.includes("This device's access to the wallet has been permanently revoked."));
});

test("SMTP 550 error transitions mailbox delivery to FAILED_RETRYABLE", async (t) => {
  const smtp = await startMockSmtp(t, { rejectRcpt: true });
  await assert.rejects(() => sendSmtpMail({
    host: "127.0.0.1",
    port: smtp.port,
    from: "noreply@bg-open-wallet.test",
    to: "missing@bg-open-wallet.test",
    subject: "Test",
    body: "Body",
    secure: "plain",
  }), /SMTP error 550/);

  const smtpForMailbox = await startMockSmtp(t, { rejectRcpt: true });
  let time = start;
  const handoff = createSmtpHandoff({
    BGOW_SMTP_HOST: "127.0.0.1",
    BGOW_SMTP_PORT: String(smtpForMailbox.port),
    BGOW_SMTP_FROM: "noreply@bg-open-wallet.test",
    BGOW_SMTP_TO: "missing@bg-open-wallet.test",
    BGOW_SMTP_SECURE: "plain",
  });
  const mailbox = createMailbox({ now: () => time, handoff });
  const input = noticeInput(time);
  const binding = bindingFor(input);
  mailbox.enqueue(input);
  mailbox.tick();
  await smtpForMailbox.done;
  for (let i = 0; i < 20 && mailbox.receipt(binding).state === "HANDED_OFF"; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.deepEqual(mailbox.receipt(binding), { state: "FAILED_RETRYABLE", attempts: 1 });
});

test("sendSmtpMail fails closed for plaintext SMTP on non-loopback hosts", async () => {
  await assert.rejects(() => sendSmtpMail({
    host: "smtp.example.test",
    port: 25,
    from: "noreply@bg-open-wallet.test",
    to: "holder@bg-open-wallet.test",
    subject: "Test",
    body: "Body",
    secure: "plain",
  }), /Plaintext SMTP is only permitted for loopback hosts/);
});
