import { createServer } from "node:http";
import { pathToFileURL } from "node:url";
import { createMailbox, createMailboxHandler, MAILBOX_ORIGIN } from "./mailbox.mjs";
import { createPaymentDemo, createPaymentHandler, PAYMENT_ORIGIN } from "./payment.mjs";
import { createSmtpHandoff } from "./smtp.mjs";

export function mailboxServer(options = {}) {
  const handoff = options.handoff ?? createSmtpHandoff(options.env ?? process.env);
  const mailbox = options.mailbox ?? createMailbox({ ...options, ...(handoff ? { handoff } : {}) });
  return server(createMailboxHandler({ ...options, mailbox }), mailbox.tick);
}

export function paymentServer(options = {}) {
  const demo = options.demo ?? createPaymentDemo(options);
  return server(createPaymentHandler({ ...options, demo }), demo.tick);
}

function server(handler, tick) {
  const service = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, handler);
  let retention;
  service.on("listening", () => { retention = setInterval(tick, 1_000).unref(); });
  service.on("close", () => clearInterval(retention));
  return service;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const mode = process.argv[2];
  if (!["mailbox", "payment"].includes(mode)) throw new Error("Choose mailbox or payment.");
  const origin = process.env.BGOW_DEMO_ORIGIN ?? (mode === "mailbox" ? MAILBOX_ORIGIN : PAYMENT_ORIGIN);
  const options = { origin, key: process.env.BGOW_MAILBOX_INGRESS_KEY };
  if (options.key && !/^[A-Za-z0-9_-]{43}$/.test(options.key)) throw new Error("Invalid mailbox ingress configuration.");
  const service = mode === "mailbox" ? mailboxServer(options) : paymentServer(options);
  service.listen(Number(process.env.BGOW_DEMO_PORT ?? 8080), process.env.BGOW_DEMO_BIND ?? "127.0.0.1");
}
