# Synthetic mailbox and TS12 payment demo

Use the repository's pinned Node runtime. Both applications use process memory
for their state and expose handler factories for the testkit demo edge. The
mailbox returns synthetic delivery receipts. The payment page simulates
wallet, PSP and payment events.

## Mailbox

From the repository root, generate a fixture-only ingress key and start the
receiver in one terminal.

```sh
export BGOW_MAILBOX_INGRESS_KEY="$(node -p 'require("node:crypto").randomBytes(32).toString("base64url")')"
BGOW_DEMO_ORIGIN=http://127.0.0.1:8080 node packages/testkit/demo/server.mjs mailbox &
```

In that terminal, enqueue a notice, wait for its delivery receipt, and issue the
one-time read details.

```sh
node --input-type=module <<'NODE'
import { randomBytes } from "node:crypto";
import { canonicalize } from "./packages/testkit/onboarding/oracle/evaluator/jcs.mjs";

const run_id = randomBytes(16).toString("base64url");
const destination = randomBytes(16).toString("base64url");
const timestamp = new Date().toISOString();
const binding = { run_id, destination, read_action: "READ_LIFECYCLE_NOTICE" };
async function post(path, value) {
  const response = await fetch("http://127.0.0.1:8080" + path, {
    method: "POST",
    headers: {
      authorization: "Bearer " + process.env.BGOW_MAILBOX_INGRESS_KEY,
      "content-type": "application/json",
    },
    body: canonicalize(value),
  });
  if (!response.ok) throw new Error(`Fixture request failed (${response.status})`);
  return response.json();
}
await post("/api/notice", {
  contract_id: "CTR-015", profile: "synthetic-notification-sink-v1",
  run_id, destination, template_id: "UNIT_REVOKED_BG_EN_V1",
  committed_at: timestamp, queued_at: timestamp,
});
for (let i = 0; i < 10; i++) {
  const { state } = await post("/api/receipt", binding);
  if (state === "DELIVERED") break;
  await new Promise(resolve => setTimeout(resolve, 250));
}
const { challenge } = await post("/api/challenge", binding);
process.stdout.write(`Run: ${run_id}\nDestination: ${destination}\nOne-time code: ${challenge}\n`);
NODE
```

Open `http://127.0.0.1:8080/` in Chromium. Choose a language and paste the
three values into the form. Submit once to see the lifecycle notice. A second
submission with the same code is refused. The viewer sends the code only in a
same-origin POST, clears the field immediately, and keeps the page URL fixed.

The fixture admin API accepts canonical JSON and the configured bearer key.
Run and destination are opaque 128-bit values. The sender supplies the
synthetic commit and enqueue times. The receiver validates the 60-second
bound and owns the in-memory retries and receipt. Challenge issuance is limited
to one per delivered notice. The deployment origin defaults to
`https://mailbox.bg-open-wallet.test`.

### Optional SMTP handoff

By default, queued notices are acknowledged in memory. To hand off the
bilingual lifecycle notice template to a real SMTP server, configure:

- `BGOW_SMTP_HOST`: SMTP server hostname (enables SMTP delivery when set).
- `BGOW_SMTP_FROM` / `BGOW_SMTP_TO`: Sender and recipient addresses (required when `BGOW_SMTP_HOST` is set).
- `BGOW_SMTP_PORT`: Server port (defaults to `465` for `tls`, `587` otherwise).
- `BGOW_SMTP_USER` / `BGOW_SMTP_PASS`: Optional `AUTH PLAIN` credentials.
- `BGOW_SMTP_SECURE`: `starttls` (default), `tls` (default on port `465`), or `plain` (permitted for loopback hosts only).

## Payment

```sh
BGOW_DEMO_PORT=8081 BGOW_DEMO_ORIGIN=http://127.0.0.1:8081 node packages/testkit/demo/server.mjs payment
```

Open `http://127.0.0.1:8081/`. Select a TS12 operation and review the exact
authorized payload and its binding. Simulate successful wallet authentication
and observe `NOT_STARTED` in the settlement field. A separate PSP
acknowledgement enables explicit settlement or decline for a payment request.
To demonstrate an outage or cancellation, start a new operation and choose the
corresponding result. The deployment origin defaults to
`https://payment.rp.bg-open-wallet.test`.

For the demo peer, mount `createPaymentHandler` with its configured origin
inside the payment RP and call `demo.tick()` periodically when providing a
shared `createPaymentDemo` instance. For a mailbox edge, use
`mailboxServer` with the fixture ingress key and fixed external origin.

## Verification

With the root lock's axe-core installed and the pinned headless Chrome
provisioned under `/work/web-dependencies`, run the HTTP, unit and browser tests.

```sh
node --test packages/testkit/demo/*.test.mjs
```

`BGOW_TESTKIT_CHROME` can point to another installation of the pinned Chrome.
`BGOW_TESTKIT_AXE_ROOT` can point to a directory containing
`node_modules/axe-core` at the root lock's version.
The existing portable conformance tests under `packages/testkit/conformance`
also require the Android, iOS and YAML runners provisioned by
`:portable-conformance-e2e:portableConformanceTest`.
