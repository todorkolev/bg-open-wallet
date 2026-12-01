import { createServer } from "node:http";
import { pathToFileURL } from "node:url";
import { preparePortalFixtures, startPortalFixture } from "../../integration/accessibility/portal-fixtures.mjs";
import { portalHosts, portalHttp, verifyPortalBackend } from "../../integration/accessibility/portal-http.mjs";
import { createMailbox, createMailboxHandler } from "../../packages/testkit/demo/mailbox.mjs";
import { createPaymentDemo, createPaymentHandler } from "../../packages/testkit/demo/payment.mjs";
import { HOST, MODULE_IDS, moduleConfig, opaque, operatorOrigin, reply, SYNTHETIC } from "./local-peers.mjs";
import { closeServer, listen as listenServer, startOperatorStack } from "./operator-stack.mjs";
import { smokeStack } from "./smoke.mjs";

const SURFACES = [
  ["verifier", "Проверител / Verifier portal"],
  ["operator", "Оператор / Operator portal"],
  ["selfcare", "Самообслужване / Self-care portal"],
  ["mailbox", "Тестова пощенска кутия / Synthetic mailbox"],
  ["payment", "Тестови плащания TS12 / Synthetic PSP"],
];

const USAGE = `Usage: node scripts/demo/run-synthetic-stack.mjs [--port-base PORT | --smoke | --check-only]
PORT is the port before the first portal (default: 4100). Use 0 for ephemeral ports.
BGOW_DEMO_PORT_BASE and BGOW_DEMO_{VERIFIER,OPERATOR,SELFCARE,MAILBOX,PAYMENT}_PORT configure ports.
Smoke and check-only both start the five portals on ephemeral ports and check them over HTTP.`;

function portNumber(raw, name, limit = 65_535) {
  if (!/^\d+$/.test(raw) || Number(raw) > limit) throw new Error(`Invalid ${name}: expected a port from 0 to ${limit}`);
  return Number(raw);
}

function options(args, env) {
  let smoke = false;
  let cliBase;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--smoke" || arg === "--check-only") smoke = true;
    else if (arg === "--port-base" && cliBase === undefined && args[i + 1] !== undefined) {
      cliBase = portNumber(args[++i], "--port-base", 65_530);
    } else throw new Error(`Unexpected argument: ${arg}\n${USAGE}`);
  }
  const base = smoke ? 0 : cliBase ?? portNumber(env.BGOW_DEMO_PORT_BASE ?? "4100", "BGOW_DEMO_PORT_BASE", 65_530);
  const ports = Object.fromEntries(SURFACES.map(([id], index) => {
    const key = `BGOW_DEMO_${id.toUpperCase()}_PORT`;
    const fallback = base === 0 ? 0 : base + index + 1;
    return [id, smoke ? 0 : env[key] === undefined ? fallback : portNumber(env[key], key)];
  }));
  const fixed = Object.values(ports).filter(Boolean);
  if (new Set(fixed).size !== fixed.length) throw new Error("Portal ports must be distinct.");
  return { smoke, ports };
}

function verifierConfiguration(env) {
  const { BGOW_VERIFIER_BACKEND_URL: backend, BGOW_VERIFIER_RUN_ID: runId, BGOW_VERIFIER_BACKEND_TOKEN: token } = env;
  if ([backend, runId, token].every((value) => value === undefined)) return {};
  if (!backend || !runId || !token) throw new Error("Set BGOW_VERIFIER_BACKEND_URL, BGOW_VERIFIER_RUN_ID and BGOW_VERIFIER_BACKEND_TOKEN together.");
  const url = new URL(backend);
  if (!["127.0.0.1", "[::1]"].includes(url.hostname) || url.href !== url.origin + "/" ||
      !["http:", "https:"].includes(url.protocol)) {
    throw new Error("BGOW_VERIFIER_BACKEND_URL must be a bare loopback HTTP(S) origin.");
  }
  if (!/^[A-Za-z0-9_-]{21}[AQgw]$/.test(runId) || !/^[A-Za-z0-9_-]{32,256}$/.test(token)) {
    throw new Error("Invalid external verifier run or token format.");
  }
  return { backend: url.origin, runId, token };
}

export function localPortal(name, upstream) {
  const forward = portalHttp(name, upstream);
  const edge = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, async (request, response) => {
    try {
      const expected = `${HOST}:${edge.address().port}`;
      if (request.headers.host !== expected) return reply(response, 421);
      const path = request.url ?? "";
      if (!path.startsWith("/") || path.startsWith("//") || path.includes("\\")) return reply(response, 400);
      const headers = new Headers(request.headers);
      const origin = headers.get("origin");
      if (origin !== null) {
        headers.set("origin", origin === "http://" + expected ? "https://" + portalHosts[name] : "null");
      }
      const chunks = [];
      let size = 0;
      let tooLarge = false;
      for await (const chunk of request.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > 65_536) {
          tooLarge = true;
          break;
        }
        chunks.push(chunk);
      }
      if (tooLarge) {
        request.resume();
        return reply(response, 413, undefined, { connection: "close" });
      }
      const result = await forward(path, request.method, headers, size ? Buffer.concat(chunks) : undefined);
      response.writeHead(result.status, result.headers).end(result.body);
    } catch {
      if (!response.headersSent) reply(response, 502, { error: "PORTAL_UNAVAILABLE" });
    }
  });
  return edge;
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ["--help", "-h"].includes(args[0])) return console.log(USAGE);
  const { smoke, ports } = options(args, process.env);
  const verifier = verifierConfiguration(process.env);
  const mailboxKey = process.env.BGOW_MAILBOX_INGRESS_KEY ?? opaque();
  if (!/^[A-Za-z0-9_-]{43}$/.test(mailboxKey) || Buffer.from(mailboxKey, "base64url").toString("base64url") !== mailboxKey) {
    throw new Error("BGOW_MAILBOX_INGRESS_KEY must encode 32 bytes as unpadded base64url.");
  }

  const timers = [];
  const stop = new AbortController();
  const onInterrupt = () => stop.abort("SIGINT");
  const onTerminate = () => stop.abort("SIGTERM");
  process.once("SIGINT", onInterrupt);
  process.once("SIGTERM", onTerminate);
  const cleanups = [];

  async function listen(server, port = 0) {
    stop.signal.throwIfAborted();
    const origin = await listenServer(server, port);
    cleanups.push(() => closeServer(server));
    return origin;
  }

  async function demo(port, state, createHandler) {
    let handler;
    const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 },
      (request, response) => handler ? handler(request, response) : reply(response, 503));
    const origin = await listen(server, port);
    handler = createHandler(origin);
    timers.push(setInterval(state.tick, 1_000).unref());
    return origin;
  }

  try {
    if (verifier.backend) await verifyPortalBackend(verifier, stop.signal);
    const fixtureNames = verifier.backend ? ["selfcare"] : ["selfcare", "verifier"];
    const buildRoot = await preparePortalFixtures(fixtureNames, { operator: true, signal: stop.signal });
    const mailbox = createMailbox();
    const mailboxUrl = await demo(ports.mailbox, mailbox, (origin) => createMailboxHandler({ origin, key: mailboxKey, mailbox }));
    const selfcare = await startPortalFixture("selfcare", buildRoot, { interactive: true, mailboxUrl, signal: stop.signal });
    cleanups.push(selfcare.close);
    let verifierBackend = verifier.backend;
    if (!verifierBackend) {
      const fixture = await startPortalFixture("verifier", buildRoot, { interactive: true, signal: stop.signal });
      verifierBackend = fixture.base;
      cleanups.push(fixture.close);
    }
    const operator = await startOperatorStack({ port: ports.operator, smoke, buildRoot, signal: stop.signal });
    cleanups.push(operator.close);

    const payment = createPaymentDemo();
    const origins = {
      verifier: await listen(localPortal("verifier", verifierBackend), ports.verifier),
      operator: operator.origin,
      selfcare: await listen(localPortal("selfcare", selfcare.base), ports.selfcare),
      mailbox: mailboxUrl,
      payment: await demo(ports.payment, payment, (origin) => createPaymentHandler({ origin, demo: payment })),
    };
    const operatorPort = Number(new URL(origins.operator).port);
    console.log(`\nSYNTHETIC_FULL_V1 · ${SYNTHETIC}`);
    console.log("Локални портали / Local portals");
    for (const [id, label] of SURFACES) console.log(`  ${label.padEnd(48)} ${origins[id]}/`);
    for (const id of MODULE_IDS) console.log(`    ${id.padEnd(46)} ${operatorOrigin(id, operatorPort)}${moduleConfig(id).path}`);
    console.log(`  Verifier backend · ${verifier.backend ? "external loopback service" : "synthetic verifier authority"}`);
    console.log("  Operator dependencies · synthetic OIDC issuer and read-only projections\n");
    if (smoke) {
      if (!(await smokeStack({ origins, operatorPort, mailboxKey, signal: stop.signal }))) process.exitCode = 1;
    } else if (!stop.signal.aborted) {
      console.log("Спиране / Stop with Ctrl+C.");
      await new Promise((resolve) => stop.signal.addEventListener("abort", resolve, { once: true }));
    }
  } catch (error) {
    if (!stop.signal.aborted) throw error;
  } finally {
    for (const timer of timers) clearInterval(timer);
    try {
      const results = await Promise.allSettled(cleanups.reverse().map(close => close()));
      const failed = results.find(result => result.status === "rejected");
      if (failed) throw failed.reason;
    } finally {
      process.off("SIGINT", onInterrupt);
      process.off("SIGTERM", onTerminate);
    }
  }
  if (stop.signal.aborted && smoke) process.exitCode = stop.signal.reason === "SIGINT" ? 130 : 143;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`Synthetic stack failed: ${error.message}`);
    process.exitCode = 1;
  });
}
