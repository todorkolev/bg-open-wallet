import { mkdtemp, rm } from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createOperatorServer } from "../../apps/operator-portal/src/server.ts";
import { ModuleBackend } from "../../apps/operator-portal/src/backend.ts";
import { Keycloak } from "../../apps/operator-portal/src/oidc.ts";
import { moduleConfig } from "../../apps/operator-portal/src/profile.ts";
import { configuredVerifierApplication } from "../../apps/verifier/src/application.ts";
import { createVerifierServer } from "../../apps/verifier/src/server.ts";
import { createSelfCareServer } from "../../apps/selfcare-portal/src/server.ts";
import { createMailbox, createMailboxHandler } from "../../packages/testkit/demo/mailbox.mjs";
import { createPaymentDemo, createPaymentHandler } from "../../packages/testkit/demo/payment.mjs";
import { backendOrigin, createOperatorPeers, createVerifierPeer, HOST, ISSUER, MODULE_IDS, opaque,
  operatorOrigin, reply, seconds, SYNTHETIC } from "./local-peers.mjs";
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
  if ([backend, runId, token].every((value) => value === undefined)) return { runId: opaque(16), token: opaque() };
  if (!backend || !runId || !token) throw new Error("Set BGOW_VERIFIER_BACKEND_URL, BGOW_VERIFIER_RUN_ID and BGOW_VERIFIER_BACKEND_TOKEN together.");
  const url = new URL(backend);
  if (!["127.0.0.1", "[::1]"].includes(url.hostname) || url.href !== url.origin + "/" ||
      !["http:", "https:"].includes(url.protocol)) {
    throw new Error("BGOW_VERIFIER_BACKEND_URL must be a bare loopback HTTP(S) origin.");
  }
  return { backend: url.origin, runId, token };
}

function operatorIndex(response, port) {
  const links = MODULE_IDS.map((id) => {
    const base = operatorOrigin(id, port) + moduleConfig(id).path;
    return `<li>${id} · <a href="${base}?lang=bg" lang="bg">Български</a> · <a href="${base}?lang=en" lang="en">English</a></li>`;
  }).join("");
  reply(response, 200, `<!doctype html><html lang="bg"><meta charset="utf-8"><title>Операторски портал / Operator portal</title>
<h1>Операторски портал <span lang="en">/ Operator portal</span></h1><p lang="en">${SYNTHETIC}</p><ul>${links}</ul></html>`, {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "referrer-policy": "no-referrer",
  });
}

// Translate only the canonical host, same-origin form submissions and the fixed IdP redirect.
// Each module has a distinct browser cookie host and its own real Operator server/session store.
function operatorEdge(peers, modules) {
  const edge = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, (incoming, response) => {
    const { port } = edge.address();
    const raw = incoming.url ?? "";
    if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return reply(response, 400);
    const url = new URL(raw, "http://127.0.0.1");
    if (incoming.headers.host === `${HOST}:${port}` && incoming.method === "GET") {
      if (url.pathname === "/") return operatorIndex(response, port);
      if (url.pathname === "/oidc/auth") return peers.authorize(url, response, port);
    }
    const id = /^\/modules\/([a-z-]+)(?:\/|$)/.exec(url.pathname)?.[1];
    if (!modules.has(id)) return reply(response, 404);
    const origin = operatorOrigin(id, port);
    if (incoming.headers.host !== new URL(origin).host) return reply(response, 421);
    const config = moduleConfig(id);
    const headers = { ...incoming.headers, host: new URL(config.origin).host };
    if (headers.origin !== undefined) {
      // A caller cannot bypass the local Origin check by sending a canonical production-shaped value.
      headers.origin = headers.origin === origin ? config.origin : "null";
    }
    const peer = httpRequest({ hostname: HOST, port: modules.get(id), method: incoming.method,
      path: raw, headers, timeout: 10_000 }, (upstream) => {
      const outgoing = { ...upstream.headers };
      if (outgoing.location?.startsWith(ISSUER + "/")) {
        const target = new URL(outgoing.location);
        if (target.pathname === peers.oidcPath) outgoing.location = `http://${HOST}:${port}/oidc/auth${target.search}`;
      }
      response.writeHead(upstream.statusCode, outgoing);
      upstream.on("error", (error) => response.destroy(error));
      upstream.pipe(response);
    });
    peer.on("timeout", () => peer.destroy(new Error("Operator peer timed out")));
    peer.on("error", () => {
      if (response.headersSent) response.destroy();
      else reply(response, 502, { error: "OPERATOR_PEER_UNAVAILABLE" });
    });
    response.on("close", () => peer.destroy());
    incoming.on("error", () => peer.destroy());
    incoming.pipe(peer);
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

  const listeners = [];
  const timers = [];
  const stop = new AbortController();
  const onInterrupt = () => stop.abort("SIGINT");
  const onTerminate = () => stop.abort("SIGTERM");
  process.once("SIGINT", onInterrupt);
  process.once("SIGTERM", onTerminate);
  let directory;

  async function listen(server, port = 0) {
    stop.signal.throwIfAborted();
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, HOST, () => {
        server.off("error", reject);
        resolve();
      });
    });
    listeners.push(server);
    return `http://${HOST}:${server.address().port}`;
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
    directory = await mkdtemp(join(tmpdir(), "bgow-demo-"));
    const backend = verifier.backend ?? await listen(createVerifierPeer(verifier));
    const application = configuredVerifierApplication({
      BGOW_VERIFIER_BACKEND_URL: backend, BGOW_VERIFIER_RUN_ID: verifier.runId,
      BGOW_VERIFIER_BACKEND_TOKEN: verifier.token, BGOW_VERIFIER_SESSION_DIR: directory,
    });

    const peers = createOperatorPeers({ smoke });
    const peerOrigin = await listen(peers.server);
    const modules = new Map();
    for (const id of MODULE_IDS) {
      const oidc = new Keycloak(ISSUER, moduleConfig(id), seconds, peers.transport(new URL(ISSUER).origin, peerOrigin));
      const connector = new ModuleBackend(id, backendOrigin(id), peers.transport(backendOrigin(id), peerOrigin));
      const { server } = createOperatorServer(id, oidc, connector);
      await listen(server);
      modules.set(id, server.address().port);
    }

    const mailbox = createMailbox();
    const payment = createPaymentDemo();
    const origins = {
      verifier: await listen(createVerifierServer(application), ports.verifier),
      operator: await listen(operatorEdge(peers, modules), ports.operator),
      selfcare: await listen(createSelfCareServer(), ports.selfcare),
      mailbox: await demo(ports.mailbox, mailbox, (origin) => createMailboxHandler({ origin, key: mailboxKey, mailbox })),
      payment: await demo(ports.payment, payment, (origin) => createPaymentHandler({ origin, demo: payment })),
    };
    const operatorPort = Number(new URL(origins.operator).port);
    console.log(`\nSYNTHETIC_FULL_V1 · ${SYNTHETIC}`);
    console.log("Локални портали / Local portals");
    for (const [id, label] of SURFACES) console.log(`  ${label.padEnd(48)} ${origins[id]}/`);
    for (const id of MODULE_IDS) console.log(`    ${id.padEnd(46)} ${operatorOrigin(id, operatorPort)}${moduleConfig(id).path}`);
    console.log(`  Verifier backend · ${verifier.backend ? "external loopback service" : "request fixture (no credential validation)"}`);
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
      await Promise.all(listeners.reverse().map((server) => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
        server.closeAllConnections();
      })));
    } finally {
      if (directory) await rm(directory, { recursive: true, force: true });
      process.off("SIGINT", onInterrupt);
      process.off("SIGTERM", onTerminate);
    }
  }
  if (stop.signal.aborted && smoke) process.exitCode = stop.signal.reason === "SIGINT" ? 130 : 143;
}

main().catch((error) => {
  console.error(`Synthetic stack failed: ${error.message}`);
  process.exitCode = 1;
});
