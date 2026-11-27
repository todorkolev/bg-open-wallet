import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";

import { java, preparePortalFixtures } from "../../integration/accessibility/portal-fixtures.mjs";
import { createOperatorPeers, HOST, moduleConfig, MODULE_IDS, operatorOrigin, reply } from "./local-peers.mjs";

const run = promisify(execFile);

export async function listen(server, port = 0) {
  server.listen(port, HOST);
  await once(server, "listening");
  return `http://${HOST}:${server.address().port}`;
}

export async function closeServer(server) {
  if (!server?.listening) return;
  const stopped = once(server, "close");
  server.close();
  server.closeAllConnections();
  await stopped;
}

function operatorIndex(response, port) {
  const links = MODULE_IDS.map(id => {
    const base = operatorOrigin(id, port) + moduleConfig(id).path;
    return `<li>${id} · <a href="${base}?lang=bg" lang="bg">Български</a> · <a href="${base}?lang=en" lang="en">English</a></li>`;
  }).join("");
  reply(response, 200, `<!doctype html><html lang="bg"><meta charset="utf-8"><title>Операторски портал / Operator portal</title>
<h1>Операторски портал <span lang="en">/ Operator portal</span></h1><ul>${links}</ul></html>`, {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "referrer-policy": "no-referrer",
  });
}

function operatorEdge(peers, modules) {
  const edge = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, (incoming, response) => {
    const { port } = edge.address();
    const raw = incoming.url ?? "";
    if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return reply(response, 400);
    const url = new URL(raw, "http://" + HOST);
    if (incoming.headers.host === `${HOST}:${port}` && incoming.method === "GET") {
      if (url.pathname === "/") return operatorIndex(response, port);
      if (url.pathname === "/oidc/auth") return peers.authorize(url, response, port);
    }
    const id = [...modules.keys()].find(key => incoming.headers.host === new URL(operatorOrigin(key, port)).host);
    if (!id) return reply(response, 421);
    const config = moduleConfig(id);
    const headers = { ...incoming.headers, host: new URL(config.origin).host, "x-forwarded-proto": "https" };
    delete headers["x-forwarded-host"];
    delete headers["x-forwarded-for"];
    delete headers.forwarded;
    if (headers.origin !== undefined) headers.origin = headers.origin === operatorOrigin(id, port) ? config.origin : "null";
    const authorizationUrl = location => `http://${HOST}:${port}/oidc/auth${new URL(location).search}`;
    const peer = httpRequest({ hostname: HOST, port: modules.get(id), method: incoming.method,
      path: raw, headers, timeout: 10_000 }, async upstream => {
      const outgoing = { ...upstream.headers };
      if (outgoing.location?.startsWith(peers.origin() + peers.oidcPath + "?")) {
        outgoing.location = authorizationUrl(outgoing.location);
      }
      if (url.pathname === config.auth + "/login" && upstream.statusCode === 200) {
        try {
          const chunks = [];
          for await (const chunk of upstream) chunks.push(chunk);
          const data = JSON.parse(Buffer.concat(chunks));
          const body = JSON.stringify({ authorizationUrl: authorizationUrl(data.authorizationUrl) });
          outgoing["content-length"] = Buffer.byteLength(body);
          response.writeHead(200, outgoing).end(body);
        } catch {
          if (!response.headersSent) reply(response, 502);
        }
      } else {
        response.writeHead(upstream.statusCode, outgoing);
        upstream.on("error", error => response.destroy(error));
        upstream.pipe(response);
      }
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

export async function startOperatorStack({ port = 0, smoke = false, writable = false, buildRoot, signal } = {}) {
  buildRoot ??= await preparePortalFixtures([], { operator: true, signal });
  const distribution = join(buildRoot, "apps/operator-portal/build/operator-bff");
  const directory = await mkdtemp(join(tmpdir(), "bgow-demo-operator-"));
  const cert = join(directory, "peer.crt");
  const identity = join(directory, "peer.p12");
  const trust = join(directory, "trust.p12");
  const children = [];
  let peers, edge;
  const close = async () => {
    await closeServer(edge);
    await Promise.all(children.map(({ child, stopped }) => { child.kill(); return stopped; }));
    await closeServer(peers?.server);
    await rm(directory, { recursive: true, force: true });
  };
  try {
    signal?.throwIfAborted();
    const keytool = process.env.JAVA_HOME ? join(dirname(java()), "keytool") : "keytool";
    const password = "changeit";
    const credentials = ["-alias", "operator-peer", "-storetype", "PKCS12", "-storepass", password];
    await run(keytool, ["-genkeypair", ...credentials, "-keystore", identity, "-dname", "CN=Local Operator peer",
      "-keyalg", "EC", "-groupname", "secp256r1", "-validity", "1", "-ext", "SAN=ip:127.0.0.1"], { signal });
    await run(keytool, ["-exportcert", ...credentials, "-keystore", identity, "-file", cert], { signal });
    await run(keytool, ["-importcert", "-noprompt", ...credentials, "-file", cert, "-keystore", trust], { signal });
    peers = createOperatorPeers({ smoke, writable, tls: { pfx: await readFile(identity), passphrase: password } });
    await listen(peers.server);
    const modules = new Map();
    for (const id of MODULE_IDS) {
      signal?.throwIfAborted();
      const child = spawn(java(), [
        "-XX:ActiveProcessorCount=2", "-Djavax.net.ssl.trustStore=" + trust, "-Djavax.net.ssl.trustStorePassword=changeit",
        "-cp", join(distribution, "classes") + ":" + join(distribution, "lib/*"),
        "bg.openwallet.apps.operatorportal.OperatorBffServerKt", "--serve-static=true",
      ], { cwd: distribution, stdio: ["ignore", "pipe", "inherit"], env: {
        ...process.env, OPERATOR_MODULE: id, OPERATOR_PORT: "0", OPERATOR_BIND_ADDRESS: HOST,
        OPERATOR_ORIGIN: moduleConfig(id).origin, OPERATOR_TRUSTED_PROXY_CIDRS: "127.0.0.1/32",
        OPERATOR_ISSUER: peers.issuer(), OPERATOR_BACKEND_ORIGIN: peers.origin(), OPERATOR_BACKEND_WRITES: String(writable),
      } });
      const stopped = new Promise(resolve => child.once("close", resolve));
      children.push({ child, stopped });
      const output = createInterface({ input: child.stdout });
      try {
        const waitSignal = signal ? AbortSignal.any([signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000);
        const [line] = await Promise.race([
          once(output, "line", { signal: waitSignal }),
          stopped.then(code => { throw new Error(`Operator BFF ${id} exited (${code})`); }),
        ]);
        const match = /^OPERATOR_PORT (\d+)$/.exec(line);
        if (!match) throw new Error(`Missing Operator BFF port for ${id}`);
        modules.set(id, Number(match[1]));
      } finally { output.close(); }
    }
    edge = operatorEdge(peers, modules);
    const origin = await listen(edge, port);
    return { origin, port: edge.address().port, peers, close };
  } catch (error) {
    await close();
    throw error;
  }
}
