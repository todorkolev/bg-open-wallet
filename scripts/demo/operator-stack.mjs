import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";

import { java, preparePortalFixtures } from "../../integration/accessibility/portal-fixtures.mjs";
import { createOperatorPeers, HOST, MODULE_COPY, moduleConfig, MODULE_IDS, operatorOrigin, reply } from "./local-peers.mjs";

const run = promisify(execFile);

const INDEX_STYLE = `
:root { color-scheme: light; font: 100%/1.6 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #15243b; background: #f5f7fc; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 54rem; padding: 1.25rem 1rem 2rem; }
header, main { border-radius: 1rem; padding: clamp(1.05rem, 3vw, 1.6rem); margin-bottom: 1rem; }
header { background: #13264a; color: #fff; border: 1px solid #0d1b36; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: .6rem 1rem; }
header h1 { font-size: clamp(1.35rem, 3.8vw, 1.85rem); margin: 0; line-height: 1.2; color: #fff; }
nav { display: flex; gap: .5rem; flex-wrap: wrap; }
header a { display: inline-flex; align-items: center; min-height: 2.5rem; padding: .25rem .85rem; border-radius: 999px; border: 1px solid #6b8cc7; background: #1e3a6d; color: #fff; text-decoration: none; font-weight: 600; }
header a:hover { background: #2c4f8e; }
header [aria-current="page"] { background: #e0eafd; color: #13264a; border-color: #e0eafd; font-weight: 750; }
main { background: #fff; border: 1px solid #cbd5e6; box-shadow: 0 8px 24px rgba(19, 38, 74, .06); }
main > p { margin-top: 0; color: #455470; }
ul { list-style: none; padding: 0; margin: 0; display: grid; gap: .85rem; }
li { padding: 1rem 1.1rem; border-radius: .85rem; border: 1px solid #cbd5e6; background: #f8fafe; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .75rem 1rem; }
.module-info { flex: 1 1 18rem; }
.module-info h2 { margin: 0 0 .25rem; font-size: 1.12rem; color: #13264a; }
.module-info p { margin: 0; font-size: .95rem; color: #455470; }
.module-links { display: flex; flex-wrap: wrap; gap: .5rem; }
.module-links a { display: inline-flex; align-items: center; min-height: 2.5rem; padding: .35rem .9rem; border-radius: .6rem; border: 1px solid #234477; text-decoration: none; font-weight: 650; }
.module-links a.primary { background: #234477; color: #fff; }
.module-links a.primary:hover { background: #1b355f; border-color: #1b355f; }
.module-links a.secondary { background: #fff; color: #234477; }
.module-links a.secondary:hover { background: #dce8ff; color: #132b52; }
:focus-visible { outline: .2rem solid #1d6fa5; outline-offset: .2rem; }
`;
const INDEX_CSP = `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'sha256-${createHash("sha256").update(INDEX_STYLE).digest("base64")}'`;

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

function operatorIndex(response, port, requestedLang) {
  const lang = requestedLang === "en" ? "en" : "bg";
  const title = lang === "en" ? "Operator portal" : "Операторски портал";
  const intro = lang === "en"
    ? "Choose an isolated operator module below. Each module uses its own origin and role checks."
    : "Изберете изолиран операторски модул по-долу. Всеки модул използва собствен адрес и проверка на ролите.";
  const navLabel = lang === "en" ? "Language" : "Език";
  const openBg = (name) => `${name} — Български`;
  const openEn = (name) => `${name} — English`;
  const items = MODULE_IDS.map((id) => {
    const base = operatorOrigin(id, port) + moduleConfig(id).path;
    const copy = MODULE_COPY[id][lang];
    const bgTitle = MODULE_COPY[id].bg.title;
    const enTitle = MODULE_COPY[id].en.title;
    return `<li><div class="module-info"><h2>${copy.title}</h2><p>${copy.description}</p></div><div class="module-links"><a class="${lang === "bg" ? "primary" : "secondary"}" href="${base}?lang=bg" lang="bg" aria-label="${openBg(bgTitle)}">Български</a><a class="${lang === "en" ? "primary" : "secondary"}" href="${base}?lang=en" lang="en" aria-label="${openEn(enTitle)}">English</a></div></li>`;
  }).join("");
  reply(response, 200, `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><style>${INDEX_STYLE}</style></head><body><header><h1>${title}</h1><nav aria-label="${navLabel}"><a href="/?lang=bg" lang="bg"${lang === "bg" ? ' aria-current="page"' : ""}>Български</a><a href="/?lang=en" lang="en"${lang === "en" ? ' aria-current="page"' : ""}>English</a></nav></header><main><p>${intro}</p><ul>${items}</ul></main></body></html>`, {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": INDEX_CSP,
    "referrer-policy": "no-referrer",
  });
}

const MAX_LOGIN_BODY_BYTES = 16_384;

export function operatorEdge(peers, modules) {
  const edge = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, (incoming, response) => {
    const { port } = edge.address();
    const raw = incoming.url ?? "";
    if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return reply(response, 400);
    const url = new URL(raw, "http://" + HOST);
    if (incoming.headers.host === `${HOST}:${port}`) {
      if (incoming.method === "GET") {
        if (url.pathname === "/") return operatorIndex(response, port, url.searchParams.get("lang"));
        if (url.pathname === "/oidc/auth") return peers.authorize(url, response, port);
      }
      return reply(response, 404, { error: "ROUTE_NOT_FOUND" });
    }
    const id = [...modules.keys()].find(key => incoming.headers.host === new URL(operatorOrigin(key, port)).host);
    if (!id) return reply(response, 421);
    const config = moduleConfig(id);
    const headers = { ...incoming.headers, host: new URL(config.origin).host, "x-forwarded-proto": "https" };
    delete headers["x-forwarded-host"];
    delete headers["x-forwarded-for"];
    delete headers.forwarded;
    if (headers.origin !== undefined) headers.origin = headers.origin === operatorOrigin(id, port) ? config.origin : "null";
    const expectedOidcPrefix = peers.origin() + peers.oidcPath + "?";
    const authorizationUrl = location => `http://${HOST}:${port}/oidc/auth${new URL(location).search}`;
    const peer = httpRequest({ hostname: HOST, port: modules.get(id), method: incoming.method,
      path: raw, headers, timeout: 10_000 }, async upstream => {
      const outgoing = { ...upstream.headers };
      if (outgoing.location?.startsWith(expectedOidcPrefix)) {
        outgoing.location = authorizationUrl(outgoing.location);
      }
      if (url.pathname === config.auth + "/login" && upstream.statusCode === 200) {
        try {
          const chunks = [];
          let total = 0;
          for await (const chunk of upstream) {
            total += chunk.length;
            if (total > MAX_LOGIN_BODY_BYTES) {
              upstream.destroy();
              throw new Error("Operator login response exceeded limit");
            }
            chunks.push(chunk);
          }
          const data = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          if (typeof data?.authorizationUrl !== "string" || !data.authorizationUrl.startsWith(expectedOidcPrefix)) {
            throw new Error("Unexpected operator authorizationUrl");
          }
          const body = JSON.stringify({ authorizationUrl: authorizationUrl(data.authorizationUrl) });
          delete outgoing["transfer-encoding"];
          delete outgoing["content-encoding"];
          delete outgoing["content-length"];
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
    await Promise.all(children.map(({ child, stopped }) => {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      return stopped;
    }));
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
      let spawnError;
      const failed = new Promise((_, reject) => {
        child.once("error", error => {
          spawnError = error;
          reject(error);
        });
      });
      failed.catch(() => {});
      const stopped = new Promise(resolve => {
        child.once("close", resolve);
        child.once("error", () => resolve(null));
      });
      children.push({ child, stopped });
      const output = createInterface({ input: child.stdout });
      try {
        const waitSignal = signal ? AbortSignal.any([signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000);
        const [line] = await Promise.race([
          once(output, "line", { signal: waitSignal }),
          failed,
          stopped.then(code => { throw spawnError ?? new Error(`Operator BFF ${id} exited (${code})`); }),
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
