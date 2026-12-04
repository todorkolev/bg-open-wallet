import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  createCipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync,
  randomBytes, sign, verify, X509Certificate,
} from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { request as requestHttp } from "node:http";
import { request } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateSync } from "node:zlib";
import { issueLivePid } from "./wallet-pid-smoke.mjs";
import { setTimeout as delay } from "node:timers/promises";
import { READ_ACTION, SINK, TEMPLATE } from "../../packages/testkit/demo/mailbox.mjs";
import { fixtureRequest, PROFILE, TRANSACTIONS } from "../../packages/testkit/demo/payment.mjs";
import { canonicalize } from "../../packages/testkit/onboarding/oracle/evaluator/jcs.mjs";

const directory = fileURLToPath(new URL(".", import.meta.url));
const runtime = (file) => readFileSync(new URL(`.runtime/${file}`, import.meta.url));
const composeProject = "bgow-demo-stack";
const settings = Object.fromEntries(runtime("compose.env").toString().trimEnd().split("\n").map((line) => {
  const equals = line.indexOf("=");
  return [line.slice(0, equals), line.slice(equals + 1)];
}));
const runId = settings.BGOW_RUN_ID;
const address = settings.BGOW_DEMO_BIND_IP === "0.0.0.0" ? "127.0.0.1" : settings.BGOW_DEMO_BIND_IP;
const port = Number(settings.BGOW_DEMO_HTTPS_PORT);
const ca = runtime("tls/root-ca.pem");
const domain = "bg-open-wallet.test";
const host = (label) => `${label}.${domain}`;
const url = (label, path = "/") => new URL(`https://${host(label)}${path}`);
const operators = {
  audit: { service: "operator-portal", account: "auditor", roles: ["AUDITOR"] },
  "rp-registrar": { service: "operator-rp-registrar-portal", account: "registrar", roles: ["MAKER", "REGISTRAR"] },
  "provider-registrar": { service: "operator-provider-registrar-portal", account: "registrar", roles: ["MAKER", "REGISTRAR"] },
  incident: { service: "operator-incident-portal", account: "maker", roles: ["MAKER"], hostLabel: "incident-review" },
  approval: { service: "operator-approval-portal", account: "key-custodian", roles: ["KEY_CUSTODIAN"] },
};
const identity = url("identity");
const issuer = `${identity.origin}/realms/bgow-synthetic-full-workforce`;
const tls13 = { minVersion: "TLSv1.3", maxVersion: "TLSv1.3" };
const sha256 = (value) => createHash("sha256").update(value).digest();
const opaque = (length) => randomBytes(length).toString("base64url");
const b64 = (value) => Buffer.from(value, "base64url");
const pin = (label) => createPublicKey({ key: runtime(`material/${label}.pub`), format: "der", type: "spki" });

function exchange(target, { method = "GET", body, headers = {}, tls = {} } = {}) {
  assert.equal(target.protocol, "https:");
  assert.ok(target.hostname.endsWith(`.${domain}`));
  return new Promise((resolve, reject) => {
    const outgoing = request({
      hostname: address, port, method, path: target.pathname + target.search, servername: target.hostname,
      ca, rejectUnauthorized: true, agent: false, ...tls13, ...tls,
      headers: { Host: target.host, ...headers, ...(body === undefined ? {} : { "content-length": Buffer.byteLength(body) }) },
    }, (incoming) => {
      const chunks = [];
      const protocol = incoming.socket.getProtocol();
      const authorized = incoming.socket.authorized;
      incoming.on("data", (chunk) => chunks.push(chunk));
      incoming.on("error", reject);
      incoming.on("end", () => {
        const bytes = Buffer.concat(chunks);
        resolve({ status: incoming.statusCode, headers: incoming.headers, text: bytes.toString(), bytes, protocol, authorized });
      });
    });
    outgoing.on("error", reject);
    outgoing.setTimeout(10_000, () => outgoing.destroy(new Error("TLS edge request timed out")));
    outgoing.end(body);
  });
}

async function call(target, options) {
  const response = await exchange(target, options);
  assert.equal(response.protocol, "TLSv1.3");
  assert.equal(response.authorized, true);
  assert.equal(response.headers["strict-transport-security"], "max-age=31536000");
  assert.equal(response.headers["x-content-type-options"], "nosniff");
  const expectedReferrerPolicy =
    target.hostname === host("mailbox") || target.hostname === host("payment.rp")
      ? "strict-origin"
      : "no-referrer";
  assert.equal(response.headers["referrer-policy"], expectedReferrerPolicy);
  return response;
}
function status(response, expected) {
  assert.equal(response.status, expected,
    `HTTP ${response.status}, expected ${expected}${response.headers["content-type"]?.startsWith("application/json") ? ` (${response.text.slice(0, 140)})` : ""}`);
  return response;
}
function json(response, expected = 200) {
  return JSON.parse(status(response, expected).text);
}
function post(target, body, headers = {}) {
  return call(target, { method: "POST", body: canonicalize(body), headers: { "content-type": "application/json", ...headers } });
}
function form(target, body, headers = {}) {
  return call(target, { method: "POST", body: new URLSearchParams(body).toString(),
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers } });
}
function field(html, name) {
  const value = new RegExp(`name="${name}" value="([^"]+)"`).exec(html)?.[1];
  assert.ok(value, `Missing form field ${name}`);
  return value;
}
function secureCookie(response, name) {
  const value = response.headers["set-cookie"]?.find((entry) => entry.startsWith(name + "="));
  assert.ok(value, `Missing cookie ${name}`);
  assert.match(value, /; secure(?:;|$)/i);
  assert.match(value, /; httponly(?:;|$)/i);
  if (name.startsWith("__Host-")) {
    assert.match(value, /; path=\/(?:;|$)/i);
    assert.doesNotMatch(value, /; domain=/i);
  }
  return value.split(";", 1)[0];
}
function compactJws(compact, key) {
  const parts = compact.trim().split(".");
  assert.equal(parts.length, 3);
  const header = JSON.parse(b64(parts[0]));
  assert.equal(header.alg, "ES256");
  assert.ok(verify("sha256", Buffer.from(parts.slice(0, 2).join(".")), { key, dsaEncoding: "ieee-p1363" }, b64(parts[2])));
  return { header, payload: JSON.parse(b64(parts[1])) };
}
function fixtureJws(header, payload, key) {
  const input = [canonicalize({ alg: "ES256", ...header }), canonicalize(payload)]
    .map((value) => Buffer.from(value).toString("base64url")).join(".");
  const raw = sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" });
  const order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
  const s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
  if (s > order / 2n) Buffer.from((order - s).toString(16).padStart(64, "0"), "hex").copy(raw, 32);
  return `${input}.${raw.toString("base64url")}`;
}
function encryptWalletResponse(request, body) {
  const recipient = request.client_metadata.jwks.keys[0];
  const sender = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const apu = randomBytes(16);
  const apv = Buffer.from(request.nonce);
  const enc = "A256GCM";
  const protectedHeader = Buffer.from(canonicalize({
    alg: "ECDH-ES", enc, kid: recipient.kid, epk: sender.publicKey.export({ format: "jwk" }),
    apu: apu.toString("base64url"), apv: apv.toString("base64url"),
  })).toString("base64url");
  const u32 = (value) => {
    const bytes = Buffer.alloc(4);
    bytes.writeUInt32BE(value);
    return bytes;
  };
  const secret = diffieHellman({ privateKey: sender.privateKey, publicKey: createPublicKey({ format: "jwk", key: recipient }) });
  const info = [Buffer.from(enc), apu, apv].flatMap((bytes) => [u32(bytes.length), bytes]);
  const key = sha256(Buffer.concat([u32(1), secret, ...info, u32(256)]));
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(protectedHeader));
  const ciphertext = Buffer.concat([cipher.update(canonicalize(body)), cipher.final()]);
  return [protectedHeader, "", ...[iv, ciphertext, cipher.getAuthTag()].map((bytes) => bytes.toString("base64url"))].join(".");
}

function ownedDocker(args, { input, timeout = 20_000 } = {}) {
  return execFileSync("bash", ["-euc", `
    cd -P .
    expected=$1
    shift
    source ./lock.sh
    read_run_id
    if [[ $BGOW_RUN_ID != "$expected" || $(owner || true) != "$checkout_id $expected" ]]; then
      printf '%s\n' 'The smoke runner no longer owns the demo project.' >&2
      exit 1
    fi
    exec docker "$@"
  `, "demo-smoke", runId, ...args], { cwd: directory, input, timeout, encoding: "utf8" }).trim();
}

const composeArgs = ["compose", "--project-name", composeProject, "-f", "runtime.demo.yml", "--env-file", ".runtime/compose.env"];
function compose(...args) {
  return ownedDocker([...composeArgs, ...args]);
}

function composeInput(input, ...args) {
  return ownedDocker([...composeArgs, ...args], { input });
}

function internalRequest(service, path, body, headers = {}, method = body === undefined ? "GET" : "POST") {
  const result = JSON.parse(composeInput(JSON.stringify({ service, path, method, headers, body: body?.toString("base64") }),
    "exec", "-T", "mailbox-viewer", "node", "--input-type=module", "-e", `
      import { readFileSync } from "node:fs";
      import { request } from "node:http";
      const { service, path, method, headers, body } = JSON.parse(readFileSync(0, "utf8"));
      const bytes = body === undefined ? undefined : Buffer.from(body, "base64");
      if (bytes && !("content-length" in headers)) headers["content-length"] = bytes.length;
      const outgoing = request({ hostname: service, port: 8080, path, method, headers }, async (incoming) => {
        const chunks = [];
        for await (const chunk of incoming) chunks.push(chunk);
        console.log(JSON.stringify({ status: incoming.statusCode, headers: incoming.headers,
          body: Buffer.concat(chunks).toString("base64") }));
      });
      outgoing.removeHeader("connection");
      outgoing.setTimeout(15_000, () => outgoing.destroy(new Error("Internal HTTP request timed out")));
      outgoing.end(bytes);
    `));
  const bytes = Buffer.from(result.body, "base64");
  return { ...result, bytes, text: bytes.toString() };
}

async function staticPortal(label, app, page = "/") {
  for (const [path, file, contentType] of [
    [page, "index.html", /^text\/html\b/],
    ["/app.js", "app.js", /^application\/javascript\b/],
    ["/style.css", "style.css", /^text\/css\b/],
  ]) {
    const response = status(await call(url(label, path)), 200);
    assert.match(response.headers["content-type"], contentType);
    assert.equal(response.headers["x-frame-options"], "DENY");
    assert.match(response.headers["content-security-policy"], /(?:^|; )frame-ancestors 'none'/);
    assert.match(response.headers["content-security-policy"], /(?:^|; )script-src 'self'/);
    assert.deepEqual(response.bytes, readFileSync(new URL(`../../apps/${app}/static/${file}`, import.meta.url)));
  }
  const health = status(await call(url(label, "/health")), 200);
  assert.equal(health.headers["x-frame-options"], "DENY");
  assert.match(health.headers["content-security-policy"], /^default-src 'none'/);
}

let total = 0;
let passed = 0;
async function check(label, exercise) {
  total++;
  try {
    await exercise();
    passed++;
    console.log(`PASS ${label}`);
  } catch (error) {
    console.error(`FAIL ${label} — ${error.message.replace(/\s+/g, " ").trim()}`);
  }
}

// Fail before exercising endpoints or restarting containers from another checkout.
const ownedRun = execFileSync("docker", ["container", "inspect", "--format",
  '{{index .Config.Labels "bgow.demo.checkout"}} {{index .Config.Labels "bgow.demo.run"}}', `${composeProject}-owner`],
{ cwd: directory, encoding: "utf8", timeout: 10_000 }).trim();
assert.equal(ownedRun, `${sha256(realpathSync(directory)).toString("hex")} ${runId}`);

await check("A second checkout cannot start or tear down the active Compose project", () => {
  const foreign = new URL(".runtime/foreign-checkout/", import.meta.url);
  mkdirSync(new URL(".runtime/", foreign), { recursive: true, mode: 0o700 });
  try {
    for (const script of ["up.sh", "down.sh", "lock.sh"]) copyFileSync(new URL(script, import.meta.url), new URL(script, foreign));
    writeFileSync(new URL(".runtime/compose.env", foreign), `BGOW_RUN_ID=${runId}\n`, { mode: 0o600 });
    const before = compose("ps", "--all", "--quiet");
    for (const [script, reason] of [["down.sh", /does not own/], ["up.sh", /Another checkout owns/]]) {
      const rejection = spawnSync("bash", [fileURLToPath(new URL(script, foreign))],
        { encoding: "utf8", timeout: 15_000, env: process.env });
      assert.equal(rejection.status, 1, rejection.stderr);
      assert.match(rejection.stderr, reason);
      assert.equal(compose("ps", "--all", "--quiet"), before);
    }
  } finally {
    rmSync(foreign, { recursive: true, force: true });
  }
});

await check("Nginx TLS 1.3, edge headers and SNI/Host binding", async () => {
  status(await call(url("verifier")), 200);
  status(await call(url("verifier"), { headers: { Host: host("selfcare") } }), 421);
  status(await call(url("incident.operator")), 308);
  status(await call(url("unrouted")), 404);
  await assert.rejects(exchange(url("verifier"), { tls: { minVersion: "TLSv1.2", maxVersion: "TLSv1.2" } }),
    { code: /^(?:ERR_SSL_.*PROTOCOL_VERSION|EPROTO)$/ });
});
await check("TLS rejects default trust and an unrelated CA", async () => {
  const error = { code: /^(?:UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT_LOCALLY|SELF_SIGNED_CERT_IN_CHAIN)$/ };
  await assert.rejects(exchange(url("verifier"), { tls: { ca: undefined } }), error);
  await assert.rejects(exchange(url("verifier"), { tls: { ca: runtime("material/device-root.pem") } }), error);
});

await check("Production portals run on read-only Nginx static mounts and hardened Java 25 Kotlin BFFs", () => {
  const ids = compose("ps", "--all", "--quiet").split(/\s+/);
  const format = [
    '{{index .Config.Labels "com.docker.compose.service"}}', "{{.Config.Image}}",
    "{{.Config.User}}", "{{.HostConfig.ReadonlyRootfs}}", "{{json .HostConfig.CapDrop}}",
    "{{json .HostConfig.SecurityOpt}}", "{{json .Config.Cmd}}", "{{json .Mounts}}", "{{json .HostConfig.GroupAdd}}",
  ].join("\t");
  const records = execFileSync("docker", ["inspect", "--format", format, ...ids], { encoding: "utf8", timeout: 20_000 });
  const services = new Map(records.trim().split("\n").map((line) => {
    const [service, image, user, readOnly, capDrop, security, command, mounts, groups] = line.split("\t");
    return [service, { image, user, readOnly, capDrop, security, command: JSON.parse(command), mounts: JSON.parse(mounts), groups: JSON.parse(groups) }];
  }));
  const fixtures = ["mailbox-viewer", "psp-demo"];
  assert.deepEqual([...services].filter(([, peer]) => peer.image === "bgow-demo-stack-web").map(([name]) => name).sort(), fixtures);
  for (const fixture of fixtures) assert.equal(services.get(fixture).command[0], "node");
  assert.ok(!services.has("verifier-portal") && !services.has("selfcare-portal"));
  const bffs = { "svc-verifier": "verifier", "svc-wp": "wallet", "operator-reads": "operator-reads",
    ...Object.fromEntries(Object.values(operators).map(({ service }) => [service, "operator"])) };
  for (const [service, workload] of Object.entries(bffs)) {
    const peer = services.get(service);
    assert.equal(peer.image, "bgow-demo-stack-jvm");
    assert.equal(peer.user, `${settings.BGOW_DEMO_UID}:${settings.BGOW_DEMO_GID}`);
    assert.equal(peer.readOnly, "true");
    assert.deepEqual(JSON.parse(peer.capDrop), ["ALL"]);
    assert.ok(JSON.parse(peer.security).includes("no-new-privileges:true"));
    assert.deepEqual(peer.command, [workload]);
  }
  assert.match(compose("exec", "-T", "svc-verifier", "sh", "-c", "java -version 2>&1"), /version "25\b/);
  const stateMount = (name) => services.get(name).mounts.find((entry) => entry.Destination === "/run/verifier-state");
  const state = stateMount("svc-verifier");
  assert.equal(state.Type, "volume");
  assert.equal(stateMount("verifier-state-expiry").Name, state.Name);
  const driver = execFileSync("docker", ["volume", "inspect", "--format", "{{json .Options}}", state.Name],
    { encoding: "utf8", timeout: 10_000 });
  assert.equal(JSON.parse(driver).type, "tmpfs");
  assert.equal(statSync(new URL(".runtime/material/rp-access.p12", import.meta.url)).mode & 0o077, 0);
  assert.equal(statSync(new URL(".runtime/wallet-material/demo-pid-status.key", import.meta.url)).mode & 0o077, 0);
  const edgeKey = statSync(new URL(".runtime/tls/edge.key", import.meta.url));
  assert.equal(edgeKey.mode & 0o777, 0o640);
  const edge = services.get("edge-nginx");
  assert.equal(settings.BGOW_EDGE_KEY_GID, String(edgeKey.gid));
  assert.deepEqual(edge.groups, [String(edgeKey.gid)]);
  for (const [portal, source] of Object.entries({ verifier: "verifier", selfcare: "selfcare-portal", operator: "operator-portal" })) {
    const mount = edge.mounts.find((entry) => entry.Destination === `/srv/bgow/${portal}`);
    assert.equal(mount.Type, "bind");
    assert.equal(mount.RW, false);
    assert.ok(mount.Source.endsWith(`/apps/${source}/static`));
  }
});

await check("PostgreSQL 18 and exact Wallet Provider, ABCA and PID Flyway migrations", () => {
  const query = (database, sql) => compose("exec", "-T", "postgres", "psql", "-U", "demo_admin", "-d", database, "-At",
    "-v", "ON_ERROR_STOP=1", "-c", sql);
  assert.match(query("wallet", "SHOW server_version;"), /^18\./);
  const history = "SELECT version || ':' || script FROM flyway_schema_history WHERE success AND version IS NOT NULL ORDER BY installed_rank;";
  assert.equal(query("wallet", history), [
    "1:V1__wallet_provider.sql", "2:V2__selfcare_recovery_enrollment.sql",
    "3:V3__multi_unit_entitlement.sql", "4:V4__verifier_wallet_provisioning.sql",
    "5:V5__rights_intake_inbox.sql", "6:V6__wallet_status_rollover.sql",
    "7:V7__hardware_attestation_state.sql", "8:V8__unit_session_challenge.sql",
    "9:V9__recovery_enrollment_origin.sql", "10:V10__recovery_enrollment_origin_nullable.sql",
    "11:V11__unit_session_challenge_source.sql", "12:V12__signed_issuer_nonce.sql",
    "13:V13__mobile_credential_attestations.sql", "14:V14__retire_legacy_secondary_keys.sql",
    "15:V15__retire_legacy_fallback_pop_keys.sql", "16:V16__attestation_request_proof.sql",
    "17:V17__wallet_attestation_padded_response.sql", "18:V18__mobile_target_replacement_allowance.sql",
    "19:V19__poa_issuer_nonce.sql", "20:V20__mobile_issuance_lineage_and_teardown_erasure.sql",
    "21:V21__mobile_issuance_lineage_isolation.sql", "22:V22__pid_issuer_nonce.sql",
  ].join("\n"));
  assert.equal(query("abca", history), "1:V1__abca.sql");
  assert.equal(query("pid", history), [
    "1:V1__pid_provider.sql", "2:V2__pid_lookup_and_status_lists.sql",
    "3:V3__pid_status_reservation.sql", "4:V4__pid_status_publication_slots.sql",
    "5:V5__pid_oauth_lookup_and_nonce_expiry.sql", "6:bg.openwallet.pidprovider.V6__Encrypt_pid_sagas",
    "7:V7__pid_browser_consent.sql", "8:V8__pid_dpop_nonces.sql",
  ].join("\n"));
  assert.equal(query("pid", `SELECT count(*) FROM information_schema.columns WHERE table_schema='public'
    AND table_name='pid_status_index_allocation' AND column_name IN ('list_number', 'list_id', 'credential_committed');`), "3");
  assert.equal(query("wallet", `SELECT count(*) FROM information_schema.tables WHERE table_schema='public'
    AND table_name IN ('wp_bootstrap','wp_unit','wp_issuer_nonce','wp_status_index','wp_issuance_process',
    'wp_issuance_leg','wp_target_key','wp_cleanup','wp_lifecycle_state','wp_lifecycle_outbox',
    'wp_recovery_enrollment','wp_w2w_fixture','wp_w2w_reader_key','wp_w2w_provision_attempt','wp_rights_intake_inbox',
    'wallet_app_attest_credentials','wallet_app_attest_challenges','wp_unit_session_challenge');`), "18");
  assert.equal(query("wallet", `SELECT count(*) FROM information_schema.columns WHERE table_schema='public'
    AND table_name='wp_bootstrap' AND column_name='additional_unit';`), "1");
  assert.equal(query("abca", `SELECT count(*) FROM information_schema.tables WHERE table_schema='public'
    AND table_name IN ('bgow_abca_challenge','bgow_abca_client_status');`), "2");
});

await check("PID migration receives only the saga key from its protected environment file", () => {
  const file = new URL(".runtime/pid-migrate.env", import.meta.url);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  const pidKeys = names => names.filter(name => name.startsWith("BGOW_PID_")).sort();
  const envNames = (service) => JSON.parse(execFileSync("docker", ["inspect", "--format",
    "{{json .Config.Env}}", compose("ps", "--all", "--quiet", service)], { encoding: "utf8", timeout: 10_000 }))
    .map(setting => setting.split("=", 1)[0]);
  const sagaKey = "BGOW_PID_SAGA_ENCRYPTION_KEY_BASE64";
  assert.deepEqual(runtime("pid-migrate.env").toString().trimEnd().split("\n").map(setting => setting.split("=", 1)[0]), [sagaKey]);
  assert.deepEqual(pidKeys(envNames("migrate")), [sagaKey]);
  assert.equal(pidKeys(envNames("svc-pid")).filter(name => name.endsWith("_PRIVATE_KEY_PKCS8")).length, 5);
});

await check("PostgreSQL 18 isolates Wallet Provider and PID runtime database privileges", () => {
  const passwords = [settings.BGOW_WP_DATABASE_PASSWORD, settings.BGOW_PID_DATABASE_PASSWORD, settings.BGOW_DEMO_MIGRATION_PASSWORD];
  assert.ok(passwords.every((password) => /^[A-Za-z0-9_-]{43}$/.test(password)));
  assert.equal(new Set(passwords).size, passwords.length);
  const asRuntime = (role, database, sql) => {
    const passwords = { wallet_runtime: settings.BGOW_WP_DATABASE_PASSWORD, pid_runtime: settings.BGOW_PID_DATABASE_PASSWORD,
      pid_status_reader: settings.BGOW_PID_STATUS_DATABASE_PASSWORD };
    return composeInput(passwords[role] + "\n", "exec", "-T", "postgres", "sh", "-ec", `
      IFS= read -r PGPASSWORD
      export PGPASSWORD
      exec psql -X -w -h 127.0.0.1 -U "$1" -d "$2" -At -v ON_ERROR_STOP=1 -c "$3"
    `, "psql-runtime", role, database, sql);
  };
  for (let attempt = 0; attempt < 2; attempt++) {
    compose("run", "--rm", "--no-deps", "postgres-bootstrap");
  }
  assert.match(asRuntime("pid_status_reader", "pid", "SELECT count(*) FROM public.demo_pid_status_projection"), /^\d+$/);
  assert.throws(() => asRuntime("pid_status_reader", "pid", "SELECT count(*) FROM public.pid_issuance_saga"),
    (error) => /permission denied/.test(error.stderr));
  assert.throws(() => asRuntime("pid_status_reader", "pid", "SELECT count(*) FROM public.pid_status_index_allocation"),
    (error) => /permission denied/.test(error.stderr));
  for (const [role, database, table] of [
    ["wallet_runtime", "wallet", "wp_unit"],
    ["pid_runtime", "pid", "pid_issuance_saga"],
  ]) {
    assert.equal(compose("exec", "-T", "postgres", "psql", "-U", "demo_admin", "-d", database, "-At",
      "-v", "ON_ERROR_STOP=1", "-c", `SELECT datname FROM pg_database
        WHERE datallowconn AND has_database_privilege('${role}', oid, 'CONNECT')`), database);
    assert.equal(asRuntime(role, database, `SELECT current_user FROM (SELECT count(*) FROM public.${table}) t`), role);
    assert.equal(asRuntime(role, database, "SELECT has_schema_privilege(current_user, 'public', 'CREATE')"), "f");
    assert.throws(() => asRuntime(role, database, "CREATE TABLE public.runtime_ddl_probe (id int)"),
      (error) => /permission denied for schema public/.test(error.stderr));
  }
  for (const [role, database, table] of [
    ["wallet_runtime", "abca", "bgow_abca_challenge"],
    ["wallet_runtime", "pid", "pid_issuance_saga"],
    ["pid_runtime", "wallet", "wp_unit"],
    ["pid_runtime", "abca", "bgow_abca_challenge"],
  ]) {
    assert.throws(() => asRuntime(role, database, `SELECT * FROM public.${table} LIMIT 0`),
      (error) => /permission denied for database/.test(error.stderr));
    assert.equal(compose("exec", "-T", "postgres", "psql", "-U", "demo_admin", "-d", database, "-At",
      "-v", "ON_ERROR_STOP=1", "-c", `SELECT has_table_privilege('${role}', 'public.${table}', 'SELECT, INSERT, UPDATE, DELETE')`), "f");
  }
});

await check("Keycloak 26.6.2 publishes live workforce discovery and ES256 JWKS", async () => {
  assert.match(compose("exec", "-T", "keycloak", "/opt/keycloak/bin/kc.sh", "--version"), /Keycloak 26\.6\.2\b/);
  const discovery = json(await call(new URL(issuer + "/.well-known/openid-configuration")));
  assert.equal(discovery.issuer, issuer);
  assert.equal(discovery.authorization_endpoint, issuer + "/protocol/openid-connect/auth");
  assert.equal(discovery.jwks_uri, issuer + "/protocol/openid-connect/certs");
  const jwks = json(await call(new URL(discovery.jwks_uri)));
  const es256 = jwks.keys.find((key) => key.alg === "ES256" && key.use === "sig" && key.crv === "P-256");
  assert.ok(es256?.kid);
  assert.equal(createPublicKey({ key: es256, format: "jwk" }).asymmetricKeyType, "ec");
});

const verifierOrigin = url("verifier").origin;
const requestsPath = "/api/portal/requests";
const intent = { useCaseId: "RP-SYN-EGOV-LOGIN" };
async function verifierSession(label = "verifier") {
  const origin = url(label).origin;
  const session = status(await call(url(label, "/auth/portal/session"), {
    method: "POST", headers: { origin },
  }), 200);
  const cookie = secureCookie(session, "__Host-bgow-verifier");
  const { csrfToken } = json(session);
  assert.match(csrfToken, /^[A-Za-z0-9_-]{43}$/);
  return { cookie, origin, "X-CSRF-Token": csrfToken };
}

let issuedPid;
let originalPidLayouts;
async function waitForFile(read, ready) {
  for (let attempt = 0; attempt < 40; attempt++) {
    try {
      const value = read();
      if (ready(value)) return value;
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    await delay(125);
  }
  throw new Error("The requested signed projection was not published");
}

await check("Wallet Provider activates a real unit and PID signs and activates both credential formats", async () => {
  const projection = readPidProjection();
  originalPidLayouts = projection.lists;
  assert.equal(Object.keys(originalPidLayouts).length, 2);
  for (const list of Object.values(originalPidLayouts)) {
    const values = statusValues(list, 2);
    assert.equal(values.filter(value => value === 1).length, 2048);
    assert.equal(values.filter(value => value === 2).length, 2048);
  }
  const waitForWalletStatus = async ({ wia_compact_jwt, ka_compact_jwt }) => {
    for (const [kind, compact, field] of [
      ["wia", wia_compact_jwt, "client_status"], ["ka", ka_compact_jwt, "key_storage_status"],
    ]) {
      const { idx, uri } = JSON.parse(b64(compact.split(".")[1]))[field].status.status_list;
      const signer = createPublicKey({ key: runtime(`wallet-material/${kind}-status-signer.pub`), format: "der", type: "spki" });
      await waitForFile(() => compactJws(runtime(`wallet-status/${kind}.jwt`).toString(), signer).payload, (payload) => {
        assert.equal(payload.sub, uri);
        assert.equal(payload.run_id, runId);
        const values = statusValues(payload.status_list, 1);
        assert.equal(values.filter(value => value === 1).length, 4096);
        return payload.exp > Date.now() / 1_000 && values[idx] === 0;
      });
    }
  };
  let paused = false;
  let frozen;
  try {
    issuedPid = await issueLivePid({ runId, runtime, settings, url, call, form, json, status,
      internalRequest, compose, fixtureJws, sha256, waitForWalletStatus,
      post: async (target, input, headers) => {
        if (target.pathname.endsWith("/credential") && input.credential_configuration_id === "pid_mdoc_v1") {
          const previous = readPidProjection().iat;
          await waitForFile(readPidProjection, payload => payload.iat > previous);
          compose("pause", "pid-status");
          paused = true;
          frozen = runtime("pid-status/current.jws");
        }
        return post(target, input, headers);
      },
      beforeActivation: async pending => {
        assert.ok(pending && frozen);
        assert.deepEqual(runtime("pid-status/current.jws"), frozen);
        const snapshot = readPidProjection();
        assert.ok(snapshot.exp > Date.now() / 1_000);
        assert.equal(statusValues(snapshot.lists[pending.list.uri], 2)[pending.list.idx], 0);
        assert.deepEqual(snapshot.lists, originalPidLayouts);
        const result = await submitPidPresentation(pending);
        assert.equal(result.state, "INVALID");
        assert.deepEqual(result.claims, {});
        assert.ok(result.findingCodes.includes("STATUS_INVALID"));
        compose("unpause", "pid-status");
        paused = false;
      },
    });
  } finally {
    if (paused) compose("unpause", "pid-status");
  }
  const { payload: receipt } = compactJws(issuedPid.receipt, pin("pid-receipt"));
  assert.equal(receipt.issuance_transaction_id, issuedPid.issuanceId);
  const { payload: binding } = compactJws(issuedPid.binding, pin("pid-receipt"));
  assert.deepEqual(binding, { run_id: runId, activation_receipt_sha256: sha256(issuedPid.receipt).toString("hex"),
    sd_jwt_issuer_token_sha256: sha256(issuedPid.jwt).toString("hex") });
});

await check("Wallet and PID status publishers retain their decoy layouts across restarts", async () => {
  const walletList = kind => {
    const key = createPublicKey({ key: runtime(`wallet-material/${kind}-status-signer.pub`), format: "der", type: "spki" });
    return compactJws(runtime(`wallet-status/${kind}.jwt`).toString(), key).payload;
  };
  const walletBefore = ["wia", "ka"].map(walletList);
  const activationSnapshot = readPidProjection().iat;
  await waitForFile(readPidProjection, payload => payload.iat > activationSnapshot);
  const pidBefore = readPidProjection();
  assert.deepEqual(pidBefore.lists, originalPidLayouts);
  compose("restart", "svc-wp", "pid-status");
  await waitForService("svc-wp");
  await waitForService("pid-status");
  for (const [index, kind] of ["wia", "ka"].entries()) {
    const after = await waitForFile(() => walletList(kind), payload => payload.iat > walletBefore[index].iat);
    assert.deepEqual(after.status_list, walletBefore[index].status_list);
  }
  const pidAfter = await waitForFile(readPidProjection, payload => payload.iat > pidBefore.iat);
  assert.deepEqual(pidAfter.lists, pidBefore.lists);
});

function presentIssuedPid(request, credential = issuedPid) {
  const required = new Set(["family_name", "given_name", "personal_administrative_number"]);
  const disclosures = credential.disclosures.filter((entry) => required.has(JSON.parse(b64(entry))[1]));
  assert.equal(disclosures.length, required.size);
  const presentation = [credential.jwt, ...disclosures, ""].join("~");
  const token = presentation + fixtureJws({ typ: "kb+jwt" }, {
    aud: request.client_id, iat: Math.floor(Date.now() / 1_000), nonce: request.nonce,
    sd_hash: sha256(presentation).toString("base64url"),
  }, credential.holder);
  return credential.receipt ? [token, credential.receipt, credential.binding].join("!") : token;
}

function statusValues(list, bits) {
  assert.deepEqual(Object.keys(list).sort(), ["bits", "lst"]);
  assert.equal(list.bits, bits);
  const packed = inflateSync(b64(list.lst));
  assert.equal(packed.length, 16_384 * bits / 8);
  return Array.from({ length: 16_384 }, (_, index) => {
    const offset = index * bits;
    return (packed[offset >> 3] >> (offset % 8)) & ((1 << bits) - 1);
  });
}

function readPidProjection() {
  const key = createPublicKey({ key: runtime("wallet-material/demo-pid-status.pub"), format: "der", type: "spki" });
  const { payload } = compactJws(runtime("pid-status/current.jws").toString(), key);
  assert.deepEqual(Object.keys(payload).sort(), ["exp", "iat", "lists", "run_id"]);
  return payload;
}

async function waitForPidStatus(expected, list = issuedPid.list) {
  const payload = await waitForFile(readPidProjection,
    (payload) => payload.run_id === runId && payload.exp > Date.now() / 1_000 &&
      payload.lists[list.uri] && statusValues(payload.lists[list.uri], 2)[list.idx] === expected);
  return statusValues(payload.lists[list.uri], 2);
}

async function submitPidPresentation(credential) {
  const headers = await verifierSession();
  const waiting = json(await post(url("verifier", requestsPath), intent, headers), 201);
  const requestUri = new URL(new URL(waiting.engagement).searchParams.get("request_uri"));
  const request = status(await call(requestUri), 200);
  const payload = JSON.parse(b64(request.text.split(".")[1]));
  const response = encryptWalletResponse(payload, { state: payload.state, vp_token: { pid: [presentIssuedPid(payload, credential)] } });
  status(await form(new URL(payload.response_uri), { response }), 200);
  return json(await call(url("verifier", `${requestsPath}/${waiting.requestId}`), { headers }));
}

await check("Verifier resumes a signed PID handoff across a JVM restart and delivers the result once", async () => {
  assert.ok(issuedPid, "A live PID credential is required");
  await waitForPidStatus(0);
  await staticPortal("verifier", "verifier");
  const readiness = json(await call(url("verifier", "/api/portal/capabilities")));
  assert.deepEqual(readiness, { useCases: [intent.useCaseId], assisted: true });
  const headers = await verifierSession();
  const waiting = json(await post(url("verifier", requestsPath), intent, headers), 201);
  assert.match(waiting.requestId, /^[A-Za-z0-9_-]{43}$/);
  assert.ok(Date.parse(waiting.expiresAt) > Date.now());
  assert.equal(waiting.state, "PENDING");
  const requestUri = new URL(new URL(waiting.engagement).searchParams.get("request_uri"));
  assert.equal(requestUri.origin, url("egov-login.rp").origin);
  const requestObject = status(await call(requestUri), 200);
  const embeddedCert = JSON.parse(b64(requestObject.text.split(".")[0])).x5c[0];
  const leaf = new X509Certificate(Buffer.from(embeddedCert, "base64"));
  assert.ok(leaf.verify(pin("rp-root")), "Verifier access leaf is bound to the independently generated run RP root");
  const { header, payload } = compactJws(requestObject.text, leaf.publicKey);
  assert.equal(header.typ, "oauth-authz-req+jwt");
  assert.equal(payload.response_uri, requestUri.href.replace("/request/", "/response/"));
  assert.equal(payload.client_id, `x509_hash:${sha256(leaf.raw).toString("base64url")}`);
  const ownedPath = `${requestsPath}/${waiting.requestId}`;
  assert.equal(json(await call(url("verifier", ownedPath), { headers })).state, "PENDING");
  assert.equal(json(await call(url("verifier", ownedPath), { headers: await verifierSession() }), 404).error, "REQUEST_NOT_FOUND");
  const response = encryptWalletResponse(payload, {
    state: payload.state, vp_token: { pid: [presentIssuedPid(payload)] },
  });
  const verifier = compose("ps", "-q", "svc-verifier");
  const startedAt = () => execFileSync("docker", ["inspect", "--format", "{{.State.StartedAt}}", verifier],
    { encoding: "utf8", timeout: 10_000 }).trim();
  const previousStart = startedAt();
  compose("restart", "svc-verifier");
  assert.notEqual(startedAt(), previousStart);
  let healthy = false;
  for (let attempt = 0; attempt < 40 && !healthy; attempt++) {
    healthy = (await call(url("verifier", "/api/portal/capabilities"))).status === 200;
    if (!healthy) await delay(250);
  }
  assert.ok(healthy, "Verifier did not return after restart");
  assert.equal(status(await call(requestUri), 200).text, requestObject.text);
  assert.equal(json(await call(url("verifier", ownedPath), { headers })).state, "PENDING");
  status(await form(new URL(payload.response_uri), { response }), 200);
  const result = json(await call(url("verifier", ownedPath), { headers }));
  assert.equal(result.state, "VALID", JSON.stringify(result.findingCodes));
  assert.deepEqual(Object.keys(result.claims).sort(), ["family_name", "given_name", "personal_administrative_number"]);
  assert.equal(json(await call(url("verifier", ownedPath), { headers }), 409).error, "RESULT_ALREADY_DELIVERED");

  const cancelled = json(await post(url("verifier", requestsPath), intent, headers), 201);
  status(await call(url("verifier", `${requestsPath}/${cancelled.requestId}/cancel`), { method: "POST", headers }), 204);
});

await check("Verifier accepts PID from a fresh signed bulk projection while PostgreSQL is paused", async () => {
  await waitForPidStatus(0);
  const verifier = compose("ps", "-q", "svc-verifier");
  const envNames = JSON.parse(execFileSync("docker", ["inspect", "--format", "{{json .Config.Env}}", verifier],
    { encoding: "utf8", timeout: 10_000 })).map(setting => setting.split("=")[0]);
  assert.ok(!envNames.some(name => name.includes("DATABASE")));
  compose("pause", "postgres");
  try {
    assert.ok(readPidProjection().exp > Date.now() / 1_000);
    assert.equal((await submitPidPresentation(issuedPid)).state, "VALID");
  } finally {
    compose("unpause", "postgres");
  }
});

await check("Verifier rejects the same PID after the authoritative pair is revoked", async () => {
  assert.ok(issuedPid, "A live PID credential is required");
  const before = await waitForPidStatus(0);
  compose("exec", "-T", "svc-pid", "/demo/entrypoint-jvm.sh", "pid-revoke", issuedPid.issuanceId);
  const after = await waitForPidStatus(1);
  assert.deepEqual(after.flatMap((value, index) => value === before[index] ? [] : [index]), [issuedPid.list.idx]);
  const result = await submitPidPresentation(issuedPid);
  assert.equal(result.state, "INVALID");
  assert.deepEqual(result.claims, {});
  assert.ok(result.findingCodes.includes("STATUS_INVALID"), JSON.stringify(result.findingCodes));
});

await check("Verifier isolates the membership host and offers a session-bound one-time alternative", async () => {
  await staticPortal("membership.rp", "verifier");
  const landing = status(await call(url("membership.rp")), 200);
  assert.match(landing.headers["content-security-policy"], /connect-src 'self' https:\/\/egov-login\.rp\.bg-open-wallet\.test;/);
  assert.match((await call(url("verifier"))).headers["content-security-policy"], /connect-src 'self';/);
  const headers = await verifierSession();
  const memberHeaders = await verifierSession("membership.rp");
  assert.equal(json(await post(url("verifier", requestsPath), intent, { ...memberHeaders, origin: headers.origin }), 401).error, "SESSION_REJECTED");
  assert.equal(json(await post(url("verifier", requestsPath), { useCaseId: "RP-SYN-DEMO-MEMBERSHIP-A" }, headers), 422).state, "UNSUPPORTED");
  assert.equal(json(await post(url("membership.rp", requestsPath), { useCaseId: "RP-SYN-DEMO-MEMBERSHIP-A" }, memberHeaders), 422).state, "UNSUPPORTED");
  assert.equal(json(await post(url("verifier", requestsPath), { useCaseId: "RP-SYN-DEMO-MEMBERSHIP-B" }, headers), 422).state, "UNSUPPORTED");

  const begin = url("verifier", "/api/portal/assisted/start");
  const complete = url("verifier", "/api/portal/assisted/complete");
  assert.equal(json(await post(begin, intent, { ...headers, "X-CSRF-Token": opaque(32) }), 403).error, "CSRF_REJECTED");
  const reference = json(await post(begin, intent, headers), 201);
  assert.match(reference.reference, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(json(await post(complete, reference, await verifierSession()), 410).error, "ASSISTED_REFERENCE_GONE");
  assert.deepEqual(json(await post(complete, reference, headers)), { result: "TEST_ONLY_ALTERNATIVE_COMPLETED" });
  assert.equal(json(await post(complete, reference, headers), 410).error, "ASSISTED_REFERENCE_GONE");
});

await check("Verifier refuses client verdicts and keeps the protected control API private", async () => {
  const headers = await verifierSession();
  assert.equal(json(await post(url("verifier", requestsPath), { ...intent, verdict: "VALID" }, headers), 400).error, "REQUEST_REJECTED");
  assert.equal(json(await post(url("verifier", requestsPath), intent, { origin: verifierOrigin }), 401).error, "SESSION_REJECTED");
  assert.equal(json(await post(url("verifier", requestsPath), intent, { ...headers, origin: url("selfcare").origin }), 403).error, "ORIGIN_REJECTED");
  status(await post(url("verifier", "/v1/presentations"), intent), 404);
  status(await post(url("egov-login.rp", "/v1/presentations"), intent), 404);
  status(await call(url("verifier-backend", "/v1/presentations")), 404);
});

await check("Kotlin Catalogue serves a signed release-bound snapshot with matching digests", async () => {
  status(await call(url("catalogue", "/health")), 200);
  const snapshot = json(await call(url("catalogue", "/snapshots/current")));
  const { payload } = compactJws(snapshot.release_manifest, pin("release-manifest-signer"));
  assert.equal(payload.run_id, runId);
  assert.equal(payload.execution_overlay, "SYNTHETIC_FULL_V1");
  const digest = sha256(b64(snapshot.profile_index)).toString("hex");
  assert.equal(payload.active_local_profile_manifest_digest, digest);
  const index = JSON.parse(b64(snapshot.profile_index));
  for (const name of ["definition", "state", "deployment"]) {
    assert.equal(index[`${name}_sha256`], sha256(b64(snapshot[name])).toString("hex"));
  }
  assert.deepEqual(json(await call(url("catalogue", `/snapshots/${digest}`))), snapshot);
});

await check("Kotlin Attestation issues a verified Membership SD-JWT and signed status list", async () => {
  assert.equal(json(await call(url("attest", "/health"))).status, "UP");
  const route = "/.well-known/openid-credential-issuer";
  const metadata = json(await call(url("attest", route)));
  assert.equal(metadata.credential_issuer, url("membership.issuer").origin);
  assert.deepEqual(json(await call(url("membership.issuer", route))), metadata);
  const offer = json(await post(url("membership.issuer", "/credential-offer"), { mode: "IMMEDIATE" }));
  assert.equal(offer.credential_issuer, metadata.credential_issuer);
  assert.match(offer.grants.authorization_code.issuer_state, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
  const offerPayload = JSON.parse(b64(offer.grants.authorization_code.issuer_state.split(".")[0]));
  assert.equal(offerPayload.run_id, runId);
  assert.equal(offerPayload.mode, "IMMEDIATE");
  assert.match(offerPayload.offer_id, /^[A-Za-z0-9_-]{22}$/);
  const { c_nonce: nonce } = json(await call(url("membership.issuer", "/nonce"), { method: "POST" }));
  assert.equal(b64(nonce).length, 32);

  const release = json(await call(url("catalogue", "/snapshots/current")));
  const membership = JSON.parse(b64(release.definition)).membership;
  const dpop = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const holder = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const walletJwk = dpop.publicKey.export({ format: "jwk" });
  const holderJwk = holder.publicKey.export({ format: "jwk" });
  const runtimeKey = (label) => createPrivateKey({ key: runtime(`material/${label}.key`), format: "der", type: "pkcs8" });
  const attesterChain = (kind) => [runtime(`material/membership-${kind}.cer`).toString("base64")];
  const authority = runtimeKey("membership-authorisation-signer");
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + 600;
  const reference = (kind) => ({
    exp, status: { status_list: { idx: 55, uri: `https://${host("status")}/${kind}/v1/${runId}/demo` } },
  });
  const wia = fixtureJws({ typ: "oauth-client-attestation+jwt", x5c: attesterChain("wia") },
    { cnf: { jwk: walletJwk }, exp, client_status: reference("wia") }, runtimeKey("membership-wia"));
  const ka = fixtureJws({ typ: "key-attestation+jwt", x5c: attesterChain("ka") }, {
    attested_keys: [holderJwk], certification: `https://${host("certification")}/key-storage/v1`,
    iat, exp, nonce, key_storage: ["iso_18045_high"], user_authentication: ["iso_18045_high"], key_storage_status: reference("ka"),
  }, runtimeKey("membership-ka"));
  const proof = fixtureJws({ typ: "openid4vci-proof+jwt", jwk: holderJwk, key_attestation: ka },
    { aud: metadata.credential_issuer, iat, nonce }, holder.privateKey);
  const token = fixtureJws({
    typ: "at+jwt", kid: `membership-authorisation-signer.${sha256(runtime("material/membership-authorisation-signer.pub")).toString("base64url")}`,
  }, {
    iss: offer.grants.authorization_code.authorization_server, aud: metadata.credential_issuer, scope: membership.profile_id,
    run_id: runId, issuer_state: offer.grants.authorization_code.issuer_state, iat, exp, jti: opaque(16),
    mode: "IMMEDIATE", trigger: "NONE", wia_sha256: sha256(wia).toString("hex"), ka_sha256: [sha256(ka).toString("hex")],
    snapshot_reference: sha256(b64(release.profile_index)).toString("hex"),
    cnf: { jkt: sha256(canonicalize(walletJwk)).toString("base64url") },
  }, authority);
  const dpopJwt = fixtureJws({ typ: "dpop+jwt", jwk: walletJwk }, {
    htu: metadata.credential_endpoint, htm: "POST", jti: opaque(16), iat, ath: sha256(token).toString("base64url"),
  }, dpop.privateKey);
  const issued = json(await post(new URL(metadata.credential_endpoint), {
    credential_configuration_id: membership.profile_id, proofs: { jwt: [proof] },
  }, { authorization: `DPoP ${token}`, DPoP: dpopJwt, "OAuth-Client-Attestation": wia }));
  assert.equal(issued.credentials.length, 1);
  const [compact, disclosure, end] = issued.credentials[0].credential.split("~");
  assert.equal(end, "");
  const { header, payload } = compactJws(compact, pin("membership-credential-signer"));
  assert.ok(Array.isArray(header.x5c) && header.x5c.length >= 1);
  const leafCert = new X509Certificate(Buffer.from(header.x5c[0], "base64"));
  assert.ok(leafCert.publicKey.export({ format: "der", type: "spki" }).equals(runtime("material/membership-credential-signer.pub")));
  assert.equal(payload.vct, membership.vct);
  assert.equal(payload.iss, metadata.credential_issuer);
  assert.equal(typeof payload.nbf, "number");
  assert.equal(payload.nbf, payload.iat);
  assert.deepEqual(payload.cnf.jwk, holderJwk);
  assert.deepEqual(payload._sd, [sha256(disclosure).toString("base64url")]);
  assert.deepEqual(JSON.parse(b64(disclosure)).slice(1), ["member", true]);
  const statusUri = payload.status.status_list.uri;
  const signedStatus = status(await call(new URL(statusUri)), 200);
  const published = compactJws(signedStatus.text, pin("membership-status-signer"));
  assert.equal(published.payload.sub, statusUri);
});

await check("Kotlin Trust serves healthy, independently verified projection and time-anchor JWS", async () => {
  assert.equal(json(await call(url("trust", "/health"))).status, "UP");
  for (const [path, key] of [["projection", "trust-projection"], ["trusted-time", "trusted-time"]]) {
    const response = status(await call(url("trust", `/${path}/${runId}/current.jws`)), 200);
    const { payload } = compactJws(response.text, pin(key));
    assert.equal(payload.run_id, runId);
    assert.equal(response.headers.etag, `"${sha256(response.bytes).toString("hex")}"`);
  }
});

await check("Trusted-time refresh uses the edge's pinned socket address", async () => {
  const inspect = (service, format) => execFileSync("docker", ["inspect", "--format", format,
    compose("ps", "--quiet", service)], { encoding: "utf8", timeout: 10_000 }).trim();
  const edgeAddress = inspect("edge-nginx", '{{(index .NetworkSettings.Networks "bgow-demo-stack_workloads").IPAddress}}');
  assert.match(edgeAddress, /^\d+\.\d+\.\d+\.\d+$/);
  assert.ok(JSON.parse(inspect("svc-trust", "{{json .Config.Env}}")).includes(`BGOW_TRUST_REFRESH_TRUSTED_PROXY_IP=${edgeAddress}`));
  assert.match(compose("exec", "-T", "edge-nginx", "nginx", "-T"), /proxy_set_header X-Forwarded-For \$remote_addr;/);
  const time = compactJws((await call(url("trust", `/trusted-time/${runId}/current.jws`))).text, pin("trusted-time"));
  const challenge = opaque(32);
  const refreshPath = `/trusted-time/${runId}/refresh`;
  const refresh = {
    profile_id: time.payload.profile_id, run_id: runId, client_challenge: challenge,
  };
  const contentType = "application/vnd.bg-open-wallet.trusted-time-refresh-request.v1+jcs";
  const accept = "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws";
  const direct = compose("exec", "-T", "edge-nginx", "curl", "--silent", "--show-error", "--noproxy", "*",
    "--tlsv1.3", "--tls-max", "1.3", "--cacert", "/run/tls/root-ca.pem",
    "--connect-to", "trust.bg-open-wallet.test:8443:svc-trust:8443",
    "--header", `Content-Type: ${contentType}`, "--header", `Accept: ${accept}`,
    "--data-binary", canonicalize(refresh), "--write-out", "\n%{http_code}", `https://trust.bg-open-wallet.test:8443${refreshPath}`);
  const [error, code] = direct.split("\n");
  assert.equal(code, "403");
  assert.equal(JSON.parse(error).code, "WRONG_ORIGIN");
  const response = status(await post(url("trust", refreshPath), refresh, { "content-type": contentType, accept }), 200);
  const proof = compactJws(response.text, pin("trusted-time"));
  assert.equal(proof.payload.client_challenge, challenge);
  assert.equal(proof.payload.run_id, runId);
});

await check("CTR-044 Device Signing serves a 256-bit challenge and a CA-signed CRL", async () => {
  assert.equal(json(await call(url("trust", "/device-signing-health"))).status, "UP");
  const path = `/device-signing/${runId}`;
  const challenge = json(await post(url("trust", path + "/challenge"), {
    run_id: runId, profile_id: "synthetic-device-signing-v1", request_id: opaque(16), csr_sha256: "f".repeat(64),
  }));
  assert.equal(b64(challenge.challenge).length, 32);
  const crl = status(await call(url("trust", path + "/crl.crl")), 200);
  assert.equal(crl.headers["content-type"], "application/pkix-crl");
  const result = spawnSync("openssl", ["crl", "-inform", "DER", "-noout", "-verify",
    "-CAfile", ".runtime/material/device-root.pem"], { cwd: directory, input: crl.bytes, encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /verify OK/);
});

await check("Device Signing serves the revoked serial and monotonic CRL on its first read after restart", async () => {
  const path = `/device-signing/${runId}`;
  const keys = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = keys.publicKey.export({ format: "der", type: "spki" });
  const scratch = mkdtempSync(join(tmpdir(), "bgow-device-signing-"));
  let csr;
  try {
    const keyFile = join(scratch, "leaf.pem");
    writeFileSync(keyFile, keys.privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
    csr = execFileSync("openssl", ["req", "-new", "-key", keyFile, "-subj", "/", "-sha256", "-outform", "DER"]);
  } finally {
    rmSync(scratch, { recursive: true });
  }
  const runFields = { run_id: runId, profile_id: "synthetic-device-signing-v1" };
  const binding = { ...runFields, request_id: opaque(16), csr_sha256: sha256(csr).toString("hex") };
  const { challenge } = json(await post(url("trust", path + "/challenge"), binding));
  const proof = fixtureJws({
    kid: sha256(spki).toString("base64url"), typ: "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws",
  }, { ...binding, certificate_challenge: challenge, domain: "BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1" }, keys.privateKey);
  const issueUrl = url("trust", path + "/issue");
  const issue = {
    ...runFields, request_id: binding.request_id, challenge, csr_der: csr.toString("base64url"),
    target_spki_digest: sha256(spki).toString("hex"), compact_target_key_jws: proof,
  };
  const issued = status(await post(issueUrl, issue), 200);
  const issuedBody = JSON.parse(issued.text);
  const leaf = new X509Certificate(b64(issuedBody.leaf_der));
  const root = new X509Certificate(b64(issuedBody.chain[0]));
  assert.ok(leaf.verify(root.publicKey));
  const readCrl = async () => {
    const { bytes } = status(await call(url("trust", path + "/crl.crl")), 200);
    const details = spawnSync("openssl", ["crl", "-inform", "DER", "-crlnumber", "-text", "-noout", "-verify",
      "-CAfile", ".runtime/material/device-root.pem"], { cwd: directory, input: bytes, encoding: "utf8" });
    assert.ifError(details.error);
    assert.equal(details.status, 0, details.stderr);
    assert.match(details.stderr, /verify OK/);
    const number = BigInt(details.stdout.match(/^crlNumber=(0x[0-9a-f]+)$/im)[1]);
    const serials = [...details.stdout.matchAll(/Serial Number: ([a-f0-9]+)$/igm)].map(match => BigInt(`0x${match[1]}`));
    return { bytes, number, serials };
  };
  const initial = await readCrl();
  assert.equal(json(await post(url("trust", path + "/revoke"), {
    ...runFields, revocation_handle: issuedBody.revocation_handle,
  })).status, "REVOKED");
  const before = await readCrl();
  assert.equal(before.number, initial.number + 1n);
  assert.ok(before.serials.includes(BigInt(`0x${leaf.serialNumber}`)));
  compose("restart", "svc-device-signing");
  await waitForService("svc-device-signing");
  const first = await readCrl();
  assert.deepEqual(first, before);
  assert.deepEqual(status(await post(issueUrl, issue), 200).bytes, issued.bytes);
});

await check("Real Kotlin PID Provider serves issuer metadata through Nginx", async () => {
  assert.equal(json(await call(url("pid", "/health"))).status, "UP");
  const metadata = json(await call(url("pid", "/.well-known/openid-credential-issuer")));
  assert.equal(Object.keys(metadata.credential_configurations_supported).length, 2);
  const keys = json(await call(url("pid", `/oauth/${runId}/jwks.json`)));
  assert.equal(keys.keys[0].alg, "ES256");
});

await check("Go transparency and witness handlers answer on the private Docker network", () => {
  for (const [peer, path] of [["transparency", "/release"], ["witness", "/verify-and-archive"]]) {
    const result = compose("exec", "-T", "edge-nginx", "sh", "-ec",
      'printf "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" "$2" "$1" | nc -w 5 "$1" 8080',
      "probe", peer, path);
    assert.match(result, /^HTTP\/1\.1 400\b/);
    assert.equal(result.split("\r\n\r\n")[1], "request rejected");
  }
});

function formAction(page, id) {
  const tag = page.text.match(new RegExp(`<form\\b[^>]*\\bid="${id}"[^>]*>`))?.[0];
  assert.ok(tag, `Keycloak form ${id} missing`);
  const action = /\baction="([^"]+)"/.exec(tag)?.[1];
  assert.ok(action, `Keycloak form ${id} action missing`);
  const target = new URL(action.replaceAll("&amp;", "&"), identity);
  assert.equal(target.origin, identity.origin);
  return target;
}

const operatorUrl = (module, path) => url(`${operators[module].hostLabel ?? module}.operator`, path);
const operatorApi = (module) => `/api/modules/${module}`;

async function signIn(module, accountName = operators[module].account, raw = false) {
  const target = operatorUrl(module);
  const auth = `/auth/${module}`;
  const callbackPath = auth + "/callback";
  const cookieName = `__Host-operator-${module}`;
  const cookieJar = new Map();
  function keycloakCookies(response) {
    for (const header of response.headers["set-cookie"] ?? []) {
      const token = header.split(";", 1)[0];
      cookieJar.set(token.slice(0, token.indexOf("=")), token);
    }
  }
  const cookieHeaders = () => ({ cookie: [...cookieJar.values()].join("; "), origin: identity.origin });
  const account = JSON.parse(runtime("workforce-credentials.json")).find(({ username }) => username === accountName);
  assert.ok(account);

  const begin = status(await call(new URL(auth + "/login?lang=en", target)), 303);
  const loginCookie = secureCookie(begin, cookieName + "-login");
  const authorization = new URL(begin.headers.location);
  assert.equal(authorization.origin, identity.origin);
  assert.equal(authorization.searchParams.get("client_id"), `app-operator-${module}`);
  assert.equal(authorization.searchParams.get("redirect_uri"), new URL(callbackPath, target).href);
  assert.equal(authorization.searchParams.get("scope"), `openid operator:${module}`);
  assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
  const verifier = opaque(32);
  if (raw) authorization.searchParams.set("code_challenge", sha256(verifier).toString("base64url"));
  const loginPage = status(await call(authorization), 200);
  keycloakCookies(loginPage);
  const webAuthn = status(await form(formAction(loginPage, "kc-form-login"),
    { username: account.username, password: account.password, credentialId: "" }, cookieHeaders()), 200);
  keycloakCookies(webAuthn);
  const challenge = /challenge\s*:\s*"([A-Za-z0-9_-]+)"/.exec(webAuthn.text)?.[1];
  assert.ok(challenge, "Keycloak WebAuthn challenge missing");
  assert.match(webAuthn.text, /userVerification\s*:\s*"required"/);
  const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", origin: identity.origin, challenge, crossOrigin: false }));
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(Date.now() >>> 0);
  const authenticatorData = Buffer.concat([sha256(identity.hostname), Buffer.of(0x05), counter]);
  const assertion = sign("sha256", Buffer.concat([authenticatorData, sha256(clientData)]), account.privateKey);
  const grant = status(await form(formAction(webAuthn, "webauth"), {
    clientDataJSON: clientData.toString("base64url"), authenticatorData: authenticatorData.toString("base64url"),
    signature: assertion.toString("base64url"), credentialId: account.credentialId, userHandle: "", error: "",
  }, cookieHeaders()), 302);
  const callback = new URL(grant.headers.location);
  assert.equal(callback.origin, target.origin);
  assert.equal(callback.pathname, callbackPath);
  assert.ok(callback.searchParams.get("code"), "Keycloak did not grant an authorization code");

  if (raw) {
    const token = json(await form(new URL(`${issuer}/protocol/openid-connect/token`), {
      grant_type: "authorization_code", client_id: `app-operator-${module}`, code: callback.searchParams.get("code"),
      code_verifier: verifier, redirect_uri: new URL(callbackPath, target).href,
    }));
    return token.access_token;
  }
  const session = status(await call(callback, { headers: { cookie: loginCookie } }), 303);
  const cookie = secureCookie(session, cookieName);
  assert.equal(session.headers.location, `/modules/${module}?lang=en`);
  const view = json(await call(operatorUrl(module, operatorApi(module) + "/session"), { headers: { cookie } }));
  if (accountName === operators[module].account) assert.deepEqual(view.roles.sort(), operators[module].roles);
  const writable = view.roles.some((role) => role === "MAKER" || role === "CHECKER");
  assert.equal(view.commands.length > 0, writable);
  assert.match(view.csrf, /^[A-Za-z0-9_-]{43}$/);
  return { cookie, csrf: view.csrf, account };
}

await check("Operator projections verify ES256 signatures and the requested module audience", async () => {
  const peer = "operator-reads";
  const route = "/v1/operator/audit";
  assert.equal(json(internalRequest(peer, "/health")).status, "UP");
  status(internalRequest(peer, route), 401);
  const unsigned = [Buffer.from('{"alg":"none"}').toString("base64url"),
    Buffer.from(JSON.stringify({ iss: issuer, aud: "app-operator-audit" })).toString("base64url"), ""].join(".");
  status(internalRequest(peer, route, undefined, { Authorization: `Bearer ${unsigned}` }), 401);
  const foreign = await signIn("incident", "maker", true);
  status(internalRequest(peer, route, undefined, { Authorization: `Bearer ${foreign}` }), 403);
  const audit = await signIn("audit", "auditor", true);
  assert.ok(Array.isArray(json(internalRequest(peer, route, undefined, { Authorization: `Bearer ${audit}` })).events));
  status(internalRequest(peer, route + "/unknown", undefined, { Authorization: `Bearer ${audit}` }), 404);
});

const operatorTables = {
  audit: ["events"],
  "rp-registrar": ["relyingParties", "changes"],
  "provider-registrar": ["providers", "catalogue", "changes"],
  incident: ["incidents", "changes"],
  approval: ["changes"],
};
const operatorSessions = new Map();
for (const [module, { hostLabel = module }] of Object.entries(operators)) {
  await check(`Operator ${hostLabel} serves static assets and enforces an isolated Keycloak WebAuthn session`, async () => {
    await staticPortal(`${hostLabel}.operator`, "operator-portal", `/modules/${module}`);
    const { cookie, csrf } = await signIn(module);
    operatorSessions.set(module, { cookie, csrf });
    const view = json(await call(operatorUrl(module, operatorApi(module) + "/view"), { headers: { cookie } }));
    assert.deepEqual(view.tables.map(table => table.kind), operatorTables[module]);
    assert.ok(view.tables.every(table => table.fields.length > 0 && Array.isArray(table.rows)));
    if (module === "rp-registrar") {
      const [registry, changes] = view.tables;
      assert.equal(registry.rows.length, 6);
      assert.deepEqual(registry.rows.find(row => row.reference === "rp-syn-egov-login"),
        { reference: "rp-syn-egov-login", version: 1, status: "REGISTERED", admission: "ADMITTED" });
      assert.deepEqual(changes.rows, []);
    } else assert.ok(view.tables.every(table => table.rows.length === 0));
    const foreign = module === "audit" ? "incident" : "audit";
    status(await call(operatorUrl(module, `/modules/${foreign}`)), 404);
    const foreignSession = operatorApi(foreign) + "/session";
    for (const target of [operatorUrl(foreign, foreignSession), operatorUrl(module, foreignSession)]) {
      assert.equal(json(await call(target, { headers: { cookie } }), 403).error, "MODULE_BINDING_REJECTED");
    }
    const logout = operatorUrl(module, `/auth/${module}/logout`);
    assert.equal(json(await form(logout, { csrf }, { cookie, origin: operatorUrl(foreign).origin }), 403).error, "ORIGIN_REFUSED");
  });
}
await check("Authenticated AUDITOR write is refused by the real Operator Portal", async () => {
  const { cookie, csrf } = operatorSessions.get("audit") ?? await signIn("audit");
  const target = operatorUrl("audit", operatorApi("audit") + "/changes");
  const refusal = await form(target, { csrf, action: "REQUEST_RELEASE" }, { cookie, origin: target.origin });
  assert.equal(json(refusal, 403).error, "AUDITOR_WRITE_DENIED");
});

const currentOperatorTables = async (module, session) => json(await call(operatorUrl(module, operatorApi(module) + "/view"), {
  headers: { cookie: session.cookie },
})).tables;

function operatorActions(module, maker, checker) {
  const changeUrl = operatorUrl(module, operatorApi(module) + "/changes");
  const current = (session = maker) => currentOperatorTables(module, session);
  const command = async (session, fields, { changeDigest, signingKey = session.account.approvalPrivateKey,
    lifetime = 120, registryCommands, role, nativeSigningKey = signingKey, signed } = {}) => {
    const key = createPrivateKey(signingKey);
    const publicKey = createPublicKey(key).export({ format: "der", type: "spki" });
    const digest = sha256(canonicalize(fields)).toString("hex");
    const iat = Math.floor(Date.now() / 1_000);
    const exp = iat + lifetime;
    const claims = { run_id: runId, sub: session.account.id, aud: `app-operator-${module}`, iat, exp,
      jti: opaque(16), command: digest, change: changeDigest ?? digest };
    if (registryCommands) {
      const nativeKey = createPrivateKey(nativeSigningKey);
      const nativePublicKey = createPublicKey(nativeKey).export({ format: "der", type: "spki" });
      const registryDigest = sha256(canonicalize(registryCommands)).toString("hex");
      if (role === "MAKER") {
        claims.change = sha256(canonicalize({ ...fields, registryDigest })).toString("hex");
        claims.registryCommands = registryCommands;
      }
      const iso = seconds => new Date(seconds * 1_000).toISOString().replace(".000Z", "Z");
      claims.registryProofs = module === "rp-registrar" ? registryCommands.map(({ id, body }) =>
        fixtureJws({ typ: "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws",
          kid: `operator-approval.${sha256(nativePublicKey).toString("base64url")}` }, {
          role, body_sha256: sha256(canonicalize(body)).toString("hex"), request_id: id, idempotency_key: id,
          iat, exp, jti: opaque(16), iss: issuer, sub: session.account.id, scope: "RP_REGISTRAR",
        }, nativeKey)) : registryCommands.filter(item => role === "MAKER" || item.action === "APPROVE").map(item => {
        const commandHash = sha256(canonicalize({ domain: "BGOW_PROVIDER_REGISTRY_V1", ...item })).toString("hex");
        const input = ["BGOW_FOUR_EYES_V1", "demo-provider-registration", role, session.account.id, commandHash, iso(exp)].join("\n");
        return sign("sha256", Buffer.from(input), { key: nativeKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
      });
    }
    const approval = signed ?? fixtureJws({
      typ: "application/vnd.bg-open-wallet.demo-operator-approval.v1+jws",
      kid: `operator-approval.${sha256(publicKey).toString("base64url")}`,
    }, claims, key);
    const result = await form(changeUrl, { ...fields, approval, csrf: session.csrf }, {
      cookie: session.cookie, origin: operatorUrl(module).origin,
    });
    result.approval = approval;
    return result;
  };
  const row = async (session, reference, kind = "changes") =>
    (await current(session)).find(table => table.kind === kind).rows.find(item => item.reference === reference);
  const proposals = new Map();
  const propose = async (fields, { lifetime, registryCommands } = {}) => {
    const proposal = json(await command(maker, fields, { lifetime, registryCommands, role: "MAKER" }), 202);
    const pending = await row(checker, proposal.reference);
    assert.equal(pending.state, "PENDING");
    assert.equal(pending.targetRef, fields.reference);
    assert.equal(pending.targetVersion, fields.version);
    if (fields.category) assert.equal(pending.targetCategory, fields.category);
    if (registryCommands) {
      assert.equal(pending.registryCommand, canonicalize(registryCommands));
      assert.equal(pending.registryDigest, sha256(pending.registryCommand).toString("hex"));
      proposals.set(pending.reference, registryCommands);
    }
    const binding = registryCommands ? { ...fields, registryDigest: pending.registryDigest } : fields;
    assert.equal(pending.changeDigest, sha256(canonicalize(binding)).toString("hex"));
    return pending;
  };
  const decide = (pending, { session = checker, signingKey, registryCommands = proposals.get(pending.reference), nativeSigningKey, lifetime, signed } = {}) =>
    command(session, { action: "APPROVE_CHANGE", reference: pending.reference, version: pending.version },
      { changeDigest: pending.changeDigest, signingKey, registryCommands, nativeSigningKey, lifetime, signed, role: "CHECKER" });
  return { row, propose, decide, command };
}

function rpCommands(useCaseId, targets, expectedSequence) {
  const effective = Math.floor(Date.now() / 1_000) * 1_000 + 5_000;
  const effective_at = new Date(effective).toISOString().replace(".000Z", "Z");
  return {
    effective,
    registryCommands: targets.map((target_status, index) => ({
      id: opaque(16),
      body: { use_case_id: useCaseId, target_status, effective_at,
        ...(expectedSequence === undefined ? {} : { expected_sequence: expectedSequence + index }) },
    })),
  };
}

function providerCommands(reference, category) {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const provider_id = sha256(canonicalize([runId, "provider", reference])).subarray(0, 16).toString("base64url");
  const endpoint = `https://synthetic-provider.bg-open-wallet.test/registry/${sha256(reference).toString("hex")}`;
  const public_key_sha256 = sha256(publicKey.export({ format: "der", type: "spki" })).toString("hex");
  return { registryCommands: ["APPLY", "APPROVE"].map((action, expected_version) => ({
    command_id: opaque(16), action, expected_version, provider_id, role: category, endpoint, public_key_sha256,
  })) };
}

await check("Operator maker rejects invalid native command shapes and leaves the journal readable", async () => {
  const module = "rp-registrar";
  const maker = await signIn(module, "registrar");
  const { command } = operatorActions(module, maker);
  const fields = { action: "SUSPEND_RP", reference: "rp-syn-egov-login", version: 1 };
  const before = await currentOperatorTables(module, maker);
  let nested = "not an effective time";
  for (let depth = 0; depth < 28; depth++) nested = [nested];
  for (const invalid of [123, nested]) {
    const { registryCommands } = rpCommands("RP-SYN-EGOV-LOGIN", ["SUSPENDED"]);
    registryCommands[0].body.effective_at = invalid;
    assert.equal(json(await command(maker, fields, { registryCommands, role: "MAKER" }), 409).reason, "INVALID_APPROVAL");
    assert.deepEqual(await currentOperatorTables(module, maker), before);
  }
});

await check("RP checker commits canonical registration and the Verifier denies a suspended e-government RP", async () => {
  const module = "rp-registrar";
  const maker = await signIn(module, "registrar");
  const checker = await signIn(module, "registrar-checker");
  assert.notEqual(maker.account.id, checker.account.id);
  const { row, propose, decide } = operatorActions(module, maker, checker);
  const payment = "rp-syn-ts12-payment";
  assert.equal((await row(maker, payment, "relyingParties")).status, "UNREGISTERED");
  const full = JSON.parse(runtime("operator-state/rp-registrar/rp-synthetic-full-v1.json"));
  const paymentPlan = rpCommands("RP-SYN-TS12-PAYMENT", ["PENDING_ACTIVATION", "REGISTERED"], full.projection.length - 1);
  const registration = await propose({ action: "REGISTER_RP", reference: payment, version: 0 }, paymentPlan);
  assert.equal(json(await decide(registration, { session: maker }), 403).error, "ACTION_REFUSED");
  assert.equal(json(await decide(registration, { signingKey: maker.account.approvalPrivateKey }), 409).reason, "INVALID_APPROVAL");
  assert.equal(json(await decide(registration, { nativeSigningKey: maker.account.approvalPrivateKey }), 409).reason, "INVALID_APPROVAL");
  await delay(Math.max(0, paymentPlan.effective - Date.now() - 250));
  const registered = json(await decide(registration));
  assert.equal(registered.state, "COMMITTED");
  assert.deepEqual(await row(maker, payment, "relyingParties"),
    { reference: payment, version: 2, status: "REGISTERED", admission: "ADMITTED" });

  const rpId = "rp-syn-egov-login";
  const verifier = await verifierSession();
  const active = json(await post(url("verifier", requestsPath), intent, verifier), 201);
  const initial = await row(maker, rpId, "relyingParties");
  const suspensionPlan = rpCommands("RP-SYN-EGOV-LOGIN", ["SUSPENDED"]);
  const suspension = await propose({ action: "SUSPEND_RP", reference: rpId, version: initial.version }, suspensionPlan);
  await delay(Math.max(0, suspensionPlan.effective - Date.now() - 250));
  const approval = json(await decide(suspension));
  assert.equal(approval.state, "COMMITTED");
  assert.equal((await row(checker, suspension.reference)).state, "COMMITTED");
  assert.equal((await row(maker, rpId, "relyingParties")).status, "SUSPENDED");
  const chain = JSON.parse(runtime("rp-projection/chain.json"));
  const head = compactJws(chain.at(-1), pin("rp-projection-signer")).payload;
  assert.equal(head.previous_digest, sha256(chain.at(-2)).toString("hex"));
  assert.equal(head.payload.records.find(record => record.rp_id === rpId).status, "SUSPENDED");

  async function denied() {
    for (let attempt = 0; attempt < 40; attempt++) {
      const response = await post(url("verifier", requestsPath), intent, verifier);
      if (response.status === 403) {
        assert.deepEqual(json(response, 403), { state: "RP_REVOKED" });
        return;
      }
      const transient = json(response, 201);
      const cancelled = await call(url("verifier", `${requestsPath}/${transient.requestId}/cancel`), { method: "POST", headers: verifier });
      if (cancelled.status === 403) {
        assert.deepEqual(json(cancelled, 403), { state: "RP_REVOKED" });
        return;
      }
      status(cancelled, 204);
      await delay(125);
    }
    assert.fail("The Verifier did not deny the suspended RP");
  }
  await denied();
  assert.equal(json(await call(url("verifier", `${requestsPath}/${active.requestId}`), { headers: verifier }), 403).state, "RP_REVOKED");
  compose("restart", "operator-rp-registrar");
  await waitForService("operator-rp-registrar");
  assert.equal((await row(maker, rpId, "relyingParties")).status, "SUSPENDED");
  await denied();

  const audit = operatorSessions.get("audit");
  const tables = json(await call(operatorUrl("audit", operatorApi("audit") + "/view?outcome=COMMITTED"), {
    headers: { cookie: audit.cookie },
  })).tables;
  assert.ok(tables[0].rows.some(({ hopId }) => hopId === approval.auditReference));
  const operatorIndex = JSON.parse(runtime("operator-state/rp-registrar/rp-registrar-index.json"));
  const operatorCommit = operatorIndex.completed[suspension.reference].committed;
  assert.equal(operatorCommit.maker, maker.account.id);
  assert.equal(operatorCommit.checker, checker.account.id);
  const registryJournal = JSON.parse(runtime("operator-state/rp-registrar/rp-synthetic-full-v1.json"));
  assert.equal(registryJournal.audit.length, 2);
  for (const mutation of registryJournal.audit) {
    assert.equal(mutation.maker, maker.account.id);
    assert.equal(mutation.checker, checker.account.id);
  }
});

async function waitForService(service) {
  const id = compose("ps", "-q", service);
  for (let attempt = 0; attempt < 60; attempt++) {
    const health = execFileSync("docker", ["inspect", "--format", "{{.State.Health.Status}}", id],
      { encoding: "utf8", timeout: 10_000 }).trim();
    if (health === "healthy") return;
    await delay(250);
  }
  assert.fail(`${service} did not return after restart`);
}

await check("SVC-PREG registration stays pending during policy outage and recovers from durable receipts", async () => {
  const module = "provider-registrar";
  const maker = await signIn(module, "registrar");
  const checker = await signIn(module, "registrar-checker");
  const { row, propose, decide } = operatorActions(module, maker, checker);
  const reference = "PROVIDER-LIVE-SMOKE";
  const plan = providerCommands(reference, "WALLET_PROVIDER");
  const pending = await propose({ action: "REGISTER_PROVIDER", reference, version: 0, category: "WALLET_PROVIDER" }, plan);
  compose("stop", "svc-catalogue");
  try {
    assert.equal(json(await decide(pending), 202).state, "PENDING");
    assert.equal((await row(checker, pending.reference)).state, "PENDING");
    assert.equal(await row(maker, reference, "providers"), undefined);
  } finally {
    compose("start", "svc-catalogue");
    await waitForService("svc-catalogue");
  }
  // The restarted peer can be healthy while a workload still has a cached DNS refusal.
  let registration = await decide(pending);
  for (let attempt = 0; registration.status === 202 && attempt < 80; attempt++) {
    assert.equal(json(registration, 202).state, "PENDING");
    await delay(500);
    registration = await decide(pending);
  }
  assert.equal(json(registration).state, "COMMITTED");
  const receipt = { reference, version: 2, category: "WALLET_PROVIDER", status: "REGISTERED",
    transport: "NOT_SENT", publication: "NOT_PUBLISHED" };
  assert.deepEqual(await row(maker, reference, "providers"), receipt);
  const stored = JSON.parse(runtime("operator-state/provider-registrar/provider-registry.json")).receipts[0];
  assert.equal(stored.keyDigest, plan.registryCommands[0].public_key_sha256);
  assert.equal(stored.maker, maker.account.id);
  assert.equal(stored.checker, checker.account.id);
  compose("restart", "operator-provider-registrar");
  await waitForService("operator-provider-registrar");
  assert.deepEqual(await row(maker, reference, "providers"), receipt);

  const secondPlan = providerCommands("PROVIDER-SECOND", "RP_ACCESS_CA");
  const second = await propose({ action: "REGISTER_PROVIDER", reference: "PROVIDER-SECOND", version: 0, category: "RP_ACCESS_CA" }, secondPlan);
  const substituted = structuredClone(secondPlan.registryCommands);
  for (const mutation of substituted) mutation.public_key_sha256 = "f".repeat(64);
  assert.equal(json(await decide(second, { registryCommands: substituted }), 409).reason, "INVALID_APPROVAL");
  assert.equal(json(await decide(second)).state, "COMMITTED");
  const forbidden = await propose({ action: "REGISTER_PROVIDER", reference: "PROVIDER-FORBIDDEN", version: 0, category: "QTSP" },
    providerCommands("PROVIDER-FORBIDDEN", "QTSP"));
  assert.equal(json(await decide(forbidden), 409).reason, "CATEGORY_NOT_ELIGIBLE");
  assert.equal(await row(maker, forbidden.targetRef, "providers"), undefined);
});

await check("SVC-INCIDENT records containment and reconciles revocation notice after receiver outage", async () => {
  const module = "incident";
  const maker = await signIn(module, "maker");
  const checker = await signIn(module, "checker");
  const { row, propose, decide, command } = operatorActions(module, maker, checker);
  const reference = "INCIDENT-LIVE-SMOKE";
  const triage = await propose({ action: "TRIAGE", reference, version: 0 });
  assert.equal(json(await decide(triage)).state, "COMMITTED");
  const triaged = await row(checker, reference, "incidents");
  assert.equal(triaged.decision, "DECISION_PENDING");
  assert.equal(triaged.execution, "PENDING");
  const containment = await propose({ action: "CONTAIN", reference, version: triaged.version });
  assert.equal(json(await decide(containment)).state, "COMMITTED");
  const contained = await row(checker, reference, "incidents");
  assert.equal(contained.finding, "POSSIBLE_COMPROMISE");
  assert.equal(contained.decision, "ISOLATE_SYNTHETIC_CONTROL");
  assert.equal(contained.execution, "COMMITTED");
  const notice = await propose({ action: "REQUEST_REVOCATION_NOTICE", reference, version: contained.version }, { lifetime: 8 });
  const receiver = new URL(".runtime/operator-state/incident/notifications", import.meta.url);
  const unavailable = new URL(".runtime/operator-state/incident/notifications.offline", import.meta.url);
  renameSync(receiver, unavailable);
  let originalApproval;
  let pendingJournal;
  try {
    const response = await decide(notice, { lifetime: 5 });
    originalApproval = response.approval;
    const receipt = json(response, 202);
    pendingJournal = runtime("operator-state/incident/incident-orchestration.log");
    assert.equal(json(await command(maker, {
      action: "REQUEST_REVOCATION_NOTICE", reference, version: contained.version,
    }), 409).reason, "IDEMPOTENCY_CONFLICT");
    assert.equal(receipt.state, "PENDING");
    assert.equal(receipt.reference, notice.reference);
    assert.equal((await row(checker, notice.reference)).state, "PENDING");
    assert.deepEqual(await row(checker, reference, "incidents"), contained);
    await delay(Math.max(0, Date.parse(notice.expiresAt) - Date.now() + 250));
    assert.ok(Date.now() > Date.parse(notice.expiresAt));
  } finally {
    renameSync(unavailable, receiver);
  }
  compose("restart", "operator-incident");
  await waitForService("operator-incident");
  assert.equal(json(await decide(notice, { signed: originalApproval })).state, "COMMITTED");
  const receipts = readdirSync(receiver);
  assert.equal(receipts.length, 1);
  const dispatchId = receipts[0].replace(/\.receipt$/, "");
  assert.match(dispatchId, /^[0-9a-f-]{36}$/);
  assert.ok(pendingJournal.includes(Buffer.from(dispatchId)), "The receiver accepted the original durable dispatch ID");
  const dispatched = await row(checker, reference, "incidents");
  assert.equal(dispatched.version, 3);
  assert.equal(dispatched.finding, "POSSIBLE_COMPROMISE");
  assert.equal(dispatched.decision, "ISOLATE_SYNTHETIC_CONTROL");
  assert.equal(dispatched.dispatch, "RECEIVED");
});

await check("Operator pending capacity is bounded per maker and an expired proposal releases its slot", async () => {
  const module = "incident";
  const maker = await signIn(module, "maker");
  const checker = await signIn(module, "checker");
  const { row, command, propose } = operatorActions(module, maker, checker);
  const proposal = index => ({ action: "TRIAGE", reference: `INCIDENT-QUOTA-${index}`, version: 0 });
  const expiring = await propose(proposal(0), { lifetime: 12 });
  for (let index = 1; index < 8; index++) await propose(proposal(index));
  const auditPath = "operator-state/incident/incident-audit.ndjson";
  const before = runtime(auditPath);
  assert.equal(json(await command(maker, proposal(8)), 409).reason, "BACKEND_UNAVAILABLE");
  await delay(Math.max(0, Date.parse(expiring.expiresAt) - Date.now() + 150));
  assert.equal(await row(checker, expiring.reference), undefined);
  await propose(proposal(8));
  assert.equal(json(await command(maker, proposal(9)), 409).reason, "BACKEND_UNAVAILABLE");
  const index = JSON.parse(runtime("operator-state/incident/incident-index.json"));
  assert.equal(Object.keys(index.active).length, 8);
  assert.equal(index.active[expiring.reference], undefined);
  const after = runtime(auditPath);
  assert.deepEqual(after.subarray(0, before.length), before);
  assert.ok(before.toString().trimEnd().split("\n").map(JSON.parse)
    .some(record => record.change.reference === expiring.reference && record.events[0]?.event === "OPERATION_REQUESTED"));
});

await check("Self-Care serves static assets and enforces Wallet Provider BFF origin and sessions", async () => {
  for (const path of ["/", "/status", "/recovery", "/notices", "/support", "/rights"]) {
    await staticPortal("selfcare", "selfcare-portal", path);
  }
  status(await call(url("verifier", "/rights")), 404);
  const origin = url("selfcare").origin;
  for (const path of ["/auth/selfcare/start", "/api/full/auth/start"]) {
    const response = json(await post(url("selfcare", path), { accountReference: opaque(16) }, { origin }));
    assert.match(response.challenge, /^[A-Za-z0-9_-]{43}$/);
    assert.ok(response.expiresAt > Date.now());
  }
  const login = await post(url("selfcare", "/auth/selfcare/start"), { accountReference: opaque(16) }, { origin: verifierOrigin });
  assert.equal(json(login, 403).error, "ORIGIN_REJECTED");
  const units = url("selfcare", "/api/selfcare/units");
  for (const headers of [{}, { authorization: `Bearer ${opaque(32)}` }, { cookie: `__Host-bgow-selfcare=${opaque(32)}` }]) {
    const response = status(await call(units, { headers }), 401);
    assert.match(json(response, 401).error, /^SESSION_(REJECTED|EXPIRED)$/);
    assert.equal(response.headers["cache-control"], "no-store, private");
  }
  status(await post(url("selfcare", "/v1/selfcare/auth/start"), { accountReference: opaque(16) }, { origin }), 404);
});

await check("Signed-out Self-Care persists controller receipts and rejects caller dispositions", async () => {
  const rights = url("selfcare", "/api/selfcare/rights");
  const headers = { origin: rights.origin };
  const receipts = new Set();
  for (const controller of ["wallet-provider", "pid-issuer", "egov-service"]) {
    const response = await post(rights, { controller }, headers);
    assert.equal(response.headers["set-cookie"], undefined);
    assert.equal(response.headers["cache-control"], "no-store, private");
    const result = json(response, 202);
    assert.deepEqual(result, { controller, receipt: result.receipt, state: "intake" });
    assert.match(result.receipt, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(compose("exec", "-T", "postgres", "psql", "-U", "demo_admin", "-d", "wallet", "-At",
      "-v", "ON_ERROR_STOP=1", "-c", `SELECT controller FROM wp_rights_intake_inbox
        WHERE receipt_id = '${result.receipt}' AND expires_at = created_at + INTERVAL '24 hours';`), controller);
    receipts.add(result.receipt);
  }
  assert.equal(receipts.size, 3);
  assert.equal(json(await post(rights, { controller: "wallet-provider", state: "completed" }, headers), 400).error,
    "REQUEST_REJECTED");
  assert.equal(json(await post(rights, { controller: "wallet-provider" }, { origin: verifierOrigin }), 403).error,
    "ORIGIN_REJECTED");
  assert.equal(json(await call(url("selfcare", "/api/selfcare/config"))).mailboxUrl, url("mailbox").href);
});

await check("Standalone Self-Care verifies and trusts its configured HTTPS upstream", async () => {
  const docker = (args, timeout = 20_000) =>
    ownedDocker(args, { timeout });
  const edge = compose("ps", "-q", "edge-nginx");
  const networks = JSON.parse(docker(["inspect", "-f", "{{json .NetworkSettings.Networks}}", edge]));
  const ingress = Object.keys(networks).find((name) => name.endsWith("_ingress"));
  assert.ok(ingress, "Nginx must be reachable from the stack ingress network");
  const image = docker(["build", "-q", "--pull=false", "-f", "../../apps/selfcare-portal/Dockerfile", "../.."], 90_000);
  for (const trusted of [true, false]) {
    const container = "bgow-selfcare-proxy-test-" + opaque(8);
    try {
      docker([
        "run", "-d", "--rm", "--name", container, "--network", ingress, "-p", "127.0.0.1::8080",
        "--add-host", `${host("selfcare")}:${networks[ingress].IPAddress}`,
        "--read-only", "--tmpfs", "/tmp:uid=101,gid=101,mode=0700", "--cap-drop", "ALL",
        "-e", `BGOW_SELFCARE_WALLET_PROVIDER_URL=${url("selfcare").origin}`,
        ...(trusted ? [
          "--mount", `type=bind,src=${directory}.runtime/tls/root-ca.pem,dst=/run/test-ca.pem,readonly`,
          "-e", "BGOW_SELFCARE_UPSTREAM_CA_FILE=/run/test-ca.pem",
        ] : []),
        image,
      ]);
      const bind = docker(["port", container, "8080/tcp"]);
      const proxy = "http://" + bind + "/api/selfcare/config";
      const fromProxy = () => new Promise((resolve, reject) => {
        const outgoing = requestHttp(proxy, { headers: { Host: host("selfcare") } }, (incoming) => {
          let body = "";
          incoming.setEncoding("utf8");
          incoming.on("data", (chunk) => { body += chunk; });
          incoming.on("error", reject);
          incoming.on("end", () => resolve({ status: incoming.statusCode, body }));
        });
        outgoing.on("error", reject);
        outgoing.setTimeout(3_000, () => outgoing.destroy(new Error("Standalone proxy timed out")));
        outgoing.end();
      });
      let response;
      for (let attempt = 0; attempt < 20; attempt++) {
        try {
          response = await fromProxy();
          break;
        } catch {
          await delay(100);
        }
      }
      assert.ok(response, "Standalone Self-Care did not listen");
      assert.equal(response.status, trusted ? 200 : 502);
      if (trusted) {
        assert.deepEqual(JSON.parse(response.body), {
          mailboxUrl: url("mailbox").href,
          origin: url("selfcare").origin,
          rpId: host("selfcare"),
          rp_id: host("selfcare"),
        });
        const config = docker(["exec", container, "cat", "/tmp/selfcare-upstream-tls.conf"]);
        assert.match(config, /proxy_ssl_verify on;/);
        assert.match(config, /proxy_ssl_server_name on;/);
      }
    } finally {
      if (spawnSync("docker", ["inspect", container], { stdio: "ignore", timeout: 10_000 }).status === 0) {
        docker(["rm", "-f", container]);
      }
    }
  }
});

await check("Standalone Self-Care rejects a trusted TLS 1.2-only peer and resolves only trusted ingress", async () => {
  const docker = ownedDocker;
  const edge = compose("ps", "-q", "edge-nginx");
  const networks = JSON.parse(docker(["inspect", "-f", "{{json .NetworkSettings.Networks}}", edge]));
  const ingress = Object.keys(networks).find((name) => name.endsWith("_ingress"));
  const peer = "bgow-selfcare-peer-" + opaque(8);
  const proxy = "bgow-selfcare-proxy-" + opaque(8);
  const image = docker(["build", "-q", "--pull=false", "-f", "../../apps/selfcare-portal/Dockerfile", "../.."]);
  const peerHost = host("selfcare-test-peer");
  try {
    docker(["run", "-d", "--rm", "--name", peer, "--network", ingress, "--network-alias", peerHost,
      ...(settings.BGOW_EDGE_KEY_GID === "1000" ? [] : ["--group-add", settings.BGOW_EDGE_KEY_GID]),
      "--mount", `type=bind,src=${directory}.runtime/tls/edge.key,dst=/run/tls/edge.key,readonly`,
      "--mount", `type=bind,src=${directory}.runtime/tls/edge.pem,dst=/run/tls/edge.pem,readonly`,
      "--entrypoint", "node", "bgow-demo-stack-web", "--input-type=module", "-e", `
        import { readFileSync } from "node:fs";
        import { createServer } from "node:https";
        const key = readFileSync("/run/tls/edge.key");
        const cert = readFileSync("/run/tls/edge.pem");
        for (const [port, version] of [[8442, "TLSv1.2"], [8443, "TLSv1.3"]]) {
          createServer({ key, cert, minVersion: version, maxVersion: version }, (req, res) => {
            res.end(JSON.stringify({ version: req.socket.getProtocol(), client: req.headers["x-forwarded-for"] }));
          }).listen(port);
        }
      `]);
    const peerProbe = (port, version) => JSON.parse(compose("exec", "-T", "edge-nginx", "curl", "-fsS",
      "--retry", "4", "--retry-connrefused", "--cacert", "/run/tls/root-ca.pem", `--tlsv${version}`,
      "--tls-max", version, `https://${peerHost}:${port}/`));
    assert.equal(peerProbe(8442, "1.2").version, "TLSv1.2");
    assert.equal(peerProbe(8443, "1.3").version, "TLSv1.3");

    for (const [port, expected] of [[8442, 502], [8443, 200]]) {
      docker(["run", "-d", "--rm", "--name", proxy, "--network", ingress, "--read-only",
        "--tmpfs", "/tmp:uid=101,gid=101,mode=0700", "--cap-drop", "ALL",
        "--mount", `type=bind,src=${directory}.runtime/tls/root-ca.pem,dst=/run/test-ca.pem,readonly`,
        "-e", "BGOW_SELFCARE_UPSTREAM_CA_FILE=/run/test-ca.pem",
        "-e", `BGOW_SELFCARE_WALLET_PROVIDER_URL=https://${peerHost}:${port}`,
        "-e", `BGOW_SELFCARE_TRUSTED_INGRESS_CIDR=${networks[ingress].IPAddress}/32`, image]);
      const viaProxy = (service, request) => compose("exec", "-T", service, ...request,
        "--header", `Host: ${host("selfcare")}`, "--header", "X-Forwarded-For: 203.0.113.6, 192.0.2.7",
        `http://${proxy}:8080/api/selfcare/config`);
      const output = viaProxy("edge-nginx", ["curl", "-sS", "--retry", "4", "--retry-connrefused", "-w", "\n%{http_code}"]);
      const [body, code] = output.split(/\n(?=\d{3}$)/);
      assert.equal(Number(code), expected);
      if (expected === 200) {
        assert.deepEqual(JSON.parse(body), { version: "TLSv1.3", client: "192.0.2.7" });
        const peerAddress = JSON.parse(docker(["inspect", "-f", "{{json .NetworkSettings.Networks}}", peer]))[ingress].IPAddress;
        const untrusted = docker(["exec", peer, "node", "-e", `
          require("node:http").get("http://${proxy}:8080/api/selfcare/config", {
            headers: { host: "${host("selfcare")}", "x-forwarded-for": "192.0.2.7" },
          }, async response => {
            const chunks = [];
            for await (const chunk of response) chunks.push(chunk);
            console.log(Buffer.concat(chunks).toString());
          });
        `]);
        assert.equal(JSON.parse(untrusted).client, peerAddress);
      }
      docker(["rm", "-f", proxy]);
    }
  } finally {
    spawnSync("docker", ["rm", "-f", proxy, peer], { stdio: "ignore", timeout: 10_000 });
  }
});

async function browser(label) {
  const page = status(await call(url(label, "/?lang=en")), 200);
  const cookie = secureCookie(page, `__Host-bgow-${label === "mailbox" ? "mailbox" : "payment"}-session`);
  const csrf = field(page.text, "csrf");
  return (path, values) => form(url(label, path + "?lang=en"), { csrf, ...values }, { cookie, origin: url(label).origin });
}

await check("Mailbox delivers a CTR-015 notice with a 256-bit read challenge and refuses replay", async () => {
  const key = settings.BGOW_MAILBOX_INGRESS_KEY;
  const machine = (path, value) => post(url("mailbox", path), value, { authorization: `Bearer ${key}` });
  const binding = { run_id: runId, destination: opaque(16), read_action: READ_ACTION };
  const time = new Date().toISOString();
  const notice = { contract_id: "CTR-015", profile: SINK, run_id: runId, destination: binding.destination,
    template_id: TEMPLATE, committed_at: time, queued_at: time };
  assert.deepEqual(json(await machine("/api/notice", notice), 202), { state: "QUEUED", attempts: 0 });
  let receipt;
  for (let attempt = 0; attempt < 30; attempt++) {
    receipt = json(await machine("/api/receipt", binding));
    if (receipt.state === "DELIVERED") break;
    await delay(100);
  }
  assert.deepEqual(receipt, { state: "DELIVERED", attempts: 1 });
  const { challenge, expires_at } = json(await machine("/api/challenge", binding), 201);
  assert.equal(b64(challenge).length, 32);
  assert.ok(Date.parse(expires_at) > Date.now());
  const read = await browser("mailbox");
  assert.match(status(await read("/read", { ...binding, challenge }), 200).text, /id="notice-body"/);
  assert.doesNotMatch(status(await read("/read", { ...binding, challenge }), 403).text, /id="notice-body"/);
  status(await machine("/api/challenge", binding), 409);
});

function outcomes(html, wallet, psp, payment) {
  for (const [scope, value] of Object.entries({ wallet, psp, payment })) {
    assert.ok(html.includes(`id="${scope}-outcome" data-outcome="${value}"`), `Unexpected ${scope} outcome`);
  }
}
for (const [type, transaction] of Object.entries(TRANSACTIONS)) {
  await check(`TS12 PSP ${type} keeps wallet, PSP and settlement states independent`, async () => {
    const submit = await browser("payment.rp");
    const start = status(await submit("/start", { profile: PROFILE, transaction_type: type }), 201);
    const id = field(start.text, "id");
    const binding = field(start.text, "binding");
    const payload = canonicalize({
      type: transaction.type, payload: fixtureRequest(type, id).payload,
      credential_ids: ["synthetic-sca-attestation"], transaction_data_hashes_alg: ["sha-256"],
    });
    assert.equal(binding, sha256(Buffer.from(payload).toString("base64url")).toString("hex"));
    outcomes(start.text, "PENDING", "PENDING", "NOT_STARTED");
    const act = (stage, outcome) => submit("/outcome", { id, binding, stage, outcome });
    status(await act("psp", "ACK"), 409);
    status(await act("payment", "SETTLED"), 409);
    outcomes(status(await act("wallet", "VALID"), 200).text, "VALID", "PENDING", "NOT_STARTED");
    status(await act("payment", "SETTLED"), 409);
    outcomes(status(await act("psp", "ACK"), 200).text, "VALID", "ACK", "NOT_STARTED");
    const settlement = await act("payment", "SETTLED");
    if (type === "PAYMENT") outcomes(status(settlement, 200).text, "VALID", "ACK", "SETTLED");
    else status(settlement, 409);
  });
}

await check("Wallet Provider public physical routes are exposed via edge TLS while internal routes stay blocked", async () => {
  assert.deepEqual(json(await call(url("wallet-provider", "/readyz"))), { status: "ready" });
  const bootstrap = json(await call(url("wallet-provider", "/v1/bootstrap"), {
    method: "POST",
    headers: { "content-type": "application/json", "cache-control": "no-store", "accept-language": "bg-BG,en;q=0.9" },
    body: "{}",
  }));
  for (const key of ["account_handle", "attempt_id", "binding_secret", "device_challenge", "unit_handle", "webauthn_challenge"]) {
    assert.equal(typeof bootstrap[key], "string");
    assert.ok(bootstrap[key].length > 0, `expected non-empty ${key}`);
  }
  status(await call(url("wallet-provider", "/internal/v1/issuer-nonces"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  }), 404);
});

console.log(`\nLive Docker smoke: ${passed}/${total} passed, ${total - passed} failed.`);
process.exitCode = passed === total ? 0 : 1;
