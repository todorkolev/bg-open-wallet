import assert from "node:assert/strict";
import { test } from "node:test";
import { allowsModule, MODULES, moduleConfig, ROLES, SESSION_TTL, type Module, type Role } from "../src/profile.ts";
import { moduleIdentity } from "../src/oidc.ts";
import { ModuleBackend, parseCommand, parseFilter, type Command } from "../src/backend.ts";
import { claims, command, EPOCH } from "./support.ts";

const modules = Object.keys(MODULES) as Module[];
test("FULL has five canonical roles and unique hosts, audiences, namespaces and permissions", () => {
  assert.deepEqual(ROLES, ["MAKER", "CHECKER", "KEY_CUSTODIAN", "AUDITOR", "REGISTRAR"]);
  const configs = modules.map(moduleConfig);
  for (const key of ["origin", "audience", "path", "permission", "cookie", "scope"] as const) {
    assert.equal(new Set(configs.map(config => config[key])).size, modules.length);
  }
  assert.equal(SESSION_TTL, 15 * 60);
});

for (const [roles, allowed] of [
  [["AUDITOR"], ["audit"]],
  [["MAKER"], ["incident", "approval"]],
  [["CHECKER"], ["incident", "approval"]],
  [["KEY_CUSTODIAN"], ["approval"]],
  [["REGISTRAR", "MAKER"], ["rp-registrar", "provider-registrar"]],
  [["REGISTRAR", "CHECKER"], ["rp-registrar", "provider-registrar"]],
  [["REGISTRAR"], []],
  [["REGISTRAR", "MAKER", "CHECKER"], []],
  [["AUDITOR", "MAKER"], []],
  [["KEY_CUSTODIAN", "CHECKER"], []],
] as [Role[], Module[]][]) {
  test(`exact module eligibility for ${roles.join("+")}`, () => {
    assert.deepEqual(modules.filter(id => allowsModule(id, roles)).sort(), [...allowed].sort());
  });
}

test("rejects unknown roles, excess audiences, foreign module scope and wrong store permission", () => {
  const config = moduleConfig("audit");
  const token = claims("audit", ["AUDITOR"]);
  for (const [patch, error] of [
    [{ operator_roles: ["AUDITOR", "SUPERADMIN"] }, "ROLE_REFUSED"],
    [{ aud: [config.audience, "foreign"] }, "MODULE_BINDING_REJECTED"],
    [{ scope: `openid ${config.scope} operator:incident` }, "MODULE_BINDING_REJECTED"],
    [{ operator_permission: "rp.lifecycle" }, "MODULE_BINDING_REJECTED"],
  ] as const) assert.throws(() => moduleIdentity({ ...token, ...patch }, "token", config, EPOCH), { message: error });
});

test("allows only exact fields, enumerated operations and permitted approval side", () => {
  const example = command("csrf", "REGISTER_RP", "RP-DEMO", 0);
  assert.equal(parseCommand(new URLSearchParams(example), "rp-registrar", ["REGISTRAR", "MAKER"]).action, "REGISTER_RP");
  assert.throws(() => parseCommand(new URLSearchParams(example), "rp-registrar", ["REGISTRAR", "CHECKER"]),
    { message: "ACTION_REFUSED" });
  for (const bad of [example + "&reference=other", example + "&subject=other", example.replace("a.b.c", "unsigned")]) {
    assert.throws(() => parseCommand(new URLSearchParams(bad), "rp-registrar", ["REGISTRAR", "MAKER"]), { message: "INVALID_INPUT" });
  }
  for (const bad of ["subject=anyone", "event=ACCESS_CHECKED&event=OPERATION_EXECUTED", "outcome=whatever"]) {
    assert.throws(() => parseFilter(new URLSearchParams(bad), "audit"), { message: "INVALID_INPUT" });
  }
});

test("the backend adapter denies foreign, expired and auditor write credentials before transport", async () => {
  const incident = moduleConfig("incident");
  const audit = moduleConfig("audit");
  const transport: typeof fetch = async () => assert.fail("the backend must not be reached");
  const ending = new AbortController().signal;
  const backend = new ModuleBackend("incident", "https://incident.backend.example.test", transport, () => EPOCH + 240);
  const validIncident = moduleIdentity(claims("incident", ["MAKER"]), "token", incident, EPOCH);
  const validAudit = moduleIdentity(claims("audit", ["AUDITOR"]), "token", audit, EPOCH);
  const request: Command = { action: "TRIAGE", reference: "INC-DEMO", version: 1, approval: "a.b.c" };
  await assert.rejects(backend.read(validAudit, {}, ending), { message: "MODULE_BINDING_REJECTED" });
  await assert.rejects(backend.read(validIncident, {}, ending), { message: "MFA_EXPIRED" });
  await assert.rejects(backend.submit(validIncident, request, ending), { message: "MFA_EXPIRED" });
  await assert.rejects(backend.submit(validAudit, request, ending), { message: "AUDITOR_WRITE_DENIED" });
});
