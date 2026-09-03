import test from "node:test";
import assert from "node:assert/strict";
import {
  copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  FIXTURE_CLASSES, LANES, assertDisabledProfiles, defaultFixtureRoot, defaultProfilePath,
  REGRESSIONS, deriveImplementations, deriveProfile, loadFixtureMatrix, loadObligations, makeResult, resolveRunners,
  runMatrix, runProbe, runSuite, validateResult,
} from "../src/suite.mjs";

const scratchParent = join(process.env.HOME, "bgow-scratch", "bgow-052", "scratch");
mkdirSync(scratchParent, { recursive: true });

function scratchDir(prefix) { return mkdtempSync(join(scratchParent, prefix)); }
function cleanFlat(directory) {
  for (const name of readdirSync(directory)) unlinkSync(join(directory, name));
  rmdirSync(directory);
}
function copyFixtures() {
  const target = scratchDir("portable-fixtures-");
  for (const name of readdirSync(defaultFixtureRoot)) copyFileSync(join(defaultFixtureRoot, name), join(target, name));
  return target;
}

const runners = resolveRunners();
const expectedClaimBoundary = Object.freeze({
  project_evidence_only: true,
  external_independence_claim: false,
  interoperability_claim: false,
  certification_claim: false,
  legal_conformance_claim: false,
  physical_radio_claim: false,
});

test(REGRESSIONS.MATRIX_REQUIRED.test, () => {
  const observations = runMatrix(runners);
  assert.equal(observations.length, LANES.length * FIXTURE_CLASSES.length * runners.length);
  for (const lane of LANES) for (const fixtureClass of FIXTURE_CLASSES) for (const runner of runners) {
    assert.ok(observations.some((row) => row.lane === lane && row.fixture_class === fixtureClass && row.implementation === runner.id));
  }
});

test(REGRESSIONS.MISSING_CELL_REASON.test, () => {
  const directory = copyFixtures();
  try {
    unlinkSync(join(directory, "remote-malformed.json"));
    assert.throws(() => loadFixtureMatrix(directory), /MISSING_REQUIRED_CELL:remote\/malformed/u);
  } finally { cleanFlat(directory); }
});

test(REGRESSIONS.MATRIX_ALLOWLIST_ADDITIVE.test, () => {
  const directory = copyFixtures();
  try {
    writeFileSync(join(directory, "remote-positive-additional.json"),
      '{"fixture_class":"positive","lane":"remote","schema_version":"bgow-portable-fixture-v1"}\n');
    assert.equal(loadFixtureMatrix(directory).get("remote/positive").length, 2);
    writeFileSync(join(directory, "future-lane-positive.json"),
      '{"fixture_class":"positive","lane":"future-lane","schema_version":"bgow-portable-fixture-v1"}\n');
    assert.throws(() => loadFixtureMatrix(directory), /FIXTURE_OUTSIDE_REQUIRED_ALLOWLIST:future-lane\/positive/u);
  } finally { cleanFlat(directory); }
});

test(REGRESSIONS.IMPLEMENTATION_INDEPENDENCE.test, () => {
  const same = [runners[0], { ...runners[0], id: "ios-wallet" }];
  assert.throws(() => deriveImplementations(same), /IMPLEMENTATIONS_NOT_INDEPENDENT/u);
});

test(REGRESSIONS.DERIVED_RESULT_RECORD.test, async (t) => {
  const observations = runMatrix(runners);
  const record = makeResult({ observations, runners });
  assert.equal(validateResult(record), true);
  assert.deepEqual(record.claim_boundary, expectedClaimBoundary);
  assert.match(record.evidence_uri, /^urn:sha256:[0-9a-f]{64}$/u);

  const required = [
    "suite_version", "profile_version", "implementation_digests", "environment", "evidence_uri", "named_review",
  ];
  for (const field of required) {
    await t.test(`missing result field ${field} rejects distinctly`, () => {
      const changed = structuredClone(record);
      delete changed[field];
      assert.throws(() => validateResult(changed), new RegExp(`RESULT_FIELD_MISSING:${field}`, "u"));
    });
  }
  await t.test("caller supplied implementation digest rejects distinctly", () => {
    assert.throws(() => makeResult({ observations: [], runners, implementation_digests: [] }),
      /CALLER_IMPLEMENTATION_DIGEST_PROHIBITED/u);
  });
  await t.test("caller supplied evidence URI rejects distinctly", () => {
    assert.throws(() => makeResult({ observations: [], runners, evidence_uri: "urn:sha256:caller" }),
      /CALLER_EVIDENCE_URI_PROHIBITED/u);
  });
  await t.test("altering result bytes invalidates the evidence URI", () => {
    const changed = structuredClone(record);
    changed.environment.arch = `${changed.environment.arch}-changed`;
    assert.throws(() => validateResult(changed), /EVIDENCE_URI_CONTENT_MISMATCH/u);
  });
});

test(REGRESSIONS.PROHIBITED_SURFACES.test, async (t) => {
  const refusals = new Map([
    ["NFC", "proximity transport downgrade is prohibited"],
    ["WIFI_AWARE", "proximity transport downgrade is prohibited"],
    ["L2CAP", "proximity transport downgrade is prohibited"],
    ["REVERSE_RETRIEVAL", "proximity transport downgrade is prohibited"],
    ["EXTRA_REQUEST", "proximity presentation permits one request and response"],
    ["EXTRA_ELEMENT", "proximity request is not minimal"],
    ["INTENT_TO_RETAIN", "proximity retention intent is prohibited"],
    ["TRANSPORT_TERMINATION", "wrong proximity termination status"],
    ["DOWNGRADE", "proximity transport downgrade is prohibited"],
  ]);
  for (const [surface, walletReason] of refusals) await t.test(`${surface} wallet refusal`, () => {
    for (const runner of runners) {
      const result = runProbe(runner, "surface", surface);
      assert.equal(result.outcome, "PASS");
      assert.equal(result.reason, `REFUSED:${surface}`);
      assert.deepEqual(result.properties, [`wallet-rejection:${walletReason}`]);
    }
  });
  for (const surface of ["SERVER_RETRIEVAL", "DEVICE_MAC"]) await t.test(`${surface} implementation absence`, () => {
    for (const runner of runners) {
      const result = runProbe(runner, "surface", surface);
      assert.equal(result.outcome, "PASS");
      assert.equal(result.reason, `NO_SURFACE:${surface}`);
      assert.deepEqual(result.properties, ["implementation-forbidden-set"]);
    }
  });
});

test(REGRESSIONS.ABSENT_ROUTES.test, async (t) => {
  for (const route of ["remote-mdoc-iso-18013-7", "cross-device", "digital-credentials-api"]) {
    await t.test(route, () => {
      for (const runner of runners) {
        const result = runProbe(runner, "route", route);
        assert.equal(result.outcome, "PASS");
        assert.equal(result.reason, `NO_ROUTE:${route}`);
      }
    });
  }
});

test(REGRESSIONS.DISABLED_PROFILES.test, async (t) => {
  const source = join(defaultFixtureRoot, "..", "disabled-profiles.json");
  const rows = assertDisabledProfiles(source);
  for (const row of rows) await t.test(`${row.id} disabled gate`, () => {
    const directory = scratchDir("disabled-profile-");
    const candidate = join(directory, "disabled-profiles.json");
    try {
      const mutated = rows.map((item) => item.id === row.id ? { ...item, selected: true } : item);
      writeFileSync(candidate, `${JSON.stringify(mutated)}\n`);
      assert.throws(() => assertDisabledProfiles(candidate), new RegExp(`PROFILE_NOT_DISABLED:${row.id}`, "u"));
    } finally { cleanFlat(directory); }
  });
});

test(REGRESSIONS.CANON_EXACT_ONCE.test, async (t) => {
  const profile = deriveProfile();
  assert.equal(profile.id, "onboarding-synthetic-v1");
  assert.match(profile.sha256, /^[0-9a-f]{64}$/u);

  const mutations = [
    ["profile id", "profile_id: onboarding-synthetic-v1", "profile_id: onboarding-synthetic-v2", "PROFILE_ID_NOT_EXACTLY_ONCE"],
    ["remote section", "  openid4vp:", "  openid4vP:", "REMOTE_PROFILE_NOT_EXACTLY_ONCE"],
    ["proximity section", "  iso_18013_5_proximity:", "  iso_18013_5_proximitY:", "PROXIMITY_PROFILE_NOT_EXACTLY_ONCE"],
    ["cross-device disabled pin", "    cross_device: DISABLED", "    cross_device: DISABLE", "CROSS_DEVICE_DISABLED_PIN_NOT_EXACTLY_ONCE"],
    ["Digital Credentials disabled pin", "    digital_credentials_api: DISABLED", "    digital_credentials_api: DISABLE", "DIGITAL_CREDENTIALS_DISABLED_PIN_NOT_EXACTLY_ONCE"],
    ["remote mdoc disabled pin", "    iso_18013_7_remote_mdoc: DISABLED", "    iso_18013_7_remote_mdoc: DISABLE", "REMOTE_MDOC_DISABLED_PIN_NOT_EXACTLY_ONCE"],
  ];
  for (const [name, from, to, reason] of mutations) await t.test(`${name} deviation names its canonical pin`, () => {
    const directory = scratchDir("portable-profile-pin-");
    const candidate = join(directory, "profile.yaml");
    try {
      const source = readFileSync(defaultProfilePath, "utf8");
      assert.notEqual(source.indexOf(from), -1);
      writeFileSync(candidate, source.replace(from, to));
      assert.throws(() => deriveProfile(candidate), new RegExp(reason, "u"));
    } finally { cleanFlat(directory); }
  });
});

test("parser-resolved duplicate members reject for every document kind and admissible spelling", async (t) => {
  const jsonSpellings = [
    ["literal JSON string", '"lane"'],
    ["Unicode-escaped JSON string", '"\\u006cane"'],
  ];
  for (const [spelling, key] of jsonSpellings) await t.test(`fixture rejects ${spelling} duplicate`, () => {
    const directory = copyFixtures();
    try {
      writeFileSync(join(directory, "remote-positive.json"),
        `{"fixture_class":"positive","lane":"remote",${key}:"remote","schema_version":"bgow-portable-fixture-v1"}\n`);
      assert.throws(() => loadFixtureMatrix(directory),
        /FIXTURE_MEMBER_NOT_EXACTLY_ONCE:remote-positive\.json:lane/u);
    } finally { cleanFlat(directory); }
  });
  for (const [spelling, key] of jsonSpellings) await t.test(`disabled profile rejects ${spelling} duplicate`, () => {
    const directory = scratchDir("portable-disabled-");
    const candidate = join(directory, "disabled-profiles.json");
    try {
      writeFileSync(candidate,
        `[{"executable_gate":"gateRemoteMdocIso180137Absent","id":"remote-mdoc-iso-18013-7","lane":false,${key}:false}]\n`);
      assert.throws(() => assertDisabledProfiles(candidate), /DISABLED_PROFILE_MEMBER_NOT_EXACTLY_ONCE:lane/u);
    } finally { cleanFlat(directory); }
  });
  for (const [spelling, key] of jsonSpellings) await t.test(`obligation map rejects ${spelling} duplicate`, () => {
    const directory = scratchDir("portable-obligation-");
    const candidate = join(directory, "obligations.json");
    try {
      writeFileSync(candidate, `[{"failure_token":"X","lane":"X",${key}:"X","test":"X"}]\n`);
      assert.throws(() => loadObligations(candidate), /OBLIGATION_MEMBER_NOT_EXACTLY_ONCE:lane/u);
    } finally { cleanFlat(directory); }
  });

  const yamlSpellings = [
    ["plain YAML key", "member: two"],
    ["space-before-colon YAML key", "member : two"],
    ["single-quoted YAML key", "'member': two"],
    ["double-quoted YAML key", '"member": two'],
    ["x-escaped double-quoted YAML key", '"\\x6dember": two'],
    ["u-escaped double-quoted YAML key", '"\\u006dember": two'],
    ["U-escaped double-quoted YAML key", '"\\U0000006dember": two'],
    ["explicit YAML key", "? member\n  : two"],
    ["literal-block YAML key", "? |-\n    member\n  : two"],
    ["folded-block YAML key", "? >-\n    member\n  : two"],
    ["tagged YAML string key", "!!str member: two"],
    ["anchored YAML string key", "&member-name member: two"],
  ];
  for (const [spelling, duplicate] of yamlSpellings) await t.test(`canonical profile rejects ${spelling} duplicate`, () => {
    const directory = scratchDir("portable-profile-");
    const candidate = join(directory, "profile.yaml");
    try {
      const source = readFileSync(defaultProfilePath, "utf8");
      writeFileSync(candidate, `${source}\nduplicate_probe:\n  member: one\n  ${duplicate}\n`);
      assert.throws(() => deriveProfile(candidate), /PROFILE_MEMBER_NOT_EXACTLY_ONCE/u);
    } finally { cleanFlat(directory); }
  });
  await t.test("canonical profile rejects a flow-mapping YAML duplicate", () => {
    const directory = scratchDir("portable-profile-");
    const candidate = join(directory, "profile.yaml");
    try {
      const source = readFileSync(defaultProfilePath, "utf8");
      writeFileSync(candidate, `${source}\nduplicate_probe: {member: one, "member": two}\n`);
      assert.throws(() => deriveProfile(candidate), /PROFILE_MEMBER_NOT_EXACTLY_ONCE/u);
    } finally { cleanFlat(directory); }
  });
  await t.test("canonical profile rejects an alias-resolved YAML key duplicate", () => {
    const directory = scratchDir("portable-profile-");
    const candidate = join(directory, "profile.yaml");
    try {
      const source = readFileSync(defaultProfilePath, "utf8");
      writeFileSync(candidate,
        `${source}\nduplicate_key: &member-key member\nduplicate_probe:\n  *member-key: one\n  member: two\n`);
      assert.throws(() => deriveProfile(candidate), /PROFILE_MEMBER_NOT_EXACTLY_ONCE/u);
    } finally { cleanFlat(directory); }
  });
  await t.test("canonical profile rejects an indented sequence-mapping YAML duplicate", () => {
    const directory = scratchDir("portable-profile-");
    const candidate = join(directory, "profile.yaml");
    try {
      const source = readFileSync(defaultProfilePath, "utf8");
      writeFileSync(candidate, `${source}\nduplicate_probe:\n  - member: one\n    "member": two\n`);
      assert.throws(() => deriveProfile(candidate), /PROFILE_MEMBER_NOT_EXACTLY_ONCE/u);
    } finally { cleanFlat(directory); }
  });
});

test("obligation mapping names a live regression and failure oracle for every suite obligation", () => {
  assert.deepEqual(loadObligations(), Object.values(REGRESSIONS));
});

test(REGRESSIONS.PROJECT_ONLY_CLAIM.test, async (t) => {
  const record = runSuite();
  assert.equal(record.verdict, "PASS");
  assert.deepEqual(record.claim_boundary, expectedClaimBoundary);
  for (const field of Object.keys(expectedClaimBoundary)) {
    await t.test(`wrong claim-boundary field ${field} rejects distinctly`, () => {
      const changed = structuredClone(record);
      changed.claim_boundary[field] = !expectedClaimBoundary[field];
      assert.throws(() => validateResult(changed), new RegExp(`CLAIM_BOUNDARY_INVALID:${field}`, "u"));
    });
  }
  const matrix = new Map();
  for (const row of record.matrix) matrix.set(`${row.lane}/${row.fixture_class}/${row.implementation}`, row.outcome);
  console.log(`CONFORMANCE_MATRIX ${JSON.stringify(Object.fromEntries([...matrix].sort()))}`);
  console.log(`IMPLEMENTATION_DIGESTS ${JSON.stringify(record.implementation_digests)}`);
  console.log(`RESULT_FIELDS ${JSON.stringify({
    suite_version: record.suite_version, profile_version: record.profile_version,
    environment: record.environment, evidence_uri: record.evidence_uri, named_review: record.named_review,
    implementation_digests: record.implementation_digests,
  })}`);
  console.log(`CLAIM_BOUNDARY ${JSON.stringify(record.claim_boundary)}`);
});
