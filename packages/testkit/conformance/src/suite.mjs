import { createHash } from "node:crypto";
import { readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

export const LANES = Object.freeze(["remote", "proximity"]);
export const FIXTURE_CLASSES = Object.freeze([
  "positive", "negative", "malformed", "replay", "downgrade", "version-skew",
]);
export const SUITE_VERSION = "bgow-project-portable-conformance-v1.0.0";
export const PROFILE_VERSION = "onboarding-synthetic-v1";
export const NAMED_REVIEW = "project-portable-conformance-structural-review-v1";
export const CLAIM_BOUNDARY = Object.freeze({
  project_evidence_only: true,
  external_independence_claim: false,
  interoperability_claim: false,
  certification_claim: false,
  legal_conformance_claim: false,
  physical_radio_claim: false,
});
export const REGRESSIONS = Object.freeze({
  MATRIX_REQUIRED: { failure_token: "MISSING_REQUIRED_CELL", id: "MATRIX_REQUIRED", test: "required lane by fixture-class matrix executes both independent implementations" },
  MISSING_CELL_REASON: { failure_token: "MISSING_REQUIRED_CELL", id: "MISSING_CELL_REASON", test: "missing required matrix cell names the exact absent cell" },
  MATRIX_ALLOWLIST_ADDITIVE: { failure_token: "FIXTURE_OUTSIDE_REQUIRED_ALLOWLIST", id: "MATRIX_ALLOWLIST_ADDITIVE", test: "fixture loader is an allowlist over required cells and permits later additional cases" },
  IMPLEMENTATION_INDEPENDENCE: { failure_token: "IMPLEMENTATIONS_NOT_INDEPENDENT", id: "IMPLEMENTATION_INDEPENDENCE", test: "same executable cannot be presented as two independent implementations" },
  DERIVED_RESULT_RECORD: { failure_token: "EVIDENCE_URI_CONTENT_MISMATCH", id: "DERIVED_RESULT_RECORD", test: "result fields are derived, content-addressed, and preserve the claim boundary" },
  PROHIBITED_SURFACES: { failure_token: "REFUSED:", id: "PROHIBITED_SURFACES", test: "every prohibited surface is refused or absent by live implementation proof in both wallets" },
  ABSENT_ROUTES: { failure_token: "NO_ROUTE:", id: "ABSENT_ROUTES", test: "remote mdoc cross-device and Digital Credentials routes are absent by forbidden-set proof" },
  DISABLED_PROFILES: { failure_token: "PROFILE_NOT_DISABLED", id: "DISABLED_PROFILES", test: "every unselected profile has an executable disabled gate that can fail" },
  CANON_EXACT_ONCE: { failure_token: "PROFILE_ID_NOT_EXACTLY_ONCE", id: "CANON_EXACT_ONCE", test: "canonical profile pins are exact once and use canonical spelling" },
  PROJECT_ONLY_CLAIM: { failure_token: "CLAIM_BOUNDARY_INVALID", id: "PROJECT_ONLY_CLAIM", test: "full suite emits validated project-only evidence" },
});

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryRoot = resolve(packageRoot, "../../..");
export const defaultProfilePath = join(repositoryRoot, "baseline/test-profiles/onboarding-synthetic-v1.yaml");
const exactKeys = (value, expected, reason) => {
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) throw new Error(reason);
};

export function parseUniqueJson(bytes, duplicateReason) {
  const source = new TextDecoder("utf-8", { fatal: true }).decode(
    Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, "utf8"),
  );
  let offset = 0;
  const whitespace = () => { while (/\s/u.test(source[offset] ?? "")) offset += 1; };
  const string = () => {
    const start = offset;
    if (source[offset++] !== '"') throw new SyntaxError("JSON string expected");
    while (offset < source.length) {
      const character = source[offset++];
      if (character === '"') return JSON.parse(source.slice(start, offset));
      if (character === "\\") {
        const escape = source[offset++];
        if (escape === "u") offset += 4;
      }
    }
    throw new SyntaxError("unterminated JSON string");
  };
  const value = () => {
    whitespace();
    if (source[offset] === "{") {
      offset += 1;
      whitespace();
      const members = new Set();
      if (source[offset] === "}") { offset += 1; return; }
      while (true) {
        const key = string();
        if (members.has(key)) throw new Error(`${duplicateReason}:${key}`);
        members.add(key);
        whitespace();
        if (source[offset++] !== ":") throw new SyntaxError("JSON member colon expected");
        value();
        whitespace();
        const delimiter = source[offset++];
        if (delimiter === "}") return;
        if (delimiter !== ",") throw new SyntaxError("JSON object delimiter expected");
        whitespace();
      }
    }
    if (source[offset] === "[") {
      offset += 1;
      whitespace();
      if (source[offset] === "]") { offset += 1; return; }
      while (true) {
        value();
        whitespace();
        const delimiter = source[offset++];
        if (delimiter === "]") return;
        if (delimiter !== ",") throw new SyntaxError("JSON array delimiter expected");
      }
    }
    if (source[offset] === '"') { string(); return; }
    const token = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/u.exec(source.slice(offset));
    if (!token) throw new SyntaxError("JSON value expected");
    JSON.parse(token[0]);
    offset += token[0].length;
  };
  value();
  whitespace();
  if (offset !== source.length) throw new SyntaxError("trailing JSON bytes");
  return JSON.parse(source);
}

function assertUniqueYamlDocument(path, duplicateReason) {
  const java = process.env.BGOW_CONFORMANCE_JAVA || "java";
  const validator = process.env.BGOW_YAML_DOCUMENT_VALIDATOR;
  if (!validator) throw new Error("YAML_DOCUMENT_VALIDATOR_ABSENT");
  const result = spawnSync(java, ["-cp", realpathSync(validator),
    "bg.openwallet.conformance.YamlDocumentValidatorKt", realpathSync(path)],
  { encoding: "utf8", timeout: 120_000 });
  if (result.error) throw result.error;
  if (result.status === 0) return;
  if (result.stderr.trim() === "DUPLICATE_YAML_MEMBER") throw new Error(duplicateReason);
  throw new Error(`PROFILE_YAML_INVALID:${result.stderr.trim() || result.status}`);
}

export function canonicalBytes(value) {
  function canonical(item) {
    if (item === null || typeof item === "boolean" || typeof item === "string") return JSON.stringify(item);
    if (typeof item === "number" && Number.isSafeInteger(item)) return String(item);
    if (Array.isArray(item)) return `[${item.map(canonical).join(",")}]`;
    if (item && Object.getPrototypeOf(item) === Object.prototype) {
      return `{${Object.keys(item).sort().map((key) => `${JSON.stringify(key)}:${canonical(item[key])}`).join(",")}}`;
    }
    throw new Error("RESULT_NOT_CANONICAL_JSON");
  }
  return Buffer.from(canonical(value), "utf8");
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function deriveProfile(profilePath = defaultProfilePath) {
  const source = readFileSync(profilePath, "utf8");
  assertUniqueYamlDocument(profilePath, "PROFILE_MEMBER_NOT_EXACTLY_ONCE");
  const lines = source.split(/\r?\n/u);
  const exact = (line, reason) => {
    const matches = lines.reduce((found, candidate, index) => candidate === line ? [...found, index] : found, []);
    if (matches.length !== 1) throw new Error(reason);
    return matches[0];
  };
  exact("profile_id: onboarding-synthetic-v1", "PROFILE_ID_NOT_EXACTLY_ONCE");
  const remote = exact("  openid4vp:", "REMOTE_PROFILE_NOT_EXACTLY_ONCE");
  const proximity = exact("  iso_18013_5_proximity:", "PROXIMITY_PROFILE_NOT_EXACTLY_ONCE");
  const disabled = [
    ["    cross_device: DISABLED", "CROSS_DEVICE_DISABLED_PIN_NOT_EXACTLY_ONCE"],
    ["    digital_credentials_api: DISABLED", "DIGITAL_CREDENTIALS_DISABLED_PIN_NOT_EXACTLY_ONCE"],
    ["    iso_18013_7_remote_mdoc: DISABLED", "REMOTE_MDOC_DISABLED_PIN_NOT_EXACTLY_ONCE"],
  ];
  for (const [line, reason] of disabled) exact(line, reason);
  if (!(remote < proximity)) throw new Error("PROFILE_SECTION_ORDER_INVALID");
  return { id: PROFILE_VERSION, sha256: sha256(readFileSync(profilePath)) };
}

export function loadFixtureMatrix(fixtureRoot = join(packageRoot, "fixtures")) {
  const cells = new Map(LANES.flatMap((lane) => FIXTURE_CLASSES.map((fixtureClass) => [`${lane}/${fixtureClass}`, []])));
  for (const file of readdirSync(fixtureRoot).filter((name) => name.endsWith(".json")).sort()) {
    const fixture = parseUniqueJson(readFileSync(join(fixtureRoot, file)), `FIXTURE_MEMBER_NOT_EXACTLY_ONCE:${file}`);
    exactKeys(fixture, ["fixture_class", "lane", "schema_version"], `FIXTURE_SCHEMA_INVALID:${file}`);
    if (fixture.schema_version !== "bgow-portable-fixture-v1") throw new Error(`FIXTURE_SCHEMA_INVALID:${file}`);
    const cell = `${fixture.lane}/${fixture.fixture_class}`;
    if (!cells.has(cell)) throw new Error(`FIXTURE_OUTSIDE_REQUIRED_ALLOWLIST:${cell}`);
    cells.get(cell).push(Object.freeze({ ...fixture, file }));
  }
  for (const [cell, fixtures] of cells) {
    if (fixtures.length === 0) throw new Error(`MISSING_REQUIRED_CELL:${cell}`);
  }
  return cells;
}

export function resolveRunners(environment = process.env) {
  const android = environment.BGOW_ANDROID_CONFORMANCE_RUNNER;
  const ios = environment.BGOW_IOS_CONFORMANCE_RUNNER;
  if (!android) throw new Error("ANDROID_RUNNER_ABSENT");
  if (!ios) throw new Error("IOS_RUNNER_ABSENT");
  const java = environment.BGOW_CONFORMANCE_JAVA || "java";
  return [
    { id: "android-wallet", kind: "jvm", path: realpathSync(android), command: java },
    { id: "ios-wallet", kind: "native", path: realpathSync(ios), command: realpathSync(ios) },
  ];
}

export function deriveImplementations(runners) {
  const derived = runners.map((runner) => ({
    id: runner.id,
    kind: runner.kind,
    path: realpathSync(runner.path),
    sha256: sha256(readFileSync(realpathSync(runner.path))),
  }));
  if (new Set(derived.map((item) => item.id)).size !== derived.length ||
      new Set(derived.map((item) => item.path)).size !== derived.length ||
      new Set(derived.map((item) => item.sha256)).size !== derived.length) {
    throw new Error("IMPLEMENTATIONS_NOT_INDEPENDENT");
  }
  return derived;
}

function invoke(runner, args) {
  const commandArgs = runner.kind === "jvm"
    ? ["-cp", runner.path, "bg.openwallet.conformance.AndroidConformanceRunnerKt", ...args]
    : args;
  const result = spawnSync(runner.command, commandArgs, { encoding: "utf8", timeout: 120_000 });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`RUNNER_FAILED:${runner.id}:${result.status}:${result.stderr.trim()}`);
  const lines = result.stdout.trim().split(/\r?\n/u);
  if (lines.length !== 1) throw new Error(`RUNNER_OUTPUT_INVALID:${runner.id}`);
  const observation = parseUniqueJson(lines[0], `RUNNER_MEMBER_NOT_EXACTLY_ONCE:${runner.id}`);
  exactKeys(observation, ["fixture_class", "implementation", "lane", "outcome", "properties", "reason"],
    `RUNNER_OUTPUT_INVALID:${runner.id}`);
  if (observation.implementation !== runner.id) throw new Error(`RUNNER_IDENTITY_MISMATCH:${runner.id}`);
  return observation;
}

export function runProbe(runner, probe, value) {
  return invoke(runner, [probe, value]);
}

export function runMatrix(runners, fixtureRoot) {
  const matrix = loadFixtureMatrix(fixtureRoot);
  const observations = [];
  for (const [cell, fixtures] of matrix) {
    const [lane, fixtureClass] = cell.split("/");
    for (const fixture of fixtures) {
      for (const runner of runners) {
        const observation = invoke(runner, ["fixture", lane, fixtureClass]);
        if (observation.lane !== lane || observation.fixture_class !== fixtureClass || observation.outcome !== "PASS") {
          throw new Error(`CELL_DID_NOT_PASS:${runner.id}:${cell}:${observation.reason}`);
        }
        observations.push({ ...observation, fixture: fixture.file });
      }
    }
  }
  return observations;
}

export function assertDisabledProfiles(path = join(packageRoot, "disabled-profiles.json")) {
  const rows = parseUniqueJson(readFileSync(path), "DISABLED_PROFILE_MEMBER_NOT_EXACTLY_ONCE");
  if (!Array.isArray(rows)) throw new Error("DISABLED_PROFILE_REGISTRY_INVALID");
  const expected = new Set([
    "remote-mdoc-iso-18013-7", "cross-device", "digital-credentials-api",
    "openid-foundation-external-suite", "independent-iso-18013-5-suite", "certification-authority-suite",
  ]);
  const seen = new Set();
  for (const row of rows) {
    exactKeys(row, ["executable_gate", "id", "selected"], "DISABLED_PROFILE_ROW_INVALID");
    if (!expected.has(row.id) || seen.has(row.id)) throw new Error(`DISABLED_PROFILE_REGISTRY_INVALID:${row.id}`);
    if (row.selected !== false) throw new Error(`PROFILE_NOT_DISABLED:${row.id}`);
    if (!/^gate[A-Z][A-Za-z0-9]+$/u.test(row.executable_gate)) throw new Error(`DISABLED_GATE_NOT_EXECUTABLE:${row.id}`);
    seen.add(row.id);
  }
  for (const id of expected) if (!seen.has(id)) throw new Error(`DISABLED_PROFILE_MISSING:${id}`);
  return rows;
}

export function makeResult({ observations, runners, ...caller }) {
  if ("implementation_digests" in caller) throw new Error("CALLER_IMPLEMENTATION_DIGEST_PROHIBITED");
  if ("evidence_uri" in caller) throw new Error("CALLER_EVIDENCE_URI_PROHIBITED");
  if (Object.keys(caller).length !== 0) throw new Error("CALLER_RESULT_FIELD_PROHIBITED");
  const requiredObservations = new Set(
    LANES.flatMap((lane) => FIXTURE_CLASSES.flatMap((fixtureClass) =>
      runners.map((runner) => `${lane}/${fixtureClass}/${runner.id}`))),
  );
  for (const observation of observations) {
    const key = `${observation.lane}/${observation.fixture_class}/${observation.implementation}`;
    if (observation.outcome !== "PASS" || !requiredObservations.has(key)) throw new Error(`REVIEW_OBSERVATION_INVALID:${key}`);
    requiredObservations.delete(key);
  }
  if (requiredObservations.size !== 0) throw new Error(`REVIEW_OBSERVATION_MISSING:${[...requiredObservations].sort()[0]}`);
  const profile = deriveProfile();
  const payload = {
    suite_version: SUITE_VERSION,
    profile_version: `${profile.id}@sha256:${profile.sha256}`,
    implementation_digests: deriveImplementations(runners).map(({ id, kind, sha256: digest }) => ({ id, kind, sha256: digest })),
    environment: { arch: process.arch, node: process.version, platform: process.platform },
    named_review: NAMED_REVIEW,
    verdict: "PASS",
    claim_boundary: CLAIM_BOUNDARY,
    matrix: observations.map(({ lane, fixture_class: fixtureClass, implementation, outcome, reason, fixture }) => ({
      fixture, fixture_class: fixtureClass, implementation, lane, outcome, reason,
    })),
  };
  const evidenceURI = `urn:sha256:${sha256(canonicalBytes(payload))}`;
  return { ...payload, evidence_uri: evidenceURI };
}

export function validateResult(record) {
  const required = [
    "suite_version", "profile_version", "implementation_digests", "environment", "evidence_uri", "named_review",
  ];
  for (const field of required) if (!(field in record)) throw new Error(`RESULT_FIELD_MISSING:${field}`);
  exactKeys(record, [...required, "claim_boundary", "matrix", "verdict"], "RESULT_FIELDS_INVALID");
  if (record.verdict !== "PASS") throw new Error("CLAIM_BOUNDARY_INVALID:verdict");
  const expectedClaimBoundary = {
    project_evidence_only: true,
    external_independence_claim: false,
    interoperability_claim: false,
    certification_claim: false,
    legal_conformance_claim: false,
    physical_radio_claim: false,
  };
  exactKeys(record.claim_boundary, Object.keys(expectedClaimBoundary), "CLAIM_BOUNDARY_INVALID:members");
  for (const [field, expected] of Object.entries(expectedClaimBoundary)) {
    if (record.claim_boundary[field] !== expected) throw new Error(`CLAIM_BOUNDARY_INVALID:${field}`);
  }
  const { evidence_uri: evidenceURI, ...payload } = record;
  if (evidenceURI !== `urn:sha256:${sha256(canonicalBytes(payload))}`) throw new Error("EVIDENCE_URI_CONTENT_MISMATCH");
  return true;
}

export function runSuite(environment = process.env, fixtureRoot) {
  const runners = resolveRunners(environment);
  deriveImplementations(runners);
  assertDisabledProfiles();
  const observations = runMatrix(runners, fixtureRoot);
  const record = makeResult({ observations, runners });
  validateResult(record);
  return record;
}

export const defaultFixtureRoot = join(packageRoot, "fixtures");
export const fixtureBasename = basename(defaultFixtureRoot);

export function loadObligations(path = join(packageRoot, "obligations.json")) {
  return parseUniqueJson(readFileSync(path), "OBLIGATION_MEMBER_NOT_EXACTLY_ONCE");
}
