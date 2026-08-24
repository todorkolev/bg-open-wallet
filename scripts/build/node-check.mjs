#!/usr/bin/env node

import assert from "node:assert/strict";
import { existsSync, lstatSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REQUIRED_TARGETS = Object.freeze([
  "bootstrap", "web-dependency-probe", "npm-additivity-probe", "format-check", "lint",
  "unit-test", "contract-test", "integration-test", "security-test", "sbom", "provenance", "verify",
]);
const target = process.argv[2];
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

function fail(message) {
  process.stderr.write(`node foundation error: ${message}\n`);
  process.exit(1);
}

function walk(directory) {
  const paths = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) paths.push(...walk(path));
    else if (entry.isFile()) paths.push(path);
  }
  return paths;
}

function checkText(path) {
  const text = readFileSync(path, "utf8");
  assert.ok(!text.includes("\r"), `${path} contains a carriage return`);
  assert.ok(text.length === 0 || text.endsWith("\n"), `${path} lacks final LF`);
  for (const [index, line] of text.split("\n").entries()) {
    assert.equal(line, line.trimEnd(), `${path}:${index + 1} has trailing whitespace`);
  }
}

function checkVersions() {
  assert.equal(process.version, "v24.18.0");
  assert.equal(process.env.npm_config_user_agent?.split(" ")[0], "npm/11.16.0");
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(manifest.packageManager, "npm@11.16.0");
  assert.deepEqual(manifest.engines, { node: "=24.18.0", npm: "=11.16.0" });
}

try {
  checkVersions();
  switch (target) {
    case "format-check":
      for (const base of [join(root, "package.json"), join(root, "package-lock.json"), join(root, "build-logic/node-foundation"), join(root, "scripts/build/node-check.mjs")]) {
        if (lstatSync(base).isDirectory()) {
          for (const path of walk(base)) if (path.endsWith(".json") || path.endsWith(".mjs")) checkText(path);
        } else checkText(base);
      }
      break;
    case "lint": {
      const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
      assert.equal(lock.lockfileVersion, 3);
      assert.deepEqual(Object.keys(lock.packages).sort(), [
        "", "build-logic/node-foundation", "node_modules/@bg-open-wallet/build-foundation",
        "node_modules/axe-core",
      ]);
      assert.deepEqual(lock.packages["node_modules/@bg-open-wallet/build-foundation"], {
        resolved: "build-logic/node-foundation",
        link: true,
      });
      assert.ok(!("dependencies" in lock.packages[""]));
      assert.deepEqual(lock.packages[""].devDependencies, { "axe-core": "4.10.3" });
      assert.deepEqual(lock.packages["node_modules/axe-core"], {
        version: "4.10.3",
        resolved: "file:/dependencies/web/npm/axe-core-4.10.3.tgz",
        integrity: "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==",
        dev: true,
        license: "MPL-2.0",
        engines: { node: ">=4" },
      });
      break;
    }
    case "contract-test":
      assert.equal(REQUIRED_TARGETS.length, 12);
      assert.equal(REQUIRED_TARGETS.at(-1), "verify");
      break;
    case "integration-test":
      assert.ok(!existsSync("/var/run/docker.sock"), "Docker socket is present");
      assert.ok(!existsSync("/run/docker.sock"), "alternate Docker socket is present");
      break;
    case "security-test": {
      const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
      assert.ok(!("dependencies" in manifest));
      assert.deepEqual(manifest.devDependencies, { "axe-core": "4.10.3" });
      const manifestText = JSON.stringify(manifest);
      for (const forbidden of ["preinstall", "postinstall"]) assert.ok(!manifestText.includes(forbidden));
      break;
    }
    default: fail(`unknown target '${target}'`);
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
