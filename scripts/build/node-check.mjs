#!/usr/bin/env node

import assert from "node:assert/strict";
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REQUIRED_TARGETS = Object.freeze([
  "bootstrap", "web-dependency-probe", "npm-additivity-probe", "format-check", "lint",
  "unit-test", "contract-test", "integration-test", "security-test", "sbom", "provenance", "verify",
]);
// The exact root npm workspace closure. BGOW-001.130 registers the
// operator-portal frontend, the PKG-TESTKIT mailbox viewer and the iOS web
// rendering package beside the build foundation, so this list is no longer a
// singleton and every site that froze the previous set moves with it.
const WORKSPACES = Object.freeze({
  "apps/ios-wallet": "@bg-open-wallet/ios-wallet",
  "apps/operator-portal": "@bg-open-wallet/operator-portal",
  "build-logic/node-foundation": "@bg-open-wallet/build-foundation",
  "packages/testkit": "@bg-open-wallet/testkit",
});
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
  assert.deepEqual(manifest.workspaces, Object.keys(WORKSPACES));
}

try {
  checkVersions();
  switch (target) {
    case "format-check":
      for (const base of [join(root, "package.json"), join(root, "package-lock.json"), join(root, "build-logic/node-foundation"), join(root, "scripts/build/node-check.mjs"),
        ...Object.keys(WORKSPACES).filter((directory) => directory !== "build-logic/node-foundation").map((directory) => join(root, directory, "package.json"))]) {
        if (lstatSync(base).isDirectory()) {
          for (const path of walk(base)) if (path.endsWith(".json") || path.endsWith(".mjs")) checkText(path);
        } else checkText(base);
      }
      break;
    case "lint": {
      const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
      assert.equal(lock.lockfileVersion, 3);
      assert.deepEqual(Object.keys(lock.packages).sort(), [
        "", ...Object.keys(WORKSPACES),
        ...Object.values(WORKSPACES).map((name) => `node_modules/${name}`).sort(),
        "node_modules/axe-core",
      ].sort());
      for (const [directory, name] of Object.entries(WORKSPACES)) {
        assert.deepEqual(lock.packages[`node_modules/${name}`], { resolved: directory, link: true });
        assert.equal(lock.packages[directory].name, name);
      }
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
    // Naming a workspace in package.json is not the same as the gate reaching
    // it. This target fails unless npm actually installed each declared
    // workspace as a link to the directory whose package.json carries that
    // name, and it names every module it reached.
    case "workspace-test":
      for (const [directory, name] of Object.entries(WORKSPACES)) {
        const declared = JSON.parse(readFileSync(join(root, directory, "package.json"), "utf8"));
        assert.equal(declared.name, name, `${directory} does not declare ${name}`);
        const link = join(root, "node_modules", name);
        assert.ok(lstatSync(link).isSymbolicLink(), `${name} is not an installed workspace link`);
        assert.equal(realpathSync(link), realpathSync(join(root, directory)), `${name} link does not resolve to ${directory}`);
        const installed = JSON.parse(readFileSync(join(link, "package.json"), "utf8"));
        assert.equal(installed.name, name, `${name} link resolves to ${installed.name}`);
        assert.equal(installed.version, declared.version, `${name} link resolves to another version`);
        process.stdout.write(`workspace_reached=${name} path=${directory}\n`);
      }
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
