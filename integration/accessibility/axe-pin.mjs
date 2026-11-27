import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

const pin = {
  version: "4.10.3",
  resolved: "file:/dependencies/web/npm/axe-core-4.10.3.tgz",
  integrity: "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==",
  dev: true,
  license: "MPL-2.0",
  engines: { node: ">=4" },
};

export function assertExactAxePin(manifest, lock) {
  assert.equal(lock.lockfileVersion, 3);
  for (const entry of [manifest, lock.packages[""]]) {
    assert.equal(entry.dependencies?.["axe-core"], undefined);
    assert.equal(entry.devDependencies?.["axe-core"], pin.version);
  }
  assert.deepEqual(lock.packages["node_modules/axe-core"], pin);
}

export async function exactAxeSource(archivePath = process.env.OPERATOR_AXE_ARCHIVE ??
  join(process.env.BGOW_ACCESSIBILITY_WEB_DEPENDENCIES ?? "/dependencies/web", "npm/axe-core-4.10.3.tgz")) {
  const json = async file => JSON.parse(await readFile(new URL("../../" + file, import.meta.url), "utf8"));
  assertExactAxePin(await json("package.json"), await json("package-lock.json"));
  assert.equal(`sha512-${createHash("sha512").update(await readFile(archivePath)).digest("base64")}`, pin.integrity);
  return execFileSync("tar", ["-xOf", archivePath, "package/axe.min.js"], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
}
