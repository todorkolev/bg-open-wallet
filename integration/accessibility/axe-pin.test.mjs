import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import { assertExactAxePin } from "./axe-pin.mjs";

test("the shared axe pin rejects floating versions, runtime dependencies and altered integrity", async () => {
  const read = async file => JSON.parse(await readFile(new URL("../../" + file, import.meta.url), "utf8"));
  const manifest = await read("package.json");
  const lock = await read("package-lock.json");
  assert.doesNotThrow(() => assertExactAxePin(manifest, lock));
  assert.throws(() => assertExactAxePin({ ...manifest, devDependencies: { "axe-core": "^4.10.3" } }, lock));
  assert.throws(() => assertExactAxePin({ ...manifest, dependencies: { "axe-core": "4.10.3" } }, lock));
  const altered = structuredClone(lock);
  altered.packages["node_modules/axe-core"].integrity = "sha512-altered";
  assert.throws(() => assertExactAxePin(manifest, altered));
});
