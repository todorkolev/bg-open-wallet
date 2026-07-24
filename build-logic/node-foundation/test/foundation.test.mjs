import assert from "node:assert/strict";
import test from "node:test";

import { foundationDigest, TOOLCHAIN } from "../src/foundation.mjs";

test("pins the exact Node and npm toolchains", () => {
  assert.deepEqual(TOOLCHAIN, {
    node: "24.18.0",
    npm: "11.16.0",
  });
});

test("produces the stable foundation digest", () => {
  assert.equal(
    foundationDigest("bgow-build-foundation-v1"),
    "f38f2be4aa9fce8fda98edc8e02d8696dcba803886e4345c032342413f9948bf",
  );
});
