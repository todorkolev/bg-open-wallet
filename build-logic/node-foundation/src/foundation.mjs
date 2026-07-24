import { createHash } from "node:crypto";

export const TOOLCHAIN = Object.freeze({
  node: "24.18.0",
  npm: "11.16.0",
});

export function foundationDigest(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}
