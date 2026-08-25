#!/usr/bin/env node

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const expected = new Map([
  ["GO", { version: "1.26.4", path: "/usr/local/go/LICENSE", sha256: "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad" }],
  ["GRADLE", { version: "9.5.0", path: "/opt/gradle/LICENSE", sha256: "cf234c4188d773406f640bf89be680d9288f40ff96901c70d643fcea96ad46df" }],
  ["NODE", { version: "24.18.0", path: "/opt/bgow/licenses/node-LICENSE", sha256: "148eacf7863ef4329224a29398623077200a27194aa075569faf4a0a85566ca5" }],
  ["NPM", { version: "11.16.0", path: "/usr/local/lib/node_modules/npm/LICENSE", sha256: "7610d223851f421d315df5e77974f1c68a04b97e02060e5bbbcf13d95e3ca257" }],
  ["SWIFT", { version: "6.2.4", path: "/opt/bgow/licenses/swift-LICENSE", sha256: "770af8291f708538d8ff885a0bbc4e045cd700531741c4f99528d435c14d7f55" }],
  ["TEMURIN_JDK", { version: "25.0.3.9", path: "/opt/java/openjdk/legal/java.base/LICENSE", sha256: "4b9abebc4338048a7c2dc184e9f800deb349366bdf28eb23c2677a77b4c87726" }],
]);

function digest(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function fail(message) {
  process.stderr.write(`image licence error: ${message}\n`);
  process.exit(1);
}

const lock = JSON.parse(readFileSync(process.argv[2], "utf8"));
if (!Array.isArray(lock.toolchains) || lock.toolchains.length !== expected.size) {
  fail("the accepted lock must contain the exact six toolchain rows");
}
for (const tool of lock.toolchains) {
  const evidence = expected.get(tool.tool_id);
  if (!evidence || tool.version !== evidence.version) {
    fail(`unrecognized tool/version: ${tool.tool_id}@${tool.version}`);
  }
  if (digest(evidence.path) !== evidence.sha256) {
    fail(`${tool.tool_id}: executed-image licence bytes drift`);
  }
}
if (digest("/opt/java/openjdk/legal/java.base/ASSEMBLY_EXCEPTION")
    !== "75292f03bf23d3db7c985aecc191029b93883200721ed23ed34a2e601463df33") {
  fail("TEMURIN_JDK: Classpath exception evidence drift");
}
process.stdout.write("executed image licences OK: exact Gradle/JDK, Node/npm, Go and Swift evidence bytes\n");
