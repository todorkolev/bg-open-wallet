#!/usr/bin/env node

import { chmodSync, copyFileSync, lstatSync, mkdtempSync, rmSync } from "node:fs";
import { networkInterfaces } from "node:os";
import { connect } from "node:net";
import { spawnSync } from "node:child_process";

function fail(message) {
  process.stderr.write(`workload isolation probe error: ${message}\n`);
  process.exit(1);
}

if (process.env.BGOW_MANAGER_SECRET) fail("manager secret crossed the explicit environment boundary");
for (const variable of ["DOCKER_HOST", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN"]) {
  if (process.env[variable]) fail(`manager variable is visible: ${variable}`);
}
for (const path of ["/var/run/docker.sock", "/run/docker.sock"]) {
  try {
    if (lstatSync(path).isSocket()) fail(`Docker-compatible socket is visible: ${path}`);
  } catch (error) {
    if (error?.code !== "ENOENT") fail(`cannot inspect ${path}: ${error}`);
  }
}
const nonLoopback = Object.entries(networkInterfaces()).filter(([name, addresses]) =>
  name !== "lo" && (addresses ?? []).some((address) => !address.internal));
if (nonLoopback.length !== 0) fail(`non-loopback network interface is visible: ${nonLoopback.map(([name]) => name)}`);

function executableScratchProbe(parent, expectedToExecute) {
  const directory = mkdtempSync(`${parent}/bgow-exec-probe-`);
  const executable = `${directory}/true`;
  try {
    copyFileSync("/bin/true", executable);
    chmodSync(executable, 0o700);
    const result = spawnSync(executable, [], { stdio: "ignore" });
    if (expectedToExecute && (result.error || result.status !== 0)) {
      fail(`/work executable tmpfs probe failed: ${result.error ?? result.status}`);
    }
    if (!expectedToExecute) {
      const code = result.error?.code;
      if (result.status !== null || !["EACCES", "EPERM"].includes(code)) {
        fail(`/tmp unexpectedly executed a build output: status=${result.status} error=${code}`);
      }
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

executableScratchProbe("/work", true);
executableScratchProbe("/tmp", false);

await new Promise((resolve) => {
  const socket = connect({ host: "1.1.1.1", port: 53 });
  let connected = false;
  socket.once("connect", () => {
    connected = true;
    socket.destroy();
  });
  socket.once("error", () => resolve());
  socket.setTimeout(500, () => {
    socket.destroy();
    resolve();
  });
  socket.once("close", () => {
    if (connected) fail("external network connection succeeded");
    resolve();
  });
});
