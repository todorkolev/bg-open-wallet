import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

export const repositoryRoot = fileURLToPath(new URL("../../", import.meta.url));
const components = {
  verifier: [":svc-verifier", "services/verifier", "bg.openwallet.verifier.PortalLoopbackTestKt", []],
  selfcare: [":svc-wp", "services/wallet-provider", "bg.openwallet.walletprovider.WalletProviderTestKt", ["--serve-selfcare"]],
};

export const java = () => process.env.JAVA_HOME ? join(process.env.JAVA_HOME, "bin/java") : "java";

export async function preparePortalFixtures(names, { operator = false, signal } = {}) {
  const tasks = names.map(name => components[name][0] + ":writePortalFixtureClasspath");
  if (operator) tasks.push(":app-operator:installOperatorBff");
  const base = process.env.BGOW_PORTAL_FIXTURE_BUILD_ROOT ?? repositoryRoot;
  if (process.env.BGOW_PORTAL_FIXTURES_PREPARED !== "1") {
    const prepare = spawn(join(base, "gradlew"), [
      "--init-script", join(repositoryRoot, "infra/demo-stack/build.init.gradle"),
      ...tasks,
    ], { cwd: base, stdio: "inherit", signal });
    const [code] = await once(prepare, "exit");
    if (code !== 0) throw new Error(`Portal JVM preparation failed (exit ${code})`);
  }
  return base;
}

export async function startPortalFixture(name, buildRoot = repositoryRoot, { interactive = false, mailboxUrl, signal } = {}) {
  signal?.throwIfAborted();
  const [, component, mainClass, args] = components[name];
  const classpath = (await readFile(join(buildRoot, component, "build/portal-fixture-classpath.txt"), "utf8")).trim();
  signal?.throwIfAborted();
  const child = spawn(java(), ["-XX:ActiveProcessorCount=2", "-cp", classpath, mainClass, ...args, ...(interactive ? ["--interactive"] : [])],
    {
      cwd: join(repositoryRoot, component), stdio: ["pipe", "pipe", "inherit"],
      env: mailboxUrl ? { ...process.env, BGOW_SELFCARE_MAILBOX_URL: mailboxUrl } : process.env,
    });
  let spawnError;
  const failed = new Promise((_, reject) => {
    child.once("error", error => {
      spawnError = error;
      reject(error);
    });
  });
  failed.catch(() => {});
  const lines = createInterface({ input: child.stdout });
  const stopped = new Promise(resolve => {
    child.once("close", resolve);
    child.once("error", () => resolve(null));
  });
  const readLine = async (prefix, readSignal) => {
    const wait = new AbortController();
    const signals = [wait.signal, AbortSignal.timeout(25_000)];
    if (readSignal) signals.push(readSignal);
    const combined = AbortSignal.any(signals);
    try {
      const [line] = await Promise.race([
        once(lines, "line", { signal: combined }),
        failed,
        once(child, "exit", { signal: combined }).then(([code]) => { throw spawnError ?? new Error(`${name} fixture exited (${code})`); }),
      ]);
      if (!line.startsWith(prefix)) throw new Error(`Unexpected reply from the ${name} fixture`);
      return line.slice(prefix.length);
    } finally {
      wait.abort();
    }
  };
  const close = async () => {
    child.stdin.end();
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await stopped;
    lines.close();
  };
  try {
    const [port, account, attempt, secret, unit] = (await readLine("PORTAL_FIXTURE ", signal)).split(" ");
    return {
      base: "http://127.0.0.1:" + port, account, attempt, secret, unit, close,
      async command(message) {
        const reply = readLine("PORTAL_FIXTURE_OK ", signal);
        child.stdin.write(message + "\n");
        if (await reply !== message) throw new Error(`Unexpected ${name} driver reply`);
      },
    };
  } catch (error) {
    await close();
    throw error;
  }
}
