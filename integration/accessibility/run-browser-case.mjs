import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";

export async function runBrowserCase(name, signal) {
  const script = fileURLToPath(new URL("browser-suite.mjs", import.meta.url));
  const child = spawn(process.execPath, [script, "--test", name], { signal, stdio: "inherit" });
  const [code] = await once(child, "exit");
  if (code !== 0) throw new Error(`Browser case ${name} failed (exit ${code})`);
}
