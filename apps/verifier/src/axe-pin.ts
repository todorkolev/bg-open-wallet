import { readFile } from "node:fs/promises";

export const AXE_CORE_PIN = Object.freeze({
  version: "4.10.3",
  resolved: "file:/dependencies/web/npm/axe-core-4.10.3.tgz",
  integrity: "sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==",
  dev: true,
  license: "MPL-2.0",
  engines: Object.freeze({ node: ">=4" }),
});

type JsonObject = Record<string, unknown>;

function object(value: unknown, label: string): JsonObject {
  if (value === null || Array.isArray(value) || typeof value !== "object") {
    throw new Error(`AXE_PIN_${label}_SHAPE_REJECTED`);
  }
  return value as JsonObject;
}

function rejectsRuntimeAxeDependency(value: JsonObject, label: string): void {
  if (!("dependencies" in value)) return;
  const dependencies = object(value.dependencies, `${label}_DEPENDENCIES`);
  if ("axe-core" in dependencies) throw new Error(`AXE_${label}_RUNTIME_DEPENDENCY_REJECTED`);
}

export function assertExactAxePin(
  packageManifest: unknown,
  packageLock: unknown,
  runtimeSelection?: string,
): typeof AXE_CORE_PIN {
  if (runtimeSelection !== undefined) throw new Error("AXE_RUNTIME_SELECTION_REJECTED");
  const manifest = object(packageManifest, "MANIFEST");
  rejectsRuntimeAxeDependency(manifest, "MANIFEST");
  const development = object(manifest.devDependencies, "MANIFEST_DEV_DEPENDENCIES");
  if (development["axe-core"] !== AXE_CORE_PIN.version) throw new Error("AXE_FLOATING_OR_MISMATCHED_SPEC_REJECTED");

  const lock = object(packageLock, "LOCK");
  if (lock.lockfileVersion !== 3) throw new Error("AXE_LOCKFILE_VERSION_REJECTED");
  const packages = object(lock.packages, "LOCK_PACKAGES");
  const root = object(packages[""], "LOCK_ROOT");
  rejectsRuntimeAxeDependency(root, "LOCK_ROOT");
  const rootDevelopment = object(root.devDependencies, "LOCK_ROOT_DEV_DEPENDENCIES");
  if (rootDevelopment["axe-core"] !== AXE_CORE_PIN.version) throw new Error("AXE_LOCK_ROOT_SPEC_REJECTED");
  const entry = object(packages["node_modules/axe-core"], "LOCK_ENTRY");
  if (JSON.stringify(entry) !== JSON.stringify(AXE_CORE_PIN)) throw new Error("AXE_LOCK_ENTRY_REJECTED");
  return AXE_CORE_PIN;
}

export async function verifyRootAxePin(runtimeSelection?: string): Promise<typeof AXE_CORE_PIN> {
  const manifest = JSON.parse(await readFile(new URL("../../../package.json", import.meta.url), "utf8"));
  const lock = JSON.parse(await readFile(new URL("../../../package-lock.json", import.meta.url), "utf8"));
  return assertExactAxePin(manifest, lock, runtimeSelection);
}
