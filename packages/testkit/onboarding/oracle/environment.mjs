// Where this run is actually happening, derived rather than declared.
//
// Two statements in this lab were frozen constants about the environment, and
// both were false in the one environment that matters. The typed result carried
// the literal `execution_environment: 'HOST'`, so every result the B10 lane
// emitted asserted it had run on the host and `B10_CONTAINER` was a value the
// schema declared that nothing could ever produce. The digest-bound scenario
// had the same shape one level up: its execution precondition was the constant
// NOT_SATISFIED_AT_THIS_GATE naming "an invocation of the lab inside the B10
// image through its verification interface" as its missing input, so it stayed
// unexecutable inside the very environment it was waiting for. A claim that
// cannot become true is not a claim about the world.
//
// Both now read this module, and this module derives the answer from two facts
// the LANE establishes. Neither is a flag a caller can assert:
//
//   * where this file actually is. `import.meta.url` is the module's own
//     location on disk. It is not `process.argv`, not `process.env` and not a
//     parameter, so no invocation can move a host run under the mount by
//     passing something. scripts/build/run-target.sh mounts the repository at
//     /workspace and scripts/build/container-entrypoint.sh invokes the runners
//     from there; scripts/build/test_g2_semantic_lab.py pins this constant
//     against both of those files so it cannot drift from the lane it names,
//     and asserts over these bytes that neither argv nor env occurs here.
//
//   * whether that location is writable. run-target.sh mounts the repository
//     `readonly`, and access(2) consults the mount's read-only flag before the
//     permission bits, so the kernel answers EROFS there even for root. A host
//     checkout is a writable working tree.
//
// Only the conjunction is B10_CONTAINER. Everything else is HOST, and the
// asymmetry is deliberate: a run that cannot establish that it is in the
// container says it is not. The failure direction of this derivation is a
// result that under-claims its environment, never one that over-claims it.
//
// The classification is a pure function of the two facts so that both
// directions can be exercised on either lane - the container branch of a
// derivation only the container can reach would otherwise be verified by
// nothing until someone ran it there.

import { accessSync, constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// The path scripts/build/run-target.sh binds the repository to, read-only.
export const B10_WORKSPACE_MOUNT = '/workspace';

export const B10_CONTAINER = 'B10_CONTAINER';
export const HOST = 'HOST';

export function classifyExecutionEnvironment({ modulePath, modulePathIsWritable }) {
  const underTheMount =
    modulePath === B10_WORKSPACE_MOUNT || modulePath.startsWith(`${B10_WORKSPACE_MOUNT}/`);
  // `=== false` rather than `!`: an unknown writability must not read as a
  // read-only mount. Anything this function cannot establish is HOST.
  return underTheMount && modulePathIsWritable === false ? B10_CONTAINER : HOST;
}

export function pathIsWritable(absolute) {
  try {
    accessSync(absolute, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

// No parameters, deliberately. There is nothing for a caller to supply, so
// there is nothing for a caller to lie about.
export function deriveExecutionEnvironment() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return classifyExecutionEnvironment({
    modulePath: here,
    modulePathIsWritable: pathIsWritable(here),
  });
}
