// The lab integrity manifest, and the walk that produces it.
//
// A prior review recorded this as security-blocking: the lab's integrity
// verification must enumerate its directory exhaustively and demand exact
// manifest and file-set equality so an unlisted file fails; it must reject
// symbolic links in entries and in path components with containment beneath the
// lab root; and it must validate entry type and size bounds BEFORE reading.
// Elimination is preferred to guarding, and this file says which is which.
//
// REMOVED by construction:
//
// * A hand-authored list that forgets an entry. There is no list to author. The
//   manifest IS the exhaustive walk, so an omitted file is not a mistake
//   someone can make here.
// * Following a symbolic link at any path COMPONENT. The walk descends only
//   into entries whose Dirent says isDirectory(), and a Dirent is built from
//   lstat semantics, so a link to a directory is never a directory to this walk
//   and is never traversed. It is recorded as a link and counted, never skipped.
// * Following a symbolic link at the FINAL component when reading. Files are
//   opened with O_NOFOLLOW, so the kernel refuses to open a link at all - this
//   is not a check that could be raced, it is an open that cannot succeed. Size
//   and type are then taken with fstat on the DESCRIPTOR rather than by a
//   second look at the path, so the entry that was measured is the entry that
//   is read.
//
// GUARDED, because it cannot be removed:
//
// * A file added, removed or altered after a manifest was produced. That is a
//   change over time and no construction can make it unrepresentable, so
//   `verifyAgainstManifest` re-walks and demands exact set equality plus a
//   digest match on every entry. Building a manifest and immediately verifying
//   it in the same process is near-tautological, and it is stated as such:
//   what makes the check worth anything is the negative controls in
//   `run-result.mjs`, which add an unlisted file, plant an escaping link and
//   oversize an entry on a COPY outside the repository and require each to
//   fail.

import { closeSync, constants, fstatSync, openSync, readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';

export class LabIntegrityError extends Error {}

export const LAB_ROOT = 'packages/testkit/onboarding';

// An entry larger than this is refused before it is read. The largest committed
// file in the lab is well under it; the bound exists so that a replaced entry
// cannot make the verifier read an unbounded amount.
export const MAX_ENTRY_BYTES = 32 * 1024 * 1024;

// Exported so that the O_NOFOLLOW property can be exercised directly. The walk
// never hands this function a symbolic link, because it refuses links first -
// which means the open flag has no coverage unless a control calls it here.
// It guards a race the walk cannot close: an entry that is a regular file at
// readdir time and a link by the time it is opened.
export function digestRegularFile(absolute) {
  // O_NOFOLLOW: opening a symbolic link fails with ELOOP. The refusal is the
  // kernel's, so there is no window between deciding and reading.
  let descriptor;
  try {
    descriptor = openSync(absolute, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if (error.code === 'ELOOP') {
      throw new LabIntegrityError(`refusing to read through a symbolic link: ${absolute}`);
    }
    throw error;
  }
  try {
    const stat = fstatSync(descriptor);
    if (!stat.isFile()) {
      throw new LabIntegrityError(`refusing a non-regular entry: ${absolute}`);
    }
    if (stat.size > MAX_ENTRY_BYTES) {
      throw new LabIntegrityError(
        `entry exceeds the ${MAX_ENTRY_BYTES} byte bound before reading: ${absolute}`,
      );
    }
    return createHash('sha256').update(readFileSync(descriptor)).digest('hex');
  } finally {
    closeSync(descriptor);
  }
}

function walk(root, relative, entries, anomalies) {
  const absolute = path.join(root, relative);
  for (const dirent of readdirSync(absolute, { withFileTypes: true })) {
    const child = relative === '' ? dirent.name : `${relative}/${dirent.name}`;
    if (dirent.isSymbolicLink()) {
      // Counted as an anomaly, never skipped and never followed. A skipped link
      // is the defect this shape exists to avoid: it would leave the walk
      // reporting a clean tree while an entry pointed anywhere at all.
      anomalies.push({ path: child, kind: 'SYMBOLIC_LINK' });
      continue;
    }
    if (dirent.isDirectory()) {
      walk(root, child, entries, anomalies);
      continue;
    }
    if (!dirent.isFile()) {
      anomalies.push({ path: child, kind: 'NOT_A_REGULAR_FILE' });
      continue;
    }
    entries.push({ path: child, sha256: digestRegularFile(path.join(root, child)) });
  }
}

// Refuses to run against inputs that are missing or digest-corrupt.
//
// This is a different property from the manifest above. The manifest describes
// the lab's own tree and is built and checked in the same run, which makes it
// near-tautological on its own. THIS check compares the committed input bytes
// against digests the generator committed alongside them, so it fails when an
// input has been altered since G1 produced it - including when the alteration
// happened long before this process started, which no same-run manifest can see.
export function verifyCommittedInputDigests(repositoryRoot, vectors) {
  const missing = [];
  const corrupt = [];
  const checked = [];
  const check = (relative, expected) => {
    const absolute = path.join(repositoryRoot, relative);
    let bytes;
    try {
      // Read with the same no-follow discipline as the manifest walk: an input
      // replaced by a link to something else is not an input.
      const descriptor = openSync(absolute, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        bytes = readFileSync(descriptor);
      } finally {
        closeSync(descriptor);
      }
    } catch {
      missing.push(relative);
      return;
    }
    const actual = createHash('sha256').update(bytes).digest('hex');
    checked.push(relative);
    if (actual !== expected) corrupt.push({ path: relative, expected, actual });
  };
  for (const row of vectors.vectors) {
    check(row.fixture_bundle_path, row.fixture_bundle_sha256);
    if (typeof row.model_sha256 === 'string') {
      check(
        row.fixture_bundle_path.replace('contract-fixtures.json', 'contract-model.json'),
        row.model_sha256,
      );
    }
  }
  return Object.freeze({
    ok: missing.length === 0 && corrupt.length === 0 && checked.length > 0,
    checked_count: checked.length,
    missing: Object.freeze(missing.sort()),
    corrupt: Object.freeze(corrupt),
  });
}

export function buildLabManifest(repositoryRoot, labRoot = LAB_ROOT) {
  const entries = [];
  const anomalies = [];
  walk(path.join(repositoryRoot, labRoot), '', entries, anomalies);
  entries.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
  return Object.freeze({
    lab_root: labRoot,
    entry_count: entries.length,
    entries: Object.freeze(entries.map((entry) => Object.freeze(entry))),
    anomalies: Object.freeze(anomalies.map((entry) => Object.freeze(entry))),
  });
}

// Exact set equality plus a digest match on every entry, and a refusal when the
// walk saw anything that is not a regular file. An unlisted file fails because
// the fresh walk carries it and the manifest does not.
export function verifyAgainstManifest(repositoryRoot, manifest) {
  const fresh = buildLabManifest(repositoryRoot, manifest.lab_root);
  const listed = new Map(manifest.entries.map((entry) => [entry.path, entry.sha256]));
  const present = new Map(fresh.entries.map((entry) => [entry.path, entry.sha256]));
  const unlisted = [...present.keys()].filter((file) => !listed.has(file)).sort();
  const missing = [...listed.keys()].filter((file) => !present.has(file)).sort();
  const altered = [...listed.entries()]
    .filter(([file, digest]) => present.has(file) && present.get(file) !== digest)
    .map(([file]) => file)
    .sort();
  const findings = Object.freeze({
    unlisted_files: Object.freeze(unlisted),
    missing_files: Object.freeze(missing),
    altered_files: Object.freeze(altered),
    anomalies: fresh.anomalies,
  });
  return Object.freeze({
    ok:
      unlisted.length === 0
      && missing.length === 0
      && altered.length === 0
      && fresh.anomalies.length === 0,
    entry_count: fresh.entry_count,
    findings,
  });
}
