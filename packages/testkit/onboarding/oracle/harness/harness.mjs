// The harness: loads the corpus, mints opaque handles, randomises order, and
// keeps the reference out of the evaluator's reach.
//
// This file is the boundary. It is the only place that reads a case row whole,
// and it hands the evaluator a submission built from four things only: the
// fixture bytes, the schema selector the row pins, the contract's schemas and
// model, and - for the enumerated replay class alone - a resubmission marker.
// Everything else, including the reference outcome, goes to the comparator
// under the handle and never into a submission.

import { randomBytes, randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export const VECTORS_PATH =
  'packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json';

function readJson(root, relative) {
  return JSON.parse(readFileSync(path.join(root, relative), 'utf-8'));
}

export function loadCorpus(root, overrides = {}) {
  const vectors = overrides.vectors ?? readJson(root, VECTORS_PATH);
  const contracts = [];
  for (const row of vectors.vectors) {
    if (!Array.isArray(row.cases) || row.cases.length === 0) continue;
    const modelPath = row.fixture_bundle_path.replace(
      'contract-fixtures.json',
      'contract-model.json',
    );
    const model = readJson(root, modelPath);
    const schemas = {};
    for (const [name, schemaPath] of Object.entries(model.schema_paths)) {
      schemas[name.toUpperCase()] = readJson(root, schemaPath);
    }
    const bundle =
      overrides.bundles?.[row.fixture_bundle_path] ??
      readJson(root, row.fixture_bundle_path);
    contracts.push({
      contract_id: row.contract_id,
      model,
      schemas,
      // The bundle document whole, not only its cases. The answers sweep
      // republishes this file and the vector row pins a digest over ALL of its
      // bytes, so rebuilding it from the cases alone would silently drop the
      // schema digests and profile binding beside them.
      bundle,
      bundlePath: row.fixture_bundle_path,
      bundleCases: bundle.cases,
      vectorCases: row.cases,
    });
  }
  return { vectors, contracts };
}

function mintHandle() {
  // 128 bits from the platform CSPRNG, fresh on every run. Nothing about a
  // case can be recovered from it, and nothing stable about a case produces
  // it: two runs give the same case two unrelated handles.
  return randomBytes(16).toString('hex');
}

function shuffle(items) {
  const result = [...items];
  for (let index = result.length - 1; index > 0; index -= 1) {
    const swap = randomInt(index + 1);
    [result[index], result[swap]] = [result[swap], result[index]];
  }
  return result;
}

// The replay class is the single enumerated exemption. Its bytes are identical
// to an accepted case's, so its verdict is not reachable from bytes, and the
// property under test is stateful: an original is accepted and an identical
// resubmission is refused. That requires the original to precede the
// resubmission; every other position stays random.
//
// The ordering relation is over BYTES, not over message_id. A mutated case
// keeps the message_id of the case it was derived from, so ordering by
// message_id placed a resubmission after a case that is itself rejected, the
// accepted-message set was still empty, and the verdict then depended on the
// shuffle: two randomised runs disagreed on 18 rows. Byte-identical is the
// relation the replay property is actually about, and every byte-identical
// twin of a replay case is an accepted one.
function orderStream(entries) {
  const originals = shuffle(entries.filter((entry) => !entry.submission.resubmission));
  const stream = [...originals];
  for (const entry of entries.filter((item) => item.submission.resubmission)) {
    const twin = stream.findIndex((item) => item.submission.bytes === entry.submission.bytes);
    if (twin === -1) {
      throw new Error('a resubmission has no byte-identical original in its stream');
    }
    const lowerBound = twin + 1;
    const at = lowerBound + randomInt(stream.length - lowerBound + 1);
    stream.splice(at, 0, entry);
  }
  return stream;
}

export function buildStreams(corpus) {
  const streams = [];
  const reference = new Map();
  for (const contract of corpus.contracts) {
    const entries = contract.bundleCases.map((bundleCase, index) => {
      const handle = mintHandle();
      reference.set(handle, {
        contract_id: contract.contract_id,
        bundleCase,
        vectorCase: contract.vectorCases[index],
        model: contract.model,
      });
      return {
        submission: {
          handle,
          bytes: bundleCase.fixture_jcs,
          selector: bundleCase.target_schema,
          schemas: contract.schemas,
          model: contract.model,
          // The one label that crosses the boundary, enumerated here so a
          // reviewer can see its whole extent in one place.
          resubmission: bundleCase.category === 'REPLAY',
        },
      };
    });
    streams.push(orderStream(entries).map((entry) => entry.submission));
  }
  return { streams: shuffle(streams), reference };
}
