"""Repository-enforced regressions for the G2 semantic lab.

``verify-foundation.sh`` runs ``unittest discover -s scripts/build -p 'test_*.py'``,
so everything here runs inside ``make verify`` without any change to that
script's required-input list.

Five classes, each holding a different obligation: the canonicalizer's agreement
with the Python oracle, the lab runners and their pinned measurements, the
evaluator/comparator boundary over the shipped bytes, the lab source being text
at all, and the container wiring. This sentence used to say the module carried
one obligation, which was true when it was written and false for several rounds
afterwards.

The first obligation: the lab ships its own RFC 8785 JCS implementation because
no runtime the B10 image pins carries one, and an independent implementation of a
canonicalization scheme is worth nothing until it is shown to agree, byte for
byte, with an oracle over real inputs. The repository's Python canonicalizer in
``scripts/contracts/foundation.py`` is that oracle, and the committed contract
corpus is the input set.

The corpus is a particularly good oracle for this because the generator already
wrote every fixture in canonical form: ``fixture_jcs`` IS the canonical
serialization of its own parsed value. So agreement is checked twice over, from
both directions - Python must reproduce the committed bytes, and the lab's
JavaScript must produce the same digest as Python for every case.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts" / "contracts"))

import foundation  # noqa: E402  (path is prepared immediately above)

VECTORS_PATH = (
    "packages/testkit/onboarding/reference-traces/contract-readiness-vectors-v1.json"
)
LAB_JCS_PATH = "packages/testkit/onboarding/oracle/evaluator/jcs.mjs"
READINESS_LEDGER_PATH = "packages/contracts/readiness/synthetic-e2e-v1.json"

# The seven oracle classes AC#1 names, spelled out. This literal is the point of
# the gate: a class dropped from the lab would otherwise drop from the check
# with it, and the table would simply get shorter.
ACCEPTANCE_CLASSES = frozenset(
    {
        "AUTHORIZATION",
        "CRASH_BOUNDARY",
        "MALFORMED",
        "OUTAGE",
        "PRIVACY",
        "REPLAY",
        "SUCCESS",
    }
)

# The exact set of registered contract-invariant predicates that no case reaches
# as the sole decider, 16 of 88.
#
# A count would let one be swapped for another without a word. This set is meant
# to SHRINK as the corpus or the registry changes, and it must never grow
# silently: a predicate arriving here is one that has stopped deciding anything,
# which is indistinguishable in a summary from a predicate that was never
# needed. It grows only deliberately, in the commit that explains why.
EXPECTED_PREDICATES_NEVER_SOLE_DECIDER = frozenset(
    {
        "CTR-001#issue_pid_nonce_bound_ka#12#WUA_ATTESTATION_REPLAY",
        "CTR-001#issue_pid_nonce_bound_ka#17#WUA_KEY_BINDING_MISMATCH",
        "CTR-001#issue_poa_nonce_bound_ka#13#WUA_KA_WIRE_INVALID",
        "CTR-001#issue_poa_nonce_bound_ka#14#WUA_NONCE_BINDING_MISMATCH",
        "CTR-001#issue_poa_nonce_bound_ka#16#WUA_ATTESTATION_REPLAY",
        "CTR-002#pid_authorization_par#11#PID_WIA_BINDING_MISMATCH",
        "CTR-002#pid_sd_jwt_vc_credential_exchange#25#PID_KA_BINDING_MISMATCH",
        "CTR-002#pid_sd_jwt_vc_credential_exchange#26#PID_CREDENTIAL_PROOF_INVALID",
        "CTR-002#pid_sd_jwt_vc_credential_exchange#27#PID_DPOP_ATH_INVALID",
        "CTR-002#pid_sd_jwt_vc_credential_exchange#28#PID_DPOP_PROOF_INVALID",
        "CTR-002#pid_sd_jwt_vc_nonce_response#19#PID_INVALID_NONCE",
        "CTR-002#pid_token_exchange#7#PID_DPOP_JKT_MISMATCH",
        "CTR-002#verify_android_callback_association#1#PID_CALLBACK_BINDING_MISMATCH",
        "CTR-002#verify_ios_callback_association#3#PID_CALLBACK_BINDING_MISMATCH",
        "CTR-002#verify_ios_callback_association#5#PID_CALLBACK_BINDING_MISMATCH",
        "CTR-010#publish_status_list#1#STATUS_BIT_WIDTH_INVALID",
    }
)

# Emits [case_id, sha256(canonicalize(parse(fixture_jcs)))] for every case in the
# corpus, using the lab's own JCS. Kept as an inline module so that proving the
# lab's canonicalizer correct does not itself require adding another file to the
# lab whose bytes would then need their own justification.
_NODE_PROGRAM = """
import { readFileSync } from 'node:fs';
import { canonicalize, sha256Hex } from './%s';

// Rebuilds every object with its member names in REVERSE order, recursively.
// This is what makes the corpus an oracle for ordering at all: every committed
// fixture is already canonical, so JSON.parse hands back members in sorted
// order and canonicalize() never has to sort anything. With the sort deleted
// the direct comparison still passed, which is a regression that cannot fail.
// Canonicalizing the reversed value must return the committed bytes exactly.
function reverseMemberOrder(value) {
  if (Array.isArray(value)) return value.map(reverseMemberOrder);
  if (value !== null && typeof value === 'object') {
    const rebuilt = {};
    for (const name of Object.keys(value).reverse()) {
      rebuilt[name] = reverseMemberOrder(value[name]);
    }
    return rebuilt;
  }
  return value;
}

const vectors = JSON.parse(readFileSync(process.argv[1], 'utf-8'));
const rows = [];
for (const row of vectors.vectors) {
  const bundle = JSON.parse(readFileSync(row.fixture_bundle_path, 'utf-8'));
  for (const item of bundle.cases ?? []) {
    const parsed = JSON.parse(item.fixture_jcs);
    rows.push([
      item.case_id,
      sha256Hex(canonicalize(parsed)),
      sha256Hex(canonicalize(reverseMemberOrder(parsed))),
    ]);
  }
}
process.stdout.write(JSON.stringify(rows));
""" % LAB_JCS_PATH


def _reverse_member_order(value):
    """The Python counterpart of the JavaScript permutation, same shape."""
    if isinstance(value, list):
        return [_reverse_member_order(item) for item in value]
    if isinstance(value, dict):
        return {name: _reverse_member_order(value[name]) for name in reversed(list(value))}
    return value


def _corpus_cases() -> list[tuple[str, str]]:
    vectors = json.loads((REPOSITORY_ROOT / VECTORS_PATH).read_text(encoding="utf-8"))
    cases: list[tuple[str, str]] = []
    for row in vectors["vectors"]:
        bundle_path = REPOSITORY_ROOT / row["fixture_bundle_path"]
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        for item in bundle.get("cases") or []:
            cases.append((item["case_id"], item["fixture_jcs"]))
    return cases


class G2SemanticLabCanonicalizationTests(unittest.TestCase):
    """The lab's JCS against the repository's Python canonicalizer."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = _corpus_cases()

    def test_the_committed_corpus_is_large_enough_to_be_an_oracle(self) -> None:
        """A comparison over an empty corpus agrees trivially.

        Without this, deleting the corpus would turn every assertion below into
        a comparison of two empty lists, which passes and proves nothing.
        """
        self.assertGreater(len(self.cases), 3000, "the corpus is far smaller than expected")
        self.assertEqual(
            len({case_id for case_id, _ in self.cases}),
            len(self.cases),
            "case identifiers are not unique, so a per-case comparison is ambiguous",
        )

    def test_the_python_canonicalizer_reproduces_the_committed_fixture_bytes(self) -> None:
        """Establishes the oracle before it is used to judge anything.

        The generator wrote each fixture in canonical form, so canonicalizing
        the parsed value must return the committed bytes unchanged. If this
        fails, the oracle is not an oracle and the comparison below means
        nothing whichever way it comes out.
        """
        mismatched = [
            case_id
            for case_id, text in self.cases
            if foundation._jcs(json.loads(text)) != text.encode("utf-8")
        ]
        self.assertEqual([], mismatched[:10], f"{len(mismatched)} committed fixtures are not canonical")

    def test_the_permutation_actually_disturbs_the_committed_order(self) -> None:
        """Without this, the ordering test below could be vacuous.

        If reversing member order happened to leave every fixture unchanged,
        canonicalizing the permuted value would prove nothing about sorting.
        """
        disturbed = 0
        for _, text in self.cases:
            permuted = _reverse_member_order(json.loads(text))
            naive = json.dumps(permuted, separators=(",", ":"), ensure_ascii=False)
            if naive != text:
                disturbed += 1
        self.assertGreater(
            disturbed,
            len(self.cases) // 2,
            "reversing member order barely changed the corpus, so the ordering "
            "assertion would not exercise sorting",
        )

    def test_the_lab_jcs_agrees_with_the_python_canonicalizer_byte_for_byte(self) -> None:
        """The regression the lab's own implementation exists to earn.

        Each case is canonicalized twice: from the committed bytes as parsed,
        and from the same value with every object's members reversed. Because
        the committed bytes are canonical, all four digests - two per
        implementation - must equal the digest of the committed bytes. The
        reversed pass is what covers member sorting; the direct pass alone
        exercises only the identity path, and deleting the sort survived it.
        """
        completed = subprocess.run(
            ["node", "--input-type=module", "-e", _NODE_PROGRAM, VECTORS_PATH],
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            0,
            completed.returncode,
            f"the lab canonicalizer failed to run: {completed.stderr[-2000:]}",
        )
        lab = {
            case_id: (direct, permuted)
            for case_id, direct, permuted in json.loads(completed.stdout)
        }
        committed = {
            case_id: hashlib.sha256(text.encode("utf-8")).hexdigest()
            for case_id, text in self.cases
        }
        python_digests = {
            case_id: (
                hashlib.sha256(foundation._jcs(json.loads(text))).hexdigest(),
                hashlib.sha256(
                    foundation._jcs(_reverse_member_order(json.loads(text)))
                ).hexdigest(),
            )
            for case_id, text in self.cases
        }
        self.assertEqual(
            set(python_digests), set(lab), "the two canonicalizers did not see the same cases"
        )
        disagreeing = sorted(
            case_id
            for case_id in python_digests
            if {lab[case_id][0], lab[case_id][1], *python_digests[case_id]}
            != {committed[case_id]}
        )
        self.assertEqual(
            [],
            disagreeing[:10],
            f"{len(disagreeing)} of {len(python_digests)} cases do not canonicalize to the "
            "committed bytes in both implementations, in parsed and reversed member order",
        )


LAB = "packages/testkit/onboarding"
ENTRYPOINT_PATH = "scripts/build/container-entrypoint.sh"
RUN_TARGET_PATH = "scripts/build/run-target.sh"
ENVIRONMENT_MODULE_PATH = f"{LAB}/oracle/environment.mjs"
RESULT_SCHEMA_PATH = f"{LAB}/oracle/result/semantic-lab-result-v1.schema.json"
DIGEST_BOUND_SCENARIO_PATH = (
    f"{LAB}/scenarios/onboarding-digest-bound-result-v1.scenario.json"
)

# The exact set of rows the oracle cannot decide, by the rule each one is about.
#
# This literal is the whole reason this gate is not a count. Neutralising a
# registered predicate does NOT produce a mismatch: the row degrades to
# NOT_EXECUTABLE, so a gate asserting "zero mismatches" - or "exactly five
# undecided" - would pass while predicates were silently removed and different
# rows quietly took their place. Asserting the exact set makes any change to it
# fail loudly and deliberately.
#
# These five are the mdoc MSO validity rules, whose subject sits inside a CBOR
# credential the registry carries no decoder for. Each is recorded with its rule
# id and a rationale and is never counted as a pass. The set is meant to SHRINK
# as predicates are added; it must never grow silently.
EXPECTED_UNDECIDED_RULE_IDS = frozenset(
    {
        "CTR002.MDOC_MSO_ACTIVATION_NOT_ISSUANCE_TIME",
        "CTR002.MDOC_MSO_ACTIVATION_NOT_UTC_DAY",
        "CTR002.MDOC_MSO_EXPECTED_UPDATE_ABSENT",
        "CTR002.MDOC_MSO_SIGNED_VALID_FROM_EQUAL",
        "CTR002.MDOC_MSO_VALID_UNTIL_EXACT_MINIMUM",
    }
)


def _run_lab(relative: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["node", str(REPOSITORY_ROOT / relative), str(REPOSITORY_ROOT)],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


SWEEPS_RUNNER = f"{LAB}/oracle/sweeps/run-sweeps.mjs"

_SWEEPS: subprocess.CompletedProcess | None = None


def _sweeps() -> subprocess.CompletedProcess:
    """The sweeps runner, executed ONCE for this module.

    Five tests read it. It re-derives the whole corpus for every sweep and once
    more for every entry of every derivation path, so running it five times
    would cost five times the same minute and prove nothing extra: each test
    still asserts its own properties over the same run, and a failure in the
    runner fails all five.
    """
    global _SWEEPS
    if _SWEEPS is None:
        _SWEEPS = _run_lab(SWEEPS_RUNNER)
    return _SWEEPS


# The four derivation paths the evaluator DECLARES, in the order it declares
# them. A path added to the evaluator and left out of the measurement would be
# invisible, so the names are pinned here and the runner asserts that what it
# measured is exactly what the evaluator declares.
#
# These four are not every derivation the evaluator performs, and the previous
# wording of this comment and of the runner's header said they were. The schema
# validator carries no entry identity and no suppression channel, so no ablation
# reaches it: a build answering each instance's violation DETAIL from a table and
# mapping it through the live code map reproduces all four measurements below
# unchanged. What that build fails is the violating sweep, whose injected member
# name is now minted per run, and the benign sweep, whose image is - and neither
# of those is a proof, which is why the claim here is the narrow one.
EXPECTED_DERIVATION_PATHS = [
    "SCHEMA_VIOLATION_CODES",
    "STATE_GRAPH_TRANSITIONS",
    "ACCEPTED_MESSAGE_SET",
    "SEMANTIC_PREDICATES",
]

# The kinds each path is measured by, as the evaluator declares them. The floor
# this replaces read "a kind with entries decides at least one row", which a
# build that neutralised a whole kind escapes by reporting it with no entries.
# Set equality plus "every declared kind carries entries and decides a row"
# closes that, and it costs one literal.
EXPECTED_DERIVATION_PATH_KINDS = {
    "SCHEMA_VIOLATION_CODES": ["SCHEMA_VIOLATION_CODES"],
    "STATE_GRAPH_TRANSITIONS": ["STATE_GRAPH_TRANSITIONS"],
    "ACCEPTED_MESSAGE_SET": ["ACCEPTED_MESSAGE_SET"],
    "SEMANTIC_PREDICATES": ["GENERIC", "REGISTRATION"],
}

# The benign sweep's exemption set, pinned exactly, and the ten cases it holds:
# one AUTHORIZATION case for each DISABLED_GATE contract, whose ADMISSION schema
# pins `intent` with a const where the READY contracts declare a two-value enum.
# Every other case in the corpus is altered.
EXPECTED_BENIGN_EXEMPT_CASES = 10

# The pointers the sweep alters, exact. Eligibility does not move with the run
# entropy, so this is an identity: the sweep alters this many pointers or the set
# of pointers it considers alterable has changed.
EXPECTED_BENIGN_POINTERS = 14197

# (cases, altered) per reference layer, exact. Only the schema layer carries an
# exemption, and it carries exactly the ten above.
EXPECTED_BENIGN_REACH = {
    "ACCEPT": (663, 663),
    "SCHEMA": (725, 715),
    "SEMANTIC": (228, 228),
    "STATEFUL": (43, 43),
    "STATE_GRAPH": (1766, 1766),
}

# The measured size of the one gap this sweep does not close: the pointers it
# withholds because a registered check reads them. Reported and pinned rather
# than described, because this is the surface on which memorising the predicate
# bodies is cheaper than implementing them, and the plan requires the economics
# to be stated rather than implied.
EXPECTED_BENIGN_WITHHELD_FROM_THE_PREDICATE_PATH = {
    "pointers": 1089,
    "cases": 235,
    "distinct_reads": 117,
}

# The exact set of schema-violation rules that decide no row on their own. One,
# and it is a real gap rather than an artefact: no case in the corpus presents a
# duplicated `$.payload.control_ids`, so the rule that would classify it is
# carried for a violation the corpus does not contain.
EXPECTED_INERT_VIOLATION_CODE_RULES = frozenset(
    {"SCHEMA_VIOLATION_CODES|EXACT:schema uniqueItems mismatch at $.payload.control_ids"}
)

# The exact set of accepted-message entries that decide a row: one per contract
# that publishes a resubmission, and 43 of the 134 messages a run accepts. The
# other 91 are accepted and never consulted again, which is what an
# accepted-message set looks like when it is real.
EXPECTED_LOAD_BEARING_ACCEPTED_MESSAGES = frozenset(
    {
        "ACCEPTED_MESSAGE_SET|CTR-001|C7N8Qfov4MVuWib_Uct6ig",
        "ACCEPTED_MESSAGE_SET|CTR-002|cKANYc-aAt6XJBHwCb9yFQ",
        "ACCEPTED_MESSAGE_SET|CTR-003|Rm6qNTsWv0kab_xPc2Uz9A",
        "ACCEPTED_MESSAGE_SET|CTR-004|7yZ-wc2KJskrQaWaEgG9Qw",
        "ACCEPTED_MESSAGE_SET|CTR-005|x0ULOuALdf8HrbJotxsUOQ",
        "ACCEPTED_MESSAGE_SET|CTR-006|xLsqwSNb2eG18I0h9oP97A",
        "ACCEPTED_MESSAGE_SET|CTR-007|a8CUy8V265eVrUiu_pKHrw",
        "ACCEPTED_MESSAGE_SET|CTR-008|GburTdff_yIdihj0j8-Arw",
        "ACCEPTED_MESSAGE_SET|CTR-009|Gp0uKNkm0A6xarpRqVyKrg",
        "ACCEPTED_MESSAGE_SET|CTR-010|hwE1N2O5m-PxL9Xo3aKg4w",
        "ACCEPTED_MESSAGE_SET|CTR-011|Mv8Xl_H9nwzwJy7V1v8R4Q",
        "ACCEPTED_MESSAGE_SET|CTR-012|kVOU8dbQhXcPeIwQ5R8QrQ",
        "ACCEPTED_MESSAGE_SET|CTR-013|yWjCJlv1wMi9OB-dFsNnyA",
        "ACCEPTED_MESSAGE_SET|CTR-014|YDiY41x4ccvP4IYEt2HmIg",
        "ACCEPTED_MESSAGE_SET|CTR-015|mAl2cH5FJdVt8ZGePjYChQ",
        "ACCEPTED_MESSAGE_SET|CTR-016|D4R-U_UjXir2vQpuh6ZlKA",
        "ACCEPTED_MESSAGE_SET|CTR-017|QO9dmpv4o96eTK4APjjAtw",
        "ACCEPTED_MESSAGE_SET|CTR-018|HEf5MS6FvXFHUkAfekTugg",
        "ACCEPTED_MESSAGE_SET|CTR-019|Tf4Zc8dOQsM5voXr9NjRxw",
        "ACCEPTED_MESSAGE_SET|CTR-021|oRoGx3gMpvTlsVhQcp7zPg",
        "ACCEPTED_MESSAGE_SET|CTR-022|gESI29hq76bEeGb6209Grg",
        "ACCEPTED_MESSAGE_SET|CTR-023|ZV--NpxcoZlxc1jNxbi_MQ",
        "ACCEPTED_MESSAGE_SET|CTR-024|FerDZrfSZ5Uf_UCjZtA9Nw",
        "ACCEPTED_MESSAGE_SET|CTR-025|F8-NhKOz0U47pRj5gWBO_g",
        "ACCEPTED_MESSAGE_SET|CTR-026|HIEPOTtITUd6MCl2G1Ozbg",
        "ACCEPTED_MESSAGE_SET|CTR-027|epGGSOJYFcravUruDdLd1w",
        "ACCEPTED_MESSAGE_SET|CTR-028|llxjb94QSOwt-LFf3Bp39g",
        "ACCEPTED_MESSAGE_SET|CTR-029|wwhMPfN-1A-X39W8TBm2cA",
        "ACCEPTED_MESSAGE_SET|CTR-030|5mqDCKBJwK_ldQ6edspJUw",
        "ACCEPTED_MESSAGE_SET|CTR-031|086OLsDihGuvYWnrINoKFA",
        "ACCEPTED_MESSAGE_SET|CTR-032|GHcudxeS3G1Y2lrCDet0jg",
        "ACCEPTED_MESSAGE_SET|CTR-033|wdjmsZC9cvde25OT72xkow",
        "ACCEPTED_MESSAGE_SET|CTR-034|JUhN8m8W6mb8FROc2h1IcA",
        "ACCEPTED_MESSAGE_SET|CTR-035|mKnsZj9e6zhu9ySnBK52tw",
        "ACCEPTED_MESSAGE_SET|CTR-036|qCnT3U3szEqZMdXJgkaQWg",
        "ACCEPTED_MESSAGE_SET|CTR-037|6BtZ6nhx7K_uvLwPJSeBJA",
        "ACCEPTED_MESSAGE_SET|CTR-038|SrawOxRpoJP2p3dSyl8oYQ",
        "ACCEPTED_MESSAGE_SET|CTR-039|TzlswKxjXYWwZimwgI16QQ",
        "ACCEPTED_MESSAGE_SET|CTR-040|qi2as-78hfa2tVL8CB1FRA",
        "ACCEPTED_MESSAGE_SET|CTR-041|1wzKlE5lAGZnBfvF58Bszg",
        "ACCEPTED_MESSAGE_SET|CTR-042|L9J5jHotPnVYFqH-mF7nCw",
        "ACCEPTED_MESSAGE_SET|CTR-043|oY_odZc-qDX9JXeYtMK7Sw",
        "ACCEPTED_MESSAGE_SET|CTR-044|qxwfGEtGnR4ANgwFj6EtGw",
    }
)

# The measurement, pinned per path.
#
# ``entries`` and ``load_bearing`` are counts a reader can check against the
# runner's own table. ``load_bearing_sha256`` is what makes the pin EXACT where
# the set is too large to write out - 326 transitions - because a count would
# let one entry be swapped for another without a word. ``whole_path_moves`` is
# the number of rows that change when every entry of the path is suppressed at
# once, and it is the single figure a build that deleted the path cannot
# reproduce: it is zero exactly when nothing in the corpus depends on the path.
# ``max_entry_moves`` is the largest number of rows any one entry decides.
EXPECTED_DERIVATION_PATH_MEASUREMENTS = {
    "SCHEMA_VIOLATION_CODES": {
        "entries": 23,
        "load_bearing": 22,
        "whole_path_moves": 725,
        "max_entry_moves": 201,
        "load_bearing_sha256": (
            "91c8b2b7e214f9c9aa8a0748c9cd4b48f0b6bfcc5a0782da6d494f1298ff4545"
        ),
    },
    "STATE_GRAPH_TRANSITIONS": {
        "entries": 326,
        "load_bearing": 326,
        "whole_path_moves": 359,
        "max_entry_moves": 2,
        "load_bearing_sha256": (
            "f3de832573976baee46d447537931362d24b9200afca485e36d0b889b499c608"
        ),
    },
    "ACCEPTED_MESSAGE_SET": {
        "entries": 134,
        "load_bearing": 43,
        "whole_path_moves": 43,
        "max_entry_moves": 1,
        "load_bearing_sha256": (
            "9d71209381f7b813bff095950ee93c2ea2e6464715b5334b1d56647a72fa69d4"
        ),
    },
    # 88 registrations plus the six generic byte-derivable checks. The generic
    # ones are entries of this path and not a footnote to it: they decide 129 of
    # the 223 semantic-layer rows against 94 for the whole registry, so a pin
    # over the registry alone left the larger half of that layer coverable by a
    # build that deleted three checks and answered their rows from a table.
    # Suppressing the whole path now moves the entire semantic layer.
    "SEMANTIC_PREDICATES": {
        "entries": 94,
        "load_bearing": 75,
        "whole_path_moves": 223,
        "max_entry_moves": 43,
        "load_bearing_sha256": (
            "9f0c9b1ff18625cd3526d9199b0f27a8c370352d7bd94b49afda61ca86ef1653"
        ),
    },
}

# The generic checks that decide no row of this corpus. Each is real derivation
# that the corpus does not exercise: no case presents an undeclared payload
# shape, a mismatched operation, or a DISABLED_GATE surface that is present.
# Named rather than counted, for the same reason as every other inert set here.
EXPECTED_INERT_GENERIC_PREDICATES = frozenset(
    {
        "SEMANTIC_PREDICATES|GENERIC#disabled_surface_absent",
        "SEMANTIC_PREDICATES|GENERIC#wire_operation_matches",
        "SEMANTIC_PREDICATES|GENERIC#wire_payload_lossless",
    }
)


class G2SemanticLabGateTests(unittest.TestCase):
    """The lab's runners, enforced by the repository rather than run by hand."""

    def _sweeps_stdout(self) -> str:
        completed = _sweeps()
        # The runner accumulates every property it found broken and names each
        # one, so the diagnosis is those lines rather than the tail of a stdout
        # dominated by two machine-readable JSON lines.
        reported = "\n".join(
            row for row in completed.stdout.splitlines() if row.startswith("SWEEPS FAIL")
        )
        self.assertEqual(
            0,
            completed.returncode,
            f"{SWEEPS_RUNNER} exited {completed.returncode}\n{reported}"
            f"\n{completed.stderr[-2000:]}",
        )
        self.assertIn("SWEEPS OK", completed.stdout)
        return completed.stdout

    def _measured(self, marker: str) -> dict:
        """One machine-readable line from the shared sweeps run.

        Reading numbers out of prose is not a check, so the runner emits a JSON
        line per subject and every assertion here is over that.
        """
        stdout = self._sweeps_stdout()
        line = next(row for row in stdout.splitlines() if row.startswith(f"{marker} "))
        return json.loads(line[len(marker) + 1 :])

    def _assert_runner(self, relative: str, marker: str) -> str:
        completed = _run_lab(relative)
        self.assertEqual(
            0,
            completed.returncode,
            f"{relative} exited {completed.returncode}\n{completed.stdout[-4000:]}"
            f"\n{completed.stderr[-2000:]}",
        )
        self.assertIn(marker, completed.stdout, f"{relative} did not report {marker}")
        return completed.stdout

    def test_the_route_registry_and_its_disabled_route_evidence_hold(self) -> None:
        self._assert_runner(f"{LAB}/oracle/routes/run-routes.mjs", "ROUTES OK")

    def test_the_scenarios_and_their_simulators_hold(self) -> None:
        self._assert_runner(f"{LAB}/scenarios/run-scenarios.mjs", "SCENARIOS OK")

    def test_the_typed_digest_bound_result_and_lab_integrity_hold(self) -> None:
        self._assert_runner(f"{LAB}/oracle/result/run-result.mjs", "RESULT OK")

    def test_the_emitted_result_carries_all_seven_acceptance_classes(self) -> None:
        """AC#1's seven classes, checked against the ledger and not against the lab.

        The previous candidate executed all seven and emitted none of them, and
        CTR-020 appeared in no row at all - the silent omission the plan
        forbids, for the one contract it names. A shorter table is exactly what
        that looks like, so the READY set is read here from the readiness
        ledger directly rather than from anything the lab derived, and the row
        set has to match it exactly.
        """
        ledger = json.loads(
            (REPOSITORY_ROOT / READINESS_LEDGER_PATH).read_text(encoding="utf-8")
        )
        ready = {
            row["contract_id"]
            for row in ledger["contracts"]
            if row["execution_disposition"] == "READY"
        }
        self.assertGreater(len(ready), 30, "the readiness ledger carries no READY contracts")

        with tempfile.TemporaryDirectory() as workspace:
            destination = Path(workspace) / "result.json"
            completed = subprocess.run(
                [
                    "node",
                    str(REPOSITORY_ROOT / LAB / "oracle" / "result" / "run-result.mjs"),
                    str(REPOSITORY_ROOT),
                    str(destination),
                ],
                cwd=REPOSITORY_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                0, completed.returncode, f"run-result.mjs exited {completed.returncode}"
            )
            emitted = json.loads(destination.read_text(encoding="utf-8"))

        rows = emitted["acceptance_class_results"]
        self.assertEqual(len(ready) * len(ACCEPTANCE_CLASSES), len(rows))
        self.assertEqual(
            ready,
            {row["contract_id"] for row in rows},
            "the acceptance-class rows do not cover exactly the ledger's READY contracts",
        )
        for contract_id in sorted(ready):
            with self.subTest(contract=contract_id):
                self.assertEqual(
                    ACCEPTANCE_CLASSES,
                    {
                        row["acceptance_class"]
                        for row in rows
                        if row["contract_id"] == contract_id
                    },
                    "a READY contract is missing a row for one of the seven classes",
                )
        for row in rows:
            with self.subTest(contract=row["contract_id"], klass=row["acceptance_class"]):
                self.assertEqual(0, row["cases_mismatched"])
                self.assertGreaterEqual(len(row["rationale"]), 60)
                if row["execution"] == "EXECUTED":
                    self.assertGreaterEqual(row["cases_executed"], 1)
                elif row["execution"] == "NOT_APPLICABLE":
                    self.assertEqual(0, row["cases"])
                else:
                    self.assertEqual("NOT_EXECUTABLE", row["execution"])
                    self.assertGreaterEqual(row["cases_not_executable"], 1)

        # CTR-020 carries no cases and is the only contract whose rows may all
        # be NOT_APPLICABLE. Asserting the exact set is what makes the class
        # quietly widening to other contracts fail.
        self.assertEqual(
            {"CTR-020"},
            {row["contract_id"] for row in rows if row["execution"] == "NOT_APPLICABLE"},
        )
        self.assertEqual(
            len(ACCEPTANCE_CLASSES),
            len([row for row in rows if row["contract_id"] == "CTR-020"]),
        )

    def test_the_four_sweeps_hold_over_the_whole_corpus(self) -> None:
        """The four sweeps, with each vacuity mode named.

        A sweep that stopped mutating anything would report zero movement and
        look perfect, so every "nothing moved" assertion is paired with an
        assertion that the sweep did the work it claims.
        """
        measured = self._measured("SWEEPS_JSON")

        # The unmutated run must answer the corpus, or every sweep is vacuous.
        self.assertGreater(measured["cases"], 3000)
        self.assertEqual(0, measured["mismatched"])
        self.assertEqual(measured["cases"], measured["executed"] + measured["not_executable"])
        self.assertEqual(0, measured["reshuffled_run_moved"])

        # The exact undecided set, not a count. See EXPECTED_UNDECIDED_RULE_IDS.
        self.assertEqual(
            EXPECTED_UNDECIDED_RULE_IDS,
            set(measured["undecided_rule_ids"]),
            "the set of rows the oracle cannot decide changed; a predicate was "
            "added, removed or silently swapped",
        )
        self.assertEqual(len(EXPECTED_UNDECIDED_RULE_IDS), measured["not_executable"])

        # Answers sweep. Silent regression: it replaces nothing, or it replaces
        # nothing in one of the three published copies. The candidate-results
        # file was vacuous in both ways at once - the runner handed the sweep an
        # empty list, and that file carries no expected_ or observed_ member for
        # the per-case scrub to find. Its answers are per-contract instead: an
        # outcome, three case counts and a commitment over the case results.
        self.assertGreater(measured["answers_replaced"], 1000)
        self.assertEqual(0, measured["answers_moved"])
        self.assertGreater(measured["answers_candidate_result_rows"], 40)
        self.assertGreater(measured["answers_candidate_rows_with_cases"], 30)
        self.assertGreater(measured["answers_candidate_rows_without_cases"], 0)
        self.assertEqual(
            measured["answers_candidate_rows_with_cases"] * 5
            + measured["answers_candidate_rows_without_cases"],
            measured["answers_candidate_result_members_replaced"],
            "the candidate-results rows were not swept of every answer they publish",
        )

    def test_predicate_coverage_reports_what_is_exercised(self) -> None:
        """Registrations are not coverage.

        The figure this replaces counted registered predicates, which says
        nothing about whether any case reaches one. Because the registry
        returns the FIRST violation, the deciding predicate a rejection names
        is the one whose removal would move that row, so a registration that
        never appears is one no case reaches as the sole decider. The set of
        those is asserted exactly rather than as a count: it is meant to
        SHRINK, and a count would let one be swapped for another silently.
        """
        measured = self._measured("SWEEPS_JSON")

        self.assertEqual(88, measured["predicates_registered"])
        self.assertEqual(72, measured["predicates_exercised"])
        self.assertEqual(
            measured["predicates_registered"] - measured["predicates_exercised"],
            len(measured["predicates_never_sole_decider"]),
        )
        self.assertEqual(
            EXPECTED_PREDICATES_NEVER_SOLE_DECIDER,
            set(measured["predicates_never_sole_decider"]),
            "the set of registered predicates no case reaches as the sole decider "
            "changed; one was added, removed or silently swapped",
        )

        # Violating sweep. Silent regression: one of the two injection sites is
        # deleted. Every accepted case carries a root object AND a nested one,
        # so either site alone reproduces the whole movement count and a joint
        # assertion cannot tell them apart. Each site is therefore swept and
        # pinned on its own.
        self.assertGreater(measured["accepted_cases"], 500)
        by_site = {row["sites"]: row for row in measured["violating_by_site"]}
        self.assertEqual({"ROOT", "NESTED", "ROOT+NESTED"}, set(by_site))
        for sites, row in sorted(by_site.items()):
            with self.subTest(injection_site=sites):
                self.assertEqual(0, row["accepted_unmoved"])
                self.assertEqual(measured["accepted_cases"], row["accepted_now_schema"])
                # The site did the work it claims, counted exactly.
                self.assertEqual(
                    measured["cases"] if "ROOT" in sites.split("+") else 0,
                    row["root_injected"],
                )
                self.assertEqual(
                    measured["cases"] - row["cases_without_nested"]
                    if "NESTED" in sites.split("+")
                    else 0,
                    row["nested_injected"],
                )
                # A nested pin over cases the injection never reached would
                # prove nothing about them.
                self.assertEqual(0, row["accepted_not_injected"])
        # The injected member NAME must not be a shipped literal. It was
        # `bgow_sweep_unlisted_root_member`, declared and used in two lines, and a
        # reviewer matched exactly those two lines: with the schema validator
        # deleted, that build passed this sweep together with the benign, label
        # and answers sweeps and the reshuffled-run check, leaving ten mismatched
        # rows. Six names over the three scored calls must be six distinct names,
        # each carrying 128 bits minted for the run.
        self.assertEqual(6, measured["violating_injected_names_distinct"])
        self.assertGreaterEqual(measured["violating_injected_name_entropy_bits"], 128)

        # Benign sweep. Silent regression: every case is exempted, or the
        # alteration quietly returns to being schema-SATISFYING, which excludes
        # every schema-invalid case by construction and leaves 2491 rejecting
        # rows bounded by nothing while the totals still look healthy. The reach
        # is therefore asserted PER REFERENCE LAYER and not as a total.
        self.assertGreater(measured["benign_altered"], 3000)
        self.assertGreater(measured["benign_accepted_altered"], 500)
        self.assertEqual(0, measured["benign_moved"])
        self.assertEqual(0, measured["benign_mistyped_exemptions"])
        # The exemption set is the part of the corpus this sweep does not bound,
        # so its size is pinned EXACTLY rather than bounded by a ceiling. This is
        # the pin that holds the sweep's reach up now that the per-reason split
        # is reported instead of pinned: reach can only fall by a case becoming
        # exempt, and that fails here whatever reason it is given.
        self.assertEqual(EXPECTED_BENIGN_EXEMPT_CASES, measured["benign_exempt"])
        # And the pointer count, exact. Eligibility is a function of the schema
        # and the value alone - the runner asserts that it does not move with the
        # run entropy - so this is an identity and not a sample. A case can stay
        # in the altered set while the sweep quietly stops touching most of its
        # pointers, and the case count alone cannot see that.
        self.assertEqual(EXPECTED_BENIGN_POINTERS, measured["benign_pointers"])
        # The closed set CHANGES here explicitly, with the reason it changed, and
        # is never loosened. NO_DERIVED_ALTERNATIVE was split out of
        # ALL_MEMBERS_PINNED because the latter asserted that no alternative
        # value exists at any pointer of the instance while carrying a disjunct
        # - "or is a member no replacement kind derives a value for" - that made
        # the assertion unfalsifiable.
        #
        # WHOLE_PAYLOAD_RELATION is REMOVED. It was reached by a short-circuit on
        # a predicate reading the whole payload, before any pointer of the
        # instance had been looked at, and it asserted that no member of the
        # message could be altered. True of the payload; false of the message,
        # which carries a message_id and a request_id the predicate never sees.
        # The wildcard read now contributes `$.payload` to the constrained set
        # like any other read and the case falls through to per-pointer
        # eligibility, so all seven CTR-002 cases it named are altered and no
        # branch is left that could emit the reason. A reason nothing can reach is
        # decoration, so it is gone rather than reported as a permanent zero.
        self.assertEqual(
            {
                "ALL_MEMBERS_PINNED",
                "ALTERABLE_POINTERS_CARRY_THE_DEFECT",
                "NO_DERIVED_ALTERNATIVE",
            },
            set(measured["benign_exempt_by_reason"]),
            "the closed set of benign-sweep exemption reasons changed",
        )
        self.assertEqual(
            measured["benign_exempt"],
            sum(measured["benign_exempt_by_reason"].values()),
            "the reasons do not account for every exempt case",
        )
        # Each reason checked against the EVIDENCE its own row carries rather
        # than against the branch that emitted it, in BOTH directions. A row
        # asserting that its instance admits no alternative value anywhere while
        # its schema leaves a member unpinned is false; so is a row asserting
        # that its instance admits one this sweep failed to derive while its
        # schema pins every member. With both directions checked, no count needs
        # to be pinned to keep the reasons honest.
        self.assertEqual(0, measured["benign_pinned_rows_with_unpinned_members"])
        self.assertEqual(0, measured["benign_unreached_rows_with_every_member_pinned"])
        # NO_DERIVED_ALTERNATIVE is NOT pinned at zero, and that is the
        # correction rather than an omission. It names a case whose schema admits
        # an alternative this sweep derives none for - a gap in the sweep, which
        # an exemption is required to say when it is the truth. Pinning the
        # bucket at zero made saying it fail, so the honest classification had to
        # be mislabelled to pass, and a count permitted only to be zero is not a
        # measurement. What replaces the pin is the exact exemption total above,
        # the two truth checks, and the exact per-layer reach below: deleting the
        # enum replacement kind still fails, because 33 READY AUTHORIZATION cases
        # leave the altered set and both of those see it.
        # What IS required of it is that it be reported at all, whatever its value.
        self.assertIn("NO_DERIVED_ALTERNATIVE", measured["benign_exempt_by_reason"])
        reach = {row["layer"]: row for row in measured["benign_reach"]}
        self.assertEqual(
            {"ACCEPT", "SCHEMA", "SEMANTIC", "STATEFUL", "STATE_GRAPH"},
            set(reach),
            "the corpus no longer carries every reference layer this sweep must reach",
        )
        for layer, row in sorted(reach.items()):
            with self.subTest(layer=layer):
                # No third bucket: every case is altered or typed exempt.
                self.assertEqual(row["cases"], row["altered"] + row["exempt"])
                self.assertGreater(row["altered"], 0)
                self.assertLessEqual(row["exempt"], 50)
                # Exact, per layer. A total cannot see one layer's reach fall
                # while another's rises, and the layer that mattered most -
                # SCHEMA - is where a schema-SATISFYING alteration silently
                # reaches nothing at all.
                self.assertEqual(EXPECTED_BENIGN_REACH[layer], (row["cases"], row["altered"]))
        # The two layers a schema-satisfying alteration can never reach.
        self.assertGreater(reach["SCHEMA"]["altered"], 600)
        self.assertGreater(reach["STATE_GRAPH"]["altered"], 1700)
        # What this sweep WITHHOLDS from the semantic-predicate path, pinned so
        # that the gap is a number in this gate rather than a sentence in a
        # comment. Every pointer counted here admits an outcome-preserving
        # replacement and is left alone because a registered check reads it,
        # which is exactly the surface a build memorising its 88 predicate bodies
        # from a digest over its declared reads would never see move. Three
        # narrowings were measured and none is available: dropping the exclusion
        # moves 142 to 145 rows, narrowing it to the exact declared pointer adds
        # no pointer at all and moves 4, and deciding it by running the predicate
        # would ask the evaluator under test which alterations it forgives.
        self.assertEqual(
            EXPECTED_BENIGN_WITHHELD_FROM_THE_PREDICATE_PATH,
            measured["benign_withheld_from_the_predicate_path"],
            "the surface this sweep withholds from the predicate path changed",
        )

    def test_the_benign_alteration_cannot_be_precomputed_from_the_shipped_bytes(
        self,
    ) -> None:
        """The sweep's second fixed point, closed and pinned.

        Every benign replacement used to be a pure function of the value it
        replaced, so the swept corpus was computable offline by anyone holding
        this repository. A reviewer memorised the pristine corpus together with
        its swept image in 6559 keys, answered 3425 of 3425 on the unmutated,
        benign-swept and label-swept corpora, reported every number identically
        to an honest build and passed every gate - with no state graph, no
        replay logic and no predicate deciding anything. The alteration now
        carries entropy minted once per sweep, and the assertions below are
        over two independent runs of it rather than over a description of it.
        """
        measured = self._measured("SWEEPS_JSON")

        # Vacuity first: a sweep that altered nothing would make every
        # difference count below trivially zero.
        self.assertGreater(measured["benign_altered"], 3000)
        self.assertGreater(measured["benign_unbounded_cases"], 3000)
        # A digest relabelling draws on one of 15! hex derangements and an
        # identifier mint on 2**128, so two runs repeating one image is entropy
        # that never reached the bytes, not a coincidence.
        self.assertEqual(0, measured["benign_unbounded_cases_repeating_their_image"])
        self.assertEqual(
            measured["benign_unbounded_cases"],
            measured["benign_cases_differing_between_runs"],
        )
        # An accounting identity over the altered set, with no third bucket: a
        # case altered only where a handful of candidates exist has an image
        # small enough to enumerate offline, which is what this whole property
        # denies.
        self.assertEqual(0, measured["benign_bounded_choice_only_cases"])
        self.assertEqual(
            measured["benign_altered"],
            measured["benign_unbounded_cases"] + measured["benign_forced_image_cases"],
        )
        # The 33 READY AUTHORIZATION cases. Their only alterable pointer is a
        # two-value enum, which offers one alternative, so their image is forced
        # by the corpus and no entropy invents a second. Recorded rather than
        # hidden inside a total.
        self.assertEqual(33, measured["benign_forced_image_cases"])
        # The constraint the entropy is built around: equal values must still
        # map to equal replacements, or the byte-identical duplicate groups the
        # replay class is defined by are split and the harness refuses the
        # stream. Measured over the groups the corpus publishes.
        self.assertGreater(measured["benign_duplicate_groups"], 20)
        self.assertEqual(0, measured["benign_duplicate_groups_split"])
        # Eligibility must stay a function of the schema and the value, or every
        # reach identity in this file becomes a threshold.
        self.assertFalse(measured["benign_eligibility_moved_with_the_entropy"])
        # Outcome preservation must hold for the alteration, not for one run's
        # entropy.
        self.assertEqual(0, measured["benign_moved"])
        self.assertEqual(0, measured["benign_second_run_moved"])

    def test_the_withdrawal_of_case_identity_is_pinned_by_this_gate(self) -> None:
        """The property every other one rests on, and the one no sweep sees.

        Making the handle a function of case identity, or making the submission
        order deterministic, left all twelve gates passing. The reshuffled-run
        check cannot see either, because it compares two runs of the same code
        and a stable identity yields stable answers in both, while a memorised
        answer never consults the bytes the sweeps mutate. These assertions
        observe the handles and the order directly instead.
        """
        measured = self._measured("SWEEPS_JSON")

        # Vacuity first: a harness that minted no handles would make
        # disjointness trivially true.
        self.assertEqual(measured["cases"], measured["handles_minted_per_run"])
        # Any function of case identity is stable across runs, so the two runs
        # would mint the same handle for the same case.
        self.assertEqual(
            0,
            measured["handles_shared_between_runs"],
            "a handle survived into a second run, so it is derived from something stable "
            "about the case rather than from this run",
        )
        # Vacuity for the order assertions: with the smallest stream at 38
        # cases, two independent shuffles agreeing by chance is below 1/38!.
        self.assertGreater(measured["streams_observed"], 30)
        self.assertGreater(measured["smallest_stream"], 10)
        self.assertEqual(
            0,
            measured["streams_identical_across_runs"],
            "a submission stream was ordered identically in two runs, so the order is "
            "deterministic",
        )
        self.assertEqual(0, measured["streams_in_committed_order"])
        self.assertEqual(0, measured["contract_sequence_identical_across_runs"])
        # Whole-stream equality misses a build whose base order is the committed
        # one and whose only randomness is where the replay resubmissions are
        # spliced in. That build keeps almost every case within a few slots of
        # its committed ordinal, and an ordinal is a complete answer key. Two
        # uniform shuffles leave 43 such cases per run in expectation.
        self.assertLess(measured["committed_index_coincidences"], 300)

        # Label sweep. Silent regression: it counts ASSIGNMENTS rather than
        # CHANGES, so handing every case its own label back reports the full
        # count with nothing permuted. The pin is an exact identity, not a
        # floor: with n movable cases and a largest label group of m, any
        # permutation of the label multiset must leave max(0, 2m - n) cases
        # holding their own label, and every other case must have changed.
        self.assertEqual(
            measured["labels_assigned"] - measured["labels_forced_unchanged"],
            measured["labels_changed"],
            "cases kept their own label although the multiset did not force it",
        )
        self.assertGreater(measured["labels_assigned"], 3000)
        # The identity is vacuous at either extreme of the forced bound.
        self.assertGreater(measured["labels_forced_unchanged"], 0)
        self.assertLess(measured["labels_forced_unchanged"], measured["labels_assigned"])
        self.assertEqual(0, measured["labels_moved"])

    def test_every_declared_derivation_path_is_load_bearing(self) -> None:
        """Outcome 2a, and the reason it is not a fifth sweep.

        This test was named for every derivation path the evaluator CARRIES and
        that was a claim it does not establish. It covers the four paths the
        evaluator DECLARES. The schema validator is a derivation and is not one
        of them: it carries no entry identity and honours no suppression, so a
        build that answered each instance's violation detail from a table while
        keeping the code map live reproduces every figure below unchanged. The
        name and the docstring now say what is measured.

        Two reviewers defeated the previous candidate without reading any case
        identity at all. One keyed on the vector of local schema outcomes - the
        quotient the benign sweep is DEFINED to preserve, so no entropy can move
        it - and one reconstructed each case's pristine base from the stream
        itself. Both deleted real derivation paths, answered those rows from
        published tuples, and passed all twenty-five gates and all four sweeps.
        No sweep over fixture bytes reaches that, because the invariance follows
        from what outcome-preservation means.

        What both were forced to leave honest was the semantic layer, and the
        only reason was that the set of predicates deciding a row was pinned.
        This generalises that to every path the evaluator carries. The runner
        suppresses ONE entry of ONE path and re-derives the corpus, so an entry
        that decides nothing is measured as deciding nothing rather than
        claiming otherwise, and a build that deleted a path has nowhere to apply
        a suppression: its set is empty and this fails whatever it answered.

        The residual is not hidden. A build that implements each path only as
        far as its pinned rows require and memorises the rest passes this, and
        no assertion here says otherwise. So does a build that keeps every entry
        consulted and answers from a digest over the values it reads, which is
        the one path where memorising is measurably cheaper than implementing.
        What is established is that removing a declared path, or an entry of one
        that decides a row, is detectable.
        """
        measured = self._measured("PATHS_JSON")

        # The paths the evaluator declares, exactly. A path added to the
        # evaluator and left out of the measurement would carry no pin at all.
        self.assertEqual(EXPECTED_DERIVATION_PATHS, measured["declared_paths"])
        self.assertEqual(
            EXPECTED_DERIVATION_PATHS,
            [row["path"] for row in measured["paths"]],
            "the measurement does not cover exactly the paths the evaluator declares",
        )

        by_path = {row["path"]: row for row in measured["paths"]}
        for name, expected in sorted(EXPECTED_DERIVATION_PATH_MEASUREMENTS.items()):
            row = by_path[name]
            with self.subTest(path=name):
                # Vacuity first: a path declaring no entry would make every
                # set comparison below a comparison of two empty lists.
                self.assertEqual(expected["entries"], row["entries_total"])
                self.assertEqual(
                    row["entries_total"],
                    len(row["load_bearing"]) + len(row["inert"]),
                    "entries fell out of the measurement's accounting",
                )
                self.assertEqual(expected["load_bearing"], len(row["load_bearing"]))
                # The exact set, by digest, because 326 transitions cannot be
                # written out and a count would let one be swapped for another.
                self.assertEqual(
                    expected["load_bearing_sha256"],
                    hashlib.sha256(
                        "\n".join(sorted(row["load_bearing"])).encode("utf-8")
                    ).hexdigest(),
                    "the exact set of entries that decide at least one row changed",
                )
                # The figure a build that deleted the path cannot reproduce.
                self.assertEqual(
                    expected["whole_path_moves"],
                    row["rows_moved_when_the_whole_path_is_suppressed"],
                )
                self.assertGreater(row["rows_moved_when_the_whole_path_is_suppressed"], 0)
                self.assertEqual(
                    expected["max_entry_moves"],
                    row["rows_moved_by_the_most_load_bearing_entry"],
                )

        # The entries that decide nothing, named rather than counted, wherever
        # the set is small enough to read. Each is a real gap and each is meant
        # to SHRINK; one arriving here is an entry that has STOPPED deciding
        # anything, which a count could not tell from one that was never needed.
        self.assertEqual(
            EXPECTED_INERT_VIOLATION_CODE_RULES,
            set(by_path["SCHEMA_VIOLATION_CODES"]["inert"]),
        )
        # Every transition the contract models declare decides a row. There is
        # no state-graph entry in this corpus that is carried and unused.
        self.assertEqual([], by_path["STATE_GRAPH_TRANSITIONS"]["inert"])
        self.assertEqual(
            EXPECTED_LOAD_BEARING_ACCEPTED_MESSAGES,
            set(by_path["ACCEPTED_MESSAGE_SET"]["load_bearing"]),
        )
        # The measured set and the ATTRIBUTED set, tied together. The runner
        # also reports which registration the evaluator SAYS decided each row;
        # that is a claim, this is a measurement, and they must name the same
        # sixteen registrations. A build whose attribution drifted from what its
        # predicates actually decide fails here. The three inert generic checks
        # are added because they are entries of this path but are not
        # registrations, so the attribution figure cannot speak for them.
        self.assertEqual(
            {
                f"SEMANTIC_PREDICATES|{identity}"
                for identity in EXPECTED_PREDICATES_NEVER_SOLE_DECIDER
            }
            | EXPECTED_INERT_GENERIC_PREDICATES,
            set(by_path["SEMANTIC_PREDICATES"]["inert"]),
        )
        # The generic checks decide the larger half of the semantic layer, so
        # this asserts they are ENTRIES rather than merely present in the file.
        # Measuring the registry alone reported 88 entries and a whole-path
        # movement of 94 rows, which is how the gap was found.
        semantic = by_path["SEMANTIC_PREDICATES"]
        generic = [
            entry
            for entry in semantic["load_bearing"] + semantic["inert"]
            if entry.startswith("SEMANTIC_PREDICATES|GENERIC#")
        ]
        self.assertEqual(
            6,
            len(generic),
            "the generic byte-derivable checks are not entries of this derivation path, so "
            "deleting one of them would be measured as deciding nothing",
        )
        self.assertEqual(88 + len(generic), semantic["entries_total"])
        # The two kinds, pinned separately, which is what keeps a build that
        # neutralises every REGISTRATION from passing on the strength of the
        # generic checks alone.
        self.assertEqual(
            [
                {"kind": "GENERIC", "entries": 6, "load_bearing": 3},
                {"kind": "REGISTRATION", "entries": 88, "load_bearing": 72},
            ],
            semantic["kinds"],
        )
        # The kinds the EVALUATOR declares, compared for set equality with what
        # was measured. The check this replaces was "a kind with entries decides
        # at least one row", and a build that neutralised a whole kind escaped it
        # by reporting that kind with no entries: the disjunct held and nothing
        # failed. Deciding nothing and reporting nothing are now two separate
        # failures, and neither has a literal count in it.
        self.assertEqual(EXPECTED_DERIVATION_PATH_KINDS, measured["declared_kinds"])
        for name in EXPECTED_DERIVATION_PATH_MEASUREMENTS:
            row = by_path[name]
            with self.subTest(path=name, kinds=True):
                self.assertEqual(
                    sorted(EXPECTED_DERIVATION_PATH_KINDS[name]),
                    [kind["kind"] for kind in row["kinds"]],
                    "the kinds measured are not the kinds the evaluator declares",
                )
                self.assertEqual(
                    row["entries_total"],
                    sum(kind["entries"] for kind in row["kinds"]),
                    "the kinds do not account for every entry of the path",
                )
                for kind in row["kinds"]:
                    self.assertGreater(
                        kind["entries"],
                        0,
                        f"the {kind['kind']} kind was measured with no entries at all, which is "
                        "what a whole kind being neutralised looks like",
                    )
                    self.assertGreater(
                        kind["load_bearing"],
                        0,
                        f"no {kind['kind']} entry decides a row, so that kind of derivation "
                        "is absent or bypassed",
                    )

    def test_the_replay_oracle_has_the_negative_control_its_comment_names(self) -> None:
        """The control that did not exist, and the claim that named it.

        The evaluator's header said its replay path consults the accepted-message
        set "which the replay negative control exercises". No such control
        existed anywhere in the candidate - a reviewer grepped for it and found
        only the prose. That is the exact shape of evidence the comparator's own
        header condemns, so the control is written rather than the claim
        softened.

        Its negative half presents each resubmission with NO original before it
        and requires ACCEPTANCE, which an oracle that assumed rather than
        consulted cannot produce. Its positive half presents the same
        resubmission after its byte-identical original and requires the
        rejection, without which an oracle that accepted everything would pass
        the negative half perfectly.
        """
        measured = self._measured("PATHS_JSON")
        control = measured["replay_control"]

        # Vacuity: a corpus with no resubmission makes both halves empty.
        self.assertEqual(43, control["resubmissions"])
        self.assertEqual(
            control["resubmissions"],
            control["accepted_with_no_original"],
            "a resubmission was rejected although its original was never accepted, so the "
            "replay oracle assumes rather than consults",
        )
        self.assertEqual(
            control["resubmissions"], control["rejected_after_their_original"]
        )
        self.assertEqual(0, control["without_a_byte_identical_original"])
        # The same 43, reached two independent ways: the corpus publishes 43
        # rows whose reference layer is STATEFUL, and the accepted-message
        # entries that decide a row number 43. Neither figure is written down
        # twice; they are compared.
        sweeps = self._measured("SWEEPS_JSON")
        stateful = next(
            row for row in sweeps["benign_reach"] if row["layer"] == "STATEFUL"
        )
        self.assertEqual(control["resubmissions"], stateful["cases"])
        self.assertEqual(
            control["resubmissions"],
            len(
                next(
                    row
                    for row in measured["paths"]
                    if row["path"] == "ACCEPTED_MESSAGE_SET"
                )["load_bearing"]
            ),
        )


# The evaluator file set, pinned exactly. A glob alone would let a file be
# deleted and every assertion below would still pass over what remained, so the
# set is a literal that grows deliberately in the same commit that adds a file.
EVALUATOR_FILES = frozenset(
    {
        "contract-invariants.mjs",
        "evaluator.mjs",
        "jcs.mjs",
        "schema.mjs",
        "semantic-predicates.mjs",
        "violation-codes.mjs",
    }
)
COMPARATOR_FILE = f"{LAB}/oracle/comparator/comparator.mjs"


class G2EvaluatorBoundaryTests(unittest.TestCase):
    """The evaluator/comparator separation, asserted over the shipped bytes.

    Outcome 1 withdraws case identity from the evaluator rather than testing for
    its absence, and the comparator is the only file set that sees the
    reference. Until this class existed, the comparator carried a comment
    saying a regression asserted that separation and no such regression was
    written. Every name searched for below is DERIVED from the committed
    corpus, so it cannot drift behind the data the way a hand-written list
    would.
    """

    @classmethod
    def setUpClass(cls) -> None:
        vectors = json.loads((REPOSITORY_ROOT / VECTORS_PATH).read_text(encoding="utf-8"))
        outcome_names: set[str] = set()
        case_ids: set[str] = set()
        rule_ids: set[str] = set()
        digests: set[str] = set()
        for row in vectors["vectors"]:
            for item in row.get("cases") or []:
                for name, value in item.items():
                    if name.startswith("expected_") or name.startswith("observed_"):
                        outcome_names.add(name)
                    if isinstance(value, str) and len(value) == 64:
                        if all(character in "0123456789abcdef" for character in value):
                            digests.add(value)
                case_ids.add(item["case_id"])
                if item.get("semantic_rule_id"):
                    rule_ids.add(item["semantic_rule_id"])
        cls.outcome_names = outcome_names
        cls.case_ids = case_ids
        cls.rule_ids = rule_ids
        cls.digests = digests
        evaluator_directory = REPOSITORY_ROOT / LAB / "oracle" / "evaluator"
        cls.evaluator_present = {path.name for path in evaluator_directory.glob("*.mjs")}
        cls.evaluator_text = "\n".join(
            (evaluator_directory / name).read_text(encoding="utf-8")
            for name in sorted(cls.evaluator_present)
        )
        cls.comparator_text = (REPOSITORY_ROOT / COMPARATOR_FILE).read_text(encoding="utf-8")

    def test_the_evaluator_file_set_is_exactly_the_files_this_test_searches(self) -> None:
        """Without this, deleting a file would narrow the search silently."""
        self.assertEqual(EVALUATOR_FILES, self.evaluator_present)
        self.assertGreater(len(self.evaluator_text), 10_000, "the evaluator file set is empty")

    def test_the_corpus_publishes_the_names_this_class_searches_for(self) -> None:
        """A search for nothing finds nothing and proves nothing."""
        self.assertGreaterEqual(len(self.outcome_names), 8)
        self.assertGreater(len(self.case_ids), 3000)
        self.assertGreater(len(self.rule_ids), 100)
        self.assertGreater(len(self.digests), 3000)

    def test_no_outcome_member_name_occurs_in_the_evaluator_file_set(self) -> None:
        """The comparison target must never reach the thing being compared."""
        leaked = sorted(name for name in self.outcome_names if name in self.evaluator_text)
        self.assertEqual([], leaked, "an outcome member name reached the evaluator file set")

    def test_the_comparator_reads_the_expected_tuple_it_judges_against(self) -> None:
        """The positive half: the names are real and are used on the other side.

        Without it, the assertion above would still pass if the published
        outcome members were renamed to something no file mentions at all.
        """
        expected_names = sorted(
            name for name in self.outcome_names if name.startswith("expected_")
        )
        self.assertEqual(4, len(expected_names))
        for name in expected_names:
            with self.subTest(member=name):
                self.assertIn(name, self.comparator_text)

    def test_no_case_identity_occurs_in_the_evaluator_file_set(self) -> None:
        """Any stable identity of a case is a complete answer key.

        The corpus is generated deterministically from a per-case
        specification, so a case id, a rule id or a fixture digest in the
        evaluator would be enough to reproduce the reference without reading a
        byte of the fixture. Error-code and rejection-detail constants are NOT
        searched for: an honest evaluator has to emit the codes it derives, so
        their presence proves nothing either way.
        """
        for label, names in (
            ("case id", self.case_ids),
            ("semantic rule id", self.rule_ids),
            ("fixture digest", self.digests),
        ):
            with self.subTest(identity=label):
                leaked = sorted(name for name in names if name in self.evaluator_text)
                self.assertEqual(
                    [], leaked[:5], f"a {label} reached the evaluator file set"
                )


class G2LabSourceBytesTests(unittest.TestCase):
    """The lab's own source is text, and every tool that reads it can say so.

    `sweeps.mjs` carried a raw NUL byte, used as a separator inside a template
    literal. The runtime behaviour was correct and the harm was to every reader:
    grep classifies a file containing a NUL as binary and skips it, so a search
    for a name declared in that file returned NOTHING rather than reporting that
    it had refused to look. Two of the exported constants a reviewer needed to
    find lived in exactly that file. The separator is now written as an escape.
    """

    def _lab_sources(self) -> list[Path]:
        root = REPOSITORY_ROOT / LAB
        return sorted(
            path
            for path in root.rglob("*")
            if path.is_file() and path.suffix in {".mjs", ".json", ".js"}
        )

    def test_the_search_this_test_performs_has_something_to_search(self) -> None:
        """A walk over nothing finds no NUL byte and proves nothing."""
        sources = self._lab_sources()
        self.assertGreater(len(sources), 40, "the lab source walk found almost nothing")
        self.assertTrue(
            any(path.name == "sweeps.mjs" for path in sources),
            "the walk does not reach the file this regression exists for",
        )

    def test_no_lab_source_file_carries_a_nul_byte(self) -> None:
        offending = [
            str(path.relative_to(REPOSITORY_ROOT))
            for path in self._lab_sources()
            if b"\x00" in path.read_bytes()
        ]
        self.assertEqual(
            [],
            offending,
            "a lab source file carries a raw NUL byte, so every grep over it is "
            "silently skipped and a search for a name it declares returns nothing",
        )


class G2ContainerWiringTests(unittest.TestCase):
    """The lab is reachable headlessly through the B10 interface."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.entrypoint = (REPOSITORY_ROOT / ENTRYPOINT_PATH).read_text(encoding="utf-8")

    def test_the_execution_environment_is_derived_and_not_assertable(self) -> None:
        """A lane a caller can claim is not a lane that was observed.

        The result carried the literal ``execution_environment: 'HOST'``, so
        every result the B10 lane emitted asserted it had run on the host and
        the schema's ``B10_CONTAINER`` was a value nothing could produce. The
        replacement must not simply move that literal into a flag: it is
        derived from the module's own on-disk location and that location's
        writability, and this asserts over the SHIPPED BYTES that neither
        ``process.env`` nor ``process.argv`` is reachable from the module that
        decides it. Those are the two channels through which an invocation
        could otherwise name its own environment.
        """
        module = (REPOSITORY_ROOT / ENVIRONMENT_MODULE_PATH).read_text(encoding="utf-8")
        self.assertGreater(len(module), 1_000, "the environment module is empty")
        # The subject is the CODE, not the prose. The module's own comment names
        # both channels in order to say it does not read them, and a scan that
        # cannot tell those apart would report its own explanation forever -
        # the same self-reference the scenario runner avoids by holding itself
        # to an import allowlist instead of scanning itself.
        code = re.sub(r"/\*.*?\*/", "", module, flags=re.S)
        code = "\n".join(re.sub(r"//.*$", "", row) for row in code.splitlines())
        self.assertGreater(
            len(code), 500, "stripping comments left nothing to scan"
        )
        for channel in ("process.env", "process.argv"):
            with self.subTest(channel=channel):
                self.assertNotIn(
                    channel,
                    code,
                    "the execution environment is readable from something a caller "
                    "supplies, so a host run could name itself the container",
                )
        # It must actually read its own location, or it is deriving nothing.
        self.assertIn("import.meta.url", code)

    def test_the_workspace_mount_constant_matches_the_lane_it_names(self) -> None:
        """The constant is traceable to the two files that establish it.

        ``/workspace`` is not a convention this lab may choose: run-target.sh
        binds the repository there READ-ONLY, and the entrypoint invokes the
        runners from there. Both facts are what the derivation rests on, so a
        drift in either must fail here rather than silently turn the container
        branch into dead code. run-target.sh is out of this task's declared
        scope and is only read.
        """
        module = (REPOSITORY_ROOT / ENVIRONMENT_MODULE_PATH).read_text(encoding="utf-8")
        run_target = (REPOSITORY_ROOT / RUN_TARGET_PATH).read_text(encoding="utf-8")
        self.assertIn("export const B10_WORKSPACE_MOUNT = '/workspace';", module)
        self.assertIn("dst=/workspace,readonly", run_target)
        self.assertIn("local lab=/workspace/packages/testkit/onboarding", self.entrypoint)

    def test_a_host_run_records_the_host_and_the_container_stays_reachable(
        self,
    ) -> None:
        """The derivation is exercised on the lane this test runs on.

        This is the host lane, so the derived value must be HOST - and it must
        be derived rather than defaulted, which the four-way classifier control
        inside the runner establishes and this reads back. The container branch
        is NOT verified here and this test does not pretend it is; what it does
        assert is that ``B10_CONTAINER`` remains a value the committed result
        schema declares, so the branch stays reachable rather than becoming
        dead.
        """
        completed = _run_lab(f"{LAB}/oracle/result/run-result.mjs")
        self.assertEqual(0, completed.returncode, completed.stdout[-3000:])
        self.assertIn("RESULT OK", completed.stdout)
        stdout = completed.stdout
        self.assertIn("execution environment derived from the lane: HOST", stdout)
        self.assertIn("classifier controls disagreeing (must be 0): 0", stdout)
        schema = json.loads(
            (REPOSITORY_ROOT / RESULT_SCHEMA_PATH).read_text(encoding="utf-8")
        )
        self.assertEqual(
            ["B10_CONTAINER", "HOST"],
            sorted(schema["properties"]["execution_environment"]["enum"]),
        )

    def test_the_digest_bound_scenario_waits_for_the_container_and_not_forever(
        self,
    ) -> None:
        """Its precondition is derived, so the input can actually arrive.

        The scenario named "an invocation of the lab inside the B10 image" as
        its missing input while declaring the constant
        NOT_SATISFIED_AT_THIS_GATE, so it stayed undecided inside exactly that
        environment and no run could record that the input had arrived. On this
        lane it must still be NOT_EXECUTABLE with the input named - never a
        pass - and the state it carries must be the derived one.
        """
        scenario = json.loads(
            (REPOSITORY_ROOT / DIGEST_BOUND_SCENARIO_PATH).read_text(encoding="utf-8")
        )
        precondition = scenario["execution_precondition"]
        self.assertEqual("SATISFIED_ONLY_IN_THE_B10_CONTAINER", precondition["state"])
        self.assertNotEqual("NONE", precondition["missing_input"])
        completed = _run_lab(f"{LAB}/scenarios/run-scenarios.mjs")
        self.assertEqual(0, completed.returncode, completed.stdout[-3000:])
        self.assertIn("SCENARIOS OK", completed.stdout)
        stdout = completed.stdout
        self.assertIn("execution environment derived from the lane: HOST", stdout)
        self.assertIn("scenario execution: 3 executed, 1 not executable", stdout)

    def test_the_entrypoint_runs_the_lab_on_an_existing_target(self) -> None:
        """run-target.sh pins a closed target set and is not in scope here."""
        self.assertIn("run_semantic_lab()", self.entrypoint)
        targets = [
            row.strip()
            for row in self.entrypoint.splitlines()
            if row.strip() == "run_semantic_lab"
        ]
        self.assertGreaterEqual(
            len(targets), 2, "the lab must run under contract-test and under verify"
        )
        declared = next(
            row for row in self.entrypoint.splitlines() if "required_targets=" in row
        )
        for target in ("contract-test", "verify"):
            self.assertIn(target, declared, "the lab attached to a target that does not exist")

    def test_every_lab_runner_the_entrypoint_names_exists(self) -> None:
        named = [
            row.split('"$lab/')[1].split('"')[0]
            for row in self.entrypoint.splitlines()
            if 'node "$lab/' in row
        ]
        self.assertEqual(4, len(named), "the entrypoint should invoke all four lab runners")
        for relative in named:
            with self.subTest(runner=relative):
                self.assertTrue(
                    (REPOSITORY_ROOT / LAB / relative).is_file(),
                    f"the entrypoint invokes {relative}, which does not exist",
                )

    def test_the_lock_digest_line_survives_verbatim(self) -> None:
        """scripts/build/verify_lock.py requires this exact line."""
        self.assertIn(
            'readonly expected_lock_sha256="'
            'bf732f380b163a9e5ab2de8c89fe0ff154cf5abeccf0712c5757b20741b430c8"',
            self.entrypoint,
        )

    def test_the_entrypoint_does_not_copy_packages_into_its_work_root(self) -> None:
        """The lab reads the read-only mount; copying costs ~65 MB per run."""
        copied = [
            row.strip()
            for row in self.entrypoint.splitlines()
            if row.strip().startswith("cp ") or row.strip().startswith("cp -R ")
        ]
        for row in copied:
            with self.subTest(line=row):
                self.assertNotIn("/workspace/packages", row)


class G2CapacityAndPersonaTraceTests(unittest.TestCase):
    """BGOW-001.158. The canon-versus-artifact trace and its refusals.

    Two obligations meet here. The first is the automated smoke over this
    task's own outputs: both artifacts validate against their schemas, the
    committed persona digest re-derives, and every scenario manifest pins that
    same value. The second is that the refusals are causal rather than
    asserted, so each mismatch is driven out of process against the exported
    oracle with a mutated copy held in memory, and the oracle has to produce a
    finding for it. Nothing here writes into the repository.

    The digest is re-derived with the repository's Python canonicalizer, not
    with the lab's JavaScript one, so agreement is between two implementations
    rather than one implementation with itself.
    """

    FIXTURES = f"{LAB}/fixtures"
    PERSONAS_PATH = f"{FIXTURES}/onboarding-personas-v1.json"
    CAPACITY_PATH = f"{FIXTURES}/onboarding-capacity-model-v1.json"
    ORACLE_PATH = f"{LAB}/oracle/sweeps/load-bearing.mjs"
    TRACE_MARKER = "CAPACITY AND PERSONA TRACE OK"

    @classmethod
    def setUpClass(cls) -> None:
        cls.personas = json.loads(
            (REPOSITORY_ROOT / cls.PERSONAS_PATH).read_text(encoding="utf-8")
        )
        cls.capacity = json.loads(
            (REPOSITORY_ROOT / cls.CAPACITY_PATH).read_text(encoding="utf-8")
        )

    def _drive_oracle(self, script: str) -> list:
        """Run one expression against the exported oracle and return its findings."""
        completed = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=REPOSITORY_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            0,
            completed.returncode,
            f"the oracle probe exited {completed.returncode}\n{completed.stderr[-2000:]}",
        )
        return json.loads(completed.stdout.strip().splitlines()[-1])

    def _probe(self, mutation: str) -> list:
        return self._drive_oracle(
            "import { readFileSync } from 'node:fs';\n"
            f"import {{ auditCapacityModel, readCanonicalCapacityTargets, "
            f"CANONICAL_PROFILE_PATH, OPERATIONS_PROFILE_PATH }} "
            f"from './{self.ORACLE_PATH}';\n"
            "let profileText = readFileSync(CANONICAL_PROFILE_PATH, 'utf-8');\n"
            "const operationsText = readFileSync(OPERATIONS_PROFILE_PATH, 'utf-8');\n"
            f"let model = JSON.parse(readFileSync('{self.CAPACITY_PATH}', 'utf-8'));\n"
            f"let personas = JSON.parse(readFileSync('{self.PERSONAS_PATH}', 'utf-8'));\n"
            f"{mutation}\n"
            "const canonical = readCanonicalCapacityTargets(profileText, operationsText);\n"
            "console.log(JSON.stringify("
            "auditCapacityModel({ canonical, model, personas })));\n"
        )

    def test_the_committed_artifacts_are_canonical_and_agree_with_every_pin(self) -> None:
        for relative in (self.PERSONAS_PATH, self.CAPACITY_PATH):
            with self.subTest(artifact=relative):
                raw = (REPOSITORY_ROOT / relative).read_bytes()
                self.assertEqual(
                    foundation._jcs(json.loads(raw.decode("utf-8"))),
                    raw,
                    f"{relative} is not exact RFC 8785 JCS bytes",
                )
        digest = hashlib.sha256(foundation._jcs(self.personas)).hexdigest()
        manifests = sorted(
            (REPOSITORY_ROOT / LAB / "scenarios").glob("*.scenario.json")
        )
        self.assertGreater(len(manifests), 0, "no scenario manifest was found")
        for manifest in manifests:
            with self.subTest(manifest=manifest.name):
                pinned = json.loads(manifest.read_text(encoding="utf-8"))
                self.assertEqual(
                    digest,
                    pinned["synthetic_environment"]["fixture_set_sha256"],
                    f"{manifest.name} pins a persona digest Python does not re-derive",
                )

    def test_the_unmutated_oracle_reports_no_finding(self) -> None:
        """The control. Without it neither a finding nor its absence proves anything."""
        self.assertEqual([], self._probe(""))

    def test_a_changed_canonical_capacity_value_is_refused(self) -> None:
        self.assertNotEqual(
            [],
            self._probe(
                "profileText = profileText.replace("
                "/\\n  capacity_wallet_units: [0-9]+\\n/, "
                "'\\n  capacity_wallet_units: 12345\\n');"
            ),
        )

    def test_a_changed_canonical_persona_count_is_refused(self) -> None:
        self.assertNotEqual(
            [],
            self._probe(
                "profileText = profileText.replace("
                "/\\n  personas: [0-9]+\\n/, '\\n  personas: 7\\n');"
            ),
        )

    def test_a_changed_capacity_artifact_value_is_refused(self) -> None:
        self.assertNotEqual(
            [],
            self._probe(
                "model.targets.find((t) => t.target_id === 'PUBLIC_SERVICE_BURST').value += 1;"
            ),
        )

    def test_an_artifact_that_re_points_its_canonical_source_is_refused(self) -> None:
        self.assertNotEqual(
            [],
            self._probe(
                "model.targets.find((t) => t.target_id === 'WALLET_UNIT_CAPACITY')"
                ".canonical_source.path = 'docs/delivery/operations.md';"
            ),
        )

    def test_a_broken_declared_identity_is_refused(self) -> None:
        self.assertNotEqual(
            [], self._probe("model.relationships[0].right_multiplier += 1;")
        )

    def test_a_dropped_non_claim_statement_is_refused(self) -> None:
        self.assertNotEqual(
            [],
            self._probe(
                "model.measurement_status = 'NO_LOAD_DRIVE_EXECUTED_NO_ACHIEVED_LOAD_CLAIMED_X';"
            ),
        )

    def test_a_persona_set_that_differs_from_canon_is_refused(self) -> None:
        self.assertNotEqual(
            [], self._probe("personas.personas = personas.personas.slice(0, -1);")
        )

    def test_a_duplicated_synthetic_identifier_is_refused(self) -> None:
        self.assertNotEqual(
            [],
            self._probe(
                "personas.personas[1].synthetic_identifier = "
                "personas.personas[0].synthetic_identifier;"
            ),
        )

    def test_an_unreserved_synthetic_identifier_is_refused(self) -> None:
        self.assertNotEqual(
            [],
            self._probe("personas.personas[0].synthetic_identifier = 'REAL-000001';"),
        )

    def test_the_runner_emits_the_human_inspectable_artifact_trace(self) -> None:
        """The trace AC#7's human reads, and the reviewer repeats.

        It is asserted as content rather than as a marker: a trace that printed
        the marker and nothing a human could compare would satisfy a marker
        check and discharge nothing.
        """
        completed = _run_lab(f"{LAB}/scenarios/run-scenarios.mjs")
        self.assertEqual(
            0,
            completed.returncode,
            f"the scenario runner exited {completed.returncode}\n{completed.stdout[-4000:]}",
        )
        stdout = completed.stdout
        self.assertIn(self.TRACE_MARKER, stdout)
        block = stdout.split("artifact trace (BGOW-001.158)")[-1].split(self.TRACE_MARKER)[0]
        for label in (
            "functional personas",
            "wallet unit capacity",
            "concurrent active sessions",
            "public service burst",
            "canonical sources read",
            "declared identities re-derived",
            "declared assumptions",
            "claim class",
            "measurement status",
            "persona fixture digest",
            "capacity model digest",
            "changed canonical value refused",
            "changed artifact value refused",
            "changed persona count refused",
        ):
            with self.subTest(label=label):
                self.assertIn(label, block, f"the artifact trace omits {label}")
        for refusal in (
            "changed canonical value refused : true",
            "changed artifact value refused  : true",
            "changed persona count refused   : true",
        ):
            with self.subTest(refusal=refusal):
                self.assertIn(refusal, block)
        self.assertIn(
            "ISOLATED_TEST_TARGET_NOT_A_SERVICE_LEVEL_OBJECTIVE",
            block,
            "the trace does not carry the isolated-test-target statement",
        )
        self.assertIn(
            "NO_LOAD_DRIVE_EXECUTED_NO_ACHIEVED_LOAD_CLAIMED",
            block,
            "the trace does not carry the no-achieved-load statement",
        )
        for row in re.findall(r"^ {2}\S.*: canon (\d+) \| model (\d+)", block, re.M):
            self.assertEqual(row[0], row[1], f"the trace shows canon and model disagreeing: {row}")

    def test_no_load_driver_reaches_the_capacity_model_path(self) -> None:
        """AC#4's other half: nothing here can become a load drive.

        Two separate arguments, because the executable and the data need
        different ones. On the executable path a load driver would have to
        schedule, time or spawn, so those tokens are forbidden outright. In the
        data a measurement would have to be a MEMBER, and the schema closes
        every object and enumerates every member it admits, so the argument is
        that no such member is representable rather than that none is present
        today. A prose token scan would have been neither: the statement AC#7
        requires the model to carry is precisely a sentence about achieved load
        not being claimed.
        """
        oracle = (REPOSITORY_ROOT / self.ORACLE_PATH).read_text(encoding="utf-8")
        for token in (
            "setInterval",
            "setTimeout",
            "performance.now",
            "process.hrtime",
            "Date.now",
            "worker_threads",
            "child_process",
        ):
            with self.subTest(token=token):
                self.assertNotIn(
                    token, oracle, f"{self.ORACLE_PATH} carries the load-driver token {token}"
                )

        schema = json.loads(
            (
                REPOSITORY_ROOT / f"{self.FIXTURES}/onboarding-capacity-model-v1.schema.json"
            ).read_text(encoding="utf-8")
        )

        def declared(node: dict, into: set) -> None:
            if node.get("type") == "object":
                self.assertIs(
                    node.get("additionalProperties"),
                    False,
                    "an object in the capacity schema is open",
                )
                into.update(node.get("properties", {}))
            for child in node.get("properties", {}).values():
                declared(child, into)
            if "items" in node:
                declared(node["items"], into)

        admitted: set = set()
        declared(schema, admitted)

        def members(value, into: set) -> None:
            if isinstance(value, dict):
                into.update(value)
                for child in value.values():
                    members(child, into)
            elif isinstance(value, list):
                for child in value:
                    members(child, into)

        present: set = set()
        members(self.capacity, present)
        self.assertLessEqual(
            present,
            admitted,
            "the capacity model carries a member its closed schema does not declare",
        )
        self.assertEqual(
            "NO_LOAD_DRIVE_EXECUTED_NO_ACHIEVED_LOAD_CLAIMED",
            self.capacity["measurement_status"],
            "the capacity model stopped stating that no load drive was executed",
        )
        self.assertEqual(
            "ISOLATED_TEST_TARGET_NOT_A_SERVICE_LEVEL_OBJECTIVE",
            self.capacity["claim_class"],
            "the capacity model stopped stating that its figures are isolated test targets",
        )


if __name__ == "__main__":
    unittest.main()
