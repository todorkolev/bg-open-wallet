"""Command-line entry point for the BGOW-001.44 offline finalization gate."""

from __future__ import annotations

import argparse

from scripts.release import finalization


def evaluate() -> tuple[str, ...]:
    finalization.validate_offline_material()
    rows = finalization.unresolved_rows()
    if not rows:
        raise RuntimeError("the sealed workspace unexpectedly resolved every external oracle")
    return tuple(row.oracle for row in rows)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--claim-freeze", action="store_true")
    arguments = parser.parse_args()
    if arguments.claim_freeze:
        finalization.assert_candidate_freeze()
    rows = evaluate()
    print(f"SYNTHETIC_FINALIZATION_UNRESOLVED_ENFORCED:{len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
