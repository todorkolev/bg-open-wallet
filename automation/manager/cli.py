#!/usr/bin/env python3
"""Fail-closed CLI for the activation-locked operational manager core."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from automation.manager.core import (
    ReconciliationError,
    reconcile_committed_run,
    recover_from_remote,
)
from automation.manager.facts import FactCompositionError, compose_committed_facts
from automation.manager.repository import RepositoryError
from automation.manager.state import (
    StateTransitionError,
    attempt_locked_write,
    build_proposal,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="swarm-manager")
    subparsers = parser.add_subparsers(dest="command", required=True)

    compose = subparsers.add_parser(
        "compose", help="compose exact committed facts without accepting caller facts"
    )
    _common_run(compose, allow_commit=True)

    reconcile = subparsers.add_parser(
        "reconcile", help="replay exact committed state and recovery actions"
    )
    _common_run(reconcile, allow_commit=True)

    step = subparsers.add_parser(
        "step", help="evaluate a same-state proposal through the locked write boundary"
    )
    _common_run(step, allow_commit=False)

    recover = subparsers.add_parser(
        "recover", help="simulate reconciliation from an exact local-bare branch ref"
    )
    _common_run(recover, allow_commit=False)
    recover.add_argument("--remote", default="origin")
    recover.add_argument("--campaign-branch", required=True)
    return parser


def _common_run(parser: argparse.ArgumentParser, *, allow_commit: bool) -> None:
    parser.add_argument("run_id")
    parser.add_argument("--repo", default=".")
    if allow_commit:
        parser.add_argument("--commit", default="HEAD")


def _emit(value: object, *, stream: Any | None = None) -> None:
    destination = sys.stdout if stream is None else stream
    print(
        json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ),
        file=destination,
    )


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    repo = Path(args.repo)
    try:
        if args.command == "compose":
            report = compose_committed_facts(repo, args.run_id, commit=args.commit)
            _emit(report)
            return (
                0
                if report.get("canonical_state_permitted") is True
                and report.get("operational_reconciliation_permitted") is True
                else 1
            )
        if args.command == "reconcile":
            report = reconcile_committed_run(
                repo, args.run_id, commit=args.commit
            )
            _emit(report)
            return 0 if report.get("status") == "RECONCILED" else 1
        if args.command == "step":
            composition = compose_committed_facts(repo, args.run_id, commit="HEAD")
            proposal = build_proposal(composition, composition["state"])
            report = attempt_locked_write(repo=repo, proposal=proposal)
            _emit(report)
            # BLOCKED is the only honest R0 result and remains non-success.
            return 1
        if args.command == "recover":
            report = recover_from_remote(
                repo,
                args.run_id,
                remote=args.remote,
                campaign_branch=args.campaign_branch,
            )
            _emit(report)
            return 0 if report.get("status") == "RECONCILED" else 1
        raise AssertionError(f"unhandled command: {args.command}")
    except (
        FactCompositionError,
        ReconciliationError,
        RepositoryError,
        StateTransitionError,
    ) as exc:
        _emit(
            {
                "schema_version": 1,
                "kind": "manager-command-error",
                "status": "BLOCKED",
                "command": args.command,
                "error": str(exc),
                "state_mutation_authorized": False,
                "writes_performed": False,
            },
            stream=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
