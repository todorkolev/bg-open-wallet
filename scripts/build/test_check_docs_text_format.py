#!/usr/bin/env python3

from __future__ import annotations

import importlib.util
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LOADER = SourceFileLoader("check_docs", str(ROOT / "scripts/check-docs"))
SPEC = importlib.util.spec_from_loader("check_docs", LOADER)
assert SPEC and SPEC.loader
check_docs = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(check_docs)


class AuthoredTextFormatTest(unittest.TestCase):
    def validate(self, relative: str, content: bytes) -> list[str]:
        errors: list[str] = []
        check_docs.validate_authored_text_bytes(Path(relative), content, errors)
        return errors

    def test_ordinary_text_without_final_lf_rejects(self) -> None:
        self.assertEqual(
            self.validate("scripts/build/example.txt", b"ordinary text"),
            ["scripts/build/example.txt: missing final newline"],
        )

    def test_canonical_jcs_without_final_lf_passes(self) -> None:
        self.assertEqual(
            self.validate(
                "scripts/build/mobile-static-assessment/example.jcs.json", b"{}"
            ),
            [],
        )
        self.assertEqual(
            self.validate("scripts/build/toolchains.lock.json", b"{}"),
            [],
        )

    def test_canonical_jcs_with_final_lf_rejects(self) -> None:
        self.assertEqual(
            self.validate(
                "scripts/build/mobile-static-assessment/example.jcs.json",
                b"{}\n",
            ),
            [
                "scripts/build/mobile-static-assessment/example.jcs.json: "
                "exact RFC8785 JCS must not have a trailing newline"
            ],
        )
        self.assertEqual(
            self.validate("scripts/build/toolchains.lock.json", b"{}\n"),
            [
                "scripts/build/toolchains.lock.json: "
                "exact RFC8785 JCS must not have a trailing newline"
            ],
        )


if __name__ == "__main__":
    unittest.main()
