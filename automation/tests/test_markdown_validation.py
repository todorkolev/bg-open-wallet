#!/usr/bin/env python3
"""Focused tests for the automation-scoped Markdown validator."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/validators"))

import check_markdown as checker  # noqa: E402


class MarkdownValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        (self.root / "automation").mkdir()
        (self.root / "backlog").mkdir()
        (self.root / "AGENTS.md").write_text(
            "# Agents\n\n[Guide](automation/guide.md#guide)\n",
            encoding="utf-8",
        )
        (self.root / "CLAUDE.md").write_text("# Claude\n", encoding="utf-8")
        (self.root / "automation/guide.md").write_text(
            "# Guide\n\n## Repeated\n\n## Repeated\n\n"
            "| Name | Value |\n|---|---:|\n| code | `a|b` |\n",
            encoding="utf-8",
        )
        (self.root / "backlog/README.md").write_text(
            "# Backlog\n\n[Agents](../AGENTS.md#agents)\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_valid_owned_markdown(self) -> None:
        self.assertEqual(checker.validate_repository(self.root), [])

    def test_reports_missing_target_and_owned_anchor(self) -> None:
        (self.root / "automation/guide.md").write_text(
            "# Guide\n\n[Missing](absent.md)\n[Bad anchor](#absent)\n",
            encoding="utf-8",
        )
        errors = checker.validate_repository(self.root)
        self.assertTrue(any("missing link target: absent.md" in item for item in errors))
        self.assertTrue(any("missing anchor #absent" in item for item in errors))

    def test_reports_unclosed_fence_and_malformed_table(self) -> None:
        (self.root / "automation/guide.md").write_text(
            "# Guide\n\n| A | B |\n|---|---|\n| one | two | three |\n\n```text\nopen\n",
            encoding="utf-8",
        )
        errors = checker.validate_repository(self.root)
        self.assertTrue(any("unclosed code fence" in item for item in errors))
        self.assertTrue(any("has 3 cells; expected 2" in item for item in errors))

    def test_reports_utf8_newline_and_trailing_whitespace(self) -> None:
        (self.root / "automation/guide.md").write_bytes(
            b"# Guide\n\ntrailing \ninvalid: \xff"
        )
        errors = checker.validate_repository(self.root)
        self.assertTrue(any("invalid UTF-8" in item for item in errors))
        self.assertTrue(any("missing final newline" in item for item in errors))

        (self.root / "automation/guide.md").write_text(
            "# Guide\n\ntrailing \n", encoding="utf-8"
        )
        errors = checker.validate_repository(self.root)
        self.assertTrue(any("disallowed trailing whitespace" in item for item in errors))

    def test_ignores_structure_inside_fences(self) -> None:
        (self.root / "automation/guide.md").write_text(
            "# Guide\n\n```markdown\n[Missing](absent.md)\n"
            "| A | B |\n|---|---|\n| only-one |\n```\n",
            encoding="utf-8",
        )
        self.assertEqual(checker.validate_repository(self.root), [])

    def test_does_not_read_anchors_from_another_package(self) -> None:
        (self.root / "docs").mkdir()
        (self.root / "docs/system.md").write_bytes(b"not UTF-8: \xff")
        (self.root / "automation/guide.md").write_text(
            "# Guide\n\n[System](../docs/system.md#opaque-anchor)\n",
            encoding="utf-8",
        )
        self.assertEqual(checker.validate_repository(self.root), [])

    def test_ignores_installed_node_modules(self) -> None:
        dependency = self.root / "automation/node_modules/example"
        dependency.mkdir(parents=True)
        (dependency / "README.md").write_text("[Missing](absent.md)", encoding="utf-8")
        self.assertEqual(checker.validate_repository(self.root), [])

    def test_rejects_link_that_escapes_repository(self) -> None:
        (self.root / "automation/guide.md").write_text(
            "# Guide\n\n[Outside](../../outside.md)\n",
            encoding="utf-8",
        )
        errors = checker.validate_repository(self.root)
        self.assertTrue(any("link escapes repository" in item for item in errors))


if __name__ == "__main__":
    unittest.main()
