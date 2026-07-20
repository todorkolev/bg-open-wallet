#!/usr/bin/env python3
"""Validate Markdown owned by the automation/backlog boundary.

The checker intentionally knows nothing about the semantic layout of ``docs/``
or ``baseline/``.  It validates links and anchors between Markdown files in its
own scope, while links to other repository packages are checked only for target
existence.
"""

from __future__ import annotations

import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)|!\[[^\]]*\]\(([^)]+)\)")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})\s+(.+?)\s*#*\s*$", re.MULTILINE)
EXPLICIT_ANCHOR_RE = re.compile(r'<a\s+(?:name|id)=["\']([^"\']+)["\']')
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
REMOTE_SCHEMES = {"data", "http", "https", "mailto", "tel"}


def markdown_files(root: Path = ROOT) -> list[Path]:
    """Return the complete Markdown surface owned by automation and backlog."""

    files = [root / "AGENTS.md", root / "CLAUDE.md"]
    for directory in (root / "automation", root / "backlog"):
        if directory.is_dir():
            files.extend(
                path
                for path in directory.rglob("*.md")
                if "node_modules" not in path.parts
            )
    return sorted({path for path in files if path.is_file()})


def display_path(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def read_markdown(path: Path, root: Path, errors: list[str]) -> str | None:
    """Decode one Markdown file and apply byte/line-level format checks."""

    relative = display_path(path, root)
    try:
        content = path.read_bytes()
    except OSError as error:
        errors.append(f"{relative}: cannot read Markdown: {error}")
        return None

    if b"\x00" in content:
        errors.append(f"{relative}: NUL byte in Markdown")
    if content and not content.endswith(b"\n"):
        errors.append(f"{relative}: missing final newline")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as error:
        errors.append(
            f"{relative}: invalid UTF-8 at byte {error.start}"
        )
        return None

    for number, line in enumerate(text.splitlines(), 1):
        match = re.search(r"[ \t]+$", line)
        if match and match.group(0) != "  ":
            errors.append(f"{relative}:{number}: disallowed trailing whitespace")
    return text


def strip_fenced_blocks(text: str) -> str:
    """Replace fenced block content with blank lines for structural scans."""

    output: list[str] = []
    marker: str | None = None
    minimum_length = 0
    for line in text.splitlines():
        match = FENCE_RE.match(line)
        if marker is None:
            if match:
                run = match.group(1)
                marker = run[0]
                minimum_length = len(run)
                output.append("")
            else:
                output.append(line)
            continue

        if match:
            run = match.group(1)
            suffix = match.group(2)
            if run[0] == marker and len(run) >= minimum_length and not suffix.strip():
                marker = None
                minimum_length = 0
        output.append("")
    return "\n".join(output)


def github_slug(value: str) -> str:
    """Approximate GitHub's stable heading-slug behavior used by this repo."""

    value = re.sub(r"<[^>]+>", "", value)
    value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
    value = value.strip().lower().replace(" ", "-")
    return "".join(
        character
        for character in value
        if character in "-_"
        or character.isalnum()
        or unicodedata.category(character).startswith("L")
    )


def anchors(text: str) -> set[str]:
    """Return generated heading anchors and explicit HTML anchors."""

    visible = strip_fenced_blocks(text)
    counts: Counter[str] = Counter()
    result: set[str] = set()
    for match in HEADING_RE.finditer(visible):
        base = github_slug(match.group(2))
        index = counts[base]
        counts[base] += 1
        result.add(base if index == 0 else f"{base}-{index}")
    result.update(anchor.lower() for anchor in EXPLICIT_ANCHOR_RE.findall(visible))
    return result


def validate_fences(path: Path, text: str, root: Path, errors: list[str]) -> None:
    marker: str | None = None
    minimum_length = 0
    open_line = 0
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE_RE.match(line)
        if not match:
            continue
        run = match.group(1)
        suffix = match.group(2)
        if marker is None:
            marker = run[0]
            minimum_length = len(run)
            open_line = number
        elif run[0] == marker and len(run) >= minimum_length and not suffix.strip():
            marker = None
            minimum_length = 0
            open_line = 0
    if marker is not None:
        errors.append(
            f"{display_path(path, root)}:{open_line}: unclosed code fence"
        )


def markdown_table_cells(line: str) -> list[str]:
    """Split a pipe-delimited table row while respecting escapes and code spans."""

    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        return []
    body = stripped[1:-1]
    cells: list[str] = []
    current: list[str] = []
    escaped = False
    code_ticks = 0
    index = 0
    while index < len(body):
        character = body[index]
        if escaped:
            current.append(character)
            escaped = False
            index += 1
            continue
        if character == "\\":
            current.append(character)
            escaped = True
            index += 1
            continue
        if character == "`":
            end = index
            while end < len(body) and body[end] == "`":
                end += 1
            run_length = end - index
            current.extend(body[index:end])
            if code_ticks == 0:
                code_ticks = run_length
            elif code_ticks == run_length:
                code_ticks = 0
            index = end
            continue
        if character == "|" and code_ticks == 0:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(character)
        index += 1
    cells.append("".join(current).strip())
    return cells


def validate_tables(path: Path, text: str, root: Path, errors: list[str]) -> None:
    delimiter = re.compile(r"^:?-{3,}:?$")
    lines = strip_fenced_blocks(text).splitlines()
    index = 0
    while index + 1 < len(lines):
        header = markdown_table_cells(lines[index])
        separator = markdown_table_cells(lines[index + 1])
        separator_candidate = bool(separator) and all(
            re.fullmatch(r"[:\-\s]*", cell) for cell in separator
        )
        if not header or not separator_candidate:
            index += 1
            continue

        expected = len(header)
        location = display_path(path, root)
        if len(separator) != expected:
            errors.append(
                f"{location}:{index + 2}: Markdown table separator has "
                f"{len(separator)} cells; expected {expected}"
            )
        for cell_index, cell in enumerate(separator, 1):
            if not delimiter.fullmatch(cell.replace(" ", "")):
                errors.append(
                    f"{location}:{index + 2}: Markdown table separator cell "
                    f"{cell_index} is invalid"
                )

        row_index = index + 2
        while row_index < len(lines):
            row = markdown_table_cells(lines[row_index])
            if not row:
                break
            if len(row) != expected:
                errors.append(
                    f"{location}:{row_index + 1}: Markdown table has "
                    f"{len(row)} cells; expected {expected}"
                )
            row_index += 1
        index = row_index


def validate_links(
    texts: dict[Path, str], root: Path, errors: list[str]
) -> None:
    """Validate local targets; inspect anchors only inside the owned scope."""

    scoped_paths = set(texts)
    anchor_cache: dict[Path, set[str]] = {}
    for source, text in texts.items():
        visible = strip_fenced_blocks(text)
        for match in LINK_RE.finditer(visible):
            raw = (match.group(1) or match.group(2)).strip()
            if raw.startswith("<") and raw.endswith(">"):
                raw = raw[1:-1]
            parsed = urlsplit(raw)
            if parsed.scheme.lower() in REMOTE_SCHEMES:
                continue

            path_part = unquote(parsed.path)
            target = source if not path_part else (source.parent / path_part).resolve()
            try:
                target.relative_to(root.resolve())
            except ValueError:
                errors.append(
                    f"{display_path(source, root)}: link escapes repository: {raw}"
                )
                continue
            if target.is_dir():
                target = target / "README.md"
            if not target.exists():
                errors.append(
                    f"{display_path(source, root)}: missing link target: {raw}"
                )
                continue

            if (
                parsed.fragment
                and target in scoped_paths
                and target.suffix.lower() == ".md"
            ):
                expected = unquote(parsed.fragment).lower()
                available = anchor_cache.setdefault(target, anchors(texts[target]))
                if expected not in available:
                    errors.append(
                        f"{display_path(source, root)}: missing anchor #{expected} in "
                        f"{display_path(target, root)}"
                    )


def validate_repository(root: Path = ROOT) -> list[str]:
    """Return all Markdown errors without printing or mutating the repository."""

    root = root.resolve()
    errors: list[str] = []
    texts: dict[Path, str] = {}
    for path in markdown_files(root):
        resolved = path.resolve()
        text = read_markdown(resolved, root, errors)
        if text is None:
            continue
        texts[resolved] = text
        validate_fences(resolved, text, root, errors)
        validate_tables(resolved, text, root, errors)
    validate_links(texts, root, errors)
    return errors


def main() -> int:
    errors = validate_repository()
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(
            f"Automation Markdown validation failed with {len(errors)} error(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"Validated {len(markdown_files())} automation/backlog Markdown files: "
        "UTF-8, final newlines, whitespace, fences, tables, links and anchors."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
