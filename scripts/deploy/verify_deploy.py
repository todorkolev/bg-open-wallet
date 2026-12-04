#!/usr/bin/env python3
"""Standalone, offline verification of the BGOW production deployment inputs.

Checks, without network access or cloud credentials:

* Terraform (infra/deploy/terraform): balanced HCL blocks, no unsupported
  ``backup_retention_policy`` argument on ``aws_cloudhsm_v2_cluster``, no
  reference cycle between blocks of one module, non-overlapping subnet layout,
  and agreement of that layout with the production PostgreSQL/HSM egress CIDRs.
  When ``terraform`` is on PATH, ``terraform fmt -check -recursive`` also runs.
* HSM manifest (infra/deploy/hsm/hsm-slots.yaml) against the Helm values: slot
  indices, partition labels, clusters, one per-service Crypto User per slot,
  SPIFFE IDs bound to the owning service account, the certified PKCS#11 library
  allowlist and the OPS-KEYS broker slot selection.
* Spring Boot services that terminate TLS in-process configure SERVER_SSL_*.
* The chart's fail-closed render guards, evaluated by a Python mirror of the
  template logic (and by ``helm template`` when helm is on PATH):
  values-production.yaml alone must fail closed, values-production.yaml plus the
  committed CI fixture ci-production-overrides.yaml must render, and every
  negative mutation (empty or placeholder digest, SoftHSM, empty CIDR lists,
  missing trusted proxies, pending service enabled, ...) must fail closed.
* Every YAML input is free of duplicate mapping keys.

Exit status 0 means every check passed; any finding is printed and exits 1.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, DecimalException
from fnmatch import fnmatchcase
from fractions import Fraction
from functools import lru_cache
from operator import add, mul, sub, truediv
from itertools import combinations
from pathlib import Path
from typing import Any, Callable, Mapping, NamedTuple

import yaml

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "infra/deploy/terraform"
CHART = ROOT / "infra/deploy/helm/bg-open-wallet"
VALUES = CHART / "values.yaml"
PRODUCTION_VALUES = CHART / "values-production.yaml"
CI_FIXTURE = CHART / "ci-production-overrides.yaml"
HSM_SLOTS = ROOT / "infra/deploy/hsm/hsm-slots.yaml"
PLATFORM_POLICIES = ROOT / "infra/deploy/k8s/platform-network-policies.yaml"
CHART_README = CHART / "README.md"
OPS_KEYS_MODULE_SELECTION = ROOT / "infra/key-management/src/main/java/bg/openwallet/infra/keys/SoftHsmToken.java"
KEY_CATALOGUE = ROOT / "infra/key-management/catalogue.json"
NAMESPACE = "bg-open-wallet"

CERTIFIED_PKCS11_LIBRARIES = (
    "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so",
    "/opt/hsm/lib/libCryptoki2_64.so",
    "/opt/hsm/lib/libcs_pkcs11_R3.so",
    "/opt/hsm/lib/libcknfast.so",
)
CLOUDHSM_LIBRARY = "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
IPV4_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
IPV4 = re.compile(rf"^{IPV4_OCTET}(?:\.{IPV4_OCTET}){{3}}$")
IPV4_CIDR = re.compile(rf"^{IPV4_OCTET}(?:\.{IPV4_OCTET}){{3}}/(?:3[0-2]|[12][0-9]|[0-9])$")
KMS_ARN = re.compile(r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]{36}$")
PLACEHOLDER_FILLERS = (
    "01234567", "12345678", "0123456789", "deadbeef", "abcdef", "fedcba98", "cafebabe", "feedface", "baadf00d",
)


class Findings:
    def __init__(self) -> None:
        self.items: list[str] = []
        self.passed = 0

    def check(self, condition: bool, message: str) -> None:
        if condition:
            self.passed += 1
        else:
            self.items.append(message)


# --------------------------------------------------------------------------- YAML


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate mapping keys (YAML silently keeps the last)."""


def _construct_unique_mapping(loader: UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark,
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return yaml.load(handle, Loader=UniqueKeyLoader)  # noqa: S506 - SafeLoader subclass


def deep_merge(base: Any, override: Any) -> Any:
    """Helm values merge: maps merge key by key at every depth, every other value replaces."""
    if not (isinstance(base, dict) and isinstance(override, dict)):
        return copy.deepcopy(override)
    root = dict(base)
    pending = [(root, base, override)]
    while pending:
        merged, left, right = pending.pop()
        for key, value in right.items():
            if isinstance(left.get(key), dict) and isinstance(value, dict):
                merged[key] = dict(left[key])
                pending.append((merged[key], left[key], value))
            else:
                merged[key] = copy.deepcopy(value)
    return root


# ---------------------------------------------------------------------- Terraform


def hcl_identifier(value: str) -> bool:
    """HCL identifiers use Unicode ID_Start/ID_Continue plus underscore and hyphen."""
    def start(ch: str) -> bool:
        return (unicodedata.category(ch) in {"Lu", "Ll", "Lt", "Lm", "Lo", "Nl"}
                or ch in "_\u1885\u1886\u2118\u212e\u309b\u309c")

    return bool(value) and start(value[0]) and all(
        start(ch) or unicodedata.category(ch) in {"Mn", "Mc", "Nd", "Pc"}
        or ch in "-\u00b7\u0387\u1369\u136a\u136b\u136c\u136d\u136e\u136f\u1370\u1371\u19da"
        for ch in value[1:]
    )


HCL_HEREDOC = re.compile(r"<<(-?)([^\s]+)\r?\n")


def scan_hcl(text: str) -> tuple[str, str, str]:
    """Returns (code, blanked, expressions), all offset-preserving: comments are removed in every
    view; string and heredoc contents are blanked in the second; the third blanks only literal
    template text and keeps the ``${...}``/``%{...}`` interpolation expressions, so every
    reference an expression makes (including inside strings) stays visible.

    Nested strings and interpolations live on an explicit context stack bounded by
    HCL_MAX_DEPTH. A code frame is the list ``[interpolation, brace depth, start, limit]``; a
    literal-text frame is the tuple ``(quoted, start, limit, heredoc terminator span)``."""
    code: list[str] = []
    blank: list[str] = []
    expr: list[str] = []

    def emit(ch: str, keep_in_blank: bool | str, keep_in_expr: bool | str) -> None:
        code.append(ch)
        blank.append(keep_in_blank if isinstance(keep_in_blank, str) else ch if keep_in_blank or ch == "\n" else " ")
        if isinstance(keep_in_expr, str):
            expr.append(keep_in_expr)
        else:
            expr.append(ch if keep_in_expr or ch == "\n" else " ")

    stack: list[Any] = [[False, 0, 0, len(text)]]
    offset = 0
    while stack:
        if len(stack) > HCL_MAX_DEPTH:
            raise ValueError(f"HCL template nesting exceeds verifier bound at offset {offset}")
        frame = stack[-1]
        if isinstance(frame, tuple):
            quoted, start, limit, terminator = frame
            ch = text[offset] if offset < limit else ""
            if quoted and not ch:
                raise ValueError(f"unclosed HCL string at offset {start - 1}")
            if not ch or (quoted and ch == '"'):
                stack.pop()
                if quoted:
                    emit(ch, not stack[-1][0], True)
                    offset += 1
                else:
                    lo, hi = terminator
                    for position in range(lo, hi):
                        emit(text[position], ")" if position == hi - 1 else False, False)
                    offset = hi
            elif (quoted and ch == "\\" and offset + 1 < limit) or text.startswith(("$${", "%%{"), offset):
                width = 2 if ch == "\\" else 3
                for escaped in text[offset:offset + width]:
                    emit(escaped, False, False)
                offset += width
            elif text.startswith(("${", "%{"), offset):
                emit(ch, False, ch == "%")
                emit("{", False, "(")
                offset += 2
                stack.append([True, 0, offset, limit])
            else:
                emit(ch, False, False)
                offset += 1
            continue
        interpolation, depth, start, limit = frame
        if offset >= limit:
            if interpolation:
                raise ValueError(f"unclosed HCL template expression at offset {start - 2}")
            stack.pop()
            continue
        ch = text[offset]
        if ch == "#" or text.startswith("//", offset):
            newline = text.find("\n", offset, limit)
            comment_end = limit if newline < 0 else newline
        elif text.startswith("/*", offset):
            closing = text.find("*/", offset + 2, limit)
            if closing < 0:
                raise ValueError(f"unclosed HCL block comment at offset {offset}")
            comment_end = closing + 2
        else:
            comment_end = offset
        if comment_end != offset:
            for comment in text[offset:comment_end]:
                emit("\n" if comment == "\n" else " ", False, False)
            offset = comment_end
        elif text.startswith("<<", offset):
            heredoc = HCL_HEREDOC.match(text, offset, limit)
            if not heredoc or not hcl_identifier(heredoc[2]):
                raise ValueError(f"invalid HCL heredoc opener at offset {offset}")
            closing = re.compile(rf"^[ \t]*{re.escape(heredoc[2])}[ \t]*\r?$", re.MULTILINE)
            match = closing.search(text, heredoc.end(), limit)
            if match is None:
                raise ValueError(f"unclosed HCL heredoc {heredoc[2]!r} at offset {offset}")
            # Balance the heredoc as a single expression so attribute scans
            # skip its internal newlines while retaining the source offsets.
            for position in range(offset, heredoc.end()):
                emit(text[position], "(" if position == offset else False, False)
            offset = heredoc.end()
            stack.append((False, offset, match.start(), match.span()))
        elif ch == '"':
            emit(ch, not interpolation, True)
            offset += 1
            stack.append((True, offset, limit, None))
        elif interpolation and ch == "}" and depth == 0:
            stack.pop()
            emit("}", False, ")")
            offset += 1
        else:
            emit(ch, not interpolation, True)
            frame[1] += {"{": 1, "}": -1}.get(ch, 0)
            offset += 1
    return "".join(code), "".join(blank), "".join(expr)


def blank_hcl(text: str) -> tuple[str, str]:
    """Returns (code, blanked): comments removed in both (offsets preserved);
    string and heredoc contents additionally blanked in the second."""
    code, blank, _ = scan_hcl(text)
    return code, blank


HCL_IDENT = r"(?:[^\W\d]|_)[\w\u0300-\u036f-]*"
HCL_LABEL = rf'"[^"\n]*"|{HCL_IDENT}'
BLOCK_HEADER = re.compile(rf'(?<![\w.-])({HCL_IDENT})((?:[ \t]+(?:{HCL_LABEL}))*)[ \t]*\{{')
HCL_META_ARGUMENTS = {"source", "version", "providers", "depends_on", "count", "for_each"}
HCL_BUILTIN_ROOTS = {"self", "path", "terraform"}
HCL_RESERVED_ROOTS = HCL_BUILTIN_ROOTS | {"var", "local", "module", "data", "each", "count"}
HCL_KEYWORDS = {"for", "in", "if", "else", "endif", "endfor", "true", "false", "null",
                "any", "bool", "number", "string"}


def hcl_delimiters(blank: str) -> dict[int, int]:
    stack: list[tuple[str, int]] = []
    pairs = {}
    for offset, ch in enumerate(blank):
        if ch in "{[(":
            stack.append((ch, offset))
        elif ch in "}])" and stack and stack[-1][0] == {"}": "{", "]": "[", ")": "("}[ch]:
            pairs[stack.pop()[1]] = offset
    return pairs


def hcl_block_spans(blank: str) -> list[tuple[re.Match, int, int]]:
    """Identify immediate blocks and their body offsets within an HCL body."""
    blocks = []
    pairs = hcl_delimiters(blank)
    offsets = iter(sorted(pairs))
    opening = next(offsets, len(blank))
    for header in BLOCK_HEADER.finditer(blank):
        start = header.end() - 1
        while opening < header.start():
            close = pairs[opening]
            if header.start() <= close:
                break
            while opening <= close:
                opening = next(offsets, len(blank))
        if start == opening:
            blocks.append((header, start + 1, pairs[start]))
    return blocks


def hcl_blocks(code: str, blank: str) -> list[tuple[str, list[str], str]]:
    return [(header.group(1), [label.strip('"') for label in re.findall(HCL_LABEL, code[header.start(2):header.end(2)])],
             code[start:end])
            for header, start, end in hcl_block_spans(blank)]


def hcl_attribute_spans(blank: str) -> list[tuple[str, int, int]]:
    """Immediate HCL attributes and their expression offsets, including nested groups."""
    pairs = hcl_delimiters(blank)
    attributes = []
    offset = 0
    while offset < len(blank):
        match = re.match(rf"[ \t]*({HCL_IDENT})[ \t]*=(?!=)", blank[offset:])
        start = offset + match.end() if match else offset
        end = start
        while end < len(blank) and blank[end] != "\n":
            end = pairs.get(end, end) + 1
        if match:
            attributes.append((match.group(1), start, end))
        offset = end + 1
    return attributes


def hcl_attributes(body: str) -> list[tuple[str, str]]:
    code, blank = blank_hcl(body)
    return [(name, code[start:end].strip()) for name, start, end in hcl_attribute_spans(blank)]


def named_block(blocks: list[tuple[str, list[str], str]], kind: str, *labels: str) -> str:
    matches = [body for block, names, body in blocks if block == kind and names == list(labels)]
    return matches[0] if len(matches) == 1 else ""


def compact_hcl(expression: str) -> str:
    return re.sub(r'"(?:\\.|[^"\\])*"|\s+', lambda match: match[0] if match[0].startswith('"') else "", expression)


def hcl_static_string(value: str) -> str | None:
    if not value.startswith('"') or "${" in value or "%{" in value:
        return None
    try:
        return json.loads(value)
    except ValueError:
        return None


def hcl_object(expression: str, *, arbitrary_keys: bool = False) -> dict[str, str] | None:
    """Read literal object keys and balanced values. Computed and duplicate keys are refused."""
    code, blank = blank_hcl(expression.strip())
    pairs = hcl_delimiters(blank)
    if not blank.startswith("{") or pairs.get(0) != len(blank) - 1:
        return None
    entries = {}
    i = 1
    while i < len(blank) - 1:
        if blank[i].isspace() or blank[i] == ",":
            i += 1
            continue
        key = re.match(rf'({HCL_IDENT}|"[^"]*")\s*[:=]', blank[i:])
        if not key:
            return None
        spelling = code[i:i + key.end(1)]
        name = hcl_static_string(spelling) if spelling.startswith('"') else spelling
        if (name is None or name in entries
                or not arbitrary_keys and not re.fullmatch(rf"{HCL_IDENT}(?:\.{HCL_IDENT})*", name)):
            return None
        start = i + key.end()
        i = start
        while i < len(blank) - 1 and blank[i] not in ",\n":
            i = pairs.get(i, i) + 1
        entries[name] = code[start:i].strip()
    return entries


def addon_configuration(blocks: list[tuple[str, list[str], str]]) -> tuple[dict[str, str], dict[str, str]]:
    addon = named_block(blocks, "resource", "aws_eks_addon", "vpc_cni")
    values = [value for key, value in hcl_attributes(addon) if key == "configuration_values"]
    if len(values) != 1:
        return {}, {}
    encoded = re.fullmatch(r"jsonencode\s*\((.*)\)", values[0], re.DOTALL)
    config = hcl_object(encoded[1]) if encoded else None
    config = config or {}
    return config, hcl_object(config.get("env", "")) or {}


def block_node(kind: str, labels: list[str]) -> str | None:
    if kind == "resource" and len(labels) == 2:
        return f"{labels[0]}.{labels[1]}"
    if kind == "data" and len(labels) == 2:
        return f"data.{labels[0]}.{labels[1]}"
    if kind == "module" and labels:
        return f"module.{labels[0]}"
    return None


def find_cycle(graph: dict[str, set[str]]) -> list[str] | None:
    """Depth-first search with an explicit stack; returns the first cycle in sorted order."""
    finished: set[str] = set()
    for origin in sorted(graph):
        if origin in finished:
            continue
        path = [origin]
        on_path = {origin}
        pending = [iter(sorted(graph.get(origin, ())))]
        while pending:
            target = next(pending[-1], None)
            if target is None:
                node = path.pop()
                on_path.discard(node)
                finished.add(node)
                pending.pop()
                continue
            if target in on_path:
                return path[path.index(target):] + [target]
            if target not in finished:
                path.append(target)
                on_path.add(target)
                pending.append(iter(sorted(graph.get(target, ()))))
    return None


def default_of(variables_tf: str, name: str) -> str | None:
    variable = named_block(hcl_blocks(*blank_hcl(variables_tf)), "variable", name)
    default = dict(hcl_attributes(variable)).get("default", "")
    match = re.fullmatch(r'"([^"]*)"', default)
    return match[1] if match else None


def hcl_iterators(
    code: str, blank: str, expressions: str, pairs: dict[int, int],
) -> tuple[list[tuple[int, int, set[str]]], set[int], set[int]]:
    """Dynamic iterators are visible in labels and content, as well as for-expression iterators in results."""
    scopes = []
    declarations = set()
    dynamic_each_scopes = set()
    for pattern in (
        rf"[{{\[]\s*for\s+({HCL_IDENT})(?:\s*,\s*({HCL_IDENT}))?\s+in\b",
        rf'\bdynamic\s+(?:"[^"\n]*"|{HCL_IDENT})\s*\{{',
    ):
        for match in re.finditer(pattern, expressions):
            is_dynamic = match[0].startswith("dynamic")
            start = match.end() - 1 if is_dynamic else match.start()
            end = pairs.get(start)
            if end is None:
                continue
            if is_dynamic:
                body_start = start + 1
                body_blank = blank[body_start:end]
                label = code[match.start():start].removeprefix("dynamic").strip().strip('"')
                iterator = label
                attributes = {key: (lo, hi) for key, lo, hi in hcl_attribute_spans(body_blank)}
                if "iterator" in attributes:
                    lo, hi = attributes["iterator"]
                    setting = re.fullmatch(rf"\s*({HCL_IDENT})\s*", body_blank[lo:hi])
                    if setting:
                        iterator = setting[1]
                        declarations.add(body_start + lo + setting.start(1))
                if "for_each" not in attributes:
                    continue
                ranges = [attributes["labels"]] if "labels" in attributes else []
                for header, start_content, end_content in hcl_block_spans(body_blank):
                    if header[1] == "content" and not header[2]:
                        ranges.append((start_content, end_content))
                for lo, hi in ranges:
                    scopes.append((body_start + lo, body_start + hi, {iterator}))
                    if iterator == "each":
                        dynamic_each_scopes.add(body_start + lo)
                continue
            declarations.update(match.start(group) for group in (1, 2) if match[group] is not None)
            offset = match.end()
            conditional = 0
            while offset < end:
                ch = expressions[offset]
                if ch == ":" and conditional == 0:
                    scopes.append((offset + 1, end, set(filter(None, match.groups()))))
                    break
                if ch == "?":
                    conditional += 1
                elif ch == ":":
                    conditional -= 1
                offset = pairs.get(offset, offset) + 1
    template_scopes = []
    for directive in re.finditer(
        rf"%\(\s*~?\s*(?:for\s+({HCL_IDENT})(?:\s*,\s*({HCL_IDENT}))?\s+in\b|(endfor)\b)",
        expressions,
    ):
        if directive[3]:
            if not template_scopes:
                raise ValueError(f"HCL template endfor without for at offset {directive.start()}")
            start, names = template_scopes.pop()
            scopes.append((start, directive.start(), names))
        else:
            declarations.update(directive.start(group) for group in (1, 2) if directive[group] is not None)
            template_scopes.append((pairs[directive.start() + 1] + 1, set(filter(None, directive.groups()))))
    if template_scopes:
        raise ValueError("unclosed HCL template for")
    return scopes, declarations, dynamic_each_scopes


def hcl_literal_keys(expr: str, pairs: dict[int, int]) -> set[int]:
    """Positions of literal object keys and block attribute names."""
    keys = set()
    literal_key = re.compile(rf"\s*({HCL_IDENT})\s*(?::|=(?!=|>))")
    for start, end in pairs.items():
        if expr[start] != "{" or re.match(r"\s*for\b", expr[start + 1:end]):
            continue
        offset = start + 1
        conditional = 0
        while offset < end:
            if conditional == 0 and (offset == start + 1 or expr[offset - 1] in ",\n"):
                key = literal_key.match(expr, offset, end)
                if key:
                    keys.add(key.start(1))
                    offset = key.end()
                    continue
            if expr[offset] == "?":
                conditional += 1
            elif expr[offset] == ":" and conditional:
                conditional -= 1
            offset = pairs.get(offset, offset) + 1
    return keys


class TerraformModule:
    """Static declarations of one Terraform module directory (non-recursive)."""

    def __init__(self, directory: Path, files: dict[Path, str]) -> None:
        self.directory = directory
        self.resources: dict[str, str | None] = {}
        self.data: set[str] = set()
        self.modules: dict[str, tuple[str | None, list[str]]] = {}
        self.variables: dict[str, bool] = {}
        self.variable_types: dict[str, str] = {}
        self.locals: set[str] = set()
        self.local_values: dict[str, str] = {}
        self.outputs: set[str] = set()
        self.providers: set[str] = set()
        self.scanned: list[tuple[Path, str, str, str]] = []
        self.duplicates: list[str] = []
        declared: set[tuple[str, str]] = set()
        for path, text in sorted(files.items()):
            code, blank, expr = scan_hcl(text)
            self.scanned.append((path, code, blank, expr))
            for kind, labels, body in hcl_blocks(code, blank):
                attributes = hcl_attributes(body)
                keys = [key for key, _ in attributes]
                names = keys if kind == "locals" else [".".join(labels)]
                if kind in {"resource", "data", "module", "variable", "locals", "output"}:
                    for name in names:
                        declaration = (kind, name)
                        if declaration in declared:
                            self.duplicates.append(f"terraform: {path.name} duplicates {kind} {name} in {directory.name}")
                        declared.add(declaration)
                if kind == "resource" and len(labels) == 2:
                    self.resources[".".join(labels)] = next((key for key in keys if key in {"count", "for_each"}), None)
                elif kind == "data" and len(labels) == 2:
                    self.data.add(".".join(labels))
                elif kind == "module" and labels:
                    source = dict(attributes).get("source", "")
                    literal = re.fullmatch(r'"([^"]*)"', source)
                    self.modules[labels[0]] = (literal[1] if literal else None, keys)
                elif kind == "variable" and labels:
                    self.variables[labels[0]] = "default" in keys
                    var_type = dict(attributes).get("type")
                    if var_type is not None:
                        self.variable_types[labels[0]] = var_type
                elif kind == "locals":
                    self.locals.update(keys)
                    self.local_values.update(attributes)
                elif kind == "output" and labels:
                    self.outputs.add(labels[0])
                elif kind == "terraform":
                    providers = named_block(hcl_blocks(*blank_hcl(body)), "required_providers")
                    self.providers.update(key for key, _ in hcl_attributes(providers))


def hcl_address_segment(
    code: str, blank: str, offset: int, end: int, pairs: dict[int, int], *, allow_index: bool,
) -> tuple[str, int, str | None] | None:
    segment = re.match(rf"\s*({HCL_IDENT})", blank[offset:end])
    if not segment:
        return None
    cursor = offset + segment.end()
    bracket = re.match(r"\s*\[", blank[cursor:end]) if allow_index else None
    if bracket and (close := pairs.get(cursor + bracket.end() - 1)) is not None and close < end:
        return segment[1], close + 1, code[cursor + bracket.end():close].strip()
    return segment[1], cursor, None


# --------------------------------------------------------- HCL expression evaluation
#
# A small offline model of the HCL/cty semantics the verifier depends on. Source text is
# lexed into tokens, split by operator precedence over token ranges into a tree, and evaluated
# post-order. Each stage uses an explicit work stack bounded by HCL_MAX_DEPTH/HCL_MAX_STEPS, so
# hostile nesting fails closed with HclError and can never raise RecursionError.
#
# Types are plain strings for primitives -- "string", "bool", "null", "any" and the numbers
# "number" (unknown value), "number_int" (a non-negative whole number, i.e. a valid count
# index) and "number_invalid" (any other number) -- or tuples for structural types:
# ("list"|"set"|"map", T), ("tuple", (T, ...)) and ("object", ((name, T), ...)).

HCL_NUMBER = r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?"
CTY_NUMERIC_STRING = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
CTY_NUMBER_BITS = 512
HCL_MAX_DEPTH = 64
HCL_MAX_STEPS = 20_000
HCL_MAX_BINDINGS = 256
HCL_RANGE_LIMIT = 1024


def _round_cty_number(value: Fraction) -> Fraction:
    """Round to a 512-bit binary significand, using ties-to-even as in go-cty."""
    if not value:
        return value
    numerator, denominator = abs(value.numerator), value.denominator
    exponent = numerator.bit_length() - denominator.bit_length()
    if exponent >= 0:
        below_power = numerator < denominator << exponent
    else:
        below_power = numerator << -exponent < denominator
    exponent -= int(below_power)
    shift = exponent - CTY_NUMBER_BITS + 1
    quantum = Fraction(1 << shift) if shift >= 0 else Fraction(1, 1 << -shift)
    return round(value / quantum) * quantum


def _parse_cty_number(source: str) -> Fraction:
    try:
        value = Decimal(source)
    except DecimalException as error:
        raise HclError(f"invalid number {source!r}") from error
    # Bound the integer allocation for extreme decimal exponents.
    if abs(value.as_tuple().exponent) > 1_000_000:
        raise HclError("numeric exponent exceeds verifier capacity")
    return _round_cty_number(Fraction(value))


def _cty_remainder(left: Fraction, right: Fraction) -> Fraction:
    if not right:
        return left
    quotient = int(_round_cty_number(left / right))
    return left - _round_cty_number(right * _round_cty_number(Fraction(quotient)))


class HclError(ValueError):
    """A definite error Terraform would report, or an expression beyond the verifier's bounds."""


class HclUnsupported(Exception):
    """Syntax the verifier does not model; the expression's value is treated as unknown."""


@dataclass(frozen=True)
class HclUnknown:
    """A value known only by its type."""
    type: Any = "any"


@dataclass(frozen=True)
class HclSeq:
    kind: str  # "tuple" | "list" | "set"
    items: tuple


@dataclass(frozen=True)
class HclObj:
    kind: str  # "object" | "map"
    items: tuple  # ((name, value), ...)


@dataclass(frozen=True)
class HclFailure:
    """A diagnostic carried as a value, so enclosing calls can attach their own context."""
    message: str


class HclToken(NamedTuple):
    kind: str  # "number" | "string" | "ident" | "op"
    text: str
    value: Any
    newline: bool  # a newline precedes the token (object entries may be newline-separated)


class HclNode:
    __slots__ = ("kind", "value", "children")

    def __init__(self, kind: str, value: Any = None) -> None:
        self.kind = kind
        self.value = value
        self.children: list[HclNode] = []


HCL_TOKEN = re.compile(
    r"(?P<space>[ \t\r]+|#[^\n]*|//[^\n]*|/\*.*?\*/)|(?P<newline>\n)"
    rf"|(?P<number>{HCL_NUMBER})|(?P<ident>{HCL_IDENT})"
    r"|(?P<op>\.\.\.|=>|==|!=|<=|>=|&&|\|\||[-+*/%<>!?:=.,()\[\]{}])",
    re.DOTALL,
)
HCL_OPENERS = {"(": ")", "[": "]", "{": "}"}
HCL_BINARY = {"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 4, ">": 4, "<=": 4, ">=": 4,
              "+": 5, "-": 5, "*": 6, "/": 6, "%": 6}
HCL_NUMBER_TYPES = {"number", "number_int", "number_invalid"}
HCL_PRIMITIVE_KINDS = {"string", "number_int", "number_unknown", "number_invalid", "bool"}


def _hcl_quoted_end(text: str, start: int) -> tuple[int, bool]:
    """Offset after the string opened at ``start`` and whether it holds template sequences.
    The context stack holds -1 for literal text and the brace depth of each interpolation."""
    contexts = [-1]
    template = False
    offset = start + 1
    while contexts:
        if offset >= len(text):
            raise HclUnsupported(f"unclosed string at offset {start}")
        ch = text[offset]
        if contexts[-1] < 0:
            if ch == "\\":
                offset += 2
                continue
            if ch == '"':
                contexts.pop()
            elif text.startswith(("$${", "%%{"), offset):
                offset += 3
                continue
            elif text.startswith(("${", "%{"), offset):
                template = True
                contexts.append(0)
                offset += 1
        elif ch == '"':
            contexts.append(-1)
        elif ch == "{":
            contexts[-1] += 1
        elif ch == "}":
            if contexts[-1]:
                contexts[-1] -= 1
            else:
                contexts.pop()
        if len(contexts) > HCL_MAX_DEPTH:
            raise HclError("string template nesting exceeds verifier bound")
        offset += 1
    return offset, template


def hcl_tokens(text: str) -> list[HclToken]:
    tokens: list[HclToken] = []
    offset = 0
    newline = False
    while offset < len(text):
        if text[offset] == '"':
            end, template = _hcl_quoted_end(text, offset)
            literal = None if template else hcl_static_string(text[offset:end])
            token = HclToken("string", text[offset:end], HclUnknown("string") if literal is None else literal, newline)
        elif text.startswith("<<", offset):
            opener = HCL_HEREDOC.match(text, offset)
            if not opener or not hcl_identifier(opener[2]):
                raise HclUnsupported(f"invalid heredoc at offset {offset}")
            closing = re.compile(rf"^[ \t]*{re.escape(opener[2])}[ \t]*\r?$", re.MULTILINE).search(text, opener.end())
            if closing is None:
                raise HclUnsupported(f"unclosed heredoc at offset {offset}")
            end = closing.end()
            token = HclToken("string", text[offset:end], HclUnknown("string"), newline)
        else:
            match = HCL_TOKEN.match(text, offset)
            if match is None:
                raise HclUnsupported(f"unexpected character {text[offset]!r}")
            offset = match.end()
            if match.lastgroup == "newline":
                newline = True
            elif match.lastgroup != "space":
                value = _parse_cty_number(match[0]) if match.lastgroup == "number" else None
                tokens.append(HclToken(match.lastgroup, match[0], value, newline))
                newline = False
            continue
        tokens.append(token)
        newline = False
        offset = end
    return tokens


def _hcl_token_pairs(tokens: list[HclToken]) -> dict[int, int]:
    """Map each bracket token index to its partner (both directions)."""
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for index, token in enumerate(tokens):
        if token.kind != "op":
            continue
        if token.text in HCL_OPENERS:
            stack.append(index)
            if len(stack) > HCL_MAX_DEPTH:
                raise HclError("expression nesting exceeds verifier bound")
        elif token.text in ")]}":
            if not stack or HCL_OPENERS[tokens[stack[-1]].text] != token.text:
                raise HclUnsupported("unbalanced brackets")
            opener = stack.pop()
            pairs[opener] = index
            pairs[index] = opener
    if stack:
        raise HclUnsupported("unbalanced brackets")
    return pairs


class HclParser:
    """Precedence splitting over token ranges with an explicit, depth-bounded work stack."""

    def __init__(self, text: str) -> None:
        self.tokens = hcl_tokens(text)
        self.pairs = _hcl_token_pairs(self.tokens)

    def is_op(self, index: int, *texts: str) -> bool:
        token = self.tokens[index]
        return token.kind == "op" and token.text in texts

    def parse(self) -> HclNode:
        root = HclNode("root")
        root.children = [HclNode("pending")]
        work: list[tuple[int, int, HclNode, int, int]] = [(0, len(self.tokens), root, 0, 0)]
        nodes = 0
        while work:
            start, end, parent, slot, depth = work.pop()
            nodes += 1
            if depth > HCL_MAX_DEPTH or nodes > HCL_MAX_STEPS:
                raise HclError("expression nesting exceeds verifier bound")
            node, ranges = self.split(start, end)
            parent.children[slot] = node
            node.children = [HclNode("pending")] * len(ranges)
            for index, item in enumerate(ranges):
                if isinstance(item, HclNode):
                    node.children[index] = item
                else:
                    work.append((*item, node, index, depth + 1))
        return root.children[0]

    def items(self, start: int, end: int, *, newline_separated: bool = False) -> list[tuple[int, int]]:
        """Top-level comma (and optionally newline) separated ranges; a trailing comma is allowed."""
        ranges = []
        item = offset = start
        while offset < end:
            if newline_separated and self.tokens[offset].newline and offset > item:
                ranges.append((item, offset))
                item = offset
            if self.is_op(offset, ","):
                if offset == item:
                    raise HclUnsupported("empty list item")
                ranges.append((item, offset))
                item = offset + 1
            offset = self.pairs[offset] + 1 if self.is_op(offset, *HCL_OPENERS) else offset + 1
        if item < end:
            ranges.append((item, end))
        return ranges

    def split(self, start: int, end: int) -> tuple[HclNode, list]:
        if start >= end:
            raise HclUnsupported("empty expression")
        tokens = self.tokens
        question = split = None
        operand = False
        offset = start
        while offset < end and question is None:
            token = tokens[offset]
            if token.kind != "op":
                if operand:
                    raise HclUnsupported(f"missing operator before {token.text!r}")
                operand = True
            elif token.text in HCL_OPENERS:
                offset = self.pairs[offset]
                operand = True
            elif token.text == "." and operand and offset + 1 < end:
                offset += 1  # the attribute name, legacy index or splat belongs to the operand
            elif operand and token.text == "?":
                question = offset
            elif operand and token.text in HCL_BINARY:
                if split is None or HCL_BINARY[token.text] <= HCL_BINARY[tokens[split].text]:
                    split = offset
                operand = False
            elif not operand and token.text in {"-", "!"}:
                pass
            else:
                raise HclUnsupported(f"unexpected {token.text!r}")
            offset += 1
        if question is not None:
            colon = self._colon(question + 1, end)
            return HclNode("cond"), [(start, question), (question + 1, colon), (colon + 1, end)]
        if split is not None:
            return HclNode("binary", tokens[split].text), [(start, split), (split + 1, end)]
        if self.is_op(start, "-", "!"):
            return HclNode("unary", tokens[start].text), [(start + 1, end)]
        last = tokens[end - 1]
        if last.kind == "op" and last.text in ")]}":
            opener = self.pairs[end - 1]
            if opener == start:
                return self.group(start, end)
            if last.text == "]":
                if end - opener == 3 and self.is_op(opener + 1, "*"):
                    return HclNode("splat"), [(start, opener)]
                return HclNode("index"), [(start, opener), (opener + 1, end - 1)]
            if last.text == ")" and opener == start + 1 and tokens[start].kind == "ident":
                expand = opener + 1 < end - 1 and self.is_op(end - 2, "...")
                arguments = self.items(opener + 1, end - 2 if expand else end - 1)
                return HclNode("call", (tokens[start].text, expand)), arguments
            raise HclUnsupported("unsupported postfix expression")
        if end - start >= 3 and self.is_op(end - 2, "."):
            if last.kind == "ident":
                return HclNode("attr", last.text), [(start, end - 2)]
            if last.kind == "number":
                return HclNode("index"), [(start, end - 2), HclNode("literal", last.value)]
            if last.kind == "op" and last.text == "*":
                return HclNode("splat"), [(start, end - 2)]
        if end - start == 1:
            if last.kind in {"number", "string"}:
                return HclNode("literal", last.value), []
            if last.kind == "ident":
                literals = {"true": True, "false": False, "null": None}
                if last.text in literals:
                    return HclNode("literal", literals[last.text]), []
                return HclNode("ref", last.text), []
        raise HclUnsupported("unsupported expression")

    def _colon(self, start: int, end: int) -> int:
        nested = 0
        offset = start
        while offset < end:
            if self.is_op(offset, *HCL_OPENERS):
                offset = self.pairs[offset] + 1
                continue
            if self.is_op(offset, "?"):
                nested += 1
            elif self.is_op(offset, ":"):
                if not nested:
                    return offset
                nested -= 1
            offset += 1
        raise HclUnsupported("conditional without ':'")

    def group(self, start: int, end: int) -> tuple[HclNode, list]:
        opener = self.tokens[start].text
        if opener == "(":
            return HclNode("paren"), [(start + 1, end - 1)]
        if start + 1 < end - 1 and self.tokens[start + 1].kind == "ident" and self.tokens[start + 1].text == "for":
            return HclNode("for", "tuple" if opener == "[" else "object"), []
        if opener == "[":
            return HclNode("tuple"), self.items(start + 1, end - 1)
        children: list = []
        for item_start, item_end in self.items(start + 1, end - 1, newline_separated=True):
            separator = item_start
            while separator < item_end and not self.is_op(separator, "=", ":"):
                separator = self.pairs[separator] + 1 if self.is_op(separator, *HCL_OPENERS) else separator + 1
            if separator in {item_start, item_end}:
                raise HclUnsupported("object entry without key")
            key = self.tokens[item_start]
            literal_key = separator == item_start + 1 and key.kind == "ident"
            children.append(HclNode("literal", key.text) if literal_key else (item_start, separator))
            children.append((separator + 1, item_end))
        return HclNode("object"), children


@lru_cache(maxsize=4096)
def hcl_parse(text: str) -> HclNode:
    return HclParser(text).parse()


def _hcl_type_of_node(root: HclNode) -> Any:
    """Convert a parsed type constraint (``list(object({a = bool}))``) into a type."""
    def components(node: HclNode) -> list[HclNode]:
        if node.kind != "call" or not node.children:
            return []
        name = node.value[0]
        argument = node.children[0]
        if name in {"list", "set", "map", "optional"}:
            return [argument]
        if name == "tuple" and argument.kind == "tuple":
            return argument.children
        if name == "object" and argument.kind == "object":
            return argument.children[1::2]
        return []

    def constructor(node: HclNode, arguments: list[Any]) -> Any:
        if node.kind == "ref":
            return {"string": "string", "number": "number", "bool": "bool", "list": ("list", "any"),
                    "set": ("set", "any"), "map": ("map", "any")}.get(node.value, "any")
        name = node.value[0] if node.kind == "call" and node.children else None
        if name in {"list", "set", "map"}:
            return name, arguments[0]
        if name == "optional":
            return arguments[0]
        if name == "tuple" and node.children[0].kind == "tuple":
            return "tuple", tuple(arguments)
        if name == "object" and node.children[0].kind == "object":
            keys = node.children[0].children[0::2]
            if all(key.kind == "literal" and isinstance(key.value, str) for key in keys):
                return "object", tuple(sorted(zip((key.value for key in keys), arguments)))
        return "any"

    results: list[Any] = []
    stack: list[tuple[HclNode, bool]] = [(root, False)]
    while stack:
        node, done = stack.pop()
        parts = components(node)
        if not done:
            stack.append((node, True))
            stack.extend((part, False) for part in reversed(parts))
            continue
        arguments = results[len(results) - len(parts):]
        del results[len(results) - len(parts):]
        results.append(constructor(node, arguments))
    return results[-1]


@lru_cache(maxsize=1024)
def hcl_type(constraint: str) -> Any:
    try:
        return _hcl_type_of_node(hcl_parse(constraint))
    except (HclError, HclUnsupported):
        return "any"


def _hcl_scalar_type(value: Any) -> Any:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, Fraction):
        return "number_int" if value >= 0 and value.denominator == 1 else "number_invalid"
    if isinstance(value, str):
        return "string"
    if value is None:
        return "null"
    if isinstance(value, HclUnknown):
        return value.type
    return "any"


def hcl_type_of(value: Any) -> Any:
    """Type of an evaluated value, built post-order with an explicit stack."""
    types: list[Any] = []
    pending: list[tuple[Any, bool]] = [(value, False)]
    while pending:
        current, children_done = pending.pop()
        if not isinstance(current, (HclSeq, HclObj)):
            types.append(_hcl_scalar_type(current))
            continue
        items = current.items if isinstance(current, HclSeq) else tuple(item for _, item in current.items)
        if not children_done:
            pending.append((current, True))
            pending.extend((item, False) for item in reversed(items))
            continue
        children = tuple(types[len(types) - len(items):])
        del types[len(types) - len(items):]
        if isinstance(current, HclSeq):
            types.append(("tuple", children) if current.kind == "tuple" else (current.kind, _hcl_common_type(children)))
        else:
            fields = tuple(sorted(zip((name for name, _ in current.items), children)))
            types.append(("object", fields) if current.kind == "object"
                         else ("map", _hcl_common_type(t for _, t in fields)))
    return types[0]


def _hcl_common_type(types) -> Any:
    unique = set(types)
    if len(unique) == 1:
        return unique.pop()
    return "number" if unique and unique <= HCL_NUMBER_TYPES else "any"


def hcl_kind(hcl_type: Any) -> str | None:
    """Collapse a type into the verifier's scalar kinds."""
    if isinstance(hcl_type, tuple):
        return "collection" if hcl_type[0] in {"list", "set", "tuple"} else "object"
    return {"number": "number_unknown", "any": None}.get(hcl_type, hcl_type)


def hcl_index_kind(value: Any) -> str | None:
    """'count' for a valid count index, 'for_each' for a string key, 'invalid' or None (unknown)."""
    kind = hcl_kind(hcl_type_of(value))
    if kind is None:
        return None
    return {"string": "for_each", "number_int": "count", "number_unknown": "count"}.get(kind, "invalid")


def _hcl_combined_kind(kinds) -> str | None:
    known = {kind for kind in kinds if kind is not None}
    return known.pop() if len(known) == 1 else "invalid" if known else None


def _hcl_type_name(hcl_type: Any) -> str:
    if isinstance(hcl_type, tuple):
        return hcl_type[0]
    return "number" if hcl_type in HCL_NUMBER_TYPES else hcl_type


def _hcl_number(value: Any) -> Fraction | None:
    """cty number conversion: the number, None when unknown, or HclError."""
    if isinstance(value, Fraction):
        return value
    if isinstance(value, str):
        if CTY_NUMERIC_STRING.fullmatch(value):
            return _parse_cty_number(value)
        raise HclError("string is not convertible to number")
    if isinstance(value, HclUnknown) and (value.type in HCL_NUMBER_TYPES or value.type in {"any", "string"}):
        return None
    raise HclError("argument is not convertible to number")


def _hcl_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if value in ("true", "false"):
        return value == "true"
    if isinstance(value, HclUnknown) and value.type in {"any", "bool", "string"}:
        return None
    raise HclError("argument is not convertible to bool")


def _hcl_string(value: Any) -> str | HclUnknown | None:
    """cty string conversion of a primitive (null stays null)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Fraction):
        return str(value.numerator) if value.denominator == 1 else format(Decimal(value.numerator) / value.denominator, "f")
    if isinstance(value, HclUnknown):
        return HclUnknown("string")
    return value


def _hcl_key(value: Any) -> str | None:
    """A map key: primitives convert to string; None when the key is unknown."""
    if isinstance(value, HclUnknown):
        if hcl_kind(value.type) in HCL_PRIMITIVE_KINDS | {None}:
            return None
    elif value is not None and not isinstance(value, (HclSeq, HclObj)):
        return _hcl_string(value)
    raise HclError("key must be a string")


def _hcl_sequence_index(value: Any, length: int | None) -> int | None:
    number = _hcl_number(value)
    if number is None:
        return None
    if number.denominator != 1 or number < 0 or (length is not None and number >= length):
        raise HclError("invalid index")
    return int(number)


def _hcl_index(base: Any, key: Any) -> Any:
    hcl_type = hcl_type_of(base)
    if hcl_type == "any":
        return HclUnknown()
    if not isinstance(hcl_type, tuple):
        raise HclError(f"cannot index a {_hcl_type_name(hcl_type)} value")
    kind = hcl_type[0]
    if kind == "set":
        raise HclError("cannot index a set")
    if kind in {"list", "tuple"}:
        known = base.items if isinstance(base, HclSeq) else None
        length = len(known) if known is not None else len(hcl_type[1]) if kind == "tuple" else None
        index = _hcl_sequence_index(key, length)
        if index is not None:
            return known[index] if known is not None else HclUnknown(hcl_type[1][index] if kind == "tuple" else hcl_type[1])
        return HclUnknown(_hcl_common_type(hcl_type[1]) if kind == "tuple" else hcl_type[1])
    name = _hcl_key(key)
    if isinstance(base, HclObj):
        entries = dict(base.items)
        if name is None:
            return HclUnknown(_hcl_common_type(hcl_type_of(item) for item in entries.values()))
        if name not in entries:
            raise HclError(f"missing key {name!r}")
        return entries[name]
    if kind == "map":
        return HclUnknown(hcl_type[1])
    return HclUnknown(dict(hcl_type[1]).get(name, "any") if name is not None else "any")


def _hcl_attribute(base: Any, name: str) -> Any:
    hcl_type = hcl_type_of(base)
    if hcl_type == "any":
        return HclUnknown()
    if isinstance(hcl_type, tuple) and hcl_type[0] in {"map", "object"}:
        return _hcl_index(base, name)
    raise HclError(f"unsupported attribute {name!r} on a {_hcl_type_name(hcl_type)} value")


def _hcl_unification_failure(kinds: list[str | None], function: str) -> HclFailure | None:
    """Element kinds without a common cty type (number+bool, primitive+collection, ...)."""
    present = [kind for kind in kinds if kind != "null"]
    families = {"primitive" if kind in HCL_PRIMITIVE_KINDS else kind for kind in present if kind is not None}
    number_and_bool = ("bool" in present and any(kind and kind.startswith("number") for kind in present)
                       and "string" not in present and None not in present)
    if len(families) > 1 or number_and_bool:
        return HclFailure(f"invalid heterogeneous {function}(...) collection")
    return None


def _hcl_unify_types(types: list[Any], function: str) -> Any:
    """Iterative go-cty style type unification with an explicit bounded stack.
    Returns the unified HCL type or an HclFailure when types have no common conversion target."""
    # Each task is ("unify", [t1, t2, ...]) or ("combine", kind, meta, arity).
    stack: list[tuple[Any, ...]] = [("unify", list(types))]
    results: list[Any] = []
    steps = 0
    while stack:
        steps += 1
        if steps > HCL_MAX_STEPS:
            return HclFailure(f"invalid {function}(...) type unification exceeds verifier bound")
        frame = stack.pop()
        tag = frame[0]
        if tag == "combine":
            kind, meta, arity = frame[1], frame[2], frame[3]
            children = results[len(results) - arity:]
            del results[len(results) - arity:]
            failure = next((c for c in children if isinstance(c, HclFailure)), None)
            if failure is not None:
                results.append(failure)
            elif kind == "tuple":
                results.append(("tuple", tuple(children)))
            elif kind in {"list", "set", "map"}:
                results.append((kind, children[0]))
            elif kind == "object":
                results.append(("object", tuple(zip(meta, children))))
            continue

        group = [t for t in frame[1] if t != "null"]
        if not group:
            results.append("any")
            continue
        if any(t == "any" for t in group):
            results.append("any")
            continue
        kinds = [hcl_kind(t) for t in group]
        if failure := _hcl_unification_failure(kinds, function):
            results.append(failure)
            continue
        first_kind = kinds[0]
        if first_kind in HCL_PRIMITIVE_KINDS:
            if "string" in kinds:
                results.append("string")
            elif all(k == "bool" for k in kinds):
                results.append("bool")
            else:
                results.append(_hcl_common_type(group))
            continue
        if first_kind == "collection":
            seq_kinds = {t[0] for t in group}
            if seq_kinds == {"tuple"}:
                lengths = {len(t[1]) for t in group}
                if len(lengths) == 1:
                    length = lengths.pop()
                    stack.append(("combine", "tuple", None, length))
                    for idx in range(length - 1, -1, -1):
                        stack.append(("unify", [t[1][idx] for t in group]))
                    continue
            target_seq = "set" if seq_kinds == {"set"} else "list"
            all_elems: list[Any] = []
            for t in group:
                if t[0] == "tuple":
                    all_elems.extend(t[1])
                else:
                    all_elems.append(t[1])
            stack.append(("combine", target_seq, None, 1))
            stack.append(("unify", all_elems))
            continue
        if first_kind == "object":
            obj_kinds = {t[0] for t in group}
            if obj_kinds == {"object"}:
                key_sets = {tuple(k for k, _ in t[1]) for t in group}
                if len(key_sets) == 1:
                    keys = key_sets.pop()
                    dicts = [dict(t[1]) for t in group]
                    stack.append(("combine", "object", keys, len(keys)))
                    for k in reversed(keys):
                        stack.append(("unify", [d[k] for d in dicts]))
                    continue
            all_vals: list[Any] = []
            for t in group:
                if t[0] == "object":
                    all_vals.extend(v for _, v in t[1])
                else:
                    all_vals.append(t[1])
            stack.append(("combine", "map", None, 1))
            stack.append(("unify", all_vals))
            continue
        results.append("any")
    return results[0]


def _hcl_convert_value(value: Any, target_type: Any) -> Any:
    """Iteratively convert an evaluated HCL value to a unified target type with an explicit stack."""
    stack: list[tuple[Any, ...]] = [("conv", value, target_type)]
    results: list[Any] = []
    steps = 0
    while stack:
        steps += 1
        if steps > HCL_MAX_STEPS:
            raise HclError("value conversion exceeds verifier bound")
        frame = stack.pop()
        if frame[0] == "build_seq":
            seq_kind, arity = frame[1], frame[2]
            children = tuple(results[len(results) - arity:])
            del results[len(results) - arity:]
            results.append(HclSeq(seq_kind, children))
            continue
        if frame[0] == "build_obj":
            obj_kind, keys = frame[1], frame[2]
            arity = len(keys)
            children = results[len(results) - arity:]
            del results[len(results) - arity:]
            results.append(HclObj(obj_kind, tuple(zip(keys, children))))
            continue

        val, tgt = frame[1], frame[2]
        if val is None or tgt == "any":
            results.append(val)
            continue
        if isinstance(val, HclUnknown):
            results.append(HclUnknown(tgt))
            continue
        if tgt == "string":
            results.append(_hcl_string(val))
            continue
        if tgt in HCL_NUMBER_TYPES:
            num = _hcl_number(val)
            results.append(HclUnknown(tgt) if num is None else num)
            continue
        if tgt == "bool":
            b = _hcl_bool(val)
            results.append(HclUnknown("bool") if b is None else b)
            continue
        if isinstance(tgt, tuple):
            tkind = tgt[0]
            if tkind in {"tuple", "list", "set"} and isinstance(val, HclSeq):
                items = val.items
                if tkind == "tuple":
                    elem_targets = tgt[1]
                    if len(items) != len(elem_targets):
                        results.append(val)
                        continue
                    stack.append(("build_seq", "tuple", len(items)))
                    for item, et in reversed(list(zip(items, elem_targets))):
                        stack.append(("conv", item, et))
                else:
                    elem_t = tgt[1]
                    stack.append(("build_seq", tkind, len(items)))
                    for item in reversed(items):
                        stack.append(("conv", item, elem_t))
                continue
            if tkind in {"object", "map"} and isinstance(val, HclObj):
                keys = tuple(k for k, _ in val.items)
                if tkind == "object":
                    field_targets = dict(tgt[1])
                    stack.append(("build_obj", "object", keys))
                    for k, v in reversed(val.items):
                        stack.append(("conv", v, field_targets.get(k, "any")))
                else:
                    val_t = tgt[1]
                    stack.append(("build_obj", "map", keys))
                    for _, v in reversed(val.items):
                        stack.append(("conv", v, val_t))
                continue
        results.append(val)
    return results[0]


def _hcl_dedup_items(items: tuple[Any, ...], elem_type: Any, seq_kind: str, *, sort_primitives: bool = False) -> Any:
    """Deduplicate converted sequence items using canonical _hcl_value_key."""
    seen: set[Any] = set()
    deduped: list[Any] = []
    for item in items:
        key = _hcl_value_key(item)
        if key is None:
            return HclUnknown((seq_kind, elem_type))
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    if sort_primitives and deduped:
        if all(isinstance(x, str) for x in deduped):
            deduped.sort()
        elif all(isinstance(x, Fraction) for x in deduped):
            deduped.sort()
        elif all(isinstance(x, bool) for x in deduped):
            deduped.sort()
    return HclSeq(seq_kind, tuple(deduped))


def _hcl_convert_sequence(value: Any, target: str, function: str) -> Any:
    """tolist/toset/distinct conversion: recursively unify element types, convert elements,
    and deduplicate when converting to a set (matching Terraform go-cty semantics)."""
    hcl_type = hcl_type_of(value)
    if hcl_type == "any":
        return HclUnknown((target, "any"))
    if not isinstance(hcl_type, tuple) or hcl_type[0] not in {"list", "set", "tuple"}:
        return HclFailure(f"invalid {function}(...) argument: {_hcl_type_name(hcl_type)} is not a sequence")
    element_types = list(hcl_type[1]) if hcl_type[0] == "tuple" else [hcl_type[1]]
    unified_elem = _hcl_unify_types(element_types, function)
    if isinstance(unified_elem, HclFailure):
        return unified_elem
    if isinstance(value, HclSeq):
        try:
            converted_items = tuple(_hcl_convert_value(item, unified_elem) for item in value.items)
        except HclError as error:
            return HclFailure(str(error))
        if target == "set":
            return _hcl_dedup_items(converted_items, unified_elem, "set", sort_primitives=True)
        return HclSeq(target, converted_items)
    return HclUnknown((target, unified_elem))


def _hcl_range(arguments: list[Any]) -> Any:
    """Terraform range(...) following go-cty stdlib.RangeFunc. Generated values are summarised
    by their element type: number_int when every value is a valid count index."""
    def invalid(reason: str) -> HclFailure:
        return HclFailure(f"invalid range(...) call: {reason}")

    if not 1 <= len(arguments) <= 3:
        return invalid("requires 1 to 3 arguments")
    numbers: list[Fraction | None] = []
    for argument in arguments:
        if argument == HclUnknown("string"):
            return invalid("numeric string cannot be verified")
        try:
            if isinstance(argument, HclFailure):
                raise HclError(argument.message)
            numbers.append(_hcl_number(argument))
        except HclError:
            return invalid("cannot evaluate numeric argument")
    if len(numbers) == 3:
        start, limit, step = numbers
        if step is None:
            return invalid("explicit step cannot be verified")
    else:
        start, limit = (Fraction(0), numbers[0]) if len(numbers) == 1 else numbers
        step = None if start is None or limit is None else Fraction(1 if limit >= start else -1)
    if step == 0:
        return invalid("step cannot be zero")
    if start is not None and limit is not None and step is not None:
        if (step > 0 and limit < start) or (step < 0 and limit > start):
            return invalid("step direction cannot reach limit")
        generated: list[Fraction] = []
        current = start
        while (step > 0 and current < limit) or (step < 0 and current > limit):
            if len(generated) >= HCL_RANGE_LIMIT:
                return invalid(f"exceeds Terraform {HCL_RANGE_LIMIT}-element limit")
            generated.append(current)
            current = _round_cty_number(current + step)
        valid = all(item >= 0 and item.denominator == 1 for item in generated)
    else:
        valid = not (start is not None and (start < 0 or start.denominator != 1)
                     or step is not None and step.denominator != 1)
    return HclUnknown(("list", "number_int" if valid else "number_invalid"))


def _hcl_value_key(value: Any) -> Any:
    """Iterative canonical hashable key for a concrete HCL value, preserving type distinction
    (e.g. bool vs Fraction). Returns None if any nested value is HclUnknown."""
    stack: list[tuple[Any, bool]] = [(value, False)]
    results: list[Any] = []
    while stack:
        current, done = stack.pop()
        if isinstance(current, HclUnknown):
            return None
        if current is None:
            results.append(("null", None))
        elif isinstance(current, bool):
            results.append(("bool", current))
        elif isinstance(current, Fraction):
            results.append(("num", current))
        elif isinstance(current, str):
            results.append(("str", current))
        elif isinstance(current, HclSeq):
            if not done:
                stack.append((current, True))
                stack.extend((item, False) for item in reversed(current.items))
            else:
                count = len(current.items)
                children = tuple(results[len(results) - count:])
                del results[len(results) - count:]
                results.append(("seq", children))
        elif isinstance(current, HclObj):
            if not done:
                stack.append((current, True))
                for _, item in reversed(sorted(current.items)):
                    stack.append((item, False))
            else:
                ordered = sorted(current.items)
                count = len(ordered)
                children = tuple(results[len(results) - count:])
                del results[len(results) - count:]
                results.append(("obj", tuple(zip((k for k, _ in ordered), children))))
        else:
            return None
    return results[0]


def _hcl_call(name: str, expand: bool, arguments: list[Any]) -> Any:
    if expand:
        return HclFailure("invalid range(...) call: expanded arguments cannot be verified") if name == "range" else HclUnknown()
    if name == "range":
        return _hcl_range(arguments)
    if name in {"tolist", "toset", "distinct"} and len(arguments) == 1:
        converted = _hcl_convert_sequence(arguments[0], "set" if name == "toset" else "list", name)
        if name == "distinct" and isinstance(converted, HclSeq):
            elem_type = _hcl_unify_types([hcl_type_of(el) for el in converted.items], "distinct")
            if isinstance(elem_type, HclFailure):
                return elem_type
            return _hcl_dedup_items(converted.items, elem_type, "list")
        return converted
    if name == "keys" and len(arguments) == 1:
        if isinstance(arguments[0], HclObj):
            return HclSeq("list", tuple(sorted(key for key, _ in arguments[0].items)))
        return HclUnknown(("list", "string"))
    if name == "values" and len(arguments) == 1 and isinstance(arguments[0], HclObj):
        return HclSeq("tuple", tuple(item for _, item in sorted(arguments[0].items)))
    if name == "reverse" and len(arguments) == 1 and isinstance(arguments[0], HclSeq):
        return HclSeq("tuple" if arguments[0].kind == "tuple" else "list", arguments[0].items[::-1])
    if name == "length":
        return HclUnknown("number_int")
    if name in {"keys", "sort", "compact"}:
        return HclUnknown(("list", "string"))
    if name in {"concat", "flatten", "values", "reverse"}:
        return HclUnknown(("list", "any"))
    if name in {"tomap", "merge", "zipmap"}:
        return HclUnknown(("map", "any"))
    return HclUnknown()


def _hcl_operation(node: HclNode, arguments: list[Any]) -> Any:
    kind = node.kind
    if kind == "call" and node.value[0] == "range" and not node.value[1]:
        return _hcl_range(arguments)
    if failure := next((argument for argument in arguments if isinstance(argument, HclFailure)), None):
        return failure
    try:
        if kind == "paren":
            return arguments[0]
        if kind == "tuple":
            return HclSeq("tuple", tuple(arguments))
        if kind == "object":
            keys = [_hcl_key(key) for key in arguments[0::2]]
            if None in keys:
                return HclUnknown(("map", "any"))
            return HclObj("object", tuple(dict(zip(keys, arguments[1::2])).items()))
        if kind == "for":
            return HclUnknown(("list", "any") if node.value == "tuple" else ("map", "any"))
        if kind == "splat":
            return HclUnknown(("list", "any"))
        if kind == "attr":
            return _hcl_attribute(arguments[0], node.value)
        if kind == "index":
            return _hcl_index(*arguments)
        if kind == "call":
            return _hcl_call(*node.value, arguments)
        if kind == "cond":
            condition = _hcl_bool(arguments[0])
            branch_types = [hcl_type_of(argument) for argument in arguments[1:]]
            unified = _hcl_unify_types(branch_types, "conditional")
            if isinstance(unified, HclFailure):
                return unified
            if condition is None:
                return HclUnknown(unified)
            chosen = arguments[1] if condition else arguments[2]
            return _hcl_convert_value(chosen, unified)
        if kind == "unary":
            if node.value == "!":
                operand = _hcl_bool(arguments[0])
                return HclUnknown("bool") if operand is None else not operand
            number = _hcl_number(arguments[0])
            return HclUnknown("number") if number is None else -number
        operator = node.value
        left, right = arguments
        if operator in {"&&", "||"}:
            a, b = _hcl_bool(left), _hcl_bool(right)
            if a is None or b is None:
                return HclUnknown("bool")
            return (a and b) if operator == "&&" else (a or b)
        if operator in {"==", "!="}:
            scalars = (str, Fraction, bool, type(None))
            if not isinstance(left, scalars) or not isinstance(right, scalars):
                return HclUnknown("bool")
            equal = type(left) is type(right) and left == right
            return equal if operator == "==" else not equal
        a, b = _hcl_number(left), _hcl_number(right)
        if a is None or b is None:
            return HclUnknown("bool" if operator in {"<", ">", "<=", ">="} else "number")
        if operator in {"<", ">", "<=", ">="}:
            return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[operator]
        if operator == "/" and not b:
            raise HclError("division by zero")
        result = {"+": add, "-": sub, "*": mul, "/": truediv, "%": _cty_remainder}[operator](a, b)
        return _round_cty_number(result)
    except HclError as error:
        return HclFailure(str(error))


class HclEvaluator:
    """Evaluate expressions of one module: locals resolve lazily (cycles are unknown),
    variables are unknown values of their declared type, and ``each.key``/``each.value``
    are taken from ``iterators``."""

    def __init__(
        self,
        local_values: dict[str, str] | None = None,
        variable_types: dict[str, str] | None = None,
        iterators: dict[str, Any] | None = None,
    ) -> None:
        self.local_values = local_values or {}
        self.variable_types = variable_types or {}
        self.iterators = iterators or {}
        self.locals: dict[str, Any] = {}

    def evaluate(self, expression: str) -> Any:
        """The value, an HclFailure, or HclUnknown when the syntax is not modelled.
        Raises HclError when an expression exceeds the verifier's bounds."""
        try:
            return self.evaluate_tree(hcl_parse(expression.strip()))
        except HclUnsupported:
            return HclUnknown()

    def _root_attribute(self, root: str, name: str) -> Any:
        if root == "var":
            constraint = self.variable_types.get(name)
            return HclUnknown(hcl_type(constraint) if constraint is not None else "any")
        if root == "each":
            return self.iterators.get(name, HclUnknown())
        if root == "count" and name == "index":
            return HclUnknown("number_int")
        return HclUnknown()

    def evaluate_tree(self, root: HclNode) -> Any:
        values: list[Any] = []
        stack: list[tuple[Any, bool]] = [(root, False)]
        resolving: list[str] = []
        steps = 0
        while stack:
            node, done = stack.pop()
            steps += 1
            if steps > HCL_MAX_STEPS:
                raise HclError("expression evaluation exceeds verifier bound")
            if isinstance(node, tuple) and node[0] == "cond_test":
                cond_node = node[1]
                cond_val = values.pop()
                if isinstance(cond_val, HclFailure):
                    values.append(cond_val)
                    continue
                try:
                    cond_bool = _hcl_bool(cond_val)
                except HclError as error:
                    values.append(HclFailure(str(error)))
                    continue
                if cond_bool is None:
                    stack.append((("cond_unknown", cond_node), True))
                    stack.append((cond_node.children[2], False))
                    stack.append((cond_node.children[1], False))
                else:
                    selected_child = cond_node.children[1] if cond_bool else cond_node.children[2]
                    unselected_child = cond_node.children[2] if cond_bool else cond_node.children[1]
                    stack.append((("cond_selected", unselected_child), True))
                    stack.append((selected_child, False))
                continue
            if isinstance(node, tuple) and node[0] == "cond_selected":
                unselected_child = node[1]
                selected_val = values.pop()
                if isinstance(selected_val, HclFailure):
                    values.append(selected_val)
                    continue
                # Evaluate the unselected branch solely to unify types; if the unselected branch
                # raises a runtime error (e.g. out-of-bounds index), Terraform treats its type as
                # dynamic and returns the selected value without failing.
                stack.append((("cond_unselected", selected_val), True))
                stack.append((unselected_child, False))
                continue
            if isinstance(node, tuple) and node[0] == "cond_unselected":
                selected_val = node[1]
                unselected_val = values.pop()
                if isinstance(unselected_val, HclFailure):
                    values.append(selected_val)
                    continue
                unified = _hcl_unify_types([hcl_type_of(selected_val), hcl_type_of(unselected_val)], "conditional")
                if isinstance(unified, HclFailure):
                    values.append(unified)
                else:
                    try:
                        values.append(_hcl_convert_value(selected_val, unified))
                    except HclError as error:
                        values.append(HclFailure(str(error)))
                continue
            if isinstance(node, tuple) and node[0] == "cond_unknown":
                false_val = values.pop()
                true_val = values.pop()
                if isinstance(true_val, HclFailure):
                    values.append(true_val)
                elif isinstance(false_val, HclFailure):
                    values.append(false_val)
                else:
                    unified = _hcl_unify_types([hcl_type_of(true_val), hcl_type_of(false_val)], "conditional")
                    values.append(unified if isinstance(unified, HclFailure) else HclUnknown(unified))
                continue
            if isinstance(node, str):  # a local's value is complete
                self.locals[node] = values[-1]
                resolving.pop()
                continue
            if done:
                count = len(node.children)
                arguments = values[len(values) - count:]
                del values[len(values) - count:]
                values.append(_hcl_operation(node, arguments))
                continue
            if node.kind == "literal":
                values.append(node.value)
            elif node.kind == "ref":
                values.append(HclUnknown())
            elif node.kind == "cond":
                stack.append((("cond_test", node), True))
                stack.append((node.children[0], False))
            elif node.kind == "attr" and node.children[0].kind == "ref" and node.children[0].value == "local":
                name = node.value
                if name in self.locals:
                    values.append(self.locals[name])
                elif name in resolving or name not in self.local_values:
                    values.append(HclUnknown())
                else:
                    if len(resolving) >= HCL_MAX_DEPTH:
                        raise HclError("local value chain exceeds verifier bound")
                    try:
                        tree = hcl_parse(self.local_values[name].strip())
                    except HclUnsupported:
                        values.append(HclUnknown())
                        continue
                    resolving.append(name)
                    stack.append((name, True))
                    stack.append((tree, False))
            elif node.kind == "attr" and node.children[0].kind == "ref" and node.children[0].value in {"var", "each", "count"}:
                values.append(self._root_attribute(node.children[0].value, node.value))
            else:
                stack.append((node, True))
                stack.extend((child, False) for child in reversed(node.children))
        return values[-1]


def _range_analysis(
    arg_str: str,
    local_values: dict[str, str] | None = None,
    variable_types: dict[str, str] | None = None,
) -> tuple[str, str | None]:
    """(element kind, collection error) of ``range(arg_str)``: 'count' when every generated
    number is a valid count index, otherwise 'invalid'."""
    try:
        value = HclEvaluator(local_values, variable_types).evaluate(f"range({arg_str})")
    except HclError as error:
        return "invalid", f"invalid range(...) call: {error}"
    if isinstance(value, HclFailure):
        return "invalid", value.message
    return ("count" if value == HclUnknown(("list", "number_int")) else "invalid"), None


HclBinding = tuple[Any, Any]


def _hcl_bindings(value: Any) -> list[HclBinding] | None:
    """The (each.key, each.value) pairs a for_each value iterates; values of unknown collections
    are represented by their element types. None when the collection itself is unknown."""
    hcl_type = hcl_type_of(value)
    if isinstance(value, HclSeq):
        if value.kind == "set":
            pairs = [(item, item) for item in value.items]
        else:
            pairs = [(Fraction(index), item) for index, item in enumerate(value.items)]
    elif isinstance(value, HclObj):
        pairs = list(value.items)
    elif hcl_type == "any":
        return None
    else:
        kind, element = hcl_type
        if kind == "tuple":
            pairs = [(Fraction(index), HclUnknown(item)) for index, item in enumerate(element)]
        elif kind == "object":
            pairs = [(name, HclUnknown(item)) for name, item in element]
        else:
            key = {"list": HclUnknown("number_int"), "map": HclUnknown("string")}.get(kind, HclUnknown(element))
            pairs = [(key, HclUnknown(element))]
    if not pairs:
        key_type = "string" if hcl_type[0] in {"map", "object"} else "any" if hcl_type[0] == "set" else "number_int"
        pairs = [(HclUnknown(key_type), HclUnknown())]
    unique = list(dict.fromkeys(((hcl_type_of(k), k, hcl_type_of(v), v) for k, v in pairs)))
    if len(unique) > HCL_MAX_BINDINGS:
        unique = list(dict.fromkeys((key_type, HclUnknown(key_type), value_type, HclUnknown(value_type))
                                    for key_type, _, value_type, _ in unique))
    return [(key, item) for _, key, _, item in unique]


def import_iteration(
    expression: str, local_values: dict[str, str] | None = None, variable_types: dict[str, str] | None = None,
) -> tuple[list[HclBinding] | None, str | None]:
    """Iteration bindings of an import ``for_each`` and the collection error, if any."""
    try:
        value = HclEvaluator(local_values, variable_types).evaluate(expression)
    except HclError as error:
        return None, str(error)
    if isinstance(value, HclFailure):
        return None, value.message
    hcl_type = hcl_type_of(value)
    if hcl_type != "any" and not isinstance(hcl_type, tuple):
        return None, f"must be a collection, not {_hcl_type_name(hcl_type)}"
    return _hcl_bindings(value), None


def import_index_kind(
    expression: str,
    bindings: list[HclBinding] | None = None,
    local_values: dict[str, str] | None = None,
    variable_types: dict[str, str] | None = None,
) -> str | None:
    """Classify an instance index over every for_each iteration: 'count', 'for_each',
    'invalid' (wrong or inconsistent type, or an evaluation error) or None (unknown)."""
    if not expression.strip():
        return "invalid"
    try:
        tree = hcl_parse(expression.strip())
    except HclUnsupported:
        return None
    except HclError:
        return "invalid"
    kinds = []
    for key, item in bindings or [(HclUnknown(), HclUnknown())]:
        try:
            value = HclEvaluator(local_values, variable_types, {"key": key, "value": item}).evaluate_tree(tree)
        except HclError:
            return "invalid"
        if isinstance(value, HclFailure):
            return "invalid"
        kinds.append(hcl_index_kind(value))
    return _hcl_combined_kind(kinds)


def terraform_import_target(
    code: str, blank: str, start: int, end: int, pairs: dict[int, int],
    directory: Path, modules: dict[Path, TerraformModule], index_kind: Callable[[str], str | None],
) -> str | None:
    """Resolve the declaration and compare its repetition mode with the instance index."""
    cursor = start
    segments: list[tuple[str, str | None]] = []
    while (segment := hcl_address_segment(code, blank, cursor, end, pairs, allow_index=len(segments) % 2 == 1)) is not None:
        name, cursor, seg_index = segment
        segments.append((name, seg_index))
        dot = re.match(r"\s*\.", blank[cursor:end])
        if not dot:
            break
        cursor += dot.end()
        if not blank[cursor:end].strip():
            return "import.to is not a resource address"
    if blank[cursor:end].strip():
        return "import.to is not a resource address"
    address = ".".join(name for name, _ in segments)

    def repetition_failure(subject: str, repetition: str | None, index: str | None) -> str | None:
        if repetition is None:
            return None if index is None else f"import.to singleton {subject} must omit its instance index"
        expected = "an integer index" if repetition == "count" else "a string key"
        if index is None or index_kind(index) not in {None, repetition}:
            return f"import.to {repetition} {subject} requires {expected}"
        return None

    while len(segments) >= 4 and segments[0][0] == "module":
        name, mod_index = segments[1]
        source, mod_keys = modules[directory].modules.get(name, (None, []))
        child_dir = (directory / source).resolve() if source and source.startswith(("./", "../")) else None
        if child_dir not in modules:
            return f"import.to cannot resolve module.{name} in {address}"
        mod_repetition = next((key for key in mod_keys if key in {"count", "for_each"}), None)
        if failure := repetition_failure(f"module module.{name} in {address}", mod_repetition, mod_index):
            return failure
        directory = child_dir
        segments = segments[2:]
    if len(segments) != 2 or segments[0][0] in HCL_RESERVED_ROOTS:
        return "import.to is not a resource address"
    resources = modules[directory].resources
    resource = f"{segments[0][0]}.{segments[1][0]}"
    if resource not in resources:
        return f"import.to references undeclared resource {address}"
    return repetition_failure(f"resource {address}", resources[resource], segments[1][1])


def terraform_reference_failures(files: dict[Path, str], root: Path) -> list[str]:
    """Per-module static reference check over every .tf file: each ``var.``, ``local.``,
    ``module.<name>[.<output>]``, ``data.<type>.<name>`` and ``<provider>_<type>.<name>``
    reference must resolve to a declaration of the same module (outputs of the called child
    module for ``module.<name>.<output>``), and every module call must pass only declared child
    variables and every child variable without a default. This is what ``terraform validate``
    reports as "Reference to undeclared resource/variable/local/module/output"."""
    by_directory: dict[Path, dict[Path, str]] = {}
    failures = [f"terraform: JSON configuration is forbidden: {path.relative_to(root)}"
                for path in sorted(files) if path.name.endswith(".tf.json")]
    for path, text in files.items():
        if path.suffix == ".tf":
            by_directory.setdefault(path.parent, {})[path] = text
    modules = {directory: TerraformModule(directory, members) for directory, members in by_directory.items()}
    providers = set().union(*(module.providers for module in modules.values())) | {"terraform"}
    def where(path: Path, expr: str, offset: int) -> str:
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = path
        return f"{relative}:{expr.count(chr(10), 0, offset) + 1}"

    for directory, module in sorted(modules.items()):
        failures.extend(module.duplicates)
        children: dict[str, TerraformModule | None] = {}
        for name, (source, arguments) in sorted(module.modules.items()):
            child_dir = (directory / source).resolve() if source and source.startswith(("./", "../")) else None
            child = modules.get(child_dir) if child_dir else None
            children[name] = child
            if source and source.startswith(("./", "../")) and child is None:
                failures.append(f"terraform: module.{name} in {directory.relative_to(root) if directory.is_relative_to(root) else directory} has no local source {source}")
                continue
            if child is None:
                continue
            for argument in arguments:
                if argument not in HCL_META_ARGUMENTS and argument not in child.variables:
                    failures.append(f"terraform: module.{name} passes undeclared variable {argument!r} to {source}")
            for variable, has_default in sorted(child.variables.items()):
                if not has_default and variable not in arguments:
                    failures.append(f"terraform: module.{name} omits required variable {variable!r} of {source}")
        for path, code, blank, expr in module.scanned:
            expression_pairs = hcl_delimiters(expr)
            address_pairs = hcl_delimiters(blank)
            scopes, iterator_declarations, dynamic_each_scopes = hcl_iterators(code, blank, expr, expression_pairs)
            literal_keys = hcl_literal_keys(expr, expression_pairs)
            resource_types = {item.split(".", 1)[0] for item in module.resources}
            reserved = HCL_RESERVED_ROOTS | resource_types | providers
            for lo, _, names in scopes:
                shadowed = names & reserved
                if lo in dynamic_each_scopes:
                    shadowed.discard("each")
                for name in sorted(shadowed):
                    failures.append(f"terraform: {where(path, expr, lo)} iterator shadows reserved root {name}")
            # Repetition expressions are evaluated before instances exist.
            import_targets = set()
            import_each_scopes = []
            for header, start_body, end_body in hcl_block_spans(blank):
                block_kind = header[1]
                if block_kind == "import":
                    attributes = hcl_attribute_spans(blank[start_body:end_body])
                    for_each_span = next(((lo, hi) for key, lo, hi in attributes if key == "for_each"), None)
                    bindings, for_each_error = (
                        import_iteration(
                            code[start_body + for_each_span[0]:start_body + for_each_span[1]],
                            module.local_values,
                            module.variable_types,
                        )
                        if for_each_span is not None else (None, None)
                    )

                    def index_kind(index: str, bindings=bindings) -> str | None:
                        return import_index_kind(index, bindings, module.local_values, module.variable_types)

                    if for_each_span is not None:
                        if for_each_error:
                            failures.append(
                                f"terraform: {where(path, expr, start_body + for_each_span[0])} import.for_each {for_each_error}"
                            )
                        spans = [(start_body + lo, start_body + hi) for key, lo, hi in attributes if key in {"to", "id"}]
                        import_each_scopes.extend(spans)
                        scopes.extend((lo, hi, {"each"}) for lo, hi in spans)
                    for key, lo, hi in attributes:
                        if key == "to":
                            start, end = start_body + lo, start_body + hi
                            target_start = start + len(expr[start:end]) - len(expr[start:end].lstrip())
                            import_targets.add(target_start)
                            error = terraform_import_target(
                                code, blank, start, end, address_pairs, directory, modules, index_kind,
                            )
                            if error:
                                failures.append(f"terraform: {where(path, expr, start)} {error}")
                elif block_kind in {"resource", "data", "module"}:
                    for key, lo, hi in hcl_attribute_spans(blank[start_body:end_body]):
                        if key in {"count", "for_each"}:
                            names = {"count" if key == "count" else "each"}
                            scopes.extend(((start_body, start_body + lo, names), (start_body + hi, end_body, names)))
            headers = [(match.start(), match.end()) for match in BLOCK_HEADER.finditer(blank)]
            for match in re.finditer(rf"{HCL_IDENT}|[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", expr):
                start, end = match.span()
                kind = match[0]
                if ((kind[0].isascii() and kind[0].isdigit()) or start in import_targets or start in iterator_declarations or start in literal_keys or
                        any(lo <= start < hi for lo, hi in headers)):
                    continue
                previous = start - 1
                while previous >= 0 and expr[previous].isspace():
                    previous -= 1
                if previous >= 0 and expr[previous] == ".":
                    continue
                attribute = re.match(rf"\s*\.\s*({HCL_IDENT})", expr[end:])
                location = where(path, expr, start)
                if kind == "each" and any(lo <= start < hi for lo, hi in import_each_scopes):
                    if not attribute or attribute[1] not in {"key", "value"}:
                        failures.append(f"terraform: {location} import may reference only each.key or each.value")
                    continue
                if kind in HCL_BUILTIN_ROOTS or any(lo <= start < hi and kind in names for lo, hi, names in scopes):
                    continue
                if attribute is None:
                    following = expr[end:].lstrip()
                    if (kind not in HCL_KEYWORDS and not following.startswith("(") and
                            not re.match(r"=(?!=|>)", following)):
                        failures.append(f"terraform: {location} references unresolved root {kind}")
                    continue
                name = attribute[1]
                suffix = end + attribute.end()
                if kind in {"var", "local"}:
                    if name not in (module.variables if kind == "var" else module.locals):
                        failures.append(f"terraform: {location} references undeclared {kind}.{name}")
                elif kind == "module":
                    if name not in module.modules:
                        failures.append(f"terraform: {location} references undeclared module.{name}")
                        continue
                    child = children.get(name)
                    if child is None:
                        continue
                    if {"count", "for_each"} & set(module.modules[name][1]):
                        opening = suffix + len(expr[suffix:]) - len(expr[suffix:].lstrip())
                        if expr[opening:opening + 1] == "[":
                            suffix = expression_pairs.get(opening, opening) + 1
                    output = re.match(rf'\s*(?:\.\s*({HCL_IDENT})|\[\s*"(?:[^"\\]|\\.)*"\s*\])', code[suffix:])
                    if output:
                        key = output[1]
                        if key is None:
                            key = re.search(r'"([^"]*)"', output[0])[1]
                        if key not in child.outputs:
                            failures.append(f"terraform: {location} references module.{name}.{key}, which {module.modules[name][0]} does not output")
                elif kind == "data":
                    data_name = re.match(rf"\s*\.\s*({HCL_IDENT})", expr[suffix:])
                    if data_name and f"{name}.{data_name[1]}" not in module.data:
                        failures.append(f"terraform: {location} references undeclared data.{name}.{data_name[1]}")
                elif kind in {"count", "each"}:
                    failures.append(f"terraform: {location} references {kind}.{name} outside its repetition scope")
                elif kind in providers:
                    continue
                elif f"{kind}.{name}" not in module.resources:
                    failures.append(f"terraform: {location} references unresolved root or resource {kind}.{name}")
    return failures


def terraform_files(root: Path) -> dict[Path, str]:
    return {
        path: path.read_text(encoding="utf-8")
        for path in sorted((*root.rglob("*.tf"), *root.rglob("*.tf.json")))
        if ".terraform" not in path.relative_to(root).parts
    }


def strict_mode_guard_failures(files: dict[Path, str], root: Path) -> list[str]:
    """The VPC CNI may run NETWORK_POLICY_ENFORCING_MODE=strict only behind
    platform_network_policies_installed (default false), so the platform NetworkPolicies are
    applied before strict mode is switched on."""
    failures: list[str] = []
    kubernetes_dir = root / "modules/kubernetes"

    def blocks_in(directory: Path) -> list[tuple[str, list[str], str]]:
        return [block for path, source in files.items() if path.parent == directory and path.suffix == ".tf"
                for block in hcl_blocks(*blank_hcl(source))]

    kubernetes = blocks_in(kubernetes_dir)
    root_blocks = blocks_in(root)
    variable = "platform_network_policies_installed"
    for label, blocks in (("modules/kubernetes", kubernetes), ("root", root_blocks)):
        declaration = dict(hcl_attributes(named_block(blocks, "variable", variable)))
        if declaration.get("type") != "bool" or declaration.get("default") != "false":
            failures.append(f"terraform strict guard: {label} {variable} must be a bool defaulting to false")

    modes = [compact_hcl(value) for kind, _, body in kubernetes if kind == "locals"
             for key, value in hcl_attributes(body) if key == "network_policy_enforcing_mode"]
    if modes != ['var.platform_network_policies_installed?"strict":"standard"']:
        failures.append("terraform strict guard: network_policy_enforcing_mode must use the guarded strict/standard conditional")

    config, env = addon_configuration(kubernetes)
    if (config.get("enableNetworkPolicy") != '"true"' or
            compact_hcl(env.get("NETWORK_POLICY_ENFORCING_MODE", "")) != "local.network_policy_enforcing_mode"):
        failures.append("terraform strict guard: VPC CNI configuration must set NETWORK_POLICY_ENFORCING_MODE once from the guarded local")

    module = dict(hcl_attributes(named_block(root_blocks, "module", "kubernetes")))
    if module.get(variable) != f"var.{variable}":
        failures.append("terraform strict guard: module.kubernetes does not receive var.platform_network_policies_installed")
    return failures


def missing_tools(terraform: str | None, mirror: Path | None, helm: str | None) -> list[str]:
    return [name for name, available in (
        ("terraform", terraform), ("Terraform provider mirror (BGOW_TERRAFORM_PLUGIN_DIR)", mirror), ("helm", helm),
    ) if not available]


def provider_mirror() -> Path | None:
    configured = os.environ.get("BGOW_TERRAFORM_PLUGIN_DIR")
    path = (Path(configured) if configured else TERRAFORM / ".terraform/providers").resolve()
    return path if path.is_dir() and any(
        item.is_file() for item in path.rglob("terraform-provider-*")
    ) else None


CHILD_SUBNET_IMPORT = """
import {
  for_each = { example = { index = 0, id = "subnet-0123456789abcdef0" } }
  to       = module.network.aws_subnet.services[each.value.index]
  id       = each.value.id
}
"""


def terraform_validate(findings: Findings, terraform: str, plugin_dir: Path) -> None:
    """Validate an isolated copy using only the supplied offline provider mirror."""
    with tempfile.TemporaryDirectory(prefix="bgow-tf-validate-") as scratch:
        work = Path(scratch) / "terraform"
        shutil.copytree(TERRAFORM, work, ignore=shutil.ignore_patterns(".terraform", "*.tfstate*"))
        init = subprocess.run(
            [terraform, f"-chdir={work}", "init", "-backend=false", "-input=false", "-no-color", f"-plugin-dir={plugin_dir}"],
            capture_output=True, text=True, check=False,
        )
        findings.check(init.returncode == 0, f"terraform init -backend=false failed: {(init.stdout + init.stderr)[-800:]}")
        if init.returncode != 0:
            return
        command = [terraform, f"-chdir={work}", "validate", "-no-color"]
        validate = subprocess.run(command, capture_output=True, text=True, check=False)
        findings.check(validate.returncode == 0, f"terraform validate failed: {(validate.stdout + validate.stderr)[-1500:]}")
        print(f"terraform: validate ran against {plugin_dir} (exit {validate.returncode})")
        (work / "verify_deploy_import_fixture.tf").write_text(CHILD_SUBNET_IMPORT, encoding="utf-8")
        validate = subprocess.run(command, capture_output=True, text=True, check=False)
        findings.check(validate.returncode == 0, f"terraform validate repeated child import: {(validate.stdout + validate.stderr)[-1500:]}")


def interface_endpoint_policy_is_scoped(locals_attributes: list[tuple[str, str]], endpoint: dict[str, str]) -> bool:
    region = "${data.aws_region.current.name}"
    account = "${data.aws_caller_identity.current.account_id}"

    def statement(actions: str, resource: str, *, trailing_comma: bool = False) -> str:
        action_list = ",".join(f'"{action}"' for action in actions.split())
        if trailing_comma:
            action_list += ","
        return f'{{Action=[{action_list}],Resource="{resource}"}}'

    def statements(*items: str) -> str:
        return "[" + ",".join(items) + ",]"

    expected = {
        "ecr.api": "local.ecr_pull",
        "ecr.dkr": "local.ecr_pull",
        "sts": statements(
            statement("sts:AssumeRole sts:AssumeRoleWithWebIdentity sts:TagSession", f"arn:aws:iam::{account}:role/*"),
            statement("sts:GetCallerIdentity", "*"),
        ),
        "ec2": statements(statement(
            "ec2:DescribeAvailabilityZones ec2:DescribeInstances ec2:DescribeInstanceTypes "
            "ec2:DescribeNetworkInterfaces ec2:DescribeSubnets ec2:DescribeTags "
            "ec2:DescribeVolumes ec2:DescribeVolumesModifications ec2:DescribeSnapshots "
            "ec2:AssignPrivateIpAddresses ec2:UnassignPrivateIpAddresses "
            "ec2:CreateNetworkInterface ec2:AttachNetworkInterface ec2:DetachNetworkInterface "
            "ec2:DeleteNetworkInterface ec2:ModifyNetworkInterfaceAttribute "
            "ec2:CreateTags ec2:DeleteTags ec2:CreateVolume ec2:DeleteVolume "
            "ec2:AttachVolume ec2:DetachVolume ec2:ModifyVolume ec2:EnableFastSnapshotRestores "
            "ec2:CreateSnapshot ec2:DeleteSnapshot ec2:LockSnapshot", "*", trailing_comma=True,
        )),
        "logs": statements(
            statement("logs:DescribeLogGroups", "*"),
            statement("logs:CreateLogStream logs:DescribeLogStreams logs:PutLogEvents",
                      f"arn:aws:logs:{region}:{account}:log-group:*"),
        ),
        "secretsmanager": statements(statement(
            "secretsmanager:DescribeSecret secretsmanager:GetSecretValue", f"arn:aws:secretsmanager:{region}:{account}:secret:*",
        )),
        "eks-auth": statements(statement(
            "eks-auth:AssumeRoleForPodIdentity", f"arn:aws:eks:{region}:{account}:cluster/${{var.name_prefix}}-cluster",
        )),
    }
    pins: dict[str, list[str]] = {
        "interface_vpc_endpoint_permissions": [], "ecr_pull": [], "ecr_repository_arn": [],
    }
    for key, value in locals_attributes:
        if key in pins:
            pins[key].append(value)
    if any(len(values) != 1 for values in pins.values()):
        return False
    permissions = hcl_object(pins["interface_vpc_endpoint_permissions"][0])
    return (
        permissions is not None
        and {key: compact_hcl(value) for key, value in permissions.items()} == expected
        and compact_hcl(pins["ecr_pull"][0]) == (
            '[{Action=["ecr:GetAuthorizationToken"],Resource="*"},'
            '{Action=["ecr:BatchCheckLayerAvailability","ecr:BatchGetImage","ecr:GetDownloadUrlForLayer"],'
            'Resource=local.ecr_repository_arn},]'
        )
        and pins["ecr_repository_arn"][0] == f'"arn:aws:ecr:{region}:*:repository/*"'
        and endpoint.get("for_each") == "local.interface_vpc_endpoint_permissions"
        and compact_hcl(endpoint.get("policy", "")) == (
            'jsonencode({Version="2012-10-17"Statement=[forpermissionineach.value:merge(permission,'
            '{Effect="Allow"Principal="*"})]})'
        )
    )


def _hcl_action_set(expr: str) -> set[str] | None:
    single = hcl_static_string(expr)
    if single is not None:
        return {single}
    items = hcl_tuple(expr)
    if items is None:
        return None
    actions: set[str] = set()
    for item in items:
        val = hcl_static_string(item)
        if val is None:
            return None
        actions.add(val)
    return actions


def _iam_policy_statements(body: str) -> list[dict[str, str]]:
    attrs = dict(hcl_attributes(body))
    match = re.fullmatch(r"jsonencode\s*\((.*)\)", attrs.get("policy", "").strip(), re.DOTALL)
    if not match:
        return []
    policy_obj = hcl_object(match[1]) or {}
    statements = [hcl_object(stmt) for stmt in hcl_tuple(policy_obj.get("Statement", "")) or []]
    return [stmt for stmt in statements if stmt is not None] if all(statements) else []


@dataclass(frozen=True)
class IamExpr:
    """A non-static HCL expression/reference (distinct from a quoted static string literal)."""
    expr: str


def _iam_scalar(expression: str) -> str | IamExpr:
    """A policy value normalised for comparison: static quoted strings and HCL booleans by
    string value; computed expressions (templates, resource references) wrapped in IamExpr so
    a quoted literal like '"aws_kms_key.pv_ebs.arn"' never matches reference aws_kms_key.pv_ebs.arn."""
    compact = compact_hcl(expression)
    static = hcl_static_string(compact)
    if static is not None:
        return static
    if compact in {"true", "false"}:
        return compact
    return IamExpr(compact)


def _iam_condition(stmt: dict[str, str]) -> dict[str, dict[str, str | IamExpr]] | None:
    """Condition operators and their keys, None when absent or not a literal object."""
    if "Condition" not in stmt:
        return None
    operators = hcl_object(stmt["Condition"]) or {}
    return {operator: {key: _iam_scalar(value) for key, value in (hcl_object(entries, arbitrary_keys=True) or {}).items()}
            for operator, entries in operators.items()}


EBS_KEY_USE_ACTIONS = frozenset({
    "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey",
})
EBS_CSI_GRANT_ACTIONS = frozenset({"kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant"})
EBS_KEY_USE_OPERATIONS = frozenset({
    "kms:Encrypt", "kms:Decrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo", "kms:DescribeKey",
    "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext",
    "kms:GenerateDataKeyPair", "kms:GenerateDataKeyPairWithoutPlaintext",
})
KMS_ACCOUNT_DELEGATION = {
    "Sid": '"EnableRootAccountPermissions"',
    "Effect": '"Allow"',
    "Principal": '{AWS="arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"}',
    "Action": '"kms:*"',
    "Resource": '"*"',
}
AUTOSCALING_SERVICE_ROLE = (
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/"
    "autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
)
GRANT_FOR_AWS_RESOURCE = {"Bool": {"kms:GrantIsForAWSResource": "true"}}
IAM_ALLOW_KEYS = {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"}


@dataclass(frozen=True)
class KmsAllowRule:
    """One reviewed Allow statement shape. Statement actions must be a subset of ``actions``
    and, across the policy, the matching statements must grant all of them."""
    actions: frozenset[str]
    resource: str | IamExpr
    condition: dict[str, dict[str, str | IamExpr]] | None = None  # None: the statement has no Condition
    principal: str | IamExpr | None = None  # None: identity policy, the statement has no Principal


@dataclass(frozen=True)
class KmsPolicyProfile:
    """Exact allowlist for a key or identity policy. ``rules`` None accepts any Allow whose
    kms:CreateGrant is scoped to AWS resources; ``delegations`` None does not special-case
    the account delegation statement."""
    rules: tuple[KmsAllowRule, ...] | None = None
    protected: frozenset[str] = frozenset()
    delegations: int | None = None
    forbidden_principal: str | None = None
    unconditional: bool = False


NODE_EBS_KMS_PROFILE = KmsPolicyProfile(
    rules=tuple(
        KmsAllowRule(actions, '*', {"ArnEquals": {"aws:PrincipalArn": IamExpr(f'"{AUTOSCALING_SERVICE_ROLE}"')}, **extra}, "*")
        for actions, extra in ((EBS_KEY_USE_ACTIONS, {}), (frozenset({"kms:CreateGrant"}), GRANT_FOR_AWS_RESOURCE))
    ),
    protected=EBS_KEY_USE_OPERATIONS | {"kms:CreateGrant"},
    delegations=1,
    # Naming the service-linked role as principal breaks key creation before the role exists.
    forbidden_principal=AUTOSCALING_SERVICE_ROLE,
    unconditional=True,
)
PV_EBS_KMS_PROFILE = KmsPolicyProfile(
    rules=(), protected=EBS_KEY_USE_OPERATIONS | EBS_CSI_GRANT_ACTIONS, delegations=1, unconditional=True,
)
EBS_CSI_IAM_KMS_PROFILE = KmsPolicyProfile(
    rules=(
        KmsAllowRule(EBS_KEY_USE_ACTIONS, IamExpr("aws_kms_key.pv_ebs.arn")),
        KmsAllowRule(EBS_CSI_GRANT_ACTIONS, IamExpr("aws_kms_key.pv_ebs.arn"), GRANT_FOR_AWS_RESOURCE),
    ),
    protected=EBS_KEY_USE_OPERATIONS | EBS_CSI_GRANT_ACTIONS,
    delegations=0,
    unconditional=True,
)
IAM_GRANT_SCOPE_PROFILE = KmsPolicyProfile()

EFS_CSI_DESCRIBE_AZ_ACTIONS = frozenset({"ec2:DescribeAvailabilityZones"})
EFS_CSI_DESCRIBE_ACTIONS = frozenset({
    "elasticfilesystem:DescribeAccessPoints",
    "elasticfilesystem:DescribeFileSystems",
    "elasticfilesystem:DescribeMountTargets",
})
EFS_CSI_CREATE_ACTIONS = frozenset({
    "elasticfilesystem:CreateAccessPoint",
    "elasticfilesystem:TagResource",
})
EFS_CSI_DELETE_ACTIONS = frozenset({"elasticfilesystem:DeleteAccessPoint"})
EFS_CSI_ACCESS_POINT_ARN = (
    '"arn:aws:elasticfilesystem:${data.aws_region.current.name}:'
    '${data.aws_caller_identity.current.account_id}:access-point/*"'
)
EFS_CSI_REQUEST_TAG_COND = {"StringEquals": {"aws:RequestTag/efs.csi.aws.com/cluster": "true"}}
EFS_CSI_RESOURCE_TAG_COND = {"StringEquals": {"aws:ResourceTag/efs.csi.aws.com/cluster": "true"}}


def _iam_resource_set(expression: str) -> frozenset[str | IamExpr] | None:
    """Normalise a scalar or literal tuple IAM Resource expression to a frozenset."""
    items = hcl_tuple(expression)
    if items is not None:
        return frozenset(_iam_scalar(item) for item in items) if items else None
    compact = compact_hcl(expression)
    return frozenset({_iam_scalar(compact)}) if compact else None


def efs_csi_policy_valid(body: str) -> bool:
    """Verify the least-privilege EFS CSI inline role policy allows only the exact reviewed
    actions scoped to aws_efs_file_system.trust_archive.arn and cluster-tagged access points."""
    if {"count", "for_each"} & dict(hcl_attributes(body)).keys():
        return False
    statements = _iam_policy_statements(body)
    if not statements:
        return False
    ap_expr = IamExpr(EFS_CSI_ACCESS_POINT_ARN)
    fs_and_ap = frozenset({IamExpr("aws_efs_file_system.trust_archive.arn"), ap_expr})
    rules: tuple[tuple[frozenset[str], frozenset[str | IamExpr], dict | None], ...] = (
        (EFS_CSI_DESCRIBE_AZ_ACTIONS, frozenset({"*"}), None),
        (EFS_CSI_DESCRIBE_ACTIONS, fs_and_ap, None),
        (EFS_CSI_CREATE_ACTIONS, fs_and_ap, EFS_CSI_REQUEST_TAG_COND),
        (EFS_CSI_DELETE_ACTIONS, frozenset({ap_expr}), EFS_CSI_RESOURCE_TAG_COND),
    )
    granted: list[set[str]] = [set() for _ in rules]
    for stmt in statements:
        if hcl_static_string(stmt.get("Effect", "")) != "Allow":
            return False
        if not set(stmt) <= IAM_ALLOW_KEYS or "Principal" in stmt or "NotAction" in stmt:
            return False
        actions = _hcl_action_set(stmt.get("Action", ""))
        resources = _iam_resource_set(stmt.get("Resource", ""))
        condition = _iam_condition(stmt)
        if not actions or not resources:
            return False
        match = next(
            (idx for idx, (allowed_actions, expected_res, expected_cond) in enumerate(rules)
             if actions <= allowed_actions and resources == expected_res and condition == expected_cond),
            None,
        )
        if match is None:
            return False
        granted[match] |= actions
    return all(seen == allowed_actions for (allowed_actions, _, _), seen in zip(rules, granted))


def _kms_grant_is_scoped(actions: set[str], condition: dict[str, dict[str, str | IamExpr]] | None) -> bool:
    if not any(fnmatchcase("kms:creategrant", action.lower()) for action in actions):
        return True
    return (condition or {}).get("Bool", {}).get("kms:GrantIsForAWSResource") == "true"


def _kms_deny_can_block(stmt: dict[str, str], required: frozenset[str]) -> bool:
    # A conditional deny can still override an allow. Only accept denies whose
    # action scope proves they cannot affect any required operation.
    field = "NotAction" if "NotAction" in stmt else "Action"
    actions = _hcl_action_set(stmt.get(field, ""))
    if not actions or ("Action" in stmt and "NotAction" in stmt):
        return True
    negated = field == "NotAction"
    return any(
        any(fnmatchcase(action.lower(), pattern.lower()) for pattern in actions) != negated
        for action in required
    )


def kms_policy_valid(body: str, profile: KmsPolicyProfile) -> bool:
    """Evaluate a ``jsonencode`` key or identity policy (the ``policy`` attribute of ``body``)
    against one profile: no Deny may block a protected operation, every Allow must match a
    reviewed rule (or, without rules, scope kms:CreateGrant), and each rule is fully granted."""
    if profile.unconditional and {"count", "for_each"} & dict(hcl_attributes(body)).keys():
        return False
    statements = _iam_policy_statements(body)
    if not statements:
        return False
    granted: list[set[str]] = [set() for _ in profile.rules or ()]
    delegations = 0
    for stmt in statements:
        principals = compact_hcl(stmt.get("Principal", "") + stmt.get("NotPrincipal", ""))
        if profile.forbidden_principal and profile.forbidden_principal in principals:
            return False
        effect = hcl_static_string(stmt.get("Effect", ""))
        if effect == "Deny":
            if profile.protected and _kms_deny_can_block(stmt, profile.protected):
                return False
            continue
        if profile.delegations is not None and {key: compact_hcl(value) for key, value in stmt.items()} == KMS_ACCOUNT_DELEGATION:
            delegations += 1
            continue
        actions = _hcl_action_set(stmt.get("Action", ""))
        condition = _iam_condition(stmt)
        if effect != "Allow" or not actions or "NotAction" in stmt or not _kms_grant_is_scoped(actions, condition):
            return False
        if profile.rules is None:
            continue
        principal = _iam_scalar(stmt["Principal"]) if "Principal" in stmt else None
        match = next((index for index, rule in enumerate(profile.rules)
                      if set(stmt) <= IAM_ALLOW_KEYS and actions <= rule.actions and principal == rule.principal
                      and _iam_scalar(stmt.get("Resource", "")) == rule.resource and condition == rule.condition), None)
        if match is None:
            return False
        granted[match] |= actions
    return ((profile.delegations is None or delegations == profile.delegations)
            and all(actions == rule.actions for rule, actions in zip(profile.rules or (), granted)))


@dataclass(frozen=True)
class PinnedRole:
    description: str
    attachments: tuple[tuple[str, str], ...]  # (reviewed attachment resource, managed policy path)

    @property
    def arns(self) -> set[str]:
        return {f"arn:aws:iam::aws:policy/{policy}" for _, policy in self.attachments}

    @property
    def allowed(self) -> str:
        return ", ".join(policy.rsplit("/", 1)[-1] for _, policy in self.attachments)


PINNED_IAM_ROLES = {
    "ebs_csi": PinnedRole("EBS CSI role", (("ebs_csi", "service-role/AmazonEBSCSIDriverPolicy"),)),
    "efs_csi": PinnedRole("EFS CSI role", ()),
    "cluster": PinnedRole("EKS cluster role", (("cluster_policy", "AmazonEKSClusterPolicy"),
                                               ("pod_resource_controller", "AmazonEKSVPCResourceController"))),
    "nodes": PinnedRole("EKS node role", (("node_worker", "AmazonEKSWorkerNodePolicy"), ("node_cni", "AmazonEKS_CNI_Policy"),
                                          ("node_ecr_readonly", "AmazonEC2ContainerRegistryReadOnly"))),
}
# Managed-policy attachment resource types and the attribute naming their target role(s).
IAM_ATTACHMENT_ROLE_FIELDS = {
    "aws_iam_role_policy_attachment": "role",
    "aws_iam_policy_attachment": "roles",
    "aws_iam_role_policy_attachments_exclusive": "role_name",
}


@dataclass(frozen=True)
class IamAttachment:
    """One managed-policy binding, normalised across the attachment resource types."""
    location: str  # "<file> <resource name>"
    roles: frozenset[str]  # pinned roles it targets
    arns: frozenset[str] | None  # attached ARNs; None when not statically known
    exclusive: bool
    unconditional: bool


def iam_role_failures(files: dict[Path, str], root: Path) -> list[str]:
    """Collect every IAM role binding (managed policy attachments, exclusive attachment sets,
    role-level managed_policy_arns, inline and standalone policies) across all modules —
    propagating module input/output bindings across module boundaries iteratively — and
    verify the pinned roles against their reviewed allowlist and KMS grant profiles."""
    kubernetes_dir = root / "modules/kubernetes"
    by_dir: dict[Path, dict[Path, str]] = {}
    for path, source in sorted(files.items()):
        if path.suffix == ".tf":
            by_dir.setdefault(path.parent, {})[path] = source
    tf_modules = {directory: TerraformModule(directory, members) for directory, members in by_dir.items()}
    blocks_by_dir: dict[Path, list[tuple[Path, str, list[str], str]]] = {
        directory: [
            (path, kind, labels, body)
            for path, source in sorted(members.items())
            for kind, labels, body in hcl_blocks(*blank_hcl(source))
        ]
        for directory, members in by_dir.items()
    }
    reviewed = hcl_blocks(*blank_hcl(files.get(kubernetes_dir / "main.tf", "")))
    reviewed_csi_kms = named_block(reviewed, "resource", "aws_iam_role_policy", "ebs_csi_kms")
    reviewed_efs_csi_policy = named_block(reviewed, "resource", "aws_iam_role_policy", "efs_csi")
    role_names = {role: dict(hcl_attributes(named_block(reviewed, "resource", "aws_iam_role", role))).get("name")
                  for role in PINNED_IAM_ROLES}
    failures = []

    # Iteratively instantiate module call tree from root, propagating caller arguments into
    # child module var.<name> bindings and child outputs back to module.<name>.<output>.
    instances: dict[ModuleScope, Path] = {}
    expressions: dict[tuple[ModuleScope, str], list[tuple[ModuleScope, str]]] = {}
    module_children: dict[tuple[ModuleScope, str], list[ModuleScope]] = {}
    data_iam_roles: dict[tuple[ModuleScope, str], str] = {}
    visited_dirs: set[Path] = set()

    def bind_expr(scope: ModuleScope, key: str, target_scope: ModuleScope, expr: str) -> None:
        bucket = expressions.setdefault((scope, key), [])
        entry = (target_scope, expr)
        if entry not in bucket:
            bucket.append(entry)

    pending_calls: list[tuple[Path, ModuleScope, frozenset[Path]]] = [(root, (), frozenset())]
    walk_steps = 0
    while pending_calls:
        walk_steps += 1
        if walk_steps > HCL_MAX_STEPS:
            break
        directory, scope, parents = pending_calls.pop()
        if directory in parents or directory not in blocks_by_dir:
            continue
        instances[scope] = directory
        visited_dirs.add(directory)
        for _, kind, labels, body in blocks_by_dir[directory]:
            attributes = dict(hcl_attributes(body))
            if kind == "locals":
                for name, value in attributes.items():
                    bind_expr(scope, f"local.{name}", scope, value)
            elif kind == "variable" and labels and "default" in attributes:
                if (scope, f"var.{labels[0]}") not in expressions:
                    bind_expr(scope, f"var.{labels[0]}", scope, attributes["default"])
            elif kind == "output" and labels and "value" in attributes:
                bind_expr(scope, f"output.{labels[0]}", scope, attributes["value"])
            elif kind == "data" and len(labels) == 2 and labels[0] == "aws_iam_role":
                if role_name := attributes.get("name"):
                    data_iam_roles[(scope, f"data.aws_iam_role.{labels[1]}")] = role_name
        child_calls: list[tuple[Path, ModuleScope, frozenset[Path]]] = []
        for _, kind, labels, body in blocks_by_dir[directory]:
            if kind != "module" or not labels:
                continue
            attributes = dict(hcl_attributes(body))
            source = hcl_static_string(attributes.get("source", ""))
            if not source or not source.startswith(("./", "../")):
                continue
            child_dir = (directory / source).resolve()
            if child_dir not in blocks_by_dir:
                continue
            mod_name = labels[0]
            child_scope = scope + ((mod_name, None),)
            module_children.setdefault((scope, mod_name), []).append(child_scope)
            for arg_name, arg_val in attributes.items():
                if arg_name not in HCL_META_ARGUMENTS and arg_name != "source":
                    bind_expr(child_scope, f"var.{arg_name}", scope, arg_val)
            child_calls.append((child_dir, child_scope, parents | {directory}))
        pending_calls.extend(reversed(child_calls))

    # Also inspect any .tf directory not reachable via root module calls in its own standalone scope.
    for directory in sorted(blocks_by_dir):
        if directory in visited_dirs:
            continue
        orphan_scope: ModuleScope = ((f"__orphan__:{directory}", None),)
        instances[orphan_scope] = directory
        for _, kind, labels, body in blocks_by_dir[directory]:
            attributes = dict(hcl_attributes(body))
            if kind == "locals":
                for name, value in attributes.items():
                    bind_expr(orphan_scope, f"local.{name}", orphan_scope, value)
            elif kind == "variable" and labels and "default" in attributes:
                bind_expr(orphan_scope, f"var.{labels[0]}", orphan_scope, attributes["default"])
            elif kind == "data" and len(labels) == 2 and labels[0] == "aws_iam_role":
                if role_name := attributes.get("name"):
                    data_iam_roles[(orphan_scope, f"data.aws_iam_role.{labels[1]}")] = role_name

    def target_roles(start_scope: ModuleScope, expression: str) -> set[str]:
        """Pinned roles an expression can name across locals, module inputs (var.*),
        module outputs (module.<name>.<out>), and aws_iam_role data lookups."""
        targets: set[str] = set()
        pending: list[tuple[ModuleScope, str]] = [(start_scope, expression)]
        visited: set[tuple[ModuleScope, str]] = set()
        steps = 0
        while pending:
            steps += 1
            if steps > HCL_MAX_STEPS:
                break
            scope, value = pending.pop()
            key = (scope, value)
            if key in visited:
                continue
            visited.add(key)
            cur_dir = instances.get(scope)
            compact = compact_hcl(value)
            _, _, references = scan_hcl(value)
            for role, name in role_names.items():
                if name and name in compact:
                    targets.add(role)
                elif cur_dir == kubernetes_dir and re.search(
                    rf"\baws_iam_role\s*\.\s*{role}\s*\.\s*(?:name|id|arn)\b", references,
                ):
                    targets.add(role)
            for local_name in re.findall(rf"\blocal\s*\.\s*({HCL_IDENT})", references):
                pending.extend(expressions.get((scope, f"local.{local_name}"), ()))
            for var_name in re.findall(rf"\bvar\s*\.\s*({HCL_IDENT})", references):
                pending.extend(expressions.get((scope, f"var.{var_name}"), ()))
            for mod_name, out_name in re.findall(
                rf"\bmodule\s*\.\s*({HCL_IDENT})(?:\s*\[[^\]]*\])?\s*\.\s*({HCL_IDENT})", references,
            ):
                for child_scope in module_children.get((scope, mod_name), ()):
                    pending.extend(expressions.get((child_scope, f"output.{out_name}"), ()))
            for data_name in re.findall(rf"\bdata\s*\.\s*aws_iam_role\s*\.\s*({HCL_IDENT})\b", references):
                if lookup_expr := data_iam_roles.get((scope, f"data.aws_iam_role.{data_name}")):
                    pending.append((scope, lookup_expr))
        return targets

    def static_arns(expression: str, evaluator: HclEvaluator, *, many: bool) -> frozenset[str] | None:
        try:
            value = evaluator.evaluate(expression)
        except HclError:
            return None
        if isinstance(value, str) and not many:
            return frozenset({value})
        if isinstance(value, HclSeq) and many and all(isinstance(item, str) for item in value.items):
            return frozenset(value.items)
        return None

    attachments: list[IamAttachment] = []
    for scope, directory in sorted(instances.items(), key=lambda item: (str(item[1]), item[0])):
        in_module = directory == kubernetes_dir
        mod_obj = tf_modules.get(directory)
        evaluator = (
            HclEvaluator(mod_obj.local_values, mod_obj.variable_types)
            if mod_obj is not None else HclEvaluator()
        )
        for path, kind, labels, body in blocks_by_dir[directory]:
            if kind != "resource" or len(labels) != 2:
                continue
            resource_type, name = labels
            attributes = dict(hcl_attributes(body))
            location = f"{path.name} {name}"
            if resource_type in IAM_ATTACHMENT_ROLE_FIELDS:
                exclusive = resource_type == "aws_iam_role_policy_attachments_exclusive"
                attachments.append(IamAttachment(
                    location,
                    frozenset(target_roles(scope, attributes.get(IAM_ATTACHMENT_ROLE_FIELDS[resource_type], ""))),
                    static_arns(attributes.get("policy_arns" if exclusive else "policy_arn", ""), evaluator, many=exclusive),
                    exclusive,
                    not {"count", "for_each"} & attributes.keys(),
                ))
            elif resource_type == "aws_iam_role":
                if "managed_policy_arns" in attributes:
                    failures.append(f"terraform: {location} must omit exclusive managed_policy_arns "
                                    "(including []) and declare reviewed managed policy attachments separately")
                pinned_targets = (
                    ({name} if in_module and name in PINNED_IAM_ROLES else set())
                    | target_roles(scope, attributes.get("name", ""))
                )
                for block, _, inline in hcl_blocks(*blank_hcl(body)):
                    if block == "inline_policy":
                        if pinned_targets:
                            failures.append(
                                f"terraform: {location} inline_policy is prohibited on pinned IAM roles {sorted(pinned_targets)}"
                            )
                        elif not kms_policy_valid(inline, IAM_GRANT_SCOPE_PROFILE):
                            failures.append(f"terraform: {location} inline policy must scope kms:CreateGrant with kms:GrantIsForAWSResource=true")
            elif resource_type == "aws_iam_role_policy":
                pinned_targets = target_roles(scope, attributes.get("role", ""))
                if pinned_targets:
                    is_reviewed_ebs_kms = (
                        in_module and name == "ebs_csi_kms" and body == reviewed_csi_kms and pinned_targets == {"ebs_csi"}
                    )
                    is_reviewed_efs_csi = (
                        in_module and name == "efs_csi" and body == reviewed_efs_csi_policy and pinned_targets == {"efs_csi"}
                    )
                    if not (is_reviewed_ebs_kms or is_reviewed_efs_csi):
                        failures.append(
                            f"terraform: {location} unreviewed role policy on pinned IAM role(s) {sorted(pinned_targets)} is prohibited"
                        )
                elif not kms_policy_valid(body, IAM_GRANT_SCOPE_PROFILE):
                    failures.append(f"terraform: {location} must scope kms:CreateGrant with kms:GrantIsForAWSResource=true")
            elif resource_type == "aws_iam_policy" and not kms_policy_valid(body, IAM_GRANT_SCOPE_PROFILE):
                failures.append(f"terraform: {location} must scope kms:CreateGrant with kms:GrantIsForAWSResource=true")

    if (dict(hcl_attributes(reviewed_csi_kms)).get("role") != "aws_iam_role.ebs_csi.id"
            or not kms_policy_valid(reviewed_csi_kms, EBS_CSI_IAM_KMS_PROFILE)):
        failures.append("terraform: EBS CSI role must unconditionally allow only the exact reviewed key use and grant "
                        "actions on the PV key, with kms:GrantIsForAWSResource=true for grant actions")
    if (dict(hcl_attributes(reviewed_efs_csi_policy)).get("role") != "aws_iam_role.efs_csi.id"
            or not efs_csi_policy_valid(reviewed_efs_csi_policy)):
        failures.append("terraform: EFS CSI role must unconditionally allow only the exact reviewed least-privilege "
                        "EFS CSI actions scoped to aws_efs_file_system.trust_archive.arn and cluster-tagged access points")
    for role, pinned in PINNED_IAM_ROLES.items():
        for name, policy in pinned.attachments:
            if dict(hcl_attributes(named_block(reviewed, "resource", "aws_iam_role_policy_attachment", name))) != {
                "role": f"aws_iam_role.{role}.name", "policy_arn": f'"arn:aws:iam::aws:policy/{policy}"',
            }:
                failures.append(f"terraform: {pinned.description} must unconditionally attach {policy.rsplit('/', 1)[-1]}")
    for attachment in attachments:
        for role in sorted(attachment.roles):
            pinned = PINNED_IAM_ROLES[role]
            allowed_label = pinned.allowed or "no managed policies"
            if not attachment.exclusive and not (attachment.arns and attachment.arns <= pinned.arns):
                failures.append(f"terraform: {attachment.location} may attach only {allowed_label} to the {pinned.description}")
            elif attachment.exclusive and not (attachment.arns is not None and attachment.arns == pinned.arns and attachment.unconditional):
                failures.append(f"terraform: {attachment.location} exclusive policy_arns must unconditionally match only "
                                f"{allowed_label} for the {pinned.description}")
    return failures


def infrastructure_failures(files: dict[Path, str], root: Path) -> list[str]:
    """Cross-check the infrastructure controls that the deployment policies depend on."""
    def blocks(path: str) -> list[tuple[str, list[str], str]]:
        return hcl_blocks(*blank_hcl(files.get(root / path, "")))

    network = blocks("modules/network/main.tf")
    kubernetes = blocks("modules/kubernetes/main.tf")
    hsm = [block for path, source in sorted(files.items())
           if path.parent == root / "modules/hsm-pkcs11" and path.suffix == ".tf"
           for block in hcl_blocks(*blank_hcl(source))]
    main = blocks("main.tf")
    cluster = hcl_blocks(*blank_hcl(named_block(kubernetes, "resource", "aws_eks_cluster", "this")))
    network_config = dict(hcl_attributes(named_block(cluster, "kubernetes_network_config")))
    access = dict(hcl_attributes(named_block(cluster, "access_config")))
    eks_vpc_attributes = hcl_attributes(named_block(cluster, "vpc_config"))
    eks_vpc = dict(eks_vpc_attributes)
    nodes = dict(hcl_attributes(named_block(kubernetes, "resource", "aws_eks_node_group", "core")))
    service_cidr = dict(hcl_attributes(named_block(kubernetes, "variable", "service_ipv4_cidr")))
    kubernetes_call = dict(hcl_attributes(named_block(main, "module", "kubernetes")))
    failures = []

    def require(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    require(service_cidr.get("default") == f'"{API_SERVICE_CIDR}"' and
            network_config.get("service_ipv4_cidr") == "var.service_ipv4_cidr" and
            "service_ipv4_cidr" not in kubernetes_call and
            dict(hcl_attributes(named_block(kubernetes, "output", "service_ipv4_cidr"))).get("value") ==
            "aws_eks_cluster.this.kubernetes_network_config[0].service_ipv4_cidr" and
            dict(hcl_attributes(named_block(blocks("outputs.tf"), "output", "service_ipv4_cidr"))).get("value") ==
            "module.kubernetes.service_ipv4_cidr",
            "terraform: EKS must pin and export the service CIDR required by the API NetworkPolicies")
    require(eks_vpc.get("subnet_ids") == "var.control_plane_subnet_ids" and nodes.get("subnet_ids") == "var.service_subnet_ids"
            and kubernetes_call.get("control_plane_subnet_ids") == "module.network.control_plane_subnet_ids",
            "terraform: EKS control-plane ENIs and workers must use dedicated subnets")
    require(access.get("authentication_mode") == '"API"', "terraform: EKS must use API access configuration")
    require([value for key, value in eks_vpc_attributes if key == "endpoint_public_access"] == ["false"],
            "terraform: EKS public endpoint must be disabled")
    default_sg = dict(hcl_attributes(named_block(network, "resource", "aws_default_security_group", "locked")))
    require(default_sg == {"vpc_id": "aws_vpc.this.id", "ingress": "[]", "egress": "[]"},
            "terraform: default VPC security group must deny ingress and egress")
    flow_log = dict(hcl_attributes(named_block(network, "resource", "aws_flow_log", "this")))
    flow_log_group = dict(hcl_attributes(named_block(network, "resource", "aws_cloudwatch_log_group", "vpc_flow_logs")))
    require(flow_log.get("log_format") == '"$${flow-direction} $${protocol} $${action} $${log-status}"'
            and flow_log.get("max_aggregation_interval") == "600",
            "terraform: VPC flow logs must use the minimised field allowlist and 600-second aggregation")
    require(flow_log.get("log_destination_type") == '"cloud-watch-logs"'
            and flow_log.get("log_destination") == "aws_cloudwatch_log_group.vpc_flow_logs.arn"
            and flow_log_group.get("kms_key_id") == "aws_kms_key.flow_logs.arn"
            and flow_log_group.get("retention_in_days") == "7",
            "terraform: VPC flow logs must use an encrypted CloudWatch log group with seven-day retention")
    firewall_logging_blocks = [
        (path.name, labels, body)
        for path, source in sorted(files.items()) if path.suffix == ".tf"
        for kind, labels, body in hcl_blocks(*blank_hcl(source))
        if kind == "resource" and labels[:1] == ["aws_networkfirewall_logging_configuration"]
    ]
    firewall_policy_compact = compact_hcl(named_block(network, "resource", "aws_networkfirewall_firewall_policy", "egress"))
    require(not firewall_logging_blocks and '"aws:alert_established"' not in firewall_policy_compact,
            "terraform: AWS Network Firewall must not directly export raw ALERT/FLOW connection identifiers (src_ip, src_port, dest_ip, dest_port, flow_id) to CloudWatch/S3 without an OPS-OBS coarsening pipeline")
    postgres = blocks("modules/postgres-ha/main.tf")
    pg_param_group = named_block(postgres, "resource", "aws_db_parameter_group", "postgres18_tls13")
    pg_params: dict[str, str] = {}
    for p_kind, _, p_body in hcl_blocks(*blank_hcl(pg_param_group)):
        if p_kind == "parameter":
            p_attrs = dict(hcl_attributes(p_body))
            p_name = hcl_static_string(p_attrs.get("name", ""))
            p_val = hcl_static_string(p_attrs.get("value", ""))
            if p_name is not None and p_val is not None:
                pg_params[p_name] = p_val
    pgaudit_events = {item.strip().lower() for item in pg_params.get("pgaudit.log", "").split(",") if item.strip()}
    require(pgaudit_events == {"ddl", "role"}
            and pg_params.get("pgaudit.log_parameter", "").lower() in {"0", "off"}
            and pg_params.get("pgaudit.log_statement", "").lower() == "off"
            and pg_params.get("log_statement", "").lower() == "none",
            "terraform: PostgreSQL pgAudit must log only administrative ddl,role events with pgaudit.log_parameter=0, pgaudit.log_statement=off, and log_statement=none (no SQL text or inline literals)")
    require(pg_params.get("log_connections", "").lower() in {"0", "off"}
            and pg_params.get("log_disconnections", "").lower() in {"0", "off"}
            and pg_params.get("log_min_error_statement", "").lower() == "panic",
            "terraform: PostgreSQL must disable raw connection metadata (log_connections=0, log_disconnections=0) and suppress failing SQL statement logging (log_min_error_statement=panic)")
    log_line_prefix = pg_params.get("log_line_prefix")
    unescaped_prefix = re.sub(r"%%", "", log_line_prefix) if isinstance(log_line_prefix, str) else ""
    forbidden_prefix_tokens = re.findall(r"%[rhud]", unescaped_prefix)
    require(
        isinstance(log_line_prefix, str)
        and log_line_prefix == "%m [%p] "
        and not forbidden_prefix_tokens,
        f"terraform: PostgreSQL must explicitly set log_line_prefix = '%m [%p] ' (stripping %r, %h, %u, %d connection metadata on auth failures; got {log_line_prefix!r})",
    )
    pg_db = dict(hcl_attributes(named_block(postgres, "resource", "aws_db_instance", "this")))
    pg_exports_raw = hcl_tuple(pg_db.get("enabled_cloudwatch_logs_exports", "") or "")
    pg_exports = [hcl_static_string(item) for item in (pg_exports_raw or [])]
    require(pg_exports_raw is not None and all(item is not None for item in pg_exports) and "postgresql" not in pg_exports,
            f"terraform: PostgreSQL enabled_cloudwatch_logs_exports must not directly export raw 'postgresql' logs without OPS-OBS coarsening (got {pg_exports!r})")
    s3 = dict(hcl_attributes(named_block(network, "resource", "aws_vpc_endpoint", "s3")))
    interface = dict(hcl_attributes(named_block(network, "resource", "aws_vpc_endpoint", "interface")))
    require(compact_hcl(s3.get("policy", "")) == (
        'jsonencode({Version="2012-10-17"Statement=[{Effect="Allow"Principal="*"Action="s3:GetObject"'
        'Resource="arn:aws:s3:::prod-${data.aws_region.current.name}-starport-layer-bucket/*"}]})'
    ), "terraform: S3 endpoint must apply the scoped layer-bucket policy")
    network_locals = [attr for kind, _, body in network if kind == "locals" for attr in hcl_attributes(body)]
    require(interface_endpoint_policy_is_scoped(network_locals, interface),
            "terraform: interface endpoints must apply the exact scoped service permissions")
    require(kms_policy_valid(named_block(kubernetes, "resource", "aws_kms_key", "node_ebs"), NODE_EBS_KMS_PROFILE),
            "terraform: node EBS KMS policy must preserve the reviewed account delegation and grant the Auto Scaling role key use and kms:CreateGrant (with kms:GrantIsForAWSResource=true) via ArnEquals")
    require(kms_policy_valid(named_block(kubernetes, "resource", "aws_kms_key", "pv_ebs"), PV_EBS_KMS_PROFILE),
            "terraform: EBS CSI PV KMS key must delegate to the account without denying required key use or grant actions")
    require(nodes.get("node_role_arn") == "aws_iam_role.nodes.arn", "terraform: EKS must use the pinned node role")
    efs_csi_addon = dict(hcl_attributes(named_block(kubernetes, "resource", "aws_eks_addon", "efs_csi")))
    efs_csi_pod_id = dict(hcl_attributes(named_block(kubernetes, "resource", "aws_eks_pod_identity_association", "efs_csi")))
    efs_csi_role = dict(hcl_attributes(named_block(kubernetes, "resource", "aws_iam_role", "efs_csi")))
    efs_csi_trust = compact_hcl(efs_csi_role.get("assume_role_policy", ""))
    efs_csi_deps = {compact_hcl(item) for item in (hcl_tuple(efs_csi_addon.get("depends_on", "")) or [])}
    require(
        efs_csi_addon.get("cluster_name") == "aws_eks_cluster.this.name"
        and efs_csi_addon.get("addon_name") == '"aws-efs-csi-driver"'
        and efs_csi_addon.get("addon_version") == "var.efs_csi_addon_version"
        and kubernetes_call.get("efs_csi_addon_version") == "var.efs_csi_addon_version"
        and dict(hcl_attributes(named_block(kubernetes, "output", "efs_csi_addon_version"))).get("value") == "aws_eks_addon.efs_csi.addon_version"
        and dict(hcl_attributes(named_block(blocks("outputs.tf"), "output", "kubernetes_efs_csi_addon_version"))).get("value") == "module.kubernetes.efs_csi_addon_version"
        and {"aws_eks_node_group.core", "aws_eks_addon.pod_identity_agent", "aws_eks_pod_identity_association.efs_csi", "aws_iam_role_policy.efs_csi"} <= efs_csi_deps,
        "terraform: EKS must install the pinned aws-efs-csi-driver managed add-on with Pod Identity and export kubernetes_efs_csi_addon_version",
    )
    require(
        efs_csi_pod_id.get("cluster_name") == "aws_eks_cluster.this.name"
        and efs_csi_pod_id.get("namespace") == '"kube-system"'
        and efs_csi_pod_id.get("service_account") == '"efs-csi-controller-sa"'
        and efs_csi_pod_id.get("role_arn") == "aws_iam_role.efs_csi.arn"
        and '"pods.eks.amazonaws.com"' in efs_csi_trust
        and '"aws:SourceAccount"=data.aws_caller_identity.current.account_id' in efs_csi_trust
        and '"aws:SourceArn"=aws_eks_cluster.this.arn' in efs_csi_trust,
        "terraform: EFS CSI controller (kube-system/efs-csi-controller-sa) must bind aws_iam_role.efs_csi via cluster-scoped EKS Pod Identity",
    )
    failures.extend(iam_role_failures(files, root))
    config = hcl_blocks(*blank_hcl(named_block(blocks("versions.tf"), "terraform")))
    require(any(kind == "backend" and labels == ["s3"] and not body.strip() for kind, labels, body in config),
            "terraform: require a partial S3 backend")

    _, addon_env = addon_configuration(kubernetes)
    eks_cluster_attrs = dict(hcl_attributes(named_block(kubernetes, "resource", "aws_eks_cluster", "this")))
    require(addon_env.get("ENABLE_POD_ENI") == '"true"' and addon_env.get("POD_SECURITY_GROUP_ENFORCING_MODE") == '"standard"'
            and eks_cluster_attrs.get("role_arn") == "aws_iam_role.cluster.arn",
            "terraform: VPC CNI must attach witness pod security groups while enforcing NetworkPolicies (AmazonEKSVPCResourceController must be attached to the EKS cluster role)")
    transport = dict(hcl_attributes(named_block(
        network, "resource", "aws_security_group_rule", "k8s_egress_witness_branch_transport",
    )))
    require(transport.get("type") == '"egress"' and transport.get("protocol") == '"tcp"'
            and transport.get("from_port") == "2223" and transport.get("to_port") == "2225"
            and transport.get("cidr_blocks") == "aws_subnet.witness_hsm[*].cidr_block",
            "terraform: the node ENI transport for the witness branch ENI must stay within the dedicated witness subnets")
    network_call = dict(hcl_attributes(named_block(main, "module", "network")))
    require(network_call.get("witness_service_port") == "var.witness_service_port",
            "terraform: root witness_service_port must be passed to the network module")
    hsm_call = dict(hcl_attributes(named_block(main, "module", "hsm_pkcs11")))
    hsm_clusters = [
        (labels[1], dict(hcl_attributes(body)))
        for kind, labels, body in hsm
        if kind == "resource" and len(labels) == 2 and labels[0] == "aws_cloudhsm_v2_cluster"
    ]
    hsm_cluster_map = dict(hsm_clusters)
    all_cloudhsm_clusters = [
        (labels[1], body)
        for path, source in files.items() if path.suffix == ".tf"
        for kind, labels, body in hcl_blocks(*blank_hcl(source))
        if kind == "resource" and len(labels) == 2 and labels[0] == "aws_cloudhsm_v2_cluster"
    ]
    require({"this", "witness"} <= set(hsm_cluster_map)
            and all(
                [value for key, value in hcl_attributes(body) if key == "mode"] == ['"FIPS"']
                for label, body in all_cloudhsm_clusters if label != "witness"
            ),
            'terraform: main (non-Ed25519) aws_cloudhsm_v2_cluster must enforce mode = "FIPS"')
    witness_cluster_attrs = hsm_cluster_map.get("witness") or {}
    require(
        witness_cluster_attrs.get("mode") == '"NON_FIPS"'
        and witness_cluster_attrs.get("hsm_type") == '"hsm2m.medium"',
        'terraform: witness aws_cloudhsm_v2_cluster requires hsm_type = "hsm2m.medium" and mode = "NON_FIPS" '
        'for AWS CloudHSM Ed25519 (CKM_CLOUDHSM_EDDSA) C2SP cosignatures (FIPS mode rejects Ed25519)',
    )
    require(hsm_call.get("witness_hsm_subnet_ids") == "module.network.witness_hsm_subnet_ids" and
            (hsm_cluster_map.get("witness") or {}).get("subnet_ids") ==
            "var.witness_hsm_subnet_ids", "terraform: the witness HSM must use its dedicated subnets")
    for argument, source, module_blocks, value in (
        ("witness_pod_security_group_id", "network", network, "aws_security_group.witness_pod.id"),
        ("kubernetes_security_group_id", "network", network, "aws_security_group.kubernetes.id"),
        ("eks_cluster_security_group_id", "kubernetes", kubernetes, "aws_eks_cluster.this.vpc_config[0].cluster_security_group_id"),
    ):
        output = "cluster_security_group_id" if source == "kubernetes" else argument
        require(hsm_call.get(argument) == f"module.{source}.{output}"
                and dict(hcl_attributes(named_block(module_blocks, "output", output))).get("value") == value,
                f"terraform: HSM input {argument} must use its dedicated security group")
    failures.extend(hsm_naming_parity_failures(hsm))
    failures.extend(witness_hsm_rule_failures(hsm))
    failures.extend(cross_module_witness_rule_failures(files, root))
    return failures


def hsm_naming_parity_failures(hsm: list[tuple[str, list[str], str]]) -> list[str]:
    """Verify Terraform HSM SPIFFE ServiceAccount and mTLS Secret names mirror Helm's 63-char shortening."""
    locals_map = {
        key: re.sub(r"\s+", "", value)
        for kind, _, body in hsm if kind == "locals"
        for key, value in hcl_attributes(body)
    }
    failures: list[str] = []
    sa_expr = locals_map.get("hsm_service_account_names", "")
    spiffe_expr = locals_map.get("hsm_spiffe_client_identities", "")
    secret_expr = locals_map.get("hsm_mtls_secret_names", "")
    expected_sa = (
        '{forsvcinlocal.hsm_authorized_services:svc=>('
        'length("${var.release_fullname}-${svc}")>63?'
        '"${trim(substr(var.release_fullname,0,53-length(svc)),"-")}-${substr(sha256("${var.release_fullname}-${svc}"),0,8)}-${svc}":'
        '"${var.release_fullname}-${svc}")}'
    )
    expected_spiffe = (
        '{forsvcinlocal.hsm_authorized_services:svc=>'
        '"spiffe://${var.spiffe_trust_domain}/ns/${var.workload_namespace}/sa/${local.hsm_service_account_names[svc]}"}'
    )
    expected_secret = (
        '{forsvcinlocal.hsm_authorized_services:svc=>('
        'length("${var.release_fullname}-${svc}-hsm-mtls")>63?'
        '"${trim(substr(var.release_fullname,0,53-length("${svc}-hsm-mtls")),"-")}-${substr(sha256("${var.release_fullname}-${svc}-hsm-mtls"),0,8)}-${svc}-hsm-mtls":'
        '"${var.release_fullname}-${svc}-hsm-mtls")}'
    )
    if sa_expr != expected_sa:
        failures.append("terraform: hsm-pkcs11 hsm_service_account_names must mirror Helm's 63-char suffixedName shortening")
    if spiffe_expr != expected_spiffe:
        failures.append("terraform: hsm-pkcs11 hsm_spiffe_client_identities must derive SA names from local.hsm_service_account_names")
    if secret_expr != expected_secret:
        failures.append("terraform: hsm-pkcs11 hsm_mtls_secret_names must mirror Helm's 63-char suffixedName shortening")
    services_raw = next(
        (value for kind, _, body in hsm if kind == "locals" for key, value in hcl_attributes(body) if key == "hsm_authorized_services"),
        "",
    )
    services = [hcl_static_string(item) for item in (hcl_tuple(services_raw) or [])]
    if not services or any(svc is None for svc in services):
        failures.append("terraform: hsm-pkcs11 hsm_authorized_services must be a static string list")
        return failures
    if "trust-publication" in services:
        failures.append("terraform: trust-publication must have no HSM client identity or credential")
    allowed_tf_hsm = {
        "ops-keys",
        "ops-keys-witness-release-operator",
        "ops-keys-witness-independent-review",
        "ops-keys-witness-audit",
    }
    unauthorized_hsm = sorted(set(services) - allowed_tf_hsm)
    if unauthorized_hsm:
        failures.append(
            f"terraform: only OPS-KEYS brokers ({sorted(allowed_tf_hsm)}) may hold direct HSM identities (found {unauthorized_hsm})"
        )
    missing_tf_hsm = sorted(allowed_tf_hsm - set(services))
    if missing_tf_hsm:
        failures.append(
            f"terraform: hsm-pkcs11 hsm_authorized_services missing independent broker identities {missing_tf_hsm}"
        )
    for prefix in ("bgow", "a" * 37, "bgow-" + "a" * 44, "bgow-" + "a" * 44 + "b" * 14):
        for svc in services:
            assert svc is not None
            tf_sa = (
                f"{prefix[:53 - len(svc)].strip('-')}-{hashlib.sha256(f'{prefix}-{svc}'.encode()).hexdigest()[:8]}-{svc}"
                if len(f"{prefix}-{svc}") > 63 else f"{prefix}-{svc}"
            )
            tf_secret = (
                f"{prefix[:53 - len(f'{svc}-hsm-mtls')].strip('-')}-{hashlib.sha256(f'{prefix}-{svc}-hsm-mtls'.encode()).hexdigest()[:8]}-{svc}-hsm-mtls"
                if len(f"{prefix}-{svc}-hsm-mtls") > 63 else f"{prefix}-{svc}-hsm-mtls"
            )
            if tf_sa != helm_suffixed_name(prefix, svc) or tf_secret != helm_suffixed_name(prefix, f"{svc}-hsm-mtls"):
                failures.append(f"terraform: hsm-pkcs11 naming diverges from Helm for prefix {prefix!r} service {svc}")
    return failures


WITNESS_POD_GROUP = "aws_security_group.witness_pod"
WITNESS_HSM_CLUSTER = "aws_cloudhsm_v2_cluster.witness"
SECURITY_GROUP_RULE_TYPES = {
    "aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule",
}
SECURITY_GROUP_TYPES = {"aws_security_group", "aws_default_security_group"}
GROUP_ENDPOINTS = {"security_group_id", "source_security_group_id", "referenced_security_group_id"}


def hcl_tuple(expression: str) -> list[str] | None:
    """Read the elements of a literal tuple, skipping nested delimiters."""
    code, blank = blank_hcl(expression.strip())
    pairs = hcl_delimiters(blank)
    if not blank.startswith("[") or pairs.get(0) != len(blank) - 1:
        return None
    elements = []
    start = cursor = 1
    while cursor < len(blank) - 1:
        if blank[cursor] == ",":
            elements.append(code[start:cursor].strip())
            start = cursor + 1
        cursor = pairs.get(cursor, cursor) + 1
    if tail := code[start:cursor].strip():
        elements.append(tail)
    return elements


def security_group_lookup_ids(body: str) -> list[list[str]]:
    """Return ID constraints (AND between constraints, OR within a filter)."""
    constraints = []
    if group_id := dict(hcl_attributes(body)).get("id"):
        constraints.append([group_id])
    for kind, labels, source in hcl_blocks(*blank_hcl(body)):
        if kind == "filter" and not labels:
            attributes = dict(hcl_attributes(source))
            if attributes.get("name") == '"group-id"' and (values := hcl_tuple(attributes.get("values", ""))):
                constraints.append(values)
    return constraints


def static_module_for_each(value: str) -> dict[str, str] | None:
    if (entries := hcl_object(value, arbitrary_keys=True)) is not None:
        return entries
    as_set = re.fullmatch(r"toset\s*\((.*)\)", value, re.DOTALL)
    elements = hcl_tuple(as_set[1]) if as_set else None
    if elements is None:
        return None
    entries = {}
    for item in elements:
        key = hcl_static_string(item)
        if key is None:
            return None
        entries[key] = item
    return entries


def module_each_argument(
    value: str, key: str, item: str, value_scope: ModuleScope, item_scope: ModuleScope,
) -> tuple[ModuleScope, str]:
    indexed = re.fullmatch(rf"((?:var|local)\s*\.\s*{HCL_IDENT})\s*\[(.*)\]", value, re.DOTALL)
    index = indexed[2] if indexed else value
    iterator = re.fullmatch(rf"\s*each\s*\.\s*(key|value)((?:\s*\.\s*{HCL_IDENT})*)\s*", index)
    if iterator is None:
        return value_scope, value
    resolved = json.dumps(key, ensure_ascii=False) if iterator[1] == "key" else item
    resolved_scope = value_scope if iterator[1] == "key" else item_scope
    for attribute in re.findall(HCL_IDENT, iterator[2]):
        fields = hcl_object(resolved, arbitrary_keys=True)
        if fields is None or attribute not in fields:
            return value_scope, value
        resolved = fields[attribute]
    if indexed:
        return value_scope, f"{indexed[1]}[{resolved}]"
    return resolved_scope, resolved


ModuleScope = tuple[tuple[str, str | None], ...]


def cross_module_witness_rule_failures(files: dict[Path, str], root: Path) -> list[str]:
    """Resolve rule endpoints in their module call scope and reject unknown groups."""
    modules: dict[Path, list[tuple[str, list[str], str]]] = {}
    for path, source in sorted(files.items()):
        if path.suffix == ".tf":
            modules.setdefault(path.parent, []).extend(hcl_blocks(*blank_hcl(source)))
    hsm = root / "modules/hsm-pkcs11"
    network = root / "modules/network"
    instances: dict[ModuleScope, Path] = {}
    expressions: dict[tuple[ModuleScope, str], tuple[ModuleScope, str]] = {}
    groups: dict[tuple[ModuleScope, str], bool] = {}
    lookups: dict[tuple[ModuleScope, str], list[list[str]]] = {}
    module_keys: dict[tuple[ModuleScope, str], set[str | None]] = {}

    def resolve_for_each_binding(
        start_scope: ModuleScope, expression: str,
    ) -> tuple[ModuleScope, dict[str, str]] | None:
        cur_scope, cur_expr = start_scope, expression
        seen: set[tuple[ModuleScope, str]] = set()
        while True:
            entries = static_module_for_each(cur_expr)
            if entries is not None:
                return cur_scope, entries
            key = (cur_scope, compact_hcl(cur_expr))
            if key in seen:
                return None
            seen.add(key)
            binding = expressions.get(key)
            if binding is None:
                return None
            cur_scope, cur_expr = binding

    # Parents are processed before their calls; children are pushed in reverse to keep source order.
    pending_calls: list[tuple[Path, ModuleScope, frozenset[Path]]] = [(root, (), frozenset())]
    while pending_calls:
        directory, scope, parents = pending_calls.pop()
        if directory in parents or directory not in modules:
            continue
        instances[scope] = directory
        calls: list[tuple[Path, ModuleScope, frozenset[Path]]] = []
        for kind, labels, body in modules[directory]:
            attributes = dict(hcl_attributes(body))
            if kind == "locals":
                for name, value in attributes.items():
                    expressions[scope, f"local.{name}"] = (scope, value)
            elif kind == "variable" and "default" in attributes:
                expressions.setdefault((scope, f"var.{labels[0]}"), (scope, attributes["default"]))
            elif kind == "output" and "value" in attributes:
                expressions[scope, f"output.{labels[0]}"] = (scope, attributes["value"])
            elif kind == "data" and len(labels) == 2 and labels[0] == "aws_security_group":
                lookups[scope, f"data.{'.'.join(labels)}.id"] = security_group_lookup_ids(body)
            elif kind == "resource" and len(labels) == 2:
                address = ".".join(labels)
                if labels[0] in SECURITY_GROUP_TYPES:
                    groups[scope, f"{address}.id"] = directory == network and address == WITNESS_POD_GROUP
                elif labels[0] == "aws_cloudhsm_v2_cluster":
                    groups[scope, f"{address}.security_group_id"] = directory == hsm and address == WITNESS_HSM_CLUSTER
                elif labels[0] == "aws_eks_cluster":
                    groups[scope, f"{address}.vpc_config[0].cluster_security_group_id"] = False
        for kind, labels, body in modules[directory]:
            if kind != "module":
                continue
            attributes = dict(hcl_attributes(body))
            source = hcl_static_string(attributes.get("source", ""))
            if not source or not source.startswith(("./", "../")):
                continue
            name = labels[0]
            repetition = attributes.get("for_each")
            keys: dict[str | None, str] | None = {None: ""}
            item_scope = scope
            if repetition is not None:
                resolved_binding = resolve_for_each_binding(scope, repetition)
                if resolved_binding is not None:
                    item_scope, keys = resolved_binding
                else:
                    keys = None
            elif "count" in attributes:
                keys = None
            module_keys[scope, name] = set(keys) if keys is not None else set()
            # Inspect the child even when its repetition cannot be evaluated offline.
            for key, item in (keys if keys is not None else {None: ""}).items():
                child_scope = (*scope, (name, key))
                for argument, value in attributes.items():
                    if argument not in HCL_META_ARGUMENTS:
                        expressions[child_scope, f"var.{argument}"] = (
                            module_each_argument(value, key, item, scope, item_scope) if key is not None else (scope, value)
                        )
                calls.append(((directory / source).resolve(), child_scope, parents | {directory}))
        pending_calls.extend(reversed(calls))

    def identity(
        scope: ModuleScope, value: str, *,
        seen: frozenset[tuple[ModuleScope, str, int | str | None]] = frozenset(), depth: int = 0,
    ) -> bool | None:
        """True for witness, False for a known different group, None if unproven. Reference
        chains are followed iteratively; only lookup alternatives nest, bounded by HCL_MAX_DEPTH."""
        projection: int | str | None = None
        while True:
            key = (scope, compact_hcl(value), projection)
            if key in seen or len(seen) > HCL_MAX_STEPS:
                return None
            seen = seen | {key}
            if isinstance(projection, int) and (elements := hcl_tuple(value)) is not None:
                if projection >= len(elements):
                    return None
                value, projection = elements[projection], None
                continue
            if isinstance(projection, str) and (entries := hcl_object(value, arbitrary_keys=True)) is not None:
                if projection not in entries:
                    return None
                value, projection = entries[projection], None
                continue
            value = key[1]
            if projection is None and (scope, value) in groups:
                return groups[scope, value]
            if projection is None and (constraints := lookups.get((scope, value))) is not None:
                if depth >= HCL_MAX_DEPTH:
                    return None
                resolved = set()
                for alternatives in constraints:
                    identities = {identity(scope, group, seen=seen, depth=depth + 1) for group in alternatives}
                    if len(identities) == 1:
                        resolved.update(identities - {None})
                return resolved.pop() if len(resolved) == 1 else None
            if value.startswith("module."):
                _, blank = blank_hcl(value)
                child = hcl_address_segment(value, blank, len("module."), len(blank), hcl_delimiters(blank), allow_index=True)
                output = re.fullmatch(rf"\.({HCL_IDENT})", value[child[1]:]) if child else None
                if not child or not output:
                    return None
                name, _, index = child
                instance = hcl_static_string(index) if index is not None else None
                if (index is not None and instance is None) or instance not in module_keys.get((scope, name), ()):
                    return None
                scope = (*scope, (name, instance))
                value = f"output.{output[1]}"
            elif indexed := re.fullmatch(rf'((?:var|local)\.{HCL_IDENT})\[([0-9]+|"(?:\\.|[^"\\])*")\]', value):
                if projection is not None:
                    return None
                value = indexed[1]
                projection = int(indexed[2]) if indexed[2].isdecimal() else hcl_static_string(indexed[2])
                if projection is None:
                    return None
            binding = expressions.get((scope, value))
            if binding is None:
                return None
            scope, value = binding

    failures = []
    ingress_rules = [body for kind, labels, body in modules.get(network, [])
                     if kind == "resource" and labels == ["aws_security_group_rule", "witness_pod_ingress"]]
    if not ingress_rules:
        failures.append("terraform: network module is missing aws_security_group_rule.witness_pod_ingress")
    elif len(ingress_rules) != 1 or not reviewed_witness_pod_rule("witness_pod_ingress", hcl_attributes(ingress_rules[0])):
        failures.append("terraform: aws_security_group_rule.witness_pod_ingress must allow TCP on witness_service_port from the worker SG to the witness pod SG")
    for scope, directory in instances.items():
        if directory == hsm:
            # The dedicated module uses the stricter two-rule check.
            continue
        for kind, labels, body in modules[directory]:
            if kind != "resource" or len(labels) != 2:
                continue
            resource_type, name = labels
            address = ".".join(labels)
            attributes = hcl_attributes(body)
            if resource_type in SECURITY_GROUP_RULE_TYPES:
                if directory == network and resource_type == "aws_security_group_rule" and (
                    name == "witness_pod_ingress" or reviewed_witness_pod_rule(name, attributes)
                ):
                    continue
                endpoints = {key: value for key, value in attributes if key in GROUP_ENDPOINTS}
                endpoints.setdefault("security_group_id", "")
                identities = [identity(scope, value) for key, value in endpoints.items()
                              if key == "security_group_id" or value != "null"]
            elif resource_type in SECURITY_GROUP_TYPES:
                directions = {"ingress", "egress"}
                identities = []
                for block, names, source in hcl_blocks(*blank_hcl(body)):
                    if block == "dynamic" and directions.intersection(names):
                        identities.append(None)
                    elif block in directions:
                        peers = dict(hcl_attributes(source)).get("security_groups", "[]")
                        elements = hcl_tuple(peers)
                        if elements is not None:
                            identities.extend(identity(scope, value) for value in elements)
                        elif peers != "null":
                            identities.append(None)
                        identities.append(identity(scope, f"{address}.id"))
                if any(key in directions and compact_hcl(value) != "[]" for key, value in attributes):
                    identities.append(None)
            else:
                continue
            if any(group is not False for group in identities):
                location = directory.relative_to(root)
                call_path = ".".join(name if key is None else f"{name}[{json.dumps(key)}]" for name, key in scope)
                instance = f" (module {call_path})" if scope else ""
                reason = " (unresolved security group endpoint)" if None in identities else ""
                failures.append(f"terraform: witness PKCS#11 rules: unreviewed rule {address} in {location}{instance}{reason}")
    return failures


def reviewed_witness_pod_rule(name: str, attributes: list[tuple[str, str]]) -> bool:
    """Match the pre-existing network module rules for workload ingress and CoreDNS."""
    worker = "aws_security_group.kubernetes.id"
    witness = f"{WITNESS_POD_GROUP}.id"
    dns = {"for_each": 'toset(["tcp","udp"])', "protocol": "each.key", "from_port": "53", "to_port": "53"}
    expected = {
        "witness_pod_ingress": {
            "type": '"ingress"', "protocol": '"tcp"',
            "from_port": "var.witness_service_port", "to_port": "var.witness_service_port",
            "security_group_id": witness, "source_security_group_id": worker,
        },
        "witness_pod_dns": {
            **dns, "type": '"egress"', "security_group_id": witness, "source_security_group_id": worker,
        },
        "workers_ingress_from_witness_dns": {
            **dns, "type": '"ingress"', "security_group_id": worker, "source_security_group_id": witness,
        },
    }.get(name)
    settings = [(key, compact_hcl(value)) for key, value in attributes if key != "description"]
    return expected is not None and len(settings) == len(expected) and dict(settings) == expected


def witness_hsm_rule_failures(hsm: list[tuple[str, list[str], str]]) -> list[str]:
    witness = f"{WITNESS_HSM_CLUSTER}.security_group_id"
    client = "var.witness_pod_security_group_id"
    witness_groups = {witness, client}
    known_groups = witness_groups | {
        "aws_cloudhsm_v2_cluster.this.security_group_id",
        "var.kubernetes_security_group_id",
        "var.eks_cluster_security_group_id",
    }
    local_values = {key: compact_hcl(value) for kind, _, body in hsm if kind == "locals"
                    for key, value in hcl_attributes(body)}
    failures = []
    prefix = "terraform: witness PKCS#11 rules"

    def resolve_group(expression: str) -> str:
        visited = set()
        while (reference := re.fullmatch(rf"local\.({HCL_IDENT})", expression)) and expression not in visited:
            visited.add(expression)
            expression = local_values.get(reference[1], "")
        return expression

    related = []
    for kind, labels, body in hsm:
        if kind != "resource" or len(labels) != 2:
            continue
        resource_type, resource_name = labels
        attributes = {key: compact_hcl(value) for key, value in hcl_attributes(body)}
        if resource_type == "aws_security_group_rule":
            direction = attributes.get("type", "").strip('"')
            peer_key, protocol_key = "source_security_group_id", "protocol"
        elif resource_type in SECURITY_GROUP_RULE_TYPES:
            direction = resource_type.removeprefix("aws_vpc_security_group_").removesuffix("_rule")
            peer_key, protocol_key = "referenced_security_group_id", "ip_protocol"
        else:
            if resource_type in SECURITY_GROUP_TYPES:
                # Inline rules in this module have no reviewed group binding.
                directions = {"ingress", "egress"}
                if (any(block in directions or (block == "dynamic" and directions.intersection(names))
                        for block, names, _ in hcl_blocks(*blank_hcl(body)))
                        or any(attributes.get(key, "[]") != "[]" for key in directions)):
                    failures.append(f"{prefix}: use standalone rules with reviewed group references for {resource_name}")
            continue
        endpoints = {key: resolve_group(attributes.get(key, "")) for key in sorted(GROUP_ENDPOINTS)
                     if key == "security_group_id" or key in attributes}
        for key, value in endpoints.items():
            if value not in known_groups:
                failures.append(f"{prefix}: {resource_type}.{resource_name} cannot resolve {key} to a reviewed group")
        if witness_groups.intersection(endpoints.values()):
            related.append((direction, endpoints["security_group_id"], endpoints.get(peer_key),
                            attributes.get(protocol_key), attributes))
    boundary = {(direction, group, peer) for direction, group, peer, protocol, attributes in related
                if protocol == '"tcp"' and attributes.get("from_port") == "2223" and attributes.get("to_port") == "2225"
                and not ({"count", "for_each"} & attributes.keys())
                and all(attributes.get(key, "[]") in {"[]", "null"} for key in
                        ("cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "cidr_ipv4", "cidr_ipv6", "prefix_list_id"))
                and attributes.get("self", "false") in {"false", "null"}}
    if boundary != {("egress", client, witness), ("ingress", witness, client)} or len(related) != 2:
        failures.append(f"{prefix} must unconditionally connect only the witness pod SG and the witness cluster SG")
    return failures


def check_terraform_references(findings: Findings) -> None:
    files = terraform_files(TERRAFORM)
    failures = terraform_reference_failures(files, TERRAFORM.parent)
    findings.check(not failures, f"terraform references: {failures}")
    guard = strict_mode_guard_failures(files, TERRAFORM)
    findings.check(not guard, f"{guard}")
    infrastructure = infrastructure_failures(files, TERRAFORM)
    findings.check(not infrastructure, f"{infrastructure}")

    # Negative self-tests: each injected defect must be reported.
    network = TERRAFORM / "modules/network/main.tf"
    kubernetes = TERRAFORM / "modules/kubernetes/main.tf"
    root_main = TERRAFORM / "main.tf"
    root_outputs = TERRAFORM / "outputs.tf"
    ready_anchor = "      aws_security_group_rule.k8s_egress_postgres.id,\n"

    def inject(path: Path, anchor: str, addition: str) -> dict[Path, str]:
        variant = dict(files)
        variant[path] = variant[path].replace(anchor, anchor + addition, 1)
        return variant

    reference_mutations: list[tuple[str, dict[Path, str]]] = [
        ("dangling CloudHSM SG rule", inject(network, ready_anchor, "      aws_security_group_rule.k8s_egress_cloudhsm.id,\n")),
        ("dangling Luna SG rule", inject(network, ready_anchor, "      aws_security_group_rule.k8s_egress_luna_hsm.id,\n")),
        ("orphan HSM SG reference", inject(network, ready_anchor, '      "${aws_security_group.hsm.id}",\n')),
        ("undeclared variable", inject(network, ready_anchor, "      var.undeclared_hsm_port,\n")),
        ("undeclared local", inject(network, ready_anchor, "      local.undeclared_ids,\n")),
        ("undeclared data source", inject(network, ready_anchor, "      data.aws_vpc.undeclared.id,\n")),
        ("undeclared module output", inject(root_outputs, "", 'output "x" {\n  value = module.network.hsm_security_group_id\n}\n')),
        ("undeclared module", inject(root_outputs, "", 'output "x" {\n  value = module.undeclared.id\n}\n')),
        ("undeclared module argument", inject(root_main, '  source = "./modules/network"\n', "  hsm_port = 1792\n")),
    ]
    reference_mutations += [
        ("reference outside a for scope", inject(network, "", 'locals { fixture = [for aws_security_group in [] : aws_security_group.id] }\n'
            'output "fixture" { value = aws_security_group.undeclared.id }\n')),
        ("reference in for collection", inject(network, "",
            'output "fixture" { value = [for aws_security_group in aws_security_group.undeclared : aws_security_group.id] }\n')),
        ("reference outside a dynamic block", inject(network, "",
            'resource "aws_fixture" "fixture" {\n  dynamic "aws_security_group_rule" {\n    for_each = []\n'
            '    content { fixture = aws_security_group_rule.value }\n  }\n'
            '  fixture = aws_security_group_rule.undeclared.id\n}\n')),
        ("reference in dynamic for_each", inject(network, "",
            'resource "aws_fixture" "fixture" {\n  dynamic "aws_security_group_rule" {\n'
            '    for_each = aws_security_group_rule.undeclared\n    content { fixture = aws_security_group_rule.value }\n  }\n}\n')),
        ("unary variable after subtraction", inject(network, "",
            'output "fixture" { value = 0 -var.undeclared }\n')),
        ("unary local after subtraction", inject(network, "",
            'output "fixture" { value = 0 -local.undeclared }\n')),
        ("indexed module output", inject(root_outputs, "",
            'output "fixture" { value = module.network["missing_output"] }\n')),
        ("JSON configuration", {**files, TERRAFORM / "fixture.tf.json": "{}"}),
        ("duplicate unquoted resource", inject(network, "", "resource aws_vpc this {}\n")),
    ]
    reference_mutations += [
        (f"duplicate {label}", {**files, network.parent / "duplicate.tf": declaration})
        for label, declaration in {
            "resource": 'resource "aws_vpc" "this" {}',
            "data": 'data "aws_caller_identity" "current" {}',
            "variable": 'variable "vpc_cidr" {}',
            "local": 'locals { egress_allowlist_targets = [] }',
            "output": 'output "service_subnet_ids" { value = [] }',
        }.items()
    ]
    reference_mutations += [("duplicate module", {**files, TERRAFORM / "duplicate.tf": 'module "network" {}'})]
    for label, variant in reference_mutations:
        findings.check(
            variant != files and bool(terraform_reference_failures(variant, TERRAFORM.parent)),
            f"terraform reference mutation '{label}' was not reported",
        )
    for label, source, expected in [
        ("count in a top-level output", 'output "invalid" { value = count.index }\n', "count.index"),
        ("count in a non-counted resource", 'resource "aws_vpc" "invalid" { value = count.index }\n', "count.index"),
        ("each in a resource without for_each", 'resource "aws_vpc" "invalid" { value = each.key }\n', "each.key"),
        ("each in its own for_each", 'resource "aws_vpc" "invalid" { for_each = each.value }\n', "each.value"),
        ("each in import's for_each", 'import {\n  for_each = each.value\n'
         '  to = aws_vpc.this\n  id = each.key\n}\n', "each.value"),
        ("iterator outside its for", 'locals { valid = [for item in [] : item.value] }\n'
         'output "escaped" { value = item.value }\n', "unresolved root or resource item.value"),
        ("wrong dynamic iterator", 'resource "aws_vpc" "fixture" {\n  dynamic "item" {\n'
         '    for_each = []\n    iterator = current\n    content { value = item.value }\n  }\n}\n',
         "unresolved root or resource item.value"),
        ("dynamic labels iterator outside its block", 'resource "aws_vpc" "fixture" {\n  dynamic "item" {\n'
         '    for_each = {}\n    labels = [item.key]\n    content {}\n  }\n  value = item.key\n}\n',
         "unresolved root or resource item.key"),
        ("unknown hyphenated root", 'output "invalid" { value = a-var.vpc_cidr }\n', "a-var.vpc_cidr"),
        ("iterator shadowing var", 'locals { invalid = [for var in [] : var.vpc_cidr] }\n',
         "iterator shadows reserved root var"),
        ("bare root in conditional", 'output "invalid" { value = true ? unknown : false }\n',
         "references unresolved root unknown"),
    ]:
        failures = terraform_reference_failures(inject(network, "", source), TERRAFORM.parent)
        findings.check(any(expected in failure for failure in failures),
                       f"terraform reference mutation '{label}' was not reported")
    valid_scopes = """
locals {
  items = [for item in true ? [] : [] : [for child in item.items : child.value]]
  object = { key: replace("a.b", ".", "") }
  text = "%{for item in local.items}${replace("a.b", ".", item.value)}%{endfor}"
}
resource "aws_vpc" "fixture" {
  for_each = {}
  fixture = each.value
  dynamic "item" {
    for_each = local.items
    iterator = current
    labels = [current.key]
    content { value = current.value }
  }
  dynamic "other" {
    for_each = local.items
    iterator = each
    content { value = each.value }
  }
}
resource "terraform_data" "counted" {
  count = 1
  input = count.index
}
"""
    failures = terraform_reference_failures(inject(network, "", valid_scopes), TERRAFORM.parent)
    findings.check(not failures, f"terraform reference fixture with valid iterator scopes failed: {failures}")
    repeated_import = """
resource "aws_vpc" "import_fixture" {
  for_each   = { example = "vpc-0123456789abcdef0" }
  cidr_block = "192.0.2.0/24"
}
import {
  for_each = { example = "vpc-0123456789abcdef0" }
  to       = aws_vpc.import_fixture[each.key]
  id       = each.value
}
"""
    failures = terraform_reference_failures(inject(root_main, "", repeated_import), TERRAFORM.parent)
    findings.check(not failures, f"terraform reference fixture with repeated import failed: {failures}")
    failures = terraform_reference_failures(inject(root_main, "", CHILD_SUBNET_IMPORT), TERRAFORM.parent)
    findings.check(not failures, f"terraform reference fixture with repeated child import failed: {failures}")
    for label, fixture, expected in (
        ("unknown child resource", CHILD_SUBNET_IMPORT.replace("aws_subnet.services", "aws_subnet.missing"),
         "import.to references undeclared resource module.network.aws_subnet.missing"),
        ("unknown index reference", CHILD_SUBNET_IMPORT.replace("each.value.index", "local.missing"),
         "references undeclared local.missing"),
        ("index without repetition", re.sub(r"  for_each = .*\n", "", CHILD_SUBNET_IMPORT),
         "references each.value outside its repetition scope"),
    ):
        failures = terraform_reference_failures(inject(root_main, "", fixture), TERRAFORM.parent)
        findings.check(any(expected in failure for failure in failures),
                       f"terraform import mutation '{label}' produced {failures}")
    mode_setting = r"NETWORK_POLICY_ENFORCING_MODE\s*=\s*local\.network_policy_enforcing_mode"
    conditional_mode = 'var.platform_network_policies_installed ? "strict" : "standard"'
    kube_source = files[kubernetes]
    guard_mutations: list[tuple[str, dict[Path, str]]] = [
        ("literal strict mode", {**files, kubernetes: re.sub(mode_setting, 'NETWORK_POLICY_ENFORCING_MODE = "strict"', kube_source)}),
        ("strict by default", {**files, kubernetes: re.sub(
            r'(variable "platform_network_policies_installed" \{[^}]*default\s*=\s*)false', r"\1true", kube_source)}),
        ("unconditional strict local", {**files, kubernetes: kube_source.replace(conditional_mode, '"strict"')}),
        ("quoted key with colon", {**files, kubernetes: re.sub(
            mode_setting, '"NETWORK_POLICY_ENFORCING_MODE" : "strict"', kube_source)}),
        ("merged strict override", {**files, kubernetes: re.sub(
            r'(configuration_values\s*=\s*jsonencode\()(\{.*?\})(\)\n\})',
            r'\1merge(\2, { env = { "NETWORK_POLICY_ENFORCING_MODE" = "strict" } })\3', kube_source, flags=re.DOTALL)}),
        ("nested decoy mode", {**files, kubernetes: (
            'locals {\n  decoy = {\n    network_policy_enforcing_mode = ' + conditional_mode + '\n  }\n}\n' +
            kube_source.replace(conditional_mode, '"strict"')
        )}),
    ]
    for label, variant in guard_mutations:
        findings.check(
            variant != files and bool(strict_mode_guard_failures(variant, TERRAFORM)),
            f"terraform strict-guard mutation '{label}' was not reported",
        )


    hsm = TERRAFORM / "modules/hsm-pkcs11/main.tf"
    for label, path, old, new in [
        ("service CIDR default", kubernetes, '"172.20.0.0/16"', '"172.21.0.0/16"'),
        ("service CIDR binding", kubernetes, "service_ipv4_cidr = var.service_ipv4_cidr", 'service_ipv4_cidr = "172.20.0.0/16"'),
        ("shared EKS control-plane subnets", kubernetes, "var.control_plane_subnet_ids", "var.service_subnet_ids"),
        ("legacy EKS authentication", kubernetes, 'authentication_mode = "API"', 'authentication_mode = "CONFIG_MAP"'),
        ("shared witness HSM subnet", hsm, "subnet_ids = var.witness_hsm_subnet_ids", "subnet_ids = var.hsm_subnet_ids"),
        ("pod security group support disabled", kubernetes, 'ENABLE_POD_ENI                    = "true"',
         'ENABLE_POD_ENI                    = "false"'),
        ("witness ingress from workers", hsm, "source_security_group_id = var.witness_pod_security_group_id",
         "source_security_group_id = var.kubernetes_security_group_id"),
        ("witness branch transport to main HSM subnets", network, "aws_subnet.witness_hsm[*].cidr_block",
         "aws_subnet.hsm[*].cidr_block"),
        ("witness egress to main HSM", hsm, "source_security_group_id = aws_cloudhsm_v2_cluster.witness.security_group_id",
         "source_security_group_id = aws_cloudhsm_v2_cluster.this.security_group_id"),
        ("default group egress", network, "egress  = []", 'egress  = null'),
        ("firewall raw alert logging re-enabled", network, 'stateful_default_actions           = ["aws:drop_established"]',
         'stateful_default_actions           = ["aws:drop_established", "aws:alert_established"]'),
        ("postgres pgaudit business-write SQL", TERRAFORM / "modules/postgres-ha/main.tf",
         'value        = "ddl,role"', 'value        = "ddl,role,write"'),
        ("postgres pgaudit log_parameter enabled", TERRAFORM / "modules/postgres-ha/main.tf",
         'name         = "pgaudit.log_parameter"\n    value        = "0"',
         'name         = "pgaudit.log_parameter"\n    value        = "1"'),
        ("postgres pgaudit log_statement enabled", TERRAFORM / "modules/postgres-ha/main.tf",
         'name         = "pgaudit.log_statement"\n    value        = "off"',
         'name         = "pgaudit.log_statement"\n    value        = "on"'),
        ("postgres log_statement enabled", TERRAFORM / "modules/postgres-ha/main.tf",
         'name         = "log_statement"\n    value        = "none"',
         'name         = "log_statement"\n    value        = "mod"'),
        ("postgres log_connections enabled", TERRAFORM / "modules/postgres-ha/main.tf",
         'name         = "log_connections"\n    value        = "0"',
         'name         = "log_connections"\n    value        = "1"'),
        ("postgres log_disconnections enabled", TERRAFORM / "modules/postgres-ha/main.tf",
         'name         = "log_disconnections"\n    value        = "0"',
         'name         = "log_disconnections"\n    value        = "1"'),
        ("postgres log_min_error_statement logs failing SQL", TERRAFORM / "modules/postgres-ha/main.tf",
         'name         = "log_min_error_statement"\n    value        = "panic"',
         'name         = "log_min_error_statement"\n    value        = "error"'),
        ("postgres raw postgresql CloudWatch export enabled", TERRAFORM / "modules/postgres-ha/main.tf",
         'enabled_cloudwatch_logs_exports = ["upgrade"]',
         'enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]'),
        ("witness HSM cluster forced to FIPS mode (breaks Ed25519)", hsm,
         'mode       = "NON_FIPS"',
         'mode       = "FIPS"'),
        ("witness HSM cluster downgraded to hsm1.medium", hsm,
         'hsm_type   = "hsm2m.medium"',
         'hsm_type   = "hsm1.medium"'),
        ("CSI KMS quoted string resource literal", kubernetes, 'Resource = aws_kms_key.pv_ebs.arn',
         'Resource = "aws_kms_key.pv_ebs.arn"'),
        ("CSI KMS extra destructive action", kubernetes, '"kms:DescribeKey"]', '"kms:DescribeKey", "kms:ScheduleKeyDeletion"]'),
        ("CSI KMS count = 0 disabled", kubernetes,
         'resource "aws_iam_role_policy" "ebs_csi_kms" {',
         'resource "aws_iam_role_policy" "ebs_csi_kms" {\n  count = 0'),
        ("unrestricted S3 endpoint", network, 'Action    = "s3:GetObject"', 'Action    = "s3:*"'),
        ("unrestricted interface endpoint", network, "merge(permission,", "merge({},"),
        ("all interface actions", network, '["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"]', '["*"]'),
        ("unrestricted Secrets Manager resources", network,
         '"arn:aws:secretsmanager:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:secret:*"', '"*"'),
        ("ECR action wildcard", network, '"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"', '"ecr:*"'),
        ("wildcard interface policy merge override", network, 'merge(permission, {\n      Effect',
         'merge(permission, {\n      Action = "*"\n      Effect'),
        ("wildcard interface policy merge resource", network, 'merge(permission, {\n      Effect',
         'merge(permission, {\n      Resource = "*"\n      Effect'),
        ("public EKS endpoint", kubernetes, "endpoint_public_access  = false", "endpoint_public_access  = true"),
        ("legacy node KMS principal", kubernetes, '"aws:PrincipalArn"', '"aws:SourceArn"'),
        ("missing S3 backend", TERRAFORM / "versions.tf", 'backend "s3" {}', ''),
        ("unshortened HSM SPIFFE SA", hsm, 'local.hsm_service_account_names[svc]', '${var.release_fullname}-${svc}'),
        ("unshortened HSM mTLS Secret", hsm, 'length("${var.release_fullname}-${svc}-hsm-mtls") > 63', 'false'),
    ]:
        variant = {**files, path: files[path].replace(old, new, 1)}
        findings.check(variant != files and bool(infrastructure_failures(variant, TERRAFORM)),
                       f"terraform infrastructure mutation '{label}' was not reported")

    witness_ingress = """
resource "aws_security_group_rule" "forbidden_witness_ingress" {
  type              = "ingress"
  from_port         = 2223
  to_port           = 2225
  protocol          = "tcp"
  security_group_id = aws_cloudhsm_v2_cluster.witness.security_group_id
  cidr_blocks       = ["0.0.0.0/0"]
}
"""
    modern_rule = """
resource "aws_vpc_security_group_ingress_rule" "forbidden_witness_ingress" {
  from_port         = 2223
  to_port           = 2225
  ip_protocol       = "tcp"
  security_group_id = aws_cloudhsm_v2_cluster.witness.security_group_id
  cidr_ipv4         = "0.0.0.0/0"
}
"""
    inline_rule = """
resource "aws_security_group" "unreviewed" {
  ingress {
    from_port       = 2223
    to_port         = 2225
    protocol        = "tcp"
    security_groups = [var.witness_pod_security_group_id]
  }
}
"""
    for label, source in (
        ("legacy ingress", witness_ingress),
        ("VPC ingress", modern_rule),
        ("VPC egress", modern_rule.replace("ingress", "egress")),
        ("inline ingress", inline_rule),
        ("inline egress", inline_rule.replace("ingress", "egress")),
    ):
        variant = {**files, hsm.parent / "extra.tf": source}
        findings.check(any("witness PKCS#11 rules" in error for error in infrastructure_failures(variant, TERRAFORM)),
                       f"terraform extra.tf concealed forbidden witness {label}")
    witness_sg = "aws_cloudhsm_v2_cluster.witness.security_group_id"
    root_witness_rule = witness_ingress.replace(witness_sg, "module.hsm_pkcs11.witness_hsm_security_group_id")
    root_rules = inject(root_main, "", root_witness_rule)
    failures = infrastructure_failures(root_rules, TERRAFORM)
    findings.check(any("unreviewed rule aws_security_group_rule.forbidden_witness_ingress in ." in error for error in failures),
                   f"terraform root rule concealed forbidden witness ingress: {failures}")
    relay = """
output "relay_group" {
  value = var.witness_pod_security_group_id
}
"""
    cross_module_call = """
locals {
  groups = [module.hsm_pkcs11.relay_group]
}
module "witness_rule_fixture" {
  source = "./modules/witness-rule-fixture"
  group  = local.groups[0]
}
"""
    leaf = 'variable "group" { type = string }\n' + modern_rule.replace(witness_sg, "var.group")
    leaf_file = TERRAFORM / "modules/witness-rule-fixture/rules.tf"
    cross_module = {**inject(root_main, "", cross_module_call), hsm.parent / "relay.tf": relay, leaf_file: leaf}
    references = terraform_reference_failures(cross_module, TERRAFORM.parent)
    failures = infrastructure_failures(cross_module, TERRAFORM)
    findings.check(not references and any(
        "unreviewed rule aws_vpc_security_group_ingress_rule.forbidden_witness_ingress in modules/witness-rule-fixture" in error
        for error in failures
    ), f"terraform cross-module witness pod rule concealed forbidden witness ingress: {references + failures}")
    root_inline = inline_rule.replace("var.witness_pod_security_group_id", "module.network.witness_pod_security_group_id")
    failures = infrastructure_failures(inject(root_main, "", root_inline), TERRAFORM)
    findings.check(any("unreviewed rule aws_security_group.unreviewed in ." in error for error in failures),
                   f"terraform root inline rule concealed forbidden witness peer: {failures}")
    dns_port = files[network].replace("from_port                = 53", "from_port                = 2223", 1)
    failures = infrastructure_failures({**files, network: dns_port}, TERRAFORM)
    findings.check(any("unreviewed rule aws_security_group_rule.witness_pod_dns" in error for error in failures),
                   f"terraform reviewed network rule accepted a changed port: {failures}")
    local_ingress = witness_ingress.replace(witness_sg, "local.witness_sg")
    for label, locals_source, rule, expected in (
        ("local witness target", f"locals {{ witness_sg = {witness_sg} }}", local_ingress, "must unconditionally connect"),
        ("recursive local witness target", f"locals {{ target = {witness_sg}\n  witness_sg = local.target\n}}",
         local_ingress, "must unconditionally connect"),
        ("unknown local target", "locals { witness_sg = aws_security_group.witness_hsm.id }",
         local_ingress, "cannot resolve security_group_id"),
        ("computed source", 'locals { peer = "sg-0123456789abcdef0" }',
         witness_ingress.replace(witness_sg, "aws_cloudhsm_v2_cluster.this.security_group_id")
         .replace('cidr_blocks       = ["0.0.0.0/0"]', "source_security_group_id = local.peer"),
         "cannot resolve source_security_group_id"),
        ("computed VPC peer", "locals { peer = local.peer }",
         modern_rule.replace(witness_sg, "aws_cloudhsm_v2_cluster.this.security_group_id")
         .replace('cidr_ipv4         = "0.0.0.0/0"', "referenced_security_group_id = local.peer"),
         "cannot resolve referenced_security_group_id"),
    ):
        variant = {**files, hsm.parent / "extra.tf": f"{locals_source}\n{rule}"}
        errors = infrastructure_failures(variant, TERRAFORM)
        findings.check(any(expected in error for error in errors), f"terraform HSM mutation '{label}' produced {errors}")
    reviewed_alias = 'locals { main_sg = aws_cloudhsm_v2_cluster.this.security_group_id\n  alias = local.main_sg\n}\n'
    aliased = {**files, hsm: reviewed_alias + files[hsm].replace(
        "security_group_id        = aws_cloudhsm_v2_cluster.this.security_group_id", "security_group_id        = local.alias", 1,
    )}
    errors = infrastructure_failures(aliased, TERRAFORM)
    findings.check(not errors, f"terraform HSM fixture with a reviewed SG alias failed: {errors}")
    required_egress = 'resource "aws_security_group_rule" "witness_pods_egress_to_witness_cloudhsm" {\n'
    for repetition in ("  count = 0\n", "  for_each = {}\n"):
        variant = inject(hsm, required_egress, repetition)
        errors = infrastructure_failures(variant, TERRAFORM)
        findings.check(variant != files and any("must unconditionally connect" in error for error in errors),
                       f"terraform witness egress mutation {repetition.strip()!r} produced {errors}")
    for marker in ("END-OF", "КРАЙ"):
        heredoc = f'locals {{\n  fixture = <<{marker}\n/*\n{marker}\n}}\n'
        variant = inject(hsm, "", heredoc + witness_ingress)
        findings.check(any("witness PKCS#11 rules" in error for error in infrastructure_failures(variant, TERRAFORM)),
                       f"terraform heredoc {marker!r} concealed forbidden witness ingress")
    for invalid in ("<<BAD!\nbody\nBAD!\n", "<<VALID\nbody\n"):
        try:
            scan_hcl(invalid)
        except ValueError as error:
            findings.check("HCL heredoc" in str(error), f"unexpected heredoc error: {error}")
        else:
            findings.check(False, f"terraform accepted invalid or unclosed heredoc {invalid!r}")


def check_terraform(
    findings: Findings, production: dict, terraform: str | None, mirror: Path | None,
) -> None:
    tf_files = sorted(path for path in TERRAFORM.rglob("*.tf") if ".terraform" not in path.relative_to(TERRAFORM).parts)
    findings.check(bool(tf_files), "terraform: no .tf files found")
    modules: dict[Path, list[tuple[str, list[str], str]]] = {}
    for path in tf_files:
        relative = path.relative_to(TERRAFORM.parent)
        text = path.read_text(encoding="utf-8")
        code, blank = blank_hcl(text)
        depth = 0
        negative = False
        for ch in blank:
            if ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth -= 1
                negative = negative or depth < 0
        findings.check(depth == 0 and not negative, f"terraform: unbalanced brackets in {relative}")
        blocks = hcl_blocks(code, blank)
        modules.setdefault(path.parent, []).extend(blocks)
        for kind, labels, body in blocks:
            if kind == "resource" and labels[:1] == ["aws_cloudhsm_v2_cluster"]:
                findings.check(
                    re.search(r"\bbackup_retention_policy\b", body) is None,
                    f"terraform: {relative} aws_cloudhsm_v2_cluster.{labels[1]} sets backup_retention_policy, "
                    "which the aws provider does not support (set retention out-of-band)",
                )
        findings.check(
            re.search(r"^\s*backup_retention_policy\s*[{=]", code, re.MULTILINE) is None,
            f"terraform: {relative} declares a backup_retention_policy block or argument",
        )

    for directory, blocks in sorted(modules.items()):
        nodes = {node for kind, labels, _ in blocks if (node := block_node(kind, labels))}
        graph: dict[str, set[str]] = {}
        for kind, labels, body in blocks:
            node = block_node(kind, labels)
            if node is None:
                continue
            references = set()
            for candidate in nodes:
                if candidate != node and re.search(rf"(?<![\w.]){re.escape(candidate)}\b", body):
                    references.add(candidate)
            graph[node] = references
        cycle = find_cycle(graph)
        findings.check(
            cycle is None,
            f"terraform: reference cycle in {directory.relative_to(TERRAFORM.parent)}: {' -> '.join(cycle or [])}",
        )

    root_variables = (TERRAFORM / "variables.tf").read_text(encoding="utf-8")
    witness_broker_ports = {
        str(production["services"][wb]["port"])
        for wb in HSM_WITNESS_BROKER_SERVICES
        if wb in production["services"]
    }
    witness_port = next(iter(witness_broker_ports)) if len(witness_broker_ports) == 1 else "8443"
    findings.check(
        witness_broker_ports == {"8443"},
        f"chart: all 3 witness brokers must listen on TCP 8443 (got {sorted(witness_broker_ports)})",
    )
    network_variables = (TERRAFORM / "modules/network/variables.tf").read_text(encoding="utf-8")
    for location, variables in (("root", root_variables), ("network", network_variables)):
        variable = named_block(hcl_blocks(*blank_hcl(variables)), "variable", "witness_service_port")
        findings.check(dict(hcl_attributes(variable)).get("default") == witness_port,
                       f"terraform: {location} witness_service_port must default to the chart's witness broker port {witness_port}")
    vpc_cidr = default_of(root_variables, "vpc_cidr")
    findings.check(vpc_cidr is not None, "terraform: variable vpc_cidr has no string default")
    network_main = (TERRAFORM / "modules/network/main.tf").read_text(encoding="utf-8")
    code, blank = blank_hcl(network_main)
    subnets: dict[str, list[ipaddress.IPv4Network]] = {}
    if vpc_cidr:
        vpc = ipaddress.ip_network(vpc_cidr)
        for kind, labels, body in hcl_blocks(code, blank):
            if kind != "resource" or labels[:1] != ["aws_subnet"]:
                continue
            match = re.search(
                r"cidr_block\s*=\s*cidrsubnet\(\s*var\.vpc_cidr\s*,\s*(\d+)\s*,\s*(\d+)\s*\+\s*count\.index\s*\)", body,
            )
            findings.check(match is not None, f"terraform: aws_subnet.{labels[1]} is not a cidrsubnet(var.vpc_cidr, n, base + count.index) layout")
            if match is None:
                continue
            newbits, base = int(match.group(1)), int(match.group(2))
            # The module requires at least 3 AZs; check the layout up to the 10 slots each tier reserves.
            subnets[labels[1]] = [
                list(vpc.subnets(new_prefix=vpc.prefixlen + newbits))[base + az] for az in range(10)
            ]
        flat = [(name, net) for name, nets in subnets.items() for net in nets]
        overlaps = [
            f"{a}:{x}~{b}:{y}" for i, (a, x) in enumerate(flat) for b, y in flat[i + 1:] if x.overlaps(y)
        ]
        findings.check(not overlaps, f"terraform: overlapping subnet CIDRs {overlaps[:5]}")
        findings.check({"data", "hsm"} <= subnets.keys(), "terraform: data/hsm subnet tiers missing")
        for tier, values_path, values_list in (
            ("data", "global.postgres.cidrs", production["global"]["postgres"].get("cidrs") or []),
            ("hsm", "global.hsm.clusterCidrs", production["global"]["hsm"].get("clusterCidrs") or []),
        ):
            expected = [str(net) for net in subnets.get(tier, [])[: len(values_list)]]
            findings.check(
                len(values_list) >= 3 and [str(v) for v in values_list] == expected,
                f"values-production {values_path} {values_list} does not match the Terraform {tier} subnets {expected}",
            )

    check_terraform_references(findings)

    if terraform:
        result = subprocess.run(
            [terraform, "fmt", "-check", "-recursive", str(TERRAFORM)],
            capture_output=True, text=True, check=False,
        )
        findings.check(result.returncode == 0, f"terraform fmt -check failed: {result.stdout}{result.stderr}")
        print("terraform: fmt -check ran")
        if mirror:
            terraform_validate(findings, terraform, mirror)


# -------------------------------------------------------- production network fixture


def fixture_network_failures(overrides: dict) -> list[str]:
    g = overrides["global"]
    failures = []
    proxy_cidrs = g["ingress"]["trustedProxyCidrs"]
    worker_cidrs = [str(net) for net in tier_subnets(TERRAFORM, "services")]
    if not worker_cidrs or set(proxy_cidrs) != set(worker_cidrs):
        failures.append("production fixture trusted proxies must cover the ingress-nginx pod subnets")
    witness = g["hsm"]["witness"]
    witness_subnets = tier_subnets(TERRAFORM, "witness_hsm")
    endpoints = [ipaddress.ip_address(ip) for ip in witness["endpoints"]]
    if not endpoints or any(not any(ip in subnet for subnet in witness_subnets) for ip in endpoints) or (
        set(witness["clusterCidrs"]) != {f"{ip}/32" for ip in endpoints}
    ):
        failures.append("production fixture witness HSM CIDRs must match the endpoint IPs in the dedicated witness tier")
    return failures


def check_fixture_network(findings: Findings, overrides: dict) -> None:
    failures = fixture_network_failures(overrides)
    findings.check(not failures, f"{failures}")
    for label, variant in (
        ("NLB subnets used as trusted proxies", deep_merge(overrides, {
            "global": {"ingress": {"trustedProxyCidrs": [str(net) for net in tier_subnets(TERRAFORM, "ingress_lb")]}}
        })),
        ("witness endpoints in shared HSM tier", deep_merge(overrides, {
            "global": {"hsm": {"witness": {"endpoints": ["10.50.30.21"], "clusterCidrs": ["10.50.30.21/32"]}}}
        })),
    ):
        findings.check(variant != overrides and bool(fixture_network_failures(variant)),
                       f"production fixture mutation '{label}' was not reported")


# -------------------------------------------------------------------- HSM manifest


def _catalogue_witness_domains() -> frozenset[str]:
    catalogue = json.loads(KEY_CATALOGUE.read_text(encoding="utf-8"))
    return frozenset(
        str(entry["domain"])
        for entry in (catalogue.get("key_catalog") or [])
        if isinstance(entry, dict) and entry.get("service_owner") == "SVC-WIT" and isinstance(entry.get("domain"), str)
    )


CATALOGUE_WITNESS_DOMAINS = _catalogue_witness_domains()
REQUIRED_WITNESS_DOMAINS = frozenset({"witness-release-operator", "witness-independent-review", "witness-audit"})
WITNESS_BROKER_BY_DOMAIN = {
    "witness-release-operator": "ops-keys-witness-release-operator",
    "witness-independent-review": "ops-keys-witness-independent-review",
    "witness-audit": "ops-keys-witness-audit",
}
WITNESS_DOMAIN_BY_BROKER = {broker: domain for domain, broker in WITNESS_BROKER_BY_DOMAIN.items()}
HSM_WITNESS_BROKER_SERVICES = frozenset(WITNESS_BROKER_BY_DOMAIN.values())
HSM_BROKER_SERVICES = frozenset({"ops-keys"}) | HSM_WITNESS_BROKER_SERVICES
CLOUDHSM_CU_RE = re.compile(r"^[A-Za-z0-9_]{1,31}$")
WITNESS_DOMAIN_EXPECTED_CU = {
    "witness-release-operator": "cu_bgow_wit_release",
    "witness-independent-review": "cu_bgow_wit_review",
    "witness-audit": "cu_bgow_wit_audit",
}


def hsm_manifest_failures(manifest: dict, production: dict) -> list[str]:
    failures: list[str] = []

    def require(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    services = production["services"]
    trust_domain = production["global"]["spire"]["trustDomain"]
    fullname = production.get("fullnameOverride") or "bgow"
    slots = manifest.get("slots") or []
    require(manifest.get("policy", {}).get("forbid_softhsm") is True, "hsm-slots: policy.forbid_softhsm must be true")
    libraries = tuple(entry["library_path"] for entry in manifest["policy"]["allowed_pkcs11_libraries"])
    require(
        sorted(libraries) == sorted(CERTIFIED_PKCS11_LIBRARIES),
        f"hsm-slots: allowed_pkcs11_libraries {libraries} differ from the chart allowlist",
    )
    module_source = OPS_KEYS_MODULE_SELECTION.read_text(encoding="utf-8")
    path_constants = dict(re.findall(r'\bPath\s+([A-Z0-9_]+)\s*=\s*Path\.of\("([^"]+)"\)', module_source))
    broker_allowlist = module_source.split("PRODUCTION_LIBRARIES = Set.of(", 1)[-1].split(");", 1)[0]
    broker_paths = re.findall(r'Path\.of\("([^"]+)"\)', broker_allowlist)
    for const_name in re.findall(r'\b([A-Z][A-Z0-9_]+)\b', broker_allowlist):
        if const_name in path_constants:
            broker_paths.append(path_constants[const_name])
    require(
        sorted(broker_paths) == sorted(libraries),
        "hsm-slots: broker production library allowlist differs from the HSM manifest",
    )
    indices = [slot["slot_index"] for slot in slots]
    require(sorted(indices) == list(range(len(slots))) and len(slots) <= 11, f"hsm-slots: slot indices {indices} are not 0..n-1 (n <= 11)")
    labels = [slot["partition_label"] for slot in slots]
    require(len(set(labels)) == len(labels), "hsm-slots: duplicate partition_label")
    cloudhsm_model = (manifest.get("slot_model") or {}).get("cloudhsm") or {}
    require(
        cloudhsm_model.get("isolation") == "per-domain-crypto-user",
        "hsm-slots: slot_model.cloudhsm.isolation must be 'per-domain-crypto-user'",
    )
    require(
        cloudhsm_model.get("cluster_modes") == {"main": "FIPS", "witness": "NON_FIPS"}
        and (cloudhsm_model.get("cluster_hsm_types") or {}).get("witness") == "hsm2m.medium"
        and cloudhsm_model.get("eddsa_mechanism") == "CKM_CLOUDHSM_EDDSA",
        "hsm-slots: slot_model.cloudhsm must declare cluster_modes={main: FIPS, witness: NON_FIPS}, witness hsm_type=hsm2m.medium, and eddsa_mechanism=CKM_CLOUDHSM_EDDSA",
    )
    require(
        CATALOGUE_WITNESS_DOMAINS == REQUIRED_WITNESS_DOMAINS,
        f"hsm-slots: witness domains {sorted(REQUIRED_WITNESS_DOMAINS)} must match infra/key-management/catalogue.json ({sorted(CATALOGUE_WITNESS_DOMAINS)})",
    )
    clusters_by_key = {
        key: cluster for cluster, keys in (cloudhsm_model.get("clusters") or {}).items() for key in keys
    }
    by_index = {slot["slot_index"]: slot for slot in slots}
    seen_cus: dict[str, int] = {}
    witness_domains_seen: set[str] = set()
    witness_spiffe_seen: set[str] = set()
    for slot in slots:
        where = f"hsm-slots slot {slot['slot_index']}"
        users = slot.get("cloudhsm_crypto_users") or []
        require(len(users) == 1, f"{where}: exactly one per-domain Crypto User expected, got {users}")
        if users:
            cu = users[0]
            require(
                isinstance(cu, str) and bool(CLOUDHSM_CU_RE.fullmatch(cu)),
                f"{where}: AWS CloudHSM Crypto User {cu!r} must match ^[A-Za-z0-9_]{{1,31}}$ (alphanumeric + underscore only, max 31 chars)",
            )
            require(
                cu not in seen_cus,
                f"{where}: CloudHSM Crypto User {cu!r} is shared with slot {seen_cus.get(cu)}; distinct key domains must have separate per-domain CUs",
            )
            seen_cus[cu] = slot["slot_index"]
        if slot["logical_key_id"] == "trust-lote-signer-key":
            require(
                slot.get("custody") == "offline" and users == ["cu_bgow_trust_pub"]
                and slot.get("authorized_spiffe_ids") == [] and slot.get("hsm_cluster") == "main"
                and clusters_by_key.get(slot["logical_key_id"]) == "main",
                f"{where}: trust publication signing must use offline publisher cu_bgow_trust_pub without workload identities",
            )
            continue
        require(slot.get("hsm_cluster") in ("main", "witness"), f"{where}: hsm_cluster must be main or witness")
        if slot.get("hsm_cluster") == "witness":
            domain = slot.get("witness_domain")
            require(
                domain in REQUIRED_WITNESS_DOMAINS,
                f"{where}: witness slot must declare witness_domain in {sorted(REQUIRED_WITNESS_DOMAINS)} (got {domain!r})",
            )
            if domain:
                witness_domains_seen.add(domain)
                expected_cu = WITNESS_DOMAIN_EXPECTED_CU.get(domain)
                require(
                    users == [expected_cu],
                    f"{where}: witness domain {domain} must use dedicated CloudHSM Crypto User {expected_cu!r} (got {users})",
                )
                expected_spiffe = f"spiffe://{trust_domain}/ns/{NAMESPACE}/sa/{fullname}-ops-keys-{domain}"
                require(
                    slot.get("authorized_spiffe_ids") == [expected_spiffe],
                    f"{where}: witness authorized_spiffe_ids {slot.get('authorized_spiffe_ids')} != [{expected_spiffe}]",
                )
                require(
                    slot.get("key_domain") == domain and domain in CATALOGUE_WITNESS_DOMAINS,
                    f"{where}: witness key_domain ({slot.get('key_domain')!r}) and witness_domain ({domain!r}) must match infra/key-management/catalogue.json",
                )
                witness_spiffe_seen.add(expected_spiffe)
            keys = slot.get("keys") or []
            p256_keys = [
                k for k in keys
                if isinstance(k, dict) and k.get("algorithm") == "ECDSA" and k.get("curve") == "secp256r1"
                and k.get("jws_alg") == "ES256" and k.get("pkcs11_mechanism") == "CKM_ECDSA"
            ]
            ed25519_keys = [
                k for k in keys
                if isinstance(k, dict) and k.get("algorithm") == "EdDSA" and k.get("curve") == "Ed25519"
                and k.get("pkcs11_mechanism") == "CKM_CLOUDHSM_EDDSA"
                and k.get("cosignature_format") == "c2sp-tlog-cosignature-v1.0.1-type-0x04"
            ]
            require(
                len(keys) == 2 and len(p256_keys) == 1 and len(ed25519_keys) == 1,
                f"{where}: witness domain {domain!r} must declare exactly two distinct keys: P-256 ES256 JWS + Ed25519 CKM_CLOUDHSM_EDDSA C2SP v1.0.1 type-0x04 (standard CKM_EDDSA is unsupported by CloudHSM SDK 5)",
            )
            for k in keys:
                if isinstance(k, dict):
                    require(
                        clusters_by_key.get(k.get("logical_key_id")) == "witness",
                        f"{where}: slot_model.cloudhsm.clusters.witness missing {k.get('logical_key_id')!r}",
                    )
            continue
        cu = users[0] if users else ""
        require(
            isinstance(cu, str) and cu.startswith("cu_bgow_") and not cu.startswith("cu_bgow_wit_"),
            f"{where}: main-cluster key domain must use a dedicated per-domain Crypto User cu_bgow_<domain> (got {users})",
        )
        require(
            clusters_by_key.get(slot["logical_key_id"]) == slot.get("hsm_cluster"),
            f"{where}: slot_model.cloudhsm.clusters places {slot['logical_key_id']} on another cluster",
        )
        expected_spiffe = f"spiffe://{trust_domain}/ns/{NAMESPACE}/sa/{fullname}-ops-keys"
        require(
            slot.get("authorized_spiffe_ids") == [expected_spiffe],
            f"{where}: authorized_spiffe_ids {slot.get('authorized_spiffe_ids')} != [{expected_spiffe}]",
        )
    require(
        witness_domains_seen == REQUIRED_WITNESS_DOMAINS and len(witness_spiffe_seen) == len(REQUIRED_WITNESS_DOMAINS),
        f"hsm-slots: must define all 3 independent witness domains {sorted(REQUIRED_WITNESS_DOMAINS)} with distinct identities (got {sorted(witness_domains_seen)})",
    )
    for name, svc in services.items():
        if name not in HSM_BROKER_SERVICES:
            require(
                not svc.get("hsmAccess") and not svc.get("hsmSlots"),
                f"chart service {name}: application pods must not mount direct HSM client/credentials/PIN (use OPS-KEYS broker)",
            )
            continue
        if not svc.get("hsmAccess"):
            continue
        entries = svc.get("hsmSlots") or []
        require(bool(entries), f"chart service {name}: hsmAccess without hsmSlots")
        expected_cluster = "witness" if name in HSM_WITNESS_BROKER_SERVICES else "main"
        require(
            (svc.get("hsmCluster") or "main") == expected_cluster,
            f"chart service {name}: hsmCluster must be {expected_cluster!r}",
        )
        if name in HSM_WITNESS_BROKER_SERVICES:
            expected_domain = WITNESS_DOMAIN_BY_BROKER[name]
            require(
                len(entries) == 1 and entries[0].get("name") == expected_domain,
                f"chart service {name}: witness broker must own exactly one slot {expected_domain} (got {entries!r})",
            )
        for entry in entries:
            slot = by_index.get(entry.get("slotIndex"))
            require(slot is not None, f"chart service {name}: hsmSlots {entry} is not in hsm-slots.yaml")
            if slot is None:
                continue
            require(
                slot["partition_label"] == f"bgow-prod-{entry.get('name')}",
                f"chart service {name}: hsmSlots name {entry.get('name')} != partition {slot['partition_label']}",
            )
            require(
                slot.get("hsm_cluster") == expected_cluster,
                f"chart service {name}: slot {slot['slot_index']} belongs to cluster {slot.get('hsm_cluster')!r}, not {expected_cluster!r}",
            )
            slot_cus = slot.get("cloudhsm_crypto_users") or []
            require(
                len(slot_cus) == 1 and bool(CLOUDHSM_CU_RE.fullmatch(str(slot_cus[0]))),
                f"chart service {name}: slot {slot['slot_index']} Crypto User {slot_cus} is invalid for AWS CloudHSM",
            )

    for broker_name in sorted(HSM_BROKER_SERVICES):
        broker = services.get(broker_name) or {}
        require(bool(broker), f"hsm-slots: chart must define deployable {broker_name} broker service")
        env = broker.get("env") or {}
        require(
            env.get("BGOW_PKCS11_LIBRARY") == "{{ .Values.global.hsm.libraryPath }}",
            f"{broker_name}: BGOW_PKCS11_LIBRARY must be the certified global.hsm.libraryPath",
        )
        require(
            env.get("BGOW_SPIFFE_TRUST_DOMAIN") == "{{ .Values.global.spire.trustDomain }}",
            f"{broker_name}: BGOW_SPIFFE_TRUST_DOMAIN must be global.spire.trustDomain",
        )
        if broker_name in HSM_WITNESS_BROKER_SERVICES:
            expected_domain = WITNESS_DOMAIN_BY_BROKER[broker_name]
            require(
                env.get("BGOW_BROKER_DOMAIN") == expected_domain and expected_domain in CATALOGUE_WITNESS_DOMAINS,
                f"{broker_name}: BGOW_BROKER_DOMAIN must be {expected_domain!r} matching infra/key-management/catalogue.json (got {env.get('BGOW_BROKER_DOMAIN')!r})",
            )
            require(
                "witness-service" in (broker.get("allowedIngressServices") or []),
                f"{broker_name}: allowedIngressServices must permit witness-service",
            )
        slot_template = env.get("BGOW_PKCS11_SLOT", "")
        partitioned_slot = re.search(r"\{\{ else \}\}(\d+)\{\{ end \}\}", slot_template)
        cloudhsm_slot = re.search(r'eq \.Values\.global\.hsm\.provider "cloudhsm" \}\}(\d+)\{\{', slot_template)
        ops_slots = [entry.get("slotIndex") for entry in broker.get("hsmSlots") or []]
        require(
            cloudhsm_slot is not None and int(cloudhsm_slot.group(1)) == cloudhsm_model.get("slot_list_index"),
            f"{broker_name}: BGOW_PKCS11_SLOT for cloudhsm must be slot_list_index ({slot_template!r})",
        )
        require(
            partitioned_slot is not None and int(partitioned_slot.group(1)) in ops_slots,
            f"{broker_name}: partitioned BGOW_PKCS11_SLOT must be in its hsmSlots slotIndex {ops_slots} ({slot_template!r})",
        )
    return failures


def check_hsm_manifest(findings: Findings, production: dict) -> None:
    manifest = load_yaml(HSM_SLOTS)
    failures = hsm_manifest_failures(manifest, production)
    findings.check(not failures, f"{failures}")


# ------------------------------------------------------------------- Spring TLS


def spring_services() -> set[str]:
    found = set()
    for service_dir in sorted((ROOT / "services").iterdir()):
        main = service_dir / "src/main"
        if not main.is_dir():
            continue
        for source in main.rglob("*"):
            if source.suffix in (".kt", ".java") and "@SpringBootApplication" in source.read_text(encoding="utf-8", errors="replace"):
                found.add(service_dir.name)
                break
    return found


def check_spring_tls(findings: Findings, values: dict) -> None:
    spring = spring_services()
    findings.check(bool(spring), "spring: no @SpringBootApplication service discovered")
    expected = {
        "SERVER_SSL_ENABLED": "true",
        "SERVER_SSL_CERTIFICATE": "/etc/bgow/tls/tls.crt",
        "SERVER_SSL_CERTIFICATE_PRIVATE_KEY": "/etc/bgow/tls/tls.key",
        "SERVER_SSL_ENABLED_PROTOCOLS": "TLSv1.3",
    }
    for name, svc in sorted(values["services"].items()):
        if name not in spring or not (svc.get("tls") or {}).get("enabled"):
            continue
        env = svc.get("env") or {}
        for key, value in expected.items():
            findings.check(str(env.get(key)) == value, f"spring service {name}: {key} must be {value!r} (got {env.get(key)!r})")


# ------------------------------------------------- platform NetworkPolicies (strict)


PLATFORM_NAMESPACES = ("kube-system", "ingress-nginx", "spire", "cert-manager", "monitoring")

API_SERVICE_CIDR = "172.20.0.0/16"
API_CLUSTER_IP = "172.20.0.1/32"
PLATFORM_API_POLICIES = {
    ("kube-system", "coredns"): {"k8s-app": "kube-dns"},
    ("kube-system", "ebs-csi-controller"): {"app": "ebs-csi-controller"},
    ("kube-system", "ebs-csi-node"): {"app": "ebs-csi-node"},
    ("kube-system", "efs-csi-controller"): {"app": "efs-csi-controller"},
    ("ingress-nginx", "ingress-nginx-controller"): {
        "app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/component": "controller",
    },
    ("ingress-nginx", "ingress-nginx-admission-jobs"): {
        "app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/component": "admission-webhook",
    },
    ("spire", "spire-server"): {"app.kubernetes.io/name": "server"},
    ("spire", "spire-agent"): {"app.kubernetes.io/name": "agent"},
    ("cert-manager", "cert-manager-api-and-dns"): {"app.kubernetes.io/instance": "cert-manager"},
    ("monitoring", "prometheus"): {"app.kubernetes.io/name": "prometheus"},
    ("monitoring", "grafana"): {"app.kubernetes.io/name": "grafana"},
    ("monitoring", "prometheus-operator"): {"app": "kube-prometheus-stack-operator"},
    ("monitoring", "prometheus-operator-admission-jobs"): {
        "app.kubernetes.io/component": "prometheus-operator-webhook",
    },
}



def load_yaml_documents(path: Path) -> list[Any]:
    with path.open(encoding="utf-8") as handle:
        return [doc for doc in yaml.load_all(handle, Loader=UniqueKeyLoader) if doc is not None]  # noqa: S506


NETWORK_POLICY_PROTOCOLS = frozenset({"TCP", "UDP", "SCTP"})
RFC6335_PORT_NAME = re.compile(r"^(?=[a-z0-9-]{1,15}$)(?=.*[a-z])[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


def _valid_named_port(value: Any) -> bool:
    """Kubernetes RFC 6335 IANA_SVC_NAME port name: lowercase [a-z0-9-], <=15 chars, >=1 letter, no '--'."""
    return isinstance(value, str) and bool(RFC6335_PORT_NAME.fullmatch(value)) and "--" not in value


def _native_port(value: Any) -> bool:
    # Numeric ports must be native YAML integers, never quoted strings, booleans or other scalars.
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


@dataclass(frozen=True)
class PortEntry:
    """One port entry of a rule as Kubernetes would match it."""
    protocol: str
    start: int
    end: int
    strict: bool  # an explicit native-integer port (or resolved named port) the verifier accepts


@dataclass(frozen=True)
class RulePorts:
    """The ``ports`` of one NetworkPolicy rule, normalised once for every check.

    ``all_ports`` follows the API: omitted ``ports`` or ``ports: []`` match every port.
    ``entries`` is what Kubernetes would match; ``errors`` lists everything the verifier rejects
    (non-list ports, scalar entries, non-canonical protocols, quoted, boolean, out-of-range or
    portless entries, invalid endPort ranges and unresolved named ports)."""
    all_ports: bool
    malformed: bool
    entries: tuple[PortEntry, ...]
    errors: tuple[str, ...]

    def numbers(self) -> set[tuple[str, int]]:
        """Expanded explicit (protocol, port) pairs; portless and rejected entries are excluded."""
        return {(entry.protocol, number) for entry in self.entries if entry.strict
                for number in range(entry.start, entry.end + 1)}

    def permits(self, protocol: str, port: int) -> bool:
        if self.all_ports:
            return True
        return not self.malformed and any(
            entry.protocol == protocol and entry.start <= port <= entry.end for entry in self.entries
        )


def rule_ports(rule: dict, named_ports: Mapping[str, int] | None = None) -> RulePorts:
    """Normalise a rule's ``ports``; ``named_ports`` resolves lower-case container port names."""
    ports = rule.get("ports")
    if ports is None or ports == []:
        return RulePorts(True, False, (), ())
    if not isinstance(ports, list):
        return RulePorts(False, True, (), (f"has malformed ports {ports!r}",))
    named = named_ports or {}
    entries: list[PortEntry] = []
    errors: list[str] = []
    for entry in ports:
        if not isinstance(entry, dict):
            errors.append(f"has malformed port entry {entry!r}")
            continue
        protocol = "TCP" if entry.get("protocol") is None else entry["protocol"]
        if not isinstance(protocol, str) or protocol not in NETWORK_POLICY_PROTOCOLS:
            errors.append(f"has invalid protocol {protocol!r}")
            continue
        port, end = entry.get("port"), entry.get("endPort")
        if port is None or port == "":
            # A portless entry admits every port of the protocol; the verifier demands explicit ports.
            entries.append(PortEntry(protocol, 1, 65535, False))
            errors.append(f"has invalid port {port!r}")
        elif _valid_named_port(port) and port in named:
            resolved = named[port]
            entries.append(PortEntry(protocol, resolved, resolved, end is None))
            if end is not None:
                errors.append(f"has invalid endPort {end!r} for named port {port!r}")
        elif not _native_port(port):
            errors.append(f"has invalid port {port!r}")
        elif end is None:
            entries.append(PortEntry(protocol, port, port, True))
        elif _native_port(end) and port <= end:
            entries.append(PortEntry(protocol, port, end, True))
        else:
            errors.append(f"has invalid endPort {end!r} for port {port}")
    return RulePorts(False, any(not isinstance(entry, dict) for entry in ports), tuple(entries), tuple(errors))


def _rule_ports(rule: dict) -> tuple[set[tuple[str, int]], list[str]]:
    normalized = rule_ports(rule)
    return normalized.numbers(), list(normalized.errors)


def _ports(rule: dict) -> set[tuple[str, int]]:
    return rule_ports(rule).numbers()


def permits_tcp_port(rule: dict, port: int, *, named_ports: frozenset[str] = frozenset()) -> bool:
    """Whether Kubernetes would admit TCP ``port`` through ``rule`` (``named_ports`` name that port)."""
    return rule_ports(rule, {name: port for name in named_ports if _valid_named_port(name)}).permits("TCP", port)


def policy_types(spec: dict) -> set[str]:
    """Effective policyTypes per the NetworkPolicy API: omitted or empty policyTypes means Ingress,
    plus Egress when the policy has a non-empty egress section."""
    declared = spec.get("policyTypes")
    if declared:
        return {item for item in declared if isinstance(item, str)} if isinstance(declared, list) else set()
    return {"Ingress", "Egress"} if spec.get("egress") else {"Ingress"}


def permits_external_https(rule: dict) -> bool:
    return permits_tcp_port(rule, 443, named_ports=frozenset({"https"}))


INTERNAL_IPV4_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)


def is_internal_cidr(cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if isinstance(net, ipaddress.IPv4Network):
        return net.prefixlen > 0 and any(net.subnet_of(private) for private in INTERNAL_IPV4_NETWORKS)
    return net.prefixlen > 0 and (net.is_private or net.is_loopback or net.is_link_local)


def _effective_ip_block_networks(block: dict) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None:
    if not isinstance(block, dict):
        return None
    try:
        net = ipaddress.ip_network(str(block.get("cidr", "")), strict=False)
    except ValueError:
        return None
    remaining = [net]
    for exc_cidr in block.get("except") or []:
        try:
            exc = ipaddress.ip_network(str(exc_cidr), strict=False)
        except ValueError:
            return None
        if exc.version != net.version:
            return None
        updated = []
        for sub in remaining:
            if sub.subnet_of(exc):
                continue
            if exc.subnet_of(sub):
                updated.extend(sub.address_exclude(exc))
            else:
                updated.append(sub)
        remaining = updated
    return remaining


def is_internal_ip_block(block: dict) -> bool:
    """Return True iff every effective subnet of ipBlock (cidr minus all excepts) is internal."""
    remaining = _effective_ip_block_networks(block)
    return remaining is not None and all(is_internal_cidr(str(sub)) for sub in remaining)


def pod_selectors_overlap(selector_a: dict | None, selector_b: dict | None) -> bool:
    """Return True iff two Kubernetes LabelSelectors can match at least one common Pod."""
    constraints: dict[str, list[tuple[str, list[str]]]] = {}
    for selector in (selector_a or {}, selector_b or {}):
        if not isinstance(selector, dict):
            return True
        for key, value in (selector.get("matchLabels") or {}).items():
            constraints.setdefault(str(key), []).append(("In", [str(value)]))
        for expr in selector.get("matchExpressions") or []:
            if not isinstance(expr, dict) or "key" not in expr or "operator" not in expr:
                continue
            op = str(expr["operator"])
            raw_vals = expr.get("values")
            vals = [str(v) for v in raw_vals] if isinstance(raw_vals, list) else []
            constraints.setdefault(str(expr["key"]), []).append((op, vals))
    for reqs in constraints.values():
        must_exist = False
        must_not_exist = False
        allowed: set[str] | None = None
        forbidden: set[str] = set()
        unknown_op = False
        for op, vals in reqs:
            if op == "In":
                must_exist = True
                val_set = set(vals)
                allowed = val_set if allowed is None else (allowed & val_set)
            elif op == "NotIn":
                forbidden.update(vals)
            elif op == "Exists":
                must_exist = True
            elif op == "DoesNotExist":
                must_not_exist = True
            else:
                unknown_op = True
        if unknown_op:
            continue
        if must_exist and must_not_exist:
            return False
        if allowed is not None and not (allowed - forbidden):
            return False
    return True


def selector_matches_labels(selector: dict | None, labels: dict[str, str]) -> bool:
    """Return True iff a Kubernetes LabelSelector matches a Pod carrying exactly ``labels``."""
    if selector is None:
        return True
    if not isinstance(selector, dict) or set(selector) - {"matchLabels", "matchExpressions"}:
        return False
    match_labels = selector.get("matchLabels", {})
    expressions = selector.get("matchExpressions", [])
    if not isinstance(match_labels, dict) or not isinstance(expressions, list):
        return False
    if any(not isinstance(value, str) or labels.get(key) != value for key, value in match_labels.items()):
        return False
    for expr in expressions:
        if not isinstance(expr, dict) or not isinstance(expr.get("key"), str):
            return False
        key = expr["key"]
        op = expr.get("operator")
        vals = expr.get("values", [])
        if not isinstance(vals, list) or not all(isinstance(value, str) for value in vals):
            return False
        if op == "In":
            if key not in labels or labels[key] not in vals:
                return False
        elif op == "NotIn":
            if not vals or (key in labels and labels[key] in vals):
                return False
        elif op == "Exists":
            if vals or key not in labels:
                return False
        elif op == "DoesNotExist":
            if vals or key in labels:
                return False
        else:
            return False
    return True


def selector_subsumes_labels(selector: dict | None, labels: dict[str, str]) -> bool:
    """Return True iff every Pod carrying at least ``labels`` (plus any extra labels) matches ``selector``."""
    if not selector:
        return True
    if not isinstance(selector, dict):
        return False
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(str(key)) != str(value):
            return False
    for expr in selector.get("matchExpressions") or []:
        if not isinstance(expr, dict) or "key" not in expr or "operator" not in expr:
            return False
        key = str(expr["key"])
        op = str(expr["operator"])
        raw_vals = expr.get("values")
        vals = [str(v) for v in raw_vals] if isinstance(raw_vals, list) else []
        if op == "In":
            if key not in labels or labels[key] not in vals:
                return False
        elif op == "Exists":
            if key not in labels:
                return False
        elif op == "NotIn":
            # Only guaranteed for every pod carrying ``labels`` if ``key`` is fixed by ``labels`` to a non-forbidden value.
            if key not in labels or labels[key] in vals:
                return False
        elif op == "DoesNotExist":
            # A pod carrying ``labels`` plus an extra label ``key`` would not match DoesNotExist.
            return False
        else:
            return False
    return True


def _is_empty_selector(selector: Any) -> bool:
    """Return True iff ``selector`` is a Kubernetes empty LabelSelector matching everything."""
    if not isinstance(selector, dict):
        return False
    if set(selector.keys()) - {"matchLabels", "matchExpressions"}:
        return False
    return not (selector.get("matchLabels") or {}) and not (selector.get("matchExpressions") or [])


def _is_all_pods_all_namespaces_peer(peer: Any) -> bool:
    """Return True iff a NetworkPolicyPeer selects all pods in all namespaces."""
    if not isinstance(peer, dict):
        return False
    if "ipBlock" in peer or set(peer.keys()) - {"namespaceSelector", "podSelector"}:
        return False
    if "namespaceSelector" not in peer or not _is_empty_selector(peer["namespaceSelector"]):
        return False
    if "podSelector" in peer and peer["podSelector"] is not None:
        return _is_empty_selector(peer["podSelector"])
    return True


def _selector_keys(selector: Any) -> set[str]:
    if not isinstance(selector, dict):
        return set()
    keys = set((selector.get("matchLabels") or {}).keys())
    for expr in selector.get("matchExpressions") or []:
        if isinstance(expr, dict) and isinstance(expr.get("key"), str):
            keys.add(expr["key"])
    return keys


def _policy_applies_to_workload(pod_sel: Any, workload_labels: dict[str, str]) -> bool:
    """Return True if ``pod_sel`` selects pods with ``workload_labels`` (broadly or via a subset refining those workload keys)."""
    if selector_matches_labels(pod_sel, workload_labels):
        return True
    return (
        bool(_selector_keys(pod_sel) & set(workload_labels.keys()))
        and pod_selectors_overlap({"matchLabels": workload_labels}, pod_sel)
    )


def _selector_confines_to_labels(selector: Any, required_labels: dict[str, str]) -> bool:
    """Return True iff ``selector`` matches every pod with ``required_labels`` and ONLY pods carrying those exact key/value pairs."""
    if not isinstance(selector, dict) or not required_labels:
        return False
    if set(selector.keys()) - {"matchLabels", "matchExpressions"}:
        return False
    if not selector_subsumes_labels(selector, required_labels):
        return False
    match_labels = selector.get("matchLabels") or {}
    if not isinstance(match_labels, dict):
        return False
    match_expressions = selector.get("matchExpressions") or []
    if not isinstance(match_expressions, list):
        return False
    for key, expected_value in required_labels.items():
        if match_labels.get(key) == expected_value:
            continue
        confined_by_expr = any(
            isinstance(expr, dict)
            and expr.get("key") == key
            and expr.get("operator") == "In"
            and isinstance(expr.get("values"), list)
            and set(expr["values"]) == {expected_value}
            for expr in match_expressions
        )
        if not confined_by_expr:
            return False
    return True


def _peer_targets_coredns(
    peer: Any,
    *,
    policy_namespace: str,
    dns_namespace: str | None,
    dns_selector: dict[str, str],
) -> bool:
    """Return True iff ``peer`` strictly targets ONLY canonical CoreDNS pods in ``dns_namespace``."""
    if not isinstance(peer, dict) or not dns_namespace or not dns_selector:
        return False
    if "ipBlock" in peer or set(peer.keys()) - {"namespaceSelector", "podSelector"}:
        return False
    ns_sel = peer.get("namespaceSelector")
    if ns_sel is None:
        if policy_namespace != dns_namespace:
            return False
    elif not _selector_confines_to_labels(ns_sel, {"kubernetes.io/metadata.name": dns_namespace}):
        return False
    pod_sel = peer.get("podSelector")
    if not isinstance(pod_sel, dict) or _is_empty_selector(pod_sel):
        return False
    return _selector_confines_to_labels(pod_sel, dns_selector)


def _peers(rule: dict, key: str) -> list[dict]:
    peers = rule.get(key)
    return [peer for peer in peers if isinstance(peer, dict)] if isinstance(peers, list) else []


def _invalid_network_policy_peers(rule: dict, key: str) -> list[Any]:
    peers = rule.get(key)
    if not isinstance(peers, list):
        return [] if peers is None else [peers]
    allowed_fields = {"namespaceSelector", "podSelector", "ipBlock"}
    return [peer for peer in peers if not isinstance(peer, dict) or not peer
            or set(peer) - allowed_fields or any(not isinstance(value, dict) for value in peer.values())
            or ("ipBlock" in peer and len(peer) > 1)]


def _cidrs(rule: dict, key: str) -> set[str]:
    return {str(peer["ipBlock"]["cidr"]) for peer in _peers(rule, key) if "ipBlock" in peer}


def _peers_cover_cidr(peers: list[dict], target_cidr: str) -> bool:
    """Check that the union of effective ipBlock networks covers the entire target CIDR."""
    try:
        target = ipaddress.ip_network(target_cidr, strict=False)
    except ValueError:
        return False
    effective_networks = (net for peer in peers for net in _effective_ip_block_networks(peer.get("ipBlock")) or []
                          if net.version == target.version and net.overlaps(target))
    return any(target.subnet_of(net) for net in ipaddress.collapse_addresses(effective_networks))


def _rule_covers_cidr(rule: dict, key: str, target_cidr: str) -> bool:
    return _peers_cover_cidr(_peers(rule, key), target_cidr)


def _peer_can_target_namespace(
    peer: dict, policy_namespace: str, target_namespace: str, workload_subnets: list[ipaddress.IPv4Network],
) -> bool:
    if "ipBlock" in peer:
        effective = _effective_ip_block_networks(peer["ipBlock"])
        return effective is None or any(
            net.version == subnet.version and net.overlaps(subnet)
            for net in effective for subnet in workload_subnets
        )
    if not peer:
        return False
    namespace_selector = peer.get("namespaceSelector")
    if namespace_selector is None and policy_namespace != target_namespace:
        return False
    return (
        pod_selectors_overlap(namespace_selector, {"matchLabels": {"kubernetes.io/metadata.name": target_namespace}})
        and pod_selectors_overlap(peer.get("podSelector"), None)
    )


def vpc_resolver(terraform_root: Path) -> set[str]:
    """The Amazon-provided DNS resolver addresses of the default VPC (base + 2, and the link-local one)."""
    vpc_cidr = default_of((terraform_root / "variables.tf").read_text(encoding="utf-8"), "vpc_cidr")
    if vpc_cidr is None:
        return set()
    return {f"{ipaddress.ip_network(vpc_cidr).network_address + 2}/32", "169.254.169.253/32"}


def tier_subnets(terraform_root: Path, tier: str) -> list[ipaddress.IPv4Network]:
    """Subnets for one tier in the default Terraform layout."""
    variables = (terraform_root / "variables.tf").read_text(encoding="utf-8")
    vpc_cidr = default_of(variables, "vpc_cidr")
    code, blank = blank_hcl(variables)
    zones = next(
        (re.findall(r'"([a-z0-9-]+)"', body.split("default", 1)[1])
         for kind, labels, body in hcl_blocks(code, blank)
         if kind == "variable" and labels == ["availability_zones"] and "default" in body),
        [],
    )
    network = (terraform_root / "modules/network/main.tf").read_text(encoding="utf-8")
    ncode, nblank = blank_hcl(network)
    base = None
    for kind, labels, body in hcl_blocks(ncode, nblank):
        if kind == "resource" and labels == ["aws_subnet", tier]:
            match = re.search(r"cidrsubnet\(\s*var\.vpc_cidr\s*,\s*(\d+)\s*,\s*(\d+)\s*\+\s*count\.index\s*\)", body)
            base = (int(match.group(1)), int(match.group(2))) if match else None
    if vpc_cidr is None or base is None or not zones:
        return []
    vpc = ipaddress.ip_network(vpc_cidr)
    newbits, offset = base
    return [list(vpc.subnets(new_prefix=vpc.prefixlen + newbits))[offset + az] for az in range(len(zones))]


def _platform_workload_egress_sources(network_policy: dict) -> list[tuple[str | None, str, dict, str]]:
    ingress_namespace = network_policy.get("ingressControllerNamespace")
    ingress_labels = network_policy.get("ingressControllerPodSelector") or {}
    ingress_name = "gateway"
    if ingress_namespace == "ingress-nginx" and ingress_labels.get("app.kubernetes.io/name") == "ingress-nginx":
        ingress_name = "ingress-nginx-controller"
    return [
        (ingress_namespace, ingress_name, ingress_labels, "ingressAllowedPorts"),
        (network_policy.get("monitoringNamespace"), "prometheus",
         network_policy.get("monitoringPodSelector") or {}, "metricsAllowedPorts"),
    ]


def platform_policy_failures(
    documents: list[Any], values: dict, subnets: list[ipaddress.IPv4Network],
    control_plane: set[str], resolver: set[str],
) -> list[str]:
    failures: list[str] = []
    policies: dict[tuple[str, str], dict] = {}
    for doc in documents:
        if not isinstance(doc, dict) or doc.get("apiVersion") != "networking.k8s.io/v1" or doc.get("kind") != "NetworkPolicy":
            failures.append(f"platform policies: non-NetworkPolicy document {str(doc)[:80]}")
            continue
        meta = doc.get("metadata") or {}
        key = (str(meta.get("namespace")), str(meta.get("name")))
        if key in policies:
            failures.append(f"platform policies: duplicate {key}")
        policies[key] = doc
        spec = doc.get("spec") or {}
        types = spec.get("policyTypes") or []
        if not types or set(types) - {"Ingress", "Egress"}:
            failures.append(f"platform policies: {key} must declare policyTypes Ingress/Egress")
        for direction, peer_key in (("ingress", "from"), ("egress", "to")):
            for rule in spec.get(direction) or []:
                ports, port_errors = _rule_ports(rule)
                for err in port_errors:
                    failures.append(f"platform policies: {key} {direction} {err}")
                for peer in _invalid_network_policy_peers(rule, peer_key):
                    failures.append(f"platform policies: {key} {direction} has invalid NetworkPolicy peer {peer!r}")
                if not _peers(rule, peer_key) or not ports:
                    failures.append(f"platform policies: {key} has a {direction} rule without explicit peers and ports")
    for namespace in PLATFORM_NAMESPACES:
        deny = policies.get((namespace, "default-deny-all"), {}).get("spec") or {}
        if not (deny.get("podSelector") == {} and set(deny.get("policyTypes") or []) == {"Ingress", "Egress"}
                and not deny.get("ingress") and not deny.get("egress")):
            failures.append(f"platform policies: namespace {namespace} has no default-deny-all (Ingress+Egress) policy")
        if not any(ns == namespace and name != "default-deny-all" for ns, name in policies):
            failures.append(f"platform policies: namespace {namespace} has no allow policy")

    network_policy = (values.get("global") or {}).get("networkPolicy") or {}
    dns_namespace = network_policy.get("dnsNamespace")
    dns_selector = network_policy.get("dnsPodSelector") or {}
    subnet_cidrs = {str(net) for net in subnets}
    api_cidrs = control_plane | {API_CLUSTER_IP}
    csi_https_networks = list(ipaddress.collapse_addresses([*subnets, *(ipaddress.ip_network(cidr) for cidr in api_cidrs)]))
    csi_https_rules: set[int] = set()

    coredns_selector = {"matchLabels": dns_selector}
    coredns = [doc for (ns, _), doc in policies.items()
               if ns == dns_namespace and (doc["spec"].get("podSelector") or {}).get("matchLabels") == dns_selector]
    coredns_covering = [
        doc for (ns, _), doc in policies.items()
        if ns == dns_namespace and selector_subsumes_labels(doc["spec"].get("podSelector"), dns_selector)
    ]
    coredns_overlapping = [
        doc for (ns, _), doc in policies.items()
        if ns == dns_namespace and pod_selectors_overlap(coredns_selector, doc["spec"].get("podSelector"))
    ]
    expected_dns_ports_exact = {("UDP", 53), ("TCP", 53)}
    if not coredns:
        failures.append(f"platform policies: no CoreDNS policy for {dns_namespace} {dns_selector} (the chart's DNS selector)")
    else:
        required_dns_in_ports = {
            port
            for doc in coredns_covering
            if "Ingress" in policy_types(doc["spec"])
            for rule in doc["spec"].get("ingress") or []
            if any(_is_all_pods_all_namespaces_peer(peer) for peer in _peers(rule, "from"))
            for port in _ports(rule)
        }
        all_dns_in_ports = {
            port
            for doc in coredns_overlapping
            if "Ingress" in policy_types(doc["spec"])
            for rule in doc["spec"].get("ingress") or []
            if any(_is_all_pods_all_namespaces_peer(peer) for peer in _peers(rule, "from"))
            for port in _ports(rule)
        }
        if required_dns_in_ports != expected_dns_ports_exact:
            failures.append(
                f"platform policies: CoreDNS ingress for all replicas from every namespace permits {sorted(required_dns_in_ports)}, "
                f"expected exactly [('TCP', 53), ('UDP', 53)]"
            )
        elif all_dns_in_ports != expected_dns_ports_exact:
            failures.append(
                f"platform policies: CoreDNS ingress from every namespace (including overlapping policies) permits "
                f"{sorted(all_dns_in_ports)}, expected exactly [('TCP', 53), ('UDP', 53)]"
            )
        if not resolver:
            failures.append("platform policies: cannot validate CoreDNS egress without VPC resolver CIDRs")
        else:
            for target in sorted(resolver):
                required_dns_out_ports = {
                    port
                    for doc in coredns_covering
                    if "Egress" in policy_types(doc["spec"])
                    for rule in doc["spec"].get("egress") or []
                    if _rule_covers_cidr(rule, "to", target)
                    for port in _ports(rule)
                }
                all_dns_out_ports = {
                    port
                    for doc in coredns_overlapping
                    if "Egress" in policy_types(doc["spec"])
                    for rule in doc["spec"].get("egress") or []
                    if _rule_covers_cidr(rule, "to", target)
                    for port in _ports(rule)
                }
                if required_dns_out_ports != expected_dns_ports_exact:
                    failures.append(
                        f"platform policies: CoreDNS egress to VPC resolver {target} for all replicas permits "
                        f"{sorted(required_dns_out_ports)}, expected exactly [('TCP', 53), ('UDP', 53)]"
                    )
                elif all_dns_out_ports != expected_dns_ports_exact:
                    failures.append(
                        f"platform policies: CoreDNS egress to VPC resolver {target} (including overlapping policies) permits "
                        f"{sorted(all_dns_out_ports)}, expected exactly [('TCP', 53), ('UDP', 53)]"
                    )
    for app in ("ebs-csi-controller", "ebs-csi-node"):
        app_labels = {"app": app}
        found = [doc for (ns, _), doc in policies.items()
                 if ns == "kube-system" and (doc["spec"].get("podSelector") or {}).get("matchLabels") == app_labels]
        if not found:
            failures.append(f"platform policies: no kube-system policy for the EBS CSI {app}")
            continue
        # The v1.44.0 base manifests pin these two labels. The upstream Helm
        # chart also adds component=csi-driver, version and release labels.
        # Treat those and other optional keys as potential overlaps. The
        # kube-dns identity is reserved for CoreDNS.
        driver_labels = {**app_labels, "app.kubernetes.io/name": "aws-ebs-csi-driver"}
        driver_selector = {
            "matchLabels": driver_labels,
            "matchExpressions": [{"key": "k8s-app", "operator": "NotIn", "values": ["kube-dns"]}],
        }
        app_covering = [
            doc for (ns, _), doc in policies.items()
            if ns == "kube-system"
            and "Egress" in policy_types(doc["spec"])
            and selector_subsumes_labels(doc["spec"].get("podSelector"), driver_labels)
        ]
        app_overlapping = [
            doc for (ns, _), doc in policies.items()
            if ns == "kube-system"
            and "Egress" in policy_types(doc["spec"])
            and pod_selectors_overlap(driver_selector, doc["spec"].get("podSelector"))
        ]
        ebs_dns_required_ports = {
            port
            for doc in app_covering
            for rule in doc["spec"].get("egress") or []
            if _peers(rule, "to") and all(
                _peer_targets_coredns(
                    peer,
                    policy_namespace="kube-system",
                    dns_namespace=dns_namespace,
                    dns_selector=dns_selector,
                )
                for peer in _peers(rule, "to")
            )
            for port in _ports(rule)
        }
        ebs_dns_all_ports = {
            port
            for doc in app_overlapping
            for rule in doc["spec"].get("egress") or []
            if any(
                _peer_targets_coredns(
                    peer,
                    policy_namespace="kube-system",
                    dns_namespace=dns_namespace,
                    dns_selector=dns_selector,
                )
                for peer in _peers(rule, "to")
            )
            for port in _ports(rule)
        }
        if ebs_dns_required_ports != expected_dns_ports_exact or ebs_dns_all_ports != expected_dns_ports_exact:
            failures.append(
                f"platform policies: EBS CSI {app} must have narrowly scoped CoreDNS DNS egress on [('TCP', 53), ('UDP', 53)] "
                f"(got covering={sorted(ebs_dns_required_ports)}, overlapping={sorted(ebs_dns_all_ports)})"
            )
        for doc in app_overlapping:
            policy_name = (doc.get("metadata") or {}).get("name")
            for rule in doc["spec"].get("egress") or []:
                rule_ports = _ports(rule)
                if not (rule_ports & expected_dns_ports_exact):
                    continue
                rule_peers = _peers(rule, "to")
                for peer in rule_peers:
                    if not _peer_targets_coredns(
                        peer,
                        policy_namespace="kube-system",
                        dns_namespace=dns_namespace,
                        dns_selector=dns_selector,
                    ):
                        failures.append(
                            f"platform policies: EBS CSI {app} DNS port-53 egress permits non-CoreDNS destination {peer!r} in policy {policy_name!r}"
                        )
                if rule_ports - expected_dns_ports_exact:
                    failures.append(
                        f"platform policies: EBS CSI {app} DNS egress in policy {policy_name!r} permits extra ports {sorted(rule_ports - expected_dns_ports_exact)}"
                    )
        endpoint_peers = [
            peer
            for doc in app_covering
            for rule in doc["spec"].get("egress") or []
            if ("TCP", 443) in _ports(rule)
            for peer in _peers(rule, "to")
        ]
        if not subnet_cidrs or not all(_peers_cover_cidr(endpoint_peers, cidr) for cidr in subnet_cidrs):
            failures.append(f"platform policies: EBS CSI {app} has no egress to the AWS API/PrivateLink endpoints (services subnets, 443)")
        for doc in app_overlapping:
            for rule in doc["spec"].get("egress") or []:
                if not permits_tcp_port(rule, 443):
                    continue
                if _ports(rule) == {("TCP", 443)}:
                    csi_https_rules.add(id(rule))
                for peer in _peers(rule, "to"):
                    effective = _effective_ip_block_networks(peer.get("ipBlock"))
                    if set(peer) != {"ipBlock"} or effective is None or any(
                        not any(net.version == allowed.version and net.subnet_of(allowed)
                                for allowed in csi_https_networks)
                        for net in effective
                    ):
                        failures.append(
                            f"platform policies: EBS CSI {app} HTTPS egress permits unauthorized AWS API/PrivateLink "
                            f"destination {peer!r} in policy {doc['metadata']['name']!r}"
                        )
        if app == "ebs-csi-controller" and not any(
            ("TCP", 80) in _ports(rule) and _cidrs(rule, "to") == {"169.254.170.23/32"}
            for doc in app_covering for rule in doc["spec"].get("egress") or []
        ):
            failures.append("platform policies: EBS CSI controller has no egress to the EKS Pod Identity Agent 169.254.170.23:80")
    for ns in (network_policy.get("ingressControllerNamespace"), network_policy.get("monitoringNamespace")):
        if ns and not any(namespace == ns and name != "default-deny-all" for namespace, name in policies):
            failures.append(f"platform policies: chart namespace {ns} has no platform allow policy")
    namespace_peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}}}
    for source_namespace, source_name, labels, setting in _platform_workload_egress_sources(network_policy):
        allowed_ports = {("TCP", int(port)) for port in network_policy.get(setting) or []}
        namespace_wide_ports = set()
        all_workload_ports = set()
        for (ns, _), doc in policies.items():
            spec = doc["spec"]
            if (ns != source_namespace or not labels or "Egress" not in policy_types(spec)
                    or not pod_selectors_overlap(spec.get("podSelector"), {"matchLabels": labels})):
                continue
            for rule in spec.get("egress") or []:
                peers = _peers(rule, "to")
                if namespace_peer in peers and selector_subsumes_labels(spec.get("podSelector"), labels):
                    namespace_wide_ports.update(_ports(rule))
                if any(_peer_can_target_namespace(peer, ns, NAMESPACE, subnets) for peer in peers):
                    all_workload_ports.update(_ports(rule))
        if not allowed_ports or namespace_wide_ports != allowed_ports or all_workload_ports != allowed_ports:
            failures.append(
                f"platform policies: {source_name} egress to {NAMESPACE} for {source_namespace} {labels} permits {sorted(all_workload_ports)} "
                f"(namespace-wide {sorted(namespace_wide_ports)}), "
                f"expected global.networkPolicy.{setting} {sorted(allowed_ports)}"
            )
    for key, labels in PLATFORM_API_POLICIES.items():
        spec = policies.get(key, {}).get("spec") or {}
        if spec.get("podSelector") != {"matchLabels": labels} or "Egress" not in policy_types(spec):
            failures.append(f"platform policies: {key} has no Kubernetes API policy for {labels}")
        # Full peer equality rules out a permissive extra selector and an ipBlock except clause.
        api_rules = [rule for rule in spec.get("egress") or [] if _rule_ports(rule) == ({("TCP", 443)}, [])]
        if not any(all(peer == {"ipBlock": {"cidr": peer.get("ipBlock", {}).get("cidr")}}
                       for peer in _peers(rule, "to")) and _cidrs(rule, "to") == api_cidrs
                   for rule in api_rules):
            failures.append(f"platform policies: {key} must admit the Kubernetes API at {sorted(api_cidrs)} on TCP 443")

    def only_peers(key: tuple[str, str], direction: str, port: int, expected: list[dict],
                   labels: dict | None = None) -> None:
        peer_key = "from" if direction == "ingress" else "to"

        def permits_traffic(peer: dict) -> bool:
            return set(peer) != {"ipBlock"} or _effective_ip_block_networks(peer["ipBlock"]) != []

        spec = policies.get(key, {}).get("spec") or {}
        rules = [rule for rule in spec.get(direction) or [] if permits_tcp_port(rule, port)]
        actual = [peer for rule in rules for peer in _peers(rule, peer_key) if permits_traffic(peer)]
        if len(actual) != len(expected) or any(peer not in actual for peer in expected):
            failures.append(f"platform policies: {key} {direction} TCP {port} must use scoped peers {expected}")
        if labels is None:
            return
        selector = {"matchLabels": labels}
        if spec.get("podSelector") != selector or direction.capitalize() not in policy_types(spec):
            failures.append(f"platform policies: {key} {direction} TCP {port} must select {labels}")
        for policy_key, doc in policies.items():
            other = doc["spec"]
            if policy_key == key or policy_key[0] != key[0] or not pod_selectors_overlap(selector, other.get("podSelector")):
                continue
            for rule in other.get(direction) or []:
                if permits_tcp_port(rule, port) and any(
                    peer not in expected and permits_traffic(peer) for peer in _peers(rule, peer_key)
                ):
                    failures.append(f"platform policies: {policy_key} widens {key} {direction} TCP {port}")

    def peer(labels: dict) -> dict:
        return {"podSelector": {"matchLabels": labels}}

    prometheus = {"app.kubernetes.io/name": "prometheus"}
    node_exporter = {"app.kubernetes.io/name": "prometheus-node-exporter"}
    alertmanager = {"app.kubernetes.io/name": "alertmanager"}
    grafana = {"app.kubernetes.io/name": "grafana"}
    only_peers(("ingress-nginx", "ingress-nginx-controller"), "ingress", 8443,
               [{"ipBlock": {"cidr": cidr}} for cidr in sorted(control_plane)])
    only_peers(("monitoring", "prometheus"), "ingress", 9090, [peer(grafana)])
    only_peers(("monitoring", "prometheus"), "egress", 9093, [peer(alertmanager)])
    only_peers(("monitoring", "prometheus"), "egress", 9100, [peer(node_exporter)], labels=prometheus)
    operator = PLATFORM_API_POLICIES[("monitoring", "prometheus-operator")]
    only_peers(("monitoring", "prometheus"), "egress", 10250, [peer(operator)], labels=prometheus)
    only_peers(("monitoring", "prometheus-operator"), "ingress", 10250,
               [peer(prometheus)] + [{"ipBlock": {"cidr": cidr}} for cidr in sorted(control_plane)], labels=operator)
    only_peers(("monitoring", "prometheus-node-exporter"), "ingress", 9100, [peer(prometheus)], labels=node_exporter)
    only_peers(("monitoring", "alertmanager"), "ingress", 9093, [peer(prometheus), peer(grafana)])
    only_peers(("monitoring", "grafana"), "egress", 9093, [peer(alertmanager)])
    only_peers(("monitoring", "alertmanager"), "ingress", 9094, [peer(alertmanager)])
    only_peers(("monitoring", "alertmanager"), "egress", 9094, [peer(alertmanager)])
    only_peers(("monitoring", "grafana"), "egress", 9090, [peer(prometheus)])
    for (namespace, protected), port in (
        (("ingress-nginx", "ingress-nginx-controller"), 8443), (("monitoring", "prometheus"), 9090),
    ):
        protected_selector = {"matchLabels": PLATFORM_API_POLICIES[(namespace, protected)]}
        for (ns, name), doc in policies.items():
            if ns != namespace or name == protected:
                continue
            spec = doc["spec"]
            if not pod_selectors_overlap(protected_selector, spec.get("podSelector")):
                continue
            if any(permits_tcp_port(rule, port) for rule in spec.get("ingress") or []):
                failures.append(f"platform policies: {name} also admits TCP {port} to pods selected by {protected}")
    dns_peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": dns_namespace}},
                **peer(dns_selector)}
    for key, labels in {
        ("monitoring", "alertmanager"): alertmanager,
        **{key: labels for key, labels in PLATFORM_API_POLICIES.items()
           if key[0] == "monitoring" or key[1] == "ingress-nginx-admission-jobs"},
    }.items():
        spec = policies.get(key, {}).get("spec") or {}
        matching_egress_policies = [
            doc for (ns, _), doc in policies.items()
            if ns == key[0]
            and "Egress" in policy_types(doc["spec"])
            and selector_matches_labels(doc["spec"].get("podSelector"), labels)
        ]
        dns_egress_ports = {
            port
            for doc in matching_egress_policies
            for rule in doc["spec"].get("egress") or []
            if dns_peer in _peers(rule, "to")
            for port in _ports(rule)
        }
        expected_dns_ports = (
            {("UDP", 53), ("TCP", 53), ("TCP", 9153)}
            if key == ("monitoring", "prometheus")
            else {("UDP", 53), ("TCP", 53)}
        )
        if spec.get("podSelector") != {"matchLabels": labels} or dns_egress_ports != expected_dns_ports:
            failures.append(f"platform policies: {key} must have narrowly scoped CoreDNS egress for {labels}")

    allowed = subnet_cidrs | api_cidrs | resolver | {"169.254.170.23/32", "169.254.169.254/32"}
    for key, doc in policies.items():
        for direction, peer_key in (("ingress", "from"), ("egress", "to")):
            for rule in doc["spec"].get(direction) or []:
                cidrs = _cidrs(rule, peer_key)
                if direction == "egress" and cidrs & api_cidrs and (cidrs != api_cidrs or _ports(rule) != {("TCP", 443)}):
                    failures.append(f"platform policies: {key} partially or broadly permits Kubernetes API endpoints")
                for cidr in cidrs:
                    if cidr != "0.0.0.0/0" and cidr not in allowed and id(rule) not in csi_https_rules:
                        failures.append(f"platform policies: {key} ipBlock {cidr} is not in the Terraform layout {sorted(allowed)}")
    return failures


def check_platform_policies(
    findings: Findings,
    values: dict,
    *,
    base_values: dict | None = None,
    production_values: dict | None = None,
    documents: list[Any] | None = None,
) -> None:
    if documents is None:
        documents = load_yaml_documents(PLATFORM_POLICIES)
    prior_findings = len(findings.items)
    subnets = tier_subnets(TERRAFORM, "services")
    control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
    resolver = vpc_resolver(TERRAFORM)
    findings.check(len(subnets) >= 3, f"platform policies: cannot derive >= 3 services subnets from Terraform ({subnets})")
    findings.check(len(control_plane) >= 3, "platform policies: cannot derive three dedicated control-plane ENI subnets")
    findings.check(len(resolver) == 2, "platform policies: cannot derive the VPC resolver from Terraform vpc_cidr")
    for label, candidate in (
        ("production fixture", values),
        ("base values", base_values),
        ("production values", production_values),
    ):
        if candidate is None:
            continue
        failures = platform_policy_failures(documents, candidate, subnets, control_plane, resolver)
        findings.check(not failures, f"platform policies ({label}): {failures}")
    if len(findings.items) != prior_findings:
        return

    def without(predicate: Callable[[dict], bool]) -> list[Any]:
        return [doc for doc in documents if not predicate(doc)]

    def selects(doc: dict, namespace: str, labels: dict) -> bool:
        return (doc.get("metadata") or {}).get("namespace") == namespace and \
            ((doc.get("spec") or {}).get("podSelector") or {}).get("matchLabels") == labels

    def mutated_rules(namespace: str, labels: dict, direction: str, keep: Callable[[dict], bool]) -> list[Any]:
        variant = copy.deepcopy(documents)
        for doc in variant:
            if selects(doc, namespace, labels):
                doc["spec"][direction] = [rule for rule in doc["spec"].get(direction) or [] if keep(rule)]
        return variant

    mutations: list[tuple[str, list[Any]]] = [
        ("missing CoreDNS policy", without(lambda doc: selects(doc, "kube-system", {"k8s-app": "kube-dns"}))),
        ("missing EBS CSI controller policy", without(lambda doc: selects(doc, "kube-system", {"app": "ebs-csi-controller"}))),
        ("missing EBS CSI node policy", without(lambda doc: selects(doc, "kube-system", {"app": "ebs-csi-node"}))),
        ("missing kube-system default deny", without(
            lambda doc: (doc.get("metadata") or {}).get("namespace") == "kube-system"
            and (doc.get("metadata") or {}).get("name") == "default-deny-all")),
        ("missing spire policies", without(lambda doc: (doc.get("metadata") or {}).get("namespace") == "spire")),
        ("CoreDNS without DNS ingress", mutated_rules(
            "kube-system", {"k8s-app": "kube-dns"}, "ingress", lambda rule: ("UDP", 53) not in _ports(rule))),
        ("CoreDNS without resolver egress", mutated_rules(
            "kube-system", {"k8s-app": "kube-dns"}, "egress", lambda rule: ("UDP", 53) not in _ports(rule))),
        ("EBS CSI controller without Pod Identity", mutated_rules(
            "kube-system", {"app": "ebs-csi-controller"}, "egress", lambda rule: ("TCP", 80) not in _ports(rule))),
        ("rule without ports", mutated_rules(
            "monitoring", {"app.kubernetes.io/name": "prometheus"}, "egress",
            lambda rule: True) + [{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                                   "metadata": {"namespace": "monitoring", "name": "any"},
                                   "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"to": [{"namespaceSelector": {}}]}]}}]),
    ]
    off_layout = copy.deepcopy(documents)
    for doc in off_layout:
        if selects(doc, "kube-system", {"k8s-app": "kube-dns"}):
            doc["spec"]["egress"][-1]["to"][0]["ipBlock"]["cidr"] = "10.99.10.0/24"
    mutations.append(("CIDR outside the Terraform layout", off_layout))
    for (namespace, name), labels in PLATFORM_API_POLICIES.items():
        variant = copy.deepcopy(documents)
        for doc in variant:
            if selects(doc, namespace, labels):
                for rule in doc["spec"].get("egress", []):
                    if ("TCP", 443) in _ports(rule):
                        rule["to"] = [peer for peer in rule["to"]
                                      if peer.get("ipBlock", {}).get("cidr") != API_CLUSTER_IP]
        mutations.append((f"{name} missing the Kubernetes Service IP", variant))
    for namespace, name in (("monitoring", "alertmanager"), ("monitoring", "grafana"),
                            ("monitoring", "prometheus-operator"), ("ingress-nginx", "ingress-nginx-admission-jobs")):
        mutations.append((f"missing {name}", without(
            lambda doc: (doc["metadata"]["namespace"], doc["metadata"]["name"]) == (namespace, name))))
    for name, port in (("ingress-nginx-controller", 8443), ("prometheus", 9090)):
        variant = copy.deepcopy(documents)
        for doc in variant:
            if doc["metadata"]["name"] == name:
                doc["spec"]["ingress"].append({
                    "from": [{"ipBlock": {"cidr": str(subnets[0])}}],
                    "ports": [{"protocol": "TCP", "port": port}],
                })
        mutations.append((f"{name} permits ingress from the pod CIDR on {port}", variant))
    mutations.append(("separate monitoring policy opens Prometheus", documents + [{
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "broad-prometheus", "namespace": "monitoring"},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{
            "from": [{"ipBlock": {"cidr": str(subnets[0])}}],
            "ports": [{"protocol": "TCP", "port": 9090}],
        }]},
    }]))
    mutations.append(("Prometheus without Alertmanager egress", mutated_rules(
        "monitoring", {"app.kubernetes.io/name": "prometheus"}, "egress",
        lambda rule: ("TCP", 9093) not in _ports(rule))))
    coredns_endport_variant = copy.deepcopy(documents)
    for doc in coredns_endport_variant:
        if selects(doc, "kube-system", {"k8s-app": "kube-dns"}):
            for rule in doc["spec"].get("ingress", []):
                if any(_is_all_pods_all_namespaces_peer(peer) for peer in _peers(rule, "from")):
                    for port_entry in rule.get("ports", []):
                        if port_entry.get("port") == 53:
                            port_entry["endPort"] = 54
    mutations.append(("CoreDNS widens DNS ingress via endPort 54", coredns_endport_variant))

    netpol = (values.get("global") or {}).get("networkPolicy") or {}
    workload_peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}}}
    for namespace, source_name, labels, setting in _platform_workload_egress_sources(netpol):
        allowed_ports = {
            port for port in netpol.get(setting) or []
            if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
        }
        if not allowed_ports:
            continue

        def workload_rules(candidate: list[dict]) -> list[dict]:
            return [
                rule for doc in candidate
                if doc["metadata"]["namespace"] == namespace
                and selector_subsumes_labels(doc["spec"].get("podSelector"), labels)
                for rule in doc["spec"].get("egress") or []
                if workload_peer in _peers(rule, "to")
            ]

        if not workload_rules(documents):
            continue
        variant = copy.deepcopy(documents)
        removed = {id(rule) for rule in workload_rules(variant)}
        for doc in variant:
            if doc["spec"].get("egress"):
                doc["spec"]["egress"] = [rule for rule in doc["spec"]["egress"] if id(rule) not in removed]
        mutations.append((f"{source_name} drops workload egress", variant))

        variant = copy.deepcopy(documents)
        entries = workload_rules(variant)[0].get("ports") or []
        if not entries:
            continue
        entry = entries[0]
        start_port = entry["port"]
        unauthorized = next((p for p in range(start_port + 1, 65536) if p not in allowed_ports), None)
        if unauthorized is None:
            entries.append({"protocol": "TCP", "port": pick_unlisted_port(allowed_ports)})
        else:
            entry["endPort"] = unauthorized
        mutations.append((f"{source_name} widens workload egress via unauthorized port", variant))

        variant = copy.deepcopy(documents)
        for rule in workload_rules(variant):
            entry = next((p for p in (rule.get("ports") or []) if (p.get("endPort") or p["port"]) > 1), None)
            if entry is not None:
                # A range beginning at 1 can still supply a valid start port of 2.
                entry["port"] = max(entry["port"], 2)
                entry["endPort"] = entry["port"] - 1
                mutations.append((f"{source_name} invalid endPort < port", variant))
                break

    for label, variant in mutations:
        findings.check(bool(platform_policy_failures(variant, values, subnets, control_plane, resolver)), f"platform policy mutation '{label}' was not reported")


# ------------------------------------------------------------ readiness gate


def readiness_failures(base: dict, production_only: dict, overrides: dict, readme: str, module_selection: str) -> list[str]:
    """The Helm readiness gate is consistent: every productionReady: false service records a
    pendingReason and stays disabled in values-production.yaml, the README readiness table agrees
    with productionReady, the CI fixture pins digests exactly for the production-enabled services,
    and BGOW_HSM_FORBID_SOFTHSM (rendered on HSM pods) is enforced by the OPS-KEYS broker."""
    failures: list[str] = []
    production = deep_merge(base, production_only)
    rows = dict(re.findall(r"^\| ([a-z][a-z0-9-]*(?:, [a-z][a-z0-9-]*)*) \| (\*\*pending\*\*|ready) \|", readme, re.MULTILINE))
    table: dict[str, str] = {}
    for names, state in rows.items():
        for name in names.split(", "):
            table[name] = "pending" if "pending" in state else "ready"
    for name, svc in sorted((base.get("services") or {}).items()):
        ready = bool(svc.get("productionReady"))
        enabled = bool(((production.get("services") or {}).get(name) or {}).get("enabled"))
        if not ready and not str(svc.get("pendingReason") or "").strip():
            failures.append(f"readiness: {name} is productionReady: false without a pendingReason")
        if not ready and enabled:
            failures.append(f"readiness: {name} is productionReady: false but enabled in values-production.yaml")
        if name in table and table[name] != ("ready" if ready else "pending"):
            failures.append(f"readiness: README table marks {name} {table[name]} but productionReady is {ready}")
        fixture_digest = (((overrides.get("services") or {}).get(name) or {}).get("image") or {}).get("digest")
        if enabled and not fixture_digest:
            failures.append(f"readiness: CI fixture lacks a digest for production-enabled {name}")
        if not enabled and fixture_digest:
            failures.append(f"readiness: CI fixture pins a digest for {name}, which production does not enable")
    for name in (
        "ops-keys",
        "ops-keys-witness-release-operator",
        "ops-keys-witness-independent-review",
        "ops-keys-witness-audit",
        "wallet-provider",
        "operator-portal",
    ):
        if ((base.get("services") or {}).get(name) or {}).get("productionReady"):
            failures.append(f"readiness: {name} must stay productionReady: false until its documented prerequisites hold")
    if not re.search(r'"BGOW_HSM_FORBID_SOFTHSM"', module_selection):
        failures.append("readiness: BGOW_HSM_FORBID_SOFTHSM is rendered on HSM pods but not read by SoftHsmToken.ModuleSelection")
    return failures


PENDING_LAUNCHERS = ("validation-service", "verifier", "catalogue", "provider-registry", "incident-orchestration")
RUNTIME_ENV_CONTRACT = (
    ("pid-provider", "requiredEnv", "BGOW_PID_IDENTITY_MODE"),
    ("validation-service", "requiredEnv", "BGOW_VAL_EHIC_SIGNER_SPKI_FILES"),
    ("attestation-provider", "trustedProxyCidrsEnv", "BGOW_ATTEST_TRUSTED_PROXY_CIDRS"),
    ("attestation-provider", "requiredEnv", "BGOW_WP_ISSUER_CALLBACK_SECRET"),
    ("rp-registry", "requiredEnv", "BGOW_RPREG_MAKER_KEY_ID"),
    ("rp-registry", "requiredEnv", "BGOW_RPREG_MAKER_PUBLIC_KEY_X509"),
    ("rp-registry", "requiredEnv", "BGOW_RPREG_MAKER_SUBJECT"),
    ("rp-registry", "requiredEnv", "BGOW_RPREG_CHECKER_KEY_ID"),
    ("rp-registry", "requiredEnv", "BGOW_RPREG_CHECKER_PUBLIC_KEY_X509"),
    ("rp-registry", "requiredEnv", "BGOW_RPREG_CHECKER_SUBJECT"),
    ("verifier", "trustedProxyCidrsEnv", "BGOW_VERIFIER_TRUSTED_PROXY_CIDRS"),
    ("catalogue", "env", "BGOW_CATALOGUE_ALLOW_NON_LOOPBACK"),
    ("provider-registry", "env", "BGOW_PREG_ALLOW_NON_LOOPBACK"),
    ("incident-orchestration", "env", "BGOW_INCIDENT_ALLOW_NON_LOOPBACK"),
)
ENV_READER = (
    r"(?:\b(?:env|environment)\s*\[|\b(?:env|environment)\.(?:get|getValue)\s*\(|"
    r"\b(?:getenv|Getenv|LookupEnv|required|optional|keyPair|decoded|publicKey|number)\s*\(|"
    r"\benv\.integer\s*\(|\bspkiPins\(\s*env\s*,|\benv\.bindAddress\((?:[^,\n]+,){1,2})\s*"
)
FRAMEWORK_ENV = re.compile(r"(?:SERVER_SSL_.*|SPRING_.*|JAVA_TOOL_OPTIONS)")


def launcher_reads_env(name: str, source: str) -> bool:
    literal = rf'''["']{re.escape(name)}["']'''
    if re.search(rf"{ENV_READER}{literal}", source):
        return True
    if re.search(rf"\$\{{?{re.escape(name)}\b", source):
        return True
    # Kotlin launchers also name configuration keys through local or class constants.
    for alias in re.findall(rf"\bval\s+(\w+)\s*=\s*{literal}", source):
        if re.search(rf"{ENV_READER}{re.escape(alias)}\b|\b{re.escape(alias)}\s+!?in\s+environment\b", source):
            return True
    return False


def launcher_env_failures(values: dict) -> list[str]:
    """Resolve chart launcher variables against first-party runtime source, excluding tests and docs."""
    failures = []
    for service, config in values["services"].items():
        names = set(config.get("requiredEnv") or [])
        if config.get("trustedProxyCidrsEnv"):
            names.add(config["trustedProxyCidrsEnv"])
        # env and extraEnv also carry framework configuration (e.g. SERVER_SSL_*,
        # SPRING_* and JAVA_TOOL_OPTIONS). The runtime-source contract covers BGOW keys.
        names.update(name for name in (config.get("env") or {}) if name.startswith("BGOW_"))
        names.update(entry["name"] for entry in (config.get("extraEnv") or [])
                     if entry["name"].startswith("BGOW_"))
        if (service in {"selfcare-portal", "wallet-provider"}
                and (values["services"]["selfcare-portal"].get("ingress") or {}).get("host")):
            names.add("BGOW_SELFCARE_HOST")
        if not names:
            continue
        location = {
            "ops-keys": "infra/key-management",
            "ops-keys-witness-release-operator": "infra/key-management",
            "ops-keys-witness-independent-review": "infra/key-management",
            "ops-keys-witness-audit": "infra/key-management",
            "operator-portal": "apps/operator-portal",
            "selfcare-portal": "apps/selfcare-portal",
        }.get(service, f"services/{service}")
        component = ROOT / location
        if service == "selfcare-portal":
            sources = [component / "entrypoint.sh"]
        elif service in {"transparency-service", "witness-service"}:
            sources = [path for path in component.rglob("*.go") if not path.name.endswith("_test.go")
                       and not set(path.relative_to(component).parts) & {"build", "vendor", "testdata"}]
        else:
            sources = [path for path in (component / "src/main").rglob("*") if path.suffix in {".kt", ".java"}]
        source_texts = []
        for path in sources:
            source = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.DOTALL)
            source_texts.append(re.sub(r"(?m)^[ \t]*(?://|#)[^\n]*", "", source))
        for name in sorted(names):
            if FRAMEWORK_ENV.fullmatch(name):
                continue
            if any(launcher_reads_env(name, source) for source in source_texts):
                continue
            # The read-only trust loader looks up a fixed prefix plus a literal key.
            if service == "trust-publication" and name.startswith("BGOW_TRUST_") and any(
                ('environment["BGOW_TRUST_$key"]' in text
                 and f'configured("{name.removeprefix("BGOW_TRUST_")}")' in text)
                or (name == "BGOW_TRUST_READ_ONLY" and 'getProperty("bgow.trust.read-only")' in text)
                for text in source_texts
            ):
                continue
            # RP registry derives MAKER and CHECKER keys from registrar("MAKER") / registrar("CHECKER").
            if service == "rp-registry":
                rp_match = re.fullmatch(r"BGOW_RPREG_(MAKER|CHECKER)_(KEY_ID|PUBLIC_KEY_X509|SUBJECT)", name)
                if rp_match and any(
                    'val prefix = "BGOW_RPREG_$role"' in text
                    and f'registrar("{rp_match[1]}")' in text
                    and f'"${{prefix}}_{rp_match[2]}"' in text
                    for text in source_texts
                ):
                    continue
            failures.append(f"readiness: {service} launcher source does not read {name}")
    return failures


def runtime_env_failures(base: dict, readme: str) -> list[str]:
    services = base["services"]
    failures = []
    for name in PENDING_LAUNCHERS:
        pending = services[name]["pendingReason"].lower()
        if "no deployable" in pending or "tls edge" not in pending or f"| {name} | **pending** |" not in readme:
            failures.append(f"readiness: {name} must document the deployment prerequisites of its launcher")
    for name, location, variable in RUNTIME_ENV_CONTRACT:
        configured = services[name].get(location)
        if location == "trustedProxyCidrsEnv":
            matches = configured == variable
        elif location == "env":
            matches = (configured or {}).get(variable) == "false"
        else:
            matches = variable in (configured or [])
        if not matches or variable not in readme:
            failures.append(f"readiness: {name} must configure and document {variable}")
    wp_cfg = services.get("wallet-provider") or {}
    wp_internal_port = wp_cfg.get("internalPort")
    wp_internal_allowed = wp_cfg.get("allowedInternalIngressServices") or []
    wp_tls_enabled = bool((wp_cfg.get("tls") or {}).get("enabled"))
    for issuer_name in ("pid-provider", "attestation-provider"):
        issuer = services.get(issuer_name) or {}
        issuer_env = issuer.get("env") or {}
        issuer_req = issuer.get("requiredEnv") or []
        issuer_mounts = issuer.get("secretMounts") or []
        wp_url = issuer_env.get("BGOW_WP_INTERNAL_BASE_URL") or ""
        wp_targets = [
            item for item in (issuer.get("egressTargets") or [])
            if isinstance(item, dict) and item.get("service") == "wallet-provider"
        ]
        has_wp_8444_target = any(item.get("port") == wp_internal_port for item in wp_targets)
        has_client_tls_mount = any(
            isinstance(m, dict) and m.get("name") == "internal-tls-client"
            for m in issuer_mounts
        )
        if (
            wp_internal_port != 8444
            or not wp_tls_enabled
            or not str(wp_url).startswith("https://")
            or 'serviceName" "wallet-provider"' not in str(wp_url)
            or ".internalPort" not in str(wp_url)
            or not issuer_env.get("BGOW_INTERNAL_TLS_CA_FILE")
            or not issuer_env.get("BGOW_INTERNAL_TLS_CERT_FILE")
            or not issuer_env.get("BGOW_INTERNAL_TLS_KEY_FILE")
            or not has_client_tls_mount
            or "BGOW_WP_ISSUER_CALLBACK_SECRET" not in issuer_req
            or not has_wp_8444_target
            or issuer_name not in wp_internal_allowed
            or "BGOW_WP_INTERNAL_BASE_URL" not in readme
        ):
            failures.append(
                f"readiness: {issuer_name} must wire https:// BGOW_WP_INTERNAL_BASE_URL to wallet-provider internal TLS port 8444 with mTLS client certs, callback HMAC secret, matching NetworkPolicy egress/ingress, and README documentation"
            )
    rp_reg = services.get("rp-registry") or {}
    rp_profile = (rp_reg.get("env") or {}).get("BGOW_RPREG_PROFILE_ID")
    if rp_profile != "synthetic-full-v1" or "BGOW_RPREG_PROFILE_ID" not in readme:
        failures.append(
            "readiness: rp-registry must explicitly set BGOW_RPREG_PROFILE_ID=synthetic-full-v1 and document it in README"
        )
    return failures


def check_readiness(findings: Findings, base: dict, production_only: dict, overrides: dict) -> None:
    readme = CHART_README.read_text(encoding="utf-8")
    module_selection = OPS_KEYS_MODULE_SELECTION.read_text(encoding="utf-8")
    runtime_failures = runtime_env_failures(base, readme)
    findings.check(not runtime_failures, f"{runtime_failures}")
    for svc_name, svc_cfg in sorted((base.get("services") or {}).items()):
        findings.check(
            svc_cfg.get("metricsPort") is None,
            f"readiness: {svc_name} launcher does not serve a separate /metrics listener so default metricsPort must be null (got {svc_cfg.get('metricsPort')!r})",
        )
    production = deep_merge(base, production_only)
    for values in (base, production, deep_merge(production, overrides)):
        source_failures = launcher_env_failures(values)
        findings.check(not source_failures, f"{source_failures}")
    for location, variable, value in (
        ("trustedProxyCidrsEnv", "BGOW_SELFCARE_TRUSTED_PROXY_CIDRS", "BGOW_SELFCARE_TRUSTED_PROXY_CIDRS"),
        ("requiredEnv", "BGOW_INVENTED_LAUNCHER_SETTING", ["BGOW_INVENTED_LAUNCHER_SETTING"]),
        ("env", "BGOW_SELFCARE_FAKE_UNUSED", {"BGOW_SELFCARE_FAKE_UNUSED": "fake"}),
        ("extraEnv", "BGOW_SELFCARE_FAKE_EXTRA", [{"name": "BGOW_SELFCARE_FAKE_EXTRA", "value": "fake"}]),
    ):
        variant = deep_merge(base, {"services": {"selfcare-portal": {location: value}}})
        findings.check(any(variable in failure for failure in launcher_env_failures(variant)),
                       f"invented selfcare {location} variable was not reported")
    for name in PENDING_LAUNCHERS:
        variant = deep_merge(base, {"services": {name: {"pendingReason": "No deployable service main"}}})
        findings.check(bool(runtime_env_failures(variant, readme)), f"stale {name} pendingReason was not reported")
    for name, location, variable in RUNTIME_ENV_CONTRACT:
        variant = copy.deepcopy(base)
        service = variant["services"][name]
        if location == "env":
            service[location].pop(variable, None)
        elif location == "requiredEnv":
            service[location] = [item for item in service[location] if item != variable]
        else:
            service.pop(location, None)
        findings.check(variant != base and bool(runtime_env_failures(variant, readme)), f"missing {variable} was not reported")
    failures = readiness_failures(base, production_only, overrides, readme, module_selection)
    findings.check(not failures, f"{failures}")
    ready_base = copy.deepcopy(base)
    ready_base["services"]["ops-keys"]["productionReady"] = True
    enabled_production = copy.deepcopy(production_only)
    enabled_production["services"]["wallet-provider"]["enabled"] = True
    no_reason = copy.deepcopy(base)
    no_reason["services"]["ops-keys"]["pendingReason"] = ""
    mutations = [
        ("ops-keys productionReady", (ready_base, production_only, overrides, readme, module_selection)),
        ("wallet-provider enabled in production", (base, enabled_production, overrides, readme, module_selection)),
        ("pending service without reason", (no_reason, production_only, overrides, readme, module_selection)),
        ("README marks ops-keys ready", (base, production_only, overrides,
                                         readme.replace("| ops-keys | **pending** |", "| ops-keys | ready |"), module_selection)),
        ("fixture digest for a disabled service", (base, production_only, deep_merge(
            overrides, {"services": {"ops-keys": {"image": {"digest": "sha256:" + "4f" * 32}}}}), readme, module_selection)),
        ("broker ignores BGOW_HSM_FORBID_SOFTHSM", (base, production_only, overrides, readme,
                                                    module_selection.replace('"BGOW_HSM_FORBID_SOFTHSM"', '"X"'))),
    ]
    for label, arguments in mutations:
        findings.check(bool(readiness_failures(*arguments)), f"readiness mutation '{label}' was not reported")


def selfcare_frontend_failures(script: str) -> list[str]:
    if "selfcare.bg-open-wallet.test" in script.lower():
        return ["selfcare frontend embeds the test WebAuthn hostname"]
    return []


def check_selfcare_entrypoint(findings: Findings) -> None:
    """Run the launcher with a temporary nginx configuration and a stub executable."""
    app = ROOT / "apps/selfcare-portal"
    script = (app / "static/app.js").read_text(encoding="utf-8")
    failures = selfcare_frontend_failures(script)
    findings.check(not failures, f"{failures}")
    hardcoded_host = script.replace("window.location.hostname", '"selfcare.bg-open-wallet.test"', 1)
    findings.check(hardcoded_host != script and bool(selfcare_frontend_failures(hardcoded_host)),
                   "selfcare frontend mutation embedded the test WebAuthn hostname")
    with tempfile.TemporaryDirectory(prefix="bgow-selfcare-") as scratch:
        work = Path(scratch)
        shutil.copyfile(app / "nginx.conf", work / "nginx.conf")
        shutil.copyfile(ROOT / "services/wallet-provider/portal-nginx.conf", work / "selfcare.conf")
        entrypoint = work / "entrypoint.sh"
        entrypoint.write_text((app / "entrypoint.sh").read_text(encoding="utf-8")
                              .replace("/etc/nginx/", f"{work}/").replace("/tmp/selfcare", f"{work}/run-selfcare"),
                              encoding="utf-8")
        fake_nginx = work / "nginx"
        fake_nginx.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$BGOW_SELFCARE_TEST_ARGS"\n', encoding="utf-8")
        fake_nginx.chmod(0o700)
        args = work / "nginx-args"
        config = work / "run-selfcare-nginx.conf"
        env = {
            "PATH": f"{work}:{os.defpath}", "BGOW_SELFCARE_TEST_ARGS": str(args),
            "BGOW_SELFCARE_WALLET_PROVIDER_URL": "http://127.0.0.1:8080",
        }
        cases = (
            (None, "selfcare.bg-open-wallet.test"),
            ("selfcare.wallet.egov.bg", "selfcare.wallet.egov.bg"),
            ("Selfcare.Wallet.Egov.Bg", "selfcare.wallet.egov.bg"),
            ("", None), ("*.wallet.egov.bg", None), ("selfcare..wallet.egov.bg", None),
            ("-selfcare.wallet.egov.bg", None), ("selfcare-.wallet.egov.bg", None),
            ("selfcare.wallet.egov.bg:8080", None), ("selfcare.wallet.egov.bg\nother", None),
            ("selfcare;return", None), ("a" * 64 + ".wallet.egov.bg", None),
            (".".join(["a" * 63] * 4), None),
        )
        for configured, expected in cases:
            args.unlink(missing_ok=True)
            host_env = {} if configured is None else {"BGOW_SELFCARE_HOST": configured}
            result = subprocess.run(["sh", str(entrypoint)], env={**env, **host_env}, text=True,
                                    capture_output=True, check=False)
            if expected is None:
                findings.check(result.returncode != 0 and not args.exists() and "Invalid selfcare hostname" in result.stderr,
                               f"selfcare launcher accepted malformed hostname {configured!r}")
                continue
            rendered = config.read_text(encoding="utf-8") if config.exists() else ""
            pattern = expected.replace(".", "[.]")
            findings.check(
                result.returncode == 0 and args.exists()
                and args.read_text(encoding="utf-8").splitlines() == ["-c", str(config), "-g", "daemon off;"]
                and f"server_name {expected};" in rendered
                and f'if ($http_host !~* "^{pattern}(:[0-9]+)?$") {{ return 421; }}' in rendered
                and f"if ($host != {expected}) {{ return 421; }}" in rendered
                and "__SELFCARE_HOST" not in rendered,
                f"selfcare launcher did not render the nginx host allowlist for {configured!r}: {result.stderr}",
            )


# ----------------------------------------------------------- Helm guard mirror


HELM_ENVIRONMENTS = ("production", "staging", "development", "synthetic", "test")
PROXY_EXEMPT_SERVICES = ("trust-publication", "status-service", "rp-registry", "catalogue")
PRODUCTION_STATEFUL_ARCHIVE_SERVICES = ("witness-service", "transparency-service", "rp-registry")
PERSISTENT_PATH_ENVS: dict[str, tuple[str, ...]] = {
    "witness-service": ("BGOW_WITNESS_ARCHIVE_ROOT",),
    "transparency-service": ("BGOW_TRANSPARENCY_ROOT",),
    "rp-registry": (
        "BGOW_RPREG_ACCESS_ARTIFACTS_PATH",
        "BGOW_RPREG_REGISTRY_STATE_PATH",
        "BGOW_RPREG_AUDIT_STATE_PATH",
    ),
}
HELM_RELEASE = "bgow"
HELM_FULLNAME = re.compile(r'\{\{-?\s*include\s+"bg-open-wallet\.fullname"\s+\.\s*-?\}\}')
HELM_RELEASE_NAME = re.compile(r"\{\{-?\s*\.Release\.Name\s*-?\}\}")
HELM_SERVICE_REFERENCE = re.compile(
    r'\{\{-?\s*include\s+"bg-open-wallet\.(serviceName|serviceAuthority)"\s+\(\s*dict\s+"root"\s+\.\s+'
    r'"serviceName"\s+"([a-z0-9-]+)"\s*\)\s*-?\}\}'
)
HELM_SERVICE_INGRESS_HOST = re.compile(
    r'\{\{-?\s*\(\s*index\s+\.Values\.services\s+"([a-z0-9-]+)"\s*\)\.ingress\.host\s*-?\}\}'
)

HELM_SERVICE_PORT = re.compile(r'\{\{-?\s*\(\s*index\s+\.Values\.services\s+"([a-z0-9-]+)"\s*\)\.(port|internalPort)\s*-?\}\}')
HTTP_UPSTREAM = re.compile(r"https?://([^/?#]*)", re.IGNORECASE | re.ASCII)
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
RFC1035_LABEL = r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
CLUSTER_DNS_SUFFIX = r"(?:\.svc(?:(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)?)?"
SELFCARE_HOSTNAME = re.compile(rf"(?:{DNS_LABEL}\.)+{DNS_LABEL}")


def pick_unlisted_port(allowed_ports: set[int] | list[Any], start: int = 9191) -> int:
    """Return the first valid TCP port >= ``start`` not present in ``allowed_ports``, wrapping through 1..start-1."""
    allowed = {int(port) for port in allowed_ports if isinstance(port, int) and not isinstance(port, bool)}
    start_port = max(1, min(65535, int(start)))
    for port in range(start_port, 65536):
        if port not in allowed:
            return port
    for port in range(1, start_port):
        if port not in allowed:
            return port
    raise ValueError("no unlisted TCP port available in 1..65535")


def _normalize_posix_path(path: str) -> str:
    norm = posixpath.normpath(path)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _path_is_contained(path: str, mount_path: str) -> bool:
    if not (isinstance(path, str) and path.startswith("/") and isinstance(mount_path, str) and mount_path.startswith("/")):
        return False
    norm_path = _normalize_posix_path(path)
    norm_mount = _normalize_posix_path(mount_path)
    if norm_mount == "/":
        return False
    return norm_path == norm_mount or norm_path.startswith(norm_mount + "/")


def _path_is_strict_descendant(path: str, mount_path: str) -> bool:
    if not (isinstance(path, str) and path.startswith("/") and isinstance(mount_path, str) and mount_path.startswith("/")):
        return False
    norm_path = _normalize_posix_path(path)
    norm_mount = _normalize_posix_path(mount_path)
    if norm_mount == "/":
        return False
    return norm_path.startswith(norm_mount + "/")


def _rp_registry_companion_paths(
    configured: dict[str, str], mount_path: str,
) -> tuple[set[str], list[str]]:
    """Mirror the file paths used by RP Registry's LockedStateFile and commit journal."""
    state_files = [(path, env) for path, env in configured.items() if env != "BGOW_RPREG_ACCESS_ARTIFACTS_PATH"]
    companions = [(f"{path}.commit-intent", env) for path, env in state_files if env == "BGOW_RPREG_REGISTRY_STATE_PATH"]
    for path, env in state_files + companions:
        directory, filename = posixpath.split(path)
        companions.extend(((f"{path}.lock", env), (posixpath.join(directory, f".{filename}.staging"), env)))

    reserved = dict(configured)
    failures = [
        f"rp-registry: persistent path {path!r} for {env} overlaps {other!r} for {owner}"
        for (path, env), (other, owner) in combinations(configured.items(), 2)
        if _paths_overlap(path, other)
    ]
    for path, env in companions:
        if not _path_is_strict_descendant(path, mount_path):
            failures.append(f"rp-registry: companion path {path!r} for {env} must be inside persistence.mountPath {mount_path!r}")
        for existing, owner in reserved.items():
            if _paths_overlap(path, existing):
                failures.append(f"rp-registry: companion path {path!r} for {env} collides with {existing!r} for {owner}")
        reserved[path] = env
    return {path for path, _ in companions}, failures


def _has_k8s_env_expansion(path: str) -> bool:
    return "$" in path


def _paths_overlap(path_a: str, path_b: str) -> bool:
    norm_a = _normalize_posix_path(path_a).rstrip("/") or "/"
    norm_b = _normalize_posix_path(path_b).rstrip("/") or "/"
    return (
        norm_a == norm_b
        or norm_a == "/"
        or norm_b == "/"
        or norm_a.startswith(norm_b + "/")
        or norm_b.startswith(norm_a + "/")
    )


def helm_fullname_prefix(values: dict, release: str) -> str:
    raw_fullname = values.get("fullnameOverride")
    if isinstance(raw_fullname, str) and raw_fullname:
        return raw_fullname
    raw_name = values.get("nameOverride")
    chart_name = raw_name if isinstance(raw_name, str) and raw_name else "bg-open-wallet"
    return release if chart_name in release else f"{release}-{chart_name}"


def helm_suffixed_name(prefix: str, suffix: str, limit: int = 63) -> str:
    full = f"{prefix}-{suffix}"
    if len(full) <= limit:
        return full
    digest = hashlib.sha256(full.encode()).hexdigest()[:8]
    return f"{prefix[:limit - 10 - len(suffix)].strip('-')}-{digest}-{suffix}"


def helm_headless_service_name(prefix: str, service: str) -> str:
    return f"{helm_suffixed_name(prefix, service, limit=52)}-headless"


def helm_env_value(value: str, prefix: str, release: str, services: dict) -> str:
    def service_reference(match: re.Match) -> str:
        helper, service = match.groups()
        name = helm_suffixed_name(prefix, service)
        return f"{name}:{services[service]['port']}" if helper == "serviceAuthority" else name

    def service_port(match: re.Match) -> str:
        return str(services[match[1]][match[2]])

    fullname = prefix[:63].removesuffix("-")
    value = HELM_SERVICE_REFERENCE.sub(service_reference, value)
    value = HELM_SERVICE_PORT.sub(service_port, value)
    value = HELM_SERVICE_INGRESS_HOST.sub(lambda match: services[match[1]]["ingress"]["host"], value)
    return HELM_RELEASE_NAME.sub(release, HELM_FULLNAME.sub(fullname, value))


def upstream_guard_failures(values: dict, release: str, namespace: str) -> list[str]:
    services = values.get("services") or {}
    prefix = helm_fullname_prefix(values, release)
    disabled_patterns: dict[re.Pattern[str], str] = {}
    escaped_ns = re.escape(namespace.lower())
    for service, config in services.items():
        if not config.get("enabled"):
            legacy = f"{release}-{service}"
            if config.get("statefulSet") is True:
                statefulset = helm_suffixed_name(prefix, service, limit=52)
                headless_names = {
                    statefulset: helm_headless_service_name(prefix, service),
                    legacy: f"{legacy[:54].removesuffix('-')}-headless",
                }
                for sts, headless in headless_names.items():
                    pattern = (
                        rf"^(?:{re.escape(sts.lower())}-[0-9]+\.)?{re.escape(headless.lower())}"
                        rf"(?:\.{escaped_ns}{CLUSTER_DNS_SUFFIX})?$"
                    )
                    disabled_patterns[re.compile(pattern)] = service
            for dns in (helm_suffixed_name(prefix, service), legacy):
                pattern = rf"^{re.escape(dns.lower())}(?:\.{escaped_ns}{CLUSTER_DNS_SUFFIX})?$"
                disabled_patterns[re.compile(pattern)] = service
    failures = []
    for service, config in services.items():
        if not config.get("enabled"):
            continue
        # The offline evaluator recognizes the chart's naming helpers.
        # Helm evaluates all env templates before applying the same DNS test.
        env = [helm_env_value(str(value), prefix, release, services)
               for value in (config.get("env") or {}).values()]
        env.extend(str(entry["value"]) for entry in (config.get("extraEnv") or []) if "value" in entry)
        for value in env:
            upstream = HTTP_UPSTREAM.match(value.strip())
            if upstream:
                authority = upstream[1]
                if "@" in authority:
                    failures.append(f"{service}: HTTP upstream with forbidden userinfo")
                    continue
                host = re.sub(r":[0-9]*$", "", authority.lower()).removesuffix(".")
                target = next(
                    (target for pattern, target in disabled_patterns.items() if pattern.search(host)), None,
                )
                if target:
                    failures.append(f"{service}: HTTP upstream {host} pointing to disabled Service {target}")
    return failures


def pod_env_names(name: str, service: dict, global_values: dict, selfcare_host: Any) -> list[str]:
    """Names of the explicit entries emitted by the chart's podEnv helper."""
    names = ["BGOW_ENVIRONMENT", "BGOW_SERVICE_NAME", "TZ"]
    if (global_values.get("spire") or {}).get("enabled"):
        names.extend(("SPIFFE_ENDPOINT_SOCKET", "SPIFFE_TRUST_DOMAIN"))
    if service.get("databaseAccess"):
        database = service.get("database") or {}
        names.extend(database[key] for key in ("jdbcUrlEnv", "r2dbcUrlEnv", "userEnv", "passwordEnv") if database.get(key))
    if service.get("hsmAccess"):
        names.extend((
            "BGOW_HSM_MODE", "BGOW_HSM_PROVIDER", "BGOW_HSM_CLUSTER", "BGOW_HSM_FORBID_SOFTHSM",
            "BGOW_HSM_PKCS11_CONFIG_DIR", "BGOW_HSM_PKCS11_CONFIG", "BGOW_HSM_PKCS11_LIBRARY",
            "BGOW_HSM_MTLS_CERT_DIR", "BGOW_HSM_PIN_FILE",
        ))
        if (service.get("hsmCluster") or "main") == "witness":
            names.append("BGOW_HSM_EDDSA_MECHANISM")
        names.extend(f"BGOW_HSM_PKCS11_CONFIG_{slot['name'].upper().replace('-', '_')}"
                     for slot in (service.get("hsmSlots") or []))
    if selfcare_host and name in {"selfcare-portal", "wallet-provider"}:
        names.append("BGOW_SELFCARE_HOST")
    if service.get("trustedProxyCidrsEnv"):
        names.append(service["trustedProxyCidrsEnv"])
    names.extend(service.get("env") or {})
    names.extend(entry["name"] for entry in (service.get("extraEnv") or []))
    return names


def is_placeholder_digest(digest: str) -> bool:
    """Mirror of the bg-open-wallet.imageRef placeholder test in _helpers.tpl."""
    hexdigits = digest.removeprefix("sha256:")
    for period in (1, 2, 4, 8, 16, 32):
        if hexdigits == hexdigits[:period] * (64 // period):
            return True
    if any(hexdigits.startswith(filler) for filler in PLACEHOLDER_FILLERS):
        return True
    return any(ch * 12 in hexdigits for ch in "0123456789abcdef")


def image_failures(name: str, image: dict | None, production: bool) -> list[str]:
    image = image or {}
    repository = image.get("repository") or ""
    digest = image.get("digest") or ""
    if not repository:
        return [f"{name}: image.repository is empty"]
    if ":" in repository:
        return [f"{name}: image.repository carries a tag"]
    if not DIGEST.match(digest):
        return [f"{name}: image.digest {digest!r} is not an immutable sha256 digest"]
    if production and is_placeholder_digest(digest):
        return [f"{name}: synthetic placeholder digest {digest}"]
    return []


CANONICAL_OPERATOR_MODULES: dict[str, tuple[str, str, str]] = {
    "approval": ("approval", "approval.operator.bg-open-wallet.test", "true"),
    "audit": ("audit", "audit.operator.bg-open-wallet.test", "false"),
    "incident-review": ("incident", "incident-review.operator.bg-open-wallet.test", "true"),
    "provider-registrar": ("provider-registrar", "provider-registrar.operator.bg-open-wallet.test", "true"),
    "rp-registrar": ("rp-registrar", "rp-registrar.operator.bg-open-wallet.test", "true"),
}


def _effective_services(values: dict) -> dict[str, dict]:
    """Mirror bg-open-wallet.collectServices: expand enabled operator-portal into the 5
    isolated per-module services (operator-portal-<moduleKey>)."""
    raw_services = values.get("services") or {}
    effective: dict[str, dict] = {}
    for name, svc in raw_services.items():
        if name == "operator-portal" and svc.get("enabled") and isinstance(svc.get("modules"), dict) and svc["modules"]:
            for mod_key in sorted(svc["modules"]):
                mod = svc["modules"][mod_key] or {}
                mod_svc_name = f"operator-portal-{mod_key}"
                mod_svc = copy.deepcopy(svc)
                mod_env = dict(mod_svc.get("env") or {})
                mod_env["OPERATOR_MODULE"] = mod.get("module")
                mod_env["OPERATOR_ORIGIN"] = f"https://{mod.get('host', '')}"
                mod_env["OPERATOR_BACKEND_WRITES"] = str(mod.get("backendWrites", "false"))
                mod_svc["env"] = mod_env
                mod_svc["egressTargets"] = list(mod.get("egressTargets") or [])
                mod_svc["extraEgress"] = list(mod_svc.get("extraEgress") or []) + list(mod.get("extraEgress") or [])
                ing = copy.deepcopy(mod_svc.get("ingress") or {})
                ing["host"] = mod.get("host")
                ing["hosts"] = [mod.get("host")] if mod.get("host") else []
                if ing.get("tlsSecretName"):
                    ing["tlsSecretName"] = f"operator-portal-{mod_key}-tls"
                if isinstance(ing.get("sessionAffinity"), dict) and ing["sessionAffinity"].get("enabled"):
                    ing["sessionAffinity"]["cookieName"] = f"__Host-bgow-operator-{mod_key}-affinity"
                mod_svc["ingress"] = ing
                effective[mod_svc_name] = mod_svc
        else:
            effective[name] = svc
    return effective


LISTENER_ENV = {
    "wallet-provider": "BGOW_WP_PORT",
    "pid-provider": "SERVER_PORT",
    "attestation-provider": "BGOW_ATTEST_PORT",
    "trust-publication": "SERVER_PORT",
    "status-service": "SERVER_PORT",
    "rp-registry": "SERVER_PORT",
    "validation-service": "BGOW_VAL_PORT",
    "verifier": "BGOW_VERIFIER_PORT",
    "transparency-service": "BGOW_TRANSPARENCY_LISTEN",
    "witness-service": "BGOW_WITNESS_LISTEN",
    "catalogue": "BGOW_CATALOGUE_PORT",
    "provider-registry": "BGOW_PREG_PORT",
    "operator-portal": "OPERATOR_PORT",
    **{f"operator-portal-{k}": "OPERATOR_PORT" for k in CANONICAL_OPERATOR_MODULES},
    "incident-orchestration": "BGOW_INCIDENT_PORT",
}
FIXED_LISTENER_PORTS = {
    "selfcare-portal": 8080,
    "ops-keys": 8443,
    "ops-keys-witness-release-operator": 8443,
    "ops-keys-witness-independent-review": 8443,
    "ops-keys-witness-audit": 8443,
    "wallet-unit-services": 8080,
}


def is_valid_listener_env(listener: str, value: Any, port: int) -> bool:
    if not isinstance(value, str):
        return False
    if listener.endswith("_LISTEN"):
        return bool(re.fullmatch(rf"(?:0\.0\.0\.0|\[::\])?:{port}", value))
    return value == str(port)


def parse_canonical_ipv4_cidr(cidr: Any) -> ipaddress.IPv4Network | None:
    if not isinstance(cidr, str) or not IPV4_CIDR.fullmatch(cidr):
        return None
    try:
        return ipaddress.IPv4Network(cidr, strict=True)
    except ValueError:
        return None


KEYCLOAK_PORT = 8443
KEYCLOAK_PEER = {
    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bgow-iam"}},
    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "keycloak"}},
}


ALLOWED_TLS13_CIPHER_SUITES = frozenset({"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"})
ALLOWED_RP_REGISTRY_PUBLIC_PATHS = frozenset({"/rp-registry/", "/v1/lookups/contact"})
ALLOWED_WALLET_PROVIDER_PUBLIC_PATHS = frozenset({
    "/v1/bootstrap",
    "/v1/unit/",
    "/v1/device-evidence/",
    "/v1/w2w/verifier-provisioning",
    "/proof-of-age/v1/",
    "/v1/lifecycle/",
})
TRUST_ARCHIVE_PATH_ENVS = (
    "BGOW_TRUST_BOOTSTRAP_PATH",
    "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH",
    "BGOW_TRUST_PROJECTION_CHAIN_PATH",
    "BGOW_TRUST_TIME_CHAIN_PATH",
)
TRUST_ARCHIVE_REQUIRED_FILES = frozenset({
    "bootstrap.jws",
    "bootstrap-signer.spki",
    "projection-chain.json",
    "time-chain.json",
    "time-chain.json.prepared-final",
})
SYNTHETIC_FULL_PROFILE = ROOT / "baseline/test-profiles/synthetic-full-v1.yaml"


def _canonical_operator_authorities() -> frozenset[str]:
    profile = load_yaml(SYNTHETIC_FULL_PROFILE)
    authorities = (profile.get("demo_delta") or {}).get("exact_https_dns_authorities") or []
    return frozenset(
        host for host in authorities
        if isinstance(host, str) and host.endswith(".operator.bg-open-wallet.test")
    )


CANONICAL_OPERATOR_AUTHORITIES = _canonical_operator_authorities()


def _valid_secret_subpath(sub_path: Any) -> bool:
    return (
        isinstance(sub_path, str)
        and bool(sub_path)
        and "/" not in sub_path
        and ".." not in sub_path
        and "$" not in sub_path
    )


def _configured_ingress_paths(exposure: dict) -> list[str]:
    paths = exposure.get("paths")
    if paths is not None:
        return list(paths) if isinstance(paths, list) else []
    default_path = exposure.get("path")
    return [default_path if default_path is not None else "/"]


def _configured_ingress_hosts(exposure: dict) -> list[str]:
    hosts = exposure.get("hosts")
    if hosts is not None:
        return list(hosts) if isinstance(hosts, list) else []
    host = exposure.get("host")
    return [host] if isinstance(host, str) and host else []


OPERATOR_BACKEND_PORT = 8444
NGINX_STORE_MIN_VERSION_RE = re.compile(r"^1\.(29|[3-9][0-9])\.[0-9]+$")


def _has_operator_keycloak_egress(rules: list[dict]) -> bool:
    return any(KEYCLOAK_PEER in _peers(rule, "to") and ("TCP", KEYCLOAK_PORT) in _ports(rule) for rule in rules)


def _operator_backend_peer_is_scoped(peer: dict) -> bool:
    if not isinstance(peer, dict) or not peer:
        return False
    pod_sel = peer.get("podSelector")
    if isinstance(pod_sel, dict) and not _is_empty_selector(pod_sel):
        return True
    if "ipBlock" in peer and isinstance(peer["ipBlock"], dict):
        cidr = peer["ipBlock"].get("cidr")
        net = parse_canonical_ipv4_cidr(cidr)
        return net is not None and str(net) != "0.0.0.0/0" and is_internal_ip_block(peer["ipBlock"])
    return False


def _has_operator_backend_egress(rules: list[dict]) -> bool:
    return any(
        ("TCP", OPERATOR_BACKEND_PORT) in _ports(rule)
        and any(_operator_backend_peer_is_scoped(peer) for peer in _peers(rule, "to"))
        for rule in rules
    )


def _hsm_edge_config_valid(hsm_edge: dict) -> bool:
    cert_path = hsm_edge.get("certificatePath") or ""
    key_uri = hsm_edge.get("pkcs11KeyUri") or ""
    nginx_version = str(hsm_edge.get("nginxVersion") or "")
    return (
        hsm_edge.get("sslRejectHandshake") is True
        and isinstance(cert_path, str) and cert_path.startswith("/")
        and isinstance(key_uri, str) and key_uri.startswith("pkcs11:") and "type=private" in key_uri
        and bool(NGINX_STORE_MIN_VERSION_RE.fullmatch(nginx_version))
    )


def _valid_efs_gid_range(start_raw: Any, end_raw: Any) -> bool:
    start_s = str(start_raw) if start_raw is not None else ""
    end_s = str(end_raw) if end_raw is not None else ""
    if not (re.fullmatch(r"[1-9][0-9]*", start_s) and re.fullmatch(r"[1-9][0-9]*", end_s)):
        return False
    return int(end_s) > int(start_s)


def _resolve_trust_archive_sc_name(pvc: dict, g: dict) -> str:
    raw = pvc.get("storageClassName")
    if isinstance(raw, str) and raw.strip():
        s = raw.strip()
        if "global.trustArchiveStorageClass" in s:
            return str(g.get("trustArchiveStorageClass") or "")
        if "global.persistence.storageClassName" in s:
            return str((g.get("persistence") or {}).get("storageClassName") or "")
        return s
    return str(g.get("trustArchiveStorageClass") or "")


def _is_ebs_or_gp3_storage_class(sc_name: str, rwo_name: str = "") -> bool:
    low = sc_name.lower()
    return (bool(rwo_name) and sc_name == rwo_name) or "gp3" in low or "ebs" in low


def _trust_reader_options_valid(config: dict, netpol: dict, g: dict | None = None) -> bool:
    env = config.get("env") or {}
    if config.get("secretMounts"):
        return False
    pvc = config.get("archivePvc") or {}
    if not (
        pvc.get("enabled") is True
        and pvc.get("accessMode") == "ReadWriteMany"
        and pvc.get("readOnly") is True
        and isinstance(pvc.get("claimName"), str) and bool(pvc["claimName"].strip())
        and isinstance(pvc.get("size"), str) and bool(pvc["size"].strip())
        and isinstance(pvc.get("storageClassName"), str) and bool(pvc["storageClassName"].strip())
        and isinstance(pvc.get("mountPath"), str) and pvc["mountPath"].startswith("/")
    ):
        return False
    if g is not None:
        rwo_sc = str((g.get("persistence") or {}).get("storageClassName") or "")
        resolved_sc = _resolve_trust_archive_sc_name(pvc, g)
        if not resolved_sc or _is_ebs_or_gp3_storage_class(resolved_sc, rwo_sc):
            return False
    files = pvc.get("files") or []
    if not isinstance(files, list) or not all(_valid_secret_subpath(item) for item in files):
        return False
    if not TRUST_ARCHIVE_REQUIRED_FILES <= set(files):
        return False
    mount_root = pvc["mountPath"].rstrip("/")
    mounted_paths = {f"{mount_root}/{item}" for item in files}
    time_path = env.get("BGOW_TRUST_TIME_CHAIN_PATH")
    prepared_final = f"{time_path}.prepared-final" if isinstance(time_path, str) else ""
    return (
        env.get("BGOW_TRUST_READ_ONLY") == "true"
        and netpol.get("enabled") is True
        and all(env.get(var) in mounted_paths for var in TRUST_ARCHIVE_PATH_ENVS)
        and prepared_final in mounted_paths
        and not any(config.get(key) for key in (
            "hsmAccess", "hsmSlots", "databaseAccess", "egressExternalHttps", "egressTargets", "extraEgress",
        ))
    )


def render_guard_failures(values: dict) -> list[str]:
    """Python mirror of the chart's fail-closed guards (validateGlobal, validateHsmPolicy,
    imageRef, postgresHost, hsm-configmap, networkpolicy and storageclass)."""
    failures: list[str] = []
    for field in ("nameOverride", "fullnameOverride"):
        raw = values.get(field)
        if raw is not None and raw != "":
            if not isinstance(raw, str) or not re.fullmatch(RFC1035_LABEL, raw):
                failures.append(f"{field} ({raw!r}) must be an RFC 1035 DNS label (^[a-z]([-a-z0-9]*[a-z0-9])?$, <= 63 chars)")
    prefix = helm_fullname_prefix(values, HELM_RELEASE)
    if not isinstance(prefix, str) or not re.fullmatch(r"[a-z](?:[a-z0-9-]*[a-z0-9])?", prefix):
        failures.append(f"fullname prefix ({prefix!r}) must start with a lowercase letter and match ^[a-z]([-a-z0-9]*[a-z0-9])?$")
    else:
        failures.extend(upstream_guard_failures(values, HELM_RELEASE, NAMESPACE))
    g = values.get("global") or {}
    environment = g.get("environment")
    if environment not in HELM_ENVIRONMENTS:
        failures.append("global.environment must be lowercase production, staging, development, synthetic or test")
    production = environment == "production"
    netpol = g.get("networkPolicy") or {}
    if production:
        psa = g.get("podSecurity") or {}
        for mode in ("enforce", "audit", "warn"):
            if psa.get(mode) != "restricted":
                failures.append(f"podSecurity.{mode} is not restricted")
        if not (g.get("namespace") or {}).get("create"):
            failures.append("namespace.create is false in production")
        if netpol.get("enabled") is not True:
            failures.append("global.networkPolicy.enabled must be true in production")
        if netpol.get("defaultDenyAll") is not True:
            failures.append("global.networkPolicy.defaultDenyAll must be true in production")
    services = values.get("services") or {}
    trust = services.get("trust-publication") or {}
    if trust.get("enabled") and not _trust_reader_options_valid(trust, netpol, g):
        failures.append(
            "trust-publication requires BGOW_TRUST_READ_ONLY=true, encrypted EFS ReadWriteMany archivePvc "
            "(mounted strictly readOnly=true; never EBS/gp3, ReadOnlyMany on EFS, or Kubernetes Secret) "
            "with all 5 sealed archive files including time-chain.json.prepared-final, "
            "no HSM access, and DNS-only NetworkPolicy egress"
        )
    archive_storage = g.get("trustArchiveStorage") or {}
    if archive_storage.get("create"):
        archive_sc_name = str(g.get("trustArchiveStorageClass") or "")
        rwo_sc_name = str((g.get("persistence") or {}).get("storageClassName") or "")
        if not archive_sc_name or _is_ebs_or_gp3_storage_class(archive_sc_name, rwo_sc_name):
            failures.append(
                f"global.trustArchiveStorageClass ({archive_sc_name!r}) must be a dedicated multi-reader StorageClass distinct from EBS/gp3"
            )
        if archive_storage.get("provisioner") != "efs.csi.aws.com":
            failures.append(
                f"global.trustArchiveStorage.provisioner must be 'efs.csi.aws.com' (got {archive_storage.get('provisioner')!r})"
            )
        if archive_storage.get("tlsInTransit") is not True:
            failures.append("global.trustArchiveStorage.tlsInTransit must be true")
        efs_id = str(archive_storage.get("fileSystemId") or "")
        if not re.fullmatch(r"fs-[0-9a-f]{8,17}", efs_id):
            failures.append(f"global.trustArchiveStorage.fileSystemId ({efs_id!r}) must be a valid AWS EFS filesystem ID")
        gid_start = archive_storage.get("gidRangeStart", "10001")
        gid_end = archive_storage.get("gidRangeEnd", "10100")
        if not _valid_efs_gid_range(gid_start, gid_end):
            failures.append(
                f"global.trustArchiveStorage gidRangeEnd ({gid_end!r}) must be strictly greater than gidRangeStart ({gid_start!r}) for AWS EFS CSI"
            )
        if production and not KMS_ARN.match(str(archive_storage.get("kmsKeyId") or "")):
            failures.append("global.trustArchiveStorage.kmsKeyId must be a customer-managed KMS key ARN in production")
    operator = services.get("operator-portal") or {}
    if operator.get("enabled"):
        if production:
            failures.append("operator-portal: is SYNTHETIC_FULL_V1-only and must remain disabled in production")
        op_ingress = operator.get("ingress") or {}
        op_env = operator.get("env") or {}
        origin = op_env.get("OPERATOR_ORIGIN")
        host = op_ingress.get("host") or ""
        hosts = _configured_ingress_hosts(op_ingress)
        if not host or not isinstance(origin, str) or helm_env_value(origin, prefix, HELM_RELEASE, services) != f"https://{host}":
            failures.append("operator-portal: OPERATOR_ORIGIN must match the HTTPS ingress host")
        if host not in CANONICAL_OPERATOR_AUTHORITIES:
            failures.append(
                f"operator-portal: ingress.host ({host!r}) must be one of the 5 canonical SYNTHETIC_FULL_V1 .test authorities "
                f"{sorted(CANONICAL_OPERATOR_AUTHORITIES)}"
            )
        if set(hosts) != CANONICAL_OPERATOR_AUTHORITIES or len(hosts) != len(CANONICAL_OPERATOR_AUTHORITIES):
            failures.append(
                f"operator-portal: ingress.hosts ({hosts!r}) must wire the exact 5 canonical SYNTHETIC_FULL_V1 authorities "
                f"{sorted(CANONICAL_OPERATOR_AUTHORITIES)}"
            )
        op_modules = operator.get("modules") or {}
        if not isinstance(op_modules, dict) or set(op_modules) != set(CANONICAL_OPERATOR_MODULES):
            failures.append(
                f"operator-portal: modules must declare all 5 canonical isolated modules {sorted(CANONICAL_OPERATOR_MODULES)}"
            )
        else:
            parent_extra_egress = operator.get("extraEgress") or []
            for mod_key, (exp_mod, exp_host, _exp_writes) in CANONICAL_OPERATOR_MODULES.items():
                mod_cfg = op_modules.get(mod_key) or {}
                if mod_cfg.get("module") != exp_mod or mod_cfg.get("host") != exp_host:
                    failures.append(
                        f"operator-portal: modules.{mod_key} must declare module={exp_mod!r} and host={exp_host!r}"
                    )
                mod_egress = list(parent_extra_egress) + list(mod_cfg.get("extraEgress") or [])
                if not _has_operator_backend_egress(mod_egress):
                    failures.append(
                        f"operator-portal: modules.{mod_key} must declare explicit extraEgress permitting TCP 8444 to its OPERATOR_BACKEND_ORIGIN backend"
                    )
        op_args = operator.get("args") or []
        if not (isinstance(op_args, list) and "--serve-static=true" in op_args and "--tls=true" in op_args):
            failures.append("operator-portal: requires args --serve-static=true and --tls=true")
        if not (operator.get("tls") or {}).get("enabled"):
            failures.append("operator-portal: requires tls.enabled=true for HTTPS/mTLS backend hops")
        if (
            op_env.get("OPERATOR_TLS_CERT_FILE") != "/etc/bgow/tls/tls.crt"
            or op_env.get("OPERATOR_TLS_KEY_FILE") != "/etc/bgow/tls/tls.key"
            or op_env.get("OPERATOR_TLS_CLIENT_CA_FILE") != "/etc/bgow/tls/ca.crt"
            or op_env.get("OPERATOR_TLS_CLIENT_AUTH") != "require"
        ):
            failures.append(
                "operator-portal: requires OPERATOR_TLS_CERT_FILE, OPERATOR_TLS_KEY_FILE, OPERATOR_TLS_CLIENT_CA_FILE "
                "under /etc/bgow/tls and OPERATOR_TLS_CLIENT_AUTH=require"
            )
        if (operator.get("probes") or {}).get("type") != "tcpSocket":
            failures.append("operator-portal: mTLS client authentication requires probes.type=tcpSocket")
        if op_ingress.get("exposed"):
            if (op_ingress.get("backendProtocol") or "HTTP") != "HTTPS":
                failures.append("operator-portal: requires ingress.backendProtocol=HTTPS (plaintext HTTP backend hop is prohibited)")
            multi_replica = (operator.get("replicaCount") or 1) > 1 or bool((operator.get("hpa") or {}).get("enabled"))
            if multi_replica and not (op_ingress.get("sessionAffinity") or {}).get("enabled"):
                failures.append("operator-portal: multi-replica ingress requires cookie-based ingress.sessionAffinity.enabled=true")
        if not _has_operator_keycloak_egress(operator.get("extraEgress") or []):
            failures.append("operator-portal: NetworkPolicy needs Keycloak HTTPS egress on TCP 8443")
    wallet_provider = services.get("wallet-provider") or {}
    if wallet_provider.get("enabled"):
        wp_env = wallet_provider.get("env") or {}
        if wallet_provider.get("internalPort") != 8444 or not (wallet_provider.get("tls") or {}).get("enabled"):
            failures.append("wallet-provider: requires internalPort=8444 and tls.enabled=true for internal mTLS callbacks")
        if (
            wp_env.get("BGOW_WP_INTERNAL_TLS_ENABLED") != "true"
            or wp_env.get("BGOW_WP_INTERNAL_TLS_CERT_FILE") != "/etc/bgow/tls/tls.crt"
            or wp_env.get("BGOW_WP_INTERNAL_TLS_KEY_FILE") != "/etc/bgow/tls/tls.key"
            or wp_env.get("BGOW_WP_INTERNAL_TLS_CLIENT_CA_FILE") != "/etc/bgow/tls/ca.crt"
        ):
            failures.append("wallet-provider: requires internal TLS 1.3 + mTLS env vars on port 8444")
        internal_callers = set(wallet_provider.get("allowedInternalIngressServices") or [])
        if not {"pid-provider", "attestation-provider"} <= internal_callers:
            failures.append("wallet-provider: allowedInternalIngressServices must include pid-provider and attestation-provider")
    if wallet_provider.get("enabled") and (wallet_provider.get("ingress") or {}).get("exposed"):
        wp_paths = _configured_ingress_paths(wallet_provider.get("ingress") or {})
        if not wp_paths or any(path not in ALLOWED_WALLET_PROVIDER_PUBLIC_PATHS for path in wp_paths):
            failures.append(
                f"wallet-provider: public ingress paths {wp_paths!r} must expose only public client routes "
                f"{sorted(ALLOWED_WALLET_PROVIDER_PUBLIC_PATHS)} and exclude / and /internal/"
            )
    for issuer_name in ("pid-provider", "attestation-provider"):
        issuer_cfg = services.get(issuer_name) or {}
        if not issuer_cfg.get("enabled"):
            continue
        issuer_env = issuer_cfg.get("env") or {}
        wp_internal = issuer_env.get("BGOW_WP_INTERNAL_BASE_URL") or ""
        if not isinstance(wp_internal, str) or not wp_internal.startswith("https://") or (
            ":8444" not in wp_internal and 'internalPort' not in wp_internal
        ):
            failures.append(
                f"{issuer_name}: BGOW_WP_INTERNAL_BASE_URL ({wp_internal!r}) must use https:// on wallet-provider internal mTLS port 8444"
            )
        if (
            issuer_env.get("BGOW_INTERNAL_TLS_CA_FILE") != "/etc/bgow/internal-tls-client/ca.crt"
            or issuer_env.get("BGOW_INTERNAL_TLS_CERT_FILE") != "/etc/bgow/internal-tls-client/tls.crt"
            or issuer_env.get("BGOW_INTERNAL_TLS_KEY_FILE") != "/etc/bgow/internal-tls-client/tls.key"
        ):
            failures.append(f"{issuer_name}: requires internal TLS client cert/key/CA env vars under /etc/bgow/internal-tls-client")
        if "BGOW_WP_ISSUER_CALLBACK_SECRET" not in set(issuer_cfg.get("requiredEnv") or []):
            failures.append(f"{issuer_name}: requiredEnv must include BGOW_WP_ISSUER_CALLBACK_SECRET")
        if not any(
            isinstance(et, dict) and et.get("service") == "wallet-provider" and et.get("port") == 8444
            for et in (issuer_cfg.get("egressTargets") or [])
        ):
            failures.append(f"{issuer_name}: egressTargets must permit wallet-provider on TCP 8444")
    witness_svc = services.get("witness-service") or {}
    if witness_svc.get("enabled"):
        witness_egress = {
            (et.get("service"), et.get("port", 8443))
            for et in (witness_svc.get("egressTargets") or [])
            if isinstance(et, dict)
        }
        for wb in sorted(HSM_WITNESS_BROKER_SERVICES):
            if (wb, 8443) not in witness_egress:
                failures.append(f"witness-service: egressTargets must include {wb} on TCP 8443")
    rp_registry = services.get("rp-registry") or {}
    if rp_registry.get("enabled"):
        rp_req = set(rp_registry.get("requiredEnv") or [])
        if ({"BGOW_RPREG_MAKER_SUBJECT", "BGOW_RPREG_CHECKER_SUBJECT"} & rp_req
                and (rp_registry.get("env") or {}).get("BGOW_RPREG_PROFILE_ID") != "synthetic-full-v1"):
            failures.append("rp-registry: MAKER/CHECKER registrar subjects require BGOW_RPREG_PROFILE_ID=synthetic-full-v1")
    if rp_registry.get("enabled") and (rp_registry.get("ingress") or {}).get("exposed"):
        rp_paths = _configured_ingress_paths(rp_registry.get("ingress") or {})
        if not rp_paths or any(path not in ALLOWED_RP_REGISTRY_PUBLIC_PATHS for path in rp_paths):
            failures.append(
                f"rp-registry: public ingress paths {rp_paths!r} must expose only public read routes "
                f"{sorted(ALLOWED_RP_REGISTRY_PUBLIC_PATHS)} and exclude /v1/admin/"
            )
    ingress = g.get("ingress") or {}
    if ingress.get("enabled"):
        if str(ingress.get("tlsMinVersion") or "") != "1.3":
            failures.append(f"global.ingress.tlsMinVersion must be '1.3' (got {ingress.get('tlsMinVersion')!r})")
        raw_suites = str(ingress.get("tlsCipherSuites") or "")
        suites = [suite for suite in raw_suites.split(":") if suite] if raw_suites else []
        if not suites or any(suite not in ALLOWED_TLS13_CIPHER_SUITES for suite in suites):
            failures.append(
                f"global.ingress.tlsCipherSuites ({raw_suites!r}) must contain only AES-GCM TLS 1.3 suites "
                f"{sorted(ALLOWED_TLS13_CIPHER_SUITES)}"
            )
        edge_custody = ingress.get("edgeTlsCustody") or "k8s-secret"
        if edge_custody not in {"hsm-edge", "k8s-secret"}:
            failures.append(f"global.ingress.edgeTlsCustody must be 'hsm-edge' or 'k8s-secret' (got {edge_custody!r})")
        if production and edge_custody != "hsm-edge":
            failures.append(
                "global.ingress.edgeTlsCustody must be 'hsm-edge' in production (plain exportable Kubernetes TLS Secret private keys are prohibited)"
            )
        if edge_custody == "hsm-edge" and not _hsm_edge_config_valid(ingress.get("hsmEdge") or {}):
            failures.append(
                "global.ingress.hsmEdge must enable sslRejectHandshake, pin nginxVersion >= 1.29.0 (OpenSSL 3 pkcs11-provider; stock ingress-nginx v1.15.1 ships NGINX 1.27.1), and configure certificatePath + pkcs11: private key URI under edgeTlsCustody=hsm-edge"
            )
        gw_api = ingress.get("gatewayApi") or {}
        if gw_api.get("enabled"):
            gw_crd = str(gw_api.get("crdVersion") or "")
            gw_chan = str(gw_api.get("channel") or "")
            if gw_chan not in {"experimental", "standard"}:
                failures.append(f"global.ingress.gatewayApi.channel must be 'experimental' or 'standard' (got {gw_chan!r})")
            for eff_name, eff_svc in _effective_services(values).items():
                eff_ing = eff_svc.get("ingress") or {}
                if not (eff_svc.get("enabled") and eff_ing.get("exposed")):
                    continue
                if (eff_ing.get("sessionAffinity") or {}).get("enabled"):
                    if not gw_api.get("sessionPersistenceSupported") or not _gateway_api_session_persistence_capability_valid(gw_crd, gw_chan):
                        failures.append(
                            f"{eff_name}: Gateway API HTTPRouteRule.sessionPersistence requires crdVersion >= v1.2.0 and channel='experimental' (got version={gw_crd!r}, channel={gw_chan!r})"
                        )
                if (eff_ing.get("backendProtocol") or "HTTP") == "HTTPS":
                    if _expected_backend_tls_policy_api_version(gw_crd, gw_chan) is None:
                        failures.append(
                            f"{eff_name}: Gateway API BackendTLSPolicy requires crdVersion >= v1.4.0 (standard/experimental v1) or v1.2-v1.3 experimental (v1alpha3) (got version={gw_crd!r}, channel={gw_chan!r})"
                        )
    proxy_cidrs = ingress.get("trustedProxyCidrs") or []
    for cidr in proxy_cidrs:
        if not IPV4_CIDR.fullmatch(str(cidr)):
            failures.append(f"trustedProxyCidrs entry {cidr!r} is not an IPv4 CIDR")
        if production and str(cidr).endswith("/0"):
            failures.append("trustedProxyCidrs trusts every address (/0)")
    hsm = g.get("hsm") or {}
    for label, cidr_list in (
        ("global.postgres.cidrs", (g.get("postgres") or {}).get("cidrs") or []),
        ("global.hsm.clusterCidrs", hsm.get("clusterCidrs") or []),
        ("global.hsm.witness.clusterCidrs", (hsm.get("witness") or {}).get("clusterCidrs") or []),
        ("global.networkPolicy.externalHttpsCidrs", netpol.get("externalHttpsCidrs") or []),
        ("global.networkPolicy.externalHttpsExceptCidrs", netpol.get("externalHttpsExceptCidrs") or []),
    ):
        for cidr in cidr_list:
            if parse_canonical_ipv4_cidr(cidr) is None:
                failures.append(f"{label} entry {cidr!r} is not a canonical IPv4 CIDR")
    ingress_allowed_ports: set[int] = set()
    for allowed_port in netpol.get("ingressAllowedPorts") or []:
        if isinstance(allowed_port, int) and not isinstance(allowed_port, bool) and 1 <= allowed_port <= 65535:
            ingress_allowed_ports.add(allowed_port)
        else:
            failures.append(f"global.networkPolicy.ingressAllowedPorts entry {allowed_port!r} must be an integer in 1..65535")
    metrics_allowed_ports: set[int] = set()
    for allowed_port in netpol.get("metricsAllowedPorts") or []:
        if isinstance(allowed_port, int) and not isinstance(allowed_port, bool) and 1 <= allowed_port <= 65535:
            metrics_allowed_ports.add(allowed_port)
        else:
            failures.append(f"global.networkPolicy.metricsAllowedPorts entry {allowed_port!r} must be an integer in 1..65535")
    services = values.get("services") or {}
    for name, svc in services.items():
        if "statefulSet" in svc and type(svc["statefulSet"]) is not bool:
            failures.append(f"{name}: statefulSet must be a boolean (got {svc['statefulSet']!r})")
        if (svc.get("ingress") or {}).get("exposed"):
            proxy_env = svc.get("trustedProxyCidrsEnv") or ""
            exemption = str(svc.get("trustedProxyCidrsExemptReason") or "").strip()
            if exemption and (proxy_env or name not in PROXY_EXEMPT_SERVICES):
                failures.append(f"{name}: invalid trustedProxyCidrsExemptReason")
            if not exemption and (not isinstance(proxy_env, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", proxy_env)):
                failures.append(f"{name}: ingress.exposed without a valid trustedProxyCidrsEnv")
    enabled = {name: svc for name, svc in services.items() if svc.get("enabled")}
    selfcare_host = ((services.get("selfcare-portal") or {}).get("ingress") or {}).get("host")
    for name, svc in enabled.items():
        port = svc.get("port")
        valid_port = isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
        if not valid_port:
            failures.append(f"{name}: port must be an integer in 1..65535 (got {port!r})")
        metrics_port = svc.get("metricsPort")
        if metrics_port is not None:
            valid_metrics_port = (
                isinstance(metrics_port, int) and not isinstance(metrics_port, bool) and 1 <= metrics_port <= 65535
            )
            if not valid_metrics_port:
                failures.append(f"{name}: metricsPort must be an integer in 1..65535 (got {metrics_port!r})")
            elif netpol.get("enabled") and metrics_port not in metrics_allowed_ports:
                failures.append(
                    f"{name}: advertises metricsPort {metrics_port}, which is not in global.networkPolicy.metricsAllowedPorts"
                )
        if name in FIXED_LISTENER_PORTS and (not valid_port or port != FIXED_LISTENER_PORTS[name]):
            failures.append(f"{name}: requires port {FIXED_LISTENER_PORTS[name]} with the current runtime")
        svc_ingress = svc.get("ingress") or {}
        if netpol.get("enabled") and ingress.get("enabled") and svc_ingress.get("exposed") and valid_port and port not in ingress_allowed_ports:
            failures.append(
                f"{name}: exposed through the ingress on port {port}, which is not in global.networkPolicy.ingressAllowedPorts"
            )
        for entry in svc.get("extraEnv") or []:
            if "value" in entry and not isinstance(entry["value"], str):
                failures.append(f"{name}: extraEnv {entry.get('name')} value must be a string (got {entry['value']!r})")
        if valid_port and (listener := LISTENER_ENV.get(name)):
            listener_values = []
            for env_name, env_val in (svc.get("env") or {}).items():
                if env_name == listener:
                    listener_values.append(helm_env_value(str(env_val), prefix, HELM_RELEASE, services))
            for entry in svc.get("extraEnv") or []:
                if entry.get("name") == listener:
                    if "value" in entry:
                        listener_values.append(entry["value"])
                    else:
                        failures.append(f"{name}: listener env {listener} must specify a literal value matching port {port}")
                        listener_values.append(None)
            if not listener_values:
                failures.append(f"{name}: must set listener env {listener} to match configured port {port}")
            else:
                for val in listener_values:
                    if val is None or not isinstance(val, str):
                        continue
                    if not is_valid_listener_env(listener, val, port):
                        if listener.endswith("_LISTEN"):
                            failures.append(
                                f"{name}: listener env {listener} ({val!r}) must bind wildcard 0.0.0.0:{port}, :{port}, or [::]:{port}"
                            )
                        else:
                            failures.append(f"{name}: listener env {listener} ({val!r}) does not match configured port {port}")
        for rule in svc.get("extraEgress") or []:
            for peer in _invalid_network_policy_peers(rule, "to"):
                failures.append(f"{name}: extraEgress has invalid NetworkPolicy peer {peer!r}")
            for peer in _peers(rule, "to"):
                if "ipBlock" not in peer:
                    continue
                block = peer.get("ipBlock") or {}
                net = parse_canonical_ipv4_cidr(block.get("cidr"))
                if net is None:
                    failures.append(f"{name}: extraEgress invalid ipBlock cidr {block.get('cidr')!r}")
                    continue
                for exc_cidr in block.get("except") or []:
                    exc_net = parse_canonical_ipv4_cidr(exc_cidr)
                    if exc_net is None:
                        failures.append(f"{name}: extraEgress invalid ipBlock except {exc_cidr!r}")
                    elif not (exc_net.subnet_of(net) and exc_net != net):
                        failures.append(f"{name}: extraEgress ipBlock except {exc_cidr!r} is not a strict subset of {net}")
            if (
                netpol.get("enabled")
                and not netpol.get("externalHttpsCidrs")
                and permits_external_https(rule)
                and any(
                    "ipBlock" in peer and not is_internal_ip_block(peer.get("ipBlock") or {})
                    for peer in _peers(rule, "to")
                )
            ):
                failures.append(
                    f"{name}: extraEgress permits external TCP 443 while global.networkPolicy.externalHttpsCidrs is empty"
                )
        if netpol.get("enabled") and any(
            not rule.get("to") for rule in svc.get("extraEgress") or []
        ):
            failures.append(f"{name}: extraEgress requires explicit destinations")
        if netpol.get("enabled") and svc.get("egressExternalHttps") and netpol.get("externalHttpsCidrs"):
            except_nets = []
            for exc_cidr in netpol.get("externalHttpsExceptCidrs") or []:
                exc_net = parse_canonical_ipv4_cidr(exc_cidr)
                if exc_net is not None:
                    except_nets.append((str(exc_cidr), exc_net))
            for ext_cidr in netpol.get("externalHttpsCidrs") or []:
                ext_net = parse_canonical_ipv4_cidr(ext_cidr)
                if ext_net is None:
                    continue
                for exc_str, exc_net in except_nets:
                    if ext_net.subnet_of(exc_net):
                        failures.append(
                            f"global.networkPolicy.externalHttpsCidrs entry {ext_cidr!r} is excluded by externalHttpsExceptCidrs entry {exc_str!r}"
                        )
        if svc.get("trustedProxyCidrsEnv") and ingress.get("enabled") and svc_ingress and svc_ingress.get("exposed") and not proxy_cidrs:
            failures.append(f"{name}: exposed with X-Forwarded-For resolution but trustedProxyCidrs is empty")
        if name in {"selfcare-portal", "wallet-provider"}:
            env_names = set(svc.get("env") or {})
            env_names.update(entry.get("name") for entry in (svc.get("extraEnv") or []))
            managed = ["BGOW_SELFCARE_HOST"]
            if name == "selfcare-portal":
                managed.append("BGOW_SELFCARE_TRUSTED_INGRESS_CIDR")
                if svc.get("trustedProxyCidrsEnv") != "BGOW_SELFCARE_TRUSTED_INGRESS_CIDR":
                    failures.append(f"{name}: trustedProxyCidrsEnv must be BGOW_SELFCARE_TRUSTED_INGRESS_CIDR")
            elif svc.get("trustedProxyCidrsEnv") != "BGOW_WP_TRUSTED_PROXY_CIDRS":
                failures.append(f"{name}: trustedProxyCidrsEnv must be BGOW_WP_TRUSTED_PROXY_CIDRS")
            for setting in managed:
                if setting in env_names:
                    failures.append(f"{name}: cannot override chart-managed {setting} in env or extraEnv")
        if name == "wallet-provider" and production and not (
            isinstance(selfcare_host, str) and len(selfcare_host) <= 253 and SELFCARE_HOSTNAME.fullmatch(selfcare_host)
            and re.search(r"[a-z]", selfcare_host.rsplit(".", 1)[-1]) and not selfcare_host.endswith(".test")
        ):
            failures.append(f"{name}: requires BGOW_SELFCARE_HOST to be a valid non-.test DNS hostname in production")
        duplicates = sorted(key for key, count in Counter(pod_env_names(name, svc, g, selfcare_host)).items() if count > 1)
        if duplicates:
            failures.append(f"{name}: duplicate environment variable(s): {', '.join(duplicates)}")
        if name == "selfcare-portal" and ingress.get("enabled") and svc_ingress.get("exposed"):
            try:
                configured_cidr = str(ingress.get("selfcareTrustedProxyCidr") or "")
                selfcare_cidr = ipaddress.IPv4Network(configured_cidr)
                covers_ingress = IPV4_CIDR.fullmatch(configured_cidr) and selfcare_cidr.prefixlen > 0 and all(
                    ipaddress.IPv4Network(cidr).subnet_of(selfcare_cidr) for cidr in proxy_cidrs
                )
            except ValueError:
                covers_ingress = False
            if not covers_ingress:
                failures.append("selfcareTrustedProxyCidr must be one IPv4 CIDR covering the ingress peers")
        if production and not svc.get("productionReady"):
            failures.append(f"{name}: not production-ready but enabled in production")
        is_stateful_set = svc.get("statefulSet") is True
        if production and name in PRODUCTION_STATEFUL_ARCHIVE_SERVICES and not is_stateful_set:
            failures.append(f"{name}: stateful archive service requires statefulSet=true in production")
        if is_stateful_set:
            if int(svc.get("replicaCount") or 0) != 1:
                failures.append(f"{name}: single-writer StatefulSet replicaCount != 1")
            if (svc.get("hpa") or {}).get("enabled"):
                failures.append(f"{name}: single-writer StatefulSet has an HPA")
            persistence = svc.get("persistence") or {}
            if not (persistence.get("mountPath") and persistence.get("size")):
                failures.append(f"{name}: StatefulSet without persistence.mountPath/size")
        if production and name in PRODUCTION_STATEFUL_ARCHIVE_SERVICES:
            mount_path = (svc.get("persistence") or {}).get("mountPath")
            mount_has_dollar = isinstance(mount_path, str) and _has_k8s_env_expansion(mount_path)
            mount_valid = (
                isinstance(mount_path, str)
                and mount_path.startswith("/")
                and not mount_has_dollar
                and _normalize_posix_path(mount_path) != "/"
                and not _paths_overlap(mount_path, "/tmp")
            )
            if not isinstance(mount_path, str) or not mount_path.startswith("/"):
                failures.append(f"{name}: persistence.mountPath ({mount_path!r}) must be an absolute path")
            elif mount_has_dollar:
                failures.append(
                    f"{name}: persistence.mountPath ({mount_path!r}) must be a literal path without Kubernetes variable expansion syntax"
                )
            elif not mount_valid:
                failures.append(f"{name}: persistence.mountPath ({mount_path!r}) must not be root or under /tmp")
            protected_paths: list[str] = [mount_path] if mount_valid else []
            normalized_persistent: dict[str, str] = {}
            for req_env in PERSISTENT_PATH_ENVS.get(name, ()):
                env_values: list[Any] = []
                for env_name, env_val in (svc.get("env") or {}).items():
                    if env_name == req_env:
                        if isinstance(env_val, str):
                            env_values.append(helm_env_value(env_val, prefix, HELM_RELEASE, services))
                        else:
                            env_values.append(env_val)
                for entry in svc.get("extraEnv") or []:
                    if entry.get("name") == req_env:
                        if "value" in entry:
                            env_values.append(entry["value"])
                        else:
                            failures.append(
                                f"{name}: persistent path env {req_env} must specify a literal value inside persistence.mountPath {mount_path!r}"
                            )
                            env_values.append(None)
                if not env_values:
                    failures.append(f"{name}: must set persistent path env {req_env} inside persistence.mountPath {mount_path!r}")
                else:
                    for val in env_values:
                        if val is None:
                            continue
                        if not isinstance(val, str) or not val.startswith("/"):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be an absolute path inside persistence.mountPath {mount_path!r}"
                            )
                        elif _has_k8s_env_expansion(val):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be a literal path without Kubernetes variable expansion syntax"
                            )
                        elif _paths_overlap(val, "/tmp"):
                            failures.append(f"{name}: persistent path env {req_env} ({val!r}) must not point to /tmp")
                        elif name == "rp-registry" and mount_valid and not _path_is_strict_descendant(val, mount_path):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be contained within persistence.mountPath {mount_path!r} (strictly inside, not equal to mount root)"
                            )
                        elif name != "rp-registry" and mount_valid and not _path_is_contained(val, mount_path):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be contained within persistence.mountPath {mount_path!r}"
                            )
                        if isinstance(val, str) and val.startswith("/") and not _has_k8s_env_expansion(val):
                            norm_val = _normalize_posix_path(val)
                            if name == "rp-registry":
                                prev_env = normalized_persistent.get(norm_val)
                                if prev_env is not None and prev_env != req_env:
                                    failures.append(
                                        f"{name}: persistent path envs {prev_env} and {req_env} must be distinct (both resolve to {norm_val!r})"
                                    )
                                normalized_persistent[norm_val] = req_env
                            protected_paths.append(norm_val)
            if name == "rp-registry" and mount_valid:
                companions, companion_failures = _rp_registry_companion_paths(normalized_persistent, mount_path)
                protected_paths.extend(sorted(companions))
                failures.extend(companion_failures)
            non_pvc_mounts: list[tuple[str, Any]] = [("tmp", "/tmp")]
            if (g.get("spire") or {}).get("enabled"):
                non_pvc_mounts.append(("spire-agent-socket", (g.get("spire") or {}).get("socketDir")))
            if svc.get("databaseAccess"):
                non_pvc_mounts.append(("postgres-ca", "/etc/bgow/postgres-ca"))
            if (svc.get("tls") or {}).get("enabled"):
                non_pvc_mounts.append(("tls", "/etc/bgow/tls"))
            for mount in svc.get("secretMounts") or []:
                if isinstance(mount, dict):
                    non_pvc_mounts.append((f"secret-{mount.get('name')}", mount.get("mountPath")))
            if svc.get("hsmAccess"):
                non_pvc_mounts.extend((
                    ("hsm-pkcs11-config", "/etc/bgow/hsm"),
                    ("hsm-client", ((hsm.get("client") or {}).get("installRoot") or "").rstrip("/")),
                    ("hsm-mtls-client", "/etc/bgow/hsm-certs"),
                    ("hsm-pin", "/run/secrets/hsm"),
                ))
            for vol_name, non_pvc_path in non_pvc_mounts:
                if not isinstance(non_pvc_path, str) or not non_pvc_path.startswith("/"):
                    failures.append(
                        f"{name}: non-PVC volume mount {vol_name!r} ({non_pvc_path!r}) must use an absolute mountPath"
                    )
                elif any(_paths_overlap(non_pvc_path, target) for target in protected_paths):
                    failures.append(
                        f"{name}: non-PVC volume mount {vol_name!r} ({non_pvc_path!r}) shadows persistent path"
                    )
        failures += image_failures(name, svc.get("image"), production)
        if svc.get("databaseAccess"):
            db = svc.get("database") or {}
            if not (db.get("jdbcUrlEnv") or db.get("r2dbcUrlEnv")):
                failures.append(f"{name}: databaseAccess=true without database.jdbcUrlEnv/r2dbcUrlEnv")
            if not (db.get("userEnv") and db.get("passwordEnv")):
                failures.append(f"{name}: databaseAccess=true without database.userEnv/passwordEnv")
            host = (g.get("postgres") or {}).get("host") or ""
            if not host:
                failures.append("global.postgres.host is empty")
            elif ":" in host:
                failures.append("global.postgres.host carries a port")
            if not (g.get("postgres") or {}).get("cidrs"):
                failures.append(f"{name}: databaseAccess with empty global.postgres.cidrs")
        if svc.get("hsmAccess"):
            if not svc.get("hsmSlots"):
                failures.append(f"{name}: hsmAccess without hsmSlots")
            cluster = svc.get("hsmCluster") or "main"
            cluster_values = (hsm.get("witness") or {}) if cluster == "witness" else hsm
            if hsm.get("provider") == "cloudhsm":
                endpoints = cluster_values.get("endpoints") or []
                if not endpoints:
                    failures.append(f"{name}: CloudHSM {cluster} endpoints are empty")
                failures += [f"{name}: endpoint {ip!r} is not IPv4" for ip in endpoints if not IPV4.match(str(ip))]
            if not cluster_values.get("clusterCidrs"):
                failures.append(f"{name}: {cluster} HSM clusterCidrs are empty")
            if not hsm.get("clusterPorts"):
                failures.append("global.hsm.clusterPorts is empty")
    # validateHsmPolicy (rendered unconditionally by hsm-configmap.yaml).
    if hsm.get("softHsmEnabled"):
        failures.append("SoftHSM is enabled")
    if not hsm.get("forbidSoftHsm"):
        failures.append("forbidSoftHsm is false")
    if hsm.get("mode") != "pkcs11":
        failures.append(f"HSM mode {hsm.get('mode')!r} is not pkcs11")
    provider = hsm.get("provider") or ""
    if provider not in ("cloudhsm", "partitioned"):
        failures.append(f"HSM provider {provider!r} is not cloudhsm/partitioned")
    library = hsm.get("libraryPath") or ""
    if library not in CERTIFIED_PKCS11_LIBRARIES:
        failures.append(f"PKCS#11 library {library!r} is not certified")
    if provider == "cloudhsm" and library != CLOUDHSM_LIBRARY:
        failures.append("cloudhsm provider requires the CloudHSM library")
    install_root = ((hsm.get("client") or {}).get("installRoot") or "").rstrip("/")
    if not install_root or not library.startswith(install_root + "/"):
        failures.append("libraryPath is not under client.installRoot")
    partitions: dict[str, str] = {}
    for name, svc in services.items():
        if name not in HSM_BROKER_SERVICES and (svc.get("hsmAccess") or svc.get("hsmSlots")):
            failures.append(
                f"{name}: is an application workload and may not mount direct HSM client/credentials/PIN (use OPS-KEYS broker)"
            )
        if production and ingress.get("enabled") and svc.get("enabled") and (svc.get("ingress") or {}).get("exposed"):
            if (svc.get("ingress") or {}).get("tlsSecretName"):
                failures.append(
                    f"{name}: must not configure an exportable Kubernetes ingress.tlsSecretName in production (use HSM-backed edge termination)"
                )
    for name, svc in enabled.items():
        if not svc.get("hsmAccess"):
            continue
        cluster = svc.get("hsmCluster") or "main"
        if cluster not in ("main", "witness"):
            failures.append(f"{name}: hsmCluster {cluster!r}")
        if name in HSM_WITNESS_BROKER_SERVICES and provider == "cloudhsm" and cluster != "witness":
            failures.append(f"{name}: must use the witness cluster")
        if name not in HSM_WITNESS_BROKER_SERVICES and cluster == "witness":
            failures.append(f"{name}: uses the witness cluster")
        if name in HSM_WITNESS_BROKER_SERVICES:
            expected_domain = WITNESS_DOMAIN_BY_BROKER[name]
            actual_domain = (svc.get("env") or {}).get("BGOW_BROKER_DOMAIN")
            if actual_domain != expected_domain or expected_domain not in CATALOGUE_WITNESS_DOMAINS:
                failures.append(f"{name}: must pin BGOW_BROKER_DOMAIN={expected_domain!r} matching infra/key-management/catalogue.json")
            slots_list = svc.get("hsmSlots") or []
            if len(slots_list) != 1 or slots_list[0].get("name") != expected_domain:
                failures.append(f"{name}: must declare exactly one hsmSlots entry named {expected_domain}")
        if provider == "partitioned":
            for slot in svc.get("hsmSlots") or []:
                index = str(slot.get("slotIndex", ""))
                if not re.fullmatch(r"(?:[0-9]|10)", index):
                    failures.append(f"{name}: partition slotIndex {index!r} not in 0..10")
                elif partitions.setdefault(index, slot.get("name")) != slot.get("name"):
                    failures.append(f"partition {index} assigned twice")
    if provider == "cloudhsm":
        group = (hsm.get("witness") or {}).get("podSecurityGroupId") or ""
        if group and not re.fullmatch(r"sg-(?:[0-9a-f]{8}|[0-9a-f]{17})", group):
            failures.append("ops-keys-witness: global.hsm.witness.podSecurityGroupId must name the witness pod SG")
    if any(svc.get("hsmAccess") for svc in enabled.values()):
        failures += image_failures("global.hsm.client", (hsm.get("client") or {}).get("image"), production)
    storage_class = (g.get("persistence") or {}).get("storageClass") or {}
    if storage_class.get("create") and production and not KMS_ARN.match(storage_class.get("kmsKeyId") or ""):
        failures.append("storageClass.kmsKeyId is not a customer-managed KMS key ARN")
    return failures


def helm_template(
    helm: str, value_files: list[Path], *, release: str = HELM_RELEASE, extra_args: list[str] | None = None,
) -> tuple[bool, str]:
    command = [helm, "template", release, str(CHART), "--namespace", NAMESPACE]
    for value_file in value_files:
        command += ["-f", str(value_file)]
    if extra_args:
        command += extra_args
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return (True, result.stdout) if result.returncode == 0 else (False, result.stderr.strip()[-400:])


def rendered_workloads(documents: list[dict]) -> dict[str, dict]:
    return {doc["metadata"]["labels"]["app.kubernetes.io/component"]: doc["spec"]["template"]["spec"]
            for doc in documents if doc["kind"] in {"Deployment", "StatefulSet"}}


def rendered_workload_templates(documents: list[dict]) -> dict[str, dict]:
    return {doc["metadata"]["labels"]["app.kubernetes.io/component"]: doc["spec"]["template"]
            for doc in documents if doc["kind"] in {"Deployment", "StatefulSet"}}


def _non_string_map_entries(mapping: Any) -> list[tuple[Any, Any]]:
    if not isinstance(mapping, dict):
        return []
    return [(k, v) for k, v in mapping.items() if not (isinstance(k, str) and isinstance(v, str))]


def _effective_namespace(document: dict, release_namespace: str) -> str:
    return (document.get("metadata") or {}).get("namespace") or release_namespace


def _rendered_policy_selects(policy: dict, workload: dict, release_namespace: str) -> bool:
    selector = (policy.get("spec") or {}).get("podSelector")
    spec = workload.get("spec") or {}
    if workload.get("kind") == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    template = workload if workload.get("kind") == "Pod" else spec.get("template") or {}
    labels = (template.get("metadata") or {}).get("labels") or {}
    return (
        _effective_namespace(policy, release_namespace) == _effective_namespace(workload, release_namespace)
        and isinstance(selector, dict)
        and selector_matches_labels(selector, labels)
    )


def _rendered_workload_network_policy_matches(
    policy: dict, workload: dict, component: str, namespace: str, other_workloads: list[dict],
) -> bool:
    if set((policy.get("spec") or {}).get("policyTypes") or []) != {"Ingress", "Egress"}:
        return False
    if not _rendered_policy_selects(policy, workload, namespace):
        return False
    selector = policy["spec"]["podSelector"]
    component_key = "app.kubernetes.io/component"
    selects_component = selector.get("matchLabels", {}).get(component_key) == component or any(
        expr["key"] == component_key and expr["operator"] == "In" and set(expr["values"]) == {component}
        for expr in selector.get("matchExpressions", [])
    )
    return selects_component and not any(
        other is not workload and _rendered_policy_selects(policy, other, namespace)
        for other in other_workloads
    )


def witness_security_group_policy_matches(
    policy: dict, witness: dict, expected_group: str, release_namespace: str, documents: list[dict],
) -> bool:
    spec = policy.get("spec") or {}
    if "serviceAccountSelector" in spec:
        selector = spec["serviceAccountSelector"]
        pod_spec = witness["spec"]["template"]["spec"]
        account_name = pod_spec.get("serviceAccountName") or "default"
        account_namespace = _effective_namespace(witness, release_namespace)
        if not isinstance(selector, dict) or not any(
            doc.get("kind") == "ServiceAccount"
            and (doc.get("metadata") or {}).get("name") == account_name
            and _effective_namespace(doc, release_namespace) == account_namespace
            and selector_matches_labels(selector, (doc["metadata"].get("labels") or {}))
            for doc in documents
        ):
            return False
    return (
        isinstance(expected_group, str)
        and re.fullmatch(r"sg-(?:[0-9a-f]{8}|[0-9a-f]{17})", expected_group) is not None
        and (spec.get("securityGroups") or {}).get("groupIds") == [expected_group]
        and spec.get("podSelector") == witness["spec"].get("selector")
        and _rendered_policy_selects(policy, witness, release_namespace)
    )


def _namespaced_pod_peer(namespace: str, labels: dict) -> dict:
    return {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
        "podSelector": {"matchLabels": labels},
    }


def _ingress_peer_admits(peer: dict, policy_namespace: str, source_namespace: str, labels: dict) -> bool:
    if (not peer or set(peer) - {"podSelector", "namespaceSelector"}
            or any(not isinstance(selector, dict) for selector in peer.values())):
        return False
    if "namespaceSelector" in peer:
        if not selector_subsumes_labels(peer["namespaceSelector"], {"kubernetes.io/metadata.name": source_namespace}):
            return False
    elif policy_namespace != source_namespace:
        return False
    return selector_subsumes_labels(peer.get("podSelector"), labels)


def _ingress_peer_strictly_scoped(
    peer: dict, policy_namespace: str, source_namespace: str, labels: dict,
) -> bool:
    if (not isinstance(peer, dict) or not peer or set(peer) - {"podSelector", "namespaceSelector"}
            or any(not isinstance(selector, dict) for selector in peer.values())):
        return False
    if "namespaceSelector" in peer:
        ns_selector = peer["namespaceSelector"]
        if _is_empty_selector(ns_selector):
            return False
        if not selector_matches_labels(ns_selector, {"kubernetes.io/metadata.name": source_namespace}):
            return False
        if selector_matches_labels(ns_selector, {"kubernetes.io/metadata.name": "__undeclared-namespace__"}):
            return False
        for expr in ns_selector.get("matchExpressions") or []:
            if (isinstance(expr, dict) and expr.get("key") == "kubernetes.io/metadata.name"
                    and expr.get("operator") == "In"
                    and not (set(expr.get("values") or []) <= {source_namespace})):
                return False
    elif policy_namespace != source_namespace:
        return False
    if "podSelector" not in peer or _is_empty_selector(peer["podSelector"]):
        return False
    pod_selector = peer["podSelector"]
    if not labels or not selector_matches_labels(pod_selector, labels):
        return False
    for key in labels:
        if selector_matches_labels(pod_selector, {**labels, key: "__undeclared__"}):
            return False
        if selector_matches_labels(pod_selector, {k: v for k, v in labels.items() if k != key}):
            return False
    for expr in pod_selector.get("matchExpressions") or []:
        if (isinstance(expr, dict) and expr.get("operator") == "In" and expr.get("key") in labels
                and not (set(expr.get("values") or []) <= {labels[expr["key"]]})):
            return False
    return True


def _container_named_ports(container: dict) -> dict[str, int]:
    return {
        entry["name"]: entry["containerPort"]
        for entry in container.get("ports") or []
        if isinstance(entry, dict) and _valid_named_port(entry.get("name"))
        and _native_port(entry.get("containerPort"))
    }


def _resolved_ingress_rule_ports(rule: dict, container: dict) -> tuple[set[tuple[str, int]], list[str]]:
    ports = rule.get("ports")
    if not isinstance(ports, list) or not ports:
        return set(), ["omits explicit ports"]
    normalized = rule_ports(rule, _container_named_ports(container))
    return normalized.numbers(), list(normalized.errors)


class IngressCaller(NamedTuple):
    """A declared source that may reach a workload: who, from where, actual rendered pod labels
    (for reachability), required workload identity labels (for strict-scoping validation), and TCP port."""
    name: str
    namespace: str
    labels: dict
    identity_labels: dict
    port: int


def _declared_ingress_callers(
    config: dict, values: dict, release: str, namespace: str, source_pods: dict[str, tuple[str, dict]],
) -> list[IngressCaller]:
    netpol = values["global"]["networkPolicy"]
    callers = []
    app_name = (values.get("nameOverride") or "bg-open-wallet")[:63].removesuffix("-")
    for caller in config.get("allowedIngressServices") or []:
        declared_labels = {
            "app.kubernetes.io/name": app_name,
            "app.kubernetes.io/instance": release,
            "app.kubernetes.io/component": caller,
        }
        pod_ns, pod_labels = source_pods.get(caller, (namespace, declared_labels))
        callers.append(IngressCaller(caller, pod_ns, pod_labels, declared_labels, config["port"]))
    internal_port = config.get("internalPort")
    if isinstance(internal_port, int) and not isinstance(internal_port, bool):
        for caller in config.get("allowedInternalIngressServices") or []:
            declared_labels = {
                "app.kubernetes.io/name": app_name,
                "app.kubernetes.io/instance": release,
                "app.kubernetes.io/component": caller,
            }
            pod_ns, pod_labels = source_pods.get(caller, (namespace, declared_labels))
            callers.append(IngressCaller(caller, pod_ns, pod_labels, declared_labels, internal_port))
    if (config.get("ingress") or {}).get("exposed"):
        ing_selector = netpol["ingressControllerPodSelector"]
        callers.append(IngressCaller("ingress controller", netpol["ingressControllerNamespace"],
                                     ing_selector, ing_selector, config["port"]))
    if netpol.get("monitoringNamespace") and config.get("metricsPort") is not None:
        mon_selector = netpol["monitoringPodSelector"]
        callers.append(IngressCaller("Prometheus", netpol["monitoringNamespace"],
                                     mon_selector, mon_selector, config["metricsPort"]))
    return callers


def _declared_ingress_failures(
    config: dict, values: dict, name: str, release: str, namespace: str,
    policies: list[dict], container: dict, source_pods: dict[str, tuple[str, dict]],
) -> list[str]:
    """Reachability (every declared caller is admitted) and least privilege (every admitted
    peer and port belongs to a strictly scoped declared caller) for one workload's ingress."""
    callers = _declared_ingress_callers(config, values, release, namespace, source_pods)
    named_ports = _container_named_ports(container)
    rules = [rule for policy in policies if "Ingress" in policy_types(policy.get("spec") or {})
             for rule in policy["spec"].get("ingress") or []]
    failures = []
    for caller in callers:
        caller_port_names = frozenset(port_name for port_name, number in named_ports.items() if number == caller.port)
        if not any(
            permits_tcp_port(rule, caller.port, named_ports=caller_port_names)
            and any(_ingress_peer_admits(peer, namespace, caller.namespace, caller.labels) for peer in _peers(rule, "from"))
            for rule in rules
        ):
            failures.append(f"{name}: rendered NetworkPolicy must admit {caller.name} ingress on TCP {caller.port}")
    for rule in rules:
        from_peers = rule.get("from")
        if not isinstance(from_peers, list) or not from_peers:
            failures.append(f"{name}: rendered NetworkPolicy ingress rule must restrict sources explicitly (empty or missing from)")
            continue
        admitted, port_errors = _resolved_ingress_rule_ports(rule, container)
        if port_errors or not admitted:
            failures.append(f"{name}: rendered NetworkPolicy ingress rule has invalid ports ({port_errors})")
            continue
        for peer in from_peers:
            if not all(protocol == "TCP" and any(
                port == caller.port and _ingress_peer_strictly_scoped(peer, namespace, caller.namespace, caller.identity_labels)
                for caller in callers
            ) for protocol, port in admitted):
                failures.append(
                    f"{name}: rendered NetworkPolicy admits undeclared or overly broad ingress peer {peer!r} on ports {sorted(admitted)}"
                )
    return failures


def _pod_has_hsm_references(pod: dict) -> bool:
    credentials = re.compile(r"hsm|pkcs11", re.IGNORECASE)
    containers = (*(pod.get("containers") or []), *(pod.get("initContainers") or []))
    references = [pod.get("volumes"), [ctr.get("name") for ctr in containers]]
    references.extend(ctr.get(field) for ctr in containers for field in ("volumeMounts", "env", "envFrom"))
    return bool(credentials.search(str(references)))


def _trust_reader_rendered_failures(
    pod: dict, container: dict, policies: list[dict], netpol: dict,
    documents: list[dict] | None = None, values: dict | None = None,
) -> list[str]:
    failures = []
    mode = [entry.get("value") for entry in container.get("env") or [] if entry.get("name") == "BGOW_TRUST_READ_ONLY"]
    if mode != ["true"]:
        failures.append("trust-publication: rendered pod must set BGOW_TRUST_READ_ONLY=true exactly once")
    # Inspect rendered resources as well as chart flags, including custom Secret mounts and sidecars.
    if _pod_has_hsm_references(pod):
        failures.append("trust-publication: rendered pod must have no HSM client, credentials or PIN mounts")
    # 30-day sealed trust archive MUST be backed by a read-only encrypted PersistentVolumeClaim,
    # NEVER a Kubernetes Secret (1 MiB etcd ceiling).
    secret_volumes = {
        vol["name"] for vol in (pod.get("volumes") or [])
        if isinstance(vol, dict) and vol.get("name") and "secret" in vol and vol["name"] != "tls"
    }
    if secret_volumes:
        failures.append(
            f"trust-publication: sealed 30-day trust archive must use a read-only encrypted PersistentVolumeClaim, not Kubernetes Secret volume(s) {sorted(secret_volumes)}"
        )
    pvc_volumes = {
        vol["name"]: vol["persistentVolumeClaim"]
        for vol in (pod.get("volumes") or [])
        if isinstance(vol, dict) and vol.get("name") and isinstance(vol.get("persistentVolumeClaim"), dict)
    }
    mounted_pvc_files: dict[str, str] = {}
    for mount in container.get("volumeMounts") or []:
        if not isinstance(mount, dict):
            continue
        vol_name = mount.get("name")
        if vol_name in pvc_volumes:
            pvc_spec = pvc_volumes[vol_name]
            if pvc_spec.get("readOnly") is not True or mount.get("readOnly") is not True:
                failures.append(
                    f"trust-publication: archive PVC mount {vol_name!r} at {mount.get('mountPath')!r} must be readOnly=true on both volume and volumeMount"
                )
            sub_path = mount.get("subPath")
            mount_path = mount.get("mountPath")
            if _valid_secret_subpath(sub_path) and isinstance(mount_path, str):
                mounted_pvc_files[mount_path] = sub_path
            else:
                failures.append(
                    f"trust-publication: archive PVC mount {vol_name!r} at {mount_path!r} must pin a single-file subPath"
                )
    env_map = {entry.get("name"): entry.get("value") for entry in (container.get("env") or []) if isinstance(entry, dict)}
    for var in TRUST_ARCHIVE_PATH_ENVS:
        if env_map.get(var) not in mounted_pvc_files:
            failures.append(
                f"trust-publication: archive path {var} ({env_map.get(var)!r}) must be backed by a read-only PersistentVolumeClaim mount"
            )
    time_path = env_map.get("BGOW_TRUST_TIME_CHAIN_PATH")
    prepared_final_path = f"{time_path}.prepared-final" if isinstance(time_path, str) else ""
    if prepared_final_path not in mounted_pvc_files or not TRUST_ARCHIVE_REQUIRED_FILES <= set(mounted_pvc_files.values()):
        failures.append(
            f"trust-publication: sealed archive PVC must mount all 5 required files including time-chain.json.prepared-final "
            f"(mounted {sorted(mounted_pvc_files.values())!r})"
        )
    if documents is not None:
        g_cfg = (values or {}).get("global") or {}
        rwo_sc = (g_cfg.get("persistence") or {}).get("storageClassName") or ""
        expected_sc = g_cfg.get("trustArchiveStorageClass") or ""
        pvc_claims = {spec.get("claimName") for spec in pvc_volumes.values() if isinstance(spec.get("claimName"), str)}
        rendered_pvcs = [
            doc for doc in documents
            if doc.get("kind") == "PersistentVolumeClaim"
            and (doc.get("metadata") or {}).get("name") in pvc_claims
        ]
        if len(rendered_pvcs) != 1:
            failures.append(f"trust-publication: expected exactly one rendered PersistentVolumeClaim for {sorted(pvc_claims)!r}")
        else:
            pvc_spec = rendered_pvcs[0].get("spec") or {}
            pvc_sc = pvc_spec.get("storageClassName") or ""
            if pvc_spec.get("accessModes") != ["ReadWriteMany"]:
                failures.append(
                    f"trust-publication: EFS archive PVC accessModes must be ['ReadWriteMany'] (got {pvc_spec.get('accessModes')!r}; AWS EFS CSI rejects ReadOnlyMany, and pods mount readOnly=true)"
                )
            if _is_ebs_or_gp3_storage_class(str(pvc_sc), str(rwo_sc)):
                failures.append(
                    f"trust-publication: multi-replica archive PVC must not use EBS/gp3 StorageClass {pvc_sc!r} (AWS EBS supports ReadWriteOnce only)"
                )
            if expected_sc and pvc_sc != expected_sc:
                failures.append(f"trust-publication: archive PVC must use encrypted multi-reader StorageClass {expected_sc!r} (got {pvc_sc!r})")
            matching_scs = [
                doc for doc in documents
                if doc.get("kind") == "StorageClass" and (doc.get("metadata") or {}).get("name") == pvc_sc
            ]
            if matching_scs:
                sc_doc = matching_scs[0]
                sc_params = sc_doc.get("parameters") or {}
                if sc_doc.get("provisioner") != "efs.csi.aws.com" or sc_params.get("type") == "gp3":
                    failures.append(
                        f"trust-publication: archive StorageClass {pvc_sc!r} must use efs.csi.aws.com, never ebs.csi.aws.com/gp3 (got provisioner={sc_doc.get('provisioner')!r})"
                    )
                if "tls" not in (sc_doc.get("mountOptions") or []):
                    failures.append(f"trust-publication: EFS archive StorageClass {pvc_sc!r} must enforce TLS in transit (mountOptions: [tls])")
                if not _valid_efs_gid_range(sc_params.get("gidRangeStart"), sc_params.get("gidRangeEnd")):
                    failures.append(
                        f"trust-publication: EFS archive StorageClass {pvc_sc!r} must set gidRangeEnd > gidRangeStart "
                        f"(got gidRangeStart={sc_params.get('gidRangeStart')!r}, gidRangeEnd={sc_params.get('gidRangeEnd')!r})"
                    )
    dns_peer = _namespaced_pod_peer(netpol.get("dnsNamespace", ""), netpol.get("dnsPodSelector") or {})
    egress_policies = [
        policy for policy in policies if "Egress" in policy_types(policy.get("spec") or {})
    ]
    dns_ports = set()
    invalid_rule = False
    for policy in egress_policies:
        for rule in policy["spec"].get("egress") or []:
            ports, errors = _rule_ports(rule)
            if rule.get("to") != [dns_peer] or not ports or errors:
                invalid_rule = True
            dns_ports.update(ports)
    if invalid_rule or dns_ports != {("TCP", 53), ("UDP", 53)}:
        failures.append("trust-publication: rendered NetworkPolicy must permit only cluster DNS egress")
    return failures


def _httproute_rule_paths(route: dict) -> list[str]:
    """Effective Gateway API HTTPRoute paths. Per Gateway API spec, an omitted or empty
    `matches` list on a rule (or an omitted `path` on a match) acts as a `/` PathPrefix catch-all."""
    paths: list[str] = []
    for rule in (route.get("spec") or {}).get("rules") or []:
        if not isinstance(rule, dict):
            paths.append("/")
            continue
        matches = rule.get("matches")
        if not isinstance(matches, list) or not matches:
            paths.append("/")
            continue
        for match in matches:
            if not isinstance(match, dict):
                paths.append("/")
                continue
            path_match = match.get("path")
            value = path_match.get("value") if isinstance(path_match, dict) else None
            paths.append(value if isinstance(value, str) and value else "/")
    return paths


def _check_nginx_controller_data(
    data: dict, *, hsm_edge: bool, label: str, annotations: dict | None = None,
) -> list[str]:
    failures: list[str] = []
    if data.get("log-format-upstream") != "status=$status":
        failures.append(f"{label}: must log only the allowlisted HTTP response status (status=$status)")
    if data.get("allow-snippet-annotations") != "false":
        failures.append(f"{label}: must disable untrusted allow-snippet-annotations")
    if data.get("ssl-protocols") != "TLSv1.3":
        failures.append(f"{label}: must enforce TLSv1.3")
    if data.get("ssl-reject-handshake") != "true":
        failures.append(f"{label}: must set ssl-reject-handshake=true to disable nginx default self-signed fallback")
    snippet = str(data.get("http-snippet") or "")
    cipher_match = re.search(r"ssl_conf_command\s+Ciphersuites\s+([^;\s]+);", snippet)
    rendered_suites = [s for s in cipher_match.group(1).split(":") if s] if cipher_match else []
    if not rendered_suites or any(s not in ALLOWED_TLS13_CIPHER_SUITES for s in rendered_suites):
        failures.append(
            f"{label}: must restrict TLS 1.3 cipher suites to {sorted(ALLOWED_TLS13_CIPHER_SUITES)} (got {snippet!r})"
        )
    if hsm_edge:
        server_snippet = str(data.get("server-snippet") or "")
        if (
            not re.search(r"ssl_certificate\s+/[^;\s]+;", server_snippet)
            or not re.search(r'ssl_certificate_key\s+"store:pkcs11:[^"]*type=private[^"]*";', server_snippet)
        ):
            failures.append(
                f"{label}: hsm-edge mode must bind explicit HSM ssl_certificate and OpenSSL 3 store:pkcs11: ssl_certificate_key in server-snippet"
            )
        if annotations is not None:
            min_nginx = str(annotations.get("bgow.eudi.bg/edge-tls-min-nginx-version") or "")
            if not NGINX_STORE_MIN_VERSION_RE.fullmatch(min_nginx):
                failures.append(
                    f"{label}: store:pkcs11: requires bgow.eudi.bg/edge-tls-min-nginx-version >= 1.29.0 (got {min_nginx!r}; stock ingress-nginx v1.15.1 ships NGINX 1.27.1)"
                )
    return failures


def _gateway_api_session_persistence_capability_valid(crd_version: str, channel: str) -> bool:
    match = re.fullmatch(r"v1\.([0-9]+)\.[0-9]+", crd_version or "")
    if not match:
        return False
    # HTTPRouteRule.sessionPersistence remains in the Gateway API experimental channel even in v1.4+.
    return int(match.group(1)) >= 2 and channel == "experimental"


def _expected_backend_tls_policy_api_version(crd_version: str, channel: str) -> str | None:
    match = re.fullmatch(r"v1\.([0-9]+)\.[0-9]+", crd_version or "")
    if not match:
        return None
    minor = int(match.group(1))
    if minor >= 4 and channel in {"standard", "experimental"}:
        return "gateway.networking.k8s.io/v1"
    if 2 <= minor < 4 and channel == "experimental":
        return "gateway.networking.k8s.io/v1alpha3"
    return None


def _rendered_ingress_failures(documents: list[dict], values: dict, prefix: str, namespace: str) -> list[str]:
    global_cfg = values.get("global") or {}
    ingress = global_cfg.get("ingress") or {}
    if not ingress.get("enabled"):
        return []
    production = global_cfg.get("environment") == "production"
    edge_custody = ingress.get("edgeTlsCustody") or "k8s-secret"
    effective_services = _effective_services(values)
    failures = []
    if ingress.get("manageControllerConfigMap"):
        controller_namespace = (ingress.get("controllerNamespace")
                                or (global_cfg.get("networkPolicy") or {}).get("ingressControllerNamespace")
                                or "ingress-nginx")
        config_docs = [doc for doc in documents if doc["kind"] == "ConfigMap"
                       and doc["metadata"].get("namespace") == controller_namespace
                       and doc["metadata"].get("name") == (ingress.get("controllerConfigMapName") or "ingress-nginx-controller")]
        if len(config_docs) != 1:
            failures.append("ingress-nginx: controller ConfigMap must log only the allowlisted HTTP response status")
        else:
            failures.extend(_check_nginx_controller_data(
                config_docs[0].get("data") or {},
                hsm_edge=(production or edge_custody == "hsm-edge"),
                label="ingress-nginx: controller ConfigMap",
                annotations=(config_docs[0].get("metadata") or {}).get("annotations") or {},
            ))
    if (ingress.get("gatewayApi") or {}).get("enabled"):
        gw_cfg = ingress.get("gatewayApi") or {}
        if production:
            op_routes = [
                doc for doc in documents if doc["kind"] in {"Ingress", "HTTPRoute"}
                and str((doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") or "").startswith("operator-portal")
            ]
            if op_routes:
                failures.append("operator-portal: must not render a public HTTPRoute in production")
        backend_tls_policies = [doc for doc in documents if doc.get("kind") == "BackendTLSPolicy"]
        for name, config in effective_services.items():
            exposure = config.get("ingress") or {}
            if not (config.get("enabled") and exposure.get("exposed")):
                continue
            expected_hosts = _configured_ingress_hosts(exposure)
            expected_backend = helm_suffixed_name(prefix, name)
            routes = [
                doc for doc in documents if doc.get("kind") == "HTTPRoute"
                and (doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == name
            ]
            if len(routes) != 1:
                failures.append(f"{name}: expected exactly one rendered HTTPRoute (got {len(routes)})")
                continue
            route = routes[0]
            route_hosts = (route.get("spec") or {}).get("hostnames") or []
            if set(route_hosts) != set(expected_hosts):
                failures.append(f"{name}: rendered HTTPRoute hostnames {route_hosts!r} != expected {expected_hosts!r}")
            rules = (route.get("spec") or {}).get("rules") or []
            backend_refs = [
                (ref.get("name"), ref.get("port"))
                for rule in rules if isinstance(rule, dict)
                for ref in (rule.get("backendRefs") or []) if isinstance(ref, dict)
            ]
            if not backend_refs or any(ref != (expected_backend, config["port"]) for ref in backend_refs):
                failures.append(
                    f"{name}: rendered HTTPRoute backendRefs {backend_refs!r} must target ({expected_backend!r}, {config['port']})"
                )
            if name == "wallet-provider" and any(p == config.get("internalPort") for _, p in backend_refs):
                failures.append("wallet-provider: public HTTPRoute must never expose internal TLS port 8444")
            route_anns = (route.get("metadata") or {}).get("annotations") or {}
            uses_persistence = any(
                isinstance(rule, dict) and isinstance(rule.get("sessionPersistence"), dict)
                for rule in rules
            )
            if uses_persistence:
                crd_ver = str(route_anns.get("bgow.eudi.bg/gateway-api-crd-version") or "")
                channel = str(route_anns.get("bgow.eudi.bg/gateway-api-channel") or "")
                if not _gateway_api_session_persistence_capability_valid(crd_ver, channel):
                    failures.append(
                        f"{name}: HTTPRoute using sessionPersistence must declare Gateway API >= v1.2 experimental channel capability (got version={crd_ver!r}, channel={channel!r}; standard channel does not install experimental sessionPersistence)"
                    )
            if name == "operator-portal" or name.startswith("operator-portal-"):
                if production:
                    failures.append(f"{name}: must not render a public HTTPRoute in production")
                multi_replica = (config.get("replicaCount") or 1) > 1 or bool((config.get("hpa") or {}).get("enabled"))
                if multi_replica:
                    if not rules or any(
                        not isinstance((rule or {}).get("sessionPersistence"), dict)
                        or (rule.get("sessionPersistence") or {}).get("type") != "Cookie"
                        or not (rule.get("sessionPersistence") or {}).get("sessionName")
                        or not (rule.get("sessionPersistence") or {}).get("absoluteTimeout")
                        for rule in rules
                    ):
                        failures.append(
                            f"{name}: Gateway API HTTPRoute must configure Cookie sessionPersistence on every rule for multi-replica affinity"
                        )
            if exposure.get("backendProtocol") == "HTTPS":
                matching_btp = [
                    pol for pol in backend_tls_policies
                    if (pol.get("metadata") or {}).get("labels", {}).get("app.kubernetes.io/component") == name
                ]
                if len(matching_btp) != 1:
                    failures.append(f"{name}: Gateway API HTTPS backend requires exactly one BackendTLSPolicy (got {len(matching_btp)})")
                else:
                    btp = matching_btp[0]
                    btp_anns = (btp.get("metadata") or {}).get("annotations") or {}
                    btp_crd = str(btp_anns.get("bgow.eudi.bg/gateway-api-crd-version") or gw_cfg.get("crdVersion") or "")
                    btp_chan = str(btp_anns.get("bgow.eudi.bg/gateway-api-channel") or gw_cfg.get("channel") or "")
                    expected_btp_api = _expected_backend_tls_policy_api_version(btp_crd, btp_chan)
                    actual_btp_api = btp.get("apiVersion")
                    if expected_btp_api is None or actual_btp_api != expected_btp_api:
                        failures.append(
                            f"{name}: BackendTLSPolicy apiVersion {actual_btp_api!r} does not match Gateway API {btp_crd!r} {btp_chan!r} (expected {expected_btp_api!r})"
                        )
                    btp_spec = btp.get("spec") or {}
                    target_names = [t.get("name") for t in (btp_spec.get("targetRefs") or []) if isinstance(t, dict)]
                    validation = btp_spec.get("validation") or {}
                    expected_fqdn = f"{expected_backend}.{namespace}.svc.cluster.local"
                    if target_names != [expected_backend] or validation.get("hostname") != expected_fqdn:
                        failures.append(
                            f"{name}: BackendTLSPolicy must target {expected_backend!r} with validation.hostname={expected_fqdn!r}"
                        )
                    if (config.get("env") or {}).get("OPERATOR_TLS_CLIENT_AUTH") == "require":
                        expected_ref = str(gw_cfg.get("backendMtlsClientCertRef") or "")
                        client_ref = str(btp_anns.get("bgow.eudi.bg/gateway-backend-mtls-client-cert-ref") or "")
                        route_client_ref = str(route_anns.get("bgow.eudi.bg/gateway-backend-mtls-client-cert-ref") or "")
                        if (
                            not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?/[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", client_ref)
                            or client_ref != route_client_ref
                            or (expected_ref and client_ref != expected_ref)
                        ):
                            failures.append(
                                f"{name}: Gateway API mTLS backend (OPERATOR_TLS_CLIENT_AUTH=require) must declare Gateway backend client certificate ref issued by OPERATOR_TLS_CLIENT_CA_FILE"
                            )
            if name == "rp-registry":
                route_paths = _httproute_rule_paths(route)
                if not route_paths or any(p not in ALLOWED_RP_REGISTRY_PUBLIC_PATHS for p in route_paths):
                    failures.append(
                        f"rp-registry: rendered HTTPRoute paths {route_paths!r} must expose only {sorted(ALLOWED_RP_REGISTRY_PUBLIC_PATHS)} and exclude /v1/admin/"
                    )
            if name == "wallet-provider":
                route_paths = _httproute_rule_paths(route)
                if not route_paths or any(p not in ALLOWED_WALLET_PROVIDER_PUBLIC_PATHS for p in route_paths):
                    failures.append(
                        f"wallet-provider: rendered HTTPRoute paths {route_paths!r} must expose only {sorted(ALLOWED_WALLET_PROVIDER_PUBLIC_PATHS)} and exclude / and /internal/"
                    )
        # Verify 5-host -> 5-distinct-module-service HTTPRoute routing when operator-portal is enabled.
        op_parent = (values.get("services") or {}).get("operator-portal") or {}
        if op_parent.get("enabled") and (op_parent.get("ingress") or {}).get("exposed"):
            op_rt_map: dict[str, str] = {}
            for mod_key, (_exp_mod, exp_host, _exp_writes) in CANONICAL_OPERATOR_MODULES.items():
                mod_comp = f"operator-portal-{mod_key}"
                for rt in documents:
                    if rt.get("kind") == "HTTPRoute" and (rt["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == mod_comp:
                        if exp_host in ((rt.get("spec") or {}).get("hostnames") or []):
                            for rule in (rt.get("spec") or {}).get("rules") or []:
                                for ref in (rule.get("backendRefs") or []):
                                    if isinstance(ref, dict) and isinstance(ref.get("name"), str):
                                        op_rt_map[exp_host] = ref["name"]
            if set(op_rt_map) != CANONICAL_OPERATOR_AUTHORITIES or len(set(op_rt_map.values())) != 5:
                failures.append(
                    f"operator-portal: all 5 canonical .test hosts must route via HTTPRoute to 5 distinct module Services (got {op_rt_map!r})"
                )
        return failures
    if production:
        op_routes = [
            doc for doc in documents if doc["kind"] in {"Ingress", "HTTPRoute"}
            and str((doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") or "").startswith("operator-portal")
        ]
        if op_routes:
            failures.append("operator-portal: must not render a public Ingress in production")
    for name, config in effective_services.items():
        exposure = config.get("ingress") or {}
        if not (config.get("enabled") and exposure.get("exposed")):
            continue
        ingresses = [doc for doc in documents if doc["kind"] == "Ingress"
                     and (doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == name]
        if len(ingresses) != 1:
            failures.append(f"{name}: expected exactly one rendered Ingress (got {len(ingresses)})")
            continue
        ing = ingresses[0]
        annotations = ing["metadata"].get("annotations") or {}
        expected_hosts = _configured_ingress_hosts(exposure)
        service_name = helm_suffixed_name(prefix, name)
        rendered_rule_backends = [
            (
                rule.get("host"),
                ((p.get("backend") or {}).get("service") or {}).get("name"),
                (((p.get("backend") or {}).get("service") or {}).get("port") or {}).get("number"),
            )
            for rule in (ing.get("spec") or {}).get("rules") or []
            for p in ((rule.get("http") or {}).get("paths") or [])
        ]
        if not rendered_rule_backends or any(
            svc_name != service_name or port_num != config["port"]
            for _, svc_name, port_num in rendered_rule_backends
        ):
            failures.append(
                f"{name}: rendered Ingress backend must route to ({service_name!r}, {config['port']}) (got {rendered_rule_backends!r})"
            )
        if name == "wallet-provider" and any(p == config.get("internalPort") for _, _, p in rendered_rule_backends):
            failures.append("wallet-provider: public Ingress must never expose internal TLS port 8444")
        if production or edge_custody == "hsm-edge":
            if annotations.get("bgow.eudi.bg/edge-tls-custody") != "hsm-edge":
                failures.append(f"{name}: production Ingress must declare bgow.eudi.bg/edge-tls-custody=hsm-edge")
            if annotations.get("bgow.eudi.bg/edge-tls-reject-default-cert") != "true":
                failures.append(f"{name}: HSM-backed edge Ingress must disable default self-signed fallback cert")
            cert_ann = annotations.get("bgow.eudi.bg/edge-tls-cert-path") or ""
            key_ann = annotations.get("bgow.eudi.bg/edge-tls-pkcs11-key-uri") or ""
            min_nginx_ann = str(annotations.get("bgow.eudi.bg/edge-tls-min-nginx-version") or "")
            if (
                annotations.get("bgow.eudi.bg/edge-tls-provider") != "openssl-pkcs11-provider"
                or not cert_ann.startswith("/")
                or not key_ann.startswith("pkcs11:")
                or "type=private" not in key_ann
                or not NGINX_STORE_MIN_VERSION_RE.fullmatch(min_nginx_ann)
            ):
                failures.append(f"{name}: HSM-backed edge Ingress must bind OpenSSL 3 pkcs11-provider cert path, private key URI, and NGINX >= 1.29.0 version")
            if "cert-manager.io/cluster-issuer" in annotations:
                failures.append(f"{name}: HSM-backed edge Ingress must not request an exportable cert-manager Kubernetes TLS Secret")
            tls_entries = (ing.get("spec") or {}).get("tls") or []
            tls_hosts = [h for entry in tls_entries if isinstance(entry, dict) for h in (entry.get("hosts") or [])]
            if not tls_entries or set(tls_hosts) != set(expected_hosts):
                failures.append(f"{name}: HSM-backed edge Ingress must bind explicit spec.tls[].hosts={expected_hosts!r} without omitting spec.tls")
            if any((entry or {}).get("secretName") for entry in tls_entries):
                failures.append(f"{name}: HSM-backed edge Ingress must not mount an exportable Kubernetes spec.tls[].secretName")
        if name == "rp-registry":
            rendered_paths = [
                p.get("path")
                for rule in (ing.get("spec") or {}).get("rules") or []
                for p in ((rule.get("http") or {}).get("paths") or [])
            ]
            if not rendered_paths or any(p not in ALLOWED_RP_REGISTRY_PUBLIC_PATHS for p in rendered_paths):
                failures.append(
                    f"rp-registry: rendered Ingress paths {rendered_paths!r} must expose only {sorted(ALLOWED_RP_REGISTRY_PUBLIC_PATHS)} and exclude /v1/admin/"
                )
        if name == "wallet-provider":
            rendered_paths = [
                p.get("path")
                for rule in (ing.get("spec") or {}).get("rules") or []
                for p in ((rule.get("http") or {}).get("paths") or [])
            ]
            if not rendered_paths or any(p not in ALLOWED_WALLET_PROVIDER_PUBLIC_PATHS for p in rendered_paths):
                failures.append(
                    f"wallet-provider: rendered Ingress paths {rendered_paths!r} must expose only {sorted(ALLOWED_WALLET_PROVIDER_PUBLIC_PATHS)} and exclude / and /internal/"
                )
        if name == "operator-portal" or name.startswith("operator-portal-"):
            multi_replica = (config.get("replicaCount") or 1) > 1 or bool((config.get("hpa") or {}).get("enabled"))
            if multi_replica:
                affinity_expected = {
                    "affinity": "cookie",
                    "affinity-mode": "persistent",
                    "session-cookie-secure": "true",
                    "session-cookie-httponly": "true",
                }
                wrong_aff = [k for k, v in affinity_expected.items() if annotations.get(f"nginx.ingress.kubernetes.io/{k}") != v]
                if annotations.get("nginx.ingress.kubernetes.io/session-cookie-samesite") not in {"Strict", "Lax"}:
                    wrong_aff.append("session-cookie-samesite")
                if not annotations.get("nginx.ingress.kubernetes.io/session-cookie-name"):
                    wrong_aff.append("session-cookie-name")
                if wrong_aff:
                    failures.append(f"{name}: multi-replica Ingress must configure sticky cookie session affinity (incorrect {wrong_aff})")
        if exposure.get("backendProtocol") != "HTTPS" and (config.get("probes") or {}).get("scheme") != "HTTPS":
            continue
        identity_secret = helm_suffixed_name(prefix, f"{name}-ingress-client")
        expected = {
            "backend-protocol": "HTTPS",
            "proxy-ssl-secret": f"{namespace}/{identity_secret}",
            "proxy-ssl-verify": "on",
            "proxy-ssl-name": f"{service_name}.{namespace}.svc.cluster.local",
            "proxy-ssl-server-name": "on",
            "proxy-ssl-protocols": "TLSv1.3",
        }
        wrong = [key for key, value in expected.items() if annotations.get(f"nginx.ingress.kubernetes.io/{key}") != value]
        if wrong or _effective_namespace(ing, namespace) != namespace:
            failures.append(f"{name}: HTTPS Ingress must authenticate its backend and use a scoped client identity (incorrect {wrong})")
    op_parent = (values.get("services") or {}).get("operator-portal") or {}
    if op_parent.get("enabled") and (op_parent.get("ingress") or {}).get("exposed"):
        op_ing_map: dict[str, str] = {}
        for mod_key, (_exp_mod, exp_host, _exp_writes) in CANONICAL_OPERATOR_MODULES.items():
            mod_comp = f"operator-portal-{mod_key}"
            for mod_ing in documents:
                if mod_ing.get("kind") == "Ingress" and (mod_ing["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == mod_comp:
                    for rule in (mod_ing.get("spec") or {}).get("rules") or []:
                        for p in ((rule.get("http") or {}).get("paths") or []):
                            svc_target = ((p.get("backend") or {}).get("service") or {}).get("name")
                            if rule.get("host") == exp_host and isinstance(svc_target, str):
                                op_ing_map[exp_host] = svc_target
        if set(op_ing_map) != CANONICAL_OPERATOR_AUTHORITIES or len(set(op_ing_map.values())) != 5:
            failures.append(
                f"operator-portal: all 5 canonical .test hosts must route to 5 distinct module Services (got {op_ing_map!r})"
            )
    return failures


def _rendered_storage_class_failures(documents: list[dict], values: dict, release: str, namespace: str) -> list[str]:
    g = values.get("global") or {}
    persistence = g.get("persistence") or {}
    config = persistence.get("storageClass") or {}
    failures: list[str] = []
    if config.get("create"):
        name = persistence.get("storageClassName")
        classes = [doc for doc in documents if doc["kind"] == "StorageClass" and doc["metadata"].get("name") == name]
        storage_class = classes[0] if len(classes) == 1 else {}
        metadata = storage_class.get("metadata") or {}
        annotations = metadata.get("annotations") or {}
        parameters = {"type": "gp3", "encrypted": "true"}
        if config.get("kmsKeyId"):
            parameters["kmsKeyId"] = config["kmsKeyId"]
        if (storage_class.get("provisioner") != "ebs.csi.aws.com" or storage_class.get("parameters") != parameters
                or storage_class.get("volumeBindingMode") != "WaitForFirstConsumer"
                or storage_class.get("reclaimPolicy") != "Retain" or storage_class.get("allowVolumeExpansion") is not True
                or annotations.get("meta.helm.sh/release-name") != release
                or annotations.get("meta.helm.sh/release-namespace") != namespace
                or annotations.get("helm.sh/resource-policy") != "keep"
                or (metadata.get("labels") or {}).get("app.kubernetes.io/managed-by") != "Helm"):
            failures.append(f"{name}: encrypted EBS StorageClass must be ready for volume bootstrap and Helm adoption")
        else:
            failures.extend(
                f"{doc['metadata']['name']}: volume claim template must use {name}"
                for doc in documents if doc["kind"] == "StatefulSet"
                for claim in doc["spec"].get("volumeClaimTemplates") or []
                if (claim.get("spec") or {}).get("storageClassName") != name
            )
    archive_cfg = g.get("trustArchiveStorage") or {}
    if archive_cfg.get("create"):
        archive_name = g.get("trustArchiveStorageClass") or ""
        classes = [doc for doc in documents if doc["kind"] == "StorageClass" and doc["metadata"].get("name") == archive_name]
        sc = classes[0] if len(classes) == 1 else {}
        meta = sc.get("metadata") or {}
        anns = meta.get("annotations") or {}
        params = sc.get("parameters") or {}
        if (sc.get("provisioner") != "efs.csi.aws.com"
                or params.get("provisioningMode") != "efs-ap"
                or not re.fullmatch(r"fs-[0-9a-f]{8,17}", str(params.get("fileSystemId") or ""))
                or not _valid_efs_gid_range(params.get("gidRangeStart"), params.get("gidRangeEnd"))
                or "tls" not in (sc.get("mountOptions") or [])
                or sc.get("reclaimPolicy") != "Retain"
                or anns.get("meta.helm.sh/release-name") != release
                or anns.get("meta.helm.sh/release-namespace") != namespace
                or anns.get("helm.sh/resource-policy") != "keep"
                or (meta.get("labels") or {}).get("app.kubernetes.io/managed-by") != "Helm"):
            failures.append(f"{archive_name}: encrypted EFS archive StorageClass must use efs.csi.aws.com with gidRangeEnd > gidRangeStart, TLS in transit, and Helm adoption metadata")
    return failures


def rendered_deployment_failures(
    documents: list[dict], values: dict, *, release: str = HELM_RELEASE, namespace: str = NAMESPACE,
) -> list[str]:
    failures = []
    prefix = helm_fullname_prefix(values, release)
    g = values.get("global") or {}
    production = g.get("environment") == "production"
    netpol = g.get("networkPolicy") or {}
    failures.extend(_rendered_ingress_failures(documents, values, prefix, namespace))
    failures.extend(_rendered_storage_class_failures(documents, values, release, namespace))
    metrics_allowed_ports = {
        port for port in (netpol.get("metricsAllowedPorts") or [])
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    }
    services = [doc for doc in documents if doc["kind"] == "Service"]
    service_names = [doc["metadata"]["name"] for doc in services]
    if (len(service_names) != len(set(service_names))
            or any(not isinstance(name, str) or not re.fullmatch(RFC1035_LABEL, name) for name in service_names)):
        failures.append(f"invalid or colliding Service names: {service_names}")
    for doc in documents:
        meta = doc.get("metadata") or {}
        name = meta.get("name")
        if not isinstance(name, str) or not name:
            failures.append(f"{doc.get('kind')}: metadata.name must be a non-empty string (got {name!r})")
            continue
        metadata_namespace = meta.get("namespace")
        if metadata_namespace is not None and not isinstance(metadata_namespace, str):
            failures.append(f"{name}: metadata.namespace must be a string (got {metadata_namespace!r})")
        for field_name, mapping in (
            ("metadata.labels", meta.get("labels")),
            ("metadata.annotations", meta.get("annotations")),
        ):
            bad = _non_string_map_entries(mapping)
            if bad:
                failures.append(f"{name}: {field_name} must contain only string keys/values (got {bad!r})")
        if doc["kind"] == "Service":
            bad = _non_string_map_entries((doc.get("spec") or {}).get("selector"))
            if bad:
                failures.append(f"{name}: spec.selector must contain only string keys/values (got {bad!r})")
        if doc["kind"] == "StatefulSet":
            component = doc["metadata"]["labels"]["app.kubernetes.io/component"]
            headless = doc["spec"]["serviceName"]
            # Kubernetes 1.33 requires controller-revision-hash (<sts>-<10-char-hash>) <= 63 chars -> len(sts) <= 52.
            # This also preserves exact upgrade compatibility with ec63c49b (52-char cap + <sts>-headless).
            expected_sts = helm_suffixed_name(prefix, component, limit=52)
            expected_headless = helm_headless_service_name(prefix, component)
            if (len(name) > 52 or len(f"{name}-{'0' * 10}") > 63 or len(f"{name}-0") > 63
                    or not re.fullmatch(RFC1035_LABEL, f"{name}-0") or name != expected_sts):
                failures.append(f"{component}: invalid StatefulSet name {name} (must be <= 52 chars for controller-revision-hash and match {expected_sts})")
            if not isinstance(headless, str) or headless != expected_headless or not re.fullmatch(RFC1035_LABEL, headless):
                failures.append(f"{component}: invalid headless Service name {headless} (expected {expected_headless})")
            if not any(service["metadata"]["name"] == headless and service["spec"].get("clusterIP") == "None"
                       and service["metadata"]["labels"]["app.kubernetes.io/component"] == component for service in services):
                failures.append(f"{component}: missing matching headless Service {headless}")
            # Preserve exact ec63c49b StatefulSet metadata.name (data-<sts>-0 PVC), volumeClaimTemplates[].metadata.name,
            # matching container volumeMounts[].name, and immutable spec.serviceName, as well as unhashed names <= 52 chars.
            full = f"{prefix}-{component}"
            if len(full) <= 52:
                if name != full:
                    failures.append(f"{component}: StatefulSet renamed from {full} to {name} (disconnects data-{full}-0 PVC)")
                if headless != f"{full}-headless":
                    failures.append(f"{component}: StatefulSet {name} changed its immutable serviceName to {headless}")
            vct_names = [
                (vct.get("metadata") or {}).get("name")
                for vct in (doc["spec"].get("volumeClaimTemplates") or [])
            ]
            if vct_names != ["data"]:
                failures.append(
                    f"{component}: StatefulSet volumeClaimTemplates names {vct_names!r} changed from baseline ['data'] "
                    f"(disconnects data-{name}-0 PVC)"
                )
            containers = (doc["spec"].get("template") or {}).get("spec", {}).get("containers") or []
            primary = next(
                (ctr for ctr in containers if isinstance(ctr, dict) and ctr.get("name") == component),
                None,
            )
            if primary is None:
                failures.append(
                    f"{component}: StatefulSet missing primary application container {component!r} for baseline PVC mount 'data'"
                )
            else:
                primary_mounts = [m for m in (primary.get("volumeMounts") or []) if isinstance(m, dict)]
                primary_mount_names = [m.get("name") for m in primary_mounts]
                data_mounts = [m for m in primary_mounts if m.get("name") == "data"]
                svc_cfg = (values.get("services") or {}).get(component) or {}
                expected_mount_path = (svc_cfg.get("persistence") or {}).get("mountPath") or f"/var/lib/bgow/{component}"
                if not data_mounts:
                    failures.append(
                        f"{component}: StatefulSet primary container {component!r} volumeMounts {primary_mount_names!r} "
                        f"missing baseline PVC mount 'data'"
                    )
                elif not any(
                    isinstance(m.get("mountPath"), str)
                    and posixpath.normpath(m["mountPath"]) == posixpath.normpath(expected_mount_path)
                    for m in data_mounts
                ):
                    failures.append(
                        f"{component}: StatefulSet primary container {component!r} PVC mount 'data' must mount at "
                        f"{expected_mount_path!r} (got {[m.get('mountPath') for m in data_mounts]!r})"
                    )
                if any(m.get("readOnly") is True or m.get("subPath") or m.get("subPathExpr") for m in data_mounts):
                    failures.append(f"{component}: baseline PVC mount 'data' must be writable and use the full volume (no subPath or subPathExpr)")
        if doc["kind"] in {"Deployment", "StatefulSet"}:
            for field_name, mapping in (
                ("spec.selector.matchLabels", (doc["spec"].get("selector") or {}).get("matchLabels")),
                ("spec.template.metadata.labels", (doc["spec"]["template"].get("metadata") or {}).get("labels")),
                ("spec.template.metadata.annotations", (doc["spec"]["template"].get("metadata") or {}).get("annotations")),
            ):
                bad = _non_string_map_entries(mapping)
                if bad:
                    failures.append(f"{name}: {field_name} must contain only string keys/values (got {bad!r})")
            pod_spec = doc["spec"]["template"]["spec"]
            for init in pod_spec.get("initContainers") or []:
                if init.get("name") == "hsm-client-stage":
                    script = "\n".join(str(arg) for arg in (init.get("args") or []))
                    if re.search(r"\bcp\s+-[^\s]*[ap]", script) or "/staging/." in script or "/. /staging" in script:
                        failures.append(f"{name}: hsm-client-stage must not run cp -a/-p or copy /. onto root-owned /staging")
            for ctr in pod_spec.get("containers") or []:
                for entry in ctr.get("env") or []:
                    if "value" in entry and not isinstance(entry["value"], str):
                        failures.append(f"{name}: env {entry.get('name')} value must be a string (got {entry['value']!r})")
        if doc["kind"] == "NetworkPolicy":
            bad = _non_string_map_entries((doc["spec"].get("podSelector") or {}).get("matchLabels"))
            if bad:
                failures.append(f"{name}: spec.podSelector.matchLabels must contain only string keys/values (got {bad!r})")
            for direction, peer_key in (("ingress", "from"), ("egress", "to")):
                for rule in doc["spec"].get(direction) or []:
                    if direction == "ingress" and not _peers(rule, peer_key):
                        failures.append(f"{name}: ingress rule has no explicit sources")
                    for peer in _invalid_network_policy_peers(rule, peer_key):
                        failures.append(f"{name}: {direction} has invalid NetworkPolicy peer {peer!r}")
            for rule in doc["spec"].get("egress") or []:
                peers = _peers(rule, "to")
                if not peers:
                    failures.append(f"{name}: egress rule has no explicit destinations")
                else:
                    for peer in peers:
                        if "ipBlock" not in peer:
                            continue
                        block = peer["ipBlock"]
                        try:
                            net = ipaddress.IPv4Network(str(block.get("cidr", "")), strict=True)
                        except ValueError:
                            failures.append(f"{name}: invalid egress ipBlock cidr {block.get('cidr')!r}")
                            continue
                        for exc_cidr in block.get("except") or []:
                            try:
                                exc_net = ipaddress.IPv4Network(str(exc_cidr), strict=True)
                            except ValueError:
                                failures.append(f"{name}: invalid egress ipBlock except {exc_cidr!r}")
                                continue
                            if not (exc_net.subnet_of(net) and exc_net != net):
                                failures.append(f"{name}: ipBlock except {exc_cidr} is not a strict subset of {net}")
                    if not netpol.get("externalHttpsCidrs") and permits_external_https(rule):
                        if any("ipBlock" in peer and not is_internal_ip_block(peer.get("ipBlock") or {}) for peer in peers):
                            failures.append(f"{name}: external TCP 443 egress with empty externalHttpsCidrs")

    workloads = rendered_workloads(documents)
    templates = rendered_workload_templates(documents)
    workload_docs = {
        doc["metadata"]["labels"]["app.kubernetes.io/component"]: doc
        for doc in documents if doc["kind"] in {"Deployment", "StatefulSet"}
    }
    workload_kinds = {component: doc["kind"] for component, doc in workload_docs.items()}
    source_pods = {
        name: (_effective_namespace(doc, namespace), (templates[name].get("metadata") or {}).get("labels") or {})
        for name, doc in workload_docs.items()
    }
    workload_vct_names = {
        doc["metadata"]["labels"]["app.kubernetes.io/component"]: {
            (vct.get("metadata") or {}).get("name")
            for vct in ((doc.get("spec") or {}).get("volumeClaimTemplates") or [])
            if isinstance(vct, dict) and (vct.get("metadata") or {}).get("name")
        }
        for doc in documents if doc["kind"] == "StatefulSet"
    }
    netpol_docs = [doc for doc in documents if doc.get("kind") == "NetworkPolicy"]
    pod_workloads = [doc for doc in documents if doc["kind"] in {
        "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob", "Pod",
    }]
    effective_services = _effective_services(values)
    enabled_workload_ids = {
        id(workload) for component, workload in workload_docs.items()
        if (effective_services.get(component) or {}).get("enabled")
    }
    for policy in netpol_docs:
        spec = policy["spec"]
        policy_namespace = _effective_namespace(policy, namespace)
        if policy_namespace != namespace:
            failures.append(f"{policy['metadata']['name']}: NetworkPolicy in unexpected namespace {policy_namespace!r}")
            continue
        if not (spec.get("ingress") or spec.get("egress")):
            continue
        selected = [workload for workload in pod_workloads if _rendered_policy_selects(policy, workload, namespace)]
        if (_is_empty_selector(spec.get("podSelector"))
                or len(selected) != 1 or id(selected[0]) not in enabled_workload_ids):
            failures.append(
                f"{policy['metadata']['name']}: allow NetworkPolicy must select exactly one enabled workload "
                f"(selected {[doc['metadata']['name'] for doc in selected]!r})"
            )
    if production:
        if netpol.get("enabled") is not True:
            failures.append("global.networkPolicy.enabled must be true in production")
        if netpol.get("defaultDenyAll") is not True:
            failures.append("global.networkPolicy.defaultDenyAll must be true in production")
        workload_namespaces = {namespace} | {
            _effective_namespace(doc, namespace)
            for name, doc in workload_docs.items() if (effective_services.get(name) or {}).get("enabled")
        }
        default_deny_namespaces = {
            _effective_namespace(doc, namespace)
            for doc in netpol_docs
            if isinstance(doc.get("spec"), dict)
            and doc["spec"].get("podSelector") == {}
            and set(doc["spec"].get("policyTypes") or []) == {"Ingress", "Egress"}
            and not doc["spec"].get("ingress")
            and not doc["spec"].get("egress")
        }
        if workload_namespaces - default_deny_namespaces:
            failures.append("production manifests must include a namespace-wide default-deny NetworkPolicy (Ingress + Egress)")
    hsm = g.get("hsm") or {}
    if hsm.get("provider") == "cloudhsm":
        expected_sg = (hsm.get("witness") or {}).get("podSecurityGroupId") or ""
        witness_sts = workload_docs.get("witness-service")
        sgp_components: set[str] = set()
        for sgp in documents:
            if sgp.get("kind") != "SecurityGroupPolicy":
                continue
            if witness_sts is not None and _rendered_policy_selects(sgp, witness_sts, namespace):
                failures.append(
                    "witness-service: SecurityGroupPolicy must target ops-keys-witness-* brokers, not the witness-service application pod"
                )
            if expected_sg:
                sg_ids = ((sgp.get("spec") or {}).get("securityGroups") or {}).get("groupIds")
                comp = (((sgp.get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {}).get("app.kubernetes.io/component")
                if sg_ids != [expected_sg] or comp not in HSM_WITNESS_BROKER_SERVICES:
                    failures.append(
                        f"ops-keys-witness: CloudHSM SecurityGroupPolicy must bind witness pod SG strictly to {sorted(HSM_WITNESS_BROKER_SERVICES)} (got comp={comp!r})"
                    )
                else:
                    sgp_components.add(comp)
        if expected_sg and sgp_components != set(HSM_WITNESS_BROKER_SERVICES):
            failures.append(
                f"ops-keys-witness: CloudHSM must render SecurityGroupPolicy for all 3 witness brokers {sorted(HSM_WITNESS_BROKER_SERVICES)} (got {sorted(sgp_components)})"
            )
    if production:
        for comp in workload_docs:
            if comp == "operator-portal" or comp.startswith("operator-portal-"):
                failures.append(f"{comp}: must not render a workload in production")
    service_accounts_by_comp = {
        (doc.get("metadata") or {}).get("labels", {}).get("app.kubernetes.io/component"): doc
        for doc in documents if doc.get("kind") == "ServiceAccount"
    }
    configmaps_by_comp = {
        (doc.get("metadata") or {}).get("labels", {}).get("app.kubernetes.io/component"): doc
        for doc in documents if doc.get("kind") == "ConfigMap"
    }
    for name, config in effective_services.items():
        if "statefulSet" in config and type(config["statefulSet"]) is not bool:
            failures.append(f"{name}: statefulSet must be a boolean (got {config['statefulSet']!r})")
        if not config.get("enabled"):
            continue
        if production:
            workload = workload_docs.get(name)
            component_key = "app.kubernetes.io/component"
            workload_policies = [
                doc for doc in netpol_docs
                if ((doc.get("metadata") or {}).get("labels") or {}).get(component_key) == name
            ]
            has_workload_netpol = workload is not None and workload_policies and all(
                _rendered_workload_network_policy_matches(doc, workload, name, namespace, pod_workloads)
                for doc in workload_policies
            )
            if not has_workload_netpol:
                failures.append(f"{name}: production manifests must include a workload NetworkPolicy with Ingress and Egress policyTypes that selects only its workload by component")
        if name not in workloads:
            failures.append(f"{name}: missing workload")
            continue
        is_stateful_set = config.get("statefulSet") is True
        if production and name in PRODUCTION_STATEFUL_ARCHIVE_SERVICES:
            if not is_stateful_set:
                failures.append(f"{name}: stateful archive service requires statefulSet=true in production")
            if workload_kinds.get(name) != "StatefulSet":
                failures.append(
                    f"{name}: production stateful archive service rendered as {workload_kinds.get(name)!r} instead of 'StatefulSet'"
                )
            pod_spec = workloads[name]
            pod_volumes = {
                vol["name"]: vol
                for vol in (pod_spec.get("volumes") or [])
                if isinstance(vol, dict) and vol.get("name")
            }
            vct_name_set = workload_vct_names.get(name, set())
            primary_ctr = next(
                (ctr for ctr in (pod_spec.get("containers") or []) if isinstance(ctr, dict) and ctr.get("name") == name),
                None,
            )
            configured_mount = (config.get("persistence") or {}).get("mountPath")
            primary_mounts = [m for m in ((primary_ctr or {}).get("volumeMounts") or []) if isinstance(m, dict)]
            data_mount_paths = [
                m["mountPath"]
                for m in primary_mounts
                if m.get("name") == "data" and isinstance(m.get("mountPath"), str)
            ]
            effective_mount = data_mount_paths[0] if data_mount_paths else (
                configured_mount if isinstance(configured_mount, str) else f"/var/lib/bgow/{name}"
            )
            mount_has_dollar = isinstance(effective_mount, str) and _has_k8s_env_expansion(effective_mount)
            mount_valid = (
                isinstance(effective_mount, str)
                and effective_mount.startswith("/")
                and not mount_has_dollar
                and _normalize_posix_path(effective_mount) != "/"
                and not _paths_overlap(effective_mount, "/tmp")
            )
            if not isinstance(effective_mount, str) or not effective_mount.startswith("/"):
                failures.append(f"{name}: persistence.mountPath ({effective_mount!r}) must be an absolute path")
            elif mount_has_dollar:
                failures.append(
                    f"{name}: persistence.mountPath ({effective_mount!r}) must be a literal path without Kubernetes variable expansion syntax"
                )
            elif not mount_valid:
                failures.append(f"{name}: persistence.mountPath ({effective_mount!r}) must not be root or under /tmp")
            archive_paths: set[str] = set()
            if isinstance(effective_mount, str) and effective_mount:
                archive_paths.add(effective_mount)
            if isinstance(configured_mount, str) and configured_mount:
                archive_paths.add(configured_mount)
            if primary_ctr is not None:
                primary_env = [e for e in (primary_ctr.get("env") or []) if isinstance(e, dict)]
                normalized_persistent: dict[str, str] = {}
                for req_env in PERSISTENT_PATH_ENVS.get(name, ()):
                    matching = [e for e in primary_env if e.get("name") == req_env]
                    if not matching:
                        failures.append(
                            f"{name}: must set persistent path env {req_env} inside persistence.mountPath {effective_mount!r}"
                        )
                        continue
                    for entry in matching:
                        val = entry.get("value")
                        if not isinstance(val, str) or not val.startswith("/"):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be an absolute path inside persistence.mountPath {effective_mount!r}"
                            )
                            continue
                        if _has_k8s_env_expansion(val):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be a literal path without Kubernetes variable expansion syntax"
                            )
                            continue
                        archive_paths.add(val)
                        if _paths_overlap(val, "/tmp"):
                            failures.append(f"{name}: persistent path env {req_env} ({val!r}) must not point to /tmp")
                        elif name == "rp-registry" and mount_valid and not _path_is_strict_descendant(val, effective_mount):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be contained within persistence.mountPath {effective_mount!r} (strictly inside, not equal to mount root)"
                            )
                        elif name != "rp-registry" and mount_valid and not _path_is_contained(val, effective_mount):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be contained within persistence.mountPath {effective_mount!r}"
                            )
                        if (
                            isinstance(configured_mount, str)
                            and configured_mount.startswith("/")
                            and not _has_k8s_env_expansion(configured_mount)
                            and _normalize_posix_path(configured_mount) != "/"
                            and not _paths_overlap(configured_mount, "/tmp")
                            and (
                                (name == "rp-registry" and not _path_is_strict_descendant(val, configured_mount))
                                or (name != "rp-registry" and not _path_is_contained(val, configured_mount))
                            )
                            and _normalize_posix_path(configured_mount) != _normalize_posix_path(effective_mount)
                        ):
                            failures.append(
                                f"{name}: persistent path env {req_env} ({val!r}) must be contained within persistence.mountPath {configured_mount!r}"
                            )
                        if name == "rp-registry":
                            norm_val = _normalize_posix_path(val)
                            prev_env = normalized_persistent.get(norm_val)
                            if prev_env is not None and prev_env != req_env:
                                failures.append(
                                    f"{name}: persistent path envs {prev_env} and {req_env} must be distinct (both resolve to {norm_val!r})"
                                )
                            normalized_persistent[norm_val] = req_env
                if name == "rp-registry" and mount_valid:
                    companions, companion_failures = _rp_registry_companion_paths(normalized_persistent, effective_mount)
                    archive_paths.update(companions)
                    failures.extend(companion_failures)
                for mount in primary_mounts:
                    vol_name = mount.get("name")
                    mount_path = mount.get("mountPath")
                    is_own_pvc = (
                        workload_kinds.get(name) == "StatefulSet"
                        and vol_name == "data"
                        and "data" in vct_name_set
                        and vol_name not in pod_volumes
                    )
                    if not is_own_pvc and isinstance(mount_path, str):
                        if any(_paths_overlap(mount_path, archive_path) for archive_path in archive_paths):
                            vol_spec = pod_volumes.get(vol_name) or {}
                            if "emptyDir" in vol_spec:
                                vol_kind = "emptyDir"
                            elif "secret" in vol_spec:
                                vol_kind = "secret"
                            elif "configMap" in vol_spec:
                                vol_kind = "configMap"
                            else:
                                vol_kind = next((k for k in vol_spec if k != "name"), "non-PVC")
                            failures.append(
                                f"{name}: production stateful archive service mounts non-PVC {vol_kind} volume {vol_name!r} at {mount_path!r} shadowing persistent path"
                            )
        port = config["port"]
        if not (isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535):
            failures.append(f"{name}: port must be an integer in 1..65535 (got {port!r})")
        containers_list = workloads[name].get("containers") or []
        container = next(
            (ctr for ctr in containers_list if isinstance(ctr, dict) and ctr.get("name") == name),
            containers_list[0],
        )
        selected_policies = [policy for policy in netpol_docs if _rendered_policy_selects(policy, workload_docs[name], namespace)]
        if netpol.get("enabled"):
            failures.extend(_declared_ingress_failures(
                config, values, name, release, source_pods[name][0], selected_policies, container, source_pods,
            ))
        if name not in HSM_BROKER_SERVICES and _pod_has_hsm_references(workloads[name]):
            failures.append(f"{name}: rendered application pod must have no direct HSM client, credentials or PIN mounts")
        if name == "trust-publication":
            failures.extend(_trust_reader_rendered_failures(
                workloads[name], container, selected_policies, netpol, documents=documents, values=values,
            ))
        if name == "rp-registry":
            rp_req = set(config.get("requiredEnv") or [])
            if {"BGOW_RPREG_MAKER_SUBJECT", "BGOW_RPREG_CHECKER_SUBJECT"} & rp_req:
                prof_vals = [entry.get("value") for entry in container.get("env") or [] if entry.get("name") == "BGOW_RPREG_PROFILE_ID"]
                if prof_vals != ["synthetic-full-v1"]:
                    failures.append(f"rp-registry: rendered pod must set BGOW_RPREG_PROFILE_ID=synthetic-full-v1 (got {prof_vals!r})")
        if name == "operator-portal" or name.startswith("operator-portal-"):
            if production:
                failures.append(f"{name}: must not render a workload in production")
            exposure = config.get("ingress") or {}
            host = exposure.get("host")
            expected_hosts = _configured_ingress_hosts(exposure)
            mod_key = name.removeprefix("operator-portal-") if name.startswith("operator-portal-") else None
            if (g.get("ingress") or {}).get("enabled") and exposure.get("exposed"):
                routes = [doc for doc in documents if doc["kind"] in {"Ingress", "HTTPRoute"}
                          and (doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == name]
                hosts = [route_host for route in routes for route_host in (
                    [rule.get("host") for rule in route["spec"].get("rules") or []] if route["kind"] == "Ingress"
                    else route["spec"].get("hostnames") or []
                )]
                if mod_key in CANONICAL_OPERATOR_MODULES:
                    exp_mod, exp_host, exp_writes = CANONICAL_OPERATOR_MODULES[mod_key]
                    if hosts != [exp_host]:
                        failures.append(f"{name}: rendered route must advertise canonical module host {exp_host!r} (got {hosts!r})")
                elif set(hosts) != CANONICAL_OPERATOR_AUTHORITIES or hosts != expected_hosts:
                    failures.append("operator-portal: rendered route must advertise the exact 5 canonical SYNTHETIC_FULL_V1 HTTPS hosts")
            origins = [entry.get("value") for entry in container.get("env") or [] if entry.get("name") == "OPERATOR_ORIGIN"]
            if not host or origins != [f"https://{host}"] or host not in CANONICAL_OPERATOR_AUTHORITIES:
                failures.append(f"{name}: rendered OPERATOR_ORIGIN must match the isolated synthetic .test HTTPS ingress host")
            env_map = {entry.get("name"): entry.get("value") for entry in container.get("env") or [] if isinstance(entry, dict)}
            if mod_key in CANONICAL_OPERATOR_MODULES:
                exp_mod, exp_host, exp_writes = CANONICAL_OPERATOR_MODULES[mod_key]
                if env_map.get("OPERATOR_MODULE") != exp_mod:
                    failures.append(f"{name}: rendered OPERATOR_MODULE must be {exp_mod!r} (got {env_map.get('OPERATOR_MODULE')!r})")
                if env_map.get("OPERATOR_ORIGIN") != f"https://{exp_host}":
                    failures.append(f"{name}: rendered OPERATOR_ORIGIN must match the isolated synthetic .test HTTPS ingress host https://{exp_host}")
                if env_map.get("OPERATOR_BACKEND_WRITES") != exp_writes:
                    failures.append(f"{name}: rendered OPERATOR_BACKEND_WRITES must be {exp_writes!r}")
            if (
                env_map.get("OPERATOR_TLS_CERT_FILE") != "/etc/bgow/tls/tls.crt"
                or env_map.get("OPERATOR_TLS_KEY_FILE") != "/etc/bgow/tls/tls.key"
                or env_map.get("OPERATOR_TLS_CLIENT_CA_FILE") != "/etc/bgow/tls/ca.crt"
                or env_map.get("OPERATOR_TLS_CLIENT_AUTH") != "require"
            ):
                failures.append(f"{name}: rendered container must wire PEM server cert/key + client CA mTLS env vars")
            for probe_key in ("livenessProbe", "readinessProbe", "startupProbe"):
                if "tcpSocket" not in (container.get(probe_key) or {}):
                    failures.append(f"{name}: rendered {probe_key} must use tcpSocket when mTLS client authentication is required")
            rendered_args = container.get("args") or []
            if not (isinstance(rendered_args, list) and "--serve-static=true" in rendered_args and "--tls=true" in rendered_args):
                failures.append(f"{name}: rendered container args must include --serve-static=true and --tls=true")
            rules = [rule for policy in selected_policies if "Egress" in policy_types(policy.get("spec") or {})
                     for rule in policy["spec"].get("egress") or []]
            if not _has_operator_keycloak_egress(rules):
                failures.append(f"{name}: rendered NetworkPolicy needs Keycloak HTTPS egress on TCP 8443")
            if not _has_operator_backend_egress(rules):
                failures.append(f"{name}: rendered NetworkPolicy needs operator backend HTTPS egress on TCP 8444")
        if name == "wallet-provider":
            wp_env_map = {entry.get("name"): entry.get("value") for entry in container.get("env") or [] if isinstance(entry, dict)}
            internal_port = config.get("internalPort")
            if internal_port != 8444:
                failures.append("wallet-provider: internalPort must be 8444")
            internal_ctr_ports = [entry["containerPort"] for entry in (container.get("ports") or []) if entry.get("name") == "internal-https"]
            internal_svc_ports = [
                [(entry["port"], entry["targetPort"]) for entry in service["spec"]["ports"] if entry["name"] == "internal-https"]
                for service in services if service["metadata"]["labels"]["app.kubernetes.io/component"] == name and service["spec"].get("clusterIP") != "None"
            ]
            if internal_ctr_ports != [8444] or internal_svc_ports != [[(8444, "internal-https")]]:
                failures.append("wallet-provider: container and Service must expose internal-https port 8444")
            if (
                wp_env_map.get("BGOW_WP_INTERNAL_PORT") != "8444"
                or wp_env_map.get("BGOW_WP_INTERNAL_TLS_ENABLED") != "true"
                or wp_env_map.get("BGOW_WP_INTERNAL_TLS_CERT_FILE") != "/etc/bgow/tls/tls.crt"
                or wp_env_map.get("BGOW_WP_INTERNAL_TLS_KEY_FILE") != "/etc/bgow/tls/tls.key"
                or wp_env_map.get("BGOW_WP_INTERNAL_TLS_CLIENT_CA_FILE") != "/etc/bgow/tls/ca.crt"
            ):
                failures.append("wallet-provider: rendered pod must wire internal TLS 1.3 + mTLS env vars on port 8444")
        if name in {"pid-provider", "attestation-provider"}:
            issuer_env_map = {entry.get("name"): entry.get("value") for entry in container.get("env") or [] if isinstance(entry, dict)}
            wp_url = issuer_env_map.get("BGOW_WP_INTERNAL_BASE_URL") or ""
            expected_wp_svc = helm_suffixed_name(prefix, "wallet-provider")
            if wp_url != f"https://{expected_wp_svc}:8444":
                failures.append(f"{name}: rendered BGOW_WP_INTERNAL_BASE_URL must be https://{expected_wp_svc}:8444 (got {wp_url!r})")
            if (
                issuer_env_map.get("BGOW_INTERNAL_TLS_CA_FILE") != "/etc/bgow/internal-tls-client/ca.crt"
                or issuer_env_map.get("BGOW_INTERNAL_TLS_CERT_FILE") != "/etc/bgow/internal-tls-client/tls.crt"
                or issuer_env_map.get("BGOW_INTERNAL_TLS_KEY_FILE") != "/etc/bgow/internal-tls-client/tls.key"
            ):
                failures.append(f"{name}: rendered pod must wire internal TLS client cert/key/CA env vars")
            if netpol.get("enabled"):
                egress_rules = [
                    rule for policy in selected_policies if "Egress" in policy_types(policy.get("spec") or {})
                    for rule in policy["spec"].get("egress") or []
                ]
                has_wp_8444_egress = any(
                    permits_tcp_port(rule, 8444)
                    and any(
                        isinstance(peer, dict)
                        and (peer.get("podSelector") or {}).get("matchLabels", {}).get("app.kubernetes.io/component") == "wallet-provider"
                        for peer in _peers(rule, "to")
                    )
                    for rule in egress_rules
                )
                if not has_wp_8444_egress:
                    failures.append(f"{name}: rendered NetworkPolicy must permit egress to wallet-provider on TCP 8444")
        if name in HSM_WITNESS_BROKER_SERVICES:
            expected_domain = WITNESS_DOMAIN_BY_BROKER[name]
            wb_env_map = {entry.get("name"): entry.get("value") for entry in container.get("env") or [] if isinstance(entry, dict)}
            if wb_env_map.get("BGOW_BROKER_DOMAIN") != expected_domain or expected_domain not in CATALOGUE_WITNESS_DOMAINS:
                failures.append(
                    f"{name}: rendered BGOW_BROKER_DOMAIN must be {expected_domain!r} matching infra/key-management/catalogue.json (got {wb_env_map.get('BGOW_BROKER_DOMAIN')!r})"
                )
            hsm_provider = (g.get("hsm") or {}).get("provider") or "cloudhsm"
            expected_eddsa_mech = "CKM_CLOUDHSM_EDDSA" if hsm_provider == "cloudhsm" else "CKM_EDDSA"
            if wb_env_map.get("BGOW_HSM_EDDSA_MECHANISM") != expected_eddsa_mech:
                failures.append(
                    f"{name}: rendered BGOW_HSM_EDDSA_MECHANISM must be {expected_eddsa_mech!r} for provider={hsm_provider!r} (got {wb_env_map.get('BGOW_HSM_EDDSA_MECHANISM')!r})"
                )
            expected_sa_name = helm_suffixed_name(prefix, name)
            if workloads[name].get("serviceAccountName") != expected_sa_name:
                failures.append(f"{name}: rendered serviceAccountName must be {expected_sa_name!r}")
            sa_doc = service_accounts_by_comp.get(name)
            trust_domain = (g.get("spire") or {}).get("trustDomain") or ""
            expected_spiffe = f"spiffe://{trust_domain}/ns/{namespace}/sa/{expected_sa_name}"
            if (g.get("spire") or {}).get("enabled") and (
                sa_doc is None or ((sa_doc.get("metadata") or {}).get("annotations") or {}).get("spiffe.io/spiffe-id") != expected_spiffe
            ):
                failures.append(f"{name}: rendered ServiceAccount SPIFFE ID must match {expected_spiffe!r}")
            expected_pin_secret = helm_suffixed_name(prefix, f"{name}-hsm-pin")
            pin_vol = next(
                (v for v in (workloads[name].get("volumes") or []) if isinstance(v, dict) and v.get("name") == "hsm-pin"),
                None,
            )
            if not pin_vol or (pin_vol.get("secret") or {}).get("secretName") != expected_pin_secret:
                failures.append(f"{name}: rendered HSM PIN volume must bind dedicated secret {expected_pin_secret!r}")
            cm_doc = configmaps_by_comp.get(name)
            cm_data = (cm_doc or {}).get("data") or {}
            cm_anns = ((cm_doc or {}).get("metadata") or {}).get("annotations") or {}
            expected_slot_cfg = f"pkcs11-{expected_domain}.cfg"
            slot_cfg_text = str(cm_data.get(expected_slot_cfg, ""))
            if expected_slot_cfg not in cm_data or expected_eddsa_mech not in slot_cfg_text:
                failures.append(f"{name}: rendered PKCS#11 ConfigMap must contain {expected_slot_cfg} with {expected_eddsa_mech}")
            if hsm_provider == "cloudhsm" and re.search(r"\bCKM_EDDSA\b", slot_cfg_text):
                failures.append(f"{name}: CloudHSM witness PKCS#11 ConfigMap must use CKM_CLOUDHSM_EDDSA and reject standard CKM_EDDSA")
            if cm_anns.get("bgow.eudi.bg/hsm-cluster-mode") != "NON_FIPS":
                failures.append(f"{name}: rendered witness PKCS#11 ConfigMap must declare NON_FIPS cluster mode for Ed25519")
            if cm_anns.get("bgow.eudi.bg/hsm-eddsa-mechanism") != expected_eddsa_mech:
                failures.append(f"{name}: rendered witness PKCS#11 ConfigMap must annotate bgow.eudi.bg/hsm-eddsa-mechanism={expected_eddsa_mech}")
        if name == "witness-service" and netpol.get("enabled") and any(
            wb in (values.get("services") or {}) for wb in HSM_WITNESS_BROKER_SERVICES
        ):
            wit_egress_rules = [
                rule for policy in selected_policies if "Egress" in policy_types(policy.get("spec") or {})
                for rule in policy["spec"].get("egress") or []
            ]
            for wb in sorted(HSM_WITNESS_BROKER_SERVICES):
                has_wb_egress = any(
                    permits_tcp_port(rule, 8443)
                    and any(
                        isinstance(peer, dict)
                        and (peer.get("podSelector") or {}).get("matchLabels", {}).get("app.kubernetes.io/component") == wb
                        for peer in _peers(rule, "to")
                    )
                    for rule in wit_egress_rules
                )
                if not has_wb_egress:
                    failures.append(f"witness-service: rendered NetworkPolicy must permit egress to {wb} on TCP 8443")
        container_ports = [entry["containerPort"] for entry in (container.get("ports") or []) if entry.get("name") == "http"]
        service_ports = [
            [(entry["port"], entry["targetPort"]) for entry in service["spec"]["ports"] if entry["name"] == "http"]
            for service in services if service["metadata"]["labels"]["app.kubernetes.io/component"] == name
        ]
        if container_ports != [port] or len(service_ports) != (2 if is_stateful_set else 1) or any(
            entries != [(port, "http")] for entries in service_ports
        ):
            failures.append(f"{name}: container and Services must use listener port {port}")
        metrics_port = config.get("metricsPort")
        annotations = (templates[name].get("metadata") or {}).get("annotations") or {}
        container_metrics = [entry["containerPort"] for entry in (container.get("ports") or []) if entry.get("name") == "metrics"]
        cluster_services = [
            service for service in services
            if service["metadata"]["labels"]["app.kubernetes.io/component"] == name and service["spec"].get("clusterIP") != "None"
        ]
        service_metrics = [
            [(entry["port"], entry["targetPort"]) for entry in service["spec"]["ports"] if entry["name"] == "metrics"]
            for service in cluster_services
        ]
        if metrics_port is None:
            if (container_metrics or any(service_metrics)
                    or annotations.get("prometheus.io/scrape") == "true"
                    or "prometheus.io/port" in annotations or "prometheus.io/path" in annotations):
                failures.append(f"{name}: metricsPort is unset so pod and Service must not advertise Prometheus /metrics")
        else:
            if not (isinstance(metrics_port, int) and not isinstance(metrics_port, bool) and 1 <= metrics_port <= 65535):
                failures.append(f"{name}: metricsPort must be an integer in 1..65535 (got {metrics_port!r})")
            else:
                if netpol.get("enabled") and metrics_port not in metrics_allowed_ports:
                    failures.append(
                        f"{name}: metricsPort {metrics_port} is not in global.networkPolicy.metricsAllowedPorts"
                    )
                if (container_metrics != [metrics_port]
                        or any(entries != [(metrics_port, "metrics")] for entries in service_metrics)
                        or annotations.get("prometheus.io/scrape") != "true"
                        or annotations.get("prometheus.io/port") != str(metrics_port)):
                    failures.append(f"{name}: container, Service, and Prometheus annotations must match metricsPort {metrics_port}")
        for probe_name in ("startupProbe", "readinessProbe", "livenessProbe"):
            probe = container.get(probe_name) or {}
            if (probe.get("httpGet") or probe.get("tcpSocket") or {}).get("port") != "http":
                failures.append(f"{name}: {probe_name} must target the http listener")
        listener = LISTENER_ENV.get(name)
        if listener:
            actual = [entry.get("value") for entry in container.get("env") or [] if entry["name"] == listener]
            if len(actual) != 1 or not is_valid_listener_env(listener, actual[0], port):
                expected = f"0.0.0.0:{port}, :{port}, or [::]:{port}" if listener.endswith("_LISTEN") else str(port)
                failures.append(f"{name}: {listener} must be {expected}, rendered {actual}")
        elif FIXED_LISTENER_PORTS.get(name) != port:
            failures.append(f"{name}: port {port} has no matching runtime listener")
    return failures


def rendered_upstream_failures(documents: list[dict], values: dict) -> list[str]:
    targets = {
        doc["metadata"]["labels"]["app.kubernetes.io/component"]: (
            doc["metadata"]["name"],
            {port["name"]: port["port"] for port in doc["spec"]["ports"]},
        )
        for doc in documents if doc["kind"] == "Service" and doc["spec"].get("clusterIP") != "None"
    }
    eff_services = _effective_services(values)
    failures = []
    for service, pod in rendered_workloads(documents).items():
        env = pod["containers"][0].get("env", [])
        svc_cfg = eff_services.get(service) or {}
        for name, value in (svc_cfg.get("env") or {}).items():
            upstream = HTTP_UPSTREAM.match(str(value).strip())
            reference = HELM_SERVICE_REFERENCE.search(upstream[1]) if upstream else None
            if not reference:
                continue
            target = reference[2]
            expected = targets.get(target)
            port_key = "internal-https" if ".internalPort" in str(value) else "http"
            expected_port = expected[1].get(port_key) if expected is not None else None
            resolved = [entry.get("value", "") for entry in env if entry["name"] == name]
            authorities = [match[1] for url in resolved if (match := HTTP_UPSTREAM.match(url.strip()))]
            if expected is None or expected_port is None or len(resolved) != 1 or authorities != [f"{expected[0]}:{expected_port}"]:
                failures.append(f"{service} {name} has upstream {resolved!r}, expected the rendered Service {target}: {(expected[0], expected_port) if expected else None}")
    return failures


def rendered_generated_secrets(pod: dict, service: dict) -> dict[str, str]:
    volume_purposes = {"tls": "tls", "hsm-mtls-client": "hsm-mtls", "hsm-pin": "hsm-pin"}
    volume_purposes.update({f"secret-{mount['name']}": mount["name"] for mount in service.get("secretMounts", [])
                            if 'include "bg-open-wallet.resourceName"' in mount["secretName"]})
    secrets = {volume_purposes[volume["name"]]: volume["secret"]["secretName"] for volume in pod.get("volumes", [])
               if volume["name"] in volume_purposes}
    container = pod["containers"][0]
    if service.get("requiredEnv"):
        secrets["env"] = container["envFrom"][0]["secretRef"]["name"]
    if service.get("databaseAccess"):
        db = service["database"]
        refs = {entry["name"]: entry["valueFrom"]["secretKeyRef"]["name"] for entry in container["env"]
                if entry["name"] in {db["userEnv"], db["passwordEnv"]}}
        if refs.keys() != {db["userEnv"], db["passwordEnv"]} or len(set(refs.values())) != 1:
            raise ValueError("the database user and password must reference the same credentials Secret")
        secrets["pg-cred"] = refs[db["userEnv"]]
    return secrets


HELM_ACTION = re.compile(r'\{\{-?\s*((?:"(?:\\.|[^"\\])*"|`[^`]*`|(?!-?\}\}).)*?)\s*-?\}\}', re.DOTALL)
HELM_COMMENT = re.compile(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", re.DOTALL)


def helm_block(source: str, header: str, *, containing: str = "") -> str:
    """Return one uniquely identified Go-template block up to its matching end."""
    actions = list(HELM_ACTION.finditer(source))
    openings = [index for index, match in enumerate(actions) if match[1] == header]
    bodies = []
    for index in openings:
        depth = 1
        for action in actions[index + 1:]:
            command = action[1].split(maxsplit=1)[0]
            if command in {"define", "block", "if", "range", "with"}:
                depth += 1
            elif command == "end":
                depth -= 1
                if depth == 0:
                    body = source[actions[index].start():action.end()]
                    if containing in body:
                        bodies.append(body)
                    break
    return bodies[0] if len(bodies) == 1 else ""


def _helm_root_values_scope_failures(templates: dict[str, str]) -> list[str]:
    failures = []
    for name, source in templates.items():
        scopes: list[str] = []
        for match in HELM_ACTION.finditer(source):
            action = re.sub(r'"(?:\\.|[^"\\])*"|`[^`]*`', '""', match[1])
            command = action.split(maxsplit=1)[0]
            if command == "end":
                scopes.pop()
                continue
            if command == "else" and scopes:
                # The else branch runs with the enclosing dot. An else-if only
                # changes the condition, while an else-with sets dot again.
                scopes[-1] = "else"
            if {"range", "with"} & set(scopes) and re.search(r"(?<![\w.$])\.(?:root\.)?Values\b", action):
                failures.append(f"Helm source: {name} uses root .Values in a range/with body: {match[1]}")
            if command in {"define", "block", "if", "range", "with"}:
                scopes.append(command)
            if command == "else" and action.split()[1:2] == ["with"]:
                scopes[-1] = "with"
    return failures


def helm_template_source_failures(templates: dict[str, str]) -> list[str]:
    """Verify that the security-sensitive template branches actually implement the values guards."""
    source = {name: HELM_COMMENT.sub("", text) for name, text in templates.items()}
    helpers = source["_helpers.tpl"]
    pod = source["_podtemplate.tpl"]
    witness = source["witness-security-group-policy.yaml"]
    network = source["networkpolicy.yaml"]
    hsm_cm = source.get("hsm-configmap.yaml", "")
    https_ingress = helm_block(source.get("ingress.yaml", ""), 'if eq ($svc.ingress.backendProtocol | default "HTTP") "HTTPS"')
    global_guard = helm_block(helpers, 'define "bg-open-wallet.validateGlobal"')
    service_loop = helm_block(global_guard, "range $name, $svc := .Values.services")
    exposed = helm_block(service_loop, "if and $svc.ingress $svc.ingress.exposed")
    proxy_guard = helm_block(exposed, 'if and (not $proxyExempt) (not (regexMatch "^[A-Za-z_][A-Za-z0-9_]*$" $proxyEnv))')
    proxy_exemption = helm_block(exposed, 'if and $proxyExempt (or $proxyEnv (not (has $name (list ' +
                                 " ".join(f'"{name}"' for name in PROXY_EXEMPT_SERVICES) + "))))")
    proxy_cidrs_guard = helm_block(service_loop, "if and $proxyEnv $ingressEnabled $svc.ingress $svc.ingress.exposed (not $proxyCidrs)")
    environment = helm_block(helpers, 'define "bg-open-wallet.environment"')
    environment_guard = 'if not (and (kindIs "string" .) (has . (list ' + " ".join(f'"{name}"' for name in HELM_ENVIRONMENTS) + ")))"
    production = 'eq (include "bg-open-wallet.environment" .Values.global.environment) "production"'
    group_gate = helm_block(witness, 'if and (eq .Values.global.hsm.provider "cloudhsm") $group')
    ingress_src = source.get("ingress.yaml", "")
    ingress_cm_src = source.get("ingress-nginx-configmap.yaml", "")
    httproute_src = source.get("httproute.yaml", "")
    pvc_src = source.get("pvc.yaml", "")
    sc_src = source.get("storageclass.yaml", "")
    hsm_guard = helm_block(helpers, 'define "bg-open-wallet.validateHsmPolicy"')
    selector = helm_block(helpers, 'define "bg-open-wallet.selectorLabels"')
    service_labels = helm_block(helpers, 'define "bg-open-wallet.serviceLabels"')
    ip_block_internal = helm_block(helpers, 'define "bg-open-wallet.ipBlockIsInternal"')
    rule_permits_443 = helm_block(helpers, 'define "bg-open-wallet.rulePermitsTcp443"')
    pod_proxy = helm_block(pod, "if $svc.trustedProxyCidrsEnv")
    selfcare_proxy = helm_block(pod_proxy, 'if eq $serviceName "selfcare-portal"')
    selfcare_host = helm_block(pod, 'if and $selfcareHost (has $serviceName (list "selfcare-portal" "wallet-provider"))')
    selfcare_proxy_name = helm_block(
        pod, 'if and (eq $serviceName "selfcare-portal") (ne ($svc.trustedProxyCidrsEnv | default "") "BGOW_SELFCARE_TRUSTED_INGRESS_CIDR")',
    )
    disabled_hosts = helm_block(helpers, 'define "bg-open-wallet.disabledServiceHosts"')
    headless_helper = helm_block(helpers, 'define "bg-open-wallet.headlessServiceName"')
    statefulset_helper = helm_block(helpers, 'define "bg-open-wallet.statefulSetName"')
    suffixed_helper = helm_block(helpers, 'define "bg-open-wallet.suffixedName"')
    listener_helper = helm_block(helpers, 'define "bg-open-wallet.validateListenerEnv"')
    persistent_helper = helm_block(helpers, 'define "bg-open-wallet.validatePersistentPath"')
    persistent_names_helper = helm_block(helpers, 'define "bg-open-wallet.persistentPathEnvNames"')
    rp_companions = helm_block(helpers, 'define "bg-open-wallet.rpRegistryCompanionPaths"')
    non_pvc_mount_helper = helm_block(helpers, 'define "bg-open-wallet.validateNonPvcMount"')
    upstream = helm_block(helpers, 'define "bg-open-wallet.validateUpstream"')
    inline_env = helm_block(pod, "range $name, $value := ($svc.env | default dict)")
    extra_env = helm_block(pod, "with $svc.extraEnv")
    hsm_init = helm_block(pod, "if $svc.hsmAccess", containing="name: hsm-client-stage")
    hsm_pod = helm_block(pod, "if $svc.hsmAccess", containing="- name: BGOW_HSM_MODE")
    hsm_egress = helm_block(network, "if $svc.hsmAccess")
    db_egress = helm_block(network, "if $svc.databaseAccess")
    extra_egress_netpol = helm_block(network, "with $svc.extraEgress")
    ext_https_egress = helm_block(network, "if and $svc.egressExternalHttps $.Values.global.networkPolicy.externalHttpsCidrs")
    strict_ipv4_octet = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    checks = {
        "lowercase environment enum": (
            '{{- include "bg-open-wallet.validateGlobal" . -}}' in source["deployment.yaml"]
            and "{{- $prod := " + production + " -}}" in global_guard
            and 'fail "global.environment must be one of' in helm_block(environment, environment_guard)
        ),
        "RFC 1035 DNS label guard": (
            'regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" .Values.fullnameOverride' in global_guard
            and 'regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" $fullnamePrefix' in global_guard
            and 'regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" $result' in suffixed_helper
        ),
        "trustedProxyCidrsEnv guard": (
            'fail (printf "Service %s declares ingress.exposed but has no valid trustedProxyCidrsEnv"' in proxy_guard
            and 'fail (printf "Service %s has an invalid trustedProxyCidrsExemptReason"' in proxy_exemption
            and "global.ingress.trustedProxyCidrs must list the ingress data-plane CIDRs" in proxy_cidrs_guard
            and '$proxyEnv := $svc.trustedProxyCidrsEnv | default ""' in service_loop
        ),
        "strict IPv4 octet validation": (
            global_guard.count(strict_ipv4_octet) >= 2
            and hsm_cm.count(strict_ipv4_octet) >= 2
        ),
        "strict HSM/PostgreSQL/extraEgress CIDR validation": (
            'include "bg-open-wallet.ipv4Network" $pgCidr' in db_egress
            and 'include "bg-open-wallet.ipv4Network" $hsmCidr' in hsm_egress
            and 'include "bg-open-wallet.ipv4Network" ($block.cidr | default "")' in extra_egress_netpol
            and '((.Values.global.postgres | default dict).cidrs | default list)' in global_guard
            and '((.Values.global.hsm | default dict).clusterCidrs | default list)' in global_guard
        ),
        "integer service port and ingress allowlist guard": (
            'regexMatch "^[1-9][0-9]{0,4}$" $portStr' in service_loop
            and 'regexMatch "^[1-9][0-9]{0,4}$" $metricsPortStr' in service_loop
            and 'not (has $portStr $ingressAllowedPorts)' in service_loop
            and 'not (has $metricsPortStr $metricsAllowedPorts)' in service_loop
            and "global.networkPolicy.ingressAllowedPorts" in service_loop
            and "global.networkPolicy.metricsAllowedPorts" in service_loop
        ),
        "extraEgress external TCP 443 and ipBlock.except guard": (
            bool(ip_block_internal)
            and '"10.0.0.0/8"' in ip_block_internal
            and bool(rule_permits_443)
            and '"https"' in rule_permits_443
            and 'include "bg-open-wallet.rulePermitsTcp443"' in extra_egress_netpol
            and 'include "bg-open-wallet.ipBlockIsInternal" $block' in extra_egress_netpol
            and 'include "bg-open-wallet.rulePermitsTcp443"' in service_loop
            and 'include "bg-open-wallet.ipBlockIsInternal" $block' in service_loop
        ),
        "quoted string labels and metadata": (
            'app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root | quote }}' in service_labels
            and 'app.kubernetes.io/instance: {{ .root.Release.Name | quote }}' in service_labels
            and 'app.kubernetes.io/component: {{ .serviceName | quote }}' in service_labels
            and 'app.kubernetes.io/part-of: "bg-open-wallet"' in service_labels
            and 'app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root | quote }}' in selector
            and 'app.kubernetes.io/instance: {{ .root.Release.Name | quote }}' in selector
            and 'app.kubernetes.io/component: {{ .serviceName | quote }}' in selector
            and all(
                "| quote" in line or "toYaml" in line
                for text in source.values()
                for line in text.splitlines()
                if re.search(
                    r"^\s*(?:-\s*)?(?:[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+|name|namespace|serviceName|serviceAccountName|secretName|storageClassName|ingressClassName):\s*\{\{",
                    line,
                )
            )
            and all(
                match.group(2).startswith(('"', "{{"))
                for text in source.values()
                for line in text.splitlines()
                if (match := re.match(r"^\s*([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+):\s*(.+)$", line))
            )
        ),
        "authenticated ingress-nginx HTTPS upstreams": all(
            f"nginx.ingress.kubernetes.io/{annotation}: {value}" in https_ingress for annotation, value in (
                ("backend-protocol", '"HTTPS"'),
                ("proxy-ssl-secret", '{{ printf "%s/%s" $.Release.Namespace'),
                ("proxy-ssl-name", '{{ printf "%s.%s.svc.cluster.local" $backend $.Release.Namespace | quote }}'),
                ("proxy-ssl-verify", '"on"'),
                ("proxy-ssl-server-name", '"on"'),
                ("proxy-ssl-protocols", '"TLSv1.3"'),
            )
        ),
        "ingress-nginx response-status-only log format": (
            "log-format-upstream: 'status=$status'" in source.get("ingress-nginx-configmap.yaml", "")
        ),
        "conditional metrics advertisement": (
            '{{- if $hasMetrics }}' in pod
            and 'prometheus.io/scrape: "false"' in pod
            and '{{- if $hasMetrics }}' in source["service.yaml"]
            and 'if and $.Values.global.networkPolicy.monitoringNamespace $hasMetrics' in network
        ),
        "listener env port alignment guard": (
            'include "bg-open-wallet.validateListenerEnv"' in inline_env
            and 'include "bg-open-wallet.validateListenerEnv"' in extra_env
            and '^(0\\\\.0\\\\.0\\\\.0|\\\\[::\\\\])?:%s$' in listener_helper
        ),
        "string extraEnv value guard": (
            'if not (kindIs "string" .value)' in extra_env
        ),
        "StatefulSet 52-char cap and ec63c49b headless compatibility": (
            '"limit" 52' in statefulset_helper
            and 'printf "%s-headless" (include "bg-open-wallet.statefulSetName" .)' in headless_helper
            and re.search(r"volumeClaimTemplates:\s*\n\s*-\s*metadata:\s*\n\s*name:\s*\"?data\"?\b", source["statefulset.yaml"]) is not None
            and "- name: data" in helm_block(pod, "if $svc.statefulSet")
        ),
        "production stateful archive service requires StatefulSet": (
            'if and $prod (has $name (list "witness-service" "transparency-service" "rp-registry")) (not $isStatefulSet)' in service_loop
            and 'not (kindIs "bool" $svc.statefulSet)' in service_loop
            and "requires statefulSet: true in production" in service_loop
            and 'has $serviceName (list "witness-service" "transparency-service" "rp-registry")' in helm_block(pod, "if not $svc.statefulSet")
            and 'not (kindIs "bool" $svc.statefulSet)' in pod
        ),
        "production NetworkPolicy and default-deny guard": (
            'fail "global.networkPolicy.enabled must be true in production"' in helm_block(global_guard, "if $prod")
            and 'fail "global.networkPolicy.defaultDenyAll must be true in production"' in helm_block(global_guard, "if $prod")
        ),
        "production persistent path containment guard": (
            bool(persistent_helper)
            and bool(persistent_names_helper)
            and bool(non_pvc_mount_helper)
            and '"BGOW_WITNESS_ARCHIVE_ROOT"' in persistent_names_helper
            and '"BGOW_TRANSPARENCY_ROOT"' in persistent_names_helper
            and '"BGOW_RPREG_ACCESS_ARTIFACTS_PATH"' in persistent_names_helper
            and '"BGOW_RPREG_REGISTRY_STATE_PATH"' in persistent_names_helper
            and '"BGOW_RPREG_AUDIT_STATE_PATH"' in persistent_names_helper
            and "clean .mountPath" in persistent_helper
            and "clean .value" in persistent_helper
            and 'contains "$" .value' in persistent_helper
            and 'eq .serviceName "rp-registry"' in persistent_helper
            and 'strictly inside, not equal to mount root' in persistent_helper
            and 'must be distinct (both resolve to' in service_loop
            and 'include "bg-open-wallet.validateNonPvcMount"' in service_loop
            and 'include "bg-open-wallet.validateNonPvcMount"' in pod
            and 'include "bg-open-wallet.rpRegistryCompanionPaths"' in service_loop
            and all(suffix in rp_companions for suffix in (".commit-intent", ".lock", ".staging"))
            and 'include "bg-open-wallet.validatePersistentPath"' in rp_companions
            and rp_companions.count('include "bg-open-wallet.pathsOverlap"') >= 2
            and service_loop.count('include "bg-open-wallet.validatePersistentPath"') >= 2
            and 'include "bg-open-wallet.validatePersistentPath"' in inline_env
            and 'include "bg-open-wallet.validatePersistentPath"' in extra_env
        ),
        "CloudHSM init container avoids cp -a on /staging": (
            bool(hsm_init)
            and "cp -RP" in hsm_init
            and re.search(r"\bcp\s+-[^\s]*[ap]", hsm_init) is None
            and "/. /staging" not in hsm_init
        ),
        "witness SecurityGroupPolicy gate and nonempty selector": (
            '$group := .Values.global.hsm.witness.podSecurityGroupId | default ""' in witness
            and production not in witness
            and 'fail "global.hsm.witness.podSecurityGroupId' in helm_block(
                group_gate, 'if not (regexMatch "^sg-([0-9a-f]{8}|[0-9a-f]{17})$" $group)',
            )
            and 'kind: SecurityGroupPolicy' in group_gate
            and '"ops-keys-witness-release-operator"' in group_gate
            and '"ops-keys-witness-independent-review"' in group_gate
            and '"ops-keys-witness-audit"' in group_gate
            and '  podSelector:\n    matchLabels:\n      {{- include "bg-open-wallet.selectorLabels" '
                '(dict "root" $ "serviceName" $witnessBroker) | nindent 6 }}\n' in group_gate
            and 'app.kubernetes.io/component: {{ .serviceName | quote }}' in selector
            and "      - {{ $group | quote }}" in group_gate
        ),
        "application pod direct HSM denial": (
            'if and (not (has $name $allowedHsmBrokers)) (or $svc.hsmAccess $svc.hsmSlots)' in hsm_guard
            and 'if and (not (has $serviceName (list "ops-keys" "ops-keys-witness-release-operator" "ops-keys-witness-independent-review" "ops-keys-witness-audit"))) (or $svc.hsmAccess $svc.hsmSlots)' in pod
            and 'hasKey $witnessBrokers $name' in hsm_guard
            and '"witness-release-operator"' in hsm_guard
            and '"witness-independent-review"' in hsm_guard
            and '"witness-audit"' in hsm_guard
            and 'CKM_CLOUDHSM_EDDSA' in hsm_cm
            and 'BGOW_HSM_EDDSA_MECHANISM' in hsm_pod
        ),
        "trust-publication read-only encrypted archive PVC with all 5 files": (
            'kind: PersistentVolumeClaim' in pvc_src
            and 'ReadWriteMany' in pvc_src
            and 'efs.csi.aws.com' in pvc_src
            and 'gidRangeEnd' in sc_src
            and 'le (int $gidEnd) (int $gidStart)' in sc_src
            and 'persistentVolumeClaim:' in pod
            and 'readOnly: true' in pod
            and 'time-chain.json.prepared-final' in service_loop
            and 'never a Kubernetes Secret' in service_loop
        ),
        "AES-GCM-only TLS 1.3 suites and HSM-backed production edge custody": (
            '"TLS_AES_256_GCM_SHA384" "TLS_AES_128_GCM_SHA256"' in global_guard
            and '"TLS_AES_256_GCM_SHA384" "TLS_AES_128_GCM_SHA256"' in ingress_cm_src
            and 'ssl-reject-handshake: "true"' in ingress_cm_src
            and 'ssl_certificate_key \\"store:%s\\"' in ingress_cm_src
            and 'bgow.eudi.bg/edge-tls-min-nginx-version:' in ingress_cm_src
            and 'bgow.eudi.bg/edge-tls-min-nginx-version:' in ingress_src
            and 'ne $edgeCustody "hsm-edge"' in global_guard
            and 'ne $edgeCustody "hsm-edge"' in ingress_src
            and 'bgow.eudi.bg/edge-tls-custody: "hsm-edge"' in ingress_src
            and 'bgow.eudi.bg/edge-tls-reject-default-cert: "true"' in ingress_src
            and 'bgow.eudi.bg/edge-tls-pkcs11-key-uri:' in ingress_src
            and '  tls:\n    - hosts:' in ingress_src
        ),
        "operator-portal .test isolation, HTTPS/mTLS backend, sticky affinity and static UI args": (
            '{{- with $svc.args }}' in pod
            and 'approval.operator.bg-open-wallet.test' in service_loop
            and 'OPERATOR_TLS_CLIENT_CA_FILE' in service_loop
            and 'OPERATOR_TLS_CLIENT_AUTH' in service_loop
            and 'OPERATOR_BACKEND_ORIGIN' in service_loop
            and 'must remain disabled in production' in service_loop
            and 'has "--serve-static=true" $opArgs' in service_loop
            and 'has "--tls=true" $opArgs' in service_loop
            and 'nginx.ingress.kubernetes.io/affinity: "cookie"' in ingress_src
            and 'nginx.ingress.kubernetes.io/session-cookie-httponly: "true"' in ingress_src
            and 'sessionPersistence:' in httproute_src
            and 'type: Cookie' in httproute_src
            and 'kind: BackendTLSPolicy' in httproute_src
            and 'gateway.networking.k8s.io/v1' in httproute_src
            and 'gateway.networking.k8s.io/v1alpha3' in httproute_src
            and 'ne $channel "experimental"' in httproute_src
            and 'backendMtlsClientCertRef' in httproute_src
            and 'sessionPersistenceSupported' in httproute_src
        ),
        "wallet-provider public client ingress paths excluding / and /internal/": (
            '"/v1/bootstrap" "/v1/unit/"' in service_loop
            and 'exclude / and /internal/' in service_loop
        ),
        "attestation-provider https PoA callback and rp-registry profile binding": (
            'hasPrefix "https://" $wpInternal' in service_loop
            and 'hasSuffix ":8444" $wpInternal' in service_loop
            and 'BGOW_RPREG_PROFILE_ID' in service_loop
            and '"synthetic-full-v1"' in service_loop
        ),
        "rp-registry public read-only ingress paths excluding /v1/admin": (
            '"/rp-registry/" "/v1/lookups/contact"' in service_loop
            and 'range $routePath := $paths' in ingress_src
            and 'range $routePath := $paths' in httproute_src
        ),
        "proxy environment emission": (
            "        - name: {{ $svc.trustedProxyCidrsEnv | quote }}\n" in pod_proxy
            and '          value: {{ join "," $proxyCidrs | quote }}' in pod_proxy
            and "($g.ingress | default dict).trustedProxyCidrs | default list" in pod_proxy
            and "          value: {{ $cidr | quote }}" in selfcare_proxy
            and "$g.ingress.selfcareTrustedProxyCidr" in pod_proxy
        ),
        "selfcare ingress CIDR coverage": (
            'include "bg-open-wallet.ipv4Network" $cidr' in selfcare_proxy
            and 'include "bg-open-wallet.ipv4Network" $peer' in selfcare_proxy
            and "covering the ingress peers" in helm_block(selfcare_proxy, "if or (lt $peerStart $start) (gt $peerEnd $end)")
        ),
        "selfcare shared hostname": (
            'index $root.Values.services "selfcare-portal" | default dict' in pod
            and '$selfcareHost := ($selfcare.ingress | default dict).host' in pod
            and '        - name: BGOW_SELFCARE_HOST\n          value: {{ $selfcareHost | quote }}' in selfcare_host
        ),
        "selfcare proxy environment name": (
            'fail "Service selfcare-portal trustedProxyCidrsEnv must be BGOW_SELFCARE_TRUSTED_INGRESS_CIDR"' in selfcare_proxy_name
        ),
        "disabled upstream guard": (
            'pointing to disabled Service' in upstream
            and 'include "bg-open-wallet.headlessServiceName" $context' in disabled_hosts
            and 'include "bg-open-wallet.statefulSetName" $context' in disabled_hosts
            and '^(%s-[0-9]+[.])?%s' in disabled_hosts
            and "cluster[.]local" not in disabled_hosts
            and 'printf "%s-headless" (include "bg-open-wallet.statefulSetName" .)' in headless_helper
            and all('include "bg-open-wallet.headlessServiceName" (dict "root" $ "serviceName" $serviceName)' in source[name]
                    for name in ("service.yaml", "statefulset.yaml"))
            and 'forbidden userinfo' in helm_block(upstream, 'if contains "@" $authority')
            and 'include "bg-open-wallet.validateUpstream"' in inline_env
            and 'include "bg-open-wallet.validateUpstream"' in extra_env
        ),
        "pod SoftHSM denial": (
            re.search(
                r'(?m)^        - name: BGOW_HSM_FORBID_SOFTHSM\n          value: "true"$',
                hsm_pod,
            ) is not None
        ),
        "witness HSM egress CIDRs": (
            'ternary ($.Values.global.hsm.witness.clusterCidrs | default list) '
            '($.Values.global.hsm.clusterCidrs | default list) (eq $hsmClusterName "witness")' in hsm_egress
            and 'fail (printf "Service %s has hsmAccess=true' in helm_block(hsm_egress, "if not $hsmCidrs")
            and "        - ipBlock:\n            cidr: {{ $hsmCidr }}" in helm_block(hsm_egress, "range $hsmCidr := $hsmCidrs")
        ),
        "external HTTPS egress CIDRs": (
            "        - ipBlock:\n            cidr: {{ $extCidr }}" in ext_https_egress
            and 'include "bg-open-wallet.ipv4Network" $extCidr' in ext_https_egress
            and 'include "bg-open-wallet.ipv4Network" $excCidr' in ext_https_egress
            and "(lt $excSize $extSize)" in ext_https_egress
        ),
    }
    return _helm_root_values_scope_failures(source) + [f"Helm source: {name}" for name, valid in checks.items() if not valid]


def check_helm_template_sources(findings: Findings) -> None:
    templates = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted((CHART / "templates").iterdir())
        if path.is_file()
    }
    failures = helm_template_source_failures(templates)
    findings.check(not failures, f"{failures}")
    for name, old, new, expected in (
        ("_helpers.tpl", '(not (regexMatch "^[A-Za-z_][A-Za-z0-9_]*$" $proxyEnv))', "false", "trustedProxyCidrsEnv guard"),
        ("_helpers.tpl", '(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])', '[0-9]{1,3}', "strict IPv4 octet validation"),
        ("hsm-configmap.yaml", '(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])', '[0-9]{1,3}', "strict IPv4 octet validation"),
        ("_helpers.tpl", 'regexMatch "^[1-9][0-9]{0,4}$" $portStr', 'true', "integer service port and ingress allowlist guard"),
        ("_helpers.tpl", 'regexMatch "^[1-9][0-9]{0,4}$" $metricsPortStr', 'true', "integer service port and ingress allowlist guard"),
        ("_helpers.tpl", 'not (has $metricsPortStr $metricsAllowedPorts)', 'false', "integer service port and ingress allowlist guard"),
        ("_helpers.tpl", 'regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" .Values.fullnameOverride', 'true', "RFC 1035 DNS label guard"),
        ("_helpers.tpl", '"limit" 52', '"limit" 60', "StatefulSet 52-char cap and ec63c49b headless compatibility"),
        ("_helpers.tpl", 'has $name (list "witness-service" "transparency-service" "rp-registry")', 'false',
         "production stateful archive service requires StatefulSet"),
        ("_helpers.tpl", 'not (kindIs "bool" $svc.statefulSet)', 'false',
         "production stateful archive service requires StatefulSet"),
        ("_podtemplate.tpl",
         'if and (eq (include "bg-open-wallet.environment" $g.environment) "production") (has $serviceName (list "witness-service" "transparency-service" "rp-registry"))',
         'if false',
         "production stateful archive service requires StatefulSet"),
        ("_helpers.tpl", 'include "bg-open-wallet.validatePersistentPath"', 'include "bg-open-wallet.uncheckedPersistentPath"',
         "production persistent path containment guard"),
        ("_podtemplate.tpl", 'include "bg-open-wallet.validatePersistentPath"', 'include "bg-open-wallet.uncheckedPersistentPath"',
         "production persistent path containment guard"),
        ("statefulset.yaml", '        name: data', '        name: journal', "StatefulSet 52-char cap and ec63c49b headless compatibility"),
        ("_podtemplate.tpl", '        - name: data', '        - name: journal', "StatefulSet 52-char cap and ec63c49b headless compatibility"),
        ("_helpers.tpl", 'app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root | quote }}',
         'app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root }}', "quoted string labels and metadata"),
        ("networkpolicy.yaml", 'app.kubernetes.io/instance: {{ .Release.Name | quote }}',
         'app.kubernetes.io/instance: {{ .Release.Name }}', "quoted string labels and metadata"),
        ("networkpolicy.yaml", 'include "bg-open-wallet.rulePermitsTcp443"', 'include "bg-open-wallet.unchecked443"',
         "extraEgress external TCP 443 and ipBlock.except guard"),
        ("networkpolicy.yaml", 'include "bg-open-wallet.ipBlockIsInternal" $block', 'include "bg-open-wallet.uncheckedInternal" $block',
         "extraEgress external TCP 443 and ipBlock.except guard"),
        ("_helpers.tpl", '^(0\\\\.0\\\\.0\\\\.0|\\\\[::\\\\])?:%s$', '^([^:]*|\\\\[::\\\\]):%s$', "listener env port alignment guard"),
        ("_podtemplate.tpl", 'if not (kindIs "string" .value)', 'if false', "string extraEnv value guard"),
        ("_podtemplate.tpl", 'prometheus.io/scrape: "false"', 'prometheus.io/scrape: "true"', "conditional metrics advertisement"),
        ("networkpolicy.yaml", '{{- $_ := include "bg-open-wallet.ipv4Network" $pgCidr }}', '', "strict HSM/PostgreSQL/extraEgress CIDR validation"),
        ("networkpolicy.yaml", '{{- $_ := include "bg-open-wallet.ipv4Network" $hsmCidr }}', '', "strict HSM/PostgreSQL/extraEgress CIDR validation"),
        ("_podtemplate.tpl", 'include "bg-open-wallet.validateListenerEnv"', 'include "bg-open-wallet.uncheckedListenerEnv"',
         "listener env port alignment guard"),
        ("_podtemplate.tpl", 'cp -RP "$entry" /staging/', 'cp -a {{ $installRoot }}/. /staging/',
         "CloudHSM init container avoids cp -a on /staging"),
        ("_helpers.tpl", 'fail "global.networkPolicy.enabled must be true in production"', '""',
         "production NetworkPolicy and default-deny guard"),
        ("_helpers.tpl", 'fail "global.networkPolicy.defaultDenyAll must be true in production"', '""',
         "production NetworkPolicy and default-deny guard"),
        ("_helpers.tpl", 'contains "$" .value', 'false',
         "production persistent path containment guard"),
        ("_helpers.tpl", 'eq .serviceName "rp-registry"', 'false',
         "production persistent path containment guard"),
        ("_podtemplate.tpl", 'include "bg-open-wallet.validateNonPvcMount"', 'include "bg-open-wallet.uncheckedNonPvcMount"',
         "production persistent path containment guard"),
        ("witness-security-group-policy.yaml", 'serviceName" $witnessBroker) | nindent 6',
         'serviceName" "witness-service") | nindent 6',
         "witness SecurityGroupPolicy gate and nonempty selector"),
        ("witness-security-group-policy.yaml", '      {{- include "bg-open-wallet.selectorLabels"',
         '      {{- include "bg-open-wallet.labels"', "witness SecurityGroupPolicy gate and nonempty selector"),
        ("_helpers.tpl", 'if and (not (has $name $allowedHsmBrokers)) (or $svc.hsmAccess $svc.hsmSlots)', 'if false',
         "application pod direct HSM denial"),
        ("pvc.yaml", 'kind: PersistentVolumeClaim', 'kind: Secret',
         "trust-publication read-only encrypted archive PVC with all 5 files"),
        ("_helpers.tpl", 'time-chain.json.prepared-final', 'time-chain.json',
         "trust-publication read-only encrypted archive PVC with all 5 files"),
        ("ingress.yaml", 'bgow.eudi.bg/edge-tls-custody: "hsm-edge"', 'bgow.eudi.bg/edge-tls-custody: "k8s-secret"',
         "AES-GCM-only TLS 1.3 suites and HSM-backed production edge custody"),
        ("ingress-nginx-configmap.yaml", 'ssl-reject-handshake: "true"', 'ssl-reject-handshake: "false"',
         "AES-GCM-only TLS 1.3 suites and HSM-backed production edge custody"),
        ("ingress-nginx-configmap.yaml", '"TLS_AES_256_GCM_SHA384" "TLS_AES_128_GCM_SHA256"', '"TLS_CHACHA20_POLY1305_SHA256"',
         "AES-GCM-only TLS 1.3 suites and HSM-backed production edge custody"),
        ("ingress.yaml", 'nginx.ingress.kubernetes.io/affinity: "cookie"', 'nginx.ingress.kubernetes.io/affinity: "none"',
         "operator-portal .test isolation, HTTPS/mTLS backend, sticky affinity and static UI args"),
        ("httproute.yaml", 'sessionPersistence:', '# no sessionPersistence',
         "operator-portal .test isolation, HTTPS/mTLS backend, sticky affinity and static UI args"),
        ("_helpers.tpl", '"/v1/bootstrap" "/v1/unit/"', '"/"',
         "wallet-provider public client ingress paths excluding / and /internal/"),
        ("_helpers.tpl", 'hasPrefix "https://" $wpInternal', 'true',
         "attestation-provider https PoA callback and rp-registry profile binding"),
        ("_helpers.tpl", '"/rp-registry/" "/v1/lookups/contact"', '"/"',
         "rp-registry public read-only ingress paths excluding /v1/admin"),
        ("_podtemplate.tpl", '        - name: {{ $svc.trustedProxyCidrsEnv | quote }}', "        - name: NOT_READ", "proxy environment emission"),
        ("_podtemplate.tpl", "(lt $peerStart $start) (gt $peerEnd $end)", "(lt $peerStart 0) (gt $peerEnd 0)",
         "selfcare ingress CIDR coverage"),
        ("_podtemplate.tpl", '(list "selfcare-portal" "wallet-provider")', '(list "selfcare-portal")',
         "selfcare shared hostname"),
        ("_podtemplate.tpl", '(ne ($svc.trustedProxyCidrsEnv | default "") "BGOW_SELFCARE_TRUSTED_INGRESS_CIDR")',
         'false', "selfcare proxy environment name"),
        ("_helpers.tpl", '^(%s-[0-9]+[.])?%s', '(^|[.])%s', "disabled upstream guard"),
        ("_helpers.tpl", 'if contains "@" $authority', 'if false', "disabled upstream guard"),
        ("_podtemplate.tpl", 'include "bg-open-wallet.validateUpstream"', 'include "bg-open-wallet.uncheckedUpstream"',
         "disabled upstream guard"),
        ("_podtemplate.tpl", 'name: BGOW_HSM_FORBID_SOFTHSM\n          value: "true"',
         'name: BGOW_HSM_FORBID_SOFTHSM\n          value: "false"', "pod SoftHSM denial"),
        ("networkpolicy.yaml", ".Values.global.hsm.witness.clusterCidrs", ".Values.global.hsm.clusterCidrs", "witness HSM egress CIDRs"),
        ("networkpolicy.yaml", "if and $svc.egressExternalHttps $.Values.global.networkPolicy.externalHttpsCidrs",
         "if $svc.egressExternalHttps", "external HTTPS egress CIDRs"),
        ("networkpolicy.yaml", "(lt $excSize $extSize)", "true", "external HTTPS egress CIDRs"),
        ("_helpers.tpl", '(kindIs "string" .)', "true", "lowercase environment enum"),
    ):
        modified = templates[name].replace(old, new, 1)
        failures = helm_template_source_failures({**templates, name: modified})
        findings.check(modified != templates[name] and f"Helm source: {expected}" in failures,
                       f"Helm source mutation '{expected}' in {name} was not reported")


def check_render_guards(
    findings: Findings, base: dict, production_only: dict, overrides: dict, helm: str | None,
) -> None:
    check_helm_template_sources(findings)
    bootstrap_runbook = (CHART.parents[1] / "README.md").read_text(encoding="utf-8")
    normalized_runbook = re.sub(r"\s+", " ", bootstrap_runbook)
    findings.check(
        all(token in normalized_runbook for token in ("Rocky Linux", "Podman", "Quadlet", "Ansible"))
        and "non-baseline reference overlay" in normalized_runbook.lower(),
        "infra/deploy/README.md must state the canonical Rocky Linux + Podman + Quadlet/systemd + Ansible production runtime and mark Kubernetes/Helm as an optional non-baseline reference overlay",
    )
    first_apply = bootstrap_runbook.partition("1. **First apply")[2].partition("2. **Second apply")[0]
    patch_match = re.search(r"--patch\s+'(\{.*?\})'", first_apply)
    patch_obj = json.loads(patch_match.group(1)) if patch_match else None
    patch_data = patch_obj.get("data") if isinstance(patch_obj, dict) else None
    patch_anns = ((patch_obj.get("metadata") or {}).get("annotations") or {}) if isinstance(patch_obj, dict) else None
    patch_failures = (
        _check_nginx_controller_data(
            patch_data, hsm_edge=True, label="infra/deploy/README.md bootstrap patch", annotations=patch_anns,
        )
        if isinstance(patch_data, dict)
        else ["infra/deploy/README.md missing shared ingress-nginx JSON --patch"]
    )
    findings.check(
        '--show-only templates/storageclass.yaml | kubectl apply --server-side -f -' in first_apply
        and "aws-efs-csi-driver" in first_apply
        and "efs-csi-controller" in first_apply
        and "1.29.0" in first_apply
        and not patch_failures,
        f"platform bootstrap must document aws-efs-csi-driver + efs-csi-controller policy, apply the chart StorageClass, and harden the shared NGINX >= 1.29.0 ConfigMap (TLS 1.3, AES-GCM, ssl-reject-handshake, HSM PKCS#11): {patch_failures}",
    )
    chart_readme = (CHART / "README.md").read_text(encoding="utf-8")
    findings.check(
        "experimental" in chart_readme
        and "HTTPRouteRule.sessionPersistence" in chart_readme
        and "BackendTLSPolicy" in chart_readme
        and "Gateway.spec.backendTLS.clientCertificateRef" in chart_readme
        and "OPERATOR_TLS_CLIENT_CA_FILE" in chart_readme,
        "infra/deploy/helm/bg-open-wallet/README.md must document Gateway API experimental channel / v1.4+ sessionPersistence prerequisite and Gateway.spec.backendTLS.clientCertificateRef + BackendTLSPolicy matching OPERATOR_TLS_CLIENT_CA_FILE",
    )
    production = deep_merge(deep_merge(base, production_only), overrides)
    unready = render_guard_failures(deep_merge(base, production_only))
    findings.check(bool(unready), "render: values-production.yaml without release/Terraform inputs rendered instead of failing closed")
    passing = render_guard_failures(production)
    findings.check(not passing, f"render: values-production.yaml + ci-production-overrides.yaml fails: {passing}")
    # Outside production the chart accepts its development placeholder digests, so the defaults render.
    staging = render_guard_failures(deep_merge(base, {"global": {"environment": "staging"}}))
    findings.check(not staging, f"render: staging defaults (values.yaml) fail: {staging}")

    def mutated(path: list[str | int], value: Any, start: dict | None = None) -> dict:
        variant = copy.deepcopy(production if start is None else start)
        cursor: Any = variant
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        return variant

    # Exercise PostgreSQL and forwarded-address guards together with wallet-provider enabled.
    db_ready = deep_merge(production, {"services": {"wallet-provider": {
        "enabled": True, "productionReady": True,
        "image": {"digest": "sha256:bd994ec49c234703770d54c1e2fda58022d05b95302a59875ce48f7df762c19c"},
    }}})
    db_ready_failures = render_guard_failures(db_ready)
    findings.check(not db_ready_failures, f"render: ready-wallet-provider baseline fails: {db_ready_failures}")
    # Exercise HSM broker guards via the typed ops-keys broker boundary.
    hsm_ready = deep_merge(production, {"services": {"ops-keys": {
        "enabled": True, "productionReady": True,
        "image": {"digest": "sha256:3c91a4b8d2f6e1094578c3d2a1b0e9f876543210fedcba9876543210abcdef12"},
    }}})
    hsm_ready_failures = render_guard_failures(hsm_ready)
    findings.check(not hsm_ready_failures, f"render: ready-ops-keys baseline fails: {hsm_ready_failures}")
    selfcare_ready = deep_merge(db_ready, {"services": {"selfcare-portal": {
        "enabled": True, "productionReady": True,
        "image": {"digest": "sha256:0fba129d446cb519b0259a7007fff0f9d3b5a55b3b988b32fe7fb0777ac16e44"},
    }}})
    selfcare_ready_failures = render_guard_failures(selfcare_ready)
    findings.check(not selfcare_ready_failures, f"render: ready-selfcare baseline fails: {selfcare_ready_failures}")
    long_fullname = "bgow-" + "a" * 44
    custom_ports = {"wallet-provider": 8181, "witness-service": 8282}
    long_upstreams = deep_merge(selfcare_ready, {
        "fullnameOverride": long_fullname,
        "global": {"networkPolicy": {"ingressAllowedPorts": [8080, 8181, 8443]}},
        "services": {target: {"port": port} for target, port in custom_ports.items()},
    })
    default_upstreams = (
        ("selfcare-portal", "BGOW_SELFCARE_WALLET_PROVIDER_URL", "wallet-provider", "http"),
        ("transparency-service", "BGOW_WITNESS_ENDPOINT", "witness-service", "https"),
    )
    long_services = long_upstreams["services"]
    for service, name, target, scheme in default_upstreams:
        value = long_services[service]["env"][name]
        expected = f"{scheme}://{helm_suffixed_name(long_fullname, target)}:{custom_ports[target]}"
        resolved = helm_env_value(value, long_fullname, HELM_RELEASE, long_services)
        findings.check(resolved == expected, f"render: {service} upstream resolved to {resolved!r}, expected {expected!r}")
    passing = render_guard_failures(long_upstreams)
    findings.check(not passing, f"render: long upstream Service names failed: {passing}")
    external_https = deep_merge(production, {"services": {"transparency-service": {"egressExternalHttps": True}}})
    narrow_external_https = mutated(["global", "networkPolicy", "externalHttpsCidrs"], ["203.0.113.0/24"], external_https)
    passing = render_guard_failures(narrow_external_https)
    findings.check(not passing, f"render: narrowed externalHttpsCidrs failed: {passing}")
    for wildcard_listen in (":8080", "0.0.0.0:8080", "[::]:8080"):
        wildcard_variant = deep_merge(production, {"services": {"witness-service": {"env": {"BGOW_WITNESS_LISTEN": wildcard_listen}}}})
        passing = render_guard_failures(wildcard_variant)
        findings.check(not passing, f"render: valid wildcard BGOW_WITNESS_LISTEN={wildcard_listen!r} failed: {passing}")
    explicit_metrics = mutated(["services", "witness-service", "metricsPort"], 9090)
    passing = render_guard_failures(explicit_metrics)
    findings.check(not passing, f"render: explicit integer metricsPort failed: {passing}")
    internal_except_egress = deep_merge(production, {
        "global": {"networkPolicy": {"externalHttpsCidrs": []}},
        "services": {"transparency-service": {"extraEgress": [{
            "to": [{"ipBlock": {"cidr": "10.0.0.0/7", "except": ["11.0.0.0/8"]}}],
            "ports": [{"protocol": "TCP", "port": 443}],
        }]}},
    })
    passing = render_guard_failures(internal_except_egress)
    findings.check(not passing, f"render: 10.0.0.0/7 minus 11.0.0.0/8 internal extraEgress failed: {passing}")
    # Every service in values.yaml must render in staging without silently flipping databaseAccess.
    for svc_name in base["services"]:
        individual = deep_merge(base, {"services": {svc_name: {"enabled": True}}})
        individual_failures = render_guard_failures(individual)
        findings.check(not individual_failures, f"render: enabling {svc_name} in staging failed: {individual_failures}")
    independent_upstream = deep_merge(production, {"services": {"rp-registry": {
        "env": {
            "UPSTREAM": "https://bgow-ops-keys-0.bgow-ops-keys-headless.independent.svc.cluster.local:8443",
            "CUSTOM_DOMAIN_UPSTREAM": "https://bgow-ops-keys-0.bgow-ops-keys-headless.independent.svc.cluster.internal:8443",
            "SHORT_UPSTREAM": "https://api.bgow-ops-keys-headless:8443",
        },
    }}})
    passing = render_guard_failures(independent_upstream)
    findings.check(not passing, f"render: upstream in a different namespace failed: {passing}")
    numeric_extra_env = copy.deepcopy(production)
    numeric_extra_env["services"]["rp-registry"]["env"].pop("SERVER_PORT", None)
    numeric_extra_env["services"]["rp-registry"]["extraEnv"] = [{"name": "SERVER_PORT", "value": 8080}]
    headless = helm_headless_service_name(long_fullname, "ops-keys")
    unlisted_metrics_port = pick_unlisted_port(
        ((production.get("global") or {}).get("networkPolicy") or {}).get("metricsAllowedPorts") or [],
        start=9191,
    )
    selfcare_mutations = [
        ("selfcare targets disabled wallet-provider",
         mutated(["services", "wallet-provider", "enabled"], False, selfcare_ready), "pointing to disabled Service wallet-provider"),
        ("literal extraEnv targets disabled wallet-provider", deep_merge(
            production, {"services": {"rp-registry": {"extraEnv": [
                {"name": "UPSTREAM", "value": "https://bgow-wallet-provider:8080"},
            ]}}}), "pointing to disabled Service wallet-provider"),
        ("HTTP URL userinfo", deep_merge(production, {"services": {"rp-registry": {
            "extraEnv": [{"name": "UPSTREAM", "value": "http://ok-host@bgow-wallet-provider:8080"}],
        }}}), "forbidden userinfo"),
        ("disabled headless Service", deep_merge(production, {"services": {"rp-registry": {
            "env": {"UPSTREAM": "http://bgow-ops-keys-headless:8443"},
        }}}), "pointing to disabled Service ops-keys"),
        ("disabled StatefulSet pod FQDN", deep_merge(production, {"services": {"rp-registry": {
            "env": {"UPSTREAM": f"https://bgow-ops-keys-0.bgow-ops-keys-headless.{NAMESPACE}.svc.cluster.local:8443"},
        }}}), "pointing to disabled Service ops-keys"),
        ("disabled StatefulSet custom cluster domain FQDN", deep_merge(production, {"services": {"rp-registry": {
            "env": {"UPSTREAM": f"https://bgow-ops-keys-0.bgow-ops-keys-headless.{NAMESPACE}.svc.cluster.internal:8443"},
        }}}), "pointing to disabled Service ops-keys"),
        ("disabled Service custom cluster domain FQDN", deep_merge(production, {"services": {"rp-registry": {
            "env": {"UPSTREAM": f"https://bgow-wallet-provider.{NAMESPACE}.svc.cluster.internal:8080"},
        }}}), "pointing to disabled Service wallet-provider"),
        ("disabled StatefulSet short pod address", deep_merge(production, {"services": {"rp-registry": {
            "env": {"UPSTREAM": "https://bgow-ops-keys-7.bgow-ops-keys-headless:8443"},
        }}}), "pointing to disabled Service ops-keys"),
        ("disabled truncated headless Service FQDN", deep_merge(production, {
            "fullnameOverride": long_fullname,
            "services": {"rp-registry": {"env": {
                "UPSTREAM": f"https://{headless}.{NAMESPACE}.svc.cluster.local.:8443/a@b",
            }}},
        }), "pointing to disabled Service ops-keys"),
        ("witness listener env disagrees with port", deep_merge(production, {"services": {"witness-service": {
            "port": 8181, "env": {"BGOW_WITNESS_LISTEN": "0.0.0.0:8080"},
        }}}), "must bind wildcard"),
        ("witness listener env binds loopback 127.0.0.1", deep_merge(production, {"services": {"witness-service": {
            "env": {"BGOW_WITNESS_LISTEN": "127.0.0.1:8080"},
        }}}), "must bind wildcard"),
        ("witness listener env binds loopback [::1]", deep_merge(production, {"services": {"witness-service": {
            "env": {"BGOW_WITNESS_LISTEN": "[::1]:8080"},
        }}}), "must bind wildcard"),
        ("witness listener env binds localhost", deep_merge(production, {"services": {"witness-service": {
            "env": {"BGOW_WITNESS_LISTEN": "localhost:8080"},
        }}}), "must bind wildcard"),
        ("digit-leading fullnameOverride 2026-bgow", mutated(["fullnameOverride"], "2026-bgow"), "RFC 1035 DNS label"),
        ("digit-leading nameOverride 2026-bgow", mutated(["nameOverride"], "2026-bgow"), "RFC 1035 DNS label"),
        ("fractional metricsPort 9090.5", mutated(["services", "witness-service", "metricsPort"], 9090.5), "metricsPort must be an integer"),
        ("zero metricsPort 0", mutated(["services", "witness-service", "metricsPort"], 0), "metricsPort must be an integer"),
        ("out-of-range metricsPort 65536", mutated(["services", "witness-service", "metricsPort"], 65536), "metricsPort must be an integer"),
        ("string metricsPort", mutated(["services", "witness-service", "metricsPort"], "9090"), "metricsPort must be an integer"),
        ("numeric extraEnv listener value", numeric_extra_env, "value must be a string"),
        ("numeric extraEnv non-listener value", deep_merge(
            production, {"services": {"rp-registry": {
                "extraEnv": [{"name": "BGOW_EXTRA_NUM", "value": 8080}],
            }}}
        ), "value must be a string"),
        ("wallet-provider listener env disagrees with port", deep_merge(db_ready, {
            "global": {"networkPolicy": {"ingressAllowedPorts": [8080, 8181, 8443]}},
            "services": {"wallet-provider": {"port": 8181, "env": {"BGOW_WP_PORT": "8080"}}},
        }), "does not match configured port"),
        ("exposed custom port outside platform ingress allowlist",
         mutated(["services", "trust-publication", "port"], 8181), "ingressAllowedPorts"),
        ("custom metricsPort outside platform metrics allowlist",
         mutated(["services", "witness-service", "metricsPort"], unlisted_metrics_port), "metricsAllowedPorts"),
        ("witness-service statefulSet disabled in production",
         mutated(["services", "witness-service", "statefulSet"], False), "stateful archive service"),
        ("transparency-service statefulSet disabled in production",
         mutated(["services", "transparency-service", "statefulSet"], False), "stateful archive service"),
        ("rp-registry statefulSet disabled in production",
         mutated(["services", "rp-registry", "statefulSet"], False), "stateful archive service"),
        ("witness-service string statefulSet false rejected",
         mutated(["services", "witness-service", "statefulSet"], "false"), "statefulSet must be a boolean"),
        ("witness-service persistence mountPath outside archive env",
         mutated(["services", "witness-service", "persistence", "mountPath"], "/archive-disk"),
         "must be contained within persistence.mountPath"),
        ("witness-service archive env under /tmp",
         mutated(["services", "witness-service", "env", "BGOW_WITNESS_ARCHIVE_ROOT"], "/tmp/archive"),
         "must not point to /tmp"),
        ("rp-registry state env outside persistence mountPath",
         mutated(["services", "rp-registry", "persistence", "mountPath"], "/archive-disk"),
         "must be contained within persistence.mountPath"),
        ("production global.networkPolicy.enabled=false rejected",
         mutated(["global", "networkPolicy", "enabled"], False),
         "global.networkPolicy.enabled must be true in production"),
        ("production global.networkPolicy.defaultDenyAll=false rejected",
         mutated(["global", "networkPolicy", "defaultDenyAll"], False),
         "global.networkPolicy.defaultDenyAll must be true in production"),
        ("witness-service persistent path with Kubernetes env expansion rejected",
         mutated(["services", "witness-service", "env", "BGOW_WITNESS_ARCHIVE_ROOT"], "/var/lib/bgow/witness-service/$(ARCHIVE_SUBDIR)"),
         "without Kubernetes variable expansion syntax"),
        ("witness-service Secret mount shadowing persistent archive path rejected",
         deep_merge(production, {"services": {"witness-service": {"secretMounts": [{
             "name": "shadow",
             "secretName": "bgow-shadow",
             "mountPath": "/var/lib/bgow/witness-service/archive",
         }]}}}),
         "shadows persistent path"),
        ("rp-registry state path equal to persistence.mountPath rejected",
         mutated(["services", "rp-registry", "env", "BGOW_RPREG_REGISTRY_STATE_PATH"], "/var/lib/bgow/rp-registry"),
         "strictly inside, not equal to mount root"),
        ("rp-registry duplicate normalized state paths rejected",
         mutated(["services", "rp-registry", "env", "BGOW_RPREG_AUDIT_STATE_PATH"], "/var/lib/bgow/rp-registry/./registry-state.json"),
         "must be distinct"),
        ("rp-registry access artifacts cannot nest inside the registry state file",
         mutated(["services", "rp-registry", "env", "BGOW_RPREG_ACCESS_ARTIFACTS_PATH"],
                 "/var/lib/bgow/rp-registry/registry-state.json/access.json"),
         "overlaps"),
        ("rp-registry audit cannot overwrite the commit journal",
         mutated(["services", "rp-registry", "env", "BGOW_RPREG_AUDIT_STATE_PATH"], "/var/lib/bgow/rp-registry/registry-state.json.commit-intent"),
         "companion path"),
        ("rp-registry access artifacts cannot collide with journal staging",
         mutated(["services", "rp-registry", "env", "BGOW_RPREG_ACCESS_ARTIFACTS_PATH"], "/var/lib/bgow/rp-registry/.registry-state.json.commit-intent.staging"),
         "companion path"),
        ("rp-registry direct HSM access rejected",
         mutated(["services", "rp-registry", "hsmAccess"], True),
         "application workload and may not mount direct HSM"),
        ("transparency-service direct HSM access rejected",
         mutated(["services", "transparency-service", "hsmAccess"], True),
         "application workload and may not mount direct HSM"),
        ("witness-service direct HSM access rejected",
         mutated(["services", "witness-service", "hsmAccess"], True),
         "application workload and may not mount direct HSM"),
        ("trust-publication archive on EBS gp3 rejected",
         mutated(["services", "trust-publication", "archivePvc", "storageClassName"], "bgow-encrypted-gp3"),
         "EBS/gp3"),
        ("trust-publication ReadOnlyMany archive PVC rejected on EFS CSI",
         mutated(["services", "trust-publication", "archivePvc", "accessMode"], "ReadOnlyMany"),
         "ReadWriteMany"),
        ("trust-publication EFS StorageClass equal gidRangeStart/gidRangeEnd rejected",
         mutated(["global", "trustArchiveStorage", "gidRangeEnd"], "10001"),
         "gidRangeEnd"),
        ("trust-publication Secret mount for 30-day archive rejected",
         mutated(["services", "trust-publication", "secretMounts"], [{"name": "archive", "secretName": "bgow-trust", "mountPath": "/etc/bgow/trust-archive/bootstrap.jws", "subPath": "bootstrap.jws"}]),
         "archivePvc"),
        ("trust-publication missing .prepared-final archive file rejected",
         mutated(["services", "trust-publication", "archivePvc", "files"], ["bootstrap.jws", "bootstrap-signer.spki", "projection-chain.json", "time-chain.json"]),
         "time-chain.json.prepared-final"),
        ("TLS 1.3 ChaCha20-Poly1305 cipher suite rejected",
         mutated(["global", "ingress", "tlsCipherSuites"], "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"),
         "AES-GCM"),
        ("production exportable k8s-secret edge TLS custody rejected",
         mutated(["global", "ingress", "edgeTlsCustody"], "k8s-secret"),
         "hsm-edge"),
        ("production hsm-edge without sslRejectHandshake rejected",
         mutated(["global", "ingress", "hsmEdge", "sslRejectHandshake"], False),
         "sslRejectHandshake"),
        ("production hsm-edge with NGINX 1.27.1 (stock ingress-nginx v1.15.1) rejected",
         mutated(["global", "ingress", "hsmEdge", "nginxVersion"], "1.27.1"),
         "1.29.0"),
        ("Gateway API v1.4.0 standard channel with sessionPersistence rejected",
         deep_merge(base, {"global": {"ingress": {"gatewayApi": {"enabled": True, "crdVersion": "v1.4.0", "channel": "standard"}}}}),
         "experimental"),
        ("witness broker unprefixed BGOW_BROKER_DOMAIN rejected",
         mutated(["services", "ops-keys-witness-audit", "env", "BGOW_BROKER_DOMAIN"], "audit", base),
         "witness-audit"),
        ("operator-portal module missing TCP 8444 backend egress rejected",
         mutated(["services", "operator-portal", "modules", "audit", "extraEgress"], [], base),
         "8444"),
        ("production exposed service with exportable tlsSecretName rejected",
         mutated(["services", "trust-publication", "ingress", "tlsSecretName"], "prod-trust-publication-tls"),
         "tlsSecretName"),
        ("operator-portal enabled in production rejected",
         mutated(["services", "operator-portal", "enabled"], True),
         "must remain disabled in production"),
        ("operator-portal unregistered operator.bg-open-wallet.test host rejected",
         mutated(["services", "operator-portal", "ingress", "host"], "operator.bg-open-wallet.test", base),
         "canonical SYNTHETIC_FULL_V1"),
        ("operator-portal missing 5th canonical authority rejected",
         mutated(["services", "operator-portal", "ingress", "hosts"], ["audit.operator.bg-open-wallet.test"], base),
         "canonical SYNTHETIC_FULL_V1"),
        ("operator-portal non-.test host rejected",
         mutated(["services", "operator-portal", "ingress", "host"], "ops.wallet.egov.bg", base),
         "canonical SYNTHETIC_FULL_V1"),
        ("operator-portal plaintext HTTP backend rejected",
         mutated(["services", "operator-portal", "ingress", "backendProtocol"], "HTTP", base),
         "backendProtocol"),
        ("operator-portal multi-replica without sticky affinity rejected",
         mutated(["services", "operator-portal", "ingress", "sessionAffinity", "enabled"], False, base),
         "sessionAffinity"),
        ("operator-portal missing --serve-static=true arg rejected",
         mutated(["services", "operator-portal", "args"], ["--tls=true"], base),
         "--serve-static=true"),
        ("operator-portal missing mTLS client auth env rejected",
         mutated(["services", "operator-portal", "env", "OPERATOR_TLS_CLIENT_AUTH"], "none", base),
         "OPERATOR_TLS_CLIENT_AUTH=require"),
        ("operator-portal httpGet probe incompatible with mTLS rejected",
         mutated(["services", "operator-portal", "probes", "type"], "httpGet", base),
         "tcpSocket"),
        ("wallet-provider root ingress path exposing /internal/ rejected",
         mutated(["services", "wallet-provider", "ingress", "paths"], ["/"], base),
         "exclude / and /internal/"),
        ("wallet-provider explicit /internal/v1/issuer-nonces path rejected",
         mutated(["services", "wallet-provider", "ingress", "paths"], ["/v1/bootstrap", "/internal/v1/issuer-nonces"], base),
         "exclude / and /internal/"),
        ("attestation-provider plaintext http PoA callback URL rejected",
         deep_merge(base, {"services": {"attestation-provider": {"enabled": True, "env": {"BGOW_WP_INTERNAL_BASE_URL": "http://bgow-wallet-provider:8080"}}}}),
         "must use https://"),
        ("rp-registry missing BGOW_RPREG_PROFILE_ID=synthetic-full-v1 rejected",
         mutated(["services", "rp-registry", "env", "BGOW_RPREG_PROFILE_ID"], "onboarding-synthetic-v1"),
         "BGOW_RPREG_PROFILE_ID=synthetic-full-v1"),
        ("rp-registry root ingress path exposing /v1/admin rejected",
         mutated(["services", "rp-registry", "ingress", "paths"], ["/"]),
         "/v1/admin/"),
        ("rp-registry explicit /v1/admin/ ingress path rejected",
         mutated(["services", "rp-registry", "ingress", "paths"], ["/rp-registry/", "/v1/admin/"]),
         "/v1/admin/"),
        ("extraEgress external TCP 443 with empty externalHttpsCidrs", deep_merge(production, {
            "global": {"networkPolicy": {"externalHttpsCidrs": []}},
            "services": {"transparency-service": {"extraEgress": [{
                "to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}],
                "ports": [{"protocol": "TCP", "port": 443}],
            }]}},
        }), "externalHttpsCidrs"),
        ("extraEgress external omitted ports with empty externalHttpsCidrs", deep_merge(production, {
            "global": {"networkPolicy": {"externalHttpsCidrs": []}},
            "services": {"transparency-service": {"extraEgress": [{
                "to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}],
            }]}},
        }), "externalHttpsCidrs"),
        ("extraEgress external named https port with empty externalHttpsCidrs", deep_merge(production, {
            "global": {"networkPolicy": {"externalHttpsCidrs": []}},
            "services": {"transparency-service": {"extraEgress": [{
                "to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}],
                "ports": [{"protocol": "TCP", "port": "https"}],
            }]}},
        }), "externalHttpsCidrs"),
        ("extraEgress external port range covering 443 with empty externalHttpsCidrs", deep_merge(production, {
            "global": {"networkPolicy": {"externalHttpsCidrs": []}},
            "services": {"transparency-service": {"extraEgress": [{
                "to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}],
                "ports": [{"protocol": "TCP", "port": 440, "endPort": 445}],
            }]}},
        }), "externalHttpsCidrs"),
        ("extraEgress 10.0.0.0/7 without except with empty externalHttpsCidrs", deep_merge(production, {
            "global": {"networkPolicy": {"externalHttpsCidrs": []}},
            "services": {"transparency-service": {"extraEgress": [{
                "to": [{"ipBlock": {"cidr": "10.0.0.0/7"}}],
                "ports": [{"protocol": "TCP", "port": 443}],
            }]}},
        }), "externalHttpsCidrs"),
        ("externalHttpsCidrs inside excluded private CIDR",
         mutated(["global", "networkPolicy", "externalHttpsCidrs"], ["10.50.0.0/16"], external_https),
         "excluded by externalHttpsExceptCidrs"),
        ("selfcare disjoint CIDR", mutated(
            ["global", "ingress", "selfcareTrustedProxyCidr"], "192.0.2.0/24", selfcare_ready), "covering the ingress peers"),
        ("duplicated selfcare CIDR", deep_merge(selfcare_ready, {"services": {"selfcare-portal": {
            "extraEnv": [{"name": "BGOW_SELFCARE_TRUSTED_INGRESS_CIDR", "value": "192.0.2.0/24"}],
        }}}), "cannot override chart-managed BGOW_SELFCARE_TRUSTED_INGRESS_CIDR"),
        ("wrong selfcare proxy destination", mutated(
            ["services", "selfcare-portal", "trustedProxyCidrsEnv"], "BGOW_SELFCARE_UPSTREAM_CA_FILE", selfcare_ready),
         "trustedProxyCidrsEnv must be BGOW_SELFCARE_TRUSTED_INGRESS_CIDR"),
        ("wallet-provider overrides selfcare host", deep_merge(selfcare_ready, {"services": {"wallet-provider": {
            "env": {"BGOW_SELFCARE_HOST": "unrelated.wallet.egov.bg"},
        }}}), "cannot override chart-managed BGOW_SELFCARE_HOST"),
        ("wallet-provider proxy collides with selfcare host", mutated(
            ["services", "wallet-provider", "trustedProxyCidrsEnv"], "BGOW_SELFCARE_HOST", db_ready),
         "trustedProxyCidrsEnv must be BGOW_WP_TRUSTED_PROXY_CIDRS"),
        ("duplicate pod environment variable", deep_merge(db_ready, {"services": {"wallet-provider": {
            "extraEnv": [{"name": "BGOW_ENVIRONMENT", "value": "production"}],
        }}}), "duplicate environment variable"),
        ("disabled wallet-provider target with truncated Service name",
         mutated(["services", "wallet-provider", "enabled"], False, long_upstreams), "pointing to disabled Service wallet-provider"),
    ]
    for host in ("", "selfcare.wallet.test", "selfcare..wallet.egov.bg", "selfcare.wallet.123"):
        variant = deep_merge(db_ready, {"services": {"selfcare-portal": {"enabled": False, "ingress": {"host": host}}}})
        selfcare_mutations.append((f"wallet-provider with disabled portal and host {host!r}", variant,
                                   "requires BGOW_SELFCARE_HOST to be a valid non-.test DNS hostname"))

    mutations: list[tuple[str, dict]] = [
        ("public trust worker mode", mutated(["services", "trust-publication", "env", "BGOW_TRUST_READ_ONLY"], "false")),
        ("public trust HSM access", mutated(["services", "trust-publication", "hsmAccess"], True)),
        ("public trust external HTTPS", mutated(["services", "trust-publication", "egressExternalHttps"], True)),
        ("empty service digest", mutated(["services", "transparency-service", "image", "digest"], "")),
        ("periodic placeholder digest", mutated(["services", "witness-service", "image", "digest"], "sha256:" + "ab" * 32)),
        ("filler placeholder digest", mutated(["services", "rp-registry", "image", "digest"], "sha256:deadbeef" + "1f2e3d4c" * 7)),
        ("run placeholder digest", mutated(["services", "trust-publication", "image", "digest"], "sha256:" + "7a91" + "0" * 12 + "c3d2" * 12)),
        ("tagged repository", mutated(["services", "rp-registry", "image", "repository"], "rp-registry:latest")),
        ("empty HSM client digest", mutated(["global", "hsm", "client", "image", "digest"], "", hsm_ready)),
        ("SoftHSM library", mutated(["global", "hsm", "libraryPath"], "/usr/lib/softhsm/libsofthsm2.so")),
        ("SoftHSM enabled", mutated(["global", "hsm", "softHsmEnabled"], True)),
        ("SoftHSM not forbidden", mutated(["global", "hsm", "forbidSoftHsm"], False)),
        ("empty PostgreSQL CIDRs", mutated(["global", "postgres", "cidrs"], [], db_ready)),
        ("empty HSM cluster CIDRs", mutated(["global", "hsm", "clusterCidrs"], [], hsm_ready)),
        ("malformed witness pod SG", mutated(["global", "hsm", "witness", "podSecurityGroupId"], "not-a-sg")),
        ("exposed service without trusted proxy variable", mutated(["services", "verifier", "trustedProxyCidrsEnv"], "")),
        ("invalid trusted proxy variable name", mutated(["services", "rp-registry", "trustedProxyCidrsEnv"], "bad name")),
        ("unreviewed trusted proxy exemption", deep_merge(production, {"services": {"verifier": {
            "trustedProxyCidrsEnv": "", "trustedProxyCidrsExemptReason": "requests bypass peer checks",
        }}})),
        ("mixed-case production environment", mutated(["global", "environment"], "Production")),
        ("unknown environment", mutated(["global", "environment"], "prod")),
        ("empty environment", mutated(["global", "environment"], "")),
        ("selfcare comma-separated CIDRs", mutated(["global", "ingress", "selfcareTrustedProxyCidr"], "10.50.10.0/24,10.50.11.0/24", selfcare_ready)),
        ("empty HSM endpoints", mutated(["global", "hsm", "endpoints"], [], hsm_ready)),
        ("empty trusted proxies", mutated(["global", "ingress", "trustedProxyCidrs"], [], db_ready)),
        ("trust every proxy", mutated(["global", "ingress", "trustedProxyCidrs"], ["0.0.0.0/0"])),
        ("PostgreSQL host with port", mutated(["global", "postgres", "host"], "db.internal:5432", db_ready)),
        ("missing KMS key", mutated(["global", "persistence", "storageClass", "kmsKeyId"], "")),
        ("pending service enabled", mutated(["services", "pid-provider", "enabled"], True)),
        ("pending ops-keys enabled", mutated(["services", "ops-keys", "enabled"], True)),
        ("pending wallet-provider enabled", mutated(["services", "wallet-provider", "enabled"], True)),
        ("pending selfcare enabled", mutated(["services", "selfcare-portal", "productionReady"], False, selfcare_ready)),
        ("second StatefulSet writer", mutated(["services", "transparency-service", "replicaCount"], 2)),
        ("ops-keys on witness cluster", mutated(["services", "ops-keys", "hsmCluster"], "witness", hsm_ready)),
        ("fixed selfcare listener port", mutated(["services", "selfcare-portal", "port"], 8180, selfcare_ready)),
        ("fractional fixed ops-keys port", mutated(["services", "ops-keys", "port"], 8443.5, base)),
        ("fractional configurable witness port", mutated(["services", "witness-service", "port"], 8080.5)),
        ("out-of-range port 0", mutated(["services", "witness-service", "port"], 0)),
        ("impossible IPv4 CloudHSM endpoint", mutated(["global", "hsm", "endpoints"], ["999.0.0.1"], hsm_ready)),
        ("leading-zero IPv4 CloudHSM endpoint", mutated(["global", "hsm", "endpoints"], ["10.01.0.1"], hsm_ready)),
        ("impossible IPv4 trustedProxyCidrs", mutated(["global", "ingress", "trustedProxyCidrs"], ["999.0.0.0/8"])),
        ("leading-zero IPv4 trustedProxyCidrs", mutated(["global", "ingress", "trustedProxyCidrs"], ["10.01.0.0/16"])),
        ("impossible IPv4 HSM clusterCidrs", mutated(["global", "hsm", "clusterCidrs"], ["999.0.0.0/8"])),
        ("impossible IPv4 witness HSM clusterCidrs", mutated(["global", "hsm", "witness", "clusterCidrs"], ["999.0.0.0/8"])),
        ("impossible IPv4 PostgreSQL cidrs", mutated(["global", "postgres", "cidrs"], ["999.0.0.0/8"], db_ready)),
        ("impossible IPv4 extraEgress ipBlock cidr", mutated(
            ["services", "transparency-service", "extraEgress"], [{"to": [{"ipBlock": {"cidr": "999.0.0.0/8"}}], "ports": [{"port": 443}]}])),
        ("destinationless extra egress", mutated(
            ["services", "transparency-service", "extraEgress"], [{"to": None, "ports": [{"port": 443}]}])),
        ("empty extraEgress NetworkPolicy peer on TCP 8080", mutated(
            ["services", "transparency-service", "extraEgress"], [{"to": [{}], "ports": [{"port": 8080}]}])),
        ("extraEgress ipBlock with podSelector", mutated(
            ["services", "transparency-service", "extraEgress"],
            [{"to": [{"ipBlock": {"cidr": "10.40.32.0/24"}, "podSelector": {}}], "ports": [{"port": 8080}]}])),
        ("extraEgress ipBlock with namespaceSelector", mutated(
            ["services", "transparency-service", "extraEgress"],
            [{"to": [{"ipBlock": {"cidr": "10.40.32.0/24"}, "namespaceSelector": {}}], "ports": [{"port": 8080}]}])),
        ("PSA baseline", mutated(["global", "podSecurity", "enforce"], "baseline")),
    ]
    for label, variant in mutations:
        findings.check(bool(render_guard_failures(variant)), f"render mutation '{label}' did not fail closed")
    for label, variant, expected in selfcare_mutations:
        failures = render_guard_failures(variant)
        findings.check(any(expected in failure for failure in failures), f"render mutation '{label}' produced {failures}")
    for digest in ("sha256:" + "0" * 64, "sha256:" + "deadbeef" * 8, "sha256:0123456789" + "a1b2" * 13 + "c3"):
        findings.check(is_placeholder_digest(digest), f"is_placeholder_digest missed {digest}")

    if helm:
        def verify_rendered_deployment(output: str, values: dict, label: str) -> list[dict]:
            documents = [doc for doc in yaml.load_all(output, Loader=UniqueKeyLoader) if doc]
            failures = rendered_deployment_failures(documents, values)
            findings.check(not failures, f"helm template {label}: {failures}")
            return documents

        def verify_selfcare_pod_env(output: str, values: dict) -> None:
            host = values["services"]["selfcare-portal"]["ingress"]["host"]
            documents = [doc for doc in yaml.load_all(output, Loader=UniqueKeyLoader) if doc]
            for component in ("selfcare-portal", "wallet-provider"):
                pods = [doc["spec"]["template"]["spec"]["containers"][0] for doc in documents
                        if doc["kind"] in {"Deployment", "StatefulSet"}
                        and doc["metadata"]["labels"]["app.kubernetes.io/component"] == component]
                env = [entry for pod in pods for entry in pod.get("env", [])]
                expected = {"BGOW_SELFCARE_HOST": host}
                if component == "selfcare-portal":
                    expected["BGOW_SELFCARE_TRUSTED_INGRESS_CIDR"] = values["global"]["ingress"]["selfcareTrustedProxyCidr"]
                for name, value in expected.items():
                    findings.check(len(pods) == 1 and [entry.get("value") for entry in env if entry.get("name") == name] == [value],
                                   f"helm template: {component} must emit {name}={value!r} exactly once")

        for label, value_files in (("defaults", []), ("values-production + CI fixture", [PRODUCTION_VALUES, CI_FIXTURE])):
            command = [helm, "lint", str(CHART), "--namespace", NAMESPACE]
            for value_file in value_files:
                command += ["-f", str(value_file)]
            lint = subprocess.run(command, capture_output=True, text=True, check=False)
            findings.check(lint.returncode == 0, f"helm lint ({label}) failed: {(lint.stdout + lint.stderr)[-600:]}")
        defaults_ok, defaults_output = helm_template(helm, [])
        findings.check(defaults_ok, f"helm template defaults failed: {defaults_output if not defaults_ok else ''}")
        if defaults_ok:
            verify_selfcare_pod_env(defaults_output, base)
            documents = verify_rendered_deployment(defaults_output, base, "defaults")
            failures = rendered_upstream_failures(documents, base)
            findings.check(not failures, f"helm template defaults: {failures}")
        ok, output = helm_template(helm, [PRODUCTION_VALUES, CI_FIXTURE])
        findings.check(ok, f"helm template values-production + CI fixture failed: {output if not ok else ''}")
        if ok:
            documents = verify_rendered_deployment(output, production, "production")
            failures = rendered_upstream_failures(documents, production)
            findings.check(not failures, f"helm template production: {failures}")
            storage_ok, storage_output = helm_template(helm, [PRODUCTION_VALUES, CI_FIXTURE],
                                                       extra_args=["--show-only", "templates/storageclass.yaml"])
            bootstrap = [doc for doc in yaml.load_all(storage_output, Loader=UniqueKeyLoader) if doc] if storage_ok else []
            findings.check(storage_ok and len(bootstrap) == 2
                           and bootstrap == [doc for doc in documents if doc["kind"] == "StorageClass"],
                           "helm template: the bootstrap command must render the exact StorageClasses (EBS gp3 + EFS trust archive) adopted in production")
            groups = [doc for doc in documents if doc["kind"] == "SecurityGroupPolicy"]
            witness = next((doc for doc in documents if doc["kind"] == "StatefulSet"
                            and doc["metadata"]["name"].endswith("-witness-service")), None)
            sgp_components = {
                (doc.get("spec") or {}).get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
                for doc in groups
            }
            findings.check(
                len(groups) == 3 and witness is not None
                and all(not _rendered_policy_selects(g_doc, witness, NAMESPACE) for g_doc in groups)
                and sgp_components == HSM_WITNESS_BROKER_SERVICES,
                f"helm template: SecurityGroupPolicies must target the 3 witness brokers {sorted(HSM_WITNESS_BROKER_SERVICES)}, not witness-service application pods (got {sorted(c or '' for c in sgp_components)})",
            )
            eff_production_services = _effective_services(production)
            for doc in documents:
                if doc["kind"] not in {"Deployment", "StatefulSet"}:
                    continue
                pod = doc["spec"]["template"]
                component = pod["metadata"]["labels"]["app.kubernetes.io/component"]
                service = eff_production_services[component]
                env = pod["spec"]["containers"][0].get("env", [])
                proxy = service.get("trustedProxyCidrsEnv")
                if proxy:
                    ingress = production["global"]["ingress"]
                    expected = ",".join(ingress["trustedProxyCidrs"])
                    findings.check([item.get("value") for item in env if item.get("name") == proxy] == [expected],
                                   f"helm template: {component} does not emit exactly the launcher proxy variable")
                if service.get("hsmAccess"):
                    denied = [item.get("value") for item in env if item.get("name") == "BGOW_HSM_FORBID_SOFTHSM"]
                    findings.check(denied == ["true"], f"helm template: {component} does not deny SoftHSM")
        ok, _ = helm_template(helm, [PRODUCTION_VALUES])
        findings.check(not ok, "helm template values-production without inputs rendered instead of failing closed")
        managed_controller = deep_merge(production, {"global": {"ingress": {"manageControllerConfigMap": True}}})
        ok, output = helm_template(helm, [PRODUCTION_VALUES, CI_FIXTURE], extra_args=["--set", "global.ingress.manageControllerConfigMap=true"])
        findings.check(ok, "helm template: production with a managed ingress-nginx ConfigMap must render")
        if ok:
            verify_rendered_deployment(output, managed_controller, "production with managed ingress-nginx")
        staging_sg_values = deep_merge(base, {"global": {"hsm": {"witness": {"podSecurityGroupId": "sg-0123456789abcdef0"}}}})
        ok, output = helm_template(helm, [], extra_args=["--set", "global.hsm.witness.podSecurityGroupId=sg-0123456789abcdef0"])
        findings.check(ok, f"helm template: staging CloudHSM witness SecurityGroupPolicy failed: {output if not ok else ''}")
        if ok:
            staging_sg_docs = verify_rendered_deployment(output, staging_sg_values, "staging with CloudHSM witness SG")
            staging_sgps = [d for d in staging_sg_docs if d["kind"] == "SecurityGroupPolicy"]
            findings.check(
                len(staging_sgps) == 3,
                f"helm template: staging CloudHSM with podSecurityGroupId must render all 3 witness broker SecurityGroupPolicies (got {len(staging_sgps)})",
            )
        prod_gw_v14 = deep_merge(production, {"global": {"ingress": {"gatewayApi": {"enabled": True, "crdVersion": "v1.4.0", "channel": "standard"}}}})
        ok, output = helm_template(
            helm, [PRODUCTION_VALUES, CI_FIXTURE],
            extra_args=[
                "--set", "global.ingress.gatewayApi.enabled=true",
                "--set", "global.ingress.gatewayApi.crdVersion=v1.4.0",
                "--set", "global.ingress.gatewayApi.channel=standard",
            ],
        )
        findings.check(ok, f"helm template: production Gateway API v1.4.0 standard failed: {output if not ok else ''}")
        if ok:
            gw_v14_docs = verify_rendered_deployment(output, prod_gw_v14, "production Gateway API v1.4.0 standard")
            btp_apis = {d.get("apiVersion") for d in gw_v14_docs if d.get("kind") == "BackendTLSPolicy"}
            findings.check(
                btp_apis == {"gateway.networking.k8s.io/v1"},
                f"helm template: Gateway API v1.4.0 standard must render gateway.networking.k8s.io/v1 BackendTLSPolicy (got {btp_apis!r})",
            )
        with tempfile.TemporaryDirectory() as scratch:
            preinstall = Path(scratch) / "witness-preinstall.yaml"
            preinstall.write_text(yaml.safe_dump({"services": {
                name: {"enabled": False} for name in ("witness-service", "transparency-service")
            }}), encoding="utf-8")
            ok, output = helm_template(helm, [PRODUCTION_VALUES, CI_FIXTURE, preinstall])
            preinstall_docs = [doc for doc in yaml.load_all(output, Loader=UniqueKeyLoader) if doc] if ok else []
            findings.check(
                any(doc["kind"] == "SecurityGroupPolicy" for doc in preinstall_docs)
                and not any(doc["kind"] == "StatefulSet" and doc["metadata"]["name"].endswith("-witness-service")
                            for doc in preinstall_docs),
                "helm template: first install must create the witness SecurityGroupPolicy before the witness pod",
            )
            baseline_file = Path(scratch) / "db-ready.yaml"
            baseline_file.write_text(yaml.safe_dump(db_ready), encoding="utf-8")
            ok, error = helm_template(helm, [baseline_file])
            findings.check(ok, f"helm template ready-wallet-provider baseline failed: {error}")
            baseline_file.write_text(yaml.safe_dump(selfcare_ready), encoding="utf-8")
            ok, output = helm_template(helm, [baseline_file])
            findings.check(ok, f"helm template ready-selfcare baseline failed: {output if not ok else ''}")
            if ok:
                verify_selfcare_pod_env(output, selfcare_ready)
            all_enabled = {}
            all_allowed_ports = {8080, 8443}
            for offset, (name, config) in enumerate(base["services"].items()):
                all_enabled[name] = {"enabled": True}
                if name in LISTENER_ENV:
                    custom_port = 8200 + offset
                    all_enabled[name]["port"] = custom_port
                    if (config.get("ingress") or {}).get("exposed"):
                        all_allowed_ports.add(custom_port)
            variant = deep_merge(base, {
                "global": {"networkPolicy": {"ingressAllowedPorts": sorted(all_allowed_ports)}},
                "services": all_enabled,
            })
            baseline_file.write_text(yaml.safe_dump(variant), encoding="utf-8")
            ok, output = helm_template(helm, [baseline_file])
            findings.check(ok, f"helm template all service listeners failed: {output if not ok else ''}")
            if ok:
                verify_rendered_deployment(output, variant, "all service listeners")
            for cidrs in ([], None, ["203.0.113.0/24"]):
                variant = mutated(["global", "networkPolicy", "externalHttpsCidrs"], cidrs, external_https)
                baseline_file.write_text(yaml.safe_dump(variant), encoding="utf-8")
                ok, output = helm_template(helm, [baseline_file])
                findings.check(ok, f"helm template externalHttpsCidrs={cidrs!r} failed: {output if not ok else ''}")
                if ok:
                    docs = verify_rendered_deployment(output, variant, f"externalHttpsCidrs={cidrs!r}")
                    if cidrs == ["203.0.113.0/24"]:
                        external_np = next((d for d in docs if d["kind"] == "NetworkPolicy"
                                          and (d["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == "transparency-service"), None)
                        ext_blocks = [peer["ipBlock"] for rule in (external_np or {}).get("spec", {}).get("egress", [])
                                      if permits_tcp_port(rule, 443) for peer in rule.get("to") or [] if "ipBlock" in peer]
                        findings.check(ext_blocks == [{"cidr": "203.0.113.0/24"}],
                                       f"helm template narrowed externalHttpsCidrs rendered invalid ipBlock {ext_blocks}")
            baseline_file.write_text(yaml.safe_dump(internal_except_egress), encoding="utf-8")
            ok, output = helm_template(helm, [baseline_file])
            findings.check(ok, f"helm template 10.0.0.0/7 minus 11.0.0.0/8 internal extraEgress failed: {output if not ok else ''}")
            if ok:
                verify_rendered_deployment(output, internal_except_egress, "10.0.0.0/7 minus 11.0.0.0/8")
            ok, output = helm_template(helm, [], release="yes", extra_args=["--set-string", "nameOverride=true"])
            findings.check(ok, f"helm template release=yes nameOverride=true failed: {output if not ok else ''}")
            if ok:
                bool_docs = [doc for doc in yaml.load_all(output, Loader=UniqueKeyLoader) if doc]
                bool_values = deep_merge(base, {"nameOverride": "true"})
                bool_failures = rendered_deployment_failures(bool_docs, bool_values, release="yes")
                findings.check(not bool_failures, f"helm template release=yes nameOverride=true: {bool_failures}")
            baseline_file.write_text(yaml.safe_dump(independent_upstream), encoding="utf-8")
            ok, error = helm_template(helm, [baseline_file])
            findings.check(ok, f"helm template rejected an upstream in a different namespace: {error if not ok else ''}")
            earlier_secrets = set()
            for prefix in ("a" * 37, "bgow-" + "a" * 34, long_fullname, long_fullname + "b" * 14, long_fullname + "b" * 13 + "c"):
                variant = {**long_upstreams, "fullnameOverride": prefix}
                baseline_file.write_text(yaml.safe_dump(variant), encoding="utf-8")
                ok, output = helm_template(helm, [baseline_file])
                findings.check(ok, f"helm template failed with fullnameOverride {prefix!r}: {output if not ok else ''}")
                if not ok:
                    continue
                documents = verify_rendered_deployment(output, variant, f"{len(prefix)}-character fullnameOverride")
                resources = [(doc["kind"], doc["metadata"].get("namespace"), doc["metadata"]["name"]) for doc in documents]
                findings.check(len(resources) == len(set(resources)),
                               f"helm template: duplicate resources for fullnameOverride {prefix!r}")
                upstream_failures = rendered_upstream_failures(documents, variant)
                findings.check(not upstream_failures, f"helm template custom ports: {upstream_failures}")
                ports = {doc["metadata"]["labels"]["app.kubernetes.io/component"]: doc["spec"]["ports"][0]["port"]
                         for doc in documents if doc["kind"] == "Service" and doc["spec"].get("clusterIP") != "None"}
                findings.check(all(ports.get(target) == port for target, port in custom_ports.items()),
                               f"helm template: incorrect Service ports {ports}")
                policies = {doc["metadata"].get("labels", {}).get("app.kubernetes.io/component"): doc["spec"]
                            for doc in documents if doc["kind"] == "NetworkPolicy"}
                for service, _, target, _ in default_upstreams:
                    ports = [port["port"] for rule in policies.get(service, {}).get("egress", [])
                             if any(peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
                                    == target for peer in _peers(rule, "to"))
                             for port in rule.get("ports", [])]
                    findings.check(ports == [custom_ports[target]],
                                   f"helm template: {service} policy allows {target} ports {ports}")
                workloads_by_component = rendered_workloads(documents)
                eff_variant_services = _effective_services(variant)
                secrets = {component: rendered_generated_secrets(pod, eff_variant_services[component])
                           for component, pod in workloads_by_component.items()}
                for component, pod in workloads_by_component.items():
                    if eff_variant_services[component].get("hsmAccess"):
                        tf_sa = helm_suffixed_name(prefix, component)
                        tf_secret = helm_suffixed_name(prefix, f"{component}-hsm-mtls")
                        findings.check(
                            pod.get("serviceAccountName") == tf_sa and secrets[component].get("hsm-mtls") == tf_secret,
                            f"helm template: {component} HSM SA/Secret diverged from Terraform for prefix {prefix!r}",
                        )
                witness = secrets.get("witness-service", {})
                findings.check(set(witness) == {"tls", "env"},
                               f"helm template: witness-service application pod must use only tls and env Secrets (no direct HSM Secrets), got {witness}")
                names = [name for refs in secrets.values() for name in refs.values()]
                findings.check(
                    len(names) == len(set(names)) and earlier_secrets.isdisjoint(names) and all(
                        re.fullmatch(DNS_LABEL, name) and name.endswith(f"-{component}-{purpose}")
                        for component, refs in secrets.items() for purpose, name in refs.items()
                    ),
                    f"helm template: invalid or colliding per-service Secret names for fullnameOverride {prefix!r}: {secrets}",
                )
                earlier_secrets.update(names)
            for label, variant in mutations:
                variant_file = Path(scratch) / "variant.yaml"
                variant_file.write_text(yaml.safe_dump(variant), encoding="utf-8")
                ok, _ = helm_template(helm, [variant_file])
                findings.check(not ok, f"helm template mutation '{label}' rendered instead of failing closed")
            for label, variant, expected in selfcare_mutations:
                variant_file.write_text(yaml.safe_dump(variant), encoding="utf-8")
                ok, error = helm_template(helm, [variant_file])
                findings.check(not ok and expected in error, f"helm template mutation '{label}' produced {error if not ok else 'a render'}")
        print("helm: lint, template render and negative mutations ran")


def check_android_demo(findings: Findings) -> None:
    """Run the demo entry point with an inert SDK and capture both Gradle invocations."""
    with tempfile.TemporaryDirectory(prefix="bgow-android-demo-") as directory:
        root = Path(directory)
        script = root / "scripts/demo/build-android-apks.sh"
        script.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "scripts/demo/build-android-apks.sh", script)
        jdk, sdk, gradle = root / "jdk", root / "sdk", root / "gradle"
        (jdk / "bin").mkdir(parents=True)
        (jdk / "bin/java").touch(mode=0o755)
        (jdk / "release").write_text('JAVA_VERSION="21.0.8"\nIMPLEMENTOR="Eclipse Adoptium"\n', encoding="utf-8")
        (sdk / "platforms/android-37").mkdir(parents=True)
        (sdk / "platforms/android-37/android.jar").touch()
        (sdk / "build-tools/37.0.0").mkdir(parents=True)
        (sdk / "build-tools/37.0.0/aapt2").touch(mode=0o755)
        anchors = root / "trust anchors"
        anchors.mkdir()
        gradle.write_text("""#!/usr/bin/env bash
set -eu
if [[ " $* " == *' --version '* ]]; then
  printf '%s\\n' 'Gradle 9.5.0'
  exit 0
fi
printf '%s\\n' "$@" >> "$BGOW_DEMO_ARGS_LOG"
for directory in apps/android-wallet/app/build/outputs/apk/{synthetic/debug,production/release} apps/verifier/android/build/outputs/apk/debug; do
  mkdir -p "$directory"
  printf '%s\\n' fixture > "$directory/test.apk"
done
""", encoding="utf-8")
        gradle.chmod(0o755)
        log = root / "args.log"
        env = {**os.environ, "BGOW_ANDROID_JAVA_HOME": str(jdk), "BGOW_ANDROID_SDK_ROOT": str(sdk),
               "BGOW_ANDROID_GRADLE": str(gradle), "BGOW_DEMO_ARGS_LOG": str(log)}
        # The script must override an inherited waiver when provisioning is requested.
        env["BGOW_ALLOW_MISSING_TRUST_ANCHORS"] = "true"
        for anchor_dir in ("", anchors.name):
            log.write_text("", encoding="utf-8")
            result = subprocess.run(
                ["bash", str(script)], cwd=root, env={**env, "BGOW_TRUST_ANCHORS_DIR": anchor_dir},
                capture_output=True, text=True, check=False,
            )
            arguments = log.read_text(encoding="utf-8").splitlines()
            warning = "without provisioned trust anchors" in result.stderr
            if anchor_dir:
                valid = (arguments.count(f"-PbgowTrustAnchorsDir={anchors}") == 2 and
                         arguments.count("-PbgowAllowMissingTrustAnchors=false") == 2 and not warning)
            else:
                valid = arguments.count("-PbgowAllowMissingTrustAnchors=true") == 2 and warning
            findings.check(result.returncode == 0 and valid,
                           f"Android demo mode {anchor_dir or 'without anchors'} failed: {result.stderr}")


def check_regression_tests(findings: Findings) -> None:
    suite = unittest.defaultTestLoader.discover(str(Path(__file__).parent), pattern="test_verify_deploy.py")
    result = unittest.TextTestRunner().run(suite)
    if result.wasSuccessful() and result.testsRun:
        findings.passed += result.testsRun
    else:
        findings.check(False, "deployment regression suite failed or did not run any tests")


def main(argv: list[str] | None = None) -> int:
    global TERRAFORM
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--terraform-root", type=Path, default=TERRAFORM,
        help="Terraform root module to check (default: infra/deploy/terraform)",
    )
    parser.add_argument("--require-tools", action="store_true", help="Require Terraform, its offline provider mirror, and Helm")
    parser.add_argument("--strict-rendered-helm", action="store_true", help="Require the rendered Helm checks")
    arguments = parser.parse_args(argv)
    TERRAFORM = arguments.terraform_root.resolve()
    findings = Findings()
    terraform = shutil.which("terraform")
    helm = shutil.which("helm")
    mirror = provider_mirror()
    missing = missing_tools(terraform, mirror, helm)
    if arguments.require_tools:
        findings.check(not missing, f"--require-tools: missing {', '.join(missing)}")
    elif missing:
        print(f"WARNING: missing {', '.join(missing)}; running the available offline checks", file=sys.stderr)
    if arguments.strict_rendered_helm:
        findings.check(helm is not None, "--strict-rendered-helm: missing helm")
    for index, name in enumerate(missing_tools(None, None, None)):
        availability = ["terraform", Path("/mirror"), "helm"]
        availability[index] = None
        findings.check(missing_tools(*availability) == [name], f"tool availability mutation '{name}' was not reported")
    before_yaml = len(findings.items)
    yaml_inputs = [VALUES, PRODUCTION_VALUES, CI_FIXTURE, HSM_SLOTS, CHART / "Chart.yaml"]
    loaded: dict[Path, Any] = {}
    for path in yaml_inputs:
        try:
            loaded[path] = load_yaml(path)
            findings.check(True, "")
        except (OSError, yaml.YAMLError) as error:
            findings.check(False, f"yaml: {path.relative_to(ROOT)}: {error}")
    try:
        findings.check(bool(load_yaml_documents(PLATFORM_POLICIES)), f"yaml: {PLATFORM_POLICIES.relative_to(ROOT)} is empty")
    except (OSError, yaml.YAMLError) as error:
        findings.check(False, f"yaml: {PLATFORM_POLICIES.relative_to(ROOT)}: {error}")
    if len(findings.items) != before_yaml:
        print("\n".join(f"FAIL {item}" for item in findings.items))
        return 1
    base = loaded[VALUES]
    production_only = loaded[PRODUCTION_VALUES]
    overrides = loaded[CI_FIXTURE]
    production = deep_merge(base, production_only)
    production_fixture = deep_merge(production, overrides)

    checks: list[tuple[str, Callable[[], None]]] = [
        ("regression-tests", lambda: check_regression_tests(findings)),
        ("terraform", lambda: check_terraform(findings, production, terraform, mirror)),
        ("hsm-manifest", lambda: check_hsm_manifest(findings, production)),
        ("platform-network-policies", lambda: check_platform_policies(
            findings, production_fixture, base_values=base, production_values=production,
        )),
        ("production-fixture-network", lambda: check_fixture_network(findings, overrides)),
        ("readiness", lambda: check_readiness(findings, base, production_only, overrides)),
        ("selfcare-entrypoint", lambda: check_selfcare_entrypoint(findings)),
        ("spring-tls", lambda: check_spring_tls(findings, production)),
        ("render-guards", lambda: check_render_guards(findings, base, production_only, overrides, helm)),
        ("android-demo", lambda: check_android_demo(findings)),
    ]
    for name, check in checks:
        before = len(findings.items)
        try:
            check()
        except Exception as error:  # a malformed input is a finding, not a crash
            findings.check(False, f"{name}: {type(error).__name__}: {error}")
        print(f"{name}: {'ok' if len(findings.items) == before else 'FAILED'}")
    for item in findings.items:
        print(f"FAIL {item}")
    print(f"verify_deploy: {findings.passed} checks passed, {len(findings.items)} failed")
    return 1 if findings.items else 0


if __name__ == "__main__":
    sys.exit(main())
