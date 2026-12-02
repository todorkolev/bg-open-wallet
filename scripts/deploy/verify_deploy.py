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
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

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
NAMESPACE = "bg-open-wallet"

CERTIFIED_PKCS11_LIBRARIES = (
    "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so",
    "/opt/hsm/lib/libCryptoki2_64.so",
    "/opt/hsm/lib/libcs_pkcs11_R3.so",
    "/opt/hsm/lib/libcknfast.so",
)
CLOUDHSM_LIBRARY = "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
IPV4 = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")
IPV4_CIDR = re.compile(r"^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$")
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
    """Helm values merge: maps merge recursively, every other value replaces."""
    if isinstance(base, dict) and isinstance(override, dict):
        merged = dict(base)
        for key, value in override.items():
            merged[key] = deep_merge(base[key], value) if key in base else copy.deepcopy(value)
        return merged
    return copy.deepcopy(override)


# ---------------------------------------------------------------------- Terraform


def scan_hcl(text: str) -> tuple[str, str, str]:
    """Returns (code, blanked, expressions), all offset-preserving: comments are removed in every
    view; string and heredoc contents are blanked in the second; the third blanks only literal
    template text and keeps the ``${...}``/``%{...}`` interpolation expressions, so every
    reference an expression makes (including inside strings) stays visible."""
    code: list[str] = []
    blank: list[str] = []
    expr: list[str] = []
    i = 0
    n = len(text)

    def emit(ch: str, keep_in_blank: bool, keep_in_expr: bool | None = None) -> None:
        code.append(ch)
        blank.append(ch if keep_in_blank or ch == "\n" else " ")
        keep = keep_in_blank if keep_in_expr is None else keep_in_expr
        expr.append(ch if keep or ch == "\n" else " ")

    def template(start: int, end: int, terminator: str | None) -> int:
        """Emits template text from start; returns the index of the terminator (or end)."""
        k = start
        depth = 0
        while k < end:
            ch = text[k]
            if depth == 0 and terminator is not None and ch == terminator:
                return k
            if ch == "\\" and terminator is not None and k + 1 < end:
                emit(ch, False, depth > 0)
                emit(text[k + 1], False, depth > 0)
                k += 2
                continue
            if depth == 0 and (text.startswith("$${", k) or text.startswith("%%{", k)):
                for _ in range(3):
                    emit(text[k], False, False)
                    k += 1
                continue
            if text.startswith("${", k) or text.startswith("%{", k):
                depth += 1
                emit(text[k], False, depth > 1)
                emit("{", False, depth > 1)
                k += 2
                continue
            if depth and ch == "{":
                depth += 1
            elif depth and ch == "}":
                depth -= 1
                emit(ch, False, depth > 0)
                k += 1
                continue
            emit(ch, False, depth > 0)
            k += 1
        return k

    while i < n:
        c = text[i]
        if c == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                code.append(" ")
                blank.append(" ")
                expr.append(" ")
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for ch in text[i:end]:
                code.append("\n" if ch == "\n" else " ")
                blank.append("\n" if ch == "\n" else " ")
                expr.append("\n" if ch == "\n" else " ")
            i = end
            continue
        heredoc = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\n", text[i:])
        if heredoc:
            marker = heredoc.group(1)
            closing = re.compile(rf"^\s*{re.escape(marker)}\s*$", re.MULTILINE)
            body_start = i + heredoc.end()
            match = closing.search(text, body_start)
            body_end = n if match is None else match.start()
            end = n if match is None else match.end()
            for k in range(i, body_start):
                emit(text[k], True)
            template(body_start, body_end, None)
            for k in range(body_end, end):
                emit(text[k], True)
            i = end
            continue
        if c == '"':
            emit(c, True)
            i = template(i + 1, n, '"')
            if i < n:
                emit(text[i], True)
                i += 1
            continue
        emit(c, True)
        i += 1
    return "".join(code), "".join(blank), "".join(expr)


def blank_hcl(text: str) -> tuple[str, str]:
    """Returns (code, blanked): comments removed in both (offsets preserved);
    string and heredoc contents additionally blanked in the second."""
    code, blank, _ = scan_hcl(text)
    return code, blank


BLOCK_HEADER = re.compile(r'^(resource|data|module|output|variable|locals|provider|terraform)((?:\s+"[^"\n]*")*)\s*\{', re.MULTILINE)


def hcl_blocks(code: str, blank: str) -> list[tuple[str, list[str], str]]:
    blocks = []
    for header in BLOCK_HEADER.finditer(blank):
        open_index = header.end() - 1
        depth = 0
        close_index = len(blank)
        for k in range(open_index, len(blank)):
            if blank[k] == "{":
                depth += 1
            elif blank[k] == "}":
                depth -= 1
                if depth == 0:
                    close_index = k
                    break
        labels = re.findall(r'"([^"]*)"', code[header.start(2):header.end(2)])
        blocks.append((header.group(1), labels, code[open_index + 1:close_index]))
    return blocks


def block_node(kind: str, labels: list[str]) -> str | None:
    if kind == "resource" and len(labels) == 2:
        return f"{labels[0]}.{labels[1]}"
    if kind == "data" and len(labels) == 2:
        return f"data.{labels[0]}.{labels[1]}"
    if kind == "module" and labels:
        return f"module.{labels[0]}"
    return None


def find_cycle(graph: dict[str, set[str]]) -> list[str] | None:
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for target in sorted(graph.get(node, ())):
            if state.get(target) == 1:
                return stack[stack.index(target):] + [target]
            if state.get(target) is None:
                found = visit(target)
                if found:
                    return found
        stack.pop()
        state[node] = 2
        return None

    for node in sorted(graph):
        if state.get(node) is None:
            found = visit(node)
            if found:
                return found
    return None


def default_of(variables_tf: str, name: str) -> str | None:
    code, blank = blank_hcl(variables_tf)
    for kind, labels, body in hcl_blocks(code, blank):
        if kind == "variable" and labels == [name]:
            match = re.search(r'^\s*default\s*=\s*"([^"]*)"', body, re.MULTILINE)
            return match.group(1) if match else None
    return None


HCL_META_ARGUMENTS = {"source", "version", "providers", "depends_on", "count", "for_each"}
HCL_BUILTIN_ROOTS = {"each", "count", "self", "path", "terraform"}
HCL_IDENT = r"[A-Za-z_][A-Za-z0-9_-]*"


def depth0_keys(blank_body: str) -> list[str]:
    """Attribute names assigned at the top level of a block body (``name = ...``)."""
    keys: list[str] = []
    depth = 0
    line_start = True
    i = 0
    while i < len(blank_body):
        ch = blank_body[i]
        if line_start and depth == 0:
            match = re.match(rf"[ \t]*({HCL_IDENT})[ \t]*=(?!=)", blank_body[i:])
            if match:
                keys.append(match.group(1))
        line_start = ch == "\n"
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        i += 1
    return keys


class TerraformModule:
    """Static declarations of one Terraform module directory (non-recursive)."""

    def __init__(self, directory: Path, files: dict[Path, str]) -> None:
        self.directory = directory
        self.resources: set[str] = set()
        self.data: set[str] = set()
        self.modules: dict[str, tuple[str | None, list[str]]] = {}
        self.variables: dict[str, bool] = {}
        self.locals: set[str] = set()
        self.outputs: set[str] = set()
        self.providers: set[str] = set()
        self.scanned: list[tuple[Path, str, str, str]] = []
        for path, text in sorted(files.items()):
            code, blank, expr = scan_hcl(text)
            self.scanned.append((path, code, blank, expr))
            for header in BLOCK_HEADER.finditer(blank):
                open_index = header.end() - 1
                depth = 0
                close_index = len(blank)
                for k in range(open_index, len(blank)):
                    if blank[k] == "{":
                        depth += 1
                    elif blank[k] == "}":
                        depth -= 1
                        if depth == 0:
                            close_index = k
                            break
                kind = header.group(1)
                labels = re.findall(r'"([^"]*)"', code[header.start(2):header.end(2)])
                body_code = code[open_index + 1:close_index]
                body_blank = blank[open_index + 1:close_index]
                if kind == "resource" and len(labels) == 2:
                    self.resources.add(f"{labels[0]}.{labels[1]}")
                elif kind == "data" and len(labels) == 2:
                    self.data.add(f"{labels[0]}.{labels[1]}")
                elif kind == "module" and labels:
                    source = re.search(r'^\s*source\s*=\s*"([^"]*)"', body_code, re.MULTILINE)
                    self.modules[labels[0]] = (source.group(1) if source else None, depth0_keys(body_blank))
                elif kind == "variable" and labels:
                    self.variables[labels[0]] = "default" in depth0_keys(body_blank)
                elif kind == "locals":
                    self.locals.update(depth0_keys(body_blank))
                elif kind == "output" and labels:
                    self.outputs.add(labels[0])
                elif kind == "terraform":
                    providers = re.search(r"required_providers\s*\{", body_blank)
                    if providers:
                        inner_depth = 0
                        for k in range(providers.end() - 1, len(body_blank)):
                            if body_blank[k] == "{":
                                inner_depth += 1
                            elif body_blank[k] == "}":
                                inner_depth -= 1
                                if inner_depth == 0:
                                    self.providers.update(depth0_keys(body_blank[providers.end():k]))
                                    break


def terraform_reference_failures(files: dict[Path, str], root: Path) -> list[str]:
    """Per-module static reference check over every .tf file: each ``var.``, ``local.``,
    ``module.<name>[.<output>]``, ``data.<type>.<name>`` and ``<provider>_<type>.<name>``
    reference must resolve to a declaration of the same module (outputs of the called child
    module for ``module.<name>.<output>``), and every module call must pass only declared child
    variables and every child variable without a default. This is what ``terraform validate``
    reports as "Reference to undeclared resource/variable/local/module/output"."""
    by_directory: dict[Path, dict[Path, str]] = {}
    for path, text in files.items():
        by_directory.setdefault(path.parent, {})[path] = text
    modules = {directory: TerraformModule(directory, members) for directory, members in by_directory.items()}
    providers = set().union(*(module.providers for module in modules.values())) | {"terraform"}
    failures: list[str] = []

    def where(path: Path, expr: str, offset: int) -> str:
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = path
        return f"{relative}:{expr.count(chr(10), 0, offset) + 1}"

    for directory, module in sorted(modules.items()):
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
        for path, code, _, expr in module.scanned:
            iterators = set(HCL_BUILTIN_ROOTS)
            for match in re.finditer(rf"\bfor\s+({HCL_IDENT})(?:\s*,\s*({HCL_IDENT}))?\s+in\b", expr):
                iterators.update(filter(None, match.groups()))
            iterators.update(re.findall(rf'\bdynamic\s+"({HCL_IDENT})"', code))
            iterators.update(re.findall(rf"\biterator\s*=\s*({HCL_IDENT})", expr))
            for match in re.finditer(rf"(?<![\w.\-])(var|local)\.({HCL_IDENT})", expr):
                kind, name = match.groups()
                declared = module.variables if kind == "var" else module.locals
                if name not in declared:
                    failures.append(f"terraform: {where(path, expr, match.start())} references undeclared {kind}.{name}")
            for match in re.finditer(rf"(?<![\w.\-])module\.({HCL_IDENT})(?:\.({HCL_IDENT}))?", expr):
                name, output = match.groups()
                if name not in module.modules:
                    failures.append(f"terraform: {where(path, expr, match.start())} references undeclared module.{name}")
                    continue
                child = children.get(name)
                if child is not None and output is not None and output not in child.outputs:
                    failures.append(
                        f"terraform: {where(path, expr, match.start())} references module.{name}.{output}, "
                        f"which {module.modules[name][0]} does not output"
                    )
            for match in re.finditer(rf"(?<![\w.\-])data\.({HCL_IDENT})\.({HCL_IDENT})", expr):
                if f"{match.group(1)}.{match.group(2)}" not in module.data:
                    failures.append(f"terraform: {where(path, expr, match.start())} references undeclared data.{match.group(1)}.{match.group(2)}")
            for match in re.finditer(r"(?<![\w.\-])([a-z][a-z0-9]*)_([a-z0-9_]+)\.([A-Za-z_][A-Za-z0-9_-]*)", expr):
                provider, rest, name = match.groups()
                resource_type = f"{provider}_{rest}"
                if provider not in providers or resource_type in iterators:
                    continue
                if f"{resource_type}.{name}" not in module.resources:
                    failures.append(f"terraform: {where(path, expr, match.start())} references undeclared resource {resource_type}.{name}")
    return failures


def terraform_files(root: Path) -> dict[Path, str]:
    return {
        path: path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*.tf"))
        if ".terraform" not in path.relative_to(root).parts
    }


def strict_mode_guard_failures(files: dict[Path, str], root: Path) -> list[str]:
    """The VPC CNI may run NETWORK_POLICY_ENFORCING_MODE=strict only behind
    platform_network_policies_installed (default false), so the platform NetworkPolicies are
    applied before strict mode is switched on."""
    failures: list[str] = []
    kubernetes = files.get(root / "modules/kubernetes/main.tf", "")
    root_variables = files.get(root / "variables.tf", "")
    root_main = files.get(root / "main.tf", "")
    code, blank = blank_hcl(kubernetes)
    blocks = hcl_blocks(code, blank)
    variable = [body for kind, labels, body in blocks if kind == "variable" and labels == ["platform_network_policies_installed"]]
    if not variable:
        failures.append("terraform strict guard: modules/kubernetes declares no platform_network_policies_installed variable")
    elif not (re.search(r"^\s*type\s*=\s*bool\s*$", variable[0], re.MULTILINE)
              and re.search(r"^\s*default\s*=\s*false\s*$", variable[0], re.MULTILINE)):
        failures.append("terraform strict guard: platform_network_policies_installed must be a bool defaulting to false")
    mode = re.search(r"^\s*network_policy_enforcing_mode\s*=\s*(.+?)\s*$", code, re.MULTILINE)
    if mode is None or re.sub(r"\s+", " ", mode.group(1)) != 'var.platform_network_policies_installed ? "strict" : "standard"':
        failures.append(
            'terraform strict guard: local.network_policy_enforcing_mode must be '
            'var.platform_network_policies_installed ? "strict" : "standard"'
        )
    settings = re.findall(r"NETWORK_POLICY_ENFORCING_MODE\s*=\s*(\S+)", code)
    if settings != ["local.network_policy_enforcing_mode"]:
        failures.append(f"terraform strict guard: NETWORK_POLICY_ENFORCING_MODE must be set once from the local, got {settings}")
    root_code, root_blank = blank_hcl(root_variables)
    root_variable = [
        body for kind, labels, body in hcl_blocks(root_code, root_blank)
        if kind == "variable" and labels == ["platform_network_policies_installed"]
    ]
    if not root_variable or not re.search(r"^\s*default\s*=\s*false\s*$", root_variable[0], re.MULTILINE):
        failures.append("terraform strict guard: root variable platform_network_policies_installed must default to false")
    main_code, main_blank = blank_hcl(root_main)
    passed = [
        body for kind, labels, body in hcl_blocks(main_code, main_blank)
        if kind == "module" and labels == ["kubernetes"]
        and re.search(r"^\s*platform_network_policies_installed\s*=\s*var\.platform_network_policies_installed\s*$", body, re.MULTILINE)
    ]
    if not passed:
        failures.append("terraform strict guard: module.kubernetes does not receive var.platform_network_policies_installed")
    return failures


def terraform_validate(findings: Findings, terraform: str) -> None:
    """``terraform init -backend=false`` + ``terraform validate`` against a provider mirror:
    BGOW_TERRAFORM_PLUGIN_DIR, or an initialized <terraform>/.terraform/providers."""
    plugin_dir = os.environ.get("BGOW_TERRAFORM_PLUGIN_DIR") or ""
    if not plugin_dir and (TERRAFORM / ".terraform/providers").is_dir():
        plugin_dir = str(TERRAFORM / ".terraform/providers")
    if not plugin_dir or not Path(plugin_dir).is_dir():
        print("terraform: no provider mirror (BGOW_TERRAFORM_PLUGIN_DIR or .terraform/providers); validate skipped")
        return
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
        validate = subprocess.run(
            [terraform, f"-chdir={work}", "validate", "-no-color"], capture_output=True, text=True, check=False,
        )
        findings.check(validate.returncode == 0, f"terraform validate failed: {(validate.stdout + validate.stderr)[-1500:]}")
        print(f"terraform: validate ran against {plugin_dir} (exit {validate.returncode})")


def check_terraform_references(findings: Findings) -> None:
    files = terraform_files(TERRAFORM)
    failures = terraform_reference_failures(files, TERRAFORM.parent)
    findings.check(not failures, f"terraform references: {failures}")
    guard = strict_mode_guard_failures(files, TERRAFORM)
    findings.check(not guard, f"{guard}")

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
    for label, variant in reference_mutations:
        findings.check(
            ready_anchor in files.get(network, "") and bool(terraform_reference_failures(variant, TERRAFORM.parent)),
            f"terraform reference mutation '{label}' was not reported",
        )
    guard_mutations: list[tuple[str, dict[Path, str]]] = [
        ("literal strict mode", {**files, kubernetes: files[kubernetes].replace(
            "NETWORK_POLICY_ENFORCING_MODE = local.network_policy_enforcing_mode", 'NETWORK_POLICY_ENFORCING_MODE = "strict"')}),
        ("strict by default", {**files, kubernetes: re.sub(
            r'(variable "platform_network_policies_installed" \{[^}]*default\s*=\s*)false', r"\1true", files[kubernetes])}),
        ("unconditional strict local", {**files, kubernetes: files[kubernetes].replace(
            'var.platform_network_policies_installed ? "strict" : "standard"', '"strict"')}),
    ]
    for label, variant in guard_mutations:
        findings.check(
            variant != files and bool(strict_mode_guard_failures(variant, TERRAFORM)),
            f"terraform strict-guard mutation '{label}' was not reported",
        )


def check_terraform(findings: Findings, production: dict) -> None:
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

    terraform = shutil.which("terraform")
    if terraform:
        result = subprocess.run(
            [terraform, "fmt", "-check", "-recursive", str(TERRAFORM)],
            capture_output=True, text=True, check=False,
        )
        findings.check(result.returncode == 0, f"terraform fmt -check failed: {result.stdout}{result.stderr}")
        print("terraform: fmt -check ran")
        terraform_validate(findings, terraform)
    else:
        print("terraform: binary not on PATH; static HCL and reference checks only")


# -------------------------------------------------------------------- HSM manifest


def check_hsm_manifest(findings: Findings, production: dict) -> None:
    manifest = load_yaml(HSM_SLOTS)
    services = production["services"]
    trust_domain = production["global"]["spire"]["trustDomain"]
    fullname = production.get("fullnameOverride") or "bgow"
    slots = manifest.get("slots") or []
    findings.check(manifest.get("policy", {}).get("forbid_softhsm") is True, "hsm-slots: policy.forbid_softhsm must be true")
    libraries = tuple(entry["library_path"] for entry in manifest["policy"]["allowed_pkcs11_libraries"])
    findings.check(
        sorted(libraries) == sorted(CERTIFIED_PKCS11_LIBRARIES),
        f"hsm-slots: allowed_pkcs11_libraries {libraries} differ from the chart allowlist",
    )
    indices = [slot["slot_index"] for slot in slots]
    findings.check(sorted(indices) == list(range(len(slots))) and len(slots) <= 9, f"hsm-slots: slot indices {indices} are not 0..n-1 (n <= 9)")
    labels = [slot["partition_label"] for slot in slots]
    findings.check(len(set(labels)) == len(labels), "hsm-slots: duplicate partition_label")
    clusters_by_key = {
        key: cluster for cluster, keys in manifest["slot_model"]["cloudhsm"]["clusters"].items() for key in keys
    }
    by_index = {slot["slot_index"]: slot for slot in slots}
    for slot in slots:
        where = f"hsm-slots slot {slot['slot_index']}"
        users = slot.get("cloudhsm_crypto_users") or []
        findings.check(len(users) == 1, f"{where}: exactly one per-service Crypto User expected, got {users}")
        owner = users[0].removeprefix("bgow-cu-") if users and users[0].startswith("bgow-cu-") else None
        findings.check(owner in services, f"{where}: Crypto User {users} does not name a chart service")
        findings.check(slot.get("hsm_cluster") in ("main", "witness"), f"{where}: hsm_cluster must be main or witness")
        findings.check(
            clusters_by_key.get(slot["logical_key_id"]) == slot.get("hsm_cluster"),
            f"{where}: slot_model.cloudhsm.clusters places {slot['logical_key_id']} on another cluster",
        )
        expected_spiffe = f"spiffe://{trust_domain}/ns/{NAMESPACE}/sa/{fullname}-{owner}"
        findings.check(
            slot.get("authorized_spiffe_ids") == [expected_spiffe],
            f"{where}: authorized_spiffe_ids {slot.get('authorized_spiffe_ids')} != [{expected_spiffe}]",
        )
        if owner in services:
            svc = services[owner]
            findings.check(bool(svc.get("hsmAccess")), f"{where}: owner {owner} has no hsmAccess in the chart")
            declared = {entry.get("slotIndex"): entry.get("name") for entry in svc.get("hsmSlots") or []}
            findings.check(
                slot["slot_index"] in declared,
                f"{where}: owner {owner} does not declare hsmSlots slotIndex {slot['slot_index']}",
            )
            findings.check(
                (svc.get("hsmCluster") or "main") == slot.get("hsm_cluster"),
                f"{where}: owner {owner} hsmCluster {svc.get('hsmCluster')} != {slot.get('hsm_cluster')}",
            )
    for name, svc in services.items():
        if not svc.get("hsmAccess"):
            continue
        entries = svc.get("hsmSlots") or []
        findings.check(bool(entries), f"chart service {name}: hsmAccess without hsmSlots")
        for entry in entries:
            slot = by_index.get(entry.get("slotIndex"))
            findings.check(slot is not None, f"chart service {name}: hsmSlots {entry} is not in hsm-slots.yaml")
            if slot is None:
                continue
            findings.check(
                slot["partition_label"] == f"bgow-prod-{entry.get('name')}",
                f"chart service {name}: hsmSlots name {entry.get('name')} != partition {slot['partition_label']}",
            )
            findings.check(
                slot.get("cloudhsm_crypto_users") == [f"bgow-cu-{name}"],
                f"chart service {name}: slot {slot['slot_index']} Crypto User is {slot.get('cloudhsm_crypto_users')}",
            )

    ops_keys = services.get("ops-keys") or {}
    env = ops_keys.get("env") or {}
    findings.check(
        env.get("BGOW_PKCS11_LIBRARY") == "{{ .Values.global.hsm.libraryPath }}",
        "ops-keys: BGOW_PKCS11_LIBRARY must be the certified global.hsm.libraryPath",
    )
    findings.check(
        env.get("BGOW_SPIFFE_TRUST_DOMAIN") == "{{ .Values.global.spire.trustDomain }}",
        "ops-keys: BGOW_SPIFFE_TRUST_DOMAIN must be global.spire.trustDomain",
    )
    slot_template = env.get("BGOW_PKCS11_SLOT", "")
    partitioned_slot = re.search(r"\{\{ else \}\}(\d+)\{\{ end \}\}", slot_template)
    cloudhsm_slot = re.search(r'eq \.Values\.global\.hsm\.provider "cloudhsm" \}\}(\d+)\{\{', slot_template)
    ops_slots = [entry.get("slotIndex") for entry in ops_keys.get("hsmSlots") or []]
    findings.check(
        cloudhsm_slot is not None and int(cloudhsm_slot.group(1)) == manifest["slot_model"]["cloudhsm"]["slot_list_index"],
        f"ops-keys: BGOW_PKCS11_SLOT for cloudhsm must be slot_list_index ({slot_template!r})",
    )
    findings.check(
        partitioned_slot is not None and [int(partitioned_slot.group(1))] == ops_slots,
        f"ops-keys: partitioned BGOW_PKCS11_SLOT must equal its hsmSlots slotIndex {ops_slots} ({slot_template!r})",
    )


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


def load_yaml_documents(path: Path) -> list[Any]:
    with path.open(encoding="utf-8") as handle:
        return [doc for doc in yaml.load_all(handle, Loader=UniqueKeyLoader) if doc is not None]  # noqa: S506


def _ports(rule: dict) -> set[tuple[str, int]]:
    return {(str(port.get("protocol", "TCP")), int(port.get("port"))) for port in rule.get("ports") or []}


def _peers(rule: dict, key: str) -> list[dict]:
    return list(rule.get(key) or [])


def _cidrs(rule: dict, key: str) -> set[str]:
    return {str(peer["ipBlock"]["cidr"]) for peer in _peers(rule, key) if "ipBlock" in peer}


def vpc_resolver(terraform_root: Path) -> set[str]:
    """The Amazon-provided DNS resolver addresses of the default VPC (base + 2, and the link-local one)."""
    vpc_cidr = default_of((terraform_root / "variables.tf").read_text(encoding="utf-8"), "vpc_cidr")
    if vpc_cidr is None:
        return set()
    return {f"{ipaddress.ip_network(vpc_cidr).network_address + 2}/32", "169.254.169.253/32"}


def services_subnets(terraform_root: Path) -> list[ipaddress.IPv4Network]:
    """The services-tier subnets of the default Terraform layout (one per default AZ)."""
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
        if kind == "resource" and labels == ["aws_subnet", "services"]:
            match = re.search(r"cidrsubnet\(\s*var\.vpc_cidr\s*,\s*(\d+)\s*,\s*(\d+)\s*\+\s*count\.index\s*\)", body)
            base = (int(match.group(1)), int(match.group(2))) if match else None
    if vpc_cidr is None or base is None or not zones:
        return []
    vpc = ipaddress.ip_network(vpc_cidr)
    newbits, offset = base
    return [list(vpc.subnets(new_prefix=vpc.prefixlen + newbits))[offset + az] for az in range(len(zones))]


def platform_policy_failures(
    documents: list[Any], values: dict, subnets: list[ipaddress.IPv4Network], resolver: set[str],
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
                if not _peers(rule, peer_key) or not _ports(rule):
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

    coredns = [doc for (ns, _), doc in policies.items()
               if ns == dns_namespace and (doc["spec"].get("podSelector") or {}).get("matchLabels") == dns_selector]
    if not coredns:
        failures.append(f"platform policies: no CoreDNS policy for {dns_namespace} {dns_selector} (the chart's DNS selector)")
    else:
        spec = coredns[0]["spec"]
        dns_in = [rule for rule in spec.get("ingress") or []
                  if {"namespaceSelector": {}} in _peers(rule, "from") and {("UDP", 53), ("TCP", 53)} <= _ports(rule)]
        if not dns_in:
            failures.append("platform policies: CoreDNS must admit UDP+TCP 53 from every namespace")
        dns_out = [rule for rule in spec.get("egress") or []
                   if {("UDP", 53), ("TCP", 53)} <= _ports(rule) and resolver and resolver <= _cidrs(rule, "to")]
        if not dns_out:
            failures.append(f"platform policies: CoreDNS egress must reach the VPC resolver {sorted(resolver)} on UDP+TCP 53")
        api_out = [rule for rule in spec.get("egress") or [] if ("TCP", 443) in _ports(rule) and subnet_cidrs and _cidrs(rule, "to") == subnet_cidrs]
        if not api_out:
            failures.append("platform policies: CoreDNS egress must reach the private Kubernetes API (services subnets, 443)")
    for app in ("ebs-csi-controller", "ebs-csi-node"):
        found = [doc for (ns, _), doc in policies.items()
                 if ns == "kube-system" and (doc["spec"].get("podSelector") or {}).get("matchLabels") == {"app": app}]
        if not found:
            failures.append(f"platform policies: no kube-system policy for the EBS CSI {app}")
            continue
        egress = found[0]["spec"].get("egress") or []
        if not any({("UDP", 53), ("TCP", 53)} <= _ports(rule) for rule in egress):
            failures.append(f"platform policies: EBS CSI {app} has no DNS egress")
        if not any(("TCP", 443) in _ports(rule) and subnet_cidrs and _cidrs(rule, "to") == subnet_cidrs for rule in egress):
            failures.append(f"platform policies: EBS CSI {app} has no egress to the AWS API/PrivateLink endpoints (services subnets, 443)")
        if app == "ebs-csi-controller" and not any(
            ("TCP", 80) in _ports(rule) and _cidrs(rule, "to") == {"169.254.170.23/32"} for rule in egress
        ):
            failures.append("platform policies: EBS CSI controller has no egress to the EKS Pod Identity Agent 169.254.170.23:80")
    for ns in (network_policy.get("ingressControllerNamespace"), network_policy.get("monitoringNamespace")):
        if ns and not any(namespace == ns and name != "default-deny-all" for namespace, name in policies):
            failures.append(f"platform policies: chart namespace {ns} has no platform allow policy")
    # Every private ipBlock must be a services subnet or the VPC resolver of the Terraform layout.
    allowed = subnet_cidrs | resolver | {"169.254.170.23/32", "169.254.169.254/32"}
    for key, doc in policies.items():
        for direction, peer_key in (("ingress", "from"), ("egress", "to")):
            for rule in doc["spec"].get(direction) or []:
                for cidr in _cidrs(rule, peer_key):
                    if cidr != "0.0.0.0/0" and cidr not in allowed:
                        failures.append(f"platform policies: {key} ipBlock {cidr} is not in the Terraform layout {sorted(allowed)}")
    return failures


def check_platform_policies(findings: Findings, values: dict) -> None:
    documents = load_yaml_documents(PLATFORM_POLICIES)
    subnets = services_subnets(TERRAFORM)
    resolver = vpc_resolver(TERRAFORM)
    findings.check(len(subnets) >= 3, f"platform policies: cannot derive >= 3 services subnets from Terraform ({subnets})")
    findings.check(len(resolver) == 2, "platform policies: cannot derive the VPC resolver from Terraform vpc_cidr")
    failures = platform_policy_failures(documents, values, subnets, resolver)
    findings.check(not failures, f"{failures}")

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
    for label, variant in mutations:
        findings.check(bool(platform_policy_failures(variant, values, subnets, resolver)), f"platform policy mutation '{label}' was not reported")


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
    for name in ("ops-keys", "wallet-provider"):
        if ((base.get("services") or {}).get(name) or {}).get("productionReady"):
            failures.append(f"readiness: {name} must stay productionReady: false until its documented prerequisites hold")
    if not re.search(r'"BGOW_HSM_FORBID_SOFTHSM"', module_selection):
        failures.append("readiness: BGOW_HSM_FORBID_SOFTHSM is rendered on HSM pods but not read by SoftHsmToken.ModuleSelection")
    return failures


def check_readiness(findings: Findings, base: dict, production_only: dict, overrides: dict) -> None:
    readme = CHART_README.read_text(encoding="utf-8")
    module_selection = OPS_KEYS_MODULE_SELECTION.read_text(encoding="utf-8")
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


# ----------------------------------------------------------- Helm guard mirror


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


def render_guard_failures(values: dict) -> list[str]:
    """Python mirror of the chart's fail-closed guards (validateGlobal, validateHsmPolicy,
    imageRef, postgresHost, hsm-configmap, networkpolicy and storageclass)."""
    failures: list[str] = []
    g = values.get("global") or {}
    production = (g.get("environment") or "") == "production"
    if production:
        psa = g.get("podSecurity") or {}
        for mode in ("enforce", "audit", "warn"):
            if psa.get(mode) != "restricted":
                failures.append(f"podSecurity.{mode} is not restricted")
        if not (g.get("namespace") or {}).get("create"):
            failures.append("namespace.create is false in production")
    ingress = g.get("ingress") or {}
    proxy_cidrs = ingress.get("trustedProxyCidrs") or []
    for cidr in proxy_cidrs:
        if not IPV4_CIDR.match(str(cidr)):
            failures.append(f"trustedProxyCidrs entry {cidr!r} is not an IPv4 CIDR")
        if production and str(cidr).endswith("/0"):
            failures.append("trustedProxyCidrs trusts every address (/0)")
    hsm = g.get("hsm") or {}
    enabled = {name: svc for name, svc in (values.get("services") or {}).items() if svc.get("enabled")}
    for name, svc in enabled.items():
        svc_ingress = svc.get("ingress") or {}
        if svc.get("trustedProxyCidrsEnv") and ingress.get("enabled") and svc_ingress and svc_ingress.get("exposed") and not proxy_cidrs:
            failures.append(f"{name}: exposed with X-Forwarded-For resolution but trustedProxyCidrs is empty")
        if production and not svc.get("productionReady"):
            failures.append(f"{name}: not production-ready but enabled in production")
        if svc.get("statefulSet"):
            if int(svc.get("replicaCount") or 0) != 1:
                failures.append(f"{name}: single-writer StatefulSet replicaCount != 1")
            if (svc.get("hpa") or {}).get("enabled"):
                failures.append(f"{name}: single-writer StatefulSet has an HPA")
            persistence = svc.get("persistence") or {}
            if not (persistence.get("mountPath") and persistence.get("size")):
                failures.append(f"{name}: StatefulSet without persistence.mountPath/size")
        failures += image_failures(name, svc.get("image"), production)
        if svc.get("databaseAccess"):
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
    for name, svc in enabled.items():
        if not svc.get("hsmAccess"):
            continue
        cluster = svc.get("hsmCluster") or "main"
        if cluster not in ("main", "witness"):
            failures.append(f"{name}: hsmCluster {cluster!r}")
        if name == "witness-service" and cluster != "witness" and provider == "cloudhsm":
            failures.append("witness-service is not on the witness cluster")
        if name != "witness-service" and cluster == "witness":
            failures.append(f"{name}: uses the witness cluster")
        if provider == "partitioned":
            for slot in svc.get("hsmSlots") or []:
                index = str(slot.get("slotIndex", ""))
                if not re.fullmatch(r"[0-8]", index):
                    failures.append(f"{name}: partition slotIndex {index!r} not in 0..8")
                elif partitions.setdefault(index, slot.get("name")) != slot.get("name"):
                    failures.append(f"partition {index} assigned twice")
    if any(svc.get("hsmAccess") for svc in enabled.values()):
        failures += image_failures("global.hsm.client", (hsm.get("client") or {}).get("image"), production)
    storage_class = (g.get("persistence") or {}).get("storageClass") or {}
    if storage_class.get("create") and production and not KMS_ARN.match(storage_class.get("kmsKeyId") or ""):
        failures.append("storageClass.kmsKeyId is not a customer-managed KMS key ARN")
    return failures


def helm_template(value_files: list[Path]) -> tuple[bool, str]:
    helm = shutil.which("helm")
    assert helm is not None
    command = [helm, "template", "bgow", str(CHART), "--namespace", NAMESPACE]
    for value_file in value_files:
        command += ["-f", str(value_file)]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return result.returncode == 0, result.stderr.strip()[-400:]


def check_render_guards(findings: Findings, base: dict, production_only: dict, overrides: dict) -> None:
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

    # No production-enabled service currently uses PostgreSQL or resolves X-Forwarded-For
    # (wallet-provider is pending). Those guards are exercised on a variant where wallet-provider
    # is hypothetically production-ready, whose baseline must render.
    db_ready = deep_merge(production, {"services": {"wallet-provider": {
        "enabled": True, "productionReady": True,
        "image": {"digest": "sha256:bd994ec49c234703770d54c1e2fda58022d05b95302a59875ce48f7df762c19c"},
    }}})
    db_ready_failures = render_guard_failures(db_ready)
    findings.check(not db_ready_failures, f"render: ready-wallet-provider baseline fails: {db_ready_failures}")

    mutations: list[tuple[str, dict]] = [
        ("empty service digest", mutated(["services", "transparency-service", "image", "digest"], "")),
        ("periodic placeholder digest", mutated(["services", "witness-service", "image", "digest"], "sha256:" + "ab" * 32)),
        ("filler placeholder digest", mutated(["services", "rp-registry", "image", "digest"], "sha256:deadbeef" + "1f2e3d4c" * 7)),
        ("run placeholder digest", mutated(["services", "trust-publication", "image", "digest"], "sha256:" + "7a91" + "0" * 12 + "c3d2" * 12)),
        ("tagged repository", mutated(["services", "selfcare-portal", "image", "repository"], "selfcare-portal:latest")),
        ("empty HSM client digest", mutated(["global", "hsm", "client", "image", "digest"], "")),
        ("SoftHSM library", mutated(["global", "hsm", "libraryPath"], "/usr/lib/softhsm/libsofthsm2.so")),
        ("SoftHSM enabled", mutated(["global", "hsm", "softHsmEnabled"], True)),
        ("SoftHSM not forbidden", mutated(["global", "hsm", "forbidSoftHsm"], False)),
        ("empty PostgreSQL CIDRs", mutated(["global", "postgres", "cidrs"], [], db_ready)),
        ("empty HSM cluster CIDRs", mutated(["global", "hsm", "clusterCidrs"], [])),
        ("empty witness CIDRs", mutated(["global", "hsm", "witness", "clusterCidrs"], [])),
        ("empty HSM endpoints", mutated(["global", "hsm", "endpoints"], [])),
        ("empty trusted proxies", mutated(["global", "ingress", "trustedProxyCidrs"], [], db_ready)),
        ("trust every proxy", mutated(["global", "ingress", "trustedProxyCidrs"], ["0.0.0.0/0"])),
        ("PostgreSQL host with port", mutated(["global", "postgres", "host"], "db.internal:5432", db_ready)),
        ("missing KMS key", mutated(["global", "persistence", "storageClass", "kmsKeyId"], "")),
        ("pending service enabled", mutated(["services", "pid-provider", "enabled"], True)),
        ("pending ops-keys enabled", mutated(["services", "ops-keys", "enabled"], True)),
        ("pending wallet-provider enabled", mutated(["services", "wallet-provider", "enabled"], True)),
        ("second StatefulSet writer", mutated(["services", "transparency-service", "replicaCount"], 2)),
        ("witness on main cluster", mutated(["services", "witness-service", "hsmCluster"], "main")),
        ("PSA baseline", mutated(["global", "podSecurity", "enforce"], "baseline")),
    ]
    for label, variant in mutations:
        findings.check(bool(render_guard_failures(variant)), f"render mutation '{label}' did not fail closed")
    for digest in ("sha256:" + "0" * 64, "sha256:" + "deadbeef" * 8, "sha256:0123456789" + "a1b2" * 13 + "c3"):
        findings.check(is_placeholder_digest(digest), f"is_placeholder_digest missed {digest}")

    if shutil.which("helm"):
        for label, value_files in (("defaults", []), ("values-production + CI fixture", [PRODUCTION_VALUES, CI_FIXTURE])):
            command = [shutil.which("helm") or "helm", "lint", str(CHART), "--namespace", NAMESPACE]
            for value_file in value_files:
                command += ["-f", str(value_file)]
            lint = subprocess.run(command, capture_output=True, text=True, check=False)
            findings.check(lint.returncode == 0, f"helm lint ({label}) failed: {(lint.stdout + lint.stderr)[-600:]}")
        ok, error = helm_template([PRODUCTION_VALUES, CI_FIXTURE])
        findings.check(ok, f"helm template values-production + CI fixture failed: {error}")
        ok, _ = helm_template([PRODUCTION_VALUES])
        findings.check(not ok, "helm template values-production without inputs rendered instead of failing closed")
        with tempfile.TemporaryDirectory() as scratch:
            baseline_file = Path(scratch) / "db-ready.yaml"
            baseline_file.write_text(yaml.safe_dump(db_ready), encoding="utf-8")
            ok, error = helm_template([baseline_file])
            findings.check(ok, f"helm template ready-wallet-provider baseline failed: {error}")
            for label, variant in mutations:
                variant_file = Path(scratch) / "variant.yaml"
                variant_file.write_text(yaml.safe_dump(variant), encoding="utf-8")
                ok, _ = helm_template([variant_file])
                findings.check(not ok, f"helm template mutation '{label}' rendered instead of failing closed")
        print("helm: lint, template render and negative mutations ran")
    else:
        print("helm: binary not on PATH; Python mirror of the fail-closed guards only")


def main(argv: list[str] | None = None) -> int:
    global TERRAFORM
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--terraform-root", type=Path, default=TERRAFORM,
        help="Terraform root module to check (default: infra/deploy/terraform)",
    )
    arguments = parser.parse_args(argv)
    TERRAFORM = arguments.terraform_root.resolve()
    findings = Findings()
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
    if findings.items:
        print("\n".join(f"FAIL {item}" for item in findings.items))
        return 1
    base = loaded[VALUES]
    production_only = loaded[PRODUCTION_VALUES]
    overrides = loaded[CI_FIXTURE]
    production = deep_merge(base, production_only)

    checks: list[tuple[str, Callable[[], None]]] = [
        ("terraform", lambda: check_terraform(findings, production)),
        ("hsm-manifest", lambda: check_hsm_manifest(findings, production)),
        ("platform-network-policies", lambda: check_platform_policies(findings, production)),
        ("readiness", lambda: check_readiness(findings, base, production_only, overrides)),
        ("spring-tls", lambda: check_spring_tls(findings, production)),
        ("render-guards", lambda: check_render_guards(findings, base, production_only, overrides)),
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
