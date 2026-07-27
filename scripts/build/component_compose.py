#!/usr/bin/env python3
"""Validate the B10 repository-owned component Compose scaffold profiles.

Scope. `docs/delivery/work-packages.md` puts repository-owned component Docker
Compose profiles in the `WP-10 build-foundation READY` set, and
`docs/components/ops-platform.md` gives every component a bounded profile. The
nine inactive components are exempt, so the population is exactly the 29 active
registry components.

These are scaffold-level profiles over the empty component skeleton. They are
deliberately not DOD-011 deployable runtime evidence, they do not require the
component Dockerfile or inner image to exist yet, and they implement none of
the isolated transport, network or admission plane owned by BGOW-001.05. This
checker therefore validates structure and never starts, resolves or builds
anything, and never reads a Dockerfile.

The component population, activation and root path all come from the single
declaration in `component_registry.COMPONENTS`, so a profile cannot appear for
a component that the registry does not know or that the registry calls
inactive.
"""

from __future__ import annotations

import argparse
import re
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath

import yaml

from component_registry import COMPONENTS, Component


COMPOSE_BASENAMES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
)
PROFILE_BASENAME = "compose.yaml"
PROJECT_PREFIX = "bgow-"
SCAFFOLD_PROFILE = "scaffold"
TOP_LEVEL_FIELDS = {"name", "services"}
SERVICE_FIELDS = {
    "build",
    "cap_drop",
    "network_mode",
    "profiles",
    "read_only",
    "security_opt",
    "user",
}
EXPECTED_BUILD = {"context": ".", "dockerfile": "Dockerfile"}
SERVICE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")
# YAML 1.1 parsers read these plain scalars as booleans and YAML 1.2 parsers do
# not. Docker Compose reads these files with a different parser than this
# checker, so an ambiguous spelling must never reach a value position.
YAML11_BOOLEAN = re.compile(
    r"[:-][ \t]+(?:y|Y|n|N|yes|Yes|YES|no|No|NO|on|On|ON|off|Off|OFF)[ \t]*$"
)
# Anchors, aliases, explicit tags and merge keys let content appear somewhere
# other than where it is written, which defeats reading a profile by eye.
UNSAFE_YAML = re.compile(r"(?:^|[ \t])[&*][A-Za-z0-9_-]|(?:^|[ \t])!|<<[ \t]*:")


class ComposeError(ValueError):
    pass


class StrictLoader(yaml.SafeLoader):
    """A safe loader that refuses duplicate mapping keys instead of last-wins."""


def _construct_unique_mapping(loader: StrictLoader, node: yaml.MappingNode) -> dict:
    mapping: dict = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in mapping:
            raise ComposeError(f"duplicate YAML key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def component_root(component: Component) -> str:
    return PurePosixPath(component.path).parent.as_posix()


def profile_path(component: Component) -> str:
    return f"{component_root(component)}/{PROFILE_BASENAME}"


def service_name(component: Component) -> str:
    name = component.component_id.lower()
    if SERVICE_NAME.fullmatch(name) is None:
        raise ComposeError(f"component id does not yield a safe service name: {component.component_id}")
    return name


def project_name(component: Component) -> str:
    return f"{PROJECT_PREFIX}{service_name(component)}"


def expected_profile_paths() -> set[str]:
    return {profile_path(component) for component in COMPONENTS if component.active}


def tracked_files(root: Path) -> dict[str, str]:
    command = ["git", "-C", str(root), "ls-files", "--stage", "-z"]
    output = subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout
    result: dict[str, str] = {}
    for record in output.split(b"\0"):
        if not record:
            continue
        metadata, raw_path = record.split(b"\t", 1)
        mode, _object_id, stage = metadata.decode("ascii").split()
        path = raw_path.decode("utf-8")
        if stage != "0" or path in result:
            raise ComposeError(f"unmerged or duplicate Git-index path: {path}")
        result[path] = mode
    return result


def validate_population(root: Path, tracked: dict[str, str]) -> set[str]:
    """Require exactly one tracked profile per active component and no other."""

    expected = expected_profile_paths()
    if len(expected) != 29:
        raise ComposeError(f"expected exactly 29 active component profiles, declared {len(expected)}")
    found = {path for path in tracked if PurePosixPath(path).name in COMPOSE_BASENAMES}
    if found != expected:
        missing = sorted(expected - found)
        unknown = sorted(found - expected)
        raise ComposeError(f"component Compose profile set mismatch; missing={missing}, unknown={unknown}")
    for path in sorted(expected):
        if tracked.get(path) not in {"100644", "100755"}:
            raise ComposeError(f"profile is not a tracked regular file: {path}")
        try:
            mode = (root / path).lstat().st_mode
        except OSError as error:
            raise ComposeError(f"tracked profile is missing from the work tree: {path}: {error}") from error
        if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
            raise ComposeError(f"profile is symlink or non-regular: {path}")
    # An inactive component must have no profile, and an active one must not
    # gain a second profile under an alternate Compose filename, whether or not
    # the intruder was ever added to the Git index.
    for component in COMPONENTS:
        for basename in COMPOSE_BASENAMES:
            relative = f"{component_root(component)}/{basename}"
            if relative in expected:
                continue
            if (root / relative).exists():
                reason = "inactive component" if not component.active else "alternate Compose filename"
                raise ComposeError(f"unexpected Compose profile at {reason}: {relative}")
    return expected


def validate_profile_bytes(relative: str, raw: bytes) -> str:
    if not raw:
        raise ComposeError(f"{relative}: profile is empty")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ComposeError(f"{relative}: BOM is prohibited")
    if b"\x00" in raw:
        raise ComposeError(f"{relative}: NUL byte in profile")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ComposeError(f"{relative}: invalid UTF-8: {error}") from error
    if "\r" in text:
        raise ComposeError(f"{relative}: CR is prohibited; profiles use LF endings")
    if "\t" in text:
        raise ComposeError(f"{relative}: tab is prohibited; YAML indentation must be spaces")
    if not text.endswith("\n") or text.endswith("\n\n"):
        raise ComposeError(f"{relative}: profile must end with exactly one newline")
    if "${" in text:
        raise ComposeError(f"{relative}: Compose variable interpolation is prohibited in a scaffold profile")
    for number, line in enumerate(text.splitlines(), 1):
        if re.search(r"[ \t]+$", line):
            raise ComposeError(f"{relative}:{number}: disallowed trailing whitespace")
        if line.startswith(("---", "...")):
            raise ComposeError(f"{relative}:{number}: YAML document markers are prohibited")
        if line.lstrip().startswith("#"):
            continue
        if UNSAFE_YAML.search(line):
            raise ComposeError(f"{relative}:{number}: YAML anchors, aliases, tags and merge keys are prohibited")
        if YAML11_BOOLEAN.search(line):
            raise ComposeError(f"{relative}:{number}: ambiguous YAML 1.1 boolean scalar; quote it or use true/false")
    return text


def validate_profile_structure(relative: str, text: str, component: Component) -> None:
    try:
        document = yaml.load(text, Loader=StrictLoader)
    except yaml.YAMLError as error:
        raise ComposeError(f"{relative}: cannot parse profile: {error}") from error
    except ComposeError as error:
        raise ComposeError(f"{relative}: {error}") from error
    if not isinstance(document, dict) or set(document) != TOP_LEVEL_FIELDS:
        raise ComposeError(f"{relative}: profile top-level fields must be exactly {sorted(TOP_LEVEL_FIELDS)}")
    if document["name"] != project_name(component):
        raise ComposeError(
            f"{relative}: Compose project name must be {project_name(component)!r}, not {document['name']!r}"
        )
    services = document["services"]
    expected_service = service_name(component)
    if not isinstance(services, dict) or set(services) != {expected_service}:
        raise ComposeError(f"{relative}: profile must declare exactly one service named {expected_service!r}")
    service = services[expected_service]
    if not isinstance(service, dict) or set(service) != SERVICE_FIELDS:
        raise ComposeError(f"{relative}: service fields must be exactly {sorted(SERVICE_FIELDS)}")
    # The build binding names the component's future inner image without
    # requiring the Dockerfile to exist yet; nothing here is read from disk.
    if service["build"] != EXPECTED_BUILD:
        raise ComposeError(f"{relative}: service build must be exactly {EXPECTED_BUILD}")
    if service["profiles"] != [SCAFFOLD_PROFILE]:
        raise ComposeError(f"{relative}: service must be gated behind the {SCAFFOLD_PROFILE!r} Compose profile")
    if service["network_mode"] != "none":
        raise ComposeError(f"{relative}: scaffold profiles must not join a network; BGOW-001.05 owns the transport plane")
    if service["read_only"] is not True:
        raise ComposeError(f"{relative}: service root filesystem must be read-only")
    if service["user"] != "1000:1000":
        raise ComposeError(f"{relative}: service must run as the unprivileged 1000:1000 user")
    if service["cap_drop"] != ["ALL"]:
        raise ComposeError(f"{relative}: service must drop all Linux capabilities")
    if service["security_opt"] != ["no-new-privileges:true"]:
        raise ComposeError(f"{relative}: service must set no-new-privileges")


def validate_repository(root: Path, tracked: dict[str, str] | None = None) -> dict[str, object]:
    tracked = tracked_files(root) if tracked is None else tracked
    profiles = validate_population(root, tracked)
    for component in COMPONENTS:
        if not component.active:
            continue
        relative = profile_path(component)
        try:
            raw = (root / relative).read_bytes()
        except OSError as error:
            raise ComposeError(f"cannot read {relative}: {error}") from error
        text = validate_profile_bytes(relative, raw)
        validate_profile_structure(relative, text, component)
    return {
        "schema_version": 1,
        "active_profiles": len(profiles),
        "inactive_components_without_profile": sum(1 for item in COMPONENTS if not item.active),
        "profiles": sorted(profiles),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    try:
        result = validate_repository(args.root.resolve())
    except (ComposeError, subprocess.CalledProcessError) as error:
        print(f"component compose error: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    print(
        f"Component Compose profiles OK: {result['active_profiles']} scaffold profiles at active "
        f"component roots, {result['inactive_components_without_profile']} inactive components without a profile."
    )


if __name__ == "__main__":
    main()
