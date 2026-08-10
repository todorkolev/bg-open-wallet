#!/usr/bin/env python3
"""Validate bounded repository-owned component Compose profiles.

Scope. `docs/architecture/implementation-technology-stack.md` selects
repository-owned component Docker Compose profiles for the active synthetic
runtime, while `docs/delivery/quality-gates.md` requires the exact deployable
OCI digest to pass through that component profile before DOD-011 can close.

This structural checker accepts either the bounded future-build binding used by
an empty component skeleton or a valid digest-pinned OCI image binding. Image
bindings cannot pull. A canonical product selection without an owner-local
digest is admitted only as the bounded future-build binding: no resolvable image
reference is admitted, and the checker never starts, resolves or builds
anything or reads a Dockerfile. A profile cannot attest its own exception.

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
TOP_LEVEL_FIELDS = {"name", "secrets", "services"}
REQUIRED_TOP_LEVEL_FIELDS = {"name", "services"}
SERVICE_FIELDS = {
    "build",
    "cap_drop",
    "environment",
    "image",
    "network_mode",
    "profiles",
    "pull_policy",
    "read_only",
    "secrets",
    "security_opt",
    "tmpfs",
    "user",
    "x-bgow-image-pin",
    # These fields are recognized solely so their dedicated policy checks own
    # the refusal. They never become accepted service configuration.
    "cap_add",
    "ports",
    "privileged",
    "volumes",
}
EXPECTED_BUILD = {"context": ".", "dockerfile": "Dockerfile"}
SERVICE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")
PROFILE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
ENVIRONMENT_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
NON_ROOT_USER = re.compile(r"^[1-9][0-9]*:[1-9][0-9]*$")
OCI_PATH_COMPONENT = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$")
OCI_REGISTRY_HOST = re.compile(
    r"^(?:localhost|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)$"
)
OCI_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
OCI_SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
REQUIRED_TMPFS_OPTIONS = {"noexec", "nosuid", "nodev"}
TMPFS_OPTION = re.compile(r"^[a-z][a-z0-9_-]*(?:=[A-Za-z0-9._+-]+)?$")
UNRESOLVED_IMAGE_FIELD = "x-bgow-image-pin"

# Every policy refusal introduced or retained by this schema has one owner.
# Tests use this closed inventory for the single-check-disable proof; the CLI
# has no option that disables a check.
POLICY_CHECK_IDS = frozenset(
    {
        "BUILD_BINDING",
        "BUILD_OR_IMAGE",
        "CAP_ADD",
        "CAP_DROP_ALL",
        "ENVIRONMENT",
        "HOST_BIND_MOUNT",
        "IMAGE_PIN",
        "NETWORK_MODE",
        "NO_NEW_PRIVILEGES",
        "PORTS",
        "PRIVILEGED",
        "PROFILES",
        "PULL_POLICY",
        "READ_ONLY",
        "ROOT_USER",
        "SERVICE_FIELDS",
        "SERVICE_SECRETS",
        "TMPFS",
        "TOP_LEVEL_FIELDS",
        "TOP_LEVEL_SECRETS",
    }
)
# YAML 1.1 parsers read these plain scalars as booleans and YAML 1.2 parsers do
# not. Docker Compose reads these files with a different parser than this
# checker, so an ambiguous spelling must never reach a scalar value position.
YAML11_BOOLEAN = re.compile(r"^(?:y|Y|n|N|yes|Yes|YES|no|No|NO|on|On|ON|off|Off|OFF)$")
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


def _contains_compose_interpolation(value: str) -> bool:
    """Recognize Compose interpolation while honoring its ``$$`` literal escape."""

    index = 0
    while index < len(value):
        if value[index] != "$":
            index += 1
            continue
        if index + 1 == len(value):
            return False
        following = value[index + 1]
        if following == "$":
            index += 2
            continue
        if following == "{" or following == "_" or following.isascii() and following.isalpha():
            return True
        index += 1
    return False


def _validate_parsed_values(relative: str, node: yaml.Node) -> None:
    """Inspect parsed YAML values so block and flow styles receive one policy."""

    pending = [node]
    while pending:
        current = pending.pop()
        if isinstance(current, yaml.ScalarNode):
            if current.style is None and YAML11_BOOLEAN.fullmatch(current.value) is not None:
                raise ComposeError(
                    f"{relative}:{current.start_mark.line + 1}: ambiguous YAML 1.1 boolean scalar; "
                    "quote it or use true/false"
                )
            if _contains_compose_interpolation(current.value):
                raise ComposeError(
                    f"{relative}:{current.start_mark.line + 1}: Compose variable interpolation is prohibited"
                )
        elif isinstance(current, yaml.SequenceNode):
            pending.extend(reversed(current.value))
        elif isinstance(current, yaml.MappingNode):
            pending.extend(value_node for _key_node, value_node in reversed(current.value))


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
    for number, line in enumerate(text.splitlines(), 1):
        if re.search(r"[ \t]+$", line):
            raise ComposeError(f"{relative}:{number}: disallowed trailing whitespace")
        if line.startswith(("---", "...")):
            raise ComposeError(f"{relative}:{number}: YAML document markers are prohibited")
        if line.lstrip().startswith("#"):
            continue
        if UNSAFE_YAML.search(line):
            raise ComposeError(f"{relative}:{number}: YAML anchors, aliases, tags and merge keys are prohibited")
    return text


def _refuse(
    check_id: str,
    condition: bool,
    message: str,
    disabled_check_ids: frozenset[str],
) -> None:
    if not condition and check_id not in disabled_check_ids:
        raise ComposeError(message)


def _image_reference_kind(image: str) -> str:
    if image.count("@") != 0:
        return "invalid"
    final_segment = image.rsplit("/", 1)[-1]
    return "floating" if ":" in final_segment else "untagged"


def _valid_oci_digest_reference(image: object) -> bool:
    """Recognize a bounded Docker/OCI name plus one exact sha256 digest."""

    if not isinstance(image, str) or image.count("@") != 1 or len(image) > 512:
        return False
    named, digest = image.split("@", 1)
    if OCI_SHA256_DIGEST.fullmatch(digest) is None:
        return False

    last_slash = named.rfind("/")
    last_colon = named.rfind(":")
    repository = named
    if last_colon > last_slash:
        repository, tag = named[:last_colon], named[last_colon + 1 :]
        if OCI_TAG.fullmatch(tag) is None:
            return False
    if not repository or len(repository) > 255:
        return False

    components = repository.split("/")
    if any(not component for component in components):
        return False
    first = components[0]
    path_components = components
    if len(components) > 1 and ("." in first or ":" in first or first == "localhost"):
        host = first
        if ":" in first:
            host, port = first.rsplit(":", 1)
            if not port.isdigit() or not (1 <= int(port) <= 65535):
                return False
        if OCI_REGISTRY_HOST.fullmatch(host) is None:
            return False
        path_components = components[1:]
    return all(OCI_PATH_COMPONENT.fullmatch(component) is not None for component in path_components)


def _effective_tmpfs_options(options: str) -> set[str] | None:
    """Return unambiguous option names, or None for invalid/contradictory input."""

    tokens = options.split(",")
    if not tokens or any(TMPFS_OPTION.fullmatch(token) is None for token in tokens):
        return None
    names = [token.split("=", 1)[0] for token in tokens]
    if len(names) != len(set(names)):
        return None
    option_set = set(names)
    for name in option_set:
        if name.startswith("no") and name[2:] in option_set:
            return None
    if {"ro", "rw"} <= option_set:
        return None
    return option_set


def _validate_top_level_secrets(
    relative: str,
    document: dict,
    disabled_check_ids: frozenset[str],
) -> set[str]:
    secrets = document.get("secrets")
    if secrets is None:
        return set()
    valid = isinstance(secrets, dict) and bool(secrets)
    if valid:
        for name, definition in secrets.items():
            path = definition.get("file") if isinstance(definition, dict) else None
            pure_path = PurePosixPath(path) if isinstance(path, str) else None
            valid = (
                valid
                and isinstance(name, str)
                and SERVICE_NAME.fullmatch(name) is not None
                and isinstance(definition, dict)
                and set(definition) == {"file"}
                and isinstance(path, str)
                and bool(path)
                and pure_path is not None
                and not pure_path.is_absolute()
                and ".." not in pure_path.parts
                and pure_path.as_posix() == path
            )
    _refuse(
        "TOP_LEVEL_SECRETS",
        valid,
        f"{relative}: top-level secrets must be named local relative file bindings",
        disabled_check_ids,
    )
    return set(secrets) if isinstance(secrets, dict) else set()


def _validate_service_secrets(
    relative: str,
    service_name_value: str,
    service: dict,
    declared_secrets: set[str],
    disabled_check_ids: frozenset[str],
) -> None:
    bindings = service.get("secrets")
    if bindings is None:
        return
    valid = isinstance(bindings, list) and bool(bindings)
    sources: list[str] = []
    targets: list[str] = []
    if valid:
        for binding in bindings:
            if not isinstance(binding, dict):
                valid = False
                continue
            source = binding.get("source")
            target = binding.get("target")
            target_path = PurePosixPath(target) if isinstance(target, str) else None
            sources.append(source) if isinstance(source, str) else None
            targets.append(target) if isinstance(target, str) else None
            valid = (
                valid
                and set(binding) == {"source", "target", "uid", "gid", "mode"}
                and source in declared_secrets
                and target_path is not None
                and target_path.is_absolute()
                and target_path.parts[:3] == ("/", "run", "secrets")
                and ".." not in target_path.parts
                and binding.get("uid") == "1000"
                and binding.get("gid") == "1000"
                and binding.get("mode") == "0600"
            )
    valid = valid and len(sources) == len(set(sources)) and len(targets) == len(set(targets))
    _refuse(
        "SERVICE_SECRETS",
        valid,
        f"{relative}: service {service_name_value!r} secrets must be unique 1000:1000 mode-0600 /run/secrets bindings to declared sources",
        disabled_check_ids,
    )


def _validate_service(
    relative: str,
    service_name_value: str,
    service: dict,
    declared_secrets: set[str],
    disabled_check_ids: frozenset[str],
) -> None:
    unknown = sorted(set(service) - SERVICE_FIELDS, key=repr)
    _refuse(
        "SERVICE_FIELDS",
        not unknown,
        f"{relative}: service {service_name_value!r} has unsupported field(s) by name: {unknown}",
        disabled_check_ids,
    )
    _refuse(
        "PORTS",
        "ports" not in service,
        f"{relative}: service {service_name_value!r} field 'ports' is prohibited",
        disabled_check_ids,
    )
    _refuse(
        "NETWORK_MODE",
        service.get("network_mode") == "none",
        f"{relative}: service {service_name_value!r} network_mode must be 'none'",
        disabled_check_ids,
    )
    _refuse(
        "PRIVILEGED",
        "privileged" not in service,
        f"{relative}: service {service_name_value!r} field 'privileged' is prohibited",
        disabled_check_ids,
    )
    _refuse(
        "HOST_BIND_MOUNT",
        "volumes" not in service,
        f"{relative}: service {service_name_value!r} host bind mount field 'volumes' is prohibited",
        disabled_check_ids,
    )
    _refuse(
        "CAP_ADD",
        "cap_add" not in service,
        f"{relative}: service {service_name_value!r} field 'cap_add' is prohibited",
        disabled_check_ids,
    )
    _refuse(
        "READ_ONLY",
        service.get("read_only") is True,
        f"{relative}: service {service_name_value!r} field 'read_only' must be present and true",
        disabled_check_ids,
    )
    _refuse(
        "CAP_DROP_ALL",
        service.get("cap_drop") == ["ALL"],
        f"{relative}: service {service_name_value!r} field 'cap_drop' must be present and exactly ['ALL']",
        disabled_check_ids,
    )
    _refuse(
        "NO_NEW_PRIVILEGES",
        service.get("security_opt") == ["no-new-privileges:true"],
        f"{relative}: service {service_name_value!r} field 'security_opt' must contain exactly no-new-privileges:true",
        disabled_check_ids,
    )
    _refuse(
        "ROOT_USER",
        isinstance(service.get("user"), str) and NON_ROOT_USER.fullmatch(service["user"]) is not None,
        f"{relative}: service {service_name_value!r} field 'user' must be an explicit numeric non-root uid:gid",
        disabled_check_ids,
    )

    has_build = "build" in service
    has_image = "image" in service
    _refuse(
        "BUILD_OR_IMAGE",
        has_build != has_image,
        f"{relative}: service {service_name_value!r} must declare exactly one of 'build' or 'image'",
        disabled_check_ids,
    )
    if has_build:
        _refuse(
            "BUILD_BINDING",
            service.get("build") == EXPECTED_BUILD,
            f"{relative}: service {service_name_value!r} build must be exactly {EXPECTED_BUILD}",
            disabled_check_ids,
        )

    profiles = service.get("profiles")
    valid_profiles = isinstance(profiles, list) and bool(profiles)
    if valid_profiles:
        valid_profiles = all(
            isinstance(item, str) and PROFILE_NAME.fullmatch(item) is not None
            for item in profiles
        )
    if valid_profiles:
        valid_profiles = len(profiles) == len(set(profiles)) and (
            not has_build or profiles == [SCAFFOLD_PROFILE]
        )
    _refuse(
        "PROFILES",
        valid_profiles,
        f"{relative}: service {service_name_value!r} field 'profiles' must be a non-empty unique list of safe names and a build binding must use only 'scaffold'",
        disabled_check_ids,
    )

    pull_policy = service.get("pull_policy")
    _refuse(
        "PULL_POLICY",
        (has_image and pull_policy == "never") or (not has_image and pull_policy in (None, "never")),
        f"{relative}: service {service_name_value!r} field 'pull_policy' must be 'never' for an image binding",
        disabled_check_ids,
    )
    if has_image:
        image = service.get("image")
        pinned = _valid_oci_digest_reference(image)
        unresolved = service.get(UNRESOLVED_IMAGE_FIELD)
        if pinned and unresolved is None:
            image_valid = True
            image_message = ""
        elif unresolved is not None:
            image_valid = False
            image_message = (
                f"{relative}: service {service_name_value!r} unresolved image reference is not admitted; "
                "the canonical selection must have an owner-local sha256 digest pin"
            )
        elif not pinned and profiles != [SCAFFOLD_PROFILE]:
            kind = _image_reference_kind(image) if isinstance(image, str) else "invalid"
            image_valid = False
            image_message = (
                f"{relative}: service {service_name_value!r} has a {kind} image reference outside "
                "the exact 'scaffold' profile; a valid OCI sha256 digest reference is required"
            )
        else:
            image_valid = False
            image_message = (
                f"{relative}: service {service_name_value!r} image must be a valid OCI reference "
                "with an exact sha256 digest pin"
            )
        _refuse("IMAGE_PIN", image_valid, image_message, disabled_check_ids)
    else:
        _refuse(
            "IMAGE_PIN",
            UNRESOLVED_IMAGE_FIELD not in service,
            f"{relative}: service {service_name_value!r} cannot declare {UNRESOLVED_IMAGE_FIELD!r} without an image",
            disabled_check_ids,
        )

    environment = service.get("environment")
    environment_valid = environment is None or (
        isinstance(environment, dict)
        and bool(environment)
        and all(
            isinstance(key, str)
            and ENVIRONMENT_NAME.fullmatch(key) is not None
            and isinstance(value, str)
            for key, value in environment.items()
        )
    )
    _refuse(
        "ENVIRONMENT",
        environment_valid,
        f"{relative}: service {service_name_value!r} environment must be a non-empty mapping of safe names to strings",
        disabled_check_ids,
    )

    tmpfs = service.get("tmpfs")
    tmpfs_valid = tmpfs is None or (isinstance(tmpfs, list) and bool(tmpfs))
    if tmpfs_valid and tmpfs is not None:
        for binding in tmpfs:
            if not isinstance(binding, str):
                tmpfs_valid = False
                continue
            target, separator, options = binding.partition(":")
            target_path = PurePosixPath(target)
            option_set = _effective_tmpfs_options(options) if separator else None
            tmpfs_valid = (
                tmpfs_valid
                and target_path.is_absolute()
                and ".." not in target_path.parts
                and option_set is not None
                and REQUIRED_TMPFS_OPTIONS <= option_set
            )
    _refuse(
        "TMPFS",
        tmpfs_valid,
        f"{relative}: service {service_name_value!r} tmpfs must use absolute targets with an unambiguous effective noexec,nosuid,nodev option set",
        disabled_check_ids,
    )
    _validate_service_secrets(relative, service_name_value, service, declared_secrets, disabled_check_ids)


def validate_profile_structure(
    relative: str,
    text: str,
    component: Component,
    disabled_check_ids: frozenset[str] = frozenset(),
) -> None:
    unknown_disabled = disabled_check_ids - POLICY_CHECK_IDS
    if unknown_disabled:
        raise ComposeError(f"unknown disabled policy check id(s): {sorted(unknown_disabled)}")
    try:
        node = yaml.compose(text, Loader=StrictLoader)
        if node is None:
            raise ComposeError(f"{relative}: profile is empty")
        _validate_parsed_values(relative, node)
        document = yaml.load(text, Loader=StrictLoader)
    except yaml.YAMLError as error:
        raise ComposeError(f"{relative}: cannot parse profile: {error}") from error
    except ComposeError as error:
        raise ComposeError(f"{relative}: {error}") from error
    if not isinstance(document, dict):
        raise ComposeError(f"{relative}: profile must be a mapping")
    unknown_top_level = sorted(set(document) - TOP_LEVEL_FIELDS, key=repr)
    missing_top_level = sorted(REQUIRED_TOP_LEVEL_FIELDS - set(document), key=repr)
    _refuse(
        "TOP_LEVEL_FIELDS",
        not unknown_top_level and not missing_top_level,
        f"{relative}: unsupported or missing top-level field(s) by name; unknown={unknown_top_level}, missing={missing_top_level}",
        disabled_check_ids,
    )
    if not REQUIRED_TOP_LEVEL_FIELDS <= set(document):
        return
    if document["name"] != project_name(component):
        raise ComposeError(
            f"{relative}: Compose project name must be {project_name(component)!r}, not {document['name']!r}"
        )
    services = document["services"]
    if not isinstance(services, dict) or not services:
        raise ComposeError(f"{relative}: profile must declare at least one service")
    declared_secrets = _validate_top_level_secrets(relative, document, disabled_check_ids)
    for service_name_value, service in services.items():
        if not isinstance(service_name_value, str) or SERVICE_NAME.fullmatch(service_name_value) is None:
            raise ComposeError(f"{relative}: unsafe service name: {service_name_value!r}")
        if not isinstance(service, dict):
            raise ComposeError(f"{relative}: service {service_name_value!r} must be a mapping")
        _validate_service(relative, service_name_value, service, declared_secrets, disabled_check_ids)


def validate_repository(
    root: Path,
    tracked: dict[str, str] | None = None,
    disabled_check_ids: frozenset[str] = frozenset(),
) -> dict[str, object]:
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
        validate_profile_structure(relative, text, component, disabled_check_ids)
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
        f"Component Compose profiles OK: {result['active_profiles']} profiles at active "
        f"component roots, {result['inactive_components_without_profile']} inactive components without a profile."
    )


if __name__ == "__main__":
    main()
