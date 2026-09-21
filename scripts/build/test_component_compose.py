#!/usr/bin/env python3

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import component_compose as compose
import component_registry as registry


PINNED_IMAGE = "registry.example/bgow/component@sha256:" + "a" * 64
CANONICAL_PROFILE = """\
# Repository-owned BGOW scaffold Compose profile for {cid}.
# The bounded future build binding does not require a Dockerfile to exist yet.
name: {project}
services:
  {service}:
    build:
      context: "."
      dockerfile: "Dockerfile"
    profiles:
      - "scaffold"
    network_mode: "none"
    read_only: true
    user: "1000:1000"
    cap_drop:
      - "ALL"
    security_opt:
      - "no-new-privileges:true"
"""


def render(component: registry.Component) -> str:
    return CANONICAL_PROFILE.format(
        cid=component.component_id,
        project=compose.project_name(component),
        service=compose.service_name(component),
    )


def replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise AssertionError(f"mutation anchor is not unique: {old!r}")
    return text.replace(old, new)


def insert_service_field(text: str, field: str) -> str:
    return replace_once(text, "    profiles:\n", field + "    profiles:\n")


def render_image(
    component: registry.Component,
    image: str,
    profile: str,
    unresolved_reason: str | None = None,
) -> str:
    pin = ""
    if unresolved_reason is not None:
        pin = (
            "    x-bgow-image-pin:\n"
            "      status: \"unresolved\"\n"
            f"      reason: \"{unresolved_reason}\"\n"
        )
    return f"""\
name: {compose.project_name(component)}
services:
  {compose.service_name(component)}:
    image: "{image}"
    pull_policy: "never"
{pin}    profiles:
      - "{profile}"
    network_mode: "none"
    read_only: true
    user: "1000:1000"
    cap_drop:
      - "ALL"
    security_opt:
      - "no-new-privileges:true"
"""


def render_with_real_fields(component: registry.Component) -> str:
    text = render(component)
    text = insert_service_field(
        text,
        "    environment:\n"
        "      BGOW_EXECUTION_OVERLAY: \"SYNTHETIC_E2E_V1\"\n"
        "    tmpfs:\n"
        "      - \"/run/work:rw,noexec,nosuid,nodev,mode=0700,uid=1000,gid=1000\"\n"
        "    secrets:\n"
        "      - source: \"run-pin\"\n"
        "        target: \"/run/secrets/run-pin\"\n"
        "        uid: \"1000\"\n"
        "        gid: \"1000\"\n"
        "        mode: \"0600\"\n",
    )
    return text + "secrets:\n  run-pin:\n    file: \"fixtures/run-pin.fixture\"\n"


class ComponentComposeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.tracked: dict[str, str] = {}
        for component in registry.COMPONENTS:
            (self.root / compose.component_root(component)).mkdir(parents=True, exist_ok=True)
            (self.root / component.path).write_bytes(b"{}")
            self.tracked[component.path] = "100644"
            if not component.active:
                continue
            relative = compose.profile_path(component)
            (self.root / relative).write_text(render(component), encoding="utf-8")
            self.tracked[relative] = "100644"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def component(self, component_id: str) -> registry.Component:
        return next(item for item in registry.COMPONENTS if item.component_id == component_id)

    def active(self) -> registry.Component:
        return self.component("SVC-PID")

    def inactive(self) -> registry.Component:
        # SVC-WUS stays inactive under both selectable profiles; SVC-CATALOG
        # is active under the SYNTHETIC_FULL_V1 selection this build makes.
        return self.component("SVC-WUS")

    def rewrite(self, component: registry.Component, text: str) -> None:
        (self.root / compose.profile_path(component)).write_text(text, encoding="utf-8")

    def substitute(self, component: registry.Component, old: str, new: str) -> None:
        self.rewrite(component, replace_once(render(component), old, new))

    def expect(self, message: str) -> None:
        with self.assertRaisesRegex(compose.ComposeError, message):
            compose.validate_repository(self.root, self.tracked)

    def expect_secret_path_interpolation(self, expression: str) -> None:
        component = self.active()
        text = replace_once(
            render_with_real_fields(component),
            'file: "fixtures/run-pin.fixture"',
            f'file: "fixtures/{expression}"',
        )
        self.rewrite(component, text)
        self.expect("Compose variable interpolation is prohibited")

    def test_positive_profiles_follow_the_registry_without_a_count_or_filename_list(self) -> None:
        result = compose.validate_repository(self.root, self.tracked)
        active = tuple(item for item in registry.COMPONENTS if item.active)
        inactive = tuple(item for item in registry.COMPONENTS if not item.active)
        self.assertEqual(result["active_profiles"], len(active))
        self.assertEqual(result["inactive_components_without_profile"], len(inactive))
        self.assertEqual(set(result["profiles"]), compose.expected_profile_paths())
        for component in registry.COMPONENTS:
            exists = (self.root / compose.profile_path(component)).exists()
            self.assertEqual(exists, component.active, component.component_id)

    def test_profile_paths_come_from_the_registry_active_components(self) -> None:
        expected = {
            f"{compose.component_root(item)}/compose.yaml"
            for item in registry.COMPONENTS
            if item.active
        }
        self.assertEqual(compose.expected_profile_paths(), expected)

    def test_profile_does_not_require_a_component_dockerfile_or_image(self) -> None:
        for component in registry.COMPONENTS:
            self.assertFalse((self.root / compose.component_root(component) / "Dockerfile").exists())
        compose.validate_repository(self.root, self.tracked)

    def test_missing_active_profile_rejects(self) -> None:
        component = self.active()
        (self.root / compose.profile_path(component)).unlink()
        del self.tracked[compose.profile_path(component)]
        self.expect("profile set mismatch")

    def test_untracked_active_profile_rejects(self) -> None:
        del self.tracked[compose.profile_path(self.active())]
        self.expect("profile set mismatch")

    def test_tracked_profile_at_inactive_component_rejects(self) -> None:
        component = self.inactive()
        relative = compose.profile_path(component)
        (self.root / relative).write_text(render(self.active()), encoding="utf-8")
        self.tracked[relative] = "100644"
        self.expect("profile set mismatch")

    def test_untracked_profile_at_inactive_component_rejects(self) -> None:
        relative = compose.profile_path(self.inactive())
        (self.root / relative).write_text("name: bgow-x\n", encoding="utf-8")
        self.expect("unexpected Compose profile at inactive component")

    def test_alternate_compose_filename_at_active_root_rejects(self) -> None:
        component = self.active()
        target = self.root / compose.component_root(component) / "docker-compose.yml"
        target.write_text("name: bgow-shadow\n", encoding="utf-8")
        self.expect("unexpected Compose profile at alternate Compose filename")

    def test_nested_tracked_compose_profile_rejects(self) -> None:
        relative = "services/pid-provider/inner/compose.yaml"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("name: bgow-inner\n", encoding="utf-8")
        self.tracked[relative] = "100644"
        self.expect("profile set mismatch")

    def test_symlinked_profile_rejects(self) -> None:
        component = self.active()
        path = self.root / compose.profile_path(component)
        path.unlink()
        path.symlink_to(self.root / compose.profile_path(self.component("SVC-STATUS")))
        self.expect("symlink or non-regular")

    def test_non_regular_index_mode_rejects(self) -> None:
        self.tracked[compose.profile_path(self.active())] = "120000"
        self.expect("not a tracked regular file")

    def test_profile_placed_at_the_wrong_component_root_rejects(self) -> None:
        first, second = self.active(), self.component("APP-SELFCARE")
        self.rewrite(first, render(second))
        self.rewrite(second, render(first))
        self.expect("Compose project name must be")

    def test_wrong_project_name_rejects(self) -> None:
        self.substitute(self.active(), "name: bgow-svc-pid\n", "name: bgow-other\n")
        self.expect("Compose project name must be")

    def test_unsafe_service_name_rejects(self) -> None:
        self.substitute(self.active(), "  svc-pid:\n", "  Unsafe_Service:\n")
        self.expect("unsafe service name")

    def test_each_service_is_checked_after_the_first_valid_service(self) -> None:
        component = self.active()
        sidecar = render(component).split("services:\n", 1)[1].replace("  svc-pid:\n", "  sidecar:\n", 1)
        sidecar = replace_once(sidecar, "    read_only: true\n", "")
        self.rewrite(component, render(component) + sidecar)
        self.expect("service 'sidecar'.*field 'read_only'.*present and true")

    def test_digest_pinned_image_profile_is_accepted(self) -> None:
        component = self.active()
        self.rewrite(component, render_image(component, PINNED_IMAGE, "synthetic"))
        compose.validate_repository(self.root, self.tracked)

    def test_profile_cannot_self_attest_an_unresolved_image_exception(self) -> None:
        component = self.active()
        self.rewrite(
            component,
            render_image(component, "evil.example/unapproved:latest", "scaffold", "x"),
        )
        self.expect("unresolved image reference is not admitted.*canonical selection.*owner-local")
        compose.validate_repository(self.root, self.tracked, frozenset({"IMAGE_PIN"}))
        self.expect("unresolved image reference is not admitted.*canonical selection.*owner-local")

    def test_digest_shaped_invalid_oci_reference_rejects(self) -> None:
        component = self.active()
        malformed = "UPPER/Repo@@sha256:" + "a" * 64
        self.rewrite(component, render_image(component, malformed, "synthetic"))
        self.expect("invalid image reference outside.*valid OCI sha256 digest")
        compose.validate_repository(self.root, self.tracked, frozenset({"IMAGE_PIN"}))
        self.expect("invalid image reference outside.*valid OCI sha256 digest")

    def test_environment_tmpfs_and_secrets_are_accepted_together(self) -> None:
        self.rewrite(self.active(), render_with_real_fields(self.active()))
        compose.validate_repository(self.root, self.tracked)

    def test_contradictory_tmpfs_isolation_options_reject(self) -> None:
        text = render_with_real_fields(self.active())
        text = replace_once(
            text,
            "rw,noexec,nosuid,nodev,mode=0700,uid=1000,gid=1000",
            "rw,noexec,exec,nosuid,suid,nodev,dev",
        )
        self.rewrite(self.active(), text)
        self.expect("tmpfs must use absolute targets with an unambiguous effective")
        compose.validate_repository(self.root, self.tracked, frozenset({"TMPFS"}))
        self.expect("tmpfs must use absolute targets with an unambiguous effective")

    def test_policy_refusals_are_load_bearing_by_single_check_disable(self) -> None:
        component = self.active()
        build = render(component)
        real = render_with_real_fields(component)
        proofs = (
            ("TOP_LEVEL_FIELDS", "unknown-top-level", build, lambda value: value + "volumes:\n  state: {}\n", "top-level field.*volumes"),
            ("SERVICE_FIELDS", "unknown-service", build, lambda value: insert_service_field(value, "    deploy: {}\n"), "unsupported field.*deploy"),
            ("BUILD_OR_IMAGE", "missing-binding", build, lambda value: replace_once(value, '    build:\n      context: "."\n      dockerfile: "Dockerfile"\n', ""), "exactly one of 'build' or 'image'"),
            ("BUILD_BINDING", "altered-build", build, lambda value: replace_once(value, '      context: "."\n', '      context: "../.."\n'), "build must be exactly"),
            ("PROFILES", "non-scaffold-build", build, lambda value: replace_once(value, '      - "scaffold"\n', '      - "runtime"\n'), "build binding must use only 'scaffold'"),
            ("PORTS", "ports", build, lambda value: insert_service_field(value, '    ports:\n      - "8443:8443"\n'), "field 'ports' is prohibited"),
            ("NETWORK_MODE", "network-mode", build, lambda value: replace_once(value, '    network_mode: "none"\n', '    network_mode: "bridge"\n'), "network_mode must be 'none'"),
            ("PRIVILEGED", "privileged", build, lambda value: insert_service_field(value, "    privileged: true\n"), "field 'privileged' is prohibited"),
            ("HOST_BIND_MOUNT", "host-bind", build, lambda value: insert_service_field(value, "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"), "host bind mount field 'volumes'"),
            ("CAP_ADD", "cap-add", build, lambda value: insert_service_field(value, '    cap_add:\n      - "NET_RAW"\n'), "field 'cap_add' is prohibited"),
            ("PULL_POLICY", "pull-policy", build, lambda value: insert_service_field(value, '    pull_policy: "always"\n'), "pull_policy.*must be 'never'"),
            ("READ_ONLY", "missing-read-only", build, lambda value: replace_once(value, "    read_only: true\n", ""), "field 'read_only'.*present and true"),
            ("CAP_DROP_ALL", "missing-cap-drop", build, lambda value: replace_once(value, '    cap_drop:\n      - "ALL"\n', ""), "field 'cap_drop'.*present"),
            ("NO_NEW_PRIVILEGES", "missing-no-new-privileges", build, lambda value: replace_once(value, '    security_opt:\n      - "no-new-privileges:true"\n', ""), "field 'security_opt'.*no-new-privileges"),
            ("ROOT_USER", "root-user", build, lambda value: replace_once(value, '    user: "1000:1000"\n', '    user: "0:0"\n'), "field 'user'.*non-root"),
            ("IMAGE_PIN", "untagged-outside-scaffold", build, lambda value: render_image(component, "nginx", "synthetic"), "untagged image reference outside"),
            ("IMAGE_PIN", "floating-outside-scaffold", build, lambda value: render_image(component, "registry.example/component:latest", "synthetic"), "floating image reference outside"),
            ("ENVIRONMENT", "environment-shape", build, lambda value: insert_service_field(value, "    environment: []\n"), "environment must be"),
            ("TMPFS", "tmpfs-safety", build, lambda value: insert_service_field(value, '    tmpfs:\n      - "/run/work:rw"\n'), "tmpfs must use absolute targets"),
            ("TOP_LEVEL_SECRETS", "top-secret-path", real, lambda value: replace_once(value, 'file: "fixtures/run-pin.fixture"', 'file: "../run-pin.fixture"'), "top-level secrets must be"),
            ("SERVICE_SECRETS", "service-secret-mode", real, lambda value: replace_once(value, '        mode: "0600"\n', '        mode: "0644"\n'), "secrets must be unique.*mode-0600"),
        )
        self.assertEqual({row[0] for row in proofs}, compose.POLICY_CHECK_IDS)
        self.assertEqual(len({row[1] for row in proofs}), len(proofs))
        for check_id, case_id, control, mutate, message in proofs:
            with self.subTest(case_id=case_id, phase="control"):
                self.rewrite(component, control)
                compose.validate_repository(self.root, self.tracked)
            mutant = mutate(control)
            self.assertNotEqual(mutant, control, case_id)
            self.rewrite(component, mutant)
            with self.subTest(case_id=case_id, phase="refuse"):
                self.expect(message)
            with self.subTest(case_id=case_id, phase="disable-only-owner"):
                compose.validate_repository(self.root, self.tracked, frozenset({check_id}))
            with self.subTest(case_id=case_id, phase="restore"):
                self.expect(message)

    def test_unknown_disabled_policy_check_id_rejects(self) -> None:
        with self.assertRaisesRegex(compose.ComposeError, "unknown disabled policy check"):
            compose.validate_repository(self.root, self.tracked, frozenset({"NOT_A_CHECK"}))

    def test_duplicate_yaml_key_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: true\n    read_only: false\n")
        self.expect("duplicate YAML key")

    def test_yaml_anchor_and_alias_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: &flag true\n")
        self.expect("anchors, aliases, tags and merge keys")

    def test_yaml_explicit_tag_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: !!bool true\n")
        self.expect("anchors, aliases, tags and merge keys")

    def test_ambiguous_yaml11_boolean_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: yes\n")
        self.expect("ambiguous YAML 1.1 boolean scalar")

    def test_ambiguous_yaml11_boolean_before_inline_comment_rejects(self) -> None:
        self.substitute(
            self.active(),
            "    read_only: true\n",
            "    read_only: yes # inline comment\n",
        )
        self.expect("ambiguous YAML 1.1 boolean scalar")

    def test_ambiguous_yaml11_boolean_in_flow_style_rejects(self) -> None:
        component = self.active()
        profile = (
            f"name: {compose.project_name(component)}\n"
            "services: {svc-pid: {build: {context: \".\", dockerfile: \"Dockerfile\"}, "
            "profiles: [\"scaffold\"], network_mode: \"none\", read_only: yes, "
            "user: \"1000:1000\", cap_drop: [\"ALL\"], "
            "security_opt: [\"no-new-privileges:true\"]}}\n"
        )
        self.rewrite(component, profile)
        self.expect("ambiguous YAML 1.1 boolean scalar")

    def test_unbraced_variable_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("$BGOW_SECRET")

    def test_braced_variable_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("${BGOW_SECRET}")

    def test_default_if_unset_or_empty_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("${BGOW_SECRET:-default}")

    def test_default_if_unset_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("${BGOW_SECRET-default}")

    def test_required_if_unset_or_empty_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("${BGOW_SECRET:?required}")

    def test_required_if_unset_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("${BGOW_SECRET?required}")

    def test_alternative_if_set_and_nonempty_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("${BGOW_SECRET:+alternative}")

    def test_alternative_if_set_interpolation_in_path_rejects(self) -> None:
        self.expect_secret_path_interpolation("${BGOW_SECRET+alternative}")

    def test_double_dollar_compose_escape_is_a_literal_path_dollar(self) -> None:
        component = self.active()
        text = replace_once(
            render_with_real_fields(component),
            'file: "fixtures/run-pin.fixture"',
            'file: "fixtures/$$BGOW_SECRET"',
        )
        self.rewrite(component, text)
        compose.validate_repository(self.root, self.tracked)

    def test_interpolation_rejects_at_every_validated_path_kind(self) -> None:
        component = self.active()
        real = render_with_real_fields(component)
        cases = (
            (
                "build-context",
                render(component),
                '      context: "."',
                '      context: "$BGOW_CONTEXT"',
            ),
            (
                "build-dockerfile",
                render(component),
                '      dockerfile: "Dockerfile"',
                '      dockerfile: "$BGOW_DOCKERFILE"',
            ),
            (
                "top-level-secret-file",
                real,
                'file: "fixtures/run-pin.fixture"',
                'file: "fixtures/$BGOW_SECRET"',
            ),
            (
                "service-secret-target",
                real,
                'target: "/run/secrets/run-pin"',
                'target: "/run/secrets/$BGOW_SECRET_TARGET"',
            ),
            (
                "tmpfs-target",
                real,
                '"/run/work:rw,noexec,nosuid,nodev,mode=0700,uid=1000,gid=1000"',
                '"/run/$BGOW_TMPFS:rw,noexec,nosuid,nodev,mode=0700,uid=1000,gid=1000"',
            ),
        )
        for case_id, control, old, new in cases:
            with self.subTest(case_id=case_id):
                self.rewrite(component, replace_once(control, old, new))
                self.expect("Compose variable interpolation is prohibited")

    def test_document_marker_rejects(self) -> None:
        self.rewrite(self.active(), "---\n" + render(self.active()))
        self.expect("document markers are prohibited")

    def test_byte_hygiene_rules_reject(self) -> None:
        component = self.active()
        relative = compose.profile_path(component)
        canonical = render(component)
        cases = (
            (b"", "profile is empty"),
            (b"\xef\xbb\xbf" + canonical.encode(), "BOM is prohibited"),
            (canonical.encode() + b"\x00", "NUL byte in profile"),
            (canonical.encode() + b"\xff\n", "invalid UTF-8"),
            (canonical.replace("\n", "\r\n", 1).encode(), "CR is prohibited"),
            (canonical.replace("    build:", "\tbuild:", 1).encode(), "tab is prohibited"),
            (canonical.rstrip("\n").encode(), "exactly one newline"),
            (canonical.encode() + b"\n", "exactly one newline"),
            (canonical.replace("services:", "services:  ", 1).encode(), "disallowed trailing whitespace"),
        )
        for raw, message in cases:
            with self.subTest(message=message):
                (self.root / relative).write_bytes(raw)
                self.expect(message)


if __name__ == "__main__":
    unittest.main()
