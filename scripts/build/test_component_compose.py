#!/usr/bin/env python3

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import component_compose as compose
import component_registry as registry


CANONICAL_PROFILE = """\
# Repository-owned BGOW scaffold Compose profile for {cid}.
# Bounded skeleton over the empty component skeleton: it declares the future
# inner image build binding only. It is not DOD-011 deployable runtime
# evidence, it does not require the component Dockerfile or inner image to
# exist yet, and it implements no transport, network or admission plane.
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
        return self.component("SVC-CATALOG")

    def rewrite(self, component: registry.Component, text: str) -> None:
        (self.root / compose.profile_path(component)).write_text(text, encoding="utf-8")

    def substitute(self, component: registry.Component, old: str, new: str) -> None:
        """Replace exactly one unique occurrence so a mutation cannot miss."""

        text = render(component)
        self.assertEqual(text.count(old), 1, f"mutation anchor is not unique: {old!r}")
        self.rewrite(component, text.replace(old, new))

    def expect(self, message: str) -> None:
        with self.assertRaisesRegex(compose.ComposeError, message):
            compose.validate_repository(self.root, self.tracked)

    def test_positive_twenty_nine_active_profiles_and_nine_without(self) -> None:
        result = compose.validate_repository(self.root, self.tracked)
        self.assertEqual(result["active_profiles"], 29)
        self.assertEqual(result["inactive_components_without_profile"], 9)
        self.assertEqual(len(result["profiles"]), 29)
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
        self.assertEqual(len(expected), 29)

    def test_population_cardinality_guard_rejects_registry_drift(self) -> None:
        """The profile population must stay pinned to 29 active components."""

        components = tuple(
            registry.Component(item.component_id, item.path, False, ())
            if item.component_id == "SVC-PID"
            else item
            for item in registry.COMPONENTS
        )
        with patch.object(compose, "COMPONENTS", components):
            with self.assertRaisesRegex(compose.ComposeError, "expected exactly 29 active component profiles"):
                compose.validate_repository(self.root, self.tracked)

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
        """A profile that is individually valid but belongs to another component."""

        first, second = self.active(), self.component("APP-SELFCARE")
        self.rewrite(first, render(second))
        self.rewrite(second, render(first))
        self.expect("Compose project name must be")

    def test_wrong_project_name_rejects(self) -> None:
        self.substitute(self.active(), "name: bgow-svc-pid\n", "name: bgow-other\n")
        self.expect("Compose project name must be")

    def test_wrong_service_name_rejects(self) -> None:
        self.substitute(self.active(), "  svc-pid:\n", "  api:\n")
        self.expect("exactly one service named")

    def test_second_service_rejects(self) -> None:
        text = render(self.active()) + '  sidecar:\n    build:\n      context: "."\n'
        self.rewrite(self.active(), text)
        self.expect("exactly one service named")

    def test_extra_top_level_key_rejects(self) -> None:
        self.rewrite(self.active(), render(self.active()) + "volumes:\n  state: {}\n")
        self.expect("top-level fields must be exactly")

    def test_extra_service_field_rejects(self) -> None:
        self.rewrite(self.active(), render(self.active()) + '    ports:\n      - "8443:8443"\n')
        self.expect("service fields must be exactly")

    def test_privileged_service_field_rejects(self) -> None:
        self.rewrite(self.active(), render(self.active()) + "    privileged: true\n")
        self.expect("service fields must be exactly")

    def test_docker_socket_bind_mount_rejects(self) -> None:
        text = render(self.active()) + "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
        self.rewrite(self.active(), text)
        self.expect("service fields must be exactly")

    def test_prebuilt_image_instead_of_build_binding_rejects(self) -> None:
        component = self.active()
        text = render(component).replace(
            '    build:\n      context: "."\n      dockerfile: "Dockerfile"\n',
            "    image: docker.io/library/busybox:latest\n",
        )
        self.rewrite(component, text)
        self.expect("service fields must be exactly")

    def test_altered_build_binding_rejects(self) -> None:
        self.substitute(self.active(), '      context: "."\n', '      context: "../.."\n')
        self.expect("service build must be exactly")

    def test_removed_scaffold_profile_gate_rejects(self) -> None:
        self.substitute(self.active(), '      - "scaffold"\n', '      - "runtime"\n')
        self.expect("gated behind the 'scaffold' Compose profile")

    def test_network_attachment_rejects(self) -> None:
        self.substitute(self.active(), '    network_mode: "none"\n', '    network_mode: "bridge"\n')
        self.expect("must not join a network")

    def test_writable_root_filesystem_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: false\n")
        self.expect("root filesystem must be read-only")

    def test_root_user_rejects(self) -> None:
        self.substitute(self.active(), '    user: "1000:1000"\n', '    user: "0:0"\n')
        self.expect("unprivileged 1000:1000 user")

    def test_retained_capabilities_reject(self) -> None:
        self.substitute(self.active(), '      - "ALL"\n', '      - "NET_RAW"\n')
        self.expect("must drop all Linux capabilities")

    def test_removed_no_new_privileges_rejects(self) -> None:
        self.substitute(self.active(), '      - "no-new-privileges:true"\n', '      - "label:disable"\n')
        self.expect("must set no-new-privileges")

    def test_duplicate_yaml_key_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: true\n    read_only: false\n")
        self.expect("duplicate YAML key")

    def test_yaml_anchor_and_alias_reject(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: &flag true\n")
        self.expect("anchors, aliases, tags and merge keys")

    def test_yaml_explicit_tag_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: !!bool true\n")
        self.expect("anchors, aliases, tags and merge keys")

    def test_ambiguous_yaml11_boolean_rejects(self) -> None:
        self.substitute(self.active(), "    read_only: true\n", "    read_only: yes\n")
        self.expect("ambiguous YAML 1.1 boolean scalar")

    def test_variable_interpolation_rejects(self) -> None:
        self.substitute(self.active(), '    user: "1000:1000"\n', '    user: "${BGOW_UID}:1000"\n')
        self.expect("variable interpolation is prohibited")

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
