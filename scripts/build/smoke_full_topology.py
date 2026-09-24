#!/usr/bin/env python3
"""One automated smoke drive over the admitted SYNTHETIC_FULL_V1 topology.

BGOW-001.81 delivers no surface of its own: its result becomes human-visible
as the operator portal, provider registry and catalogue surfaces the Tier A
demo scenario task executes in the demo environment. This drive is the
automated smoke over THIS task's own outputs, so the topology it admits is
observed end to end rather than only unit-tested:

  1. the selected 39/35/4 effective component registry and its manifests,
  2. the six admitted build roots and their consuming build paths,
  3. the profile-conditional lock-index input set and its not-applicable row,
  4. the FULL release artifact-set inventory derived from the active units,
  5. the two release-time active-component bijection ledgers.

It reads committed bytes only. It starts nothing, resolves nothing over a
network and writes nothing into the repository.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts" / "build"))
sys.path.insert(0, str(REPOSITORY_ROOT / "scripts"))

import component_compose  # noqa: E402
import component_registry  # noqa: E402
from release import artifact_set, lock_index  # noqa: E402


class SmokeFailure(AssertionError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


def drive(root: Path) -> dict[str, object]:
    selection = component_registry.SELECTED

    # 1. The selected effective registry.
    registry_result = component_registry.validate_repository(root)
    require(
        registry_result["profile_id"] == "synthetic-full-v1",
        f"selected profile drifted: {registry_result['profile_id']}",
    )
    require(
        (
            registry_result["component_manifests"],
            registry_result["active_components"],
            registry_result["inactive_components"],
        )
        == (39, 35, 4),
        f"effective topology drifted: {registry_result}",
    )

    # 2. The admitted build roots and their consuming build paths.
    tracked = component_registry.git_index(root)
    consumption = component_registry.validate_lock_consumption(root, tracked)
    # One consuming build path per declared native lock, not per component: a
    # component that consumes two locks must name a build path for both.
    declared_locks = sum(
        len(component.native_locks)
        for component in component_registry.SELECTED.components
        if component.active
    )
    require(
        len(consumption) == declared_locks,
        "a consuming build path is missing for an active component",
    )
    delta_roots = sorted(component_registry.FULL_DELTA_COMPONENT_IDS)
    registered = component_registry.registered_gradle_project_directories(root)
    for component_id in delta_roots:
        row = next(
            item
            for item in consumption
            if item["component_id"] == component_id
            and item["lock_path"] == component_registry.GRADLE_LOCK
        )
        require(
            row["consumer_kind"] == component_registry.GRADLE_RESOLVED_DEPENDENCY,
            f"{component_id} does not resolve a locked dependency through the build",
        )
        require(
            row["consumer_path"].rsplit("/", 1)[0] in registered,
            f"{component_id} descriptor is not in the shared settings registration",
        )

    # 3. The Compose profile population follows the same effective registry.
    compose_result = component_compose.validate_repository(root)
    require(
        compose_result["active_profiles"] == 35
        and compose_result["inactive_components_without_profile"] == 4,
        f"compose population drifted: {compose_result}",
    )

    # 4. The profile-conditional lock-index input set.
    full_index = lock_index.FULL_LOCK_INDEX
    lock_index.check_owner_lock_table(full_index)
    lock_index.check_owner_lock_table(lock_index.E2E_LOCK_INDEX)
    require(full_index.fixed_row_count == 52, "the FULL fixed row count drifted")
    require(
        lock_index.E2E_LOCK_INDEX.fixed_row_count == 53,
        "the inherited fixed row count drifted",
    )
    not_applicable = registry_result["not_applicable_owner_locks"]
    require(len(not_applicable) == 1, "the not-applicable owner-lock row set drifted")
    require(
        not_applicable[0]["missing_input"].startswith("APPLE_DEVELOPMENT_SIGNING_IDENTITY"),
        "the not-applicable owner lock does not name its missing input",
    )
    require(
        not (root / not_applicable[0]["path"]).exists(),
        "a not-applicable owner lock was fabricated",
    )

    # 5. The FULL release artifact-set inventory.
    active = frozenset(
        component.component_id for component in selection.components if component.active
    )
    artifact_set.check_full_template_table(active)
    artifact_set.check_template_table()
    full_rows = artifact_set.FULL_ARTIFACT_SET.row_cardinality
    require(
        full_rows == artifact_set.FULL_ARTIFACT_SET.family_cardinality,
        "the FULL selection admits more than one row per family",
    )

    # 6. The release-time active-component bijections.
    expected_active = sorted(active)
    gates = (root / "infra/platform/release/component-negative-gates.tsv").read_text(
        encoding="utf-8"
    ).splitlines()
    gate_components = [line.split("\t")[0] for line in gates[1:]]
    require(
        gate_components == expected_active,
        "the component negative-gate ledger is not the active component set",
    )
    abuse_map = json.loads(
        (root / "infra/platform/release/component-abuse-case-map.jcs.json").read_text(
            encoding="utf-8"
        )
    )
    require(
        abuse_map["profile_id"] == "synthetic-full-v1"
        and abuse_map["execution_overlay"] == "SYNTHETIC_FULL_V1",
        "the abuse-case map is not bound to the selected profile",
    )
    baseline_group = next(
        group
        for group in abuse_map["applicability_groups"]
        if group["group_id"] == "ALL_ACTIVE_RELEASE_TARGETS"
    )
    require(
        sorted(baseline_group["components"]) == expected_active,
        "the abuse-case applicability map is not the active component set",
    )

    return {
        "profile_id": registry_result["profile_id"],
        "component_manifests": registry_result["component_manifests"],
        "active_components": registry_result["active_components"],
        "inactive_components": registry_result["inactive_components"],
        "admitted_build_roots": delta_roots,
        "fixed_index_rows": full_index.fixed_row_count,
        "inherited_fixed_index_rows": lock_index.E2E_LOCK_INDEX.fixed_row_count,
        "not_applicable_owner_locks": [row["path"] for row in not_applicable],
        "artifact_rows": full_rows,
        "artifact_families": artifact_set.FULL_ARTIFACT_SET.family_cardinality,
        "bijection_components": len(expected_active),
    }


def main() -> None:
    try:
        result = drive(REPOSITORY_ROOT)
    except (SmokeFailure, component_registry.RegistryError, component_compose.ComposeError) as error:
        print(f"SYNTHETIC_FULL_V1 topology smoke drive FAILED: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    print(
        "SMOKE SYNTHETIC_FULL_V1 topology "
        f"registry={result['component_manifests']}/{result['active_components']}"
        f"/{result['inactive_components']} "
        f"build_roots={','.join(result['admitted_build_roots'])} "
        f"index_rows={result['fixed_index_rows']} (inherited {result['inherited_fixed_index_rows']}) "
        f"not_applicable={len(result['not_applicable_owner_locks'])} "
        f"artifacts={result['artifact_rows']}rows/{result['artifact_families']}families "
        f"bijections={result['bijection_components']}"
    )


if __name__ == "__main__":
    main()
