"""Release artifact, SBOM, provenance and manifest tooling for BGOW-001.04.

This package holds canonicalizers, validators and schema-shaped rules for the
`SYNTHETIC_E2E_V1` release surface. It cuts no release: it emits no release
manifest signature, no implementation-lock index instance, no candidate-cut
record instance and no Trivy trust lock. Those instances are owned by other
tasks, which `scripts/release/NOT-EXECUTABLE-AT-THIS-GATE.md` names.

Every module here reads only repository bytes and caller-supplied object
bytes. None opens a socket or writes a release object. Lock-index validation
invokes the repository component registry, whose read-only Git-index query is
the authority for tracked native locks; its regression uses a temporary Git
repository and never changes the live worktree.
"""

from __future__ import annotations

__all__ = [
    "archives",
    "artifact_set",
    "canonical",
    "cut_record",
    "evidence",
    "lock_index",
    "mobile_assessment",
    "oci",
    "publication",
    "release_identity",
    "supply_chain",
    "trust_capsule",
]
