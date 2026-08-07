# Synthetic transport owner lock

No `synthetic-run-transport-v1.lock.json` instance is accepted or stored by
BGOW-001.05. The validator is implemented in `scripts/platform/transport_lock.py`.

The accepted-lock lifecycle is cyclic with no eventual writer. The schema is closed, requires all twelve fields and fixes `pin_state` to `RESOLVED`, so an instance is fully resolved or absent. Canon assigns both `producer_task` and `release_acceptance_task` for this lock to BGOW-001.05 at profile line 5260, yet the root and edge certificates are created pre-run by OPS-KEYS, whose custody is BGOW-001.22, and BGOW-001.22 depends on this task and consumes this lock read-only. No task in the current graph can write a canonically accepted instance, and writing syntactically valid placeholders under `RESOLVED` would be the fixture-as-fallback AC#4 forbids.

The closed G1 schema carries no CoreDNS artifact field although canon requires that digest pinned in this lock at profile line 112 and cross-cutting lines 109 to 110. The generator is in `packages/contracts`, outside this task's scope, and BGOW-001.01 which owns it is Done.
