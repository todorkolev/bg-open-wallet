# Synthetic transport owner lock

No `synthetic-run-transport-v1.lock.json` instance is accepted or stored by
BGOW-001.05. The validator is implemented in `scripts/platform/transport_lock.py`.

The accepted-lock lifecycle is cyclic with no eventual writer. The schema is closed, requires all thirteen fields and fixes `pin_state` to `RESOLVED`, so an instance is fully resolved or absent. Canon assigns both `producer_task` and `release_acceptance_task` for this lock to BGOW-001.05 at profile line 5260, yet the root and edge certificates are created pre-run by OPS-KEYS, whose custody is BGOW-001.22, and BGOW-001.22 depends on this task and consumes this lock read-only. No task in the current graph can write a canonically accepted instance, and writing syntactically valid placeholders under `RESOLVED` would be the fixture-as-fallback AC#4 forbids.

## Resolved schema obstacle (historical)

BGOW-001.05 recorded this schema obstacle, quoted here verbatim as history: "The closed G1 schema carries no CoreDNS artifact field although canon requires that digest pinned in this lock at profile line 112 and cross-cutting lines 109 to 110. The generator is in `packages/contracts`, outside this task's scope, and BGOW-001.01 which owns it is Done."

That BGOW-001.05 obstacle is resolved by BGOW-001.144: the regenerated `synthetic-run-transport-v1` schema now requires `coredns_image_manifest_sha256`, so the CoreDNS artifact digest is a closed, pattern-constrained member of this lock and a lock whose CoreDNS digest is absent or malformed is refused. No schema omission remains.

The constraints that remain are not schema omissions. They are the absent accepted lock instance and its runtime qualification, stated above: no canonically accepted `synthetic-run-transport-v1.lock.json` is written here, and BGOW-001.85 owns the real transport/key-provider lock writer. BGOW-001.144 does not qualify, accept or write any lock instance.

## Release run-context activation obstacle

BGOW-001.50 cannot commit an accepted release run-context owner lock from this
offline tree. The accepted key-provider lock and accepted transport lock are
absent, and a live run is required to obtain the bootstrap compact JWS, the
sequence-zero trust projection, and the accepted transport TLS root DER. The
external handoff authority has no local DNS or route, the durable scheduler is
external, and the three institutional reviewer private keys must remain with
their external keyholders.

`ActivationCoordinator` now derives these conditions by inspecting the two
fixed repository lock paths, the fixed external-input artefact/proof paths and
the resolved reachable external handoff/scheduler endpoints before nonce
consumption, activation or writing. It therefore rejects absence by name as
`KEY_PROVIDER_LOCK_MISSING`, `TRANSPORT_LOCK_MISSING`,
`BOOTSTRAP_MATERIAL_MISSING`, `EXTERNAL_HANDOFF_STORE_MISSING`,
`DURABLE_SCHEDULER_MISSING`, and `EXTERNAL_KEYHOLDERS_MISSING`. It never
substitutes zero or placeholder digests. The raw-byte writer entry point has
been removed: only inspected and cryptographically qualified material can reach
the internal writer. It is exercised with real generated inputs only in a
temporary root and no accepted lock instance is stored here.
