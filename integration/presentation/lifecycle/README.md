# Lifecycle teardown integration

This module verifies the coordinated final SVC-STATUS/SVC-TRUST/SVC-TIME
cutover and provides the reusable automatic teardown controller plus canonical
inventory, closure and terminal-evidence tooling owned by BGOW-001.36.

The committed inventory is deliberately a disposable fixture. It is marked
`DISPOSABLE_FIXTURE_CLONE_NEVER_ACCEPTED_BY_BGOW_001_47`; it is neither the
BGOW-001.44 real infrastructure inventory nor a BGOW-001.50 installed trigger.
The controller exercises only fixture surfaces in this module. It cannot
install a scheduler, enumerate real infrastructure or export a real purge root.
The fixed 410 body, HEAD-empty-body and static-only edge routing remain
fixture/clone tooling delegated to BGOW-001.47; the in-process production
SVC-STATUS handler is exercised separately and serves byte-identical current
head bytes through the signed horizon, including while private writes are
sealed, then returns 503 from `CHAIN_INVALID` at signed-head expiry. The shared
private-operation seal instead makes Postgres-backed status allocation and
status publication refuse with `TEARDOWN_SEALED`.

The controller closure digest formula is
`SHA256(exact RFC8785 JCS UTF-8 manifest octets)`, lowercase hexadecimal. The
generator hashes the exact repository bytes, size and executable mode of every
listed runtime file. Run `bin/teardown-controller closure verify` to reverify
the committed manifest and `bin/teardown-controller fixture verify-inventory`
to reverify the fixture inventory.

The trigger removes delay and replacement hazards by construction: its signed
horizon is a constructor value and has no mutable scheduler field. Its
inventory slot and fire state are external durable Postgres-row compare-and-set
values keyed by profile, run, trigger and controller digest. The explicit
postpone/backdate/disable/replace methods are refusal probes, not mutation
paths. The controller guards the remaining external-boundary hazards: wrong
fire time, wrong inventory/controller binding, non-disposable project scope,
resurrection, repeated upload and use after capability destruction.
