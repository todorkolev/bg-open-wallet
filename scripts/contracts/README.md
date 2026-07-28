# G1 contract and policy foundation

`foundation.py` deterministically derives the executable G1 artefacts from the
stage-0 canonical Git inputs. It never rewrites `docs/`, `baseline/`, gitlinks,
or governance state.

Run:

```sh
python3 scripts/contracts/foundation.py generate
python3 scripts/contracts/foundation.py check
python3 scripts/contracts/foundation.py test
python3 -m unittest -v scripts/contracts/test_foundation.py
```

The committed contract schemas are strict execution-admission/profile locks.
They bind (and do not redefine) incorporated protocol wire formats. `READY`
means a candidate for the exact synthetic profile only and becomes effective
only after the separate campaign review and Done evidence. Disabled schemas
accept only no-route gate evidence and cannot model a successful call.

Files inside the shared component roots that another task owns are declared in
`ownership_specs.py`, one exact path per file together with the Backlog.md task
that owns it. The drift walk stays exhaustive over those roots: it subtracts a
claim by exact set membership, so an unclaimed file fails wherever beneath them
it sits, a claim cannot cover a subtree without accounting for its contents, and
a claim inside a directory this generator deletes from is refused.

The generator executes every positive and negative contract fixture with the
repository-owned deterministic JSON Schema subset before it emits a `PASS`.
All object schemas are recursively closed, and the readiness report binds the
exact schema, profile, vector, case-result and report bytes. The validator
always reconstructs its oracle from the immutable source-base Git objects; a
caller-supplied, internally consistent replacement output set is never trusted.
