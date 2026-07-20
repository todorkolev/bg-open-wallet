# R0 adversarial corpus

[`corpus.json`](corpus.json) is the versioned R0-06 negative-test contract.
Each scenario names one mutation and the exact stable `failure_id` and message
that must be observed. The corpus deliberately contains no activation or
runtime fixture: it exercises the deterministic pre-activation boundary only.

The harness reuses the public snapshot exporter/provenance replay,
specification compiler and exact scope-coverage validator. A scenario passes only when the mutation
is rejected and its expected failure tuple is present. Adding a new mutation
therefore requires an explicit, reviewable update to both its identifier and
message contract.

The five initial attacks are:

1. canonical-state path escape;
2. self-consistent forged snapshot with a refreshed digest but false Git
   provenance;
3. dependency on a task that is present but belongs to another run;
4. unresolved release-profile capability disposition; and
5. compiled obligation omitted from all task assignments.
