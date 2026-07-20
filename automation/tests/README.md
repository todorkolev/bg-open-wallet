# Automation tests

[Automation index](../README.md) · [Qualification](../spec/qualification.md)

[`test_validation.py`](test_validation.py) exercises the dependency-free
task/run invariants. [`test_markdown_validation.py`](test_markdown_validation.py)
exercises the package-scoped Markdown checker without reading another
package's contents. [`test_adversarial_corpus.py`](test_adversarial_corpus.py)
executes the versioned [R0-06 adversarial corpus](fixtures/adversarial/README.md)
and pins stable failure identifiers and messages for path escape, forged
snapshot, cross-run dependency, unresolved capability and missing-obligation
attacks.

Focused suites cover BOOTSTRAP scope coverage, full readiness replay, Git and
result/review/evidence facts, lifecycle transitions, false-completion
rejection, exact-run preflight, activation-authorization binding and the
read-only lifecycle CLI. The contract-integration suite constructs complete
schema-valid BOOTSTRAP and synthetic RELEASE task/readiness/coverage/run tuples
and proves their digest graph closes end to end.
Manager-core suites use only temporary repositories and deterministic fake
adapters. They cover hardened exact-commit reads, duplicate-manager rejection,
including a separate competing process, atomic replacement, committed-fact
provenance/current-attempt selection, reviewed-plan and semantic-readiness
replay, state-required records, locked transition refusal and
checkpoint-before-invocation ordering. The injected post-checkpoint crash pushes
and verifies the exact checkpoint in a temporary local bare remote before any
fake adapter call, including a replay of the exact state/proposal/dispatch
tuple. Recovery tests push and clone through a temporary local bare repository,
then exercise the separately labelled local-bare-ref read. They are simulation,
not proof of durable remote object storage, container recreation or
off-container recovery.
`fixtures/qualification/corpus-v1.json` declares
deterministic worker/manager interruption, stale-result, overlapping-scope,
rework, missing-evidence, budget and false-`COMPLETE` control-plane scenarios.

Those corpora and fakes test pure logic and local operational boundaries with
synthetic facts. They are not evidence that a Codex or Claude client,
container, restart mechanism, credentials or product toolchain is qualified.
Runtime qualification remains absent in R0. P0 needs a supervised 5–10-task
run; P1–P3 add real concurrency, recovery and soak evidence.
