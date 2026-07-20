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
The focused status suite exercises the small committed, diagnostic-only
operator view, including dirty-tree isolation, hostile Git-environment
sanitization, empty/ambiguous state, malformed and duplicate JSON, dependency
validation and rejection of label-only activation or post-R0 states.
The manager-claim suite exercises atomic two-contender exclusion shared across
linked worktrees, serialized replacement, concurrent-HEAD rejection, strict
malformed-record handling and exact-owner release. Execution-fact tests bind
both worker-only and full review gates to the exact committed task checkpoint.
`fixtures/qualification/corpus-v1.json` declares
deterministic worker/manager interruption, stale-result, overlapping-scope,
rework, missing-evidence, budget and false-`COMPLETE` control-plane scenarios.

Those tests exercise pure logic with synthetic facts. They are not evidence
that a Codex or Claude client,
container, restart mechanism, credentials or product toolchain is qualified.
Runtime qualification remains absent in R0. P0 needs a supervised 5–10-task
run; P1–P3 add real concurrency, recovery and soak evidence.
