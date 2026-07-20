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

`fixtures/` contains deterministic pre-activation valid/invalid corpora;
`qualification/` is reserved for runtime failure-injection scenarios and
expected outcomes. Runtime qualification remains absent in R0. P1 requires
the relevant runtime corpus; P2/P3 additionally require restart and multi-day
evidence.
