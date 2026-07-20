# Automation tests

[Automation index](../README.md) · [Qualification](../spec/qualification.md)

[`test_validation.py`](test_validation.py) exercises the dependency-free
task/run invariants. [`test_markdown_validation.py`](test_markdown_validation.py)
exercises the package-scoped Markdown checker without reading another
package's contents. `fixtures/` will contain larger deterministic valid/invalid
campaign corpora; `qualification/` will contain runtime failure-injection
scenarios and expected outcomes. Those two suites are empty in the R0 scaffold
because no runtime/environment is qualified yet. Adding representative corpora
is required before P0/P1; P2/P3 also require restart and multi-day evidence.
