# Provider mappings

[Automation index](../README.md) · [Canonical roles](../roles/README.md) ·
[Generator](../generators/README.md)

[`codex.json`](codex.json) and [`claude.json`](claude.json) map canonical role
IDs to provider-native names, output files and skill references. JSON is used
because it is deterministic, reviewable and supported by the standard library;
there is no second prompt body here.

The exact client/model/invocation policy is intentionally absent until runtime
qualification. Native adapters inherit the selected main session's qualified
model and permissions.
