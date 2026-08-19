# OPS-OBS → OPS-EVIDENCE counterpart requirement

`required-counterpart-artefact.json` is the exact artefact `OPS-EVIDENCE`
requires from `OPS-OBS` before it will admit the operational and security audit
batch class. It is exact RFC 8785 JCS octets and is loaded and validated by the
`OPS-EVIDENCE` runtime; a malformed, non-canonical or absent file leaves the
class refused.

It exists because the counterpart does not. `infra/observability/README.md`
states that all 84 obligations are deferred and that "No runtime path produces
or accepts telemetry, audit DSSE, alerts, retention/hold/deletion commands, or
CTR-038 evidence". Rather than consume a producer that is not there, or quietly
omit the class from the generic batch rules, `OPS-EVIDENCE` names what it needs
and fails closed without it.

Every field is machine-checked against a canonical source rather than asserted:

| Field | Checked against |
|---|---|
| `artifact_id`, `key_id`, `payload_type` | `baseline/test-profiles/onboarding-synthetic-v1.yaml`, `project_wire_formats.dsse_payloads.operational_audit_batch` |
| `producer_component_id`, `key_domain` | the canonical key catalogue row for `audit-dsse-signer` |
| `blocking_deferral_ids`, `owning_tasks` | the rows of `infra/observability/deferrals.tsv` whose settling artefact names the operational-audit DSSE envelope, the `audit-dsse-signer` key history or the `CTR-038` digest handoff |

`satisfied` is `false`. Flipping it does not buy admission: the typed `OPS-KEYS`
broker authorises `audit-dsse-signer` only to
`spiffe://bg-open-wallet.test/ops-obs`, so a request from the `OPS-EVIDENCE`
workload identity is refused with `WRONG_IDENTITY` regardless of what this file
claims. Both controls are exercised by `:ops-evidence:opsEvidenceTest`.

This file records a requirement and a current state. It is not evidence that the
counterpart works, and it does not transfer ownership: the blocking deferrals
remain owned by the task named in `owning_tasks`.
