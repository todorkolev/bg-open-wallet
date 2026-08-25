# OPS-OBS → OPS-EVIDENCE counterpart requirement

`required-counterpart-artefact.json` is the exact artefact `OPS-EVIDENCE`
requires from `OPS-OBS` before it will admit the operational and security audit
batch class. It is exact RFC 8785 JCS octets and is loaded and validated by the
`OPS-EVIDENCE` runtime; a malformed, non-canonical or absent file leaves the
class refused.

BGOW-001.09 supplies the counterpart in
`integration/control-plane/synthetic-control-plane`. Its composition issues the
producer identity `spiffe://bg-open-wallet.test/ops-obs` from the real run-local
broker trust root, signs the exact operational-audit JCS with
`audit-dsse-signer` in `operations-audit`, and submits the resulting DSSE through
the real generic `OPS-EVIDENCE` batch store. The consumer then independently
verifies the DSSE and admits the recovered canonical payload.

Every field is machine-checked against a canonical source rather than asserted:

| Field | Checked against |
|---|---|
| `artifact_id`, `key_id`, `payload_type` | `baseline/test-profiles/onboarding-synthetic-v1.yaml`, `project_wire_formats.dsse_payloads.operational_audit_batch` |
| `producer_component_id`, `key_domain` | the canonical key catalogue row for `audit-dsse-signer` |
| `blocking_deferral_ids`, `owning_tasks` | the rows of `infra/observability/deferrals.tsv` whose settling artefact names the operational-audit DSSE envelope, the `audit-dsse-signer` key history or the `CTR-038` digest handoff |

`satisfied` is `true`, but the flag does not buy admission: the typed `OPS-KEYS`
broker authorises `audit-dsse-signer` only to
`spiffe://bg-open-wallet.test/ops-obs`, so the integration test proves that a
request from the `OPS-EVIDENCE` workload identity is still refused with
`WRONG_IDENTITY`.

This file records the requirement and current state; the executable producer,
consumer, wrong-identity and key-failure controls are the evidence for the
state. Ownership remains with the task named in `owning_tasks`.
