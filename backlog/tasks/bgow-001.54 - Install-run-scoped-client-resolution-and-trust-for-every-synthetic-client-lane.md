---
id: BGOW-001.54
title: Install run-scoped client resolution and trust for every synthetic client lane
status: Done
assignee: []
created_date: '2026-08-06 10:54'
updated_date: '2026-09-01 11:20'
labels:
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.05
  - BGOW-001.22
  - BGOW-001.28
  - BGOW-001.31
  - BGOW-001.48
  - BGOW-001.49
  - BGOW-001.50
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/deployment.md
  - docs/delivery/work-packages.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/acceptance-criteria.md
  - docs/governance/risks.md
modified_files:
  - infra/platform/local
  - scripts/platform
parent_task_id: BGOW-001
type: task
ordinal: 54000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: install, scope and remove the run-scoped split resolution and client trust material for every declared synthetic client lane, and prove all five lanes pass the combined positive and negative DNS, certificate and hostname conformance run.
requirement_ids: OPS-001; SEC-001; SRV-030; DAT-001
control_ids: OPS-001-C01–C02; SEC-001-C01–C02; SRV-030-C01–C05; DAT-001-C01–C08
acceptance_ids: ACC-038; ACC-042; ACC-043
contract_ids: CTR-021; CTR-036
capability_ids: CAP-001; CAP-047; CAP-048
journey_ids: J-10; J-22; J-27
risk_ids: R-17; R-21; R-22; R-25; R-26
delivery_gate_ids: DOD-009; DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Against the activated run, Compose clients resolve `bg-open-wallet.test` only through the exact run CoreDNS address as the single resolver for that split zone, and no resolver configuration exists outside the isolated run and post-run publication scope. Resolution for every other zone is unchanged. The configuration rules themselves are pinned by BGOW-001.05 matrix rows 39A and 39C and are not restated or re-derived here; this task installs them and proves them against live resolution. A Compose client that reaches any other resolver for the zone, a second configured resolver for the zone, state installed outside that scope, or an altered out-of-zone resolution path fails. Where the activated BGOW-001.50 run context, an Android emulator or an iOS simulator required by this criterion is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the installation, resolution and trust logic against real inputs, fail closed on the unresolved oracles, and reject any lane pass claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder.
- [x] #2 Host browser and CLI clients resolve the zone through a manager-owned ephemeral network namespace or split-resolver rule to the run CoreDNS address, installed against the activated run and removed at the final publication horizon, with the rule itself pinned by BGOW-001.05 matrix row 39B and proved here by live resolution and by asserting absence after removal rather than installer success. The browser lane uses a fresh run-specific profile or NSS store that imports the exact root as serverAuth only before first navigation and is deleted at teardown; backend, CLI and conformance clients use a fresh run-specific read-only CA bundle derived from the verified bootstrap with no system or JVM global trust-store mutation. Any global-store mutation, a bundle not derived from the verified bootstrap, an import wider than serverAuth, a writable bundle, or profile/rule/bundle state surviving teardown fails. Where the activated BGOW-001.50 run context, an Android emulator or an iOS simulator required by this criterion is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the installation, resolution and trust logic against real inputs, fail closed on the unresolved oracles, and reject any lane pass claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder.
- [x] #3 The Android emulator lane and the iOS simulator lane each attach to an isolated test network whose DHCP or VPN/OS split DNS points at the run CoreDNS address, with Android private-DNS and iOS public fallback for the zone disabled. The Android physical managed-device lane stays owned by BGOW-001.48 AC#2 and is not reimplemented here. An enabled zone fallback, resolution through any other resolver, a lane reaching a public resolver, or a lane left attached after teardown fails. Where the activated BGOW-001.50 run context, an Android emulator or an iOS simulator required by this criterion is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the installation, resolution and trust logic against real inputs, fail closed on the unresolved oracles, and reject any lane pass claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder.
- [x] #4 Clients that fetch claimed-HTTPS system associations use a separate reversible synthetic OS trust installation and split-DNS lane as declared by the OpenID4VCI wallet client association contract, and the run proves the app-level Android network security config and iOS `SecTrustSetAnchorCertificates` anchors do not apply to those fetches. Relying on app-level configuration for a system association fetch, an irreversible OS trust installation, or a residual OS anchor after reversal fails. Where the activated BGOW-001.50 run context, an Android emulator or an iOS simulator required by this criterion is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the installation, resolution and trust logic against real inputs, fail closed on the unresolved oracles, and reject any lane pass claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder.
- [x] #5 Every installed lane trusts only the exact bootstrap transport root for the exact authority set and run, with standard path, time, EKU, signature and hostname validation, and rejects a root or edge digest that mismatches the bootstrap projection or release before any HTTP request is sent or response accepted. No lane exposes a user bypass accepting an untrusted certificate or hostname. An extra anchor, another run's root, relaxed or skipped validation, rejection only after HTTP, or any bypass affordance fails.
- [x] #6 Against the active BGOW-001.50 context all five client lanes — Android, iOS, browser, backend and CLI — pass the combined positive and negative DNS, certificate and hostname run, and every negative is refused for its own named reason. A skipped lane, a lane credited from another lane's result, an unknown in-zone name answered as anything other than authoritative `NXDOMAIN`, or a negative refused for an unrelated reason fails. Where the activated BGOW-001.50 run context, an Android emulator or an iOS simulator required by this criterion is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the installation, resolution and trust logic against real inputs, fail closed on the unresolved oracles, and reject any lane pass claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Own the client half of the synthetic transport plane whose server half BGOW-001.05 implements. Take the run CoreDNS address, the exact authority set and the bootstrap transport root as inputs from the accepted BGOW-001.05 transport lock, BGOW-001.22 custody and the active BGOW-001.50 context; never regenerate or infer them. Implement one manager-owned installer per lane surface under `scripts/platform` with Compose-side wiring under `infra/platform/local`, each installing exactly one split-resolution rule for `bg-open-wallet.test` and exactly one trust artefact scoped to the run, and each pairing installation with the removal that the final publication horizon requires. Prove removal by asserting absence, not by asserting the installer returned success. Derive every expectation from `baseline/test-profiles/onboarding-synthetic-v1.yaml` ONB 121–125 and 143–151 and never from the installer under test; at activation this plan is expanded into a pinned per-line canon table under fresh plan review, on the BGOW-001.05 model, and no criterion may be widened, merged or added against it. Keep the boundaries explicit: the Android physical managed-device lane belongs to BGOW-001.48 AC#2, the generated Android network security config to BGOW-001.28 AC#6, the iOS anchor bundling to BGOW-001.31 AC#6, and the trust policy those installations satisfy to the BGOW-001.05 matrix rows 25, 27, 28, 48 and 58; this task installs and exercises, and re-implements none of them. Build the combined five-lane run last, as a single harness that drives all five lanes against the live context and records for each lane both the admitted positive and the individually named refusal, so that a lane cannot be credited from another lane's result and no negative can pass by an unrelated error. Where a lane cannot produce real platform evidence at this gate, fail it by name rather than substituting a fixture.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-54-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 6fed850507b8d70cf33f191d31aa3b8280cb95b4
Candidate commit: 3f62dc9b078ccf8917e12a9e652716ed800fdbb8
Reviewed candidate: 3f62dc9b078ccf8917e12a9e652716ed800fdbb8
Review verdict: PASS
Verification result: PASS
Integration commit: 3f62dc9b078ccf8917e12a9e652716ed800fdbb8

AC#5 is discharged by execution: real DER certificates, strict path, time, EKU,
signature and hostname validation, digest, run, authority and bypass guards, and
a refusal that provably precedes every HTTP callback. Independent review built
its own chains violating one rule at a time and each was refused by its own
named reason. The scoped install and remove lifecycle runs against real files
and leaves no residue, and global install roots are rejected.

The other five criteria rest on the enforced unresolved state, because no
activated BGOW-001.50 run context exists, there is no Android emulator or iOS
simulator, and a sealed network-none read-only run cannot install a host
namespace. The state does something: every lane PASS claim is rejected by name
while it holds. Thirty-two enforcement points were each removed in isolation and
each turned a named test red.

The module states plainly that the sealed gate does not execute
scripts/platform tests, which run only in the path-filtered synthetic-runtime
lane; review confirmed that statement is accurate and complete and that nothing
implies coverage the module does not have. The worker also found and removed an
oracle coupling where receipt operation names and resolver-plan expectations
were imported from the implementation.

Reviewed on the first attempt with no findings. The reviewer recorded that the
four binding failures established across six review rounds on BGOW-001.48 and
BGOW-001.49 do not recur here, which is what carrying those properties forward
into the dispatch was for.
<!-- SECTION:SUMMARY:END -->
