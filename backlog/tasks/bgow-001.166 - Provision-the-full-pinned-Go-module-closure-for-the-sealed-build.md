---
id: BGOW-001.166
title: Provision the full pinned Go module closure for the sealed build
status: In Progress
assignee:
  - '@bgow-166-implementation-sonnet55-a1'
created_date: '2026-09-30 15:31'
updated_date: '2026-09-30 16:30'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.130
references:
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-030.md
  - docs/delivery/work-packages.md
modified_files:
  - scripts/build/provision-go-dependencies.sh
  - scripts/build/provision_go_dependencies.py
  - scripts/build/test_go_dependency_provisioning.py
parent_task_id: BGOW-001
type: task
ordinal: 83400
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none
Outcome: the Go dependency provisioner builds, from the repository-owned go.work, module go.sum files and root go.work.sum alone, a module store that its own verifier admits for any workspace closure those files pin, including graph-only go.mod rows and a root go.work.sum module archive row, while every admission decision stays digest-bound and fail-closed. It fetches only module archives a committed checksum row names and never a coordinate no row admits.
requirement_ids: SUP-001
acceptance_ids: ACC-014
component_ids: PKG-BUILD

Observed in BGOW-001.151 attempt 6, exact C8 1ee871e04054f737990b2c0a78319a5454b2e850 (parent 7450616a124d3a433c7c5d94031e964bceb1c1bb): after that task's own go.work.sum rows are supplied, the fetch still leaves 1872 admitted .info files and the go.work.sum archive google.golang.org/genproto@v0.0.0-20251202230838-ff82c1b0f217.zip absent, so verification refuses the store before any volume is created. Receipt: /home/user/bgow-scratch/evidence/BGOW-001.151/6/bgow-151-implementation-opus55-a6/container-mirror-16/exact-c8-gate/RECEIPT-go-closure.json (SHA-256 68acf8e6ed7b08b9bbbdaaad5df6105233ea95e3ae21bca5809248a910fd0aec). Route analysis: /home/user/bgow-scratch/evidence/BGOW-001.151/6/go-store-recovery-plan/GO-RECOVERY-ROUTE.md (SHA-256 36209fab99f54c58046845e87f14c62e5f372f8250cb04315bfec97ddce02084). The 17 missing go.work.sum rows belong to BGOW-001.151 and are not changed by this task.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 verify() still requires every admitted .mod and .zip object and checks each against its recorded h1: digest, refuses any object that no checksum row names (including an .info of an unadmitted coordinate) and refuses a present .info that is not a regular file; it no longer requires an admitted coordinate to have an .info, because proxy metadata carries no recorded digest and Go reads it only for the versions the build list selects. No other admission rule changes and the sealed entrypoint verification is untouched.
- [ ] #2 The fetch step also downloads, in workspace mode, exactly the module archives named by non-go.mod rows of the root go.work.sum in addition to the per-module go.sum rows; it never downloads all, never fetches a coordinate no committed checksum row names and never writes back into the repository. The order fetch, verify, volume creation, read-only re-verify is unchanged.
- [ ] #3 A new scripts/build/test_go_dependency_provisioning.py, discovered by the existing verify-foundation.sh unittest discovery, proves with synthetic offline stores and each negative failing for its own asserted reason: a full store passes; a store without .info passes; a go.work.sum archive row passes; a flipped .mod byte, an altered .zip member, a missing .zip, a missing .mod with its .info present, an .info of an unadmitted coordinate, an extra unadmitted .mod or .zip, a symlinked or non-regular .info, a zip entry outside module@version/ and a conflicting duplicate digest are each refused. Static assertions cover that the shell derives go.work.sum coordinates before go list -m all, has no argument-less or all go mod download and verifies before docker volume create.
- [ ] #4 Focused real controls run once, in scratch, before the ordinary gates and are recorded with exact inputs, commands, exit codes and digests. R-C1 provisions with the repaired scripts from a scratch tree holding the frozen C8 descriptors (go.work, the four go.mod files, infra/iam/spire-keymanager/go.sum SHA-256 9fcb2962ac16a92ae81708e900f2070147d96b3f9d44191cbb1dbb10c79770f9, and go.work.sum equal to go.work.sum.proposed SHA-256 c1ae3806d5d323f7fe5eba0a0f76a1d8e52e79cb06fab08b44c73eafd8dda4ae, manifest digest 2e700261af026e1b0832b05a3e16ead21b6d34ba23d6deb9bff91327bd954633) into a uniquely named bgow-b10-go control volume and reports state=provisioned, Go module store OK: 2421 recorded digests over 4806 objects, then state=existing. R-C2 runs, in the sealed no-network shape (GOPROXY=file:///dependencies/go, volume read-only, GOSUMDB=off, GOTOOLCHAIN=local), go list -m -f main-dir all, go vet and go test -count=1 over the four workspace modules of the frozen C8 tree successfully. R-C3 shows the retained volume bgow-b10-go-f433399890d06bf61bf30e44 still verifies as state=existing. R-C4 shows the unchanged original verifier still refuses the same C8 store for the absent .info objects. The control volume is removed afterwards; if R-C2 fails the task stops and returns the exact failure without relaxing anything further.
- [ ] #5 The declared verification commands, git diff --check, automation/bin/swarm verify-candidate and a fresh independent exact-candidate review pass. The candidate changes only the three declared paths: no container-entrypoint.sh, foundation image input, pin, go.sum, go.work.sum, Makefile or other test changes.
- [ ] #6 The Final Summary records the successor constraint for BGOW-001.151 attempt 7: carry go.work.sum equal to go.work.sum.proposed (17 added go.mod rows, 12 base rows kept, none removed), provision volume bgow-b10-go-2e700261af026e1b0832b05a with these scripts, and rerun every candidate-bound gate on its own exact commit.
- [ ] #7 This task delivers no surface of its own; its result becomes human-visible only through the human-executed demo flows of BGOW-001.151 (AC #5) and the Tier A demo scenario BGOW-001.107, run in the demo environment following the runbook and confirmed by the reviewer in the single final walkthrough, and this task records no human execution of its own. One automated smoke drive over this task's own outputs (the R-C1 provisioning and the R-C2 sealed offline Go run of AC #4) is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
- [ ] #4 Focused controls R-C1 to R-C4 and their exact inputs and results are recorded with the candidate evidence.
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Keep the provisioner's trust model exactly as its module docstring states: the repository-owned go.work, go.sum and go.work.sum files are the only admission, the store must contain exactly the objects they admit and every .mod and .zip must match its recorded h1: digest. Repair the two places where fetch and verifier disagree about that admitted set without widening it. First, an admitted coordinate may lack proxy .info metadata: Go fetches it only for versions the build list selects, the sealed run fails closed on availability if a selected version lacks it, and everything else in verify() stays. Second, the fetch also downloads the module archives named by root go.work.sum rows, in workspace mode and never all. Add the missing offline test module with positive and per-reason refusal controls, then discharge the real-closure and sealed-offline controls once, in scratch, before the ordinary gates. If control R-C2 fails, stop and return the exact failure so the fallback design (fetch .info for the admitted .mod rows instead of relaxing the verifier) can be planned.

Do not touch container-entrypoint.sh, the foundation image inputs, pins, checksum files, the Makefile or any other test; do not provision or edit a volume by hand; do not fetch archives no committed row admits. The worker model for the repair is Claude Sonnet 5.5 with extra-high effort.

Planned verification commands, recorded verbatim in Notes at activation: focused unittest module scripts/build/test_go_dependency_provisioning.py; bash -n on every scripts/build shell script; controls R-C1 to R-C4; python3 -B -m unittest discover -s scripts/build -p test_*.py; ./scripts/build/run-target.sh verify; git diff --check; automation/bin/swarm preflight pre-candidate; automation/bin/swarm verify-candidate.

Resource forecast on the shared /dev/md3 (10 GiB reserve plus the committed growth of other active operations): worker worktree about 206 MB, new cache volume about 106 MB, control Go volume about 48 MB removed afterwards, evidence at most 64 MiB, run log about 2.4 MB, RAM staging about 230 MB in tmpfs, plus a BuildKit contingency measured by the sampler. A full make verify is not part of this task; its historical exact-C peak is 4.73 GB and it is only added if the plan review requires it.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker identity: bgow-166-implementation-sonnet55-a1 (Agent Workers Claude Sonnet 5.5 xhigh; host-authenticated local profile)
Worker branch: codex/bgow-001-166-attempt-1
Expected worker worktree: /home/user/work/bg-open-wallet/.worktrees/bgow-001.166-attempt-1 (container: /workspaces/bg-open-wallet/.worktrees/bgow-001.166-attempt-1)
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.166 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1; focused unittest module scripts/build/test_go_dependency_provisioning.py; bash -n on every scripts/build shell script; controls R-C1 to R-C4; python3 -B -m unittest discover -s scripts/build -p test_*.py; ./scripts/build/run-target.sh verify; git diff --check; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.166 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1; automation/bin/swarm verify-candidate BGOW-001.166 --base A1 --candidate C1
Reviewed Plan verification list (verbatim, expanded above only by the pre-work step and the --phase/--task/--base/--evidence/--candidate flags): focused unittest module scripts/build/test_go_dependency_provisioning.py; bash -n on every scripts/build shell script; controls R-C1 to R-C4; python3 -B -m unittest discover -s scripts/build -p test_*.py; ./scripts/build/run-target.sh verify; git diff --check; automation/bin/swarm preflight pre-candidate; automation/bin/swarm verify-candidate
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.166/1/dispatch-preparation/CRCP-PHASE-A.md
CRCP Phase A SHA-256: 7a6a6524315805953264f9193e68ec47b127672f70b5f5c32641b9e3490e927b
<!-- SECTION:NOTES:END -->
