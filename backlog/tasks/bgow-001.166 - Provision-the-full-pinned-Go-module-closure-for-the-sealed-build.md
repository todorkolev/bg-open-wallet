---
id: BGOW-001.166
title: Provision the full pinned Go module closure for the sealed build
status: Done
assignee:
  - '@bgow-166-implementation-sonnet55-a1'
created_date: '2026-09-30 15:31'
updated_date: '2026-09-30 18:17'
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
- [x] #1 verify() still requires every admitted .mod and .zip object and checks each against its recorded h1: digest, refuses any object that no checksum row names (including an .info of an unadmitted coordinate) and refuses a present .info that is not a regular file; it no longer requires an admitted coordinate to have an .info, because proxy metadata carries no recorded digest and Go reads it only for the versions the build list selects. No other admission rule changes and the sealed entrypoint verification is untouched.
- [x] #2 The fetch step also downloads, in workspace mode, exactly the module archives named by non-go.mod rows of the root go.work.sum in addition to the per-module go.sum rows; it never downloads all, never fetches a coordinate no committed checksum row names and never writes back into the repository. The order fetch, verify, volume creation, read-only re-verify is unchanged.
- [x] #3 A new scripts/build/test_go_dependency_provisioning.py, discovered by the existing verify-foundation.sh unittest discovery, proves with synthetic offline stores and each negative failing for its own asserted reason: a full store passes; a store without .info passes; a go.work.sum archive row passes; a flipped .mod byte, an altered .zip member, a missing .zip, a missing .mod with its .info present, an .info of an unadmitted coordinate, an extra unadmitted .mod or .zip, a symlinked or non-regular .info, a zip entry outside module@version/ and a conflicting duplicate digest are each refused. Static assertions cover that the shell derives go.work.sum coordinates before go list -m all, has no argument-less or all go mod download and verifies before docker volume create.
- [x] #4 Focused real controls run once, in scratch, before the ordinary gates and are recorded with exact inputs, commands, exit codes and digests. R-C1 provisions with the repaired scripts from a scratch tree holding the frozen C8 descriptors (go.work, the four go.mod files, infra/iam/spire-keymanager/go.sum SHA-256 9fcb2962ac16a92ae81708e900f2070147d96b3f9d44191cbb1dbb10c79770f9, and go.work.sum equal to go.work.sum.proposed SHA-256 c1ae3806d5d323f7fe5eba0a0f76a1d8e52e79cb06fab08b44c73eafd8dda4ae, manifest digest 2e700261af026e1b0832b05a3e16ead21b6d34ba23d6deb9bff91327bd954633) into a uniquely named bgow-b10-go control volume and reports state=provisioned, Go module store OK: 2421 recorded digests over 4806 objects, then state=existing. R-C2 runs, in the sealed no-network shape (GOPROXY=file:///dependencies/go, volume read-only, GOSUMDB=off, GOTOOLCHAIN=local), go list -m -f main-dir all, go vet and go test -count=1 over the four workspace modules of the frozen C8 tree successfully. R-C3 shows the retained volume bgow-b10-go-f433399890d06bf61bf30e44 still verifies as state=existing. R-C4 shows the unchanged original verifier still refuses the same C8 store for the absent .info objects. The control volume is removed afterwards; if R-C2 fails the task stops and returns the exact failure without relaxing anything further.
- [x] #5 The declared verification commands, git diff --check, automation/bin/swarm verify-candidate and a fresh independent exact-candidate review pass. The candidate changes only the three declared paths: no container-entrypoint.sh, foundation image input, pin, go.sum, go.work.sum, Makefile or other test changes.
- [x] #6 The Final Summary records the successor constraint for BGOW-001.151 attempt 7: carry go.work.sum equal to go.work.sum.proposed (17 added go.mod rows, 12 base rows kept, none removed), provision volume bgow-b10-go-2e700261af026e1b0832b05a with these scripts, and rerun every candidate-bound gate on its own exact commit.
- [x] #7 This task delivers no surface of its own; its result becomes human-visible only through the human-executed demo flows of BGOW-001.151 (AC #5) and the Tier A demo scenario BGOW-001.107, run in the demo environment following the runbook and confirmed by the reviewer in the single final walkthrough, and this task records no human execution of its own. One automated smoke drive over this task's own outputs (the R-C1 provisioning and the R-C2 sealed offline Go run of AC #4) is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
- [x] #4 Focused controls R-C1 to R-C4 and their exact inputs and results are recorded with the candidate evidence.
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

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The Go dependency provisioner now admits a module store whose admitted coordinates lack the digest-less proxy .info metadata and also fetches the module archives named by the root go.work.sum, while every .mod and .zip stays digest-bound and any unnamed or non-regular object is still refused. The real 2421-digest, 4806-object closure was provisioned, re-verified read-only and exercised by a sealed offline Go list, vet and test in scratch (R-C1 to R-C4).
Attempt: 1
Assigned base: ab476810964a07f5a7ff3823525c52020eda299f
Candidate commit: 624485e281bab1abc1a5fece99ef20c6fac08659
Reviewed candidate: 624485e281bab1abc1a5fece99ef20c6fac08659
Review verdict: PASS
Verification result: PASS
Integration commit: 624485e281bab1abc1a5fece99ef20c6fac08659

Independent review report: /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-c1-independent-review-sonnet55-20260930/REVIEW.md (SHA-256 c890daf773ff10aaeaa927cfe8cf38307888003232633d3101cd511955dda9e6); the verdict and the exact reviewed candidate above were parsed from that report by the acceptance script, not asserted by the worker. A procedural engineering assessment, not certification.
Review findings recorded as deferred (all NON-BLOCKING, none discarded, no new source attempt):
* **NB-1** `provision_go_dependencies.py` skip clause `not path.is_symlink()` (introduced by C) has no failing test. Mutant I1 (drop that term) passes 19/19; `test_symlinked_info_is_refused` links to an *existing* file, which the second check refuses regardless. Executed escape: on C a dangling symlink and a symlink loop as `.info` are refused ("not a regular file"); on the I1 mutant both are accepted as "absent" (escape-run.out). Code correct; regression durability missing. Suggest a dangling-symlink case if any further candidate is cut.
* **NB-2** Static shell tests do not pin "workspace mode" or the non-go.mod row filter: mutants I5 (`GOWORK=off go mod download $workspace_coordinates`) and I7 (awk filter dropped) survive. AC3's static list does not require them; only the real R-C1 run exercises them and it passed.
* **NB-3** Phase B "causal negatives" are packet-integrity rule probes with nominal finding labels (F6→CONTROL_LOG_MISMATCH, F7→STAGED_DIFF_MISMATCH); they are not finding-causal. Finding-causal proof is the mutation battery, R-C4 and the F4 delta. **F6 forced failure is UNPROVEN** (never executed; the stop path is conditional and untriggered — R-C1/R-C2 exit 0, scope is exactly three paths, frozen oracle digests unedited). The committed AC4 requires the stop only "if R-C2 fails"; the author correctly did not relabel R-C4 as F6. F4 (recommended) was omitted initially but is now executed and independently replicated — sufficient.
Review-stated unproven items (recorded, not discarded; the bound evidence for the full unit discovery is the author's native exit 0 in the table below):
* Full `unittest discover`: my own run hit my 7-minute cap (exit 124, inconclusive); relied on the author's native exit 0 (430 tests, 613s) plus my discovery listing and the 19-test run.
* R-C1 real-closure provisioning (network ≈47 MB) and R-C2/R-C4 were not re-executed; verified by recorded logs, exit codes, input digests and the F4/R-C3-class replications on the small retained volume.
* `run-target.sh verify` not repeated (instruction); `make verify` full gate not required for this one-package task.
* No human demo exists or is claimed.
CRCP Phase A: /home/user/bgow-scratch/evidence/BGOW-001.166/1/dispatch-preparation/CRCP-PHASE-A.md (SHA-256 7a6a6524315805953264f9193e68ec47b127672f70b5f5c32641b9e3490e927b).
CRCP Phase B: /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/CRCP-PHASE-B.json (SHA-256 5a1ed015e7d08d42f255bfd34e1296cd5ab9b5266269e7319e7513b9407e68b5): 14 controls, a positive and a real-preflight causal negative for each of G166-F1 to F7, frozen before pre-candidate.
Candidate receipts: FINAL-RECEIPT.md SHA-256 5499c40da9e063f2b164e7962f8399cf1ceea5c42ee092f28ea196afe69ad495, DELTA-RECEIPT-1.md SHA-256 7e90d1dc48b0eed402f8866a390cce28b0db18c0e187a07b9dcb980dee342cdf, all under /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/.
Bound commands (native exit, log, SHA-256; two intended refusals exit 1: R-C4-original and F4-delta-negative):
- prework-3: automation/bin/swarm preflight --phase pre-work (pinned-CLI PATH, workspace VIRTUAL_ENV; runs 1-2 exit 1 kept) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/prework-3/stdout.json SHA-256 6fe13ede70a4a69097026cb1d59f03552e9ebb1d14f800d5a133c1ad727e94a4
- focused-unit: python3 -B -m unittest -v scripts/build/test_go_dependency_provisioning.py — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/focused-unit.log SHA-256 e754bd9f38978cbb4b49fcc37d3b260ded1f1ac03ec0623118b7c28827864602
- unittest-discover: python3 -B -m unittest discover -s scripts/build -p test_*.py (430 tests OK in 613 s) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/gates/unittest-discover.out SHA-256 7e99bd354b45b801e4c4ca038d6ca75837da09d962189794ea3b225281dad37a
- bash-n: bash -n on every scripts/build shell script (15) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/gates/bash-n.out SHA-256 430856ac04bb094549b1c60cd0b3f158921748d2e30be42a9e67e1be76e44f10
- mutation-proof: 22 single-site mutations on disposable copies, unmutated control first — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/mutation/mutation-receipt.json SHA-256 c123c276209e1831dd6e66650578f3f44d5adf7abc9dc6893eb2c7bbc272712f
- R-C1-first: scripts/build/provision-go-dependencies.sh --volume <control> on frozen C8 descriptors (state=provisioned, 2421 digests over 4806 objects) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/rc/rc1-first.out SHA-256 668808da95b08a749c0a71cf8fffbf2c93b7fd6297f47d10d0dae0e531baaded
- R-C1-second: same command again (state=existing) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/rc/rc1-second.out SHA-256 7689379202179316813dddb31e0fa46840c79acb472dd5e31fb2206863cb5bd3
- R-C2: sealed no-network go list -m -f main-dir all; go vet; go test -count=1 over the four workspace modules of the frozen C8 tree — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/rc/rc2.out SHA-256 bf0e80a3082c43339e4257f9848ab5b50f5ffaa532d793acfe49822991a53717
- R-C3: provision script against the retained volume bgow-b10-go-f433399890d06bf61bf30e44 (state=existing) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/rc/rc3.out SHA-256 24afa228c7d034242e73f89564d15ac49a0df888250e22d2d2a9f9a12c34be2c
- R-C4-original: original A1 verifier on the same C8 store (intended refusal: 1872 absent .info) — exit 1 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/rc/rc4-original.err SHA-256 7c50053f3e66d7833a6693d8257b6554f1c341ccac043884dc2837c5fd0b967d
- R-C4-repaired: repaired verifier on the same C8 store — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/rc/rc4-repaired.out SHA-256 d6ad7a43014bb5df7d69b9f601ab214171de1682d95bbd9e7ff753c2ef003bf4
- diff-check: git diff --check A1..C1 — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/gates/diffcheck-A1-C.txt SHA-256 c5845970c8ebf14798e0f86f00a8883259a9874513742563d95fabaa4a0f8b78
- pre-candidate: automation/bin/swarm preflight --phase pre-candidate (ready, Phase B bound) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/precandidate-1/stdout.json SHA-256 eaf85497b2fc66ca3349f18226e13d80b3219cdaec13773db69d999cca691a5a
- run-target-verify: ./scripts/build/run-target.sh verify on exact C1 (BUILD SUCCESSFUL in 40m 21s, go_module_store=verified) — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/gates/run-target-verify/stdout.log SHA-256 d7b9787484b140f8e6242df2e262fc0404e57a96327a8635ee0d27c970832f62
- verify-candidate-root: automation/bin/swarm verify-candidate BGOW-001.166 --base A1 --candidate C1 at the clean campaign root — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/gates/verify-candidate-root/stdout.json SHA-256 73e355f1a9a0116ad5f7df6c48d5df1b8a5e78244a075e10f7f307f677e3086f
- F4-delta-positive: retained F4 delta: sealed go list -m all on an unmodified copy of the retained real store — exit 0 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/f4-info-removed/positive.out SHA-256 236551c28bdf83cd110430a961a76885bd989989800eda88486c34abb8d85d9f
- F4-delta-negative: retained F4 delta: one selected .info removed (intended refusal: no such file) — exit 1 — /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/controls/f4-info-removed/negative.err SHA-256 f20ace5b4df3d887e47df84c90af05d14b3af5abef131142a3c755d611e6ab2b
Execution environment: container fa2385b377cb as vscode; the global Claude and Codex CLIs had drifted (2.1.284 and 0.153.4), so pre-work ran with an isolated pinned prefix /home/vscode/bgow-scratch/toolchains/bgow-166-agent-clis (Claude Code 2.1.218, Codex CLI 0.145.0, from the repo's own pins) first on PATH with VIRTUAL_ENV=/workspaces/bg-open-wallet/.venv; pre-work runs 1 and 2 exited 1 and are kept. Docker pulls and builds used a disposable empty DOCKER_CONFIG because the devcontainer credential helper exits 255. Receipt /home/user/bgow-scratch/evidence/BGOW-001.166/1/bgow-166-implementation-sonnet55-a1/env-recovery/RECOVERY-RECEIPT.txt SHA-256 75cc220a83787a1cf26fec2ea5a416b7c664b6f51ecb3c7090615a639195dda7; capacity receipt CAPACITY-REMAINING-1.txt SHA-256 94c4098ea4dcfad079042d9752c72bcea30a7baba48f5cfe45156e4e41c22ffb.
Scope and demo: a source-only task that changed exactly the three declared scripts/build paths and records no human execution; AC #7 is an engineering routing criterion discharged by the automated R-C1 provisioning and R-C2 sealed offline Go smoke drive, and its human-visible result arrives only through the human-executed flows of BGOW-001.151 AC #5 and BGOW-001.107 in the single final walkthrough.
Retained F4 delta control: the Phase A row for G166-F4 recommends a selected-.info-removed negative if cheap; it was omitted from the author run, executed afterwards on disposable copies of the retained real volume and recorded in DELTA-RECEIPT-1.md outside the frozen Phase B (positive exit 0, negative exit 1 with no such file, the repaired verifier still admitting the store).
F6 review disposition: F6 forced failure is UNPROVEN (never executed) and is not relabelled as R-C4 or the F4 delta; the stop rule was not triggered because R-C1 and R-C2 exited 0, the source stayed exactly the three declared paths and no oracle digest was edited; accepted as NON-BLOCKING NB-3 by the independent review.
Successor constraint: BGOW-001.151 attempt 7 must carry go.work.sum equal to go.work.sum.proposed (SHA-256 c1ae3806d5d323f7fe5eba0a0f76a1d8e52e79cb06fab08b44c73eafd8dda4ae), which adds 17 go.mod rows against C8 (12 base rows kept, none removed) and therefore 18 added rows against A6; it must provision the new Go volume bgow-b10-go-2e700261af026e1b0832b05a with these scripts (make provision-go-dependencies) before make verify; and it must rerun every candidate-bound gate on its own exact commit C9, with nothing transferred from C8 or from this task.
<!-- SECTION:FINAL_SUMMARY:END -->
