# Operational manager failure simulations

`corpus-v1.json` is a deterministic, simulation-only failure-injection corpus
for the activation-locked operational manager core. Every scenario runs in a
new temporary workspace. Scenarios that need Git construct a disposable local
repository; pushed-state recovery uses a disposable local bare remote.

The corpus exercises real read-only manager primitives and validators, but it
does not invoke Codex, Claude, a worker, or a reviewer. It does not mutate the
repository's canonical `backlog/`, activate a run, integrate a candidate, or
authenticate any provider, command, human, or remote identity.

The per-scenario fields are deliberately explicit:

- `mode: SIMULATION` means the case is synthetic;
- `qualification_level: null` means it grants no P0-P3 level;
- `qualification_evidence: false` means its result cannot be cited as measured
  environment or provider qualification evidence.

The test harness maps handlers by scenario ID and requires the ordered corpus
ID list to equal the complete handler list. A corpus entry therefore cannot be
added as decorative, unexecuted evidence.
