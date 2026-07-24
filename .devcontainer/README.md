# Development container

[Project home](../README.md) ·
[ADR-002](../docs/architecture/adr/ADR-002.md) ·
[Implementation automation](../automation/README.md)

Това е каноничната development входна точка за Linux dedicated VPS. Един
privileged Dev Container държи repository toolchain-а, main agent session-а и
собствен Docker daemon. Application и service runtime-ите се изграждат и
стартират като отделни inner контейнери с техните собствени image definitions,
dependencies и файлови системи.

Няма Docker sidecar и няма mount на host `/var/run/docker.sock`. Официалният
`docker-in-docker` Feature стартира daemon-а в devcontainer-а и управлява
persistent volumes за `/var/lib/docker` и `/var/lib/containerd`. Премахването
на devcontainer-а не изтрива автоматично тези volumes.

## Стартиране

Host-ът трябва да има Docker и client, който поддържа Dev Container
Specification. От repository root:

```bash
devcontainer up --workspace-folder . --frozen-lockfile
devcontainer exec --workspace-folder . make dev-doctor
devcontainer exec --workspace-folder . make verify
```

VS Code командата **Dev Containers: Reopen in Container** използва същия
`devcontainer.json`; след rebuild изпълнете `make dev-doctor`.
`onCreateCommand` създава non-root workspace `.venv`,
`postCreateCommand` инсталира exact-pinned repository dependencies, а
`postStartCommand` чака bounded време за вътрешния Docker daemon.

Main Codex/Claude client-ът се стартира или attach-ва в този shell от избрания
provider. Image-ът умишлено не съдържа provider credentials и не mount-ва
лична host credential директория. Exact client/model и authentication остават
campaign preflight факт, както изисква `baseline/versions.lock`.
`BGOW_DEVCONTAINER=1` е изричният environment marker за attach contract-а;
`make dev-doctor` го проверява заедно с non-root user-а, workspace `.venv`,
repository Python dependencies и двата agent state mount-а.

## Persistent agent state

Два named volume-а пазят state-а на agent CLI-тата между rebuild-и, по същия
модел като Feature-managed DinD volume-ите:

| Volume | Mount point | Съдържание |
|---|---|---|
| `bgow-claude-home` | `/home/vscode/.claude` | Claude Code `settings.json`, `.credentials.json`, `.claude.json`, `projects/` session history и memory |
| `bgow-codex-home` | `/home/vscode/.codex` | Codex CLI `auth.json`, `config.toml`, `sessions/`, `history.jsonl` |

`containerEnv` задава `CLAUDE_CONFIG_DIR=/home/vscode/.claude`, защото по
подразбиране Claude Code държи `.claude.json` в home root-а, тоест извън
volume-а. `CODEX_HOME=/home/vscode/.codex` фиксира изрично същото за Codex.
Dockerfile-ът създава двата mount point-а с owner `vscode` и mode `0700`: без
тях Docker инициализира volume-ите root-owned и non-root user-ът не може да
пише в тях.

Това е container-scoped persistence, а не host credential mount. Volume-ите
обаче съдържат живи provider credentials и трябва да се третират като secret
storage на VPS-а; те не са част от repository state и не се backup-ват от Git.

### Пренасяне при първото включване

Rebuild-ът, който въвежда volume-ите, ги създава празни, затова текущият login
и history се губят, ако не бъдат пренесени. Още в стария container, след
изход от Claude и Codex, за да не се архивира state по време на запис:

```bash
tar -czf .agent-state-backup.tar.gz -C /home/vscode .claude .claude.json .codex
```

След rebuild `.claude.json` се премества в новия config dir, защото вече се
чете оттам:

```bash
tar -xzf .agent-state-backup.tar.gz -C /home/vscode
mv /home/vscode/.claude.json /home/vscode/.claude/.claude.json
rm .agent-state-backup.tar.gz
```

Архивът е gitignore-нат, но съдържа credentials: изтрийте го веднага след
restore. Алтернативата е нов login с `claude` (`/login`) и `codex login`, при
което се губи само предишният session history.

## Inner application контейнери

- Всеки `apps/`, `services/` или adapter component притежава своя Dockerfile и
  dependency lock; езиковите му SDK/runtime packages не се инсталират глобално
  в devcontainer-а.
- Manager/bootstrap orchestration е единственият actor, който управлява DinD
  lifecycle-а. Това е authorization policy в общия devcontainer, не отделна
  OS security boundary.
- Inner контейнер не получава Docker socket, освен ако отделно ADR и task scope
  не приемат такава нужда.
- Development Docker topology не променя production Podman/Quadlet contracts.

Докато component skeleton-ите още липсват, тази промяна не измисля общ
`compose.yml`. Orchestration manifest-ите се добавят с component contracts и
трябва да използват unique project names, networks и named volumes, така че
приложенията да не споделят неволно packages или mutable state.

## Проверка и reset

`make verify-devcontainer` е offline structural gate. Реалният VPS qualification
се изпълнява с frozen lockfile, `make dev-doctor`, inner-container smoke,
source bind-mount smoke, restart/rebuild и cache-persistence smoke. До записване
на това evidence `ai-development-runtime` остава
`PENDING_R0_QUALIFICATION`.

За чист Docker cache първо спрете devcontainer-а, после премахнете само
неговите `dind-var-lib-docker-*` и `dind-var-lib-containerd-*` volumes след
изрична проверка на имената. Това е destructive reset и не е част от нормален
rebuild.

`bgow-claude-home` и `bgow-codex-home` също преживяват rebuild и се премахват
само с изричен `docker volume rm`. Това изтрива provider login-а и целия
agent session history и е правилният ход при compromised credentials или при
предаване на VPS-а.
