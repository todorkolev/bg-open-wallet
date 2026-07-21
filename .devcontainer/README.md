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
лични credential директории. Exact client/model и authentication остават
campaign preflight факт, както изисква `baseline/versions.lock`.
`BGOW_DEVCONTAINER=1` е изричният environment marker за attach contract-а;
`make dev-doctor` го проверява заедно с non-root user-а, workspace `.venv`
и repository Python dependencies.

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
