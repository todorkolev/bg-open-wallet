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
provider. Image-ът умишлено не съдържа provider credentials. Exact client/model
и authentication остават campaign preflight факт, както изисква
`baseline/versions.lock`.

## Manager runtime closure

`manager-runtime.pref` е repository-owned pin за manager runtime closure-а.
Canon-ът фиксира Docker Engine 29.6.2; repository pin-ът фиксира
точните client/server builds и Buildx, Compose, containerd и runc версиите,
защото те не са избрани в `docs/` или `baseline/` и не трябва да се извеждат от
случайно инсталирана машина.

Dockerfile-ът инсталира exact Debian 12 package coordinates преди official
`docker-in-docker` Feature-а. Feature-ът продължава да притежава privileged DinD
lifecycle-а и persistent volume-ите. Неговият latest-release Buildx downloader
е изключен, но Buildx capability-то се запазва чрез exact-pinned official
`docker-buildx-plugin` package; така downloader-ът не може да overwrite-не
пина. `containerd.io` съдържа и exact runc binary.

APT preference stanzas остават native source за Debian coordinates, а
metadata полетата са machine-checked срещу тях. Същият parser извежда Ubuntu
coordinates, проверява `devcontainer.json` и се изпълнява от самия Dockerfile
installer преди първото `apt-get`. Така APT pin-ът остава директно consumable,
но divergence между неговите представяния не може да премине rebuild.
`doctor.sh` делегира на същия runtime check и не пази втори engine literal.

`scripts/build/provision-manager-runtime.sh` е отделният ubuntu-24.04 runner
installer, но чете същия pin и неговите distro-specific Ubuntu package
coordinates. Така двата installer-а не споделят package coordinate между
различни distributions, а споделят една и съща изисквана runtime closure.

## Git достъп до `origin`

`origin` е SSH remote, а `.devcontainer/devcontainer.json` mount-ва host
`~/.ssh` read-only върху `/home/vscode/.ssh`, за да работи `git fetch/push`
вътре в контейнера. Private key не влиза в image-а, в named volume или в Git.
`remoteUser` е `vscode` (UID 1000) като host developer-а, така че `0600`
режимът на ключа и `known_hosts` записът се пренасят непроменени.

Git identity-то (`user.name`, `user.email`) не идва оттам: VS Code Dev
Containers копира host `~/.gitconfig` при старт на контейнера. Ако на host-а
няма глобален `~/.gitconfig`, в контейнера липсва identity и commit-ите падат —
затова го настройте веднъж на host-а:

```bash
git config --global user.name "<име>"
git config --global user.email "<адрес>"
```

Проверка вътре в контейнера: `ssh -T git@github.com` и
`git ls-remote origin main`.

Компромисът е записан в ADR-002: read-only `~/.ssh` дава на всеки процес в
контейнера, включително на автономните агенти, пряк read достъп до ключа. Това
е приемливо само при dedicated-VPS trust model-а.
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

`containerEnv` насочва `CLAUDE_CONFIG_DIR` и `CODEX_HOME` към тези два пътя,
защото иначе Claude Code държи `.claude.json` в home root-а, извън volume-а.
`claude-settings.default.json` и `codex-config.default.toml` влизат в image-а
като first-run defaults за permission mode, sandbox posture и effort; Docker ги
прилага само докато volume-ът е още празен, след което локалните промени
печелят. Точната обосновка на mount ownership-а и на seed-овете стои в
коментарите на `Dockerfile`, а `make verify-devcontainer` фиксира съдържанието
им.

Това е container-scoped persistence, а не host credential mount, и остава извън
repository state. Volume-ите съдържат живи provider credentials, затова са
secret storage на VPS-а. Non-interactive default-ът е допустим единствено
заради приетия dedicated-VPS trust model от ADR-002.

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
