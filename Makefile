.NOTPARALLEL:

export PYTHONDONTWRITEBYTECODE := 1

BUILD_RUNNER := ./scripts/build/run-target.sh

.PHONY: bootstrap contract-test dependency-probe dev-doctor format-check install-dev integration-test lint npm-additivity-probe provenance provision-jvm-dependencies provision-web-dependencies sbom security-test unit-test verify verify-automation verify-build-foundation verify-devcontainer verify-docs verify-reproducibility verify-workload web-dependency-probe

install-dev:
	python3 -m pip install --disable-pip-version-check --only-binary=:all: --require-hashes --requirement scripts/build/requirements.lock
	npm ci --prefix automation

bootstrap:
	$(BUILD_RUNNER) bootstrap

provision-jvm-dependencies: provision-web-dependencies
	./scripts/build/provision-dependencies.sh

provision-web-dependencies:
	./scripts/build/provision-web-dependencies.sh

dependency-probe:
	$(BUILD_RUNNER) dependency-probe

web-dependency-probe:
	$(BUILD_RUNNER) web-dependency-probe

npm-additivity-probe:
	$(BUILD_RUNNER) npm-additivity-probe

format-check:
	$(BUILD_RUNNER) format-check

lint:
	$(BUILD_RUNNER) lint

unit-test:
	$(BUILD_RUNNER) unit-test

contract-test:
	$(BUILD_RUNNER) contract-test

integration-test:
	$(BUILD_RUNNER) integration-test

security-test: verify-build-foundation
	$(BUILD_RUNNER) security-test

sbom:
	$(BUILD_RUNNER) sbom

provenance:
	$(BUILD_RUNNER) provenance

verify: verify-docs verify-automation verify-devcontainer verify-build-foundation verify-workload sbom provenance verify-reproducibility

verify-docs:
	./scripts/check-docs

verify-automation:
	test "$$(automation/bin/backlog --version)" = "1.48.0"
	./automation/bin/swarm validate

verify-devcontainer:
	python3 .devcontainer/scripts/check-config.py
	bash -n .devcontainer/scripts/wait-for-docker.sh
	bash -n .devcontainer/scripts/doctor.sh

verify-build-foundation:
	./scripts/build/verify-foundation.sh

verify-workload:
	$(BUILD_RUNNER) verify

verify-reproducibility:
	./scripts/build/test-reproducibility.sh

dev-doctor:
	bash .devcontainer/scripts/doctor.sh
