.NOTPARALLEL:

export PYTHONDONTWRITEBYTECODE := 1

BUILD_RUNNER := ./scripts/build/run-target.sh

.PHONY: bootstrap contract-test dependency-probe dev-doctor format-check install-dev integration-test lint npm-additivity-probe provenance provision-android-toolchain provision-go-dependencies provision-jvm-dependencies provision-web-dependencies sbom security-test unit-test verify verify-android-toolchain verify-automation verify-build-foundation verify-devcontainer verify-deploy verify-deploy-strict verify-docs verify-reproducibility verify-synthetic-e2e verify-workload web-dependency-probe

install-dev:
	python3 -m pip install --disable-pip-version-check --only-binary=:all: --require-hashes --requirement scripts/build/requirements.lock
	npm ci --prefix automation

bootstrap:
	$(BUILD_RUNNER) bootstrap

provision-jvm-dependencies: provision-web-dependencies
	./scripts/build/provision-dependencies.sh

provision-web-dependencies:
	./scripts/build/provision-web-dependencies.sh

provision-go-dependencies:
	./scripts/build/provision-go-dependencies.sh

provision-android-toolchain: provision-jvm-dependencies
	./scripts/build/provision-android-toolchain.sh

verify-android-toolchain:
	./scripts/build/run-android-toolchain.sh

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

verify: verify-docs verify-automation verify-devcontainer verify-build-foundation verify-workload sbom provenance verify-reproducibility verify-deploy

verify-docs:
	./scripts/check-docs

verify-deploy:
	python3 -B scripts/deploy/verify_deploy.py

verify-deploy-strict:
	python3 -B scripts/deploy/verify_deploy.py --require-tools

verify-automation:
	test "$$(automation/bin/backlog --version)" = "1.48.0"
	./automation/bin/swarm validate

verify-devcontainer:
	python3 .devcontainer/scripts/check-config.py
	bash -n .devcontainer/scripts/wait-for-docker.sh
	bash -n .devcontainer/scripts/doctor.sh

verify-build-foundation:
	./scripts/build/verify-foundation.sh
	$(MAKE) verify-synthetic-e2e

verify-synthetic-e2e:
	python3 -B -m unittest \
		scripts.platform.test_lock_admission_runtime.LockAdmissionRuntimeTest.test_compose_negative_fixtures_fail_for_their_own_reason \
		scripts.contracts.test_foundation.FoundationTests.test_contract_vectors_are_real_executed_schema_cases \
		scripts.contracts.test_foundation.FoundationTests.test_cross_profile_and_production_overclaim_are_detectable
	python3 -B -m unittest scripts.platform.test_synthetic_e2e
	python3 -B -m unittest discover -s scripts/release -p 'test_*.py'
	python3 -B -m scripts.platform.synthetic_e2e

verify-workload:
	$(BUILD_RUNNER) verify

verify-reproducibility:
	./scripts/build/test-reproducibility.sh

dev-doctor:
	bash .devcontainer/scripts/doctor.sh
