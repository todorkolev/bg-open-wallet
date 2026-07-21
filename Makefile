.PHONY: dev-doctor install-dev verify verify-automation verify-devcontainer verify-docs

install-dev:
	python3 -m pip install --requirement requirements-dev.txt
	npm ci --prefix automation

verify: verify-docs verify-automation verify-devcontainer

verify-docs:
	./scripts/check-docs

verify-automation:
	test "$$(automation/bin/backlog --version)" = "1.48.0"
	./automation/bin/swarm validate

verify-devcontainer:
	python3 .devcontainer/scripts/check-config.py
	bash -n .devcontainer/scripts/wait-for-docker.sh
	bash -n .devcontainer/scripts/doctor.sh

dev-doctor:
	bash .devcontainer/scripts/doctor.sh
