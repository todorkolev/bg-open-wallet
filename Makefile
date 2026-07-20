.PHONY: install-dev verify verify-docs verify-automation

install-dev:
	python3 -m pip install --requirement requirements-dev.txt
	npm ci --prefix automation

verify: verify-docs verify-automation

verify-docs:
	./scripts/check-docs

verify-automation:
	test "$$(automation/bin/backlog --version)" = "1.48.0"
	./automation/bin/swarm validate
