.PHONY: install-dev verify verify-docs verify-spec-bridge verify-automation

install-dev:
	python3 -m pip install --requirement requirements-dev.txt

verify: verify-docs verify-spec-bridge verify-automation

verify-docs:
	./scripts/check-docs

verify-spec-bridge:
	PYTHONDONTWRITEBYTECODE=1 python3 tools/spec_bridge/export_spec_snapshot.py check
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover tools/spec_bridge/tests -p 'test_*.py'
	PYTHONDONTWRITEBYTECODE=1 python3 tools/spec_bridge/verify_repository.py

verify-automation:
	./automation/bin/swarm validate
