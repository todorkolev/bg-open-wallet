.PHONY: verify verify-docs verify-automation

verify: verify-docs verify-automation

verify-docs:
	./scripts/check-docs

verify-automation:
	./automation/bin/swarm validate
