# Native agent renderer

[Automation index](../README.md) · [Providers](../providers/README.md) ·
[Roles](../roles/README.md)

[`render_agent_definitions.py`](render_agent_definitions.py) combines one
canonical role body with a small provider mapping and writes native Codex TOML
or Claude Markdown. Generated files contain a digest of the role plus its
provider mapping and must never be hand-edited.

```bash
automation/bin/swarm render-agents
automation/bin/swarm check-generated
```

The manager role is deliberately not generated as a spawnable subagent because
the manager must remain the single main session/state writer.
