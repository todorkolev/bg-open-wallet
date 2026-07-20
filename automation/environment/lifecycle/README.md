# Process lifecycle boundary

[Environment index](../README.md)

Prefer the provider's native agent/container lifecycle. Add an executable here
only if preflight proves a thin wrapper is required to relaunch the main
manager. It may hold a local OS lock, fetch an exact campaign branch and apply
bounded backoff; it must not contain a task queue, dependency graph, leases or
campaign state.
