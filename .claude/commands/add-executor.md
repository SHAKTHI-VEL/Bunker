---
description: Add a new executor (where dump/restore commands run, e.g. kube-exec)
argument-hint: <executor-name>
---

Add a new executor named `$ARGUMENTS` to bunker.

1. Read @docs/ARCHITECTURE.md and `internal/executor/dockerexec/` as the reference.
2. Create `internal/executor/$ARGUMENTS/` implementing `executor.Executor`:
   - Stream stdin and stdout; keep stderr separate and include its tail in error messages.
   - Never allocate a TTY.
   - Pass env vars (passwords) through the platform's env mechanism, never in argv.
   - Return a non-nil error when the remote command exits non-zero, including the exit code.
   - Cancelling the context must stop the remote process.
3. Register it, add config fields, validation and an example.
4. Tests: a binary round-trip test that pipes random bytes through `cat` and checks they
   come back byte-identical, which catches TTY or line-ending corruption.
5. Update docs and the roadmap, run `make fmt lint test`, then the `bunker-reviewer` agent.
