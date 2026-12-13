---
description: Add a new database driver (e.g. mysql, mongodb)
argument-hint: <database-name>
---

Add a new database driver named `$ARGUMENTS` to bunker.

1. Read @docs/ARCHITECTURE.md and `internal/database/postgres/` as the reference implementation.
2. Create `internal/database/$ARGUMENTS/` implementing the `database.Database` interface:
   - `Version()` queries the server version.
   - `Backup()` builds the native dump command and runs it through the injected `Executor`,
     streaming stdout to the writer. No buffering.
   - `Restore()` picks the right restore tool based on the detected format.
   - Passwords go only through env vars or files, never argv.
3. Add any new magic bytes for this database's native formats to `internal/detect`.
4. Register the driver in its `init()` and import it in `cmd/bunker`.
5. Extend config validation for the driver's fields and add an example to `config.example.yaml`.
6. Write unit tests with a fake Executor that asserts the exact argv and env.
7. Write `//go:build integration` tests with testcontainers-go covering backup -> restore
   round-trip, with and without compression.
8. Update docs/ARCHITECTURE.md and tick or add the item in docs/ROADMAP.md.
9. Run `make fmt lint test`, then the `bunker-reviewer` agent.
