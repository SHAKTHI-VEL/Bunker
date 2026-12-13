# bunker

`bunker` is a Go CLI for backing up and restoring databases. It streams dumps through
optional compression and encryption to pluggable storage, and can run on a cron schedule.
Postgres is the first database; MySQL, MongoDB and others come later.

Full design: @docs/ARCHITECTURE.md
Milestones and current status: @docs/ROADMAP.md

## Commands

```bash
make build          # go build -o bin/bunker ./cmd/bunker
make test           # go test ./... -race
make test-int       # integration tests (needs Docker): go test -tags=integration ./...
make lint           # golangci-lint run
make fmt            # gofmt -s -w . && goimports -w .
go run ./cmd/bunker --help
```

Run `make fmt lint test` before saying a task is done.

## Layout

```
cmd/bunker/            main.go (wires cobra root only)
internal/cli/          cobra commands: backup, restore, list, keygen, daemon, config
internal/database/     Database interface + postgres/ (mysql/ later)
internal/executor/     Executor interface + local/, dockerexec/, dockersidecar/
internal/storage/      Storage interface + local/ (also NFS), s3/, azure/, gcs/
internal/compress/     Compressor interface + none, gzip, zstd
internal/crypto/       Encryptor interface + age; signing (ed25519)
internal/pipeline/     wires db -> compress -> encrypt -> storage with io.Pipe
internal/detect/       magic-byte detection for restore
internal/manifest/     per-backup JSON manifest, checksums, signatures
internal/retention/    retention policies
internal/scheduler/    daemon mode (robfig/cron/v3), locking
internal/output/       renderers: table, wide, json, yaml, csv
internal/config/       viper config loading + validation
internal/doctor/       environment checks behind `bunker doctor`
internal/pgtools/      finds pg_dump/pg_restore/psql and picks the matching version
scripts/               install-pg-client.sh (installs Postgres client tools, run by the user)
```

## Rules that must not be broken

1. **Stream, never buffer.** Dumps can be many GB. Use `io.Reader`/`io.Writer` and
   `io.Pipe`, with no `io.ReadAll`, `bytes.Buffer` of whole dumps or temp files. Always
   propagate errors from both sides of a pipe (`pw.CloseWithError(err)`).
2. **Order of wrappers:** dump -> compress -> encrypt -> store. Restore reverses it.
   Never compress after encrypting.
3. **No TTY on docker exec** (`Tty: false`), and demux stdout and stderr with
   `stdcopy.StdCopy`. A TTY corrupts binary dumps.
4. **stdout is for data/output only.** Logs, progress and warnings go to stderr
   (`log/slog`), so `bunker list -o json | jq` stays clean.
5. **Secrets never appear in argv, logs, errors or manifests.** Pass DB passwords via
   `PGPASSWORD` env on the child process or a `PGPASSFILE`. Redact DSNs in logs.
6. **Do not roll our own crypto.** Use `filippo.io/age` for encryption and
   `crypto/ed25519` for signing. Refuse to load private keys with permissions wider
   than 0600.
7. **Detect formats by magic bytes, not file extensions** (see `internal/detect`).
8. **Atomic writes** for local/NFS storage: write `<name>.partial`, fsync, rename.
9. Every backup writes a manifest. Restore verifies the checksum (and signature if
   configured) **before** touching the target database.
10. **bunker never installs software or runs `sudo` itself.** If pg_dump, pg_restore or psql
    are missing or too old, report it (via `bunker doctor` and in the error message), print
    the exact fix (`scripts/install-pg-client.sh <major>` or `executor.type: docker-sidecar`),
    and stop. With `executor.type: auto`, fall back to docker-sidecar instead.
11. All long operations take a `context.Context` and honour cancellation (Ctrl-C must
    kill the child `pg_dump` and leave no partial object marked as complete).

## Conventions

- Go 1.23+. Module path: `github.com/YOUR_ORG/bunker` (replace once the repo exists).
- Libraries: cobra, viper, robfig/cron/v3, gocloud.dev/blob, klauspost/compress,
  filippo.io/age, docker/docker client, jedib0t/go-pretty/v6, testcontainers-go.
  Ask before adding any other dependency.
- New backends register themselves in a registry map (`database.Register("postgres", ...)`)
  so the CLI never imports concrete implementations directly except in `cmd/bunker`.
- Errors: wrap with `fmt.Errorf("doing x: %w", err)`, lowercase, no trailing period.
  User-facing CLI errors should say what to do next.
- Commands return structs; `internal/output` renders them. No `fmt.Printf` tables in
  command code.
- Table output: human sizes (`1.4 GiB`) and local time. JSON: raw bytes and RFC 3339 UTC.
  No colour when stdout isn't a TTY or `NO_COLOR` is set.
- Tests: table-driven, with `t.Parallel()` where safe. Unit tests use fakes for Executor
  and Storage. Integration tests (`//go:build integration`) use testcontainers-go
  with real Postgres versions 14-17.
- Exit codes: 0 ok, 1 general error, 2 usage error, 3 verification failed (checksum or
  signature), 4 lock held (another run in progress), 5 missing or incompatible
  dependency (e.g. pg_dump not found or older than the server).

## Workflow

- Work milestone by milestone from docs/ROADMAP.md. Tick off items as they land.
- For a new database, storage, executor or compressor, use the matching slash command
  in `.claude/commands/`.
- After changes touching pipeline, crypto, executor or storage, run the
  `bunker-reviewer` agent.
