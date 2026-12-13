# bunker roadmap

Tick items off as they land. Work top to bottom.

## M1: Core backup and restore (Postgres, local)
- [x] Repo skeleton: go.mod, Makefile, golangci config, cobra root, slog setup, version flag
- [x] Config loading (viper, YAML + `BUNKER_*` env overrides) and `bunker config validate`
- [x] Interfaces + registries: Database, Executor, Storage, Compressor
- [x] `internal/pgtools`: find pg_dump/pg_restore/psql (versioned dirs + PATH), pick a version >= the server's
- [x] Executor: `local`
- [x] Executor: `docker-exec` (Docker SDK, no TTY, stdcopy demux, name/label lookup)
- [x] Executor: `docker-sidecar` (temporary postgres:<major> container on the target's network)
- [x] Executor: `auto` (local if tools are compatible, else docker-sidecar; exit 5 with fixes otherwise)
- [x] `bunker doctor` (config, DB reachability, client tools, Docker, storage writability, key permissions)
- [x] Test `scripts/install-pg-client.sh` in Docker on ubuntu, debian, rockylinux and alpine images
- [x] Postgres driver: version check, plain and custom formats, backup + restore
- [x] Compressors: none, gzip, zstd
- [x] Storage: local/NFS with atomic writes
- [x] Pipeline with io.Pipe + sha256 tee (backup direction; restore chain lands with magic-byte detection)
- [x] Magic-byte detection for restore (`detect.Detect`, plus the verified restore chain in `pipeline.Restore`)
- [x] Commands: `backup`, `restore` (from storage key or `--file`), `list`  (manifests are written and checked here; signing, `verify` and encryption are M2)
- [x] Output renderers: table, wide, json, yaml, csv
- [x] Integration tests with testcontainers-go (Postgres 14-17, local + docker-exec; `local` cases need host client tools and skip without them)

## M2: Trust and safety
- [x] Manifest: `bunker verify` and deeper checks (basic manifest write/read and the pre-restore checksum landed with the M1 commands)
- [x] age encryption (age + SSH recipients, multiple recipients); `bunker keygen`
- [x] Ed25519 manifest signing and verification
- [x] Retention policies + `bunker prune --dry-run`

## M3: Cloud storage
- [x] S3 (incl. S3-compatible endpoints such as MinIO)
- [x] Azure Blob
- [x] GCS

## M4: Scheduling
- [x] `bunker daemon` with robfig/cron/v3 (in-process overlap guard and retention after each run; cross-process locking and notifications are the next two items)
- [x] Locking (exit code 4 when held)
- [x] Failure/success notifications (webhook)
- [x] systemd unit + example k8s CronJob
- [x] Dockerfile for bunker with Postgres client tools 14-17 included

## M5: More
- [x] Executor: `kube-exec`
- [x] Storage: SFTP
- [x] Database: MySQL/MariaDB
- [x] Database: MongoDB
- [ ] KMS-backed encryption (AWS KMS / Azure Key Vault / GCP KMS)
- [ ] Release: goreleaser, Homebrew tap, container image
