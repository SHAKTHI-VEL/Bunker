# bunker

**Database backup and restore that is safe to trust at 3 a.m.**

bunker is a command-line tool written in Go. It backs up PostgreSQL, MySQL, MariaDB and MongoDB, streams each dump
through compression and encryption to local disk or the cloud, and restores it only after proving the backup is
intact.

> **Status: pilot.** Feature complete for a first release; packaged releases are not published yet.

[![Watch the 59-second video about bunker](docs/media/bunker-video.jpg)](https://github.com/user-attachments/assets/273e2e90-b9b6-4ef9-acda-3056d3c44184)

[Watch the video](https://github.com/user-attachments/assets/273e2e90-b9b6-4ef9-acda-3056d3c44184).

## At a glance

| | |
|---|---|
| **Databases** | PostgreSQL 14–17 (tested), MySQL, MariaDB, MongoDB |
| **Storage** | Local disk / NFS, Amazon S3 and compatible, SFTP, Azure Blob, Google Cloud Storage |
| **Where dumps run** | Host, inside a Docker container, temporary sidecar container, Kubernetes pod |
| **Security** | age encryption (post-quantum keys by default), Ed25519-signed manifests |
| **Operations** | Cron daemon, retention policies, webhook alerts, health checks, systemd and Kubernetes examples |
| **Code** | About 13,000 lines of Go, and about 19,000 lines of tests |

## The problem

A backup script is easy to write: `pg_dump | gzip > backup.sql.gz`. It is also easy to get wrong in ways nobody
notices until the day of the restore. The pipe fails halfway and leaves a truncated file that looks fine. The
password shows up in `ps`. A half-applied restore leaves production broken.

bunker is built around those failure cases.

## How it works

```mermaid
flowchart LR
    subgraph backup [Backup]
        DB[(Database)] --> D[Dump tool] --> C[Compress] --> E[Encrypt] --> S[(Storage)]
        E -. sha256 .-> M[Signed manifest]
        M --> S
    end
    subgraph restore [Restore]
        S2[(Storage)] --> V{Verify checksum<br/>and signature} --> P[Detect format<br/>by magic bytes] --> R[Decrypt and<br/>decompress] --> T[(Database)]
    end
```

The whole dump is streamed through Go's `io.Pipe`: it is never held in memory and never written to a temporary file.
Every stage is an interface, so any database, executor, compressor and storage combine freely.

## Features

**Backup**
- Zstandard, gzip or no compression.
- Encryption to several recipients (age or SSH public keys). Backup machines need no private key.
- A JSON manifest with a sha256 checksum for every backup, optionally signed.
- A failed or cancelled backup never leaves something that looks complete.

**Restore**
- Checks checksum and signature **before** touching the target database.
- PostgreSQL restores are all-or-nothing: a failure or Ctrl-C leaves the target unchanged.
- Format detected from the file's content, not its name.

**Day to day**
- `bunker daemon` with cron schedules, time zones and overlap protection.
- Retention (`keep_last`, `keep_within`) that never deletes the newest good backup, with `--dry-run`.
- `bunker doctor` checks connections, client tools, storage and key permissions, and says how to fix each failure.
- `bunker verify` checks stored backups without needing a database.
- Table, JSON, YAML and CSV output, and documented exit codes for scripts.

## Performance

A 6-million-row PostgreSQL 16 database (860 MB on disk, 762 MiB as an uncompressed dump), backed up to local disk
and restored, on a laptop (AMD Ryzen 7 5700U, 16 threads, 13 GiB RAM). Backup times are the median of three runs.

| bunker compression | Backup | Stored size | Restore | Peak memory |
|---|---|---|---|---|
| **zstd** (recommended) | **17.8 s** | **175 MiB (4.3× smaller)** | 32.7 s | 76 MiB |
| zstd + encryption | 18.2 s | 175 MiB | 30.8 s | 77 MiB |
| gzip | 41.3 s | 188 MiB | 28.9 s | 57 MiB |
| none (`pg_dump` compresses) | 37.0 s | 193 MiB | 40.6 s | 56 MiB |

- **Flat memory:** peak usage stayed under 80 MiB for a dump ten times that size. Uploading to S3 peaks near
  290 MiB, because parts are sent in parallel.
- **zstd is over twice as fast as gzip** here, and produces a smaller file.
- **Encryption is almost free:** 0.4 s on this backup.
- For reference, `pg_dump` alone, uncompressed and straight to a file, took 11.2 s.

Memory is that of the bunker process. Times depend on the data, the disk and the database server.

## Engineering highlights

Problems found by testing against real servers, and how bunker handles them:

| Problem | Solution |
|---|---|
| `psql --single-transaction` commits at *any* end of input, so a dropped connection could commit half a restore. | bunker sends `BEGIN`, then `COMMIT` only after reading the dump's closing line. |
| Kubernetes can report a dropped `exec` stream as success, which would store a truncated dump as good. | A command counts as finished only when an end marker arrives after its output. |
| A tampered MySQL dump could make the client read local files or switch to another database. | Local file loading is off, and dumps that change database are refused. |
| `mongodump` exits successfully for a database that does not exist, producing an empty "good" backup. | A database with no collections fails the backup. |
| Database tools echo row values in error messages, which then reach logs and chat alerts. | Errors are redacted before they are logged or sent. |
| MongoDB tools accept a password only on the command line or from a file. | The password is passed through a file descriptor, never in the process list. |

The full design, including the known limits of each component, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

You need Go 1.26+ and, for this example, a PostgreSQL container named `orders-postgres`.

```bash
make build
```

`config.yaml`:

```yaml
databases:
  orders:
    type: postgres
    database: orders
    user: postgres
    executor: {type: docker-exec, container: orders-postgres}

storages:
  disk: {type: local, path: /home/you/backups}   # your folder; it must already exist

defaults: {storage: disk, compress: zstd}
```

```bash
./bin/bunker --config config.yaml doctor                  # is everything reachable?
./bin/bunker --config config.yaml backup --db orders
./bin/bunker --config config.yaml list
./bin/bunker --config config.yaml restore --db orders --key <KEY> --target-db orders_copy
```

`<KEY>` is shown by `list`. The target database must already exist. For encryption, S3, schedules and the other
options see [config.example.yaml](config.example.yaml).

### Commands

| Command | What it does |
|---|---|
| `backup` | Dump, compress, encrypt and store one database |
| `restore` | Verify and restore a stored backup or a local file |
| `list` | Show backups and their status |
| `verify` | Check stored backups for damage |
| `prune` | Apply the retention policy |
| `daemon` | Run scheduled backups |
| `doctor` | Check the setup |
| `keygen` | Create encryption or signing keys |
| `config` | Show or validate the configuration |

Exit codes: `0` ok, `1` error, `2` usage, `3` verification failed, `4` another run holds the lock, `5` missing
dependency.

## Testing

The last full run produced more than 1,500 passing test results, counting nested cases, with no failures.

- Unit tests with the race detector, and shared contract suites that every storage and executor must pass.
- Black-box tests that run the compiled binary against real PostgreSQL, MySQL, MariaDB, MongoDB, S3 (SeaweedFS)
  and SFTP servers in containers, and `kube-exec` against a `kind` cluster.
- Hostile cases: corrupted and swapped backups, `kill -9` mid-backup and mid-restore, full disks, dead storage
  servers, malicious dump files, and checks that no password appears in output.

```bash
make fmt lint test   # format, lint, unit tests
make test-int        # integration tests (needs Docker)
```

Test cases and what is not covered: [docs/TESTING.md](docs/TESTING.md).

## Known limits

- Azure Blob and Google Cloud Storage are tested with emulators only, and S3 with SeaweedFS only.
- MySQL, MariaDB and MongoDB restores are **not** all-or-nothing.
- Parallel restore is not supported, because bunker never writes temporary files.
- Runtime testing has been on Linux only.

## Tech stack

Go · Cobra · Viper · Docker SDK · Kubernetes client-go · gocloud.dev · AWS SDK · filippo.io/age ·
klauspost/compress · robfig/cron · testcontainers-go

## Roadmap

- [x] Core backup and restore, signing, encryption, retention
- [x] S3, Azure, GCS, SFTP, Kubernetes, MySQL, MariaDB, MongoDB
- [ ] Packaged releases (binaries, container image, Homebrew)
- [ ] KMS-backed encryption
- [ ] Project website and documentation site

## Client tools

Only the `local` executor needs tools installed; `docker-exec` and `kube-exec` use the ones in the database's
container, and `docker-sidecar` starts a temporary one. `auto` picks local tools or a sidecar. Install them yourself with `scripts/install-db-client.sh postgres <major>`, `mysql`, `mariadb` or `mongodb`.

## License

[MIT](LICENSE)
