# Testing bunker

```bash
make fmt lint test                      # unit tests, no Docker
make docker                             # the IMG cases need the image bunker:dev

# Everything except Azure and GCS (about 20 minutes, needs Docker, kind and kubectl):
go test -tags=integration -p 1 -timeout 40m $(go list ./... | grep -vE '/storage/(azure|gcs)')

# Only the black-box cases, or one of them:
go test -tags=integration -v -timeout 40m -run TestBlackBox ./cmd/bunker
go test -tags=integration -v -run 'TestBlackBoxPostgres/errors/ERR-07' ./cmd/bunker
```

The black-box cases (`cmd/bunker/blackbox_*_test.go`) run the compiled binary against real servers: PostgreSQL 16,
MySQL 8.4, MariaDB 11, MongoDB 7, SeaweedFS (S3) and OpenSSH (SFTP). Every run's output, and every stored file in
SEC-01, is checked for the test passwords and tokens.

## Test cases

### Command line, configuration, keys, missing tools
| ID | Case | Expected |
|---|---|---|
| CLI-01..02 | no command; `--version` | help or version, exit 0 |
| CLI-03..07 | unknown command or flag, extra argument, bad `--log-level` or `-o` | exit 2 |
| CLI-08..13 | unknown database, storage, compressor or format; format that does not fit the engine | exit 2, nothing written |
| CLI-14..21 | restore without `--db` or source, two sources, `--sha256` with `--key`, keys that climb out, bad `--sort`/`--limit` | exit 2 |
| CLI-22..25 | prune with no, negative or malformed rule; daemon with no schedules | exit 2 |
| CLI-26 | local storage folder not mounted | exit 1, folder not created |
| CLI-27..28 | keygen without `--out` or unknown type | exit 2 |
| DEP-01..03 | PostgreSQL, MySQL, MongoDB tools missing | exit 5 with the fix |
| CFG-01 | `config.example.yaml` | valid |
| CFG-02..22 | bad YAML, types, paths, buckets, compressor, retention, cron, time zone, references, `lock_dir`, misspelled key, password in the file, port, executor, database name, encryption and signing without keys | refused |
| CFG-23..24 | missing config file; `BUNKER_*` override | error; override applies |
| KEY-01..03 | age and signing keys | mode 0600, private key not printed, never overwritten |

### PostgreSQL
| ID | Case | Expected |
|---|---|---|
| RT-01..36 | {local, S3, SFTP} × {custom, plain} × {none, gzip, zstd} × {plain, encrypted}: backup, verify, restore | identical data |
| RST-01..02 | restore over existing objects, then with `--clean` | fails and changes nothing; replaces |
| RST-03..04 | missing target; `--create` | error; database recreated |
| RST-05..06 | flags that do not fit; another database's backup | refused unless allowed |
| RST-07..08 | empty database; quoted and non-ASCII names, large object, NaN, NULL, newlines | identical data; `plain` refused for large objects |
| RST-09 | `docker-sidecar` and `auto` executors | work, no sidecar left |
| INT-01..07 | flipped, truncated, extended, emptied object; manifest removed, garbage or swapped | verify and restore exit 3, target untouched |
| INT-08..09 | object deleted; empty storage | exit 3; exit 0 |
| INT-10 | restore from a local file with a useless extension, with and without `--sha256` | 3 without proof, restores with it |
| INT-11..12 | truncated dump or random bytes with `--insecure-skip-verify` | error, nothing committed, no panic |
| ENC-01..06 | two recipients, missing/wrong identity, identity readable by others, SSH key, bad recipient | only the right key restores; never plaintext |
| SIG-01..03 | signed backups; unsigned, altered, wrong key; mismatched or wide signing key | exit 3 or refusal |
| LST-01..03 | empty storage; all output formats, sort, limit; stray files and control characters | `[]`; stdout is clean |
| RET-01..04 | prune on local and S3; broken backups; newest backup | dry run deletes nothing; broken and newest kept |
| ERR-01..06 | missing container, database, role; wrong password; server down; `password_env` unset | exit 1, nothing left |
| ERR-07..12 | missing bucket, S3 down, SFTP password, folder, host key; read-only folder | exit 1, nothing left |
| ERR-13 | S3 server dies during an upload | exit 1, `pg_dump` ends |
| DOC-01..02 | doctor on a good and a broken setup | exit 0; non-zero with the reason |
| SEC-01 | debug logs, manifests, `config show` | no passwords |
| BIG-01..03 | 744 MiB backup and restore on local, S3, SFTP | identical; peak memory under 350 MiB |
| SIG-K01..06 | Ctrl-C and SIGTERM during a backup, each storage | exit 1, no object, partial or multipart upload left |
| SIG-K07 | `kill -9` during a backup | only a hidden partial; lock free |
| SIG-R01..04 | Ctrl-C and `kill -9` during a plain or custom restore | nothing committed |
| LCK-01 | backup, prune, restore while a backup runs | exit 4; `list` and `--dry-run` work |
| DMN-01 | daemon: schedule, retention, webhook, second daemon, SIGTERM | backups kept per policy; second exits 4; clean exit |
| NTF-01..02 | failing schedule; `--notify`; dead, unset or malformed webhook | failures reported; delivery never fails a backup |

### MySQL (MY), MariaDB (MA), MongoDB (MG) and the image
| ID | Case | Expected |
|---|---|---|
| xx-01..09 | {local, S3, SFTP} × {none, gzip+age, zstd+age}: backup, verify, restore | identical data |
| xx-10 | damaged backup | exit 3, target untouched |
| xx-11 | truncated dump with `--insecure-skip-verify` | not success |
| xx-12 | wrong password, misspelled database, wrong flags, doctor | exit 1, nothing left |
| xx-13 | backup of another engine | refused |
| IMG-01..04 | the image (read-only root) with its own `pg_dump`, PostgreSQL 14–17 | identical data, doctor passes |
| IMG-05 | full disk | exit 1, "no space left" |

The older per-package tests cover more: the storage and executor contract suites, `kube-exec` against a `kind`
cluster, the client install script on four Linux distributions, and fault injection with fakes.

## Not tested

- Azure Blob and Google Cloud Storage (no accounts; do not rely on them until tested).
- Real AWS S3: only SeaweedFS.
- `kube-exec` against a real cluster, and with MySQL or MongoDB.
- The `local` executor with MySQL or MongoDB.
- MongoDB 8 (it does not start on Linux 6.19), replica sets and TLS connections.
- Dumps larger than about 1 GiB, windows and macOS at runtime, ARM.
