# bunker architecture

## Overview

```
                 ┌────────────┐   ┌────────────┐   ┌────────────┐   ┌────────────┐
 backup:  DB ──▶ │  Database  │──▶│ Compressor │──▶│ Encryptor  │──▶│  Storage   │
                 │ (via Exec) │   │ none/gz/zst│   │ none / age │   │ local/s3/… │
                 └────────────┘   └────────────┘   └────────────┘   └────────────┘
                        ▲ io.Pipe between every stage; sha256 tee'd on the way out
 restore: Storage ──▶ verify manifest ──▶ detect ──▶ decrypt ──▶ decompress ──▶ Database
```

Each stage is an interface, and any combination works.

## Core interfaces

```go
// internal/database
type Database interface {
    Name() string
    Version(ctx context.Context) (string, error)
    Backup(ctx context.Context, opts BackupOptions, w io.Writer) error
    Restore(ctx context.Context, opts RestoreOptions, r io.Reader, f detect.Format) error
}

// internal/executor: where commands such as pg_dump run
type Executor interface {
    Run(ctx context.Context, cmd []string, env map[string]string,
        stdin io.Reader, stdout io.Writer) error
    Describe() string // "local", "docker-exec:orders-postgres", ...
}

// internal/storage
type Storage interface {
    Put(ctx context.Context, key string, r io.Reader) error
    Get(ctx context.Context, key string) (io.ReadCloser, error)
    List(ctx context.Context, prefix string) ([]Object, error)
    Delete(ctx context.Context, key string) error
}

// internal/compress
type Compressor interface {
    Name() string // "none", "gzip", "zstd"
    Ext() string  // "", ".gz", ".zst"
    Wrap(w io.Writer) (io.WriteCloser, error)
    Unwrap(r io.Reader) (io.ReadCloser, error)
}

// internal/crypto
type Encryptor interface {
    Wrap(w io.Writer) (io.WriteCloser, error)  // to recipients (public keys)
    Unwrap(r io.Reader) (io.Reader, error)     // with identity (private key)
}
```

## Postgres

- Formats: `plain` (SQL via `pg_dump -Fp`, restore via `psql`) and `custom`
  (`pg_dump -Fc`, restore via `pg_restore`, which supports `--jobs` and selective
  restore). With `custom`, set `--compress=0` on pg_dump when bunker compresses so
  the data isn't compressed twice.
- Version check: `SELECT current_setting('server_version_num')`. The client's
  `pg_dump` major version must be >= the server's; warn or fail otherwise.
- Restore options: `--target-db`, `--clean`, `--create`, `--single-transaction` (plain only).
  `--jobs` above 1 is refused: `pg_restore` needs a seekable file for parallel restore, and
  bunker streams and never writes temporary files.
  - `custom` restores with `pg_restore --exit-on-error --single-transaction --dbname=<target>`,
    so a failure never leaves a half-restored database; `--clean` adds `--clean --if-exists`.
    `--create` connects to the `postgres` database and creates the database named in the
    archive (no single transaction then: `CREATE DATABASE` cannot run in one). It cannot be
    combined with `--target-db`, nor with `--clean`: `pg_restore --clean --create` drops the
    database named inside the archive, which bunker cannot verify while streaming. Drop it
    yourself, then restore with `--create`.
  - `plain` restores with `psql --set=ON_ERROR_STOP=1 --file=-`, always in one transaction: the driver
    sends `BEGIN;`, the dump, and then `COMMIT;` only after it has read a clean end of a dump that ends with
    pg_dump's `-- PostgreSQL database dump complete` line. `psql --single-transaction` is not used because it
    commits at any end of input, and a cancel, a failed read or a dropped connection all look like one. So a
    truncated or interrupted restore rolls back. `--clean` and `--create` do not apply to plain dumps and are
    refused. `backup` refuses `plain` for a database with large objects: pg_dump writes its own `BEGIN;`/`COMMIT;`
    around them, which would commit early (use `custom`). A plain dump made by hand with large objects, restored with
    `--file`, is still not all-or-nothing.
  - Servers older than PostgreSQL 10 are refused.
  - A stream that is still encrypted or compressed is refused: peel those layers first.
- Auth: `PGPASSWORD` env on the child process (from `password_env`), `PGPASSFILE` (from
  `passfile`, local executors only), or local trust/peer inside a container.
- Connection settings travel in `PGHOST`, `PGPORT`, `PGUSER` and `PGDATABASE` env vars, never in
  argv. A hostile name therefore cannot act as a flag, and database names that libpq would
  read as a connection string (containing `=`, or starting with `postgres://`) are refused.
- The driver asks the server for `server_version_num` on every backup and restore (a
  long-running daemon must notice an upgrade), then calls `ForServerMajor` so `docker-sidecar`
  and `auto` run the matching major. The probe itself runs on the unbound executor.
- With no `host`, `docker-sidecar` and `auto` connect to `127.0.0.1` (a sidecar shares the
  target's network but not its unix socket); `local` and `docker-exec` use the default socket.
  With `auto` and a socket-only server, set `host` explicitly (to the socket directory).
- Error messages drop the `DETAIL:`, `CONTEXT:`, `QUERY:`, `STATEMENT:` and `HINT:` lines the
  tools print, because they echo row values.
- Drivers pass bare tool names. `executor.type: local` is the `auto` resolver without the
  Docker fallback: it replaces them with the full paths found by `internal/pgtools`.

### Installing client tools

`scripts/install-db-client.sh postgres <major> | mysql | mariadb | mongodb` is run by the user, only for
`executor.type: local` (`docker-exec` and `kube-exec` use the tools in the database's container). `postgres`
calls `install-pg-client.sh`. MySQL is installed on Ubuntu, Debian bookworm (MySQL's repository, x86-64), the RHEL
family, Fedora and macOS (Alpine only ships MariaDB's tools under the MySQL names); MariaDB also on Debian and Alpine; MongoDB tools come from
MongoDB's 8.0 repository on Ubuntu jammy/noble, Debian bookworm and RHEL 8/9, or Homebrew. Elsewhere the script
stops and points to `docker-exec`.

## MySQL and MariaDB

One driver (`internal/database/mysql`), two types because the tool names differ: `mysql` runs `mysqldump`/`mysql`,
`mariadb` runs `mariadb-dump`/`mariadb`. A server of the other flavour is refused.

- Plain SQL only (`format: plain`, the default for these types; port 3306). Dump flags: `--single-transaction --quick
  --routines --events --triggers --hex-blob --no-tablespaces` (and `--set-gtid-purged=OFF` for MySQL). The snapshot is
  consistent for InnoDB only. The backup user needs SELECT, SHOW VIEW, TRIGGER, EVENT and the right to read routines.
- The password is `MYSQL_PWD` in the child's environment, or `passfile` (`--defaults-file`, local executor). Every tool runs with
  `--no-defaults` otherwise, so option files on the machine are ignored (including any TLS settings in them).
  `port` other than 3306 without `host` connects over TCP to 127.0.0.1.
- Executors: all five (see "Sidecar and auto for the other databases"). A missing local
  tool is exit 5. The bunker container image has the MySQL 8.4 tools (amd64 only), not MariaDB's.
- Restore runs `mysql --binary-mode` (the client must not run `\!` and other commands found in a dump) into an
  existing database (`--target-db` or the configured one); `--clean`, `--create` and `--jobs` are refused. **It is
  not all-or-nothing**: MySQL commits DDL at once, so a failed restore leaves the database partly restored. Restore
  into an empty database when that matters. The last line of a dump must be `-- Dump completed`, checked by backup,
  restore and `verify`. A dump from `mysqldump --databases` is refused, and or with a ``USE `name`;`` line as the tool writes it (backup fails too if a routine comment holds one);
  the client runs with
  `--local-infile=0`. A hand-written dump can still name another database (`prod.t`): give the restore user rights
  on the target only.
- A backup of one database type is never restored into another.

## MongoDB

`internal/database/mongodb`, type `mongodb`: one database as a `mongodump --archive` stream (`format: archive`, the
default; port 27017; object key `.archive`). It needs `mongodump`, `mongorestore` and `mongosh` where the executor
runs: any executor (the official `mongo` images have all three, and so does the bunker image on amd64).

- `user` needs `password_env`; `auth_database` defaults to `admin`; `passfile` is not available. The tools have no
  password environment variable, so a small `sh` wrapper passes `--config=/dev/fd/3`, fed from the environment: the
  password is never in argv or in a file of bunker's. `host` is one server (no replica set list, no TLS options).
- A database with no collections fails the backup (mongodump would store an empty one, for example after a typo).
  `--clean` is refused while the target has stored JavaScript (`system.js`), which it cannot drop.
- Backups are not a point-in-time snapshot: collections are read one after another. Users and roles are not included.
- Restore renames whatever the archive holds into `--target-db` (or the configured database), so it cannot write
  elsewhere, and runs with `--stopOnError`. `--clean` drops each collection in the archive first. It is **not**
  all-or-nothing. A truncated archive fails, but `verify` only checks its magic bytes, size and checksum.
- `mongo:8` does not start on Linux kernels 6.19 to 7.0.13 (SERVER-121912); tests use `mongo:7`.

## Executors

| Type | What runs where | Notes |
|---|---|---|
| `local` | `pg_dump` on the host | Default. Version mismatch risk. |
| `docker-exec` | `pg_dump` inside the DB container | Docker SDK: ContainerExecCreate + Attach, `Tty:false`, `stdcopy.StdCopy`. Container by name, ID or label. |
| `docker-sidecar` | temporary container from the database's official image, with `--network container:<target>` | Image tag picked from the server version. Removed afterwards. |
| `auto` | `local` if suitable client tools exist, else `docker-sidecar` if Docker is reachable | Logs which one it chose to stderr. Fails with exit 5 and fix instructions if neither works. |
| `kube-exec` | `pg_dump` in a pod | client-go remotecommand, no TTY (WebSocket v5, SPDY for older clusters). Pod by name or label (exactly one running match). |

### Sidecar and auto for the other databases

The MySQL, MariaDB and MongoDB drivers give the executor an `executor.Toolset` (image, tag, tool names); PostgreSQL
keeps `ServerAware`. The images are `mysql:<major.minor>`, `mariadb:<major.minor>` and `mongo:<major.minor>`, after a
version query from `mysql:lts`, `mariadb:lts` or `mongo:latest`, so a first run pulls two images. `executor.image`
replaces the repository. With no `host`, the tools connect to `127.0.0.1` inside the target's network.
`auto` uses the host's tools only if they are all on `PATH` and are the right flavour (MariaDB ships `mysqldump` too).
For every database, PostgreSQL included: when a target container or label is configured and `host` is unset or
loopback, `auto` only uses the sidecar, because the host's tools would reach this machine's own server. To back up a
server on this machine, leave out `container`/`label`. It does not compare the host tools' version with the server's.

### kube-exec

Config: `pod` or `label`, optional `namespace` (default: the context's, or the service account's in a cluster),
`container` (needed when the pod has several and no default-container annotation) and `kube_context`. Credentials come
from `KUBECONFIG`, `~/.kube/config` or the in-cluster service account; RBAC needs get/list on `pods` and get/create
on `pods/exec`. The pod needs `sh`, `tr` and `grep`.

- The exec API has no environment field, and command lines reach API audit logs, so env values (`PGPASSWORD`) are
  written to stdin ahead of the data and read by a small `sh` wrapper. Values with line breaks are refused.
- Kubernetes does not kill an exec'd process when the stream drops, and the process reads the drop as a normal end of
  input. On cancel or a failing input, bunker kills the process (by its `BUNKER_EXEC_ID` marker) before closing the
  stream, so a half-fed restore is never committed by bunker's own doing.
- A command counts as finished only if the wrapper's closing sentinel arrives after its output: client-go can
  report a dropped connection as success, which would store a truncated dump as good.
- A `plain` restore commits only on an explicit `COMMIT;` (see Postgres), so a dropped stream rolls back.
- `go test -tags=integration ./internal/executor/kubeexec` runs the contract suite and a backup/restore against a
  throwaway `kind` cluster (skipped without `kind` and `kubectl`).

### Client tool discovery (`internal/pgtools`)

Needed only for the `local` executor (docker-exec and docker-sidecar use the tools inside the container).

1. Query the server major version first.
2. Search for `pg_dump`, `pg_restore` and `psql` in, in order: an explicit `pg_bin_dir` from config,
   versioned folders (`/usr/lib/postgresql/<N>/bin`, `/usr/pgsql-<N>/bin`,
   `/usr/libexec/postgresql<N>`, `$(brew --prefix)/opt/postgresql@<N>/bin`,
   `C:\Program Files\PostgreSQL\<N>\bin`), then `PATH`.
3. Pick the lowest installed major version that is >= the server's, and check it with `--version`.
4. If nothing qualifies, return a typed `ErrMissingDependency` carrying the server version
   and suggested fixes. The CLI turns it into exit code 5.

bunker never installs anything itself. `scripts/install-pg-client.sh <major>` installs client
tools from the official PGDG repos (Debian/Ubuntu, RHEL family, Fedora, Alpine, macOS via
Homebrew) and is run explicitly by the user.

### `bunker doctor`

Checks and prints a table (same renderers as other commands):
config validity; each configured database is reachable and its server version; client tools found
and compatible (local executor); Docker socket reachable (docker executors); target container found;
each storage is writable (put and delete a small probe object); encryption recipients parse; identity
file permissions are 0600 (if configured). Each failing row has a one-line fix. Exit code is non-zero
if any check fails, so it works in CI and provisioning scripts.

## Storage

- `local` also covers NFS and any mounted path (`path` must be absolute and must already
  exist: bunker never creates it, so an unmounted share cannot silently fill the local disk).
  `Put` streams into a hidden `<name>.<random>.partial` file in the target folder, fsyncs it,
  renames it over the final name, then fsyncs the directories. A failed, cancelled or crashed
  write never leaves a complete-looking object, and an object being replaced stays whole until
  the new one is complete. The random part lets two runs write one key at once (the last rename
  wins) and means a stale `.partial` from a crash never blocks a new upload; `List` and `Get`
  never show partials. Symbolic links below the root are never followed. `List` fails on an
  unreadable folder instead of returning a shorter list, because retention would act on it.
- Every backend must pass the shared contract suite in `internal/storage/storagetest`.
- `s3` (`internal/storage/s3`, Amazon S3 and S3-compatible servers) uses `gocloud.dev/blob` with the AWS SDK v2.
  `bucket` is required; `prefix` is an optional folder inside the bucket (keys are listed relative to it, and the
  store cannot see outside it); `region` comes from the config or `AWS_REGION`; `endpoint` selects an S3-compatible
  server and switches to path-style addressing (a custom endpoint needs no region). Credentials are never in the
  config: they come from the AWS chain (environment, `~/.aws`, instance or task role) and never appear in logs or
  errors. `Put` streams in 32 MiB parts (4 in flight), so memory is bounded and one object can reach about 320 GB.
  The object appears only when the upload completes, and replaces an old one atomically. A failing source (pg_dump
  dying) or a cancelled context aborts the multipart upload, including on a fresh context after a cancel (the SDK
  aborts with the cancelled one, which silently leaves parts that are billed forever; an integration test checks
  `ListMultipartUploads` is empty). If the abort itself fails, a warning says so: add a bucket lifecycle rule
  "abort incomplete multipart uploads after 1 day" as a backstop. An `http://` endpoint logs a warning. Give the
  backup credential put and list; keep delete for the `prune` machine, and use bucket versioning or object lock
  against a stolen credential. `List` pages through the whole bucket and fails rather than return a short list.
  Integration tests (`make test-int`) run the contract suite against SeaweedFS (MinIO no longer publishes images).
- `azure` (`internal/storage/azure`, Azure Blob Storage) uses `gocloud.dev/blob` through the shared
  `internal/storage/blobstore` (also used by `s3`, so the streaming and listing rules live once). `container` is
  required and must already exist; `account` (or `AZURE_STORAGE_ACCOUNT`) names the storage account and is not
  a secret; `prefix` works as for s3; `endpoint` selects the Azurite emulator. Credentials are never in the
  config: `AZURE_STORAGE_KEY`, `AZURE_STORAGE_SAS_TOKEN`, `AZURE_STORAGE_CONNECTION_STRING`, or the default Azure
  chain (managed identity, workload identity, `az login`); errors from building the client have the credential
  environment values redacted (errors from later requests come from the Azure SDK, which redacts SAS signatures in
  URLs). `endpoint` is only for the Azurite emulator: plain http on localhost, with `AZURE_STORAGE_KEY` set;
  anything else is rejected by `config validate`. `Put` stages
  bounded blocks and commits the block list at the end, so the blob appears only when whole. A failing source
  or a cancelled context commits nothing; staged blocks that were never committed are invisible and Azure
  discards them after seven days, so there is nothing to abort. Integration tests run the contract suite
  against Azurite.
- `gcs` (`internal/storage/gcs`, Google Cloud Storage) uses `gocloud.dev/blob` through the same
  `internal/storage/blobstore`. `bucket` is required, `prefix` works as for s3. Credentials are Application
  Default Credentials only (`GOOGLE_APPLICATION_CREDENTIALS`, `gcloud auth application-default login`, or the
  attached service account / workload identity); the factory fails at once, with that hint, when there are none.
  `Put` is a resumable upload in 32 MiB chunks: the object comes into existence only when the last chunk
  finalises it (replacing an old object atomically); a failing source or cancelled context abandons the session,
  creates nothing, and Google discards the session after a week. `endpoint` selects an emulator
  (fake-gcs-server): no authentication and JSON reads. Integration tests run the contract suite against
  fake-gcs-server. Give the backup identity create and list/read rights, and delete only to the `prune` machine.
- `sftp` (`internal/storage/sftp`, `github.com/pkg/sftp` over `golang.org/x/crypto/ssh`). `host`, `user` and `path`
  (an existing folder; relative paths start at the login directory) are required, `port` defaults to 22. Sign-in is
  `identity_file` (an unencrypted private key, mode 0600) or `password_env`. The server's host key must be in
  `known_hosts` (default `~/.ssh/known_hosts`; plain host keys, not certificates) and there is no option to skip the check. `Get` fails unless it delivers exactly the object's size. `Put` streams into a
  hidden `.partial` file, fsyncs it where the server supports it, checks its size and renames it over the final
  name with `posix-rename@openssh.com` (without that extension, replacing an existing object fails rather than
  delete first). Folders cannot be synced over SFTP. Symbolic links below `path` are not followed. Each operation
  opens its own connection, so `list` over many backups is slow. Integration tests run the contract suite against
  OpenSSH.
- Object key layout: `<db-name>/<UTC timestamp to the millisecond>.<format-ext><compress-ext>[.age]`
  plus `<same>.manifest.json` next to it.

## Format detection (restore)

Read the first bytes and peel layers in order:

| Magic | Meaning |
|---|---|
| `age-encryption.org/v1` | age-encrypted, so decrypt first |
| `1f 8b` | gzip |
| `28 b5 2f fd` | zstd |
| `PGDMP` | Postgres custom format, so use pg_restore |
| otherwise | assume plain SQL, so use psql |

Use `bufio.Reader.Peek` so no bytes are lost.

`pipeline.Restore` reads the stored object twice: once to check its sha256 (a restore with no
checksum is refused unless `--insecure-skip-verify`), then again to peel layers and restore, so
the target is never touched on a mismatch (`ErrVerification`, exit 3). The restore pass hashes the
bytes it really reads, so an object replaced between the passes is detected (bunker cannot prevent
it without a temporary file); that error, and any damage found after the driver finished, says the
database WAS modified. At most one compression layer is accepted, inside at most one age layer. After
the driver finishes the rest of the stream is read (bounded), so decompressor checksums are checked.
A stream cut off inside a signature is refused instead of being sent to `psql` as SQL.

## Encryption and signing

- `filippo.io/age` recipients: `age1…` keys and SSH `ssh-ed25519`/`ssh-rsa` public keys.
  Multiple recipients are supported; always recommend an offline break-glass recipient.
- Backup hosts need only public keys. Private keys (identities) are needed only to restore.
- Ed25519 signing (`crypto/ed25519`, in `internal/crypto`): `bunker keygen --type signing --out FILE` writes the key
  (mode 0600, never overwrites, same permission rules as age identities) and prints the public key (base64, 32 bytes).
  The signature covers `manifest.SigningBytes()`: a context line plus the whole manifest as compact JSON with the
  signature empty and the time in UTC, so the sha256, object key, sizes, recipients and database name are all bound.
  Backup hosts set `signing.private_key_file`; restore and verify hosts need only `signing.public_key`. A backup
  refuses to run if it cannot sign (missing or wide key, key not matching `public_key`). With signing enabled,
  restore reads the checksum only from a signed manifest, `--sha256` alone is refused, and an unsigned, altered or
  wrongly signed manifest is exit 3 before the database is touched. Not bound: freshness. Someone who can write to
  the storage can put back an older validly signed backup and manifest pair (rollback); retention (next on the roadmap) will limit that, and nothing warns yet when a restored backup is not the newest.
  `restore --file` logs the manifest's object key and time, and also refuses another database's backup unless
  `--allow-database-mismatch`.
- Optional Ed25519 signature over the manifest. Restore refuses on a bad signature
  (exit code 3) unless `--insecure-skip-verify`.
- `bunker keygen --out FILE` writes an age identity with mode 0600 (created exclusively: it never overwrites a
  file) and prints the public key (a post-quantum hybrid `age1pq1…` key). The private key is never printed, logged or put in a manifest.
- Implemented in `internal/crypto` on `filippo.io/age` and `agessh`: no cryptography of our own. Recipients are
  `age1…` keys and unencrypted-public `ssh-ed25519`/`ssh-rsa` lines; identities are age secret-key files or
  unencrypted OpenSSH private keys (passphrase-protected ones are refused). An identity file with any group or
  other permission bit set is refused (checked on the open file, so it cannot be swapped), and files over 1 MiB
  are not read. Error messages never repeat key lines.
- `backup` encrypts when `encryption.enabled` is set or `--recipient KEY` (repeatable, replaces the configured
  list) is given; an unusable recipient is a usage error, never a plaintext fallback. The object key gets `.age`
  and the manifest records `encryption: {type: age, recipients}` (public keys only). The manifest's sha256 and
  size cover the encrypted bytes.
- `restore` takes `--identity FILE` or `encryption.identity_file`. The file is read only when the backup turns out
  to be encrypted. A wrong key fails before any plaintext is produced, and age authenticates every chunk, so a
  truncated or modified stream fails (the database is touched only after the checksum passed, so that is rare;
  if it happens after the driver ran, the error says the database was modified).
- Restore checks that the manifest's encryption claim matches the object (age layer present or absent): a plaintext
  object under an "encrypted" manifest, or the reverse, is refused with exit 3 before the database is touched.
  Recipients are stored trimmed, without an ssh key's free-text comment, and duplicates are refused.
- `verify` cannot look inside an encrypted backup without the identity, so it reports the inner checks as skipped
  (`ok (partial)`); `--strict` fails them.

## Manifest (`*.manifest.json`)

```json
{
  "version": 1,
  "tool": "bunker v0.1.0",
  "database": {"name": "orders-db", "type": "postgres", "server_version": "16.4", "dbname": "orders"},
  "executor": "docker-exec:orders-postgres",
  "created_at": "2026-12-06T20:30:00Z",
  "duration_ms": 192000,
  "format": "custom",
  "compression": "zstd",
  "encryption": {"type": "age", "recipients": ["age1qz8…x7k"]},
  "object_key": "orders-db/2026-12-06T20-30-00.000Z.dump.zst.age",
  "size_bytes": 1503238553,
  "raw_size_bytes": 6657199308,
  "sha256": "9f3a…c21",
  "signature": "base64…"
}
```

## Commands (M1)

- `backup --db NAME [--storage] [--compress] [--format]`: data object first, manifest last. If the
  manifest cannot be written the data object is deleted again, so an object without a manifest is
  never left behind. With `signing.enabled` it signs the manifest, and fails rather than write an unsigned backup.
- `restore --db NAME (--key KEY | --file PATH)`: `--db` is always required, so bunker never picks the
  database to overwrite. The checksum comes from the manifest next to the key (which must name that
  same key), from `--sha256`, or from `<file>.manifest.json`; with none of these restore stops unless
  `--insecure-skip-verify`. A manifest that describes another object is refused.
- `list [--storage] [--db] [--sort created|size] [--limit N]`: hides manifests and doctor probes;
  `STATUS` is `ok`, `no manifest`, `manifest invalid`, `manifest mismatch` or `size mismatch`.
  JSON output is an array.
- Without signing the manifest is unsigned, so the checksum protects against corruption and
  truncation, not against someone who can write to the storage and replace both files. `--sha256`
  with a hash from a trusted source closes that gap for `--file`. With `signing.enabled` set,
  restore refuses to proceed on a checksum alone. A backup whose manifest names a different
  database than `--db` is refused unless `--allow-database-mismatch`. Exit 3 covers "cannot be
  verified" (missing or unusable manifest, wrong checksum); a failure found after the restore ran is
  exit 1 and says the database was modified.
- A crash between the data write and the manifest write leaves an object with no manifest. Restore
  refuses it and `list` shows `no manifest`; retention (M2) must never count such objects as a
  good backup, and scripts should filter on `status == "ok"`, not on the first row.
- The manifest write ignores cancellation (a finished dump is not thrown away by Ctrl-C).
- `list` reads one manifest per object, sequentially; a read error fails the command instead of
  showing `manifest invalid`. Large buckets will need a bounded worker pool (not done yet).
- `verify [--storage] [--key KEY | --db NAME]` reads each backup once, with no database: manifest present,
  valid and naming this object; object present; size; sha256; outer layer (age, gzip, zstd, none) against the
  manifest; dump format by magic bytes (custom has `PGDMP`, plain does not); and a clean decompression to the
  manifest's `raw_size_bytes`, which also checks the gzip and zstd integrity trailers. Over a whole storage it
  also reports objects with no manifest and manifests with no object, and ignores doctor probes. Encrypted
  backups get the outer checks only (the rest is reported as skipped, with the reason), and the signature is `ok` or
  `fail` when signing is enabled and `skip` otherwise (never `ok` unchecked), and a backup with skipped checks is shown as `ok (partial)`
  (`--strict` makes that a failure). Plain dumps must end with pg_dump's closing marker. Reads are capped at the
  manifest's stored and raw sizes plus one byte, so a hostile object cannot make verify run forever. It does not
  prove a custom archive is complete beyond its `PGDMP` header, and an unsigned manifest can be rewritten with the
  data: restoring into a scratch database is the only full test. Exit 3 if any backup fails; a storage read error is
  exit 1 (the partial report is still printed), because a flaky network is not a verdict about the backup.
  `-o wide` lists every check.
- SIGINT and SIGTERM cancel the context, which kills the child `pg_dump` (rule 11).

## Scheduling

- `bunker backup` runs once, for system cron, systemd timers and k8s CronJobs.
- `bunker daemon` (`internal/scheduler` on `robfig/cron/v3`) runs the `schedules:` from the config: 5-field cron
  expressions, each in its own `timezone` (default local; the binary embeds tzdata). Each tick is a normal
  `bunker backup` of that schedule's database, storage and compression (`runBackup`), so every rule above applies.
  After a successful run the retention policy is applied to that database's backups (`runPrune`, same safety
  rules as `bunker prune`) when `retention:` has a rule; a retention failure is logged and reported as a failed
  run that says the backup itself succeeded.
  - A tick that arrives while the previous run of the same schedule is still going is skipped with a warning
    (never overlapped, never queued). A failed or panicking run is logged and the next tick runs as usual.
  - At start it checks what a 3 a.m. run would otherwise hit: encryption recipients parse, the signing key loads
    and matches `signing.public_key`, every schedule's storage can be constructed and its compressor exists. Any
    failure stops the daemon with the reason; it does not contact the databases or storages (`bunker doctor`
    does). With no schedules it exits 2.
  - A run that ends because the daemon is stopping is logged as "stopped by shutdown", not as a failure.
  - SIGINT or SIGTERM cancels running backups (child `pg_dump` killed, no partial object, rule 11), waits for them,
    and exits 0. The config is read once at start; restart to apply changes. Logs go to stderr, stdout is empty.
  - Runs of one database never overlap, even from two schedules (for example hourly and nightly ticking at once):
    the later one waits for the earlier one (cancellably), so two backups cannot write the same object key.
  - Missed ticks are not caught up (daemon down, an overlap skip, or a local time that does not exist on a
    spring-forward day: `30 2 * * *` is skipped that day). `@every` counts from daemon start and ignores the
    timezone, so it logs a warning; use cron expressions for real schedules. A finished dump's manifest is still
    written after a stop signal (up to two minutes), so give systemd `TimeoutStopSec` of several minutes.
  - Between processes the locks below apply. Notifications are described after the locking section.

### Deployment (`deploy/`)

`deploy/README.md` explains the choices. `deploy/systemd/` holds `bunker.service` (the daemon) and
`bunker-backup@.service` + `.timer` (one timer per database, `backup --notify`), both sandboxed (no capabilities,
`ProtectSystem=strict`, syscall filter), with `RestartPreventExitStatus=2 4 5` (retrying cannot fix a config error,
a held lock or a missing `pg_dump`), `KillMode=mixed` and `TimeoutStopSec=5min`, and secrets only from
`/etc/bunker/bunker.env`. `deploy/kubernetes/cronjob.yaml` is a CronJob (`concurrencyPolicy: Forbid`,
`podFailurePolicy` failing the job on exit codes 2-5, non-root, read-only root filesystem, secrets by
`secretKeyRef`). `TestKubernetesExampleConfigIsValid` keeps its embedded config valid.

The root `Dockerfile` (`make docker`) builds a static bunker onto Debian slim with PostgreSQL client tools 14-17 from
PGDG (installed by `scripts/install-pg-client.sh`), for `executor.type: local`. It runs as UID 10001, the entry
point is `bunker` itself (so it gets SIGTERM), and `.dockerignore` is an allow list so local keys and env files never
enter the build context. The `docker-*` executors would need the Docker socket and are not what this image is for. On amd64 it also has the MySQL 8.4 and MongoDB tools; MariaDB's are left out, as their packages clash with
MySQL's (use `docker-exec` for MariaDB).

### Locking (`internal/lock`)

- `backup` (a manual run, cron, or a daemon tick), `restore` and a real `prune` take the lock `db-<name>` of the
  database they work on (prune: each configured database, or just `--db`), and `daemon` takes the lock `daemon`
  for its whole life. A lock that is held means exit code 4 with the holder in the message (`another bunker
  process (pid 4121, "bunker daemon (nightly)", since ...) holds the lock for "db-orders"`) and nothing is
  written, deleted or touched. The lock is taken after the cheap argument checks, so a usage error is still
  exit 2. A daemon tick holds the lock across its backup and the retention run after it. `prune --dry-run`,
  `verify`, `list` and `doctor` only read and take none. Restore holds the lock for its whole run because it
  reads the object twice, and a prune must not delete it in between.
- The lock is an operating-system advisory lock on a file (`flock`; `LockFileEx` on Windows) in `lock_dir`
  (default: the user's cache directory, `bunker/locks`; it is the same for cron, systemd and a login shell, unlike
  `$XDG_RUNTIME_DIR`). It is released when the process ends however it ends, SIGKILL and power loss included, so
  there are no stale locks to remove, and the pid, command and time written into the file are only for the
  message, never trusted (it is shown only as printable text). The directory is created 0700. A directory or a
  lock file that is a symbolic link, belongs to another user or can be written by group or others (the sticky bit
  of `/tmp` does not help: it only stops deletion) is refused, because whoever can write there could hold the lock
  for ever and stop every backup. The lock file is opened without following links and is not inherited by child
  processes.
- Scope: processes that share `lock_dir`. Use one user for bunker, or set the same absolute `lock_dir` for every
  user. It does not coordinate hosts (two machines backing up one database), and `flock` on NFS is unreliable, so
  keep `lock_dir` on a local disk. Inside one daemon, runs of one database also queue on an in-process lock, so
  two schedules for one database wait for each other instead of failing with 4.
- The lock is named after the database's name in the config, not the physical database: two config entries
  pointing at one server and database are not mutually exclusive, and `restore --target-db X` locks the entry named
  by `--db`, not X. Use one entry per physical database. On Windows (compiled and vetted, never run here) the
  permission and ownership checks are skipped, because the permission bits mean nothing there; platforms other
  than Linux, macOS, the BSDs and Windows have no locking and fail with a clear error.

### Notifications (`internal/notify`)

`notifications.webhook` reports each scheduled run to a webhook: `url_env` names the environment variable holding the
URL (the URL usually contains a token, so it is never in the config file), `on` lists `failure` and/or `success`
(default `failure`). `bunker daemon` reports every run; `bunker backup --notify` does the same for cron jobs.

- The request is `POST` with a JSON body: `event` (`success` or `failure`), `job`, `database`, `storage`, `key`,
  `size_bytes`, `duration_ms`, `error`, `phase`, `time` (RFC 3339 UTC), `host`, `tool`, and the one-line summary
  twice as `text` (Slack, Mattermost) and `content` (Discord), so those incoming webhooks accept it as is
  (`allowed_mentions` is empty, so Discord pings nobody). A failure carries only the first line of the error, cleaned
  (printable characters, `@` and `<!` mention syntax defused, at most 300 characters): the tools' DETAIL and CONTEXT
  lines stay in the local log. That line can still name a host, user or database ("connection to server at ...
  failed"), so send notifications only to a channel those details may go to. `phase` is `backup`, or `retention`
  when the backup succeeded and only the retention run after it failed (the summary then says "backup OK,
  retention FAILED" and the event has the `key`). A scheduled tick that finds the database locked is a failure too: a backup
  was missed.
- A backup stopped by SIGINT or SIGTERM is not reported as a failure (it was stopped, not broken); once the backup
  itself has succeeded the run is always reported, and a retention run interrupted by the stop counts as success.
  Reports are sent after the run's locks are released, with their own 30 second limit, even while the daemon is
  shutting down, so a hung webhook can delay a stop by up to that long: give systemd `TimeoutStopSec` of several
  minutes.
- Delivery: up to three attempts with backoff on network errors, 5xx and 429; other 4xx answers are not retried
  (the log says to check the URL and token); a redirect is not followed, so the payload cannot be sent on to
  another host. The standard proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`) are honoured, so through a
  proxy the payload is visible to it when the URL is `http://`. An `http://` URL to a non-local host logs a warning. A notification that cannot be delivered is a
  warning in the log and never changes the outcome of the backup.
- The URL, its token and anything else the HTTP client could echo never reach logs or errors: only the cause is
  kept. At daemon start (and for `backup --notify`) a missing variable or a value that is not an http(s) URL is a
  usage error (exit 2), so it fails at start and not at 3 a.m.

## Retention

Policies: `keep_last: N`, `keep_within: 30d`, and later `keep_daily/weekly/monthly`. A backup is kept if any
rule keeps it. `internal/retention` only plans; `bunker prune [--storage] [--db] [--dry-run] [--keep-last N]
[--keep-within D]` deletes (flags replace the config's policy). Rules that cannot be configured away:

- Only a *good* backup (`list` status `ok`: valid manifest naming this object, matching size, and a valid
  signature when signing is on) is ever deleted or counted towards `keep_last`. Backups with no manifest, a bad
  manifest, a size mismatch or a bad signature are kept and reported, so a run of broken or forged backups can
  neither be deleted nor push real ones out.
- The newest good backup of a database is never deleted. A backup whose `created_at` is missing or more than
  5 minutes in the future is not good either (it is kept and reported), so a forged future date cannot become
  "the newest" and push real backups out.
- Only an object exactly at `<database>/<file>` whose manifest names that database counts; nested keys and
  manifests naming another database are kept and reported.
- A flag replaces only its own rule (`--keep-last` leaves a configured `keep_within` in force); the effective policy
  is logged to stderr before anything is deleted.
- Trust: with signing off, prune trusts the manifests' dates and sizes, and does not re-hash objects, so anyone who
  can write to the storage could make it delete real backups (a forged newest-looking pair, or a corrupt newest
  backup of the right size). It warns about this on a real run. Enable signing, run `bunker verify` first, or give
  the backup credential no delete rights. Duplicate keys in a listing are refused.
- Interrupted runs (Ctrl-C) finish the manifest delete of the backup in progress and mark the rest `skipped`.
- A policy with no rules is a usage error, never "delete everything".
- Only folders that are configured databases are pruned (grouped by the folder an object lives in, not by what
  a manifest claims); other folders and files that are not backups are left alone.
- The object is deleted before its manifest. A failed delete is reported and the run continues with the other
  backups, then exits 1; the failed backup stays complete. `--dry-run` prints the same plan and deletes nothing.
- Retention does not yet warn when a restored backup is not the newest (rollback of signed backups, see signing).

## Output

A global flag `-o/--output table|wide|json|yaml|csv`, defaulting to `table` on a TTY and `json`
otherwise. Commands return typed structs and `internal/output` renders them.

- `json` and `yaml` encode the same struct with the same field names and order: raw byte counts and
  RFC 3339 UTC times (table output shows human sizes such as `1.4 GiB` and local time). A list is an
  array (`[]` when empty), so `bunker list | jq '.[]'` works.
- `table` and `csv` need the result to implement `output.Tabular`; `wide` uses `output.Wider` for extra
  columns and falls back to the table. A command with no table (such as `config show`) says to use
  `-o json` or `-o yaml`.
- Cells are sanitised: control characters (ESC, C1, newlines) are shown escaped, so a hostile name or
  a tool's error text cannot rewrite the terminal or fake table rows. No colour is ever emitted.
- Output is built in memory and written once; only data goes to stdout, logs go to stderr.

## Integration tests

`make test-int` (needs Docker) runs everything tagged `integration`. Real PostgreSQL servers come from
`internal/pgtest` (testcontainers-go).

- `cmd/bunker/e2e_integration_test.go` drives the real `backup`, `list` and `restore` commands against
  PostgreSQL 14, 15, 16 and 17, through `docker-exec` and `local`. Each version checks a content
  fingerprint (rows, binary and non-ASCII data, a view, a sequence) after custom+zstd and plain+gzip
  restores, a restore from a local file, and that a tampered backup exits 3 and leaves the database
  untouched. A separate test cancels a running backup and checks that `pg_dump` is gone and nothing
  is left in storage.
- The `local` executor needs matching client tools on the host; without them its cases are skipped
  with the install command (bunker never installs software). Install with
  `scripts/install-pg-client.sh <major>` to run them.
- `BUNKER_TEST_PG_VERSIONS=16` (comma separated) narrows the matrix; the driver tests use
  `BUNKER_TEST_PG_VERSION`. Image pulls dominate the first run.
- `TestMissingClientToolsExit5` needs no Docker and runs in `make test`.

## CLI sketch

```
bunker backup   --db NAME [--storage NAME] [--compress zstd|gzip|none] [--format custom|plain]
                [--recipient KEY]... [--docker-container NAME]
bunker restore  --storage NAME --key KEY [--identity FILE] [--target-db DB] [--clean] [--jobs N]
bunker restore  --file ./local.dump.zst.age ...
bunker list     [--storage NAME] [--db NAME] [--sort created|size] [--limit N]
bunker verify   --storage NAME --key KEY
bunker prune    [--storage NAME] [--db NAME] [--dry-run] [--keep-last N] [--keep-within 30d]
bunker keygen   --out FILE          # age identity, mode 0600, prints the public key
bunker daemon   [--config FILE]
bunker config   show|validate
bunker doctor   [--db NAME] [--storage NAME]
```
