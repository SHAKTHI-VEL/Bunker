---
description: Add a new storage backend (e.g. sftp, s3)
argument-hint: <storage-name>
---

Add a new storage backend named `$ARGUMENTS` to bunker.

1. Read @docs/ARCHITECTURE.md and `internal/storage/local/` as the reference implementation.
2. Create `internal/storage/$ARGUMENTS/` implementing `storage.Storage`:
   - `Put` must stream (multipart or chunked upload). Never read the whole object into memory.
   - A failed or cancelled `Put` must not leave an object that looks complete
     (abort the multipart upload or delete the partial object).
   - `List` returns objects with size and modified time, and handles pagination.
3. Credentials come from config or the provider's standard env/credential chain,
   and are never logged.
4. Register the backend, add config validation and an example in `config.example.yaml`.
5. Unit tests against a fake or emulator (MinIO for S3, Azurite for Azure, fake-gcs-server for GCS),
   using testcontainers-go under the `integration` build tag.
6. Update docs and the roadmap, run `make fmt lint test`, then the `bunker-reviewer` agent.
