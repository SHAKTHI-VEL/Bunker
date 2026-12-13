---
description: Format, lint, vet and test the whole project
---

Run, in order, and fix anything that fails before moving on:

1. `make fmt`
2. `go vet ./...`
3. `make lint`
4. `make test`
5. If Docker is available: `make test-int`

Report a short pass/fail table at the end.
