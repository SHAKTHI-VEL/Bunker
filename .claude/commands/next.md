---
description: Pick up the next unchecked roadmap item and implement it
---

1. Read @docs/ROADMAP.md and find the first unchecked item.
2. Briefly state the plan (files to add or change, tests to write) and then implement it,
   following every rule in CLAUDE.md.
3. Run `make fmt lint test` (and `make test-int` if the item touches a database, executor
   or storage) and fix any failures.
4. Tick the item in docs/ROADMAP.md.
5. Summarise what changed and what the next item is.
