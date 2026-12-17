# Amberwall — agent conventions

- Go module `github.com/ATGPlatforms/amberwall`, Go ≥ 1.27. `make test` and `make lint` must pass
  before every commit. CONTRIBUTING.md says how to send a change.
- TDD: write the failing test first. Pure packages (`internal/intent`, `internal/render`) use table
  and golden tests (`go test ./internal/render -update` regenerates goldens — review the diff).
- Never point a test or the daemon at a router a household relies on: a take-over factory-resets
  it. The bench tests need `AW_BENCH_HOST` and `AW_BENCH_PASSWORD` for a spare router, and skip
  without them.
- Rendered RouterOS objects are identified by `comment=aw:<section>:<key>`; never rely on `.id`. Confirmed exceptions: `/ip/kid-control` objects cannot carry a `comment=` at all and are identified by `name=`; **but `/ip/kid-control/device` rows are identified by `user=aw-kc-<key>`** (`OwnedBy{Prop: "user", Prefix: "aw-kc-"}`, `internal/render/managed.go`) — a device row carries no `comment=` either, and its `name` is the bare device key, which is NOT an Amberwall marker and matches any row the router happens to have; and rows in the lists `aw-threat-*` and `aw-doh-resolvers` carry no comment, are owned by `reconcile.ListSync` rather than by the renderer, and are identified by `list=` — the live reader skips them (`render.Menu.SkipLists`) so the differ never sees one.
- Comments cite the project's design notes by section (such as §3.2), by task number and by
  milestone (M2a–M5c), and findings by ID. The notes aren't published: the code and its tests are
  the reference.
- Commits: conventional commits, one change per commit, each signed off (`git commit -s`, the DCO).
  Disclose AI assistance with a `Co-Authored-By:` trailer.
