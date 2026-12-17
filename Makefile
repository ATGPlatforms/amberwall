# One source: the git tag (docs spec DL2, ⚑3). Only v-tags count — the local
# m3a-bench tag must never name a build — and the v is dropped, so a version
# string is 0.1.0, 0.1.0-rc.1, 0.1.0-4-g1a2b3c4(-dirty), a bare short commit
# before the first tag, or dev when git cannot describe the tree at all.
DESCRIBE ?= $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
VERSION ?= $(if $(DESCRIBE),$(patsubst v%,%,$(DESCRIBE)),dev)
LDFLAGS := -s -w -X github.com/ATGPlatforms/amberwall/internal/version.Version=$(VERSION) -X github.com/ATGPlatforms/amberwall/internal/version.Commit=$(COMMIT)

.PHONY: build build-noui test lint version notices integration integration-takeover integration-managed integration-restore integration-managed-fallback docker chr-start chr-stop web web-test web-e2e build-full screenshots

# AW_CHR_ENV_FILE is where the take-over phase hands the CHR on to the managed
# phase. It has two readers — this file and
# internal/takeover/integration_test.go's envFile() — and scripts/chr/run.sh
# deletes it as a CHR boots. A disagreement between them is a silently skipped
# phase, so all three take it from the environment with the same default.
# Exported so an override reaches the two that read it themselves.
AW_CHR_ENV_FILE ?= /tmp/aw-chr-managed.env
export AW_CHR_ENV_FILE

build: web
	CGO_ENABLED=0 go build -trimpath -tags withui -ldflags '$(LDFLAGS)' -o bin/amberwalld ./cmd/amberwalld

# build-noui compiles without -tags withui: web/embed_stub.go is selected and
# the daemon serves the built-in skeleton page instead of the app.
build-noui:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/amberwalld ./cmd/amberwalld

# -timeout is not decoration here either: go test's default is 10 minutes for
# each package's test binary, and internal/reconcile's race run is the one
# closing on the cap. On a fast CI runner at this branch's head it takes ~888 s
# (about 15 minutes); on two back-to-back runs on slower, contended runners the
# same code on the same Go 1.27.4 exceeded the old 20-minute cap outright,
# timing out at 1200 s. 40 minutes leaves headroom for a slow runner (CI runs
# this target) without letting a hung test sit out the whole job.
test:
	go test -race -count=1 -timeout 40m ./cmd/... ./internal/... ./web

lint:
	golangci-lint run ./cmd/... ./internal/... ./web ./scripts/...
	npm --prefix web run lint

# The four integration targets below are written in the order they are meant
# to run, which is also the order .github/workflows/ci.yml runs them in:
#
#   1. integration-takeover  — needs a router nothing has touched. A virgin
#      RouterOS serves no REST at all and step 1 reads it over SSH (Task 14b),
#      so this is the only phase whose subject is a *fresh* CHR, and it has to
#      go first or it is not testing the fresh-router path.
#   2. integration-managed   — needs the router the take-over above left
#      managed, and reads its credentials out of $(AW_CHR_ENV_FILE).
#   3. integration           — M1's own suite and the values reads, which
#      sign in as admin and bootstrap. That rotates the amberwall service
#      user's password, which would invalidate the env file the managed phase
#      runs on, so it cannot come earlier; and the take-over has disabled
#      admin by now, so it needs a CHR of its own (see ci.yml, which reboots
#      one for it).
#   4. integration-restore   — reset and restore (M5c §3.9), in two halves
#      with a freshly booted CHR under each. The first half takes its CHR
#      over, so it needs one nothing has touched, and the target boots the
#      second itself, between the halves: that reset is what it tests. It
#      goes last because it leaves a taken-over CHR that nothing above could
#      use, and needs a fresh one that nothing above leaves (ci.yml boots a
#      third CHR for it).
#
# integration-takeover runs the real take-over job against a FRESH CHR and, on
# success, writes $(AW_CHR_ENV_FILE), so integration-managed then runs
# against a CHR the real job took over (plan decision P12).
#
# The four tests it runs share one CHR and depend on running in source order
# (see internal/takeover/integration_test.go's own header), which is why -p 1
# is here for the same reason it is on the two targets around it, and why they
# are not run in parallel with anything else.
#
# -timeout is not decoration: go test's default is 10 minutes for the whole
# binary, and this one spends a full ReconnectWait — 5m0s (internal/takeover's
# state.go) — in a single deliberate reconnect window, because the broken
# take-over's router never comes back over REST. That test measured 5m16s end
# to end and the whole target 6m03s on a KVM-accelerated host; 45 minutes
# leaves room for a much slower runner without letting a hung probe sit there
# for the whole job budget.
#
# The env-file check is what stops a *skipped* phase reading as a pass. Every
# test here skips when there is no fresh CHR to take over, and four skips exit
# 0. Without this check that would read as a pass here, and the cause would
# only surface later, when integration-managed refuses to start without the
# file. CI runs this same target, so this is the check on that path too.
integration-takeover:
	go test -tags integration -count=1 -p 1 -timeout 45m -run '^TestTakeoverIntegration' ./internal/takeover/ -v
	@test -f "$(AW_CHR_ENV_FILE)" || { \
	  echo "the take-over phase wrote no $(AW_CHR_ENV_FILE): it skipped rather than took a router over." >&2; \
	  echo "boot a CHR the take-over has not already had (make chr-stop && make chr-start) and run it again." >&2; \
	  exit 1; }

# The managed phase runs on the CHR that integration-takeover took over,
# with the credentials it left in $(AW_CHR_ENV_FILE), and refuses to start
# without them; integration-managed-fallback runs it against a bare CHR
# instead. It runs the reconcile phases, the usage pipeline and the question
# of which certificate www-ssl serves against it. -p 1 for the same reason as
# above: there is only one CHR.
# TestManagedIntegrationSchedulerRestoreFires reboots the CHR, so it runs
# alone, after everything else. In one go test with the rest, engine's and
# routeros' tests ran a few seconds after that reboot, when the router's
# connection table can still be empty, and TestManagedIntegrationUsage failed
# that way.
integration-managed:
	@test -f "$(AW_CHR_ENV_FILE)" || { \
	  echo "no $(AW_CHR_ENV_FILE): the managed phase runs on the CHR that make integration-takeover leaves." >&2; \
	  echo "boot a fresh CHR (make chr-stop && make chr-start) and run make integration-takeover first, or run make integration-managed-fallback, which converges a bare CHR itself." >&2; \
	  exit 1; }
	set -a; . "$(AW_CHR_ENV_FILE)"; set +a; \
	go test -tags integration -count=1 -p 1 -run '^TestManagedIntegration' -skip '^TestManagedIntegrationSchedulerRestoreFires$$' ./internal/reconcile/ ./internal/engine/ ./internal/routeros/ -v && \
	go test -tags integration -count=1 -p 1 -run '^TestManagedIntegrationSchedulerRestoreFires$$' ./internal/reconcile/ -v

# integration is M1's phase, which bootstraps the CHR over SSH as admin and
# runs the daemon against it, and the values reads (internal/takeover's
# values_integration_test.go), which hold the lists and the strict tier's
# values to the router's own answers. Those write, but only to rows they add
# and take away, or to one row they put back as it was. -run is anchored so
# this phase and the M2a managed phase stay separate: an unanchored
# "Integration" also matches TestManagedIntegration*, and internal/takeover's
# own take-over tests, TestTakeoverIntegration*, are integration-takeover's.
# It wants a CHR nothing has taken over — the take-over disables admin — so
# run it on a freshly booted one.
integration:
	go test -tags integration -count=1 -p 1 -run '^TestIntegration' ./internal/routeros/ ./cmd/amberwalld/ ./internal/takeover/ -v

# integration-restore is reset and restore on freshly booted CHRs
# (internal/takeover's restore_integration_test.go). The first half takes over
# the CHR it is given, which must be a fresh one, applies one change, and
# disconnects. The target then boots a fresh CHR in its place, the rig's
# factory reset, and the second half restores the kept settings onto it.
# Neither half runs a reset command. The halves share one store, at
# $AW_CHR_RESTORE_STORE (default /tmp/aw-chr-restore), which the first makes
# and the second takes away. A half that fails stops the target, so the
# second never runs after a first half that kept nothing, and neither half
# skips. Each half is one take-over, 30s on a KVM host; -timeout 30m is room
# for a far slower runner, not for a hung probe to sit out the job.
integration-restore:
	go test -tags integration -count=1 -p 1 -timeout 30m -run '^TestRestoreIntegrationBeforeTheReset$$' ./internal/takeover/ -v
	$(MAKE) chr-stop
	$(MAKE) chr-start
	go test -tags integration -count=1 -p 1 -timeout 30m -run '^TestRestoreIntegrationAfterTheReset$$' ./internal/takeover/ -v

# integration-managed-fallback doesn't source $(AW_CHR_ENV_FILE), so
# ensureManagedCHR always takes the bootstrap-and-converge path against a bare
# CHR — spec §9's fallback, and the only way to exercise it on demand rather
# than by accident
# (e.g. proving the managed catalogue's apply order against a from-scratch
# router, fix round 1). AW_CHR_MANAGED is deliberately left unset.
integration-managed-fallback:
	go test -tags integration -count=1 -p 1 -run '^TestManagedIntegration' -skip '^TestManagedIntegrationSchedulerRestoreFires$$' ./internal/reconcile/ -v && \
	go test -tags integration -count=1 -p 1 -run '^TestManagedIntegrationSchedulerRestoreFires$$' ./internal/reconcile/ -v

docker:
	docker build -f deploy/docker/Dockerfile -t amberwall:dev .

chr-start:
	scripts/chr/run.sh start && python3 scripts/chr/console.py set-password chr-ci-password

chr-stop:
	scripts/chr/run.sh stop

web:
	npm --prefix web run build

web-test:
	npm --prefix web run test

web-e2e:
	npm --prefix web run e2e

# `make screenshots` writes the guide's six take-over PNGs (docs spec §3):
# the e2e spec renders each wizard step from its own clean fixture and, with
# AW_DOCS_SCREENSHOTS set, saves the element screenshots into docs/images/.
# Every other e2e run, CI's included, renders the steps and set-checks the
# directory instead (none missing, none extra, never a pixel compare).
screenshots:
	AW_DOCS_SCREENSHOTS=1 npm --prefix web run e2e -- docs-screenshots.spec.ts

# build-full is kept as an alias: docs and scripts say `make build-full`.
build-full: build

# `make -s version` prints "VERSION COMMIT" (docs spec DL2): the CI docker
# job and the release workflow stamp from it, and internal/version's test
# pins its cases against throwaway repositories.
version:
	@echo "$(VERSION) $(COMMIT)"

# notices regenerates THIRD_PARTY_NOTICES.md (docs spec DL8). `make web`
# first: the generator reads the module list behind the withui build, which
# needs web/dist, and the package list the Vite plugin wrote there.
notices:
	go run ./internal/gennotices
