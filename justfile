# The project's recipes, so that a task is one command here and the same
# command in CI. `just --list` shows them; `just bench` runs a whole
# competitive sitting from a bare checkout.
#
# Benchmarks are the reason this file exists: a sitting used to be an
# evening of remembering how each competitor is fetched, configured and
# launched. Now it is `just bench-field` (fetch or build every competitor at
# its pin, once), `just bench-sitting` (bring them up, run the rounds, tear
# them down, write the sidecar that says where the numbers came from), and
# `just bench-render` (the site from the committed results).

set shell := ["bash", "-euo", "pipefail", "-c"]

bench_bin := env_var_or_default("BENCH_BIN", justfile_directory() / "tmp/bench-bin")
synapse_venv := env_var_or_default("SYNAPSE_VENV", justfile_directory() / "tmp/synvenv")

default:
    @just --list

# ---- the everyday gates, the way CI runs them ----------------------------

fmt:
    cargo fmt --all
    ruff format scripts

lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    ruff check scripts
    python3 scripts/actions-pinned.py
    python3 scripts/actions-pinned-test.py
    python3 scripts/complement-interop-hs-test.py

test *ARGS:
    cargo test --workspace --all-features {{ARGS}}

# The generated pages the quality gate checks against the router.
docs:
    python3 scripts/coverage-dashboard.py
    python3 scripts/readme-numbers.py --write

# ---- benchmarks ----------------------------------------------------------

# Fetch or build every competitor at its pin into BENCH_BIN, and Synapse
# into SYNAPSE_VENV. Idempotent: a binary already at the pin is kept.
bench-field:
    BENCH_BIN="{{bench_bin}}" SYNAPSE_VENV="{{synapse_venv}}" scripts/bench-field.sh

# Spindle itself, release build, the binary every sitting measures.
bench-build:
    cargo build --release -p spindle-server --bin spindle

# A Postgres for Synapse, in a container on loopback, and the variable the
# sitting reads to use it: `export BENCH_PG_URL=...` as this prints, then
# `just bench-sitting`. Without it Synapse runs on SQLite and the sidecar
# says so. `just bench-pg-down` removes the container.
bench-pg:
    docker run -d --name spindle-bench-pg -e POSTGRES_USER=bench -e POSTGRES_PASSWORD=bench \
      -p 127.0.0.1:5433:5432 postgres:16-alpine@sha256:e0e53cfa0884f3cc216a621033e4f38dceb49e52218ac77facc8e48f02973093 >/dev/null
    @for _ in $(seq 1 30); do docker exec spindle-bench-pg pg_isready -U bench -q && break; sleep 1; done
    @echo 'export BENCH_PG_URL=postgres://bench:bench@127.0.0.1:5433/postgres'

bench-pg-down:
    docker rm -f spindle-bench-pg >/dev/null 2>&1 || true

# The importer tests that need a real PostgreSQL skip without
# SPINDLE_SYNAPSE_TEST_POSTGRES. `just import-pg` starts a database and
# prints the variable. `just test-import-pg` is the command CI is meant to
# call. `just import-pg-down` removes the container.
import-pg:
    docker run -d --name spindle-import-pg -e POSTGRES_USER=import -e POSTGRES_PASSWORD=import \
      -p 127.0.0.1:5435:5432 postgres:16-alpine@sha256:e0e53cfa0884f3cc216a621033e4f38dceb49e52218ac77facc8e48f02973093 >/dev/null
    @for _ in $(seq 1 30); do docker exec spindle-import-pg pg_isready -U import -q && break; sleep 1; done
    @echo "export SPINDLE_SYNAPSE_TEST_POSTGRES='host=127.0.0.1 port=5435 user=import password=import dbname=postgres'"

import-pg-down:
    docker rm -f spindle-import-pg >/dev/null 2>&1 || true

test-import-pg:
    @test -n "${SPINDLE_SYNAPSE_TEST_POSTGRES:-}" || { echo "SPINDLE_SYNAPSE_TEST_POSTGRES is unset: run 'just import-pg' and export what it prints" >&2; exit 1; }
    cargo test -p spindle-server --lib import::synapse::full
    cargo test -p spindle-server --features synapse-import --test synapse_room_recovery

# Bring every server up on loopback, cold; `just bench-down` stops them.
bench-up:
    BENCH_BIN="{{bench_bin}}" SYNAPSE_VENV="{{synapse_venv}}" scripts/bench-servers.sh up

bench-down:
    BENCH_BIN="{{bench_bin}}" SYNAPSE_VENV="{{synapse_venv}}" scripts/bench-servers.sh down

# One sitting: up, `rounds` rounds of every server in alternating order,
# down, and a sidecar naming the host and the versions. Results land in
# docs/benchmarks/data/<group>.<server>.r<N>.json, which the site reads.
bench-sitting group rounds="3":
    BENCH_BIN="{{bench_bin}}" SYNAPSE_VENV="{{synapse_venv}}" \
      scripts/bench-sitting.sh --group {{group}} --rounds {{rounds}}

# The whole thing from a bare checkout.
bench group rounds="3": bench-field bench-build (bench-sitting group rounds) bench-render (bench-gate group)

# Parity line 3's federated and concurrent cells (#647): one Spindle holds
# the far side of the federation while Spindle, Synapse and Tuwunel take
# turns as the subject. Needs bench-field and bench-build; uses Postgres
# for Synapse when BENCH_PG_URL is set (`just bench-pg`).
bench-targeted group rounds="5":
    BENCH_BIN="{{bench_bin}}" SYNAPSE_VENV="{{synapse_venv}}" \
      python3 scripts/federated-benchmark.py --group {{group}} --rounds {{rounds}}

# #42's three parity lines, judged on one committed sitting and any
# targeted sitting named beside it (`just bench-gate "ci-20261010 targeted-..."`).
# Fails on a separated loss; reports the workloads still unmeasured either way.
bench-gate groups:
    python3 scripts/parity-gate.py docs/benchmarks/data {{groups}}

# The site, from the committed results, into site/.
bench-render:
    mkdir -p site
    python3 scripts/render-comparisons.py docs/benchmarks/data site/comparisons.html
    python3 scripts/coverage-dashboard.py --html site/dashboard.html
    @echo "site/comparisons.html"

# --- Upkeep: what the spec, the proposals and the pinned upstreams did
# since the last look. The weekly workflow (upkeep.yml) files the same five
# reports into one issue, and one issue per newly merged MSC that is a
# homeserver change; run this before bumping a pin, and read
# docs/maintenance.md for what to do with what it says. ruma-drift exits 1 on
# drift; the `-` keeps the rest of the report printing after it.
upkeep:
    python3 scripts/upstream-pins.py --upstream
    @echo
    python3 scripts/msc-ledger.py --upstream
    @echo
    python3 scripts/msc-ledger.py --discover
    @echo
    -python3 scripts/ruma-drift.py --upstream
    @echo
    python3 scripts/spec-drift.py --preview | sed -n '/^## Client-Server/,/^## Served beyond/p' | grep -E '^(##|[0-9]+ of)'

# #21's disk-full drill: fill a 64 MiB tmpfs (mounted with sudo) under the
# store and under a server. SPINDLE_DISK_FULL_DIR names a small filesystem
# to use instead, with no mount. docs/lifecycle.md says what it proves.
drill-disk-full:
    scripts/disk-full-drill.sh

# Regenerate the pages CI holds to the code: docs/spec-gaps.md from the
# router and the pinned spec, docs/mscs.md from contrib/msc/ledger.toml.
regen:
    python3 scripts/spec-drift.py
    python3 scripts/msc-ledger.py
    python3 scripts/coverage-dashboard.py
