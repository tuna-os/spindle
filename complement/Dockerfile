# Complement image for Spindle.
#
# Satisfies the startup contract (comes up, answers /versions on 8008,
# HEALTHCHECK, TLS on 8448 from the mounted CA) and the test contract:
# complement/allowlist.txt is the ratchet of tests that must pass, and
# scripts/complement.sh runs the suite against this image.
#
# Build from the repository root:
#   docker build -f complement/Dockerfile -t complement-spindle:latest .

# Pinned by digest, and to the same two bases as the release Dockerfile
# (#652, #687), so conformance runs test the compiler and runtime a
# release ships rather than whatever the tags point at that day.
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src

# Cargo features to build with, e.g. `hub-mode` for the hub-mode interop job
# (#22). Empty, the default, is the server every other job tests.
ARG SPINDLE_FEATURES=""

# The dependency layer: manifests only, with placeholder sources, so the
# workspace's dependency graph compiles once and stays cached until
# Cargo.lock moves. Every CI run changes our own code and nothing else,
# and without this split that recompiles everything — measured at 2m11s
# for a one-line edit, against 22s with it.
#
# Adding a *dependency* without touching this list is not a correctness
# problem: the placeholder build simply will not cover it and the real
# build compiles it from scratch — a slower build, not a wrong one. A new
# *workspace member* is different: the root Cargo.toml names every member,
# and cargo refuses to parse a workspace whose member manifest is missing,
# so each member crate must be copied and stubbed below.
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY crates/spindle-core/Cargo.toml crates/spindle-core/
COPY crates/spindle-store/Cargo.toml crates/spindle-store/
COPY crates/spindle-server/Cargo.toml crates/spindle-server/
COPY crates/spindle-operator/Cargo.toml crates/spindle-operator/
RUN mkdir -p crates/spindle-core/src crates/spindle-store/src \
             crates/spindle-server/src crates/spindle-operator/src \
    && touch crates/spindle-core/src/lib.rs \
             crates/spindle-store/src/lib.rs \
             crates/spindle-server/src/lib.rs \
             crates/spindle-operator/src/lib.rs \
    && echo 'fn main() {}' > crates/spindle-server/src/main.rs \
    && echo 'fn main() {}' > crates/spindle-operator/src/main.rs \
    # Benches are declared explicitly in these manifests, and cargo refuses
    # to parse one whose named target has no file — even for a build that
    # would never compile them. Read the names out of the manifest rather
    # than listing them here: a hardcoded list makes adding a bench break
    # this build, which is exactly what it did (#349), and contradicts what
    # the note above promises about the cost of forgetting to update it.
    && for crate in spindle-core spindle-server; do \
         mkdir -p "crates/$crate/benches"; \
         awk '/^\[\[bench\]\]/{want=1;next} want&&/^name/{sub(/^name[ ]*=[ ]*"/,"");sub(/".*/,"");print;want=0}' "crates/$crate/Cargo.toml" \
           | while read -r bench; do \
               echo 'fn main() {}' > "crates/$crate/benches/$bench.rs"; \
             done; \
       done \
    && cargo build --release --locked --bin spindle ${SPINDLE_FEATURES:+--features "$SPINDLE_FEATURES"}

# The real sources. `touch` because cargo decides freshness by mtime, and
# a checkout can hand it files older than the placeholder artefacts —
# which would leave the placeholder binary in the image, and a server
# that does nothing is a very confusing Complement failure.
COPY crates ./crates
RUN find crates -name '*.rs' -exec touch {} + \
    && cargo build --release --locked --bin spindle ${SPINDLE_FEATURES:+--features "$SPINDLE_FEATURES"}

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# 1 turns on `[federation.hub]` in the generated config; only meaningful in
# an image built with SPINDLE_FEATURES=hub-mode, which any other refuses.
ARG SPINDLE_HUB_MODE=0
ENV SPINDLE_HUB_MODE=${SPINDLE_HUB_MODE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates openssl curl util-linux \
    && rm -rf /var/lib/apt/lists/*

# Non-root at runtime (#11) — the *server*, not the setup.
#
# The entrypoint has to read /complement/ca/ca.key, and Complement writes that
# key the way OpenSSL writes any private key: mode 0600, owned by whoever
# generated it. A container user that is not that owner cannot read it, and no
# amount of chowning inside the image changes a file that arrives on a mount.
# So setup runs as root and the entrypoint drops to this user before exec'ing
# the server, which is the part that stays up and takes traffic.
RUN useradd --system --create-home --uid 10001 spindle \
    && mkdir -p /data /certs \
    && chown -R spindle:spindle /data /certs

COPY --from=build /src/target/release/spindle /usr/local/bin/spindle
COPY complement/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# No `USER` directive: the entrypoint needs root for the CA, and drops to
# uid 10001 itself. PID 1 is therefore the server running unprivileged.
WORKDIR /data

EXPOSE 8008 8448

# Complement waits on this before running anything, bounded by
# COMPLEMENT_SPAWN_HS_TIMEOUT_SECS.
HEALTHCHECK --interval=1s --timeout=2s --start-period=1s --retries=60 \
    CMD curl -fsS http://localhost:8008/_matrix/client/versions || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
