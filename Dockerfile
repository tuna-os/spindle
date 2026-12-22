# The runtime image: one static-ish binary over an embedded store, no
# database to provision. Built by .github/workflows/release.yml on a tag
# and published to ghcr.io/tuna-os/spindle:<tag>.
#
#   docker build -t spindle .
#   docker run -v ./spindle.toml:/etc/spindle/spindle.toml:ro \
#              -v spindle-data:/var/lib/spindle -p 8008:8008 spindle
#
# The Complement image is complement/Dockerfile: it satisfies that suite's
# startup contract (TLS on 8448 from a mounted CA, a health check), which
# an operator's image should not carry.

# Both bases are pinned by digest as well as tag (#652, #687). A tag is a
# pointer the registry can move, so without the digest a release could
# ship a compiler or runtime nobody reviewed, with no diff here to show
# it. The tag stays for the reader and for Dependabot, which rewrites the
# tag and the digest together. complement/Dockerfile pins the same two.
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
# Extra cargo features. The default is the release image's set, so that a
# local `docker build .` makes the image release.yml publishes (its
# FEATURES env passes the same value): `mas-import` and `synapse-import`,
# for `spindle import-mas` (#802) and `spindle import-synapse` (#826).
# The Synapse migration rehearsal image passes FEATURES=synapse-import
# instead, which also adds `import-synapse-rehearsal`.
ARG FEATURES="mas-import,synapse-import"
# The version the server reports. release.yml passes the tag; a build
# without it says that it is not a release.
ARG SPINDLE_VERSION=""
WORKDIR /src
COPY . .
RUN cargo build --release -p spindle-server --bin spindle --locked \
    ${FEATURES:+--features "$FEATURES"}

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 1000 --home /var/lib/spindle spindle \
    && mkdir -p /var/lib/spindle /etc/spindle \
    && chown spindle:spindle /var/lib/spindle
COPY --from=build /src/target/release/spindle /usr/local/bin/spindle
USER spindle
VOLUME /var/lib/spindle
EXPOSE 8008 8448
ENTRYPOINT ["/usr/local/bin/spindle"]
CMD ["/etc/spindle/spindle.toml"]
