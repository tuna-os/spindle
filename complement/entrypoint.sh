#!/usr/bin/env bash
#
# Complement start-up for Spindle. Fails loudly on anything missing: a
# homeserver that starts without the identity or trust material it was supposed
# to get will fail later, in a test whose name has nothing to do with the cause.
set -euo pipefail

# Every step announces itself. When this fails it fails inside a container
# Complement started and will discard, and `docker logs` is the only evidence
# anyone gets -- so silence is the one thing the script must not do. An earlier
# version sent openssl's stderr to /dev/null and left a dead container whose
# entire log was the CA install succeeding.
say() { echo "entrypoint: $*"; }

if [[ -z "${SERVER_NAME:-}" ]]; then
    echo "entrypoint: SERVER_NAME is not set" >&2
    exit 1
fi

if [[ ! -f /complement/ca/ca.crt || ! -f /complement/ca/ca.key ]]; then
    echo "entrypoint: /complement/ca/ca.{crt,key} missing" >&2
    exit 1
fi

# Trust the CA Complement signs peer certificates with.
say "installing the Complement CA"
cp /complement/ca/ca.crt /usr/local/share/ca-certificates/complement-ca.crt
update-ca-certificates || {
    echo "entrypoint: could not refresh the trust store" >&2
    exit 1
}

# Sign our own federation certificate: the 8448 listener serves TLS with it,
# and Complement's peers check it against the CA they minted.
say "generating a key and CSR for ${SERVER_NAME}"
openssl req -new -newkey rsa:2048 -nodes \
    -keyout "/certs/${SERVER_NAME}.key" \
    -out "/certs/${SERVER_NAME}.csr" \
    -subj "/CN=${SERVER_NAME}" \
    -addext "subjectAltName=DNS:${SERVER_NAME}"

cat > /certs/cert.ext <<EXT
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=@alt_names
[alt_names]
DNS.1 = ${SERVER_NAME}
DNS.2 = hs1
DNS.3 = hs2
DNS.4 = hs3
DNS.5 = hs4
IP.1 = 127.0.0.1
EXT

# `-CAserial` matters: the CA is mounted read-only, and the default serial path
# is beside the CA certificate. Letting openssl pick it means trying to write
# into that mount, which fails and takes the whole container with it.
say "signing it with the Complement CA"
openssl x509 -req -sha256 -days 1 \
    -in "/certs/${SERVER_NAME}.csr" \
    -CA /complement/ca/ca.crt \
    -CAkey /complement/ca/ca.key \
    -CAserial /certs/ca.srl \
    -CAcreateserial \
    -extfile /certs/cert.ext \
    -out "/certs/${SERVER_NAME}.crt"

# The certificate material was written by root; the server reads it as
# uid 10001 after the drop below.
chown spindle:spindle /certs/*

cat > /data/spindle.toml <<TOML
[server]
name = "${SERVER_NAME}"
# Every interface: Complement reaches the container from outside it. This is a
# test image and binds accordingly; the shipped default is loopback.
bind = "0.0.0.0:8008"
public_base_url = "https://${SERVER_NAME}"

[storage]
path = "/data/store"

[logging]
filter = "${SPINDLE_LOG:-info}"

# Off, because Complement is not the traffic the limiter defends against: it
# registers users and sends events as fast as the server will take them, which
# is exactly what a brute-force limit refuses. Left on, the suite fails at
# M_LIMIT_EXCEEDED on its sixth registration and every result after that
# measures our rate limit rather than our server. The shipped default is on
# (see config.rs); this is a test image and says so.
[ratelimit]
enabled = false

# Open, because Complement registers a fresh user for nearly every test
# and cannot spend a token first. Left unset, registration would require
# one: the bind above is not loopback, and an unset `require_token`
# follows the bind (#829). The shipped default protects an operator who
# exposes the quick-start configuration; this is a test image and says
# so, like the rate limit above.
[registration]
require_token = false

# Federation over TLS on the port peers actually knock on. The certificate
# is the one signed by Complement's CA above; peers were told to trust it.
[federation]
# Complement's peers live on the Docker network, which is RFC 1918 space
# the address guard (#288) refuses by default, as it should everywhere
# but a test rig. Docker's default pools cover all three private ranges.
allow_internal = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
bind = "0.0.0.0:8448"
tls_cert = "/certs/${SERVER_NAME}.crt"
tls_key = "/certs/${SERVER_NAME}.key"
TOML

# MSC3995 hub mode (#22), for the hub-mode interop job's image only. The
# short timeouts keep the real-Synapse failover scenario bounded: this is a
# disposable Complement image, never the operator-facing default.
if [[ "${SPINDLE_HUB_MODE:-0}" == 1 ]]; then
    say "turning on hub mode"
    cat >> /data/spindle.toml <<TOML

[federation.hub]
enabled = true
submit_timeout_ms = 500
failover_after_ms = 250
TOML
fi

# Everything above needed root: the trust store, and Complement's 0600 CA key.
# Nothing below does. `exec` means PID 1 is the server itself, running as
# uid 10001 -- so the process that stays up and takes traffic is unprivileged
# even though the setup that produced its certificate was not.
say "starting spindle as ${SERVER_NAME}, dropping to uid 10001"
exec setpriv --reuid=10001 --regid=10001 --clear-groups \
    /usr/local/bin/spindle /data/spindle.toml
