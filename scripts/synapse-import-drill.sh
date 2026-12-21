#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <postgres-url> <work-directory>" >&2
  exit 2
fi

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
POSTGRES_URL=$1
WORK_DIR=$2
mkdir -p "$WORK_DIR"
WORK_DIR=$(cd "$WORK_DIR" && pwd)
SYNAPSE_DIR="$WORK_DIR/synapse"
VENV="$WORK_DIR/venv"
CONFIG="$SYNAPSE_DIR/homeserver.yaml"
SYNAPSE_PID=

stop_synapse() {
  if [ -n "$SYNAPSE_PID" ]; then
    kill -TERM "$SYNAPSE_PID" 2>/dev/null || true
    wait "$SYNAPSE_PID" 2>/dev/null || true
    SYNAPSE_PID=
  fi
}
trap stop_synapse EXIT

mkdir -p "$SYNAPSE_DIR"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet --require-hashes -r "$SCRIPT_DIR/requirements-synapse-import-drill.txt"

psql "$POSTGRES_URL" -v ON_ERROR_STOP=1 -q \
  -c "DROP DATABASE IF EXISTS synapse_drill WITH (FORCE)" \
  -c "CREATE DATABASE synapse_drill ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0"

(
  cd "$SYNAPSE_DIR"
  "$VENV/bin/python" -m synapse.app.homeserver \
    --server-name drill.example --config-path "$CONFIG" \
    --generate-config --report-stats=no >/dev/null
)

"$VENV/bin/python" - "$CONFIG" "$POSTGRES_URL" "$SYNAPSE_DIR" <<'PY'
import sys
from urllib.parse import urlparse

import yaml

config_path, database_url, synapse_dir = sys.argv[1:]
parsed = urlparse(database_url)
with open(config_path, encoding="utf-8") as handle:
    config = yaml.safe_load(handle)
config["database"] = {
    "name": "psycopg2",
    "allow_unsafe_locale": True,
    "args": {
        "user": parsed.username,
        "password": parsed.password,
        "database": "synapse_drill",
        "host": parsed.hostname,
        "port": parsed.port or 5432,
        "cp_min": 2,
        "cp_max": 10,
    },
}
config["listeners"] = [
    {
        "port": 8008,
        "tls": False,
        "type": "http",
        "x_forwarded": False,
        "bind_addresses": ["127.0.0.1"],
        "resources": [{"names": ["client"], "compress": False}],
    }
]
config["public_baseurl"] = "http://127.0.0.1:8008/"
config["signing_key_path"] = f"{synapse_dir}/drill.example.signing.key"
config["media_store_path"] = f"{synapse_dir}/media_store"
config["registration_shared_secret"] = "synapse-import-drill-registration-secret"
config["enable_registration"] = True
config["enable_registration_without_verification"] = True
config["rc_message"] = {"per_second": 1000, "burst_count": 1000}
config["rc_registration"] = {"per_second": 1000, "burst_count": 1000}
config["rc_login"] = {
    "address": {"per_second": 1000, "burst_count": 1000},
    "account": {"per_second": 1000, "burst_count": 1000},
    "failed_attempts": {"per_second": 1000, "burst_count": 1000},
}
config["rc_joins"] = {
    "local": {"per_second": 1000, "burst_count": 1000},
    "remote": {"per_second": 1000, "burst_count": 1000},
}
config["rc_invites"] = {
    "per_room": {"per_second": 1000, "burst_count": 1000},
    "per_user": {"per_second": 1000, "burst_count": 1000},
    "per_issuer": {"per_second": 1000, "burst_count": 1000},
}
config["rc_room_creation"] = {"per_second": 1000, "burst_count": 1000}
config["rc_media_create"] = {"per_second": 1000, "burst_count": 1000}
with open(config_path, "w", encoding="utf-8") as handle:
    yaml.safe_dump(config, handle, sort_keys=False)
PY

"$VENV/bin/python" -m synapse.app.homeserver --config-path "$CONFIG" \
  >"$SYNAPSE_DIR/server.log" 2>&1 &
SYNAPSE_PID=$!

for _ in $(seq 1 120); do
  if curl --fail --silent --show-error --max-time 2 \
    http://127.0.0.1:8008/_matrix/client/versions >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$SYNAPSE_PID" 2>/dev/null; then
    cat "$SYNAPSE_DIR/server.log" >&2
    echo "Synapse exited before becoming ready" >&2
    exit 1
  fi
  sleep 1
done
curl --fail --silent --show-error --max-time 2 \
  http://127.0.0.1:8008/_matrix/client/versions >/dev/null || {
  cat "$SYNAPSE_DIR/server.log" >&2
  echo "Synapse did not become ready" >&2
  exit 1
}

"$VENV/bin/register_new_matrix_user" \
  -c "$CONFIG" --user alice --password alice-drill-password --admin \
  http://127.0.0.1:8008
"$VENV/bin/register_new_matrix_user" \
  -c "$CONFIG" --user bob --password bob-drill-password --no-admin \
  http://127.0.0.1:8008

login() {
  local user=$1 password=$2
  curl --fail --silent --show-error \
    -H 'content-type: application/json' \
    --data "{\"type\":\"m.login.password\",\"user\":\"$user\",\"password\":\"$password\"}" \
    http://127.0.0.1:8008/_matrix/client/v3/login \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}

ALICE_TOKEN=$(login alice alice-drill-password)
BOB_TOKEN=$(login bob bob-drill-password)
BOB_ID='@bob:drill.example'
BASE_URL=http://127.0.0.1:8008/_matrix/client/v3

ROOM_ID=$(
  curl --fail --silent --show-error \
    -H "Authorization: Bearer $ALICE_TOKEN" \
    -H 'content-type: application/json' \
    --data '{"name":"Import drill room","topic":"A Postgres-backed Synapse import drill","preset":"private_chat"}' \
    "$BASE_URL/createRoom" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["room_id"])'
)
curl --fail --silent --show-error -X POST \
  -H "Authorization: Bearer $ALICE_TOKEN" -H 'content-type: application/json' \
  --data "{\"user_id\":\"$BOB_ID\"}" "$BASE_URL/rooms/$ROOM_ID/invite" >/dev/null
curl --fail --silent --show-error -X POST \
  -H "Authorization: Bearer $BOB_TOKEN" -H 'content-type: application/json' \
  --data '{}' "$BASE_URL/rooms/$ROOM_ID/join" >/dev/null
curl --fail --silent --show-error -X PUT \
  -H "Authorization: Bearer $ALICE_TOKEN" -H 'content-type: application/json' \
  --data '{"name":"Imported drill room"}' \
  "$BASE_URL/rooms/$ROOM_ID/state/m.room.name" >/dev/null
curl --fail --silent --show-error -X PUT \
  -H "Authorization: Bearer $ALICE_TOKEN" -H 'content-type: application/json' \
  --data '{"topic":"Room state and events for importer coverage"}' \
  "$BASE_URL/rooms/$ROOM_ID/state/m.room.topic" >/dev/null

send_message() {
  local token=$1 transaction=$2 body=$3
  curl --fail --silent --show-error -X PUT \
    -H "Authorization: Bearer $token" -H 'content-type: application/json' \
    --data "{\"msgtype\":\"m.text\",\"body\":\"$body\"}" \
    "$BASE_URL/rooms/$ROOM_ID/send/m.room.message/$transaction" >/dev/null
}
send_message "$ALICE_TOKEN" drill-alice-1 "First imported message"
send_message "$BOB_TOKEN" drill-bob-1 "Reply from the invited user"
send_message "$ALICE_TOKEN" drill-alice-2 "Final message before media"

MEDIA_FILE="$WORK_DIR/small-media.txt"
printf 'Synapse importer coverage media\n' > "$MEDIA_FILE"
curl --fail --silent --show-error -X POST \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H 'Content-Type: text/plain' \
  --data-binary "@$MEDIA_FILE" \
  'http://127.0.0.1:8008/_matrix/media/v3/upload?filename=small-media.txt' >/dev/null

stop_synapse
printf 'Synapse import drill ready: config=%s media=%s signing-key=%s\n' \
  "$CONFIG" "$SYNAPSE_DIR/media_store" "$SYNAPSE_DIR/drill.example.signing.key"
