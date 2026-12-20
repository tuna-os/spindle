#!/usr/bin/env bash
# Self-check for scripts/compliance-plan.sh's draft handling, with gh
# stubbed: a draft pull request starts no rig, a ready one does, and a
# failed lookup counts as not a draft.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat >"$tmp/bin/gh" <<'S'
#!/usr/bin/env bash
case $GH_STUB in
  draft) echo true ;;
  ready) echo false ;;
  *) exit 1 ;;
esac
S
chmod +x "$tmp/bin/gh"

run() {
  PATH="$tmp/bin:$PATH" GH_STUB=$1 EVENT=pull_request REPO=o/r PR=1 \
    CHANGED=crates/spindle-server/src/lib.rs GITHUB_OUTPUT="$tmp/out" \
    "$here/compliance-plan.sh"
  grep '^code=' "$tmp/out"
  rm -f "$tmp/out"
}

fail=0
check() {
  local got
  got=$(run "$1")
  [[ $got == "code=$2" ]] || { echo "FAIL: $1 gave $got, want code=$2"; fail=1; }
}
check draft false
check ready true
check error true

# The nightly gate: a scheduled run is skipped only when a scheduled run
# already succeeded on this SHA; push and dispatch are never skipped.
plan() { # EVENT SCHEDULE_DONE -> "code nightly"
  PATH="$tmp/bin:$PATH" GH_STUB=error EVENT=$1 REPO=o/r SHA=abc RUN_NUMBER=1 \
    SCHEDULE_DONE=$2 CHANGED=crates/spindle-server/src/lib.rs \
    GITHUB_OUTPUT="$tmp/out" "$here/compliance-plan.sh"
  echo "$(grep '^code=' "$tmp/out") $(grep '^nightly=' "$tmp/out")"
  rm -f "$tmp/out"
}
gate() {
  local got
  got=$(plan "$1" "$2")
  [[ $got == "$3" ]] || { echo "FAIL: $1/$2 gave $got, want $3"; fail=1; }
}
gate schedule 0 "code=true nightly=true"
gate schedule 1 "code=false nightly=false"
gate schedule bogus "code=true nightly=true"
gate workflow_dispatch 3 "code=true nightly=true"
gate push 3 "code=true nightly=false"
exit $fail
