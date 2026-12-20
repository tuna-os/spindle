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
exit $fail
