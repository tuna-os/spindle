#!/usr/bin/env bash
# Decide what a run of .github/workflows/compliance.yml starts, and write
# the answer to $GITHUB_OUTPUT (stdout when unset):
#
#   code=true|false   false only when every changed path is prose, so a
#                     docs-only change does not build the server five times
#   rotation=[...]    which of the heavy rigs run in this run
#   federation_rtc=true|false
#                     whether the Spindle-to-Synapse Element Call rig runs:
#                     on a pull request that touches federation or
#                     MatrixRTC code (FEDERATION_RTC below), nightly and on
#                     dispatch
#
#   nightly=true|false
#                     whether the nightly-only rigs run (bridges' interop,
#                     hub-mode, complement-crypto): a scheduled or dispatched
#                     run that is not skipped by the gate below
#
# A scheduled run is skipped when an earlier scheduled run of this same
# workflow already succeeded on this SHA: an unchanged main would repeat
# the same full matrix. Only a successful `schedule` run counts. A push
# run covers a slice and omits the nightly-only rigs, so it must not
# suppress the nightly. Push, pull_request and workflow_dispatch are never
# skipped, and a failed lookup runs everything.
#
# The heavy rigs (ROTATING below) each build a tree of their own and take
# a quarter of an hour; they are coverage of the same server, not of
# different code, so a push to main runs a rotating slice of them and the
# nightly and dispatched runs run all of them. Pull requests run none:
# they never did.
#
# Environment (the workflow passes these; set them by hand to try it):
#   EVENT        github.event_name
#   REPO         owner/name, for the API calls
#   PR           the pull request number (pull_request)
#   BEFORE, SHA  the pushed range (push)
#   RUN_NUMBER   github.run_number: what the rotation turns on
#   SCHEDULE_DONE  number of successful scheduled runs on SHA; skips the API
#                  (for testing)
#   SIZE         rigs per push (repo variable COMPLIANCE_ROUND_ROBIN_SIZE)
#   CHANGED      newline-separated paths; skips the API (for testing)
set -euo pipefail

ROTATING=(rust-sdk-suite element-call-e2e mesh-seam)

# The code a call between Spindle and Synapse goes through (#795): the
# outbox and the federation client, the inbound transaction path, the
# MatrixRTC transport and delayed events -- and the rig itself.
FEDERATION_RTC=(
  'crates/spindle-server/src/federation*'
  'crates/spindle-server/src/inbound*'
  'crates/spindle-server/src/rtc*'
  'crates/spindle-server/src/livekit*'
  'crates/spindle-server/src/delayed*'
  'contrib/element-call/*'
)

# True when there is at least one path and every one is prose. An empty
# or unreadable list is not "docs only": when in doubt, run everything.
docs_only() {
  local any=false path
  while IFS= read -r path; do
    [[ -z $path ]] && continue
    any=true
    case $path in
      *.md | *.mdx | docs/*) ;;
      *) return 1 ;;
    esac
  done
  $any
}

# True when any path matches FEDERATION_RTC. A truncated list may hide
# one, so it counts as a match.
touches_federation_rtc() {
  local path pattern
  while IFS= read -r path; do
    [[ $path == '(truncated)' ]] && return 0
    for pattern in "${FEDERATION_RTC[@]}"; do
      # shellcheck disable=SC2053 # the pattern is a glob on purpose
      [[ $path == $pattern ]] && return 0
    done
  done
  return 1
}

changed() {
  if [[ -n ${CHANGED+x} ]]; then
    printf '%s\n' "$CHANGED"
    return
  fi
  case $EVENT in
    pull_request)
      # The files endpoint stops at 3000; a list that long is not prose.
      gh api --paginate "repos/$REPO/pulls/$PR/files" --jq '.[].filename' |
        awk 'NR > 2999 { print "(truncated)"; exit } { print }'
      ;;
    push)
      # A new ref has no before; compare stops listing at 300 files.
      [[ $BEFORE =~ ^0+$ ]] && return
      gh api "repos/$REPO/compare/$BEFORE...$SHA" --jq '.files[].filename' |
        awk 'NR > 299 { print "(truncated)"; exit } { print }'
      ;;
  esac
}

json() {
  local out='' item
  for item in "$@"; do out+="${out:+,}\"$item\""; done
  printf '[%s]' "$out"
}

# A draft pull request starts no rig: the Rust quality gate in ci.yml is
# the feedback a draft iterates on, and the ready_for_review run on the
# same head starts everything. A skipped job satisfies the required
# checks, and a draft cannot merge. A failed lookup is not a draft: when
# in doubt, run everything.
is_draft() {
  [[ $EVENT == pull_request ]] || return 1
  local draft
  draft=$(gh pr view "$PR" --repo "$REPO" --json isDraft --jq .isDraft 2>/dev/null) || return 1
  [[ $draft == true ]]
}

# True when a scheduled run of this workflow already succeeded on SHA.
# A failed or malformed lookup is not a success: run everything.
nightly_done() {
  local n=${SCHEDULE_DONE-}
  if [[ -z $n ]]; then
    n=$(gh api "repos/$REPO/actions/workflows/compliance.yml/runs?head_sha=$SHA&event=schedule&status=success&per_page=1" \
      --jq .total_count 2>/dev/null) || return 1
  fi
  [[ $n =~ ^[0-9]+$ ]] && ((n > 0))
}

code=true
nightly=false
rotation='[]'
federation_rtc=false
case $EVENT in
  pull_request | push)
    if is_draft; then
      code=false
    elif files=$(changed); then
      if docs_only <<<"$files"; then
        code=false
      fi
      if [[ $EVENT == pull_request ]] && touches_federation_rtc <<<"$files"; then
        federation_rtc=true
      fi
    elif [[ $EVENT == pull_request ]]; then
      federation_rtc=true
    fi
    if [[ $EVENT == push && $code == true ]]; then
      n=${#ROTATING[@]}
      size=${SIZE:-1}
      [[ $size =~ ^[0-9]+$ ]] || size=1
      ((size > n)) && size=$n
      picked=()
      for ((i = 0; i < size; i++)); do
        picked+=("${ROTATING[(RUN_NUMBER * size + i) % n]}")
      done
      rotation=$(json "${picked[@]}")
    fi
    ;;
  *)
    if [[ $EVENT == schedule ]] && nightly_done; then
      code=false
    else
      nightly=true
      rotation=$(json "${ROTATING[@]}")
      federation_rtc=true
    fi
    ;;
esac

{
  echo "code=$code"
  echo "nightly=$nightly"
  echo "rotation=$rotation"
  echo "federation_rtc=$federation_rtc"
} >>"${GITHUB_OUTPUT:-/dev/stdout}"
