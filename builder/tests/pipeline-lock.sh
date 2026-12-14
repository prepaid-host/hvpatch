#!/usr/bin/env bash
# builder/pipeline.sh prepare: when the run lock is taken over. A lock held by
# an earlier pod of the same CronJob is taken over at once (Forbid: that job
# has ended); any other young lock is respected. Temporary files only; the
# clone after the lock decision fails on purpose (GIT_URL does not exist).
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAIL=0
check() {  # <name> <want: wait|take> <me> <owner> <age in minutes>
  rm -rf "$T/w" "$T/t" "$T/l"; mkdir -p "$T/w" "$T/t" "$T/l/run"
  echo "$4 $(( $(date +%s) - $5 * 60 ))" > "$T/l/run/owner"
  out=$(WORK="$T/w" TRUST="$T/t" LOCK_DIR="$T/l" POD_NAME="$3" GIT_URL="$T/missing" \
    bash "$HERE/pipeline.sh" prepare 2>&1)
  case "$out" in
    *"is active; nothing to do"*) got="wait" ;;
    *"taking over"*) got="take" ;;
    *) got="unexpected: $out" ;;
  esac
  if [ "$got" = "$2" ]; then echo "ok: $1"; else echo "FAIL: $1: got $got, want $2"; FAIL=1; fi
}
check "earlier run of the same CronJob" take hvpatch-pr-build-29954022-kjtw7 hvpatch-pr-build-29953482-abcde 30
check "same CronJob, a minute old" take hvpatch-build-29954022-kjtw7 hvpatch-build-29953482-abcde 1
check "other CronJob" wait hvpatch-pr-build-29954022-kjtw7 hvpatch-build-29953482-abcde 30
check "other CronJob, shorter name" wait hvpatch-build-29954022-kjtw7 hvpatch-pr-build-29953482-abcde 30
check "job started by hand holds it" wait hvpatch-pr-build-29954022-kjtw7 manual-run-x7k2p 30
check "started by hand, cron pod holds it" wait manual-run-x7k2p hvpatch-pr-build-29953482-abcde 30
check "same pod name" wait hvpatch-pr-build-29954022-kjtw7 hvpatch-pr-build-29954022-kjtw7 30
check "not a pod name" wait somehost hvpatch-pr-build-29953482-abcde 30
check "stale by age" take manual-run-x7k2p other-holder 421
check "young lock, unknown owner" wait somehost other-holder 5
exit $FAIL
