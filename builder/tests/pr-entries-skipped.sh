#!/usr/bin/env bash
# builder/pr-entries-skipped.py: a pull request test build is skipped only
# when the kernel leaves out every entry the pull request changes. Needs
# python3; temporary files only.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAIL=0
check() {  # <name> <want: skip|build> <resolved.json> <entries>
  printf '%s\n' "$3" > "$T/r.json"
  if python3 -I "$HERE/pr-entries-skipped.py" "$T/r.json" "$4"; then got=skip; else got=build; fi
  if [ "$got" = "$2" ]; then echo "ok: $1"; else echo "FAIL: $1: got $got, want $2"; FAIL=1; fi
}
R='{"fixes":[{"id":"CVE-2026-9"}],"skipped":[["CVE-2026-1","patch applies in reverse: already contained in this kernel"]],"not_covered":[{"id":"CVE-2026-2","reason":"patch does not apply: backport needed"}]}'
check "already contained" skip "$R" "CVE-2026-1"
check "backport needed" skip "$R" "CVE-2026-2"
check "both left out" skip "$R" "CVE-2026-1 CVE-2026-2"
check "built" build "$R" "CVE-2026-9"
check "one built, one left out" build "$R" "CVE-2026-1 CVE-2026-9"
check "entry not listed (removed)" build "$R" "CVE-2026-7"
check "no entries" build "$R" ""
check "broken json" build '[1,' "CVE-2026-1"
check "not an object" build '[1]' "CVE-2026-1"
exit $FAIL
