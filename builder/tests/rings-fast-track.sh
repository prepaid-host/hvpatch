#!/usr/bin/env bash
# Scenarios for the fast track in builder/rings.sh: a level whose fixes
# already run in stable on another kernel of the same series goes to stable
# after PROMOTE_FAST_HOURS in canary; anything else waits as before. Needs
# hvpatch-tool on PATH, python3 and GNU date; temporary directories only, no
# network. Exits non-zero if a check fails.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
RINGS=$HERE/../rings.sh
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
hvpatch-tool keygen --secret k.sec --public k.pub >/dev/null || exit 1
export MANIFEST_KEY=$T/k.sec
NOW=$(date -u +%s)
FAIL=0

# level <repo> <kver> <ring> <level> <fixes-json>: a signed manifest and its module
level() {
  local repo=$1 kver=$2 ring=$3 lvl=$4 fixes=$5 name sha
  name=$(hvpatch-tool module-name --kernel "$kver" --level "$lvl") || exit 1
  mkdir -p "$repo/v1/$kver/$ring"
  echo "$kver $lvl" > "$repo/v1/$kver/$name.ko"
  sha=$(sha256sum "$repo/v1/$kver/$name.ko" | cut -d' ' -f1)
  python3 -I - "$repo/v1/$kver/$ring/manifest.json" "$kver" "$ring" "$lvl" "$name" "$sha" "$fixes" <<'EOF'
import json, sys, datetime
out, kver, ring, lvl, name, sha, fixes = sys.argv[1:]
now = datetime.datetime.now(datetime.timezone.utc)
json.dump({
    "format": 1, "kernel": kver, "kernel_build_id": "ab" * 20, "level": int(lvl), "ring": ring,
    "module": name + ".ko", "module_name": name, "sha256": sha,
    "built": (now - datetime.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "expires": (now + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "fixes": json.loads(fixes), "not_covered": [],
}, open(out, "w"))
EOF
  hvpatch-tool sign --key k.sec "$repo/v1/$kver/$ring/manifest.json" >/dev/null || exit 1
}
AB='[{"id":"CVE-2026-1","functions":["vmlinux:f1"]},{"id":"CVE-2026-2","functions":["vmlinux:f2","esp4:g"]}]'
A='[{"id":"CVE-2026-1","functions":["vmlinux:f1"]}]'
ABC='[{"id":"CVE-2026-1","functions":["vmlinux:f1"]},{"id":"CVE-2026-2","functions":["vmlinux:f2","esp4:g"]},{"id":"CVE-2026-3","functions":["vmlinux:f3"]}]'
A_OTHER='[{"id":"CVE-2026-1","functions":["vmlinux:f1.isra.0"]}]'

# setup <name> <new-fixes> <hours-in-canary> [reference-kernel]: a fresh
# repository with the reference level in stable and the new level in canary
setup() {
  REPO=$T/$1/repo; STATE=$T/$1/state
  mkdir -p "$STATE"
  level "$REPO" "${4:-7.0.14-31-pve}" stable 4 "$AB"
  echo "4 $(( NOW - 20 * 86400 ))" > "$STATE/${4:-7.0.14-31-pve}.stable"
  level "$REPO" 7.0.14-32-pve canary 1 "$2"
  echo "1 $(( NOW - $3 * 3600 ))" > "$STATE/7.0.14-32-pve.canary"
}
run() { bash "$RINGS" "$REPO" k.pub "$STATE" "${1:-}" > "$T/out" 2>&1; RC=$?; }
lvl() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["level"])' "$REPO/v1/7.0.14-32-pve/$1/manifest.json" 2>/dev/null || echo 0; }
expect() { # expect <what> <got> <want>
  [ "$2" = "$3" ] || { echo "FAIL: $1: got '$2', want '$3'; last rings.sh output:"; sed 's/^/  | /' "$T/out"; FAIL=1; }
}

setup same "$AB" 25; run
expect "same fixes after 25 h: exit code" "$RC" 0
expect "same fixes after 25 h: early" "$(lvl early)" 1
expect "same fixes after 25 h: stable" "$(lvl stable)" 1
grep -q "fast track: 7.0.14-32-pve level 1 to stable (its fixes run in stable on 7.0.14-31-pve)" "$T/out" \
  || { echo "FAIL: fast track not logged"; sed 's/^/  | /' "$T/out"; FAIL=1; }
hvpatch-tool verify --pubkey k.pub "$REPO/v1/7.0.14-32-pve/stable/manifest.json" >/dev/null \
  || { echo "FAIL: promoted stable manifest does not verify"; FAIL=1; }

setup subset "$A" 25; run
expect "subset of the fixes: stable" "$(lvl stable)" 1

setup young "$AB" 2; run
expect "same fixes after 2 h: early" "$(lvl early)" 0

setup new-fix "$ABC" 25; run
expect "a fix not in stable: early" "$(lvl early)" 0

setup other-functions "$A_OTHER" 25; run
expect "other patched functions: early" "$(lvl early)" 0

setup other-series "$AB" 25 7.3.5-1-pve; run
expect "reference from another series: early" "$(lvl early)" 0

setup off "$AB" 25; PROMOTE_FAST_HOURS=0 run
expect "fast track off: early" "$(lvl early)" 0

setup held "$AB" 25; echo "7.0.14-32-pve 1 waiting for a test" > "$T/held/holds"; run "$T/held/holds"
expect "held level: early" "$(lvl early)" 0

# A reference that is revoked does not count.
setup revoked "$AB" 25
ref=$(sha256sum "$REPO"/v1/7.0.14-31-pve/*.ko | cut -d' ' -f1)
printf '{"format":1,"sequence":1,"issued":"%s","revoked":[{"sha256":"%s","kernel":"7.0.14-31-pve","level":4,"reason":"t","revoked":"%s"}]}' \
  "$(date -u +%FT%TZ)" "$ref" "$(date -u +%FT%TZ)" > "$REPO/v1/revoked.json"
hvpatch-tool sign --key k.sec "$REPO/v1/revoked.json" >/dev/null || exit 1
run
expect "revoked reference: early" "$(lvl early)" 0

# A reference whose signature does not verify does not count either.
setup forged "$AB" 25
echo '{}' > "$REPO/v1/7.0.14-31-pve/stable/manifest.json"
run
expect "forged reference: early" "$(lvl early)" 0

# Without the fast track the old rule still applies: 3 days in canary.
setup slow "$ABC" 80; run
expect "new fix after 80 h: early" "$(lvl early)" 1
expect "new fix after 80 h: stable" "$(lvl stable)" 0

[ "$FAIL" = 0 ] && echo "rings-fast-track: ok"
exit "$FAIL"
