#!/usr/bin/env bash
# Ring maintenance for a repository that runs unattended (docs/pipeline.md):
#
#   - promote canary -> early once a level has been in canary for
#     PROMOTE_EARLY_DAYS (default 3), and early -> stable once it has been
#     in early for PROMOTE_STABLE_DAYS (default 7); a level moves at most
#     one ring per run
#   - fast track: a level whose fixes all run in stable already, with the
#     same patched functions, on another kernel of the same series (7.0,
#     7.3) goes from canary to early and on to stable in one run once it
#     has been in canary for PROMOTE_FAST_HOURS (default 24; 0 turns the
#     fast track off). This is the case when Proxmox ships a new kernel
#     and the pipeline rebuilds the same fixes for it: the fixes were
#     already tested in the rings, only the build is new, and the build is
#     checked by Gate A and the QEMU test like every other one. The
#     reference must verify, be served in stable and not be revoked; a held
#     level waits as usual
#   - renew every ring manifest that expires within RENEW_DAYS (default 10):
#     same level and build time, a new expiry VALID_DAYS (default 30) from
#     now. Without this, a kernel that gets no new level stops being
#     installable when its manifest expires.
#
# The repository may come from a host this script does not trust (it is
# synced from the web server). So:
#   - every manifest must verify with the public key and name the kernel and
#     ring it is served as; expired manifests are never renewed
#   - STATE (a directory only this pipeline writes) records per kernel and
#     ring the highest level seen and since when. A ring that serves a lower
#     level than recorded is a rollback and is left alone, and the time a
#     level spent in a ring is counted from STATE, not from file names
#   - v1/revoked.json must verify too, and its sequence must not go back or
#     the file vanish; otherwise nothing is promoted or renewed
#
# The set of revoked modules never shrinks here. The list this script
# publishes is the union of the mirror's list, every entry of every verified
# list it has seen before (STATE/revoked.known.json) and the optional
# trusted copy (rings/revoked.json in the reviewed checkout, same format,
# unsigned). So a mirror that serves an older signed list cannot un-revoke a
# module: the missing entries are published again, and rings.sh exits 1
# (a list that lost an entry is a rollback signal). The mirror can only add
# revocations.
#
# A revoke.sh run against the mirror is NOT safe on its own: if a publish
# of the pipeline is running at the same time, its push (rsync --delete)
# can overwrite the list, and the entry reaches neither the mirror nor
# revoked.known.json. A revocation is safe once it is in rings/revoked.json
# in the checkout (committed). To remove a wrongly revoked entry, see
# docs/self-hosting.md section 7 (the pipeline never removes an entry itself).
#
# Renewal also covers v1/revoked.json (if there is one): it is re-issued
# (union of the entries, sequence + 1, new issued time) once it is
# REVOCATIONS_REISSUE_DAYS (default 3) old, or at once if the mirror's list
# lacks a revoked module known from elsewhere (an entry from STATE also sets
# the exit code to 1; one only from the trusted copy does not). Agents
# refuse to load anything new when the list they have is older than
# revocation_max_age_days (default 14). Runs with PROMOTE=0 too.
#
# Nothing is promoted that is revoked or held. The holds file lists
# "<kernel|*> <level|*> <reason>" per line (# starts a comment); "* * <reason>"
# stops all promotions. Revoked levels are not renewed either.
#
# usage: rings.sh <repo-root> <manifest-pubkey> <state-dir> [holds-file]
#                 [trusted-revocations]
#
# An empty holds-file or trusted-revocations argument means none; a
# non-empty one must exist.
#
# MANIFEST_KEY (hvpatch-tool key) or MINISIGN_KEY (minisign) signs.
# PROMOTE=0 only renews. Exits 1 if anything looked wrong or could not be
# changed (after doing everything else that is safe).
source "$(dirname "$0")/lib.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${1:?usage: rings.sh <repo-root> <manifest-pubkey> <state-dir> [holds-file] [trusted-revocations]}
PUB=${2:?pubkey}; STATE=${3:?state dir}; HOLDS=${4:-}; TRUSTED=${5:-}
require hvpatch-tool python3 date
EARLY_DAYS=${PROMOTE_EARLY_DAYS:-3}; STABLE_DAYS=${PROMOTE_STABLE_DAYS:-7}
FAST_HOURS=${PROMOTE_FAST_HOURS:-24}
RENEW_DAYS=${RENEW_DAYS:-10}; VALID_DAYS=${VALID_DAYS:-30}
REISSUE_DAYS=${REVOCATIONS_REISSUE_DAYS:-3}
for n in "$EARLY_DAYS" "$STABLE_DAYS" "$FAST_HOURS" "$RENEW_DAYS" "$VALID_DAYS" "$REISSUE_DAYS"; do
  [[ "$n" =~ ^[0-9]{1,3}$ ]] || die "day and hour counts must be small integers"
done
[ -z "$HOLDS" ] || [ -f "$HOLDS" ] || die "holds file $HOLDS not found"
[ -z "$TRUSTED" ] || [ -f "$TRUSTED" ] || die "trusted revocations file $TRUSTED not found"
mkdir -p "$STATE"
NOW=$(date -u +%s)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
BAD=0

field() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

# Recorded "<level> <since>" for a kernel and ring ("0 0" if none).
recorded() {
  local f="$STATE/$1.$2" l s
  if read -r l s 2>/dev/null < "$f" && [[ "$l" =~ ^[0-9]{1,6}$ ]] && [[ "$s" =~ ^[0-9]{1,12}$ ]]; then
    echo "$l $s"
  else
    echo "0 0"
  fi
}
record() { echo "$3 $4" > "$STATE/$1.$2.tmp" && mv "$STATE/$1.$2.tmp" "$STATE/$1.$2"; }

# merge_known <file>: add to the list in <file> everything in KNOWN (every
# verified list seen so far), then the trusted copy, and store the union as
# the new KNOWN before anything is published, so a failed push loses
# nothing. Sets ADDED_KNOWN (entries the list lacked that KNOWN had: the
# mirror dropped something it served, a rollback signal) and ADDED_TRUSTED
# (further entries from the trusted copy). KNOWN is local and unsigned and
# never shrinks.
KNOWN=$STATE/revoked.known.json
# Also called with each list after it was published, so that KNOWN holds the
# highest sequence ever published: a mirror that goes back then gets a list
# above it, not a second, different list with the same sequence.
store_known() { cp "$1" "$KNOWN.tmp" && mv "$KNOWN.tmp" "$KNOWN" || die "cannot store $KNOWN"; }
merge_known() {
  ADDED_KNOWN=0; ADDED_TRUSTED=0
  if [ -f "$KNOWN" ]; then
    ADDED_KNOWN=$(hvpatch-tool merge-revocations --list "$1" --from "$KNOWN") \
      || die "merging revocation lists failed; not promoting or renewing anything"
    [[ "$ADDED_KNOWN" =~ ^[0-9]{1,9}$ ]] || die "merging revocation lists: bad count"
  fi
  if [ -n "$TRUSTED" ]; then
    ADDED_TRUSTED=$(hvpatch-tool merge-revocations --list "$1" --from "$TRUSTED") \
      || die "merging revocation lists failed; not promoting or renewing anything"
    [[ "$ADDED_TRUSTED" =~ ^[0-9]{1,9}$ ]] || die "merging revocation lists: bad count"
  fi
  store_known "$1"
}

# Revocations: verified, sequence never lower than recorded.
SEQ_FILE=$STATE/revoked.sequence
SEQ_SEEN=$(cat "$SEQ_FILE" 2>/dev/null || echo 0)
[[ "$SEQ_SEEN" =~ ^[0-9]{1,12}$ ]] || SEQ_SEEN=0
LIST=$REPO/v1/revoked.json
if [ -f "$LIST" ]; then
  hvpatch-tool verify --pubkey "$PUB" "$LIST" >/dev/null || die "v1/revoked.json does not verify; not promoting or renewing anything"
  SEQ=$(field "$LIST" sequence)
  [[ "$SEQ" =~ ^[0-9]{1,12}$ ]] || die "v1/revoked.json: bad sequence"
  [ "$SEQ" -ge "$SEQ_SEEN" ] || die "v1/revoked.json went back from sequence $SEQ_SEEN to $SEQ; not promoting or renewing anything"
  echo "$SEQ" > "$SEQ_FILE"
  # Agents refuse new loads when the list is older than their
  # revocation_max_age_days (default 14), so it is re-issued before that.
  ISSUED=$(date -u -d "$(field "$LIST" issued)" +%s) || die "v1/revoked.json: bad issued"
  cp "$LIST" "$TMP/revoked.json"
  merge_known "$TMP/revoked.json"
  if [ "$ADDED_KNOWN" -gt 0 ]; then
    # Publishing the union is the protection; the exit code flags the rollback.
    log "v1/revoked.json lacks $ADDED_KNOWN revoked module(s) known from earlier lists; publishing them again"
    BAD=1
  fi
  [ "$ADDED_TRUSTED" -eq 0 ] || log "publishing $ADDED_TRUSTED revocation(s) from rings/revoked.json"
  if [ $(( ADDED_KNOWN + ADDED_TRUSTED )) -gt 0 ] || [ $(( NOW - ISSUED )) -ge $(( REISSUE_DAYS * 86400 )) ]; then
    if hvpatch-tool reissue-revocations --list "$TMP/revoked.json" >/dev/null \
      && publish_revocations "$TMP/revoked.json" "$LIST" \
      && store_known "$TMP/revoked.json"; then
      # Not recorded in SEQ_FILE: only what the mirror serves counts, or a
      # failed push leaves later runs dying on "went back".
      log "re-issued v1/revoked.json (sequence $REVOCATIONS_SEQUENCE)"
    else
      log "re-issuing v1/revoked.json failed; agents stop loading when it gets too old"; BAD=1
    fi
  fi
elif [ "$SEQ_SEEN" -gt 0 ]; then
  die "v1/revoked.json is gone (sequence $SEQ_SEEN was published); not promoting or renewing anything"
elif [ -n "$TRUSTED" ]; then
  # Nothing on the mirror yet: publish the reviewed list.
  cp "$TRUSTED" "$TMP/revoked.json"
  merge_known "$TMP/revoked.json"
  if hvpatch-tool reissue-revocations --list "$TMP/revoked.json" >/dev/null \
    && publish_revocations "$TMP/revoked.json" "$LIST" \
    && store_known "$TMP/revoked.json"; then
    log "published v1/revoked.json from the trusted copy (sequence $REVOCATIONS_SEQUENCE)"
  else
    log "publishing v1/revoked.json from the trusted copy failed"; BAD=1
  fi
fi
# revoked <kver> <level> <sha256>: against the union, not the mirror's file
revoked() {
  [ -f "$KNOWN" ] || return 1
  python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
k, l, h = sys.argv[2], int(sys.argv[3]), sys.argv[4]
sys.exit(0 if any(r.get("sha256") == h or (r.get("kernel") == k and r.get("level") == l) for r in d.get("revoked", [])) else 1)
' "$KNOWN" "$1" "$2" "$3"
}

held() {
  [ -n "$HOLDS" ] || return 1
  local k l _
  while read -r k l _ || [ -n "$k" ]; do
    case "$k" in '' | '#'*) continue ;; esac
    if { [ "$k" = '*' ] || [ "$k" = "$1" ]; } && { [ "$l" = '*' ] || [ "$l" = "$2" ]; }; then return 0; fi
  done < "$HOLDS"
  return 1
}

# check <kver> <ring>: verify what the ring serves and update STATE. Sets
# LEVEL (0 if the ring is empty or must be left alone) and SHA.
check() {
  local kver=$1 ring=$2 m rl
  LEVEL=0; SHA=""
  m="$REPO/v1/$kver/$ring/manifest.json"
  [ -f "$m" ] || return 0
  if ! hvpatch-tool verify --pubkey "$PUB" "$m" >/dev/null; then
    log "$kver $ring: the manifest does not verify with $PUB; leaving it alone"; BAD=1; return 0
  fi
  if [ "$(field "$m" kernel)" != "$kver" ] || [ "$(field "$m" ring)" != "$ring" ]; then
    log "$kver $ring: the manifest is for $(field "$m" kernel) ring $(field "$m" ring); leaving it alone"; BAD=1; return 0
  fi
  local level; level=$(field "$m" level)
  read -r rl _ <<< "$(recorded "$kver" "$ring")"
  if [ "$level" -lt "$rl" ]; then
    # Going back is fine after revocations (revoke.sh), to the highest level
    # below that is not revoked: every level above it must be revoked.
    local l
    for (( l = level + 1; l <= rl; l++ )); do
      if ! revoked "$kver" "$l" ""; then
        log "$kver $ring serves level $level, but level $l was published there and is not revoked: rollback? leaving it alone"
        BAD=1; return 0
      fi
    done
    record "$kver" "$ring" "$level" "$NOW"
  elif [ "$level" -gt "$rl" ]; then
    record "$kver" "$ring" "$level" "$NOW"
  fi
  LEVEL=$level; SHA=$(field "$m" sha256)
}

# proven <kver> <manifest>: every fix of <manifest> (id and patched
# functions) is in one level that stable serves for another kernel of the
# same series, verified and not revoked. Sets PROVEN_BY to that kernel.
proven() {
  local kver=$1 m=$2 series other refs=() k
  PROVEN_BY=""
  series=$(cut -d. -f1,2 <<< "$kver")
  for other in "$REPO"/v1/"$series".*/; do
    k=$(basename "$other")
    [[ "$k" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve$ ]] && [ "$k" != "$kver" ] || continue
    check "$k" stable
    [ "$LEVEL" -gt 0 ] || continue
    revoked "$k" "$LEVEL" "$SHA" && continue
    refs+=("$REPO/v1/$k/stable/manifest.json")
  done
  [ "${#refs[@]}" -gt 0 ] || return 1
  PROVEN_BY=$(python3 -I -c '
import json, sys
def fixes(p):
    return {(f["id"], tuple(sorted(f.get("functions") or []))) for f in json.load(open(p)).get("fixes") or []}
want = fixes(sys.argv[1])
for ref in sys.argv[2:]:
    if want <= fixes(ref):
        print(json.load(open(ref))["kernel"])
        break
' "$m" "${refs[@]}") || return 1
  [ -n "$PROVEN_BY" ]
}

# promote <kver> <from> <to> <days>: sets FAST when the fast track was taken
promote() {
  local kver=$1 from=$2 to=$3 days=$4 level sha to_level rl since cl cs wait why=""
  FAST=0
  check "$kver" "$from"; level=$LEVEL; sha=$SHA
  [ "$level" -gt 0 ] || return 0
  check "$kver" "$to"; to_level=$LEVEL
  read -r rl _ <<< "$(recorded "$kver" "$to")"
  [ "$level" -gt "$to_level" ] && [ "$level" -gt "$rl" ] || return 0
  read -r _ since <<< "$(recorded "$kver" "$from")"
  wait=$(( days * 86400 ))
  if [ $(( NOW - since )) -lt "$wait" ] && [ "$FAST_HOURS" -gt 0 ] \
    && proven "$kver" "$REPO/v1/$kver/$from/manifest.json"; then
    # Counted from the level's arrival in canary, so that it does not wait
    # in early again.
    read -r cl cs <<< "$(recorded "$kver" canary)"
    [ "$cl" = "$level" ] && since=$cs
    wait=$(( FAST_HOURS * 3600 )); why=" (its fixes run in stable on $PROVEN_BY)"
  fi
  [ $(( NOW - since )) -ge "$wait" ] || return 0
  if revoked "$kver" "$level" "$sha"; then log "$kver level $level is revoked; not promoting"; return 0; fi
  if held "$kver" "$level"; then log "$kver level $level is held; not promoting to $to"; return 0; fi
  if VALID_DAYS=$VALID_DAYS "$HERE/promote.sh" "$REPO" "$kver" "$to" "$PUB"; then
    record "$kver" "$to" "$level" "$NOW"
    PROMOTED="$PROMOTED $kver/$to"
    [ -z "$why" ] || { log "fast track: $kver level $level to $to$why"; FAST=1; }
  else
    log "promoting $kver level $level to $to failed"; BAD=1
  fi
}

# renew <kver> <ring>
renew() {
  local kver=$1 ring=$2 m expires
  check "$kver" "$ring"
  [ "$LEVEL" -gt 0 ] || return 0
  m="$REPO/v1/$kver/$ring/manifest.json"
  expires=$(date -u -d "$(field "$m" expires)" +%s)
  [ $(( expires - NOW )) -lt $(( RENEW_DAYS * 86400 )) ] || return 0
  if [ "$expires" -le "$NOW" ]; then
    log "$kver $ring: level $LEVEL expired; it is not renewed (publish a fresh level)"; BAD=1; return 0
  fi
  if revoked "$kver" "$LEVEL" "$SHA"; then log "$kver level $LEVEL is revoked; letting its $ring manifest expire"; return 0; fi
  if hvpatch-tool renew --manifest "$m" --valid-days "$VALID_DAYS" --out "$TMP/manifest.json" \
    && publish_ring "$REPO" "$kver" "$ring" "$TMP/manifest.json" "$LEVEL" "kernel:$kver level:$LEVEL ring:$ring renewed"; then
    RENEWED=$(( RENEWED + 1 ))
  else
    log "renewing $kver $ring failed"; BAD=1
  fi
}

PROMOTED=""; RENEWED=0
for base in "$REPO"/v1/*/; do
  kver=$(basename "$base")
  [[ "$kver" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve$ ]] || continue
  if [ "${PROMOTE:-1}" = 1 ]; then
    # Higher ring first: a level moves at most one ring per run, except on
    # the fast track.
    promote "$kver" early stable "$STABLE_DAYS"
    promote "$kver" canary early "$EARLY_DAYS"
    [ "$FAST" = 0 ] || promote "$kver" early stable "$STABLE_DAYS"
  fi
  for ring in canary early stable; do renew "$kver" "$ring"; done
done
log "ring maintenance: promoted:${PROMOTED:- none}; renewed: $RENEWED"
exit "$BAD"
