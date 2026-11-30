#!/usr/bin/env bash
# builder/reverse-check.py on a tiny git tree with cached patches: a fix
# that is in the tree (applies only in reverse) is reported as contained;
# a fix that is missing (applies forwards), one whose context differs
# (applies neither way) and one without a patch are not. Needs git and
# python3; temporary directories only, no network (--no-fetch).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
FAIL=0
expect() {
  if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1: got '$2', want '$3'"; FAIL=1; fi
}
G=(git -c user.name=t -c user.email=t@t)
IN=1111111111111111111111111111111111111111
OUT=2222222222222222222222222222222222222222
OTHER=3333333333333333333333333333333333333333
NONE=4444444444444444444444444444444444444444

# Upstream: three fixes on a common base, one patch each.
mkdir up && cd up && git init -q .
printf 'a\nb\nc\nd\ne\nf\ng\nh\ni\n' > in.c; cp in.c out.c; cp in.c other.c
"${G[@]}" add -A && "${G[@]}" commit -qm base
for f in in out other; do
  sed -i.bak 's/^e$/e fixed/' "$f.c" && rm -f "$f.c.bak"
  "${G[@]}" commit -qam "fix $f" && git format-patch -q -1 --stdout > "../$f.patch"
done
cd "$T" || exit 1
mkdir cache
cp in.patch "cache/$IN.patch"; cp out.patch "cache/$OUT.patch"; cp other.patch "cache/$OTHER.patch"

# The kernel tree: has the "in" fix, not the "out" fix, and a different
# context around the "other" fix.
mkdir tree && cd tree && git init -q .
printf 'a\nb\nc\nd\ne fixed\nf\ng\nh\ni\n' > in.c
printf 'a\nb\nc\nd\ne\nf\ng\nh\ni\n' > out.c
printf 'a\nB\nC\nD\ne\nF\nG\nH\ni\n' > other.c
"${G[@]}" add -A && "${G[@]}" commit -qm tree
cd "$T" || exit 1

cat > scan.json <<EOF
[
  {"id": "CVE-0000-0001", "mainline_fix": ["$IN"]},
  {"id": "CVE-0000-0002", "mainline_fix": ["$OUT"]},
  {"id": "CVE-0000-0003", "mainline_fix": ["$OTHER"]},
  {"id": "CVE-0000-0004", "mainline_fix": ["$NONE"]},
  {"id": "CVE-0000-0005", "mainline_fix": ["$IN", "$OUT"]}
]
EOF
out=$(python3 -I "$HERE/../reverse-check.py" --scan scan.json --tree tree --cache cache --no-fetch 2> err | tr '\0\n' '| ')
expect "only the fix in the tree is contained" "$out" "|$IN "
expect "summary names the CVE with all fixes in the tree" "$(cat err)" \
  "reverse check: 1 of 4 fix commits already in the tree (1 without a patch): CVE-0000-0001"
expect "the tree is left unchanged" "$(git -C tree status --porcelain)" ""

exit $FAIL
