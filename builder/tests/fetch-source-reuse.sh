#!/usr/bin/env bash
# builder/fetch-source.sh reusing a prepared tree: a clean tree is kept, a
# tree left dirty by a killed build is reset to its commit (untracked build
# output stays), and a tree on the wrong commit is refused. Covers the 7.3
# path (one commit on the locked tag) and the 7.0 path (.hvpatch-base with
# two commits on top). Needs git; temporary directories only, no network.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAIL=0
expect() {
  if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1: got '$2', want '$3'"; FAIL=1; fi
}
# fetch-source.sh requires quilt and patch even when it reuses a tree.
mkdir -p "$T/bin"
for c in quilt patch; do
  command -v "$c" >/dev/null || { printf '#!/bin/sh\nexit 1\n' > "$T/bin/$c"; chmod +x "$T/bin/$c"; }
done
export PATH="$T/bin:$PATH"
G=(git -c user.name=t -c user.email=t@t)

# tree <dir> <commits on top of the base>: prints the base commit.
tree() {
  mkdir -p "$1" && git -C "$1" init -q .
  echo base > "$1/Makefile"; "${G[@]}" -C "$1" add -A; "${G[@]}" -C "$1" commit -qm base
  git -C "$1" rev-parse HEAD > "$T/base"
  for i in $(seq "$2"); do
    echo "ours $i" >> "$1/Makefile"; "${G[@]}" -C "$1" commit -qam "ours $i"
  done
  cat "$T/base"
}
run() { KERNELS_LOCK="$T/lock" bash "$HERE/fetch-source.sh" "$1" "$2" 2> "$T/log"; echo $?; }

# 7.3: the locked commit is the tag, our commit (debian/patches) on top.
K=7.3.5-1-pve; O=$T/7.3/src
B=$(tree "$O" 1)
printf '%s %s\n' "$K" "$B" > "$T/lock"
printf 'proxmox/7.3.5-1' > "$O/.hvpatch-tag"
HEAD0=$(git -C "$O" rev-parse HEAD)
expect "7.3 clean tree reused" "$(run $K "$O")" 0
grep -q "already prepared" "$T/log"; expect "7.3 clean tree logged as prepared" $? 0

echo "klp patch applied" >> "$O/Makefile"
mkdir -p "$O/klp-tmp/orig"; echo obj > "$O/klp-tmp/orig/a.o"; echo x > "$O/new.c"; git -C "$O" add new.c
expect "7.3 dirty tree reused" "$(run $K "$O")" 0
grep -q "resetting tracked files" "$T/log"; expect "7.3 dirty tree reset logged" $? 0
expect "7.3 tracked file restored" "$(tail -n1 "$O/Makefile")" "ours 1"
expect "7.3 staged change dropped" "$(git -C "$O" status --porcelain --untracked-files=no)" ""
expect "7.3 commit unchanged" "$(git -C "$O" rev-parse HEAD)" "$HEAD0"
expect "7.3 klp-tmp kept" "$(cat "$O/klp-tmp/orig/a.o")" obj

echo "other" >> "$O/Makefile"; "${G[@]}" -C "$O" commit -qam "not ours"
echo dirty >> "$O/Makefile"
expect "7.3 tree on another commit refused" "$(run $K "$O")" 1
grep -q "not based on the locked commit" "$T/log"; expect "7.3 refusal names the commit" $? 0
expect "7.3 refused tree left as it was" "$(tail -n1 "$O/Makefile")" dirty

# 7.0: .hvpatch-base names the Ubuntu commit and two commits of ours on top;
# the lock names a pve-kernel commit (any value; it is only compared to the tag).
K=7.0.14-30-pve; O=$T/7.0/src
B=$(tree "$O" 2)
printf '%s %s\n' "$K" 1111111111111111111111111111111111111111 > "$T/lock"
printf 'pve-kernel@1111111111111111111111111111111111111111 v2' > "$O/.hvpatch-tag"
printf '%s 2\n' "$B" > "$O/.hvpatch-base"
echo "setlocalversion edited" >> "$O/Makefile"
expect "7.0 dirty tree reused" "$(run $K "$O")" 0
expect "7.0 tracked file restored" "$(tail -n1 "$O/Makefile")" "ours 2"
printf '%s 1\n' "$B" > "$O/.hvpatch-base"
expect "7.0 wrong depth refused" "$(run $K "$O")" 1

exit $FAIL
