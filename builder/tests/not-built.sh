#!/usr/bin/env bash
# builder/not-built.py on a tiny fake kernel tree: a .c file counts as
# compiled when a kbuild .o.cmd file names it (source or dependency, also
# through "dir/../"), klp-tmp is skipped, and untracked files are never
# listed. Needs git and python3; temporary directories only, no network.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
FAIL=0
expect() {
  if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1: got '$2', want '$3'"; FAIL=1; fi
}

mkdir -p tree/kernel/sched tree/drivers/gpu/amd/amdgpu tree/drivers/gpu/amd/display \
  tree/arch/arm64/kvm tree/klp-tmp/arch/arm64/kvm
cd tree || exit 1
git init -q .
touch kernel/sched/build_policy.c kernel/sched/ext.c drivers/gpu/amd/amdgpu/amdgpu_drv.c \
  drivers/gpu/amd/display/dc.c arch/arm64/kvm/mmu.c
git add -A && git -c user.name=t -c user.email=t@t commit -qm t
touch untracked.c
# build_policy.c includes ext.c; amdgpu builds display/ through amdgpu/../.
cat > kernel/sched/.build_policy.o.cmd <<'EOF'
savedcmd_kernel/sched/build_policy.o := gcc -c -o kernel/sched/build_policy.o kernel/sched/build_policy.c
source_kernel/sched/build_policy.o := kernel/sched/build_policy.c
deps_kernel/sched/build_policy.o := \
  include/linux/sched.h \
  kernel/sched/ext.c \
EOF
cat > drivers/gpu/amd/amdgpu/.amdgpu_drv.o.cmd <<'EOF'
source_drivers/gpu/amd/amdgpu/amdgpu_drv.o := drivers/gpu/amd/amdgpu/amdgpu_drv.c
EOF
cat > drivers/gpu/amd/display/.dc.o.cmd <<'EOF'
source_drivers/gpu/amd/amdgpu/../display/dc.o := drivers/gpu/amd/amdgpu/../display/dc.c
EOF
# A copy in klp-tmp does not make arch/arm64/kvm/mmu.c compiled.
cat > klp-tmp/arch/arm64/kvm/.mmu.o.cmd <<'EOF'
source_arch/arm64/kvm/mmu.o := arch/arm64/kvm/mmu.c
EOF
cd "$T" || exit 1

out=$(python3 -I "$HERE/../not-built.py" tree | tr '\n' ' ')
expect "only the uncompiled tracked file is listed" "$out" "arch/arm64/kvm/mmu.c "

mkdir -p empty && git -C empty init -q
python3 -I "$HERE/../not-built.py" empty >/dev/null 2>&1; RC=$?
expect "a tree without command files is an error" "$RC" 1

exit $FAIL
