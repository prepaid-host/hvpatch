#!/usr/bin/env bash
# builder/sign-module.sh runs Gate A again with the catalog comparison
# (--resolved), and the manifest step compares too, except in a pull
# request test build (HVPATCH_TEST_BUILD=1) where build.sh found draft
# functions (functions-discovered). Stub tools record the calls.
# Temporary files only.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAIL=0
mkdir -p "$T/bin" "$T/w/out" "$T/w/shipped/modules"
cat > "$T/bin/hvpatch-tool" <<'S'
#!/bin/sh
case "$1" in
  module-name) echo klp_hvp_7_0_14_32_p3 ;;
  gate-a) shift; echo "$*" > "$GATE_ARGS" ;;
  manifest) shift; echo "$*" > "$GATE_ARGS.manifest" ;;
esac
S
printf '#!/bin/sh\nexit 0\n' > "$T/bin/kernel-sign-file"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/openssl"
chmod +x "$T/bin/"*
echo ko > "$T/w/out/klp_hvp_7_0_14_32_p3.ko"
echo '{}' > "$T/w/out/resolved.json"; echo vmlinux:f > "$T/w/out/functions.txt"
printf '%040d\n' 0 > "$T/w/out/catalog-commit"; printf '%040d\n' 1 > "$T/w/shipped/build-id"
touch "$T/w/shipped/System.map" "$T/w/shipped/Module.symvers"
export PATH="$T/bin:$PATH" GATE_ARGS="$T/args" MODULE_KEY=k MODULE_CERT=c BUILDER_IMAGE=img
compares() {  # <name> <want yes|no>
  rm -f "$T/args" "$T/args.manifest"
  "$HERE/sign-module.sh" 7.0.14-32-pve 3 "$T/w" >"$T/log" 2>&1
  if [ ! -f "$T/args" ]; then echo "FAIL: $1: Gate A not run: $(tail -2 "$T/log")"; FAIL=1; return; fi
  if grep -q -- '--resolved' "$T/args"; then got=yes; else got=no; fi
  if [ "$got" = "$2" ]; then echo "ok: $1"; else echo "FAIL: $1: compares=$got, want $2"; FAIL=1; fi
  if [ ! -f "$T/args.manifest" ]; then echo "FAIL: $1: manifest not reached: $(tail -2 "$T/log")"; FAIL=1; return; fi
  if grep -q -- '--no-function-check' "$T/args.manifest"; then got=no; else got=yes; fi
  if [ "$got" = "$2" ]; then echo "ok: $1 (manifest)"; else echo "FAIL: $1: manifest compares=$got, want $2"; FAIL=1; fi
}
compares "main build compares" yes
touch "$T/w/out/functions-discovered"
compares "main build compares even with functions-discovered" yes
HVPATCH_TEST_BUILD=1 compares "test build with draft functions: no comparison" no
rm "$T/w/out/functions-discovered"
HVPATCH_TEST_BUILD=1 compares "test build without drafts compares" yes
ln -s /etc/passwd "$T/w/out/functions-discovered"
HVPATCH_TEST_BUILD=1 compares "symlinked functions-discovered: compares" yes
exit $FAIL
