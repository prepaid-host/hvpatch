#!/usr/bin/env bash
# Every inline Python program in builder/*.sh (python3 [-I] -c '...', and
# python3 ... <<'PY' here-documents) must compile: the shell scripts run them only in the pipeline, where a syntax
# error ends the build. Needs python3; no network.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
python3 -I - "$HERE"/*.sh <<'PY'
import re, sys
pats = [re.compile(r"python3(?:\s+-[A-Za-z]+)*\s+-c\s+'([^']*)'"),
        re.compile(r"python3[^\n]*<<'(\w+)'[^\n]*\n(.*?)\n\1\n", re.S)]
fail = n = 0
for path in sys.argv[1:]:
    text = open(path, encoding="utf-8").read()
    for m in (m for p in pats for m in p.finditer(text)):
        n += 1
        line = text.count("\n", 0, m.start()) + 1
        try:
            compile(m.group(m.lastindex), f"{path}:{line}", "exec")
        except SyntaxError as e:
            print(f"FAIL: {path}:{line}: {e}")
            fail = 1
print(f"{n} inline Python programs checked")
if n == 0:
    print("FAIL: no inline Python programs found (pattern broken?)")
    fail = 1
sys.exit(fail)
PY
