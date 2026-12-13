#!/usr/bin/env bash
# builder/github-report.sh against a local fake of the GitHub API: the
# commit status and the comment, and that a green build without the pull
# request's own catalog entry says so (already in the kernel, backport
# needed). Needs python3 and curl; local port only.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(cd "$(mktemp -d)" && pwd -P)  # github-report.sh wants a canonical path
FAIL=0
expect() {
  if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1: got '$2', want '$3'"; FAIL=1; fi
}
contains() {
  if grep -qF -- "$3" <<< "$2"; then echo "ok: $1"; else echo "FAIL: $1: '$3' not in: $2"; FAIL=1; fi
}

# Fake API: stores each POST body as <n>.json in $T/posts, prints its port.
mkdir -p "$T/posts"
python3 -I - "$T/posts" > "$T/port" <<'PY' &
import http.server, os, sys
d = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        n = len(os.listdir(d))
        open(os.path.join(d, f"{n:02d}.json"), "wb").write(self.path.encode() + b"\n" + body)
        self.send_response(201); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
PY
SRV=$!
trap 'kill $SRV 2>/dev/null; wait $SRV 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 1 50); do [ -s "$T/port" ] && break; sleep 0.1; done
PORT=$(cat "$T/port")
export GITHUB_REPO=o/r GITHUB_API="http://127.0.0.1:$PORT" GITHUB_TOKEN_FILE="$T/token"
echo t > "$T/token"
SHA=0123456789abcdef0123456789abcdef01234567

out() {  # <dir> <resolved.json>
  mkdir -p "$1"; printf '%s\n' "$2" > "$1/resolved.json"
  printf 'vmlinux:a\nvmlinux:b\n' > "$1/functions.txt"
  echo "gate A passed" > "$1/gate-a.txt"; echo "module=x.ko" > "$1/qemu.ok"
}
field() { python3 -I -c 'import json,sys; t=open(sys.argv[1]).read().split("\n",1); print(t[0] if sys.argv[2]=="path" else json.loads(t[1])[sys.argv[2]])' "$@"; }
run() { rm -f "$T"/posts/*; "$HERE/github-report.sh" 7 "$SHA" 7.0.14-33-pve "$@" 2>/dev/null; }

# 1. The entry is built: plain "passed", no note.
out "$T/o1" '{"fixes":[{"id":"CVE-2026-1"}],"skipped":[],"not_covered":[]}'
PR_ENTRIES="CVE-2026-1" run passed "$T/o1"
expect "status built" "$(field "$T/posts/00.json" description)" "passed: 2 functions, Gate A and QEMU ok"
expect "status path" "$(field "$T/posts/00.json" path)" "/repos/o/r/statuses/$SHA"
expect "comment path" "$(field "$T/posts/01.json" path)" "/repos/o/r/issues/7/comments"
B=$(field "$T/posts/01.json" body)
if grep -q 'Not in this build' <<< "$B"; then echo "FAIL: note although built"; FAIL=1; else echo "ok: no note when built"; fi

# 2. Green, but the entry is already in the kernel.
out "$T/o2" '{"fixes":[{"id":"CVE-2026-9"}],"skipped":[["CVE-2026-1","patch applies in reverse: already contained in this kernel"]]}'
PR_ENTRIES="CVE-2026-1" run passed "$T/o2"
expect "status contained" "$(field "$T/posts/00.json" description)" "CVE-2026-1 not built: patch applies in reverse: already contained in this kernel"
expect "status still success" "$(field "$T/posts/00.json" state)" "success"
contains "comment names it" "$(field "$T/posts/01.json" body)" '- `CVE-2026-1`: `patch applies in reverse: already contained in this kernel`'

# 3. Nothing to build; backport needed: a comment, reason as inline code.
out "$T/o3" '{"fixes":[],"not_covered":[{"id":"CVE-2026-1","reason":"backport needed `x`\n@someone"}]}'
PR_ENTRIES="CVE-2026-1" run none "$T/o3"
expect "status backport" "$(field "$T/posts/00.json" description)" "CVE-2026-1 not built: not covered: backport needed \`x\` @someone"
contains "none comment" "$(field "$T/posts/01.json" body)" '- `CVE-2026-1`: `not covered: backport needed  x  @someone`'

# 4. No entries given (older pipeline): unchanged behaviour, no comment for none.
PR_ENTRIES="" run none "$T/o3"
expect "status none" "$(field "$T/posts/00.json" description)" "nothing in the catalog applies to this kernel"
expect "no comment for none" "$(ls "$T/posts" | wc -l | tr -d ' ')" "1"

# 5. Invalid resolved.json from the build container: ignored.
out "$T/o5" '[1,2'
PR_ENTRIES="CVE-2026-1" run passed "$T/o5"
expect "broken resolved.json" "$(field "$T/posts/00.json" description)" "passed: 2 functions, Gate A and QEMU ok"

exit $FAIL
