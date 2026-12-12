#!/usr/bin/env bash
# builder/pr-functions.py: which functions go back into a draft, and only
# into a draft, against a fake GitHub API on localhost. Needs python3; no
# network.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
python3 -I - "$HERE/../pr-functions.py" "$T" <<'EOF'
import base64, importlib.util, io, json, os, sys, threading
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer

spec = importlib.util.spec_from_file_location("prf", sys.argv[1])
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
T = sys.argv[2]
fails = 0


def expect(name, got, want):
    global fails
    if got == want:
        print(f"ok: {name}")
    else:
        print(f"FAIL: {name}: got {got!r}, want {want!r}")
        fails += 1


RESOLVED = json.dumps({"fixes": [
    {"id": "CVE-2026-10001", "functions": ["vmlinux:old_fix"]},
    {"id": "CVE-2026-90009", "functions": []},
]})
expect("own functions: minus those of other fixes",
       d.entry_functions("vmlinux:old_fix\nvmlinux:new_fix\nesp4:g.isra.0\n", RESOLVED, "CVE-2026-90009"),
       ["esp4:g.isra.0", "vmlinux:new_fix"])
expect("malformed line: nothing", d.entry_functions("vmlinux:ok\nrm -rf /\n", RESOLVED, "CVE-2026-90009"), None)
expect("too many: nothing", d.entry_functions("".join(f"vmlinux:f{i}\n" for i in range(100)), RESOLVED, "CVE-2026-90009"), None)

DRAFT = 'id: CVE-2026-90009\nclass: livepatchable\nfunctions: []\nreviewed_by: ["pending-review"]\n'
got = d.merged_meta(DRAFT, ["vmlinux:new_fix"])
expect("draft: list filled", 'functions: ["vmlinux:new_fix"]' in got, True)
expect("draft: marker added", got.startswith(d.MARKER + "\n"), True)
got2 = d.merged_meta(got, ["vmlinux:new_fix.isra.0"])
expect("second kernel: union, nothing removed",
       'functions: ["vmlinux:new_fix", "vmlinux:new_fix.isra.0"]' in got2 and got2.count(d.MARKER) == 1, True)
expect("nothing new: unchanged", d.merged_meta(got2, ["vmlinux:new_fix"]), got2)
expect("reviewed entry: never touched", d.merged_meta(DRAFT.replace("pending-review", "c-sakel"), ["vmlinux:x"]), None)
expect("multi-line list: left alone", d.merged_meta(DRAFT.replace("functions: []", "functions:\n  - a"), ["vmlinux:x"]), None)


class API(BaseHTTPRequestHandler):
    meta = DRAFT
    head = "a" * 40
    files = ["catalog/CVE-2026-90009/meta.yaml", "catalog/CVE-2026-90009/0001-fix.patch"]
    puts = []

    def log_message(self, *a):
        pass

    def reply(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/repos/o/r/pulls/7":
            self.reply({"head": {"sha": API.head, "ref": "cve/CVE-2026-90009", "repo": {"full_name": "o/r"}}})
        elif self.path.startswith("/repos/o/r/pulls/7/files"):
            self.reply([{"filename": f} for f in API.files])
        elif self.path.startswith("/repos/o/r/contents/catalog/CVE-2026-90009/meta.yaml"):
            self.reply({"sha": "blob1", "content": base64.b64encode(API.meta.encode()).decode()})
        else:
            self.reply({}, 404)

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        API.puts.append(body)
        API.meta = base64.b64decode(body["content"]).decode()
        self.reply({"content": {}})


srv = HTTPServer(("127.0.0.1", 0), API)
threading.Thread(target=srv.serve_forever, daemon=True).start()
out = os.path.join(T, "out")
os.makedirs(out)
open(os.path.join(out, "functions.txt"), "w").write("vmlinux:old_fix\nvmlinux:new_fix\n")
open(os.path.join(out, "resolved.json"), "w").write(RESOLVED)
open(os.path.join(out, "functions-discovered"), "w").write("CVE-2026-90009\n")
open(os.path.join(T, "token"), "w").write("x\n")


def run(sha="a" * 40):
    sys.argv = ["pr-functions.py", "--out", out, "--pr", "7", "--sha", sha, "--kernel", "7.3.7-1-pve",
                "--repo", "o/r", "--api", f"http://127.0.0.1:{srv.server_port}", "--token-file", os.path.join(T, "token")]
    err = io.StringIO()
    with redirect_stderr(err):
        d.main()
    return err.getvalue()


log = run()
expect("run: one commit", len(API.puts), 1)
expect("run: blob sha passed", API.puts[-1].get("sha"), "blob1")
expect("run: functions in the branch", 'functions: ["vmlinux:new_fix"]' in API.meta, True)
run()
expect("run again: nothing new, no commit", len(API.puts), 1)
log = run(sha="b" * 40)
expect("moved head: no commit", (len(API.puts), "moved on" in log), (1, True))
API.files = API.files + ["catalog/CVE-2026-10001/meta.yaml"]
log = run()
expect("two entries changed: no commit", (len(API.puts), "not exactly" in log), (1, True))
API.files = API.files[:2]
os.remove(os.path.join(out, "functions-discovered"))
os.symlink("/etc/hostname", os.path.join(out, "functions-discovered"))
log = run()
expect("marker is a symlink: ignored", (len(API.puts), "no discovered" in log), (1, True))
srv.shutdown()
sys.exit(1 if fails else 0)
EOF
