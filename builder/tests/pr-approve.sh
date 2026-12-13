#!/usr/bin/env bash
# builder/pr-approve.py: the label approves only when an approver set it and
# the test builds passed; merging waits for CI. Fake GitHub API on
# localhost; needs python3, no network.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
python3 -I - "$HERE/../pr-approve.py" "$T" <<'EOF'
import base64, importlib.util, io, json, os, sys, threading
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer

spec = importlib.util.spec_from_file_location("pra", sys.argv[1])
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


ev = lambda e, who, t="2026-12-12T12:00:00Z": {"event": e, "actor": {"login": who}, "label": {"name": "approved"}, "created_at": t}
expect("labeller: last setter", d.labeller([ev("labeled", "x"), ev("labeled", "c-sakel")], "approved")[0], "c-sakel")
expect("labeller: removed since", d.labeller([ev("labeled", "c-sakel"), ev("unlabeled", "c-sakel")], "approved"), (None, None))
st = lambda c, s, desc=None: {"context": c, "state": s,
                               "description": desc or ("passed: 1 functions, Gate A and QEMU ok" if s == "success" else "failed")}
NB = "CVE-2026-1234 not built: patch applies in reverse: already contained in this kernel"
expect("tested: newest per kernel counts",
       d.tested([st("hvpatch/test-build 7.3.7-1-pve", "success"), st("hvpatch/test-build 7.3.7-1-pve", "failure")]), True)
expect("tested: one kernel failed",
       d.tested([st("hvpatch/test-build 7.3.7-1-pve", "success"), st("hvpatch/test-build 7.0.14-33-pve", "failure")]), False)
expect("tested: no test build at all", d.tested([st("ci", "success")]), False)
expect("tested: green, but the entry was never built",
       d.tested([st("hvpatch/test-build 7.3.7-1-pve", "success", NB)]), False)
expect("tested: one kernel built it, one already contains it",
       d.tested([st("hvpatch/test-build 7.3.7-1-pve", "success", NB), st("hvpatch/test-build 7.0.14-33-pve", "success")]), True)
K2 = ["7.0.14-33-pve", "7.3.7-1-pve"]
expect("contained: every served kernel",
       d.contained([st("hvpatch/test-build 7.0.14-33-pve", "success", NB), st("hvpatch/test-build 7.3.7-1-pve", "success", NB)],
                   "CVE-2026-1234", K2), True)
expect("contained: one served kernel not tested yet",
       d.contained([st("hvpatch/test-build 7.0.14-33-pve", "success", NB)], "CVE-2026-1234", K2), False)
expect("contained: one kernel built it",
       d.contained([st("hvpatch/test-build 7.0.14-33-pve", "success", NB), st("hvpatch/test-build 7.3.7-1-pve", "success")],
                   "CVE-2026-1234", K2), False)
expect("contained: backport needed is not contained",
       d.contained([st(f"hvpatch/test-build {k}", "success", "CVE-2026-1234 not built: not covered: backport needed") for k in K2],
                   "CVE-2026-1234", K2), False)
expect("contained: another entry's note",
       d.contained([st(f"hvpatch/test-build {k}", "success", NB.replace("1234", "9999")) for k in K2],
                   "CVE-2026-1234", K2), False)
expect("contained: newest status counts",
       d.contained([st("hvpatch/test-build 7.0.14-33-pve", "success"), st("hvpatch/test-build 7.0.14-33-pve", "success", NB),
                    st("hvpatch/test-build 7.3.7-1-pve", "success", NB)], "CVE-2026-1234", K2), False)
expect("contained: no served kernels", d.contained([], "CVE-2026-1234", []), False)

META = 'id: CVE-2026-1234\nclass: livepatchable\nfunctions: ["vmlinux:f"]\nreviewed_by: ["pending-review"]\n'


class API(BaseHTTPRequestHandler):
    meta = META
    sha = "a" * 40
    events = [ev("labeled", "c-sakel")]
    statuses = [st("hvpatch/test-build 7.3.7-1-pve", "success")]
    runs = [{"status": "completed", "conclusion": "success"}]
    puts, merges, posts, patches, deletes = [], [], [], [], []
    approval_msg = "catalog: CVE-2026-1234 reviewed by c-sakel"
    pushed = "2026-12-12T10:00:00Z"

    def log_message(self, *a):
        pass

    def reply(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path
        A, B = "a" * 40, "b" * 40
        if p == f"/repos/o/r/commits/{A}":
            return self.reply({"commit": {"committer": {"date": "2026-12-12T10:00:00Z"}, "message": "draft"},
                               "parents": [{"sha": "0" * 40}], "files": []})
        if p == f"/repos/o/r/commits/{B}":
            return self.reply({"commit": {"committer": {"date": "2026-12-12T13:00:00Z"},
                                          "message": API.approval_msg},
                               "parents": [{"sha": A}],
                               "files": [{"filename": "catalog/CVE-2026-1234/meta.yaml",
                                          "patch": '@@ -4 +4 @@\n-reviewed_by: ["pending-review"]\n+reviewed_by: ["c-sakel"]'}]})
        if p == f"/repos/o/r/commits/{B}/statuses?per_page=100":
            return self.reply([])
        if p.startswith("/repos/o/r/activity?"):
            return self.reply([{"timestamp": API.pushed, "after": API.sha}])
        if p.startswith("/repos/o/r/pulls?"):
            self.reply([{"number": 5, "title": "catalog: CVE-2026-1234 x", "labels": [{"name": "approved"}],
                         "head": {"ref": "cve/CVE-2026-1234", "sha": API.sha, "repo": {"full_name": "o/r"}}}])
        elif p.startswith("/repos/o/r/issues/5/events"):
            self.reply(API.events)
        elif p.startswith("/repos/o/r/contents/"):
            self.reply({"sha": "blob", "content": base64.b64encode(API.meta.encode()).decode()})
        elif p.endswith("/statuses?per_page=100"):
            self.reply(API.statuses)
        elif "/check-runs" in p:
            self.reply({"check_runs": API.runs})
        else:
            self.reply({})

    def do_POST(self):
        API.posts.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.reply({})

    def do_PATCH(self):
        API.patches.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.reply({})

    def do_DELETE(self):
        API.deletes.append(self.path)
        self.reply({})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("/merge"):
            API.merges.append(body)
        else:
            API.puts.append(body)
            API.meta = base64.b64decode(body["content"]).decode()
            API.sha = "b" * 40
        self.reply({})


srv = HTTPServer(("127.0.0.1", 0), API)
threading.Thread(target=srv.serve_forever, daemon=True).start()
open(os.path.join(T, "token"), "w").write("x\n")


def run(*extra):
    sys.argv = ["pr-approve.py", "--repo", "o/r", "--api", f"http://127.0.0.1:{srv.server_port}",
                "--token-file", os.path.join(T, "token"), "--approvers", "c-sakel", "--state", os.path.join(T, "state.json"),
                *extra]
    err = io.StringIO()
    with redirect_stderr(err):
        d.main()
    return err.getvalue()


API.events = [ev("labeled", "mallory")]
log = run()
expect("label by someone else: nothing", (len(API.puts), "not set by an approver" in log), (0, True))
API.events = [ev("labeled", "c-sakel", "2026-12-12T09:00:00Z")]
log = run()
expect("label set before the last push: nothing", (len(API.puts), "set it again" in log), (0, True))
API.events = [ev("labeled", "c-sakel")]
API.statuses = [st("hvpatch/test-build 7.3.7-1-pve", "failure")]
log = run()
expect("failed test build: waits", (len(API.puts), "waiting" in log), (0, True))
API.statuses = [st("hvpatch/test-build 7.3.7-1-pve", "success")]
log = run()
expect("approved: reviewer written", (len(API.puts), 'reviewed_by: ["c-sakel"]' in API.meta), (1, True))
expect("approved: not merged in the same run", len(API.merges), 0)
API.runs = [{"status": "in_progress", "conclusion": None}]
log = run()
expect("CI running: waits", (len(API.merges), "not passed yet" in log), (0, True))
API.runs = [{"status": "completed", "conclusion": "success"}, {"status": "completed", "conclusion": "skipped"}]
API.approval_msg = "catalog: something else"
log = run()
expect("head is not the approval commit: not merged", (len(API.merges), "not the approval commit" in log), (0, True))
API.approval_msg = "catalog: CVE-2026-1234 reviewed by c-sakel"
saved = open(os.path.join(T, "state.json")).read()
json.dump({"5": {"approved": "c" * 40, "by": "c-sakel"}}, open(os.path.join(T, "state.json"), "w"))
log = run()
expect("approval commit not on the recorded head: not merged", (len(API.merges), "approved head" in log), (0, True))
open(os.path.join(T, "state.json"), "w").write(saved)
log = run()
expect("CI passed: merged with the head sha", (len(API.merges), API.merges[-1].get("sha")), (1, "b" * 40))
API.meta = META.replace('["vmlinux:f"]', "[]")
API.puts.clear()
log = run()
expect("no functions: left to a person", (len(API.puts), "left to a person" in log), (0, True))
# Closing: every served kernel already contains the fix.
API.meta, API.sha = META, "a" * 40
API.events = [ev("labeled", "mallory")]
API.statuses = [st("hvpatch/test-build 7.0.14-33-pve", "success", NB)]
log = run("--kernels", "7.0.14-33-pve,7.3.7-1-pve")
expect("one served kernel untested: stays open", (len(API.patches), len(API.posts)), (0, 0))
API.statuses.append(st("hvpatch/test-build 7.3.7-1-pve", "success", NB))
log = run("--kernels", "7.0.14-33-pve,7.3.7-1-pve,bogus")
expect("contained everywhere: commented, closed, branch deleted",
       (len(API.posts), API.patches[-1:], API.deletes[-1:]),
       (1, [("/repos/o/r/pulls/5", {"state": "closed"})], ["/repos/o/r/git/refs/heads/cve/CVE-2026-1234"]))
expect("contained everywhere: not approved as well", len(API.puts), 0)
API.patches.clear()
sys.argv = ["pr-approve.py", "--repo", "o/r", "--api", f"http://127.0.0.1:{srv.server_port}",
            "--token-file", os.path.join(T, "token"), "--state", os.path.join(T, "state.json")]
err = io.StringIO()
with redirect_stderr(err):
    d.main()
expect("no approvers and no kernels: nothing", (len(API.patches), "nothing done" in err.getvalue()), (0, True))
srv.shutdown()
sys.exit(1 if fails else 0)
EOF
