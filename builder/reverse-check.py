"""Which fix commits of a cve-scan result a kernel tree already carries,
by test-applying them.

usage: python3 -I reverse-check.py --scan <kver>.json --tree <tree>
           --cache <dir> [--no-fetch] [--max-fetch N]

For every commit in the findings' mainline_fix (hvpatch-tool cve-scan
--json), the patch is fetched from git.kernel.org (mainline, else stable)
into <cache>/<sha>.patch, once, and checked with `git apply --check`, as
the catalog resolver does: a patch that does not apply forwards but
applies in reverse is already in the tree. Such commits are printed in the
format `cve-scan --contained` reads (NUL + hash per line), so a second
cve-scan run leaves out the CVEs whose fixes are all there. A backport
whose context differs from the upstream patch applies neither way and
stays a finding: the check only ever removes findings it can prove.

The tree must be a git checkout that only this process controls (the CVE
watcher prepares its own with fetch-source.sh); git runs in it with hooks
disabled. --no-fetch uses the cache only (tests).
"""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request

SOURCES = [
    "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/patch/?id=%s",
    "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id=%s",
]
LIMIT = 4 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{40}")


def fetch(sha, cache, allow):
    path = os.path.join(cache, sha + ".patch")
    if os.path.isfile(path):
        return path
    if not allow:
        return None
    for url in SOURCES:
        # git.kernel.org refuses the default Python user agent.
        req = urllib.request.Request(url % sha, headers={"User-Agent": "hvpatch-cve-watch"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read(LIMIT + 1)
        except OSError:
            continue
        if len(data) <= LIMIT and data.startswith(b"From " + sha.encode()):
            with open(path + ".tmp", "wb") as f:
                f.write(data)
            os.replace(path + ".tmp", path)
            return path
    return None


def applies(tree, patch, reverse):
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-C", tree, "apply", "--check"]
    cmd += ["-R"] if reverse else []
    r = subprocess.run(cmd + [os.path.abspath(patch)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", required=True)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--no-fetch", action="store_true")
    ap.add_argument("--max-fetch", type=int, default=400)
    o = ap.parse_args()
    os.makedirs(o.cache, exist_ok=True)
    with open(o.scan) as f:
        findings = json.load(f)
    shas = sorted({s.lower() for f in findings for s in f.get("mainline_fix", []) if SHA.fullmatch(s.lower())})
    fetched = missing = 0
    contained = set()
    for sha in shas:
        cached = os.path.isfile(os.path.join(o.cache, sha + ".patch"))
        allow = not o.no_fetch and fetched < o.max_fetch
        patch = fetch(sha, o.cache, allow)
        fetched += 0 if cached else 1
        if patch is None:
            missing += 1
            continue
        if not applies(o.tree, patch, False) and applies(o.tree, patch, True):
            contained.add(sha)
            sys.stdout.write("\0%s\n" % sha)
    ids = [f["id"] for f in findings if f.get("mainline_fix") and all(s.lower() in contained for s in f["mainline_fix"])]
    print(
        "reverse check: %d of %d fix commits already in the tree (%d without a patch)%s"
        % (len(contained), len(shas), missing, ": " + " ".join(ids) if ids else ""),
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
