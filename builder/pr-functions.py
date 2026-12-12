#!/usr/bin/env python3
"""Write the functions a pull request test build found back into its draft.

usage: pr-functions.py --out <dir> --pr <n> --sha <head> --kernel <kver>
                       --repo <owner/name> --api <url> --token-file <file>

Called by the publish stage of a pull request test build that passed after
build.sh fell back to Gate A without the catalog comparison (the build left
<out>/functions-discovered). Everything in <out> was written by the build
container and is untrusted: only regular files, size-capped, strictly
matched lines are used, and only for one entry that is still a draft.

What it does, and only on a pull request from a cve/<id> branch of the
repository itself whose head is still <sha>, changing exactly one catalog
entry whose reviewed_by is still ["pending-review"]:
  - take the module's patched functions (functions.txt), minus those that
    other fixes of the module list (resolved.json): that is what this entry
    patches
  - add them to the entry's `functions` (never remove any: the list covers
    every kernel, and a clone name of another kernel stays), and commit
    that to the branch with the contents API (with the file's blob sha, so
    a concurrent change wins and this run gives up)
The new head gets new test builds, which compare with the catalog again.
A reviewer still checks the list before replacing the placeholder.
"""

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

FUNC = re.compile(r"^[A-Za-z0-9_]{1,64}:[A-Za-z0-9_.]{1,128}(,[0-9]{1,4})?$")
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
MAX_BYTES = 65536
MAX_FUNCS = 64
MARKER = "# functions: from the pull request test builds (objtool klp diff); check them in review."


def log(msg):
    print(f"pr-functions: {msg}", file=sys.stderr)


def read_out(out, name):
    """A regular file in <out>, not a symlink, at most MAX_BYTES; else None."""
    p = os.path.join(out, name)
    try:
        st = os.lstat(p)
    except OSError:
        return None
    if not os.path.isfile(p) or os.path.islink(p) or st.st_size > MAX_BYTES:
        return None
    with open(p, "rb") as f:
        return f.read(MAX_BYTES).decode("utf-8", "replace")


def entry_functions(functions_txt, resolved_txt, entry):
    """Functions of the module that no other fix lists."""
    found = [l.strip() for l in functions_txt.splitlines() if l.strip()]
    if not found or len(found) > MAX_FUNCS or not all(FUNC.match(f) for f in found):
        return None
    try:
        fixes = json.loads(resolved_txt).get("fixes") or []
    except (ValueError, AttributeError):
        return None
    others = set()
    for f in fixes:
        if isinstance(f, dict) and f.get("id") != entry:
            others.update(str(x).split(",")[0] for x in f.get("functions") or [])
    return sorted({f for f in found if f.split(",")[0] not in others})


def merged_meta(text, new):
    """meta.yaml with `new` added to its one-line functions list, or None if
    it is not a draft or the list is not in the expected form."""
    if not re.search(r'^reviewed_by:\s*\[\s*"pending-review"\s*\]\s*$', text, re.M):
        return None
    m = re.search(r"^functions:\s*\[(.*)\]\s*$", text, re.M)
    if not m:
        return None
    try:
        have = json.loads("[" + m.group(1) + "]")
    except ValueError:
        return None
    if not all(isinstance(x, str) for x in have):
        return None
    union = sorted(set(have) | set(new))
    if union == sorted(have):
        return text
    line = "functions: [" + ", ".join(json.dumps(x) for x in union) + "]"
    out = text[: m.start()] + line + text[m.end():]
    if MARKER not in out:
        out = MARKER + "\n" + out
    return out


class GitHub:
    def __init__(self, api, repo, token):
        self.api, self.repo, self.token = api.rstrip("/"), repo, token

    def call(self, method, path, body=None):
        req = urllib.request.Request(
            f"{self.api}/repos/{self.repo}/{path}",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)


def main():
    a = argparse.ArgumentParser()
    for opt in ("--out", "--pr", "--sha", "--kernel", "--repo", "--api", "--token-file"):
        a.add_argument(opt, required=True)
    o = a.parse_args()
    if not (re.fullmatch(r"[0-9]{1,7}", o.pr) and re.fullmatch(r"[0-9a-f]{40}", o.sha)
            and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", o.repo)):
        log("bad arguments"); return 1
    funcs_txt, resolved_txt = read_out(o.out, "functions.txt"), read_out(o.out, "resolved.json")
    if read_out(o.out, "functions-discovered") is None or funcs_txt is None or resolved_txt is None:
        log("no discovered functions in the build output"); return 0
    token = open(o.token_file).read().strip()
    gh = GitHub(o.api, o.repo, token)
    try:
        pr = gh.call("GET", f"pulls/{o.pr}")
        head = pr.get("head") or {}
        ref = head.get("ref") or ""
        if head.get("sha") != o.sha or (head.get("repo") or {}).get("full_name") != o.repo:
            log(f"#{o.pr} moved on or is not from {o.repo}; nothing written"); return 0
        if not ref.startswith("cve/") or not CVE.match(ref[4:]):
            log(f"#{o.pr} is not a cve/<id> branch; nothing written"); return 0
        files = gh.call("GET", f"pulls/{o.pr}/files?per_page=100")
        entries = {f["filename"].split("/")[1] for f in files
                   if isinstance(f, dict) and str(f.get("filename", "")).startswith("catalog/CVE-")}
        if entries != {ref[4:]}:
            log(f"#{o.pr} changes {sorted(entries)}, not exactly {ref[4:]}; nothing written"); return 0
        entry = ref[4:]
        new = entry_functions(funcs_txt, resolved_txt, entry)
        if not new:
            log(f"{entry}: no usable functions of its own in the build output; nothing written"); return 0
        path = f"catalog/{entry}/meta.yaml"
        cur = gh.call("GET", f"contents/{path}?ref={urllib.parse.quote(ref, safe='')}")
        text = base64.b64decode(cur["content"]).decode()
        out = merged_meta(text, new)
        if out is None:
            log(f"{entry}: not a draft, or functions not a one-line list; nothing written"); return 0
        if out == text:
            log(f"{entry}: functions already listed"); return 0
        gh.call("PUT", f"contents/{path}", {
            "message": f"catalog: {entry} functions from the {o.kernel} test build",
            "content": base64.b64encode(out.encode()).decode(),
            "sha": cur["sha"],
            "branch": ref,
        })
        log(f"{entry}: functions {new} written to {ref}")
    except urllib.error.HTTPError as e:
        log(f"GitHub: HTTP {e.code}; nothing written")
    except (urllib.error.URLError, ValueError, KeyError, TypeError) as e:
        log(f"failed: {type(e).__name__}; nothing written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
