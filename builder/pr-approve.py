#!/usr/bin/env python3
"""One-click approval for catalog pull requests from the CVE watcher.

usage: pr-approve.py --repo <owner/name> --api <url> --token-file <file>
                     --state <file> [--approvers <login,...>] [--label approved]
                     [--kernels <kver,...>]

A reviewer sets the label (default `approved`) on a cve/<id> pull request.
The watcher authors these pull requests with the project token, so its
owner cannot use GitHub's own "Approve". Each run (cve-watch.sh), for every
open pull request from a cve/<id> branch of the repository itself that has
the label:

  1. the label must have been set, last, by one of --approvers (the issue
     events say who, read in full), after the last push to the branch
     (GitHub's activity API, a time the server records; commit dates can
     be set by anyone who pushes), and that push must be the head;
     otherwise nothing happens
  2. catalog/<id>/meta.yaml on the head must be `livepatchable`, have a
     non-empty `functions` list and reviewed_by ["pending-review"], and
     every `hvpatch/test-build <kernel>` status of the head must be
     success, at least one of them a build that contained the entry
     ("passed: ..."): the reviewer approved what was tested
  3. then the approved head is recorded in --state, and the placeholder is
     replaced with the approver's login and committed (contents API, with
     the blob sha); CI runs on that commit
  4. a later run merges (squash, pinned to the head sha) only if the head
     is exactly that commit: our message, one parent which is the head
     recorded in --state, only the placeholder line of meta.yaml changed,
     the label still set by that approver; and every check run of the head
     has passed. A push after the approval makes the head something
     else, and nothing is merged until it is approved again.

With --kernels (the served kernels), a cve/<id> pull request whose newest
test-build status for every one of them is success and says that the
kernel already contains <id> ("<id> not built: ... already contain...",
github-report.sh) is closed with a comment and its branch deleted: no
served kernel needs that livepatch. A label is not needed for that.

Removing the label stops it at any point. Everything from the API is
checked for its form; nothing here builds or signs anything.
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

CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
LOGIN = re.compile(r"^[A-Za-z0-9-]{1,39}$")


def log(msg):
    print(f"pr-approve: {msg}", file=sys.stderr, flush=True)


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


def labeller(events, label):
    """(login, time) of whoever set `label` last, or (None, None) if it was
    removed since."""
    who, when = None, None
    for e in events:
        if not isinstance(e, dict) or (e.get("label") or {}).get("name") != label:
            continue
        if e.get("event") == "labeled":
            who, when = (e.get("actor") or {}).get("login"), e.get("created_at")
        elif e.get("event") == "unlabeled":
            who, when = None, None
    return who, when


MAX_EVENT_PAGES = 10


def all_events(gh, n):
    """Every issue event of #n, oldest first; None if there are more than
    MAX_EVENT_PAGES pages (then nothing is decided: fail closed)."""
    out = []
    for page in range(1, MAX_EVENT_PAGES + 1):
        got = gh.call("GET", f"issues/{n}/events?per_page=100&page={page}")
        if not isinstance(got, list):
            return None
        out.extend(got)
        if len(got) < 100:
            return out
    return None


def last_push(gh, ref):
    """(time, sha) of the newest push to branch `ref`, as GitHub recorded
    it, or (None, None)."""
    got = gh.call("GET", f"activity?ref={urllib.parse.quote('refs/heads/' + ref, safe='')}&per_page=1")
    if isinstance(got, list) and got and isinstance(got[0], dict):
        return got[0].get("timestamp"), got[0].get("after")
    return None, None


def load_state(path):
    try:
        st = json.load(open(path))
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, st):
    with open(path + ".tmp", "w") as f:
        json.dump(st, f)
    os.replace(path + ".tmp", path)


def meta_state(text):
    """(class, functions, reviewed_by) of a meta.yaml with one-line lists."""
    cls = re.search(r"^class:\s*(\S+)\s*$", text, re.M)
    fun = re.search(r"^functions:\s*\[(.*)\]\s*$", text, re.M)
    rev = re.search(r"^reviewed_by:\s*\[(.*)\]\s*$", text, re.M)
    try:
        funcs = json.loads("[" + fun.group(1) + "]") if fun else None
        revs = json.loads("[" + rev.group(1) + "]") if rev else None
    except ValueError:
        return None, None, None
    return (cls.group(1) if cls else None), funcs, revs


def latest_builds(statuses):
    """The newest hvpatch/test-build status per context (statuses come
    newest first): {context: (state, description)}."""
    latest = {}
    for s in statuses:
        if isinstance(s, dict) and str(s.get("context", "")).startswith("hvpatch/test-build "):
            latest.setdefault(s["context"], (s.get("state"), str(s.get("description") or "")))
    return latest


def tested(statuses):
    """All hvpatch/test-build statuses (latest per context) succeeded, and
    at least one of them built and tested the entry ("passed: ..."; a green
    "<id> not built: ..." did not)."""
    latest = latest_builds(statuses)
    return (bool(latest) and all(st == "success" for st, _ in latest.values())
            and any(d.startswith("passed:") for _, d in latest.values()))


def contained(statuses, entry, kernels):
    """Every served kernel's newest test build says it already contains
    the entry's fix."""
    latest = latest_builds(statuses)
    for k in kernels:
        st, d = latest.get(f"hvpatch/test-build {k}", (None, ""))
        if st != "success" or not d.startswith(f"{entry} not built: ") or "already contain" not in d:
            return False
    return bool(kernels)


def close_contained(gh, pr, kernels):
    """Close a cve/<id> pull request that no served kernel needs; True if
    it was closed."""
    n = pr["number"]
    head = pr.get("head") or {}
    ref, sha = head.get("ref") or "", head.get("sha") or ""
    if (head.get("repo") or {}).get("full_name") != gh.repo or not ref.startswith("cve/") or not CVE.match(ref[4:]):
        return False
    entry = ref[4:]
    if not contained(gh.call("GET", f"commits/{sha}/statuses?per_page=100"), entry, kernels):
        return False
    gh.call("POST", f"issues/{n}/comments", {"body": (
        f"Closing: every served kernel ({', '.join(kernels)}) already contains the fix for {entry}, "
        "as the test builds of this head report. No livepatch needed.")})
    gh.call("PATCH", f"pulls/{n}", {"state": "closed"})
    try:
        gh.call("DELETE", f"git/refs/heads/{urllib.parse.quote(ref)}")
    except urllib.error.HTTPError as e:
        log(f"#{n}: branch {ref} not deleted (HTTP {e.code})")
    log(f"#{n}: closed, {entry} is in every served kernel")
    return True


def checks_passed(runs):
    runs = [r for r in runs if isinstance(r, dict)]
    return bool(runs) and all(r.get("status") == "completed" and r.get("conclusion") in ("success", "skipped", "neutral")
                              for r in runs)


def handle(gh, pr, label, approvers, state_path):
    n = pr["number"]
    head = pr.get("head") or {}
    ref, sha = head.get("ref") or "", head.get("sha") or ""
    if (head.get("repo") or {}).get("full_name") != gh.repo or not ref.startswith("cve/") or not CVE.match(ref[4:]):
        return
    if label not in {l.get("name") for l in pr.get("labels") or [] if isinstance(l, dict)}:
        return
    events = all_events(gh, n)
    if events is None:
        log(f"#{n}: too many issue events to tell who set the label; nothing done")
        return
    who, when = labeller(events, label)
    if who not in approvers or not when:
        log(f"#{n}: label {label!r} not set by an approver ({who}); nothing done")
        return
    entry = ref[4:]
    path = f"catalog/{entry}/meta.yaml"
    cur = gh.call("GET", f"contents/{path}?ref={urllib.parse.quote(sha)}")
    text = base64.b64decode(cur["content"]).decode()
    cls, funcs, revs = meta_state(text)
    if cls != "livepatchable" or not funcs:
        log(f"#{n}: {entry} is not livepatchable with functions; left to a person")
        return
    head_commit = gh.call("GET", f"commits/{sha}")
    state = load_state(state_path)
    if revs == ["pending-review"]:
        statuses = gh.call("GET", f"commits/{sha}/statuses?per_page=100")
        if not tested(statuses):
            log(f"#{n}: test builds of {sha[:12]} not all passed; waiting")
            return
        pushed, pushed_sha = last_push(gh, ref)
        if not pushed or pushed_sha != sha or not when > pushed:
            log(f"#{n}: label not set after the last push to {ref}; set it again to approve this version")
            return
        state[str(n)] = {"approved": sha, "by": who}
        save_state(state_path, state)
        new = re.sub(r'^reviewed_by:\s*\["pending-review"\]\s*$', f'reviewed_by: ["{who}"]', text, count=1, flags=re.M)
        gh.call("PUT", f"contents/{path}", {
            "message": f"catalog: {entry} reviewed by {who}",
            "content": base64.b64encode(new.encode()).decode(),
            "sha": cur["sha"],
            "branch": ref,
        })
        log(f"#{n}: {entry} marked reviewed by {who}; merged once CI passes")
        return
    if revs == [who]:
        # The head must be our approval commit on top of the tested,
        # approved commit, and nothing else.
        parents = head_commit.get("parents") or []
        files = head_commit.get("files") or []
        msg = (head_commit.get("commit") or {}).get("message", "")
        patch = (files[0].get("patch") or "") if len(files) == 1 else ""
        changed = [l for l in patch.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
        if (msg != f"catalog: {entry} reviewed by {who}" or len(parents) != 1 or len(files) != 1
                or files[0].get("filename") != path
                or changed != ['-reviewed_by: ["pending-review"]', f'+reviewed_by: ["{who}"]']):
            log(f"#{n}: head {sha[:12]} is not the approval commit; remove and set the label again")
            return
        rec = state.get(str(n)) or {}
        if rec.get("approved") != parents[0].get("sha") or rec.get("by") != who:
            log(f"#{n}: the approval commit does not sit on the approved head; nothing merged")
            return
        runs = gh.call("GET", f"commits/{sha}/check-runs?per_page=100").get("check_runs") or []
        if not checks_passed(runs):
            log(f"#{n}: CI of {sha[:12]} not passed yet; waiting")
            return
        gh.call("PUT", f"pulls/{n}/merge", {
            "merge_method": "squash",
            "sha": sha,
            "commit_title": f"{pr.get('title', '')[:200]} (#{n})",
            "commit_message": "",
        })
        state.pop(str(n), None)
        save_state(state_path, state)
        log(f"#{n}: merged")
        return
    log(f"#{n}: reviewed_by {revs} does not name {who}; nothing done")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--repo", required=True)
    a.add_argument("--api", required=True)
    a.add_argument("--token-file", required=True)
    a.add_argument("--approvers", default="", help="empty: no approvals")
    a.add_argument("--state", required=True, help="approved heads, per pull request")
    a.add_argument("--label", default="approved")
    a.add_argument("--kernels", default="", help="served kernels; empty: nothing is closed")
    o = a.parse_args()
    approvers = {x for x in o.approvers.split(",") if LOGIN.match(x)}
    kernels = [k for k in o.kernels.split(",") if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve", k)]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", o.repo) or not (approvers or kernels):
        log("no valid repository, approvers or kernels; nothing done")
        return 0
    gh = GitHub(o.api, o.repo, open(o.token_file).read().strip())
    try:
        prs = gh.call("GET", "pulls?state=open&per_page=100")
    except (urllib.error.URLError, ValueError) as e:
        log(f"listing pull requests failed: {e}")
        return 0
    for pr in prs if isinstance(prs, list) else []:
        try:
            if kernels and close_contained(gh, pr, kernels):
                continue
            if approvers:
                handle(gh, pr, o.label, approvers, o.state)
        except urllib.error.HTTPError as e:
            log(f"#{pr.get('number')}: GitHub HTTP {e.code}; retried next run")
        except (urllib.error.URLError, ValueError, KeyError, TypeError) as e:
            log(f"#{pr.get('number')}: {type(e).__name__}; retried next run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
