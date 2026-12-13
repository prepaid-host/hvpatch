#!/usr/bin/env python3
"""Does a kernel's build leave out every entry a pull request changes?

usage: pr-entries-skipped.py <resolved.json> "<entry> ..."

Exit 0 if each entry is in resolved.json's skipped or not_covered list (the
kernel already contains the fix, or the patch needs a backport) and none is
built; then a pull request test build would only repeat main's build.
Exit 1 otherwise, also for entries resolve does not list at all (an entry
the pull request removes) and for anything unreadable: then it builds.
"""
import json
import sys


def skipped(resolved, entries):
    own = set(entries.split())
    built = {f.get("id") for f in resolved.get("fixes") or [] if isinstance(f, dict)}
    left = {s[0] for s in resolved.get("skipped") or [] if isinstance(s, list) and s}
    left |= {n.get("id") for n in resolved.get("not_covered") or [] if isinstance(n, dict)}
    return bool(own) and not own & built and own <= left


def main():
    try:
        resolved = json.load(open(sys.argv[1]))
        ok = isinstance(resolved, dict) and skipped(resolved, sys.argv[2])
    except (OSError, ValueError, IndexError):
        ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
