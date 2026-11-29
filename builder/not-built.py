"""List the C files of a built kernel tree that the build did not compile.

usage: python3 -I not-built.py <tree>   (prints one path per line, relative)

A file counts as compiled when a kbuild command file (.<object>.o.cmd)
names it as the source or as a dependency of an object, so a .c file that
another one includes (kernel/sched/build_policy.c includes ext.c) counts
too. The candidates are the tracked .c files (git ls-files). klp-tmp holds
klp-build's copies and is skipped. hvpatch-tool cve-scan --not-built leaves
out a CVE whose C files are all in this list: that code is not in the
kernel (another architecture, or a driver the config leaves out). A path
that does not exist in the tree (moved or renamed upstream) is never listed.
"""
import os
import subprocess
import sys

tree = sys.argv[1]
compiled = set()
for root, dirs, files in os.walk(tree):
    if root == tree:
        dirs[:] = [d for d in dirs if d not in ("klp-tmp", ".git")]
    for name in files:
        if not (name.startswith(".") and name.endswith(".o.cmd")):
            continue
        with open(os.path.join(root, name), "rb") as f:
            for raw in f:
                line = raw.decode("utf-8", "replace").strip().rstrip("\\").strip()
                if line.startswith("source_"):
                    line = line.partition(":=")[2].strip()
                for word in line.split():
                    if word.endswith(".c"):
                        # amdgpu builds display/ as amdgpu/../display/...
                        if os.path.isabs(word):
                            word = os.path.relpath(word, tree)
                        compiled.add(os.path.normpath(word))
if not compiled:
    sys.exit("no kbuild command files in %s: not a built tree" % tree)
tracked = subprocess.run(
    ["git", "-C", tree, "ls-files", "-z", "--", "*.c"], check=True, capture_output=True
).stdout.decode("utf-8", "replace").split("\0")
out = sys.stdout
for path in sorted(p for p in tracked if p and p not in compiled):
    out.write(path + "\n")
