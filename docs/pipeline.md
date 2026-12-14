# Unattended pipeline (Kubernetes)

`builder/run.sh` builds one kernel on one host with Docker or Podman. For
a repository that follows Proxmox's kernel releases on its own, the same
stages run as a Kubernetes CronJob. The project builds at
<https://mirror.prepaid-host.io/hvpatch/> are made this way.

## What it does

Every few minutes (5 in the project's setup) one pod runs these stages, each in its own container and
one after the other (`builder/pipeline.sh <stage>`):

| Stage | Does | Gets |
| --- | --- | --- |
| `prepare` | updates the repository checkout, fetches the published repository, decides what to build (`builder/plan.sh`) | upload key (read) |
| `fetch` | downloads the shipped kernel packages, records checksums of what Gate A and QEMU read | – |
| `build` | klp-build, Gate A, source bundle (`build.sh`) | checkout read-only, **no keys** |
| `sign` | checks the shipped artifacts, Gate A again, module signature | module key |
| `test` | checks the shipped artifacts, QEMU stage (TCG if there is no `/dev/kvm`) | – |
| `publish` | checks again, signs the manifest (`publish.sh`, ring canary), promotes and renews (`rings.sh`), uploads | manifest key, upload key |

`plan.sh` picks at most one kernel per run: the `NEWEST` releases of each
series in `SERIES` (from the Proxmox repository via apt, so the package
signatures are checked) that have no published level yet, or whose
published level was built from an older catalog. A kernel that failed, or
had nothing to livepatch, at a catalog commit is not tried again until the
catalog changes. After a revocation and a ring rollback, the planner does
not rebuild the same catalog for that kernel (the highest published level
is revoked, the catalog is unchanged since it was built). If the bad level
came from `builder/`, `kernels.lock` or the builder image, set
`REBUILD_REVOKED=<kernel release>:<revoked level>` (for example
`7.3.5-1-pve:3`) for `prepare`; it then plans the next level. The entry
does nothing once a newer level exists. The skip is logged with this hint. Releases missing from `kernels.lock` are built with
`AUTO_LOCK=1` from the commit that released them (logged).

## Rings

Fresh builds go to `canary`. Every run, with or without a build, `publish`
also runs `builder/rings.sh`:

- a level moves from canary to early after `PROMOTE_EARLY_DAYS` (3) and
  from early to stable after `PROMOTE_STABLE_DAYS` (7) more, one ring per
  run;
- fast track: a level whose fixes all run in stable already, with the same
  patched functions, on another kernel of the same series goes from canary
  to stable after `PROMOTE_FAST_HOURS` (24; 0 turns it off). This covers a
  new Proxmox kernel that gets the same fixes rebuilt: only the build is
  new, and Gate A and the QEMU test check it like any other. The reference
  must verify and must not be revoked;
- a level listed in `rings/holds` (by pull request) or revoked is not
  promoted;
- every ring manifest that expires within `RENEW_DAYS` (10) is re-signed
  with a new expiry `VALID_DAYS` (30) from now, same level and build time.
  Revoked levels are left to expire.
- `v1/revoked.json` is re-issued (sequence + 1) every
  `REVOCATIONS_REISSUE_DAYS` (3): agents load nothing new when their list
  is older than `revocation_max_age_days` (14). `RING_MAINTENANCE=0` stops
  this too. The re-issued list is the union of the mirror's list, every
  list the pipeline has seen before and the checkout's optional
  `rings/revoked.json`, so a mirror cannot drop a revocation; `rings.sh`
  then exits 1 when the mirror lost an entry it had served (a rollback
  signal). An entry only in `rings/revoked.json` is published without error.
  A revocation is safe only once it is in `rings/revoked.json` (committed).
  A `builder/revoke.sh` run against the mirror alone can be overwritten by
  a publish that runs at the same time. Use `RINGS_REVOKED=<checkout>/rings/revoked.json`
  with `revoke.sh` and commit that file. A `REVOCATIONS` path that is set
  must exist; only the default is optional.
  To remove a wrongly revoked entry, suspend the CronJob first and follow
  `docs/self-hosting.md` section 7: the pipeline never removes an entry.
- the published repository is synced from the web server, so `rings.sh`
  trusts none of it: every manifest and `v1/revoked.json` must verify, and
  the time a level spent in a ring and the highest level each ring served
  are recorded in `state/rings` on the volume (only prepare and publish
  mount it). An older manifest put back on the server is neither renewed
  nor promoted, and an expired one never comes back.
- after `rings.sh` has verified everything, `index.html` at the repository
  root is rewritten with `hvpatch-tool status-page`: what each ring serves
  per kernel, the CVEs fixed live, what needs a reboot, revoked levels
  (`STATUS_PAGE=0` turns it off; `STATUS_TITLE`, `STATUS_PROJECT_URL`).

Promotion goes by time only: the pipeline cannot tell whether canary nodes
had problems. Watch the canary nodes (contrib/prometheus) and add a hold or
revoke when they do. `PROMOTE=0` keeps everything in canary and only renews.

## Pull request test builds

With `PR_TESTS=1`, a run that finds nothing to build for main tests an
open pull request instead: the oldest one that changes `catalog/`, is
ready for review (a draft only with the label `test-build`), comes
from a branch of the repository itself (not a fork: the build stage runs
its patches) and still has a kernel without a result for its head commit
(`builder/pr-list.sh`). One kernel per run, as for main, which always
comes first. The stages differ in three places:

- lint lets `reviewed_by: ["pending-review"]` pass;
- sign uses a throwaway key and certificate made in the container, never
  the module key, so nothing of an unreviewed pull request is signed for
  real;
- publish uploads nothing and does no ring maintenance. It records the
  result in `state/pr` (a new push gets new builds) and reports it
  (`builder/github-report.sh`): a commit status `hvpatch/test-build <kernel>`
  and, unless nothing in the catalog applies to the kernel, a comment with
  Gate A, the patched functions and the QEMU result, or the end of the log
  of the failed stage. When the build is green but does not contain the
  catalog entries the pull request changes (the fix is already in that
  kernel, or the patch needs a backport), the status and the comment say
  so instead of a plain "passed". If the kernel leaves out every entry of
  the pull request, build.sh stops after resolve
  (`builder/pr-entries-skipped.py`): the build would only repeat main's.

The build container of a pull request build can write all of `build/`
(trees, objects, cached original builds and source tarballs of every
kernel), which main builds reuse. So prepare marks `build/` tainted before
anything of the pull request runs (`lock/tainted`, not mounted into the
build container), and the next main run removes every kernel directory:
the main builds after a pull request test are cold builds, but nothing a
pull request left behind ends up in a module signed with the module key.
With `PR_ONLY=1` (and `PR_TESTS=1`, `RING_MAINTENANCE=0`) a second job on a
volume of its own builds pull requests only, so that main never turns cold
and pull requests do not wait for main. It needs no module, manifest or APT
key. Its trees are reused by later pull request builds only, so a pull
request can at most affect another pull request's test result, never a
module signed with the module key.

Reporting needs a token in `GITHUB_TOKEN_FILE` (default `/gh/token`, mounted
into the publish container only) with write access to commit statuses and
pull requests of `GITHUB_REPO`; without one the result is only in the job
log. `GITHUB_REPO` has no default for reporting: a copy of the builder run
elsewhere must name its own repository. A pull request test holds the lock like any run, so a merge to main
waits for it to finish.

## CVE watcher

`builder/cve-watch.sh` runs as a second CronJob (hourly in the project's
setup), lists every kernel CVE that affects a served kernel and is not in
the catalog in one issue, and opens a draft pull request for the urgent
ones:

- it scans each served kernel (`SERIES`, `NEWEST`, as the pipeline) with
  `hvpatch-tool cve-scan` against main's catalog, with the kernel CNA's
  `vulns.git`, CISA KEV and FIRST EPSS;
- 7.0 kernels need the commit list of their kernel tree (the Ubuntu base
  backports fixes). Main builds write it fresh each time, publish keeps it in
  `state/commits/<kver>.txt` (pull request builds never do), and the
  watcher only reads that file: it never runs git in a tree the build
  container could have configured. A 7.0 kernel without a list yet is
  skipped. The tree's commit message carries the header of every Proxmox
  patch (`fetch-source.sh`), so fixes from Proxmox's patch queue count as
  contained, and an upstream commit that a Proxmox patch reverts does not;
- after a full build, main builds also list the C files the build did not
  compile (`builder/not-built.py`, from kbuild's `.o.cmd` files, so a `.c`
  file that another one includes counts as compiled). Publish keeps the list
  in `state/commits/<kver>.notbuilt`, and the watcher leaves out a CVE whose
  C files all exist in the tree but were not compiled (other
  architectures, drivers the config leaves out). A CVE with only headers,
  or with a file the tree does not have, stays in;
- fixes that reached a kernel without a commit that names them (Ubuntu and
  Proxmox backports often don't) are found by test-applying them. The
  watcher prepares its own source tree of each served kernel with
  `fetch-source.sh` (in `cvewatch/trees`, at most one new tree per run, so
  a new kernel gets the check from the run after its tree is ready), fetches
  each remaining fix commit from git.kernel.org once (`cvewatch/fixes`), and
  `builder/reverse-check.py` counts a commit whose patch does not apply
  forwards but applies in reverse as contained, like the catalog resolver.
  A backport with different context applies neither way and stays a
  finding. `REVERSE_CHECK=0` turns this off;
- the issue "CVE watcher: CVEs not in the catalog" lists every CVE at
  `MAX_PRIORITY` (P1) or above, P0 and those reachable from a guest first.
  Its body is replaced when the findings or main's catalog change (the
  number is kept in `cvewatch/summary-issue.json`); closing it is fine,
  deleting it makes the next run open a new one;
- a P0 (known exploited, or critical and reachable from a guest) or a CVE
  reachable from a guest gets a branch `cve/<id>` with a draft
  `catalog/<id>/meta.yaml` and the mainline fix as `0001-fix.patch`, and a
  draft pull request with priority, CVSS, KEV, EPSS, the affected kernels
  and a to-do list. The other CVEs stay in the issue until they become P0.
  At most `MAX_NEW` (5) per run, and none but P0 while `MAX_OPEN` (10)
  drafts are open, so a large update of `vulns.git` does not flood the
  repository;
- the first scan of a kernel (the first run, a new Proxmox release, a 7.0
  kernel that just got its commit list) records that kernel's backlog
  without pull requests, except P0 (known exploited, or critical and
  reachable from a guest) and CVEs that kernels scanned before report too;
- a CVE whose branch ever had a pull request is not proposed again: closing
  a draft drops it.

Auto-triage: a fix that only changes the bodies of at most 6 functions in
`.c` files (no header, assembler or build file, no data definition, export,
parameter, static key, initcall or `__init`/`__exit` code) is opened ready
for review instead of as a draft, with `class: livepatchable`,
`reviewed_by: ["pending-review"]` and `functions: []`. The pull request
test builds (`PR_TESTS=1`, in our cluster the `PR_ONLY` job) build it for
every served kernel. Gate A compares the module with the catalog; when that
fails only because a draft's list is empty or incomplete, Gate A runs again
without the comparison, the build counts as passed, and
`builder/pr-functions.py` adds the functions the module patches (minus
those of the other entries) to the draft's `functions` on its branch. The
new head is built again and compared. A listed function that does not exist
in a kernel at all (another kernel's `.isra.0` clone) is a warning, so one
list serves every kernel. The reviewer checks the fix and the list, puts
in their login for the placeholder and merges.

Other drafts are `needs-manual` and not built; the pull request says why
auto-triage left them to a person. Someone decides the class, puts in the
backport the served kernels need and the functions, sets
`reviewed_by: ["pending-review"]` and marks the pull request ready for
review; the pipeline then test-builds it (see above) before the review.
`MAX_OPEN` counts both kinds.

One-click approval (`APPROVERS`, comma-separated GitHub logins): the
watcher authors its pull requests with the project token, so its owner
cannot use GitHub's "Approve". Instead a reviewer sets the label
`approved` on a `cve/<id>` pull request. Each watcher run
(`builder/pr-approve.py`) checks that an approver set it last, that the
entry is `livepatchable` with functions and still pending review, and that
every `hvpatch/test-build` status of the head passed, at least one with
the entry in the build; it then replaces the placeholder with the
approver's login. A later run merges once the label is still there and CI
passed on that commit. Removing the label stops it.

A `cve/<id>` pull request whose newest test build for every served kernel
says the kernel already contains the fix (`<id> not built: ... already
contained`) is closed by the next watcher run, with a comment, and its
branch deleted: no served kernel needs that livepatch. This frees a place
under `MAX_OPEN`.

Where the stable maintainers backported the fix to the series of a served
kernel (the `stable_fix` that `cve-scan --json` reports from `vulns.git`),
the watcher adds that commit as the series patch (`"7.3":
0001-fix-7.3.patch`) next to the mainline commit as `default`.

The watcher needs a token with contents, pull request and issue write
access (`GITHUB_TOKEN_FILE`); without one it only logs what it would do,
and without issue access the summary is only written to
`cvewatch/scan/summary.md`. With a token, `GITHUB_REPO` must be set; there
is no default, so a watcher run elsewhere does not open issues or pull
requests here. It parses untrusted feeds, so it gets no signing or upload
key.

## Locking

Only one run works on the volume at a time: `prepare` takes a lock that
`publish` releases (or a failing stage). A run started by hand while another
one is active does nothing. A lock older than `LOCK_STALE_MIN` minutes (420)
comes from a killed pod and is taken over. A lock held by an earlier pod of
the same CronJob (pod names `<cronjob>-<minutes>-<suffix>`) is taken over at
once: with `concurrencyPolicy: Forbid` that job has ended, so it was killed
hard (out of memory, node lost) before it could release the lock. Keep
`Forbid` on both CronJobs, and do not name jobs started by hand like
CronJob runs. The lock lives in `LOCK_DIR`, which the build container does
not mount.

## Trust

- The build stage runs kernel Makefiles and catalog patches. It never sees a
  key, it gets the repository checkout read-only, and the plan and the
  checksums of the shipped artifacts are on a volume it does not mount.
  Sign, test and publish check the shipped artifacts against those
  checksums before they rely on them.
- The manifest key is online in this setup (a Kubernetes secret, mounted
  only into the publish container). Whoever controls the cluster can sign
  for every node that trusts this key. Keep the key offline instead
  (`builder/run.sh` and `publish.sh` on a signing machine) if that is not
  acceptable, or trust such a key on canary nodes only.
- The publish container also gets the repository checkout read-only, for
  the public manifest key (`project-keys/manifest.pub`, which `rings.sh`
  checks every manifest against before promoting or renewing it) and
  `rings/holds`.
- The pod has no service account token. The QEMU stage runs without network
  (`-nic none`).

## Running it

You need: the builder image (`ghcr.io/prepaid-host/hvpatch-builder`, built by
`.github/workflows/builder-image.yml`, pin it by digest), a volume for the
build cache (about 55 GB per kernel tree; `KEEP_TREES` limits it, default
the number of served kernels, at least 3: 4 with the default `SERIES` and
`NEWEST`), the two keys and an SSH key for the repository host, which should accept it only
for `rrsync` on the repository directory.

The manifests of the project's own setup (Fleet, RKE2, Ceph) are in the
`k8s-ph-1` repository of Prepaid-Host (`apps/hvpatch-builder`,
`apps/mirror`); this repository does not depend on them.
