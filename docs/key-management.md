# Key management

hvpatch uses two keys with different jobs. Keep them apart.

| Key | Signs | Where it lives | Who needs the public part |
| --- | --- | --- | --- |
| **Module key** (X.509, RSA 4096) | the `.ko` (kernel module signature) | build host, read-only in the signing container only | Secure Boot nodes: enrolled as MOK (`hvpatch mok enroll`) or in the UEFI db |
| **Manifest key** (Ed25519, minisign) | `manifest.json`, `revoked.json` | signing host, ideally offline | every node: `/etc/hvpatch/trusted.d/*.pub` |

The manifest key is the one that matters most: it decides what every node
loads. The module key alone gets nothing onto a node that checks manifests.

## Creating

```bash
# module key (build host)
openssl req -new -x509 -newkey rsa:4096 -sha512 -days 3650 -nodes \
  -subj "/CN=<org> hvpatch module signing/" \
  -keyout module.priv -outform DER -out module-cert.der

# manifest key (signing host, offline if possible)
minisign -G -p manifest.pub -s manifest.secret      # or: hvpatch-tool keygen
```

Store both outside the repository (`run.sh` takes `KEYS=`). Back up the
manifest secret key encrypted and offline; losing it means re-keying every
node.

## Using

- `builder/run.sh` mounts the module key read-only into the signing
  container only.
- `builder/publish.sh`, `promote.sh` and `revoke.sh` sign with
  `MANIFEST_KEY` (hvpatch-tool) or `MINISIGN_KEY` (the `minisign` tool).
  For an offline key, run them on the offline machine with a copy of the
  repository directory and copy the result back.
- Every signature carries a trusted comment (kernel, level, ring, QEMU
  result), shown by `minisign -V`.

## Rotating the manifest key

Nodes accept any key in `trusted.d`, so rotation needs no flag day:

1. Create the new key; copy `new.pub` into `/etc/hvpatch/trusted.d/` on
   every node (e.g. with an Ansible `copy` task), next to the old one.
2. Sign new manifests and revocation lists with the new key.
3. When all published manifests are signed with the new key (they expire
   within 30 days), remove the old public key from the nodes.

## Rotating the module key

1. Create the new key; on Secure Boot nodes enroll the new certificate
   (`hvpatch mok enroll`, confirm in MokManager at the next reboot).
2. Build new levels with the new key once the nodes have it.
3. Remove the old MOK later (`mokutil --delete`). With the UEFI db, enroll
   and remove the certificate in db the same way.

Levels signed with the old key keep loading as long as its MOK is
enrolled.

## UEFI db instead of MOK

Use the UEFI db when the node has its own PK, KEK and db and boots without
shim. The kernel sees MOKs only when shim boots it. Use it also when you
manage db for a whole fleet.

How:

- Enroll `module-cert.der` into db with the firmware setup UI, or with an
  authenticated variable update signed by your KEK.
- The kernel loads db into the `.platform` keyring at boot. Reboot after
  you enroll.
- Check with `keyctl list %:.platform` (package `keyutils`) or
  `grep asymmetri /proc/keys` (the type column is cut to 9 characters).
  `hvpatch check` checks that the certificate is linked into
  `.builtin_trusted_keys`, `.secondary_trusted_keys`, `.machine` or
  `.platform` (run it as root).

`mokutil --test-key` reports the firmware's db, not what the running
kernel loaded: a certificate added to db after the last boot is "already
in db" for mokutil, but the kernel uses it only after the next reboot.
`hvpatch check` reports this case as a warning. If the certificate is
still missing from `.platform` after a reboot, look for "Problem loading
X.509 certificate" in the boot log, and check dbx and `MokIgnoreDB`. `mokutil --db` may also
not list every entry; `efi-readvar -v db` (package `efitools`) shows all
of them.

Risk: the firmware trusts db for every EFI binary, not only for modules.
Use a dedicated module-signing certificate in db. Never use a key that
signs bootloaders. Do not put the project's module key
(`project-keys/module-cert.der`) into db: the pipeline uses it unattended,
and in db a stolen key could sign a bootloader. Build with your own keys
instead.

Dependency: the kernel trusts db for modules only through an out-of-tree
patch (Ubuntu SAUCE "lockdown/KEYS: Make use of platform keyring",
`debian/patches/0016-...` in proxmox-kernel; present in 7.0 and 7.3).
Mainline kernels without it reject such modules ("Key was rejected by
service"). Check `debian/patches/series` again when a new kernel series is
added.

## If a key leaks

- **Manifest key:** remove its public key from all nodes immediately
  (Ansible), publish with a new key, and treat everything signed after the
  suspected leak as untrusted. A revocation list signed with a leaked key
  proves nothing.
- **Module key:** on Secure Boot nodes, delete its MOK (or remove it from
  the UEFI db); build and publish new levels with a new key. Nodes still
  verify manifests, so a leaked module key alone does not get code loaded
  through hvpatch.

## The project's keys

Project builds are published at <https://mirror.prepaid-host.io/hvpatch/>.
Their keys are in [`project-keys/`](../project-keys/) in this repository; check that the
mirror serves the same:

| Key | File | Fingerprint |
| --- | --- | --- |
| Manifest key (minisign, Ed25519) | `project-keys/manifest.pub` | key id `64C12AABF4A1E0D4` |
| Module key (X.509, RSA 4096, until 2036) | `project-keys/module-cert.der` | SHA-256 `65:21:D8:87:79:53:C4:AF:5C:50:EC:8F:68:65:68:DB:9B:04:E0:32:2A:4F:8C:23:BB:A6:42:24:82:66:E6:AE` |

Project builds are made by the unattended pipeline (docs/pipeline.md): both
keys are Kubernetes secrets of the build cluster, the module key mounted
only into the signing container, the manifest key only into the publish
container; the build container and the mirror have neither. Whoever
controls that cluster could sign for every node that trusts this key; if
that is not acceptable for you, build with your own keys. Secure Boot nodes
enroll `module-cert.der` as MOK (`hvpatch mok enroll`). Do not put it into
the UEFI db (see "UEFI db instead of MOK").
