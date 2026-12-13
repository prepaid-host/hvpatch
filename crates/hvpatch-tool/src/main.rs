//! Build-side tooling. Used by the pipeline scripts in `builder/`.

mod catalog;
mod cvescan;
mod gate;
mod kconfig;
mod statuspage;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use jiff::{SignedDuration, Timestamp};
use klp_core::manifest::{FORMAT_VERSION, Manifest, RINGS};
use klp_core::naming;
use klp_core::revocation::{RevocationList, Revoked};
use klp_core::sig::{SecretKey, TrustStore};
use sha2::{Digest, Sha256};

#[derive(Parser)]
#[command(name = "hvpatch-tool", version, about = "Build-side tooling for hvpatch")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a manifest signing key (minisign-compatible public key).
    Keygen {
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    /// Sign a file; writes <file>.minisig.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "")]
        trusted_comment: String,
        file: PathBuf,
    },
    /// Verify <file>.minisig against one or more public keys.
    Verify {
        #[arg(long = "pubkey", required = true)]
        pubkeys: Vec<PathBuf>,
        file: PathBuf,
    },
    /// Print the module name for a kernel release and level.
    ModuleName {
        #[arg(long)]
        kernel: String,
        #[arg(long)]
        level: u32,
    },
    /// Compare the build tree's .config with the shipped /boot/config-<kver>.
    ConfigCheck {
        #[arg(long)]
        built: PathBuf,
        #[arg(long)]
        shipped: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Lint catalog entries (stage 0), optionally comparing patch-ids with upstream.
    Lint {
        #[arg(long, default_value = "catalog")]
        catalog: PathBuf,
        /// Upstream kernel git checkout, or a directory of `<sha>.diff`
        /// files, for the patch-id comparison.
        #[arg(long)]
        upstream: Option<PathBuf>,
        /// Report `reviewed_by: ["pending-review"]` as a note instead of a
        /// problem. For test builds of draft branches only.
        #[arg(long)]
        allow_pending_review: bool,
    },
    /// Resolve the catalog for one kernel: which patches go into the module.
    Resolve {
        #[arg(long, default_value = "catalog")]
        catalog: PathBuf,
        #[arg(long)]
        kernel: String,
        /// Patched kernel source tree to test-apply patches against.
        #[arg(long)]
        tree: Option<PathBuf>,
        /// Report patches that do not apply to this kernel as "not covered"
        /// instead of failing. Patches that conflict with each other are a
        /// catalog defect and always fail.
        #[arg(long)]
        allow_conflicts: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Gate A: check a built module against the shipped kernel's artifacts.
    GateA {
        #[arg(long)]
        module: PathBuf,
        #[arg(long)]
        kernel: String,
        #[arg(long)]
        expected_name: Option<String>,
        #[arg(long)]
        system_map: PathBuf,
        #[arg(long)]
        symvers: PathBuf,
        #[arg(long)]
        modules_dir: Option<PathBuf>,
        /// Patched functions from `objtool klp diff` (object:function per line).
        #[arg(long)]
        functions: Option<PathBuf>,
        /// Resolved catalog; requires the patched functions to equal the
        /// reviewed `functions` of its entries.
        #[arg(long)]
        resolved: Option<PathBuf>,
        /// `objtool klp diff` log; with --originals, every changed function
        /// must have an ftrace location in its original object.
        #[arg(long, requires = "originals")]
        diff_log: Option<PathBuf>,
        /// Original objects named in the diff log (klp-build's klp-tmp/1-orig in 7.3, klp-tmp/orig in 6.19/7.0).
        #[arg(long, requires = "diff_log")]
        originals: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a manifest for a built and signed module.
    Manifest {
        #[arg(long)]
        resolved: PathBuf,
        #[arg(long)]
        module: PathBuf,
        #[arg(long)]
        level: u32,
        #[arg(long)]
        ring: String,
        /// GNU build-id of the shipped vmlinux (fetch-shipped.sh reads it from
        /// the vmlinuz; the QEMU stage confirms it). Agents refuse manifests
        /// without one.
        #[arg(long)]
        build_id: String,
        /// Patched functions from `objtool klp diff` (object:function per line).
        #[arg(long)]
        functions: PathBuf,
        #[arg(long, default_value_t = 30)]
        valid_days: i64,
        #[arg(long)]
        superseded_by: Option<String>,
        #[arg(long)]
        builder_image: Option<String>,
        #[arg(long)]
        catalog_commit: Option<String>,
        /// Do not compare the patched functions with the catalog. Only for
        /// pull request test builds with draft entries whose functions the
        /// build is to find (never published, throwaway key).
        #[arg(long)]
        no_function_check: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Split a signed module into content and PKCS#7 signature (to verify
    /// it against the certificate with openssl).
    SplitModuleSig {
        #[arg(long)]
        module: PathBuf,
        #[arg(long)]
        content: PathBuf,
        #[arg(long)]
        pkcs7: PathBuf,
    },
    /// Check a manifest against the build output before signing it.
    CheckManifest {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        resolved: PathBuf,
        #[arg(long)]
        module: PathBuf,
        /// qemu.ok from qemu-test.sh: kernel, module hash and build-id must match.
        #[arg(long)]
        qemu_ok: Option<PathBuf>,
    },
    /// Re-issue a manifest for another ring (promotion), same module and level.
    Promote {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        ring: String,
        #[arg(long)]
        out: PathBuf,
        /// Also set a fresh expiry, this many days from now (default: keep it).
        #[arg(long)]
        valid_days: Option<i64>,
    },
    /// Re-issue a manifest with a later expiry: same ring, module, level and
    /// build time (agents count `delay_hours` from the build time).
    Renew {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value_t = 30)]
        valid_days: i64,
        #[arg(long)]
        out: PathBuf,
    },
    /// List kernel CVEs that affect a Proxmox kernel and are not in the
    /// catalog, by priority (P0 known exploited or critical and reachable
    /// from a guest, P1 high or likely exploited or guest-reachable, P2).
    CveScan {
        /// Checkout of git.kernel.org/pub/scm/linux/security/vulns.git.
        #[arg(long)]
        vulns: PathBuf,
        /// Proxmox kernel release, e.g. 7.3.5-1-pve.
        #[arg(long)]
        kernel: String,
        /// Upstream version the kernel is based on (default: from the
        /// release, 7.3.5-1-pve -> 7.3.5).
        #[arg(long)]
        upstream_version: Option<String>,
        #[arg(long, default_value = "catalog")]
        catalog: PathBuf,
        /// CISA KEV catalog (known_exploited_vulnerabilities.json).
        #[arg(long)]
        kev: Option<PathBuf>,
        /// FIRST EPSS scores (CSV: cve,epss,percentile).
        #[arg(long)]
        epss: Option<PathBuf>,
        /// Commit messages of the kernel tree, one NUL-separated block per
        /// commit with the hash first (`git log --format='%x00%H%n%B'`; plain
        /// `%B` breaks revert handling): fixes whose mainline commit they name
        /// are already contained. Needed for 7.0, whose Ubuntu base backports
        /// fixes.
        #[arg(long)]
        contained: Option<PathBuf>,
        /// C files of the built kernel tree that the build did not compile,
        /// one per line (builder/not-built.py): a CVE whose C files are all
        /// listed is left out, because that code is not in this kernel.
        #[arg(long)]
        not_built: Option<PathBuf>,
        /// Only P0, or P0 and P1.
        #[arg(long, value_parser = ["P0", "P1", "P2"], default_value = "P2")]
        max_priority: String,
        /// Write catalog entry drafts (meta.yaml) for the findings here.
        #[arg(long)]
        drafts: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Write a static HTML overview of a repository (rings per kernel,
    /// CVEs fixed live, what needs a reboot, revoked levels).
    StatusPage {
        /// Repository root (the directory that holds v1/).
        #[arg(long)]
        repo: PathBuf,
        #[arg(long, default_value = "Kernel livepatches")]
        title: String,
        /// Link to the project (setup and sources); https:// only.
        #[arg(long)]
        project_url: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Add a module to the revocation list (created if missing; the
    /// sequence goes up). Sign the result with `sign` afterwards.
    Revoke {
        /// revoked.json to update in place.
        #[arg(long)]
        list: PathBuf,
        /// The published module file.
        #[arg(long)]
        module: PathBuf,
        #[arg(long)]
        kernel: String,
        #[arg(long)]
        level: u32,
        #[arg(long)]
        reason: String,
    },
    /// Publish the revocation list again with sequence + 1 and the current
    /// time (same entries). Agents refuse new loads when the list is older
    /// than `revocation_max_age_days`. Sign the result with `sign`.
    ReissueRevocations {
        /// revoked.json to update in place; it must exist.
        #[arg(long)]
        list: PathBuf,
    },
    /// Check that `--list` (unsigned or signed, the signature is not looked
    /// at) parses, validates and has a sequence below the publisher cap
    /// (1e12), and print the sequence. For CI on rings/revoked.json.
    CheckRevocations {
        #[arg(long)]
        list: PathBuf,
    },
    /// Add to `--list` every revoked module of the `--from` lists that it
    /// lacks (sequence becomes the highest of all) and print how many were
    /// added. Lists with a sequence of 1e12 or more are refused. For rings.sh: the list it publishes must never drop a module
    /// revoked earlier, whatever the mirror served. Entries are never
    /// removed. Re-issue and sign afterwards.
    MergeRevocations {
        /// revoked.json to update in place; it must exist.
        #[arg(long)]
        list: PathBuf,
        /// Lists to take entries from (unsigned is fine; they must parse
        /// and validate). Repeatable.
        #[arg(long = "from", required = true, num_args = 1..)]
        from: Vec<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("hvpatch-tool: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn read(p: &Path) -> Result<Vec<u8>> {
    std::fs::read(p).with_context(|| format!("reading {}", p.display()))
}

fn write(p: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(p, data).with_context(|| format!("writing {}", p.display()))
}

fn sig_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(".minisig");
    s.into()
}

fn run(cli: Cli) -> Result<bool> {
    match cli.cmd {
        Cmd::Keygen { secret, public } => {
            if secret.exists() {
                bail!("{} exists; refusing to overwrite a key", secret.display());
            }
            let k = SecretKey::generate()?;
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&secret)?;
                f.write_all(k.to_file_string().as_bytes())?;
            }
            write(&public, k.public_key_file().as_bytes())?;
            println!("key id {}: secret {} (mode 0600), public {}", k.key_id(), secret.display(), public.display());
            Ok(true)
        }
        Cmd::Sign { key, trusted_comment, file } => {
            let k = SecretKey::from_file_string(&String::from_utf8(read(&key)?)?)?;
            let data = read(&file)?;
            let tc = if trusted_comment.is_empty() {
                format!(
                    "timestamp:{}\tfile:{}",
                    Timestamp::now().as_second(),
                    file.file_name().unwrap_or_default().to_string_lossy()
                )
            } else {
                trusted_comment
            };
            write(&sig_path(&file), k.sign(&data, &tc)?.as_bytes())?;
            Ok(true)
        }
        Cmd::Verify { pubkeys, file } => {
            let mut store = TrustStore::default();
            for p in &pubkeys {
                store.add(&p.display().to_string(), &String::from_utf8(read(p)?)?)?;
            }
            let sig = String::from_utf8(read(&sig_path(&file))?)?;
            let k = store.verify(&read(&file)?, &sig)?;
            println!("good signature by {} ({})", k.name, k.key_id);
            Ok(true)
        }
        Cmd::ModuleName { kernel, level } => {
            println!("{}", naming::module_name(&kernel, level));
            Ok(true)
        }
        Cmd::ConfigCheck { built, shipped, json } => {
            let b = kconfig::parse(&String::from_utf8_lossy(&read(&built)?));
            let s = kconfig::parse(&String::from_utf8_lossy(&read(&shipped)?));
            let r = kconfig::compare(&b, &s);
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                for p in &r.problems {
                    println!("PROBLEM {p}");
                }
                for d in &r.diffs {
                    println!(
                        "{} {}: built={} shipped={}",
                        if d.toolchain { "TOOLCHAIN" } else { "CONFIG   " },
                        d.key,
                        d.built.as_deref().unwrap_or("(unset)"),
                        d.shipped.as_deref().unwrap_or("(unset)")
                    );
                }
                println!("{}", if r.ok { "config and toolchain match" } else { "MISMATCH: do not build" });
            }
            Ok(r.ok)
        }
        Cmd::Lint { catalog: dir, upstream, allow_pending_review } => {
            let entries = catalog::load(&dir)?;
            let mut ok = true;
            for l in &entries {
                let mut problems = catalog::lint(l);
                if let Some(p) = catalog::pending_review(l) {
                    if allow_pending_review {
                        println!("{}: note: {p}", l.entry.id);
                    } else {
                        problems.push(p);
                    }
                }
                if let Some(up) = &upstream
                    && let Some(p) = catalog::check_patch_id(l, up)?
                {
                    if l.entry.reason.trim().is_empty() {
                        problems.push(p);
                    } else {
                        println!("{}: note: {p}", l.entry.id);
                    }
                }
                for p in &problems {
                    println!("{}: {p}", l.entry.id);
                }
                ok &= problems.is_empty();
            }
            println!("{} entries, {}", entries.len(), if ok { "ok" } else { "problems found" });
            Ok(ok)
        }
        Cmd::Resolve { catalog: dir, kernel, tree, allow_conflicts, out } => {
            let entries = catalog::load(&dir)?;
            let r = catalog::resolve(&entries, &kernel, tree.as_deref(), allow_conflicts)?;
            let json = serde_json::to_string_pretty(&r)? + "\n";
            match out {
                Some(p) => write(&p, json.as_bytes())?,
                None => print!("{json}"),
            }
            Ok(true)
        }
        Cmd::GateA {
            module,
            kernel,
            expected_name,
            system_map,
            symvers,
            modules_dir,
            functions,
            resolved,
            diff_log,
            originals,
            json,
        } => {
            let r = gate::run(&gate::Inputs {
                module: &module,
                kernel_release: &kernel,
                expected_name: expected_name.as_deref(),
                system_map: &system_map,
                symvers: &symvers,
                modules_dir: modules_dir.as_deref(),
                functions: functions.as_deref(),
                resolved: resolved.as_deref(),
                diff_log: diff_log.as_deref(),
                originals: originals.as_deref(),
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                for e in &r.errors {
                    println!("ERROR   {e}");
                }
                for w in &r.warnings {
                    println!("warning {w}");
                }
                println!(
                    "gate A {}: {} modversions, {} klp symbols, {} functions checked{}",
                    if r.ok { "passed" } else { "FAILED" },
                    r.checked_versions,
                    r.checked_klp_symbols,
                    r.checked_functions,
                    if r.compared_with_catalog { ", equal to the reviewed catalog" } else { "" }
                );
                if r.checked_ftrace > 0 {
                    println!("gate A: ftrace location checked for {} patched functions", r.checked_ftrace);
                }
            }
            Ok(r.ok)
        }
        Cmd::Manifest {
            resolved,
            module,
            level,
            ring,
            build_id,
            functions,
            valid_days,
            superseded_by,
            builder_image,
            catalog_commit,
            no_function_check,
            out,
        } => {
            let r: catalog::Resolved = serde_json::from_slice(&read(&resolved)?).context("parsing resolved catalog")?;
            if r.fixes.is_empty() {
                bail!("the resolved catalog contains no fixes; nothing to publish");
            }
            let bytes = read(&module)?;
            if !klp_core::elf::has_module_signature(&bytes) {
                bail!("{} is not signed (scripts/sign-file); sign before creating the manifest", module.display());
            }
            let info = klp_core::elf::parse_modinfo(&bytes)?;
            let module_name = info.name().context("module has no name")?.to_owned();
            if module_name != naming::module_name(&r.kernel, level) {
                bail!(
                    "module name {module_name} does not match level {level} (expected {})",
                    naming::module_name(&r.kernel, level)
                );
            }
            let fixes = r.fixes.clone();
            let diff = gate::read_function_list(&functions)?;
            let reviewed: Vec<String> = fixes.iter().flat_map(|f| f.functions.iter().cloned()).collect();
            let errs = gate::compare_function_sets(&diff, &reviewed);
            if !errs.is_empty() && !no_function_check {
                bail!("module and catalog disagree:\n  {}", errs.join("\n  "));
            }
            let built = Timestamp::now();
            let m = Manifest {
                format: FORMAT_VERSION,
                kernel: r.kernel.clone(),
                kernel_build_id: Some(build_id.to_lowercase()),
                level,
                ring,
                module: module.file_name().context("module path")?.to_string_lossy().into_owned(),
                module_name,
                sha256: hex::encode(Sha256::digest(&bytes)),
                built,
                expires: built + SignedDuration::from_hours(24 * valid_days),
                fixes,
                not_covered: r.not_covered.clone(),
                superseded_by_kernel: superseded_by,
                builder_image,
                catalog_commit,
                states: r.states.clone(),
            };
            m.validate()?;
            write(&out, m.to_json_pretty().as_bytes())?;
            Ok(true)
        }
        Cmd::SplitModuleSig { module, content, pkcs7 } => {
            let bytes = read(&module)?;
            let s = klp_core::elf::split_module_signature(&bytes)?;
            write(&content, s.content)?;
            write(&pkcs7, s.pkcs7)?;
            Ok(true)
        }
        Cmd::CheckManifest { manifest, resolved, module, qemu_ok } => {
            let errs = check_manifest(&manifest, &resolved, &module, qemu_ok.as_deref())?;
            for e in &errs {
                println!("ERROR   {e}");
            }
            println!(
                "manifest {}",
                if errs.is_empty() { "matches the build output" } else { "does NOT match the build output" }
            );
            Ok(errs.is_empty())
        }
        Cmd::Promote { manifest, ring, out, valid_days } => {
            if !RINGS.contains(&ring.as_str()) {
                bail!("unknown ring {ring}");
            }
            let mut m = Manifest::from_json(&read(&manifest)?)?;
            refuse_expired(&m)?;
            let from = RINGS.iter().position(|r| *r == m.ring).unwrap();
            let to = RINGS.iter().position(|r| *r == ring).unwrap();
            if to <= from {
                bail!("promotion goes canary -> early -> stable; {} -> {ring} is not a promotion", m.ring);
            }
            m.ring = ring;
            if let Some(days) = valid_days {
                m.expires = renewed_expiry(&m, days)?;
            }
            m.validate()?;
            write(&out, m.to_json_pretty().as_bytes())?;
            Ok(true)
        }
        Cmd::Renew { manifest, valid_days, out } => {
            let mut m = Manifest::from_json(&read(&manifest)?)?;
            refuse_expired(&m)?;
            m.expires = renewed_expiry(&m, valid_days)?;
            m.validate()?;
            write(&out, m.to_json_pretty().as_bytes())?;
            Ok(true)
        }
        Cmd::CveScan {
            vulns,
            kernel,
            upstream_version,
            catalog,
            kev,
            epss,
            contained,
            not_built,
            max_priority,
            drafts,
            json,
        } => {
            let upstream = upstream_version
                .unwrap_or_else(|| naming::package_version(&kernel).split('-').next().unwrap_or_default().to_owned());
            let known: std::collections::HashSet<String> =
                catalog::load(&catalog)?.into_iter().map(|l| l.entry.id).collect();
            let feeds = cvescan::Feeds {
                kev: kev.as_deref().map(cvescan::load_kev).transpose()?.unwrap_or_default(),
                epss: epss.as_deref().map(cvescan::load_epss).transpose()?.unwrap_or_default(),
                contained: match &contained {
                    Some(p) => cvescan::commit_ids(&String::from_utf8_lossy(&read(p)?)),
                    None => Default::default(),
                },
            };
            let mut findings = cvescan::scan(&vulns, &upstream, &known, &feeds)?;
            let mut left_out = None;
            if let Some(p) = &not_built {
                let nb = cvescan::load_not_built(&String::from_utf8_lossy(&read(p)?));
                let before = findings.len();
                findings.retain(|f| !cvescan::not_built(f, &nb));
                left_out = Some(before - findings.len());
            }
            findings.retain(|f| f.priority <= max_priority);
            if let Some(dir) = &drafts {
                for f in &findings {
                    let d = dir.join(&f.id);
                    if d.exists() {
                        continue;
                    }
                    std::fs::create_dir_all(&d)?;
                    write(&d.join("meta.yaml"), cvescan::draft_meta(f).as_bytes())?;
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else {
                for f in &findings {
                    println!(
                        "{} {:<16} {:>4} {:<3} {:<2} {}{}",
                        f.priority,
                        f.id,
                        f.cvss.map(|c| format!("{c:.1}")).unwrap_or_else(|| "-".into()),
                        if f.kev { "KEV" } else { "" },
                        if f.hypervisor_relevant { "HV" } else { "" },
                        f.title,
                        f.fixed_upstream_stable
                            .as_deref()
                            .map(|v| format!(" (upstream stable {v})"))
                            .unwrap_or_default()
                    );
                }
            }
            let count = |p: &str| findings.iter().filter(|f| f.priority == p).count();
            eprintln!(
                "{kernel} (upstream {upstream}): {} not in the catalog: P0 {}, P1 {}, P2 {}{}",
                findings.len(),
                count("P0"),
                count("P1"),
                count("P2"),
                left_out.map(|n| format!(" ({n} more in code this kernel does not build)")).unwrap_or_default()
            );
            Ok(true)
        }
        Cmd::StatusPage { repo, title, project_url, out } => {
            let r = statuspage::load(&repo)?;
            write(&out, statuspage::render(&r, &title, project_url.as_deref(), Timestamp::now()).as_bytes())?;
            println!("{} kernel(s) -> {}", r.kernels.len(), out.display());
            Ok(true)
        }
        Cmd::Revoke { list, module, kernel, level, reason } => {
            let mut l = match std::fs::read(&list) {
                Ok(b) => RevocationList::from_json(&b).with_context(|| format!("reading {}", list.display()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => RevocationList::default(),
                Err(e) => return Err(e).with_context(|| format!("reading {}", list.display())),
            };
            let expected = naming::module_name(&kernel, level);
            let file_name = module.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if file_name != format!("{expected}.ko") {
                bail!("{} is not the module of {kernel} level {level} ({expected}.ko)", module.display());
            }
            let sha = hex::encode(Sha256::digest(read(&module)?));
            let now = Timestamp::now();
            l.revoke(Revoked { sha256: sha.clone(), kernel, level, reason, revoked: now }, now);
            l.validate()?;
            write(&list, l.to_json_pretty().as_bytes())?;
            println!("revoked {sha} ({expected}); list sequence {}", l.sequence);
            Ok(true)
        }
        Cmd::ReissueRevocations { list } => {
            let mut l =
                RevocationList::from_json(&read(&list)?).with_context(|| format!("reading {}", list.display()))?;
            l.check_sequence()?;
            l.reissue(Timestamp::now())?;
            l.validate()?;
            write(&list, l.to_json_pretty().as_bytes())?;
            println!("{}", l.sequence);
            Ok(true)
        }
        Cmd::CheckRevocations { list } => {
            let l = RevocationList::from_json(&read(&list)?).with_context(|| format!("reading {}", list.display()))?;
            l.check_sequence().with_context(|| format!("reading {}", list.display()))?;
            println!("{}", l.sequence);
            Ok(true)
        }
        Cmd::MergeRevocations { list, from } => {
            let load = |p: &Path| -> Result<RevocationList> {
                let l = RevocationList::from_json(&read(p)?)?;
                l.check_sequence()?;
                Ok(l)
            };
            let load = |p: &Path| load(p).with_context(|| format!("reading {}", p.display()));
            let mut l = load(&list)?;
            let mut added = 0;
            for f in &from {
                added += l.merge(&load(f)?);
            }
            l.validate()?;
            write(&list, l.to_json_pretty().as_bytes())?;
            println!("{added}");
            Ok(true)
        }
    }
}

/// Everything in the manifest that the build output can confirm.
fn check_manifest(manifest: &Path, resolved: &Path, module: &Path, qemu_ok: Option<&Path>) -> Result<Vec<String>> {
    let m = Manifest::from_json(&read(manifest)?)?;
    let r: catalog::Resolved = serde_json::from_slice(&read(resolved)?).context("parsing resolved catalog")?;
    let ko = read(module)?;
    let mut errs = Vec::new();

    let file = module.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    if file != m.module {
        errs.push(format!("module file {file} != manifest module {}", m.module));
    }
    if hex::encode(Sha256::digest(&ko)) != m.sha256 {
        errs.push("module SHA-256 differs from the manifest".into());
    }
    let info = klp_core::elf::parse_modinfo(&ko)?;
    if info.name() != Some(m.module_name.as_str()) {
        errs.push(format!("module name {:?} != manifest {:?}", info.name(), m.module_name));
    }
    if info.vermagic_release() != Some(m.kernel.as_str()) {
        errs.push(format!("module vermagic {:?} != manifest kernel {}", info.vermagic_release(), m.kernel));
    }
    if m.module_name != naming::module_name(&m.kernel, m.level) {
        errs.push(format!(
            "level {} and kernel {} give module name {}, manifest says {}",
            m.level,
            m.kernel,
            naming::module_name(&m.kernel, m.level),
            m.module_name
        ));
    }
    if r.kernel != m.kernel {
        errs.push(format!("resolved catalog is for {}, manifest for {}", r.kernel, m.kernel));
    }
    let key = |f: &klp_core::manifest::Fix| {
        let mut fun = f.functions.clone();
        fun.sort();
        (f.id.clone(), fun)
    };
    let mut want: Vec<_> = r.fixes.iter().map(key).collect();
    let mut have: Vec<_> = m.fixes.iter().map(key).collect();
    want.sort();
    have.sort();
    if want != have {
        errs.push("fixes (ids or functions) differ from the resolved catalog".into());
    }
    let mut want: Vec<_> = r.not_covered.iter().map(|n| n.id.clone()).collect();
    let mut have: Vec<_> = m.not_covered.iter().map(|n| n.id.clone()).collect();
    want.sort();
    have.sort();
    if want != have {
        errs.push("not_covered differs from the resolved catalog".into());
    }
    if m.states != r.states {
        errs.push("states differ from the resolved catalog".into());
    }

    if let Some(q) = qemu_ok {
        let text = String::from_utf8(read(q)?)?;
        let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}=")).map(str::to_owned));
        if get("kernel").as_deref() != Some(m.kernel.as_str()) {
            errs.push(format!("qemu.ok kernel {:?} != manifest {}", get("kernel"), m.kernel));
        }
        if get("module_sha256").as_deref() != Some(m.sha256.as_str()) {
            errs.push("qemu.ok was produced for a different module".into());
        }
        if m.kernel_build_id.is_none() {
            errs.push("manifest is not bound to a kernel build-id; agents refuse it".into());
        }
        match (get("build_id"), &m.kernel_build_id) {
            (Some(q), Some(b)) if q.eq_ignore_ascii_case(b) => {}
            (Some(q), Some(b)) => errs.push(format!("manifest build-id {b} != booted kernel {q} (qemu.ok)")),
            (Some(_), None) => errs.push("manifest is not bound to a kernel build-id, but qemu.ok has one".into()),
            (None, _) => errs.push("qemu.ok has no build_id".into()),
        }
    }
    Ok(errs)
}

/// An expired manifest is never re-issued: renewing or promoting it would
/// let an old manifest (one a repository host put back, say) come back to
/// life with a fresh expiry.
fn refuse_expired(m: &Manifest) -> anyhow::Result<()> {
    if m.expires <= Timestamp::now() {
        bail!("the manifest expired at {}; publish a fresh level instead", m.expires);
    }
    Ok(())
}

/// A new expiry `days` from now; it must lie after the current one.
fn renewed_expiry(m: &Manifest, days: i64) -> anyhow::Result<Timestamp> {
    if !(1..=366).contains(&days) {
        bail!("--valid-days must be between 1 and 366");
    }
    let expires = Timestamp::now() + SignedDuration::from_hours(24 * days);
    if expires <= m.expires {
        bail!("the manifest already expires at {}, not before {}", m.expires, expires);
    }
    Ok(expires)
}
