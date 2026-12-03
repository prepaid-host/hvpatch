//! Notifications through the Proxmox VE notification system.
//!
//! After `apply`, `boot` and `revert` the agent compares the status with
//! the one it last reported and, if something that matters changed, mails a
//! summary to root with sendmail. Proxmox VE turns mail for root into a
//! `system-mail` notification event and routes it to the targets configured
//! under Datacenter > Notifications (mail, SMTP, Gotify, webhook). Calling
//! the notification system's Perl API directly is not a supported interface.
//!
//! A failed notification never affects a livepatch: it is logged, and the
//! next run tries again because the last reported status is only saved
//! after sendmail accepted the message.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::report::StatusReport;

/// What a notification is about, reduced to the facts worth a message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub kernel: String,
    pub level: Option<u32>,
    pub held: bool,
    pub transition: bool,
    pub covered: BTreeSet<String>,
    /// CVE id -> package that fixes it, if known.
    pub not_covered: BTreeMap<String, Option<String>>,
    pub newer_kernel: Option<String>,
    pub superseded_by: Option<String>,
    /// last_error while the last operation failed.
    pub failed: Option<String>,
    /// level -> reason.
    pub quarantined: BTreeMap<u32, String>,
    pub expired: bool,
}

impl Snapshot {
    pub fn of(r: &StatusReport) -> Self {
        Self {
            kernel: r.kernel.clone(),
            level: r.active.as_ref().and_then(|a| a.level),
            held: r.held,
            transition: r.active.as_ref().is_some_and(|a| a.transition),
            covered: r.covered.iter().cloned().collect(),
            not_covered: r.not_covered.iter().map(|n| (n.id.clone(), n.fixed_in.clone())).collect(),
            newer_kernel: r.newer_kernel_installed.clone(),
            superseded_by: r.manifest.as_ref().and_then(|m| m.superseded_by_kernel.clone()),
            failed: (r.phase == crate::state::Phase::Failed)
                .then(|| r.last_error.clone().unwrap_or_else(|| "unknown error".into())),
            quarantined: r.quarantined.iter().map(|q| (q.level, q.reason.clone())).collect(),
            expired: r.manifest.as_ref().is_some_and(|m| m.expired),
        }
    }
}

/// Subject and body, or None if nothing worth a message changed.
pub fn message(host: &str, prev: &Snapshot, cur: &Snapshot) -> Option<(String, String)> {
    let mut lines = Vec::new();
    let mut subject = None;
    let mut first = |s: String| {
        if subject.is_none() {
            subject = Some(s);
        }
    };
    let same_kernel = prev.kernel == cur.kernel;

    if let Some(e) = cur.failed.as_ref().filter(|e| prev.failed.as_ref() != Some(*e)) {
        first("livepatch operation FAILED".into());
        lines.push(format!("The last operation failed and was backed out: {e}"));
    }
    if cur.transition && !prev.transition {
        first("livepatch transition not finished".into());
        lines.push("A livepatch transition has not finished; see `hvpatch status`.".into());
    }
    for (level, reason) in &cur.quarantined {
        if !(same_kernel && prev.quarantined.contains_key(level)) {
            first(format!("level {level} quarantined"));
            lines.push(format!(
                "Level {level} is quarantined ({reason}): the timer will not load it again; `hvpatch apply` retries it."
            ));
        }
    }
    if !same_kernel && !prev.kernel.is_empty() {
        lines.push(format!("Now running kernel {} (was {}).", cur.kernel, prev.kernel));
    }
    if cur.level != prev.level || !same_kernel {
        match cur.level {
            Some(l) => {
                first(format!("livepatch level {l} active ({})", cur.kernel));
                let was = match prev.level.filter(|_| same_kernel) {
                    Some(p) => format!(" (was level {p})"),
                    None => String::new(),
                };
                lines.push(format!("Livepatch level {l} is active on {}{was}.", cur.kernel));
            }
            // A node that never had a livepatch is not worth a message.
            None if prev.level.is_some() || (!same_kernel && !prev.kernel.is_empty()) => {
                first(format!("no livepatch active ({})", cur.kernel));
                lines.push(if cur.held {
                    "No livepatch is active: the node is on hold after `hvpatch revert`.".into()
                } else {
                    format!("No livepatch is active on {}.", cur.kernel)
                });
            }
            None => {}
        }
    }
    let new_cves: Vec<_> = cur.covered.iter().filter(|c| !same_kernel || !prev.covered.contains(*c)).cloned().collect();
    if !new_cves.is_empty() {
        lines.push(format!("Fixed live: {}", new_cves.join(", ")));
    }
    let reboot: Vec<_> = cur
        .not_covered
        .iter()
        .filter(|(id, _)| !same_kernel || !prev.not_covered.contains_key(*id))
        .map(|(id, fixed)| match fixed {
            Some(k) => format!("{id} (fixed in {k})"),
            None => id.clone(),
        })
        .collect();
    if !reboot.is_empty() {
        first("reboot needed".into());
        lines.push(format!("Not fixable by livepatch, needs a reboot into a fixed kernel: {}", reboot.join(", ")));
    }
    if let Some(k) = cur.superseded_by.as_ref().filter(|k| prev.superseded_by.as_ref() != Some(*k)) {
        first("reboot needed".into());
        lines.push(format!("Kernel {k} is available and contains all fixes natively."));
    }
    if let Some(k) = cur.newer_kernel.as_ref().filter(|k| prev.newer_kernel.as_ref() != Some(*k)) {
        first("reboot needed".into());
        lines.push(format!("Kernel {k} is installed but not running: boot it in the next maintenance window."));
    }
    if cur.expired && !(same_kernel && prev.expired) {
        first("manifest expired".into());
        lines.push(
            "The manifest of the active level has expired; the repository has not published a renewed one.".into(),
        );
    }
    if lines.is_empty() {
        return None;
    }
    let subject = format!("hvpatch on {host}: {}", subject.unwrap_or_else(|| "status changed".into()));
    let mut body = lines.join("\n");
    body.push_str("\n\n`hvpatch status` on the node shows the details.\n");
    Some((one_line(&subject), body))
}

fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// Mail the message to `to` with sendmail. Waits at most `timeout`.
pub fn send(sendmail: &Path, to: &str, subject: &str, body: &str, timeout: Duration) -> Result<()> {
    if to.is_empty() || to.starts_with('-') || !to.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b)) {
        bail!("notify_to {to:?} is not a plain mail address or user name");
    }
    let mut mail = String::new();
    let _ = write!(
        mail,
        "To: {to}\nSubject: {}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\
         Content-Transfer-Encoding: 8bit\nAuto-Submitted: auto-generated\n\n{body}",
        one_line(subject)
    );
    let mut child = Command::new(sendmail)
        .args(["-oi", "--", to])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", sendmail.display()))?;
    child.stdin.take().context("sendmail stdin")?.write_all(mail.as_bytes())?;
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{} did not finish within {} s", sendmail.display(), timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if !status.success() {
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut e, &mut err);
        }
        bail!("{} failed with {status}: {}", sendmail.display(), err.trim());
    }
    Ok(())
}

/// Short host name, as Proxmox VE shows it.
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .and_then(|h| h.trim().split('.').next().map(str::to_owned))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// Send a message if the status changed since the last one; remember it.
/// Returns the subject of the message sent, if any.
pub fn on_change(cfg: &Config, report: &StatusReport, host: &str) -> Result<Option<String>> {
    let path = cfg.notify_state_file();
    let prev: Snapshot = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Snapshot::default(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let cur = Snapshot::of(report);
    if cur == prev {
        return Ok(None);
    }
    let sent = match message(host, &prev, &cur) {
        Some((subject, body)) => {
            send(&cfg.sendmail, &cfg.notify_to, &subject, &body, Duration::from_secs(60))?;
            Some(subject)
        }
        None => None,
    };
    crate::state::write_atomic(&path, &serde_json::to_vec_pretty(&cur)?)?;
    Ok(sent)
}

/// The full current status as a message, for `hvpatch notify test`.
pub fn test_message(report: &StatusReport, host: &str) -> (String, String) {
    let (_, body) = message(host, &Snapshot::default(), &Snapshot::of(report))
        .unwrap_or_else(|| (String::new(), "No livepatch is active and nothing needs attention.\n".into()));
    (format!("hvpatch on {host}: test notification"), format!("This is a test of the hvpatch notification.\n\n{body}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(level: Option<u32>) -> Snapshot {
        Snapshot { kernel: "7.0.14-31-pve".into(), level, ..Default::default() }
    }

    #[test]
    fn nothing_changed_nothing_sent() {
        let s = snap(Some(3));
        assert!(message("pve1", &s, &s).is_none());
        assert!(
            message("pve1", &Snapshot::default(), &Snapshot { kernel: "k".into(), ..Default::default() }).is_none()
        );
    }

    #[test]
    fn new_level_lists_only_new_cves() {
        let mut prev = snap(Some(3));
        prev.covered = ["CVE-1".to_string()].into();
        let mut cur = snap(Some(4));
        cur.covered = ["CVE-1".to_string(), "CVE-2".to_string()].into();
        let (subject, body) = message("pve1", &prev, &cur).unwrap();
        assert_eq!(subject, "hvpatch on pve1: livepatch level 4 active (7.0.14-31-pve)");
        assert!(body.contains("Livepatch level 4 is active on 7.0.14-31-pve (was level 3)."), "{body}");
        assert!(body.contains("Fixed live: CVE-2\n"), "{body}");
    }

    #[test]
    fn failure_comes_first_and_only_once() {
        let prev = snap(Some(3));
        let mut cur = snap(Some(3));
        cur.failed = Some("hook x failed".into());
        cur.quarantined = [(4, "post-check failed".to_string())].into();
        let (subject, body) = message("pve1", &prev, &cur).unwrap();
        assert_eq!(subject, "hvpatch on pve1: livepatch operation FAILED");
        assert!(body.contains("Level 4 is quarantined (post-check failed)"), "{body}");
        assert!(message("pve1", &cur, &cur).is_none());
    }

    #[test]
    fn reboot_reasons_and_revert() {
        let prev = snap(Some(3));
        let mut cur = snap(None);
        cur.held = true;
        cur.newer_kernel = Some("7.0.14-32-pve".into());
        cur.not_covered = [("CVE-9".to_string(), Some("7.0.14-32-pve".to_string()))].into();
        let (subject, body) = message("pve1", &prev, &cur).unwrap();
        assert_eq!(subject, "hvpatch on pve1: no livepatch active (7.0.14-31-pve)");
        assert!(body.contains("on hold after `hvpatch revert`"), "{body}");
        assert!(body.contains("CVE-9 (fixed in 7.0.14-32-pve)"), "{body}");
        assert!(body.contains("Kernel 7.0.14-32-pve is installed"), "{body}");
    }

    #[test]
    fn reboot_into_new_kernel() {
        let mut prev = snap(Some(3));
        prev.covered = ["CVE-1".to_string()].into();
        let cur = Snapshot { kernel: "7.0.14-32-pve".into(), ..Default::default() };
        let (subject, body) = message("pve1", &prev, &cur).unwrap();
        assert_eq!(subject, "hvpatch on pve1: no livepatch active (7.0.14-32-pve)");
        assert!(body.contains("Now running kernel 7.0.14-32-pve (was 7.0.14-31-pve)."), "{body}");
    }

    #[test]
    fn subject_has_no_line_breaks() {
        let mut cur = snap(Some(1));
        cur.kernel = "evil\nBcc: x".into();
        let (subject, _) = message("pve1", &Snapshot::default(), &cur).unwrap();
        assert!(!subject.contains('\n'));
    }

    #[test]
    fn send_pipes_a_mail_and_checks_the_address() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("mail");
        let fake = t.path().join("sendmail");
        std::fs::write(&fake, format!("#!/bin/sh\necho \"$@\" > {0}.args\ncat > {0}\n", out.display())).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        send(&fake, "root", "hvpatch on pve1: x", "body\n", Duration::from_secs(10)).unwrap();
        let mail = std::fs::read_to_string(&out).unwrap();
        assert!(mail.starts_with("To: root\nSubject: hvpatch on pve1: x\n"), "{mail}");
        assert!(mail.ends_with("\n\nbody\n"), "{mail}");
        assert_eq!(std::fs::read_to_string(t.path().join("mail.args")).unwrap(), "-oi -- root\n");
        assert!(send(&fake, "-froot", "s", "b", Duration::from_secs(10)).is_err());
        assert!(send(&fake, "root\nBcc: x", "s", "b", Duration::from_secs(10)).is_err());

        let failing = t.path().join("failing");
        std::fs::write(&failing, "#!/bin/sh\ncat >/dev/null\necho nope >&2\nexit 75\n").unwrap();
        std::fs::set_permissions(&failing, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = send(&failing, "root", "s", "b", Duration::from_secs(10)).unwrap_err().to_string();
        assert!(e.contains("nope"), "{e}");
    }

    fn status(level: u32, covered: &[&str]) -> StatusReport {
        StatusReport {
            kernel: "7.0.14-31-pve".into(),
            kernel_build_id: None,
            ring: "stable".into(),
            phase: crate::state::Phase::Active,
            held: false,
            highest_accepted: level,
            active: Some(crate::report::ActiveInfo {
                module: format!("klp_hvp_7_0_14_31_p{level}"),
                level: Some(level),
                transition: false,
                functions: vec![],
            }),
            foreign_patches: vec![],
            manifest: None,
            covered: covered.iter().map(|c| c.to_string()).collect(),
            not_covered: vec![],
            reboot_required: false,
            reboot_reasons: vec![],
            newer_kernel_installed: None,
            last_error: None,
            hints: vec![],
            quarantined: vec![],
        }
    }

    #[test]
    fn on_change_sends_once_and_retries_after_a_failure() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let fake = t.path().join("sendmail");
        let count = t.path().join("count");
        std::fs::write(&fake, format!("#!/bin/sh\ncat >/dev/null\necho x >> {}\n", count.display())).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = Config { state_dir: t.path().into(), sendmail: fake.clone(), ..Default::default() };
        let sent = || std::fs::read_to_string(&count).map(|s| s.lines().count()).unwrap_or(0);

        let r = status(3, &["CVE-1"]);
        assert_eq!(
            on_change(&cfg, &r, "pve1").unwrap().as_deref(),
            Some("hvpatch on pve1: livepatch level 3 active (7.0.14-31-pve)")
        );
        assert_eq!(on_change(&cfg, &r, "pve1").unwrap(), None);
        assert_eq!(sent(), 1);

        // sendmail fails: nothing is remembered, the next run tries again.
        cfg.sendmail = t.path().join("missing");
        let r = status(4, &["CVE-1", "CVE-2"]);
        assert!(on_change(&cfg, &r, "pve1").is_err());
        cfg.sendmail = fake;
        assert!(on_change(&cfg, &r, "pve1").unwrap().is_some());
        assert_eq!(sent(), 2);
    }
}
