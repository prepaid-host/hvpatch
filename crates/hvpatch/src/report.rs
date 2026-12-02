//! `hvpatch status`: human output, JSON, Prometheus textfile, exit code.

use std::fmt::Write as _;

use anyhow::Result;
use jiff::Timestamp;
use klp_core::manifest::NotCovered;
use klp_core::naming::{is_ours, level_from_module_name};
use serde::Serialize;

use crate::agent::Agent;
use crate::kernel::KernelOps;
use crate::state::{Phase, State};

/// Exit codes of `hvpatch status`, stable for monitoring and Ansible.
pub mod exit {
    pub const OK: i32 = 0;
    pub const REBOOT_REQUIRED: i32 = 10;
    pub const NOT_ACTIVE: i32 = 11;
    pub const EXPIRED: i32 = 12;
    /// Last operation failed, or an operation/transition is in progress.
    pub const FAILED: i32 = 20;
}

#[derive(Debug, Serialize)]
pub struct ActiveInfo {
    pub module: String,
    pub level: Option<u32>,
    pub transition: bool,
    pub functions: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ManifestInfo {
    pub level: u32,
    pub ring: String,
    pub signed_by: String,
    pub built: Timestamp,
    pub expires: Timestamp,
    pub age_days: i64,
    pub expired: bool,
    pub superseded_by_kernel: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct StatusReport {
    pub kernel: String,
    pub kernel_build_id: Option<String>,
    pub ring: String,
    pub phase: Phase,
    pub held: bool,
    pub highest_accepted: u32,
    pub active: Option<ActiveInfo>,
    pub foreign_patches: Vec<String>,
    pub manifest: Option<ManifestInfo>,
    pub covered: Vec<String>,
    pub not_covered: Vec<NotCovered>,
    pub reboot_required: bool,
    pub reboot_reasons: Vec<String>,
    /// A newer kernel is installed and waits for the next reboot.
    pub newer_kernel_installed: Option<String>,
    pub last_error: Option<String>,
    /// Observations about the live kernel that explain or resolve the state.
    pub hints: Vec<String>,
    /// Levels the timer and the boot unit will not load again.
    pub quarantined: Vec<QuarantineInfo>,
}

#[derive(Debug, Serialize)]
pub struct QuarantineInfo {
    pub level: u32,
    pub sha256: String,
    pub reason: String,
    pub since: Timestamp,
}

pub fn collect<K: KernelOps>(agent: &Agent<K>) -> Result<StatusReport> {
    let kernel = agent.kernel.release()?;
    let state = State::load(&agent.cfg.state_file())?;
    let ks = state.get(&kernel);
    let patches = agent.kernel.livepatches()?;
    let now = (agent.now)();

    let ours = patches.iter().filter(|p| is_ours(&p.name) && p.enabled).max_by_key(|p| level_from_module_name(&p.name));
    let active = ours.map(|p| ActiveInfo {
        module: p.name.clone(),
        level: level_from_module_name(&p.name),
        transition: p.transition,
        functions: agent.kernel.patched_functions(&p.name).unwrap_or_default().into_iter().map(|(f, _)| f).collect(),
    });
    let foreign_patches = patches.iter().filter(|p| !is_ours(&p.name)).map(|p| p.name.clone()).collect();

    let level = active.as_ref().and_then(|a| a.level).or(ks.desired_level);
    let cached = level.and_then(|l| agent.cached_manifest(&kernel, l));

    let mut reboot_reasons = Vec::new();
    let (manifest, covered, not_covered) = match &cached {
        Some((m, signer)) => {
            if let Some(k) = &m.superseded_by_kernel {
                reboot_reasons.push(format!("kernel {k} is available and contains all fixes natively"));
            }
            if !m.not_covered.is_empty() {
                let ids: Vec<_> = m.not_covered.iter().map(|n| n.id.as_str()).collect();
                reboot_reasons.push(format!("not fixable by livepatch: {}", ids.join(", ")));
            }
            (
                Some(ManifestInfo {
                    level: m.level,
                    ring: m.ring.clone(),
                    signed_by: signer.clone(),
                    built: m.built,
                    expires: m.expires,
                    age_days: now.duration_since(m.built).as_secs() / 86_400,
                    expired: now >= m.expires,
                    superseded_by_kernel: m.superseded_by_kernel.clone(),
                }),
                m.fixes.iter().map(|f| f.id.clone()).collect(),
                m.not_covered.clone(),
            )
        }
        None => (None, vec![], vec![]),
    };
    let newer_kernel_installed =
        crate::kernel::newer_installed_kernel(&kernel, &agent.kernel.installed_kernels().unwrap_or_default());
    if let Some(k) = &newer_kernel_installed {
        reboot_reasons.push(format!("kernel {k} is installed but not running: boot it in the next maintenance window"));
    }
    let mut hints = leftover_hints(agent, &patches);
    if let (Some(a), Some((m, _))) = (&active, &cached) {
        if a.level == Some(m.level) {
            let revoked = crate::agent::with_seen(agent.cached_revocations(), &state);
            if let Some(r) = crate::agent::revoked_entry(&revoked, &kernel, m) {
                hints.push(format!(
                    "the active level {} is revoked ({}); the next `hvpatch apply` takes it out of service",
                    m.level, r.reason
                ));
            }
        }
    }
    if ks.phase == Phase::Failed {
        if ks.stuck {
            reboot_reasons.push("a livepatch transition could neither complete nor be reversed; see last_error".into());
        } else {
            hints.push(
                "the last operation failed and was backed out; the node is in its previous state. Fix the cause \
                 (see last_error) and run `hvpatch apply` again"
                    .into(),
            );
        }
    }

    Ok(StatusReport {
        kernel,
        kernel_build_id: agent.kernel.build_id()?,
        ring: agent.cfg.ring.clone(),
        // The stored phase describes the last operation. After a reboot the
        // kernel has forgotten the livepatch until the boot unit reloads it.
        phase: if ks.phase == Phase::Active && active.is_none() { Phase::Pending } else { ks.phase },
        held: ks.held,
        highest_accepted: ks.highest_accepted,
        active,
        foreign_patches,
        manifest,
        covered,
        not_covered,
        reboot_required: !reboot_reasons.is_empty(),
        reboot_reasons,
        newer_kernel_installed,
        quarantined: ks
            .quarantined
            .iter()
            .map(|(sha, q)| QuarantineInfo {
                level: q.level,
                sha256: sha.clone(),
                reason: q.reason.clone(),
                since: q.since,
            })
            .collect(),
        last_error: ks.last_error,
        hints,
    })
}

/// Livepatch modules of ours that are loaded but no longer in
/// /sys/kernel/livepatch, e.g. after a stalled revert that the kernel
/// finished on its own later.
fn leftover_hints<K: KernelOps>(agent: &Agent<K>, patches: &[crate::kernel::PatchInfo]) -> Vec<String> {
    let Ok(mods) = agent.kernel.modules() else { return vec![] };
    mods.iter()
        .filter(|m| is_ours(&m.name) && m.is_livepatch())
        .filter(|m| !patches.iter().any(|p| p.name == m.name))
        .map(|m| {
            if m.refcnt == 0 {
                format!(
                    "{} is unused: its transition has completed since. The next `hvpatch apply` removes it \
                     (or `rmmod {}`)",
                    m.name, m.name
                )
            } else {
                format!("{} is loaded and referenced without a livepatch entry (forced?): plan a reboot", m.name)
            }
        })
        .collect()
}

impl StatusReport {
    /// The same code for text and `--json` output.
    pub fn exit_code(&self) -> i32 {
        // fetched/verified/loading: an operation (e.g. the boot reload) is
        // still running, so nothing is settled yet.
        let in_progress = matches!(self.phase, Phase::Fetched | Phase::Verified | Phase::Loading);
        if self.phase == Phase::Failed || in_progress || self.active.as_ref().is_some_and(|a| a.transition) {
            exit::FAILED
        } else if self.manifest.as_ref().is_some_and(|m| m.expired) {
            exit::EXPIRED
        } else if self.active.is_none() {
            exit::NOT_ACTIVE
        } else if self.reboot_required {
            exit::REBOOT_REQUIRED
        } else {
            exit::OK
        }
    }

    pub fn to_text(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "kernel:        {}", self.kernel);
        let _ = writeln!(s, "build-id:      {}", self.kernel_build_id.as_deref().unwrap_or("unknown"));
        let _ = writeln!(s, "ring:          {}", self.ring);
        let _ = writeln!(
            s,
            "state:         {}{}",
            self.phase.as_str(),
            if self.held { " (on hold after revert)" } else { "" }
        );
        match &self.active {
            Some(a) => {
                let _ = writeln!(
                    s,
                    "livepatch:     {} (level {}){}",
                    a.module,
                    a.level.map(|l| l.to_string()).unwrap_or("?".into()),
                    if a.transition { ", TRANSITION IN PROGRESS" } else { "" }
                );
                let _ = writeln!(s, "functions:     {}", a.functions.len());
            }
            None => {
                let _ = writeln!(s, "livepatch:     none active");
            }
        }
        if !self.foreign_patches.is_empty() {
            let _ = writeln!(s, "foreign:       {}", self.foreign_patches.join(", "));
        }
        if let Some(m) = &self.manifest {
            let _ = writeln!(
                s,
                "manifest:      level {}, signed by {}, built {} ({} days ago), expires {}{}",
                m.level,
                m.signed_by,
                m.built.strftime("%Y-%m-%d %H:%M"),
                m.age_days,
                m.expires.strftime("%Y-%m-%d"),
                if m.expired { " - EXPIRED" } else { "" }
            );
        }
        if !self.covered.is_empty() {
            let _ = writeln!(s, "fixed live:    {}", self.covered.join(", "));
        }
        for n in &self.not_covered {
            let _ = write!(s, "NOT covered:   {} ({})", n.id, n.reason);
            if let Some(k) = &n.fixed_in {
                let _ = write!(s, ", fixed in {k}");
            }
            if let Some(mi) = &n.mitigation {
                let _ = write!(s, "; mitigation: {mi}");
            }
            s.push('\n');
        }
        if self.reboot_required {
            let _ = writeln!(s, "reboot:        REQUIRED");
            for r in &self.reboot_reasons {
                let _ = writeln!(s, "               - {r}");
            }
        } else {
            let _ = writeln!(s, "reboot:        not required by known fixes");
        }
        for q in &self.quarantined {
            let _ = writeln!(
                s,
                "quarantined:   level {} since {} ({}); `hvpatch apply` retries it",
                q.level,
                q.since.strftime("%Y-%m-%d %H:%M"),
                q.reason
            );
        }
        for h in &self.hints {
            let _ = writeln!(s, "note:          {h}");
        }
        if let Some(e) = &self.last_error {
            let _ = writeln!(s, "last error:    {}", e.replace('\n', "\n               "));
        }
        s
    }

    pub fn to_prometheus(&self) -> String {
        let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let mut s = String::new();
        let _ = writeln!(
            s,
            "# HELP hvpatch_info Kernel, ring and agent state.\n# TYPE hvpatch_info gauge\n\
             hvpatch_info{{kernel=\"{}\",ring=\"{}\",state=\"{}\"}} 1",
            esc(&self.kernel),
            esc(&self.ring),
            self.phase.as_str()
        );
        let mut g = |name: &str, help: &str, v: String| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}");
        };
        let level = self.active.as_ref().and_then(|a| a.level).unwrap_or(0);
        g("hvpatch_active_level", "Active livepatch level, 0 if none.", level.to_string());
        g(
            "hvpatch_transition_in_progress",
            "1 while a livepatch transition is running.",
            (self.active.as_ref().is_some_and(|a| a.transition) as u8).to_string(),
        );
        g("hvpatch_failed", "1 if the last operation failed.", ((self.phase == Phase::Failed) as u8).to_string());
        g(
            "hvpatch_reboot_required",
            "1 if a reboot into a newer kernel is required.",
            (self.reboot_required as u8).to_string(),
        );
        g(
            "hvpatch_newer_kernel_installed",
            "1 if a newer kernel is installed and waits for a reboot.",
            (self.newer_kernel_installed.is_some() as u8).to_string(),
        );
        g("hvpatch_cves_covered", "CVEs fixed by the active livepatch.", self.covered.len().to_string());
        g(
            "hvpatch_quarantined",
            "Levels not loaded again automatically after a failure.",
            self.quarantined.len().to_string(),
        );
        g(
            "hvpatch_cves_not_covered",
            "Known CVEs for this kernel that need a reboot.",
            self.not_covered.len().to_string(),
        );
        if let Some(m) = &self.manifest {
            g(
                "hvpatch_manifest_built_timestamp_seconds",
                "Build time of the manifest.",
                m.built.as_second().to_string(),
            );
            g(
                "hvpatch_manifest_expiry_timestamp_seconds",
                "Expiry of the manifest.",
                m.expires.as_second().to_string(),
            );
        }
        s
    }

    /// Write the node_exporter textfile atomically.
    pub fn write_textfile(&self, dir: &std::path::Path) -> Result<()> {
        if !dir.is_dir() {
            return Ok(());
        }
        crate::state::write_atomic(&dir.join("hvpatch.prom"), self.to_prometheus().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> StatusReport {
        StatusReport {
            kernel: "7.3.5-1-pve".into(),
            kernel_build_id: None,
            ring: "stable".into(),
            phase: Phase::Active,
            held: false,
            highest_accepted: 1,
            active: Some(ActiveInfo {
                module: "klp_hvp_7_3_5_1_p1".into(),
                level: Some(1),
                transition: false,
                functions: vec![],
            }),
            foreign_patches: vec![],
            manifest: Some(ManifestInfo {
                level: 1,
                ring: "stable".into(),
                signed_by: "project".into(),
                built: "2026-11-23T09:00:00Z".parse().unwrap(),
                expires: "2026-12-23T09:00:00Z".parse().unwrap(),
                age_days: 1,
                expired: false,
                superseded_by_kernel: None,
            }),
            covered: vec![],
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
    fn exit_codes_for_every_state() {
        assert_eq!(report().exit_code(), exit::OK);

        let mut r = report();
        r.reboot_required = true;
        assert_eq!(r.exit_code(), exit::REBOOT_REQUIRED);

        let mut r = report();
        r.active = None;
        r.phase = Phase::None;
        assert_eq!(r.exit_code(), exit::NOT_ACTIVE);
        r.phase = Phase::Reverted;
        assert_eq!(r.exit_code(), exit::NOT_ACTIVE);
        // After reboot, before the boot unit: nothing loaded yet.
        r.phase = Phase::Pending;
        assert_eq!(r.exit_code(), exit::NOT_ACTIVE);

        let mut r = report();
        r.manifest.as_mut().unwrap().expired = true;
        assert_eq!(r.exit_code(), exit::EXPIRED);

        let mut r = report();
        r.phase = Phase::Failed;
        assert_eq!(r.exit_code(), exit::FAILED);

        let mut r = report();
        r.active.as_mut().unwrap().transition = true;
        assert_eq!(r.exit_code(), exit::FAILED);

        // Boot reload still running: not "ok".
        for phase in [Phase::Fetched, Phase::Verified, Phase::Loading] {
            let mut r = report();
            r.active = None;
            r.phase = phase;
            assert_eq!(r.exit_code(), exit::FAILED, "{phase:?}");
        }
    }
}
