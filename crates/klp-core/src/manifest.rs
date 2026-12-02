//! The signed manifest that describes exactly one livepatch module for
//! exactly one kernel build and one release ring.
//!
//! Repository layout (static files, any web server or object store):
//!
//! ```text
//! v1/<kernel-release>/<ring>/manifest.json
//! v1/<kernel-release>/<ring>/manifest.json.minisig
//! v1/<kernel-release>/<module>.ko
//! v1/<kernel-release>/build.log, provenance.json, functions.txt
//! ```
//!
//! One manifest per ring instead of time-based rings: promotion from
//! `canary` to `early` to `stable` is an explicit, signed act of a maintainer
//! and not something that happens automatically after N hours, even if the
//! canary nodes are on fire.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

pub const FORMAT_VERSION: u32 = 1;

/// Release rings in promotion order.
pub const RINGS: &[&str] = &["canary", "early", "stable"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format version. Agents refuse unknown versions.
    pub format: u32,
    /// `uname -r` of the target kernel, e.g. `7.3.5-1-pve`.
    pub kernel: String,
    /// GNU build-id of the shipped vmlinux (hex), as exposed by
    /// `/sys/kernel/notes`. Binds the manifest to one concrete kernel binary,
    /// not just a release string that a rebuilt package could reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_build_id: Option<String>,
    /// Monotonic patch level for this kernel. Never decreases.
    pub level: u32,
    /// Release ring this manifest is published to.
    pub ring: String,
    /// File name of the module, relative to `v1/<kernel>/`.
    pub module: String,
    /// Kernel module name (`name=` in .modinfo) and thus the directory
    /// name below `/sys/kernel/livepatch/`.
    pub module_name: String,
    /// SHA-256 of the signed module file (hex).
    pub sha256: String,
    pub built: Timestamp,
    /// After this point the agent refuses to apply the manifest. Protects
    /// against freeze attacks and against a project that silently stopped.
    pub expires: Timestamp,
    #[serde(default)]
    pub fixes: Vec<Fix>,
    #[serde(default)]
    pub not_covered: Vec<NotCovered>,
    /// Newer kernel package that contains all fixes natively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_commit: Option<String>,
    /// System states the module's callbacks set up (shadow variables, a
    /// changed setting), like the kernel's `struct klp_state`. A level that
    /// replaces another must carry each of its states at the same or a
    /// higher version, or its callbacks would not know how to take them
    /// over. klp-build cannot declare states in the module yet, so the
    /// agent enforces this from the manifests. Omitted when empty, so
    /// manifests without states stay readable by older agents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub states: Vec<KlpState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KlpState {
    pub id: u64,
    pub version: u32,
}

/// Can `new` replace `active` (atomic replace)? Every state of the active
/// level must be in the new one at the same or a higher version.
pub fn states_compatible(active: &[KlpState], new: &[KlpState]) -> Result<(), String> {
    for a in active {
        match new.iter().find(|n| n.id == a.id) {
            Some(n) if n.version >= a.version => {}
            Some(n) => {
                return Err(format!(
                    "state {} is at version {} in the active level, {} in the new one",
                    a.id, a.version, n.version
                ));
            }
            None => return Err(format!("the active level set up state {}, which the new one does not carry", a.id)),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fix {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Patched functions as `object:function[,sympos]`.
    #[serde(default)]
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotCovered {
    pub id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    /// Documented mitigation, shown to the operator, never applied
    /// automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitigation: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ManifestError {
    #[error("unsupported manifest format {0}, agent supports {FORMAT_VERSION}")]
    Format(u32),
    #[error("unknown ring {0:?}")]
    Ring(String),
    #[error("module file name {0:?} is not a plain .ko file name")]
    ModulePath(String),
    #[error("module name {0:?} is not a valid kernel module name")]
    ModuleName(String),
    #[error("sha256 must be 64 lowercase hex characters")]
    Sha256,
    #[error("kernel build-id must be lowercase hex")]
    BuildId,
    #[error("expires ({expires}) is not after built ({built})")]
    Validity { built: Timestamp, expires: Timestamp },
    #[error("level 0 is reserved for \"no livepatch\"")]
    LevelZero,
    #[error("{0} has an unexpected format")]
    Provenance(&'static str),
}

impl Manifest {
    pub fn from_json(bytes: &[u8]) -> anyhow::Result<Self> {
        let m: Manifest = serde_json::from_slice(bytes)?;
        m.validate()?;
        Ok(m)
    }

    /// Structural checks that do not depend on the node. Everything that
    /// ends up in a path or a syscall argument is checked here.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.format != FORMAT_VERSION {
            return Err(ManifestError::Format(self.format));
        }
        if !RINGS.contains(&self.ring.as_str()) {
            return Err(ManifestError::Ring(self.ring.clone()));
        }
        if !is_plain_ko_name(&self.module) {
            return Err(ManifestError::ModulePath(self.module.clone()));
        }
        if !crate::naming::is_valid_module_name(&self.module_name) {
            return Err(ManifestError::ModuleName(self.module_name.clone()));
        }
        if !is_lower_hex(&self.sha256) || self.sha256.len() != 64 {
            return Err(ManifestError::Sha256);
        }
        if let Some(id) = &self.kernel_build_id {
            if !is_lower_hex(id) || id.is_empty() || id.len() % 2 != 0 {
                return Err(ManifestError::BuildId);
            }
        }
        if self.expires <= self.built {
            return Err(ManifestError::Validity { built: self.built, expires: self.expires });
        }
        if self.level == 0 {
            return Err(ManifestError::LevelZero);
        }
        // Provenance fields are written by the build pipeline from build
        // output; keep them to their expected shape so nothing else (a key
        // read through a planted symlink, say) can travel in them.
        if let Some(img) = &self.builder_image {
            let ok = !img.is_empty()
                && img.len() <= 256
                && img.bytes().all(|b| b.is_ascii_alphanumeric() || b":@/._+-".contains(&b));
            if !ok {
                return Err(ManifestError::Provenance("builder_image"));
            }
        }
        if let Some(c) = &self.catalog_commit {
            let sha = c.strip_suffix("-dirty").unwrap_or(c);
            let ok = c == "unknown" || ((7..=64).contains(&sha.len()) && is_lower_hex(sha));
            if !ok {
                return Err(ManifestError::Provenance("catalog_commit"));
            }
        }
        Ok(())
    }

    /// The node needs a reboot into a newer kernel even with this patch.
    pub fn reboot_required(&self) -> bool {
        !self.not_covered.is_empty()
    }

    pub fn to_json_pretty(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("manifest serializes");
        s.push('\n');
        s
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_plain_ko_name(s: &str) -> bool {
    s.ends_with(".ko")
        && s.len() > 3
        && s.len() <= 128
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && !s.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manifest as hvpatch 0.3.0 (chrono) wrote it reads to the same
    /// instants and is written back byte for byte.
    #[test]
    fn reads_a_manifest_written_by_0_3_0() {
        let text = include_str!("../testdata/v0.3.0/manifest.json");
        let m = Manifest::from_json(text.as_bytes()).unwrap();
        assert_eq!(m.built, Timestamp::new(1_795_000_000, 123_456_789).unwrap());
        assert_eq!(m.expires, Timestamp::from_second(1_797_592_000).unwrap());
        assert_eq!(m.to_json_pretty(), text);
    }

    pub fn sample() -> Manifest {
        Manifest {
            format: 1,
            kernel: "7.3.5-1-pve".into(),
            kernel_build_id: Some("ab12".into()),
            level: 3,
            ring: "canary".into(),
            module: "klp_hvp_7_3_5_1_p3.ko".into(),
            module_name: "klp_hvp_7_3_5_1_p3".into(),
            sha256: "0".repeat(64),
            built: "2026-11-23T09:00:00Z".parse().unwrap(),
            expires: "2026-12-23T09:00:00Z".parse().unwrap(),
            fixes: vec![],
            not_covered: vec![],
            superseded_by_kernel: None,
            builder_image: None,
            catalog_commit: None,
            states: vec![],
        }
    }

    #[test]
    fn states() {
        let s = |id, version| KlpState { id, version };
        assert!(states_compatible(&[], &[s(1, 1)]).is_ok());
        assert!(states_compatible(&[s(1, 1)], &[s(1, 2), s(2, 1)]).is_ok());
        assert!(states_compatible(&[s(1, 2)], &[s(1, 1)]).unwrap_err().contains("version"));
        assert!(states_compatible(&[s(1, 1)], &[]).unwrap_err().contains("does not carry"));
        // Empty states are not serialized: older agents keep reading the manifest.
        assert!(!sample().to_json_pretty().contains("states"));
    }

    #[test]
    fn provenance_fields_are_checked() {
        let mut m = sample();
        m.builder_image = Some("sha256:0123abcd".into());
        m.catalog_commit = Some("83b351c3ade542bbfa1073e8c2d919826628252a-dirty".into());
        assert_eq!(m.validate(), Ok(()));
        m.catalog_commit = Some("unknown".into());
        assert_eq!(m.validate(), Ok(()));
        m.catalog_commit = Some("-----BEGIN PRIVATE KEY-----\nMIIEvQ".into());
        assert_eq!(m.validate(), Err(ManifestError::Provenance("catalog_commit")));
        m.catalog_commit = None;
        m.builder_image = Some("image with spaces".into());
        assert_eq!(m.validate(), Err(ManifestError::Provenance("builder_image")));
    }

    #[test]
    fn roundtrip() {
        let m = sample();
        let back = Manifest::from_json(m.to_json_pretty().as_bytes()).unwrap();
        assert_eq!(m, back);
    }

    #[test]
    fn rejects_path_traversal_in_module() {
        let mut m = sample();
        m.module = "../../etc/x.ko".into();
        assert_eq!(m.validate(), Err(ManifestError::ModulePath(m.module.clone())));
    }

    #[test]
    fn rejects_unknown_fields() {
        let mut v = serde_json::to_value(sample()).unwrap();
        v["force"] = serde_json::Value::Bool(true);
        assert!(Manifest::from_json(v.to_string().as_bytes()).is_err());
    }

    #[test]
    fn rejects_unknown_ring_and_format() {
        let mut m = sample();
        m.ring = "yolo".into();
        assert!(m.validate().is_err());
        let mut m = sample();
        m.format = 2;
        assert_eq!(m.validate(), Err(ManifestError::Format(2)));
    }
}
