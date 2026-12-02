//! Signed revocation list (`v1/revoked.json` + `.minisig`).
//!
//! Lets a publisher withdraw a module that is already on nodes, e.g. after
//! a regression found in the field. Agents never load a revoked module
//! again, unload it if it is active, and fall back to the next level that
//! is not revoked. The list is signed with the manifest key and carries a
//! sequence number that only goes up, so an old list cannot be replayed to
//! un-revoke a module.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

pub const FORMAT_VERSION: u32 = 1;
/// Upper bound for the list on the wire.
pub const MAX_SIZE: u64 = 1024 * 1024;
/// Publisher-side cap on `sequence` (12 digits, as rings.sh accepts). Not
/// part of `validate()`: agents accept any sequence. It stops an unsigned
/// input from lifting the published sequence towards `u64::MAX` for good.
pub const MAX_SEQUENCE: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationList {
    pub format: u32,
    /// Increases with every published list.
    pub sequence: u64,
    pub issued: Timestamp,
    #[serde(default)]
    pub revoked: Vec<Revoked>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoked {
    /// SHA-256 of the module file, as in the manifest.
    pub sha256: String,
    pub kernel: String,
    pub level: u32,
    pub reason: String,
    pub revoked: Timestamp,
}

impl Default for RevocationList {
    fn default() -> Self {
        Self { format: FORMAT_VERSION, sequence: 0, issued: Timestamp::UNIX_EPOCH, revoked: vec![] }
    }
}

impl RevocationList {
    pub fn from_json(bytes: &[u8]) -> anyhow::Result<Self> {
        let l: RevocationList = serde_json::from_slice(bytes)?;
        l.validate()?;
        Ok(l)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.format == FORMAT_VERSION, "unsupported revocation list format {}", self.format);
        anyhow::ensure!(self.sequence > 0, "revocation list sequence must be at least 1");
        for r in &self.revoked {
            anyhow::ensure!(
                r.sha256.len() == 64 && r.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "revoked entry {:?}: sha256 must be 64 lowercase hex characters",
                r.sha256
            );
            anyhow::ensure!(
                r.reason.len() <= 500 && !r.reason.contains('\n'),
                "revoked entry {}: reason too long",
                r.sha256
            );
            anyhow::ensure!(r.level > 0, "revoked entry {}: level 0", r.sha256);
        }
        Ok(())
    }

    pub fn find(&self, sha256: &str) -> Option<&Revoked> {
        self.revoked.iter().find(|r| r.sha256 == sha256)
    }

    /// Add an entry (or update its reason) and bump the sequence.
    pub fn revoke(&mut self, entry: Revoked, now: Timestamp) {
        self.revoked.retain(|r| r.sha256 != entry.sha256);
        self.revoked.push(entry);
        self.revoked.sort_by(|a, b| (&a.kernel, a.level).cmp(&(&b.kernel, b.level)));
        self.sequence += 1;
        self.issued = now;
    }

    /// Add every entry of `other` that is not in `self` (by sha256; an
    /// entry already here is kept) and take the higher sequence. Entries
    /// are never removed, so merging cannot un-revoke anything. Returns the
    /// number added. `issued` is left alone: the caller re-issues.
    pub fn merge(&mut self, other: &RevocationList) -> usize {
        let missing: Vec<Revoked> = other.revoked.iter().filter(|r| self.find(&r.sha256).is_none()).cloned().collect();
        let added = missing.len();
        self.revoked.extend(missing);
        self.revoked.sort_by(|a, b| (&a.kernel, a.level).cmp(&(&b.kernel, b.level)));
        self.sequence = self.sequence.max(other.sequence);
        added
    }

    /// Publish the same entries again with a new sequence and issue time,
    /// so that agents can tell the list is current (they refuse new loads
    /// when `issued` is too old).
    /// Fails, and changes nothing, when the new sequence would reach
    /// `MAX_SEQUENCE`.
    pub fn reissue(&mut self, now: Timestamp) -> anyhow::Result<()> {
        let next = self.sequence.checked_add(1).filter(|n| *n < MAX_SEQUENCE);
        self.sequence = next.ok_or_else(|| anyhow::anyhow!("sequence {} is too high to re-issue", self.sequence))?;
        self.issued = now;
        Ok(())
    }

    /// Publisher-side sanity check: `sequence` below `MAX_SEQUENCE`.
    pub fn check_sequence(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.sequence < MAX_SEQUENCE, "sequence {} is not below {MAX_SEQUENCE}", self.sequence);
        Ok(())
    }

    pub fn to_json_pretty(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("revocation list serializes");
        s.push('\n');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list as hvpatch 0.3.0 (chrono) wrote it. chrono padded fractional
    /// seconds to 3, 6 or 9 digits, jiff writes as few as needed; both are
    /// RFC 3339 in UTC, and chrono reads either form.
    #[test]
    fn reads_a_list_written_by_0_3_0() {
        let text = include_str!("../testdata/v0.3.0/revoked.json");
        let l = RevocationList::from_json(text.as_bytes()).unwrap();
        assert_eq!(l.sequence, 7);
        assert_eq!(l.issued, Timestamp::new(1_795_100_000, 120_000_000).unwrap());
        assert_eq!(l.revoked[0].revoked, Timestamp::new(1_795_050_000, 456_000).unwrap());
        assert_eq!(l.to_json_pretty(), text.replace(".120Z", ".12Z"));
    }

    fn entry(sha: char, level: u32) -> Revoked {
        Revoked {
            sha256: sha.to_string().repeat(64),
            kernel: "7.3.5-1-pve".into(),
            level,
            reason: "regression in the field".into(),
            revoked: Timestamp::now(),
        }
    }

    #[test]
    fn roundtrip_and_revoke() {
        let mut l = RevocationList::default();
        l.revoke(entry('b', 2), Timestamp::now());
        l.revoke(entry('a', 1), Timestamp::now());
        l.revoke(entry('a', 1), Timestamp::now());
        assert_eq!(l.sequence, 3);
        assert_eq!(l.revoked.len(), 2);
        assert_eq!(l.revoked[0].level, 1);
        let back = RevocationList::from_json(l.to_json_pretty().as_bytes()).unwrap();
        assert_eq!(back, l);
        assert!(back.find(&"b".repeat(64)).is_some());
    }

    #[test]
    fn reissue_bumps_sequence_and_time_only() {
        let mut l = RevocationList::default();
        l.revoke(entry('a', 1), "2026-01-01T00:00:00Z".parse().unwrap());
        let before = l.revoked.clone();
        let now = "2026-02-01T00:00:00Z".parse().unwrap();
        l.reissue(now).unwrap();
        assert_eq!((l.sequence, l.issued, &l.revoked), (2, now, &before));
        l.validate().unwrap();
    }

    #[test]
    fn reissue_refuses_a_too_high_sequence() {
        let mut l = RevocationList::default();
        l.revoke(entry('a', 1), Timestamp::now());
        l.sequence = MAX_SEQUENCE - 1;
        assert!(l.reissue(Timestamp::now()).is_err());
        assert_eq!(l.sequence, MAX_SEQUENCE - 1);
        l.sequence = u64::MAX;
        assert!(l.reissue(Timestamp::now()).is_err());
        assert!(l.check_sequence().is_err());
        l.sequence = MAX_SEQUENCE - 1;
        l.check_sequence().unwrap();
        l.validate().unwrap();
    }

    #[test]
    fn rejects_bad_entries() {
        let mut l = RevocationList::default();
        assert!(l.validate().is_err(), "sequence 0");
        l.revoke(entry('a', 1), Timestamp::now());
        l.revoked[0].sha256 = "A".repeat(64);
        assert!(l.validate().is_err());
        assert!(
            RevocationList::from_json(br#"{"format":1,"sequence":1,"issued":"2026-11-24T00:00:00Z","x":1}"#).is_err()
        );
    }

    #[test]
    fn merge_adds_missing_and_never_removes() {
        let t1 = "2026-01-01T00:00:00Z".parse().unwrap();
        let mut a = RevocationList::default();
        a.revoke(entry('a', 1), t1);
        let mut b = RevocationList::default();
        b.revoke(entry('b', 2), t1);
        b.revoke(entry('c', 1), t1);
        let mut dup = entry('a', 1);
        dup.reason = "other reason".into();
        b.revoke(dup, t1);
        assert_eq!(b.sequence, 3);
        let kept = a.find(&"a".repeat(64)).unwrap().clone();
        assert_eq!(a.merge(&b), 2);
        assert_eq!(a.revoked.len(), 3);
        assert_eq!(a.find(&"a".repeat(64)), Some(&kept), "existing entry kept");
        assert_eq!(a.sequence, 3, "max sequence");
        assert_eq!(a.issued, t1, "issued unchanged");
        assert!(a.revoked.windows(2).all(|w| (&w[0].kernel, w[0].level) <= (&w[1].kernel, w[1].level)));
        assert_eq!(a.merge(&b), 0, "idempotent");
        assert_eq!(a.revoked.len(), 3);
        // a lower sequence does not lower ours
        let mut low = RevocationList::default();
        low.revoke(entry('d', 5), t1);
        assert_eq!(a.merge(&low), 1);
        assert_eq!(a.sequence, 3);
    }
}
