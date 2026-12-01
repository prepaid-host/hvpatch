//! The CLI's exit codes, against a prepared /proc and /sys tree.

use std::path::Path;
use std::process::Command;

fn tree(root: &Path) {
    let w = |rel: &str, s: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    };
    w("proc/sys/kernel/osrelease", "7.3.5-1-pve\n");
    w("proc/sys/kernel/tainted", "0\n");
    std::fs::create_dir_all(root.join("sys/kernel/livepatch")).unwrap();
    std::fs::create_dir_all(root.join("sys/module")).unwrap();
}

fn status(root: &Path, cfg: &Path, json: bool) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hvpatch"));
    c.env("HVPATCH_SYSROOT", root).arg("--config").arg(cfg).arg("status");
    if json {
        c.arg("--json");
    }
    let out = c.output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn status_exit_code_is_the_same_for_text_and_json() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    tree(&root);
    let state = t.path().join("state");
    let cfg = t.path().join("hvpatch.toml");
    std::fs::write(
        &cfg,
        format!(
            "state_dir = \"{}\"\ntrusted_keys_dir = \"{}\"\ntextfile_dir = \"\"\n",
            state.display(),
            t.path().join("trusted").display()
        ),
    )
    .unwrap();

    // Nothing active: 11 in both modes.
    let (code, text) = status(&root, &cfg, false);
    assert_eq!(code, 11, "{text}");
    assert!(text.contains("none active"));
    let (code, json) = status(&root, &cfg, true);
    assert_eq!(code, 11, "{json}");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["kernel"], "7.3.5-1-pve");

    // Boot reload still running: 20 in both modes.
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("state.json"), r#"{"kernels":{"7.3.5-1-pve":{"phase":"loading"}}}"#).unwrap();
    assert_eq!(status(&root, &cfg, false).0, 20);
    assert_eq!(status(&root, &cfg, true).0, 20);
}

#[test]
fn notify_test_mails_the_status() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    tree(&root);
    let mail = t.path().join("mail");
    let sendmail = t.path().join("sendmail");
    std::fs::write(&sendmail, format!("#!/bin/sh\necho \"$@\" > {0}.args\ncat > {0}\n", mail.display())).unwrap();
    std::fs::set_permissions(&sendmail, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = t.path().join("hvpatch.toml");
    std::fs::write(
        &cfg,
        format!(
            "state_dir = \"{}\"\ntrusted_keys_dir = \"{}\"\ntextfile_dir = \"\"\nnotify_to = \"ops@example.org\"\n\
             sendmail = \"{}\"\n",
            t.path().join("state").display(),
            t.path().join("trusted").display(),
            sendmail.display()
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hvpatch"))
        .env("HVPATCH_SYSROOT", &root)
        .arg("--config")
        .arg(&cfg)
        .args(["notify", "test"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("set notify = true"), "{stdout}");
    let m = std::fs::read_to_string(&mail).unwrap();
    assert!(m.starts_with("To: ops@example.org\nSubject: hvpatch on "), "{m}");
    assert!(m.contains(": test notification\n"), "{m}");
    assert!(m.contains("No livepatch is active and nothing needs attention."), "{m}");
    assert_eq!(std::fs::read_to_string(t.path().join("mail.args")).unwrap(), "-oi -- ops@example.org\n");
}
