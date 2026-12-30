use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Site {
    root: PathBuf,
    workspace: PathBuf,
    pin: PathBuf,
}

impl Site {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("irontrace-pin-{name}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let site = Self {
            workspace: root.join("active"),
            pin: root.join("approved.sha256"),
            root,
        };
        site.run(&site.workspace, None, &["demo"], true);
        site.run(
            &site.workspace,
            None,
            &["checkpoint", site.pin.to_str().unwrap()],
            true,
        );
        site
    }

    fn run(&self, workspace: &Path, pin: Option<&Path>, args: &[&str], success: bool) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_irontrace"));
        cmd.arg("--workspace")
            .arg(workspace)
            .args(args)
            .env_remove("IRONTRACE_INVENTORY_KEY")
            .env_remove("IRONTRACE_CHECKPOINT");
        if let Some(path) = pin {
            cmd.env("IRONTRACE_CHECKPOINT", path);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(if success { 0 } else { 2 }),
            "{args:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn pinned(&self, args: &[&str], success: bool) -> Output {
        self.run(&self.workspace, Some(&self.pin), args, success)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn previous_valid_snapshot_cannot_replace_approved_history() {
    let site = Site::new("history");
    site.pinned(&["assess", "--json"], true);
    fs::rename(site.workspace.join("00000002"), site.root.join("removed")).unwrap();
    site.run(&site.workspace, None, &["doctor"], true);
    for args in [
        &["status"][..],
        &["assess", "--json"],
        &["doctor"],
        &["history"],
        &["menu"],
        &["replay", "1"],
        &["queue"],
    ] {
        let out = site.pinned(args, false);
        assert!(String::from_utf8_lossy(&out.stderr).contains("IRONTRACE_CHECKPOINT"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("Snapshot 1"));
    }
}

#[test]
fn pin_blocks_writes_and_allows_staging_a_successor() {
    let site = Site::new("stage");
    let trusted = fs::read(&site.pin).unwrap();
    let output = site.workspace.join("injected.csv");
    for args in [
        &["inventory", "examples/minimal.csv"][..],
        &["import", "examples/reports.csv"],
        &["case", "new", "test"],
        &["case", "note", "test", "change"],
        &["checkpoint", output.to_str().unwrap()],
        &["csaf", output.to_str().unwrap(), "examples/advisory.json"],
    ] {
        let out = site.pinned(args, false);
        assert!(String::from_utf8_lossy(&out.stderr).contains("read-only"));
    }
    assert!(!output.exists());
    let stage = site.root.join("candidate");
    site.pinned(
        &[
            "restore",
            stage.to_str().unwrap(),
            site.pin.to_str().unwrap(),
        ],
        true,
    );
    site.run(&stage, None, &["inventory", "examples/minimal.csv"], true);
    site.run(&stage, Some(&site.pin), &["doctor"], false);
    let next = site.root.join("next.sha256");
    site.run(&stage, None, &["checkpoint", next.to_str().unwrap()], true);
    site.run(&stage, Some(&next), &["doctor"], true);
    site.run(&site.workspace, Some(&next), &["doctor"], false);
    site.pinned(&["doctor"], true);
    assert_eq!(fs::read(&site.pin).unwrap(), trusted);
}

#[test]
fn malformed_external_policy_fails_closed() {
    let site = Site::new("policy");
    for path in [
        Path::new(""),
        Path::new("approved.sha256"),
        &site.root.join("absent"),
        &site.workspace.join("mode"),
    ] {
        site.run(&site.workspace, Some(path), &["status"], false);
    }
    let link = site.root.join("link");
    std::os::unix::fs::symlink(&site.pin, &link).unwrap();
    site.run(&site.workspace, Some(&link), &["status"], false);
    let alias = site.root.join("alias");
    fs::hard_link(&site.pin, &alias).unwrap();
    site.pinned(&["status"], false);
    fs::remove_file(alias).unwrap();
    let lock = fs::File::open(site.workspace.join("mode")).unwrap();
    lock.try_lock().unwrap();
    site.pinned(&["status"], false);
    drop(lock);
    site.pinned(&["status"], true);
    fs::write(&site.pin, "").unwrap();
    site.pinned(&["status"], false);
}
