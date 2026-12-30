use std::{fs, path::PathBuf, process::Command};

struct Site(PathBuf);

impl Site {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("irontrace-accuracy-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let site = Self(path);
        site.run(&["init"], true);
        site.run(&["inventory", "tests/fixtures/mixed-assets.csv"], true);
        site.run(&["import", "tests/fixtures/mixed-reports.csv"], true);
        site
    }
    fn run(&self, args: &[&str], ok: bool) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .arg("--workspace")
            .arg(self.0.join("workspace"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            ok,
            "{args:?} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn cross_sector_scope() {
    let site = Site::new("scope");
    let result = site.run(&["validate", "tests/fixtures/mixed-expected.csv"], true);
    assert!(result.contains("13 assets") && result.contains("0 differences"));
    let reasons = site.run(&["assess", "--json"], true);
    assert!(reasons.contains("Cannot compare the installed firmware"));
    assert!(reasons.contains("Installed firmware is missing"));
    assert!(reasons.contains("applicability review"));
}

#[test]
fn validation_reads_the_last_line_without_a_terminator() {
    let site = Site::new("eof");
    let path = site.0.join("labels.csv");
    let cmd = ["validate", path.to_str().unwrap()];
    let labels = include_str!("fixtures/mixed-expected.csv").trim_end();
    fs::write(&path, labels).unwrap();
    site.run(&cmd, true);
    fs::write(&path, format!("{labels}\nE-01,S8,MATCH")).unwrap();
    assert!(site
        .run(&cmd, false)
        .contains("expected MATCH, observed NONE"));
}
