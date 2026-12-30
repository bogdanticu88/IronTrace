use std::{fs, path::PathBuf, process::Command};
struct Lab(PathBuf);
impl Lab {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("irontrace-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn call(&self, args: &[&str], ok: bool) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .arg("--workspace")
            .arg(self.0.join("store"))
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), ok, "{args:?} {err}");
        if ok {
            String::from_utf8(out.stdout).unwrap()
        } else {
            err.into_owned()
        }
    }
    fn run(&self, args: &[&str]) -> String {
        self.call(args, true)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn history() {
    let lab = Lab::new("history");
    lab.run(&["demo"]);
    assert!(lab.run(&["replay", "1"]).contains("MATCH"));
    assert!(lab.run(&["assess"]).contains("CONFLICT"));
    assert!(lab.run(&["diff"]).contains("LAB-03"));
    assert!(lab.run(&["timeline", "SIM-100"]).contains("LAB-02"));
    assert!(lab
        .run(&["evidence", "SIM-100"])
        .contains("2 declared origins"));
    assert!(lab.run(&["conflicts"]).contains("1 exact-scope"));
    lab.call(&["replay", "0"], false);
    lab.call(&["demo"], false);
}

#[test]
fn sectors() {
    let lab = Lab::new("sectors");
    lab.run(&["demo"]);
    for (sector, id) in [
        ("Power", "R-11"),
        ("Manufacturing", "D-22"),
        ("Logistics", "S-32"),
        ("Buildings", "B-17"),
        ("Process", "P-07"),
    ] {
        assert!(lab
            .run(&["assets", &format!("sector={sector}")])
            .contains(id));
    }
    assert!(lab
        .run(&["assess", "sector=Buildings", "--json"])
        .contains("\"findings\":[]"));
    assert!(lab.run(&["assess", "sector=Logistics"]).contains("REVIEW"));
    assert!(lab
        .run(&["query", "published>=2026-01-07", "product~drive"])
        .contains("1 records"));
    lab.call(&["query", "published>=2026-02-29"], false);
    lab.call(&["query", "sektor=Power"], false);
}
#[test]
fn malformed() {
    let lab = Lab::new("bad");
    lab.run(&["demo"]);
    let p = lab.0.join("bad.csv");
    for text in [
        "id,vendor,product\na,x,y\na,x,z",
        "id,vendor,product\na,x,\"y",
        "id,vendor,product\na,x,\x1by",
        "id,vendor,product\na,x",
        "id,id,vendor,product\na,a,x,y",
    ] {
        fs::write(&p, text).unwrap();
        lab.call(&["inventory", p.to_str().unwrap()], false);
    }
    assert!(lab.run(&["status"]).contains("snapshot 2"));
    fs::remove_file(lab.0.join("store/00000002/assets.csv")).unwrap();
    lab.call(&["doctor"], false);
}
#[test]
fn minimal() {
    let lab = Lab::new("minimal");
    lab.run(&["init"]);
    lab.run(&["inventory", "examples/minimal.csv"]);
    lab.run(&["import", "examples/reports.csv"]);
    assert!(lab.run(&["coverage"]).contains("1/2"));
    assert!(lab.run(&["brief"]).contains("A-01"));
    lab.run(&["case", "new", "unit"]);
    lab.run(&["case", "add", "unit", "LAB-01"]);
    lab.run(&["case", "note", "unit", "waiting for records"]);
    assert!(lab
        .run(&["case", "show", "unit"])
        .contains("waiting for records"));
    lab.call(&["case", "new", "../outside"], false);
}
#[test]
fn kev() {
    let lab = Lab::new("kev");
    let p = lab.0.join("sample.csv");
    let q = lab.0.join("converted.csv");
    fs::write(&p,"cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription\nSIM-X,Aster,Relay 8,\"Check, record\",2024-02-29,\"multiple\nlines\"").unwrap();
    lab.run(&["kev", p.to_str().unwrap(), q.to_str().unwrap()]);
    lab.run(&["init"]);
    lab.run(&["inventory", "examples/minimal.csv"]);
    lab.run(&["import", q.to_str().unwrap()]);
    assert!(lab.run(&["explain", "A-01"]).contains("Check, record"));
}
#[test]
fn signed() {
    let lab = Lab::new("signed");
    let openssl = |args: &[&str]| {
        assert!(Command::new("openssl")
            .current_dir(&lab.0)
            .args(args)
            .output()
            .unwrap()
            .status
            .success())
    };
    fs::copy("examples/reports.csv", lab.0.join("feed")).unwrap();
    openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        "key",
    ]);
    openssl(&["pkey", "-in", "key", "-pubout", "-out", "public"]);
    openssl(&[
        "dgst",
        "-sha256",
        "-sign",
        "key",
        "-out",
        "signature",
        "feed",
    ]);
    let key = lab.0.join("public");
    let sig = lab.0.join("signature");
    lab.run(&["init", key.to_str().unwrap()]);
    lab.call(&["import", "examples/reports.csv"], false);
    lab.run(&["import", "examples/reports.csv", sig.to_str().unwrap()]);
    lab.run(&["inventory", "examples/assets.csv"]);
    lab.run(&["doctor"]);
    fs::write(lab.0.join("store/00000002/reports.csv"), "changed").unwrap();
    lab.call(&["assess"], false);
}

#[test]
fn circular_citations() {
    let lab = Lab::new("circle");
    lab.run(&["init"]);
    let file = lab.0.join("reports.csv");
    let csv = fs::read_to_string("examples/reports.csv").unwrap();
    for parent in ["LAB-02", "MISSING"] {
        fs::write(&file, csv.replace(",LAB-01\n", &format!(",{parent}\n"))).unwrap();
        lab.call(&["import", file.to_str().unwrap()], false);
    }
    assert!(lab.run(&["status"]).contains("snapshot 0"));
}

#[test]
fn custom_fields_and_unknown_version() {
    let lab = Lab::new("custom");
    lab.run(&["init"]);
    let file = lab.0.join("turbine.csv");
    fs::write(
        &file,
        "id,vendor,product,sector,version,unit\nX1,Birch,Drive 20,Wind,unknown,Nacelle",
    )
    .unwrap();
    lab.run(&["inventory", file.to_str().unwrap()]);
    lab.run(&["import", "examples/reports.csv"]);
    assert!(lab
        .run(&["assess", "unit=nacelle", "sector=wind"])
        .contains("REVIEW"));
    assert!(lab.run(&["coverage"]).contains("version"));
}

#[test]
fn help_offline() {
    let lab = Lab::new("help");
    for cmd in [
        "init",
        "import",
        "inventory",
        "explain",
        "query",
        "assets",
        "assess",
        "case",
        "doctor",
        "diff",
        "coverage",
        "help",
        "menu",
        "status",
        "brief",
        "replay",
        "timeline",
        "conflicts",
        "evidence",
        "demo",
        "history",
        "kev",
        "version",
    ] {
        assert!(lab.run(&["help", cmd]).contains(cmd));
    }
}

#[test]
fn vault_round_trip() {
    let lab = Lab::new("vault");
    for id in ["one", "two", "signer"] {
        let out = Command::new("openssl")
            .current_dir(&lab.0)
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=Test",
                "-keyout",
                id,
                "-out",
                &format!("{id}.pem"),
                "-days",
                "1",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let public = lab.0.join("inventory.pub");
    let sig = lab.0.join("inventory.sig");
    assert!(Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(lab.0.join("signer"))
        .args(["-pubout", "-out"])
        .arg(&public)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(lab.0.join("signer"))
        .arg("-out")
        .arg(&sig)
        .arg("examples/assets.csv")
        .status()
        .unwrap()
        .success());
    let root = lab.0.join("store");
    let run = |key: &str, args: &[&str], ok: bool| {
        let o = Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .env("IRONTRACE_KEY", lab.0.join(key))
            .env("IRONTRACE_INVENTORY_KEY", &public)
            .env("IRONTRACE_NEW_KEY", lab.0.join("two"))
            .arg("--workspace")
            .arg(&root)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            o.status.success(),
            ok,
            "{args:?} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    };
    run(
        "one",
        &["vault", lab.0.join("one.pem").to_str().unwrap()],
        true,
    );
    run("one", &["inventory", "examples/assets.csv"], false);
    run(
        "one",
        &["inventory", "examples/minimal.csv", sig.to_str().unwrap()],
        false,
    );
    run(
        "one",
        &["inventory", "examples/assets.csv", sig.to_str().unwrap()],
        true,
    );
    run("one", &["import", "examples/reports.csv"], true);
    assert!(run("one", &["assess"], true).contains("CONFLICT"));
    run("two", &["assess"], false);
    run("one", &["case", "new", "a"], true);
    run("one", &["case", "note", "a", "private observation"], true);
    assert!(run("one", &["case", "show", "a"], true).contains("private observation"));
    for (file, needle) in [
        ("case-a.txt", "private observation"),
        ("00000002/assets.csv", "Feeder"),
        ("00000002/reports.csv", "LAB-01"),
    ] {
        assert!(!String::from_utf8_lossy(&fs::read(root.join(file)).unwrap()).contains(needle))
    }
    let base = lab.0.join("baseline");
    let copy = lab.0.join("rotated");
    let dest = copy.to_str().unwrap();
    let checkpoint = base.to_str().unwrap();
    run("one", &["checkpoint", checkpoint], true);
    for (cert, ok) in [("one.pem", false), ("two.pem", true)] {
        run(
            "one",
            &[
                "rekey",
                dest,
                checkpoint,
                lab.0.join(cert).to_str().unwrap(),
            ],
            ok,
        );
        assert_eq!(copy.exists(), ok);
    }
    run("one", &["verify", checkpoint], true);
    for (key, ok) in [("one", false), ("two", true)] {
        let out = Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .env("IRONTRACE_KEY", lab.0.join(key))
            .env("IRONTRACE_INVENTORY_KEY", &public)
            .arg("--workspace")
            .arg(&copy)
            .args(["case", "show", "a"])
            .output()
            .unwrap();
        assert_eq!(out.status.success(), ok);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).contains("private observation"),
            ok
        );
    }
    let file = root.join("00000002/assets.csv");
    let original = fs::read(&file).unwrap();
    assert!(Command::new("openssl")
        .args([
            "cms",
            "-encrypt",
            "-binary",
            "-aes-256-gcm",
            "-outform",
            "DER",
            "-recip"
        ])
        .arg(root.join("recipient.pem"))
        .args([
            "-keyopt",
            "rsa_padding_mode:oaep",
            "-keyopt",
            "rsa_oaep_md:sha256",
            "-in",
            "examples/minimal.csv",
            "-out"
        ])
        .arg(&file)
        .status()
        .unwrap()
        .success());
    for command in ["doctor", "assess", "status"] {
        let out = Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .env("IRONTRACE_KEY", lab.0.join("one"))
            .env("IRONTRACE_INVENTORY_KEY", &public)
            .arg("--workspace")
            .arg(&root)
            .arg(command)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("inventory signature"));
    }
    fs::write(&file, original).unwrap();
    run("one", &["doctor"], true);
    let mut data = fs::read(&file).unwrap();
    *data.last_mut().unwrap() ^= 1;
    fs::write(file, data).unwrap();
    run("one", &["assess"], false);
}

#[test]
fn checkpoint_detects_edits() {
    let lab = Lab::new("integrity");
    lab.run(&["demo"]);
    let p = lab.0.join("trusted");
    let dest = p.to_str().unwrap();
    lab.run(&["checkpoint", dest]);
    lab.run(&["verify", dest]);
    fs::write(
        lab.0.join("store/00000001/assets.csv"),
        "id,vendor,product\nX,Y,Z",
    )
    .unwrap();
    lab.call(&["verify", dest], false);
}

#[test]
fn missing_history() {
    let lab = Lab::new("missing");
    lab.run(&["demo"]);
    fs::rename(lab.0.join("store/00000001"), lab.0.join("earlier")).unwrap();
    fs::create_dir(lab.0.join("store/00000000")).unwrap();
    lab.call(&["status"], false);
}

#[test]
fn csaf_and_kev() {
    let lab = Lab::new("csaf");
    let file = lab.0.join("input.json");
    let out = lab.0.join("output.csv");
    let merged = lab.0.join("merged.csv");
    let input = include_str!("../examples/advisory.json");
    fs::write(
        &file,
        input.replace("\"product_id\": \"pid\"", "\"product_id\": \"other\""),
    )
    .unwrap();
    let cmd = ["csaf", out.to_str().unwrap(), file.to_str().unwrap()];
    lab.call(&cmd, false);
    assert!(!out.exists());
    fs::write(file.as_path(), input).unwrap();
    lab.run(&cmd);
    lab.call(&cmd, false);
    lab.call(
        &[
            "combine",
            merged.to_str().unwrap(),
            out.to_str().unwrap(),
            out.to_str().unwrap(),
        ],
        false,
    );
    lab.run(&[
        "combine",
        merged.to_str().unwrap(),
        out.to_str().unwrap(),
        "examples/reports.csv",
    ]);
    lab.run(&["init"]);
    lab.run(&["inventory", "examples/assets.csv"]);
    lab.run(&["import", merged.to_str().unwrap()]);
    let result = lab.run(&["explain", "R-11"]);
    assert!(result.contains("SIM-CVE") && result.contains("MATCH"));
}

#[test]
fn ics_graph() {
    let lab = Lab::new("graph");
    let file = lab.0.join("input.json");
    let out = lab.0.join("catalog.csv");
    fs::write(&file, include_str!("../examples/ics.json")).unwrap();
    lab.run(&["catalog", file.to_str().unwrap(), out.to_str().unwrap()]);
    for term in ["night", "sample b"] {
        assert!(lab
            .run(&["lookup", out.to_str().unwrap(), term])
            .contains("Group A uses b Sample B"))
    }
    lab.call(&["lookup", out.to_str().unwrap(), "Inactive"], false);
}

#[test]
fn range_overlap() {
    let lab = Lab::new("range");
    let file = lab.0.join("ranges.csv");
    fs::write(&file,"id,subject,title,vendor,product,version,source,published,claim\n1,S,T,Aster,Relay 8,\">=2.0,<2.10\",A,2026-01-01,affected\n2,S,T,Aster,Relay 8,2.4,B,2026-01-02,unaffected").unwrap();
    lab.run(&["init"]);
    lab.run(&["inventory", "examples/assets.csv"]);
    lab.run(&["import", file.to_str().unwrap()]);
    assert!(lab.run(&["assess"]).contains("CONFLICT"));
}

#[test]
fn transitions_and_filters() {
    let lab = Lab::new("transitions");
    lab.run(&["demo"]);
    assert!(lab.run(&["changes"]).contains("MATCH     "));
    assert!(lab.run(&["changes", "1", "2"]).contains("CONFLICT"));
    assert!(lab
        .run(&["assets", "sector=Power", "OR", "vendor=Birch"])
        .contains("2 records"));
    lab.call(&["assets", "OR", "vendor=Birch"], false);
    assert!(lab
        .run(&["freshness", "7", "2026-01-08"])
        .contains("Lab bulletin A"));
    lab.call(&["freshness", "7", "2026-02-29"], false);
    assert_eq!(lab.run(&["timeline", "LAB-01"]).lines().count(), 1);
}

#[test]
fn parser_fails_closed() {
    let lab = Lab::new("parser");
    fs::write(
        lab.0.join("sample.json"),
        include_str!("../examples/single.json"),
    )
    .unwrap();
    for mode in ["invalid", "isolated"] {
        let out = Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .current_dir(&lab.0)
            .env("IRONTRACE_PARSER", mode)
            .env("PATH", &lab.0)
            .args(["catalog", "sample.json", "out.csv"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!lab.0.join("out.csv").exists());
    }
}

#[test]
fn refuse_overlapping_writes() {
    let lab = Lab::new("writer");
    lab.run(&["demo"]);
    let lock = fs::File::open(lab.0.join("store/mode")).unwrap();
    lock.lock().unwrap();
    assert!(lab
        .call(&["inventory", "examples/minimal.csv"], false)
        .contains("busy"));
    drop(lock);
    assert!(lab.run(&["status"]).contains("snapshot 2"));
}

#[cfg(unix)]
#[test]
fn no_linked_inventory() {
    let lab = Lab::new("symlinks");
    lab.run(&["demo"]);
    let link = lab.0.join("alias.csv");
    std::os::unix::fs::symlink(fs::canonicalize("examples/assets.csv").unwrap(), &link).unwrap();
    lab.call(&["inventory", link.to_str().unwrap()], false);
    lab.call(
        &["checkpoint", lab.0.join("store/check").to_str().unwrap()],
        false,
    );
}

#[test]
fn command_inventory() {
    let lab = Lab::new("commands");
    assert_eq!(lab.run(&["help"]), include_str!("../COMMANDS.txt"));
}

#[test]
fn demo_replay_is_deterministic() {
    let lab = Lab::new("replay");
    lab.run(&["demo"]);
    let before = lab.run(&["replay", "2", "--json"]);
    lab.run(&["inventory", "examples/minimal.csv"]);
    assert_eq!(before, lab.run(&["replay", "2", "--json"]));
}

#[test]
fn parser_mutations() {
    let lab = Lab::new("mutation");
    lab.run(&["init"]);
    let input = lab.0.join("sample.csv");
    let seed = b"id,vendor,product\nS-1,Aster,\"Relay, 1\"\n";
    for i in 0..seed.len() {
        let mut value = seed.to_vec();
        value[i] = 0x1b;
        fs::write(&input, value).unwrap();
        lab.call(&["inventory", input.to_str().unwrap()], false);
    }
    assert!(lab.run(&["status"]).contains("snapshot 0"));
}

#[test]
fn explicit_alias() {
    let lab = Lab::new("alias");
    lab.run(&["demo"]);
    let p = lab.0.join("plant.csv");
    fs::write(&p,"id,vendor,product,alias_vendor,alias_product,version\nlocal,Existing name,Old product,Aster,Relay 8,2.4").unwrap();
    lab.run(&["inventory", p.to_str().unwrap()]);
    assert!(lab.run(&["assess"]).contains("CONFLICT"));
    assert!(lab.run(&["explain", "local"]).contains("Aster Relay 8"));
    assert!(lab.run(&["coverage"]).contains("1/1"));
}
#[test]
fn signed_sequence() {
    let lab = Lab::new("revision");
    let openssl = |args: &[&str]| {
        assert!(Command::new("openssl")
            .current_dir(&lab.0)
            .args(args)
            .output()
            .unwrap()
            .status
            .success())
    };
    openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        "key",
    ]);
    openssl(&["pkey", "-in", "key", "-pubout", "-out", "public"]);
    lab.run(&["init", lab.0.join("public").to_str().unwrap()]);
    for (i, accept) in [(12, true), (12, false), (11, false), (13, true)] {
        fs::write(lab.0.join("feed"),format!("id,subject,title,vendor,product,source,published,claim,revision\nS,S,T,X,Y,Z,2026-01-01,review,{i}")).unwrap();
        openssl(&[
            "dgst",
            "-sha256",
            "-sign",
            "key",
            "-out",
            "signature",
            "feed",
        ]);
        lab.call(
            &[
                "import",
                lab.0.join("feed").to_str().unwrap(),
                lab.0.join("signature").to_str().unwrap(),
            ],
            accept,
        );
    }
    assert!(lab.run(&["status"]).contains("snapshot 2"));
}

#[test]
fn verified_restore() {
    let lab = Lab::new("restore");
    lab.run(&["demo"]);
    let base = lab.0.join("baseline");
    let path = base.to_str().unwrap();
    lab.run(&["checkpoint", path]);
    let copy = lab.0.join("restored");
    let cmd = ["restore", copy.to_str().unwrap(), path];
    lab.run(&cmd);
    lab.call(&cmd, false);
    fs::rename(&copy, lab.0.join("backup")).unwrap();
    fs::write(lab.0.join("store/00000002/event"), "").unwrap();
    lab.call(&["status"], false);
    lab.call(&cmd, false);
    assert!(!copy.exists());
}

#[test]
fn queue_details() {
    use std::io::Write;
    use std::process::Stdio;
    let lab = Lab::new("queue");
    lab.run(&["demo"]);
    let mut child = Command::new(env!("CARGO_BIN_EXE_irontrace"))
        .arg("--workspace")
        .arg(lab.0.join("store"))
        .arg("queue")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"/relay\n1\n\nq\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("LAB-01"));
}

#[test]
fn collect_and_prepare() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new("collect");
    let curl = lab.0.join("curl");
    fs::write(&curl,r#"#!/bin/sh
for url do :; done
case "$url" in
    */ics-attack.json) cat examples/ics.json ;;
    */ssa-100001.json) cat examples/advisory.json ;;
    */known_exploited_vulnerabilities.csv) printf 'cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription\nSIM-X,Aster,Relay 8,Test,2024-02-29,Details\n' ;;
    *) exit 1 ;;
esac
"#).unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
    let raw = lab.0.join("raw");
    let collect = |name: &str| {
        Command::new(env!("CARGO_BIN_EXE_irontrace-collect"))
            .env("PATH", format!("{}:/usr/bin:/bin", lab.0.display()))
            .arg("sync")
            .arg(&raw)
            .args(["kev", "ics", name])
            .output()
            .unwrap()
            .status
            .success()
    };
    for invalid in ["unlisted", "ssa-000000", "kev"] {
        assert!(!collect(invalid));
        assert!(!raw.exists());
    }
    assert!(collect("ssa-100001"));
    let review = lab.0.join("review");
    let cmd = ["prepare", raw.to_str().unwrap(), review.to_str().unwrap()];
    fs::write(raw.join("z.json"), "{}").unwrap();
    lab.call(&cmd, false);
    assert!(!review.exists());
    fs::remove_file(raw.join("z.json")).unwrap();
    lab.run(&cmd);
    lab.call(&cmd, false);
    let reports = review.join("reports.csv");
    assert!(fs::read_to_string(&reports)
        .unwrap()
        .contains("input_sha256"));
    assert!(review.join("catalog.csv").is_file());
    assert_eq!(
        fs::read_to_string(review.join("sources.sha256"))
            .unwrap()
            .lines()
            .count(),
        3
    );
    lab.run(&["init"]);
    lab.run(&["import", reports.to_str().unwrap()]);
}

#[test]
fn validate_outcomes() {
    let lab = Lab::new("validation");
    lab.run(&["demo"]);
    assert!(lab
        .run(&["validate", "examples/expected.csv"])
        .contains("0 differences"));
    let input = include_str!("../examples/expected.csv");
    let file = lab.0.join("expected.csv");
    for invalid in [
        input.replace("CONFLICT", "NONE"),
        input.replace("NONE", "MATCH"),
        input.replace("P-07,SIM-100,NONE", ""),
        input.replace("SIM-404", "missing"),
        input.replace("SIM-202", "SIM-404"),
        format!("{input}R-11,SIM-100,CONFLICT\n"),
    ] {
        fs::write(&file, invalid).unwrap();
        lab.call(&["validate", file.to_str().unwrap()], false);
    }
}

#[test]
fn similar_names_stay_unmatched() {
    let lab = Lab::new("unmatched");
    lab.run(&["demo"]);
    let input = lab.0.join("inventory.csv");
    fs::write(&input,"id,vendor,product,version\nA,Aster,Relay 8,2.4\nB,Aster,Relay-8,2.4\nC,Aster,Relay 80,2.4\n").unwrap();
    lab.run(&["inventory", input.to_str().unwrap()]);
    let result = lab.run(&["assess", "--json"]);
    assert!(result.contains(r#""unmatched_assets":["B","C"]"#));
    assert!(result.contains(r#""inventory_verified":false"#));
    assert_eq!(result.matches("CONFLICT").count(), 1);
    let coverage = lab.run(&["coverage"]);
    assert_eq!(coverage.matches("Check possible alias").count(), 1);
    assert!(coverage.contains("Aster / Relay 8"));
    assert!(lab.run(&["brief"]).contains("No product record for 2"));
    assert!(lab.run(&["doctor"]).contains("origin unverified"));
}

#[test]
fn external_inventory_policy() {
    let lab = Lab::new("auth");
    let public = lab.0.join("signer.pub");
    let private = lab.0.join("signer.key");
    let sig = lab.0.join("assets.sig");
    let store = lab.0.join("store");
    let openssl = |args: &[&str]| {
        assert!(Command::new("openssl")
            .current_dir(&lab.0)
            .args(args)
            .output()
            .unwrap()
            .status
            .success())
    };
    fs::copy("examples/assets.csv", lab.0.join("assets.csv")).unwrap();
    openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        "signer.key",
    ]);
    openssl(&["pkey", "-in", "signer.key", "-pubout", "-out", "signer.pub"]);
    openssl(&[
        "dgst",
        "-sha256",
        "-sign",
        "signer.key",
        "-out",
        "assets.sig",
        "assets.csv",
    ]);
    let run = |key: &std::path::Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .env("IRONTRACE_INVENTORY_KEY", key)
            .arg("--workspace")
            .arg(&store)
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(!run(&private, &["init"]));
    assert!(run(&public, &["init"]));
    assert!(run(
        &public,
        &["inventory", "examples/assets.csv", sig.to_str().unwrap()]
    ));
    assert!(run(&public, &["import", "examples/reports.csv"]));
    assert!(run(&public, &["doctor"]));
    lab.call(&["assess"], false);
    fs::copy(&public, store.join("local.pub")).unwrap();
    assert!(!run(&store.join("local.pub"), &["assess"]));
    fs::write(store.join("mode"), "local").unwrap();
    fs::remove_file(store.join("00000002/assets.sig")).unwrap();
    assert!(!run(&public, &["assess"]));
}

#[test]
fn operator_export() {
    let lab = Lab::new("handover");
    lab.run(&["demo"]);
    let source = lab.0.join("reports.csv");
    fs::write(
        &source,
        include_str!("../examples/reports.csv")
            .replace("Lab bulletin A", "</div><script>alert(1)</script>"),
    )
    .unwrap();
    lab.run(&["import", source.to_str().unwrap()]);
    let dest = lab.0.join("report.html");
    let cmd = ["handover", dest.to_str().unwrap(), "site=North"];
    lab.run(&cmd);
    let html = fs::read_to_string(&dest).unwrap();
    assert!(html.contains(include_str!("../brand/horizontal-primary.svg")));
    assert!(html.contains("prefers-color-scheme:dark"));
    assert!(html.contains("R-11") && html.contains("LAB-01") && html.contains("Lab A"));
    assert!(!html.contains("D-22") && !html.contains("<script>"));
    assert!(html.contains("&lt;script&gt;") && html.contains("default-src 'none'"));
    lab.call(&cmd, false);
    lab.call(
        &["handover", lab.0.join("store/leak.html").to_str().unwrap()],
        false,
    );
    assert!(!lab.0.join("store/leak.html").exists());
    lab.run(&["doctor"]);
}

#[test]
fn revision_preserves_fields() {
    let lab = Lab::new("revision-export");
    for (kind, name) in [("reports", "reports.csv"), ("inventory", "assets.csv")] {
        let path = lab.0.join(name);
        let source = format!("examples/{name}");
        let dest = path.to_str().unwrap();
        lab.call(&["revision", kind, "0", &source, dest], false);
        lab.run(&["revision", kind, "12", &source, dest]);
        lab.call(
            &[
                "revision",
                kind,
                "13",
                dest,
                lab.0.join("next").to_str().unwrap(),
            ],
            false,
        );
        assert!(fs::read_to_string(path)
            .unwrap()
            .lines()
            .skip(1)
            .all(|s| s.ends_with(",12")));
    }
}

#[test]
fn conditional_advisory_requires_review() {
    let lab = Lab::new("conditional");
    let raw = include_str!("../examples/advisory.json");
    let source = lab.0.join("source.json");
    for (i, (input, ok)) in [
        (raw.replace("final", "interim"), true),
        (
            raw.replace("Relay 8 v2.4", "Relay 8 v2.4 in legacy mode"),
            true,
        ),
        (raw.replace("final", "draft"), false),
        (format!("{raw}\n{raw}"), false),
        (raw.replace("known_affected", "under_investigation"), true),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(&source, input).unwrap();
        let out = lab.0.join(format!("{i}.csv"));
        lab.call(
            &["csaf", out.to_str().unwrap(), source.to_str().unwrap()],
            ok,
        );
        if ok {
            assert!(fs::read_to_string(out).unwrap().contains("\"review\""))
        } else {
            assert!(!out.exists())
        }
    }
}

#[test]
fn unknown_firmware_keeps_disagreement_visible() {
    let lab = Lab::new("disagreement");
    lab.run(&["demo"]);
    let input = lab.0.join("asset.csv");
    fs::write(&input, "id,vendor,product\nR,Aster,Relay 8\n").unwrap();
    lab.run(&["inventory", input.to_str().unwrap()]);
    for args in [
        &["assess"][..],
        &["assess", "--json"],
        &["brief"],
        &["explain", "R"],
    ] {
        let out = lab.run(args);
        assert!(
            out.contains("CONFLICT") && out.contains("disagree") && out.contains("missing"),
            "{out}"
        );
    }
    let reports = lab.0.join("claims.csv");
    fs::write(&reports,"id,subject,title,vendor,product,source,published,claim,version\n1,S,T,Aster,Relay 8,A,2026-01-01,affected,1\n2,S,T,Aster,Relay 8,B,2026-01-01,unaffected,2").unwrap();
    lab.run(&["import", reports.to_str().unwrap()]);
    let out = lab.run(&["assess", "--json"]);
    assert!(out.contains("REVIEW") && !out.contains("CONFLICT"));
}

#[test]
fn interrupted_stage_is_outside_committed_history() {
    let lab = Lab::new("orphan");
    lab.run(&["demo"]);
    let baseline = lab.0.join("approved");
    let base = baseline.to_str().unwrap();
    lab.run(&["checkpoint", base]);
    let orphan = lab.0.join("store/.stage-123456");
    fs::create_dir(&orphan).unwrap();
    fs::write(orphan.join("assets.csv"), "unfinished").unwrap();
    for cmd in [&["doctor"][..], &["verify", base]] {
        let out = Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .arg("--workspace")
            .arg(lab.0.join("store"))
            .args(cmd)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(".stage-123456"));
    }
    let dest = lab.0.join("copy");
    lab.run(&["restore", dest.to_str().unwrap(), base]);
    assert!(orphan.exists() && !dest.join(".stage-123456").exists());
    std::os::unix::fs::symlink(&orphan, lab.0.join("store/.stage-987")).unwrap();
    assert!(lab.call(&["verify", base], false).contains(".stage-987"));
    fs::remove_file(lab.0.join("store/.stage-987")).unwrap();
    fs::create_dir(lab.0.join("store/unexpected")).unwrap();
    assert!(lab.call(&["doctor"], false).contains("unexpected"));
}

#[test]
fn missing_openssl_is_not_a_bad_signature() {
    let lab = Lab::new("missing-openssl");
    let key = lab.0.join("test");
    let public = lab.0.join("public");
    let sig = lab.0.join("sig");
    assert!(Command::new("openssl")
        .args(["genpkey", "-algorithm", "RSA", "-out"])
        .arg(&key)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&key)
        .args(["-pubout", "-out"])
        .arg(&public)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(&key)
        .arg("-out")
        .arg(&sig)
        .arg("examples/reports.csv")
        .output()
        .unwrap()
        .status
        .success());
    lab.run(&["init", public.to_str().unwrap()]);
    let args = ["import", "examples/reports.csv", sig.to_str().unwrap()];
    let out = Command::new(env!("CARGO_BIN_EXE_irontrace"))
        .arg("--workspace")
        .arg(lab.0.join("store"))
        .env("PATH", &lab.0)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("OpenSSL") && err.contains("PATH") && !err.contains("rejected"),
        "{err}"
    );
    lab.run(&args);
    fs::write(&sig, b"invalid").unwrap();
    assert!(lab.call(&args, false).contains("report signature"));
}

#[test]
fn explanation_distinguishes_excluded_versions() {
    let lab = Lab::new("exclusion");
    lab.run(&["demo"]);
    let out = lab.run(&["explain", "B-17"]);
    assert!(
        out.contains("LAB-06")
            && out.contains("7.1")
            && out.contains("6.9")
            && out.contains("Excluded")
    );
    assert!(!out.contains("No applicable records"));
    assert!(lab.run(&["explain", "P-07"]).contains("No product record"));
}

#[test]
fn closed_pipe_ends_cleanly() {
    use std::process::Stdio;
    let lab = Lab::new("closed");
    let input = lab.0.join("assets.csv");
    let mut csv = String::from("id,vendor,product\n");
    for i in 0..20000 {
        csv.push_str(&format!("{i},Aster,Relay 8\n"));
    }
    fs::write(&input, csv).unwrap();
    lab.run(&["init"]);
    lab.run(&["inventory", input.to_str().unwrap()]);
    let mut child = Command::new(env!("CARGO_BIN_EXE_irontrace"))
        .arg("--workspace")
        .arg(lab.0.join("store"))
        .arg("assets")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
}

#[test]
fn readable_diagnostics() {
    let lab = Lab::new("diagnostics");
    let error = lab.call(&["not-a-command"], false);
    assert!(error.contains("'not-a-command'") && !error.contains("\\'"));
    let unsafe_arg = lab.call(&["bad\x1b[2J"], false);
    assert!(!unsafe_arg.contains('\x1b'));
}

#[test]
fn intelligence_brief_links_evidence_without_claiming_activity() {
    let lab = Lab::new("intel");
    lab.run(&["demo"]);
    let catalog = lab.0.join("catalog.csv");
    let path = catalog.to_str().unwrap();
    lab.run(&["catalog", "examples/ics.json", path]);
    let output = lab.run(&["intel", path]);
    for expected in [
        "MATCH → CONFLICT",
        "affected (reports 2, declared origins 1)",
        "cites LAB-01",
        "Event recording may be interrupted",
        "campaign-a attributed-to a",
        "MALWARE LEAD",
        "Group A",
        "Independent corroboration not established",
        "do not establish local activity",
    ] {
        assert!(output.contains(expected), "{expected}: {output}");
    }
    assert!(!output.contains("CORROBORATED"));
    let json = lab.run(&["intel", path, "1", "--json"]);
    assert!(json.contains(r#""baseline":1"#));
    assert!(json.contains(r#""catalog_pinned":false"#));
    let hash = json
        .split("\"catalog_sha256\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let pinned = || {
        Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .env("IRONTRACE_CATALOG_SHA256", hash)
            .arg("--workspace")
            .arg(lab.0.join("store"))
            .args(["intel", path, "--json"])
            .output()
            .unwrap()
    };
    assert!(pinned().status.success());
    fs::write(catalog.as_path(), "altered").unwrap();
    let result = pinned();
    assert!(!result.status.success() && result.stdout.is_empty());
}

#[test]
fn corroboration_needs_distinct_reviewed_roots_and_matching_scope() {
    let lab = Lab::new("roots");
    lab.run(&["demo"]);
    let input = lab.0.join("claims.csv");
    for (second, expected) in [
        ("B,Y,review2,2.4,,def", true),
        ("B,Y,review2,2.4,A1,def", false),
        ("B,Y,review2,2.4,,abc", false),
        ("a,Y,review2,2.4,,def", false),
        ("B,x,review2,2.4,,def", false),
        ("B,Y,,2.4,,def", false),
        ("B,Y,review2,>=2,,def", false),
    ] {
        fs::write(&input,format!("id,subject,title,vendor,product,source,published,claim,origin,independence_group,review_ref,version,parent,input_sha256\nA1,S,T,Aster,Relay 8,Lab,2026-01-01,affected,A,X,review1,2.4,,abc\nB1,S,T,Aster,Relay 8,Team,2026-01-01,affected,{second}")).unwrap();
        lab.run(&["import", input.to_str().unwrap()]);
        assert_eq!(
            lab.run(&["intel"]).contains("CORROBORATED"),
            expected,
            "{second}"
        );
    }
}

#[test]
fn intel_distinguishes_reviewed_context_missing_refs_and_partial_words() {
    let lab = Lab::new("context");
    lab.run(&["demo"]);
    let input = lab.0.join("asset.csv");
    fs::write(&input,"id,vendor,product,sector,campaign_ids,malware_ids,context_source\nA,Aster,Relay 80,Empowered,campaign-a,b,Assessment-1\nB,Aster,Relay 80,Empowered,b,absent,Assessment-2").unwrap();
    lab.run(&["inventory", input.to_str().unwrap()]);
    let catalog = lab.0.join("index.csv");
    lab.run(&["catalog", "examples/ics.json", catalog.to_str().unwrap()]);
    let output = lab.run(&["intel", catalog.to_str().unwrap()]);
    assert!(output.contains("Assessment-1") && output.contains("Group A"));
    assert!(output.contains("missing or wrong type"));
    assert!(!output.contains("MALWARE LEAD") && !output.contains("SECTOR LEAD"));
}

#[test]
fn intel_utc_baseline_and_evidence_revisions() {
    let lab = Lab::new("utc");
    lab.run(&["demo"]);
    fs::write(
        lab.0.join("store/00000001/event"),
        "86400 demo baseline   assets.csv reports.csv",
    )
    .unwrap();
    let out = lab.run(&["intel", "-", "1970-01-02", "--json"]);
    assert!(out.contains(r#""baseline":1"#) && out.contains("MATCH → CONFLICT"));
    lab.call(&["intel", "-", "1970-01-01"], false);
    lab.call(&["intel", "-", "2026-02-29"], false);
    let revised = lab.0.join("revised.csv");
    lab.run(&[
        "revision",
        "reports",
        "2",
        "examples/reports.csv",
        revised.to_str().unwrap(),
    ]);
    lab.run(&["import", revised.to_str().unwrap()]);
    assert!(lab.run(&["intel"]).contains("0 changed findings"));
    fs::write(
        &revised,
        include_str!("../examples/reports.csv").replace("Lab bulletin A", "Corrected bulletin"),
    )
    .unwrap();
    lab.run(&["import", revised.to_str().unwrap()]);
    assert!(lab
        .run(&["intel"])
        .contains("evidence or asset record revised"));
}

#[test]
fn intel_html_is_inert_and_respects_pinning() {
    let lab = Lab::new("intel-html");
    lab.run(&["demo"]);
    let raw = lab.0.join("claims.csv");
    fs::write(
        &raw,
        include_str!("../examples/reports.csv").replace(
            "Event recording",
            "<script>alert(1)</script> Event recording",
        ),
    )
    .unwrap();
    lab.run(&["import", raw.to_str().unwrap()]);
    let manifest = lab.0.join("approved");
    lab.run(&["checkpoint", manifest.to_str().unwrap()]);
    let dest = lab.0.join("brief.html");
    let run = |file: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_irontrace"))
            .env("IRONTRACE_CHECKPOINT", &manifest)
            .arg("--workspace")
            .arg(lab.0.join("store"))
            .arg("intel-html")
            .arg(file)
            .output()
            .unwrap()
    };
    assert!(run(&dest).status.success());
    assert!(!run(&dest).status.success());
    assert!(!run(&lab.0.join("store/brief.html")).status.success());
    let html = fs::read_to_string(dest).unwrap();
    assert!(html.contains(include_str!("../brand/horizontal-primary.svg")));
    assert!(html.contains("prefers-color-scheme:dark"));
    assert!(html.contains("Checkpoint verified") && html.contains("default-src 'none'"));
    assert!(html.contains("&lt;script&gt;") && !html.contains("<script>"));
    assert!(html.contains("Feeder protection") && html.contains("LAB-01"));
}
