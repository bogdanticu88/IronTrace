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
