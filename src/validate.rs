use crate::{data::parse, engine::assess, store::Snapshot, Result};
use std::collections::{BTreeMap, BTreeSet};

pub fn check(s: &Snapshot, input: &str) -> Result<()> {
    let labels = parse(input, &["id", "subject", "status"])?;
    let assets: BTreeSet<_> = s.assets.iter().map(|r| &r["id"]).collect();
    let subjects: BTreeSet<_> = s.reports.iter().map(|r| &r["subject"]).collect();
    let mut expected = BTreeMap::new();
    let mut covered = BTreeSet::new();
    for row in &labels {
        let key = (&row["id"], &row["subject"]);
        if !assets.contains(key.0) || !subjects.contains(key.1) {
            return Err(format!("unknown asset or subject: {} {}", key.0, key.1).into());
        }
        let status = &row["status"];
        if !matches!(status, "MATCH" | "CONFLICT" | "REVIEW" | "NONE") {
            return Err("expected MATCH, CONFLICT, REVIEW or NONE".into());
        }
        if expected.insert(key, status).is_some() {
            return Err(format!("duplicate expectation: {} {}", key.0, key.1).into());
        }
        covered.insert(key.0);
    }
    if covered != assets || assets.is_empty() {
        return Err("include at least one expectation for every asset".into());
    }
    let findings = assess(&s.assets, &s.reports)?;
    let mut actual: BTreeMap<_, _> = findings
        .iter()
        .map(|f| ((&f.asset["id"], f.subject), f.status))
        .collect();
    let mut errors = 0;
    for ((id, subject), wanted) in expected {
        let got = actual.remove(&(id, subject)).unwrap_or("NONE");
        if wanted != got {
            println!("{id}  {subject}  expected {wanted}, observed {got}");
            errors += 1;
        }
    }
    for ((id, subject), status) in actual {
        println!("{id}  {subject}  unexpected {status}");
        errors += 1;
    }
    println!(
        "Snapshot {}   {} assets   {} expectations   {} differences",
        s.n,
        assets.len(),
        labels.len(),
        errors
    );
    if errors > 0 {
        return Err("assessment differs from reviewed expectations".into());
    }
    Ok(())
}
