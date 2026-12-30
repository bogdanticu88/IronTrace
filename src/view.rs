use crate::{data::Row, engine::*, store::Snapshot, Result};
use std::collections::{BTreeMap, BTreeSet};

pub fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}
pub fn object(r: &Row) -> String {
    format!(
        "{{{}}}",
        r.0.iter()
            .map(|(k, v)| format!("{}:{}", quote(k), quote(v)))
            .collect::<Vec<_>>()
            .join(",")
    )
}
pub fn list(rows: Vec<&Row>, json: bool) {
    if json {
        println!(
            "[{}]",
            rows.iter().map(|r| object(r)).collect::<Vec<_>>().join(",")
        );
        return;
    }
    for r in &rows {
        println!(
            "{:16} {:20} {:22} {:12} {} {}",
            &r["id"], &r["vendor"], &r["product"], &r["version"], &r["site"], &r["title"]
        )
    }
    println!("{} records", rows.len())
}
pub fn report(s: &Snapshot, cmd: &str, args: &[String], json: bool) -> Result<()> {
    if s.assets.is_empty() || s.reports.is_empty() {
        return Err("load both inventory and reports first. See 'irontrace help'".into());
    }
    let selected = if cmd == "explain" {
        let a = s
            .assets
            .iter()
            .find(|r| r["id"] == args[0])
            .ok_or("asset not found. Run 'irontrace assets'")?;
        vec![a.clone()]
    } else {
        select(&s.assets, args)?.into_iter().cloned().collect()
    };
    if selected.is_empty() {
        return Err("no assets match the filters".into());
    }
    let findings = assess(&selected, &s.reports)?;
    let missing = unmatched(&selected, &s.reports);
    if json {
        let rows = findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"id\":{},\"subject\":{},\"status\":{},\"reason\":{},\"reports\":[{}]}}",
                    quote(&f.asset["id"]),
                    quote(f.subject),
                    quote(f.status),
                    quote(f.reason),
                    f.evidence
                        .iter()
                        .map(|r| quote(&r["id"]))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            })
            .collect::<Vec<_>>();
        println!(
            "{{\"snapshot\":{},\"assets\":{},\"inventory_verified\":{},\"reports_verified\":{},\"checkpoint_verified\":{},\"unmatched_assets\":[{}],\"findings\":[{}]}}",
            s.n,
            selected.len(),
            s.inventory_verified,
            s.reports_verified,
            crate::trust::enabled(),
            missing.iter().map(|id|quote(id)).collect::<Vec<_>>().join(","),
            rows.join(",")
        );
        return Ok(());
    }
    println!(
        "\n  Snapshot {}   /   {} assets   /   {} review items\n",
        s.n,
        selected.len(),
        findings.len()
    );
    show_limits(s, missing.len());
    if cmd == "explain" {
        let a = &selected[0];
        println!(
            "  {}   {} {}   version {}\n  {}  {}  {}\n",
            &a["id"],
            &a["vendor"],
            &a["product"],
            known(&a["version"]),
            &a["site"],
            &a["process"],
            &a["owner"]
        );
    }
    if cmd == "explain" {
        let asset = &selected[0];
        let keys = identities(asset);
        let included: BTreeSet<_> = findings.iter().map(|f| f.subject).collect();
        for r in s.reports.iter().filter(|r| keys.contains(&key(r))) {
            if crate::firmware::compare(&asset["version"], &r["version"])
                == crate::firmware::Scope::Outside
            {
                println!("  Excluded {} ({})   Installed version {} is outside reported scope {}   Source: {}",&r["id"],&r["subject"],&asset["version"],&r["version"],&r["source"]);
            } else if &r["claim"] == "unaffected" && !included.contains(&r["subject"]) {
                println!("  {} ({})   Source {} reports unaffected for scope {}. Confirm local applicability.",&r["id"],&r["subject"],&r["source"],known(&r["version"]));
            }
        }
    } else if findings.is_empty() {
        println!("  No findings. Check version exclusions with explain and missing products with coverage.")
    }
    for f in &findings {
        let a = f.asset;
        println!(
            "  {:10} {:15} {:16} {} {}   {}",
            f.status, &a["id"], f.subject, &a["vendor"], &a["product"], &a["site"]
        );
        if cmd != "explain"
            && (f.status == "CONFLICT" || f.evidence.iter().any(|r| &r["claim"] == "unaffected"))
        {
            println!("  {}", f.reason);
        }
        match cmd {
            "explain" => details(f),
            "brief" => {
                println!(
                    "  Process: {}   Owner: {}   Exposure: {}",
                    known(&a["process"]),
                    known(&a["owner"]),
                    known(&a["exposure"])
                );
                let action = match f.status {
                    "CONFLICT" => "Ask the asset owner to reconcile the conflicting advisories.",
                    "MATCH" => "Compare maintenance records with the vendor advisory.",
                    _ => "Confirm the installed version and affected range with the vendor.",
                };
                println!("  {action}");
                for r in &f.evidence {
                    println!(
                        "  Evidence: {}   {}   {}   {}",
                        &r["source"], &r["published"], &r["claim"], &r["id"]
                    );
                    conditions(r);
                }
                println!();
            }
            _ => (),
        }
    }
    println!("\n  Matches do not establish compromise or authorise equipment changes.");
    if cmd == "assess" {
        if let Some(f) = findings.first() {
            println!("  Next   Use explain with asset ID {}", &f.asset["id"])
        }
    }
    Ok(())
}
pub fn known(s: &str) -> &str {
    if s.is_empty() {
        "unknown"
    } else {
        s
    }
}
pub fn unmatched<'a>(assets: &'a [Row], reports: &[Row]) -> Vec<&'a str> {
    let products: BTreeSet<_> = reports.iter().map(key).collect();
    assets
        .iter()
        .filter(|a| identities(a).is_disjoint(&products))
        .map(|a| &a["id"])
        .collect()
}

pub fn show_limits(s: &Snapshot, missing: usize) {
    if !s.inventory_verified {
        println!("  Inventory origin unverified. No inventory signature checked.");
    }
    if !s.reports_verified {
        println!("  Report signatures unverified.");
    }
    if missing > 0 {
        println!(
            "  No product record for {missing} asset(s). Run 'irontrace coverage' to review gaps."
        );
    }
}

fn compact(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '_' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}

pub fn coverage(s: &Snapshot) {
    let products: BTreeSet<_> = s.reports.iter().map(key).collect();
    let mut candidates = BTreeMap::<_, BTreeSet<_>>::new();
    for r in &s.reports {
        let pair = (compact(&r["vendor"]), compact(&r["product"]));
        if !pair.0.is_empty() && !pair.1.is_empty() {
            candidates
                .entry(pair)
                .or_default()
                .insert((&r["vendor"], &r["product"]));
        }
    }
    let mut count = 0;
    for a in &s.assets {
        let mut gaps = vec![];
        if identities(a).is_disjoint(&products) {
            gaps.push("no product record");
            if let Some(names) = candidates.get(&(compact(&a["vendor"]), compact(&a["product"]))) {
                for (vendor, product) in names.iter().take(3) {
                    println!(
                        "{:16} Check possible alias: {vendor} / {product} (unconfirmed)",
                        &a["id"]
                    );
                }
            }
        } else {
            count += 1
        }
        for col in ["version", "owner", "exposure"] {
            if matches!(&a[col], "" | "unknown") {
                gaps.push(col)
            }
        }
        if !gaps.is_empty() {
            println!("{:16} {}", &a["id"], gaps.join(", "))
        }
    }
    println!(
        "{count}/{} assets have a product in this report set. Coverage does not establish safety.",
        s.assets.len()
    );
}
pub fn evidence(s: &Snapshot, id: &str) -> Result<()> {
    let origins = lineage(&s.reports)?;
    let mut roots = BTreeSet::new();
    let mut count = 0;
    for r in s.reports.iter().filter(|r| &r["subject"] == id) {
        count += 1;
        let root = origins[&r["id"]];
        if !root.is_empty() {
            roots.insert(root);
        }
        println!(
            "{}   {}   {}   {}   origin: {}",
            &r["published"],
            &r["id"],
            &r["source"],
            &r["claim"],
            known(root)
        );
    }
    if count == 0 {
        return Err("subject not found".into());
    }
    println!(
        "{count} reports, {} declared origins. Independence is unverified.",
        roots.len()
    );
    Ok(())
}
fn keyed(rows: &[Row]) -> BTreeMap<&str, &Row> {
    rows.iter().map(|r| (&r["id"], r)).collect()
}
pub fn diff(a: &Snapshot, b: &Snapshot) {
    for (name, left, right) in [
        ("asset", &a.assets, &b.assets),
        ("report", &a.reports, &b.reports),
    ] {
        let (old, new) = (keyed(left), keyed(right));
        for id in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
            let state = match (old.get(id), new.get(id)) {
                (None, Some(_)) => "added",
                (Some(_), None) => "removed",
                (x, y) if x != y => "changed",
                _ => continue,
            };
            println!("{state:9} {name:8} {id}")
        }
    }
    println!("Compared snapshots {} and {}", a.n, b.n)
}

fn conditions(r: &Row) {
    for (field, label) in [
        ("configuration", "Configuration"),
        ("reported_range", "Vendor range"),
        ("publisher_status", "Vendor status"),
    ] {
        if !r[field].is_empty() {
            println!("    {label}: {}", &r[field]);
        }
    }
}
pub fn details(f: &Finding) {
    let a = f.asset;

    println!("  {}", f.reason);
    if !a["alias_product"].is_empty() {
        println!(
            "  Declared alternative: {} {}",
            &a["alias_vendor"], &a["alias_product"]
        );
    }
    for r in &f.evidence {
        println!(
            "    {}  {}  {}  {}  {} {}  version {}\n    {}\n    {}",
            &r["id"],
            &r["published"],
            &r["source"],
            &r["claim"],
            &r["vendor"],
            &r["product"],
            known(&r["version"]),
            &r["title"],
            &r["summary"]
        );
        conditions(r);
    }
}
