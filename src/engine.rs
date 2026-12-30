use crate::firmware::{compare, Scope};
use crate::{
    data::{date, Row},
    Result,
};
use std::collections::{BTreeMap, BTreeSet};

pub struct Finding<'a> {
    pub asset: &'a Row,
    pub subject: &'a str,
    pub status: &'static str,
    pub reason: &'static str,
    pub evidence: Vec<&'a Row>,
}

pub fn key(r: &Row) -> (String, String) {
    (r["vendor"].to_lowercase(), r["product"].to_lowercase())
}

pub fn identities(row: &Row) -> BTreeSet<(String, String)> {
    let mut keys = BTreeSet::from([key(row)]);
    if !row["alias_vendor"].is_empty() && !row["alias_product"].is_empty() {
        keys.insert((
            row["alias_vendor"].to_lowercase(),
            row["alias_product"].to_lowercase(),
        ));
    }
    keys
}

pub fn assess<'a>(assets: &'a [Row], intel: &'a [Row]) -> Result<Vec<Finding<'a>>> {
    let mut index = BTreeMap::new();
    for r in intel {
        index.entry(key(r)).or_insert_with(Vec::new).push(r)
    }
    let mut findings = Vec::new();
    let mut pairs = 0;
    for a in assets {
        let mut groups = BTreeMap::new();
        let keys = identities(a);
        for r in keys.iter().filter_map(|k| index.get(k)).flatten() {
            pairs += 1;
            if pairs > 200000 {
                return Err("too many candidate pairs. Split the inventory by site".into());
            }
            if compare(&a["version"], &r["version"]) == Scope::Outside {
                continue;
            }
            groups
                .entry(&r["subject"])
                .or_insert_with(Vec::new)
                .push(*r);
        }
        for (subject, evidence) in groups {
            let has = |claim: &str| evidence.iter().any(|r| &r["claim"] == claim);
            let applies = |claim: &str| {
                evidence.iter().any(|r| {
                    &r["claim"] == claim && compare(&a["version"], &r["version"]) == Scope::Applies
                })
            };
            let exact = applies("affected");
            let conflict = exact && applies("unaffected");
            let (status, reason) = if conflict {
                ("CONFLICT", "Opposing claims cover this installed version")
            } else if exact {
                (
                    "MATCH",
                    "Installed version falls within a reported affected scope",
                )
            } else if has("affected") || has("review") {
                (
                    "REVIEW",
                    "Product match only. Check version and applicability",
                )
            } else {
                continue;
            };
            findings.push(Finding {
                asset: a,
                subject,
                status,
                reason,
                evidence,
            })
        }
    }
    findings.sort_by_key(|f| {
        (
            match f.status {
                "CONFLICT" => 0,
                "MATCH" => 1,
                _ => 2,
            },
            match &f.asset["criticality"] {
                "essential" => 0,
                "high" => 1,
                _ => 2,
            },
            match &f.asset["exposure"] {
                "external" | "yes" => 0,
                "internal" | "no" => 2,
                _ => 1,
            },
            &f.asset["id"],
            f.subject,
        )
    });
    Ok(findings)
}

pub fn conflicts(records: &[Row]) -> Vec<String> {
    let mut groups = BTreeMap::new();
    for r in records {
        groups
            .entry((&r["subject"], key(r), &r["version"]))
            .or_insert_with(BTreeSet::new)
            .insert(&r["claim"]);
    }
    groups
        .into_iter()
        .filter(|(_, c)| c.contains("affected") && c.contains("unaffected"))
        .map(|((id, (v, p), ver), _)| format!("{id}  {v} {p} {ver}"))
        .collect()
}

pub fn select<'a>(records: &'a [Row], terms: &[String]) -> Result<Vec<&'a Row>> {
    if terms.len() > 64 {
        return Err("use at most 64 filter terms".into());
    }
    if terms.iter().any(|t| t == "OR") {
        let mut matching = BTreeSet::new();
        for group in terms.split(|t| t == "OR") {
            if group.is_empty() {
                return Err("each OR needs a term on both sides".into());
            }
            for row in select(records, group)? {
                matching.insert(&row["id"]);
            }
        }
        return Ok(records
            .iter()
            .filter(|row| matching.contains(&row["id"]))
            .collect());
    }
    let mut rows: Vec<_> = records.iter().collect();
    for term in terms {
        let (field, op, value) = [">=", "<=", "!=", "=", "~", ">", "<"]
            .into_iter()
            .filter_map(|op| term.split_once(op).map(|(f, v)| (f, op, v)))
            .min_by_key(|t| t.0.len())
            .ok_or("expected field=value or field~text")?;
        if value.is_empty() || !records.iter().any(|r| r.0.contains_key(field)) {
            return Err(format!("unknown field or empty value in {term}").into());
        }
        if matches!(op, ">=" | "<=" | ">" | "<") && (field != "published" || !date(value)) {
            return Err("only published supports ordering. Use YYYY-MM-DD".into());
        }
        let want = value.to_lowercase();
        rows.retain(|r| {
            let actual = r[field].to_lowercase();
            match op {
                "=" => actual == want,
                "!=" => actual != want,
                "~" => actual.contains(&want),
                ">=" => actual >= want,
                "<=" => actual <= want,
                ">" => actual > want,
                _ => actual < want,
            }
        });
    }
    Ok(rows)
}

pub fn lineage(records: &[Row]) -> Result<BTreeMap<&str, &str>> {
    let index: BTreeMap<_, _> = records.iter().map(|r| (&r["id"], r)).collect();
    let mut roots = BTreeMap::new();
    for id in index.keys().copied() {
        let mut trail = BTreeSet::new();
        let mut current = id;
        let root = loop {
            if let Some(&known) = roots.get(current) {
                break known;
            }
            if !trail.insert(current) {
                return Err(format!("circular citation at {current}").into());
            }
            let row = index
                .get(current)
                .ok_or_else(|| format!("{id} references missing report {current}"))?;
            if row["parent"].is_empty() {
                break &row["origin"];
            }
            current = &row["parent"];
        };
        for item in trail {
            roots.insert(item, root);
        }
    }
    Ok(roots)
}
