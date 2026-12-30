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
            let scope = compare(&a["version"], &r["version"]);
            if scope == Scope::Outside {
                continue;
            }
            groups
                .entry(&r["subject"])
                .or_insert_with(Vec::new)
                .push((*r, scope));
        }
        for (subject, claims) in groups {
            let applies = |claim: &str| {
                claims
                    .iter()
                    .any(|(r, scope)| &r["claim"] == claim && *scope == Scope::Applies)
            };
            let affected = applies("affected");
            let (status, reason) = if affected && applies("unaffected") {
                ("CONFLICT", "Opposing claims cover this installed version")
            } else if opposing_scope(&claims) {
                let reason = if a["version"].is_empty() {
                    "Sources disagree on the same reported scope. Installed firmware is missing, so applicability is unresolved"
                } else {
                    "Sources disagree on the same reported scope. Verify the firmware and configuration before deciding applicability"
                };
                ("CONFLICT", reason)
            } else if claims.iter().any(|(r, _)| &r["claim"] == "affected")
                && claims.iter().any(|(r, _)| &r["claim"] == "unaffected")
            {
                let reason = if a["version"].is_empty() {
                    "Installed firmware is missing. Affected and unaffected claims have different scopes. Check for disagreement before deciding applicability"
                } else {
                    "Affected and unaffected claims have different scopes. Check for possible disagreement where applicability is uncertain"
                };
                (if affected { "MATCH" } else { "REVIEW" }, reason)
            } else if affected {
                (
                    "MATCH",
                    "Installed version falls within a reported affected scope",
                )
            } else if claims
                .iter()
                .any(|(r, _)| matches!(&r["claim"], "affected" | "review"))
            {
                let reason = if a["version"].is_empty() {
                    "Installed firmware is missing from the inventory"
                } else if claims
                    .iter()
                    .any(|(r, _)| &r["claim"] == "affected" && !r["version"].is_empty())
                {
                    "Cannot compare the installed firmware with the affected version. Verify the vendor's version scheme and bounds"
                } else if claims.iter().any(|(r, _)| !r["reported_range"].is_empty()) {
                    "Check the vendor's reported range and configuration against the installed component"
                } else if claims.iter().any(|(r, _)| &r["claim"] == "affected") {
                    "The affected claim does not specify a firmware version"
                } else {
                    "The source calls for an applicability review"
                };
                ("REVIEW", reason)
            } else {
                continue;
            };
            let evidence = claims.into_iter().map(|(r, _)| r).collect();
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

fn opposing_scope(claims: &[(&Row, Scope)]) -> bool {
    if !claims.iter().any(|(r, _)| &r["claim"] == "unaffected") {
        return false;
    }
    let mut scopes = BTreeMap::new();
    for (r, _) in claims {
        let side = match &r["claim"] {
            "affected" => 1,
            "unaffected" => 2,
            _ => continue,
        };
        let scope = (
            key(r),
            &r["version"],
            &r["reported_range"],
            &r["configuration"],
        );
        let sides = scopes.entry(scope).or_insert(0);
        *sides |= side;
        if *sides == 3 {
            return true;
        }
    }
    false
}

pub fn conflicts(records: &[Row]) -> Vec<String> {
    let mut groups = BTreeMap::new();
    for r in records {
        groups
            .entry((
                &r["subject"],
                key(r),
                &r["version"],
                &r["reported_range"],
                &r["configuration"],
            ))
            .or_insert_with(BTreeSet::new)
            .insert(&r["claim"]);
    }
    groups
        .into_iter()
        .filter(|(_, c)| c.contains("affected") && c.contains("unaffected"))
        .map(|((id, (v, p), ver, range, config), _)| {
            format!("{id}  {v} {p} {ver} {range} {config}")
                .trim_end()
                .to_owned()
        })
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
