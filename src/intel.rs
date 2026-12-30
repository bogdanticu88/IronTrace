use crate::{
    data::Row,
    engine::{assess, lineage, Finding},
    feeds::catalog_rows,
    store::{read, Snapshot, Store},
    view::{known, object, quote, unmatched},
    Result,
};
use std::collections::{BTreeMap, BTreeSet};

type Index<'a> = BTreeMap<&'a str, &'a Row>;

fn index(rows: &[Row]) -> Index<'_> {
    rows.iter().map(|r| (&r["id"], r)).collect()
}

#[derive(Default)]
struct Brief {
    rows: Vec<Row>,
    bytes: usize,
}

impl Brief {
    fn add(
        &mut self,
        kind: &str,
        asset: &str,
        subject: &str,
        statement: &str,
        source: &str,
    ) -> Result<()> {
        self.bytes +=
            asset.len() + subject.len() + statement.len() + source.len() + kind.len() + 128;
        if self.rows.len() >= 50000 || self.bytes > 16_777_216 {
            return Err("intelligence brief too large. Split the inventory by site".into());
        }
        let row = [
            ("kind", kind),
            ("asset", asset),
            ("subject", subject),
            ("statement", statement),
            ("source", source),
        ];
        self.rows.push(Row(row
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()));
        Ok(())
    }
}

fn words(text: &str) -> String {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

fn phrase(text: &str, term: &str) -> bool {
    text.contains(&format!(" {term} "))
}

fn context(out: &mut Brief, assets: &[Row], catalog: &[Row]) -> Result<()> {
    let nodes: Index = catalog
        .iter()
        .filter(|r| r["relation"].is_empty())
        .map(|r| (&r["id"], r))
        .collect();
    let mut attribution = BTreeMap::<_, BTreeSet<_>>::new();
    for e in catalog.iter().filter(|r| &r["relation"] == "attributed-to") {
        if &nodes[&e["target"]]["kind"] == "intrusion-set" {
            attribution
                .entry(&e["id"])
                .or_default()
                .insert(&e["target"]);
        }
    }
    let mut reviewed = BTreeSet::new();
    let mut terms = BTreeMap::<_, BTreeSet<_>>::new();
    for a in assets {
        for (field, raw) in [
            ("sector", &a["sector"]),
            ("product", &a["product"]),
            ("technology", &a["technology"]),
        ] {
            for value in raw.split('|') {
                let term = words(value);
                if term.len() > 150 {
                    return Err(format!("{} has an overlong {field} term", &a["id"]).into());
                }
                if term.len() < 3
                    || matches!(
                        term.as_str(),
                        "unknown"
                            | "none"
                            | "other"
                            | "general"
                            | "process"
                            | "industrial"
                            | "ics"
                            | "plc"
                            | "hmi"
                            | "rtu"
                            | "scada"
                            | "all"
                    )
                {
                    continue;
                }
                terms.entry((field, term)).or_default().insert(&a["id"]);
            }
        }
        for (field, expected) in [
            ("campaign_ids", "campaign"),
            ("malware_ids", "malware"),
            ("actor_ids", "intrusion-set"),
        ] {
            for id in a[field].split('|').map(str::trim).filter(|s| !s.is_empty()) {
                let Some(node) = nodes.get(id).filter(|node| &node["kind"] == expected) else {
                    out.add(
                        "GAP",
                        &a["id"],
                        id,
                        "Reviewed reference missing or wrong type",
                        field,
                    )?;
                    continue;
                };
                if a["context_source"].is_empty() {
                    out.add(
                        "GAP",
                        &a["id"],
                        id,
                        "Missing source for inventory reference",
                        field,
                    )?;
                    continue;
                }
                reviewed.insert((&a["id"], id));
                if expected == "campaign" {
                    for actor in attribution.get(id).into_iter().flatten() {
                        out.add(
                            "ATTRIBUTION",
                            &a["id"],
                            actor,
                            &format!(
                                "Catalogue attributes the referenced campaign {} to {}",
                                &node["name"], &nodes[actor]["name"]
                            ),
                            &format!("{id} attributed-to {actor} · {}", &a["context_source"]),
                        )?;
                    }
                }
                out.add(
                    "REFERENCE",
                    &a["id"],
                    id,
                    &format!("Inventory links {expected} {} to this asset", &node["name"]),
                    &a["context_source"],
                )?;
            }
        }
    }
    let mut comparisons = 0usize;
    for (id, node) in &nodes {
        let kind = &node["kind"];
        if !matches!(kind, "campaign" | "intrusion-set" | "malware") {
            continue;
        }
        let title = format!(" {} ", words(&node["name"]));
        let body = format!(" {title} {} ", words(&node["summary"]));
        for ((field, term), ids) in &terms {
            if (kind == "malware" && *field == "sector")
                || (kind != "malware" && *field != "sector")
            {
                continue;
            }
            comparisons += 1;
            if comparisons > 2_000_000 {
                return Err("catalogue comparison limit exceeded. Split by site".into());
            }
            if !phrase(&body, term) {
                continue;
            }
            let location = if phrase(&title, term) {
                "title"
            } else {
                "summary"
            };
            let label = if kind == "malware" {
                "MALWARE LEAD"
            } else {
                "SECTOR LEAD"
            };
            for asset in ids {
                if reviewed.contains(&(*asset, *id)) {
                    continue;
                }
                out.add(
                    label,
                    asset,
                    id,
                    &format!(
                        "{} {location} mentions {field} '{term}'. Confirm relevance",
                        &node["name"]
                    ),
                    &format!("Catalogue {id}, updated {}", &node["modified"]),
                )?;
                if kind == "campaign" {
                    for actor in attribution.get(id).into_iter().flatten() {
                        out.add(
                            "ATTRIBUTION",
                            asset,
                            actor,
                            &format!(
                                "Catalogue attributes campaign {} to {}. Sector link unconfirmed",
                                &node["name"], &nodes[actor]["name"]
                            ),
                            &format!("{id} attributed-to {actor}"),
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn support(f: &Finding, roots: &BTreeMap<&str, &str>) -> String {
    let mut sides = BTreeMap::new();
    for r in &f.evidence {
        let origin = roots[&r["id"]].trim().to_lowercase();
        let entry = sides
            .entry(&r["claim"])
            .or_insert((0usize, BTreeSet::new()));
        entry.0 += 1;
        if !origin.is_empty() && !matches!(origin.as_str(), "unknown" | "n/a" | "unspecified" | "-")
        {
            entry.1.insert(origin);
        }
    }
    sides
        .into_iter()
        .map(|(claim, (n, origins))| {
            format!("{claim} (reports {n}, declared origins {})", origins.len())
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn corroboration(
    out: &mut Brief,
    f: &Finding,
    reports: &Index,
    roots: &BTreeMap<&str, &str>,
) -> Result<()> {
    let mut groups = BTreeMap::new();
    let mut seen_inputs = BTreeSet::new();
    for r in &f.evidence {
        if !r["parent"].is_empty()
            || r["independence_group"].is_empty()
            || matches!(
                r["review_ref"].to_lowercase().as_str(),
                "" | "unknown" | "n/a" | "unspecified" | "-"
            )
            || &r["claim"] == "review"
        {
            continue;
        }
        let origin = roots[&r["id"]].to_lowercase();
        if matches!(
            origin.as_str(),
            "" | "unknown" | "n/a" | "unspecified" | "-"
        ) {
            continue;
        }
        let scope = (
            &r["claim"],
            &r["vendor"],
            &r["product"],
            &r["version"],
            &r["configuration"],
            &r["reported_range"],
        );
        let group = r["independence_group"].to_lowercase();
        if matches!(group.as_str(), "unknown" | "n/a" | "unspecified" | "-") {
            continue;
        }
        if !r["input_sha256"].is_empty()
            && !seen_inputs.insert((scope, r["input_sha256"].to_lowercase()))
        {
            continue;
        }
        let entries = groups.entry(scope).or_insert_with(Vec::new);
        entries.push((origin, group, &r["id"]));
    }
    for ((claim, _, _, version, _, _), entries) in groups {
        let first = &entries[0];
        let pair = entries
            .iter()
            .find(|e| e.0 != first.0 && e.1 != first.1)
            .map(|other| (first, other))
            .or_else(|| {
                Some((
                    entries.iter().find(|e| e.0 != first.0)?,
                    entries.iter().find(|e| e.1 != first.1)?,
                ))
            });
        if let Some((a, b)) = pair {
            out.add(
                "CORROBORATED",
                &f.asset["id"],
                f.subject,
                &format!(
                    "Analyst-declared independent support for {claim}, version {}",
                    known(version)
                ),
                &format!(
                    "{} ({}) and {} ({})",
                    a.2, &reports[a.2]["review_ref"], b.2, &reports[b.2]["review_ref"]
                ),
            )?;
        }
    }
    Ok(())
}

fn material(a: &Row, b: &Row) -> bool {
    a.0.iter()
        .filter(|(k, _)| !matches!(k.as_str(), "revision" | "input_sha256"))
        .ne(b
            .0
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "revision" | "input_sha256")))
}

fn revised(a: &Finding, b: &Finding) -> bool {
    if material(a.asset, b.asset) || a.evidence.len() != b.evidence.len() {
        return true;
    }
    let by_id: BTreeMap<_, _> = a.evidence.iter().map(|r| (&r["id"], *r)).collect();
    b.evidence
        .iter()
        .any(|r| by_id.get(&r["id"]).is_none_or(|old| material(old, r)))
}

fn changes(out: &mut Brief, prev: &Snapshot, now: &Snapshot, findings: &[Finding]) -> Result<()> {
    let old = assess(&prev.assets, &prev.reports)?;
    let mut before: BTreeMap<_, _> = old
        .iter()
        .map(|f| ((&f.asset["id"], f.subject), f))
        .collect();
    for f in findings {
        let id = &f.asset["id"];
        let prior = before.remove(&(id, f.subject));
        let msg = match prior {
            None => format!("New finding · {}", f.status),
            Some(p) if p.status != f.status => format!("{} → {}", p.status, f.status),
            Some(p) if revised(p, f) => {
                format!("{} unchanged, evidence or asset record revised", f.status)
            }
            _ => continue,
        };
        out.add(
            "CHANGE",
            id,
            f.subject,
            &msg,
            &format!("Snapshots {} and {}", prev.n, now.n),
        )?;
    }
    for ((id, subject), prior) in before {
        out.add(
            "CHANGE",
            id,
            subject,
            &format!(
                "Previous {} finding absent. Check inventory and source removals before closing",
                prior.status
            ),
            &format!("Snapshots {} and {}", prev.n, now.n),
        )?;
    }
    Ok(())
}

pub fn run(
    store: &Store,
    s: &Snapshot,
    args: &[String],
    json: bool,
    destination: Option<&str>,
) -> Result<()> {
    if s.assets.is_empty() || s.reports.is_empty() {
        return Err("load an inventory and reports first".into());
    }
    let mut out = Brief::default();
    let findings = assess(&s.assets, &s.reports)?;
    let roots = lineage(&s.reports)?;
    let reports = index(&s.reports);
    let mut baseline = None;
    if s.n > 1 || args.len() > 1 {
        let n = match args.get(1) {
            Some(value) if value == "yesterday" || value.contains('-') => {
                let day = if value == "yesterday" {
                    (crate::store::now() / 86400) as i64 - 1
                } else {
                    crate::history::day(value)?
                };
                let mut selected = None;
                for i in (1..=s.n).rev() {
                    let event = read(store.path(i).join("event"))?;
                    let stamp = event
                        .split_whitespace()
                        .next()
                        .ok_or("missing event timestamp")?
                        .parse::<u64>()?;
                    if (stamp / 86400) as i64 <= day {
                        selected = Some(i);
                        break;
                    }
                }
                selected.ok_or("no saved snapshot on or before that UTC date")?
            }
            Some(id) => id.parse()?,
            None => s.n - 1,
        };
        if n == 0
            || n > s.n
            || (n == s.n && args.get(1).is_some_and(|id| id.parse::<usize>().is_ok()))
        {
            return Err("choose a snapshot before the current one".into());
        }
        let prev = store.load(n)?;
        if !prev.assets.is_empty() && !prev.reports.is_empty() {
            changes(&mut out, &prev, s, &findings)?;
            baseline = Some(n);
        } else if args.len() > 1 {
            return Err("baseline needs both inventory and reports".into());
        }
    }
    if baseline.is_none() {
        out.add(
            "GAP",
            "",
            "",
            "No comparable baseline. Changes unknown",
            "history",
        )?
    }
    for f in &findings {
        let a = f.asset;
        let id = &a["id"];
        let refs = f
            .evidence
            .iter()
            .map(|r| &r["id"])
            .collect::<Vec<_>>()
            .join(", ");
        out.add(
            f.status,
            id,
            f.subject,
            &format!(
                "{} · {} · {} · {}",
                known(&a["site"]),
                known(&a["process"]),
                known(&a["owner"]),
                f.reason
            ),
            &refs,
        )?;
        let followup=match f.status{
            "CONFLICT"=>"Compare original advisories and their configuration requirements before deciding applicability.",
            _ if a["version"].is_empty()=>"Request the installed firmware revision from maintenance records.",
            "MATCH"=>"Confirm the declared model, installed components and affected scope against the original advisory.",
            _=>"Check the vendor's scope and configuration conditions against the equipment record."
        };
        out.add("NEXT CHECK", id, f.subject, followup, known(&a["owner"]))?;
        out.add("SUPPORT", id, f.subject, &support(f, &roots), &refs)?;
        for r in &f.evidence {
            let origin = known(roots[&r["id"]]);
            let citation = if r["parent"].is_empty() {
                String::new()
            } else {
                format!(" · cites {}", &r["parent"])
            };
            out.add(
                "EVIDENCE",
                id,
                f.subject,
                &format!(
                    "{} · {} · {} · origin {origin}{citation}",
                    &r["published"], &r["claim"], &r["title"]
                ),
                &format!("{} · {}", &r["id"], &r["source"]),
            )?;
        }
        let before = out.rows.len();
        corroboration(&mut out, f, &reports, &roots)?;
        if out.rows.len() == before {
            out.add(
                "GAP",
                id,
                f.subject,
                "Independent corroboration not established",
                &refs,
            )?;
        }
        if a["process"].is_empty() || a["owner"].is_empty() {
            out.add(
                "GAP",
                id,
                f.subject,
                "Process or owner missing",
                "inventory",
            )?
        }
        if a["version"].is_empty() {
            out.add(
                "GAP",
                id,
                f.subject,
                "Confirm installed firmware from site records",
                "inventory",
            )?
        }
        let mut impact = false;
        for r in &f.evidence {
            if !r["impact"].is_empty() && &r["claim"] != "unaffected" {
                impact = true;
                out.add(
                    "POSSIBLE IMPACT",
                    id,
                    f.subject,
                    &format!("{} · {}", known(&a["process"]), &r["impact"]),
                    &r["id"],
                )?;
            }
        }
        if !impact {
            out.add(
                "GAP",
                id,
                f.subject,
                "No documented operational consequence",
                &refs,
            )?
        }
    }
    for id in unmatched(&s.assets, &s.reports) {
        out.add("GAP", id, "", "No product coverage", "inventory")?
    }
    let pin = std::env::var_os("IRONTRACE_CATALOG_SHA256");
    let mut digest = None;
    if let Some(path) = args.first().filter(|p| p.as_str() != "-") {
        let raw = read(path)?;
        let hash = crate::vault::digest(raw.as_bytes())?;
        if let Some(expected) = &pin {
            if !expected
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(&hash))
            {
                return Err("catalogue differs from IRONTRACE_CATALOG_SHA256".into());
            }
        }
        let rows = catalog_rows(&raw)?;
        digest = Some(hash);
        let start = out.rows.len();
        context(&mut out, &s.assets, &rows)?;
        if !out.rows[start..].iter().any(|r| &r["kind"] != "GAP") {
            out.add(
                "GAP",
                "",
                "",
                "No matching catalogue context. Check terminology and coverage",
                "catalogue",
            )?
        }
    } else {
        if pin.is_some() {
            return Err("supply the catalogue required by IRONTRACE_CATALOG_SHA256".into());
        }
        out.add(
            "GAP",
            "",
            "",
            "No actor or malware catalogue supplied",
            "catalogue",
        )?
    }
    let warning="Historical references and text matches do not establish local activity. Independence is analyst-declared. External catalogue is outside workspace verification.";
    if let Some(name) = destination {
        let path = crate::handover::destination(store, name)?;
        let html = out.html(s, baseline, digest.as_deref(), pin.is_some(), warning)?;
        crate::store::create(path, html.as_bytes())?;
        println!("Saved an unencrypted intelligence brief. Treat it as sensitive.");
    } else if json {
        println!("{{\"snapshot\":{},\"baseline\":{},\"inventory_verified\":{},\"reports_verified\":{},\"checkpoint_verified\":{},\"catalog_pinned\":{},\"catalog_sha256\":{},\"limitations\":{},\"items\":[{}]}}",s.n,baseline.map_or("null".into(),|n|n.to_string()),s.inventory_verified,s.reports_verified,crate::trust::enabled(),pin.is_some(),digest.as_deref().map_or("null".into(),quote),quote(warning),out.rows.iter().map(object).collect::<Vec<_>>().join(","));
    } else {
        println!(
            "IronTrace   /   Intelligence brief   /   Snapshot {}   /   {} findings",
            s.n,
            findings.len()
        );
        println!(
            "Inventory verified {}   Reports verified {}   Checkpoint verified {}",
            s.inventory_verified,
            s.reports_verified,
            crate::trust::enabled()
        );
        if let Some(hash) = digest {
            println!("Catalogue SHA-256 {hash}   Pinned {}", pin.is_some())
        }
        println!("{warning}");
        if let Some(n) = baseline {
            println!(
                "Comparison with snapshot {n}   /   {} changed findings",
                out.rows.iter().filter(|r| &r["kind"] == "CHANGE").count()
            )
        }
        for r in out.rows {
            println!(
                "\n  {:16} {:12} {}\n  {}\n  Source  {}",
                &r["kind"], &r["asset"], &r["subject"], &r["statement"], &r["source"]
            )
        }
    }
    Ok(())
}

impl Brief {
    fn html(
        &self,
        s: &Snapshot,
        baseline: Option<usize>,
        digest: Option<&str>,
        pinned: bool,
        warning: &str,
    ) -> Result<String> {
        use crate::handover::{esc, limit};
        use std::fmt::Write;
        let mut html =
            include_str!("handover.html").replace("Shift handover", "Intelligence brief");
        let comparison = baseline.map_or("No baseline".into(), |n| {
            format!("Compared with snapshot {n}")
        });
        let flag = |b| if b { "verified" } else { "unverified" };
        write!(html,"<header><b>IronTrace</b><span>Snapshot {:04} &nbsp; / &nbsp; v{}</span></header>
         <main><small>Research &nbsp; / &nbsp; {comparison}</small><h1>Intelligence brief</h1>
         <p>{} assets &nbsp; · &nbsp; {} advisory records</p>
         <div class='trust'>Inventory {} &nbsp; / &nbsp; Report signatures {} &nbsp; / &nbsp; Checkpoint {}</div>",
         s.n,env!("CARGO_PKG_VERSION"),s.assets.len(),s.reports.len(),flag(s.inventory_verified),flag(s.reports_verified),flag(crate::trust::enabled()))?;
        let mut groups: [Vec<&Row>; 4] = Default::default();
        for r in &self.rows {
            let i = match &r["kind"] {
                "CHANGE" => 0,
                "SECTOR LEAD" | "MALWARE LEAD" | "ATTRIBUTION" | "REFERENCE" => 2,
                "GAP" => 3,
                _ => 1,
            };
            groups[i].push(r)
        }
        let labels = ["Changes", "Findings", "Historical context", "Evidence gaps"];
        html.push_str("<nav>");
        for (i, label) in labels.iter().enumerate() {
            let count = groups[i]
                .iter()
                .filter(|r| i != 1 || matches!(&r["kind"], "MATCH" | "CONFLICT" | "REVIEW"))
                .count();
            let number = if i == 0 && baseline.is_none() {
                "N/A".into()
            } else {
                count.to_string()
            };
            write!(
                html,
                "<a href='#part{i}'><strong>{number}</strong>{label}</a>"
            )?;
        }
        write!(html, "</nav><p class='note'>{warning}</p>")?;
        for (i, rows) in groups.iter().enumerate() {
            write!(html, "<section id='part{i}'><h2>{}</h2>", labels[i])?;
            if i == 2 {
                if let Some(hash) = digest {
                    let policy = if pinned { "Pinned" } else { "Unpinned" };
                    write!(
                        html,
                        "<p class='meta'>{policy} catalogue &nbsp; / &nbsp; SHA-256 {hash}</p>"
                    )?;
                }
            }
            if rows.is_empty() {
                html.push_str(if i == 0 && baseline.is_none() {
                    "<p>No comparable snapshot.</p>"
                } else {
                    "<p>No entries in this section.</p>"
                });
            }
            for r in rows {
                let kind = &r["kind"];
                if matches!(
                    kind,
                    "EVIDENCE" | "NEXT CHECK" | "SUPPORT" | "CORROBORATED" | "POSSIBLE IMPACT"
                ) {
                    write!(html,"<div class='evidence'><small>{}</small><div>{}</div><div class='meta'>{}</div></div>",esc(kind),esc(&r["statement"]),esc(&r["source"]))?;
                } else {
                    write!(html,"<article><h3><span>{}</span>{} &nbsp; {}</h3><p>{}</p><div class='meta'>{}</div></article>",esc(kind),esc(&r["asset"]),esc(&r["subject"]),esc(&r["statement"]),esc(&r["source"]))?;
                }
                limit(&html)?;
            }
            html.push_str("</section>");
        }
        html.push_str("</main><footer>Internal use &nbsp; / &nbsp; Unencrypted export. Treat publisher text as untrusted.</footer></body></html>");
        limit(&html)?;
        Ok(html)
    }
}
