use crate::{
    engine::{assess, lineage, select},
    store::{create, Snapshot, Store},
    view::{known, unmatched},
    Result,
};
use std::{fmt::Write, path::Path};

pub fn page(title: &str) -> String {
    let mut html = include_str!("handover.html").replace("Shift handover", title);
    html.push_str("<header>");
    html.push_str(include_str!("../brand/horizontal-primary.svg"));
    html
}

pub fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn limit(html: &str) -> Result<()> {
    if html.len() > 32 * 1024 * 1024 {
        return Err("handover exceeds 32 MiB. Filter by site or process".into());
    }
    Ok(())
}

pub fn destination<'a>(store: &Store, name: &'a str) -> Result<&'a Path> {
    let path = Path::new(name);
    if path.extension().is_none_or(|x| x != "html") {
        return Err("choose a new .html file".into());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if parent.canonicalize()?.starts_with(store.0.canonicalize()?) {
        return Err("save the handover outside the workspace".into());
    }
    Ok(path)
}

pub fn export(store: &Store, s: &Snapshot, args: &[String]) -> Result<()> {
    let path = destination(store, &args[0])?;
    let selected: Vec<_> = select(&s.assets, &args[1..])?
        .into_iter()
        .cloned()
        .collect();
    if selected.is_empty() || s.reports.is_empty() {
        return Err("handover needs matching assets and reports".into());
    }
    let findings = assess(&selected, &s.reports)?;
    let roots = lineage(&s.reports)?;
    let gaps = unmatched(&selected, &s.reports);
    let mut html = page("Shift handover");
    let scope = if args.len() > 1 {
        esc(&args[1..].join(" "))
    } else {
        "All equipment".into()
    };
    let flag = |v: bool| if v { "verified" } else { "unverified" };
    write!(html,"<span>Snapshot {:04} &nbsp; / &nbsp; v{}</span></header>
    <main><small>Operations &nbsp; / &nbsp; Advisory review</small><h1>Shift handover</h1>
    <p>{scope} &nbsp; · &nbsp; {} assets in scope of {} total</p>
    <div class='trust'>Inventory {} &nbsp; / &nbsp; Report signatures {} &nbsp; / &nbsp; Checkpoint {}</div><nav>",
        s.n,env!("CARGO_PKG_VERSION"),selected.len(),s.assets.len(),flag(s.inventory_verified),flag(store.signed()?),flag(crate::trust::enabled()))?;
    let groups = [
        (
            "CONFLICT",
            "Conflicts",
            "Reconcile the opposing claims with the equipment owner.",
        ),
        (
            "MATCH",
            "Version matches",
            "Check the advisory against installed components and site records.",
        ),
        (
            "REVIEW",
            "Needs review",
            "Confirm the version and configuration before deciding applicability.",
        ),
    ];
    for (status, label, _) in groups {
        let n = findings.iter().filter(|f| f.status == status).count();
        write!(html, "<a href='#{status}'><strong>{n}</strong>{label}</a>")?;
    }
    write!(html,"<a href='#gaps'><strong>{}</strong>Unmatched assets</a></nav>
    <p class='note'>Counts refer to findings except for unmatched assets. Missing findings do not establish safety. Confirm all actions through the site change process.</p>",gaps.len())?;
    for (status, label, action) in groups {
        write!(html, "<section id='{status}'><h2>{label}</h2>")?;
        let mut found = false;
        for f in findings.iter().filter(|f| f.status == status) {
            if !found {
                write!(html, "<p>{action}</p>")?
            }
            found = true;
            let a = f.asset;
            write!(html,"<article><h3><span>{}</span> {} &nbsp; {}</h3>
            <div class='meta'>{} {} &nbsp; / &nbsp; Firmware {} &nbsp; / &nbsp; {} &nbsp; / &nbsp; {} &nbsp; / &nbsp; {}</div><p>{}</p>",
                esc(f.subject),esc(&a["id"]),esc(&a["product"]),esc(&a["vendor"]),esc(&a["product"]),esc(known(&a["version"])),esc(known(&a["site"])),esc(known(&a["process"])),esc(known(&a["owner"])),esc(f.reason))?;
            write!(
                html,
                "<div class='meta'>Source support · {}. Independence unverified.</div>",
                esc(&crate::intel::support(f, &roots))
            )?;
            for r in &f.evidence {
                write!(
                    html,
                    "<div class='evidence'><small>{} &nbsp; {} &nbsp; {}</small><h4>{}</h4>
                <div>{} {} &nbsp; / &nbsp; Scope {}</div><p>{}</p>",
                    esc(&r["published"]),
                    esc(&r["source"]),
                    esc(&r["claim"]),
                    esc(&r["title"]),
                    esc(&r["vendor"]),
                    esc(&r["product"]),
                    esc(known(&r["version"])),
                    esc(&r["summary"])
                )?;
                for (field, title) in [
                    ("impact", "Reported possible impact"),
                    ("configuration", "Configuration"),
                    ("reported_range", "Reported range"),
                    ("publisher_status", "Publisher status"),
                    ("parent", "Cites"),
                    ("input_sha256", "Input SHA-256"),
                ] {
                    if !r[field].is_empty() {
                        write!(html, "<div>{title} &nbsp; {}</div>", esc(&r[field]))?;
                    }
                }
                write!(
                    html,
                    "<div class='meta'>Record {} &nbsp; / &nbsp; Declared origin {}</div></div>",
                    esc(&r["id"]),
                    esc(known(roots[&r["id"]]))
                )?;
                limit(&html)?;
            }
            html.push_str("</article>");
        }
        if !found {
            html.push_str("<p>No findings in this group.</p>")
        }
        html.push_str("</section>");
    }
    html.push_str("<section id='gaps'><h2>Unmatched assets</h2>");
    if gaps.is_empty() {
        html.push_str("<p>All selected assets have a product record. Source coverage may still be incomplete.</p>")
    }
    let missing: std::collections::BTreeSet<_> = gaps.into_iter().collect();
    for a in &selected {
        if missing.contains(&a["id"]) {
            write!(html,"<article><b>{} &nbsp; {} {}</b><div>{} &nbsp; / &nbsp; {}</div>Check product names, documented aliases and missing sources.</article>",esc(&a["id"]),esc(&a["vendor"]),esc(&a["product"]),esc(known(&a["site"])),esc(known(&a["owner"])))?;
            limit(&html)?;
        }
    }
    html.push_str("</section></main><footer>Internal use &nbsp; / &nbsp; Unencrypted export. Verification refers to source data at export time. Publisher text is untrusted.</footer></body></html>");
    limit(&html)?;
    create(path, html.as_bytes())?;
    println!(
        "Saved unencrypted handover for {} assets. Treat as sensitive.",
        selected.len()
    );
    Ok(())
}
