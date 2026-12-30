use crate::{
    data::{self, Row},
    store::{create, read},
    Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    process::Stdio,
    time::{Duration, Instant},
};

const CSAF: &str = include_str!("filters/csaf.jq");
const ICS: &str = include_str!("filters/ics.jq");

fn convert(filter: &str, input: String) -> Result<String> {
    let mut child = crate::isolation::parser(filter)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start configured JSON parser ({e})"))?;
    let mut stdin = child.stdin.take().ok_or("missing parser input")?;
    let stdout = child.stdout.take().ok_or("missing parser output")?;
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let reader = std::thread::spawn(move || {
        let mut output = String::new();
        stdout.take(16_777_217).read_to_string(&mut output)?;
        Ok::<_, std::io::Error>(output)
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() >= Duration::from_secs(45) {
            let _ = child.kill();
            child.wait()?;
            return Err("JSON parser exceeded 45 seconds".into());
        }
        std::thread::sleep(Duration::from_millis(5))
    };
    let write = writer.join().map_err(|_| "parser input failed")?;
    let output = reader.join().map_err(|_| "parser output failed")??;
    if !status.success() || write.is_err() || output.len() > 16_777_216 {
        return Err(
            "unsupported, empty or oversized feed. Check the source format and product references"
                .into(),
        );
    }
    Ok(output)
}

const ADVISORY_HEADER:&str="id,subject,title,vendor,product,version,source,origin,published,claim,summary,configuration,reported_range,publisher_status\n";
pub fn advisory(raw: String) -> Result<String> {
    let mut csv = ADVISORY_HEADER.to_owned();
    csv.push_str(&convert(CSAF, raw)?);
    Ok(csv)
}

pub fn csaf(files: &[String], dest: &str) -> Result<()> {
    if files.len() > 256 {
        return Err("limit a delivery to 256 advisories".into());
    }
    let mut csv = ADVISORY_HEADER.to_owned();
    let mut total = 0;
    for file in files {
        let raw = read(file)?;
        total += raw.len();
        if total > 64 << 20 {
            return Err("advisories exceed 64 MiB".into());
        }
        csv.push_str(&convert(CSAF, raw).map_err(|e| format!("{file}: {e}"))?);
        if csv.len() > 16_777_216 {
            return Err("combined feed exceeds 16 MiB".into());
        }
    }
    let reports = data::table(&csv, true)?;
    create(dest, csv.as_bytes())?;
    println!(
        "{} product claims from {} advisories",
        reports.len(),
        files.len()
    );
    Ok(())
}

pub fn combine(files: &[String], dest: &str) -> Result<()> {
    let mut rows = Vec::new();
    let mut names = BTreeSet::new();
    let mut bytes = 0;
    for file in files {
        let text = read(file)?;
        bytes += text.len();
        if bytes > 16_777_216 {
            return Err("combined input exceeds 16 MiB".into());
        }
        let table = data::table(&text, true)?;
        names.extend(table[0].0.keys().cloned());
        if (table.len() + rows.len()) * names.len() > 600000 || table.len() + rows.len() > 50000 {
            return Err("combined delivery exceeds report table limits".into());
        }
        rows.extend(table)
    }
    if names.len() > 96 {
        return Err("combined schema exceeds 96 columns".into());
    }
    let mut output = names
        .iter()
        .map(|k| data::csv_field(k))
        .collect::<Vec<_>>()
        .join(",");
    for r in rows {
        output.push('\n');
        output.push_str(
            &names
                .iter()
                .map(|k| data::csv_field(&r[k]))
                .collect::<Vec<_>>()
                .join(","),
        );
        if output.len() > 16_777_216 {
            return Err("combined reports exceed 16 MiB".into());
        }
    }
    let count = data::table(&output, true)?.len();
    create(dest, output.as_bytes())?;
    println!("Verified {count} reports with unique IDs");
    Ok(())
}

pub fn index(raw: String) -> Result<String> {
    let csv = format!(
        "id,kind,name,aliases,modified,relation,target,related,summary\n{}",
        convert(ICS, raw)?
    );
    if csv.len() > 16_777_216 {
        return Err("catalog exceeds 16 MiB".into());
    }
    catalog_rows(&csv)?;
    Ok(csv)
}

pub fn catalog(file: &str, dest: &str) -> Result<()> {
    let csv = index(read(file)?)?;
    let rows = catalog_rows(&csv)?;
    create(dest, csv.as_bytes())?;
    println!("{} ICS objects and relationships", rows.len());
    Ok(())
}

pub fn catalog_rows(csv: &str) -> Result<Vec<Row>> {
    let rows = data::parse(&format!("{csv}\n"), &["id", "kind", "name", "modified"])?;
    let mut nodes = BTreeMap::new();
    for r in &rows {
        if !data::date(&r["modified"]) {
            return Err("invalid catalogue modification date".into());
        }
        if r["relation"].is_empty() {
            if !r["target"].is_empty() || !r["related"].is_empty() {
                return Err("missing relationship type".into());
            }
            if nodes.insert(&r["id"], (&r["kind"], &r["name"])).is_some() {
                return Err("duplicate catalogue object ID".into());
            }
        }
    }
    for r in rows.iter().filter(|r| !r["relation"].is_empty()) {
        if nodes.get(&r["id"]) != Some(&(&r["kind"], &r["name"]))
            || nodes.get(&r["target"]).map(|pair| pair.1) != Some(&r["related"])
        {
            return Err("catalogue relationship does not match its endpoints".into());
        }
    }
    Ok(rows)
}

pub fn lookup(file: &str, term: &str) -> Result<()> {
    let rows = catalog_rows(&read(file)?)?;
    let query = term.to_lowercase();
    let found: Vec<_> = rows
        .iter()
        .filter(|r| {
            r["relation"].is_empty()
                && ["id", "kind", "name", "aliases"]
                    .iter()
                    .any(|k| r[*k].to_lowercase().contains(&query))
        })
        .collect();
    if found.is_empty() {
        return Err("no matching name, alias, type or ID".into());
    }
    let mut links = std::collections::BTreeMap::new();
    for r in rows.iter().filter(|r| !r["relation"].is_empty()) {
        for field in ["id", "target"] {
            links.entry(&r[field]).or_insert_with(Vec::new).push(r)
        }
    }
    for r in found {
        println!(
            "\n{}   {}    {}    updated {}",
            &r["id"], &r["name"], &r["kind"], &r["modified"]
        );
        if !r["aliases"].is_empty() {
            println!("Also known as {}", &r["aliases"])
        }
        println!("{}", &r["summary"]);
        if let Some(edges) = links.get(&r["id"]) {
            for e in edges {
                println!(
                    "  {} {} {} {} {}",
                    &e["id"], &e["name"], &e["relation"], &e["target"], &e["related"]
                )
            }
        }
    }
    Ok(())
}
