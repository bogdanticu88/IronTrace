use crate::{
    data::{self, csv_field},
    feeds,
    store::{create, mkdir, read},
    vault::digest,
    Result,
};
use std::{collections::BTreeMap, fs, path::Path};

fn convert(name: &str, raw: &str) -> Result<String> {
    if name.ends_with(".csv") {
        if raw.trim_start_matches('\u{feff}').starts_with("cveID,") {
            data::kev(raw)
        } else {
            data::table(raw, true)?;
            Ok(raw.to_owned())
        }
    } else {
        feeds::advisory(raw.to_owned())
    }
}

fn stamp(csv: &str, hash: &str) -> Result<String> {
    let rows = data::table(csv, true)?;
    let fields: Vec<_> = rows[0].0.keys().collect();
    if rows[0].0.contains_key("input_sha256") {
        return Err("already prepared. Start from the original source files".into());
    }
    let mut output = fields
        .iter()
        .map(|k| csv_field(k))
        .collect::<Vec<_>>()
        .join(",");
    output.push_str(",input_sha256\n");
    for r in &rows {
        for k in &fields {
            output.push_str(&csv_field(&r[k]));
            output.push(',')
        }
        output.push_str(hash);
        output.push('\n');
        if output.len() > 16_777_216 {
            return Err("normalised input exceeds 16 MiB".into());
        }
    }
    Ok(output)
}

pub fn prepare(source: &Path, out: &Path) -> Result<()> {
    if !source.symlink_metadata()?.is_dir() {
        return Err("expected a feed directory".into());
    }
    if out.try_exists()? {
        return Err("choose a new output directory".into());
    }
    let mut paths = BTreeMap::new();
    let mut size = 0u64;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid filename")?;
        if name == ".DS_Store" {
            continue;
        }
        if !entry.file_type()?.is_file()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || !(name.ends_with(".csv") || name.ends_with(".json"))
        {
            return Err("use a dedicated folder of CSV and JSON files with plain filenames".into());
        }
        size += entry.metadata()?.len();
        if paths.len() >= 256 || size > 64 << 20 {
            return Err("batch exceeds 256 files or 64 MiB".into());
        }
        paths.insert(name, entry.path());
    }
    if paths.is_empty() {
        return Err("empty feed directory".into());
    }
    let tmp = out.with_file_name(format!(".prepare-{}", std::process::id()));
    mkdir(&tmp)?;
    let run = || -> Result<()> {
        let mut prepared = Vec::new();
        let mut manifest = String::new();
        let mut total = 0;
        for (i, (name, path)) in paths.iter().enumerate() {
            let raw = read(path)?;
            let hash = digest(raw.as_bytes())?;
            manifest.push_str(&format!("{hash}  {name}\n"));
            if name == "ics.json" {
                let target = tmp.join("catalog.csv");
                let csv = feeds::index(raw)?;
                create(target, csv.as_bytes())?;
                continue;
            }
            let converted = convert(name, &raw).map_err(|e| format!("{name}: {e}"))?;
            let csv = stamp(&converted, &hash)?;
            total += csv.len();
            if total > 16_777_216 {
                return Err("split this batch into smaller report sets".into());
            }
            let file = tmp.join(format!("part-{i}.csv"));
            create(&file, csv.as_bytes())?;
            prepared.push(file.to_str().ok_or("invalid path")?.to_owned());
        }
        if !prepared.is_empty() {
            feeds::combine(
                &prepared,
                tmp.join("reports.csv").to_str().ok_or("invalid path")?,
            )?;
            for file in prepared {
                fs::remove_file(file)?
            }
        }
        create(tmp.join("sources.sha256"), manifest.as_bytes())?;
        if out.try_exists()? {
            return Err("output already exists".into());
        }
        fs::rename(&tmp, out)?;
        Ok(())
    };
    let result = run();
    if result.is_err() {
        let _ = fs::remove_dir_all(&tmp);
    }
    result?;
    println!(
        "Prepared {} source files in {}. Review before import.",
        paths.len(),
        out.display()
    );
    Ok(())
}
