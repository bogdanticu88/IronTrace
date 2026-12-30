#[macro_use]
#[path = "../output.rs"]
mod output;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    process::{Command, Stdio},
};
fn source(feed: &str) -> Result<(String, u64), &'static str> {
    let url = match feed {
        "kev" => concat!(
            "https://www.cisa.gov/sites/default/files/csv/",
            "known_exploited_vulnerabilities.csv"
        )
        .to_owned(),
        "ics" => concat!(
            "https://raw.githubusercontent.com/mitre-attack/",
            "attack-stix-data/master/ics-attack/ics-attack.json"
        )
        .to_owned(),
        s if s
            .strip_prefix("ssa-")
            .is_some_and(|id| id.len() == 6 && id.bytes().all(|b| b.is_ascii_digit())) =>
        {
            format!("https://cert-portal.siemens.com/productcert/csaf/{s}.json")
        }
        _ => return Err("expected kev, ics or ssa-NNNNNN"),
    };
    Ok((url, 16 << 20))
}
type ResultBox<T> = Result<T, Box<dyn std::error::Error>>;

fn download(feed: &str) -> ResultBox<Vec<u8>> {
    let (url, limit) = source(feed)?;
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--max-time",
            "60",
            "--connect-timeout",
            "10",
            "--max-filesize",
            &limit.to_string(),
            &url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut bytes = vec![];
    child
        .stdout
        .take()
        .ok_or("missing response")?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    let valid = if feed == "kev" {
        bytes.starts_with(b"cveID,")
    } else {
        bytes.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{')
    };
    if !child.wait()?.success() || bytes.len() as u64 > limit || !valid {
        return Err("feed unavailable or unexpected format".into());
    }
    Ok(bytes)
}
fn save(feed: &str, dest: &std::path::Path) -> ResultBox<()> {
    if dest.symlink_metadata().is_ok() || dest.try_exists()? {
        return Err("choose a new destination file".into());
    }
    let bytes = download(feed).map_err(|e| format!("{feed}: {e}"))?;
    let mut out = OpenOptions::new().create_new(true).write(true).open(dest)?;
    if let Err(e) = out.write_all(&bytes).and_then(|_| out.sync_all()) {
        drop(out);
        let _ = std::fs::remove_file(dest);
        return Err(e.into());
    }
    println!("{} bytes from {}", bytes.len(), source(feed)?.0);
    Ok(())
}
fn sync(dest: &std::path::Path, feeds: &[String]) -> ResultBox<()> {
    use std::{collections::BTreeSet, fs};
    if dest.symlink_metadata().is_ok()
        || dest.try_exists()?
        || feeds.is_empty()
        || feeds.len() > 256
    {
        return Err("use a new folder and 1 to 256 named sources".into());
    }
    let mut seen = BTreeSet::new();
    for feed in feeds {
        source(feed)?;
        if !seen.insert(feed) {
            return Err("duplicate feed".into());
        }
    }
    let tmp = dest.with_file_name(format!(".collect-{}", std::process::id()));
    let mut dir = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(&tmp)?;
    let job = || -> ResultBox<()> {
        let mut total = 0;
        for feed in feeds {
            let ext = if feed == "kev" { "csv" } else { "json" };
            let path = tmp.join(format!("{feed}.{ext}"));
            save(feed, &path)?;
            total += fs::metadata(path)?.len();
            if total > 64 << 20 {
                return Err("batch exceeds 64 MiB".into());
            }
        }
        if dest.symlink_metadata().is_ok() || dest.try_exists()? {
            return Err("destination already exists".into());
        }
        fs::rename(&tmp, dest)?;
        Ok(())
    };
    let result = job();
    if result.is_err() {
        let _ = fs::remove_dir_all(tmp);
    }
    result
}
fn main() -> ResultBox<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [s, dest, feeds @ ..] if s == "sync" => sync(dest.as_ref(), feeds),
        [file] if !file.starts_with('-') && file != "sync" => save("kev", file.as_ref()),
        [feed, file] => save(feed, file.as_ref()),
        [] => {
            usage();
            Ok(())
        }
        [s] if s == "--help" || s == "-h" => {
            usage();
            Ok(())
        }
        _ => Err("invalid arguments. Run irontrace-collect --help".into()),
    }
}
fn usage() {
    println!("irontrace-collect [kev|ics|ssa-NNNNNN] OUTPUT\nirontrace-collect sync NEW_DIR kev ics [ssa-NNNNNN ...]");
}
#[cfg(test)]
mod tests {
    #[test]
    fn sources() {
        for bad in [
            "ssa-../abc",
            "http://host",
            "ssa-12345",
            "ics?",
            "ssa-123456/",
        ] {
            assert!(super::source(bad).is_err())
        }
        for ok in ["kev", "ics", "ssa-123456"] {
            assert!(super::source(ok).is_ok())
        }
    }
}
