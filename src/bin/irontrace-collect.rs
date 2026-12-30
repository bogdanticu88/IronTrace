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
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (feed, dest) = match args.as_slice() {
        [file] if !file.starts_with('-') => ("kev", file),
        [feed, file] => (feed.as_str(), file),
        _ => {
            println!("irontrace-collect [kev|ics|ssa-NNNNNN] OUTPUT\nDownloads one feed for offline inspection. Existing files are never replaced.");
            return Ok(());
        }
    };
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
    let mut out = OpenOptions::new().create_new(true).write(true).open(dest)?;
    out.write_all(&bytes)?;
    out.sync_all()?;
    println!("{} bytes from {url}", bytes.len());
    Ok(())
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
