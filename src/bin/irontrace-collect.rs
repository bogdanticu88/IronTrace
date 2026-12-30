use std::{
    fs::OpenOptions,
    io::{Read, Write},
    process::{Command, Stdio},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 1 || args[0].starts_with('-') {
        println!("Usage: irontrace-collect OUTPUT.csv\nFetch CISA KEV over HTTPS. Existing files are never replaced.");
        return Ok(());
    }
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
            "--max-filesize",
            "16777216",
            "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut bytes = vec![];
    child
        .stdout
        .take()
        .ok_or("no response")?
        .take(16_777_217)
        .read_to_end(&mut bytes)?;
    if !child.wait()?.success() || bytes.len() > 16_777_216 || !bytes.starts_with(b"cveID,") {
        return Err("invalid or unavailable KEV feed".into());
    }
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&args[0])?
        .write_all(&bytes)?;
    println!(
        "Downloaded {} bytes. Convert with irontrace kev before review.",
        bytes.len()
    );
    Ok(())
}
