use crate::{
    store::{bytes, create, mkdir, read, Store},
    Result,
};
use std::{fs, path::Path};

fn payload(file: &Path) -> bool {
    matches!(
        file.file_name().and_then(|s| s.to_str()),
        Some("assets.csv" | "reports.csv")
    ) || file
        .file_name()
        .is_some_and(|s| s.to_string_lossy().starts_with("case-"))
}

impl Store {
    pub fn recover(&self, out: &Path, baseline: &Path, certificate: Option<&str>) -> Result<()> {
        if out.try_exists()? || out.file_name().is_none() {
            return Err("choose a new destination".into());
        }
        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        if parent.starts_with(self.0.canonicalize()?) {
            return Err("destination must be outside the workspace".into());
        }
        let manifest = self.checkpoint()?;
        if read(baseline)? != manifest {
            return Err("source differs from the trusted checkpoint".into());
        }
        let target = Store(parent.join(format!(".recovery-{}", std::process::id())));
        mkdir(&target.0)?;
        let run = || -> Result<()> {
            if let Some(cert) = certificate {
                let pem = read(cert)?;
                if !pem.trim().starts_with("-----BEGIN CERTIFICATE-----")
                    || pem.contains("PRIVATE KEY")
                {
                    return Err("expected a public X.509 certificate".into());
                }
                create(target.0.join("recipient.pem"), pem.as_bytes())?;
                create(
                    target.0.join("mode"),
                    match (self.inventory_key()?.is_some(), self.signed()?) {
                        (true, true) => b"vault-auth-signed",
                        (true, false) => b"vault-auth",
                        (false, true) => b"vault-signed",
                        (false, false) => b"vault",
                    },
                )?;
                if self.signed()? {
                    create(
                        target.0.join("key.pem"),
                        read(self.0.join("key.pem"))?.as_bytes(),
                    )?
                }
                let sample = target.encode(b"IronTrace")?;
                if target.decode_with(sample, "IRONTRACE_NEW_KEY")? != "IronTrace" {
                    return Err("new key check failed".into());
                }
            }
            for n in 1..=self.latest()? {
                mkdir(&target.path(n))?
            }
            for line in manifest.lines() {
                let (expected, relative) =
                    line.split_once("  ").ok_or("invalid checkpoint record")?;
                let src = self.0.join(relative);
                let dest = target.0.join(relative);
                let raw = bytes(&src, 17_000_000)?;
                if crate::vault::digest(&raw)? != expected {
                    return Err("workspace changed during copy".into());
                }
                if certificate.is_some() {
                    if matches!(relative, "key.pem" | "recipient.pem" | "mode") {
                        continue;
                    }
                    if payload(&src) {
                        let text = self.decode_with(raw, "IRONTRACE_KEY")?;
                        let encrypted = target.encode(text.as_bytes())?;
                        create(&dest, &encrypted)?;
                        if target.decode_with(bytes(&dest, 17_000_000)?, "IRONTRACE_NEW_KEY")?
                            != text
                        {
                            return Err("recovery content mismatch".into());
                        }
                        continue;
                    }
                }
                create(&dest, &raw)?;
                if bytes(&dest, 17_000_000)? != raw {
                    return Err("copy verification failed".into());
                }
            }
            if certificate.is_none() && target.checkpoint()? != manifest {
                return Err("copy does not match checkpoint".into());
            }
            if out.try_exists()? {
                return Err("destination already exists".into());
            }
            fs::rename(&target.0, out)?;
            Ok(())
        };
        let result = run();
        if result.is_err() {
            let _ = fs::remove_dir_all(&target.0);
        }
        result?;
        println!("Verified copy saved. The original workspace is unchanged.");
        if certificate.is_some() {
            println!("Use the new key for IRONTRACE_KEY and save a new external checkpoint.")
        }
        Ok(())
    }
}
