use crate::{
    data::{table, Row},
    Result,
};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn read(p: impl AsRef<Path>) -> Result<String> {
    let path = p.as_ref();
    let mut text = String::new();
    let file = fs::File::open(path).map_err(|e| format!("{} ({e})", path.display()))?;
    if !file.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    file.take(16_777_217).read_to_string(&mut text)?;
    if text.len() > 16_777_216 {
        return Err("file exceeds 16 MiB".into());
    }
    Ok(text)
}
pub fn create(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    let mut o = fs::OpenOptions::new();
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o.create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
pub fn mkdir(p: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    b.mode(0o700);
    b.create(p)?;
    Ok(())
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub struct Store(pub PathBuf);
pub struct Snapshot {
    pub assets: Vec<Row>,
    pub reports: Vec<Row>,
    pub n: usize,
}
impl Store {
    pub fn path(&self, n: usize) -> PathBuf {
        self.0.join(format!("{n:08}"))
    }
    pub fn latest(&self) -> Result<usize> {
        if !self.0.join("mode").is_file() {
            return Err("no workspace. Run 'irontrace demo' or 'irontrace init' here".into());
        }
        let mut max = 0;
        for entry in fs::read_dir(&self.0)? {
            let name = entry?.file_name();
            let s = name.to_string_lossy();
            if s.len() == 8 && s.bytes().all(|c| c.is_ascii_digit()) {
                max = max.max(s.parse()?)
            }
        }
        Ok(max)
    }
    pub fn init(&self, mode: &str, key: Option<&str>) -> Result<()> {
        let pubkey = key.map(read).transpose()?;
        if self.0.exists() {
            return Err("workspace exists. Choose a new directory with --workspace".into());
        }
        mkdir(&self.0)?;
        if let Some(k) = pubkey {
            create(self.0.join("key.pem"), k.as_bytes())?
        }
        create(self.0.join("mode"), mode.as_bytes())?;
        Ok(())
    }
    pub fn mode(&self) -> Result<String> {
        let mode = read(self.0.join("mode"))?;
        if !matches!(mode.as_str(), "signed" | "demo" | "local")
            || (mode != "signed" && self.0.join("key.pem").exists())
        {
            return Err("invalid workspace mode".into());
        }
        Ok(mode)
    }
    fn verify(&self, path: &Path) -> Result<()> {
        if self.mode()? == "signed" && path.join("reports.csv").exists() {
            let result = Command::new("openssl")
                .args(["dgst", "-sha256", "-verify"])
                .arg(self.0.join("key.pem"))
                .arg("-signature")
                .arg(path.join("reports.sig"))
                .arg(path.join("reports.csv"))
                .output()?;
            if !result.status.success() {
                return Err("report signature rejected. Check the pinned key and file".into());
            }
        }
        Ok(())
    }
    pub fn load(&self, n: usize) -> Result<Snapshot> {
        let p = self.path(n);
        if n > 0 {
            self.verify(&p)?;
            let event = read(p.join("event"))?;
            for filename in ["assets.csv", "reports.csv"] {
                if event.contains(filename) && !p.join(filename).is_file() {
                    return Err(format!("snapshot {n} is missing {filename}").into());
                }
            }
        }
        let rows = |name: &str, intel| -> Result<Vec<Row>> {
            let f = p.join(name);
            if n == 0 || !f.exists() {
                return Ok(vec![]);
            }
            table(&read(f)?, intel)
        };
        Ok(Snapshot {
            n,
            assets: rows("assets.csv", false)?,
            reports: rows("reports.csv", true)?,
        })
    }
    pub fn save(
        &self,
        assets: Option<&str>,
        intel: Option<&str>,
        signature: Option<&str>,
        event: &str,
    ) -> Result<usize> {
        let n = self.latest()?;
        self.load(n)?;
        let tmp = self.0.join(format!(".stage-{}", std::process::id()));
        mkdir(&tmp)?;
        let commit = || -> Result<()> {
            for (name, input) in [("assets.csv", assets), ("reports.csv", intel)] {
                let old = self.path(n).join(name);
                if let Some(data) = input {
                    create(tmp.join(name), data.as_bytes())?
                } else if n > 0 && old.exists() {
                    create(tmp.join(name), read(old)?.as_bytes())?
                }
            }
            if self.mode()? == "signed" && tmp.join("reports.csv").exists() {
                let sig = if intel.is_some() {
                    PathBuf::from(
                        signature.ok_or("signed workspace requires a detached signature")?,
                    )
                } else {
                    self.path(n).join("reports.sig")
                };
                if fs::metadata(&sig)?.len() > 16384 {
                    return Err("invalid signature size".into());
                }
                create(tmp.join("reports.sig"), &fs::read(sig)?)?;
            }
            self.verify(&tmp)?;
            for (name, is_intel) in [("assets.csv", false), ("reports.csv", true)] {
                let f = tmp.join(name);
                if f.exists() {
                    table(&read(f)?, is_intel)?;
                }
            }
            let files = ["assets.csv", "reports.csv"]
                .into_iter()
                .filter(|f| tmp.join(f).exists())
                .collect::<Vec<_>>()
                .join(" ");
            create(
                tmp.join("event"),
                format!("{} {event}   {files}", now()).as_bytes(),
            )?;
            fs::rename(&tmp, self.path(n + 1))?;
            Ok(())
        };
        let result = commit();
        if result.is_err() {
            let _ = fs::remove_dir_all(tmp);
        }
        result?;
        Ok(n + 1)
    }
}
