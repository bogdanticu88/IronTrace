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
    time::{SystemTime, UNIX_EPOCH},
};

pub fn read(p: impl AsRef<Path>) -> Result<String> {
    Ok(String::from_utf8(bytes(p.as_ref(), 16_777_216)?)?)
}
pub fn bytes(path: &Path, limit: usize) -> Result<Vec<u8>> {
    if !path
        .symlink_metadata()
        .map_err(|e| format!("{} ({e})", path.display()))?
        .is_file()
    {
        return Err("expected a regular file, not a link".into());
    }
    let mut content = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut content)?;
    if content.len() > limit {
        return Err("file exceeds allowed size".into());
    }
    Ok(content)
}
pub fn create(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    let mut o = fs::OpenOptions::new();
    #[cfg(unix)]
    o.mode(0o600);
    let path = path.as_ref();
    let mut f = o.create_new(true).write(true).open(path)?;
    if let Err(error) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(error.into());
    }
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
    pub inventory_verified: bool,
    pub reports_verified: bool,
}
impl Store {
    pub fn path(&self, n: usize) -> PathBuf {
        self.0.join(format!("{n:08}"))
    }
    pub fn latest(&self) -> Result<usize> {
        if !self.0.join("mode").is_file() {
            return Err("no workspace. Run 'irontrace demo' or 'irontrace init' here".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if self.0.symlink_metadata()?.permissions().mode() & 0o077 != 0 {
                return Err("workspace requires owner-only permissions".into());
            }
        }
        if !self.0.symlink_metadata()?.is_dir() {
            return Err("invalid workspace path".into());
        }
        self.mode()?;
        let mut count = 0;
        let mut max = 0;
        for entry in fs::read_dir(&self.0)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.len() == 8 && s.bytes().all(|c| c.is_ascii_digit()) {
                if s == "00000000" || !entry.file_type()?.is_dir() {
                    return Err("invalid snapshot path".into());
                }
                count += 1;
                max = max.max(s.parse()?)
            }
        }
        if count != max {
            return Err("missing snapshot in history".into());
        }
        Ok(max)
    }
    pub fn init(&self, mode: &str, key: Option<&str>) -> Result<()> {
        let pubkey = key.map(read).transpose()?;
        if let Some(external) = Self::report_key(&self.0)? {
            if pubkey.as_deref() != Some(&read(external)?) {
                return Err("supply the pinned report key when creating the workspace".into());
            }
        }
        if pubkey.as_ref().is_some_and(|k| {
            !k.trim().starts_with("-----BEGIN PUBLIC KEY-----") || k.contains("PRIVATE KEY")
        }) {
            return Err("expected a PEM public key".into());
        }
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
        if !matches!(
            mode.as_str(),
            "signed"
                | "demo"
                | "local"
                | "vault"
                | "vault-signed"
                | "vault-auth"
                | "vault-auth-signed"
                | "auth"
                | "auth-signed"
        ) || (mode.ends_with("signed") != self.0.join("key.pem").exists())
            || (mode.starts_with("vault") != self.0.join("recipient.pem").exists())
        {
            return Err("invalid workspace mode".into());
        }
        if let Some(key) = Self::report_key(&self.0)? {
            if !mode.ends_with("signed") || read(key)? != read(self.0.join("key.pem"))? {
                return Err("workspace does not match IRONTRACE_REPORT_KEY".into());
            }
        }
        Ok(mode)
    }
    pub fn report_key(root: &Path) -> Result<Option<PathBuf>> {
        let Some(value) = std::env::var_os("IRONTRACE_REPORT_KEY") else {
            return Ok(None);
        };
        let path = PathBuf::from(value);
        if !path.is_absolute()
            || (root.exists() && path.canonicalize()?.starts_with(root.canonicalize()?))
        {
            return Err("use an absolute report public key path outside the workspace".into());
        }
        Ok(Some(path))
    }
    pub fn inventory_key(&self) -> Result<Option<PathBuf>> {
        let required = self.mode()?.split('-').any(|part| part == "auth");
        Self::external_key(&self.0, required)
    }
    pub fn external_key(root: &Path, required: bool) -> Result<Option<PathBuf>> {
        let Some(value) = std::env::var_os("IRONTRACE_INVENTORY_KEY") else {
            if required {
                return Err(
                    "set IRONTRACE_INVENTORY_KEY to the inventory signer's external public key"
                        .into(),
                );
            }
            return Ok(None);
        };
        let path = PathBuf::from(value);
        if !path.is_absolute()
            || (root.exists() && path.canonicalize()?.starts_with(root.canonicalize()?))
        {
            return Err("use an absolute inventory public key path outside the workspace".into());
        }
        let pem = read(&path)?;
        if !pem.trim().starts_with("-----BEGIN PUBLIC KEY-----") || pem.contains("PRIVATE KEY") {
            return Err("expected an inventory signing public key".into());
        }
        Ok(Some(path))
    }
    fn rows(&self, p: &Path, name: &str, intel: bool) -> Result<Vec<Row>> {
        let file = p.join(name);
        let signature = p.join(if intel { "reports.sig" } else { "assets.sig" });
        if !file.try_exists()? {
            if signature.try_exists()? {
                return Err("signature without data".into());
            }
            return Ok(vec![]);
        }
        let text = self.entry(&file)?;
        if !intel {
            if let Some(key) = self.inventory_key()? {
                crate::vault::verify(&key, &signature, text.as_bytes())
                    .map_err(|_| "inventory signature missing or invalid")?;
            } else if signature.try_exists()? {
                return Err("set IRONTRACE_INVENTORY_KEY to verify this inventory".into());
            }
        }
        if intel && !self.signed()? && signature.try_exists()? {
            return Err("report signature present without a trusted report key".into());
        }
        if intel && self.signed()? {
            crate::vault::verify(
                &self.0.join("key.pem"),
                &p.join("reports.sig"),
                text.as_bytes(),
            )?
        }
        let rows = table(&text, intel)?;
        if !intel && self.inventory_key()?.is_some() {
            crate::data::revision(&rows)?;
        }
        Ok(rows)
    }
    pub fn load(&self, n: usize) -> Result<Snapshot> {
        if n == 0 {
            return Ok(Snapshot {
                n,
                inventory_verified: false,
                reports_verified: false,
                assets: vec![],
                reports: vec![],
            });
        }
        let p = self.path(n);
        if n > 0 {
            if !p.symlink_metadata()?.is_dir() {
                return Err("invalid snapshot".into());
            }
            let event = read(p.join("event"))?;
            let (time, record) = event.split_once(' ').ok_or("missing event timestamp")?;
            time.parse::<u64>()?;
            let (action, listed) = record
                .split_once("   ")
                .ok_or("missing snapshot file list")?;
            let files = ["assets.csv", "reports.csv"]
                .into_iter()
                .filter(|file| p.join(file).is_file())
                .collect::<Vec<_>>();
            let required = match action {
                "inventory" => "assets.csv",
                "reports" | "demo baseline" | "demo update" => "reports.csv",
                _ => return Err("unrecognised snapshot event".into()),
            };
            if !files.contains(&required) || listed != files.join(" ") {
                return Err(format!("snapshot {n} does not match its event").into());
            }
        }
        Ok(Snapshot {
            n,
            reports_verified: p.join("reports.csv").is_file() && self.signed()?,
            inventory_verified: p.join("assets.csv").is_file() && self.inventory_key()?.is_some(),
            assets: self.rows(&p, "assets.csv", false)?,
            reports: self.rows(&p, "reports.csv", true)?,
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
        let current = self.load(n)?;
        let last = crate::data::revision(&current.reports)?;
        let tmp = self.0.join(format!(".stage-{}", std::process::id()));
        mkdir(&tmp)?;
        let commit = || -> Result<()> {
            for (name, input) in [("assets.csv", assets), ("reports.csv", intel)] {
                let old = self.path(n).join(name);
                if let Some(data) = input {
                    create(tmp.join(name), &self.encode(data.as_bytes())?)?
                } else if n > 0 && old.exists() {
                    create(tmp.join(name), &bytes(&old, 17_000_000)?)?
                }
            }
            if tmp.join("assets.csv").exists() && self.inventory_key()?.is_some() {
                let sig = if assets.is_some() {
                    PathBuf::from(signature.ok_or("inventory requires a detached signature")?)
                } else {
                    self.path(n).join("assets.sig")
                };
                create(tmp.join("assets.sig"), &bytes(&sig, 16384)?)?;
            }
            if self.signed()? && tmp.join("reports.csv").exists() {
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
                create(tmp.join("reports.sig"), &bytes(&sig, 16384)?)?;
            }
            let inventory = self.rows(&tmp, "assets.csv", false)?;
            if assets.is_some() && self.inventory_key()?.is_some() {
                let prior = crate::data::revision(&current.assets)?;
                let next = crate::data::revision(&inventory)?;
                if prior.is_some() && next <= prior {
                    return Err(
                        "inventory revision must advance the previous signed revision".into(),
                    );
                }
            }
            let rows = self.rows(&tmp, "reports.csv", true)?;
            if intel.is_some()
                && self.signed()?
                && last.is_some()
                && crate::data::revision(&rows)? <= last
            {
                return Err("report revision must advance the previous signed revision".into());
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
