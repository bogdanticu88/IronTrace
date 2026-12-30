use crate::{
    store::{bytes, create, read, Store},
    Result,
};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

pub fn openssl() -> Command {
    let mut cmd = Command::new("openssl");
    cmd.env_remove("OPENSSL_CONF")
        .env_remove("OPENSSL_MODULES")
        .env_remove("OPENSSL_ENGINES");
    cmd
}
fn process(cmd: Command, input: &[u8]) -> Result<Vec<u8>> {
    execute(cmd, input, None)
}

fn execute(mut cmd: Command, input: &[u8], verification: Option<&str>) -> Result<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => {
                "OpenSSL not found. Install OpenSSL 3 or newer and check PATH".to_string()
            }
            _ => format!("Cannot start OpenSSL: {error}"),
        })?;
    let mut writer = child.stdin.take().ok_or("missing input pipe")?;
    let output = std::thread::scope(|scope| -> Result<_> {
        let job = scope.spawn(move || writer.write_all(input));
        let output = child.wait_with_output()?;
        let written = job.join().map_err(|_| "OpenSSL input failed")?;
        if !output.status.success() {
            if let Some(label) = verification {
                if output.stdout.starts_with(b"Verification failure")
                    || output.stdout.starts_with(b"Verification Failure")
                {
                    return Err(format!(
                        "{label} signature rejected. Check the trusted key and signed file"
                    )
                    .into());
                }
                return Err(format!("OpenSSL could not verify the {label} signature. Check the key, signature format and OpenSSL installation").into());
            }
            return Err("OpenSSL operation failed. Check the key, signature and input file".into());
        }
        written?;
        Ok(output.stdout)
    })?;
    Ok(output)
}

pub fn verify(key: &Path, sig: &Path, data: &[u8], label: &str) -> Result<()> {
    bytes(sig, 16384)?;
    let mut cmd = openssl();
    cmd.args(["dgst", "-sha256", "-verify"])
        .arg(key)
        .arg("-signature")
        .arg(sig);
    execute(cmd, data, Some(label))?;
    Ok(())
}

pub fn digest(data: &[u8]) -> Result<String> {
    let mut cmd = openssl();
    cmd.args(["dgst", "-sha256", "-binary"]);
    let bytes = process(cmd, data)?;
    if bytes.len() != 32 {
        return Err("invalid digest length".into());
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl Store {
    pub fn encrypted(&self) -> Result<bool> {
        Ok(self.mode()?.starts_with("vault"))
    }
    pub fn signed(&self) -> Result<bool> {
        Ok(self.mode()?.ends_with("signed"))
    }
    pub fn init_vault(&self, certificate: &str, key: Option<&str>) -> Result<()> {
        Self::external_key(&self.0, true)?;
        let cert = read(certificate)?;
        if !cert.trim().starts_with("-----BEGIN CERTIFICATE-----") || cert.contains("PRIVATE KEY") {
            return Err("expected a public X.509 certificate".into());
        }
        let target = self.0.file_name().ok_or("choose a new vault directory")?;
        if self.0.try_exists()? {
            return Err("workspace exists".into());
        }
        let staging = Store(self.0.with_file_name(format!(
            ".{}-{}",
            target.to_string_lossy(),
            std::process::id()
        )));
        staging.init(
            if key.is_some() {
                "vault-auth-signed"
            } else {
                "vault-auth"
            },
            key,
        )?;
        let prepare = || -> Result<()> {
            create(staging.0.join("recipient.pem"), cert.as_bytes())?;
            if staging.decode_with(staging.encode(b"IronTrace")?, "IRONTRACE_KEY")? != "IronTrace" {
                return Err("vault round trip failed".into());
            }
            if self.0.try_exists()? {
                return Err("workspace exists".into());
            }
            fs::rename(&staging.0, &self.0)?;
            Ok(())
        };
        let result = prepare();
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging.0);
        }
        result
    }
    pub fn encode(&self, input: &[u8]) -> Result<Vec<u8>> {
        if !self.encrypted()? {
            return Ok(input.to_vec());
        }
        let mut cmd = openssl();
        cmd.args([
            "cms",
            "-encrypt",
            "-binary",
            "-aes-256-gcm",
            "-outform",
            "DER",
            "-recip",
        ])
        .arg(self.0.join("recipient.pem"))
        .args([
            "-keyopt",
            "rsa_padding_mode:oaep",
            "-keyopt",
            "rsa_oaep_md:sha256",
        ]);
        process(cmd, input)
    }
    pub fn decode_with(&self, input: Vec<u8>, variable: &str) -> Result<String> {
        let decoded = if self.encrypted()? {
            let path = std::env::var_os(variable)
                .ok_or_else(|| format!("set {variable} to the external private key path"))?;
            let key = fs::canonicalize(path)?;
            if key.starts_with(fs::canonicalize(&self.0)?) || !key.is_file() {
                return Err("store the private key outside this workspace".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if fs::metadata(&key)?.permissions().mode() & 0o077 != 0 {
                    return Err("private key must have owner-only permissions".into());
                }
            }
            let mut cmd = openssl();
            cmd.args(["cms", "-decrypt", "-binary", "-inform", "DER", "-recip"])
                .arg(self.0.join("recipient.pem"))
                .arg("-inkey")
                .arg(key)
                .args(["-passin", "pass:"]);
            process(cmd, &input)?
        } else {
            input
        };
        if decoded.len() > 16_777_216 {
            return Err("workspace entry too large".into());
        }
        Ok(String::from_utf8(decoded)?)
    }
    pub fn entry(&self, path: &Path) -> Result<String> {
        self.decode_with(bytes(path, 17_000_000)?, "IRONTRACE_KEY")
    }
    pub fn checkpoint(&self) -> Result<String> {
        let mut manifest = String::new();
        let n = self.latest()?;
        let mut paths = Vec::new();
        for e in fs::read_dir(&self.0)? {
            let e = e?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| "invalid workspace filename")?;
            if !crate::data::clean(&name) {
                return Err("invalid workspace filename".into());
            }
            let kind = e.file_type()?;
            if kind.is_dir()
                && name.strip_prefix(".stage-").is_some_and(|suffix| {
                    !suffix.is_empty()
                        && suffix
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                })
            {
                eprintln!("Warning: skipped uncommitted staging directory {name}. Inspect it separately. It is not included in the checkpoint or restore.");
                continue;
            }
            if kind.is_file() {
                if name.starts_with("case-") && name.ends_with(".txt") {
                    let case = self.entry(&e.path())?;
                    if case.lines().any(|line| !crate::data::clean(line)) {
                        return Err("invalid case log".into());
                    }
                } else if !matches!(name.as_str(), "mode" | "key.pem" | "recipient.pem") {
                    return Err(format!("unrecognised workspace file: {name}").into());
                }
                paths.push(e.path())
            } else if !e.file_type()?.is_dir()
                || name.len() != 8
                || !name.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(format!("unexpected workspace entry: {name}").into());
            }
        }
        let mut previous = self.load(0)?;
        let signed = self.signed()?;
        for i in 1..=n {
            let current = self.load(i)?;
            let event = read(self.path(i).join("event"))?;
            let action = event.split_whitespace().nth(1).ok_or("missing action")?;
            if action == "demo" && self.mode()? != "demo" && (signed || current.inventory_verified)
            {
                return Err("unexpected demo event in authenticated history".into());
            }
            for (name, old, new, verified) in [
                (
                    "inventory",
                    &previous.assets,
                    &current.assets,
                    current.inventory_verified,
                ),
                ("reports", &previous.reports, &current.reports, signed),
            ] {
                if action != name && action != "demo" && old != new {
                    return Err(format!("snapshot {i}: {name} changed outside its import").into());
                }
                if action == name && verified {
                    let before = crate::data::revision(old)?;
                    if before.is_some() && crate::data::revision(new)? <= before {
                        return Err(format!("snapshot {i}: {name} revision did not advance").into());
                    }
                }
            }
            previous = current;
            for e in fs::read_dir(self.path(i))? {
                let entry = e?;
                if !matches!(
                    entry.file_name().to_str(),
                    Some("assets.csv" | "assets.sig" | "reports.csv" | "reports.sig" | "event")
                ) {
                    return Err(
                        format!("unexpected snapshot entry: {}", entry.path().display()).into(),
                    );
                }
                paths.push(entry.path())
            }
        }
        paths.sort();
        for p in paths {
            let relative = p.strip_prefix(&self.0)?.to_str().ok_or("invalid path")?;
            if !crate::data::clean(relative) {
                return Err("unexpected filename".into());
            }
            manifest.push_str(&format!(
                "{}  {}\n",
                digest(&bytes(&p, 17_000_000)?)?,
                relative
            ))
        }
        if manifest.len() > 16_777_216 {
            return Err("checkpoint exceeds 16 MiB".into());
        }
        Ok(manifest)
    }
}

pub fn canonical_key(path: &Path) -> Result<Vec<u8>> {
    let mut cmd = openssl();
    cmd.args(["pkey", "-pubin", "-pubout", "-outform", "DER"]);
    process(cmd, &bytes(path, 16384)?)
}
