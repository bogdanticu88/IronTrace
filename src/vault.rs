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
fn process(mut cmd: Command, input: &[u8]) -> Result<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut writer = child.stdin.take().ok_or("missing input pipe")?;
    let output = std::thread::scope(|scope| -> Result<_> {
        let job = scope.spawn(move || writer.write_all(input));
        let output = child.wait_with_output()?;
        let written = job.join().map_err(|_| "OpenSSL input failed")?;
        if !output.status.success() {
            return Err("OpenSSL operation failed. Check the key, signature and input file".into());
        }
        written?;
        Ok(output.stdout)
    })?;
    Ok(output)
}

pub fn verify(key: &Path, sig: &Path, data: &[u8]) -> Result<()> {
    bytes(sig, 16384)?;
    let mut cmd = openssl();
    cmd.args(["dgst", "-sha256", "-verify"])
        .arg(key)
        .arg("-signature")
        .arg(sig);
    process(cmd, data).map_err(|_| "report signature rejected. Check the pinned key and file")?;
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
                "vault-signed"
            } else {
                "vault"
            },
            key,
        )?;
        let prepare = || -> Result<()> {
            create(staging.0.join("recipient.pem"), cert.as_bytes())?;
            if staging.decode(staging.encode(b"IronTrace")?)? != "IronTrace" {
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
    fn decode(&self, input: Vec<u8>) -> Result<String> {
        let decoded = if self.encrypted()? {
            let path = std::env::var_os("IRONTRACE_KEY")
                .ok_or("set IRONTRACE_KEY to the external private key path")?;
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
        self.decode(bytes(path, 17_000_000)?)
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
            if e.file_type()?.is_file() {
                paths.push(e.path())
            } else if !e.file_type()?.is_dir()
                || name.len() != 8
                || !name.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("unexpected workspace entry".into());
            }
        }
        for i in 1..=n {
            self.load(i)?;
            for e in fs::read_dir(self.path(i))? {
                paths.push(e?.path())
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
        Ok(manifest)
    }
}
