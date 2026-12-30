use crate::{
    store::{read, Store},
    Result,
};
use std::{
    env,
    fs::File,
    path::{Path, PathBuf},
};

const PIN: &str = "IRONTRACE_CHECKPOINT";

pub fn enabled() -> bool {
    env::var_os(PIN).is_some()
}

fn baseline(path: &Path, store: &Store) -> Result<String> {
    if !path.is_absolute() {
        return Err("IRONTRACE_CHECKPOINT requires an absolute path".into());
    }
    let root = store.0.canonicalize()?;
    if path.canonicalize()?.starts_with(&root) || path.starts_with(&root) {
        return Err("keep IRONTRACE_CHECKPOINT outside the workspace".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = path.symlink_metadata()?;
        if metadata.nlink() != 1 || metadata.mode() & 0o022 != 0 {
            return Err(
                "checkpoint must be a single file without group or public write access".into(),
            );
        }
    }
    read(path)
}

fn allowed(cmd: &str, args: &[String]) -> bool {
    match cmd {
        "intel" | "intel-html" | "handover" | "preflight" | "menu" | "status" | "assets"
        | "validate" | "assess" | "explain" | "coverage" | "brief" | "queue" | "lookup"
        | "query" | "evidence" | "conflicts" | "freshness" | "history" | "diff" | "replay"
        | "timeline" | "changes" | "verify" | "doctor" | "restore" | "rekey" => true,
        "case" => args.first().is_some_and(|arg| arg == "show"),
        _ => false,
    }
}

pub fn guard(store: &Store, cmd: &str, args: &[String]) -> Result<Option<File>> {
    let Some(value) = env::var_os(PIN) else {
        return Ok(None);
    };
    if matches!(
        cmd,
        "help" | "commands" | "--help" | "-h" | "version" | "--version" | "-V"
    ) || args == ["--help"]
        || args == ["-h"]
    {
        return Ok(None);
    }
    if !allowed(cmd, args) {
        return Err("pinned workspace is read-only. Use restore to stage changes in a new directory. See TRUST.md".into());
    }
    let path = PathBuf::from(value);
    let mode = store.0.join("mode");
    if !store.0.symlink_metadata()?.is_dir() || !mode.symlink_metadata()?.is_file() {
        return Err("invalid pinned workspace".into());
    }
    let lock = File::open(mode)?;
    lock.try_lock_shared()
        .map_err(|_| "workspace busy. Retry after the writer finishes")?;
    let expected = baseline(&path, store)?;
    if expected != store.checkpoint()? {
        return Err("workspace differs from IRONTRACE_CHECKPOINT. Check for rollback or an unapproved change".into());
    }
    Ok(Some(lock))
}
