use crate::Result;
use std::process::Command;

fn docker(filter: &str) -> Command {
    let mut cmd = Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=16",
        "--memory=256m",
        "--cpus=1",
        "--user=65534:65534",
        "--ulimit",
        "cpu=30:35",
        "irontrace-parser:1",
        "-er",
        filter,
    ]);
    cmd
}

pub fn parser(filter: &str) -> Result<Command> {
    match std::env::var("IRONTRACE_PARSER") {
        Err(std::env::VarError::NotPresent) => Ok(local(filter)),
        Ok(s) if s == "local" => Ok(local(filter)),
        Ok(s) if s == "isolated" => Ok(docker(filter)),
        _ => Err("IRONTRACE_PARSER must be local or isolated".into()),
    }
}

fn local(filter: &str) -> Command {
    let mut cmd = Command::new("jq");
    cmd.env_clear().args(["-er", filter]);
    cmd
}

#[cfg(test)]
mod tests {
    #[test]
    fn parser_boundary() {
        let cmd = super::docker("filter");
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        for flag in [
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
        ] {
            assert!(args.contains(&flag))
        }
        assert!(!args
            .iter()
            .any(|a| a.starts_with("--mount") || a.starts_with("-v")));
    }
}
