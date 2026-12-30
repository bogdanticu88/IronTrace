#[macro_use]
mod output;
macro_rules! print {
    ($($arg:tt)*) => { crate::output::send(format_args!($($arg)*)) }
}
mod batch;
mod cli;
mod data;
mod engine;
mod feeds;
mod firmware;
mod handover;
mod history;
mod intel;
mod isolation;
mod queue;
mod recovery;
mod store;
mod trust;
mod validate;
mod vault;
mod view;
use std::{env, io::IsTerminal, path::PathBuf};
use store::*;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() {
    if let Err(e) = start() {
        let msg = data::diagnostic(&e.to_string());
        eprintln!("irontrace: {msg}");
        std::process::exit(2)
    }
}
fn start() -> Result<()> {
    let mut args: Vec<_> = env::args().skip(1).collect();
    let mut path = PathBuf::from(".irontrace");
    if args.first().is_some_and(|s| s == "--workspace") {
        path = PathBuf::from(args.get(1).ok_or("missing workspace directory")?);
        args.drain(..2);
    }
    let store = Store(path);
    if args.is_empty() && !std::io::stdin().is_terminal() {
        return cli::help(None);
    }
    if args.is_empty() || args == ["menu"] {
        return cli::menu(&store, |args| run(&store, args));
    }
    run(&store, &args)
}
fn run(store: &Store, args: &[String]) -> Result<()> {
    let (cmd, rest) = args.split_first().ok_or("missing command")?;
    if !args.iter().all(|s| data::clean(s)) {
        return Err("invalid control character".into());
    }
    let _pin = trust::guard(store, cmd.as_str(), rest)?;
    let _guard = if _pin.is_none()
        && store.0.exists()
        && matches!(
            cmd.as_str(),
            "case"
                | "inventory"
                | "import"
                | "doctor"
                | "checkpoint"
                | "verify"
                | "restore"
                | "rekey"
        ) {
        let path = store.0.join("mode");
        if !path.symlink_metadata()?.is_file() {
            return Err("invalid workspace mode file".into());
        }
        let f = std::fs::File::open(path)?;
        f.try_lock()
            .map_err(|_| "workspace busy. Retry after the other operation finishes")?;
        Some(f)
    } else {
        None
    };
    let json = rest.last().is_some_and(|s| s == "--json");
    let a = if json { &rest[..rest.len() - 1] } else { rest };
    let cmd = cmd.as_str();
    if json && !matches!(cmd, "assess" | "query" | "assets" | "replay" | "intel") {
        return Err("JSON is available for assess, query, assets, replay and intel".into());
    }
    if a == ["--help"] || a == ["-h"] {
        return cli::help(Some(cmd));
    }
    match cmd {
        "help" | "commands" | "--help" | "-h" => return cli::help(a.first().map(String::as_str)),
        "version" | "--version" | "-V" => println!("irontrace {}", env!("CARGO_PKG_VERSION")),
        "vault" if (1..=2).contains(&a.len()) => {
            store.init_vault(&a[0], a.get(1).map(String::as_str))?;
            println!("Encrypted workspace ready. Keep the key and backups separately.")
        }
        "restore" if a.len() == 2 => store.recover(a[0].as_ref(), a[1].as_ref(), None)?,
        "rekey" if a.len() == 3 => store.recover(a[0].as_ref(), a[1].as_ref(), Some(&a[2]))?,
        "checkpoint" if a.len() == 1 => {
            let file = std::path::Path::new(&a[0]);
            let parent = file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            if parent.canonicalize()?.starts_with(store.0.canonicalize()?) {
                return Err("save the checkpoint outside this workspace".into());
            }
            create(file, store.checkpoint()?.as_bytes())?;
        }
        "verify" if a.len() == 1 => {
            if read(&a[0])? != store.checkpoint()? {
                return Err("workspace differs from checkpoint".into());
            }
            println!("All workspace files match the checkpoint")
        }
        "init" if a.len() <= 1 => {
            let authenticated = Store::external_key(&store.0, false)?.is_some();
            store.init(
                match (authenticated, a.is_empty()) {
                    (true, true) => "auth",
                    (true, false) => "auth-signed",
                    (false, true) => "local",
                    (false, false) => "signed",
                },
                a.first().map(String::as_str),
            )?;
            println!(
                "Created {} workspace. Next: irontrace inventory FILE.csv",
                store.mode()?
            )
        }
        "demo" if a.is_empty() => {
            store.init("demo", None)?;
            let reports = include_str!("../examples/reports.csv");
            let part = reports.lines().take(3).collect::<Vec<_>>().join("\n");
            store.save(
                Some(include_str!("../examples/assets.csv")),
                Some(&part),
                None,
                "demo baseline",
            )?;
            store.save(None, Some(reports), None, "demo update")?;
            println!("Fictional data only. Try 'irontrace assess', 'irontrace explain R-11' and 'irontrace diff'.")
        }
        "revision" if a.len() == 4 => batch::revision(&a[0], &a[1], &a[2], &a[3])?,
        "prepare" if a.len() == 2 => batch::prepare(a[0].as_ref(), a[1].as_ref())?,
        "csaf" if a.len() >= 2 => feeds::csaf(&a[1..], &a[0])?,
        "combine" if a.len() >= 3 => feeds::combine(&a[1..], &a[0])?,
        "catalog" if a.len() == 2 => feeds::catalog(&a[0], &a[1])?,
        "lookup" if a.len() >= 2 => feeds::lookup(&a[0], &a[1..].join(" "))?,
        "kev" if a.len() == 2 => {
            let csv = data::kev(&read(&a[0])?)?;
            create(&a[1], csv.as_bytes())?;
            println!("Converted KEV. Review the output before importing it.")
        }
        "inventory" if (1..=2).contains(&a.len()) => {
            if a.len() == 2 && store.inventory_key()?.is_none() {
                return Err("set IRONTRACE_INVENTORY_KEY to verify inventory signatures".into());
            }
            println!(
                "Saved snapshot {}",
                store.save(
                    Some(&read(&a[0])?),
                    None,
                    a.get(1).map(String::as_str),
                    "inventory"
                )?
            )
        }
        "import" if (1..=2).contains(&a.len()) => {
            if a.len() == 2 && !store.signed()? {
                return Err("use 'init PUBLIC.pem' in a new workspace to verify signatures".into());
            }
            println!(
                "Saved snapshot {}",
                store.save(
                    None,
                    Some(&read(&a[0])?),
                    a.get(1).map(String::as_str),
                    "reports"
                )?
            )
        }
        _ => {
            if !cli::COMMANDS
                .iter()
                .any(|c| c.1.split_whitespace().next() == Some(cmd))
            {
                return Err(format!("unknown command '{cmd}'. Run 'irontrace help'").into());
            }
            return workspace(store, cmd, a, json);
        }
    }
    Ok(())
}

fn workspace(store: &Store, cmd: &str, a: &[String], json: bool) -> Result<()> {
    let n = store.latest()?;
    let snapshot = |id: &str| -> Result<Snapshot> {
        let i: usize = id.parse()?;
        if i == 0 || i > n {
            return Err("snapshot out of range".into());
        }
        store.load(i)
    };
    match cmd {
        "replay" if a.len() == 1 => view::report(&snapshot(&a[0])?, cmd, &[], json)?,
        "diff" if a.is_empty() && n >= 2 => view::diff(&store.load(n - 1)?, &store.load(n)?),
        "diff" if a.len() == 2 => view::diff(&snapshot(&a[0])?, &snapshot(&a[1])?),
        "diff" => return Err("use 'diff FROM TO' with two stored snapshots".into()),
        "history" | "doctor" if a.is_empty() => {
            for i in 1..=n {
                println!(
                    "{i:4}   {}",
                    data::diagnostic(&read(store.path(i).join("event"))?)
                )
            }
            if cmd == "doctor" {
                let manifest = store.checkpoint()?;
                println!(
                    "Checked {n} snapshots and {} files. Mode: {}.",
                    manifest.lines().count(),
                    store.mode()?
                );
                println!(
                    "Report signatures: {}   Payload encryption: {}",
                    if store.signed()? { "required" } else { "off" },
                    if store.encrypted()? { "on" } else { "off" }
                );
                if store.inventory_key()?.is_some() {
                    println!("Inventory signatures: required for every stored inventory.");
                } else {
                    println!("WARNING: Inventory origin unverified. Readability alone does not establish authenticity.");
                }
                if trust::enabled() {
                    println!("External checkpoint verified. OS isolation is not checked.");
                } else {
                    println!("External checkpoint disabled. OS isolation is not checked.");
                }
            }
        }
        "timeline" if a.len() == 1 => history::timeline(store, n, &a[0])?,
        "changes" if a.len() == 2 => history::changes(&snapshot(&a[0])?, &snapshot(&a[1])?)?,
        "changes" if a.is_empty() && n >= 2 => {
            history::changes(&store.load(n - 1)?, &store.load(n)?)?
        }
        _ => return inspect(store, &store.load(n)?, cmd, a, json),
    }
    Ok(())
}

fn inspect(store: &Store, s: &Snapshot, cmd: &str, a: &[String], json: bool) -> Result<()> {
    let n = s.n;
    match cmd {
        "status" if a.is_empty() => println!(
            "{}   snapshot {}   {} assets   {} reports",
            store.mode()?,
            n,
            s.assets.len(),
            s.reports.len()
        ),
        "intel" if a.len() <= 2 => intel::run(store, s, a, json, None)?,
        "intel-html" if (1..=3).contains(&a.len()) => {
            intel::run(store, s, &a[1..], false, Some(&a[0]))?
        }
        "handover" if !a.is_empty() => handover::export(store, s, a)?,
        "preflight" if a.is_empty() => preflight(store, s)?,
        "validate" if a.len() == 1 => validate::check(s, &read(&a[0])?)?,
        "queue" if a.is_empty() => queue::browse(s)?,
        "assess" | "brief" => view::report(s, cmd, a, json)?,
        "explain" if a.len() == 1 => view::report(s, cmd, a, json)?,
        "freshness" if a.len() <= 2 => history::freshness(&s.reports, a)?,
        "coverage" if a.is_empty() => view::coverage(s),
        "assets" | "query" => view::list(
            engine::select(
                if cmd == "assets" {
                    &s.assets
                } else {
                    &s.reports
                },
                a,
            )?,
            json,
        ),
        "evidence" if a.len() == 1 => view::evidence(s, &a[0])?,
        "conflicts" if a.is_empty() => {
            let found = engine::conflicts(&s.reports);
            println!("{} exact-scope conflicts", found.len());
            for line in found {
                println!("{line}")
            }
        }
        "case" if a.len() >= 2 => case(store, s, a)?,
        _ => return Err(format!("invalid arguments. Run 'irontrace help {cmd}'").into()),
    }
    Ok(())
}

fn case(store: &Store, s: &Snapshot, a: &[String]) -> Result<()> {
    let name = &a[1];
    if name.is_empty()
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        return Err("use letters, digits, - or _ in case names".into());
    }
    let p = store.0.join(format!("case-{name}.txt"));
    let mut text = if a[0] == "new" {
        String::new()
    } else {
        store.entry(&p)?
    };
    if text.lines().any(|l| !crate::data::clean(l)) {
        return Err("invalid case log".into());
    }
    let entry = match a[0].as_str() {
        "new" if a.len() == 2 => {
            return create(
                p,
                &store.encode(format!("{}  opened {name}\n", now()).as_bytes())?,
            )
        }
        "show" if a.len() == 2 => {
            print!("{text}");
            return Ok(());
        }
        "note" if a.len() >= 3 => a[2..].join(" "),
        "add" if a.len() == 3 => {
            let r = s
                .reports
                .iter()
                .find(|r| r["id"] == a[2])
                .ok_or("unknown report ID")?;
            format!("{}  {}", &r["id"], &r["title"])
        }
        _ => return Err("see 'irontrace help case'".into()),
    };
    text.push_str(&format!(
        "{}  snapshot {}  {}  {}\n",
        now(),
        s.n,
        a[0],
        entry
    ));
    if text.len() > 16_777_216 {
        return Err("case log full".into());
    }
    let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
    create(&tmp, &store.encode(text.as_bytes())?)?;
    std::fs::rename(tmp, p)?;
    Ok(())
}

fn preflight(store: &Store, snapshot: &Snapshot) -> Result<()> {
    let report_key = Store::report_key(&store.0)?;
    let inventory_key = store.inventory_key()?;
    let distinct = match (report_key, inventory_key) {
        (Some(a), Some(b)) => vault::canonical_key(&a)? != vault::canonical_key(&b)?,
        _ => false,
    };
    let checks = [
        ("External checkpoint verified", trust::enabled()),
        ("Encrypted workspace", store.encrypted()?),
        ("Inventory signature verified", snapshot.inventory_verified),
        (
            "Signed report set loaded",
            store.signed()? && !snapshot.reports.is_empty(),
        ),
        ("Separate external verification keys", distinct),
        (
            "Inventory revision present",
            data::revision(&snapshot.assets)?.is_some(),
        ),
        (
            "Report revision present",
            data::revision(&snapshot.reports)?.is_some(),
        ),
    ];
    for (name, ok) in checks {
        println!("  {:6} {name}", if ok { "PASS" } else { "FAIL" });
    }
    if checks.iter().any(|(_, ok)| !ok) {
        return Err("deployment checks failed. See TRUST.md".into());
    }
    let missing = view::unmatched(&snapshot.assets, &snapshot.reports).len();
    println!(
        "Snapshot {}   {} unmatched assets. Review coverage and source age separately.",
        snapshot.n, missing
    );
    Ok(())
}
