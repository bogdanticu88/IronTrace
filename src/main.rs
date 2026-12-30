mod cli;
mod data;
mod engine;
mod store;
mod view;
use std::{
    env,
    fs::OpenOptions,
    io::{IsTerminal, Write},
    path::PathBuf,
};
use store::*;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() {
    if let Err(e) = start() {
        let msg: String = e.to_string().chars().filter(|c| !c.is_control()).collect();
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
        return cli::menu(|args| run(&store, args));
    }
    run(&store, &args)
}
fn run(store: &Store, args: &[String]) -> Result<()> {
    let (cmd, rest) = args.split_first().ok_or("missing command")?;
    if !args.iter().all(|s| data::clean(s)) {
        return Err("invalid control character".into());
    }
    let json = rest.last().is_some_and(|s| s == "--json");
    let a = if json { &rest[..rest.len() - 1] } else { rest };
    let cmd = cmd.as_str();
    if json && !matches!(cmd, "assess" | "query" | "assets" | "replay") {
        return Err("JSON is available for assess, query, assets and replay".into());
    }
    if a == ["--help"] || a == ["-h"] {
        return cli::help(Some(cmd));
    }
    match cmd {
        "help" | "commands" | "--help" | "-h" => return cli::help(a.first().map(String::as_str)),
        "version" | "--version" | "-V" => println!("irontrace {}", env!("CARGO_PKG_VERSION")),
        "init" if a.len() <= 1 => {
            store.init(
                if a.is_empty() { "local" } else { "signed" },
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
        "kev" if a.len() == 2 => {
            let csv = data::kev(&read(&a[0])?)?;
            create(&a[1], csv.as_bytes())?;
            println!("Converted KEV. Review the output before importing it.")
        }
        "inventory" if a.len() == 1 => {
            println!(
                "Saved snapshot {}",
                store.save(Some(&read(&a[0])?), None, None, "inventory")?
            )
        }
        "import" if (1..=2).contains(&a.len()) => {
            if a.len() == 2 && store.mode()? != "signed" {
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
                if cmd == "doctor" {
                    store.load(i)?;
                }
                println!("{i:4}   {}", read(store.path(i).join("event"))?)
            }
            if cmd == "doctor" {
                println!("Read {n} snapshots. Mode: {}. Only signed mode authenticates reports. OS isolation is not checked.",store.mode()?)
            }
        }
        "timeline" if a.len() == 1 => {
            let mut seen = false;
            for i in 1..=n {
                for r in store.load(i)?.reports {
                    if r["id"] == a[0] || r["subject"] == a[0] {
                        seen = true;
                        println!(
                            "{i:4}  {}  {}  {}  {}  {}",
                            &r["published"], &r["id"], &r["claim"], &r["source"], &r["title"]
                        )
                    }
                }
            }
            if !seen {
                return Err("no matching report or subject".into());
            }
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
        "assess" | "brief" => view::report(s, cmd, a, json)?,
        "explain" if a.len() == 1 => view::report(s, cmd, a, json)?,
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
    let entry = match a[0].as_str() {
        "new" if a.len() == 2 => {
            return create(p, format!("{}  opened {name}\n", now()).as_bytes())
        }
        "show" if a.len() == 2 => {
            print!("{}", read(p)?);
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
    writeln!(
        OpenOptions::new().append(true).open(p)?,
        "{}  snapshot {}  {}  {}",
        now(),
        s.n,
        a[0],
        entry
    )?;
    Ok(())
}
