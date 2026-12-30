use crate::Result;
use std::io::{self, Write};
pub const COMMANDS: &[(&str, &str, &str)] = &[
    ("Start", "demo", "Create a fictional five-sector workspace"),
    (
        "Start",
        "init [PUBLIC.pem]",
        "Start a local workspace or pin a signing key",
    ),
    (
        "Start",
        "status",
        "Show the current snapshot and trust mode",
    ),
    ("Start", "menu", "Browse the keyboard menu"),
    (
        "Data",
        "inventory FILE.csv [SIG]",
        "Replace inventory after validation",
    ),
    (
        "Data",
        "import REPORTS.csv [SIG]",
        "Replace the report set, verifying if pinned",
    ),
    (
        "Data",
        "kev KEV.csv OUTPUT.csv",
        "Convert a CISA KEV export for review",
    ),
    (
        "Data",
        "assets [FILTER ...]",
        "List equipment by site, sector or other fields",
    ),
    (
        "Review",
        "validate EXPECTED.csv",
        "Compare all findings with reviewed outcomes",
    ),
    (
        "Review",
        "assess [FILTER ...]",
        "Prioritise candidate matches",
    ),
    (
        "Review",
        "explain ASSET",
        "Show evidence and missing details",
    ),
    (
        "Review",
        "coverage",
        "List records needing inventory or source review",
    ),
    (
        "Review",
        "brief [FILTER ...]",
        "Prepare an operator handover",
    ),
    (
        "Review",
        "queue",
        "Browse findings, evidence and owner details",
    ),
    (
        "Feeds",
        "csaf OUT.csv FILE.json",
        "Convert CSAF product claims",
    ),
    (
        "Feeds",
        "combine OUT.csv A.csv B.csv",
        "Merge report sets with unique IDs",
    ),
    ("Feeds", "catalog ICS.json OUT.csv", "Index ATT&CK for ICS"),
    (
        "Feeds",
        "lookup INDEX.csv TERM",
        "Find actors, malware or campaigns",
    ),
    (
        "Feeds",
        "prepare INPUT_DIR OUTPUT_DIR",
        "Validate and consolidate a feed delivery",
    ),
    (
        "Research",
        "intel [CATALOG.csv] [FROM]",
        "Summarise changes, process impact and evidence",
    ),
    (
        "Research",
        "intel-html FILE.html [CATALOG.csv] [FROM]",
        "Print an offline intelligence brief",
    ),
    ("Research", "query [FILTER ...]", "Search report fields"),
    (
        "Research",
        "evidence SUBJECT",
        "Group reports by declared origin",
    ),
    (
        "Research",
        "conflicts",
        "Show opposing claims with identical scope",
    ),
    (
        "Research",
        "freshness [DAYS] [DATE]",
        "Review source age against a threshold",
    ),
    ("History", "history", "List snapshots and import events"),
    (
        "History",
        "diff [FROM TO]",
        "Compare IDs and revisions across snapshots",
    ),
    (
        "History",
        "replay NUMBER",
        "Reassess the inventory and reports at a snapshot",
    ),
    (
        "History",
        "timeline ID",
        "Trace changes to a report or subject",
    ),
    (
        "History",
        "changes [FROM TO]",
        "Compare assessment outcomes",
    ),
    (
        "Export",
        "handover FILE.html [FILTER ...]",
        "Write a printable, unencrypted handover",
    ),
    (
        "Export",
        "revision TYPE N IN.csv OUT.csv",
        "Version a reviewed inventory or report set",
    ),
    ("Cases", "case new NAME", "Start an investigation"),
    (
        "Cases",
        "case add NAME REPORT",
        "Link evidence at this snapshot",
    ),
    (
        "Cases",
        "case note NAME TEXT",
        "Record an analyst observation",
    ),
    ("Cases", "case show NAME", "Print the case log"),
    (
        "Integrity",
        "vault CERT.pem [PUBLIC.pem]",
        "Encrypt new workspace data",
    ),
    (
        "Integrity",
        "checkpoint FILE",
        "Write external SHA-256 manifest",
    ),
    (
        "Integrity",
        "verify FILE",
        "Compare workspace to a trusted manifest",
    ),
    (
        "Recovery",
        "restore NEW_DIR CHECKPOINT",
        "Copy and verify a workspace",
    ),
    (
        "Recovery",
        "rekey NEW_DIR CHECKPOINT CERT",
        "Migrate to a new vault key",
    ),
    (
        "System",
        "doctor",
        "Check stored files and pinned signatures",
    ),
    (
        "System",
        "preflight",
        "Check signed, encrypted deployment requirements",
    ),
    ("System", "help [COMMAND]", "Show commands and examples"),
    ("System", "version", "Show the build version"),
];
pub fn help(topic: Option<&str>) -> Result<()> {
    println!(
        "irontrace   /   OT intelligence     {}\n",
        env!("CARGO_PKG_VERSION")
    );
    let mut previous = "";
    for &(group, usage, summary) in COMMANDS {
        if topic.is_some_and(|s| Some(s) != usage.split_whitespace().next()) {
            continue;
        }
        if group != previous {
            println!("  {group}");
            previous = group;
        }
        println!("    {usage:31} {summary}");
    }
    if previous.is_empty() {
        return Err("unknown command. Run 'irontrace help'".into());
    }
    println!(
        "\n  First run    irontrace demo   →   irontrace assess   →   irontrace explain R-11
  Workspace    irontrace --workspace DIR COMMAND    (default .irontrace)
  Filters      site=North  'product~relay'  'published>=2026-01-01'
  JSON         append --json to assess, assets, query, intel or replay
  Collection   irontrace-collect [kev|ics|ssa-NNNNNN] OUTPUT
               irontrace-collect sync NEW_DIR kev ics ssa-104023"
    );
    let hint = match topic {
        Some("inventory" | "assets") => concat!(
            "  Signed      irontrace inventory assets.csv assets.sig (set IRONTRACE_INVENTORY_KEY)\n",
            "  Required    id,vendor,product\n",
            "  Optional    version,site,process,sector,owner,criticality,exposure\n",
            "  Aliases     alias_vendor and alias_product must appear together."
        ),
        Some("import") => concat!(
            "  Required    id,subject,title,vendor,product,source,published,claim\n",
            "  Optional    version,origin,summary,parent,revision\n",
            "  Claims      affected / unaffected / review. Use YYYY-MM-DD dates."
        ),
        Some("query" | "assess" | "brief") => concat!(
            "  Terms use AND. Separate groups with OR. Quote spaces.\n",
            "  Use =, !=, ~ (contains). Dates also support <, >, <= and >=.\n",
            "  Example     irontrace assess sector=Power 'product~relay'"
        ),
        Some("csaf" | "combine") => concat!(
            "  Supply the destination first. Existing files are never replaced.\n",
            "  Example     irontrace combine review.csv regional.csv vendor.csv"
        ),
        Some("vault") => concat!(
            "  Set IRONTRACE_INVENTORY_KEY to the external inventory public key.\n  Set IRONTRACE_KEY to the path of a separate RSA private key.\n",
            "  Provide its matching X.509 certificate and optionally a report verification key."
        ),
        Some("intel" | "intel-html") => "  Example     irontrace intel review/catalog.csv 2 --json. Use - to omit the catalogue. FROM accepts a snapshot, YYYY-MM-DD or yesterday (UTC).",
        Some("revision") => "  Example     irontrace revision reports 2 reports.csv reviewed.csv. TYPE is inventory or reports.",
        Some("handover") => "  Example     irontrace handover shift.html site=North. Use a protected output directory.",
        Some("preflight") => "  Requires vault encryption, signed and versioned inputs, external keys and a pinned checkpoint. See TRUST.md.",
        Some("validate") => "  CSV fields: id,subject,status. Include every asset and finding. Use NONE for no finding.",
        Some("prepare") => "  Use a dedicated folder of KEV or report CSVs, CSAF JSON and optional ics.json.",
        Some("queue") => "  /text filters the list. Enter a row number for evidence, q to return.",
        Some("restore") => "  irontrace --workspace BACKUP restore NEW_DIR TRUSTED.sha256",
        Some("rekey") => "  Set IRONTRACE_KEY for the original vault and IRONTRACE_NEW_KEY for the new certificate.",
        Some("lookup") => "  Example     irontrace lookup index.csv malware",
        Some("freshness") => "  Example     irontrace freshness 90 2026-01-31",
        Some("case") => {
            "  Example     irontrace case new relay   →   irontrace case add relay LAB-01"
        }
        _ => return Ok(()),
    };
    println!("{hint}");
    Ok(())
}

pub fn menu(
    store: &crate::store::Store,
    mut run: impl FnMut(&[String]) -> Result<()>,
) -> Result<()> {
    use std::io::IsTerminal;
    let tty = io::stdout().is_terminal() && std::env::var("TERM").is_ok_and(|s| s != "dumb");
    let (active, reset) = if tty && std::env::var_os("NO_COLOR").is_none() {
        ("\x1b[1;38;5;202m", "\x1b[0m")
    } else {
        ("", "")
    };
    let mut filter = String::new();
    'menu: loop {
        if tty {
            print!("\x1b[2J\x1b[H")
        }
        let version = env!("CARGO_PKG_VERSION");
        if tty {
            println!("  ▀▀█▀▀   IronTrace  {version}");
            println!("  {active}━━╱━━{reset}   Offline intelligence for industrial environments.");
            println!("  ▄▄█▄▄");
        } else {
            println!("\n  IronTrace    OT intelligence                         {version}\n");
        }
        let pin = crate::trust::guard(store, "menu", &[])?;
        if pin.is_some() {
            println!("  Verified checkpoint   /   Read only");
        }
        if store.0.exists() {
            match store.latest().and_then(|n| store.load(n)) {
                Ok(s) => println!(
                    "  {:12}  Snapshot {:<5}  {} assets    {} reports",
                    store.mode()?,
                    s.n,
                    s.assets.len(),
                    s.reports.len()
                ),
                Err(e) => println!(
                    "  Cannot load workspace: {}",
                    crate::data::diagnostic(&e.to_string())
                ),
            }
        } else {
            println!(
                "  No workspace here. Choose demo for sample data or init for your own records."
            )
        }
        drop(pin);
        if !filter.is_empty() {
            println!("  Search: {filter}    / to reset")
        }
        println!();
        let mut group = "";
        let mut col = 0;
        for (i, (section, usage, summary)) in COMMANDS.iter().enumerate() {
            if !filter.is_empty()
                && !format!("{section} {usage} {summary}")
                    .to_lowercase()
                    .contains(&filter)
            {
                continue;
            }
            if *section != group {
                if !group.is_empty() {
                    println!()
                }
                print!("  {section:10}");
                group = section;
                col = 0;
            }
            if col == 4 {
                println!();
                print!("            ");
                col = 0;
            }
            col += 1;
            let name = usage
                .split_whitespace()
                .take(if *section == "Cases" { 2 } else { 1 })
                .collect::<Vec<_>>()
                .join(" ");
            if filter.is_empty() {
                print!("  {active}{:>2}{reset} {name:10}", i + 1);
            } else {
                if col > 1 {
                    print!("\n            ")
                }
                print!("  {active}{:>2}{reset} {name:12} {summary}", i + 1);
            }
        }
        if group.is_empty() {
            println!("  No commands found. Enter / to see all commands.");
        }
        println!("\n\n  / Search commands    help Command guide    q Quit");
        let Some(s) = ask("Number, command or /search")? else {
            break;
        };
        if let Some(term) = s.strip_prefix('/') {
            if crate::data::clean(term) {
                filter = term.trim().to_lowercase()
            }
            continue;
        }
        if s == "q" {
            break;
        }
        if s.is_empty() {
            filter.clear();
            continue;
        }
        let choice = if let Ok(i) = s.parse::<usize>() {
            COMMANDS.get(i.wrapping_sub(1))
        } else {
            COMMANDS
                .iter()
                .find(|c| c.1 == s || c.1.starts_with(&format!("{s} ")))
        };
        let Some(&(_, usage, summary)) = choice else {
            if ask("Unknown command. Return to continue")?.is_none() {
                break;
            }
            continue;
        };
        if usage == "menu" {
            continue;
        }
        println!("\n  {summary}\n  irontrace {usage}");
        if usage.contains("FILTER") {
            println!("  Optional filter, for example vendor=Aster");
        }
        let mut args = vec![];
        let prompts = usage
            .replace("[FROM TO]", "[FROM] [TO]")
            .replace("[FILTER ...]", "[FILTER]");
        for word in prompts.split_whitespace() {
            if word.starts_with('[') || word.starts_with(|c: char| c.is_uppercase()) {
                let Some(value) = ask(word)? else {
                    return Ok(());
                };
                if value.is_empty() && !word.starts_with('[') {
                    continue 'menu;
                }
                if value.is_empty() && matches!(word, "[FROM]" | "[DAYS]") {
                    break;
                }
                if !value.is_empty() {
                    args.push(value)
                }
            } else {
                args.push(word.to_string())
            }
        }
        if tty {
            print!("\x1b[2J\x1b[H");
            println!("\n  {active}IronTrace{reset}    /    {usage}\n")
        }
        if let Err(e) = run(&args) {
            eprintln!("irontrace: {}", crate::data::diagnostic(&e.to_string()))
        } else if usage == "queue" {
            continue;
        }
        if ask("Return to continue · q to quit")?.is_none_or(|v| v == "q") {
            break;
        }
    }
    Ok(())
}
pub fn ask(label: &str) -> Result<Option<String>> {
    print!("\n  {label}  › ");
    io::stdout().flush()?;
    let mut s = String::new();
    let n = io::stdin().read_line(&mut s)?;
    Ok((n > 0).then(|| s.trim().to_owned()))
}
