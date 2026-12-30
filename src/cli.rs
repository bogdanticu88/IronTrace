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
        "inventory FILE.csv",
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
        "System",
        "doctor",
        "Check stored files and pinned signatures",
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
  JSON         append --json to assess, assets, query or replay
  Collection   irontrace-collect OUTPUT.csv    (separate network tool)"
    );
    match topic{
 Some("inventory"|"assets")=>println!("  CSV fields   id,vendor,product plus optional version,site,process,sector,owner,criticality,exposure"),
 Some("import")=>println!("  CSV fields   id,subject,title,vendor,product,source,published,claim plus optional version,origin,summary\n  Claims       affected / unaffected / review. Use YYYY-MM-DD dates."),
 Some("query"|"assess"|"brief")=>println!("  Filters use AND. Quote spaces. Use =, !=, ~ (contains). Dates also support <, >, <= and >=.\n  Example      irontrace assess sector=Power 'product~relay'"),
 Some("case")=>println!("  Example      irontrace case new review1   →   irontrace case add review1 LAB-01"),
 _=>()
 }
    Ok(())
}

pub fn menu(mut run: impl FnMut(&[String]) -> Result<()>) -> Result<()> {
    loop {
        println!(
            "\n  IronTrace    /    OT intelligence                         {}\n",
            env!("CARGO_PKG_VERSION")
        );
        let mut group = "";
        for (i, (section, usage, _)) in COMMANDS.iter().enumerate() {
            if *section != group {
                if !group.is_empty() {
                    println!()
                }
                print!("  {section:10}");
                group = section;
            }
            let name = usage
                .split_whitespace()
                .take(if *section == "Cases" { 2 } else { 1 })
                .collect::<Vec<_>>()
                .join(" ");
            print!("  {:>2} {name:10}", i + 1);
        }
        println!("\n\n  Start with demo for sample data or init for your own records.");
        let Some(s) = ask("Number or command · q to quit")? else {
            break;
        };
        if s == "q" {
            break;
        }
        let choice = if let Ok(i) = s.parse::<usize>() {
            COMMANDS.get(i.wrapping_sub(1))
        } else {
            COMMANDS
                .iter()
                .find(|c| c.1 == s || c.1.starts_with(&format!("{s} ")))
        };
        let Some(&(_, usage, summary)) = choice else {
            println!("Choose a listed number.");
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
                if value.is_empty() && word == "[FROM]" {
                    break;
                }
                if !value.is_empty() {
                    args.push(value)
                }
            } else {
                args.push(word.to_string())
            }
        }
        if let Err(e) = run(&args) {
            eprintln!("irontrace: {e}")
        }
        if ask("Return to continue · q to quit")?.is_none_or(|v| v == "q") {
            break;
        }
    }
    Ok(())
}
fn ask(label: &str) -> Result<Option<String>> {
    print!("\n  {label}  › ");
    io::stdout().flush()?;
    let mut s = String::new();
    let n = io::stdin().read_line(&mut s)?;
    Ok((n > 0).then(|| s.trim().to_owned()))
}
