use crate::{
    cli::ask,
    data::clean,
    engine::{assess, Finding},
    store::Snapshot,
    view, Result,
};
use std::io::{self, IsTerminal};

const PAGE: usize = 10;

fn column(value: &str, width: usize) -> String {
    let mut chars = value.chars();
    let mut out: String = chars.by_ref().take(width).collect();
    if chars.next().is_some() {
        out.pop();
        out.push('…')
    }
    format!("{out:width$}")
}

fn matches(f: &Finding, term: &str) -> bool {
    let a = f.asset;
    term.is_empty()
        || [
            f.status,
            f.subject,
            &a["id"],
            &a["site"],
            &a["product"],
            &a["owner"],
            &a["process"],
            &a["vendor"],
        ]
        .iter()
        .any(|s| s.to_lowercase().contains(term))
}

pub fn browse(snapshot: &Snapshot) -> Result<()> {
    if snapshot.assets.is_empty() || snapshot.reports.is_empty() {
        return Err("load an inventory and reports first".into());
    }
    let all = assess(&snapshot.assets, &snapshot.reports)?;
    let missing = view::unmatched(&snapshot.assets, &snapshot.reports).len();
    let tty = io::stdout().is_terminal() && std::env::var("TERM").is_ok_and(|s| s != "dumb");
    let mut search = String::new();
    let mut page = 0usize;
    let mut message = String::new();
    loop {
        let hits: Vec<_> = all.iter().filter(|f| matches(f, &search)).collect();
        let pages = hits.len().div_ceil(PAGE).max(1);
        if tty {
            print!("\x1b[2J\x1b[H")
        }
        println!(
            "\n  IronTrace    /    Review queue                     Snapshot {}\n",
            snapshot.n
        );
        println!(
            "  {} of {} findings    Page {} of {}    Search: {}\n",
            hits.len(),
            all.len(),
            page + 1,
            pages,
            if search.is_empty() { "all" } else { &search }
        );
        view::show_limits(snapshot, missing);
        println!("      STATUS     ASSET         ISSUE               PRODUCT           SITE");
        let visible = &hits[page * PAGE..hits.len().min((page + 1) * PAGE)];
        for (i, f) in visible.iter().enumerate() {
            let a = f.asset;
            println!(
                "  {:>2}  {:10} {} {} {} {}",
                i + 1,
                f.status,
                column(&a["id"], 13),
                column(f.subject, 19),
                column(&a["product"], 17),
                column(&a["site"], 12)
            )
        }
        if visible.is_empty() {
            println!("  No findings in this view. Check coverage before drawing conclusions.")
        }
        println!("\n  n Next    p Previous    /text Filter    / Reset    q Back\n  {message}");
        message.clear();
        let Some(input) = ask("Select a row")? else {
            break;
        };
        match input.as_str() {
            "q" | "quit" => break,
            "n" if page + 1 < pages => page += 1,
            "p" if page > 0 => page -= 1,
            s if s.starts_with('/') && clean(s) => {
                search = s[1..].trim().to_lowercase();
                page = 0
            }
            s => {
                if let Some(f) = s
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| i.checked_sub(1))
                    .and_then(|i| visible.get(i))
                {
                    if tty {
                        print!("\x1b[2J\x1b[H")
                    }
                    let a = f.asset;
                    println!(
                        "\n  {}    {}    {}\n  {} {}    Firmware {}\n  {}    {}    {}",
                        f.status,
                        &a["id"],
                        f.subject,
                        &a["vendor"],
                        &a["product"],
                        view::known(&a["version"]),
                        &a["site"],
                        &a["process"],
                        &a["owner"]
                    );
                    view::details(f);
                    if ask("Return to queue")?.is_none() {
                        break;
                    }
                } else {
                    message = "Choose a visible row, page command or search.".into()
                }
            }
        }
    }
    Ok(())
}
