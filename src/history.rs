use crate::{
    data::{date, Row},
    engine::assess,
    store::{now, Snapshot, Store},
    Result,
};
use std::collections::{BTreeMap, BTreeSet};

pub fn day(s: &str) -> Result<i64> {
    if !date(s) {
        return Err("expected YYYY-MM-DD".into());
    }
    let y: i64 = s[0..4].parse()?;
    let m: usize = s[5..7].parse()?;
    let d: i64 = s[8..].parse()?;
    let past = y - 1;
    let leap = m > 2 && y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    Ok(past * 365 + past / 4 - past / 100
        + past / 400
        + [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334][m - 1]
        + i64::from(leap)
        + d
        - 719163)
}
pub fn freshness(rows: &[Row], args: &[String]) -> Result<()> {
    if rows.is_empty() {
        return Err("import reports first".into());
    }
    let limit = match args.first() {
        Some(s) => s.parse::<u32>()?,
        None => 90,
    };
    let today = match args.get(1) {
        Some(s) => day(s)?,
        None => (now() / 86400) as i64,
    };
    let mut sources = BTreeMap::new();
    for r in rows {
        let age = today - day(&r["published"])?;
        let e = sources
            .entry(&r["source"])
            .or_insert((0, 0, 0, None::<&str>));
        if age < 0 {
            e.2 += 1;
            continue;
        }
        if age > limit.into() {
            e.1 += 1
        } else {
            e.0 += 1
        }
        e.3 = e.3.max(Some(&r["published"]));
    }
    println!("Publication age   /   threshold {limit} days\n\n  Recent   Older  Future   Latest       Source");
    for (source, (fresh, old, future, last)) in sources {
        println!(
            "{fresh:8}{old:8}{future:8}   {:12} {source}",
            last.unwrap_or("none")
        )
    }
    println!(
        "Age refers to report dates. It does not measure feed availability or resolve findings."
    );
    Ok(())
}

fn findings(s: &Snapshot) -> Result<BTreeMap<(&str, &str), &'static str>> {
    if s.assets.is_empty() || s.reports.is_empty() {
        return Err("both snapshots need inventory and reports".into());
    }
    Ok(assess(&s.assets, &s.reports)?
        .into_iter()
        .map(|f| ((&f.asset["id"], f.subject), f.status))
        .collect())
}
pub fn changes(a: &Snapshot, b: &Snapshot) -> Result<()> {
    let before = findings(a)?;
    let after = findings(b)?;
    let mut count = 0;
    for k in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
        let prev = before.get(k).copied().unwrap_or("absent");
        let next = after.get(k).copied().unwrap_or("absent");
        if prev != next {
            count += 1;
            println!("{:16} {:20} {prev:10} →  {next}", k.0, k.1)
        }
    }
    println!(
        "{count} changes between snapshots {} and {}. An absent finding may reflect missing data.",
        a.n, b.n
    );
    Ok(())
}
pub fn timeline(store: &Store, n: usize, id: &str) -> Result<()> {
    let mut previous = BTreeMap::new();
    let mut seen = false;
    for i in 1..=n {
        let current: BTreeMap<_, _> = store
            .load(i)?
            .reports
            .into_iter()
            .filter(|r| &r["id"] == id || &r["subject"] == id)
            .map(|r| (r["id"].to_owned(), r))
            .collect();
        for (key, row) in &current {
            seen = true;
            if previous.get(key) == Some(row) {
                continue;
            }
            let event = if previous.contains_key(key) {
                "revised"
            } else {
                "added"
            };
            println!(
                "{i:4}  {event:8} {}  {key}  {}  {}  {}",
                &row["published"], &row["claim"], &row["source"], &row["title"]
            );
        }
        for key in previous.keys().filter(|k| !current.contains_key(*k)) {
            println!("{i:4}  removed  {key}")
        }
        previous = current;
    }
    if !seen {
        return Err("no matching report or subject".into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    #[test]
    fn calendar() {
        let day = super::day;
        assert_eq!(day("1970-01-01").unwrap(), 0);
        assert_eq!(day("2024-03-01").unwrap() - day("2024-02-28").unwrap(), 2);
        assert!(day("1900-02-29").is_err());
    }
}
