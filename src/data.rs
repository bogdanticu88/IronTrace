use crate::Result;
use std::collections::{BTreeMap, HashSet};
use std::ops::Index;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Row(pub BTreeMap<String, String>);

impl Index<&str> for Row {
    type Output = str;
    fn index(&self, key: &str) -> &str {
        self.0.get(key).map_or("", String::as_str)
    }
}

pub fn clean(s: &str) -> bool {
    !s.chars()
        .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}

pub fn parse(input: &str, required: &[&str]) -> Result<Vec<Row>> {
    let mut chars = input.trim_start_matches('\u{feff}').chars().peekable();
    let (mut quoted, mut closed) = (false, false);
    let mut field = String::new();
    let mut fields = Vec::new();
    let mut header = Vec::<String>::new();
    let mut rows = Vec::new();
    while let Some(c) = chars.next() {
        if field.len() > 32768 || fields.len() > 96 || rows.len() >= 50000 {
            return Err("CSV exceeds field, column or row limit".into());
        }
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"')
                }
                '"' => {
                    quoted = false;
                    closed = true
                }
                '\r' | '\n' | '\t' => field.push(' '),
                _ => field.push(c),
            }
            continue;
        }
        match c {
            ',' | '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if !clean(&field) {
                    return Err("control character in CSV".into());
                }
                fields.push(field.trim().to_owned());
                field.clear();
                closed = false;
                if c == ',' {
                    continue;
                }
                if fields.len() == 1 && fields[0].is_empty() {
                    fields.clear();
                    continue;
                }
                if header.is_empty() {
                    header = std::mem::take(&mut fields);
                    for h in &mut header {
                        *h = h.to_lowercase()
                    }
                    if header.iter().collect::<HashSet<_>>().len() != header.len()
                        || header.iter().any(String::is_empty)
                    {
                        return Err("duplicate or empty column name".into());
                    }
                    for k in required {
                        if !header.iter().any(|h| h == k) {
                            return Err(format!("missing column '{k}'").into());
                        }
                    }
                } else {
                    if fields.len() != header.len() {
                        return Err(format!(
                            "record {} has {} fields, expected {}",
                            rows.len() + 1,
                            fields.len(),
                            header.len()
                        )
                        .into());
                    }
                    let row = Row(header.iter().cloned().zip(fields.drain(..)).collect());
                    for k in required {
                        if row[*k].is_empty() {
                            return Err(format!("record {} needs '{k}'", rows.len() + 1).into());
                        }
                    }
                    rows.push(row);
                }
            }
            '"' if field.is_empty() && !closed => quoted = true,
            _ if closed || c == '"' => {
                return Err(format!("invalid quoting in record {}", rows.len() + 1).into())
            }
            _ => field.push(c),
        }
    }
    if quoted {
        return Err("unclosed quote".into());
    }
    if rows.is_empty() {
        return Err("no data rows".into());
    }
    Ok(rows)
}

pub fn table(input: &str, intel: bool) -> Result<Vec<Row>> {
    let mut text = input.to_owned();
    text.push('\n');
    let required: &[&str] = if intel {
        &[
            "id",
            "subject",
            "vendor",
            "product",
            "title",
            "claim",
            "published",
            "source",
        ]
    } else {
        &["id", "vendor", "product"]
    };
    let mut rows = parse(&text, required)?;
    for r in &mut rows {
        if matches!(
            r["version"].to_ascii_lowercase().as_str(),
            "unknown" | "n/a" | "?" | "-"
        ) {
            r.0.insert("version".into(), String::new());
        }
    }
    let mut ids = HashSet::new();
    for r in &rows {
        if !ids.insert(&r["id"]) {
            return Err(format!("duplicate ID '{}'", &r["id"]).into());
        }
        if intel
            && (!matches!(&r["claim"], "affected" | "unaffected" | "review")
                || !date(&r["published"]))
        {
            return Err(format!("{} needs a valid claim and YYYY-MM-DD date", &r["id"]).into());
        }
    }
    if intel {
        crate::engine::lineage(&rows)?;
    }
    Ok(rows)
}

pub fn date(s: &str) -> bool {
    if s.len() != 10 || !s.is_ascii() || &s[4..5] != "-" || &s[7..8] != "-" {
        return false;
    }
    if !s.replace('-', "").bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let n = |s: &str| s.parse::<u32>().unwrap_or(0);
    let (y, m, d) = (n(&s[..4]), n(&s[5..7]), n(&s[8..]));
    let last = match m {
        2 => 28 + u32::from(y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    y > 0 && d > 0 && d <= last
}

pub fn csv_field(value: &str) -> String {
    format!("\u{22}{}\u{22}", value.replace('"', "\"\""))
}

pub fn kev(text: &str) -> Result<String> {
    let mut out =
        String::from("id,subject,title,vendor,product,source,origin,published,claim,summary\n");
    for r in parse(
        &format!("{text}\n"),
        &[
            "cveid",
            "vendorproject",
            "product",
            "vulnerabilityname",
            "dateadded",
        ],
    )? {
        let id = &r["cveid"];
        let fields = [
            id,
            id,
            &r["vulnerabilityname"],
            &r["vendorproject"],
            &r["product"],
            "CISA KEV",
            "CISA KEV",
            &r["dateadded"],
            "review",
            &r["shortdescription"],
        ];
        out.push_str(&fields.map(csv_field).join(","));
        out.push('\n')
    }
    table(&out, true)?;
    Ok(out)
}
