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

fn unsafe_character(c: char) -> bool {
    c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
}

pub fn clean(s: &str) -> bool {
    !s.chars().any(unsafe_character)
}

pub fn diagnostic(text: &str) -> String {
    let mut result = String::new();
    for c in text.chars() {
        if !unsafe_character(c) {
            result.push(c);
        } else {
            result.extend(c.escape_debug());
        }
    }
    result
}

pub fn parse(input: &str, required: &[&str]) -> Result<Vec<Row>> {
    let terminator = (!input.ends_with(['\r', '\n'])).then_some('\n');
    let mut chars = input
        .trim_start_matches('\u{feff}')
        .chars()
        .chain(terminator)
        .peekable();
    let (mut quoted, mut closed) = (false, false);
    let mut field = String::new();
    let mut fields = Vec::new();
    let mut header = Vec::<String>::new();
    let mut rows = Vec::new();
    while let Some(c) = chars.next() {
        if field.len() > 32768 || fields.len() >= 96 || rows.len() >= 50000 {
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
                        if h.len() > 96 {
                            return Err("column name exceeds 96 bytes".into());
                        }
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
                    if (rows.len() + 1) * header.len() > 600000 {
                        return Err("table exceeds 600,000 cells".into());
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
    let mut rows = parse(input, required)?;
    for r in &mut rows {
        if [
            "id",
            "vendor",
            "product",
            "version",
            "subject",
            "parent",
            "source",
            "origin",
            "alias_vendor",
            "alias_product",
        ]
        .iter()
        .any(|k| r[*k].len() > 512)
        {
            return Err("identity field exceeds 512 bytes".into());
        }
        if !intel {
            if r["alias_vendor"].is_empty() != r["alias_product"].is_empty() {
                return Err(
                    format!("{} needs both alias_vendor and alias_product", &r["id"]).into(),
                );
            }
            for name in ["criticality", "exposure"] {
                if let Some(field) = r.0.get_mut(name) {
                    field.make_ascii_lowercase()
                }
            }
        }
        if !r["version"].is_empty() && crate::firmware::missing(&r["version"]) {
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
        revision(&rows)?;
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
    if s.bytes().filter(u8::is_ascii_digit).count() != 8 {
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
        text,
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

pub fn revision(rows: &[Row]) -> Result<Option<u64>> {
    if rows.is_empty() || !rows[0].0.contains_key("revision") {
        return Ok(None);
    }
    let n = rows[0]["revision"]
        .parse::<u64>()
        .map_err(|_| "revision must be an integer")?;
    if n == 0 || rows.iter().any(|r| r["revision"] != rows[0]["revision"]) {
        return Err("use one positive revision across the full feed".into());
    }
    Ok(Some(n))
}

#[cfg(test)]
mod tests {
    #[test]
    fn seeded_csv_mutations() {
        let mut seed = 0x5ba9_06e7_u32;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as usize
        };
        let alphabet = [
            ',', '\n', '\r', '\t', '"', '\u{202e}', '\u{feff}', 'a', '7', 'β', '漢', '\0', ' ',
        ];
        for _ in 0..5000 {
            let mut input = String::from("id,product,vendor\n");
            for _ in 0..random() % 130 {
                input.push(alphabet[random() % alphabet.len()]);
            }
            if let Ok(rows) = super::table(&input, false) {
                for row in rows {
                    for value in row.0.values() {
                        assert!(super::clean(value));
                    }
                    for key in ["id", "vendor", "product"] {
                        assert!(!row[key].is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn malformed_dates() {
        for value in [
            "2026-04-31",
            "0000-01-01",
            "2026-02-29",
            "2026-06-+1",
            "2026-+1-22",
        ] {
            assert!(!super::date(value));
        }
    }
}
