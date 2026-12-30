use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Scope {
    Applies,
    Outside,
    Unknown,
}

fn number(s: &str) -> Option<Vec<u32>> {
    let mut parts = Vec::new();
    for field in s.strip_prefix(['V', 'v']).unwrap_or(s).split('.') {
        if parts.len() == 12 || field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(field.parse().ok()?);
    }
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

#[derive(Default)]
struct Range {
    lower: (Vec<u32>, bool),
    upper: Option<(Vec<u32>, bool)>,
}

impl Range {
    fn parse(rule: &str) -> Option<Self> {
        let mut range = Self::default();
        for bound in rule.split(',') {
            let bound = bound.trim();
            let op = ["<=", ">=", "<", ">", "="]
                .into_iter()
                .find(|op| bound.starts_with(op))?;
            let value = number(bound[op.len()..].trim())?;
            if op != "<" && op != "<=" {
                range.lower = range.lower.max((value.clone(), op == ">"));
            }
            if op != ">" && op != ">=" {
                let ceiling = (value, op != "<");
                range.upper = Some(match range.upper {
                    None => ceiling,
                    Some(old) => old.min(ceiling),
                });
            }
        }
        if let Some((max, inclusive)) = &range.upper {
            let (min, exclusive) = &range.lower;
            if min > max || (min == max && (*exclusive || !inclusive)) {
                return None;
            }
        }
        Some(range)
    }

    fn includes(&self, value: &[u32]) -> bool {
        let (min, exclusive) = &self.lower;
        match value.cmp(min) {
            Ordering::Less => return false,
            Ordering::Equal if *exclusive => return false,
            _ => {}
        }
        self.upper.as_ref().is_none_or(|(max, inclusive)| {
            value < max.as_slice() || (*inclusive && value == max.as_slice())
        })
    }
}

pub fn missing(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "" | "unknown"
            | "n/a"
            | "na"
            | "n.a."
            | "?"
            | "-"
            | "none"
            | "null"
            | "not available"
            | "not installed"
            | "unavailable"
            | "unspecified"
            | "tbd"
    )
}

fn ambiguous(value: &str) -> bool {
    value.contains(['*', '?', '<', '>', '=', ',', '|', '[', ']', '~', '^'])
        || value.contains("..")
        || value.split('.').any(|p| p.eq_ignore_ascii_case("x"))
        || value.chars().any(char::is_whitespace)
        || matches!(
            value.to_ascii_lowercase().as_str(),
            "all" | "any" | "latest"
        )
}

pub fn compare(installed: &str, rule: &str) -> Scope {
    use Scope::*;
    if installed.is_empty() || rule.is_empty() {
        return Unknown;
    }
    if rule.starts_with(['<', '>', '=']) {
        return match (number(installed), Range::parse(rule)) {
            (Some(actual), Some(range)) if range.includes(&actual) => Applies,
            (Some(_), Some(_)) => Outside,
            _ => Unknown,
        };
    }
    if rule == installed {
        return if missing(rule) || ambiguous(rule) {
            Unknown
        } else {
            Applies
        };
    }
    match (number(installed), number(rule)) {
        (Some(a), Some(b)) if a != b => Outside,
        _ => Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{compare, Scope::*};
    #[test]
    fn numeric_order() {
        for (installed, rule, expected) in [
            ("2.9", "<2.10", Applies),
            ("2.9", ">4,<=2", Unknown),
            ("2.9", "<0", Unknown),
            ("2.9", ">=2.9,<2.9", Unknown),
            ("2.9", "=2.9,=2.10", Unknown),
            ("2.9", "<=2.9,>2.9", Unknown),
            ("2.9", ">2.9,>=2.9", Outside),
            ("2.9", "<=2.9,<2.9", Outside),
            ("2.9", ">=2.9,<=2.9", Applies),
            ("2.9", "<=2.10,>=2,<=2.9,>1", Applies),
            ("0", ">=0,<=0", Applies),
            ("1.X", "1.X", Unknown),
            ("*", "*", Unknown),
            ("unknown", "unknown", Unknown),
            ("all", "all", Unknown),
            ("1.2..1.4", "1.2..1.4", Unknown),
            ("2.10", "<2.10", Outside),
            ("2.10", "<=2.10", Applies),
            ("V2.0.0", ">=2,<3", Applies),
            ("1.8", ">=2,<3", Outside),
            ("3", ">=2,<3", Outside),
            ("2.5", "2.50", Outside),
            ("1.2", "1.2.0", Unknown),
            ("2.1-hotfix", ">2", Unknown),
            ("2.9", "<=2.10,garbage", Unknown),
            ("", "1.0", Unknown),
            ("AB-12", "AB-12", Applies),
            ("1", "1.x", Unknown),
            ("4", "<99999999999999", Unknown),
        ] {
            assert_eq!(compare(installed, rule), expected, "{installed} {rule}");
        }
    }
    #[test]
    fn boundary_grid() {
        for i in 0..100 {
            for j in 0..100 {
                assert_eq!(
                    compare(&format!("1.{i}"), &format!(">=1.{j}")),
                    if i >= j { Applies } else { Outside }
                );
            }
        }
    }
}
