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

pub fn compare(installed: &str, rule: &str) -> Scope {
    use Scope::*;
    if installed.is_empty() || rule.is_empty() {
        return Unknown;
    }
    if !rule.starts_with(['<', '>', '=']) {
        if rule == installed {
            return Applies;
        }
        if rule.contains(['*', ' ', '<', '>', ',', '|'])
            || rule.contains("..")
            || rule.contains(".x")
        {
            return Unknown;
        }
        return match (number(installed), number(rule)) {
            (Some(a), Some(b)) if a != b => Outside,
            _ => Unknown,
        };
    }
    let Some(actual) = number(installed) else {
        return Unknown;
    };
    let mut matches = true;
    for bound in rule.split(',') {
        let bound = bound.trim();
        let Some(op) = ["<=", ">=", "<", ">", "="]
            .into_iter()
            .find(|op| bound.starts_with(op))
        else {
            return Unknown;
        };
        let Some(target) = number(bound[op.len()..].trim()) else {
            return Unknown;
        };
        let cmp = actual.cmp(&target);
        matches &= match op {
            "<" => cmp == Ordering::Less,
            ">" => cmp == Ordering::Greater,
            "<=" => cmp != Ordering::Greater,
            ">=" => cmp != Ordering::Less,
            _ => cmp == Ordering::Equal,
        };
    }
    if matches {
        Applies
    } else {
        Outside
    }
}

#[cfg(test)]
mod tests {
    use super::{compare, Scope::*};
    #[test]
    fn numeric_order() {
        for (installed, rule, expected) in [
            ("2.9", "<2.10", Applies),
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
