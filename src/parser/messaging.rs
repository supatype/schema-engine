//! What topic and queue declarations share: the names they go by, the shape of what they carry,
//! the durations they take and the rules they may use.
//!
//! What passes these is compiled into SQL: a name becomes a table and function names, a literal
//! becomes a string in a validator, and a rule becomes the body of an `allowed` function. So a
//! slip is refused here, at parse time, with a message about the declaration, rather than failing
//! inside Postgres with one about a column.

use super::ast::{AccessRule, TopicEventType, TopicFieldAst};
use anyhow::{bail, Result};
use std::collections::BTreeSet;

/// `create_topic` allows 47 characters in the queue table's name, and the table ends in `_q`.
const MAX_SNAKE_CHARS: usize = 45;
/// The most bands a topic, and partitions a queue, can have.
pub const MAX_BANDS: u32 = 1024;
/// A validator is one SQL expression nested once per level, so depth is bounded.
pub const MAX_DEPTH: usize = 5;
pub const DURATION_UNITS: [&str; 5] = ["second", "minute", "hour", "day", "week"];

/// The words a refusal uses for one kind of declaration.
#[derive(Clone, Copy)]
pub struct Kind {
    /// `Topic` or `Queue`.
    pub title: &'static str,
    /// What the declaration carries: an `event` or a `message`.
    pub carries: &'static str,
}

/// One declaration, as a refusal names it.
#[derive(Clone, Copy)]
pub struct Declared<'a> {
    pub kind: Kind,
    pub name: &'a str,
}

impl std::fmt::Display for Declared<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} '{}'", self.kind.title, self.name)
    }
}

/// The name a declaration is called in SQL and in every call: `order-events` is `order_events`.
pub fn snake_name(name: &str) -> String {
    name.replace('-', "_")
}

/// The name a declaration has on the client: `order-events` is `orderEvents`.
///
/// The client gets the snake name back from it by lowercasing each capital behind an underscore. A
/// part that starts with a digit has no capital to show where it began, so it keeps its
/// underscore: `batch-2` is `batch_2`.
pub fn camel_name(name: &str) -> String {
    let mut out = String::new();
    for part in name.split(['-', '_']).filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        match chars.next() {
            Some(first) if out.is_empty() => out.push(first),
            Some(first) if first.is_ascii_digit() => out.extend(['_', first]),
            Some(first) => out.extend(first.to_uppercase()),
            None => continue,
        }
        out.push_str(chars.as_str());
    }
    out
}

/// Refuses two declarations of one kind that answer to one name, in SQL or on the client.
pub fn validate_distinct<'a>(kind: Kind, names: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut snakes = BTreeSet::new();
    let mut camels = BTreeSet::new();
    for name in names {
        if !snakes.insert(snake_name(name)) || !camels.insert(camel_name(name)) {
            let lower = kind.title.to_lowercase();
            bail!(
                "{} is declared twice, or collides with another {lower} once `-` and `_` are \
                 treated alike",
                Declared { kind, name }
            );
        }
    }
    Ok(())
}

pub fn validate_name(declared: Declared) -> Result<()> {
    let name = declared.name;
    let plain = name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !name.ends_with(['-', '_'])
        && !["--", "__", "-_", "_-"]
            .iter()
            .any(|pair| name.contains(pair));
    if !plain {
        let lower = declared.kind.title.to_lowercase();
        bail!(
            "{declared}: a {lower} name is lowercase letters and digits, joined by single `-` or \
             `_`, starting with a letter (`order-events`)"
        );
    }
    if snake_name(name).len() > MAX_SNAKE_CHARS {
        bail!("{declared}: the name is longer than {MAX_SNAKE_CHARS} characters");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The shape
// ---------------------------------------------------------------------------------------------

/// The fields of an event or a message: at least one, each plainly named, and no deeper than
/// [`MAX_DEPTH`].
pub fn validate_shape(declared: Declared, fields: &[TopicFieldAst]) -> Result<()> {
    if fields.is_empty() {
        bail!(
            "{declared}: the {} declares no fields",
            declared.kind.carries
        );
    }
    validate_fields(declared, fields, 1)
}

fn validate_fields(declared: Declared, fields: &[TopicFieldAst], depth: usize) -> Result<()> {
    validate_depth(declared, depth)?;
    let mut seen = BTreeSet::new();
    for field in fields {
        if !field_name_is_plain(&field.name) {
            bail!(
                "{declared}: \"{}\" is not a field name (letters, digits and `_`, not starting \
                 with a digit)",
                field.name
            );
        }
        if !seen.insert(field.name.as_str()) {
            bail!(
                "{declared}: the {} field '{}' is declared twice",
                declared.kind.carries,
                field.name
            );
        }
        validate_type(declared, &field.name, &field.kind, depth)?;
    }
    Ok(())
}

fn validate_depth(declared: Declared, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!(
            "{declared}: the {} nests deeper than {MAX_DEPTH} levels",
            declared.kind.carries
        );
    }
    Ok(())
}

fn validate_type(
    declared: Declared,
    field: &str,
    kind: &TopicEventType,
    depth: usize,
) -> Result<()> {
    let carries = declared.kind.carries;
    match kind {
        TopicEventType::Literals { values } => validate_literals(declared, field, values),
        TopicEventType::Object { fields } => {
            if fields.is_empty() {
                bail!("{declared}: the {carries} field '{field}' is an object with no fields");
            }
            validate_fields(declared, fields, depth + 1)
        }
        TopicEventType::Array { items } => {
            validate_depth(declared, depth + 1)?;
            validate_type(declared, field, items, depth + 1)
        }
        _ => Ok(()),
    }
}

fn validate_literals(declared: Declared, field: &str, values: &[String]) -> Result<()> {
    let at = format!(
        "{declared}: the union of the {} field '{field}'",
        declared.kind.carries
    );
    if values.is_empty() {
        bail!(
            "{declared}: the {} field '{field}' is a union with no values",
            declared.kind.carries
        );
    }
    let distinct: BTreeSet<&String> = values.iter().collect();
    if distinct.len() != values.len() {
        bail!("{at} repeats a value");
    }
    if values.iter().any(|v| v.chars().any(char::is_control)) {
        bail!("{at} holds a value with a control character");
    }
    Ok(())
}

fn field_name_is_plain(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// ---------------------------------------------------------------------------------------------
// Durations
// ---------------------------------------------------------------------------------------------

/// A duration as the canonical interval text Postgres takes (`30 days`, `1 week`), or `None` when
/// it is not a positive count and one of [`DURATION_UNITS`].
pub fn parse_duration(text: &str) -> Option<String> {
    let (count, unit) = split_duration(text).filter(|(count, _)| *count > 0)?;
    let plural = if count == 1 { "" } else { "s" };
    Some(format!("{count} {unit}{plural}"))
}

/// The duration in seconds, which is how the database's interval is compared with it.
pub fn duration_seconds(text: &str) -> Option<i64> {
    let (count, unit) = split_duration(text).filter(|(count, _)| *count > 0)?;
    let per_unit: i64 = match unit {
        "second" => 1,
        "minute" => 60,
        "hour" => 3_600,
        "day" => 86_400,
        _ => 604_800,
    };
    Some(i64::from(count) * per_unit)
}

/// The count and unit of a duration, a count of zero included.
pub fn split_duration(text: &str) -> Option<(u32, &str)> {
    let (count, unit) = text.trim().split_once(' ')?;
    let unit = unit.trim();
    let unit = unit.strip_suffix('s').unwrap_or(unit);
    let count: u32 = count.parse().ok()?;
    DURATION_UNITS.contains(&unit).then_some((count, unit))
}

/// The refusal for a setting that should be a duration and is not.
pub fn not_a_duration(declared: Declared, setting: &str, text: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{declared}: {setting} \"{text}\" is not a count and a unit, such as \"7 days\" (units: {})",
        DURATION_UNITS.join(", ")
    )
}

// ---------------------------------------------------------------------------------------------
// Access
// ---------------------------------------------------------------------------------------------

/// Refuses what a topic or queue rule cannot mean. Neither has a row, and the check runs inside a
/// `SECURITY DEFINER` function, where a subquery on a table would skip row security, so only the
/// rules that read the caller's token are accepted: `Public`, `Private`, `LoggedIn`, `Role` and
/// `Any`, `All` and `Not` over those.
pub fn validate_rule(declared: Declared, what: &str, rule: &AccessRule) -> Result<()> {
    match rule {
        AccessRule::Public
        | AccessRule::Private
        | AccessRule::Authenticated
        | AccessRule::Role { .. } => Ok(()),
        AccessRule::Any { rules } | AccessRule::All { rules } => rules
            .iter()
            .try_for_each(|r| validate_rule(declared, what, r)),
        AccessRule::Not { rule } => validate_rule(declared, what, rule),
        other => {
            let lower = declared.kind.title.to_lowercase();
            bail!(
                "{declared}: {what} uses {}, which needs a row or a table to read. A {lower} has \
                 no row, so only Public, Private, LoggedIn, Role and Any, All or Not over those \
                 are allowed",
                rule_name(other)
            )
        }
    }
}

fn rule_name(rule: &AccessRule) -> &'static str {
    match rule {
        AccessRule::Owner { .. } => "`Owner`",
        AccessRule::Matches { .. } => "`Matches`",
        AccessRule::Compare { .. } | AccessRule::NullCheck { .. } => "a comparison",
        AccessRule::In { .. } => "`In`",
        AccessRule::Exists { .. } => "`Exists`",
        AccessRule::MemberOf { .. } => "`MemberOf`",
        AccessRule::Event { .. } | AccessRule::Payload { .. } => "a broadcast node",
        _ => "a rule a topic or queue does not take",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIND: Kind = Kind {
        title: "Queue",
        carries: "message",
    };

    fn accepted(name: &str) -> bool {
        validate_name(Declared { kind: KIND, name }).is_ok()
    }

    /// How `@supatype/client` gets the name it calls with back from the property: each capital is
    /// lowercased behind an underscore.
    fn client_snake(camel: &str) -> String {
        camel
            .chars()
            .flat_map(|c| {
                let underscore = c.is_ascii_uppercase().then_some('_');
                underscore.into_iter().chain([c.to_ascii_lowercase()])
            })
            .collect()
    }

    /// Every string of up to `length` characters over a few of each sort a name is made of.
    fn candidates(length: usize) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut last = all.clone();
        for _ in 0..length {
            last = last
                .iter()
                .flat_map(|s| "ab12-_".chars().map(move |c| format!("{s}{c}")))
                .collect();
            all.extend(last.iter().cloned());
        }
        all
    }

    #[test]
    fn the_client_gets_the_snake_name_back_from_every_accepted_name() {
        let names: Vec<String> = candidates(6).into_iter().filter(|n| accepted(n)).collect();
        assert!(names.len() > 1000, "{}", names.len());
        for name in names {
            assert_eq!(
                client_snake(&camel_name(&name)),
                snake_name(&name),
                "{name} is called {}",
                camel_name(&name)
            );
        }
    }

    #[test]
    fn a_part_that_starts_with_a_digit_keeps_its_underscore() {
        assert_eq!(camel_name("batch-2"), "batch_2");
        assert_eq!(camel_name("batch_2"), "batch_2");
        assert_eq!(camel_name("batch-2-retry"), "batch_2Retry");
        validate_distinct(KIND, ["batch-1", "batch1"].into_iter()).expect("two names");
        assert!(validate_distinct(KIND, ["batch-1", "batch_1"].into_iter()).is_err());
    }

    #[test]
    fn a_doubled_leading_or_trailing_separator_is_refused() {
        for name in ["a--b", "a__b", "a-_b", "a_-b", "-a", "_a", "a-", "a_"] {
            assert!(!accepted(name), "{name}");
        }
    }
}
