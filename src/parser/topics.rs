//! Topic declarations: the checks the engine makes again after the CLI, and the names a topic
//! goes by.
//!
//! What passes these is compiled into SQL: a name becomes a table and function names, a literal
//! becomes a string in a validator, and a rule becomes the body of `topics.allowed`. So a slip is
//! refused here, at parse time, with a message about the topic, rather than failing inside
//! Postgres with one about a column.

use super::ast::{AccessRule, SchemaAst, TopicAst, TopicEventType, TopicFieldAst};
use anyhow::{bail, Result};
use std::collections::BTreeSet;

/// `create_topic` allows 47 characters in the queue table's name, and the table ends in `_q`.
const MAX_SNAKE_CHARS: usize = 45;
const MAX_BANDS: u32 = 1024;
/// A validator is one SQL expression nested once per level, so depth is bounded.
/// The schema every topic function lives in.
pub const SCHEMA: &str = "topics";

pub const MAX_DEPTH: usize = 5;
const MAX_GROUPS: usize = 64;
const MAX_GROUP_CHARS: usize = 100;
const RETENTION_UNITS: [&str; 5] = ["second", "minute", "hour", "day", "week"];

/// The name a topic is called in SQL and in every `topics.*` call: `order-events` is
/// `order_events`.
pub fn snake_name(name: &str) -> String {
    name.replace('-', "_")
}

/// The name a topic has on the client: `order-events` is `orderEvents`.
pub fn camel_name(name: &str) -> String {
    let mut out = String::new();
    for (i, part) in name.split(['-', '_']).filter(|p| !p.is_empty()).enumerate() {
        if i == 0 {
            out.push_str(part);
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

/// Refuses a schema's topic declarations that cannot be compiled safely.
pub fn validate(ast: &SchemaAst) -> Result<()> {
    let mut snakes = BTreeSet::new();
    let mut camels = BTreeSet::new();
    for topic in &ast.topics {
        validate_name(topic)?;
        if !snakes.insert(snake_name(&topic.name)) || !camels.insert(camel_name(&topic.name)) {
            bail!(
                "Topic '{}' is declared twice, or collides with another topic once `-` and `_` \
                 are treated alike",
                topic.name
            );
        }
        validate_event(topic)?;
        validate_settings(topic)?;
        validate_access(topic)?;
    }
    Ok(())
}

fn validate_name(topic: &TopicAst) -> Result<()> {
    let name = topic.name.as_str();
    let plain = name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !name.ends_with(['-', '_'])
        && !name.contains("--")
        && !name.contains("__")
        && !name.contains("-_")
        && !name.contains("_-");
    if !plain {
        bail!(
            "Topic '{name}': a topic name is lowercase letters and digits, joined by single `-` \
             or `_`, starting with a letter (`order-events`)"
        );
    }
    if snake_name(name).len() > MAX_SNAKE_CHARS {
        bail!("Topic '{name}': the name is longer than {MAX_SNAKE_CHARS} characters");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------------------------

fn validate_event(topic: &TopicAst) -> Result<()> {
    if topic.event.is_empty() {
        bail!("Topic '{}': the event declares no fields", topic.name);
    }
    validate_fields(&topic.name, &topic.event, 1)?;
    if let Some(key) = &topic.key {
        validate_key(topic, key)?;
    }
    Ok(())
}

fn validate_key(topic: &TopicAst, key: &str) -> Result<()> {
    let Some(field) = topic.event.iter().find(|f| f.name == key) else {
        bail!(
            "Topic '{}': the key \"{key}\" is not a top-level field of the event",
            topic.name
        );
    };
    if !matches!(field.kind, TopicEventType::String | TopicEventType::Uuid) {
        bail!(
            "Topic '{}': the key \"{key}\" must be a string or UUID field, because its value \
             picks the band",
            topic.name
        );
    }
    Ok(())
}

fn validate_fields(topic: &str, fields: &[TopicFieldAst], depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("Topic '{topic}': the event nests deeper than {MAX_DEPTH} levels");
    }
    let mut seen = BTreeSet::new();
    for field in fields {
        if !field_name_is_plain(&field.name) {
            bail!(
                "Topic '{topic}': \"{}\" is not a field name (letters, digits and `_`, not \
                 starting with a digit)",
                field.name
            );
        }
        if !seen.insert(field.name.as_str()) {
            bail!(
                "Topic '{topic}': the event field '{}' is declared twice",
                field.name
            );
        }
        validate_type(topic, &field.name, &field.kind, depth)?;
    }
    Ok(())
}

fn validate_type(topic: &str, field: &str, kind: &TopicEventType, depth: usize) -> Result<()> {
    match kind {
        TopicEventType::Literals { values } => validate_literals(topic, field, values),
        TopicEventType::Object { fields } => {
            if fields.is_empty() {
                bail!("Topic '{topic}': the event field '{field}' is an object with no fields");
            }
            validate_fields(topic, fields, depth + 1)
        }
        TopicEventType::Array { items } => {
            if depth + 1 > MAX_DEPTH {
                bail!("Topic '{topic}': the event nests deeper than {MAX_DEPTH} levels");
            }
            validate_type(topic, field, items, depth + 1)
        }
        _ => Ok(()),
    }
}

fn validate_literals(topic: &str, field: &str, values: &[String]) -> Result<()> {
    if values.is_empty() {
        bail!("Topic '{topic}': the event field '{field}' is a union with no values");
    }
    let distinct: BTreeSet<&String> = values.iter().collect();
    if distinct.len() != values.len() {
        bail!("Topic '{topic}': the union of the event field '{field}' repeats a value");
    }
    if values.iter().any(|v| v.chars().any(char::is_control)) {
        bail!("Topic '{topic}': a value in the union of the event field '{field}' holds a control character");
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
// Settings
// ---------------------------------------------------------------------------------------------

fn validate_settings(topic: &TopicAst) -> Result<()> {
    if topic.bands == 0 || topic.bands > MAX_BANDS {
        bail!(
            "Topic '{}': bands must be from 1 to {MAX_BANDS}, not {}",
            topic.name,
            topic.bands
        );
    }
    if parse_retention(&topic.retention).is_none() {
        bail!(
            "Topic '{}': retention \"{}\" is not a count and a unit, such as \"7 days\" (units: \
             {})",
            topic.name,
            topic.retention,
            RETENTION_UNITS.join(", ")
        );
    }
    Ok(())
}

/// A retention as the canonical interval text Postgres takes (`30 days`, `1 week`), or `None` when
/// it is not a positive count and one of [`RETENTION_UNITS`].
pub fn parse_retention(text: &str) -> Option<String> {
    let (count, unit) = split_retention(text)?;
    let plural = if count == 1 { "" } else { "s" };
    Some(format!("{count} {unit}{plural}"))
}

/// The retention in seconds, which is how the database's interval is compared with it.
pub fn retention_seconds(text: &str) -> Option<i64> {
    let (count, unit) = split_retention(text)?;
    let per_unit: i64 = match unit {
        "second" => 1,
        "minute" => 60,
        "hour" => 3_600,
        "day" => 86_400,
        _ => 604_800,
    };
    Some(i64::from(count) * per_unit)
}

fn split_retention(text: &str) -> Option<(u32, &str)> {
    let (count, unit) = text.trim().split_once(' ')?;
    let unit = unit.trim();
    let unit = unit.strip_suffix('s').unwrap_or(unit);
    let count: u32 = count.parse().ok().filter(|n| *n > 0)?;
    RETENTION_UNITS.contains(&unit).then_some((count, unit))
}

// ---------------------------------------------------------------------------------------------
// Access
// ---------------------------------------------------------------------------------------------

fn validate_access(topic: &TopicAst) -> Result<()> {
    for (op, rule) in [
        ("publish", &topic.access.publish),
        ("subscribe", &topic.access.subscribe),
    ] {
        if let Some(rule) = rule {
            validate_rule(&topic.name, &format!("the {op} rule"), rule)?;
        }
    }
    if topic.groups.len() > MAX_GROUPS {
        bail!("Topic '{}': more than {MAX_GROUPS} groups", topic.name);
    }
    for (group, rule) in &topic.groups {
        if !group_name_is_plain(group) {
            bail!(
                "Topic '{}': \"{group}\" is not a group name (letters, digits and `_ - .`, up to \
                 {MAX_GROUP_CHARS} characters)",
                topic.name
            );
        }
        validate_rule(&topic.name, &format!("the rule of group '{group}'"), rule)?;
    }
    Ok(())
}

fn group_name_is_plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_GROUP_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
}

/// Refuses what a topic rule cannot mean. A topic has no row, and the check runs inside a
/// `SECURITY DEFINER` function, where a subquery on a table would skip row security, so only the
/// rules that read the caller's token are accepted: `Public`, `Private`, `LoggedIn`, `Role` and
/// `Any`, `All` and `Not` over those.
fn validate_rule(topic: &str, what: &str, rule: &AccessRule) -> Result<()> {
    match rule {
        AccessRule::Public
        | AccessRule::Private
        | AccessRule::Authenticated
        | AccessRule::Role { .. } => Ok(()),
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().try_for_each(|r| validate_rule(topic, what, r))
        }
        AccessRule::Not { rule } => validate_rule(topic, what, rule),
        other => bail!(
            "Topic '{topic}': {what} uses {}, which needs a row or a table to read. A topic has \
             no row, so only Public, Private, LoggedIn, Role and Any, All or Not over those are \
             allowed",
            rule_name(other)
        ),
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
        _ => "a rule a topic does not take",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn topic(value: serde_json::Value) -> TopicAst {
        serde_json::from_value(value).expect("a topic")
    }

    fn base() -> serde_json::Value {
        json!({
            "name": "order-events",
            "event": [
                { "name": "orderId", "type": { "kind": "uuid" } },
                { "name": "status", "type": { "kind": "literals", "values": ["placed", "paid"] } },
                { "name": "note", "type": { "kind": "string" }, "optional": true }
            ],
            "key": "orderId"
        })
    }

    fn check(value: serde_json::Value) -> Result<()> {
        let mut ast =
            crate::parser::v2::deserialize_schema(&json!({ "astVersion": 2, "models": [] }))?;
        ast.topics = vec![topic(value)];
        validate(&ast)
    }

    fn with(mut value: serde_json::Value, key: &str, to: serde_json::Value) -> serde_json::Value {
        value[key] = to;
        value
    }

    fn refusal(value: serde_json::Value) -> String {
        check(value).expect_err("refused").to_string()
    }

    #[test]
    fn names_are_snake_and_camel() {
        assert_eq!(snake_name("order-events"), "order_events");
        assert_eq!(camel_name("order-events"), "orderEvents");
        assert_eq!(camel_name("audit_log_v2"), "auditLogV2");
        assert_eq!(camel_name("orders"), "orders");
    }

    #[test]
    fn a_plain_topic_with_defaults_is_accepted() {
        check(base()).expect("accepted");
        let parsed = topic(base());
        assert_eq!(parsed.bands, 4);
        assert_eq!(parsed.retention, "7 days");
        assert_eq!(parsed.durability.as_str(), "durable");
    }

    #[test]
    fn a_bad_name_is_refused() {
        for name in [
            "Order",
            "order events",
            "1order",
            "order--x",
            "order-",
            "o'rder",
            "",
        ] {
            let message = refusal(with(base(), "name", json!(name)));
            assert!(message.contains("topic name"), "{name}: {message}");
        }
        let long = "a".repeat(46);
        assert!(refusal(with(base(), "name", json!(long))).contains("longer than 45"));
    }

    #[test]
    fn bands_outside_one_to_1024_are_refused() {
        for bands in [0, 1025] {
            assert!(refusal(with(base(), "bands", json!(bands))).contains("bands must be"));
        }
        check(with(base(), "bands", json!(1024))).expect("1024 is the ceiling");
    }

    #[test]
    fn retention_needs_a_count_and_a_unit() {
        assert_eq!(parse_retention("30 days").as_deref(), Some("30 days"));
        assert_eq!(parse_retention("1 week").as_deref(), Some("1 week"));
        assert_eq!(retention_seconds("2 days"), Some(172_800));
        for bad in ["soon", "0 days", "7", "7 years", "-1 days", "7 days; DROP"] {
            assert!(
                refusal(with(base(), "retention", json!(bad))).contains("retention"),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_key_must_be_a_top_level_string_or_uuid_field() {
        assert!(refusal(with(base(), "key", json!("nope"))).contains("not a top-level field"));
        let message = refusal(with(base(), "key", json!("status")));
        assert!(message.contains("string or UUID"), "{message}");
    }

    #[test]
    fn event_fields_must_be_plain_unique_and_non_empty() {
        let empty = with(base(), "event", json!([]));
        assert!(refusal(empty).contains("declares no fields"));
        let dup = with(
            base(),
            "event",
            json!([
                { "name": "a", "type": { "kind": "string" } },
                { "name": "a", "type": { "kind": "number" } }
            ]),
        );
        assert!(refusal(dup).contains("declared twice"));
        let odd = with(
            base(),
            "event",
            json!([{ "name": "a-b", "type": { "kind": "string" } }]),
        );
        assert!(refusal(odd).contains("not a field name"));
    }

    #[test]
    fn a_union_needs_distinct_values() {
        let event = |values: serde_json::Value| {
            with(
                base(),
                "event",
                json!([{ "name": "s", "type": { "kind": "literals", "values": values } }]),
            )
        };
        assert!(refusal(event(json!([]))).contains("no values"));
        assert!(refusal(event(json!(["a", "a"]))).contains("repeats"));
    }

    #[test]
    fn row_bound_rules_are_refused_with_a_clear_message() {
        let access = json!({ "publish": { "type": "owner", "field": "userId" } });
        let message = refusal(with(base(), "access", access));
        assert!(
            message.contains("`Owner`") && message.contains("no row"),
            "{message}"
        );
        let nested = json!({ "subscribe": { "type": "any", "rules": [
            { "type": "role", "roles": ["worker"] },
            { "type": "memberOf", "column": "org" } ] } });
        assert!(refusal(with(base(), "access", nested)).contains("`MemberOf`"));
        let group =
            json!({ "g": { "type": "exists", "source": { "kind": "literal", "values": ["a"] } } });
        assert!(refusal(with(base(), "groups", group)).contains("group 'g'"));
    }

    #[test]
    fn the_token_rules_and_their_combinations_are_accepted() {
        let access = json!({
            "publish": { "type": "any", "rules": [{ "type": "private" }, { "type": "role", "roles": ["api"] }] },
            "subscribe": { "type": "not", "rule": { "type": "authenticated" } }
        });
        check(with(base(), "access", access)).expect("accepted");
    }

    #[test]
    fn a_group_name_is_plain() {
        let groups = json!({ "bad name": { "type": "public" } });
        assert!(refusal(with(base(), "groups", groups)).contains("not a group name"));
    }

    #[test]
    fn two_topics_with_one_snake_name_are_refused() {
        let mut ast =
            crate::parser::v2::deserialize_schema(&json!({ "astVersion": 2, "models": [] }))
                .unwrap();
        ast.topics = vec![
            topic(base()),
            topic(with(base(), "name", json!("order_events"))),
        ];
        let message = validate(&ast).expect_err("refused").to_string();
        assert!(
            message.contains("collides") || message.contains("twice"),
            "{message}"
        );
    }

    #[test]
    fn nesting_past_the_ceiling_is_refused() {
        let mut kind = json!({ "kind": "string" });
        for _ in 0..9 {
            kind = json!({ "kind": "array", "items": kind });
        }
        let event = json!([{ "name": "deep", "type": kind }]);
        assert!(refusal(with(base(), "event", event)).contains("deeper"));
    }
}
