//! Topic declarations: the checks the engine makes again after the CLI, over what
//! `parser::messaging` shares with queues.

use super::ast::{SchemaAst, TopicAst, TopicEventType};
use super::messaging::{self, Declared, Kind, MAX_BANDS};
use anyhow::{bail, Result};

pub use super::messaging::{
    camel_name, duration_seconds as retention_seconds, parse_duration as parse_retention,
    snake_name, MAX_DEPTH,
};

/// The schema every topic function lives in.
pub const SCHEMA: &str = "topics";

const KIND: Kind = Kind {
    title: "Topic",
    carries: "event",
};
const MAX_GROUPS: usize = 64;
const MAX_GROUP_CHARS: usize = 100;

/// Refuses a schema's topic declarations that cannot be compiled safely.
pub fn validate(ast: &SchemaAst) -> Result<()> {
    messaging::validate_distinct(KIND, ast.topics.iter().map(|t| t.name.as_str()))?;
    for topic in &ast.topics {
        messaging::validate_name(declared(topic))?;
        validate_event(topic)?;
        validate_settings(topic)?;
        validate_access(topic)?;
    }
    Ok(())
}

fn declared(topic: &TopicAst) -> Declared<'_> {
    Declared {
        kind: KIND,
        name: &topic.name,
    }
}

// ---------------------------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------------------------

fn validate_event(topic: &TopicAst) -> Result<()> {
    messaging::validate_shape(declared(topic), &topic.event)?;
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
        return Err(messaging::not_a_duration(
            declared(topic),
            "retention",
            &topic.retention,
        ));
    }
    Ok(())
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
            messaging::validate_rule(declared(topic), &format!("the {op} rule"), rule)?;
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
        messaging::validate_rule(
            declared(topic),
            &format!("the rule of group '{group}'"),
            rule,
        )?;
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
