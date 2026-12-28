//! The `SupatypeTopics` entries of the client augmentation: one per declared topic, which is what
//! types `client.topics.<name>.publish()` and `.consume()` from the declaration.
//!
//! ```ts
//! "orderEvents": { name: "order_events"; event: { orderId: string; ... }; groups: "fulfilment" }
//! ```

use super::relationships::quote_key;
use crate::parser::ast::{SchemaAst, TopicAst, TopicEventType, TopicFieldAst};
use crate::parser::topics::camel_name;
use crate::parser::topics::snake_name;

/// The `interface SupatypeTopics { ... }` block, or nothing when no topic is declared.
pub fn emit(ast: &SchemaAst, out: &mut String) {
    if ast.topics.is_empty() {
        return;
    }
    out.push_str("  interface SupatypeTopics {\n");
    for topic in &ast.topics {
        out.push_str(&entry(topic));
    }
    out.push_str("  }\n");
}

fn entry(topic: &TopicAst) -> String {
    format!(
        "    {}: {{\n      name: {}\n      event: {}\n      groups: {}\n    }}\n",
        quote_key(&camel_name(&topic.name)),
        string_literal(&snake_name(&topic.name)),
        object_type(&topic.event),
        groups_type(topic)
    )
}

/// `"a" | "b"`, or `never` for a topic that declares no group.
fn groups_type(topic: &TopicAst) -> String {
    if topic.groups.is_empty() {
        return "never".to_string();
    }
    topic
        .groups
        .keys()
        .map(|g| string_literal(g))
        .collect::<Vec<_>>()
        .join(" | ")
}

pub(super) fn object_type(fields: &[TopicFieldAst]) -> String {
    let members: Vec<String> = fields
        .iter()
        .map(|f| {
            format!(
                "{}{}: {}",
                quote_key(&f.name),
                if f.optional { "?" } else { "" },
                type_of(&f.kind)
            )
        })
        .collect();
    format!("{{ {} }}", members.join("; "))
}

fn type_of(kind: &TopicEventType) -> String {
    match kind {
        TopicEventType::String | TopicEventType::Uuid | TopicEventType::Timestamp => {
            "string".to_string()
        }
        TopicEventType::Number => "number".to_string(),
        TopicEventType::Boolean => "boolean".to_string(),
        TopicEventType::Literals { values } => values
            .iter()
            .map(|v| string_literal(v))
            .collect::<Vec<_>>()
            .join(" | "),
        TopicEventType::Object { fields } => object_type(fields),
        TopicEventType::Array { items } => format!("({})[]", type_of(items)),
    }
}

/// A TypeScript string literal, in plain ASCII: a character outside it is escaped.
pub(super) fn string_literal(value: &str) -> String {
    let json = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn render(topics: serde_json::Value) -> String {
        let mut ast =
            crate::parser::parse(&json!({ "astVersion": 2, "models": [] }).to_string()).unwrap();
        ast.topics = serde_json::from_value(topics).unwrap();
        let mut out = String::new();
        emit(&ast, &mut out);
        out
    }

    #[test]
    fn a_topic_is_one_entry_with_its_name_event_and_groups() {
        let out = render(json!([{
            "name": "order-events",
            "event": [
                { "name": "orderId", "type": { "kind": "uuid" } },
                { "name": "status", "type": { "kind": "literals", "values": ["placed", "paid"] } },
                { "name": "total", "type": { "kind": "number" } },
                { "name": "note", "type": { "kind": "string" }, "optional": true },
                { "name": "tags", "type": { "kind": "array", "items": { "kind": "literals", "values": ["a", "b"] } } },
                { "name": "at", "type": { "kind": "timestamp" } }
            ],
            "groups": { "fulfilment": { "type": "public" }, "audit": { "type": "public" } }
        }]));
        assert!(out.starts_with("  interface SupatypeTopics {\n"), "{out}");
        assert!(out.contains("    orderEvents: {\n"), "{out}");
        assert!(out.contains("      name: \"order_events\"\n"), "{out}");
        assert!(out.contains(
            "      event: { orderId: string; status: \"placed\" | \"paid\"; total: number; note?: string; tags: (\"a\" | \"b\")[]; at: string }\n"
        ), "{out}");
        assert!(
            out.contains("      groups: \"fulfilment\" | \"audit\"\n"),
            "{out}"
        );
    }

    #[test]
    fn a_topic_with_no_groups_has_never() {
        let out = render(json!([{
            "name": "audit",
            "event": [{ "name": "o", "type": { "kind": "object", "fields": [
                { "name": "x-y", "type": { "kind": "boolean" } } ] } }]
        }]));
        assert!(out.contains("      groups: never\n"), "{out}");
        assert!(out.contains("event: { o: { \"x-y\": boolean } }"), "{out}");
    }

    #[test]
    fn no_topics_emit_nothing_and_non_ascii_is_escaped() {
        assert_eq!(render(json!([])), "");
        let out = render(json!([{
            "name": "t",
            "event": [{ "name": "s", "type": { "kind": "literals", "values": ["caf\u{e9}"] } }]
        }]));
        assert!(out.is_ascii() && out.contains("caf\\u00e9"), "{out}");
    }
}
