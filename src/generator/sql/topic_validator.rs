//! The SQL expression that says whether a JSON value is an event of a topic's declared shape.
//!
//! It becomes the body of `topics.<t>_valid(value jsonb)` and so the CHECK on the queue table, the
//! one place every producer (the `topics.publish` function, plain SQL, later Kafka clients) meets
//! the declaration. The expression is built from the declaration alone, every name and literal
//! through `quote_literal`, and reads only `pg_catalog`, so it runs under an empty `search_path`.
//!
//! **Unknown means invalid.** A missing required field, a field of another type, a key the
//! declaration does not name and a JSON `null` for an optional field all fail, and anything that
//! would answer `NULL` is turned into `FALSE` where it is used, because a CHECK passes on `NULL`.

use crate::parser::ast::{TopicAst, TopicEventType, TopicFieldAst};
use crate::sql_quote::quote_literal;

/// The canonical text of a UUID: Postgres's own `uuid` input also takes braces and unhyphenated
/// forms, which would let one value have several spellings.
const UUID_RE: &str =
    "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$";

/// An ISO 8601 date and time, as `JSON.stringify(new Date())` writes it, with or without a zone.
const TIMESTAMP_RE: &str = "^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(:[0-9]{2}([.][0-9]+)?)?(Z|[+-][0-9]{2}(:?[0-9]{2})?)?$";

/// The boolean expression over `$1` that is true exactly when the event matches the declaration.
pub fn validator_expr(topic: &TopicAst) -> String {
    format!("COALESCE(({}), FALSE)", object_expr("$1", &topic.event, 0))
}

fn type_expr(kind: &TopicEventType, value: &str, depth: usize) -> String {
    match kind {
        TopicEventType::String => typeof_is(value, "string"),
        TopicEventType::Number => typeof_is(value, "number"),
        TopicEventType::Boolean => typeof_is(value, "boolean"),
        TopicEventType::Uuid => text_matches(value, UUID_RE),
        TopicEventType::Timestamp => text_matches(value, TIMESTAMP_RE),
        TopicEventType::Literals { values } => literals_expr(value, values),
        TopicEventType::Object { fields } => object_expr(value, fields, depth + 1),
        TopicEventType::Array { items } => array_expr(value, items, depth + 1),
    }
}

fn typeof_is(value: &str, json_type: &str) -> String {
    format!("jsonb_typeof({value}) = {}", quote_literal(json_type))
}

fn text_matches(value: &str, pattern: &str) -> String {
    format!(
        "{} AND ({value} #>> '{{}}') ~ {}",
        typeof_is(value, "string"),
        quote_literal(pattern)
    )
}

fn literals_expr(value: &str, values: &[String]) -> String {
    let list = values
        .iter()
        .map(|v| quote_literal(v))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} AND ({value} #>> '{{}}') IN ({list})",
        typeof_is(value, "string")
    )
}

fn object_expr(value: &str, fields: &[TopicFieldAst], depth: usize) -> String {
    let names = fields
        .iter()
        .map(|f| quote_literal(&f.name))
        .collect::<Vec<_>>()
        .join(", ");
    let keys = format!(
        "NOT EXISTS (SELECT 1 FROM jsonb_object_keys({value}) AS k{depth}(n) WHERE k{depth}.n NOT IN ({names}))"
    );
    let mut parts = vec![typeof_is(value, "object"), keys];
    parts.extend(fields.iter().map(|f| field_expr(value, f, depth)));
    parts
        .iter()
        .map(|p| format!("({p})"))
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn field_expr(object: &str, field: &TopicFieldAst, depth: usize) -> String {
    let member = format!("({object} -> {})", quote_literal(&field.name));
    let valid = type_expr(&field.kind, &member, depth);
    if field.optional {
        format!("{member} IS NULL OR ({valid})")
    } else {
        format!("{member} IS NOT NULL AND ({valid})")
    }
}

fn array_expr(value: &str, items: &TopicEventType, depth: usize) -> String {
    let element = format!("e{depth}.x");
    let valid = type_expr(items, &element, depth);
    format!(
        "{} AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements({value}) AS e{depth}(x) WHERE NOT COALESCE(({valid}), FALSE))",
        typeof_is(value, "array")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topic(event: serde_json::Value) -> TopicAst {
        serde_json::from_value(serde_json::json!({ "name": "t", "event": event })).unwrap()
    }

    #[test]
    fn a_flat_event_checks_each_field_type_and_refuses_unknown_keys() {
        let sql = validator_expr(&topic(serde_json::json!([
            { "name": "id", "type": { "kind": "uuid" } },
            { "name": "total", "type": { "kind": "number" } },
            { "name": "note", "type": { "kind": "string" }, "optional": true }
        ])));
        assert!(sql.starts_with("COALESCE(("), "{sql}");
        assert!(sql.contains("jsonb_typeof($1) = 'object'"), "{sql}");
        assert!(sql.contains("k0.n NOT IN ('id', 'total', 'note')"), "{sql}");
        assert!(sql.contains("($1 -> 'id') IS NOT NULL"), "{sql}");
        assert!(sql.contains("($1 -> 'note') IS NULL OR"), "{sql}");
    }

    #[test]
    fn a_literal_holding_a_quote_cannot_end_its_string() {
        let sql = validator_expr(&topic(serde_json::json!([
            { "name": "s", "type": { "kind": "literals", "values": ["a'b", "x') OR TRUE --"] } }
        ])));
        assert!(sql.contains("'a''b'"), "{sql}");
        assert!(sql.contains("'x'') OR TRUE --'"), "{sql}");
    }

    #[test]
    fn nested_objects_and_arrays_get_their_own_aliases() {
        let sql = validator_expr(&topic(serde_json::json!([
            { "name": "lines", "type": { "kind": "array", "items": { "kind": "object", "fields": [
                { "name": "sku", "type": { "kind": "string" } } ] } } }
        ])));
        assert!(
            sql.contains("jsonb_array_elements(($1 -> 'lines')) AS e1(x)"),
            "{sql}"
        );
        assert!(sql.contains("AS k2(n)"), "{sql}");
    }

    #[test]
    fn the_deepest_nesting_the_parser_allows_stays_a_sane_size() {
        let mut kind = serde_json::json!({ "kind": "string" });
        for _ in 0..crate::parser::topics::MAX_DEPTH - 1 {
            kind =
                serde_json::json!({ "kind": "object", "fields": [{ "name": "a", "type": kind }] });
        }
        let sql = validator_expr(&topic(serde_json::json!([{ "name": "a", "type": kind }])));
        assert!(sql.len() < 200_000, "{} bytes", sql.len());
    }
}
