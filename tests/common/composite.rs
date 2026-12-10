//! Schemas for the composite-key relation suites: a `Membership` keyed by (`org`, `seat`) and an
//! `Assignment` that links to it, built as the CLI's JSON so every suite starts from one shape.

#![allow(dead_code)]

use serde_json::{json, Value};
use supatype_engine::parser;
use supatype_engine::parser::ast::SchemaAst;

pub fn text(required: bool) -> Value {
    json!({ "kind": "text", "required": required,
            "annotations": { "db": { "pgType": "TEXT", "unique": false } } })
}

pub fn text_key() -> Value {
    json!({ "kind": "text", "primaryKey": true, "naturalKey": true, "required": true,
            "annotations": { "db": { "pgType": "TEXT", "unique": false } } })
}

pub fn uuid(required: bool) -> Value {
    json!({ "kind": "uuid", "required": required,
            "annotations": { "db": { "pgType": "UUID", "unique": false } } })
}

pub fn model(name: &str, table: &str, fields: Value) -> Value {
    json!({ "name": name, "fields": fields,
            "options": { "timestamps": false, "softDelete": false, "singleton": false },
            "annotations": { "db": { "tableName": table, "indexes": [] }, "platform": {} } })
}

/// A model keyed by (org, seat).
pub fn membership() -> Value {
    model(
        "Membership",
        "membership",
        json!({ "org": text_key(), "seat": text_key(), "label": text(false) }),
    )
}

/// A relation to `Membership`. `db` holds what the CLI puts under `annotations.db`.
pub fn link(required: bool, db: Value) -> Value {
    json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Membership",
            "required": required, "annotations": { "db": db } })
}

pub fn assignment(fields: Value) -> Value {
    model("Assignment", "assignment", fields)
}

pub fn doc(models: Vec<Value>) -> String {
    json!({ "astVersion": 2, "models": models }).to_string()
}

/// `Membership` and an `Assignment` with `fields`, parsed.
pub fn parse_with(fields: Value) -> Result<SchemaAst, String> {
    parser::parse(&doc(vec![membership(), assignment(fields)])).map_err(|e| e.to_string())
}

pub fn parsed(fields: Value) -> SchemaAst {
    parse_with(fields).expect("the schema parses")
}

/// The variable that turns the one-field-key drafts suites into a run against a mixed schema.
const MIXED_VERSIONS: &str = "SUPATYPE_TEST_MIXED_VERSIONS";

/// `doc` as the suite runs it: with a drafts model keyed on two fields beside its own models when
/// `SUPATYPE_TEST_MIXED_VERSIONS` is set. Every shared function then carries its composite-aware
/// body, and a suite written for one-field keys has to mean the same thing against it.
pub fn with_composite_companion(mut doc: Value) -> Value {
    if std::env::var_os(MIXED_VERSIONS).is_some() {
        let companion: Value =
            serde_json::from_str(include_str!("../fixtures/composite_companion.json"))
                .expect("the companion model parses");
        doc["models"]
            .as_array_mut()
            .expect("a schema has models")
            .push(companion);
    }
    doc
}
