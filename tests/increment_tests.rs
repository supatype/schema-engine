//! What the increment layer emits, read off the SQL: no database needed.
//!
//! The behaviour of the function is in `increment_runtime_tests.rs`, against a real Postgres.

use serde_json::{json, Value};
use supatype_engine::differ::FieldMaskingTier;
use supatype_engine::generator::sql::increment::render_increment_layer;
use supatype_engine::parser::{self, ast::SchemaAst};

fn field(kind: &str, pg_type: &str) -> Value {
    json!({ "kind": kind, "annotations": { "db": { "pgType": pg_type, "unique": false } } })
}

fn key(kind: &str, pg_type: &str) -> Value {
    json!({ "kind": kind, "primaryKey": true, "required": true,
            "annotations": { "db": { "pgType": pg_type, "unique": false } } })
}

fn model(name: &str, table: &str, fields: Value) -> Value {
    json!({ "name": name, "fields": fields,
            "options": { "timestamps": false, "softDelete": false },
            "annotations": { "db": { "tableName": table, "indexes": [] },
                             "platform": { "access": { "read": { "type": "public" } } } } })
}

fn schema(models: Vec<Value>) -> SchemaAst {
    let doc = json!({ "astVersion": 2, "models": models }).to_string();
    parser::parse(&doc).expect("the schema parses")
}

/// One model with every number kind, a text column, and a key.
fn counters() -> SchemaAst {
    schema(vec![model(
        "Counter",
        "counters",
        json!({
            "id": key("integer", "INTEGER"),
            "points": field("integer", "INTEGER"),
            "total": field("bigInt", "BIGINT"),
            "tiny": field("smallInt", "SMALLINT"),
            "ratio": field("float", "DOUBLE PRECISION"),
            "label": field("text", "TEXT"),
        }),
    )])
}

fn layer(ast: &SchemaAst, tier: FieldMaskingTier) -> String {
    render_increment_layer(ast, "public", tier)
}

#[test]
fn a_project_with_no_versioned_model_still_gets_the_function() {
    let sql = layer(&counters(), FieldMaskingTier::None);
    assert!(
        sql.contains("CREATE OR REPLACE FUNCTION supatype.increment("),
        "{sql}"
    );
    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS _supatype.counted_models"),
        "{sql}"
    );
    assert!(sql.contains("SECURITY INVOKER"), "{sql}");
    assert!(
        sql.contains("TO anon, authenticated, service_role"),
        "{sql}"
    );
}

#[test]
fn the_registry_is_replaced_wholesale() {
    let sql = layer(&counters(), FieldMaskingTier::None);
    let delete = sql
        .find("DELETE FROM _supatype.counted_models WHERE TRUE;")
        .expect("the registry is cleared, with the clause the safe-update guard needs");
    let insert = sql
        .find("INSERT INTO _supatype.counted_models")
        .expect("the model is registered");
    assert!(delete < insert, "cleared before it is filled: {sql}");
}

#[test]
fn only_number_columns_other_than_the_key_are_counted() {
    let sql = layer(&counters(), FieldMaskingTier::None);
    let row = sql
        .lines()
        .find(|l| l.starts_with("VALUES ('counters'"))
        .expect("the model's row");
    for counted in [
        "\"points\":\"integer\"",
        "\"total\":\"bigint\"",
        "\"tiny\":\"smallint\"",
        "\"ratio\":\"double precision\"",
    ] {
        assert!(row.contains(counted), "{counted} in {row}");
    }
    for not_counted in ["\"label\"", "\"id\":"] {
        assert!(!row.contains(not_counted), "{not_counted} in {row}");
    }
}

#[test]
fn a_decimal_is_added_to_as_a_plain_numeric() {
    let ast = schema(vec![model(
        "Wallet",
        "wallets",
        json!({
            "id": key("uuid", "UUID"),
            "balance": json!({ "kind": "decimal", "precision": 10, "scale": 2,
                               "annotations": { "db": { "pgType": "NUMERIC" } } }),
        }),
    )]);
    let sql = layer(&ast, FieldMaskingTier::None);
    assert!(sql.contains("\"balance\":\"numeric\""), "{sql}");
}

#[test]
fn the_registry_writes_through_the_table_or_under_tier_two_the_view() {
    let ast = counters();
    for (tier, write_schema) in [
        (FieldMaskingTier::None, "'public', 'counters'"),
        (FieldMaskingTier::Extension, "'public', 'counters'"),
        (FieldMaskingTier::Views, "'api', 'counters'"),
    ] {
        let sql = layer(&ast, tier);
        assert!(
            sql.contains(&format!("false, {write_schema});")),
            "{tier:?}: {sql}"
        );
    }
}

#[test]
fn a_model_with_a_composite_primary_key_is_left_out() {
    let ast = schema(vec![
        model(
            "Pair",
            "pairs",
            json!({ "a": key("integer", "INTEGER"), "b": key("integer", "INTEGER"),
                    "n": field("integer", "INTEGER") }),
        ),
        model(
            "Counter",
            "counters",
            json!({ "id": key("integer", "INTEGER"), "n": field("integer", "INTEGER") }),
        ),
    ]);
    let sql = layer(&ast, FieldMaskingTier::None);
    assert!(sql.contains("VALUES ('counters'"), "{sql}");
    assert!(!sql.contains("VALUES ('pairs'"), "{sql}");
}

#[test]
fn a_model_with_drafts_is_registered_as_having_them() {
    let mut post = model(
        "Post",
        "posts",
        json!({ "id": key("integer", "INTEGER"), "views": field("integer", "INTEGER") }),
    );
    post["options"]["versions"] = json!({ "drafts": true, "keep": 5 });
    let mut doc = json!({ "astVersion": 2, "models": [post] });
    doc["publishing"] = json!({ "draftVisibility": ["editor"], "previewDefaultTtl": 900,
        "previewMaxRecordTtl": 604800, "previewMaxProjectTtl": 86400,
        "previewAllowProjectScope": true });
    let ast = parser::parse(&doc.to_string()).expect("parses");
    let sql = layer(&ast, FieldMaskingTier::None);
    assert!(sql.contains("true, 'public', 'posts'"), "{sql}");
}

/// The registry's rows come out in table order, not the order the schema declares its models: the
/// rows are part of what the push records for the registry, so declaring the same models the other
/// way round must not read as a change.
#[test]
fn the_order_models_are_declared_in_changes_nothing() {
    let first = model(
        "First",
        "b_first",
        json!({ "id": key("integer", "INTEGER") }),
    );
    let second = model(
        "Second",
        "a_second",
        json!({ "id": key("integer", "INTEGER") }),
    );
    let one_way = layer(
        &schema(vec![first.clone(), second.clone()]),
        FieldMaskingTier::None,
    );
    let other_way = layer(&schema(vec![second, first]), FieldMaskingTier::None);
    assert_eq!(one_way, other_way);
}
