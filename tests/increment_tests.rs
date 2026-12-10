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

/// The registry row of the model whose table is `table`.
fn row_of<'a>(sql: &'a str, table: &str) -> &'a str {
    let start = format!("VALUES ('{table}'");
    sql.lines()
        .find(|l| l.starts_with(&start))
        .unwrap_or_else(|| panic!("no registry row for {table} in {sql}"))
}

/// A model with a counter, a key, and the extra fields a test names.
fn counter_with(extra: Value) -> SchemaAst {
    let mut fields = json!({ "id": key("uuid", "UUID"), "n": field("integer", "INTEGER") });
    for (name, value) in extra.as_object().expect("an object") {
        fields[name] = value.clone();
    }
    let author = model("Author", "authors", json!({ "id": key("uuid", "UUID") }));
    schema(vec![author, model("Counter", "counters", fields)])
}

fn counted(ast: &SchemaAst) -> String {
    row_of(&layer(ast, FieldMaskingTier::None), "counters").to_string()
}

fn number_with(kind: &str, pg_type: &str, extra: Value) -> Value {
    let mut value = field(kind, pg_type);
    for (name, entry) in extra.as_object().expect("an object") {
        value[name] = entry.clone();
    }
    value
}

#[test]
fn a_column_the_database_numbers_or_computes_is_not_counted() {
    for (name, left_out) in [
        ("serial", field("serial", "INTEGER")),
        ("big_serial", field("bigSerial", "BIGINT")),
        (
            "always",
            number_with("integer", "INTEGER", json!({ "identity": "always" })),
        ),
        (
            "by_default",
            number_with("integer", "INTEGER", json!({ "identity": "byDefault" })),
        ),
        (
            "doubled",
            number_with(
                "integer",
                "INTEGER",
                json!({ "generated": { "expression": "n * 2", "stored": true } }),
            ),
        ),
    ] {
        let row = counted(&counter_with(json!({ name: left_out })));
        assert!(row.contains("\"n\":\"integer\""), "n is counted: {row}");
        assert!(
            !row.contains(&format!("\"{name}\"")),
            "{name} is left out: {row}"
        );
    }
}

#[test]
fn a_column_the_engine_fills_in_is_not_counted() {
    let mut filled = field("integer", "INTEGER");
    filled["annotations"]["db"]["serverGenerated"] = json!(true);
    let row = counted(&counter_with(json!({ "filled": filled })));
    assert!(!row.contains("\"filled\""), "{row}");
}

#[test]
fn a_foreign_key_is_not_counted() {
    let belongs_to = json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Author" });
    let ast = counter_with(json!({
        "author": belongs_to.clone(),
        "author_id": field("integer", "INTEGER"),
        "editor": json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Author",
                          "annotations": { "db": { "foreignKey": "edited_by" } } }),
        "edited_by": field("integer", "INTEGER"),
        "reviewer_id": field("integer", "INTEGER"),
    }));
    let row = counted(&ast);
    for left_out in ["\"author_id\"", "\"edited_by\""] {
        assert!(!row.contains(left_out), "{left_out} in {row}");
    }
    assert!(
        row.contains("\"reviewer_id\":\"integer\""),
        "a plain number stays: {row}"
    );
    let mut annotated = field("integer", "INTEGER");
    annotated["annotations"]["db"]["foreignKey"] = json!("authors");
    let row = counted(&counter_with(json!({ "owner_ref": annotated })));
    assert!(!row.contains("\"owner_ref\""), "{row}");
}

#[test]
fn a_localized_number_is_not_counted() {
    let localized = number_with("integer", "INTEGER", json!({ "localized": true }));
    let row = counted(&counter_with(json!({ "per_locale": localized })));
    assert!(!row.contains("\"per_locale\""), "{row}");
}

#[test]
fn a_column_is_registered_with_the_length_and_scale_it_keeps() {
    let row = counted(&counter_with(json!({
        "balance": json!({ "kind": "decimal", "precision": 10, "scale": 2,
                           "annotations": { "db": { "pgType": "NUMERIC" } } }),
        "whole": json!({ "kind": "decimal", "precision": 6,
                         "annotations": { "db": { "pgType": "NUMERIC" } } }),
        "loose": json!({ "kind": "decimal", "annotations": { "db": { "pgType": "NUMERIC" } } }),
        "price": field("money", "NUMERIC(19,4)"),
    })));
    for registered in [
        "\"balance\":\"numeric(10,2)\"",
        "\"whole\":\"numeric(6)\"",
        "\"loose\":\"numeric\"",
        "\"price\":\"numeric(19,4)\"",
    ] {
        assert!(row.contains(registered), "{registered} in {row}");
    }
}

#[test]
fn a_key_is_registered_without_its_length_or_scale() {
    for (kind, pg_type, registered) in [
        ("text", "VARCHAR(8)", "'varchar'"),
        ("text", "CHAR(8)", "'bpchar'"),
        ("text", "TEXT", "'text'"),
        ("uuid", "UUID", "'uuid'"),
        ("money", "NUMERIC(19,4)", "'numeric'"),
        ("bigInt", "BIGINT", "'bigint'"),
    ] {
        let ast = schema(vec![model(
            "Keyed",
            "keyed",
            json!({ "id": key(kind, pg_type) }),
        )]);
        let row = row_of(&layer(&ast, FieldMaskingTier::None), "keyed").to_string();
        assert!(
            row.contains(&format!(", 'id', {registered}, ")),
            "{pg_type}: {row}"
        );
    }
}

#[test]
fn a_key_of_a_type_that_cannot_be_cast_safely_leaves_the_model_out() {
    for (kind, pg_type) in [
        ("text", "NUMERIC(10, 2)"),
        ("bytes", "BYTEA"),
        ("text", "CITEXT"),
    ] {
        let ast = schema(vec![model(
            "Keyed",
            "keyed",
            json!({ "id": key(kind, pg_type) }),
        )]);
        let sql = layer(&ast, FieldMaskingTier::None);
        assert!(!sql.contains("VALUES ('keyed'"), "{pg_type}: {sql}");
    }
}

/// A number field that is also a link column to a model with a two-field key names a row of that
/// model, so adding to it re-points the row.
#[test]
fn a_number_shared_with_a_composite_link_is_not_counted() {
    let membership = model(
        "Membership",
        "membership",
        json!({ "org": key("text", "TEXT"), "seat": key("integer", "INTEGER") }),
    );
    let link = json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Membership",
                       "annotations": { "db": { "foreignKeys": ["org", "seat"] } } });
    let fields = json!({
        "id": key("uuid", "UUID"),
        "n": field("integer", "INTEGER"),
        "org": field("text", "TEXT"),
        "seat": field("integer", "INTEGER"),
        "membership": link,
    });
    let ast = schema(vec![membership, model("Counter", "counters", fields)]);
    let row = counted(&ast);
    assert!(row.contains("\"n\":\"integer\""), "n is counted: {row}");
    assert!(
        !row.contains("\"seat\""),
        "the shared link column is left out: {row}"
    );
}
