//! The SQL an access rule compiles to when a sign-in token claim is compared with a typed column.
//!
//! A claim reads as text, and Postgres has no `bigint = text`, `integer = text`, `numeric = text`
//! or `boolean = text`, so a rule comparing a claim with such a column failed the push. The claim
//! is read as the column's type instead, and any token value of another shape reads as NULL so the
//! rule denies rather than failing the query on a cast. A uuid column reads a string holding a uuid,
//! since `uuid = text` does not exist either. Text columns keep the text reading, and the column
//! side is never cast, so an index on it stays usable.

use serde_json::{json, Value};
use supatype_engine::generator::sql::rls::access_rule_to_expr;
use supatype_engine::parser::{self, ast::AccessRule, ast::SchemaAst};

const WHOLE_NUMBER: &str = "(SELECT CASE WHEN jsonb_typeof(c) IN ('number', 'string') \
     AND (c #>> '{}') ~ '^-?[0-9]{1,18}$' THEN (c #>> '{}')::bigint END \
     FROM _supatype.jwt_claim('shop') AS c)";
const NUMBER: &str = "(SELECT CASE WHEN jsonb_typeof(c) = 'number' THEN c::numeric END \
     FROM _supatype.jwt_claim('shop') AS c)";
const BOOLEAN: &str = "(SELECT CASE WHEN jsonb_typeof(c) = 'boolean' THEN c::boolean END \
     FROM _supatype.jwt_claim('shop') AS c)";
const UUID: &str = "(SELECT CASE WHEN jsonb_typeof(c) = 'string' \
     AND (c #>> '{}') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
     THEN (c #>> '{}')::uuid END FROM _supatype.jwt_claim('shop') AS c)";
const TEXT: &str = "_supatype.jwt_claim_text('shop')";

fn schema() -> SchemaAst {
    let doc = json!({ "astVersion": 2, "models": [{
        "name": "Widget",
        "fields": {
            "id": { "kind": "serial", "primaryKey": true, "required": true },
            "big": { "kind": "bigInt", "required": true },
            "int": { "kind": "integer", "required": true },
            "small": { "kind": "smallInt", "required": true },
            "num": { "kind": "decimal", "required": true, "precision": 10, "scale": 2 },
            "flag": { "kind": "boolean", "required": true },
            "label": { "kind": "text", "required": true },
            "owner_ref": { "kind": "uuid", "required": true }
        },
        "options": { "timestamps": false, "softDelete": false },
        "annotations": { "db": { "tableName": "widgets", "indexes": [] } }
    }]});
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn operand(side: &str, column: &str) -> Value {
    match side {
        "claim" => json!({ "kind": "claim", "path": "shop" }),
        _ => json!({ "kind": "column", "name": column }),
    }
}

/// `claim = column` when `claim_left`, else `column = claim`, compiled against `Widget`.
fn compiled(column: &str, claim_left: bool) -> String {
    let (left, right) = if claim_left {
        (operand("claim", column), operand("column", column))
    } else {
        (operand("column", column), operand("claim", column))
    };
    let rule: AccessRule = serde_json::from_value(
        json!({ "type": "compare", "op": "eq", "left": left, "right": right }),
    )
    .expect("rule parses");
    let ast = schema();
    access_rule_to_expr(&ast, &ast.models[0], &rule, "public")
}

fn both_sides(column: &str, typed: &str) {
    let col = format!("\"{column}\"");
    assert_eq!(
        compiled(column, true),
        format!("{typed} = {col}"),
        "claim on the left"
    );
    assert_eq!(
        compiled(column, false),
        format!("{col} = {typed}"),
        "claim on the right"
    );
}

#[test]
fn a_claim_against_a_bigint_column_reads_as_a_whole_number() {
    both_sides("big", WHOLE_NUMBER);
}

#[test]
fn a_claim_against_an_integer_column_reads_as_a_whole_number() {
    both_sides("int", WHOLE_NUMBER);
}

#[test]
fn a_claim_against_a_smallint_column_reads_as_a_whole_number() {
    both_sides("small", WHOLE_NUMBER);
}

#[test]
fn a_claim_against_a_numeric_column_reads_as_a_number() {
    both_sides("num", NUMBER);
}

#[test]
fn a_claim_against_a_boolean_column_reads_as_a_boolean() {
    both_sides("flag", BOOLEAN);
}

#[test]
fn a_claim_against_a_text_column_still_reads_as_text() {
    both_sides("label", TEXT);
}

#[test]
fn a_claim_against_a_uuid_column_reads_as_a_uuid() {
    both_sides("owner_ref", UUID);
}

#[test]
fn the_column_side_is_never_cast_so_its_index_stays_usable() {
    for column in ["big", "int", "small", "num", "flag", "owner_ref"] {
        let sql = compiled(column, false);
        assert!(sql.starts_with(&format!("\"{column}\" = ")), "{sql}");
    }
}

/// A `Seat` keyed by (org text, id bigint) and a `Booking` whose `seat` link has a column for each,
/// so one relation holds a text link column and a whole-number one.
fn composite_schema() -> SchemaAst {
    let key = |kind: &str| json!({ "kind": kind, "primaryKey": true, "required": true });
    let seat = json!({
        "name": "Seat",
        "fields": { "org": key("text"), "id": key("bigInt") },
        "options": { "timestamps": false, "softDelete": false },
        "annotations": { "db": { "tableName": "seat", "indexes": [] }, "platform": {} }
    });
    let booking = json!({
        "name": "Booking",
        "fields": {
            "id": { "kind": "serial", "primaryKey": true, "required": true },
            "seat": { "kind": "relation", "cardinality": "belongsTo", "target": "Seat",
                      "required": true,
                      "annotations": { "db": { "foreignKeys": ["seat_org", "seat_id"] } } }
        },
        "options": { "timestamps": false, "softDelete": false },
        "annotations": { "db": { "tableName": "booking", "indexes": [] }, "platform": {} }
    });
    parser::parse(&json!({ "astVersion": 2, "models": [seat, booking] }).to_string())
        .expect("composite fixture parses")
}

fn compiled_in(ast: &SchemaAst, model: usize, column: &str) -> String {
    let rule: AccessRule = serde_json::from_value(json!({
        "type": "compare", "op": "eq",
        "left": { "kind": "claim", "path": "shop" },
        "right": { "kind": "column", "name": column } }))
    .expect("rule parses");
    access_rule_to_expr(ast, &ast.models[model], &rule, "public")
}

// Each link column of a composite relation has the type of the key column it pairs with, not the
// type of the first one: the text link stays text and the bigint one reads as a whole number.
#[test]
fn each_column_of_a_composite_link_reads_as_the_key_column_it_pairs_with() {
    let ast = composite_schema();
    assert_eq!(
        compiled_in(&ast, 1, "seat_org"),
        format!("{TEXT} = \"seat_org\"")
    );
    assert_eq!(
        compiled_in(&ast, 1, "seat_id"),
        format!("{WHOLE_NUMBER} = \"seat_id\"")
    );
}

// A float column is compared as the text it always was: a numeric claim cast to double precision
// could raise on a value out of range, so the push is refused as before rather than the query.
#[test]
fn a_claim_against_a_float_column_keeps_the_text_reading() {
    let mut doc = json!({ "astVersion": 2, "models": [{
        "name": "Reading",
        "fields": { "id": { "kind": "serial", "primaryKey": true, "required": true },
                    "ratio": { "kind": "float", "required": true } },
        "options": { "timestamps": false, "softDelete": false },
        "annotations": { "db": { "tableName": "readings", "indexes": [] } }
    }]});
    doc["astVersion"] = json!(2);
    let ast = parser::parse(&doc.to_string()).expect("float fixture parses");
    assert_eq!(compiled_in(&ast, 0, "ratio"), format!("{TEXT} = \"ratio\""));
}

// A `Rows` source that is no model (a junction table) is filtered against the model the rule sits
// on, which only stands in for it. That model's `big` column says nothing about the junction's
// column of the same name, so the claim keeps the text reading there.
#[test]
fn a_claim_in_a_filter_over_a_table_that_is_no_model_keeps_the_text_reading() {
    let rule: AccessRule = serde_json::from_value(json!({
        "type": "in", "column": "id",
        "source": { "kind": "rows", "table": "widget_tags", "column": "widget_id",
            "where": { "type": "compare", "op": "eq",
                "left": { "kind": "claim", "path": "shop" },
                "right": { "kind": "column", "name": "big" } } } }))
    .expect("rule parses");
    let ast = schema();
    let sql = access_rule_to_expr(&ast, &ast.models[0], &rule, "public");
    assert!(sql.contains(&format!("{TEXT} = ")), "{sql}");
    assert!(!sql.contains("::bigint"), "{sql}");
}
