//! The SQL an access rule compiles to when a sign-in token claim is compared with a typed column.
//!
//! A claim reads as text, and Postgres has no `bigint = text`, `integer = text`, `numeric = text`
//! or `boolean = text`, so a rule comparing a claim with such a column failed the push. The claim
//! is read as the column's type instead, and any token value of another shape reads as NULL so the
//! rule denies rather than failing the query on a cast. Text and uuid columns keep the text
//! reading, and the column side is never cast, so an index on it stays usable.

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
fn a_claim_against_a_uuid_column_still_reads_as_text() {
    both_sides("owner_ref", TEXT);
}

#[test]
fn the_column_side_is_never_cast_so_its_index_stays_usable() {
    for column in ["big", "int", "small", "num", "flag"] {
        let sql = compiled(column, false);
        assert!(sql.starts_with(&format!("\"{column}\" = ")), "{sql}");
    }
}
