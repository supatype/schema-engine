//! A fixed list of values compared with a uuid column: `In<"price_id", Values<["<id>"]>>`.
//!
//! An array of string literals is `text[]`, and Postgres has no `uuid = text`, so such a rule failed
//! the push. The array is typed as the column instead. Any other column keeps the array it had.

use serde_json::{json, Value};
use supatype_engine::generator::sql::rls::access_rule_to_expr;
use supatype_engine::parser::{self, ast::AccessRule, ast::SchemaAst};

const A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const B: &str = "aaaaaaaa-0000-4000-8000-000000000002";

fn schema() -> SchemaAst {
    let key = json!({ "kind": "uuid", "primaryKey": true, "required": true });
    let model = |name: &str, table: &str, fields: Value| {
        json!({
            "name": name, "fields": fields,
            "options": { "timestamps": false, "softDelete": false },
            "annotations": { "db": { "tableName": table, "indexes": [] }, "platform": {} }
        })
    };
    let order = model(
        "Order",
        "orders",
        json!({
            "id": key, "price": { "kind": "uuid", "required": false },
            "status": { "kind": "text", "required": true },
            "count": { "kind": "integer", "required": true },
            "product": { "kind": "relation", "cardinality": "belongsTo", "target": "Product", "required": true,
                         "annotations": { "db": { "foreignKey": "product_id" } } }
        }),
    );
    let product = model("Product", "products", json!({ "id": key }));
    parser::parse(&json!({ "astVersion": 2, "models": [order, product] }).to_string())
        .expect("fixture parses")
}

fn compiled(model: usize, rule: Value) -> String {
    let ast = schema();
    let rule: AccessRule = serde_json::from_value(rule).expect("rule parses");
    access_rule_to_expr(&ast, &ast.models[model], &rule, "public")
}

fn in_list(column: &str, values: Value) -> Value {
    json!({ "type": "in", "column": column, "source": { "kind": "literal", "values": values } })
}

#[test]
fn a_uuid_column_is_compared_with_an_array_of_uuids() {
    assert_eq!(
        compiled(0, in_list("price", json!([A, B]))),
        format!("\"orders\".\"price\" = ANY(ARRAY['{A}', '{B}']::uuid[])")
    );
}

#[test]
fn so_is_a_relation_whose_target_has_a_uuid_key() {
    assert_eq!(
        compiled(0, in_list("product_id", json!([A]))),
        format!("\"orders\".\"product_id\" = ANY(ARRAY['{A}']::uuid[])")
    );
}

// The rule most often sits in the filter of a subquery, where the column is the source table's.
#[test]
fn so_is_the_column_of_a_source_table() {
    let exists = json!({ "type": "exists", "source": {
        "kind": "rows", "table": "orders", "column": "id", "where": in_list("price", json!([A])) } });
    let sql = compiled(1, exists);
    assert!(
        sql.contains(&format!("\"price\" = ANY(ARRAY['{A}']::uuid[])")),
        "{sql}"
    );
}

#[test]
fn every_other_column_keeps_the_array_it_had() {
    assert_eq!(
        compiled(0, in_list("status", json!(["paid", "free"]))),
        "\"orders\".\"status\" = ANY(ARRAY['paid', 'free'])"
    );
    assert_eq!(
        compiled(0, in_list("count", json!([1, 2]))),
        "\"orders\".\"count\" = ANY(ARRAY[1, 2])"
    );
}
