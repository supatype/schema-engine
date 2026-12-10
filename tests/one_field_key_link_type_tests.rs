//! A link column to a model with a one-field key is typed as that key is, in the generated
//! TypeScript types and in the seed model, not as a UUID or a string by default.

use serde_json::{json, Value};
use supatype_engine::generator::seed_model::{self, ScalarKind};
use supatype_engine::generator::typescript::types;
use supatype_engine::parser;
use supatype_engine::parser::ast::SchemaAst;

fn model(name: &str, table: &str, fields: Value) -> Value {
    json!({ "name": name, "fields": fields, "annotations": { "db": { "tableName": table } } })
}

/// `Plan` keyed by a serial `number`, `Country` keyed by a text `code`, and a `Site` linking to
/// both.
fn schema() -> SchemaAst {
    let plan = model(
        "Plan",
        "plan",
        json!({ "number": { "kind": "serial", "primaryKey": true, "required": true } }),
    );
    let country = model(
        "Country",
        "country",
        json!({ "code": { "kind": "text", "primaryKey": true, "naturalKey": true,
                          "required": true } }),
    );
    let link = |target: &str| {
        json!({ "kind": "relation", "cardinality": "belongsTo", "target": target,
                "required": true, "annotations": { "db": {} } })
    };
    let site = model(
        "Site",
        "site",
        json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true },
                "plan": link("Plan"), "country": link("Country") }),
    );
    let doc = json!({ "astVersion": 2, "models": [plan, country, site] });
    parser::parse(&doc.to_string()).expect("the schema parses")
}

#[test]
fn a_link_to_an_integer_key_is_a_number_in_the_row_type() {
    let ts = types::generate(&schema()).expect("types generate");
    assert!(
        ts.contains("plan_id: number"),
        "plan_id should be a number:\n{ts}"
    );
    assert!(
        ts.contains("country_id: string"),
        "country_id stays a string:\n{ts}"
    );
}

#[test]
fn a_link_to_an_integer_key_is_an_integer_in_the_seed_model() {
    let seed = seed_model::describe(&schema());
    let site = seed.models.iter().find(|m| m.name == "Site").expect("Site");
    let plan_id = site.column("plan_id").expect("plan_id");
    assert_eq!(plan_id.kind, ScalarKind::Integer);
    let country_id = site.column("country_id").expect("country_id");
    assert_eq!(country_id.kind, ScalarKind::Text);
}
