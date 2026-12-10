//! Seeding rows that link to a model keyed by several fields.
//!
//! `Membership` is keyed by (`org`, `seat`) and `Assignment` links to it, declaring `org` itself,
//! so the relation owns one column, `membership_seat`. A nested create under a membership fills
//! every link column from the parent's key, and a `connect` has to name every key field.

use serde_json::json;
use supatype_engine::generator::seed_model::describe;
use supatype_engine::generator::typescript::seed;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::seed::plan::{flatten, PlannedStep};
use supatype_engine::seed::{validate::validate, SeedIr, Value};

const FINGERPRINT: &str = "sha256:test";

fn text_key() -> serde_json::Value {
    json!({ "kind": "text", "primaryKey": true, "naturalKey": true, "required": true })
}

fn schema() -> SchemaAst {
    let membership = json!({
        "name": "Membership",
        "annotations": { "db": { "tableName": "membership" } },
        "fields": {
            "org": text_key(), "seat": text_key(),
            "assignments": { "kind": "relation", "cardinality": "hasMany", "target": "Assignment" }
        }
    });
    let assignment = json!({
        "name": "Assignment",
        "annotations": { "db": { "tableName": "assignment" } },
        "fields": {
            "id": { "kind": "uuid", "required": true, "primaryKey": true },
            "org": { "kind": "text", "required": true },
            "membership": {
                "kind": "relation", "cardinality": "belongsTo", "target": "Membership",
                "required": false,
                "annotations": { "db": { "foreignKeys": ["org", "membership_seat"] } }
            }
        }
    });
    let document = json!({ "astVersion": 2, "models": [membership, assignment] });
    parser::parse(&document.to_string()).expect("the schema parses")
}

fn ir(operations: &str) -> SeedIr {
    let document = format!(
        r#"{{"irVersion":1,"schemaFingerprint":"{FINGERPRINT}","operations":{operations}}}"#
    );
    serde_json::from_str(&document).unwrap_or_else(|e| panic!("bad IR: {e}\n{document}"))
}

fn write_data(steps: &[PlannedStep], model: &str) -> supatype_engine::seed::DataMap {
    steps
        .iter()
        .find_map(|step| match step {
            PlannedStep::Write(w) if w.model == model => Some(w.data.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no write of {model}"))
}

fn reference(label: &str, column: &str) -> Value {
    Value::Ref {
        reference: format!("{label}.{column}"),
    }
}

#[test]
fn the_model_describes_one_column_per_owned_link_and_every_key_pair() {
    let described = describe(&schema());
    let assignment = described
        .models
        .iter()
        .find(|m| m.name == "Assignment")
        .unwrap();
    let seat = assignment
        .column("membership_seat")
        .expect("the owned link column");
    assert_eq!(seat.references.as_deref(), Some("Membership"));
    assert_eq!(seat.references_column.as_deref(), Some("seat"));
    assert!(
        assignment.column("membership_org").is_none(),
        "org is the model's own column"
    );
    let link = assignment
        .relations
        .iter()
        .find(|r| r.field == "membership")
        .unwrap();
    assert_eq!(link.foreign_keys, vec!["org", "membership_seat"]);
    assert_eq!(link.referenced_columns, vec!["org", "seat"]);
    assert_eq!(link.foreign_key, None);
}

#[test]
fn a_nested_create_fills_every_link_column_from_the_parents_key() {
    let document = ir(r#"[{"op":"create","model":"Membership","id":"m","data":{
        "org":"acme","seat":"7","assignments":{"create":[{"id":"a1"}]}}}]"#);
    let steps = flatten(&document, &describe(&schema()));
    let child = write_data(&steps, "Assignment");
    assert_eq!(child.get("org"), Some(&reference("m", "org")));
    assert_eq!(child.get("membership_seat"), Some(&reference("m", "seat")));
}

#[test]
fn a_connect_naming_every_key_field_fills_each_link_column() {
    let document = ir(r#"[{"op":"create","model":"Assignment","data":{
        "id":"a1","membership":{"connect":{"org":"acme","seat":"7"}}}}]"#);
    let steps = flatten(&document, &describe(&schema()));
    let data = write_data(&steps, "Assignment");
    assert_eq!(data.get("org"), Some(&Value::Scalar(json!("acme"))));
    assert_eq!(
        data.get("membership_seat"),
        Some(&Value::Scalar(json!("7")))
    );
    assert!(data.get("membership").is_none(), "{data:?}");
}

#[test]
fn a_connect_naming_a_partial_key_is_refused_naming_the_key() {
    let document = ir(r#"[{"op":"create","model":"Assignment","data":{
        "id":"a1","membership":{"connect":{"org":"acme"}}}}]"#);
    let error = validate(&document, &schema(), FINGERPRINT).expect_err("a partial key");
    let text = format!("{error:?} {error}");
    assert!(
        text.contains(
            "connect on 'membership' must name every key field of Membership (org, seat)"
        ),
        "{text}"
    );
}

#[test]
fn a_connect_naming_the_whole_key_validates_and_a_whole_key_where_is_unique() {
    let document = ir(r#"[{"op":"create","model":"Assignment","data":{
        "id":"a1","membership":{"connect":{"org":"acme","seat":"7"}}}}]"#);
    validate(&document, &schema(), FINGERPRINT).expect("the whole key");
    let upsert = ir(
        r#"[{"op":"upsert","model":"Membership","where":{"org":"acme"},
        "data":{"org":"acme","seat":"7"}}]"#,
    );
    assert!(
        validate(&upsert, &schema(), FINGERPRINT).is_err(),
        "one field of a two-field key is not a unique key"
    );
}

#[test]
fn the_generated_builder_connects_by_the_whole_key_and_omits_every_link_from_a_nested_row() {
    let out = seed::generate(&schema()).expect("the builder generates");
    assert!(
        out.contains("membership?: { connect: MembershipWhere }"),
        "{out}"
    );
    let where_type = out
        .split("export type MembershipWhere =")
        .nth(1)
        .expect("a Where type");
    let where_type = where_type.split("\n\n").next().unwrap();
    assert!(
        where_type.contains("org") && where_type.contains("seat"),
        "{where_type}"
    );
    assert!(
        out.contains(r#"Omit<AssignmentCreate, "membership" | "org" | "membership_seat">"#),
        "{out}"
    );
}

#[test]
fn a_violation_of_a_composite_primary_key_names_every_key_field() {
    use supatype_engine::seed::errors::{constraint_index_for, map_failure, DatabaseFailure};
    let failure = DatabaseFailure {
        sqlstate: "23505".to_string(),
        message: "duplicate key".to_string(),
        constraint: Some("membership_pkey".to_string()),
        table: Some("membership".to_string()),
        column: None,
    };
    let text = map_failure(&failure, &constraint_index_for(&schema())).to_string();
    assert!(text.contains("org") && text.contains("seat"), "{text}");
}
