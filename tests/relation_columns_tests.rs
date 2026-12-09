//! A relation to a model keyed by more than one field links through one column per key field.
//!
//! These read the parser's output only (no database): which columns a relation names, which of
//! them the model already declares, and the refusals for what cannot work.

use serde_json::{json, Value};
use supatype_engine::parser;
use supatype_engine::parser::accessors::{column_names_for, junction_side_columns, JunctionSide};
use supatype_engine::parser::ast::{FieldAst, RelationFieldAst, SchemaAst};

fn text(required: bool) -> Value {
    json!({ "kind": "text", "required": required,
            "annotations": { "db": { "pgType": "TEXT", "unique": false } } })
}

fn text_key() -> Value {
    json!({ "kind": "text", "primaryKey": true, "naturalKey": true, "required": true,
            "annotations": { "db": { "pgType": "TEXT", "unique": false } } })
}

fn uuid(required: bool) -> Value {
    json!({ "kind": "uuid", "required": required,
            "annotations": { "db": { "pgType": "UUID", "unique": false } } })
}

fn model(name: &str, table: &str, fields: Value) -> Value {
    json!({ "name": name, "fields": fields,
            "options": { "timestamps": false, "softDelete": false, "singleton": false },
            "annotations": { "db": { "tableName": table, "indexes": [] }, "platform": {} } })
}

/// A model keyed by (org, seat).
fn membership() -> Value {
    model(
        "Membership",
        "membership",
        json!({ "org": text_key(), "seat": text_key(), "label": text(false) }),
    )
}

/// A relation to `Membership`. `db` holds what the CLI puts under `annotations.db`.
fn link(required: bool, db: Value) -> Value {
    json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Membership",
            "required": required, "annotations": { "db": db } })
}

fn assignment(fields: Value) -> Value {
    model("Assignment", "assignment", fields)
}

fn doc(models: Vec<Value>) -> String {
    json!({ "astVersion": 2, "models": models }).to_string()
}

fn parse_with(fields: Value) -> Result<SchemaAst, String> {
    parser::parse(&doc(vec![membership(), assignment(fields)])).map_err(|e| e.to_string())
}

fn parsed(fields: Value) -> SchemaAst {
    parse_with(fields).expect("the schema parses")
}

fn refused(fields: Value) -> String {
    parse_with(fields).expect_err("the schema is refused")
}

fn relation<'a>(ast: &'a SchemaAst, model: &str, field: &str) -> &'a RelationFieldAst {
    let model = ast.models.iter().find(|m| m.name == model).expect("model");
    match model.fields.get(field) {
        Some(FieldAst::Relation(rel)) => rel,
        other => panic!("{field} is not a relation: {other:?}"),
    }
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_relation_to_a_two_field_key_gets_one_column_per_key_field() {
    let ast =
        parsed(json!({ "membership": link(false, json!({ "foreignKey": "membership_id" })) }));
    let rel = relation(&ast, "Assignment", "membership");
    assert_eq!(
        rel.foreign_keys,
        names(&["membership_org", "membership_seat"])
    );
    assert_eq!(rel.referenced_columns, names(&["org", "seat"]));
    assert!(rel.shared_columns.is_empty());
    let assignment = ast.models.iter().find(|m| m.name == "Assignment").unwrap();
    assert_eq!(
        column_names_for("membership", &assignment.fields["membership"]),
        names(&["membership_org", "membership_seat"])
    );
}

#[test]
fn an_old_cli_that_sends_only_the_one_column_default_gets_the_default_columns() {
    // Whatever spelling of the default the CLI sends, it is the default and not a choice.
    for sent in [json!({}), json!({ "foreignKey": "membership_id" })] {
        let ast = parsed(json!({ "membership": link(false, sent) }));
        let rel = relation(&ast, "Assignment", "membership");
        assert_eq!(
            rel.foreign_keys,
            names(&["membership_org", "membership_seat"])
        );
    }
}

#[test]
fn the_base_of_a_default_is_the_sent_name_without_its_id_suffix() {
    let fields = json!({ "primaryMembership": link(false, json!({ "foreignKey": "primary_membership_id" })) });
    let ast = parsed(fields);
    let rel = relation(&ast, "Assignment", "primaryMembership");
    assert_eq!(
        rel.foreign_keys,
        names(&["primary_membership_org", "primary_membership_seat"])
    );
}

#[test]
fn named_columns_are_kept_in_the_order_given() {
    let db = json!({ "foreignKey": "membership_id", "foreignKeys": ["owner_ref", "seat_ref"] });
    let ast = parsed(json!({ "membership": link(false, db) }));
    let rel = relation(&ast, "Assignment", "membership");
    assert_eq!(rel.foreign_keys, names(&["owner_ref", "seat_ref"]));
    assert_eq!(rel.referenced_columns, names(&["org", "seat"]));
}

#[test]
fn a_default_that_the_model_declares_is_shared_not_created() {
    let ast = parsed(json!({
        "membership_org": text(true),
        "membership": link(false, json!({ "foreignKey": "membership_id" })),
    }));
    let rel = relation(&ast, "Assignment", "membership");
    assert_eq!(
        rel.foreign_keys,
        names(&["membership_org", "membership_seat"])
    );
    assert_eq!(rel.shared_columns, names(&["membership_org"]));
    let assignment = ast.models.iter().find(|m| m.name == "Assignment").unwrap();
    assert_eq!(
        column_names_for("membership", &assignment.fields["membership"]),
        names(&["membership_seat"]),
        "the relation owns only the column nothing else declares"
    );
}

#[test]
fn two_relations_naming_one_column_leave_it_to_the_first() {
    let db = json!({ "foreignKeys": ["org", "primary_seat"] });
    let other = json!({ "foreignKeys": ["org", "backup_seat"] });
    let ast = parsed(json!({ "primary": link(false, db), "backup": link(false, other) }));
    assert!(relation(&ast, "Assignment", "primary")
        .shared_columns
        .is_empty());
    assert_eq!(
        relation(&ast, "Assignment", "backup").shared_columns,
        names(&["org"])
    );
}

#[test]
fn a_relation_to_a_one_field_key_is_left_as_it_was() {
    let doc = doc(vec![
        model("Org", "org", json!({ "name": text(true) })),
        model(
            "Team",
            "team",
            json!({ "org": { "kind": "relation", "cardinality": "belongsTo", "target": "Org",
                             "annotations": { "db": { "foreignKey": "org_id" } } } }),
        ),
    ]);
    let ast = parser::parse(&doc).expect("parses");
    let rel = relation(&ast, "Team", "org");
    assert!(rel.foreign_keys.is_empty() && rel.shared_columns.is_empty());
    assert_eq!(rel.foreign_key.as_deref(), Some("org_id"));
    let json = serde_json::to_string(&ast).unwrap();
    for key in [
        "foreignKeys",
        "referencedColumns",
        "sharedColumns",
        "keysA",
        "keysB",
    ] {
        assert!(
            !json.contains(key),
            "{key} must not appear for a one-field key"
        );
    }
}

#[test]
fn schemas_with_no_composite_target_serialise_without_any_new_key() {
    for name in ["basic_blog", "kitchen_sink", "many_to_many", "ecommerce"] {
        let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let input = std::fs::read_to_string(path).expect("fixture");
        let json = serde_json::to_string(&parser::parse(&input).expect("parses")).unwrap();
        for key in [
            "foreignKeys",
            "referencedColumns",
            "sharedColumns",
            "keysA",
            "keysB",
        ] {
            assert!(
                !json.contains(key),
                "{name}: {key} appeared in a schema without a composite key"
            );
        }
    }
}

#[test]
fn a_many_to_many_to_a_composite_key_names_a_column_per_key_field() {
    let m2m = json!({ "kind": "relation", "cardinality": "manyToMany", "target": "Tag" });
    let ast = parser::parse(&doc(vec![
        model("Tag", "tag", json!({ "name": text(true) })),
        model(
            "Membership",
            "membership",
            json!({ "org": text_key(), "seat": text_key(), "tags": m2m }),
        ),
    ]))
    .expect("parses");
    let junction = &ast.junction_tables[0];
    let (composite, plain) = if junction.model_a == "Membership" {
        (JunctionSide::A, JunctionSide::B)
    } else {
        (JunctionSide::B, JunctionSide::A)
    };
    assert_eq!(
        junction_side_columns(junction, composite),
        names(&["membership_org", "membership_seat"])
    );
    assert_eq!(junction_side_columns(junction, plain), names(&["tag_id"]));
}

#[test]
fn a_composite_many_to_many_to_itself_is_refused_for_its_clashing_columns() {
    let m2m = json!({ "kind": "relation", "cardinality": "manyToMany", "target": "Membership" });
    let err = parser::parse(&doc(vec![model(
        "Membership",
        "membership",
        json!({ "org": text_key(), "seat": text_key(), "peers": m2m }),
    )]))
    .expect_err("clashing columns");
    assert!(err.to_string().contains("names its key columns"), "{err}");
}

// ─── Refusals ────────────────────────────────────────────────────────────────

#[test]
fn v1_a_wrong_number_of_columns() {
    let one =
        refused(json!({ "membership": link(false, json!({ "foreignKey": "membership_ref" })) }));
    assert_eq!(
        one,
        "Model 'Assignment': relation 'membership' names 1 column (membership_ref), but \
         Membership's primary key has 2 fields (org, seat). Name one column per key field, in \
         that order: columns: [\"\u{2026}\", \"\u{2026}\"]."
    );
    let three =
        refused(json!({ "membership": link(false, json!({ "foreignKeys": ["a", "b", "c"] })) }));
    assert!(three.contains("names 3 columns (a, b, c)"), "{three}");
}

#[test]
fn v2_a_shared_column_of_another_type() {
    let err = refused(json!({
        "org": uuid(true),
        "membership": link(false, json!({ "foreignKeys": ["org", "seat_ref"] })),
    }));
    assert_eq!(
        err,
        "Model 'Assignment': relation 'membership' reuses column 'org' (UUID) to hold \
         Membership.org (TEXT). A shared column must have the key field's type. Change one of \
         them, or name a different column."
    );
}

#[test]
fn v3_a_name_that_is_a_relation_stored_under_another_column() {
    let other = model("Region", "region", json!({ "name": text(true) }));
    let region = json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Region",
                         "annotations": { "db": { "foreignKey": "region_id" } } });
    let fields = json!({
        "region": region,
        "membership": link(false, json!({ "foreignKeys": ["region", "seat_ref"] })),
    });
    let err = parser::parse(&doc(vec![membership(), other, assignment(fields)]))
        .expect_err("refused")
        .to_string();
    assert_eq!(
        err,
        "Model 'Assignment': relation 'membership' names column 'region', but 'region' is a \
         relation field stored in column 'region_id'. Name the column: columns: \
         [\"region_id\", \"seat_ref\"]."
    );
}

#[test]
fn v4_references_on_a_composite_target() {
    let mut rel = link(false, json!({ "foreignKey": "membership_id" }));
    rel["references"] = json!("org");
    assert_eq!(
        refused(json!({ "membership": rel })),
        "Model 'Assignment': relation 'membership' sets references \"org\", but Membership is \
         keyed by (org, seat). A relation to a model with a composite key references the whole \
         key. Remove references."
    );
}

#[test]
fn v5_columns_on_an_inverse_relation() {
    let many = json!({ "kind": "relation", "cardinality": "hasMany", "target": "Assignment",
                       "annotations": { "db": { "foreignKeys": ["a", "b"] } } });
    let err = parser::parse(&doc(vec![
        model("Org", "org", json!({ "members": many })),
        assignment(json!({ "label": text(false) })),
    ]))
    .expect_err("refused")
    .to_string();
    assert_eq!(
        err,
        "Model 'Org': field 'members' sets columns, which only RelatedTo takes. The columns are \
         on the model that holds the link."
    );
}

#[test]
fn v6_a_column_named_twice() {
    let err =
        refused(json!({ "membership": link(false, json!({ "foreignKeys": ["org", "org"] })) }));
    assert_eq!(
        err,
        "Model 'Assignment': relation 'membership' names column 'org' twice. Each key field \
         needs its own column."
    );
}

#[test]
fn v7_required_over_an_optional_shared_column() {
    let err = refused(json!({
        "membership_org": text(false),
        "membership": link(true, json!({ "foreignKey": "membership_id" })),
    }));
    assert_eq!(
        err,
        "Model 'Assignment': relation 'membership' is required, but it shares column \
         'membership_org', which is optional. Make 'membership_org' required, or the relation \
         optional."
    );
}

#[test]
fn v8a_set_null_on_a_required_relation() {
    let mut rel = link(true, json!({ "foreignKey": "membership_id" }));
    rel["onDelete"] = json!("setNull");
    assert_eq!(
        refused(json!({ "membership": rel })),
        "Model 'Assignment': relation 'membership' is required, so deleting a Membership cannot \
         set it to NULL (onDelete: \"setNull\"). Make it optional, or choose \"cascade\" or \
         \"restrict\"."
    );
}

#[test]
fn v8b_set_null_when_every_column_is_shared() {
    let mut rel = link(false, json!({ "foreignKey": "membership_id" }));
    rel["onDelete"] = json!("setNull");
    let err = refused(json!({
        "membership_org": text(true),
        "membership_seat": text(true),
        "membership": rel,
    }));
    assert_eq!(
        err,
        "Model 'Assignment': onDelete \"setNull\" on relation 'membership' would empty only the \
         columns it owns, and it owns none: (membership_org, membership_seat) are declared by \
         other fields. Choose \"cascade\" or \"restrict\"."
    );
}

#[test]
fn v9_an_owner_rule_through_a_composite_relation() {
    let mut owner = membership();
    owner["fields"]["user_id"] = uuid(true);
    owner["annotations"]["platform"] =
        json!({ "access": { "update": { "type": "owner", "field": "user_id" } } });
    let mut child =
        assignment(json!({ "membership": link(false, json!({ "foreignKey": "membership_id" })) }));
    child["annotations"]["platform"] =
        json!({ "access": { "update": { "type": "owner", "field": "membership" } } });
    let err = parser::parse(&doc(vec![owner, child]))
        .expect_err("refused")
        .to_string();
    assert_eq!(
        err,
        "Model 'Assignment': Owner<\"membership\"> reads ownership through a relation to \
         Membership, which has a composite key. That is not supported yet: name the owner column \
         directly."
    );
}

#[test]
fn v10_a_relation_named_like_one_of_its_columns() {
    let err = refused(
        json!({ "membership": link(false, json!({ "foreignKeys": ["membership", "seat_ref"] })) }),
    );
    assert_eq!(
        err,
        "Model 'Assignment': relation 'membership' links through several columns, so its name \
         cannot also be a column of the model. Rename the field or the column."
    );
}
