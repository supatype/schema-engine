//! A relation to a model keyed by several fields in `admin-config.json`.
//!
//! No single column holds the link, so the entry is named after the field and lists every link
//! column with the target key field it holds and whether the model declares it itself. A
//! many-to-many whose side is composite names that side's junction columns as a list.

use serde_json::{json, Value};
use supatype_engine::generator::typescript::admin;
use supatype_engine::parser;

fn text_key() -> Value {
    json!({ "kind": "text", "primaryKey": true, "naturalKey": true, "required": true })
}

fn model(name: &str, table: &str, fields: Value) -> Value {
    json!({ "name": name, "fields": fields, "annotations": { "db": { "tableName": table } } })
}

fn membership(extra: Value) -> Value {
    let mut fields = json!({ "org": text_key(), "seat": text_key() });
    for (name, field) in extra.as_object().expect("fields are an object") {
        fields[name] = field.clone();
    }
    model("Membership", "membership", fields)
}

fn config(models: Vec<Value>) -> Value {
    let ast = parser::parse(&json!({ "astVersion": 2, "models": models }).to_string())
        .expect("the schema parses");
    admin::generate(&ast).expect("admin config generates")
}

fn entry<'a>(config: &'a Value, model: &str, name: &str) -> &'a Value {
    let model = config["models"]
        .as_array()
        .and_then(|all| all.iter().find(|m| m["name"] == model))
        .unwrap_or_else(|| panic!("no model {model} in {config}"));
    model["fields"]
        .as_array()
        .and_then(|all| all.iter().find(|f| f["name"] == name))
        .unwrap_or_else(|| panic!("no field {name} in {model}"))
}

fn link(db: Value) -> Value {
    json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Membership",
            "required": false, "annotations": { "db": db } })
}

#[test]
fn a_belongs_to_a_two_field_key_lists_every_link_column() {
    let assignment = model(
        "Assignment",
        "assignment",
        json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true },
                "org": { "kind": "text", "required": true },
                "membership": link(json!({ "foreignKeys": ["org", "membership_seat"] })) }),
    );
    let config = config(vec![membership(json!({})), assignment]);
    let field = entry(&config, "Assignment", "membership");
    assert_eq!(
        field["options"],
        json!({ "target": "membership", "cardinality": "belongsTo",
                "keyColumns": [
                    { "column": "org", "references": "org", "shared": true },
                    { "column": "membership_seat", "references": "seat", "shared": false } ] })
    );
}

#[test]
fn a_one_field_target_keeps_its_foreign_key_option() {
    let author = model(
        "Author",
        "author",
        json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true } }),
    );
    let post = model(
        "Post",
        "post",
        json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true },
                "author": { "kind": "relation", "cardinality": "belongsTo", "target": "Author",
                            "required": false } }),
    );
    let config = config(vec![author, post]);
    let field = entry(&config, "Post", "author_id");
    assert_eq!(field["options"]["foreignKey"], json!("author_id"));
    assert!(field["options"].get("keyColumns").is_none());
}

#[test]
fn a_many_to_many_with_a_composite_side_names_that_sides_junction_columns() {
    let tags = json!({ "kind": "relation", "cardinality": "manyToMany", "target": "Tag" });
    let tag = model(
        "Tag",
        "tag",
        json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true } }),
    );
    let config = config(vec![membership(json!({ "tags": tags })), tag]);
    let field = entry(&config, "Membership", "tags");
    let options = &field["options"];
    assert_eq!(
        options["localKeys"],
        json!(["membership_org", "membership_seat"])
    );
    assert!(options.get("localKey").is_none(), "{options}");
    assert_eq!(options["foreignKey"], json!("tag_id"));
    assert!(options.get("foreignKeys").is_none(), "{options}");
}

fn composite_ast() -> parser::ast::SchemaAst {
    let assignment = model(
        "Assignment",
        "assignment",
        json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true },
                "org": { "kind": "text", "required": true },
                "membership": link(json!({ "foreignKeys": ["org", "membership_seat"] })) }),
    );
    let models = vec![membership(json!({})), assignment];
    parser::parse(&json!({ "astVersion": 2, "models": models }).to_string()).expect("parses")
}

#[test]
fn the_openapi_schema_lists_the_columns_the_relation_creates() {
    let spec = supatype_engine::generator::openapi::generate(&composite_ast()).expect("generates");
    let properties = &spec["components"]["schemas"]["Assignment"]["properties"];
    assert!(properties.get("membership_seat").is_some(), "{properties}");
    assert!(properties.get("membership").is_none(), "{properties}");
    assert_eq!(
        properties["org"]["type"],
        json!("string"),
        "org stays the model's own field"
    );
}

#[test]
fn the_studio_schema_view_adds_the_columns_only_for_a_composite_relation() {
    let view = supatype_engine::generator::studio::generate(&composite_ast()).expect("generates");
    let text = view.to_string();
    assert!(
        text.contains(r#""foreignKeys":["org","membership_seat"]"#),
        "{text}"
    );
    assert!(
        text.contains(r#""referencedColumns":["org","seat"]"#),
        "{text}"
    );
}

#[test]
fn the_openapi_link_column_is_typed_from_its_key_field_and_nullable_only_when_optional() {
    let seat = json!({ "kind": "integer", "primaryKey": true, "required": true });
    let target = model(
        "Membership",
        "membership",
        json!({ "org": text_key(), "seat": seat }),
    );
    let user = |required: bool| {
        let link = json!({ "kind": "relation", "cardinality": "belongsTo", "target": "Membership",
                           "required": required,
                           "annotations": { "db": { "foreignKeys": ["org", "membership_seat"] } } });
        let fields = json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true },
                             "org": { "kind": "text", "required": true }, "membership": link });
        model("Assignment", "assignment", fields)
    };
    for required in [true, false] {
        let doc = json!({ "astVersion": 2, "models": [target.clone(), user(required)] });
        let ast = parser::parse(&doc.to_string()).expect("parses");
        let spec = supatype_engine::generator::openapi::generate(&ast).expect("generates");
        let column = &spec["components"]["schemas"]["Assignment"]["properties"]["membership_seat"];
        assert_eq!(column["type"], json!("integer"), "{column}");
        assert_eq!(column.get("nullable").is_some(), !required, "{column}");
    }
}
