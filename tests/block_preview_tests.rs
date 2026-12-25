//! Preview hints on a block definition: which of a block's fields Studio shows on its card.
//!
//! The hint is read from the schema AST, checked against the fields the block declares, and sent
//! to Studio in `admin-config.json` and the studio config. A block without a hint sends nothing
//! new, so existing output does not move.

use serde_json::{json, Value};
use supatype_engine::generator::{studio, typescript::admin};
use supatype_engine::parser;
use supatype_engine::parser::ast::FieldAst;

fn text(localized: bool) -> Value {
    json!({ "kind": "text", "pgType": if localized { "JSONB" } else { "TEXT" },
            "required": false, "unique": false, "localized": localized })
}

fn schema_with_block(preview: Option<Value>) -> String {
    let mut hero = json!({
        "name": "hero",
        "fields": {
            "heading": text(true),
            "kicker": text(false),
            "count": { "kind": "integer", "pgType": "INTEGER", "required": false, "unique": false },
            "tone": { "kind": "enum", "pgType": "TEXT", "required": false, "unique": false,
                      "values": ["warm", "cool"] },
            "photo": { "kind": "image", "pgType": "JSONB", "required": false, "bucket": "media" },
            "body": { "kind": "richText", "pgType": "JSONB", "required": false, "unique": false }
        }
    });
    if let Some(preview) = preview {
        hero["preview"] = preview;
    }
    json!({
        "astVersion": 2,
        "models": [{
            "name": "Page",
            "annotations": { "db": { "tableName": "page" } },
            "fields": {
                "id": { "kind": "uuid", "required": true, "primaryKey": true },
                "body": { "kind": "blocks", "required": false, "blocks": [hero] }
            }
        }]
    })
    .to_string()
}

fn refusal(preview: Value) -> String {
    parser::parse(&schema_with_block(Some(preview)))
        .expect_err("the hint should be refused")
        .to_string()
}

fn first_block(ast: &parser::ast::SchemaAst) -> parser::ast::BlockDefinitionAst {
    let page = ast.models.iter().find(|m| m.name == "Page").unwrap();
    match &page.fields["body"] {
        FieldAst::Blocks(b) => b.blocks[0].clone(),
        other => panic!("expected blocks, got {other:?}"),
    }
}

#[test]
fn a_hint_survives_parse_and_serialisation() {
    let ast = parser::parse(&schema_with_block(Some(
        json!({ "title": "heading", "subtitle": "kicker", "media": "photo" }),
    )))
    .unwrap();
    let preview = first_block(&ast).preview.expect("preview kept");
    assert_eq!(preview.title.as_deref(), Some("heading"));
    assert_eq!(preview.subtitle.as_deref(), Some("kicker"));
    assert_eq!(preview.media.as_deref(), Some("photo"));

    let again = serde_json::to_value(first_block(&ast)).unwrap();
    assert_eq!(
        again["preview"],
        json!({ "title": "heading", "subtitle": "kicker", "media": "photo" })
    );
}

#[test]
fn a_block_without_a_hint_has_none_and_serialises_none() {
    let ast = parser::parse(&schema_with_block(None)).unwrap();
    let block = first_block(&ast);
    assert!(block.preview.is_none());
    assert!(serde_json::to_value(block)
        .unwrap()
        .get("preview")
        .is_none());
}

#[test]
fn a_partial_hint_leaves_the_other_keys_out() {
    let ast = parser::parse(&schema_with_block(Some(json!({ "title": "heading" })))).unwrap();
    let again = serde_json::to_value(first_block(&ast)).unwrap();
    assert_eq!(again["preview"], json!({ "title": "heading" }));
}

#[test]
fn text_like_fields_and_an_image_are_accepted() {
    for preview in [
        json!({ "title": "heading" }),
        json!({ "title": "kicker", "subtitle": "count" }),
        json!({ "subtitle": "tone", "media": "photo" }),
    ] {
        parser::parse(&schema_with_block(Some(preview.clone())))
            .unwrap_or_else(|e| panic!("{preview} should be accepted: {e}"));
    }
}

#[test]
fn a_hint_naming_an_undeclared_field_is_refused() {
    let message = refusal(json!({ "title": "headline" }));
    assert!(message.contains("block 'hero'"), "{message}");
    assert!(message.contains("preview.title 'headline'"), "{message}");
    assert!(message.contains("declares no field"), "{message}");
}

#[test]
fn media_naming_a_field_that_is_not_an_image_is_refused() {
    let message = refusal(json!({ "media": "heading" }));
    assert!(message.contains("block 'hero'"), "{message}");
    assert!(message.contains("preview.media 'heading'"), "{message}");
    assert!(message.contains("not an image field"), "{message}");
}

#[test]
fn title_or_subtitle_naming_a_field_that_is_not_text_like_is_refused() {
    for (key, named) in [("title", "photo"), ("subtitle", "body")] {
        let message = refusal(json!({ key: named }));
        assert!(message.contains("block 'hero'"), "{message}");
        assert!(
            message.contains(&format!("preview.{key} '{named}'")),
            "{message}"
        );
        assert!(message.contains("not a text-like field"), "{message}");
    }
}

fn admin_block(ast: &parser::ast::SchemaAst) -> Value {
    let config = admin::generate(ast).unwrap();
    config["models"][0]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "body")
        .unwrap()["options"]["blockTypes"][0]
        .clone()
}

#[test]
fn the_admin_config_carries_a_hint_on_its_block_type() {
    let ast = parser::parse(&schema_with_block(Some(
        json!({ "title": "heading", "media": "photo" }),
    )))
    .unwrap();
    assert_eq!(
        admin_block(&ast)["preview"],
        json!({ "title": "heading", "media": "photo" })
    );
}

#[test]
fn the_admin_config_without_a_hint_has_no_preview_key() {
    let ast = parser::parse(&schema_with_block(None)).unwrap();
    let block = admin_block(&ast);
    assert!(block.as_object().unwrap().get("preview").is_none());
    let mut keys: Vec<&String> = block.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["fields", "icon", "label", "name"]);
}

fn studio_block(ast: &parser::ast::SchemaAst) -> Value {
    let config = studio::generate(ast).unwrap();
    find_blocks(&config).expect("a blocks field in the studio config")[0].clone()
}

fn find_blocks(value: &Value) -> Option<&Vec<Value>> {
    match value {
        Value::Object(map) => {
            if map.get("kind") == Some(&json!("blocks")) {
                return map.get("blocks").and_then(Value::as_array);
            }
            map.values().find_map(find_blocks)
        }
        Value::Array(items) => items.iter().find_map(find_blocks),
        _ => None,
    }
}

#[test]
fn the_studio_config_carries_a_hint_and_omits_it_when_absent() {
    let hinted = parser::parse(&schema_with_block(Some(json!({ "subtitle": "kicker" })))).unwrap();
    assert_eq!(
        studio_block(&hinted)["preview"],
        json!({ "subtitle": "kicker" })
    );

    let plain = parser::parse(&schema_with_block(None)).unwrap();
    let block = studio_block(&plain);
    assert!(block.as_object().unwrap().get("preview").is_none());
    assert_eq!(
        block,
        json!({ "name": "hero", "label": "Hero", "icon": null })
    );
}
