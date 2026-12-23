//! `options.blockTypes` in the admin config, and `blocks` in the studio config, for blocks nested in
//! blocks and for rich text that allows blocks. Studio reads the same shape a top-level `Blocks`
//! field already gets, so the editor for a nested union is the one for a top-level one.

#[path = "blocks_support/mod.rs"]
mod blocks;

use blocks::{block, blocks, page_schema, rich_text, text};
use serde_json::{json, Value};
use supatype_engine::generator::{studio, typescript::admin};
use supatype_engine::parser;

fn fields_of(config: &Value) -> Vec<Value> {
    config["models"][0]["fields"].as_array().unwrap().clone()
}

fn field<'a>(fields: &'a [Value], name: &str) -> &'a Value {
    fields
        .iter()
        .find(|f| f["name"] == name)
        .unwrap_or_else(|| panic!("no field {name}"))
}

fn schema() -> parser::ast::SchemaAst {
    let action = block("action", &[("label", text(true))]);
    let hero = block(
        "hero",
        &[
            ("heading", text(false)),
            ("actions", blocks(&[action], false)),
            (
                "intro",
                rich_text(&[block("note", &[("text", text(false))])], false),
            ),
        ],
    );
    parser::parse(&page_schema(&[
        ("sections", blocks(std::slice::from_ref(&hero), false)),
        ("body", rich_text(&[hero], false)),
        ("plain", rich_text(&[], false)),
    ]))
    .unwrap()
}

#[test]
fn a_nested_blocks_field_carries_its_own_block_types() {
    let config = admin::generate(&schema()).unwrap();
    let sections = field(&fields_of(&config), "sections").clone();
    let hero = &sections["options"]["blockTypes"][0];
    let actions = hero["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "actions")
        .unwrap();
    assert_eq!(actions["widget"], "blocks");
    assert_eq!(actions["options"]["blockTypes"][0]["name"], "action");
    assert_eq!(
        actions["options"]["blockTypes"][0]["fields"][0]["name"],
        "label"
    );
    assert_eq!(
        actions["options"]["blockTypes"][0]["fields"][0]["localized"],
        true
    );
}

#[test]
fn a_rich_text_field_with_blocks_carries_block_types_at_every_depth() {
    let config = admin::generate(&schema()).unwrap();
    let fields = fields_of(&config);
    let body = field(&fields, "body");
    assert_eq!(body["widget"], "richtext");
    let hero = &body["options"]["blockTypes"][0];
    assert_eq!(hero["name"], "hero");
    let intro = hero["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "intro")
        .unwrap();
    assert_eq!(intro["widget"], "richtext");
    assert_eq!(intro["options"]["blockTypes"][0]["name"], "note");
}

#[test]
fn rich_text_without_blocks_sends_no_options() {
    let config = admin::generate(&schema()).unwrap();
    let fields = fields_of(&config);
    assert!(
        field(&fields, "plain").get("options").is_none(),
        "{}",
        field(&fields, "plain")
    );
}

#[test]
fn the_studio_config_lists_a_documents_blocks_and_nested_fields() {
    let config = studio::generate(&schema()).unwrap();
    let fields = config["models"][0]["fields"].as_array().unwrap().clone();
    let body = field(&fields, "body");
    assert_eq!(body["kind"], "richText");
    assert_eq!(body["blocks"][0]["name"], "hero");
    let nested = body["blocks"][0]["fields"].as_array().unwrap();
    let names: Vec<&Value> = nested.iter().map(|f| &f["name"]).collect();
    assert_eq!(names, [&json!("actions"), &json!("intro")]);
    assert_eq!(nested[1]["blocks"][0]["name"], "note");

    let plain = field(&fields, "plain");
    assert!(plain.get("blocks").is_none(), "{plain}");
    let sections = field(&fields, "sections");
    assert_eq!(
        sections["blocks"][0]["fields"][0]["blocks"][0]["name"],
        "action"
    );
}
