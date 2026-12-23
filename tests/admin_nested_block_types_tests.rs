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

fn block_field<'a>(blocks_field: &'a Value, block: usize, name: &str) -> &'a Value {
    blocks_field["options"]["blockTypes"][block]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == name)
        .unwrap_or_else(|| panic!("no block field {name}"))
}

/// A localised `Blocks` stores one array per locale, so what its blocks hold is a plain value. A
/// project from before 0.7.0 still declares a localised field there (tolerated), and Studio must
/// not be told to render it as a second locale map.
#[test]
fn a_field_directly_inside_a_localised_blocks_is_not_localised() {
    let hero = block("hero", &[("heading", text(true)), ("tag", text(false))]);
    let schema = parser::parse(&page_schema(&[("sections", blocks(&[hero], true))])).unwrap();
    let config = admin::generate(&schema).unwrap();
    let fields = fields_of(&config);
    let sections = field(&fields, "sections");
    assert_eq!(sections["localized"], true);
    let heading = block_field(sections, 0, "heading");
    assert_eq!(heading["localized"], false, "{heading}");
    assert!(heading.get("defaultLocale").is_none(), "{heading}");
}

/// In a rich text document for every language, a localised block field is stored `{ en, de }`, so
/// it stays localised for Studio; a nested field is localised on its own account only.
#[test]
fn a_localised_block_field_in_a_shared_rich_text_document_stays_localised() {
    let hero = block("hero", &[("heading", text(true))]);
    let schema = parser::parse(&page_schema(&[("body", rich_text(&[hero], false))])).unwrap();
    let config = admin::generate(&schema).unwrap();
    let fields = fields_of(&config);
    let heading = block_field(field(&fields, "body"), 0, "heading");
    assert_eq!(heading["localized"], true, "{heading}");
    assert_eq!(heading["defaultLocale"], "en");
}

/// A block with no declared label is labelled from its name in both configs, so Studio shows the
/// same title wherever it reads it from.
#[test]
fn the_admin_and_studio_configs_label_a_block_alike() {
    let hero = block("heroBanner", &[("heading", text(false))]);
    let schema = parser::parse(&page_schema(&[("sections", blocks(&[hero], false))])).unwrap();
    let admin_config = admin::generate(&schema).unwrap();
    let admin_fields = fields_of(&admin_config);
    let studio_config = studio::generate(&schema).unwrap();
    let studio_fields = fields_of(&studio_config);
    let in_admin = &field(&admin_fields, "sections")["options"]["blockTypes"][0];
    let in_studio = &field(&studio_fields, "sections")["blocks"][0];
    assert_eq!(in_admin["label"], "Hero banner");
    for key in ["name", "label", "icon"] {
        assert_eq!(in_admin[key], in_studio[key], "{key}");
    }
}
