//! What a schema may say about blocks: how deep they nest, where a locale may appear, and that a
//! union names each block once.
//!
//! A `Blocks` field and a rich text field that allows blocks are one level each, and a block's
//! `data` may hold more of either. Every rule here is checked at parse time, so a schema that breaks
//! one is refused before any SQL is written, with the path to the field that breaks it.

#[path = "blocks_support/mod.rs"]
mod blocks;

use blocks::{block, blocks, nested, page_schema, rich_text, text};
use serde_json::json;
use supatype_engine::parser::{self, ast::FieldAst};

fn refusal(fields: &[(&str, serde_json::Value)]) -> String {
    match parser::parse(&page_schema(fields)) {
        Ok(_) => panic!("the schema parsed, but it should have been refused"),
        Err(e) => format!("{e:#}"),
    }
}

fn accepted(fields: &[(&str, serde_json::Value)]) {
    parser::parse(&page_schema(fields)).expect("the schema is allowed");
}

#[test]
fn three_levels_are_allowed_and_a_fourth_is_refused_with_its_path() {
    accepted(&[("sections", nested(3))]);
    let message = refusal(&[("sections", nested(4))]);
    assert!(
        message.contains("Page.sections.inner.inner.inner"),
        "the refusal should name the fourth level's path: {message}"
    );
    assert!(message.contains("4 levels deep"), "{message}");
    assert!(message.contains("limit is 3"), "{message}");
}

#[test]
fn rich_text_with_blocks_counts_as_a_level_inside_blocks() {
    let inner = rich_text(&[block("note", &[("text", text(false))])], false);
    let mid = blocks(&[block("wrap", &[("body", inner.clone())])], false);
    let top = blocks(&[block("outer", &[("mid", mid)])], false);
    accepted(&[("sections", top.clone())]);

    let deeper = blocks(&[block("outer", &[("mid", top)])], false);
    let message = refusal(&[("sections", deeper)]);
    assert!(message.contains("Page.sections.mid.mid.body"), "{message}");

    // The same chain starting from a rich text field is also three levels and no more.
    let doc = rich_text(&[block("cols", &[("cells", nested(2))])], false);
    accepted(&[("body", doc)]);
    let too_deep = rich_text(&[block("cols", &[("cells", nested(3))])], false);
    assert!(refusal(&[("body", too_deep)]).contains("4 levels deep"));
}

#[test]
fn a_localized_field_inside_a_localized_document_is_a_locale_inside_a_locale() {
    let hero = block("hero", &[("heading", text(true))]);
    let message = refusal(&[("body", rich_text(std::slice::from_ref(&hero), true))]);
    assert!(message.contains("Page.body.heading"), "{message}");
    assert!(message.contains("locale inside a locale"), "{message}");

    // One document for every language is the case a localized block field is for.
    accepted(&[("body", rich_text(&[hero], false))]);
}

#[test]
fn a_localized_field_inside_a_localized_blocks_field_is_refused_at_any_depth() {
    let deep = blocks(&[block("card", &[("label", text(true))])], false);
    let wrap = block("wrap", &[("cards", deep)]);
    let message = refusal(&[("sections", blocks(std::slice::from_ref(&wrap), true))]);
    assert!(
        message.contains("Page.sections.cards.label"),
        "the locale inside the nested field should be named: {message}"
    );
    accepted(&[("sections", blocks(&[wrap], false))]);
}

#[test]
fn a_nested_blocks_field_with_no_blocks_is_refused_but_a_top_level_one_stays_loose() {
    accepted(&[("anything", blocks(&[], false))]);
    let empty = blocks(&[], false);
    let message = refusal(&[(
        "sections",
        blocks(&[block("wrap", &[("inner", empty)])], false),
    )]);
    assert!(message.contains("Page.sections.inner"), "{message}");
    assert!(message.contains("no blocks"), "{message}");
}

#[test]
fn a_union_may_name_a_block_once() {
    let twice = [
        block("hero", &[]),
        block("hero", &[("heading", text(false))]),
    ];
    let message = refusal(&[("sections", blocks(&twice, false))]);
    assert!(message.contains("'hero' twice"), "{message}");

    let in_document = refusal(&[("body", rich_text(&twice, false))]);
    assert!(in_document.contains("Page.body"), "{in_document}");

    let nested_twice = block("wrap", &[("inner", blocks(&twice, false))]);
    let message = refusal(&[("sections", blocks(&[nested_twice], false))]);
    assert!(message.contains("Page.sections.inner"), "{message}");
}

fn with_preview(preview: serde_json::Value) -> serde_json::Value {
    let mut leaf = block("leaf", &[("title", text(false))]);
    leaf["preview"] = preview;
    blocks(
        &[block("wrap", &[("inner", blocks(&[leaf], false))])],
        false,
    )
}

#[test]
fn a_preview_is_checked_at_every_depth() {
    accepted(&[("sections", with_preview(json!({ "title": "title" })))]);
    let message = refusal(&[("sections", with_preview(json!({ "title": "missing" })))]);
    assert!(message.contains("Page.sections.inner"), "{message}");
    assert!(message.contains("'missing'"), "{message}");

    let in_document = {
        let mut leaf = block("leaf", &[("title", text(false))]);
        leaf["preview"] = json!({ "media": "title" });
        rich_text(&[leaf], false)
    };
    assert!(refusal(&[("body", in_document)]).contains("not an image field"));
}

#[test]
fn a_rich_text_field_keeps_its_blocks_through_parse_and_serialisation() {
    let hero = block("hero", &[("heading", text(false))]);
    let ast = parser::parse(&page_schema(&[
        ("body", rich_text(&[hero], false)),
        ("plain", rich_text(&[], false)),
    ]))
    .unwrap();
    let page = ast.models.iter().find(|m| m.name == "Page").unwrap();
    let FieldAst::RichText(body) = &page.fields["body"] else {
        panic!("body should be rich text")
    };
    assert_eq!(body.blocks.len(), 1);
    assert_eq!(body.blocks[0].name, "hero");

    let again = serde_json::to_value(&page.fields["body"]).unwrap();
    assert_eq!(again["blocks"][0]["name"], "hero");
    let plain = serde_json::to_value(&page.fields["plain"]).unwrap();
    assert!(
        plain.get("blocks").is_none(),
        "plain rich text must serialise as it always did: {plain}"
    );

    let back: FieldAst = serde_json::from_value(again).unwrap();
    assert!(matches!(back, FieldAst::RichText(f) if f.blocks.len() == 1));
}

#[test]
fn a_localized_field_directly_in_a_localized_blocks_field_is_still_allowed() {
    // What the extractor writes today for `Localized<Blocks<...>>`: refusing it would break every
    // schema that already has one. Only a localized field deeper than that is a locale in a locale.
    let hero = block("hero", &[("heading", text(true))]);
    accepted(&[("sections", blocks(&[hero], true))]);
}
