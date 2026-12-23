//! What `database.ts` and the client augmentation say a rich text column that allows blocks holds,
//! and what a `Blocks` field nested in a block holds.
//!
//! A rich text document with no declared blocks is `RichText`, as before. One that allows blocks is
//! `RichText<Union>`, so a block node's `block` is the union and reading `block.type` narrows
//! `block.data`.

#[path = "blocks_support/mod.rs"]
mod blocks;

use blocks::{block, blocks, page_schema, rich_text, text};
use supatype_engine::generator::typescript::{augmentation, types};
use supatype_engine::parser;

fn both(fields: &[(&str, serde_json::Value)]) -> [String; 2] {
    let ast = parser::parse(&page_schema(fields)).expect("schema parses");
    [
        types::generate(&ast).expect("types generate"),
        augmentation::generate(&ast).expect("augmentation generates"),
    ]
}

const HERO: &str = "{ type: \"hero\"; data: { heading?: string } }";

fn hero() -> serde_json::Value {
    block("hero", &[("heading", text(false))])
}

#[test]
fn rich_text_with_blocks_is_typed_with_its_union() {
    for src in both(&[("body", rich_text(&[hero()], false))]) {
        assert!(
            src.contains(&format!("body?: RichText<{HERO}> | string | null"))
                || src.contains(&format!("body: RichText<{HERO}> | null")),
            "{src}"
        );
        assert!(src.contains("export type RichText<B extends"), "{src}");
        assert!(src.contains("SerializedSupatypeBlockNode<B>"), "{src}");
        assert!(src.contains("SerializedLexicalNode,"), "{src}");
    }
}

#[test]
fn a_localized_document_with_blocks_is_a_locale_map_of_that_document() {
    let types = &both(&[("body", rich_text(&[hero()], true))])[0];
    assert!(
        types.contains(&format!("LocalizedValue<RichText<{HERO}>")),
        "{types}"
    );
}

#[test]
fn plain_rich_text_is_typed_as_it_always_was() {
    for src in both(&[("body", rich_text(&[], false))]) {
        assert!(src.contains("body: RichText | null"), "{src}");
        assert!(
            src.contains("export type RichText = SerializedEditorState\n"),
            "{src}"
        );
        assert!(!src.contains("SerializedSupatypeBlockNode"), "{src}");
    }
}

#[test]
fn a_nested_blocks_field_is_typed_as_its_own_union() {
    let leaf = block("leaf", &[("title", text(false))]);
    let inner = blocks(&[leaf], false);
    let wrap = block(
        "wrap",
        &[("inner", inner), ("note", rich_text(&[hero()], false))],
    );
    for src in both(&[("sections", blocks(&[wrap], false))]) {
        let expected = "sections: ({ type: \"wrap\"; data: { inner?: ({ type: \"leaf\"; data: { title?: string } })[]; note?: RichText<{ type: \"hero\"; data: { heading?: string } }> } })[] | null";
        assert!(src.contains(expected), "missing `{expected}` in:\n{src}");
        // A rich text field with blocks nested in a block still names the alias it needs.
        assert!(src.contains("export type RichText<B extends"), "{src}");
    }
}

#[test]
fn the_seed_file_declares_the_localized_alias_it_uses() {
    use supatype_engine::generator::typescript::seed;
    let hero = block("hero", &[("heading", text(true))]);
    let ast = parser::parse(&page_schema(&[("sections", blocks(&[hero], false))])).unwrap();
    let out = seed::generate(&ast).expect("seed builder generates");
    assert!(out.contains("LocalizedValue<string>"), "{out}");
    assert!(
        out.contains("type LocalizedValue<T> = { [locale: string]: T }"),
        "the seed file uses LocalizedValue without declaring it:\n{out}"
    );

    let plain = parser::parse(&page_schema(&[("title", text(false))])).unwrap();
    let out = seed::generate(&plain).expect("seed builder generates");
    assert!(
        !out.contains("LocalizedValue"),
        "an unused alias must not be emitted:\n{out}"
    );
}
