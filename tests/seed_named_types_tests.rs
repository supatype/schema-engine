//! The seed file stands alone: it imports only from the runtime and declares what it names. A block
//! field typed `Button`, `StorageReference` or `Json` in `database.ts` is the same name in the seed
//! file's block entries, so the seed file has to declare each one it uses (TS2304 otherwise).

#[path = "blocks_support/mod.rs"]
mod blocks;

use blocks::{block, blocks, page_schema, text};
use serde_json::{json, Value};
use supatype_engine::generator::typescript::{seed, types};
use supatype_engine::parser;

fn field(kind: &str, extra: Value) -> Value {
    let mut f = json!({ "kind": kind, "required": false });
    if let (Some(base), Some(add)) = (f.as_object_mut(), extra.as_object()) {
        base.extend(add.clone());
    }
    f
}

/// A `Page` whose `sections` blocks carry one field of each kind that names a shared type.
fn every_named_type() -> String {
    let hero = block(
        "hero",
        &[
            ("cta", field("button", json!({ "pgType": "JSONB" }))),
            (
                "photo",
                field("image", json!({ "pgType": "JSONB", "bucket": "photos" })),
            ),
            (
                "attachment",
                field("file", json!({ "pgType": "JSONB", "bucket": "files" })),
            ),
            ("extra", field("json", json!({ "pgType": "JSONB" }))),
            (
                "where",
                field(
                    "geo",
                    json!({ "pgType": "GEOGRAPHY", "geoType": "point", "srid": 4326 }),
                ),
            ),
        ],
    );
    page_schema(&[("sections", blocks(&[hero], false))])
}

fn seed_of(schema: &str) -> String {
    seed::generate(&parser::parse(schema).expect("schema parses")).expect("seed generates")
}

#[test]
fn the_seed_file_declares_every_named_type_its_blocks_use() {
    let out = seed_of(&every_named_type());
    for used in ["cta?: Button", "photo?: StorageReference", "extra?: Json"] {
        assert!(
            out.contains(used),
            "the block entries should say `{used}`:\n{out}"
        );
    }
    for declared in [
        "\ntype Button = {",
        "\ntype ButtonTarget = ",
        "\ntype StorageReference = {",
        "\ntype Json =",
    ] {
        assert!(
            out.contains(declared),
            "the seed file names a type it never declares, missing `{}`:\n{out}",
            declared.trim()
        );
    }
}

#[test]
fn the_seed_declarations_are_the_ones_database_ts_exports() {
    let schema = every_named_type();
    let seed = seed_of(&schema);
    let database = types::generate(&parser::parse(&schema).unwrap()).unwrap();
    let database = database.replace("export type ", "type ");
    for name in ["Json", "ButtonTarget", "Button", "StorageReference"] {
        let start = seed
            .find(&format!("type {name} "))
            .unwrap_or_else(|| panic!("no `type {name}` in the seed file:\n{seed}"));
        let body = &seed[start..];
        let body = &body[..body.find("\n\n").unwrap_or(body.len())];
        assert!(
            database.contains(body),
            "the seed file's `{name}` differs from database.ts:\n{body}\n---\n{database}"
        );
    }
}

#[test]
fn a_seed_file_declares_no_named_type_its_schema_does_not_use() {
    let schema = page_schema(&[(
        "sections",
        blocks(&[block("note", &[("text", text(false))])], false),
    )]);
    let out = seed_of(&schema);
    for name in ["Button", "ButtonTarget", "StorageReference", "Json"] {
        assert!(
            !out.contains(&format!("type {name} ")),
            "an unused type fails `noUnusedLocals`: `{name}`\n{out}"
        );
    }
}
