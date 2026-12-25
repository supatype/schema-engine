//! Schema builders for the block suites: a `Page` model whose fields hold blocks, with blocks
//! nested in blocks and rich text that allows blocks.

#![allow(dead_code)]

use serde_json::{json, Map, Value};

/// A text field as a block declares it.
pub fn text(localized: bool) -> Value {
    json!({ "kind": "text", "pgType": if localized { "JSONB" } else { "TEXT" },
            "required": false, "unique": false, "localized": localized })
}

/// A block of `name` with the given fields.
pub fn block(name: &str, fields: &[(&str, Value)]) -> Value {
    let map: Map<String, Value> = fields
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    json!({ "name": name, "fields": map })
}

/// A `Blocks` field holding `blocks`.
pub fn blocks(blocks: &[Value], localized: bool) -> Value {
    json!({ "kind": "blocks", "required": false, "localized": localized, "blocks": blocks })
}

/// A rich text field that allows `blocks`; with none it is plain rich text.
pub fn rich_text(blocks: &[Value], localized: bool) -> Value {
    let mut field = json!({ "kind": "richText", "pgType": "JSONB", "required": false,
                            "unique": false, "localized": localized });
    if !blocks.is_empty() {
        field["blocks"] = json!(blocks);
    }
    field
}

/// The schema text of a `Page` model with the given fields besides its key.
pub fn page_schema(fields: &[(&str, Value)]) -> String {
    let mut all = Map::new();
    all.insert(
        "id".into(),
        json!({ "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } }),
    );
    for (name, field) in fields {
        all.insert((*name).to_string(), field.clone());
    }
    json!({
        "astVersion": 2,
        "locales": ["en", "de"],
        "defaultLocale": "en",
        "models": [{
            "name": "Page",
            "fields": all,
            "options": { "timestamps": false, "softDelete": false },
            "annotations": { "db": { "tableName": "pages", "indexes": [] },
                             "platform": { "access": {} } }
        }]
    })
    .to_string()
}

/// Blocks nested `levels` deep, each level a `Blocks` field named `inner` inside one block.
pub fn nested(levels: usize) -> Value {
    let mut field = blocks(&[block("leaf", &[("title", text(false))])], false);
    for _ in 1..levels {
        field = blocks(&[block("wrap", &[("inner", field)])], false);
    }
    field
}
