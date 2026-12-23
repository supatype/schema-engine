//! The generated validators, applied to a real Postgres and fed values that break them one at a time.
//!
//! The text of a validator says nothing about whether Postgres accepts it or what it refuses, and
//! `jsonb_array_elements` on an object raises where a guard was meant to answer false. So this suite
//! pushes a schema through the engine and writes rows: first values that match the declaration, at
//! every level, then values that do not, each one wrong in a single way.

#[path = "blocks_support/mod.rs"]
mod blocks;
mod common;

use blocks::{block, blocks, page_schema, rich_text, text};
use serde_json::{json, Value};
use supatype_engine::parser;

/// `sections` nests a blocks field in a block, which nests rich text with blocks in a block;
/// `body` is a document with blocks; `body_i18n` is a document per language; `loose` is a blocks
/// field with no union, which stays unconstrained. One union names a block with a quote in it.
fn schema() -> String {
    let note = block("note", &[("text", text(false))]);
    let action = block("action", &[("label", text(false))]);
    let hero = block(
        "hero",
        &[
            ("heading", text(false)),
            ("actions", blocks(std::slice::from_ref(&action), false)),
            ("intro", rich_text(std::slice::from_ref(&note), false)),
        ],
    );
    let callout = block(
        "callout",
        &[
            ("items", blocks(&[action], false)),
            (
                "extra",
                json!({ "kind": "json", "pgType": "JSONB", "required": false, "unique": false }),
            ),
        ],
    );
    page_schema(&[
        (
            "sections",
            blocks(&[hero, block("divider", &[]), block("it's", &[])], false),
        ),
        ("body", rich_text(&[callout], false)),
        ("body_i18n", rich_text(&[note], true)),
        ("loose", blocks(&[], false)),
    ])
}

async fn push(pool: &sqlx::PgPool, schema_text: &str) -> anyhow::Result<()> {
    common::push(pool, &parser::parse(schema_text).unwrap())
        .await
        .map(|_| ())
}

/// Whether `column` accepts `value` (a JSON value, or `None` for SQL `NULL`) on a fresh row.
async fn accepts(pool: &sqlx::PgPool, column: &str, value: Option<&Value>) -> bool {
    let sql = format!("INSERT INTO public.pages (\"{column}\") VALUES ($1::jsonb)");
    let result = sqlx::query(&sql)
        .bind(value.map(Value::to_string))
        .execute(pool)
        .await;
    match result {
        Ok(_) => true,
        Err(e) => {
            let message = e.to_string();
            assert!(
                message.contains("check constraint"),
                "a refusal should be the CHECK, not a SQL error from the validator: {message}"
            );
            false
        }
    }
}

fn doc(children: Vec<Value>) -> Value {
    json!({ "root": { "type": "root", "version": 1, "children": children } })
}

fn block_node(entry: Value) -> Value {
    json!({ "type": "supatype-block", "version": 1, "block": entry })
}

fn entry(kind: &str, data: Value) -> Value {
    json!({ "type": kind, "data": data })
}

#[tokio::test]
async fn a_blocks_column_takes_what_its_union_declares_and_nothing_else() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema()).await.expect("the schema applies");
        let valid = [
            json!([]),
            json!([entry("divider", json!({}))]),
            json!([entry("it's", json!({}))]),
            json!([entry("hero", json!({ "heading": "Hi" }))]),
            json!([entry(
                "hero",
                json!({ "actions": [entry("action", json!({ "label": "Go" }))] })
            )]),
            json!([entry("hero", json!({ "actions": null, "intro": null }))]),
            json!([entry(
                "hero",
                json!({ "intro": doc(vec![block_node(entry("note", json!({})))]) })
            )]),
        ];
        for value in valid {
            assert!(
                accepts(&pool, "sections", Some(&value)).await,
                "should accept {value}"
            );
        }
        assert!(accepts(&pool, "sections", None).await, "SQL NULL passes");
        assert!(
            accepts(&pool, "sections", Some(&Value::Null)).await,
            "JSON null passes"
        );

        let invalid = [
            json!({ "type": "divider", "data": {} }),
            json!("text"),
            json!([42]),
            json!([["divider"]]),
            json!([{ "data": {} }]),
            json!([{ "type": 7, "data": {} }]),
            json!([{ "type": "divider" }]),
            json!([{ "type": "divider", "data": [] }]),
            json!([entry("nope", json!({}))]),
            json!([entry("divider", json!({})), entry("nope", json!({}))]),
            json!([entry("hero", json!({ "actions": { "type": "action" } }))]),
            json!([entry(
                "hero",
                json!({ "actions": [entry("hero", json!({}))] })
            )]),
            json!([entry(
                "hero",
                json!({ "actions": [entry("action", json!([]))] })
            )]),
            json!([entry(
                "hero",
                json!({ "intro": doc(vec![block_node(entry("action", json!({})))]) })
            )]),
        ];
        for value in invalid {
            assert!(
                !accepts(&pool, "sections", Some(&value)).await,
                "should refuse {value}"
            );
        }
        assert!(
            accepts(
                &pool,
                "loose",
                Some(&json!([{ "type": "anything", "data": 1 }]))
            )
            .await
        );
    })
    .await;
}

#[tokio::test]
async fn a_document_is_checked_at_every_block_node_and_only_those() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema()).await.expect("the schema applies");
        let paragraph = json!({ "type": "paragraph", "version": 1, "children": [
            { "type": "text", "version": 1, "text": "hello" }] });
        let list = |inner: Vec<Value>| {
            json!({ "type": "list", "version": 1, "children": [
            { "type": "listitem", "version": 1, "children": inner }] })
        };
        let good = block_node(entry(
            "callout",
            json!({ "items": [entry("action", json!({}))] }),
        ));
        // Text and unknown node types are not blocks, and a block's own data is judged by its field.
        let foreign = json!({ "type": "supatype-block", "block": { "type": "zzz" } });
        let carries_foreign = block_node(entry(
            "callout",
            json!({
                "extra": doc(vec![foreign.clone()]),
                "items": [],
            }),
        ));

        let valid = [
            doc(vec![]),
            doc(vec![paragraph.clone()]),
            doc(vec![paragraph.clone(), good.clone(), paragraph.clone()]),
            doc(vec![list(vec![good.clone()])]),
            doc(vec![carries_foreign]),
            json!({ "root": { "type": "root", "version": 1 } }),
            json!("prose"),
        ];
        for value in valid {
            assert!(
                accepts(&pool, "body", Some(&value)).await,
                "should accept {value}"
            );
        }
        assert!(accepts(&pool, "body", None).await, "SQL NULL passes");

        let invalid = [
            doc(vec![json!({ "type": "supatype-block", "version": 1 })]),
            doc(vec![block_node(json!("callout"))]),
            doc(vec![block_node(entry("nope", json!({})))]),
            doc(vec![block_node(json!({ "type": "callout", "data": [] }))]),
            doc(vec![block_node(entry(
                "callout",
                json!({ "items": [entry("callout", json!({}))] }),
            ))]),
            doc(vec![
                paragraph.clone(),
                block_node(entry("nope", json!({}))),
            ]),
            doc(vec![list(vec![block_node(entry("nope", json!({})))])]),
            doc(vec![list(vec![list(vec![block_node(entry(
                "nope",
                json!({}),
            ))])])]),
        ];
        for value in invalid {
            assert!(
                !accepts(&pool, "body", Some(&value)).await,
                "should refuse {value}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn a_localized_document_is_checked_in_every_language() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema()).await.expect("the schema applies");
        let note = block_node(entry("note", json!({ "text": "x" })));
        let bad = block_node(entry("nope", json!({})));
        let valid = [
            json!({ "en": doc(vec![note.clone()]), "de": doc(vec![note.clone()]) }),
            json!({ "en": doc(vec![]), "de": null }),
            json!({}),
        ];
        for value in valid {
            assert!(
                accepts(&pool, "body_i18n", Some(&value)).await,
                "should accept {value}"
            );
        }
        let invalid = [
            json!({ "en": doc(vec![note.clone()]), "de": doc(vec![bad.clone()]) }),
            json!({ "en": doc(vec![bad]), "de": doc(vec![note]) }),
        ];
        for value in invalid {
            assert!(
                !accepts(&pool, "body_i18n", Some(&value)).await,
                "should refuse {value}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn a_check_added_over_existing_rows_is_validated_and_a_bad_row_refuses_the_push() {
    common::with_integration_pool(|pool| async move {
        let plain = page_schema(&[("body", rich_text(&[], false))]);
        push(&pool, &plain).await.expect("plain rich text applies");
        let bad = doc(vec![block_node(entry("hero", json!({})))]);
        sqlx::query("INSERT INTO public.pages (body) VALUES ($1::jsonb)")
            .bind(bad.to_string())
            .execute(&pool)
            .await
            .unwrap();

        let with_blocks = page_schema(&[(
            "body",
            rich_text(&[block("note", &[("text", text(false))])], false),
        )]);
        push(&pool, &with_blocks)
            .await
            .expect_err("a row holding a block outside the union must stop the push");

        sqlx::raw_sql("DELETE FROM public.pages WHERE true")
            .execute(&pool)
            .await
            .unwrap();
        push(&pool, &with_blocks)
            .await
            .expect("with the row gone the push applies");
        let still_bad = accepts(&pool, "body", Some(&bad)).await;
        assert!(!still_bad, "the validated check now refuses the same value");
        push(&pool, &with_blocks)
            .await
            .expect("pushing the same schema again changes nothing");
    })
    .await;
}

#[tokio::test]
async fn dropping_a_columns_blocks_drops_its_check_and_its_validator() {
    common::with_integration_pool(|pool| async move {
        let with_blocks = page_schema(&[(
            "body",
            rich_text(&[block("note", &[("text", text(false))])], false),
        )]);
        push(&pool, &with_blocks)
            .await
            .expect("the first push applies");
        let bad = doc(vec![block_node(entry("hero", json!({})))]);
        assert!(
            !accepts(&pool, "body", Some(&bad)).await,
            "the block is refused"
        );

        let plain = page_schema(&[("body", rich_text(&[], false))]);
        push(&pool, &plain)
            .await
            .expect("a column that no longer declares blocks must push");
        assert!(
            accepts(&pool, "body", Some(&bad)).await,
            "nothing holds the column to blocks now"
        );
        let left: Option<String> =
            sqlx::query_scalar("SELECT to_regproc('_supatype.blocks_pages_body_valid')::text")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(left, None, "the validator goes with the column's blocks");
    })
    .await;
}
