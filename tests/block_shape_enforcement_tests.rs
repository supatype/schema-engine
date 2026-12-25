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
        let left = body_validators(&pool).await;
        assert!(
            left.is_empty(),
            "the validator goes with the column's blocks: {left:?}"
        );
    })
    .await;
}

/// The names of the validators `_supatype` holds for `pages.body`.
async fn body_validators(pool: &sqlx::PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = '_supatype' AND proname LIKE 'blocks\\_pages\\_body\\_valid%' \
         ORDER BY proname",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A `Page` whose `body` allows blocks of each of `names`.
fn body_allowing(names: &[&str]) -> String {
    let union: Vec<Value> = names
        .iter()
        .map(|n| block(n, &[("text", text(false))]))
        .collect();
    page_schema(&[("body", rich_text(&union, false))])
}

async fn insert_body_with(pool: &sqlx::PgPool, kind: &str) {
    let value = doc(vec![block_node(entry(kind, json!({})))]);
    sqlx::query("INSERT INTO public.pages (body) VALUES ($1::jsonb)")
        .bind(value.to_string())
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn narrowing_a_union_checks_the_rows_already_stored() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &body_allowing(&["note", "quote"]))
            .await
            .expect("the wide union applies");
        insert_body_with(&pool, "quote").await;

        let err = push(&pool, &body_allowing(&["note"]))
            .await
            .expect_err("a stored quote must stop the push that removes quote from the union");
        // The rows are counted once the new validator exists and before commit, so the refusal
        // names them and rolls the whole push back: the wide union is still the one enforced.
        let said = format!("{err:#}");
        assert!(
            said.contains("row(s) of pages break") && said.contains("Nothing was applied"),
            "the refusal should name the stored rows that break the narrower union: {said}"
        );
        assert!(
            accepts(
                &pool,
                "body",
                Some(&doc(vec![block_node(entry("quote", json!({})))]))
            )
            .await,
            "the refused push left the wide union in force"
        );

        sqlx::raw_sql("DELETE FROM public.pages WHERE true")
            .execute(&pool)
            .await
            .unwrap();
        push(&pool, &body_allowing(&["note"]))
            .await
            .expect("with the row gone the narrower union applies");
        assert!(
            !accepts(
                &pool,
                "body",
                Some(&doc(vec![block_node(entry("quote", json!({})))]))
            )
            .await,
            "the narrower union is enforced"
        );
    })
    .await;
}

#[tokio::test]
async fn widening_a_union_passes_over_the_rows_already_stored() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &body_allowing(&["note"]))
            .await
            .expect("the narrow union applies");
        insert_body_with(&pool, "note").await;

        push(&pool, &body_allowing(&["note", "quote"]))
            .await
            .expect("widening keeps every stored row valid");
        assert!(
            accepts(
                &pool,
                "body",
                Some(&doc(vec![block_node(entry("quote", json!({})))]))
            )
            .await,
            "the widened union takes the new block"
        );
    })
    .await;
}

#[tokio::test]
async fn a_changed_union_leaves_one_validator_and_the_same_union_changes_nothing() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &body_allowing(&["note"])).await.unwrap();
        let first = body_validators(&pool).await;
        assert_eq!(first.len(), 1, "one validator for the column: {first:?}");

        push(&pool, &body_allowing(&["note"])).await.unwrap();
        assert_eq!(
            body_validators(&pool).await,
            first,
            "same union, same function"
        );

        push(&pool, &body_allowing(&["note", "quote"]))
            .await
            .unwrap();
        let second = body_validators(&pool).await;
        assert_eq!(second.len(), 1, "the old validator is dropped: {second:?}");
        assert_ne!(second, first, "a new union is a new function");
    })
    .await;
}
