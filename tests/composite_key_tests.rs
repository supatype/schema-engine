//! A model keyed on more than one field gets one primary key over all of them.
//!
//! `CREATE TABLE` used to mark each key column `PRIMARY KEY` on its own, which Postgres refuses
//! ("multiple primary keys for table ... are not allowed"), so such a model could not be pushed.

mod common;

use common::{exec, push};
use serde_json::{json, Value};
use supatype_engine::{parser, parser::ast::SchemaAst, push};

fn text_key() -> Value {
    json!({ "kind": "text", "primaryKey": true, "naturalKey": true, "required": true,
            "annotations": { "db": { "pgType": "TEXT", "unique": false } } })
}

fn text() -> Value {
    json!({ "kind": "text", "required": false,
            "annotations": { "db": { "pgType": "TEXT", "unique": false } } })
}

fn schema(fields: Value) -> SchemaAst {
    let doc = json!({ "astVersion": 2, "models": [{
        "name": "Country",
        "fields": fields,
        "options": { "timestamps": false, "softDelete": false, "singleton": false },
        "annotations": { "db": { "tableName": "country", "indexes": [] }, "platform": {} }
    }]});
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn two_keys() -> SchemaAst {
    schema(json!({ "region": text_key(), "code": text_key(), "label": text() }))
}

/// Every primary key on `country`: its name and its columns in key order.
async fn primary_keys(pool: &sqlx::PgPool) -> Vec<(String, Vec<String>)> {
    sqlx::query_as(
        "SELECT c.conname::text, \
                ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(attnum, ord) \
                      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum \
                      ORDER BY k.ord) \
         FROM pg_constraint c \
         WHERE c.conrelid = 'public.country'::regclass AND c.contype = 'p'",
    )
    .fetch_all(pool)
    .await
    .expect("read the primary keys")
}

fn key_of(columns: &[&str]) -> Vec<(String, Vec<String>)> {
    let columns = columns.iter().map(|c| c.to_string()).collect();
    vec![("country_pkey".to_string(), columns)]
}

#[tokio::test]
async fn a_model_with_two_key_fields_is_pushed_with_one_key_over_both() {
    common::with_integration_pool(|pool| async move {
        let ast = two_keys();
        push(&pool, &ast).await.expect("a two-field key pushes");
        assert_eq!(primary_keys(&pool).await, key_of(&["region", "code"]));
        let again = push(&pool, &ast).await.expect("a second push");
        assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");
    })
    .await;
}

#[tokio::test]
async fn the_pair_is_what_must_be_unique_and_neither_part_may_be_empty() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &two_keys()).await.expect("pushes");
        let insert = |region: &str, code: &str| {
            format!("INSERT INTO public.country (region, code) VALUES ({region}, {code})")
        };
        exec(&pool, &insert("'EU'", "'FR'")).await.expect("a row");
        exec(&pool, &insert("'EU'", "'DE'"))
            .await
            .expect("the same region again");
        exec(&pool, &insert("'AS'", "'FR'"))
            .await
            .expect("the same code again");

        let twice = exec(&pool, &insert("'EU'", "'FR'"))
            .await
            .expect_err("the pair again");
        let code = twice
            .as_database_error()
            .and_then(|e| e.code().map(|c| c.to_string()));
        assert_eq!(code.as_deref(), Some("23505"), "{twice}");

        for sql in [insert("NULL", "'FR'"), insert("'EU'", "NULL")] {
            let e = exec(&pool, &sql).await.expect_err("half a key");
            let code = e
                .as_database_error()
                .and_then(|e| e.code().map(|c| c.to_string()));
            assert_eq!(code.as_deref(), Some("23502"), "{sql}: {e}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_model_with_one_key_field_is_keyed_as_before() {
    common::with_integration_pool(|pool| async move {
        let ast = schema(json!({ "code": text_key(), "label": text() }));
        push(&pool, &ast).await.expect("pushes");
        assert_eq!(primary_keys(&pool).await, key_of(&["code"]));
    })
    .await;
}

fn uuid_key() -> Value {
    json!({ "kind": "uuid", "required": true, "primaryKey": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID", "unique": false } } })
}

#[tokio::test]
async fn the_key_moves_onto_a_column_the_same_push_adds() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &two_keys())
            .await
            .expect("a two-field key pushes");
        let moved = schema(json!({ "id": uuid_key(), "region": text(), "code": text() }));
        let forced = supatype_engine::push::ApplyOptions {
            consent: supatype_engine::differ::consent::Consent::All,
            ..Default::default()
        };
        common::push_with(&pool, &moved, forced)
            .await
            .expect("the key moves");
        assert_eq!(primary_keys(&pool).await, key_of(&["id"]));
        let again = push(&pool, &moved).await.expect("a second push");
        assert!(
            matches!(again, supatype_engine::push::Outcome::UpToDate { .. }),
            "{again:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn the_key_moves_back_onto_a_column_the_same_push_adds() {
    common::with_integration_pool(|pool| async move {
        let by_id = schema(json!({ "id": uuid_key(), "region": text(), "code": text() }));
        push(&pool, &by_id).await.expect("a one-field key pushes");
        common::push_with(
            &pool,
            &two_keys(),
            supatype_engine::push::ApplyOptions {
                consent: supatype_engine::differ::consent::Consent::All,
                ..Default::default()
            },
        )
        .await
        .expect("the key moves");
        assert_eq!(primary_keys(&pool).await, key_of(&["region", "code"]));
    })
    .await;
}

/// A model with no key field of its own: the engine gives it an `id`, which the test then takes
/// away, leaving a managed table with no primary key at all.
async fn keyless_table(pool: &sqlx::PgPool) {
    let ast = schema(json!({ "region": text(), "code": text() }));
    push(pool, &ast)
        .await
        .expect("a table with no declared key");
    exec(pool, "ALTER TABLE public.country DROP COLUMN id CASCADE")
        .await
        .expect("drop the implicit key");
}

#[tokio::test]
async fn a_table_with_no_key_gains_one_on_a_column_the_same_push_adds() {
    common::with_integration_pool(|pool| async move {
        keyless_table(&pool).await;
        assert_eq!(primary_keys(&pool).await, Vec::new());
        let keyed = schema(json!({ "id": uuid_key(), "region": text(), "code": text() }));
        push(&pool, &keyed).await.expect("the key arrives");
        assert_eq!(primary_keys(&pool).await, key_of(&["id"]));
        let again = push(&pool, &keyed).await.expect("a second push");
        assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");
    })
    .await;
}
