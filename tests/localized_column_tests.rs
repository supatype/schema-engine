//! A localized field is a JSONB column holding one value per locale, whatever its kind. A slug, an
//! enum and a decimal were created as TEXT or NUMERIC while the differ and the seed writer said
//! JSONB, so the second push set out to convert the column the first had made, and for an enum
//! failed. An email, a URL and any localized field with a default failed on the first (#160).

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::differ::consent::Consent;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push::{self, ApplyOptions};

/// `item` with a `title` and `f`, `en` its default locale.
fn item(f: Option<&Value>, localized: bool) -> SchemaAst {
    let mut fields = json!({
        "id": { "kind": "uuid", "required": true, "primaryKey": true,
                "default": { "kind": "genRandomUuid" } },
        "title": { "kind": "text", "required": false }
    });
    if let Some(f) = f {
        fields["f"] = f.clone();
        fields["f"]["localized"] = json!(localized);
    }
    of_fields(fields)
}

fn of_fields(fields: Value) -> SchemaAst {
    let doc = json!({
        "astVersion": 2,
        "locale": { "locales": ["en", "fr"], "defaultLocale": "en" },
        "models": [{ "name": "Item", "fields": fields,
                     "annotations": { "db": { "tableName": "item" } } }]
    });
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn slug() -> Value {
    json!({ "kind": "slug", "from": "title", "required": true })
}

fn stage() -> Value {
    json!({ "kind": "enum", "values": ["low", "it's"], "default": "low", "required": true })
}

fn price() -> Value {
    json!({ "kind": "decimal", "precision": 8, "scale": 2, "required": false,
            "default": { "kind": "value", "value": 1 } })
}

async fn push(pool: &PgPool, ast: &SchemaAst) {
    let options = ApplyOptions {
        consent: Consent::All,
        ..Default::default()
    };
    common::push_with(pool, ast, options)
        .await
        .unwrap_or_else(|e| panic!("the push applies: {e:#}"));
}

/// A second push of the same schema finds nothing to do.
async fn assert_settled(pool: &PgPool, ast: &SchemaAst) {
    let plan = push::plan(pool, ast, "public").await.unwrap();
    assert_eq!(plan.to_json().unwrap()["operations"], json!([]));
    assert!(matches!(
        common::push(pool, ast).await.unwrap(),
        push::Outcome::UpToDate { .. }
    ));
}

async fn text(pool: &PgPool, sql: &str) -> Option<String> {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn column_type(pool: &PgPool) -> String {
    text(
        pool,
        "SELECT format_type(atttypid, atttypmod) FROM pg_attribute \
         WHERE attrelid = 'public.item'::regclass AND attname = 'f'",
    )
    .await
    .unwrap()
}

/// `f` of the row titled `title`.
async fn value(pool: &PgPool, title: &str) -> Option<Value> {
    sqlx::query_scalar("SELECT to_jsonb(f) FROM item WHERE title = $1")
        .bind(title)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn every_localized_kind_is_a_jsonb_column_that_a_second_push_leaves_alone() {
    let kinds = [
        slug(),
        stage(),
        price(),
        json!({ "kind": "money", "required": true }),
        json!({ "kind": "email", "required": true }),
        json!({ "kind": "url", "required": true }),
        json!({ "kind": "text", "required": true, "default": { "kind": "value", "value": "hi" } }),
        json!({ "kind": "integer", "required": true, "default": { "kind": "value", "value": 3 } }),
        json!({ "kind": "datetime", "required": true, "default": { "kind": "now" } }),
    ];
    for kind in kinds {
        common::with_integration_pool(|pool| async move {
            let ast = item(Some(&kind), true);
            push(&pool, &ast).await;
            assert_eq!(column_type(&pool).await, "jsonb", "{kind}");
            assert_settled(&pool, &ast).await;
        })
        .await;
    }
}

#[tokio::test]
async fn a_default_is_the_default_locales_value() {
    let cases = [
        (stage(), json!({ "en": "low" })),
        // An exact number is a string in the generated types, so it is one here.
        (price(), json!({ "en": "1" })),
        (
            json!({ "kind": "text", "required": true, "default": { "kind": "value", "value": "it's" } }),
            json!({ "en": "it's" }),
        ),
        (
            json!({ "kind": "integer", "required": true, "default": { "kind": "value", "value": 3 } }),
            json!({ "en": 3 }),
        ),
    ];
    for (kind, expected) in cases {
        common::with_integration_pool(|pool| async move {
            push(&pool, &item(Some(&kind), true)).await;
            common::exec(&pool, "INSERT INTO item (title) VALUES ('a')")
                .await
                .unwrap();
            assert_eq!(value(&pool, "a").await, Some(expected), "{kind}");
        })
        .await;
    }
}

#[tokio::test]
async fn what_the_kind_allows_is_checked_in_every_locale() {
    let cases = [
        (
            stage(),
            r#"{"en": "low", "fr": "it''s"}"#,
            r#"{"en": "low", "fr": "high"}"#,
        ),
        (
            json!({ "kind": "email", "required": true }),
            r#"{"en": "a@b.co", "fr": null}"#,
            r#"{"en": "a@b.co", "fr": "nobody"}"#,
        ),
        (
            json!({ "kind": "url", "required": true }),
            r#"{"en": "https://b.co"}"#,
            r#"{"en": "https://b.co", "fr": "b.co"}"#,
        ),
    ];
    for (kind, good, bad) in cases {
        common::with_integration_pool(|pool| async move {
            push(&pool, &item(Some(&kind), true)).await;
            let insert = |v: &str| format!("INSERT INTO item (f) VALUES ('{v}')");
            common::exec(&pool, &insert(good)).await.unwrap();
            let refused = common::exec(&pool, &insert(bad)).await.unwrap_err();
            assert!(refused.to_string().contains("item_f_check"), "{refused}");
        })
        .await;
    }
}

/// What an engine before this one left: the plain column, its default and its check, holding rows.
/// Turning localization on for a field meets the same column.
#[tokio::test]
async fn a_column_an_older_engine_made_is_converted_with_its_rows() {
    let cases = [
        (stage(), "'low'", json!({ "en": "low" })),
        (price(), "12.5", json!({ "en": "12.50" })),
        (slug(), "'a-b'", json!({ "en": "a-b" })),
        // The API took a locale map for the TEXT column and stored its JSON text.
        (
            slug(),
            r#"'{"en": "a", "fr": "b"}'"#,
            json!({ "en": "a", "fr": "b" }),
        ),
        (slug(), "'{not json'", json!({ "en": "{not json" })),
    ];
    for (kind, stored, expected) in cases {
        common::with_integration_pool(|pool| async move {
            push(&pool, &item(Some(&kind), false)).await;
            let insert = format!("INSERT INTO item (title, f) VALUES ('a', {stored})");
            common::exec(&pool, &insert).await.unwrap();

            let ast = item(Some(&kind), true);
            push(&pool, &ast).await;

            assert_eq!(value(&pool, "a").await, Some(expected), "{kind}");
            assert_settled(&pool, &ast).await;
        })
        .await;
    }
}

#[tokio::test]
async fn converting_leaves_an_empty_value_empty_and_carries_the_default_over() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &item(Some(&price()), false)).await;
        common::exec(&pool, "INSERT INTO item (title, f) VALUES ('none', NULL)")
            .await
            .unwrap();
        push(&pool, &item(Some(&price()), true)).await;
        common::exec(&pool, "INSERT INTO item (title) VALUES ('new')")
            .await
            .unwrap();
        assert_eq!(value(&pool, "none").await, None);
        assert_eq!(value(&pool, "new").await, Some(json!({ "en": "1" })));
    })
    .await;
}

#[tokio::test]
async fn turning_localization_off_keeps_the_default_locales_value() {
    let cases = [
        (stage(), "low", json!("low")),
        (price(), "12.50", json!(12.50)),
        (slug(), "a-b", json!("a-b")),
    ];
    for (kind, stored, expected) in cases {
        common::with_integration_pool(|pool| async move {
            push(&pool, &item(Some(&kind), true)).await;
            let insert = format!(
                r#"INSERT INTO item (title, f) VALUES ('a', '{{"en": "{stored}", "fr": "{stored}"}}')"#
            );
            common::exec(&pool, &insert).await.unwrap();

            let ast = item(Some(&kind), false);
            push(&pool, &ast).await;

            assert_eq!(value(&pool, "a").await, Some(expected), "{kind}");
            assert_settled(&pool, &ast).await;
        })
        .await;
    }
}

#[tokio::test]
async fn rolling_the_conversion_back_restores_the_column_and_its_values() {
    for (kind, stored, pg_type) in [
        (stage(), json!("low"), "text"),
        (price(), json!(12.50), "numeric(8,2)"),
    ] {
        common::with_integration_pool(|pool| async move {
            push(&pool, &item(Some(&kind), false)).await;
            let insert = format!(
                "INSERT INTO item (title, f) VALUES ('a', '{}')",
                stored.as_str().map_or(stored.to_string(), String::from)
            );
            common::exec(&pool, &insert).await.unwrap();
            push(&pool, &item(Some(&kind), true)).await;

            supatype_engine::state::migration_history::apply_rollback(&pool, "public")
                .await
                .unwrap_or_else(|e| panic!("the rollback applies: {e:#}"));

            assert_eq!(column_type(&pool).await, pg_type);
            assert_eq!(value(&pool, "a").await, Some(stored));
        })
        .await;
    }
}

#[tokio::test]
async fn a_required_field_added_to_a_table_with_rows_fills_the_default_locale() {
    let cases = [
        (
            json!({ "kind": "text", "required": true }),
            json!({ "en": "" }),
        ),
        (
            json!({ "kind": "decimal", "required": true }),
            json!({ "en": "0" }),
        ),
        (
            json!({ "kind": "enum", "values": ["low", "high"], "required": true }),
            json!({ "en": "low" }),
        ),
    ];
    for (kind, expected) in cases {
        common::with_integration_pool(|pool| async move {
            push(&pool, &item(None, false)).await;
            common::exec(&pool, "INSERT INTO item (title) VALUES ('a')")
                .await
                .unwrap();
            let ast = item(Some(&kind), true);

            let plan = push::plan(&pool, &ast, "public").await.unwrap();
            let said = plan.to_json().unwrap()["backfills"][0]["value"].clone();
            assert_eq!(said, json!(format!("'{expected}'")), "{kind}");

            push(&pool, &ast).await;
            assert_eq!(value(&pool, "a").await, Some(expected), "{kind}");
        })
        .await;
    }
}

#[tokio::test]
async fn a_localized_slug_is_made_from_its_source_in_each_locale() {
    common::with_integration_pool(|pool| async move {
        let ast = of_fields(json!({
            "id": { "kind": "integer", "required": true, "primaryKey": true, "naturalKey": true },
            "title": { "kind": "text", "required": true, "localized": true },
            "f": { "kind": "slug", "from": "title", "required": true, "localized": true }
        }));
        push(&pool, &ast).await;
        let slug = || async {
            sqlx::query_scalar::<_, Value>("SELECT f FROM item WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap()
        };

        common::exec(
            &pool,
            r#"INSERT INTO item (id, title) VALUES (1, '{"en": "Hello World", "fr": "Bonjour"}')"#,
        )
        .await
        .unwrap();
        assert_eq!(
            slug().await,
            json!({ "en": "hello-world", "fr": "bonjour" })
        );

        // One written by hand stays; one still made from its source follows it; a new locale gains one.
        common::exec(
            &pool,
            r#"UPDATE item SET f = '{"en": "mine", "fr": "bonjour"}' WHERE id = 1"#,
        )
        .await
        .unwrap();
        common::exec(
            &pool,
            r#"UPDATE item SET title = '{"en": "Bye", "fr": "Au revoir", "de": "Tag"}' WHERE id = 1"#,
        )
        .await
        .unwrap();
        assert_eq!(
            slug().await,
            json!({ "en": "mine", "fr": "au-revoir", "de": "tag" })
        );
    })
    .await;
}

#[tokio::test]
async fn a_localized_slug_of_a_plain_source_fills_the_default_locale() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &item(Some(&slug()), true)).await;
        common::exec(&pool, "INSERT INTO item (title) VALUES ('Hello World')")
            .await
            .unwrap();
        assert_eq!(
            value(&pool, "Hello World").await,
            Some(json!({ "en": "hello-world" }))
        );
    })
    .await;
}

#[tokio::test]
async fn a_plain_slug_of_a_localized_source_is_made_from_one_language() {
    common::with_integration_pool(|pool| async move {
        let ast = of_fields(json!({
            "id": { "kind": "integer", "required": true, "primaryKey": true, "naturalKey": true },
            "title": { "kind": "text", "required": true, "localized": true },
            "f": { "kind": "slug", "from": "title", "required": true }
        }));
        push(&pool, &ast).await;
        common::exec(
            &pool,
            r#"INSERT INTO item (id, title) VALUES
               (1, '{"en": "Hello World", "fr": "Bonjour"}'), (2, '{"fr": "Bonjour"}')"#,
        )
        .await
        .unwrap();
        let slugs: Vec<String> = sqlx::query_scalar("SELECT f FROM item ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(slugs, ["hello-world", "bonjour"]);
    })
    .await;
}
