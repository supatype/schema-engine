//! A required field with no default, added to a table with rows, gives each of them a filler value:
//! `''`, `0`, `false`. Nothing asked, and nothing said so: the filler reads as real data afterwards.
//! The plan now says how many rows get which value, and a push needs consent under
//! `backfill:<table>.<column>`. An empty table asks nothing.

mod common;

use std::collections::BTreeSet;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::differ::consent::{Consent, ConsentChanged};
use supatype_engine::push::{self, ApplyOptions};
use supatype_engine::{parser, parser::ast::SchemaAst};

use common::push as push_schema;

fn field(kind: &str, pg: &str, required: bool) -> Value {
    json!({ "kind": kind, "required": required,
            "annotations": { "db": { "pgType": pg, "unique": false } } })
}

/// `customers`, in `table`, with an `id` and `extra`.
fn customers_in(table: &str, renames: Value, extra: &[(&str, Value)]) -> SchemaAst {
    let mut fields = serde_json::Map::new();
    fields.insert(
        "id".into(),
        json!({ "kind": "integer", "primaryKey": true, "naturalKey": true, "required": true,
                "annotations": { "db": { "pgType": "INTEGER", "unique": false } } }),
    );
    for (name, field) in extra {
        fields.insert((*name).into(), field.clone());
    }
    let mut doc = json!({
        "astVersion": 2,
        "models": [{
            "name": "Customer",
            "fields": fields,
            "options": { "timestamps": false, "softDelete": false, "singleton": false },
            "annotations": { "db": { "tableName": table, "indexes": [] },
                             "platform": { "access": { "read": { "type": "public" } } } }
        }]
    });
    if !renames.is_null() {
        doc["renameJournal"] = renames;
    }
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn customers(extra: &[(&str, Value)]) -> SchemaAst {
    customers_in("customers", Value::Null, extra)
}

fn with_phone() -> SchemaAst {
    customers(&[("phone", field("text", "TEXT", true))])
}

async fn insert(pool: &PgPool, rows: i32) {
    sqlx::query("INSERT INTO customers (id) SELECT g FROM generate_series(1, $1) g")
        .bind(rows)
        .execute(pool)
        .await
        .unwrap();
}

fn keys(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn consenting(consent: Consent) -> ApplyOptions {
    ApplyOptions {
        consent,
        ..Default::default()
    }
}

async fn has_column(pool: &PgPool, column: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'customers' AND column_name = $1)",
    )
    .bind(column)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn filling_existing_rows_is_refused_without_consent_and_says_what_they_get() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        insert(&pool, 3).await;

        let refused = push_schema(&pool, &with_phone())
            .await
            .expect_err("three rows would get a value nobody chose")
            .to_string();

        assert!(refused.contains("customers.phone"), "{refused}");
        assert!(refused.contains("3 existing rows"), "{refused}");
        assert!(refused.contains("''"), "{refused}");
        assert!(refused.contains("--force"), "{refused}");
        assert!(!has_column(&pool, "phone").await, "nothing was applied");
    })
    .await;
}

#[tokio::test]
async fn the_plan_lists_the_filled_column_with_its_rows_and_value() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        insert(&pool, 1).await;

        let json = push::plan(&pool, &with_phone(), "public")
            .await
            .unwrap()
            .to_json()
            .unwrap();

        assert_eq!(
            json["backfills"],
            json!([{ "table": "customers", "column": "phone", "value": "''",
                     "rows": 1, "estimated": false }])
        );
        assert_eq!(json["consent"][0]["key"], "backfill:customers.phone");
        let warnings = json["warnings"].to_string();
        assert!(warnings.contains("1 existing row gets ''"), "{warnings}");
    })
    .await;
}

#[tokio::test]
async fn an_empty_table_asks_nothing_even_after_its_rows_were_deleted() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        // The statistics still say it holds rows, so an estimate would ask.
        insert(&pool, 500).await;
        sqlx::query("ANALYZE customers")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM customers WHERE id > 0")
            .execute(&pool)
            .await
            .unwrap();

        push_schema(&pool, &with_phone())
            .await
            .expect("no row to fill");
        assert!(has_column(&pool, "phone").await);
    })
    .await;
}

#[tokio::test]
async fn a_column_that_fills_itself_or_may_be_null_asks_nothing() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        insert(&pool, 3).await;
        let mut defaulted = field("integer", "INTEGER", true);
        defaulted["default"] = json!({ "kind": "value", "value": 7 });

        let ast = customers(&[
            ("nickname", field("text", "TEXT", false)),
            ("score", defaulted),
        ]);
        push_schema(&pool, &ast).await.expect("nothing is made up");
        assert!(has_column(&pool, "score").await);
    })
    .await;
}

#[tokio::test]
async fn force_and_the_key_each_apply_it() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        insert(&pool, 2).await;

        let ast = with_phone();
        common::push_with(
            &pool,
            &ast,
            consenting(Consent::Keys(keys(&["backfill:customers.phone"]))),
        )
        .await
        .expect("approved by key");

        let ast = customers(&[
            ("phone", field("text", "TEXT", true)),
            ("visits", field("integer", "INTEGER", true)),
        ]);
        common::push_with(&pool, &ast, consenting(Consent::All))
            .await
            .expect("forced");

        let filled: i64 =
            sqlx::query_scalar("SELECT count(*) FROM customers WHERE phone = '' AND visits = 0")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(filled, 2);
    })
    .await;
}

#[tokio::test]
async fn rows_that_arrive_after_the_plan_are_not_filled_without_their_key() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        let ast = with_phone();
        let plan = push::prepare(&pool, &ast, "public").await.unwrap();
        assert!(plan.diff.consent_keys().is_empty());
        insert(&pool, 1).await;

        let refused = push::apply(&pool, plan, consenting(Consent::Keys(BTreeSet::new())))
            .await
            .expect_err("a row nobody was told about");

        let changed = refused
            .downcast_ref::<ConsentChanged>()
            .unwrap_or_else(|| panic!("not a consent_changed refusal: {refused}"));
        assert_eq!(changed.unconsented, vec!["backfill:customers.phone"]);
        assert!(!has_column(&pool, "phone").await);
    })
    .await;
}

/// The rows are under the table's old name while the push is planned.
#[tokio::test]
async fn a_table_renamed_by_the_same_push_is_counted_under_its_old_name() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        insert(&pool, 2).await;
        let journal = json!([{ "id": "r1", "kind": "table", "table": "customers",
            "from": "customers", "to": "clients", "declared_by": "Ada <ada@example.com>",
            "declared_at": "2026-12-28T10:00:00.000Z" }]);

        let ast = customers_in(
            "clients",
            journal,
            &[("phone", field("text", "TEXT", true))],
        );
        let plan = push::plan(&pool, &ast, "public").await.unwrap();

        assert_eq!(plan.diff.consent_keys(), keys(&["backfill:clients.phone"]));
        assert_eq!(plan.diff.backfills[0].rows, 2);
    })
    .await;
}

/// Model tables force row security on their owner, so an engine role that does not bypass it counts
/// none of the rows. It must not read that as an empty table.
#[tokio::test]
async fn a_role_that_row_security_hides_rows_from_is_still_asked() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &customers(&[])).await.unwrap();
        insert(&pool, 4).await;
        sqlx::query("ANALYZE customers")
            .execute(&pool)
            .await
            .unwrap();
        let role = format!("backfill_owner_{}", std::process::id());
        let mut conn = pool.acquire().await.unwrap();
        for sql in [
            format!("CREATE ROLE {role} NOBYPASSRLS"),
            format!("GRANT USAGE ON SCHEMA public TO {role}"),
            format!("GRANT SELECT ON customers TO {role}"),
        ] {
            sqlx::raw_sql(&sql).execute(&mut *conn).await.unwrap();
        }
        let ast = with_phone();
        let mut diff = push::plan(&pool, &ast, "public").await.unwrap().diff;
        let sizes = [(
            "customers".to_string(),
            supatype_engine::online::TableSize {
                rows: 4,
                has_rows: true,
            },
        )]
        .into();
        sqlx::raw_sql(&format!("SET ROLE {role}"))
            .execute(&mut *conn)
            .await
            .unwrap();
        diff.backfills.clear();
        supatype_engine::backfills::plan(&mut conn, &mut diff, &ast, "public", &sizes)
            .await
            .unwrap();
        sqlx::raw_sql(&format!(
            "RESET ROLE; DROP OWNED BY {role}; DROP ROLE {role}"
        ))
        .execute(&mut *conn)
        .await
        .unwrap();

        assert_eq!(diff.backfills.len(), 1);
        assert_eq!(diff.backfills[0].rows, 4);
        assert!(diff.backfills[0].estimated);
    })
    .await;
}
