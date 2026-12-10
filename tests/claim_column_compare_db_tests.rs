//! A rule comparing a sign-in token claim with a bigint column, against a real Postgres.
//!
//! The claim reads as text, and `bigint = text` does not exist, so the push used to fail. The
//! claim is now read as a whole number: a JSON number or a string of up to 18 digits (ids past
//! 2^53 are usually put in a token as strings) matches its rows, and a word, a decimal, a boolean
//! or a missing claim sees no row and raises no error.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::{parser, parser::ast::SchemaAst, push::Outcome};

use common::{exec, push};

const SUBJECT: &str = "8517c5e3-067d-4327-9dfc-ba8f8b4bc4f7";
const SMALL_ID: i64 = 42;
const LARGE_ID: i64 = 9_007_199_254_740_993;

/// A model whose rows a signed-in user reads when the `shop` claim equals the row's bigint column.
fn schema() -> SchemaAst {
    let doc = json!({ "astVersion": 2, "models": [{
        "name": "Listing",
        "fields": {
            "id": { "kind": "serial", "primaryKey": true, "required": true,
                    "annotations": { "db": { "pgType": "SERIAL" } } },
            "shop_id": { "kind": "bigInt", "required": true, "index": true }
        },
        "options": { "timestamps": false, "softDelete": false },
        "annotations": { "db": { "tableName": "listings", "indexes": [] },
                         "platform": { "access": { "read": {
                             "type": "compare", "op": "eq",
                             "left":  { "kind": "claim", "path": "shop" },
                             "right": { "kind": "column", "name": "shop_id" } } } } }
    }]});
    parser::parse(&doc.to_string()).expect("fixture parses")
}

/// The API roles and the claim readers, as a provisioned project has them.
async fn api_roles(pool: &PgPool) {
    exec(
        pool,
        "CREATE SCHEMA IF NOT EXISTS auth;
         DO $$ BEGIN
           BEGIN CREATE ROLE anon NOLOGIN NOINHERIT;
           EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
           BEGIN CREATE ROLE authenticated NOLOGIN NOINHERIT;
           EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
           BEGIN CREATE ROLE service_role NOLOGIN NOINHERIT BYPASSRLS;
           EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
         END $$;",
    )
    .await
    .unwrap();
    exec(
        pool,
        &supatype_engine::generator::sql::rls::generate_auth_helpers(),
    )
    .await
    .unwrap();
}

/// The `shop_id` of every row `claims` can read, ordered, or the error the query raised.
async fn visible(pool: &PgPool, claims: Value) -> Result<Vec<i64>, String> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(claims.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql("SET LOCAL ROLE authenticated")
        .execute(&mut *tx)
        .await
        .unwrap();
    let rows = sqlx::query_scalar::<_, i64>("SELECT shop_id FROM public.listings ORDER BY shop_id")
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string());
    let _ = tx.rollback().await;
    rows
}

/// A signed-in user's claims, with `shop` set to `value`, or absent for `None`.
fn token(shop: Option<Value>) -> Value {
    let mut claims = json!({ "role": "authenticated", "sub": SUBJECT });
    if let Some(shop) = shop {
        claims["shop"] = shop;
    }
    claims
}

async fn seeded(pool: &PgPool) {
    api_roles(pool).await;
    push(pool, &schema()).await.unwrap();
    exec(
        pool,
        &format!("INSERT INTO public.listings (shop_id) VALUES ({SMALL_ID}), ({LARGE_ID})"),
    )
    .await
    .unwrap();
}

/// Today this push fails with `operator does not exist: bigint = text`.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_compared_with_a_bigint_column_pushes() {
    common::with_integration_pool(|pool| async move {
        api_roles(&pool).await;
        push(&pool, &schema())
            .await
            .expect("the rule pushes against a bigint column");
        let again = push(&pool, &schema()).await.unwrap();
        assert!(matches!(again, Outcome::UpToDate { .. }), "{again:?}");
    })
    .await;
}

/// A number and a digit string see the row, and nothing else does or raises an error.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_number_or_a_digit_string_sees_the_row() {
    common::with_integration_pool(|pool| async move {
        seeded(&pool).await;

        assert_eq!(
            visible(&pool, token(Some(json!(SMALL_ID)))).await,
            Ok(vec![SMALL_ID]),
            "a JSON number"
        );
        assert_eq!(
            visible(&pool, token(Some(json!(LARGE_ID.to_string())))).await,
            Ok(vec![LARGE_ID]),
            "a digit string past 2^53"
        );
        for (case, claims) in [
            ("a word", token(Some(json!("abc")))),
            ("a decimal", token(Some(json!(4.5)))),
            ("a boolean", token(Some(json!(true)))),
            (
                "too many digits",
                token(Some(json!("1234567890123456789012"))),
            ),
            ("no claim", token(None)),
        ] {
            assert_eq!(
                visible(&pool, claims).await,
                Ok(vec![]),
                "{case} sees no row"
            );
        }
    })
    .await;
}
