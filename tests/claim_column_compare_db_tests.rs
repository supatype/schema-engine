//! A rule comparing a sign-in token claim with a typed column, against a real Postgres.
//!
//! The claim reads as text, and `bigint = text`, `integer = text`, `numeric = text` and
//! `boolean = text` do not exist, so these pushes used to fail. The claim is now read as the
//! column's type. A whole number is a JSON number or a string of up to 18 digits (ids past 2^53
//! are usually put in a token as strings). Any other token value sees no row and raises no error.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::{parser, parser::ast::SchemaAst, push::Outcome};

use common::{exec, push};

const SUBJECT: &str = "8517c5e3-067d-4327-9dfc-ba8f8b4bc4f7";
const LARGE_ID: i64 = 9_007_199_254_740_993;

/// The rule `Eq<claim at path, "col">`, wrapped by `shape`: `eq`, `neq` or `not`.
fn rule(path: &str, shape: &str) -> Value {
    let compare = |op: &str| {
        json!({ "type": "compare", "op": op,
                "left":  { "kind": "claim", "path": path },
                "right": { "kind": "column", "name": "col" } })
    };
    match shape {
        "not" => json!({ "type": "not", "rule": compare("eq") }),
        op => compare(op),
    }
}

/// A model `table` with one column `col` of `field`, read by whoever the rule admits.
fn model(table: &str, field: Value, rule: Value) -> Value {
    json!({
        "name": table,
        "fields": {
            "id": { "kind": "serial", "primaryKey": true, "required": true,
                    "annotations": { "db": { "pgType": "SERIAL" } } },
            "col": field
        },
        "options": { "timestamps": false, "softDelete": false },
        "annotations": { "db": { "tableName": table, "indexes": [] },
                         "platform": { "access": { "read": rule } } }
    })
}

/// One table for each column type, and the `neq`, `not` and nested-path forms over bigint.
fn schema() -> SchemaAst {
    let field = |kind: &str| json!({ "kind": kind, "required": true });
    let decimal = json!({ "kind": "decimal", "required": true, "precision": 10, "scale": 2 });
    let models = vec![
        model("t_big", field("bigInt"), rule("shop", "eq")),
        model("t_small", field("smallInt"), rule("shop", "eq")),
        model("t_int", field("integer"), rule("shop", "eq")),
        model("t_num", decimal, rule("shop", "eq")),
        model("t_flag", field("boolean"), rule("shop", "eq")),
        model("t_uuid", field("uuid"), rule("shop", "eq")),
        model("t_nested", field("bigInt"), rule("app_metadata.shop", "eq")),
        model("t_ne", field("bigInt"), rule("shop", "neq")),
        model("t_not", field("bigInt"), rule("shop", "not")),
    ];
    let doc = json!({ "astVersion": 2, "models": models });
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

/// Pushes the schema and puts the rows every case reads.
async fn seeded(pool: &PgPool) {
    api_roles(pool).await;
    push(pool, &schema()).await.unwrap();
    let rows = [
        ("t_big", format!("7), (42), ({LARGE_ID}")),
        ("t_nested", "42".to_string()),
        ("t_small", "7), (100".to_string()),
        ("t_int", "7), (100000".to_string()),
        ("t_num", "7.50".to_string()),
        ("t_flag", "true".to_string()),
        ("t_uuid", format!("'{SUBJECT}'")),
        ("t_ne", "7".to_string()),
        ("t_not", "7".to_string()),
    ];
    for (table, values) in rows {
        let sql = format!("INSERT INTO public.{table} (col) VALUES ({values})");
        exec(pool, &sql).await.unwrap();
    }
}

/// Every `col` of `table` that `claims` can read, as text and ordered, or the error raised.
async fn visible(pool: &PgPool, table: &str, claims: &Value) -> Result<Vec<String>, String> {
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
    let sql = format!("SELECT col::text FROM public.{table} ORDER BY col");
    let rows = sqlx::query_scalar::<_, String>(&sql)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string());
    let _ = tx.rollback().await;
    rows
}

/// A signed-in user's claims, with `path` (`shop` or `app_metadata.shop`) set to `value`.
fn token(path: &str, value: Option<Value>) -> Value {
    let mut claims = json!({ "role": "authenticated", "sub": SUBJECT });
    let Some(value) = value else { return claims };
    match path.split_once('.') {
        Some((outer, inner)) => claims[outer] = json!({ inner: value }),
        None => claims[path] = value,
    }
    claims
}

/// Each case is a claim value (`None` for no claim) and the `col` values it must see.
async fn check(pool: &PgPool, table: &str, path: &str, cases: Vec<(Option<Value>, Vec<&str>)>) {
    for (value, expected) in cases {
        let claims = token(path, value.clone());
        let seen = visible(pool, table, &claims).await;
        assert_eq!(
            seen,
            Ok(expected.iter().map(|v| v.to_string()).collect()),
            "{table}: {value:?}"
        );
    }
}

/// Today the push fails with `operator does not exist: bigint = text`.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_compared_with_a_typed_column_pushes() {
    common::with_integration_pool(|pool| async move {
        api_roles(&pool).await;
        push(&pool, &schema()).await.expect("every rule pushes");
        let again = push(&pool, &schema()).await.unwrap();
        assert!(matches!(again, Outcome::UpToDate { .. }), "{again:?}");
    })
    .await;
}

/// A number or a digit string matches, and a value of any other shape sees nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_bigint_column_matches_a_number_or_a_digit_string_only() {
    common::with_integration_pool(|pool| async move {
        seeded(&pool).await;
        let big = LARGE_ID.to_string();
        let mut cases = vec![
            (Some(json!(42)), vec!["42"]),
            (Some(json!(big)), vec![big.as_str()]),
            (Some(json!("007")), vec!["7"]),
        ];
        let none = [
            json!("abc"),
            json!(4.5),
            json!(true),
            json!("1234567890123456789012"),
        ]
        .into_iter()
        .chain([
            json!(" 12"),
            json!("1e3"),
            json!([42]),
            json!({ "a": 42 }),
            Value::Null,
        ]);
        cases.extend(none.map(|v| (Some(v), vec![])));
        cases.push((None, vec![]));
        check(&pool, "t_big", "shop", cases).await;
    })
    .await;
}

/// A nested claim path is read the same way, and only at its own path.
#[tokio::test(flavor = "multi_thread")]
async fn a_nested_claim_path_matches_at_its_own_path_only() {
    common::with_integration_pool(|pool| async move {
        seeded(&pool).await;
        let nested = vec![
            (Some(json!(42)), vec!["42"]),
            (Some(json!("abc")), vec![]),
            (None, vec![]),
        ];
        check(&pool, "t_nested", "app_metadata.shop", nested).await;
        check(&pool, "t_nested", "shop", vec![(Some(json!(42)), vec![])]).await;
    })
    .await;
}

/// A value outside smallint or integer range sees no row and does not raise an overflow.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_wider_than_a_narrow_column_sees_nothing_and_raises_nothing() {
    common::with_integration_pool(|pool| async move {
        seeded(&pool).await;
        let small = vec![
            (Some(json!(100)), vec!["100"]),
            (Some(json!(40000)), vec![]),
            (Some(json!("40000")), vec![]),
        ];
        check(&pool, "t_small", "shop", small).await;
        let int = vec![
            (Some(json!(100000)), vec!["100000"]),
            (Some(json!(5_000_000_000_i64)), vec![]),
            (Some(json!("5000000000")), vec![]),
        ];
        check(&pool, "t_int", "shop", int).await;
    })
    .await;
}

/// A numeric column takes a JSON number, and a boolean column a JSON boolean, not their strings.
#[tokio::test(flavor = "multi_thread")]
async fn numeric_and_boolean_columns_take_their_own_json_type() {
    common::with_integration_pool(|pool| async move {
        seeded(&pool).await;
        let num = vec![
            (Some(json!(7.5)), vec!["7.50"]),
            (Some(json!("7.5")), vec![]),
            (Some(json!(7)), vec![]),
            (None, vec![]),
        ];
        check(&pool, "t_num", "shop", num).await;
        let flag = vec![
            (Some(json!(true)), vec!["true"]),
            (Some(json!("true")), vec![]),
            (Some(json!(false)), vec![]),
            (None, vec![]),
        ];
        check(&pool, "t_flag", "shop", flag).await;
    })
    .await;
}

/// A uuid column takes a string holding a uuid, and a value of any other shape sees nothing and
/// raises nothing. Before, the push failed with `operator does not exist: uuid = text`.
#[tokio::test(flavor = "multi_thread")]
async fn a_uuid_column_matches_a_uuid_string_only() {
    common::with_integration_pool(|pool| async move {
        seeded(&pool).await;
        let upper = SUBJECT.to_uppercase();
        let uuid = vec![
            (Some(json!(SUBJECT)), vec![SUBJECT]),
            (Some(json!(upper)), vec![SUBJECT]),
            (Some(json!("not-a-uuid")), vec![]),
            (Some(json!(42)), vec![]),
            (None, vec![]),
        ];
        check(&pool, "t_uuid", "shop", uuid).await;
    })
    .await;
}

/// `Ne` and `Not<Eq>` over a missing or unreadable claim see no row: unknown is not "different".
#[tokio::test(flavor = "multi_thread")]
async fn a_negated_comparison_with_no_readable_claim_sees_no_row() {
    common::with_integration_pool(|pool| async move {
        seeded(&pool).await;
        for table in ["t_ne", "t_not"] {
            let cases = vec![
                (Some(json!(8)), vec!["7"]),
                (Some(json!(7)), vec![]),
                (Some(json!("abc")), vec![]),
                (None, vec![]),
            ];
            check(&pool, table, "shop", cases).await;
        }
    })
    .await;
}
