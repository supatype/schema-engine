//! `tenanted`: a model whose rows belong to one tenant, isolated by generated row security.
//!
//! The tenant is a claim in the caller's token (`app_metadata.tenant` unless the model names
//! another), which Shopify sign-in already sets to the shop's domain. Every test here pushes the
//! schema to a real Postgres and asks it as the callers PostgREST makes, because a policy that
//! renders well and answers wrongly is the failure this feature exists to prevent.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push;

const SHOP_A: &str = "a.myshopify.com";
const SHOP_B: &str = "b.myshopify.com";
const USER_A: &str = "aaaaaaaa-0000-0000-0000-00000000000a";
const USER_B: &str = "aaaaaaaa-0000-0000-0000-00000000000b";
const NOBODY: &str = "aaaaaaaa-0000-0000-0000-000000000009";

// ---------------------------------------------------------------------------------------------
// Schema builders
// ---------------------------------------------------------------------------------------------

fn text(unique: bool) -> Value {
    json!({ "kind": "text", "required": true,
            "annotations": { "db": { "pgType": "TEXT", "unique": unique } } })
}

fn key_field() -> Value {
    json!({ "kind": "uuid", "primaryKey": true, "required": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID" } } })
}

fn signed_in() -> Value {
    json!({ "type": "authenticated" })
}

/// `orders`, with a handle unique per shop, open to any signed-in caller by its own rules.
fn orders(options: Value) -> Value {
    json!({
        "name": "Order",
        "fields": { "id": key_field(), "handle": text(true), "title": text(false) },
        "options": options,
        "annotations": { "db": { "tableName": "orders", "indexes": [] },
                         "platform": { "access": {
                             "read": signed_in(), "create": signed_in(),
                             "update": signed_in(), "delete": signed_in() } } }
    })
}

/// `notes`, tenanted and declaring no access rules at all.
fn notes() -> Value {
    json!({
        "name": "Note",
        "fields": { "id": key_field(), "body": text(false) },
        "options": { "tenanted": {} },
        "annotations": { "db": { "tableName": "notes", "indexes": [] } }
    })
}

fn schema(models: Vec<Value>) -> SchemaAst {
    let doc = json!({ "astVersion": 2, "models": models });
    parser::parse(&doc.to_string()).expect("the schema parses")
}

fn tenanted() -> SchemaAst {
    schema(vec![orders(json!({ "tenanted": {} })), notes()])
}

async fn pushed(pool: &PgPool, ast: &SchemaAst) {
    common::push(pool, ast).await.expect("the schema pushes");
}

/// One order in each shop, written as the database owner, which bypasses row security.
async fn seed(pool: &PgPool) {
    common::exec(
        pool,
        &format!(
            "INSERT INTO public.orders (tenant, handle, title) VALUES
               ('{SHOP_A}', 'hat', 'a-order'), ('{SHOP_B}', 'hat', 'b-order');
             INSERT INTO public.notes (tenant, body) VALUES
               ('{SHOP_A}', 'a-note'), ('{SHOP_B}', 'b-note');"
        ),
    )
    .await
    .expect("seed");
}

// ---------------------------------------------------------------------------------------------
// Callers
// ---------------------------------------------------------------------------------------------

/// The claims of a request: `role`, and the user and shop when given.
fn claims(role: &str, user: Option<&str>, shop: Option<&str>) -> Value {
    let mut claims = json!({ "role": role });
    if let Some(sub) = user {
        claims["sub"] = json!(sub);
    }
    if let Some(shop) = shop {
        claims["app_metadata"] = json!({ "tenant": shop });
    }
    claims
}

/// A transaction running as `role` with `claims`, as PostgREST runs a request.
async fn begin_as<'p>(
    pool: &'p PgPool,
    role: &str,
    claims: &Value,
) -> sqlx::Transaction<'p, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(claims.to_string())
        .execute(&mut *tx)
        .await
        .expect("claims");
    sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .expect("role");
    tx
}

fn describe(e: &sqlx::Error) -> String {
    match e.as_database_error() {
        Some(db) => format!("{} {}", db.code().unwrap_or_default(), db.message()),
        None => e.to_string(),
    }
}

/// The text column `sql` selects, for the caller `claims` describe, rolled back after.
async fn read_as(
    pool: &PgPool,
    role: &str,
    claims: &Value,
    sql: &str,
) -> Result<Vec<String>, String> {
    let mut tx = begin_as(pool, role, claims).await;
    let rows = sqlx::query_scalar::<_, String>(sql)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| describe(&e));
    let _ = tx.rollback().await;
    rows
}

/// How many rows the write `sql` touched for the signed-in `user` of `shop`, rolled back after.
async fn written_as(pool: &PgPool, user: &str, shop: &str, sql: &str) -> Result<u64, String> {
    let caller = claims("authenticated", Some(user), Some(shop));
    let mut tx = begin_as(pool, "authenticated", &caller).await;
    let done = sqlx::query(sql)
        .execute(&mut *tx)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| describe(&e));
    let _ = tx.rollback().await;
    done
}

fn member(user: &str, shop: &str) -> Value {
    claims("authenticated", Some(user), Some(shop))
}

const ORDERS: &str = "SELECT title FROM public.orders ORDER BY title";
const NOTES: &str = "SELECT body FROM public.notes ORDER BY body";

// ---------------------------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_shop_reads_its_own_rows_and_never_another_shops() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        seed(&pool).await;
        let a = member(USER_A, SHOP_A);
        let b = member(USER_B, SHOP_B);
        assert_eq!(
            read_as(&pool, "authenticated", &a, ORDERS).await,
            Ok(vec!["a-order".into()])
        );
        assert_eq!(
            read_as(&pool, "authenticated", &b, ORDERS).await,
            Ok(vec!["b-order".into()])
        );
        // Asking for the other shop's row by its tenant still finds nothing.
        let theirs = format!("SELECT title FROM public.orders WHERE tenant = '{SHOP_B}'");
        assert_eq!(
            read_as(&pool, "authenticated", &a, &theirs).await,
            Ok(vec![])
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_with_no_tenant_reads_nothing() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        seed(&pool).await;
        let nobody = claims("authenticated", Some(NOBODY), None);
        assert_eq!(
            read_as(&pool, "authenticated", &nobody, ORDERS).await,
            Ok(vec![])
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_with_no_rules_is_open_to_its_own_tenant_only() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        seed(&pool).await;
        let a = member(USER_A, SHOP_A);
        assert_eq!(
            read_as(&pool, "authenticated", &a, NOTES).await,
            Ok(vec!["a-note".into()])
        );
        let anon = read_as(&pool, "anon", &claims("anon", None, None), NOTES).await;
        assert!(
            anon.as_ref().map_or(true, |rows| rows.is_empty()),
            "{anon:?}"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_shop_cannot_insert_a_row_into_another_shop() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        let insert = format!(
            "INSERT INTO public.orders (tenant, handle, title) VALUES ('{SHOP_B}', 'x', 'planted')"
        );
        let refused = written_as(&pool, USER_A, SHOP_A, &insert).await;
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("42501")),
            "the insert into another shop was not refused: {refused:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shop_cannot_change_or_delete_another_shops_rows() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        seed(&pool).await;
        let theirs = format!("WHERE tenant = '{SHOP_B}'");
        let update = format!("UPDATE public.orders SET title = 'hijacked' {theirs}");
        let delete = format!("DELETE FROM public.orders {theirs}");
        assert_eq!(written_as(&pool, USER_A, SHOP_A, &update).await, Ok(0));
        assert_eq!(written_as(&pool, USER_A, SHOP_A, &delete).await, Ok(0));
        // Every row, unfiltered: only the caller's own is touched.
        let all = "UPDATE public.orders SET title = title || '!' WHERE true";
        assert_eq!(written_as(&pool, USER_A, SHOP_A, all).await, Ok(1));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shop_cannot_move_its_row_into_another_shop() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        seed(&pool).await;
        let moved = format!("UPDATE public.orders SET tenant = '{SHOP_B}' WHERE true");
        let refused = written_as(&pool, USER_A, SHOP_A, &moved).await;
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("42501")),
            "the move to another shop was not refused: {refused:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_insert_without_a_tenant_takes_the_callers() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        let caller = member(USER_A, SHOP_A);
        let mut tx = begin_as(&pool, "authenticated", &caller).await;
        let tenant: String = sqlx::query_scalar(
            "INSERT INTO public.orders (handle, title) VALUES ('cap', 'mine') RETURNING tenant",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap_or_else(|e| panic!("insert: {}", describe(&e)));
        let _ = tx.rollback().await;
        assert_eq!(tenant, SHOP_A);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_unique_field_is_unique_within_each_shop() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        // Both shops hold `hat`, which a unique over the whole table would refuse.
        seed(&pool).await;
        let again = format!(
            "INSERT INTO public.orders (tenant, handle, title) VALUES ('{SHOP_A}', 'hat', 'twice')"
        );
        let refused = common::exec(&pool, &again)
            .await
            .expect_err("a duplicate in one shop");
        assert_eq!(
            refused
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("23505")
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// The callers that see every tenant
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_service_role_reads_every_shop() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        seed(&pool).await;
        // A real project's service role gets its table access from the platform's bootstrap,
        // which this database lacks.
        common::exec(&pool, "GRANT ALL ON public.orders TO service_role")
            .await
            .expect("grant the service role the table");
        let service = claims("service_role", None, None);
        assert_eq!(
            read_as(&pool, "service_role", &service, ORDERS).await,
            Ok(vec!["a-order".into(), "b-order".into()])
        );
        let mut tx = begin_as(&pool, "service_role", &service).await;
        let written = sqlx::query(&format!(
            "INSERT INTO public.orders (tenant, handle, title) VALUES ('{SHOP_B}', 'sync', 'synced')"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| describe(&e));
        let _ = tx.rollback().await;
        assert!(written.is_ok(), "the service role could not write a shop's row: {written:?}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_studio_reader_still_reads_every_shop() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        seed(&pool).await;
        let mut studio = claims("authenticated", Some(NOBODY), None);
        studio["supatype_studio"] = json!("read");
        assert_eq!(
            read_as(&pool, "authenticated", &studio, ORDERS).await,
            Ok(vec!["a-order".into(), "b-order".into()])
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// The push itself
// ---------------------------------------------------------------------------------------------

async fn column_nullable(pool: &PgPool, table: &str, column: &str) -> Option<bool> {
    sqlx::query_scalar::<_, String>(
        "SELECT is_nullable FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2",
    )
    .bind(table)
    .bind(column)
    .fetch_optional(pool)
    .await
    .expect("read the column")
    .map(|n| n == "YES")
}

async fn index_on(pool: &PgPool, table: &str, definition_part: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM pg_indexes
         WHERE schemaname = 'public' AND tablename = $1 AND indexdef LIKE '%' || $2 || '%')",
    )
    .bind(table)
    .bind(definition_part)
    .fetch_one(pool)
    .await
    .expect("read the indexes")
}

#[tokio::test(flavor = "multi_thread")]
async fn push_makes_a_required_indexed_column_and_a_second_push_changes_nothing() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        assert_eq!(
            column_nullable(&pool, "orders", "tenant").await,
            Some(false)
        );
        assert!(
            index_on(&pool, "orders", "(tenant)").await,
            "no index on the tenant column"
        );
        assert!(
            index_on(&pool, "orders", "(tenant, handle)").await,
            "no unique per shop"
        );
        let ast = tenanted();
        let again = push::prepare(&pool, &ast, "public").await.expect("plan");
        assert!(
            !again.has_changes(),
            "a second push wanted to change something"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_table_with_rows_becomes_tenanted_and_its_old_rows_stay_hidden_until_filled() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &schema(vec![orders(json!({}))])).await;
        common::exec(
            &pool,
            "INSERT INTO public.orders (handle, title) VALUES ('old', 'old-order')",
        )
        .await
        .expect("an untenanted row");

        let ast = schema(vec![orders(json!({ "tenanted": {} }))]);
        let plan = push::prepare(&pool, &ast, "public").await.expect("plan");
        assert!(
            plan.diff
                .warnings
                .iter()
                .any(|w| w.contains("tenant") && w.contains("orders")),
            "no warning about the rows with no tenant: {:?}",
            plan.diff.warnings
        );
        push::apply(&pool, plan, push::ApplyOptions::default())
            .await
            .expect("push");

        assert_eq!(column_nullable(&pool, "orders", "tenant").await, Some(true));
        let a = member(USER_A, SHOP_A);
        assert_eq!(
            read_as(&pool, "authenticated", &a, ORDERS).await,
            Ok(vec![])
        );

        common::exec(
            &pool,
            &format!("UPDATE public.orders SET tenant = '{SHOP_A}' WHERE true"),
        )
        .await
        .expect("fill the tenant");
        pushed(&pool, &ast).await;
        assert_eq!(
            column_nullable(&pool, "orders", "tenant").await,
            Some(false)
        );
        assert_eq!(
            read_as(&pool, "authenticated", &a, ORDERS).await,
            Ok(vec!["old-order".into()])
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn turning_tenanted_off_drops_the_column_and_policies_only_with_force() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &tenanted()).await;
        let plain = schema(vec![orders(json!({})), notes_untenanted()]);
        let refused = common::push(&pool, &plain).await;
        assert!(refused.is_err(), "dropping the tenant column went through without --force");
        assert_eq!(column_nullable(&pool, "orders", "tenant").await, Some(false));

        let force = push::ApplyOptions {
            consent: supatype_engine::differ::consent::Consent::All,
            ..Default::default()
        };
        common::push_with(&pool, &plain, force).await.expect("a forced push");
        assert_eq!(column_nullable(&pool, "orders", "tenant").await, None);
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_policies WHERE tablename = 'orders' AND policyname LIKE '%tenant%'",
        )
        .fetch_one(&pool)
        .await
        .expect("read the policies");
        assert_eq!(left, 0, "a tenant policy stayed");
    })
    .await;
}

fn notes_untenanted() -> Value {
    let mut model = notes();
    model["options"] = json!({});
    model["annotations"]["platform"] = json!({ "access": { "read": signed_in() } });
    model
}

/// `shops`, whose own `shop_id` uuid holds the tenant, named by the `app_metadata.shop_id` claim.
fn shops() -> Value {
    json!({
        "name": "Review",
        "fields": { "id": key_field(),
                    "shop_id": { "kind": "uuid", "required": true,
                                 "annotations": { "db": { "pgType": "UUID" } } },
                    "body": text(false) },
        "options": { "tenanted": { "column": "shop_id", "claim": "app_metadata.shop_id" } },
        "annotations": { "db": { "tableName": "reviews", "indexes": [] } }
    })
}

const SHOP_ID_A: &str = "11111111-1111-1111-1111-111111111111";
const SHOP_ID_B: &str = "22222222-2222-2222-2222-222222222222";

#[tokio::test(flavor = "multi_thread")]
async fn a_declared_uuid_tenant_column_isolates_by_its_own_claim() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &schema(vec![shops()])).await;
        common::exec(
            &pool,
            &format!(
                "INSERT INTO public.reviews (shop_id, body) VALUES
                   ('{SHOP_ID_A}', 'a-review'), ('{SHOP_ID_B}', 'b-review');"
            ),
        )
        .await
        .expect("seed");
        let a = json!({ "role": "authenticated", "sub": USER_A,
                        "app_metadata": { "shop_id": SHOP_ID_A } });
        let reviews = "SELECT body FROM public.reviews ORDER BY body";
        assert_eq!(
            read_as(&pool, "authenticated", &a, reviews).await,
            Ok(vec!["a-review".into()])
        );

        let mut tx = begin_as(&pool, "authenticated", &a).await;
        let shop: String = sqlx::query_scalar(
            "INSERT INTO public.reviews (body) VALUES ('mine') RETURNING shop_id::text",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap_or_else(|e| panic!("insert: {}", describe(&e)));
        let _ = tx.rollback().await;
        assert_eq!(shop, SHOP_ID_A);

        let planted =
            format!("INSERT INTO public.reviews (shop_id, body) VALUES ('{SHOP_ID_B}', 'planted')");
        let mut tx = begin_as(&pool, "authenticated", &a).await;
        let refused = sqlx::query(&planted)
            .execute(&mut *tx)
            .await
            .map_err(|e| describe(&e));
        let _ = tx.rollback().await;
        assert!(
            refused.as_ref().is_err_and(|e| e.starts_with("42501")),
            "the insert into another shop was not refused: {refused:?}"
        );
        let ast = schema(vec![shops()]);
        let again = push::prepare(&pool, &ast, "public").await.expect("plan");
        assert!(
            !again.has_changes(),
            "a second push wanted to change something"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Declarations push refuses
// ---------------------------------------------------------------------------------------------

fn refusal(model: Value) -> String {
    let doc = json!({ "astVersion": 2, "models": [model] });
    match parser::parse(&doc.to_string()) {
        Ok(_) => panic!("the schema was accepted, but it should have been refused"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn a_tenanted_singleton_is_refused() {
    let message = refusal(orders(json!({ "tenanted": {}, "singleton": true })));
    assert!(message.contains("singleton"), "{message}");
}

#[test]
fn a_tenant_column_that_is_not_a_column_name_is_refused() {
    let message = refusal(orders(json!({ "tenanted": { "column": "Shop-Id" } })));
    assert!(message.contains("Shop-Id"), "{message}");
}

#[test]
fn a_claim_that_is_not_a_dotted_path_is_refused() {
    let message = refusal(orders(
        json!({ "tenanted": { "claim": "app_metadata.tenant')--" } }),
    ));
    assert!(message.contains("claim"), "{message}");
}

#[test]
fn a_declared_tenant_field_of_the_wrong_kind_is_refused() {
    let mut model = orders(json!({ "tenanted": { "column": "title" } }));
    model["fields"]["title"] = json!({ "kind": "boolean", "required": true,
                                       "annotations": { "db": { "pgType": "BOOLEAN" } } });
    let message = refusal(model);
    assert!(message.contains("title"), "{message}");
}
