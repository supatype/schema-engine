//! A record's key keeps the value it was created with, for every writer, and a new model may not
//! be keyed on a value people type unless the schema promises it never changes (`NaturalKey<>`).

mod common;

use common::{exec, push};
use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::{differ, parser, parser::ast::SchemaAst, push, refusal};

fn text_key(natural: bool) -> Value {
    let mut f = json!({ "kind": "text", "primaryKey": true, "required": true,
                        "annotations": { "db": { "pgType": "TEXT", "unique": false } } });
    if natural {
        f["naturalKey"] = json!(true);
    }
    f
}

fn text() -> Value {
    json!({ "kind": "text", "required": false,
            "annotations": { "db": { "pgType": "TEXT", "unique": false } } })
}

fn uuid_key() -> Value {
    json!({ "kind": "uuid", "primaryKey": true, "required": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID", "unique": false } } })
}

fn schema(key: Value, key_name: &str) -> SchemaAst {
    let doc = json!({ "astVersion": 2, "models": [{
        "name": "Country",
        "fields": { key_name: key, "label": text() },
        "options": { "timestamps": false, "softDelete": false, "singleton": false },
        "annotations": { "db": { "tableName": "country", "indexes": [] }, "platform": {} }
    }]});
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn refused(e: &anyhow::Error) -> refusal::Refusal {
    refusal::of(e).expect("a typed refusal")
}

async fn trigger_exists(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'country_key_guard_trigger' \
         AND NOT tgisinternal)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[test]
fn a_new_model_keyed_on_a_typed_value_is_refused_in_a_diff_preview_too() {
    let ast = schema(text_key(false), "code");
    let e = differ::diff(&ast, &Default::default()).expect_err("refused");
    let r = refused(&e);
    assert_eq!(r.reason, "typed_primary_key");
    assert_eq!(r.details["model"], "Country");
    assert_eq!(r.details["table"], "country");
    assert_eq!(r.details["columns"], json!(["code"]));
    assert_eq!(r.line()["status"], "refused");
    assert!(r.message.contains("NaturalKey<>"), "{}", r.message);
    assert!(!r.message.contains('\u{2014}'), "{}", r.message);
}

#[test]
fn a_natural_key_or_a_database_made_key_is_not_refused() {
    differ::diff(&schema(text_key(true), "code"), &Default::default()).expect("natural");
    differ::diff(&schema(uuid_key(), "id"), &Default::default()).expect("uuid default");
}

#[test]
fn the_key_guard_is_one_update_of_trigger_for_every_writer() {
    use supatype_engine::generator::sql::triggers::{model_functions, model_triggers};
    use supatype_engine::managed::ObjectNames;
    let ast = schema(text_key(true), "code");
    let names = ObjectNames::for_schema(&ast);
    let model = &ast.models[0];
    let trigger = model_triggers(&ast, model, &names)
        .into_iter()
        .find(|t| t.name == "country_key_guard_trigger")
        .expect("a key guard trigger");
    let sql = trigger.create_sql("public");
    assert!(
        sql.contains("BEFORE UPDATE OF \"code\" ON \"public\".\"country\""),
        "{sql}"
    );
    assert!(sql.contains("FOR EACH ROW"), "{sql}");
    assert!(
        sql.contains("WHEN (OLD.\"code\" IS DISTINCT FROM NEW.\"code\")"),
        "{sql}"
    );
    assert!(
        !sql.contains("supatype_studio"),
        "no Studio claim: every writer: {sql}"
    );
    let function = model_functions(&ast, model, &names, "public")
        .into_iter()
        .find(|f| f.name == "key_guard_country")
        .expect("a key guard function");
    let create = function.create_sql();
    assert!(
        create.contains("SET search_path = pg_catalog, pg_temp"),
        "{create}"
    );
    assert!(
        !create.contains("SECURITY DEFINER"),
        "it reads nothing: {create}"
    );
}

#[test]
fn naturalkey_survives_the_wire_round_trip_and_is_left_out_when_false() {
    let natural = serde_json::to_value(schema(text_key(true), "code")).unwrap();
    assert_eq!(
        natural["models"][0]["fields"]["code"]["naturalKey"],
        json!(true)
    );
    let plain_uuid = serde_json::to_value(schema(uuid_key(), "id")).unwrap();
    assert!(plain_uuid["models"][0]["fields"]["id"]
        .get("naturalKey")
        .is_none());
    let v2 = parser::v2::serialize_schema(&schema(text_key(true), "code"));
    assert_eq!(v2["models"][0]["fields"]["code"]["naturalKey"], json!(true));
}

#[test]
fn a_natural_key_without_a_primary_key_is_a_parse_error() {
    let doc = json!({ "astVersion": 2, "models": [{ "name": "Country", "fields": {
        "code": { "kind": "text", "required": true, "naturalKey": true,
                  "annotations": { "db": { "pgType": "TEXT", "unique": false } } } },
        "options": { "timestamps": false, "softDelete": false } }]});
    let e = parser::parse(&doc.to_string()).expect_err("rejected");
    assert!(format!("{e:#}").contains("naturalKey"), "{e:#}");
}

#[tokio::test]
async fn push_refuses_a_new_typed_key_and_creates_nothing() {
    common::with_integration_pool(|pool| async move {
        let e = push(&pool, &schema(text_key(false), "code"))
            .await
            .expect_err("refused");
        assert_eq!(refused(&e).reason, "typed_primary_key");
        let exists: bool = sqlx::query_scalar("SELECT to_regclass('public.country') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!exists, "nothing was applied");
    })
    .await;
}

#[tokio::test]
async fn a_natural_key_is_fixed_for_every_writer_and_the_push_is_stable() {
    common::with_integration_pool(|pool| async move {
        let ast = schema(text_key(true), "code");
        push(&pool, &ast).await.expect("pushes");
        assert!(trigger_exists(&pool).await);
        let again = push(&pool, &ast).await.unwrap();
        assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");

        exec(
            &pool,
            "INSERT INTO public.country (code, label) VALUES ('GB', 'Britain')",
        )
        .await
        .unwrap();
        exec(
            &pool,
            "UPDATE public.country SET label = 'UK' WHERE code = 'GB'",
        )
        .await
        .expect("another column");
        exec(
            &pool,
            "UPDATE public.country SET code = 'GB' WHERE code = 'GB'",
        )
        .await
        .expect("the same value");

        let e = exec(
            &pool,
            "UPDATE public.country SET code = 'UK' WHERE code = 'GB'",
        )
        .await
        .expect_err("the key cannot change, even for the superuser");
        let db = e.as_database_error().expect("a database error");
        assert_eq!(db.code().as_deref(), Some("P0001"));
        assert_eq!(
            db.message(),
            "Cannot change code on \"country\": it is the record's key"
        );
        let pg = db.downcast_ref::<sqlx::postgres::PgDatabaseError>();
        assert_eq!(
            pg.detail(),
            Some("A record's key stays the value it was created with")
        );
        assert_eq!(
            pg.hint(),
            Some("Create a new record with the new value instead")
        );
        assert_eq!(pg.table(), Some("country"));
        assert_eq!(pg.column(), Some("code"));

        exec(&pool, "DELETE FROM public.country WHERE code = 'GB'")
            .await
            .expect("a record can still be deleted");
    })
    .await;
}

#[tokio::test]
async fn a_table_that_already_exists_is_grandfathered_and_still_guarded() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(text_key(true), "code")).await.unwrap();
        // The schema no longer says natural: the table is not new, so no refusal.
        let outcome = push(&pool, &schema(text_key(false), "code"))
            .await
            .expect("an existing table is not refused");
        assert!(matches!(
            outcome,
            push::Outcome::UpToDate { .. } | push::Outcome::Applied { .. }
        ));
        assert!(trigger_exists(&pool).await, "still guarded");
    })
    .await;
}

#[tokio::test]
async fn a_database_made_key_has_no_key_guard() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(uuid_key(), "id")).await.unwrap();
        assert!(!trigger_exists(&pool).await);
    })
    .await;
}
