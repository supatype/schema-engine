//! The `email` schema: made by the first push that declares emails, for the API server to keep
//! designs and history in, and never dropped or looked into again.

mod common;

use common::{push, push_consenting};
use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push::{self, Outcome};

const DESIGN: &str = "CREATE TABLE email.designs (name text PRIMARY KEY, subject text NOT NULL);
     INSERT INTO email.designs VALUES ('booking-confirmed', 'See you soon')";

/// A project with one model, `extra` naming a second column when not empty, and `emails` when
/// there are any.
fn document(emails: &[&str], extra: &str) -> SchemaAst {
    let mut fields = json!({ "id": { "kind": "uuid", "primaryKey": true, "required": true,
        "default": { "kind": "genRandomUuid" } } });
    if !extra.is_empty() {
        fields[extra] = json!({ "kind": "text" });
    }
    let mut doc: Value = json!({
        "astVersion": 2,
        "models": [{
            "name": "Booking",
            "fields": fields,
            "options": { "timestamps": false, "softDelete": false, "singleton": false },
            "annotations": { "db": { "tableName": "bookings", "indexes": [] } }
        }]
    });
    if !emails.is_empty() {
        doc["emails"] = json!(emails);
    }
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn on(extra: &str) -> SchemaAst {
    document(&["booking-confirmed"], extra)
}

async fn scalar_bool(pool: &PgPool, sql: &str) -> bool {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

async fn schema_exists(pool: &PgPool) -> bool {
    scalar_bool(
        pool,
        "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'email')",
    )
    .await
}

async fn make_design(pool: &PgPool) {
    sqlx::raw_sql(DESIGN)
        .execute(pool)
        .await
        .expect("the server makes its table");
}

async fn assert_design_kept(pool: &PgPool) {
    let subject: String =
        sqlx::query_scalar("SELECT subject FROM email.designs WHERE name = 'booking-confirmed'")
            .fetch_one(pool)
            .await
            .expect("the design is still there");
    assert_eq!(subject, "See you soon");
}

#[tokio::test]
async fn the_first_push_with_emails_makes_a_closed_schema() {
    common::with_integration_pool(|pool| async move {
        push_consenting(&pool, &document(&[], ""))
            .await
            .expect("without emails");
        assert!(!schema_exists(&pool).await, "no emails, no schema");

        // Nothing else changes, so this is the up-to-date path.
        let outcome = push(&pool, &on("")).await.expect("emails on");
        assert!(matches!(outcome, Outcome::UpToDate { .. }), "{outcome:?}");
        assert!(schema_exists(&pool).await);

        for role in ["anon", "authenticated", "service_role"] {
            for privilege in ["USAGE", "CREATE"] {
                let held = format!("SELECT has_schema_privilege('{role}', 'email', '{privilege}')");
                assert!(!scalar_bool(&pool, &held).await, "{role} holds {privilege}");
            }
        }
        assert!(
            scalar_bool(
                &pool,
                "SELECT NOT EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a \
                 WHERE n.nspname = 'email' AND a.grantee = 0)"
            )
            .await,
            "PUBLIC holds nothing"
        );
        for privilege in ["USAGE", "CREATE"] {
            let held =
                format!("SELECT has_schema_privilege('supatype_admin', 'email', '{privilege}')");
            assert!(
                scalar_bool(&pool, &held).await,
                "the server lacks {privilege}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn turning_emails_off_keeps_the_schema_and_its_rows() {
    common::with_integration_pool(|pool| async move {
        push_consenting(&pool, &on("")).await.expect("emails on");
        make_design(&pool).await;

        // The server's tables are neither a change nor drift.
        let ast = on("");
        let plan = push::prepare(&pool, &ast, "public").await.expect("plan");
        assert!(!plan.has_changes(), "server tables read as a change");
        drop(plan);

        // Off with nothing else to do, then off and on again around real DDL, forced.
        push(&pool, &document(&[], ""))
            .await
            .expect("emails off, no change");
        assert_design_kept(&pool).await;
        push_consenting(&pool, &document(&[], "note"))
            .await
            .expect("emails off, a column added");
        assert_design_kept(&pool).await;
        push_consenting(&pool, &document(&[], ""))
            .await
            .expect("emails off, a column dropped");
        assert_design_kept(&pool).await;
        push(&pool, &on("")).await.expect("emails on again");
        assert_design_kept(&pool).await;
    })
    .await;
}

#[tokio::test]
async fn a_schema_called_email_that_supatype_did_not_make_refuses_the_push() {
    common::with_integration_pool(|pool| async move {
        sqlx::raw_sql(
            "CREATE SCHEMA email; CREATE TABLE email.mine (id int); \
             GRANT USAGE ON SCHEMA email TO anon",
        )
        .execute(&pool)
        .await
        .expect("someone else's schema");

        let err = push_consenting(&pool, &on("")).await.expect_err("refused");
        let message = format!("{err:#}");
        assert!(
            message.contains("schema \"email\" already exists"),
            "{message}"
        );
        assert!(
            scalar_bool(
                &pool,
                "SELECT has_schema_privilege('anon', 'email', 'USAGE')"
            )
            .await,
            "their grants were touched"
        );
        assert!(
            scalar_bool(&pool, "SELECT to_regclass('public.bookings') IS NULL").await,
            "nothing of the push is applied"
        );

        // A project without emails is not concerned with it.
        push_consenting(&pool, &document(&[], ""))
            .await
            .expect("without emails");
    })
    .await;
}

#[tokio::test]
async fn a_project_schema_called_email_refuses_emails() {
    common::with_integration_pool(|pool| async move {
        let ast = on("");
        let err = match push::prepare(&pool, &ast, "email").await {
            Ok(plan) => push::apply(&pool, plan, common::consenting())
                .await
                .expect_err("refused"),
            Err(e) => e,
        };
        let message = format!("{err:#}");
        assert!(message.contains("pg_schema"), "{message}");
        assert!(!schema_exists(&pool).await);
    })
    .await;
}
