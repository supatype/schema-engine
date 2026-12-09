//! A target's key changes shape while relations point at it.
//!
//! `Membership` goes from one key field (`id`) to two (`org`, `seat`) and back. The link columns of
//! the relation follow the key, so the old ones are dropped and new ones added: a drop that loses
//! the links, which needs consent and says so. Nothing is carried over automatically. The way to keep
//! the links is to declare the new columns first, push, backfill them, and only then change the key.

mod common;

use common::composite::{assignment, link, model, text, text_key, uuid};
use common::{exec, push, push_with};
use serde_json::{json, Value};
use supatype_engine::{parser, parser::ast::SchemaAst, push as engine_push};

fn schema(models: Vec<Value>) -> SchemaAst {
    let document = json!({ "astVersion": 2, "models": models });
    parser::parse(&document.to_string()).expect("fixture parses")
}

/// `Membership` keyed by a generated `id`, with `org` and `seat` as plain columns.
fn membership_by_id() -> Value {
    let id = json!({ "kind": "uuid", "required": true, "primaryKey": true,
                     "default": { "kind": "genRandomUuid" },
                     "annotations": { "db": { "pgType": "UUID", "unique": false } } });
    model(
        "Membership",
        "membership",
        json!({ "id": id, "org": text(true), "seat": text(true) }),
    )
}

/// `Membership` keyed by (`org`, `seat`).
fn membership_by_org_and_seat() -> Value {
    model(
        "Membership",
        "membership",
        json!({ "org": text_key(), "seat": text_key() }),
    )
}

/// `Membership` keyed by (`org`, `seat`), with a generated `id` that is not part of the key. A key
/// cannot yet move onto a column the push has to add in the same change, so the way back to `id`
/// starts from a model that already has one.
fn membership_by_org_and_seat_with_an_id() -> Value {
    let id = json!({ "kind": "uuid", "required": true, "default": { "kind": "genRandomUuid" },
                     "annotations": { "db": { "pgType": "UUID", "unique": false } } });
    model(
        "Membership",
        "membership",
        json!({ "id": id, "org": text_key(), "seat": text_key() }),
    )
}

fn assignment_to_membership() -> Value {
    assignment(json!({ "membership": link(false, json!({})) }))
}

fn keyed_by_id() -> SchemaAst {
    schema(vec![membership_by_id(), assignment_to_membership()])
}

fn keyed_by_org_and_seat() -> SchemaAst {
    schema(vec![
        membership_by_org_and_seat(),
        assignment_to_membership(),
    ])
}

fn forced() -> engine_push::ApplyOptions {
    engine_push::ApplyOptions {
        force: true,
        ..Default::default()
    }
}

async fn columns_of(pool: &sqlx::PgPool, table: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = $1 ORDER BY column_name",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("read the columns")
}

/// The warnings of the plan a push would run.
async fn plan_warnings(pool: &sqlx::PgPool, ast: &SchemaAst) -> Vec<String> {
    engine_push::prepare(pool, ast, "public")
        .await
        .expect("plans")
        .diff
        .warnings
}

/// The foreign keys of `assignment`: each one's columns in key order and what it references.
async fn assignment_keys(pool: &sqlx::PgPool) -> Vec<(Vec<String>, String)> {
    sqlx::query_as(
        "SELECT ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(n, o)                       JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n ORDER BY k.o),                 c.confrelid::regclass::text            FROM pg_constraint c WHERE c.conrelid = 'public.assignment'::regclass AND c.contype = 'f'           ORDER BY c.conname",
    )
    .fetch_all(pool)
    .await
    .expect("read the foreign keys")
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[tokio::test]
async fn a_key_that_grows_drops_the_old_link_and_names_the_links_it_loses() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_id()).await.expect("pushes");
        let grown = keyed_by_org_and_seat();

        let warnings = plan_warnings(&pool, &grown).await;
        let expected = "drops assignment.membership_id, which holds links to Membership; they are not carried to (membership_org, membership_seat)";
        assert!(warnings.iter().any(|w| w == expected), "{warnings:?}");

        let refused = push(&pool, &grown).await.expect_err("a destructive push needs consent");
        assert!(refused.to_string().contains("destructive"), "{refused}");
        assert_eq!(columns_of(&pool, "assignment").await, strings(&["id", "membership_id"]));

        push_with(&pool, &grown, forced()).await.expect("the consented push applies");
        assert_eq!(
            columns_of(&pool, "assignment").await,
            strings(&["id", "membership_org", "membership_seat"])
        );
        assert_eq!(
            assignment_keys(&pool).await,
            vec![(strings(&["membership_org", "membership_seat"]), "membership".to_string())]
        );
        let again = push(&pool, &grown).await.expect("a second push");
        assert!(matches!(again, engine_push::Outcome::UpToDate { .. }), "{again:?}");
    })
    .await;
}

#[tokio::test]
async fn a_key_that_shrinks_drops_both_link_columns_and_names_the_links_it_loses() {
    common::with_integration_pool(|pool| async move {
        let grown = schema(vec![
            membership_by_org_and_seat_with_an_id(),
            assignment_to_membership(),
        ]);
        push(&pool, &grown).await.expect("pushes");
        let shrunk = keyed_by_id();

        let warnings = plan_warnings(&pool, &shrunk).await;
        for column in ["membership_org", "membership_seat"] {
            let expected = format!(
                "drops assignment.{column}, which holds links to Membership; they are not carried to (membership_id)"
            );
            assert!(warnings.contains(&expected), "{warnings:?}");
        }
        assert!(push(&pool, &shrunk).await.is_err(), "the drops need consent");

        push_with(&pool, &shrunk, forced()).await.expect("the consented push applies");
        assert_eq!(columns_of(&pool, "assignment").await, strings(&["id", "membership_id"]));
        assert_eq!(
            assignment_keys(&pool).await,
            vec![(strings(&["membership_id"]), "membership".to_string())]
        );
    })
    .await;
}

/// `Membership` still keyed by `id`, with the future link columns declared on `Assignment` as
/// plain optional columns.
fn keyed_by_id_with_declared_links() -> SchemaAst {
    let fields = json!({ "membership": link(false, json!({})),
                         "membership_org": text(false), "membership_seat": text(false) });
    schema(vec![membership_by_id(), assignment(fields)])
}

fn keyed_by_org_and_seat_with_declared_links() -> SchemaAst {
    let fields = json!({ "membership": link(false, json!({})),
                         "membership_org": text(false), "membership_seat": text(false) });
    schema(vec![membership_by_org_and_seat(), assignment(fields)])
}

#[tokio::test]
async fn declaring_the_columns_first_keeps_every_link_through_the_key_change() {
    common::with_integration_pool(|pool| async move {
        let _ = uuid;
        push(&pool, &keyed_by_id_with_declared_links()).await.expect("step one pushes");
        exec(
            &pool,
            "INSERT INTO membership (id, org, seat) VALUES                ('00000000-0000-0000-0000-000000000001', 'acme', '1');              INSERT INTO assignment (id, membership_id) VALUES                ('00000000-0000-0000-0000-0000000000a1', '00000000-0000-0000-0000-000000000001');              UPDATE assignment a SET membership_org = m.org, membership_seat = m.seat                FROM membership m WHERE m.id = a.membership_id;",
        )
        .await
        .expect("the backfill");

        push_with(&pool, &keyed_by_org_and_seat_with_declared_links(), forced())
            .await
            .expect("step two applies");

        let links: Vec<(String, String)> =
            sqlx::query_as("SELECT membership_org, membership_seat FROM assignment")
                .fetch_all(&pool)
                .await
                .expect("read the links");
        assert_eq!(links, vec![("acme".to_string(), "1".to_string())]);
        assert_eq!(
            assignment_keys(&pool).await,
            vec![(strings(&["membership_org", "membership_seat"]), "membership".to_string())]
        );
    })
    .await;
}

#[tokio::test]
async fn a_foreign_key_we_do_not_manage_on_the_old_key_refuses_before_any_change() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_id()).await.expect("pushes");
        exec(
            &pool,
            "CREATE TABLE audit_note (membership_id uuid CONSTRAINT audit_note_membership_fk                REFERENCES membership (id));",
        )
        .await
        .expect("a table of our own");

        let refused = push_with(&pool, &keyed_by_org_and_seat(), forced())
            .await
            .expect_err("the key cannot change under a foreign key we would not put back");
        assert!(refused.to_string().contains("audit_note_membership_fk"), "{refused}");
        assert_eq!(columns_of(&pool, "assignment").await, strings(&["id", "membership_id"]));
    })
    .await;
}
