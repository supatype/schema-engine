//! What a preview link reads of the snapshot tables: the newest version of a record on a model that
//! keeps drafts, and nothing at all of a model that keeps none.
//!
//! Every read here is made as `authenticated`, the role a preview token carries: the table owner is
//! not subject to row level security, so a read as the owner would prove nothing.

mod common;

use serde_json::{json, Value};
use sqlx::{pool::PoolConnection, PgConnection, Postgres};
use supatype_engine::parser;

const WRITER: &str = "11111111-1111-1111-1111-111111111111";
const POST: &str = "22222222-2222-2222-2222-222222222222";
const ENTRY: &str = "33333333-3333-3333-3333-333333333333";

/// The one-field blog fixture (`posts` keeps drafts, `ledger` history only) with the composite
/// models beside it (`memberships` keeps drafts, `bookings` history only) and `audits`, an
/// aggregate model with labelled versions and anyone signed in reading it.
fn fixture() -> Value {
    let mut doc: Value =
        serde_json::from_str(include_str!("fixtures/versioned_blog.json")).unwrap();
    let composite: Value =
        serde_json::from_str(include_str!("fixtures/versioned_composite.json")).unwrap();
    let mut audit = doc["models"][1].clone();
    audit["name"] = json!("Audit");
    audit["options"]["versions"] = json!({ "drafts": false, "keep": 20, "labels": "semver" });
    audit["annotations"]["db"]["tableName"] = json!("audits");
    let models = doc["models"].as_array_mut().expect("a schema has models");
    models.push(composite["models"][0].clone());
    models.push(composite["models"][1].clone());
    models.push(audit);
    doc
}

async fn run(db: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn claim(db: &mut PgConnection, claims: Value) {
    sqlx::query("SELECT set_config('request.jwt.claims', $1, false)")
        .bind(claims.to_string())
        .execute(db)
        .await
        .expect("set claims");
}

/// Push the fixture and write two states of every record: a first one, then a second.
async fn prepare(pool: &sqlx::PgPool) -> PoolConnection<Postgres> {
    let ast = parser::parse(&fixture().to_string()).expect("the fixture parses");
    common::push(pool, &ast).await.expect("the fixture pushes");
    let mut db = pool.acquire().await.expect("one connection");
    claim(&mut db, json!({ "sub": WRITER, "role": "authenticated" })).await;
    run(
        &mut db,
        &format!(
            "INSERT INTO public.posts (id, title) VALUES ('{POST}', 'withdrawn sentence');
             SELECT supatype.create_draft('posts', '{POST}', '{{\"title\": \"shared\"}}');
             INSERT INTO public.memberships (org, seat, role) VALUES ('acme', 3, 'withdrawn');
             SELECT supatype.create_draft('memberships',
               '{{\"org\": \"acme\", \"seat\": 3}}'::jsonb, '{{\"role\": \"shared\"}}'::jsonb);
             INSERT INTO public.ledger (id, note) VALUES ('{ENTRY}', 'old secret');
             UPDATE public.ledger SET note = 'new secret' WHERE id = '{ENTRY}';
             INSERT INTO public.audits (id, note) VALUES ('{ENTRY}', 'old secret');
             UPDATE public.audits SET note = 'new secret' WHERE id = '{ENTRY}';
             INSERT INTO public.bookings (venue, slot, note) VALUES ('{ENTRY}', 1, 'old secret');
             UPDATE public.bookings SET note = 'new secret' WHERE slot = 1;"
        ),
    )
    .await;
    db
}

/// Become the bearer of a link: `scope` `project`, or a record link's model and key.
async fn bearer(db: &mut PgConnection, mut preview: Value) {
    run(db, "RESET ROLE").await;
    let epoch: i32 = sqlx::query_scalar("SELECT _supatype.preview_epoch()")
        .fetch_one(&mut *db)
        .await
        .expect("read the epoch");
    preview["epoch"] = json!(epoch);
    claim(db, json!({ "role": "authenticated", "preview": preview })).await;
    run(db, "SET ROLE authenticated").await;
}

async fn texts(db: &mut PgConnection, sql: &str) -> Vec<String> {
    sqlx::query_scalar(sql)
        .fetch_all(db)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

const POST_HISTORY: &str = "SELECT data->>'title' FROM public.posts_versions ORDER BY version";
const SEAT_HISTORY: &str = "SELECT data->>'role' FROM public.memberships_versions ORDER BY version";

/// Every read of a history-only model's snapshots, by table and by the version functions.
async fn assert_no_history(db: &mut PgConnection) {
    for table in ["ledger_versions", "audits_versions", "bookings_versions"] {
        let rows = texts(db, &format!("SELECT data->>'note' FROM public.{table}")).await;
        assert!(rows.is_empty(), "a link read {table}: {rows:?}");
    }
    for model in ["ledger", "audits"] {
        let listed: Value = sqlx::query_scalar(&format!(
            "SELECT supatype.list_versions('{model}', '{ENTRY}')"
        ))
        .fetch_one(&mut *db)
        .await
        .expect("list_versions");
        assert_eq!(listed, json!([]), "a link listed {model}'s versions");
        sqlx::query(&format!(
            "SELECT supatype.get_version('{model}', '{ENTRY}', '1')"
        ))
        .execute(&mut *db)
        .await
        .expect_err("a link read one version by number");
    }
}

#[tokio::test]
async fn a_project_link_opens_only_the_newest_draft_and_no_history_only_model() {
    common::with_integration_pool(|pool| async move {
        let mut db = prepare(&pool).await;
        bearer(&mut db, json!({ "scope": "project" })).await;

        assert_no_history(&mut db).await;
        assert_eq!(texts(&mut db, POST_HISTORY).await, ["shared"]);
        assert_eq!(texts(&mut db, SEAT_HISTORY).await, ["shared"]);
        // What the link is for still works, through both draft views.
        assert_eq!(
            texts(&mut db, "SELECT title FROM draft.posts").await,
            ["shared"]
        );
        assert_eq!(
            texts(&mut db, "SELECT role FROM draft.memberships").await,
            ["shared"]
        );
    })
    .await;
}

#[tokio::test]
async fn a_record_link_is_as_narrow() {
    common::with_integration_pool(|pool| async move {
        let mut db = prepare(&pool).await;
        for model in ["ledger", "audits"] {
            let link = json!({ "scope": "record", "model": model, "record_id": ENTRY });
            bearer(&mut db, link).await;
            assert_no_history(&mut db).await;
        }
        let key = json!({ "venue": ENTRY, "slot": "1" });
        bearer(
            &mut db,
            json!({ "scope": "record", "model": "bookings", "record_key": key }),
        )
        .await;
        assert_no_history(&mut db).await;

        bearer(
            &mut db,
            json!({ "scope": "record", "model": "posts", "record_id": POST }),
        )
        .await;
        assert_eq!(texts(&mut db, POST_HISTORY).await, ["shared"]);
        assert_eq!(
            texts(&mut db, "SELECT title FROM draft.posts").await,
            ["shared"]
        );
        assert!(texts(&mut db, SEAT_HISTORY).await.is_empty());

        let key = json!({ "org": "acme", "seat": "3" });
        bearer(
            &mut db,
            json!({ "scope": "record", "model": "memberships", "record_key": key }),
        )
        .await;
        assert_eq!(texts(&mut db, SEAT_HISTORY).await, ["shared"]);
        assert!(texts(&mut db, POST_HISTORY).await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn whoever_wrote_the_versions_still_reads_all_of_them_and_the_helpers_tell_nobody_else() {
    common::with_integration_pool(|pool| async move {
        let mut db = prepare(&pool).await;
        run(&mut db, "SET ROLE authenticated").await;
        assert_eq!(
            texts(&mut db, POST_HISTORY).await,
            ["withdrawn sentence", "shared"]
        );
        assert_eq!(texts(&mut db, SEAT_HISTORY).await, ["withdrawn", "shared"]);

        // Without a link, neither helper says which version is newest.
        let answered: bool = sqlx::query_scalar(&format!(
            "SELECT _supatype.preview_reads_version('posts', '{POST}', 2)
                 OR _supatype.preview_reads_version_key('memberships',
                      '{{\"org\": \"acme\", \"seat\": 3}}'::jsonb, 2)"
        ))
        .fetch_one(&mut *db)
        .await
        .expect("call the helpers");
        assert!(!answered);
    })
    .await;
}
