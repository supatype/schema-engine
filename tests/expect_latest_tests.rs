//! `rollback --expect-latest` and `push --expect-latest` / `--expect-no-migrations`: a caller that
//! read the history, then started the engine, is refused when the history moved in between.
//!
//! The check runs once the engine holds its lock, before anything is changed, and a refusal is the
//! stable reason `expected_latest_mismatch` naming both migrations. Without an expectation nothing
//! is checked.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::push::{self, ApplyOptions, Outcome};
use supatype_engine::state::migration_history::{self, ExpectedLatest, ExpectedLatestMismatch};
use supatype_engine::{parser, parser::ast::SchemaAst};

use common::push as push_schema;

/// A `posts` table with a text column per name.
fn posts(columns: &[&str]) -> SchemaAst {
    let mut fields = serde_json::Map::new();
    fields.insert(
        "id".into(),
        json!({ "kind": "integer", "primaryKey": true, "naturalKey": true, "required": true,
                "annotations": { "db": { "pgType": "INTEGER", "unique": false } } }),
    );
    for column in columns {
        fields.insert(
            (*column).into(),
            json!({ "kind": "text", "required": false,
                    "annotations": { "db": { "pgType": "TEXT", "unique": false } } }),
        );
    }
    let doc = json!({
        "astVersion": 2,
        "models": [{
            "name": "Post",
            "fields": fields,
            "options": { "timestamps": false, "softDelete": false, "singleton": false },
            "annotations": { "db": { "tableName": "posts", "indexes": [] },
                             "platform": { "access": { "read": { "type": "public" } } } }
        }]
    });
    parser::parse(&doc.to_string()).expect("fixture parses")
}

async fn newest(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar(
        "SELECT name FROM _supatype.migrations WHERE rolled_back = false \
         AND COALESCE(status, 'applied') = 'applied' ORDER BY applied_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn applied_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM _supatype.migrations WHERE rolled_back = false")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn has_column(pool: &PgPool, column: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'posts' AND column_name = $1)",
    )
    .bind(column)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Plans `ast` and applies it with `options`, as a caller does.
async fn apply_to(
    pool: &PgPool,
    ast: &SchemaAst,
    options: ApplyOptions,
) -> anyhow::Result<Outcome> {
    let plan = push::prepare(pool, ast, "public").await?;
    push::apply(pool, plan, options).await
}

fn expecting(expect: ExpectedLatest) -> ApplyOptions {
    ApplyOptions {
        expect_latest: Some(expect),
        ..Default::default()
    }
}

fn mismatch(e: &anyhow::Error) -> ExpectedLatestMismatch {
    e.downcast_ref::<ExpectedLatestMismatch>()
        .unwrap_or_else(|| panic!("not an expected_latest_mismatch: {e}"))
        .clone()
}

/// Two pushes, so a rollback has a prior migration. Returns the names of the first and second.
async fn two_pushes(pool: &PgPool) -> (String, String) {
    push_schema(pool, &posts(&[])).await.unwrap();
    let first = newest(pool).await.expect("the first push is recorded");
    push_schema(pool, &posts(&["title"])).await.unwrap();
    let second = newest(pool).await.expect("the second push is recorded");
    assert_ne!(first, second);
    (first, second)
}

#[tokio::test]
async fn a_rollback_expecting_a_migration_that_is_not_the_newest_changes_nothing() {
    common::with_integration_pool(|pool| async move {
        let (first, second) = two_pushes(&pool).await;

        let expect = ExpectedLatest::Migration(first.clone());
        let refused = migration_history::apply_rollback_expecting(&pool, "public", Some(&expect))
            .await
            .expect_err("the newest migration is not the one expected");

        let r = mismatch(&refused);
        assert_eq!(r.expected.as_deref(), Some(first.as_str()));
        assert_eq!(r.actual.as_deref(), Some(second.as_str()));
        assert_eq!(newest(&pool).await.as_deref(), Some(second.as_str()));
        assert!(
            has_column(&pool, "title").await,
            "the second push was undone"
        );
        assert_eq!(applied_count(&pool).await, 2);
    })
    .await;
}

#[tokio::test]
async fn a_rollback_expecting_the_newest_migration_rolls_it_back() {
    common::with_integration_pool(|pool| async move {
        let (first, second) = two_pushes(&pool).await;

        let expect = ExpectedLatest::Migration(second.clone());
        let result = migration_history::apply_rollback_expecting(&pool, "public", Some(&expect))
            .await
            .expect("the expectation holds");

        assert_eq!(result.name, second);
        assert_eq!(newest(&pool).await.as_deref(), Some(first.as_str()));
        assert!(!has_column(&pool, "title").await);
    })
    .await;
}

#[tokio::test]
async fn a_rollback_without_an_expectation_rolls_back_the_newest_as_before() {
    common::with_integration_pool(|pool| async move {
        let (first, second) = two_pushes(&pool).await;
        let result = migration_history::apply_rollback(&pool, "public")
            .await
            .expect("no expectation, no check");
        assert_eq!(result.name, second);
        assert_eq!(newest(&pool).await.as_deref(), Some(first.as_str()));
    })
    .await;
}

#[tokio::test]
async fn a_push_expecting_a_migration_that_is_not_the_newest_applies_nothing() {
    common::with_integration_pool(|pool| async move {
        let (first, second) = two_pushes(&pool).await;

        let options = expecting(ExpectedLatest::Migration(first.clone()));
        let refused = apply_to(&pool, &posts(&["title", "body"]), options).await
            .expect_err("the history moved since the plan");

        let r = mismatch(&refused);
        assert_eq!(r.expected.as_deref(), Some(first.as_str()));
        assert_eq!(r.actual.as_deref(), Some(second.as_str()));
        assert!(!has_column(&pool, "body").await);
        assert_eq!(newest(&pool).await.as_deref(), Some(second.as_str()));
        let failed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM _supatype.migrations WHERE COALESCE(status, 'applied') <> 'applied'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(failed, 0, "a refusal records no failed migration");
    })
    .await;
}

#[tokio::test]
async fn a_push_expecting_the_newest_migration_applies() {
    common::with_integration_pool(|pool| async move {
        let (_, second) = two_pushes(&pool).await;

        let outcome = apply_to(
            &pool,
            &posts(&["title", "body"]),
            expecting(ExpectedLatest::Migration(second)),
        )
        .await
        .expect("the expectation holds");
        assert!(matches!(outcome, Outcome::Applied { .. }));
        assert!(has_column(&pool, "body").await);
    })
    .await;
}

#[tokio::test]
async fn a_push_with_nothing_to_apply_checks_the_expectation_too() {
    common::with_integration_pool(|pool| async move {
        let (first, second) = two_pushes(&pool).await;

        let options = expecting(ExpectedLatest::Migration(first.clone()));
        let refused = apply_to(&pool, &posts(&["title"]), options)
            .await
            .expect_err("an up-to-date push is refused as well");
        assert_eq!(mismatch(&refused).actual.as_deref(), Some(second.as_str()));

        // The engine's lock was given back: the next writer is not refused as busy.
        let options = expecting(ExpectedLatest::Migration(second));
        let outcome = apply_to(&pool, &posts(&["title"]), options)
            .await
            .expect("the lock is free");
        assert!(matches!(outcome, Outcome::UpToDate { .. }));
    })
    .await;
}

#[tokio::test]
async fn a_push_expecting_no_migrations_applies_to_a_fresh_database_only() {
    common::with_integration_pool(|pool| async move {
        apply_to(&pool, &posts(&[]), expecting(ExpectedLatest::NoMigrations))
            .await
            .expect("a fresh database has no applied migration");
        let first = newest(&pool).await.expect("the push is recorded");

        let refused = apply_to(
            &pool,
            &posts(&["title"]),
            expecting(ExpectedLatest::NoMigrations),
        )
        .await
        .expect_err("a migration has been applied now");
        let r = mismatch(&refused);
        assert_eq!(r.expected, None);
        assert_eq!(r.actual.as_deref(), Some(first.as_str()));
        assert!(!has_column(&pool, "title").await);
    })
    .await;
}

#[tokio::test]
async fn a_push_expecting_a_migration_on_a_fresh_database_is_refused() {
    common::with_integration_pool(|pool| async move {
        let options = expecting(ExpectedLatest::Migration("push_1".into()));
        let refused = apply_to(&pool, &posts(&[]), options)
            .await
            .expect_err("there is no newest migration");
        let r = mismatch(&refused);
        assert_eq!(r.expected.as_deref(), Some("push_1"));
        assert_eq!(r.actual, None);
        assert_eq!(applied_count(&pool).await, 0);
    })
    .await;
}

/// The engine binary with `args` on `url` and the AST document `doc`: exit success, stdout, stderr.
async fn engine(url: &str, doc: &str, args: &[&str]) -> (bool, String, String) {
    let input = std::env::temp_dir().join(common::ephemeral_name("expect_latest_ast") + ".json");
    std::fs::write(&input, doc).unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_supatype-engine"))
        .env_remove("DATABASE_URL")
        .arg("-i")
        .arg(&input)
        .args(args)
        .args(["--database-url", url])
        .output()
        .await
        .expect("run the engine");
    let _ = std::fs::remove_file(&input);
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The last stdout line that is a refusal.
fn refusal_line(stdout: &str) -> Value {
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["status"] == "refused")
        .unwrap_or_else(|| panic!("no refusal on stdout: {stdout}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_binary_refuses_a_rollback_whose_expectation_no_longer_holds() {
    common::with_integration_url(|url| async move {
        let pool = PgPool::connect(&url).await.unwrap();
        let (first, second) = two_pushes(&pool).await;
        let doc = "{}";

        let (ok, stdout, stderr) =
            engine(&url, doc, &["rollback", "--expect-latest", &first]).await;
        assert!(!ok, "a refused rollback exits non-zero");
        let line = refusal_line(&stdout);
        assert_eq!(line["reason"], "expected_latest_mismatch");
        assert_eq!(line["expected"], first.as_str());
        assert_eq!(line["actual"], second.as_str());
        assert!(stderr.contains("expected_latest_mismatch"), "{stderr}");
        assert_eq!(newest(&pool).await.as_deref(), Some(second.as_str()));

        let (ok, stdout, _) = engine(&url, doc, &["rollback", "--expect-latest", &second]).await;
        assert!(ok, "the expectation holds: {stdout}");
        assert_eq!(newest(&pool).await.as_deref(), Some(first.as_str()));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_binary_refuses_both_push_expectations_at_once() {
    common::with_integration_url(|url| async move {
        let args = [
            "push",
            "--expect-latest",
            "push_1",
            "--expect-no-migrations",
        ];
        let (ok, _, stderr) = engine(&url, "{}", &args).await;
        assert!(!ok);
        assert!(stderr.contains("cannot be used with"), "{stderr}");
    })
    .await;
}
