//! A refused writer gives the engine's lock back before it returns.
//!
//! `adopt`, `doctor --rebaseline`, `rollback` and `migrate --record` each take the engine's lock
//! for their transaction. When one refused, its transaction was dropped rather than rolled back,
//! and sqlx rolls a dropped transaction back from a background task some time later. Until that
//! task ran the lock stayed held, so the next writer, on another pooled connection, was refused
//! with "another push, adopt, rebaseline or rollback is running" although nothing was running.
//!
//! Each test refuses the same way many times in a row: every refusal has to be its own, never
//! the engine-busy one a leaked lock produces.

mod common;

use serde_json::json;
use sqlx::PgPool;
use supatype_engine::{
    adopt, inspect, migrate_file, parser, parser::ast::SchemaAst, push::EngineBusy,
    state::migration_history,
};

use common::{exec, push};

/// Enough back-to-back refusals that a lock left to a background rollback is caught.
const ROUNDS: usize = 25;

fn posts() -> SchemaAst {
    let doc = json!({
        "astVersion": 2,
        "models": [{
            "name": "Post",
            "fields": {
                "id": { "kind": "integer", "primaryKey": true, "naturalKey": true, "required": true,
                        "annotations": { "db": { "pgType": "INTEGER", "unique": false } } },
                "title": { "kind": "text", "required": true,
                           "annotations": { "db": { "pgType": "TEXT", "unique": false } } }
            },
            "options": { "timestamps": false, "softDelete": false, "singleton": false },
            "annotations": { "db": { "tableName": "posts", "indexes": [] },
                             "platform": { "access": { "read": { "type": "public" },
                                                       "create": { "type": "public" } } } }
        }]
    });
    parser::parse(&doc.to_string()).expect("fixture parses")
}

/// Runs `refuse` [`ROUNDS`] times and asserts every round failed with the first round's error,
/// and that none of them was the engine reporting itself busy.
async fn refuses_alike<F, Fut, T>(what: &str, mut refuse: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let mut first: Option<String> = None;
    for round in 0..ROUNDS {
        let Err(error) = refuse().await else {
            panic!("{what} round {round} was not refused");
        };
        assert!(
            error.downcast_ref::<EngineBusy>().is_none(),
            "{what} round {round} found the engine's lock still held: {error:#}"
        );
        let message = format!("{error:#}");
        match &first {
            None => first = Some(message),
            Some(expected) => assert_eq!(&message, expected, "{what} round {round}"),
        }
    }
}

#[tokio::test]
async fn a_refused_rebaseline_releases_the_lock() {
    common::with_integration_pool(|pool| async move {
        let ast = posts();
        push(&pool, &ast).await.unwrap();
        exec(
            &pool,
            "ALTER POLICY posts_select ON public.posts USING (false)",
        )
        .await
        .unwrap();
        // The preview named nothing, and there is drift: refused every time.
        let seen: Vec<String> = Vec::new();
        refuses_alike("rebaseline", || {
            inspect::rebaseline_previewed(&pool, &ast, "public", true, Some(&seen))
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn a_refused_adopt_releases_the_lock() {
    common::with_integration_pool(|pool| async move {
        let ast = posts();
        push(&pool, &ast).await.unwrap();
        let keys = vec!["policy:posts.posts_select".to_string()];
        refuses_alike("adopt", || {
            adopt::run(
                &pool,
                &ast,
                "public",
                adopt::Request {
                    release: &keys,
                    reclaim: &keys,
                    apply: true,
                    ..adopt::Request::default()
                },
            )
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn a_refused_rollback_releases_the_lock() {
    common::with_integration_pool(|pool| async move {
        // Nothing has been pushed, so there is no migration to undo.
        refuses_alike("rollback", || {
            migration_history::apply_rollback(&pool, "public")
        })
        .await;
    })
    .await;
}

/// `migrate --record` always rolls its rehearsal back, and with nothing to change it returned
/// before doing so. Each round is followed by a push-free writer, a refused rollback, which has to
/// find the lock free.
#[tokio::test]
async fn migrate_record_with_nothing_to_change_releases_the_lock() {
    common::with_integration_pool(|pool| async move {
        let ast = posts();
        push(&pool, &ast).await.unwrap();
        let options = || migrate_file::Options {
            force: false,
            record: true,
        };
        for round in 0..ROUNDS {
            migrate_file::render(&pool, &ast, "public", options())
                .await
                .unwrap_or_else(|e| panic!("migrate --record round {round}: {e:#}"));
            assert_lock_free(&pool, round).await;
        }
    })
    .await;
}

/// The next writer takes the engine's lock at once: a rebaseline with nothing drifted records
/// nothing and succeeds.
async fn assert_lock_free(pool: &PgPool, round: usize) {
    let ast = posts();
    if let Err(error) = inspect::rebaseline_previewed(pool, &ast, "public", true, None).await {
        assert!(
            error.downcast_ref::<EngineBusy>().is_none(),
            "round {round} found the engine's lock still held: {error:#}"
        );
        panic!("round {round}: the rebaseline failed: {error:#}");
    }
}
