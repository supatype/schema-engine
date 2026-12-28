//! Queues, engine half: what a push makes of a `Queue` declaration, run against `pg_topics`
//! 0.2.1 or later (`INTEGRATION_POSTGRES_IMAGE`).
//!
//! The database and the callers are `common::pg_topics`, which topics share.

mod common;
#[path = "common/function_paths.rs"]
mod function_paths;
#[path = "common/pg_topics.rs"]
mod pg_topics;

use pg_topics::{
    act_as, anon, call, push, role, service, sqlstate, user, with_topics_db, Caller, Env, ALICE,
    BOB,
};
use serde_json::{json, Value};
use sqlx::postgres::PgListener;
use sqlx::{Connection, PgPool, Row};
use std::time::{Duration, Instant};
use supatype_engine::differ::consent::Consent;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push::ApplyOptions;

const USER_1: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

// ---------------------------------------------------------------------------------------------
// Declarations
// ---------------------------------------------------------------------------------------------

/// The plan's example, with senders `api` and receivers `worker`.
fn send_welcome() -> Value {
    json!({
        "name": "send-welcome",
        "message": [
            { "name": "userId", "type": { "kind": "uuid" } },
            { "name": "locale", "type": { "kind": "literals", "values": ["en", "de"] } }
        ],
        "access": { "send": role("api"), "receive": role("worker") },
        "handler": { "function": "send-welcome" }
    })
}

fn with(settings: &[(&str, Value)]) -> Value {
    let mut queue = send_welcome();
    for (key, value) in settings {
        queue[*key] = value.clone();
    }
    queue
}

fn document(queues: Vec<Value>) -> SchemaAst {
    parser::parse(&json!({ "astVersion": 2, "models": [], "queues": queues }).to_string())
        .expect("the declaration parses")
}

fn welcome(locale: &str) -> String {
    json!({ "userId": USER_1, "locale": locale }).to_string()
}

fn all_consent() -> ApplyOptions {
    ApplyOptions {
        consent: Consent::All,
        ..Default::default()
    }
}

fn worker() -> Caller {
    user(ALICE, "worker")
}

// ---------------------------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------------------------

async fn send(pool: &PgPool, caller: &Caller, message: &str) -> Result<(), sqlx::Error> {
    call(
        pool,
        caller,
        &format!("SELECT queues.send('send_welcome', '{message}'::jsonb)"),
    )
    .await
    .map(|_| ())
}

async fn send_later(pool: &PgPool, delay: &str) {
    let sql = format!(
        "SELECT queues.send('send_welcome', '{}'::jsonb, '{delay}'::interval)",
        welcome("en")
    );
    call(pool, &service(), &sql).await.expect("a delayed send");
}

#[derive(Debug, Clone)]
struct Message {
    id: String,
    attempt: i32,
    message: Value,
}

async fn receive(
    pool: &PgPool,
    caller: &Caller,
    member: &str,
) -> Result<Vec<Message>, sqlx::Error> {
    let sql = format!(
        "SELECT id, attempt, message::text FROM queues.receive('send_welcome', '{member}')"
    );
    Ok(call(pool, caller, &sql)
        .await?
        .iter()
        .map(|r| Message {
            id: r.get(0),
            attempt: r.get(1),
            message: serde_json::from_str(&r.get::<String, _>(2)).expect("a message"),
        })
        .collect())
}

/// Receives until something arrives: a message is visible only once the stamper numbered it.
async fn receive_some(pool: &PgPool, caller: &Caller, member: &str) -> Vec<Message> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let got = receive(pool, caller, member).await.expect("receive");
        if !got.is_empty() {
            return got;
        }
        assert!(Instant::now() < deadline, "nothing to receive in 60s");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The acks that could not be applied, as `(id, error)`.
async fn settle(
    pool: &PgPool,
    caller: &Caller,
    member: &str,
    acks: Value,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let sql =
        format!("SELECT id, error FROM queues.settle('send_welcome', '{member}', '{acks}'::jsonb)");
    Ok(call(pool, caller, &sql)
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect())
}

async fn release(pool: &PgPool, caller: &Caller, member: &str) -> i32 {
    let sql = format!("SELECT queues.release('send_welcome', '{member}')");
    call(pool, caller, &sql).await.expect("release")[0].get(0)
}

async fn number(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.expect(sql)
}

async fn truth(pool: &PgPool, sql: &str) -> bool {
    sqlx::query_scalar(sql).fetch_one(pool).await.expect(sql)
}

/// `(available, acquired, delayed, dead)`, as the service role reads them.
async fn counts(pool: &PgPool) -> (i64, i64, i64, i64) {
    let rows = call(
        pool,
        &service(),
        "SELECT available, acquired, delayed, dead FROM queues.stats() WHERE queue = 'send_welcome'",
    )
    .await
    .expect("stats");
    (
        rows[0].get(0),
        rows[0].get(1),
        rows[0].get(2),
        rows[0].get(3),
    )
}

async fn wait_counts(pool: &PgPool, expected: (i64, i64, i64, i64)) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let got = counts(pool).await;
        if got == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "counts stayed {got:?}, not {expected:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn partitions(pool: &PgPool) -> Option<i16> {
    sqlx::query_scalar(
        "SELECT band_count FROM topic.topic_config \
         WHERE schema_name = 'queues' AND topic = 'send_welcome_q'",
    )
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// The bands the group is bound to, which is what holds retention.
async fn bound_bands(pool: &PgPool) -> i64 {
    number(
        pool,
        "SELECT count(*) FROM topic.share_positions \
         WHERE schema_name = 'queues' AND topic = 'send_welcome_q' \
           AND group_name = 'queues.send_welcome'",
    )
    .await
}

async fn settings(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT concat_ws('|', g.lock_duration, g.delivery_limit, g.backoff, g.max_hold, \
                c.retention_interval, c.max_share_hold, q.visibility, q.attempts, q.backoff, \
                q.retention, q.partitions, q.handler ->> 'batch') \
           FROM topic.share_groups g, topic.topic_config c, queues.config q \
          WHERE g.group_name = 'queues.send_welcome' AND c.schema_name = 'queues' \
            AND c.topic = 'send_welcome_q' AND q.queue = 'send_welcome'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

// ---------------------------------------------------------------------------------------------
// The push
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_push_makes_the_objects_binds_the_group_and_a_repush_changes_nothing() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let ast = document(vec![send_welcome()]);
        push(pool, &ast).await;
        assert_eq!(partitions(pool).await, Some(4));
        assert_eq!(bound_bands(pool).await, 4, "bound at push");
        assert_eq!(
            settings(pool).await,
            "00:00:30|5|00:00:10|7 days|7 days|7 days|00:00:30|5|00:00:10|7 days|4|10"
        );
        for api in ["anon", "authenticated", "service_role"] {
            for table in ["queues.send_welcome_q", "queues.config"] {
                let sql = format!(
                    "SELECT has_table_privilege('{api}', '{table}', 'SELECT, INSERT, UPDATE, DELETE')"
                );
                assert!(!truth(pool, &sql).await, "{api} on {table}");
            }
        }
        for (function, api) in [("send(text, jsonb, interval)", true), ("stats()", false)] {
            let sql = format!(
                "SELECT has_function_privilege('authenticated', 'queues.{function}', 'EXECUTE')"
            );
            assert_eq!(truth(pool, &sql).await, api, "{function}");
        }
        // The server's dispatcher takes these as service_role, and reads queues.config as the login
        // that pushed, so that login has to own the table.
        for function in [
            "receive(text, text, integer)",
            "settle(text, text, jsonb)",
            "release(text, text)",
        ] {
            let sql = format!(
                "SELECT has_schema_privilege('service_role', 'queues', 'USAGE') \
                    AND has_function_privilege('service_role', 'queues.{function}', 'EXECUTE')"
            );
            assert!(truth(pool, &sql).await, "{function}");
        }
        let owned = "SELECT tableowner = current_user FROM pg_tables \
                      WHERE schemaname = 'queues' AND tablename = 'config'";
        assert!(truth(pool, owned).await, "queues.config belongs to the login that pushed");
        let plan = supatype_engine::push::prepare(pool, &ast, "public")
            .await
            .expect("plan");
        assert!(plan.diff.operations.is_empty(), "{:?}", plan.diff.operations);
        let before = number(pool, "SELECT xmin::text::bigint FROM queues.config").await;
        push(pool, &ast).await;
        let after = number(pool, "SELECT xmin::text::bigint FROM queues.config").await;
        assert_eq!(before, after, "a repush writes no row");
    })
    .await;
}

#[tokio::test]
async fn an_older_pg_topics_is_refused_by_name_and_nothing_is_made() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        sqlx::raw_sql(
            "CREATE EXTENSION IF NOT EXISTS pg_topics; \
             UPDATE pg_catalog.pg_extension SET extversion = '0.2.0' WHERE extname = 'pg_topics'",
        )
        .execute(pool)
        .await
        .unwrap();
        let refused = common::push(pool, &document(vec![send_welcome()]))
            .await
            .expect_err("too old");
        let message = format!("{refused:#}");
        assert!(
            message.contains("ALTER EXTENSION pg_topics UPDATE")
                && message.contains("upgrade the Postgres image"),
            "{message}"
        );
        assert!(!truth(pool, "SELECT to_regnamespace('queues') IS NOT NULL").await);
    })
    .await;
}

#[tokio::test]
async fn settings_change_in_place_and_keep_the_messages() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        send(pool, &service(), &welcome("en")).await.unwrap();
        let changed = with(&[
            ("visibility", json!("2 minutes")),
            ("attempts", json!(9)),
            ("backoff", json!("0 seconds")),
            ("retention", json!("30 days")),
            (
                "handler",
                json!({ "function": "send-welcome", "batch": 25 }),
            ),
        ]);
        push(pool, &document(vec![changed])).await;
        assert_eq!(
            settings(pool).await,
            "00:02:00|9|00:00:00|30 days|30 days|30 days|00:02:00|9|00:00:00|30 days|4|25"
        );
        wait_counts(pool, (1, 0, 0, 0)).await;
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Rules and shapes
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_declared_rules_decide_who_sends_and_receives() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        let api = user(BOB, "api");
        for caller in [anon(), worker()] {
            let refused = send(pool, &caller, &welcome("en")).await.expect_err("send");
            assert_eq!(sqlstate(&refused), "42501", "{refused}");
        }
        send(pool, &api, &welcome("en")).await.expect("api sends");
        for sql in [
            "SELECT * FROM queues.receive('send_welcome', 'm')",
            "SELECT * FROM queues.settle('send_welcome', 'm', '[]')",
            "SELECT queues.release('send_welcome', 'm')",
        ] {
            for caller in [anon(), api.clone()] {
                let refused = call(pool, &caller, sql).await.expect_err(sql);
                assert_eq!(sqlstate(&refused), "42501", "{refused}");
            }
        }
        for sql in [
            "SELECT queues.requeue('send_welcome', '0:0')",
            "SELECT queues.delete_dead('send_welcome', '{0:0}')",
            "SELECT * FROM queues.stats()",
            "SELECT * FROM queues.member_id('m')",
        ] {
            let refused = call(pool, &worker(), sql).await.expect_err(sql);
            assert_eq!(sqlstate(&refused), "42501", "{refused}");
        }
        let undeclared = call(pool, &service(), "SELECT queues.send('nope', '{}')")
            .await
            .expect_err("undeclared");
        assert_eq!(sqlstate(&undeclared), "42501", "{undeclared}");
        assert_eq!(receive_some(pool, &worker(), "m").await.len(), 1);
    })
    .await;
}

#[tokio::test]
async fn a_bad_shape_is_refused_at_send_a_delayed_one_included() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        let bad = welcome("fr");
        for sql in [
            format!("SELECT queues.send('send_welcome', '{bad}')"),
            format!("SELECT queues.send('send_welcome', '{bad}', '1 hour')"),
            "SELECT queues.send('send_welcome', NULL, '1 hour')".to_string(),
        ] {
            let refused = call(pool, &service(), &sql).await.expect_err(&sql);
            assert_eq!(sqlstate(&refused), "23514", "{refused}");
        }
        assert_eq!(
            number(pool, "SELECT count(*) FROM queues.send_welcome_q").await,
            0
        );
        assert_eq!(
            number(pool, "SELECT count(*) FROM topic.scheduled").await,
            0
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn each_kind_of_settle_does_what_it_says() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let queue = with(&[("partitions", json!(1)), ("backoff", json!("0 seconds"))]);
        push(pool, &document(vec![queue])).await;
        for locale in ["en", "de", "en"] {
            send(pool, &service(), &welcome(locale)).await.unwrap();
        }
        wait_counts(pool, (3, 0, 0, 0)).await;
        let got = receive_some(pool, &worker(), "m").await;
        let ids: Vec<&str> = got.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["0:0", "0:1", "0:2"]);
        assert_eq!(got[1].message["locale"], "de");
        assert!(got.iter().all(|m| m.attempt == 1));

        // Another caller under the same member name holds nothing of this one's.
        let other = user(BOB, "worker");
        let refused = settle(pool, &other, "m", json!([{ "id": "0:0", "kind": "ack" }]))
            .await
            .expect("settle");
        assert_eq!(refused.len(), 1);
        assert!(refused[0].1.contains("does not hold"), "{refused:?}");
        assert_eq!(release(pool, &other, "m").await, 0);

        let acks = json!([
            { "id": "0:0", "kind": "ack" },
            { "id": "0:1", "kind": "dead", "reason": "no such user" },
            { "id": "0:2", "kind": "renew" }
        ]);
        assert!(settle(pool, &worker(), "m", acks).await.unwrap().is_empty());
        wait_counts(pool, (0, 1, 0, 1)).await;
        let retry = json!([{ "id": "0:2", "kind": "retry", "after": "0 seconds" }]);
        assert!(settle(pool, &worker(), "m", retry)
            .await
            .unwrap()
            .is_empty());
        let again = receive_some(pool, &worker(), "m").await;
        assert_eq!((again[0].id.as_str(), again[0].attempt), ("0:2", 2));
        let reason: String = sqlx::query_scalar("SELECT reason FROM topic.share_dead")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(reason, "no such user");
    })
    .await;
}

#[tokio::test]
async fn ids_kinds_and_members_that_make_no_sense_are_refused_as_parameters() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        let long = "m".repeat(201);
        let mut bad: Vec<String> = [
            "x", "1", "1:", ":1", "1:2:3", "-1:0", "01:1", "99999:1", "0:9999999999999999999",
        ]
        .iter()
        .map(|id| {
            format!(
                "SELECT * FROM queues.settle('send_welcome', 'm', '{}')",
                json!([{ "id": id, "kind": "ack" }])
            )
        })
        .collect();
        bad.extend([
            "SELECT * FROM queues.settle('send_welcome', 'm', '[{\"kind\": \"ack\"}]')".into(),
            "SELECT * FROM queues.settle('send_welcome', 'm', '[{\"id\": \"0:0\", \"kind\": \"accept\"}]')".into(),
            "SELECT * FROM queues.settle('send_welcome', 'm', '{}')".into(),
            "SELECT * FROM queues.receive('send_welcome', '')".into(),
            format!("SELECT * FROM queues.receive('send_welcome', '{long}')"),
            "SELECT queues.requeue('send_welcome', 'soon')".into(),
            "SELECT queues.delete_dead('send_welcome', '{soon}')".into(),
        ]);
        for sql in &bad {
            let refused = call(pool, &service(), sql).await.expect_err(sql);
            assert_eq!(sqlstate(&refused), "22023", "{sql}: {refused}");
        }
        // A name no queue declares never reaches `pg_topics`, the service role's included.
        for sql in [
            "SELECT queues.requeue('send_welcome_q', '0:0')",
            "SELECT queues.delete_dead('nothing', '{0:0}')",
        ] {
            expect_code(pool, &service(), sql, "22023").await;
        }
    })
    .await;
}

#[tokio::test]
async fn anonymous_callers_share_a_member_only_by_giving_its_name() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let queue = with(&[("access", json!({ "receive": { "type": "public" } }))]);
        push(pool, &document(vec![queue])).await;
        send(pool, &service(), &welcome("en")).await.unwrap();
        let got = receive_some(pool, &anon(), "one").await;
        assert_eq!(release(pool, &anon(), "two").await, 0);
        // A signed-in caller whose subject reads like the anonymous spelling is still another.
        assert_eq!(release(pool, &user("anon", "worker"), "one").await, 0);
        let acks = json!([{ "id": got[0].id, "kind": "ack" }]);
        assert!(settle(pool, &anon(), "one", acks).await.unwrap().is_empty());
        wait_counts(pool, (0, 0, 0, 0)).await;
    })
    .await;
}

#[tokio::test]
async fn release_and_a_lapsed_visibility_bring_messages_back() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let queue = with(&[
            ("visibility", json!("2 seconds")),
            ("backoff", json!("0 seconds")),
        ]);
        push(pool, &document(vec![queue])).await;
        send(pool, &service(), &welcome("en")).await.unwrap();
        receive_some(pool, &worker(), "first").await;
        assert!(receive(pool, &worker(), "second").await.unwrap().is_empty());
        assert_eq!(release(pool, &worker(), "first").await, 1);
        let second = receive(pool, &worker(), "second").await.unwrap();
        assert_eq!(second[0].attempt, 2, "it returns at once");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let third = receive_some(pool, &worker(), "third").await;
        assert_eq!(third[0].attempt, 3, "and again when nobody settles it");
    })
    .await;
}

#[tokio::test]
async fn a_delayed_message_arrives_when_it_is_due() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        send_later(pool, "3 seconds").await;
        assert_eq!(counts(pool).await, (0, 0, 1, 0));
        assert!(receive(pool, &worker(), "m").await.unwrap().is_empty());
        assert_eq!(receive_some(pool, &worker(), "m").await.len(), 1);
    })
    .await;
}

#[tokio::test]
async fn a_failing_message_is_dead_lettered_then_requeued_and_deleted() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let queue = with(&[
            ("attempts", json!(2)),
            ("backoff", json!("0 seconds")),
            ("partitions", json!(2)),
        ]);
        push(pool, &document(vec![queue])).await;
        send(pool, &service(), &welcome("en")).await.unwrap();
        let mut id = String::new();
        for attempt in 1..=2 {
            let got = receive_some(pool, &worker(), "m").await;
            assert_eq!(got[0].attempt, attempt);
            id = got[0].id.clone();
            let retry = json!([{ "id": id, "kind": "retry" }]);
            assert!(settle(pool, &worker(), "m", retry)
                .await
                .unwrap()
                .is_empty());
        }
        wait_counts(pool, (0, 0, 0, 1)).await;
        call(
            pool,
            &service(),
            &format!("SELECT queues.requeue('send_welcome', '{id}')"),
        )
        .await
        .expect("requeue");
        wait_counts(pool, (1, 0, 0, 0)).await;
        let got = receive_some(pool, &worker(), "m").await;
        let dead = json!([{ "id": got[0].id, "kind": "dead" }]);
        assert!(settle(pool, &worker(), "m", dead).await.unwrap().is_empty());
        let sql = format!(
            "SELECT queues.delete_dead('send_welcome', ARRAY['{}', '1:999'])",
            got[0].id
        );
        let deleted = call(pool, &service(), &sql).await.expect("delete");
        assert_eq!(deleted[0].get::<i32, _>(0), 1);
        assert_eq!(counts(pool).await, (0, 0, 0, 0));
    })
    .await;
}

#[tokio::test]
async fn another_roles_group_of_the_same_name_does_not_get_in_the_way() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        sqlx::raw_sql(
            "CREATE ROLE squatter; SET ROLE squatter; \
             SELECT topic.create_share_group('queues.send_welcome'); RESET ROLE",
        )
        .execute(pool)
        .await
        .unwrap();
        send(pool, &service(), &welcome("en")).await.unwrap();
        let got = receive_some(pool, &worker(), "m").await;
        let acks = json!([{ "id": got[0].id, "kind": "ack" }]);
        assert!(settle(pool, &worker(), "m", acks).await.unwrap().is_empty());
        assert_eq!(counts(pool).await, (0, 0, 0, 0));
        push(pool, &document(vec![with(&[("attempts", json!(7))])])).await;
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Partitions
// ---------------------------------------------------------------------------------------------

async fn refused_rebuild(pool: &PgPool, holding: &str) {
    let wider = document(vec![with(&[("partitions", json!(8))])]);
    let refused = common::push(pool, &wider).await.expect_err(holding);
    let message = format!("{refused:#}");
    assert!(message.contains("holds messages"), "{holding}: {message}");
    assert_eq!(
        partitions(pool).await,
        Some(4),
        "{holding}: nothing changed"
    );
}

#[tokio::test]
async fn partitions_change_is_refused_while_the_queue_holds_any_message() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        send_later(pool, "1 hour").await;
        refused_rebuild(pool, "delayed").await;
        sqlx::raw_sql("DELETE FROM topic.scheduled WHERE true")
            .execute(pool)
            .await
            .unwrap();

        send(pool, &service(), &welcome("en")).await.unwrap();
        refused_rebuild(pool, "waiting").await;
        let got = receive_some(pool, &worker(), "m").await;
        refused_rebuild(pool, "received").await;
        let dead = json!([{ "id": got[0].id, "kind": "dead" }]);
        settle(pool, &worker(), "m", dead).await.unwrap();
        refused_rebuild(pool, "dead-lettered").await;
        let sql = format!(
            "SELECT queues.delete_dead('send_welcome', ARRAY['{}'])",
            got[0].id
        );
        call(pool, &service(), &sql).await.unwrap();

        // Empty, though the finished message's row is still in the log until retention.
        let wider = document(vec![with(&[("partitions", json!(8))])]);
        let plan = supatype_engine::push::prepare(pool, &wider, "public")
            .await
            .unwrap();
        assert!(plan.diff.warnings.iter().any(|w| w.contains("from 4 to 8")));
        push(pool, &wider).await;
        assert_eq!(partitions(pool).await, Some(8));
        assert_eq!(bound_bands(pool).await, 8, "bound again");
        send(pool, &service(), &welcome("de")).await.unwrap();
        assert_eq!(receive_some(pool, &worker(), "m").await.len(), 1);
    })
    .await;
}

/// Sends in a transaction left open, starts a push that changes the partitions, and only then
/// commits. A push that counted without first locking the sends out would see an empty queue.
async fn rebuild_while_a_send_is_open(pool: &PgPool, send_sql: String) {
    let mut conn = pool.acquire().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    act_as(&mut tx, &service()).await.unwrap();
    sqlx::raw_sql(&send_sql).execute(&mut *tx).await.unwrap();
    let pusher = pool.clone();
    let push = tokio::spawn(async move {
        common::push(&pusher, &document(vec![with(&[("partitions", json!(8))])])).await
    });
    // Commit only once the push is waiting on a lock, or has got past the send without waiting. A
    // fixed sleep can end before a slow push reaches the queue, which proves nothing.
    let waiting = "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'";
    let deadline = Instant::now() + Duration::from_secs(60);
    while !push.is_finished() && number(pool, waiting).await == 0 {
        assert!(
            Instant::now() < deadline,
            "the push neither waited nor ended"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tx.commit().await.unwrap();
    let refused = push.await.unwrap().expect_err("the message arrived first");
    let message = format!("{refused:#}");
    assert!(
        message.contains("holds messages") || message.contains("lock"),
        "{message}"
    );
    assert_eq!(partitions(pool).await, Some(4));
    let kept = number(
        pool,
        "SELECT (SELECT count(*) FROM queues.send_welcome_q) + (SELECT count(*) FROM topic.scheduled)",
    )
    .await;
    assert_eq!(kept, 1, "the message survived");
}

#[tokio::test]
async fn a_send_still_open_holds_off_a_rebuild() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        let sql = format!("SELECT queues.send('send_welcome', '{}')", welcome("en"));
        rebuild_while_a_send_is_open(pool, sql).await;
    })
    .await;
}

#[tokio::test]
async fn a_delayed_send_still_open_holds_off_a_rebuild() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        let sql = format!(
            "SELECT queues.send('send_welcome', '{}', '1 hour')",
            welcome("en")
        );
        rebuild_while_a_send_is_open(pool, sql).await;
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Removal, drift, and beside a topic
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn removing_a_queue_drops_it_with_consent_and_leaves_the_topic_of_its_name() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let mut ast = document(vec![send_welcome()]);
        ast.topics = serde_json::from_value(json!([{
            "name": "send-welcome",
            "event": [{ "name": "userId", "type": { "kind": "uuid" } }]
        }]))
        .unwrap();
        push(pool, &ast).await;
        send(pool, &service(), &welcome("en")).await.unwrap();
        ast.queues = vec![];
        let refused = common::push(pool, &ast).await.expect_err("needs consent");
        assert!(refused.to_string().contains("destructive"), "{refused}");
        common::push_with(pool, &ast, all_consent())
            .await
            .expect("with consent");
        assert_eq!(partitions(pool).await, None);
        for (sql, left) in [
            ("SELECT count(*) FROM topic.share_groups WHERE group_name = 'queues.send_welcome'", 0),
            ("SELECT count(*) FROM queues.config", 0),
            ("SELECT count(*) FROM pg_proc WHERE proname = 'send_welcome_valid' AND pronamespace = 'queues'::regnamespace", 0),
            ("SELECT count(*) FROM topic.topic_config WHERE schema_name = 'topics'", 1),
        ] {
            assert_eq!(number(pool, sql).await, left, "{sql}");
        }
        let gone = send(pool, &service(), &welcome("en")).await.expect_err("gone");
        assert_eq!(sqlstate(&gone), "42501");
    })
    .await;
}

#[tokio::test]
async fn a_queue_function_edited_by_hand_is_reported_and_replaced() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let ast = document(vec![send_welcome()]);
        push(pool, &ast).await;
        sqlx::raw_sql(
            "CREATE OR REPLACE FUNCTION queues.allowed(queue text, operation text) \
             RETURNS boolean LANGUAGE sql AS $$ SELECT true $$",
        )
        .execute(pool)
        .await
        .unwrap();
        let state = supatype_engine::introspector::introspect(pool, "public")
            .await
            .unwrap();
        let diff = supatype_engine::differ::diff_with_previous(&ast, &state, Some(&ast)).unwrap();
        assert!(
            diff.warnings
                .iter()
                .any(|w| w.contains("queues.allowed was changed outside Supatype")),
            "{:?}",
            diff.warnings
        );
        push(pool, &ast).await;
        let refused = send(pool, &anon(), &welcome("en"))
            .await
            .expect_err("replaced");
        assert_eq!(sqlstate(&refused), "42501");
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// As Cloud provisions a project
// ---------------------------------------------------------------------------------------------

/// The logins of a Cloud project: the engine and the server share one, PostgREST has another,
/// and Studio's SQL has a third. None is a superuser.
struct Cloud {
    engine: PgPool,
    api: PgPool,
    editor: PgPool,
}

async fn provision_as_cloud(env: &Env) -> Cloud {
    sqlx::raw_sql(include_str!("fixtures/cloud_project.sql"))
        .execute(&env.pool)
        .await
        .expect("provision");
    Cloud {
        engine: env.login("postgres_role", "cloud").await,
        api: env.login("authenticator", "cloud").await,
        editor: env.login("supatype_sql_editor", "cloud").await,
    }
}

async fn expect_code(pool: &PgPool, caller: &Caller, sql: &str, code: &str) {
    let refused = call(pool, caller, sql).await.expect_err(sql);
    assert_eq!(sqlstate(&refused), code, "{sql}: {refused}");
}

async fn cloud_refusals(api: &PgPool) {
    let sends = format!("SELECT queues.send('send_welcome', '{}')", welcome("en"));
    expect_code(api, &anon(), &sends, "42501").await;
    expect_code(api, &worker(), &sends, "42501").await;
    let receives = "SELECT * FROM queues.receive('send_welcome', 'm')";
    expect_code(api, &anon(), receives, "42501").await;
    expect_code(api, &worker(), "SELECT * FROM queues.stats()", "42501").await;
}

/// Three immediate sends by an `api` user and a delayed one that falls due.
async fn cloud_sends(api: &PgPool) {
    for locale in ["en", "de", "en"] {
        send(api, &user(BOB, "api"), &welcome(locale))
            .await
            .unwrap();
    }
    send_later(api, "1 second").await;
    wait_counts(api, (4, 0, 0, 0)).await;
}

fn ack(message: &Message, kind: &str) -> Value {
    json!({ "id": message.id, "kind": kind })
}

/// Every settle kind and a release; returns the id of the message left dead.
async fn cloud_settles(api: &PgPool) -> String {
    let got = receive_some(api, &worker(), "m").await;
    assert_eq!(got.len(), 4);
    let mut retry = ack(&got[2], "retry");
    retry["after"] = json!("0 seconds");
    let acks = json!([
        ack(&got[0], "ack"),
        ack(&got[1], "renew"),
        retry,
        ack(&got[3], "dead")
    ]);
    assert!(settle(api, &worker(), "m", acks).await.unwrap().is_empty());
    assert_eq!(release(api, &worker(), "m").await, 1, "the renewed one");
    wait_counts(api, (2, 0, 0, 1)).await;
    let again = receive_some(api, &worker(), "m").await;
    let acks = Value::Array(again.iter().map(|m| ack(m, "ack")).collect());
    assert!(settle(api, &worker(), "m", acks).await.unwrap().is_empty());
    wait_counts(api, (0, 0, 0, 1)).await;
    got[3].id.clone()
}

/// Requeues the dead letter and kills it again; returns its new id.
async fn cloud_requeue(api: &PgPool, id: &str) -> String {
    let sql = format!("SELECT queues.requeue('send_welcome', '{id}')");
    call(api, &service(), &sql).await.expect("requeue");
    wait_counts(api, (1, 0, 0, 0)).await;
    let got = receive_some(api, &worker(), "m").await;
    let dead = json!([ack(&got[0], "dead")]);
    assert!(settle(api, &worker(), "m", dead).await.unwrap().is_empty());
    wait_counts(api, (0, 0, 0, 1)).await;
    got[0].id.clone()
}

/// The server's dispatcher: its own login, the config read bare, then the service role for the
/// length of one transaction (supatype-server internal/schedules/queue_pg.go).
async fn cloud_server(login: &PgPool) {
    let handlers = "select queue, extract(epoch from visibility)::float8, handler \
        from queues.config where jsonb_typeof(handler) = 'object' order by queue";
    assert_eq!(
        sqlx::query(handlers).fetch_all(login).await.unwrap().len(),
        1
    );
    let mut tx = login.begin().await.unwrap();
    sqlx::query(
        "select set_config('role', 'service_role', true), \
         set_config('request.jwt.claims', '{\"role\":\"service_role\"}', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("take the service role");
    for sql in [
        "select id, attempt, message, sent_at from queues.receive('send_welcome', 'server', 10)",
        "select id, error from queues.settle('send_welcome', 'server', '[]'::jsonb)",
        "select queues.release('send_welcome', 'server')",
    ] {
        sqlx::raw_sql(sql).fetch_all(&mut *tx).await.expect(sql);
    }
    tx.commit().await.unwrap();
}

/// Studio's reads, as `(name, sql)` (`fixtures/queues_studio_reads.sql`).
fn studio_statements() -> impl Iterator<Item = (&'static str, &'static str)> {
    include_str!("fixtures/queues_studio_reads.sql")
        .split("-- read: ")
        .skip(1)
        .map(|read| {
            let (name, sql) = read.split_once('\n').expect("a name, then SQL");
            (name.trim(), sql)
        })
}

/// Each of Studio's reads with the rows it returns.
async fn studio_reads(editor: &PgPool) -> Vec<(String, usize)> {
    let mut rows = Vec::new();
    for (name, sql) in studio_statements() {
        let got = sqlx::raw_sql(sql).fetch_all(editor).await.expect(name);
        rows.push((name.to_string(), got.len()));
    }
    rows
}

/// What Studio's config read says of whether `conn`'s role can tell which messages are finished.
async fn studio_readable(conn: &mut sqlx::PgConnection) -> bool {
    let (_, sql) = studio_statements()
        .find(|(name, _)| *name == "config")
        .expect("the config read");
    let row = sqlx::raw_sql(sql).fetch_one(conn).await.expect("config");
    row.get("readable")
}

/// A role that reads the queue's table, but that row security applies to and that is no member of
/// its owner, is told it cannot.
async fn onlooker_is_not_told_it_can_read(admin: &PgPool) {
    let mut tx = admin.begin().await.unwrap();
    sqlx::raw_sql(
        "CREATE ROLE onlooker NOLOGIN NOBYPASSRLS; \
         GRANT USAGE ON SCHEMA queues TO onlooker; \
         GRANT SELECT ON queues.config, queues.send_welcome_q TO onlooker; \
         SET LOCAL ROLE onlooker",
    )
    .execute(&mut *tx)
    .await
    .expect("the onlooker");
    let selects = "SELECT has_table_privilege('queues.send_welcome_q', 'SELECT')";
    let selects: bool = sqlx::query_scalar(selects)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(selects, "only row security stands in the way");
    assert!(!studio_readable(&mut tx).await);
    tx.rollback().await.unwrap();
}

/// With one message waiting, one delayed and one dead, then clears all three.
async fn cloud_studio(admin: &PgPool, cloud: &Cloud, dead: &str) {
    send(&cloud.api, &service(), &welcome("en")).await.unwrap();
    send_later(&cloud.api, "1 hour").await;
    wait_counts(&cloud.api, (1, 0, 1, 1)).await;
    // Provisioning came before the push made the schema, so nothing granted the editor yet.
    let early = sqlx::query("SELECT * FROM queues.config")
        .fetch_all(&cloud.editor)
        .await
        .expect_err("no grant yet");
    assert_eq!(sqlstate(&early), "42501", "{early}");
    sqlx::raw_sql(include_str!("fixtures/cloud_editor_rows.sql"))
        .execute(admin)
        .await
        .expect("the editor's rows");
    let expected = [("config", 1), ("messages", 2), ("dead", 1)];
    let expected = expected
        .into_iter()
        .chain([("dead_count", 1), ("dead_ids", 1)]);
    let expected: Vec<_> = expected.map(|(n, c)| (n.to_string(), c)).collect();
    assert_eq!(studio_reads(&cloud.editor).await, expected);
    let mut editor = cloud.editor.acquire().await.unwrap();
    assert!(studio_readable(&mut editor).await, "the SQL editor");
    onlooker_is_not_told_it_can_read(admin).await;
    cloud_clear(admin, &cloud.api, dead).await;
}

async fn cloud_clear(admin: &PgPool, api: &PgPool, dead: &str) {
    let sql = format!("SELECT queues.delete_dead('send_welcome', ARRAY['{dead}'])");
    let deleted = call(api, &service(), &sql).await.expect("delete_dead");
    assert_eq!(deleted[0].get::<i32, _>(0), 1);
    let got = receive_some(api, &worker(), "m").await;
    let acks = json!([ack(&got[0], "ack")]);
    assert!(settle(api, &worker(), "m", acks).await.unwrap().is_empty());
    sqlx::raw_sql("DELETE FROM topic.scheduled WHERE true")
        .execute(admin)
        .await
        .unwrap();
    wait_counts(api, (0, 0, 0, 0)).await;
}

/// A setting in place, the partitions refusal, the rebuild and the drop.
async fn cloud_reshapes(admin: &PgPool, cloud: &Cloud) {
    let changed = with(&[("attempts", json!(7)), ("visibility", json!("45 seconds"))]);
    push(&cloud.engine, &document(vec![changed])).await;
    assert!(settings(admin).await.starts_with("00:00:45|7|"));
    send(&cloud.api, &service(), &welcome("en")).await.unwrap();
    refused_rebuild(&cloud.engine, "waiting").await;
    let got = receive_some(&cloud.api, &worker(), "m").await;
    let acks = json!([ack(&got[0], "ack")]);
    settle(&cloud.api, &worker(), "m", acks).await.unwrap();
    let wider = document(vec![with(&[("partitions", json!(8))])]);
    push(&cloud.engine, &wider).await;
    assert_eq!(bound_bands(admin).await, 8);
    send(&cloud.api, &service(), &welcome("de")).await.unwrap();
    assert_eq!(receive_some(&cloud.api, &worker(), "m").await.len(), 1);
    common::push_with(&cloud.engine, &document(vec![]), all_consent())
        .await
        .expect("drop the queue");
    assert_eq!(partitions(&cloud.engine).await, None);
    assert_eq!(number(admin, "SELECT count(*) FROM queues.config").await, 0);
}

async fn expect_stamped(listener: &mut PgListener) {
    let got = tokio::time::timeout(Duration::from_secs(60), listener.recv())
        .await
        .expect("a notification")
        .expect("the listener");
    assert_eq!(got.payload(), "queues.send_welcome_q");
}

#[tokio::test]
async fn a_project_provisioned_as_cloud_does_it_works_for_every_caller() {
    with_topics_db(|env| async move {
        let cloud = provision_as_cloud(&env).await;
        let ast = document(vec![send_welcome()]);
        push(&cloud.engine, &ast).await;
        // The point of the test: nothing here is a superuser's.
        let unprivileged = "SELECT NOT r.rolsuper AND NOT EXISTS (SELECT 1 FROM pg_proc p \
            WHERE p.pronamespace = 'queues'::regnamespace AND p.proowner <> r.oid) \
            FROM pg_roles r WHERE r.rolname = current_user";
        assert!(truth(&cloud.engine, unprivileged).await);
        let plan = supatype_engine::push::prepare(&cloud.engine, &ast, "public")
            .await
            .expect("plan");
        assert!(
            plan.diff.operations.is_empty(),
            "{:?}",
            plan.diff.operations
        );
        let mut stamped = PgListener::connect_with(&cloud.engine).await.unwrap();
        stamped.listen("pg_topics_stamped").await.expect("LISTEN");
        cloud_refusals(&cloud.api).await;
        cloud_sends(&cloud.api).await;
        expect_stamped(&mut stamped).await;
        drop(stamped);
        let dead = cloud_settles(&cloud.api).await;
        let dead = cloud_requeue(&cloud.api, &dead).await;
        cloud_server(&cloud.engine).await;
        cloud_studio(&env.pool, &cloud, &dead).await;
        cloud_reshapes(&env.pool, &cloud).await;
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Function paths
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_function_searches_temporary_objects_last() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        let unpinned = function_paths::unpinned_functions(pool).await;
        assert!(
            unpinned.is_empty(),
            "not searching temporary objects last: {unpinned:#?}"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Servers that are and are not fenced
// ---------------------------------------------------------------------------------------------

/// `pg_topics.failover_is_fenced`, as Cloud sets it: off once a project has a second instance.
async fn fence(pool: &PgPool, on: bool) {
    let set = format!("ALTER SYSTEM SET pg_topics.failover_is_fenced = {on}");
    for sql in [set.as_str(), "SELECT pg_reload_conf()"] {
        sqlx::raw_sql(sql).execute(pool).await.expect(sql);
    }
    let want = if on { "on" } else { "off" };
    let deadline = Instant::now() + Duration::from_secs(30);
    let read = "SELECT current_setting('pg_topics.failover_is_fenced')";
    while sqlx::query_scalar::<_, String>(read)
        .fetch_one(pool)
        .await
        .unwrap()
        != want
    {
        assert!(Instant::now() < deadline, "the reload never arrived");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Every other backend of the pool takes the signal before its next statement.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

async fn floor(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT min_durability FROM topic.topic_config \
          WHERE schema_name = 'queues' AND topic = 'send_welcome_q'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A push of a schema the database already holds: nothing planned, nothing said, no consent and
/// no drift, whatever it has to adjust.
async fn quiet_push(pool: &PgPool, ast: &SchemaAst) {
    for _ in 0..2 {
        let plan = supatype_engine::push::prepare(pool, ast, "public")
            .await
            .expect("plan");
        assert!(
            plan.diff.operations.is_empty(),
            "{:?}",
            plan.diff.operations
        );
        assert!(plan.diff.warnings.is_empty(), "{:?}", plan.diff.warnings);
        push(pool, ast).await;
    }
    let report = common::doctor(pool, ast).await;
    assert!(report.drifted.is_empty(), "{:?}", report.drifted);
}

async fn settle_one(pool: &PgPool, message: &Message, kind: &str) {
    let mut ack = json!({ "id": message.id, "kind": kind });
    if kind == "retry" {
        ack["after"] = json!("0 seconds");
    }
    let refused = settle(pool, &worker(), "m", json!([ack])).await.unwrap();
    assert!(refused.is_empty(), "{kind}: {refused:?}");
}

/// Send, redeliver, dead-letter, requeue, release, a delayed send and an empty queue at the end.
async fn every_operation_works(pool: &PgPool) {
    send(pool, &service(), &welcome("en")).await.unwrap();
    let first = receive_some(pool, &worker(), "m").await;
    settle_one(pool, &first[0], "retry").await;
    let again = receive_some(pool, &worker(), "m").await;
    assert_eq!(again[0].attempt, 2, "redelivered");
    settle_one(pool, &again[0], "dead").await;
    wait_counts(pool, (0, 0, 0, 1)).await;
    let requeue = format!("SELECT queues.requeue('send_welcome', '{}')", again[0].id);
    call(pool, &service(), &requeue).await.expect("requeue");
    receive_some(pool, &worker(), "m").await;
    assert_eq!(release(pool, &worker(), "m").await, 1);
    let released = receive_some(pool, &worker(), "m").await;
    settle_one(pool, &released[0], "ack").await;
    send_later(pool, "1 second").await;
    let delayed = receive_some(pool, &worker(), "m").await;
    settle_one(pool, &delayed[0], "ack").await;
    wait_counts(pool, (0, 0, 0, 0)).await;
}

/// The queue rebuilt on other partitions, which makes its topic again on the floor of the day.
async fn rebuilt(pool: &PgPool, count: i16) -> SchemaAst {
    let ast = document(vec![with(&[("partitions", json!(count))])]);
    push(pool, &ast).await;
    assert_eq!(partitions(pool).await, Some(count));
    every_operation_works(pool).await;
    ast
}

#[tokio::test]
async fn a_queue_made_on_an_unfenced_server_works_and_follows_the_server_when_fenced() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        fence(pool, false).await;
        let ast = document(vec![send_welcome()]);
        push(pool, &ast).await;
        assert_eq!(floor(pool).await, "relaxed");
        every_operation_works(pool).await;
        quiet_push(pool, &ast).await;
        let wider = rebuilt(pool, 8).await;
        assert_eq!(floor(pool).await, "relaxed");

        fence(pool, true).await;
        every_operation_works(pool).await;
        quiet_push(pool, &wider).await;
        assert_eq!(floor(pool).await, "durable");
        every_operation_works(pool).await;
    })
    .await;
}

#[tokio::test]
async fn a_queue_made_on_a_fenced_server_keeps_working_when_it_stops_being_fenced() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let ast = document(vec![send_welcome()]);
        push(pool, &ast).await;
        assert_eq!(floor(pool).await, "durable");

        fence(pool, false).await;
        every_operation_works(pool).await;
        quiet_push(pool, &ast).await;
        assert_eq!(floor(pool).await, "relaxed");
        every_operation_works(pool).await;
        rebuilt(pool, 8).await;
        assert_eq!(floor(pool).await, "relaxed");
    })
    .await;
}

/// What `synchronous_commit` a transaction holds after `sql`, run as the service role in one that
/// set it to `level` first. Rolled back, so every level starts from the same queue.
async fn commit_level(pool: &PgPool, level: &str, sql: &str) -> String {
    let mut conn = pool.acquire().await.expect("connection");
    let mut tx = conn.begin().await.unwrap();
    let set = format!("SET LOCAL synchronous_commit = {level}");
    sqlx::raw_sql(&set).execute(&mut *tx).await.expect(level);
    act_as(&mut tx, &service()).await.unwrap();
    sqlx::raw_sql(sql).execute(&mut *tx).await.expect(sql);
    let after = sqlx::query_scalar("SELECT current_setting('synchronous_commit')")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    after
}

const LEVELS: [&str; 5] = ["off", "local", "remote_write", "on", "remote_apply"];

/// Every function that writes leaves the transaction committing with at least `on`.
async fn operations_commit_at_least_on(pool: &PgPool, dead: &str) {
    let message = welcome("en");
    let operations = [
        format!("SELECT queues.send('send_welcome', '{message}'::jsonb)"),
        format!("SELECT queues.send('send_welcome', '{message}'::jsonb, '1 hour'::interval)"),
        "SELECT * FROM queues.receive('send_welcome', 'm')".to_string(),
        "SELECT * FROM queues.settle('send_welcome', 'm', '[]'::jsonb)".to_string(),
        "SELECT queues.release('send_welcome', 'm')".to_string(),
        format!("SELECT queues.requeue('send_welcome', '{dead}')"),
        format!("SELECT queues.delete_dead('send_welcome', ARRAY['{dead}'])"),
    ];
    for sql in &operations {
        for level in LEVELS {
            let want = if level == "remote_apply" { level } else { "on" };
            assert_eq!(commit_level(pool, level, sql).await, want, "{level}: {sql}");
        }
    }
}

/// `topic.publish` itself only ever raises the level, to the floor of the queue's topic.
async fn publish_never_lowers(pool: &PgPool, floor: &str) {
    let message = welcome("en");
    for delay in ["NULL", "pg_catalog.clock_timestamp() + '1 hour'::interval"] {
        let sql = format!(
            "RESET ROLE; SELECT topic.publish('queues.send_welcome_q', '{message}'::jsonb, \
             NULL, NULL, {delay})"
        );
        for (at, level) in LEVELS.iter().enumerate() {
            let below_on = at < 3;
            let want = if floor == "durable" && below_on {
                "on"
            } else {
                level
            };
            assert_eq!(
                commit_level(pool, level, &sql).await,
                want,
                "{floor} {level}"
            );
        }
    }
}

#[tokio::test]
async fn a_send_never_commits_with_less_than_the_disk_flush() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let ast = document(vec![send_welcome()]);
        push(pool, &ast).await;
        send(pool, &service(), &welcome("en")).await.unwrap();
        let got = receive_some(pool, &worker(), "m").await;
        settle_one(pool, &got[0], "dead").await;
        for floor_is in ["durable", "relaxed"] {
            fence(pool, floor_is == "durable").await;
            push(pool, &ast).await;
            assert_eq!(floor(pool).await, floor_is);
            operations_commit_at_least_on(pool, &got[0].id).await;
            publish_never_lowers(pool, floor_is).await;
        }
    })
    .await;
}

#[tokio::test]
async fn the_login_cloud_pushes_with_reads_whether_the_server_is_fenced() {
    with_topics_db(|env| async move {
        fence(&env.pool, false).await;
        let cloud = provision_as_cloud(&env).await;
        let ast = document(vec![send_welcome()]);
        push(&cloud.engine, &ast).await;
        assert_eq!(floor(&env.pool).await, "relaxed");
        cloud_sends_and_settles_once(&cloud.api).await;
        fence(&env.pool, true).await;
        quiet_push(&cloud.engine, &ast).await;
        assert_eq!(floor(&env.pool).await, "durable");
    })
    .await;
}

async fn cloud_sends_and_settles_once(api: &PgPool) {
    send(api, &user(BOB, "api"), &welcome("en")).await.unwrap();
    let got = receive_some(api, &worker(), "m").await;
    settle_one(api, &got[0], "ack").await;
}

// ---------------------------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------------------------

/// `send-welcome` with a free text field, to make a message of any size.
fn noted_queue() -> Value {
    with(&[(
        "message",
        json!([
            { "name": "userId", "type": { "kind": "uuid" } },
            { "name": "note", "type": { "kind": "string" } }
        ]),
    )])
}

/// A send whose message is `bytes` long as `jsonb` text, its note made of `filler`.
fn send_sized(bytes: usize, filler: &str, delay: &str) -> String {
    format!(
        "SELECT queues.send('send_welcome', pg_catalog.jsonb_build_object('userId', '{USER_1}', \
         'note', pg_catalog.rpad('', ({bytes} - pg_catalog.octet_length(pg_catalog.jsonb_build_object( \
         'userId', '{USER_1}', 'note', '')::text)) / pg_catalog.octet_length('{filler}'), '{filler}')), {delay})"
    )
}

const LIMIT: usize = 1_048_576;

/// Messages waiting, in the queue or for their delay.
const WRITTEN: &str = "SELECT (SELECT count(*) FROM queues.send_welcome_q) \
                            + (SELECT count(*) FROM topic.scheduled)";

#[tokio::test]
async fn a_message_over_one_megabyte_is_refused_before_anything_is_written() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![noted_queue()])).await;
        for (filler, delay) in [("x", "NULL"), ("x", "'1 hour'"), ("é", "NULL")] {
            let sql = send_sized(LIMIT + 2, filler, delay);
            let refused = call(pool, &service(), &sql).await.expect_err("too large");
            assert_eq!(sqlstate(&refused), "54000", "{filler} {delay}: {refused}");
            let message = refused.to_string();
            for part in ["send_welcome", "1048578", "1048576"] {
                assert!(message.contains(part), "{part}: {message}");
            }
        }
        assert_eq!(number(pool, WRITTEN).await, 0, "nothing written");
        for delay in ["NULL", "'1 hour'"] {
            let sql = send_sized(LIMIT, "x", delay);
            call(pool, &service(), &sql).await.expect("at the limit");
        }
        assert_eq!(number(pool, WRITTEN).await, 2);
    })
    .await;
}

/// Delays that are no time at all, or longer than the queue keeps anything.
const BAD_DELAYS: [&str; 4] = ["infinity", "-infinity", "7 days 1 second", "100 years"];

#[tokio::test]
async fn a_delay_is_finite_and_within_the_retention() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![send_welcome()])).await;
        let message = welcome("en");
        for delay in BAD_DELAYS {
            let sql = format!(
                "SELECT queues.send('send_welcome', '{message}'::jsonb, '{delay}'::interval)"
            );
            expect_code(pool, &service(), &sql, "22023").await;
        }
        assert_eq!(number(pool, WRITTEN).await, 0, "nothing written");
        send_later(pool, "7 days").await;
        send(pool, &service(), &message).await.unwrap();
        let got = receive_some(pool, &worker(), "m").await;
        for delay in BAD_DELAYS {
            let acks = json!([{ "id": got[0].id, "kind": "retry", "after": delay }]);
            let refused = settle(pool, &worker(), "m", acks).await.expect_err(delay);
            assert_eq!(sqlstate(&refused), "22023", "{delay}: {refused}");
        }
        let acks = json!([{ "id": got[0].id, "kind": "retry", "after": "7 days" }]);
        assert!(settle(pool, &worker(), "m", acks).await.unwrap().is_empty());
    })
    .await;
}
