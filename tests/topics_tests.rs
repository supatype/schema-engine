//! Topics, engine half: what a push makes of a `Topic` declaration, run against `pg_topics`.
//!
//! The image has to carry the extension (`supatype/postgres:topics-dev`, or any later one with
//! `pg_topics` in `shared_preload_libraries` and `pg_topics.databases` naming `postgres`), so each
//! test starts a container of its own and works in that database: the stamper only numbers the
//! events of a database it was told about, and a restart test needs a server it may stop.

mod common;

use serde_json::{json, Value};
use sqlx::{Connection, PgPool, Row};
use std::time::{Duration, Instant};
use supatype_engine::differ::consent::Consent;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push::ApplyOptions;
use testcontainers::{ContainerAsync, GenericImage};

const ALICE: &str = "11111111-1111-1111-1111-111111111111";
const BOB: &str = "22222222-2222-2222-2222-222222222222";
const ORDER_1: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const ORDER_2: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

// ---------------------------------------------------------------------------------------------
// Declarations
// ---------------------------------------------------------------------------------------------

fn role(name: &str) -> Value {
    json!({ "type": "role", "roles": [name] })
}

/// The design note's example: a keyed topic whose publishers are `api` and whose readers are
/// `worker`, with two declared groups.
fn order_events(bands: u32, key: Option<&str>) -> Value {
    json!({
        "name": "order-events",
        "event": [
            { "name": "orderId", "type": { "kind": "uuid" } },
            { "name": "status", "type": { "kind": "literals",
                "values": ["placed", "paid", "shipped", "cancelled"] } },
            { "name": "total", "type": { "kind": "number" } },
            { "name": "note", "type": { "kind": "string" }, "optional": true }
        ],
        "key": key,
        "bands": bands,
        "access": { "publish": role("api"), "subscribe": role("worker") },
        "groups": { "fulfilment": role("worker"), "audit": role("worker") }
    })
}

fn document(topics: Vec<Value>) -> SchemaAst {
    parser::parse(&json!({ "astVersion": 2, "models": [], "topics": topics }).to_string())
        .expect("the declaration parses")
}

// ---------------------------------------------------------------------------------------------
// A database with pg_topics
// ---------------------------------------------------------------------------------------------

struct Env {
    container: std::sync::Arc<ContainerAsync<GenericImage>>,
    pool: PgPool,
}

async fn connect(container: &ContainerAsync<GenericImage>) -> PgPool {
    use testcontainers::core::IntoContainerPort;
    let port = container
        .get_host_port_ipv4(5432.tcp())
        .await
        .expect("the mapped port");
    let url = common::admin_connection_url("127.0.0.1", port);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match PgPool::connect(&url).await {
            Ok(pool) if sqlx::query("SELECT 1").execute(&pool).await.is_ok() => return pool,
            _ if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(500)).await,
            other => panic!("the database never came back: {:?}", other.err()),
        }
    }
}

impl Env {
    /// Stops the server and starts it again, as a crash and a restart would, and reconnects.
    async fn restart(&mut self) {
        self.pool.close().await;
        self.container.stop().await.expect("stop the container");
        self.container.start().await.expect("start the container");
        self.pool = connect(&self.container).await;
    }
}

async fn with_topics_db<F, Fut>(f: F)
where
    F: FnOnce(Env) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (container, _url) = match common::start_supatype_postgres().await {
        Ok(started) => started,
        Err(e) if !common::force_integration_tests() => {
            eprintln!("SKIP topics: Docker unavailable ({e})");
            return;
        }
        Err(e) => panic!("no database: Docker is unavailable ({e})"),
    };
    let container = std::sync::Arc::new(container);
    let pool = connect(&container).await;
    f(Env {
        container: container.clone(),
        pool,
    })
    .await;
    drop(container);
}

async fn push(pool: &PgPool, ast: &SchemaAst) {
    common::push(pool, ast).await.expect("the push applies");
}

// ---------------------------------------------------------------------------------------------
// Callers
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Caller {
    db_role: &'static str,
    claims: Value,
}

fn service() -> Caller {
    Caller {
        db_role: "service_role",
        claims: json!({ "role": "service_role" }),
    }
}

/// A signed-in user whose application role is `app_role`.
fn user(sub: &str, app_role: &str) -> Caller {
    Caller {
        db_role: "authenticated",
        claims: json!({ "sub": sub, "role": "authenticated", "app_metadata": { "role": app_role } }),
    }
}

fn anon() -> Caller {
    Caller {
        db_role: "anon",
        claims: json!({ "role": "anon" }),
    }
}

/// `sql` as `caller`, in a transaction of its own that commits when the statement succeeds, which
/// is the shape of a request: the role and the claims are set the way PostgREST sets them.
async fn call(
    pool: &PgPool,
    caller: &Caller,
    sql: &str,
) -> Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> {
    let mut conn = pool.acquire().await.expect("connection");
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(caller.claims.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(&format!("SET LOCAL ROLE {}", caller.db_role))
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::raw_sql(sql).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(rows)
}

fn sqlstate(error: &sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.to_string())
        .unwrap_or_else(|| format!("not a database error: {error}"))
}

fn event(order: &str, status: &str, total: u32) -> String {
    json!({ "orderId": order, "status": status, "total": total }).to_string()
}

async fn publish(
    pool: &PgPool,
    caller: &Caller,
    topic: &str,
    event: &str,
) -> Result<(), sqlx::Error> {
    call(
        pool,
        caller,
        &format!("SELECT topics.publish('{topic}', '{event}'::jsonb)"),
    )
    .await
    .map(|_| ())
}

async fn claim(
    pool: &PgPool,
    caller: &Caller,
    topic: &str,
    group: &str,
) -> Result<String, sqlx::Error> {
    let rows = call(
        pool,
        caller,
        &format!("SELECT topics.claim('{topic}', '{group}')::text"),
    )
    .await?;
    Ok(rows[0].get::<String, _>(0))
}

#[derive(Debug, Clone, PartialEq)]
struct Read {
    band: i32,
    offset: i64,
    event: Value,
}

async fn read(
    pool: &PgPool,
    caller: &Caller,
    topic: &str,
    group: &str,
    lease: &str,
    max: u32,
) -> Result<Vec<Read>, sqlx::Error> {
    let sql = format!(
        "SELECT band, log_offset, event::text FROM topics.read('{topic}', '{group}', '{lease}'::uuid, {max})"
    );
    Ok(call(pool, caller, &sql)
        .await?
        .iter()
        .map(|r| Read {
            band: r.get(0),
            offset: r.get(1),
            event: serde_json::from_str(&r.get::<String, _>(2)).expect("an event"),
        })
        .collect())
}

async fn commit(
    pool: &PgPool,
    caller: &Caller,
    topic: &str,
    group: &str,
    lease: &str,
    positions: Value,
) -> Result<(), sqlx::Error> {
    let sql = format!(
        "SELECT topics.commit('{topic}', '{group}', '{lease}'::uuid, '{positions}'::jsonb)"
    );
    call(pool, caller, &sql).await.map(|_| ())
}

/// Waits for the stamper to number `count` events of `queue`: a read returns only stamped rows.
async fn wait_stamped(pool: &PgPool, queue: &str, count: i64) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let stamped: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM topics.{queue} WHERE log_offset IS NOT NULL"
        ))
        .fetch_one(pool)
        .await
        .expect("count stamped");
        if stamped >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "only {stamped} of {count} events were stamped in 60s"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn statuses(reads: &[Read], order: &str) -> Vec<String> {
    reads
        .iter()
        .filter(|r| r.event["orderId"] == order)
        .map(|r| r.event["status"].as_str().expect("a status").to_string())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// 0.7.1 Ordering
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn events_for_one_key_are_read_in_publish_order() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(4, Some("orderId"))])).await;
        let svc = service();
        for (order, status, total) in [
            (ORDER_1, "placed", 1),
            (ORDER_2, "placed", 1),
            (ORDER_1, "paid", 2),
            (ORDER_2, "cancelled", 2),
            (ORDER_1, "shipped", 3),
        ] {
            publish(pool, &svc, "order_events", &event(order, status, total))
                .await
                .expect("publish");
        }
        wait_stamped(pool, "order_events_q", 5).await;

        let lease = claim(pool, &svc, "order_events", "fulfilment")
            .await
            .expect("claim");
        let events = read(pool, &svc, "order_events", "fulfilment", &lease, 100)
            .await
            .expect("read");
        assert_eq!(events.len(), 5);
        assert_eq!(statuses(&events, ORDER_1), ["placed", "paid", "shipped"]);
        assert_eq!(statuses(&events, ORDER_2), ["placed", "cancelled"]);
        // One key, one band: the events of an order sit in one band, offsets rising.
        let bands: std::collections::BTreeSet<i32> = events
            .iter()
            .filter(|r| r.event["orderId"] == ORDER_1)
            .map(|r| r.band)
            .collect();
        assert_eq!(bands.len(), 1, "{events:?}");
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// 0.7.2 Restart
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_group_resumes_after_a_restart_where_it_committed() {
    with_topics_db(|mut env| async move {
        push(&env.pool, &document(vec![order_events(1, Some("orderId"))])).await;
        let svc = service();
        for n in 1..=100u32 {
            publish(&env.pool, &svc, "order_events", &event(ORDER_1, "paid", n))
                .await
                .expect("publish");
        }
        wait_stamped(&env.pool, "order_events_q", 100).await;

        let lease = claim(&env.pool, &svc, "order_events", "fulfilment")
            .await
            .expect("claim");
        let first = read(&env.pool, &svc, "order_events", "fulfilment", &lease, 40)
            .await
            .expect("read");
        let totals: Vec<u64> = first
            .iter()
            .map(|r| r.event["total"].as_u64().unwrap())
            .collect();
        assert_eq!(totals, (1..=40).collect::<Vec<_>>());
        // Next offset to read: 40 events were offsets 0 to 39.
        commit(
            &env.pool,
            &svc,
            "order_events",
            "fulfilment",
            &lease,
            json!({ "0": 40 }),
        )
        .await
        .expect("commit");

        env.restart().await;

        let pool = &env.pool;
        let committed: i64 = sqlx::query_scalar(
            "SELECT committed_offset FROM topic.topic_offsets \
             WHERE topic = 'order_events_q' AND group_name = 'fulfilment' AND band = 0",
        )
        .fetch_one(pool)
        .await
        .expect("the committed position survived");
        assert_eq!(committed, 40);

        let lease = claim(pool, &svc, "order_events", "fulfilment")
            .await
            .expect("claim again");
        let rest = read(pool, &svc, "order_events", "fulfilment", &lease, 100)
            .await
            .expect("read");
        let totals: Vec<u64> = rest
            .iter()
            .map(|r| r.event["total"].as_u64().unwrap())
            .collect();
        assert_eq!(
            totals,
            (41..=100).collect::<Vec<_>>(),
            "41 to 100, in order"
        );
        assert_eq!(rest[0].offset, 40);
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// 0.7.3 Access
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_declared_rules_decide_who_publishes_and_who_reads() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, Some("orderId"))])).await;
        let (api, worker, analyst) = (
            user(ALICE, "api"),
            user(BOB, "worker"),
            user(ALICE, "analyst"),
        );
        let valid = event(ORDER_1, "placed", 1);

        // Failing the publish rule raises 42501, and nothing is written.
        let refused = publish(pool, &analyst, "order_events", &valid)
            .await
            .expect_err("refused");
        assert_eq!(sqlstate(&refused), "42501", "{refused}");
        let refused = publish(pool, &anon(), "order_events", &valid)
            .await
            .expect_err("refused");
        assert_eq!(sqlstate(&refused), "42501", "{refused}");
        publish(pool, &api, "order_events", &valid)
            .await
            .expect("the api role may publish");
        let written: i64 = sqlx::query_scalar("SELECT count(*) FROM topics.order_events_q")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(written, 1);
        wait_stamped(pool, "order_events_q", 1).await;

        // Failing the subscribe rule: claim raises 42501 and a read gets nothing.
        let refused = claim(pool, &analyst, "order_events", "fulfilment")
            .await
            .expect_err("refused");
        assert_eq!(sqlstate(&refused), "42501", "{refused}");
        let lease = claim(pool, &worker, "order_events", "fulfilment")
            .await
            .expect("the worker claims");
        let refused = read(pool, &analyst, "order_events", "fulfilment", &lease, 10)
            .await
            .expect_err("refused");
        assert_eq!(
            sqlstate(&refused),
            "42501",
            "a lease is not a way round the rule: {refused}"
        );

        // An undeclared group is refused to the API, and the service role may use any group.
        let refused = claim(pool, &worker, "order_events", "invented")
            .await
            .expect_err("refused");
        assert_eq!(sqlstate(&refused), "42501", "{refused}");
        let lease = claim(pool, &service(), "order_events", "invented")
            .await
            .expect("service may");
        assert_eq!(
            read(pool, &service(), "order_events", "invented", &lease, 10)
                .await
                .unwrap()
                .len(),
            1
        );

        // An undeclared topic is no one's.
        let refused = claim(pool, &worker, "no_such_topic", "fulfilment")
            .await
            .expect_err("refused");
        assert_eq!(sqlstate(&refused), "42501", "{refused}");
    })
    .await;
}

#[tokio::test]
async fn the_service_role_is_the_tokens_and_not_the_sessions() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, None)])).await;
        // The owner of every `SECURITY DEFINER` function is a superuser here. A caller whose token
        // is not the service role's gets no more for being run as one: `anon` with a forged
        // `service_role` role claim is the claim, which PostgREST would have refused at the door;
        // a user with an application role of `service_role` is not the service role.
        let spoof = user(ALICE, "service_role");
        let refused = publish(pool, &spoof, "order_events", &event(ORDER_1, "placed", 1))
            .await
            .expect_err("an application role is not the service role");
        assert_eq!(sqlstate(&refused), "42501", "{refused}");
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// 0.7.4 Shape
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_event_that_breaks_the_declaration_fails_and_writes_nothing() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, Some("orderId"))])).await;
        let svc = service();
        let invalid = [
            json!({ "orderId": "not-a-uuid", "status": "placed", "total": 1 }),
            json!({ "orderId": ORDER_1, "status": "lost", "total": 1 }),
            json!({ "orderId": ORDER_1, "status": "placed", "total": "1" }),
            json!({ "orderId": ORDER_1, "status": "placed" }),
            json!({ "orderId": ORDER_1, "status": "placed", "total": 1, "extra": true }),
            json!({ "orderId": ORDER_1, "status": "placed", "total": 1, "note": null }),
            json!([1, 2, 3]),
        ];
        for bad in invalid {
            let refused = publish(pool, &svc, "order_events", &bad.to_string())
                .await
                .expect_err(&format!("{bad} breaks the declaration"));
            assert_eq!(sqlstate(&refused), "23514", "{bad}: {refused}");
        }
        let written: i64 = sqlx::query_scalar("SELECT count(*) FROM topics.order_events_q")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(written, 0, "nothing was written");

        let optional =
            json!({ "orderId": ORDER_1, "status": "placed", "total": 1.5, "note": "gift" });
        publish(pool, &svc, "order_events", &optional.to_string())
            .await
            .expect("a valid event, with its optional field, goes in");
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Groups and leases
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn two_groups_read_the_same_events_independently() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, Some("orderId"))])).await;
        let svc = service();
        for n in 1..=5u32 {
            publish(pool, &svc, "order_events", &event(ORDER_1, "paid", n)).await.unwrap();
        }
        wait_stamped(pool, "order_events_q", 5).await;

        let a = claim(pool, &svc, "order_events", "fulfilment").await.unwrap();
        let b = claim(pool, &svc, "order_events", "audit").await.unwrap();
        assert_eq!(read(pool, &svc, "order_events", "fulfilment", &a, 100).await.unwrap().len(), 5);
        commit(pool, &svc, "order_events", "fulfilment", &a, json!({ "0": 5 })).await.unwrap();
        // Fulfilment is caught up, and audit has not moved.
        assert!(read(pool, &svc, "order_events", "fulfilment", &a, 100).await.unwrap().is_empty());
        assert_eq!(read(pool, &svc, "order_events", "audit", &b, 100).await.unwrap().len(), 5);

        // Both show in pg_topics' own lag view, as Kafka groups do.
        let lag: Vec<(String, i64)> = sqlx::query_as(
            "SELECT group_name, lag FROM topic.consumer_lag WHERE topic = 'order_events_q' ORDER BY group_name",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(lag, [("fulfilment".to_string(), 0)]);
    })
    .await;
}

#[tokio::test]
async fn a_second_reader_of_a_held_group_is_told_it_is_busy() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, None)])).await;
        let (first, second) = (user(ALICE, "worker"), user(BOB, "worker"));
        let lease = claim(pool, &first, "order_events", "fulfilment")
            .await
            .expect("the first claims");

        let busy = claim(pool, &second, "order_events", "fulfilment")
            .await
            .expect_err("busy");
        assert_eq!(sqlstate(&busy), "PT409", "{busy}");
        assert!(busy.to_string().contains("group busy"), "{busy}");
        // Another group is its own.
        claim(pool, &second, "order_events", "audit")
            .await
            .expect("audit is free");

        // The holder may renew by reading, and the other reader's lease is not a way in.
        assert!(read(pool, &first, "order_events", "fulfilment", &lease, 10)
            .await
            .is_ok());
        let stolen = read(pool, &second, "order_events", "fulfilment", &lease, 10)
            .await
            .expect_err("not theirs");
        assert_eq!(sqlstate(&stolen), "PT409", "{stolen}");

        // Released, the group is free again.
        call(
            pool,
            &first,
            &format!("SELECT topics.release('order_events', 'fulfilment', '{lease}'::uuid)"),
        )
        .await
        .expect("release");
        claim(pool, &second, "order_events", "fulfilment")
            .await
            .expect("free after release");
    })
    .await;
}

#[tokio::test]
async fn a_reader_that_comes_back_before_its_lease_expires_takes_it_over() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, None)])).await;
        let worker = user(ALICE, "worker");
        let old = claim(pool, &worker, "order_events", "fulfilment")
            .await
            .unwrap();
        let new = claim(pool, &worker, "order_events", "fulfilment")
            .await
            .expect("same reader again");
        assert_ne!(old, new);
        let stale = read(pool, &worker, "order_events", "fulfilment", &old, 1)
            .await
            .expect_err("replaced");
        assert_eq!(sqlstate(&stale), "PT409", "{stale}");
        assert!(read(pool, &worker, "order_events", "fulfilment", &new, 1)
            .await
            .is_ok());

        // An expired lease is anyone's.
        sqlx::query("UPDATE topics.leases SET expires_at = now() - interval '1 second' WHERE true")
            .execute(pool)
            .await
            .unwrap();
        claim(pool, &user(BOB, "worker"), "order_events", "fulfilment")
            .await
            .expect("expired");
    })
    .await;
}

/// How the client keeps its lease while it consumes: `topics.hold`, which moves the expiry of the
/// lease it names and nothing else.
async fn renew(
    pool: &PgPool,
    caller: &Caller,
    topic: &str,
    group: &str,
    lease: &str,
) -> Result<(), sqlx::Error> {
    let sql = format!("SELECT topics.hold('{topic}', '{group}', '{lease}'::uuid)");
    call(pool, caller, &sql).await.map(|_| ())
}

/// A consumer renews on a timer while it reads, so a renewal can be in flight when a read or a
/// commit starts with the lease the consumer holds. The renewal must not take that lease away.
#[tokio::test]
async fn a_renewal_keeps_the_lease_a_read_and_a_commit_carry() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, None)])).await;
        let worker = user(ALICE, "worker");
        publish(pool, &service(), "order_events", &event(ORDER_1, "paid", 1))
            .await
            .expect("publish");
        wait_stamped(pool, "order_events_q", 1).await;
        let lease = claim(pool, &worker, "order_events", "fulfilment")
            .await
            .expect("claim");

        // Idle past a renewal, then read and commit with the lease the consumer still holds.
        renew(pool, &worker, "order_events", "fulfilment", &lease)
            .await
            .expect("the holder renews");
        let reads = read(pool, &worker, "order_events", "fulfilment", &lease, 10)
            .await
            .expect("read after a renewal");
        assert_eq!(reads.len(), 1);
        commit(
            pool,
            &worker,
            "order_events",
            "fulfilment",
            &lease,
            json!({ "0": reads[0].offset + 1 }),
        )
        .await
        .expect("commit after a renewal");

        // A renewal not yet committed when the read starts: the read waits on the lease row and
        // must find it still the consumer's once the renewal commits.
        let mut conn = pool.acquire().await.expect("connection");
        let mut tx = conn.begin().await.expect("begin");
        sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
            .bind(worker.claims.to_string())
            .execute(&mut *tx)
            .await
            .expect("claims");
        sqlx::raw_sql("SET LOCAL ROLE authenticated")
            .execute(&mut *tx)
            .await
            .expect("role");
        sqlx::raw_sql(&format!(
            "SELECT topics.hold('order_events', 'fulfilment', '{lease}'::uuid)"
        ))
        .execute(&mut *tx)
        .await
        .expect("the renewal, uncommitted");
        let (racing, ()) = tokio::join!(
            read(pool, &worker, "order_events", "fulfilment", &lease, 10),
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                tx.commit().await.expect("the renewal commits");
            }
        );
        racing.expect("a read racing a renewal keeps its lease");
    })
    .await;
}

#[tokio::test]
async fn only_the_holder_renews_and_only_while_the_lease_is_live() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(1, None)])).await;
        let (holder, other) = (user(ALICE, "worker"), user(BOB, "worker"));
        let lease = claim(pool, &holder, "order_events", "fulfilment")
            .await
            .expect("claim");

        // Another reader can neither renew the live lease nor claim the group.
        let renewed = renew(pool, &other, "order_events", "fulfilment", &lease)
            .await
            .expect_err("not theirs");
        assert_eq!(sqlstate(&renewed), "PT409", "{renewed}");
        let busy = claim(pool, &other, "order_events", "fulfilment")
            .await
            .expect_err("busy");
        assert_eq!(sqlstate(&busy), "PT409", "{busy}");
        assert!(busy.to_string().contains("group busy"), "{busy}");

        // A reader without the group's rule may not renew at all.
        let refused = renew(pool, &anon(), "order_events", "fulfilment", &lease)
            .await
            .expect_err("anon");
        assert_eq!(sqlstate(&refused), "42501", "{refused}");

        // Expired, the lease is not renewed: it is anyone's to claim.
        sqlx::query("UPDATE topics.leases SET expires_at = now() - interval '1 second' WHERE true")
            .execute(pool)
            .await
            .unwrap();
        let late = renew(pool, &holder, "order_events", "fulfilment", &lease)
            .await
            .expect_err("expired");
        assert_eq!(sqlstate(&late), "PT409", "{late}");
        assert!(late.to_string().contains("is not held"), "{late}");
        let taken = claim(pool, &other, "order_events", "fulfilment")
            .await
            .expect("an expired lease is taken over");
        renew(pool, &other, "order_events", "fulfilment", &taken)
            .await
            .expect("the new holder renews");
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Push, diff and consent
// ---------------------------------------------------------------------------------------------

async fn queue_bands(pool: &PgPool) -> Option<i16> {
    sqlx::query_scalar("SELECT band_count FROM topic.topic_config WHERE topic = 'order_events_q'")
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_push_makes_the_objects_and_a_repush_changes_nothing() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let ast = document(vec![order_events(4, Some("orderId"))]);
        push(pool, &ast).await;
        assert_eq!(queue_bands(pool).await, Some(4));
        for object in [
            "topics.order_events_q",
            "topics.leases",
            "topics.order_events_valid(jsonb)",
        ] {
            let found: bool = sqlx::query_scalar(
                "SELECT to_regclass($1) IS NOT NULL OR to_regprocedure($1) IS NOT NULL",
            )
            .bind(object)
            .fetch_one(pool)
            .await
            .unwrap();
            assert!(found, "{object} exists");
        }
        let comment: String = sqlx::query_scalar(
            "SELECT obj_description('topics.order_events_q'::regclass, 'pg_class')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(comment, "supatype:topic {\"key\":\"orderId\"}");
        // The queue tables have no API grants, and PostgREST's role cannot read one.
        let reads: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('authenticated', 'topics.order_events_q', 'SELECT')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(!reads);

        let plan = supatype_engine::push::prepare(pool, &ast, "public")
            .await
            .expect("plan");
        assert!(
            plan.diff.operations.is_empty(),
            "{:?}",
            plan.diff.operations
        );
        push(pool, &ast).await;
        assert_eq!(queue_bands(pool).await, Some(4));
    })
    .await;
}

#[tokio::test]
async fn changing_the_bands_drops_the_log_only_with_consent() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(2, Some("orderId"))])).await;
        publish(
            pool,
            &service(),
            "order_events",
            &event(ORDER_1, "placed", 1),
        )
        .await
        .unwrap();

        let wider = document(vec![order_events(8, Some("orderId"))]);
        let refused = common::push(pool, &wider)
            .await
            .expect_err("destructive without consent");
        assert!(refused.to_string().contains("destructive"), "{refused}");
        assert_eq!(queue_bands(pool).await, Some(2), "nothing was applied");

        let plan = supatype_engine::push::prepare(pool, &wider, "public")
            .await
            .unwrap();
        assert!(plan
            .diff
            .warnings
            .iter()
            .any(|w| w.contains("bands change from 2 to 8") && w.contains("lost")));
        let consent = ApplyOptions {
            consent: Consent::All,
            ..Default::default()
        };
        common::push_with(pool, &wider, consent)
            .await
            .expect("with consent");
        assert_eq!(queue_bands(pool).await, Some(8));
        let events: i64 = sqlx::query_scalar("SELECT count(*) FROM topics.order_events_q")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(events, 0, "the log is the new topic's, so it starts empty");
    })
    .await;
}

#[tokio::test]
async fn removing_a_topic_drops_it_and_its_branch_with_consent() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        push(pool, &document(vec![order_events(2, None)])).await;
        let none = document(vec![]);
        common::push(pool, &none)
            .await
            .expect_err("a drop needs consent");
        let consent = ApplyOptions {
            consent: Consent::All,
            ..Default::default()
        };
        common::push_with(pool, &none, consent)
            .await
            .expect("with consent");
        assert_eq!(queue_bands(pool).await, None);
        let table: bool =
            sqlx::query_scalar("SELECT to_regclass('topics.order_events_q') IS NOT NULL")
                .fetch_one(pool)
                .await
                .unwrap();
        assert!(!table);
        let allowed = call(
            pool,
            &service(),
            "SELECT topics.allowed('order_events', 'publish')",
        )
        .await
        .unwrap();
        assert!(
            !allowed[0].get::<bool, _>(0),
            "the topic's branch went with it"
        );
    })
    .await;
}

#[tokio::test]
async fn a_function_edited_by_hand_is_reported_and_replaced() {
    with_topics_db(|env| async move {
        let pool = &env.pool;
        let ast = document(vec![order_events(1, None)]);
        push(pool, &ast).await;
        sqlx::raw_sql(
            "CREATE OR REPLACE FUNCTION topics.allowed(topic text, operation text) RETURNS boolean \
             LANGUAGE sql AS $$ SELECT true $$",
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
                .any(|w| w.contains("topics.allowed was changed outside Supatype")),
            "{:?}",
            diff.warnings
        );
        push(pool, &ast).await;
        let refused = publish(pool, &anon(), "order_events", &event(ORDER_1, "placed", 1))
            .await
            .expect_err("replaced");
        assert_eq!(sqlstate(&refused), "42501");
    })
    .await;
}
