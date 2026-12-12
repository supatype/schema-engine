//! `supatype.increment` against a real Postgres, in both masking tiers.
//!
//! Every behaviour the function promises is run through the same push a project makes, as the API
//! roles a request runs as: a role, the JWT claims PostgREST sets, and one transaction per call.
//! Tier 1 is the `supatype_mask` extension and the base tables; tier 2 is what a database without
//! the extension gets, where the roles hold nothing on the base tables and the function writes
//! through the generated `api` views.
//!
//! Rows are seeded and read back as the superuser the suite connects as.

mod common;

use std::future::Future;

use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use supatype_engine::{
    differ::FieldMaskingTier,
    parser::{self, ast::SchemaAst},
    push,
    state::migration_history,
};

const A: &str = "8517c5e3-067d-4327-9dfc-ba8f8b4bc4f7";
const B: &str = "e6779ad7-38f7-4f58-a926-a652bb90b8db";
const ADMIN: &str = "ae2c4442-fa2b-430b-8609-c4530b7eed80";

// ---------------------------------------------------------------------------------------------
// The schema
// ---------------------------------------------------------------------------------------------

fn field(kind: &str, pg_type: &str) -> Value {
    json!({ "kind": kind, "annotations": { "db": { "pgType": pg_type, "unique": false } } })
}

fn uuid_key() -> Value {
    json!({ "kind": "uuid", "primaryKey": true, "required": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID", "unique": false } } })
}

fn model(name: &str, table: &str, fields: Value, access: Value) -> Value {
    json!({ "name": name, "fields": fields,
            "options": { "timestamps": false, "softDelete": false },
            "annotations": { "db": { "tableName": table, "indexes": [] },
                             "platform": { "access": access } } })
}

fn owner() -> Value {
    json!({ "type": "owner", "field": "owner_id" })
}

fn admin() -> Value {
    json!({ "type": "role", "roles": ["admin"] })
}

/// Every number kind, readable by anyone and changed by its owner.
fn tally() -> Value {
    model(
        "Tally",
        "inc_tally",
        json!({
            "id": uuid_key(),
            "owner_id": field("uuid", "UUID"),
            "points": field("integer", "INTEGER"),
            "total": field("bigInt", "BIGINT"),
            "tiny": field("smallInt", "SMALLINT"),
            "ratio": field("float", "DOUBLE PRECISION"),
            "amount": json!({ "kind": "decimal", "precision": 10, "scale": 2,
                              "annotations": { "db": { "pgType": "NUMERIC" } } }),
            "title": field("text", "TEXT"),
        }),
        json!({ "read": { "type": "public" }, "update": owner() }),
    )
}

/// Readable and changed by its owner only: another caller does not see the row.
fn vault() -> Value {
    model(
        "Vault",
        "inc_vault",
        json!({ "id": uuid_key(), "owner_id": field("uuid", "UUID"),
                "points": field("integer", "INTEGER") }),
        json!({ "read": owner(), "update": owner() }),
    )
}

/// An integer key, to show the key is cast to the registered type and not assumed to be a UUID.
fn board() -> Value {
    model(
        "Board",
        "inc_board",
        json!({
            "id": json!({ "kind": "integer", "primaryKey": true, "naturalKey": true,
                          "required": true,
                          "annotations": { "db": { "pgType": "INTEGER", "unique": false } } }),
            "score": field("integer", "INTEGER"),
        }),
        json!({ "read": { "type": "public" }, "update": { "type": "public" } }),
    )
}

/// One column nobody but the owner reads, and one nobody but an admin writes.
fn sheet() -> Value {
    model(
        "Sheet",
        "inc_sheet",
        json!({
            "id": uuid_key(),
            "owner_id": field("uuid", "UUID"),
            "open_points": field("integer", "INTEGER"),
            "secret_points": field("integer", "INTEGER"),
            "locked_points": field("integer", "INTEGER"),
        }),
        json!({
            "read": { "type": "public" },
            "update": { "type": "authenticated" },
            "fields": {
                "secret_points": { "read": owner() },
                "locked_points": { "write": admin() }
            }
        }),
    )
}

fn schema(models: Vec<Value>) -> SchemaAst {
    let doc = json!({ "astVersion": 2, "models": models }).to_string();
    parser::parse(&doc).expect("the schema parses")
}

fn fixture() -> SchemaAst {
    schema(vec![tally(), vault(), board(), sheet()])
}

// ---------------------------------------------------------------------------------------------
// Tiers and callers
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Tier {
    /// `supatype_mask` is created before the push, so the push selects it.
    Extension,
    /// No extension: the push generates the `api` views.
    Views,
}

impl Tier {
    fn selected(self) -> FieldMaskingTier {
        match self {
            Tier::Extension => FieldMaskingTier::Extension,
            Tier::Views => FieldMaskingTier::Views,
        }
    }
}

/// Pushes `ast` into the database as `tier` has it, and says whether the push chose that tier.
async fn push_as(pool: &PgPool, tier: Tier, ast: &SchemaAst) {
    if tier == Tier::Extension {
        assert!(
            common::mask_extension_available(pool).await,
            "this image cannot provide supatype_mask, so tier 1 cannot be tested here"
        );
    }
    let plan = push::prepare(pool, ast, "public")
        .await
        .expect("the push plans");
    assert_eq!(plan.diff.field_masking, tier.selected());
    push::apply(pool, plan, push::ApplyOptions::default())
        .await
        .unwrap_or_else(|e| panic!("the push applies: {e:#}"));
    if tier == Tier::Extension {
        // A provisioned database gives `service_role` the model tables through default privileges,
        // which a database made for a test does not have: the engine never grants it anything.
        common::exec(
            pool,
            "GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role",
        )
        .await
        .expect("give service_role its default privileges");
    }
}

/// Runs `body` against a fresh database pushed with `ast`, as `tier` has it.
async fn on_tier_with<F, Fut>(tier: Tier, ast: SchemaAst, body: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: Future<Output = ()>,
{
    common::with_integration_pool(|pool| async move {
        push_as(&pool, tier, &ast).await;
        body(pool).await;
    })
    .await;
}

/// A test body that runs once under each tier, as two tests.
macro_rules! per_tier {
    ($name:ident) => {
        per_tier!($name, fixture());
    };
    ($name:ident, $schema:expr) => {
        mod $name {
            use super::*;

            #[tokio::test]
            async fn tier_one_extension() {
                on_tier_with(Tier::Extension, $schema, super::$name).await;
            }

            #[tokio::test]
            async fn tier_two_views() {
                on_tier_with(Tier::Views, $schema, super::$name).await;
            }
        }
    };
}

#[derive(Clone, Copy, Debug)]
enum Caller {
    Anon,
    A,
    B,
    Admin,
    Service,
}

impl Caller {
    fn role(self) -> &'static str {
        match self {
            Caller::Anon => "anon",
            Caller::Service => "service_role",
            _ => "authenticated",
        }
    }

    fn claims(self) -> Value {
        match self {
            Caller::Anon => json!({ "role": "anon" }),
            Caller::A => json!({ "role": "authenticated", "sub": A }),
            Caller::B => json!({ "role": "authenticated", "sub": B }),
            Caller::Admin => json!({ "role": "authenticated", "sub": ADMIN,
                                     "app_metadata": { "role": "admin" } }),
            Caller::Service => json!({ "role": "service_role" }),
        }
    }
}

/// A refusal: Postgres's SQLSTATE and message.
#[derive(Debug)]
struct Refused {
    code: String,
    message: String,
}

/// One `supatype.increment` call as `caller`, in a transaction of its own, committed on success.
async fn call(
    pool: &PgPool,
    caller: Caller,
    table: &str,
    id: &str,
    deltas: Value,
    returning: bool,
) -> Result<Option<Value>, Refused> {
    invoke(pool, caller, table, id, deltas, Some(returning)).await
}

/// [`call`], leaving `returning` out to take its default when it is `None`.
async fn invoke(
    pool: &PgPool,
    caller: Caller,
    table: &str,
    id: &str,
    deltas: Value,
    returning: Option<bool>,
) -> Result<Option<Value>, Refused> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(caller.claims().to_string())
        .execute(&mut *tx)
        .await
        .expect("set the claims");
    sqlx::raw_sql(&format!("SET LOCAL ROLE {}", caller.role()))
        .execute(&mut *tx)
        .await
        .expect("assume the API role");
    let sql = match returning {
        Some(_) => "SELECT supatype.increment($1, $2, $3, $4)",
        None => "SELECT supatype.increment($1, $2, $3)",
    };
    let mut query = sqlx::query(sql).bind(table).bind(id).bind(deltas);
    if let Some(returning) = returning {
        query = query.bind(returning);
    }
    let answer = query.fetch_one(&mut *tx).await;
    match answer {
        Ok(row) => {
            let value: Option<Value> = row.try_get(0).expect("a jsonb answer");
            tx.commit().await.expect("commit");
            Ok(value)
        }
        Err(sqlx::Error::Database(e)) => Err(Refused {
            code: e.code().map(|c| c.to_string()).unwrap_or_default(),
            message: e.message().to_string(),
        }),
        Err(e) => panic!("not a database refusal: {e}"),
    }
}

/// The refusal of a call that must be refused, with its SQLSTATE and the start of its message.
fn refusal(result: Result<Option<Value>, Refused>, code: &str, starts: &str) {
    let refused = result.expect_err("the call is refused");
    assert_eq!(refused.code, code, "{refused:?}");
    assert!(
        refused.message.starts_with(starts),
        "expected a message starting {starts:?}: {refused:?}"
    );
}

/// A row of a table, inserted as the superuser. `columns` is the part after the table name.
async fn seed(pool: &PgPool, table: &str, columns: &str) -> String {
    sqlx::query_scalar(&format!(
        "INSERT INTO public.{table} {columns} RETURNING id::text"
    ))
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {table}: {e}"))
}

/// A column's stored value as text, `-` for NULL, read as the superuser.
async fn stored(pool: &PgPool, table: &str, id: &str, column: &str) -> String {
    sqlx::query_scalar(&format!(
        "SELECT coalesce({column}::text, '-') FROM public.{table} WHERE id::text = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("read {table}.{column}: {e}"))
}

async fn tally_of(pool: &PgPool, owner: &str, points: &str) -> String {
    seed(
        pool,
        "inc_tally",
        &format!("(owner_id, points) VALUES ('{owner}', {points})"),
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// What it adds
// ---------------------------------------------------------------------------------------------

async fn adds_to_every_kind_of_number(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_tally",
        &format!(
            "(owner_id, points, total, tiny, ratio, amount) \
             VALUES ('{A}', 7, 10000000000, 2, 1.5, 10.25)"
        ),
    )
    .await;
    let deltas = json!({ "points": 5, "total": 1, "tiny": -1, "ratio": 0.25, "amount": 0.75 });
    let answer = call(&pool, Caller::A, "inc_tally", &id, deltas, true)
        .await
        .expect("the owner adds");
    assert_eq!(
        answer,
        Some(
            json!({ "points": 12, "total": 10000000001_i64, "tiny": 1, "ratio": 1.75,
                     "amount": 11.00 })
        ),
        "exactly the columns named, with their new values"
    );
    assert_eq!(stored(&pool, "inc_tally", &id, "points").await, "12");
    assert_eq!(stored(&pool, "inc_tally", &id, "amount").await, "11.00");
}
per_tier!(adds_to_every_kind_of_number);

async fn answers_nothing_unless_asked_to_return(pool: PgPool) {
    let id = tally_of(&pool, A, "1").await;
    let quiet = call(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "points": 1 }),
        false,
    )
    .await
    .expect("the owner adds");
    assert_eq!(quiet, None, "returning false answers SQL NULL");
    let loud = call(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "points": 1 }),
        true,
    )
    .await
    .expect("the owner adds");
    assert_eq!(loud, Some(json!({ "points": 3 })));
    let omitted = invoke(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "points": 1 }),
        None,
    )
    .await
    .expect("the owner adds, leaving returning out");
    assert_eq!(omitted, None, "returning defaults to false");
    assert_eq!(stored(&pool, "inc_tally", &id, "points").await, "4");
}
per_tier!(answers_nothing_unless_asked_to_return);

async fn counts_null_as_zero(pool: PgPool) {
    let id = tally_of(&pool, A, "NULL").await;
    let answer = call(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "points": 5 }),
        true,
    )
    .await
    .expect("the owner adds to a null");
    assert_eq!(answer, Some(json!({ "points": 5 })));
    assert_eq!(stored(&pool, "inc_tally", &id, "points").await, "5");
}
per_tier!(counts_null_as_zero);

async fn adds_to_a_row_keyed_by_an_integer(pool: PgPool) {
    sqlx::raw_sql("INSERT INTO public.inc_board (id, score) VALUES (42, 1)")
        .execute(&pool)
        .await
        .expect("seed the board");
    let answer = call(
        &pool,
        Caller::Anon,
        "inc_board",
        "42",
        json!({ "score": 2 }),
        true,
    )
    .await
    .expect("anyone may change the board");
    assert_eq!(answer, Some(json!({ "score": 3 })));
}
per_tier!(adds_to_a_row_keyed_by_an_integer);

/// A model keyed on \`pg_type\`, which a key of a length or a scale does not fit when it is too long.
fn keyed_on(table: &str, key: Value) -> Value {
    model(
        "Keyed",
        table,
        json!({ "id": key, "n": field("integer", "INTEGER"), "locked": field("integer", "INTEGER") }),
        // A field rule, so that tier 2 writes through the view and its trigger.
        json!({ "read": { "type": "public" }, "update": { "type": "public" },
                "fields": { "locked": { "write": admin() } } }),
    )
}

fn text_key(pg_type: &str) -> Value {
    json!({ "kind": "text", "primaryKey": true, "naturalKey": true, "required": true,
            "annotations": { "db": { "pgType": pg_type, "unique": false } } })
}

fn sized_keys() -> SchemaAst {
    schema(vec![
        keyed_on("inc_varchar_key", text_key("VARCHAR(4)")),
        keyed_on("inc_char_key", text_key("CHAR(4)")),
        keyed_on(
            "inc_money_key",
            json!({ "kind": "money", "primaryKey": true, "naturalKey": true, "required": true,
                    "annotations": { "db": { "pgType": "NUMERIC(19,4)" } } }),
        ),
    ])
}

/// A key longer than the key column holds is no key at all, so it finds no row: it is not cut down
/// to the length of the column, which would add to a different row, and a number is not rounded to
/// its scale.
async fn a_key_too_long_for_its_column_finds_no_row(pool: PgPool) {
    for (table, stored_key, too_long, rounds_to) in [
        ("inc_varchar_key", "'abcd'", "abcdz", "abcd"),
        ("inc_char_key", "'abcd'", "abcdz", "abcd"),
        ("inc_money_key", "1.0001", "1.00005", "1.0001"),
    ] {
        sqlx::raw_sql(&format!(
            "INSERT INTO public.{table} (id, n) VALUES ({stored_key}, 1)"
        ))
        .execute(&pool)
        .await
        .expect("seed the row");
        let long = call(
            &pool,
            Caller::Anon,
            table,
            too_long,
            json!({ "n": 1 }),
            false,
        )
        .await;
        refusal(
            long,
            "02000",
            &format!("no such record {too_long} in {table}"),
        );
        assert_eq!(
            stored(&pool, table, rounds_to, "n").await,
            "1",
            "{table} is untouched"
        );
        let exact = call(
            &pool,
            Caller::Anon,
            table,
            rounds_to,
            json!({ "n": 1 }),
            true,
        )
        .await;
        assert_eq!(
            exact.expect("the exact key adds"),
            Some(json!({ "n": 2 })),
            "{table}"
        );
    }
}
per_tier!(a_key_too_long_for_its_column_finds_no_row, sized_keys());

async fn service_role_adds_to_a_row_the_policies_keep_from_others(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_vault",
        &format!("(owner_id, points) VALUES ('{A}', 1)"),
    )
    .await;
    let answer = call(
        &pool,
        Caller::Service,
        "inc_vault",
        &id,
        json!({ "points": 1 }),
        true,
    )
    .await
    .expect("the service role adds");
    assert_eq!(answer, Some(json!({ "points": 2 })));
}
per_tier!(service_role_adds_to_a_row_the_policies_keep_from_others);

/// Held for the whole of a fifty-at-once burst, so one runs at a time.
///
/// Four tests make a burst, and the test harness runs them side by side against one server: four
/// pools of fifty, beside every other test's own pool, asked a server allowing 100 connections for
/// more than 200. Those past the limit were refused, the pool retried them until its acquire
/// timeout, and a call failed with `begin: PoolTimedOut` before it ever reached the function.
static BURST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Fifty callers add one to the same column of the same row at once, each in a transaction of its
/// own. Every add must land, so the column ends at fifty.
async fn fifty_at_once(pool: &PgPool, table: &str, id: &str, column: &str) {
    let _one_burst_at_a_time = BURST.lock().await;
    let wide = PgPoolOptions::new()
        .max_connections(50)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .expect("a pool wide enough for fifty at once");
    let results = futures_util::future::join_all(
        (0..50).map(|_| call(&wide, Caller::A, table, id, json!({ column: 1 }), false)),
    )
    .await;
    for result in results {
        result.expect("every add succeeds");
    }
    wide.close().await;
    assert_eq!(stored(pool, table, id, column).await, "50");
}

async fn fifty_concurrent_calls_give_fifty(pool: PgPool) {
    let id = tally_of(&pool, A, "0").await;
    fifty_at_once(&pool, "inc_tally", &id, "points").await;
}
per_tier!(fifty_concurrent_calls_give_fifty);

/// A model with a field rule is written through a trigger under tier 2, where the row is not locked
/// by the statement itself, so this is the case that loses adds without a lock of its own.
async fn fifty_concurrent_calls_give_fifty_on_a_model_with_a_field_rule(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_sheet",
        &format!("(owner_id, open_points) VALUES ('{A}', 0)"),
    )
    .await;
    fifty_at_once(&pool, "inc_sheet", &id, "open_points").await;
}
per_tier!(fifty_concurrent_calls_give_fifty_on_a_model_with_a_field_rule);

// ---------------------------------------------------------------------------------------------
// What it refuses
// ---------------------------------------------------------------------------------------------

async fn a_row_the_caller_cannot_see_is_no_such_record(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_vault",
        &format!("(owner_id, points) VALUES ('{A}', 1)"),
    )
    .await;
    let hidden = call(
        &pool,
        Caller::B,
        "inc_vault",
        &id,
        json!({ "points": 1 }),
        false,
    )
    .await;
    refusal(
        hidden,
        "02000",
        &format!("no such record {id} in inc_vault"),
    );
    let missing = "00000000-0000-0000-0000-000000000000";
    let none = call(
        &pool,
        Caller::A,
        "inc_vault",
        missing,
        json!({ "points": 1 }),
        false,
    )
    .await;
    refusal(none, "02000", "no such record ");
    assert_eq!(stored(&pool, "inc_vault", &id, "points").await, "1");
}
per_tier!(a_row_the_caller_cannot_see_is_no_such_record);

async fn a_visible_row_the_caller_may_not_change_is_not_permitted(pool: PgPool) {
    let id = tally_of(&pool, A, "1").await;
    let result = call(
        &pool,
        Caller::B,
        "inc_tally",
        &id,
        json!({ "points": 1 }),
        false,
    )
    .await;
    refusal(
        result,
        "42501",
        &format!("not permitted to change {id} in inc_tally"),
    );
    assert_eq!(stored(&pool, "inc_tally", &id, "points").await, "1");
}
per_tier!(a_visible_row_the_caller_may_not_change_is_not_permitted);

async fn a_field_write_rule_refuses(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_sheet",
        &format!("(owner_id, open_points, locked_points) VALUES ('{A}', 1, 1)"),
    )
    .await;
    let refused = call(
        &pool,
        Caller::A,
        "inc_sheet",
        &id,
        json!({ "locked_points": 1 }),
        false,
    )
    .await;
    assert_eq!(refused.expect_err("refused").code, "42501");
    assert_eq!(stored(&pool, "inc_sheet", &id, "locked_points").await, "1");
    let allowed = call(
        &pool,
        Caller::Admin,
        "inc_sheet",
        &id,
        json!({ "locked_points": 1 }),
        true,
    )
    .await
    .expect("an admin may write it");
    assert_eq!(allowed, Some(json!({ "locked_points": 2 })));
}
per_tier!(a_field_write_rule_refuses);

async fn a_column_the_caller_cannot_read_raises_and_changes_nothing(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_sheet",
        &format!("(owner_id, open_points, secret_points) VALUES ('{A}', 1, 1)"),
    )
    .await;
    let deltas = json!({ "open_points": 1, "secret_points": 1 });
    let refused = call(&pool, Caller::B, "inc_sheet", &id, deltas.clone(), false).await;
    refusal(
        refused,
        "42501",
        "not permitted to read secret_points of inc_sheet",
    );
    assert_eq!(stored(&pool, "inc_sheet", &id, "secret_points").await, "1");
    assert_eq!(
        stored(&pool, "inc_sheet", &id, "open_points").await,
        "1",
        "the column the caller could read was not written either"
    );
    let owner = call(&pool, Caller::A, "inc_sheet", &id, deltas, true)
        .await
        .expect("the owner reads it, so adds to it");
    assert_eq!(owner, Some(json!({ "open_points": 2, "secret_points": 2 })));
}
per_tier!(a_column_the_caller_cannot_read_raises_and_changes_nothing);

async fn overflow_errors_and_writes_nothing(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_tally",
        &format!("(owner_id, points, total, tiny) VALUES ('{A}', 2147483647, 5, 32767)"),
    )
    .await;
    for deltas in [
        json!({ "points": 1 }),
        json!({ "tiny": 1 }),
        json!({ "total": 1, "points": 1 }),
        json!({ "total": 92233720368547758070_f64 }),
    ] {
        let result = call(&pool, Caller::A, "inc_tally", &id, deltas, false).await;
        assert_eq!(result.expect_err("overflows").code, "22003");
    }
    assert_eq!(
        stored(&pool, "inc_tally", &id, "points").await,
        "2147483647"
    );
    assert_eq!(stored(&pool, "inc_tally", &id, "tiny").await, "32767");
    assert_eq!(
        stored(&pool, "inc_tally", &id, "total").await,
        "5",
        "a column that fit was not written when another overflowed"
    );
}
per_tier!(overflow_errors_and_writes_nothing);

/// A delta with more decimal places than the column keeps would be rounded away and the call would
/// answer success having changed nothing, so it is refused and nothing is written.
async fn a_delta_finer_than_the_column_is_refused(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_tally",
        &format!("(owner_id, amount) VALUES ('{A}', 1.00)"),
    )
    .await;
    let refused = call(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "amount": 0.004 }),
        false,
    )
    .await;
    refusal(
        refused,
        "22023",
        "increment needs a number for amount, with at most 2 decimal places because the column keeps 2",
    );
    assert_eq!(stored(&pool, "inc_tally", &id, "amount").await, "1.00");
    let kept = call(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "amount": 0.25 }),
        true,
    )
    .await;
    assert_eq!(
        kept.expect("two places fit"),
        Some(json!({ "amount": 1.25 }))
    );
    let overflow = json!({ "amount": 99999999.99 });
    let result = call(&pool, Caller::A, "inc_tally", &id, overflow, false).await;
    assert_eq!(result.expect_err("beyond the precision").code, "22003");
    assert_eq!(stored(&pool, "inc_tally", &id, "amount").await, "1.25");
}
per_tier!(a_delta_finer_than_the_column_is_refused);

/// The sum is what has to fit the column, not the delta: adding 40000 to -30000 gives 10000.
async fn a_delta_beyond_the_column_type_is_fine_when_the_sum_fits(pool: PgPool) {
    let id = seed(
        &pool,
        "inc_tally",
        &format!("(owner_id, tiny) VALUES ('{A}', -30000)"),
    )
    .await;
    let sum = call(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "tiny": 40000 }),
        true,
    )
    .await;
    assert_eq!(sum.expect("the sum fits"), Some(json!({ "tiny": 10000 })));
    let over = call(
        &pool,
        Caller::A,
        "inc_tally",
        &id,
        json!({ "tiny": 40000 }),
        false,
    )
    .await;
    assert_eq!(over.expect_err("the sum does not fit").code, "22003");
    assert_eq!(stored(&pool, "inc_tally", &id, "tiny").await, "10000");
}
per_tier!(a_delta_beyond_the_column_type_is_fine_when_the_sum_fits);

/// Rows are readable while \`stock\` is above zero. \`ruled\` adds a field rule, which tier 2 writes
/// through a trigger.
fn stock_model(table: &str, ruled: bool) -> Value {
    let mut access = json!({
        "read": { "type": "compare", "op": "gt",
                  "left": { "kind": "column", "name": "stock" },
                  "right": { "kind": "literal", "value": 0 } },
        "update": { "type": "public" }
    });
    if ruled {
        access["fields"] = json!({ "locked": { "write": admin() } });
    }
    model(
        "Stock",
        table,
        json!({ "id": uuid_key(), "stock": field("integer", "INTEGER"),
                "locked": field("integer", "INTEGER") }),
        access,
    )
}

fn stock_schema() -> SchemaAst {
    // The field rule is on one model only, so the other is the plain view of tier 2.
    schema(vec![
        stock_model("inc_stock", false),
        stock_model("inc_stock_ruled", true),
    ])
}

/// An add that leaves the row where the caller can no longer read it is refused the same way in
/// both tiers: tier 1 by the policy on the new row, tier 2 by the trigger's read-back finding
/// nothing. Neither writes anything.
async fn an_add_that_hides_the_row_from_the_caller_is_not_permitted(pool: PgPool) {
    for table in ["inc_stock", "inc_stock_ruled"] {
        let id = seed(&pool, table, "(stock) VALUES (3)").await;
        let hidden = call(
            &pool,
            Caller::Anon,
            table,
            &id,
            json!({ "stock": -3 }),
            false,
        )
        .await;
        let refused = hidden.expect_err("the add would hide the row");
        assert_eq!(refused.code, "42501", "{table}: {refused:?}");
        assert_eq!(
            stored(&pool, table, &id, "stock").await,
            "3",
            "{table} is untouched"
        );
        let kept = call(
            &pool,
            Caller::Anon,
            table,
            &id,
            json!({ "stock": -2 }),
            true,
        )
        .await;
        assert_eq!(
            kept.expect("the row stays readable"),
            Some(json!({ "stock": 1 }))
        );
        let empty = seed(&pool, table, "(stock) VALUES (0)").await;
        let none = call(
            &pool,
            Caller::Anon,
            table,
            &empty,
            json!({ "stock": 1 }),
            false,
        )
        .await;
        refusal(none, "02000", "no such record ");
    }
}
per_tier!(
    an_add_that_hides_the_row_from_the_caller_is_not_permitted,
    stock_schema()
);

async fn input_that_is_not_a_number_to_add_is_refused(pool: PgPool) {
    let id = tally_of(&pool, A, "1").await;
    let go = |table: &'static str, deltas: Value| {
        let (pool, id) = (pool.clone(), id.clone());
        async move { call(&pool, Caller::A, table, &id, deltas, false).await }
    };
    refusal(
        go("no_such_table", json!({ "points": 1 })).await,
        "22023",
        "no model for table no_such_table",
    );
    for not_an_object in [json!([1]), json!(5), json!("x"), json!(null)] {
        refusal(
            go("inc_tally", not_an_object).await,
            "22023",
            "increment takes a JSON object of column to number",
        );
    }
    refusal(
        go("inc_tally", json!({})).await,
        "22023",
        "increment takes a JSON object of column to number",
    );
    for not_a_number in [json!("5"), json!(null), json!(true), json!([1]), json!({})] {
        refusal(
            go("inc_tally", json!({ "points": not_a_number })).await,
            "22023",
            "increment needs a number for points",
        );
    }
    refusal(
        go("inc_tally", json!({ "points": 1.5 })).await,
        "22023",
        "increment needs a number for points",
    );
    for column in ["title", "id", "owner_id", "no_such_column"] {
        refusal(
            go("inc_tally", json!({ column: 1 })).await,
            "22023",
            &format!("{column} is not a number column of inc_tally"),
        );
    }
    assert_eq!(stored(&pool, "inc_tally", &id, "points").await, "1");
}
per_tier!(input_that_is_not_a_number_to_add_is_refused);

#[tokio::test]
async fn a_model_with_drafts_is_refused() {
    common::with_integration_pool(|pool| async move {
        let mut doc: Value =
            serde_json::from_str(include_str!("fixtures/versioned_blog.json")).expect("fixture");
        doc["models"][0]["fields"]["views"] = field("integer", "INTEGER");
        doc["models"][1]["fields"]["hits"] = field("integer", "INTEGER");
        doc["models"][1]["annotations"]["platform"]["access"]["update"] =
            json!({ "type": "authenticated" });
        let ast = parser::parse(&doc.to_string()).expect("the blog parses");
        common::push(&pool, &ast).await.expect("the blog pushes");

        let post = seed(&pool, "posts", "(title) VALUES ('Hello')").await;
        let refused = call(
            &pool,
            Caller::Service,
            "posts",
            &post,
            json!({ "views": 1 }),
            false,
        )
        .await;
        refusal(
            refused,
            "22023",
            "model Post has drafts, so its numbers change through a draft",
        );

        let entry = seed(&pool, "ledger", "(note) VALUES ('first')").await;
        let kept = call(
            &pool,
            Caller::A,
            "ledger",
            &entry,
            json!({ "hits": 1 }),
            true,
        )
        .await
        .expect("a model that keeps history without drafts is written directly");
        assert_eq!(kept, Some(json!({ "hits": 1 })));
    })
    .await;
}

/// The versioned blog as a push of its own: \`Post\` keeps drafts or not, and counts \`views\`;
/// \`Ledger\` counts \`hits\` and, when \`with_hits\` is false, has no such column.
fn blog(drafts: bool, with_hits: bool) -> SchemaAst {
    let mut doc: Value =
        serde_json::from_str(include_str!("fixtures/versioned_blog.json")).expect("fixture");
    doc["models"][0]["options"]["versions"]["drafts"] = json!(drafts);
    doc["models"][0]["fields"]["views"] = field("integer", "INTEGER");
    if with_hits {
        doc["models"][1]["fields"]["hits"] = field("integer", "INTEGER");
    }
    doc["models"][1]["annotations"]["platform"]["access"]["update"] =
        json!({ "type": "authenticated" });
    doc["models"][0]["annotations"]["platform"]["access"]["update"] =
        json!({ "type": "authenticated" });
    parser::parse(&doc.to_string()).expect("the blog parses")
}

/// A rollback leaves the registry describing the schema it returned to, not the push it undid.
#[tokio::test]
async fn a_rollback_puts_the_registry_back_with_the_drafts_it_had() {
    common::with_integration_pool(|pool| async move {
        common::push(&pool, &blog(true, true))
            .await
            .expect("drafts on");
        let post = seed(&pool, "posts", "(title) VALUES ('Hello')").await;
        common::push_with(
            &pool,
            &blog(false, true),
            push::ApplyOptions {
                consent: supatype_engine::differ::consent::Consent::All,
                ..Default::default()
            },
        )
        .await
        .expect("drafts off");
        // A provisioned database gives `service_role` the model tables; a test database does not.
        common::exec(
            &pool,
            "GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role",
        )
        .await
        .expect("give service_role its default privileges");
        let added = call(
            &pool,
            Caller::Service,
            "posts",
            &post,
            json!({ "views": 1 }),
            true,
        )
        .await;
        assert_eq!(
            added.expect("without drafts it adds"),
            Some(json!({ "views": 1 }))
        );

        migration_history::apply_rollback(&pool, "public")
            .await
            .expect("the push rolls back");
        let refused = call(
            &pool,
            Caller::Service,
            "posts",
            &post,
            json!({ "views": 1 }),
            false,
        )
        .await;
        refusal(
            refused,
            "22023",
            "model Post has drafts, so its numbers change through a draft",
        );
    })
    .await;
}

/// A column the rolled-back push added is no longer one an add can name.
#[tokio::test]
async fn a_rollback_takes_a_column_the_push_added_out_of_the_registry() {
    common::with_integration_pool(|pool| async move {
        common::push(&pool, &blog(true, false))
            .await
            .expect("without hits");
        common::push(&pool, &blog(true, true))
            .await
            .expect("with hits");
        let entry = seed(&pool, "ledger", "(note) VALUES ('first')").await;
        let hits = call(
            &pool,
            Caller::A,
            "ledger",
            &entry,
            json!({ "hits": 1 }),
            true,
        )
        .await;
        assert_eq!(hits.expect("hits counts"), Some(json!({ "hits": 1 })));

        migration_history::apply_rollback(&pool, "public")
            .await
            .expect("the push rolls back");
        let refused = call(
            &pool,
            Caller::A,
            "ledger",
            &entry,
            json!({ "hits": 1 }),
            false,
        )
        .await;
        refusal(refused, "22023", "hits is not a number column of ledger");
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// What every project has
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_project_with_no_versioned_model_still_has_the_function() {
    common::with_integration_pool(|pool| async move {
        push_as(&pool, Tier::Views, &fixture()).await;
        let present: (bool, bool, bool) = sqlx::query_as(
            "SELECT to_regprocedure('supatype.increment(text, text, jsonb, boolean)') IS NOT NULL,
                    to_regclass('_supatype.counted_models') IS NOT NULL,
                    to_regclass('_supatype.versioned_models') IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("read the catalog");
        assert_eq!(
            present,
            (true, true, false),
            "no versions layer, and still the function"
        );
        for role in ["anon", "authenticated", "service_role"] {
            let may: bool = sqlx::query_scalar(
                "SELECT has_function_privilege($1, \
                 'supatype.increment(text, text, jsonb, boolean)', 'EXECUTE')",
            )
            .bind(role)
            .fetch_one(&pool)
            .await
            .expect("read the privilege");
            assert!(may, "{role} may call it");
        }
        let security_definer: bool = sqlx::query_scalar(
            "SELECT prosecdef FROM pg_proc \
             WHERE oid = 'supatype.increment(text, text, jsonb, boolean)'::regprocedure",
        )
        .fetch_one(&pool)
        .await
        .expect("read the function");
        assert!(!security_definer, "it runs as the caller");
    })
    .await;
}

/// The tables in the registry `caller` can read, as that caller.
async fn registry_seen_by(pool: &PgPool, caller: Caller) -> Vec<String> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(&format!("SET LOCAL ROLE {}", caller.role()))
        .execute(&mut *tx)
        .await
        .expect("assume the API role");
    let seen = sqlx::query_scalar("SELECT table_name FROM _supatype.counted_models ORDER BY 1")
        .fetch_all(&mut *tx)
        .await
        .unwrap_or_else(|e| panic!("{caller:?} reads the registry: {e}"));
    tx.rollback().await.expect("rollback");
    seen
}

/// The functions that run as their owner and mention the registry, and the views over it (a view
/// reads as its owner too), whatever they are called or wherever they are.
async fn readers_with_the_owners_rights(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_proc WHERE prosecdef AND prosrc LIKE '%counted_models%')
              + (SELECT count(*) FROM pg_views WHERE definition LIKE '%counted_models%')",
    )
    .fetch_one(pool)
    .await
    .expect("read the catalog")
}

/// The check above finds a reader by what it reads, not by its name: a definer function called
/// anything, in any schema, is counted, as is a view.
#[tokio::test]
async fn a_reader_of_the_registry_is_found_whatever_it_is_called() {
    common::with_integration_pool(|pool| async move {
        push_as(&pool, Tier::Views, &fixture()).await;
        assert_eq!(readers_with_the_owners_rights(&pool).await, 0);
        common::exec(
            &pool,
            "CREATE FUNCTION public.tally_of_models() RETURNS bigint LANGUAGE sql SECURITY DEFINER
               AS $$ SELECT count(*) FROM _supatype.counted_models $$",
        )
        .await
        .expect("a definer function by another name");
        assert_eq!(readers_with_the_owners_rights(&pool).await, 1);
        common::exec(&pool, "DROP FUNCTION public.tally_of_models()")
            .await
            .expect("drop it");
        common::exec(
            &pool,
            "CREATE VIEW public.model_list AS SELECT * FROM _supatype.counted_models",
        )
        .await
        .expect("a view over the registry");
        assert_eq!(readers_with_the_owners_rights(&pool).await, 1);
    })
    .await;
}

/// The registry tells a caller about a table only when it holds a privilege there, and nothing
/// reads it with borrowed rights: anon holds nothing on the owner-only vault, so neither the
/// registry nor `increment` admits the vault is a model.
async fn the_registry_shows_a_caller_only_the_tables_it_reaches(pool: PgPool) {
    assert_eq!(
        registry_seen_by(&pool, Caller::Anon).await,
        ["inc_board", "inc_sheet", "inc_tally"]
    );
    assert_eq!(
        registry_seen_by(&pool, Caller::A).await,
        ["inc_board", "inc_sheet", "inc_tally", "inc_vault"]
    );
    let id = seed(
        &pool,
        "inc_vault",
        &format!("(owner_id, points) VALUES ('{A}', 1)"),
    )
    .await;
    let refused = call(
        &pool,
        Caller::Anon,
        "inc_vault",
        &id,
        json!({ "points": 1 }),
        false,
    )
    .await;
    refusal(refused, "22023", "no model for table inc_vault");
    assert_eq!(
        readers_with_the_owners_rights(&pool).await,
        0,
        "nothing reads the registry as its owner"
    );
}
per_tier!(the_registry_shows_a_caller_only_the_tables_it_reaches);

/// A registry row the function must not splice into a statement: a type that is not one the engine
/// writes. Only the registry's owner can write one, so this is a second line of defence, and the
/// function names the problem instead of running what the row says.
async fn a_registry_row_with_a_foreign_type_is_not_run(pool: PgPool) {
    let id = tally_of(&pool, A, "1").await;
    for tampered in [
        r#"counted_columns = '{"points": "integer) WHERE false; SELECT pg_sleep(0) --"}'::jsonb"#,
        r#"counted_columns = '{"points": "numeric(10,2); SELECT 1"}'::jsonb"#,
        "primary_key_type = 'uuid) OR true OR (id = '''",
    ] {
        common::exec(
            &pool,
            &format!(
                "UPDATE _supatype.counted_models SET {tampered} WHERE table_name = 'inc_tally'"
            ),
        )
        .await
        .expect("tamper with the registry as its owner");
        let result = call(
            &pool,
            Caller::A,
            "inc_tally",
            &id,
            json!({ "points": 1 }),
            false,
        )
        .await;
        let refused = result.expect_err("a row the function does not trust is refused");
        assert_eq!(refused.code, "XX000", "{tampered}: {refused:?}");
        assert_eq!(stored(&pool, "inc_tally", &id, "points").await, "1");
        common::push(&pool, &fixture())
            .await
            .expect("the next push puts the registry back");
    }
}
per_tier!(a_registry_row_with_a_foreign_type_is_not_run);

/// The registry's grants and its one policy are the engine's: a push puts them back as they should
/// be, whatever was granted or made by hand, in the table's own right.
async fn a_push_puts_the_registry_access_back(pool: PgPool) {
    common::exec(
        &pool,
        "GRANT TRUNCATE, DELETE ON _supatype.counted_models TO anon, authenticated, service_role",
    )
    .await
    .expect("grant by hand");
    let policy = "counted_models_reachable";
    common::exec(
        &pool,
        &format!(
            "DROP POLICY {policy} ON _supatype.counted_models;
             CREATE POLICY {policy} ON _supatype.counted_models AS RESTRICTIVE FOR ALL TO anon USING (true);
             CREATE POLICY by_hand ON _supatype.counted_models AS PERMISSIVE FOR SELECT TO anon USING (true)"
        ),
    )
    .await
    .expect("replace the policy by hand");
    let consent = push::ApplyOptions {
        overwrite_drift: true,
        ..Default::default()
    };
    common::push_with(&pool, &fixture(), consent)
        .await
        .expect("the push puts it back");
    let held: Vec<(String, bool)> = sqlx::query_as(
        "SELECT r.rolname, has_table_privilege(r.rolname, '_supatype.counted_models', 'TRUNCATE, DELETE, INSERT, UPDATE')
           FROM pg_roles r WHERE r.rolname IN ('anon', 'authenticated', 'service_role') ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("read the grants");
    assert!(
        held.iter().all(|(_, may)| !may),
        "only SELECT is granted: {held:?}"
    );
    let policies: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT polname::text, polcmd::text, polpermissive FROM pg_policy
          WHERE polrelid = '_supatype.counted_models'::regclass",
    )
    .fetch_all(&pool)
    .await
    .expect("read the policies");
    assert_eq!(policies, [(policy.to_string(), "r".to_string(), true)]);
    assert_eq!(
        registry_seen_by(&pool, Caller::Anon).await,
        ["inc_board", "inc_sheet", "inc_tally"],
        "the policy still hides the vault from anon"
    );
}
per_tier!(a_push_puts_the_registry_access_back);

#[tokio::test]
async fn a_second_push_changes_nothing() {
    common::with_integration_pool(|pool| async move {
        push_as(&pool, Tier::Views, &fixture()).await;
        let again = common::push(&pool, &fixture())
            .await
            .expect("the second push");
        assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");
    })
    .await;
}

#[tokio::test]
async fn the_registry_follows_the_schema_and_the_tier() {
    common::with_integration_pool(|pool| async move {
        let ast = fixture();
        push_as(&pool, Tier::Views, &ast).await;
        let written = |pool: &PgPool| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, String>(
                    "SELECT write_schema FROM _supatype.counted_models WHERE table_name = 'inc_tally'",
                )
                .fetch_one(&pool)
                .await
                .expect("the registry row")
            }
        };
        assert_eq!(written(&pool).await, "api", "no extension: through the view");

        // The same schema on a database that now has the extension is a different tier.
        assert!(common::mask_extension_available(&pool).await);
        common::push(&pool, &ast).await.expect("the push on the new tier");
        assert_eq!(written(&pool).await, "public", "the extension: through the table");
        let id = tally_of(&pool, A, "1").await;
        call(&pool, Caller::A, "inc_tally", &id, json!({ "points": 1 }), false)
            .await
            .expect("it follows the tier");

        // A model the schema drops stops being countable.
        let smaller = schema(vec![tally(), board(), sheet()]);
        let forced = push::ApplyOptions { consent: supatype_engine::differ::consent::Consent::All, ..Default::default() };
        common::push_with(&pool, &smaller, forced).await.expect("the push without the vault");
        let left: Vec<String> =
            sqlx::query_scalar("SELECT table_name FROM _supatype.counted_models ORDER BY 1")
                .fetch_all(&pool)
                .await
                .expect("the registry");
        assert_eq!(left, ["inc_board", "inc_sheet", "inc_tally"]);
    })
    .await;
}

/// What the publishing functions read to know which models keep drafts.
async fn versions_registry(pool: &PgPool) -> Vec<(String, bool)> {
    sqlx::query_as("SELECT table_name, drafts FROM _supatype.versioned_models ORDER BY 1")
        .fetch_all(pool)
        .await
        .expect("read the versions registry")
}

/// A rollback restores the triggers and policies of the schema it returns to, and the versions
/// registry the publishing functions read has to say the same.
#[tokio::test]
async fn a_rollback_puts_the_versions_registry_back_too() {
    common::with_integration_pool(|pool| async move {
        common::push(&pool, &blog(true, true))
            .await
            .expect("drafts on");
        let before = versions_registry(&pool).await;
        assert_eq!(
            before,
            [("ledger".to_string(), false), ("posts".to_string(), true)]
        );
        let forced = push::ApplyOptions {
            consent: supatype_engine::differ::consent::Consent::All,
            ..Default::default()
        };
        common::push_with(&pool, &blog(false, true), forced)
            .await
            .expect("drafts off");
        assert_eq!(
            versions_registry(&pool).await[1],
            ("posts".to_string(), false)
        );

        migration_history::apply_rollback(&pool, "public")
            .await
            .expect("rolls back");
        assert_eq!(versions_registry(&pool).await, before);
    })
    .await;
}

/// Rolling back a project's first push leaves nothing to count and nothing versioned.
#[tokio::test]
async fn a_rollback_of_the_first_push_empties_both_registries() {
    common::with_integration_pool(|pool| async move {
        common::push(&pool, &blog(true, true))
            .await
            .expect("the first push");
        migration_history::apply_rollback(&pool, "public")
            .await
            .expect("the first push rolls back");
        let counted: i64 = sqlx::query_scalar("SELECT count(*) FROM _supatype.counted_models")
            .fetch_one(&pool)
            .await
            .expect("read the registry");
        assert_eq!(counted, 0);
        assert!(versions_registry(&pool).await.is_empty());
    })
    .await;
}
