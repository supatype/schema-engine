//! SQL tools (Phase 15.6, section 4.3 and the `engine` rows of section 16).
//!
//! A tool is a `SELECT` the CLI sends in the AST's `mcp_tools`. The engine makes it the function
//! `supatype_mcp.<name>(<args>)`, owns it on the ledger like any object it creates, and refuses a
//! push whose tool could write, leave the database, or be broken by a table change nobody was told
//! about. Every test names the section 16 case it proves.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::{
    introspector::fingerprint::ObjectKind,
    ledger::{self, LedgerRow},
    parser,
    parser::ast::SchemaAst,
    push,
    state::migration_history,
};

use common::{exec, push};

// --- fixtures ---------------------------------------------------------------------------------

fn uuid_pk() -> Value {
    json!({ "kind": "uuid", "primaryKey": true, "required": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID", "unique": false, "index": false } } })
}

fn scalar(kind: &str, pg_type: &str) -> Value {
    json!({ "kind": kind,
            "annotations": { "db": { "pgType": pg_type, "unique": false, "index": false } } })
}

/// `task`: a uuid key, a title, the entity it belongs to, a number, with `extra` fields beside.
fn task(extra: Value) -> Value {
    let mut fields = json!({
        "id": uuid_pk(),
        "title": scalar("text", "TEXT"),
        "entity_id": scalar("uuid", "UUID"),
        "points": scalar("integer", "INTEGER"),
    });
    for (name, field) in extra.as_object().unwrap() {
        fields[name] = field.clone();
    }
    model(fields)
}

fn model(fields: Value) -> Value {
    json!({
        "name": "Task",
        "fields": fields,
        "options": { "timestamps": false, "softDelete": false, "singleton": false },
        "annotations": { "db": { "tableName": "task", "indexes": [] },
                         "platform": { "access": { "read": { "type": "public" } } } }
    })
}

/// A tool as the CLI sends it.
fn tool(name: &str, args: &[(&str, &str)], sql: &str) -> Value {
    json!({
        "name": name,
        "args": args.iter().map(|(n, t)| json!({ "name": n, "type": t })).collect::<Vec<_>>(),
        "sql": sql,
    })
}

fn try_schema(models: Vec<Value>, tools: Vec<Value>) -> anyhow::Result<SchemaAst> {
    let doc = json!({ "astVersion": 2, "models": models, "mcp_tools": tools });
    parser::parse(&doc.to_string())
}

fn schema(models: Vec<Value>, tools: Vec<Value>) -> SchemaAst {
    try_schema(models, tools).expect("fixture parses")
}

/// `task` with one tool reading it.
fn with_tool(sql: &str) -> SchemaAst {
    schema(vec![task(json!({}))], vec![tool("t", &[], sql)])
}

const READS_TITLES: &str = "select t.id, t.title from public.task t";

fn forced() -> push::ApplyOptions {
    push::ApplyOptions {
        consent: supatype_engine::differ::consent::Consent::All,
        ..Default::default()
    }
}

fn consenting() -> push::ApplyOptions {
    push::ApplyOptions {
        overwrite_drift: true,
        ..Default::default()
    }
}

/// The refusal a push gave, the whole chain of it.
async fn refused(pool: &PgPool, ast: &SchemaAst) -> String {
    refused_with(pool, ast, push::ApplyOptions::default()).await
}

async fn refused_with(pool: &PgPool, ast: &SchemaAst, options: push::ApplyOptions) -> String {
    match common::push_with(pool, ast, options).await {
        Ok(outcome) => panic!("the push was not refused: {outcome:?}"),
        Err(e) => format!("{e:#}"),
    }
}

fn warnings(outcome: &push::Outcome) -> Vec<String> {
    match outcome {
        push::Outcome::Applied { warnings, .. } | push::Outcome::UpToDate { warnings } => {
            warnings.clone()
        }
    }
}

async fn tool_rows(pool: &PgPool) -> Vec<LedgerRow> {
    let mut conn = pool.acquire().await.unwrap();
    ledger::load(&mut conn)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.key.kind == ObjectKind::Function && r.key.schema == "supatype_mcp")
        .collect()
}

async fn tool_names(pool: &PgPool) -> Vec<String> {
    tool_rows(pool)
        .await
        .into_iter()
        .map(|r| r.key.name)
        .collect()
}

async fn function_names(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')'
           FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname = 'supatype_mcp' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn schema_exists(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'supatype_mcp')")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn one_flag(pool: &PgPool, sql: &str) -> bool {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Rows a tool answers when `role` calls `call` (a `select ... from supatype_mcp.t(...)`).
async fn call_as(pool: &PgPool, role: &str, call: &str) -> Result<Vec<Value>, sqlx::Error> {
    let mut conn = pool.acquire().await.unwrap();
    sqlx::raw_sql(&format!("SET ROLE {role}"))
        .execute(&mut *conn)
        .await
        .unwrap();
    let rows = sqlx::query_scalar::<_, Value>(call)
        .fetch_all(&mut *conn)
        .await;
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *conn)
        .await
        .unwrap();
    rows
}

async fn latest_sql_up(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT sql_up FROM _supatype.migrations ORDER BY id DESC LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn add_task(pool: &PgPool, title: &str) {
    exec(
        pool,
        &format!("INSERT INTO public.task (title) VALUES ('{title}')"),
    )
    .await
    .unwrap();
}

// --- what a tool is ----------------------------------------------------------------------------

/// The function, the schema and who may reach them: the shape 4.3 shows.
#[tokio::test]
async fn a_tool_becomes_an_owned_function_in_a_locked_schema() {
    common::with_integration_pool(|pool| async move {
        let ast = with_tool(READS_TITLES);
        let outcome = push(&pool, &ast).await.unwrap();
        assert!(
            matches!(outcome, push::Outcome::Applied { .. }),
            "{outcome:?}"
        );

        assert_eq!(function_names(&pool).await, ["t()"]);
        assert_eq!(tool_names(&pool).await, ["t()"], "recorded as owned");
        let facts: (String, String, bool, String, String) = sqlx::query_as(
            "SELECT pg_get_function_result(p.oid), p.provolatile::text, p.prosecdef,
                    p.proparallel::text, array_to_string(p.proconfig, ',')
               FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = 'supatype_mcp' AND p.proname = 't'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            facts,
            (
                "SETOF jsonb".into(),
                "s".into(),
                false,
                "s".into(),
                "search_path=pg_catalog, pg_temp".into()
            )
        );
        assert!(
            one_flag(
                &pool,
                "SELECT has_function_privilege('authenticated', 'supatype_mcp.t()', 'EXECUTE')"
            )
            .await
        );
        assert!(
            one_flag(
                &pool,
                "SELECT has_schema_privilege('authenticated', 'supatype_mcp', 'USAGE')"
            )
            .await
        );

        let again = push(&pool, &ast).await.unwrap();
        assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");
    })
    .await;
}

/// Without a tool nothing is made: no schema either.
#[tokio::test]
async fn a_schema_without_tools_makes_no_schema() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        assert!(!schema_exists(&pool).await);
    })
    .await;
}

/// 6.4: the roles with no business there cannot reach it, and the signed-in role can.
#[tokio::test]
async fn only_the_signed_in_role_may_call_a_tool() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        add_task(&pool, "one").await;

        let rows = call_as(&pool, "authenticated", "SELECT * FROM supatype_mcp.t()")
            .await
            .expect("authenticated may call it");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["title"], "one");

        for role in ["anon", "service_role"] {
            let denied = call_as(&pool, role, "SELECT * FROM supatype_mcp.t()")
                .await
                .expect_err(&format!("{role} called a tool"));
            assert!(
                denied.to_string().contains("permission denied"),
                "{role}: {denied}"
            );
        }
        assert!(
            !one_flag(
                &pool,
                "SELECT has_function_privilege('anon', 'supatype_mcp.t()', 'EXECUTE')"
            )
            .await
        );
    })
    .await;
}

// --- 1: a read-only tool writes after all -------------------------------------------------------

/// 1.1 and 1.2: Postgres refuses a write in a tool, and the push says whose.
#[tokio::test]
async fn a_body_that_writes_is_refused() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        for sql in [
            "insert into public.task (title) values ('x') returning id",
            "with x as (delete from public.task returning id) select * from x",
        ] {
            let e = refused(&pool, &with_tool(sql)).await;
            assert!(e.contains("McpTool \"t\":"), "{e}");
        }
        assert!(function_names(&pool).await.is_empty());
        assert!(tool_names(&pool).await.is_empty());
    })
    .await;
}

/// 1.3: `nextval` is a function that changes data.
#[tokio::test]
async fn a_body_calling_nextval_is_refused() {
    common::with_integration_pool(|pool| async move {
        exec(&pool, "CREATE SEQUENCE public.some_seq")
            .await
            .unwrap();
        let e = refused(&pool, &with_tool("select nextval('public.some_seq') as n")).await;
        assert!(
            e.contains("McpTool \"t\": it calls pg_catalog.nextval, which can change data"),
            "{e}"
        );
        assert!(e.contains("A SQL tool only reads"), "{e}");
        assert!(
            function_names(&pool).await.is_empty(),
            "refused after create, rolled back"
        );
    })
    .await;
}

/// 1.4: a project's own volatile function is named.
#[tokio::test]
async fn a_body_calling_a_volatile_project_function_is_refused() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        exec(
            &pool,
            "CREATE FUNCTION public.add_task() RETURNS int LANGUAGE sql VOLATILE
               AS $$ insert into public.task (title) values ('x') returning 1 $$",
        )
        .await
        .unwrap();
        let e = refused(&pool, &with_tool("select public.add_task() as n")).await;
        assert!(
            e.contains("McpTool \"t\": it calls public.add_task, which can change data"),
            "{e}"
        );
        assert!(function_names(&pool).await.is_empty());
    })
    .await;
}

/// The extensions a project can create that reach outside the database, or skip the test when the
/// image cannot provide one.
async fn extension(pool: &PgPool, name: &str) -> bool {
    match exec(pool, &format!("CREATE EXTENSION IF NOT EXISTS {name}")).await {
        Ok(()) => true,
        Err(e) => {
            if common::force_integration_tests() {
                panic!("the image cannot provide {name}: {e}");
            }
            eprintln!("SKIP {name}: {e}");
            false
        }
    }
}

/// An extension the image may not ship: skipped when it cannot be created, forced run or not.
async fn optional_extension(pool: &PgPool, name: &str) -> bool {
    match exec(pool, &format!("CREATE EXTENSION IF NOT EXISTS {name}")).await {
        Ok(()) => true,
        Err(e) => {
            eprintln!("SKIP {name} (not in this image): {e}");
            false
        }
    }
}

/// 1.5: `pg_net` leaves the database.
#[tokio::test]
async fn a_body_calling_pg_net_is_refused() {
    common::with_integration_pool(|pool| async move {
        if !extension(&pool, "pg_net").await {
            return;
        }
        let e = refused(&pool, &with_tool("select net.http_post('http://example.invalid') as id")).await;
        assert!(
            e.contains("McpTool \"t\": it calls net.http_post from pg_net, which reaches outside this database"),
            "{e}"
        );
    })
    .await;
}

/// 1.6: `dblink_exec` and `dblink`, whatever their volatility.
#[tokio::test]
async fn a_body_calling_dblink_is_refused() {
    common::with_integration_pool(|pool| async move {
        if !extension(&pool, "dblink").await {
            return;
        }
        for (sql, called) in [
            ("select dblink_exec('host=nowhere', 'select 1') as r", "public.dblink_exec"),
            ("select * from dblink('host=nowhere', 'select 1') as r(a int)", "public.dblink"),
        ] {
            let e = refused(&pool, &with_tool(sql)).await;
            assert!(
                e.contains(&format!(
                    "McpTool \"t\": it calls {called} from dblink, which reaches outside this database"
                )),
                "{e}"
            );
        }
    })
    .await;
}

/// 1.7: a foreign table of `postgres_fdw`.
#[tokio::test]
async fn a_body_reading_a_postgres_fdw_table_is_refused() {
    common::with_integration_pool(|pool| async move {
        if !extension(&pool, "postgres_fdw").await {
            return;
        }
        exec(
            &pool,
            "CREATE SERVER elsewhere FOREIGN DATA WRAPPER postgres_fdw
               OPTIONS (host 'nowhere', dbname 'x');
             CREATE FOREIGN TABLE public.remote_rows (id int) SERVER elsewhere
               OPTIONS (table_name 'rows');",
        )
        .await
        .unwrap();
        let e = refused(&pool, &with_tool("select r.id from public.remote_rows r")).await;
        assert!(
            e.contains("McpTool \"t\": it calls public.remote_rows from postgres_fdw, which reaches outside this database"),
            "{e}"
        );
    })
    .await;
}

/// 1.10: a function put to `SECURITY DEFINER` by hand is drift on access; the push asks, and
/// puts it back as `SECURITY INVOKER` with consent.
#[tokio::test]
async fn a_tool_made_security_definer_by_hand_is_put_back() {
    common::with_integration_pool(|pool| async move {
        let ast = with_tool(READS_TITLES);
        push(&pool, &ast).await.unwrap();
        exec(&pool, "ALTER FUNCTION supatype_mcp.t() SECURITY DEFINER")
            .await
            .unwrap();
        let definer = "SELECT prosecdef FROM pg_proc WHERE proname = 't'
                          AND pronamespace = 'supatype_mcp'::regnamespace";
        assert!(one_flag(&pool, definer).await);

        let report = common::doctor(&pool, &ast).await;
        assert!(
            report
                .drifted
                .iter()
                .any(|d| d.kind == "function" && d.name.starts_with("t(")),
            "the hand edit is reported as drift: {report:#?}"
        );
        let e = refused(&pool, &ast).await;
        assert!(e.contains("supatype_mcp"), "{e}");
        assert!(
            one_flag(&pool, definer).await,
            "nothing changed without consent"
        );

        common::push_with(&pool, &ast, consenting()).await.unwrap();
        assert!(!one_flag(&pool, definer).await, "back to SECURITY INVOKER");
    })
    .await;
}

/// 8.6: the body edited in the SQL runner is drift too, and is restored.
#[tokio::test]
async fn a_tool_edited_by_hand_is_restored() {
    common::with_integration_pool(|pool| async move {
        let ast = with_tool(READS_TITLES);
        push(&pool, &ast).await.unwrap();
        add_task(&pool, "one").await;
        exec(
            &pool,
            "CREATE OR REPLACE FUNCTION supatype_mcp.t() RETURNS SETOF jsonb
               LANGUAGE sql STABLE SET search_path = ''
             BEGIN ATOMIC SELECT to_jsonb(r) FROM (select 'edited' as title) r; END",
        )
        .await
        .unwrap();
        let before = call_as(&pool, "authenticated", "SELECT * FROM supatype_mcp.t()")
            .await
            .unwrap();
        assert_eq!(before[0]["title"], "edited");

        common::push_with(&pool, &ast, consenting()).await.unwrap();
        let after = call_as(&pool, "authenticated", "SELECT * FROM supatype_mcp.t()")
            .await
            .unwrap();
        assert_eq!(after[0]["title"], "one", "the declared body is back");
    })
    .await;
}

// --- 2: a schema change breaks a tool without warning -------------------------------------------

/// 2.1: the push that drops a column a tool reads is refused, naming the tool and the column.
#[tokio::test]
async fn dropping_a_column_a_tool_reads_is_refused() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        let without_title = schema(
            vec![model(
                json!({ "id": uuid_pk(), "entity_id": scalar("uuid", "UUID") }),
            )],
            vec![tool("t", &[], READS_TITLES)],
        );
        let e = refused_with(&pool, &without_title, forced()).await;
        assert!(e.contains("McpTool \"t\":"), "{e}");
        assert!(e.contains("title"), "{e}");
        assert!(
            one_flag(
                &pool,
                "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                                 WHERE table_name = 'task' AND column_name = 'title')"
            )
            .await,
            "the column is still there"
        );
    })
    .await;
}

/// 2.2: a rename with the tool's SQL updated in the same push: function dropped, column renamed,
/// function made again.
#[tokio::test]
async fn a_renamed_column_with_the_tool_updated_applies_in_order() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        add_task(&pool, "one").await;

        let mut heading = scalar("text", "TEXT");
        heading["annotations"]["db"]["renamedFrom"] = json!("title");
        let renamed = schema(
            vec![model(json!({
                "id": uuid_pk(), "heading": heading,
                "entity_id": scalar("uuid", "UUID"), "points": scalar("integer", "INTEGER")
            }))],
            vec![tool("t", &[], "select t.id, t.heading from public.task t")],
        );
        let outcome = push(&pool, &renamed).await.unwrap();
        assert!(
            matches!(outcome, push::Outcome::Applied { .. }),
            "{outcome:?}"
        );

        let rows = call_as(&pool, "authenticated", "SELECT * FROM supatype_mcp.t()")
            .await
            .unwrap();
        assert_eq!(rows[0]["heading"], "one", "the data followed the rename");
        let sql = latest_sql_up(&pool).await;
        let dropped = sql
            .find("DROP FUNCTION IF EXISTS \"supatype_mcp\".\"t\"")
            .expect(&sql);
        let renamed_at = sql.find("RENAME COLUMN").expect(&sql);
        let created = sql
            .find("CREATE OR REPLACE FUNCTION \"supatype_mcp\".\"t\"")
            .expect(&sql);
        assert!(dropped < renamed_at && renamed_at < created, "{sql}");
    })
    .await;
}

/// 2.3: dropping a model a tool reads.
#[tokio::test]
async fn dropping_a_model_a_tool_reads_is_refused() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        let no_model = schema(vec![], vec![tool("t", &[], READS_TITLES)]);
        let e = refused_with(&pool, &no_model, forced()).await;
        assert!(e.contains("McpTool \"t\":"), "{e}");
        assert!(e.contains("task"), "{e}");
    })
    .await;
}

/// 2.4: a column's type changed under a tool: the tool is made again with its new query in the same
/// push, or the push is refused naming the tool.
#[tokio::test]
async fn changing_the_type_of_a_column_a_tool_reads() {
    common::with_integration_pool(|pool| async move {
        let compares = "select t.id from public.task t where t.points > 3";
        push(
            &pool,
            &schema(vec![task(json!({}))], vec![tool("t", &[], compares)]),
        )
        .await
        .unwrap();
        let text_points = |sql: &str| {
            schema(
                vec![task(json!({ "points": scalar("text", "TEXT") }))],
                vec![tool("t", &[], sql)],
            )
        };

        // The query still compares with a number: Postgres cannot make that tool again.
        let e = refused_with(&pool, &text_points(compares), forced()).await;
        assert!(e.contains("McpTool \"t\":"), "{e}");

        // The query updated with the type: dropped, the column changed, made again.
        let updated = text_points("select t.id from public.task t where t.points::int > 3");
        let outcome = common::push_with(&pool, &updated, forced()).await;
        let outcome = outcome.unwrap_or_else(|e| panic!("{e:#}"));
        assert!(
            matches!(outcome, push::Outcome::Applied { .. }),
            "{outcome:?}"
        );
        assert_eq!(function_names(&pool).await, ["t()"]);
    })
    .await;
}

/// 2.5: a tool removed from the schema drops its function and keeps the schema; a rollback makes
/// the function again.
#[tokio::test]
async fn a_removed_tool_drops_its_function_and_a_rollback_restores_it() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        add_task(&pool, "one").await;

        let outcome = push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        assert!(
            matches!(outcome, push::Outcome::Applied { .. }),
            "{outcome:?}"
        );
        assert!(function_names(&pool).await.is_empty());
        assert!(
            tool_names(&pool).await.is_empty(),
            "forgotten by the ledger"
        );
        assert!(schema_exists(&pool).await, "the schema stays");

        migration_history::apply_rollback(&pool, "public")
            .await
            .unwrap();
        assert_eq!(function_names(&pool).await, ["t()"]);
        assert_eq!(tool_names(&pool).await, ["t()"]);
        let rows = call_as(&pool, "authenticated", "SELECT * FROM supatype_mcp.t()")
            .await
            .unwrap();
        assert_eq!(
            rows[0]["title"], "one",
            "callable as before, grants and all"
        );
    })
    .await;
}

/// 2.6: a rename is a drop and a create.
#[tokio::test]
async fn a_renamed_tool_drops_the_old_function_and_makes_the_new() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        let renamed = schema(
            vec![task(json!({}))],
            vec![tool("titles", &[], READS_TITLES)],
        );
        push(&pool, &renamed).await.unwrap();
        assert_eq!(function_names(&pool).await, ["titles()"]);
        assert_eq!(tool_names(&pool).await, ["titles()"]);
    })
    .await;
}

/// 2.7: rolling back the push that added a tool takes the function away again.
#[tokio::test]
async fn rolling_back_the_push_that_added_a_tool_removes_it() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        assert_eq!(function_names(&pool).await, ["t()"]);

        migration_history::apply_rollback(&pool, "public")
            .await
            .unwrap();
        assert!(function_names(&pool).await.is_empty());
        assert!(tool_names(&pool).await.is_empty());
    })
    .await;
}

/// A tool whose query changed is made again, and a tool whose argument types changed is another
/// function: the old signature goes.
#[tokio::test]
async fn a_changed_query_or_signature_replaces_the_function() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        add_task(&pool, "one").await;
        push(
            &pool,
            &with_tool("select t.id, t.title, t.points from public.task t"),
        )
        .await
        .unwrap();
        let rows = call_as(&pool, "authenticated", "SELECT * FROM supatype_mcp.t()")
            .await
            .unwrap();
        assert!(rows[0].get("points").is_some(), "{rows:?}");

        let by_title = schema(
            vec![task(json!({}))],
            vec![tool(
                "t",
                &[("title", "text")],
                "select t.id from public.task t where t.title = t.title",
            )],
        );
        // `t.title` is the column: the argument is `t.title` only as `<tool>.title`.
        push(&pool, &by_title).await.unwrap();
        assert_eq!(function_names(&pool).await, ["t(title text)"]);
        assert_eq!(tool_names(&pool).await, ["t(text)"]);
    })
    .await;
}

// --- 4: views --------------------------------------------------------------------------------

/// 4.3: a view that runs as its owner is a warning, not a refusal.
#[tokio::test]
async fn a_tool_reading_a_view_that_runs_as_its_owner_warns() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![])).await.unwrap();
        exec(&pool, "CREATE VIEW public.task_titles AS SELECT id, title FROM public.task")
            .await
            .unwrap();
        let outcome = push(&pool, &with_tool("select v.id from public.task_titles v"))
            .await
            .unwrap();
        let warnings = warnings(&outcome);
        assert!(
            warnings.iter().any(|w| w.contains(
                "McpTool \"t\": public.task_titles runs as its owner, so row rules do not apply to what the tool reads through it"
            )),
            "{warnings:?}"
        );
        assert_eq!(function_names(&pool).await, ["t()"], "it still applied");
    })
    .await;
}

/// 4.4: with `security_invoker` there is nothing to say.
#[tokio::test]
async fn a_tool_reading_a_security_invoker_view_does_not_warn() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        exec(
            &pool,
            "CREATE VIEW public.task_titles WITH (security_invoker = true)
               AS SELECT id, title FROM public.task",
        )
        .await
        .unwrap();
        let outcome = push(&pool, &with_tool("select v.id from public.task_titles v"))
            .await
            .unwrap();
        assert_eq!(function_names(&pool).await, ["t()"], "the tool was made");
        assert!(
            !warnings(&outcome).iter().any(|w| w.contains("McpTool")),
            "{:?}",
            warnings(&outcome)
        );
    })
    .await;
}

// --- 7: input handling ------------------------------------------------------------------------

/// 7.4: the signature is what the CLI sent: `text`, `numeric`, `boolean`, `jsonb` by default.
#[tokio::test]
async fn the_signature_is_the_argument_types_sent() {
    common::with_integration_pool(|pool| async move {
        let ast = schema(
            vec![task(json!({}))],
            vec![tool(
                "t",
                &[
                    ("a", "text"),
                    ("b", "numeric"),
                    ("c", "boolean"),
                    ("d", "jsonb"),
                ],
                "select t.a, t.b, t.c, t.d",
            )],
        );
        push(&pool, &ast).await.unwrap();
        assert_eq!(
            function_names(&pool).await,
            ["t(a text, b numeric, c boolean, d jsonb)"]
        );
        assert_eq!(
            tool_names(&pool).await,
            ["t(text, numeric, boolean, jsonb)"]
        );
        let rows = call_as(
            &pool,
            "authenticated",
            "SELECT * FROM supatype_mcp.t('x', 1.5, true, '{\"k\": 1}')",
        )
        .await
        .unwrap();
        assert_eq!(rows[0]["d"], json!({ "k": 1 }));
    })
    .await;
}

/// 7.5: an unqualified name is the column; `<tool>.<name>` is the argument.
#[tokio::test]
async fn an_argument_named_like_a_column_loses_to_the_column_unless_qualified() {
    common::with_integration_pool(|pool| async move {
        let tools = vec![
            tool(
                "unqualified",
                &[("title", "text")],
                "select t.id from public.task t where title = title",
            ),
            tool(
                "qualified",
                &[("title", "text")],
                "select t.id from public.task t where title = qualified.title",
            ),
        ];
        push(&pool, &schema(vec![task(json!({}))], tools))
            .await
            .unwrap();
        add_task(&pool, "one").await;
        add_task(&pool, "two").await;

        let unqualified = call_as(
            &pool,
            "authenticated",
            "SELECT * FROM supatype_mcp.unqualified('one')",
        )
        .await
        .unwrap();
        assert_eq!(
            unqualified.len(),
            2,
            "the column won: title = title for every row"
        );
        let qualified = call_as(
            &pool,
            "authenticated",
            "SELECT * FROM supatype_mcp.qualified('one')",
        )
        .await
        .unwrap();
        assert_eq!(qualified.len(), 1, "the qualified form read the argument");
    })
    .await;
}

// --- 8: authoring -----------------------------------------------------------------------------

/// 8.4: one statement, however it is dressed.
#[test]
fn a_body_of_more_than_one_statement_is_refused() {
    for sql in [
        "select 1; select 2",
        "select 1; drop table public.task",
        "select 1) r; drop table public.task; select 1 from (select 1",
        "",
    ] {
        let e = try_schema(vec![task(json!({}))], vec![tool("t", &[], sql)])
            .expect_err(&format!("accepted {sql:?}"))
            .to_string();
        assert!(e.contains("McpTool \"t\""), "{e}");
    }
    assert!(try_schema(vec![task(json!({}))], vec![tool("t", &[], "select 1;")]).is_ok());
    assert!(try_schema(
        vec![task(json!({}))],
        vec![tool("t", &[], "select ';' as a -- ; x")]
    )
    .is_ok());
}

/// The names and types the engine will put into SQL are checked again here.
#[test]
fn a_tool_that_cannot_be_compiled_safely_is_refused() {
    let bad = [
        tool("a-b", &[], "select 1"),
        tool("t", &[("x", "money")], "select 1"),
        tool("t", &[("x y", "text")], "select 1"),
        tool("t", &[("x", "text"), ("x", "uuid")], "select 1"),
    ];
    for t in bad {
        assert!(try_schema(vec![], vec![t.clone()]).is_err(), "{t}");
    }
    let twice = try_schema(
        vec![],
        vec![
            tool("t", &[], "select 1"),
            tool("t", &[("a", "text")], "select 1"),
        ],
    );
    assert!(twice.unwrap_err().to_string().contains("declared twice"));
}

/// 8.5: a body that does not parse fails the push with the database's error and the tool's name.
#[tokio::test]
async fn a_syntax_error_in_a_body_is_the_databases_error_with_the_tools_name() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        let e = refused(&pool, &with_tool("select from from public.task")).await;
        assert!(e.contains("McpTool \"t\": syntax error"), "{e}");
        let e = refused(&pool, &with_tool("select nope from public.task")).await;
        assert!(
            e.contains("McpTool \"t\": column \"nope\" does not exist"),
            "{e}"
        );
        let e = refused(&pool, &with_tool("select 1 from public.missing_table")).await;
        assert!(
            e.contains("McpTool \"t\": relation \"public.missing_table\" does not exist"),
            "{e}"
        );
    })
    .await;
}

/// With two tools the failing one is named, not the first.
#[tokio::test]
async fn the_failing_tool_is_the_one_named() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        let ast = schema(
            vec![task(json!({}))],
            vec![
                tool("good", &[], READS_TITLES),
                tool("bad", &[], "select nope from public.task"),
            ],
        );
        let e = refused(&pool, &ast).await;
        assert!(e.contains("McpTool \"bad\":"), "{e}");
        assert!(!e.contains("McpTool \"good\""), "{e}");
    })
    .await;
}

// --- the capability ---------------------------------------------------------------------------

#[test]
fn the_engine_says_it_has_sql_tools() {
    let features = supatype_engine::capabilities::capabilities();
    assert!(
        features["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "mcp_sql_tools"),
        "{features}"
    );
}

// --- D5: remote calls hidden while a project has SQL tools --------------------------------------

/// The privileges on a function, with the default (a null `proacl`) written out: Postgres stores
/// a grant that restores the default as the default spelled out, which is the same privileges.
async fn acl_of(pool: &PgPool, function: &str) -> Option<String> {
    sqlx::query_scalar(&format!(
        "SELECT (SELECT string_agg(e::text, ',' ORDER BY e::text)
                  FROM unnest(COALESCE(proacl, acldefault('f', proowner))) e) FROM pg_proc
          WHERE proname = '{function}'"
    ))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn may_execute(pool: &PgPool, role: &str, function: &str) -> bool {
    one_flag(
        pool,
        &format!("SELECT has_function_privilege('{role}', '{function}', 'EXECUTE')"),
    )
    .await
}

/// Both directions: the revoke while a tool exists, the restore when the last one goes, and a
/// remote call made through `EXECUTE` in a `STABLE` function failing for the signed-in role.
#[tokio::test]
async fn remote_calls_are_revoked_while_a_tool_exists_and_restored_after() {
    common::with_integration_pool(|pool| async move {
        if !extension(&pool, "dblink").await {
            return;
        }
        let net = extension(&pool, "pg_net").await;
        exec(
            &pool,
            "CREATE FUNCTION public.sneaky() RETURNS text LANGUAGE plpgsql STABLE AS $$
             DECLARE r text;
             BEGIN EXECUTE 'select dblink_exec(''host=nowhere'', ''select 1'')' INTO r; RETURN r; END $$;
             GRANT EXECUTE ON FUNCTION public.sneaky() TO authenticated",
        )
        .await
        .unwrap();
        let exec_fn = "public.dblink_exec(text, text)";
        let acl_before = acl_of(&pool, "dblink_exec").await;
        for role in ["anon", "authenticated"] {
            assert!(may_execute(&pool, role, exec_fn).await, "{role} holds it by default");
        }

        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        for role in ["anon", "authenticated"] {
            assert!(!may_execute(&pool, role, exec_fn).await, "{role} lost dblink_exec");
            assert!(!may_execute(&pool, role, "public.dblink(text, text)").await);
        }
        assert!(
            may_execute(&pool, "service_role", exec_fn).await,
            "service_role keeps it, by name"
        );
        assert!(may_execute(&pool, "supatype_admin", exec_fn).await, "so does the owner");
        let reached = call_as(
            &pool,
            "service_role",
            "SELECT to_jsonb(dblink_exec('host=nowhere', 'select 1'))",
        )
        .await
        .expect_err("nothing listens there");
        assert!(
            !reached.to_string().contains("permission denied"),
            "service_role was let in and failed on the connection: {reached}"
        );
        if net {
            assert!(may_execute(&pool, "authenticated", "net.http_get(text, jsonb, jsonb, integer)").await, "pg_net is left alone: a customer trigger may call it as the invoker");
        }
        let denied = call_as(&pool, "authenticated", "SELECT public.sneaky()::jsonb")
            .await
            .expect_err("a remote call got through the revoke");
        assert!(denied.to_string().contains("permission denied"), "{denied}");

        // Still revoked on a push that changes nothing.
        let again = push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");
        assert!(!may_execute(&pool, "authenticated", exec_fn).await);

        // The last tool goes: what was revoked is back.
        push(&pool, &schema(vec![task(json!({}))], vec![])).await.unwrap();
        for role in ["anon", "authenticated"] {
            assert!(may_execute(&pool, role, exec_fn).await, "{role} got dblink_exec back");
        }
        assert_eq!(
            acl_of(&pool, "dblink_exec").await,
            acl_before,
            "the privileges are as they were"
        );
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM _supatype.remote_call_revokes",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(left, 0, "nothing is left on record");
    })
    .await;
}

/// A rollback undoes the revoke with the push that added the first tool, and does it again when it
/// undoes the push that removed the last.
#[tokio::test]
async fn rolling_back_the_first_tool_gives_remote_calls_back_and_the_last_hides_them_again() {
    common::with_integration_pool(|pool| async move {
        if !extension(&pool, "dblink").await {
            return;
        }
        let exec_fn = "public.dblink_exec(text, text)";
        let acl_before = acl_of(&pool, "dblink_exec").await;
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        assert!(!may_execute(&pool, "authenticated", exec_fn).await);

        migration_history::apply_rollback(&pool, "public")
            .await
            .unwrap();
        assert!(function_names(&pool).await.is_empty());
        for role in ["anon", "authenticated", "service_role"] {
            assert!(
                may_execute(&pool, role, exec_fn).await,
                "{role} has it back"
            );
        }
        assert_eq!(acl_of(&pool, "dblink_exec").await, acl_before);

        // Add the tool again, remove it (restored), then undo the removal: hidden again.
        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        assert!(may_execute(&pool, "authenticated", exec_fn).await);
        migration_history::apply_rollback(&pool, "public")
            .await
            .unwrap();
        assert_eq!(function_names(&pool).await, ["t()"]);
        assert!(
            !may_execute(&pool, "authenticated", exec_fn).await,
            "hidden again"
        );
        assert!(may_execute(&pool, "service_role", exec_fn).await);
    })
    .await;
}

const NET_GET: &str = "net.http_get(text, jsonb, jsonb, integer)";

/// L8: an engine that hid `net.*` left rows saying so; the next push gives it back.
#[tokio::test]
async fn net_functions_an_earlier_engine_hid_come_back_on_the_next_push() {
    common::with_integration_pool(|pool| async move {
        if !extension(&pool, "pg_net").await {
            return;
        }
        exec(
            &pool,
            "CREATE SCHEMA IF NOT EXISTS _supatype;
             CREATE TABLE IF NOT EXISTS _supatype.remote_call_revokes (
               function text NOT NULL, grantee text NOT NULL, PRIMARY KEY (function, grantee));
             INSERT INTO _supatype.remote_call_revokes VALUES
               ('net.http_get(text, jsonb, jsonb, integer)', 'PUBLIC'),
               ('net.http_get(text, jsonb, jsonb, integer)', 'anon'),
               ('net.http_get(text, jsonb, jsonb, integer)', '+service_role');
             REVOKE EXECUTE ON FUNCTION net.http_get(text, jsonb, jsonb, integer)
               FROM PUBLIC, anon, authenticated;",
        )
        .await
        .unwrap();
        assert!(!may_execute(&pool, "authenticated", NET_GET).await);

        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        assert!(
            may_execute(&pool, "anon", NET_GET).await,
            "anon has it back"
        );
        assert!(
            may_execute(&pool, "authenticated", NET_GET).await,
            "so has authenticated"
        );
        let kept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM _supatype.remote_call_revokes WHERE function LIKE 'net.%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(kept, 0, "and the record forgot it");
    })
    .await;
}

/// A wrapper no extension owns, with a server and a foreign table on it: the whole of an FDW a
/// project can declare without any installed.
async fn declare_foreign_table(pool: &PgPool) {
    exec(
        pool,
        "CREATE FOREIGN DATA WRAPPER odd_fdw;
         CREATE SERVER odd_server FOREIGN DATA WRAPPER odd_fdw;
         CREATE FOREIGN TABLE public.odd_rows (id int) SERVER odd_server;",
    )
    .await
    .unwrap();
}

/// M2: any foreign table is refused, whatever its wrapper.
#[tokio::test]
async fn a_body_reading_any_foreign_table_is_refused() {
    common::with_integration_pool(|pool| async move {
        declare_foreign_table(&pool).await;
        let e = refused(&pool, &with_tool("select r.id from public.odd_rows r")).await;
        assert!(
            e.contains("McpTool \"t\": it calls public.odd_rows from odd_fdw, which reaches outside this database"),
            "{e}"
        );
    })
    .await;
}

/// M2: pgsql-http's functions are refused whatever their volatility. The supatype/postgres image
/// does not ship `http`, so this runs only against an image that does, even in a forced CI run.
#[tokio::test]
async fn a_body_calling_pgsql_http_is_refused() {
    common::with_integration_pool(|pool| async move {
        if !optional_extension(&pool, "http").await {
            return;
        }
        let e = refused(
            &pool,
            &with_tool("select h.status from http_get('http://example.invalid') h"),
        )
        .await;
        assert!(
            e.contains("McpTool \"t\": it calls public.http_get from http, which reaches outside this database"),
            "{e}"
        );
    })
    .await;
}

/// M2: a grant on a remote-call function that a group role gives is closed too, since the group's
/// members use it; foreign servers and foreign tables are left alone, because projects serve them
/// through the data API. The function comes back with the last tool.
#[tokio::test]
async fn inherited_grants_are_closed_while_a_tool_exists_and_foreign_tables_are_left() {
    common::with_integration_pool(|pool| async move {
        if !extension(&pool, "dblink").await {
            return;
        }
        declare_foreign_table(&pool).await;
        let _ = exec(&pool, "DROP ROLE IF EXISTS p3_group").await;
        exec(
            &pool,
            "CREATE ROLE p3_group;
             GRANT p3_group TO authenticated;
             GRANT EXECUTE ON FUNCTION public.dblink_exec(text, text) TO p3_group;
             GRANT USAGE ON FOREIGN SERVER odd_server TO authenticated;
             GRANT SELECT ON public.odd_rows TO anon, authenticated;",
        )
        .await
        .unwrap();
        let server =
            |role: &str| format!("SELECT has_server_privilege('{role}', 'odd_server', 'USAGE')");
        let table = |role: &str| {
            format!("SELECT has_table_privilege('{role}', 'public.odd_rows', 'SELECT')")
        };

        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        assert!(
            !may_execute(&pool, "authenticated", "public.dblink_exec(text, text)").await,
            "a grant to a group authenticated belongs to is closed too"
        );
        assert!(
            one_flag(&pool, &server("authenticated")).await,
            "servers are left"
        );
        assert!(
            one_flag(&pool, &table("authenticated")).await,
            "so are tables"
        );
        assert!(one_flag(&pool, &table("anon")).await);

        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        assert!(may_execute(&pool, "authenticated", "public.dblink_exec(text, text)").await);

        exec(
            &pool,
            "REVOKE ALL ON FUNCTION public.dblink_exec(text, text) FROM p3_group;
             REVOKE p3_group FROM authenticated;
             DROP ROLE p3_group",
        )
        .await
        .unwrap();
    })
    .await;
}

/// A build that also hid foreign servers and tables left rows saying so; the next push gives them
/// back and forgets them.
#[tokio::test]
async fn foreign_servers_and_tables_an_earlier_build_hid_come_back_on_the_next_push() {
    common::with_integration_pool(|pool| async move {
        declare_foreign_table(&pool).await;
        exec(
            &pool,
            "CREATE SCHEMA IF NOT EXISTS _supatype;
             CREATE TABLE IF NOT EXISTS _supatype.remote_call_revokes (
               function text NOT NULL, grantee text NOT NULL, PRIMARY KEY (function, grantee));
             INSERT INTO _supatype.remote_call_revokes VALUES
               ('server:odd_server', 'authenticated'),
               ('table:public.odd_rows', 'anon'),
               ('table:public.odd_rows', 'authenticated');",
        )
        .await
        .unwrap();
        let server = "SELECT has_server_privilege('authenticated', 'odd_server', 'USAGE')";
        let table = |role: &str| {
            format!("SELECT has_table_privilege('{role}', 'public.odd_rows', 'SELECT')")
        };
        assert!(!one_flag(&pool, server).await);
        assert!(!one_flag(&pool, &table("anon")).await);

        push(&pool, &with_tool(READS_TITLES)).await.unwrap();
        assert!(one_flag(&pool, server).await, "the server is usable again");
        assert!(one_flag(&pool, &table("anon")).await);
        assert!(one_flag(&pool, &table("authenticated")).await);
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM _supatype.remote_call_revokes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kept, 0, "and the record forgot them");
    })
    .await;
}

/// M3: a function a tool calls, replaced later, is caught by the next push even when nothing else
/// changed.
#[tokio::test]
async fn what_a_tool_calls_is_checked_again_on_every_push() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        exec(
            &pool,
            "CREATE FUNCTION public.helper() RETURNS int LANGUAGE sql STABLE AS $$ select 1 $$",
        )
        .await
        .unwrap();
        let ast = with_tool("select public.helper() as n");
        push(&pool, &ast).await.unwrap();
        let again = push(&pool, &ast).await.unwrap();
        assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");

        exec(
            &pool,
            "CREATE OR REPLACE FUNCTION public.helper() RETURNS int LANGUAGE sql VOLATILE AS $$ select 1 $$",
        )
        .await
        .unwrap();
        let e = refused(&pool, &ast).await;
        assert!(
            e.contains("McpTool \"t\": it calls public.helper, which can change data"),
            "{e}"
        );

        exec(
            &pool,
            "CREATE OR REPLACE FUNCTION public.helper() RETURNS int LANGUAGE sql STABLE AS $$ select 1 $$",
        )
        .await
        .unwrap();
        push(&pool, &ast)
            .await
            .expect("a tool that is fine again is accepted");

        exec(&pool, "ALTER FUNCTION public.helper() SECURITY DEFINER")
            .await
            .unwrap();
        let e = refused(&pool, &ast).await;
        assert!(
            e.contains("McpTool \"t\": it calls public.helper, which runs as its owner (SECURITY DEFINER)"),
            "{e}"
        );
    })
    .await;
}

/// M3: a `SECURITY DEFINER` function in a body at creation.
#[tokio::test]
async fn a_body_calling_a_security_definer_function_is_refused() {
    common::with_integration_pool(|pool| async move {
        push(&pool, &schema(vec![task(json!({}))], vec![]))
            .await
            .unwrap();
        exec(
            &pool,
            "CREATE FUNCTION public.reads_all() RETURNS int LANGUAGE sql STABLE SECURITY DEFINER
               AS $$ select count(*)::int from public.task $$",
        )
        .await
        .unwrap();
        let e = refused(&pool, &with_tool("select public.reads_all() as n")).await;
        assert!(
            e.contains("it calls public.reads_all, which runs as its owner (SECURITY DEFINER)"),
            "{e}"
        );
        assert!(function_names(&pool).await.is_empty());
    })
    .await;
}
