//! A Studio editor cannot choose or change who owns a row, its database-made key or when it was
//! made: the table's Studio guard trigger keeps them, whatever path the write takes.
//!
//! Studio mode skips the app's row rules, so nothing else in the database stopped an editor from
//! handing a record to another user. The gateway used to guard these columns on the proxy, which
//! saw only the REST shapes it was taught. The trigger meets every write on the table: a REST insert
//! or update, a bulk insert, an upsert, the drafts functions and publishing.
//!
//! Each case runs as PostgREST runs a request: the claims set, the API role assumed, rolled back.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::parser::{self, ast::SchemaAst};

const ALICE: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const EDITOR: &str = "11111111-1111-4111-8111-111111111111";
const FORGED: &str = "99999999-9999-4999-8999-999999999999";
const NOTE: &str = "0000000a-0000-4000-8000-000000000001";
const PAGE: &str = "0000000b-0000-4000-8000-000000000001";
const OLD_STAMP: &str = "2020-01-01T00:00:00+00:00";

fn column(kind: &str, pg_type: &str, required: bool) -> Value {
    json!({ "kind": kind, "required": required,
            "annotations": { "db": { "pgType": pg_type, "unique": false } } })
}

fn uuid_key() -> Value {
    json!({ "kind": "uuid", "primaryKey": true, "required": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID", "unique": false } } })
}

fn auth_user(required: bool) -> Value {
    json!({ "kind": "uuid", "required": required,
            "annotations": { "db": { "pgType": "UUID", "unique": false, "authUserId": true } } })
}

fn owned_access() -> Value {
    let owner = json!({ "type": "owner", "field": "user_id" });
    json!({ "read": { "type": "public" }, "create": owner, "update": owner, "delete": owner })
}

/// A model owned through `user_id`, with `fields` beside it.
fn model(name: &str, table: &str, mut fields: Value, options: Value) -> Value {
    fields["user_id"] = auth_user(true);
    fields["title"] = column("text", "TEXT", true);
    json!({ "name": name, "fields": fields, "options": options,
            "annotations": { "db": { "tableName": table, "indexes": [] },
                             "platform": { "access": owned_access() } } })
}

/// Notes (a generated key, `timestamps`, an assignee no rule names), pages (the same with drafts),
/// slugs (a key the caller types) and counters (a serial key).
fn fixture() -> SchemaAst {
    let plain = json!({ "timestamps": true, "softDelete": false });
    let drafts = json!({ "timestamps": true, "softDelete": false,
                         "versions": { "drafts": true, "keep": 5 } });
    let bare = json!({ "timestamps": false, "softDelete": false });
    let notes = model(
        "SgNote",
        "sg_notes",
        json!({ "id": uuid_key(), "assignee_id": auth_user(false) }),
        plain,
    );
    let pages = model("SgPage", "sg_pages", json!({ "id": uuid_key() }), drafts);
    let slug_key = json!({ "kind": "text", "primaryKey": true, "naturalKey": true, "required": true,
                           "annotations": { "db": { "pgType": "TEXT", "unique": false } } });
    let slugs = model(
        "SgSlug",
        "sg_slugs",
        json!({ "key": slug_key }),
        bare.clone(),
    );
    let serial_key = json!({ "kind": "serial", "primaryKey": true, "required": true,
                             "annotations": { "db": { "pgType": "SERIAL", "unique": false } } });
    let counters = model(
        "SgCounter",
        "sg_counters",
        json!({ "id": serial_key }),
        bare,
    );
    let doc = json!({
        "astVersion": 2,
        "publishing": { "draftVisibility": ["admin", "developer", "editor"],
                        "previewDefaultTtl": 900, "previewMaxRecordTtl": 604800,
                        "previewMaxProjectTtl": 86400, "previewAllowProjectScope": true },
        "models": [notes, pages, slugs, counters]
    });
    parser::parse(&doc.to_string()).expect("the fixture parses")
}

const ROLES: &str = "CREATE SCHEMA IF NOT EXISTS auth;
 DO $$ BEGIN
   BEGIN CREATE ROLE anon NOLOGIN NOINHERIT;
   EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
   BEGIN CREATE ROLE authenticated NOLOGIN NOINHERIT;
   EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
   BEGIN CREATE ROLE service_role NOLOGIN NOINHERIT BYPASSRLS;
   EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
 END $$;";

/// The table access a provisioned project gives the API roles, which this database lacks.
const GRANTS: &str = "GRANT ALL ON ALL TABLES IN SCHEMA public TO authenticated, service_role;
 GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO authenticated, service_role;";

/// The fixture pushed, with one note, one slug row and one published page of Alice's, seeded as
/// the superuser (no claims, so the guard stands aside) with an old `created_at`.
async fn pushed(pool: &PgPool) {
    common::exec(pool, ROLES).await.expect("roles");
    common::push(pool, &fixture()).await.expect("push");
    common::exec(pool, GRANTS).await.expect("grants");
    common::exec(
        pool,
        &format!(
            "INSERT INTO public.sg_notes (id, user_id, title, created_at)
               VALUES ('{NOTE}', '{ALICE}', 'Alice''s note', '{OLD_STAMP}');
             INSERT INTO public.sg_slugs (key, user_id, title) VALUES ('kept', '{ALICE}', 'Slug');
             INSERT INTO public.sg_pages (id, user_id, title, created_at)
               VALUES ('{PAGE}', '{ALICE}', 'Alice''s page', '{OLD_STAMP}');"
        ),
    )
    .await
    .expect("seed");
}

/// What a refused statement told the client.
#[derive(Debug)]
struct Refusal {
    code: String,
    message: String,
}

fn refusal(e: sqlx::Error) -> Refusal {
    let db = e.as_database_error().expect("a database error");
    Refusal {
        code: db.code().map(|c| c.to_string()).unwrap_or_default(),
        message: db.message().to_string(),
    }
}

/// Who a request comes from.
#[derive(Clone, Copy)]
enum Caller {
    /// A Studio editor: the gateway-signed `write` claim on their own identity.
    Studio,
    /// Alice in the app, under the app's rules.
    App,
    /// A server holding the service role key.
    Service,
}

impl Caller {
    fn role_and_claims(self) -> (&'static str, Value) {
        match self {
            Caller::Studio => (
                "authenticated",
                json!({ "role": "authenticated", "sub": EDITOR, "supatype_studio": "write",
                        "app_metadata": { "role": "editor" } }),
            ),
            Caller::App => (
                "authenticated",
                json!({ "role": "authenticated", "sub": ALICE }),
            ),
            Caller::Service => ("service_role", json!({ "role": "service_role" })),
        }
    }
}

/// Runs each of `statements` as `caller` in one transaction, and answers the JSON rows of `read`
/// (run as the superuser afterwards), or the first refusal. Everything is rolled back.
async fn run(
    pool: &PgPool,
    caller: Caller,
    statements: &[&str],
    read: &str,
) -> Result<Vec<Value>, Refusal> {
    let (role, claims) = caller.role_and_claims();
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(claims.to_string())
        .execute(&mut *tx)
        .await
        .expect("set the claims");
    sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .expect("assume the API role");
    for sql in statements {
        if let Err(e) = sqlx::raw_sql(sql).execute(&mut *tx).await {
            return Err(refusal(e));
        }
    }
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *tx)
        .await
        .expect("reset role");
    let wrapped = format!("SELECT coalesce(json_agg(q), '[]')::text FROM ({read}) q");
    let text: String = sqlx::query_scalar(&wrapped)
        .fetch_one(&mut *tx)
        .await
        .expect("read back");
    let _ = tx.rollback().await;
    Ok(serde_json::from_str(&text).expect("json rows"))
}

const NOTES: &str =
    "SELECT id::text, user_id::text, assignee_id::text, title, created_at FROM public.sg_notes ORDER BY title";

fn assert_refused(result: Result<Vec<Value>, Refusal>, columns: &str, table: &str) {
    let refused = result.expect_err("the change must be refused");
    assert_eq!(refused.code, "P0001", "{refused:?}");
    let want = format!(
        "Studio cannot change {columns} on \"{table}\": it is set by the database or by who created the record"
    );
    assert_eq!(refused.message, want, "{refused:?}");
}

fn note<'a>(rows: &'a [Value], title: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["title"] == title)
        .unwrap_or_else(|| panic!("no note {title} in {rows:?}"))
}

/// A REST-shaped Studio insert that names another owner, a key and `created_at`: the owner becomes
/// the editor, the key and timestamp the database's own; the assignee is kept.
#[tokio::test]
async fn a_studio_insert_takes_the_owner_key_and_timestamp_from_the_database() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let insert = format!(
            "INSERT INTO public.sg_notes (id, user_id, assignee_id, title, created_at)
               VALUES ('{FORGED}', '{FORGED}', '{ALICE}', 'Studio note', '{OLD_STAMP}')"
        );
        let rows = run(&pool, Caller::Studio, &[&insert], NOTES)
            .await
            .expect("inserted");
        let made = note(&rows, "Studio note");
        assert_eq!(made["user_id"], EDITOR, "{made}");
        assert_ne!(made["id"], FORGED, "{made}");
        assert_ne!(
            made["created_at"].as_str(),
            Some("2020-01-01T00:00:00+00:00"),
            "{made}"
        );
        assert_eq!(
            made["assignee_id"], ALICE,
            "an assignee stays the editor's to set: {made}"
        );
    })
    .await;
}

/// A bulk insert is guarded row by row.
#[tokio::test]
async fn a_studio_bulk_insert_is_guarded_per_row() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let insert = format!(
            "INSERT INTO public.sg_notes (id, user_id, title) VALUES
               (gen_random_uuid(), '{FORGED}', 'Bulk one'), (gen_random_uuid(), '{ALICE}', 'Bulk two')"
        );
        let rows = run(&pool, Caller::Studio, &[&insert], NOTES).await.expect("inserted");
        for title in ["Bulk one", "Bulk two"] {
            assert_eq!(note(&rows, title)["user_id"], EDITOR, "{rows:?}");
        }
    })
    .await;
}

/// A key the caller types is not the database's, so it passes; a serial key is the sequence's.
#[tokio::test]
async fn a_typed_key_passes_and_a_serial_key_is_the_sequences() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let slug = format!("INSERT INTO public.sg_slugs (key, user_id, title) VALUES ('typed', '{FORGED}', 'Typed')");
        let rows = run(&pool, Caller::Studio, &[&slug], "SELECT key, user_id::text FROM public.sg_slugs WHERE title = 'Typed'")
            .await
            .expect("inserted");
        assert_eq!(rows, vec![json!({ "key": "typed", "user_id": EDITOR })]);

        let counter = format!("INSERT INTO public.sg_counters (id, user_id, title) VALUES (4242, '{ALICE}', 'Count')");
        let rows = run(&pool, Caller::Studio, &[&counter], "SELECT id FROM public.sg_counters")
            .await
            .expect("inserted");
        assert_ne!(rows[0]["id"], 4242, "{rows:?}");
    })
    .await;
}

/// A real change of the owner, the key or `created_at` is refused naming each; an unchanged value
/// and an assignee pass.
#[tokio::test]
async fn a_studio_update_changing_a_protected_column_is_refused_naming_it() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let set = |assignments: &str| format!("UPDATE public.sg_notes SET {assignments} WHERE id = '{NOTE}'");
        let owner = set(&format!("user_id = '{EDITOR}'"));
        assert_refused(run(&pool, Caller::Studio, &[&owner], NOTES).await, "user_id", "sg_notes");
        let stamp = set("created_at = now()");
        assert_refused(run(&pool, Caller::Studio, &[&stamp], NOTES).await, "created_at", "sg_notes");
        let both = set(&format!("id = '{FORGED}', user_id = '{FORGED}'"));
        assert_refused(run(&pool, Caller::Studio, &[&both], NOTES).await, "id, user_id", "sg_notes");

        let unchanged = set(&format!(
            "user_id = '{}', created_at = '{OLD_STAMP}', id = '{NOTE}', title = 'Edited', assignee_id = '{EDITOR}'",
            ALICE.to_uppercase()
        ));
        let rows = run(&pool, Caller::Studio, &[&unchanged], NOTES).await.expect("unchanged values pass");
        let edited = note(&rows, "Edited");
        assert_eq!(edited["user_id"], ALICE);
        assert_eq!(edited["assignee_id"], EDITOR);
    })
    .await;
}

/// An upsert meeting a stored record is judged as an update of it: the same owner passes and
/// updates that record, another owner is refused. One meeting nothing is a create.
#[tokio::test]
async fn a_studio_upsert_is_judged_as_an_update_when_it_meets_a_stored_record() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let upsert = |owner: &str, title: &str| {
            format!(
                "INSERT INTO public.sg_notes (id, user_id, title) VALUES ('{NOTE}', '{owner}', '{title}')
                 ON CONFLICT (id) DO UPDATE SET user_id = EXCLUDED.user_id, title = EXCLUDED.title"
            )
        };
        let rows = run(&pool, Caller::Studio, &[&upsert(ALICE, "Upserted")], NOTES)
            .await
            .expect("the same owner passes");
        assert_eq!(rows.len(), 1, "it updated the stored record: {rows:?}");
        assert_eq!(note(&rows, "Upserted")["id"], NOTE);
        assert_eq!(note(&rows, "Upserted")["user_id"], ALICE);

        let forged = run(&pool, Caller::Studio, &[&upsert(FORGED, "Taken")], NOTES).await;
        assert_refused(forged, "user_id", "sg_notes");

        let fresh = format!(
            "INSERT INTO public.sg_notes (id, user_id, title) VALUES ('{FORGED}', '{FORGED}', 'Fresh')
             ON CONFLICT (id) DO UPDATE SET title = EXCLUDED.title"
        );
        let rows = run(&pool, Caller::Studio, &[&fresh], NOTES).await.expect("a create");
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(note(&rows, "Fresh")["user_id"], EDITOR);
        assert_ne!(note(&rows, "Fresh")["id"], FORGED);
    })
    .await;
}

/// The app's own users and the service role never enter the guard.
#[tokio::test]
async fn a_write_without_the_studio_claim_is_untouched() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let insert = format!(
            "INSERT INTO public.sg_notes (id, user_id, title, created_at)
               VALUES ('{FORGED}', '{ALICE}', 'App note', '{OLD_STAMP}')"
        );
        let rows = run(&pool, Caller::App, &[&insert], NOTES).await.expect("inserted");
        let made = note(&rows, "App note");
        assert_eq!(made["id"], FORGED, "{made}");
        assert_eq!(made["created_at"], json!("2020-01-01T00:00:00+00:00"), "{made}");

        let moved = format!("UPDATE public.sg_notes SET user_id = '{FORGED}', created_at = now() WHERE id = '{NOTE}'");
        let rows = run(&pool, Caller::Service, &[&moved], NOTES).await.expect("the service role writes");
        assert_eq!(note(&rows, "Alice's note")["user_id"], FORGED);
    })
    .await;
}

const PAGE_DRAFT: &str =
    "SELECT data->>'user_id' AS user_id, data->>'title' AS title FROM public.sg_pages_versions ORDER BY version DESC LIMIT 1";

/// A Studio draft that changes the owner is refused at save; one that sends the stored owner back
/// in another spelling passes.
#[tokio::test]
async fn a_studio_draft_changing_the_owner_is_refused_at_save() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let draft =
            |data: Value| format!("SELECT supatype.create_draft('sg_pages', '{PAGE}', '{data}')");
        let forged = draft(json!({ "title": "Mine now", "user_id": EDITOR }));
        assert_refused(
            run(&pool, Caller::Studio, &[&forged], PAGE_DRAFT).await,
            "user_id",
            "sg_pages",
        );

        let same = draft(json!({ "title": "Edited", "user_id": ALICE.to_uppercase(),
                                 "created_at": "2020-01-01T00:00:00Z" }));
        let rows = run(&pool, Caller::Studio, &[&same], PAGE_DRAFT)
            .await
            .expect("saved");
        assert_eq!(
            rows,
            vec![json!({ "user_id": ALICE.to_uppercase(), "title": "Edited" })]
        );
    })
    .await;
}

/// `create_record` through Studio keeps the database's owner in the live row and in version 1.
#[tokio::test]
async fn a_studio_create_record_drops_the_owner_sent() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let create = format!(
            "SELECT supatype.create_record('sg_pages', '{}')",
            json!({ "title": "Studio page", "user_id": FORGED, "created_at": OLD_STAMP })
        );
        let read = "SELECT p.user_id::text AS live, v.data->>'user_id' AS draft
                      FROM public.sg_pages p JOIN public.sg_pages_versions v ON v.record_id = p.id
                     WHERE p.title = 'Studio page'";
        let rows = run(&pool, Caller::Studio, &[&create], read)
            .await
            .expect("created");
        assert_eq!(rows, vec![json!({ "live": EDITOR, "draft": EDITOR })]);
    })
    .await;
}

/// A draft the app's owner saved with a changed `created_at` is not Studio's to refuse, but a
/// Studio editor publishing it is refused by the guard on the live row.
#[tokio::test]
async fn publishing_a_draft_that_changes_a_protected_column_is_refused_for_studio() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let saved = format!(
            "SELECT supatype.create_draft('sg_pages', '{PAGE}', '{}')",
            json!({ "title": "Backdated", "created_at": "2001-01-01T00:00:00Z" })
        );
        run(&pool, Caller::App, &[&saved], PAGE_DRAFT)
            .await
            .expect("the owner saves it");
        let publish = format!("SELECT supatype.publish('sg_pages', '{PAGE}')");
        let refused = run(&pool, Caller::Studio, &[&saved, &publish], PAGE_DRAFT).await;
        // The Studio editor's own save of the same draft is refused first, naming the column.
        assert_refused(refused, "created_at", "sg_pages");

        // Saved by the owner and published by Studio in one transaction: the guard refuses it.
        let mut tx = pool.begin().await.expect("begin");
        let (_, app) = Caller::App.role_and_claims();
        let (_, studio) = Caller::Studio.role_and_claims();
        let claims = |c: &Value| format!("SELECT set_config('request.jwt.claims', '{c}', true)");
        for sql in [
            claims(&app),
            "SET LOCAL ROLE authenticated".into(),
            saved.clone(),
            claims(&studio),
        ] {
            sqlx::raw_sql(&sql)
                .execute(&mut *tx)
                .await
                .expect("save as the owner");
        }
        let refused = sqlx::raw_sql(&publish)
            .execute(&mut *tx)
            .await
            .map_err(refusal);
        let _ = tx.rollback().await;
        assert_refused(refused.map(|_| Vec::new()), "created_at", "sg_pages");
    })
    .await;
}

/// The stored snapshot tells the gateway the database enforces these columns.
#[tokio::test]
async fn the_stored_snapshot_carries_the_marker() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        let marker: Option<String> = sqlx::query_scalar(
            "SELECT schema_snapshot->>'studioWriteGuard' FROM _supatype.migrations
              WHERE NOT rolled_back ORDER BY applied_at DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .expect("read the snapshot");
        assert_eq!(marker.as_deref(), Some("database"));
    })
    .await;
}

/// `query` sent to pg_graphql as a Studio editor, as the gateway's `/graphql/v1` sends it through
/// PostgREST, and its JSON answer. Rolled back.
async fn graphql_as_studio(pool: &PgPool, query: &str) -> Value {
    let (role, claims) = Caller::Studio.role_and_claims();
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(claims.to_string())
        .execute(&mut *tx)
        .await
        .expect("set the claims");
    sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .expect("assume the API role");
    let answer: Value = sqlx::query_scalar("SELECT graphql.resolve($1)")
        .bind(query)
        .fetch_one(&mut *tx)
        .await
        .expect("graphql answers");
    let _ = tx.rollback().await;
    answer
}

/// A GraphQL mutation runs in the same transaction with the same claims, so the guard answers it
/// too, and pg_graphql hands its message back in `errors`.
#[tokio::test]
async fn a_studio_graphql_mutation_is_guarded() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool).await;
        if common::exec(&pool, "CREATE EXTENSION IF NOT EXISTS pg_graphql").await.is_err() {
            assert!(!common::force_integration_tests(), "the image cannot provide pg_graphql");
            eprintln!("SKIP: the image cannot provide pg_graphql");
            return;
        }
        common::exec(&pool, "GRANT USAGE ON SCHEMA graphql TO authenticated")
            .await
            .expect("graphql usage");
        let mutation = |set: &str| {
            format!(
                "mutation {{ updatesg_notesCollection(set: {{{set}}}, filter: {{id: {{eq: \"{NOTE}\"}}}}) {{ affectedCount }} }}"
            )
        };
        let moved = mutation(&format!("user_id: \"{EDITOR}\""));
        let answer = graphql_as_studio(&pool, &moved).await;
        let message = answer["errors"][0]["message"].as_str().unwrap_or_default();
        assert_eq!(
            message,
            "Studio cannot change user_id on \"sg_notes\": it is set by the database or by who created the record",
            "{answer}"
        );

        let titled = mutation("title: \"Retitled\"");
        let answer = graphql_as_studio(&pool, &titled).await;
        assert_eq!(answer["data"]["updatesg_notesCollection"]["affectedCount"], 1, "{answer}");
    })
    .await;
}
