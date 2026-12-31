//! Drafts on a model keyed on more than one field, against a real database.
//!
//! The rendering tests in `composite_versions_tests.rs` say what the SQL contains. These say what
//! it does: every RPC function by `record_key`, the policies, the refusals and the shared functions
//! that serve both kinds of key. Everything after the push runs on one connection, because
//! `request.jwt.claims` is a session setting and a pool hands successive queries to different
//! connections.

mod common;

use serde_json::{json, Value};
use sqlx::pool::PoolConnection;
use sqlx::postgres::PgDatabaseError;
use sqlx::{PgConnection, Postgres};
use supatype_engine::parser::{self, ast::SchemaAst};

const EDITOR: &str = "11111111-1111-1111-1111-111111111111";
const OTHER_EDITOR: &str = "44444444-4444-4444-4444-444444444444";
const KEY: &str = r#"{"org": "acme", "seat": 3}"#;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/versioned_composite.json")).unwrap()
}

fn ast_of(doc: &Value) -> SchemaAst {
    parser::parse(&doc.to_string()).expect("the fixture parses")
}

/// The fixture with `Membership` hidden until published and created and edited by editors, the
/// shape of a real site: an unpublished record is visible to nobody who did not write it.
fn withheld() -> Value {
    let mut doc = fixture();
    doc["models"][0]["annotations"]["platform"]["access"] = json!({
        "read": { "type": "compare", "op": "lte",
                  "left": { "kind": "column", "name": "published_at" },
                  "right": { "kind": "now" } },
        "create": { "type": "role", "roles": ["editor"] },
        "update": { "type": "role", "roles": ["editor"] }
    });
    doc
}

async fn run(db: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn become_caller(db: &mut PgConnection, claims: Value) {
    sqlx::query("SELECT set_config('request.jwt.claims', $1, false)")
        .bind(claims.to_string())
        .execute(db)
        .await
        .expect("set claims");
}

async fn become_editor(db: &mut PgConnection, subject: &str) {
    become_caller(
        db,
        json!({ "sub": subject, "role": "authenticated", "app_metadata": { "role": "editor" } }),
    )
    .await;
}

/// Push `doc`, then hand back one connection, the table owner acting as an editor, with two
/// memberships seeded: (acme, 3) and (acme, 4).
async fn prepare(pool: &sqlx::PgPool, doc: &Value) -> PoolConnection<Postgres> {
    common::push(pool, &ast_of(doc))
        .await
        .expect("the composite fixture must push to a real database");
    let mut conn = pool.acquire().await.expect("one connection");
    become_editor(&mut conn, EDITOR).await;
    run(
        &mut conn,
        "INSERT INTO public.memberships (org, seat, role) VALUES ('acme', 3, 'First role'), ('acme', 4, 'Second');",
    )
    .await;
    conn
}

macro_rules! test_on {
    ($doc:expr, |$db:ident| $body:block) => {{
        let doc = $doc;
        common::with_integration_pool(|pool| async move {
            let mut conn = prepare(&pool, &doc).await;
            let $db: &mut PgConnection = &mut conn;
            $body
        })
        .await
    }};
}

/// One RPC call by `record_key`, answered as JSON.
async fn rpc(db: &mut PgConnection, call: &str) -> Result<Value, sqlx::Error> {
    sqlx::query_scalar(&format!("SELECT {call}"))
        .fetch_one(db)
        .await
}

/// What a refused call says: its SQLSTATE, message and hint.
fn refused(error: sqlx::Error) -> (String, String, Option<String>) {
    let db = error.as_database_error().expect("a database error");
    let pg = db.downcast_ref::<PgDatabaseError>();
    (
        db.code().map(|c| c.to_string()).unwrap_or_default(),
        db.message().to_string(),
        pg.hint().map(str::to_string),
    )
}

async fn live_role(db: &mut PgConnection, seat: i32) -> Option<String> {
    sqlx::query_scalar("SELECT role FROM public.memberships WHERE org = 'acme' AND seat = $1")
        .bind(seat)
        .fetch_one(db)
        .await
        .expect("read the live row")
}

async fn draft_role(db: &mut PgConnection, seat: i32) -> Option<String> {
    sqlx::query_scalar("SELECT role FROM draft.memberships WHERE org = 'acme' AND seat = $1")
        .bind(seat)
        .fetch_optional(db)
        .await
        .expect("read the draft view")
        .flatten()
}

async fn count(db: &mut PgConnection, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(db)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

// ─── The RPC functions ────────────────────────────────────────────────────────

#[tokio::test]
async fn a_draft_is_saved_and_published_by_record_key() {
    test_on!(fixture(), |db| {
        let saved = rpc(
            db,
            &format!(
                r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "Edited"}}')"#
            ),
        )
        .await
        .expect("create_draft");
        assert_eq!(
            saved["record_key"],
            json!({"org": "acme", "seat": 3}),
            "{saved}"
        );
        assert_eq!(saved["version"], 2, "the seed is version 1");
        assert_eq!(saved["status"], "draft");
        assert_eq!(live_role(db, 3).await.as_deref(), Some("First role"));
        assert_eq!(draft_role(db, 3).await.as_deref(), Some("Edited"));
        assert_eq!(draft_role(db, 4).await.as_deref(), Some("Second"));

        let published = rpc(
            db,
            &format!("supatype.publish('memberships', '{KEY}'::jsonb)"),
        )
        .await
        .expect("publish");
        assert_eq!(published["record_key"], json!({"org": "acme", "seat": 3}));
        assert_eq!(published["status"], "published");
        assert_eq!(published["version"], 2);
        assert_eq!(live_role(db, 3).await.as_deref(), Some("Edited"));
        assert_eq!(
            live_role(db, 4).await.as_deref(),
            Some("Second"),
            "the other record is untouched"
        );
        let stamped = count(
            db,
            "SELECT count(*) FROM public.memberships WHERE seat = 3 AND published_at IS NOT NULL",
        )
        .await;
        assert_eq!(stamped, 1, "publishing stamps published_at");
    });
}

#[tokio::test]
async fn a_key_value_may_be_a_string_or_a_number() {
    test_on!(fixture(), |db| {
        for key in [
            r#"{"org": "acme", "seat": "3"}"#,
            r#"{"org": "acme", "seat": 3}"#,
        ] {
            let saved = rpc(
                db,
                &format!(
                    r#"supatype.create_draft('memberships', '{key}'::jsonb, '{{"role": "R"}}')"#
                ),
            )
            .await
            .expect("create_draft");
            assert_eq!(
                saved["record_key"],
                json!({"org": "acme", "seat": 3}),
                "the answer is the key as the columns hold it"
            );
        }
    });
}

#[tokio::test]
async fn unpublishing_restoring_and_scheduling_work_by_record_key() {
    test_on!(fixture(), |db| {
        rpc(
            db,
            &format!(
                r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "Live"}}')"#
            ),
        )
        .await
        .unwrap();
        rpc(
            db,
            &format!("supatype.publish('memberships', '{KEY}'::jsonb)"),
        )
        .await
        .unwrap();

        let unpublished = rpc(
            db,
            &format!("supatype.unpublish('memberships', '{KEY}'::jsonb)"),
        )
        .await
        .expect("unpublish");
        assert_eq!(unpublished["record_key"], json!({"org": "acme", "seat": 3}));
        assert_eq!(unpublished["status"], "unpublished");
        assert_eq!(
            live_role(db, 3).await.as_deref(),
            Some("Live"),
            "content stays in place"
        );

        let restored = rpc(
            db,
            &format!("supatype.restore_version('memberships', '{KEY}'::jsonb, 1)"),
        )
        .await
        .expect("restore_version");
        assert_eq!(restored["record_key"], json!({"org": "acme", "seat": 3}));
        assert_eq!(
            restored["status"], "draft",
            "a restore never goes live by itself"
        );
        assert_eq!(draft_role(db, 3).await.as_deref(), Some("First role"));

        let scheduled = rpc(
            db,
            &format!("supatype.schedule_publish('memberships', '{KEY}'::jsonb, now() + interval '1 day')"),
        )
        .await
        .expect("schedule_publish");
        assert_eq!(scheduled["record_key"], json!({"org": "acme", "seat": 3}));
        assert_eq!(scheduled["version"], 3);
        let withdrawn = rpc(
            db,
            &format!("supatype.unschedule_publish('memberships', '{KEY}'::jsonb)"),
        )
        .await
        .expect("unschedule_publish");
        assert_eq!(withdrawn["record_key"], json!({"org": "acme", "seat": 3}));
        let waiting = count(
            db,
            "SELECT count(*) FROM public.memberships_versions WHERE scheduled_locales <> '{}'::jsonb",
        )
        .await;
        assert_eq!(waiting, 0);
    });
}

#[tokio::test]
async fn a_scheduled_publish_fires_for_a_composite_and_a_one_field_model_alike() {
    test_on!(fixture(), |db| {
        run(db, "INSERT INTO public.posts (id, title) VALUES ('22222222-2222-2222-2222-222222222222', 'Post');").await;
        rpc(
            db,
            &format!(
                r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "Timed"}}')"#
            ),
        )
        .await
        .unwrap();
        rpc(db, &format!("supatype.schedule_publish('memberships', '{KEY}'::jsonb, now() - interval '1 second')")).await.unwrap();
        rpc(db, r#"supatype.create_draft('posts', '22222222-2222-2222-2222-222222222222', '{"title": "Timed post"}')"#).await.unwrap();
        rpc(db, "supatype.schedule_publish('posts', '22222222-2222-2222-2222-222222222222', now() - interval '1 second')").await.unwrap();

        let fired: i32 = sqlx::query_scalar("SELECT _supatype.run_due_publishes()")
            .fetch_one(&mut *db)
            .await
            .expect("run_due_publishes");
        assert_eq!(fired, 2, "one of each registry");
        assert_eq!(live_role(db, 3).await.as_deref(), Some("Timed"));
        let title: String = sqlx::query_scalar("SELECT title FROM public.posts")
            .fetch_one(&mut *db)
            .await
            .unwrap();
        assert_eq!(title, "Timed post");
    });
}

#[tokio::test]
async fn retention_prunes_a_composite_models_history_per_record() {
    test_on!(fixture(), |db| {
        for n in 0..8 {
            rpc(db, &format!(r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "Draft {n}"}}')"#)).await.unwrap();
        }
        let removed: i32 = sqlx::query_scalar("SELECT _supatype.prune_versions()")
            .fetch_one(&mut *db)
            .await
            .expect("prune_versions");
        assert_eq!(removed, 4, "nine versions of (acme, 3), five kept");
        let kept: Vec<i32> = sqlx::query_scalar(
            "SELECT version FROM public.memberships_versions WHERE record_seat = 3 ORDER BY version",
        )
        .fetch_all(&mut *db)
        .await
        .unwrap();
        assert_eq!(kept, [5, 6, 7, 8, 9], "the newest are what stays");
        let other = count(
            db,
            "SELECT count(*) FROM public.memberships_versions WHERE record_seat = 4",
        )
        .await;
        assert_eq!(other, 1, "another record's history is its own");
    });
}

// ─── Records created and edited in bulk ───────────────────────────────────────

#[tokio::test]
async fn save_drafts_takes_key_objects_with_and_without_publishing() {
    test_on!(fixture(), |db| {
        let keys = r#"'[{"org": "acme", "seat": 3}, {"org": "acme", "seat": 4}]'::jsonb"#;
        let saved = rpc(
            db,
            &format!(r#"supatype.save_drafts('memberships', {keys}, '{{"role": "Bulk"}}')"#),
        )
        .await
        .expect("save_drafts");
        assert_eq!(
            saved[0]["record_key"],
            json!({"org": "acme", "seat": 3}),
            "{saved}"
        );
        assert_eq!(saved[1]["record_key"], json!({"org": "acme", "seat": 4}));
        assert_eq!(saved[0]["status"], "draft");
        assert_eq!(live_role(db, 3).await.as_deref(), Some("First role"));

        let published = rpc(
            db,
            &format!(
                r#"supatype.save_drafts('memberships', {keys}, '{{"role": "Gone live"}}', true)"#
            ),
        )
        .await
        .expect("save_drafts with publish");
        assert_eq!(published[1]["status"], "published", "{published}");
        assert_eq!(live_role(db, 3).await.as_deref(), Some("Gone live"));
        assert_eq!(live_role(db, 4).await.as_deref(), Some("Gone live"));
    });
}

#[tokio::test]
async fn create_record_makes_the_row_and_its_first_draft_for_a_composite_model() {
    test_on!(fixture(), |db| {
        let created = rpc(db, r#"supatype.create_record('memberships', '{"org": "zeta", "seat": 9, "role": "Founder"}')"#)
            .await
            .expect("create_record");
        assert_eq!(
            created["record_key"],
            json!({"org": "zeta", "seat": 9}),
            "{created}"
        );
        assert_eq!(created["version"], 1);
        assert_eq!(created["status"], "draft");
        let live = count(
            db,
            "SELECT count(*) FROM public.memberships WHERE org = 'zeta' AND seat = 9",
        )
        .await;
        assert_eq!(live, 1);
        let saved = count(
            db,
            "SELECT count(*) FROM public.memberships_versions \
             WHERE record_org = 'zeta' AND record_seat = 9 AND version = 1 AND status = 'draft' \
             AND data ->> 'role' = 'Founder'",
        )
        .await;
        assert_eq!(
            saved, 1,
            "the first draft holds the data the record was created with"
        );

        let many = rpc(db, r#"supatype.create_records('memberships', '[{"org": "zeta", "seat": 10}, {"org": "zeta", "seat": 11}]')"#)
            .await
            .expect("create_records");
        assert_eq!(
            many[1]["record_key"],
            json!({"org": "zeta", "seat": 11}),
            "{many}"
        );
    });
}

#[tokio::test]
async fn an_editor_creates_a_composite_record_they_cannot_yet_read_as_published() {
    test_on!(withheld(), |db| {
        run(db, "SET ROLE authenticated;").await;
        let created = rpc(db, r#"supatype.create_record('memberships', '{"org": "zeta", "seat": 9, "role": "Mine"}')"#)
            .await
            .expect("an editor creates a record as a draft, though its read rule hides it");
        assert_eq!(
            created["record_key"],
            json!({"org": "zeta", "seat": 9}),
            "{created}"
        );
        assert_eq!(created["version"], 1);

        // In a later transaction the creator still sees their draft, through the version they wrote.
        let drafted = count(
            db,
            "SELECT count(*) FROM draft.memberships WHERE org = 'zeta' AND seat = 9",
        )
        .await;
        assert_eq!(drafted, 1);
        let seen = count(
            db,
            "SELECT count(*) FROM public.memberships WHERE org = 'zeta' AND seat = 9",
        )
        .await;
        assert_eq!(seen, 1, "the author sees their own unpublished row");

        become_editor(db, OTHER_EDITOR).await;
        let seen = count(
            db,
            "SELECT count(*) FROM public.memberships WHERE org = 'zeta' AND seat = 9",
        )
        .await;
        assert_eq!(seen, 0, "another editor is shown nothing");
        let versions = count(
            db,
            "SELECT count(*) FROM public.memberships_versions WHERE record_org = 'zeta'",
        )
        .await;
        assert_eq!(versions, 0, "nor the version history");
    });
}

// ─── What cannot be done ──────────────────────────────────────────────────────

#[tokio::test]
async fn deleting_the_live_row_takes_its_versions_and_an_orphan_cannot_be_written() {
    test_on!(fixture(), |db| {
        rpc(
            db,
            &format!(r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "R"}}')"#),
        )
        .await
        .unwrap();
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM public.memberships_versions WHERE record_seat = 3"
            )
            .await,
            2
        );

        run(
            db,
            "DELETE FROM public.memberships WHERE org = 'acme' AND seat = 3;",
        )
        .await;
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM public.memberships_versions WHERE record_seat = 3"
            )
            .await,
            0,
            "a version of a deleted record is not history worth keeping"
        );
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM public.memberships_versions WHERE record_seat = 4"
            )
            .await,
            1,
            "the other record's history stays"
        );

        let orphan = sqlx::query(
            "INSERT INTO public.memberships_versions (record_org, record_seat, data) VALUES ('nobody', 1, '{}')",
        )
        .execute(&mut *db)
        .await
        .expect_err("a snapshot of a record that does not exist");
        assert_eq!(refused(orphan).0, "23503");

        // Half a key is no key: the foreign key is over both columns, not either.
        let half = sqlx::query(
            "INSERT INTO public.memberships_versions (record_org, record_seat, data) VALUES ('acme', 99, '{}')",
        )
        .execute(&mut *db)
        .await
        .expect_err("acme exists, but not with seat 99");
        assert_eq!(refused(half).0, "23503");
    });
}

#[tokio::test]
async fn the_text_keyed_functions_cannot_act_on_a_composite_model() {
    test_on!(fixture(), |db| {
        let calls = [
            "supatype.create_draft('memberships', 'acme', '{}'::jsonb)",
            "supatype.publish('memberships', 'acme')",
            "supatype.unpublish('memberships', 'acme')",
            "supatype.restore_version('memberships', 'acme', 1)",
            "supatype.schedule_publish('memberships', 'acme', now())",
            "supatype.unschedule_publish('memberships', 'acme')",
            "_supatype.versioned_model('memberships')",
        ];
        for call in calls {
            let error = rpc(db, call).await.expect_err(call);
            let (code, message, hint) = refused(error);
            assert_eq!(code, "22023", "{call}");
            assert_eq!(
                message,
                "model Membership is keyed on 2 fields (org, seat), so a record is named by record_key, not record_id",
                "{call}"
            );
            assert_eq!(
                hint.as_deref(),
                Some("Send record_key as an object of org and seat."),
                "{call}"
            );
        }
        assert_eq!(
            live_role(db, 3).await.as_deref(),
            Some("First role"),
            "nothing was written"
        );
    });
}

#[tokio::test]
async fn a_one_field_model_refuses_a_record_key() {
    test_on!(fixture(), |db| {
        let error = rpc(
            db,
            r#"supatype.create_draft('posts', '{"id": "x"}'::jsonb, '{}'::jsonb)"#,
        )
        .await
        .expect_err("posts is keyed on id");
        let (code, message, _) = refused(error);
        assert_eq!(code, "22023");
        assert_eq!(message, "model Post is keyed on one field (id), so a record is named by record_id, not record_key");
    });
}

#[tokio::test]
async fn a_key_that_does_not_name_a_record_is_refused_with_what_is_wrong() {
    test_on!(fixture(), |db| {
        let cases: [(&str, &str, &str, Option<&str>); 8] = [
            ("'[1]'::jsonb", "22023",
             "record_key for Membership must be a JSON object of its key fields (org, seat), not array", None),
            ("NULL::jsonb", "22023",
             "record_key for Membership must be a JSON object of its key fields (org, seat), not null", None),
            (r#"'{"org": "acme"}'::jsonb"#, "22023", "record_key for Membership is missing seat",
             Some("A record of Membership is named by org and seat together.")),
            (r#"'{"org": "acme", "seat": 3, "foo": 1}'::jsonb"#, "22023",
             "record_key for Membership names foo, which is not a key field; its key fields are org, seat", None),
            (r#"'{"org": "acme", "seat": true}'::jsonb"#, "22023",
             "record_key.seat for Membership must be a string or a number, not boolean", None),
            (r#"'{"org": "acme", "seat": null}'::jsonb"#, "22023",
             "record_key.seat for Membership must be a string or a number, not null", None),
            (r#"'{"org": "acme", "seat": "three"}'::jsonb"#, "22P02",
             r#"record_key.seat for Membership is not a valid integer: "three""#, None),
            (r#"'{"org": "acme", "seat": 99}'::jsonb"#, "02000",
             r#"no such record {"org": "acme", "seat": 99} in memberships"#, None),
        ];
        for (key, code, message, hint) in cases {
            let call = format!("supatype.create_draft('memberships', {key}, '{{}}'::jsonb)");
            let error = rpc(db, &call).await.expect_err(&call);
            let (got_code, got_message, got_hint) = refused(error);
            assert_eq!(
                (got_code.as_str(), got_message.as_str()),
                (code, message),
                "{call}"
            );
            assert_eq!(got_hint.as_deref(), hint, "{call}");
        }
    });
}

#[tokio::test]
async fn every_function_checks_the_key_before_it_does_anything() {
    test_on!(fixture(), |db| {
        let bad = r#"'{"org": "acme"}'::jsonb"#;
        for call in [
            format!("supatype.publish('memberships', {bad})"),
            format!("supatype.unpublish('memberships', {bad})"),
            format!("supatype.restore_version('memberships', {bad}, 1)"),
            format!("supatype.schedule_publish('memberships', {bad}, now())"),
            format!("supatype.unschedule_publish('memberships', {bad})"),
        ] {
            let error = rpc(db, &call).await.expect_err(&call);
            assert_eq!(
                refused(error).1,
                "record_key for Membership is missing seat",
                "{call}"
            );
        }
    });
}

#[tokio::test]
async fn save_drafts_refuses_an_element_that_is_not_a_key_object() {
    test_on!(fixture(), |db| {
        let error = rpc(
            db,
            r#"supatype.save_drafts('memberships', '["acme"]'::jsonb, '{}'::jsonb)"#,
        )
        .await
        .expect_err("a text id is not a composite key");
        let (code, message, _) = refused(error);
        assert_eq!(code, "22023");
        assert_eq!(
            message,
            "record_key for Membership must be a JSON object of its key fields (org, seat), not string"
        );
    });
}

#[tokio::test]
async fn an_audit_model_refuses_drafts_and_records_every_write_by_its_key() {
    test_on!(fixture(), |db| {
        let venue = "55555555-5555-5555-5555-555555555555";
        run(
            db,
            &format!(
                "INSERT INTO public.bookings (venue, slot, note) VALUES ('{venue}', 2, 'first');"
            ),
        )
        .await;
        run(
            db,
            &format!(
                "UPDATE public.bookings SET note = 'second' WHERE venue = '{venue}' AND slot = 2;"
            ),
        )
        .await;
        let versions: Vec<(i32, String)> = sqlx::query_as(
            "SELECT version, data ->> 'note' FROM public.bookings_versions
              WHERE record_venue = $1::uuid AND record_slot = 2 ORDER BY version",
        )
        .bind(venue)
        .fetch_all(&mut *db)
        .await
        .expect("read the audit history");
        assert_eq!(
            versions,
            [(1, "first".to_string()), (2, "second".to_string())]
        );

        let error = rpc(db, &format!(r#"supatype.create_draft('bookings', '{{"venue": "{venue}", "slot": 2}}'::jsonb, '{{}}'::jsonb)"#))
            .await
            .expect_err("an audit model has no drafts");
        assert!(refused(error)
            .1
            .contains("keeps history but does not withhold writes"));
    });
}

// ─── Preview links ────────────────────────────────────────────────────────────

fn claims(scope: &str, key: Value, epoch: i32) -> Value {
    let preview = if scope == "record" {
        json!({ "scope": "record", "model": "memberships", "record_key": key, "epoch": epoch })
    } else {
        json!({ "scope": "project", "epoch": epoch })
    };
    json!({ "role": "authenticated", "preview": preview })
}

async fn allows(db: &mut PgConnection, key: &str) -> bool {
    sqlx::query_scalar(&format!(
        "SELECT _supatype.preview_allows_key('memberships', '{key}'::jsonb)"
    ))
    .fetch_one(db)
    .await
    .expect("evaluate the preview clause")
}

#[tokio::test]
async fn a_record_link_opens_the_record_it_names_by_every_key_field_and_no_other() {
    test_on!(fixture(), |db| {
        let epoch: i32 = sqlx::query_scalar("SELECT _supatype.preview_epoch()")
            .fetch_one(&mut *db)
            .await
            .unwrap();
        become_caller(
            db,
            claims("record", json!({"org": "acme", "seat": "3"}), epoch),
        )
        .await;
        assert!(allows(db, KEY).await, "the link opens the record it names");
        assert!(
            allows(db, r#"{"org": "acme", "seat": "3"}"#).await,
            "however the value is spelled"
        );
        assert!(
            !allows(db, r#"{"org": "acme", "seat": 4}"#).await,
            "not the same org's other seat"
        );
        assert!(
            !allows(db, r#"{"org": "other", "seat": 3}"#).await,
            "not the same seat of another org"
        );
        assert!(
            !allows(db, r#"{"org": "acme"}"#).await,
            "half a key matches nothing"
        );

        become_caller(db, claims("record", json!({"org": "acme"}), epoch)).await;
        assert!(
            !allows(db, KEY).await,
            "a link naming half the key opens nothing"
        );
        become_caller(
            db,
            claims(
                "record",
                json!({"org": "acme", "seat": "3", "extra": "x"}),
                epoch,
            ),
        )
        .await;
        assert!(!allows(db, KEY).await, "nor one naming more than the key");
        become_caller(db, claims("record", json!("acme"), epoch)).await;
        assert!(
            !allows(db, KEY).await,
            "nor one whose record_key is not an object"
        );

        become_caller(db, claims("project", Value::Null, epoch)).await;
        assert!(allows(db, KEY).await && allows(db, r#"{"org": "x", "seat": 1}"#).await);
    });
}

#[tokio::test]
async fn bumping_the_epoch_withdraws_a_composite_link() {
    test_on!(fixture(), |db| {
        let epoch: i32 = sqlx::query_scalar("SELECT _supatype.preview_epoch()")
            .fetch_one(&mut *db)
            .await
            .unwrap();
        become_caller(
            db,
            claims("record", json!({"org": "acme", "seat": "3"}), epoch),
        )
        .await;
        assert!(allows(db, KEY).await);
        run(db, "UPDATE _supatype.publishing_settings SET preview_epoch = preview_epoch + 1 WHERE TRUE;").await;
        assert!(
            !allows(db, KEY).await,
            "the link was minted under the old epoch"
        );
    });
}

#[tokio::test]
async fn a_link_shows_a_draft_to_its_bearer_through_the_policies() {
    test_on!(withheld(), |db| {
        run(db, "SET ROLE authenticated;").await;
        rpc(db, r#"supatype.create_record('memberships', '{"org": "zeta", "seat": 9, "role": "Draft"}')"#)
            .await
            .expect("create");
        let epoch: i32 = sqlx::query_scalar("SELECT _supatype.preview_epoch()")
            .fetch_one(&mut *db)
            .await
            .unwrap();

        // A bearer: signed in as nobody in particular, holding a link to one record.
        become_caller(
            db,
            claims("record", json!({"org": "zeta", "seat": "9"}), epoch),
        )
        .await;
        let shown = count(
            db,
            "SELECT count(*) FROM public.memberships_versions WHERE record_org = 'zeta'",
        )
        .await;
        assert_eq!(
            shown, 1,
            "the link opens the version history of the record it names"
        );
        let live = count(
            db,
            "SELECT count(*) FROM public.memberships WHERE org = 'zeta' AND seat = 9",
        )
        .await;
        assert_eq!(live, 1, "and the record, which is unpublished");

        become_caller(
            db,
            claims("record", json!({"org": "zeta", "seat": "8"}), epoch),
        )
        .await;
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM public.memberships_versions WHERE record_org = 'zeta'"
            )
            .await,
            0
        );
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM public.memberships WHERE org = 'zeta'"
            )
            .await,
            0
        );
    });
}

// ─── Overloads ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn both_overloads_coexist_and_a_named_record_key_reaches_the_jsonb_one() {
    // PostgREST picks an overload by the names of the JSON arguments it is sent. It cannot be run
    // here (this harness has no PostgREST), so this proves the two facts that choice rests on:
    // Postgres accepts both functions, and a call naming `record_key` can only be the jsonb one.
    test_on!(fixture(), |db| {
        for function in [
            "create_draft",
            "publish",
            "unpublish",
            "restore_version",
            "schedule_publish",
            "unschedule_publish",
        ] {
            let overloads = count(
                db,
                &format!(
                    "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                      WHERE n.nspname = 'supatype' AND p.proname = '{function}'"
                ),
            )
            .await;
            assert_eq!(
                overloads, 2,
                "{function}: the text-keyed one and the jsonb one"
            );
        }

        let by_name = rpc(
            db,
            r#"supatype.create_draft(model_table => 'memberships', record_key => '{"org": "acme", "seat": 3}'::jsonb, data => '{"role": "Named"}'::jsonb)"#,
        )
        .await
        .expect("a call naming record_key");
        assert_eq!(by_name["record_key"], json!({"org": "acme", "seat": 3}));

        let one_field = rpc(
            db,
            r#"supatype.create_draft(model_table => 'posts', record_id => '99999999-9999-9999-9999-999999999999', data => '{}'::jsonb)"#,
        )
        .await
        .expect_err("a call naming record_id reaches the text-keyed one, which finds no such post");
        assert!(refused(one_field)
            .1
            .contains("no such record 99999999-9999-9999-9999-999999999999 in posts"));
    });
}

// ─── A mixed schema ───────────────────────────────────────────────────────────

#[tokio::test]
async fn a_one_field_model_works_beside_a_composite_one() {
    test_on!(fixture(), |db| {
        let id = "22222222-2222-2222-2222-222222222222";
        let created = rpc(
            db,
            r#"supatype.create_record('posts', '{"title": "Mixed"}')"#,
        )
        .await
        .expect("create_record on the one-field model still answers record_id");
        assert!(
            created.get("record_id").is_some() && created.get("record_key").is_none(),
            "{created}"
        );
        run(
            db,
            &format!("INSERT INTO public.posts (id, title) VALUES ('{id}', 'Seeded');"),
        )
        .await;
        let saved = rpc(
            db,
            &format!(
                r#"supatype.save_drafts('posts', '["{id}"]'::jsonb, '{{"title": "Edited"}}', true)"#
            ),
        )
        .await
        .expect("save_drafts on the one-field model");
        assert_eq!(saved[0]["record_id"], id, "{saved}");
        let title: String =
            sqlx::query_scalar("SELECT title FROM public.posts WHERE id = $1::uuid")
                .bind(id)
                .fetch_one(&mut *db)
                .await
                .unwrap();
        assert_eq!(title, "Edited");
    });
}

// ─── Names that look like the engine's own ───────────────────────────────────

#[tokio::test]
async fn key_fields_named_like_the_snapshots_own_columns_do_not_collide() {
    let mut doc = fixture();
    let membership = &mut doc["models"][0]["fields"];
    let org = membership["org"].take();
    let seat = membership["seat"].take();
    membership.as_object_mut().unwrap().remove("org");
    membership.as_object_mut().unwrap().remove("seat");
    membership["id"] = org;
    membership["version"] = seat;
    common::with_integration_pool(|pool| async move {
        common::push(&pool, &ast_of(&doc)).await.expect("keys named id and version push");
        let mut db = pool.acquire().await.unwrap();
        become_editor(&mut db, EDITOR).await;
        run(&mut db, "INSERT INTO public.memberships (id, version, role) VALUES ('acme', 3, 'Own');").await;
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT column_name::text FROM information_schema.columns
              WHERE table_name = 'memberships_versions' AND column_name LIKE 'record\\_%' ORDER BY ordinal_position",
        )
        .fetch_all(&mut *db)
        .await
        .unwrap();
        assert_eq!(columns, ["record_id", "record_version"], "the key part is not mistaken for the snapshot's own");

        let key = r#"'{"id": "acme", "version": 3}'::jsonb"#;
        let saved = rpc(&mut db, &format!(r#"supatype.create_draft('memberships', {key}, '{{"role": "Draft"}}')"#))
            .await
            .expect("create_draft");
        assert_eq!(saved["record_key"], json!({"id": "acme", "version": 3}), "{saved}");
        assert_eq!(saved["version"], 2, "the version argument and the key field of that name are two things");
        let published = rpc(&mut db, &format!("supatype.publish('memberships', {key}, 2)"))
            .await
            .expect("publish version 2 of the record whose key field is `version`");
        assert_eq!(published["version"], 2);
    })
    .await;
}

// ─── Existing models gaining versions ─────────────────────────────────────────

#[tokio::test]
async fn a_composite_model_that_becomes_versioned_gets_version_one_for_each_row() {
    let mut unversioned = fixture();
    unversioned["models"][0]["options"]
        .as_object_mut()
        .unwrap()
        .remove("versions");
    common::with_integration_pool(|pool| async move {
        common::push(&pool, &ast_of(&unversioned)).await.expect("the model pushes without versions");
        common::exec(
            &pool,
            r#"INSERT INTO public.memberships (org, seat, role, bio, published_at) VALUES
               ('acme', 1, 'Live', '{"en": "Hi"}', now() - interval '1 day'),
               ('acme', 2, 'Hidden', '{"en": "Hi"}', NULL)"#,
        )
        .await
        .unwrap();
        common::push(&pool, &ast_of(&fixture())).await.expect("versions arrive");
        let rows: Vec<(String, i32, i32, String)> = sqlx::query_as(
            "SELECT record_org, record_seat, version, status FROM public.memberships_versions
              ORDER BY record_seat",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows,
            [
                ("acme".to_string(), 1, 1, "published".to_string()),
                ("acme".to_string(), 2, 1, "draft".to_string())
            ]
        );
        // A row inserted from now on gets its version 1 as it is inserted.
        common::exec(&pool, "INSERT INTO public.memberships (org, seat, role) VALUES ('acme', 5, 'New')")
            .await
            .unwrap();
        let versions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.memberships_versions WHERE record_seat = 5 AND version = 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(versions, 1);
    })
    .await;
}

#[tokio::test]
async fn scheduling_a_composite_record_is_refused_as_publishing_by_hand_is() {
    test_on!(fixture(), |db| {
        run(db, "CREATE POLICY role_rule ON public.memberships AS RESTRICTIVE FOR UPDATE USING (true) WITH CHECK (role <> 'forbidden');").await;
        become_editor(db, EDITOR).await;
        run(db, "SET ROLE authenticated;").await;
        rpc(
            db,
            &format!(
                r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "forbidden"}}')"#
            ),
        )
        .await
        .unwrap();

        for call in [
            format!("supatype.publish('memberships', '{KEY}'::jsonb)"),
            format!("supatype.schedule_publish('memberships', '{KEY}'::jsonb, now())"),
        ] {
            let err = rpc(db, &call).await.expect_err(&call);
            let code = err.as_database_error().and_then(|e| e.code());
            assert_eq!(code.as_deref(), Some("42501"), "{call}: {err}");
        }
        let direct = sqlx::raw_sql(
            "UPDATE public.memberships_versions SET scheduled_locales = jsonb_build_object('*', now()) WHERE TRUE",
        )
        .execute(&mut *db)
        .await
        .expect_err("a schedule is written by schedule_publish only");
        assert_eq!(refused(direct).0, "42501");
        run(db, "RESET ROLE;").await;
    });
}

fn identity_fixture() -> Value {
    let mut doc = fixture();
    let membership = &mut doc["models"][0];
    membership["fields"]["owner_id"] = json!({
        "kind": "uuid", "required": false,
        "annotations": { "db": { "pgType": "UUID", "unique": false, "index": false,
                                 "authUserId": true } }
    });
    membership["options"]["tenanted"] = json!({});
    membership["annotations"]["platform"]["access"]["update"] = json!({
        "type": "all",
        "rules": [
            { "type": "role", "roles": ["editor"] },
            { "type": "owner", "field": "owner_id" }
        ]
    });
    doc
}

fn identity_claims(subject: &str, tenant: &str) -> Value {
    json!({
        "sub": subject, "role": "authenticated", "roles": ["editor"],
        "app_metadata": { "role": "editor", "tenant": tenant },
    })
}

#[tokio::test]
async fn a_scheduled_composite_publish_is_skipped_when_owner_or_tenant_changed() {
    common::with_integration_pool(|pool| async move {
        common::push(&pool, &ast_of(&identity_fixture()))
            .await
            .expect("push the owner and tenant composite fixture");
        let mut db = pool.acquire().await.expect("one connection");
        sqlx::query("SELECT set_config('request.jwt.claims', $1, false)")
            .bind(identity_claims(EDITOR, "shop-a").to_string())
            .execute(&mut *db)
            .await
            .expect("seed claims");
        sqlx::query(
            "INSERT INTO public.memberships (org, seat, role, owner_id, tenant) \
             VALUES ('acme', 3, 'First role', $1::uuid, 'shop-a')",
        )
        .bind(EDITOR)
        .execute(&mut *db)
        .await
        .expect("seed a membership");

        sqlx::query("SELECT set_config('request.jwt.claims', $1, false)")
            .bind(identity_claims(EDITOR, "shop-a").to_string())
            .execute(&mut *db)
            .await
            .expect("caller claims");
        run(&mut db, "SET ROLE authenticated;").await;
        rpc(
            &mut db,
            &format!(
                r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "Timed"}}')"#
            ),
        )
        .await
        .expect("create_draft");
        rpc(
            &mut db,
            &format!("supatype.schedule_publish('memberships', '{KEY}'::jsonb, now() - interval '1 second')"),
        )
        .await
        .expect("schedule_publish");

        run(&mut db, "RESET ROLE;").await;
        sqlx::query("SELECT set_config('request.jwt.claims', '', false)")
            .execute(&mut *db)
            .await
            .expect("clear claims");
        sqlx::query(
            "UPDATE public.memberships \
                SET owner_id = '77777777-7777-7777-7777-777777777777'::uuid, tenant = 'shop-b' \
              WHERE org = 'acme' AND seat = 3",
        )
        .execute(&mut *db)
        .await
        .expect("move the record to another owner and tenant");

        let fired: i32 = sqlx::query_scalar("SELECT _supatype.run_due_publishes()")
            .fetch_one(&mut *db)
            .await
            .expect("run_due_publishes");
        assert_eq!(fired, 0, "a changed owner or tenant must not publish");
        let live: (String, String, String) = sqlx::query_as(
            "SELECT role, owner_id::text, tenant FROM public.memberships \
              WHERE org = 'acme' AND seat = 3",
        )
        .fetch_one(&mut *db)
        .await
        .expect("read the live row");
        assert_eq!(
            live,
            (
                "First role".to_string(),
                "77777777-7777-7777-7777-777777777777".to_string(),
                "shop-b".to_string()
            ),
            "the composite record keeps its owner, tenant and live content"
        );
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.memberships_versions \
              WHERE record_org = 'acme' AND record_seat = 3 AND scheduled_locales <> '{}'::jsonb",
        )
        .fetch_one(&mut *db)
        .await
        .expect("count schedules");
        assert_eq!(waiting, 0, "the skipped schedule is cleared");
    })
    .await;
}

#[tokio::test]
async fn a_composite_publication_is_written_by_the_publishing_functions() {
    test_on!(fixture(), |db| {
        become_editor(db, EDITOR).await;
        run(db, "SET ROLE authenticated;").await;
        rpc(
            db,
            &format!(
                r#"supatype.create_draft('memberships', '{KEY}'::jsonb, '{{"role": "Usual"}}')"#
            ),
        )
        .await
        .unwrap();
        let direct = sqlx::raw_sql(
            "UPDATE public.memberships_versions SET published_locales = jsonb_build_object('*', now()) WHERE TRUE",
        )
        .execute(&mut *db)
        .await
        .expect_err("a publication is written by publish only");
        assert_eq!(refused(direct).0, "42501");

        // Published by the same caller, then scheduled again while it is the live version.
        for call in [
            format!("supatype.publish('memberships', '{KEY}'::jsonb)"),
            format!("supatype.schedule_publish('memberships', '{KEY}'::jsonb, now())"),
            format!("supatype.unpublish('memberships', '{KEY}'::jsonb)"),
        ] {
            rpc(db, &call)
                .await
                .unwrap_or_else(|e| panic!("{call}: {e}"));
        }
        run(db, "RESET ROLE;").await;
    });
}
