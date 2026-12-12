//! Write rules and aggregate versions against a real database (write rules plan, section 8).
//!
//! Every behaviour the contract states is run here as the callers who meet it: a signed-in user
//! through the `authenticated` role, a job through `service_role`, and the table's owner. The
//! version tests write a record and its children in one transaction and read what was recorded at
//! commit, because that is when the deferred triggers run.
//!
//! **Everything after the push runs on one connection**, since `request.jwt.claims` and `ROLE`
//! are session settings and a pool would hand the next query to another connection.

mod common;

use sqlx::postgres::PgDatabaseError;
use sqlx::PgConnection;
use supatype_engine::parser::{self, ast::SchemaAst};

const ORG_A: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const ORG_B: &str = "aaaaaaaa-0000-0000-0000-000000000002";
const IFACE: &str = "bbbbbbbb-0000-0000-0000-000000000001";
const IFACE_B: &str = "bbbbbbbb-0000-0000-0000-000000000002";
const IFACE_A2: &str = "bbbbbbbb-0000-0000-0000-000000000003";
const USER_1: &str = "11111111-1111-1111-1111-111111111111";
const USER_2: &str = "22222222-2222-2222-2222-222222222222";
const USER_3: &str = "33333333-3333-3333-3333-333333333333";
/// "From REST\nwith a caf\u{e9}", as the `Supatype-Change-Summary` header carries it.
const REST_SUMMARY: &str = "RnJvbSBSRVNUCndpdGggYSBjYWbDqQ==";

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/write_rules.json")).expect("fixture JSON")
}

fn ast_of(doc: &serde_json::Value) -> SchemaAst {
    parser::parse(&doc.to_string()).expect("the fixture parses")
}

/// Run `sql` as one batch on `db`, rolling back whatever it left open when it fails, so the
/// connection is usable for the next statement.
async fn run(db: &mut PgConnection, sql: &str) -> Result<(), sqlx::Error> {
    let outcome = sqlx::raw_sql(sql).execute(&mut *db).await.map(|_| ());
    if outcome.is_err() {
        sqlx::raw_sql("ROLLBACK").execute(&mut *db).await.ok();
    }
    outcome
}

async fn ok(db: &mut PgConnection, sql: &str) {
    if let Err(e) = run(db, sql).await {
        panic!("{sql}\nfailed: {e}");
    }
}

/// The Postgres error `sql` fails with. Panics when it succeeds.
async fn refused(db: &mut PgConnection, sql: &str) -> Box<PgDatabaseError> {
    match run(db, sql).await {
        Ok(()) => panic!("{sql}\nsucceeded, and should have been refused"),
        Err(sqlx::Error::Database(e)) => e
            .try_downcast::<PgDatabaseError>()
            .expect("a Postgres error"),
        Err(other) => panic!("{sql}\nfailed with a non-database error: {other}"),
    }
}

/// Become `role`, signed in as `subject` when one is given, as PostgREST does per request.
fn as_caller(role: &str, subject: Option<&str>) -> String {
    let claims = match subject {
        Some(sub) => serde_json::json!({ "sub": sub, "role": role }),
        None => serde_json::json!({ "role": role }),
    };
    format!(
        "RESET ROLE; SELECT set_config('request.jwt.claims', '{}', false); SET ROLE {role};",
        claims
    )
}

async fn scalar(db: &mut PgConnection, sql: &str) -> Option<String> {
    sqlx::query_scalar::<_, Option<String>>(sql)
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|e| panic!("{sql}\nfailed: {e}"))
}

async fn count(db: &mut PgConnection, sql: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|e| panic!("{sql}\nfailed: {e}"))
}

/// The labels of the interface's versions, oldest first.
async fn labels(db: &mut PgConnection) -> Vec<String> {
    sqlx::query_scalar(&format!(
        "SELECT major || '.' || minor || '.' || patch FROM public.interface_versions \
         WHERE record_id = '{IFACE}' ORDER BY version"
    ))
    .fetch_all(&mut *db)
    .await
    .expect("read the labels")
}

/// Push the fixture, then seed two organisations and an interface in the first, as the owner.
async fn seeded(pool: &sqlx::PgPool) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    common::push(pool, &ast_of(&fixture()))
        .await
        .expect("the write rules fixture must push to a real database");
    let mut db = pool.acquire().await.expect("one connection");
    ok(
        &mut db,
        &format!(
            "INSERT INTO public.organization (id, name) VALUES ('{ORG_A}', 'A'), ('{ORG_B}', 'B');
             INSERT INTO public.interface (id, organization_id, name, created_by)
               VALUES ('{IFACE}', '{ORG_A}', 'first', '{USER_1}'),
                      ('{IFACE_B}', '{ORG_B}', 'other', '{USER_1}'),
                      ('{IFACE_A2}', '{ORG_A}', 'sibling', '{USER_1}');
             GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role;"
        ),
    )
    .await;
    db
}

fn assert_immutable_refusal(e: &PgDatabaseError, table: &str, column: &str) {
    assert_eq!(e.code(), "42501", "{e:?}");
    assert_eq!(
        e.message(),
        format!(
            "column \"{column}\" of \"public.{table}\" cannot be changed after the row is created"
        )
    );
    assert_eq!(
        e.detail(),
        Some(
            format!(r#"{{"code":"immutable_column","table":"{table}","column":"{column}"}}"#)
                .as_str()
        )
    );
    assert_eq!(e.schema(), Some("public"));
    assert_eq!(e.table(), Some(table));
    assert_eq!(e.column(), Some(column));
}

// ─── Immutable ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_immutable_column_is_refused_for_every_caller() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        let change = format!("UPDATE public.interface SET organization_id = '{ORG_B}' WHERE id = '{IFACE}'");
        for caller in [
            as_caller("authenticated", Some(USER_1)),
            as_caller("service_role", None),
            "RESET ROLE;".to_string(),
        ] {
            ok(&mut db, &caller).await;
            let e = refused(&mut db, &change).await;
            assert_immutable_refusal(&e, "interface", "organization_id");
        }
        // Replication mode skips ordinary triggers; this one is ENABLE ALWAYS.
        ok(&mut db, "RESET ROLE; SET session_replication_role = replica;").await;
        let e = refused(&mut db, &change).await;
        assert_immutable_refusal(&e, "interface", "organization_id");
        ok(&mut db, "SET session_replication_role = origin;").await;

        // Sending the stored value back is not a change.
        ok(&mut db, &as_caller("authenticated", Some(USER_1))).await;
        ok(
            &mut db,
            &format!("UPDATE public.interface SET organization_id = '{ORG_A}', name = 'same org' WHERE id = '{IFACE}'"),
        )
        .await;
        // CreatedBy is immutable too.
        let e = refused(
            &mut db,
            &format!("UPDATE public.interface SET created_by = '{USER_2}' WHERE id = '{IFACE}'"),
        )
        .await;
        assert_immutable_refusal(&e, "interface", "created_by");
    })
    .await;
}

// ─── Stamps ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn stamps_record_the_signed_in_user_and_keep_the_sent_value_without_one() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        const NEW: &str = "cccccccc-0000-0000-0000-000000000001";
        ok(&mut db, &as_caller("authenticated", Some(USER_1))).await;
        ok(
            &mut db,
            &format!(
                "INSERT INTO public.interface (id, organization_id, name, created_by, updated_by)
                   VALUES ('{NEW}', '{ORG_A}', 'stamped', '{USER_2}', '{USER_2}')"
            ),
        )
        .await;
        let who = |col: &str| format!("SELECT {col}::text FROM public.interface WHERE id = '{NEW}'");
        assert_eq!(scalar(&mut db, &who("created_by")).await.as_deref(), Some(USER_1));
        assert_eq!(scalar(&mut db, &who("updated_by")).await.as_deref(), Some(USER_1));

        ok(&mut db, &as_caller("authenticated", Some(USER_3))).await;
        ok(
            &mut db,
            &format!("UPDATE public.interface SET name = 'edited', updated_by = '{USER_2}' WHERE id = '{NEW}'"),
        )
        .await;
        assert_eq!(scalar(&mut db, &who("updated_by")).await.as_deref(), Some(USER_3));
        assert_eq!(scalar(&mut db, &who("created_by")).await.as_deref(), Some(USER_1));

        // A job with no signed-in user names who it acts for, and that is kept (D2).
        ok(&mut db, &as_caller("service_role", None)).await;
        ok(
            &mut db,
            &format!("UPDATE public.interface SET name = 'by a job', updated_by = '{USER_2}' WHERE id = '{NEW}'"),
        )
        .await;
        assert_eq!(scalar(&mut db, &who("updated_by")).await.as_deref(), Some(USER_2));
        const JOB: &str = "cccccccc-0000-0000-0000-000000000002";
        ok(
            &mut db,
            &format!(
                "INSERT INTO public.interface (id, organization_id, name, created_by)
                   VALUES ('{JOB}', '{ORG_A}', 'job', '{USER_3}')"
            ),
        )
        .await;
        assert_eq!(
            scalar(&mut db, &format!("SELECT created_by::text FROM public.interface WHERE id = '{JOB}'"))
                .await
                .as_deref(),
            Some(USER_3)
        );
        // Nothing sent and nobody signed in: the column's own NOT NULL answers.
        let e = refused(
            &mut db,
            &format!("INSERT INTO public.interface (organization_id, name) VALUES ('{ORG_A}', 'nobody')"),
        )
        .await;
        assert_eq!(e.code(), "23502", "{e:?}");
    })
    .await;
}

// ─── inheritFrom ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_child_takes_its_tenant_from_its_parent_and_cannot_move_tenant() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        const FIELD: &str = "dddddddd-0000-0000-0000-000000000001";
        ok(&mut db, &as_caller("authenticated", Some(USER_1))).await;
        // Sent nothing, and sent the wrong tenant: both take the parent's.
        ok(
            &mut db,
            &format!(
                "INSERT INTO public.interface_field (id, interface_id, name) VALUES ('{FIELD}', '{IFACE}', 'a');
                 INSERT INTO public.interface_field (interface_id, organization_id, name)
                   VALUES ('{IFACE}', '{ORG_B}', 'b');"
            ),
        )
        .await;
        assert_eq!(
            count(
                &mut db,
                &format!("SELECT count(*) FROM public.interface_field WHERE organization_id = '{ORG_A}'")
            )
            .await,
            2
        );
        // Moving to a parent in another tenant is refused; to one in the same tenant is not.
        let e = refused(
            &mut db,
            &format!("UPDATE public.interface_field SET interface_id = '{IFACE_B}' WHERE id = '{FIELD}'"),
        )
        .await;
        assert_eq!(e.code(), "42501");
        assert_eq!(
            e.message(),
            "column \"organization_id\" of \"public.interface_field\" must match the row \"interface_id\" points at"
        );
        assert_eq!(
            e.detail(),
            Some(r#"{"code":"inherit_mismatch","table":"interface_field","column":"organization_id"}"#)
        );
        assert_eq!(e.column(), Some("organization_id"));
        ok(
            &mut db,
            &format!("UPDATE public.interface_field SET interface_id = '{IFACE_A2}' WHERE id = '{FIELD}'"),
        )
        .await;
        // And the tenant itself is fixed.
        let e = refused(
            &mut db,
            &format!("UPDATE public.interface_field SET organization_id = '{ORG_B}' WHERE id = '{FIELD}'"),
        )
        .await;
        assert_immutable_refusal(&e, "interface_field", "organization_id");
    })
    .await;
}

// ─── A key that is also a relation ────────────────────────────────────────────

#[tokio::test]
async fn a_detail_shares_its_parents_key_and_goes_with_it() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        let key: Option<String> = scalar(
            &mut db,
            "SELECT string_agg(a.attname, ',') FROM pg_index i
               JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
              WHERE i.indrelid = 'public.component'::regclass AND i.indisprimary",
        )
        .await;
        assert_eq!(key.as_deref(), Some("id"));
        let columns: Option<String> = scalar(
            &mut db,
            "SELECT string_agg(column_name || ':' || data_type, ',' ORDER BY ordinal_position)
               FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'component'",
        )
        .await;
        assert_eq!(columns.as_deref(), Some("id:uuid,note:text"));
        ok(&mut db, &format!("INSERT INTO public.component (id, note) VALUES ('{IFACE}', 'd')")).await;
        let e = refused(
            &mut db,
            &format!("INSERT INTO public.component (id, note) VALUES ('{ORG_A}', 'no parent')"),
        )
        .await;
        assert_eq!(e.code(), "23503", "{e:?}");
        ok(&mut db, &format!("DELETE FROM public.interface WHERE id = '{IFACE}'")).await;
        assert_eq!(count(&mut db, "SELECT count(*) FROM public.component").await, 0);
    })
    .await;
}

// ─── Aggregate versions ───────────────────────────────────────────────────────

/// One save of the interface and three fields, as a signed-in user, in one transaction.
fn save_with_three_fields(settings: &str) -> String {
    format!(
        "BEGIN;
         {settings}
         UPDATE public.interface SET name = 'saved' WHERE id = '{IFACE}';
         INSERT INTO public.interface_field (interface_id, name, position)
           VALUES ('{IFACE}', 'one', 1), ('{IFACE}', 'two', 2), ('{IFACE}', 'three', 3);
         COMMIT;"
    )
}

async fn versions_of_interface(db: &mut PgConnection) -> i64 {
    count(
        db,
        &format!("SELECT count(*) FROM public.interface_versions WHERE record_id = '{IFACE}'"),
    )
    .await
}

#[tokio::test]
async fn a_save_of_a_record_and_three_children_is_one_version() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        assert_eq!(
            versions_of_interface(&mut db).await,
            1,
            "the insert is version 1"
        );
        assert_eq!(labels(&mut db).await, ["1.0.0"]);
        ok(&mut db, &as_caller("authenticated", Some(USER_1))).await;
        ok(&mut db, &save_with_three_fields("")).await;
        ok(&mut db, "RESET ROLE").await;
        assert_eq!(versions_of_interface(&mut db).await, 2);
        assert_eq!(labels(&mut db).await, ["1.0.0", "1.0.1"]);
        let held = scalar(
            &mut db,
            &format!(
                "SELECT jsonb_array_length(children -> 'fields')::text || ',' || (data ->> 'name')
                   || ',' || created_by::text || ',' || jsonb_typeof(children -> 'detail')
                   FROM public.interface_versions WHERE record_id = '{IFACE}' AND version = 2"
            ),
        )
        .await;
        assert_eq!(
            held.as_deref(),
            Some(format!("3,saved,{USER_1},null").as_str())
        );
    })
    .await;
}

#[tokio::test]
async fn editing_only_a_child_makes_a_version() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        ok(&mut db, &save_with_three_fields("")).await;
        ok(
            &mut db,
            &format!("UPDATE public.interface_field SET name = 'renamed' WHERE interface_id = '{IFACE}' AND position = 2"),
        )
        .await;
        assert_eq!(labels(&mut db).await, ["1.0.0", "1.0.1", "1.0.2"]);
        // A detail row (hasOne) counts too, and is held as an object.
        ok(&mut db, &format!("INSERT INTO public.component (id, note) VALUES ('{IFACE}', 'd')")).await;
        assert_eq!(labels(&mut db).await.len(), 4);
        let detail = scalar(
            &mut db,
            &format!(
                "SELECT children -> 'detail' ->> 'note' FROM public.interface_versions
                  WHERE record_id = '{IFACE}' ORDER BY version DESC LIMIT 1"
            ),
        )
        .await;
        assert_eq!(detail.as_deref(), Some("d"));
    })
    .await;
}

#[tokio::test]
async fn the_bump_and_summary_are_recorded_from_settings_or_headers() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        ok(
            &mut db,
            &save_with_three_fields(
                "SELECT set_config('supatype.version_bump', 'minor', true),
                        set_config('supatype.change_summary', 'Three fields', true);",
            ),
        )
        .await;
        // As PostgREST passes them: lower-case headers, no setting. The summary header is base64 of
        // the UTF-8 text, so it can hold a line break and any character.
        ok(
            &mut db,
            &format!(
                "BEGIN;
                 SELECT set_config('request.headers',
                   '{{\"supatype-version-bump\": \"major\", \"supatype-change-summary\": \"{REST_SUMMARY}\"}}', true);
                 UPDATE public.interface SET name = 'via rest' WHERE id = '{IFACE}';
                 COMMIT;"
            ),
        )
        .await;
        ok(&mut db, &format!("UPDATE public.interface SET name = 'plain' WHERE id = '{IFACE}'")).await;
        assert_eq!(labels(&mut db).await, ["1.0.0", "1.1.0", "2.0.0", "2.0.1"]);
        let summaries: Vec<Option<String>> = sqlx::query_scalar(&format!(
            "SELECT change_summary FROM public.interface_versions WHERE record_id = '{IFACE}' ORDER BY version"
        ))
        .fetch_all(&mut *db)
        .await
        .expect("summaries");
        assert_eq!(
            summaries,
            [None, Some("Three fields".into()), Some("From REST\nwith a caf\u{e9}".into()), None]
        );
        let e = refused(
            &mut db,
            &format!(
                "BEGIN; SELECT set_config('supatype.version_bump', 'huge', true);
                 UPDATE public.interface SET name = 'x' WHERE id = '{IFACE}'; COMMIT;"
            ),
        )
        .await;
        assert_eq!((e.code(), e.message()), ("22023", "invalid_version_bump"));
        let long = "x".repeat(2001);
        let e = refused(
            &mut db,
            &format!(
                "BEGIN; SELECT set_config('supatype.change_summary', '{long}', true);
                 UPDATE public.interface SET name = 'x' WHERE id = '{IFACE}'; COMMIT;"
            ),
        )
        .await;
        assert_eq!((e.code(), e.message()), ("22023", "change_summary_too_long"));
        let e = refused(
            &mut db,
            &format!(
                "BEGIN;
                 SELECT set_config('request.headers', '{{\"supatype-change-summary\": \"not base64!\"}}', true);
                 UPDATE public.interface SET name = 'x' WHERE id = '{IFACE}'; COMMIT;"
            ),
        )
        .await;
        assert_eq!((e.code(), e.message()), ("22023", "invalid_change_summary"));
    })
    .await;
}

#[tokio::test]
async fn a_stale_expected_version_rolls_back_the_whole_save() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        ok(&mut db, &save_with_three_fields("")).await; // now 1.0.1
        let before = versions_of_interface(&mut db).await;
        let e = refused(
            &mut db,
            &save_with_three_fields("SELECT set_config('supatype.expected_version', '1.0.0', true);")
                .replace("'saved'", "'stale'"),
        )
        .await;
        assert_eq!(e.code(), "PT409");
        assert_eq!(e.message(), "version_conflict");
        assert_eq!(
            e.detail(),
            Some(
                format!(r#"{{"code":"version_conflict","table":"interface","key":"{IFACE}","expected":"1.0.0","current":"1.0.1"}}"#)
                    .as_str()
            )
        );
        assert_eq!(e.hint(), Some("Read the record again and apply the change to the current version."));
        assert_eq!(versions_of_interface(&mut db).await, before);
        assert_eq!(
            scalar(&mut db, &format!("SELECT name FROM public.interface WHERE id = '{IFACE}'")).await.as_deref(),
            Some("saved")
        );
        assert_eq!(
            count(&mut db, &format!("SELECT count(*) FROM public.interface_field WHERE interface_id = '{IFACE}'")).await,
            3
        );
        // A children-only edit is checked too, through the header form.
        let e = refused(
            &mut db,
            &format!(
                "BEGIN;
                 SELECT set_config('request.headers', '{{\"supatype-expected-version\": \"1.0.0\"}}', true);
                 UPDATE public.interface_field SET name = 'stale' WHERE interface_id = '{IFACE}';
                 COMMIT;"
            ),
        )
        .await;
        assert_eq!(e.code(), "PT409");
        // The current version passes, by label or by number.
        ok(
            &mut db,
            &format!(
                "BEGIN; SELECT set_config('supatype.expected_version', '1.0.1', true);
                 UPDATE public.interface_field SET name = 'fresh' WHERE interface_id = '{IFACE}'; COMMIT;
                 BEGIN; SELECT set_config('supatype.expected_version', '3', true);
                 UPDATE public.interface SET name = 'by number' WHERE id = '{IFACE}'; COMMIT;"
            ),
        )
        .await;
        assert_eq!(labels(&mut db).await, ["1.0.0", "1.0.1", "1.0.2", "1.0.3"]);
        let e = refused(
            &mut db,
            &format!(
                "BEGIN; SELECT set_config('supatype.expected_version', 'v1', true);
                 UPDATE public.interface SET name = 'x' WHERE id = '{IFACE}'; COMMIT;"
            ),
        )
        .await;
        assert_eq!((e.code(), e.message()), ("22023", "invalid_expected_version"));
    })
    .await;
}

#[tokio::test]
async fn restoring_brings_back_the_children_and_is_itself_a_new_version() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        // A version is read back through its SELECT policy, which admits the user who made it.
        ok(&mut db, &as_caller("authenticated", Some(USER_1))).await;
        ok(&mut db, &format!("INSERT INTO public.component (id, note) VALUES ('{IFACE}', 'first detail')")).await; // 1.0.1
        ok(&mut db, &save_with_three_fields("")).await; // 1.0.2
        ok(
            &mut db,
            &format!(
                "BEGIN;
                 DELETE FROM public.interface_field WHERE interface_id = '{IFACE}' AND position = 1;
                 UPDATE public.interface_field SET name = 'TWO' WHERE interface_id = '{IFACE}' AND position = 2;
                 UPDATE public.component SET note = 'second detail' WHERE id = '{IFACE}';
                 UPDATE public.interface SET name = 'later' WHERE id = '{IFACE}';
                 COMMIT;"
            ),
        )
        .await; // 1.0.3
        ok(&mut db, &as_caller("authenticated", Some(USER_1))).await;
        let answer = scalar(
            &mut db,
            &format!("SELECT supatype.restore_to_version('interface', '{IFACE}', '1.0.2')::text"),
        )
        .await
        .expect("an answer");
        assert!(answer.contains("\"label\": \"1.0.2\""), "{answer}");
        ok(&mut db, "RESET ROLE").await;
        assert_eq!(labels(&mut db).await, ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4"]);
        assert_eq!(
            scalar(&mut db, &format!("SELECT name FROM public.interface WHERE id = '{IFACE}'")).await.as_deref(),
            Some("saved")
        );
        let names = scalar(
            &mut db,
            &format!("SELECT string_agg(name, ',' ORDER BY position) FROM public.interface_field WHERE interface_id = '{IFACE}'"),
        )
        .await;
        assert_eq!(names.as_deref(), Some("one,two,three"));
        assert_eq!(
            scalar(&mut db, &format!("SELECT note FROM public.component WHERE id = '{IFACE}'")).await.as_deref(),
            Some("first detail")
        );
        // A restore with a stale expected version is refused, and changes nothing.
        let e = refused(
            &mut db,
            &format!("SELECT supatype.restore_to_version('interface', '{IFACE}', '1.0.0', '1.0.2')"),
        )
        .await;
        assert_eq!(e.code(), "PT409");
        // `restore_version`, what Studio calls, puts it back the same way on this model.
        ok(&mut db, &format!("SELECT supatype.restore_version('interface', '{IFACE}', 1)")).await;
        assert_eq!(labels(&mut db).await.len(), 6);
        assert_eq!(
            count(&mut db, &format!("SELECT count(*) FROM public.interface_field WHERE interface_id = '{IFACE}'")).await,
            0
        );
        assert_eq!(count(&mut db, "SELECT count(*) FROM public.component").await, 0);
    })
    .await;
}

#[tokio::test]
async fn a_diff_lists_changed_fields_and_added_removed_and_changed_children() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        ok(&mut db, &save_with_three_fields("")).await; // 1.0.1
        ok(
            &mut db,
            &format!(
                "BEGIN;
                 DELETE FROM public.interface_field WHERE interface_id = '{IFACE}' AND position = 1;
                 UPDATE public.interface_field SET name = 'TWO' WHERE interface_id = '{IFACE}' AND position = 2;
                 INSERT INTO public.interface_field (interface_id, name, position) VALUES ('{IFACE}', 'four', 4);
                 UPDATE public.interface SET name = 'diffed' WHERE id = '{IFACE}';
                 COMMIT;"
            ),
        )
        .await; // 1.0.2
        let diff: serde_json::Value = sqlx::query_scalar(&format!(
            "SELECT supatype.diff_versions('interface', '{IFACE}', '1.0.1', '1.0.2')"
        ))
        .fetch_one(&mut *db)
        .await
        .expect("diff");
        assert_eq!(diff["from"], "1.0.1");
        assert_eq!(diff["to"], "1.0.2");
        let fields = diff["fields"].as_array().expect("fields");
        assert_eq!(fields.len(), 1, "{diff}");
        assert_eq!(fields[0], serde_json::json!({ "field": "name", "from": "saved", "to": "diffed" }));
        let children = &diff["children"]["fields"];
        assert_eq!(children["added"].as_array().map(Vec::len), Some(1), "{diff}");
        assert_eq!(children["added"][0]["name"], "four");
        assert_eq!(children["removed"][0]["name"], "one");
        assert_eq!(children["changed"].as_array().map(Vec::len), Some(1), "{diff}");
        assert_eq!(
            children["changed"][0]["fields"],
            serde_json::json!([{ "field": "name", "from": "two", "to": "TWO" }])
        );
        let detail = &diff["children"]["detail"];
        assert_eq!(detail, &serde_json::json!({ "added": [], "removed": [], "changed": [] }));
        // The list and one version, as the app reads them.
        let list: serde_json::Value = sqlx::query_scalar(&format!(
            "SELECT supatype.list_versions('interface', '{IFACE}')"
        ))
        .fetch_one(&mut *db)
        .await
        .expect("list");
        assert_eq!(list[0]["label"], "1.0.2");
        assert_eq!(list.as_array().map(Vec::len), Some(3));
        // What a form sends back as its expected version, and nothing for a record that is not there.
        let current: Option<serde_json::Value> = sqlx::query_scalar(&format!(
            "SELECT supatype.current_version('interface', '{IFACE}')"
        ))
        .fetch_one(&mut *db)
        .await
        .expect("current");
        assert_eq!(current, Some(serde_json::json!({ "version": 3, "label": "1.0.2" })));
        let missing: Option<serde_json::Value> = sqlx::query_scalar(&format!(
            "SELECT supatype.current_version('interface', '{ORG_A}')"
        ))
        .fetch_one(&mut *db)
        .await
        .expect("current of nothing");
        assert_eq!(missing, None);
        let one: serde_json::Value = sqlx::query_scalar(&format!(
            "SELECT supatype.get_version('interface', '{IFACE}', '2')"
        ))
        .fetch_one(&mut *db)
        .await
        .expect("get");
        assert_eq!(one["label"], "1.0.1");
        assert_eq!(one["children"]["fields"].as_array().map(Vec::len), Some(3));
    })
    .await;
}

#[tokio::test]
async fn pruning_keeps_the_newest_versions_of_an_aggregate_model() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        for n in 0..7 {
            ok(
                &mut db,
                &format!("UPDATE public.interface SET name = 'v{n}' WHERE id = '{IFACE}'"),
            )
            .await;
        }
        assert_eq!(versions_of_interface(&mut db).await, 8);
        ok(&mut db, "SELECT _supatype.prune_versions()").await;
        assert_eq!(versions_of_interface(&mut db).await, 5, "keep: 5");
        assert_eq!(
            labels(&mut db).await.first().map(String::as_str),
            Some("1.0.3")
        );
        // The next version still follows the newest.
        ok(
            &mut db,
            &format!("UPDATE public.interface SET name = 'after' WHERE id = '{IFACE}'"),
        )
        .await;
        assert_eq!(
            labels(&mut db).await.last().map(String::as_str),
            Some("1.0.8")
        );
    })
    .await;
}

// ─── The schema changing under them ───────────────────────────────────────────

/// The fixture with `edit` applied to its model `name`.
fn edited(name: &str, edit: impl FnOnce(&mut serde_json::Value)) -> SchemaAst {
    let mut doc = fixture();
    let model = doc["models"]
        .as_array_mut()
        .and_then(|models| models.iter_mut().find(|m| m["name"] == name))
        .expect("the model");
    edit(model);
    ast_of(&doc)
}

#[tokio::test]
async fn a_versioned_table_gaining_labels_is_backfilled_and_losing_them_still_takes_versions() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        const NOTE: &str = "eeeeeeee-0000-0000-0000-000000000001";
        ok(&mut db, &format!("INSERT INTO public.ledger (id, note) VALUES ('{NOTE}', 'a')")).await;
        for n in ["b", "c"] {
            ok(&mut db, &format!("UPDATE public.ledger SET note = '{n}' WHERE id = '{NOTE}'")).await;
        }
        let labelled = edited("Ledger", |m| {
            m["options"]["versions"]["labels"] = "semver".into();
        });
        common::push(&pool, &labelled).await.expect("push labels onto the ledger");
        let ledger_labels = format!(
            "SELECT string_agg(major || '.' || minor || '.' || patch, ',' ORDER BY version)
               FROM public.ledger_versions WHERE record_id = '{NOTE}'"
        );
        assert_eq!(scalar(&mut db, &ledger_labels).await.as_deref(), Some("1.0.0,1.0.1,1.0.2"));
        ok(&mut db, &format!("UPDATE public.ledger SET note = 'd' WHERE id = '{NOTE}'")).await;
        assert_eq!(scalar(&mut db, &ledger_labels).await.as_deref(), Some("1.0.0,1.0.1,1.0.2,1.0.3"));

        common::push(&pool, &ast_of(&fixture())).await.expect("push the labels away");
        ok(&mut db, &format!("UPDATE public.ledger SET note = 'e' WHERE id = '{NOTE}'")).await;
        assert_eq!(
            count(&mut db, &format!("SELECT count(*) FROM public.ledger_versions WHERE record_id = '{NOTE}'")).await,
            5
        );
        // One version per write again, not per transaction.
        ok(&mut db, &format!("BEGIN; UPDATE public.ledger SET note = 'f' WHERE id = '{NOTE}'; UPDATE public.ledger SET note = 'g' WHERE id = '{NOTE}'; COMMIT;")).await;
        assert_eq!(
            count(&mut db, &format!("SELECT count(*) FROM public.ledger_versions WHERE record_id = '{NOTE}'")).await,
            7
        );
    })
    .await;
}

#[tokio::test]
async fn removing_a_rule_from_the_schema_drops_its_trigger() {
    common::with_integration_pool(|pool| async move {
        let mut db = seeded(&pool).await;
        let triggers = |table: &str| {
            format!(
                "SELECT string_agg(tgname, ',' ORDER BY tgname) FROM pg_trigger
                  WHERE tgrelid = 'public.{table}'::regclass AND NOT tgisinternal"
            )
        };
        let before = scalar(&mut db, &triggers("interface_field"))
            .await
            .unwrap_or_default();
        assert!(
            before.contains("interface_field_interface_versions"),
            "{before}"
        );
        assert!(
            before.contains("interface_field_write_3_immutable"),
            "{before}"
        );
        let plain = edited("Interface", |m| {
            m["options"]["versions"]["include"] = serde_json::json!(["detail"]);
            m["fields"]["organization"]["annotations"]["db"]
                .as_object_mut()
                .expect("db")
                .remove("immutable");
        });
        common::push(&pool, &plain)
            .await
            .expect("push without the rules");
        let after = scalar(&mut db, &triggers("interface_field"))
            .await
            .unwrap_or_default();
        assert!(
            !after.contains("interface_field_interface_versions"),
            "{after}"
        );
        let on_interface = scalar(&mut db, &triggers("interface"))
            .await
            .unwrap_or_default();
        assert!(
            on_interface.contains("interface_write_3_immutable"),
            "created_by is still fixed: {on_interface}"
        );
        ok(
            &mut db,
            &format!(
                "UPDATE public.interface SET organization_id = '{ORG_B}' WHERE id = '{IFACE}'"
            ),
        )
        .await;
        // A second push of the same schema changes nothing.
        let outcome = common::push(&pool, &plain).await.expect("push again");
        let _ = outcome;
        let again = scalar(&mut db, &triggers("interface_field"))
            .await
            .unwrap_or_default();
        assert_eq!(after, again);
    })
    .await;
}

// ─── What Studio is told ──────────────────────────────────────────────────────

#[test]
fn the_admin_document_marks_every_field_the_database_fixes_after_create() {
    let config = supatype_engine::generator::typescript::admin::generate(&ast_of(&fixture()))
        .expect("admin config generates");
    let immutable = |model: &str| -> Vec<String> {
        let models = config["models"].as_array().expect("models");
        let found = models
            .iter()
            .find(|m| m["name"] == model)
            .expect("the model");
        let fields = found["fields"].as_array().expect("fields");
        fields
            .iter()
            .filter(|f| f["immutable"] == true)
            .map(|f| f["name"].as_str().expect("a name").to_string())
            .collect()
    };
    assert_eq!(immutable("Interface"), ["organization_id", "created_by"]);
    assert_eq!(immutable("InterfaceField"), ["organization_id"]);
    assert!(immutable("Ledger").is_empty());
}
