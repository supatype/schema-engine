//! `_supatype.remove_user_studio_membership`, the call the auth server makes when it deletes a user.
//!
//! On Supatype Cloud the auth server's transaction logs in as `supatype_auth_admin`, which is
//! NOSUPERUSER and NOINHERIT and holds nothing in `_supatype`. The raw SQL it used to run against
//! `studio_members` and `studio_audit` was refused at the schema (`permission denied for schema
//! _supatype`), so no user could be deleted. The function does that work as its owner, and the
//! bootstrap grants the role `EXECUTE` and the `USAGE` to find it, nothing more.

mod common;

use sqlx::postgres::PgConnectOptions;
use sqlx::PgPool;
use supatype_engine::state::migration_history::{self, LAST_STUDIO_ADMIN_SQLSTATE};

const ROLE: &str = "supatype_auth_admin";
const ADA: &str = "00000000-0000-0000-0000-00000000000a";
const BOB: &str = "00000000-0000-0000-0000-00000000000b";
const ACTOR: &str = "00000000-0000-0000-0000-0000000000ac";

/// The login role as Cloud creates it, before the engine's bootstrap runs. Created if missing and
/// set to Cloud's attributes either way: roles belong to the cluster, and the image may already
/// provide it with a password of its own.
const MAKE_ROLE: &str = "DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supatype_auth_admin') THEN
        CREATE ROLE supatype_auth_admin;
    END IF;
    ALTER ROLE supatype_auth_admin LOGIN PASSWORD 'auth-admin-pw' NOSUPERUSER NOINHERIT;
END $$;";

/// Held while a test creates or alters a role. Roles belong to the cluster, not to a test's own
/// database, so with `DATABASE_URL` set every test here alters the same `supatype_auth_admin` and
/// two at once fail with `tuple concurrently updated`. An advisory lock would not do: those are
/// keyed by database too.
static ROLE_DDL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs `sql`, which creates or alters a role, one test at a time.
async fn cluster_role_ddl(pool: &PgPool, sql: &str) {
    let _held = ROLE_DDL.lock().await;
    common::exec(pool, sql)
        .await
        .expect("create or alter a role");
}

/// A database with `auth.users` holding Ada, Bob and an actor, the login role present, and the
/// engine's bootstrap run, as a Cloud project is when its auth server deletes a user.
async fn bootstrapped(pool: &PgPool) {
    cluster_role_ddl(pool, MAKE_ROLE).await;
    common::exec(
        pool,
        &format!(
            "CREATE SCHEMA IF NOT EXISTS auth;
             CREATE TABLE IF NOT EXISTS auth.users (id UUID PRIMARY KEY);
             INSERT INTO auth.users (id) VALUES ('{ADA}'), ('{BOB}'), ('{ACTOR}');"
        ),
    )
    .await
    .expect("prepare the database");
    migration_history::bootstrap_internal_state(pool)
        .await
        .expect("bootstrap");
}

/// A pool that logs in as the auth server does on Cloud.
async fn as_auth_admin(pool: &PgPool) -> PgPool {
    let options: PgConnectOptions = (*pool.connect_options())
        .clone()
        .username(ROLE)
        .password("auth-admin-pw");
    PgPool::connect_with(options)
        .await
        .expect("connect as the auth login role")
}

async fn add_member(pool: &PgPool, user: &str, role: &str) {
    common::exec(
        pool,
        &format!(
            "INSERT INTO _supatype.studio_members (user_id, role) VALUES ('{user}', '{role}')"
        ),
    )
    .await
    .expect("add a member");
}

async fn members(pool: &PgPool, user: &str) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT count(*) FROM _supatype.studio_members WHERE user_id = '{user}'"
    ))
    .fetch_one(pool)
    .await
    .expect("count members")
}

/// The `user_deleted` audit rows for `user`, as `(actor_id, role)`.
async fn deletions(pool: &PgPool, user: &str) -> Vec<(Option<String>, Option<String>)> {
    sqlx::query_as(&format!(
        "SELECT actor_id::text, role FROM _supatype.studio_audit
          WHERE action = 'user_deleted' AND target_id = '{user}' ORDER BY id"
    ))
    .fetch_all(pool)
    .await
    .expect("read the audit")
}

async fn remove(pool: &PgPool, user: &str, actor: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT _supatype.remove_user_studio_membership($1::uuid, $2::uuid)")
        .bind(user)
        .bind(actor)
        .execute(pool)
        .await
        .map(|_| ())
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn removes_the_membership_and_audits_it() {
    common::with_integration_pool(|pool| async move {
        bootstrapped(&pool).await;
        add_member(&pool, ADA, "admin").await;
        add_member(&pool, BOB, "editor").await;

        remove(&pool, BOB, Some(ACTOR)).await.expect("remove Bob");

        assert_eq!(members(&pool, BOB).await, 0);
        assert_eq!(members(&pool, ADA).await, 1, "Ada keeps hers");
        assert_eq!(
            deletions(&pool, BOB).await,
            vec![(Some(ACTOR.to_string()), Some("editor".to_string()))]
        );

        // No actor is recorded as none, and a user with no membership leaves no audit row.
        add_member(&pool, BOB, "viewer").await;
        remove(&pool, BOB, None).await.expect("remove Bob again");
        remove(&pool, BOB, None)
            .await
            .expect("nothing left to remove");
        assert_eq!(
            deletions(&pool, BOB).await,
            vec![
                (Some(ACTOR.to_string()), Some("editor".to_string())),
                (None, Some("viewer".to_string())),
            ]
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_the_last_admin_with_its_own_sqlstate() {
    common::with_integration_pool(|pool| async move {
        bootstrapped(&pool).await;
        add_member(&pool, ADA, "admin").await;

        let err = remove(&pool, ADA, Some(ACTOR))
            .await
            .expect_err("the last admin is refused");
        assert_eq!(sqlstate(&err).as_deref(), Some(LAST_STUDIO_ADMIN_SQLSTATE));
        assert_eq!(members(&pool, ADA).await, 1, "nothing was removed");
        assert!(
            deletions(&pool, ADA).await.is_empty(),
            "nothing was audited"
        );

        // With a second admin the first may go.
        add_member(&pool, BOB, "admin").await;
        remove(&pool, ADA, Some(ACTOR)).await.expect("Ada may go");
        assert_eq!(members(&pool, ADA).await, 0);
        let err = remove(&pool, BOB, None).await.expect_err("now Bob is last");
        assert_eq!(sqlstate(&err).as_deref(), Some(LAST_STUDIO_ADMIN_SQLSTATE));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn does_nothing_without_the_tables() {
    common::with_integration_pool(|pool| async move {
        bootstrapped(&pool).await;
        // A project whose tables are gone (or not yet pushed) has nothing to remove.
        common::exec(&pool, "DROP TABLE _supatype.studio_audit")
            .await
            .expect("drop the audit table");
        add_member(&pool, BOB, "editor").await;
        remove(&pool, BOB, None)
            .await
            .expect("no audit table is not an error");
        assert_eq!(members(&pool, BOB).await, 0);

        common::exec(&pool, "DROP TABLE _supatype.studio_members CASCADE")
            .await
            .expect("drop the members table");
        remove(&pool, BOB, None)
            .await
            .expect("no members table is not an error");
    })
    .await;
}

// The regression. The role the auth server logs in as on Cloud holds no rights in `_supatype`:
// the SQL it used to run is refused, and only this function gets it through.
#[tokio::test(flavor = "multi_thread")]
async fn the_cloud_auth_login_role_can_call_it_with_no_table_rights() {
    common::with_integration_pool(|pool| async move {
        bootstrapped(&pool).await;
        add_member(&pool, ADA, "admin").await;
        add_member(&pool, BOB, "editor").await;
        let auth = as_auth_admin(&pool).await;

        let direct = sqlx::query("SELECT count(*) FROM _supatype.studio_members")
            .execute(&auth)
            .await
            .expect_err("the role cannot look at the tables itself");
        assert!(
            direct
                .to_string()
                .contains("permission denied for table studio_members"),
            "got: {direct}"
        );

        remove(&auth, BOB, Some(ACTOR))
            .await
            .expect("the role removes a member through the function");
        assert_eq!(members(&pool, BOB).await, 0);
        assert_eq!(deletions(&pool, BOB).await.len(), 1);

        let err = remove(&auth, ADA, None)
            .await
            .expect_err("and is refused for the last admin");
        assert_eq!(sqlstate(&err).as_deref(), Some(LAST_STUDIO_ADMIN_SQLSTATE));
    })
    .await;
}

// Everyone else is kept out: the function deletes past every grant, so `PUBLIC` must not hold it,
// and a database without the login role (self-host, dev) must still push.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_auth_login_role_may_call_it_and_its_absence_does_not_fail_a_push() {
    common::with_integration_pool(|pool| async move {
        bootstrapped(&pool).await;
        cluster_role_ddl(
            &pool,
            "DO $$ BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'udel_stranger') THEN
                    CREATE ROLE udel_stranger LOGIN PASSWORD 'pw' NOSUPERUSER;
                END IF;
             END $$;",
        )
        .await;
        common::exec(&pool, "GRANT USAGE ON SCHEMA _supatype TO udel_stranger")
            .await
            .expect("give the stranger schema usage");
        let options: PgConnectOptions = (*pool.connect_options())
            .clone()
            .username("udel_stranger")
            .password("pw");
        let stranger = PgPool::connect_with(options).await.expect("connect");
        let err = remove(&stranger, BOB, None)
            .await
            .expect_err("PUBLIC does not hold EXECUTE");
        assert!(
            err.to_string().contains("permission denied for function"),
            "got: {err}"
        );

        // The grants are conditional on the role, so a missing one is not an error.
        let sql = migration_history::grant_remove_user_studio_membership_function_sql();
        assert!(sql.contains("FROM pg_roles WHERE rolname = 'supatype_auth_admin'"));
    })
    .await;
}
