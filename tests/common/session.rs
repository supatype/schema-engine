//! One connection driven as the callers PostgREST makes: a role, the claims of a signed-in user or
//! none, and batches of SQL whose failure is read back as the Postgres error it was.
//!
//! `request.jwt.claims` and `ROLE` are session settings, so a test that uses these holds one
//! connection for everything after its push rather than a pool.

use sqlx::postgres::PgDatabaseError;
use sqlx::PgConnection;

/// Run `sql` as one batch on `db`, rolling back whatever it left open when it fails, so the
/// connection is usable for the next statement.
pub async fn run(db: &mut PgConnection, sql: &str) -> Result<(), sqlx::Error> {
    let outcome = sqlx::raw_sql(sql).execute(&mut *db).await.map(|_| ());
    if outcome.is_err() {
        sqlx::raw_sql("ROLLBACK").execute(&mut *db).await.ok();
    }
    outcome
}

pub async fn ok(db: &mut PgConnection, sql: &str) {
    if let Err(e) = run(db, sql).await {
        panic!("{sql}\nfailed: {e}");
    }
}

/// The Postgres error `sql` fails with. Panics when it succeeds.
pub async fn refused(db: &mut PgConnection, sql: &str) -> Box<PgDatabaseError> {
    match run(db, sql).await {
        Ok(()) => panic!("{sql}\nsucceeded, and should have been refused"),
        Err(sqlx::Error::Database(e)) => e
            .try_downcast::<PgDatabaseError>()
            .expect("a Postgres error"),
        Err(other) => panic!("{sql}\nfailed with a non-database error: {other}"),
    }
}

/// Become `role`, signed in as `subject` when one is given, as PostgREST does per request.
pub fn as_caller(role: &str, subject: Option<&str>) -> String {
    let claims = match subject {
        Some(sub) => serde_json::json!({ "sub": sub, "role": role }),
        None => serde_json::json!({ "role": role }),
    };
    format!(
        "RESET ROLE; SELECT set_config('request.jwt.claims', '{}', false); SET ROLE {role};",
        claims
    )
}

pub async fn scalar(db: &mut PgConnection, sql: &str) -> Option<String> {
    sqlx::query_scalar::<_, Option<String>>(sql)
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|e| panic!("{sql}\nfailed: {e}"))
}

pub async fn count(db: &mut PgConnection, sql: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|e| panic!("{sql}\nfailed: {e}"))
}
