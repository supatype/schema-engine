//! Calls that leave the database, hidden from the signed-in roles while a project has SQL tools
//! (decision D5, 2026-12-02).
//!
//! The push's dependency check (`mcp_check`) cannot see a remote call made through dynamic SQL
//! inside a `STABLE` function a tool calls, and a read-only transaction covers only this database.
//! So while any SQL tool exists the engine revokes `EXECUTE` on the functions that reach outside
//! (`dblink`, the `postgres_fdw` handler and validator, every function in `net`) from `PUBLIC`,
//! `anon` and `authenticated`: PUBLIC too, because Postgres grants it by default and a revoke from
//! the two roles alone would leave the call open. What was revoked is recorded in
//! `_supatype.remote_call_revokes`, so removing the last tool puts exactly that back.
//!
//! Run on every push, changed or not, so a function an extension adds later is covered.

use anyhow::{Context, Result};
use sqlx::{Executor, PgConnection, Row};

use crate::sql_quote::quote_ident;

const RECORD: &str = "_supatype.remote_call_revokes";

/// The roles the revoke covers. `PUBLIC` is the pseudo-role every role belongs to.
const GRANTEES: &[&str] = &["PUBLIC", "anon", "authenticated"];

/// Revokes while `has_tools`, restores when there are none and something was revoked.
pub async fn reassert(conn: &mut PgConnection, has_tools: bool) -> Result<()> {
    if has_tools {
        revoke(conn).await
    } else {
        restore(conn).await
    }
}

async fn revoke(conn: &mut PgConnection) -> Result<()> {
    let create = format!(
        "CREATE TABLE IF NOT EXISTS {RECORD} (
           function text NOT NULL, grantee text NOT NULL, PRIMARY KEY (function, grantee))"
    );
    (&mut *conn)
        .execute(sqlx::raw_sql(&create))
        .await
        .context("Failed to create the record of revoked remote calls")?;
    // Every function that reaches outside, and who holds EXECUTE on it by name or through PUBLIC.
    let held = sqlx::query(
        "SELECT format('%I.%I(%s)', n.nspname, p.proname,
                       (SELECT COALESCE(string_agg(format_type(t, NULL), ', ' ORDER BY o), '')
                          FROM unnest(p.proargtypes) WITH ORDINALITY AS u(t, o))),
                CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(g.grantee)::text END
           FROM pg_proc p
           JOIN pg_namespace n ON n.oid = p.pronamespace
           JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) g ON true
          WHERE g.privilege_type = 'EXECUTE'
            AND (g.grantee = 0 OR pg_get_userbyid(g.grantee)::text = ANY($1))
            AND (n.nspname = 'net'
                 OR EXISTS (SELECT 1 FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
                             WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                               AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
                               AND (e.extname = 'dblink'
                                    OR (e.extname = 'postgres_fdw'
                                        AND p.proname IN ('postgres_fdw_handler',
                                                          'postgres_fdw_validator')))))",
    )
    .bind(
        GRANTEES
            .iter()
            .map(|g| g.to_string())
            .collect::<Vec<String>>(),
    )
    .fetch_all(&mut *conn)
    .await?;
    for row in held {
        let (function, grantee): (String, String) = (row.try_get(0)?, row.try_get(1)?);
        let record = format!(
            "INSERT INTO {RECORD} (function, grantee) VALUES ($1, $2) ON CONFLICT DO NOTHING"
        );
        sqlx::query(&record)
            .bind(function.clone())
            .bind(grantee.clone())
            .execute(&mut *conn)
            .await?;
        let revoke = format!(
            "REVOKE EXECUTE ON FUNCTION {function} FROM {}",
            grantee_sql(&grantee)
        );
        let revoked = (&mut *conn).execute(sqlx::raw_sql(&revoke)).await;
        if let Err(e) = revoked {
            return Err(
                anyhow::Error::from(e).context(format!("Failed to revoke EXECUTE on {function}"))
            );
        }
    }
    Ok(())
}

async fn restore(conn: &mut PgConnection) -> Result<()> {
    let recorded: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
        .bind(RECORD)
        .fetch_one(&mut *conn)
        .await?;
    if recorded.is_none() {
        return Ok(());
    }
    let select = format!("SELECT function, grantee FROM {RECORD}");
    let rows = sqlx::query(&select).fetch_all(&mut *conn).await?;
    for row in rows {
        let (function, grantee): (String, String) = (row.try_get(0)?, row.try_get(1)?);
        // The extension may be gone since: nothing to give back.
        let there: bool = sqlx::query_scalar("SELECT to_regprocedure($1) IS NOT NULL")
            .bind(function.clone())
            .fetch_one(&mut *conn)
            .await?;
        if there {
            let grant = format!(
                "GRANT EXECUTE ON FUNCTION {function} TO {}",
                grantee_sql(&grantee)
            );
            let granted = (&mut *conn).execute(sqlx::raw_sql(&grant)).await;
            if let Err(e) = granted {
                return Err(anyhow::Error::from(e)
                    .context(format!("Failed to restore EXECUTE on {function}")));
            }
        }
    }
    let delete = format!("DELETE FROM {RECORD} WHERE true");
    (&mut *conn).execute(sqlx::raw_sql(&delete)).await?;
    Ok(())
}

fn grantee_sql(grantee: &str) -> String {
    if grantee == "PUBLIC" {
        "PUBLIC".into()
    } else {
        quote_ident(grantee)
    }
}
