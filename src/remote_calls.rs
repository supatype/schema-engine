//! Calls that leave the database, hidden from the signed-in roles while a project has SQL tools
//! (decision D5, 2026-12-02).
//!
//! The push's dependency check (`mcp_check`) cannot see a remote call made through dynamic SQL
//! inside a `STABLE` function a tool calls, and a read-only transaction covers only this database.
//! So while any SQL tool exists the engine revokes `EXECUTE` on the functions that reach outside
//! (`dblink`, the `postgres_fdw` handler and validator, every function in `net`) from `PUBLIC`,
//! `anon` and `authenticated`: PUBLIC too, because Postgres grants it by default and a revoke from
//! the two roles alone would leave the call open. Where PUBLIC held it, `service_role` is granted it
//! by name, so only `anon` and `authenticated` lose it; the owner keeps its rights throughout.
//!
//! What was done is recorded in `_supatype.remote_call_revokes` (a row per function and grantee,
//! and `+service_role` for a grant the engine added), so removing the last tool puts back exactly
//! what was there. The work is SQL, so the same text runs in a push and in the `sql_down` of the
//! push that added the first tool (or removed the last), and a rollback undoes it too.
//!
//! Run on every push, changed or not, so a function an extension adds later is covered.

use anyhow::{Context, Result};
use sqlx::{Executor, PgConnection};

use crate::sql_quote::do_block;

const RECORD: &str = "_supatype.remote_call_revokes";

/// The record's own grantee for a grant to `service_role` the engine added.
const SERVICE_GRANT: &str = "+service_role";

/// Revokes while `has_tools`, restores when there are none and something was revoked.
pub async fn reassert(conn: &mut PgConnection, has_tools: bool) -> Result<()> {
    let sql = if has_tools {
        revoke_sql()
    } else {
        restore_sql(false)
    };
    (&mut *conn)
        .execute(sqlx::raw_sql(&sql))
        .await
        .context("Failed to reassert EXECUTE on the functions that reach outside the database")?;
    Ok(())
}

/// Revokes the remote-call functions from `PUBLIC`, `anon` and `authenticated`, grants them back
/// to `service_role` where PUBLIC held them, and records both. Idempotent.
pub fn revoke_sql() -> String {
    let create = format!(
        "CREATE TABLE IF NOT EXISTS {RECORD} (
           function text NOT NULL, grantee text NOT NULL, PRIMARY KEY (function, grantee));"
    );
    let body = format!(
        "
DECLARE r record;
BEGIN
  FOR r IN
    SELECT format('%I.%I(%s)', n.nspname, p.proname,
                  (SELECT COALESCE(string_agg(format_type(t, NULL), ', ' ORDER BY o), '')
                     FROM unnest(p.proargtypes) WITH ORDINALITY AS u(t, o))) AS fn,
           CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(g.grantee)::text END AS grantee
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) g ON true
     WHERE g.privilege_type = 'EXECUTE'
       AND (g.grantee = 0 OR pg_get_userbyid(g.grantee)::text IN ('anon', 'authenticated'))
       AND (n.nspname = 'net'
            OR EXISTS (SELECT 1 FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
                        WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                          AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
                          AND (e.extname = 'dblink'
                               OR (e.extname = 'postgres_fdw'
                                   AND p.proname IN ('postgres_fdw_handler',
                                                     'postgres_fdw_validator')))))
  LOOP
    INSERT INTO {RECORD} (function, grantee) VALUES (r.fn, r.grantee) ON CONFLICT DO NOTHING;
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %s', r.fn,
                   CASE WHEN r.grantee = 'PUBLIC' THEN 'PUBLIC' ELSE quote_ident(r.grantee) END);
    IF r.grantee = 'PUBLIC'
       AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role')
       AND NOT has_function_privilege('service_role', r.fn, 'EXECUTE') THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO service_role', r.fn);
      INSERT INTO {RECORD} (function, grantee) VALUES (r.fn, '{SERVICE_GRANT}')
        ON CONFLICT DO NOTHING;
    END IF;
  END LOOP;
END;
"
    );
    format!("{create}\n{}", do_block("remote_calls", &body))
}

/// Puts back what [`revoke_sql`] recorded and forgets the record. With `only_without_tools`, only
/// when no function is left in `supatype_mcp`: the form a rollback uses, which undoes the push that
/// added a tool without restoring what the other tools still need hidden.
pub fn restore_sql(only_without_tools: bool) -> String {
    let guard = if only_without_tools {
        "
  IF to_regnamespace('supatype_mcp') IS NOT NULL AND EXISTS (
       SELECT 1 FROM pg_proc WHERE pronamespace = to_regnamespace('supatype_mcp')) THEN
    RETURN;
  END IF;"
    } else {
        ""
    };
    let body = format!(
        "
DECLARE r record;
BEGIN{guard}
  IF to_regclass('{RECORD}') IS NULL THEN
    RETURN;
  END IF;
  FOR r IN EXECUTE 'SELECT function, grantee FROM {RECORD} ORDER BY grantee DESC' LOOP
    IF to_regprocedure(r.function) IS NULL THEN
      CONTINUE;
    END IF;
    IF r.grantee = '{SERVICE_GRANT}' THEN
      EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM service_role', r.function);
    ELSE
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %s', r.function,
                     CASE WHEN r.grantee = 'PUBLIC' THEN 'PUBLIC' ELSE quote_ident(r.grantee) END);
    END IF;
  END LOOP;
  EXECUTE 'DELETE FROM {RECORD} WHERE true';
END;
"
    );
    do_block("remote_calls", &body)
}
