//! Calls that leave the database, hidden from the signed-in roles while a project has SQL tools
//! (decision D5, 2026-12-02; L8 and M2 of the security review).
//!
//! The push's dependency check (`mcp_check`) cannot see a remote call made through dynamic SQL
//! inside a `STABLE` function a tool calls, and a read-only transaction covers only this database.
//! So while any SQL tool exists the engine takes away from the signed-in roles:
//!
//! - `EXECUTE` on the functions of `dblink`, `http` (pgsql-http) and `wrappers`, and on the
//!   `postgres_fdw` handler and validator;
//! - `USAGE` on every foreign server, and `SELECT` on every foreign table.
//!
//! "The signed-in roles" are `anon`, `authenticated` and `PUBLIC` (Postgres grants `EXECUTE` to it
//! by default, so a revoke from the two roles alone would leave the call open), and any group role
//! either of them inherits, since a grant to a group stays usable by its members. Where PUBLIC held
//! a function, `service_role` is granted it by name, so only `anon` and `authenticated` lose it. A
//! grant held by an object's owner or a superuser is left alone.
//!
//! `pg_net` is not covered: it only queues a request, which a tool's read-only transaction already
//! refuses, and a customer's trigger may call `net.http_post` as the invoker.
//!
//! What was done is recorded in `_supatype.remote_call_revokes` (a row per object and grantee, and
//! `+service_role` for a grant the engine added), so removing the last tool puts back exactly what
//! was there. The work is SQL, so the same text runs in a push and in the `sql_down` of the push
//! that added the first tool (or removed the last), and a rollback undoes it too.
//!
//! Run on every push, changed or not, so what an extension adds later is covered.

use anyhow::{Context, Result};
use sqlx::{Executor, PgConnection};

use crate::sql_quote::{do_block, quote_literal};

const RECORD: &str = "_supatype.remote_call_revokes";

/// The record's own grantee for a grant to `service_role` the engine added.
const SERVICE_GRANT: &str = "+service_role";

/// What an earlier engine hid that is no longer hidden: `net.*`, given back on the next push.
const RETIRED: &str = "function LIKE 'net.%'";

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
        .context("Failed to reassert what the signed-in roles may reach outside the database")?;
    Ok(())
}

/// Whether the grantee `g` of an object owned by `owner` is one the revoke takes from: PUBLIC, or a
/// role `anon` or `authenticated` is, or inherits from, that is neither the owner nor a superuser.
fn signed_in(g: &str, owner: &str) -> String {
    let inherits = |role: &str| {
        let role = quote_literal(role);
        format!(
            "CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {role})
                  THEN pg_has_role({role}, {g}, 'USAGE') ELSE false END"
        )
    };
    format!(
        "({g} = 0 OR ({g} <> {owner}
            AND NOT EXISTS (SELECT 1 FROM pg_roles x WHERE x.oid = {g} AND x.rolsuper)
            AND ({} OR {})))",
        inherits("anon"),
        inherits("authenticated")
    )
}

/// The grantee as a name, `PUBLIC` for the pseudo-role.
const GRANTEE_NAME: &str =
    "CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(g.grantee)::text END";

/// The grantee of the record row `r`, as it is written in a `GRANT` or `REVOKE`.
const GRANTEE_SQL: &str =
    "CASE WHEN r.grantee = 'PUBLIC' THEN 'PUBLIC' ELSE quote_ident(r.grantee) END";

/// Revokes what the signed-in roles may not reach outside the database by, grants the functions
/// back to `service_role` where PUBLIC held them, and records all of it. Idempotent. First gives
/// back what an earlier engine hid and this one does not ([`RETIRED`]).
pub fn revoke_sql() -> String {
    let create = format!(
        "CREATE TABLE IF NOT EXISTS {RECORD} (
           function text NOT NULL, grantee text NOT NULL, PRIMARY KEY (function, grantee));"
    );
    let functions = signed_in("g.grantee", "p.proowner");
    let servers = signed_in("g.grantee", "s.srvowner");
    let tables = signed_in("g.grantee", "c.relowner");
    let service = quote_literal(SERVICE_GRANT);
    let body = format!(
        "
DECLARE r record;
BEGIN
  FOR r IN
    SELECT format('%I.%I(%s)', n.nspname, p.proname,
                  (SELECT COALESCE(string_agg(format_type(t, NULL), ', ' ORDER BY o), '')
                     FROM unnest(p.proargtypes) WITH ORDINALITY AS u(t, o))) AS obj,
           {GRANTEE_NAME} AS grantee
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) g ON true
     WHERE g.privilege_type = 'EXECUTE'
       AND {functions}
       AND EXISTS (SELECT 1 FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
                    WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                      AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
                      AND (e.extname IN ('dblink', 'http', 'wrappers')
                           OR (e.extname = 'postgres_fdw'
                               AND p.proname IN ('postgres_fdw_handler',
                                                 'postgres_fdw_validator'))))
  LOOP
    INSERT INTO {RECORD} (function, grantee) VALUES (r.obj, r.grantee) ON CONFLICT DO NOTHING;
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %s', r.obj, {GRANTEE_SQL});
    IF r.grantee = 'PUBLIC'
       AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role')
       AND NOT has_function_privilege('service_role', r.obj, 'EXECUTE') THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO service_role', r.obj);
      INSERT INTO {RECORD} (function, grantee) VALUES (r.obj, {service})
        ON CONFLICT DO NOTHING;
    END IF;
  END LOOP;
  FOR r IN
    SELECT 'server:' || s.srvname AS obj, s.srvname::text AS name, {GRANTEE_NAME} AS grantee
      FROM pg_foreign_server s
      JOIN LATERAL aclexplode(s.srvacl) g ON true
     WHERE g.privilege_type = 'USAGE' AND {servers}
  LOOP
    INSERT INTO {RECORD} (function, grantee) VALUES (r.obj, r.grantee) ON CONFLICT DO NOTHING;
    EXECUTE format('REVOKE USAGE ON FOREIGN SERVER %I FROM %s', r.name, {GRANTEE_SQL});
  END LOOP;
  FOR r IN
    SELECT 'table:' || format('%I.%I', n.nspname, c.relname) AS obj, {GRANTEE_NAME} AS grantee
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN LATERAL aclexplode(c.relacl) g ON true
     WHERE c.relkind = 'f' AND g.privilege_type = 'SELECT' AND {tables}
  LOOP
    INSERT INTO {RECORD} (function, grantee) VALUES (r.obj, r.grantee) ON CONFLICT DO NOTHING;
    EXECUTE format('REVOKE SELECT ON TABLE %s FROM %s', substr(r.obj, 7), {GRANTEE_SQL});
  END LOOP;
END;
"
    );
    format!(
        "{create}\n{}\n{}",
        restore_block(RETIRED, false),
        do_block("remote_calls", &body)
    )
}

/// Puts back what [`revoke_sql`] recorded and forgets the record. With `only_without_tools`, only
/// when no function is left in `supatype_mcp`: the form a rollback uses, which undoes the push that
/// added a tool without restoring what the other tools still need hidden.
pub fn restore_sql(only_without_tools: bool) -> String {
    restore_block("true", only_without_tools)
}

/// The block that puts back the record rows `filter` selects (written for use inside a quoted
/// string, so with its quotes doubled).
fn restore_block(filter: &str, only_without_tools: bool) -> String {
    let guard = if only_without_tools {
        "
  IF to_regnamespace('supatype_mcp') IS NOT NULL AND EXISTS (
       SELECT 1 FROM pg_proc WHERE pronamespace = to_regnamespace('supatype_mcp')) THEN
    RETURN;
  END IF;"
    } else {
        ""
    };
    let record_lit = quote_literal(RECORD);
    let service = quote_literal(SERVICE_GRANT);
    let select = quote_literal(&format!(
        "SELECT function, grantee FROM {RECORD} WHERE {filter} ORDER BY grantee DESC"
    ));
    let delete = quote_literal(&format!("DELETE FROM {RECORD} WHERE {filter}"));
    let body = format!(
        "
DECLARE r record;
BEGIN{guard}
  IF to_regclass({record_lit}) IS NULL THEN
    RETURN;
  END IF;
  FOR r IN EXECUTE {select} LOOP
    IF r.grantee <> {service} AND r.grantee <> 'PUBLIC'
       AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.grantee) THEN
      CONTINUE;
    END IF;
    IF r.function LIKE 'server:%' THEN
      IF EXISTS (SELECT 1 FROM pg_foreign_server WHERE srvname = substr(r.function, 8)) THEN
        EXECUTE format('GRANT USAGE ON FOREIGN SERVER %I TO %s', substr(r.function, 8), {GRANTEE_SQL});
      END IF;
    ELSIF r.function LIKE 'table:%' THEN
      IF to_regclass(substr(r.function, 7)) IS NOT NULL THEN
        EXECUTE format('GRANT SELECT ON TABLE %s TO %s', substr(r.function, 7), {GRANTEE_SQL});
      END IF;
    ELSIF to_regprocedure(r.function) IS NOT NULL THEN
      IF r.grantee = {service} THEN
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM service_role', r.function);
      ELSE
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %s', r.function, {GRANTEE_SQL});
      END IF;
    END IF;
  END LOOP;
  EXECUTE {delete};
END;
"
    );
    do_block("remote_calls", &body)
}
