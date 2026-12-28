//! What the suites check of the functions a push leaves.

use sqlx::PgPool;

/// Every function whose `search_path` does not end in `pg_temp`, and every one that runs as its
/// owner with none. Extensions' functions are theirs, and `pgbouncer` is the database image's.
pub async fn unpinned_functions(admin: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p.oid::regprocedure::text
                || ' [' || COALESCE(array_to_string(p.proconfig, '; '), 'no settings') || ']'
           FROM pg_proc p
           JOIN pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname NOT IN ('information_schema', 'pgbouncer') AND n.nspname !~ '^pg_'
            AND NOT EXISTS (SELECT FROM pg_depend d
                             WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                               AND d.objid = p.oid AND d.deptype = 'e')
            AND COALESCE((SELECT c NOT LIKE '%pg_temp' FROM unnest(p.proconfig) c
                           WHERE c LIKE 'search_path=%'), p.prosecdef)
          ORDER BY 1",
    )
    .fetch_all(admin)
    .await
    .expect("read the functions' settings")
}
