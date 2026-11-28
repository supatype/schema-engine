use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbTrigger {
    pub table: String,
    pub name: String,
    pub event: String,
    pub timing: String,
    pub function_name: String,
}

pub async fn read(conn: &mut PgConnection, schema: &str) -> Result<Vec<DbTrigger>> {
    // Read from `pg_trigger` rather than `information_schema.triggers`, whose `action_statement` is
    // cut from `pg_get_triggerdef`: that locks the table to deparse a `WHEN` condition (the Studio
    // guard has one), so doctor waited on a table another session held exclusively. The function
    // is named from `pg_proc` instead; no reader uses a trigger's arguments. One row per event,
    // INSERT, DELETE and UPDATE, as the view gives them.
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT c.relname::text, t.tgname::text, e.event,
                CASE WHEN t.tgtype & 2 <> 0 THEN 'BEFORE'
                     WHEN t.tgtype & 64 <> 0 THEN 'INSTEAD OF'
                     ELSE 'AFTER' END,
                'EXECUTE FUNCTION ' || pn.nspname || '.' || p.proname || '()'
         FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_proc p ON p.oid = t.tgfoid
         JOIN pg_namespace pn ON pn.oid = p.pronamespace
         CROSS JOIN (VALUES (4, 'INSERT'), (8, 'DELETE'), (16, 'UPDATE')) AS e(bit, event)
         WHERE n.nspname = $1 AND NOT t.tgisinternal AND t.tgtype & e.bit <> 0
         ORDER BY 1, 2, 3",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(table, name, event, timing, function_name)| DbTrigger {
            table,
            name,
            event,
            timing,
            function_name,
        })
        .collect())
}
