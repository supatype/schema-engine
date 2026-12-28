//! The topics the database has now, and the bodies of the `topics` functions, for the differ. The
//! readers of queue tables and of function bodies serve queues too.
//!
//! A queue table is read from `pg_topics`' own catalog (`topic.topic_config`), and counts as
//! Supatype's only when its comment is the one a push writes. A queue table made by hand in
//! `topics` is never dropped, and never made again.

use crate::generator::sql::topics::{key_from_comment, SCHEMA};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use std::collections::BTreeMap;

/// One queue table Supatype made, as the database holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveTopic {
    /// The snake case name, as `topics.*` calls it (the table's name without `_q`).
    pub name: String,
    pub bands: u32,
    pub retention_seconds: i64,
    pub durability: String,
    /// The key the push that made it declared.
    pub key: Option<String>,
}

/// Whether `pg_topics` is installed and its catalog readable by this connection.
async fn readable(conn: &mut PgConnection) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT pg_catalog.to_regclass('topic.topic_config') IS NOT NULL \
         AND pg_catalog.has_schema_privilege('topic', 'USAGE') \
         AND pg_catalog.has_table_privilege('topic.topic_config', 'SELECT')",
    )
    .fetch_one(&mut *conn)
    .await?)
}

/// A queue table of `pg_topics` that carries a comment, which is how ours are told apart.
pub struct QueueTable {
    /// The table's name without `_q`.
    pub name: String,
    pub bands: u32,
    pub retention_seconds: i64,
    pub durability: String,
    pub comment: String,
}

type QueueRow = (String, i16, i64, String, Option<String>);

/// Each commented queue table in `schema`. Empty when `pg_topics` is not installed.
pub async fn queue_tables(conn: &mut PgConnection, schema: &str) -> Result<Vec<QueueTable>> {
    if !readable(conn).await? {
        return Ok(Vec::new());
    }
    let rows: Vec<QueueRow> = sqlx::query_as(
        "SELECT c.topic, c.band_count, \
                EXTRACT(epoch FROM c.retention_interval)::bigint, \
                c.min_durability, \
                pg_catalog.obj_description(pg_catalog.to_regclass(pg_catalog.format('%I.%I', c.schema_name, c.topic)), 'pg_class') \
         FROM topic.topic_config AS c WHERE c.schema_name = $1 ORDER BY c.topic",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.into_iter().filter_map(queue_table).collect())
}

fn queue_table(row: QueueRow) -> Option<QueueTable> {
    let (queue, bands, retention_seconds, durability, comment) = row;
    Some(QueueTable {
        name: queue.strip_suffix("_q")?.to_string(),
        bands: u32::try_from(bands).ok()?,
        retention_seconds,
        durability,
        comment: comment?,
    })
}

/// Each queue table of ours in the `topics` schema.
pub async fn read(conn: &mut PgConnection) -> Result<Vec<LiveTopic>> {
    let tables = queue_tables(conn, SCHEMA).await?;
    Ok(tables.into_iter().filter_map(live_topic).collect())
}

fn live_topic(table: QueueTable) -> Option<LiveTopic> {
    let key = key_from_comment(&table.comment)?;
    Some(LiveTopic {
        name: table.name,
        bands: table.bands,
        retention_seconds: table.retention_seconds,
        durability: table.durability,
        key,
    })
}

/// Each function of `schema` with its body, which the drift check compares with what
/// the last push rendered. A function a push has not made yet is absent, which is not drift.
pub async fn read_function_sources(
    conn: &mut PgConnection,
    schema: &str,
) -> Result<BTreeMap<String, String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT p.proname::text, p.prosrc \
         FROM pg_catalog.pg_proc p \
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = $1",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.into_iter().collect())
}
