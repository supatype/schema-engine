//! The queues the database has now, for the differ: read as topics are, from `pg_topics`' own
//! catalog, and counted as Supatype's only when the table's comment is the one a push writes.

use super::topics::queue_tables;
use crate::generator::sql::queues::COMMENT_PREFIX;
use crate::parser::queues::SCHEMA;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

/// One queue Supatype made, as the database holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveQueue {
    /// The snake case name, as `queues.*` calls it (the table's name without `_q`).
    pub name: String,
    pub partitions: u32,
    pub retention_seconds: i64,
}

/// Each queue of ours in the `queues` schema. Empty when `pg_topics` is not installed.
pub async fn read(conn: &mut PgConnection) -> Result<Vec<LiveQueue>> {
    let tables = queue_tables(conn, SCHEMA).await?;
    Ok(tables
        .into_iter()
        .filter(|t| t.comment.starts_with(COMMENT_PREFIX))
        .map(|t| LiveQueue {
            name: t.name,
            partitions: t.bands,
            retention_seconds: t.retention_seconds,
        })
        .collect())
}
