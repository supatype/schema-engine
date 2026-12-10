//! Counts what a snapshot table holds when its model's key changed shape, so the plan can say what
//! a push would lose and refuse it without `force`. The rules are [`crate::differ::versions_reshape`]'s.

use anyhow::{Context, Result};
use sqlx::PgConnection;

use crate::differ::versions_reshape::Held;
use crate::differ::DiffOutput;
use crate::sql_quote::quote_qualified;

/// What each snapshot table `diff` makes again holds on `conn`, written into `diff`.
pub async fn plan(conn: &mut PgConnection, diff: &mut DiffOutput, schema: &str) -> Result<()> {
    let mut counts = Vec::with_capacity(diff.versions_reshapes.len());
    for reshape in &diff.versions_reshapes {
        let sql = format!(
            "SELECT count(*), count(*) FILTER (WHERE \"status\" = 'draft') FROM {}",
            quote_qualified(schema, &reshape.versions_table)
        );
        let (versions, drafts): (i64, i64) = sqlx::query_as(&sql)
            .fetch_one(&mut *conn)
            .await
            .with_context(|| {
                format!("Failed to count the versions in {}", reshape.versions_table)
            })?;
        counts.push((reshape.versions_table.clone(), Held { versions, drafts }));
    }
    diff.count_reshapes(&counts);
    Ok(())
}
