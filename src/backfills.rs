//! Counts the rows a push would give a filler value, so the plan can say so and refuse without
//! consent. The rules are [`crate::differ::backfills`]'s.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use sqlx::PgConnection;

use crate::differ::backfills::{fillers, Backfill};
use crate::differ::{DiffOutput, Operation};
use crate::online::TableSize;
use crate::parser::ast::SchemaAst;
use crate::sql_quote::quote_qualified;

/// Rows are counted up to here, and estimated above it: a plan does not scan a large table to say
/// how large it is.
const COUNTED_ROWS: i64 = 100_000;

/// Writes into `diff` each column it adds with a filler value to a table that holds rows, with a
/// warning for each. `sizes` are the tables the database has, by the name `diff` knows them by.
pub async fn plan(
    conn: &mut PgConnection,
    diff: &mut DiffOutput,
    ast: &SchemaAst,
    schema: &str,
    sizes: &BTreeMap<String, TableSize>,
) -> Result<()> {
    let mut counted: BTreeMap<String, (i64, bool)> = BTreeMap::new();
    for (table, column, value) in fillers(diff, ast) {
        // A table the push creates holds no rows.
        let Some(size) = sizes.get(&table) else {
            continue;
        };
        let (rows, estimated) = match counted.get(&table) {
            Some(known) => *known,
            None => {
                let held = rows_of(conn, schema, live_name(diff, &table), size).await?;
                counted.insert(table.clone(), held);
                held
            }
        };
        if rows > 0 {
            let backfill = Backfill {
                table,
                column,
                value,
                rows,
                estimated,
            };
            diff.warnings.push(backfill.message());
            diff.backfills.push(backfill);
        }
    }
    Ok(())
}

/// The name `table` has now, where the push renames it.
pub(crate) fn live_name<'a>(diff: &'a DiffOutput, table: &'a str) -> &'a str {
    diff.operations
        .iter()
        .find_map(|op| match op {
            Operation::RenameTable { from, to, .. } if to == table => Some(from.as_str()),
            _ => None,
        })
        .unwrap_or(table)
}

/// How many rows `table` holds, and whether that is an estimate. A model table forces row security
/// on its owner too, so a role that does not bypass it would count only the rows its policies show;
/// that role, and one that may not read the table, gets the estimate, which takes a table that
/// cannot be shown empty to hold a row.
async fn rows_of(
    conn: &mut PgConnection,
    schema: &str,
    table: &str,
    size: &TableSize,
) -> Result<(i64, bool)> {
    let target = quote_qualified(schema, table);
    let estimate = (size.rows.max(i64::from(size.has_rows)), true);
    let reads_every_row: bool = sqlx::query_scalar(
        "SELECT has_table_privilege($1::regclass, 'SELECT') AND NOT row_security_active($1::regclass)",
    )
    .bind(&target)
    .fetch_one(&mut *conn)
    .await
    .with_context(|| format!("Failed to check whether the rows of {table} can be counted"))?;
    if !reads_every_row {
        return Ok(estimate);
    }
    let rows: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM (SELECT 1 FROM {target} LIMIT {}) held",
        COUNTED_ROWS + 1
    ))
    .fetch_one(&mut *conn)
    .await
    .with_context(|| format!("Failed to count the rows of {table}"))?;
    if rows > COUNTED_ROWS {
        return Ok((estimate.0.max(COUNTED_ROWS), true));
    }
    Ok((rows, false))
}
