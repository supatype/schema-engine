//! What a push that turns drafts on does for the rows already there, so the public goes on
//! reading them.
//!
//! * **A `published_at` this push adds** is null on every row, which the documented read rule
//!   (`published_at <= now()`) hides and the baseline records as a draft. Those rows are given
//!   the time of the push. A column that was there already, or one with a value of its own, is
//!   left as it is.
//! * **A model that kept history without drafts** has version rows that say nothing of
//!   publication, so each record reads as never published. The live row becomes its newest
//!   version.
//!
//! Both run inside the push's transaction, before the baseline versions
//! ([`crate::baseline_versions`]). The SQL is [`crate::generator::sql::baseline_versions`]'s.

use anyhow::{Context, Result};
use sqlx::PgConnection;

use crate::backfills::live_name;
use crate::differ::{DiffOutput, Operation};
use crate::generator::sql::baseline_versions::{baseline_models, BaselineModel};
use crate::generator::sql::composite_functions::REGISTRY as COMPOSITE_REGISTRY;
use crate::generator::sql::migration::added_column_filler;
use crate::generator::sql::versions::{DRAFT_SCHEMA, HELPER_SCHEMA, PUBLISHED_AT_COLUMN};
use crate::parser::ast::{declared_default, scalar_of, FieldAst, SchemaAst};
use crate::sql_quote::quote_qualified;

/// A drafts model this push turns drafts on for, and what its rows need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftsOn {
    /// The model as the push leaves it.
    model: BaselineModel,
    /// The model under the table name the database holds now.
    live: BaselineModel,
    /// The push adds `published_at`, so the rows get one.
    fill: bool,
    /// It kept history without drafts, so the records get the live row as a new version.
    history: bool,
}

impl DraftsOn {
    /// The statements for the migration.
    pub fn statements(&self, schema: &str) -> Vec<String> {
        let mut out = Vec::new();
        if self.fill {
            out.extend(self.model.keep_live_sql(schema));
        }
        if self.history {
            out.extend(self.model.history_sql(schema));
        }
        out
    }
}

/// The drafts models of `ast` whose drafts this push turns on over rows, each said in `diff`'s
/// warnings.
pub async fn plan(
    conn: &mut PgConnection,
    ast: &SchemaAst,
    diff: &mut DiffOutput,
    schema: &str,
) -> Result<Vec<DraftsOn>> {
    let mut out = Vec::new();
    for model in baseline_models(ast) {
        let Some(found) = turned_on(conn, ast, diff, schema, model).await? else {
            continue;
        };
        diff.warnings.extend(messages(conn, &found, schema).await?);
        out.push(found);
    }
    Ok(out)
}

/// `model`, when its table is there already and it needs something of this push.
///
/// The two halves ask different things: a column is filled unless drafts had their view already,
/// and a version is appended only where the registry says history was kept without drafts, so a
/// view dropped by hand never puts a live row over a pending draft.
async fn turned_on(
    conn: &mut PgConnection,
    ast: &SchemaAst,
    diff: &DiffOutput,
    schema: &str,
    model: BaselineModel,
) -> Result<Option<DraftsOn>> {
    let old = live_name(diff, &model.table);
    let live = model.under(old);
    let fill =
        adds_published_at(diff, ast, &model.table) && !exists(conn, DRAFT_SCHEMA, old).await?;
    let history = !diff.remakes(&model.versions_table) && kept_history(conn, schema, &live).await?;
    let wanted = (fill || history) && !made_by(diff, &model.table);
    if !wanted || !exists(conn, schema, old).await? {
        return Ok(None);
    }
    Ok(Some(DraftsOn {
        model,
        live,
        fill,
        history,
    }))
}

async fn exists(conn: &mut PgConnection, schema: &str, relation: &str) -> Result<bool> {
    crate::db::relation_exists(conn, &quote_qualified(schema, relation)).await
}

/// Whether the push creates `table`, which then has no rows from before.
fn made_by(diff: &DiffOutput, table: &str) -> bool {
    diff.operations
        .iter()
        .any(|op| matches!(op, Operation::CreateTable { table: t, .. } if t == table))
}

/// Whether the push adds `published_at` to `table` with nothing to put in it.
fn adds_published_at(diff: &DiffOutput, ast: &SchemaAst, table: &str) -> bool {
    diff.operations.iter().any(|op| match op {
        Operation::AddColumn {
            table: t,
            column,
            field,
            ..
        } => t == table && column == PUBLISHED_AT_COLUMN && !fills_itself(ast, t, column, field),
        _ => false,
    })
}

/// Whether `ADD COLUMN` itself puts a value in the rows: a default, an expression or a filler.
fn fills_itself(ast: &SchemaAst, table: &str, column: &str, field: &FieldAst) -> bool {
    declared_default(field).is_some()
        || scalar_of(field).is_some_and(|f| f.generated.is_some())
        || added_column_filler(ast, table, column, field).is_some()
}

/// Whether the last push registered `live` as keeping history without drafts.
async fn kept_history(conn: &mut PgConnection, schema: &str, live: &BaselineModel) -> Result<bool> {
    let registry = if live.composite_key.is_empty() {
        "versioned_models"
    } else {
        COMPOSITE_REGISTRY
    };
    if !exists(conn, HELPER_SCHEMA, registry).await? {
        return Ok(false);
    }
    let sql = format!(
        "SELECT EXISTS (SELECT 1 FROM {} WHERE \"table_name\" = $1 AND \"schema_name\" = $2 \
         AND NOT \"drafts\")",
        quote_qualified(HELPER_SCHEMA, registry)
    );
    sqlx::query_scalar(&sql)
        .bind(&live.table)
        .bind(schema)
        .fetch_one(&mut *conn)
        .await
        .with_context(|| format!("Failed to look up the history of {}", live.table))
}

async fn count(conn: &mut PgConnection, sql: &str, table: &str) -> Result<i64> {
    sqlx::query_scalar(sql)
        .fetch_one(&mut *conn)
        .await
        .with_context(|| format!("Failed to count the rows of {table}"))
}

/// What the plan says of `found`, by the rows the table holds.
async fn messages(conn: &mut PgConnection, found: &DraftsOn, schema: &str) -> Result<Vec<String>> {
    let table = &found.model.table;
    let mut out = Vec::new();
    if found.fill {
        let sql = format!(
            "SELECT count(*) FROM ONLY {}",
            quote_qualified(schema, &found.live.table)
        );
        out.extend(filled_message(table, count(conn, &sql, table).await?));
    }
    if found.history {
        let n = count(conn, &found.live.versioned_count_sql(schema), table).await?;
        if n > 0 {
            out.push(format!(
                "Records of {table} with history ({n}) get the live row as their newest version, \
                 published as it reads."
            ));
        }
    }
    Ok(out)
}

/// What the plan says of the `rows` given a `published_at`, when there are any.
fn filled_message(table: &str, rows: i64) -> Option<String> {
    let said = match rows {
        0 => return None,
        1 => format!("1 row already in {table} stays"),
        n => format!("{n} rows already in {table} stay"),
    };
    Some(format!(
        "{said} published: published_at is set to the time of this push."
    ))
}
