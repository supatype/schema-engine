//! The columns a push adds that give a table's existing rows a filler value.
//!
//! A required field with no default needs a value in every row the table already holds, so the
//! `ADD COLUMN` carries one (`''`, `0`, `false`, the first enum value). It reads as real data
//! afterwards and nothing marks it as made up, so the plan says how many rows get which value and a
//! push needs consent for it, under `backfill:<table>.<column>`. An empty table asks nothing.

use serde::{Deserialize, Serialize};

use super::{DiffOutput, Operation};
use crate::generator::sql::column_conversion::text_to_lexical_jsonb_expr;
use crate::generator::sql::migration::added_column_filler;
use crate::parser::ast::SchemaAst;

/// One added column and what the rows its table already holds get in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Backfill {
    pub table: String,
    pub column: String,
    /// The value as SQL writes it (`''`, `0`, `'draft'`), without a cast.
    pub value: String,
    pub rows: i64,
    /// `rows` is Postgres's estimate rather than a count.
    pub estimated: bool,
}

impl Backfill {
    /// "customers.phone is required and has no default: 3 existing rows get ''".
    pub fn message(&self) -> String {
        let about = if self.estimated { "~" } else { "" };
        let rows = match (self.rows, self.estimated) {
            (1, false) => "row gets",
            _ => "rows get",
        };
        format!(
            "{}.{} is required and has no default: {about}{} existing {rows} {}",
            self.table, self.column, self.rows, self.value
        )
    }
}

/// The refusal of a push that fills rows it was given no consent to fill.
pub fn refusal(backfills: &[Backfill]) -> Option<String> {
    if backfills.is_empty() {
        return None;
    }
    let messages: Vec<String> = backfills.iter().map(Backfill::message).collect();
    Some(format!(
        "{} added column(s) fill existing rows with a placeholder value: {}. Make the field \
         optional or give it a default to choose what those rows hold. Use --force to proceed.",
        messages.len(),
        messages.join("; ")
    ))
}

/// Each column `diff` adds with a filler value, as `(table, column, value)`, whether or not its
/// table holds a row.
pub fn fillers(diff: &DiffOutput, ast: &SchemaAst) -> Vec<(String, String, String)> {
    diff.operations
        .iter()
        .filter_map(|op| match op {
            Operation::AddColumn {
                table,
                column,
                field,
                ..
            } => {
                let sql = added_column_filler(ast, table, column, field)?;
                Some((table.clone(), column.clone(), shown(&sql)))
            }
            _ => None,
        })
        .collect()
}

/// A filler's SQL as a person reads it.
fn shown(sql: &str) -> String {
    if sql == text_to_lexical_jsonb_expr("''") {
        return "an empty document".to_string();
    }
    sql.trim_end_matches("::jsonb").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backfill(rows: i64, estimated: bool) -> Backfill {
        Backfill {
            table: "customers".into(),
            column: "phone".into(),
            value: "''".into(),
            rows,
            estimated,
        }
    }

    #[test]
    fn the_message_counts_rows_and_marks_an_estimate() {
        let said = |rows, estimated| backfill(rows, estimated).message();
        assert!(said(1, false).ends_with(": 1 existing row gets ''"));
        assert!(said(3, false).ends_with(": 3 existing rows get ''"));
        assert!(said(200_000, true).ends_with(": ~200000 existing rows get ''"));
    }

    #[test]
    fn a_filler_is_shown_without_its_cast() {
        assert_eq!(shown("'{}'::jsonb"), "'{}'");
        assert_eq!(
            shown(&text_to_lexical_jsonb_expr("''")),
            "an empty document"
        );
        assert_eq!(shown("0"), "0");
    }
}
