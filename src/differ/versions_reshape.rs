//! A versioned model whose key changed shape while its snapshot table exists.
//!
//! The snapshot table names a record by `record_id`, or by a `record_<column>` for each column of a
//! composite key. When the model's key stops matching those columns (one field becoming several,
//! several becoming one, or a key column changing type) the old versions are named by a key the
//! model no longer has, and cannot be moved to the new one safely.
//!
//! With no rows the table is simply made again. With rows the push is refused, naming what would be
//! lost, unless `force` says to start each record again at version 1 from its live row.

use serde::{Deserialize, Serialize};

use super::{DiffOutput, Operation, Risk};
use crate::introspector::tables::DbTable;
use crate::parser::ast::ModelAst;

/// The prefix every snapshot column that names a record carries.
const RECORD_PREFIX: &str = "record_";

/// What a snapshot table holds, counted when the push is planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub versions: i64,
    /// Versions never published, which no live row holds.
    pub drafts: i64,
}

/// One versioned model whose snapshot table has to be made again for a new key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionsReshape {
    pub model: String,
    pub table: String,
    pub versions_table: String,
    /// The snapshot table's record columns now, as `(column, type)`.
    pub from: Vec<(String, String)>,
    /// The record columns the model's key calls for.
    pub to: Vec<(String, String)>,
    /// What the table holds, once the plan has counted it.
    #[serde(default)]
    pub held: Option<Held>,
}

impl VersionsReshape {
    /// Whether the push has to be refused without `force`: the table holds versions.
    pub fn refuses(&self) -> bool {
        self.held.is_some_and(|h| h.versions > 0)
    }

    /// The refusal, worded for the key the model had and the key it has.
    pub fn message(&self) -> String {
        let held = self.held.unwrap_or(Held {
            versions: 0,
            drafts: 0,
        });
        let (from, to) = self.key_texts();
        format!(
            "{}'s key changes from ({from}) to ({to}), and {vt} holds {} versions ({} of them \
             unpublished drafts) named by the old key. A version cannot be moved to the new key \
             safely, so nothing was applied. To discard this history and start each record again \
             at version 1 from its live row, push with --force; unpublished drafts are lost. To \
             keep it, copy {vt} first.",
            self.model,
            held.versions,
            held.drafts,
            vt = self.versions_table,
        )
    }

    /// The old and the new key as text: names alone, or names with types when only a type moved.
    fn key_texts(&self) -> (String, String) {
        let names = |cols: &[(String, String)]| -> Vec<String> {
            cols.iter().map(|(c, _)| key_name(c)).collect()
        };
        if names(&self.from) != names(&self.to) {
            return (names(&self.from).join(", "), names(&self.to).join(", "));
        }
        let typed = |cols: &[(String, String)]| -> String {
            cols.iter()
                .map(|(c, t)| format!("{} {}", key_name(c), spelled(t)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        (typed(&self.from), typed(&self.to))
    }

    /// What a push says of it when it will go ahead.
    pub fn warning(&self) -> String {
        let (from, to) = self.key_texts();
        let what = match self.held {
            Some(h) if h.versions > 0 => format!(
                "its {} versions ({} unpublished drafts) are discarded and each record starts \
                 again at version 1 from its live row",
                h.versions, h.drafts
            ),
            _ => "it holds no versions".to_string(),
        };
        format!(
            "{}'s key changes from ({from}) to ({to}), so {} is made again: {what}.",
            self.model, self.versions_table
        )
    }
}

fn key_name(record_column: &str) -> String {
    record_column
        .strip_prefix(RECORD_PREFIX)
        .unwrap_or(record_column)
        .to_string()
}

/// The record columns `model`'s snapshot table should have, as `(column, type)`.
pub fn expected_record_columns(model: &ModelAst) -> Vec<(String, String)> {
    use crate::generator::sql::composite_versions::{composite_key, record_pairs};
    if crate::parser::accessors::primary_key_columns(model).len() > 1 {
        return record_pairs(&composite_key(model))
            .into_iter()
            .map(|(c, t)| (format!("{RECORD_PREFIX}{c}"), t))
            .collect();
    }
    let (_, record_id_type) = super::table_diff::versions_record_id(model);
    vec![("record_id".to_string(), record_id_type)]
}

/// A key type as a person writes it: `integer` for a catalog's `int4` and a declared `INTEGER`.
fn spelled(pg_type: &str) -> String {
    match udt_of(pg_type) {
        Some("int4") => "integer".to_string(),
        Some("int8") => "bigint".to_string(),
        Some("int2") => "smallint".to_string(),
        Some("bpchar") => "char".to_string(),
        _ => pg_type.to_lowercase(),
    }
}

/// The Postgres type a declared key type names, for the few the snapshot's key columns can have.
/// Anything else compares as equal rather than guessing: the table is dropped on a mismatch.
fn udt_of(pg_type: &str) -> Option<&'static str> {
    let lowered = pg_type.to_lowercase();
    match lowered.split('(').next().unwrap_or_default().trim() {
        "text" => Some("text"),
        "uuid" => Some("uuid"),
        "integer" | "int" | "int4" | "serial" => Some("int4"),
        "bigint" | "int8" | "bigserial" => Some("int8"),
        "smallint" | "int2" => Some("int2"),
        "varchar" | "character varying" => Some("varchar"),
        "char" | "character" | "bpchar" => Some("bpchar"),
        _ => None,
    }
}

/// The record columns of `snapshot` as `(column, type)`, in table order.
fn record_columns_of(snapshot: &DbTable) -> Vec<(String, String)> {
    snapshot
        .columns
        .iter()
        .filter(|c| c.name.starts_with(RECORD_PREFIX))
        .map(|c| (c.name.clone(), c.udt_name.clone()))
        .collect()
}

/// Whether `snapshot` names a record by other columns than `expected`, or by one of a type that is
/// plainly another.
fn names_records_otherwise(snapshot: &[(String, String)], expected: &[(String, String)]) -> bool {
    let mut have: Vec<&str> = snapshot.iter().map(|(c, _)| c.as_str()).collect();
    let mut want: Vec<&str> = expected.iter().map(|(c, _)| c.as_str()).collect();
    have.sort_unstable();
    want.sort_unstable();
    if have != want {
        return true;
    }
    expected.iter().any(|(column, declared)| {
        let live = snapshot.iter().find(|(c, _)| c == column).map(|(_, t)| t);
        match (live.and_then(|t| udt_of(t)), udt_of(declared)) {
            (Some(live), Some(declared)) => live != declared,
            _ => false,
        }
    })
}

/// The reshape `model` needs, when its snapshot table `snapshot` no longer fits its key.
pub fn detect(model: &ModelAst, snapshot: &DbTable) -> Option<VersionsReshape> {
    let from = record_columns_of(snapshot);
    if from.is_empty() {
        return None;
    }
    let to = expected_record_columns(model);
    names_records_otherwise(&from, &to).then(|| VersionsReshape {
        model: model.name.clone(),
        table: model.table_name().to_string(),
        versions_table: snapshot.name.clone(),
        from,
        to,
        held: None,
    })
}

/// The reshape of each versioned model of `ast` whose snapshot table `db` holds with another key.
pub fn all(
    ast: &crate::parser::ast::SchemaAst,
    db: &crate::state::database_state::DatabaseState,
) -> Vec<VersionsReshape> {
    crate::generator::sql::versions::versioned_models(ast)
        .into_iter()
        .filter_map(|model| {
            let name = crate::parser::accessors::versions_table_name(model.table_name());
            let snapshot = db.tables.iter().find(|t| t.name == name)?;
            detect(model, snapshot)
        })
        .collect()
}

impl DiffOutput {
    /// Takes what the plan counted in each reshaped snapshot table. A table holding nothing is made
    /// again safely; one holding versions stays destructive, which a push refuses without `force`.
    pub fn count_reshapes(&mut self, counts: &[(String, Held)]) {
        for reshape in &mut self.versions_reshapes {
            reshape.held = counts
                .iter()
                .find(|(table, _)| *table == reshape.versions_table)
                .map(|(_, held)| *held);
        }
        let empty: Vec<&str> = self
            .versions_reshapes
            .iter()
            .filter(|r| r.held.is_some_and(|h| h.versions == 0))
            .map(|r| r.versions_table.as_str())
            .collect();
        for op in &mut self.operations {
            if let Operation::ReshapeVersionsTable {
                versions_table,
                risk,
                ..
            } = op
            {
                if empty.contains(&versions_table.as_str()) {
                    *risk = Risk::Safe;
                }
            }
        }
        let warnings: Vec<String> = self
            .versions_reshapes
            .iter()
            .filter(|r| r.held.is_some())
            .map(VersionsReshape::warning)
            .collect();
        self.warnings.extend(warnings);
        self.summary = super::DiffSummary::of(&self.operations);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cols(names: &[(&str, &str)]) -> Vec<(String, String)> {
        names
            .iter()
            .map(|(c, t)| (c.to_string(), t.to_string()))
            .collect()
    }

    #[test]
    fn one_field_to_two_is_a_different_set_of_columns() {
        let now = cols(&[("record_id", "uuid")]);
        let wanted = cols(&[("record_org", "TEXT"), ("record_seat", "INTEGER")]);
        assert!(names_records_otherwise(&now, &wanted));
        assert!(names_records_otherwise(&wanted, &now));
    }

    #[test]
    fn the_same_columns_of_the_same_types_are_not_a_reshape() {
        let now = cols(&[("record_org", "text"), ("record_seat", "int4")]);
        let wanted = cols(&[("record_seat", "INTEGER"), ("record_org", "TEXT")]);
        assert!(!names_records_otherwise(&now, &wanted));
    }

    #[test]
    fn a_column_of_another_type_is_a_reshape_but_an_unknown_type_is_not() {
        let now = cols(&[("record_seat", "int4")]);
        assert!(names_records_otherwise(
            &now,
            &cols(&[("record_seat", "BIGINT")])
        ));
        assert!(!names_records_otherwise(
            &now,
            &cols(&[("record_seat", "FANCY")])
        ));
    }

    #[test]
    fn the_refusal_names_the_old_and_the_new_key() {
        let reshape = VersionsReshape {
            model: "Membership".into(),
            table: "memberships".into(),
            versions_table: "memberships_versions".into(),
            from: cols(&[("record_id", "uuid")]),
            to: cols(&[("record_org", "TEXT"), ("record_seat", "INTEGER")]),
            held: Some(Held {
                versions: 42,
                drafts: 3,
            }),
        };
        assert_eq!(
            reshape.message(),
            "Membership's key changes from (id) to (org, seat), and memberships_versions holds 42 \
             versions (3 of them unpublished drafts) named by the old key. A version cannot be \
             moved to the new key safely, so nothing was applied. To discard this history and \
             start each record again at version 1 from its live row, push with --force; \
             unpublished drafts are lost. To keep it, copy memberships_versions first."
        );
    }
}
