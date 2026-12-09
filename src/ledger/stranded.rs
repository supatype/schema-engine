//! A foreign key we do not manage that this push would strand.
//!
//! Replacing a primary key takes every foreign key that references it down and puts it back, and a
//! key that is not ours is put back exactly as the catalog renders it. When the push also drops a
//! column that key references (a target whose key moves from `id` to `(org, seat)` drops `id`),
//! putting it back cannot work, and Postgres says only that the column does not exist. Refused
//! before anything runs, the key is named so it can be dropped or pointed at the new key.

use super::reconcile::{parse_definition, Action, Plan};
use crate::differ::Operation;
use crate::introspector::fingerprint::ObjectFingerprint;

/// The keys, as `schema.table.name`, that the plan would put back over a column it drops.
pub fn stranded_foreign_keys(
    plan: &Plan,
    fingerprints: &[ObjectFingerprint],
    operations: &[Operation],
) -> Vec<String> {
    let dropped: Vec<(&str, &str)> = operations
        .iter()
        .filter_map(|op| match op {
            Operation::DropColumn { table, column, .. } => Some((table.as_str(), column.as_str())),
            _ => None,
        })
        .collect();
    plan.actions
        .iter()
        .filter_map(|action| match action {
            Action::Rebuild {
                key, status: None, ..
            } => Some(key),
            _ => None,
        })
        .filter(|key| {
            fingerprints
                .iter()
                .find(|fp| {
                    fp.kind == key.kind
                        && fp.schema == key.schema
                        && fp.parent == key.parent
                        && fp.name == key.name
                })
                .is_some_and(|fp| references_a_dropped_column(fp, &dropped))
        })
        .map(|key| key.to_string())
        .collect()
}

fn references_a_dropped_column(fingerprint: &ObjectFingerprint, dropped: &[(&str, &str)]) -> bool {
    let parts = parse_definition(&fingerprint.definition);
    let Some(table) = parts
        .get("references")
        .and_then(|target| target.rsplit_once('.'))
        .map(|(_, table)| table)
    else {
        return false;
    };
    let columns = parts.get("referenced_columns").copied().unwrap_or("");
    columns
        .split(',')
        .any(|column| dropped.contains(&(table, column)))
}
