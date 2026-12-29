//! The items of a plan that a push refuses without consent, each with a stable key.
//!
//! A blanket `--force` approves whatever the push turns out to need, including what appeared
//! between the caller's plan and the push (rows that made a type change a rewrite of a large
//! table). A caller that approves by key says exactly which items it saw, and a push whose plan,
//! read again under the engine's lock, needs any other, or lacks one, refuses
//! ([`ConsentChanged`]) with nothing applied.
//!
//! A key is `<kind>:<target>`:
//!
//! * a destructive operation: its type and what it names, `drop_column:posts.m`,
//!   `drop_table:posts`, `recreate_column:posts.n`, `reshape_versions_table:posts` (a snapshot
//!   table holding versions, remade for a new key);
//! * a required column that gives a table's existing rows a filler value,
//!   `backfill:<table>.<column>`;
//! * a role that may do more on a table that exists, `widen_access:<table>.<role>.<verb>`, or on one
//!   of its columns, `widen_access:<table>.<column>.<role>.<verb>`;
//! * a rewrite or check of a large table, `rewrite:<table>.<column>`.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::{DiffOutput, Operation, Risk};

/// What a push may do beyond the changes that need no consent: the one decision `--force`,
/// `--consent` and `--consent-none` each make.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Consent {
    /// Refuse every destructive, reshape, backfill, wider-access or large-rewrite item.
    #[default]
    Refuse,
    /// Allow every item, including what appeared after the caller planned (`--force`).
    All,
    /// Allow exactly these items by key. An empty set approves none. A plan that needs any other
    /// item, or lacks one of these, is refused with [`ConsentChanged`].
    Keys(BTreeSet<String>),
}

impl Consent {
    /// The consent a caller's two ways of giving it come to: a blanket `force` or approved keys,
    /// never both.
    pub fn from_flags(force: bool, keys: Option<BTreeSet<String>>) -> anyhow::Result<Consent> {
        match (force, keys) {
            (true, Some(_)) => anyhow::bail!(
                "consent keys and force are two ways to approve the same thing; give one"
            ),
            (true, None) => Ok(Consent::All),
            (false, Some(keys)) => Ok(Consent::Keys(keys)),
            (false, None) => Ok(Consent::Refuse),
        }
    }

    /// `All` when `force`, otherwise `Refuse`: for a caller that has no keys to give.
    pub fn from_force(force: bool) -> Consent {
        if force {
            Consent::All
        } else {
            Consent::Refuse
        }
    }
}

/// The stable name a caller matches a [`ConsentChanged`] refusal on.
pub const CONSENT_CHANGED: &str = "consent_changed";

/// One item that needs consent: its key and what it is, as the plan lists it under `consent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsentItem {
    pub key: String,
    pub message: String,
}

/// A push told which items it may go ahead with, whose plan under the lock needs others, or not
/// some of these. Nothing was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentChanged {
    /// Items the push needs consent for that the caller did not give.
    pub unconsented: Vec<String>,
    /// Items the caller consented to that the push no longer needs.
    pub missing: Vec<String>,
}

impl std::fmt::Display for ConsentChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{CONSENT_CHANGED}: the push needs consent for [{}], which was not given, and consent \
             was given for [{}], which it no longer needs. The database changed after the plan was \
             made, so no migration was applied. Plan it again.",
            self.unconsented.join(", "),
            self.missing.join(", ")
        )
    }
}

impl std::error::Error for ConsentChanged {}

/// `<type>:<target>` for `op`.
fn operation_key(op: &Operation) -> String {
    let (kind, target) = match op {
        Operation::CreateTable { table, .. } => ("create_table", table.clone()),
        Operation::DropTable { table, .. } => ("drop_table", table.clone()),
        Operation::RenameTable { from, to, .. } => ("rename_table", format!("{from}>{to}")),
        Operation::AddColumn { table, column, .. } => ("add_column", format!("{table}.{column}")),
        Operation::DropColumn { table, column, .. } => ("drop_column", format!("{table}.{column}")),
        Operation::RenameColumn {
            table, from, to, ..
        } => ("rename_column", format!("{table}.{from}>{to}")),
        Operation::AlterColumn { table, column, .. } => {
            ("alter_column", format!("{table}.{column}"))
        }
        Operation::RecreateColumn { table, column, .. } => {
            ("recreate_column", format!("{table}.{column}"))
        }
        Operation::AddIndex { table, index, .. } => {
            let name = index.name.clone().unwrap_or_else(|| index.fields.join("+"));
            ("add_index", format!("{table}.{name}"))
        }
        Operation::AddForeignKey {
            table, field_name, ..
        } => ("add_foreign_key", format!("{table}.{field_name}")),
        Operation::AddUniqueConstraint {
            table, constraint, ..
        } => ("add_unique_constraint", format!("{table}.{constraint}")),
        Operation::CreateRlsPolicy { table, policy, .. } => {
            ("create_rls_policy", format!("{table}.{policy}"))
        }
        Operation::CreateJunctionTable { table, .. } => ("create_junction_table", table.clone()),
        Operation::CreateVersionsTable { table, .. } => ("create_versions_table", table.clone()),
        Operation::ReshapeVersionsTable { table, .. } => ("reshape_versions_table", table.clone()),
        Operation::EnableExtension { name, .. } => ("enable_extension", name.clone()),
        Operation::RelocateExtension { name, .. } => ("relocate_extension", name.clone()),
        Operation::RecreateTopic { topic, .. } => ("recreate_topic", topic.clone()),
        Operation::DropTopic { topic, .. } => ("drop_topic", topic.clone()),
        Operation::RebuildQueue { queue, .. } => ("rebuild_queue", queue.clone()),
        Operation::DropQueue { queue, .. } => ("drop_queue", queue.clone()),
    };
    format!("{kind}:{target}")
}

impl DiffOutput {
    /// Every item this diff refuses without consent, in a stable order: what `assert_consent`
    /// refuses, one entry each.
    pub fn consent_items(&self) -> Vec<ConsentItem> {
        let mut items = BTreeMap::new();
        let mut add = |key: String, message: String| {
            items.entry(key).or_insert(message);
        };
        for op in &self.operations {
            if super::risk_of(op) == &Risk::Destructive {
                let key = operation_key(op);
                add(key.clone(), format!("destructive operation {key}"));
            }
        }
        for reshape in self.versions_reshapes.iter().filter(|r| r.refuses()) {
            let key = format!("reshape_versions_table:{}", reshape.table);
            add(key, reshape.message());
        }
        for backfill in &self.backfills {
            add(
                format!("backfill:{}.{}", backfill.table, backfill.column),
                backfill.message(),
            );
        }
        for change in self.access_changes.iter().filter(|c| c.widened) {
            add(change.key(), change.message.clone());
        }
        for rewrite in self.rewrites.iter().filter(|r| r.needs_consent) {
            add(
                format!("rewrite:{}.{}", rewrite.table, rewrite.column),
                rewrite.message(),
            );
        }
        items
            .into_iter()
            .map(|(key, message)| ConsentItem { key, message })
            .collect()
    }

    /// The keys of [`DiffOutput::consent_items`].
    pub fn consent_keys(&self) -> BTreeSet<String> {
        self.consent_items().into_iter().map(|i| i.key).collect()
    }
}

/// Refuses with [`ConsentChanged`] unless `needed`, the keys a plan read under the lock needs
/// consent for, is exactly `consented`.
pub fn assert_exact(
    needed: &BTreeSet<String>,
    consented: &BTreeSet<String>,
) -> Result<(), ConsentChanged> {
    if needed == consented {
        return Ok(());
    }
    Err(ConsentChanged {
        unconsented: needed.difference(consented).cloned().collect(),
        missing: consented.difference(needed).cloned().collect(),
    })
}

/// Refuses with [`ConsentChanged`] naming what is `unconsented` when `needed` holds an item
/// `consented` lacks. Extra approvals are not refused: see [`assert_exact`].
pub fn assert_covered(
    needed: &BTreeSet<String>,
    consented: &BTreeSet<String>,
) -> Result<(), ConsentChanged> {
    let unconsented: Vec<String> = needed.difference(consented).cloned().collect();
    if unconsented.is_empty() {
        return Ok(());
    }
    Err(ConsentChanged {
        unconsented,
        missing: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_exact_set_passes() {
        assert!(assert_exact(
            &keys(&["drop_column:posts.m"]),
            &keys(&["drop_column:posts.m"])
        )
        .is_ok());
        assert!(assert_exact(&keys(&[]), &keys(&[])).is_ok());
    }

    #[test]
    fn an_extra_or_a_missing_item_is_named() {
        let r = assert_exact(
            &keys(&["drop_column:posts.m", "rewrite:posts.n"]),
            &keys(&["drop_column:posts.m", "drop_table:old"]),
        )
        .unwrap_err();
        assert_eq!(r.unconsented, vec!["rewrite:posts.n".to_string()]);
        assert_eq!(r.missing, vec!["drop_table:old".to_string()]);
    }
}
