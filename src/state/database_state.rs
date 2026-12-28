use crate::introspector::fingerprint::ObjectKind;
use crate::introspector::{
    constraints::DbConstraint, enums::DbEnum, indexes::DbIndex, rls::DbRlsPolicy, tables::DbTable,
    triggers::DbTrigger,
};
use crate::ledger::{LedgerRow, Status};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseState {
    pub schema: String,
    pub tables: Vec<DbTable>,
    pub indexes: Vec<DbIndex>,
    pub constraints: Vec<DbConstraint>,
    pub rls_policies: Vec<DbRlsPolicy>,
    pub triggers: Vec<DbTrigger>,
    pub extensions: Vec<String>,
    /// The same extensions with the schema each is installed in, which decides whether a push
    /// moves one out of the API's reach. Defaulted for snapshots written before this was recorded.
    #[serde(default)]
    pub installed_extensions: Vec<crate::introspector::extensions::InstalledExtension>,
    /// Postgres enum types discovered in this schema.
    #[serde(default)]
    pub enums: Vec<DbEnum>,
    /// Tables with row level security enabled, independent of whether they have
    /// any policies. Defaulted for snapshots written before this was recorded.
    #[serde(default)]
    pub rls_enabled_tables: Vec<String>,
    /// What the ledger says of each table it has a row for (Phase 4.11): true when Supatype's,
    /// false when released. Filled by the caller that read the ledger; never part of a snapshot.
    #[serde(skip)]
    pub table_ownership: BTreeMap<String, bool>,
    /// The same for each column the ledger has a row for, keyed by table and column (D4).
    #[serde(skip)]
    pub column_ownership: BTreeMap<(String, String), bool>,
    /// The columns among those the ledger records as `adopted`: Supatype knows of them, but they
    /// are not of its making, so a rename never takes one as its source.
    #[serde(skip)]
    pub adopted_columns: BTreeSet<(String, String)>,
    /// The `(table, policy)` pairs of this schema the ledger records as Supatype's (not released):
    /// the reconcile's to keep or drop. Filled with `table_ownership`; never part of a snapshot.
    #[serde(skip)]
    pub owned_policies: BTreeSet<(String, String)>,
    /// The statement the ledger records for each column it has a row for, keyed by table and
    /// column: what the last push declared, which the differ compares a generated column's
    /// expression with (Postgres deparses the live one into other words). Never part of a snapshot.
    #[serde(skip)]
    pub recorded_columns: BTreeMap<(String, String), String>,
    /// The database's name (`current_database()`), which names its tier 2 view owner (TI2). Never
    /// part of a snapshot: a copy of the database under another name has its own.
    #[serde(skip)]
    pub database: String,
    /// Every index and constraint that depends on a column of this schema, from `pg_depend`: what a
    /// push that drops a column and adds it again puts back. Never part of a snapshot; a state
    /// without it (read from one) falls back to the keys and indexes the lists above attribute.
    #[serde(skip)]
    pub column_dependents: Vec<crate::introspector::dependents::DbColumnDependent>,
    /// The body of each realtime channel function the database has, by name (the drift check).
    /// Never part of a snapshot.
    #[serde(skip)]
    pub realtime_functions: BTreeMap<String, String>,
    /// The queue tables of Supatype's in the `topics` schema (the differ's). Never part of a snapshot.
    #[serde(skip)]
    pub topics: Vec<crate::introspector::topics::LiveTopic>,
    /// The body of each function in the `topics` schema, by name (the drift check). Never part of a
    /// snapshot.
    #[serde(skip)]
    pub topic_functions: BTreeMap<String, String>,
    /// The queues of Supatype's in the `queues` schema (the differ's). Never part of a snapshot.
    #[serde(skip)]
    pub queues: Vec<crate::introspector::queues::LiveQueue>,
    /// The body of each function in the `queues` schema, by name (the drift check). Never part of a
    /// snapshot.
    #[serde(skip)]
    pub queue_functions: BTreeMap<String, String>,
}

impl DatabaseState {
    /// Whether `table` is Supatype's, so a push may drop it, drop its columns, rename it, or attach
    /// access rules to it. The ledger decides when it has a row; otherwise the ownership stamp an
    /// older engine wrote does (plan section 7), which the next push records.
    pub fn owns_table(&self, table: &DbTable) -> bool {
        self.table_ownership
            .get(&table.name)
            .copied()
            .unwrap_or_else(|| crate::managed::is_managed_comment(table.comment.as_deref()))
    }

    /// What the ledger says of `column` on `table`: `Some(true)` when Supatype's, `Some(false)`
    /// when released, `None` when it has no row.
    pub fn column_owned(&self, table: &str, column: &str) -> Option<bool> {
        self.column_ownership
            .get(&(table.to_string(), column.to_string()))
            .copied()
    }

    /// Whether the ledger records `column` on `table` as adopted rather than made by Supatype.
    pub fn column_adopted(&self, table: &str, column: &str) -> bool {
        self.adopted_columns
            .contains(&(table.to_string(), column.to_string()))
    }

    /// Takes each table's and each column's ownership, and which policies are ours, from the
    /// ledger rows of `schema`.
    pub fn set_table_ownership(&mut self, ledger: &[LedgerRow]) {
        let schema = self.schema.as_str();
        let here = |kind| {
            ledger
                .iter()
                .filter(move |r: &&LedgerRow| r.key.kind == kind && r.key.schema == schema)
        };
        let table_ownership = here(ObjectKind::Table)
            .map(|r| (r.key.name.clone(), r.status != Status::Released))
            .collect();
        let column_ownership = here(ObjectKind::Column)
            .map(|r| {
                (
                    (r.key.parent.clone(), r.key.name.clone()),
                    r.status != Status::Released,
                )
            })
            .collect();
        let adopted_columns = here(ObjectKind::Column)
            .filter(|r| r.status == Status::Adopted)
            .map(|r| (r.key.parent.clone(), r.key.name.clone()))
            .collect();
        let recorded_columns = here(ObjectKind::Column)
            .map(|r| {
                (
                    (r.key.parent.clone(), r.key.name.clone()),
                    r.desired_sql.clone(),
                )
            })
            .collect();
        let owned_policies = here(ObjectKind::Policy)
            .filter(|r| r.status != Status::Released)
            .map(|r| (r.key.parent.clone(), r.key.name.clone()))
            .collect();
        self.table_ownership = table_ownership;
        self.column_ownership = column_ownership;
        self.adopted_columns = adopted_columns;
        self.owned_policies = owned_policies;
        self.recorded_columns = recorded_columns;
    }

    /// The statement the ledger records for `column` on `table`, when it has a row for it.
    pub fn recorded_column_sql(&self, table: &str, column: &str) -> Option<&str> {
        self.recorded_columns
            .get(&(table.to_string(), column.to_string()))
            .map(String::as_str)
    }

    /// Whether a policy is Supatype's: the ledger records it, or it carries the stamp an older
    /// engine wrote. One that is, but that the schema no longer declares, is the reconcile's to
    /// drop, not a hand-written policy.
    pub fn owns_policy(&self, policy: &DbRlsPolicy) -> bool {
        policy.managed
            || self
                .owned_policies
                .contains(&(policy.table.clone(), policy.name.clone()))
    }
}
