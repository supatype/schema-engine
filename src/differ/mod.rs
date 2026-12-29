pub mod backfills;
pub mod channel_diff;
pub mod column_diff;
pub mod consent;
pub mod constraint_diff;
pub(crate) mod default_diff;
pub mod doctor;
pub mod extension_diff;
pub mod field_access_diff;
pub mod integrity;
pub mod link_loss;
pub mod ordering;
pub mod queue_diff;
pub mod renames;
pub mod rewrites;
pub mod rls_diff;
pub mod table_diff;
pub mod topic_diff;
pub mod versions_reshape;

use crate::parser::ast::{FieldAst, IndexAst, ModelAst, RelationFieldAst, SchemaAst};
use crate::state::database_state::DatabaseState;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffOutput {
    pub operations: Vec<Operation>,
    pub summary: DiffSummary,
    pub warnings: Vec<String>,
    /// Tables a model declares that already exist **and** are not Supatype's.
    ///
    /// Nothing that changes them may be emitted: not RLS, not policies, not grants, not security
    /// labels. Declaring a model is not permission to alter a table Supatype did not create: enabling
    /// row level security on it can stop another application reading its own data, and it is the same
    /// argument that would license dropping its columns.
    ///
    /// Computed here because the generators see only the AST, and ownership lives in the database.
    #[serde(default)]
    pub unmanaged_model_tables: Vec<String>,
    /// How field rules will be enforced on *this* database.
    ///
    /// Decided here for the same reason as above: the answer is a property of the database (is the
    /// masking extension installed?) and the generators only see the schema.
    #[serde(default)]
    pub field_masking: FieldMaskingTier,
    /// The tables tier 2's `api` layer has to cover, with their columns and keys.
    ///
    /// Read here because it comes from the database; rendered by the SQL generator, which is the only
    /// place that knows which schema the push was given.
    #[serde(default)]
    pub field_view_plan: Vec<crate::generator::sql::field_views::FieldViewTable>,
    /// Drops and adds in `operations` a person may have meant as renames, for the CLI to offer
    /// (it writes the declaration on a yes). Never applied: a rename is declared (D1).
    #[serde(default)]
    pub rename_candidates: Vec<renames::RenameCandidate>,
    /// The operations that read or rewrite a whole table under a lock that stops its reads and
    /// writes, each with the table's estimated rows (IN-C 3). Filled where the plan can ask the
    /// database how large its tables are; a push refuses one that needs consent without `force`.
    #[serde(default)]
    pub rewrites: Vec<rewrites::TableRewrite>,
    /// The columns added with a filler value to a table that holds rows, with how many
    /// ([`backfills`]). Filled where the plan can count them; a push refuses one without consent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backfills: Vec<backfills::Backfill>,
    /// Who may do more, or something else, on a table that exists ([`crate::access_changes`]).
    /// Filled where the plan can read the last push's rules; a push refuses one that widens access
    /// without consent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_changes: Vec<crate::access_changes::AccessChange>,
    /// The snapshot tables a push makes again because their model's key changed shape, with what
    /// each holds once the plan has counted it. A table holding versions is refused without
    /// `force` ([`versions_reshape`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions_reshapes: Vec<versions_reshape::VersionsReshape>,
    /// Realtime channels the push adds, removes or changes, and which operation's rule moved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<channel_diff::ChannelChange>,
    /// The realtime mode before and after the push, when it moves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realtime_mode: Option<channel_diff::ModeChange>,
}

/// Which mechanism enforces `ast`'s field rules on a database with these `extensions`: nothing when
/// no column has a rule, the extension where it is installed, and the generated views where it is not.
pub fn masking_tier(ast: &SchemaAst, extensions: &[String]) -> FieldMaskingTier {
    if !crate::generator::sql::field_views::has_field_rules(ast) {
        FieldMaskingTier::None
    } else if extensions
        .iter()
        .any(|e| e == crate::generator::sql::rls::MASK_EXTENSION)
    {
        FieldMaskingTier::Extension
    } else {
        FieldMaskingTier::Views
    }
}

/// How a database enforces per-column rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum FieldMaskingTier {
    /// No column in the schema has a rule, so nothing has to enforce anything.
    #[default]
    None,
    /// `supatype_mask` rewrites references to the base table in the planner.
    Extension,
    /// Generated `api`-schema views carry the masking expression, and PostgREST is pointed at them.
    ///
    /// The fallback for a database that cannot load an extension, which is most managed Postgres, and
    /// therefore most of what `database.external` made possible.
    Views,
}

/// Where a snapshot table's foreign key to its model's key is made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
pub enum ForeignKeyPlacement {
    /// In the `CREATE TABLE`, as for a table made with its model.
    #[default]
    Inline,
    /// By the reconcile, afterwards: the table is made again for a key the model's own table does
    /// not have yet, and the reconcile puts that in place after the operations.
    Reconciled,
}

impl ForeignKeyPlacement {
    pub fn is_inline(&self) -> bool {
        matches!(self, Self::Inline)
    }
}

impl From<bool> for ForeignKeyPlacement {
    fn from(later: bool) -> Self {
        if later {
            Self::Reconciled
        } else {
            Self::Inline
        }
    }
}

impl From<ForeignKeyPlacement> for bool {
    fn from(placement: ForeignKeyPlacement) -> bool {
        placement == ForeignKeyPlacement::Reconciled
    }
}

/// Each operation carries enough data for the SQL generator to produce DDL
/// without needing to re-query the AST.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Operation {
    CreateTable {
        table: String,
        /// Full model definition. The SQL generator uses this to emit CREATE TABLE DDL.
        model: Box<ModelAst>,
        risk: Risk,
    },
    DropTable {
        table: String,
        risk: Risk,
    },
    RenameTable {
        from: String,
        to: String,
        risk: Risk,
    },
    AddColumn {
        table: String,
        column: String,
        field: Box<FieldAst>,
        risk: Risk,
    },
    DropColumn {
        table: String,
        column: String,
        risk: Risk,
    },
    RenameColumn {
        table: String,
        from: String,
        to: String,
        risk: Risk,
    },
    AlterColumn {
        table: String,
        column: String,
        field: Box<FieldAst>,
        changes: serde_json::Value,
        /// What depends on the column, read when its type changes: Postgres refuses to change the
        /// type of a column a policy, a trigger or a view reads, so those are dropped around the
        /// change and made again, or refuse the push, as for a `RecreateColumn`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dependencies: Vec<ColumnDependencySnapshot>,
        risk: Risk,
        warning: Option<String>,
    },
    /// Drop and re-add a column when type conversion is impossible (data loss).
    RecreateColumn {
        table: String,
        column: String,
        field: Box<FieldAst>,
        changes: serde_json::Value,
        dependencies: Vec<ColumnDependencySnapshot>,
        risk: Risk,
        warning: Option<String>,
    },
    AddIndex {
        table: String,
        index: Box<IndexAst>,
        risk: Risk,
    },
    AddForeignKey {
        table: String,
        /// Schema field name (e.g. "author"), used to derive the FK column when `relation.foreign_key` is absent.
        field_name: String,
        relation: Box<RelationFieldAst>,
        ref_table: String,
        /// Override schema for cross-schema refs (e.g. `Some("auth")` for `supatype:user`).
        /// When `None`, the migration schema is used.
        ref_schema: Option<String>,
        risk: Risk,
    },
    AddUniqueConstraint {
        table: String,
        column: String,
        constraint: String,
        risk: Risk,
    },
    CreateRlsPolicy {
        table: String,
        policy: String,
        risk: Risk,
    },
    CreateJunctionTable {
        table: String,
        /// The junction columns that hold model A's key: one, or one per field of a composite key.
        fk_a: Vec<String>,
        table_a: String,
        /// As `fk_a`, for model B.
        fk_b: Vec<String>,
        table_b: String,
        risk: Risk,
    },
    /// The snapshot table behind a versioned model.
    ///
    /// Its own operation rather than a synthesised model, for the same reason a junction table has
    /// one: the engine owns it outright, its shape is fixed, and putting a model in `ast.models` for
    /// it would put it in the OpenAPI document, the generated types and Studio's navigation, none of
    /// which should list a table nobody declared.
    CreateVersionsTable {
        table: String,
        versions_table: String,
        /// Type of the model's primary key, which `record_id` has to match to reference it.
        record_id_type: String,
        /// Column name of that primary key.
        primary_key: String,
        /// For a model keyed on several fields: each key column and its type, in key order. The
        /// table then has one `record_<column>` per entry, and `record_id_type` and `primary_key`
        /// are not used. Empty for a one-field key.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        record_columns: Vec<crate::generator::sql::composite_versions::RecordColumn>,
        /// Where the table's foreign key to the model comes from. Serialised as the boolean it was,
        /// `foreign_key_later`, so a plan reads as it always has.
        #[serde(
            default,
            rename = "foreign_key_later",
            skip_serializing_if = "ForeignKeyPlacement::is_inline"
        )]
        foreign_key: ForeignKeyPlacement,
        risk: Risk,
    },
    /// A snapshot table dropped so [`Operation::CreateVersionsTable`] can make it again for a key
    /// of another shape (see [`versions_reshape`]). Destructive until the plan has counted the
    /// table and found it empty.
    ReshapeVersionsTable {
        table: String,
        versions_table: String,
        risk: Risk,
    },
    EnableExtension {
        name: String,
        risk: Risk,
    },
    /// Moves an extension an older engine created in `public` (or the project schema) to
    /// `extensions`, where the API does not serve its functions. Cautious, so a push asks first: SQL
    /// written by hand that names one of its objects as `public.<name>` stops resolving.
    RelocateExtension {
        name: String,
        from: String,
        to: String,
        /// What the move means, for the person asked to consent to it.
        warning: String,
        risk: Risk,
    },
    /// A topic's queue table dropped and made again, because a setting `pg_topics` fixes at
    /// creation changed (its bands, or the key that picks a band). Destructive: the log, and every
    /// group's position in it, is lost.
    RecreateTopic {
        /// The topic's snake case name, as `topics.*` calls it.
        topic: String,
        /// What changed, for the person asked to consent to it.
        reason: String,
        risk: Risk,
    },
    /// A topic's queue table dropped because the schema no longer declares it. Destructive: the
    /// log is lost.
    DropTopic {
        topic: String,
        risk: Risk,
    },
    /// A queue whose partitions change. The push drops its topic and makes it again, and refuses
    /// while it holds any message, so nothing is lost.
    RebuildQueue {
        /// The queue's snake case name, as `queues.*` calls it.
        queue: String,
        partitions: u32,
        risk: Risk,
    },
    /// A queue the schema no longer declares. Destructive: its messages and dead letters are lost.
    DropQueue {
        queue: String,
        risk: Risk,
    },
}

/// What depends on a column, captured before the column is dropped and recreated. `kind` is
/// `foreign_key`, `constraint` (primary key, unique, exclusion or check), `index`, `trigger`,
/// `policy` or `view`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnDependencySnapshot {
    pub kind: String,
    pub table: String,
    pub name: String,
    /// The schema `table` is in, when the dependent was read from the catalog; `None` for the
    /// project schema. One in another schema is refused rather than dropped and made again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreign_table: Option<String>,
    /// The schema of `foreign_table`: a key to `auth.users` is restored to `auth.users`, not to a
    /// `users` table in the project schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_schema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreign_columns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_delete: Option<String>,
    /// The object as the catalog prints it: `pg_get_constraintdef` for a foreign key,
    /// `pg_get_indexdef` for an index. The restore is made from it, so every clause survives
    /// (`MATCH`, `ON UPDATE`, deferral, `NOT VALID`; an index's `WHERE`, `INCLUDE`, `DESC`,
    /// operator classes). Absent from a snapshot written before it was recorded, which is then
    /// restored from the parts above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<String>,
    #[serde(default)]
    pub unique: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_method: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Risk {
    Safe,
    Cautious,
    Destructive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffSummary {
    pub safe: usize,
    pub cautious: usize,
    pub destructive: usize,
    pub is_destructive: bool,
}

pub fn diff(ast: &SchemaAst, db: &DatabaseState) -> Result<DiffOutput> {
    diff_with_previous(ast, db, None)
}

/// Diff against live DB state, optionally comparing field kinds to a previous schema snapshot.
pub fn diff_with_previous(
    ast: &SchemaAst,
    db: &DatabaseState,
    previous: Option<&SchemaAst>,
) -> Result<DiffOutput> {
    let mut ops: Vec<Operation> = Vec::new();
    // What the parser found worth saying about the schema itself (an owner that is a plain UUID, a
    // plugin built for another API) first: it was dropped here, so nothing ever showed it.
    let mut warnings: Vec<String> = ast.warnings.clone();

    extension_diff::diff(db, &mut ops, &mut warnings);
    table_diff::diff(ast, db, previous, &mut ops, &mut warnings)?;
    link_loss::warn(ast, db, &ops, &mut warnings);
    topic_diff::diff(ast, db, previous, &mut ops, &mut warnings);
    queue_diff::diff(ast, db, previous, &mut ops, &mut warnings);
    rls_diff::diff(ast, db, &mut warnings)?;
    let channel_diff::Outcome {
        channels,
        mode: realtime_mode,
    } = channel_diff::diff(ast, db, previous, &mut warnings);
    field_access_diff::validate(ast, db, &mut warnings)?;
    warnings.extend(crate::generator::sql::storage::rule_warnings(ast));

    let ordered_ops = ordering::topological_sort(ops)?;
    let reshapes = versions_reshape::all(ast, db);

    // Which mechanism will enforce the field rules here. `Views` is not a preference: it is what is
    // left when the extension is absent, and the alternative was refusing the push outright.
    let field_masking = masking_tier(ast, &db.extensions);
    let field_view_plan = match field_masking {
        FieldMaskingTier::Views => {
            use crate::generator::sql::field_views::{after_operations, field_view_plan};
            after_operations(field_view_plan(ast, db), &ordered_ops)
        }
        _ => Vec::new(),
    };

    // Model tables that already exist and are not Supatype's. The security apparatus (grants,
    // column privileges, field labels) is re-asserted from the AST alone on every push, so the
    // renderer has no way to know which tables are ours unless it is told.
    let unmanaged_model_tables: Vec<String> = ast
        .models
        .iter()
        .filter_map(|m| {
            db.tables
                .iter()
                .find(|t| t.name == m.table_name())
                .filter(|t| !db.owns_table(t))
                .map(|t| t.name.clone())
        })
        .collect();

    Ok(DiffOutput {
        summary: DiffSummary::of(&ordered_ops),
        rename_candidates: renames::rename_candidates(&ordered_ops, db),
        operations: ordered_ops,
        unmanaged_model_tables,
        field_masking,
        field_view_plan,
        warnings,
        rewrites: Vec::new(),
        backfills: Vec::new(),
        access_changes: Vec::new(),
        versions_reshapes: reshapes,
        channels,
        realtime_mode,
    })
}

impl DiffSummary {
    /// How many of `operations` are safe, cautious and destructive.
    pub fn of(operations: &[Operation]) -> DiffSummary {
        let count = |risk: Risk| operations.iter().filter(|o| *risk_of(o) == risk).count();
        let destructive = count(Risk::Destructive);
        DiffSummary {
            safe: count(Risk::Safe),
            cautious: count(Risk::Cautious),
            destructive,
            is_destructive: destructive > 0,
        }
    }
}

impl DiffOutput {
    /// Whether this push drops `versions_table` and makes it again for a new key, which leaves the
    /// old one's rows behind.
    pub(crate) fn remakes(&self, versions_table: &str) -> bool {
        self.versions_reshapes
            .iter()
            .any(|r| r.versions_table == versions_table)
    }

    /// The summary and the rename candidates again, after operations were withheld: a candidate
    /// whose drop is no longer in the push is not offered.
    fn refresh(&mut self) {
        self.summary = DiffSummary::of(&self.operations);
        let operations = &self.operations;
        self.rename_candidates.retain(|c| {
            operations.iter().any(|op| match op {
                Operation::DropColumn { table, column, .. } => {
                    c.kind == "column" && *table == c.table && *column == c.from
                }
                Operation::DropTable { table, .. } => c.kind == "table" && *table == c.from,
                _ => false,
            })
        });
    }

    /// Withholds every column drop for a column `owned` does not say is ours (D4): a column someone
    /// added to a managed table is never the engine's to drop. Each is reported instead.
    pub fn keep_columns_not_ours(&mut self, owned: impl Fn(&str, &str) -> bool) {
        let mut kept = Vec::new();
        self.operations.retain(|op| match op {
            Operation::DropColumn { table, column, .. } if !owned(table, column) => {
                kept.push(format!("\"{table}\".\"{column}\""));
                false
            }
            _ => true,
        });
        if kept.is_empty() {
            return;
        }
        self.warnings.push(format!(
            "{} column(s) the schema does not declare are not Supatype's, so they are left in place: \
             {}. Declare a column in the schema to manage it, or drop it by hand.",
            kept.len(),
            kept.join(", ")
        ));
        self.refresh();
    }

    /// Without the operations that would change a column the user took back with
    /// `adopt --release`: a released object is left alone whatever the schema says, its type and
    /// name included. One warning names them.
    pub fn leave_released_columns(&mut self, released: impl Fn(&str, &str) -> bool) {
        let mut left = Vec::new();
        self.operations.retain(|op| {
            let (table, column) = match op {
                // A drop is `keep_columns_not_ours`'s, which leaves every column not ours.
                Operation::AlterColumn { table, column, .. }
                | Operation::RecreateColumn { table, column, .. } => (table, column),
                Operation::RenameColumn { table, from, .. } => (table, from),
                _ => return true,
            };
            if !released(table, column) {
                return true;
            }
            let name = format!("\"{table}\".\"{column}\"");
            if !left.contains(&name) {
                left.push(name);
            }
            false
        });
        if left.is_empty() {
            return;
        }
        self.warnings.push(format!(
            "{} released column(s) left as they are, whatever the schema says: {}. Run \
             `supatype adopt --reclaim column:<table>.<column>` to hand one back.",
            left.len(),
            left.join(", ")
        ));
        self.refresh();
    }
}

pub fn risk_of(op: &Operation) -> &Risk {
    match op {
        Operation::CreateTable { risk, .. }
        | Operation::DropTable { risk, .. }
        | Operation::RenameTable { risk, .. }
        | Operation::AddColumn { risk, .. }
        | Operation::DropColumn { risk, .. }
        | Operation::RenameColumn { risk, .. }
        | Operation::AlterColumn { risk, .. }
        | Operation::RecreateColumn { risk, .. }
        | Operation::AddIndex { risk, .. }
        | Operation::AddForeignKey { risk, .. }
        | Operation::AddUniqueConstraint { risk, .. }
        | Operation::CreateRlsPolicy { risk, .. }
        | Operation::CreateJunctionTable { risk, .. }
        | Operation::CreateVersionsTable { risk, .. }
        | Operation::ReshapeVersionsTable { risk, .. }
        | Operation::EnableExtension { risk, .. }
        | Operation::RelocateExtension { risk, .. }
        | Operation::RecreateTopic { risk, .. }
        | Operation::DropTopic { risk, .. }
        | Operation::RebuildQueue { risk, .. }
        | Operation::DropQueue { risk, .. } => risk,
    }
}
