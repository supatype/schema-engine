//! Aggregate versions: one version per record per transaction, holding the record's row and the
//! rows of the relations it includes, with an optional semver label, a change summary and a
//! stale-save check (write rules plan, sections 8.6 to 8.8).
//!
//! A model whose `versions` lists `include` or `labels` takes its versions here instead of from the
//! per-row audit trigger. A `CONSTRAINT TRIGGER ... DEFERRABLE INITIALLY DEFERRED` on the model's
//! table and on each included child table notes which records a transaction touched, and at commit
//! the first event for each record takes its version; the rest find the record already done in the
//! transaction-local `supatype.versioned` setting. So one save is one version whatever path wrote
//! it: REST, the nested route, MCP, Studio or SQL.
//!
//! The functions an app reads history through (`list_versions`, `current_version`, `get_version`,
//! `diff_versions`, `restore_to_version`) work for every versioned model keyed on one field that
//! keeps no drafts; a model without `include` simply has no child rows in them.
//!
//! The SQL is written as templates with `@helper@`, `@rpc@` and `@write_path@` filled in, rather
//! than `format!` strings, because the function bodies are full of JSON braces.

use anyhow::{bail, Result};

use super::rls::owner_join;
use super::versions::{model_primary_key, write_search_path, HELPER_SCHEMA, RPC_SCHEMA};
use super::write_rules::{inherits, Inherit};
use crate::function_path::PINNED_PATH;
use crate::managed::make_object_name;
use crate::parser::accessors::{
    column_names_for, field_annotations, named_inverse_column, platform_access,
    primary_key_columns, relation_columns, resolve_owner_column, versions_of, versions_table_name,
};
use crate::parser::ast::{
    AccessRule, FieldAst, ModelAst, Operand, RelationCardinality, RelationFieldAst, SchemaAst,
    VersionLabels,
};
use crate::sql_quote::{do_block, quote_ident, quote_literal, quote_qualified};

/// The dollar tag of the block that adds a snapshot table's aggregate columns. Statement
/// attribution leaves it out of the desired set: the columns are the layer's, not the ledger's.
pub const COLUMNS_TAG: &str = "versions_aggregate_columns";

/// The dollar tag of the block that lets a snapshot table whose model stopped labelling take
/// unlabelled versions again.
pub const RELAX_TAG: &str = "versions_labels_relax";

const HEADS: &str = "version_heads";
const HEADS_POLICY: &str = "version_heads_readable";
const HEADS_READERS: &str = "authenticated, service_role";

/// Whether `model` takes its versions at commit, holding child rows or labels.
pub fn is_aggregate(model: &ModelAst) -> bool {
    versions_of(model).is_some_and(|v| v.is_aggregate())
}

/// One relation whose rows are part of each version of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Included {
    /// The relation's field name on the parent, which keys it in `children`.
    pub field: String,
    /// `hasMany` or `hasOne`.
    pub kind: &'static str,
    /// The child's table.
    pub table: String,
    /// The child's column holding the parent's key: its link, or for a shared key its own key.
    pub link: String,
    /// The child's key columns, which order a hasMany's rows and match rows across versions.
    pub key: Vec<String>,
}

impl Included {
    /// The registry's description of it, as the generated functions read it.
    fn registry_json(&self, schema: &str) -> serde_json::Value {
        serde_json::json!({
            "field": self.field,
            "kind": self.kind,
            "schema": schema,
            "table": self.table,
            "link": self.link,
            "key": self.key,
        })
    }
}

/// The relations `model` includes, resolved to their child tables, or a refusal naming the first
/// that cannot be versioned with it.
pub fn included(ast: &SchemaAst, model: &ModelAst) -> Result<Vec<Included>> {
    let Some(versions) = versions_of(model) else {
        return Ok(Vec::new());
    };
    versions
        .include
        .iter()
        .map(|name| include_of(ast, model, name))
        .collect()
}

fn include_of(ast: &SchemaAst, model: &ModelAst, name: &str) -> Result<Included> {
    let refuse = |why: &str| -> Result<Included> {
        bail!(
            "Model '{}': `versions.include` names '{name}', {why}. Nothing was applied.",
            model.name
        )
    };
    let (rel, kind) = match relation_to_include(model, name) {
        Ok(found) => found,
        Err(why) => return refuse(why),
    };
    let Some(child) = ast.models.iter().find(|m| m.name == rel.target) else {
        return refuse("whose target is not a model of the schema");
    };
    let Some(link) = child_link(model, rel, child) else {
        return refuse(
            "but its model has no single one-column RelatedTo back to this one to link the rows by",
        );
    };
    if let Some(why) = unreadable_through_versions(ast, model, child, &link) {
        return refuse(&why);
    }
    Ok(Included {
        field: name.to_string(),
        kind,
        table: child.table_name().to_string(),
        link,
        key: primary_key_columns(child),
    })
}

/// The relation `name` of `model` and its kind, or why it cannot be included.
fn relation_to_include<'a>(
    model: &'a ModelAst,
    name: &str,
) -> std::result::Result<(&'a RelationFieldAst, &'static str), &'static str> {
    let Some(FieldAst::Relation(rel)) = model.fields.get(name) else {
        return Err("which is not a relation of the model");
    };
    match rel.cardinality {
        RelationCardinality::HasMany => Ok((rel, "hasMany")),
        RelationCardinality::HasOne => Ok((rel, "hasOne")),
        _ => Err("which is not a HasMany or HasOne relation"),
    }
}

/// Why `child`'s rows cannot sit in `parent`'s versions, if they cannot. A version is read by
/// whoever may read the record it is of, so every row it holds must be readable by exactly those
/// readers. The child's row-level `read` rule must be the parent's, compared as the parsed rule
/// (equal type, fields and operands, in the same order; two rules that mean the same but are
/// written apart are refused), and each column of the row that rule reads must hold the parent's
/// value for good: copied from it by `inheritFrom` through `link`, out of a parent column that
/// every `inheritFrom` needs immutable. Per-column rules cannot be enforced on a snapshot, which
/// is opaque JSONB.
fn unreadable_through_versions(
    ast: &SchemaAst,
    parent: &ModelAst,
    child: &ModelAst,
    link: &str,
) -> Option<String> {
    if !platform_access(child).fields.is_empty() {
        return Some(
            "whose model has per-column read rules, which a snapshot (opaque JSONB) cannot enforce"
                .to_string(),
        );
    }
    let read = &platform_access(child).read;
    if *read != platform_access(parent).read {
        return Some(
            "whose model's read rule is not this model's: a version is read by whoever may read \
             the record, so the rows it holds must be read by the same rule"
                .to_string(),
        );
    }
    let rule = read.as_ref()?;
    let copied: Vec<Inherit> = inherits(ast, child)
        .into_iter()
        .filter(|i| i.parent_table == parent.table_name() && i.source_columns == [link])
        .collect();
    let mut reads = Vec::new();
    row_reads(rule, &mut reads);
    reads
        .iter()
        .find_map(|read| not_the_parents(ast, parent, child, &copied, read))
}

/// One way a read rule reads the row it guards.
enum RowRead<'r> {
    /// A column, by name.
    Column(&'r str),
    /// `Owner<field>`, whose column each model resolves for itself.
    Owner(&'r str),
}

/// Every way `rule` reads the row it guards. A `Rows` source's filter is not among them: it is
/// qualified with its own table (`rls::rows_filter_sql`).
fn row_reads<'r>(rule: &'r AccessRule, out: &mut Vec<RowRead<'r>>) {
    match rule {
        AccessRule::Owner { field } => out.push(RowRead::Owner(field)),
        AccessRule::Matches { column, .. }
        | AccessRule::In { column, .. }
        | AccessRule::MemberOf { column, .. } => out.push(RowRead::Column(column)),
        AccessRule::Compare { left, right, .. } => {
            operand_reads(left, out);
            operand_reads(right, out);
        }
        AccessRule::NullCheck { operand, .. } => operand_reads(operand, out),
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().for_each(|inner| row_reads(inner, out));
        }
        AccessRule::Not { rule } => row_reads(rule, out),
        AccessRule::Public
        | AccessRule::Private
        | AccessRule::Authenticated
        | AccessRule::Role { .. }
        | AccessRule::Exists { .. }
        | AccessRule::Event { .. }
        | AccessRule::Payload { .. } => {}
    }
}

/// [`row_reads`] for one operand. A channel's `Param` has no place in a model's rule; it is taken
/// for a column, so a rule holding one is refused rather than passed.
fn operand_reads<'r>(operand: &'r Operand, out: &mut Vec<RowRead<'r>>) {
    match operand {
        Operand::Column { name }
        | Operand::Param { name }
        | Operand::Length { column: name, .. }
        | Operand::ItemCount { column: name, .. } => out.push(RowRead::Column(name)),
        Operand::After { base, .. } | Operand::Before { base, .. } => operand_reads(base, out),
        Operand::AuthUid
        | Operand::AuthRole
        | Operand::Claim { .. }
        | Operand::Folder { .. }
        | Operand::Literal { .. }
        | Operand::Now
        | Operand::StartOf { .. }
        | Operand::Ago { .. }
        | Operand::FromNow { .. } => {}
    }
}

/// Whether no edit to a record can change who may read it: every column of the row its read rule
/// reads is its key or immutable, and an `Owner` owned through another model reads an immutable
/// column there too. Then its history may follow its readers (`versions::render_model_layer`): a
/// record whose readers move with an edit would show its past to readers it was never shown to.
/// Who belongs to a role or a member list may still change; that changes who reads the record too.
pub(crate) fn readers_fixed(ast: &SchemaAst, model: &ModelAst) -> bool {
    let Some(rule) = platform_access(model).read.as_ref() else {
        return true;
    };
    let mut reads = Vec::new();
    row_reads(rule, &mut reads);
    reads.iter().all(|read| match read {
        RowRead::Column(column) => column_fixed(model, column),
        RowRead::Owner(field) => {
            column_fixed(model, &resolve_owner_column(model, field))
                && owner_join(ast, model, field).is_none_or(|join| {
                    ast.models
                        .iter()
                        .find(|m| m.table_name() == join.table)
                        .is_some_and(|owner| column_fixed(owner, &join.owner_column))
                })
        }
    })
}

/// Whether `column` of `model` never changes: a key column, or one an immutable field holds.
fn column_fixed(model: &ModelAst, column: &str) -> bool {
    primary_key_columns(model).iter().any(|key| key == column)
        || model.fields.iter().any(|(name, field)| {
            field_annotations(field).db.is_immutable()
                && column_names_for(name, field).iter().any(|c| c == column)
        })
}

/// The child's and the parent's column behind `read`, or why an `Owner` rule means something else
/// on each: owned through different models.
fn columns_read(
    ast: &SchemaAst,
    parent: &ModelAst,
    child: &ModelAst,
    read: &RowRead,
) -> std::result::Result<(String, String), String> {
    match read {
        RowRead::Column(name) => Ok((name.to_string(), name.to_string())),
        RowRead::Owner(field) => {
            let through = |model| owner_join(ast, model, field).map(|j| (j.table, j.owner_column));
            if through(child) != through(parent) {
                return Err(format!(
                    "whose read rule `Owner<'{field}'>` is owned through another model than this \
                     model's"
                ));
            }
            Ok((
                resolve_owner_column(child, field),
                resolve_owner_column(parent, field),
            ))
        }
    }
}

/// Why the child's value behind `read` may differ from the parent's, if it may: the column is
/// not among `copied`. A copy holds for good, since the parent's column it is copied from is
/// immutable (`validator::validate_inherits`).
fn not_the_parents(
    ast: &SchemaAst,
    parent: &ModelAst,
    child: &ModelAst,
    copied: &[Inherit],
    read: &RowRead,
) -> Option<String> {
    let (child_column, parent_column) = match columns_read(ast, parent, child, read) {
        Ok(columns) => columns,
        Err(why) => return Some(why),
    };
    let copies = copied.iter().any(|i| {
        i.columns
            .iter()
            .zip(&i.parent_columns)
            .any(|(c, p)| *c == child_column && *p == parent_column)
    });
    (!copies).then(|| {
        format!(
            "whose read rule reads column \"{child_column}\" of each row, which is not copied from \
             this model's \"{parent_column}\" by `inheritFrom` on the relation back to it: a \
             version is read by whoever may read the record, so every row it holds must be \
             readable by the same readers"
        )
    })
}

/// The child's column that holds the parent's key: the one the relation names, or the child's one
/// belongsTo to the parent. `None` when there is none, or several and the relation names none.
fn child_link(parent: &ModelAst, rel: &RelationFieldAst, child: &ModelAst) -> Option<String> {
    let links: Vec<String> = child
        .fields
        .iter()
        .filter_map(|(name, field)| match field {
            FieldAst::Relation(back)
                if back.target == parent.name
                    && matches!(back.cardinality, RelationCardinality::BelongsTo) =>
            {
                match relation_columns(name, back).as_slice() {
                    [(column, _)] => Some(column.clone()),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect();
    match (named_inverse_column(rel), links.as_slice()) {
        (Some(named), _) if links.iter().any(|l| l == named) => Some(named.to_string()),
        (None, [only]) => Some(only.clone()),
        _ => None,
    }
}

/// Refuse what the aggregate layer cannot serve: drafts beside `include` or `labels`, a model
/// keyed on several fields, and an include that cannot be resolved. The CLI refuses these too,
/// where the message can name the file; the engine is reachable directly.
pub fn assert_aggregates_supported(ast: &SchemaAst) -> Result<()> {
    for model in ast.models.iter().filter(|m| is_aggregate(m)) {
        if versions_of(model).is_some_and(|v| v.drafts) {
            bail!(
                "Model '{}': `versions.include` and `versions.labels` need `drafts: false`: a draft \
                 holds no children and has no label until it is published. Nothing was applied.",
                model.name
            );
        }
        if primary_key_columns(model).len() != 1 {
            bail!(
                "Model '{}': `versions.include` and `versions.labels` need a model keyed on one \
                 field. Nothing was applied.",
                model.name
            );
        }
        included(ast, model)?;
    }
    Ok(())
}

// ─── The registry ─────────────────────────────────────────────────────────────

/// The registry columns this layer reads, added apart from the `CREATE` so a registry an older
/// engine made gains them.
pub fn registry_columns_sql() -> String {
    format!(
        "-- What an aggregate model's versions hold beside its row, and how they are labelled\n\
         -- (`aggregate_versions`). NULL and empty for every other model.\n\
         ALTER TABLE {HELPER_SCHEMA}.versioned_models\n  \
         ADD COLUMN IF NOT EXISTS \"labels\" TEXT,\n  \
         ADD COLUMN IF NOT EXISTS \"include\" JSONB NOT NULL DEFAULT '[]';\n\n"
    )
}

/// `, "labels", "include"` and their values for an aggregate model's registry row, or nothing for
/// any other, so a schema without one registers exactly what it did before.
pub fn registry_extra(ast: &SchemaAst, model: &ModelAst, schema: &str) -> (String, String) {
    if !is_aggregate(model) {
        return (String::new(), String::new());
    }
    let labels = match versions_of(model).and_then(|v| v.labels) {
        Some(VersionLabels::Semver) => quote_literal("semver"),
        None => "NULL".to_string(),
    };
    let include: Vec<serde_json::Value> = included(ast, model)
        .unwrap_or_default()
        .iter()
        .map(|i| i.registry_json(schema))
        .collect();
    let include = quote_literal(&serde_json::Value::Array(include).to_string());
    (
        ", \"labels\", \"include\"".to_string(),
        format!(", {labels}, {include}::jsonb"),
    )
}

// ─── One model ────────────────────────────────────────────────────────────────

/// One aggregate model's snapshot table, as its layer writes to it.
pub struct SnapshotTable<'a> {
    pub schema: &'a str,
    /// The model's own table, which the heads name.
    pub model_table: &'a str,
    pub versions_table: &'a str,
    pub labelled: bool,
}

/// The columns an aggregate snapshot table has beside the ones every snapshot table has: the
/// summary, the included rows, and which transaction took the version with a fingerprint of the
/// rows it held, by which a version is found again within its transaction.
const AGGREGATE_COLUMNS: [(&str, &str); 4] = [
    ("change_summary", "TEXT"),
    ("children", "JSONB NOT NULL DEFAULT '{}'"),
    ("taken_in", "XID8"),
    ("fingerprint", "TEXT"),
];

impl SnapshotTable<'_> {
    fn target(&self) -> String {
        quote_qualified(self.schema, self.versions_table)
    }

    /// `EXISTS (...)`: the table has `column`, and when `nullable` is given, with that nullability.
    fn has(&self, column: &str, nullable: Option<&str>) -> String {
        format!(
            "EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = {} \
             AND c.table_name = {} AND c.column_name = {}{})",
            quote_literal(self.schema),
            quote_literal(self.versions_table),
            quote_literal(column),
            nullable
                .map(|n| format!(" AND c.is_nullable = {}", quote_literal(n)))
                .unwrap_or_default()
        )
    }

    /// Add `column` of `ty` unless it is there.
    fn add_column(&self, column: &str, ty: &str) -> String {
        format!(
            "  IF NOT {} THEN\n    ALTER TABLE {} ADD COLUMN {} {ty};\n  END IF;\n",
            self.has(column, None),
            self.target(),
            quote_ident(column)
        )
    }

    /// The label columns, their backfill and `NOT NULL`.
    fn labels_sql(&self) -> String {
        let target = self.target();
        let mut out: String = ["major", "minor", "patch"]
            .iter()
            .map(|c| self.add_column(c, "INTEGER"))
            .collect();
        out.push_str(&format!(
            "  IF {} THEN\n    \
             UPDATE {target} v SET \"major\" = 1, \"minor\" = 0, \"patch\" = n.rank - 1\n      \
             FROM (SELECT k.\"id\", row_number() OVER (PARTITION BY k.\"record_id\" ORDER BY k.\"version\") AS rank\n              \
             FROM {target} k) n\n     \
             WHERE n.\"id\" = v.\"id\" AND v.\"major\" IS NULL;\n    \
             ALTER TABLE {target} ALTER COLUMN \"major\" SET NOT NULL, ALTER COLUMN \"minor\" SET NOT NULL,\n      \
             ALTER COLUMN \"patch\" SET NOT NULL;\n  END IF;\n",
            self.has("patch", Some("YES")),
        ));
        out
    }

    /// Each record's newest version into the heads, for a table that had versions before it had
    /// heads, or whose labels came or went.
    fn heads_sql(&self) -> String {
        let label = if self.labelled {
            "concat_ws('.', v.\"major\", v.\"minor\", v.\"patch\")"
        } else {
            "NULL::text"
        };
        format!(
            "  INSERT INTO {HELPER_SCHEMA}.{HEADS} (\"table_name\", \"record_id\", \"version\", \"label\")\n    \
             SELECT DISTINCT ON (v.\"record_id\") {}, v.\"record_id\"::text, v.\"version\", {label}\n      \
             FROM {} v ORDER BY v.\"record_id\", v.\"version\" DESC\n    \
             ON CONFLICT (\"table_name\", \"record_id\") DO UPDATE\n      \
             SET \"version\" = EXCLUDED.\"version\", \"label\" = EXCLUDED.\"label\"\n      \
             WHERE ({HEADS}.\"version\", {HEADS}.\"label\") IS DISTINCT FROM (EXCLUDED.\"version\", EXCLUDED.\"label\");\n",
            quote_literal(self.model_table),
            self.target(),
        )
    }
}

/// The snapshot table's aggregate columns, for a labelled model its label, backfilled, and its
/// records' heads.
///
/// One block that looks before it alters, because the layer runs on every push and an
/// `ALTER TABLE` takes the table's ACCESS EXCLUSIVE lock before it checks `IF NOT EXISTS` (LK7).
/// An existing table gaining labels numbers each record's versions `1.0.0`, `1.0.1`, ... in
/// order, the patch bumps a version with no stated bump would have had.
pub fn versions_columns_sql(table: &SnapshotTable) -> String {
    let mut body: String = AGGREGATE_COLUMNS
        .iter()
        .map(|(column, ty)| table.add_column(column, ty))
        .collect();
    if table.labelled {
        body.push_str(&table.labels_sql());
    }
    body.push_str(&table.heads_sql());
    format!(
        "{}\n\n",
        do_block(COLUMNS_TAG, &format!("\nBEGIN\n{body}END\n"))
    )
}

/// The name of the deferred trigger on `table` that versions records of `parent`.
pub fn trigger_name(table: &str, parent: &str) -> String {
    if table == parent {
        make_object_name(table, None, "versions_aggregate")
    } else {
        make_object_name(table, Some(parent), "versions")
    }
}

/// The record a deferred trigger versions: the parent's table and how its key is found and read.
pub struct Parent<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub key: &'a str,
    pub key_type: &'a str,
}

/// One deferred trigger: on `table`, noting the record of `parent` its row names through `link`.
/// `ENABLE ALWAYS`, so replication mode does not skip a version or its stale-save check.
fn constraint_trigger_sql(table: &str, parent: &Parent, link: &str) -> String {
    let name = quote_ident(&trigger_name(table, parent.table));
    let target = quote_qualified(parent.schema, table);
    let args = [
        parent.table,
        link,
        parent.schema,
        parent.key,
        parent.key_type,
    ]
    .map(quote_literal)
    .join(", ");
    format!(
        "DROP TRIGGER IF EXISTS {name} ON {target};\n\
         CREATE CONSTRAINT TRIGGER {name} AFTER INSERT OR UPDATE OR DELETE ON {target}\n  \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW\n  \
         EXECUTE FUNCTION {HELPER_SCHEMA}.note_aggregate_change({args});\n\
         ALTER TABLE {target} ENABLE ALWAYS TRIGGER {name};\n\n",
    )
}

/// The deferred triggers of one aggregate model: on its own table, keyed by its key, and on each
/// included child table, keyed by the child's link.
pub fn model_triggers_sql(ast: &SchemaAst, schema: &str, model: &ModelAst) -> String {
    let table = model.table_name();
    let (key, key_type) = model_primary_key(model);
    let parent = Parent {
        schema,
        table,
        key: &key,
        key_type: &key_type,
    };
    let mut out = constraint_trigger_sql(table, &parent, &key);
    for include in included(ast, model).unwrap_or_default() {
        out.push_str(&constraint_trigger_sql(
            &include.table,
            &parent,
            &include.link,
        ));
    }
    out
}

/// One aggregate model's layer: no write access to its snapshot table for the API roles, its
/// aggregate columns, and its deferred triggers.
pub fn model_layer_sql(ast: &SchemaAst, schema: &str, model: &ModelAst) -> String {
    let versions_table = versions_table_name(model.table_name());
    let table = SnapshotTable {
        schema,
        model_table: model.table_name(),
        versions_table: &versions_table,
        labelled: versions_of(model).is_some_and(|v| v.labels.is_some()),
    };
    format!(
        "REVOKE INSERT, UPDATE ON {} FROM authenticated;\n\n{}{}",
        table.target(),
        versions_columns_sql(&table),
        model_triggers_sql(ast, schema, model),
    )
}

// ─── The shared functions ─────────────────────────────────────────────────────

/// `template` with the helper and RPC schemas and the write path filled in.
fn fill(template: &str, schema: &str) -> String {
    template
        .replace("@helper@", HELPER_SCHEMA)
        .replace("@rpc@", &quote_ident(RPC_SCHEMA))
        .replace("@write_path@", &write_search_path(schema))
        .replace("@path@", PINNED_PATH)
}

/// Every function the aggregate layer and app-facing history need, for a schema with a versioned
/// model keyed on one field. After the registry, whose row type they take.
pub fn shared_functions_sql(schema: &str) -> String {
    let filled =
        |templates: &[&str]| -> String { templates.iter().map(|t| fill(t, schema)).collect() };
    // The heads' policy calls `record_visible` and `current_version` reads the heads, so the table
    // comes between the two.
    format!(
        "{}{}{}",
        filled(&[SETTINGS_SQL, NEWEST_SQL, VISIBILITY_SQL]),
        heads_sql(),
        filled(&[TAKE_SQL, HISTORY_SQL, DIFF_SQL, RESTORE_SQL, GRANTS_SQL]),
    )
}

/// The newest version of each record of a model taking one version per save, for
/// `current_version`. Its own table rather than a read of the snapshot table, whose policy shows
/// a caller only the versions they made: a head says only a version number and label, and its
/// policy is the record's own read rule, applied as the caller through `record_visible`.
fn heads_sql() -> String {
    let table = format!("{}.{}", quote_ident(HELPER_SCHEMA), quote_ident(HEADS));
    let policy = quote_ident(HEADS_POLICY);
    format!(
        "-- The newest version of each record of a model taking one version per save.\n\
         CREATE TABLE IF NOT EXISTS {table} (\n    \
         \"table_name\" TEXT NOT NULL,\n    \
         \"record_id\" TEXT NOT NULL,\n    \
         \"version\" INTEGER NOT NULL,\n    \
         \"label\" TEXT,\n    \
         PRIMARY KEY (\"table_name\", \"record_id\")\n\
         );\n\n\
         ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;\n\
         DROP POLICY IF EXISTS {policy} ON {table};\n\
         CREATE POLICY {policy} ON {table}\n  \
         FOR SELECT TO {HEADS_READERS} USING ({HELPER_SCHEMA}.record_visible(\"table_name\", \"record_id\"));\n\
         REVOKE ALL ON {table} FROM PUBLIC, anon, {HEADS_READERS};\n\
         GRANT SELECT ON {table} TO {HEADS_READERS};\n\n"
    )
}

/// The block that lets each snapshot table of a model that no longer labels its versions take an
/// unlabelled one: its label columns, if it has them, stop being `NOT NULL`. The labels already
/// recorded stay. After the registry rows, which say which models label.
pub fn relax_labels_sql() -> String {
    let body = fill(RELAX_BODY, "public");
    format!("{}\n\n", do_block(RELAX_TAG, &body))
}

const RELAX_BODY: &str = r#"
DECLARE
  entry @helper@.versioned_models;
  col text;
BEGIN
  FOR entry IN SELECT * FROM @helper@.versioned_models WHERE "labels" IS NULL LOOP
    FOREACH col IN ARRAY ARRAY['major', 'minor', 'patch'] LOOP
      IF EXISTS (SELECT 1 FROM information_schema.columns c
                  WHERE c.table_schema = entry."schema_name" AND c.table_name = entry."versions_table"
                    AND c.column_name = col AND c.is_nullable = 'NO') THEN
        EXECUTE format('ALTER TABLE %I.%I ALTER COLUMN %I DROP NOT NULL',
          entry."schema_name", entry."versions_table", col);
      END IF;
    END LOOP;
  END LOOP;
END
"#;

const SETTINGS_SQL: &str = r#"-- Aggregate versions (`aggregate_versions`).
--
-- A request header PostgREST passes through `request.headers`, by its lower-case name, or NULL.
CREATE OR REPLACE FUNCTION @helper@.version_header(p_header text)
  RETURNS text LANGUAGE sql STABLE SET search_path = @path@ AS $fn$
    SELECT NULLIF(NULLIF(current_setting('request.headers', true), '')::jsonb ->> p_header, '');
  $fn$;

-- A version setting: the transaction setting the server sets, or when that is unset or empty the
-- request header, so a plain REST write carries it too.
CREATE OR REPLACE FUNCTION @helper@.version_setting(p_setting text, p_header text)
  RETURNS text LANGUAGE sql STABLE SET search_path = @path@ AS $fn$
    SELECT COALESCE(NULLIF(current_setting(p_setting, true), ''), @helper@.version_header(p_header));
  $fn$;

-- `1.0.2` for a version row with a label, NULL for one without.
CREATE OR REPLACE FUNCTION @helper@.version_label(v jsonb)
  RETURNS text LANGUAGE sql IMMUTABLE SET search_path = @path@ AS $fn$
    SELECT CASE WHEN jsonb_typeof(v -> 'major') = 'number'
      THEN concat_ws('.', v ->> 'major', v ->> 'minor', v ->> 'patch') END;
  $fn$;

-- The change summary the write carries, at most 2000 characters. The setting the nested route
-- sets is plain text; the `Supatype-Change-Summary` header is base64 of the UTF-8 text, because a
-- header cannot carry line breaks or every character.
CREATE OR REPLACE FUNCTION @helper@.version_change_summary()
  RETURNS text LANGUAGE plpgsql STABLE SET search_path = @path@ AS $fn$
  DECLARE
    summary text := NULLIF(current_setting('supatype.change_summary', true), '');
    encoded text;
  BEGIN
    IF summary IS NULL THEN
      encoded := @helper@.version_header('supatype-change-summary');
      BEGIN
        summary := convert_from(decode(encoded, 'base64'), 'UTF8');
      EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_change_summary',
          HINT = 'The Supatype-Change-Summary header carries base64 of the summary''s UTF-8 text.';
      END;
    END IF;
    IF char_length(summary) > 2000 THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'change_summary_too_long',
        HINT = 'A change summary holds at most 2000 characters.';
    END IF;
    RETURN summary;
  END;
  $fn$;

-- The label after `newest`, bumped as the write asks (`patch` when it says nothing). A record's
-- first version is `1.0.0`, whatever was asked.
CREATE OR REPLACE FUNCTION @helper@.next_version_label(newest jsonb)
  RETURNS integer[] LANGUAGE plpgsql STABLE SET search_path = @path@ AS $fn$
  DECLARE
    bump text := COALESCE(
      @helper@.version_setting('supatype.version_bump', 'supatype-version-bump'), 'patch');
    major integer;
    minor integer;
    patch integer;
  BEGIN
    IF bump NOT IN ('major', 'minor', 'patch') THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_version_bump',
        HINT = 'Send major, minor or patch.';
    END IF;
    IF jsonb_typeof(newest -> 'major') IS DISTINCT FROM 'number' THEN
      RETURN ARRAY[1, 0, 0];
    END IF;
    major := (newest ->> 'major')::integer;
    minor := (newest ->> 'minor')::integer;
    patch := (newest ->> 'patch')::integer;
    RETURN CASE bump
      WHEN 'major' THEN ARRAY[major + 1, 0, 0]
      WHEN 'minor' THEN ARRAY[major, minor + 1, 0]
      ELSE ARRAY[major, minor, patch + 1] END;
  END;
  $fn$;

"#;

const NEWEST_SQL: &str = r#"-- The newest version of a record, as `{version, major, minor, patch}`, or NULL when it has
-- none. Definer, and taking the table by name so the registry checks it: the number of a record's
-- newest version is the record's, whoever asks, and nothing else of the row is returned.
CREATE OR REPLACE FUNCTION @helper@.newest_version(p_table text, p_record text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = @path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(p_table);
    hit jsonb;
  BEGIN
    EXECUTE format('SELECT to_jsonb(v) FROM %I.%I v WHERE v.%I = $1::%s ORDER BY v.%I DESC LIMIT 1',
      entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type", 'version')
      INTO hit USING p_record;
    IF hit IS NULL THEN
      RETURN NULL;
    END IF;
    RETURN jsonb_build_object('version', hit -> 'version', 'major', hit -> 'major',
      'minor', hit -> 'minor', 'patch', hit -> 'patch');
  END;
  $fn$;

-- Refuse a write whose expected version is not the record's newest: `PT409`, which PostgREST
-- answers 409, with a JSON DETAIL the server maps by its `code`. A record with no version yet has
-- nothing to be stale against. `7` compares the integer; `1.0.1` the label, on a labelled model.
CREATE OR REPLACE FUNCTION @helper@.refuse_stale_version(
  entry @helper@.versioned_models, p_record text, newest jsonb)
  RETURNS void LANGUAGE plpgsql STABLE SET search_path = @path@ AS $fn$
  DECLARE
    expected text := @helper@.version_setting('supatype.expected_version', 'supatype-expected-version');
    current text;
  BEGIN
    IF expected IS NULL OR newest IS NULL THEN
      RETURN;
    END IF;
    IF expected ~ '^\d+$' THEN
      current := newest ->> 'version';
    ELSIF expected ~ '^\d+\.\d+\.\d+$' AND entry."labels" IS NOT NULL THEN
      current := @helper@.version_label(newest);
    ELSE
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_expected_version',
        HINT = 'Send the version read: its number, or its label (1.0.1) on a labelled model.';
    END IF;
    IF string_to_array(expected, '.')::numeric[] = string_to_array(current, '.')::numeric[] THEN
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE = 'PT409', MESSAGE = 'version_conflict',
      DETAIL = format('{"code":"version_conflict","table":%s,"key":%s,"expected":%s,"current":%s}',
        to_json(entry."table_name")::text, to_json(p_record)::text, to_json(expected)::text,
        COALESCE(to_json(current)::text, 'null')),
      HINT = 'Read the record again and apply the change to the current version.';
  END;
  $fn$;

"#;

const VISIBILITY_SQL: &str = r#"-- Whether the caller can read the row of `p_schema.p_table` keyed `p_record`: the table's own read
-- policy, applied as the caller. The trigger path passes the table's identity, which it knows, so
-- a caller who may not read the registry (`anon`) is answered too.
CREATE OR REPLACE FUNCTION @helper@.row_visible(
  p_schema text, p_table text, p_key text, p_type text, p_record text)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = @path@ AS $fn$
  DECLARE
    visible boolean;
  BEGIN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I WHERE %I = $1::%s)', p_schema, p_table, p_key, p_type)
      INTO visible USING p_record;
    RETURN visible;
  END;
  $fn$;

-- [`row_visible`] for a record of a versioned model, named by its table.
CREATE OR REPLACE FUNCTION @helper@.record_visible(p_table text, p_record text)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = @path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(p_table);
  BEGIN
    RETURN @helper@.row_visible(entry."schema_name", entry."table_name", entry."primary_key",
      entry."primary_key_type", p_record);
  END;
  $fn$;

-- Refuse a caller who cannot read a record: `42501` with a JSON DETAIL the server maps by `code`.
-- A record that does not exist is refused the same way, so the answer says nothing of which.
CREATE OR REPLACE FUNCTION @helper@.refuse_hidden_record(p_schema text, p_table text, p_record text)
  RETURNS void LANGUAGE plpgsql SET search_path = @path@ AS $fn$
  BEGIN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = format('record %s of "%s.%s" does not exist or cannot be read', p_record, p_schema, p_table),
      DETAIL = format('{"code":"record_not_visible","table":%s,"key":%s}',
        to_json(p_table)::text, to_json(p_record)::text),
      SCHEMA = p_schema, TABLE = p_table;
  END;
  $fn$;

-- Refuse a call from anywhere but a trigger. The functions that take a version run as their owner
-- and are reached through the version triggers, which check the caller first; called directly,
-- they would skip that check.
CREATE OR REPLACE FUNCTION @helper@.refuse_outside_trigger()
  RETURNS void LANGUAGE plpgsql STABLE SET search_path = @path@ AS $fn$
  BEGIN
    IF pg_catalog.pg_trigger_depth() < 1 THEN
      RAISE EXCEPTION USING ERRCODE = '42501',
        MESSAGE = 'a version is taken only by the version triggers, at commit';
    END IF;
  END;
  $fn$;

-- Whether a record exists, whoever can read it. Only from a trigger, which has already found the
-- caller cannot read it and must tell a record gone from one hidden.
CREATE OR REPLACE FUNCTION @helper@.record_exists(p_table text, p_record text)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = @path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(p_table);
    found_it boolean;
  BEGIN
    PERFORM @helper@.refuse_outside_trigger();
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I WHERE %I = $1::%s)', entry."schema_name",
      entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO found_it USING p_record;
    RETURN found_it;
  END;
  $fn$;

"#;

const TAKE_SQL: &str = r#"-- The rows of each included relation of a record, keyed by relation: a hasMany's as an array in
-- key order, a hasOne's as one object or null.
CREATE OR REPLACE FUNCTION @helper@.aggregate_children(entry @helper@.versioned_models, p_record text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = @path@ AS $fn$
  DECLARE
    inc jsonb;
    picked jsonb;
    ordering text;
    children jsonb := '{}'::jsonb;
  BEGIN
    FOR inc IN SELECT t.value FROM jsonb_array_elements(entry."include") AS t(value) LOOP
      IF inc ->> 'kind' = 'hasOne' THEN
        EXECUTE format('SELECT to_jsonb(c) FROM %I.%I c WHERE c.%I = $1::%s LIMIT 1',
          inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type")
          INTO picked USING p_record;
      ELSE
        SELECT string_agg(format('c.%I', k.name), ', ' ORDER BY k.ord) INTO ordering
          FROM jsonb_array_elements_text(inc -> 'key') WITH ORDINALITY AS k(name, ord);
        EXECUTE format(
          'SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY %s), ''[]''::jsonb) FROM %I.%I c WHERE c.%I = $1::%s',
          ordering, inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type")
          INTO picked USING p_record;
      END IF;
      children := children || jsonb_build_object(inc ->> 'field', picked);
    END LOOP;
    RETURN children;
  END;
  $fn$;

-- Which physical rows a record and its included rows are now: every write makes a new row version
-- with its own `ctid`, so two equal fingerprints in one transaction mean nothing was written
-- between them. Far cheaper than the snapshot it stands for.
CREATE OR REPLACE FUNCTION @helper@.aggregate_fingerprint(entry @helper@.versioned_models, p_record text)
  RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = @path@ AS $fn$
  DECLARE
    inc jsonb;
    part text;
    parts text;
  BEGIN
    EXECUTE format('SELECT t.ctid::text || t.xmin::text FROM %I.%I t WHERE t.%I = $1::%s',
      entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO parts USING p_record;
    FOR inc IN SELECT t.value FROM jsonb_array_elements(entry."include") AS t(value) LOOP
      EXECUTE format(
        'SELECT string_agg(c.ctid::text || c.xmin::text, '','' ORDER BY c.ctid) FROM %I.%I c WHERE c.%I = $1::%s',
        inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type")
        INTO part USING p_record;
      parts := concat_ws('|', parts, inc ->> 'field', part);
    END LOOP;
    RETURN md5(parts);
  END;
  $fn$;

-- Record the first version of a record in this transaction: checked against the version the
-- write expected, labelled, and noted as the record's newest for `current_version`.
CREATE OR REPLACE FUNCTION @helper@.insert_aggregate_version(
  entry @helper@.versioned_models, p_record text, data jsonb, fingerprint text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = @path@ AS $fn$
  DECLARE
    newest jsonb := @helper@.newest_version(entry."table_name", p_record);
    next_version integer := COALESCE((newest ->> 'version')::integer, 0) + 1;
    label integer[];
  BEGIN
    PERFORM @helper@.refuse_stale_version(entry, p_record, newest);
    IF entry."labels" IS NOT NULL THEN
      label := @helper@.next_version_label(newest);
    END IF;
    EXECUTE format('INSERT INTO %I.%I ("record_id", "version", "status", "data", "children",
        "change_summary", "created_by", "taken_in", "fingerprint"%s)
      VALUES ($1::%s, $2, ''published'', $3, $4, $5, $6, pg_catalog.pg_current_xact_id(), $7%s)',
      entry."schema_name", entry."versions_table",
      CASE WHEN label IS NULL THEN '' ELSE ', "major", "minor", "patch"' END,
      entry."primary_key_type", CASE WHEN label IS NULL THEN '' ELSE ', $8, $9, $10' END)
      USING p_record, next_version, data, @helper@.aggregate_children(entry, p_record),
            @helper@.version_change_summary(), @helper@.jwt_uid(), fingerprint,
            label[1], label[2], label[3];
    INSERT INTO @helper@.version_heads ("table_name", "record_id", "version", "label")
      VALUES (entry."table_name", p_record, next_version, array_to_string(label, '.'))
      ON CONFLICT ("table_name", "record_id")
      DO UPDATE SET "version" = EXCLUDED."version", "label" = EXCLUDED."label";
  END;
  $fn$;

-- Take a record's version for this transaction. The first event for it records one; a later one
-- finds it by the transaction that took it and, when the record or its included rows were written
-- since (a statement after `SET CONSTRAINTS ... IMMEDIATE`), takes it again in place, so the
-- version is the state the transaction commits. A record gone by then records nothing.
CREATE OR REPLACE FUNCTION @helper@.take_aggregate_version(p_table text, p_record text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = @path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(p_table);
    data jsonb;
    fingerprint text;
    mine jsonb;
  BEGIN
    PERFORM @helper@.refuse_outside_trigger();
    -- One save of a record at a time: a second waits here, then sees the first's version.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_table || ':' || p_record, 0));
    EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
      entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO data USING p_record;
    IF data IS NULL THEN
      RETURN;
    END IF;
    fingerprint := @helper@.aggregate_fingerprint(entry, p_record);
    EXECUTE format('SELECT to_jsonb(v) FROM %I.%I v WHERE v."record_id" = $1::%s
        AND v."taken_in" = pg_catalog.pg_current_xact_id() ORDER BY v."version" DESC LIMIT 1',
      entry."schema_name", entry."versions_table", entry."primary_key_type")
      INTO mine USING p_record;
    IF mine IS NULL THEN
      PERFORM @helper@.insert_aggregate_version(entry, p_record, data, fingerprint);
    ELSIF mine ->> 'fingerprint' IS DISTINCT FROM fingerprint THEN
      EXECUTE format('UPDATE %I.%I SET "data" = $3, "children" = $4, "fingerprint" = $5
          WHERE "record_id" = $1::%s AND "version" = $2',
        entry."schema_name", entry."versions_table", entry."primary_key_type")
        USING p_record, (mine ->> 'version')::integer, data,
              @helper@.aggregate_children(entry, p_record), fingerprint;
    END IF;
  END;
  $fn$;

-- One record a trigger event names: versioned when the caller can read it, refused when it exists
-- and the caller cannot, so nobody versions, and then reads, a record hidden from them. Runs as
-- the caller, before anything that runs as the owner.
CREATE OR REPLACE FUNCTION @helper@.version_record(
  p_schema text, p_table text, p_key text, p_type text, p_record text)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = @path@ AS $fn$
  BEGIN
    IF @helper@.row_visible(p_schema, p_table, p_key, p_type, p_record) THEN
      PERFORM @helper@.take_aggregate_version(p_table, p_record);
    ELSIF @helper@.record_exists(p_table, p_record) THEN
      PERFORM @helper@.refuse_hidden_record(p_schema, p_table, p_record);
    END IF;
  END;
  $fn$;

-- The function behind every deferred trigger, as the caller: the record of table `TG_ARGV[0]`
-- (in schema `TG_ARGV[2]`, keyed by `TG_ARGV[3]` of type `TG_ARGV[4]`) the row names through
-- column `TG_ARGV[1]`, before and after the write. A child moved to another record versions both.
CREATE OR REPLACE FUNCTION @helper@.note_aggregate_change() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = @path@ AS $fn$
  DECLARE
    new_key text;
    old_key text;
  BEGIN
    IF TG_OP <> 'DELETE' THEN
      new_key := to_jsonb(NEW) ->> TG_ARGV[1];
    END IF;
    IF TG_OP <> 'INSERT' THEN
      old_key := to_jsonb(OLD) ->> TG_ARGV[1];
    END IF;
    IF new_key IS NOT NULL THEN
      PERFORM @helper@.version_record(TG_ARGV[2], TG_ARGV[0], TG_ARGV[3], TG_ARGV[4], new_key);
    END IF;
    IF old_key IS NOT NULL AND old_key IS DISTINCT FROM new_key THEN
      PERFORM @helper@.version_record(TG_ARGV[2], TG_ARGV[0], TG_ARGV[3], TG_ARGV[4], old_key);
    END IF;
    RETURN NULL;
  END;
  $fn$;

"#;

const HISTORY_SQL: &str = r#"-- One version of a record, by its number (`7`) or on a labelled model its label (`1.0.2`), as the
-- caller may read it, with its `label`.
CREATE OR REPLACE FUNCTION @helper@.find_version(
  entry @helper@.versioned_models, p_record text, p_version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = @path@ AS $fn$
  DECLARE
    hit jsonb;
    parts integer[];
  BEGIN
    IF p_version ~ '^\d+$' THEN
      EXECUTE format('SELECT to_jsonb(v) FROM %I.%I v WHERE v.%I = $1::%s AND v.%I = $2',
        entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type", 'version')
        INTO hit USING p_record, p_version::integer;
    ELSIF p_version ~ '^\d+\.\d+\.\d+$' AND entry."labels" IS NOT NULL THEN
      parts := string_to_array(p_version, '.')::integer[];
      EXECUTE format(
        'SELECT to_jsonb(v) FROM %I.%I v WHERE v.%I = $1::%s AND v.%I = $2 AND v.%I = $3 AND v.%I = $4
          ORDER BY v.%I DESC LIMIT 1',
        entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type",
        'major', 'minor', 'patch', 'version')
        INTO hit USING p_record, parts[1], parts[2], parts[3];
    ELSE
      RAISE EXCEPTION 'invalid version %', p_version USING ERRCODE = '22023',
        HINT = 'Name a version by its number, or its label (1.0.2) on a labelled model.';
    END IF;
    IF hit IS NULL THEN
      RAISE EXCEPTION 'no version % of % in %', p_version, p_record, entry."table_name"
        USING ERRCODE = '02000';
    END IF;
    RETURN hit || jsonb_build_object('label', @helper@.version_label(hit));
  END;
  $fn$;

-- What a history list shows of a version: everything but its content.
CREATE OR REPLACE FUNCTION @helper@.version_summary(v jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = @path@ AS $fn$
    SELECT jsonb_build_object('version', v -> 'version', 'label', @helper@.version_label(v),
      'status', v -> 'status', 'change_summary', v -> 'change_summary',
      'created_at', v -> 'created_at', 'created_by', v -> 'created_by');
  $fn$;

-- A record's versions, newest first, as the caller may read them.
CREATE OR REPLACE FUNCTION @rpc@.list_versions(model_table text, record_id text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = @path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(model_table);
    hit jsonb;
  BEGIN
    EXECUTE format(
      'SELECT COALESCE(jsonb_agg(@helper@.version_summary(to_jsonb(v)) ORDER BY v.%I DESC), ''[]''::jsonb)
         FROM %I.%I v WHERE v.%I = $1::%s',
      'version', entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type")
      INTO hit USING record_id;
    RETURN hit;
  END;
  $fn$;

-- The record's newest version as `{version, label}`, for a form to send back as its expected
-- version, or NULL when the caller cannot read the record or it has no version yet. Read from
-- `version_heads`, whose policy is the record's own read rule applied as the caller, so nothing
-- is told about a record the caller cannot read. A model taking its versions per write, not per
-- save, keeps no heads and answers NULL: it has no expected-version check to fill.
CREATE OR REPLACE FUNCTION @rpc@.current_version(model_table text, record_id text)
  RETURNS jsonb LANGUAGE sql STABLE SECURITY INVOKER SET search_path = @path@ AS $fn$
    SELECT jsonb_build_object('version', h."version", 'label', h."label")
      FROM @helper@.version_heads h
     WHERE h."table_name" = (@helper@.versioned_model(model_table))."table_name"
       AND h."record_id" = current_version.record_id;
  $fn$;

-- One version with its content: the record's row (`data`) and its included rows (`children`).
CREATE OR REPLACE FUNCTION @rpc@.get_version(model_table text, record_id text, version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = @path@ AS $fn$
  DECLARE
    hit jsonb := @helper@.find_version(@helper@.versioned_model(model_table), record_id, version);
  BEGIN
    RETURN @helper@.version_summary(hit) || jsonb_build_object(
      'data', hit -> 'data', 'children', COALESCE(hit -> 'children', '{}'::jsonb));
  END;
  $fn$;

"#;

const DIFF_SQL: &str = r#"-- A row's fields that differ between two snapshots of it, by name.
CREATE OR REPLACE FUNCTION @helper@.field_changes(a jsonb, b jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = @path@ AS $fn$
    SELECT COALESCE(jsonb_agg(jsonb_build_object('field', k.name, 'from', a -> k.name, 'to', b -> k.name)
                              ORDER BY k.name), '[]'::jsonb)
      FROM (SELECT jsonb_object_keys(COALESCE(a, '{}'::jsonb))
            UNION SELECT jsonb_object_keys(COALESCE(b, '{}'::jsonb))) AS k(name)
     WHERE (a -> k.name) IS DISTINCT FROM (b -> k.name);
  $fn$;

-- An included relation's rows as an array, whether a hasMany's array, a hasOne's object or none.
CREATE OR REPLACE FUNCTION @helper@.as_rows(v jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = @path@ AS $fn$
    SELECT CASE jsonb_typeof(v) WHEN 'array' THEN v
      WHEN 'object' THEN jsonb_build_array(v) ELSE '[]'::jsonb END;
  $fn$;

-- Child rows added, removed and changed between two snapshots, matched by the child's key.
CREATE OR REPLACE FUNCTION @helper@.row_changes(a jsonb, b jsonb, p_key jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = @path@ AS $fn$
    WITH ra AS (
      SELECT r.item, (SELECT jsonb_object_agg(k.name, r.item -> k.name)
                       FROM jsonb_array_elements_text(p_key) AS k(name)) AS id
        FROM jsonb_array_elements(@helper@.as_rows(a)) AS r(item)
    ), rb AS (
      SELECT r.item, (SELECT jsonb_object_agg(k.name, r.item -> k.name)
                       FROM jsonb_array_elements_text(p_key) AS k(name)) AS id
        FROM jsonb_array_elements(@helper@.as_rows(b)) AS r(item)
    )
    SELECT jsonb_build_object(
      'added', COALESCE((SELECT jsonb_agg(rb.item ORDER BY rb.id::text) FROM rb
                          WHERE NOT EXISTS (SELECT 1 FROM ra WHERE ra.id = rb.id)), '[]'::jsonb),
      'removed', COALESCE((SELECT jsonb_agg(ra.item ORDER BY ra.id::text) FROM ra
                            WHERE NOT EXISTS (SELECT 1 FROM rb WHERE rb.id = ra.id)), '[]'::jsonb),
      'changed', COALESCE((SELECT jsonb_agg(jsonb_build_object('key', ra.id,
                                    'fields', @helper@.field_changes(ra.item, rb.item)) ORDER BY ra.id::text)
                             FROM ra JOIN rb ON rb.id = ra.id WHERE ra.item IS DISTINCT FROM rb.item), '[]'::jsonb));
  $fn$;

-- What changed between two versions of a record: its fields, and each included relation's rows.
CREATE OR REPLACE FUNCTION @rpc@.diff_versions(
  model_table text, record_id text, from_version text, to_version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = @path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(model_table);
    a jsonb := @helper@.find_version(entry, record_id, from_version);
    b jsonb := @helper@.find_version(entry, record_id, to_version);
  BEGIN
    RETURN jsonb_build_object(
      'record_id', record_id,
      'from', COALESCE(a ->> 'label', a ->> 'version'),
      'to', COALESCE(b ->> 'label', b ->> 'version'),
      'fields', @helper@.field_changes(a -> 'data', b -> 'data'),
      'children', COALESCE((
        SELECT jsonb_object_agg(i.inc ->> 'field', @helper@.row_changes(
          a -> 'children' -> (i.inc ->> 'field'), b -> 'children' -> (i.inc ->> 'field'), i.inc -> 'key'))
          FROM jsonb_array_elements(entry."include") AS i(inc)), '{}'::jsonb));
  END;
  $fn$;

"#;

const RESTORE_SQL: &str = r#"-- Put a snapshot's values back into a record's row, as the caller. Only the columns the snapshot
-- holds: a column added since keeps its value rather than becoming NULL.
CREATE OR REPLACE FUNCTION @helper@.restore_record_row(
  entry @helper@.versioned_models, p_record text, snapshot jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = @write_path@ AS $fn$
  DECLARE
    assignments text;
    updated integer;
  BEGIN
    SELECT string_agg(format('%I = (src.r).%I', c.column_name, c.column_name), ', ')
      INTO assignments
      FROM information_schema.columns c
     WHERE c.table_schema = entry."schema_name" AND c.table_name = entry."table_name"
       AND c.column_name <> entry."primary_key" AND snapshot ? c.column_name
       AND c.is_generated = 'NEVER'
       AND NOT (c.is_identity = 'YES' AND c.identity_generation = 'ALWAYS');
    IF assignments IS NULL THEN
      RETURN;
    END IF;
    EXECUTE format(
      'UPDATE %I.%I SET %s FROM (SELECT jsonb_populate_record(NULL::%I.%I, $2) AS r) src WHERE %I = $1::%s',
      entry."schema_name", entry."table_name", assignments, entry."schema_name", entry."table_name",
      entry."primary_key", entry."primary_key_type")
      USING p_record, snapshot;
    GET DIAGNOSTICS updated = ROW_COUNT;
    IF updated = 0 THEN
      RAISE EXCEPTION 'not permitted to restore % in %, or no such record', p_record, entry."table_name"
        USING ERRCODE = '42501';
    END IF;
  END;
  $fn$;

-- Make an included relation's rows for a record the snapshot's, as the caller: rows the snapshot
-- does not hold are deleted, the rest are written back by their key.
CREATE OR REPLACE FUNCTION @helper@.restore_child_rows(
  entry @helper@.versioned_models, inc jsonb, p_record text, snapshot jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = @write_path@ AS $fn$
  DECLARE
    snapshot_rows jsonb := @helper@.as_rows(snapshot);
    matches text;
    key_list text;
    columns text;
    updates text;
    gone text;
    expected bigint;
    deleted bigint;
  BEGIN
    SELECT string_agg(format('s.%I = c.%I', k.name, k.name), ' AND '), string_agg(format('%I', k.name), ', ')
      INTO matches, key_list FROM jsonb_array_elements_text(inc -> 'key') AS k(name);
    gone := format(
      '%I.%I c WHERE c.%I = $1::%s
         AND NOT EXISTS (SELECT 1 FROM jsonb_populate_recordset(NULL::%I.%I, $2) s WHERE %s)',
      inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type",
      inc ->> 'schema', inc ->> 'table', matches);
    -- A row the caller's delete rule spares is skipped without an error, which would leave a
    -- restore that is neither the version nor what was there: count first, and refuse a shortfall.
    EXECUTE 'SELECT count(*) FROM ' || gone INTO expected USING p_record, snapshot_rows;
    EXECUTE 'DELETE FROM ' || gone USING p_record, snapshot_rows;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    IF deleted <> expected THEN
      RAISE EXCEPTION 'not permitted to restore % in %: % of the % rows of "%" it no longer holds cannot be deleted',
        p_record, entry."table_name", expected - deleted, expected, inc ->> 'table'
        USING ERRCODE = '42501';
    END IF;
    IF jsonb_array_length(snapshot_rows) = 0 THEN
      RETURN;
    END IF;
    SELECT string_agg(format('%I', c.column_name), ', '),
           string_agg(format('%I = EXCLUDED.%I', c.column_name, c.column_name), ', ')
             FILTER (WHERE NOT ((inc -> 'key') ? c.column_name)
                       AND NOT (c.is_identity = 'YES' AND c.identity_generation = 'ALWAYS'))
      INTO columns, updates
      FROM information_schema.columns c
     WHERE c.table_schema = inc ->> 'schema' AND c.table_name = inc ->> 'table'
       AND (snapshot_rows -> 0) ? c.column_name AND c.is_generated = 'NEVER';
    EXECUTE format(
      'INSERT INTO %I.%I (%s) OVERRIDING SYSTEM VALUE
         SELECT %s FROM jsonb_populate_recordset(NULL::%I.%I, $1) ON CONFLICT (%s) DO %s',
      inc ->> 'schema', inc ->> 'table', columns, columns, inc ->> 'schema', inc ->> 'table', key_list,
      CASE WHEN updates IS NULL THEN 'NOTHING' ELSE 'UPDATE SET ' || updates END)
      USING snapshot_rows;
  END;
  $fn$;

-- Restore a version of a record that keeps no drafts: its row and each included relation's rows
-- become the snapshot's, in one transaction, as the caller, so the model's rules apply. The
-- restore is itself a new version. A caller who cannot read the record is refused before anything
-- about it is looked up. `expected_version` refuses it at commit when the record moved on, as any
-- other save; only a model taking one version per save (`include` or `labels`) checks one.
CREATE OR REPLACE FUNCTION @rpc@.restore_to_version(
  model_table text, record_id text, version text, expected_version text DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = @write_path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(model_table);
    target jsonb;
    inc jsonb;
  BEGIN
    IF entry."drafts" THEN
      RAISE EXCEPTION 'model % keeps drafts, so a restore is saved as a draft', entry."model_name"
        USING ERRCODE = '22023', HINT = 'Call supatype.restore_version, then publish.';
    END IF;
    IF NOT @helper@.record_visible(model_table, record_id) THEN
      PERFORM @helper@.refuse_hidden_record(entry."schema_name", entry."table_name", record_id);
    END IF;
    IF expected_version IS NOT NULL AND entry."labels" IS NULL AND entry."include" = '[]'::jsonb THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_expected_version',
        HINT = 'Only a model whose versions include relations or carry labels checks an expected version.';
    END IF;
    target := @helper@.find_version(entry, record_id, version);
    IF expected_version IS NOT NULL THEN
      PERFORM set_config('supatype.expected_version', expected_version, true);
    END IF;
    PERFORM @helper@.restore_record_row(entry, record_id, target -> 'data');
    FOR inc IN SELECT t.value FROM jsonb_array_elements(entry."include") AS t(value) LOOP
      CONTINUE WHEN NOT (COALESCE(target -> 'children', '{}'::jsonb) ? (inc ->> 'field'));
      PERFORM @helper@.restore_child_rows(
        entry, inc, record_id, target -> 'children' -> (inc ->> 'field'));
    END LOOP;
    RETURN jsonb_build_object('record_id', record_id, 'restored', target -> 'version',
      'label', target -> 'label');
  END;
  $fn$;

"#;

const GRANTS_SQL: &str = r#"-- What runs as the owner is nobody's to call but the version triggers'. The triggers run as the
-- writer, so whoever may write a versioned table needs to reach the two the trigger calls, and
-- each of those refuses a call from outside a trigger. The rest is reached only through them.
REVOKE ALL ON FUNCTION @helper@.aggregate_children(@helper@.versioned_models, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.aggregate_fingerprint(@helper@.versioned_models, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.insert_aggregate_version(@helper@.versioned_models, text, jsonb, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.take_aggregate_version(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.record_exists(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @helper@.take_aggregate_version(text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION @helper@.record_exists(text, text) TO anon, authenticated, service_role;
REVOKE ALL ON FUNCTION @helper@.note_aggregate_change() FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.newest_version(text, text) FROM PUBLIC, authenticated, service_role;

GRANT EXECUTE ON FUNCTION @rpc@.list_versions(text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.current_version(text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.get_version(text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.diff_versions(text, text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.restore_to_version(text, text, text, text) TO authenticated, service_role;

"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_placeholder_is_filled() {
        let sql = shared_functions_sql("public");
        assert!(!sql.contains('@'), "an unfilled placeholder: {sql}");
        assert!(sql.contains("_supatype.take_aggregate_version"));
        assert!(sql.contains("\"supatype\".restore_to_version"));
        assert!(!relax_labels_sql().contains('@'));
    }

    #[test]
    fn the_conflict_is_the_contract_s_error() {
        let sql = shared_functions_sql("public");
        assert!(
            sql.contains("ERRCODE = 'PT409', MESSAGE = 'version_conflict'"),
            "{sql}"
        );
        assert!(
            sql.contains(
                r#"'{"code":"version_conflict","table":%s,"key":%s,"expected":%s,"current":%s}'"#
            ),
            "{sql}"
        );
        assert!(sql.contains(
            "HINT = 'Read the record again and apply the change to the current version.'"
        ));
        for code in [
            "invalid_version_bump",
            "invalid_expected_version",
            "change_summary_too_long",
        ] {
            assert!(
                sql.contains(&format!("ERRCODE = '22023', MESSAGE = '{code}'")),
                "{code}"
            );
        }
    }

    #[test]
    fn the_settings_fall_back_to_the_lower_case_headers() {
        let sql = shared_functions_sql("public");
        for (setting, header) in [
            ("supatype.version_bump", "supatype-version-bump"),
            ("supatype.expected_version", "supatype-expected-version"),
        ] {
            assert!(
                sql.contains(&format!("version_setting('{setting}', '{header}')")),
                "{setting}"
            );
        }
        assert!(sql.contains("current_setting('request.headers', true)"));
    }

    #[test]
    fn the_summary_header_is_decoded_from_base64_and_the_setting_is_plain_text() {
        let sql = shared_functions_sql("public");
        assert!(sql.contains("NULLIF(current_setting('supatype.change_summary', true), '')"));
        assert!(sql.contains("version_header('supatype-change-summary')"));
        assert!(sql.contains("convert_from(decode(encoded, 'base64'), 'UTF8')"));
        assert!(sql.contains("MESSAGE = 'invalid_change_summary'"));
    }

    #[test]
    fn a_trigger_is_deferred_and_names_its_record_by_the_link() {
        let parent = Parent {
            schema: "public",
            table: "interface",
            key: "id",
            key_type: "UUID",
        };
        let sql = constraint_trigger_sql("interface_field", &parent, "interface_id");
        assert!(sql.contains(
            "CREATE CONSTRAINT TRIGGER \"interface_field_interface_versions\" AFTER INSERT OR UPDATE OR DELETE ON \"public\".\"interface_field\""
        ), "{sql}");
        assert!(sql.contains("DEFERRABLE INITIALLY DEFERRED FOR EACH ROW"));
        assert!(sql.contains(
            "note_aggregate_change('interface', 'interface_id', 'public', 'id', 'UUID')"
        ));
        assert!(sql.contains(
            "ALTER TABLE \"public\".\"interface_field\" ENABLE ALWAYS TRIGGER \"interface_field_interface_versions\";"
        ));
        assert_eq!(
            trigger_name("interface", "interface"),
            "interface_versions_aggregate"
        );
    }

    #[test]
    fn the_label_columns_are_backfilled_before_they_become_required() {
        let table = |labelled| SnapshotTable {
            schema: "public",
            model_table: "interface",
            versions_table: "interface_versions",
            labelled,
        };
        let sql = versions_columns_sql(&table(true));
        let backfill = sql
            .find("UPDATE \"public\".\"interface_versions\" v")
            .expect("a backfill");
        let required = sql.find("SET NOT NULL").expect("NOT NULL");
        assert!(backfill < required, "{sql}");
        assert!(sql.contains("\"patch\" = n.rank - 1"));
        let unlabelled = versions_columns_sql(&table(false));
        assert!(!unlabelled.contains("ADD COLUMN \"major\""), "{unlabelled}");
        assert!(unlabelled.contains("\"taken_in\" XID8"));
        assert!(
            unlabelled.contains("NULL::text"),
            "an unlabelled head has no label"
        );
        assert!(unlabelled.contains("\"children\" JSONB NOT NULL DEFAULT '{}'"));
    }
}
