use super::composite_links;
use crate::differ::column_diff::field_pg_type;
use crate::differ::consent::{assert_covered, Consent};
use crate::differ::{ColumnDependencySnapshot, DiffOutput, Operation, Risk};
use crate::generator::sql::column_conversion::{
    add_column_backfill_default, kind_migrate_pre_update, rich_text_default_sql,
    using_expr_for_alter, ConversionStrategy, ConversionStrategyKind,
};
use crate::generator::sql::online::{self, AfterCommit, Online, OnlineTables};
use crate::generator::sql::recreate::{
    recreate_column_sql, retype_column_sql, ColumnSite, Reconciled,
};
use crate::generator::sql::settled::Settled;
use crate::introspector::fingerprint::ObjectKind;
use crate::ledger::reconcile;
use crate::managed::ObjectNames;
use crate::parser::ast::{
    scalar_of, DefaultValueAst, FieldAst, IndexAst, ModelAst, RelationCardinality,
    RelationFieldAst, ScalarFieldAst, SchemaAst, ValidationAst,
};
use crate::sql_quote::{
    comment_text, do_block, dollar_quote, quote_ident, quote_literal, quote_qualified,
    raise_message,
};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

/// A push refused because the schema declares tables Supatype does not manage.
///
/// A type rather than only a message so a caller can act on it: the CLI offers to adopt exactly
/// these tables, which it used to find out by matching the wording below.
#[derive(Debug)]
pub struct UnmanagedModelTables {
    pub tables: Vec<String>,
}

/// The stable name a caller matches on, in the engine's JSON output and the server's response.
pub const UNMANAGED_MODEL_TABLES: &str = "unmanaged_model_tables";

impl std::fmt::Display for UnmanagedModelTables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tables = self.tables.join(", ");
        write!(
            f,
            "Your schema declares model(s) for table(s) Supatype does not manage: {tables}.\n\n\
             Nothing was applied. These tables already exist and Supatype did not create them, so \
             a push may neither alter them nor attach access rules to them, and leaving them in the \
             API without those rules would serve them under whatever privileges they already \
             have.\n\n\
             What to do:\n\
             • Run `supatype adopt` to bring them under management (it shows the SQL first)\n\
             • Or point the model at a different table with `tableName`\n\n\
             If these tables were created by an older Supatype that did not stamp tables, `adopt` \
             is the right move: one run and pushes work as before."
        )
    }
}

impl std::error::Error for UnmanagedModelTables {}

/// Refuse a push whose schema declares a table Supatype does not manage.
///
/// Public because the check has to happen at the *entry* to a push, not only where SQL is rendered:
/// an unchanged schema produces an empty diff, skips the renderer, and would otherwise report
/// "schema pushed" while a declared table sat in the API with none of its rules applied.
pub fn assert_no_unmanaged_model_tables(diff: &DiffOutput) -> Result<()> {
    if diff.unmanaged_model_tables.is_empty() {
        return Ok(());
    }
    Err(UnmanagedModelTables {
        tables: diff.unmanaged_model_tables.clone(),
    }
    .into())
}

fn assert_forward_allowed(diff: &DiffOutput, consent: &Consent) -> Result<()> {
    // Defence in depth for library callers that render SQL without going through a push entry point.
    assert_no_unmanaged_model_tables(diff)?;
    assert_consent(diff, consent)
}

/// Refuse a diff that drops data, fills existing rows, widens access or rewrites a large table
/// unless `consent` allows it: `Refuse` refuses all of it, `All` none, and `Keys` any item whose key is not in the set
/// ([`ConsentChanged`]). Public because a push asks it before it renders anything, to record the
/// refusal with what it would have run.
pub fn assert_consent(diff: &DiffOutput, consent: &Consent) -> Result<()> {
    match consent {
        Consent::All => Ok(()),
        Consent::Keys(keys) => Ok(assert_covered(&diff.consent_keys(), keys)?),
        Consent::Refuse => refuse_unconsented(diff),
    }
}

fn refuse_unconsented(diff: &DiffOutput) -> Result<()> {
    // The history a reshape would lose is named, rather than counted among the destructive ones.
    if let Some(reshape) = diff.versions_reshapes.iter().find(|r| r.refuses()) {
        bail!(reshape.message());
    }
    if diff.summary.is_destructive {
        bail!(
            "{} destructive operation(s) detected. Use --force to proceed.",
            diff.summary.destructive
        );
    }
    if let Some(refusal) = crate::differ::backfills::refusal(&diff.backfills) {
        bail!(refusal);
    }
    if let Some(refusal) = crate::access_changes::refusal(&diff.access_changes) {
        bail!(refusal);
    }
    // IN-C 3: a rewrite that stops a large table's reads and writes needs the same consent.
    if let Some(refusal) = crate::differ::rewrites::refusal(&diff.rewrites) {
        bail!(refusal);
    }
    Ok(())
}

/// The differ's operations alone, as the forward script of a migration file. For the tests and
/// tools that render a diff with no reconcile; a push goes through [`Migration`].
pub fn forward_sql(
    diff: &DiffOutput,
    force: bool,
    schema: &str,
    ast: &SchemaAst,
) -> Result<String> {
    Ok(Migration::render(diff, &[], force, schema, ast)?.up_script())
}

/// The differ's operations alone after the storage layer, as a push of a diff with no reconcile
/// would run them ([`Migration::apply_body`]).
pub fn push_storage_and_model_apply_body(
    storage_sql: &str,
    diff: &DiffOutput,
    force: bool,
    schema: &str,
    ast: &SchemaAst,
) -> Result<String> {
    let migration = Migration::render(diff, &[], force, schema, ast)?;
    Ok(format!(
        "{}\n{}",
        storage_sql.trim(),
        migration.up().trim_end()
    ))
}

/// Single `BEGIN`…`COMMIT` script: [`push_storage_and_model_apply_body`] inside [`batch_sql`].
pub fn push_storage_and_model_batch_sql(
    storage_sql: &str,
    diff: &DiffOutput,
    force: bool,
    schema: &str,
    ast: &SchemaAst,
) -> Result<String> {
    let inner = push_storage_and_model_apply_body(storage_sql, diff, force, schema, ast)?;
    Ok(batch_sql(&inner))
}

/// `body` as a single `BEGIN`…`COMMIT` script, for applying a push's body outside a push.
pub fn batch_sql(body: &str) -> String {
    format!(
        "-- supatype-engine: storage + model migration (single transaction)\nBEGIN;\n{}\nCOMMIT;",
        body.trim_end()
    )
}

/// The differ's operations alone as a migration file ([`Migration::file`]), for the tests that
/// render a diff with no reconcile.
pub fn generate(diff: &DiffOutput, force: bool, schema: &str, ast: &SchemaAst) -> Result<String> {
    Ok(Migration::render(diff, &[], force, schema, ast)?.file())
}

fn needs_pgcrypto(diff: &DiffOutput) -> bool {
    use crate::parser::ast::FieldAst;
    let uuid_default = |f: &FieldAst| {
        matches!(f,
            FieldAst::Uuid(s) if matches!(&s.default, Some(DefaultValueAst::GenRandomUuid))
        )
    };
    diff.operations.iter().any(|op| match op {
        Operation::CreateTable { model, .. } => model.fields.values().any(uuid_default),
        Operation::AddColumn { field, .. } => uuid_default(field),
        _ => false,
    })
}

fn needs_vector(diff: &DiffOutput) -> bool {
    use crate::parser::ast::FieldAst;
    let is_vector = |f: &FieldAst| matches!(f, FieldAst::Vector(_));
    diff.operations.iter().any(|op| match op {
        Operation::CreateTable { model, .. } => model.fields.values().any(is_vector),
        Operation::AddColumn { field, .. } => is_vector(field),
        _ => false,
    })
}

fn needs_postgis(diff: &DiffOutput) -> bool {
    use crate::parser::ast::FieldAst;
    let is_geo = |f: &FieldAst| matches!(f, FieldAst::Geo(_));
    diff.operations.iter().any(|op| match op {
        Operation::CreateTable { model, .. } => model.fields.values().any(is_geo),
        Operation::AddColumn { field, .. } => is_geo(field),
        _ => false,
    })
}

/// The extensions this diff needs, in the order they are created: pgcrypto (`gen_random_uuid()`
/// defaults), vector (pgvector) and postgis (`GEOGRAPHY`) when a column asks for one, and always
/// `unaccent`, which `slugify` reads and the shared functions always include. `FieldAst::Custom` is
/// not analysed here.
fn needed_extensions(diff: &DiffOutput) -> Vec<&'static str> {
    let wanted = [
        ("pgcrypto", needs_pgcrypto(diff)),
        ("vector", needs_vector(diff)),
        ("postgis", needs_postgis(diff)),
        ("unaccent", true),
    ];
    wanted
        .into_iter()
        .filter_map(|(name, needed)| needed.then_some(name))
        .collect()
}

// Extensions go before the inner `BEGIN`, in their own schema and never in `public`
// (`super::extensions`), which is created first.
fn render_forward_preamble(diff: &DiffOutput) -> Vec<String> {
    let mut lines = vec![
        "-- ============================================================".into(),
        "-- FORWARD MIGRATION".into(),
        "-- ============================================================".into(),
        String::new(),
        super::extensions::schema_sql(),
        String::new(),
    ];
    for name in needed_extensions(diff) {
        lines.push(super::extensions::create_sql(name));
        lines.push(String::new());
    }

    // The trigger functions' schema, before the reconcile creates the functions (Phase 4.2).
    lines.push(super::triggers::platform_schema_sql().trim_end().into());
    lines.push(String::new());

    // Unconditional, for the same reason the affordance functions below are: a definition that is
    // only re-emitted when the diff happens to carry an RLS operation drifts from the policies that
    // call it, and nothing notices until a policy evaluates against a stale helper.
    //
    // It was gated, which is why the `auth` schema grant had to be emitted a second time from the
    // field-masking block: a steady-state push checked a privilege that nothing in that push had
    // tried to establish. Every statement here is `IF NOT EXISTS` or `CREATE OR REPLACE`, so
    // re-emission costs a parse and settles the question for every push rather than some of them.
    lines.push(
        crate::generator::sql::rls::generate_auth_helpers()
            .trim()
            .into(),
    );
    lines.push(String::new());

    lines
}

/// The `auth` helpers `MemberOf` reads a members table through, after the tables exist (a `LANGUAGE
/// sql` body is checked when it is created) and before the `can_*` functions whose bodies call them.
fn render_membership_lines(ast: &SchemaAst, schema: &str) -> Vec<String> {
    let sql = crate::generator::sql::membership::generate(ast, schema);
    if sql.trim().is_empty() {
        return Vec::new();
    }
    vec![
        "-- Membership helpers (MemberOf)".into(),
        sql.trim().into(),
        String::new(),
    ]
}

/// `can_*` affordance functions, appended after the tables they read exist.
///
/// Emitted at the end rather than in the preamble: each takes its table's composite
/// type as a parameter, so the table has to exist first. `CREATE OR REPLACE` makes
/// re-emission free, and emitting them on every push is what keeps them in step
/// with the policies: a stale affordance function is a UI that lies.
fn render_can_function_lines(ast: &SchemaAst, schema: &str) -> Vec<String> {
    let sql = crate::generator::sql::rls::generate_can_functions(ast, schema);
    if sql.trim().is_empty() {
        return Vec::new();
    }
    vec![
        "-- Row-level affordance functions (PostgREST computed columns)".into(),
        sql.trim().into(),
        String::new(),
    ]
}

/// Tier 1's companions of the field read functions, after the functions, whose owner they take, and
/// the tables, which their set helpers read (a `LANGUAGE sql` body is checked when it is created).
fn render_mask_inline_lines(ast: &SchemaAst, schema: &str) -> Vec<String> {
    let sql = crate::generator::sql::mask_inline::generate(ast, schema);
    if sql.is_empty() {
        return Vec::new();
    }
    vec![
        "-- Field-level access: the read rules supatype_mask places in a query".into(),
        sql.trim().into(),
        String::new(),
    ]
}

/// Private realtime channels: the access, mode, send-check and dependency functions, the outbox and
/// `realtime_send`. Always emitted, with no channels declared too, so the realtime server never has
/// to ask whether they exist: a schema with no channels answers no rows and `open`.
///
/// After the tables, because a rule's `Rows<>` reads them and a SQL function body is checked when it
/// is created.
fn render_realtime_lines(ast: &SchemaAst, schema: &str) -> Vec<String> {
    vec![
        "-- Private realtime channels: access functions, mode, outbox and realtime_send".into(),
        crate::generator::sql::realtime::generate(ast, schema)
            .trim()
            .into(),
        String::new(),
    ]
}

/// Topics: the extension, the `topics` schema, the functions that guard each queue table, and the
/// queue tables themselves. Emitted when the schema declares a topic, or when this push drops one,
/// so the functions lose the dropped topic's branch.
///
/// Creating a missing queue table is part of the script; dropping one, or making it again, is the
/// differ's operation (`differ::topic_diff`), which ran above and needs the consent it asks for.
fn render_topic_lines(diff: &DiffOutput, ast: &SchemaAst) -> Vec<String> {
    let drops_topic = diff
        .operations
        .iter()
        .any(|op| matches!(op, Operation::DropTopic { .. }));
    if ast.topics.is_empty() && !drops_topic {
        return Vec::new();
    }
    vec![
        "-- Topics: pg_topics queue tables and the functions that guard them".into(),
        crate::generator::sql::topics::generate(ast).trim().into(),
        String::new(),
    ]
}

/// Queues, as [`render_topic_lines`] for topics: emitted when the schema declares a queue, or when
/// this push drops one. A rebuild's drop is the differ's operation, and the script makes the queue
/// again.
fn render_queue_lines(diff: &DiffOutput, ast: &SchemaAst) -> Vec<String> {
    let drops_queue = diff
        .operations
        .iter()
        .any(|op| matches!(op, Operation::DropQueue { .. }));
    if ast.queues.is_empty() && !drops_queue {
        return Vec::new();
    }
    vec![
        "-- Queues: pg_topics share groups and the functions that guard them".into(),
        crate::generator::sql::queues::generate(ast).trim().into(),
        String::new(),
    ]
}

/// Emails: the `email` schema and who may reach it, when the schema declares one. A push that
/// declares none emits nothing, so the schema and what the server keeps in it stay.
fn render_email_lines(ast: &SchemaAst, schema: &str) -> Result<Vec<String>> {
    let sql = super::emails::generate(ast, schema)?;
    if sql.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![
        "-- Emails: the schema the server keeps designs and history in".into(),
        sql.trim().into(),
        String::new(),
    ])
}

/// The schema's names for each end of a relation, in the `@graphql` directive pg_graphql reads
/// from the key's comment. Re-asserted on every push, after the reconcile's additions, which make
/// the keys; a key whose comment already holds its directive is not touched.
fn render_graphql_name_lines(ast: &SchemaAst, schema: &str) -> Vec<String> {
    let sql = super::graphql_names::graphql_names_sql(ast, schema);
    if sql.is_empty() {
        return Vec::new();
    }
    vec![
        "-- GraphQL relation names, as the schema declares them".into(),
        sql,
        String::new(),
    ]
}

/// The checks that field rules can be enforced here, emitted after the affordance functions the
/// labels point at. The labels themselves are ledger objects, set by the reconcile after these
/// have run: a schema that declares a masked column, pushed to a database without the masking
/// extension, fails here rather than applying and leaving the column readable.
fn render_mask_probe_lines(ast: &SchemaAst, schema: &str) -> Vec<String> {
    let sql = crate::generator::sql::rls::generate_mask_probes(ast, schema);
    if sql.trim().is_empty() {
        return Vec::new();
    }
    vec![
        "-- Field-level access: supatype_mask can enforce the labels".into(),
        sql.trim().into(),
        String::new(),
    ]
}

/// Everything re-asserted on every push rather than reconciled: the affordance functions, tier 2's
/// views with their privileges, and the masking probes. Idempotent by construction (`CREATE OR
/// REPLACE`, `GRANT`/`REVOKE` pairs, checks), so re-running them is what keeps them tracking the
/// schema. The model tables' privileges are ledger objects (Phase 4.7c), set by the reconcile.
///
/// Shared by both forward paths deliberately. They diverged before: the wrapped path applied the
/// derived privileges and the outer-body path did not, and the outer body is what every real push
/// actually runs, so the privileges were generated and never applied. Anything in this list
/// belongs on every path that applies a migration.
fn render_reasserted_lines(
    diff: &DiffOutput,
    ast: &SchemaAst,
    schema: &str,
    settled: &Settled,
) -> Vec<String> {
    // `can_*` functions live in the managed schema and read the table, they do not change it.
    let mut lines = render_membership_lines(ast, schema);
    lines.extend(render_can_function_lines(ast, schema));
    lines.extend(render_realtime_lines(ast, schema));
    lines.extend(render_topic_lines(diff, ast));
    lines.extend(render_queue_lines(diff, ast));

    // One tier or the other, never both. Labels *and* views would give every deployment the views'
    // weaker aggregate behaviour, and the extension rejects the whole-row references the write
    // trigger needs.
    if diff.field_masking != crate::differ::FieldMaskingTier::Views {
        lines.extend(render_mask_probe_lines(ast, schema));
        lines.extend(render_mask_inline_lines(ast, schema));
        return lines;
    }
    // Under tier 2 the API reads the `api` views, so that is where the privileges belong. A view is
    // made again when it changed, which takes its privileges with it, so each view's are made with
    // it, and recorded on the ledger as it is (F14). One in place as this push wants it is left
    // alone: making it again locks it against every API read (LK7).
    let views = settled.leave_out(
        &crate::generator::sql::field_views::render_field_views(ast, &diff.field_view_plan, schema),
        schema,
    );
    if !views.trim().is_empty() {
        lines.push(
            "-- Field-level access, tier 2: api views (this database cannot load supatype_mask)"
                .into(),
        );
        lines.push(views.trim_end().into());
        lines.push(String::new());
    }
    lines
}

/// Under tier 2, the functions a policy evaluated as the views' owner may call: after the drafts
/// layer, which makes some of them. Nothing for the other tiers.
fn render_owner_reach_lines(diff: &DiffOutput, schema: &str) -> Vec<String> {
    if diff.field_masking != crate::differ::FieldMaskingTier::Views
        || diff.field_view_plan.is_empty()
    {
        return Vec::new();
    }
    vec![
        "-- Field-level access, tier 2: what the views' owner may call".into(),
        crate::generator::sql::field_views::owner_reach_sql(
            schema,
            crate::generator::sql::field_views::plan_owner(&diff.field_view_plan),
        )
        .trim_end()
        .into(),
        String::new(),
    ]
}

/// What a migration's forward body is rendered from.
struct Forward<'a> {
    diff: &'a DiffOutput,
    schema: &'a str,
    ast: &'a SchemaAst,
    /// What is in place as the push wants it, left out of the re-asserted scripts (LK7).
    settled: Settled,
    /// The tables with rows, on which `SET NOT NULL` is proved after commit (LK7).
    tables: &'a OnlineTables,
    /// What the reconcile does with the engine's objects a recreated column's dependents may be.
    reconciled: Reconciled,
}

/// `sql` rendered for `op`, with a `SET NOT NULL` on a table with rows replaced by its helper
/// check, which `after` validates once the transaction has committed (LK7). Not with an identity
/// change in the same operation, which needs the column `NOT NULL` before it.
fn online_not_null(
    op: &Operation,
    sql: String,
    f: &Forward<'_>,
    after: &mut AfterCommit,
) -> String {
    let Operation::AlterColumn {
        table,
        column,
        changes,
        ..
    } = op
    else {
        return sql;
    };
    if !f.tables.with_rows.contains(table) || !crate::differ::rewrites::not_null_online(changes) {
        return sql;
    }
    let set = format!(
        "{} SET NOT NULL;",
        alter_column_prefix(f.schema, table, column)
    );
    if !sql.contains(&set) {
        return sql;
    }
    let not_null = online::NotNull::new(f.schema, table, column);
    let sql = sql.replacen(&set, &not_null.add_sql(), 1);
    after.not_null.push(not_null);
    sql
}

fn render_forward_operation_lines(f: &Forward<'_>, after: &mut AfterCommit) -> Result<Vec<String>> {
    let (diff, schema, ast) = (f.diff, f.schema, f.ast);
    let mut lines = Vec::new();
    let names = ObjectNames::for_schema(ast);

    for op in &diff.operations {
        // Dropped before the reconcile's removals instead: see [`reshape_lines`].
        if matches!(op, Operation::ReshapeVersionsTable { .. }) {
            continue;
        }
        let risk_label = match op {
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
            | Operation::DropQueue { risk, .. } => match risk {
                Risk::Safe => "safe",
                Risk::Cautious => "cautious",
                Risk::Destructive => "destructive",
            },
        };

        let sql = online_not_null(
            op,
            render_operation_reconciled(op, schema, ast, &names, Some(&f.reconciled))?,
            f,
            after,
        );
        lines.push(format!(
            "-- [{risk_label}] {desc}",
            desc = comment_text(&op_description(op))
        ));
        lines.push(sql);
        lines.push(String::new());
        lines.extend(retyped_key_helper_lines(op, f, &names));
    }

    Ok(lines)
}

/// The `sees_draft_<table>` helper for a composite key that is made again, right after its
/// snapshot table.
///
/// A key column changing type drops the model's draft policy around the column's `ALTER` and
/// restores it straight after, which is before the versions layer defines the helper for the new
/// types: the restore then names a function that does not exist yet. Only for a key that was
/// composite already, whose helpers' own dependencies exist; any other reshape has no policy
/// restored around a retype, and the layer defines the helper in its place.
fn retyped_key_helper_lines(op: &Operation, f: &Forward<'_>, names: &ObjectNames) -> Vec<String> {
    let Operation::CreateVersionsTable {
        table,
        versions_table,
        ..
    } = op
    else {
        return Vec::new();
    };
    let reshaped = f
        .diff
        .versions_reshapes
        .iter()
        .any(|r| r.table == *table && r.from.len() > 1 && r.to.len() > 1);
    let model = f.ast.models.iter().find(|m| m.table_name() == table);
    let (true, Some(model)) = (reshaped, model) else {
        return Vec::new();
    };
    let key = crate::generator::sql::composite_versions::composite_key(model);
    let sql = crate::generator::sql::composite_versions::sees_draft_helper_sql(
        f.schema,
        table,
        versions_table,
        &key,
        names,
    );
    vec![
        "-- The helper for the new key types, before anything that asks it is made again"
            .to_string(),
        sql.trim_end().to_string(),
        String::new(),
    ]
}

/// The snapshot tables the push drops to make them again for a key of another shape, first of all.
///
/// Before the reconcile's removals, not in the operations' place: the live table's old key cannot
/// be dropped while the snapshot table's foreign key to it exists, and the removals drop that key.
fn reshape_lines(diff: &DiffOutput, schema: &str, ast: &SchemaAst) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for op in &diff.operations {
        if !matches!(op, Operation::ReshapeVersionsTable { .. }) {
            continue;
        }
        lines.push(format!("-- {}", comment_text(&op_description(op))));
        lines.push(render_operation(op, schema, ast)?);
        lines.push(String::new());
    }
    Ok(lines)
}

/// Everything a forward migration does, between the preamble and the transaction boundary.
///
/// **One composition, because there were two and they drifted.** `render_forward_wrapped` builds the
/// migration file and `render_forward_outer_body` builds what a push applies, and they were separate
/// lists of the same steps: the drafts and publishing layer was added to the first and not the
/// second, so a push created the snapshot tables and none of the views, functions or policies that
/// make them mean anything. The push reported success. Only running it against a real database
/// showed it, because every test rendered the file.
fn render_forward_core(f: &Forward<'_>, after: &mut AfterCommit) -> Result<Vec<String>> {
    let (diff, schema, ast, settled) = (f.diff, f.schema, f.ast, &f.settled);
    let mut lines = Vec::new();
    // A CHECK that calls a function is validated when the table is created, so the helper
    // functions have to exist before any operation line runs, not alongside the triggers.
    lines.push(super::constraint_helpers::generate());
    let validators = super::block_validators::generate(ast);
    if !validators.is_empty() {
        lines.push(validators);
    }
    // Before the operations, because a draft view depends on every column it selects and would
    // otherwise refuse a column drop. Recreated by the versions layer at the end of this same
    // migration, so the window where they are missing is inside one transaction.
    let drop_drafts = crate::generator::sql::versions::drop_draft_views_sql(
        ast,
        &super::settled::changed_tables(&diff.operations),
    );
    if !drop_drafts.trim().is_empty() {
        lines.push(drop_drafts.trim_end().to_string());
        lines.push(String::new());
    }
    lines.extend(render_forward_operation_lines(f, after)?);
    lines.extend(render_reasserted_lines(diff, ast, schema, settled));
    lines.extend(render_email_lines(ast, schema)?);
    // Last, because it reads the snapshot tables the operations above create and the model tables
    // they reference. Errors rather than warns when the push failed to state who may see a draft.
    lines.extend(render_versions_lines(ast, schema, settled)?);
    lines.extend(render_increment_lines(diff, ast, schema, settled));
    lines.extend(render_owner_reach_lines(diff, schema));
    Ok(lines)
}

/// The body's first statement: an extension's types resolve wherever it is installed, `extensions`
/// or, for a PostGIS an older engine left there, `public`. Inside the transaction, so it holds for
/// the statements a file runs after its `BEGIN` as it does for a push.
fn search_path_section() -> Vec<String> {
    vec![super::extensions::search_path_sql(), String::new()]
}

/// The reconcile's statements under their own heading, or nothing when it has none.
/// What a rollback does about the functions that reach outside the database, which a push hides
/// while a project has SQL tools (`remote_calls`): undoing the push that removed a tool puts the
/// tool back, so they are hidden again; undoing the push that added one takes the tool away, so
/// they are put back when it was the last.
fn remote_call_lines(reconcile: &[reconcile::Action]) -> Vec<String> {
    let tool = |a: &&reconcile::Action| {
        let key = a.key();
        key.kind == ObjectKind::Function && key.schema == super::mcp_tools::SCHEMA
    };
    let tools: Vec<&reconcile::Action> = reconcile.iter().filter(tool).collect();
    let removed = tools
        .iter()
        .any(|a| matches!(a, reconcile::Action::Drop { .. }));
    let added = tools
        .iter()
        .any(|a| a.is_change() && !a.addition_sql().is_empty());
    let sql = if removed {
        crate::remote_calls::revoke_sql()
    } else if added {
        crate::remote_calls::restore_sql(true)
    } else {
        return Vec::new();
    };
    let mut lines =
        vec!["-- Calls that reach outside the database, as the tools leave them".to_string()];
    lines.push(sql);
    lines.push(String::new());
    lines
}

fn reconciled_section(statements: Vec<String>) -> Vec<String> {
    if statements.is_empty() {
        return Vec::new();
    }
    let mut lines = vec!["-- reconciled objects".to_string()];
    lines.extend(statements);
    lines.push(String::new());
    lines
}

/// One migration, rendered once: what `supatype migrate` prints, what a push applies and what the
/// history records. The differ's operations and the reconcile's actions in one body, so the three
/// can never show three different migrations (plan section 4; Phase 4.0).
pub struct Migration {
    /// The storage layer: the `storage` schema and tables, the bucket rows, and row-level security
    /// on `storage.objects`, which the reconcile's bucket policies in `body` are created on. Empty
    /// when the schema declares no bucket. Re-asserted whole on every push until its kinds move onto
    /// the reconcile, so it is not part of `hash`.
    storage: String,
    /// The lines before the transaction: the forward header, `CREATE EXTENSION` lines and the
    /// auth helpers. Kept apart from `body` only so the file can print them before its `BEGIN`.
    preamble: Vec<String>,
    /// The forward statements, without `BEGIN`/`COMMIT`.
    body: Vec<String>,
    /// The statements that undo `body`, newest effect first, without `BEGIN`/`COMMIT`.
    down: Vec<String>,
    /// `sha256:` over [`Migration::up`], the form `_supatype.migrations.hash` holds.
    pub hash: String,
    /// How many of the forward statements the reconcile contributed.
    pub reconciled: usize,
    risk: &'static str,
    /// The project schema the migration applies to, which names what the file's rollback section
    /// refuses to undo.
    schema: String,
    /// What runs once the transaction has committed: the concurrent index builds and the
    /// validations (IN-C 2). Empty when every table the push changes is new or has no rows.
    pub after_commit: AfterCommit,
}

/// What a migration file writes beside the migration, so that applying it by hand is a push: the
/// engine's own tables, then the history row and the ledger rows the push would write. Empty for
/// a file that records nothing.
#[derive(Debug, Default)]
pub struct Recording {
    /// Statements, closed with a `;` or not.
    pub bootstrap: Vec<String>,
    /// Statements, closed with a `;` or not.
    pub ledger: Vec<String>,
    /// What the rollback section runs after undoing the migration: the ledger put back and the
    /// migration marked rolled back, as `supatype rollback` does (HI2). Statements, closed with a
    /// `;` or not.
    pub restore: Vec<String>,
}

const BOOTSTRAP_HEADER: &str =
    "-- Supatype's own tables and claim readers, created or repaired as a push does";
const LEDGER_HEADER: &str =
    "-- What a push records: the history row, and which objects are Supatype's";
const RESTORE_HEADER: &str =
    "-- What a rollback records: the ledger as it was before the push, and the migration rolled back";

/// `statements` under `header`, each closed with one `;`, or nothing when there are none.
fn push_section(lines: &mut Vec<String>, header: &str, statements: &[String]) {
    if statements.is_empty() {
        return;
    }
    lines.push(header.into());
    lines.extend(
        statements
            .iter()
            .map(|s| format!("{};", s.trim_end().trim_end_matches(';'))),
    );
    lines.push(String::new());
}

impl Migration {
    /// Renders the diff's operations and then the reconcile's actions, refusing a destructive diff
    /// without `force` and a schema that declares an unmanaged table. Every statement runs in the
    /// transaction: [`Migration::render_online`] is the form for a database whose tables hold rows.
    pub fn render(
        diff: &DiffOutput,
        reconcile: &[reconcile::Action],
        force: bool,
        schema: &str,
        ast: &SchemaAst,
    ) -> Result<Migration> {
        Migration::render_online(
            diff,
            reconcile,
            &Consent::from_force(force),
            schema,
            ast,
            &OnlineTables::default(),
        )
    }

    /// [`Migration::render`], with each new index on a table in `tables.with_rows` built
    /// concurrently after commit, and each key or check added to one `NOT VALID` and validated
    /// after commit (IN-C 2).
    pub fn render_online(
        diff: &DiffOutput,
        reconcile: &[reconcile::Action],
        consent: &Consent,
        schema: &str,
        ast: &SchemaAst,
        tables: &OnlineTables,
    ) -> Result<Migration> {
        assert_forward_allowed(diff, consent)?;
        // The reconcile's removals first, so a drop the operations depend on has happened (a
        // foreign key into a table they drop, a function taking its row type; nothing ever
        // cascades), then the operations, then the reconcile's additions, which may need a table
        // or column the operations create. A function nothing of the operations depends on waits
        // for them instead: the trigger that depends on it may sit on a table they drop, and goes
        // with the table. A table they rename counts as one they drop: its old name, which an
        // affordance function's identity names (its row type), is gone once they have run, so the
        // function is dropped before them, and its rollback re-created after the table has its old
        // name back.
        let dropped_tables: Vec<String> = diff
            .operations
            .iter()
            .filter_map(|op| match op {
                Operation::DropTable { table, .. } => Some(table.clone()),
                Operation::RenameTable { from, .. } => Some(from.clone()),
                _ => None,
            })
            .collect();
        let (late, mut early): (Vec<&reconcile::Action>, Vec<&reconcile::Action>) = reconcile
            .iter()
            .partition(|a| a.removal_is_late(&dropped_tables));
        // Dependents first across every removal, not only among the drops: a foreign key a push
        // replaces or rebuilds goes before the key it references, which may itself be replaced.
        early.sort_by_key(|a| std::cmp::Reverse(reconcile::creation_rank(a.key().kind)));
        let (additions, mut after_commit) = split_online(reconcile, schema, tables);
        // An index rebuilt after commit keeps its old one until the new one is swapped in.
        let rebuilt = after_commit.rebuilt_keys();
        let removal = |a: &&reconcile::Action| {
            (!rebuilt.contains(a.key()))
                .then(|| a.removal_sql())
                .flatten()
        };
        let removals: Vec<String> = early.iter().filter_map(removal).collect();
        let late_removals: Vec<String> = late.iter().filter_map(removal).collect();
        let mut body = search_path_section();
        body.extend(reshape_lines(diff, schema, ast)?);
        body.extend(reconciled_section(removals.clone()));
        let forward = Forward {
            diff,
            schema,
            ast,
            settled: Settled::of(reconcile, &diff.operations),
            tables,
            reconciled: Reconciled::of(reconcile),
        };
        body.extend(render_forward_core(&forward, &mut after_commit)?);
        body.extend(reconciled_section(late_removals.clone()));
        body.extend(reconciled_section(additions.clone()));
        body.extend(render_graphql_name_lines(ast, schema));

        // Undone in reverse: the additions, the late removals, the operations, then what the
        // early removals took.
        let mut down = reconciled_section(
            reconcile
                .iter()
                .rev()
                .filter_map(reconcile::Action::undo_addition)
                .chain(late.iter().rev().filter_map(|a| a.undo_removal()))
                .collect(),
        );
        down.extend(super::rollback::statements(diff, schema, ast)?);
        down.extend(reconciled_section(
            early
                .iter()
                .rev()
                .filter_map(|a| a.undo_removal())
                .collect(),
        ));
        down.extend(remote_call_lines(reconcile));

        let storage = if ast.storage_buckets.is_empty() {
            String::new()
        } else {
            super::storage::generate(ast)?
        };

        let mut migration = Migration {
            storage,
            preamble: render_forward_preamble(diff),
            body,
            down,
            after_commit: AfterCommit::default(),
            hash: String::new(),
            reconciled: removals.len()
                + late_removals.len()
                + additions.len()
                + after_commit.indexes.len(),
            risk: if diff.summary.is_destructive {
                "destructive"
            } else if diff.summary.cautious > 0 {
                "cautious"
            } else {
                "safe"
            },
            schema: schema.to_string(),
        };
        migration.after_commit = after_commit;
        migration.hash = migration_hash(&migration.hashed());
        Ok(migration)
    }

    /// This migration with `statements` last in its transaction: the data a push moves once
    /// every change to the tables has been made (block entries kept in the flat shape, say). The
    /// hash covers them, so the history records the migration that ran. Their effect on the rows
    /// is not undone by a rollback, which the rollback section says.
    pub fn with_data_section(mut self, header: &str, statements: Vec<String>) -> Migration {
        if statements.is_empty() {
            return self;
        }
        let header = comment_text(header);
        self.body.push(format!("-- {header}"));
        self.body.extend(statements);
        self.body.push(String::new());
        // Newest effect first, as the rest of `down` is ordered.
        self.down
            .insert(0, format!("-- Not undone, the rows keep it: {header}"));
        self.hash = migration_hash(&self.hashed());
        self
    }

    /// What [`Migration::hash`] is taken over: [`Migration::up`], then what runs after commit.
    fn hashed(&self) -> String {
        let after = self.after_commit.statements();
        if after.is_empty() {
            return self.up();
        }
        format!("{}\n{}", self.up(), after.join("\n"))
    }

    /// [`Migration::apply_body`] and then what runs after commit: what the history records as the
    /// migration's `sql_up`.
    pub fn recorded_up(&self) -> String {
        let section = online::file_section(&self.after_commit);
        if section.is_empty() {
            return self.apply_body();
        }
        format!("{}\n{section}", self.apply_body())
    }

    /// The forward statements, preamble included, for running inside a transaction the caller
    /// owns. What `hash` is taken over; the history stores [`Migration::apply_body`].
    pub fn up(&self) -> String {
        let mut lines = self.preamble.clone();
        lines.extend(self.body.iter().cloned());
        lines.join("\n")
    }

    /// The statements that undo [`Migration::up`], for running inside a transaction the caller
    /// owns. What the history stores as `sql_down`.
    pub fn down(&self) -> String {
        self.down.join("\n")
    }

    /// The forward statements as a script of their own: the preamble, then the body inside
    /// `BEGIN`/`COMMIT`. `CREATE EXTENSION` stays before the `BEGIN` (legacy layout; still one
    /// `sqlx::raw_sql` batch).
    pub fn up_script(&self) -> String {
        let mut lines = self.preamble.clone();
        lines.push("BEGIN;".into());
        lines.push(String::new());
        lines.extend(self.body.iter().cloned());
        lines.push("COMMIT;".into());
        lines.join("\n")
    }

    /// The migration file, forward then rollback, for saving to disk. The forward section is what a
    /// push runs ([`Migration::apply_body`]): the storage layer first, inside the transaction, so
    /// the bucket policies have `storage.objects` to be created on.
    pub fn file(&self) -> String {
        self.file_recording(&Recording::default())
    }

    /// [`Migration::file`] with `recording` inside the forward transaction: the bootstrap after
    /// its `BEGIN`, the history and ledger writes before its `COMMIT`.
    pub fn file_recording(&self, recording: &Recording) -> String {
        format!(
            "-- Migration generated by supatype-engine v{ver}\n\
             -- Hash: {hash}\n\
             -- Risk: {risk}\n\n\
             {forward}\n\n\
             {rollback}",
            ver = env!("ENGINE_VERSION"),
            hash = self.hash,
            risk = self.risk,
            forward = self.applied_script(recording),
            rollback = super::rollback::script(&self.down_recording(recording), &self.schema),
        )
    }

    /// [`Migration::down`]'s statements, then what the rollback records.
    fn down_recording(&self, recording: &Recording) -> Vec<String> {
        let mut lines = self.down.clone();
        push_section(&mut lines, RESTORE_HEADER, &recording.restore);
        lines
    }

    /// [`Migration::up_script`] with the storage layer at the start of the transaction.
    fn applied_script(&self, recording: &Recording) -> String {
        let mut lines = self.preamble.clone();
        lines.push("BEGIN;".into());
        lines.push(String::new());
        push_section(&mut lines, BOOTSTRAP_HEADER, &recording.bootstrap);
        if !self.storage.trim().is_empty() {
            lines.push(self.storage.trim_end().to_string());
            lines.push(String::new());
        }
        lines.extend(self.body.iter().cloned());
        push_section(&mut lines, LEDGER_HEADER, &recording.ledger);
        lines.push("COMMIT;".into());
        let after = online::file_section(&self.after_commit);
        if !after.is_empty() {
            lines.push(String::new());
            lines.push(after);
        }
        lines.join("\n")
    }

    /// What a push runs inside its transaction, and what the history stores as `sql_up`: the
    /// storage layer, then this migration. The storage layer is re-asserted on every push until
    /// its kinds move onto the reconcile.
    pub fn apply_body(&self) -> String {
        if self.storage.trim().is_empty() {
            return self.up().trim_end().to_string();
        }
        format!("{}\n{}", self.storage.trim(), self.up().trim_end())
    }
}

/// The reconcile's additions that run in the transaction, and what runs after it commits: a new
/// index on a table with rows is built concurrently, and a key or check on one is added `NOT VALID`
/// and validated (IN-C 2). An index made again where an INVALID one of its name was left is
/// preceded by the drop of that one, which introspection does not see.
fn split_online(
    reconcile: &[reconcile::Action],
    schema: &str,
    tables: &OnlineTables,
) -> (Vec<String>, AfterCommit) {
    let mut additions = Vec::new();
    let mut after = AfterCommit::default();
    for action in reconcile {
        let key = action.key();
        let placed = action.addition_sql();
        match online::online(action, schema, tables) {
            Online::Concurrent(index) => after.indexes.push(index),
            Online::NotValid { create_sql } => {
                let original = action.create_sql().unwrap_or_default();
                additions.extend(placed.into_iter().map(|sql| {
                    if sql == original {
                        create_sql.clone()
                    } else {
                        sql
                    }
                }));
                after.validate(key.clone());
            }
            Online::No => {
                let left_invalid = key.kind == ObjectKind::Index
                    && key.schema == schema
                    && tables.invalid_indexes.contains(&key.name);
                if left_invalid && !placed.is_empty() {
                    additions.push(online::drop_invalid_sql(key));
                }
                additions.extend(placed);
            }
        }
    }
    for key in &tables.unvalidated {
        after.validate(key.clone());
    }
    (additions, after)
}

/// The drafts and publishing layer, when this schema has a versioned model.
fn render_versions_lines(ast: &SchemaAst, schema: &str, settled: &Settled) -> Result<Vec<String>> {
    let sql = settled.leave_out(
        &crate::generator::sql::versions::render_versions_layer(ast, schema)?,
        schema,
    );
    if sql.trim().is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![
        "-- Drafts, version history and publishing".into(),
        sql.trim_end().into(),
        String::new(),
    ])
}

/// The registry and function behind `supatype.increment`, which every project has, whether or not
/// it has a versioned model.
fn render_increment_lines(
    diff: &DiffOutput,
    ast: &SchemaAst,
    schema: &str,
    settled: &Settled,
) -> Vec<String> {
    let sql = settled.leave_out(
        &crate::generator::sql::increment::render_increment_layer(ast, schema, diff.field_masking),
        schema,
    );
    vec![
        "-- Adding to a number in one step".into(),
        sql.trim_end().into(),
        String::new(),
    ]
}

fn op_description(op: &Operation) -> String {
    match op {
        Operation::CreateTable { table, .. } => format!("Create table: {table}"),
        Operation::DropTable { table, .. } => format!("Drop table: {table}"),
        Operation::RenameTable { from, to, .. } => format!("Rename table: {from} -> {to}"),
        Operation::AddColumn { table, column, .. } => format!("Add column: {table}.{column}"),
        Operation::DropColumn { table, column, .. } => format!("Drop column: {table}.{column}"),
        Operation::RenameColumn {
            table, from, to, ..
        } => format!("Rename column: {table}.{from} -> {to}"),
        Operation::AlterColumn { table, column, .. } => format!("Alter column: {table}.{column}"),
        Operation::RecreateColumn { table, column, .. } => {
            format!("Recreate column (data loss): {table}.{column}")
        }
        Operation::AddIndex { table, index, .. } => {
            format!("Add index on: {table}({})", index.fields.join(", "))
        }
        Operation::AddForeignKey {
            table, relation, ..
        } => format!("Add FK: {table} -> {}", relation.target),
        Operation::AddUniqueConstraint { table, column, .. } => {
            format!("Add unique constraint: {table}.{column}")
        }
        Operation::CreateRlsPolicy { table, policy, .. } => {
            format!("Create RLS policy: {table}.{policy}")
        }
        Operation::CreateJunctionTable { table, .. } => format!("Create junction table: {table}"),
        Operation::CreateVersionsTable { versions_table, .. } => {
            format!("Create versions table: {versions_table}")
        }
        Operation::ReshapeVersionsTable { versions_table, .. } => {
            format!("Drop versions table for a new key: {versions_table}")
        }
        Operation::EnableExtension { name, .. } => format!("Enable extension: {name}"),
        Operation::RelocateExtension { name, from, to, .. } => {
            format!("Move extension: {name} from {from} to {to}")
        }
        Operation::RecreateTopic { topic, .. } => {
            format!("Recreate topic (its log is lost): {topic}")
        }
        Operation::DropTopic { topic, .. } => format!("Drop topic (its log is lost): {topic}"),
        Operation::RebuildQueue {
            queue, partitions, ..
        } => format!("Rebuild empty queue with {partitions} partitions: {queue}"),
        Operation::DropQueue { queue, .. } => {
            format!("Drop queue (its messages are lost): {queue}")
        }
    }
}

fn render_create_rls_policy_sql(
    table: &str,
    policy: &str,
    schema: &str,
    ast: &SchemaAst,
) -> Result<String> {
    // Read back through the one naming rule, since a long table's name is shortened in front of
    // the suffix and no longer starts with `{table}_`.
    let Some(suffix) = ["select", "insert", "update", "delete"]
        .into_iter()
        .find(|suffix| crate::managed::policy_name(table, suffix) == policy)
    else {
        bail!("CreateRlsPolicy: policy name {policy} is not one of the policies of {table}");
    };

    if let Some(model) = ast.models.iter().find(|m| m.table_name() == table) {
        let rule = match suffix {
            "select" => model.access().read.as_ref(),
            "insert" => model.access().create.as_ref(),
            "update" => model.access().update.as_ref(),
            _ => model.access().delete.as_ref(),
        };
        let rule = rule.ok_or_else(|| {
            anyhow!("CreateRlsPolicy: table {table} has no access rule for {suffix}")
        })?;
        return Ok(crate::generator::sql::rls::render_policy_migration_sql(
            schema, table, suffix, ast, model, rule,
        ));
    }

    // A junction has no model of its own: its policies follow from its ends
    // (`junction_access`).
    let junction = ast
        .junction_tables
        .iter()
        .find(|j| j.name == table)
        .ok_or_else(|| anyhow!("CreateRlsPolicy: unknown table {table}"))?;
    crate::generator::sql::junction_access::policy_sql(schema, ast, junction, suffix)
}

/// `op` alone, before the push's reconcile is known: what reading off which objects an operation
/// creates needs. A column's dependents are left out, since nothing here says which are the
/// engine's.
pub(crate) fn render_operation(op: &Operation, schema: &str, ast: &SchemaAst) -> Result<String> {
    let names = ObjectNames::for_schema(ast);
    render_operation_reconciled(op, schema, ast, &names, None)
}

/// [`render_operation`] with the schema's names already chosen, for a caller rendering many
/// operations of one schema.
pub(crate) fn render_operation_named(
    op: &Operation,
    schema: &str,
    ast: &SchemaAst,
    names: &ObjectNames,
) -> Result<String> {
    render_operation_reconciled(op, schema, ast, names, Some(&Reconciled::NONE))
}

/// What a render before the reconcile is known goes by: no object is the engine's.
static NO_RECONCILE: Reconciled = Reconciled::NONE;

/// The column `op` changes, with what depends on it when the push's reconcile is known. Without
/// it the render says only what the operation itself makes: statements about the dependents would
/// be read as the operation creating them.
fn column_site<'a>(
    schema: &'a str,
    table: &'a str,
    column: &'a str,
    dependencies: &'a [ColumnDependencySnapshot],
    reconciled: Option<&'a Reconciled>,
) -> ColumnSite<'a> {
    ColumnSite {
        schema,
        table,
        column,
        dependencies: if reconciled.is_some() {
            dependencies
        } else {
            &[]
        },
        reconciled: reconciled.unwrap_or(&NO_RECONCILE),
    }
}

/// [`render_operation_named`], knowing what the push's reconcile does with the engine's objects,
/// which decides what a column's dependents need of a change to it; `None` before it is known.
fn render_operation_reconciled(
    op: &Operation,
    schema: &str,
    ast: &SchemaAst,
    names: &ObjectNames,
    reconciled: Option<&Reconciled>,
) -> Result<String> {
    match op {
        Operation::CreateTable { model, .. } => create_table_sql(model, schema, ast, names),
        // Never `CASCADE` (plan 3.3): what depends on the table and is ours is dropped before it
        // (its draft and api views here, a foreign key from another table or an affordance
        // function by the reconcile); what depends on it and is not ours blocks the drop and is
        // named, rather than vanishing.
        Operation::DropTable { table, .. } => Ok(format!(
            "{}{}DROP TABLE IF EXISTS {};",
            super::versions::drop_views_in_schema_sql("draft", &[table]),
            super::versions::drop_views_in_schema_sql(super::field_views::VIEW_SCHEMA, &[table]),
            quote_qualified(schema, table),
        )),
        // The snapshot table goes, with the draft view that reads it; `CreateVersionsTable` makes it
        // again for the new key.
        Operation::ReshapeVersionsTable {
            table,
            versions_table,
            ..
        } => Ok(format!(
            "{}DROP TABLE IF EXISTS {};",
            super::versions::drop_views_in_schema_sql("draft", &[table]),
            quote_qualified(schema, versions_table),
        )),
        // A serial's sequence is named after its table, and keeps the old name through a rename
        // unless it is renamed too: the desired set and the ledger know it by the new one.
        Operation::RenameTable { from, to, .. } => {
            let mut sql = format!(
                "ALTER TABLE {} RENAME TO {};",
                quote_qualified(schema, from),
                quote_ident(to)
            );
            for column in serial_columns(ast, to) {
                sql.push('\n');
                sql.push_str(&rename_serial_sequence_sql(
                    schema,
                    to,
                    &column,
                    &names.sequence(to, &column),
                ));
            }
            Ok(sql)
        }
        Operation::AddColumn {
            table,
            column,
            field,
            ..
        } => add_column_sql(names, ast, schema, table, column, field),
        Operation::DropColumn { table, column, .. } => Ok(format!(
            "ALTER TABLE {} DROP COLUMN IF EXISTS {};",
            quote_qualified(schema, table),
            quote_ident(column)
        )),
        Operation::RenameColumn {
            table, from, to, ..
        } => {
            let mut sql = format!(
                "ALTER TABLE {} RENAME COLUMN {} TO {};",
                quote_qualified(schema, table),
                quote_ident(from),
                quote_ident(to)
            );
            if serial_columns(ast, table).contains(to) {
                sql.push('\n');
                sql.push_str(&rename_serial_sequence_sql(
                    schema,
                    table,
                    to,
                    &names.sequence(table, to),
                ));
            }
            Ok(sql)
        }
        Operation::AlterColumn {
            table,
            column,
            field,
            changes,
            dependencies,
            ..
        } => {
            let site = column_site(schema, table, column, dependencies, reconciled);
            alter_column_sql(&site, field.as_ref(), changes)
        }
        Operation::RecreateColumn {
            table,
            column,
            field,
            dependencies,
            changes,
            ..
        } => {
            let site = column_site(schema, table, column, dependencies, reconciled);
            let recreate = recreate_column_sql(names, &site, field.as_ref())?;
            Ok(match changes.get("generated") {
                Some(generated) => {
                    generated_column_sql(schema, table, column, generated, &recreate)
                }
                None => recreate,
            })
        }
        Operation::AddIndex { table, index, .. } => create_index_sql(names, table, index, schema),
        Operation::AddForeignKey {
            table,
            field_name,
            relation,
            ref_table,
            ref_schema,
            ..
        } => add_fk_sql(
            names,
            table,
            field_name,
            relation,
            ref_table,
            schema,
            ref_schema.as_deref().unwrap_or(schema),
        ),
        Operation::AddUniqueConstraint {
            table,
            column,
            constraint,
            ..
        } => add_unique_constraint_sql(table, column, constraint, schema),
        Operation::CreateRlsPolicy { table, policy, .. } => {
            render_create_rls_policy_sql(table, policy, schema, ast)
        }
        Operation::CreateJunctionTable {
            table,
            fk_a,
            table_a,
            fk_b,
            table_b,
            ..
        } => Ok(create_junction_table_sql(
            names,
            schema,
            table,
            [
                (fk_a, junction_ref_for_model(ast, table_a, fk_a.len())),
                (fk_b, junction_ref_for_model(ast, table_b, fk_b.len())),
            ],
        )),
        Operation::CreateVersionsTable {
            table,
            versions_table,
            record_id_type,
            primary_key,
            record_columns,
            foreign_key,
            ..
        } if record_columns.is_empty() => {
            Ok(crate::generator::sql::versions::create_versions_table_sql(
                schema,
                table,
                versions_table,
                record_id_type,
                primary_key,
                *foreign_key,
            ))
        }
        Operation::CreateVersionsTable {
            table,
            versions_table,
            record_columns,
            foreign_key,
            ..
        } => Ok(
            crate::generator::sql::composite_versions::create_composite_versions_table_sql(
                schema,
                table,
                versions_table,
                record_columns,
                names,
                *foreign_key,
            ),
        ),
        Operation::EnableExtension { name, .. } => Ok(super::extensions::create_sql(name)),
        Operation::RelocateExtension { name, to, .. } => {
            Ok(super::extensions::relocate_sql(name, to))
        }
        Operation::RecreateTopic { topic, .. } => Ok(super::topics::drop_topic_sql(topic)),
        Operation::DropTopic { topic, .. } => Ok(format!(
            "{}\n{}",
            super::topics::drop_topic_sql(topic),
            super::topics::drop_validator_sql(topic)
        )),
        Operation::RebuildQueue {
            queue, partitions, ..
        } => Ok(super::queues::rebuild_queue_sql(queue, *partitions)),
        Operation::DropQueue { queue, .. } => Ok(super::queues::drop_queue_sql(queue)),
    }
}

/// `ADD COLUMN` for one column the differ found missing.
fn add_column_sql(
    names: &ObjectNames,
    ast: &SchemaAst,
    schema: &str,
    table: &str,
    column: &str,
    field: &FieldAst,
) -> Result<String> {
    let target = quote_qualified(schema, table);
    // BelongsTo relations produce an FK column typed like the target PK;
    // the FK constraint is a separate AddForeignKey operation.
    if let FieldAst::Relation(rel) = field {
        if matches!(rel.cardinality, RelationCardinality::BelongsTo) {
            // Over several columns, the one-to-one's unique is its own constraint, not a column's.
            let uniq = unique_clause(names, table, column, rel.unique_fk && !rel.is_composite());
            let req = if rel.required { " NOT NULL" } else { "" };
            let pg_type = if rel.is_composite() {
                composite_links::link_column_type(ast, rel, column)
            } else {
                fk_pg_type_for_model(ast, &rel.target)
            };
            return Ok(format!(
                "ALTER TABLE {target} ADD COLUMN {} {pg_type}{uniq}{req};",
                quote_ident(column)
            ));
        }
    }
    // Composite fields: the differ stores the parent composite FieldAst
    // against each expanded column name, so we emit the right DDL here.
    if let Some(definition) = composite_column_definition(names, table, column, field) {
        return Ok(format!(
            "ALTER TABLE {target} ADD COLUMN IF NOT EXISTS {definition};"
        ));
    }
    if adds_tenant_column(ast, table, column) {
        return add_tenant_column_sql(names, schema, table, column, field);
    }
    // The table's key is made by the primary key reconcile, which drops the old one first: a column
    // added with its own `PRIMARY KEY` is a second key while the old one is still there.
    let col_def = field_to_column_def_without_key(names, table, column, field)?;
    if let Some(backfill) = added_column_filler(ast, table, column, field) {
        return Ok(format!(
            "ALTER TABLE {target} ADD COLUMN {col_def} DEFAULT {backfill};\n\
             ALTER TABLE {target} ALTER COLUMN {} DROP DEFAULT;",
            quote_ident(column)
        ));
    }
    Ok(format!("ALTER TABLE {target} ADD COLUMN {col_def};"))
}

fn adds_tenant_column(ast: &SchemaAst, table: &str, column: &str) -> bool {
    ast.models
        .iter()
        .any(|m| m.table_name() == table && crate::parser::tenancy::is_tenant_column(m, column))
}

/// The value [`add_column_sql`] gives the rows `table` already holds in an added `column` that is
/// required and has none of its own, as SQL. `None` where no value is made up: the tenant column
/// is added empty.
pub fn added_column_filler(
    ast: &SchemaAst,
    table: &str,
    column: &str,
    field: &FieldAst,
) -> Option<String> {
    if adds_tenant_column(ast, table, column) {
        return None;
    }
    let filler = add_column_backfill_default(field)?;
    if !crate::parser::accessors::is_localized(field) {
        return Some(filler);
    }
    let locale = ast.effective_default_locale();
    Some(super::localized::filler_sql(field, &filler, locale))
}

/// The tenant column added to a table that already exists: nullable and without its default
/// first, so the rows the table holds get no tenant (a default read now, with no caller, would be
/// NULL anyway, and a NOT NULL column would refuse them), then the caller's claim as the default
/// for new rows, then `NOT NULL` once no row lacks a tenant.
fn add_tenant_column_sql(
    names: &ObjectNames,
    schema: &str,
    table: &str,
    column: &str,
    field: &FieldAst,
) -> Result<String> {
    let target = quote_qualified(schema, table);
    let mut nullable = field.clone();
    if let Some(scalar) = crate::parser::ast::scalar_of_mut(&mut nullable) {
        scalar.required = false;
        scalar.default = None;
    }
    let col_def = field_to_column_def_without_key(names, table, column, &nullable)?;
    let mut sql = format!("ALTER TABLE {target} ADD COLUMN {col_def};");
    if let Some(default) = declared_default_sql(field) {
        sql.push_str(&format!(
            "\n{} SET DEFAULT {default};",
            alter_column_prefix(schema, table, column)
        ));
    }
    sql.push('\n');
    sql.push_str(&super::tenancy::require_when_filled_sql(
        schema, table, column,
    ));
    Ok(sql)
}

/// The definition of a column a composite field (`timestamps`, `publishable`, `softDelete`) expands
/// to, or `None` for any other column.
fn composite_column_definition(
    names: &ObjectNames,
    table: &str,
    column: &str,
    field: &FieldAst,
) -> Option<String> {
    Some(match (field, column) {
        (FieldAst::Timestamps, "created_at") => {
            "\"created_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW()".to_string()
        }
        (FieldAst::Timestamps, "updated_at") => {
            "\"updated_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW()".to_string()
        }
        (FieldAst::Publishable, "status") => publishable_status_definition(names, table),
        (FieldAst::Publishable, "published_at") => "\"published_at\" TIMESTAMPTZ".to_string(),
        (FieldAst::Publishable, "scheduled_at") => "\"scheduled_at\" TIMESTAMPTZ".to_string(),
        (FieldAst::SoftDelete, "deleted_at") => "\"deleted_at\" TIMESTAMPTZ".to_string(),
        _ => return None,
    })
}

/// The `status` column `publishable` adds, with its check.
fn publishable_status_definition(names: &ObjectNames, table: &str) -> String {
    format!(
        "\"status\" TEXT NOT NULL DEFAULT 'draft' CONSTRAINT {} CHECK ({})",
        quote_ident(&names.type_check(table, "status")),
        super::type_checks::publishable_status_check_expr()
    )
}

/// A many-to-many's junction table: one foreign key column per side, the pair its primary key.
/// Each side is its column and `(table, primary key, type)` of the model it references.
fn create_junction_table_sql(
    names: &ObjectNames,
    schema: &str,
    table: &str,
    sides: [(&Vec<String>, JunctionRef); 2],
) -> String {
    // Ours by its ledger row, like any table Supatype creates (Phase 4.11), so a removed
    // many-to-many takes its junction with it.
    let keys: Vec<&String> = sides
        .iter()
        .flat_map(|(columns, _)| columns.iter())
        .collect();
    let mut parts: Vec<String> = sides
        .iter()
        .flat_map(|(columns, target)| junction_side_sql(names, schema, table, columns, target))
        .collect();
    let primary_key: Vec<String> = keys.iter().map(|key| quote_ident(key)).collect();
    parts.push(format!(
        "CONSTRAINT {} PRIMARY KEY ({})",
        quote_ident(&names.primary_key(table)),
        primary_key.join(", ")
    ));
    format!(
        "CREATE TABLE IF NOT EXISTS {} (\n    {}\n);",
        quote_qualified(schema, table),
        parts.join(",\n    ")
    )
}

/// The model a junction side references: its table, key columns and their types.
pub(crate) struct JunctionRef {
    table: String,
    key: Vec<String>,
    pub(crate) types: Vec<String>,
}

/// The definitions one side of a junction adds: its columns and the foreign key to its model. A
/// one-column side declares the key inline; a side over several columns writes it once, over all.
fn junction_side_sql(
    names: &ObjectNames,
    schema: &str,
    table: &str,
    columns: &[String],
    target: &JunctionRef,
) -> Vec<String> {
    let constraint = quote_ident(&names.foreign_key_over(table, columns));
    let reference = quote_qualified(schema, &target.table);
    if let ([column], [key], [pg_type]) = (columns, &target.key[..], &target.types[..]) {
        return vec![format!(
            "{} {pg_type} NOT NULL CONSTRAINT {constraint} REFERENCES {reference} ({}) ON DELETE CASCADE",
            quote_ident(column),
            quote_ident(key)
        )];
    }
    let mut parts: Vec<String> = columns
        .iter()
        .zip(&target.types)
        .map(|(column, pg_type)| format!("{} {pg_type} NOT NULL", quote_ident(column)))
        .collect();
    parts.push(format!(
        "CONSTRAINT {constraint} FOREIGN KEY ({}) REFERENCES {reference} ({}) ON DELETE CASCADE",
        quote_ident_list(columns),
        quote_ident_list(&target.key)
    ));
    parts
}

// ─── CREATE TABLE ────────────────────────────────────────────────────────────

/// The columns a model's options add beside its fields: `timestamps` and `softDelete`, unless a
/// field of the same name already provides one. One list, so the `CREATE TABLE` that makes them and
/// the desired set that records them (Phase 4.9) cannot disagree.
pub fn option_columns(model: &ModelAst) -> Vec<(&'static str, &'static str)> {
    let has = |names: &[&str]| names.iter().any(|n| model.fields.contains_key(*n));
    let mut out = Vec::new();
    if model.options.timestamps && !has(&["timestamps"]) {
        if !has(&["created_at", "createdAt"]) {
            out.push(("created_at", "TIMESTAMPTZ NOT NULL DEFAULT NOW()"));
        }
        if !has(&["updated_at", "updatedAt"]) {
            out.push(("updated_at", "TIMESTAMPTZ NOT NULL DEFAULT NOW()"));
        }
    }
    if model.options.soft_delete && !has(&["softDelete", "deleted_at"]) {
        out.push(("deleted_at", "TIMESTAMPTZ"));
    }
    out
}

/// A primary key over more than one column.
///
/// A column definition can carry a key only when it is the whole key: two columns each marked
/// `PRIMARY KEY` are two keys, and Postgres allows a table one. So a key of several columns is
/// written once, as a table constraint, and taken off the columns.
struct SharedKey {
    /// The clause a lone key column carries, and the columns of the shared key. `None` when the
    /// model has no key or a key of one column, which stays on its column.
    shared: Option<(String, Vec<String>)>,
}

impl SharedKey {
    fn of(model: &ModelAst, names: &ObjectNames) -> Self {
        let columns = crate::parser::accessors::primary_key_columns(model);
        let inline = primary_key_clause(names, model.table_name(), true);
        Self {
            shared: (columns.len() > 1).then_some((inline, columns)),
        }
    }

    /// A column's definition, without the key it would have claimed for itself when the key is
    /// shared.
    fn column(
        &self,
        names: &ObjectNames,
        table: &str,
        name: &str,
        field: &FieldAst,
    ) -> Result<String> {
        match self.shared {
            Some(_) => field_to_column_def_without_key(names, table, name, field),
            None => field_to_column_def(names, table, name, field),
        }
    }

    /// The table constraint, named as the lone key would have been.
    fn constraint(&self) -> Option<String> {
        let (inline, columns) = self.shared.as_ref()?;
        let columns: Vec<String> = columns.iter().map(|c| quote_ident(c)).collect();
        Some(format!("   {inline} ({})", columns.join(", ")))
    }
}

/// The definition of a one-column belongsTo's link column in `CREATE TABLE`: typed like the
/// target's key, and the table's key when the relation is (`PrimaryKey<RelatedTo<T>>`) and the key
/// is not shared with another column. A key needs no unique of its own and is never null.
fn link_column_def(
    names: &ObjectNames,
    table: &str,
    column: &str,
    rel: &crate::parser::ast::RelationFieldAst,
    ast: &SchemaAst,
    shared_key: &SharedKey,
) -> String {
    let key = rel.is_key() && shared_key.shared.is_none();
    let uniq = unique_clause(names, table, column, rel.unique_fk && !key);
    let req = if rel.required || key { " NOT NULL" } else { "" };
    let pg_type = fk_pg_type_for_model(ast, &rel.target);
    format!(
        "{} {pg_type}{}{uniq}{req}",
        quote_ident(column),
        primary_key_clause(names, table, key)
    )
}

fn create_table_sql(
    model: &ModelAst,
    schema: &str,
    ast: &SchemaAst,
    names: &ObjectNames,
) -> Result<String> {
    let table = &model.table_name();
    let mut col_defs: Vec<String> = Vec::new();
    let shared_key = SharedKey::of(model, names);

    for (field_name, field) in &model.fields {
        match field {
            FieldAst::Relation(rel) => {
                if matches!(rel.cardinality, RelationCardinality::BelongsTo) && rel.is_composite() {
                    col_defs.extend(composite_links::column_definitions(ast, rel));
                } else if matches!(rel.cardinality, RelationCardinality::BelongsTo) {
                    let fk_col = rel
                        .foreign_key
                        .clone()
                        .unwrap_or_else(|| format!("{field_name}_id"));
                    // When the FK column is also declared explicitly as a scalar
                    // field (the documented `author: RelatedTo<…>` + `author_id`
                    // pattern), that scalar definition owns the column. Emitting it
                    // here too produces a duplicate `column "…" specified more than
                    // once` error, so defer to the explicit declaration.
                    let explicitly_declared = model
                        .fields
                        .get(fk_col.as_str())
                        .map(|f| !matches!(f, FieldAst::Relation(_)))
                        .unwrap_or(false);
                    if !explicitly_declared {
                        col_defs.push(format!(
                            "    {}",
                            link_column_def(names, table, &fk_col, rel, ast, &shared_key)
                        ));
                    }
                    // FK constraint is a separate AddForeignKey operation (emitted after all tables).
                }
                // hasMany / hasOne / manyToMany produce no column here
            }
            FieldAst::Timestamps => {
                col_defs.push("    \"created_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW()".into());
                col_defs.push("    \"updated_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW()".into());
            }
            FieldAst::Publishable => {
                col_defs.push(format!(
                    "    {}",
                    publishable_status_definition(names, table)
                ));
                col_defs.push("    \"published_at\" TIMESTAMPTZ".into());
                col_defs.push("    \"scheduled_at\" TIMESTAMPTZ".into());
            }
            FieldAst::SoftDelete => {
                col_defs.push("    \"deleted_at\" TIMESTAMPTZ".into());
            }
            other => {
                let definition = shared_key.column(names, table, field_name, other)?;
                col_defs.push(format!("    {definition}"));
            }
        }
    }

    for (column, definition) in option_columns(model) {
        col_defs.push(format!("    {} {definition}", quote_ident(column)));
    }
    col_defs.extend(shared_key.constraint());
    for field in model.fields.values() {
        if let FieldAst::Relation(rel) = field {
            if rel.is_composite() {
                col_defs.extend(composite_links::unique_constraint(names, table, rel));
            }
        }
    }

    let target = quote_qualified(schema, table);
    let mut statements = vec![format!(
        "CREATE TABLE IF NOT EXISTS {target} (\n{}\n);",
        col_defs.join(",\n")
    )];

    // Model-level constraints, as named table constraints. Checks carry no stamp: the ledger
    // records them (plan 3.2) and their comments are the user's.
    for (index, rule) in model.annotations.db.constraints.iter().enumerate() {
        let expr = crate::generator::sql::constraints::constraint_to_expr(rule)?;
        let constraint = names.model_constraint(table, index, rule);
        statements.push(format!(
            "ALTER TABLE {target} ADD CONSTRAINT {} CHECK ({expr});",
            quote_ident(&constraint)
        ));
    }

    // Explicit model-level indexes
    for index in model.indexes() {
        statements.push(create_index_sql(names, table, index, schema)?);
    }

    // And the ones nobody declares. Shared with the reconcile rather than written twice: these
    // are Supatype's by the ledger, so an index the desired set cannot account for is one a push
    // drops, and every push would then drop it and create it again.
    for index in implicit_model_indexes(model) {
        statements.push(create_index_sql(names, table, &index, schema)?);
    }

    // Singleton (global config): enforce exactly one row via a unique index on an expression.
    // Recorded by the ledger (Phase 4.3), so no stamp.
    if model.options.singleton {
        statements.push(format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS {} ON {target} ((TRUE));",
            quote_ident(&names.singleton_index(table))
        ));
    }

    // No ownership stamp (Phase 6): the push records the table in the ledger, which is what lets
    // the differ drop it later and refuse to drop one it merely found. The comment is the user's.
    Ok(statements.join("\n\n"))
}

// The implicit indexes live beside the other declared-field questions, where the WASM build (the
// admin metadata names them) can reach them too.
pub(crate) use crate::parser::accessors::implicit_model_indexes;

// ─── COLUMN DEFINITION ───────────────────────────────────────────────────────

pub(super) fn field_to_column_def(
    names: &ObjectNames,
    table: &str,
    name: &str,
    field: &FieldAst,
) -> Result<String> {
    column_def(names, table, name, field, true)
}

/// [`field_to_column_def`] without the `PRIMARY KEY` a key column would carry: for a column that
/// is part of a key written as a table constraint, or added while the old key is still there.
fn field_to_column_def_without_key(
    names: &ObjectNames,
    table: &str,
    name: &str,
    field: &FieldAst,
) -> Result<String> {
    column_def(names, table, name, field, false)
}

/// The definition of one column; `inline_key` says whether a key column carries its own
/// `PRIMARY KEY`.
fn column_def(
    names: &ObjectNames,
    table: &str,
    name: &str,
    field: &FieldAst,
    inline_key: bool,
) -> Result<String> {
    let qname = quote_ident(name);
    match field {
        FieldAst::Uuid(f) => Ok(scalar_col(names, table, name, inline_key, "UUID", f, false)),
        FieldAst::Text(f) | FieldAst::RichText(f) | FieldAst::Bytes(f) | FieldAst::Color(f) => {
            let pg = if matches!(field, FieldAst::RichText(_)) {
                "JSONB"
            } else if matches!(field, FieldAst::Bytes(_)) {
                "BYTEA"
            } else {
                "TEXT"
            };
            let rich_text = matches!(field, FieldAst::RichText(_));
            Ok(scalar_col(names, table, name, inline_key, pg, f, rich_text))
        }
        FieldAst::Email(f) => {
            let mut def = scalar_col(names, table, name, inline_key, "TEXT", f, false);
            def.push_str(&render_type_check(names, table, name, field));
            Ok(def)
        }
        FieldAst::Integer(f) => Ok(scalar_col(
            names, table, name, inline_key, "INTEGER", f, false,
        )),
        FieldAst::Float(f) => Ok(scalar_col(
            names,
            table,
            name,
            inline_key,
            "DOUBLE PRECISION",
            f,
            false,
        )),
        FieldAst::Boolean(f) => Ok(scalar_col(
            names, table, name, inline_key, "BOOLEAN", f, false,
        )),
        FieldAst::Datetime(f) => Ok(scalar_col(
            names,
            table,
            name,
            inline_key,
            "TIMESTAMPTZ",
            f,
            false,
        )),
        FieldAst::BigInt(f) => Ok(scalar_col(
            names, table, name, inline_key, "BIGINT", f, false,
        )),
        FieldAst::SmallInt(f) => Ok(scalar_col(
            names, table, name, inline_key, "SMALLINT", f, false,
        )),
        FieldAst::Date(f) => Ok(scalar_col(names, table, name, inline_key, "DATE", f, false)),
        FieldAst::Timestamp(f) => Ok(scalar_col(
            names,
            table,
            name,
            inline_key,
            "TIMESTAMP",
            f,
            false,
        )),
        FieldAst::Serial(f) => {
            // SERIAL is self-declaring: NOT NULL + sequence default are implicit.
            // primary_key / unique flags still apply.
            let pk = primary_key_clause(names, table, f.primary_key && inline_key);
            let uniq = unique_clause(names, table, name, f.unique && !f.primary_key);
            Ok(format!("{qname} SERIAL{pk}{uniq}"))
        }
        FieldAst::BigSerial(f) => {
            let pk = primary_key_clause(names, table, f.primary_key && inline_key);
            let uniq = unique_clause(names, table, name, f.unique && !f.primary_key);
            Ok(format!("{qname} BIGSERIAL{pk}{uniq}"))
        }
        FieldAst::Money(f) => Ok(scalar_col(
            names,
            table,
            name,
            inline_key,
            "NUMERIC(19,4)",
            f,
            false,
        )),
        FieldAst::Url(f) => {
            let mut def = scalar_col(names, table, name, inline_key, "TEXT", f, false);
            def.push_str(&render_type_check(names, table, name, field));
            Ok(def)
        }
        FieldAst::Ip(f) => Ok(scalar_col(names, table, name, inline_key, "INET", f, false)),
        FieldAst::Cidr(f) => Ok(scalar_col(names, table, name, inline_key, "CIDR", f, false)),
        FieldAst::Macaddr(f) => Ok(scalar_col(
            names, table, name, inline_key, "MACADDR", f, false,
        )),
        FieldAst::Interval(f) => Ok(scalar_col(
            names, table, name, inline_key, "INTERVAL", f, false,
        )),
        FieldAst::TsQuery(f) => Ok(scalar_col(
            names, table, name, inline_key, "TSQUERY", f, false,
        )),
        FieldAst::TsVector(f) => {
            // tsvector is typically NOT NULL; index is GIN.
            let req = if f.required { " NOT NULL" } else { "" };
            let generation = generation_clause(f);
            Ok(format!("{qname} TSVECTOR{generation}{req}"))
        }
        FieldAst::Xml(f) => Ok(scalar_col(names, table, name, inline_key, "XML", f, false)),
        FieldAst::Array(f) => {
            let req = if f.required { " NOT NULL" } else { "" };
            let uniq = unique_clause(names, table, name, f.unique);
            let elem = f.element_type.to_uppercase();
            let default = default_clause(field);
            let check = render_check(names, table, name, field);
            Ok(format!("{qname} {elem}[]{req}{uniq}{default}{check}"))
        }
        FieldAst::Slug(f) => {
            let unique = unique_clause(names, table, name, f.unique);
            let req = if f.required { " NOT NULL" } else { "" };
            let check = render_check(names, table, name, field);
            let pg = field_pg_type(field);
            Ok(format!("{qname} {pg}{req}{unique}{check}"))
        }
        FieldAst::Enum(f) => {
            let req = if f.required { " NOT NULL" } else { "" };
            let uniq = unique_clause(names, table, name, f.unique);
            let default = column_default_sql(field, &names.default_locale)
                .map(|d| format!(" DEFAULT {d}"))
                .unwrap_or_default();
            let check = render_type_check(names, table, name, field);
            let pg = field_pg_type(field);
            Ok(format!("{qname} {pg}{req}{uniq}{check}{default}"))
        }
        FieldAst::Json(f) | FieldAst::Button(f) => {
            let req = if f.required { " NOT NULL" } else { "" };
            let default = default_clause(field);
            let check = render_check(names, table, name, field);
            Ok(format!("{qname} JSONB{req}{default}{check}"))
        }
        FieldAst::Decimal(f) => {
            let pg = field_pg_type(field);
            let req = if f.required { " NOT NULL" } else { "" };
            let default = column_default_sql(field, &names.default_locale)
                .map(|d| format!(" DEFAULT {d}"))
                .unwrap_or_default();
            let check = render_check(names, table, name, field);
            Ok(format!("{qname} {pg}{req}{default}{check}"))
        }
        FieldAst::Image(f) | FieldAst::File(f) => Ok(scalar_col(
            names,
            table,
            name,
            inline_key,
            "JSONB",
            &ScalarFieldAst {
                pg_type: "JSONB".into(),
                required: f.required,
                localized: f.localized,
                ..Default::default()
            },
            false,
        )),
        FieldAst::Blocks(f) => Ok(scalar_col(
            names,
            table,
            name,
            inline_key,
            "JSONB",
            &ScalarFieldAst {
                pg_type: "JSONB".into(),
                required: f.required,
                localized: f.localized,
                check: f.check.clone(),
                validation: f.validation.clone(),
                blocks: f.blocks.clone(),
                ..Default::default()
            },
            false,
        )),
        FieldAst::Geo(f) => {
            let geo_type = f.geo_type.to_uppercase();
            let srid = f.srid.unwrap_or(4326);
            let req = if f.required { " NOT NULL" } else { "" };
            let default = default_clause(field);
            Ok(format!(
                "{qname} GEOGRAPHY({geo_type}, {srid}){req}{default}"
            ))
        }
        FieldAst::Vector(f) => {
            let req = if f.required { " NOT NULL" } else { "" };
            let default = default_clause(field);
            Ok(format!("{qname} vector({}){req}{default}", f.dimensions))
        }
        // Plugin-defined custom field type: use the declared pg_type directly.
        FieldAst::Custom(f) => {
            let req = if f.required { " NOT NULL" } else { "" };
            let uniq = unique_clause(names, table, name, f.unique);
            let default = default_clause(field);
            Ok(format!(
                "{qname} {pg}{req}{uniq}{default}",
                pg = f.pg_type.to_uppercase()
            ))
        }
        // Composites are expanded at the table level, never called here individually
        FieldAst::Timestamps | FieldAst::Publishable | FieldAst::SoftDelete => {
            anyhow::bail!("composite field '{name}' must be expanded at table level")
        }
        FieldAst::Relation(_) => {
            anyhow::bail!("relation field '{name}' must be handled at table level")
        } // Array is handled above; this arm satisfies exhaustiveness if a new variant slips through
    }
}

/// What decides a column's bounds `CHECK`: the declared check, the validation, whether the column is
/// localized, the type the localized helpers measure it by, and whether it is rich text.
struct CheckInputs<'a> {
    check: Option<&'a str>,
    validation: Option<&'a ValidationAst>,
    localized: bool,
    pg_type: Cow<'a, str>,
    rich_text: bool,
}

/// The inputs of a field whose type has `check`, `validation` and `localized` of its own (each
/// declares its own struct, so a function cannot take them all).
macro_rules! check_inputs_of {
    ($f:expr, $pg_type:expr, $rich_text:expr) => {
        CheckInputs {
            check: $f.check.as_deref(),
            validation: $f.validation.as_ref(),
            localized: $f.localized,
            pg_type: Cow::Borrowed($pg_type),
            rich_text: $rich_text,
        }
    };
}

impl CheckInputs<'_> {
    /// The bounds half of the expression: the localized helpers' calls, or the declared check.
    fn bounds(&self, name: &str) -> Option<String> {
        if self.localized {
            localized_check(self.validation, name, &self.pg_type, self.rich_text)
        } else {
            // CLI templates write the placeholder inside double quotes (`"{name}"`), so escape the
            // identifier body rather than quoting it again.
            self.check
                .map(|c| c.replace("{name}", &name.replace('"', "\"\"")))
        }
    }

    /// Whether [`Self::bounds`] is `Some`, without building it.
    fn has_bounds(&self) -> bool {
        if self.localized {
            self.validation.is_some_and(|v| !v.is_empty())
        } else {
            self.check.is_some()
        }
    }
}

/// The inputs to a field's `CHECK`, or `None` for a field that has no scalar to bound.
fn check_inputs(field: &FieldAst) -> Option<CheckInputs<'_>> {
    // Stated here rather than left to `pg_type`, for Decimal and Money both. This is the one place
    // the field's `pg_type` reaches generated SQL (a localized column's CHECK), so a Money field
    // falling through to the catch-all below would have bounded a numeric column with a text
    // expression. Decimal already named itself; Money was the one relying on the default.
    Some(match field {
        FieldAst::Slug(f) => check_inputs_of!(f, "TEXT", false),
        FieldAst::Decimal(f) => check_inputs_of!(f, "NUMERIC", false),
        // Separate arm rather than joined to Decimal above: Money carries a ScalarFieldAst and
        // Decimal its own type, so one pattern cannot bind both.
        FieldAst::Money(f) => check_inputs_of!(f, "NUMERIC", false),
        FieldAst::Json(f) | FieldAst::Button(f) => check_inputs_of!(f, "JSONB", false),
        FieldAst::Blocks(f) => check_inputs_of!(f, "JSONB", false),
        // An array column is never localized: translations of a list are a model change, not a
        // column one, so there is no locale map to iterate.
        FieldAst::Array(f) => CheckInputs {
            check: f.check.as_deref(),
            validation: f.validation.as_ref(),
            localized: false,
            pg_type: Cow::Owned(f.element_type.to_uppercase()),
            rich_text: false,
        },
        FieldAst::RichText(f) => check_inputs_of!(f, "JSONB", true),
        other => {
            let f = scalar_of(other)?;
            check_inputs_of!(f, &f.pg_type, false)
        }
    })
}

/// The `CHECK` expression a column carries, or `None`.
///
/// One function rather than a clause built inside each `field_to_column_def` arm, because the same
/// answer is needed twice: once to render the column, and once to stamp the constraint's comment
/// with a fingerprint of it. Two derivations of the same expression would drift, and a comment that
/// disagrees with its constraint is worse than no comment, since the differ trusts it.
pub fn field_check_expression(table: &str, field: &FieldAst, name: &str) -> Option<String> {
    let inputs = check_inputs(field)?;
    let shape = super::block_validators::check_call(table, name, field);
    check_expression_parts(&inputs, name, shape)
}

/// Whether [`field_check_expression`] is `Some`, for a caller that only needs to know: nothing
/// is rendered and no validator is hashed.
pub fn field_has_check(field: &FieldAst) -> bool {
    check_inputs(field)
        .is_some_and(|inputs| inputs.has_bounds() || super::block_validators::has_validator(field))
}

/// The expression itself, from already-decomposed parts.
///
/// `scalar_col` is handed synthesized `ScalarFieldAst` values for image, file and blocks columns and
/// never sees the enum, so both entry points meet here rather than each deriving the expression.
fn check_expression_parts(
    inputs: &CheckInputs<'_>,
    name: &str,
    shape: Option<String>,
) -> Option<String> {
    match (inputs.bounds(name), shape) {
        (Some(bounds), Some(shape)) => Some(format!("({bounds}) AND {shape}")),
        (bounds, shape) => bounds.or(shape),
    }
}

/// A column's named `CONSTRAINT ... CHECK (...)` clause, or empty.
///
/// Named rather than left to Postgres's `{table}_{column}_check`: the name is how the differ finds
/// the constraint again on the next push, and the comment stamped alongside it is how a *changed*
/// bound is detected. Anonymous inline checks were only ever created, never reconciled, so
/// tightening a bound used to produce no migration at all.
fn render_check(names: &ObjectNames, table: &str, name: &str, field: &FieldAst) -> String {
    field_check_expression(table, field, name)
        .map(|expr| {
            format!(
                " CONSTRAINT {} CHECK ({expr})",
                quote_ident(&names.bounds(table, name))
            )
        })
        .unwrap_or_default()
}

/// The named `CONSTRAINT ... CHECK (...)` clause a column's type carries, or empty.
fn render_type_check(names: &ObjectNames, table: &str, name: &str, field: &FieldAst) -> String {
    super::type_checks::type_check_expr(name, field)
        .map(|expr| {
            format!(
                " CONSTRAINT {} CHECK ({expr})",
                quote_ident(&names.type_check(table, name))
            )
        })
        .unwrap_or_default()
}

/// Which `_supatype.localized_*` family bounds this column.
///
/// Read from the bounds themselves rather than from the field variant: the CLI has already decided
/// that a `JSON<T[]>` takes item counts and a `JSON<{...}>` takes none, and re-deriving that here
/// from `JSONB` alone would be a guess. Storage only settles the question the bounds cannot: whether
/// a range is numeric or temporal.
fn localized_measure(v: &ValidationAst, pg_type: &str, rich_text: bool) -> &'static str {
    if v.max_items.is_some() || v.min_items.is_some() {
        return "items";
    }
    if v.max_length.is_some() || v.min_length.is_some() {
        return if rich_text {
            "richtext_length"
        } else {
            "length"
        };
    }
    let upper = pg_type.to_uppercase();
    if upper.starts_with("DATE") || upper.starts_with("TIMESTAMP") || upper.starts_with("INTERVAL")
    {
        "temporal"
    } else {
        "number"
    }
}

fn localized_check(
    validation: Option<&ValidationAst>,
    name: &str,
    pg_type: &str,
    rich_text: bool,
) -> Option<String> {
    let v = validation?;
    if v.is_empty() {
        return None;
    }
    let measure = localized_measure(v, pg_type, rich_text);

    // One call per bound. A two-sided helper would be STRICT over a NULL argument and pass silently,
    // which is the failure this area is not allowed to have twice.
    let mut clauses: Vec<String> = Vec::new();
    let mut push = |direction: &str, arg: String| {
        clauses.push(format!(
            "{schema}.localized_{measure}_{direction}({}, {arg})",
            quote_ident(name),
            schema = crate::generator::sql::constraint_helpers::HELPER_SCHEMA,
        ));
    };

    match measure {
        "items" => {
            if let Some(n) = v.max_items {
                push("max", n.to_string());
            }
            if let Some(n) = v.min_items {
                push("min", n.to_string());
            }
        }
        "length" | "richtext_length" => {
            if let Some(n) = v.max_length {
                push("max", n.to_string());
            }
            if let Some(n) = v.min_length {
                push("min", n.to_string());
            }
        }
        _ => {
            for (bound, direction) in [(v.max.as_ref(), "max"), (v.min.as_ref(), "min")] {
                let Some(bound) = bound else { continue };
                let arg = match bound {
                    serde_json::Value::String(s) => quote_literal(s),
                    other => other.to_string(),
                };
                push(direction, arg);
            }
        }
    }

    if clauses.is_empty() {
        return None;
    }
    Some(clauses.join(" AND "))
}

fn scalar_col(
    names: &ObjectNames,
    table: &str,
    name: &str,
    inline_key: bool,
    pg_type: &str,
    f: &ScalarFieldAst,
    rich_text: bool,
) -> String {
    // Localized fields are stored as JSONB regardless of their base type.
    let effective_type = if f.localized { "JSONB" } else { pg_type };
    let pk = primary_key_clause(names, table, f.primary_key && inline_key);
    let req = if f.required && !f.primary_key {
        " NOT NULL"
    } else {
        ""
    };
    let uniq = unique_clause(names, table, name, f.unique && !f.primary_key);
    let default = f
        .default
        .as_ref()
        .map(|d| {
            let expr = if rich_text {
                rich_text_default_sql(d).unwrap_or_else(|| render_default(d))
            } else if f.localized {
                let exact = pg_type.starts_with("NUMERIC");
                super::localized::default_sql(d, &names.default_locale, exact)
            } else {
                render_default(d)
            };
            format!(" DEFAULT {expr}")
        })
        .unwrap_or_default();
    let shape = super::block_validators::scalar_check_call(table, name, f, rich_text);
    let check = check_expression_parts(&check_inputs_of!(f, pg_type, rich_text), name, shape)
        .map(|expr| {
            format!(
                " CONSTRAINT {} CHECK ({expr})",
                quote_ident(&names.bounds(table, name))
            )
        })
        .unwrap_or_default();
    let generation = generation_clause(f);
    format!(
        "{} {effective_type}{generation}{pk}{req}{uniq}{default}{check}",
        quote_ident(name)
    )
}

/// ` GENERATED ALWAYS AS IDENTITY`, ` GENERATED ALWAYS AS (expression) STORED`, or nothing: how
/// the database fills the column, when the schema says it does (identity-contract).
pub(crate) fn generation_clause(f: &ScalarFieldAst) -> String {
    if let Some(identity) = f.identity {
        return format!(" GENERATED {} AS IDENTITY", identity.as_sql());
    }
    match &f.generated {
        Some(g) => format!(" GENERATED ALWAYS AS ({}) STORED", g.expression),
        None => String::new(),
    }
}

/// ` CONSTRAINT "{table}_pkey" PRIMARY KEY`, or nothing.
///
/// Named explicitly, with the name Postgres would have chosen, so that no object a push creates is
/// named by anyone but us. Postgres names an unnamed constraint after the fact and disambiguates a
/// collision with a digit, and a name only it knows is a name the differ and the ledger cannot
/// look for.
fn primary_key_clause(names: &ObjectNames, table: &str, primary_key: bool) -> String {
    if primary_key {
        format!(
            " CONSTRAINT {} PRIMARY KEY",
            quote_ident(&names.primary_key(table))
        )
    } else {
        String::new()
    }
}

/// ` CONSTRAINT "{table}_{column}_key" UNIQUE`, or nothing. See [`primary_key_clause`].
fn unique_clause(names: &ObjectNames, table: &str, column: &str, unique: bool) -> String {
    if unique {
        format!(
            " CONSTRAINT {} UNIQUE",
            quote_ident(&names.unique(table, column))
        )
    } else {
        String::new()
    }
}

/// ` DEFAULT <expr>` for a column `scalar_col` does not render, or nothing when the field declares
/// no default.
fn default_clause(field: &FieldAst) -> String {
    declared_default_sql(field)
        .map(|expr| format!(" DEFAULT {expr}"))
        .unwrap_or_default()
}

/// The SQL of the default `field` declares, as `CREATE TABLE` writes it and the differ compares it:
/// a JSON column's as a `jsonb` literal, every other kind's through [`render_default`].
pub(crate) fn declared_default_sql(field: &FieldAst) -> Option<String> {
    let default = crate::parser::ast::declared_default(field)?;
    Some(match field {
        FieldAst::Json(_) | FieldAst::Button(_) => render_json_default(default),
        FieldAst::Geo(_) => render_geo_default(default),
        _ => render_default(default),
    })
}

/// The default a column of `field` is created with, or given when it is made localized or plain
/// again, in a schema whose default locale is `locale`.
pub(crate) fn column_default_sql(field: &FieldAst, locale: &str) -> Option<String> {
    if let FieldAst::Enum(f) = field {
        let default = DefaultValueAst::Value {
            value: serde_json::Value::String(f.default.clone()?),
        };
        return Some(if f.localized {
            super::localized::default_sql(&default, locale, false)
        } else {
            render_default(&default)
        });
    }
    if !crate::parser::accessors::is_localized(field) {
        return declared_default_sql(field);
    }
    let default = crate::parser::ast::declared_default(field)?;
    match field {
        // Declared as the column holds them: a document, and the JSON text of the whole map.
        FieldAst::RichText(_) => {
            return rich_text_default_sql(default).or_else(|| Some(render_default(default)))
        }
        FieldAst::Json(_) | FieldAst::Button(_) => return declared_default_sql(field),
        _ => {}
    }
    let exact = matches!(field, FieldAst::Decimal(_) | FieldAst::Money(_));
    Some(super::localized::default_sql(default, locale, exact))
}

/// A geography column's default: its text through `ST_GeogFromText`, not as a `geography` literal.
/// Postgres stores a literal in its binary form and reads it back as hex, which the differ cannot
/// compare with the declared text, so a changed point would never reach an existing column. The
/// call is stored as written and reads back as itself.
fn render_geo_default(d: &DefaultValueAst) -> String {
    match d {
        DefaultValueAst::Value {
            value: serde_json::Value::String(text),
        } => format!("ST_GeogFromText({})", quote_literal(text)),
        other => render_default(other),
    }
}

/// A JSON column's default: its JSON text as a `jsonb` literal. A string is that text already (the
/// parser checked it parses); any other value is written as its JSON. An expression is the
/// schema's own SQL and is written as it is.
fn render_json_default(d: &DefaultValueAst) -> String {
    match d {
        DefaultValueAst::Value {
            value: serde_json::Value::String(text),
        } => format!("{}::jsonb", quote_literal(text)),
        DefaultValueAst::Value { value } => format!("{}::jsonb", quote_literal(&value.to_string())),
        other => render_default(other),
    }
}

pub(crate) fn render_default(d: &DefaultValueAst) -> String {
    match d {
        DefaultValueAst::Value { value } => match value {
            serde_json::Value::String(s) => quote_literal(s),
            serde_json::Value::Bool(b) => b.to_string(),
            other => other.to_string(),
        },
        DefaultValueAst::Expression { expr } => expr.clone(),
        DefaultValueAst::Now => "NOW()".into(),
        DefaultValueAst::GenRandomUuid => "gen_random_uuid()".into(),
    }
}

// ─── ALTER COLUMN ─────────────────────────────────────────────────────────────

fn strategy_from_changes(changes: &serde_json::Value) -> ConversionStrategy {
    let conv = changes.get("conversion");
    let kind = conv
        .and_then(|c| c.get("strategy"))
        .and_then(|v| v.as_str())
        .unwrap_or("transform_cast");
    ConversionStrategy {
        kind: match kind {
            "safe_cast" => ConversionStrategyKind::SafeCast,
            "kind_migrate" => ConversionStrategyKind::KindMigrate,
            "recreate_column" => ConversionStrategyKind::RecreateColumn,
            "blocked" => ConversionStrategyKind::Blocked,
            _ => ConversionStrategyKind::TransformCast,
        },
        using_expr: conv
            .and_then(|c| c.get("usingExpr"))
            .and_then(|v| v.as_str())
            .map(String::from),
        pre_update: conv
            .and_then(|c| c.get("preUpdate"))
            .and_then(|v| v.as_str())
            .map(String::from),
        blocked_reason: changes
            .get("blocked")
            .and_then(|v| v.as_str())
            .map(String::from),
    }
}

/// One column changed in place: the conversion's data fixes, the type change around what reads the
/// column, the nullability and identity in the order Postgres takes them, a generated expression
/// dropped, and last the default.
pub(super) fn alter_column_sql(
    site: &ColumnSite<'_>,
    field: &FieldAst,
    changes: &serde_json::Value,
) -> Result<String> {
    let (schema, table, column) = (site.schema, site.table, site.column);
    let strategy = strategy_from_changes(changes);
    let mut stmts: Vec<String> = strategy.pre_update.iter().cloned().collect();
    stmts.extend(kind_change_pre_update(
        schema, table, column, field, changes,
    ));
    if changes.get("localization").is_some() {
        stmts.extend(before_localization_changes(site, changes));
    }
    if let Some(retype) = retype_sql(schema, table, column, &strategy, changes) {
        stmts.push(retype_column_sql(site, retype)?);
    }
    stmts.extend(nullability_and_identity_sql(schema, table, column, changes));
    if changes
        .get("generated")
        .and_then(|g| g.get("action"))
        .and_then(|v| v.as_str())
        == Some("drop_expression")
    {
        let alter = alter_column_prefix(schema, table, column);
        stmts.push(format!("{alter} DROP EXPRESSION IF EXISTS;"));
    }
    // Last, once the column has its new type: a default is checked against the type it is set on.
    if let Some(default) = changes.get("default") {
        stmts.push(default_sql(schema, table, column, default.get("to")));
    }
    Ok(stmts.join("\n"))
}

/// What is dropped before a column is made localized or plain again, because it is written for the
/// type the column is leaving and Postgres refuses the change over it: the default, which
/// `changes` sets again after, and the engine's checks that this push replaces.
fn before_localization_changes(site: &ColumnSite<'_>, changes: &serde_json::Value) -> Vec<String> {
    let had_default = changes
        .get("default")
        .is_some_and(|d| d.get("from").is_some_and(|from| !from.is_null()));
    let default = had_default.then(|| default_sql(site.schema, site.table, site.column, None));
    default
        .into_iter()
        .chain(site.drop_replaced_checks())
        .collect()
}

/// The data fix a change of field kind needs before the column changes, if any.
fn kind_change_pre_update(
    schema: &str,
    table: &str,
    column: &str,
    field: &FieldAst,
    changes: &serde_json::Value,
) -> Option<String> {
    let kc = changes.get("kind_change")?;
    let from = kc.get("from").and_then(|v| v.as_str()).unwrap_or("");
    let to = kc.get("to").and_then(|v| v.as_str()).unwrap_or("");
    kind_migrate_pre_update(table, column, schema, from, to, field)
}

/// `ALTER COLUMN ... TYPE ... USING ...`, when `changes` change the column's type.
fn retype_sql(
    schema: &str,
    table: &str,
    column: &str,
    strategy: &ConversionStrategy,
    changes: &serde_json::Value,
) -> Option<String> {
    let type_change = changes.get("type")?;
    let pg_type = type_change
        .get("to_pg")
        .and_then(|v| v.as_str())
        .unwrap_or("TEXT");
    let from_udt = type_change
        .get("from_udt")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let using_expr = using_expr_for_alter(strategy, column, pg_type);
    Some(format!(
        "{} TYPE {pg_type} USING {using_expr}; -- was: {}",
        alter_column_prefix(schema, table, column),
        comment_text(from_udt)
    ))
}

/// The nullability and identity statements `changes` ask for.
fn nullability_and_identity_sql(
    schema: &str,
    table: &str,
    column: &str,
    changes: &serde_json::Value,
) -> Vec<String> {
    let nullability = changes.get("nullability").map(|n| {
        let to = n.get("to").and_then(|v| v.as_str()).unwrap_or("");
        let until_filled = n.get("untilFilled").and_then(|v| v.as_bool()) == Some(true);
        if to == "not_null" && until_filled {
            return vec![super::tenancy::require_when_filled_sql(
                schema, table, column,
            )];
        }
        nullability_sql(schema, table, column, (to == "not_null").then_some("set"))
    });
    let identity = changes.get("identity");
    nullability_with_identity(
        identity_action(identity) == Some("drop"),
        nullability.unwrap_or_default(),
        identity
            .map(|identity| identity_change_sql(schema, table, column, identity))
            .unwrap_or_default(),
    )
}

/// What an identity change does: `add`, `drop` or `set`.
pub(crate) fn identity_action(identity: Option<&serde_json::Value>) -> Option<&str> {
    identity?.get("action")?.as_str()
}

/// A column's nullability and identity statements in the order Postgres takes them. An identity
/// column is always `NOT NULL`, so the column is made `NOT NULL` before it becomes one, and its
/// `NOT NULL` dropped only after it stops being one: Postgres refuses `DROP NOT NULL` on an
/// identity column. `drops_identity` says the identity statements take it away.
pub(crate) fn nullability_with_identity(
    drops_identity: bool,
    nullability: Vec<String>,
    identity: Vec<String>,
) -> Vec<String> {
    let (first, then) = if drops_identity {
        (identity, nullability)
    } else {
        (nullability, identity)
    };
    first.into_iter().chain(then).collect()
}

/// `SET DEFAULT` to `to`, or `DROP DEFAULT` when it is null or absent.
pub(crate) fn default_sql(
    schema: &str,
    table: &str,
    column: &str,
    to: Option<&serde_json::Value>,
) -> String {
    let alter = alter_column_prefix(schema, table, column);
    match to.and_then(|v| v.as_str()) {
        Some(expr) => format!("{alter} SET DEFAULT {expr};"),
        None => format!("{alter} DROP DEFAULT;"),
    }
}

/// `SET NOT NULL` when `set_verb` is given, refused while rows hold NULL with a message saying it
/// could not `<verb>` it (`set` going forward, `restore` in a rollback); `DROP NOT NULL` when not.
pub(crate) fn nullability_sql(
    schema: &str,
    table: &str,
    column: &str,
    set_verb: Option<&str>,
) -> Vec<String> {
    let alter = alter_column_prefix(schema, table, column);
    let Some(verb) = set_verb else {
        return vec![format!("{alter} DROP NOT NULL;")];
    };
    let refused = raise_message(&format!(
        "Cannot {verb} NOT NULL on {table}.{column}: NULL values exist."
    ));
    vec![
        do_block(
            "",
            &format!(
                " BEGIN\n  \
                 IF EXISTS (SELECT 1 FROM {} WHERE {} IS NULL) THEN\n    \
                 RAISE EXCEPTION {refused};\n  \
                 END IF;\n\
                 END ",
                quote_qualified(schema, table),
                quote_ident(column)
            ),
        ),
        format!("{alter} SET NOT NULL;"),
    ]
}

/// `ALTER TABLE "schema"."table" ALTER COLUMN "column"`.
fn alter_column_prefix(schema: &str, table: &str, column: &str) -> String {
    format!(
        "ALTER TABLE {} ALTER COLUMN {}",
        quote_qualified(schema, table),
        quote_ident(column)
    )
}

/// `GENERATED ALWAYS` or `GENERATED BY DEFAULT`, from an identity change's `from` / `to`.
fn identity_keywords(identity: &serde_json::Value, key: &str) -> &'static str {
    match identity.get(key).and_then(|v| v.as_str()) {
        Some("byDefault") => "BY DEFAULT",
        _ => "ALWAYS",
    }
}

/// The statements an identity change makes (identity-contract). Adding identity to a column that
/// has rows starts its new sequence past them, as a serial's conversion would, so the next insert
/// does not collide with a key that is there.
pub(crate) fn identity_change_sql(
    schema: &str,
    table: &str,
    column: &str,
    identity: &serde_json::Value,
) -> Vec<String> {
    let target = quote_qualified(schema, table);
    let alter = alter_column_prefix(schema, table, column);
    // `pg_get_serial_sequence` takes the relation as text it parses, so the quoted name, as a
    // literal.
    let sequence = format!(
        "pg_get_serial_sequence({}, {})",
        quote_literal(&target),
        quote_literal(column)
    );
    match identity.get("action").and_then(|v| v.as_str()) {
        Some("add") => {
            let mut stmts = Vec::new();
            if identity.get("dropDefault").and_then(|v| v.as_bool()) == Some(true) {
                stmts.push(format!("{alter} DROP DEFAULT;"));
            }
            // A serial's own sequence goes with its default, found by its ownership (the default's
            // text names it relative to whatever search path it was read under).
            if identity.get("serial").is_some() {
                stmts.push(do_block(
                    "",
                    &format!(
                        " BEGIN EXECUTE format('DROP SEQUENCE IF EXISTS %s', {sequence}); END "
                    ),
                ));
            }
            stmts.push(format!(
                "{alter} ADD GENERATED {} AS IDENTITY;",
                identity_keywords(identity, "to")
            ));
            stmts.push(format!(
                "SELECT setval({sequence}, COALESCE(MAX({}), 0) + 1, false) FROM {target};",
                quote_ident(column)
            ));
            stmts
        }
        Some("drop") => vec![format!("{alter} DROP IDENTITY IF EXISTS;")],
        Some("set") => vec![format!(
            "{alter} SET GENERATED {};",
            identity_keywords(identity, "to")
        )],
        _ => Vec::new(),
    }
}

/// A generated column made again for a new expression (identity-contract). Postgres 17 changes
/// the expression in place (`SET EXPRESSION`, which recomputes every row and keeps the column's
/// indexes, grants and labels); before it, the column is dropped and added again, its values being
/// derived anyway, and `recreate` re-creates what depended on it. Chosen when the migration runs,
/// from the server it runs on. A plain column becoming generated is always made again.
fn generated_column_sql(
    schema: &str,
    table: &str,
    column: &str,
    generated: &serde_json::Value,
    recreate: &str,
) -> String {
    let action = generated.get("action").and_then(|v| v.as_str());
    // Under tier-2 masking the `api` view reads the column, and a column a view reads cannot be
    // dropped. The view is Supatype's alone and is made again later in this migration (with its
    // trigger and privileges), so it goes first; where there is none this does nothing.
    let view = format!(
        "DROP VIEW IF EXISTS {};",
        quote_qualified(super::field_views::VIEW_SCHEMA, table)
    );
    let recreate = format!("{view}\n{recreate}");
    let Some(expression) = generated.get("expression").and_then(|v| v.as_str()) else {
        return recreate;
    };
    if action != Some("set_expression") {
        return recreate;
    }
    let in_place = format!(
        "{} SET EXPRESSION AS ({expression})",
        alter_column_prefix(schema, table, column)
    );
    // One statement per line, as `recreate_column_sql` writes them: one `EXECUTE` each.
    let again: String = recreate
        .as_str()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| format!("    EXECUTE {};\n", dollar_quote(l, "recreate")))
        .collect();
    let body = format!(
        "\nBEGIN\n  IF current_setting('server_version_num')::int >= 170000 THEN\n    EXECUTE {};\n  ELSE\n{again}  END IF;\nEND\n",
        dollar_quote(&in_place, "expr"),
    );
    do_block("generated", &body)
}

/// `"a", "b"`: each name quoted, comma-separated, for a column list.
pub(crate) fn quote_ident_list<S: AsRef<str>>(names: &[S]) -> String {
    names
        .iter()
        .map(|n| quote_ident(n.as_ref()))
        .collect::<Vec<_>>()
        .join(", ")
}

// ─── INDEX ───────────────────────────────────────────────────────────────────

fn create_index_sql(
    names: &ObjectNames,
    table: &str,
    index: &IndexAst,
    schema: &str,
) -> Result<String> {
    let unique = if index.unique { "UNIQUE " } else { "" };
    let method = index.using.as_sql();
    // Each key with its operator class where the method names one; resolved through the push's
    // search path, so wherever the extension that defines it is installed.
    let cols = match index.operator_class() {
        Some(class) => index
            .fields
            .iter()
            .map(|f| format!("{} {class}", quote_ident(f)))
            .collect::<Vec<_>>()
            .join(", "),
        None => quote_ident_list(&index.fields),
    };
    // The name the desired set records: the one chosen for the whole schema, never the full
    // `{table}_{fields}_idx`, which Postgres would cut to 63 bytes behind our back.
    let idx_name = quote_ident(&names.index(table, index));

    // The `CREATE` alone, no stamp (the ledger is the record, plan section 6) and no drop before
    // it: an index whose shape changed is the reconcile's `Replace`, which drops and recreates.
    Ok(format!(
        "CREATE {unique}INDEX IF NOT EXISTS {idx_name} ON {} USING {method} ({cols});",
        quote_qualified(schema, table)
    ))
}

fn add_unique_constraint_sql(
    table: &str,
    column: &str,
    constraint: &str,
    schema: &str,
) -> Result<String> {
    Ok(format!(
        "ALTER TABLE {} ADD CONSTRAINT {} UNIQUE ({});",
        quote_qualified(schema, table),
        quote_ident(constraint),
        quote_ident(column)
    ))
}

// ─── FOREIGN KEY ─────────────────────────────────────────────────────────────

/// A relation's `ON UPDATE` when it declares no `onUpdate`. Every key was made `ON UPDATE CASCADE`
/// before the option was read, so a project that never set it keeps exactly the keys it has: no
/// diff on its next push, and the same behaviour when a referenced key changes.
pub(super) const DEFAULT_ON_UPDATE: &str = "cascade";

/// A relation's `onDelete` or `onUpdate`, as the SQL action it names. Case, spaces, `_` and `-`
/// are ignored (`set null`, `setNull`, `SET_NULL`); anything unrecognised is `RESTRICT`.
pub(crate) fn normalize_fk_action(action: &str) -> &'static str {
    match action.to_lowercase().replace([' ', '_', '-'], "").as_str() {
        "cascade" => "CASCADE",
        "setnull" => "SET NULL",
        "setdefault" => "SET DEFAULT",
        "restrict" => "RESTRICT",
        "noaction" => "NO ACTION",
        _ => "RESTRICT",
    }
}

fn add_fk_sql(
    names: &ObjectNames,
    table: &str,
    field_name: &str,
    rel: &RelationFieldAst,
    ref_table: &str,
    schema: &str,
    ref_schema: &str,
) -> Result<String> {
    if rel.is_composite() {
        return Ok(composite_links::add_foreign_key_sql(
            names,
            table,
            rel,
            ref_table,
            (schema, ref_schema),
        ));
    }
    // Derive FK column from field name when not explicitly set: "author" → "author_id".
    let derived;
    let fk_col = match rel.foreign_key.as_deref() {
        Some(fk) => fk,
        None => {
            derived = format!("{field_name}_id");
            &derived
        }
    };
    let ref_col = rel.references.as_deref().unwrap_or("id");
    let on_delete = normalize_fk_action(rel.on_delete.as_deref().unwrap_or("restrict"));
    let on_update = normalize_fk_action(rel.on_update.as_deref().unwrap_or(DEFAULT_ON_UPDATE));
    let constraint = names.foreign_key(table, fk_col);

    Ok(format!(
        "ALTER TABLE {} ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {} ({}) \
         ON DELETE {on_delete} ON UPDATE {on_update};",
        quote_qualified(schema, table),
        quote_ident(&constraint),
        quote_ident(fk_col),
        quote_qualified(ref_schema, ref_table),
        quote_ident(ref_col)
    ))
}

// ─── HELPERS ─────────────────────────────────────────────────────────────────

/// The serial columns of the model whose table is `table`, by column name.
pub(crate) fn serial_columns(ast: &SchemaAst, table: &str) -> Vec<String> {
    ast.models
        .iter()
        .filter(|m| m.table_name() == table)
        .flat_map(|m| &m.fields)
        .filter(|(_, f)| crate::parser::accessors::owns_sequence(f))
        .flat_map(|(name, f)| crate::parser::accessors::column_names_for(name, f))
        .collect()
}

/// Renames the sequence `table.column` owns to `name`, if it owns one under another name.
///
/// Postgres names a serial's sequence once, when it makes it, and a table or column rename leaves
/// it as it was, so `posts_id_seq` stays `posts_id_seq` on a table now called `articles`. The
/// desired set and the ledger know it by the name it would have now. Found through the catalog
/// rather than by its old name, which may carry a digit Postgres added on a collision; skipped when
/// the column is not there yet (a rename of its own, later in the same migration, renames it then).
pub(crate) fn rename_serial_sequence_sql(
    schema: &str,
    table: &str,
    column: &str,
    name: &str,
) -> String {
    let relation = quote_literal(&quote_qualified(schema, table));
    let column = quote_literal(column);
    let name = quote_literal(name);
    let body = format!(
        "\nDECLARE\n  seq regclass;\nBEGIN\n  \
         IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = {relation}::regclass AND attname = {column} AND NOT attisdropped) THEN\n    \
         seq := pg_get_serial_sequence({relation}, {column})::regclass;\n    \
         IF seq IS NOT NULL AND (SELECT relname FROM pg_class WHERE oid = seq) <> {name} THEN\n      \
         EXECUTE format('ALTER SEQUENCE %s RENAME TO %I', seq, {name});\n    \
         END IF;\n  \
         END IF;\n\
         END;\n"
    );
    do_block("seq", &body)
}

/// FK column SQL type for a target model PK (SERIAL → INTEGER, UUID → UUID, …).
fn fk_pg_type_for_model(ast: &SchemaAst, model_name: &str) -> String {
    match model_primary_key(ast, model_name) {
        Some((_, field)) => field_pg_type(field),
        None => "UUID".into(),
    }
}

/// The table, key columns and key types a junction side references. A side with `columns` junction
/// columns (more than one) references every key field of its model; any other, its first.
pub(crate) fn junction_ref_for_model(
    ast: &SchemaAst,
    model_name: &str,
    columns: usize,
) -> JunctionRef {
    let Some(model) = ast.models.iter().find(|m| m.name == model_name) else {
        return JunctionRef {
            table: to_snake_case(model_name),
            key: vec!["id".into()],
            types: vec!["UUID".into()],
        };
    };
    if columns > 1 {
        let (key, types) = crate::parser::accessors::key_columns_with_types(model)
            .into_iter()
            .unzip();
        return JunctionRef {
            table: model.table_name().to_string(),
            key,
            types,
        };
    }
    let (pk_col, pk_type) = match model_primary_key(ast, model_name) {
        Some((col, field)) => (col.to_string(), field_pg_type(field)),
        None => ("id".into(), "UUID".into()),
    };
    JunctionRef {
        table: model.table_name().to_string(),
        key: vec![pk_col],
        types: vec![pk_type],
    }
}

fn model_primary_key<'a>(ast: &'a SchemaAst, model_name: &str) -> Option<(&'a str, &'a FieldAst)> {
    let model = ast.models.iter().find(|m| m.name == model_name)?;
    model
        .fields
        .iter()
        .find(|(_, f)| crate::differ::column_diff::field_is_primary_key(f))
        .map(|(name, field)| (name.as_str(), field))
}

fn to_snake_case(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_lowercase().next().unwrap());
    }
    out
}

/// `sha256:<hex>` over a migration file, the form `_supatype.migrations.hash` holds.
pub fn migration_hash(sql: &str) -> String {
    let mut h = Sha256::new();
    h.update(sql.as_bytes());
    format!("sha256:{}", hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    #[test]
    fn junction_fk_columns_match_serial_primary_keys() {
        let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Platform",
      "fields": {
        "id": {
          "kind": "serial",
          "primaryKey": true,
          "required": true,
          "annotations": { "db": { "pgType": "SERIAL", "unique": true } }
        },
        "games": {
          "kind": "relation",
          "cardinality": "manyToMany",
          "target": "Game"
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "platform", "indexes": [] },
        "platform": { "access": {} }
      }
    },
    {
      "name": "Game",
      "fields": {
        "id": {
          "kind": "serial",
          "primaryKey": true,
          "required": true,
          "annotations": { "db": { "pgType": "SERIAL", "unique": true } }
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "game", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;
        let ast = parser::parse(ast_json).unwrap();
        assert!(
            !ast.junction_tables.is_empty(),
            "expected junction tables, models={:?}",
            ast.models.iter().map(|m| &m.name).collect::<Vec<_>>()
        );
        let jt = &ast.junction_tables[0];
        let op = Operation::CreateJunctionTable {
            table: jt.name.clone(),
            fk_a: vec![jt.fk_a.clone()],
            table_a: jt.model_a.clone(),
            fk_b: vec![jt.fk_b.clone()],
            table_b: jt.model_b.clone(),
            risk: Risk::Safe,
        };
        let sql = render_operation(&op, "public", &ast).unwrap();
        assert!(
            sql.contains("INTEGER NOT NULL CONSTRAINT \"")
                && sql.contains("REFERENCES \"public\".\"game\""),
            "expected INTEGER FK to game, got:\n{sql}"
        );
        assert!(
            sql.contains("REFERENCES \"public\".\"platform\""),
            "expected INTEGER FK to platform, got:\n{sql}"
        );
        assert!(
            !sql.contains("UUID NOT NULL REFERENCES"),
            "must not hardcode UUID for serial PKs:\n{sql}"
        );
    }

    /// Renaming `posts` to `post_items` drops the affordance function that takes the old row type
    /// before the rename: afterwards `DROP FUNCTION IF EXISTS can_read_posts(public.posts)` finds no
    /// type of that name, is skipped, and the function is orphaned while its row goes.
    #[test]
    fn a_renamed_tables_affordance_function_is_dropped_before_the_rename() {
        let ast = parser::parse(
            r#"{ "astVersion": 2, "models": [{ "name": "PostItem",
                 "fields": { "id": { "kind": "integer", "primaryKey": true, "required": true,
                     "annotations": { "db": { "pgType": "INTEGER", "unique": false } } } },
                 "options": { "timestamps": false, "softDelete": false },
                 "annotations": { "db": { "tableName": "post_items", "indexes": [] },
                                  "platform": { "access": {} } } }] }"#,
        )
        .unwrap();
        let operations = vec![Operation::RenameTable {
            from: "posts".into(),
            to: "post_items".into(),
            risk: Risk::Cautious,
        }];
        let diff = DiffOutput {
            summary: crate::differ::DiffSummary::of(&operations),
            operations,
            warnings: Vec::new(),
            unmanaged_model_tables: Vec::new(),
            field_masking: Default::default(),
            field_view_plan: Vec::new(),
            rename_candidates: Vec::new(),
            rewrites: Vec::new(),
            backfills: Vec::new(),
            access_changes: Vec::new(),
            versions_reshapes: Vec::new(),
            channels: Vec::new(),
            realtime_mode: None,
        };
        let function = crate::desired::ObjectKey {
            kind: crate::introspector::fingerprint::ObjectKind::Function,
            schema: "public".into(),
            parent: String::new(),
            name: "can_read_posts(public.posts)".into(),
        };
        let actions = [reconcile::Action::Drop {
            key: function.clone(),
            recorded_sql: None,
            drifted: None,
        }];
        let up = Migration::render(&diff, &actions, true, "public", &ast)
            .unwrap()
            .up();
        let drop = function.drop_sql().unwrap();
        let at_drop = up.find(&drop).unwrap_or_else(|| panic!("no drop:\n{up}"));
        let at_rename = up.find("RENAME TO \"post_items\"").expect("the rename");
        assert!(at_drop < at_rename, "the drop runs after the rename:\n{up}");
    }

    /// `posts.author_id` to `users`, with the relation's `onUpdate` set to `on_update` when given.
    fn foreign_key_sql_with_on_update(on_update: Option<&str>) -> String {
        let mut relation = serde_json::json!({
            "kind": "relation", "cardinality": "belongsTo", "target": "User",
            "onDelete": "cascade",
            "annotations": { "db": { "foreignKey": "author_id" } }
        });
        if let Some(action) = on_update {
            relation["onUpdate"] = action.into();
        }
        let id = serde_json::json!({ "kind": "integer", "primaryKey": true, "required": true,
            "annotations": { "db": { "pgType": "INTEGER", "unique": false } } });
        let model = |name: &str, table: &str, fields: serde_json::Value| {
            serde_json::json!({ "name": name, "fields": fields,
                "options": { "timestamps": false, "softDelete": false },
                "annotations": { "db": { "tableName": table, "indexes": [] },
                                 "platform": { "access": {} } } })
        };
        let doc = serde_json::json!({ "astVersion": 2, "models": [
            model("User", "users", serde_json::json!({ "id": id })),
            model("Post", "posts", serde_json::json!({ "id": id, "author": relation })),
        ] });
        let ast = parser::parse(&doc.to_string()).unwrap();
        let post = ast.models.iter().find(|m| m.name == "Post").unwrap();
        let Some(crate::parser::ast::FieldAst::Relation(rel)) = post.fields.get("author") else {
            panic!("the fixture's relation");
        };
        let op = Operation::AddForeignKey {
            table: "posts".into(),
            field_name: "author".into(),
            relation: Box::new(rel.clone()),
            ref_table: "users".into(),
            ref_schema: None,
            risk: Risk::Safe,
        };
        render_operation(&op, "public", &ast).unwrap()
    }

    /// A relation's `onUpdate` is the key's `ON UPDATE`, spelled as `onDelete` is; left out, it
    /// stays `CASCADE`, what every key had before the option was read.
    #[test]
    fn a_relations_on_update_is_the_foreign_keys_on_update() {
        for (on_update, expected) in [
            (Some("restrict"), "ON DELETE CASCADE ON UPDATE RESTRICT;"),
            (Some("setNull"), "ON DELETE CASCADE ON UPDATE SET NULL;"),
            (Some("noAction"), "ON DELETE CASCADE ON UPDATE NO ACTION;"),
            (Some("cascade"), "ON DELETE CASCADE ON UPDATE CASCADE;"),
            (None, "ON DELETE CASCADE ON UPDATE CASCADE;"),
        ] {
            let sql = foreign_key_sql_with_on_update(on_update);
            assert!(sql.ends_with(expected), "{on_update:?}: {sql}");
        }
    }

    /// Before the push's reconcile is known a column's type change renders alone: no statement
    /// about what reads the column, which would be read as the operation creating it.
    #[test]
    fn a_render_before_the_reconcile_says_nothing_of_a_columns_dependents() {
        let policy = crate::differ::ColumnDependencySnapshot {
            kind: "policy".into(),
            table: "posts".into(),
            name: "p".into(),
            schema: None,
            columns: None,
            foreign_table: None,
            foreign_schema: None,
            foreign_columns: None,
            on_delete: None,
            definition: Some(" AS PERMISSIVE FOR ALL TO PUBLIC".into()),
            unique: false,
            index_method: None,
        };
        let op = Operation::AlterColumn {
            table: "posts".into(),
            column: "score".into(),
            field: Box::new(FieldAst::BigInt(Default::default())),
            changes: serde_json::json!({ "type": { "from_udt": "int4", "to_pg": "BIGINT" } }),
            dependencies: vec![policy],
            risk: Risk::Safe,
            warning: None,
        };
        let ast = parser::parse(r#"{ "astVersion": 2, "models": [] }"#).unwrap();
        let sql = render_operation(&op, "public", &ast).unwrap();
        assert!(sql.starts_with("ALTER TABLE \"public\".\"posts\" ALTER COLUMN \"score\" TYPE"));
        assert!(!sql.contains("POLICY"), "{sql}");
    }
}
