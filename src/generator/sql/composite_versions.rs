//! Drafts for a model keyed on more than one field.
//!
//! A one-field key names its record in the snapshot table with one `record_id` column and in every
//! generated function with one `record_id text`. A model keyed on several fields cannot be named by
//! a single value, so it gets a snapshot column per key field (`record_<column>`, a real foreign key
//! over all of them) and functions that take `record_key jsonb`, an object of its key fields.
//!
//! **Nothing here is emitted for a schema whose versioned models all have a one-field key**
//! ([`has_composite_versions`]), so that schema renders byte for byte what it always did. The
//! composite objects are gated on that flag, and so are the composite-aware bodies of the shared
//! functions whose signatures cannot change (`create_record`, `save_drafts`, `versioned_model`,
//! `run_due_publishes` and `prune_versions`).
//!
//! **A composite model is never in `_supatype.versioned_models`.** It lives in a sibling registry,
//! so the text-keyed functions cannot reach it at all: `versioned_model()` refuses it, naming
//! `record_key`, rather than acting on its first key column.

use super::migration::quote_ident_list;
use super::versions::HELPER_SCHEMA;
use crate::differ::ForeignKeyPlacement;
use crate::function_path::PINNED_PATH;
use crate::managed::{record_column_name, ObjectNames};
use crate::parser::accessors::{
    column_names_for, is_localized, is_primary_key, primary_key_columns, versions_of,
};
use crate::parser::ast::{FieldAst, ModelAst, SchemaAst};
use crate::sql_quote::{dollar_tag_among, quote_ident, quote_literal};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// The longest a Postgres identifier may be, in bytes.
const MAX_IDENTIFIER_BYTES: usize = 63;

/// The types a composite key column may be cast to in the generated functions, as the registry
/// spells them. The registry's `key_types` are spliced into statements with `%s`, so every function
/// that splices one re-checks it against this list first.
pub const COMPOSITE_KEY_TYPES: [&str; 7] = [
    "text", "varchar", "bpchar", "uuid", "smallint", "integer", "bigint",
];

/// One column of a composite key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyColumn {
    /// The column on the model's own table: the field name for a scalar key field.
    pub column: String,
    /// The type of the column, as its snapshot column repeats it (`VARCHAR(20)`, `INTEGER`).
    pub pg_type: String,
    /// The plain type a key value is cast to (`varchar`, `integer`), without a length.
    pub cast: String,
}

impl KeyColumn {
    /// The snapshot column holding this key column, `record_<column>`, quoted.
    ///
    /// Built with `quote_ident` over the whole name so no placeholder ever sits inside a quoted
    /// identifier in a SQL string (`sql_quote_lint`).
    pub fn record_column(&self) -> String {
        quote_ident(&record_column_name(&self.column))
    }
}

/// Whether a model keeps versions and is keyed on more than one field.
pub fn is_composite_versioned(model: &ModelAst) -> bool {
    versions_of(model).is_some() && primary_key_columns(model).len() > 1
}

/// Every versioned model of `ast` keyed on more than one field, in declaration order.
pub fn composite_models(ast: &SchemaAst) -> Vec<&ModelAst> {
    ast.models
        .iter()
        .filter(|m| is_composite_versioned(m))
        .collect()
}

/// Every versioned model of `ast` keyed on one field, in declaration order.
pub fn single_key_models(ast: &SchemaAst) -> Vec<&ModelAst> {
    ast.models
        .iter()
        .filter(|m| versions_of(m).is_some() && !is_composite_versioned(m))
        .collect()
}

/// Whether the schema has a versioned model keyed on more than one field: the flag every composite
/// object is gated on.
pub fn has_composite_versions(ast: &SchemaAst) -> bool {
    ast.models.iter().any(is_composite_versioned)
}

/// The plain type a key field's values are cast to, or nothing for a field a composite versioned
/// model may not be keyed on: text, a uuid or a whole number, because drafts, preview links and the
/// API name a record by those values as text.
pub fn key_cast_type(field: &FieldAst) -> Option<String> {
    if is_localized(field) {
        return None;
    }
    let cast = match field {
        FieldAst::Text(_) => {
            let pg_type = crate::differ::column_diff::field_pg_type(field).to_lowercase();
            match pg_type.split('(').next().unwrap_or_default().trim() {
                "text" => "text",
                "varchar" | "character varying" => "varchar",
                "char" | "character" | "bpchar" => "bpchar",
                _ => return None,
            }
        }
        FieldAst::Email(_) | FieldAst::Url(_) | FieldAst::Slug(_) | FieldAst::Enum(_) => "text",
        FieldAst::Uuid(_) => "uuid",
        FieldAst::SmallInt(_) => "smallint",
        FieldAst::Integer(_) | FieldAst::Serial(_) => "integer",
        FieldAst::BigInt(_) | FieldAst::BigSerial(_) => "bigint",
        _ => return None,
    };
    Some(cast.to_string())
}

/// The key columns of `model` in declared order, each with its type, or the first key field that
/// cannot be one. Callers run [`assert_versions_keys_supported`] first, so they see the error.
fn key_columns_of(model: &ModelAst) -> std::result::Result<Vec<KeyColumn>, &str> {
    let mut out = Vec::new();
    for (name, field) in model.fields.iter().filter(|(_, f)| is_primary_key(f)) {
        let Some(cast) = key_cast_type(field) else {
            return Err(name);
        };
        for column in column_names_for(name, field) {
            out.push(KeyColumn {
                column,
                pg_type: crate::differ::column_diff::field_pg_type(field),
                cast: cast.clone(),
            });
        }
    }
    Ok(out)
}

/// The key columns of a composite versioned model, in declared order.
///
/// Empty for a field the model may not be keyed on, which [`assert_versions_keys_supported`] has
/// already refused by the time anything renders.
pub fn composite_key(model: &ModelAst) -> Vec<KeyColumn> {
    key_columns_of(model).unwrap_or_default()
}

/// Refuse a composite versioned model whose key cannot be named in a draft.
///
/// Two refusals, both before anything is applied. A key field that is not text, a uuid or a whole
/// number: a preview claim and Studio compare text renderings, so a `numeric 1.50` against `"1.5"`,
/// a date under another `DateStyle` or a timestamp under another `TimeZone` would silently match
/// nothing. And a key field whose snapshot column name (`record_<field>`) would be cut by the
/// 63-byte limit, where two key columns could then end up with one name.
pub fn assert_versions_keys_supported(ast: &SchemaAst) -> Result<()> {
    for model in composite_models(ast) {
        refuse_unsupported_key_type(model)?;
        refuse_long_key_name(model)?;
    }
    Ok(())
}

fn refuse_unsupported_key_type(model: &ModelAst) -> Result<()> {
    for (name, field) in model.fields.iter().filter(|(_, f)| is_primary_key(f)) {
        if key_cast_type(field).is_some() {
            continue;
        }
        let kind = if is_localized(field) {
            "localized".to_string()
        } else {
            crate::differ::column_diff::field_pg_type(field).to_lowercase()
        };
        bail!(
            "{} keeps versions and its key field `{name}` is `{kind}`. A model keyed on several \
             fields can keep versions only when every key field is text, a uuid or a whole number, \
             because drafts, preview links and the API name a record by those values as text. \
             Nothing was applied.",
            model.name
        );
    }
    Ok(())
}

fn refuse_long_key_name(model: &ModelAst) -> Result<()> {
    for column in composite_key(model) {
        if record_column_name(&column.column).len() > MAX_IDENTIFIER_BYTES {
            bail!(
                "{}'s key field {} is too long to name its snapshot column {} \
                 ({MAX_IDENTIFIER_BYTES} bytes at most). Nothing was applied.",
                model.name,
                column.column,
                record_column_name(&column.column),
            );
        }
    }
    Ok(())
}

/// A key column of a composite key and its type, as a snapshot table repeats it. The snapshot's own
/// column is `record_<name>`. Serialised as the `[name, type]` pair it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "(String, String)", into = "(String, String)")]
pub struct RecordColumn {
    pub name: String,
    pub pg_type: String,
}

impl From<(String, String)> for RecordColumn {
    fn from((name, pg_type): (String, String)) -> Self {
        Self { name, pg_type }
    }
}

impl From<RecordColumn> for (String, String) {
    fn from(column: RecordColumn) -> Self {
        (column.name, column.pg_type)
    }
}

/// The record columns a `CreateVersionsTable` operation carries for `key`.
pub fn record_columns(key: &[KeyColumn]) -> Vec<RecordColumn> {
    key.iter()
        .map(|k| RecordColumn {
            name: k.column.clone(),
            pg_type: k.pg_type.clone(),
        })
        .collect()
}

/// The record columns of a model keyed on several fields, and none for a one-field key, whose
/// snapshot names its record by `record_id` alone.
pub fn composite_record_columns(model: &ModelAst) -> Vec<RecordColumn> {
    if primary_key_columns(model).len() > 1 {
        record_columns(&composite_key(model))
    } else {
        Vec::new()
    }
}

/// The snapshot columns of a composite key, `record_<column>`, in key order.
pub fn record_column_names(columns: &[RecordColumn]) -> Vec<String> {
    columns
        .iter()
        .map(|column| record_column_name(&column.name))
        .collect()
}

// ─── The snapshot table ───────────────────────────────────────────────────────

/// The `record_*` columns of a snapshot table, one per key column, in key order.
fn record_column_defs(columns: &[RecordColumn]) -> String {
    columns
        .iter()
        .map(|column| {
            let record = quote_ident(&record_column_name(&column.name));
            format!("{record} {} NOT NULL,\n    ", column.pg_type)
        })
        .collect()
}

/// `CREATE TABLE` for a composite model's snapshot table: one `record_<column>` per key column and
/// a table-level foreign key over all of them, `ON DELETE CASCADE` as a one-field key's is.
///
/// `columns` are the model's key columns and their types, in key order. Everything after the record
/// columns is the text a one-field key's table has.
pub fn create_composite_versions_table_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    columns: &[RecordColumn],
    names: &ObjectNames,
    foreign_key: ForeignKeyPlacement,
) -> String {
    let records = record_column_names(columns);
    let keys: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
    let fk_name = names.foreign_key_over(versions_table, &records);
    let mut unique_over: Vec<&str> = records.iter().map(String::as_str).collect();
    unique_over.push("version");
    let unique_name = names.unique_over(versions_table, &unique_over);
    let pk_name = crate::managed::primary_key_name(versions_table);
    let (schema_q, versions_q) = (quote_ident(schema), quote_ident(versions_table));
    // Left to the reconcile when the model's key is not in place yet: see the one-field form.
    let foreign_key = if foreign_key.is_inline() {
        format!(
            "CONSTRAINT {}\n      FOREIGN KEY ({}) REFERENCES {schema_q}.{} ({}) ON DELETE CASCADE,\n    ",
            quote_ident(&fk_name),
            quote_ident_list(&records),
            quote_ident(table),
            quote_ident_list(&keys),
        )
    } else {
        String::new()
    };
    format!(
        "CREATE TABLE IF NOT EXISTS {schema_q}.{versions_q} (\n    \
         \"id\" UUID CONSTRAINT {pk_q} PRIMARY KEY DEFAULT gen_random_uuid(),\n    \
         {record_defs}{state}\
         {foreign_key}\
         CONSTRAINT {unique_q}\n      \
         UNIQUE ({records_q}, \"version\")\n\
         );\n\n\
         {index}",
        pk_q = quote_ident(&pk_name),
        record_defs = record_column_defs(columns),
        state = super::versions::snapshot_state_columns_sql(versions_table),
        unique_q = quote_ident(&unique_name),
        records_q = quote_ident_list(&records),
        index = composite_record_index_sql(schema, versions_table, columns),
    )
}

/// The statement [`create_composite_versions_table_sql`] ends with, on its own, for the desired
/// object set: the lookup index, the record columns then `version` newest first.
pub fn composite_record_index_sql(
    schema: &str,
    versions_table: &str,
    columns: &[RecordColumn],
) -> String {
    format!(
        "CREATE INDEX IF NOT EXISTS {} ON {}.{} ({}, \"version\" DESC);",
        quote_ident(&super::versions::versions_record_index_name(versions_table)),
        quote_ident(schema),
        quote_ident(versions_table),
        quote_ident_list(&record_column_names(columns)),
    )
}

// ─── Per-model objects ────────────────────────────────────────────────────────

/// `"p_org" text, "p_seat" integer`: the parameters of a helper that names a record by its key.
fn param_list(key: &[KeyColumn]) -> String {
    key.iter()
        .map(|k| format!("{} {}", param_name(k), k.cast))
        .collect::<Vec<_>>()
        .join(", ")
}

fn param_name(k: &KeyColumn) -> String {
    quote_ident(&format!("p_{}", k.column))
}

/// `text, integer`: the types of [`param_list`], for a `GRANT` naming the function.
fn param_types(key: &[KeyColumn]) -> String {
    key.iter()
        .map(|k| k.cast.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `"org", "seat"`: the model's own key columns.
fn key_columns_q(key: &[KeyColumn]) -> String {
    quote_ident_list(&key.iter().map(|k| k.column.as_str()).collect::<Vec<_>>())
}

/// `"record_org", "record_seat"`: the snapshot's record columns.
fn record_columns_q(key: &[KeyColumn]) -> String {
    quote_ident_list(&record_column_names_of(key))
}

fn record_column_names_of(key: &[KeyColumn]) -> Vec<String> {
    key.iter().map(|k| record_column_name(&k.column)).collect()
}

/// The key as an object, as it is spelled in a claim and in the created-record note: for the
/// snapshot's columns, `jsonb_build_object('org', "record_org", 'seat', "record_seat")`, and for
/// parameters, `jsonb_build_object('org', "p_org", 'seat', "p_seat")`.
fn key_object_sql(key: &[KeyColumn], value: impl Fn(&KeyColumn) -> String) -> String {
    let pairs: Vec<String> = key
        .iter()
        .map(|k| format!("{}, {}", quote_literal(&k.column), value(k)))
        .collect();
    format!("jsonb_build_object({})", pairs.join(", "))
}

/// `a."record_org" = "p_org" AND a."record_seat" = "p_seat"`, with `alias.` before the record
/// columns when one is given.
fn record_equals_params(key: &[KeyColumn], alias: &str) -> String {
    key.iter()
        .map(|k| {
            let record = quote_ident(&record_column_name(&k.column));
            format!("{alias}{record} = {}", param_name(k))
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// As [`record_equals_params`], matched against the columns of a row (`NEW."org"`).
fn record_equals_row(key: &[KeyColumn], alias: &str, row: &str) -> String {
    key.iter()
        .map(|k| {
            let record = quote_ident(&record_column_name(&k.column));
            format!("{alias}{record} = {row}.{}", quote_ident(&k.column))
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// As [`record_equals_row`], for a row of the snapshot table, whose key sits in `record_<column>`.
fn record_equals_snapshot(key: &[KeyColumn], alias: &str, row: &str) -> String {
    key.iter()
        .map(|k| {
            let record = quote_ident(&record_column_name(&k.column));
            format!("{alias}{record} = {row}.{record}")
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// `_supatype.can_edit_<table>(p_org text, p_seat integer)`: [`super::versions`]'s function for a
/// record named by several columns, with the key as typed parameters.
pub fn can_edit_function_sql(
    schema: &str,
    table: &str,
    key: &[KeyColumn],
    update_rule: &str,
    name: &str,
) -> String {
    let matched = key
        .iter()
        .map(|k| format!("{} = {}", quote_ident(&k.column), param_name(k)))
        .collect::<Vec<_>>()
        .join(" AND ");
    let (schema_q, table_q) = (quote_ident(schema), quote_ident(table));
    let tag = dollar_tag_among(&[&schema_q, &table_q, update_rule, &matched], "fn");
    format!(
        "CREATE OR REPLACE FUNCTION {helper}.{fn_q}({params})\n  \
         RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS ${tag}$\n    \
         SELECT EXISTS (\n      \
         SELECT 1 FROM {schema_q}.{table_q}\n       \
         WHERE {matched} AND ({update_rule})\n    \
         );\n  \
         ${tag}$;\n\
         GRANT EXECUTE ON FUNCTION {helper}.{fn_q}({types}) TO authenticated, service_role;\n\n",
        helper = HELPER_SCHEMA,
        fn_q = quote_ident(name),
        params = param_list(key),
        types = param_types(key),
    )
}

/// `OR preview_allows_key(...)`'s argument for a snapshot row: the model's table and the key object
/// built from the row's record columns.
pub fn preview_allows_row(table: &str, key: &[KeyColumn], alias: &str) -> String {
    format!(
        "{HELPER_SCHEMA}.preview_allows_key({}, {})",
        quote_literal(table),
        key_object_sql(key, |k| format!(
            "{alias}{}",
            quote_ident(&record_column_name(&k.column))
        )),
    )
}

/// `preview_reads_version_key`'s call for a snapshot row, as [`preview_allows_row`]'s.
pub fn preview_reads_version_row(table: &str, key: &[KeyColumn]) -> String {
    format!(
        "{HELPER_SCHEMA}.preview_reads_version_key({}, {}, \"version\")",
        quote_literal(table),
        key_object_sql(key, |k| quote_ident(&record_column_name(&k.column))),
    )
}

/// The policy on the model's own table that lets the right people read an unpublished row, and the
/// `sees_draft_<table>` helper it asks, for a record named by several columns.
pub fn draft_aware_select_policy_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    key: &[KeyColumn],
    names: &crate::managed::ObjectNames,
) -> String {
    let policy = crate::managed::policy_name(table, "draft_select");
    let helper_fn = names.sees_draft_function(table);
    let (schema_q, table_q) = (quote_ident(schema), quote_ident(table));
    format!(
        "{helper_sql}\
         DROP POLICY IF EXISTS {policy_q} ON {schema_q}.{table_q};\n\
         CREATE POLICY {policy_q} ON {schema_q}.{table_q}\n  \
         FOR SELECT USING ({helper}.{fn_q}({keys}));\n\n",
        helper_sql = sees_draft_helper_sql(schema, table, versions_table, key, names),
        helper = HELPER_SCHEMA,
        fn_q = quote_ident(&helper_fn),
        policy_q = quote_ident(&policy),
        keys = key_columns_q(key),
    )
}

/// The `sees_draft_<table>` helper alone, for a record named by several columns, with its grants.
///
/// Its own function because a policy that asks it can be made again before the versions layer
/// runs (a key column changing type drops the policy around the column's `ALTER` and restores it
/// straight after), and the helper for the new types has to exist by then.
pub fn sees_draft_helper_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    key: &[KeyColumn],
    names: &crate::managed::ObjectNames,
) -> String {
    let helper_fn = names.sees_draft_function(table);
    let (schema_q, versions_q, table_lit) = (
        quote_ident(schema),
        quote_ident(versions_table),
        quote_literal(table),
    );
    let params_object = key_object_sql(key, param_name);
    let matched = record_equals_params(key, "v.");
    let preview = preview_allows_row(table, key, "v.");
    let tag = dollar_tag_among(
        &[
            &schema_q,
            &versions_q,
            &table_lit,
            &params_object,
            &matched,
            &preview,
        ],
        "fn",
    );
    format!(
        "CREATE OR REPLACE FUNCTION {helper}.{fn_q}({params})\n  \
         RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS ${tag}$\n    \
         SELECT EXISTS (\n      \
         SELECT 1 FROM {schema_q}.{versions_q} v\n       \
         WHERE {matched}\n         \
         AND (\n           \
         (v.\"created_by\" IS NOT NULL AND v.\"created_by\" = {helper}.caller_id())\n           \
         OR (SELECT {helper}.sees_all_drafts())\n           \
         OR {preview}\n         \
         )\n    \
         ) OR {helper}.created_in_this_transaction({table_lit}, ({params_object})::text);\n  \
         ${tag}$;\n\
         REVOKE ALL ON FUNCTION {helper}.{fn_q}({types}) FROM PUBLIC;\n\
         GRANT EXECUTE ON FUNCTION {helper}.{fn_q}({types}) TO anon, authenticated, service_role;\n\n",
        helper = HELPER_SCHEMA,
        fn_q = quote_ident(&helper_fn),
        params = param_list(key),
        types = param_types(key),
    )
}

/// The trigger that notes each row a drafts model's table gains, for the transaction that inserted
/// it: [`super::versions`]'s, naming every key column.
pub fn created_note_trigger_sql(
    schema: &str,
    table: &str,
    key: &[KeyColumn],
    trigger: &str,
) -> String {
    let columns: Vec<String> = key.iter().map(|k| quote_literal(&k.column)).collect();
    format!(
        "DROP TRIGGER IF EXISTS {trigger_q} ON {schema_q}.{table_q};\n\
         CREATE TRIGGER {trigger_q} AFTER INSERT ON {schema_q}.{table_q}\n  \
         FOR EACH ROW EXECUTE FUNCTION {helper}.note_created_record_key({columns});\n\n",
        helper = HELPER_SCHEMA,
        trigger_q = quote_ident(trigger),
        schema_q = quote_ident(schema),
        table_q = quote_ident(table),
        columns = columns.join(", "),
    )
}

/// The INSERT and UPDATE policies on a snapshot table, gated on `can_edit_<table>` over the key.
pub fn versions_write_policies_sql(
    schema: &str,
    versions_table: &str,
    key: &[KeyColumn],
    can_edit: &str,
) -> String {
    let insert_policy = crate::managed::policy_name(versions_table, "insert");
    let update_policy = crate::managed::policy_name(versions_table, "update");
    let call = format!("{can_edit}({})", record_columns_q(key));
    format!(
        "DROP POLICY IF EXISTS {insert_q} ON {schema_q}.{versions_q};\n\
         CREATE POLICY {insert_q} ON {schema_q}.{versions_q}\n  \
         FOR INSERT WITH CHECK ({call});\n\n\
         DROP POLICY IF EXISTS {update_q} ON {schema_q}.{versions_q};\n\
         CREATE POLICY {update_q} ON {schema_q}.{versions_q}\n  \
         FOR UPDATE USING ({call}) WITH CHECK ({call});\n\n\
         GRANT INSERT, UPDATE ON {schema_q}.{versions_q} TO authenticated;\n\n",
        insert_q = quote_ident(&insert_policy),
        update_q = quote_ident(&update_policy),
        schema_q = quote_ident(schema),
        versions_q = quote_ident(versions_table),
    )
}

/// The guard trigger on a snapshot table, as [`super::versions`]'s for a record named by several
/// columns: it numbers a version within the record and, on update, puts every record column back.
pub fn versions_guard_trigger_sql(
    schema: &str,
    versions_table: &str,
    key: &[KeyColumn],
    guard: &str,
) -> String {
    let (schema_q, versions_q) = (quote_ident(schema), quote_ident(versions_table));
    let restore: String = key
        .iter()
        .map(|k| {
            let record = quote_ident(&record_column_name(&k.column));
            format!("    NEW.{record} := OLD.{record};\n")
        })
        .collect();
    let numbering = record_equals_snapshot(key, "v.", "NEW");
    let tag = dollar_tag_among(&[&schema_q, &versions_q, &restore, &numbering], "fn");
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.{guard_q}() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS ${tag}$
  BEGIN
    IF TG_OP = 'INSERT' THEN
      -- Assigned here, not accepted from the caller: see the guard of a one-field key.
      SELECT COALESCE(MAX(v."version"), 0) + 1 INTO NEW."version"
        FROM {schema_q}.{versions_q} v WHERE {numbering};
      NEW."created_by" := {helper}.caller_id();
      NEW."status" := 'draft';
      RETURN NEW;
    END IF;

    -- Only the publishing state may move; history is not rewritten.
    NEW."id" := OLD."id";
    NEW."data" := OLD."data";
    NEW."created_by" := OLD."created_by";
    NEW."created_at" := OLD."created_at";
    NEW."version" := OLD."version";
{restore}    RETURN NEW;
  END;
  ${tag}$;

-- Firing a trigger checks nothing of the role that wrote the row, so no role needs `EXECUTE` here.
REVOKE ALL ON FUNCTION {helper}.{guard_q}() FROM PUBLIC;

DROP TRIGGER IF EXISTS {guard_q} ON {schema_q}.{versions_q};
CREATE TRIGGER {guard_q} BEFORE INSERT OR UPDATE ON {schema_q}.{versions_q}
  FOR EACH ROW EXECUTE FUNCTION {helper}.{guard_q}();

"#,
        helper = HELPER_SCHEMA,
        guard_q = quote_ident(guard),
    )
}

/// The trigger that records every write as a version, for a composite model that keeps history
/// without withholding writes: [`super::versions`]'s, writing every record column.
pub fn audit_trigger_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    key: &[KeyColumn],
    audit: &str,
) -> String {
    let (schema_q, versions_q, table_q) = (
        quote_ident(schema),
        quote_ident(versions_table),
        quote_ident(table),
    );
    let new_keys: Vec<String> = key
        .iter()
        .map(|k| format!("NEW.{}", quote_ident(&k.column)))
        .collect();
    let new_keys = new_keys.join(", ");
    let numbering = record_equals_row(key, "v.", "NEW");
    let records = record_columns_q(key);
    let tag = dollar_tag_among(
        &[&schema_q, &versions_q, &new_keys, &numbering, &records],
        "fn",
    );
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.{audit_q}() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS ${tag}$
  DECLARE
    next_version integer;
  BEGIN
    SELECT COALESCE(MAX(v."version"), 0) + 1 INTO next_version
      FROM {schema_q}.{versions_q} v WHERE {numbering};
    INSERT INTO {schema_q}.{versions_q}
      ({records}, "version", "status", "data", "created_by")
    VALUES ({new_keys}, next_version, 'published', to_jsonb(NEW), {helper}.jwt_uid());
    RETURN NULL;
  END;
  ${tag}$;

-- Firing a trigger checks nothing of the role that wrote the row, so no role needs `EXECUTE` here.
REVOKE ALL ON FUNCTION {helper}.{audit_q}() FROM PUBLIC;

DROP TRIGGER IF EXISTS {audit_q} ON {schema_q}.{table_q};
CREATE TRIGGER {audit_q} AFTER INSERT OR UPDATE ON {schema_q}.{table_q}
  FOR EACH ROW EXECUTE FUNCTION {helper}.{audit_q}();

"#,
        helper = HELPER_SCHEMA,
        audit_q = quote_ident(audit),
    )
}

/// One model's draft view over a composite snapshot table: the newest version of each record.
pub fn draft_view_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    key: &[KeyColumn],
) -> String {
    let records: Vec<String> = key
        .iter()
        .map(|k| format!("pv.{}", quote_ident(&record_column_name(&k.column))))
        .collect();
    let records = records.join(", ");
    format!(
        "DROP VIEW IF EXISTS {draft}.{table_q};\n\
         CREATE VIEW {draft}.{table_q} WITH (security_invoker = true) AS\n\
         SELECT (jsonb_populate_record(NULL::{schema_q}.{table_q}, v.\"data\")).*\n  \
         FROM (\n    \
         SELECT DISTINCT ON ({records}) {records}, pv.\"data\"\n      \
         FROM {schema_q}.{versions_q} pv\n     \
         ORDER BY {records}, pv.\"version\" DESC\n  \
         ) v;\n\
         REVOKE ALL ON {draft}.{table_q} FROM anon;\n\
         GRANT SELECT ON {draft}.{table_q} TO authenticated, service_role;\n\n",
        draft = quote_ident(super::versions::DRAFT_SCHEMA),
        schema_q = quote_ident(schema),
        table_q = quote_ident(table),
        versions_q = quote_ident(versions_table),
    )
}
