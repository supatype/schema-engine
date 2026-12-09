//! The DDL of a relation whose target is keyed by more than one field.
//!
//! Such a relation holds one column per key field and one foreign key over all of them. The parser
//! has already named the columns and found which the model declares itself (`shared_columns`), so
//! this only writes them: the columns the relation owns, the key over every column, and the unique
//! constraint a one-to-one adds. A relation to a one-field key never comes here.

use super::migration::{normalize_fk_action, quote_ident_list, DEFAULT_ON_UPDATE};
use crate::managed::{set_null_columns_spelling, ObjectNames};
use crate::parser::accessors::{field_pg_type, primary_key_fields};
use crate::parser::ast::{RelationFieldAst, SchemaAst};
use crate::parser::relation_columns::sets_null;
use crate::sql_quote::{quote_ident, quote_qualified};

/// The type of each key field of `model_name`, in key order.
pub(super) fn key_field_types(ast: &SchemaAst, model_name: &str) -> Vec<String> {
    ast.models
        .iter()
        .find(|m| m.name == model_name)
        .map(|model| {
            primary_key_fields(model)
                .iter()
                .map(|(_, field)| field_pg_type(field))
                .collect()
        })
        .unwrap_or_default()
}

/// The type of one link column of `rel`: that of the key field it holds.
pub(super) fn link_column_type(ast: &SchemaAst, rel: &RelationFieldAst, column: &str) -> String {
    let types = key_field_types(ast, &rel.target);
    rel.foreign_keys
        .iter()
        .position(|c| c == column)
        .and_then(|index| types.get(index).cloned())
        .unwrap_or_else(|| "UUID".to_string())
}

/// The link columns `rel` owns: all of them but those another field of the model declares.
pub(crate) fn owned_columns(rel: &RelationFieldAst) -> Vec<String> {
    rel.foreign_keys
        .iter()
        .filter(|column| !rel.shared_columns.contains(column))
        .cloned()
        .collect()
}

/// A `CREATE TABLE` column definition for each link column `rel` owns.
pub(super) fn column_definitions(ast: &SchemaAst, rel: &RelationFieldAst) -> Vec<String> {
    let req = if rel.required { " NOT NULL" } else { "" };
    owned_columns(rel)
        .iter()
        .map(|column| {
            let pg_type = link_column_type(ast, rel, column);
            format!("    {} {pg_type}{req}", quote_ident(column))
        })
        .collect()
}

/// The table constraint that makes a one-to-one over several columns unique, when `rel` is one.
pub(super) fn unique_constraint(
    names: &ObjectNames,
    table: &str,
    rel: &RelationFieldAst,
) -> Option<String> {
    rel.unique_fk.then(|| {
        format!(
            "    CONSTRAINT {} UNIQUE ({})",
            quote_ident(&names.unique_over(table, &rel.foreign_keys)),
            quote_ident_list(&rel.foreign_keys)
        )
    })
}

/// The `ADD CONSTRAINT ... UNIQUE` statement for the same constraint, for a table that exists.
pub(crate) fn add_unique_sql(
    names: &ObjectNames,
    schema: &str,
    table: &str,
    rel: &RelationFieldAst,
) -> String {
    format!(
        "ALTER TABLE {} ADD CONSTRAINT {} UNIQUE ({});",
        quote_qualified(schema, table),
        quote_ident(&names.unique_over(table, &rel.foreign_keys)),
        quote_ident_list(&rel.foreign_keys)
    )
}

/// What deleting the target does, as the catalog spells it: `CASCADE`, or `SET NULL (cols)` when
/// some link columns belong to other fields and so must be left alone.
pub(crate) fn on_delete_spelling(rel: &RelationFieldAst) -> String {
    let owned = owned_columns(rel);
    if sets_null(rel) && owned.len() < rel.foreign_keys.len() {
        return set_null_columns_spelling(&owned);
    }
    normalize_fk_action(rel.on_delete.as_deref().unwrap_or("restrict")).to_string()
}

/// [`on_delete_spelling`] as the statement writes it, with the columns quoted.
fn on_delete_clause(rel: &RelationFieldAst) -> String {
    let owned = owned_columns(rel);
    if sets_null(rel) && owned.len() < rel.foreign_keys.len() {
        return format!("SET NULL ({})", quote_ident_list(&owned));
    }
    on_delete_spelling(rel)
}

/// The one foreign key over every link column of `rel`, in the target's key order.
pub(super) fn add_foreign_key_sql(
    names: &ObjectNames,
    table: &str,
    rel: &RelationFieldAst,
    ref_table: &str,
    (schema, ref_schema): (&str, &str),
) -> String {
    let on_update = normalize_fk_action(rel.on_update.as_deref().unwrap_or(DEFAULT_ON_UPDATE));
    format!(
        "ALTER TABLE {} ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {} ({}) \
         ON DELETE {} ON UPDATE {on_update};",
        quote_qualified(schema, table),
        quote_ident(&names.foreign_key_over(table, &rel.foreign_keys)),
        quote_ident_list(&rel.foreign_keys),
        quote_qualified(ref_schema, ref_table),
        quote_ident_list(&rel.referenced_columns),
        on_delete_clause(rel)
    )
}
