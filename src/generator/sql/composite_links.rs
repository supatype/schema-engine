//! The DDL of a relation whose target is keyed by more than one field.
//!
//! Such a relation holds one column per key field and one foreign key over all of them. The parser
//! has already named the columns and found which the model declares itself (`shared_columns`), so
//! this only writes them: the columns the relation owns, the key over every column, and the unique
//! constraint a one-to-one adds. A relation to a one-field key never comes here.

use super::migration::{normalize_fk_action, quote_ident_list, DEFAULT_ON_UPDATE};
use crate::managed::{set_null_columns_spelling, ObjectNames};
use crate::parser::accessors::{key_columns_with_types, owned_link_columns};
use crate::parser::ast::{RelationFieldAst, SchemaAst};
use crate::parser::relation_columns::sets_null;
use crate::sql_quote::{quote_ident, quote_qualified};

/// The type of each link column of `rel`, in the order of `rel.foreign_keys`: that of the key
/// field it holds. Resolved once for the relation.
fn link_types(ast: &SchemaAst, rel: &RelationFieldAst) -> Vec<String> {
    let key = ast
        .models
        .iter()
        .find(|m| m.name == rel.target)
        .map(key_columns_with_types)
        .unwrap_or_default();
    (0..rel.foreign_keys.len())
        .map(|index| {
            key.get(index)
                .map_or_else(|| "UUID".to_string(), |(_, pg_type)| pg_type.clone())
        })
        .collect()
}

/// The type of one link column of `rel`: that of the key field it holds.
pub(super) fn link_column_type(ast: &SchemaAst, rel: &RelationFieldAst, column: &str) -> String {
    rel.foreign_keys
        .iter()
        .position(|c| c == column)
        .and_then(|index| link_types(ast, rel).into_iter().nth(index))
        .unwrap_or_else(|| "UUID".to_string())
}

/// A `CREATE TABLE` column definition for each link column `rel` owns.
pub(super) fn column_definitions(ast: &SchemaAst, rel: &RelationFieldAst) -> Vec<String> {
    let req = if rel.required { " NOT NULL" } else { "" };
    rel.foreign_keys
        .iter()
        .zip(link_types(ast, rel))
        .filter(|(column, _)| !rel.shared_columns.contains(column))
        .map(|(column, pg_type)| format!("    {} {pg_type}{req}", quote_ident(column)))
        .collect()
}

/// The quoted name and quoted column list of the unique constraint over `rel`'s link columns.
fn unique_parts(names: &ObjectNames, table: &str, rel: &RelationFieldAst) -> (String, String) {
    (
        quote_ident(&names.unique_over(table, &rel.foreign_keys)),
        quote_ident_list(&rel.foreign_keys),
    )
}

/// The table constraint that makes a one-to-one over several columns unique, when `rel` is one.
pub(super) fn unique_constraint(
    names: &ObjectNames,
    table: &str,
    rel: &RelationFieldAst,
) -> Option<String> {
    rel.unique_fk.then(|| {
        let (name, columns) = unique_parts(names, table, rel);
        format!("    CONSTRAINT {name} UNIQUE ({columns})")
    })
}

/// The `ADD CONSTRAINT ... UNIQUE` statement for the same constraint, for a table that exists.
pub(crate) fn add_unique_sql(
    names: &ObjectNames,
    schema: &str,
    table: &str,
    rel: &RelationFieldAst,
) -> String {
    let (name, columns) = unique_parts(names, table, rel);
    format!(
        "ALTER TABLE {} ADD CONSTRAINT {name} UNIQUE ({columns});",
        quote_qualified(schema, table)
    )
}

/// The columns a `SET NULL` must be limited to, when some link columns belong to other fields and
/// so must be left alone. `None` when the action applies to the whole key.
fn partial_set_null(rel: &RelationFieldAst) -> Option<Vec<String>> {
    let owned = owned_link_columns(rel);
    (sets_null(rel) && owned.len() < rel.foreign_keys.len()).then_some(owned)
}

/// What deleting the target does, as the catalog spells it: `CASCADE`, or `SET NULL (cols)` when
/// some link columns belong to other fields and so must be left alone.
pub(crate) fn on_delete_spelling(rel: &RelationFieldAst) -> String {
    match partial_set_null(rel) {
        Some(owned) => set_null_columns_spelling(&owned),
        None => normalize_fk_action(rel.on_delete.as_deref().unwrap_or("restrict")).to_string(),
    }
}

/// [`on_delete_spelling`] as the statement writes it, with the columns quoted.
fn on_delete_clause(rel: &RelationFieldAst) -> String {
    match partial_set_null(rel) {
        Some(owned) => format!("SET NULL ({})", quote_ident_list(&owned)),
        None => on_delete_spelling(rel),
    }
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
