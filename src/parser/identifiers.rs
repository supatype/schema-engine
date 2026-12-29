//! Identifiers and raw type names the schema states, checked before anything renders them.
//!
//! Names reach SQL (quoted identifiers, comments, check expressions and generated TypeScript and
//! SDK code). The generators quote every name they write, but a name holding a line break can
//! still end a `--` comment, a quote can escape a `"{name}"` check template or a generated string
//! literal, and a raw `pgType` is pasted straight into DDL. Refusing those at the parser is the
//! first line of defence; the generators also quote and sanitise for ASTs that skipped the parser.

use anyhow::{bail, Result};

use super::accessors::{column_names_for, field_annotations};
use super::ast::{
    AccessAst, AccessRule, BlockDefinitionAst, FieldAst, MembershipSource, ModelAst, Operand,
    SchemaAst,
};
use super::pg_types;

/// Characters that can end an identifier, literal or comment when a name is pasted into SQL,
/// check templates or generated code without escaping.
const DANGEROUS_CHARS: &[char] = &['"', '\'', '`', ';', '\\'];

/// Refuses every table, column, field and block name and every raw type string the schema states
/// that cannot safely reach the generated output.
pub fn validate(ast: &SchemaAst) -> Result<()> {
    for model in &ast.models {
        validate_model(model)?;
    }
    for junction in &ast.junction_tables {
        let context = format!("Junction table '{}'", junction.name);
        check_identifier(&format!("{context}: name"), &junction.name)?;
        check_identifier(&format!("{context}: fk_a"), &junction.fk_a)?;
        check_identifier(&format!("{context}: fk_b"), &junction.fk_b)?;
        for key in junction.keys_a.iter().chain(junction.keys_b.iter()) {
            check_identifier(&format!("{context}: key column"), key)?;
        }
    }
    for bucket in &ast.storage_buckets {
        check_identifier(&format!("Storage bucket '{}': id", bucket.id), &bucket.id)?;
        if let Some(access) = &bucket.access {
            validate_access(access, &format!("Storage bucket '{}'", bucket.id))?;
        }
    }
    Ok(())
}

fn validate_model(model: &ModelAst) -> Result<()> {
    let context = format!("Model '{}'", model.name);
    check_identifier(&format!("{context}: name"), &model.name)?;
    check_identifier(&format!("{context}: tableName"), model.table_name())?;
    for old in model.annotations.db.renamed_from.names() {
        check_identifier(&format!("{context}: renamedFrom"), old)?;
    }
    for index in &model.annotations.db.indexes {
        if let Some(name) = &index.name {
            check_identifier(&format!("{context}: index name"), name)?;
        }
        for field in &index.fields {
            check_identifier(&format!("{context}: index field"), field)?;
        }
    }
    for rule in &model.annotations.db.constraints {
        validate_rule(rule, &context)?;
    }
    validate_access(&model.annotations.platform.access, &context)?;
    for field in &model.annotations.platform.search_fields {
        check_identifier(&format!("{context}: searchFields"), field)?;
    }
    for (field_name, field) in &model.fields {
        validate_field(field_name, field, &context)?;
    }
    if let Some(membership) = &model.options.membership {
        check_identifier(&format!("{context}: membership user"), &membership.user)?;
        check_identifier(&format!("{context}: membership group"), &membership.group)?;
        if let Some(role) = &membership.role {
            check_identifier(&format!("{context}: membership role"), role)?;
        }
    }
    if let Some(versions) = &model.options.versions {
        for include in &versions.include {
            check_identifier(&format!("{context}: versions.include"), include)?;
        }
    }
    if let Some(tenancy) = &model.options.tenanted {
        check_identifier(&format!("{context}: tenanted column"), &tenancy.column)?;
    }
    Ok(())
}

fn validate_field(field_name: &str, field: &FieldAst, model_context: &str) -> Result<()> {
    let context = format!("{model_context}: field '{field_name}'");
    check_identifier(&format!("{context}: field name"), field_name)?;
    for column in column_names_for(field_name, field) {
        check_identifier(&format!("{context}: column name"), &column)?;
    }
    let annotations = &field_annotations(field).db;
    if let Some(foreign_key) = &annotations.foreign_key {
        check_identifier(&format!("{context}: foreignKey"), foreign_key)?;
    }
    for foreign_key in &annotations.foreign_keys {
        check_identifier(&format!("{context}: foreignKeys"), foreign_key)?;
    }
    for old in annotations.renamed_from.names() {
        check_identifier(&format!("{context}: renamedFrom"), old)?;
    }
    if let Some(scalar) = super::ast::scalar_of(field) {
        for source in &scalar.sources {
            check_identifier(&format!("{context}: sources"), source)?;
        }
    }
    if let FieldAst::Slug(slug) = field {
        check_identifier(&format!("{context}: from"), &slug.from)?;
    }
    if let FieldAst::Relation(relation) = field {
        for (label, value) in [
            ("foreignKey", relation.foreign_key.as_deref()),
            ("references", relation.references.as_deref()),
            ("through", relation.through.as_deref()),
            (
                "inheritFrom",
                relation.annotations.db.inherit_from.as_deref(),
            ),
        ] {
            if let Some(value) = value {
                check_identifier(&format!("{context}: {label}"), value)?;
            }
        }
        for (label, values) in [
            ("foreignKeys", &relation.foreign_keys),
            ("referencedColumns", &relation.referenced_columns),
            ("sharedColumns", &relation.shared_columns),
        ] {
            for value in values {
                check_identifier(&format!("{context}: {label}"), value)?;
            }
        }
    }
    pg_types::validate_field(field, &context)?;
    validate_blocks(field, &context)?;
    Ok(())
}

fn validate_blocks(field: &FieldAst, context: &str) -> Result<()> {
    let blocks: &[BlockDefinitionAst] = match field {
        FieldAst::Blocks(f) => &f.blocks,
        other => super::ast::scalar_of(other)
            .map(|s| s.blocks.as_slice())
            .unwrap_or(&[]),
    };
    for block in blocks {
        validate_block(block, context)?;
    }
    Ok(())
}

fn validate_block(block: &BlockDefinitionAst, parent_context: &str) -> Result<()> {
    let context = format!("{parent_context}: block '{}'", block.name);
    for (name, field) in &block.fields {
        validate_field(name, field, &context)?;
    }
    Ok(())
}

fn validate_access(access: &AccessAst, parent_context: &str) -> Result<()> {
    let context = format!("{parent_context}: access");
    for rule in [
        access.read.as_ref(),
        access.create.as_ref(),
        access.update.as_ref(),
        access.update_check.as_ref(),
        access.delete.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        validate_rule(rule, &context)?;
    }
    for (column, field_access) in &access.fields {
        check_identifier(&format!("{context}: field column"), column)?;
        for rule in field_access.read.iter().chain(field_access.write.iter()) {
            validate_rule(rule, &context)?;
        }
    }
    Ok(())
}

fn validate_rule(rule: &AccessRule, context: &str) -> Result<()> {
    match rule {
        AccessRule::Matches { column, .. } => check_column(context, column),
        AccessRule::Owner { field } => check_column(context, field),
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            for rule in rules {
                validate_rule(rule, context)?;
            }
            Ok(())
        }
        AccessRule::Not { rule } => validate_rule(rule, context),
        AccessRule::Compare { left, right, .. } => {
            validate_operand(left, context)?;
            validate_operand(right, context)
        }
        AccessRule::In { column, source } => {
            check_column(context, column)?;
            validate_source(source, context)
        }
        AccessRule::Exists { source } => validate_source(source, context),
        AccessRule::MemberOf { column, table, .. } => {
            check_column(context, column)?;
            if let Some(table) = table {
                check_identifier(&format!("{context}: memberOf table"), table)?;
            }
            Ok(())
        }
        AccessRule::NullCheck { operand, .. } => validate_operand(operand, context),
        AccessRule::Public
        | AccessRule::Private
        | AccessRule::Authenticated
        | AccessRule::Role { .. }
        | AccessRule::Event { .. }
        | AccessRule::Payload { .. } => Ok(()),
    }
}

fn validate_operand(operand: &Operand, context: &str) -> Result<()> {
    match operand {
        Operand::Column { name } | Operand::Param { name } => check_column(context, name),
        Operand::Length { column, .. } | Operand::ItemCount { column, .. } => {
            check_column(context, column)
        }
        Operand::After { base, .. } | Operand::Before { base, .. } => {
            validate_operand(base, context)
        }
        _ => Ok(()),
    }
}

fn validate_source(source: &MembershipSource, context: &str) -> Result<()> {
    if let MembershipSource::Rows {
        table,
        column,
        filter,
    } = source
    {
        check_identifier(&format!("{context}: rows table"), table)?;
        check_column(context, column)?;
        if let Some(filter) = filter {
            validate_rule(filter, context)?;
        }
    }
    Ok(())
}

fn check_column(context: &str, column: &str) -> Result<()> {
    check_identifier(&format!("{context}: column"), column)
}

/// Refuses a name that can break out of a quoted identifier, a string literal, a `--` comment or a
/// generated code identifier. Ordinary punctuation such as `-` in a table name is left alone.
pub fn check_identifier(context: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("{context} cannot be empty");
    }
    if name.chars().any(char::is_control) {
        bail!(
            "{context} {name:?} contains a control character (newline, carriage return, NUL or \
             similar), which is not allowed in an identifier"
        );
    }
    if name.contains("--") || name.contains("/*") || name.contains("*/") {
        bail!("{context} {name:?} contains a SQL comment marker, which is not allowed in an identifier");
    }
    if let Some(c) = name.chars().find(|c| DANGEROUS_CHARS.contains(c)) {
        bail!(
            "{context} {name:?} contains a dangerous character {c:?}; identifiers may not hold \
             quotes, semicolons or backslashes"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_and_hyphenated_names_are_accepted() {
        for name in ["posts", "order-items", "UserProfile", "a.b", "role_id"] {
            assert!(check_identifier("field", name).is_ok(), "{name}");
        }
    }

    #[test]
    fn control_characters_and_sql_punctuation_are_refused() {
        for name in [
            "gadget\nDROP TABLE x",
            "gadget\rDROP TABLE x",
            "gadget\0DROP TABLE x",
            "gadget\tDROP TABLE x",
            "bad\"name",
            "bad'name",
            "bad`name",
            "bad;name",
            "bad\\name",
            "bad--comment",
            "bad/*comment*/",
        ] {
            assert!(check_identifier("field", name).is_err(), "{name:?}");
        }
    }
}
