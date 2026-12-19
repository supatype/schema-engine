//! `tenanted`: the model changes a tenanted model implies, made once on the parsed AST so every
//! generator after it (tables, types, Studio, seeds, the differ) sees an ordinary field and
//! ordinary indexes rather than learning about tenancy one by one.
//!
//! For each tenanted model this pass:
//! - adds the tenant field as required `text` when the model does not declare it, or takes the
//!   declared one, and gives it the caller's claim as its default and an index;
//! - makes every unique field and unique index unique within a tenant, so a shop's `hat` never
//!   collides with another's, and a duplicate error cannot tell one tenant another holds a value;
//! - opens a model that declares no access rules at all to any signed-in caller, which the
//!   tenant policies then narrow to the caller's own tenant.
//!
//! The isolation itself is the restrictive policies `generator::sql::tenancy` renders.

use anyhow::{bail, Result};

use super::annotations::FieldAnnotations;
use super::ast::{
    scalar_of_mut, AccessRule, DefaultValueAst, FieldAst, IndexAst, IndexMethod, ModelAst,
    ScalarFieldAst, SchemaAst, TenancyAst,
};
use crate::managed::MAX_IDENTIFIER_BYTES;
use crate::sql_quote::quote_literal;

/// The schema holding the claim readers (`generator::sql::auth_functions::CLAIMS_SCHEMA`), named
/// here because the parser is built for WASM without the generators.
const CLAIMS_SCHEMA: &str = "_supatype";

/// Applies every tenanted model's implied changes, refusing a declaration that cannot work.
pub fn apply(mut ast: SchemaAst) -> Result<SchemaAst> {
    for model in &mut ast.models {
        let Some(tenancy) = model.options.tenanted.clone() else {
            continue;
        };
        check_declaration(model, &tenancy)?;
        tenant_field(model, &tenancy)?;
        scope_uniques(model, &tenancy.column);
        open_to_signed_in(model);
    }
    Ok(ast)
}

/// The tenancy declaration of `model`, when it is tenanted.
pub fn of(model: &ModelAst) -> Option<&TenancyAst> {
    model.options.tenanted.as_ref()
}

/// The rule a tenanted row passes for a caller of its own tenant: the claim equals the column.
/// Rendered by the rule renderer, which reads the claim as the column's type.
pub fn same_tenant_rule(tenancy: &TenancyAst) -> AccessRule {
    use super::ast::{CompareOp, Operand};
    AccessRule::Compare {
        left: Operand::Column {
            name: tenancy.column.clone(),
        },
        op: CompareOp::Eq,
        right: Operand::Claim {
            path: tenancy.claim.clone(),
        },
    }
}

/// Whether `column` is the tenant column of a tenanted `model`.
pub fn is_tenant_column(model: &ModelAst, column: &str) -> bool {
    of(model).is_some_and(|t| t.column == column)
}

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    first_ok
        && name.len() <= MAX_IDENTIFIER_BYTES
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_claim_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('.').all(|segment| {
            let mut chars = segment.chars();
            chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

fn check_declaration(model: &ModelAst, tenancy: &TenancyAst) -> Result<()> {
    let name = &model.name;
    if !is_identifier(&tenancy.column) {
        bail!(
            "Model '{name}' is tenanted with column \"{}\", which is not a lower-case column name \
             (letters, digits and underscores, at most {MAX_IDENTIFIER_BYTES} characters).",
            tenancy.column
        );
    }
    if !is_claim_path(&tenancy.claim) {
        bail!(
            "Model '{name}' is tenanted with claim \"{}\", which is not a dotted claim path such \
             as \"app_metadata.tenant\".",
            tenancy.claim
        );
    }
    if model.options.singleton {
        bail!(
            "Model '{name}' is both `singleton` and `tenanted`: a singleton has one row in all, so \
             it cannot have one per tenant."
        );
    }
    Ok(())
}

/// The tenant column's default: the caller's claim, read as the column's type.
fn claim_default(claim: &str, pg_type: &str) -> DefaultValueAst {
    let read = format!("{CLAIMS_SCHEMA}.jwt_claim_text({})", quote_literal(claim));
    let expr = if pg_type.eq_ignore_ascii_case("text") {
        read
    } else {
        format!("({read})::{}", pg_type.to_ascii_lowercase())
    };
    DefaultValueAst::Expression { expr }
}

/// Adds the tenant field, or takes the one the model declares, as required, indexed and defaulting
/// to the caller's claim.
fn tenant_field(model: &mut ModelAst, tenancy: &TenancyAst) -> Result<()> {
    let model_name = model.name.clone();
    match model.fields.get_mut(&tenancy.column) {
        Some(field) => adopt_declared_field(field, tenancy, &model_name),
        None => {
            let added = FieldAst::Text(added_field(tenancy));
            model.fields.insert(tenancy.column.clone(), added);
            Ok(())
        }
    }
}

/// The `text` tenant field for a model that does not declare one.
fn added_field(tenancy: &TenancyAst) -> ScalarFieldAst {
    let mut annotations = FieldAnnotations::default();
    annotations.db.pg_type = "TEXT".into();
    annotations.db.index = true;
    ScalarFieldAst {
        pg_type: "TEXT".into(),
        required: true,
        index: true,
        default: Some(claim_default(&tenancy.claim, "TEXT")),
        annotations,
        ..ScalarFieldAst::default()
    }
}

/// A tenant field the model declares, made required and indexed, with the claim as its default
/// unless it names one. Only a plain text, uuid, integer or bigint column can hold a tenant.
fn adopt_declared_field(
    field: &mut FieldAst,
    tenancy: &TenancyAst,
    model_name: &str,
) -> Result<()> {
    let column = &tenancy.column;
    let declared = match field {
        FieldAst::Text(_) | FieldAst::Uuid(_) | FieldAst::Integer(_) | FieldAst::BigInt(_) => {
            scalar_of_mut(field)
        }
        _ => None,
    };
    let Some(scalar) = declared else {
        bail!(
            "Model '{model_name}' is tenanted on its field \"{column}\", which must be text, uuid, \
             integer or bigInt to hold a tenant."
        );
    };
    if scalar.primary_key || scalar.localized || scalar.generated.is_some() {
        bail!(
            "Model '{model_name}' is tenanted on its field \"{column}\", which is a key, localized \
             or generated: the tenant must be a plain column of its own."
        );
    }
    scalar.required = true;
    scalar.index = true;
    scalar.annotations.db.index = true;
    if scalar.default.is_none() {
        scalar.default = Some(claim_default(&tenancy.claim, &scalar.pg_type));
    }
    Ok(())
}

/// The unique flag of a field that can hold one, with its annotation copy.
fn unique_of_mut(field: &mut FieldAst) -> Option<(&mut bool, &mut FieldAnnotations)> {
    match field {
        FieldAst::Slug(f) => Some((&mut f.unique, &mut f.annotations)),
        FieldAst::Enum(f) => Some((&mut f.unique, &mut f.annotations)),
        other => scalar_of_mut(other)
            .filter(|s| !s.primary_key)
            .map(|s| (&mut s.unique, &mut s.annotations)),
    }
}

/// Every unique field becomes a unique index led by the tenant, and every unique index gains the
/// tenant as its first column.
fn scope_uniques(model: &mut ModelAst, column: &str) {
    let mut scoped = Vec::new();
    for (name, field) in model.fields.iter_mut() {
        if name == column {
            continue;
        }
        if let Some((unique, annotations)) = unique_of_mut(field) {
            if *unique {
                *unique = false;
                annotations.db.unique = false;
                scoped.push(name.clone());
            }
        }
    }
    let indexes = model.indexes_mut();
    for index in indexes.iter_mut() {
        if index.unique && !index.fields.iter().any(|f| f == column) {
            index.fields.insert(0, column.to_string());
        }
    }
    indexes.extend(scoped.into_iter().map(|name| IndexAst {
        name: None,
        fields: vec![column.to_string(), name],
        unique: true,
        using: IndexMethod::Btree,
        distance: None,
    }));
}

/// A tenanted model that declares no rule at all is open to any signed-in caller, so the tenant
/// policies alone decide: without this its table would refuse every caller of the API.
fn open_to_signed_in(model: &mut ModelAst) {
    let access = model.access_mut();
    if access.read.is_some()
        || access.create.is_some()
        || access.update.is_some()
        || access.delete.is_some()
    {
        return;
    }
    access.read = Some(AccessRule::Authenticated);
    access.create = Some(AccessRule::Authenticated);
    access.update = Some(AccessRule::Authenticated);
    access.delete = Some(AccessRule::Authenticated);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert!(is_identifier("tenant"));
        assert!(is_identifier("shop_id"));
        assert!(!is_identifier("Shop"));
        assert!(!is_identifier("shop-id"));
        assert!(!is_identifier(""));
        assert!(is_claim_path("app_metadata.tenant"));
        assert!(is_claim_path("shop"));
        assert!(!is_claim_path("app_metadata..tenant"));
        assert!(!is_claim_path("app_metadata.tenant'); DROP"));
    }

    #[test]
    fn a_typed_column_reads_the_claim_as_its_type() {
        let DefaultValueAst::Expression { expr } = claim_default("shop", "UUID") else {
            panic!("an expression");
        };
        assert_eq!(expr, "(_supatype.jwt_claim_text('shop'))::uuid");
    }
}
