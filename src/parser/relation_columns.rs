//! The columns a relation links through when its target is keyed by more than one field.
//!
//! A relation to a one-field key is one column (`author_id`) and is left exactly as the schema
//! stated it. A relation to a composite key needs one column per key field, so this pass names
//! them, works out which the model already declares (those are shared, and reused rather than
//! created), and refuses the cases that cannot work. Everything after it reads the answer from the
//! relation (`foreign_keys`, `referenced_columns`, `shared_columns`) through
//! [`super::accessors::relation_columns`].
//!
//! It runs once every model has its key (the normaliser gives a keyless one an `id`), and before
//! column names are fitted to Postgres's limit.

use std::collections::BTreeMap;

use anyhow::{bail, Result};

use super::accessors::{
    column_names_for, default_foreign_key_column, field_pg_type, is_required,
    key_columns_with_types, primary_key_fields,
};
use super::ast::{FieldAst, ModelAst, RelationCardinality, RelationFieldAst, SchemaAst};
use crate::managed::clip_identifier;

/// What a column holds, as the first field to declare it fixed it.
struct ColumnOwner {
    pg_type: String,
    required: bool,
}

/// A model keyed by more than one field: its name and its key columns with their types.
struct Target {
    model: String,
    key: Vec<String>,
    types: Vec<String>,
}

/// The models by name, built once per resolution: every relation looks its target up here.
type Models<'a> = BTreeMap<&'a str, &'a ModelAst>;

/// What resolution found for one relation.
struct Resolved {
    foreign_keys: Vec<String>,
    referenced: Vec<String>,
    shared: Vec<String>,
}

/// `ast` with every relation to a composite-key model carrying its link columns.
pub fn resolve(mut ast: SchemaAst) -> Result<SchemaAst> {
    refuse_columns_on_inverse_relations(&ast)?;
    type_relation_keys(&mut ast)?;
    let mut found = Vec::new();
    let models = model_index(&ast);
    for (index, model) in ast.models.iter().enumerate() {
        for (field, resolved) in resolve_model(&models, model)? {
            found.push((index, field, resolved));
        }
    }
    for (index, field, resolved) in found {
        let model = &mut ast.models[index];
        if let Some(FieldAst::Relation(rel)) = model.fields.get_mut(&field) {
            rel.foreign_keys = resolved.foreign_keys;
            rel.referenced_columns = resolved.referenced;
            rel.shared_columns = resolved.shared;
        }
        super::column_names::refuse_clashes(&ast.models[index])?;
    }
    super::validator::validate_relation_columns(&ast)?;
    Ok(ast)
}

/// Types each key that is also a relation (`PrimaryKey<RelatedTo<T>>`) like its target's key,
/// which nothing reading one field can know. A detail of a detail is typed pass by pass until
/// nothing changes, at most once per model, so a cycle cannot loop.
fn type_relation_keys(ast: &mut SchemaAst) -> Result<()> {
    for _ in 0..=ast.models.len() {
        let found = relation_key_types(ast)?;
        if found.is_empty() {
            break;
        }
        for (index, field, pg_type) in found {
            if let Some(FieldAst::Relation(rel)) = ast.models[index].fields.get_mut(&field) {
                rel.annotations.db.pg_type = pg_type;
            }
        }
    }
    Ok(())
}

/// Each relation key whose recorded type differs from its target's key type, with that type.
fn relation_key_types(ast: &SchemaAst) -> Result<Vec<(usize, String, String)>> {
    let models = model_index(ast);
    let mut found = Vec::new();
    for (index, model) in ast.models.iter().enumerate() {
        for (name, field) in &model.fields {
            let FieldAst::Relation(rel) = field else {
                continue;
            };
            if !rel.is_key() {
                continue;
            }
            let pg_type = relation_key_type(&models, model, name, rel)?;
            if pg_type != rel.annotations.db.pg_type {
                found.push((index, name.clone(), pg_type));
            }
        }
    }
    Ok(found)
}

/// The type of the one key column `rel`'s target has, or a refusal naming why there is none.
fn relation_key_type(
    models: &Models<'_>,
    model: &ModelAst,
    name: &str,
    rel: &RelationFieldAst,
) -> Result<String> {
    let Some(target) = models.get(rel.target.as_str()) else {
        bail!(
            "Model '{}': field '{name}' is a primary key and a relation to '{}', which is not a \
             model of the schema.",
            model.name,
            rel.target
        );
    };
    match key_columns_with_types(target).as_slice() {
        [(_, pg_type)] => Ok(pg_type.clone()),
        key => bail!(
            "Model '{}': field '{name}' is a primary key and a relation to '{}', whose primary key \
             has {} fields. A key that is also a relation needs a target keyed by one field.",
            model.name,
            rel.target,
            key.len()
        ),
    }
}

/// Each model by name; the first of two with one name, as a search by name finds it.
fn model_index(ast: &SchemaAst) -> Models<'_> {
    let mut models = Models::new();
    for model in &ast.models {
        models.entry(model.name.as_str()).or_insert(model);
    }
    models
}

/// V5: only the model that holds a link names its columns.
fn refuse_columns_on_inverse_relations(ast: &SchemaAst) -> Result<()> {
    for model in &ast.models {
        for (name, field) in &model.fields {
            let FieldAst::Relation(rel) = field else {
                continue;
            };
            if !matches!(rel.cardinality, RelationCardinality::BelongsTo)
                && !rel.annotations.db.foreign_keys.is_empty()
            {
                bail!(
                    "Model '{}': field '{name}' sets columns, which only RelatedTo takes. The \
                     columns are on the model that holds the link.",
                    model.name
                );
            }
        }
    }
    Ok(())
}

/// The model `name` when it is keyed by more than one field.
fn composite_target(models: &Models<'_>, name: &str) -> Option<Target> {
    let model = models.get(name)?;
    let (key, types): (Vec<String>, Vec<String>) =
        key_columns_with_types(model).into_iter().unzip();
    if key.len() < 2 {
        return None;
    }
    Some(Target {
        model: model.name.clone(),
        key,
        types,
    })
}

/// Each composite relation of `model`, resolved in declaration order.
fn resolve_model(models: &Models<'_>, model: &ModelAst) -> Result<Vec<(String, Resolved)>> {
    let mut declared = declared_columns(models, model);
    let mut found = Vec::new();
    for (name, field) in &model.fields {
        let FieldAst::Relation(rel) = field else {
            continue;
        };
        if !matches!(rel.cardinality, RelationCardinality::BelongsTo) {
            continue;
        }
        if let Some(target) = composite_target(models, &rel.target) {
            let resolved = resolve_relation(model, name, rel, &target, &mut declared)?;
            found.push((name.clone(), resolved));
        } else {
            refuse_surplus_columns(models, model, name, rel)?;
        }
    }
    Ok(found)
}

/// V1 for a one-field target: it takes one column, however many were named.
fn refuse_surplus_columns(
    models: &Models<'_>,
    model: &ModelAst,
    name: &str,
    rel: &RelationFieldAst,
) -> Result<()> {
    let named = &rel.annotations.db.foreign_keys;
    let Some(target) = models.get(rel.target.as_str()) else {
        return Ok(());
    };
    if named.len() < 2 {
        return Ok(());
    }
    let key: Vec<String> = primary_key_fields(target)
        .into_iter()
        .map(|(column, _)| column)
        .collect();
    bail!("{}", wrong_count(model, name, &target.name, named, &key));
}

/// The columns every field of `model` other than a composite relation declares.
fn declared_columns(models: &Models<'_>, model: &ModelAst) -> BTreeMap<String, ColumnOwner> {
    let mut declared = BTreeMap::new();
    for (name, field) in &model.fields {
        if let FieldAst::Relation(rel) = field {
            if matches!(rel.cardinality, RelationCardinality::BelongsTo)
                && composite_target(models, &rel.target).is_some()
            {
                continue;
            }
        }
        for column in column_names_for(name, field) {
            let owner = ColumnOwner {
                pg_type: declared_type(models, field),
                required: is_required(field),
            };
            declared.entry(column).or_insert(owner);
        }
    }
    declared
}

/// The type of the column a field holds. A one-field relation holds its target's key type.
fn declared_type(models: &Models<'_>, field: &FieldAst) -> String {
    let FieldAst::Relation(rel) = field else {
        return field_pg_type(field);
    };
    models
        .get(rel.target.as_str())
        .and_then(|target| {
            primary_key_fields(target)
                .first()
                .map(|(_, f)| field_pg_type(f))
        })
        .unwrap_or_else(|| "UUID".to_string())
}

fn resolve_relation(
    model: &ModelAst,
    name: &str,
    rel: &RelationFieldAst,
    target: &Target,
    declared: &mut BTreeMap<String, ColumnOwner>,
) -> Result<Resolved> {
    if let Some(references) = &rel.references {
        bail!(
            "Model '{}': relation '{name}' sets references \"{references}\", but {} is keyed by \
             ({}). A relation to a model with a composite key references the whole key. Remove \
             references.",
            model.name,
            target.model,
            target.key.join(", ")
        );
    }
    let columns = link_columns(model, name, rel, target)?;
    refuse_unusable_names(model, name, &columns)?;
    let shared = claim_columns(model, name, rel, target, &columns, declared)?;
    refuse_unusable_nullability(model, name, rel, &columns, &shared, declared)?;
    Ok(Resolved {
        foreign_keys: columns,
        referenced: target.key.iter().map(|c| clip_identifier(c)).collect(),
        shared,
    })
}

/// The columns the relation links through, clipped as Postgres keeps them: the ones the schema
/// names, or the default `<base>_<key column>` for each key field.
fn link_columns(
    model: &ModelAst,
    name: &str,
    rel: &RelationFieldAst,
    target: &Target,
) -> Result<Vec<String>> {
    let named = &rel.annotations.db.foreign_keys;
    let columns = if !named.is_empty() {
        named.clone()
    } else if states_default(name, rel) {
        default_columns(name, rel, target)
    } else {
        rel.foreign_key.iter().cloned().collect()
    };
    if columns.len() != target.key.len() {
        bail!(
            "{}",
            wrong_count(model, name, &target.model, &columns, &target.key)
        );
    }
    Ok(columns.iter().map(|c| clip_identifier(c)).collect())
}

/// Whether the one name an older CLI sends is the default it would send for any relation, so it
/// says nothing about the columns. Compared without case or underscores so the CLI's acronym
/// handling (`userID` to `user_id`) and the engine's agree.
fn states_default(name: &str, rel: &RelationFieldAst) -> bool {
    let Some(sent) = &rel.foreign_key else {
        return true;
    };
    let squash = |s: &str| s.replace('_', "").to_lowercase();
    squash(sent) == squash(&default_foreign_key_column(name))
}

fn default_columns(name: &str, rel: &RelationFieldAst, target: &Target) -> Vec<String> {
    let sent = rel
        .foreign_key
        .clone()
        .unwrap_or_else(|| default_foreign_key_column(name));
    let base = sent.strip_suffix("_id").unwrap_or(&sent);
    target
        .key
        .iter()
        .map(|key| format!("{base}_{key}"))
        .collect()
}

/// V1: the names given do not number the target's key fields.
fn wrong_count(
    model: &ModelAst,
    name: &str,
    target: &str,
    named: &[String],
    key: &[String],
) -> String {
    let plural = |n: usize, word: &str| format!("{n} {word}{}", if n == 1 { "" } else { "s" });
    let blanks = vec!["\u{2026}"; key.len().max(2)];
    format!(
        "Model '{}': relation '{name}' names {} ({}), but {}'s primary key has {} ({}). Name one \
         column per key field, in that order: columns: [\"{}\"].",
        model.name,
        plural(named.len(), "column"),
        named.join(", "),
        target,
        plural(key.len(), "field"),
        key.join(", "),
        blanks.join("\", \"")
    )
}

/// V6 and V3: a name used twice, or one that is a field stored under another name.
fn refuse_unusable_names(model: &ModelAst, name: &str, columns: &[String]) -> Result<()> {
    for (index, column) in columns.iter().enumerate() {
        if columns[..index].contains(column) {
            bail!(
                "Model '{}': relation '{name}' names column '{column}' twice. Each key field needs \
                 its own column.",
                model.name
            );
        }
        refuse_field_stored_elsewhere(model, name, columns, column)?;
    }
    Ok(())
}

/// V3: `column` is the name of a relation field, whose column has another name.
fn refuse_field_stored_elsewhere(
    model: &ModelAst,
    name: &str,
    columns: &[String],
    column: &str,
) -> Result<()> {
    let Some(field @ FieldAst::Relation(_)) = model.fields.get(column) else {
        return Ok(());
    };
    let stored = column_names_for(column, field);
    if column == name || stored.first().is_none_or(|stored| stored == column) {
        return Ok(());
    }
    let suggestion: Vec<String> = columns
        .iter()
        .map(|c| {
            if c == column {
                stored[0].clone()
            } else {
                c.clone()
            }
        })
        .collect();
    bail!(
        "Model '{}': relation '{name}' names column '{column}', but '{column}' is a relation \
         field stored in column '{}'. Name the column: columns: [\"{}\"].",
        model.name,
        stored[0],
        suggestion.join("\", \"")
    );
}

/// Records each column as declared by this relation when nothing else declares it, and returns the
/// ones something else does (V2: those must hold the key field's type).
fn claim_columns(
    model: &ModelAst,
    name: &str,
    rel: &RelationFieldAst,
    target: &Target,
    columns: &[String],
    declared: &mut BTreeMap<String, ColumnOwner>,
) -> Result<Vec<String>> {
    let mut shared = Vec::new();
    for (index, column) in columns.iter().enumerate() {
        let wanted = &target.types[index];
        match declared.get(column) {
            Some(owner) if !owner.pg_type.eq_ignore_ascii_case(wanted) => bail!(
                "Model '{}': relation '{name}' reuses column '{column}' ({}) to hold {}.{} \
                 ({wanted}). A shared column must have the key field's type. Change one of them, \
                 or name a different column.",
                model.name,
                owner.pg_type,
                target.model,
                target.key[index]
            ),
            Some(_) => shared.push(column.clone()),
            None => {
                let owner = ColumnOwner {
                    pg_type: wanted.clone(),
                    required: rel.required,
                };
                declared.insert(column.clone(), owner);
            }
        }
    }
    Ok(shared)
}

/// V7, V8a and V8b: what `required` and `setNull` cannot be asked of these columns.
fn refuse_unusable_nullability(
    model: &ModelAst,
    name: &str,
    rel: &RelationFieldAst,
    columns: &[String],
    shared: &[String],
    declared: &BTreeMap<String, ColumnOwner>,
) -> Result<()> {
    if rel.required {
        if let Some(optional) = shared.iter().find(|c| !declared[*c].required) {
            bail!(
                "Model '{}': relation '{name}' is required, but it shares column '{optional}', \
                 which is optional. Make '{optional}' required, or the relation optional.",
                model.name
            );
        }
    }
    if !sets_null(rel) {
        return Ok(());
    }
    if rel.required {
        bail!(
            "Model '{}': relation '{name}' is required, so deleting a {} cannot set it to NULL \
             (onDelete: \"setNull\"). Make it optional, or choose \"cascade\" or \"restrict\".",
            model.name,
            rel.target
        );
    }
    if shared.len() == columns.len() {
        bail!(
            "Model '{}': onDelete \"setNull\" on relation '{name}' would empty only the columns \
             it owns, and it owns none: ({}) are declared by other fields. Choose \"cascade\" or \
             \"restrict\".",
            model.name,
            columns.join(", ")
        );
    }
    Ok(())
}

/// Whether the relation's `onDelete` is `setNull`, however it is spelled.
pub(crate) fn sets_null(rel: &RelationFieldAst) -> bool {
    rel.on_delete
        .as_deref()
        .is_some_and(|action| action.to_lowercase().replace([' ', '_', '-'], "") == "setnull")
}
