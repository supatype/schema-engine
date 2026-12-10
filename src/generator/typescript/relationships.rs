//! The foreign keys between tables, and the junction tables a many-to-many creates, as the
//! generated TypeScript describes them.
//!
//! `@supatype/client` reads `Relationships` to type an embedded select:
//! `select("*, author:authors(*)")` is resolved by finding the key between the two tables and which
//! side holds it. Every table used to say `Relationships: []`, so the client could only type the
//! base row and every project that embedded a relation declared the joined shape by hand. The
//! junction tables were missing altogether, although PostgREST serves them like any other table
//! and an embed such as `tags:post_tags(tag:tags(*))` goes through one.
//!
//! The columns are the ones the SQL generator creates: a `belongsTo` puts its key on its own table
//! referencing the target's `references` column (`id` by default), and a junction holds one key
//! per side referencing that side's primary key.

use super::types::{emit_one, ts_type_of, Mode};
use crate::parser::accessors::{
    junction_side_columns, primary_key_columns, primary_key_fields, JunctionSide as Side,
};
use crate::parser::ast::{
    FieldAst, JunctionTableAst, ModelAst, RelationCardinality, RelationFieldAst, SchemaAst,
};
use crate::parser::resolver::to_snake_case;

/// One foreign key, described on the table that holds it.
pub(crate) struct Relationship {
    /// The columns holding the key, in the target's key order: one, or one per key field.
    columns: Vec<String>,
    one_to_one: bool,
    referenced_table: String,
    /// The target's columns the key points at, in the same order.
    referenced_columns: Vec<String>,
}

/// The table a relation's target (a model name) lives in.
fn table_of(ast: &SchemaAst, model_name: &str) -> String {
    ast.models
        .iter()
        .find(|m| m.name == model_name)
        .map(|m| m.table_name().to_string())
        .unwrap_or_else(|| to_snake_case(model_name))
}

/// The column a `belongsTo` field occupies on its own table.
pub(crate) fn foreign_key_column(name: &str, rel: &RelationFieldAst) -> String {
    rel.foreign_key
        .clone()
        .unwrap_or_else(|| format!("{}_id", to_snake_case(name)))
}

/// Every foreign key `model` holds, one per `belongsTo` field, in declaration order.
pub(crate) fn of_model(ast: &SchemaAst, model: &ModelAst) -> Vec<Relationship> {
    model
        .fields
        .iter()
        .filter_map(|(name, field)| match field {
            FieldAst::Relation(rel)
                if matches!(rel.cardinality, RelationCardinality::BelongsTo) =>
            {
                let (columns, referenced_columns) = if rel.is_composite() {
                    (rel.foreign_keys.clone(), rel.referenced_columns.clone())
                } else {
                    (
                        vec![foreign_key_column(name, rel)],
                        vec![rel.references.clone().unwrap_or_else(|| "id".into())],
                    )
                };
                Some(Relationship {
                    columns,
                    one_to_one: rel.unique_fk,
                    referenced_table: table_of(ast, &rel.target),
                    referenced_columns,
                })
            }
            _ => None,
        })
        .collect()
}

/// The link columns of a relation to a composite key that `rel` creates, each with the TypeScript
/// type of the key field it holds. A column another field of the model declares is left to that
/// field, which emits it.
pub(crate) fn owned_link_columns(ast: &SchemaAst, rel: &RelationFieldAst) -> Vec<(String, String)> {
    let types = key_types_of(ast, &rel.target);
    rel.foreign_keys
        .iter()
        .enumerate()
        .filter(|(_, column)| !rel.shared_columns.contains(column))
        .map(|(index, column)| {
            let ts = types.get(index).cloned().unwrap_or_else(|| "string".into());
            (column.clone(), ts)
        })
        .collect()
}

/// The TypeScript type of each key field of the model named `name`, in key order.
fn key_types_of(ast: &SchemaAst, name: &str) -> Vec<String> {
    ast.models
        .iter()
        .find(|m| m.name == name)
        .map(|model| {
            primary_key_fields(model)
                .iter()
                .map(|(_, field)| ts_type_of(field).0)
                .collect()
        })
        .unwrap_or_default()
}

/// One end of a junction: its columns with their TypeScript types, and what they reference.
struct JunctionSide {
    columns: Vec<(String, String)>,
    referenced_table: String,
    referenced_columns: Vec<String>,
}

/// The first key field of the model named `name`, and the TypeScript type of a key to it.
fn first_key_of(ast: &SchemaAst, name: &str) -> (String, String) {
    ast.models
        .iter()
        .find(|m| m.name == name)
        .and_then(|m| {
            m.fields
                .iter()
                .find(|(_, f)| crate::parser::accessors::is_primary_key(f))
        })
        .map(|(column, field)| (column.clone(), ts_type_of(field).0))
        .unwrap_or_else(|| ("id".into(), "string".into()))
}

/// A junction's two ends. A one-field side is its one `fk_*` column referencing the model's key; a
/// composite side is a column per key field.
fn junction_sides(ast: &SchemaAst, j: &JunctionTableAst) -> [JunctionSide; 2] {
    [(Side::A, &j.model_a), (Side::B, &j.model_b)].map(|(side, model)| {
        let columns = junction_side_columns(j, side);
        let referenced_table = table_of(ast, model);
        if columns.len() > 1 {
            let types = key_types_of(ast, model);
            let referenced = ast
                .models
                .iter()
                .find(|m| &m.name == model)
                .map(primary_key_columns)
                .unwrap_or_default();
            return JunctionSide {
                columns: columns.into_iter().zip(types).collect(),
                referenced_table,
                referenced_columns: referenced,
            };
        }
        let (pk_column, pk_ts) = first_key_of(ast, model);
        JunctionSide {
            columns: columns.into_iter().map(|c| (c, pk_ts.clone())).collect(),
            referenced_table,
            referenced_columns: vec![pk_column],
        }
    })
}

/// One junction table's entry: its keys as Row, Insert and Update, and the keys' targets.
pub(crate) fn emit_junction(ast: &SchemaAst, j: &JunctionTableAst, out: &mut String, ind: &str) {
    let sides = junction_sides(ast, j);
    out.push_str(&format!("{ind}{}: {{\n", quote_key(&j.name)));
    let body = format!("{ind}  ");
    let fields = format!("{ind}    ");
    for (label, mode) in [
        ("Row", Mode::Row),
        ("Insert", Mode::Insert),
        ("Update", Mode::Update),
    ] {
        out.push_str(&format!("{body}{label}: {{\n"));
        for (column, ts) in sides.iter().flat_map(|side| &side.columns) {
            emit_one(column, ts, false, false, mode, out, &fields);
        }
        out.push_str(&format!("{body}}}\n"));
    }
    let relationships: Vec<Relationship> = sides
        .into_iter()
        .map(|side| Relationship {
            columns: side.columns.into_iter().map(|(column, _)| column).collect(),
            one_to_one: false,
            referenced_table: side.referenced_table,
            referenced_columns: side.referenced_columns,
        })
        .collect();
    emit(&relationships, out, &body);
    out.push_str(&format!("{ind}}}\n"));
}

/// `Relationships: [...]` at indent `ind`, as a tuple type the client can index.
pub(crate) fn emit(relationships: &[Relationship], out: &mut String, ind: &str) {
    if relationships.is_empty() {
        out.push_str(&format!("{ind}Relationships: []\n"));
        return;
    }
    out.push_str(&format!("{ind}Relationships: [\n"));
    for r in relationships {
        out.push_str(&format!("{ind}  {{\n"));
        out.push_str(&format!("{ind}    columns: [{}]\n", quote_all(&r.columns)));
        out.push_str(&format!("{ind}    isOneToOne: {}\n", r.one_to_one));
        out.push_str(&format!(
            "{ind}    referencedRelation: {}\n",
            quote(&r.referenced_table)
        ));
        out.push_str(&format!(
            "{ind}    referencedColumns: [{}]\n",
            quote_all(&r.referenced_columns)
        ));
        out.push_str(&format!("{ind}  }},\n"));
    }
    out.push_str(&format!("{ind}]\n"));
}

/// Each of `values` quoted, joined as the elements of a tuple.
fn quote_all(values: &[String]) -> String {
    values
        .iter()
        .map(|v| quote(v))
        .collect::<Vec<_>>()
        .join(", ")
}

fn quote(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""))
}

/// An object key, quoted only where it has to be.
pub(crate) fn quote_key(key: &str) -> String {
    let valid = key
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if valid {
        key.to_string()
    } else {
        quote(key)
    }
}
