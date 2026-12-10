//! A link column dropped because the key it held changed shape.
//!
//! When a model's primary key goes from one field to several, or back, the relations to it get
//! different link columns: the old ones are dropped and the new ones added. Nothing is carried from
//! one to the other, so the rows keep none of their links. The drop is already destructive and
//! needs consent; this says what it costs, since `drops assignment.membership_id` does not.

use super::Operation;
use crate::introspector::constraints::DbConstraintType;
use crate::parser::accessors::relation_columns;
use crate::parser::ast::{FieldAst, RelationCardinality, SchemaAst};
use crate::state::database_state::DatabaseState;

/// One warning for each dropped column that held links to a model a relation of the table still
/// points at, naming the columns that hold the links now.
pub fn warn(ast: &SchemaAst, db: &DatabaseState, ops: &[Operation], warnings: &mut Vec<String>) {
    for op in ops {
        let Operation::DropColumn { table, column, .. } = op else {
            continue;
        };
        let Some(target_table) = linked_table(db, table, column) else {
            continue;
        };
        if let Some((target, now)) = columns_now(ast, table, &target_table) {
            warnings.push(format!(
                "drops {table}.{column}, which holds links to {target}; \
                 they are not carried to ({})",
                now.join(", ")
            ));
        }
    }
}

/// The table a live foreign key over `column` points at.
fn linked_table(db: &DatabaseState, table: &str, column: &str) -> Option<String> {
    db.constraints
        .iter()
        .find(|c| {
            c.table == table
                && matches!(c.constraint_type, DbConstraintType::ForeignKey)
                && c.columns.iter().any(|name| name == column)
        })
        .and_then(|key| key.foreign_table.clone())
}

/// The model the first `belongsTo` of `table`'s model to `target_table` points at, and the link
/// columns it holds now.
fn columns_now(ast: &SchemaAst, table: &str, target_table: &str) -> Option<(String, Vec<String>)> {
    let model = ast.models.iter().find(|m| m.table_name() == table)?;
    let target = ast.models.iter().find(|m| m.table_name() == target_table)?;
    model.fields.iter().find_map(|(name, field)| match field {
        FieldAst::Relation(rel)
            if rel.target == target.name
                && matches!(rel.cardinality, RelationCardinality::BelongsTo) =>
        {
            let columns = relation_columns(name, rel);
            Some((
                target.name.clone(),
                columns.into_iter().map(|(column, _)| column).collect(),
            ))
        }
        _ => None,
    })
}
