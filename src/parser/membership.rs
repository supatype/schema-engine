//! Membership: the members model a schema declares, and the `MemberOf` rules that read it.
//!
//! A model declares `membership` in its options to say which of its columns hold the user, the
//! group and (optionally) the role. A `MemberOf<column, minRole?, table?>` rule anywhere else then
//! asks "does the caller belong to the group this row's column names". This module is the one
//! place that finds the members model a rule means, types its columns, and refuses a schema whose
//! declaration or use cannot work, so the SQL generator can assume what it is handed is sound.

use anyhow::{bail, Result};

use super::accessors::{column_names_for, db_table_name, relation_columns};
use super::ast::{
    AccessRule, FieldAst, MembershipAst, MembershipSource, ModelAst, RelationCardinality,
    RelationFieldAst, SchemaAst,
};
use crate::managed::MAX_IDENTIFIER_BYTES;

/// The prefix of the function returning the groups the caller belongs to, in the `_supatype` schema.
pub const GROUPS_FUNCTION_PREFIX: &str = "groups_of_";

/// The prefix of the yes/no check a hand-written function calls, in the `_supatype` schema.
pub const CHECK_FUNCTION_PREFIX: &str = "is_member_of_";

/// `groups_of_<table>`.
pub fn groups_function_name(table: &str) -> String {
    format!("{GROUPS_FUNCTION_PREFIX}{table}")
}

/// `is_member_of_<table>`.
pub fn check_function_name(table: &str) -> String {
    format!("{CHECK_FUNCTION_PREFIX}{table}")
}

/// The Postgres types a user or group column may have: the ones an id is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Uuid,
    Text,
    SmallInt,
    Integer,
    BigInt,
}

impl KeyType {
    /// The type as SQL writes it.
    pub fn sql(self) -> &'static str {
        match self {
            KeyType::Uuid => "uuid",
            KeyType::Text => "text",
            KeyType::SmallInt => "smallint",
            KeyType::Integer => "integer",
            KeyType::BigInt => "bigint",
        }
    }
}

/// A model that declares membership, with what it declared.
#[derive(Debug, Clone, Copy)]
pub struct Members<'a> {
    pub model: &'a ModelAst,
    pub membership: &'a MembershipAst,
}

impl Members<'_> {
    /// The members table.
    pub fn table(&self) -> &str {
        db_table_name(self.model)
    }

    /// The columns of the index the lookups read through: the user first, since every lookup
    /// starts from the caller's id, then the group, then the role when there is one, so the
    /// answer comes from the index alone.
    pub fn lookup_index_columns(&self) -> Vec<String> {
        let m = self.membership;
        let mut columns = vec![m.user.clone(), m.group.clone()];
        columns.extend(m.role.clone());
        columns
    }

    /// The type of the group column, which the lookup returns.
    pub fn group_type(&self, ast: &SchemaAst) -> Option<KeyType> {
        column_type(ast, self.model, &self.membership.group)
    }
}

/// Every model that declares membership.
pub fn declared(ast: &SchemaAst) -> Vec<Members<'_>> {
    ast.models
        .iter()
        .filter_map(|model| {
            model
                .options
                .membership
                .as_ref()
                .map(|membership| Members { model, membership })
        })
        .collect()
}

/// The members model a `MemberOf` rule means: the one `table` names, or the only one there is.
///
/// The error says what to change, and is what the validator reports.
pub fn resolve<'a>(ast: &'a SchemaAst, table: Option<&str>) -> Result<Members<'a>, String> {
    let all = declared(ast);
    match (table, all.as_slice()) {
        (Some(table), _) => all
            .iter()
            .find(|m| m.table() == table)
            .copied()
            .ok_or_else(|| {
                format!(
                    "it names the table \"{table}\", which no model declares `membership` on{}",
                    listed(&all)
                )
            }),
        (None, [only]) => Ok(*only),
        (None, []) => Err(
            "no model declares `membership`. Add `membership: { user, group }` to the model \
             holding who belongs to what"
                .to_string(),
        ),
        (None, _) => Err(format!(
            "the schema declares `membership` on several models{}, so say which one: \
             MemberOf<column, minRole, \"table\">",
            listed(&all)
        )),
    }
}

/// ` (a, b)` naming the tables that declare membership, or nothing when none do.
fn listed(all: &[Members<'_>]) -> String {
    if all.is_empty() {
        return String::new();
    }
    let tables: Vec<&str> = all.iter().map(Members::table).collect();
    format!(" ({})", tables.join(", "))
}

/// The type `column` of `model` is stored as, when it is one an id can be.
///
/// A `belongsTo` column takes the type of the key it points at, which is the target's `id` unless
/// the relation says otherwise. A relation to Supatype's own users is a uuid. `None` for a column
/// the model does not have and for a type no id is made of.
pub fn column_type(ast: &SchemaAst, model: &ModelAst, column: &str) -> Option<KeyType> {
    let (field_name, field) = field_for_column(model, column)?;
    match field {
        FieldAst::Relation(rel) if matches!(rel.cardinality, RelationCardinality::BelongsTo) => {
            let Some(target) = ast.models.iter().find(|m| m.name == rel.target) else {
                return super::resolver::resolve_system_ref(&rel.target).map(|_| KeyType::Uuid);
            };
            // One hop is enough: a key that is itself a relation is read through its own target.
            column_type(ast, target, &referenced_column(field_name, rel, column))
        }
        FieldAst::Uuid(_) => Some(KeyType::Uuid),
        FieldAst::Text(_)
        | FieldAst::Email(_)
        | FieldAst::Url(_)
        | FieldAst::Slug(_)
        | FieldAst::Enum(_) => Some(KeyType::Text),
        FieldAst::SmallInt(_) => Some(KeyType::SmallInt),
        FieldAst::Integer(_) | FieldAst::Serial(_) => Some(KeyType::Integer),
        FieldAst::BigInt(_) | FieldAst::BigSerial(_) => Some(KeyType::BigInt),
        _ => None,
    }
}

/// The column of the target that the link column `column` of `rel` holds.
///
/// A relation to a composite key has a link column for each key column, so the column asked about
/// is paired with its own key column ([`relation_columns`]), not with the first one. Any other
/// relation points at the one column it references, `id` unless it says otherwise.
pub(crate) fn referenced_column(field_name: &str, rel: &RelationFieldAst, column: &str) -> String {
    if rel.is_composite() {
        if let Some((_, key)) = relation_columns(field_name, rel)
            .into_iter()
            .find(|(link, _)| link == column)
        {
            return key;
        }
    }
    rel.references.clone().unwrap_or_else(|| "id".to_string())
}

/// The field of `model` that occupies the column called `column`, with its name.
pub(crate) fn field_for_column<'a>(
    model: &'a ModelAst,
    column: &str,
) -> Option<(&'a str, &'a FieldAst)> {
    model.fields.iter().find_map(|(name, field)| {
        column_names_for(name, field)
            .iter()
            .any(|declared| declared == column)
            .then_some((name.as_str(), field))
    })
}

/// Refuses a schema whose membership declarations or `MemberOf` rules cannot work.
pub fn validate(ast: &SchemaAst) -> Result<()> {
    for members in declared(ast) {
        validate_declaration(ast, &members)?;
    }
    for model in &ast.models {
        for (clause, rule) in super::validator::model_access_rules(model) {
            validate_rule(ast, model, clause, rule)?;
        }
    }
    Ok(())
}

/// One `membership` declaration: its columns, its roles, and the names it makes.
fn validate_declaration(ast: &SchemaAst, members: &Members<'_>) -> Result<()> {
    let model = members.model.name.as_str();
    let m = members.membership;
    for (what, column) in [
        ("user", Some(&m.user)),
        ("group", Some(&m.group)),
        ("role", m.role.as_ref()),
    ] {
        let Some(column) = column else { continue };
        if field_for_column(members.model, column).is_none() {
            bail!(
                "Model '{model}': membership.{what} names the column \"{column}\", which the \
                 model does not have."
            );
        }
    }
    if column_type(ast, members.model, &m.user) != Some(KeyType::Uuid) {
        bail!(
            "Model '{model}': membership.user \"{}\" must be a uuid column, because it holds the \
             caller's user id.",
            m.user
        );
    }
    if members.group_type(ast).is_none() {
        bail!(
            "Model '{model}': membership.group \"{}\" must be a uuid, text or integer column, \
             because the lookup returns its values.",
            m.group
        );
    }
    validate_roles(model, m)?;
    validate_name_length(members)
}

/// `role` and `roles` come together, and `roles` is a list with something in it and no repeats.
fn validate_roles(model: &str, m: &MembershipAst) -> Result<()> {
    match (&m.role, &m.roles) {
        (Some(_), None) => bail!(
            "Model '{model}': membership sets `role` but not `roles`. List the roles lowest rank \
             first, e.g. roles: [\"member\", \"admin\"], so a check can tell which role outranks \
             which."
        ),
        (None, Some(_)) => bail!(
            "Model '{model}': membership sets `roles` but not `role`. Name the column holding \
             each member's role."
        ),
        (Some(_), Some(roles)) => {
            if roles.is_empty() {
                bail!("Model '{model}': membership.roles is empty. List at least one role.");
            }
            if let Some(repeated) = roles
                .iter()
                .enumerate()
                .find_map(|(i, r)| roles[..i].contains(r).then_some(r))
            {
                bail!(
                    "Model '{model}': membership.roles lists \"{repeated}\" more than once, so \
                     its rank is ambiguous."
                );
            }
        }
        (None, None) => {}
    }
    Ok(())
}

/// Both functions are named after the table and live in `_supatype`, so the table's name has to leave
/// room for the longer prefix, `is_member_of_`. Truncating would make two tables' functions the
/// same one.
fn validate_name_length(members: &Members<'_>) -> Result<()> {
    let table = members.table();
    let name = check_function_name(table);
    if name.len() > MAX_IDENTIFIER_BYTES {
        bail!(
            "Model '{}': the table name \"{table}\" is too long for membership. The helper \
             _supatype.{name} would be {} bytes, and Postgres allows {MAX_IDENTIFIER_BYTES}. Use a \
             table name of at most {} bytes.",
            members.model.name,
            name.len(),
            MAX_IDENTIFIER_BYTES - CHECK_FUNCTION_PREFIX.len()
        );
    }
    Ok(())
}

/// Checks every `MemberOf` inside `rule`, and inside the filters of the sets it reads, where the
/// columns are the set's own table's.
fn validate_rule(ast: &SchemaAst, model: &ModelAst, clause: &str, rule: &AccessRule) -> Result<()> {
    match rule {
        AccessRule::MemberOf {
            column,
            min_role,
            table,
        } => validate_use(
            ast,
            model,
            clause,
            column,
            min_role.as_deref(),
            table.as_deref(),
        ),
        AccessRule::Any { rules } | AccessRule::All { rules } => rules
            .iter()
            .try_for_each(|r| validate_rule(ast, model, clause, r)),
        AccessRule::Not { rule } => validate_rule(ast, model, clause, rule),
        AccessRule::In { source, .. } | AccessRule::Exists { source } => {
            let MembershipSource::Rows {
                table,
                filter: Some(filter),
                ..
            } = source
            else {
                return Ok(());
            };
            let inner = ast
                .models
                .iter()
                .find(|m| db_table_name(m) == table)
                .unwrap_or(model);
            validate_rule(ast, inner, clause, filter)
        }
        _ => Ok(()),
    }
}

/// One `MemberOf` on `model`: it finds a members model, its column matches the group's type, and
/// its role is one the membership ranks.
fn validate_use(
    ast: &SchemaAst,
    model: &ModelAst,
    clause: &str,
    column: &str,
    min_role: Option<&str>,
    table: Option<&str>,
) -> Result<()> {
    let name = model.name.as_str();
    let use_ = format!("Model '{name}': the {clause} rule uses MemberOf<\"{column}\">, but");
    let members = resolve(ast, table).map_err(|why| anyhow::anyhow!("{use_} {why}."))?;
    let Some(own) = column_type(ast, model, column) else {
        bail!("{use_} the model has no column \"{column}\" an id could be stored in.");
    };
    let group = members.group_type(ast);
    if group != Some(own) {
        bail!(
            "{use_} \"{column}\" is {} and the group column \"{}\" of {} is {}. They must be the \
             same type.",
            own.sql(),
            members.membership.group,
            members.table(),
            group.map_or("not an id type", KeyType::sql)
        );
    }
    min_role.map_or(Ok(()), |role| validate_min_role(&use_, &members, role))
}

/// The role a rule asks for is one the membership ranks.
fn validate_min_role(use_: &str, members: &Members<'_>, min_role: &str) -> Result<()> {
    match members.membership.roles.as_deref() {
        None => bail!(
            "{use_} it asks for the role \"{min_role}\" and {} declares no `roles`. Add `role` and \
             `roles` to its membership, or drop the role from the rule.",
            members.table()
        ),
        Some(roles) if !roles.iter().any(|r| r == min_role) => bail!(
            "{use_} \"{min_role}\" is not one of the roles {} declares: {}.",
            members.table(),
            roles.join(", ")
        ),
        Some(_) => Ok(()),
    }
}
