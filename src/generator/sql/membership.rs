//! The SQL behind `MemberOf`: two functions per members model, the policy expression that calls
//! them. The index they read through is a ledger index like any other (`rls::membership_index_create_sql`).
//!
//! **Why functions rather than a subquery.** A `Rows<>` rule is a correlated `EXISTS` that runs as
//! the caller, so the members table's own read policy applies inside it. If that table is itself
//! guarded by "members of this group may read it", Postgres refuses the query as an infinite
//! recursion (`desired::policy_loops` refuses the push before that). The lookup here is
//! `SECURITY DEFINER`, which reads the members table as the function's owner and so without the
//! caller's policies on it. It returns only the caller's own groups, so it discloses nothing the
//! caller could not already ask for.
//!
//! **Why `search_path = ''`.** A definer function resolves unqualified names through its caller's
//! `search_path`, which would let a caller shadow the members table. Every name in the bodies is
//! qualified instead.
//!
//! **Why the policy wraps the call as it does.** `"col" = ANY (ARRAY(SELECT _supatype.groups_of_x()))`
//! plans the inner `SELECT` as an InitPlan: the members table is read once per query, not once per
//! row, and the index on the policy's own column still serves the comparison.

use crate::generator::sql::auth_functions::CLAIMS_SCHEMA;
use crate::generator::sql::rls::grants_on;
use crate::parser::ast::{ModelAst, SchemaAst};
use crate::parser::membership::{self, check_function_name, groups_function_name, Members};
use crate::sql_quote::{dollar_quote, quote_ident, quote_literal, quote_qualified};

/// The groups function and the check for every model that declares membership, with their grants.
/// Empty when none does.
///
/// `CREATE OR REPLACE`, so re-asserting them on every push is free and changing `roles` replaces
/// the rank they compare by.
pub fn generate(ast: &SchemaAst, schema: &str) -> String {
    let mut out = String::new();
    for members in membership::declared(ast) {
        let Some(key) = members.group_type(ast) else {
            continue;
        };
        let key = key.sql();
        out.push_str(&groups_function_sql(schema, &members, key));
        out.push_str(&check_function_sql(schema, &members, key));
    }
    out
}

/// The caller's user id, read through the engine's own reader as every generated rule reads it
/// (never `auth.uid()`, which the auth server's migrations may replace).
fn caller() -> String {
    format!("(SELECT {CLAIMS_SCHEMA}.jwt_uid())")
}

/// `rank(<role>) >= rank(min_role)` for a members model that ranks roles, or nothing when it does
/// not and `min_role` therefore means nothing.
///
/// A stored role outside `roles` ranks 0, below every real one, and a `min_role` outside it ranks
/// 99, above every real one, so an unknown value on either side matches nothing rather than
/// everything. No `min_role` means any listed role, so it asks for rank 1: a stored role outside
/// the list is no member at all.
fn role_condition(members: &Members<'_>) -> String {
    let (Some(role), Some(roles)) = (
        &members.membership.role,
        members.membership.roles.as_deref(),
    ) else {
        return String::new();
    };
    let ranked = |subject: &str, otherwise: u32| {
        let arms: String = roles
            .iter()
            .enumerate()
            .map(|(i, r)| format!(" WHEN {} THEN {}", quote_literal(r), i + 1))
            .collect();
        format!("CASE {subject}{arms} ELSE {otherwise} END")
    };
    let stored = ranked(&format!("m.{}::text", quote_ident(role)), 0);
    format!(
        "\n    AND ({stored}\n         >= CASE WHEN min_role IS NULL THEN 1 ELSE {} END)",
        ranked("min_role", 99)
    )
}

/// One `SECURITY DEFINER` function in `_supatype` and its grants: `signature` is `name(arguments)` as
/// the function is declared, `types` the argument types the grants name it by.
fn definer_function(signature: &str, types: &str, returns: &str, body: &str, tag: &str) -> String {
    let (name, _) = signature.split_once('(').unwrap_or((signature, ""));
    let function = quote_qualified(CLAIMS_SCHEMA, name);
    let arguments = &signature[name.len()..];
    format!(
        "CREATE OR REPLACE FUNCTION {function}{arguments}\n  \
         RETURNS {returns} LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS {};\n{}\n",
        dollar_quote(body, tag),
        grants_on(&format!("{function}({types})"))
    )
}

/// `FROM <members table> AS m WHERE <group_test>m.<user> = <caller>[ AND <role test>]`: the rows
/// of the caller's own memberships, which both functions read.
fn caller_rows(schema: &str, members: &Members<'_>, group_test: &str) -> String {
    format!(
        "FROM {table} AS m\n  WHERE {group_test}m.{user} = {caller}{role}",
        table = quote_qualified(schema, members.table()),
        user = quote_ident(&members.membership.user),
        caller = caller(),
        role = role_condition(members),
    )
}

/// `_supatype.groups_of_<table>(min_role)`: the groups the caller belongs to, at `min_role` or above.
fn groups_function_sql(schema: &str, members: &Members<'_>, key: &str) -> String {
    let group = quote_ident(&members.membership.group);
    let rows = caller_rows(schema, members, "");
    definer_function(
        &format!(
            "{}(min_role text DEFAULT NULL)",
            groups_function_name(members.table())
        ),
        "text",
        &format!("SETOF {key}"),
        &format!("\n  SELECT m.{group} {rows}\n"),
        "groups",
    )
}

/// `_supatype.is_member_of_<table>(group_id, min_role)`: whether the caller belongs to one group, for a
/// hand-written function to ask in one line.
fn check_function_sql(schema: &str, members: &Members<'_>, key: &str) -> String {
    let group = quote_ident(&members.membership.group);
    let rows = caller_rows(schema, members, &format!("m.{group} = group_id AND "));
    definer_function(
        &format!(
            "{}(group_id {key}, min_role text DEFAULT NULL)",
            check_function_name(members.table())
        ),
        &format!("{key}, text"),
        "boolean",
        &format!("\n  SELECT EXISTS (SELECT 1 {rows})\n"),
        "check",
    )
}

/// The policy expression for `MemberOf<column, min_role, table>` on `model`.
///
/// `FALSE` when the members model cannot be found, which validation refuses first: an AST that
/// reaches here without it is hand-written, and a rule that cannot be read denies.
pub fn policy_expr(
    ast: &SchemaAst,
    model: &ModelAst,
    column: &str,
    min_role: Option<&str>,
    table: Option<&str>,
) -> String {
    let Ok(members) = membership::resolve(ast, table) else {
        return "FALSE".to_string();
    };
    // Qualified with the model's own table, as `Rows` membership is: the column then cannot bind
    // to a same-named one inside a subquery the expression is later placed in.
    let own = format!(
        "{}.{}",
        quote_ident(crate::parser::accessors::db_table_name(model)),
        quote_ident(column)
    );
    let function = quote_qualified(CLAIMS_SCHEMA, &groups_function_name(members.table()));
    let argument = min_role.map(quote_literal).unwrap_or_default();
    format!("{own} = ANY (ARRAY(SELECT {function}({argument})))")
}
