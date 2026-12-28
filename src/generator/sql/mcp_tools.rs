//! SQL tools: the `supatype_mcp` schema and one function Supatype owns per tool (Phase 15.6,
//! section 4.3).
//!
//! A tool's query is wrapped, not rewritten:
//!
//! ```sql
//! CREATE OR REPLACE FUNCTION supatype_mcp.entity_impact(entity_id uuid)
//!   RETURNS SETOF jsonb
//!   LANGUAGE sql STABLE SECURITY INVOKER PARALLEL SAFE
//!   SET search_path = pg_catalog, pg_temp
//! BEGIN ATOMIC
//!   SELECT to_jsonb(r) FROM ( <the query> ) r;
//! END;
//! ```
//!
//! `STABLE` makes Postgres refuse a data-modifying statement when the function is created;
//! `SECURITY INVOKER` runs the query as the caller, under their row rules; `BEGIN ATOMIC` makes
//! Postgres parse the body now and record what it reads, so a bad body fails the push and a drop
//! of a column it reads is refused instead of silently breaking the tool. The schema is not one
//! PostgREST serves, so only the gateway's route reaches the functions.

use crate::function_path::PINNED_PATH;
use anyhow::Result;

use crate::desired::identity::function_key;
use crate::parser::ast::McpToolAst;
use crate::parser::mcp_tools::body_of;
use crate::sql_quote::{quote_ident, quote_qualified};

/// The schema every SQL tool's function lives in.
pub const SCHEMA: &str = "supatype_mcp";

/// The one role that may call a tool's function: the signed-in user's.
pub const CALLER_ROLE: &str = "authenticated";

/// `CREATE SCHEMA`, and who may use it: nobody by default, the signed-in role by grant.
pub fn schema_sql() -> String {
    let schema = quote_ident(SCHEMA);
    format!(
        "CREATE SCHEMA IF NOT EXISTS {schema};\n\
         REVOKE ALL ON SCHEMA {schema} FROM PUBLIC;\n\
         GRANT USAGE ON SCHEMA {schema} TO {CALLER_ROLE};"
    )
}

/// `entity_id uuid, since timestamptz`: the arguments as the function declares them.
fn declared_args(tool: &McpToolAst) -> String {
    tool.args
        .iter()
        .map(|a| format!("{} {}", quote_ident(&a.name), a.kind))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `entity_impact(uuid)`: the identity the ledger keys the function by.
pub fn key_name(tool: &McpToolAst) -> String {
    function_key(&tool.name, &declared_args(tool))
}

/// The argument types alone, for the `REVOKE` and `GRANT`, which name a function by its types.
fn type_list(tool: &McpToolAst) -> String {
    tool.args
        .iter()
        .map(|a| a.kind.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The statement up to the body: what the catalog reports for the function's own clauses.
pub fn header_sql(tool: &McpToolAst) -> String {
    format!(
        "CREATE OR REPLACE FUNCTION {}({})\n  \
         RETURNS SETOF jsonb\n  \
         LANGUAGE sql STABLE SECURITY INVOKER PARALLEL SAFE\n  \
         SET search_path = {PINNED_PATH}",
        quote_qualified(SCHEMA, &tool.name),
        declared_args(tool)
    )
}

/// The function, and who may call it. A comment names the tool first, which is how a failure in
/// the body is told apart from the others in the same migration.
pub fn function_sql(tool: &McpToolAst) -> Result<String> {
    let body = body_of(tool)?;
    let function = format!(
        "{}({})",
        quote_qualified(SCHEMA, &tool.name),
        type_list(tool)
    );
    Ok(format!(
        "{marker}\n{header}\nBEGIN ATOMIC\n  SELECT to_jsonb(r) FROM (\n{body}\n  ) r;\nEND;\n\
         REVOKE ALL ON FUNCTION {function} FROM PUBLIC;\n\
         GRANT EXECUTE ON FUNCTION {function} TO {CALLER_ROLE};",
        marker = marker(&tool.name),
        header = header_sql(tool),
    ))
}

/// The comment that heads a tool's statements in a migration.
pub fn marker(name: &str) -> String {
    format!("-- McpTool \"{name}\"")
}

/// The tool a migration's statement text belongs to, found from the last marker before `offset`.
pub fn tool_at(script: &str, offset: usize) -> Option<String> {
    let before = script.get(..offset.min(script.len()))?;
    let at = before.rfind("-- McpTool \"")?;
    // Past the tool's own `GRANT`, the statement is some other object's.
    let ends = script[at..].find("\nGRANT EXECUTE ON FUNCTION")? + at;
    let ends = script[ends + 1..]
        .find('\n')
        .map_or(script.len(), |n| ends + 1 + n);
    if offset > ends {
        return None;
    }
    let rest = &before[at + "-- McpTool \"".len()..];
    Some(rest[..rest.find('"')?].to_string())
}

/// The tool a function in `supatype_mcp` belongs to, from a `function schema.name(args)` the
/// database names in an error.
pub fn tool_in_message(message: &str) -> Option<String> {
    let prefix = format!("function {SCHEMA}.");
    let at = message.find(&prefix)? + prefix.len();
    let rest = &message[at..];
    let end = rest.find('(')?;
    Some(rest[..end].trim_matches('"').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::ast::McpToolArgAst;

    fn tool() -> McpToolAst {
        McpToolAst {
            name: "entity_impact".into(),
            args: vec![McpToolArgAst {
                name: "entity_id".into(),
                kind: "uuid".into(),
            }],
            sql: "select t.id from public.task t where t.entity_id = entity_impact.entity_id;"
                .into(),
        }
    }

    #[test]
    fn the_function_is_the_one_the_spec_shows() {
        let sql = function_sql(&tool()).unwrap();
        for part in [
            "CREATE OR REPLACE FUNCTION \"supatype_mcp\".\"entity_impact\"(\"entity_id\" uuid)",
            "RETURNS SETOF jsonb",
            "LANGUAGE sql STABLE SECURITY INVOKER PARALLEL SAFE",
            "SET search_path = pg_catalog, pg_temp",
            "BEGIN ATOMIC\n  SELECT to_jsonb(r) FROM (\nselect t.id from public.task t where t.entity_id = entity_impact.entity_id\n  ) r;\nEND;",
            "REVOKE ALL ON FUNCTION \"supatype_mcp\".\"entity_impact\"(uuid) FROM PUBLIC;",
            "GRANT EXECUTE ON FUNCTION \"supatype_mcp\".\"entity_impact\"(uuid) TO authenticated;",
        ] {
            assert!(sql.contains(part), "missing {part:?} in\n{sql}");
        }
    }

    #[test]
    fn a_tool_is_keyed_by_its_name_and_argument_types() {
        assert_eq!(key_name(&tool()), "entity_impact(uuid)");
        let mut two = tool();
        two.args.push(McpToolArgAst {
            name: "since".into(),
            kind: "timestamptz".into(),
        });
        assert_eq!(
            key_name(&two),
            "entity_impact(uuid, timestamp with time zone)"
        );
    }

    #[test]
    fn a_failing_statement_is_traced_to_its_tool() {
        let a = function_sql(&tool()).unwrap();
        let script = format!("select 1;\n{a}\nselect 2;");
        let at = script.find("SELECT to_jsonb").unwrap();
        assert_eq!(tool_at(&script, at).as_deref(), Some("entity_impact"));
        assert_eq!(tool_at(&script, 3), None);
    }

    #[test]
    fn the_database_names_the_function_a_drop_would_break() {
        assert_eq!(
            tool_in_message("function supatype_mcp.entity_impact(uuid) depends on table task")
                .as_deref(),
            Some("entity_impact")
        );
        assert_eq!(tool_in_message("table x depends on y"), None);
    }
}
