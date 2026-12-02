//! What a push asks of the database about its SQL tools, once their functions exist (Phase 15.6,
//! section 4.3).
//!
//! `BEGIN ATOMIC` makes Postgres record what a tool's body depends on, so the catalog can say
//! whether the body calls anything that writes or reaches outside the database. A tool is
//! refused for a `VOLATILE` function it calls, and for anything from `dblink`, `postgres_fdw` or
//! `pg_net` whatever its volatility (a foreign table counts: reading one leaves the database).
//! A view that is not `security_invoker` is only a warning: it does not break the tool, it
//! quietly stops the caller's row rules applying to what the tool reads through it.
//!
//! The functions of the tools are made in the push's own transaction, so a refusal here rolls the
//! whole push back.

use anyhow::{bail, Result};
use sqlx::postgres::{PgDatabaseError, PgErrorPosition};
use sqlx::{PgConnection, Row};

use crate::generator::sql::mcp_tools::{tool_at, tool_in_message, SCHEMA};
use crate::parser::ast::McpToolAst;
use crate::sql_quote::quote_qualified;

/// The extensions whose functions reach outside the database: a call is refused whatever the
/// function's volatility. `http` is pgsql-http, `wrappers` is Supabase Wrappers (its handlers).
const OUTSIDE: &[&str] = &["dblink", "postgres_fdw", "pg_net", "http", "wrappers"];

/// What the database found in a tool's dependencies.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Findings {
    /// Reasons the tool is refused, each beginning `McpTool "<name>":`.
    pub refusals: Vec<String>,
    /// Things worth saying that do not refuse it.
    pub warnings: Vec<String>,
}

/// Reads the dependencies of each of `tools` (every tool, on every push: what a tool calls can
/// change under it), and refuses the push naming every tool that could write, leave the database
/// or read as someone other than the caller. Returns the warnings.
pub async fn check(conn: &mut PgConnection, tools: &[&McpToolAst]) -> Result<Vec<String>> {
    let mut all = Findings::default();
    for tool in tools {
        let found = read(conn, tool).await?;
        all.refusals.extend(found.refusals);
        all.warnings.extend(found.warnings);
    }
    if !all.refusals.is_empty() {
        bail!("{}", all.refusals.join("\n"));
    }
    Ok(all.warnings)
}

/// A function the tool calls, as the catalog has it.
struct Called {
    name: String,
    volatility: String,
    extension: Option<String>,
    security_definer: bool,
}

async fn read(conn: &mut PgConnection, tool: &McpToolAst) -> Result<Findings> {
    let identity = format!(
        "{}({})",
        quote_qualified(SCHEMA, &tool.name),
        tool.args
            .iter()
            .map(|a| a.kind.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut findings = Findings::default();
    for called in functions_called(conn, &identity).await? {
        if let Some(refusal) = refusal(&tool.name, &called) {
            findings.refusals.push(refusal);
        }
    }
    for (relation, extension) in foreign_tables_read(conn, &identity).await? {
        findings
            .refusals
            .push(outside(&tool.name, &relation, &extension));
    }
    for view in views_read(conn, &identity).await? {
        findings.warnings.push(format!(
            "McpTool \"{}\": {view} runs as its owner, so row rules do not apply to what the tool reads through it",
            tool.name
        ));
    }
    Ok(findings)
}

fn outside(tool: &str, called: &str, extension: &str) -> String {
    format!(
        "McpTool \"{tool}\": it calls {called} from {extension}, which reaches outside this database"
    )
}

/// Why `called` stops the tool, if it does. The extension rule comes first: `net.http_post` is
/// volatile too, and leaving the database is the worse of the two.
fn refusal(tool: &str, called: &Called) -> Option<String> {
    if let Some(extension) = called.extension.as_deref().filter(|e| OUTSIDE.contains(e)) {
        return Some(outside(tool, &called.name, extension));
    }
    if called.volatility == "v" {
        return Some(format!(
            "McpTool \"{tool}\": it calls {}, which can change data. A SQL tool only reads",
            called.name
        ));
    }
    called.security_definer.then(|| {
        format!(
            "McpTool \"{tool}\": it calls {}, which runs as its owner (SECURITY DEFINER), so the caller's row rules do not apply to what it reads. A SQL tool reads as the caller",
            called.name
        )
    })
}

/// Every function the body calls, with its volatility and the extension that owns it. Read off
/// the body's parsed tree rather than `pg_depend`, which records nothing for a built-in function
/// (`nextval`, `random`): the tree names every function, operator and aggregate the query uses.
async fn functions_called(conn: &mut PgConnection, identity: &str) -> Result<Vec<Called>> {
    let rows = sqlx::query(
        "SELECT DISTINCT quote_ident(n.nspname) || '.' || quote_ident(p.proname) AS called,
                p.provolatile::text, e.extname::text, p.prosecdef
           FROM pg_proc tool
           CROSS JOIN LATERAL regexp_matches(tool.prosqlbody::text,
                  ':(?:funcid|opfuncid|aggfnoid|winfnoid) ([0-9]+)', 'g') AS m(id)
           JOIN pg_proc p ON p.oid = m.id[1]::oid
           JOIN pg_namespace n ON n.oid = p.pronamespace
           LEFT JOIN pg_depend de ON de.classid = 'pg_proc'::regclass AND de.objid = p.oid
                                 AND de.refclassid = 'pg_extension'::regclass AND de.deptype = 'e'
           LEFT JOIN pg_extension e ON e.oid = de.refobjid
          WHERE tool.oid = to_regprocedure($1)::oid
          ORDER BY 1",
    )
    .bind(identity.to_string())
    .fetch_all(&mut *conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(Called {
                name: r.try_get(0)?,
                volatility: r.try_get(1)?,
                extension: r.try_get(2)?,
                security_definer: r.try_get(3)?,
            })
        })
        .collect()
}

/// The foreign tables the body reads, whatever their wrapper, with the extension that owns the
/// wrapper (or the wrapper's own name when no extension does).
async fn foreign_tables_read(
    conn: &mut PgConnection,
    identity: &str,
) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query(
        "SELECT DISTINCT quote_ident(n.nspname) || '.' || quote_ident(c.relname),
                COALESCE(e.extname::text, w.fdwname::text)
           FROM pg_depend d
           JOIN pg_class c ON d.refclassid = 'pg_class'::regclass AND c.oid = d.refobjid
                          AND c.relkind = 'f'
           JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_foreign_table ft ON ft.ftrelid = c.oid
           JOIN pg_foreign_server s ON s.oid = ft.ftserver
           JOIN pg_foreign_data_wrapper w ON w.oid = s.srvfdw
           LEFT JOIN pg_depend de ON de.classid = 'pg_foreign_data_wrapper'::regclass
                                 AND de.objid = w.oid AND de.deptype = 'e'
                                 AND de.refclassid = 'pg_extension'::regclass
           LEFT JOIN pg_extension e ON e.oid = de.refobjid
          WHERE d.classid = 'pg_proc'::regclass AND d.objid = to_regprocedure($1)::oid
          ORDER BY 1",
    )
    .bind(identity.to_string())
    .fetch_all(&mut *conn)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get(0)?, r.try_get(1)?)))
        .collect()
}

/// The views the body reads that run as their owner, outside the engine's own layers (the `api`
/// and `draft` views are how the engine applies field rules and drafts, by design).
async fn views_read(conn: &mut PgConnection, identity: &str) -> Result<Vec<String>> {
    let rows = sqlx::query(
        "SELECT DISTINCT quote_ident(n.nspname) || '.' || quote_ident(c.relname)
           FROM pg_depend d
           JOIN pg_class c ON d.refclassid = 'pg_class'::regclass AND c.oid = d.refobjid
                          AND c.relkind IN ('v', 'm')
           JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE d.classid = 'pg_proc'::regclass AND d.objid = to_regprocedure($1)::oid
            AND n.nspname NOT IN ('api', 'draft')
            AND NOT (c.relkind = 'v' AND COALESCE(c.reloptions, '{}') && ARRAY[
                    'security_invoker=true', 'security_invoker=on', 'security_invoker=yes',
                    'security_invoker=1', 'security_invoker=t'])
          ORDER BY 1",
    )
    .bind(identity.to_string())
    .fetch_all(&mut *conn)
    .await?;
    rows.iter().map(|r| Ok(r.try_get(0)?)).collect()
}

/// A database error from the migration, said as the tool's when it is. Two ways it is: the error
/// points into the statements of one tool (a body that does not parse or names something missing),
/// or it names a tool's function as what stands in the way (a drop or change of a table or column
/// the tool reads). `script` is the migration's text, which marks where each tool's statements are.
pub fn name_the_tool(error: &sqlx::Error, script: &str) -> Option<String> {
    let pg = error
        .as_database_error()?
        .try_downcast_ref::<PgDatabaseError>()?;
    if let Some(tool) = pg
        .detail()
        .and_then(tool_in_message)
        .or_else(|| tool_in_message(pg.message()))
    {
        return Some(match pg.detail() {
            Some(detail) => format!(
                "McpTool \"{tool}\": {} ({detail}). Take what it reads out of the tool's SQL \
                 first, or remove the tool in the same push",
                pg.message()
            ),
            None => format!("McpTool \"{tool}\": {}", pg.message()),
        });
    }
    let PgErrorPosition::Original(position) = pg.position()? else {
        return None;
    };
    let offset = script.char_indices().nth(position.saturating_sub(1))?.0;
    let tool = tool_at(script, offset)?;
    Some(format!("McpTool \"{tool}\": {}", pg.message()))
}
