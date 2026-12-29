//! The policies that keep a tenanted model's rows inside their tenant.
//!
//! **Why restrictive policies.** Postgres ORs permissive policies and ANDs restrictive ones onto
//! the result. The model's own rules stay permissive and decide who may do what; these four, one
//! per command, then admit only the rows whose tenant is the caller's. A rule can never forget the
//! tenant condition, because no rule carries it.
//!
//! **Who passes regardless of tenant.** The service role, which server code, webhooks and
//! integration syncs write every tenant's rows through (it is `BYPASSRLS` on tier 1, and under
//! tier 2 the `api` views run as their owner, so the claim is what tells). And a Studio request,
//! which already sees every row by Studio's own policies, while no field rule is being evaluated:
//! a Studio reader for reads, a Studio editor for writes, exactly as `rls::studio_policy_sql`
//! admits them. Without that, Studio would show an empty table to everyone without a tenant.

use crate::generator::sql::rls::{
    access_rule_to_expr, outside_rule_sql, studio_reader_sql, studio_writer_sql, AUTH_ROLE,
};
use crate::parser::ast::{ModelAst, SchemaAst};
use crate::parser::tenancy;
use crate::sql_quote::{do_block, quote_ident, quote_literal, quote_qualified};

/// The four tenant policies: `(suffix, pg_policy.polcmd)`.
pub const TENANT_POLICIES: [(&str, &str); 4] = [
    ("tenant_select", "r"),
    ("tenant_insert", "a"),
    ("tenant_update", "w"),
    ("tenant_delete", "d"),
];

/// The tenant admission expression for `command` (`r`, `a`, `w` or `d`) on a tenanted `model`:
/// the caller's tenant matches the row, or the caller is the service role, or a Studio request
/// outside a field rule admits it. `None` when the model is not tenanted.
///
/// One helper for the restrictive policies and the row read predicate, so `can_read` answers
/// what the policy enforces. A missing claim makes the comparison NULL, which admits nothing
/// unless an exemption holds, exactly as in the policy.
pub(crate) fn admission_sql(
    ast: &SchemaAst,
    model: &ModelAst,
    schema: &str,
    command: &str,
) -> Option<String> {
    let tenancy = tenancy::of(model)?;
    let same = access_rule_to_expr(ast, model, &tenancy::same_tenant_rule(tenancy), schema);
    let studio = if command == "r" {
        studio_reader_sql()
    } else {
        studio_writer_sql()
    };
    Some(format!(
        "({same})\n    OR {AUTH_ROLE} = 'service_role'\n    OR ({studio} AND {})",
        outside_rule_sql()
    ))
}

/// The `CREATE POLICY` for one of [`TENANT_POLICIES`], given as its `(suffix, command)`, on a
/// tenanted `model`, or `None` when the model is not tenanted.
pub fn policy_sql(
    ast: &SchemaAst,
    model: &ModelAst,
    schema: &str,
    (suffix, command): (&str, &str),
) -> Option<String> {
    let admits = admission_sql(ast, model, schema, command)?;
    let clauses = match command {
        "r" => format!("FOR SELECT USING (\n    {admits}\n  )"),
        "a" => format!("FOR INSERT WITH CHECK (\n    {admits}\n  )"),
        "w" => format!("FOR UPDATE USING (\n    {admits}\n  ) WITH CHECK (\n    {admits}\n  )"),
        _ => format!("FOR DELETE USING (\n    {admits}\n  )"),
    };
    let table = model.table_name();
    Some(format!(
        "CREATE POLICY {} ON {}\nAS RESTRICTIVE {clauses};",
        quote_ident(&crate::managed::policy_name(table, suffix)),
        quote_qualified(schema, table)
    ))
}

/// The warning a push gives when a table that already exists becomes tenanted.
pub fn existing_rows_warning(table: &str, column: &str) -> String {
    format!(
        "Table \"{table}\" is now tenanted. Rows it already holds get no \"{column}\", so no API \
         caller can see them until you set it (the service role still can). Once every row has \
         one, the next push makes \"{column}\" required."
    )
}

/// `column` made `NOT NULL` once no row of `table` lacks a tenant, and a warning instead while
/// some do. A table that becomes tenanted keeps its rows: they stay hidden from every API caller
/// until their tenant is set, rather than the push failing or guessing one.
///
/// The `ALTER` runs through `EXECUTE`, so the online `SET NOT NULL` rewrite (LK7), which looks for
/// the bare statement, leaves this one alone.
pub fn require_when_filled_sql(schema: &str, table: &str, column: &str) -> String {
    let target = quote_qualified(schema, table);
    let alter = format!(
        "ALTER TABLE {target} ALTER COLUMN {} SET NOT NULL",
        quote_ident(column)
    );
    let waiting = quote_literal(&existing_rows_warning(table, column));
    do_block(
        "tenant_required",
        &format!(
            "\nDECLARE\n  missing bigint;\nBEGIN\n  \
             IF EXISTS (SELECT 1 FROM {target} WHERE {column} IS NULL) THEN\n    \
             SELECT count(*) INTO missing FROM {target} WHERE {column} IS NULL;\n    \
             RAISE WARNING '% rows have no tenant. %', missing, {waiting};\n  \
             ELSE\n    EXECUTE {};\n  END IF;\nEND\n",
            quote_literal(&alter),
            column = quote_ident(column)
        ),
    )
}

/// Every tenant policy of every tenanted model, for the standalone policy script.
pub fn generate(ast: &SchemaAst, schema: &str) -> String {
    let mut out = String::new();
    for model in &ast.models {
        for (suffix, command) in TENANT_POLICIES {
            if let Some(sql) = policy_sql(ast, model, schema, (suffix, command)) {
                out.push_str(&format!(
                    "DROP POLICY IF EXISTS {} ON {};\n{sql}\n\n",
                    quote_ident(&crate::managed::policy_name(model.table_name(), suffix)),
                    quote_qualified(schema, model.table_name())
                ));
            }
        }
    }
    out
}
