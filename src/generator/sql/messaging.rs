//! What topics and queues compile to in common: a schema of functions that are the only way in for
//! an API caller, a rule check over the caller's token, a validator behind a CHECK on the queue
//! table, and the grants.
//!
//! **Access is the token's, never the session's.** The functions that touch `pg_topics` are
//! `SECURITY DEFINER`, so inside them `current_user` is the owner and a rule that read it would
//! always pass. Every rule, and the service role's bypass, reads the caller's claims through
//! `_supatype.jwt_role()` and `jwt_claims()` instead (the same readers `Role<>` uses on a model).
//!
//! **Every function pins `search_path` to `pg_catalog, pg_temp`** ([`crate::function_path`]), so
//! temporary objects are searched last, and every name of ours in a body is schema-qualified.

use super::auth_functions::for_each_api_role;
use super::rls::{role_matches, AUTH_ROLE, AUTH_UID};
use super::topic_validator::validator_expr;
use crate::function_path::pinned_path;
use crate::parser::ast::{AccessRule, TopicFieldAst};
use crate::sql_quote::{do_block, dollar_quote, quote_ident, quote_literal, quote_qualified};

/// The suffix `topic.create_topic` requires on a queue table's name.
pub const QUEUE_SUFFIX: &str = "_q";

/// The caller's service role, from the token. The top-level `role` claim, which only the auth
/// server writes, and not `jwt_role()`, which prefers `app_metadata.role`.
pub const SERVICE: &str =
    "COALESCE((SELECT _supatype.jwt_claims() ->> 'role'), '') = 'service_role'";

/// Who may `EXECUTE` a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// Everyone, which is the default: a validator, the pure check a CHECK runs.
    Public,
    /// The API roles.
    Api,
    /// The service role alone.
    Service,
    /// The owner alone: an internal helper.
    Owner,
}

/// One emitted function: everything `CREATE OR REPLACE FUNCTION` needs, and the body kept apart so
/// the drift check can compare it with `pg_proc.prosrc`.
#[derive(Debug, Clone)]
pub struct SqlFunction {
    pub schema: &'static str,
    pub name: String,
    /// The declared argument list, as written.
    pub args: &'static str,
    pub returns: &'static str,
    /// The part between the return type and `AS`.
    pub attributes: &'static str,
    pub body: String,
    pub grant: Grant,
}

impl SqlFunction {
    fn qualified(&self) -> String {
        quote_qualified(self.schema, &self.name)
    }

    /// The argument types alone, for a `GRANT` or `REVOKE` signature: `text, text, uuid, int`.
    fn signature(&self) -> String {
        let types = self
            .args
            .split(',')
            .filter_map(|arg| arg.split_whitespace().nth(1))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{}({types})", self.qualified())
    }

    /// The `CREATE OR REPLACE`, then the privileges taken from `PUBLIC`: a function in a schema is
    /// executable by everyone by default, and these are for the roles named in [`grants_sql`].
    pub fn create_sql(&self) -> String {
        let create = format!(
            "CREATE OR REPLACE FUNCTION {}({})\n  RETURNS {} {} AS {};",
            self.qualified(),
            self.args,
            self.returns,
            self.attributes,
            dollar_quote(&self.body, self.schema)
        );
        if self.grant == Grant::Public {
            return create;
        }
        format!(
            "{create}\nREVOKE ALL ON FUNCTION {} FROM PUBLIC;",
            self.signature()
        )
    }
}

/// `EXECUTE` on each function the API or the service role calls, for each API role that exists.
pub fn grants_sql(tag: &str, functions: &[SqlFunction]) -> String {
    for_each_api_role(tag, |role| {
        functions
            .iter()
            .filter(|f| {
                f.grant == Grant::Api || f.grant == Grant::Service && role == "service_role"
            })
            .map(|f| format!("GRANT EXECUTE ON FUNCTION {} TO {role}", f.signature()))
            .collect()
    })
}

/// The schema, and `USAGE` on it for each API role that exists.
pub fn schema_sql(schema: &str, tag: &str) -> String {
    let quoted = quote_ident(schema);
    let usage = for_each_api_role(tag, |role| {
        vec![format!("GRANT USAGE ON SCHEMA {quoted} TO {role}")]
    });
    format!("CREATE SCHEMA IF NOT EXISTS {quoted};\n{usage}")
}

// ---------------------------------------------------------------------------------------------
// The validator and the table
// ---------------------------------------------------------------------------------------------

/// The name of the validator of the declaration with this snake case name.
pub fn validator_name(snake: &str) -> String {
    format!("{snake}_valid")
}

pub fn validator_function(
    schema: &'static str,
    snake: &str,
    fields: &[TopicFieldAst],
) -> SqlFunction {
    SqlFunction {
        schema,
        name: validator_name(snake),
        args: "value jsonb",
        returns: "boolean",
        attributes: concat!("LANGUAGE sql IMMUTABLE SET search_path = ", pinned_path!()),
        body: format!("\n  SELECT {};\n", validator_expr(fields)),
        grant: Grant::Public,
    }
}

/// The comment that marks a queue table as ours, and the CHECK that holds every producer to the
/// declared shape (added once; the validator it calls is replaced on every push).
pub struct Shape<'a> {
    pub schema: &'a str,
    pub snake: &'a str,
    /// The end of the constraint's name: `event_shape` or `message_shape`.
    pub constraint: &'a str,
    pub comment: &'a str,
    pub tag: &'a str,
}

pub fn shape_sql(shape: &Shape) -> String {
    let table = quote_qualified(shape.schema, &format!("{}{QUEUE_SUFFIX}", shape.snake));
    let constraint = format!("{}_{}", shape.snake, shape.constraint);
    let validator = quote_qualified(shape.schema, &validator_name(shape.snake));
    let comment = format!(
        "COMMENT ON TABLE {table} IS {};",
        quote_literal(shape.comment)
    );
    let body = format!(
        "\nBEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid = {}::pg_catalog.regclass AND conname = {}) THEN\n    \
         ALTER TABLE {table} ADD CONSTRAINT {} CHECK ({validator}(value));\n  END IF;\nEND\n",
        quote_literal(&table),
        quote_literal(&constraint),
        quote_ident(&constraint),
    );
    format!("{comment}\n{}", do_block(shape.tag, &body))
}

/// The statements that drop a removed declaration's validator, once its table is gone.
pub fn drop_validator_sql(schema: &str, snake: &str) -> String {
    format!(
        "DROP FUNCTION IF EXISTS {}(jsonb);",
        quote_qualified(schema, &validator_name(snake))
    )
}

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

/// A rule as a boolean expression over the caller's token. The parser has already refused every
/// node that needs a row, so those render `FALSE` here: denied, never granted.
fn rule_expr(rule: &AccessRule) -> String {
    match rule {
        AccessRule::Public => "TRUE".to_string(),
        AccessRule::Private => "FALSE".to_string(),
        AccessRule::Authenticated => format!("{AUTH_UID} IS NOT NULL"),
        AccessRule::Role { roles } => role_matches(AUTH_ROLE, roles),
        AccessRule::Any { rules } => join(rules, "OR", "FALSE"),
        AccessRule::All { rules } => join(rules, "AND", "TRUE"),
        AccessRule::Not { rule } => format!("NOT ({})", rule_expr(rule)),
        _ => "FALSE".to_string(),
    }
}

fn join(rules: &[AccessRule], op: &str, empty: &str) -> String {
    if rules.is_empty() {
        return empty.to_string();
    }
    let parts: Vec<String> = rules
        .iter()
        .map(|r| format!("({})", rule_expr(r)))
        .collect();
    parts.join(&format!(" {op} "))
}

/// A rule's verdict as `TRUE` or `FALSE`: a rule that answers unknown is a denial.
pub fn verdict(rule: &AccessRule) -> String {
    format!("COALESCE(({}), FALSE)", rule_expr(rule))
}

/// `SELECT CASE $1 WHEN ... END` over `(snake name, verdict)` arms, `FALSE` for any other name.
pub fn case_over(arms: impl Iterator<Item = (String, String)>) -> String {
    let arms: Vec<String> = arms
        .map(|(name, then)| format!("    WHEN {} THEN {then}", quote_literal(&name)))
        .collect();
    if arms.is_empty() {
        return "\n  SELECT FALSE;\n".to_string();
    }
    format!(
        "\n  SELECT COALESCE(CASE $1\n{}\n    ELSE FALSE END, FALSE);\n",
        arms.join("\n")
    )
}

/// The service role, or the verdict of the rule declared for the second argument. With no rule at
/// all there is no `WHEN`, and `CASE $2 ELSE FALSE END` is not SQL.
pub fn service_or_rules<'a>(rules: impl Iterator<Item = (&'a str, &'a AccessRule)>) -> String {
    let whens: String = rules
        .map(|(name, rule)| format!(" WHEN {} THEN {}", quote_literal(name), verdict(rule)))
        .collect();
    if whens.is_empty() {
        return format!("({SERVICE})");
    }
    format!("({SERVICE}) OR CASE $2{whens} ELSE FALSE END")
}
