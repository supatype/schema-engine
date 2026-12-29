pub mod accessors;
pub mod annotations;
pub mod ast;
pub mod blocks;
pub mod channels;
pub mod column_names;
pub mod identifiers;
pub mod mcp_tools;
pub mod membership;
pub mod messaging;
pub mod normaliser;
pub mod owner_rules;
pub mod pg_types;
pub mod queues;
pub mod relation_columns;
pub mod resolver;
pub mod table_names;
pub mod tenancy;
pub mod topics;
pub mod v2;
pub mod validator;

use anyhow::Result;
use ast::SchemaAst;

pub fn parse(input: &str) -> Result<SchemaAst> {
    let value: serde_json::Value =
        serde_json::from_str(input).map_err(|e| anyhow::anyhow!("Invalid schema AST JSON: {e}"))?;
    let raw = v2::deserialize_schema(&value)?;
    let tenanted = tenancy::apply(raw)?;
    let validated = validator::validate(tenanted)?;
    let resolved = resolver::resolve(validated)?;
    let keyed = normaliser::give_every_model_a_key(resolved);
    let linked = relation_columns::resolve(keyed)?;
    table_names::keep_as_postgres_does(normaliser::keep_names_and_defaults(linked))
}
