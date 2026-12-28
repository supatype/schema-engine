use crate::parser::ast::SchemaAst;
use anyhow::Result;
use serde_json::{json, Value};

/// Extra schemas PostgREST resolves unqualified names against, beyond the request schema.
///
/// `extensions` is where a Supatype database installs its extensions; `public` covers a plain
/// Postgres where `CREATE EXTENSION` without `SCHEMA` put them there instead - a column default of
/// `uuid_generate_v4()` stops resolving without it.
const EXTRA_SEARCH_PATH: &str = "public, extensions";

/// Generate PostgREST configuration from the schema.
/// PostgREST reads from the database directly but we generate
/// the schema exposure config and any custom overrides.
///
/// `schema` is the schema Supatype manages. It was a literal `"public"` here, so this endpoint
/// described a stack that did not exist for any project using `schema.pg_schema`.
pub fn generate(ast: &SchemaAst, schema: &str) -> Result<Value> {
    let tables: Vec<Value> = ast
        .models
        .iter()
        .map(|m| {
            json!({
                "schema": schema,
                "table": m.table_name(),
            })
        })
        .collect();

    let mut schemas = vec![schema];
    if !ast.topics.is_empty() {
        // The functions that guard each topic: callable at `/rpc/*` with `Content-Profile: topics`.
        schemas.push(crate::parser::topics::SCHEMA);
    }
    if !ast.queues.is_empty() {
        schemas.push(crate::parser::queues::SCHEMA);
    }

    Ok(json!({
        "db-schemas": schemas,
        "db-extra-search-path": EXTRA_SEARCH_PATH,
        "tables": tables,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exposed(document: Value) -> Value {
        let ast = crate::parser::parse(&document.to_string()).unwrap();
        generate(&ast, "public").unwrap()["db-schemas"].clone()
    }

    #[test]
    fn queues_and_topics_are_exposed_when_declared() {
        let shape = json!([{ "name": "id", "type": { "kind": "uuid" } }]);
        assert_eq!(
            exposed(json!({ "astVersion": 2, "models": [] })),
            json!(["public"])
        );
        assert_eq!(
            exposed(json!({ "astVersion": 2, "models": [],
                "queues": [{ "name": "jobs", "message": shape }] })),
            json!(["public", "queues"])
        );
        assert_eq!(
            exposed(json!({ "astVersion": 2, "models": [],
                "topics": [{ "name": "log", "event": shape }],
                "queues": [{ "name": "log", "message": shape }] })),
            json!(["public", "topics", "queues"])
        );
    }
}
