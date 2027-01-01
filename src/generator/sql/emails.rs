//! The `email` schema, where the API server keeps a project's own email designs and history.
//!
//! The engine makes the schema and decides who may reach it, because the server never runs `CREATE
//! SCHEMA`. It makes no tables there and never reads what is inside: the schema is in no list the
//! introspector sweeps and has no ledger row, so nothing a push does can diff or drop it. A push
//! whose schema declares no emails renders nothing, which leaves the schema and its rows alone.

use super::auth_functions::for_each_api_role;
use crate::parser::ast::SchemaAst;
use crate::sql_quote::{do_block, quote_ident, quote_literal};
use anyhow::{bail, Result};

/// The schema's name.
pub const SCHEMA: &str = "email";

/// The schema's comment, which says a push made it. A schema called `email` without it is someone
/// else's.
const MARKER: &str = "supatype:emails";

/// The login the server connects as on a self-host stack. Where it connects as another role, that
/// role is the one the engine pushes as, and so owns the schema it makes.
const SERVER_ROLE: &str = "supatype_admin";

/// Everything a push re-asserts for emails, or nothing when the schema declares none. `schema` is
/// the project schema, which cannot be [`SCHEMA`] too.
pub fn generate(ast: &SchemaAst, schema: &str) -> Result<String> {
    if ast.emails.is_empty() {
        return Ok(String::new());
    }
    if schema == SCHEMA {
        bail!(
            "This project declares emails and its pg_schema is \"{SCHEMA}\". Supatype keeps email \
             designs in a schema of that name, closed to the API, so the two cannot share it: set \
             pg_schema to another schema, or remove the emails."
        );
    }
    Ok([create_sql(), closed_sql(), server_grant_sql()].join("\n"))
}

/// Creates the schema and marks it, or refuses the push when one is there that a push did not make.
fn create_sql() -> String {
    let quoted = quote_ident(SCHEMA);
    let refusal = format!(
        "schema \"{SCHEMA}\" already exists and Supatype did not make it, so this push will not \
         take it over: rename it, or remove the emails from your schema. To hand it to Supatype, \
         run COMMENT ON SCHEMA {quoted} IS '{MARKER}'"
    );
    do_block(
        "emails_schema",
        &format!(
            "\nDECLARE\n  found oid := (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = {name});\n\
             BEGIN\n  IF found IS NULL THEN\n    CREATE SCHEMA {quoted};\n    \
             COMMENT ON SCHEMA {quoted} IS {marker};\n  \
             ELSIF pg_catalog.obj_description(found, 'pg_namespace') IS DISTINCT FROM {marker} THEN\n    \
             RAISE EXCEPTION USING MESSAGE = {message};\n  END IF;\nEND\n",
            name = quote_literal(SCHEMA),
            marker = quote_literal(MARKER),
            message = quote_literal(&refusal),
        ),
    )
}

/// Nothing for `PUBLIC` or a signed-in or anonymous caller.
fn closed_sql() -> String {
    let quoted = quote_ident(SCHEMA);
    let api_roles = for_each_api_role("emails_schema_closed", |role| {
        if role == "service_role" {
            return Vec::new();
        }
        vec![format!("REVOKE ALL ON SCHEMA {quoted} FROM {role}")]
    });
    format!("REVOKE ALL ON SCHEMA {quoted} FROM PUBLIC;\n{api_roles}")
}

fn server_grant_sql() -> String {
    let quoted = quote_ident(SCHEMA);
    do_block(
        "emails_schema_server",
        &format!(
            "\nBEGIN\n  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {role}) THEN\n    \
             GRANT USAGE, CREATE ON SCHEMA {quoted} TO {SERVER_ROLE};\n  END IF;\nEND\n",
            role = quote_literal(SERVER_ROLE),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ast(emails: serde_json::Value) -> SchemaAst {
        let mut doc = json!({ "astVersion": 2, "models": [] });
        if !emails.is_null() {
            doc["emails"] = emails;
        }
        crate::parser::parse(&doc.to_string()).expect("parses")
    }

    fn migration(ast: &SchemaAst) -> String {
        crate::push::fresh_migration(ast, "public", false)
            .expect("renders")
            .up_script()
    }

    #[test]
    fn no_emails_render_nothing_and_leave_every_script_as_it_was() {
        let absent = ast(serde_json::Value::Null);
        assert_eq!(generate(&absent, "public").unwrap(), "");
        assert_eq!(generate(&ast(json!([])), SCHEMA).unwrap(), "");
        let with = migration(&ast(json!(["booking-confirmed"])));
        let block = generate(&ast(json!(["booking-confirmed"])), "public").unwrap();
        let header = "-- Emails: the schema the server keeps designs and history in\n";
        assert_eq!(
            with.replace(&format!("{header}{}\n\n", block.trim()), ""),
            migration(&absent)
        );
    }

    #[test]
    fn the_script_makes_no_table_and_drops_nothing() {
        let sql = generate(&ast(json!(["booking-confirmed"])), "public").unwrap();
        assert!(sql.contains("CREATE SCHEMA \"email\";"), "{sql}");
        assert!(!sql.contains("DROP") && !sql.contains("TABLE"), "{sql}");
        assert!(!sql.contains("booking-confirmed"), "a name reached SQL");
    }

    #[test]
    fn a_project_schema_of_the_same_name_is_refused() {
        let err = generate(&ast(json!(["a"])), SCHEMA).expect_err("refused");
        assert!(err.to_string().contains("pg_schema"), "{err}");
    }

    #[test]
    fn the_stored_snapshot_keeps_the_names_and_says_nothing_when_there_are_none() {
        let stored = crate::parser::v2::serialize_schema(&ast(json!(["a"])));
        assert_eq!(stored["emails"], json!(["a"]));
        let none = crate::parser::v2::serialize_schema(&ast(serde_json::Value::Null));
        assert!(none.get("emails").is_none(), "{none}");
    }
}
