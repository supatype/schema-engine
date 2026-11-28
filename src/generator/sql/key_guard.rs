//! A record's key stays the value it was created with, for every writer.
//!
//! A key the caller types (a slug or a code with no default) is what every other table, version
//! row, preview link and URL names the record by. Changing it cascades through the relations and
//! orphans what is stored as text, or fails on a foreign key with an error that says nothing of
//! why. So the table itself refuses the change, whoever writes it: a Studio editor, the app, the
//! service role, a migration script. A model with a database-made key (a uuid default, a sequence,
//! an identity column) has nothing to guard here; its key is not one a caller can pick.
//!
//! One trigger per model, `BEFORE UPDATE OF` the typed key columns, entered only when one of them
//! really differs from the stored value, so a save that sends the whole record back unchanged
//! still works. The refusal is SQLSTATE `P0001`, which PostgREST answers with a 400, naming the
//! columns, and carrying what to do instead.

use crate::parser::accessors::typed_key_columns;
use crate::parser::ast::ModelAst;
use crate::sql_quote::{quote_ident, quote_literal};

/// One model's typed key columns, in the order the schema declares them.
#[derive(Debug, Clone)]
pub struct KeyGuard {
    columns: Vec<String>,
}

impl KeyGuard {
    /// The guard `model` needs, or `None` when its key is made by the database.
    pub fn of(model: &ModelAst) -> Option<Self> {
        let columns = typed_key_columns(model);
        (!columns.is_empty()).then_some(Self { columns })
    }

    /// The columns the trigger watches (`UPDATE OF`).
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    /// The trigger's `WHEN`: any of the columns differs from the stored row.
    pub fn trigger_condition(&self) -> String {
        self.columns
            .iter()
            .map(|c| format!("OLD.{q} IS DISTINCT FROM NEW.{q}", q = quote_ident(c)))
            .collect::<Vec<_>>()
            .join(" OR ")
    }

    /// The function's body: the refusal, for the table `table`.
    pub fn function_body(&self, table: &str) -> String {
        let message = quote_literal(&format!(
            "Cannot change {} on \"{table}\": it is the record's key",
            self.columns.join(", ")
        ));
        let detail = quote_literal("A record's key stays the value it was created with");
        let hint = quote_literal("Create a new record with the new value instead");
        format!(
            "\nBEGIN\n  RAISE EXCEPTION USING\n    ERRCODE = 'P0001',\n    MESSAGE = {message},\n    DETAIL = {detail},\n    HINT = {hint},\n    TABLE = {},\n    COLUMN = {};\n  RETURN NEW;\nEND;\n",
            quote_literal(table),
            quote_literal(&self.columns[0])
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn model(fields: serde_json::Value) -> ModelAst {
        let doc = json!({ "astVersion": 2, "models": [{
            "name": "Country", "fields": fields,
            "options": { "timestamps": false, "softDelete": false },
            "annotations": { "db": { "tableName": "country", "indexes": [] } }
        }]});
        crate::parser::parse(&doc.to_string())
            .expect("parses")
            .models
            .remove(0)
    }

    fn text_key(extra: serde_json::Value) -> serde_json::Value {
        let mut f = json!({ "kind": "text", "primaryKey": true, "required": true,
                            "annotations": { "db": { "pgType": "TEXT", "unique": false } } });
        if let (Some(d), Some(e)) = (f.as_object_mut(), extra.as_object()) {
            d.extend(e.clone());
        }
        f
    }

    #[test]
    fn a_typed_key_is_guarded_whether_or_not_it_is_natural() {
        for extra in [json!({}), json!({ "naturalKey": true })] {
            let m = model(json!({ "code": text_key(extra) }));
            let guard = KeyGuard::of(&m).expect("a guard");
            assert_eq!(guard.columns(), ["code"]);
        }
    }

    #[test]
    fn a_key_the_database_fills_needs_no_guard() {
        let uuid = json!({ "kind": "uuid", "primaryKey": true, "required": true,
                           "default": { "kind": "genRandomUuid" },
                           "annotations": { "db": { "pgType": "UUID", "unique": false } } });
        assert!(KeyGuard::of(&model(json!({ "id": uuid }))).is_none());
        let keyless = model(json!({ "title": { "kind": "text", "required": true,
                          "annotations": { "db": { "pgType": "TEXT", "unique": false } } } }));
        assert!(
            KeyGuard::of(&keyless).is_none(),
            "the normaliser's id is database-made"
        );
    }

    #[test]
    fn the_refusal_says_what_the_brief_says_and_names_the_table_and_column() {
        let m = model(json!({ "code": text_key(json!({})) }));
        let body = KeyGuard::of(&m).expect("a guard").function_body("country");
        assert!(body.contains("ERRCODE = 'P0001'"), "{body}");
        assert!(
            body.contains("MESSAGE = 'Cannot change code on \"country\": it is the record''s key'"),
            "{body}"
        );
        assert!(
            body.contains("DETAIL = 'A record''s key stays the value it was created with'"),
            "{body}"
        );
        assert!(
            body.contains("HINT = 'Create a new record with the new value instead'"),
            "{body}"
        );
        assert!(body.contains("TABLE = 'country'"), "{body}");
        assert!(body.contains("COLUMN = 'code'"), "{body}");
    }

    #[test]
    fn a_composite_key_names_every_column_and_watches_each() {
        let m = model(json!({ "region": text_key(json!({})), "code": text_key(json!({})) }));
        let guard = KeyGuard::of(&m).expect("a guard");
        assert_eq!(
            guard.trigger_condition(),
            "OLD.\"region\" IS DISTINCT FROM NEW.\"region\" OR OLD.\"code\" IS DISTINCT FROM NEW.\"code\""
        );
        assert!(guard
            .function_body("country")
            .contains("Cannot change region, code on"));
    }
}
