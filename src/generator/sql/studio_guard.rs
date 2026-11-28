//! What a Studio editor may not write: the columns that say whose a row is and when and how it was
//! made, enforced by one trigger per model on the table itself.
//!
//! Studio mode skips the app's row rules (`rls::studio_policy_sql`), so without this an editor could
//! hand a record to another user or rewrite when it was created. The gateway used to guard these
//! columns on the proxy, which saw only the REST shapes and RPC names it was taught; on the table
//! the rule meets every write path: REST, any RPC, GraphQL, upserts, bulk inserts and publishing.
//!
//! The trigger runs only for a request carrying the gateway-signed Studio `write` claim, through
//! its `WHEN`, so an app user, the service role, a migration or the scheduler never enters it.
//!
//! * **On create** an owner column takes the caller's id, and a key or timestamp the database fills
//!   is filled by the database again, whatever was sent. A key the caller types (a slug with no
//!   default) is not the database's, so it passes here; the key guard (`key_guard`) covers it,
//!   on update, for every writer.
//! * **On update** a real change to any of them is refused with SQLSTATE `P0001`, which PostgREST
//!   answers with a 400, naming the columns. A value equal to the stored one passes, so a save that
//!   sends back the whole record it loaded still works. `updated_at` is left to `set_updated_at`.
//! * **An upsert** that meets a stored record is an update of it: the insert half leaves the row as
//!   sent when its key is stored, and the update half compares it with the stored row.

use super::auth_functions::CLAIMS_SCHEMA;
use super::guard_raise::GuardRefusal;
use super::rls::STUDIO_CLAIM;
use crate::parser::accessors::{is_primary_key, never_written, owns_sequence};
use crate::parser::ast::{declared_default, DefaultValueAst, FieldAst, ModelAst, SchemaAst};
use crate::parser::normaliser::{owner_fields, CALLER_ID_DEFAULT};
use crate::sql_quote::{quote_ident, quote_literal, quote_qualified};

/// The key the stored schema snapshot carries, at its root, once the database enforces these
/// columns. The gateway reads it to stand its own proxy check down for the project.
pub const SNAPSHOT_MARKER: &str = "studioWriteGuard";

/// [`SNAPSHOT_MARKER`]'s value.
pub const SNAPSHOT_MARKER_VALUE: &str = "database";

/// The schema snapshot a push stores, with [`SNAPSHOT_MARKER`] set at its root.
pub fn stored_snapshot(ast: &SchemaAst) -> serde_json::Result<serde_json::Value> {
    let mut snapshot = serde_json::to_value(ast)?;
    if let Some(root) = snapshot.as_object_mut() {
        root.insert(
            SNAPSHOT_MARKER.to_string(),
            serde_json::Value::String(SNAPSHOT_MARKER_VALUE.to_string()),
        );
    }
    Ok(snapshot)
}

/// The trigger's `WHEN`: the request carries the Studio `write` claim.
pub fn trigger_condition() -> String {
    format!(
        "{CLAIMS_SCHEMA}.jwt_claim_text({}) = 'write'",
        quote_literal(STUDIO_CLAIM)
    )
}

/// How the database fills a column a Studio create may not choose.
#[derive(Debug, Clone, PartialEq)]
enum Fill {
    /// The column default, re-evaluated.
    Default(String),
    /// The next value of the column's own sequence (a serial or identity column).
    Sequence,
    /// A value the database supplies in a way the schema does not state (a `ServerDefault` column
    /// whose default is the project's own): kept as stored on update, left as sent on create.
    Kept,
}

/// One model's protected columns.
#[derive(Debug, Clone)]
pub struct StudioGuard {
    /// The columns saying whose the row is: set to the caller's id on create.
    owners: Vec<String>,
    /// The key and the timestamps the database fills, with how.
    filled: Vec<(String, Fill)>,
    /// The primary key columns, to tell an upsert meeting a stored record from a create.
    key: Vec<String>,
}

impl StudioGuard {
    /// The guard `model` needs, or `None` when it has nothing to protect.
    pub fn of(model: &ModelAst) -> Option<Self> {
        let owners = owner_fields(model);
        let mut filled: Vec<(String, Fill)> = Vec::new();
        let mut key = Vec::new();
        for (name, field) in &model.fields {
            if is_primary_key(field) {
                key.push(name.clone());
            }
            if owners.contains(name) {
                continue;
            }
            if let Some(fill) = database_fill(name, field) {
                filled.push((name.clone(), fill));
            }
        }
        if let Some(created) = option_created_at(model) {
            filled.push(created);
        }
        filled.sort_by(|a, b| a.0.cmp(&b.0));
        (!owners.is_empty() || !filled.is_empty()).then_some(Self {
            owners,
            filled,
            key,
        })
    }

    /// Every protected column, sorted: what a Studio draft may not change either.
    pub fn columns(&self) -> Vec<String> {
        let mut out: Vec<String> = self.owners.clone();
        out.extend(self.filled.iter().map(|(c, _)| c.clone()));
        out.sort();
        out.dedup();
        out
    }

    /// The trigger function's body, for the table `schema.table`.
    pub fn function_body(&self, schema: &str, table: &str) -> String {
        format!(
            "\nDECLARE\n  changed text[] := ARRAY[]::text[];\nBEGIN\n  IF TG_OP = 'INSERT' THEN\n{}{}    RETURN NEW;\n  END IF;\n{}{}  RETURN NEW;\nEND;\n",
            self.stored_key_check(schema, table),
            self.create_assignments(),
            self.update_comparisons(),
            self.refusal(table),
        )
    }

    /// An insert whose key is already stored is the insert half of an upsert meeting that record
    /// (or a duplicate the key refuses): left as sent, so the update half judges it as an update.
    fn stored_key_check(&self, schema: &str, table: &str) -> String {
        if self.key.is_empty() {
            return String::new();
        }
        let matches = self
            .key
            .iter()
            .map(|c| format!("stored.{q} = NEW.{q}", q = quote_ident(c)))
            .collect::<Vec<_>>()
            .join(" AND ");
        format!(
            "    IF EXISTS (SELECT 1 FROM {} AS stored WHERE {matches}) THEN\n      RETURN NEW;\n    END IF;\n",
            quote_qualified(schema, table)
        )
    }

    fn create_assignments(&self) -> String {
        let owners = self
            .owners
            .iter()
            .map(|c| format!("    NEW.{} := {CALLER_ID_DEFAULT};\n", quote_ident(c)));
        let filled = self.filled.iter().filter_map(|(c, fill)| {
            let value = match fill {
                Fill::Kept => return None,
                Fill::Default(expr) => expr.clone(),
                Fill::Sequence => format!(
                    "pg_catalog.nextval(pg_catalog.pg_get_serial_sequence(pg_catalog.format('%I.%I', TG_TABLE_SCHEMA, TG_TABLE_NAME), {}))",
                    quote_literal(c)
                ),
            };
            Some(format!("    NEW.{} := {value};\n", quote_ident(c)))
        });
        owners.chain(filled).collect()
    }

    fn update_comparisons(&self) -> String {
        self.columns()
            .iter()
            .map(|c| {
                format!(
                    "  IF NEW.{q} IS DISTINCT FROM OLD.{q} THEN\n    changed := changed || {lit}::text;\n  END IF;\n",
                    q = quote_ident(c),
                    lit = quote_literal(c)
                )
            })
            .collect()
    }

    /// The refusal of an update that changed any of them, naming each, as the gateway's proxy
    /// check named them.
    fn refusal(&self, table: &str) -> String {
        let suffix = quote_literal(&format!(
            " on \"{table}\": it is set by the database or by who created the record"
        ));
        let detail = quote_literal(&format!(
            "Studio keeps these columns as stored: {}",
            self.columns().join(", ")
        ));
        let hint = quote_literal(
            "Send the stored value or leave the column out, or use elevated mode if your role allows it",
        );
        let refusal = GuardRefusal {
            message: format!(
                "'Studio cannot change ' || array_to_string(changed, ', ') || {suffix}"
            ),
            detail,
            hint,
            table: quote_literal(table),
            column: "changed[1]".to_string(),
        };
        format!(
            "  IF cardinality(changed) > 0 THEN\n{}  END IF;\n",
            refusal.raise_sql("    ")
        )
    }
}

/// How the database fills `field`, when it does and a Studio editor may not choose it: a primary
/// key with a default or a sequence, a timestamp the database stamps, or a server-generated column
/// (`ServerDefault`, the audit timestamps). A column no caller can
/// write at all (generated, or an always-identity) is Postgres's to refuse, and `updated_at` is
/// `set_updated_at`'s.
fn database_fill(name: &str, field: &FieldAst) -> Option<Fill> {
    if never_written(field) || matches!(name, "updated_at" | "updatedAt") {
        return None;
    }
    let fill = if owns_sequence(field) {
        Some(Fill::Sequence)
    } else {
        declared_default(field).map(|d| Fill::Default(super::migration::render_default(d)))
    };
    let stamped =
        is_timestamp(field) && matches!(declared_default(field), Some(DefaultValueAst::Now));
    let server_generated =
        crate::parser::ast::scalar_of(field).is_some_and(|f| f.annotations.db.server_generated);
    if server_generated && !is_primary_key(field) {
        return Some(fill.unwrap_or(Fill::Kept));
    }
    (is_primary_key(field) || stamped).then_some(fill).flatten()
}

fn is_timestamp(field: &FieldAst) -> bool {
    matches!(
        field,
        FieldAst::Datetime(_) | FieldAst::Date(_) | FieldAst::Timestamp(_)
    )
}

/// `created_at` as the `timestamps` option or field adds it, when no field of the model declares the
/// column itself.
fn option_created_at(model: &ModelAst) -> Option<(String, Fill)> {
    let asks = model.options.timestamps
        || model
            .fields
            .values()
            .any(|f| matches!(f, FieldAst::Timestamps));
    let declared =
        model.fields.contains_key("created_at") || model.fields.contains_key("createdAt");
    (asks && !declared).then(|| ("created_at".to_string(), Fill::Default("NOW()".to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn model(fields: serde_json::Value, timestamps: bool) -> ModelAst {
        let doc = json!({ "astVersion": 2, "models": [{
            "name": "Todo", "fields": fields,
            "options": { "timestamps": timestamps, "softDelete": false },
            "annotations": { "db": { "tableName": "todo", "indexes": [] },
                             "platform": { "access": { "create": { "type": "any", "rules": [
                                 { "type": "role", "roles": ["admin"] },
                                 { "type": "owner", "field": "created_by" } ] } } } }
        }]});
        crate::parser::parse(&doc.to_string())
            .expect("parses")
            .models
            .remove(0)
    }

    fn db(extra: serde_json::Value) -> serde_json::Value {
        let mut db = json!({ "pgType": "TEXT", "unique": false });
        if let (Some(d), Some(e)) = (db.as_object_mut(), extra.as_object()) {
            d.extend(e.clone());
        }
        db
    }

    /// The gateway's classification, field for field: an owner the create rule names, the
    /// generated key, the stamped and server-generated columns; not an assignee, a plain uuid,
    /// a column nothing fills, `updated_at` or a generated column.
    #[test]
    fn it_protects_what_the_proxy_protected() {
        let todo = model(
            json!({
                "id": { "kind": "uuid", "primaryKey": true, "required": true,
                        "default": { "kind": "genRandomUuid" }, "annotations": { "db": db(json!({})) } },
                "created_by": { "kind": "uuid", "required": false,
                                "annotations": { "db": db(json!({ "authUserId": true })) } },
                "assignee": { "kind": "uuid", "required": false,
                              "annotations": { "db": db(json!({ "authUserId": true })) } },
                "stamped_at": { "kind": "datetime", "required": false, "default": { "kind": "now" },
                                "annotations": { "db": db(json!({})) } },
                "ref": { "kind": "text", "required": false,
                         "annotations": { "db": db(json!({ "serverGenerated": true })) } },
                "due": { "kind": "datetime", "required": false, "annotations": { "db": db(json!({})) } }
            }),
            true,
        );
        let guard = StudioGuard::of(&todo).expect("a guard");
        assert_eq!(
            guard.columns(),
            ["created_at", "created_by", "id", "ref", "stamped_at"]
        );
        let body = guard.function_body("public", "todo");
        assert!(
            body.contains("NEW.\"created_by\" := _supatype.jwt_uid();"),
            "{body}"
        );
        assert!(body.contains("NEW.\"id\" := gen_random_uuid();"), "{body}");
        assert!(body.contains("NEW.\"created_at\" := NOW();"), "{body}");
        assert!(
            !body.contains("NEW.\"ref\" :="),
            "a column with no stated fill is left as sent: {body}"
        );
        assert!(
            body.contains("IF NEW.\"ref\" IS DISTINCT FROM OLD.\"ref\""),
            "{body}"
        );
        assert!(body.contains("WHERE stored.\"id\" = NEW.\"id\""), "{body}");
        assert!(body.contains("ERRCODE = 'P0001'"), "{body}");
    }

    /// A key the caller types is not the database's to fill, so it is not this guard's: the key
    /// guard (`key_guard`) refuses a change to it for every writer, Studio included. A model with
    /// nothing else to protect gets no Studio guard at all.
    #[test]
    fn a_typed_key_alone_needs_no_guard() {
        let page = model(
            json!({ "slug": { "kind": "text", "primaryKey": true, "required": true,
                              "annotations": { "db": db(json!({})) } },
                    // Named by the owner rule, but no auth user id, so not an owner column.
                    "created_by": { "kind": "uuid", "required": false,
                                    "annotations": { "db": db(json!({})) } } }),
            false,
        );
        assert!(StudioGuard::of(&page).is_none());
    }

    #[test]
    fn the_stored_snapshot_is_marked() {
        let doc = json!({ "astVersion": 2, "models": [] });
        let ast = crate::parser::parse(&doc.to_string()).expect("parses");
        let snapshot = stored_snapshot(&ast).expect("serializes");
        assert_eq!(snapshot[SNAPSHOT_MARKER], SNAPSHOT_MARKER_VALUE);
    }
}
