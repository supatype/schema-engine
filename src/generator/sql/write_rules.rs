//! Write rules: columns fixed once a row exists, columns that record who wrote the row, and link
//! columns a child takes from its parent (write rules plan, sections 8.2 to 8.4).
//!
//! Each is a row trigger on the model's table, so it holds for every writer: the API roles, the
//! service role, the table's owner, a nested write and a migration script alike. The stamp and the
//! inherited link are `BEFORE` triggers, named so the stamp fires first (Postgres fires a table's
//! triggers of one timing by name). The immutable check fires `AFTER` the write, on the row as
//! stored, so neither they nor any other `BEFORE` trigger can change a fixed column behind it.
//! Every function runs as the caller.
//!
//! The refusals are SQLSTATE `42501` with a JSON `DETAIL` whose `code` (`immutable_column`,
//! `inherit_mismatch`, `parent_not_visible`) is what a server maps to its answer, and `SCHEMA`,
//! `TABLE` and `COLUMN` set, so a driver reads them from the error without parsing the message.

use super::auth_functions::{CURRENT_USER_IS_SUPERUSER, JWT_ROLE_CLAIM};
use super::triggers::{ModelTrigger, TriggerFunction};
use crate::function_path::PINNED_PATH;
use crate::managed::ObjectNames;
use crate::parser::accessors::{column_names_for, relation_columns};
use crate::parser::annotations::{FieldAnnotations, FieldStamp};
use crate::parser::ast::{FieldAst, ModelAst, RelationCardinality, RelationFieldAst, SchemaAst};
use crate::sql_quote::{quote_ident, quote_literal, quote_qualified};

/// The claim reader every generated rule takes the caller's id from (`AuthUid`).
const CALLER: &str = crate::parser::normaliser::CALLER_ID_DEFAULT;

/// One column's refusal, as `RAISE EXCEPTION USING` reads it.
struct Refusal<'a> {
    code: &'a str,
    message: String,
    schema: &'a str,
    table: &'a str,
    column: &'a str,
}

impl Refusal<'_> {
    /// `{"code":..,"table":..,"column":..}`, in that order, each value a JSON string.
    fn detail(&self) -> String {
        let text = |s: &str| serde_json::Value::String(s.to_string()).to_string();
        format!(
            "{{\"code\":{},\"table\":{},\"column\":{}}}",
            text(self.code),
            text(self.table),
            text(self.column)
        )
    }

    /// The statement, indented by `indent`, ending in a newline.
    fn raise_sql(&self, indent: &str) -> String {
        format!(
            "{indent}RAISE EXCEPTION USING\n{indent}  ERRCODE = '42501',\n{indent}  MESSAGE = {},\n{indent}  DETAIL = {},\n{indent}  SCHEMA = {},\n{indent}  TABLE = {},\n{indent}  COLUMN = {};\n",
            quote_literal(&self.message),
            quote_literal(&self.detail()),
            quote_literal(self.schema),
            quote_literal(self.table),
            quote_literal(self.column),
        )
    }
}

/// `"schema.table"`, as the messages name a table.
fn table_label(schema: &str, table: &str) -> String {
    format!("\"{schema}.{table}\"")
}

/// The db annotations of a field that can carry a write rule.
fn db_annotations(field: &FieldAst) -> &FieldAnnotations {
    crate::parser::accessors::field_annotations(field)
}

// ─── Immutable ────────────────────────────────────────────────────────────────

/// The columns of `model` fixed once a row exists, in field order. A relation's are the link
/// columns it owns; a field with no column of its own has none.
pub fn immutable_columns(model: &ModelAst) -> Vec<String> {
    model
        .fields
        .iter()
        .filter(|(_, field)| db_annotations(field).db.is_immutable())
        .flat_map(|(name, field)| owned_columns(name, field))
        .collect()
}

/// The columns a field writes: a belongsTo's own link columns, or the field's column.
fn owned_columns(name: &str, field: &FieldAst) -> Vec<String> {
    match field {
        FieldAst::Relation(rel) if matches!(rel.cardinality, RelationCardinality::BelongsTo) => {
            column_names_for(name, field)
                .into_iter()
                .filter(|c| !rel.shared_columns.contains(c))
                .collect()
        }
        FieldAst::Relation(_) => Vec::new(),
        _ => column_names_for(name, field),
    }
}

/// The body refusing a change to any of `columns`, naming the first that changed.
fn immutable_body(schema: &str, table: &str, columns: &[String]) -> String {
    let checks: String = columns
        .iter()
        .map(|column| {
            let refusal = Refusal {
                code: "immutable_column",
                message: format!(
                    "column \"{column}\" of {} cannot be changed after the row is created",
                    table_label(schema, table)
                ),
                schema,
                table,
                column,
            };
            format!(
                "  IF NEW.{c} IS DISTINCT FROM OLD.{c} THEN\n{}  END IF;\n",
                refusal.raise_sql("    "),
                c = quote_ident(column)
            )
        })
        .collect();
    format!("\nBEGIN\n{checks}  RETURN NEW;\nEND;\n")
}

/// `OLD.c IS DISTINCT FROM NEW.c OR ...`, the condition the trigger is entered on.
fn any_changed(columns: &[String]) -> String {
    columns
        .iter()
        .map(|c| format!("OLD.{q} IS DISTINCT FROM NEW.{q}", q = quote_ident(c)))
        .collect::<Vec<_>>()
        .join(" OR ")
}

// ─── Stamps ───────────────────────────────────────────────────────────────────

/// The stamped columns of `model`, each with what it records, in field order.
pub fn stamp_columns(model: &ModelAst) -> Vec<(String, FieldStamp)> {
    model
        .fields
        .iter()
        .filter_map(|(name, field)| {
            let stamp = db_annotations(field).db.stamp?;
            let column = column_names_for(name, field).into_iter().next()?;
            Some((column, stamp))
        })
        .collect()
}

/// The body writing the signed-in user's id into each stamped column: a `createdBy` on insert, an
/// `updatedBy` on insert and update.
///
/// With no signed-in user, a job writing as `service_role` (or the table's owner) names who it
/// acts for and the sent value is kept (D2). An API caller with no user, `anon` or an
/// `authenticated` request with no subject, cannot vouch for anyone, so the columns are cleared.
fn stamp_body(stamps: &[(String, FieldStamp)]) -> String {
    let assign = |stamp: FieldStamp, indent: &str| -> String {
        stamps
            .iter()
            .filter(|(_, s)| *s == stamp)
            .map(|(c, _)| format!("{indent}NEW.{} := uid;\n", quote_ident(c)))
            .collect()
    };
    let created = assign(FieldStamp::CreatedBy, "    ");
    let created = if created.is_empty() {
        created
    } else {
        format!("  IF TG_OP = 'INSERT' THEN\n{created}  END IF;\n")
    };
    format!(
        "\nDECLARE\n  uid uuid := {CALLER};\nBEGIN\n  IF uid IS NULL AND ({CURRENT_USER_IS_SUPERUSER} OR {JWT_ROLE_CLAIM} NOT IN ('anon', 'authenticated')) THEN\n    RETURN NEW;\n  END IF;\n{created}{}  RETURN NEW;\nEND;\n",
        assign(FieldStamp::UpdatedBy, "  ")
    )
}

// ─── inheritFrom ──────────────────────────────────────────────────────────────

/// One link a child copies from its parent: this field's link columns, the source relation's link
/// columns and the parent columns they hold, and the parent's link columns for the same field.
#[derive(Debug, Clone)]
pub struct Inherit {
    /// The relation's field name, on the child and on the parent alike.
    pub field: String,
    /// This field's link columns on the child, in key order.
    pub columns: Vec<String>,
    /// The source relation's link columns on the child.
    pub source_columns: Vec<String>,
    /// The parent's columns the source link holds.
    pub parent_key: Vec<String>,
    /// The parent's table.
    pub parent_table: String,
    /// The parent's link columns for its field of this field's name, in key order.
    pub parent_columns: Vec<String>,
}

/// Every `inheritFrom` link of `model`, resolved against the schema. A link whose source or
/// parent field is missing was refused by the CLI; one reaching here is skipped rather than
/// rendered against columns that do not exist.
pub fn inherits(ast: &SchemaAst, model: &ModelAst) -> Vec<Inherit> {
    model
        .fields
        .iter()
        .filter_map(|(name, field)| inherit_of(ast, model, name, field))
        .collect()
}

fn belongs_to<'a>(model: &'a ModelAst, name: &str) -> Option<&'a RelationFieldAst> {
    match model.fields.get(name)? {
        FieldAst::Relation(rel) if matches!(rel.cardinality, RelationCardinality::BelongsTo) => {
            Some(rel)
        }
        _ => None,
    }
}

fn inherit_of(ast: &SchemaAst, model: &ModelAst, name: &str, field: &FieldAst) -> Option<Inherit> {
    let FieldAst::Relation(rel) = field else {
        return None;
    };
    let source_name = rel.annotations.db.inherit_from.as_deref()?;
    let source = belongs_to(model, source_name)?;
    let parent = ast.models.iter().find(|m| m.name == source.target)?;
    let parent_rel = belongs_to(parent, name)?;
    let (source_columns, parent_key) = relation_columns(source_name, source).into_iter().unzip();
    let parent_columns = relation_columns(name, parent_rel)
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    let columns = relation_columns(name, rel)
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    Some(Inherit {
        field: name.to_string(),
        columns,
        source_columns,
        parent_key,
        parent_table: parent.table_name().to_string(),
        parent_columns,
    })
}

impl Inherit {
    /// `p."id" = NEW."interface_id" AND ...`: the parent row the source link names.
    fn parent_match(&self) -> String {
        self.parent_key
            .iter()
            .zip(&self.source_columns)
            .map(|(p, s)| format!("p.{} = NEW.{}", quote_ident(p), quote_ident(s)))
            .collect::<Vec<_>>()
            .join(" AND ")
    }

    /// `NEW."interface_id" IS NULL AND ...`: the source link names no row.
    fn unset(&self) -> String {
        self.source_columns
            .iter()
            .map(|c| format!("NEW.{} IS NULL", quote_ident(c)))
            .collect::<Vec<_>>()
            .join(" AND ")
    }

    /// `p."organization_id" IS NOT DISTINCT FROM NEW."organization_id" AND ...`: the parent holds
    /// the child's value.
    fn same(&self) -> String {
        self.parent_columns
            .iter()
            .zip(&self.columns)
            .map(|(p, c)| {
                format!(
                    "p.{} IS NOT DISTINCT FROM NEW.{}",
                    quote_ident(p),
                    quote_ident(c)
                )
            })
            .collect::<Vec<_>>()
            .join(" AND ")
    }

    /// The refusal of a source link naming a row the caller cannot read, or none at all: the
    /// function runs as the caller, so it cannot tell the two apart, and says so.
    fn hidden<'a>(&'a self, schema: &'a str, table: &'a str) -> Refusal<'a> {
        let source = &self.source_columns[0];
        Refusal {
            code: "parent_not_visible",
            message: format!(
                "column \"{source}\" of {} names a row that does not exist or cannot be read",
                table_label(schema, table)
            ),
            schema,
            table,
            column: source,
        }
    }

    /// The refusal of a parent whose value is not the child's.
    fn mismatch<'a>(&'a self, schema: &'a str, table: &'a str) -> Refusal<'a> {
        Refusal {
            code: "inherit_mismatch",
            message: format!(
                "column \"{}\" of {} must match the row \"{}\" points at",
                self.columns[0],
                table_label(schema, table),
                self.source_columns[0]
            ),
            schema,
            table,
            column: &self.columns[0],
        }
    }

    /// On insert: this field's columns from the parent row, always overwriting what was sent, or
    /// NULL when the source link names no row. The parent is read as the caller, so a link to a
    /// row the caller cannot read is refused rather than copied from.
    fn copy_sql(&self, schema: &str, table: &str) -> String {
        let list = |prefix: &str, cols: &[String]| {
            cols.iter()
                .map(|c| format!("{prefix}{}", quote_ident(c)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "    SELECT {} INTO {} FROM {} p WHERE {};\n    IF NOT FOUND AND NOT ({}) THEN\n{}    END IF;\n",
            list("p.", &self.parent_columns),
            list("NEW.", &self.columns),
            quote_qualified(schema, &self.parent_table),
            self.parent_match(),
            self.unset(),
            self.hidden(schema, table).raise_sql("      ")
        )
    }

    /// On update: when the source link moved to another parent, the caller must be able to read
    /// that parent, and it must hold the same value for this field, or the child would change
    /// tenant while its own column stays put.
    fn check_sql(&self, schema: &str, table: &str) -> String {
        let parent = quote_qualified(schema, &self.parent_table);
        let matched = self.parent_match();
        format!(
            "    IF ({}) AND NOT ({}) THEN\n      PERFORM 1 FROM {parent} p WHERE {matched};\n      IF NOT FOUND THEN\n{}      END IF;\n      IF NOT EXISTS (SELECT 1 FROM {parent} p WHERE {matched} AND {}) THEN\n{}      END IF;\n    END IF;\n",
            any_changed(&self.source_columns),
            self.unset(),
            self.hidden(schema, table).raise_sql("        "),
            self.same(),
            self.mismatch(schema, table).raise_sql("        ")
        )
    }
}

/// The body copying every inherited link on insert and checking it on update.
fn inherit_body(schema: &str, table: &str, links: &[Inherit]) -> String {
    let copies: String = links.iter().map(|l| l.copy_sql(schema, table)).collect();
    let checks: String = links.iter().map(|l| l.check_sql(schema, table)).collect();
    format!(
        "\nBEGIN\n  IF TG_OP = 'INSERT' THEN\n{copies}  ELSE\n{checks}  END IF;\n  RETURN NEW;\nEND;\n"
    )
}

// ─── The functions and triggers ───────────────────────────────────────────────

fn function(name: String, body: String) -> TriggerFunction {
    TriggerFunction {
        name,
        args: "",
        returns: "trigger",
        volatility: 'v',
        body,
        search_path: Some(PINNED_PATH),
        security_definer: false,
    }
}

/// The `_platform` functions `model`'s write rules run, every one as the caller: the stamp and the
/// immutable check read nothing but the row and the caller's claims, and the inheriting function
/// reads the parent as the caller, so it copies only from a row the caller may read.
pub fn functions(
    ast: &SchemaAst,
    model: &ModelAst,
    names: &ObjectNames,
    schema: &str,
) -> Vec<TriggerFunction> {
    let table = model.table_name();
    let stamps = stamp_columns(model);
    let links = inherits(ast, model);
    let fixed = immutable_columns(model);
    [
        (!stamps.is_empty()).then(|| (names.stamp_function(table), stamp_body(&stamps))),
        (!links.is_empty()).then(|| {
            let body = inherit_body(schema, table, &links);
            (names.inherit_function(table), body)
        }),
        (!fixed.is_empty()).then(|| {
            let body = immutable_body(schema, table, &fixed);
            (names.immutable_function(table), body)
        }),
    ]
    .into_iter()
    .flatten()
    .map(|(name, body)| function(name, body))
    .collect()
}

/// The triggers running [`functions`], each `FOR EACH ROW` on `model`'s table.
///
/// The immutable one runs `AFTER` the write, so it checks the row as stored, whatever `BEFORE`
/// trigger changed it last (a slug following its source, say), and is `ENABLE ALWAYS`, so
/// `session_replication_role = replica` does not skip it: only `ALTER TABLE ... DISABLE TRIGGER`
/// removes it.
pub fn triggers(ast: &SchemaAst, model: &ModelAst, names: &ObjectNames) -> Vec<ModelTrigger> {
    let table = model.table_name();
    let fixed = immutable_columns(model);
    [
        stamp_trigger(model, names),
        (!inherits(ast, model).is_empty()).then(|| ModelTrigger {
            table: table.to_string(),
            name: names.inherit_trigger(table),
            events: &["INSERT", "UPDATE"],
            function: names.inherit_function(table),
            ..Default::default()
        }),
        (!fixed.is_empty()).then(|| ModelTrigger {
            table: table.to_string(),
            name: names.immutable_trigger(table),
            events: &["UPDATE"],
            function: names.immutable_function(table),
            when: Some(any_changed(&fixed)),
            always: true,
            after: true,
            ..Default::default()
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The stamp trigger: on insert, and on update too when a column records who last changed the row.
fn stamp_trigger(model: &ModelAst, names: &ObjectNames) -> Option<ModelTrigger> {
    let stamps = stamp_columns(model);
    if stamps.is_empty() {
        return None;
    }
    let table = model.table_name();
    let updates = stamps.iter().any(|(_, s)| *s == FieldStamp::UpdatedBy);
    Some(ModelTrigger {
        table: table.to_string(),
        name: names.stamp_trigger(table),
        events: if updates {
            &["INSERT", "UPDATE"]
        } else {
            &["INSERT"]
        },
        function: names.stamp_function(table),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tenant_ast() -> SchemaAst {
        let uuid = |extra: serde_json::Value| {
            let mut f = json!({ "kind": "uuid", "required": true,
                "annotations": { "db": { "pgType": "UUID", "unique": false, "index": false } } });
            if let (Some(db), Some(e)) = (f["annotations"]["db"].as_object_mut(), extra.as_object())
            {
                db.extend(e.clone());
            }
            f
        };
        let id = json!({ "kind": "uuid", "primaryKey": true, "required": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID", "unique": false, "index": false } } });
        let belongs = |target: &str, fk: &str, extra: serde_json::Value| {
            let mut db = json!({ "foreignKey": fk });
            if let (Some(d), Some(e)) = (db.as_object_mut(), extra.as_object()) {
                d.extend(e.clone());
            }
            json!({ "kind": "relation", "cardinality": "belongsTo", "target": target,
                    "required": true, "annotations": { "db": db } })
        };
        let model = |name: &str, table: &str, fields: serde_json::Value| {
            json!({ "name": name, "fields": fields,
                    "options": { "timestamps": false, "softDelete": false },
                    "annotations": { "db": { "tableName": table, "indexes": [] } } })
        };
        let doc = json!({ "astVersion": 2, "models": [
            model("Organization", "organization", json!({ "id": id })),
            model("Interface", "interface", json!({
                "id": id,
                "organization": belongs("Organization", "organization_id", json!({ "immutable": true })),
                "created_by": uuid(json!({ "authUserId": true, "stamp": "createdBy", "immutable": true })),
                "updated_by": uuid(json!({ "authUserId": true, "stamp": "updatedBy" })),
            })),
            model("InterfaceField", "interface_field", json!({
                "id": id,
                "interface": belongs("Interface", "interface_id", json!({})),
                "organization": belongs("Organization", "organization_id",
                    json!({ "inheritFrom": "interface", "immutable": true })),
            })),
        ]});
        crate::parser::parse(&doc.to_string()).expect("parses")
    }

    fn model<'a>(ast: &'a SchemaAst, name: &str) -> &'a ModelAst {
        ast.models.iter().find(|m| m.name == name).expect("model")
    }

    #[test]
    fn the_new_keys_are_read_from_the_db_annotations() {
        let ast = tenant_ast();
        let interface = model(&ast, "Interface");
        assert_eq!(
            stamp_columns(interface),
            vec![
                ("created_by".to_string(), FieldStamp::CreatedBy),
                ("updated_by".to_string(), FieldStamp::UpdatedBy)
            ]
        );
        assert_eq!(
            immutable_columns(interface),
            ["organization_id", "created_by"]
        );
        let field = model(&ast, "InterfaceField");
        assert_eq!(immutable_columns(field), ["organization_id"]);
        let links = inherits(&ast, field);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].columns, ["organization_id"]);
        assert_eq!(links[0].source_columns, ["interface_id"]);
        assert_eq!(links[0].parent_key, ["id"]);
        assert_eq!(links[0].parent_table, "interface");
        assert_eq!(links[0].parent_columns, ["organization_id"]);
    }

    #[test]
    fn a_created_by_stamp_or_inherited_link_is_immutable_without_the_flag() {
        let mut ast = tenant_ast();
        for m in &mut ast.models {
            for f in m.fields.values_mut() {
                match f {
                    FieldAst::Relation(r) => r.annotations.db.immutable = false,
                    FieldAst::Uuid(s) => s.annotations.db.immutable = false,
                    _ => {}
                }
            }
        }
        assert_eq!(immutable_columns(model(&ast, "Interface")), ["created_by"]);
        assert_eq!(
            immutable_columns(model(&ast, "InterfaceField")),
            ["organization_id"]
        );
    }

    #[test]
    fn the_immutable_refusal_is_the_contract_s_error() {
        let body = immutable_body("public", "interface", &["organization_id".to_string()]);
        assert!(body.contains("ERRCODE = '42501'"), "{body}");
        assert!(
            body.contains("MESSAGE = 'column \"organization_id\" of \"public.interface\" cannot be changed after the row is created'"),
            "{body}"
        );
        assert!(
            body.contains(
                "DETAIL = '{\"code\":\"immutable_column\",\"table\":\"interface\",\"column\":\"organization_id\"}'"
            ),
            "{body}"
        );
        assert!(body.contains("SCHEMA = 'public'"), "{body}");
        assert!(body.contains("TABLE = 'interface'"), "{body}");
        assert!(body.contains("COLUMN = 'organization_id'"), "{body}");
    }

    #[test]
    fn the_inherit_refusal_is_the_contract_s_error() {
        let ast = tenant_ast();
        let links = inherits(&ast, model(&ast, "InterfaceField"));
        let body = inherit_body("public", "interface_field", &links);
        assert!(
            body.contains("SELECT p.\"organization_id\" INTO NEW.\"organization_id\" FROM \"public\".\"interface\" p WHERE p.\"id\" = NEW.\"interface_id\";"),
            "{body}"
        );
        assert!(
            body.contains("MESSAGE = 'column \"organization_id\" of \"public.interface_field\" must match the row \"interface_id\" points at'"),
            "{body}"
        );
        assert!(
            body.contains(
                "DETAIL = '{\"code\":\"inherit_mismatch\",\"table\":\"interface_field\",\"column\":\"organization_id\"}'"
            ),
            "{body}"
        );
    }

    #[test]
    fn stamps_fire_before_the_inherited_link_and_both_before_the_immutable_check() {
        let ast = tenant_ast();
        let names = ObjectNames::default();
        // Postgres fires a table's BEFORE triggers by name, so the declared order, stamp then
        // inherit then immutable, must also be the sorted one.
        for name in ["Interface", "InterfaceField"] {
            let declared: Vec<String> = triggers(&ast, model(&ast, name), &names)
                .into_iter()
                .map(|t| t.name)
                .collect();
            let mut sorted = declared.clone();
            sorted.sort();
            assert_eq!(sorted, declared, "{name}");
        }
        let both = triggers(&ast, model(&ast, "Interface"), &names);
        assert_eq!(both.len(), 2, "a stamp and an immutable trigger");
        let (stamp, inherit, fixed) = (
            names.stamp_trigger("t"),
            names.inherit_trigger("t"),
            names.immutable_trigger("t"),
        );
        assert!(
            stamp < inherit && inherit < fixed,
            "{stamp} {inherit} {fixed}"
        );
    }

    #[test]
    fn only_an_updated_by_stamp_fires_on_update_and_the_immutable_trigger_fires_always() {
        let ast = tenant_ast();
        let names = ObjectNames::default();
        let interface = triggers(&ast, model(&ast, "Interface"), &names);
        assert_eq!(interface[0].events, ["INSERT", "UPDATE"]);
        let immutable = interface.last().expect("an immutable trigger");
        assert!(immutable.always);
        let sql = immutable.create_sql("public");
        assert!(sql.contains("ENABLE ALWAYS TRIGGER"), "{sql}");
        assert!(sql.contains("\nAFTER UPDATE ON"), "{sql}");
        let body = stamp_body(&[("created_by".to_string(), FieldStamp::CreatedBy)]);
        assert!(body.contains("IF TG_OP = 'INSERT' THEN"), "{body}");
        assert!(
            body.contains(
                "IF uid IS NULL AND (COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user), FALSE) OR COALESCE((SELECT _supatype.jwt_claims() ->> 'role'), '') NOT IN ('anon', 'authenticated')) THEN"
            ),
            "{body}"
        );
        assert!(!body.contains("current_user NOT IN"), "{body}");
    }
}
